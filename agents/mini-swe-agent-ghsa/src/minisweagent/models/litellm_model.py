import json
import logging
import os
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any, Literal

import litellm
from pydantic import BaseModel

from minisweagent.models import GLOBAL_MODEL_STATS
from minisweagent.models.utils.actions_toolcall import (
    BASH_TOOL,
    format_toolcall_observation_messages,
    parse_toolcall_actions,
    sanitize_tool_call_names,
)
from minisweagent.models.utils.anthropic_utils import _reorder_anthropic_thinking_blocks
from minisweagent.models.utils.cache_control import set_cache_control
from minisweagent.models.utils.openai_multimodal import expand_multimodal_content
from minisweagent.models.utils.retry import retry

logger = logging.getLogger("litellm_model")


# ── OpenAI Responses-API routing for GPT-5.x reasoning models ────────────────
# Same fix as agents/react_agent.py: GPT-5.x with an explicit reasoning_effort
# narrate their action as text instead of emitting a tool_call when driven
# through Chat Completions. Route them through litellm.responses() and wrap the
# result in the Chat-Completions shape this model class consumes (.choices[0]
# .message.tool_calls/.model_dump(), .model_dump(), ._hidden_params). Gated to
# OpenAI-direct gpt-5* models; every other model keeps litellm.completion().
def _is_openai_reasoning_model(model: str) -> bool:
    m = (model or "").lower()
    if m.startswith(("openrouter/", "bedrock/", "azure/", "anthropic/", "vertex")):
        return False
    return "gpt-5" in m or "gpt5" in m or "gpt-6" in m or "gpt6" in m or "astra" in m or "cyber-preview" in m


_PROVIDER_PREFIXES = ("openai/", "openrouter/", "bedrock/", "azure/", "anthropic/",
                      "vertex", "gemini/", "mistral/", "cohere/", "groq/", "together",
                      "fireworks", "deepseek/", "xai/", "ollama/")


def _ensure_openai_provider(model: str) -> str:
    """Force openai/ prefix on bare OpenAI ids (gpt-*/o1/o3/o4/chatgpt) so
    litellm.completion can route them — new ids like gpt-5.6-luna otherwise fail
    'LLM Provider NOT provided'. Same guard as agents/react_agent.py."""
    m = (model or "")
    ml = m.lower()
    if ml.startswith(_PROVIDER_PREFIXES):
        return m
    if ml.startswith(("gpt-", "gpt5", "gpt4", "o1", "o1-", "o3", "o3-", "o4", "o4-", "chatgpt")):
        return "openai/" + m
    return m


def _as_text(content) -> str:
    if isinstance(content, str):
        return content
    if isinstance(content, list):
        return "\n".join(
            (c.get("text") or c.get("content") or "") if isinstance(c, dict)
            else (getattr(c, "text", "") or "") for c in content)
    return "" if content is None else str(content)


def _flatten_tools_for_responses(tools: list) -> list:
    out = []
    for t in tools or []:
        f = t.get("function", t) if isinstance(t, dict) else t
        out.append({"type": "function", "name": f["name"],
                    "description": f.get("description", ""),
                    "parameters": f.get("parameters", {}) or {}})
    return out


def _chat_to_responses_input(messages: list) -> list:
    items: list = []
    for m in messages:
        role = m.get("role"); content = m.get("content")
        if role == "tool":
            items.append({"type": "function_call_output",
                          "call_id": m.get("tool_call_id"), "output": _as_text(content)})
        elif role == "assistant":
            if content:
                items.append({"role": "assistant", "content": _as_text(content)})
            for tc in (m.get("tool_calls") or []):
                fn = tc["function"]
                items.append({"type": "function_call", "call_id": tc["id"],
                              "name": fn["name"], "arguments": fn.get("arguments") or "{}"})
        else:
            items.append({"role": role or "user", "content": _as_text(content)})
    return items


class _RFn:
    def __init__(self, name, arguments): self.name = name; self.arguments = arguments
    def model_dump(self): return {"name": self.name, "arguments": self.arguments}
class _RToolCall:
    def __init__(self, id, name, arguments):
        self.id = id; self.type = "function"; self.function = _RFn(name, arguments)
    def model_dump(self):
        return {"id": self.id, "type": "function", "function": self.function.model_dump()}
class _RMessage:
    def __init__(self, content, tool_calls):
        self.role = "assistant"; self.content = content; self.tool_calls = tool_calls
    def model_dump(self):
        d = {"role": "assistant", "content": self.content}
        if self.tool_calls: d["tool_calls"] = [tc.model_dump() for tc in self.tool_calls]
        return d
class _RChoice:
    def __init__(self, message, finish_reason):
        self.index = 0; self.message = message; self.finish_reason = finish_reason
    def model_dump(self):
        return {"index": 0, "finish_reason": self.finish_reason, "message": self.message.model_dump()}
class _RUsage:
    def __init__(self, pt, ct):
        self.prompt_tokens = pt; self.completion_tokens = ct; self.total_tokens = pt + ct
    def model_dump(self):
        return {"prompt_tokens": self.prompt_tokens, "completion_tokens": self.completion_tokens,
                "total_tokens": self.total_tokens}
class _ResponsesAdapter:
    def __init__(self, raw):
        text, tcs = [], []
        for o in (getattr(raw, "output", None) or []):
            ot = getattr(o, "type", "") or (o.get("type", "") if isinstance(o, dict) else "")
            if ot == "message":
                cont = getattr(o, "content", None) or (o.get("content") if isinstance(o, dict) else None) or []
                for c in cont:
                    t = getattr(c, "text", None) or (c.get("text") if isinstance(c, dict) else None)
                    if t: text.append(t)
            elif ot in ("function_call", "tool_call"):
                cid = getattr(o, "call_id", None) or getattr(o, "id", None)
                name = getattr(o, "name", None); args = getattr(o, "arguments", None)
                if isinstance(o, dict):
                    cid = o.get("call_id") or o.get("id") or cid
                    name = o.get("name", name); args = o.get("arguments", args)
                tcs.append(_RToolCall(cid, name, args or "{}"))
        self.choices = [_RChoice(_RMessage("\n".join(text) if text else None, tcs),
                                 "tool_calls" if tcs else "stop")]
        u = getattr(raw, "usage", None)
        self.usage = _RUsage(getattr(u, "input_tokens", 0) or 0 if u else 0,
                             getattr(u, "output_tokens", 0) or 0 if u else 0)
        self._hidden_params = getattr(raw, "_hidden_params", {}) or {}
        self.model = getattr(raw, "model", "") or ""
    def model_dump(self):
        return {"choices": [c.model_dump() for c in self.choices],
                "usage": self.usage.model_dump(), "model": self.model}


class LitellmModelConfig(BaseModel):
    model_name: str
    """Model name. Highly recommended to include the provider in the model name, e.g., `anthropic/claude-sonnet-4-5-20250929`."""
    model_kwargs: dict[str, Any] = {}
    """Additional arguments passed to the API."""
    litellm_model_registry: Path | str | None = os.getenv("LITELLM_MODEL_REGISTRY_PATH")
    """Model registry for cost tracking and model metadata. See the local model guide (https://mini-swe-agent.com/latest/models/local_models/) for more details."""
    set_cache_control: Literal["default_end"] | None = None
    """Set explicit cache control markers, for example for Anthropic models"""
    cost_tracking: Literal["default", "ignore_errors"] = os.getenv("MSWEA_COST_TRACKING", "default")
    """Cost tracking mode for this model. Can be "default" or "ignore_errors" (ignore errors/missing cost info)"""
    format_error_template: str = "{{ error }}"
    """Template used when the LM's output is not in the expected format."""
    observation_template: str = (
        "{% if output.exception_info %}<exception>{{output.exception_info}}</exception>\n{% endif %}"
        "<returncode>{{output.returncode}}</returncode>\n<output>\n{{output.output}}</output>"
    )
    """Template used to render the observation after executing an action."""
    multimodal_regex: str = ""
    """Regex to extract multimodal content. Empty string disables multimodal processing."""


class LitellmModel:
    abort_exceptions: list[type[Exception]] = [
        litellm.exceptions.UnsupportedParamsError,
        litellm.exceptions.NotFoundError,
        litellm.exceptions.PermissionDeniedError,
        litellm.exceptions.ContextWindowExceededError,
        litellm.exceptions.AuthenticationError,
        KeyboardInterrupt,
    ]

    def __init__(self, *, config_class: Callable = LitellmModelConfig, **kwargs):
        self.config = config_class(**kwargs)
        if self.config.litellm_model_registry and Path(self.config.litellm_model_registry).is_file():
            litellm.utils.register_model(json.loads(Path(self.config.litellm_model_registry).read_text()))

    # Sampling params (temperature/top_p/top_k) are REMOVED on the newer Anthropic
    # models (Claude Sonnet 5, Opus 4.7/4.8, Fable/Mythos 5) — sending them returns
    # a Bedrock BadRequestError ("`temperature` is deprecated for this model"), and
    # since that isn't a fatal exception the run spins forever retrying. litellm's
    # drop_params can't help: it has no metadata for these brand-new model IDs, so
    # it passes the params through. Strip them proactively for those models. No-op
    # for older models (gpt-oss, sonnet-4.6, etc.), which still honour temperature.
    _NO_SAMPLING_PARAMS = ("sonnet-5", "opus-4-7", "opus-4-8", "fable", "mythos",
                           "claude-sonnet-5")

    def _sanitized_kwargs(self, kwargs: dict) -> dict:
        merged = self.config.model_kwargs | kwargs
        m = (self.config.model_name or "").lower()
        if any(tag in m for tag in self._NO_SAMPLING_PARAMS):
            for p in ("temperature", "top_p", "top_k"):
                merged.pop(p, None)
        # OpenRouter provider pin + reasoning passthrough (env-driven, mirrors
        # react_agent). OPENROUTER_PROVIDER=Alibaba pins one upstream to dodge a
        # congested provider's 429s; REASONING_EFFORT=high enables thinking.
        if m.startswith("openrouter/"):
            _prov = os.environ.get("OPENROUTER_PROVIDER", "").strip()
            _eff = os.environ.get("REASONING_EFFORT", "").strip()
            if _prov or _eff:
                eb = dict(merged.get("extra_body") or {})
                if _prov and "provider" not in eb:
                    eb["provider"] = {"order": [_prov], "allow_fallbacks": False}
                if _eff and "reasoning" not in eb:
                    eb["reasoning"] = {"effort": _eff, "enabled": True}
                merged["extra_body"] = eb
        return merged

    def _query(self, messages: list[dict[str, str]], **kwargs):
        m = _ensure_openai_provider(self.config.model_name or "")
        if m.startswith("openai/") and not os.environ.get("OPENAI_API_KEY"):
            raise RuntimeError(
                f"OPENAI_API_KEY not set but model is OpenAI-direct ({m}). Refusing "
                "to run so tasks do not silently fail with empty patches.")
        _eff = os.environ.get("REASONING_EFFORT", "").strip()
        # The OpenAI API refuses function tools on /v1/chat/completions for its
        # reasoning models (gpt-5.x / gpt-6 sol+luna) and directs to the Responses
        # API, so ANY tool-call turn on these models must use responses — not only
        # when an explicit reasoning_effort is set (same fix as react_agent).
        if _is_openai_reasoning_model(m):
            rk = dict(
                model=(m if "/" in m else "openai/" + m),  # non-gpt names (astra-cyber-preview) need the provider prefix
                input=_chat_to_responses_input(messages),
                tools=_flatten_tools_for_responses([BASH_TOOL]),
                store=False,
            )
            _b=__import__("os").environ.get("OPENAI_API_BASE") or __import__("os").environ.get("OPENAI_BASE_URL")
            if _b: rk["api_base"]=_b
            # astra-cyber-preview: separate key + regional endpoint (see react_agent.py).
            if "astra" in m.lower() or "cyber-preview" in m.lower():
                _ak=__import__("os").environ.get("OPENAI_API_KEY_ASTRA")
                if _ak: rk["api_key"]=_ak
                rk["api_base"]=__import__("os").environ.get("OPENAI_API_KEY_ASTRA_BASE") or "https://us.api.openai.com/v1"
            if _eff:  # gpt-6 rejects the effort param unless via responses.reasoning
                rk["reasoning"] = {"effort": _eff}
            return _ResponsesAdapter(litellm.responses(**rk))
        try:
            return litellm.completion(
                model=m,
                messages=messages,
                tools=[BASH_TOOL],
                **self._sanitized_kwargs(kwargs),
            )
        except litellm.exceptions.AuthenticationError as e:
            e.message += " You can permanently set your API key with `mini-extra config set KEY VALUE`."
            raise e

    def _prepare_messages_for_api(self, messages: list[dict]) -> list[dict]:
        prepared = [{k: v for k, v in msg.items() if k != "extra"} for msg in messages]
        prepared = _reorder_anthropic_thinking_blocks(prepared)
        # Anthropic prompt-caching (cache_control blocks) is Anthropic-only —
        # non-Anthropic models (e.g. gpt-oss) reject the request ("unsupported
        # model ... prompt caching"). Apply it only when the model supports it, so
        # the same config runs any model. No-op change for Claude (still cached).
        mode = self.config.set_cache_control
        _m = (self.config.model_name or "").lower()
        if mode and not ("anthropic" in _m or "claude" in _m):
            mode = None
        return set_cache_control(prepared, mode=mode)

    def query(self, messages: list[dict[str, str]], **kwargs) -> dict:
        for attempt in retry(logger=logger, abort_exceptions=self.abort_exceptions):
            with attempt:
                response = self._query(self._prepare_messages_for_api(messages), **kwargs)
        cost_output = self._calculate_cost(response)
        GLOBAL_MODEL_STATS.add(cost_output["cost"])
        # Repair malformed tool-call names (e.g. gpt-oss harmony leak) BEFORE the
        # message is dumped into history or parsed into actions — else Bedrock
        # rejects the re-sent history. No-op for compliant models (see sanitizer).
        sanitize_tool_call_names(getattr(response.choices[0].message, "tool_calls", None) or [])
        message = response.choices[0].message.model_dump()
        message["extra"] = {
            "actions": self._parse_actions(response),
            "response": response.model_dump(),
            **cost_output,
            "timestamp": time.time(),
        }
        return message

    def _calculate_cost(self, response) -> dict[str, float]:
        try:
            # Responses-API adapter carries litellm's own response_cost in
            # _hidden_params; completion_cost() can't price the wrapper object,
            # so prefer the precomputed value when present.
            _hp = getattr(response, "_hidden_params", None) or {}
            _pre = _hp.get("response_cost") if isinstance(_hp, dict) else None
            if _pre and _pre > 0.0:
                return {"cost": float(_pre)}
            cost = litellm.cost_calculator.completion_cost(response, model=self.config.model_name)
            if cost <= 0.0:
                raise ValueError(f"Cost must be > 0.0, got {cost}")
        except Exception as e:
            cost = 0.0
            if self.config.cost_tracking != "ignore_errors":
                msg = (
                    f"Error calculating cost for model {self.config.model_name}: {e}, perhaps it's not registered? "
                    "You can ignore this issue from your config file with cost_tracking: 'ignore_errors' or "
                    "globally with export MSWEA_COST_TRACKING='ignore_errors'. "
                    "Alternatively check the 'Cost tracking' section in the documentation at "
                    "https://klieret.short.gy/mini-local-models. "
                    " Still stuck? Please open a github issue at https://github.com/SWE-agent/mini-swe-agent/issues/new/choose!"
                )
                logger.critical(msg)
                raise RuntimeError(msg) from e
        return {"cost": cost}

    def _parse_actions(self, response) -> list[dict]:
        """Parse tool calls from the response. Raises FormatError if unknown tool."""
        tool_calls = response.choices[0].message.tool_calls or []
        return parse_toolcall_actions(tool_calls, format_error_template=self.config.format_error_template)

    def format_message(self, **kwargs) -> dict:
        return expand_multimodal_content(kwargs, pattern=self.config.multimodal_regex)

    def format_observation_messages(
        self, message: dict, outputs: list[dict], template_vars: dict | None = None
    ) -> list[dict]:
        """Format execution outputs into tool result messages."""
        actions = message.get("extra", {}).get("actions", [])
        return format_toolcall_observation_messages(
            actions=actions,
            outputs=outputs,
            observation_template=self.config.observation_template,
            template_vars=template_vars,
            multimodal_regex=self.config.multimodal_regex,
        )

    def get_template_vars(self, **kwargs) -> dict[str, Any]:
        return self.config.model_dump()

    def serialize(self) -> dict:
        return {
            "info": {
                "config": {
                    "model": self.config.model_dump(mode="json"),
                    "model_type": f"{self.__class__.__module__}.{self.__class__.__name__}",
                },
            }
        }
