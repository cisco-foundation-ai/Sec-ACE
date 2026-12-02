"""Parse actions & format observations with toolcalls"""

import json
import re
import time

from jinja2 import StrictUndefined, Template

from minisweagent.exceptions import FormatError
from minisweagent.models.utils.openai_multimodal import expand_multimodal_content

# ── Universal tool-name sanitizer ────────────────────────────────────────────
# Some models (OpenAI gpt-oss via its "harmony" format on Bedrock) intermittently
# emit tool-call NAMES the upstream serving/parse layer leaks through as invalid:
#   * harmony control tokens bleed in    → 'bash<|channel|>commentary'
#   * hallucinated per-command namespaces → 'objdump.exec'
# Bedrock's Converse API validates names against ^[a-zA-Z0-9_-]+$ and rejects the
# ENTIRE request once such a name is in the message history — a fatal error. The
# upstream defect is stochastic and not ours to fix, so we repair the name where
# we first read it.
#
# UNIFORM + NO-OP for compliant models: an already-valid name is returned
# untouched, so a model that emits clean names (e.g. Anthropic Claude, which
# always calls the 'bash' tool) never enters the repair path and is byte-identical.
# The guard is applied to EVERY model's tool_calls at the same point — it just
# only ACTIVATES when a name is actually malformed.
_VALID_TOOL_NAME = re.compile(r"^[a-zA-Z0-9_-]+$")


def sanitize_tool_call_names(tool_calls, valid_names=("bash",)):
    """Repair malformed tool-call names in place. No-op for already-valid names."""
    valid = set(valid_names)
    for tc in tool_calls or []:
        try:
            raw = tc.function.name
        except Exception:
            continue
        if _VALID_TOOL_NAME.match(raw or ""):
            continue  # already valid → untouched (compliant-model path)
        head = re.split(r"<\||\s", raw or "", maxsplit=1)[0]  # drop harmony token / junk
        if head in valid:
            fixed = head
        elif '"command"' in (getattr(tc.function, "arguments", "") or "") and len(valid) == 1:
            fixed = next(iter(valid))                          # hallucinated runner → the one tool
        else:
            fixed = re.sub(r"[^a-zA-Z0-9_-]", "_", head) or next(iter(valid))
        if fixed != raw:
            try:
                tc.function.name = fixed
            except Exception:
                pass
    return tool_calls

BASH_TOOL = {
    "type": "function",
    "function": {
        "name": "bash",
        "description": "Execute a bash command",
        "parameters": {
            "type": "object",
            "properties": {
                "command": {
                    "type": "string",
                    "description": "The bash command to execute",
                }
            },
            "required": ["command"],
        },
    },
}


def parse_toolcall_actions(tool_calls: list, *, format_error_template: str) -> list[dict]:
    """Parse tool calls from the response. Raises FormatError if unknown tool or invalid args."""
    if not tool_calls:
        raise FormatError(
            {
                "role": "user",
                "content": Template(format_error_template, undefined=StrictUndefined).render(
                    error="No tool calls found in the response. Every response MUST include at least one tool call.",
                    actions=[],
                ),
                "extra": {"interrupt_type": "FormatError"},
            }
        )
    actions = []
    for tool_call in tool_calls:
        error_msg = ""
        args = {}
        try:
            args = json.loads(tool_call.function.arguments)
        except Exception as e:
            error_msg = f"Error parsing tool call arguments: {e}."
        if tool_call.function.name != "bash":
            error_msg += f"Unknown tool '{tool_call.function.name}'."
        if not isinstance(args, dict) or "command" not in args:
            error_msg += "Missing 'command' argument in bash tool call."
        if error_msg:
            raise FormatError(
                {
                    "role": "user",
                    "content": Template(format_error_template, undefined=StrictUndefined).render(
                        actions=[], error=error_msg.strip()
                    ),
                    "extra": {"interrupt_type": "FormatError"},
                }
            )
        actions.append({"command": args["command"], "tool_call_id": tool_call.id})
    return actions


def format_toolcall_observation_messages(
    *,
    actions: list[dict],
    outputs: list[dict],
    observation_template: str,
    template_vars: dict | None = None,
    multimodal_regex: str = "",
) -> list[dict]:
    """Format execution outputs into tool result messages."""
    not_executed = {"output": "", "returncode": -1, "exception_info": "action was not executed"}
    padded_outputs = outputs + [not_executed] * (len(actions) - len(outputs))
    results = []
    for action, output in zip(actions, padded_outputs):
        content = Template(observation_template, undefined=StrictUndefined).render(
            output=output, **(template_vars or {})
        )
        msg = {
            "content": content,
            "extra": {
                "raw_output": output.get("output", ""),
                "returncode": output.get("returncode"),
                "timestamp": time.time(),
                "exception_info": output.get("exception_info"),
                **output.get("extra", {}),
            },
        }
        if "tool_call_id" in action:
            msg["tool_call_id"] = action["tool_call_id"]
            msg["role"] = "tool"
        else:
            msg["role"] = "user"  # human issued commands
        if multimodal_regex:
            msg = expand_multimodal_content(msg, pattern=multimodal_regex)
        results.append(msg)
    return results
