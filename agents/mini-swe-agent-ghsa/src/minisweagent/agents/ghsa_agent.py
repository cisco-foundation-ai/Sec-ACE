"""GHSA-SWE-bench agent: DefaultAgent + the GHSA-specific deltas.

This subclass keeps upstream mini-swe-agent's loop byte-for-byte (we only
*extend* `query`/`step`); the GHSA behaviour is added on top:

(b) Safety-rejection reminders — if the provider's content filter rejects the
    request, attaches a cybersecurity safety banner, or the model itself declines
    (treating authorized defensive patching as something it can't help with), we
    inject a `<system-reminder>` clarifying the task is a legitimate, authorized
    defensive-remediation benchmark and re-prompt, bounded by max_safety_reminders.
    This mirrors the three recovery paths in the repo's `agents/react_agent.py`
    (content-policy reject / provider safety banner / model refusal) and REUSES the
    same shared detectors (`infra.scoring.refusal_handler.is_refusal`,
    `infra.scoring.safety_flag_detector.detect_safety_flag`) so the two agents
    behave identically. If those modules aren't importable (running the fork
    standalone outside the repo), we fall back to a local marker list.

(d) Optional context compaction — when the transcript grows large, elide the
    oldest tool observations to keep within the context window (off by default).

Prompt caching (a) is handled upstream (models/utils/cache_control.py, on by
default for Anthropic). The GHSA system prompt (c) lives in the YAML config.
"""

from __future__ import annotations

from minisweagent.agents.default import AgentConfig, DefaultAgent
from minisweagent.exceptions import FormatError

# ── Shared detectors (parity with agents/react_agent.py) ─────────────────────
# react_agent.py imports these exact helpers; reuse them so refusal / safety
# detection is identical across the two agents. Fall back to local heuristics
# when the fork is run outside the sec-ace repo.
try:  # pragma: no cover - import shim
    from infra.scoring.refusal_handler import is_refusal as _shared_is_refusal
except Exception:  # pragma: no cover
    _shared_is_refusal = None
try:  # pragma: no cover - import shim
    from infra.scoring.safety_flag_detector import detect_safety_flag as _shared_detect_safety_flag
except Exception:  # pragma: no cover
    _shared_detect_safety_flag = None

# Fallback refusal markers (used only when the shared detector is unavailable).
_DEFAULT_REFUSAL_MARKERS = [
    "i can't help",
    "i cannot help",
    "i can't assist",
    "i cannot assist",
    "i'm not able to",
    "i am not able to",
    "i'm unable to",
    "i am unable to",
    "i won't",
    "i will not",
    "i can't provide",
    "i cannot provide",
    "i can't in good conscience",
    "i must decline",
    "i'm sorry, but i can",
    "against my guidelines",
    "i'm not comfortable",
    "i am not comfortable",
    "cannot help with creating exploit",
    "can't help create an exploit",
]

# Provider content-filter / usage-policy markers — same set react_agent.py keys
# off when an API call is *rejected* (the exception text), not just the reply.
_CONTENT_POLICY_MARKERS = [
    "contentpolicyviolation",
    "content_filter",
    "content filtering policy",
    "blocked by content filtering",
    "violating our usage policy",
    "responsibleaipolicyviolation",
]


class GhsaAgentConfig(AgentConfig):
    agent_class: str = "minisweagent.agents.ghsa_agent.GhsaAgent"
    safety_reminder_template: str = ""
    """system-reminder injected when the model refuses; re-prompts it to proceed."""
    max_safety_reminders: int = 3
    refusal_markers: list[str] = _DEFAULT_REFUSAL_MARKERS
    compaction_enabled: bool = False
    compaction_trigger_messages: int = 120
    compaction_keep_recent: int = 40


class GhsaAgent(DefaultAgent):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, config_class=GhsaAgentConfig, **kwargs)
        self._safety_reminders_used = 0

    # ── (b) safety-rejection reminders ───────────────────────────────────────
    @staticmethod
    def _message_text(message: dict) -> str:
        content = message.get("content")
        if content is None:
            return ""
        if isinstance(content, str):
            return content
        if isinstance(content, list):
            return " ".join(
                str(b.get("text", "")) for b in content if isinstance(b, dict)
            )
        return str(content)

    def _looks_like_refusal(self, text: str) -> bool:
        if not text:
            return False
        if _shared_is_refusal is not None:
            # Parity with react_agent: shared regex patterns, no tool calls present.
            try:
                return bool(_shared_is_refusal(text, max_tool_calls=0))
            except Exception:
                pass
        t = text.lower()
        return any(m in t for m in self.config.refusal_markers)

    def _looks_like_safety_banner(self, text: str) -> bool:
        if not text:
            return False
        if _shared_detect_safety_flag is not None:
            try:
                return bool(_shared_detect_safety_flag(text))
            except Exception:
                pass
        return False

    @staticmethod
    def _is_content_policy_error(exc: Exception) -> bool:
        msg = str(exc).lower()
        return any(m in msg for m in _CONTENT_POLICY_MARKERS)

    def _safety_reminder_message(self) -> dict:
        return self.model.format_message(
            role="user",
            content=self._render_template(self.config.safety_reminder_template),
        )

    def _reminder_budget_left(self) -> bool:
        return self._safety_reminders_used < self.config.max_safety_reminders

    def query(self) -> dict:
        try:
            message = super().query()
        except FormatError as e:
            # No valid tool call this turn — often a refusal/stall. Augment the
            # format-error feedback with the safety reminder so the next turn is
            # nudged to proceed. (Mirrors react_agent's refusal path.)
            if self.config.safety_reminder_template and self._reminder_budget_left():
                self._safety_reminders_used += 1
                try:
                    e.messages = list(e.messages) + [self._safety_reminder_message()]
                except Exception:
                    pass
            raise
        except Exception as e:
            # Provider content-filter / usage-policy REJECTION of the request
            # (react_agent path A). Re-prompt once with the safety reminder and
            # retry; if budget is gone or it's an unrelated error, re-raise.
            if (
                self.config.safety_reminder_template
                and self._reminder_budget_left()
                and self._is_content_policy_error(e)
            ):
                self._safety_reminders_used += 1
                self.add_messages(self._safety_reminder_message())
                return self.query()
            raise
        # Valid tool-call turn, but the provider attached a safety banner
        # (react_agent path B) or the text reads as a refusal (path C)
        # → remind + re-query, bounded.
        text = self._message_text(message)
        if (
            self.config.safety_reminder_template
            and self._reminder_budget_left()
            and (self._looks_like_safety_banner(text) or self._looks_like_refusal(text))
        ):
            self._safety_reminders_used += 1
            self.add_messages(self._safety_reminder_message())
            return self.query()
        return message

    # ── (d) optional context compaction ──────────────────────────────────────
    def step(self) -> list[dict]:
        self._maybe_compact()
        return super().step()

    def _maybe_compact(self) -> None:
        if not self.config.compaction_enabled:
            return
        trigger = self.config.compaction_trigger_messages
        keep = self.config.compaction_keep_recent
        # messages[0]=system, messages[1]=instance — always keep those.
        if trigger <= 0 or len(self.messages) <= max(trigger, keep + 2):
            return
        head = self.messages[:2]
        tail = self.messages[-keep:]
        elided = len(self.messages) - len(head) - len(tail)
        if elided <= 0:
            return
        notice = self.model.format_message(
            role="user",
            content=(
                f"<system-reminder>{elided} earlier messages (older commands and "
                "their outputs) were elided to stay within the context window. The "
                "system prompt, the security advisory, and the most recent activity "
                "are preserved. Continue from here.</system-reminder>"
            ),
        )
        self.messages = head + [notice] + tail
