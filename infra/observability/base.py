# Copyright 2026 Cisco Systems, Inc. and its affiliates
#
# SPDX-License-Identifier: Apache-2.0

"""
Base observability interface.

Defines abstract backend that can be implemented for different
logging services (local files, LangSmith, W&B, etc.).
"""

import time
from abc import ABC, abstractmethod
from dataclasses import dataclass, field, asdict
from typing import Any, Optional


@dataclass
class TraceEvent:
    """
    Single event in an agent trace.

    Events capture LLM calls, tool executions, observations, and errors.
    """
    event_type: str  # "llm_call", "tool_call", "observation", "error", "submit"
    timestamp: float = field(default_factory=time.time)
    data: dict = field(default_factory=dict)

    # Optional fields for specific event types
    duration_ms: Optional[float] = None
    tokens: Optional[int] = None
    error: Optional[str] = None

    def to_dict(self) -> dict:
        """Convert to dictionary for serialization."""
        result = asdict(self)
        # Remove None values
        return {k: v for k, v in result.items() if v is not None}

    @classmethod
    def llm_call(
        cls,
        messages: list[dict],
        response: str,
        model: str,
        tokens: int = 0,
        duration_ms: float = 0,
    ) -> "TraceEvent":
        """Create an LLM call event."""
        return cls(
            event_type="llm_call",
            data={
                "model": model,
                "messages": messages,
                "response": response,
            },
            tokens=tokens,
            duration_ms=duration_ms,
        )

    @classmethod
    def tool_call(
        cls,
        tool_name: str,
        args: dict,
        result: Any,
        duration_ms: float = 0,
    ) -> "TraceEvent":
        """Create a tool call event."""
        return cls(
            event_type="tool_call",
            data={
                "tool": tool_name,
                "args": args,
                "result": str(result)[:1000],  # Truncate large results
            },
            duration_ms=duration_ms,
        )

    @classmethod
    def observation(cls, content: str) -> "TraceEvent":
        """Create an observation event."""
        return cls(
            event_type="observation",
            data={"content": content[:5000]},  # Truncate
        )

    @classmethod
    def error_event(cls, error: str, context: dict = None) -> "TraceEvent":
        """Create an error event."""
        return cls(
            event_type="error",
            error=error,
            data=context or {},
        )

    @classmethod
    def submit(cls, answer: str) -> "TraceEvent":
        """Create a submission event."""
        return cls(
            event_type="submit",
            data={"answer": answer},
        )


class ObservabilityBackend(ABC):
    """
    Abstract base class for observability backends.

    Implementations can log to local files, LangSmith, W&B, etc.
    All methods should be non-blocking to avoid slowing the agent.
    """

    @abstractmethod
    def start_run(self, run_id: str, metadata: dict) -> None:
        """
        Start a new agent run.

        Args:
            run_id: Unique identifier for this run
            metadata: Run metadata (task_id, model, etc.)
        """
        pass

    @abstractmethod
    def log_event(self, run_id: str, event: TraceEvent) -> None:
        """
        Log a single event.

        Args:
            run_id: Run identifier
            event: Event to log
        """
        pass

    @abstractmethod
    def end_run(self, run_id: str, result: dict) -> None:
        """
        End a run with final result.

        Args:
            run_id: Run identifier
            result: Final result (answer, grade, etc.)
        """
        pass

    def log_llm_call(
        self,
        run_id: str,
        messages: list[dict],
        response: str,
        model: str,
        tokens: int = 0,
        duration_ms: float = 0,
    ) -> None:
        """Convenience method to log LLM call."""
        self.log_event(
            run_id,
            TraceEvent.llm_call(messages, response, model, tokens, duration_ms),
        )

    def log_tool_call(
        self,
        run_id: str,
        tool_name: str,
        args: dict,
        result: Any,
        duration_ms: float = 0,
    ) -> None:
        """Convenience method to log tool call."""
        self.log_event(
            run_id,
            TraceEvent.tool_call(tool_name, args, result, duration_ms),
        )

    def log_error(self, run_id: str, error: str, context: dict = None) -> None:
        """Convenience method to log error."""
        self.log_event(run_id, TraceEvent.error_event(error, context))


class NoOpBackend(ObservabilityBackend):
    """Backend that does nothing - useful for testing or when logging disabled."""

    def start_run(self, run_id: str, metadata: dict) -> None:
        pass

    def log_event(self, run_id: str, event: TraceEvent) -> None:
        pass

    def end_run(self, run_id: str, result: dict) -> None:
        pass
