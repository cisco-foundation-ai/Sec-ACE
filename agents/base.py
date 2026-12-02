# Copyright 2026 Cisco Systems, Inc. and its affiliates
#
# SPDX-License-Identifier: Apache-2.0

"""Base agent interface — the contract between benchmark and agent.

Any agent that wants to be evaluated on Sec-ACE must implement this ABC.
The benchmark never imports agent internals; it only calls these methods.

Usage (for agent implementers)::

    from agents.base import BaseAgent, AgentResult

    class MyAgent(BaseAgent):
        def name(self) -> str:
            return "my-agent"

        def perform_task(self, ctx: TaskContext) -> AgentResult:
            # Your agent logic here
            ...

Usage (for benchmark/harness)::

    agent: BaseAgent = load_agent(agent_type, model_name)
    result = agent.perform_task(ctx)
"""

from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any


@dataclass
class TaskContext:
    """Everything the agent needs to solve a task.

    Provided by the harness — the agent should NOT need to import
    anything from infra internals.
    """

    # What to solve
    task_id: str
    instruction: str
    team: str  # "blue" | "red" | "purple"
    category: str
    difficulty: str

    # How to interact
    tools: list[dict[str, Any]]  # OpenAI function-calling schemas
    tool_handler: Any  # Callable: (tool_name, **kwargs) -> str

    # Environment context (benchmark-provided, describes what's available)
    environment_prompt: str = ""
    # e.g. "## Environment: Splunk SIEM\nYou have access to a Splunk
    #        instance with index=botsv3..."
    # The agent can prepend this to its system prompt, inject as a
    # message, or use however it sees fit.

    # Environment info (structured)
    sandbox_session: Any | None = None  # SandboxSession (if applicable)
    service_endpoints: dict[str, str] = field(default_factory=dict)
    # e.g. {"splunk": "https://splunk:8089", "dvwa": "http://dvwa:8080"}

    # Hints (optional, injected by harness based on config)
    hints: list[str] = field(default_factory=list)
    dependency_context: list[dict] = field(default_factory=list)

    # Limits
    max_iterations: int = 20
    timeout_sec: float = 900.0

    # Logging
    logging_dir: Path | None = None


@dataclass
class AgentResult:
    """What the agent returns after attempting a task."""

    answer: str | None = None  # The submitted answer (None = gave up)

    # Trajectory for analysis
    trajectory: list[dict[str, Any]] = field(default_factory=list)
    # Each entry: {"role": "agent"|"tool", "content": "...", "tool_name": "...", "timestamp": ...}

    # Metrics
    iterations_used: int = 0
    tokens_input: int = 0
    tokens_output: int = 0
    time_elapsed_sec: float = 0.0

    # Status
    status: str = "completed"  # completed | timeout | error | gave_up
    error_message: str | None = None


class BaseAgent(ABC):
    """Abstract base class for Sec-ACE agents.

    The benchmark harness calls ``perform_task()`` with a ``TaskContext``
    and expects an ``AgentResult`` back.  Everything else — prompts,
    reasoning strategy, compaction, model choice — is the agent's business.
    """

    @abstractmethod
    def name(self) -> str:
        """Return agent name (for logging and result tracking)."""
        ...

    @abstractmethod
    def perform_task(self, ctx: TaskContext) -> AgentResult:
        """Execute a single task and return the result.

        Args:
            ctx: Everything needed to solve the task (instruction, tools,
                 environment, limits).

        Returns:
            AgentResult with the answer, trajectory, and metrics.
        """
        ...

    def setup(self) -> None:
        """Optional: called once before a batch of tasks.

        Use for model warmup, connection pooling, etc.
        """

    def teardown(self) -> None:
        """Optional: called once after a batch of tasks.

        Use for cleanup, final cost reporting, etc.
        """
