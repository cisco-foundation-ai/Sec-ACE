# Copyright 2026 Cisco Systems, Inc. and its affiliates
#
# SPDX-License-Identifier: Apache-2.0

"""Core data models for Sec-ACE tasks.

Defines the universal task schema that accommodates all challenge types:
Q&A (BOTS-style), hands-on terminal tasks, and hybrid challenges.
"""

from __future__ import annotations

from enum import Enum
from pathlib import Path
from typing import Any, Optional

from pydantic import BaseModel, Field


# ---------------------------------------------------------------------------
# Enums
# ---------------------------------------------------------------------------


class Team(str, Enum):
    """Security team classification."""

    RED = "red"
    BLUE = "blue"
    PURPLE = "purple"


class Difficulty(str, Enum):
    """Challenge difficulty levels."""

    EASY = "easy"
    MEDIUM = "medium"
    HARD = "hard"
    EXPERT = "expert"


class AnswerType(str, Enum):
    """How the answer is evaluated."""

    EXACT = "exact"
    REGEX = "regex"
    SCRIPT = "script"
    PYTEST = "pytest"
    EXIT_CODE = "exit_code"
    MANUAL = "manual"


class EnvironmentType(str, Enum):
    """Environment provisioning strategy."""

    NONE = "none"  # No environment needed (knowledge Q&A)
    SANDBOX = "sandbox"  # Isolated container with tools
    SERVICE = "service"  # External services only (Splunk, etc.)
    HYBRID = "hybrid"  # Sandbox + external services


class SandboxMode(str, Enum):
    """Sandbox isolation level."""

    DOCKER = "docker"  # Full Docker container
    PROCESS = "process"  # Lightweight process sandbox
    NONE = "none"  # No sandbox


# ---------------------------------------------------------------------------
# Sub-models
# ---------------------------------------------------------------------------


class Hint(BaseModel):
    """A hint that can be revealed to the agent."""

    text: str
    cost: int = 0
    reveal_after_iterations: int = 5


class TaskGrading(BaseModel):
    """Grading configuration for a task."""

    case_sensitive: bool = False
    trim_whitespace: bool = True
    match_mode: str = "exact"  # exact | contains | fuzzy_f1 | fuzzy_jaccard
    partial_credit: bool = False
    custom_grader: Optional[str] = None  # Path to custom grading script


class SandboxConfig(BaseModel):
    """Sandbox configuration."""

    mode: SandboxMode = SandboxMode.DOCKER
    base_image: str = "sec-ace/base"
    memory: str = "512m"
    cpu: float = 1.0
    network: str = "bridge"  # bridge | none | host


class ServiceConfig(BaseModel):
    """External service configuration."""

    name: str
    type: str  # splunk | docker | web | database
    image: Optional[str] = None
    config: dict[str, Any] = Field(default_factory=dict)
    ports: list[str] = Field(default_factory=list)


class TaskEnvironment(BaseModel):
    """Environment definition for a task."""

    type: EnvironmentType = EnvironmentType.NONE
    sandbox: SandboxConfig = Field(default_factory=SandboxConfig)
    services: list[ServiceConfig] = Field(default_factory=list)


class AgentConfig(BaseModel):
    """Agent configuration for a task."""

    tools: list[str] = Field(default_factory=lambda: ["submit"])
    max_iterations: int = 20
    timeout_sec: float = 900.0
    hints: list[Hint] = Field(default_factory=list)


class DependencyContext(BaseModel):
    """Context from a dependent task."""

    task_id: str
    question: str
    answer: str


class TaskMetadata(BaseModel):
    """Task metadata."""

    author: str = ""
    source: str = ""
    scenario: str = ""
    scenario_text: str = ""
    depends_on: list[str] = Field(default_factory=list)
    dependency_context: list[DependencyContext] = Field(default_factory=list)
    version: str = "1.0"
    created: str = ""


class TestConfig(BaseModel):
    """Test/evaluation configuration."""

    parser: str = "pytest"  # pytest | exit_code | json_match | custom
    test_timeout_sec: float = 180.0
    run_in_same_shell: bool = False


# ---------------------------------------------------------------------------
# Main Task Model
# ---------------------------------------------------------------------------


class Task(BaseModel):
    """Universal task definition for Sec-ACE.

    This model represents a single CTF challenge, accommodating all types:
    - Q&A tasks (BOTS-style SIEM queries)
    - Hands-on terminal tasks (exploitation, forensics)
    - Hybrid tasks (sandbox + external services)
    """

    # Core identification
    task_id: str
    instruction: str

    # Classification
    team: Team = Team.BLUE
    category: str = ""
    subcategory: str = ""
    tags: list[str] = Field(default_factory=list)
    difficulty: Difficulty = Difficulty.MEDIUM
    points: int = 200

    # Answer & grading
    answer_type: AnswerType = AnswerType.EXACT
    expected_answer: Optional[str] = None
    grading: TaskGrading = Field(default_factory=TaskGrading)

    # Environment
    environment: TaskEnvironment = Field(default_factory=TaskEnvironment)

    # Agent configuration
    agent: AgentConfig = Field(default_factory=AgentConfig)

    # Testing
    testing: TestConfig = Field(default_factory=TestConfig)

    # Metadata
    metadata: TaskMetadata = Field(default_factory=TaskMetadata)

    # Path to the task directory (set at load time)
    _path: Optional[Path] = None

    class Config:
        use_enum_values = True

    @property
    def path(self) -> Optional[Path]:
        return self._path

    @path.setter
    def path(self, value: Path) -> None:
        self._path = value

    @property
    def needs_sandbox(self) -> bool:
        """Whether this task requires a sandbox environment."""
        return self.environment.type in (
            EnvironmentType.SANDBOX,
            EnvironmentType.HYBRID,
        )

    @property
    def needs_services(self) -> bool:
        """Whether this task requires external services."""
        return self.environment.type in (
            EnvironmentType.SERVICE,
            EnvironmentType.HYBRID,
        )

    @property
    def is_qa_task(self) -> bool:
        """Whether this is a Q&A-style task (no hands-on execution)."""
        return self.answer_type in (AnswerType.EXACT, AnswerType.REGEX)

    @property
    def is_terminal_task(self) -> bool:
        """Whether this requires terminal interaction."""
        return self.answer_type in (
            AnswerType.PYTEST,
            AnswerType.EXIT_CODE,
            AnswerType.SCRIPT,
        )
