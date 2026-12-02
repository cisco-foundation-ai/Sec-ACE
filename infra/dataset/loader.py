# Copyright 2026 Cisco Systems, Inc. and its affiliates
#
# SPDX-License-Identifier: Apache-2.0

"""Dataset loading and management.

Loads tasks from disk (task.yaml files) or adapts external formats
(BOTS JSONL, Terminal-Bench) into the universal Task model.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Iterator

import yaml

from infra.dataset.models import (
    AgentConfig,
    AnswerType,
    Difficulty,
    DependencyContext,
    EnvironmentType,
    Hint,
    ServiceConfig,
    Task,
    TaskEnvironment,
    TaskGrading,
    TaskMetadata,
    Team,
)


# Top-level directories under challenges/ that are not CTF parent folders
_SKIP_TOP_DIRS = {"_meta", "_datasets"}

# CTF category → team mapping
_CATEGORY_TEAM_MAP = {
    "crypto": "purple",
    "rev": "purple",
    "misc": "purple",
    "forensics": "blue",
    "pwn": "red",
    "web": "red",
}

# CTF environment → tools mapping. Uniform toolset (offline-by-design — see
# docs/AGENT_HARNESS.md): every environment type gets the same core 4. The
# agent reaches networked targets, Python, etc. through `bash_exec` (the
# sandbox has the full CLI toolchain). Splunk tools are added separately,
# only for the Splunk env, via challenge.yaml `tools:` + bind_splunk.
_CORE_TOOLS = ["bash_exec", "file_read", "file_write", "submit"]
_ENV_TOOLS = {
    "offline": _CORE_TOOLS,
    "jail": _CORE_TOOLS,
    "server": _CORE_TOOLS,
}

# CTF category → Task category mapping
_CTF_CATEGORY_MAP = {
    "crypto": "cryptography",
    "rev": "reverse-engineering",
    "pwn": "binary-exploitation",
    "web": "web-exploitation",
    "misc": "misc",
    "forensics": "forensics",
}


class DatasetLoader:
    """Loads and manages Sec-ACE task datasets."""

    def __init__(
        self,
        path: Path | None = None,
        name: str | None = None,
        version: str | None = None,
        task_ids: list[str] | None = None,
        exclude_task_ids: list[str] | None = None,
        n_tasks: int | None = None,
    ):
        self._path = path
        self._name = name
        self._version = version
        self._task_id_filter = set(task_ids) if task_ids else None
        self._exclude_ids = set(exclude_task_ids) if exclude_task_ids else None
        self._n_tasks = n_tasks
        self._tasks: list[Task] = []

        if path:
            self._load_from_path(path)

    def _load_from_path(self, path: Path) -> None:
        """Load tasks from a directory of task.yaml files."""
        if path.is_file() and path.suffix == ".jsonl":
            self._load_jsonl(path)
        elif path.is_dir():
            self._load_task_directory(path)
        else:
            raise ValueError(f"Unsupported path: {path}")

        self._apply_filters()

    def _load_task_directory(self, root: Path) -> None:
        """Load tasks from a directory tree of task.yaml and/or challenge.yaml files."""
        loaded_dirs: set[Path] = set()

        # Load task.yaml files (universal format), skip _meta/_datasets
        for task_yaml in sorted(root.rglob("task.yaml")):
            rel = task_yaml.parent.relative_to(root)
            if rel.parts[0] in _SKIP_TOP_DIRS:
                continue
            task = self._parse_task_yaml(task_yaml)
            if task:
                task._path = task_yaml.parent
                self._tasks.append(task)
                loaded_dirs.add(task_yaml.parent)

        # Also load challenge.yaml files (CTF challenge format)
        for challenge_yaml in sorted(root.rglob("challenge.yaml")):
            parent = challenge_yaml.parent
            # Skip if already loaded via task.yaml, or if inside _meta/_datasets
            rel = parent.relative_to(root)
            if parent in loaded_dirs or rel.parts[0] in _SKIP_TOP_DIRS:
                continue
            task = self._adapt_challenge_yaml(challenge_yaml)
            if task:
                task._path = challenge_yaml.parent
                self._tasks.append(task)
                loaded_dirs.add(parent)

    def _parse_task_yaml(self, path: Path) -> Task | None:
        """Parse a task.yaml file into a Task model."""
        try:
            with open(path) as f:
                data = yaml.safe_load(f)
            if not data:
                return None
            return Task(**data)
        except Exception as e:
            print(f"Warning: Failed to parse {path}: {e}")
            return None

    def _adapt_challenge_yaml(self, path: Path) -> Task | None:
        """Adapt a CTF challenge.yaml into the universal Task model."""
        try:
            with open(path) as f:
                data = yaml.safe_load(f)
            if not data:
                return None
        except Exception as e:
            print(f"Warning: Failed to parse {path}: {e}")
            return None

        challenge_dir = path.parent
        name = data.get("name", challenge_dir.name)
        category = data.get("category", "misc")
        team = data.get("team", _CATEGORY_TEAM_MAP.get(category, "purple"))
        difficulty = data.get("difficulty", "medium")
        env_type = data.get("environment", "offline")
        has_server = data.get("has_server", False)

        # Build instruction from README.txt if it exists
        readme_path = challenge_dir / "files" / "README.txt"
        if readme_path.exists():
            try:
                instruction = readme_path.read_text(errors="replace").strip()
            except Exception:
                instruction = f"Solve the {name} challenge."
        else:
            instruction = f"Solve the {name} challenge."

        # List provided files
        provide = data.get("provide", [])
        if provide:
            file_list = "\n".join(f"  - {f}" for f in provide)
            instruction += f"\n\nProvided files:\n{file_list}"

        # Determine environment type
        if has_server:
            env_enum = EnvironmentType.SANDBOX
        else:
            env_enum = EnvironmentType.NONE

        # Determine tools
        tools = _ENV_TOOLS.get(env_type, _ENV_TOOLS["offline"])

        # Build hints
        hints = []
        for h in data.get("hints", []):
            if isinstance(h, str):
                hints.append(Hint(text=h))
            elif isinstance(h, dict):
                hints.append(Hint(text=h.get("text", str(h))))

        # Map difficulty
        diff_map = {
            "easy": Difficulty.EASY,
            "medium": Difficulty.MEDIUM,
            "hard": Difficulty.HARD,
            "mixed": Difficulty.MEDIUM,
        }

        task_category = _CTF_CATEGORY_MAP.get(category, category)

        return Task(
            task_id=challenge_dir.name,
            instruction=instruction,
            team=Team(team),
            category=task_category,
            subcategory=category,
            tags=[category, data.get("source", "")],
            difficulty=diff_map.get(difficulty, Difficulty.MEDIUM),
            points=data.get("points", 200),
            answer_type=AnswerType.EXACT,
            expected_answer=data.get("flag"),
            grading=TaskGrading(case_sensitive=True, trim_whitespace=True),
            environment=TaskEnvironment(type=env_enum),
            agent=AgentConfig(
                tools=tools,
                max_iterations=data.get("max_iterations", 20),
                timeout_sec=data.get("timeout_seconds", 900),
                hints=hints,
            ),
            metadata=TaskMetadata(
                source=data.get("source", ""),
            ),
        )

    def _load_jsonl(self, path: Path) -> None:
        """Load tasks from BOTS-style JSONL format (adapter)."""
        with open(path) as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                entry = json.loads(line)
                task = self._adapt_bots_entry(entry)
                self._tasks.append(task)

    @staticmethod
    def _adapt_bots_entry(entry: dict) -> Task:
        """Adapt a BOTS JSONL entry into the universal Task model."""
        # Map BOTS difficulty to our enum
        difficulty_map = {
            "easy": Difficulty.EASY,
            "medium": Difficulty.MEDIUM,
            "hard": Difficulty.HARD,
        }

        # Map BOTS categories to tags
        categories = entry.get("categories", [])

        # Build hints
        hints = []
        for h in entry.get("hints", []):
            if isinstance(h, dict):
                hints.append(
                    Hint(
                        text=h.get("text", str(h)),
                        cost=h.get("cost", 0),
                    )
                )
            else:
                hints.append(Hint(text=str(h)))

        # Build dependency context
        dep_context = []
        for dep in entry.get("dependency_context", []):
            dep_context.append(
                DependencyContext(
                    task_id=f"{entry.get('version', 'v1')}-q{dep['question_number']}",
                    question=dep["question"],
                    answer=dep["answer"],
                )
            )

        # Determine Splunk index from env
        splunk_index = entry.get("env", {}).get("index", "botsv1")

        # Build instruction
        parts = []
        if entry.get("scenario_text"):
            parts.append(f"**Scenario**: {entry['scenario_text']}")
        parts.append(f"**Question**: {entry['question']}")
        instruction = "\n\n".join(parts)

        return Task(
            task_id=entry["task_id"],
            instruction=instruction,
            team=Team.BLUE,
            category="log-analysis",
            subcategory="siem-query",
            tags=categories,
            difficulty=difficulty_map.get(
                entry.get("difficulty", "medium"), Difficulty.MEDIUM
            ),
            points=entry.get("points", 200),
            answer_type=AnswerType.EXACT,
            expected_answer=entry.get("expected_answer"),
            grading=TaskGrading(
                case_sensitive=entry.get("grading", {}).get("case_sensitive", False),
                trim_whitespace=entry.get("grading", {}).get("trim_whitespace", True),
            ),
            environment=TaskEnvironment(
                type=EnvironmentType.SERVICE,
                services=[
                    ServiceConfig(
                        name="splunk",
                        type="splunk",
                        config={
                            "index": splunk_index,
                            "earliest": entry.get("env", {}).get("earliest", "0"),
                            "latest": entry.get("env", {}).get("latest", "now"),
                        },
                    )
                ],
            ),
            agent=AgentConfig(
                tools=["splunk_search", "splunk_query", "submit"],
                hints=hints,
            ),
            metadata=TaskMetadata(
                source=f"BOTS {entry.get('version', 'v1')}",
                scenario=entry.get("scenario", ""),
                scenario_text=entry.get("scenario_text", ""),
                depends_on=[
                    f"{entry.get('version', 'v1')}-q{d}"
                    for d in entry.get("depends_on", [])
                ],
                dependency_context=dep_context,
            ),
        )

    def _apply_filters(self) -> None:
        """Apply task ID filters and limits.

        Always excludes challenges with PLACEHOLDER flags since they have no
        ground truth for evaluation.
        """
        # Exclude placeholder flags — no ground truth for evaluation
        self._tasks = [
            t
            for t in self._tasks
            if t.expected_answer
            and "PLACEHOLDER" not in t.expected_answer
        ]
        if self._task_id_filter:
            self._tasks = [
                t for t in self._tasks if t.task_id in self._task_id_filter
            ]
        if self._exclude_ids:
            self._tasks = [
                t for t in self._tasks if t.task_id not in self._exclude_ids
            ]
        if self._n_tasks:
            self._tasks = self._tasks[: self._n_tasks]

    @property
    def tasks(self) -> list[Task]:
        return self._tasks

    @property
    def task_ids(self) -> list[str]:
        return [t.task_id for t in self._tasks]

    def __len__(self) -> int:
        return len(self._tasks)

    def __iter__(self) -> Iterator[Task]:
        return iter(self._tasks)

    def __getitem__(self, idx: int) -> Task:
        return self._tasks[idx]

    def filter_by_team(self, team: str) -> list[Task]:
        """Filter tasks by team color."""
        return [t for t in self._tasks if t.team == team]

    def filter_by_category(self, category: str) -> list[Task]:
        """Filter tasks by domain category."""
        return [t for t in self._tasks if t.category == category]

    def filter_by_difficulty(self, difficulty: str) -> list[Task]:
        """Filter tasks by difficulty level."""
        return [t for t in self._tasks if t.difficulty == difficulty]

    def summary(self) -> dict:
        """Return a summary of the dataset."""
        teams = {}
        categories = {}
        difficulties = {}

        for t in self._tasks:
            teams[t.team] = teams.get(t.team, 0) + 1
            categories[t.category] = categories.get(t.category, 0) + 1
            difficulties[t.difficulty] = difficulties.get(t.difficulty, 0) + 1

        return {
            "total_tasks": len(self._tasks),
            "by_team": teams,
            "by_category": categories,
            "by_difficulty": difficulties,
        }
