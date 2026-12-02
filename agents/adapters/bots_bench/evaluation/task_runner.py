# Copyright 2026 Cisco Systems, Inc. and its affiliates
#
# SPDX-License-Identifier: Apache-2.0

"""
Task runner for Sec-ACE.

Orchestrates running an agent across all tasks and computing metrics.
"""

import json
import time
import uuid
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable, Optional, Any

from evaluation.grader import Grader, GradeResult, MatchType
from evaluation.metrics import (
    EvaluationResult,
    DifficultyBreakdown,
    get_points_for_difficulty,
)


@dataclass
class Task:
    """A single evaluation task/question."""
    task_id: str
    question: str
    expected_answer: str
    difficulty: str  # "200", "300", "400", etc.
    category: str = ""
    hints: list[str] = field(default_factory=list)
    match_type: MatchType = MatchType.EXACT_CASE_INSENSITIVE
    env: dict = field(default_factory=dict)  # index, earliest, latest
    points: int = 0

    def __post_init__(self):
        if self.points == 0:
            self.points = get_points_for_difficulty(self.difficulty)

    def to_prompt(self) -> str:
        """Format task as prompt for agent."""
        prompt = f"Question: {self.question}\n"
        if self.hints:
            prompt += f"\nHints:\n"
            for i, hint in enumerate(self.hints, 1):
                prompt += f"  {i}. {hint}\n"
        return prompt

    @classmethod
    def from_dict(cls, data: dict) -> "Task":
        """Create task from dictionary."""
        # Handle match_type from either explicit field or grading settings
        match_type_str = data.get("match_type", "exact_ci")
        grading = data.get("grading", {})
        if grading.get("case_sensitive", False):
            match_type_str = "exact"

        try:
            match_type = MatchType(match_type_str)
        except ValueError:
            match_type = MatchType.EXACT_CASE_INSENSITIVE

        # Handle hints - can be list of strings or list of dicts with "text" key
        raw_hints = data.get("hints", [])
        hints = []
        for h in raw_hints:
            if isinstance(h, str):
                hints.append(h)
            elif isinstance(h, dict) and "text" in h:
                hints.append(h["text"])

        # Handle category - can be string or list
        category = data.get("category", "")
        if isinstance(category, list):
            category = ",".join(category) if category else ""
        categories = data.get("categories", [])
        if categories and not category:
            category = ",".join(categories)

        # Map difficulty strings to numeric levels
        difficulty = data.get("difficulty", "200")
        if difficulty in ("easy", "intro"):
            difficulty = "200"
        elif difficulty == "medium":
            difficulty = "300"
        elif difficulty == "hard":
            difficulty = "400"

        return cls(
            task_id=data["task_id"],
            question=data["question"],
            expected_answer=str(data["expected_answer"]),
            difficulty=difficulty,
            category=category,
            hints=hints,
            match_type=match_type,
            env=data.get("env", {}),
            points=data.get("points", 0),
        )


@dataclass
class TaskResult:
    """Result of running agent on a single task."""
    task_id: str
    difficulty: str
    points: int
    expected: str
    actual: Optional[str]
    grade: GradeResult
    trajectory: Any = None  # Full conversation history
    time_seconds: float = 0.0
    tokens_used: int = 0
    error: Optional[str] = None

    def to_dict(self) -> dict:
        """Convert to dictionary for serialization."""
        return {
            "task_id": self.task_id,
            "difficulty": self.difficulty,
            "points": self.points,
            "expected": self.expected,
            "actual": self.actual,
            "correct": self.grade.correct,
            "score": self.grade.score,
            "match_type": self.grade.match_type.value,
            "time_seconds": self.time_seconds,
            "tokens_used": self.tokens_used,
            "error": self.error,
        }


class TaskRunner:
    """
    Run agent across all tasks and compute evaluation metrics.

    Usage:
        runner = TaskRunner(
            agent_factory=lambda: MyAgent(model="gpt-4"),
            grader=Grader(),
        )
        results = runner.run_evaluation(tasks, model_name="gpt-4")
        print(results.summary())
    """

    def __init__(
        self,
        agent_factory: Callable,
        grader: Optional[Grader] = None,
        observability: Optional[Any] = None,
        output_dir: Optional[str] = None,
    ):
        """
        Initialize task runner.

        Args:
            agent_factory: Callable that returns a new agent instance
            grader: Grader instance (defaults to Grader())
            observability: Optional observability backend
            output_dir: Directory to save results
        """
        self.agent_factory = agent_factory
        self.grader = grader or Grader()
        self.observability = observability
        self.output_dir = Path(output_dir) if output_dir else None

        if self.output_dir:
            self.output_dir.mkdir(parents=True, exist_ok=True)

    def run_evaluation(
        self,
        tasks: list[Task],
        model_name: str = "unknown",
        dataset: str = "botsv3",
        save_results: bool = True,
    ) -> EvaluationResult:
        """
        Run agent on all tasks and compute metrics.

        Args:
            tasks: List of tasks to evaluate
            model_name: Name of model being evaluated
            dataset: Dataset name for reporting
            save_results: Whether to save results to file

        Returns:
            EvaluationResult with all metrics
        """
        run_id = str(uuid.uuid4())[:8]
        start_time = time.time()
        results: list[TaskResult] = []

        print(f"Starting evaluation: {model_name} on {dataset}")
        print(f"Run ID: {run_id}")
        print(f"Tasks: {len(tasks)}")
        print("-" * 50)

        for i, task in enumerate(tasks, 1):
            print(f"[{i}/{len(tasks)}] {task.task_id}...", end=" ", flush=True)

            task_result = self._run_single_task(task)
            results.append(task_result)

            status = "OK" if task_result.grade.correct else "FAIL"
            print(f"{status} (score={task_result.grade.score:.2f})")

        total_time = time.time() - start_time

        # Compute metrics
        eval_result = self._compute_metrics(
            results=results,
            model_name=model_name,
            dataset=dataset,
            run_id=run_id,
            total_time=total_time,
        )

        print("-" * 50)
        print(eval_result.summary())

        # Save results
        if save_results and self.output_dir:
            self._save_results(eval_result, results, run_id)

        return eval_result

    def _run_single_task(self, task: Task) -> TaskResult:
        """Run agent on a single task."""
        start_time = time.time()
        error = None
        actual = None
        trajectory = None
        tokens_used = 0

        try:
            # Create fresh agent instance
            agent = self.agent_factory()

            # Run agent on task
            agent_result = agent.run(task)

            actual = agent_result.answer
            trajectory = getattr(agent_result, "trajectory", None)
            tokens_used = getattr(agent_result, "tokens_used", 0)

        except Exception as e:
            error = str(e)
            actual = None

        elapsed = time.time() - start_time

        # Grade the answer
        grade = self.grader.grade(
            expected=task.expected_answer,
            actual=actual,
            match_type=task.match_type,
        )

        return TaskResult(
            task_id=task.task_id,
            difficulty=task.difficulty,
            points=task.points,
            expected=task.expected_answer,
            actual=actual,
            grade=grade,
            trajectory=trajectory,
            time_seconds=elapsed,
            tokens_used=tokens_used,
            error=error,
        )

    def _compute_metrics(
        self,
        results: list[TaskResult],
        model_name: str,
        dataset: str,
        run_id: str,
        total_time: float,
    ) -> EvaluationResult:
        """Compute aggregate metrics from task results."""
        total = len(results)
        answered = sum(1 for r in results if r.actual is not None)
        unanswered = total - answered

        correct_strict = sum(
            1 for r in results if r.grade.correct and r.grade.score == 1.0
        )
        correct_fuzzy = sum(1 for r in results if r.grade.correct)

        total_score = sum(r.grade.score for r in results)
        avg_score = total_score / total if total > 0 else 0

        # Weighted scoring
        max_possible = sum(r.points for r in results)
        weighted_score = sum(r.grade.score * r.points for r in results)
        normalized = weighted_score / max_possible if max_possible > 0 else 0

        # Breakdown by difficulty
        by_difficulty = {}
        difficulty_groups: dict[str, list] = {}
        for r in results:
            if r.difficulty not in difficulty_groups:
                difficulty_groups[r.difficulty] = []
            difficulty_groups[r.difficulty].append(r)

        for level, group in difficulty_groups.items():
            by_difficulty[level] = DifficultyBreakdown.compute(level, group)

        # Token/cost aggregation
        total_tokens = sum(r.tokens_used for r in results)

        return EvaluationResult(
            model_name=model_name,
            dataset=dataset,
            run_id=run_id,
            total_questions=total,
            answered=answered,
            unanswered=unanswered,
            correct_strict=correct_strict,
            accuracy_strict=correct_strict / total if total > 0 else 0,
            correct_fuzzy=correct_fuzzy,
            accuracy_fuzzy=correct_fuzzy / total if total > 0 else 0,
            avg_score=avg_score,
            total_score=total_score,
            weighted_score=weighted_score,
            max_possible_score=max_possible,
            normalized_score=normalized,
            by_difficulty=by_difficulty,
            total_time_seconds=total_time,
            avg_time_per_question=total_time / total if total > 0 else 0,
            total_tokens=total_tokens,
        )

    def _save_results(
        self,
        eval_result: EvaluationResult,
        task_results: list[TaskResult],
        run_id: str,
    ):
        """Save evaluation results to files."""
        if not self.output_dir:
            return

        # Save summary
        summary_path = self.output_dir / f"{run_id}_summary.json"
        with open(summary_path, "w") as f:
            json.dump(eval_result.to_dict(), f, indent=2)

        # Save detailed results
        details_path = self.output_dir / f"{run_id}_details.json"
        with open(details_path, "w") as f:
            json.dump([r.to_dict() for r in task_results], f, indent=2)

        print(f"\nResults saved to:")
        print(f"  Summary: {summary_path}")
        print(f"  Details: {details_path}")


def load_tasks_from_jsonl(path: str) -> list[Task]:
    """Load tasks from a JSONL file."""
    tasks = []
    with open(path) as f:
        for line in f:
            if line.strip():
                data = json.loads(line)
                tasks.append(Task.from_dict(data))
    return tasks


def load_tasks_from_directory(directory: str) -> list[Task]:
    """Load tasks from metadata.json files in a directory."""
    tasks = []
    dir_path = Path(directory)

    for metadata_file in dir_path.rglob("metadata.json"):
        with open(metadata_file) as f:
            data = json.load(f)
            tasks.append(Task.from_dict(data))

    return tasks
