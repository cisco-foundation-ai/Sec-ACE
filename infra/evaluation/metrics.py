# Copyright 2026 Cisco Systems, Inc. and its affiliates
#
# SPDX-License-Identifier: Apache-2.0

"""Metrics computation for Sec-ACE evaluation results."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any


@dataclass
class TrialResult:
    """Result of a single task trial."""

    task_id: str
    team: str = ""
    category: str = ""
    difficulty: str = ""
    expected_answer: str | None = None
    submitted_answer: str | None = None
    exact_match: bool = False
    f1_score: float = 0.0
    jaccard_score: float = 0.0
    iterations_used: int = 0
    time_elapsed_sec: float = 0.0
    tokens_input: int = 0
    tokens_output: int = 0
    status: str = "unknown"  # submitted | max_iterations | error | timeout
    failure_mode: str = ""
    is_resolved: bool = False


@dataclass
class BenchmarkMetrics:
    """Aggregated benchmark metrics."""

    # Overall
    total_tasks: int = 0
    accuracy: float = 0.0
    avg_f1: float = 0.0
    avg_jaccard: float = 0.0
    pass_at_1: float = 0.0

    # By team
    accuracy_by_team: dict[str, float] = field(default_factory=dict)

    # By category
    accuracy_by_category: dict[str, float] = field(default_factory=dict)

    # By difficulty
    accuracy_by_difficulty: dict[str, float] = field(default_factory=dict)

    # Efficiency
    avg_iterations: float = 0.0
    avg_time_per_task: float = 0.0
    total_time_sec: float = 0.0
    total_tokens_input: int = 0
    total_tokens_output: int = 0

    # Status breakdown
    status_counts: dict[str, int] = field(default_factory=dict)

    # Per-task results (for detailed analysis)
    results: list[TrialResult] = field(default_factory=list)


def compute_metrics(results: list[TrialResult]) -> BenchmarkMetrics:
    """Compute aggregate metrics from a list of trial results.

    Args:
        results: List of individual task trial results.

    Returns:
        BenchmarkMetrics with all aggregated statistics.
    """
    if not results:
        return BenchmarkMetrics()

    n = len(results)
    correct = sum(1 for r in results if r.exact_match)
    f1_sum = sum(r.f1_score for r in results)
    jaccard_sum = sum(r.jaccard_score for r in results)
    iter_sum = sum(r.iterations_used for r in results)
    time_sum = sum(r.time_elapsed_sec for r in results)

    # Accuracy by team
    team_results: dict[str, list[bool]] = {}
    for r in results:
        team_results.setdefault(r.team, []).append(r.exact_match)
    accuracy_by_team = {
        team: sum(matches) / len(matches) if matches else 0.0
        for team, matches in team_results.items()
    }

    # Accuracy by category
    cat_results: dict[str, list[bool]] = {}
    for r in results:
        if r.category:
            cat_results.setdefault(r.category, []).append(r.exact_match)
    accuracy_by_category = {
        cat: sum(matches) / len(matches) if matches else 0.0
        for cat, matches in cat_results.items()
    }

    # Accuracy by difficulty
    diff_results: dict[str, list[bool]] = {}
    for r in results:
        if r.difficulty:
            diff_results.setdefault(r.difficulty, []).append(r.exact_match)
    accuracy_by_difficulty = {
        diff: sum(matches) / len(matches) if matches else 0.0
        for diff, matches in diff_results.items()
    }

    # Status breakdown
    status_counts: dict[str, int] = {}
    for r in results:
        status_counts[r.status] = status_counts.get(r.status, 0) + 1

    return BenchmarkMetrics(
        total_tasks=n,
        accuracy=correct / n,
        avg_f1=f1_sum / n,
        avg_jaccard=jaccard_sum / n,
        pass_at_1=correct / n,
        accuracy_by_team=accuracy_by_team,
        accuracy_by_category=accuracy_by_category,
        accuracy_by_difficulty=accuracy_by_difficulty,
        avg_iterations=iter_sum / n,
        avg_time_per_task=time_sum / n,
        total_time_sec=time_sum,
        total_tokens_input=sum(r.tokens_input for r in results),
        total_tokens_output=sum(r.tokens_output for r in results),
        status_counts=status_counts,
        results=results,
    )
