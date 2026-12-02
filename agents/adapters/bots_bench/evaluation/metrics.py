# Copyright 2026 Cisco Systems, Inc. and its affiliates
#
# SPDX-License-Identifier: Apache-2.0

"""
Evaluation metrics for Sec-ACE.

Computes aggregate metrics across all questions:
- Accuracy (strict and fuzzy)
- Weighted scores by difficulty
- Breakdown by difficulty level
"""

from dataclasses import dataclass, field
from typing import Optional


@dataclass
class DifficultyBreakdown:
    """Metrics breakdown for a specific difficulty level."""
    level: str  # "200", "300", "400", "intro"
    total: int
    correct_strict: int
    correct_fuzzy: int
    accuracy_strict: float
    accuracy_fuzzy: float
    avg_score: float
    total_points: int
    earned_points: float

    @classmethod
    def compute(cls, level: str, results: list) -> "DifficultyBreakdown":
        """Compute breakdown from task results."""
        if not results:
            return cls(
                level=level,
                total=0,
                correct_strict=0,
                correct_fuzzy=0,
                accuracy_strict=0.0,
                accuracy_fuzzy=0.0,
                avg_score=0.0,
                total_points=0,
                earned_points=0.0,
            )

        total = len(results)
        correct_strict = sum(1 for r in results if r.grade.correct and r.grade.score == 1.0)
        correct_fuzzy = sum(1 for r in results if r.grade.correct)
        avg_score = sum(r.grade.score for r in results) / total
        total_points = sum(r.points for r in results)
        earned_points = sum(r.grade.score * r.points for r in results)

        return cls(
            level=level,
            total=total,
            correct_strict=correct_strict,
            correct_fuzzy=correct_fuzzy,
            accuracy_strict=correct_strict / total,
            accuracy_fuzzy=correct_fuzzy / total,
            avg_score=avg_score,
            total_points=total_points,
            earned_points=earned_points,
        )


@dataclass
class EvaluationResult:
    """
    Complete evaluation results for a benchmark run.

    Contains both aggregate metrics and per-difficulty breakdowns.
    """
    # Identification
    model_name: str
    dataset: str
    run_id: str

    # Counts
    total_questions: int
    answered: int
    unanswered: int

    # Strict accuracy (exact match only)
    correct_strict: int
    accuracy_strict: float

    # Fuzzy accuracy (score >= threshold)
    correct_fuzzy: int
    accuracy_fuzzy: float

    # Score-based metrics
    avg_score: float
    total_score: float

    # Weighted scoring
    weighted_score: float
    max_possible_score: float
    normalized_score: float  # weighted / max_possible

    # Breakdown by difficulty
    by_difficulty: dict[str, DifficultyBreakdown] = field(default_factory=dict)

    # Timing
    total_time_seconds: float = 0.0
    avg_time_per_question: float = 0.0

    # Cost tracking (optional)
    total_tokens: int = 0
    total_cost_usd: float = 0.0

    def to_dict(self) -> dict:
        """Convert to dictionary for serialization."""
        return {
            "model_name": self.model_name,
            "dataset": self.dataset,
            "run_id": self.run_id,
            "total_questions": self.total_questions,
            "answered": self.answered,
            "unanswered": self.unanswered,
            "correct_strict": self.correct_strict,
            "accuracy_strict": self.accuracy_strict,
            "correct_fuzzy": self.correct_fuzzy,
            "accuracy_fuzzy": self.accuracy_fuzzy,
            "avg_score": self.avg_score,
            "weighted_score": self.weighted_score,
            "max_possible_score": self.max_possible_score,
            "normalized_score": self.normalized_score,
            "by_difficulty": {
                k: {
                    "level": v.level,
                    "total": v.total,
                    "correct_strict": v.correct_strict,
                    "accuracy_strict": v.accuracy_strict,
                    "avg_score": v.avg_score,
                }
                for k, v in self.by_difficulty.items()
            },
            "total_time_seconds": self.total_time_seconds,
            "total_tokens": self.total_tokens,
            "total_cost_usd": self.total_cost_usd,
        }

    def to_leaderboard_entry(self) -> dict:
        """Format for leaderboard display."""
        return {
            "model": self.model_name,
            "accuracy": f"{self.accuracy_strict:.1%}",
            "accuracy_fuzzy": f"{self.accuracy_fuzzy:.1%}",
            "score": f"{self.normalized_score:.1%}",
            "solved": f"{self.correct_strict}/{self.total_questions}",
            "avg_score": f"{self.avg_score:.2f}",
        }

    def summary(self) -> str:
        """Human-readable summary."""
        lines = [
            f"=== Evaluation Results: {self.model_name} on {self.dataset} ===",
            f"",
            f"Questions: {self.total_questions} total, {self.answered} answered, {self.unanswered} unanswered",
            f"",
            f"Accuracy (strict):  {self.accuracy_strict:.1%} ({self.correct_strict}/{self.total_questions})",
            f"Accuracy (fuzzy):   {self.accuracy_fuzzy:.1%} ({self.correct_fuzzy}/{self.total_questions})",
            f"Average Score:      {self.avg_score:.3f}",
            f"",
            f"Weighted Score:     {self.weighted_score:.1f} / {self.max_possible_score:.1f}",
            f"Normalized Score:   {self.normalized_score:.1%}",
            f"",
            "By Difficulty:",
        ]

        for level, breakdown in sorted(self.by_difficulty.items()):
            lines.append(
                f"  {level}: {breakdown.accuracy_strict:.1%} strict, "
                f"{breakdown.avg_score:.2f} avg score, "
                f"{breakdown.earned_points:.1f}/{breakdown.total_points} points"
            )

        if self.total_time_seconds > 0:
            lines.extend([
                f"",
                f"Time: {self.total_time_seconds:.1f}s total, {self.avg_time_per_question:.1f}s/question",
            ])

        if self.total_cost_usd > 0:
            lines.extend([
                f"Cost: ${self.total_cost_usd:.2f} ({self.total_tokens:,} tokens)",
            ])

        return "\n".join(lines)


# Default point values per difficulty level
DEFAULT_POINTS = {
    "intro": 1,
    "100": 1,
    "200": 1,
    "300": 2,
    "400": 3,
    "500": 4,
}


def get_points_for_difficulty(difficulty: str) -> int:
    """Get point value for a difficulty level."""
    return DEFAULT_POINTS.get(difficulty, 1)
