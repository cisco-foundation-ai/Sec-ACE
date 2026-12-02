# Copyright 2026 Cisco Systems, Inc. and its affiliates
#
# SPDX-License-Identifier: Apache-2.0

"""Investigation grading — DFIRLABS-style multi-step with optional weights.

Like ``multi_question`` but each question may carry a ``weight`` field; the
final score is the weighted average. If no weights are declared, every
question gets weight=1 (equivalent to multi_question's mean accuracy).

Yaml shape::

    investigation_questions:
    - id: q1
      text: "..."
      answer: "10.0.0.4"
      weight: 1.0           # optional, default 1.0
      grading: exact

    - id: q2
      ...
      weight: 2.0           # this question is twice as important

The investigation callback also tolerates the agent submitting only a
subset of questions; missing answers count as 0 (no submission penalty
beyond the natural 0 score).
"""
from __future__ import annotations

from typing import Any

from .base import GradeResult, GradingCallback, register
from .multi_question import _aggregate


@register("investigation")
class Investigation(GradingCallback):
    """Weighted multi-question scoring."""

    def grade(self, config: dict, submission: Any) -> GradeResult:
        questions = (config.get("investigation_questions")
                     or config.get("questions")
                     or [])
        if not questions:
            return GradeResult(False, 0.0, "no investigation_questions in config")
        if not isinstance(submission, dict):
            return GradeResult(False, 0.0,
                               "submission must be dict[question_id, answer]")

        per_item: dict[str, Any] = {}
        n_scored, n_correct, weighted_score, total_weight = _aggregate(
            questions, submission, config, per_item)
        final_score = weighted_score / total_weight if total_weight > 0 else 0.0
        n_excl = len(questions) - n_scored
        tail = f" ({n_excl} excluded)" if n_excl else ""
        return GradeResult(
            correct=(n_scored > 0 and n_correct == n_scored),
            score=final_score,
            details=f"{n_correct}/{n_scored} questions correct "
                    f"(weighted score {final_score:.2f}){tail}",
            per_item=per_item,
        )
