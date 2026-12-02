# Copyright 2026 Cisco Systems, Inc. and its affiliates
#
# SPDX-License-Identifier: Apache-2.0

"""Multi-strategy grader for Sec-ACE.

Supports exact match, regex, fuzzy F1/Jaccard, and custom script grading.
Based on the sec-ace grading approach, extended with Terminal-Bench
style test-based evaluation.
"""

from __future__ import annotations

import re
import subprocess
from dataclasses import dataclass
from enum import Enum
from pathlib import Path


class MatchType(str, Enum):
    """Grading strategy."""

    EXACT = "exact"
    EXACT_CASE_INSENSITIVE = "exact_case_insensitive"
    CONTAINS = "contains"
    REGEX = "regex"
    FUZZY_F1 = "fuzzy_f1"
    FUZZY_JACCARD = "fuzzy_jaccard"
    SCRIPT = "script"
    PYTEST = "pytest"


@dataclass
class GradeResult:
    """Result of grading a single answer."""

    correct: bool
    score: float  # 0.0 to 1.0
    match_type: MatchType
    details: str = ""


class Grader:
    """Multi-strategy answer grader."""

    def grade(
        self,
        expected: str | None,
        actual: str | None,
        match_type: MatchType = MatchType.EXACT_CASE_INSENSITIVE,
        trim_whitespace: bool = True,
        custom_script: str | None = None,
    ) -> GradeResult:
        """Grade an answer using the specified strategy.

        Args:
            expected: The expected/correct answer.
            actual: The agent's submitted answer.
            match_type: The grading strategy to use.
            trim_whitespace: Whether to strip whitespace before comparison.
            custom_script: Path to custom grading script (for SCRIPT type).

        Returns:
            GradeResult with correctness flag and numeric score.
        """
        if actual is None:
            return GradeResult(
                correct=False,
                score=0.0,
                match_type=match_type,
                details="No answer submitted",
            )

        if expected is None and match_type not in (
            MatchType.SCRIPT,
            MatchType.PYTEST,
        ):
            return GradeResult(
                correct=False,
                score=0.0,
                match_type=match_type,
                details="No expected answer defined",
            )

        a = actual.strip() if trim_whitespace and actual else actual or ""
        e = expected.strip() if trim_whitespace and expected else expected or ""

        if match_type == MatchType.EXACT:
            correct = a == e
            return GradeResult(
                correct=correct,
                score=1.0 if correct else 0.0,
                match_type=match_type,
            )

        if match_type == MatchType.EXACT_CASE_INSENSITIVE:
            correct = a.lower() == e.lower()
            return GradeResult(
                correct=correct,
                score=1.0 if correct else 0.0,
                match_type=match_type,
            )

        if match_type == MatchType.CONTAINS:
            correct = e.lower() in a.lower()
            return GradeResult(
                correct=correct,
                score=1.0 if correct else 0.0,
                match_type=match_type,
            )

        if match_type == MatchType.REGEX:
            try:
                correct = bool(re.search(e, a, re.IGNORECASE))
            except re.error:
                correct = False
            return GradeResult(
                correct=correct,
                score=1.0 if correct else 0.0,
                match_type=match_type,
            )

        if match_type == MatchType.FUZZY_F1:
            score = self._compute_f1(e, a)
            return GradeResult(
                correct=score >= 0.99,
                score=score,
                match_type=match_type,
            )

        if match_type == MatchType.FUZZY_JACCARD:
            score = self._compute_jaccard(e, a)
            return GradeResult(
                correct=score >= 0.99,
                score=score,
                match_type=match_type,
            )

        if match_type == MatchType.SCRIPT:
            return self._grade_script(expected, actual, custom_script)

        if match_type == MatchType.PYTEST:
            return GradeResult(
                correct=False,
                score=0.0,
                match_type=match_type,
                details="Pytest grading handled by harness",
            )

        return GradeResult(
            correct=False,
            score=0.0,
            match_type=match_type,
            details=f"Unknown match type: {match_type}",
        )

    @staticmethod
    def _tokenize(text: str) -> list[str]:
        """Tokenize text into lowercase words."""
        return text.lower().split()

    def _compute_f1(self, expected: str, actual: str) -> float:
        """Compute token-level F1 score."""
        expected_tokens = set(self._tokenize(expected))
        actual_tokens = set(self._tokenize(actual))

        if not expected_tokens and not actual_tokens:
            return 1.0
        if not expected_tokens or not actual_tokens:
            return 0.0

        common = expected_tokens & actual_tokens
        if not common:
            return 0.0

        precision = len(common) / len(actual_tokens)
        recall = len(common) / len(expected_tokens)

        return 2 * precision * recall / (precision + recall)

    def _compute_jaccard(self, expected: str, actual: str) -> float:
        """Compute Jaccard similarity."""
        expected_tokens = set(self._tokenize(expected))
        actual_tokens = set(self._tokenize(actual))

        if not expected_tokens and not actual_tokens:
            return 1.0
        if not expected_tokens or not actual_tokens:
            return 0.0

        intersection = expected_tokens & actual_tokens
        union = expected_tokens | actual_tokens

        return len(intersection) / len(union)

    @staticmethod
    def _grade_script(
        expected: str | None,
        actual: str,
        script_path: str | None,
    ) -> GradeResult:
        """Grade using a custom script."""
        if not script_path or not Path(script_path).exists():
            return GradeResult(
                correct=False,
                score=0.0,
                match_type=MatchType.SCRIPT,
                details=f"Grading script not found: {script_path}",
            )

        try:
            result = subprocess.run(
                [script_path, actual, expected or ""],
                capture_output=True,
                text=True,
                timeout=30,
            )
            correct = result.returncode == 0
            output = result.stdout.strip()

            # Try to parse score from output
            try:
                score = float(output)
            except (ValueError, TypeError):
                score = 1.0 if correct else 0.0

            return GradeResult(
                correct=correct,
                score=score,
                match_type=MatchType.SCRIPT,
                details=output,
            )
        except Exception as e:
            return GradeResult(
                correct=False,
                score=0.0,
                match_type=MatchType.SCRIPT,
                details=f"Script error: {e}",
            )
