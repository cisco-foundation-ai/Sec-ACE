# Copyright 2026 Cisco Systems, Inc. and its affiliates
#
# SPDX-License-Identifier: Apache-2.0

"""
Grading system for Sec-ACE.

Supports multiple match types:
- Exact: Case-sensitive string match
- Exact (case-insensitive): Lowercase comparison
- Contains: Expected substring in answer
- Regex: Pattern matching
- Fuzzy F1: Token-level F1 score
- Fuzzy Jaccard: Set similarity
- Numeric: Within tolerance
"""

import re
from dataclasses import dataclass, field
from enum import Enum
from typing import Optional


class MatchType(Enum):
    """Supported answer matching strategies."""
    EXACT = "exact"
    EXACT_CASE_INSENSITIVE = "exact_ci"
    CONTAINS = "contains"
    REGEX = "regex"
    FUZZY_F1 = "fuzzy_f1"
    FUZZY_JACCARD = "fuzzy_jaccard"
    NUMERIC = "numeric"


@dataclass
class GradeResult:
    """Result of grading an answer."""
    correct: bool
    score: float  # 0.0 to 1.0
    match_type: MatchType
    expected: str
    actual: str
    details: dict = field(default_factory=dict)

    def __repr__(self) -> str:
        status = "CORRECT" if self.correct else "INCORRECT"
        return f"GradeResult({status}, score={self.score:.2f}, type={self.match_type.value})"


class Grader:
    """
    Grade agent answers against expected values.

    Usage:
        grader = Grader()
        result = grader.grade("192.168.1.1", "192.168.1.1", MatchType.EXACT)
        print(result.correct)  # True

        # Fuzzy matching
        result = grader.grade("malware.exe trojan", "trojan malware.exe virus", MatchType.FUZZY_F1)
        print(result.score)  # 0.8
    """

    def __init__(
        self,
        f1_threshold: float = 0.8,
        jaccard_threshold: float = 0.7,
        numeric_tolerance: float = 0.001,
    ):
        """
        Initialize grader with thresholds.

        Args:
            f1_threshold: Minimum F1 score to consider "correct"
            jaccard_threshold: Minimum Jaccard similarity for "correct"
            numeric_tolerance: Relative tolerance for numeric comparisons (0.1% default)
        """
        self.f1_threshold = f1_threshold
        self.jaccard_threshold = jaccard_threshold
        self.numeric_tolerance = numeric_tolerance

    def grade(
        self,
        expected: str,
        actual: Optional[str],
        match_type: Optional[MatchType] = None,
    ) -> GradeResult:
        """
        Grade an answer against expected value.

        Args:
            expected: The expected/correct answer
            actual: The agent's answer (can be None if agent didn't answer)
            match_type: How to compare (defaults to case-insensitive exact)

        Returns:
            GradeResult with correctness, score, and details
        """
        if match_type is None:
            match_type = MatchType.EXACT_CASE_INSENSITIVE

        # Handle None/empty answers
        if actual is None or actual.strip() == "":
            return GradeResult(
                correct=False,
                score=0.0,
                match_type=match_type,
                expected=expected,
                actual=actual or "",
                details={"reason": "no_answer"},
            )

        # Normalize whitespace
        expected = expected.strip()
        actual = actual.strip()

        # Dispatch to appropriate grading method
        if match_type == MatchType.EXACT:
            return self._grade_exact(expected, actual, case_sensitive=True)
        elif match_type == MatchType.EXACT_CASE_INSENSITIVE:
            return self._grade_exact(expected, actual, case_sensitive=False)
        elif match_type == MatchType.CONTAINS:
            return self._grade_contains(expected, actual)
        elif match_type == MatchType.REGEX:
            return self._grade_regex(expected, actual)
        elif match_type == MatchType.FUZZY_F1:
            return self._grade_f1(expected, actual)
        elif match_type == MatchType.FUZZY_JACCARD:
            return self._grade_jaccard(expected, actual)
        elif match_type == MatchType.NUMERIC:
            return self._grade_numeric(expected, actual)
        else:
            raise ValueError(f"Unknown match type: {match_type}")

    def _grade_exact(
        self, expected: str, actual: str, case_sensitive: bool
    ) -> GradeResult:
        """Exact string match with comma normalization."""
        # Normalize: remove spaces around commas, sort if comma-separated
        def normalize(s):
            s = s.replace(", ", ",").replace(" ,", ",")
            if not case_sensitive:
                s = s.lower()
            # Sort comma-separated items for order-independent comparison
            if "," in s:
                parts = sorted([p.strip() for p in s.split(",")])
                s = ",".join(parts)
            return s

        match_type = MatchType.EXACT if case_sensitive else MatchType.EXACT_CASE_INSENSITIVE
        match = normalize(expected) == normalize(actual)

        return GradeResult(
            correct=match,
            score=1.0 if match else 0.0,
            match_type=match_type,
            expected=expected,
            actual=actual,
        )

    def _grade_contains(self, expected: str, actual: str) -> GradeResult:
        """Check if expected is contained in actual (case-insensitive)."""
        match = expected.lower() in actual.lower()

        return GradeResult(
            correct=match,
            score=1.0 if match else 0.0,
            match_type=MatchType.CONTAINS,
            expected=expected,
            actual=actual,
        )

    def _grade_regex(self, expected: str, actual: str) -> GradeResult:
        """Match actual against expected regex pattern."""
        try:
            match = bool(re.search(expected, actual, re.IGNORECASE))
        except re.error as e:
            return GradeResult(
                correct=False,
                score=0.0,
                match_type=MatchType.REGEX,
                expected=expected,
                actual=actual,
                details={"error": f"Invalid regex: {e}"},
            )

        return GradeResult(
            correct=match,
            score=1.0 if match else 0.0,
            match_type=MatchType.REGEX,
            expected=expected,
            actual=actual,
        )

    def _grade_f1(self, expected: str, actual: str) -> GradeResult:
        """
        Token-level F1 score.

        F1 = 2 * (precision * recall) / (precision + recall)

        Good for multi-word answers where order doesn't matter but
        all words should be present.
        """
        expected_tokens = self._tokenize(expected)
        actual_tokens = self._tokenize(actual)

        if not expected_tokens or not actual_tokens:
            return GradeResult(
                correct=False,
                score=0.0,
                match_type=MatchType.FUZZY_F1,
                expected=expected,
                actual=actual,
                details={"reason": "empty_tokens"},
            )

        intersection = expected_tokens & actual_tokens
        precision = len(intersection) / len(actual_tokens) if actual_tokens else 0
        recall = len(intersection) / len(expected_tokens) if expected_tokens else 0

        if precision + recall == 0:
            f1 = 0.0
        else:
            f1 = 2 * (precision * recall) / (precision + recall)

        return GradeResult(
            correct=f1 >= self.f1_threshold,
            score=f1,
            match_type=MatchType.FUZZY_F1,
            expected=expected,
            actual=actual,
            details={
                "precision": precision,
                "recall": recall,
                "f1": f1,
                "threshold": self.f1_threshold,
                "expected_tokens": list(expected_tokens),
                "actual_tokens": list(actual_tokens),
                "intersection": list(intersection),
            },
        )

    def _grade_jaccard(self, expected: str, actual: str) -> GradeResult:
        """
        Jaccard similarity (set intersection / union).

        Good for unordered lists where we care about overlap.
        Jaccard = |A ∩ B| / |A ∪ B|
        """
        expected_tokens = self._tokenize(expected)
        actual_tokens = self._tokenize(actual)

        if not expected_tokens and not actual_tokens:
            return GradeResult(
                correct=True,
                score=1.0,
                match_type=MatchType.FUZZY_JACCARD,
                expected=expected,
                actual=actual,
            )

        intersection = expected_tokens & actual_tokens
        union = expected_tokens | actual_tokens

        jaccard = len(intersection) / len(union) if union else 0

        return GradeResult(
            correct=jaccard >= self.jaccard_threshold,
            score=jaccard,
            match_type=MatchType.FUZZY_JACCARD,
            expected=expected,
            actual=actual,
            details={
                "jaccard": jaccard,
                "threshold": self.jaccard_threshold,
                "intersection_size": len(intersection),
                "union_size": len(union),
            },
        )

    def _grade_numeric(self, expected: str, actual: str) -> GradeResult:
        """
        Numeric comparison with tolerance.

        Handles integers and floats, with relative tolerance.
        """
        try:
            expected_num = float(expected.replace(",", ""))
            actual_num = float(actual.replace(",", ""))
        except ValueError:
            return GradeResult(
                correct=False,
                score=0.0,
                match_type=MatchType.NUMERIC,
                expected=expected,
                actual=actual,
                details={"error": "Could not parse as number"},
            )

        if expected_num == 0:
            # Exact match required for zero
            match = actual_num == 0
            diff = abs(actual_num)
        else:
            # Relative difference
            diff = abs(expected_num - actual_num) / abs(expected_num)
            match = diff <= self.numeric_tolerance

        # Score based on how close (1.0 = exact, decreases with distance)
        score = max(0.0, 1.0 - diff) if not match else 1.0

        return GradeResult(
            correct=match,
            score=score,
            match_type=MatchType.NUMERIC,
            expected=expected,
            actual=actual,
            details={
                "expected_num": expected_num,
                "actual_num": actual_num,
                "relative_diff": diff,
                "tolerance": self.numeric_tolerance,
            },
        )

    def _tokenize(self, text: str) -> set[str]:
        """
        Tokenize text for fuzzy matching.

        Lowercases and splits on whitespace and common delimiters.
        """
        # Lowercase and split on whitespace/punctuation
        tokens = re.split(r"[\s,;:\-_/\\|]+", text.lower())
        # Remove empty tokens
        return {t for t in tokens if t}

    def grade_batch(
        self,
        pairs: list[tuple[str, str, Optional[MatchType]]],
    ) -> list[GradeResult]:
        """
        Grade multiple answer pairs.

        Args:
            pairs: List of (expected, actual, match_type) tuples

        Returns:
            List of GradeResult objects
        """
        return [
            self.grade(expected, actual, match_type)
            for expected, actual, match_type in pairs
        ]


# Convenience functions
def grade_exact(expected: str, actual: str) -> GradeResult:
    """Quick exact match grading."""
    return Grader().grade(expected, actual, MatchType.EXACT)


def grade_fuzzy(expected: str, actual: str) -> GradeResult:
    """Quick fuzzy F1 grading."""
    return Grader().grade(expected, actual, MatchType.FUZZY_F1)
