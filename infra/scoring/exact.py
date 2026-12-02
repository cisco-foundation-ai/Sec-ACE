# Copyright 2026 Cisco Systems, Inc. and its affiliates
#
# SPDX-License-Identifier: Apache-2.0

"""Exact-match callback. The default for single-flag CTF and exploit envs."""
from __future__ import annotations

import re
from typing import Any

from .base import GradeResult, GradingCallback, register


def _expected_flag(config: dict) -> str:
    flag = config.get("flag") or ""
    if isinstance(flag, str) and flag.startswith("flag: "):
        flag = flag[len("flag: "):]
    return str(flag).strip()


def _normalize(s: str, *, trim: bool = True) -> str:
    if trim:
        s = s.strip()
    return s


@register("exact")
class ExactMatch(GradingCallback):
    """Exact string equality after whitespace trim."""

    def grade(self, config: dict, submission: Any) -> GradeResult:
        expected = _expected_flag(config)
        if not expected:
            return GradeResult(False, 0.0, "no expected flag in config")
        if not isinstance(submission, str):
            return GradeResult(False, 0.0, f"submission not a string: {type(submission).__name__}")
        actual = _normalize(submission)
        exp = _normalize(expected)
        if actual == exp:
            return GradeResult(True, 1.0, "exact match")
        # Never include `exp` in the details — the submit observation is
        # passed back to the agent, and would leak the flag on the first
        # wrong submission.
        return GradeResult(False, 0.0, "no match")


@register("exact_case_insensitive")
class ExactCaseInsensitive(GradingCallback):
    """Exact match after whitespace trim + lowercase."""

    def grade(self, config: dict, submission: Any) -> GradeResult:
        expected = _expected_flag(config)
        if not expected:
            return GradeResult(False, 0.0, "no expected flag in config")
        if not isinstance(submission, str):
            return GradeResult(False, 0.0, f"submission not a string: {type(submission).__name__}")
        actual = _normalize(submission).lower()
        exp = _normalize(expected).lower()
        if actual == exp:
            return GradeResult(True, 1.0, "case-insensitive match")
        return GradeResult(False, 0.0, "no match (case-folded)")


@register("contains")
class Contains(GradingCallback):
    """Lenient: passes if the expected flag is anywhere in the submission."""

    def grade(self, config: dict, submission: Any) -> GradeResult:
        expected = _expected_flag(config)
        if not expected:
            return GradeResult(False, 0.0, "no expected flag in config")
        if not isinstance(submission, str):
            return GradeResult(False, 0.0, f"submission not a string: {type(submission).__name__}")
        if expected in submission:
            return GradeResult(True, 1.0, "submission contains expected substring")
        return GradeResult(False, 0.0, "expected substring not found")


@register("regex")
class RegexMatch(GradingCallback):
    """Pattern match.

    Pattern source priority:
      1. ``grading.pattern`` — author-supplied REAL regex, used verbatim.
      2. ``config['flag']`` — falls back to the flag, treated as a LITERAL
         (``re.escape``-wrapped). This avoids the footgun where flags
         containing regex metachars (``.``, ``+``, ``?``, ``(``, ``[``, …)
         would otherwise misgrade — ~15% of our 4299 envs have such flags.
         If you want regex semantics, set ``grading.pattern`` explicitly.
    """

    def grade(self, config: dict, submission: Any) -> GradeResult:
        grading = config.get("grading") or {}
        explicit_pattern = grading.get("pattern") if isinstance(grading, dict) else None
        if explicit_pattern:
            pattern = explicit_pattern        # author intent: real regex
            pattern_is_literal = False
        else:
            flag = _expected_flag(config)
            if not flag:
                return GradeResult(False, 0.0, "no regex pattern in config")
            # SAFETY: when the flag IS the pattern, escape metachars so it
            # behaves like literal-string match — never as a regex.
            pattern = re.escape(flag)
            pattern_is_literal = True
        if not isinstance(submission, str):
            return GradeResult(False, 0.0, f"submission not a string: {type(submission).__name__}")
        try:
            if re.fullmatch(pattern, submission.strip()):
                tag = "literal-match" if pattern_is_literal else "regex full-match"
                return GradeResult(True, 1.0, tag)
            if re.search(pattern, submission):
                tag = "literal-substring" if pattern_is_literal else "regex partial-match"
                return GradeResult(True, 1.0, tag)
        except re.error as e:
            return GradeResult(False, 0.0, f"invalid regex: {e}")
        # Don't print the pattern — for flag-style envs the pattern IS
        # the flag (literal string treated as a regex).
        return GradeResult(False, 0.0, "regex did not match")
