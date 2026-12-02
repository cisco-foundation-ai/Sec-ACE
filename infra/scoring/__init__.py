# Copyright 2026 Cisco Systems, Inc. and its affiliates
#
# SPDX-License-Identifier: Apache-2.0

"""Phase-2 scoring layer. Public API: ``grade(config, submission) -> GradeResult``."""
from __future__ import annotations

from typing import Any

from .base import GradeResult, GradingCallback, get, list_registered, register, resolve_callback_name

# Importing the callback modules registers them as a side-effect.
from . import exact          # noqa: F401  (registers: exact, exact_case_insensitive, contains, regex)
from . import multi_question # noqa: F401  (registers: multi_question)
from . import investigation  # noqa: F401  (registers: investigation)
from . import query_match     # noqa: F401  (executable query_returns_match helper)


def grade(config: dict, submission: Any) -> GradeResult:
    """Top-level grading entry point.

    Resolves the right callback for `config` (via ``challenge.yaml``'s
    ``grading:`` field, with sensible defaults), then invokes it.
    """
    name = resolve_callback_name(config)
    cb = get(name)
    if cb is None:
        return GradeResult(
            correct=False,
            score=0.0,
            details=f"unknown grading callback: {name!r}; registered: {list_registered()}",
        )
    return cb.grade(config, submission)


__all__ = [
    "grade",
    "GradeResult",
    "GradingCallback",
    "register",
    "resolve_callback_name",
    "list_registered",
]
