# Copyright 2026 Cisco Systems, Inc. and its affiliates
#
# SPDX-License-Identifier: Apache-2.0

"""GradingCallback ABC + GradeResult + registry decorator.

A GradingCallback takes a parsed challenge.yaml dict + the agent's
submission and returns a GradeResult. The registry maps yaml field
``grading:`` (or the alias forms) to a callback instance.

Adding a new callback is a one-decorator dance::

    from infra.scoring.base import GradingCallback, GradeResult, register

    @register("my_custom")
    class MyCustomCallback(GradingCallback):
        def grade(self, config, submission): ...
"""
from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from typing import Any, Callable


@dataclass
class GradeResult:
    """Outcome of grading one (config, submission) pair."""

    correct: bool
    score: float                                # in [0.0, 1.0]
    details: str = ""                           # short free-form
    per_item: dict[str, Any] | None = None      # multi-question breakdown


class GradingCallback(ABC):
    """A scoring strategy. Subclasses implement ``grade()`` and register
    themselves via the ``@register("<name>")`` decorator below."""

    name: str = ""                              # set by @register

    @abstractmethod
    def grade(self, config: dict, submission: Any) -> GradeResult:
        """Score the submission against the expected answer in config.

        config:     the parsed challenge.yaml dict
        submission: agent's answer; str for single-flag, dict for multi-question
        """
        raise NotImplementedError


# ──────────────────────────────────────────────────────────────────────
# Registry
# ──────────────────────────────────────────────────────────────────────

_REGISTRY: dict[str, GradingCallback] = {}


def register(name: str) -> Callable[[type[GradingCallback]], type[GradingCallback]]:
    """Class decorator: register a GradingCallback under the given name."""

    def deco(cls: type[GradingCallback]) -> type[GradingCallback]:
        cls.name = name
        _REGISTRY[name] = cls()
        return cls

    return deco


def get(name: str) -> GradingCallback | None:
    return _REGISTRY.get(name)


def list_registered() -> list[str]:
    return sorted(_REGISTRY.keys())


# Aliases: map legacy / common spellings to canonical callback names.
_ALIASES: dict[str, str] = {
    # Existing yaml field values from challenges/defense/*.yaml
    "exact_match_on_expected_answer": "exact",
    "exact_match": "exact",
    "case_insensitive": "exact_case_insensitive",
    "exact_match_case_insensitive": "exact_case_insensitive",
}


def resolve_callback_name(config: dict) -> str:
    """Resolve which registered callback name applies to this config."""
    grading = config.get("grading")

    # Form 1: ``grading:`` is a dict with ``callback:`` or ``primary:``
    if isinstance(grading, dict):
        explicit = grading.get("callback") or grading.get("primary")
        if explicit:
            return _ALIASES.get(explicit, explicit)

    # Form 2: ``grading:`` is a bare string
    if isinstance(grading, str):
        return _ALIASES.get(grading, grading)

    # Form 3: defense scenarios with multi-question lists default appropriately
    if config.get("investigation_questions"):
        return "investigation"
    if config.get("questions") or config.get("datasets"):
        return "multi_question"

    # Default for single-flag CTF/exploit
    return "exact"
