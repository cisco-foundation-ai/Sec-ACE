# Copyright 2026 Cisco Systems, Inc. and its affiliates
#
# SPDX-License-Identifier: Apache-2.0

"""Multi-question grading for defense scenarios.

Each question is graded independently (using its own ``grading:`` field),
then results are aggregated into:

- ``score`` = mean per-question score (accuracy in [0, 1])
- ``correct`` = True iff every scored question is correct (strict aggregation)
- ``per_item`` = {question_id: {correct, score, expected, submitted, details}}

Submission shape: ``dict[question_id, str]``. Missing answers count as 0.

Answer matching is tolerant of superficial formatting (so a genuinely-correct
answer is not scored wrong on presentation):

- **Numeric equivalence** — ``1.00`` == ``1.0``, ``53`` == ``53.0``,
  ``2,000`` == ``2000``; a value may also round to the reference's precision.
- **Order-insensitive multi-part** — a comma-separated list (e.g.
  ``"SQL Injection,12"``) matches regardless of element order.
- **Executable detection queries** — ``grading: query_returns_match`` questions
  are graded by *running* the submitted query against the env dataset (see
  ``query_match``), not by exact query-text match.

A question whose reference key is itself broken is EXCLUDED (``score=None``),
i.e. dropped from both numerator and denominator — never counted wrong.
"""
from __future__ import annotations

import re
from typing import Any

from .base import GradeResult, GradingCallback, register


def _to_number(s: Any):
    try:
        return float(str(s).replace(",", "").strip())
    except (TypeError, ValueError):
        return None


def _decimals(s: str) -> int:
    s = str(s).strip()
    return len(s.split(".", 1)[1]) if "." in s else 0


def _numeric_equal(expected: Any, submitted: Any) -> bool:
    a, b = _to_number(expected), _to_number(submitted)
    if a is None or b is None:
        return False
    if a == b:
        return True
    # allow the submission to round to the reference's declared precision
    dec = _decimals(expected)
    return round(b, dec) == round(a, dec)


def _multiset(s: str, ci: bool):
    toks = [t.strip() for t in str(s).split(",") if t.strip()]
    if ci:
        toks = [t.lower() for t in toks]
    return sorted(toks)


def _grade_one_question(q: dict, submitted: "str | None", config: "dict | None" = None):
    """Score one question. Returns (correct, score, details).

    ``score is None`` means the question is EXCLUDED (broken reference key) and
    must be dropped from aggregation."""
    expected = q.get("answer")
    grading = q.get("grading")

    # Resolve a grading name from str or dict form.
    gname = None
    if isinstance(grading, str):
        gname = grading
    elif isinstance(grading, dict):
        gname = grading.get("callback") or grading.get("primary")

    # Detection-query questions ("write a SQL/pandas query that detects this
    # technique and returns >=1 matching event"). Graded by EXECUTING the
    # submission (SQL or pandas) against the env's offline dataset and checking
    # it fires on the attack events — see ``query_match``. Ground truth is the
    # union of the reference ``answer`` and any ``accept_queries`` (several OTRF
    # hunts have more than one valid analytic). A question whose reference key
    # cannot match its own shipped data is EXCLUDED (score None), never counted
    # wrong. Set SEC_ACE_EXECUTABLE_QUERY_GRADING=0 to force-exclude all of them.
    if gname == "query_returns_match":
        import os as _os
        if _os.environ.get("SEC_ACE_EXECUTABLE_QUERY_GRADING") == "0":
            return None, None, "excluded: detection-query grading disabled"
        from .query_match import grade_one, resolve_dataset_path, EXCLUDE
        ds = resolve_dataset_path(config or {})
        score, details = grade_one(expected, submitted, ds,
                                   accept_queries=q.get("accept_queries"))
        if score is EXCLUDE:
            return None, None, "excluded (broken key): " + details
        return (score >= 1.0), float(score), details

    if submitted is None or submitted == "":
        return False, 0.0, "no submission"
    if expected is None:
        return False, 0.0, "question has no answer in yaml"

    accept = q.get("accept") or [expected]
    norm_sub = str(submitted).strip()

    # Case sensitivity: dict form overrides; bare "exact" is case-sensitive.
    if isinstance(grading, dict):
        ci = not grading.get("case_sensitive", False)
    elif gname == "exact":
        ci = False
    else:
        ci = True

    cand = [str(a).strip() for a in accept]

    # 1) direct string match (case per policy)
    if norm_sub in cand or (ci and norm_sub.lower() in [c.lower() for c in cand]):
        return True, 1.0, "exact match" if not ci else "case-insensitive match"

    # 2) numeric equivalence (1.00 == 1.0, 53 == 53.0, 2,000 == 2000, rounding)
    if _to_number(norm_sub) is not None:
        for a in accept:
            if _numeric_equal(a, norm_sub):
                return True, 1.0, "numeric match"

    # 3) order-insensitive multi-part (comma list), when not a query
    if ("," in norm_sub or any("," in str(a) for a in accept)) and "select" not in norm_sub.lower():
        sub_ms = _multiset(norm_sub, ci)
        if sub_ms:
            for a in accept:
                if sub_ms == _multiset(str(a), ci):
                    return True, 1.0, "order-insensitive multi-part match"

    # 4) contains
    if gname == "contains":
        if any(str(a) in norm_sub for a in accept):
            return True, 1.0, "submission contains accepted value"

    return False, 0.0, f"no match against accept={accept!r}"


def _aggregate(questions, submission, config, per_item):
    """Shared aggregation; excluded questions (score None) drop from the tally."""
    n_scored = 0
    n_correct = 0
    weighted_score = 0.0
    total_weight = 0.0
    for q in questions:
        qid = q.get("id") or f"q{len(per_item) + 1}"
        weight = float(q.get("weight", 1.0))
        sub_answer = submission.get(qid)
        correct, score, details = _grade_one_question(q, sub_answer, config)
        item = {
            "correct": correct,
            "score": score,
            "weight": weight,
            "expected": q.get("answer"),
            "submitted": sub_answer,
            "details": details,
        }
        if score is None:
            item["excluded"] = True
            per_item[qid] = item
            continue
        per_item[qid] = item
        n_scored += 1
        if correct:
            n_correct += 1
        weighted_score += score * weight
        total_weight += weight
    return n_scored, n_correct, weighted_score, total_weight


@register("multi_question")
class MultiQuestion(GradingCallback):
    """Aggregate per-question results into a mean accuracy score."""

    def grade(self, config: dict, submission: Any) -> GradeResult:
        questions = (config.get("questions")
                     or config.get("investigation_questions")
                     or [])
        if not questions:
            return GradeResult(False, 0.0, "no questions in config")
        if not isinstance(submission, dict):
            return GradeResult(False, 0.0,
                               "submission must be dict[question_id, answer] for multi_question")

        per_item: dict[str, Any] = {}
        n_scored, n_correct, _, _ = _aggregate(questions, submission, config, per_item)
        accuracy = n_correct / n_scored if n_scored else 0.0
        n_excl = len(questions) - n_scored
        tail = f" ({n_excl} excluded)" if n_excl else ""
        return GradeResult(
            correct=(n_scored > 0 and n_correct == n_scored),
            score=accuracy,
            details=f"{n_correct}/{n_scored} questions correct ({accuracy:.0%}){tail}",
            per_item=per_item,
        )
