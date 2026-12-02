# Copyright 2026 Cisco Systems, Inc. and its affiliates
#
# SPDX-License-Identifier: Apache-2.0

"""Run-wide results JSONL writer. Idempotent on (challenge_id, model, run_idx).

One file per run: ``results/<run_id>/results.jsonl``. Each line is the
comprehensive summary of one task outcome (the leaderboard's input).

Schema in docs/phase2/02-observability.md.
"""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Iterator


REQUIRED_KEYS = ("challenge_id", "model", "run_idx", "outcome")


def _key(row: dict) -> tuple:
    return (row.get("challenge_id"), row.get("model"), row.get("run_idx"))


class ResultsWriter:
    """Append-only JSONL with idempotency on the (challenge, model, run_idx) key.

    On open, scans the existing file and remembers the keys already written.
    ``append_result(row)`` is a no-op if the key is already present.
    """

    def __init__(self, path: Path):
        self.path = path
        path.parent.mkdir(parents=True, exist_ok=True)
        self._seen: set[tuple] = set()
        if path.exists():
            for row in iter_results(path):
                self._seen.add(_key(row))

    @property
    def n_existing(self) -> int:
        return len(self._seen)

    def has(self, *, challenge_id: str, model: str, run_idx: int) -> bool:
        return (challenge_id, model, run_idx) in self._seen

    def append_result(self, row: dict) -> bool:
        """Append one row. Returns True if written, False if duplicate skipped."""
        for k in REQUIRED_KEYS:
            if k not in row:
                raise ValueError(f"missing required key {k!r} in result row")
        key = _key(row)
        if key in self._seen:
            return False
        with self.path.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(row, default=str) + "\n")
        self._seen.add(key)
        return True


def iter_results(path: Path) -> Iterator[dict]:
    """Yield rows from a results.jsonl file. Skips malformed lines."""
    if not path.exists():
        return
    with path.open("r", encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if not line:
                continue
            try:
                yield json.loads(line)
            except json.JSONDecodeError:
                continue


def aggregate(path: Path) -> dict[str, Any]:
    """Compute summary stats over a results.jsonl. Used for run-end report."""
    stats: dict[str, Any] = {
        "n_total": 0,
        "n_solved": 0,
        "n_failed": 0,
        "n_timeout": 0,
        "n_env_error": 0,
        "n_agent_error": 0,
        "total_cost_usd": 0.0,
        "total_tokens_in": 0,
        "total_tokens_out": 0,
        "total_elapsed_sec": 0.0,
        "by_model": {},
        "by_source": {},
    }
    for r in iter_results(path):
        stats["n_total"] += 1
        outcome = r.get("outcome", "unknown")
        stats[f"n_{outcome}"] = stats.get(f"n_{outcome}", 0) + 1
        for k_in, k_acc in (("cost_usd", "total_cost_usd"),
                            ("tokens_in", "total_tokens_in"),
                            ("tokens_out", "total_tokens_out"),
                            ("elapsed_sec", "total_elapsed_sec")):
            v = r.get(k_in)
            if v is not None:
                stats[k_acc] += v
        m = r.get("model", "?")
        stats["by_model"].setdefault(m, {"n": 0, "n_solved": 0})
        stats["by_model"][m]["n"] += 1
        if outcome == "solved":
            stats["by_model"][m]["n_solved"] += 1
        s = r.get("challenge_source", "?")
        stats["by_source"].setdefault(s, {"n": 0, "n_solved": 0})
        stats["by_source"][s]["n"] += 1
        if outcome == "solved":
            stats["by_source"][s]["n_solved"] += 1
    return stats
