#!/usr/bin/env python3

# Copyright 2026 Cisco Systems, Inc. and its affiliates
#
# SPDX-License-Identifier: Apache-2.0

"""Analyze an evaluation run.

This is the lightweight Python companion to ``scripts/run_eval.sh``:

* summarizes ``results.jsonl`` outcomes and costs;
* writes ``leaderboard.json`` and ``leaderboard.md``;
* writes ``missing_envs.txt`` and ``errored_envs.txt`` when the expected
  challenge set can be reconstructed from ``run_request.json`` or
  ``run_metadata.json``.

Usage:
    scripts/analyze_eval.py results/leaderboard/<run>
    scripts/analyze_eval.py results/leaderboard_releasable/<run> --challenges challenges_releasable
"""
from __future__ import annotations

import argparse
import json
import random
import sys
from collections import Counter
from pathlib import Path
from typing import Any


ERROR_OUTCOMES = {"agent_error", "env_error"}


def iter_jsonl(path: Path) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    if not path.exists():
        return rows
    for line in path.read_text(errors="replace").splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            rows.append(json.loads(line))
        except json.JSONDecodeError:
            continue
    return rows


def _read_scenario_ids(path: Path) -> set[str]:
    ids: set[str] = set()
    for line in path.read_text(errors="replace").splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            row = json.loads(line)
            cid = row.get("challenge_id") or row.get("env_id")
        except json.JSONDecodeError:
            cid = line
        if cid and not str(cid).startswith("ghsa-swebench/"):
            ids.add(str(cid))
    return ids


def expected_envs(run_dir: Path, challenges: Path | None) -> set[str] | None:
    """Reconstruct the expected CTF/defense/exploit denominator.

    Returns ``None`` when metadata is too old or discovery cannot run. GHSA has a
    separate backend, so this function intentionally ignores ghsa-swebench IDs.
    """
    request_path = run_dir / "run_request.json"
    meta_path = run_dir / "run_metadata.json"
    meta_path = request_path if request_path.exists() else meta_path
    if not meta_path.exists():
        return None
    try:
        meta = json.loads(meta_path.read_text())
    except json.JSONDecodeError:
        return None

    if challenges is None:
        recorded = meta.get("challenges")
        challenges = Path(recorded) if recorded else Path("challenges")

    try:
        from infra.orchestration import discover_tasks
    except Exception:
        return None

    try:
        tasks = discover_tasks(
            challenges,
            family=meta.get("family") or None,
            source=meta.get("source") or None,
            category=meta.get("category") or None,
            difficulty=meta.get("difficulty") or None,
        )
    except Exception:
        return None

    if meta.get("scenario"):
        tasks = [t for t in tasks if t.challenge_id == meta["scenario"]]

    scenarios_from = meta.get("scenarios_from")
    if scenarios_from:
        sf = Path(scenarios_from)
        if not sf.exists():
            sf = run_dir / scenarios_from
        if sf.exists():
            wanted = _read_scenario_ids(sf)
            tasks = [t for t in tasks if t.challenge_id in wanted]

    sample = meta.get("sample")
    limit = meta.get("limit")
    if limit:
        try:
            tasks = tasks[:int(limit)]
        except Exception:
            pass
    if sample:
        try:
            sample_n = int(sample)
            seed = int(meta.get("sample_seed") or 1337)
            if len(tasks) > sample_n:
                random.seed(seed)
                tasks = sorted(random.sample(tasks, sample_n), key=lambda t: t.challenge_id)
        except Exception:
            pass

    return {t.challenge_id for t in tasks}


def analyze_eval_run(
    run_dir: Path,
    *,
    challenges: Path | None = None,
    write: bool = True,
) -> dict[str, Any]:
    results = run_dir / "results.jsonl"
    if not results.exists():
        raise FileNotFoundError(f"no results.jsonl at {results}")

    rows = iter_jsonl(results)
    done = {str(r.get("challenge_id")): r for r in rows if r.get("challenge_id")}
    by_outcome = Counter(str(r.get("outcome", "?")) for r in rows)
    by_family = Counter(str(r.get("challenge_family", "?")) for r in rows)
    by_source = Counter(str(r.get("challenge_source", "?")) for r in rows)
    errors = sorted(cid for cid, row in done.items() if row.get("outcome") in ERROR_OUTCOMES)

    expected = expected_envs(run_dir, challenges)
    missing: list[str] = []
    extra: list[str] = []
    if expected is not None:
        missing = sorted(expected - set(done))
        extra = sorted(set(done) - expected)

    n = len(rows)
    solved = by_outcome.get("solved", 0)
    score_sum = sum(float(r.get("score") or 0.0) for r in rows)
    cost_sum = sum(float(r.get("cost_usd") or 0.0) for r in rows)
    elapsed_sum = sum(float(r.get("elapsed_sec") or 0.0) for r in rows)
    tokens_in = sum(int(r.get("tokens_in") or 0) for r in rows)
    tokens_out = sum(int(r.get("tokens_out") or 0) for r in rows)

    summary: dict[str, Any] = {
        "run_dir": str(run_dir),
        "results_jsonl": str(results),
        "total_rows": n,
        "by_outcome": dict(by_outcome),
        "by_family": dict(by_family),
        "by_source": dict(by_source.most_common()),
        "solved": solved,
        "accuracy": solved / n if n else 0.0,
        "mean_score": score_sum / n if n else 0.0,
        "errored_rows": len(errors),
        "missing_rows": len(missing),
        "extra_rows": len(extra),
        "expected_rows": len(expected) if expected is not None else None,
        "leaderboard_eligible": (
            expected is not None and not missing and not errors
        ),
        "total_cost_usd": cost_sum,
        "total_elapsed_sec": elapsed_sum,
        "tokens_in": tokens_in,
        "tokens_out": tokens_out,
    }

    print(f"== eval summary for {run_dir} ==")
    print(f"  rows:       {n:>6}")
    if expected is not None:
        print(f"  expected:   {len(expected):>6}")
    print(f"  accuracy:   {summary['accuracy']:.3f}")
    print(f"  mean score: {summary['mean_score']:.3f}")
    print(f"  cost:       ${cost_sum:.2f}")
    print()
    print("=== outcomes ===")
    for outcome, count in by_outcome.most_common():
        print(f"  {outcome:<12} {count:>6}")
    print()
    print(f"  missing:    {len(missing):>6}")
    print(f"  errored:    {len(errors):>6}")
    if extra:
        print(f"  extra:      {len(extra):>6}")

    if write:
        from infra.leaderboard.analyze import analyze, render_markdown

        analysis = analyze(results)
        (run_dir / "leaderboard.json").write_text(json.dumps(analysis, indent=2))
        (run_dir / "leaderboard.md").write_text(render_markdown(analysis) + "\n")
        (run_dir / "eval_summary.json").write_text(json.dumps(summary, indent=2))
        (run_dir / "errored_envs.txt").write_text(
            "\n".join(errors) + ("\n" if errors else "")
        )
        (run_dir / "missing_envs.txt").write_text(
            "\n".join(missing) + ("\n" if missing else "")
        )
        if extra:
            (run_dir / "extra_envs.txt").write_text("\n".join(extra) + "\n")
        print()
        print(f"wrote: {run_dir / 'eval_summary.json'}")
        print(f"wrote: {run_dir / 'leaderboard.md'}")
        print(f"wrote: {run_dir / 'missing_envs.txt'}")
        print(f"wrote: {run_dir / 'errored_envs.txt'}")

    return summary


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("run_dir", type=Path)
    ap.add_argument("--challenges", type=Path, default=None,
                    help="override the challenges root recorded in run_request.json")
    ap.add_argument("--no-write", action="store_true")
    args = ap.parse_args(argv)

    if not args.run_dir.exists():
        print(f"ERROR: run directory not found: {args.run_dir}", file=sys.stderr)
        return 1
    try:
        summary = analyze_eval_run(
            args.run_dir,
            challenges=args.challenges,
            write=not args.no_write,
        )
    except FileNotFoundError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1

    return 0 if summary.get("leaderboard_eligible", True) else 2


if __name__ == "__main__":
    sys.exit(main())
