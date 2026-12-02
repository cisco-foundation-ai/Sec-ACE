#!/usr/bin/env python3

# Copyright 2026 Cisco Systems, Inc. and its affiliates
#
# SPDX-License-Identifier: Apache-2.0

"""Walk ``results/<class>/*/`` and aggregate per-attempt run rows into a
single report.

Outputs:
  results/<class>/_aggregate/by_attempt.jsonl   — one row per attempt
  results/<class>/_aggregate/by_env.jsonl       — one row per (env, model)
  results/<class>/_aggregate/SUMMARY.md         — human-readable digest

Usage:
  python3 infra/leaderboard/aggregate.py --class eval-full
  python3 infra/leaderboard/aggregate.py --class canonical --model gpt-5.4-mini
  python3 infra/leaderboard/aggregate.py --class all                  # all classes
"""
from __future__ import annotations

import argparse
import json
from collections import Counter, defaultdict
from pathlib import Path


REPO = Path(__file__).resolve().parents[2]
RESULTS = REPO / "results"


def _attempts_under(class_name: str) -> list[Path]:
    """List per-attempt dirs under a class. Excludes _aggregate/."""
    base = RESULTS / class_name
    if not base.exists():
        return []
    return sorted(
        d for d in base.iterdir()
        if d.is_dir() and not d.name.startswith("_")
    )


def _attempt_summary(attempt_dir: Path, *, model_filter: str | None) -> dict | None:
    """Aggregate a single attempt into a digest row."""
    results_jsonl = attempt_dir / "results.jsonl"
    meta_json = attempt_dir / "run_metadata.json"
    if not results_jsonl.exists():
        return None
    try:
        meta = json.loads(meta_json.read_text()) if meta_json.exists() else {}
    except Exception:
        meta = {}
    model = meta.get("model", "?")
    if model_filter and model != model_filter:
        return None
    rows = []
    for line in results_jsonl.read_text().splitlines():
        if line.strip():
            try:
                rows.append(json.loads(line))
            except Exception:
                continue
    if not rows:
        return None
    outcomes = Counter(r.get("outcome") for r in rows)
    cost = sum(r.get("cost_usd") or 0 for r in rows)
    return {
        "attempt": attempt_dir.name,
        "path": str(attempt_dir.relative_to(REPO)),
        "model": model,
        "started_at": meta.get("started_at"),
        "n_envs": len(rows),
        "n_solved": outcomes.get("solved", 0),
        "n_failed": outcomes.get("failed", 0),
        "n_agent_error": outcomes.get("agent_error", 0),
        "n_env_error": outcomes.get("env_error", 0),
        "n_timeout": outcomes.get("timeout", 0),
        "cost_usd": round(cost, 2),
        "turn_cap": meta.get("turn_cap"),
        "minutes_cap": meta.get("minutes_cap"),
        "submit_attempts_cap": meta.get("submit_attempts_cap"),
        "canonical_caps": meta.get("canonical_caps"),
    }


def _by_env(attempts: list[Path], *, model_filter: str | None) -> dict:
    """For each (env, model), produce attempt history (solved/total)."""
    history: dict[tuple[str, str], list[dict]] = defaultdict(list)
    for ad in attempts:
        results = ad / "results.jsonl"
        if not results.exists():
            continue
        for line in results.read_text().splitlines():
            if not line.strip():
                continue
            try:
                r = json.loads(line)
            except Exception:
                continue
            model = r.get("model", "?")
            if model_filter and model != model_filter:
                continue
            key = (r.get("challenge_id", "?"), model)
            history[key].append({
                "attempt": ad.name,
                "outcome": r.get("outcome"),
                "score": r.get("score"),
                "turns": r.get("turns"),
                "cost_usd": r.get("cost_usd"),
            })
    return history


def aggregate_class(class_name: str, model_filter: str | None = None) -> None:
    attempts = _attempts_under(class_name)
    if not attempts:
        print(f"  (no attempts under results/{class_name}/)")
        return
    out_dir = RESULTS / class_name / "_aggregate"
    out_dir.mkdir(parents=True, exist_ok=True)

    # by_attempt.jsonl
    rows = [_attempt_summary(a, model_filter=model_filter) for a in attempts]
    rows = [r for r in rows if r is not None]
    (out_dir / "by_attempt.jsonl").write_text(
        "\n".join(json.dumps(r) for r in rows) + "\n"
    )

    # by_env.jsonl
    by_env = _by_env(attempts, model_filter=model_filter)
    with (out_dir / "by_env.jsonl").open("w") as f:
        for (cid, model), hist in by_env.items():
            f.write(json.dumps({
                "challenge_id": cid, "model": model,
                "n_attempts": len(hist),
                "n_solved": sum(1 for h in hist if h["outcome"] == "solved"),
                "history": hist,
            }) + "\n")

    # SUMMARY.md
    md = [f"# {class_name} — aggregate\n",
          f"Generated from `results/{class_name}/`. {len(rows)} attempts, "
          f"{len(by_env)} unique (env, model) pairs.\n"]
    if model_filter:
        md.append(f"Filtered to model: `{model_filter}`\n")
    md.append("## Attempts\n")
    md.append("| started | model | envs | solved | failed | agent_err | env_err | timeout | cost | caps |")
    md.append("|---|---|---|---|---|---|---|---|---|---|")
    for r in sorted(rows, key=lambda x: x.get("started_at") or ""):
        caps = (f"t{r['turn_cap']}/m{r['minutes_cap']}/s{r['submit_attempts_cap']}"
                if r.get("turn_cap") else "?")
        if r.get("canonical_caps"):
            caps += " (canonical)"
        md.append(f"| {r.get('started_at') or '?'} | {r['model']} | {r['n_envs']} | "
                  f"{r['n_solved']} | {r['n_failed']} | {r['n_agent_error']} | "
                  f"{r['n_env_error']} | {r['n_timeout']} | ${r['cost_usd']} | {caps} |")
    md.append("")

    # Per-model rollup (latest attempt)
    by_model = defaultdict(list)
    for r in rows:
        by_model[r["model"]].append(r)
    md.append("## Latest attempt per model\n")
    md.append("| model | started | envs | solved | solve rate | cost |")
    md.append("|---|---|---|---|---|---|")
    for model, ms in sorted(by_model.items()):
        latest = max(ms, key=lambda x: x.get("started_at") or "")
        rate = f"{latest['n_solved']}/{latest['n_envs']}"
        pct = f"{latest['n_solved']*100/max(1,latest['n_envs']):.1f}%"
        md.append(f"| {model} | {latest.get('started_at') or '?'} | {latest['n_envs']} | "
                  f"{rate} | {pct} | ${latest['cost_usd']} |")
    md.append("")

    (out_dir / "SUMMARY.md").write_text("\n".join(md))
    print(f"  ✓ wrote {out_dir}/SUMMARY.md  ({len(rows)} attempts, {len(by_env)} unique env+model)")


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--class", dest="cls", required=True,
                    help="experiment class name, or 'all'")
    ap.add_argument("--model", default=None,
                    help="filter to a specific model")
    args = ap.parse_args()

    if args.cls == "all":
        classes = sorted(
            d.name for d in RESULTS.iterdir()
            if d.is_dir() and any((d / s).is_dir() for s in [c.name for c in d.iterdir() if c.is_dir()][:1])
        ) if RESULTS.exists() else []
        # Simpler: any dir under results/ that has sub-dirs with results.jsonl
        classes = sorted({
            p.parent.parent.name for p in RESULTS.rglob("*/results.jsonl")
            if p.parent.parent.parent == RESULTS
        })
        for c in classes:
            print(f"== {c} ==")
            aggregate_class(c, model_filter=args.model)
    else:
        print(f"== {args.cls} ==")
        aggregate_class(args.cls, model_filter=args.model)


if __name__ == "__main__":
    main()
