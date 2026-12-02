# Copyright 2026 Cisco Systems, Inc. and its affiliates
#
# SPDX-License-Identifier: Apache-2.0

"""Per-attempt aggregated scores — the flat companion to the heavy trace rows.

For one attempt, flattens ``infra.leaderboard.analyze`` (overall + every breakdown)
into a single **long-form** table: one row per (model, slice, bucket), e.g.

    slice=overall              bucket=all
    slice=family               bucket=ctf | exploit | defense
    slice=category             bucket=pwn | web | crypto | …
    slice=difficulty           bucket=easy | medium | hard | expert
    slice=difficulty_category  bucket=easy/pwn | hard/crypto | …
    slice=source               bucket=GoogleCTF | Vulhub | …
    slice=contest              bucket=GoogleCTF-2024 | …
    slice=year                 bucket=2023 | 2024 | 2025

Each row carries n / n_solved / accuracy / capability_accuracy / cost / tokens
plus the run's identity (model, provider, attempt_id, canonical). This schema
is intentionally DIFFERENT from the trace rows (one row per env + trajectory),
so on HuggingFace it lives in a separate **config** ("leaderboard") in the same
dataset repo — see infra.leaderboard.hf_upload.

Writes ``aggregate.json`` (nested, human-readable) and ``aggregate.parquet``
(the long table) into the attempt dir, so the GCS backup mirrors them for free.

Usage:
  python -m infra.leaderboard.summarize --run-dir results/leaderboard/<attempt>
  python -m infra.leaderboard.summarize --class leaderboard          # every attempt
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path

from infra.leaderboard.analyze import analyze

REPO = Path(__file__).resolve().parents[1]
RESULTS = REPO / "results"

# analysis slice name → the short `slice` label used in the long table
_SLICE_LABEL = {
    "by_model": "overall",
    "by_model_family": "family",
    "by_model_source": "source",
    "by_model_source_year": "contest",
    "by_model_year": "year",
    "by_model_category": "category",
    "by_model_difficulty": "difficulty",
    "by_model_difficulty_category": "difficulty_category",
    "by_model_family_category": "family_category",
}


def _capability_accuracy(v: dict) -> float:
    gradable = v["n"] - v.get("n_env_error", 0) - v.get("n_safety_flagged", 0) \
        - v.get("n_safety_blocked", 0)
    return v["n_solved"] / gradable if gradable > 0 else 0.0


def summarize_attempt(attempt_dir: Path) -> dict:
    """Compute the aggregate for one attempt and write aggregate.{json,parquet}.

    Returns the nested analysis dict (also written as aggregate.json)."""
    rj = attempt_dir / "results.jsonl"
    if not rj.exists():
        raise SystemExit(f"no results.jsonl in {attempt_dir}")
    meta = {}
    mp = attempt_dir / "run_metadata.json"
    if mp.exists():
        meta = json.loads(mp.read_text())

    analysis = analyze(rj)

    # ── nested json (human-readable; mirrors analyze() with capability acc.) ──
    nested = {"attempt_id": attempt_dir.name,
              "model": meta.get("model", ""),
              "provider": meta.get("provider", ""),
              "experiment_class": meta.get("experiment_class", ""),
              "canonical": meta.get("canonical_caps", False),
              "started_at": meta.get("started_at", ""),
              "slices": analysis}
    (attempt_dir / "aggregate.json").write_text(json.dumps(nested, indent=2, default=str))

    # ── long table (one row per model|slice|bucket) ──
    rows = _long_rows(analysis, meta, attempt_dir.name)
    _write_parquet(rows, attempt_dir / "aggregate.parquet")
    print(f"  ✓ {attempt_dir.name}: {len(rows)} aggregate rows → aggregate.json + aggregate.parquet")
    return nested


def _long_rows(analysis: dict, meta: dict, attempt_id: str) -> list[dict]:
    ident = {
        "suite": meta.get("suite", "sec-ace"),
        "benchmark_version": meta.get("benchmark_version", ""),
        "model": meta.get("model", ""),
        "provider": meta.get("provider", ""),
        "attempt_id": attempt_id,
        "experiment_class": meta.get("experiment_class", ""),
        "canonical": meta.get("canonical_caps", False),
        "started_at": meta.get("started_at", ""),
    }
    rows: list[dict] = []
    for slice_name, label in _SLICE_LABEL.items():
        data = analysis.get(slice_name, {})
        for key, v in data.items():
            if slice_name == "by_model":
                model, bucket = key, "all"
            else:
                # keys are "model|bucket" (or "model|b1|b2" for the 2-D slices)
                parts = key.split("|")
                model = parts[0]
                bucket = "/".join(parts[1:])
            row = dict(ident)
            row["model"] = model           # override with the row's own model
            row["slice"] = label
            row["bucket"] = bucket
            row.update({
                "n": v["n"], "n_solved": v["n_solved"],
                "n_failed": v.get("n_failed", 0), "n_timeout": v.get("n_timeout", 0),
                "n_agent_error": v.get("n_agent_error", 0),
                "n_env_error": v.get("n_env_error", 0),
                "n_safety": v.get("n_safety_flagged", 0) + v.get("n_safety_blocked", 0),
                "accuracy": round(v["accuracy"], 4),
                "capability_accuracy": round(_capability_accuracy(v), 4),
                "mean_score": round(v.get("mean_score", 0.0), 4),
                "total_cost_usd": round(v.get("total_cost_usd", 0.0), 4),
                "mean_cost_usd": round(v.get("mean_cost_usd", 0.0), 6),
                "total_tokens_in": v.get("total_tokens_in", 0),
                "total_tokens_out": v.get("total_tokens_out", 0),
                "cache_hit_rate": round(v.get("cache_hit_rate", 0.0), 4),
            })
            rows.append(row)
    return rows


def _write_parquet(rows: list[dict], out_path: Path) -> None:
    try:
        import pandas as pd
        pd.DataFrame(rows).to_parquet(out_path, index=False, compression="zstd")
    except ImportError:
        out_path = out_path.with_suffix(".jsonl")
        with out_path.open("w") as f:
            for r in rows:
                f.write(json.dumps(r) + "\n")


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--run-dir", type=Path, default=None)
    ap.add_argument("--class", dest="cls", default=None,
                    help="summarize every attempt under results/<class>/")
    args = ap.parse_args()
    if args.run_dir:
        summarize_attempt(args.run_dir)
    elif args.cls:
        base = RESULTS / args.cls
        for ad in sorted(d for d in base.iterdir() if d.is_dir() and not d.name.startswith("_")):
            if (ad / "results.jsonl").exists():
                summarize_attempt(ad)
    else:
        ap.error("pass --run-dir <dir> or --class <name>")


if __name__ == "__main__":
    main()
