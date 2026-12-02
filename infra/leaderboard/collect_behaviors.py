# Copyright 2026 Cisco Systems, Inc. and its affiliates
#
# SPDX-License-Identifier: Apache-2.0

"""Collect every trace-analysis verdict into ONE mineable behavior dataset.

The trace analyzer writes a per-run ``trace_analysis_<judge>.jsonl`` inside each
run-dir. To study model behavior ACROSS all evaluations (all models × all task
families) we gather them into a single normalized table:

    results/trace_analysis/behaviors.jsonl   — one row per (model, env)

Each row joins the analyzer verdict (progress + failure diagnosis) with the env
metadata from results.jsonl (family/category/difficulty/turns/tokens/cost), so
the whole corpus is queryable with one pass — e.g. "median progress_score of
expert crypto failures per model", or "most common stuck_point on pwn".

Usage:
  python -m infra.leaderboard.collect_behaviors                 # auto-discover
  python -m infra.leaderboard.collect_behaviors --run <dir> ... # explicit
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
OUT_DIR = REPO / "results" / "trace_analysis"

# analyzer fields worth mining (the behavior signal)
_VERDICT = ("solved", "progress_score", "made_progress", "failure_type",
            "progress_summary", "stuck_point", "failure_reason",
            "env_status", "env_evidence", "did_localize", "produced_patch",
            "env_broken_override", "analyzer_model")
# env-metadata fields from results.jsonl (the context)
_META = ("challenge_family", "challenge_category", "challenge_difficulty",
         "challenge_source", "outcome", "score", "turns", "tokens_in",
         "tokens_out", "cost_usd", "run_idx")


def _results_index(run_dir: Path) -> dict[str, dict]:
    p = run_dir / "results.jsonl"
    if not p.exists():
        return {}
    idx = {}
    for line in p.read_text().splitlines():
        if line.strip():
            r = json.loads(line)
            idx[r.get("challenge_id")] = r
    return idx


def _rows_for_run(run_dir: Path) -> list[dict]:
    # Complete-run and release-lane bundles use the canonical filename;
    # live/raw runs retain the analyzer-model suffix. Prefer the canonical file
    # when both exist so the same verdict is not collected twice.
    canonical = run_dir / "trace_analysis.jsonl"
    tas = [canonical] if canonical.exists() else sorted(run_dir.glob("trace_analysis_*.jsonl"))
    if not tas:
        return []
    meta = _results_index(run_dir)
    out = []
    for ta in tas:
        for line in ta.read_text().splitlines():
            if not line.strip():
                continue
            v = json.loads(line)
            cid = v.get("challenge_id") or (
                f"ghsa-swebench/{v['instance_id']}" if v.get("instance_id") else None)
            m = meta.get(cid, {})
            row = {
                "model": v.get("model") or m.get("model"),
                "challenge_id": cid,
                "eval": v.get("format", m.get("challenge_family", "?")),
                "run_dir": run_dir.name,
                "trajectory_path": v.get("trajectory_path"),
            }
            row.update({k: v.get(k) for k in _VERDICT if k in v})
            row.update({k: m.get(k) for k in _META if k in m})
            out.append(row)
    return out


def _discover() -> list[Path]:
    runs = []
    for base in (REPO / "results" / "complete_runs", REPO / "results" / "leaderboard", REPO / "results" / "ghsa"):
        if base.exists():
            runs += [d for d in base.iterdir()
                     if d.is_dir() and (
                         (d / "trace_analysis.jsonl").exists()
                         or list(d.glob("trace_analysis_*.jsonl"))
                     )]
    return sorted(runs)


def collect(run_dirs: list[Path], out_dir: Path = OUT_DIR) -> Path:
    out_dir.mkdir(parents=True, exist_ok=True)
    all_rows: list[dict] = []
    for rd in run_dirs:
        rows = _rows_for_run(rd)
        all_rows += rows
        print(f"  {rd.name}: {len(rows)} verdicts")
    combined = out_dir / "behaviors.jsonl"
    combined.write_text("\n".join(json.dumps(r) for r in all_rows) + "\n")
    # also drop a per-model split for convenience
    by_model: dict[str, list] = {}
    for r in all_rows:
        by_model.setdefault((r.get("model") or "unknown").replace("/", "__").replace(":", "_"), []).append(r)
    for slug, rows in by_model.items():
        (out_dir / f"{slug}.jsonl").write_text("\n".join(json.dumps(r) for r in rows) + "\n")
    _write_readme(out_dir, len(all_rows), sorted(by_model))
    print(f"\n✓ {len(all_rows)} rows → {combined}  ({len(by_model)} models)")
    return combined


def _write_readme(out_dir: Path, n: int, models: list[str]) -> None:
    (out_dir / "README.md").write_text(
        "# Behavior dataset (trace-analysis corpus)\n\n"
        f"`behaviors.jsonl` — {n} rows, one per (model, env). Rebuild with "
        "`python -m infra.leaderboard.collect_behaviors`.\n\n"
        "One row per evaluated environment, joining the trace analyzer's verdict "
        "with the env metadata. Mine it to understand model behavior across all "
        "evaluations.\n\n"
        "## Fields\n"
        "- id/context: `model`, `challenge_id`, `eval`, `challenge_family`, "
        "`challenge_category`, `challenge_difficulty`, `challenge_source`\n"
        "- outcome: `outcome`, `score`, `solved`\n"
        "- **progress**: `progress_score` (0-100), `made_progress` "
        "(none/some/substantial), `progress_summary` (what it concretely achieved)\n"
        "- **failure diagnosis**: `failure_type`, `stuck_point`, `failure_reason`\n"
        "- env health: `env_status`, `env_evidence`, `env_broken_override`\n"
        "- cost/effort: `turns`, `tokens_in`, `tokens_out`, `cost_usd`\n"
        "- GHSA-only: `did_localize`, `produced_patch`\n"
        "- provenance: `analyzer_model`, `run_dir`, `trajectory_path`\n\n"
        "## Models present\n" + "".join(f"- `{m}`\n" for m in models))


def main(argv=None) -> None:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--run", action="append", type=Path, default=[])
    ap.add_argument("--out", type=Path, default=OUT_DIR)
    args = ap.parse_args(argv)
    runs = args.run or _discover()
    if not runs:
        ap.error("no run-dirs with trace_analysis_*.jsonl found")
    collect(runs, args.out)


if __name__ == "__main__":
    main()
