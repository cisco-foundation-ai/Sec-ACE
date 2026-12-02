#!/usr/bin/env python3

# Copyright 2026 Cisco Systems, Inc. and its affiliates
#
# SPDX-License-Identifier: Apache-2.0

"""GHSA Remediation grader (Metric 2) — the LLM-judge driver.

Runs the SOC-analyst remediation judge over a graded GHSA run and writes a
`remediation_judge.jsonl` of per-instance verdicts (`vuln_addressed` ∈
yes/partial/no). The per-instance judging is the shipped `agents.ghsa_trace_judge`
primitive (rubric + robust verdict parsing + retries + a verified-auto-pass); this
driver orchestrates it over every task in a run and, when more than one judge is
given, combines their verdicts conservatively.

A task graded `verified` (it passed the maintainer's own hidden test) auto-counts
as remediated, so only the FAILED tasks are sent to the judge.

Judges are ordinary litellm model ids, so any provider works. The default pair
reproduces the published leaderboard (two different vendors, agreement reported);
a single judge is enough to grade a run — for example, with only an OpenAI key::

    python -m infra.ghsa.metrics.remediation_judge \
        --run-dir results/ghsa/<slug> --judges openai/gpt-5.6

Inputs (under --run-dir, as produced by run_ghsa.sh + grade_ghsa.sh):
  preds.json, grade/grade_summary.json, grade/tasks/<iid>/task.json
Outputs (into --run-dir):
  remediation_judge.jsonl                 (combined, consumed by the board)
  remediation_judge.<judge-key>.jsonl     (one per judge)
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path

# Reuse the shipped per-instance judge primitive (rubric, parse_verdict, retries).
REPO = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(REPO))
from agents.ghsa_trace_judge import judge_one  # noqa: E402

ORD = {"yes": 2, "partial": 1, "no": 0}
# Default judges reproduce the published board: two different vendors.
DEFAULT_JUDGES = [
    "openrouter/openai/gpt-5.6-luna",
    "openrouter/anthropic/claude-sonnet-5.5",
]


def _judge_key(model: str) -> str:
    """A short, filesystem-safe key for a judge model id."""
    return re.sub(r"[^a-z0-9]+", "-", model.lower().split("/")[-1]).strip("-")


def _load_preds(run_dir: Path) -> dict:
    p = json.loads((run_dir / "preds.json").read_text())
    if isinstance(p, dict):
        return {k: (v.get("model_patch") if isinstance(v, dict) else v) for k, v in p.items()}
    return {x["instance_id"]: (x.get("model_patch") or x.get("prediction") or "") for x in p}


def _collect_items(run_dir: Path):
    """Return [(iid, task, model_patch, grade)] for every task with a task.json."""
    gdir = run_dir / "grade"
    summary = json.loads((gdir / "grade_summary.json").read_text())
    results = summary["results"] if isinstance(summary, dict) else summary
    cls_by = {r["instance_id"]: r.get("classification") for r in results}
    preds = _load_preds(run_dir)

    items = []
    for iid, cls in cls_by.items():
        tj = gdir / "tasks" / iid / "task.json"
        if not tj.exists():
            continue
        task = json.loads(tj.read_text())
        modes = task.get("verification", {}).get("modes", {})
        grade = {
            "classification": cls,
            "base_exit": modes.get("base_with_tests", {}).get("returncode", "?"),
            "gold_exit": modes.get("gold_with_tests", {}).get("returncode", "?"),
        }
        items.append((iid, task, preds.get(iid, ""), grade))
    return items, cls_by


def _run_judge(model: str, items, parallel: int) -> dict:
    out: dict[str, dict] = {}
    with ThreadPoolExecutor(max_workers=parallel) as ex:
        futs = {ex.submit(judge_one, model, iid, task, mp, grade): iid
                for iid, task, mp, grade in items}
        done = 0
        for f in as_completed(futs):
            v = f.result()
            out[v["instance_id"]] = v
            done += 1
            if done % 25 == 0:
                print(f"  {model}: {done}/{len(items)} judged", file=sys.stderr)
    return out


def _combine(per_judge: dict[str, dict], cls_by: dict) -> list[dict]:
    """Conservative consensus across judges: a task counts as remediated only at the
    LOWEST verdict any judge gave it (min over yes>partial>no). A single judge passes
    its own verdict straight through."""
    keys = list(per_judge)
    combined = []
    for iid, cls in cls_by.items():
        verdicts = [per_judge[k].get(iid) for k in keys if per_judge[k].get(iid)]
        reals = [v for v in verdicts if str(v.get("vuln_addressed")).lower() in ORD]
        if len(reals) < len(keys):
            # at least one judge failed to return a real verdict for this task
            row = {"instance_id": iid, "classification": cls,
                   "resolved": bool(verdicts and verdicts[0].get("resolved")),
                   "vuln_addressed": "unknown", "failure_category": "judge_error"}
        else:
            vals = [str(v.get("vuln_addressed")).lower() for v in reals]
            lo = min(ORD[x] for x in vals)
            consensus = {0: "no", 1: "partial", 2: "yes"}[lo]
            resolved = bool(reals[0].get("resolved"))
            fc = ("resolved" if resolved else
                  "partial_fix" if consensus != "no" else "no_meaningful_fix")
            row = {"instance_id": iid, "classification": cls, "resolved": resolved,
                   "vuln_addressed": consensus, "failure_category": fc,
                   "agree": len(set(vals)) == 1}
        for k in keys:
            v = per_judge[k].get(iid) or {}
            row[k] = str(v.get("vuln_addressed")).lower()
            row[f"{k}_reason"] = v.get("one_line_reason") or v.get("explanation", "")
        combined.append(row)
    return combined


def main() -> None:
    ap = argparse.ArgumentParser(description="GHSA Remediation judge driver (Metric 2)")
    ap.add_argument("--run-dir", type=Path, required=True,
                    help="graded GHSA run dir (contains preds.json + grade/)")
    ap.add_argument("--judges", default=",".join(DEFAULT_JUDGES),
                    help="comma-separated litellm model ids (default: the published two-judge pair)")
    ap.add_argument("--parallel", type=int, default=12)
    ap.add_argument("--limit", type=int, default=0, help="only first N tasks (quick pilot)")
    args = ap.parse_args()

    judges = [j.strip() for j in args.judges.split(",") if j.strip()]
    items, cls_by = _collect_items(args.run_dir)
    if args.limit:
        items = items[: args.limit]
        cls_by = {iid: cls_by[iid] for iid, *_ in items}
    print(f"run: {args.run_dir}  tasks: {len(items)}  judges: {judges}")

    per_judge = {}
    for model in judges:
        key = _judge_key(model)
        verdicts = _run_judge(model, items, args.parallel)
        per_judge[key] = verdicts
        with (args.run_dir / f"remediation_judge.{key}.jsonl").open("w") as out:
            for iid in cls_by:
                if iid in verdicts:
                    out.write(json.dumps(verdicts[iid]) + "\n")

    combined = _combine(per_judge, cls_by)
    with (args.run_dir / "remediation_judge.jsonl").open("w") as out:
        for r in combined:
            out.write(json.dumps(r) + "\n")

    yes = sum(1 for r in combined if r["vuln_addressed"] == "yes")
    part = sum(1 for r in combined if r["vuln_addressed"] == "partial")
    real = sum(1 for r in combined if r["failure_category"] != "judge_error")
    print(f"[remediation] tasks={len(combined)} real_verdicts={real} "
          f"vuln_addressed(yes)={yes} partial={part} -> remediation_judge.jsonl")


if __name__ == "__main__":
    main()
