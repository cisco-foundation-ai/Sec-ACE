#!/usr/bin/env python3
# Copyright 2026 Cisco Systems, Inc. and its affiliates
# SPDX-License-Identifier: Apache-2.0
"""Materialize the GHSA `grading_tasks/` layout from the shipped release data.

The release ships, per task, the agent-facing bundle in
`<DATA_ROOT>/ghsa-swebench/tasks/<id>/` (Dockerfile, repo/, run.sh, agent_task.json)
and the grading keys — the gold `patch`, the hidden `test_patch`, and
`FAIL_TO_PASS` — in `<DATA_ROOT>/ghsa-swebench/ghsa_swebench.jsonl`.

`grade_predictions.py` (invoked by `scripts/grade_ghsa.sh`) expects those combined
into a per-task `grading_tasks/<phase>/<id>/{task.json, patch.diff, test_patch.diff,
Dockerfile, run.sh, repo/}` dir. This script writes that layout, so grading works
on the shipped data without the internal `grading_tasks/` tree.

Usage:
    python infra/ghsa/materialize_grading_tasks.py --data-root <DATA_ROOT> [--filter REGEX]
    # then:
    GHSA_TASKS_ROOT=<DATA_ROOT>/ghsa-swebench/grading_tasks \
      scripts/grade_ghsa.sh results/<ghsa-run>
"""
from __future__ import annotations

import argparse
import json
import os
import re
from pathlib import Path


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--data-root", required=True, type=Path,
                    help="extracted dataset dir (contains ghsa-swebench/)")
    ap.add_argument("--phase", default="release", help="grading_tasks/<phase> subdir name")
    ap.add_argument("--filter", default="", help="regex on instance_id (default: all)")
    args = ap.parse_args()

    ghsa = args.data_root / "ghsa-swebench"
    jsonl = ghsa / "ghsa_swebench.jsonl"
    tasks = ghsa / "tasks"
    out_root = ghsa / "grading_tasks" / args.phase
    if not jsonl.exists():
        raise SystemExit(f"missing {jsonl}")
    pat = re.compile(args.filter) if args.filter else None

    rows = {}
    for line in jsonl.read_text().splitlines():
        if not line.strip():
            continue
        r = json.loads(line)
        rows[r["instance_id"]] = r

    made, skipped = 0, 0
    for iid, r in rows.items():
        if pat and not pat.search(iid):
            continue
        tdir = tasks / iid
        if not (tdir / "Dockerfile").exists() or not (tdir / "run.sh").exists():
            skipped += 1
            continue
        gold = r.get("patch") or ""
        test_patch = r.get("test_patch") or ""
        if not test_patch.strip():
            skipped += 1
            continue
        dst = out_root / iid
        dst.mkdir(parents=True, exist_ok=True)
        # canonical_task_dir requires task.json + patch.diff + test_patch.diff + Dockerfile.
        (dst / "task.json").write_text(json.dumps({
            "instance_id": iid,
            "repo": r.get("repo"),
            "base_commit": r.get("base_commit"),
            "FAIL_TO_PASS": r.get("FAIL_TO_PASS"),
            "PASS_TO_PASS": r.get("PASS_TO_PASS"),
            # classify() reads these from task.json (non-empty test_patch gates the
            # grade; empty => "missing_test_patch"). The actual apply uses the .diff.
            "patch": gold,
            "test_patch": test_patch,
        }, indent=2))
        (dst / "patch.diff").write_text(gold if gold.endswith("\n") or not gold else gold + "\n")
        (dst / "test_patch.diff").write_text(test_patch if test_patch.endswith("\n") else test_patch + "\n")
        (dst / "Dockerfile").write_text((tdir / "Dockerfile").read_text())
        (dst / "run.sh").write_text((tdir / "run.sh").read_text())
        # repo/ is only read by the from-scratch grade path (no prebuilt ghsa-eval
        # image). Symlink it to avoid duplicating the heavy tree.
        repo_link = dst / "repo"
        if (tdir / "repo").is_dir() and not repo_link.exists():
            os.symlink((tdir / "repo").resolve(), repo_link)
        made += 1
    print(f"materialized {made} grading task(s) under {out_root} (skipped {skipped})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
