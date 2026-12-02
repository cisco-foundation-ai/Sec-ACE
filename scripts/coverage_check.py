#!/usr/bin/env python3

# Copyright 2026 Cisco Systems, Inc. and its affiliates
#
# SPDX-License-Identifier: Apache-2.0

"""Coverage check — which envs in a data root did a run NOT cover?

Catches a completeness blind spot the per-env status check CANNOT see:
**never-scheduled** envs. An env that was never put in the run's scope leaves no
row at all, so a run can report "every row is a valid result" while silently
missing whole envs. This really happened: a Sonnet run reported complete at 4,219
rows but had never scheduled the 3 `defense/splunk-bots/*` envs (its splunk phase
came up empty) — gpt-oss's run covered all 4,222. Two models are only comparable
when both cover the SAME set.

This enumerates the authoritative env set from the data root using the canonical
**top-most-challenge.yaml** rule (a dir is an env iff no ancestor dir is also an
env — this drops nested `.../files`, `.../server`, `.../deployment_files/*`
sub-yamls that a naive `find` would wrongly count), then diffs it against the
run's results.jsonl challenge_ids.

Usage:
  python scripts/coverage_check.py --root <CHALLENGES> --run results/<class>/<slug>
  # prints missing challenge_ids to stdout (one per line); exit 1 if any missing.
  # --jsonl → emit {"challenge_id": ...} lines, ready to pipe to SCENARIOS_FROM.
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path


def expected_ids(root: Path) -> set[str]:
    """Authoritative env set: dirs holding a challenge.yaml/task.yaml, keeping only
    the top-most (an env is never nested inside another env)."""
    dirs = ({y.parent for y in root.rglob("challenge.yaml")}
            | {y.parent for y in root.rglob("task.yaml")})
    return {str(d.relative_to(root)) for d in dirs
            if not any(a in dirs for a in d.parents)}


def covered_ids(run_dir: Path) -> set[str]:
    out = set()
    for line in (run_dir / "results.jsonl").read_text().splitlines():
        line = line.strip()
        if line:
            out.add(json.loads(line)["challenge_id"])
    return out


def main(argv=None) -> None:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--root", required=True, type=Path, help="data root (CHALLENGES)")
    ap.add_argument("--run", required=True, type=Path, help="run-dir with results.jsonl")
    ap.add_argument("--jsonl", action="store_true",
                    help="emit {'challenge_id': ...} lines for SCENARIOS_FROM")
    args = ap.parse_args(argv)

    exp = expected_ids(args.root)
    cov = covered_ids(args.run)
    missing = sorted(exp - cov)
    print(f"# expected {len(exp)} · covered {len(cov)} · MISSING {len(missing)}",
          file=sys.stderr)
    for m in missing:
        print(json.dumps({"challenge_id": m}) if args.jsonl else m)
    sys.exit(1 if missing else 0)


if __name__ == "__main__":
    main()
