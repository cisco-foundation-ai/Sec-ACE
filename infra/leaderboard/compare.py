#!/usr/bin/env python3

# Copyright 2026 Cisco Systems, Inc. and its affiliates
#
# SPDX-License-Identifier: Apache-2.0

"""Compare a model's attempts across runs — variance / regression detection.

For each env, show which attempts the model solved it on. A model that
sometimes solves and sometimes fails the same env is a high-variance
signal (capability borderline OR flaky env).

Usage:
  python3 infra/leaderboard/compare.py --class eval-full --model gpt-5.4-mini
  python3 infra/leaderboard/compare.py --class canonical --model claude-opus-4-7

Output:
  results/<class>/_aggregate/COMPARE-<model>.md
"""
from __future__ import annotations

import argparse
import json
from collections import defaultdict
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
RESULTS = REPO / "results"


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--class", dest="cls", required=True)
    ap.add_argument("--model", required=True)
    args = ap.parse_args()

    base = RESULTS / args.cls
    attempts = sorted(d for d in base.iterdir()
                      if d.is_dir() and not d.name.startswith("_"))

    # For each (env, attempt), capture outcome
    history: dict[str, dict[str, dict]] = defaultdict(dict)
    attempt_meta = {}
    for ad in attempts:
        try:
            meta = json.loads((ad / "run_metadata.json").read_text())
        except Exception:
            meta = {}
        if meta.get("model") != args.model:
            continue
        attempt_meta[ad.name] = meta
        rj = ad / "results.jsonl"
        if not rj.exists():
            continue
        for line in rj.read_text().splitlines():
            if not line.strip():
                continue
            try:
                r = json.loads(line)
            except Exception:
                continue
            history[r["challenge_id"]][ad.name] = {
                "outcome": r.get("outcome"),
                "score": r.get("score"),
                "turns": r.get("turns"),
            }

    if not history:
        print(f"  no attempts for model {args.model!r} under {args.cls}")
        return

    # Build matrix table
    attempt_ids = sorted(attempt_meta.keys())
    out_dir = base / "_aggregate"
    out_dir.mkdir(parents=True, exist_ok=True)
    safe_model = args.model.replace("/", "_")
    out_path = out_dir / f"COMPARE-{safe_model}.md"

    md = [f"# {args.cls} — {args.model} across {len(attempt_ids)} attempts\n"]
    md.append("Each row is an env; each column is an attempt (in chronological order). ")
    md.append("`✓` = solved, `✗` = failed, `!` = agent_error, `T` = timeout, `E` = env_error, blank = not run.\n")

    md.append("| env | " + " | ".join(a.split("__")[0][:13] for a in attempt_ids) + " |")
    md.append("|---|" + "|".join(["---"] * len(attempt_ids)) + "|")
    for cid in sorted(history.keys()):
        cells = []
        for a in attempt_ids:
            v = history[cid].get(a)
            if not v:
                cells.append("")
            else:
                o = v["outcome"]
                cells.append({"solved": "✓", "failed": "✗",
                              "agent_error": "!", "timeout": "T",
                              "env_error": "E"}.get(o, "?"))
        md.append(f"| `{cid}` | " + " | ".join(cells) + " |")

    out_path.write_text("\n".join(md) + "\n")
    print(f"  ✓ wrote {out_path}")

    # High-variance envs
    flaky = []
    for cid, byattempt in history.items():
        outcomes = {v["outcome"] for v in byattempt.values()}
        if outcomes.intersection({"solved"}) and outcomes - {"solved"}:
            flaky.append((cid, byattempt))
    if flaky:
        print(f"  ⚠ {len(flaky)} env(s) had mixed solved/non-solved outcomes — see file")


if __name__ == "__main__":
    main()
