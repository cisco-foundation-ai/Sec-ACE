#!/usr/bin/env python3

# Copyright 2026 Cisco Systems, Inc. and its affiliates
#
# SPDX-License-Identifier: Apache-2.0

"""Generate a leaderboard from results/<class>/ attempts.

For each model that has at least one attempt under the class, use the
LATEST attempt (by started_at) and rank by solve rate. Writes
``results/<class>/_aggregate/LEADERBOARD.md``.

Usage:
  python3 infra/leaderboard/render.py --class canonical
  python3 infra/leaderboard/render.py --class eval-full --family ctf
"""
from __future__ import annotations

import argparse
import json
from collections import Counter, defaultdict
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
RESULTS = REPO / "results"


def _attempts_under(class_name: str) -> list[Path]:
    base = RESULTS / class_name
    if not base.exists():
        return []
    return sorted(d for d in base.iterdir()
                  if d.is_dir() and not d.name.startswith("_"))


def _load(attempt: Path):
    meta = {}
    try:
        meta = json.loads((attempt / "run_metadata.json").read_text())
    except Exception:
        pass
    rows = []
    rj = attempt / "results.jsonl"
    if rj.exists():
        for line in rj.read_text().splitlines():
            if line.strip():
                try:
                    rows.append(json.loads(line))
                except Exception:
                    pass
    return meta, rows


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--class", dest="cls", required=True)
    ap.add_argument("--family", default=None, help="filter to a family")
    args = ap.parse_args()

    attempts = _attempts_under(args.cls)
    if not attempts:
        print(f"  (no attempts under results/{args.cls}/)")
        return

    # Group by model, pick latest per model
    by_model: dict[str, tuple[Path, dict, list]] = {}
    for ad in attempts:
        meta, rows = _load(ad)
        model = meta.get("model", "?")
        cur = by_model.get(model)
        if cur is None or (meta.get("started_at") or "") > (cur[1].get("started_at") or ""):
            by_model[model] = (ad, meta, rows)

    # Build per-model stats
    table = []
    for model, (ad, meta, rows) in sorted(by_model.items()):
        rs = [r for r in rows
              if args.family is None or r.get("challenge_family") == args.family]
        n = len(rs)
        solved = sum(1 for r in rs if r.get("outcome") == "solved")
        agent_err = sum(1 for r in rs if r.get("outcome") == "agent_error")
        cost = sum(r.get("cost_usd") or 0 for r in rs)
        table.append({
            "model": model,
            "attempt": ad.name,
            "started_at": meta.get("started_at", ""),
            "n_envs": n,
            "solved": solved,
            "solve_rate": (solved / n * 100) if n else 0.0,
            "agent_err": agent_err,
            "cost_usd": cost,
            "caps_canonical": meta.get("canonical_caps"),
        })

    table.sort(key=lambda x: -x["solve_rate"])

    out_dir = RESULTS / args.cls / "_aggregate"
    out_dir.mkdir(parents=True, exist_ok=True)
    out_path = out_dir / ("LEADERBOARD.md" if args.family is None
                          else f"LEADERBOARD-{args.family}.md")

    md = [f"# Leaderboard — {args.cls}",
          f"{'(family: '+args.family+')' if args.family else ''}",
          "",
          f"Latest attempt per model. {len(table)} models.\n",
          "| Rank | Model | Solve rate | Solved/Total | Agent err | Cost | Caps | Attempt |",
          "|---|---|---|---|---|---|---|---|"]
    for i, r in enumerate(table, 1):
        caps = "canonical" if r["caps_canonical"] else "non-canonical"
        md.append(f"| {i} | `{r['model']}` | {r['solve_rate']:.1f}% | "
                  f"{r['solved']}/{r['n_envs']} | {r['agent_err']} | "
                  f"${r['cost_usd']:.2f} | {caps} | `{r['attempt']}` |")
    out_path.write_text("\n".join(md) + "\n")
    print(f"  ✓ wrote {out_path}")


if __name__ == "__main__":
    main()
