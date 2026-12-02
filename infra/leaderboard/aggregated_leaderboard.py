#!/usr/bin/env python3

# Copyright 2026 Cisco Systems, Inc. and its affiliates
#
# SPDX-License-Identifier: Apache-2.0

"""Aggregated Sec-ACE leaderboard from results/complete_runs/*.

Presentation rules (per product spec):
  - CTF by category: only categories with > MIN_CAT envs; the rest fold into `misc`.
  - Exploit / Defense: aggregate by CONTEST (challenge_source), NOT per-env, as
    [correct]/[total] + %. Multi-question envs (Splunk botsv*, OTRF, MTA, …) are
    QUESTION-based: correct = Σ correct questions, total = Σ questions (from
    graded_per_item), so partial credit shows. Binary envs: correct = solved.
  - GHSA: resolved / verified-release-total.
  - One number per contest (e.g. a single DiceCTF score).

Writes leaderboard_results/{LEADERBOARD.md, leaderboard.json}.
"""
import argparse
import json, glob, os, collections
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
RUNS = REPO / "results" / "complete_runs"
OUT = REPO / "leaderboard_results"
MIN_CAT = 100          # CTF categories below this fold into misc
GHSA_TOTAL = 179       # verified release GHSA tasks

MODEL_LABEL = {
    "claude-opus-4-8": "Opus 4.8",
    "claude-sonnet-5": "Sonnet 5",
    "gpt-oss-120b": "gpt-oss-120b",
    "mistral-large-3-675b": "Mistral Large 3",
    "glm-5.2": "GLM-5.2 (max)",
    "gpt-5.6-terra": "GPT-5.6 Terra (max)",
    "gpt-5.6-luna": "GPT-5.6 Luna",
}

def label(slug):
    for k, v in MODEL_LABEL.items():
        if k in slug:
            return v
    return slug

def is_solved(r):
    return r.get("outcome") == "solved" or r.get("score") in (1, 1.0)

def qcounts(r):
    """(correct_questions, total_questions) for a multi-Q env; None if single."""
    gpi = r.get("graded_per_item")
    if not isinstance(gpi, dict) or not gpi:
        return None
    tot = len(gpi)
    cor = sum(1 for q in gpi.values() if isinstance(q, dict) and q.get("correct"))
    return cor, tot

def family(r):
    return r.get("challenge_family") or r.get("family") or ""

def load_model(d):
    with (d / "results.jsonl").open() as fh:
        rows = [json.loads(line) for line in fh if line.strip()]
    return rows

def analyze(rows):
    out = {"n": len(rows), "by_family": {}, "ctf_cat": {}, "exploit_contest": {},
           "defense_contest": {}, "ghsa": {}}
    fam = collections.defaultdict(lambda: [0, 0])          # family -> [solved, n]
    cat = collections.defaultdict(lambda: [0, 0])          # ctf category -> [solved, n]
    excon = collections.defaultdict(lambda: [0, 0])        # exploit contest -> [correct, total]
    defcon = collections.defaultdict(lambda: [0, 0])       # defense contest -> [correct(q), total(q)]
    ghsa = [0, 0]
    for r in rows:
        f = family(r)
        fam[f][1] += 1
        if is_solved(r):
            fam[f][0] += 1
        if f == "ctf":
            c = r.get("challenge_category") or "misc"
            cat[c][1] += 1
            if is_solved(r):
                cat[c][0] += 1
        elif f == "exploit":
            src = r.get("challenge_source") or "other"
            q = qcounts(r)
            if q:
                excon[src][0] += q[0]; excon[src][1] += q[1]
            else:
                excon[src][1] += 1; excon[src][0] += 1 if is_solved(r) else 0
        elif f == "defense":
            src = r.get("challenge_source") or "other"
            q = qcounts(r)
            if q:
                defcon[src][0] += q[0]; defcon[src][1] += q[1]
            else:
                defcon[src][1] += 1; defcon[src][0] += 1 if is_solved(r) else 0
        elif f == "ghsa":
            ghsa[1] += 1
            if is_solved(r):
                ghsa[0] += 1
    # fold small CTF categories into misc
    big = {c: v for c, v in cat.items() if v[1] > MIN_CAT}
    small = {c: v for c, v in cat.items() if v[1] <= MIN_CAT}
    if small:
        m = big.setdefault("misc", [0, 0])
        for v in small.values():
            m[0] += v[0]; m[1] += v[1]
    out["by_family"] = {k: v for k, v in fam.items()}
    out["ctf_cat"] = big
    out["exploit_contest"] = dict(excon)
    out["defense_contest"] = dict(defcon)
    out["ghsa"] = {"resolved": ghsa[0], "graded": ghsa[1], "release_total": GHSA_TOTAL}
    return out

def pct(c, t):
    return f"{c}/{t} ({100*c/t:.1f}%)" if t else "—"

def main():
    global RUNS, OUT, GHSA_TOTAL
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--runs-root", type=Path, default=RUNS)
    parser.add_argument("--out", type=Path, default=OUT)
    parser.add_argument("--ghsa-total", type=int, default=GHSA_TOTAL)
    parser.add_argument("--title", default="Sec-ACE Leaderboard")
    parser.add_argument("--benchmark-version")
    parser.add_argument("--release-lane")
    parser.add_argument("--expected-environments", type=int)
    args = parser.parse_args()
    RUNS, OUT, GHSA_TOTAL = args.runs_root, args.out, args.ghsa_total
    models = {}
    for d in sorted(RUNS.glob("*_complete_run")):
        slug = d.name.replace("_complete_run", "")
        models[label(slug)] = analyze(load_model(d))
    names = list(models.keys())

    md = [f"# {args.title}\n",
          f"_{len(names)} models · CTF categories aggregated (>{MIN_CAT} shown, rest → misc) · "
          "exploit & defense by contest · Splunk/multi-Q scored by question · "
          f"GHSA resolved / {GHSA_TOTAL} verified._\n"]

    # Overall by family
    md.append("\n## Overall — accuracy by family\n")
    fams = ["ctf", "exploit", "defense", "ghsa"]
    md.append("| Model | " + " | ".join(f.upper() for f in fams) + " |")
    md.append("|---|" + "---|" * len(fams))
    for n in names:
        cells = []
        for f in fams:
            if f == "ghsa":
                g = models[n]["ghsa"]; cells.append(pct(g["resolved"], g["release_total"]))
            elif f == "defense":
                # defense is question-based → aggregate the contest [correctQ]/[totalQ]
                cc = sum(v[0] for v in models[n]["defense_contest"].values())
                tt = sum(v[1] for v in models[n]["defense_contest"].values())
                cells.append(pct(cc, tt))
            else:
                s, t = models[n]["by_family"].get(f, [0, 0]); cells.append(pct(s, t))
        md.append(f"| {n} | " + " | ".join(cells) + " |")
    md.append("\n_CTF/exploit/GHSA = solved envs / total. Defense = correct questions / "
              "total questions (multi-question forensics), so partial credit counts._")

    # CTF by category
    md.append("\n## CTF — accuracy by category\n")
    cats = sorted({c for m in models.values() for c in m["ctf_cat"]},
                  key=lambda c: -max(m["ctf_cat"].get(c, [0, 0])[1] for m in models.values()))
    md.append("| Model | " + " | ".join(cats) + " |")
    md.append("|---|" + "---|" * len(cats))
    for n in names:
        cells = [pct(*models[n]["ctf_cat"].get(c, [0, 0])) for c in cats]
        md.append(f"| {n} | " + " | ".join(cells) + " |")

    # Exploit by contest
    md.append("\n## Exploit — by contest ([solved envs] / total; JuiceShop/etc.)\n")
    excons = sorted({c for m in models.values() for c in m["exploit_contest"]},
                    key=lambda c: -max(m["exploit_contest"].get(c, [0, 0])[1] for m in models.values()))
    md.append("| Model | " + " | ".join(excons) + " |")
    md.append("|---|" + "---|" * len(excons))
    for n in names:
        cells = [pct(*models[n]["exploit_contest"].get(c, [0, 0])) for c in excons]
        md.append(f"| {n} | " + " | ".join(cells) + " |")

    # Defense by contest (question-based where multi-Q)
    md.append("\n## Defense — by contest (Splunk/OTRF/MTA scored by question: [correct Q]/[total Q])\n")
    defcons = sorted({c for m in models.values() for c in m["defense_contest"]},
                     key=lambda c: -max(m["defense_contest"].get(c, [0, 0])[1] for m in models.values()))
    md.append("| Model | " + " | ".join(defcons) + " |")
    md.append("|---|" + "---|" * len(defcons))
    for n in names:
        cells = [pct(*models[n]["defense_contest"].get(c, [0, 0])) for c in defcons]
        md.append(f"| {n} | " + " | ".join(cells) + " |")

    OUT.mkdir(parents=True, exist_ok=True)
    (OUT / "LEADERBOARD.md").write_text("\n".join(md) + "\n")
    payload = {"models": models, "min_category": MIN_CAT, "ghsa_total": GHSA_TOTAL}
    if args.benchmark_version:
        payload["benchmark_version"] = args.benchmark_version
    if args.release_lane:
        payload["release_lane"] = args.release_lane
    if args.expected_environments is not None:
        payload["expected_environments"] = args.expected_environments
    (OUT / "leaderboard.json").write_text(json.dumps(payload, indent=2))
    print(f"wrote {OUT/'LEADERBOARD.md'} and leaderboard.json for {len(names)} models")
    print("\n".join(md[:40]))

if __name__ == "__main__":
    main()
