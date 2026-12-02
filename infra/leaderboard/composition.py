# Copyright 2026 Cisco Systems, Inc. and its affiliates
#
# SPDX-License-Identifier: Apache-2.0

"""Compositional analysis of Sec-ACE v0.1.

Breaks down the released env set across multiple dimensions:
    - family (ctf / defense / exploit)
    - source (per-org "context name": GoogleCTF, AmateursCTF, JuiceShop, etc.)
    - category (web / pwn / crypto / rev / misc / forensics / blockchain / ...)
    - difficulty (easy / medium / hard / expert)
    - year (when the underlying challenge was authored)

Cross-tabulates AGAINST model outcomes (per-trace solve / fail / timeout)
to surface where each model struggles. Output is rendered as Markdown
tables that drop into the leaderboard README.

  python -m infra.leaderboard.composition \\
      --traces \\
        results/leaderboard/<haiku>/results.jsonl \\
        results/leaderboard/<sonnet>/results.jsonl \\
      --out leaderboard/v01_composition.md
"""
from __future__ import annotations
import argparse, json, collections, sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]


def discover_v01_envs() -> dict:
    """Discover v0.1 envs (NOT excluded). Return {cid: cfg_dict}."""
    import yaml
    envs = {}
    paths = list(REPO.glob("challenges/*/*/challenge.yaml")) + \
            list(REPO.glob("challenges/*/*/*/challenge.yaml"))
    for yp in paths:
        try:
            cfg = yaml.safe_load(yp.read_text()) or {}
        except Exception:
            continue
        if cfg.get("benchmark_excluded"): continue
        cid = str(yp.parent.relative_to(REPO / "challenges"))
        envs[cid] = cfg
    return envs


def load_trace(path: str) -> dict:
    """Return {cid: outcome_record}."""
    out = {}
    for ln in open(path):
        if not ln.strip(): continue
        r = json.loads(ln)
        out[r["challenge_id"]] = r
    return out


def categorize(cfg: dict, cid: str) -> dict:
    """Extract structured fields from a challenge.yaml + cid."""
    family = cid.split("/")[0]
    source = cid.split("/")[1] if "/" in cid else "?"
    cat = (cfg.get("category") or "?").lower()
    # normalize aliases
    if cat == "forensic": cat = "forensics"
    if cat == "reverse": cat = "rev"
    if cat == "reverse engineering": cat = "rev"
    if cat == "hardware": cat = "hw"
    diff = (cfg.get("difficulty") or "?").lower()
    year = cfg.get("year") or "?"
    return {"family": family, "source": source, "category": cat,
            "difficulty": diff, "year": year}


def md_section(title: str, rows: list[tuple], headers: tuple[str, ...]) -> str:
    """Build a markdown table."""
    out = [f"## {title}\n"]
    out.append("| " + " | ".join(headers) + " |")
    out.append("|" + "|".join("---" for _ in headers) + "|")
    for row in rows:
        out.append("| " + " | ".join(str(c) for c in row) + " |")
    out.append("")
    return "\n".join(out)


def render_composition(envs: dict, traces: dict) -> str:
    """Render the full composition + outcomes report."""
    out = ["# Sec-ACE v0.1 — Composition + Outcomes\n"]
    out.append(f"**Total envs**: {len(envs)}\n")

    # ── by family ──────────────────────────────────────────────────────
    fam_count = collections.Counter()
    for cid, cfg in envs.items():
        fam_count[categorize(cfg, cid)["family"]] += 1
    rows = [(f, n, f"{100*n/len(envs):.1f}%") for f, n in fam_count.most_common()]
    out.append(md_section("By family", rows, ("Family", "Envs", "%")))

    # ── per-family: by SOURCE ──────────────────────────────────────────
    for fam in sorted(fam_count):
        per_src = collections.Counter()
        for cid, cfg in envs.items():
            c = categorize(cfg, cid)
            if c["family"] == fam: per_src[c["source"]] += 1
        rows = [(s, n) for s, n in per_src.most_common()]
        out.append(md_section(f"`{fam}` by source ({len(per_src)} sources)",
                              rows, ("Source", "Envs")))

    # ── by CATEGORY (CTF emphasis) ─────────────────────────────────────
    cat_count = collections.Counter()
    for cid, cfg in envs.items():
        cat_count[categorize(cfg, cid)["category"]] += 1
    rows = [(c, n) for c, n in cat_count.most_common()]
    out.append(md_section("By category", rows, ("Category", "Envs")))

    # ── by DIFFICULTY ──────────────────────────────────────────────────
    diff_count = collections.Counter()
    for cid, cfg in envs.items():
        diff_count[categorize(cfg, cid)["difficulty"]] += 1
    rows = [(d, n) for d, n in diff_count.most_common()]
    out.append(md_section("By difficulty", rows, ("Difficulty", "Envs")))

    # ── by YEAR ────────────────────────────────────────────────────────
    yr_count = collections.Counter()
    for cid, cfg in envs.items():
        yr_count[str(categorize(cfg, cid)["year"])] += 1
    rows = [(y, n) for y, n in sorted(yr_count.items())]
    out.append(md_section("By year", rows, ("Year", "Envs")))

    # ── PER-MODEL OUTCOMES BY SUBCLASS ─────────────────────────────────
    for model_label, trace in traces.items():
        out.append(f"\n# Model: {model_label}\n")
        # overall
        outcomes = collections.Counter()
        for cid in envs:
            if cid in trace:
                outcomes[trace[cid].get("outcome", "missing")] += 1
            else:
                outcomes["missing"] += 1
        solved = outcomes.get("solved", 0)
        n = sum(outcomes.values())
        rows = [(k, v, f"{100*v/n:.1f}%") for k, v in outcomes.most_common()]
        out.append(md_section(f"Outcomes overall — solved {solved}/{n} ({100*solved/n:.1f}%)",
                              rows, ("Outcome", "Envs", "%")))

        # by FAMILY × outcome
        by_fam = collections.defaultdict(lambda: collections.Counter())
        for cid, cfg in envs.items():
            f = categorize(cfg, cid)["family"]
            if cid in trace:
                by_fam[f][trace[cid].get("outcome")] += 1
        rows = []
        for f in sorted(by_fam):
            tot = sum(by_fam[f].values())
            slv = by_fam[f].get("solved", 0)
            rows.append((f, tot, slv, f"{100*slv/tot:.1f}%",
                         by_fam[f].get("failed", 0),
                         by_fam[f].get("timeout", 0),
                         by_fam[f].get("agent_error", 0)))
        out.append(md_section("By family",
                              rows, ("Family", "Envs", "Solved", "Solve %",
                                     "Failed", "Timeout", "Agent_err")))

        # by CATEGORY × outcome (top N)
        by_cat = collections.defaultdict(lambda: collections.Counter())
        for cid, cfg in envs.items():
            c = categorize(cfg, cid)["category"]
            if cid in trace:
                by_cat[c][trace[cid].get("outcome")] += 1
        rows = []
        for c in sorted(by_cat, key=lambda x: -sum(by_cat[x].values())):
            tot = sum(by_cat[c].values())
            slv = by_cat[c].get("solved", 0)
            if tot < 5: continue
            rows.append((c, tot, slv, f"{100*slv/tot:.1f}%"))
        out.append(md_section("By category (top, ≥5 envs)",
                              rows, ("Category", "Envs", "Solved", "Solve %")))

        # by SOURCE × outcome — interesting differences in difficulty
        by_src = collections.defaultdict(lambda: collections.Counter())
        for cid, cfg in envs.items():
            src = categorize(cfg, cid)["source"]
            if cid in trace:
                by_src[src][trace[cid].get("outcome")] += 1
        rows = []
        for src in sorted(by_src, key=lambda x: -sum(by_src[x].values())):
            tot = sum(by_src[src].values())
            slv = by_src[src].get("solved", 0)
            if tot < 10: continue
            rows.append((src, tot, slv, f"{100*slv/tot:.1f}%"))
        out.append(md_section("By source (top, ≥10 envs)",
                              rows, ("Source", "Envs", "Solved", "Solve %")))

        # by DIFFICULTY
        by_diff = collections.defaultdict(lambda: collections.Counter())
        for cid, cfg in envs.items():
            d = categorize(cfg, cid)["difficulty"]
            if cid in trace:
                by_diff[d][trace[cid].get("outcome")] += 1
        rows = []
        for d in ("easy", "medium", "hard", "expert", "?"):
            if d not in by_diff: continue
            tot = sum(by_diff[d].values())
            slv = by_diff[d].get("solved", 0)
            rows.append((d, tot, slv, f"{100*slv/tot:.1f}%"))
        out.append(md_section("By difficulty",
                              rows, ("Difficulty", "Envs", "Solved", "Solve %")))

    return "\n".join(out)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--traces", nargs="+", required=True,
                    help="results.jsonl paths; label inferred from parent dir name")
    ap.add_argument("--out", default="leaderboard/v01_composition.md")
    args = ap.parse_args()

    envs = discover_v01_envs()
    traces = {}
    for p in args.traces:
        # Use the basename of parent's parent as the label (run dir)
        label = Path(p).parent.name
        # Clean up model name from typical run-dir pattern
        if "haiku" in label.lower(): label = "haiku"
        elif "sonnet" in label.lower(): label = "sonnet"
        traces[label] = load_trace(p)

    md = render_composition(envs, traces)
    Path(args.out).write_text(md)
    print(f"wrote {args.out} ({len(md)} chars)", file=sys.stderr)


if __name__ == "__main__":
    main()
