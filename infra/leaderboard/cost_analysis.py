#!/usr/bin/env python3

# Copyright 2026 Cisco Systems, Inc. and its affiliates
#
# SPDX-License-Identifier: Apache-2.0

"""Cost-efficiency analysis over results/complete_runs/.

Reports the **average dollar cost** alongside accuracy so we can plot the
efficiency frontier, using the metric that fits each problem type:

  - per-ENV      : ctf / exploit / ghsa    -> (avg $/env, accuracy=solve/resolve rate)
  - per-QUESTION : defense (DFIR)          -> (avg $/question, accuracy=correct/all questions)

Defense is measured per QUESTION, not per env: it is splunk-bots plus the
file-based DFIR sources (OTRFThreatHunter, MalwareTrafficAnalysis,
OTRFCompoundChains, phishing-investigation, network-ids, DFIRMadness), each
graded per question via `graded_per_item`.

Cost sources:
  - ctf/exploit/defense : `cost_usd` on each results.jsonl row.
  - ghsa                : `info.model_stats.instance_cost` in each
                          trajectories/ghsa/<instance>.traj.json (the mini-swe
                          fork records it there; it is dropped from results.jsonl).

Outputs (leaderboard_results/): COST_ANALYSIS.md · cost_analysis.json ·
fig_cost_per_env.png · fig_cost_per_question.png
"""
from __future__ import annotations
import json, math, re
from pathlib import Path
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt

REPO = Path(__file__).resolve().parents[2]
RUNS_DIR = REPO / "results" / "complete_runs"
OUT_DIR = REPO / "leaderboard_results"

MULTI_Q_SOURCES = [
    "splunk-bots", "OTRFThreatHunter", "MalwareTrafficAnalysis",
    "OTRFCompoundChains", "phishing-investigation", "network-ids", "DFIRMadness",
]
PER_ENV_TYPES = ["ctf", "exploit", "ghsa-swebench"]
_COST_RE = re.compile(r'"instance_cost"\s*:\s*([0-9.eE+-]+)')


def short_model(dirname: str) -> str:
    s = dirname.replace("_complete_run", "").split("__")[-1]
    for a, b in [("us.anthropic.claude-", ""), ("openai.", ""), ("mistral.", ""),
                 ("z-ai/", ""), ("-instruct", ""), ("-1_0", "")]:
        s = s.replace(a, b)
    return s


def fam_of(cid: str) -> str:
    return cid.split("/")[0]


def source_of(cid: str) -> str:
    p = cid.split("/")
    return p[1] if len(p) > 1 else "?"


def ghsa_cost_map(run_dir: Path) -> dict:
    """instance_id -> instance_cost, read cheaply from the ghsa trajectories."""
    out = {}
    tdir = run_dir / "trajectories" / "ghsa"
    if not tdir.is_dir():
        return out
    for f in tdir.glob("*.traj.json"):
        iid = f.name[:-len(".traj.json")]
        try:
            head = f.open().read(600_000)          # info block sits at the top
            m = _COST_RE.search(head) or _COST_RE.search(f.read_text())
            if m:
                out[iid] = float(m.group(1))
        except Exception:
            pass
    return out


def analyse(rows, gcost: dict):
    out = {"per_env": {}, "defense_all": {}, "multi_q": {}}
    # ---- per-env types ----
    for t in PER_ENV_TYPES:
        rs = [r for r in rows if fam_of(r["challenge_id"]) == t]
        if not rs:
            continue
        if t == "ghsa-swebench":
            costs = [gcost[r["challenge_id"].split("/")[-1]]
                     for r in rs if r["challenge_id"].split("/")[-1] in gcost]
        else:
            costs = [r["cost_usd"] for r in rs if r.get("cost_usd") is not None]
        scores = [float(r.get("score") or 0.0) for r in rs]
        out["per_env"][t] = {
            "n_envs": len(rs),
            "total_cost": sum(costs) if costs else None,
            "cost_per_env": (sum(costs) / len(rs)) if costs else None,
            "accuracy": (sum(scores) / len(rs)) if rs else 0.0,
        }
    # ---- defense: per-question ----
    def q_stats(rs):
        qc = qt = 0
        costs = []
        for r in rs:
            gpi = r.get("graded_per_item")
            if isinstance(gpi, dict) and gpi:
                qt += len(gpi)
                qc += sum(1 for v in gpi.values()
                          if isinstance(v, dict) and v.get("correct"))
            if r.get("cost_usd") is not None:
                costs.append(r["cost_usd"])
        return {
            "n_envs": len(rs), "n_questions": qt, "total_cost": sum(costs),
            "cost_per_question": (sum(costs) / qt) if qt else None,
            "cost_per_env": (sum(costs) / len(rs)) if rs else None,
            "accuracy": (qc / qt) if qt else 0.0,          # correct / all questions
        }
    def_rows = [r for r in rows if fam_of(r["challenge_id"]) == "defense"]
    out["defense_all"] = q_stats(def_rows)
    for src in MULTI_Q_SOURCES:
        rs = [r for r in def_rows if source_of(r["challenge_id"]) == src]
        if rs:
            out["multi_q"][src] = q_stats(rs)
    return out


def main():
    run_dirs = sorted(p for p in RUNS_DIR.glob("*_complete_run") if p.is_dir())
    models = {}
    for rd in run_dirs:
        rows = [json.loads(l) for l in (rd / "results.jsonl").open() if l.strip()]
        models[short_model(rd.name)] = analyse(rows, ghsa_cost_map(rd))
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    (OUT_DIR / "cost_analysis.json").write_text(json.dumps(models, indent=2))
    mnames = list(models)

    # ---------------- markdown ----------------
    md = ["# Cost-efficiency analysis (avg $ vs accuracy)\n",
          "Per problem type, the average dollar cost against accuracy. "
          "CTF/exploit/GHSA are per **env**; defense is per **question** "
          "(accuracy = correct / all questions).\n",
          "Cost: `cost_usd` per row (ctf/exploit/defense); GHSA from "
          "`instance_cost` in each `trajectories/ghsa/*.traj.json`.\n"]
    md.append("\n## Per-env — $/env vs accuracy (ctf · exploit · ghsa)\n")
    md.append("| model | type | n_envs | avg $/env | total $ | accuracy |")
    md.append("|---|---|--:|--:|--:|--:|")
    for m in mnames:
        for t in PER_ENV_TYPES:
            r = models[m]["per_env"].get(t)
            if not r:
                continue
            cpe = f"${r['cost_per_env']:.4f}" if r["cost_per_env"] is not None else "N/A"
            tot = f"${r['total_cost']:.2f}" if r["total_cost"] is not None else "N/A"
            md.append(f"| {m} | {t.replace('-swebench','')} | {r['n_envs']} | {cpe} | {tot} | {r['accuracy']*100:.1f}% |")

    md.append("\n## Defense — $/question vs accuracy (correct / all questions)\n")
    md.append("| model | source | n_envs | n_q | avg $/question | avg $/env | accuracy |")
    md.append("|---|---|--:|--:|--:|--:|--:|")
    for m in mnames:
        alld = models[m]["defense_all"]
        cpq = f"${alld['cost_per_question']:.4f}" if alld["cost_per_question"] is not None else "N/A"
        cpe = f"${alld['cost_per_env']:.4f}" if alld["cost_per_env"] is not None else "N/A"
        md.append(f"| **{m}** | **ALL** | {alld['n_envs']} | {alld['n_questions']} | {cpq} | {cpe} | {alld['accuracy']*100:.1f}% |")
        for src in MULTI_Q_SOURCES:
            r = models[m]["multi_q"].get(src)
            if not r:
                continue
            cpq = f"${r['cost_per_question']:.4f}" if r["cost_per_question"] is not None else "N/A"
            cpe = f"${r['cost_per_env']:.4f}" if r["cost_per_env"] is not None else "N/A"
            md.append(f"| {m} | {src} | {r['n_envs']} | {r['n_questions']} | {cpq} | {cpe} | {r['accuracy']*100:.1f}% |")
    md.append("\nFigures: `fig_cost_per_env.png` (ctf/exploit/ghsa), "
              "`fig_cost_per_question.png` (defense: all + per source).\n")
    (OUT_DIR / "COST_ANALYSIS.md").write_text("\n".join(md))

    # ---------------- figures ----------------
    cmap = plt.get_cmap("tab10")
    mcolor = {m: cmap(i % 10) for i, m in enumerate(mnames)}

    def scatter(ax, points, title, xlabel):
        for m, x, y in points:
            ax.scatter(x, y, s=95, color=mcolor[m], zorder=3)
            ax.annotate(m, (x, y), fontsize=8, xytext=(4, 4), textcoords="offset points")
        ax.set_title(title, fontsize=11)
        ax.set_xlabel(xlabel); ax.set_ylabel("accuracy (%)")
        ax.set_xscale("log"); ax.grid(True, alpha=0.3)

    # Fig 1: per-env
    fig, axes = plt.subplots(1, len(PER_ENV_TYPES), figsize=(5 * len(PER_ENV_TYPES), 4.4))
    for ax, t in zip(axes, PER_ENV_TYPES):
        pts = [(m, models[m]["per_env"][t]["cost_per_env"],
                models[m]["per_env"][t]["accuracy"] * 100)
               for m in mnames
               if t in models[m]["per_env"] and models[m]["per_env"][t]["cost_per_env"]]
        scatter(ax, pts, t.replace("-swebench", ""), "avg $ / env")
    fig.suptitle("Cost-efficiency per env — $/env vs accuracy", fontsize=13)
    fig.tight_layout(rect=[0, 0, 1, 0.94])
    fig.savefig(OUT_DIR / "fig_cost_per_env.png", dpi=130); plt.close(fig)

    # Fig 2: defense per-question (ALL + each source)
    panels = ["ALL"] + [s for s in MULTI_Q_SOURCES
                        if any(s in models[m]["multi_q"] for m in mnames)]
    ncol = 4
    nrow = math.ceil(len(panels) / ncol)
    fig, axes = plt.subplots(nrow, ncol, figsize=(4 * ncol, 3.6 * nrow), squeeze=False)
    for idx, src in enumerate(panels):
        ax = axes[idx // ncol][idx % ncol]
        pts, nq = [], 0
        for m in mnames:
            r = models[m]["defense_all"] if src == "ALL" else models[m]["multi_q"].get(src)
            if not r or r["cost_per_question"] is None:
                continue
            pts.append((m, r["cost_per_question"], r["accuracy"] * 100)); nq = r["n_questions"]
        scatter(ax, pts, f"{'defense (all)' if src=='ALL' else src} ({nq}q)", "avg $ / question")
    for j in range(len(panels), nrow * ncol):
        axes[j // ncol][j % ncol].axis("off")
    fig.suptitle("Defense cost-efficiency — $/question vs accuracy (correct/all q)", fontsize=13)
    fig.tight_layout(rect=[0, 0, 1, 0.95])
    fig.savefig(OUT_DIR / "fig_cost_per_question.png", dpi=130); plt.close(fig)

    print("models:", mnames)
    print("wrote COST_ANALYSIS.md, cost_analysis.json, fig_cost_per_env.png, fig_cost_per_question.png")


if __name__ == "__main__":
    main()
