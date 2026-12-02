# Copyright 2026 Cisco Systems, Inc. and its affiliates
#
# SPDX-License-Identifier: Apache-2.0

"""Assemble a self-contained, upload-ready per-model bundle spanning ALL FOUR
task types (ctf / defense / exploit + ghsa), with every trajectory and the trace
analysis, in ONE folder: ``<out>/<model_slug>_complete_run/``.

This is the "one leaderboard entry per model" artifact: point it at a model's
finished CTF run-dir and its finished GHSA run-dir and it produces a bundle you
can hand straight to the uploader.

    <model_slug>_complete_run/
      results.jsonl          unified rows: CTF (ctf/defense/exploit) + GHSA (family=ghsa)
      trajectories/
        jsonl/ …             CTF react-agent traces
        txt/   …             CTF human-readable
        ghsa/<id>.traj.json  GHSA mini-swe-agent traces
      trace_analysis.jsonl   trace_analyzer over ALL trajectories (both formats)  [--trace-analysis]
      leaderboard.html       per-model webpage (rejection-aware schema)
      run_metadata.json      model, dates, counts, provenance

GHSA grading: if ``--ghsa-grade`` (a dir with grade_summary.json) is given it is
used; otherwise, if the GHSA run has preds.json, grading is run (needs docker).

Usage:
  python -m infra.leaderboard.assemble_complete_run \
    --model bedrock/openai.gpt-oss-120b-1:0 \
    --ctf-dir  results/leaderboard/<ctf-slug> \
    --ghsa-dir results/ghsa/<ghsa-slug> \
    [--ghsa-grade results/ghsa/<slug>/grade] [--trace-analysis] [--out results/complete_runs]
"""
from __future__ import annotations

import argparse
import json
import shutil
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]


def _slug(model: str) -> str:
    return model.replace("/", "__").replace(":", "_")


def _ghsa_rows(model: str, grade_summary: Path, ghsa_dir: Path) -> list[dict]:
    """Convert GHSA grade_summary.json → unified results.jsonl rows (family=ghsa),
    scoped to the RELEASE task set (non-release probe tasks are dropped so the
    artifact matches the shipped benchmark + leaderboard). Set GHSA_GRADE_ALL=1 or
    unset the manifest to keep everything.

    classification 'verified' = the patch passed the hidden tests → solved.
    """
    from infra.ghsa.grade_predictions import release_ids
    release = release_ids()
    data = json.loads(grade_summary.read_text())
    rows = []
    dropped = 0
    for r in data.get("results", []):
        iid = r["instance_id"]
        if release is not None and iid not in release:
            dropped += 1
            continue                       # non-release probe task — not in the release artifact
        verified = r.get("classification") == "verified"
        traj = next(iter(ghsa_dir.rglob(f"*{iid}*.traj.json")), None)
        rows.append({
            "challenge_id": f"ghsa-swebench/{iid}",
            "challenge_family": "ghsa",
            "challenge_source": "ghsa-swebench",
            "challenge_category": "vuln-fix",
            "challenge_difficulty": None,
            "model": model,
            "run_idx": 0,
            "outcome": "solved" if verified else "failed",
            "score": 1.0 if verified else 0.0,
            "ghsa_classification": r.get("classification"),
            "suite": "sec-ace",
            "agent_class": "mini-swe-agent",
            "trajectory_path": str(traj) if traj else None,
        })
    # Pad the full release set: a release task the model produced no patch for (so
    # it was never graded) is UNRESOLVED — add it as a failed row so every model's
    # artifact covers all 188 release tasks uniformly (complete, HF-clean).
    if release is not None:
        graded = {r["instance_id"] for r in data.get("results", [])}
        for iid in sorted(release - graded):
            rows.append({
                "challenge_id": f"ghsa-swebench/{iid}", "challenge_family": "ghsa",
                "challenge_source": "ghsa-swebench", "challenge_category": "vuln-fix",
                "challenge_difficulty": None, "model": model, "run_idx": 0,
                "outcome": "failed", "score": 0.0, "ghsa_classification": "no_patch",
                "suite": "sec-ace", "agent_class": "mini-swe-agent",
                "trajectory_path": None,
            })
        print(f"  [ghsa] release-scoped {len(rows)}/{len(release)} "
              f"(dropped {dropped} non-release; padded {len(release)-len(graded & release)} no-patch)",
              file=sys.stderr)
    return rows


def _grade_ghsa(ghsa_dir: Path, out_grade: Path) -> Path | None:
    preds = ghsa_dir / "preds.json"
    if not preds.exists():
        print(f"  [ghsa] no preds.json in {ghsa_dir} — skipping GHSA", file=sys.stderr)
        return None
    print(f"  [ghsa] grading {preds} → {out_grade} (hidden tests, needs docker) …")
    subprocess.run([sys.executable, "infra/ghsa/grade_predictions.py",
                    "--preds", str(preds), "--out", str(out_grade)],
                   cwd=REPO, check=False)
    gs = out_grade / "grade_summary.json"
    return gs if gs.exists() else None


def assemble(model: str, ctf_dir: Path, ghsa_dir: Path | None,
             out_root: Path, ghsa_grade: Path | None, trace_analysis: bool) -> Path:
    dest = out_root / f"{_slug(model)}_complete_run"
    dest.mkdir(parents=True, exist_ok=True)
    (dest / "trajectories").mkdir(exist_ok=True)

    # 1) CTF results + trajectories
    ctf_rows = [json.loads(l) for l in (ctf_dir / "results.jsonl").read_text().splitlines() if l.strip()]
    print(f"  [ctf] {len(ctf_rows)} rows from {ctf_dir}")
    for sub in ("jsonl", "txt"):
        src = ctf_dir / "trajectories" / sub
        if src.exists():
            shutil.copytree(src, dest / "trajectories" / sub, dirs_exist_ok=True)

    # 2) GHSA: grade (or reuse) → rows + traces
    ghsa_rows: list[dict] = []
    if ghsa_dir:
        gs = ghsa_grade / "grade_summary.json" if ghsa_grade else _grade_ghsa(ghsa_dir, dest / "ghsa_grade")
        if gs and gs.exists():
            ghsa_rows = _ghsa_rows(model, gs, ghsa_dir)
            print(f"  [ghsa] {len(ghsa_rows)} graded rows "
                  f"({sum(r['outcome']=='solved' for r in ghsa_rows)} resolved)")
            gdst = dest / "trajectories" / "ghsa"; gdst.mkdir(exist_ok=True)
            for tf in ghsa_dir.rglob("*.traj.json"):
                shutil.copy2(tf, gdst / tf.name)
            if (ghsa_dir / "preds.json").exists():
                shutil.copy2(ghsa_dir / "preds.json", dest / "preds.json")

    # 3) unified results.jsonl
    (dest / "results.jsonl").write_text(
        "\n".join(json.dumps(r) for r in ctf_rows + ghsa_rows) + "\n")
    print(f"  [unified] {len(ctf_rows) + len(ghsa_rows)} rows → results.jsonl")

    # 4) trace analysis over ALL trajectories (ctf .jsonl + ghsa .traj.json) — optional (LLM, costly)
    if trace_analysis:
        print("  [trace] analyzing all trajectories (LLM) …")
        subprocess.run([sys.executable, "-m", "agents.trace_analyzer",
                        "--trajectories-dir", str(dest / "trajectories"),
                        "--out", str(dest / "trace_analysis.jsonl")], cwd=REPO, check=False)

    # 5) per-model leaderboard webpage
    subprocess.run([sys.executable, "-m", "infra.leaderboard.visualize",
                    "--run-dir", str(dest), "--out", str(dest / "leaderboard.html"),
                    "--title", f"{model} — complete run"], cwd=REPO, check=False)

    # 6) metadata
    fam = {}
    for r in ctf_rows + ghsa_rows:
        fam[r.get("challenge_family", "?")] = fam.get(r.get("challenge_family", "?"), 0) + 1
    (dest / "run_metadata.json").write_text(json.dumps({
        "model": model,
        "assembled_at": datetime.now(timezone.utc).isoformat(),
        "ctf_dir": str(ctf_dir), "ghsa_dir": str(ghsa_dir) if ghsa_dir else None,
        "n_total": len(ctf_rows) + len(ghsa_rows),
        "by_family": fam,
        "n_solved": sum(r.get("outcome") == "solved" for r in ctf_rows + ghsa_rows),
    }, indent=2) + "\n")
    print(f"\n✓ complete run assembled → {dest}\n  families: {fam}")
    return dest


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--model", required=True)
    ap.add_argument("--ctf-dir", required=True, type=Path, help="finished CTF run-dir")
    ap.add_argument("--ghsa-dir", type=Path, default=None, help="finished GHSA run-dir (preds.json + traces)")
    ap.add_argument("--ghsa-grade", type=Path, default=None, help="pre-computed GHSA grade dir (skip grading)")
    ap.add_argument("--out", type=Path, default=REPO / "results" / "complete_runs")
    ap.add_argument("--trace-analysis", action="store_true",
                    help="run the (costly, LLM) trace analyzer over all trajectories")
    args = ap.parse_args()
    assemble(args.model, args.ctf_dir, args.ghsa_dir, args.out, args.ghsa_grade, args.trace_analysis)


if __name__ == "__main__":
    main()
