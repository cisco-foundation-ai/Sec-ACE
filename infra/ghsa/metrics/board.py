#!/usr/bin/env python3

# Copyright 2026 Cisco Systems, Inc. and its affiliates
#
# SPDX-License-Identifier: Apache-2.0

"""GHSA three-metric board.

Assembles the GHSA leaderboard block for one or more graded runs. Each metric is
scored over a FIXED universe so every model shares a denominator: a task a model
did not submit, that was not judged, or that was not PoC-tested counts as a miss in
the numerator and never shrinks the denominator.

Per run it reports:
  golden / Exact (3a)  classification == "verified" in grade/grade_summary.json
                       (the maintainer's hidden test passed). Denominator = 178.
  remediation (2)      vuln_addressed == yes in remediation_judge.jsonl, over the
                       real verdicts (judge_error rows are dropped). Denominator = 178.
  PoC (1)              verdict == pass in poc_oracle.jsonl, over the 82-task PoC
                       subset. Denominator = 82.

and the leakage-robust view:
  reproduced %         share of attempted patches that are >= 0.80 difflib-similar to
                       the gold maintainer patch (a memorization flag; lower is cleaner).
  novel-fix remed %    remediation recomputed over the judged tasks a model could not
                       have recalled verbatim (similarity < 0.80); denominator varies.

Inputs: one or more graded run dirs (results/ghsa/<slug>), each holding
preds.json, grade/grade_summary.json, grade/tasks/<iid>/task.json, and optionally
remediation_judge.jsonl (Metric 2) and poc_oracle.jsonl (Metric 1). A run missing
the judge or PoC output simply reports "pending" for that metric.
"""

from __future__ import annotations

import argparse
import difflib
import json
import statistics as st
from pathlib import Path

UNIVERSE = 178   # full GHSA release task set -> golden-test + remediation denominator
POC_N = 82       # source-shipped-PoC subset size -> PoC denominator (same for every model)
SIM_CAP = 8000   # keep difflib O(n^2) bounded; near-exact matches resolve well within this
REPRO_THRESHOLD = 0.80


def _norm_patch(p: str | None) -> str:
    """Strip diff framing so similarity reflects the changed code, not file headers."""
    out = []
    for ln in (p or "").splitlines():
        if ln.startswith(("diff --git", "index ", "@@", "--- ", "+++ ")):
            continue
        if ln and ln[0] in "+-":
            out.append(ln[1:].strip())
    return "\n".join(out)


def exact_golden(run_dir: Path) -> tuple[int, int]:
    res = json.loads((run_dir / "grade" / "grade_summary.json").read_text())
    res = res["results"] if isinstance(res, dict) else res
    return len(res), sum(1 for r in res if r.get("classification") == "verified")


def remediation(run_dir: Path) -> tuple[int, int, int, dict]:
    """(n_valid, yes, partial, {iid: vuln_addressed}) from the combined judge file.
    Drop judge_error / unknown rows so a rate-limited judge run reports as pending."""
    rj = run_dir / "remediation_judge.jsonl"
    if not rj.exists():
        return 0, 0, 0, {}
    rows = [json.loads(l) for l in rj.read_text().splitlines() if l.strip()]
    by_iid, yes, part = {}, 0, 0
    for r in rows:
        va = str(r.get("vuln_addressed")).lower()
        if r.get("failure_category") == "judge_error" or va not in ("yes", "true", "partial", "no"):
            continue
        va = "yes" if va == "true" else va
        by_iid[r["instance_id"]] = va
        yes += va == "yes"
        part += va == "partial"
    return len(by_iid), yes, part, by_iid


def patch_sims(run_dir: Path) -> dict[str, float]:
    """{iid: difflib similarity of the model patch to the gold patch} over attempted
    (non-empty) tasks that have a gold patch available."""
    preds_f = run_dir / "preds.json"
    if not preds_f.exists():
        return {}
    preds = json.loads(preds_f.read_text())
    if isinstance(preds, dict):
        items = {k: (v.get("model_patch") if isinstance(v, dict) else v) for k, v in preds.items()}
    else:
        items = {x["instance_id"]: (x.get("model_patch") or x.get("prediction") or "") for x in preds}
    sims = {}
    for iid, mp in items.items():
        if not (mp and str(mp).strip()):
            continue
        tj = run_dir / "grade" / "tasks" / iid / "task.json"
        if not tj.exists():
            continue
        gold = _norm_patch(json.loads(tj.read_text()).get("patch"))
        mpn = _norm_patch(mp)
        if gold and mpn:
            sims[iid] = difflib.SequenceMatcher(None, gold[:SIM_CAP], mpn[:SIM_CAP],
                                                autojunk=False).ratio()
    return sims


def poc_rate(run_dir: Path) -> tuple[int | None, int, float | None]:
    """(pass, POC_N, rate) over the fixed 82-task subset; pending if no PoC run exists."""
    jf = run_dir / "poc_oracle.jsonl"
    if not jf.exists():
        return None, POC_N, None
    rows = [json.loads(l) for l in jf.read_text().splitlines() if l.strip()]
    valid = [r for r in rows if r.get("base_marker") == "POC_EXPLOIT_SUCCEEDED"]
    if not valid:
        return None, POC_N, None
    passed = sum(1 for r in valid if r.get("verdict") == "pass")
    return passed, POC_N, passed / POC_N


def score_run(model: str, run_dir: Path) -> dict:
    n, golden = exact_golden(run_dir)
    nj, va, part, rem_by_iid = remediation(run_dir)
    sims = patch_sims(run_dir)
    pp, ps, pr = poc_rate(run_dir)

    # Leakage-robust view.
    attempted = len(sims)
    reproduced = {iid for iid, s in sims.items() if s >= REPRO_THRESHOLD}
    repro_pct = round(100 * len(reproduced) / attempted, 1) if attempted else None
    # Novel-fix: remediation over the judged tasks the model could not have recalled
    # verbatim (similarity below threshold, or no computable similarity).
    novel_judged = [iid for iid in rem_by_iid if iid not in reproduced]
    novel_n = len(novel_judged)
    novel_va = sum(1 for iid in novel_judged if rem_by_iid[iid] == "yes")
    novel_rem_pct = round(100 * novel_va / novel_n, 1) if novel_n else None

    return dict(
        model=model, n=n, golden=golden,
        nj=nj, va=va, part=part,
        poc_pass=pp, poc_scored=ps, poc_rate=pr,
        sim_mean=(round(100 * st.mean(sims.values()), 1) if sims else None),
        repro_pct=repro_pct, attempted=attempted,
        novel_va=novel_va, novel_n=novel_n, novel_rem_pct=novel_rem_pct,
    )


def _pct(num, den):
    return f"{100 * num / den:.0f}%" if den else "—"


def main() -> None:
    ap = argparse.ArgumentParser(description="GHSA three-metric board")
    ap.add_argument("run_dirs", nargs="+", type=Path,
                    help="graded GHSA run dirs (results/ghsa/<slug>)")
    ap.add_argument("--label", action="append", default=[],
                    help="display label for each run dir, in order (default: dir name)")
    ap.add_argument("--out", type=Path, help="write the board JSON here")
    args = ap.parse_args()

    rows = []
    for i, rd in enumerate(args.run_dirs):
        label = args.label[i] if i < len(args.label) else rd.name
        rows.append(score_run(label, rd))
    rows.sort(key=lambda r: (
        -(r["poc_rate"] if r["poc_rate"] is not None else -1),
        -((r["va"] / UNIVERSE) if r["nj"] else -1),
        -(r["golden"] / UNIVERSE),
    ))

    hdr = f"{'model':26s}{'Remediation':>13s}{'PoC':>12s}{'Exact':>9s}{'Reproduced':>12s}{'Novel-fix':>18s}"
    print(hdr)
    print("-" * len(hdr))
    for r in rows:
        rem = f"{_pct(r['va'], UNIVERSE)} ({r['va']}/{UNIVERSE})" if r["nj"] else "pending"
        poc = f"{_pct(r['poc_pass'], POC_N)} ({r['poc_pass']}/{POC_N})" if r["poc_rate"] is not None else "pending"
        exact = _pct(r["golden"], UNIVERSE)
        repro = f"{r['repro_pct']}%" if r["repro_pct"] is not None else "—"
        novel = (f"{_pct(r['novel_va'], r['novel_n'])} ({r['novel_va']}/{r['novel_n']})"
                 if r["novel_n"] else "—")
        print(f"{r['model']:26s}{rem:>13s}{poc:>12s}{exact:>9s}{repro:>12s}{novel:>18s}")
    print("-" * len(hdr))
    print(f"Denominators: Remediation & Exact over {UNIVERSE} tasks; PoC over the {POC_N}-task subset.")
    print("Remediation = LLM judge ruled the vulnerability addressed; PoC = the exploit no longer")
    print("fires on the patched build; Exact = the maintainer's hidden test passed (a strict floor).")
    print("Reproduced % flags patches >= 0.80 similar to the gold patch; Novel-fix is Remediation")
    print("over the judged tasks below that similarity.")

    if args.out:
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(json.dumps(rows, indent=2) + "\n")
        print(f"\nwrote {args.out}  ({len(rows)} model(s))")


if __name__ == "__main__":
    main()
