# Copyright 2026 Cisco Systems, Inc. and its affiliates
#
# SPDX-License-Identifier: Apache-2.0

"""Single cross-model leaderboard builder — the ONE builder.

Point it at one finished run-dir per model (each with results.jsonl and, if
present, a trace_analysis_<judge>.jsonl) plus optional GHSA dirs. It computes the
comprehensive cost-vs-performance metric schema via ``analyze.py`` (the single
metrics engine — no duplicate aggregation here) and writes THREE artifacts into
``leaderboard_results/``:

    leaderboard.json   nested: model → {overall, by_difficulty, by_category,
                       by_family, ...} — every metric from analyze._finalize
    LEADERBOARD.md     cross-model tables (headline + capability curve + cost)
    leaderboard.html   self-contained webpage (accuracy, rejection, cost/solve,
                       per-difficulty curve)

See docs/leaderboard_metrics.md for the metric definitions.

Usage:
  python -m infra.leaderboard.build \
    --run results/leaderboard/<sonnet-run> \
    --run results/leaderboard/<gptoss-run> \
    [--ghsa results/ghsa/<slug> ...] [--out leaderboard_results]
"""
from __future__ import annotations

import argparse
import json
import os
from datetime import datetime, timezone
from pathlib import Path

from infra.leaderboard.analyze import analyze

REPO = Path(__file__).resolve().parents[2]
DIFFS = ["easy", "medium", "hard", "expert"]


def _find_trace_analysis(run_dir: Path) -> Path | None:
    cands = sorted(run_dir.glob("trace_analysis_*.jsonl"))
    return cands[0] if cands else None


def _model_metrics(run_dir: Path) -> dict:
    """Full analyze() output for one model run-dir (with trace join if present)."""
    res = run_dir / "results.jsonl"
    ta = _find_trace_analysis(run_dir)
    a = analyze(res, trace_analysis_path=ta)
    # each run-dir holds one model → collapse the {model: ...} maps to that model
    model = next(iter(a["by_model"]), "?")

    def _by(slice_key, idx=1):
        return {k.split("|")[idx]: v for k, v in a[slice_key].items()}

    # by_model_task keys are "model|family|challenge_id" → "family|challenge_id".
    by_task = {}
    for k, v in a.get("by_model_task", {}).items():
        parts = k.split("|")
        by_task["|".join(parts[1:])] = v               # "family|challenge_id"
    # by_model_difficulty_category keys are "model|difficulty|category".
    by_diff_cat = {}
    for k, v in a.get("by_model_difficulty_category", {}).items():
        parts = k.split("|")
        by_diff_cat[f"{parts[1]}|{parts[2]}"] = v      # "difficulty|category"
    # by_model_family_category keys are "model|family|category" — for CTF-only cats.
    ctf_cat = {}
    for k, v in a.get("by_model_family_category", {}).items():
        parts = k.split("|")
        if parts[1] == "ctf":
            ctf_cat[parts[2]] = v                        # category (ctf only)

    return {
        "model": model,
        "trace_analysis": ta.name if ta else None,
        "overall": a["by_model"][model],
        "by_family": _by("by_model_family"),
        "by_category": _by("by_model_category"),
        "by_difficulty": _by("by_model_difficulty"),
        "by_source": _by("by_model_source"),
        "by_task": by_task,          # (family, challenge_id) → metrics  [exploit/defense]
        "by_diff_cat": by_diff_cat,  # (difficulty, category) → metrics  [CTF zoom]
        "ctf_cat": ctf_cat,          # category → metrics  [CTF only, per-category]
    }


def _release_ghsa_ids() -> set[str] | None:
    """The release GHSA instance_ids (from the prebuilt manifest, 188 at v0.1.0). A
    run may include extra non-release probe tasks; the leaderboard scores only the
    release set. None if the manifest isn't found → score all rows (with a note)."""
    cands = []
    if os.environ.get("GHSA_RELEASE_MANIFEST"):
        cands.append(Path(os.environ["GHSA_RELEASE_MANIFEST"]))
    if os.environ.get("CHALLENGES"):
        cands.append(Path(os.environ["CHALLENGES"]) / "ghsa-swebench" / "prebuilt_images.jsonl")
    for p in cands:
        if p and p.exists():
            return {json.loads(ln)["instance_id"]
                    for ln in p.read_text().splitlines() if ln.strip()}
    return None


def _ghsa_section(ghsa_dirs: list[Path]) -> dict | None:
    """resolved-rate per model from GHSA grade_summary.json (verified = resolved),
    scored over the RELEASE task set only (extra non-release probe tasks excluded)."""
    if not ghsa_dirs:
        return None
    release = _release_ghsa_ids()
    out = {}
    for gd in ghsa_dirs:
        gs = next(iter(gd.rglob("grade_summary.json")), None)
        if not gs:
            continue
        # Label the row by MODEL (from preds.json), not the timestamp dir name.
        label = gd.name
        preds = next(iter(gd.glob("preds.json")), None) or next(iter(gd.rglob("preds.json")), None)
        if preds:
            try:
                pj = json.loads(preds.read_text())
                m = next(iter(pj.values()), {}).get("model_name_or_path")
                if m:
                    label = m.split("/")[-1]
            except Exception:
                pass
        data = json.loads(gs.read_text())
        results = data.get("results", [])
        extra = 0
        if release is not None:
            kept = [r for r in results if r.get("instance_id") in release]
            extra = len(results) - len(kept)
            results = kept
        # Denominator is the FULL release set (188) so every model is scored over
        # the same tasks — release tasks a model produced no patch for (hence no
        # graded row) count as unresolved, not a shrunken denominator.
        n = len(release) if release is not None else len(results)
        graded = len(results)
        resolved = sum(1 for r in results if r.get("classification") == "verified")
        produced = sum(1 for r in results
                       if r.get("classification") not in (None, "no_patch"))
        out[label] = {
            "n": n,
            "graded": graded,
            "release_filtered": release is not None,
            "extra_nonrelease_excluded": extra,
            "resolved": resolved,
            "resolved_rate": resolved / n if n else 0.0,
            "patch_produced": produced,
            "patch_produced_rate": produced / n if n else 0.0,
        }
    return out or None


# ──────────────────────── renderers ────────────────────────

def _f(x, pct=False, money=False, dp=3):
    if x is None:
        return "—"
    if pct:
        return f"{x * 100:.1f}%"
    if money:
        return f"${x:.2f}"
    return f"{x:.{dp}f}" if isinstance(x, float) else str(x)


def render_markdown(models: list[dict], ghsa: dict | None, ts: str) -> str:
    o = [f"# Sec-ACE Leaderboard\n\n_Generated {ts}_\n",
         "Accuracy = solved / (n − rejected); rejected (safety-blocked) envs are "
         "excluded from the denominator and reported as **rejection rate**.\n",
         "## Headline (cost vs performance)\n",
         "| Model | n | Accuracy | Reject% | Progress | $/env | $/solve | Solves/1M tok | Med turns→solve |",
         "|---|--:|--:|--:|--:|--:|--:|--:|--:|"]
    for m in sorted(models, key=lambda x: -x["overall"]["accuracy"]):
        v = m["overall"]
        o.append(f"| {m['model']} | {v['n']} | {_f(v['accuracy'])} | "
                 f"{_f(v['rejection_rate'], pct=True)} | {_f(v.get('mean_progress'), dp=0)} | "
                 f"{_f(v['cost_per_env'], money=True)} | {_f(v.get('cost_per_solve'), money=True)} | "
                 f"{_f(v['solves_per_1m_tokens'])} | {_f(v['median_turns_to_solve'], dp=0)} |")
    o.append("\n## Capability curve — accuracy by difficulty\n")
    o.append("| Model | " + " | ".join(DIFFS) + " |")
    o.append("|---|" + "|".join("--:" for _ in DIFFS) + "|")
    for m in sorted(models, key=lambda x: -x["overall"]["accuracy"]):
        cells = [(_f(m["by_difficulty"][d]["accuracy"]) if m["by_difficulty"].get(d) else "—")
                 for d in DIFFS]
        o.append(f"| {m['model']} | " + " | ".join(cells) + " |")
    o.append("\n## Cost per solve by difficulty\n")
    o.append("| Model | " + " | ".join(DIFFS) + " |")
    o.append("|---|" + "|".join("--:" for _ in DIFFS) + "|")
    for m in sorted(models, key=lambda x: -x["overall"]["accuracy"]):
        cells = [(_f(m["by_difficulty"][d].get("cost_per_solve"), money=True)
                  if m["by_difficulty"].get(d) else "—") for d in DIFFS]
        o.append(f"| {m['model']} | " + " | ".join(cells) + " |")

    ms = sorted(models, key=lambda x: -x["overall"]["accuracy"])
    mnames = [m["model"].split("/")[-1] for m in ms]

    # ── CTF: per category (accuracy) ──
    cats = sorted({c for m in ms for c in m.get("ctf_cat", {})},
                  key=lambda c: -max((m["ctf_cat"].get(c, {}).get("n", 0)) for m in ms))
    if cats:
        o.append("\n## CTF — accuracy by category\n")
        o.append("| Category | n | " + " | ".join(mnames) + " |")
        o.append("|---|--:|" + "|".join("--:" for _ in ms) + "|")
        for c in cats:
            n = max(m["ctf_cat"].get(c, {}).get("n", 0) for m in ms)
            cells = [(_f(m["ctf_cat"][c]["accuracy"]) if m.get("ctf_cat", {}).get(c) else "—") for m in ms]
            o.append(f"| {c} | {n} | " + " | ".join(cells) + " |")

    # ── exploit / defense: per TASK (each env, all models) ──
    for fam in ("exploit", "defense"):
        tasks = sorted({k.split("|", 1)[1] for m in ms for k in m.get("by_task", {})
                        if k.split("|", 1)[0] == fam})
        if not tasks:
            continue
        o.append(f"\n## {fam.capitalize()} — per task (solved✓ · progress)\n")
        o.append("| Task | " + " | ".join(mnames) + " |")
        o.append("|---|" + "|".join(":--:" for _ in ms) + "|")
        for cid in tasks:
            short = cid.split("/", 1)[-1]
            cells = []
            for m in ms:
                v = m["by_task"].get(f"{fam}|{cid}")
                if not v:
                    cells.append("—")
                else:
                    mark = "✅" if v["n_solved"] else ("🚫" if v["n_rejected"] else "❌")
                    pg = v.get("mean_progress")
                    cells.append(f"{mark} {pg:.0f}" if isinstance(pg, (int, float)) else mark)
            o.append(f"| {short} | " + " | ".join(cells) + " |")

    # ── Behavior analysis: failure_type mix per model ──
    ftypes = ["solved", "insufficient_progress", "bad_submission", "wrong_approach",
              "tool_misuse", "env_broken", "execution_error"]
    o.append("\n## Behavior — failure-type mix (% of envs, from trace analyzer)\n")
    o.append("| Model | " + " | ".join(ftypes) + " |")
    o.append("|---|" + "|".join("--:" for _ in ftypes) + "|")
    for m in ms:
        fc = m["overall"].get("failure_type_counts", {})
        tot = sum(fc.values()) or 1
        cells = [f"{100*fc.get(ft,0)/tot:.1f}%" for ft in ftypes]
        o.append(f"| {m['model'].split('/')[-1]} | " + " | ".join(cells) + " |")

    if ghsa:
        o.append("\n## GHSA (code-patching) — resolved rate\n")
        o.append("| Run | n | Resolved | Resolved% | Patch produced% |")
        o.append("|---|--:|--:|--:|--:|")
        for name, v in ghsa.items():
            o.append(f"| {name} | {v['n']} | {v['resolved']} | "
                     f"{_f(v['resolved_rate'], pct=True)} | {_f(v['patch_produced_rate'], pct=True)} |")
    return "\n".join(o) + "\n"


_CSS = """
/* Morandi palette — muted, dusty, low-saturation. Palatino serif throughout. */
:root{
  --bg:#e6e1d7;        /* soft greige ground */
  --card:#f3efe8;      /* warm off-white */
  --ink:#413c36;       /* deep warm grey ink */
  --mut:#928a7c;       /* muted label grey */
  --faint:#b6ad9e;     /* faint captions */
  --line:#d9d2c5;      /* hairlines */
  --accent:#a98f77;    /* clay */
  --sage:#8a9a7b;      /* solved */
  --amber:#c2a659;     /* rejected */
  --clay:#c0876b;      /* failed */
}
*{box-sizing:border-box}
html{-webkit-font-smoothing:antialiased;text-rendering:optimizeLegibility}
body{margin:0;background:
  radial-gradient(1200px 600px at 80% -10%, #ece7dd 0%, transparent 60%),
  var(--bg);
  color:var(--ink);
  font:16px/1.6 "Palatino","Palatino Linotype","Book Antiqua","URW Palladio L",Georgia,serif;
  padding:56px 28px 80px}
.wrap{max-width:1080px;margin:0 auto}
h1{font-weight:600;font-size:30px;letter-spacing:.2px;margin:0 0 2px}
h1 .dot{color:var(--accent)}
.sub{color:var(--mut);font-style:italic;font-size:14.5px;margin-bottom:34px}
.card{background:var(--card);border:1px solid var(--line);border-radius:14px;
  padding:22px 26px 24px;margin-bottom:22px;
  box-shadow:0 1px 0 rgba(255,255,255,.6) inset, 0 6px 22px -14px rgba(80,70,55,.35)}
h2{font-size:13px;font-weight:600;letter-spacing:.09em;text-transform:uppercase;
  color:var(--accent);margin:0 0 14px;padding-bottom:9px;border-bottom:1px solid var(--line)}
table{border-collapse:collapse;width:100%;font-variant-numeric:tabular-nums lining-nums}
th,td{padding:8px 13px;text-align:right;border-bottom:1px solid var(--line)}
th:first-child,td:first-child{text-align:left}
th{color:var(--mut);font-weight:600;font-size:11.5px;text-transform:uppercase;
  letter-spacing:.05em;font-style:normal}
tbody tr:hover td,tr:hover td{background:rgba(169,143,119,.07)}
tr:last-child td{border-bottom:none}
.m{font-weight:600}
td:first-child{color:#5b544b}
.bar{height:5px;width:64px;background:var(--line);border-radius:3px;overflow:hidden;
  margin:4px 0 0 auto}
.bar>i{display:block;height:100%;background:linear-gradient(90deg,var(--accent),#c2ab93)}
.note{color:var(--faint);font-size:12.5px;font-style:italic;margin-top:8px}
.q{color:var(--faint);font-size:11.5px;font-variant-numeric:tabular-nums}
/* stacked outcome-composition bar — colored segments within one bar */
.stack{display:flex;height:24px;border-radius:6px;overflow:hidden;border:1px solid var(--line)}
.stack>span{display:block;height:100%;transition:width .2s}
.seg-solved{background:var(--sage)}
.seg-failed{background:var(--clay)}
.seg-timeout{background:var(--amber)}
.seg-reject{background:#b6ad9e}
.seg-infra{background:#a8473a}
.seg-other{background:#d9d2c5}
.legend{display:flex;gap:16px;flex-wrap:wrap;font-size:11.5px;color:var(--mut);margin-top:12px}
.legend span{display:inline-flex;align-items:center;gap:5px}
.legend i{width:11px;height:11px;border-radius:2px;display:inline-block}
.crow{margin:14px 0 3px;font-weight:600;font-size:14px;display:flex;justify-content:space-between}
"""


def _acc_cell(v):
    a = v["accuracy"]
    return f"<td class=m>{a*100:.1f}%<div class=bar><i style='width:{a*100:.0f}%'></i></div></td>"


# Outcome segments for the stacked composition bar (order = left→right in the bar).
_OUTCOME_SEGS = [("n_solved", "seg-solved", "Solved"),
                 ("n_failed", "seg-failed", "Failed"),
                 ("n_timeout", "seg-timeout", "Timeout"),
                 ("n_rejected", "seg-reject", "Rejected (safety)"),
                 ("n_infra_error", "seg-infra", "Infra error")]


def _stack_bar(v: dict) -> str:
    """Horizontal bar whose colored segments are the outcome mix (% of all envs)."""
    n = v.get("n") or 1
    used = 0
    out = []
    for key, cls, label in _OUTCOME_SEGS:
        c = v.get(key, 0) or 0
        if c <= 0:
            continue
        used += c
        pct = 100.0 * c / n
        out.append(f"<span class='{cls}' style='width:{pct:.3f}%' "
                   f"title='{label}: {c} ({pct:.1f}%)'></span>")
    other = n - used
    if other > 0:
        out.append(f"<span class='seg-other' style='width:{100.0*other/n:.3f}%' "
                   f"title='Other: {other} ({100.0*other/n:.1f}%)'></span>")
    return "".join(out)


def render_html(models: list[dict], ghsa: dict | None, ts: str) -> str:
    ms = sorted(models, key=lambda x: -x["overall"]["accuracy"])
    h = ["<!doctype html><html lang=en><meta charset=utf-8>",
         "<meta name=viewport content='width=device-width,initial-scale=1'>",
         "<title>Sec-ACE Leaderboard</title>",
         f"<style>{_CSS}</style>",
         "<div class=wrap>",
         "<h1>Sec-ACE <span class=dot>Leaderboard</span></h1>",
         f"<div class=sub>Generated {ts} &nbsp;·&nbsp; accuracy = solved / (n − rejected); "
         "rejected (safety-blocked) envs excluded from the denominator, reported as rejection rate.</div>",
         "<div class=card><h2>Cost vs performance</h2><table>",
         "<tr><th>Model</th><th>n</th><th>Accuracy</th><th>Reject</th><th>Progress</th>"
         "<th>$/env</th><th>$/solve</th><th>Solves/1M tok</th><th>Med turns&rarr;solve</th></tr>"]
    for m in ms:
        v = m["overall"]
        h.append("<tr><td class=m>{model}</td><td>{n}</td>{acc}<td>{rej}</td><td>{pg}</td>"
                 "<td>{cpe}</td><td>{cps}</td><td>{spt}</td><td>{mts}</td></tr>".format(
                     model=m["model"].split("/")[-1], n=v["n"], acc=_acc_cell(v),
                     rej=_f(v["rejection_rate"], pct=True), pg=_f(v.get("mean_progress"), dp=0),
                     cpe=_f(v["cost_per_env"], money=True), cps=_f(v.get("cost_per_solve"), money=True),
                     spt=_f(v["solves_per_1m_tokens"]), mts=_f(v["median_turns_to_solve"], dp=0)))
    h.append("</table></div>")

    # Outcome composition — one stacked bar per model (solved/failed/timeout/…).
    h.append("<div class=card><h2>Outcome composition (share of all envs)</h2>")
    for m in ms:
        v = m["overall"]
        acc = v["accuracy"] * 100
        h.append(f"<div class=crow><span>{m['model'].split('/')[-1]}</span>"
                 f"<span class=q>{v['n']} envs · {acc:.1f}% accuracy</span></div>")
        h.append(f"<div class=stack>{_stack_bar(v)}</div>")
    h.append("<div class=legend>"
             + "".join(f"<span><i class='{cls}'></i>{lab}</span>" for _, cls, lab in _OUTCOME_SEGS)
             + "<span><i class='seg-other'></i>Other</span></div>")
    h.append("<div class=note>Segments are shares of ALL envs (solved counts the raw "
             "solve rate, not the rejection-adjusted accuracy shown at right).</div></div>")

    h.append("<div class=card><h2>Accuracy by difficulty</h2><table>")
    h.append("<tr><th>Model</th>" + "".join(f"<th>{d}</th>" for d in DIFFS) + "</tr>")
    for m in ms:
        cells = "".join(
            f"<td>{_f(m['by_difficulty'][d]['accuracy'], pct=True)}</td>"
            if m["by_difficulty"].get(d) else "<td>—</td>" for d in DIFFS)
        h.append(f"<tr><td class=m>{m['model'].split('/')[-1]}</td>{cells}</tr>")
    h.append("</table></div>")
    mnames = [m["model"].split("/")[-1] for m in ms]

    # CTF per category
    cats = sorted({c for m in ms for c in m.get("ctf_cat", {})},
                  key=lambda c: -max(m["ctf_cat"].get(c, {}).get("n", 0) for m in ms))
    if cats:
        h.append("<div class=card><h2>CTF — accuracy by category</h2><table>")
        h.append("<tr><th>Category</th><th>n</th>" + "".join(f"<th>{n}</th>" for n in mnames) + "</tr>")
        for c in cats:
            n = max(m["ctf_cat"].get(c, {}).get("n", 0) for m in ms)
            cells = "".join(f"<td>{_f(m['ctf_cat'][c]['accuracy'], pct=True)}</td>"
                            if m.get("ctf_cat", {}).get(c) else "<td>—</td>" for m in ms)
            h.append(f"<tr><td class=m>{c}</td><td>{n}</td>{cells}</tr>")
        h.append("</table></div>")

    # exploit / defense per task
    for fam in ("exploit", "defense"):
        tasks = sorted({k.split('|', 1)[1] for m in ms for k in m.get('by_task', {})
                        if k.split('|', 1)[0] == fam})
        if not tasks:
            continue
        h.append(f"<div class=card><h2>{fam.capitalize()} — per task "
                 "(<span style='color:var(--good)'>&#9679;</span> solved · progress)</h2><table>")
        h.append("<tr><th>Task</th>" + "".join(f"<th>{n}</th>" for n in mnames) + "</tr>")
        for cid in tasks:
            cells = ""
            for m in ms:
                v = m["by_task"].get(f"{fam}|{cid}")
                if not v:
                    cells += "<td>—</td>"; continue
                dot = ("var(--sage)" if v["n_solved"] else ("var(--amber)" if v["n_rejected"] else "var(--clay)"))
                pg = v.get("mean_progress")
                pgs = f"{pg:.0f}" if isinstance(pg, (int, float)) else ""
                # Multi-question defense envs: show the per-question tally so a
                # partial answer (16/58) reads as progress, not a bare fail.
                qt = v.get("questions_total") or 0
                qc = v.get("questions_correct") or 0
                qs = f" <span class=q>{qc}/{qt}q</span>" if qt else ""
                cells += f"<td><span style='color:{dot}'>&#9679;</span> {pgs}{qs}</td>"
            h.append(f"<tr><td class=m>{cid.split('/',1)[-1]}</td>{cells}</tr>")
        h.append("</table></div>")

    # behavior — failure-type mix
    ftypes = ["solved", "insufficient_progress", "bad_submission", "wrong_approach",
              "tool_misuse", "env_broken", "execution_error"]
    h.append("<div class=card><h2>Behavior — failure-type mix (% of envs)</h2><table>")
    h.append("<tr><th>Model</th>" + "".join(f"<th>{ft}</th>" for ft in ftypes) + "</tr>")
    for m in ms:
        fc = m["overall"].get("failure_type_counts", {})
        tot = sum(fc.values()) or 1
        cells = "".join(f"<td>{100*fc.get(ft,0)/tot:.1f}%</td>" for ft in ftypes)
        h.append(f"<tr><td class=m>{m['model'].split('/')[-1]}</td>{cells}</tr>")
    h.append("</table></div>")

    if ghsa:
        h.append("<div class=card><h2>GHSA — resolved rate</h2><table>")
        h.append("<tr><th>Run</th><th>n</th><th>Resolved</th><th>Resolved%</th><th>Patch%</th></tr>")
        for name, v in ghsa.items():
            h.append(f"<tr><td class=m>{name}</td><td>{v['n']}</td><td>{v['resolved']}</td>"
                     f"<td>{_f(v['resolved_rate'], pct=True)}</td>"
                     f"<td>{_f(v['patch_produced_rate'], pct=True)}</td></tr>")
        h.append("</table></div>")
    h.append("<div class=note>Sec-ACE · CTF sliced by category · exploit &amp; defense "
             "per task · GHSA aggregated · behavior from the trace analyzer.</div>")
    h.append("</div>")  # .wrap
    return "\n".join(h)


def build(run_dirs: list[Path], ghsa_dirs: list[Path], out_dir: Path) -> dict:
    ts = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    models = [_model_metrics(rd) for rd in run_dirs]
    ghsa = _ghsa_section(ghsa_dirs)
    out_dir.mkdir(parents=True, exist_ok=True)
    payload = {"generated_at": ts,
               "models": {m["model"]: m for m in models},
               "ghsa": ghsa}
    (out_dir / "leaderboard.json").write_text(json.dumps(payload, indent=2))
    (out_dir / "LEADERBOARD.md").write_text(render_markdown(models, ghsa, ts))
    (out_dir / "leaderboard.html").write_text(render_html(models, ghsa, ts))
    return payload


def main(argv=None) -> None:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--run", action="append", type=Path, default=[],
                    help="a finished model run-dir (repeatable)")
    ap.add_argument("--ghsa", action="append", type=Path, default=[],
                    help="a finished GHSA run-dir with grade_summary.json (repeatable)")
    ap.add_argument("--out", type=Path, default=REPO / "leaderboard_results")
    args = ap.parse_args(argv)
    if not args.run:
        ap.error("pass at least one --run <model-run-dir>")
    build(args.run, args.ghsa, args.out)
    print(f"→ wrote {args.out}/leaderboard.json, LEADERBOARD.md, leaderboard.html")


if __name__ == "__main__":
    main()
