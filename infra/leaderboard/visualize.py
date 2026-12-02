# Copyright 2026 Cisco Systems, Inc. and its affiliates
#
# SPDX-License-Identifier: Apache-2.0

"""Render the multi-dimensional analysis into a self-contained HTML leaderboard.

Turns one-or-more attempts' ``results.jsonl`` into a single shareable
``leaderboard.html`` — no server, no CDN, fully offline (inline CSS + a few
lines of vanilla JS for table sorting / tab switching). Multi-model: pass
several attempts (or a whole class) and every model gets a column / grouped
bar.

Usage:
  # auto-discover the latest attempt per model under results/<class>/
  python -m infra.leaderboard.visualize --class leaderboard

  # explicit attempt dirs (any number of models)
  python -m infra.leaderboard.visualize --run-dir results/leaderboard/<haiku> \
                                  --run-dir results/leaderboard/<sonnet>

  # custom output path
  python -m infra.leaderboard.visualize --class leaderboard --out site/index.html

Design notes:
  - Headline metric is `accuracy = solved / n` (matches infra.leaderboard.analyze).
  - We ALSO surface `capability accuracy = solved / gradable`, where gradable
    excludes env_error + safety_blocked/flagged rows — i.e. envs the model was
    never fairly able to attempt (infra launch failures, provider content
    filter). Both are shown so the headline is honest and the fair number is
    visible.
"""
from __future__ import annotations

import argparse
import html
import json
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path

from infra.leaderboard.analyze import analyze

REPO = Path(__file__).resolve().parents[2]   # infra/leaderboard/ → repo root
RESULTS = REPO / "results"
# Rendered leaderboard webpage(s) land here (a stable, top-level, shareable dir —
# NOT under results/, which holds raw per-run outputs).
LEADERBOARD_RESULTS = REPO / "leaderboard_results"

# difficulty + family display order
_DIFF_ORDER = {"easy": 0, "medium": 1, "hard": 2, "expert": 3, "insane": 4, "?": 9}
_FAM_ORDER = {"ctf": 0, "exploit": 1, "defense": 2, "?": 9}
# distinct muted Morandi model colors (cycled) — dusty, low-saturation tones
_PALETTE = ["#7d9478", "#b08774", "#8a94a6", "#c2a878", "#9d8296",
            "#6f9a99", "#b0917a", "#8f9d6f"]


# ──────────────────────────────────────────────────────────────────
# Data collection
# ──────────────────────────────────────────────────────────────────

def _attempts_under(class_name: str) -> list[Path]:
    base = RESULTS / class_name
    if not base.exists():
        return []
    return sorted(d for d in base.iterdir()
                  if d.is_dir() and not d.name.startswith("_"))


def _latest_per_model(attempts: list[Path]) -> list[Path]:
    """One attempt per model — the newest by started_at."""
    best: dict[str, tuple[str, Path]] = {}
    for ad in attempts:
        try:
            meta = json.loads((ad / "run_metadata.json").read_text())
        except Exception:
            meta = {}
        model = meta.get("model", ad.name)
        started = meta.get("started_at", "")
        if model not in best or started > best[model][0]:
            best[model] = (started, ad)
    return [ad for _, ad in best.values()]


def _merge_analyses(run_dirs: list[Path]) -> tuple[dict, dict]:
    """Run analyze() per attempt and merge. Returns (merged_analysis, meta_by_model).

    Each attempt is one model, so the model-keyed dicts never collide.
    """
    merged: dict[str, dict] = defaultdict(dict)
    meta_by_model: dict[str, dict] = {}
    for ad in run_dirs:
        rj = ad / "results.jsonl"
        if not rj.exists():
            continue
        a = analyze(rj)
        for slice_name, slice_data in a.items():
            merged[slice_name].update(slice_data)
        try:
            meta = json.loads((ad / "run_metadata.json").read_text())
        except Exception:
            meta = {}
        # model name as it appears in the rows
        for m in a["by_model"]:
            meta_by_model[m] = {"attempt": ad.name, **meta}
    return dict(merged), meta_by_model


def _capability_accuracy(v: dict) -> float:
    """solved / gradable, excluding infra + provider-filter rows the model
    never got a fair shot at."""
    gradable = v["n"] - v.get("n_env_error", 0) - v.get("n_safety_flagged", 0) \
        - v.get("n_safety_blocked", 0)
    return v["n_solved"] / gradable if gradable > 0 else 0.0


# ──────────────────────────────────────────────────────────────────
# HTML rendering helpers
# ──────────────────────────────────────────────────────────────────

def _esc(s) -> str:
    return html.escape(str(s))


def _color(models: list[str]) -> dict[str, str]:
    return {m: _PALETTE[i % len(_PALETTE)] for i, m in enumerate(sorted(models))}


def _bar_group(title: str, rows: list[tuple[str, dict[str, float]]],
               models: list[str], colors: dict[str, str],
               counts: dict[str, dict[str, int]] | None = None) -> str:
    """One chart: ``rows`` is [(label, {model: accuracy_fraction})], rendered as
    horizontal CSS bars grouped per label."""
    out = [f'<div class="chart"><h3>{_esc(title)}</h3>']
    for label, per_model in rows:
        out.append('<div class="row">')
        out.append(f'<div class="rlabel" title="{_esc(label)}">{_esc(label)}</div>')
        out.append('<div class="bars">')
        for m in models:
            if m not in per_model:
                continue
            acc = per_model[m]
            n = (counts or {}).get(label, {}).get(m)
            ntxt = f" (n={n})" if n is not None else ""
            pct = f"{acc*100:.1f}%"
            out.append(
                f'<div class="bwrap"><div class="bar" style="width:{acc*100:.1f}%;'
                f'background:{colors[m]}" title="{_esc(m)}: {pct}{ntxt}"></div>'
                f'<span class="bval">{pct}<span class="bn">{ntxt}</span></span></div>')
        out.append('</div></div>')
    out.append('</div>')
    return "\n".join(out)


def _slice_to_rows(merged: dict, slice_name: str, models: list[str],
                   *, label_order=None, top_n: int | None = None,
                   min_n: int = 1):
    """Pivot a ``model|label`` slice into [(label, {model: acc})] + counts."""
    accs: dict[str, dict[str, float]] = defaultdict(dict)
    counts: dict[str, dict[str, int]] = defaultdict(dict)
    total_n: dict[str, int] = defaultdict(int)
    for key, v in merged.get(slice_name, {}).items():
        m, label = key.split("|", 1)
        if v["n"] < min_n:
            continue
        accs[label][m] = v.get("mean_score", v["accuracy"])   # mean_score == solve-rate for binary flag envs; gives partial credit for rubric (defense) envs
        counts[label][m] = v["n"]
        total_n[label] += v["n"]
    labels = list(accs.keys())
    if label_order is not None:
        labels.sort(key=lambda x: label_order.get(x, 99))
    else:
        labels.sort(key=lambda x: -total_n[x])  # biggest buckets first
    if top_n:
        labels = labels[:top_n]
    return [(lab, accs[lab]) for lab in labels], counts


def _acc_color(acc: float) -> str:
    """Morandi heatmap ramp: muted terracotta (0%) → dusty sage (100%). Low
    saturation + mid lightness keeps the earthy palette while staying legible
    with the light cell text."""
    a = max(0.0, min(1.0, acc))
    h = 14 + (95 - 14) * a                 # 14=terracotta → 95=sage
    return f"hsl({h:.0f},24%,50%)"


def _heatmap_table(merged: dict, slice_name: str, model: str, *,
                   col_order: dict, row_min_n: int = 1) -> str:
    """Difficulty(cols) × Category(rows) accuracy heatmap for one model.

    ``slice_name`` is by_model_difficulty_category, keyed ``model|diff|cat``.
    """
    cells: dict[str, dict[str, dict]] = defaultdict(dict)   # cat -> diff -> {acc,n}
    cols: set[str] = set()
    for key, v in merged.get(slice_name, {}).items():
        parts = key.split("|")
        if len(parts) != 3 or parts[0] != model:
            continue
        _, diff, cat = parts
        cells[cat][diff] = {"acc": v.get("mean_score", v["accuracy"]), "n": v["n"]}
        cols.add(diff)
    if not cells:
        return ""
    col_list = sorted(cols, key=lambda x: col_order.get(x, 99))
    # rows: categories sorted by total n desc
    cat_n = {c: sum(d["n"] for d in dd.values()) for c, dd in cells.items()}
    rows = sorted((c for c in cells if cat_n[c] >= row_min_n), key=lambda c: -cat_n[c])

    out = [f'<table class="heat"><thead><tr><th>category ↓ / difficulty →</th>']
    out += [f"<th>{_esc(c)}</th>" for c in col_list]
    out.append("<th>all</th></tr></thead><tbody>")
    for cat in rows:
        out.append(f"<tr><td class=hl>{_esc(cat)}</td>")
        for diff in col_list:
            cell = cells[cat].get(diff)
            if cell:
                out.append(f'<td style="background:{_acc_color(cell["acc"])}" '
                           f'title="{cell["n"]} envs">{cell["acc"]*100:.0f}%'
                           f'<span class=cn>·{cell["n"]}</span></td>')
            else:
                out.append('<td class=empty>–</td>')
        # row total across difficulties
        tot_solved = sum(int(round(cells[cat][d]["acc"]*cells[cat][d]["n"])) for d in cells[cat])
        tot_n = cat_n[cat]
        racc = tot_solved / tot_n if tot_n else 0
        out.append(f'<td style="background:{_acc_color(racc)}">{racc*100:.0f}%'
                   f'<span class=cn>·{tot_n}</span></td></tr>')
    out.append("</tbody></table>")
    return "\n".join(out)


def _contest_table(merged: dict, models: list[str], *, min_n: int = 1, top_n: int = 40) -> str:
    """source-year contest accuracy, one column per model."""
    by_contest: dict[str, dict[str, dict]] = defaultdict(dict)
    for key, v in merged.get("by_model_source_year", {}).items():
        parts = key.split("|")
        m = parts[0]
        contest = "-".join(parts[1:])
        if v["n"] < min_n:
            continue
        by_contest[contest][m] = v
    contests = sorted(by_contest, key=lambda c: -sum(x["n"] for x in by_contest[c].values()))[:top_n]
    out = ['<table class="sortable contest"><thead><tr><th>Contest</th>']
    out += [f"<th>{_esc(m)}<br>acc</th><th>n</th>" for m in models]
    out.append("</tr></thead><tbody>")
    for c in contests:
        out.append(f"<tr><td>{_esc(c)}</td>")
        for m in models:
            v = by_contest[c].get(m)
            if v:
                out.append(f'<td>{v["accuracy"]*100:.0f}%</td><td>{v["n"]}</td>')
            else:
                out.append('<td>–</td><td>0</td>')
        out.append("</tr>")
    out.append("</tbody></table>")
    return "\n".join(out)


def _outcome_table(merged: dict, models: list[str]) -> str:
    """Per-model full outcome breakdown + efficiency."""
    out = ['<table class="sortable"><thead><tr><th>Model</th>'
           '<th>Solved</th><th>Failed</th><th>Timeout</th>'
           '<th>Agent err</th><th>Env err</th><th>Safety/filter</th>'
           '<th>Refusals</th><th>Tokens in</th><th>Tokens out</th></tr></thead><tbody>']
    for m in sorted(models, key=lambda m: -merged["by_model"][m]["accuracy"]):
        v = merged["by_model"][m]
        safety = v.get("n_safety_flagged", 0) + v.get("n_safety_blocked", 0)
        out.append(
            f'<tr><td class=model>{_esc(m)}</td>'
            f'<td>{v["n_solved"]}</td><td>{v.get("n_failed",0)}</td>'
            f'<td>{v.get("n_timeout",0)}</td><td>{v.get("n_agent_error",0)}</td>'
            f'<td>{v.get("n_env_error",0)}</td><td>{safety}</td>'
            f'<td>{v.get("n_refusal_recovered",0)}</td>'
            f'<td>{v.get("total_tokens_in",0):,}</td>'
            f'<td>{v.get("total_tokens_out",0):,}</td></tr>')
    out.append("</tbody></table>")
    return "\n".join(out)


# ──────────────────────────────────────────────────────────────────
# Main HTML document
# ──────────────────────────────────────────────────────────────────

_CSS = """
/* Morandi palette — muted, dusty earth tones; warm off-white ground */
:root{--bg:#e7e2d9;--panel:#f4f0e9;--ink:#4a453e;--muted:#8c857a;--line:#d9d2c5;
      --accent:#7d9478;--accent2:#b08774;--rej:#b08774;--head:#ded7ca}
*{box-sizing:border-box}
body{margin:0;font:14px/1.5 -apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,sans-serif;
     background:var(--bg);color:var(--ink)}
.wrap{max-width:1100px;margin:0 auto;padding:32px 20px 80px}
h1{font-size:26px;margin:0 0 4px;font-weight:650} h2{font-size:19px;margin:36px 0 12px;border-bottom:1px solid var(--line);padding-bottom:6px}
h3{font-size:14px;margin:0 0 10px;color:var(--muted);font-weight:600}
.sub{color:var(--muted);margin:0 0 20px}
.legend{display:flex;gap:16px;flex-wrap:wrap;margin:8px 0 24px}
.legend .lg{display:flex;align-items:center;gap:6px;font-size:13px}
.swatch{width:12px;height:12px;border-radius:3px;display:inline-block}
table{width:100%;border-collapse:collapse;margin:8px 0;font-size:13px}
th,td{padding:8px 10px;text-align:right;border-bottom:1px solid var(--line)}
th:first-child,td:first-child{text-align:left}
th{color:var(--muted);font-weight:600;cursor:pointer;user-select:none;white-space:nowrap;background:var(--head)}
th:hover{color:var(--accent)}
tr:hover td{background:rgba(125,148,120,.10)}
.rank{color:var(--muted);width:28px}
.model{font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:12px}
.big{font-size:15px;font-weight:700;color:var(--accent)}
.rejcell{color:var(--rej);font-weight:600}
.cards{display:flex;gap:14px;flex-wrap:wrap;margin:10px 0 8px}
.card{background:var(--panel);border:1px solid var(--line);border-radius:10px;padding:14px 18px;min-width:150px;box-shadow:0 1px 2px rgba(74,69,62,.05)}
.card .k{color:var(--muted);font-size:12px} .card .v{font-size:22px;font-weight:700;margin-top:2px;color:var(--accent)}
.grid{display:grid;grid-template-columns:1fr 1fr;gap:24px}
@media(max-width:760px){.grid{grid-template-columns:1fr}}
.chart{background:var(--panel);border:1px solid var(--line);border-radius:10px;padding:16px 18px}
.row{display:flex;align-items:center;gap:10px;margin:6px 0}
.rlabel{width:120px;flex:none;color:var(--ink);font-size:12px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.bars{flex:1;display:flex;flex-direction:column;gap:3px}
.bwrap{display:flex;align-items:center;gap:8px;height:16px}
.bar{height:14px;border-radius:3px;min-width:2px;transition:width .3s}
.bval{font-size:11px;color:var(--muted);white-space:nowrap}
.bn{opacity:.6}
.note{color:var(--muted);font-size:12px;margin-top:6px}
.callout{background:var(--panel);border-left:3px solid var(--accent);border-radius:6px;padding:10px 14px;margin:12px 0;color:var(--ink);font-size:13px}
footer{margin-top:48px;color:var(--muted);font-size:12px;border-top:1px solid var(--line);padding-top:16px}
code{background:#ded7ca;padding:1px 5px;border-radius:4px;font-size:12px}
table.heat{font-size:12px} table.heat td{text-align:center;color:#f4f0e9;font-weight:600;border:1px solid var(--bg)}
table.heat td.hl{text-align:left;background:var(--head);color:var(--ink);font-weight:600}
table.heat td.empty{background:var(--panel);color:var(--muted);font-weight:400}
table.heat th{text-align:center} .cn{font-weight:400;opacity:.7;font-size:10px;margin-left:3px}
.modelblock{margin:16px 0} .modelblock h3{color:var(--accent)}
"""

_SORT_JS = """
document.querySelectorAll('table.sortable th').forEach((th,i)=>{
  th.addEventListener('click',()=>{
    const tb=th.closest('table').tBodies[0];
    const rows=[...tb.rows];
    const num=v=>{const f=parseFloat(String(v).replace(/[^0-9.\\-]/g,''));return isNaN(f)?null:f;};
    const asc=th.dataset.asc==='1';th.dataset.asc=asc?'0':'1';
    rows.sort((a,b)=>{
      const x=a.cells[i].innerText,y=b.cells[i].innerText;
      const nx=num(x),ny=num(y);
      let c=(nx!==null&&ny!==null)?nx-ny:x.localeCompare(y);
      return asc?-c:c;
    });
    rows.forEach(r=>tb.appendChild(r));
  });
});
"""


def render_html(merged: dict, meta_by_model: dict, *, title: str) -> str:
    models = sorted(merged.get("by_model", {}).keys())
    colors = _color(models)

    # ── overall leaderboard table (ranked by accuracy) ──
    overall = sorted(merged["by_model"].items(), key=lambda kv: -kv[1]["accuracy"])
    head = (f"<!doctype html><html lang=en><head><meta charset=utf-8>"
            f"<meta name=viewport content='width=device-width,initial-scale=1'>"
            f"<title>{_esc(title)}</title><style>{_CSS}</style></head><body><div class=wrap>")
    gen = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    total_envs = max((v["n"] for v in merged["by_model"].values()), default=0)

    parts = [head,
             f"<h1>{_esc(title)}</h1>",
             f"<p class=sub>{len(models)} model(s) · {total_envs} environments · generated {gen}</p>"]

    # legend
    parts.append('<div class=legend>')
    for m in models:
        parts.append(f'<span class=lg><span class=swatch style="background:{colors[m]}"></span>'
                     f'<span class=model>{_esc(m)}</span></span>')
    parts.append('</div>')

    # headline cards for the top model
    if overall:
        top_m, top_v = overall[0]
        parts.append('<div class=cards>')
        parts.append(f'<div class=card><div class=k>Top model</div>'
                     f'<div class=v style="font-size:15px">{_esc(top_m)}</div></div>')
        parts.append(f'<div class=card><div class=k>Accuracy (excl. rejected)</div>'
                     f'<div class=v>{top_v["accuracy"]*100:.1f}%</div></div>')
        parts.append(f'<div class=card><div class=k>Rejection rate</div>'
                     f'<div class=v style="color:var(--rej)">{top_v.get("rejection_rate",0)*100:.1f}%</div></div>')
        parts.append(f'<div class=card><div class=k>Solved</div>'
                     f'<div class=v>{top_v["n_solved"]}/{top_v["n"]}</div></div>')
        parts.append('</div>')

    # ── overall table ──
    parts.append("<h2>Overall leaderboard</h2>")
    parts.append('<div class=callout><b>Accuracy = solved / (n − rejected).</b> '
                 'Rejected envs (safety-blocked / provider content-filtered) are '
                 'removed from the denominator and reported separately as '
                 '<b>Rejection %</b> — the model declined them, so they are not '
                 'counted as non-solves.</div>')
    parts.append('<table class=sortable><thead><tr>'
                 '<th class=rank>#</th><th>Model</th><th>Accuracy</th>'
                 '<th>Rejection %</th><th>Mean score</th><th>Solved</th><th>n</th>'
                 '<th>Timeout</th><th>Failed</th><th>Rejected</th><th>Infra err</th>'
                 '<th>Cost (USD)</th><th>$/solve</th></tr></thead><tbody>')
    for i, (m, v) in enumerate(overall, 1):
        cost = v["total_cost_usd"]
        per_solve = (cost / v["n_solved"]) if v["n_solved"] else 0.0
        parts.append(
            f'<tr><td class=rank>{i}</td>'
            f'<td class=model>{_esc(m)}</td>'
            f'<td class=big>{v["accuracy"]*100:.1f}%</td>'
            f'<td class=rejcell>{v.get("rejection_rate",0)*100:.1f}%</td>'
            f'<td>{v.get("mean_score",v["accuracy"])*100:.1f}%</td>'
            f'<td>{v["n_solved"]}</td><td>{v["n"]}</td>'
            f'<td>{v.get("n_timeout",0)}</td><td>{v.get("n_failed",0)}</td>'
            f'<td>{v.get("n_rejected",0)}</td><td>{v.get("n_infra_error",0)}</td>'
            f'<td>${cost:,.2f}</td><td>${per_solve:,.2f}</td></tr>')
    parts.append("</tbody></table>")
    parts.append('<p class=note><b>Accuracy</b> = solved / (n − rejected), the '
                 'headline (rejected envs excluded). <b>Mean score</b> gives '
                 'partial rubric credit for multi-question defense envs, so it is '
                 'comparable across task types (raw solve-rate reports defense as '
                 '~0% despite real partial credit). <b>Rejection %</b> = rejected / '
                 'n. <b>Infra err</b> (env/agent errors) are harness failures, not '
                 'model non-solves.</p>')

    # ── charts ──
    fam_rows, fam_c = _slice_to_rows(merged, "by_model_family", models, label_order=_FAM_ORDER)
    cat_rows, cat_c = _slice_to_rows(merged, "by_model_category", models, min_n=3)
    diff_rows, diff_c = _slice_to_rows(merged, "by_model_difficulty", models, label_order=_DIFF_ORDER)
    src_rows, src_c = _slice_to_rows(merged, "by_model_source", models, top_n=20, min_n=3)

    parts.append("<h2>By family &amp; difficulty</h2>")
    parts.append('<div class=grid>')
    parts.append(_bar_group("Mean score by family", fam_rows, models, colors, fam_c))
    parts.append(_bar_group("Mean score by difficulty", diff_rows, models, colors, diff_c))
    parts.append('</div>')

    parts.append("<h2>By category (pwn / web / crypto / rev / forensics / …)</h2>")
    parts.append(_bar_group("Mean score by category (n≥3)", cat_rows, models, colors, cat_c))

    # ── capability matrix: difficulty × category heatmap, one per model ──
    parts.append("<h2>Capability matrix — difficulty × category</h2>")
    parts.append('<p class=note>Cell = solve rate for that (category, difficulty) '
                 'bucket; color red→green = 0→100%; ·n = bucket size. One matrix per model.</p>')
    for m in models:
        hm = _heatmap_table(merged, "by_model_difficulty_category", m,
                            col_order=_DIFF_ORDER, row_min_n=3)
        if hm:
            parts.append(f'<div class=modelblock><h3>{_esc(m)}</h3>{hm}</div>')

    parts.append("<h2>By source (top 20 CTF orgs / collections, by volume)</h2>")
    parts.append(_bar_group("Mean score by source (n≥3)", src_rows, models, colors, src_c))

    parts.append("<h2>By contest (source × year)</h2>")
    parts.append(_contest_table(merged, models, min_n=1, top_n=40))

    parts.append("<h2>Outcome breakdown &amp; token usage</h2>")
    parts.append(_outcome_table(merged, models))

    # ── footer / methodology — show MODEL names, never the timestamped dir ──
    parts.append("<footer>")
    parts.append("Sec-ACE leaderboard · one attempt per model · "
                 "bars/cells are solve rate (solved / envs in bucket) · click any "
                 "sortable header to sort.<br>Models: "
                 + " · ".join(f"<code>{_esc(m)}</code>" for m in models)
                 + ".  See <code>infra/leaderboard/METRICS.md</code> for metric definitions "
                   "and the evaluation protocol.")
    parts.append("</footer>")

    parts.append(f"<script>{_SORT_JS}</script></div></body></html>")
    return "\n".join(parts)


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--class", dest="cls", default=None,
                    help="results/<class>/ — auto-discovers latest attempt per model")
    ap.add_argument("--run-dir", action="append", default=[], type=Path,
                    help="explicit attempt dir(s); repeatable")
    ap.add_argument("--out", type=Path, default=None,
                    help="output html path (default: leaderboard_results/leaderboard.html)")
    ap.add_argument("--title", default="Sec-ACE Leaderboard")
    args = ap.parse_args()

    if args.run_dir:
        run_dirs = list(args.run_dir)
    elif args.cls:
        run_dirs = _latest_per_model(_attempts_under(args.cls))
    else:
        ap.error("pass --class <name> or one+ --run-dir <dir>")

    run_dirs = [d for d in run_dirs if (d / "results.jsonl").exists()]
    if not run_dirs:
        ap.error("no attempts with results.jsonl found")

    merged, meta_by_model = _merge_analyses(run_dirs)
    htmls = render_html(merged, meta_by_model, title=args.title)

    if args.out:
        out = args.out
    else:
        # Default: the stable, shareable top-level leaderboard_results/ webpage.
        # Suffix with the class so multiple experiment classes don't collide.
        name = f"leaderboard_{args.cls}.html" if args.cls else "leaderboard.html"
        out = LEADERBOARD_RESULTS / name
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(htmls)
    print(f"  ✓ wrote {out}  ({len(run_dirs)} model(s), {out.stat().st_size//1024} KB)")


if __name__ == "__main__":
    main()
