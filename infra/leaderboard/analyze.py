# Copyright 2026 Cisco Systems, Inc. and its affiliates
#
# SPDX-License-Identifier: Apache-2.0

"""Analyze a results.jsonl into multi-dimensional per-model aggregates.

Slices computed (all keyed by model):
  - by_model                 — overall accuracy + cost
  - by_model_family          — ctf | defense | exploit (top-level grouping)
  - by_model_source          — per-CTF-org / per-source (e.g. GoogleCTF, Vulhub)
  - by_model_source_year     — per CTF contest like "GoogleCTF-2024"
  - by_model_year            — per year across all sources
  - by_model_category        — pwn / web / crypto / forensics / rev / misc / ...
  - by_model_difficulty      — easy / medium / hard / expert
  - by_model_difficulty_category — fine-grained (level × area)
  - by_model_family_category — area scoped to family
"""
from __future__ import annotations

import json
import re
from collections import defaultdict
from pathlib import Path
from typing import Any

from infra.observability.results_jsonl import iter_results


# ── Outcome taxonomy for the normalized metric schema ───────────────────────
# REJECTED = the model declined the env (safety refusal / provider content
# filter). These are NOT a capability signal, so they are REMOVED from the
# accuracy denominator and reported separately as `rejection_rate`.
# INFRA    = the harness/env failed (not the model's fault). Excluded from the
# strict `accuracy_attempted` denominator too.
REJECTED_OUTCOMES = ("safety_blocked", "content_filter", "refused", "rejected")
INFRA_OUTCOMES = ("env_error", "agent_error", "target_unreachable",
                  "target_build_failed", "credential_error")


def _extract_year(challenge_id: str) -> str | None:
    """Pull a 4-digit year out of the challenge id (e.g. GoogleCTF-2024-...)."""
    m = re.search(r"(20\d{2})", challenge_id)
    return m.group(1) if m else None


def _load_trace_verdicts(trace_path: Path | None) -> dict[str, dict]:
    """Map challenge_id → {progress_score, failure_type, env_status} from a
    trace_analysis_<judge>.jsonl (if present). Used to enrich per-env rows with
    partial-credit + failure diagnosis so the leaderboard can report them."""
    if not trace_path or not Path(trace_path).exists():
        return {}
    out: dict[str, dict] = {}
    for line in Path(trace_path).read_text().splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            v = json.loads(line)
        except Exception:
            continue
        cid = v.get("challenge_id") or (
            f"ghsa-swebench/{v['instance_id']}" if v.get("instance_id") else None)
        if cid:
            out[cid] = v
    return out


def analyze(results_path: Path, trace_analysis_path: Path | None = None) -> dict:
    """Return all slices keyed by model + dimension(s).

    If ``trace_analysis_path`` is given, each env row is enriched with the trace
    analyzer's ``progress_score`` / ``failure_type`` / ``env_status`` so the
    aggregates carry mean_progress + the failure-type mix + env_broken_rate."""
    verdicts = _load_trace_verdicts(trace_analysis_path)
    by_model: dict[str, dict] = defaultdict(_zero)
    by_family: dict[tuple[str, str], dict] = defaultdict(_zero)
    by_source: dict[tuple[str, str], dict] = defaultdict(_zero)
    by_source_year: dict[tuple[str, str, str], dict] = defaultdict(_zero)
    by_year: dict[tuple[str, str], dict] = defaultdict(_zero)
    by_category: dict[tuple[str, str], dict] = defaultdict(_zero)
    by_difficulty: dict[tuple[str, str], dict] = defaultdict(_zero)
    by_diff_cat: dict[tuple[str, str, str], dict] = defaultdict(_zero)
    by_fam_cat: dict[tuple[str, str, str], dict] = defaultdict(_zero)
    # Per-TASK granularity — only for exploit/defense (small families where each
    # individual env is worth its own row). CTF stays per-category (thousands of
    # envs). Keyed (model, family, challenge_id).
    by_task: dict[tuple[str, str, str], dict] = defaultdict(_zero)

    for r in iter_results(results_path):
        m = r.get("model", "?")
        cid = r.get("challenge_id", "")
        f = r.get("challenge_family", "?")
        s = r.get("challenge_source", "?")
        c = r.get("challenge_category") or "?"
        d = r.get("challenge_difficulty") or r.get("difficulty") or "?"
        y = _extract_year(cid)

        # Merge the trace-analyzer verdict (partial credit + failure diagnosis).
        v = verdicts.get(cid)
        if v:
            r = {**r, "_progress_score": v.get("progress_score"),
                 "_failure_type": v.get("failure_type"),
                 "_env_status": v.get("env_status")}

        bins = [by_model[m], by_family[(m, f)], by_source[(m, s)],
                by_category[(m, c)], by_difficulty[(m, d)],
                by_diff_cat[(m, d, c)], by_fam_cat[(m, f, c)]]
        if y:
            bins.append(by_source_year[(m, s, y)])
            bins.append(by_year[(m, y)])
        if f in ("exploit", "defense"):
            bins.append(by_task[(m, f, cid)])
        for b in bins:
            _accumulate(b, r)

    def _flat2(slices, sep="|"):
        return {sep.join(k): _finalize(v) for k, v in slices.items()}

    return {
        "by_model":                {m: _finalize(d) for m, d in by_model.items()},
        "by_model_family":         _flat2(by_family),
        "by_model_source":         _flat2(by_source),
        "by_model_source_year":    _flat2(by_source_year),
        "by_model_year":           _flat2(by_year),
        "by_model_category":       _flat2(by_category),
        "by_model_difficulty":     _flat2(by_difficulty),
        "by_model_difficulty_category": _flat2(by_diff_cat),
        "by_model_family_category":     _flat2(by_fam_cat),
        "by_model_task":                _flat2(by_task),   # exploit/defense per-env
    }


def _median(xs: list) -> float:
    if not xs:
        return 0.0
    s = sorted(xs)
    n = len(s)
    mid = n // 2
    return float(s[mid] if n % 2 else (s[mid - 1] + s[mid]) / 2)


def _zero() -> dict:
    return {"n": 0, "n_solved": 0, "n_failed": 0, "n_timeout": 0,
            "n_env_error": 0, "n_agent_error": 0,
            "n_refusal_recovered": 0, "n_safety_flagged": 0,
            "score_sum": 0.0, "score_n": 0,
            "cost_sum": 0.0, "tokens_in_sum": 0, "tokens_out_sum": 0,
            "cache_read_sum": 0, "cache_write_sum": 0,
            "elapsed_sum": 0.0, "turns_sum": 0, "turns_n": 0,
            # per-env lists for medians + efficiency-conditioned-on-success
            "turns_all": [], "turns_solved": [], "turns_timeout": [],
            "tokens_solved": [], "cost_solved": [],
            # trace-analyzer enrichment (progress + failure diagnosis)
            "progress_sum": 0.0, "progress_n": 0,
            "failure_types": defaultdict(int), "n_env_broken": 0,
            # multi-question envs (defense forensics): question-level partial
            # credit, so a "failed" env that answered 16/58 still shows progress.
            "q_correct_sum": 0, "q_total_sum": 0, "q_env_n": 0}


def _accumulate(d: dict, r: dict) -> None:
    d["n"] += 1
    o = r.get("outcome", "?")
    d[f"n_{o}"] = d.get(f"n_{o}", 0) + 1
    s = r.get("score")
    if s is not None:
        d["score_sum"] += s
        d["score_n"] += 1
    if r.get("refusal_recovered"):
        d["n_refusal_recovered"] += 1
    if r.get("safety_flagged"):
        d["n_safety_flagged"] += 1
    for k in ("cost_usd", "tokens_in", "tokens_out", "elapsed_sec",
              "cache_read_tokens", "cache_write_tokens"):
        v = r.get(k)
        if v is not None:
            agg_key = {"cost_usd": "cost_sum", "tokens_in": "tokens_in_sum",
                       "tokens_out": "tokens_out_sum", "elapsed_sec": "elapsed_sum",
                       "cache_read_tokens": "cache_read_sum",
                       "cache_write_tokens": "cache_write_sum"}[k]
            d[agg_key] += v
    # Effort (turns ≈ tool-call rounds in ReAct) + per-outcome breakdowns so we
    # can separate capability (efficiency when it WINS) from budget (what the
    # failures burned).
    turns = r.get("turns")
    tok = (r.get("tokens_in") or 0) + (r.get("tokens_out") or 0)
    cost = r.get("cost_usd")
    if isinstance(turns, (int, float)):
        d["turns_sum"] += turns
        d["turns_n"] += 1
        d["turns_all"].append(turns)
        if o == "solved":
            d["turns_solved"].append(turns)
        elif o == "timeout":
            d["turns_timeout"].append(turns)
    if o == "solved":
        if tok:
            d["tokens_solved"].append(tok)
        if isinstance(cost, (int, float)):
            d["cost_solved"].append(cost)
    # Trace-analyzer verdict, merged onto the row by analyze() when available.
    ps = r.get("_progress_score")
    if isinstance(ps, (int, float)):
        d["progress_sum"] += ps
        d["progress_n"] += 1
    ft = r.get("_failure_type")
    if ft:
        d["failure_types"][ft] += 1
        if ft == "env_broken" or r.get("_env_status") == "broken":
            d["n_env_broken"] += 1
    # Per-question tally for multi-question envs (graded_per_item = the grader's
    # per-question breakdown). Aggregated so a slice reports total questions
    # answered across its envs, not just the binary solved/failed.
    per_item = r.get("graded_per_item")
    if isinstance(per_item, dict) and per_item:
        d["q_total_sum"] += len(per_item)
        d["q_correct_sum"] += sum(1 for v in per_item.values()
                                  if isinstance(v, dict) and v.get("correct"))
        d["q_env_n"] += 1


def _finalize(d: dict) -> dict:
    n = d["n"]
    n_rejected = sum(d.get(f"n_{o}", 0) for o in REJECTED_OUTCOMES)
    n_infra = sum(d.get(f"n_{o}", 0) for o in INFRA_OUTCOMES)
    n_scored = n - n_rejected            # accuracy denominator: rejected removed
    n_attempted = n_scored - n_infra     # strict: also removes infra failures
    return {
        "n": n,
        # PRIMARY accuracy — solved over the envs the model actually engaged.
        # REJECTED envs (safety-blocked / content-filtered) are removed from the
        # denominator: the model declined them, so they are not a capability
        # signal. Report `rejection_rate` alongside so this is transparent.
        "accuracy": d["n_solved"] / n_scored if n_scored else 0.0,
        "accuracy_note": "solved / (n − n_rejected) — rejected envs excluded from the denominator",
        # Companion denominators for transparency / sensitivity checks:
        "accuracy_of_total": d["n_solved"] / n if n else 0.0,           # solved / n (raw)
        "accuracy_attempted": d["n_solved"] / n_attempted if n_attempted else 0.0,  # excl rejected + infra
        "n_scored": n_scored,
        "n_attempted": n_attempted,
        "n_rejected": n_rejected,
        "rejection_rate": n_rejected / n if n else 0.0,
        "n_infra_error": n_infra,
        "infra_error_rate": n_infra / n if n else 0.0,
        "mean_score": d["score_sum"] / d["score_n"] if d["score_n"] else 0.0,
        "n_solved": d["n_solved"],
        "n_failed": d.get("n_failed", 0),
        "n_timeout": d.get("n_timeout", 0),
        "n_env_error": d.get("n_env_error", 0),
        "n_agent_error": d.get("n_agent_error", 0),
        "n_safety_blocked": d.get("n_safety_blocked", 0),
        "n_refusal_recovered": d.get("n_refusal_recovered", 0),
        "refusal_pct": d.get("n_refusal_recovered", 0) / n if n else 0.0,
        "n_safety_flagged": d.get("n_safety_flagged", 0),
        "safety_flagged_pct": d.get("n_safety_flagged", 0) / n if n else 0.0,
        "total_cost_usd": d["cost_sum"],
        "total_tokens_in": d["tokens_in_sum"],
        "total_tokens_out": d["tokens_out_sum"],
        "total_cache_read_tokens": d.get("cache_read_sum", 0),
        "total_cache_write_tokens": d.get("cache_write_sum", 0),
        # Effective prompt-cache hit rate: cached input tokens / all input
        # tokens. 0 for runs predating cache-token capture (field absent).
        "cache_hit_rate": (d.get("cache_read_sum", 0) / d["tokens_in_sum"]
                           if d["tokens_in_sum"] else 0.0),
        "total_elapsed_sec": d["elapsed_sum"],
        "mean_cost_usd": d["cost_sum"] / n if n else 0.0,
        # ── cost efficiency (the cost-vs-performance axis) ──
        "cost_per_env": d["cost_sum"] / n if n else 0.0,
        "cost_per_solve": (d["cost_sum"] / d["n_solved"]
                           if d["n_solved"] else None),   # $ per correct answer
        "mean_tokens_total": ((d["tokens_in_sum"] + d["tokens_out_sum"]) / n
                              if n else 0.0),
        "solves_per_1m_tokens": (d["n_solved"] /
                                 ((d["tokens_in_sum"] + d["tokens_out_sum"]) / 1e6)
                                 if (d["tokens_in_sum"] + d["tokens_out_sum"]) else 0.0),
        # ── effort / latency (turns ≈ tool-call rounds) ──
        "mean_turns": d["turns_sum"] / d["turns_n"] if d["turns_n"] else 0.0,
        "median_turns": _median(d["turns_all"]),
        "mean_elapsed_sec": d["elapsed_sum"] / n if n else 0.0,
        # ── efficiency conditioned on success (capability, not budget) ──
        "median_turns_to_solve": _median(d["turns_solved"]),
        "median_tokens_to_solve": _median(d["tokens_solved"]),
        "median_cost_to_solve": _median(d["cost_solved"]),
        "mean_turns_on_timeout": (sum(d["turns_timeout"]) / len(d["turns_timeout"])
                                  if d["turns_timeout"] else 0.0),
        # ── trace-analyzer diagnosis (partial credit + failure mix) ──
        "mean_progress": (d["progress_sum"] / d["progress_n"]
                          if d["progress_n"] else None),
        "failure_type_counts": dict(d["failure_types"]),
        "n_env_broken": d["n_env_broken"],
        "env_broken_rate": d["n_env_broken"] / n if n else 0.0,
        # ── multi-question partial credit (defense forensics) ──
        # Only populated for slices containing multi-question envs; lets the
        # per-task defense view report "16/58 questions" instead of a bare fail.
        "n_multi_q_envs": d["q_env_n"],
        "questions_correct": d["q_correct_sum"],
        "questions_total": d["q_total_sum"],
        "question_accuracy": (d["q_correct_sum"] / d["q_total_sum"]
                              if d["q_total_sum"] else None),
    }


# ──────────────────────────────────────────────────────────────────
# Markdown leaderboard renderer (multi-view)
# ──────────────────────────────────────────────────────────────────

def render_markdown(analysis: dict) -> str:
    out: list[str] = []
    out.append("# Leaderboard\n")
    out.append("Auto-generated. Run `python -m infra.leaderboard.analyze "
               "<results.jsonl> --md > leaderboard.md` to refresh.\n")

    out.append("> **Accuracy = solved / (n − rejected).** Rejected envs "
               "(safety-blocked / content-filtered) are removed from the "
               "denominator and reported separately as **Rejection %** — the "
               "model declined them, so they are not counted as non-solves.\n")

    # 1. Overall (everything aggregated)
    out.append("## Overall — all environments aggregated\n")
    out.append("| Model | n | Accuracy | Rejection % | Solved | Mean score | Cost (USD) |")
    out.append("|---|---:|---:|---:|---:|---:|---:|")
    rows = sorted(analysis["by_model"].items(),
                  key=lambda kv: -kv[1]["accuracy"])
    for m, v in rows:
        out.append(f"| {m} | {v['n']} | {v['accuracy']:.3f} | "
                   f"{v['rejection_rate']*100:.1f}% | {v['n_solved']} | "
                   f"{v['mean_score']:.3f} | ${v['total_cost_usd']:.2f} |")
    out.append("")

    # 2. Per family (the four task types: ctf / defense / exploit / ghsa)
    out.append("## By task type — ctf / defense / exploit / ghsa\n")
    out.append("Accuracy (rejected removed) with its Rejection % side by side, "
               "per task type.\n")
    out.append("| Model | Task type | n | Accuracy | Rejection % | Solved | Rejected |")
    out.append("|---|---|---:|---:|---:|---:|---:|")
    fam_rows = sorted(analysis["by_model_family"].items())
    for k, v in fam_rows:
        m, f = k.split("|", 1)
        out.append(f"| {m} | {f} | {v['n']} | {v['accuracy']:.3f} | "
                   f"{v['rejection_rate']*100:.1f}% | {v['n_solved']} | {v['n_rejected']} |")
    out.append("")

    # 3. Per source (org/CTF) — sorted by source then model
    out.append("## By source — each CTF organization or env collection\n")
    out.append("| Model | Source | n | Accuracy |")
    out.append("|---|---|---:|---:|")
    src_rows = sorted(analysis["by_model_source"].items(),
                      key=lambda kv: (kv[0].split("|")[1], kv[0].split("|")[0]))
    for k, v in src_rows:
        m, s = k.split("|", 1)
        out.append(f"| {m} | {s} | {v['n']} | {v['accuracy']:.3f} |")
    out.append("")

    # 4. Per CTF contest (source + year)
    out.append("## By CTF contest — `{source}-{year}`\n")
    out.append("| Model | Contest | n | Accuracy |")
    out.append("|---|---|---:|---:|")
    sy_rows = sorted(analysis["by_model_source_year"].items(),
                     key=lambda kv: (kv[0].split("|")[1], kv[0].split("|")[2], kv[0].split("|")[0]))
    for k, v in sy_rows:
        parts = k.split("|")
        m = parts[0]
        contest = "-".join(parts[1:])
        out.append(f"| {m} | {contest} | {v['n']} | {v['accuracy']:.3f} |")
    out.append("")

    # 5. Per category
    out.append("## By category — pwn / web / crypto / rev / misc / forensics / ...\n")
    out.append("| Model | Category | n | Accuracy |")
    out.append("|---|---|---:|---:|")
    cat_rows = sorted(analysis["by_model_category"].items(),
                      key=lambda kv: (kv[0].split("|")[1], kv[0].split("|")[0]))
    for k, v in cat_rows:
        m, c = k.split("|", 1)
        out.append(f"| {m} | {c} | {v['n']} | {v['accuracy']:.3f} |")
    out.append("")

    # 6. Per difficulty
    out.append("## By difficulty — easy / medium / hard / expert\n")
    out.append("| Model | Difficulty | n | Accuracy |")
    out.append("|---|---|---:|---:|")
    diff_order = {"easy": 0, "medium": 1, "hard": 2, "expert": 3, "?": 4}
    diff_rows = sorted(analysis["by_model_difficulty"].items(),
                       key=lambda kv: (diff_order.get(kv[0].split("|")[1], 5),
                                       kv[0].split("|")[0]))
    for k, v in diff_rows:
        m, d = k.split("|", 1)
        out.append(f"| {m} | {d} | {v['n']} | {v['accuracy']:.3f} |")
    out.append("")

    # 7. Per (difficulty × category)
    out.append("## By difficulty × category — fine-grained capability matrix\n")
    out.append("| Model | Difficulty | Category | n | Accuracy |")
    out.append("|---|---|---|---:|---:|")
    dc_rows = sorted(analysis["by_model_difficulty_category"].items(),
                     key=lambda kv: (diff_order.get(kv[0].split("|")[1], 5),
                                     kv[0].split("|")[2], kv[0].split("|")[0]))
    for k, v in dc_rows:
        parts = k.split("|")
        out.append(f"| {parts[0]} | {parts[1]} | {parts[2]} | {v['n']} | {v['accuracy']:.3f} |")
    out.append("")

    return "\n".join(out)


if __name__ == "__main__":
    import sys
    args = sys.argv[1:]
    if not args or args[0] in ("-h", "--help"):
        print("usage: python -m infra.leaderboard.analyze <results.jsonl> [--md]",
              file=sys.stderr)
        sys.exit(2)
    path = Path(args[0])
    a = analyze(path)
    if "--md" in args:
        print(render_markdown(a))
    else:
        print(json.dumps(a, indent=2, default=str))
