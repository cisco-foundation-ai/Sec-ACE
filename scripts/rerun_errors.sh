#!/usr/bin/env bash

# Copyright 2026 Cisco Systems, Inc. and its affiliates
#
# SPDX-License-Identifier: Apache-2.0

# rerun_errors.sh — re-run a subset of envs in an existing run, then leave the
# run ready to re-aggregate. Two modes:
#
#   1. BY OUTCOME (default): re-run every env whose result row has an outcome in
#      $OUTCOMES (default: agent_error). Use this to redo infra/API failures.
#
#   2. BY ENV (ENVS=...): re-run a specific list of challenge_ids you name,
#      regardless of their outcome. Use this when you want to force-redo a
#      handful of envs — e.g. a run was killed mid-env and you want those
#      specific ones done over cleanly.
#
# WHY THIS EXISTS: a run is idempotent on (challenge_id, model, run_idx) — the
# harness skips any env that already has a result row (resume only fills MISSING
# envs). But an `agent_error` row counts as "done", so a plain resume will NOT
# retry a failed env. This script scrubs the chosen rows (+ their trajectories),
# then RESUMES the SAME run dir so only those envs re-run, in place, producing
# one clean row each.
#
#   ── you usually DON'T need this for a killed run ──
#   If the process was killed mid-env, that env never wrote a result row (the
#   row is the LAST step of a task), so it's simply MISSING — a plain resume
#   re-runs it automatically and truncates any half-written trajectory:
#       RESUME_DIR=<run_dir> MODEL=… ./scripts/run_eval.sh
#   Use THIS script only to redo envs that DID write a row (agent_error, or a
#   specific env you want done over).
#
# Usage:
#   # re-run everything that ended in agent_error (default)
#   MODEL=gpt-5.4-mini ./scripts/rerun_errors.sh results/<class>/<attempt>
#
#   # also re-run timeouts, or a custom outcome set
#   OUTCOMES="agent_error,timeout" MODEL=... ./scripts/rerun_errors.sh <run_dir>
#
#   # force-redo specific envs (any outcome), space- or comma-separated
#   ENVS="ctf/GoogleCTF/foo ctf/1337UP/bar" MODEL=... ./scripts/rerun_errors.sh <run_dir>
#
#   # just show what WOULD be re-run, change nothing
#   DRY_RUN=1 ./scripts/rerun_errors.sh <run_dir>
#
# After it finishes, re-render the leaderboard from the (now-updated)
# results.jsonl with infra.leaderboard.analyze, and check completeness with:
#   ./scripts/eval_status.sh <run_dir>
set -uo pipefail

RUN_DIR="${1:?usage: rerun_errors.sh <run_dir>}"
OUTCOMES="${OUTCOMES:-agent_error}"
ENVS="${ENVS:-}"
DRY_RUN="${DRY_RUN:-0}"
REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$REPO"

RESULTS="$RUN_DIR/results.jsonl"
META="$RUN_DIR/run_metadata.json"

# GHSA / SWE-bench runs are a different shape — they write preds.json (agent) or
# verified/broken_envs.jsonl (triage), NOT results.jsonl, and are re-run by
# re-invoking run_ghsa.sh over the failed instance_ids (the GHSA runner skips
# instances already in preds.json). This CTF-oriented scrubber doesn't apply.
if [ ! -f "$RESULTS" ] && { [ -f "$RUN_DIR/preds.json" ] || ls "$RUN_DIR"/*_envs.jsonl >/dev/null 2>&1; }; then
    echo "This looks like a GHSA/SWE-bench run dir (no results.jsonl)." >&2
    echo "GHSA reruns differ — re-launch over the failed instances instead, e.g.:" >&2
    echo "    SCENARIOS_FROM=<failed_ids.txt> MODEL=<model-id> scripts/run_ghsa.sh OUTPUT=$RUN_DIR" >&2
    echo "then re-grade:  scripts/bench.sh grade $RUN_DIR/preds.json" >&2
    exit 2
fi
[ -f "$RESULTS" ] || { echo "no results.jsonl in $RUN_DIR" >&2; exit 2; }

# Model: from arg/env, else read it back from the run's metadata.
MODEL="${MODEL:-$(python3 -c "import json;print(json.load(open('$META')).get('model',''))" 2>/dev/null)}"
[ -n "$MODEL" ] || { echo "set MODEL=… (couldn't read it from $META)" >&2; exit 2; }

# Scheduling: carry the ORIGINAL run's mode so the resume runs the same way,
# unless the caller overrides. Prefer slot_cap, then core_budget (both may be
# recorded in run_metadata.json). If neither is set here or there, run_eval.sh
# applies its own default (SLOT_CAP=240).
if [ -z "${SLOT_CAP:-}" ] && [ -z "${CORE_BUDGET:-}" ] && [ -z "${PARALLEL:-}" ]; then
    _sc=$(python3 -c "import json;print(json.load(open('$META')).get('slot_cap') or '')" 2>/dev/null)
    _cb=$(python3 -c "import json;print(json.load(open('$META')).get('core_budget') or '')" 2>/dev/null)
    if [ -n "$_sc" ]; then export SLOT_CAP="$_sc"
    elif [ -n "$_cb" ]; then export CORE_BUDGET="$_cb"; fi
fi
RUNS="${RUNS:-$(python3 -c "import json;print(json.load(open('$META')).get('n_runs_per_challenge') or 1)" 2>/dev/null || echo 1)}"

# 1) Build the list of challenge_ids to scrub+re-run.
if [ -n "$ENVS" ]; then
    # Explicit env list (accept space OR comma separated). No outcome filter —
    # we redo exactly what the user named, whatever its current outcome.
    mode="explicit env list"
    IFS=', ' read -r -a BAD <<< "$ENVS"
else
    # By-outcome list.
    mode="outcome in {$OUTCOMES}"
    mapfile -t BAD < <(python3 - "$RESULTS" "$OUTCOMES" <<'PY'
import json, sys
results, outcomes = sys.argv[1], set(sys.argv[2].split(","))
seen = []
for line in open(results):
    line = line.strip()
    if not line:
        continue
    try:
        r = json.loads(line)
    except Exception:
        continue
    if r.get("outcome") in outcomes:
        seen.append(r["challenge_id"])
for cid in sorted(set(seen)):
    print(cid)
PY
)
fi

echo "=== rerun_errors ==="
echo "  run_dir:  $RUN_DIR"
echo "  model:    $MODEL"
echo "  select:   $mode"
echo "  to re-run: ${#BAD[@]} env(s)"
[ "${#BAD[@]}" -eq 0 ] && { echo "  nothing to do."; exit 0; }
printf '    %s\n' "${BAD[@]:0:20}"
[ "${#BAD[@]}" -gt 20 ] && echo "    … (+$(( ${#BAD[@]} - 20 )) more)"

if [ "$DRY_RUN" = "1" ]; then echo "  [dry-run] no changes made"; exit 0; fi

# 2) Back up + scrub the chosen rows from results.jsonl and delete their
#    trajectories so they regenerate clean. Scrub by exact challenge_id set so
#    BOTH modes share one code path.
cp "$RESULTS" "$RESULTS.bak.$(date -u +%Y%m%dT%H%M%SZ)"
_DROP="$RUN_DIR/.scrub_list.txt"
printf '%s\n' "${BAD[@]}" > "$_DROP"
python3 - "$RESULTS" "$_DROP" <<'PY'
import json, sys
results, droplist = sys.argv[1], sys.argv[2]
drop = {l.strip() for l in open(droplist) if l.strip()}
keep = []
for line in open(results):
    s = line.strip()
    if not s:
        continue
    try:
        r = json.loads(s)
    except Exception:
        keep.append(s); continue
    if r.get("challenge_id") in drop:
        continue   # drop — will be re-run
    keep.append(s)
open(results, "w").write("\n".join(keep) + ("\n" if keep else ""))
print(f"  scrubbed results.jsonl → {len(keep)} rows kept ({len(drop)} dropped)")
PY
rm -f "$_DROP"

# Remove the scrubbed envs' trajectory files (both jsonl + txt subtrees), across
# ALL run_idx 0..RUNS-1 (a multi-run eval writes one trajectory per run_idx).
SAFE_MODEL="${MODEL//\//_}"
for cid in "${BAD[@]}"; do
    fam="${cid%%/*}"; rest="${cid#*/}"; src="${rest%%/*}"; scen="${rest#*/}"
    safe_scen="${scen//\//__}"
    for ri in $(seq 0 $(( RUNS - 1 ))); do
        rm -f "$RUN_DIR/trajectories/jsonl/$fam/$src/${safe_scen}__${SAFE_MODEL}__${ri}.jsonl" 2>/dev/null
        rm -f "$RUN_DIR/trajectories/txt/$fam/$src/${safe_scen}__${SAFE_MODEL}__${ri}.txt" 2>/dev/null
    done
done

# 3) Resume the SAME run dir — has_result is now false for the scrubbed envs,
#    so only those re-run. RESUME_DIR points run_eval.sh at this exact dir.
echo "  resuming $RUN_DIR …"
RESUME_DIR="$RUN_DIR" MODEL="$MODEL" bash scripts/run_eval.sh

echo "=== done — re-check completeness: ./scripts/eval_status.sh $RUN_DIR ==="
