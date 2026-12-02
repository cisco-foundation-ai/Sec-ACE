#!/usr/bin/env bash

# Copyright 2026 Cisco Systems, Inc. and its affiliates
#
# SPDX-License-Identifier: Apache-2.0

# ── scripts/analyze_traces.sh — comprehensive trajectory analyzer ────────────
#
# Runs agents/trace_analyzer.py over EVERY trajectory in a run-dir. It auto-
# detects and handles BOTH families:
#   • react  (ctf/exploit/defense): trajectories/jsonl/*.jsonl
#   • ghsa   (mini-swe-agent fork): <instance_id>/<instance_id>.traj.json
# and emits one JSON verdict per trajectory (env-health for react; localize /
# patch / failure-mode for ghsa) plus token+cost accounting.
#
# Usage:
#   scripts/analyze_traces.sh <run-dir>
#   scripts/analyze_traces.sh <run-dir> MODEL=bedrock/us.anthropic.claude-sonnet-4-6
#   RUN_DIR=results/leaderboard/<run> scripts/analyze_traces.sh PARALLEL=64
#
# Knobs (env var OR KEY=VAL arg):
#   RUN_DIR    the eval run-dir to analyze (or pass it as the first positional)
#   MODEL      analyzer model      (default: trace_analyzer.py DEFAULT_MODEL)
#   PARALLEL   concurrent API calls (default 64; API-bound, high is fine)
#   OUT        output jsonl path    (default: <run-dir>/trace_analysis_<model>.jsonl)
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$HERE"
PYTHON="${PYTHON:-python3}"

# First non-KEY=VAL positional is the run-dir; export any KEY=VAL args.
POS=()
for arg in "$@"; do
    if [[ "$arg" == *=* ]]; then export "${arg?}"; else POS+=("$arg"); fi
done
RUN_DIR="${POS[0]:-${RUN_DIR:-}}"
[ -n "$RUN_DIR" ] || { echo "usage: scripts/analyze_traces.sh <run-dir> [KEY=VAL ...]" >&2; exit 1; }
[ -d "$RUN_DIR" ] || { echo "run-dir not found: $RUN_DIR" >&2; exit 1; }

PARALLEL="${PARALLEL:-64}"
ARGS=(--run-dir "$RUN_DIR" --parallel "$PARALLEL")
[ -n "${MODEL:-}" ] && ARGS+=(--model "$MODEL")
[ -n "${OUT:-}" ]   && ARGS+=(--out "$OUT")

echo "── analyze_traces.sh ───────────────────────────────────────"
echo "  run-dir   $RUN_DIR"
echo "  parallel  $PARALLEL   model ${MODEL:-<default>}"
echo "  → python -m agents.trace_analyzer ${ARGS[*]}"
echo "────────────────────────────────────────────────────────────"

exec "$PYTHON" -m agents.trace_analyzer "${ARGS[@]}"
