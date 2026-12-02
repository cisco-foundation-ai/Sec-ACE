#!/usr/bin/env bash

# Copyright 2026 Cisco Systems, Inc. and its affiliates
#
# SPDX-License-Identifier: Apache-2.0

# ── scripts/build_leaderboard.sh — the single cross-model leaderboard builder ─
#
# Wraps `python -m infra.leaderboard.build`: takes one finished run-dir per model
# (each with results.jsonl + an optional trace_analysis_<judge>.jsonl) and any
# GHSA run-dirs, computes the comprehensive cost-vs-performance schema
# (docs/leaderboard_metrics.md), and writes leaderboard.json / LEADERBOARD.md /
# leaderboard.html into leaderboard_results/ (plural — the shareable folder).
#
# Accuracy = solved / (n − rejected); rejection rate reported separately.
#
# Usage:
#   scripts/build_leaderboard.sh RUNS="results/leaderboard/A results/leaderboard/B"
#   scripts/build_leaderboard.sh RUNS=results/leaderboard/A GHSA=results/ghsa/<slug>
#
# Knobs (env var OR KEY=VAL arg):
#   RUNS  space-separated model run-dirs (each with results.jsonl). Required.
#   GHSA  space-separated GHSA run-dirs (each with grade_summary.json).
#   OUT   output folder (default: leaderboard_results/).
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"; cd "$HERE"
PYTHON="${PYTHON:-python3}"
for arg in "$@"; do [[ "$arg" == *=* ]] && export "${arg?}"; done
OUT="${OUT:-leaderboard_results}"
ARGS=()
# RUNS / GHSA are intentionally word-split (space-separated dir lists).
for d in ${RUNS:-}; do ARGS+=(--run "$d"); done
for g in ${GHSA:-}; do ARGS+=(--ghsa "$g"); done
[ ${#ARGS[@]} -eq 0 ] && { echo "set RUNS=... (one or more model run-dirs)" >&2; exit 2; }
ARGS+=(--out "$OUT")
exec "$PYTHON" -m infra.leaderboard.build "${ARGS[@]}"
