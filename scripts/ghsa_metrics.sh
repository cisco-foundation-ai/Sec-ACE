#!/usr/bin/env bash

# Copyright 2026 Cisco Systems, Inc. and its affiliates
#
# SPDX-License-Identifier: Apache-2.0

# Compute the full GHSA three-metric board for a graded run.
#
# scripts/grade_ghsa.sh already gives you the Exact % (the hidden golden test). This
# wrapper adds the other two scores and the leakage-robust view, then assembles the
# board:
#
#   1. PoC %        (Metric 1) — runs the shipped exploit against each patched build;
#                   Docker only, no API key. Reuses the ghsa-eval-<id> images that
#                   grading built, so run this AFTER grade_ghsa.sh.
#   2. Remediation% (Metric 2) — the SOC-analyst LLM judge; needs an API key for the
#                   judge model(s). Set JUDGES to a single model to grade with one
#                   provider (e.g. JUDGES=openai/gpt-5.6), or leave the default to
#                   reproduce the published two-judge board.
#   3. board        — assembles PoC + Remediation + Exact + the leakage columns into
#                   <run_dir>/ghsa_board.json and prints the table.
#
# Usage:
#   scripts/ghsa_metrics.sh <run_dir> [label]
#   JUDGES=openai/gpt-5.6 scripts/ghsa_metrics.sh results/ghsa/<slug> my-model
#   SKIP_POC=1 scripts/ghsa_metrics.sh <run_dir>          # judge + board only
#   SKIP_JUDGE=1 scripts/ghsa_metrics.sh <run_dir>        # PoC + board only
#
# Output: <run_dir>/{poc_oracle.jsonl, remediation_judge.jsonl, ghsa_board.json}.
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$HERE"

RUN_DIR="${1:?usage: ghsa_metrics.sh <run_dir> [label]}"
LABEL="${2:-$(basename "$RUN_DIR")}"
[ -f "$RUN_DIR/preds.json" ] || { echo "no preds.json in $RUN_DIR" >&2; exit 1; }
[ -f "$RUN_DIR/grade/grade_summary.json" ] || {
  echo "no grade/grade_summary.json in $RUN_DIR — run scripts/grade_ghsa.sh first" >&2; exit 1; }

PYTHON="${PYTHON:-python3}"
PARALLEL="${PARALLEL:-12}"

if [ "${SKIP_POC:-0}" != "1" ]; then
  echo "== GHSA metric 1/3: PoC oracle (Docker) =="
  "$PYTHON" -m infra.ghsa.metrics.poc_oracle --run-dir "$RUN_DIR"
fi

if [ "${SKIP_JUDGE:-0}" != "1" ]; then
  echo "== GHSA metric 2/3: remediation judge (LLM) =="
  JUDGE_ARGS=(--run-dir "$RUN_DIR" --parallel "$PARALLEL")
  [ -n "${JUDGES:-}" ] && JUDGE_ARGS+=(--judges "$JUDGES")
  "$PYTHON" -m infra.ghsa.metrics.remediation_judge "${JUDGE_ARGS[@]}"
fi

echo "== GHSA metric 3/3: assemble board =="
"$PYTHON" -m infra.ghsa.metrics.board "$RUN_DIR" --label "$LABEL" --out "$RUN_DIR/ghsa_board.json"
echo "-> $RUN_DIR/ghsa_board.json"
