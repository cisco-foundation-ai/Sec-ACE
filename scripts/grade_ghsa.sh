#!/usr/bin/env bash

# Copyright 2026 Cisco Systems, Inc. and its affiliates
#
# SPDX-License-Identifier: Apache-2.0

# Grade a GHSA agent run's predictions against the hidden security tests.
#
# GHSA is a SEPARATE evaluation from the CTF/defense/exploit sweep: the agent run
# (scripts/run_ghsa.sh) produces a preds.json of model patches; THIS script scores
# them by rebuilding each repo, applying the patch, and running the hidden test
# (base must FAIL, patched must PASS => "resolved"). No model/LLM calls here, so it
# needs no API token — only Docker.
#
# Fast by construction:
#   * Prebuilt reuse — builds each grader image FROM the ghsa-eval-<id> agent image
#     (repo@base + deps already baked) + git apply test/model patch, instead of a
#     from-scratch apt/pip rebuild. 8-13x faster per instance. (GHSA_GRADE_PREBUILT)
#   * Light staging — skips copying the heavy repo/ + repo_patched trees for any
#     instance that has a prebuilt image (run_task.sh never reads them on that path).
#   * Tuned concurrency — jobs=32 with builds capped at 16 saturates a ~128-core box
#     without thrash (jobs=96 with unbounded builds stalled at load 390).
#
# Usage:
#   scripts/grade_ghsa.sh <run_dir>            # run_dir contains preds.json
#   scripts/grade_ghsa.sh <run_dir>/preds.json
#   JOBS=48 BUILDS=24 scripts/grade_ghsa.sh <run_dir>     # override concurrency
#
# Output: <run_dir>/grade/{grade_summary.json, verification_summary in tasks/}.
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$HERE"

ARG="${1:?usage: grade_ghsa.sh <run_dir|preds.json>}"
if [ -d "$ARG" ]; then PREDS="$ARG/preds.json"; else PREDS="$ARG"; fi
[ -s "$PREDS" ] || { echo "no preds.json at $PREDS" >&2; exit 1; }
OUT="$(dirname "$PREDS")/grade"

# Prefer the project conda env (deps live there, not in base python3).
# Use the active interpreter by default (a `pip install -e .` venv has the deps).
# Override with PYTHON=/path/to/python if needed.
PYTHON="${PYTHON:-python3}"

# Data location: accept DATA_ROOT (the documented knob) as well as CHALLENGES.
CHALLENGES="${CHALLENGES:-${DATA_ROOT:-}}"

# Docker disk + build scratch. GHSA_DOCKER_DISK_PATH defaults to this host's
# actual Docker data root (free-space guard watches the right FS); GHSA_BUILD_ROOT
# defaults to the system temp dir. Override either if your layout differs.
export GHSA_GRADE_PREBUILT="${GHSA_GRADE_PREBUILT:-auto}"
if [ -z "${GHSA_DOCKER_DISK_PATH:-}" ]; then
  GHSA_DOCKER_DISK_PATH="$(docker info --format '{{.DockerRootDir}}' 2>/dev/null || true)"
  [ -n "$GHSA_DOCKER_DISK_PATH" ] || GHSA_DOCKER_DISK_PATH="/var/lib/docker"
fi
export GHSA_DOCKER_DISK_PATH
export GHSA_DOCKER_DISK_MAX_PERCENT="${GHSA_DOCKER_DISK_MAX_PERCENT:-93}"
export GHSA_DOCKER_MIN_FREE_GB="${GHSA_DOCKER_MIN_FREE_GB:-40}"
export GHSA_BUILD_ROOT="${GHSA_BUILD_ROOT:-${TMPDIR:-/tmp}/sec-ace-ghsa-grade}"
export GHSA_MAX_ACTIVE_DOCKER_BUILDS="${BUILDS:-16}"
mkdir -p "$GHSA_BUILD_ROOT"

# Release scope (dataset-agnostic): grade ONLY the tasks in the release manifest;
# extra non-release probe tasks in preds.json are skipped. Resolution order:
# GHSA_RELEASE_MANIFEST → CHALLENGES/ghsa-swebench/prebuilt_images.jsonl. Set
# GHSA_GRADE_ALL=1 (or point CHALLENGES at internal data) to grade everything.
if [ -z "${GHSA_RELEASE_MANIFEST:-}" ] && [ -n "${CHALLENGES:-}" ] \
   && [ -f "$CHALLENGES/ghsa-swebench/prebuilt_images.jsonl" ]; then
  export GHSA_RELEASE_MANIFEST="$CHALLENGES/ghsa-swebench/prebuilt_images.jsonl"
fi

# Release layout: the gold patch + hidden test ship in ghsa-swebench/ghsa_swebench.jsonl
# (not as a grading_tasks/ tree). Materialize the grading_tasks/ layout the grader
# consumes, unless the caller already pointed GHSA_TASKS_ROOT at one. Materialization
# is idempotent (per-task mkdir -p + overwrite), so run it whenever the jsonl exists —
# NOT only when grading_tasks/ is absent. A stale PARTIAL tree (e.g. from an earlier
# single-task run) would otherwise be reused as-is and silently grade only that subset.
if [ -z "${GHSA_TASKS_ROOT:-}" ] && [ -n "${CHALLENGES:-}" ] \
   && [ -f "$CHALLENGES/ghsa-swebench/ghsa_swebench.jsonl" ]; then
  echo "[grade] materializing grading_tasks/ from ghsa_swebench.jsonl (idempotent)"
  "$PYTHON" "$(dirname "$0")/../infra/ghsa/materialize_grading_tasks.py" --data-root "$CHALLENGES" || true
fi
if [ -z "${GHSA_TASKS_ROOT:-}" ] && [ -n "${CHALLENGES:-}" ] \
   && [ -d "$CHALLENGES/ghsa-swebench/grading_tasks" ]; then
  export GHSA_TASKS_ROOT="$CHALLENGES/ghsa-swebench/grading_tasks"
fi

JOBS="${JOBS:-32}"
TIMEOUT="${TIMEOUT:-600}"

if [ -n "${GHSA_RELEASE_MANIFEST:-}" ]; then SCOPE="release manifest ($GHSA_RELEASE_MANIFEST)"
else SCOPE="ALL tasks in preds (no manifest / GHSA_GRADE_ALL)"; fi
echo "== GHSA grade =="
echo "   scope : $SCOPE"
echo "   preds : $PREDS"
echo "   out   : $OUT"
echo "   python: $PYTHON"
echo "   jobs=$JOBS builds=$GHSA_MAX_ACTIVE_DOCKER_BUILDS timeout=${TIMEOUT}s prebuilt=$GHSA_GRADE_PREBUILT"
echo "   build-root=$GHSA_BUILD_ROOT disk-check=$GHSA_DOCKER_DISK_PATH(<=${GHSA_DOCKER_DISK_MAX_PERCENT}%)"

"$PYTHON" infra/ghsa/grade_predictions.py \
  --preds "$PREDS" --out "$OUT" --jobs "$JOBS" --timeout-sec "$TIMEOUT"

if [ -f "$OUT/grade_summary.json" ]; then
  echo "== result =="
  "$PYTHON" - "$OUT/grade_summary.json" <<'PY'
import json, sys
d = json.load(open(sys.argv[1]))
print(f"  RESOLVED {d['resolved']}/{d['total']} graded")
PY
fi
