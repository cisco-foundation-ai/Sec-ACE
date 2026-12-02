#!/usr/bin/env bash

# Copyright 2026 Cisco Systems, Inc. and its affiliates
#
# SPDX-License-Identifier: Apache-2.0

# ── scripts/run_ghsa.sh — GHSA / SWE-bench eval launcher ─────────────────────
#
# Thin wrapper over `scripts/bench.sh run ghsa-swebench`, which drives the
# mini-swe-agent fork (agents/mini-swe-agent-ghsa) to produce a git-diff patch
# per vulnerable-repo instance. Patches land in preds.json under the out-dir and
# are SCORED SEPARATELY by hidden tests (`scripts/bench.sh grade <preds.json>`).
#
# Usage:
#   scripts/run_ghsa.sh                                  # defaults below
#   MODEL=bedrock/us.anthropic.claude-sonnet-5 scripts/run_ghsa.sh
#   scripts/run_ghsa.sh WORKERS=16 SLICE=:50            # KEY=VAL pass-through
#   scripts/run_ghsa.sh                                  # the release GHSA tasks (built from source)
#
# Knobs (env var OR KEY=VAL arg):
#   MODEL       model id (default bedrock/us.anthropic.claude-sonnet-5)
#   WORKERS     concurrent agent workers (default 8)
#   CHALLENGES  path to the challenges/ tree (default challenges)
#   Any other KEY=VAL (SLICE, FILTER, CONFIG, OUTPUT, EXPERIMENT_CLASS,
#   SCENARIOS_FROM, GHSA_PREBUILTS, …) is forwarded verbatim to bench.sh.
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$HERE"

# Sensible defaults (a KEY=VAL arg or a pre-set env var overrides these).
export MODEL="${MODEL:-bedrock/us.anthropic.claude-sonnet-5}"
export WORKERS="${WORKERS:-8}"
# DATA_ROOT — the extracted dataset dir (contains ghsa-swebench/ among the family
# folders). Public release ships the release split only, e.g. ./sec-ace-v0.2.1/release.
DATA_ROOT="${DATA_ROOT:-./sec-ace-v0.2.1/release}"
export CHALLENGES="${CHALLENGES:-$DATA_ROOT}"
# Release default: GHSA images are BUILT FROM SOURCE by the user (each task ships
# its repo@base_commit + deps recipe), not pulled from our internal registry.
# Override with GHSA_PREBUILTS=1 to pull a prebuilt manifest if you have access.
export GHSA_PREBUILTS="${GHSA_PREBUILTS:-0}"
export LITELLM_MODEL_REGISTRY_PATH="${LITELLM_MODEL_REGISTRY_PATH:-$HERE/configs/litellm_model_prices.json}"

# GHSA is present only in Wave 1. Resolve the same canonical lane manifest used
# by run_eval.sh; Wave 2 and Wave 3 contain no GHSA/SWE-bench tasks.
for arg in "$@"; do [[ "$arg" == *=* ]] && export "${arg?}"; done
if [ -n "${RELEASE_LANE:-}" ]; then
    [ "$RELEASE_LANE" = "wave1" ] || {
        echo "ERROR: GHSA tasks exist only in RELEASE_LANE=wave1" >&2
        exit 2
    }
    export SCENARIOS_FROM="${RELEASE_MANIFEST:-$HERE/dev/release/manifests/v0.2.1/wave1_ghsa.jsonl}"
    [ -f "$SCENARIOS_FROM" ] || { echo "ERROR: release manifest not found: $SCENARIOS_FROM" >&2; exit 2; }
fi

echo "── run_ghsa.sh ─────────────────────────────────────────────"
echo "  model      $MODEL"
echo "  workers    $WORKERS"
echo "  challenges $CHALLENGES"
[ -n "${RELEASE_LANE:-}" ] && echo "  lane       $RELEASE_LANE ($SCENARIOS_FROM)"
echo "  → scripts/bench.sh run ghsa-swebench $*"
echo "────────────────────────────────────────────────────────────"

# bench.sh loads .env creds + configures GHSA prebuilt images itself.
exec bash "$HERE/scripts/bench.sh" run ghsa-swebench "$@"
