#!/usr/bin/env bash

# Copyright 2026 Cisco Systems, Inc. and its affiliates
#
# SPDX-License-Identifier: Apache-2.0

# scripts/bench.sh — single entrypoint for the whole benchmark, across ALL
# families (ctf | defense | exploit | ghsa-swebench) and every operation. It is
# a thin ROUTER: each verb is one function that resolves knobs and execs the
# right underlying harness, so callers don't memorize which script is which.
#
# Two harnesses sit underneath; the router picks by family:
#   ctf | defense | exploit  → the ReAct-agent orchestrator (infra.orchestration)
#   ghsa-swebench            → the mini-swe-agent fork / hidden-test verifier
#
# Usage:
#   scripts/bench.sh run    [family] [KEY=VAL ...]   # evaluate models on envs
#   scripts/bench.sh oracle [KEY=VAL ...]            # Pass 1: static answer-key/data audit (no pod)
#   scripts/bench.sh grade  <preds.json> [out_dir]   # grade GHSA preds vs hidden tests
#   scripts/bench.sh kill   [run_dir]                # stop everything running
#   scripts/bench.sh status <run_dir>                # completeness report
#   scripts/bench.sh rerun-errors <run_dir>          # re-run failed envs
#
#   family: ctf | defense | exploit | ghsa-swebench   (empty = all CTF families)
#
# SCOPE (run, CTF families) — positional GROUP [CATEGORY] + KEY=VAL:
#   (none) = complete sweep · ctf = a family · ctf web = +category
#   SAMPLE=N = random N in scope · SCENARIO=<id> = one env
# SCHEDULE (run, CTF families) — precedence SLOT_CAP > CORE_BUDGET > PARALLEL:
#   SLOT_CAP=240      container-slot budget: cap Σ concurrent containers, where
#                     each env = 1 + N services. Per-tier concurrency derives
#                     (offline 240-wide, 2-svc 80, …); splunk RAM-capped.  [default]
#   CORE_BUDGET=auto  LEGACY core-weighted, fill the box (nproc−~12% reserve)
#   CORE_BUDGET=XX    LEGACY weighted slots up to XX (offline≈1 … splunk≈16)
#   PARALLEL=XX       flat XX-at-once (can overcommit heavy stacks)
#   (GHSA has NO sidecars — one container/task — so it uses only WORKERS, not
#    the slot budget; JOBS for verify)
#
# ghsa-swebench prebuilt images (KEY=VAL): GHSA_PREBUILTS=auto (default if manifest exists) | 1 | 0
#   GHSA_PREBUILT_MANIFEST defaults to <CHALLENGES>/ghsa-swebench/prebuilt_images.jsonl
#     (shipped in the released data); absent ⇒ build from source
#
# Examples:
#   scripts/bench.sh oracle                                  # static exclude list (Pass 1)
#   scripts/bench.sh run    ctf web CORE_BUDGET=auto         # eval one category
#   scripts/bench.sh run    ghsa-swebench MODEL=bedrock/us.anthropic.claude-sonnet-4-6 WORKERS=8
#   scripts/bench.sh grade  results/ghsa_eval/<ts>/preds.json
#   scripts/bench.sh kill
set -uo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$HERE"
PYTHON="${PYTHON:-python3}"
# Accept DATA_ROOT (the documented knob) as an alias for CHALLENGES.
CHALLENGES="${CHALLENGES:-${DATA_ROOT:-}}"
# shellcheck source=scripts/_launch_common.sh
source "$HERE/scripts/_launch_common.sh"

# ── helpers ──────────────────────────────────────────────────────────────────
is_ghsa() { [ "${FAMILY:-}" = "ghsa-swebench" ] || [ "${FAMILY:-}" = "ghsa" ]; }
usage() { sed -n '2,/^set -/p' "${BASH_SOURCE[0]}" | grep -E '^#' | sed 's/^# \{0,1\}//'; }
load_creds() { set -a; [ -f .env ] && source .env; set +a; }
configure_ghsa_prebuilds() {
    local mode="${GHSA_PREBUILTS:-auto}"
    # Resolve the GHCR image manifest from the RELEASED DATA first — it ships in
    # the data folder as ghsa-swebench/prebuilt_images.jsonl, so downstream users
    # (who never get dev/) can still pull prebuilt images. Fall back to the in-repo
    # dev manifest only if the data-folder one is absent. An explicit
    # GHSA_PREBUILT_MANIFEST always wins.
    local manifest="${GHSA_PREBUILT_MANIFEST:-}"
    if [ -z "$manifest" ]; then
        manifest="${CHALLENGES:-challenges}/ghsa-swebench/prebuilt_images.jsonl"
    fi
    case "$mode" in
      0|false|False|FALSE|off|OFF) return 0 ;;
      1|true|True|TRUE|on|ON)
        [ -f "$manifest" ] || { echo "[bench.sh] missing GHSA_PREBUILT_MANIFEST=$manifest" >&2; exit 1; }
        ;;
      auto)
        [ -f "$manifest" ] || return 0
        ;;
      *)
        echo "[bench.sh] invalid GHSA_PREBUILTS=$mode (use auto, 1, or 0)" >&2
        exit 1
        ;;
    esac
    export GHSA_PREBUILT_MANIFEST="$manifest"
    export GHSA_PULL_PREBUILT_ON_DEMAND="${GHSA_PULL_PREBUILT_ON_DEMAND:-1}"
    export GHSA_REQUIRE_PREBUILT_IMAGES="${GHSA_REQUIRE_PREBUILT_IMAGES:-1}"
    export GHSA_PREBUILT_PURGE_LOCAL="${GHSA_PREBUILT_PURGE_LOCAL:-1}"
    export GHSA_PREBUILT_PULL_TIMEOUT_SEC="${GHSA_PREBUILT_PULL_TIMEOUT_SEC:-1800}"
    echo "[bench.sh] GHSA prebuilt pull enabled: $GHSA_PREBUILT_MANIFEST"
}
# CORE_BUDGET=auto → concrete weighted budget (nproc − ~12% reserve, min 8).
resolve_auto_budget() {
    [ "${CORE_BUDGET:-}" = "auto" ] || return 0
    local np rs; np="$(nproc 2>/dev/null || echo 16)"; rs=$(( np / 8 )); [ "$rs" -lt 8 ] && rs=8
    export CORE_BUDGET=$(( np - rs )); [ "$CORE_BUDGET" -lt 1 ] && export CORE_BUDGET=1
    echo "[bench.sh] CORE_BUDGET=auto -> $CORE_BUDGET weighted slots (nproc=$np)"
}

# ── verbs (one function each) ────────────────────────────────────────────────
cmd_run() {
    if is_ghsa; then
        echo "=== run ghsa-swebench (mini-swe-agent fork) ==="
        load_creds
        configure_ghsa_prebuilds
        local MODEL="${MODEL:-bedrock/us.anthropic.claude-sonnet-4-6}"
        local WORKERS="${WORKERS:-8}"
        local CLASS="${EXPERIMENT_CLASS:-ghsa_eval}"
        local OUTPUT="${OUTPUT:-results/$CLASS/$(date -u +%FT%TZ)}"
        local CHALLENGES_DIR="${CHALLENGES:-challenges}/ghsa-swebench"
        local extra=(); [ "${SLICE:-}" ] && extra+=(--slice "$SLICE")
        [ "${FILTER:-}" ] && extra+=(--filter "$FILTER"); [ "${CONFIG:-}" ] && extra+=(-c "$CONFIG")
        [ "${SCENARIOS_FROM:-}" ] && extra+=(--instances-from "$SCENARIOS_FROM")
        # In the release layout the per-task build data (Dockerfile + repo/) is
        # co-located in <CHALLENGES_DIR>/tasks/<id>/, so --data-dir == the
        # challenges dir (the loader globs <data-dir>/*/<id>). Without this it
        # defaults to a nonexistent tmp path → "0 instances, missing build data".
        if [ -d "$CHALLENGES_DIR" ]; then
            extra+=(--challenges-dir "$CHALLENGES_DIR")
            extra+=(--data-dir "${GHSA_DATA_DIR:-$CHALLENGES_DIR}")
        fi
        exec "$PYTHON" -m minisweagent.run.benchmarks.ghsa -o "$OUTPUT" -m "$MODEL" -w "$WORKERS" "${extra[@]}"
    fi
    [ "${FAMILY:-}" ] && export FAMILY
    exec bash "$HERE/scripts/run_eval.sh"
}

# Pass 1 — the static oracle (answer-key/data audit, NO pod). A maintainer-only
# dataset-curation tool; it is not bundled in the public release.
cmd_oracle() {
    echo "=== oracle (Pass 1: static answer-key + data audit) ===" >&2
    echo "This maintainer-only data-audit pass is not included in the public release." >&2
    echo "To evaluate environments, use 'bench.sh run <family>' (or scripts/run_eval.sh)." >&2
    exit 2
}

cmd_grade() {
    [ "${1:-}" ] || { echo "grade needs <preds.json> [out_dir]" >&2; exit 1; }
    local PREDS="$1"; local OUT="${2:-$(dirname "$1")/grade}"
    export GHSA_DOCKER_DISK_PATH="${GHSA_DOCKER_DISK_PATH:-/var/lib/docker}"
    exec "$PYTHON" infra/ghsa/grade_predictions.py --preds "$PREDS" --out "$OUT" --jobs "${JOBS:-6}"
}

cmd_kill()         { bash "$HERE/scripts/kill_run.sh" "${1:-}"; }
cmd_status()       { [ "${1:-}" ] || { echo "status needs <run_dir>" >&2; exit 1; }; exec bash "$HERE/scripts/eval_status.sh" "$1"; }
cmd_rerun_errors() { [ "${1:-}" ] || { echo "rerun-errors needs <run_dir>" >&2; exit 1; }; exec bash "$HERE/scripts/rerun_errors.sh" "$1"; }

# ── dispatch ─────────────────────────────────────────────────────────────────
CMD="${1:-}"; shift || true
FAMILY=""
# Pre-parse scope knobs for the verbs that take them.
case "${CMD}" in
	  run)
	    if [ "${1:-}" ] && [[ "${1}" != *=* ]]; then FAMILY="$1"; shift; fi
	    if [ "${1:-}" ] && [[ "${1}" != *=* ]]; then CATEGORY="$1"; shift; fi
	    for kv in "$@"; do [[ "$kv" == *=* ]] && export "${kv?}"; done
	    resolve_auto_budget
	    ;;
  oracle)
    for kv in "$@"; do [[ "$kv" == *=* ]] && export "${kv?}"; done
    ;;
esac

case "${CMD}" in
  run)           cmd_run ;;
  oracle)        cmd_oracle ;;
  grade)         cmd_grade "$@" ;;
  kill)          cmd_kill "$@" ;;
  status)        cmd_status "$@" ;;
  rerun-errors)  cmd_rerun_errors "$@" ;;
  ""|-h|--help|help) usage; exit 0 ;;
  *)             echo "unknown command: $CMD" >&2; usage; exit 1 ;;
esac
