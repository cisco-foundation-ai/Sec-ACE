#!/usr/bin/env bash

# Copyright 2026 Cisco Systems, Inc. and its affiliates
#
# SPDX-License-Identifier: Apache-2.0

# Shared scoping + scheduling helpers for the launchers (run_eval.sh,
# run_env_triage.sh). Sourced, not executed. Keeps ONE definition of "how do I
# say which envs to run, and how hard to run them" so eval and triage scope
# identically — the same primitive (infra.orchestration → launch_env) underneath.
#
# THE FOUR SCOPES (how to pick which envs):
#   complete sweep        (no positional, no SAMPLE)        → every env
#   subset group          GROUP [CATEGORY]                  → one family (+category)
#   random N in a group   GROUP [CATEGORY] SAMPLE=N         → N random (seeded) from that group
#   one named env         SCENARIO=<challenge_id>           → exactly that env
# GROUP is a family: ctf | defense | exploit  (or "all"/omitted = everything).
#
# Scheduling (how hard): CORE_BUDGET (weighted, disk-safe) or flat PARALLEL.

# parse_scope "$@" — turn positionals + KEY=VAL pairs into the filter env vars
# the CLI reads. First non-KEY=VAL positional is the GROUP (family); a second is
# the CATEGORY. Any KEY=VAL token (SAMPLE=50, SCENARIO=…, MODEL=…, CORE_BUDGET=…)
# is exported. Respects values already set in the environment (e.g. when bench.sh
# already consumed the positionals and exported FAMILY) — positionals only set
# what was passed here.
parse_scope() {
    if [ "${1:-}" ] && [[ "${1}" != *=* ]]; then
        case "$1" in
            all|ALL|"") : ;;                 # explicit "everything" — leave FAMILY empty
            *) FAMILY="$1" ;;
        esac
        shift
    fi
    if [ "${1:-}" ] && [[ "${1}" != *=* ]]; then
        CATEGORY="$1"; shift
    fi
    for kv in "$@"; do
        [[ "$kv" == *=* ]] && export "${kv?}"
    done
}

# resolve_core_budget — expand CORE_BUDGET=auto into a concrete weighted budget:
# nproc minus a ~12% reserve (min 8) for the OS / dockerd / orchestrator. This is
# the disk-safe default: weighted slots pack heavy stacks (offline≈1 … splunk≈16)
# so a sweep can't overcommit the host. Leave CORE_BUDGET empty to fall back to
# flat PARALLEL (model-rate bound only).
resolve_core_budget() {
    if [ "${CORE_BUDGET:-}" = "auto" ]; then
        local np
        np="$(nproc 2>/dev/null || echo 16)"
        # Light envs (offline + single-container web/pwn — the large majority) are
        # I/O / model-wait bound, not CPU bound, so overcommit ~1.5× cores to keep
        # the light pool full and fast. Heavy multi-service stacks are SEPARATELY
        # bounded by their service-count weight (scheduler.env_weight) + the
        # SAB_HEAVY_CONCURRENCY cap, so this does NOT overcommit crAPI/Vulhub/Splunk.
        # Faster → raise this; stop mega-stack I/O storms → lower SAB_HEAVY_CONCURRENCY.
        CORE_BUDGET=$(( np * 3 / 2 )); [ "$CORE_BUDGET" -lt 1 ] && CORE_BUDGET=1
        export CORE_BUDGET
        echo "  [scheduler] CORE_BUDGET=auto → $CORE_BUDGET weighted slots (nproc=$np, 1.5× overcommit; light envs are I/O/model-bound)"
    fi
}

# SCHEDULING PRECEDENCE (how hard to run): SLOT_CAP > CORE_BUDGET > PARALLEL.
#   SLOT_CAP     (default) container-slot budget — each env costs 1 + N compose
#                services; cap the SUM at SLOT_CAP. Per-tier concurrency derives
#                automatically (offline cap-wide, 2-svc cap/3, …); splunk is
#                RAM-capped. Robust: a single budget gate, nothing to mis-tune.
#   CORE_BUDGET  legacy core-weighted scheduling (offline≈1 … splunk≈16).
#   PARALLEL     flat count, model-rate bound only.

# slot_tiers_desc — the per-tier concurrency a SLOT_CAP implies (for the header).
slot_tiers_desc() {
    local c="${SLOT_CAP:-240}" s="${SAB_SPLUNK_SLOTS:-80}"
    echo "offline ${c}-wide · 1-svc $((c/2)) · 2-svc $((c/3)) · 3-svc $((c/4)) · splunk $((c/s))"
}

# emit_sched_flags — echo the CLI scheduling flag(s) for the resolved mode, to be
# captured into an array:  read -ra SCHED_FLAGS < <(emit_sched_flags)
emit_sched_flags() {
    if [ -n "${SLOT_CAP:-}" ] && [ "${SLOT_CAP}" != "0" ]; then
        printf -- '--slot-cap %s' "$SLOT_CAP"
    elif [ -n "${CORE_BUDGET:-}" ]; then
        printf -- '--core-budget %s' "$CORE_BUDGET"
    else
        printf -- '--parallel %s' "${PARALLEL:-96}"
    fi
}

# sched_desc — one-line description of the scheduling mode for the run header.
sched_desc() {
    if [ -n "${SLOT_CAP:-}" ] && [ "${SLOT_CAP}" != "0" ]; then
        echo "container-slot cap=${SLOT_CAP} ($(slot_tiers_desc))"
    elif [ -n "${CORE_BUDGET:-}" ]; then
        echo "weighted core_budget=${CORE_BUDGET} (legacy; offline≈1 … splunk≈16)"
    else
        echo "flat parallel=${PARALLEL:-?} (model-rate bound)"
    fi
}

_df_avail_gb() {
    df -BG "$1" 2>/dev/null | awk 'NR==2 {gsub(/G/,"",$4); print $4}'
}

_df_use_pct() {
    df -P "$1" 2>/dev/null | awk 'NR==2 {gsub(/%/,"",$5); print $5}'
}

_df_summary_line() {
    local label="$1" path="$2"
    if [ -e "$path" ]; then
        df -hT "$path" 2>/dev/null | awk -v label="$label" 'NR==2 {
            printf "  %-14s %-8s size=%-7s used=%-7s avail=%-7s use=%s mount=%s\n",
                   label, $2, $3, $4, $5, $6, $7
        }'
    else
        echo "  ${label}: not found ($path)"
    fi
}

# resource_preflight MODE — print the host resources that actually matter for
# a run and fail early if Docker's own data root is critically full. Total
# machine capacity is less important than DockerRootDir free space: compose
# builds, pulls, layers, and snapshots all fail there first.
resource_preflight() {
    local mode="${1:-run}"
    local warn_gb="${DOCKER_WARN_FREE_GB:-150}"
    local min_gb="${DOCKER_MIN_FREE_GB:-50}"
    local allow_low="${ALLOW_LOW_DOCKER_SPACE:-0}"
    local np mem_gb docker_root docker_free docker_use root_free

    np="$(nproc 2>/dev/null || echo unknown)"
    mem_gb="$(awk '/MemTotal/ {printf "%.0f", $2/1024/1024}' /proc/meminfo 2>/dev/null || echo unknown)"
    docker_root="$(docker info --format '{{.DockerRootDir}}' 2>/dev/null || true)"
    [ -n "$docker_root" ] || docker_root="/var/lib/docker"
    docker_free="$(_df_avail_gb "$docker_root")"
    docker_use="$(_df_use_pct "$docker_root")"
    root_free="$(_df_avail_gb /)"

    echo "==== RESOURCE PREFLIGHT (${mode}) ====================================="
    echo "  cpu            nproc=${np}"
    echo "  ram            MemTotal=${mem_gb}G"
    echo "  docker_root    ${docker_root}"
    _df_summary_line "docker" "$docker_root"
    _df_summary_line "repo-root" "$PWD"
    [ -n "${CORE_BUDGET:-}" ] && echo "  schedule       CORE_BUDGET=${CORE_BUDGET}" || echo "  schedule       PARALLEL=${PARALLEL:-?}"
    echo "  thresholds     warn<${warn_gb}G critical<${min_gb}G on DockerRootDir"
    if command -v docker >/dev/null 2>&1; then
        docker system df 2>/dev/null | sed 's/^/  docker-df      /' || true
    fi
    echo "======================================================================="

    if [ -z "$docker_free" ]; then
        echo "WARNING: could not determine free space for DockerRootDir=${docker_root}" >&2
        return 0
    fi
    if [ "$docker_free" -lt "$min_gb" ]; then
        echo "ERROR: DockerRootDir has only ${docker_free}G free (${docker_use:-?}% used)." >&2
        echo "       This causes false target_build_failed/env_error rows." >&2
        echo "       Reclaim/move Docker storage, or set ALLOW_LOW_DOCKER_SPACE=1 for an explicit risky run." >&2
        [ "$allow_low" = "1" ] || return 3
    elif [ "$docker_free" -lt "$warn_gb" ]; then
        echo "WARNING: DockerRootDir has only ${docker_free}G free; build-heavy sweeps may be unstable." >&2
    fi
    if [ -n "$root_free" ] && [ "$root_free" -lt 25 ]; then
        echo "WARNING: root filesystem has only ${root_free}G free." >&2
    fi
}

# load_env_keep_cli — source .env for credentials/defaults, but let knobs passed
# on THIS invocation (env var or positional KEY=VAL) win over .env's values. We
# snapshot any knob already set before sourcing, then restore the snapshot after.
# Without this, a bare `VAR=value ./script` loses to a VAR= line in .env.
load_env_keep_cli() {
    local knobs=(MODEL CORE_BUDGET PARALLEL SAMPLE SAMPLE_SEED FAMILY CATEGORY \
                 SOURCE DIFFICULTY SCENARIO SCENARIOS_FROM SCENARIOS LIMIT RUNS \
                 RELEASE_LANE RELEASE_MANIFEST RELEASE_REQUIRE_PREPARED \
                 EXPERIMENT_CLASS PREWARM MANAGE_SIDECARS CHALLENGES \
                 OUTPUT RESUME_DIR MEASURED_PREBUILDS MEASURED_PREBUILDS_ON_DEMAND \
                 PUSHED_MANIFEST PUSHED_MANIFESTS PREBUILT BASELINE_RUN_DIR \
                 DOCKER_WARN_FREE_GB DOCKER_MIN_FREE_GB ALLOW_LOW_DOCKER_SPACE)
    local k
    for k in "${knobs[@]}"; do
        [ -n "${!k+x}" ] && eval "_CLI_${k}=\${${k}}"
    done
    if [ -f .env ]; then set -a; source .env; set +a; fi
    for k in "${knobs[@]}"; do
        local cli="_CLI_${k}"
        [ -n "${!cli+x}" ] && eval "${k}=\${${cli}}"
    done
}

# sweep_stale_workspaces — remove leaked per-env staging dirs before a run.
#
# The harness stages agent workspaces into `sec-ace-workspace-*` dirs and
# compose overrides into `sec-ace/compose-overrides/*`. A killed /
# timed-out run used to leak these; across runs they pile up (the original
# ENOSPC cause). Sweep anything older than 40 min (safely past any live
# stage) from BOTH /tmp AND the roomy staging base. Non-fatal.
sweep_stale_workspaces() {
    local base
    for base in /tmp "${SAB_TMP_BASE:-}"; do
        [ -d "$base" ] || continue
        find "$base" -maxdepth 1 -name 'sec-ace-workspace-*' -mmin +40 \
            -exec rm -rf {} + 2>/dev/null || true
        if [ -d "$base/sec-ace/compose-overrides" ]; then
            find "$base/sec-ace/compose-overrides" -maxdepth 1 -mindepth 1 \
                -mmin +40 -exec rm -rf {} + 2>/dev/null || true
        fi
    done
}

# scope_banner — one-line echo of the resolved scope, for the run header.
scope_banner() {
    local scope
    if [ -n "${RELEASE_LANE:-}" ];     then scope="release lane: ${RELEASE_LANE} (${SCENARIOS_FROM:-manifest not resolved})"
    elif [ -n "${SCENARIO:-}" ];        then scope="single env: ${SCENARIO}"
    elif [ -n "${SCENARIOS_FROM:-}" ]; then scope="list: ${SCENARIOS_FROM}"
    elif [ -n "${FAMILY:-}${CATEGORY:-}${SOURCE:-}${SAMPLE:-}" ]; then
        scope="group: family=${FAMILY:-all} category=${CATEGORY:-all} source=${SOURCE:-all} sample=${SAMPLE:-all}"
    else
        scope="COMPLETE SWEEP (every env)"
    fi
    echo "$scope"
}
