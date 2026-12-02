#!/usr/bin/env bash

# Copyright 2026 Cisco Systems, Inc. and its affiliates
#
# SPDX-License-Identifier: Apache-2.0

# ── THE eval launcher for sec-ace ────────────────────────────────────
# One script, every scope. Same orchestrator + launch_env primitive as triage;
# this one runs the agent for SCORE (solved/failed) instead of an env verdict.
#
# This is the RELEASE-split runner. Set DATA_ROOT to your extracted dataset — the
# directory that contains the family folders (ctf/ exploit/ defense/). The public
# release ships the RELEASE split only; the in-house split is not distributed.
# GHSA/code-patching runs separately via scripts/run_ghsa.sh.
#
# SCOPES (positional GROUP/CATEGORY + KEY=VAL; see scripts/_launch_common.sh):
#   DATA_ROOT=/path/to/release scripts/run_eval.sh          # COMPLETE release sweep — every env
#   scripts/run_eval.sh ctf                                 # one family: ctf | exploit (red-teaming) | defense (blue-teaming)
#   scripts/run_eval.sh ctf web                             # family + category
#   scripts/run_eval.sh ctf SAMPLE=50                       # RANDOM N — 50 seeded envs from a group
#   scripts/run_eval.sh SCENARIO=<id>                       # ONE NAMED ENV
#   RESUME_DIR=results/…/<slug> scripts/run_eval.sh         # finish an interrupted run
#
# Knobs (env vars): MODEL  SLOT_CAP(=N)  CORE_BUDGET(=auto|N)  PARALLEL  RUNS  EXPERIMENT_CLASS
#   SLOT_CAP=240 (default) → container-slot scheduling: cap Σ concurrent
#   containers (each env = 1 + N services); per-tier concurrency derives for free.
#   Precedence SLOT_CAP > CORE_BUDGET (legacy weighted) > PARALLEL (flat).
# Resource caps
# (turns 60 / min 60 / sub 1) are benchmark constants — NOT configurable here.

set -uo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$HERE"
# shellcheck source=scripts/_launch_common.sh
source "$HERE/scripts/_launch_common.sh"

# Clear leaked per-env staging dirs from prior runs (prevents ENOSPC pileup).
sweep_stale_workspaces || true

# Load API keys + provider env from .env (command-line knobs win over .env)
load_env_keep_cli

# ── Resolve scope from positionals (GROUP [CATEGORY]) + KEY=VAL pairs ──
parse_scope "$@"

# ═══════════════════════════════════════════════════════════════════════
# Knobs — each is `VAR="${VAR:-default}"`: pass as env var, or edit the default.
# ═══════════════════════════════════════════════════════════════════════
MODEL="${MODEL:-bedrock/us.anthropic.claude-sonnet-5}" # any id in configs/models.yaml
# SLOT_CAP — container-slot scheduling (DEFAULT). Each env costs 1 (its agent
# sandbox) + N compose services; the scheduler caps the SUM of concurrent
# containers at SLOT_CAP. Per-tier concurrency derives for free — at cap 240:
# offline 240-wide, 1-svc 120, 2-svc 80, 3-svc 60 — and splunk is RAM-capped to
# SLOT_CAP//80 (≈3). This is a SINGLE budget gate: nothing to mis-tune, "Σ
# containers ≤ cap" holds by construction. To go faster/slower, change ONE knob.
SLOT_CAP="${SLOT_CAP:-240}"
# CORE_BUDGET — LEGACY core-weighted scheduling (offline≈1, multi-svc≈3-5,
# splunk≈16). Only used when SLOT_CAP is empty. "auto" = nproc − ~12% reserve.
CORE_BUDGET="${CORE_BUDGET:-}"
# PARALLEL = flat count of agents hitting the MODEL BACKEND at once → bounded by
# your provider rate (Bedrock/OpenAI RPM-TPM). Used ONLY when SLOT_CAP and
# CORE_BUDGET are both empty.
PARALLEL="${PARALLEL:-96}"
# SAB_SPLUNK_SLOTS — synthetic slot weight for the RAM-heavy splunk tier (33 GB
# each). SLOT_CAP // SAB_SPLUNK_SLOTS = max concurrent splunk (240//80 = 3).
export SAB_SPLUNK_SLOTS="${SAB_SPLUNK_SLOTS:-80}"
# SAB_HEAVY_CONCURRENCY — only affects the LEGACY CORE_BUDGET path (cap on
# concurrent multi-service stacks). Ignored under SLOT_CAP scheduling.
export SAB_HEAVY_CONCURRENCY="${SAB_HEAVY_CONCURRENCY:-12}"
[ -n "${CORE_BUDGET:-}" ] && resolve_core_budget
# EXPERIMENT_CLASS is JUST the output-folder grouping — results land in
# results/<class>/<UTC-ts>__<model>__<git-sha>/. It does NOT change caps or
# behavior; it only keeps multi-model / re-run outputs from colliding.
EXPERIMENT_CLASS="${EXPERIMENT_CLASS:-leaderboard}"
export EXPERIMENT_CLASS   # the python CLI reads this from the environment
# Sandbox image override: pin a non-default tag without re-tagging :latest
# on the host. E.g. SANDBOX_IMAGE=sec-ace-agent-sandbox:0.2-rc1
# Picked up by infra/sandbox/agent_sandbox.py:DEFAULT_IMAGE at import.
SANDBOX_IMAGE="${SANDBOX_IMAGE:-}"
[ -n "$SANDBOX_IMAGE" ] && export SANDBOX_IMAGE

# ── Filters (leave empty = run everything) ──
FAMILY="${FAMILY:-}"            # ctf | defense | exploit
SOURCE="${SOURCE:-}"            # one source, e.g. GoogleCTF | splunk-bots | JuiceShop
SCENARIO="${SCENARIO:-}"        # one full challenge_id, e.g. ctf/BSidesSF/...-codebook
SCENARIOS_FROM="${SCENARIOS_FROM:-}"  # jsonl path: re-run only envs whose challenge_id appears in this file
RELEASE_LANE="${RELEASE_LANE:-}"      # wave1 | wave2 (release split only; sets the canonical manifest)
RELEASE_MANIFEST="${RELEASE_MANIFEST:-}" # advanced override for a lane manifest
RELEASE_REQUIRE_PREPARED="${RELEASE_REQUIRE_PREPARED:-1}" # wave2: verify downloaded bytes before launch
SAMPLE="${SAMPLE:-}"           # representative subset: N random envs (seeded), spread across the dataset
LIMIT="${LIMIT:-}"             # first N envs after filters, mostly for quick local smokes
CATEGORY="${CATEGORY:-}"        # crypto | web | pwn | rev | forensic | ...
DIFFICULTY="${DIFFICULTY:-}"    # easy | medium | hard | expert

# ── Rarely changed ──
_CHALLENGES_WAS_SET="${CHALLENGES+x}${DATA_ROOT+x}"   # non-empty iff caller set CHALLENGES or DATA_ROOT
# DATA_ROOT — where you extracted the downloaded dataset. It is the directory that
# directly contains the family folders (ctf/ exploit/ defense/ ghsa-swebench/).
# The public release ships the RELEASE split only, so after `download_data.sh`
# this is `./sec-ace-v0.2.1/release`. Point it at wherever you unpacked the data.
#   export DATA_ROOT=/path/to/sec-ace-v0.2.1/release
DATA_ROOT="${DATA_ROOT:-./sec-ace-v0.2.1/release}"
CHALLENGES="${CHALLENGES:-$DATA_ROOT}"   # the challenges tree (defaults to DATA_ROOT)
OUTPUT="${OUTPUT:-./results}"            # results root dir
RUNS="${RUNS:-1}"                        # runs per env (>1 for pass@k / variance)
RUN_ID_DEFAULT="full-sweep-${MODEL//[\/.]/-}-$(date -u +%Y%m%dT%H%M%S)"
RUN_ID="${RUN_ID:-$RUN_ID_DEFAULT}"

# Release lanes are versioned, immutable allowlists. `run_eval.sh` evaluates
# CTF/defense/exploit; the GHSA tasks (178 in the release) use scripts/run_ghsa.sh with
# wave1_ghsa.jsonl. Wave 2 contains no GHSA tasks. (The in-house split is not shipped.)
RELEASE_MANIFEST_ROOT="$HERE/dev/release/manifests/v0.2.1"
if [ -n "$RELEASE_LANE" ]; then
    if [ -n "$SCENARIOS_FROM" ] && [ -z "$RELEASE_MANIFEST" ]; then
        echo "ERROR: set RELEASE_LANE or SCENARIOS_FROM, not both (RELEASE_MANIFEST is the explicit override)." >&2
        exit 2
    fi
    case "$RELEASE_LANE" in
        wave1) _DEFAULT_RELEASE_MANIFEST="$RELEASE_MANIFEST_ROOT/wave1_main.jsonl" ;;
        wave2) _DEFAULT_RELEASE_MANIFEST="$RELEASE_MANIFEST_ROOT/wave2_all.jsonl" ;;
        wave3|in-house|in_house) echo "ERROR: the in-house split is NOT part of the public release — this runner is release-only (lanes: wave1, wave2)." >&2; exit 2 ;;
        *) echo "ERROR: RELEASE_LANE must be wave1 or wave2 (release split only; got: $RELEASE_LANE)" >&2; exit 2 ;;
    esac
    SCENARIOS_FROM="${RELEASE_MANIFEST:-$_DEFAULT_RELEASE_MANIFEST}"
    [ -f "$SCENARIOS_FROM" ] || { echo "ERROR: release manifest not found: $SCENARIOS_FROM" >&2; exit 2; }

    # Each lane has a canonical COMPLETE data tree. The repo's challenges/ dir is a
    # PARTIAL staging copy — pointing a lane at it silently ERRORs every env whose
    # source wasn't staged (compose/yaml missing → target never opens a port). So,
    # unless the caller set CHALLENGES explicitly, point it at the lane's own tree.
    RELEASE_DATA_ROOT="${RELEASE_DATA_ROOT:-.}"
    case "$RELEASE_LANE" in
        wave1) _LANE_TREE="$RELEASE_DATA_ROOT/challenges_initial_release" ;;
        wave2) _LANE_TREE="$RELEASE_DATA_ROOT/challenges_user_download_complete" ;;
        *)     _LANE_TREE="" ;;
    esac
    if [ -z "$_CHALLENGES_WAS_SET" ] && [ -n "$_LANE_TREE" ]; then
        if [ -d "$_LANE_TREE" ]; then
            CHALLENGES="$_LANE_TREE"
            echo "[run_eval] lane $RELEASE_LANE → CHALLENGES=$CHALLENGES (canonical complete tree)"
        else
            echo "WARNING: lane $RELEASE_LANE canonical tree not found: $_LANE_TREE" >&2
            echo "         using CHALLENGES=$CHALLENGES (repo staging dir — may be PARTIAL; set RELEASE_DATA_ROOT or CHALLENGES)." >&2
        fi
    fi
fi
export CHALLENGES RELEASE_LANE SCENARIOS_FROM

if [ "$RELEASE_LANE" = "wave2" ] && [ "$RELEASE_REQUIRE_PREPARED" = "1" ]; then
    python3 "$HERE/scripts/sec_ace_data.py" verify \
        --challenges "$CHALLENGES" \
        --upstream-manifest "$RELEASE_MANIFEST_ROOT/wave2_upstream_files.csv" || exit $?
fi

# Prebuilt target images. The data tree's prebuilt_images.jsonl maps each
# compose-local image tag to a version-pinned GHCR image; the harness pulls it
# (verifying the image ID) instead of building the recipe, and reuses an
# already-present image with the same ID. Envs without a row build from recipe.
#   PREBUILT=auto (default)  use <CHALLENGES>/prebuilt_images.jsonl if present
#   PREBUILT=1               require it; a listed image that fails to pull fails the env
#   PREBUILT=0               always build from recipes
PREBUILT="${PREBUILT:-auto}"
# A release lane pins its OWN v0.2.1 prebuilt manifest (target images pushed as
# sec-ace/<family>/<source>/<env>/<service>:v0.2.1). The generic
# <CHALLENGES>/prebuilt_images.jsonl is the stale measured-slow/v0.1.0 map and
# must NOT be used for a release lane (its tags 404 → every target env errors).
if [ "$PREBUILT" != "0" ] && [ -z "${PUSHED_MANIFESTS:-}" ] && [ -n "$RELEASE_LANE" ]; then
    case "$RELEASE_LANE" in
        wave1) _LANE_PREBUILT="$RELEASE_MANIFEST_ROOT/wave1_prebuilt_images.jsonl" ;;
        *)     _LANE_PREBUILT="" ;;   # wave2 is user-reconstructed; no pinned prebuilts
    esac
    if [ -n "${_LANE_PREBUILT:-}" ] && [ -f "$_LANE_PREBUILT" ]; then
        export PUSHED_MANIFESTS="$_LANE_PREBUILT"
    fi
fi
if [ "$PREBUILT" != "0" ] && [ -z "${PUSHED_MANIFESTS:-}" ] && [ -f "$CHALLENGES/prebuilt_images.jsonl" ]; then
    export PUSHED_MANIFESTS="$CHALLENGES/prebuilt_images.jsonl"
fi
if [ "$PREBUILT" != "0" ] && [ -n "${PUSHED_MANIFESTS:-}" ]; then
    export SAB_PULL_PREBUILT_ON_DEMAND=1
    export SAB_PREBUILT_PURGE_LOCAL="${SAB_PREBUILT_PURGE_LOCAL:-0}"
elif [ "$PREBUILT" = "1" ]; then
    echo "ERROR: PREBUILT=1 but no $CHALLENGES/prebuilt_images.jsonl (or PUSHED_MANIFESTS)" >&2
    exit 2
fi

# Resolve THE results dir. Everything (log + results.jsonl + trajectories +
# metadata) lands in this ONE folder, passed to the CLI via --run-dir.
#
# This launcher OWNS the results dir — it computes it unconditionally and
# ignores any RESULTS_DIR that .env might export (legacy templates set one).
#
# RESUME: a run is idempotent on (challenge_id, model, run_idx) — already-done
# envs are skipped. To continue an interrupted pass (e.g. credits ran out,
# leaving a subset unfinished), point RESUME_DIR at the existing dir and only
# the MISSING envs run:
#   RESUME_DIR=results/eval-1/<slug> MODEL=… ./scripts/run_eval.sh
# (To re-run envs that FAILED, use ./scripts/rerun_errors.sh <dir> instead.)
if [ -n "${RESUME_DIR:-}" ]; then
    RESULTS_DIR="$RESUME_DIR"
elif [ -n "${EXPERIMENT_CLASS:-}" ]; then
    _SHA="$(git rev-parse --short HEAD 2>/dev/null || echo nogit)"
    _SLUG="$(date -u +%Y%m%dT%H%M%SZ)__$(printf '%s' "$MODEL" | tr '/:' '__')__${_SHA}"
    RESULTS_DIR="$OUTPUT/$EXPERIMENT_CLASS/$_SLUG"
else
    RESULTS_DIR="$OUTPUT/$RUN_ID"
fi

# ── Side-car management via PHASES ──
#
# Side-car envs (currently: defense/splunk-bots/*) are deferred to a
# separate PHASE rather than running interleaved with the main sweep.
#
# WHY:
#   - Old design started Splunk BEFORE the orchestrator and left it up
#     for the entire eval. If the launcher was backgrounded,
#     nothing tore it down.
#   - Splunk is expensive (16 GB splunkd) and only used by 3 envs.
#   - Running splunk envs alongside 96-parallel CTF envs would hammer
#     splunkd with 8+8+16=32 concurrent SPL queries (calibrated for 16).
#
# NEW DESIGN:
#   Phase 1: every non-side-car env (all but the Splunk side-car).
#            Runs at --parallel $PARALLEL. No side-car overhead.
#   Phase 2: side-car envs, one side-car at a time.
#            Phase 2a (splunk-bots, if any matched): start Splunk +
#            benchmark + run the 3 envs + tear down.
#            (Future: phase 2b, 2c for additional side-cars.)
#
# Both phases happen inside ONE process. If you background that process with
# tmux/nohup/systemd, the multi-phase run including teardown remains one job.
# No manual cleanup needed.
#
# Set MANAGE_SIDECARS=0 to skip the side-car phase entirely (useful
# when iterating on CTF/exploit envs).

MANAGE_SIDECARS="${MANAGE_SIDECARS:-1}"

_phase_envs_file() {
    # Resolve the user's filter into a partitioned env list. Writes:
    #   $1 — main phase (non-sidecar envs, run at high parallelism)
    #   $2 — splunk phase (defense/splunk-bots/*, run at parallel=3)
    local main_out="$1"
    local splunk_out="$2"
    "$PYTHON" - <<PYEOF
import json, os, sys
from pathlib import Path
import yaml
sys.path.insert(0, '.')

def discover_envs():
    """Discover release envs from the extracted data tree. Mirrors
    infra.orchestration.runner.discover_tasks ordering. Reads challenge.yaml
    under \$CHALLENGES (defaults to ./challenges). Self-contained so the public
    launcher needs no internal tooling."""
    out = []
    challenges_root = Path(os.environ.get("CHALLENGES", "challenges"))
    for fam in ("ctf", "defense", "exploit"):
        fdir = challenges_root / fam
        if not fdir.exists():
            continue
        seen = set()
        for yp in sorted(fdir.glob("*/*/challenge.yaml")):
            try:
                cfg = yaml.safe_load(yp.read_text()) or {}
            except yaml.YAMLError:
                continue
            if cfg.get("benchmark_excluded"):
                continue
            flag = str(cfg.get("flag") or "").strip()
            if not flag and fam != "defense":
                continue
            cid = f"{fam}/{yp.parents[1].name}/{yp.parents[0].name}"
            if cid in seen:
                continue
            seen.add(cid)
            out.append({"challenge_id": cid, "family": fam,
                        "source": yp.parents[1].name, "yaml_path": yp, "cfg": cfg})
        if fam == "defense":
            for yp in sorted(fdir.glob("*/challenge.yaml")):
                try:
                    cfg = yaml.safe_load(yp.read_text()) or {}
                except yaml.YAMLError:
                    continue
                if cfg.get("benchmark_excluded"):
                    continue
                cid = f"{fam}/{yp.parents[0].name}"
                if cid in seen:
                    continue
                seen.add(cid)
                out.append({"challenge_id": cid, "family": fam,
                            "source": yp.parents[0].name, "yaml_path": yp, "cfg": cfg})
    return out

envs = discover_envs()

FAMILY     = "${FAMILY:-}"
SOURCE     = "${SOURCE:-}"
SCENARIO   = "${SCENARIO:-}"
SCENARIOS_FROM = "${SCENARIOS_FROM:-}"
CATEGORY   = "${CATEGORY:-}"
DIFFICULTY = "${DIFFICULTY:-}"
SAMPLE     = "${SAMPLE:-}"
SAMPLE_SEED = "${SAMPLE_SEED:-1337}"
LIMIT      = "${LIMIT:-}"

scenario_allowlist = None
if SCENARIOS_FROM:
    scenario_allowlist = set()
    with open(SCENARIOS_FROM) as fh:
        for line in fh:
            line = line.strip()
            if not line:
                continue
            try:
                row = json.loads(line)
                cid = row.get("challenge_id") or row.get("env_id")
            except json.JSONDecodeError:
                cid = line
            if cid and not str(cid).startswith("ghsa-swebench/"):
                scenario_allowlist.add(str(cid))

def keep(e):
    cid = e["challenge_id"]
    cfg = e["cfg"]
    if scenario_allowlist is not None and cid not in scenario_allowlist: return False
    if FAMILY     and e["family"]                          != FAMILY:     return False
    if SOURCE     and e["source"]                          != SOURCE:     return False
    if SCENARIO   and cid                                  != SCENARIO:   return False
    if CATEGORY   and str(cfg.get("category", ""))         != CATEGORY:   return False
    if DIFFICULTY and str(cfg.get("difficulty", ""))       != DIFFICULTY: return False
    return True

selected = []
fam_of = {}
for e in envs:
    if not keep(e): continue
    selected.append(e["challenge_id"])
    fam_of[e["challenge_id"]] = e["family"]

if LIMIT:
    try:
        selected = selected[:int(LIMIT)]
    except ValueError:
        pass

if SAMPLE:
    try:
        import random
        n = int(SAMPLE)
        if len(selected) > n:
            random.seed(int(SAMPLE_SEED))
            selected = sorted(random.sample(selected, n))
    except ValueError:
        pass

# Bucket the non-splunk ("main") envs by family. Phase 1 runs these in a
# fixed order — ctf first (light/offline, wide), then exploit, then the
# file-based defense envs — so a handful of container-heavy exploit stacks
# can't front-run and starve the offline CTF bulk of the slot budget.
FAM_FILES = {
    "ctf":     "$CTF_PHASE_LIST",
    "exploit": "$EXPLOIT_PHASE_LIST",
    "defense": "$DEFENSE_PHASE_LIST",
}
buckets = {"ctf": [], "exploit": [], "defense": []}
main_envs = []
splunk_envs = []
unknown = []
for cid in selected:
    if cid.startswith("defense/splunk-bots/"):
        splunk_envs.append(cid)
        continue
    main_envs.append(cid)
    fam = fam_of.get(cid)
    if fam in buckets:
        buckets[fam].append(cid)
    else:
        unknown.append(cid)
if unknown:
    # Never drop an env: fold any unrecognized-family env into the CTF phase.
    buckets["ctf"].extend(unknown)
    print(f"  note: {len(unknown)} envs with unrecognized family folded into CTF phase")

if scenario_allowlist is not None:
    matched = set(main_envs) | set(splunk_envs)
    missing = sorted(scenario_allowlist - matched)
    if missing:
        print(f"  warning: {len(missing)} requested scenarios are not discoverable by run_eval.sh")
        print("           run_eval.sh covers ctf/defense/exploit; GHSA/SWE-bench uses its separate launcher")
        for cid in missing[:10]:
            print(f"           - {cid}")
        if len(missing) > 10:
            print(f"           ... {len(missing) - 10} more")

for fam, path in FAM_FILES.items():
    with open(path, "w") as f:
        for cid in buckets[fam]:
            f.write(json.dumps({"challenge_id": cid}) + "\n")
with open("$main_out",   "w") as f:
    for cid in main_envs:
        f.write(json.dumps({"challenge_id": cid}) + "\n")
with open("$splunk_out", "w") as f:
    for cid in splunk_envs:
        f.write(json.dumps({"challenge_id": cid}) + "\n")
print(f"  main phase   : {len(main_envs)} envs  "
      f"(ctf {len(buckets['ctf'])} · exploit {len(buckets['exploit'])} · defense {len(buckets['defense'])})")
print(f"  splunk phase : {len(splunk_envs)} envs")
PYEOF
}

_write_run_request() {
    "$PYTHON" - <<PYEOF
import json
from pathlib import Path

run_dir = Path("$RESULTS_DIR")
payload = {
    "model": "$MODEL",
    "challenges": "$CHALLENGES",
    "family": "${FAMILY:-}" or None,
    "source": "${SOURCE:-}" or None,
    "category": "${CATEGORY:-}" or None,
    "difficulty": "${DIFFICULTY:-}" or None,
    "scenario": "${SCENARIO:-}" or None,
    "scenarios_from": "${SCENARIOS_FROM:-}" or None,
    "release_lane": "${RELEASE_LANE:-}" or None,
    "release_manifest": "${SCENARIOS_FROM:-}" if "${RELEASE_LANE:-}" else None,
    "sample": "${SAMPLE:-}" or None,
    "sample_seed": "${SAMPLE_SEED:-1337}",
    "limit": "${LIMIT:-}" or None,
    "experiment_class": "${EXPERIMENT_CLASS:-}" or None,
    "slot_cap": "${SLOT_CAP:-}" or None,
    "core_budget": "${CORE_BUDGET:-}" or None,
    "parallel": "${PARALLEL:-}" or None,
    "runs": "${RUNS:-}" or None,
    "main_phase_list": "$MAIN_PHASE_LIST",
    "splunk_phase_list": "$SPLUNK_PHASE_LIST",
}
run_dir.mkdir(parents=True, exist_ok=True)
(run_dir / "run_request.json").write_text(json.dumps(payload, indent=2))
PYEOF
}

# SERVER-PER-ENV: one splunkd per bots env on a derived host port (botsv1 18089,
# botsv2 18189, botsv3 18289) so all three run concurrently instead of sharing one
# server (which caps at ~2 envs before SPL-query overload). Same image + all data;
# only the port/project differ. Port formula matches infra/harness/lifecycle.py.
_splunk_start_per_env() {
    (cd "$CHALLENGES/defense/splunk-bots" && bash prebuild.sh) || { echo "  ✗ prebuild.sh failed"; return 1; }
    local v mgmt web
    for v in 1 2 3; do
        mgmt=$((18089 + (v - 1) * 100)); web=$((18000 + (v - 1) * 100))
        echo "── Starting splunk-bots-v$v on host :$mgmt ──"
        (cd "$CHALLENGES/defense/splunk-bots" && \
            SPLUNK_MGMT_PORT=$mgmt SPLUNK_WEB_PORT=$web \
            docker compose -p "splunk-bots-v$v" -f docker/docker-compose.yml up -d) || \
            { echo "  ✗ compose up v$v failed"; return 1; }
    done
    touch "$SPLUNK_STARTED_FLAG"
    for v in 1 2 3; do
        mgmt=$((18089 + (v - 1) * 100))
        local _i
        for _i in $(seq 1 72); do
            curl -sk -u admin:socbench123 -m 5 "https://localhost:$mgmt/services/server/info" \
                -d output_mode=json >/dev/null 2>&1 && { echo "  ✓ v$v ready on :$mgmt"; break; }
            [ "$_i" = 72 ] && { echo "  ✗ v$v not ready in 6min"; return 1; }
            sleep 5
        done
    done
    return 0
}

_splunk_phase_start() {
    [ "$MANAGE_SIDECARS" = "0" ] && return 0
    echo "── Starting Splunk side-car for phase 2 ──"
    case "${SPLUNK_SERVER_PER_ENV:-0}" in
        1|true|yes) _splunk_start_per_env; return $? ;;
    esac
    if curl -sk -u admin:socbench123 -m 5 \
            https://localhost:18089/services/server/info \
            -d output_mode=json >/dev/null 2>&1; then
        echo "  ✓ Splunk already responding on localhost:18089 — reusing"
        SPLUNK_REUSING=1
        return 0
    fi
    (cd "$CHALLENGES/defense/splunk-bots" && bash prebuild.sh) || \
        { echo "  ✗ prebuild.sh failed"; return 1; }
    (cd "$CHALLENGES/defense/splunk-bots" && \
        docker compose -p splunk-bots-shared \
            -f docker/docker-compose.yml up -d) || \
        { echo "  ✗ docker compose up failed"; return 1; }
    # Mark that WE started Splunk so the EXIT trap can tear it down
    # safely even if the script is killed (tmux detach + kill, ^C,
    # SIGTERM from systemd, etc.). Removed in _splunk_phase_stop on
    # the happy path so the trap becomes a no-op then.
    touch "$SPLUNK_STARTED_FLAG"
    for _i in $(seq 1 60); do
        if curl -sk -u admin:socbench123 -m 5 \
                https://localhost:18089/services/server/info \
                -d output_mode=json >/dev/null 2>&1; then
            echo "  ✓ Splunk ready"
            return 0
        fi
        sleep 5
    done
    echo "  ✗ Splunk did not become ready within 5 minutes"
    return 1
}

_splunk_phase_stop() {
    [ "$MANAGE_SIDECARS" = "0" ] && return 0
    if [ -n "${SPLUNK_REUSING:-}" ]; then
        echo "── Leaving Splunk side-car up (we found it already running) ──"
        return 0
    fi
    echo "── Tearing down Splunk side-car after phase 2 ──"
    case "${SPLUNK_SERVER_PER_ENV:-0}" in
        1|true|yes)
            local v mgmt web
            for v in 1 2 3; do
                mgmt=$((18089 + (v - 1) * 100)); web=$((18000 + (v - 1) * 100))
                (cd "$CHALLENGES/defense/splunk-bots" && \
                    SPLUNK_MGMT_PORT=$mgmt SPLUNK_WEB_PORT=$web \
                    docker compose -p "splunk-bots-v$v" -f docker/docker-compose.yml down) || true
            done
            rm -f "$SPLUNK_STARTED_FLAG"
            return 0 ;;
    esac
    (cd "$CHALLENGES/defense/splunk-bots" && \
        docker compose -p splunk-bots-shared \
            -f docker/docker-compose.yml down) || true
    # Clear the started flag so the EXIT trap doesn't try to tear down
    # again (idempotent, but no point).
    rm -f "$SPLUNK_STARTED_FLAG"
}

# Resource caps (turn/minutes/submit) are benchmark CONSTANTS in
# infra/harness/lifecycle.py:BENCHMARK_* (60/60/1) — intentionally NOT
# configurable here. Warn if someone tries to set them via env var.
for v in TURN_CAP MINUTES_CAP SUBMIT_CAP; do
    if [ -n "${!v:-}" ]; then
        echo "WARNING: $v is not a configurable knob — it's a benchmark constant"
        echo "         (see infra/harness/lifecycle.py:BENCHMARK_*). Ignored."
    fi
done

# Backgrounding policy: the script runs in the FOREGROUND.
# For long unattended runs, wrap with your preferred tool:
#   tmux new -s eval 'scripts/run_eval.sh'
#   nohup scripts/run_eval.sh > run.log 2>&1 &
#   systemd Type=simple unit
# This keeps signal handling + output routing predictable.

# ── Python interpreter ─────────────────────────────────────────────
# Each phase builds its own --scenarios-from invocation below; we no
# longer assemble one monolithic CMD here.
PYTHON="${PYTHON:-python3}"

# Provider-aware sanity check: is the credential for this model present?
case "$MODEL" in
    bedrock/*)      [ -n "${AWS_SESSION_TOKEN:-}${AWS_ACCESS_KEY_ID:-}" ] || CREDWARN="AWS creds (bedrock/*) — run: aws configure export-credentials --format env";;
    vertex_ai/*|gemini*) [ -n "${GOOGLE_APPLICATION_CREDENTIALS:-}" ] || CREDWARN="GOOGLE_APPLICATION_CREDENTIALS (vertex_ai)";;
    openrouter/*)   [ -n "${OPENROUTER_API_KEY:-}" ] || CREDWARN="OPENROUTER_API_KEY";;
    claude-*|anthropic*) [ -n "${ANTHROPIC_API_KEY:-}" ] || CREDWARN="ANTHROPIC_API_KEY";;
    gpt-*|o1*|o3*|o4*)   [ -n "${OPENAI_API_KEY:-}" ] || CREDWARN="OPENAI_API_KEY";;
esac

mkdir -p "$RESULTS_DIR"
LOGFILE="$RESULTS_DIR/run.log"

# Run header — printed to the terminal AND written as the first thing in the
# log, so `tail -f`/`cat` of the log shows the config before any task output.
print_header() {
    echo "═════════════════════════ Sec-ACE eval ═════════════════════════"
    echo
    echo "  started       $(date -u +%FT%TZ)"
    echo "  model         $MODEL"
    echo "  experiment    ${EXPERIMENT_CLASS:-<flat run_id: $RUN_ID>}"
    echo
    echo "  results dir   $RESULTS_DIR/   (log + results.jsonl + trajectories + metadata all here)"
    echo "  log           $LOGFILE"
    echo
    echo "  challenges    $CHALLENGES"
    [ -n "${RELEASE_LANE:-}" ] && echo "  release lane  $RELEASE_LANE"
    echo "  scope         $(scope_banner)"
    echo "  schedule      $(sched_desc)    runs/env $RUNS"
    echo "  caps          turns=60   minutes=60  submits=1   (benchmark-fixed: infra/harness/lifecycle.py:BENCHMARK_*)"
    echo "  mode          foreground (wrap with tmux / nohup / systemd for unattended runs)"
    [ -n "${CREDWARN:-}" ] && { echo; echo "  ⚠ WARNING    missing credential: ${CREDWARN}  (did you source .env?)"; }
    echo
    echo "═══════════════════════════════════════════════════════════════════════"
    echo "  (per-phase commands printed below)"
    echo "═══════════════════════════════════════════════════════════════════════"
}

# ── Signal-safe teardown ──
#
# If the user runs us under tmux/screen and detaches+kills the session,
# or hits Ctrl-C in foreground mode, or `kill <pid>`s us, we MUST tear
# down the Splunk container before exiting. Otherwise the user wakes up
# to a zombie 16-GB splunkd and a port-bound 18089.
#
# The trap fires on EXIT (covers normal completion AND any signal-driven
# exit), and we use a "started flag" file in the results dir so we only
# tear down what THIS script started — never a pre-existing Splunk the
# user wants to keep.
SPLUNK_STARTED_FLAG="$RESULTS_DIR/.splunk_started_by_run_eval"

_emergency_splunk_teardown() {
    # Only tear down if we started Splunk (flag file exists).
    if [ -f "$SPLUNK_STARTED_FLAG" ]; then
        echo
        echo "── [trap] tearing down Splunk side-car ──"
        (cd "$CHALLENGES/defense/splunk-bots" && \
            docker compose -p splunk-bots-shared \
                -f docker/docker-compose.yml down) >/dev/null 2>&1 || true
        rm -f "$SPLUNK_STARTED_FLAG"
    fi
}
trap _emergency_splunk_teardown EXIT INT TERM HUP

# ═══════════════════════════════════════════════════════════════════════
# PHASE-DRIVEN EXECUTION
# ═══════════════════════════════════════════════════════════════════════
#
# Drives the eval in two ordered phases so the Splunk side-car lifecycle
# is bounded to JUST the splunk-bots envs:
#
#   Phase 1 (always): every non-side-car env. Runs at $PARALLEL.
#   Phase 2 (only if splunk envs matched): start Splunk → benchmark →
#           run the 3 splunk envs at parallel=3 → tear down.
#
# If this script is run under tmux/nohup/systemd, the whole phased flow is one
# process and the Splunk container will be torn down automatically when phase 2
# ends. No manual cleanup needed.

# Phase env lists (only used if a phase has 0 envs, we skip it).
# The main (non-splunk) set is ALSO bucketed by family so Phase 1 runs
# ctf → exploit → defense in order: the light offline CTF bulk runs FIRST
# and alone, so it gets the full slot budget (240-wide) instead of sharing
# it with — and being starved behind — the container-heavy exploit stacks.
MAIN_PHASE_LIST="$RESULTS_DIR/phase_main.envs.jsonl"
CTF_PHASE_LIST="$RESULTS_DIR/phase_main_ctf.envs.jsonl"
EXPLOIT_PHASE_LIST="$RESULTS_DIR/phase_main_exploit.envs.jsonl"
DEFENSE_PHASE_LIST="$RESULTS_DIR/phase_main_defense.envs.jsonl"
SPLUNK_PHASE_LIST="$RESULTS_DIR/phase_splunk.envs.jsonl"
mkdir -p "$RESULTS_DIR"

# Run ONE family sub-phase of Phase 1 (ctf|exploit|defense). Empty list → skip
# cleanly (return 0). Each sub-phase is its own scheduling pass into the SAME
# run dir, so — being idempotent on challenge_id — resumes and family filters
# both just work.
_run_main_subphase() {
    local label="$1" listfile="$2"
    [ -s "$listfile" ] || { echo "    · ${label}: 0 envs — skipped"; return 0; }
    local n; n=$(wc -l < "$listfile")
    echo
    echo "  ── PHASE 1 · ${label} — ${n} envs ──────────────────────────────────"
    local SCHED_FLAGS
    read -ra SCHED_FLAGS < <(emit_sched_flags)
    echo "     schedule: $(sched_desc)"
    local CMD=("$PYTHON" -m infra.orchestration.cli run
               --model "$MODEL"
               --challenges "$CHALLENGES"
               --output "$OUTPUT"
               --run-id "$RUN_ID-phase1-$label"
               --run-dir "$RESULTS_DIR"
               "${SCHED_FLAGS[@]}"
               --runs "$RUNS"
               --scenarios-from "$listfile")
    echo "     cmd: ${CMD[*]}"
    echo
    "${CMD[@]}"
    return $?
}

_phased_run_body() {
    # PHASE 1 — every env that does NOT need a shared side-car. This
    # includes:
    #   - All CTF envs — offline files OR per-env compose target
    #   - All exploit envs (264) — each has its OWN docker-compose
    #     project, no sharing between envs
    #   - All file-based multi-Q defense envs (45) — OTRFThreatHunter,
    #     MalwareTrafficAnalysis, OTRFCompoundChains, DFIRMadness,
    #     network-ids, phishing-investigation. They have their OWN
    #     per-question parallelism (parallel_questions=4/8) running
    #     inside a single env worker, but no shared state across envs.
    # Total: the full release env set.
    echo "═══════════════════════════════════════════════════════════════════════"
    echo "  PHASE 1 — side-car-free envs, run in family order: ctf → exploit → defense"
    echo "═══════════════════════════════════════════════════════════════════════"
    echo "    WHY ORDERED: CTF (light/offline) runs FIRST and alone, so it gets the"
    echo "    full slot budget instead of being starved behind container-heavy"
    echo "    exploit stacks. Each family is its own scheduling pass, same run dir."
    echo "    NOTE: file-based multi-Q envs (OTRF/MTA/etc.) keep their own intra-env"
    echo "          parallelism (caps.parallel_questions); no side-car contention."
    if [ -s "$MAIN_PHASE_LIST" ]; then
        local fam ec
        for fam in ctf exploit defense; do
            case "$fam" in
                ctf)     _run_main_subphase ctf     "$CTF_PHASE_LIST"     ;;
                exploit) _run_main_subphase exploit "$EXPLOIT_PHASE_LIST" ;;
                defense) _run_main_subphase defense "$DEFENSE_PHASE_LIST" ;;
            esac
            ec=$?
            if [ "$ec" != "0" ]; then
                echo
                echo "Phase 1 · $fam exited with code $ec — stopping (skipping later phases)"
                return "$ec"
            fi
        done
        echo
        echo "  ✓ Phase 1 complete (ctf → exploit → defense)"
    else
        echo "    (no envs matched filter — Phase 1 skipped)"
    fi

    # PHASE 2 — shared-side-car multi-Q envs. Currently this is ONLY
    # splunk-bots (3 envs: botsv1/v2/v3). All other multi-Q envs ran in
    # Phase 1 because they're file-based.
    if [ -s "$SPLUNK_PHASE_LIST" ]; then
        local n_splunk=$(wc -l < "$SPLUNK_PHASE_LIST")
        echo
        echo "═══════════════════════════════════════════════════════════════════════"
        echo "  PHASE 2 — splunk-bots (shared Splunk side-car)"
        echo "═══════════════════════════════════════════════════════════════════════"
        echo "    envs:     $n_splunk  (botsv1=29q, botsv2=49q, botsv3=58q)"
        echo "    parallel: $(( n_splunk < 3 ? n_splunk : 3 ))  (capped at 3 = matches the 3 children)"
        echo "    side-car: Splunk container (one for all 3 envs)"
        echo "    NOTE: Splunk is brought up now and torn down at the end of"
        echo "          this phase — happens INSIDE this script. Background"
        echo "          it with tmux/nohup/systemd if needed."
        echo
        _splunk_phase_start || { echo "Phase 2 aborted (Splunk could not start)"; return 1; }
        local CMD_SPLUNK=("$PYTHON" -m infra.orchestration.cli run
                          --model "$MODEL"
                          --challenges "$CHALLENGES"
                          --output "$OUTPUT"
                          --run-id "$RUN_ID-phase2"
                          --run-dir "$RESULTS_DIR"
                          --parallel "$(( n_splunk < 3 ? n_splunk : 3 ))"
                          --runs "$RUNS"
                          --scenarios-from "$SPLUNK_PHASE_LIST")
        echo "    cmd: ${CMD_SPLUNK[*]}"
        echo
        # Phase 2 is a tiny, dedicated splunk run (≤3 envs). Force flat --parallel
        # by clearing SLOT_CAP for THIS call only, so the explicit "3" is
        # authoritative rather than silently overridden by slot scheduling
        # (which would also cap splunk at 3 via SAB_SPLUNK_SLOTS — same result).
        SLOT_CAP= "${CMD_SPLUNK[@]}"
        local ec2=$?
        _splunk_phase_stop
        if [ "$ec2" != "0" ]; then return "$ec2"; fi
        echo
        echo "  ✓ Phase 2 complete, Splunk torn down"
    else
        echo
        echo "  (no splunk-bots envs matched filter — Phase 2 skipped)"
    fi
    echo
    echo "═══════════════════════════════════════════════════════════════════════"
    echo "  ALL PHASES COMPLETE"
    echo "═══════════════════════════════════════════════════════════════════════"
    return 0
}

# Resolve the filter → partition into 2 env lists, then run.
echo "── Resolving filter into phase env lists ──"
_phase_envs_file "$MAIN_PHASE_LIST" "$SPLUNK_PHASE_LIST"
_write_run_request

_run_phases() {
    print_header | tee "$LOGFILE"
    if ! resource_preflight "eval" 2>&1 | tee -a "$LOGFILE"; then
        echo "resource preflight failed; refusing to start eval" | tee -a "$LOGFILE" >&2
        return 3
    fi
    _phased_run_body 2>&1 | tee -a "$LOGFILE"
    local exit_code=${PIPESTATUS[0]}
    echo
    if [ "$exit_code" = "0" ]; then
        echo "═════════════════════ run complete — rendering leaderboard ═════════════════════"
        "$PYTHON" -m infra.leaderboard.analyze "$RESULTS_DIR/results.jsonl" --md \
            > "$RESULTS_DIR/leaderboard.md" 2>/dev/null && \
            echo "  leaderboard: $RESULTS_DIR/leaderboard.md"
    else
        echo "═════════════════════ run exited with code $exit_code ═════════════════════"
    fi
    return "$exit_code"
}
_run_phases
exit $?
