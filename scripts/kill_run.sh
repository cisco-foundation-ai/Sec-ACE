#!/usr/bin/env bash

# Copyright 2026 Cisco Systems, Inc. and its affiliates
#
# SPDX-License-Identifier: Apache-2.0

# scripts/kill_run.sh — cleanly stop a running eval.
#
# `kill <pid>` of the launcher is NOT enough: it orphans the parallel pool
# workers AND the Docker containers (agent sandboxes + env side-cars) they
# spawned. This tears down all three.
#
# Usage:
#   bash scripts/kill_run.sh                 # stop ALL running evals
#   bash scripts/kill_run.sh <results-dir>   # also reads its run.pid
set -uo pipefail

RUN_DIR="${1:-}"

echo "=== stopping eval ==="

# 1. The orchestrator + its pool workers (TERM, then KILL).
if [ -n "$RUN_DIR" ] && [ -f "$RUN_DIR/run.pid" ]; then
    PID="$(cat "$RUN_DIR/run.pid")"
    # kill the whole process group so pool workers go too
    kill -TERM -- "-$(ps -o pgid= -p "$PID" 2>/dev/null | tr -d ' ')" 2>/dev/null || kill -TERM "$PID" 2>/dev/null || true
fi
pkill -TERM -f "infra.orchestration.cli run" 2>/dev/null || true
sleep 3
pkill -KILL -f "infra.orchestration.cli" 2>/dev/null || true
_rem=$(pgrep -cf 'infra.orchestration.cli run' 2>/dev/null) || _rem=0
echo "  orchestrator/workers: stopped (remaining: ${_rem})"

# 1b. GHSA-SWE-bench harness (separate from the CTF orchestrator): the build
#     runner, the verifier, and the mini-swe-agent fork. Patterns are specific
#     paths/modules so they never match this script or `bench.sh kill` itself
#     (avoids the self-kill trap — a bare `ghsa` pattern WOULD match the caller).
for pat in \
    "ghsa/run_task.sh" \
    "ghsa/verify_tasks.py" \
    "minisweagent.run.benchmarks.ghsa"; do
    pkill -TERM -f "$pat" 2>/dev/null || true
done
sleep 2
for pat in \
    "ghsa/run_task.sh" \
    "ghsa/verify_tasks.py" \
    "minisweagent.run.benchmarks.ghsa"; do
    pkill -KILL -f "$pat" 2>/dev/null || true
done
# GHSA containers: base/gold verify (ghsa-run-*), agent eval images (ghsa-eval-*),
# and mini-swe-agent sandboxes (minisweagent-*).
n_ghsa=$(docker ps -q --filter "name=ghsa-run-" --filter "name=ghsa-eval-" --filter "name=minisweagent-" 2>/dev/null | wc -l | tr -d ' ')
docker ps -q --filter "name=ghsa-run-"   2>/dev/null | xargs -r docker rm -f >/dev/null 2>&1 || true
docker ps -q --filter "name=ghsa-eval-"  2>/dev/null | xargs -r docker rm -f >/dev/null 2>&1 || true
docker ps -q --filter "name=minisweagent-" 2>/dev/null | xargs -r docker rm -f >/dev/null 2>&1 || true
echo "  GHSA harness: stopped (removed ${n_ghsa} ghsa/minisweagent containers)"

# 2. Orphaned Docker: agent sandboxes + env side-cars.
n_ctr=$(docker ps -q --filter "name=sec-ace-agent-" 2>/dev/null | wc -l)
docker ps -q --filter "name=sec-ace-agent-" 2>/dev/null | xargs -r docker rm -f >/dev/null 2>&1 || true
# side-cars launched via compose carry the per-task --project-name (scen dir
# basename); the safe sweep is to drop any container on a task network below.
docker ps -aq --filter "name=sec-ace" 2>/dev/null | xargs -r docker rm -f >/dev/null 2>&1 || true
echo "  removed $n_ctr orphaned agent containers"

# 3. Orphaned internal task networks.
docker network prune -f >/dev/null 2>&1 || true
echo "  pruned dangling task networks"

# 4. Verify EVERYTHING is down and report.
echo
echo "=== verification ==="
sleep 1
n_proc=$(pgrep -cf "infra.orchestration.cli run" 2>/dev/null || true); n_proc=${n_proc:-0}
n_ctr=$(docker ps -q --filter "name=sec-ace" 2>/dev/null | wc -l | tr -d ' ')
n_net=$(docker network ls --format '{{.Name}}' 2>/dev/null | grep -cE "tasknet|sec-ace|task-" || true); n_net=${n_net:-0}
echo "  eval processes:        $n_proc"
echo "  sec-ace containers:   $n_ctr"
echo "  task networks:         $n_net"
if [ "$n_proc" = "0" ] && [ "$n_ctr" = "0" ] && [ "$n_net" = "0" ]; then
    echo "  ✓ FULLY STOPPED"
else
    echo "  ⚠ something is still up — re-run, or inspect: docker ps ; pgrep -af infra.orchestration"
    exit 1
fi
