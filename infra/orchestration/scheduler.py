# Copyright 2026 Cisco Systems, Inc. and its affiliates
#
# SPDX-License-Identifier: Apache-2.0

"""Weighted, capacity-based task scheduler — slots instead of a flat count.

The benchmark catalog is heterogeneous: ~2,000 offline rev/crypto envs cost
almost nothing (just the agent sandbox), while a 6-container Vulhub stack or a
33 GB Splunk index costs a lot. A flat ``--parallel N`` treats them identically,
so a cluster of heavy envs overcommits the host → slow boots → false
``target_unreachable``. This module schedules by WEIGHT (core-equivalent slots)
against a capacity BUDGET, so the host stays near-saturated without overcommit,
regardless of the env mix. Think of it as a tiny single-host job scheduler:
"I have 128 cores, fill them."

Same model whether you run on a laptop, a 128-core VM, or a k8s-provisioned
node: you only ever declare your CORE BUDGET, never a per-pod request.
"""
from __future__ import annotations

import concurrent.futures as _cf
import os
import sys
from pathlib import Path

# ── Core-equivalent weight per env ───────────────────────────────────────────
# Every env runs ONE agent sandbox (the floor, ~1 core). The target stack adds
# on top. Calibrated against the 128-core host where parallel=64 still clashed
# on multi-service stacks.
W_OFFLINE = 1.0   # no live target — agent sandbox only (rev/crypto/forensics)
W_SINGLE = 1.5    # one target container (kctf/socat/single web)
W_MEDIUM = 3.0    # 2-3 service stack (web+db)
W_HEAVY = 5.0     # 4+ service stack (crAPI/Vulhub multi-tier, QEMU VMs)
W_SPLUNK = 16.0   # 33 GB Splunk index — effectively dedicated

_COMPOSE_CANDIDATES = (
    "docker-compose.eval.yml",
    "files/docker-compose.yml",
    "server/docker-compose.yml",
    "docker-compose.yml",
)


def env_weight(challenge_yaml_path) -> float:
    """Core-equivalent weight for one env.

    Cheap (one YAML read + at most one compose read). Honors an explicit
    override via challenge.yaml ``weight:`` or ``caps.weight:``. Unknown/parse
    failure → MEDIUM (safe middle, never 0).
    """
    import yaml
    p = Path(challenge_yaml_path)
    try:
        d = yaml.safe_load(p.read_text()) or {}
    except Exception:
        return W_MEDIUM
    if not isinstance(d, dict):
        return W_MEDIUM
    w = d.get("weight")
    if w is None:
        w = (d.get("caps") or {}).get("weight") if isinstance(d.get("caps"), dict) else None
    if isinstance(w, (int, float)) and w > 0:
        return float(w)
    if "splunk" in str(p).lower():
        return W_SPLUNK
    env = d.get("environment", "")
    if env in ("offline", "offline-files") or not d.get("has_server"):
        return W_OFFLINE
    base = p.parent
    n = 0
    for cand in _COMPOSE_CANDIDATES:
        f = base / cand
        if f.exists():
            try:
                n = len((yaml.safe_load(f.read_text()) or {}).get("services") or {})
                break
            except Exception:
                pass
    if n <= 1:
        return W_SINGLE
    if n <= 3:
        return W_MEDIUM
    # 4+ service stack: weight by the ACTUAL service count (crAPI is ~13 services,
    # not a flat 5). A flat W_HEAVY under-counts mega-stacks 2-3×, so a high core
    # budget admitted ~15 crAPI at once (~200 containers) and stormed disk I/O,
    # collapsing throughput. Weighting by service count lets the budget bound how
    # many boot concurrently. Floor at W_HEAVY.
    return max(W_HEAVY, float(n))


def default_budget() -> int:
    """Core budget for THIS host: nproc minus a reserve for the OS, dockerd,
    the orchestrator, and concurrent image builds. Override with ``CORE_BUDGET``.
    """
    env = os.environ.get("CORE_BUDGET")
    if env and env.strip().isdigit():
        return max(1, int(env))
    n = os.cpu_count() or 16
    return max(1, n - max(8, n // 8))  # ~12% reserve, min 8 cores


# ── Container-slot model (the default, legible scheduler) ────────────────────
# A simpler, more legible sibling of the core-weight model above. Here an env's
# weight is LITERALLY the number of containers it runs = 1 (its agent sandbox) +
# N compose services. The budget (SLOT_CAP) is then a real ceiling on concurrent
# containers, and per-tier concurrency falls out automatically — no per-tier
# knobs to keep consistent:
#
#     SLOT_CAP=240  →  offline(1 slot) 240-wide · 1-svc(2) 120 · 2-svc(3) 80 ·
#                      3-svc(4) 60 · 4-svc(5) 48
#
# "Σ concurrent containers ≤ SLOT_CAP" holds by construction, so the host can't
# be overcommitted regardless of the env mix. This is a SINGLE budget gate — no
# second heavy-cap gate to mis-tune (the mis-tuned heavy-cap is exactly what
# silently throttled the weighted model to ~12-wide).
#
# Splunk is the one exception: it is RAM-bound (33 GB index each), NOT
# container-bound, so it gets a large synthetic slot weight (SPLUNK_SLOTS) that
# caps it to SLOT_CAP // SPLUNK_SLOTS concurrent regardless of its small real
# container count — the "splunk capped at 3" behaviour, expressed as slots.
SPLUNK_SLOTS = float(os.environ.get("SAB_SPLUNK_SLOTS", "80"))  # 240 // 80 = 3


def container_slots(challenge_yaml_path) -> float:
    """Number of containers one env runs = 1 (agent sandbox) + N compose
    services. Splunk → SPLUNK_SLOTS (RAM proxy). Honors an explicit
    challenge.yaml ``slots:`` / ``caps.slots:`` override. Parse failure → 3
    (the 2-svc median), never 0.
    """
    import yaml
    p = Path(challenge_yaml_path)
    if "splunk" in str(p).lower():
        return SPLUNK_SLOTS
    try:
        d = yaml.safe_load(p.read_text()) or {}
    except Exception:
        return 3.0
    if not isinstance(d, dict):
        return 3.0
    s = d.get("slots")
    if s is None and isinstance(d.get("caps"), dict):
        s = d["caps"].get("slots")
    if isinstance(s, (int, float)) and s > 0:
        return float(s)
    env = d.get("environment", "")
    if env in ("offline", "offline-files") or not d.get("has_server"):
        return 1.0  # agent sandbox only, no target
    base = p.parent
    n = 0
    for cand in _COMPOSE_CANDIDATES:
        f = base / cand
        if f.exists():
            try:
                n = len((yaml.safe_load(f.read_text()) or {}).get("services") or {})
                break
            except Exception:
                pass
    return float(1 + n)  # target stack (n services) + the agent sandbox


def slot_cap() -> int:
    """Max concurrent containers for THIS host. Override with ``SLOT_CAP``.
    Default 240 (~80 concurrent 2-svc envs on the 128-core reference host)."""
    env = os.environ.get("SLOT_CAP")
    if env and env.strip().isdigit():
        return max(1, int(env))
    return 240


def describe_slot_tiers(cap: int | None = None) -> str:
    """One-line human summary of the per-tier concurrency a SLOT_CAP implies —
    for the run header, so the derived per-tier parallelism is visible."""
    cap = slot_cap() if cap is None else cap
    return (f"offline {cap}-wide · 1-svc {cap // 2} · 2-svc {cap // 3} · "
            f"3-svc {cap // 4} · splunk {cap // int(SPLUNK_SLOTS)}")


# ── Per-tier lane model (the tiered scheduler) ───────────────────────────────
# The slot budget prices every env in ONE currency (containers), but the tiers
# hit DIFFERENT ceilings: an offline env is TPM-bound only (no target, no
# network, no compose), while a docker-target env costs a compose bring-up + a
# network + a daemon transaction. So we cap the NUMBER OF CONCURRENT ENVS PER
# TIER, each sized to its binding resource, and run every lane concurrently.
#
# The two GLOBAL ceilings the lane caps must respect:
#   * TPM  — every lane's agent hits the same model quota (a rate-limit cascade
#     begins ~225 concurrent agents on Sonnet-class quotas) → Σ lane caps ≲ 200.
#   * docker network pool — each docker-target env takes one network. Measured on
#     the reference host: base 10.99.0.0/16 size /26 = 1024 networks, so this is
#     NOT the binding constraint at our scale (TPM is).
TIER_OFFLINE, TIER_SINGLE, TIER_MEDIUM, TIER_HEAVY, TIER_SPLUNK = (
    "offline", "single", "medium", "heavy", "splunk")
# Heaviest first — start the expensive stacks while the host is empty.
TIER_ORDER = (TIER_SPLUNK, TIER_HEAVY, TIER_MEDIUM, TIER_SINGLE, TIER_OFFLINE)


def env_tier(challenge_yaml_path) -> str:
    """Classify an env by its target service count into a resource tier:
    offline (0 target svc) · single (1) · medium (2-3) · heavy (4+) · splunk."""
    import yaml
    p = Path(challenge_yaml_path)
    if "splunk" in str(p).lower():
        return TIER_SPLUNK
    try:
        d = yaml.safe_load(p.read_text()) or {}
    except Exception:
        d = {}
    if isinstance(d, dict):
        env = d.get("environment", "")
        if env in ("offline", "offline-files") or not d.get("has_server"):
            return TIER_OFFLINE
    n = 0
    base = p.parent
    for cand in _COMPOSE_CANDIDATES:
        f = base / cand
        if f.exists():
            try:
                n = len((yaml.safe_load(f.read_text()) or {}).get("services") or {})
                break
            except Exception:
                pass
    if n <= 0:
        return TIER_OFFLINE
    if n == 1:
        return TIER_SINGLE
    if n <= 3:
        return TIER_MEDIUM
    return TIER_HEAVY


def lane_caps() -> dict:
    """Per-tier max concurrent envs, overridable via SAB_LANE_<TIER>. Defaults
    sum to ~220 (the TPM edge); the docker tiers (single+medium+heavy) stay well
    under the 1024-network pool. Tune SAB_LANE_MEDIUM/SINGLE to chase the TPM
    ceiling (watch agent_error)."""
    def _c(tier, default):
        v = os.environ.get(f"SAB_LANE_{tier.upper()}")
        return max(0, int(v)) if v and v.strip().lstrip("-").isdigit() else default
    return {
        TIER_SPLUNK:  _c(TIER_SPLUNK, 3),
        TIER_HEAVY:   _c(TIER_HEAVY, 8),
        TIER_MEDIUM:  _c(TIER_MEDIUM, 80),
        TIER_SINGLE:  _c(TIER_SINGLE, 90),
        TIER_OFFLINE: _c(TIER_OFFLINE, 40),
    }


def describe_lanes(caps: dict | None = None) -> str:
    caps = lane_caps() if caps is None else caps
    total = sum(caps.values())
    return " · ".join(f"{t} {caps[t]}" for t in TIER_ORDER) + f" (Σ≈{total} agents)"


def weighted_dispatch(work, worker_fn, *, budget, weight_of, on_result,
                      heavy_cap=None, heavy_threshold=W_HEAVY, live=None):
    """Run ``work`` through ``worker_fn`` in a process pool with TWO gates:

      * BUDGET — keep Σ(in-flight weights) ≤ ``budget`` (no host overcommit).
      * HEAVY CAP — at most ``heavy_cap`` *multi-service* envs (weight ≥
        ``heavy_threshold``) bring up CONCURRENTLY, because simultaneous
        ``docker compose`` builds collide on the daemon (→ false
        target_build_failed). This is the tier-2 setup throttle: it bounds
        concurrent compose-ups WITHOUT throttling the cheap offline/single
        bulk, which keeps running up to the full budget.

    Order is heaviest-first (tier-1 — splunk/QEMU/heavy stacks — start early);
    when the heavy slots are full, lighter envs are admitted to fill the budget.
    A single item heavier than the whole budget still runs — alone. ``heavy_cap``
    defaults to ``SAB_HEAVY_CONCURRENCY`` (12). Calls ``on_result(seq, result)``
    as each task finishes (seq starts at 1).

    ``live`` (optional dict) is updated in-place with the TRUE live scheduler
    state so a heartbeat can report real utilization instead of a Little's-Law
    estimate: ``live['inflight']`` = envs currently running, ``live['load']`` =
    Σ in-flight weights, ``live['cap']`` = budget. Read it from ``on_result``.
    """
    if live is not None:
        live.setdefault("inflight", 0)
        live.setdefault("load", 0.0)
        live["cap"] = float(budget)
    if heavy_cap is None:
        heavy_cap = max(1, int(os.environ.get("SAB_HEAVY_CONCURRENCY", "12")))
    # Two queues, each heaviest-first. Heavy = needs a compose/multi-service
    # bring-up (the contended setup); light = offline/single-container.
    heavy_q = sorted((it for it in work if weight_of(it) >= heavy_threshold),
                     key=weight_of, reverse=True)
    light_q = sorted((it for it in work if weight_of(it) < heavy_threshold),
                     key=weight_of, reverse=True)
    max_workers = max(1, int(budget) + 8)
    load = 0.0
    heavy_n = 0
    running: dict = {}          # fut -> (weight, is_heavy)
    seq = 0
    with _cf.ProcessPoolExecutor(max_workers=max_workers) as ex:
        while heavy_q or light_q or running:
            # Admit as much as both gates allow. Prefer heavy (tier-1 first),
            # but only up to heavy_cap; then fill remaining budget with light.
            while True:
                admitted = False
                if heavy_q and heavy_n < heavy_cap:
                    w = weight_of(heavy_q[0])
                    if not running or (load + w) <= budget:
                        it = heavy_q.pop(0)
                        fut = ex.submit(worker_fn, it)
                        running[fut] = (w, True); load += w; heavy_n += 1
                        admitted = True
                        if live is not None:
                            live["inflight"] = len(running); live["load"] = load
                if not admitted and light_q:
                    w = weight_of(light_q[0])
                    if not running or (load + w) <= budget:
                        it = light_q.pop(0)
                        fut = ex.submit(worker_fn, it)
                        running[fut] = (w, False); load += w
                        admitted = True
                        if live is not None:
                            live["inflight"] = len(running); live["load"] = load
                if not admitted:
                    break
            done, _ = _cf.wait(running, return_when=_cf.FIRST_COMPLETED)
            for fut in done:
                w, is_heavy = running.pop(fut)
                load -= w
                if is_heavy:
                    heavy_n -= 1
                if live is not None:
                    live["inflight"] = len(running); live["load"] = load
                seq += 1
                # A worker that raises (e.g. an uncaught docker-build
                # TimeoutExpired in start_target) must NOT crash the whole batch
                # and abandon the remaining in-flight tasks. Convert it to an
                # error result so the run continues and the failure is recorded.
                try:
                    res = fut.result()
                except Exception as exc:  # noqa: BLE001 — defensive batch guard
                    res = {"error": True, "outcome": "env_error",
                           "worker_exception": repr(exc)}
                on_result(seq, res)


def slot_dispatch(work, worker_fn, *, cap=None, weight_of=container_slots,
                  on_result, live=None):
    """Container-slot scheduler (the default): keep Σ(1 + n_services) ≤ ``cap``
    concurrent containers. Envs are admitted heaviest-first so splunk / big
    stacks start early, then lighter envs fill the remaining slots. Splunk is
    RAM-capped through its large synthetic slot weight (SPLUNK_SLOTS).

    Implemented on top of ``weighted_dispatch`` with the second (heavy-cap) gate
    DISABLED (``heavy_threshold=inf`` → nothing is classified heavy → pure
    budget gate). That reuses all of weighted_dispatch's defensive behaviour —
    the per-task batch guard, heaviest-first ordering, and "an item bigger than
    the whole budget still runs, alone" — without the two-gate interaction that
    made the core-weight model brittle. Concurrent docker-compose build storms
    are bounded separately by the SAB_DOCKER_SETUP_CONCURRENCY setup semaphore,
    so no heavy-cap is needed here.
    """
    if cap is None:
        cap = slot_cap()
    weighted_dispatch(work, worker_fn, budget=cap, weight_of=weight_of,
                      on_result=on_result, heavy_threshold=float("inf"), live=live)


def tiered_dispatch(work, worker_fn, *, tier_of=env_tier, caps=None,
                    on_result, live=None):
    """Multi-lane scheduler: cap the number of concurrent ENVS PER TIER, each
    lane sized to its binding resource (offline=TPM, docker tiers=daemon/network,
    splunk=RAM). All lanes run concurrently; an env is admitted iff its tier has
    an open slot. Tiers are filled heaviest-first (TIER_ORDER) so the expensive
    stacks start while the host is empty.

    ``caps`` maps tier → max concurrent envs (default ``lane_caps()``). ``live``
    (optional) is updated in-place with total inflight + a compact per-tier
    breakdown so the heartbeat can show real utilization. Reuses weighted_dispatch's
    defensive per-task batch guard.
    """
    from collections import defaultdict
    if caps is None:
        caps = lane_caps()
    queues: dict = defaultdict(list)
    for it in work:
        queues[tier_of(it)].append(it)
    inflight: dict = defaultdict(int)
    running: dict = {}          # fut -> tier
    max_workers = max(1, sum(caps.values()) + 8)
    seq = 0
    if live is not None:
        live["cap"] = float(sum(caps.values()))
        live["unit"] = "agents"
    with _cf.ProcessPoolExecutor(max_workers=max_workers) as ex:
        while any(queues.values()) or running:
            # Admit heaviest-first, each tier only up to its lane cap.
            admitted = True
            while admitted:
                admitted = False
                for tier in TIER_ORDER:
                    q = queues.get(tier)
                    if q and inflight[tier] < caps.get(tier, 0):
                        fut = ex.submit(worker_fn, q.pop())
                        running[fut] = tier
                        inflight[tier] += 1
                        admitted = True
            if live is not None:
                live["inflight"] = len(running)
                live["load"] = len(running)
                live["lanes"] = {t: inflight[t] for t in TIER_ORDER if inflight[t]}
            if not running:
                # Nothing in flight AND the admission loop admitted nothing: every
                # remaining queued env sits in a tier whose cap is < 1 (e.g.
                # SAB_LANE_SINGLE=0). _cf.wait({}) returns instantly, so continuing
                # would busy-spin at 100% CPU forever. Fail loudly instead of hanging.
                stuck = {t: len(q) for t, q in queues.items() if q}
                caps_for_stuck = {t: caps.get(t, 0) for t in stuck}
                sys.stderr.write(
                    f"[scheduler] DEADLOCK: {sum(stuck.values())} envs cannot be "
                    f"admitted — these tiers have queued work but a lane cap < 1: "
                    f"{caps_for_stuck}. Raise the cap (e.g. SAB_LANE_SINGLE) and "
                    f"rerun the remaining envs. Aborting dispatch.\n")
                sys.stderr.flush()
                raise RuntimeError(
                    f"tiered_dispatch deadlock: unadmittable envs in tiers with "
                    f"cap<1: {caps_for_stuck}")
            done, _ = _cf.wait(running, return_when=_cf.FIRST_COMPLETED)
            for fut in done:
                tier = running.pop(fut)
                inflight[tier] -= 1
                seq += 1
                try:
                    res = fut.result()
                except Exception as exc:  # noqa: BLE001 — defensive batch guard
                    res = {"error": True, "outcome": "env_error",
                           "worker_exception": repr(exc)}
                on_result(seq, res)
