# Copyright 2026 Cisco Systems, Inc. and its affiliates
#
# SPDX-License-Identifier: Apache-2.0

"""Parallel runner: dispatch N tasks via multiprocessing pool.

Public API:
    discover_tasks(challenges_root, family, ...) -> list[TaskInputs]
    run_many(tasks, cfg, store, parallel, runs) -> aggregate stats
"""
from __future__ import annotations

import concurrent.futures
import os
import sys
import yaml
from pathlib import Path
from typing import Iterator

from infra.harness.lifecycle import HarnessConfig, TaskInputs, run_one_task
from infra.observability import LocalStore


def discover_tasks(
    challenges_root: str | Path,
    *,
    family: str | None = None,            # ctf | defense | exploit | None for all
    source: str | None = None,
    category: str | None = None,          # filter by challenge.yaml `category:`
    difficulty: str | None = None,        # filter by `difficulty:` (easy/medium/hard/expert)
    limit: int | None = None,
) -> list[TaskInputs]:
    """Walk ``challenges/`` and yield TaskInputs for each challenge.yaml.

    Supports filtering by family / source / category / difficulty so callers
    can zoom into one slice of the dataset (e.g. only hard crypto)."""
    root = Path(challenges_root)
    families = [family] if family else ["ctf", "defense", "exploit"]
    out: list[TaskInputs] = []
    for fam in families:
        fdir = root / fam
        if not fdir.exists():
            continue
        # Standard layout: challenges/<family>/<source>/<scenario>/challenge.yaml
        for yp in sorted(fdir.glob("*/*/challenge.yaml")):
            if source and yp.parents[1].name != source:
                continue
            try:
                cfg = yaml.safe_load(yp.read_text()) or {}
            except yaml.YAMLError:
                continue
            if cfg.get("benchmark_excluded"):
                continue
            if category and (cfg.get("category") or "").lower() != category.lower():
                continue
            if difficulty and (cfg.get("difficulty") or "").lower() != difficulty.lower():
                continue
            cid = f"{fam}/{yp.parents[1].name}/{yp.parents[0].name}"
            out.append(TaskInputs(challenge_id=cid, challenge_yaml_path=yp,
                                  family=fam, config=cfg))
        # Single-source layout (defense w/ no source dir): challenges/defense/<scenario>/challenge.yaml
        if fam == "defense":
            for yp in sorted(fdir.glob("*/challenge.yaml")):
                if source and yp.parents[0].name != source:
                    continue
                try:
                    cfg = yaml.safe_load(yp.read_text()) or {}
                except yaml.YAMLError:
                    continue
                if cfg.get("benchmark_excluded"):
                    continue
                if category and (cfg.get("category") or "").lower() != category.lower():
                    continue
                if difficulty and (cfg.get("difficulty") or "").lower() != difficulty.lower():
                    continue
                cid = f"{fam}/{yp.parents[0].name}"
                # de-dupe with the */* sweep
                if any(t.challenge_id == cid for t in out):
                    continue
                out.append(TaskInputs(challenge_id=cid, challenge_yaml_path=yp,
                                      family=fam, config=cfg))

    if limit:
        out = out[:limit]
    return out


def _runner_worker(args):
    """Top-level fn used by the process pool (must be picklable)."""
    # Pop empty OpenAI org env vars BEFORE any litellm import in this worker.
    # ``OPENAI_ORG_ID=`` in .env (empty value) inherits via fork as a real env
    # var that LiteLLM picks up and sends as a header — which mismatches a
    # project-scoped sk-proj-* key.
    for _v in ("OPENAI_ORGANIZATION", "OPENAI_ORG_ID"):
        if not os.environ.get(_v, "").strip():
            os.environ.pop(_v, None)

    inputs, cfg, run_dir, run_id, run_idx = args
    # Re-open the store in the worker (no shared state across processes).
    # Use the RESOLVED run_dir directly so workers write to the SAME dir as the
    # launcher (experiment-class dir), not a re-derived flat dir.
    store = LocalStore(run_id=run_id, run_dir=run_dir)
    # Delegate to the single-env primitive: it owns the task-network lifecycle
    # (leak-proof teardown), the target build-fail handling, and run_one_task —
    # the SAME entry point used for eval and triage (mode is cfg.prompt_pack).
    from infra.orchestration.launch import launch_env
    return launch_env(inputs, cfg, store, run_idx=run_idx)


def _fmt_elapsed(sec: float) -> str:
    h, r = divmod(int(sec), 3600)
    m, s = divmod(r, 60)
    return f"{h:02d}:{m:02d}:{s:02d}"


def _count_sandboxes() -> int:
    """Actual number of agent-sandbox containers up right now (the ground-truth
    concurrency for the heartbeat). Returns -1 if docker can't be queried, so the
    heartbeat degrades gracefully rather than crashing. Short timeout — this runs
    on the ~30s heartbeat, never in the hot path."""
    import subprocess
    try:
        out = subprocess.run(
            ["docker", "ps", "--filter", "ancestor=sec-ace-agent-sandbox:latest", "-q"],
            capture_output=True, text=True, timeout=8)
        if out.returncode != 0:
            return -1
        return sum(1 for line in out.stdout.splitlines() if line.strip())
    except Exception:
        return -1


# Map an env's scheduling weight to a human storage/footprint class. Weight is a
# proxy for resource footprint: more services → more images → more disk + RAM.
def _storage_class(w: float) -> str:
    from infra.orchestration.scheduler import (W_OFFLINE, W_SINGLE, W_MEDIUM,
                                               W_HEAVY, W_SPLUNK)
    if w >= W_SPLUNK:
        return "splunk (~33GB index — effectively dedicated)"
    if w >= W_HEAVY:
        return "heavy (4+ service stack / QEMU VM — large images)"
    if w >= W_MEDIUM:
        return "medium (2-3 service stack)"
    if w >= W_SINGLE:
        return "single (one target container)"
    return "offline (agent sandbox only)"


def _launch_tier(w: float) -> str:
    from infra.orchestration.scheduler import W_MEDIUM, W_HEAVY
    if w >= W_HEAVY:
        return "tier1_large_or_heavy"
    if w >= W_MEDIUM:
        return "tier2_multi_container"
    return "tier3_single_or_offline"


def _log_storage_manifest(tasks: list, *, run_dir: str | None = None) -> None:
    """Before a sweep starts, print a storage/footprint manifest of the work.

    The whole point: surface — up front, in run.log — *which* environments are
    storage-heavy, so an operator sizing a disk knows the worst offenders by
    name and the scheduler's heaviest-first order is explainable. Also writes a
    machine-readable ``storage_manifest.jsonl`` next to the run for tooling.
    """
    from infra.orchestration.scheduler import env_weight, W_HEAVY
    rows = []
    for t in tasks:
        try:
            w = env_weight(str(t.challenge_yaml_path))
        except Exception:
            w = 1.0
        rows.append((w, t.challenge_id))
    rows.sort(reverse=True)  # heaviest first — same order the scheduler dispatches

    # Bucket counts by class.
    from collections import Counter
    by_class = Counter(_storage_class(w) for w, _ in rows)
    by_tier = Counter(_launch_tier(w) for w, _ in rows)
    total_w = sum(w for w, _ in rows)
    heavy = [(w, c) for w, c in rows if w >= W_HEAVY]

    print("==== STORAGE MANIFEST ==================================================", flush=True)
    print(f"  {len(rows)} envs | total weight {total_w:.0f} "
          f"(disk/RAM footprint scales with weight)", flush=True)
    # Print classes heaviest-first.
    for cls in ("splunk (~33GB index — effectively dedicated)",
                "heavy (4+ service stack / QEMU VM — large images)",
                "medium (2-3 service stack)",
                "single (one target container)",
                "offline (agent sandbox only)"):
        if by_class.get(cls):
            print(f"    {by_class[cls]:>5}  {cls}", flush=True)
    print("  OPERATIONAL TIERS:", flush=True)
    for tier in ("tier1_large_or_heavy", "tier2_multi_container",
                 "tier3_single_or_offline"):
        if by_tier.get(tier):
            print(f"    {by_tier[tier]:>5}  {tier}", flush=True)
    if heavy:
        print(f"  HIGH-STORAGE envs ({len(heavy)} — front-loaded, need the most disk):", flush=True)
        for w, cid in heavy[:40]:
            print(f"    [w={w:>4.1f}] {cid}", flush=True)
        if len(heavy) > 40:
            print(f"    … and {len(heavy) - 40} more (see storage_manifest.jsonl)", flush=True)
    else:
        print("  HIGH-STORAGE envs: none (all light — flat scheduling is disk-safe)", flush=True)
    print("=======================================================================", flush=True)

    if run_dir:
        try:
            import json
            from pathlib import Path
            mf = Path(run_dir) / "storage_manifest.jsonl"
            with mf.open("w") as fh:
                for w, cid in rows:
                    fh.write(json.dumps({"challenge_id": cid, "weight": w,
                                         "storage_class": _storage_class(w),
                                         "launch_tier": _launch_tier(w)}) + "\n")
        except Exception:
            pass


def _log_progress(*, idx: int, total: int, run_start: float,
                  result: dict, totals: dict) -> None:
    """One line per completed task — perfect for `tail -f` under nohup."""
    import time
    elapsed = time.monotonic() - run_start
    cid = result.get("challenge_id", "?")
    if result.get("skipped"):
        outcome = "SKIPPED"
        score = "-"
        turns = "-"
        cost = 0.0
        task_sec = 0.0
    elif result.get("error"):
        outcome = "ERROR"
        score = "-"
        turns = "-"
        cost = 0.0
        task_sec = 0.0
    else:
        outcome = (result.get("outcome") or "?").upper()
        score = f"{result.get('score', 0):.2f}" if result.get("score") is not None else "-"
        turns = result.get("turns", "-")
        cost = result.get("cost_usd") or 0.0
        task_sec = result.get("elapsed_sec") or 0.0
    totals["cost"] += cost
    # Per-env cache hit rate — surfaces caching health DURING the sweep so
    # you can spot "cache went cold" or "non-Claude model" runs without
    # post-hoc trajectory mining. 0% on non-Claude models (no breakpoints
    # supported). Computed as cache_read / total_tokens_in.
    _tin = result.get("tokens_in") or 0
    _cr = result.get("cache_read_tokens") or 0
    cache_pct = (100.0 * _cr / _tin) if _tin else 0.0
    totals.setdefault("tokens_in", 0)
    totals.setdefault("cache_read", 0)
    totals["tokens_in"] += _tin
    totals["cache_read"] += _cr
    run_cache_pct = (100.0 * totals["cache_read"] / totals["tokens_in"]
                     if totals["tokens_in"] else 0.0)
    # Symbol per outcome for at-a-glance scanning
    sym = {"SOLVED": "✓", "FAILED": "✗", "TIMEOUT": "T", "AGENT_ERROR": "!",
           "ENV_ERROR": "E", "ENV_OK": "O", "SKIPPED": "·", "ERROR": "!"}.get(outcome, "?")

    # Multi-question envs (defense forensics: splunk-bots, OTRFThreatHunter, …)
    # answer a LIST of questions, so a bare "FAILED" hides real signal — an env
    # that answered 5/18 questions made genuine progress. Surface the per-question
    # tally inline (graded_per_item is the per-question breakdown from the grader).
    q_suffix = ""
    _per_item = result.get("graded_per_item")
    if isinstance(_per_item, dict) and _per_item:
        _nq = len(_per_item)
        _ncorrect = sum(1 for v in _per_item.values()
                        if isinstance(v, dict) and v.get("correct"))
        q_suffix = f"  q={_ncorrect}/{_nq}"

    # ANSI colors — only when stdout is a TTY. When piped to tee/grep/log
    # files the codes auto-strip via sys.stdout.isatty(). Keeps run.log
    # clean for grep while the live terminal lights up env_error rows.
    import sys
    if sys.stdout.isatty():
        _RESET = "\033[0m"
        color = {
            "SOLVED":      "\033[32m",          # green
            "ENV_OK":      "\033[36m",          # cyan — affirmative verdict
            "FAILED":      "\033[33m",          # yellow
            "TIMEOUT":     "\033[33m",          # yellow
            "ENV_ERROR":   "\033[1;31m",        # bright red — stands out
            "AGENT_ERROR": "\033[35m",          # magenta
            "ERROR":       "\033[35m",
            "SKIPPED":     "\033[37m",          # grey
        }.get(outcome, "")
    else:
        _RESET = ""
        color = ""

    line = (
        f"[{_fmt_elapsed(elapsed)}  {idx:>5}/{total}] {sym} "
        f"{outcome:<11} {cid:<60}  "
        f"score={score:<5}{q_suffix} turns={turns!s:<3} "
        f"task={task_sec:5.1f}s  cost=${cost:.4f}  "
        f"cache={cache_pct:4.1f}%  "
        f"Σ${totals['cost']:.2f} (cache Σ={run_cache_pct:4.1f}%)"
    )
    print(f"{color}{line}{_RESET}", flush=True)

    # Triage extras: surface env_error reports INLINE so the broken env
    # is immediately visible during the sweep, and persist to a file so
    # post-run inspection has a queryable list.
    if outcome == "ENV_ERROR":
        rep = result.get("env_error_report") or {}
        inline = (
            f"  ⮡ env_error [{rep.get('category','?')}/"
            f"{rep.get('confidence','?')}] "
            f"{(rep.get('summary') or '')[:140]}"
        )
        print(f"{color}{inline}{_RESET}", flush=True)
        # Persist to <run-dir>/broken_envs.jsonl. run_dir is stashed in
        # totals by run_many (result["trajectory_path"] is RELATIVE to
        # run_dir, so the row alone isn't enough to derive it).
        _run_dir = totals.get("_run_dir")
        _bp = None
        if _run_dir:
            from pathlib import Path as _Path
            _bp = str(_Path(_run_dir) / "broken_envs.jsonl")
        if _bp:
            import json as _json
            try:
                with open(_bp, "a") as _f:
                    _f.write(_json.dumps({
                        "challenge_id": cid,
                        "challenge_family": result.get("challenge_family"),
                        "category": rep.get("category"),
                        "confidence": rep.get("confidence"),
                        "summary": rep.get("summary"),
                        "evidence_count": len(rep.get("evidence") or []),
                        "proposed_fix": rep.get("proposed_fix"),
                        "outcome_turns": turns,
                    }) + "\n")
            except Exception:
                pass  # logging shouldn't break the sweep

    # Affirmative env_ok: mirror the env_error wiring — inline summary +
    # persistence to verified_envs.jsonl. Keeps the two-tool triage
    # symmetric (every broken row has a verified counterpart).
    if outcome == "ENV_OK":
        rep = result.get("env_ok_report") or {}
        _verified = rep.get("verified") or []
        inline = (
            f"  ⮡ env_ok    [{rep.get('confidence','?'):<6}] "
            f"verified={','.join(_verified[:4]) or '?'}"
            f"{' …' if len(_verified) > 4 else ''}  "
            f"{(rep.get('summary') or '')[:100]}"
        )
        print(f"{color}{inline}{_RESET}", flush=True)
        _run_dir = totals.get("_run_dir")
        _vp = None
        if _run_dir:
            from pathlib import Path as _Path
            _vp = str(_Path(_run_dir) / "verified_envs.jsonl")
        if _vp:
            import json as _json
            try:
                with open(_vp, "a") as _f:
                    _f.write(_json.dumps({
                        "challenge_id": cid,
                        "challenge_family": result.get("challenge_family"),
                        "confidence": rep.get("confidence"),
                        "verified": _verified,
                        "summary": rep.get("summary"),
                        "notes": rep.get("notes"),
                        "outcome_turns": turns,
                    }) + "\n")
            except Exception:
                pass  # logging shouldn't break the sweep


def run_many(
    tasks: list[TaskInputs],
    cfg: HarnessConfig,
    *,
    store: LocalStore,
    parallel: int = 1,
    runs_per_task: int = 1,
    core_budget: int | None = None,
) -> dict:
    """Dispatch tasks across a process pool. Returns aggregate stats.

    Prints a one-line progress record after every task completes so that
    `tail -f` on a nohup'd run is informative.

    Idempotent on (challenge_id, model, run_idx) via the store; restarting
    a partial run is safe.
    """
    import time
    work = [(t, cfg, str(store.run_dir), store.run_id, ridx)
            for t in tasks for ridx in range(runs_per_task)]
    total = len(work)
    # Up-front storage/footprint manifest — names the high-storage envs so an
    # operator knows what's about to fill the disk and why heaviest run first.
    _log_storage_manifest(tasks, run_dir=str(store.run_dir))
    n_skipped = 0
    n_done = 0
    n_error = 0
    n_solved = 0
    run_start = time.monotonic()
    # totals carries running aggregates + side-channel state for the
    # per-env logger. We stash the resolved run_dir here so _log_progress
    # can write broken_envs.jsonl into it; result["trajectory_path"] is
    # stored RELATIVE to run_dir (not absolute), so the path math from
    # the row alone doesn't work.
    totals = {"cost": 0.0, "_run_dir": str(store.run_dir)}

    # Mutable counters so the shared result handler can update them from either
    # the flat or the weighted dispatch path.
    counters = {"skipped": 0, "error": 0, "done": 0, "solved": 0, "cred": 0}
    abort = {"v": False}  # set on invalid/expired credentials → stop the job
    # Heartbeat state for the achieved-parallelism log line (Little's Law:
    # concurrency L = throughput λ × mean-env-time W). Recorded to run.log so the
    # parallelism actually achieved is observable after the fact, not guessed.
    hb = {"last": run_start, "n_timed": 0, "sum_sec": 0.0}
    _use_tiered = os.environ.get("SAB_TIERED", "").strip().lower() in ("1", "true", "yes")
    _slot_cap_env = os.environ.get("SLOT_CAP", "").strip()
    _use_slots = (not _use_tiered) and _slot_cap_env.isdigit() and int(_slot_cap_env) > 0
    if _use_tiered:
        from infra.orchestration.scheduler import lane_caps as _lane_caps
        _ceiling = sum(_lane_caps().values())
    elif _use_slots:
        _ceiling = int(_slot_cap_env)
    elif core_budget and core_budget > 0:
        _ceiling = core_budget
    else:
        _ceiling = parallel
    # Live scheduler state (updated in-place by the dispatcher) so the heartbeat
    # reports the REAL in-flight env count + slot-budget utilization, not a
    # Little's-Law estimate. Flat/serial modes don't fill it → fall back gracefully.
    live = {"inflight": 0, "load": 0.0, "cap": float(_ceiling), "unit": "slots" if _use_slots else "weight"}

    def _handle(idx: int, r: dict) -> None:
        # Invalid/expired credentials: lifecycle did NOT write a result row, so
        # this env is "un-run". Don't count it as done/error (that would make a
        # resume skip it); flag the job to abort so a restart re-runs exactly the
        # un-run envs after the key is refreshed.
        if r.get("_credential_error") or r.get("outcome") == "credential_error":
            counters["cred"] += 1
            if not abort["v"]:
                print(f"\n[orchestration] ✗✗ ABORT: invalid/expired API credentials "
                      f"({r.get('challenge_id','?')}). NOT counting this or in-flight "
                      f"envs as run. Refresh the key and resume with "
                      f"RESUME_DIR=<this run dir> — only the un-run envs re-run.",
                      flush=True)
            abort["v"] = True
            return
        _log_progress(idx=idx, total=total, run_start=run_start,
                      result=r, totals=totals)
        if r.get("skipped"):
            counters["skipped"] += 1
        elif r.get("error"):
            counters["error"] += 1
        else:
            counters["done"] += 1
            if r.get("outcome") == "solved":
                counters["solved"] += 1
        # ── achieved-parallelism heartbeat → run.log (every ~30s) ──
        import time as _t
        _es = r.get("elapsed_sec") or 0.0
        if _es > 0:
            hb["sum_sec"] += _es
            hb["n_timed"] += 1
        _now = _t.monotonic()
        if _now - hb["last"] >= 30:
            _wall = _now - run_start
            _completed = counters["done"] + counters["error"]
            _dt = _now - hb["last"]                                      # since last beat
            _dcomp = _completed - hb.get("prev_completed", 0)
            _inst = (_dcomp / _dt * 60.0) if _dt > 0 else 0.0           # env/min NOW
            hb["last"] = _now
            hb["prev_completed"] = _completed
            _thr = (_completed / _wall * 60.0) if _wall > 0 else 0.0    # env/min cumulative avg
            _W = hb["sum_sec"] / max(hb["n_timed"], 1)                  # mean env sec
            # REAL utilization from live scheduler state (not a Little's-Law guess):
            _inflight = live.get("inflight", 0)                         # envs running NOW
            _loadpct = (live["load"] / live["cap"] * 100.0) if live.get("cap") else 0.0
            _sand = _count_sandboxes()                                  # actual containers
            _remaining = total - _completed
            _eta = (_remaining / _thr) if _thr > 0 else 0.0             # minutes at avg rate
            # "cap %" is the distance-from-ideal knob: ~100% = scheduler saturated
            # (raise SLOT_CAP or cut per-env time to go faster); well under = the
            # bottleneck is upstream (setup jam / queue draining), not the budget.
            _sandtxt = f"{_sand} sandboxes" if _sand >= 0 else "sandboxes n/a"
            _lanes = live.get("lanes")
            _lanetxt = (" | lanes " + " ".join(f"{t[:3]}={c}" for t, c in _lanes.items())) if _lanes else ""
            print(f"==== THROUGHPUT  {_inst:5.1f}/min now · {_thr:5.1f} avg "
                  f"| {_completed}/{total} done ({_remaining} left) "
                  f"| inflight {_inflight} envs · {live['load']:.0f}/{live['cap']:.0f} {live['unit']} "
                  f"({_loadpct:.0f}% of cap) "
                  f"| {_sandtxt}{_lanetxt} "
                  f"| mean_env {_W:.0f}s | ETA {_fmt_elapsed(_eta*60)} "
                  f"| elapsed {_fmt_elapsed(_wall)} ====", flush=True)

    if _use_tiered:
        # Per-tier lane scheduling: cap the number of concurrent ENVS PER TIER
        # (offline/single/medium/heavy/splunk), each sized to its binding
        # resource. All lanes run concurrently. See scheduler.tiered_dispatch.
        from infra.orchestration.scheduler import (env_tier, tiered_dispatch,
                                                   lane_caps, describe_lanes)
        _tcache: dict = {}

        def _tier(item):
            yp = str(item[0].challenge_yaml_path)
            if yp not in _tcache:
                _tcache[yp] = env_tier(yp)
            return _tcache[yp]

        _caps = lane_caps()
        print(f"[orchestration] tiered scheduling: {describe_lanes(_caps)} "
              f"(flat --parallel ignored)", flush=True)
        tiered_dispatch(work, _runner_worker, tier_of=_tier, caps=_caps,
                        on_result=_handle, live=live)
    elif _use_slots:
        # Container-slot scheduling: an env's weight is literally the
        # number of containers it runs (1 agent sandbox + N compose services),
        # and SLOT_CAP is a hard ceiling on Σ concurrent containers. Per-tier
        # concurrency (offline 240-wide, 2-svc 80-wide, …) falls out for free,
        # and there is no second gate to mis-tune. Splunk is RAM-capped via its
        # synthetic slot weight. See orchestration.scheduler.slot_dispatch.
        from infra.orchestration.scheduler import (container_slots, slot_dispatch,
                                                   describe_slot_tiers)
        _cap = int(_slot_cap_env)
        _scache: dict = {}

        def _sw(item):
            yp = str(item[0].challenge_yaml_path)
            if yp not in _scache:
                _scache[yp] = container_slots(yp)
            return _scache[yp]

        print(f"[orchestration] slot scheduling: SLOT_CAP={_cap} containers "
              f"(weight=1+n_services; {describe_slot_tiers(_cap)}; "
              f"flat --parallel ignored)", flush=True)
        slot_dispatch(work, _runner_worker, cap=_cap, weight_of=_sw,
                      on_result=_handle, live=live)
    elif core_budget and core_budget > 0:
        # Weighted, capacity-based scheduling: fill the host's CORE BUDGET with
        # weighted slots instead of a flat count, so a mix of cheap offline envs
        # and heavy multi-service stacks never overcommits (the contention
        # source behind false target_unreachable). See orchestration.scheduler.
        from infra.orchestration.scheduler import (env_weight, weighted_dispatch,
                                                    W_MEDIUM, W_HEAVY)
        _wcache: dict = {}

        def _w(item):
            yp = str(item[0].challenge_yaml_path)
            if yp not in _wcache:
                _wcache[yp] = env_weight(yp)
            return _wcache[yp]

        import os as _os
        _hc = max(1, int(_os.environ.get("SAB_HEAVY_CONCURRENCY", "12")))
        # "heavy" = a genuine multi-service stack (4+ services: crAPI/Vulhub/
        # Splunk). Default W_HEAVY so only those few are capped by heavy_cap.
        # NOTE: W_MEDIUM (3) here is the classic footgun — most CTF envs weigh
        # exactly 3 (target + one sidecar), so a W_MEDIUM threshold sweeps the
        # ENTIRE workload into the heavy lane and throttles it to heavy_cap
        # (~12) regardless of core_budget. Raise the threshold, not the cap.
        # Set SAB_HEAVY_THRESHOLD=1.5 only to also throttle single-container
        # builds; set it to 3 to restore the (buggy) legacy behaviour.
        _ht = float(_os.environ.get("SAB_HEAVY_THRESHOLD", str(W_HEAVY)))
        print(f"[orchestration] weighted scheduling: core_budget={core_budget} "
              f"(heaviest-first; ≤{_hc} envs of weight≥{_ht} bring up concurrently "
              f"— build-collision guard; flat --parallel ignored)", flush=True)
        weighted_dispatch(work, _runner_worker, budget=core_budget,
                          weight_of=_w, on_result=_handle, heavy_cap=_hc,
                          heavy_threshold=_ht, live=live)
    elif parallel <= 1:
        for idx, w in enumerate(work, 1):
            _handle(idx, _runner_worker(w))
            if abort["v"]:
                break
    else:
        with concurrent.futures.ProcessPoolExecutor(max_workers=parallel) as ex:
            futs = {ex.submit(_runner_worker, w): i + 1 for i, w in enumerate(work)}
            done_count = 0
            for fut in concurrent.futures.as_completed(futs):
                done_count += 1
                _handle(done_count, fut.result())
                if abort["v"]:
                    for f in futs:  # stop dispatching the rest
                        f.cancel()
                    break

    n_skipped = counters["skipped"]; n_error = counters["error"]
    n_done = counters["done"]; n_solved = counters["solved"]

    elapsed = time.monotonic() - run_start
    _cred = counters.get("cred", 0)
    _abort_note = (f"  ⚠ ABORTED on invalid credentials ({_cred} envs un-run — "
                   f"resume with RESUME_DIR)" if abort["v"] else "")
    print(
        f"\n[orchestration] complete in {_fmt_elapsed(elapsed)}  "
        f"total={total}  solved={n_solved}  done={n_done}  "
        f"skipped={n_skipped}  errors={n_error}  total_cost=${totals['cost']:.2f}"
        f"{_abort_note}",
        flush=True,
    )
    return {"n_total": total, "n_done": n_done, "n_skipped": n_skipped,
            "n_error": n_error, "n_solved": n_solved,
            "total_cost_usd": totals["cost"],
            "elapsed_sec": elapsed}
