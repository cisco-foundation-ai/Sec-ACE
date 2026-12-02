# Copyright 2026 Cisco Systems, Inc. and its affiliates
#
# SPDX-License-Identifier: Apache-2.0

"""Command-line entry point for Phase-2 orchestration.

Resource caps (turn_cap / minutes_cap / submit_attempts_cap) are
benchmark constants — see infra/harness/lifecycle.py BENCHMARK_* —
and not exposed via CLI. Override only by constructing HarnessConfig
in Python for non-canonical research runs.

Usage::

    python -m infra.orchestration.cli run \\
        --model gpt-5.4-mini \\
        --challenges ./challenges \\
        --family ctf \\
        --source 1337UP \\
        --parallel 4 \\
        --runs 1 \\
        --output ./results \\
        --limit 5
"""
from __future__ import annotations

import argparse
import os
import sys
from datetime import datetime, timezone
from pathlib import Path

from infra.harness.lifecycle import HarnessConfig
from infra.observability import LocalStore, aggregate
from .runner import discover_tasks, run_many


def _utc_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser("infra.orchestration")
    sub = ap.add_subparsers(dest="cmd", required=True)

    r = sub.add_parser("run", help="run an eval over a set of challenges")
    r.add_argument("--model", required=True)
    r.add_argument("--challenges", required=True, help="path to challenges/ root")
    r.add_argument("--family", default=None, choices=[None, "ctf", "defense", "exploit"])
    r.add_argument("--source", default=None, help="filter to one CTF source")
    r.add_argument("--category", default=None,
                   help="filter by challenge.yaml category (crypto, web, pwn, rev, forensic, misc, osint, ...)")
    r.add_argument("--difficulty", default=None, choices=[None, "easy", "medium", "hard", "expert"],
                   help="filter by difficulty")
    r.add_argument("--scenario", default=None,
                   help="run ONE specific env by its full challenge_id "
                        "(e.g. ctf/BSidesSF/BSidesSF-2023-crypto-codebook). "
                        "Use this to re-eval a single env after fixing it.")
    r.add_argument("--scenarios-from", default=None,
                   help="run a SET of envs from a jsonl file (each line has "
                        "{\"challenge_id\": \"...\"}). Used to re-eval only "
                        "envs we fixed after an env-correctness pass — avoids "
                        "re-running the whole 4500-env sweep.")
    r.add_argument("--parallel", type=int, default=1)
    r.add_argument("--slot-cap", type=int, default=None,
                   help="container-slot scheduling (recommended): cap Σ "
                        "concurrent CONTAINERS at this many, where each env "
                        "costs 1 (agent sandbox) + N compose services. Per-tier "
                        "concurrency (offline cap-wide, 2-svc cap//3, …) is "
                        "derived; splunk is RAM-capped. Overrides --core-budget "
                        "and --parallel when set.")
    r.add_argument("--core-budget", type=int, default=None,
                   help="LEGACY weighted slot scheduling: fill this many CPU "
                        "'slots' with weighted envs (offline≈1, multi-service≈3-5, "
                        "splunk≈16) instead of a flat --parallel count. Prevents "
                        "heavy envs from overcommitting the host. Prefer "
                        "--slot-cap; overrides --parallel when set.")
    r.add_argument("--runs", type=int, default=1, help="runs per challenge (run_idx 0..N-1)")
    r.add_argument("--output", default="./results")
    r.add_argument("--run-id", default=None)
    r.add_argument("--run-dir", default=None,
                   help="explicit results dir (overrides output/run-id/experiment-class "
                        "layout). The launcher (run_eval.sh) sets this so the log, "
                        "results.jsonl, trajectories + metadata all live in one folder.")
    # NOTE: turn_cap / minutes_cap / submit_attempts_cap are benchmark
    # constants (see infra/harness/lifecycle.py:BENCHMARK_*). Not exposed
    # at the CLI to prevent inadvertent unfair tuning. Use the Python
    # API (HarnessConfig) if you need different values for non-canonical
    # research / ablation runs — label such results "non-canonical".
    r.add_argument("--context-window", type=int, default=128_000)
    r.add_argument("--limit", type=int, default=None)
    r.add_argument("--sample", type=int, default=None,
                   help="randomly sample N envs (seeded) from the filtered set — a "
                        "representative subset spread across the dataset, unlike "
                        "--limit which takes the first N by sort order.")
    r.add_argument("--sample-seed", type=int, default=1337)
    r.add_argument("--prompt-pack", default=None, choices=[None],
                   help="Optional prompt-pack overlay."
                        "tool + a teaching block for env-correctness sweeps. None = canonical.")

    s = sub.add_parser("summarize", help="aggregate a finished run's results.jsonl")
    s.add_argument("--run-dir", required=True, help="path to results/<run_id>/")
    return ap


def main(argv: list[str] | None = None) -> int:
    args = _build_parser().parse_args(argv)

    if args.cmd == "summarize":
        results_path = Path(args.run_dir) / "results.jsonl"
        stats = aggregate(results_path)
        import json
        print(json.dumps(stats, indent=2))
        return 0

    # cmd == run
    # Self-heal from prior crashed runs: drop any orphan task networks
    # whose owning process is gone. Idempotent + cheap.
    try:
        from infra.sandbox.network import cleanup_orphans
        n = cleanup_orphans()
        if n:
            print(f"[startup] reclaimed {n} orphan task networks", file=sys.stderr)
    except Exception:
        pass

    tasks = discover_tasks(args.challenges, family=args.family, source=args.source,
                           category=args.category, difficulty=args.difficulty,
                           limit=args.limit)
    # Single-scenario filter (post-discovery — keep dataset loader simple)
    if args.scenario:
        tasks = [t for t in tasks if t.challenge_id == args.scenario]
        if not tasks:
            print(f"[orchestration] --scenario {args.scenario} did not match any env",
                  file=sys.stderr)
            return 2
    # Scenarios-from filter: read a jsonl ({"challenge_id": ...}) and keep only those
    if args.scenarios_from:
        import json
        wanted = set()
        for ln in open(args.scenarios_from):
            ln = ln.strip()
            if not ln: continue
            wanted.add(json.loads(ln)["challenge_id"])
        tasks = [t for t in tasks if t.challenge_id in wanted]
        if not tasks:
            print(f"[orchestration] --scenarios-from {args.scenarios_from} matched no envs",
                  file=sys.stderr)
            return 2
        print(f"[orchestration] --scenarios-from filter: kept {len(tasks)}/{len(wanted)} envs",
              file=sys.stderr)
    if not tasks:
        print("(no tasks discovered)", file=sys.stderr)
        return 2

    # Representative random subset (seeded) — spreads across families/sources/
    # difficulty, unlike --limit (first N by sort). Used for cost-bounded probes.
    if args.sample and len(tasks) > args.sample:
        import random
        random.seed(args.sample_seed)
        tasks = sorted(random.sample(tasks, args.sample), key=lambda t: t.challenge_id)
        print(f"[orchestration] sampled {len(tasks)} envs (seed={args.sample_seed})",
              file=sys.stderr)

    # Cap overrides — ONLY for non-canonical test runs. The canonical
    # benchmark uses BENCHMARK_TURN_CAP/MINUTES_CAP/SUBMIT_ATTEMPTS_CAP
    # from HarnessConfig defaults. When TEST_* env vars are set, results
    # are explicitly non-leaderboard-comparable; the launcher logs a
    # warning to make this visible.
    import os as _os
    _o_turn = _os.environ.get("TEST_TURN_CAP")
    _o_mins = _os.environ.get("TEST_MINUTES_CAP")
    _o_sub  = _os.environ.get("TEST_SUBMIT_CAP")
    kwargs: dict = {"model": args.model, "context_window": args.context_window}
    if getattr(args, "prompt_pack", None):
        kwargs["prompt_pack"] = args.prompt_pack
    if _o_turn or _o_mins or _o_sub:
        if _o_turn: kwargs["turn_cap"] = int(_o_turn)
        if _o_mins: kwargs["minutes_cap"] = int(_o_mins)
        if _o_sub:  kwargs["submit_attempts_cap"] = int(_o_sub)
        print(f"[NON-CANONICAL] caps overridden: turn={kwargs.get('turn_cap','default')} "
              f"min={kwargs.get('minutes_cap','default')} "
              f"sub={kwargs.get('submit_attempts_cap','default')}",
              file=sys.stderr)
    cfg = HarnessConfig(**kwargs)

    # Experiment-class layout: when EXPERIMENT_CLASS is set, write to
    # results/<class>/<UTC-ts>__<model>__<git-sha>/ so re-runs never
    # overwrite. Otherwise fall back to the flat results/<run_id>/.
    experiment_class = _os.environ.get("EXPERIMENT_CLASS") or None
    run_id = args.run_id or f"run-{_utc_iso()}-{args.model.replace('/', '_')}"
    # --run-dir (set by run_eval.sh) is authoritative: log + results + metadata
    # all land in that one folder. Else fall back to the experiment-class /
    # flat layout. Workers inherit store.run_dir either way (see runner.py).
    store = LocalStore(run_id=run_id, root=args.output,
                       experiment_class=experiment_class, model=args.model,
                       run_dir=args.run_dir)
    # The CLI value of run_id may have been replaced by the class slug.
    run_id = store.run_id
    # Model provenance: which API/provider actually served this model. The
    # SAME model can be reached via different providers (e.g. Claude via
    # Anthropic-direct vs Bedrock vs Vertex), which is a distinct data point —
    # so we record it for the leaderboard's "source" column.
    try:
        from infra.models import get_model_spec
        _spec = get_model_spec(args.model)
        _provider, _access = _spec.provider, _spec.access
    except Exception:
        _provider, _access = "unknown", "api"

    from infra.harness.lifecycle import (
        BENCHMARK_TURN_CAP, BENCHMARK_MINUTES_CAP, BENCHMARK_SUBMIT_ATTEMPTS_CAP,
    )
    from infra.harness.lifecycle import BENCHMARK_SUITE, BENCHMARK_VERSION
    store.write_metadata({
        "model": args.model,
        "provider": _provider,          # openai | anthropic | bedrock | vertex_ai | vllm | …
        "access": _access,              # api | local
        "suite": BENCHMARK_SUITE,
        "benchmark_version": BENCHMARK_VERSION,
        # The execution protocol/agent these scores were produced under. Names
        # the scope: this ReAct agent (bash/file tools, single answer submission)
        # evaluates the 3 categories ctf/defense/exploit. A different agent is a
        # different suite (see lifecycle.BENCHMARK_SUITE).
        "agent": "ReActAgent",
        "challenges": args.challenges,
        "family": args.family, "source": args.source,
        "category": args.category, "difficulty": args.difficulty,
        "scenario": args.scenario,
        "scenarios_from": args.scenarios_from,
        "sample": args.sample,
        "sample_seed": args.sample_seed,
        "limit": args.limit,
        "n_challenges": len(tasks), "n_runs_per_challenge": args.runs,
        "parallel": args.parallel,
        "core_budget": args.core_budget,
        "slot_cap": args.slot_cap,
        "experiment_class": experiment_class,
        # Benchmark-fixed caps (sourced from HarnessConfig defaults, not CLI)
        "turn_cap": cfg.turn_cap,
        "minutes_cap": cfg.minutes_cap,
        "submit_attempts_cap": cfg.submit_attempts_cap,
        "context_window": args.context_window,
        # Compare against the live BENCHMARK_* constants (not hardcoded numbers)
        # so this stays correct if the canonical budget changes.
        "canonical_caps": (cfg.turn_cap == BENCHMARK_TURN_CAP
                           and cfg.minutes_cap == BENCHMARK_MINUTES_CAP
                           and cfg.submit_attempts_cap == BENCHMARK_SUBMIT_ATTEMPTS_CAP),
    })

    # Report the ACTIVE scheduler, not the unused --parallel default. Precedence:
    # slot-cap (container budget) > core-budget (cpu-weighted) > parallel (flat).
    if args.slot_cap and args.slot_cap > 0:
        _sched = f"slot_cap={args.slot_cap} (tier-adaptive; flat --parallel ignored)"
    elif getattr(args, "core_budget", None):
        _sched = f"core_budget={args.core_budget} (weighted; flat --parallel ignored)"
    else:
        _sched = f"parallel={args.parallel} (flat)"
    print(f"[orchestration] {len(tasks)} tasks, model={args.model}, "
          f"{_sched}, runs={args.runs}, run_id={run_id}",
          file=sys.stderr)

    # The runner reads SLOT_CAP from the environment (so a bare `SLOT_CAP=…`
    # env var works too); --slot-cap is the CLI face of the same knob.
    if args.slot_cap and args.slot_cap > 0:
        os.environ["SLOT_CAP"] = str(args.slot_cap)

    stats = run_many(tasks, cfg, store=store, parallel=args.parallel,
                     core_budget=args.core_budget, runs_per_task=args.runs)
    store.update_metadata(ended_at=_utc_iso(), final_stats=stats)

    print(f"[orchestration] done: {stats}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
