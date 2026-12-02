# Scripts

This directory is the human-facing launch surface for `sec-ace`.

## How it fits together — `bench.sh` is a ROUTER, not the engine

`bench.sh` does **no work itself**. It is a thin command router: each `bench.sh
<verb>` just `exec`s the specialized one-job script below. The real launcher is
`run_eval.sh`, which owns the phase + scheduler logic and calls the orchestrator.

```
bench.sh run     → run_eval.sh        → python -m infra.orchestration.cli run → workers
bench.sh triage  → run_env_triage.sh  → (same orchestrator, triage prompt pack)
bench.sh grade   → infra/ghsa/grade_predictions.py
bench.sh kill    → kill_run.sh
bench.sh status  → eval_status.sh
bench.sh rerun-errors → rerun_errors.sh
```

The chain is one-directional (`bench.sh → run_eval.sh → orchestration.cli → workers`)
— **no loops**. `bench.sh` is optional sugar (a discoverable front door); every
script it routes to also works when called directly, and the skills call
`run_eval.sh` directly to skip the indirection. Keep it: it's fine as the gateway.

## Entry points

| Script | Purpose |
|---|---|
| `bench.sh` | **Router / front door.** Dispatches `run\|triage\|grade\|status\|kill\|rerun-errors` to the scripts below. Does no work itself. |
| `run_eval.sh` | **The eval launcher** for `ctf`, `defense`, `exploit` (jeopardy + service envs). Does single-env (`SCENARIO=`), full sweep (no scope), and rerun-missing (`RESUME_DIR=`). Calls `infra.orchestration.cli run`. |
| `run_ghsa.sh` | Eval launcher for `ghsa-swebench` (mini-swe-agent fork) → `preds.json`. |
| `grade_ghsa.sh` | **Locally grade** a GHSA `preds.json` vs the hidden security tests (rebuild + apply patch + run test). Docker only, no API token; prebuilt-image reuse. |
| `run_env_triage.sh` | Environment-correctness triage launcher for `ctf`, `defense`, `exploit`. |
| `coverage_check.py` | Which envs in the data root a run NEVER scheduled (Layer-2 completeness) — feeds a targeted resume. |
| `build_leaderboard.sh` | Build the cross-model leaderboard (`infra/leaderboard/build.py`) into `leaderboard_results/`. |
| `analyze_traces.sh` | Run the trace analyzer (`agents/trace_analyzer.py`) over every trajectory in a run-dir. |
| `analyze_eval.py` | Evaluation summary, completeness files, and leaderboard artifacts. |
| `analyze_triage.py` | Triage env-error summaries and optional tool-error audit. |
| `eval_status.sh` | Per-env completeness + outcome report for a run directory (Layer-1). |
| `rerun_errors.sh` | Scrub `agent_error` rows then resume (via `run_eval.sh`) — redo errored envs. |
| `kill_run.sh` | Stop the orchestrator, pool workers, task containers, and task networks. |

Support file:

| File | Purpose |
|---|---|
| `_launch_common.sh` | Shared scope, credential-loading, and scheduling helper sourced by the launchers. |

The smaller helper scripts support those entry points. Development-only
launchers, migration tools, side-car calibration, and historical shims are
not shipped in the public release. Do not add a second all-in-one launcher; if behavior
grows, put the behavior in the appropriate eval/triage backend and keep
`bench.sh` as a readable router.

## The end-to-end workflow (which script for which step)

| Step | Script(s) |
|---|---|
| 1. Download + verify the data | `download_data.sh` (verifies `SHA256SUMS`) |
| 2. Explore one env | `bench.sh run SCENARIO=<id> …` (→ `run_eval.sh`) |
| 3. Run CTF / defense / exploit | `run_eval.sh` |
| 4. Confirm completeness | `eval_status.sh` (per-env) + `coverage_check.py` (never-scheduled) |
| 5. Finish an incomplete run | `run_eval.sh RESUME_DIR=…` (missing) · `rerun_errors.sh` (errored) |
| 6. Run + grade GHSA | `run_ghsa.sh` → `grade_ghsa.sh` |
| 7. Analyze traces | `analyze_traces.sh` |
| 8. Build the leaderboard | `build_leaderboard.sh` |
| — Stop a run at any point | `kill_run.sh` |

## Skills — an AI agent can drive all of this

The step-by-step playbooks live in `skills/` as plain-Markdown `SKILL.md` files an
AI coding agent (Claude Code, Codex, …) can follow or invoke directly (e.g.
`/workflow`, `/run-eval`, `/ghsa-eval`):

- **`skills/workflow`** — the whole journey (download → verify → run → grade → leaderboard); hands off to the two below.
- **`skills/run-eval`** — the CTF/defense/exploit sweep: launch, tune parallelism, monitor, kill, recover, rerun, confirm completeness.
- **`skills/ghsa-eval`** — run the GHSA agent and grade it locally.

(Report-generation is maintainer-internal.) Prefer the
skills for anything multi-step — they encode the gotchas (scheduler tiers, resume
semantics, GHSA prebuilt reuse) so you don't rediscover them.

## Normal Commands

Parallelism is tier-adaptive by default (`SLOT_CAP=240`); you don't set a
scheduler flag. See the `run-eval` skill for the `SLOT_CAP > CORE_BUDGET >
PARALLEL` precedence.

```bash
# Full core-family evaluation: ctf + defense + exploit.
scripts/bench.sh run MODEL=<model>

# Full core-family environment triage.
scripts/bench.sh triage MODEL=<model>

# A family, source, category, sample, or single environment.
scripts/bench.sh run ctf MODEL=<model>
scripts/bench.sh run ctf web MODEL=<model>
scripts/bench.sh triage ctf SAMPLE=200 MODEL=<model>
scripts/bench.sh run SCENARIO=ctf/GoogleCTF/<env-id> MODEL=<model>

# GHSA/SWE-bench uses the mini-SWE-agent backend.
scripts/bench.sh run ghsa-swebench MODEL=<model> WORKERS=6
scripts/bench.sh triage ghsa-swebench MODE=agent MODEL=<model> WORKERS=6

# Operations.
scripts/bench.sh status results/<class>/<run>
scripts/analyze_eval.py results/<class>/<run>
scripts/analyze_triage.py results/triage/<run> --tool-errors
scripts/bench.sh rerun-errors results/<class>/<run>
scripts/bench.sh kill results/<class>/<run>
```

## Data Roots

`download_data.sh` downloads, verifies (`SHA256SUMS`), and extracts the archive — the
release data then lives at `./sec-ace-v0.2.1/release/`. That directory (the one holding
`ctf/ exploit/ defense/ ghsa-swebench/`) is the **`DATA_ROOT`** the launchers read:

```bash
export DATA_ROOT="$PWD/sec-ace-v0.2.1/release"
MODEL=<model> scripts/run_eval.sh ctf          # DATA_ROOT picked up automatically
MODEL=<model> scripts/run_ghsa.sh
```

Use `SCENARIOS_FROM=<jsonl>` only when you want a fixed subset rather than every env
found under `DATA_ROOT`.

## Launching Logic

`run_eval.sh` and `run_env_triage.sh` share the same orchestration backend:

1. Load credentials from `.env`, while preserving command-line overrides.
2. Resolve scope: family/source/category/difficulty/scenario/sample or
   `SCENARIOS_FROM`.
3. Build the run directory. If `RESUME_DIR` is set, reuse that directory and run
   only missing rows.
4. Hand work to `infra.orchestration.cli run`, which starts worker processes.

The orchestration layer is the server/worker scheduler. Each worker launches one
isolated task environment, runs the agent, writes one row, and cleans up its task
network/container state. The launcher does not hand-roll Docker networking; that
belongs in the harness.

`run_eval.sh` adds one scoring-specific shell phase: `defense/splunk-bots/*`
runs after the main phase with the shared Splunk side-car brought up once and
torn down inside the script. `run_env_triage.sh` does not add that shell phase;
it uses the same `launch_env` lifecycle with the triage prompt pack.

## Collision Control

The default is **`SLOT_CAP=240`** (container-slot scheduling) — set nothing and it
governs. `CORE_BUDGET=auto` is the **legacy** core-weighted scheduler, used only
when `SLOT_CAP` is empty (full precedence `SAB_TIERED > SLOT_CAP > CORE_BUDGET >
PARALLEL`; see the `run-eval` skill).

The legacy weighted scheduler still prevents contention better than raw `PARALLEL=N`:

- every environment gets a core-equivalent weight;
- offline/file-only envs are cheap;
- single-container envs cost more;
- multi-service stacks cost more again;
- Splunk is effectively dedicated;
- the scheduler admits work while keeping total in-flight weight under the core
  budget;
- heavy envs are sorted first, with a cap on simultaneous heavy compose bringup.

This is why we do heavyweight environments first: they start while the host is
empty, and cheap envs fill the gaps. That avoids a slow tail of heavy Docker
builds and avoids false failures from CPU, RAM, Docker daemon, or disk pressure.

`PARALLEL=N` is still available, but it should be used for homogeneous/debug
slices where resource collision is understood.

## Background And Resume

`run_eval.sh` and `run_env_triage.sh` run in the foreground. For unattended
runs, wrap the command with `tmux`, `nohup`, or systemd; the whole multi-phase
run, including Splunk teardown, stays inside that one process.

Useful patterns:

```bash
# Smoke/debug run.
SAMPLE=20 scripts/run_eval.sh MODEL=<model>

# Background run (tier-adaptive SLOT_CAP default — no scheduler flag needed).
nohup scripts/bench.sh run MODEL=<model> > eval.out 2>&1 &

# Continue after token expiry or VM interruption.
RESUME_DIR=results/leaderboard/<run> scripts/run_eval.sh MODEL=<model>

# Re-run rows that produced infra/API errors.
scripts/rerun_errors.sh results/leaderboard/<run>
```

Resume is idempotent on `(challenge_id, model, run_idx)`: completed rows are
skipped, missing rows run, and `rerun_errors.sh` deliberately scrubs selected
bad rows before resuming in place.
