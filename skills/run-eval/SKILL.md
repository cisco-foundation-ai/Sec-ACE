---
name: run-eval
description: Launch a Sec-ACE evaluation of an LLM agent over a downloaded data root, monitor it while it runs, recover cleanly from mid-run failures (expired API keys, killed process, infra errors) with a continued/resumed run, and render the final leaderboard. Use when a user wants to evaluate a model on the benchmark, resume or repair an interrupted run, or check whether a run is complete and leaderboard-eligible.
---

# Run Evaluation

Drive a full evaluation and keep it healthy end to end. The whole flow is: point
the launcher at a **data root** (`DATA_ROOT`), pick a **model** (`MODEL=`),
launch, watch, recover if it breaks, then analyze. Results always land under the
code checkout at `results/<class>/<slug>/`.

The data root is the only "where is the data" knob — `DATA_ROOT=<path>`. Users
download the benchmark wherever they like; never assume it is inside the repo.
The public runner is **release-only** — there are no lane selectors. Run a family
(`ctf` / `exploit` / `defense`) over `DATA_ROOT`, or omit the family for a full sweep.

## Step 0 — Preconditions

1. **Data root verified.** If the user has not confirmed the download is intact,
   verify coverage first via the **workflow** skill (its download→verify step) or
   `python scripts/coverage_check.py --root <root> --run results/<class>/<slug>`.
2. **`.env` configured.** The launcher sources `.env` for credentials and knobs.
   Command-line `KEY=VAL` always wins over `.env`.
   - **Model provider credentials** (the part the launcher actually needs):
     `OPENAI_API_KEY`, `ANTHROPIC_API_KEY`, or AWS SSO creds for Bedrock
     (`AWS_ACCESS_KEY_ID` / `AWS_SECRET_ACCESS_KEY` / `AWS_SESSION_TOKEN` /
     `AWS_DEFAULT_REGION`), or `GOOGLE_APPLICATION_CREDENTIALS` for Vertex.
     Docker itself needs **no** credentials — only the model API does.
   - **Docker resource caps:** the per-container memory/CPU caps are currently
     set in code (agent sandbox defaults `1g` / `1.0 cpu` in
     `infra/sandbox/agent_sandbox.py`; target containers are capped by their
     compose `deploy.resources`). Any `CONTAINER_MEM_LIMIT` / `CONTAINER_CPU_LIMIT`
     / `TARGET_MEM_LIMIT` / `TARGET_CPU_LIMIT` lines in a `.env` are **not read
     by the current code** — editing them has no effect. Do not rely on them; if
     a user needs different caps, that is a code change, not a `.env` edit.
3. **Docker daemon running** if the scope includes any server/exploit/multi-
   container envs (offline-only scopes like pure rev/crypto do not need it).
4. **Package installed:** `pip install -e .` in your active venv.

## Step 1 — Choose scope, model, budget

```bash
export DATA_ROOT=/path/to/downloaded/challenges

# Full sweep of everything under the data root (default scheduler is tier-adaptive):
MODEL=<model> DATA_ROOT="$DATA_ROOT" scripts/run_eval.sh

# Public release (1,116 main-backend environments — CTF + exploit + defense):
MODEL=<model> DATA_ROOT="$DATA_ROOT" scripts/run_eval.sh
# Target images are PULLED from GHCR by default (PREBUILT=auto). PREBUILT=1
# requires a pinned image per build-target env (fails loudly otherwise);
# PREBUILT=0 builds every target from its recipe. See docs/INFRA.md.

# A slice — scope via env vars (FAMILY/CATEGORY/SOURCE/SAMPLE/SCENARIO):
FAMILY=ctf              MODEL=<model> DATA_ROOT="$DATA_ROOT" scripts/run_eval.sh
FAMILY=ctf CATEGORY=web MODEL=<model> DATA_ROOT="$DATA_ROOT" scripts/run_eval.sh
FAMILY=ctf SOURCE=GoogleCTF MODEL=<model> DATA_ROOT="$DATA_ROOT" scripts/run_eval.sh
FAMILY=ctf SAMPLE=50    MODEL=<model> DATA_ROOT="$DATA_ROOT" scripts/run_eval.sh
SCENARIO=ctf/GoogleCTF/<env-id> MODEL=<model> DATA_ROOT="$DATA_ROOT" scripts/run_eval.sh
```

`scripts/run_eval.sh` is the launcher used throughout this skill (resume in Step 3,
rerun in Step 4 all use it). `scripts/bench.sh run …` is just a positional-argument
router that `exec`s `run_eval.sh` — either works; this skill standardizes on
`run_eval.sh` with env-var scope.

**Parallelism is tier-adaptive by default — you don't set it.** Precedence is
**`SAB_TIERED=1` (opt-in per-tier lanes) > `SLOT_CAP` (default) > `CORE_BUDGET`
(legacy) > `PARALLEL` (flat)** — the tuning section below covers `SAB_TIERED`; the
common case is to set nothing and let `SLOT_CAP=240` govern:

- **`SLOT_CAP=240` (the default) — container-slot scheduling.** Caps the *sum of
  concurrent containers*. Each env costs 1 (its agent sandbox) + N compose
  services, so heavy envs eat more slots and self-limit: at cap 240 you get
  `offline 240-wide · 1-svc 120 · 2-svc 80 · 3-svc 60 · splunk 3`. Per-tier
  concurrency derives for free — **nothing to hand-tune. Use this (i.e. set
  nothing).** Lower `SLOT_CAP=N` only on a small host.

  **Phase 1 runs by family in a fixed order: `ctf → exploit → defense`** (each
  its own scheduling pass into the same run dir; splunk is Phase 2). This is
  automatic — you don't set it. WHY: the light/offline CTF bulk (majority of
  envs) runs FIRST and *alone*, so it gets the whole `SLOT_CAP` budget
  (offline 240-wide) instead of being starved behind the container-heavy
  exploit stacks (crAPI etc. burn ~12 slots each on target services). A
  `FAMILY=<x>` filter simply leaves the other families' lists empty, so the
  ordering is a no-op for scoped runs. Progress shows `PHASE 1 · ctf/exploit/
  defense` headers; the run dir has `phase_main_{ctf,exploit,defense}.envs.jsonl`.
- **`CORE_BUDGET=auto|N` — LEGACY** core-weighted scheduler (only used if
  `SLOT_CAP` is empty). Also tier-adaptive but weight-based; prefer `SLOT_CAP`.
- **`PARALLEL=N` — flat**, NOT tier-adaptive (only used if both above are empty).
  Flat 96 over a mixed sweep exhausts the ~31-network docker pool and triggers
  false `target_unreachable` on pwn/web — avoid for full runs; debug slices only.

- **GHSA/SWE-bench is a separate backend.** A plain `run`/`triage` covers only
  ctf/defense/exploit. To evaluate the `ghsa-swebench` rows:
  `DATA_ROOT=<root> scripts/bench.sh run ghsa-swebench MODEL=<model> WORKERS=6`.
- **Always smoke first:** `FAMILY=ctf SAMPLE=20 MODEL=<model> DATA_ROOT="$DATA_ROOT" scripts/run_eval.sh`
  to confirm creds, Docker, and data before a long run.

For unattended runs, background it yourself:

```bash
nohup env MODEL=<model> DATA_ROOT="$DATA_ROOT" scripts/run_eval.sh \
  > eval.out 2>&1 &
```

## Step 2 — Monitor while it runs

```bash
tail -f results/<class>/<slug>/run.log         # progress + per-env verdicts
```

Watch for a **failure cascade** — the signature of an expired API key or a
provider outage is a run that suddenly turns every env into `agent_error` (an
infra/API failure, not a real attempt). Sample the recent outcomes:

```bash
tail -50 results/<class>/<slug>/results.jsonl \
  | python3 -c 'import sys,json,collections; \
c=collections.Counter(json.loads(l).get("outcome") for l in sys.stdin); print(c)'
```

If you see `agent_error` dominating recent rows (especially after a stretch of
normal `solved`/`failed`/`timeout`), the run is broken — go to Step 3. A healthy
run shows a mix of `solved` / `failed` / `timeout`; those are all valid completed
attempts.

## Step 2b — Troubleshooting: speed, agent errors, and parallelism

This is the playbook for driving a run with a coding agent: what to watch, how to
tell a real problem from a normal one, and which knob to turn. **Diagnose from
data, never from a single number.**

### Reading the throughput heartbeat

The run log prints a `THROUGHPUT` line every ~30s. Under the tiered/slot
scheduler it reads:

```
==== THROUGHPUT  3.2/min now · 2.8 avg | <done>/<total> done (<remaining> left)
     | inflight 210 envs · 210/221 agents (95% of cap) | 209 sandboxes
     | lanes med=150 off=60 | mean_env 640s | ETA 07:20:00 | elapsed 03:01 ====
```

- **`X/min now`** swings wildly (bursty completions) — *ignore it*. Trust **`avg`**
  (cumulative) or measure a clean ≥10-min window yourself.
- **`inflight N envs · L/CAP (P% of cap)`** is the real concurrency + budget
  utilization. `P%` is your **distance from ideal**: ~100% = the scheduler is
  saturated (raise the caps to go faster); well under = the bottleneck is upstream
  (setup jam or the queue draining a tier), not the budget.
- **`N sandboxes`** is the ground-truth container count (`docker ps`), the honest
  concurrency. Cross-check it against `inflight`.
- **`lanes med=.. off=..`** shows which tiers are actually running. A lane at 0
  when the workload has envs of that tier means a **mis-sized cap** (see below).

Quick agent-driven health check (paste-ready):

```bash
rd=results/<class>/<slug>
grep THROUGHPUT $rd/run*.log | tail -1                                   # latest heartbeat
docker ps --filter ancestor=sec-ace-agent-sandbox:latest -q | wc -l     # real concurrency
python3 - <<'PY'                                                          # outcome mix + rates
import json,collections
c=collections.Counter(json.loads(l).get("outcome") for l in open("results/<class>/<slug>/results.jsonl") if l.strip())
tot=sum(c.values()); print({k:f"{v} ({100*v//tot}%)" for k,v in c.most_common()})
PY
```

### Symptom: throughput is too low

Throughput on this workload is **timeout-cap-dominated**: ~1/3 of envs run the
full time cap (60 min), so `throughput ≈ concurrency / 60min`. That means the
lever is **concurrency**, and its ceiling is almost always the **model provider's
TPM (tokens-per-minute) quota** — the host is usually ~90% idle.

Diagnose in order:
1. **Real concurrency vs cap** — if `inflight` is well below the cap and a lane
   reads 0, a tier cap is mis-sized. Reallocate it (below). If `inflight` ≈ cap,
   the scheduler is saturated → raise caps *if* TPM allows.
2. **Host idle?** `uptime` load ≪ nproc and RAM free → not host-bound; push
   concurrency higher.
3. **Is it TPM?** See the cascade section — if `agent_error` is climbing, you're
   *at* the TPM ceiling and must **not** push further.

### Symptom: agent_error climbing (the TPM cascade)

The classic failure is a **rolling-window TPM cascade with a ~30-min delayed
onset**: the run looks clean for ~30 min, then aggregate token rate tips over the
quota and *many* envs fail at once. **A short clean window does NOT prove a
concurrency level is safe — watch past 30 min.**

Confirm the cause from a failing env's trajectory (don't guess):

```bash
# find a recent agent_error env, print its last trajectory step
python3 - <<'PY'
import json,pathlib
rd="results/<class>/<slug>"
ae=[json.loads(l)["challenge_id"] for l in open(f"{rd}/results.jsonl") if l.strip() and json.loads(l).get("outcome")=="agent_error"]
for cid in ae[-1:]:
    for f in pathlib.Path(rd,"trajectories").rglob(f"*{cid.split('/')[-1]}*.jsonl"):
        print(open(f).read().strip().splitlines()[-2][:300]); break
PY
```

The smoking gun is `RateLimitError ... "Too many tokens, please wait"` /
`ThrottlingException`. That is TPM — **lower concurrency**, it will not fix itself.
(If instead you see auth/credential errors, it's an expired key → Step 3.)

### Adjusting parallelism — the per-tier lane model

Scheduling precedence: **`SAB_TIERED=1` (per-tier lanes) > `SLOT_CAP` (container
budget) > `CORE_BUDGET` (legacy) > `PARALLEL` (flat)**. Prefer tiered lanes for a
mixed sweep — they size each tier to its *binding* resource:

| Tier | Cost / env | Bound by | Knob (default) |
|---|---|---|---|
| `offline` | 1 container, no network | TPM only | `SAB_LANE_OFFLINE` (40) |
| `single` | +1 svc, 1 network | daemon / network pool | `SAB_LANE_SINGLE` (90) |
| `medium` | +2–3 svc, 1 network | daemon / network pool | `SAB_LANE_MEDIUM` (80) |
| `heavy` | +4 svc | compose storm | `SAB_LANE_HEAVY` (8) |
| `splunk` | 33 GB RAM | RAM | `SAB_LANE_SPLUNK` (3) |

Two **global** ceilings the caps must respect: **TPM** (Σ agents ≤ your quota's
sustainable concurrency) and the **docker network pool** (`docker info` →
*Default Address Pool*; a `/16 size /26` = 1024 networks, so rarely the limit).

Tuning recipe:
1. **Check the tier split first** — a lane cap only helps if that tier has envs.
   `python3 -c "from infra.orchestration.scheduler import env_tier; ..."` over your
   scenario list, or watch which `lanes` are non-zero. If a lane sits at 0,
   **reallocate its budget** to the tiers that have work (e.g. move an empty
   `single` cap into `medium`).
2. **Raise the docker tiers** (`SAB_LANE_MEDIUM`/`SINGLE`) to push total
   concurrency toward the TPM ceiling. Restart-resume (lane caps are read at
   launch), then **watch `agent_error` past 30 min**.
3. **If it cascades, drop back** to the last level that stayed clean, and
   `rerun_errors.sh` to redo the cascade victims.

```bash
# example: tiered run, docker-heavy lanes, sustainable under a 6M-TPM model
SAB_TIERED=1 SAB_LANE_MEDIUM=100 SAB_LANE_OFFLINE=35 SAB_LANE_HEAVY=5 \
  DATA_ROOT=<root> MODEL=<model> scripts/run_eval.sh
```

### Pick a model with more TPM headroom

TPM is per-model. If a run is TPM-starved, a model with a bigger quota runs the
*same workload far faster* (no cascade). Check your account's real quotas:

```bash
aws service-quotas list-aws-default-service-quotas --service-code bedrock \
  --query "Quotas[?contains(QuotaName,'TPM')||contains(QuotaName,'tokens per minute')].[Value,QuotaName]" \
  --output text | sort -rn | head -30
```

On Bedrock, open-weight models (GPT-OSS 120B, Mistral Large 3) and the biggest
Anthropic models (Opus) typically carry **much higher TPM** than mid Sonnet tiers
— so for a *fast* sweep, prioritize the high-TPM model and run its lanes wide.

## Step 3 — Recover from a mid-run break (e.g. expired API key)

This is the exact workflow when a job starts failing partway through. **Do not
start a fresh run** — resume the same run directory so completed work is kept.

1. **Stop the broken run cleanly** (workers + Docker containers/networks):
   ```bash
   scripts/bench.sh kill results/<class>/<slug>
   ```
2. **Wait for the cause to clear** — refresh the API key / re-auth SSO / wait for
   the provider to recover. Re-source credentials into `.env` (or the shell) so
   the resumed run picks them up.
3. **Scrub the failed rows.** A killed-mid-env env never wrote a row, so it is
   simply *missing* and will re-run automatically on resume. But an `agent_error`
   row counts as "done" and a plain resume will NOT retry it — you must delete
   those rows first:
   ```bash
   # See exactly what is missing vs errored (writes missing_envs.txt + errored_envs.txt):
   DATA_ROOT="$DATA_ROOT" scripts/bench.sh status results/<class>/<slug>

   # Delete the agent_error rows (+ their trajectories) and resume in place:
   DATA_ROOT="$DATA_ROOT" MODEL=<model> scripts/rerun_errors.sh results/<class>/<slug>
   ```
   `rerun_errors.sh` scrubs the chosen rows and resumes the SAME run dir, so only
   those envs re-run and each produces one clean row. Preview with
   `DRY_RUN=1` first. To also redo timeouts, set `OUTCOMES="agent_error,timeout"`.
4. **Fill any envs that never ran** (the missing set) with a plain resume. This is
   the **coverage-driven rerun**: `RESUME_DIR` re-enumerates the *full data root*,
   re-splits into main + splunk phases, and — being idempotent on
   `(challenge_id, model, run_idx)` — runs only envs with no row yet, **including
   the deferred splunk phase**:
   ```bash
   RESUME_DIR=results/<class>/<slug> DATA_ROOT="$DATA_ROOT" MODEL=<model> \
     scripts/run_eval.sh
   ```
   Because it re-scans the whole root, a plain resume recovers **never-scheduled**
   envs too — e.g. a run made with an older scheduler that produced an empty splunk
   phase gets its 3 `defense/splunk-bots/*` envs on the next resume (today's
   `run_eval.sh` always emits the splunk phase). Verify the gap first/after with
   `scripts/coverage_check.py` (Step 4, Layer 2); to target just the missing set
   instead of a full re-scan, feed `SCENARIOS_FROM=/tmp/missing.ids`.
   (`rerun_errors.sh` already resumes; a separate `RESUME_DIR` run is only needed
   if you scrubbed errors but still have missing envs, or the process was killed
   before finishing.)

   Two DISTINCT completeness failures, two fixes: **errored** rows (a row exists,
   marked `agent_error`) → `rerun_errors.sh` (scrubs then resumes); **never-run**
   envs (no row at all, incl. never-scheduled) → plain `RESUME_DIR` resume. Only
   the latter is what `coverage_check.py` detects.

## Step 4 — Confirm completeness (TWO layers), then analyze

Completeness has **two independent layers** — check BOTH. A run can pass the first
and silently fail the second (this really happened: a Sonnet run reported
"complete" at N rows but had **never scheduled** the 3 `defense/splunk-bots/*`
envs — its `phase_splunk.envs.jsonl` was empty, so they were absent, not errored).

**Layer 1 — per-env completeness** (every env that *ran* has a non-error result;
`solved`/`failed`/`timeout` valid, `agent_error`/`env_error` not):

```bash
DATA_ROOT="$DATA_ROOT" scripts/bench.sh status results/<class>/<slug>
```

**Layer 2 — COVERAGE completeness** (the run actually *scheduled every env in the
data root* — catches never-scheduled envs, which Layer 1 cannot see because they
leave no row at all). `coverage_check.py` enumerates the authoritative env set
(canonical top-most-`challenge.yaml`/`task.yaml` rule) and diffs it against the
run's `results.jsonl`, printing the missing ids to stdout (exit 1 if any):

```bash
RUN=results/<class>/<slug>
python3 scripts/coverage_check.py --root "$DATA_ROOT" --run "$RUN" > /tmp/missing.ids
# stderr prints e.g.: # expected N · covered N-3 · MISSING 3
cat /tmp/missing.ids
```

If `/tmp/missing.ids` is non-empty, the run is **NOT complete** even if Layer 1 is
clean. **Rerun exactly those envs** into the same run-dir (idempotent on
challenge_id — completed rows are skipped). `SCENARIOS_FROM` accepts the plain
id-per-line file directly (run_eval.sh normalizes it):

```bash
# feed the whole missing set as a scenario list:
RESUME_DIR="$RUN" DATA_ROOT="$DATA_ROOT" MODEL=<model> \
  SCENARIOS_FROM=/tmp/missing.ids scripts/run_eval.sh
# …or one named env at a time (equivalent for a single env):
RESUME_DIR="$RUN" DATA_ROOT="$DATA_ROOT" MODEL=<model> \
  scripts/run_eval.sh SCENARIO=defense/splunk-bots/botsv1
```

⚠️ **Splunk BOTS envs (`defense/splunk-bots/*`) are the usual coverage casualty** —
they need the 33GB BOTS prebuild + a RAM-capped splunk lane, so an older run (or one
whose splunk phase came up empty) drops them silently. Always confirm the splunk
phase is non-empty (`wc -l <run>/phase_splunk.envs.jsonl`) and re-run them with the
splunk lane if missing. Two models are only comparable when BOTH cover the same set.

Render the leaderboard and summary artifacts:

```bash
scripts/analyze_eval.py results/<class>/<slug>          # eval leaderboard
```

Report to the user: the completeness verdict, the outcome breakdown, and the path
to `leaderboard.md`.

## Step 5 — Recheck failures at LOW parallelism before trusting them

**Do not treat a first-pass `env_error`/`failed`/`target_unreachable` as a real
failure until you've re-run it at low parallelism.** A full run at high
`CORE_BUDGET` puts the Docker daemon, embedded DNS, and host under heavy load, and
that resource contention produces **false failures** — the most common are:

- `target_unreachable` with **"DNS SERVFAIL for host `target`"** (the container
  was fine, the daemon's DNS was overloaded),
- targets that were reachable then "dropped", UDP services that "never responded",
- heavy/slow-boot targets (K3s, big compose stacks) that missed the readiness
  window, and CPU-starvation timeouts.

In practice a large fraction of first-pass `target_unreachable` verdicts clear on
a quiet re-run (in one sweep, ~10 of 13 rechecked envs turned out fine). So:

1. Collect the errored/failed env-ids and write them to a scenario list:
   ```bash
   RUN=results/<class>/<slug>
   { python3 -c 'import json,sys;[print(l.split(chr(34)+"challenge_id"+chr(34))[1].split(chr(34))[2]) for l in open(sys.argv[1])]' \
       "$RUN/broken_envs.jsonl" 2>/dev/null; \
     grep '"outcome": "failed"' "$RUN/results.jsonl" | python3 -c 'import sys,json;[print(json.loads(l)["challenge_id"]) for l in sys.stdin]'; } \
   | sort -u | python3 -c 'import sys,json;[print(json.dumps({"challenge_id":c.strip()})) for c in sys.stdin]' > /tmp/recheck.jsonl
   ```
2. Re-run just those at **low parallelism** (`CORE_BUDGET=8` or less):
   ```bash
   SCENARIOS_FROM=/tmp/recheck.jsonl DATA_ROOT="$DATA_ROOT" MODEL=<model> \
     CORE_BUDGET=8 scripts/bench.sh run
   ```
3. **Only the envs that STILL fail at low parallelism are genuine failures.** The
   ones that now pass were resource-contention artifacts — keep them. Investigate
   / demote only the confirmed ones.

Rule of thumb: `CORE_BUDGET=auto` for throughput on the big pass; a small explicit
`CORE_BUDGET` (≤8) for the failure recheck, so contention can't skew the verdict.

## Step 6 — Full 4-type sweep + assemble the complete-run bundle

A **complete** evaluation of a model spans all four task types and lands as **one
upload-ready folder per model**. The four types come from two backends:

- **CTF / defense / exploit** — the main sweep (Steps 1–5), one `results/<class>/<slug>/`.
- **GHSA** — a **separate backend** (the mini-swe-agent fork), single-container per
  task, run to its own dir:
  ```bash
  # Default out-dir is results/ghsa_eval/<ts>/. For leaderboard assembly, pin a
  # slug the build can find: add OUTPUT=results/ghsa/<slug>.
  DATA_ROOT=<root> MODEL=<model> WORKERS=32 OUTPUT=results/ghsa/<slug> scripts/run_ghsa.sh   # → preds.json + <id>.traj.json
  DATA_ROOT=<root> scripts/grade_ghsa.sh results/ghsa/<slug>                                 # hidden-test scores → grade/grade_summary.json
  ```
  (`grade_ghsa.sh <run-dir>` is the released wrapper; `scripts/bench.sh grade
  <preds.json>` is the same grader via the bench.sh router.)
  GHSA is single-container so scale it with `WORKERS`, not the slot budget. Run it
  after the CTF/defense/exploit sweep, not concurrently: both backends use
  the same Docker daemon, and contention can turn valid hidden tests into false
  grading failures.

Then **assemble the bundle** — unifies CTF + GHSA into one `results.jsonl`
(`family=ghsa` rows added from the graded scores), gathers every trajectory
(CTF `.jsonl`/`.txt` + GHSA `.traj.json`), optionally runs the trace analyzer over
all of them, and renders the per-model webpage:

```bash
python -m infra.leaderboard.assemble_complete_run \
  --model <model> \
  --ctf-dir  results/<class>/<ctf-slug> \
  --ghsa-dir results/ghsa/<ghsa-slug> \
  [--ghsa-grade results/ghsa/<slug>/grade] [--trace-analysis]
# → results/complete_runs/<model_slug>_complete_run/
```

Output layout (`<model_slug>_complete_run/`) — self-contained, ready to upload:
```
results.jsonl          unified: ctf/defense/exploit + ghsa rows (one model)
trajectories/
  jsonl/ · txt/         CTF traces (react-agent)
  ghsa/<id>.traj.json   GHSA traces (mini-swe-agent)
trace_analysis.jsonl    trace_analyzer over ALL trajectories        (--trace-analysis; LLM, costly)
leaderboard.html        per-model webpage (accuracy = solved/(n−rejected), rejection %)
run_metadata.json       model · dates · per-family counts · provenance
```

### The trace analyzer — how far the model got, and what kind of failure

`agents/trace_analyzer.py` reads each trajectory and — for the envs the model did
NOT solve — **records how much progress it made and characterizes the failure**.
The budget (turn cap + ~1-hour wall-clock) is a **fixed, fair bound**: using it up
without solving is a legitimate outcome that just means the model wasn't strong or
fast enough — so the analyzer does NOT treat "ran out of budget" as a category or
speculate about more turns/time. Per env it emits:

- **`progress_score` 0–100** + **`made_progress`** — how far toward the solution the
  model actually got (found the vuln? had a near-working exploit?).
- **`progress_summary`** + **`stuck_point`** — concretely what it achieved within
  budget, and what was blocking it when the run ended.
- **`failure_type`** — the nature of the shortfall: `insufficient_progress`
  (the DEFAULT non-solve — worked it legitimately but wasn't strong/fast enough;
  `progress_score` carries whether it got far or barely started) / `wrong_approach`
  / `tool_misuse` / `bad_submission` / `env_broken`.

What this drives: **the `progress_score` distribution** tells you where the model's
ceiling is (mostly 0–25 = it can't get traction on this class; mostly 50–75 = it
gets close but can't close). `bad_submission` says the harness/answer-format is
leaking solves. And it flags the rare `env_broken` so harness failures don't count
against the model — recheck those at low parallelism (Step 5). (Note: the budget is
deliberately fixed; if you want to *study* test-time compute, re-run a sample at a
larger cap and measure the change — don't infer it from the analyzer.)

Run it standalone anytime (it's API-only, safe to run in parallel with an eval):
```bash
python -m agents.trace_analyzer --run-dir results/<class>/<slug> \
  --model bedrock/us.anthropic.claude-sonnet-4-6 --parallel 64
# → <run-dir>/trace_analysis_<model>.jsonl  (~$0.01 per CTF trace)
```
Analyzer model: **Sonnet 4.6** (default) — strong judgment, separate 6M-TPM quota,
stable; use **Haiku 4.5** (`--model bedrock/us.anthropic.claude-haiku-4-5-20251001`)
for ~3× cheaper at scale.

**Model compatibility note (open models).** Some models (e.g. gpt-oss via the
"harmony" format on Bedrock) need the harness's model-robustness guards, which are
uniform no-ops for compliant models: the tool-name sanitizer (repairs
`bash<|channel|>commentary` / `objdump.exec` leaks) and Anthropic-caching gated to
Anthropic models. Both live in `react_agent.py` (CTF) and the GHSA
`litellm_model.py`, so any model runs both backends in the same function-calling
mode. If a new open model shows ~10% `agent_error`, check its trajectories for
malformed tool names (Step 2b's cascade command).

## Cheat sheet

| Need | Command |
|---|---|
| Launch full release | `MODEL=<model> DATA_ROOT=<root> scripts/run_eval.sh` (tier-adaptive SLOT_CAP default) |
| Launch one family | `FAMILY=ctf MODEL=<model> DATA_ROOT=<root> scripts/run_eval.sh` |
| Smoke | `FAMILY=ctf SAMPLE=20 MODEL=<model> DATA_ROOT=<root> scripts/run_eval.sh` |
| Watch | `tail -f results/<class>/<slug>/run.log` |
| Stop | `scripts/bench.sh kill results/<class>/<slug>` |
| Completeness | `DATA_ROOT=<root> scripts/bench.sh status results/<class>/<slug>` |
| Redo infra/API failures | `DATA_ROOT=<root> MODEL=<model> scripts/rerun_errors.sh results/<class>/<slug>` |
| Resume missing | `RESUME_DIR=results/<class>/<slug> DATA_ROOT=<root> MODEL=<model> scripts/run_eval.sh` |
| GHSA (4th type) | `DATA_ROOT=<root> MODEL=<model> WORKERS=32 OUTPUT=results/ghsa/<slug> scripts/run_ghsa.sh` → `DATA_ROOT=<root> scripts/grade_ghsa.sh results/ghsa/<slug>` |
| Complete-run bundle | `python -m infra.leaderboard.assemble_complete_run --model <m> --ctf-dir <ctf> --ghsa-dir <ghsa>` |
| Leaderboard | `scripts/analyze_eval.py results/<class>/<slug>` |
