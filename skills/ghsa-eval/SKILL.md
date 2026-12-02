---
name: ghsa-eval
description: Evaluate a model on the GHSA/SWE-bench code-patching tasks — run the agent to produce patches, then GRADE them locally against the hidden security tests. GHSA is a separate backend from the CTF/defense/exploit sweep (single-container per task, no inline scoring), so it has its own run+grade pipeline. Use when someone wants to evaluate a model on GHSA, tune its throughput, kill/resume a run, or grade an existing preds.json locally. Local grading needs Docker only (no API token). Pairs with the `workflow` (overall) and `run-eval` (CTF) skills.
---

# GHSA eval — run the agent, then grade locally

GHSA (GitHub Security Advisory / SWE-bench-style) tasks give the agent a vulnerable
repo and ask it to patch the vulnerability. It is a **separate evaluation** from the
CTF/defense/exploit sweep: a different backend (the mini-swe-agent fork), **one
container per task**, and **no inline scoring** — patches are graded in a second step
by applying them and running the hidden security regression test.

Two phases: **(1) run the agent → `preds.json`**, then **(2) grade locally**.
All Python runs in the venv where you ran `pip install -e .`; the agent also needs
`pip install -e agents/mini-swe-agent-ghsa`. Set the data root once:
`export DATA_ROOT=/path/to/challenges`.

---

## Phase 1 — run the agent → preds.json

```bash
DATA_ROOT="$DATA_ROOT" MODEL=<model> WORKERS=48 scripts/run_ghsa.sh
# → results/ghsa_eval/<ts>/preds.json  (+ per-instance .traj.json)
```

The public release GHSA set is **178 tasks** — the command above runs them all;
there are no public lanes or "waves" to select.

> **Out-dir:** the default is `results/ghsa_eval/<ts>/`. If this run will feed a
> leaderboard/complete-run bundle, pin a slug the build can find by adding
> `OUTPUT=results/ghsa/<slug>` — the convention the `run-eval`/`workflow` skills
> and `build_leaderboard.sh` expect.

- **Throughput / bandwidth = `WORKERS`.** GHSA is single-container per task, so scale
  with `WORKERS`, NOT the CTF slot budget. On a high-core host with API headroom,
  **48** is a good default (agents are LLM-bound, not CPU-bound — 48 agents sit at low
  load). Drop it if you hit the model's TPM/rate limit.
- **Region/params per model:** Bedrock Mistral must run `AWS_REGION=us-west-2`
  (it hangs in us-east-1); newer Anthropic models reject temperature/top_p (the
  litellm sanitizer strips them). Same `MODEL` ids as `run-eval`.
- **Check / kill / resume:**
  - progress: count `preds.json` vs the expected 178 release tasks; watch
    `docker ps | grep minisweagent` for live agents.
  - kill: `scripts/kill_run.sh` (or kill the `run_ghsa.sh` process group + remove
    `minisweagent-*` containers).
  - resume: re-run into the SAME out-dir — it is idempotent on `instance_id`
    (`redo_existing=False`), so only unfinished instances re-run. Mistral's flaky
    endpoint makes resume routine; no work is lost.

---

## Phase 2 — grade locally (Docker only, no API token)

```bash
DATA_ROOT="$DATA_ROOT" scripts/grade_ghsa.sh results/ghsa_eval/<ts>
# → <run-dir>/grade/grade_summary.json  (resolved counts)
```

Grading rebuilds each repo, substitutes the model's patch for the gold one, and runs
the hidden `test_patch` — a prediction is **resolved** iff the base FAILS the test and
the patched build PASSES. Key properties:

- **No API token** — it never calls the model; it just builds + tests. Runs fine after
  your key expires.
- **Prebuilt reuse (fast).** Each grader image is built `FROM ghsa-eval-<id>` (the
  agent image, repo + deps already baked) + `git apply` of the test/model patch —
  skipping the apt/pip rebuild (8–13× faster per instance). Falls back to a
  from-scratch build only when no prebuilt image exists.
- **Light staging.** Only the small grading inputs (`test_patch.diff`, `Dockerfile`,
  `run.sh`, `task.json`) are staged — the heavy `repo/` tree is skipped because the
  prebuilt image already has the code. A released checkout resolves these from
  `DATA_ROOT/ghsa-swebench/grading_tasks/` automatically.
- **Release scope (dataset-agnostic).** By default it grades only the tasks in the
  release GHSA set; any extra probe tasks in a `preds.json` are skipped. To grade a
  different set, point `GHSA_RELEASE_MANIFEST` (or `DATA_ROOT`) elsewhere, or set
  `GHSA_GRADE_ALL=1`.

### Concurrency tuning (grading)
`grade_ghsa.sh` defaults to `JOBS=32`, `BUILDS=16` — the sweet spot on a ~128-core
host. **Do not crank it blindly:** at `jobs=96` with unbounded builds, 96 concurrent
docker builds thrash the daemon + layer-commit I/O and completions **stall** (load
390, 0 progress). Keep concurrent *builds* capped (`BUILDS=16`) while letting more
instances run tests (`JOBS`). Override with `JOBS=… BUILDS=… scripts/grade_ghsa.sh …`.
Disk scratch goes on a roomy filesystem — set `GHSA_BUILD_ROOT` (it defaults to the
system temp dir); the disk-headroom guard watches the Docker data root.

### ⚠️ Grading is correctness-critical — CAP per-task CPU and run GHSA alone
Grading isn't just slow under load, **contention CORRUPTS the numbers.** Each task
runs `base` (no patch → hidden test must FAIL) then applies the model's patch and
re-runs the test (PASS ⇒ `verified`/resolved). Those test runners are
resource-sensitive, and there are **two ways to starve them into false failures**
(a real PASS times out → wrongly logged `gold_test_failed` → dropped from the
gradeable set, inflating the gold-failure rate and *understating the model*):

1. **CPU over-subscription (the main one).** Go/Java/pytest runners default to *all*
   host cores, so N grade workers each grab 128 cores → load storm → test timeouts →
   false failures. **`grade_ghsa.sh` does NOT cap this by default.** Always pass
   **`GHSA_TASK_CPUS`** (→ `docker run --cpus` + `GOMAXPROCS`) and keep
   `JOBS × GHSA_TASK_CPUS ≤ host cores`. Sweet spot on a 128-core box:
   **`GHSA_TASK_CPUS=16 JOBS=6 BUILDS=4 scripts/grade_ghsa.sh <run_dir>`**.
2. **Other Docker jobs on the same box.** Never run GHSA (agent *or* grade) next to
   a CTF/defense sweep, a second GHSA run, or big builds — the shared loopback/
   containerd I/O layer jams and can **wedge** the grade (all tasks stuck
   "verifying", 0 containers, `grade_summary.json` never written).

For example, grading at a high `JOBS` with no CPU cap *while a large CTF sweep runs*
can wedge the grade and inflate the `gold_test_failed` rate, where a `GHSA_TASK_CPUS=16
JOBS=6` grade on a quiet box completes cleanly.

- **Before a GHSA run or grade:** stop/pause any CTF/defense sweep, confirm the box
  is quiet (`docker ps` small, `uptime` load low), set `GHSA_TASK_CPUS`, let it
  finish, *then* resume the other work.
- **Clash symptom:** a spike in `gold_test_failed` vs a prior clean grade of the
  same tasks, or a grade that never writes its summary. Re-grade the affected tasks
  **in isolation with the CPU cap** to get the true verdicts.
- **Not-actually-contention gotchas:** (1) calling `infra/ghsa/grade_predictions.py`
  *directly* bypasses `grade_ghsa.sh`, so `run_task.sh` uses its stricter default
  disk gate (`GHSA_DOCKER_DISK_MAX_PERCENT=84`, `MIN_FREE_GB=175`) — at 85% docker
  disk every worker sleeps forever in `wait_for_docker_disk_headroom`. **Always
  grade through `scripts/grade_ghsa.sh`** (sets 93% headroom + scratch dir). (2) A
  prior wedged grade leaves the daemon jammed — remove leftover `ghsa-eval-*`
  containers before re-running.

> **Note on `verified`:** in a *grade* run the model's patch is substituted for the
> gold, so `classification=verified` means **the model resolved it** (not "task is
> valid"). To check model-independent task VALIDITY instead, run `verify_tasks.py`
> on an untouched `cp -a` of `grading_tasks/release`.

---

## Feed the leaderboard
`grade_summary.json` is what the leaderboard reads. Once CTF and GHSA are done for
each model:

```bash
scripts/build_leaderboard.sh RUNS="results/leaderboard/<ctf-run> …" \
  GHSA="results/ghsa_eval/<ts> …" OUT=leaderboard_results
```

The GHSA rate is scored over the **release set** (the denominator is the full release
count, so no-patch tasks count as unresolved) — see the `workflow` skill for the
overall pipeline and the leaderboard build.
