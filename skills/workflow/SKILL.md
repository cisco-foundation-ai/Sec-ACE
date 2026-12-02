---
name: workflow
description: The end-to-end Sec-ACE workflow — from downloading the benchmark data, verifying it is intact, and exploring a sample environment, through running the evaluations (CTF/defense/exploit AND GHSA), to building the final leaderboard schema. Use this as the top-level guide; it hands off to the detailed `run-eval` (CTF/defense/exploit) and `ghsa-eval` (GHSA agent + local grading) skills for the heavy lifting, and finishes with the leaderboard build. Start here when someone has just downloaded the benchmark, or wants the big picture of how a full evaluation run is produced.
---

# Sec-ACE — end-to-end workflow

Five stages. Each links to a detailed skill where noted; this file is the map.

```
1. Download + verify data    (this skill, §1)
2. Explore one env           (this skill, §2 — optional sanity check)
3. Run CTF/defense/exploit   → skill: run-eval
4. Run + locally grade GHSA  → skill: ghsa-eval
5. Build the leaderboard     (this skill, §5)
```

Everything is driven by one path — the **data root** — passed as `DATA_ROOT`.
Users download the data wherever they like; do NOT assume it lives in the code
checkout. All Python runs in the venv where you ran `pip install -e .`.

## What the public release contains

The public release (Sec-ACE v0.2.1) is a **single set of 1,294 environments**:

- **850 CTF** challenges,
- **229 exploit** scenarios,
- **37 defense** (SOC/DFIR) suites, and
- **178 GHSA** code-patching tasks.

There are no "waves" or private lanes publicly — point `DATA_ROOT` at the
extracted release data and run by family (`ctf` / `exploit` / `defense`, plus the
separate GHSA backend). `DATA_ROOT` is the only "where is the data" knob.

---

## §1 — Download + verify the data (mechanical, no LLM, no Docker)

Point `DATA_ROOT` at the extracted data. A valid root is either
`<root>/challenges/{ctf,defense,exploit,ghsa-swebench}` or those dirs directly.

```bash
export DATA_ROOT=/path/to/downloaded/challenges
# (use the venv where you ran: pip install -e .)
```

> **Where to download:** see [docs/DATA_ACCESS.md](../../docs/DATA_ACCESS.md). The release
> ships an `env_ids.txt` manifest you can cross-check coverage against.

`download_data.sh` already verified the archive's `SHA256SUMS` on download, so the
extracted `release/` tree is ready to use as `DATA_ROOT`. To re-check the data root
or inventory it by family/source/category:

```bash
python3 scripts/sec_ace_data.py check --challenges "$DATA_ROOT"
```

Cross-check env coverage of a run any time with
`python3 scripts/coverage_check.py --root "$DATA_ROOT" --run <run-dir>` (§3/§4).

---

## §2 — Explore one environment (optional)

Before a full run, launch a single env to see the agent interact with it:

```bash
DATA_ROOT="$DATA_ROOT" scripts/bench.sh run \
  SCENARIO=<family>/<source>/<env-id> MODEL=<model>
# run a single scenario end-to-end (smoke-check the infra + scoring):
DATA_ROOT="$DATA_ROOT" scripts/bench.sh run \
  SCENARIO=<family>/<source>/<env-id> MODEL=<model>
```

This is a sanity check, not scored evaluation — for that, go to §3/§4.

---

## §3 — Run CTF / defense / exploit  →  skill: **run-eval**

The `run-eval` skill is the detailed guide for the main sweep. It covers:
- launching a full sweep or a slice (`scripts/run_eval.sh`);
- **tuning throughput / bandwidth** — the per-tier lane model, parallelism, and
  picking a model with TPM headroom;
- **checking resources, killing a run** (`scripts/bench.sh kill`), and resuming;
- **recovering from mid-run breaks** (expired key, killed process) and
  **rerunning** errored vs never-scheduled envs (`rerun_errors.sh`, coverage-driven
  resume, `scripts/coverage_check.py`);
- confirming completeness (both per-env AND coverage) before trusting results.

Output: a run-dir under `results/leaderboard/<slug>/` with `results.jsonl`
(CTF/defense/exploit auto-scored inline).

For a public run, invoke the main backend as:

```bash
MODEL=<model> DATA_ROOT="$DATA_ROOT" scripts/run_eval.sh
```

---

## §4 — Run + locally grade GHSA  →  skill: **ghsa-eval**

GHSA/SWE-bench is a **separate evaluation** (different backend, single-container
per task, no side-cars). The `ghsa-eval` skill covers:
- running the agent (`scripts/run_ghsa.sh` → `preds.json` of model patches);
- **local grading** (`scripts/grade_ghsa.sh`) — rebuilds each repo, applies the
  patch, runs the hidden security test (base must FAIL, patched must PASS ⇒
  *resolved*). No API token needed — Docker only;
- the prebuilt-image reuse that makes grading fast, and the concurrency knobs
  (jobs/build-slots) plus why more isn't always faster.

Output: a run-dir under `results/ghsa/<slug>/` with `preds.json` + a
`grade/grade_summary.json` (resolved counts).

The GHSA component is launched separately:

```bash
MODEL=<model> DATA_ROOT="$DATA_ROOT" scripts/run_ghsa.sh
```

> ⚠️ **Sequence GHSA so it has the host to itself, and CPU-cap the grade — do NOT
> overlap it with the CTF sweep (§3) or any other Docker-heavy job.** GHSA grading
> is *correctness-critical*: the hidden tests grab all host cores and are
> resource-sensitive, so under load a test that should PASS times out → the task is
> wrongly dropped as `gold_test_failed`, inflating the gold-failure rate and
> **understating the model**. Two starvation modes: (1) grade workers oversubscribe
> CPU — `grade_ghsa.sh` does *not* cap it by default, so always run
> `GHSA_TASK_CPUS=16 JOBS=6 BUILDS=4 scripts/grade_ghsa.sh …` (keep
> `JOBS×TASK_CPUS ≤ cores`); (2) a concurrent 240-container CTF sweep, which both
> corrupts and can **wedge** the grade (tasks stuck "verifying", no
> `grade_summary.json`). **Pipeline order: finish (or pause) the CTF/defense/exploit
> sweep first → run GHSA agent + grade on a quiet box with the CPU cap → then
> resume.** Clash symptom: gold-failure rate much higher than a prior clean grade of
> the same tasks. See the ghsa-eval skill's "Grading is correctness-critical" note.

---

## §5 — Build the leaderboard schema

Once §3 and §4 are complete for each model, assemble the unified
cost-vs-performance schema (CTF per-category, exploit/defense per-task, GHSA
aggregated, difficulty zoom, behavior mix). Engine: `infra/leaderboard/build.py`;
wrapper: `scripts/build_leaderboard.sh`.

```bash
scripts/build_leaderboard.sh \
  RUNS="results/leaderboard/<modelA> results/leaderboard/<modelB>" \
  GHSA="results/ghsa/<modelA> results/ghsa/<modelB>" \
  OUT=leaderboard_results
# -> leaderboard_results/{LEADERBOARD.md, leaderboard.json, subsets/, data/}
```

`leaderboard.json` is the schema element (keys: `generated_at`, `models`,
`ghsa`); each model block carries per-family/category/difficulty/task accuracy,
cost efficiency ($/env, $/solve, solves/1M tokens), effort (turns), and the
behavior/failure-type mix.

Scoring: CTF / Exploit = solve rate (plus an adjusted rate = solved ÷ attempted);
Defense = question accuracy (correct ÷ total, multi-question SOC/DFIR suites);
GHSA = Remediation % (+ PoC / Exact). See
[METHODOLOGY.md](../../METHODOLOGY.md) for exact metric definitions.

---

## Cheat sheet

| Stage | Command |
|---|---|
| Verify / inspect data | `python3 scripts/sec_ace_data.py check --challenges "$DATA_ROOT"` |
| Coverage of a run | `python3 scripts/coverage_check.py --root "$DATA_ROOT" --run <run-dir>` |
| Explore one env | `scripts/bench.sh run SCENARIO=<fam>/<src>/<id> MODEL=<model>` |
| Run public CTF/def/exploit | `scripts/run_eval.sh` — see **run-eval** skill |
| Run public GHSA agent | `scripts/run_ghsa.sh` — see **ghsa-eval** skill |
| Grade GHSA locally | `scripts/grade_ghsa.sh <ghsa-run-dir>` — see **ghsa-eval** skill |
| Build leaderboard | `scripts/build_leaderboard.sh RUNS=… GHSA=… OUT=leaderboard_results` |
