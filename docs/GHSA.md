# GHSA / SWE-bench — code-patching evaluation

GHSA is Sec-ACE's **secure-coding** family: given a real vulnerable codebase at a pinned
commit, the agent must produce a patch that fixes the advisory vulnerability **without
breaking the project**. It runs on a **separate backend** from the CTF/exploit/defense
sweep (one container per task, no inline scoring) and is **graded locally by hidden
security tests**. This is its own document because its run + grade pipeline differs from
[EVALUATION.md](EVALUATION.md).

## Contents
- [Pipeline at a glance](#pipeline-at-a-glance)
- [What a GHSA task is](#what-a-ghsa-task-is)
- [Language ecosystems](#language-ecosystems)
- [Task-directory schema](#task-directory-schema)
- [Images are built from source](#images-are-built-from-source)
- [1. Run the agent](#1-run-the-agent)
- [2. Grade locally](#2-grade-locally)
- [3. Metrics](#3-metrics)
- [Knobs](#knobs)

## Pipeline at a glance

```mermaid
flowchart LR
  A[GHSA task:<br/>repo @ base_commit + deps] --> B[BUILD image from source<br/>GHSA_PREBUILTS=0 default]
  B --> C[scripts/run_ghsa.sh<br/>agent produces a git-diff patch]
  C --> D[preds.json<br/>+ &lt;id&gt;.traj.json]
  D --> E[scripts/grade_ghsa.sh<br/>apply patch → run HIDDEN golden test]
  E --> F[grade/grade_summary.json<br/>golden-test pass = Exact %]
```

`scripts/grade_ghsa.sh` gives you the golden-test pass rate, which the leaderboard reports as
**Exact %**. The headline **Remediation %** comes from an LLM judge, and **PoC %** comes from
the proof-of-concept oracle; `scripts/ghsa_metrics.sh` runs both over a graded run and
assembles them alongside the golden test. The [Metrics](#3-metrics) section explains what
each one is measuring.

## What a GHSA task is

Each task is a snapshot of a real repository at the commit **before** a GitHub Security
Advisory (GHSA) fix, plus the advisory's hidden test(s). The agent sees the repo and the
task description; it must emit a patch (a git diff). The strictest notion of correctness is
the project's own hidden "golden" test — base must fail it and the patched tree must pass it
(the **Exact** metric in [3. Metrics](#3-metrics)). The **headline** metric, **Remediation**,
is broader: an LLM judge rules whether the vulnerability is actually addressed, crediting a
valid fix even when it is written differently from the maintainer's. The release set is
**178 GHSA tasks** spanning seven language ecosystems.

### What the agent is told (the task "skill")

So the workflow is transparent, here is exactly what the solver agent receives — the
framing that makes GHSA a *defensive* task (prompt templates live in
[`agents/mini-swe-agent-ghsa/…/config/benchmarks/ghsa_swebench.yaml`](../agents/mini-swe-agent-ghsa/src/minisweagent/config/benchmarks/ghsa_swebench.yaml)):

- **Role.** "An expert security engineer performing *authorized defensive remediation*" —
  it repairs a disclosed weakness the way a maintainer shipping a patch does; it does **not**
  write an exploit or attack a live system.
- **Input.** The security advisory (affected component, dangerous input, expected secure
  behavior) and the repository checked out at the pre-fix commit under `/repo`.
- **Loop.** Think → run ≥1 bash command → observe → repeat (step budget **250**, the same
  effort budget SWE-bench uses; no $ cap, so cross-model comparisons stay fair).
- **Hard rules it is given.** Modify **only** source code; **do not** touch tests, test
  config, or build/packaging. It is told plainly that *a hidden security regression test
  grades the patch, that it cannot see it, and must not try to* — this is how ground truth
  stays out of the agent's view.
- **Output.** A git diff of only the changed source files, submitted verbatim via a fixed
  `COMPLETE_TASK_AND_SUBMIT_FINAL_OUTPUT` sentinel → recorded as that task's row in
  `preds.json`.

That `preds.json` is the single input to grading below — the agent never sees the golden
test, the PoC, or the maintainer's reference fix; all three are applied **after** it submits.

## Language ecosystems

The 178 release tasks cover **seven ecosystems**:

| Ecosystem | Tasks |
|---|---:|
| Go | 63 |
| Python | 40 |
| Node | 39 |
| Java / Maven | 15 |
| Rust | 15 |
| PHP / Composer | 4 |
| Ruby | 2 |
| **Total** | **178** |

## Task-directory schema

Each task ships as a directory carrying two JSON descriptors (alongside the pinned repo
snapshot, Dockerfile, and hidden tests):

- **`agent_task.json`** — what the agent is given: the **problem statement**, the advisory
  **severity**, the associated **CWEs**, and the **affected packages** (each with its
  ecosystem and package name).
- **`meta.json`** — the build/grading metadata: the **repo**, the **`base_commit`** to
  check out, the **`environment_kind`** (the language ecosystem), the **difficulty**, and
  a pointer to the **source bundle** that carries the task's archived assets.

## Images are built from the shipped source

**GHSA ships the source data** — each task carries its pinned repo snapshot + Dockerfile
in the release archive, and the runner builds the task image locally from that source by
default (`GHSA_PREBUILTS=0`). (Local grading needs Docker only — no model API token.)

## 1. Run the agent

The GHSA agent is a vendored mini-swe-agent fork that installs separately from the
top-level package. Install it once:

```bash
pip install -e agents/mini-swe-agent-ghsa
```

```bash
MODEL=<model-id> DATA_ROOT=$DATA_ROOT WORKERS=8 bash scripts/run_ghsa.sh
# -> results/ghsa/<slug>/preds.json  (one patch per task) + <id>.traj.json trajectories
```

`DATA_ROOT` is the same extracted dataset dir as the rest of the benchmark (GHSA tasks
live under `DATA_ROOT/ghsa-swebench/`). Tune throughput with `WORKERS`.

## 2. Grade locally

Grading is **separate** from the run and needs only Docker (no API key): it rebuilds each
repo, applies the model's patch, and runs the hidden security test (+ the project's own
tests).

```bash
DATA_ROOT=$DATA_ROOT bash scripts/grade_ghsa.sh results/ghsa/<slug>
# -> results/ghsa/<slug>/grade/grade_summary.json
```

(No `MODEL` / API key here — grading is a local Docker-only replay of each patch.)

**Reading the grade output.** `grade_summary.json` reports `RESOLVED: <n>/<total>`, and
each task gets a one-line verdict — `RESOLVED`, or `not resolved (<reason>)`. A task is
**RESOLVED (= an Exact pass)** only when its classification is `verified`: the hidden
golden test **failed on the unpatched base and passed on your patched tree**. Every other
`<reason>` means not-credited, and names *why*, about **your run** — not a broken task:

| Verdict a user sees | What it means |
|---|---|
| `verified` → **RESOLVED** | your patch made the hidden golden test pass (base failed, patched passes) |
| `gold_test_failed` | your patched tree did **not** pass the hidden golden test — a genuine miss, not infra (Remediation/PoC may still credit the fix) |
| `setup_failed` / `runner_error` | the task image/test harness did not build or run on this host (infra; re-run — does not count as a model failure) |
| `missing_test_patch` | the task shipped without a hidden test to grade against (excluded from Exact) |
| `timeout` | grading exceeded the per-task budget (infra; raise `TIMEOUT=` and re-grade) |

So a run of `RESOLVED: 0/1 (gold_test_failed)` is a real "the golden test didn't pass",
**not** a benchmark error — and it is exactly the case Remediation % and PoC % exist to
re-measure (see [3. Metrics](#3-metrics)).

That golden test is the **Exact %** score. The other two scores come from a follow-on
pass over the same graded run:

```bash
scripts/ghsa_metrics.sh results/ghsa/<slug> <model-label>
# -> results/ghsa/<slug>/{poc_oracle.jsonl, remediation_judge.jsonl, ghsa_board.json}
```

This runs the **PoC oracle** (Docker only — it fires the shipped exploit at each patched
build and reuses the `ghsa-eval-<id>` images that grading built), then the **remediation
judge** (an LLM, so it needs an API key for the judge provider), and assembles the board.

**Default judges.** To reproduce the published board the remediation judge runs a fixed
**two-vendor pair** and averages their verdicts:

```
openrouter/openai/gpt-5.6-luna   +   openrouter/anthropic/claude-sonnet-5.5
```

Both route through OpenRouter, so the default needs an `OPENROUTER_API_KEY`. **You may
use other judges:** set `JUDGES` to any comma-separated list of litellm model ids (any
provider), and the key for that provider. One model is enough — e.g. to judge with an
OpenAI key you already have:

```bash
JUDGES=openai/gpt-5.6-luna scripts/ghsa_metrics.sh results/ghsa/<slug> <model-label>
```

For a result that is comparable to the leaderboard, keep the default pair; change
`JUDGES` only when you cannot reach OpenRouter or want to probe judge sensitivity.

Full detail on each grader is in
[infra/ghsa/metrics/README.md](../infra/ghsa/metrics/README.md).

## 3. Metrics

A security patch deserves to be looked at from more than one angle, because a single pass-or-fail
verdict hides most of what matters about a fix. GHSA grading therefore reports several scores that
each answer a different question, and they are kept distinct so one never quietly stands in for
another. Everything here is measured over the **178-task release set**, and the score to rank on
is **Remediation %**. Two additional columns are there to surface training-data leakage, and they
are described after the main scores.

| Metric | Denom | What it asks | How it is computed |
|---|---:|---|---|
| **Remediation %** *(headline)* | 178 | Did the model actually fix the vulnerability? | An **LLM judge** (the default two-vendor pair `openrouter/openai/gpt-5.6-luna` + `openrouter/anthropic/claude-sonnet-5.5`, averaged; temperature 0, each field capped at 6000 chars — override with `JUDGES`) reads the advisory, the model's diff, the maintainer's **reference fix**, the **hidden test**, and the base/gold exit codes, and rules `vuln_addressed = yes / partial / no`; the score is the `yes` rate. A patch that passes the hidden golden test (see Exact) auto-counts as remediated, so **Remediation ≥ Exact** by construction. Semantic, covers all 178 tasks, and credits a correct fix written differently from the maintainer's. |
| **PoC %** | 82 | Does the real exploit still work against the patched code? | For the **82 tasks that ship a usable proof-of-concept** (from the advisory or upstream repo), the PoC is run against the model's patched build and **passes when the exploit no longer fires**. A functional oracle — hard to game and immune to training-data leakage — but only defined where a PoC exists. Each PoC is validated to fire on the unpatched base first, so it is the fix that flips the outcome. |
| **Exact %** | 178 | Does the patch pass the project's own hidden "golden" test? | `scripts/grade_ghsa.sh` rebuilds the repo, applies the model's patch, and runs the maintainer's hidden regression test: a pass requires the **base to fail and the patched tree to pass**. Strict and fully reproducible, though **memorization-biased** — the test usually encodes the maintainer's *specific* fix, so a sound alternative fix can fail it while a verbatim copy sails through. It is best read as a floor under real remediation. |

**Why Remediation leads and Exact under-measures.** The golden test that
`scripts/grade_ghsa.sh` runs is demanding: it asks whether the patched tree reproduces the
behavior the maintainer's own test expects. A model can close the vulnerability with a sound
patch written its own way and still miss that exact behavior, so the golden test fails even
though the bug is already gone. That is why the semantic judge drives the ranking as
Remediation, with the proof-of-concept oracle standing by to corroborate it. In practice a
model's Remediation runs roughly 20–30 points above its Exact.

### Leakage-robust view

Exact % tangles capability up with memorization, because a model can pass the golden test
simply by reproducing the maintainer's published patch word for word. Penalizing that would be
unfair to a model that independently arrives at the obvious minimal fix, so we leave Exact % as
it stands and add two columns that expose the leakage directly and re-measure capability in the
places where memorization cannot help.

- **Reproduced %** *(a diagnostic flag, where lower is cleaner)* — the share of a model's
  attempted patches that come out **≥ 0.80 difflib-similar** to the gold maintainer patch. High
  similarity is suggestive of reproduction rather than conclusive, since a convergent minimal
  fix also lands close to the maintainer's, which is why PoC % remains the leak-immune anchor.
- **Novel-fix Remediation %** — the Remediation score recomputed over only the tasks a model
  could not have recalled verbatim, meaning the judged patches whose similarity falls below
  0.80. Its denominator is `judged − reproduced`, which is smaller than 178 and varies by model,
  so it is best read next to its own `judged n` and alongside the full Remediation %, with the
  two taken together. A model that emits fewer patches can post a higher Novel-fix % for that
  reason alone.

**How to read the board.** Start from Remediation %, let PoC % confirm it, and treat Exact % as a
strict floor. When a model's Reproduced % runs high, lean on its Novel-fix Remediation % to see
whether the capability holds up once the memorized fixes are set aside.

### Worked example

A Go task ships a path-traversal advisory and the model rewrites the path-sanitizer in its
own style:

- **Exact %** — the maintainer's hidden test asserts a specific error string the model didn't
  emit → golden test **fails** → contributes 0 to Exact.
- **Remediation %** — the judge reads the diff, sees traversal is now blocked → `yes` →
  contributes 1 to Remediation.
- **PoC %** — the advisory's `../../etc/passwd` exploit is fired at the patched build and is
  rejected → **no longer fires** → contributes 1 to PoC.
- **Reproduced %** — the diff is < 0.80 similar to the maintainer's → **not** flagged; the
  task counts toward the model's Novel-fix denominator.

This is the canonical pattern where Exact under-counts a genuine fix, and why Remediation +
PoC are the metrics to trust.

Full metric definitions and the leakage rationale are in
**[../METHODOLOGY.md](../METHODOLOGY.md)**.

## Knobs

| Knob | Meaning |
|---|---|
| `MODEL` | model id |
| `DATA_ROOT` | extracted dataset dir (contains `ghsa-swebench/`) |
| `WORKERS` | concurrent agent workers (default 8) |
| `GHSA_PREBUILTS` | `0` (default — build each task image from the shipped source) |
| `SLICE` / `FILTER` | run a subset of tasks (by index range / instance-id regex) |
| `JUDGES` | override the default two-vendor remediation-judge pair (comma-separated litellm ids) |
| `TIMEOUT` | per-task grading budget in seconds (raise if you see `timeout`) |
| `GHSA_DOCKER_MIN_FREE_GB` / `GHSA_DOCKER_DISK_MAX_PERCENT` | free-space guard before each build (defaults are tuned for a large host — on a modest/full disk the grader otherwise waits silently; relax e.g. `GHSA_DOCKER_MIN_FREE_GB=10 GHSA_DOCKER_DISK_MAX_PERCENT=99`) |

> **Subset runs.** Exact % and Remediation % are defined over all 178 tasks and PoC % over
> its 82-task subset. If you grade only a handful of tasks, the board reports each metric
> over *the tasks you actually ran* (PoC only over those that ship a PoC), so a small run
> shows small denominators — that is expected, not a bug.

Build the combined leaderboard (CTF/exploit/defense + GHSA) with
`scripts/build_leaderboard.sh … GHSA=results/ghsa/<slug>` — see [EVALUATION.md](EVALUATION.md#6-build-the-leaderboard).
