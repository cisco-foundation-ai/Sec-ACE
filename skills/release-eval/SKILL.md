---
name: release-eval
description: Babysit a public Sec-ACE v0.2.1 evaluation of a model, end to end — verify the downloaded release data, run the CTF/defense/exploit sweep and the GHSA coding sweep (CTF/exploit/defense targets from GHCR where available; GHSA built from source), monitor and recover from mid-run failures, and render the leaderboard. Use this for the released public benchmark (the single 1,294-environment release set).
---

# Release evaluation (public)

The user-facing path for evaluating a model on the released benchmark. The public
release is a single set of 1,294 environments — 850 CTF, 229 exploit, 37 defense,
and 178 GHSA tasks — and is the scope for public-leaderboard scores. Everything the
agent sees, and how it is scored, is fixed; your job is to keep the run healthy.

## 0. Prerequisites (check first)

- Docker up, ~150 GB free disk, enough cores for parallel trials.
- The release data tree (`release/`, the extracted archive) downloaded.
- The agent sandbox + release target images are public on GHCR (pulled, not
  built) — `docker pull ghcr.io/cisco-foundation-ai/sec-ace/agent-sandbox:latest`
  should succeed. If pulls are denied, the packages are not public yet; the run
  falls back to slower local builds.
- A model API key exported in the environment (or `.env`).

## 1. Verify the data

```bash
python3 scripts/sec_ace_data.py check  --challenges ./sec-ace-v0.2.1/release
python3 scripts/sec_ace_data.py verify --challenges ./sec-ace-v0.2.1/release
```

`verify` must print `"status": "ready"` and write `READINESS.json`. It checks every file against the manifest shipped inside the data bundle. Do not run until it is ready.

## 2. Run the two release sweeps

```bash
# CTF / defense / exploit (target images pulled from GHCR by default)
DATA_ROOT=./sec-ace-v0.2.1/release \
  scripts/run_eval.sh MODEL=<model>

# GHSA coding tasks (separate backend; per-task images are BUILT FROM SOURCE).
# Install the vendored agent once before the first GHSA run.
pip install -e agents/mini-swe-agent-ghsa
DATA_ROOT=./sec-ace-v0.2.1/release \
  scripts/run_ghsa.sh MODEL=<model>
# Then grade the GHSA predictions (rebuild repo + apply patch + hidden test):
scripts/grade_ghsa.sh results/<ghsa-run-slug>
```

`PREBUILT=auto` (default) pulls each target by its pinned `v0.2.1` ref, verifies
the image ID, and reuses an identical local image. `PREBUILT=0` builds every
target from recipe (slower, only if pulls are unavailable). Caps are fixed
(60 turns / 60 min / 1 submit); do not change them for a scored run.

## 3. Babysit

- A sweep is idempotent per `(challenge_id, model, run_idx)`. If it dies
  (expired key, killed process, infra error), re-run the **same** command with
  `RESUME_DIR=<the run dir>`; only un-run envs re-run. Never recount an aborted
  env.
- Watch the run log's throughput line and the error tally. A burst of
  `agent_error` usually means an expired/rate-limited key — fix the key, then
  resume. See the `run-eval` skill for the detailed recovery playbook.
- Target-image pulls happen inside measured setup time; a pull failure for one
  env fails only that env (with `PREBUILT=1` it fails loudly).

## 4. Confirm completeness, then score

```bash
python3 scripts/coverage_check.py --root ./sec-ace-v0.2.1/release \
  --run results/<class>/<run-slug>      # must report 0 missing
scripts/build_leaderboard.sh \
  RUNS="results/ctf/<slug> results/exploit/<slug> results/defense/<slug>" \
  GHSA=results/ghsa/<slug>              # cross-model leaderboard
```

The run is leaderboard-eligible only when coverage is complete. The board reports
per-family metrics — CTF/Exploit solve rate, Defense question accuracy, and GHSA
Remediation % (headline) — not a single pooled number; detail is in
`leaderboard_results/LEADERBOARD.md`.

## Boundaries

- Scope is the public release set only (1,294 environments); the public runner
  has no private lanes or "waves".
- Reference docs: `docs/EVALUATION.md`, `docs/ENVIRONMENTS.md`, `docs/GHSA.md`,
  `docs/INFRA.md`, `METHODOLOGY.md`. Detailed backends: `run-eval`, `ghsa-eval`.
