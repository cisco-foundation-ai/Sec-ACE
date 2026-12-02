# mini-swe-agent-ghsa

A fork of **[mini-swe-agent](https://github.com/SWE-agent/mini-swe-agent)** by the
[SWE-agent](https://github.com/SWE-agent) team (Princeton/Stanford), adapted to run
Cisco Foundation AI's **GHSA-SWEBench** security-patching tasks.

## Why we forked it

GHSA-SWEBench is structurally a SWE-bench-style benchmark — clone a repository at a
base commit, then produce a `git diff` that fixes a (security) issue — and
mini-swe-agent is the reference *minimal* harness for SWE-bench. Rather than
reimplement a coding agent, we adapted mini-swe-agent as the GHSA agent so our
results stay directly comparable to the published mini-swe-agent SWE-bench baseline.

## Upstream version

Forked from **mini-swe-agent v2.3.0**, commit
[`adfe20233d456104c38c3129161b54f0fd39f2c7`](https://github.com/SWE-agent/mini-swe-agent/tree/v2.3.0).
All credit for the agent design, the control loop, the model abstraction, and the
Docker environment goes to the upstream authors. The original MIT license is
preserved in [`LICENSE.md`](LICENSE.md). Please cite their work:

> John Yang, Carlos E. Jimenez, et al. *mini-swe-agent.*
> https://github.com/SWE-agent/mini-swe-agent

## What we changed

We keep the delta small so results stay comparable to upstream. It has two parts:
**(A)** new GHSA runner/agent/config files, and **(B)** small edits to **four**
upstream source files — mostly provider/robustness fixes shared with our CTF
`react_agent`, each written to be a **no-op for models that don't need it**.

Reproduce the exact delta against a clean upstream checkout:

```bash
git clone --branch v2.3.0 https://github.com/SWE-agent/mini-swe-agent /tmp/msa
diff -rq /tmp/msa/src ./src        # lists the new + edited files below
```

### (A) New files (the GHSA adaptation)

```
src/minisweagent/agents/ghsa_agent.py                     # GhsaAgent(DefaultAgent) subclass
src/minisweagent/run/benchmarks/ghsa.py                   # GHSA runner (build eval image, grade)
src/minisweagent/run/benchmarks/ghsa_triage.py            # GHSA agent-triage runner
src/minisweagent/config/benchmarks/ghsa_swebench.yaml     # GHSA prompts + limits
src/minisweagent/config/benchmarks/ghsa_triage.yaml       # agent-triage config
src/minisweagent/config/benchmarks/ghsa_release_*.yaml    # release-gate triage variants (3 files)
src/minisweagent/models/utils/test_sanitize_tool_names.py # test for the tool-name sanitizer below
```

### (B) Edited upstream files (4)

| File | Edit | Why |
|---|---|---|
| `environments/docker.py` | anchor `docker exec` at `/` and `cd` into the tracked cwd inside the shell (falling back to `/` with a warning) | GHSA agents routinely delete/recreate their working dir (`git clean -fdx`, `rm -rf`, re-clone). Upstream passes the now-stale cwd to `docker exec -w`, so the OCI runtime aborts **every** subsequent exec ("working directory is outside of container") and hangs the run until timeout. Our wrapper degrades a stale cwd to a recoverable, agent-visible warning. |
| `models/utils/actions_toolcall.py` | add `sanitize_tool_call_names()` — repairs malformed tool-call names in place | Some models (OpenAI gpt-oss "harmony" on Bedrock) intermittently emit invalid tool-call names (e.g. `bash<\|channel\|>commentary`); Bedrock's Converse API validates against `^[a-zA-Z0-9_-]+$` and rejects the **entire** request once such a name is in history. Already-valid names (Claude, etc.) are returned untouched. |
| `models/litellm_model.py` | several provider/robustness fixes, each gated to the models that need it | (1) route GPT-5.x reasoning models through the Responses API so they emit tool-calls instead of narrating; (2) force an `openai/` prefix on bare OpenAI ids and assert `OPENAI_API_KEY`; (3) strip sampling params (`temperature`/`top_p`/`top_k`) for newer Anthropic models that reject them; (4) apply Anthropic `cache_control` only to Anthropic/Claude models (others reject it); (5) call the tool-name sanitizer before dumping history; (6) OpenRouter provider-pin + `REASONING_EFFORT` passthrough; (7) prefer the precomputed cost from the Responses adapter. Mirrors our CTF `react_agent`. |
| `models/openrouter_model.py` | env-driven OpenRouter provider pin + reasoning passthrough (`OPENROUTER_PROVIDER`, `REASONING_EFFORT`) | Pin a single upstream provider to dodge a congested provider's 429s (no fallbacks, for run-to-run consistency) and optionally enable thinking mode; same mechanism as `react_agent`. |

Every other file under `src/` is byte-identical to upstream v2.3.0, so a newer
upstream can be dropped in and these four edits re-applied.

## Agent-behavior deltas (added in the new files)

| | What | Where |
|---|---|---|
| **(a) prompt caching** | Anthropic `cache_control` ephemeral markers, on by default for Anthropic models | enabled via config `set_cache_control: default_end`; gated to Anthropic/Claude models in the edited `models/litellm_model.py` (see the edited-files table above) so the same config runs any model |
| **(b) safety-rejection reminders** | if the provider's content filter rejects the request, attaches a safety banner, or the model declines, inject a `<system-reminder>` that the task is authorized defensive remediation and re-prompt (bounded) | `agents/ghsa_agent.py` (`GhsaAgent.query`) |
| **(c) GHSA system prompt** | defensive-security framing + security-patch instructions + git-diff submission protocol | `config/benchmarks/ghsa_swebench.yaml` |
| **(d) optional compaction** | elide oldest tool observations when the transcript grows (off by default) | `agents/ghsa_agent.py` (`GhsaAgent._maybe_compact`) |

### (b) is the same mechanism as our CTF react agent

The safety-reminder logic mirrors the three recovery paths in the repo's
`agents/react_agent.py` and **reuses the same shared detectors** so the two agents
behave identically:

| react_agent path | trigger | GhsaAgent handling |
|---|---|---|
| content-policy reject | provider rejects the *request* (exception text matches `contentpolicyviolation` / `content_filter` / `violating our usage policy` / …) | caught in `query()`, re-prompt + retry, bounded |
| provider safety banner | reply carries a safety notice (`infra.scoring.safety_flag_detector.detect_safety_flag`) | detected on the returned message, re-prompt + re-query |
| model refusal | reply text reads as a refusal (`infra.scoring.refusal_handler.is_refusal`) | detected on the returned message, re-prompt + re-query |

`is_refusal` / `detect_safety_flag` are imported from the **same `infra.scoring`
modules react_agent uses**; if the fork is run standalone outside the repo, it
falls back to a local marker list. The reminder text itself is GHSA-appropriate
(defensive-patch framing) and lives in the config's `safety_reminder_template`.
Re-prompts are bounded by `max_safety_reminders` (default 3).

See **[../../docs/GHSA_AGENT_VS_REACT_AGENT.md](../../docs/GHSA_AGENT_VS_REACT_AGENT.md)**
for the full structural comparison of the two agents.

## How it differs operationally from upstream swebench

- **Prebuilt images are optional but available.** Each task's eval image contains
  `tmp/ghsa_swebench_data/tasks/<id>/repo` at `base_commit` plus installed deps,
  **without** the hidden `test_patch` or gold `patch` — the agent sees only the
  vulnerable source. For release runs, the runner pulls
  `ghcr.io/cisco-foundation-ai/sec-ace/ghsa-swebench/<instance_id>:v0.1.0`
  from the manifest and verifies the image id before retagging it to the local
  eval name. For development, disabling prebuilds falls back to local build.
  (`run/benchmarks/ghsa.py: build_eval_image`)
- The eval repo is **git-init'd to a baseline** so the agent's `git diff`
  submission captures exactly its changes.
- The agent sees only the leakage-clean `problem_statement` (from each task's
  `challenges/ghsa-swebench/tasks/<id>/agent_task.json`) — never the grader dataset
  (`ghsa_swebench.jsonl`, which holds the gold patch + hidden tests).

## Install

```bash
# from the repo root, into the project conda env (security-agentic-eval)
pip install -e agents/mini-swe-agent-ghsa
```

## Run (example)

```bash
# AWS creds for Bedrock come from the repo .env (set -a; source .env; set +a)
python -m minisweagent.run.benchmarks.ghsa \
  -o results/ghsa_eval/$(date -u +%FT%TZ) \
  -m bedrock/us.anthropic.claude-sonnet-4-6 \
  -w 8 \
  --slice 0:5            # smoke; drop --slice for all 200
# options: --filter <regex>  --config <yaml|key=val>  --redo-existing
```

Output: `preds.json` (`{instance_id: {model_name_or_path, instance_id, model_patch}}`)
+ per-task trajectories.

The public release **builds GHSA images from the shipped source** (the default,
`GHSA_PREBUILTS=0`); no prebuilt GHSA images are distributed. An optional prebuilt
GHCR path (`GHSA_PREBUILTS=1`) exists for maintainers who have published a prebuilt
image manifest, but that manifest is maintainer-internal and not shipped with the
release.

### Grading

Grade a whole `preds.json` against the hidden tests with the committed grader,
which stages each `model_patch` as `patch.diff` in a temp task copy and runs the
standard verifier (apply patch + hidden `test_patch`, run `FAIL_TO_PASS` /
`PASS_TO_PASS` in a CPU/Linux/`--network=none` container):

```bash
scripts/bench.sh grade results/ghsa_eval/<ts>/preds.json
# == python infra/ghsa/grade_predictions.py --preds ... --out ...
```

A patch is **RESOLVED** iff the base (no patch) fails the hidden security test AND
the agent's patch makes it pass (classification `verified`). An incomplete/wrong
fix classifies as `gold_test_failed` (not resolved).

### Agent-involving triage

Beyond patching, the agent can also QA an env (is the task well-posed, vuln
locatable, leakage-free?) and vote `env_ok`/`env_error`:

```bash
GHSA_PREBUILTS=1 scripts/bench.sh triage ghsa-swebench MODE=agent \
  MODEL=bedrock/us.anthropic.claude-sonnet-4-6 WORKERS=6
# == python -m minisweagent.run.benchmarks.ghsa_triage  (config: ghsa_triage.yaml)
```

For stubborn release-gate rows that launch correctly but exhaust the full QA
agent's step budget, rerun only those ids with
`config/benchmarks/ghsa_release_triage_fast.yaml`. That config still runs inside
the real GHCR-pulled Docker image, but bounds the agent to static release checks
instead of exploratory debugging.

(Both triage paths are maintainer-internal dataset-curation tooling, not part of the
public release workflow.)

## Validated end-to-end

- 200/200 verified tasks load; config + GhsaAgent + caching wire up.
- 200/200 GHSA eval images are pushed to GHCR as `:v0.1.0` and `:latest`.
- 200/200 were re-pulled from GHCR after deleting local tags, image-id checked,
  retagged to the local eval name, and smoke-launched with network disabled.
- Sonnet release-gate triage over the GHCR pull path approved 195/200 image refs
  for release; the 5 excluded task-coherence failures were dropped. (The good-image
  list and exclusion manifest from that validation are maintainer-internal.)
- Eval-image build → container → git baseline → edit → `git diff` submission loop
  works end-to-end on a 5-task Bedrock smoke (`flask-reuploaded`, `go-mail`,
  `validator.js` produced real patches; two pypdf tasks hit the cost cap).
- Grading loop verified: all three patches classified cleanly as
  `not resolved (fix incomplete/wrong)` — e.g. `flask-reuploaded`'s patch sanitized
  `folder` but missed the `name` path-traversal vector the hidden test checks. This
  is expected one-shot agent behaviour and confirms the eval→grade loop is sound.
