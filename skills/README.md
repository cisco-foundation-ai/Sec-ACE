# Skills

Tool-agnostic agent skills for **running** Sec-ACE (not for building it —
build-time skills are maintainer-internal). Each skill is a `SKILL.md` with YAML
frontmatter (`name`, `description`) and a step-by-step workflow an AI coding agent
(Claude Code, Codex, etc.) can follow.

### By audience

| Skill | Audience | Use it to |
|---|---|---|
| [`release-eval`](release-eval/SKILL.md) | **public user** | **Start here for a release run.** Babysit a v0.2.1 evaluation end to end: verify data, run both sweeps (CTF/exploit/defense targets from GHCR where available; GHSA built from source), recover from failures, render the leaderboard. Covers the full 1,294-env release. |

### Detailed backends (shared)

| Skill | Use it to |
|---|---|
| [`workflow`](workflow/SKILL.md) | The whole journey map: download + verify data, explore a sample env, run the evaluations, build the leaderboard. |
| [`run-eval`](run-eval/SKILL.md) | Run the CTF/defense/exploit sweep: launch, tune throughput, monitor, kill, recover from mid-run failures, rerun, confirm completeness. Honors `PREBUILT=auto\|1\|0` for GHCR target-image pulls. |
| [`ghsa-eval`](ghsa-eval/SKILL.md) | Run the GHSA agent and **grade it locally** (rebuild repo + apply patch + hidden test) — prebuilt-image reuse, concurrency tuning, no API token. |

## How agents load these

- **Any agent:** point it at `skills/<name>/SKILL.md` and follow the workflow.
  These are plain Markdown — no tool-specific runtime required.
- **Claude Code:** it auto-discovers skills under `.claude/skills/`. This repo
  keeps the canonical copies here in `skills/` (so Codex and others share them)
  and bridges Claude Code with a local symlink:

  ```bash
  ln -s ../skills .claude/skills      # run once per clone; .claude/ is gitignored
  ```

  After that they're invocable as `/release-eval`, `/workflow`, `/run-eval`, and `/ghsa-eval`.

## Shared conventions

- The data root is always the `DATA_ROOT=<path>` environment variable — users
  download the benchmark data anywhere; nothing assumes it lives in the checkout.
- The public release is the **release split** only — point `DATA_ROOT` at the
  extracted data and run by family (`ctf` / `exploit` / `defense`); the public
  runner has no "wave"/lane selectors.
- Results always land under the code checkout at `results/<class>/<slug>/`.
