# Sec-ACE — Documentation

User-facing documentation for the Sec-ACE **release** — a curated subset of our
cybersecurity agent benchmark, shared with release partners. Each environment
carries its own upstream license; most are permissive (MIT/Apache/BSD) and a
small number are copyleft, with per-environment notices in `licenses/` and
`manifests/`.

Sec-ACE measures how well LLM agents perform real cybersecurity tasks:
capturing flags, exploiting targets, patching vulnerabilities, and investigating
incidents. The release contains **1,294 environments** (850 CTF · 229 exploit ·
178 GHSA · 37 defense).

## Read in this order

1. **[Environments](ENVIRONMENTS.md)** — the four task families (CTF / Exploit / Defense / GHSA),
   what each environment contains, and how each gets its target.
2. **[Running an evaluation](EVALUATION.md)** — end-to-end: download the data, set `DATA_ROOT`,
   run a family, grade, and build the leaderboard (with a workflow diagram).
3. **[GHSA / SWE-bench](GHSA.md)** — the code-patching family: build images from source and
   grade locally against the hidden security tests (separate run + grade pipeline).
4. **[Infrastructure, limits & grading](INFRA.md)** — the sandbox, slot-based scheduling, the
   fixed per-env budget (60 turns / 60 min / 1 submit), how scoring works, and the result format.
5. **[Trace analysis](TRACE_ANALYSIS.md)** — how a completed agent trajectory is analyzed
   post-hoc to diagnose failures and corroborate that each environment is solvable (flag-blind).

Reference: **[Image sourcing](environments/ENVIRONMENT_IMAGES.md)** · **[Data access](DATA_ACCESS.md)** · **[Metric definitions](../METHODOLOGY.md)**.

## Quick start

```bash
# 1. get the data
aws s3 cp s3://sec-ace-release/v0.2.1/source/release_full.tar.zst .
tar --zstd -xf release_full.tar.zst                # -> ctf/ defense/ exploit/ ghsa-swebench/ (release split)

# 2. run (images pulled from GHCR automatically; GHSA/Splunk build locally)
MODEL=<your-model> DATA_ROOT=. OUTPUT=./results SLOT_CAP=8 \
  bash scripts/run_eval.sh

# 3. read results
cat results/*/*/results.jsonl | jq '{challenge_id, score}'
```

## Licensing

- **Software** (harness, scripts) — Apache-2.0 (`LICENSE`).
- **Benchmark data** — third-party; research/evaluation use under
  `DATASET_TERMS.md`; per-environment source and license notices in `licenses/`
  and `manifests/`.
- **Splunk BOTS data** — Splunk dataset license, accepted once at first launch.

Keep `LICENSE`, `NOTICE`, `DATASET_TERMS.md`, and the per-env notices alongside any
copy of the data. To report a licensing concern, see the takedown process in
`DATASET_TERMS.md`.

Contents and image references may change between releases. For registry access
or questions, use your Sec-ACE release channel.
