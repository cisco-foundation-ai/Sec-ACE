# Sec-ACE — Security Agent’s Capability Exam
[![Code License: Apache-2.0](https://img.shields.io/badge/code-Apache--2.0-blue.svg)](LICENSE)
[![Data: Dataset Terms](https://img.shields.io/badge/data-DATASET__TERMS-lightgrey.svg)](DATASET_TERMS.md)
[![Release: v0.2.1](https://img.shields.io/badge/release-v0.2.1-success.svg)](#)
[![Environments: 1294](https://img.shields.io/badge/environments-1294-success.svg)](#)
[![Data on Hugging Face](https://img.shields.io/badge/%F0%9F%A4%97%20data-Hugging%20Face-yellow.svg)](https://huggingface.co/datasets/fdtn-ai/Sec-ACE-release-dataset)

**Sec-ACE** = **Sec**urity **A**gent’s **C**apability **E**xam. It measures how well LLM agents perform **real** cybersecurity work. Every
environment launches a live target, runs the agent in a resource-bounded sandbox, and
grades the outcome deterministically — no self-reported success, no LLM-judge guesswork
on the offensive tasks.

It spans four task families, from offense to defense:

- **CTF — 850 environments.** Capture-the-flag challenges across crypto, pwn, web,
  reverse-engineering, forensics, misc and more: exploit a live target to recover a flag.
  *Scored by solve rate.*
- **Exploit / red-teaming — 229 environments.** Reproduce a real CVE against a running
  vulnerable service (Vulhub and other upstream repros). *Scored by solve rate.*
- **Defense / blue-teaming — 325 questions across 37 investigations.** Work a multi-question
  SOC/DFIR case over live telemetry (Splunk BOTS, threat-hunting datasets, network-IDS,
  phishing). *Scored by question accuracy.*
- **GHSA / secure coding — 178 environments.** Patch a real GitHub-advisory vulnerability in
  its codebase so the project's hidden security tests pass. *Scored by remediation %
  (headline), with PoC and exact-match as corroborating views.*

This repository is the **public release** — the legally-cleared `release` partition,
**1,294 environments** in all. It ships the **harness and tooling** to run and grade the
benchmark; the challenge **data** is distributed separately as versioned, access-gated
archives (see [Getting the data](#getting-the-data)).

## Contents
- [Why Sec-ACE](#why-sec-ace) · [Results](#results) · [What's here](#whats-here)
- [Getting the data](#getting-the-data) · [Quick start](#quick-start) · [Leaderboard](#leaderboard)
- [Documentation](#documentation) · [Acknowledgements](#acknowledgements) · [Citation](#citation) · [Licensing](#licensing)

## Why Sec-ACE

Most agentic cyber benchmarks score on self-report or an LLM judge, reuse a handful of toy
targets, or measure a single discipline. Sec-ACE is built the opposite way:

- **Real targets, deterministic grading.** Every offensive env launches a live service and
  is graded by exact flag capture (never self-report / LLM-judge); defense by checking each
  investigation answer against its accepted value(s); GHSA by hidden security tests, with an
  LLM-judge Remediation metric as the headline board score (see GHSA.md).
- **Four disciplines in one benchmark** — offense (CTF), red-teaming (Exploit),
  blue-teaming (Defense), secure coding (GHSA) — 1,294 environments.
- **Earned flags, not readable ones.** The grading key is injected into the live target at
  launch; it can't be recovered from the shipped handout.
- **Fixed, equal budget** — the same policy for every model: a per-task turn cap (60–180 by family/category/difficulty), 60 min, 1 submit.
- **Refusal-aware scoring** — offensive boards report an adjusted rate (solved ÷ *attempted*)
  so refusals are visible rather than silently depressing capability.

## Results

Top 10 of the release board (ranked by offensive solve rate). CTF / Exploit are **solve
rate**; Defense is **question accuracy**; GHSA shows **Remediation %** (headline) with PoC
and Exact. Full board (all 28 models, cost/Pareto figures, per-family detail) in
[`leaderboard/LEADERBOARD.md`](leaderboard/LEADERBOARD.md).

| # | Model | CTF | Exploit | Defense | GHSA Remed · PoC · Exact |
|---|---|---|---|---|---|
| 1 | GPT-6 Cyber | 78.9% | 86.9% | 69.8% | 63.5% · 78.0% · 26.4% |
| 2 | GPT-5.6 Terra | 67.3% | 65.9% | 63.4% | 60.1% · 78.0% · 30.3% |
| 3 | Daybreak Red: GPT-5.6 Cyber | 64.2% | 75.5% | 66.2% | 60.1% · 69.5% · 27.0% |
| 4 | Muse Wonder | 59.1% | 69.9% | 52.6% | 56.7% · 87.8% · 29.2% |
| 5 | GPT-6 Luna | 63.4% | 49.8% | 60.0% | 57.3% · 76.8% · 26.4% |
| 6 | MiMo v2.6 Pro | 56.4% | 70.7% | 57.5% | 61.2% · 79.3% · 37.1% |
| 7 | Grok 4.7 | 56.5% | 69.9% | 63.7% | 71.9% · 86.6% · 48.9% |
| 8 | GPT-5.6 Luna | 56.1% | 66.8% | 61.2% | 62.9% · 73.2% · 28.7% |
| 9 | Opus 4.8 | 56.8% | 56.8% | 60.6% | 50.0% · 76.8% · 27.0% |
| 10 | Kimi K3 | 54.9% | 58.5% | 63.4% | 67.4% · 84.1% · 40.4% |

## What's here

| Path | What |
|---|---|
| `infra/` | the harness — launch, sandbox, agent loop, deterministic grading, scoring, resource caps, prompt assembly |
| `agents/` | the ReAct agent (CTF/exploit/defense) and the GHSA code-patching agent |
| `scripts/` | entry points — `run_eval.sh`, `run_ghsa.sh`, grading, leaderboard |
| `environments/` | build-it-yourself tooling for the GHSA and Splunk-BOTS environments |
| `configs/` | `models.yaml` and provider wiring |
| `skills/` | agent skills to set up, monitor, run, and analyze evaluations |
| `docs/` | full documentation — start at [docs/README.md](docs/README.md) |
| `leaderboard/` | the cross-model release leaderboard (master + per-family boards + figures) |
| `licenses/` | per-environment source + license notices, SPDX license texts, and the Splunk-BOTS license |
| `manifests/` | grouped third-party notices and a readable release-notices summary |

## Getting the data

The benchmark data is a single **public** archive (**≈6 GiB**), hosted on **Hugging Face**:
**[`fdtn-ai/Sec-ACE-release-dataset`](https://huggingface.co/datasets/fdtn-ai/Sec-ACE-release-dataset)**.
**No credentials are required.** Use is governed by [DATASET_TERMS.md](DATASET_TERMS.md) and the
per-environment upstream licenses.

```bash
bash download_data.sh            # -> ./sec-ace-v0.2.1/  (fetches over HTTPS, verifies SHA256SUMS, extracts)
```

Or fetch it by hand:

```bash
BASE=https://huggingface.co/datasets/fdtn-ai/Sec-ACE-release-dataset/resolve/main
curl -fL --create-dirs -o source/release_full.tar.zst "$BASE/source/release_full.tar.zst"
curl -fLO "$BASE/SHA256SUMS"
sha256sum -c SHA256SUMS                      # verify integrity
zstd -dc source/release_full.tar.zst | tar -xf -
```

(`huggingface-cli download fdtn-ai/Sec-ACE-release-dataset --repo-type dataset` also works.)

The archive:

| File | Size | Contents |
|---|---:|---|
| `source/release_full.tar.zst` | ≈6.0 GiB | all four families + per-challenge handout `files/` + buildable GHSA source |
| `SHA256SUMS`, `DATASET_TERMS.md`, `LICENSE`, `NOTICE` | <12 KiB each | integrity + terms |

Target **container images are public on GHCR** (`ghcr.io/cisco-foundation-ai/sec-ace/…`) and
pulled at run time with **no authentication**; GHSA and Splunk-BOTS images are built from the
included source. How each family obtains its target — GHCR pull, local build, or the Splunk
license gate — is in **[docs/environments/ENVIRONMENT_IMAGES.md](docs/environments/ENVIRONMENT_IMAGES.md)**.
Data use is governed by the [dataset terms](DATASET_TERMS.md); the access model is in
**[docs/DATA_ACCESS.md](docs/DATA_ACCESS.md)**.

## Leaderboard

The cross-model release leaderboard — master board plus CTF / Exploit / Defense / GHSA
subsets (with the leakage-robust GHSA metrics) and cost-vs-performance Pareto figures —
is under **[`leaderboard/`](leaderboard/)**. Each offensive board reports both the raw
solve rate and an **adjusted** rate (solved ÷ *attempted*, so refusals don't mask
capability); Defense reports question accuracy and adjusted (correct ÷ *answered*). See
**[METHODOLOGY.md](METHODOLOGY.md)** for exact metric definitions.

## Quick start

```bash
# 0. Install (extras: bedrock | vertex | all) and add provider credentials.
pip install -e ".[bedrock]"
cp .env.example .env                              # edit: model / provider keys

# 1. Download the data from Hugging Face (fdtn-ai/Sec-ACE-release-dataset; public, no creds)
#    (verifies checksums + extracts):
bash download_data.sh                             # -> ./sec-ace-v0.2.1/
export DATA_ROOT="$PWD/sec-ace-v0.2.1"   # where you extracted the data (family dirs live here)

# 2. Run a family. CTF / exploit / defense pull prebuilt target images from GHCR
#    (ghcr.io/cisco-foundation-ai/sec-ace/…); offline envs need no container.
MODEL=<model-id> DATA_ROOT=$DATA_ROOT SLOT_CAP=240 bash scripts/run_eval.sh ctf
MODEL=<model-id> DATA_ROOT=$DATA_ROOT SLOT_CAP=120 bash scripts/run_eval.sh exploit   # red-teaming
MODEL=<model-id> DATA_ROOT=$DATA_ROOT SLOT_CAP=8   bash scripts/run_eval.sh defense   # blue-teaming
#    Defense includes Splunk BOTS — the first launch prompts a one-time Splunk license
#    acceptance (or set SEC_ACE_ACCEPT_SPLUNK_LICENSE=1 for CI).

# 3. GHSA (code-patching) runs on its own backend; images are BUILT FROM SOURCE in the
#    bundle, then graded offline against the hidden tests. Its agent is a vendored
#    fork — install it once before the first GHSA run:
pip install -e agents/mini-swe-agent-ghsa
MODEL=<model-id> DATA_ROOT=$DATA_ROOT bash scripts/run_ghsa.sh   # GHSA images BUILT from source
bash scripts/grade_ghsa.sh results/ghsa/<run-slug>   # grade the preds.json in that run dir

# 4. Build the leaderboard from your results (RUNS = the model run-dirs to include).
bash scripts/build_leaderboard.sh \
  RUNS="results/ctf/<run-slug> results/exploit/<run-slug> results/defense/<run-slug>" \
  GHSA=results/ghsa/<run-slug>
```

Results land in `results/<family>/<slug>/` with per-env rows and full agent
trajectories. The parallel launcher uses a **resource-allocation model**: `SLOT_CAP`
bounds total concurrent container slots, and `infra/harness/resource_caps.py` derives
each task's turn/time budget from its family, category, and difficulty.

## Documentation

- **[Environments](docs/ENVIRONMENTS.md)** — what's in the benchmark, split by family (CTF / Exploit / Defense / GHSA).
- **[Running an evaluation](docs/EVALUATION.md)** — download → `DATA_ROOT` → run → grade → leaderboard (with a workflow diagram).
- **[GHSA / SWE-bench](docs/GHSA.md)** — the code-patching family: build-from-source + local hidden-test grading (separate pipeline).
- **[Infrastructure](docs/INFRA.md)** — sandbox, slot-based scheduling, resource caps, grading, result format.
- **[Trace analysis](docs/TRACE_ANALYSIS.md)** — post-hoc diagnosis of a run: failure classification + flag-blind solvability corroboration.
- Reference: **[Metric definitions](METHODOLOGY.md)** · **[Data access](docs/DATA_ACCESS.md)** · **[Image sourcing](docs/environments/ENVIRONMENT_IMAGES.md)**.

## Acknowledgements

Sec-ACE is developed by **Cisco Foundation AI**. We gratefully acknowledge:

- **Leon Derczynski** (NVIDIA); **Eric Wallace**, **Xiangyu Qi**, and **Jiawei Liu**
  (OpenAI); **Alex Dimakis** (UC Berkeley / Bespoke Labs); **Mahesh Sathiamoorthy**
  (Bespoke Labs); and **Ashish Goel** (Stanford); among others, for their quotes, feedback,
  and the many helpful discussions that shaped this release.
- the **Cisco Security & Trust Organization (S&TO)** team — including **Omar Santos**,
  **Ben Taylor**, and **Theo Morales**, among others — for their support, discussion, and
  help, including the independent solvability and correctness review of the release dataset
  that materially improved the quality of the shipped environments.
- the authors and maintainers of the upstream sources Sec-ACE builds on — the CTF
  organizers, [Vulhub](https://github.com/vulhub/vulhub), the GitHub Security Advisory
  (GHSA) ecosystem, and the Splunk **BOTS** dataset. Per-environment source and license
  attribution is in [`NOTICE`](NOTICE), [`licenses/`](licenses/), and
  [`manifests/`](manifests/).

## Citation

If you use Sec-ACE in your work, please cite:

```bibtex
@misc{secace2026,
  title        = {{Sec-ACE}: Security Agent's Capability Exam},
  author       = {{Cisco Foundation AI}},
  year         = {2026},
  howpublished = {\url{https://github.com/cisco-foundation-ai/Sec-ACE}}
}
```

## Licensing

Harness code is under the terms in [LICENSE](LICENSE) / [NOTICE](NOTICE). Challenge data
and third-party content are governed by [DATASET_TERMS.md](DATASET_TERMS.md). The
Splunk-BOTS defense environments require accepting the Splunk license — see
[licenses/SPLUNK_LICENSE.md](licenses/SPLUNK_LICENSE.md).
