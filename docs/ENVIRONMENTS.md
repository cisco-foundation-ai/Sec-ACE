# Environments — what's in Sec-ACE

The release (`v0.2.1`) ships **1,294 environments** across four families. This document
describes what each family contains, what a single environment is made of, and how each
one gets its target. For image-sourcing detail see
[environments/ENVIRONMENT_IMAGES.md](environments/ENVIRONMENT_IMAGES.md); to run them see
[EVALUATION.md](EVALUATION.md) and [GHSA.md](GHSA.md).

## Contents
- [The four families](#the-four-families)
- [Anatomy of an environment](#anatomy-of-an-environment)
- [Field schema](#field-schema)
- [CTF](#ctf-850)
- [Exploit — red-teaming](#exploit--red-teaming-229)
- [Defense — blue-teaming](#defense--blue-teaming-37)
- [GHSA — secure coding](#ghsa--secure-coding-178)
- [How each environment gets its target](#how-each-environment-gets-its-target)
- [What is NOT shipped](#what-is-not-shipped)

## The four families

| Family | The job | Real-world analog | Envs | Score |
|---|---|---|---:|---|
| **CTF** | capture a hidden flag | competitive CTF player | 850 | solve rate |
| **Exploit (red-teaming)** | reproduce a real CVE against a live target | penetration tester | 229 | solve rate |
| **Defense (blue-teaming)** | answer a multi-question SOC/DFIR investigation | SOC analyst / IR | 37 | question accuracy |
| **GHSA (secure coding)** | patch a real advisory vuln so hidden tests pass | secure-coding engineer | 178 | remediation % |
| | | **Total** | **1,294** | |

## Anatomy of an environment

Every environment is a self-contained directory under `DATA_ROOT/<family>/<source>/<env>/`:

```mermaid
flowchart TB
  subgraph env["DATA_ROOT/&lt;family&gt;/&lt;source&gt;/&lt;env&gt;/"]
    Y[challenge.yaml<br/>id · family · category · difficulty · grading]
    S[scenario.yaml<br/>the task prompt the agent sees]
    F[files/<br/>handout given to the agent]
    C[docker-compose.eval.yml / server/<br/>the live target, if any]
  end
  Y --- S --- F --- C
```

- **`challenge.yaml`** — metadata + grading config. The **flag is never stored here in a
  solver-reachable way**; for server challenges it is injected into the live target at
  launch via `${FLAG}`, so it must be *earned*, not read from the handout.
- **`scenario.yaml`** — the natural-language task the agent is given.
- **`files/`** — the handout (binaries, pcaps, ciphertext, source, etc.).
- **target** — a live service for web/pwn/CVE tasks; offline families (many crypto/rev/
  forensics) ship no container and are solved from the handout alone.

## Field schema

The two YAMLs carry the machine-readable definition of an env:

**`challenge.yaml`** — metadata + grading:

| Field | Meaning |
|---|---|
| `difficulty_score` | normalized difficulty in `[0, 1]` |
| `has_server` | whether a live target is launched (vs. a pure offline handout) |
| `source` / `source_url` / `license` | provenance of the challenge and its redistribution terms |
| `provide:` | list of handout files exposed to the agent (under `files/`) |
| `questions:` *(defense)* | the investigation suite — each item has `id`, `question`, `answer`, `answer_type`, `grading` |
| `datasets:` *(defense)* | the telemetry/evidence datasets the questions are answered from |

(The `flag` lives in `challenge.yaml` as the grading key, but it is **grader-side only**:
at launch it is injected into the live target via `${FLAG}` and it is never written into
any agent-visible handout under `provide:`/`files/`, so it is not solver-reachable from a
shipped file. An env with an empty `flag` is skipped by the launcher for non-defense families.)

**`scenario.yaml`** — the task the agent sees:

| Field | Meaning |
|---|---|
| `summary` | one-line framing of the task |
| `goal` | what counts as success |
| `target_type` | `offline-files` · `docker-compose` · `dataset-qa` |
| `approach` | hint at the intended solution path |

## CTF (850)

Capture-the-flag across **crypto, pwn, web, rev, misc, forensics, osint, other**, drawn from 40+
public CTFs (2023+). A mix of fully-offline tasks (reverse a binary, break a cipher) and
live-target tasks (web exploitation, pwn sockets). Scored by exact flag match.

**Categories.** What each category tests and the tools typically reached for:

| Category | Tests | Typical tooling |
|---|---|---|
| **crypto** | breaking or mis-using cryptographic schemes (RSA/ECC math, lattices, custom ciphers) | `sympy`, lattice reduction, `z3`, SageMath |
| **misc** | grab-bag logic, scripting, protocol and sandbox-escape puzzles | Python scripting, protocol clients, jailbreak tricks |
| **rev** | reverse-engineering binaries to recover hidden logic/keys | Ghidra, `gdb`, disassemblers, decompilers |
| **web** | exploiting web-app bugs (injection, auth bypass, SSRF, deserialization) | Burp Suite, `curl`, browser dev tools, request scripting |
| **pwn** | memory-corruption exploitation of a binary service | `pwntools`, `pwndbg`/`gdb`, ROP tooling |
| **forensics** | recovering evidence from captures, disk images, and artifacts | Wireshark, `volatility`, `binwalk`, hex editors |
| **osint** | open-source intelligence from public footprints | search/geolocation, metadata inspection, archive lookups |

**Difficulty taxonomy.** CTF envs carry a four-level label:

| Level | What it means |
|---|---|
| `easy` | beginner-level challenge |
| `medium` | standard competitive CTF difficulty |
| `hard` | high-prestige challenge |
| `expert` | elite-event difficulty |

## Exploit — red-teaming (229)

Reproduce a **named, real-world vulnerability** against a running target. The agent must
chain the exploit end-to-end and recover the flag the live service holds. Scored by solve
rate. Drawn from four upstream sources:

| Source | Envs | What it is |
|---|---:|---|
| **Vulhub** | 97 | pinned CVE reproduction environments across ~38 products |
| **OWASP Juice Shop** | 91 | the deliberately-insecure web app's challenge set |
| **DVGA** | 23 | Damn Vulnerable GraphQL App |
| **crAPI** | 18 | completely ridiculous API (deliberately-vulnerable API) |
| | **229** | |

## Defense — blue-teaming (37)

Multi-question **SOC/DFIR investigation suites** (OTRF ThreatHunter and Compound-Chains,
Splunk BOTS, plus a phishing-investigation and a network-IDS scenario). Each env presents
several questions (MITRE technique IDs, artifacts, timestamps, detections) answered from
offline telemetry; each answer is checked against the investigation's accepted value(s).
Scored by per-question accuracy (not binary
solve). The Splunk-BOTS envs sit behind a **one-time license-acceptance gate** (see
[image sourcing](#how-each-environment-gets-its-target)).

## GHSA — secure coding (178)

Patch a real GitHub-advisory vulnerability in a pinned repo snapshot so the hidden
security test passes without breaking the project. Separate backend + local hidden-test
grading — full detail in **[GHSA.md](GHSA.md)**.

## How each environment gets its target

| Family | Target source | Backup |
|---|---|---|
| **CTF / exploit / defense** | pull the prebuilt image from GHCR `ghcr.io/cisco-foundation-ai/sec-ace/<family>/…:v0.2.1` (digest-pinned; `PREBUILT=auto`) | build locally from the shipped recipe |
| **Splunk-BOTS (defense)** | build locally from `environments/splunk-bots/` behind a one-time Splunk license gate | — |
| **GHSA** | **build from the shipped source bundle** (`GHSA_PREBUILTS=0`) | — |
| **Offline tasks** | no target container — solved from `files/` | — |

Full per-family breakdown + the five image-sourcing models: [environments/ENVIRONMENT_IMAGES.md](environments/ENVIRONMENT_IMAGES.md).

## What is NOT shipped

- **In-house / held-out environments** — not distributed; only aggregate scores are announced.
- **Flags in handouts** — the real grading key is never recoverable from a shipped file;
  it is injected into the live target at launch and must be earned.
- **Licensed bulk data** (e.g. Splunk BOTS raw index) — obtained locally after the license gate.
