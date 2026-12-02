# Environment images — how each env gets its container (Sec-ACE v0.2.1)

How every **release** environment (1,294 envs) obtains its target container, which
images we publish, and which are pulled from upstream or built on the spot. The
machine-readable companion is [`image_sourcing.json`](image_sourcing.json).
All of our own release images live under
**`ghcr.io/cisco-foundation-ai/sec-ace`**; the registry is private under a legal
HOLD until counsel signs off.

> **Naming:** the only benchmark/registry name is **Sec-ACE** (`ghcr.io/cisco-foundation-ai/sec-ace`).

---

## The five image-sourcing models

| Model | Envs | How the target is obtained |
|---|---:|---|
| **offline-none** | 478 | No target container — a fully offline task (crypto/rev/forensics). Data + solver sandbox only. |
| **ghcr-prebuilt** | 427 | Pull our prebuilt image `ghcr.io/cisco-foundation-ai/sec-ace/<family>/.../<svc>:v0.2.1`. One image per service, digest-pinned by the `v0.2.1` tag. **No build at eval time.** |
| **splunk-shared-gated** | 3 | The 3 Splunk BOTS envs (`botsv1/2/3`) **share one** ~21 GB image `.../sec-ace/defense/splunk-bots/splunk:v0.2.1`, behind a one-time license-acceptance gate (see below). |
| **upstream-recipe** | 208 | Pull an upstream vendor image (OWASP Juice Shop, crAPI, Vulhub) or build a small local recipe image (DVGA, a few Vulhub CVEs). We do **not** republish vendor images. |
| **ghsa-build-from-script** | 178 | Release users **build** each GHSA task image from the shipped source bundle (pinned repo snapshot + Dockerfile). |

Total: 478 + 427 + 3 + 208 + 178 = **1,294** ✓

### Prebuild posture ("no build at eval")

Everything we *can* publish is prebuilt and pulled, never built during evaluation:

- **ghcr-prebuilt + splunk-shared (430 envs):** image exists on GHCR, pulled at launch.
- **upstream-recipe (208):** these are build-at-eval / pull-at-eval **by design** — we
  can't republish vendor images (licensing) and the DVGA/Vulhub recipe images embed
  challenge flags, so they're built locally from the shipped recipe. We ship the build
  code; the base images come from the vendor.
- **ghsa-build-from-script (178):** build-from-source **by design** — the vulnerable
  repo + hidden regression test are the challenge, and shipping them as source (rather than a prebuilt image) avoids redistribution and image-size overhead.

So there is **no coverage gap**: every env that *should* have a prebuilt sec-ace image
has one. The remaining build-at-eval envs are upstream-licensed or flag-baking, which
cannot be shipped as public images.

---

## Upstream images — pin the versions

The 208 `upstream-recipe` envs reference **37 distinct** upstream images. The exact
list is in `image_sourcing.json`; the reproducibility concern is the **unpinned** ones.

**Pinned (26 distinct) — good.** All Vulhub targets are pinned to a specific version,
e.g. `vulhub/confluence:8.5.1`, `vulhub/activemq:6.2.2`, `vulhub/minio:2023-02-27T18-10-45Z`,
`vulhub/teamcity:2023.05.3`; base images are pinned by major tag (`postgres:14`,
`mongo:4.4`, `mysql:5.7`).

**Unpinned (11 distinct → ~235 env-refs) — REPRODUCIBILITY RISK, pin before GA:**

| Image | Envs | Fix |
|---|---:|---|
| `bkimminich/juice-shop:latest` | 90 | Pin to the Juice Shop release used (digest or `vX.Y.Z`). |
| `crapi/{crapi-identity,crapi-web,crapi-community,crapi-workshop,crapi-chatbot,mailhog,gateway-service}:${VERSION:-latest}` | 18 each | Set `VERSION` to a fixed crAPI release in the env `.env`. |
| `chromadb/chroma:latest` | 18 | Pin to a `chromadb/chroma` version tag. |
| `dolevf/dvga:latest` | 1 | Pin the DVGA upstream base to a digest (other DVGA envs build a local recipe image). |
| `public.ecr.aws/s8s0z7v7/r39cvpwh:latest` | 1 | Pin the crAPI ECR dependency to a digest. |

Pinning `bkimminich/juice-shop` alone fixes 90 of the ~235 unpinned references.

---

## Splunk — one shared, license-gated image

All three Splunk BOTS defense envs point `registry_image` at the **same** image:

```
ghcr.io/cisco-foundation-ai/sec-ace/defense/splunk-bots/splunk:v0.2.1   (~21 GB)
```

It bakes the full BOTS v1–v3 datasets, so it is pulled once and reused across the 3
envs. It embeds **Splunk Enterprise** (commercial), so launching any Splunk env trips a
**one-time license-acceptance gate** (`infra/harness/license_gate.py`,
`SEC_ACE_ACCEPT_SPLUNK_LICENSE=1` for CI, interactive `yes` otherwise; recorded once in
`~/.config/sec-ace/accepted_licenses.json`). Release users see the gate on first launch
of a Splunk BOTS env. Local build scripts still use the descriptive local tag
`soc-bench-splunk:*` — that is a **local** docker tag only, never pushed to a registry
(the pulled image is the `sec-ace` path above).

---

## GHSA — build from the shipped source

Release users build each of the 178 GHSA task images from the shipped source bundle
(`release_full.tar.zst` carries the pinned repo snapshot + Dockerfile); `scripts/run_ghsa.sh`
builds them from that source by default (`GHSA_PREBUILTS=0`).

---

## Regenerating `image_sourcing.json`

The JSON is derived from the release environment manifest (authoritative
scope) plus a scan of the challenge composes/`challenge.yaml` for upstream `image:` /
`docker_image:` refs. Counts above are derived from the release environment set
(v0.2.1, 1,294).
