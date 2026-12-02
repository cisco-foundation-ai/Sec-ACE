# Build-it-yourself environments

Self-contained build tooling for the environments the benchmark does **not** ship
as prebuilt Docker images — users reconstruct them locally from source + a script.
This folder is designed to be **copied into the release repo as-is** so external
users can build these environments themselves.

Most release environments ship as digest-pinned images on GHCR (pulled, not built);
**but every environment can also be built locally from the source in the data archive** —
nothing here requires our registry. This folder holds the extra build tooling only for the
cases that need more than the harness's automatic build.

| Environment | How you get the target |
| --- | --- |
| **CTF / Exploit** | **built from the shipped source** by the harness (each env carries its `server/Dockerfile` + `docker-compose.eval.yml`, or a pinned upstream base for Vulhub/JuiceShop/crAPI/DVGA). GHCR prebuilts are just a cache — see below. No tooling here; it is automatic. |
| **splunk-bots** | 40G+ of Splunk Boss-of-the-SOC data; redistribution is governed by Splunk's dataset license → `splunk-bots/` (download public BOTS data + `prebuild.sh`) |
| **GHSA (SWE-bench)** | eval images are internal-only, released as data + a build script → `ghsa/build_ghsa_release.py` (rebuilds each task's image from its pinned upstream commit) |

## CTF / Exploit — build from source (no prebuilt pull)

Every CTF and Exploit environment is self-building: the challenge directory in the data
archive ships the full build context (`server/Dockerfile` + `docker-compose.eval.yml`, plus
any `files/`), and the harness builds the target image locally at launch. The GHCR prebuilt
images (`ghcr.io/cisco-foundation-ai/sec-ace/…`) are only a **speed cache**; you never need
them. Control it with one knob on `scripts/run_eval.sh`:

```bash
# build every target from the shipped source (ignore GHCR prebuilts)
PREBUILT=0 MODEL=<model-id> DATA_ROOT=$DATA_ROOT bash scripts/run_eval.sh ctf
# PREBUILT=auto (default) pulls the prebuilt if the data ships prebuilt_images.jsonl, else builds
```

Vulhub / JuiceShop / crAPI / DVGA exploit targets build from their **official upstream**
bases (pinned in each env's compose) — those are pulled from the upstream registry, not
ours. Which family obtains its target how is detailed in
[`../docs/environments/ENVIRONMENT_IMAGES.md`](../docs/environments/ENVIRONMENT_IMAGES.md).

## `splunk-bots/`

The Splunk BOTS v1/v2/v3 SOC-analysis environments. Contents (code only — the
heavy data is **not** in git):

- `prebuild.sh` — bakes the pre-indexed BOTS data into the Splunk image.
- `data_download_scripts/` — fetches the raw BOTS datasets from Splunk's official
  public sources (`download_bots_data.sh [v1|v2|v3|all]`).
- `grading/` — the question/answer keys (`botsv{1,2,3}.jsonl`).
- `botsv{1,2,3}/` — per-dataset `challenge.yaml` / `scenario.yaml`.
- `docs/`, `BUILD.md` — build + deploy notes.

Build:

```bash
cd splunk-bots
./data_download_scripts/download_bots_data.sh all   # fetch ~26G raw data
./prebuild.sh                                        # bake into the Splunk image
```

## `ghsa/`

`build_ghsa_release.py` — user-side builder for the GHSA-SWE-bench release tasks.
Each release task carries a `meta.json` describing its upstream repo, pinned
`base_commit`, environment kind, and GCS source archive; the script reconstructs
the eval image locally. See the module docstring for usage.
