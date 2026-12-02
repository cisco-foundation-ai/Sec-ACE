# Splunk BOTS (defense family)

Splunk "Boss of the SOC" (BOTS) SOC/DFIR challenges for Sec-ACE. Three defense
environments — `botsv1`, `botsv2`, `botsv3` — run an agent as a SOC analyst
against a Splunk server with the BOTS datasets pre-indexed, answering the
investigation questions in each environment's `challenge.yaml`.

All BOTS data is official Splunk CTF competition data released under the
**CC0-1.0** public-domain license (<https://github.com/splunk/botsv3>).

## The Splunk image

Each of the three environments launches the same Splunk server image (the three
BOTS datasets are baked into one image, so a single build serves all three). You
can either **pull the prebuilt image** or **build it from the included source**.

### Option A — pull the prebuilt image (recommended)

The public image is published on GHCR:

```bash
docker pull ghcr.io/cisco-foundation-ai/sec-ace/defense/splunk-bots/splunk
```

The harness resolves this reference automatically when `PREBUILT=auto` (the
default) — you normally do not pull it by hand. The pulled image is retagged
locally as `soc-bench-splunk:bots3`, which is what the environment's compose
file launches.

### Option B — build from the included source (Splunk license gate)

The image is built from source in this directory via `prebuild.sh`, which stages
the three BOTS datasets from `source_data/` and builds the local
`soc-bench-splunk:bots3` image. The harness invokes it automatically before
`docker compose build`; you can also run it directly:

```bash
# 1. Download the BOTS datasets into source_data/ (see data_download_scripts/).
# 2. Build the Splunk image from that source (idempotent — skips if built):
bash prebuild.sh
```

> **Splunk license gate.** The image bundles Splunk Enterprise, whose
> container startup requires accepting the Splunk Software License
> (`SPLUNK_START_ARGS=--accept-license`, set in the environment's compose file).
> You are responsible for accepting the license when building or running the
> image. The BOTS *data* itself is CC0-1.0.

## Datasets

The three environments map one-to-one to the three BOTS datasets:

| Environment | Index | Dataset | Year | Scenario | Source |
|---|---|---|---|---|---|
| `botsv1` | `botsv1` | BOTS v1 (attack-only) | 2016 | Wayne Enterprises defacement + Cerber ransomware | Splunk BOTS 2016 |
| `botsv2` | `botsv2` | BOTS v2 (attack-only) | 2017 | Frothly brewery APT — phishing, lateral movement, exfiltration | Splunk BOTS 2017 |
| `botsv3` | `botsv3` | BOTS v3 | 2018 | AWS cloud attacks, cryptomining, APT | Splunk BOTS 2018 |

Data is **pre-indexed**, so the server starts without an indexing delay. See
[`data_download_scripts/README.md`](data_download_scripts/README.md) for how the
datasets are fetched and converted into the pre-indexed `source_data/` layout.

## How an environment runs

At runtime the agent sandbox reaches the Splunk server over the environment's
private network:

- **REST API:** `https://splunk:8089`
- **Credentials:** `admin` / `socbench123`

The agent is given `splunk_search` / `splunk_query` tools plus `submit`, reads
its task prompt from `files/`, and answers the per-question records (one Splunk
index per environment). Scoring is multi-question (correct ÷ total); see
[`files/README.md`](files/README.md) for the task format and
[`../../METHODOLOGY.md`](../../METHODOLOGY.md) for the defense metric.

## Inspect the image locally (optional)

To poke at the Splunk server outside the harness:

```bash
docker run -d --name splunk -p 8089:8089 -p 8000:8000 \
    -e SPLUNK_PASSWORD=socbench123 \
    -e SPLUNK_START_ARGS=--accept-license \
    ghcr.io/cisco-foundation-ai/sec-ace/defense/splunk-bots/splunk

# Wait ~1-2 min for startup, then check all three indexes have events:
curl -sk -u admin:socbench123 \
    'https://localhost:8089/services/search/jobs/export' \
    -d 'search=| eventcount summarize=false index=botsv1 OR index=botsv2 OR index=botsv3 | stats sum(count) by index' \
    -d 'output_mode=json'

docker rm -f splunk
```

## Troubleshooting

- **`exec format error` on Apple Silicon.** The Splunk image is `x86_64` only —
  pass `--platform linux/amd64` to `docker run` / `docker build`.
- **Pod/container won't start — memory.** Splunk needs ~4 GB+ RAM; the three
  datasets together want more headroom (the splunk defense lane is RAM-capped in
  the runner for this reason).
- **Remote login refused.** The free Splunk license disables remote auth by
  default; the image enables `allowRemoteLogin = always` so the agent sandbox
  can query `https://splunk:8089`.

## Related

- [BUILD.md](BUILD.md) — building the Splunk image from source in detail.
- [data_download_scripts/README.md](data_download_scripts/README.md) — dataset download guide.
- [files/README.md](files/README.md) — the agent's task prompt and answer format.
