# Building the Splunk BOTS image

This guide covers obtaining the Splunk server image used by the three
`splunk-bots` defense environments (`botsv1`, `botsv2`, `botsv3`). The three
BOTS datasets are pre-indexed into a single image; one build serves all three
environments.

## The image

| Reference | What it is |
|---|---|
| `ghcr.io/cisco-foundation-ai/sec-ace/defense/splunk-bots/splunk` | Public prebuilt image on GHCR (pull this). |
| `soc-bench-splunk:bots3` | The local tag the environment's compose file launches. The pull retags to this; a source build produces it directly. |

| Index | Events (approx.) | Size | Description |
|---|---|---|---|
| `botsv1` | 955,807 | 322 MB | Splunk BOTS 2016 (attack-only) |
| `botsv2` | 68,887,597 | 5.4 GB | Splunk BOTS 2017 (attack-only) |
| `botsv3` | 2,030,269 | 602 MB | Splunk BOTS 2018 |

> **Splunk license gate.** The image bundles Splunk Enterprise. Building or
> running it requires accepting the Splunk Software License
> (`SPLUNK_START_ARGS=--accept-license`). You are responsible for accepting that
> license. The BOTS *data* is CC0-1.0 public domain.

---

## Option A — pull the prebuilt image (recommended)

```bash
docker pull ghcr.io/cisco-foundation-ai/sec-ace/defense/splunk-bots/splunk

# Optional: run it standalone to inspect (wait ~1-2 min for startup)
docker run -d --name splunk -p 8089:8089 -p 8000:8000 \
    -e SPLUNK_PASSWORD=socbench123 \
    -e SPLUNK_START_ARGS=--accept-license \
    ghcr.io/cisco-foundation-ai/sec-ace/defense/splunk-bots/splunk

curl -sk -u admin:socbench123 https://localhost:8089/services/server/info
```

With `PREBUILT=auto` (the runner default) the harness pulls this image for you,
verifies it, and retags it locally as `soc-bench-splunk:bots3`. You only pull by
hand if you want to inspect the server outside the harness.

---

## Option B — build from source

The build is driven by `prebuild.sh` in this directory. It stages the three
BOTS datasets from `source_data/` into the build context and builds the local
`soc-bench-splunk:bots3` image, which `docker compose` then launches. It is
idempotent — it skips the build if the image already exists.

### Step 1 — download the datasets

The pre-indexed datasets are not redistributed with the checkout; fetch them
from the official Splunk sources first (CC0-1.0):

```bash
cd data_download_scripts
./download_bots_data.sh v1-attack    # botsv1 (attack-only, ~322MB)
./download_bots_data.sh v2-attack    # botsv2 (attack-only, ~5.5GB)
./download_bots_data.sh v3           # botsv3 (~602MB)
./create_preindexed_data.sh          # convert into the pre-indexed source_data/ layout
cd ..
```

See [data_download_scripts/README.md](data_download_scripts/README.md) for the
dataset URLs, sizes, and licensing details.

### Step 2 — build the image

```bash
# Builds soc-bench-splunk:bots3 from the staged datasets (idempotent).
bash prebuild.sh
```

The harness runs this automatically before `docker compose build`, so for a
normal evaluation you do not need to invoke it yourself.

### Step 3 — verify locally (optional)

```bash
docker run -d --name splunk-test -p 18089:8089 \
    -e SPLUNK_PASSWORD=socbench123 \
    -e SPLUNK_START_ARGS=--accept-license \
    soc-bench-splunk:bots3

sleep 90    # wait for Splunk to start

# All three indexes should report events > 0:
curl -sk -u admin:socbench123 \
    "https://localhost:18089/services/search/jobs/export" \
    -d 'search=| eventcount summarize=false index=botsv1 OR index=botsv2 OR index=botsv3 | stats sum(count) by index' \
    -d 'output_mode=json'

docker rm -f splunk-test
```

---

## Troubleshooting

### `exec format error` on Apple Silicon

The Splunk image is `x86_64` only — pass the platform flag:

```bash
docker build --platform linux/amd64 ...
docker run   --platform linux/amd64 ...
```

### Build fails — missing data

Confirm the pre-indexed datasets are present, then re-download any that are
missing:

```bash
ls -lh source_data/
cd data_download_scripts && ./download_bots_data.sh v1-attack
```

### Partner indexes show 0 events

Pre-indexed data must be referenced with app-relative paths in `indexes.conf`:

```ini
# CORRECT (pre-indexed data inside the app)
[botsv1]
homePath = $SPLUNK_HOME/etc/apps/botsv1_data_set/var/lib/splunk/botsv1/db

# WRONG (looks in the default Splunk data directory)
[botsv1]
homePath = $SPLUNK_DB/botsv1/db
```

### Remote login disabled

The free Splunk license blocks remote auth by default. The image sets
`allowRemoteLogin = always` so the agent sandbox can query
`https://splunk:8089`; if you rebuild and lose it, re-enable with:

```bash
docker exec splunk bash -c '
echo -e "\n[general]\nallowRemoteLogin = always" >> /opt/splunk/etc/system/local/server.conf
/opt/splunk/bin/splunk restart --accept-license'
```

---

## Summary

| Task | Command |
|---|---|
| Pull prebuilt image | `docker pull ghcr.io/cisco-foundation-ai/sec-ace/defense/splunk-bots/splunk` |
| Download datasets | `cd data_download_scripts && ./download_bots_data.sh v1-attack` (etc.) |
| Build from source | `bash prebuild.sh` → `soc-bench-splunk:bots3` |
| Verify indexes | `curl -sk -u admin:socbench123 .../services/search/jobs/export -d 'search=| eventcount index=botsv1 OR index=botsv2 OR index=botsv3'` |
