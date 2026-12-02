# Data Download Scripts

Scripts for downloading Sec-ACE datasets. All data is downloaded to `../source_data/`.

## Data Sources Overview

| Dataset | Type | Size | Index | Status |
|---------|------|------|-------|--------|
| BOTSv1 | Pre-indexed Splunk | ~322MB (attack-only) | `botsv1` | ✅ Available |
| BOTSv2 | Pre-indexed Splunk | ~5.5GB (attack-only) | `botsv2` | ✅ Available |
| BOTSv3 | Pre-indexed Splunk | ~600MB | `botsv3` | ✅ Available |
| Okta | JSON export | 288MB (137K events) | `okta` | ✅ Downloaded |
| Dragos | JSON export | 2.1MB (1,724 events) | `dragos` | ✅ Downloaded |
| Corelight CTF | JSON export | 7.5MB (5,962 events) | `corelight_ctf` | ✅ Downloaded |
| Corelight Main | JSON export | 320MB (226K events) | `corelight` | ✅ Downloaded |

## BOTS Datasets (Splunk Official)

Boss of the SOC (BOTS) datasets are official Splunk CTF competition data released under CC0 public domain license.

### BOTSv1 (2016)
- **Scenarios**: Website defacement + Cerber ransomware attack on Wayne Enterprises
- **GitHub**: https://github.com/splunk/botsv1
- **Full dataset**: https://s3.amazonaws.com/botsdataset/botsv1/splunk-pre-indexed/botsv1_data_set.tgz (~1GB)
- **Attack-only**: https://s3.amazonaws.com/botsdataset/botsv1/botsv1-attack-only.tgz (~135MB)
- **Events**: ~3M+ events
- **Time range**: August 2016

### BOTSv2 (2017)
- **Scenarios**: APT attack on Frothly brewery - spearphishing, lateral movement, data exfiltration
- **GitHub**: https://github.com/splunk/botsv2
- **Full dataset**: https://botsdataset.s3.amazonaws.com/botsv2/botsv2_data_set.tgz (~16GB)
- **Attack-only**: https://botsdataset.s3.amazonaws.com/botsv2/botsv2_data_set_attack_only.tgz (~3.2GB) - *Recommended*
- **Events**: ~5M+ events
- **Time range**: August 2017

### BOTSv3 (2018)
- **Scenarios**: Cloud (AWS) attacks, cryptomining, APT
- **GitHub**: https://github.com/splunk/botsv3
- **Dataset**: https://botsdataset.s3.amazonaws.com/botsv3/botsv3_data_set.tgz (~600MB)
- **Events**: ~2M+ events
- **Time range**: 2018

### Download BOTS Data

```bash
# Download BOTSv2 attack-only (recommended)
./download_bots_data.sh v2-attack

# Download BOTSv3
./download_bots_data.sh v3

# Download BOTSv1 full (attack-only URL is blocked)
./download_bots_data.sh v1

# Show all options
./download_bots_data.sh help
```

## Partner Datasets (CTF Servers)

Partner data is hosted on Splunk CTF servers. REST API (port 8089) is blocked, so we use browser session cookies.

### Available Servers

| Server | Host | Index | Credentials |
|--------|------|-------|-------------|
| Corelight | corelight.splunk.show | `corelight`, `ctf` | user001-splk / Splunk.5 |
| Dragos | dragos.splunk.show | `dragos` | user001-splk / Splunk.5 |
| Okta | okta.splunk.show | `main` | user001-splk / Splunk.5 |

### Download Partner Data

**Step 1: Get session cookies**

1. Login to `https://<server>` with `user001-splk` / `Splunk.5`
2. Open DevTools (F12) → Application → Cookies
3. Copy these cookie values:
   - `splunkd_443`
   - `session_id_443`
   - `splunkweb_csrf_token_443`
   - `token_key`
4. Format as: `splunkd_443=VALUE1; session_id_443=VALUE2; splunkweb_csrf_token_443=VALUE3; token_key=VALUE4`

**Step 2: Save and download**

```bash
# Save cookie for a server
./download_partner_data.sh set-cookie corelight "splunkd_443=xxx; session_id_443=yyy; ..."

# Download from server
./download_partner_data.sh corelight

# List all servers and cookie status
./download_partner_data.sh list

# Download from all servers with cookies set
./download_partner_data.sh all
```

### Okta Data (Manual Download)

Okta data was downloaded manually via browser export:
1. Login to https://okta.splunk.show
2. Run search: `index=main earliest=0`
3. Export as JSON (all results)
4. Save to `../source_data/okta_data_set.json`

## Files in This Directory

| File | Purpose |
|------|---------|
| `download_bots_data.sh` | Download BOTS v1/v2/v3 datasets |
| `download_partner_data.sh` | Download partner data using cookies |
| `download_chunked.sh` | Download large datasets in chunks (bypasses timeout) |
| `create_preindexed_data.sh` | **Transform JSON to pre-indexed Splunk data** |
| `partner_cookies.json` | Stored session cookies for partner servers |
| `convert_json_to_indexed.sh` | Convert JSON export to Splunk-indexable format |
| `generate_partner_tasks.py` | Generate task definitions from partner data |
| `verify_metadata.py` | Verify task metadata |

## Data Transformation: JSON → Pre-indexed

Partner data was transformed from raw JSON exports to pre-indexed Splunk datasets:

```
JSON Files (unindexed)              Pre-indexed Datasets
─────────────────────               ────────────────────
okta_data_set.json (288MB)    →    okta_data_set/ (4MB)
dragos_dragos_data.json (2MB) →    dragos_data_set/ (636KB)
corelight_*.json (328MB)      →    corelight_data_set/ (61MB)
```

**Process** (via `create_preindexed_data.sh`):
1. Start temporary Splunk container
2. Create indexes (okta, dragos, corelight)
3. Index events via HEC (HTTP Event Collector)
4. Export indexed buckets to `source_data/<index>_data_set/`

**Benefits**:
- Docker container starts instantly (no 2-5 min indexing delay)
- Smaller file sizes (Splunk compression)
- Data immediately searchable

## Current Data Status

```
source_data/
├── botsv1_data_set/              (322MB)  - Attack-only, ready
├── botsv2_data_set/              (5.5GB)  - Attack-only, ready
├── botsv3_data_set/              (602MB)  - Full, ready
├── okta_data_set.json            (288MB)  - 137K events, ready
├── dragos_dragos_data.json       (2.1MB)  - 1,724 events, ready
├── corelight_ctf_data.json       (7.5MB)  - 5,962 events (scenario 2), ready
└── corelight_corelight_data.json (320MB)  - 226K events (scenario 1), ready ✅
```

### Corelight Data Notes

**Corelight has two indexes:**

| Index | Events | Status | Notes |
|-------|--------|--------|-------|
| `ctf` (scenario 2) | 5,962 | ✅ Downloaded | `corelight_ctf_data.json` |
| `corelight` (scenario 1) | 226,463 | ✅ Downloaded | `corelight_corelight_data.json` |

**Both indexes now available locally.** The scenario 1 data was downloaded using chunked download (`download_chunked.sh`) to bypass server timeout limits.

## Using Data with Docker

### Easiest: Pull Pre-built Image

```bash
docker pull ghcr.io/cisco-foundation-ai/sec-ace/defense/splunk-bots/splunk
docker run -d -p 8089:8089 -p 8000:8000 ghcr.io/cisco-foundation-ai/sec-ace/defense/splunk-bots/splunk
```

### Build Your Own Image

After downloading partner data, build the Docker image:

```bash
cd ../docker/splunk
./build_and_deploy.sh build   # Copies data from source_data/ and builds image
```

The image:
- Downloads BOTS v1/v2/v3 from S3 during build
- Copies partner data (Okta, Dragos, Corelight CTF) from local source_data/
- Indexes partner data on first container startup (2-5 minutes)
