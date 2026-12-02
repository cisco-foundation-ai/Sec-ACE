#!/usr/bin/env bash
#
# Create pre-indexed Splunk datasets from partner JSON data
#
# This script:
# 1. Starts a temporary Splunk container
# 2. Indexes partner data (Okta, Dragos, Corelight)
# 3. Exports the indexed data as Splunk app bundles
# 4. Saves to source_data/ as pre-indexed datasets
#
# Result: Pre-indexed datasets that can be directly copied into Docker image
#         (no indexing needed on container startup = fast startup)
#
# Usage:
#   ./create_preindexed_data.sh
#

set -e

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
SOURCE_DATA="$PROJECT_ROOT/source_data"
CONTAINER_NAME="splunk-indexer-temp"
SPLUNK_PASSWORD="temppass123"

# Colors
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
NC='\033[0m'

log_info() { echo -e "${GREEN}[INFO]${NC} $1"; }
log_warn() { echo -e "${YELLOW}[WARN]${NC} $1"; }
log_error() { echo -e "${RED}[ERROR]${NC} $1"; }
log_step() { echo -e "\n${BLUE}══════════════════════════════════════════════════════════════${NC}"; echo -e "${BLUE}  $1${NC}"; echo -e "${BLUE}══════════════════════════════════════════════════════════════${NC}\n"; }

cleanup() {
    log_info "Cleaning up..."
    docker rm -f "$CONTAINER_NAME" 2>/dev/null || true
}

trap cleanup EXIT

# Check prerequisites
check_prereqs() {
    log_step "Step 1: Checking Prerequisites"

    if ! command -v docker &> /dev/null; then
        log_error "Docker is required"
        exit 1
    fi
    log_info "Docker: $(docker --version)"

    # Check source data files
    local files=(
        "$SOURCE_DATA/okta_data_set.json"
        "$SOURCE_DATA/dragos_dragos_data.json"
        "$SOURCE_DATA/corelight_ctf_data.json"
        "$SOURCE_DATA/corelight_corelight_data.json"
    )

    for f in "${files[@]}"; do
        if [ -f "$f" ]; then
            log_info "Found: $(basename "$f") ($(du -h "$f" | cut -f1))"
        else
            log_error "Missing: $f"
            exit 1
        fi
    done
}

# Prepare data for indexing
prepare_data() {
    log_step "Step 2: Preparing Data for Indexing"

    local prep_dir="$SOURCE_DATA/.prep_for_indexing"
    rm -rf "$prep_dir"
    mkdir -p "$prep_dir"

    # Convert Okta (NDJSON format -> events)
    log_info "Processing Okta data..."
    python3 << 'PYEOF'
import json
import os

source_data = os.environ.get('SOURCE_DATA', '../source_data')
prep_dir = f"{source_data}/.prep_for_indexing"

# Okta - NDJSON format
print("  Converting Okta...")
events = []
with open(f"{source_data}/okta_data_set.json", 'r') as f:
    for line in f:
        if not line.strip():
            continue
        try:
            obj = json.loads(line)
            result = obj.get('result', {})
            raw = result.get('_raw', '')
            if raw:
                events.append(raw)
        except:
            pass

with open(f"{prep_dir}/okta_events.txt", 'w') as f:
    f.write('\n'.join(events))
print(f"  Okta: {len(events)} events")

# Dragos - standard JSON
print("  Converting Dragos...")
with open(f"{source_data}/dragos_dragos_data.json", 'r') as f:
    data = json.load(f)
events = [r.get('_raw', '') for r in data.get('results', []) if r.get('_raw')]
with open(f"{prep_dir}/dragos_events.txt", 'w') as f:
    f.write('\n'.join(events))
print(f"  Dragos: {len(events)} events")

# Corelight CTF - standard JSON
print("  Converting Corelight CTF...")
with open(f"{source_data}/corelight_ctf_data.json", 'r') as f:
    data = json.load(f)
ctf_events = [r.get('_raw', '') for r in data.get('results', []) if r.get('_raw')]
print(f"  Corelight CTF: {len(ctf_events)} events")

# Corelight Main - standard JSON
print("  Converting Corelight Main...")
with open(f"{source_data}/corelight_corelight_data.json", 'r') as f:
    data = json.load(f)
main_events = [r.get('_raw', '') for r in data.get('results', []) if r.get('_raw')]
print(f"  Corelight Main: {len(main_events)} events")

# Combine corelight events
all_corelight = ctf_events + main_events
with open(f"{prep_dir}/corelight_events.txt", 'w') as f:
    f.write('\n'.join(all_corelight))
print(f"  Corelight Combined: {len(all_corelight)} events")

print("Done!")
PYEOF

    log_info "Prepared data files:"
    ls -lh "$prep_dir"/*.txt

    export PREP_DIR="$prep_dir"
}

# Start Splunk container
start_splunk() {
    log_step "Step 3: Starting Temporary Splunk Container"

    # Remove existing container if any
    docker rm -f "$CONTAINER_NAME" 2>/dev/null || true

    local prep_dir="$SOURCE_DATA/.prep_for_indexing"

    log_info "Starting Splunk container..."
    docker run -d \
        --platform linux/amd64 \
        --name "$CONTAINER_NAME" \
        -e SPLUNK_START_ARGS="--accept-license" \
        -e SPLUNK_PASSWORD="$SPLUNK_PASSWORD" \
        -v "$prep_dir:/data:ro" \
        splunk/splunk:9.1

    log_info "Waiting for Splunk to start (this may take 1-2 minutes)..."
    local max_wait=180
    local waited=0
    while [ $waited -lt $max_wait ]; do
        if docker exec "$CONTAINER_NAME" curl -sk -u admin:$SPLUNK_PASSWORD \
            https://localhost:8089/services/server/health 2>/dev/null | grep -q healthy; then
            log_info "Splunk is ready!"
            break
        fi
        sleep 5
        waited=$((waited + 5))
        printf "\r  Waited %ds / %ds..." "$waited" "$max_wait"
    done
    echo ""

    if [ $waited -ge $max_wait ]; then
        log_error "Splunk failed to start"
        docker logs "$CONTAINER_NAME"
        exit 1
    fi
}

# Create indexes and index data
index_data() {
    log_step "Step 4: Creating Indexes and Indexing Data"

    # Create indexes
    log_info "Creating indexes..."
    for idx in okta dragos corelight; do
        docker exec "$CONTAINER_NAME" /opt/splunk/bin/splunk add index "$idx" \
            -auth admin:$SPLUNK_PASSWORD 2>/dev/null || true
        log_info "  Created index: $idx"
    done

    # Index Okta data
    log_info "Indexing Okta data (137K events)..."
    docker exec "$CONTAINER_NAME" /opt/splunk/bin/splunk add oneshot /data/okta_events.txt \
        -index okta \
        -sourcetype okta:im:log \
        -auth admin:$SPLUNK_PASSWORD

    # Index Dragos data
    log_info "Indexing Dragos data (1.7K events)..."
    docker exec "$CONTAINER_NAME" /opt/splunk/bin/splunk add oneshot /data/dragos_events.txt \
        -index dragos \
        -sourcetype dragos_alert \
        -auth admin:$SPLUNK_PASSWORD

    # Index Corelight data
    log_info "Indexing Corelight data (232K events)..."
    docker exec "$CONTAINER_NAME" /opt/splunk/bin/splunk add oneshot /data/corelight_events.txt \
        -index corelight \
        -sourcetype corelight \
        -auth admin:$SPLUNK_PASSWORD

    # Wait for indexing to complete
    log_info "Waiting for indexing to complete..."
    sleep 30

    # Verify event counts
    log_info "Verifying event counts..."
    for idx in okta dragos corelight; do
        local count=$(docker exec "$CONTAINER_NAME" curl -sk -u admin:$SPLUNK_PASSWORD \
            "https://localhost:8089/services/search/jobs" \
            -d "search=| eventcount index=$idx" \
            -d "exec_mode=blocking" \
            -d "output_mode=json" 2>/dev/null | \
            python3 -c "import sys,json; print(json.load(sys.stdin).get('results',[{}])[0].get('count','0'))" 2>/dev/null || echo "0")
        log_info "  $idx: $count events"
    done
}

# Export indexed data
export_data() {
    log_step "Step 5: Exporting Pre-indexed Data"

    local output_dir="$SOURCE_DATA"

    # Create output directories
    for idx in okta dragos corelight; do
        local app_dir="$output_dir/${idx}_data_set"
        rm -rf "$app_dir"
        mkdir -p "$app_dir/default"
        mkdir -p "$app_dir/local"
        mkdir -p "$app_dir/var/lib/splunk/$idx"

        # Create app.conf
        cat > "$app_dir/default/app.conf" << EOF
[install]
is_configured = 1

[ui]
is_visible = 0
label = ${idx^} Data Set

[launcher]
author = Sec-ACE
description = Pre-indexed ${idx^} data for Sec-ACE
version = 1.0.0
EOF

        # Create indexes.conf - MUST use app-relative paths for pre-indexed data!
        cat > "$app_dir/local/indexes.conf" << EOF
[$idx]
homePath = \$SPLUNK_HOME/etc/apps/${idx}_data_set/var/lib/splunk/$idx/db
coldPath = \$SPLUNK_HOME/etc/apps/${idx}_data_set/var/lib/splunk/$idx/colddb
thawedPath = \$SPLUNK_HOME/etc/apps/${idx}_data_set/var/lib/splunk/$idx/thaweddb
EOF

        log_info "Created app structure for: $idx"
    done

    # Copy indexed data from container
    log_info "Copying indexed data from container..."

    for idx in okta dragos corelight; do
        local app_dir="$output_dir/${idx}_data_set"

        # Copy the db directory (contains the actual indexed data)
        docker cp "$CONTAINER_NAME:/opt/splunk/var/lib/splunk/$idx/db" \
            "$app_dir/var/lib/splunk/$idx/" 2>/dev/null || {
            log_warn "No db directory for $idx, creating empty"
            mkdir -p "$app_dir/var/lib/splunk/$idx/db"
        }

        # Copy colddb if exists
        docker cp "$CONTAINER_NAME:/opt/splunk/var/lib/splunk/$idx/colddb" \
            "$app_dir/var/lib/splunk/$idx/" 2>/dev/null || {
            mkdir -p "$app_dir/var/lib/splunk/$idx/colddb"
        }

        # Create thaweddb
        mkdir -p "$app_dir/var/lib/splunk/$idx/thaweddb"

        local size=$(du -sh "$app_dir" 2>/dev/null | cut -f1)
        log_info "  $idx: $size"
    done

    log_info "Exported data:"
    ls -la "$output_dir"/*_data_set/ 2>/dev/null | head -20
}

# Verify exported data
verify_export() {
    log_step "Step 6: Verifying Exported Data"

    for idx in okta dragos corelight; do
        local app_dir="$SOURCE_DATA/${idx}_data_set"
        if [ -d "$app_dir/var/lib/splunk/$idx/db" ]; then
            local bucket_count=$(find "$app_dir/var/lib/splunk/$idx/db" -maxdepth 1 -type d -name "db_*" 2>/dev/null | wc -l)
            local size=$(du -sh "$app_dir" 2>/dev/null | cut -f1)
            log_info "$idx: $bucket_count buckets, $size total"
        else
            log_warn "$idx: No indexed data found"
        fi
    done
}

# Summary
show_summary() {
    log_step "Complete!"

    echo "Pre-indexed datasets created in source_data/:"
    echo ""
    for idx in okta dragos corelight; do
        local app_dir="$SOURCE_DATA/${idx}_data_set"
        if [ -d "$app_dir" ]; then
            local size=$(du -sh "$app_dir" 2>/dev/null | cut -f1)
            echo "  ${idx}_data_set/  ($size)"
        fi
    done
    echo ""
    echo "These can now be directly copied into the Docker image."
    echo "No indexing needed on container startup!"
    echo ""
    echo "Next steps:"
    echo "  1. Update Dockerfile.multi to use pre-indexed data"
    echo "  2. Rebuild Docker image: cd docker/splunk && ./build_and_deploy.sh build"
}

# Main
main() {
    echo "╔══════════════════════════════════════════════════════════════════╗"
    echo "║  Create Pre-indexed Splunk Datasets                              ║"
    echo "║  (One-time indexing for fast Docker startup)                     ║"
    echo "╚══════════════════════════════════════════════════════════════════╝"
    echo ""

    export SOURCE_DATA

    check_prereqs
    prepare_data
    start_splunk
    index_data
    export_data
    verify_export

    # Cleanup prep directory
    rm -rf "$SOURCE_DATA/.prep_for_indexing"

    show_summary
}

main "$@"
