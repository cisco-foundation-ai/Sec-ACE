#!/usr/bin/env bash
#
# Convert Splunk JSON export to pre-indexed data format
#
# This script:
# 1. Starts a temporary Splunk container
# 2. Indexes the JSON export data
# 3. Exports the indexed buckets
# 4. Packages them like botsv1/v3 format
#
# Usage:
#   ./convert_json_to_indexed.sh <input_json> <output_name> [index_name]
#
# Example:
#   ./convert_json_to_indexed.sh okta_data_set.json okta okta
#   -> Creates okta_data_set/ with pre-indexed data
#

set -e

# Configuration
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"
SPLUNK_IMAGE="${SPLUNK_IMAGE:-splunk/splunk:9.1}"
SPLUNK_PASSWORD="${SPLUNK_PASSWORD:-changeme123}"
CONTAINER_NAME="splunk-indexer-temp"

# Colors
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
NC='\033[0m'

log_info() { echo -e "${GREEN}[INFO]${NC} $1"; }
log_warn() { echo -e "${YELLOW}[WARN]${NC} $1"; }
log_error() { echo -e "${RED}[ERROR]${NC} $1"; }
log_header() { echo -e "\n${BLUE}=== $1 ===${NC}\n"; }

usage() {
    echo "Usage: $0 <input_json> <output_name> [index_name]"
    echo ""
    echo "Arguments:"
    echo "  input_json   Path to Splunk JSON export file"
    echo "  output_name  Name for the output dataset (e.g., 'okta', 'corelight')"
    echo "  index_name   Index name to create (default: same as output_name)"
    echo ""
    echo "Example:"
    echo "  $0 /path/to/okta_data_set.json okta"
    echo "  $0 /path/to/corelight_export.json corelight corelight"
    echo ""
    echo "Output:"
    echo "  Creates <output_name>_data_set/ directory with pre-indexed Splunk data"
}

cleanup() {
    log_info "Cleaning up..."
    docker rm -f "$CONTAINER_NAME" 2>/dev/null || true
}

# Trap for cleanup on exit
trap cleanup EXIT

main() {
    local input_json="$1"
    local output_name="$2"
    local index_name="${3:-$output_name}"

    if [ -z "$input_json" ] || [ -z "$output_name" ]; then
        usage
        exit 1
    fi

    # Resolve absolute path
    input_json="$(cd "$(dirname "$input_json")" && pwd)/$(basename "$input_json")"

    if [ ! -f "$input_json" ]; then
        log_error "Input file not found: $input_json"
        exit 1
    fi

    local output_dir="$PROJECT_ROOT/${output_name}_data_set"
    local raw_events_file="/tmp/${output_name}_raw_events.json"

    log_header "Converting JSON Export to Pre-Indexed Format"
    echo "Input:  $input_json"
    echo "Output: $output_dir"
    echo "Index:  $index_name"
    echo ""

    # Check if output exists
    if [ -d "$output_dir" ]; then
        log_warn "Output directory already exists: $output_dir"
        echo -n "Overwrite? (y/N) "
        read -r REPLY
        if [ "$REPLY" != "y" ] && [ "$REPLY" != "Y" ]; then
            log_info "Aborted."
            exit 0
        fi
        rm -rf "$output_dir"
    fi

    # Step 1: Extract raw events from JSON export
    log_header "Step 1: Extracting Raw Events"

    log_info "Processing JSON export..."

    # Extract _raw field and create proper JSON for indexing
    # The input format is: {"preview":false,"offset":0,"result":{"_raw":"...","_time":"...",...}}

    python3 << PYTHON_SCRIPT
import json
import sys

input_file = "$input_json"
output_file = "$raw_events_file"
index_name = "$index_name"

print(f"Reading {input_file}...")

events = []
with open(input_file, 'r') as f:
    for i, line in enumerate(f):
        if not line.strip():
            continue
        try:
            obj = json.loads(line)
            result = obj.get('result', {})

            # Get the raw event and time
            raw = result.get('_raw', '')
            time_str = result.get('_time', '')
            sourcetype = result.get('sourcetype', 'json')
            source = result.get('source', 'converted')
            host = result.get('host', 'localhost')

            if raw:
                # Create HEC-compatible event
                event = {
                    "time": time_str,
                    "host": host,
                    "source": source,
                    "sourcetype": sourcetype,
                    "index": index_name,
                    "event": raw
                }
                events.append(event)

        except json.JSONDecodeError as e:
            print(f"Warning: Skipping malformed line {i}: {e}")
            continue

        if (i + 1) % 10000 == 0:
            print(f"  Processed {i + 1} lines...")

print(f"Extracted {len(events)} events")

# Write events in JSON lines format for HEC
with open(output_file, 'w') as f:
    for event in events:
        f.write(json.dumps(event) + '\n')

print(f"Wrote events to {output_file}")
PYTHON_SCRIPT

    event_count=$(wc -l < "$raw_events_file" | tr -d ' ')
    log_info "Extracted $event_count events"

    # Step 2: Start Splunk container
    log_header "Step 2: Starting Temporary Splunk Container"

    # Remove any existing container
    docker rm -f "$CONTAINER_NAME" 2>/dev/null || true

    log_info "Starting Splunk container..."
    docker run -d \
        --name "$CONTAINER_NAME" \
        --platform linux/amd64 \
        -p 18088:8088 \
        -p 18089:8089 \
        -e SPLUNK_START_ARGS=--accept-license \
        -e SPLUNK_PASSWORD="$SPLUNK_PASSWORD" \
        -e SPLUNK_HEC_TOKEN=abcd1234-abcd-1234-abcd-abcd1234abcd \
        -v "$raw_events_file:/tmp/events.json:ro" \
        "$SPLUNK_IMAGE"

    # Wait for Splunk to be ready
    log_info "Waiting for Splunk to start (this may take 2-3 minutes)..."

    for i in {1..60}; do
        if docker exec "$CONTAINER_NAME" curl -sk -u admin:"$SPLUNK_PASSWORD" \
            https://localhost:8089/services/server/info 2>/dev/null | grep -q "server_roles"; then
            log_info "Splunk is ready!"
            break
        fi
        echo -n "."
        sleep 5
    done
    echo ""

    # Verify Splunk is up
    if ! docker exec "$CONTAINER_NAME" curl -sk -u admin:"$SPLUNK_PASSWORD" \
        https://localhost:8089/services/server/info 2>/dev/null | grep -q "server_roles"; then
        log_error "Splunk failed to start. Check: docker logs $CONTAINER_NAME"
        exit 1
    fi

    # Step 3: Create index and enable HEC
    log_header "Step 3: Configuring Splunk"

    log_info "Creating index '$index_name'..."
    docker exec "$CONTAINER_NAME" /opt/splunk/bin/splunk add index "$index_name" \
        -auth admin:"$SPLUNK_PASSWORD" 2>/dev/null || true

    log_info "Enabling HTTP Event Collector..."
    docker exec "$CONTAINER_NAME" /opt/splunk/bin/splunk http-event-collector enable \
        -uri https://localhost:8089 -auth admin:"$SPLUNK_PASSWORD" 2>/dev/null || true

    log_info "Creating HEC token..."
    docker exec "$CONTAINER_NAME" /opt/splunk/bin/splunk http-event-collector create default-token \
        -uri https://localhost:8089 -auth admin:"$SPLUNK_PASSWORD" \
        -index "$index_name" -indexes "$index_name" 2>/dev/null || true

    # Get the actual token
    HEC_TOKEN=$(docker exec "$CONTAINER_NAME" /opt/splunk/bin/splunk http-event-collector list \
        -uri https://localhost:8089 -auth admin:"$SPLUNK_PASSWORD" 2>/dev/null \
        | grep -A1 "default-token" | grep "token=" | sed 's/.*token=//' || echo "")

    if [ -z "$HEC_TOKEN" ]; then
        # Use the one we set
        HEC_TOKEN="abcd1234-abcd-1234-abcd-abcd1234abcd"
    fi

    log_info "HEC Token: $HEC_TOKEN"

    # Step 4: Index the data via HEC
    log_header "Step 4: Indexing Data via HEC"

    log_info "Sending $event_count events to Splunk..."

    # Send events in batches
    batch_size=500
    total_sent=0

    # Use Python to send events via HEC
    python3 << PYTHON_SCRIPT
import json
import urllib.request
import urllib.error
import ssl

events_file = "$raw_events_file"
hec_url = "https://localhost:18088/services/collector/event"
hec_token = "$HEC_TOKEN"
batch_size = $batch_size
index_name = "$index_name"

# Disable SSL verification for localhost
ctx = ssl.create_default_context()
ctx.check_hostname = False
ctx.verify_mode = ssl.CERT_NONE

print(f"Sending events to HEC at {hec_url}...")

total_sent = 0
batch = []

with open(events_file, 'r') as f:
    for line in f:
        if not line.strip():
            continue

        event = json.loads(line)
        batch.append(event)

        if len(batch) >= batch_size:
            # Send batch
            payload = '\n'.join(json.dumps(e) for e in batch)

            req = urllib.request.Request(
                hec_url,
                data=payload.encode('utf-8'),
                headers={
                    'Authorization': f'Splunk {hec_token}',
                    'Content-Type': 'application/json'
                }
            )

            try:
                with urllib.request.urlopen(req, context=ctx, timeout=30) as resp:
                    total_sent += len(batch)
                    if total_sent % 5000 == 0:
                        print(f"  Sent {total_sent} events...")
            except urllib.error.URLError as e:
                print(f"Warning: Batch failed: {e}")

            batch = []

# Send remaining events
if batch:
    payload = '\n'.join(json.dumps(e) for e in batch)
    req = urllib.request.Request(
        hec_url,
        data=payload.encode('utf-8'),
        headers={
            'Authorization': f'Splunk {hec_token}',
            'Content-Type': 'application/json'
        }
    )
    try:
        with urllib.request.urlopen(req, context=ctx, timeout=30) as resp:
            total_sent += len(batch)
    except urllib.error.URLError as e:
        print(f"Warning: Final batch failed: {e}")

print(f"Total events sent: {total_sent}")
PYTHON_SCRIPT

    log_info "Waiting for indexing to complete..."
    sleep 10

    # Step 5: Verify indexing
    log_header "Step 5: Verifying Indexed Data"

    indexed_count=$(docker exec "$CONTAINER_NAME" /opt/splunk/bin/splunk search \
        "index=$index_name | stats count" -auth admin:"$SPLUNK_PASSWORD" \
        -maxout 1 2>/dev/null | grep -oE '[0-9]+' | tail -1 || echo "0")

    log_info "Indexed event count: $indexed_count"

    # Step 6: Export the indexed data
    log_header "Step 6: Exporting Pre-Indexed Data"

    mkdir -p "$output_dir"

    # Copy the data structure
    log_info "Copying index data..."

    # Create the app structure
    mkdir -p "$output_dir/default"
    mkdir -p "$output_dir/var/lib/splunk/$index_name"

    # Create indexes.conf
    cat > "$output_dir/default/indexes.conf" << EOF
[$index_name]
homePath = \$SPLUNK_DB/$index_name/db
coldPath = \$SPLUNK_DB/$index_name/colddb
thawedPath = \$SPLUNK_DB/$index_name/thaweddb
EOF

    # Create app.conf
    cat > "$output_dir/default/app.conf" << EOF
[install]
is_configured = 1

[ui]
is_visible = 0
label = ${output_name} Data Set

[launcher]
author = Sec-ACE
description = Pre-indexed ${output_name} data for benchmarking
version = 1.0.0
EOF

    # Copy the actual data buckets from container
    docker cp "$CONTAINER_NAME:/opt/splunk/var/lib/splunk/$index_name/db" \
        "$output_dir/var/lib/splunk/$index_name/" 2>/dev/null || {
        log_warn "No db directory, trying alternative..."
        docker exec "$CONTAINER_NAME" ls -la "/opt/splunk/var/lib/splunk/$index_name/"
    }

    # Also get colddb if it exists
    docker cp "$CONTAINER_NAME:/opt/splunk/var/lib/splunk/$index_name/colddb" \
        "$output_dir/var/lib/splunk/$index_name/" 2>/dev/null || true

    # Step 7: Show results
    log_header "Step 7: Complete!"

    echo ""
    echo "Output structure:"
    find "$output_dir" -type d | head -20
    echo ""

    bucket_count=$(find "$output_dir" -type d -name "db_*" 2>/dev/null | wc -l | tr -d ' ')
    total_size=$(du -sh "$output_dir" 2>/dev/null | cut -f1)

    log_info "Created: $output_dir"
    log_info "Data buckets: $bucket_count"
    log_info "Total size: $total_size"
    log_info "Indexed events: $indexed_count"

    echo ""
    echo "To use this data:"
    echo "  1. Copy ${output_name}_data_set/ to your Splunk apps directory"
    echo "  2. Restart Splunk"
    echo "  3. Search with: index=$index_name"
    echo ""

    # Cleanup temp file
    rm -f "$raw_events_file"
}

main "$@"
