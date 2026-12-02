#!/usr/bin/env bash
#
# Chunked download for large Splunk datasets to bypass timeout limits
#
# Usage:
#   ./download_chunked.sh corelight corelight   # Download index=corelight from corelight server
#   ./download_chunked.sh corelight ctf         # Download index=ctf from corelight server
#

set -e

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
COOKIES_FILE="$SCRIPT_DIR/partner_cookies.json"
OUTPUT_DIR="${OUTPUT_DIR:-$PROJECT_ROOT/source_data}"

# Chunk size - number of events to fetch per request (smaller = more reliable)
CHUNK_SIZE=1000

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

check_jq() {
    if ! command -v jq &> /dev/null; then
        log_error "jq is required. Install with: brew install jq"
        exit 1
    fi
}

get_csrf_token() {
    local cookies="$1"
    echo "$cookies" | grep -oE 'splunkweb_csrf_token_[0-9]+=[^;]+' | cut -d'=' -f2 | head -1
}

download_chunked() {
    check_jq
    local server="$1"
    local index="$2"

    if [ -z "$server" ] || [ -z "$index" ]; then
        echo "Usage: $0 <server> <index>"
        echo ""
        echo "Examples:"
        echo "  $0 corelight corelight    # Download the main corelight index (226K events)"
        echo "  $0 corelight ctf          # Download the CTF index"
        exit 1
    fi

    # Get server config
    local host=$(jq -r ".servers.$server.host" "$COOKIES_FILE")
    local cookies=$(jq -r ".servers.$server.cookies" "$COOKIES_FILE")

    if [ -z "$host" ] || [ "$host" = "null" ]; then
        log_error "Unknown server: $server"
        exit 1
    fi

    if [ -z "$cookies" ] || [ "$cookies" = "" ] || [ "$cookies" = "null" ]; then
        log_error "No cookie set for $server"
        exit 1
    fi

    local csrf_token=$(get_csrf_token "$cookies")
    if [ -z "$csrf_token" ]; then
        csrf_token="0"
    fi

    log_header "Chunked Download: $server / index=$index"
    echo "Host: $host"
    echo "CSRF Token: $csrf_token"
    echo "Chunk size: $CHUNK_SIZE"
    echo ""

    # Test cookie first
    log_info "Testing session cookie..."
    local test_result=$(curl -sk --max-time 15 \
        -b "$cookies" \
        -H "X-Splunk-Form-Key: $csrf_token" \
        -H "X-Requested-With: XMLHttpRequest" \
        "https://$host/en-US/splunkd/__raw/services/server/info?output_mode=json" 2>&1)

    if ! echo "$test_result" | grep -q "server_roles\|serverName"; then
        log_error "Session cookie is invalid or expired!"
        exit 1
    fi
    log_info "Session cookie is valid!"

    # Step 1: Create a NON-BLOCKING search job
    log_info "Creating non-blocking search job..."
    local job_result=$(curl -sk --max-time 60 \
        -b "$cookies" \
        -H "X-Splunk-Form-Key: $csrf_token" \
        -H "X-Requested-With: XMLHttpRequest" \
        "https://$host/en-US/splunkd/__raw/services/search/jobs" \
        -d "search=search index=$index earliest=0" \
        -d "exec_mode=normal" \
        -d "output_mode=json" \
        -d "max_count=500000" 2>&1)

    local sid=$(echo "$job_result" | jq -r '.sid // empty' 2>/dev/null)

    if [ -z "$sid" ]; then
        log_error "Failed to create search job"
        echo "Response: $job_result"
        exit 1
    fi

    log_info "Search job created: $sid"

    # Step 2: Poll for job completion
    log_info "Waiting for search to complete..."
    local is_done="false"
    local poll_count=0
    local max_polls=600  # 10 minutes max

    while [ "$is_done" != "true" ] && [ $poll_count -lt $max_polls ]; do
        sleep 1
        poll_count=$((poll_count + 1))

        local status=$(curl -sk --max-time 30 \
            -b "$cookies" \
            -H "X-Splunk-Form-Key: $csrf_token" \
            -H "X-Requested-With: XMLHttpRequest" \
            "https://$host/en-US/splunkd/__raw/services/search/jobs/$sid?output_mode=json" 2>&1)

        is_done=$(echo "$status" | jq -r '.entry[0].content.isDone // "false"' 2>/dev/null)
        local event_count=$(echo "$status" | jq -r '.entry[0].content.eventCount // "0"' 2>/dev/null)
        local done_progress=$(echo "$status" | jq -r '.entry[0].content.doneProgress // "0"' 2>/dev/null)

        # Show progress every 5 seconds
        if [ $((poll_count % 5)) -eq 0 ]; then
            printf "\r  Progress: %.1f%% | Events found: %s | Time: %ds    " \
                "$(echo "$done_progress * 100" | bc)" "$event_count" "$poll_count"
        fi
    done
    echo ""

    if [ "$is_done" != "true" ]; then
        log_error "Search timed out after $poll_count seconds"
        exit 1
    fi

    # Get final event count
    local final_status=$(curl -sk --max-time 30 \
        -b "$cookies" \
        -H "X-Splunk-Form-Key: $csrf_token" \
        -H "X-Requested-With: XMLHttpRequest" \
        "https://$host/en-US/splunkd/__raw/services/search/jobs/$sid?output_mode=json" 2>&1)

    local total_events=$(echo "$final_status" | jq -r '.entry[0].content.resultCount // "0"' 2>/dev/null)
    log_info "Search complete! Total events: $total_events"

    # Step 3: Download results in chunks
    local output_file="$OUTPUT_DIR/${server}_${index}_data.json"
    local temp_dir=$(mktemp -d)
    local chunk_num=0
    local offset=0

    log_info "Downloading results in chunks of $CHUNK_SIZE..."

    while [ $offset -lt $total_events ]; do
        local chunk_file="$temp_dir/chunk_$chunk_num.json"
        local remaining=$((total_events - offset))
        local this_chunk=$CHUNK_SIZE
        if [ $remaining -lt $CHUNK_SIZE ]; then
            this_chunk=$remaining
        fi

        printf "\r  Downloading chunk %d: events %d-%d of %d...    " \
            "$chunk_num" "$offset" "$((offset + this_chunk))" "$total_events"

        curl -sk --max-time 300 \
            -b "$cookies" \
            -H "X-Splunk-Form-Key: $csrf_token" \
            -H "X-Requested-With: XMLHttpRequest" \
            "https://$host/en-US/splunkd/__raw/services/search/jobs/$sid/results?output_mode=json&count=$this_chunk&offset=$offset" \
            -o "$chunk_file" 2>/dev/null

        # Verify chunk downloaded
        if [ ! -f "$chunk_file" ] || [ ! -s "$chunk_file" ]; then
            echo ""
            log_error "Failed to download chunk $chunk_num"
            rm -rf "$temp_dir"
            exit 1
        fi

        # Check for errors in response
        if jq -e '.messages[]? | select(.type == "ERROR")' "$chunk_file" > /dev/null 2>&1; then
            echo ""
            log_error "Error in chunk $chunk_num response:"
            jq '.messages' "$chunk_file"
            rm -rf "$temp_dir"
            exit 1
        fi

        offset=$((offset + CHUNK_SIZE))
        chunk_num=$((chunk_num + 1))

        # Small delay between chunks to avoid overwhelming server
        sleep 0.5
    done
    echo ""

    log_info "Downloaded $chunk_num chunks"

    # Step 4: Merge all chunks into single JSON
    log_info "Merging chunks into $output_file..."

    # Extract results from each chunk and combine
    echo '{"results":[' > "$output_file"

    local first=true
    for i in $(seq 0 $((chunk_num - 1))); do
        local chunk_file="$temp_dir/chunk_$i.json"
        if [ "$first" = true ]; then
            jq -c '.results[]' "$chunk_file" >> "$output_file"
            first=false
        else
            # Add comma separator before each subsequent chunk's results
            jq -c '.results[]' "$chunk_file" | while read -r line; do
                echo ",$line" >> "$output_file"
            done
        fi
    done

    echo ']}' >> "$output_file"

    # Cleanup
    rm -rf "$temp_dir"

    # Verify final file
    local final_size=$(du -h "$output_file" | cut -f1)
    local final_count=$(jq '.results | length' "$output_file" 2>/dev/null || echo "unknown")

    log_info "Download complete!"
    echo ""
    echo "  File: $output_file"
    echo "  Size: $final_size"
    echo "  Events: $final_count"
}

# Main
echo "╔══════════════════════════════════════════════════════════════════╗"
echo "║  Chunked Download - Bypass Timeout Limits                        ║"
echo "╚══════════════════════════════════════════════════════════════════╝"
echo ""

download_chunked "$1" "$2"
