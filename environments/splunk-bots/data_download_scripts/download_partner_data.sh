#!/usr/bin/env bash
#
# Download partner datasets using saved cookies from partner_cookies.json
#
# Usage:
#   ./download_partner_data_v2.sh <server>     # Download from specific server
#   ./download_partner_data_v2.sh all          # Download from all servers with cookies
#   ./download_partner_data_v2.sh list         # List configured servers
#   ./download_partner_data_v2.sh set-cookie <server> <cookie_string>  # Save cookie
#

set -e

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
COOKIES_FILE="$SCRIPT_DIR/partner_cookies.json"
OUTPUT_DIR="${OUTPUT_DIR:-$PROJECT_ROOT/source_data}"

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

# Check for jq
check_jq() {
    if ! command -v jq &> /dev/null; then
        log_error "jq is required. Install with: brew install jq"
        exit 1
    fi
}

# List configured servers
list_servers() {
    check_jq
    log_header "Configured Partner Servers"

    echo "Servers in $COOKIES_FILE:"
    echo ""

    for server in $(jq -r '.servers | keys[]' "$COOKIES_FILE"); do
        local host=$(jq -r ".servers.$server.host" "$COOKIES_FILE")
        local cookies=$(jq -r ".servers.$server.cookies" "$COOKIES_FILE")
        local indexes=$(jq -r ".servers.$server.indexes | join(\", \")" "$COOKIES_FILE")
        local updated=$(jq -r ".servers.$server.last_updated" "$COOKIES_FILE")

        echo -e "${BLUE}$server${NC}"
        echo "  Host: $host"
        echo "  Indexes: $indexes"
        if [ -n "$cookies" ] && [ "$cookies" != "" ] && [ "$cookies" != "null" ]; then
            echo -e "  Cookie: ${GREEN}SET${NC} (updated: $updated)"
        else
            echo -e "  Cookie: ${RED}NOT SET${NC}"
        fi
        echo ""
    done

    echo "To set a cookie:"
    echo "  $0 set-cookie <server> \"cookie_string\""
    echo ""
    echo "To download:"
    echo "  $0 <server>    # Download specific server"
    echo "  $0 all         # Download all with cookies set"
}

# Set cookie for a server
set_cookie() {
    check_jq
    local server="$1"
    local cookie="$2"

    if [ -z "$server" ] || [ -z "$cookie" ]; then
        log_error "Usage: $0 set-cookie <server> <cookie_string>"
        exit 1
    fi

    # Check if server exists
    if ! jq -e ".servers.$server" "$COOKIES_FILE" > /dev/null 2>&1; then
        log_error "Unknown server: $server"
        echo "Available servers:"
        jq -r '.servers | keys[]' "$COOKIES_FILE"
        exit 1
    fi

    local timestamp=$(date -u +"%Y-%m-%dT%H:%M:%SZ")

    # Update the JSON file
    local tmp_file=$(mktemp)
    jq ".servers.$server.cookies = \"$cookie\" | .servers.$server.last_updated = \"$timestamp\"" \
        "$COOKIES_FILE" > "$tmp_file"
    mv "$tmp_file" "$COOKIES_FILE"

    log_info "Cookie saved for $server"
    log_info "Updated: $timestamp"
}

# Extract CSRF token from cookies
get_csrf_token() {
    local cookies="$1"
    echo "$cookies" | grep -oE 'splunkweb_csrf_token_[0-9]+=[^;]+' | cut -d'=' -f2 | head -1
}

# Download from a server using job-based approach
download_server() {
    check_jq
    local server="$1"

    # Get server config
    local host=$(jq -r ".servers.$server.host" "$COOKIES_FILE")
    local cookies=$(jq -r ".servers.$server.cookies" "$COOKIES_FILE")
    local indexes=$(jq -r ".servers.$server.indexes[]" "$COOKIES_FILE")

    if [ -z "$host" ] || [ "$host" = "null" ]; then
        log_error "Unknown server: $server"
        exit 1
    fi

    if [ -z "$cookies" ] || [ "$cookies" = "" ] || [ "$cookies" = "null" ]; then
        log_error "No cookie set for $server"
        echo ""
        echo "To set cookie:"
        echo "  1. Login at https://$host with user001-splk / Splunk.5"
        echo "  2. Open DevTools (F12) → Application → Cookies"
        echo "  3. Copy all cookies as: name1=value1; name2=value2"
        echo "  4. Run: $0 set-cookie $server \"your_cookie_string\""
        exit 1
    fi

    # Extract CSRF token for headers
    local csrf_token=$(get_csrf_token "$cookies")
    if [ -z "$csrf_token" ]; then
        log_warn "Could not extract CSRF token from cookies"
        csrf_token="0"
    fi

    log_header "Downloading from $server"
    echo "Host: $host"
    echo "Indexes: $indexes"
    echo "CSRF Token: $csrf_token"
    echo ""

    # Test cookie first with CSRF header
    log_info "Testing session cookie..."
    local test_result=$(curl -sk --max-time 15 \
        -b "$cookies" \
        -H "X-Splunk-Form-Key: $csrf_token" \
        -H "X-Requested-With: XMLHttpRequest" \
        "https://$host/en-US/splunkd/__raw/services/server/info?output_mode=json" 2>&1)

    if ! echo "$test_result" | grep -q "server_roles\|serverName"; then
        log_error "Session cookie is invalid or expired!"
        echo ""
        echo "Please refresh your cookie:"
        echo "  1. Login again at https://$host"
        echo "  2. Copy new cookies from DevTools"
        echo "  3. Run: $0 set-cookie $server \"new_cookie_string\""
        exit 1
    fi
    log_info "Session cookie is valid!"

    # Download each index
    for index in $indexes; do
        local output_file="$OUTPUT_DIR/${server}_${index}_data.json"

        log_info "Downloading index=$index to $output_file"

        # Get event count first
        log_info "Getting event count..."
        local count_result=$(curl -sk --max-time 60 \
            -b "$cookies" \
            -H "X-Splunk-Form-Key: $csrf_token" \
            -H "X-Requested-With: XMLHttpRequest" \
            "https://$host/en-US/splunkd/__raw/services/search/jobs" \
            -d "search=search index=$index | stats count" \
            -d "exec_mode=blocking" \
            -d "output_mode=json" 2>&1)

        local job_sid=$(echo "$count_result" | jq -r '.sid // empty' 2>/dev/null)
        if [ -n "$job_sid" ]; then
            local event_count=$(curl -sk --max-time 30 \
                -b "$cookies" \
                -H "X-Splunk-Form-Key: $csrf_token" \
                -H "X-Requested-With: XMLHttpRequest" \
                "https://$host/en-US/splunkd/__raw/services/search/jobs/$job_sid/results?output_mode=json" 2>&1 \
                | jq -r '.results[0].count // "unknown"' 2>/dev/null)
            log_info "Events in index=$index: $event_count"
        fi

        # Create search job to export all data
        log_info "Creating search job for all data..."
        local search_result=$(curl -sk --max-time 120 \
            -b "$cookies" \
            -H "X-Splunk-Form-Key: $csrf_token" \
            -H "X-Requested-With: XMLHttpRequest" \
            "https://$host/en-US/splunkd/__raw/services/search/jobs" \
            -d "search=search index=$index earliest=0" \
            -d "exec_mode=blocking" \
            -d "output_mode=json" \
            -d "max_count=500000" 2>&1)

        local export_sid=$(echo "$search_result" | jq -r '.sid // empty' 2>/dev/null)

        if [ -z "$export_sid" ]; then
            log_error "Failed to create search job for index=$index"
            echo "Response: $search_result"
            continue
        fi

        log_info "Search job created: $export_sid"
        log_info "Fetching results... (this may take several minutes)"

        # Fetch all results
        curl -sk \
            -b "$cookies" \
            -H "X-Splunk-Form-Key: $csrf_token" \
            -H "X-Requested-With: XMLHttpRequest" \
            "https://$host/en-US/splunkd/__raw/services/search/jobs/$export_sid/results?output_mode=json&count=0" \
            --progress-bar \
            -o "$output_file"

        if [ -f "$output_file" ]; then
            local size=$(du -h "$output_file" | cut -f1)
            # Count results in JSON
            local result_count=$(jq '.results | length' "$output_file" 2>/dev/null || echo "unknown")
            log_info "Downloaded: $output_file ($size, $result_count events)"
        else
            log_error "Download failed for index=$index"
        fi
        echo ""
    done

    log_info "Completed downloads for $server"
}

# Download from all servers with cookies
download_all() {
    check_jq
    log_header "Downloading from all configured servers"

    local downloaded=0
    local skipped=0

    for server in $(jq -r '.servers | keys[]' "$COOKIES_FILE"); do
        local cookies=$(jq -r ".servers.$server.cookies" "$COOKIES_FILE")

        if [ -n "$cookies" ] && [ "$cookies" != "" ] && [ "$cookies" != "null" ]; then
            download_server "$server"
            ((downloaded++))
        else
            log_warn "Skipping $server (no cookie set)"
            ((skipped++))
        fi
    done

    echo ""
    log_info "Downloaded: $downloaded servers"
    log_info "Skipped: $skipped servers (no cookies)"
}

# Usage
usage() {
    echo "Download partner datasets using saved cookies"
    echo ""
    echo "Usage:"
    echo "  $0 list                           List configured servers"
    echo "  $0 set-cookie <server> <cookies>  Save cookies for a server"
    echo "  $0 <server>                       Download from a server"
    echo "  $0 all                            Download from all servers"
    echo ""
    echo "Examples:"
    echo "  $0 list"
    echo "  $0 set-cookie corelight \"splunkd_443=xxx; session_id_443=yyy; splunkweb_csrf_token_443=zzz\""
    echo "  $0 corelight"
    echo "  $0 all"
}

# Main
main() {
    local cmd="${1:-list}"

    echo "╔══════════════════════════════════════════════════════════════════╗"
    echo "║  Partner Dataset Download (Cookie-Based)                         ║"
    echo "╚══════════════════════════════════════════════════════════════════╝"
    echo ""

    case "$cmd" in
        list)
            list_servers
            ;;
        set-cookie)
            set_cookie "$2" "$3"
            ;;
        all)
            download_all
            ;;
        help|--help|-h)
            usage
            ;;
        *)
            # Assume it's a server name
            if jq -e ".servers.$cmd" "$COOKIES_FILE" > /dev/null 2>&1; then
                download_server "$cmd"
            else
                log_error "Unknown command or server: $cmd"
                usage
                exit 1
            fi
            ;;
    esac
}

main "$@"
