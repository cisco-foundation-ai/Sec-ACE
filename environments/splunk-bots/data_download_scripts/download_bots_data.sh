#!/usr/bin/env bash
#
# Download BOTS (Boss of the SOC) datasets from Splunk's official S3 bucket
#
# Usage:
#   ./download_bots_data.sh [v1|v2|v3|all]
#
# Datasets are pre-indexed Splunk data that can be imported directly
# into a Splunk instance.
#
# Official Sources:
#   - BOTSv1: https://github.com/splunk/botsv1
#   - BOTSv2: https://github.com/splunk/botsv2
#   - BOTSv3: https://github.com/splunk/botsv3
#

set -e

# Configuration
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
OUTPUT_DIR="${OUTPUT_DIR:-$PROJECT_ROOT/source_data}"

# Official Splunk S3 URLs
# Note: BOTSv1 has a different path structure than v2/v3
URL_V1="https://s3.amazonaws.com/botsdataset/botsv1/splunk-pre-indexed/botsv1_data_set.tgz"
URL_V1_ATTACK_ONLY="https://s3.amazonaws.com/botsdataset/botsv1/botsv1-attack-only.tgz"
URL_V2="https://botsdataset.s3.amazonaws.com/botsv2/botsv2_data_set.tgz"
URL_V2_ATTACK_ONLY="https://botsdataset.s3.amazonaws.com/botsv2/botsv2_data_set_attack_only.tgz"
URL_V3="https://botsdataset.s3.amazonaws.com/botsv3/botsv3_data_set.tgz"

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

# Get URL for version
get_url() {
    case "$1" in
        v1) echo "$URL_V1" ;;
        v1-attack) echo "$URL_V1_ATTACK_ONLY" ;;
        v2) echo "$URL_V2" ;;
        v2-attack) echo "$URL_V2_ATTACK_ONLY" ;;
        v3) echo "$URL_V3" ;;
    esac
}

# Get description for version
get_description() {
    case "$1" in
        v1) echo "2016 - Website defacement + Ransomware (~1GB, 3M+ events)" ;;
        v1-attack) echo "2016 - Attack-only subset (~135MB)" ;;
        v2) echo "2017 - APT attack on brewery (FULL ~16.4GB, 5M+ events)" ;;
        v2-attack) echo "2017 - APT attack-only (~3.2GB) - RECOMMENDED" ;;
        v3) echo "2018 - Cloud (AWS), Cryptomining, APT (~600MB, 2M+ events)" ;;
    esac
}

# Check if URL is accessible
check_url() {
    local url="$1"
    local status=$(curl -sI -o /dev/null -w "%{http_code}" "$url" 2>/dev/null)
    if [ "$status" = "200" ] || [ "$status" = "301" ] || [ "$status" = "302" ]; then
        return 0
    else
        return 1
    fi
}

# Download a specific version
download_version() {
    local version="$1"
    local url=$(get_url "$version")
    local description=$(get_description "$version")

    # Attack-only versions extract to the same directory as full versions
    local base_version="${version%-attack}"  # Remove -attack suffix if present
    local output_dir="$OUTPUT_DIR/bots${base_version}_data_set"
    local archive="$OUTPUT_DIR/bots${base_version}_data_set.tgz"

    log_header "Downloading BOTS $version"
    echo "Description: $description"
    echo "URL: $url"
    echo "Output: $output_dir"
    echo ""

    # Check if already exists
    if [ -d "$output_dir" ]; then
        log_warn "Directory already exists: $output_dir"
        echo -n "Overwrite? (y/N) "
        read -r REPLY
        if [ "$REPLY" != "y" ] && [ "$REPLY" != "Y" ]; then
            log_info "Skipping $version"
            return 0
        fi
        rm -rf "$output_dir"
    fi

    # Check URL accessibility
    log_info "Checking URL accessibility..."
    if ! check_url "$url"; then
        log_error "URL not accessible: $url"
        log_info "Alternative: Download manually from GitHub"
        log_info "  https://github.com/splunk/bots$version"
        return 1
    fi
    log_info "URL is accessible"

    # Download
    log_info "Downloading... (this may take a while)"
    if command -v wget &> /dev/null; then
        wget --progress=bar:force -O "$archive" "$url"
    else
        curl -L --progress-bar -o "$archive" "$url"
    fi

    # Verify download
    if [ ! -f "$archive" ]; then
        log_error "Download failed"
        return 1
    fi

    local size=$(du -h "$archive" | cut -f1)
    log_info "Downloaded: $size"

    # Extract
    log_info "Extracting..."
    tar -xzf "$archive" -C "$OUTPUT_DIR"

    # Clean up archive
    rm "$archive"

    # Verify extraction
    if [ -d "$output_dir" ]; then
        log_info "Extracted successfully to: $output_dir"

        # Show contents
        echo ""
        echo "Contents:"
        ls -la "$output_dir"

        # Count data buckets if present
        local bucket_dir=""
        if [ -d "$output_dir/var/lib/splunk" ]; then
            bucket_dir="$output_dir/var/lib/splunk"
        elif [ -d "$output_dir/frozen" ]; then
            bucket_dir="$output_dir/frozen"
        fi

        if [ -n "$bucket_dir" ]; then
            local bucket_count=$(find "$bucket_dir" -type d -name "db_*" 2>/dev/null | wc -l | tr -d ' ')
            log_info "Found $bucket_count data buckets"
        fi
    else
        log_error "Extraction may have failed - directory not found"
        return 1
    fi

    return 0
}

# Show dataset info
show_info() {
    log_header "BOTS Dataset Information"

    echo "Available datasets:"
    echo ""

    echo -e "${BLUE}BOTS v1 (2016)${NC}"
    echo "  Scenarios: Website defacement + Cerber ransomware"
    echo "  Size: ~1GB compressed, 3M+ events"
    echo "  URL: $URL_V1"
    echo "  GitHub: https://github.com/splunk/botsv1"
    echo "  Questions: Q101-Q119 (Scenario 1), Q200-Q211 (Scenario 2)"
    echo ""

    echo -e "${BLUE}BOTS v2 (2017)${NC}"
    echo "  Scenarios: APT attack on Frothly brewery"
    echo "  Size: ~2GB compressed, 5M+ events"
    echo "  URL: $URL_V2"
    echo "  GitHub: https://github.com/splunk/botsv2"
    echo "  Questions: Multiple difficulty levels (100-500 points)"
    echo ""

    echo -e "${BLUE}BOTS v3 (2018)${NC}"
    echo "  Scenarios: Cloud (AWS), Cryptomining, APT"
    echo "  Size: ~600MB compressed, 2M+ events"
    echo "  URL: $URL_V3"
    echo "  GitHub: https://github.com/splunk/botsv3"
    echo "  Questions: Q200-Q333 (various difficulty levels)"
    echo ""

    echo "Notes:"
    echo "  - All datasets are pre-indexed Splunk data (CC0 public domain)"
    echo "  - Extract to /opt/splunk/etc/apps/ in your Splunk instance"
    echo "  - Each dataset comes with its own index (botsv1, botsv2, botsv3)"
    echo ""
    echo "Usage after download:"
    echo "  1. Start Splunk with the data mounted"
    echo "  2. Search with: index=botsv1 earliest=0"
    echo "  3. Or use our Docker image which includes the data"
}

# Main
usage() {
    echo "Usage: $0 [command]"
    echo ""
    echo "Commands:"
    echo "  v1           Download BOTSv1 full dataset (~1GB)"
    echo "  v1-attack    Download BOTSv1 attack-only (~135MB)"
    echo "  v2           Download BOTSv2 full dataset (~16.4GB) - LARGE!"
    echo "  v2-attack    Download BOTSv2 attack-only (~3.2GB) - RECOMMENDED"
    echo "  v3           Download BOTSv3 dataset (~600MB)"
    echo "  all          Download all FULL datasets (not recommended)"
    echo "  all-attack   Download all attack-only datasets (RECOMMENDED)"
    echo "  info         Show dataset information"
    echo "  check        Check URL accessibility"
    echo ""
    echo "Environment variables:"
    echo "  OUTPUT_DIR  Where to save datasets (default: project root)"
    echo ""
    echo "Examples:"
    echo "  $0 v2-attack             # Download BOTSv2 attack-only (3.2GB)"
    echo "  $0 all-attack            # Download all attack-only datasets"
    echo "  OUTPUT_DIR=/data $0 v1   # Download to /data/"
}

main() {
    local command="${1:-info}"

    echo "========================================"
    echo "  BOTS Dataset Download Script"
    echo "========================================"
    echo "Output directory: $OUTPUT_DIR"
    echo ""

    case "$command" in
        v1)
            download_version "v1"
            ;;
        v1-attack)
            download_version "v1-attack"
            ;;
        v2)
            log_warn "BOTSv2 full is 16.4GB! Consider using 'v2-attack' (3.2GB) instead."
            echo -n "Continue with full download? (y/N) "
            read -r REPLY
            if [ "$REPLY" = "y" ] || [ "$REPLY" = "Y" ]; then
                download_version "v2"
            else
                log_info "Use: $0 v2-attack"
                exit 0
            fi
            ;;
        v2-attack)
            download_version "v2-attack"
            ;;
        v3)
            download_version "v3"
            ;;
        all)
            log_warn "This downloads ALL full datasets (~18GB total)!"
            log_info "Consider using 'all-attack' instead (~4GB total)"
            echo -n "Continue? (y/N) "
            read -r REPLY
            if [ "$REPLY" = "y" ] || [ "$REPLY" = "Y" ]; then
                download_version "v3"
                download_version "v1"
                download_version "v2"
            fi
            ;;
        all-attack)
            log_info "Downloading attack-only datasets (~4GB total)"
            download_version "v3"          # No attack-only for v3
            download_version "v1-attack"
            download_version "v2-attack"
            ;;
        info)
            show_info
            ;;
        check)
            log_header "Checking URL Accessibility"
            echo -n "BOTS v1: "
            if check_url "$URL_V1"; then
                echo -e "${GREEN}OK${NC}"
            else
                echo -e "${RED}FAILED${NC}"
            fi

            echo -n "BOTS v2: "
            if check_url "$URL_V2"; then
                echo -e "${GREEN}OK${NC}"
            else
                echo -e "${RED}FAILED${NC}"
            fi

            echo -n "BOTS v3: "
            if check_url "$URL_V3"; then
                echo -e "${GREEN}OK${NC}"
            else
                echo -e "${RED}FAILED${NC}"
            fi
            ;;
        help|--help|-h)
            usage
            exit 0
            ;;
        *)
            log_error "Unknown command: $command"
            usage
            exit 1
            ;;
    esac
}

main "$@"
