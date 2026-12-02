#!/usr/bin/env bash
# Pre-build hook invoked by the test harness before `docker compose build`.
# Stages the 3 BOTS datasets from source_data/ into docker/splunk/ build
# context and builds the soc-bench-splunk:bots3 image so docker compose can
# launch from the local image cache.
#
# Idempotent: skips work if the image is already built and the staged
# directories are present.
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

if docker image inspect soc-bench-splunk:bots3 >/dev/null 2>&1; then
    echo "splunk-bots: image already built, skipping prebuild"
    exit 0
fi

bash "$HERE/docker/splunk/build_bots3.sh" --keep-stage
