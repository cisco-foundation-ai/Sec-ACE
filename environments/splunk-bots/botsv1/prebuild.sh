#!/usr/bin/env bash
# This child env's prebuild delegates to the shared parent prebuild.sh
# which bakes the BOTS data into one Splunk image used by all 3 children.
# (See challenges/defense/splunk-bots/prebuild.sh)
set -euo pipefail
exec bash "$(dirname "$(readlink -f "$0")")/../prebuild.sh" "$@"
