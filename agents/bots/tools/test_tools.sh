#!/usr/bin/env bash

# Copyright 2026 Cisco Systems, Inc. and its affiliates
#
# SPDX-License-Identifier: Apache-2.0

#
# Test all external tools with real output.
#
# Usage:
#   cd sec-ace
#   ./agent/tools/test_tools.sh
#
# Requires:
#   - .env with TAVILY_API_KEY (and optionally NVD_API_KEY)
#   - pip install tavily-python requests httpx
#

set -e

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"

# Load .env from project root
if [ -f "$PROJECT_ROOT/.env" ]; then
    set -a
    source "$PROJECT_ROOT/.env"
    set +a
fi

cd "$PROJECT_ROOT"

BOLD='\033[1m'
GREEN='\033[92m'
CYAN='\033[96m'
NC='\033[0m'

header() {
    echo ""
    echo -e "${BOLD}============================================================${NC}"
    echo -e "${BOLD}  $1${NC}"
    echo -e "${BOLD}============================================================${NC}"
    echo ""
}

section() {
    echo ""
    echo -e "${CYAN}--- $1 ---${NC}"
    echo ""
}

# -----------------------------------------------------------------------

header "SOC Agent Tools — Manual Test"

echo "  TAVILY_API_KEY: ${TAVILY_API_KEY:+set (${#TAVILY_API_KEY} chars)}"
echo "  NVD_API_KEY:    ${NVD_API_KEY:-not set (optional)}"

# -----------------------------------------------------------------------
section "1. CVE Lookup: CVE-2021-44228 (Log4Shell)"

python3 -c "
from agent.tools.cve_tool import CVETool
import os
tool = CVETool(api_key=os.getenv('NVD_API_KEY'))
print(tool.lookup('CVE-2021-44228'))
"

# -----------------------------------------------------------------------
section "2. CVE Search: Apache Struts"

python3 -c "
from agent.tools.cve_tool import CVETool
import os
tool = CVETool(api_key=os.getenv('NVD_API_KEY'))
results = tool.search('Apache Struts', limit=3)
for r in results:
    print(r)
    print()
"

# -----------------------------------------------------------------------
section "3. MITRE ATT&CK Technique: T1059 (Command and Scripting Interpreter)"

python3 -c "
from agent.tools.mitre_tool import MITRETool
tool = MITRETool()
print(tool.get_technique('T1059'))
"

# -----------------------------------------------------------------------
section "4. MITRE ATT&CK Search: credential dumping"

python3 -c "
from agent.tools.mitre_tool import MITRETool
tool = MITRETool()
results = tool.search_techniques('credential dumping', limit=3)
for r in results:
    print(r)
    print()
"

# -----------------------------------------------------------------------
section "5. Web Search (Tavily): USB vendor ID 13fe"

python3 -c "
from agent.tools.web_search_tool import WebSearchTool
import os
tool = WebSearchTool(api_key=os.getenv('TAVILY_API_KEY'))
print(tool.search('USB vendor ID 13fe', num_results=3))
"

# -----------------------------------------------------------------------
section "6. Web Extract (Tavily): Log4Shell Wikipedia page"

python3 -c "
from agent.tools.web_search_tool import WebSearchTool
import os
tool = WebSearchTool(api_key=os.getenv('TAVILY_API_KEY'))
result = tool.extract('https://en.wikipedia.org/wiki/Log4Shell')
text = str(result)
# Show first 2000 chars to keep it readable
if len(text) > 2000:
    print(text[:2000])
    print()
    print(f'... [{len(text) - 2000} more chars truncated for display]')
else:
    print(text)
"

# -----------------------------------------------------------------------
section "7. Base64 Decode"

python3 -c "
from agent.tools.external_tools import ExternalTools
tools = ExternalTools()

# Simple test
result = tools.base64_decode('SGVsbG8gV29ybGQ=')
print(f'Decoded: {result}')
assert result == 'Hello World', f'Expected Hello World, got {result}'

# Test with whitespace (common in logs)
result2 = tools.base64_decode('  SGVs\nbG8g\r\nV29y bGQ=  ')
print(f'With whitespace: {result2}')
assert result2 == 'Hello World', f'Expected Hello World, got {result2}'

# Test invalid input
result3 = tools.base64_decode('not-valid-base64!!!')
print(f'Invalid input: {result3}')
assert 'error' in result3.lower(), f'Expected error message, got {result3}'

print()
print('All base64_decode tests passed!')
"

# -----------------------------------------------------------------------
section "8. Integration: ExternalTools wrapper (what the agent uses)"

python3 -c "
from agent.tools.external_tools import ExternalTools
import os

tools = ExternalTools(
    nvd_api_key=os.getenv('NVD_API_KEY'),
    tavily_api_key=os.getenv('TAVILY_API_KEY'),
)

print('--- ExternalTools.web_search ---')
print(tools.web_search('W97M.Empstage malware discovery date', num_results=3))
print()
print('--- ExternalTools.web_extract ---')
result = tools.web_extract('https://attack.mitre.org/techniques/T1059/')
# Truncate for display
if len(result) > 2000:
    print(result[:2000])
    print(f'\\n... [{len(result) - 2000} more chars]')
else:
    print(result)
"

# -----------------------------------------------------------------------
header "Done — all tools executed"
