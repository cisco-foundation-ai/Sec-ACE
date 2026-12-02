# Copyright 2026 Cisco Systems, Inc. and its affiliates
#
# SPDX-License-Identifier: Apache-2.0

"""
SOC Agent Tools

Tools for the Sec-ACEmark:

1. Splunk Tools (splunk_search, splunk_query)
   - Query Splunk data via REST API

2. External Tools (cve_lookup, mitre_technique, web_search, web_extract)
   - CVE lookup from NVD (no API key required)
   - MITRE ATT&CK queries (no API key required)
   - Web search & page extraction via Tavily (requires TAVILY_API_KEY)

Setup:
    pip install requests httpx mitreattack-python tavily-python

Required API keys:
    - TAVILY_API_KEY: https://tavily.com (web search & extract)

Optional API keys (for better rate limits):
    - NVD_API_KEY: https://nvd.nist.gov/developers/request-an-api-key
"""

# Splunk tools
from .splunk_tools import SplunkTools, SplunkConfig, SPLUNK_TOOLS, SUBMIT_TOOL

# External tools
from .cve_tool import CVETool, cve_lookup
from .mitre_tool import MITRETool, mitre_technique, mitre_search
from .web_search_tool import WebSearchTool, web_search, web_extract
from .external_tools import ExternalTools, EXTERNAL_TOOLS

# Combined tool definitions for agent
ALL_TOOLS = SPLUNK_TOOLS + [SUBMIT_TOOL] + EXTERNAL_TOOLS

__all__ = [
    # Splunk
    "SplunkTools",
    "SplunkConfig",
    "SPLUNK_TOOLS",
    "SUBMIT_TOOL",
    # External
    "CVETool",
    "MITRETool",
    "WebSearchTool",
    "ExternalTools",
    "EXTERNAL_TOOLS",
    # Convenience functions
    "cve_lookup",
    "mitre_technique",
    "mitre_search",
    "web_search",
    "web_extract",
    # All tools combined
    "ALL_TOOLS",
]
