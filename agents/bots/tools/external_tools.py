# Copyright 2026 Cisco Systems, Inc. and its affiliates
#
# SPDX-License-Identifier: Apache-2.0

"""
External Tools - CVE, MITRE ATT&CK, Web Search, Web Extract & Base64 Decode

These tools query external threat intelligence sources.
Used to augment Splunk analysis with external knowledge.
"""

import base64
from typing import Optional
from .cve_tool import CVETool
from .mitre_tool import MITRETool
from .web_search_tool import WebSearchTool


class ExternalTools:
    """
    Collection of external threat intelligence tools.

    Usage:
        tools = ExternalTools(tavily_api_key="tvly-...")

        # CVE lookup
        result = tools.cve_lookup("CVE-2017-16995")

        # MITRE ATT&CK technique
        result = tools.mitre_technique("T1068")

        # Web search
        result = tools.web_search("USB vendor ID 13fe")

        # Web page extraction
        result = tools.web_extract("https://nvd.nist.gov/vuln/detail/CVE-2017-16995")
    """

    def __init__(
        self,
        nvd_api_key: Optional[str] = None,
        tavily_api_key: Optional[str] = None,
    ):
        """
        Initialize external tools.

        Args:
            nvd_api_key: Optional NVD API key for higher rate limits
            tavily_api_key: Tavily API key for web search and extract
        """
        self._cve_tool = CVETool(api_key=nvd_api_key)
        self._mitre_tool = MITRETool()
        self._web_tool = WebSearchTool(api_key=tavily_api_key)

    def cve_lookup(self, cve_id: str) -> str:
        """
        Look up CVE details from NVD.

        Args:
            cve_id: CVE identifier (e.g., "CVE-2017-16995")

        Returns:
            Formatted string with CVE details
        """
        result = self._cve_tool.lookup(cve_id)
        return str(result)

    def cve_search(self, keyword: str, severity: Optional[str] = None, limit: int = 5) -> str:
        """
        Search CVEs by keyword.

        Args:
            keyword: Search term
            severity: Optional severity filter (LOW, MEDIUM, HIGH, CRITICAL)
            limit: Max results

        Returns:
            Formatted string with matching CVEs
        """
        results = self._cve_tool.search(keyword=keyword, severity=severity, limit=limit)
        if not results:
            return "No CVEs found matching your search."

        output = [f"Found {len(results)} CVEs:"]
        for r in results:
            output.append(f"\n{r}")
        return "\n".join(output)

    def mitre_technique(self, technique_id: str) -> str:
        """
        Look up MITRE ATT&CK technique.

        Args:
            technique_id: Technique ID (e.g., "T1059", "T1059.001")

        Returns:
            Formatted string with technique details
        """
        result = self._mitre_tool.get_technique(technique_id)
        return str(result)

    def mitre_search(self, keyword: str, limit: int = 5) -> str:
        """
        Search MITRE ATT&CK techniques by keyword.

        Args:
            keyword: Search term
            limit: Max results

        Returns:
            Formatted string with matching techniques
        """
        results = self._mitre_tool.search_techniques(keyword, limit=limit)
        if not results:
            return "No MITRE ATT&CK techniques found matching your search."

        output = [f"Found {len(results)} techniques:"]
        for r in results:
            output.append(f"\n{r}")
        return "\n".join(output)

    def mitre_tactic(self, tactic_name: str) -> str:
        """
        Get techniques for a MITRE ATT&CK tactic.

        Args:
            tactic_name: Tactic name (e.g., "privilege-escalation")

        Returns:
            Formatted string with tactic techniques
        """
        result = self._mitre_tool.get_tactic(tactic_name)
        if result.error:
            return f"Error: {result.error}"

        output = [f"Tactic: {result.name}"]
        output.append(f"Description: {result.description[:200]}...")
        output.append(f"\nTechniques ({len(result.techniques)}):")
        for t in result.techniques[:15]:
            output.append(f"  - {t['id']}: {t['name']}")
        if len(result.techniques) > 15:
            output.append(f"  ... and {len(result.techniques) - 15} more")
        return "\n".join(output)

    def web_search(self, query: str, num_results: int = 5) -> str:
        """
        Search the web via Tavily.

        Args:
            query: Search query
            num_results: Number of results

        Returns:
            Formatted string with search results
        """
        result = self._web_tool.search(query, num_results=num_results)
        return str(result)

    def web_extract(self, url: str) -> str:
        """
        Extract / browse the content of a specific web page via Tavily.

        Args:
            url: The URL to fetch and parse

        Returns:
            Formatted string with extracted page content
        """
        result = self._web_tool.extract(url)
        return str(result)

    def base64_decode(self, encoded_text: str) -> str:
        """
        Decode a base64-encoded string.

        Useful for decoding email bodies, registry data, PowerShell commands,
        and other encoded content found in Splunk logs.

        Args:
            encoded_text: Base64-encoded string

        Returns:
            Decoded text, or error message if decoding fails
        """
        try:
            # Clean up: remove whitespace/newlines that often appear in log data
            cleaned = encoded_text.strip().replace("\n", "").replace("\r", "").replace(" ", "")
            decoded_bytes = base64.b64decode(cleaned)
            # Try UTF-8 first, fall back to latin-1 (handles any byte sequence)
            try:
                return decoded_bytes.decode("utf-8")
            except UnicodeDecodeError:
                return decoded_bytes.decode("latin-1")
        except Exception as e:
            return f"Base64 decode error: {e}"


# Tool definitions for OpenAI-style function calling
EXTERNAL_TOOLS = [
    {
        "type": "function",
        "function": {
            "name": "cve_lookup",
            "description": "Look up CVE vulnerability details from the National Vulnerability Database (NVD). Returns description, CVSS severity score, affected products, and references. Use when you need to identify what a CVE is about or verify CVE details.",
            "parameters": {
                "type": "object",
                "properties": {
                    "cve_id": {
                        "type": "string",
                        "description": "CVE identifier (e.g., 'CVE-2017-16995', 'CVE-2021-44228')"
                    }
                },
                "required": ["cve_id"]
            }
        }
    },
    {
        "type": "function",
        "function": {
            "name": "cve_search",
            "description": "Search for CVEs by keyword or severity. Use when you need to find CVEs related to a specific vulnerability type, product, or attack technique.",
            "parameters": {
                "type": "object",
                "properties": {
                    "keyword": {
                        "type": "string",
                        "description": "Search term (e.g., 'Apache Struts', 'privilege escalation', 'Linux kernel')"
                    },
                    "severity": {
                        "type": "string",
                        "enum": ["LOW", "MEDIUM", "HIGH", "CRITICAL"],
                        "description": "Optional severity filter"
                    },
                    "limit": {
                        "type": "integer",
                        "description": "Maximum results (default: 5)",
                        "default": 5
                    }
                },
                "required": ["keyword"]
            }
        }
    },
    {
        "type": "function",
        "function": {
            "name": "mitre_technique",
            "description": "Look up a MITRE ATT&CK technique by ID. Returns technique name, description, tactics (kill chain phases), detection guidance, and mitigations. Use to understand attack techniques and how to detect them.",
            "parameters": {
                "type": "object",
                "properties": {
                    "technique_id": {
                        "type": "string",
                        "description": "MITRE ATT&CK technique ID (e.g., 'T1059', 'T1059.001', 'T1068')"
                    }
                },
                "required": ["technique_id"]
            }
        }
    },
    {
        "type": "function",
        "function": {
            "name": "mitre_search",
            "description": "Search MITRE ATT&CK techniques by keyword. Use when you need to find techniques related to a specific attack type or behavior.",
            "parameters": {
                "type": "object",
                "properties": {
                    "keyword": {
                        "type": "string",
                        "description": "Search term (e.g., 'privilege escalation', 'credential dumping', 'PowerShell')"
                    },
                    "limit": {
                        "type": "integer",
                        "description": "Maximum results (default: 5)",
                        "default": 5
                    }
                },
                "required": ["keyword"]
            }
        }
    },
    {
        "type": "function",
        "function": {
            "name": "web_search",
            "description": "Search the web for external information. Use for looking up malware names, vendor information (USB vendor IDs, software vendors), threat actor details, IP geolocation, or any other information not available in Splunk.",
            "parameters": {
                "type": "object",
                "properties": {
                    "query": {
                        "type": "string",
                        "description": "Search query (e.g., 'USB vendor ID 13fe', 'W97M.Empstage discovery date', 'IP 171.103.187.218 country')"
                    },
                    "num_results": {
                        "type": "integer",
                        "description": "Number of results (default: 5)",
                        "default": 5
                    }
                },
                "required": ["query"]
            }
        }
    },
    {
        "type": "function",
        "function": {
            "name": "web_extract",
            "description": "Extract and read the full content of a specific web page. Use when web_search returns a relevant URL and you need to read the actual page content for details (e.g., reading a CVE advisory, a blog post about malware, vendor documentation, or a threat report).",
            "parameters": {
                "type": "object",
                "properties": {
                    "url": {
                        "type": "string",
                        "description": "The URL to fetch and read (e.g., 'https://nvd.nist.gov/vuln/detail/CVE-2017-16995')"
                    }
                },
                "required": ["url"]
            }
        }
    },
    {
        "type": "function",
        "function": {
            "name": "base64_decode",
            "description": "Decode a base64-encoded string. Use when you find base64-encoded content in Splunk logs — such as email bodies (content_transfer_encoding=base64), PowerShell encoded commands, or registry data containing encoded payloads.",
            "parameters": {
                "type": "object",
                "properties": {
                    "encoded_text": {
                        "type": "string",
                        "description": "The base64-encoded string to decode"
                    }
                },
                "required": ["encoded_text"]
            }
        }
    },
]
