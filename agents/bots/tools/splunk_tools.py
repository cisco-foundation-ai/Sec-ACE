# Copyright 2026 Cisco Systems, Inc. and its affiliates
#
# SPDX-License-Identifier: Apache-2.0

"""
Splunk Tools - Search and Query tools for Splunk

These tools interact with a Splunk instance via REST API.
"""

import json
from typing import Optional
from dataclasses import dataclass


@dataclass
class SplunkConfig:
    """Splunk connection configuration."""
    host: str = "localhost"
    port: int = 8089
    username: str = "admin"
    password: str = "socbench123"
    index: str = "botsv3"

    @property
    def url(self) -> str:
        return f"https://{self.host}:{self.port}"

    @property
    def auth(self) -> tuple:
        return (self.username, self.password)


class SplunkTools:
    """
    Splunk search and query tools.

    Usage:
        config = SplunkConfig(host="localhost", index="botsv3")
        tools = SplunkTools(config, http_client)

        # Simple keyword search
        result = await tools.search("malware.exe", max_results=20)

        # Full SPL query
        result = await tools.query("index=botsv3 | stats count by sourcetype")
    """

    def __init__(self, config: SplunkConfig, http_client):
        """
        Initialize Splunk tools.

        Args:
            config: SplunkConfig with connection details
            http_client: httpx.AsyncClient instance
        """
        self.config = config
        self.http_client = http_client

    async def search(self, keywords: str, max_results: int = 20) -> str:
        """
        Execute simple free-text search in Splunk.

        Args:
            keywords: Keywords to search for
            max_results: Maximum number of results

        Returns:
            Formatted string with search results
        """
        query = f"search index={self.config.index} {keywords} | head {max_results}"

        try:
            response = await self.http_client.post(
                f"{self.config.url}/services/search/jobs/export",
                auth=self.config.auth,
                data={
                    "search": query,
                    "output_mode": "json",
                    "earliest_time": "0",
                    "latest_time": "now",
                    "max_count": max_results,
                },
            )

            if response.status_code == 401:
                return "[ERROR] Authentication failed"
            if response.status_code != 200:
                return f"[ERROR] HTTP {response.status_code}"

            results = self._parse_results(response.text)

            if not results:
                return f"No results found for keywords: '{keywords}'. Try different terms or use splunk_query for more control."

            output = [f"Found {len(results)} results for '{keywords}':"]
            for i, r in enumerate(results[:15], 1):
                output.append(f"\n--- Result {i} ---")
                if "_time" in r:
                    output.append(f"  _time: {r['_time']}")
                if "_raw" in r:
                    raw = str(r["_raw"])[:500]
                    output.append(f"  _raw: {raw}")
                for k, v in list(r.items())[:8]:
                    if k not in ("_raw", "_time") and not k.startswith("_"):
                        output.append(f"  {k}: {str(v)[:150]}")

            if len(results) > 15:
                output.append(f"\n... and {len(results) - 15} more results")

            return "\n".join(output)

        except Exception as e:
            return f"[ERROR] {str(e)}"

    async def query(self, query: str) -> str:
        """
        Execute full SPL query.

        Args:
            query: Full SPL query string

        Returns:
            Formatted string with query results
        """
        # Add index if not present
        if "index=" not in query.lower():
            query = f"index={self.config.index} {query}"

        # Add search command if needed
        if not query.strip().startswith("search") and not query.strip().startswith("|"):
            query = f"search {query}"

        try:
            response = await self.http_client.post(
                f"{self.config.url}/services/search/jobs/export",
                auth=self.config.auth,
                data={
                    "search": query,
                    "output_mode": "json",
                    "earliest_time": "0",
                    "latest_time": "now",
                    "max_count": 50,
                },
            )

            if response.status_code == 401:
                return "[ERROR] Authentication failed"
            if response.status_code != 200:
                return f"[ERROR] HTTP {response.status_code}"

            results = self._parse_results(response.text)

            if not results:
                return "No results found. Try adjusting your query."

            output = [f"Found {len(results)} results:"]
            for i, r in enumerate(results[:15], 1):
                output.append(f"\n--- Result {i} ---")
                for k, v in list(r.items())[:10]:
                    if not k.startswith("_") or k in ("_raw", "_time"):
                        output.append(f"  {k}: {str(v)[:200]}")

            if len(results) > 15:
                output.append(f"\n... and {len(results) - 15} more results")

            return "\n".join(output)

        except Exception as e:
            return f"[ERROR] {str(e)}"

    def _parse_results(self, response_text: str) -> list:
        """Parse Splunk JSON response."""
        results = []
        for line in response_text.strip().split("\n"):
            if line:
                try:
                    data = json.loads(line)
                    if "result" in data:
                        results.append(data["result"])
                except json.JSONDecodeError:
                    continue
        return results


# Tool definitions for OpenAI-style function calling
SPLUNK_TOOLS = [
    {
        "type": "function",
        "function": {
            "name": "splunk_search",
            "description": "Simple free-text keyword search across all Splunk data. Use this for quick lookups when you don't need complex SPL. Returns matching events with all fields.",
            "parameters": {
                "type": "object",
                "properties": {
                    "keywords": {
                        "type": "string",
                        "description": "Keywords to search for (e.g., 'malware', 'failed login', 'error 500')"
                    },
                    "max_results": {
                        "type": "integer",
                        "description": "Maximum number of results to return (default: 20)",
                        "default": 20
                    }
                },
                "required": ["keywords"]
            }
        }
    },
    {
        "type": "function",
        "function": {
            "name": "splunk_query",
            "description": "Execute a full Splunk SPL query. Use this for complex filtering, statistics, aggregations, and structured analysis.",
            "parameters": {
                "type": "object",
                "properties": {
                    "query": {
                        "type": "string",
                        "description": "Full SPL query to execute (e.g., 'index=main | stats count by src_ip')"
                    }
                },
                "required": ["query"]
            }
        }
    },
]

SUBMIT_TOOL = {
    "type": "function",
    "function": {
        "name": "submit",
        "description": "Submit your answer. You can call this multiple times to update your answer as you find more information.",
        "parameters": {
            "type": "object",
            "properties": {
                "answer": {
                    "type": "string",
                    "description": "The answer (just the value, no explanation)"
                }
            },
            "required": ["answer"]
        }
    }
}
