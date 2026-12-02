# Copyright 2026 Cisco Systems, Inc. and its affiliates
#
# SPDX-License-Identifier: Apache-2.0

"""
Web Search & Extract Tools — powered by Tavily API

Tavily provides two capabilities:
  1. **Search** — web search optimised for LLM agents
  2. **Extract** — fetch and parse the content of a specific URL

Setup:
    pip install tavily-python

    # Set your API key (get one at https://tavily.com)
    export TAVILY_API_KEY="tvly-YOUR_API_KEY"
"""

import os
from typing import Optional
from dataclasses import dataclass, field


# ---------------------------------------------------------------------------
# Data classes (kept for compatibility with the rest of the codebase)
# ---------------------------------------------------------------------------

@dataclass
class SearchResult:
    """Single search result."""
    title: str
    link: str
    snippet: str

    def __str__(self) -> str:
        return f"{self.title}\n  {self.link}\n  {self.snippet[:200]}"


@dataclass
class SearchResponse:
    """Search response with multiple results."""
    query: str
    results: list = field(default_factory=list)
    error: Optional[str] = None

    def to_dict(self) -> dict:
        return {
            "query": self.query,
            "results": [{"title": r.title, "link": r.link, "snippet": r.snippet} for r in self.results],
            "error": self.error,
        }

    def __str__(self) -> str:
        if self.error:
            return f"Search Error: {self.error}"

        lines = [f"Search: {self.query}", f"Found {len(self.results)} results:", ""]
        for i, r in enumerate(self.results, 1):
            lines.append(f"{i}. {r.title}")
            lines.append(f"   {r.link}")
            lines.append(f"   {r.snippet[:200]}")
            lines.append("")
        return "\n".join(lines)


@dataclass
class ExtractResponse:
    """Response from extracting a web page."""
    url: str
    content: str = ""
    error: Optional[str] = None

    def __str__(self) -> str:
        if self.error:
            return f"Extract Error: {self.error}"
        # Truncate very long pages to keep context manageable for the agent
        text = self.content if len(self.content) <= 4000 else self.content[:4000] + "\n\n... [content truncated]"
        return f"Extracted from {self.url}:\n\n{text}"


# ---------------------------------------------------------------------------
# Tavily-backed tool
# ---------------------------------------------------------------------------

class WebSearchTool:
    """
    Web search + page extraction via the Tavily API.

    Usage:
        tool = WebSearchTool(api_key="tvly-...")
        print(tool.search("Who is Leo Messi?"))
        print(tool.extract("https://en.wikipedia.org/wiki/Lionel_Messi"))
    """

    def __init__(self, api_key: Optional[str] = None):
        self.api_key = api_key or os.getenv("TAVILY_API_KEY", "")
        self._client = None

    @property
    def client(self):
        if self._client is None:
            if not self.api_key:
                raise RuntimeError(
                    "TAVILY_API_KEY is not set.  "
                    "Get a key at https://tavily.com and export TAVILY_API_KEY=tvly-..."
                )
            from tavily import TavilyClient
            self._client = TavilyClient(api_key=self.api_key)
        return self._client

    # -- search -------------------------------------------------------------

    def search(self, query: str, num_results: int = 5) -> SearchResponse:
        """
        Search the web via Tavily.

        Args:
            query: Search query
            num_results: Number of results to return (max 10)

        Returns:
            SearchResponse with results
        """
        num_results = min(num_results, 10)
        try:
            raw = self.client.search(query, max_results=num_results)
            results = []
            for item in raw.get("results", []):
                results.append(SearchResult(
                    title=item.get("title", ""),
                    link=item.get("url", ""),
                    snippet=item.get("content", ""),
                ))
            return SearchResponse(query=query, results=results)
        except Exception as e:
            return SearchResponse(query=query, error=str(e))

    # -- extract (browse) ---------------------------------------------------

    def extract(self, url: str) -> ExtractResponse:
        """
        Extract / browse the content of a specific URL via Tavily.

        Args:
            url: The URL to fetch and parse

        Returns:
            ExtractResponse with page content
        """
        try:
            raw = self.client.extract(url)
            # raw["results"] is a list; each entry has "url" and "raw_content"
            parts = []
            for item in raw.get("results", []):
                text = item.get("raw_content", "")
                if text:
                    parts.append(text)
            content = "\n\n".join(parts) if parts else "(no content extracted)"
            return ExtractResponse(url=url, content=content)
        except Exception as e:
            return ExtractResponse(url=url, error=str(e))


# ---------------------------------------------------------------------------
# Convenience functions
# ---------------------------------------------------------------------------

def web_search(query: str, num_results: int = 5, api_key: Optional[str] = None) -> dict:
    """Quick web search via Tavily."""
    tool = WebSearchTool(api_key=api_key)
    return tool.search(query, num_results).to_dict()


def web_extract(url: str, api_key: Optional[str] = None) -> str:
    """Quick page extraction via Tavily."""
    tool = WebSearchTool(api_key=api_key)
    return str(tool.extract(url))


# ---------------------------------------------------------------------------
# CLI self-test
# ---------------------------------------------------------------------------

if __name__ == "__main__":
    tool = WebSearchTool()

    print("=== Tavily Search Test ===\n")
    for q in [
        "CVE-2017-16995 linux kernel",
        "Apache Struts OGNL injection",
        "USB vendor ID 13fe",
    ]:
        print(f"Searching: {q}")
        print(tool.search(q, num_results=3))
        print("-" * 60)

    print("\n=== Tavily Extract Test ===\n")
    url = "https://en.wikipedia.org/wiki/Artificial_intelligence"
    print(f"Extracting: {url}")
    print(tool.extract(url))
