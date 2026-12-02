# Copyright 2026 Cisco Systems, Inc. and its affiliates
#
# SPDX-License-Identifier: Apache-2.0

"""
CVE Lookup Tool - Query NIST National Vulnerability Database

API Documentation: https://nvd.nist.gov/developers/vulnerabilities

No API key required, but rate limits apply:
- Without key: 5 requests per 30 seconds
- With key: 50 requests per 30 seconds

Get API key (optional): https://nvd.nist.gov/developers/request-an-api-key
"""

import requests
import time
from typing import Optional
from dataclasses import dataclass


@dataclass
class CVEResult:
    """Structured CVE lookup result."""
    cve_id: str
    description: str
    severity: Optional[str] = None
    cvss_score: Optional[float] = None
    cvss_vector: Optional[str] = None
    cwe_ids: Optional[list] = None
    references: Optional[list] = None
    published: Optional[str] = None
    modified: Optional[str] = None
    error: Optional[str] = None

    def to_dict(self) -> dict:
        return {k: v for k, v in self.__dict__.items() if v is not None}

    def __str__(self) -> str:
        if self.error:
            return f"CVE Lookup Error: {self.error}"

        lines = [
            f"CVE ID: {self.cve_id}",
            f"Severity: {self.severity or 'Unknown'} (CVSS: {self.cvss_score or 'N/A'})",
            f"Description: {self.description[:500]}{'...' if len(self.description) > 500 else ''}",
        ]

        if self.cwe_ids:
            lines.append(f"CWEs: {', '.join(self.cwe_ids)}")

        if self.references:
            lines.append(f"References: {', '.join(self.references[:3])}")

        return "\n".join(lines)


class CVETool:
    """
    Query CVE details from the National Vulnerability Database.

    Usage:
        tool = CVETool()
        result = tool.lookup("CVE-2017-16995")
        print(result)

        # Or search by keyword
        results = tool.search("Apache Struts", limit=5)
    """

    BASE_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"

    def __init__(self, api_key: Optional[str] = None):
        """
        Initialize CVE tool.

        Args:
            api_key: Optional NVD API key for higher rate limits.
        """
        self.api_key = api_key
        self.headers = {}
        if api_key:
            self.headers["apiKey"] = api_key

        # Rate limiting
        self._last_request = 0
        self._min_interval = 6.0 if not api_key else 0.6  # seconds between requests

    def _rate_limit(self):
        """Enforce rate limiting."""
        elapsed = time.time() - self._last_request
        if elapsed < self._min_interval:
            time.sleep(self._min_interval - elapsed)
        self._last_request = time.time()

    def lookup(self, cve_id: str) -> CVEResult:
        """
        Look up a specific CVE by ID.

        Args:
            cve_id: CVE identifier (e.g., "CVE-2017-16995")

        Returns:
            CVEResult with vulnerability details
        """
        cve_id = cve_id.upper().strip()

        # Validate format
        if not cve_id.startswith("CVE-"):
            cve_id = f"CVE-{cve_id}"

        self._rate_limit()

        try:
            response = requests.get(
                self.BASE_URL,
                params={"cveId": cve_id},
                headers=self.headers,
                timeout=30
            )
            response.raise_for_status()
            data = response.json()

            if data.get("totalResults", 0) == 0:
                return CVEResult(
                    cve_id=cve_id,
                    description="",
                    error=f"CVE {cve_id} not found in NVD"
                )

            cve = data["vulnerabilities"][0]["cve"]
            return self._parse_cve(cve)

        except requests.exceptions.Timeout:
            return CVEResult(cve_id=cve_id, description="", error="Request timed out")
        except requests.exceptions.RequestException as e:
            return CVEResult(cve_id=cve_id, description="", error=f"Request failed: {str(e)}")
        except Exception as e:
            return CVEResult(cve_id=cve_id, description="", error=f"Parse error: {str(e)}")

    def search(
        self,
        keyword: Optional[str] = None,
        cwe_id: Optional[str] = None,
        severity: Optional[str] = None,
        limit: int = 10
    ) -> list[CVEResult]:
        """
        Search CVEs by keyword, CWE, or severity.

        Args:
            keyword: Search term (searches CVE descriptions)
            cwe_id: Filter by CWE (e.g., "CWE-79" for XSS)
            severity: CVSS v3 severity (LOW, MEDIUM, HIGH, CRITICAL)
            limit: Maximum results to return (max 100)

        Returns:
            List of CVEResult objects
        """
        params = {"resultsPerPage": min(limit, 100)}

        if keyword:
            params["keywordSearch"] = keyword
        if cwe_id:
            params["cweId"] = cwe_id.upper()
        if severity:
            params["cvssV3Severity"] = severity.upper()

        self._rate_limit()

        try:
            response = requests.get(
                self.BASE_URL,
                params=params,
                headers=self.headers,
                timeout=30
            )
            response.raise_for_status()
            data = response.json()

            results = []
            for vuln in data.get("vulnerabilities", [])[:limit]:
                results.append(self._parse_cve(vuln["cve"], summary=True))

            return results

        except Exception as e:
            return [CVEResult(cve_id="", description="", error=f"Search failed: {str(e)}")]

    def _parse_cve(self, cve: dict, summary: bool = False) -> CVEResult:
        """Parse NVD CVE response into CVEResult."""
        cve_id = cve.get("id", "Unknown")

        # Get English description
        descriptions = cve.get("descriptions", [])
        description = next(
            (d["value"] for d in descriptions if d["lang"] == "en"),
            "No description available"
        )

        # Get CVSS v3.1 or v3.0 scores
        metrics = cve.get("metrics", {})
        severity = None
        cvss_score = None
        cvss_vector = None

        for metric_key in ["cvssMetricV31", "cvssMetricV30"]:
            if metric_key in metrics:
                cvss_data = metrics[metric_key][0].get("cvssData", {})
                severity = cvss_data.get("baseSeverity")
                cvss_score = cvss_data.get("baseScore")
                cvss_vector = cvss_data.get("vectorString")
                break

        # Fallback to CVSS v2
        if not severity and "cvssMetricV2" in metrics:
            cvss_data = metrics["cvssMetricV2"][0].get("cvssData", {})
            cvss_score = cvss_data.get("baseScore")
            cvss_vector = cvss_data.get("vectorString")
            # Map v2 score to severity
            if cvss_score:
                if cvss_score >= 7.0:
                    severity = "HIGH"
                elif cvss_score >= 4.0:
                    severity = "MEDIUM"
                else:
                    severity = "LOW"

        # Get CWEs
        cwe_ids = []
        for weakness in cve.get("weaknesses", []):
            for desc in weakness.get("description", []):
                if desc.get("lang") == "en" and desc.get("value", "").startswith("CWE-"):
                    cwe_ids.append(desc["value"])

        # Get references (limited for summary)
        references = None
        if not summary:
            references = [
                ref.get("url")
                for ref in cve.get("references", [])[:10]
                if ref.get("url")
            ]

        return CVEResult(
            cve_id=cve_id,
            description=description[:300] + "..." if summary and len(description) > 300 else description,
            severity=severity,
            cvss_score=cvss_score,
            cvss_vector=cvss_vector,
            cwe_ids=cwe_ids if cwe_ids else None,
            references=references,
            published=cve.get("published"),
            modified=cve.get("lastModified")
        )


# Convenience function for simple usage
def cve_lookup(cve_id: str, api_key: Optional[str] = None) -> dict:
    """
    Quick CVE lookup function.

    Args:
        cve_id: CVE identifier (e.g., "CVE-2017-16995")
        api_key: Optional NVD API key

    Returns:
        Dict with CVE details
    """
    tool = CVETool(api_key)
    result = tool.lookup(cve_id)
    return result.to_dict()


if __name__ == "__main__":
    # Test the tool
    tool = CVETool()

    print("=== CVE Lookup Test ===\n")

    # Test specific CVE lookup
    test_cves = ["CVE-2017-16995", "CVE-2017-5638", "CVE-2021-44228"]

    for cve_id in test_cves:
        print(f"Looking up {cve_id}...")
        result = tool.lookup(cve_id)
        print(result)
        print("-" * 60)

    # Test search
    print("\n=== CVE Search Test ===\n")
    results = tool.search("privilege escalation linux kernel", limit=3)
    for r in results:
        print(r)
        print("-" * 40)
