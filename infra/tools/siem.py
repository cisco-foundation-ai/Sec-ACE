# Copyright 2026 Cisco Systems, Inc. and its affiliates
#
# SPDX-License-Identifier: Apache-2.0

"""SIEM tools — Splunk search and query via REST API.

Synchronous httpx wrapper around Splunk's ``/services/search/jobs/export``
endpoint. Returns formatted text suitable for feeding back into an LLM
agent's observation prompt.

Note on sync vs async:
    Earlier versions used ``httpx.AsyncClient`` (inherited from
    ``bots_agentic_env`` which has a long-running event loop). The
    sec-ace harness drives tool calls from a *sync* agent loop;
    each call would have to spin up a fresh ``asyncio.run()``, which
    breaks the AsyncClient's loop binding on the second call
    ("Event loop is closed"). Sync httpx is the right shape for this
    use-case and is what we use now.

Retry & concurrency notes:
    With 8+ parallel question workers all hitting one Splunk container,
    splunkd can return 503 or close TCP connections under load. Mirrors
    the reference ``bots_agentic_env`` impl (agent/react_agent.py
    ``_splunk_post``), but adapted to sync httpx and broadened to also
    catch the TLS / connection-reset exceptions we see in practice
    (``Errno 104 Connection reset by peer``,
    ``SSL UNEXPECTED_EOF_WHILE_READING``). Up to 10 retries with
    exponential backoff + jitter (0.5 → 8 s); typical successful
    request needs 0 retries, overloaded splunk recovers in 1–3.
"""

from __future__ import annotations

import json
import random
import time
from dataclasses import dataclass
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    import httpx


# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------

@dataclass
class SplunkConfig:
    """Splunk connection configuration.

    Populated from the ``services`` section of a task's ``environment``
    definition or from ``configs/services.yaml``.
    """

    host: str = "localhost"
    port: int = 8089
    username: str = "admin"
    password: str = "socbench123"
    index: str = "botsv3"
    verify_ssl: bool = False

    @property
    def url(self) -> str:
        return f"https://{self.host}:{self.port}"

    @property
    def auth(self) -> tuple[str, str]:
        return (self.username, self.password)


# ---------------------------------------------------------------------------
# Tool implementations
# ---------------------------------------------------------------------------

class SplunkTools:
    """Splunk search and query tools (sync).

    The ``http_client`` arg is accepted for back-compat but ignored; a
    fresh sync ``httpx.Client`` is opened per call to keep connection
    state simple (each agent tool call is a single short request).

    Usage::

        config = SplunkConfig(host="splunk", index="botsv3")
        tools = SplunkTools(config)
        result = tools.search("malware.exe")
        result = tools.query("index=botsv3 | stats count by sourcetype")
    """

    def __init__(self, config: SplunkConfig, http_client: "httpx.Client | None" = None) -> None:
        self.config = config
        # Kept on instance for callers that want to inspect/replace it;
        # not actually reused across calls — see class docstring.
        self.http_client = http_client

    # ── splunk_search ────────────────────────────────────────────────────

    def search(self, keywords: str, max_results: int = 20) -> str:
        """Simple free-text keyword search across Splunk data."""
        query = f"search index={self.config.index} {keywords} | head {max_results}"
        return self._run_query(query, max_count=max_results,
                               empty_msg=f"No results found for keywords: '{keywords}'. "
                                         "Try different terms or use splunk_query for more control.")

    # ── splunk_query ─────────────────────────────────────────────────────

    def query(self, query: str) -> str:
        """Execute a full SPL query."""
        if "index=" not in query.lower():
            query = f"index={self.config.index} {query}"
        if not query.strip().startswith("search") and not query.strip().startswith("|"):
            query = f"search {query}"
        return self._run_query(query, max_count=50,
                               empty_msg="No results found. Try adjusting your query.")

    # ── shared backend ───────────────────────────────────────────────────

    # Retry policy — see module docstring. Empirical:
    #   - 5–8 parallel workers can saturate splunkd's search dispatcher;
    #     overload manifests as 503, RST, or SSL_EOF.
    #   - 10 retries × cumulative backoff (0.5+1+2+4+8+8+...) ≈ ≤45s
    #     worst-case wait, well within the per-call 60s timeout budget.
    _MAX_RETRIES = 10
    _RETRY_BASE_DELAY = 0.5
    _RETRY_MAX_DELAY = 8.0

    def _post_with_retry(self, data: dict) -> "httpx.Response | str":
        """POST to Splunk with retry on transient overload signals.

        Returns the final ``httpx.Response`` on success or any non-503
        terminal status, or an ``[ERROR] ...`` string if every retry
        exhausted. Retries cover both:
          - 503 Service Unavailable (splunkd dispatch queue full)
          - httpx transport exceptions (RemoteProtocolError,
            ReadError, ConnectError) — these surface as Connection-reset
            and SSL-EOF in the wild under heavy concurrency.
        """
        import httpx
        transient_excs = (
            httpx.RemoteProtocolError,
            httpx.ReadError,
            httpx.ConnectError,
            httpx.ConnectTimeout,
            httpx.ReadTimeout,
        )
        last_err: str | None = None
        with httpx.Client(verify=self.config.verify_ssl, timeout=60) as client:
            for attempt in range(self._MAX_RETRIES + 1):
                try:
                    response = client.post(
                        f"{self.config.url}/services/search/jobs/export",
                        auth=self.config.auth,
                        data=data,
                    )
                    if response.status_code != 503 or attempt == self._MAX_RETRIES:
                        return response
                    last_err = f"HTTP 503 (attempt {attempt + 1})"
                except transient_excs as e:
                    last_err = f"{type(e).__name__}: {str(e)[:100]}"
                    if attempt == self._MAX_RETRIES:
                        return f"[ERROR] {last_err} (after {attempt + 1} retries)"
                # Exponential backoff with jitter, capped.
                delay = min(self._RETRY_BASE_DELAY * (2 ** attempt),
                            self._RETRY_MAX_DELAY) + random.uniform(0, 0.5)
                time.sleep(delay)
        # Shouldn't reach here, but be explicit.
        return f"[ERROR] {last_err or 'unknown'} (after {self._MAX_RETRIES + 1} retries)"

    def _run_query(self, query: str, *, max_count: int, empty_msg: str) -> str:
        try:
            response = self._post_with_retry({
                "search": query,
                "output_mode": "json",
                "earliest_time": "0",
                "latest_time": "now",
                "max_count": max_count,
            })
            # _post_with_retry returns str on exhausted retries
            if isinstance(response, str):
                return response

            if response.status_code == 401:
                return "[ERROR] Authentication failed"
            if response.status_code != 200:
                return f"[ERROR] HTTP {response.status_code}: {response.text[:200]}"

            results = _parse_results(response.text)
            if not results:
                return empty_msg

            output = [f"Found {len(results)} results:"]
            for i, r in enumerate(results[:15], 1):
                output.append(f"\n--- Result {i} ---")
                if "_time" in r:
                    output.append(f"  _time: {r['_time']}")
                if "_raw" in r:
                    raw = str(r["_raw"])[:500]
                    output.append(f"  _raw: {raw}")
                for k, v in list(r.items())[:10]:
                    if k in ("_raw", "_time"):
                        continue
                    if not k.startswith("_"):
                        output.append(f"  {k}: {str(v)[:200]}")
            if len(results) > 15:
                output.append(f"\n... and {len(results) - 15} more results")
            return "\n".join(output)

        except Exception as e:
            return f"[ERROR] {e}"


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _parse_results(response_text: str) -> list[dict]:
    """Parse Splunk JSON export response (one JSON object per line)."""
    results: list[dict] = []
    for line in response_text.strip().split("\n"):
        if line:
            try:
                data = json.loads(line)
                if "result" in data:
                    results.append(data["result"])
            except json.JSONDecodeError:
                continue
    return results
