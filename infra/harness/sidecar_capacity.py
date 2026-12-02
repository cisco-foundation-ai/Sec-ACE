# Copyright 2026 Cisco Systems, Inc. and its affiliates
#
# SPDX-License-Identifier: Apache-2.0

"""Auto-calibrate per-side-car concurrency at task launch.

When a multi-Q env declares ``caps.parallel_questions: 16`` but the
local side-car (Splunk on a small VM) can only handle 8 before p95
latency explodes, we want the harness to detect that and throttle.

This module probes the side-car at the declared concurrency, observes
latency + error rate, and returns the safe value to actually use.
Fast (3-4 seconds) and runs ONCE per env launch — far cheaper than
discovering capacity issues mid-eval and having to re-run.

Currently only Splunk is probed; other side-cars use the declared
value as-is.
"""
from __future__ import annotations

import statistics
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Callable

# Quick queries that exercise different sourcetypes without being slow.
_SPLUNK_PROBE_QUERIES = [
    "search index=* | head 1",
    "search index=* | stats count by sourcetype | head 5",
    "search index=* earliest=-24h | head 1",
]


def auto_calibrate_splunk_concurrency(
    *,
    host: str,
    port: int,
    user: str,
    password: str,
    declared_max: int,
    log: Callable[[str], None] = print,
) -> int:
    """Probe a live Splunk and return the safe parallel_questions.

    Strategy: fire ``declared_max`` queries concurrently. If p95 latency
    explodes (> 5× of c=1 baseline) OR error rate > 10%, halve and
    retry until safe. Stops at min=1.

    Returns the largest safe value ≤ declared_max. On any unexpected
    failure (Splunk not reachable, auth failure, etc.) falls back to a
    very conservative ``min(declared_max, 4)`` — better cautious than
    crashing the eval.
    """
    if declared_max <= 1:
        return 1
    try:
        import httpx
    except ImportError:
        return min(declared_max, 4)

    def _one(q: str) -> tuple[bool, float]:
        t0 = time.monotonic()
        try:
            with httpx.Client(verify=False, timeout=20) as client:
                r = client.post(
                    f"https://{host}:{port}/services/search/jobs/export",
                    auth=(user, password),
                    data={"search": q, "output_mode": "json",
                          "earliest_time": "0", "latest_time": "now",
                          "max_count": 5},
                )
            return (r.status_code == 200), (time.monotonic() - t0) * 1000.0
        except Exception:
            return False, (time.monotonic() - t0) * 1000.0

    # Baseline: 1 query serially.
    try:
        ok_base, baseline_ms = _one(_SPLUNK_PROBE_QUERIES[0])
    except Exception as e:
        log(f"  [auto-cap] baseline probe failed: {e}; "
            f"falling back to min(declared, 4)={min(declared_max, 4)}")
        return min(declared_max, 4)
    if not ok_base:
        log(f"  [auto-cap] baseline probe got HTTP error; "
            f"falling back to min(declared, 4)={min(declared_max, 4)}")
        return min(declared_max, 4)
    log(f"  [auto-cap] baseline (c=1) p50={baseline_ms:.0f}ms")

    # Probe at declared_max; halve until safe.
    candidate = declared_max
    while candidate > 1:
        # Fire ``candidate`` queries concurrently.
        workload = [_SPLUNK_PROBE_QUERIES[i % len(_SPLUNK_PROBE_QUERIES)]
                    for i in range(candidate)]
        with ThreadPoolExecutor(max_workers=candidate) as pool:
            results = list(pool.map(_one, workload))
        n_ok = sum(1 for ok, _ in results if ok)
        if n_ok == 0:
            log(f"  [auto-cap] c={candidate} ALL FAILED; halving to {candidate // 2}")
            candidate //= 2
            continue
        oks = [ms for ok, ms in results if ok]
        p95 = sorted(oks)[max(0, int(len(oks) * 0.95) - 1)]
        err_rate = (candidate - n_ok) / candidate
        log(f"  [auto-cap] c={candidate}  p95={p95:.0f}ms  errs={err_rate:.0%}")
        if p95 <= baseline_ms * 5 and err_rate <= 0.10:
            return candidate
        candidate //= 2
    return max(1, candidate)
