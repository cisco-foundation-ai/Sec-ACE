# Copyright 2026 Cisco Systems, Inc. and its affiliates
#
# SPDX-License-Identifier: Apache-2.0

"""Observability layer for the eval harness.

Phase-2 public API: ``LocalStore``, ``TrajectoryWriter``, ``ResultsWriter``.

Legacy API (kept for back-compat): ``ObservabilityBackend``, ``TraceEvent``,
``NoOpBackend``, ``LocalJSONBackend``, ``StreamingJSONBackend``.
"""
from __future__ import annotations

# Phase 2
from .local_store import LocalStore
from .trajectory import TrajectoryWriter, replay, safe_task_id
from .results_jsonl import ResultsWriter, aggregate, iter_results

# Legacy
from .base import NoOpBackend, ObservabilityBackend, TraceEvent  # noqa: F401

__all__ = [
    # Phase 2
    "LocalStore",
    "TrajectoryWriter", "replay", "safe_task_id",
    "ResultsWriter", "aggregate", "iter_results",
    # Legacy
    "ObservabilityBackend", "TraceEvent", "NoOpBackend",
]

# Legacy LocalJSONBackend / StreamingJSONBackend imports may fail if
# `local.py` uses old bare-name imports — keep optional.
try:
    from .local import LocalJSONBackend  # noqa: F401
    __all__.append("LocalJSONBackend")
except ImportError:
    pass

try:
    from .langsmith import LangSmithBackend  # noqa: F401
    __all__.append("LangSmithBackend")
except ImportError:
    pass  # langsmith not installed
