# Copyright 2026 Cisco Systems, Inc. and its affiliates
#
# SPDX-License-Identifier: Apache-2.0

"""Model registry — per-model specs (provider, temperature support, context).

The agent loop consults this instead of hardcoding model-family quirks.
See ``configs/models.yaml`` for the data and ``registry.py`` for the loader.
"""
from __future__ import annotations

from .registry import ModelSpec, get_model_spec

__all__ = ["ModelSpec", "get_model_spec"]
