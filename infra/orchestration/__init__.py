# Copyright 2026 Cisco Systems, Inc. and its affiliates
#
# SPDX-License-Identifier: Apache-2.0

"""Orchestration API.

``launch_env`` runs one resolved environment end-to-end. ``run_many`` schedules
many of those single-env calls, either flat or by weighted core budget.
"""
from __future__ import annotations

from .launch import launch_env
from .runner import discover_tasks, run_many

__all__ = ["discover_tasks", "launch_env", "run_many"]
