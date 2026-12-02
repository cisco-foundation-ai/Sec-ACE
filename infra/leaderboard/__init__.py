# Copyright 2026 Cisco Systems, Inc. and its affiliates
#
# SPDX-License-Identifier: Apache-2.0

"""Sec-ACE leaderboard builder package.

The single cross-model leaderboard builder lives in :mod:`infra.leaderboard.build`
(run ``python -m infra.leaderboard.build`` or the ``scripts/build_leaderboard.sh``
wrapper). It computes the comprehensive cost-vs-performance metric schema via the
one metrics engine, :mod:`infra.leaderboard.analyze`, and writes
``leaderboard.json`` / ``LEADERBOARD.md`` / ``leaderboard.html`` into the top-level
``leaderboard_results/`` folder. See ``docs/leaderboard_metrics.md``.

Per-model, upload-ready bundles (with a webpage) are produced by
:mod:`infra.leaderboard.assemble_complete_run`, which renders via
:mod:`infra.leaderboard.visualize`.
"""
