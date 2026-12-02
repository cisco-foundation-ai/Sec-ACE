# Copyright 2026 Cisco Systems, Inc. and its affiliates
#
# SPDX-License-Identifier: Apache-2.0

"""Execution harness for Sec-ACE.

The harness orchestrates: loading tasks -> provisioning sandboxes ->
connecting agents -> running evaluation -> collecting results.
"""

from infra.harness.harness import Harness

__all__ = ["Harness"]
