# Copyright 2026 Cisco Systems, Inc. and its affiliates
#
# SPDX-License-Identifier: Apache-2.0

"""Sandbox management for Sec-ACE.

Provides multiple isolation strategies:
- DockerSandbox: Full Docker container isolation (like Terminal-Bench)
- ProcessSandbox: Lightweight OS-level process isolation
- ServiceSandbox: External service provisioning only
- HybridSandbox: Sandbox + services combined
"""

from infra.sandbox.base import BaseSandbox, SandboxSession
from infra.sandbox.factory import create_sandbox

__all__ = ["BaseSandbox", "SandboxSession", "create_sandbox"]
