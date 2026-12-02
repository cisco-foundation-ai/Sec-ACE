# Copyright 2026 Cisco Systems, Inc. and its affiliates
#
# SPDX-License-Identifier: Apache-2.0

"""
Agent module for Sec-ACE.

Provides async ReAct agent with function calling for Splunk security analysis.
"""

from agent.react_agent import ReactAgent, AgentResult, Status, run_batch

__all__ = [
    "ReactAgent",
    "AgentResult",
    "Status",
    "run_batch",
]
