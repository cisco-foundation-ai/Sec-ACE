# Copyright 2026 Cisco Systems, Inc. and its affiliates
#
# SPDX-License-Identifier: Apache-2.0

"""Reference agent implementations for Sec-ACE.

These are **example** agents that demonstrate how to implement the
``sec_agent_eval.agents.BaseAgent`` interface.  They are NOT part of the
benchmark itself — bring your own agent if you prefer.

Reference agents:
  - ``ReActAgent``    — General-purpose ReAct loop with structured tool calls
  - ``BotsReActAgent`` — BOTS-specific agent (Splunk + external intelligence)

Usage::

    from agents import ReActAgent        # reference agent
    from agents import BaseAgent  # benchmark interface

    assert isinstance(ReActAgent(...), BaseAgent)
"""

def __getattr__(name: str):
    if name == "ReActAgent":
        from agents.react_agent import ReActAgent
        return ReActAgent
    raise AttributeError(f"module 'agents' has no attribute {name!r}")

__all__ = ["ReActAgent"]
