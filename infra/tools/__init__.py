# Copyright 2026 Cisco Systems, Inc. and its affiliates
#
# SPDX-License-Identifier: Apache-2.0

"""Tool registry for Sec-ACE agents.

Tools are the actions available to agents. Each task declares which tools
it requires, and the harness loads only those tools for the run.

Uniform toolset (offline-by-design — see docs/AGENT_HARNESS.md): the core 4
for every env, plus the splunk_* pair for the Splunk env only.

Tool modules:
  - ``registry.py``       → Tool + ToolRegistry (schema + handler wiring)
  - ``terminal.py``       → bash_exec, file_read, file_write  (core action set)
  - ``siem.py``           → SplunkTools (splunk_search, splunk_query)

Handler binding:
  - Terminal tools have handlers wired at import time.
  - SIEM tools need ``registry.bind_splunk(config, client)`` at runtime
    (the harness does this only for the Splunk env).

Usage::

    from infra.tools import ToolRegistry

    registry = ToolRegistry()

    # Get OpenAI function-calling schemas for a task's tools
    schemas = registry.get_openai_schemas(["splunk_search", "splunk_query", "submit"])

    # Bind SIEM tools at runtime
    registry.bind_splunk(config, http_client)
"""

from infra.tools.registry import ToolRegistry, Tool

__all__ = ["ToolRegistry", "Tool"]
