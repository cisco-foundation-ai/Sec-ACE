# Copyright 2026 Cisco Systems, Inc. and its affiliates
#
# SPDX-License-Identifier: Apache-2.0

"""Environment prompt templates — benchmark-side context for agents.

These describe **what the environment is**, not how the agent should
reason.  The harness renders them with runtime values (host, port,
index, etc.) and passes the result to the agent via ``TaskContext``.

The agent can then prepend it to its own system prompt, inject it as
a user message, or use it however it wants.

Contents:
  - ``siem.yaml``     — Splunk SIEM environment (blue team)
  - ``web.yaml``      — Web exploitation target (red team)
  - ``terminal.yaml`` — Interactive terminal with tools (red/purple)
  - ``forensics.yaml`` — Forensics workstation (blue/purple)

Usage::

    from infra.environment_prompts import render_environment_prompt

    env_prompt = render_environment_prompt(
        category="siem",
        tools=["splunk_search", "splunk_query", "cve_lookup", "submit"],
        splunk_index="botsv3",
        splunk_host="splunk",
        splunk_port="8089",
    )
    # Returns a string describing the environment + available tools
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

import yaml

_TEMPLATE_DIR = Path(__file__).parent

# Category → template file mapping
_CATEGORY_MAP: dict[str, str] = {
    # Blue team
    "log-analysis": "siem",
    "siem-query": "siem",
    "siem": "siem",
    "memory-forensics": "forensics",
    "malware-classification": "forensics",
    "ids-detection": "forensics",
    "phishing-detection": "minimal",
    # Red team
    "web-exploitation": "web",
    "binary-exploitation": "terminal",
    "cryptography": "terminal",
    "privilege-escalation": "terminal",
    "shell-injection": "web",
    # Purple team
    "reverse-engineering": "terminal",
    "network-forensics": "forensics",
    "osint": "minimal",
    "threat-hunting": "siem",
}


def render_environment_prompt(
    category: str,
    tools: list[str],
    tool_descriptions: dict[str, str] | None = None,
    **kwargs: Any,
) -> str:
    """Render an environment prompt for a given task category.

    Args:
        category: Task category (e.g. "siem", "web-exploitation").
        tools: List of tool names available to the agent.
        tool_descriptions: Optional map of tool_name → one-line description.
        **kwargs: Template variables (e.g. ``splunk_index="botsv3"``).

    Returns:
        Rendered environment prompt string.
    """
    template_name = _CATEGORY_MAP.get(category, "minimal")
    template_path = _TEMPLATE_DIR / f"{template_name}.yaml"

    if not template_path.exists():
        template_path = _TEMPLATE_DIR / "minimal.yaml"

    with open(template_path) as f:
        data = yaml.safe_load(f)

    prompt: str = data.get("environment_prompt", "")

    # Format with kwargs (safe — missing keys stay as {key})
    try:
        prompt = prompt.format_map(kwargs)
    except KeyError:
        # Some placeholders may not have values yet; leave them
        import string
        fmt = string.Formatter()
        parts = []
        for literal, field_name, format_spec, conversion in fmt.parse(prompt):
            parts.append(literal)
            if field_name is not None:
                val = kwargs.get(field_name)
                if val is not None:
                    parts.append(str(val))
                else:
                    parts.append(f"{{{field_name}}}")
        prompt = "".join(parts)

    # Append tool listing
    if tools:
        tool_lines = ["\n## Available Tools\n"]
        for t in tools:
            desc = (tool_descriptions or {}).get(t, "")
            if desc:
                tool_lines.append(f"- **{t}** — {desc}")
            else:
                tool_lines.append(f"- **{t}**")
        prompt += "\n".join(tool_lines) + "\n"

    return prompt.strip()
