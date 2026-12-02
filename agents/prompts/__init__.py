# Copyright 2026 Cisco Systems, Inc. and its affiliates
#
# SPDX-License-Identifier: Apache-2.0

"""Agent system prompts — one YAML per team colour.

These prompts define **agent behaviour** (reasoning strategy, tool usage
patterns, investigation workflow).  They are NOT part of the benchmark —
they are part of the reference agent implementation.

Someone bringing their own agent would use their own prompts.

Usage::

    from agents.prompts import load_prompt

    prompt = load_prompt("blue", index="botsv3")
"""

from __future__ import annotations

from pathlib import Path

import yaml

_PROMPT_DIR = Path(__file__).parent


def load_prompt(team: str, **kwargs: str) -> str:
    """Load and format a team-specific system prompt.

    Args:
        team: Team colour — ``"blue"``, ``"red"``, or ``"purple"``.
        **kwargs: Substitution variables (e.g. ``index="botsv3"``).

    Returns:
        Formatted system prompt string.

    Raises:
        FileNotFoundError: If no prompt file exists for the requested team.
    """
    path = _PROMPT_DIR / f"{team}.yaml"
    if not path.exists():
        raise FileNotFoundError(f"No prompt file for team '{team}' at {path}")

    with open(path) as f:
        data = yaml.safe_load(f)

    prompt: str = data.get("system_prompt", "")
    if kwargs:
        prompt = prompt.format_map(kwargs)
    return prompt
