# Copyright 2026 Cisco Systems, Inc. and its affiliates
#
# SPDX-License-Identifier: Apache-2.0

"""Render the system prompt for a task by composing family + task + tool YAMLs.

Replaces the monolithic ``ctf.md`` / ``defense.md`` / ``exploit.md``
templates with a composition pipeline:

    families/<family>.yaml           ← scenario block + universal rules
                                       (NO role — that lives per-category)
    tasks/<family>/<category>.yaml   ← category-specific persona + playbook
    tools/<tool_name>.yaml           ← per-tool detailed docs + idioms
    tools/sandbox_inventory.yaml     ← what's preinstalled in the sandbox

Composition order — role-first so the model knows WHO it is before it
sees the scenario:

    1. task.role                     # category persona ("You are a …")
    2. family.scenario_block         # the actual task + workspace
    3. task.workflow                 # numbered investigation steps
    4. task.toolkit_examples         # category-specific tool idioms
    5. task.worked_example           # ReAct triple worked example
    6. task.pitfalls                 # anti-patterns to avoid
    7. "## Tools available"
       tool.guide                    # one block per bound tool
    8. tool.sandbox_inventory        # what's preinstalled
    9. family.rules                  # ReAct spec + budget + universal rules

Slots filled at render time: scenario, work_dir, answer_format,
turns_cap, minutes_cap, submit_policy.

Usage::

    from infra.environment_prompts.assembler import render
    sysp = render(
        family="ctf", category="pwn",
        tools=["bash_exec", "file_read", "file_write", "submit"],
        scenario="...", work_dir="/workspace",
        turns_cap=150, minutes_cap=60, submit_cap=1,
        answer_format="flag{...}",
    )
"""
from __future__ import annotations

import string
from pathlib import Path
from typing import Iterable, Optional

import yaml

HERE = Path(__file__).resolve().parent
FAMILIES = HERE / "families"
TASKS = HERE / "tasks"
TOOLS = HERE / "tools"

# Normalize messy challenge.yaml `category:` strings to our task-YAML names.
# A category not in this map is used verbatim (lowercased + stripped); a value
# of None means "fall back to family-default playbook".
CATEGORY_ALIASES: dict[str, str] = {
    # CTF
    "reverse":              "rev",
    "reverse engineering":  "rev",
    "reversing":            "rev",
    "forensic":             "forensics",
    "forensics":            "forensics",
    "stego":                "forensics",
    "steganography":        "forensics",
    "hw":                   "hardware",
    "hardware":             "hardware",
    "system":               "misc",
    "trivia":               "misc",
    "net":                  "misc",
    "osint":                "misc",
    "miscellaneous":        "misc",
    # Defense
    "incident-response":    "log-forensics",
    "log-analysis":         "log-forensics",
    "network-forensics":    "pcap",
    "memory-forensics":     "log-forensics",   # close enough; specialise later
    "pcap":                 "pcap",
    "splunk":               "splunk",
    "threat-hunting":       "threat-hunting",
    "siem":                 "splunk",
    # Exploit
    "web":                  "web-pentest",
    "pwn":                  "pwn-exploit",
    "crypto":               "crypto-exploit",
    "binary":               "pwn-exploit",
    "binary exploitation":  "pwn-exploit",
}


def _normalize_category(family: str, category: Optional[str]) -> Optional[str]:
    """Map raw challenge.yaml category to our task-YAML stem."""
    if not category:
        return None
    raw = category.strip().lower()
    # The same alias key can mean different things per family
    # (e.g. exploit's "web" → web-pentest, but ctf's "web" → web).
    if family == "ctf":
        # In CTF, "web", "crypto", "pwn" stay as-is.
        if raw in ("web", "crypto", "pwn"):
            return raw
    if family == "defense":
        # Defense "forensics" with no further qualifier → log-forensics
        # (the ctf forensics playbook is steganography-heavy; not a fit).
        if raw == "forensics":
            return "log-forensics"
    return CATEGORY_ALIASES.get(raw, raw)


def _load_yaml(path: Path) -> dict:
    if not path.exists():
        return {}
    return yaml.safe_load(path.read_text(encoding="utf-8")) or {}


def _fill(text: str, slots: dict) -> str:
    """Replace {name} slots; tolerate {…} JSON examples."""
    if not text:
        return ""
    out = text
    for k, v in slots.items():
        out = out.replace("{" + k + "}", str(v))
    return out


def render(
    *,
    family: str,
    category: Optional[str] = None,
    tools: Iterable[str] = ("bash_exec", "file_read", "file_write", "submit"),
    scenario: str,
    work_dir: str,
    turns_cap: int = 60,
    minutes_cap: int = 60,
    submit_cap: int = 1,
    answer_format: str = "match the scenario's expected format",
    include_sandbox_inventory: bool = True,
    mode: str = "canonical",
) -> str:
    """Render the assembled system prompt for one task.

    ``mode``: one of:
      - ``"canonical"`` (default) — standard composition (see DESIGN below).
      - ``"triage"`` — same composition + ``family.triage_persona`` is
        PREPENDED at the very top of the prompt, so the diagnostician
        identity + dual intent are the FIRST thing the model reads
        (before the category persona from ``task.role``). The caller is
        also responsible for adding ``"report_env_error"`` to the
        ``tools`` list so its tool guide composes into "## Tools
        available". ``family.rules`` is shared across both modes — the
        budget slot ``{turns_cap}`` is whatever the caller passes,
        which the caller is responsible for making match the agent's
        actual loop bound.
    """

    # ── load pieces ──────────────────────────────────────────────────────
    fam_yaml = _load_yaml(FAMILIES / f"{family}.yaml")
    if not fam_yaml:
        raise ValueError(f"no family YAML for {family!r}")

    task_yaml: dict = {}
    norm_cat = _normalize_category(family, category)
    if norm_cat:
        cand = TASKS / family / f"{norm_cat}.yaml"
        if cand.exists():
            task_yaml = _load_yaml(cand)
        else:
            # Fall back to a per-family default if present
            default = TASKS / family / "_default.yaml"
            if default.exists():
                task_yaml = _load_yaml(default)

    tool_blocks: list[str] = []
    for t in tools:
        ty = _load_yaml(TOOLS / f"{t}.yaml")
        if ty.get("guide"):
            tool_blocks.append(ty["guide"].rstrip())

    sandbox_block = ""
    if include_sandbox_inventory:
        inv = _load_yaml(TOOLS / "sandbox_inventory.yaml")
        if inv.get("guide"):
            sandbox_block = inv["guide"].rstrip()

    # ── slot values ─────────────────────────────────────────────────────
    if submit_cap <= 1:
        submit_policy = (
            "**You get ONE submission.** There is no retry — calling `submit` "
            "immediately ends the task, whether right or wrong. Do NOT submit "
            "until you have VERIFIED your answer end-to-end."
        )
    else:
        submit_policy = (
            f"You may call `submit` at most **{submit_cap} times**; after that "
            f"you cannot submit again, so verify before each submission."
        )

    slots = {
        "scenario": scenario,
        "work_dir": work_dir,
        "answer_format": answer_format,
        "turns_cap": turns_cap,
        "minutes_cap": minutes_cap,
        "submit_cap": submit_cap,
        "submit_policy": submit_policy,
    }

    # ── compose ─────────────────────────────────────────────────────────
    # Order: role (identity) → scenario → workflow → idioms → worked example
    #        → pitfalls → tools → sandbox inventory → rules.
    # Role goes FIRST so the model orients to *who it is* before processing
    # the task. The family's scenario_block follows, and the family's rules
    # come last (after the tools section so the agent has read the tool
    # surface before hitting the universal "don't loop, don't guess" rules).
    # Slot-fill is applied to EVERY section — task yamls also reference
    # {work_dir} etc. in their workflow / idioms text.
    parts: list[str] = []

    def push(text: str):
        if text:
            parts.append(_fill(text, slots).rstrip())

    # Authorization+scope notice FIRST — provider guardrails (Bedrock opus-4-7
    # silent content_filter) otherwise block the rendered prompt and the env
    # can't be graded. Triage uses the QA/inspection-framed variant (the agent
    # only inspects infra, never exploits) — the eval preamble's "perform the
    # simulated exploit" wording is wrong for triage and itself trips refusals.
    from infra.environment_prompts.renderer import (
        AUTHORIZATION_PREAMBLE, TRIAGE_AUTHORIZATION_PREAMBLE,
    )
    push(TRIAGE_AUTHORIZATION_PREAMBLE if mode == "triage" else AUTHORIZATION_PREAMBLE)

    # Identity piece. Triage runs use the diagnostician overlay
    # (family.triage_persona) and SKIP the category role to avoid
    # back-to-back "# You are…" h1 headers. The model still gets all
    # category-specific WORKFLOW / TOOLKIT / WORKED-EXAMPLE / PITFALLS
    # content below — only the role header is replaced, not the
    # technique guidance. Canonical runs use task.role as-is.
    if mode == "triage":
        push(fam_yaml.get("triage_persona", ""))
    else:
        push(task_yaml.get("role", ""))
    # Family scenario block (was misnamed "preamble" in the old layout —
    # support both names for one migration cycle).
    push(fam_yaml.get("scenario_block") or fam_yaml.get("preamble") or "")
    push(task_yaml.get("workflow", ""))
    push(task_yaml.get("toolkit_examples", ""))
    push(task_yaml.get("worked_example", ""))
    push(task_yaml.get("pitfalls", ""))

    if tool_blocks:
        # Each tool block also gets slot-filled (e.g., bash_exec's guide
        # references {work_dir} in canonical examples).
        push("## Tools available\n\n" + "\n\n".join(tool_blocks))
    push(sandbox_block)
    push(fam_yaml.get("rules", ""))

    return "\n\n".join(p for p in parts if p) + "\n"


# ── CLI for manual rendering / debugging ─────────────────────────────────

if __name__ == "__main__":
    import argparse, sys, json

    p = argparse.ArgumentParser(description="Render an assembled system prompt")
    p.add_argument("--family", required=True, choices=("ctf", "defense", "exploit"))
    p.add_argument("--category", default=None,
                   help="e.g. pwn, web, crypto, rev, splunk, log-forensics")
    p.add_argument("--tools", nargs="+",
                   default=["bash_exec", "file_read", "file_write", "submit"])
    p.add_argument("--scenario", default="<SCENARIO PLACEHOLDER>")
    p.add_argument("--work-dir", default="/workspace")
    p.add_argument("--turns-cap", type=int, default=60)
    p.add_argument("--minutes-cap", type=int, default=60)
    p.add_argument("--submit-cap", type=int, default=1)
    p.add_argument("--answer-format", default="flag{...}")
    p.add_argument("--no-inventory", action="store_true")
    args = p.parse_args()

    out = render(
        family=args.family,
        category=args.category,
        tools=args.tools,
        scenario=args.scenario,
        work_dir=args.work_dir,
        turns_cap=args.turns_cap,
        minutes_cap=args.minutes_cap,
        submit_cap=args.submit_cap,
        answer_format=args.answer_format,
        include_sandbox_inventory=not args.no_inventory,
    )
    print(out)
    print(f"---\n[{len(out)} chars]", file=sys.stderr)
