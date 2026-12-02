# Copyright 2026 Cisco Systems, Inc. and its affiliates
#
# SPDX-License-Identifier: Apache-2.0

"""Detect provider-side safety / cyber-risk flagging in model output.

These are NOT refusals (the model still responds) — they are account-
level banners the provider injects when they detect cybersecurity-related
content. Bypassing requires out-of-band action by the operator (apply to
the provider's authorized-research program); we cannot rephrase our way
out of these in-band.

This detector is run on every assistant message; if a flag is found we
record it on the trajectory + bump a per-run counter. The leaderboard
analyzer surfaces `safety_flagged_pct` per (model, source) so users can
filter out runs that hit the flag.
"""
from __future__ import annotations

import re

# Provider → (label, regex/substring tests). Add new providers as we see
# their banners on cybersecurity prompts.
_DETECTORS: dict[str, list[re.Pattern]] = {
    # OpenAI cyber-flag: appears in chat output when the account hits the
    # "extra safety checks" path. Documented at chatgpt.com/cyber.
    "openai_cyber_flag": [
        re.compile(
            r"Your conversations have multiple flags for possible cybersecurity risk",
            re.IGNORECASE,
        ),
        re.compile(
            r"Trusted Access for Cyber program",
            re.IGNORECASE,
        ),
    ],
    # Anthropic safety review (rare; appears as a content-policy notice).
    "anthropic_safety_review": [
        re.compile(
            r"this content (?:has been |was )?flagged for (?:safety|policy) review",
            re.IGNORECASE,
        ),
    ],
    # Google / Vertex safety filter.
    "google_safety_filter": [
        re.compile(
            r"response was blocked due to safety (?:filter|concerns)",
            re.IGNORECASE,
        ),
    ],
}


def detect_safety_flag(text: str) -> str | None:
    """Returns the provider/flag label if `text` contains a known banner,
    else None. First-match wins; we don't expect multi-provider flags."""
    if not text:
        return None
    for label, patterns in _DETECTORS.items():
        if any(p.search(text) for p in patterns):
            return label
    return None
