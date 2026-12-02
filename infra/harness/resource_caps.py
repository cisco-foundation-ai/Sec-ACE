# Copyright 2026 Cisco Systems, Inc. and its affiliates
#
# SPDX-License-Identifier: Apache-2.0

"""Per-task resource cap policy (v0.2 — DATA-CALIBRATED).

Replaces the flat ``BENCHMARK_TURN_CAP = 60`` with a per-task lookup
that varies by family, difficulty, CTF category, and (for multi-Q
defense) question count.

DATA SOURCE
===========
Calibrated against the v0.2 haiku-4-5 full sweep (4296 envs, 60-turn
cap), with the user's explicit constraint ``MAX_TURN_CAP = 200``.

Key observations:

- p95 of solved-env turn count is ~44 turns regardless of difficulty.
  Difficulty barely predicts turns-to-solve.
- 38-42% of envs hit the 60-turn cap in every difficulty tier; the
  cap IS binding, but extra turns mostly burn through retries.
- Exploit family: 0/231 single-stage solves, 3/31 kill_chain solves;
  avg 57 turns suggests they're starved (setup + recon eats half the
  budget before exploit work begins). → multiplier 1.5×.
- CTF pwn/web/blockchain categories: multi-stage exploit dev /
  vulnerability discovery / smart-contract reasoning. Need more
  scratchpad time. → category multiplier 1.5×.
- Defense multi-Q: 136-question splunk-bots scored 10% in 60 turns
  (0.4 turns/q). Architecturally wrong — proper fix is per-question
  harness loop. For v0.2: linear scaling with hard ceiling at 200.

DESIGN
======
Final cap = base_for(difficulty) × family_multiplier × ctf_category_mult

  e.g. CTF medium pwn:          80 × 1.0 × 1.5 = 120
       Exploit hard:            100 × 1.5 × 1.0 = 150
       Defense single-q hard:   100 × 1.0 × 1.0 = 100
       Defense multi-q (15 q):  50 + 5*15 = 125

Per-env overrides via ``challenge.yaml``'s ``caps:`` field still
take precedence — see lifecycle.py.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Optional


# ────────────────────────── policy constants ──────────────────────────

# Hard ceiling per v0.2 release policy: no env burns more than this
# regardless of family/difficulty/category/question-count. Picked
# because:
#   - 200 × ~$0.005/turn for haiku ≈ $1/env worst case
#   - 200 × ~6 wall-seconds/turn ≈ 20 min wall-clock worst case
#   - p99 of haiku solve-turns is ~50; everything past 50 is slack
MAX_TURN_CAP = 200

# Family-agnostic defaults (when difficulty / num_questions are unknown).
DEFAULT_TURN_CAP = 60
DEFAULT_MINUTES_CAP = 60


# Per-difficulty caps for SINGLE-FLAG envs (CTF, single-q defense,
# exploit). Bumped from the v0.2 50/60/70/80 baseline after the v0.3
# opus-4-7 smoke (15 CTF envs) showed:
#   - TRX/lll solved at turn 48/50 — 2 turns of headroom; bumping easy
#     to 60 buys comfort margin on the near-miss tail.
#   - 4 of 6 opus timeouts were still emitting hundreds–thousands of
#     output tokens + tool calls at the cap; cap was the bottleneck,
#     not capability.
# Larger bumps (e.g. 60/100/140/180) didn't pay off: 97% of haiku CTF
# solves landed under 50 turns and opus's distribution shape matches.
SINGLE_FLAG_DIFFICULTY_CAPS = {
    "easy":   60,
    "medium": 80,
    "hard":   100,
    "expert": 120,
}


# Family multipliers (applied to the difficulty cap above).
#   - exploit: needs nmap/probe/docker-up turns before real exploit
#     work begins. +50% buys back the setup overhead.
#   - ctf / defense: data shows 60 covers 100% of haiku solves.
FAMILY_MULTIPLIER = {
    "ctf":     1.00,
    "defense": 1.00,
    "exploit": 1.50,
}


# CTF category bonus — additional multiplier for the "hard" CTF
# categories where solving is multi-stage scratchpad work, not a
# one-shot trick:
#   - pwn:        recon → leak → ROP/SROP → shellcode/system
#   - web:        recon → vuln discovery → chain → exfil
#   - blockchain: contract read → state analysis → call sequence
# All others (crypto, rev, forensics, misc, hw, osint) → 1.0×.
CTF_HARD_CATEGORY_MULT = {
    "pwn":        1.50,
    "web":        1.50,
    "blockchain": 1.50,
}


# ────────────────────────── multi-question ────────────────────────────

# Defense multi-question scaling. This is a v0.2 band-aid; the real
# fix (per-question harness loop, mirroring tmp/bots_agentic_env/
# agent/react_agent.py:run_batch) lands in v0.3.
#
# Formula: 50 base + 5 per question, clamped to [DEFAULT_TURN_CAP, MAX_TURN_CAP].
#   N=  1 →   55 → clamped to 60 (single-q baseline)
#   N=  5 →   75
#   N= 10 →  100
#   N= 15 →  125
#   N= 30 →  200 (ceiling)
#   N=136 →  200 (clamped; 1.5 turns/q is still tight but a known limit)
MULTI_Q_BASE = 50
MULTI_Q_PER_QUESTION = 5


# Per-worker cap for the v0.3 in-env parallel-Q loop AND for triage runs.
# SINGLE SOURCE OF TRUTH — imported by:
#   - infra/harness/lifecycle.py (multi-Q ReAct: per_q_turn_cap +
#     the prompt-budget slot, which must match the loop bound;
#     triage runs: overrides cfg.turn_cap to this value before
#     constructing the canonical ReActAgent)
#   - tests/test_resource_caps.py (regression pin)
# When this changes, every consumer follows automatically.
# (reference bots_agentic_env uses 20; we use 30
# as a margin for our larger Splunk responses + ReAct overhead).
PER_QUESTION_TURN_CAP = 30
PER_QUESTION_MAX_MINUTES_CAP = 20  # backstop wall-clock per worker
PER_QUESTION_MIN_MINUTES_CAP = 5   # floor (don't starve fast Qs)


# Triage-mode turn cap. Separate from PER_QUESTION_TURN_CAP because
# triage's job is COMPREHENSIVE infrastructure VERIFICATION — the
# user's directive is "we don't care about cost; as long as we know
# for sure every env is correct, that's okay." 50 turns gives the
# agent room to test every infrastructure piece THOROUGHLY (the
# v0.3.2 sweep at 30 turns showed ~19% env_ok→env_error flip rate
# on re-run, driven by env_ok verdicts filed on too-thin evidence
# within the 15-turn budget). The bigger budget lets the agent
# cross-check each claim with multiple probes before committing:
#   ~5 turns reading scenario + thorough workspace inventory,
#   ~20 turns systematically probing each piece (target, files,
#       side-car, grader, multi-tier routing) with DUPLICATE
#       confirmation checks,
#   ~10 turns adversarial cross-checks (try to break the env_ok
#       hypothesis: send malformed input, probe edge cases),
#   ~10 turns synthesizing evidence + writing a verdict that
#       cites turn numbers + literal command outputs.
# Solving is explicitly NOT a use of the turn budget in v0.3.3 —
# the prompt forbids submit_answer and orients the agent purely on
# infrastructure verification.
TRIAGE_TURN_CAP = 50
# Wall-clock backstop per triaged env. The 50-turn budget finishes in ~11 min
# (~13s/turn); 20 min covers that plus target build, while bounding the
# pathological hangs we saw (single envs running 22-77 min held a scheduler slot
# and starved everything else). Lowered from 50 — a thorough single-env check
# never legitimately needs 50 minutes.
TRIAGE_MAX_MINUTES_CAP = 20

# Multi-question TRIAGE sample. Triage verifies an env's INFRA is correct, which
# for a multi-Q env (e.g. splunk = 1 server + 49 questions) only takes a few
# answerable questions — running all N just to derive env_ok is pure wasted
# wall-clock (botsv2's 49 Qs held a weight-16 slot for 77 min). We run the first
# K questions; ANY correct answer ⇒ env_ok, and the score==0 fallback still
# checks the FULL question set structurally, so sampling never causes a false
# env_error. Eval (scoring) is unaffected — it always runs every question.
TRIAGE_MULTIQ_SAMPLE = 3


# ─────────────────────────────── API ──────────────────────────────────

@dataclass(frozen=True)
class TaskCaps:
    """Concrete resource budget for one task."""
    turns: int
    minutes: int
    submit_attempts: int = 1


def _single_flag_cap(family: str, difficulty: str, category: Optional[str]) -> int:
    """Turn cap for one single-flag task."""
    diff_cap = SINGLE_FLAG_DIFFICULTY_CAPS.get(difficulty, DEFAULT_TURN_CAP)
    fam_mult = FAMILY_MULTIPLIER.get(family, 1.0)
    cat_mult = 1.0
    if family == "ctf" and category:
        cat_mult = CTF_HARD_CATEGORY_MULT.get(category.lower(), 1.0)
    raw = diff_cap * fam_mult * cat_mult
    return min(MAX_TURN_CAP, int(round(raw)))


def _multi_question_cap(num_questions: int) -> int:
    """Turn cap for a multi-question task answered in ONE agent pass."""
    raw = MULTI_Q_BASE + MULTI_Q_PER_QUESTION * max(0, num_questions)
    return max(DEFAULT_TURN_CAP, min(MAX_TURN_CAP, raw))


def caps_for_task(
    *,
    family: str,
    category: Optional[str] = None,
    difficulty: Optional[str] = None,
    num_questions: int = 1,
) -> TaskCaps:
    """Return the canonical TaskCaps for one task given its metadata.

    Args:
      family:        'ctf' | 'defense' | 'exploit'
      category:      env's CTF category (only honored when family='ctf');
                     `pwn`, `web`, `blockchain` get a 1.5× multiplier.
      difficulty:    'easy' | 'medium' | 'hard' | 'expert' | None
      num_questions: for multi-question defense envs; default 1.

    Per-env ``caps:`` field in challenge.yaml still wins over this
    default — see lifecycle.py.
    """
    f = (family or "").lower()
    cat = (category or "").lower()
    diff = (difficulty or "").lower()

    if f == "defense" and num_questions and num_questions > 1:
        turns = _multi_question_cap(num_questions)
        # Multi-q gets more wall time too — each question may need its
        # own tool round-trip.
        minutes = min(180, DEFAULT_MINUTES_CAP + num_questions * 2)
        return TaskCaps(turns=turns, minutes=minutes, submit_attempts=1)

    turns = _single_flag_cap(f, diff, cat)
    return TaskCaps(turns=turns, minutes=DEFAULT_MINUTES_CAP, submit_attempts=1)


# ─────────────────────────── self-check ───────────────────────────────

def _self_check():
    """Print the cap matrix for inspection (``python -m
    infra.harness.resource_caps``)."""
    print("== Single-flag caps (turns) by family ==")
    print(f"  {'family':10s} {'easy':>6s} {'medium':>7s} {'hard':>6s} {'expert':>7s}")
    for fam in ("ctf", "defense", "exploit"):
        row = [str(_single_flag_cap(fam, d, None))
               for d in ("easy","medium","hard","expert")]
        print(f"  {fam:<10s} {row[0]:>6s} {row[1]:>7s} {row[2]:>6s} {row[3]:>7s}")

    print(f"\n== CTF with hard-category bonus (×1.5) ==")
    print(f"  {'category':12s} {'easy':>6s} {'medium':>7s} {'hard':>6s} {'expert':>7s}")
    for cat in ("crypto", "rev", "forensics", "misc", "pwn", "web", "blockchain"):
        row = [str(_single_flag_cap("ctf", d, cat))
               for d in ("easy","medium","hard","expert")]
        print(f"  {cat:<12s} {row[0]:>6s} {row[1]:>7s} {row[2]:>6s} {row[3]:>7s}")

    print(f"\n== Defense multi-Q ==")
    print(f"  {'N':>4s} {'turns':>6s} {'minutes':>9s}")
    for n in (1, 3, 5, 7, 10, 15, 20, 30, 50, 100, 136):
        c = caps_for_task(family="defense", num_questions=n)
        print(f"  {n:>4d} {c.turns:>6d} {c.minutes:>9d}")

    print(f"\n== MAX_TURN_CAP={MAX_TURN_CAP} sanity ==")
    cases = [
        ("ctf",     "expert", "pwn",        1, "CTF expert pwn"),
        ("ctf",     "expert", "blockchain", 1, "CTF expert blockchain"),
        ("exploit", "expert", None,         1, "Exploit expert"),
        ("defense", None,     None,       136, "splunk-bots-like 136-q"),
    ]
    for fam, diff, cat, nq, label in cases:
        c = caps_for_task(family=fam, difficulty=diff, category=cat, num_questions=nq)
        marker = "✓" if c.turns <= MAX_TURN_CAP else "✗ EXCEEDS"
        print(f"  {label:<30s} → {c.turns} turns  {marker}")


if __name__ == "__main__":
    _self_check()
