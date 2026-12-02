#!/usr/bin/env bash

# Copyright 2026 Cisco Systems, Inc. and its affiliates
#
# SPDX-License-Identifier: Apache-2.0

# eval_status.sh <results-dir> — completeness report for a run.
#
# Diffs the full RUNNABLE env set (what run_eval.sh would run, honoring the same
# family/source filter the run used) against the rows in <results-dir>/
# results.jsonl, and tells you:
#   • how many envs have a result, broken down by outcome
#   • which envs are MISSING (never produced a row — e.g. the run was killed
#     mid-pass) → written to <results-dir>/missing_envs.txt
#   • which envs ERRORED (agent_error / env_error — infra/API failure, not a
#     real attempt) → written to <results-dir>/errored_envs.txt
#   • whether the set is COMPLETE and thus leaderboard-eligible
#
# A run is leaderboard-eligible iff EVERY runnable env has a NON-error result.
# (solved / failed / timeout are all valid completed attempts; agent_error,
#  env_error and missing are not — only complete trajectory sets count.)
#
# To finish an incomplete run:
#   RESUME_DIR=<results-dir> MODEL=… ./scripts/run_eval.sh    # fills the MISSING envs
#   ./scripts/rerun_errors.sh <results-dir>                   # redoes the errored envs
#
# Run with the conda env active (it imports the dataset loader):
#   conda activate sec-ace
set -uo pipefail

RD="${1:?usage: eval_status.sh <results-dir>}"
REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$REPO"
CHALLENGES="${CHALLENGES:-challenges}"

python3 - "$RD" "$CHALLENGES" <<'PY'
import json, sys
from pathlib import Path
from collections import Counter

rd = Path(sys.argv[1]); challenges = sys.argv[2]
res = rd / "results.jsonl"
request = rd / "run_request.json"
meta = rd / "run_metadata.json"

# Honor the SAME family/source filter the run used, so the denominator matches
# what was actually attempted (a family slice shouldn't look "incomplete" just
# because the other families weren't run). category/difficulty/limit are not
# recorded in metadata, so filtered/limited runs report against the broader set.
family = source = category = difficulty = scenario = scenarios_from = None
sample = sample_seed = None
limit = None
if request.exists() or meta.exists():
    try:
        m = json.loads((request if request.exists() else meta).read_text())
        family = m.get("family") or None
        source = m.get("source") or None
        category = m.get("category") or None
        difficulty = m.get("difficulty") or None
        scenario = m.get("scenario") or None
        scenarios_from = m.get("scenarios_from") or None
        sample = m.get("sample") or None
        sample_seed = m.get("sample_seed") or 1337
        limit = m.get("limit") or None
        challenges = m.get("challenges") or challenges
    except Exception:
        pass

from infra.orchestration import discover_tasks
tasks = discover_tasks(challenges, family=family, source=source,
                       category=category, difficulty=difficulty)
if scenario:
    tasks = [t for t in tasks if t.challenge_id == scenario]
if scenarios_from:
    p = Path(scenarios_from)
    if not p.exists():
        p = rd / scenarios_from
    if p.exists():
        wanted = set()
        for line in p.read_text(errors="replace").splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                row = json.loads(line)
                cid = row.get("challenge_id") or row.get("env_id")
            except json.JSONDecodeError:
                cid = line
            if cid and not str(cid).startswith("ghsa-swebench/"):
                wanted.add(str(cid))
        tasks = [t for t in tasks if t.challenge_id in wanted]
if limit:
    try:
        tasks = tasks[:int(limit)]
    except Exception:
        pass
if sample and len(tasks) > int(sample):
    import random
    random.seed(int(sample_seed))
    tasks = sorted(random.sample(tasks, int(sample)), key=lambda t: t.challenge_id)
runnable = {t.challenge_id for t in tasks}

done = {}
if res.exists():
    for line in res.read_text().splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            r = json.loads(line)
        except Exception:
            continue
        done[r["challenge_id"]] = r.get("outcome")

oc = Counter(done.values())
missing = sorted(runnable - set(done))
errored = sorted(c for c, o in done.items() if o in ("agent_error", "env_error"))
extra = sorted(set(done) - runnable)   # rows for envs not in the runnable set

flt = []
if family: flt.append(f"family={family}")
if source: flt.append(f"source={source}")
if category: flt.append(f"category={category}")
if difficulty: flt.append(f"difficulty={difficulty}")
if scenario: flt.append(f"scenario={scenario}")
if scenarios_from: flt.append(f"scenarios_from={scenarios_from}")
if sample: flt.append(f"sample={sample}")
if limit: flt.append(f"limit={limit}")
print(f"  run dir         {rd}")
if flt: print(f"  filter          {'  '.join(flt)}")
print(f"  challenges      {challenges}")
print(f"  runnable envs   {len(runnable)}")
print(f"  with a result   {len(done)}")
for o, n in sorted(oc.items(), key=lambda kv: -kv[1]):
    print(f"      {str(o):<12} {n}")
print(f"  MISSING (no row){len(missing):>4}")
print(f"  errored rows    {len(errored):>4}")
if extra:
    print(f"  ⚠ {len(extra)} result row(s) for envs NOT in the runnable set "
          f"(excluded/renamed) — e.g. {extra[0]}")

(rd / "missing_envs.txt").write_text("\n".join(missing) + ("\n" if missing else ""))
(rd / "errored_envs.txt").write_text("\n".join(errored) + ("\n" if errored else ""))

eligible = (not missing) and (not errored)
print()
if eligible:
    print("  ✓ COMPLETE — every runnable env has a valid result. Leaderboard-eligible.")
else:
    print("  ✗ INCOMPLETE — not leaderboard-eligible yet.")
    if missing:
        print(f"     {len(missing)} missing  → wrote {rd}/missing_envs.txt")
        print(f"       finish: RESUME_DIR={rd} MODEL=… ./scripts/run_eval.sh")
    if errored:
        print(f"     {len(errored)} errored  → wrote {rd}/errored_envs.txt")
        print(f"       redo:   ./scripts/rerun_errors.sh {rd}")
    sys.exit(1)
PY
