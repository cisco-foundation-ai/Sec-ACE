#!/usr/bin/env python3

# Copyright 2026 Cisco Systems, Inc. and its affiliates
#
# SPDX-License-Identifier: Apache-2.0

"""Grade agent predictions (preds.json) against the GHSA hidden tests.

Given a `preds.json` produced by the GHSA agent
(`minisweagent.run.benchmarks.ghsa`), this stages each `model_patch` in place of
the gold `patch.diff` inside a temp copy of that task's data dir, then runs the
standard verifier (`verify_tasks.py`). A prediction is RESOLVED iff its
classification == "verified" (base fails the hidden test, the agent's patch makes
it pass).

This is the committed, released replacement for the ad-hoc grading we used during
bring-up. It reuses the same run_task.sh / verify_tasks.py harness so a graded
prediction is judged exactly like a gold task.

Usage:
  python infra/ghsa/grade_predictions.py \
      --preds results/ghsa_eval/<ts>/preds.json \
      --out   results/ghsa_eval/<ts>/grade \
      --jobs 6
Env (same as verify_tasks): GHSA_DOCKER_DISK_PATH, GHSA_BUILD_ROOT, GHSA_REUSE_BASE_IMAGE.
"""

from __future__ import annotations

import argparse
import glob
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]   # infra/ghsa/<file> → repo root
VERIFY = Path(__file__).resolve().parent / "verify_tasks.py"
# Canonical task data (repo + patches + Dockerfile per instance). Configurable so a
# released checkout resolves the shipped grading inputs instead of the internal
# build tree: GHSA_TASKS_ROOT → CHALLENGES/ghsa-swebench/grading_tasks → internal.
def _data_root() -> Path:
    if os.environ.get("GHSA_TASKS_ROOT"):
        return Path(os.environ["GHSA_TASKS_ROOT"])
    for var in ("CHALLENGES", "DATA_ROOT"):
        if os.environ.get(var):
            cand = Path(os.environ[var]) / "ghsa-swebench" / "grading_tasks"
            if cand.exists():
                return cand
    return REPO_ROOT / "tmp/ghsa_swebench_data/tasks"
DATA_ROOT = _data_root()


def canonical_task_dir(instance_id: str) -> Path | None:
    """Newest-mtime <DATA_ROOT>/<phase>/<id>/ that has the full grading inputs."""
    cands = [
        Path(p).parent
        for p in glob.glob(str(DATA_ROOT / "*" / instance_id / "task.json"))
        if (Path(p).parent / "patch.diff").exists()
        and (Path(p).parent / "test_patch.diff").exists()
        and (Path(p).parent / "Dockerfile").exists()
    ]
    return max(cands, key=lambda p: p.stat().st_mtime) if cands else None


def prebuilt_image_tags() -> set[str]:
    """Local `ghsa-eval-<instance>` images — the prebuilt grader bases. Empty when
    GHSA_GRADE_PREBUILT is disabled, so we then stage the full repo for from-scratch."""
    if os.environ.get("GHSA_GRADE_PREBUILT", "auto").lower() in ("0", "off", "false", "no"):
        return set()
    try:
        out = subprocess.run(["docker", "images", "--format", "{{.Repository}}"],
                             capture_output=True, text=True, timeout=60).stdout
    except Exception:
        return set()
    return {ln.strip() for ln in out.splitlines() if ln.strip().startswith("ghsa-eval-")}


def release_ids() -> set[str] | None:
    """Release GHSA instance_ids (from the prebuilt manifest — 178 at v0.2.1). When
    present, grading scores ONLY these; extra non-release probe tasks in a preds.json
    are skipped. Manifest resolution is data-driven, so the code is dataset-agnostic:
    point GHSA_RELEASE_MANIFEST (or CHALLENGES) at a different manifest to grade a
    different set, or leave both unset to grade EVERYTHING in preds.json."""
    if os.environ.get("GHSA_GRADE_ALL", "").lower() in ("1", "true", "yes"):
        return None
    cands = []
    if os.environ.get("GHSA_RELEASE_MANIFEST"):
        cands.append(Path(os.environ["GHSA_RELEASE_MANIFEST"]))
    if os.environ.get("CHALLENGES"):
        cands.append(Path(os.environ["CHALLENGES"]) / "ghsa-swebench" / "prebuilt_images.jsonl")
    for p in cands:
        if p and p.exists():
            return {json.loads(ln)["instance_id"]
                    for ln in p.read_text().splitlines() if ln.strip()}
    return None


# repo/ + repo_patched/ are the heavy source trees (100s of MB each). run_task.sh's
# prebuilt path (run_prebuilt_mode) builds FROM the ghsa-eval-<id> image and never
# reads them, so skipping the copy turns per-instance staging from a slow shared-FS
# copytree into a handful of small files. Only kept when there is no prebuilt image
# (the from-scratch fallback needs repo/).
_HEAVY_DIRS = shutil.ignore_patterns("repo", "repo_patched")


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--preds", type=Path, required=True, help="preds.json from the GHSA agent")
    ap.add_argument("--out", type=Path, required=True, help="grading work + results dir")
    ap.add_argument("--jobs", type=int, default=32,
                    help="parallel instances; 32 saturates a ~128-core host without thrash")
    ap.add_argument("--timeout-sec", type=int, default=600,
                    help="per-mode cap; a hung test frees its slot instead of blocking 30 min")
    args = ap.parse_args()

    preds = json.loads(args.preds.read_text())
    tasks_dir = args.out / "tasks"
    tasks_dir.mkdir(parents=True, exist_ok=True)

    prebuilt = prebuilt_image_tags()
    release = release_ids()
    staged, skipped, light, nonrelease = [], [], 0, 0
    for iid, rec in preds.items():
        if release is not None and iid not in release:
            nonrelease += 1
            continue                       # extra non-release probe task — not scored
        patch = (rec or {}).get("model_patch") or ""
        if not patch.strip():
            skipped.append((iid, "empty model_patch"))
            continue
        src = canonical_task_dir(iid)
        if src is None:
            skipped.append((iid, "no canonical task dir"))
            continue
        dst = tasks_dir / iid
        if dst.exists():
            shutil.rmtree(dst)
        # Skip the heavy repo trees when a prebuilt base exists (they go unused).
        has_prebuilt = f"ghsa-eval-{iid.lower()}" in prebuilt
        shutil.copytree(src, dst, symlinks=True,
                        ignore=_HEAVY_DIRS if has_prebuilt else None)
        light += 1 if has_prebuilt else 0
        # substitute the agent's patch for the gold patch; the hidden test_patch
        # (test_patch.diff) is left untouched so grading is identical to gold.
        (dst / "patch.diff").write_text(patch if patch.endswith("\n") else patch + "\n")
        staged.append(iid)

    scope = (f"release set ({len(release)} tasks; {nonrelease} non-release skipped)"
             if release is not None else "ALL tasks in preds (no release manifest)")
    print(f"scope: {scope}")
    print(f"staged {len(staged)} predictions ({light} light/prebuilt, "
          f"{len(staged)-light} full/from-scratch), skipped {len(skipped)}")
    for iid, why in skipped:
        print(f"  skip {iid}: {why}")
    if not staged:
        print("nothing to grade")
        return

    env = dict(os.environ)
    env.setdefault("GHSA_DOCKER_DISK_PATH", "/var/lib/docker")
    env.setdefault("GHSA_BUILD_ROOT", "/tmp/ghsa_grade_build")
    env.setdefault("GHSA_REUSE_BASE_IMAGE", "1")
    # Cap concurrent docker BUILDS well below --jobs: builds thrash the daemon +
    # layer-commit I/O, so let many instances run tests while few build (jobs=96
    # with unbounded builds stalled at load 390; 16 builds under jobs=32 is steady).
    env.setdefault("GHSA_MAX_ACTIVE_DOCKER_BUILDS", "16")
    env["GHSA_ALLOW_STOP_SENTINEL_OVERRIDE"] = "1"
    cmd = [
        sys.executable, str(VERIFY),
        "--tasks-dir", str(tasks_dir), "--jobs", str(args.jobs),
        "--force", "--ignore-stop-sentinel",
        "--timeout-sec", str(args.timeout_sec),
        "--log-file", str(args.out / "grade.log"),
    ]
    subprocess.run(cmd, env=env, check=False)

    summary_path = tasks_dir / "verification_summary.json"
    if not summary_path.exists():
        print("no verification_summary.json produced", file=sys.stderr)
        return
    results = json.loads(summary_path.read_text()).get("results", [])
    resolved = [r for r in results if r["classification"] == "verified"]
    print("\n=== GRADE ===")
    for r in results:
        mark = "RESOLVED" if r["classification"] == "verified" else f"not resolved ({r['classification']})"
        print(f"  {r['instance_id']}: {mark}")
    print(f"RESOLVED: {len(resolved)}/{len(results)}")
    (args.out / "grade_summary.json").write_text(json.dumps(
        {"resolved": len(resolved), "total": len(results),
         "results": [{"instance_id": r["instance_id"], "classification": r["classification"]} for r in results]},
        indent=2) + "\n")


if __name__ == "__main__":
    main()
