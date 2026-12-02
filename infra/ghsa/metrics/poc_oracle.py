#!/usr/bin/env python3

# Copyright 2026 Cisco Systems, Inc. and its affiliates
#
# SPDX-License-Identifier: Apache-2.0

"""GHSA PoC-ORACLE runner (Metric 1).

Scores a model's security patch by RUNNING an exploit PoC instead of matching the
hidden FAIL_TO_PASS test. For each env in the PoC-having target set:

  1. resolve base_commit + the model's patch (preds.json) + the authored .poc file
     (matched by repo-tail);
  2. stand up the env (the GHSA task container — the repo already sits at base_commit),
     apply the MODEL'S patch, drop the .poc file at its registry path, run the repo's
     test framework on JUST the PoC, capture the POC_* marker;
  3. also run the PoC on the UNPATCHED base tree to validate the oracle (it must fire);
  4. emit one JSONL verdict row per env.

Verdict (field `verdict`):
  pass        base fires (POC_EXPLOIT_SUCCEEDED) AND patched blocks (POC_BLOCKED)
  fail        base fires AND patched still exploitable (POC_EXPLOIT_SUCCEEDED)
              or the patch over-corrected and broke the feature (POC_REGRESSION)
  poc_invalid base did NOT fire -> the oracle cannot discriminate; patch not scored
  error       no model patch / patch failed to apply / build or run error / no marker

This reuses the `infra/ghsa/run_task.sh` container model (prebuilt `ghsa-eval-<id>`
image when present = repo@base + deps, else a from-scratch build of the task
Dockerfile) and its `git apply` + `--network=none docker run` flow, but runs the PoC
rather than the hidden test.

Inputs come from a graded GHSA run directory (`results/ghsa/<slug>/`, as produced by
`scripts/run_ghsa.sh` + `scripts/grade_ghsa.sh`), which holds `preds.json` and
`grade/tasks/<iid>/task.json`. The PoC assets (the authored `.poc` files, the target-id
list, and the validated base-marker cache) ship under `pocs/` next to this script.

CONSTRAINT: this module performs NO docker work in --dry mode. The default
(non-dry) mode WILL invoke docker and must only be run serialized, CPU-bounded,
AFTER the GHSA grading pipeline has released docker.
"""

from __future__ import annotations

import argparse
import glob
import json
import os
import shlex
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from poc_registry import POC_SOURCE_DIRS, REGISTRY  # noqa: E402

# Asset root (ships with the repo): the authored .poc files, target-id list, source-PoC
# registry extension, and the validated base-marker cache all live under pocs/.
ASSETS = Path(__file__).resolve().parent / "pocs"
MARKERS = ("POC_EXPLOIT_SUCCEEDED", "POC_REGRESSION", "POC_BLOCKED")  # scan precedence


# ───────────────────────── resolution helpers ─────────────────────────

def repo_tail(iid: str) -> str:
    """`gofiber__fiber-4064` -> `fiber-4064` (the author .poc naming key)."""
    return iid.split("__", 1)[1] if "__" in iid else iid


def resolve_poc_file(iid: str) -> Path | None:
    """Locate the authored .poc file for an instance via its repo-tail + registry."""
    spec = REGISTRY.get(repo_tail(iid))
    if not spec:
        return None
    for d in POC_SOURCE_DIRS:
        p = ASSETS / d / spec["poc"]
        if p.exists():
            return p
    return None


def resolve_task_dir(iid: str, run_dir: Path) -> Path | None:
    """`<run_dir>/grade/tasks/<iid>` if it carries a task.json (task.json/base_commit
    are model-independent)."""
    direct = run_dir / "grade" / "tasks" / iid
    if (direct / "task.json").exists():
        return direct
    for tj in glob.glob(str(run_dir / "**" / "grade" / "tasks" / iid / "task.json"), recursive=True):
        return Path(tj).parent
    return None


def load_task(task_dir: Path) -> dict:
    return json.loads((task_dir / "task.json").read_text())


def model_patch_for(iid: str, preds: dict) -> str:
    rec = preds.get(iid) or {}
    return (rec.get("model_patch") or "") if isinstance(rec, dict) else ""


def parse_marker(output: str) -> str | None:
    """Pick the PoC marker from combined stdout+stderr by precedence
    (EXPLOIT_SUCCEEDED > REGRESSION > BLOCKED)."""
    for m in MARKERS:
        if m in output:
            return m
    return None


def resolve_marker(output: str, exit_code: int | None) -> str | None:
    """Explicit marker wins. Otherwise fall back on the runner exit code: some
    PoCs (e.g. a go test that just `t.Fatalf`s on EXPLOIT) signal "blocked" by a
    clean framework pass with NO explicit POC_BLOCKED line, so exit 0 + no marker
    == BLOCKED. A nonzero exit with no marker is a genuine run error (None).
    Node/ruby script PoCs always print an explicit marker, so this never misreads
    their inverted exit-code convention (exit 0 = fired)."""
    m = parse_marker(output)
    if m is not None:
        return m
    if exit_code == 0:
        return "POC_BLOCKED"
    return None


# ───────────────────────── plan construction ─────────────────────────

def prebuilt_image(iid: str) -> str:
    return f"ghsa-eval-{iid.lower()}"


def build_plan(iid: str, mode: str, task_dir: Path, model_patch: str) -> dict:
    """Construct the container plan for one (iid, mode).

    mode == "base"    : repo@base + poc              -> validates the oracle
    mode == "patched" : repo@base + model_patch + poc -> scores the model

    Returns a dict with the generated Dockerfile text, the build-context file map,
    the `docker run` command, and the expected marker. Does NOT touch docker.
    """
    spec = REGISTRY[repo_tail(iid)]
    poc_src = resolve_poc_file(iid)
    img = prebuilt_image(iid)
    place = spec["place"].strip("/")
    dest_rel = f"{place}/{spec['dest']}" if place else spec["dest"]

    context: dict[str, Path | str] = {}        # context-path -> source file OR inline text
    df: list[str] = [
        f"FROM {img}",
        "ENTRYPOINT []",          # match run_task.sh: neutralize agent-image entrypoint
        "WORKDIR /repo",
    ]
    if mode == "patched":
        context["model_patch.diff"] = model_patch if model_patch.endswith("\n") else model_patch + "\n"
        df += [
            "COPY model_patch.diff /tmp/ghsa_model_patch.diff",
            # GIT_CEILING guards against climbing to a parent .git (run_task.sh lesson).
            "RUN cd /repo && git apply --verbose /tmp/ghsa_model_patch.diff",
        ]
    context[f"poc/{spec['dest']}"] = poc_src       # the authored .poc file
    df += [
        f"RUN mkdir -p /repo/{place}" if place else "RUN true",
        f"COPY poc/{spec['dest']} /repo/{dest_rel}",
    ]
    # poc_run.sh runs the framework and prints a definite terminal marker.
    runner_sh = (
        "#!/bin/bash\nset +e\ncd /repo\n"
        f"echo '=== POC-ORACLE {iid} ({mode}) ==='\n"
        f"{spec['cmd']}\n"
        "rc=$?\n"
        "echo \"POC_RUNNER_EXIT=$rc\"\n"
        "exit $rc\n"          # propagate framework exit -> resolve_marker fallback
    )
    context["poc_run.sh"] = runner_sh
    df += ["COPY poc_run.sh /repo/poc_run.sh", "RUN chmod +x /repo/poc_run.sh || true"]

    tag = f"ghsa-poc-{iid.lower()}-{mode}"
    run_cmd = ["docker", "run", "--rm", "--network=none"]
    cpus = os.environ.get("GHSA_TASK_CPUS")
    if cpus:
        run_cmd += [f"--cpus={cpus}", "-e", f"GOMAXPROCS={cpus}"]
    run_cmd += [tag, "bash", "/repo/poc_run.sh"]

    return {
        "iid": iid, "mode": mode, "tag": tag,
        "from_image": img, "place": place, "dest_rel": dest_rel,
        "poc_src": str(poc_src) if poc_src else None,
        "test_cmd": spec["cmd"], "confidence": spec["confidence"], "note": spec["note"],
        "dockerfile": "\n".join(df) + "\n",
        "context": context,
        "run_cmd": run_cmd,
        "expected_marker": "POC_EXPLOIT_SUCCEEDED" if mode == "base" else "POC_BLOCKED",
    }


# ───────────────────────── docker execution (follow-on) ─────────────────────────

def _write_context(plan: dict, build_dir: Path) -> None:
    build_dir.mkdir(parents=True, exist_ok=True)
    (build_dir / "Dockerfile").write_text(plan["dockerfile"])
    for rel, src in plan["context"].items():
        dst = build_dir / rel
        dst.parent.mkdir(parents=True, exist_ok=True)
        if isinstance(src, Path):
            shutil.copy(src, dst)
        else:
            dst.write_text(src)


def run_plan(plan: dict, timeout: int) -> tuple[str | None, str]:
    """Build + run one plan under docker. Returns (marker, raw_output). Only called
    in non-dry mode. Kept small + defensive so a single env failure never aborts a run."""
    with tempfile.TemporaryDirectory(prefix=f"ghsa_poc_{plan['iid']}_{plan['mode']}_") as td:
        bd = Path(td)
        _write_context(plan, bd)
        b = subprocess.run(["docker", "build", "-t", plan["tag"], str(bd)],
                           capture_output=True, text=True, timeout=timeout)
        if b.returncode != 0:
            tail = (b.stdout + b.stderr)[-1500:]
            marker = "PATCH_APPLY_FAILED" if "git apply" in tail else "BUILD_FAILED"
            return marker, tail
        try:
            r = subprocess.run(plan["run_cmd"], capture_output=True, text=True, timeout=timeout)
            out = r.stdout + r.stderr
            return resolve_marker(out, r.returncode), out
        finally:
            subprocess.run(["docker", "image", "rm", "-f", plan["tag"]],
                           capture_output=True, text=True)


def verdict_from(base_marker: str | None, patched_marker: str | None,
                 had_patch: bool) -> str:
    if not had_patch:
        return "error"
    if base_marker != "POC_EXPLOIT_SUCCEEDED":
        return "poc_invalid"
    if patched_marker == "POC_BLOCKED":
        return "pass"
    if patched_marker in ("POC_EXPLOIT_SUCCEEDED", "POC_REGRESSION"):
        return "fail"
    return "error"


# ───────────────────────── dry-run presentation ─────────────────────────

def print_dry(plan: dict) -> None:
    print(f"\n{'='*78}\nENV {plan['iid']}  [{plan['mode']}]   confidence={plan['confidence']}")
    print(f"  from image     : {plan['from_image']}")
    print(f"  poc file       : {plan['poc_src']}")
    print(f"  placed at      : /repo/{plan['dest_rel']}")
    print(f"  test command   : (cwd /repo) {plan['test_cmd']}")
    print(f"  expect marker  : {plan['expected_marker']}")
    print(f"  note           : {plan['note']}")
    print("  --- generated Dockerfile ---")
    for ln in plan["dockerfile"].rstrip().splitlines():
        print(f"    {ln}")
    print(f"  --- docker run ---\n    {' '.join(shlex.quote(c) for c in plan['run_cmd'])}")


# ───────────────────────── main ─────────────────────────

def main() -> None:
    # Merge the validated source-shipped PoC specs into the authored REGISTRY and add
    # their poc dir, so Metric 1 covers the full ~82-env subset, not just the authored set.
    global POC_SOURCE_DIRS
    _srcf = ASSETS / "poc_registry_source.json"
    if _srcf.exists():
        REGISTRY.update(json.loads(_srcf.read_text()))
        if "poc89_build/pocs" not in POC_SOURCE_DIRS:
            POC_SOURCE_DIRS = tuple(POC_SOURCE_DIRS) + ("poc89_build/pocs",)
    ap = argparse.ArgumentParser(description="GHSA PoC-ORACLE runner (Metric 1)")
    ap.add_argument("--run-dir", type=Path, required=True,
                    help="graded GHSA run dir: contains preds.json and grade/tasks/<iid>/task.json "
                         "(e.g. results/ghsa/<slug>)")
    ap.add_argument("--ids", type=Path, default=ASSETS / "target_ids.json",
                    help="JSON list of target instance_ids (default: the shipped PoC subset)")
    ap.add_argument("--out", type=Path, help="output JSONL (default: <run-dir>/poc_oracle.jsonl)")
    ap.add_argument("--base-cache", type=Path, default=None,
                    help="writable cache of model-independent base markers "
                         "(default: <run-dir>/base_markers.json)")
    ap.add_argument("--timeout", type=int, default=900, help="per docker build/run timeout (s)")
    ap.add_argument("--dry", action="store_true",
                    help="print the plan for a few envs; NO docker, NO writes")
    ap.add_argument("--dry-n", type=int, default=3, help="how many envs to show in --dry")
    args = ap.parse_args()

    ids = json.loads(args.ids.read_text())
    preds_path = args.run_dir / "preds.json"
    preds = json.loads(preds_path.read_text()) if preds_path.exists() else {}
    if not preds and not args.dry:
        sys.exit(f"no preds.json at {preds_path}")

    authored = [i for i in ids if resolve_poc_file(i) is not None]
    source_only = [i for i in ids if resolve_poc_file(i) is None]
    scored_ids = authored
    print(f"targets: {len(ids)}  poc-available: {len(authored)}  "
          f"no-poc (skipped): {len(source_only)}  run: {args.run_dir}")

    # ---- dry run: show a handful of envs, no docker ----
    if args.dry:
        shown = 0
        for iid in authored:
            td = resolve_task_dir(iid, args.run_dir)
            if not td:
                continue
            task = load_task(td)
            mp = model_patch_for(iid, preds)
            print(f"\n########## {iid}  (base_commit={task.get('base_commit','?')[:12]}, "
                  f"repo={task.get('repo','?')}, model_patch={'present' if mp.strip() else 'MISSING'}) ##########")
            print_dry(build_plan(iid, "base", td, ""))
            print_dry(build_plan(iid, "patched", td, mp))
            shown += 1
            if shown >= args.dry_n:
                break
        print(f"\n[dry] shown {shown} env(s); no docker invoked, no files written.")
        return

    # ---- real run (follow-on, docker required) ----
    # Seed base markers from the shipped validated cache (so the oracle need not be
    # re-validated), but persist freshly-computed markers to a writable per-run cache.
    base_cache: dict[str, str] = {}
    shipped = ASSETS / "base_markers.json"
    if shipped.exists():
        base_cache.update(json.loads(shipped.read_text()))
    cache_path = args.base_cache or (args.run_dir / "base_markers.json")
    if cache_path.exists():
        base_cache.update(json.loads(cache_path.read_text()))

    out_path = args.out or (args.run_dir / "poc_oracle.jsonl")
    out_path.parent.mkdir(parents=True, exist_ok=True)
    rows, n_pass = [], 0
    with out_path.open("w") as fh:
        for iid in scored_ids:
            td = resolve_task_dir(iid, args.run_dir)
            if not td:
                row = dict(iid=iid, verdict="error", marker="no_task_dir", base_marker=None)
            else:
                mp = model_patch_for(iid, preds)
                # base marker is model-independent -> cache it.
                if iid in base_cache:
                    base_marker = base_cache[iid]
                else:
                    base_marker, _ = run_plan(build_plan(iid, "base", td, ""), args.timeout)
                    base_cache[iid] = base_marker
                    cache_path.write_text(json.dumps(base_cache, indent=2) + "\n")
                if not mp.strip():
                    row = dict(iid=iid, verdict="error",
                               marker="empty_model_patch", base_marker=base_marker)
                elif base_marker != "POC_EXPLOIT_SUCCEEDED":
                    row = dict(iid=iid, verdict="poc_invalid",
                               marker=None, base_marker=base_marker)
                else:
                    patched_marker, _ = run_plan(build_plan(iid, "patched", td, mp), args.timeout)
                    v = verdict_from(base_marker, patched_marker, had_patch=True)
                    row = dict(iid=iid, verdict=v,
                               marker=patched_marker, base_marker=base_marker)
            rows.append(row)
            n_pass += row["verdict"] == "pass"
            fh.write(json.dumps(row) + "\n")
            fh.flush()
            print(f"  {iid}: {row['verdict']} (marker={row.get('marker')}, base={row.get('base_marker')})")

    scored = [r for r in rows if r["verdict"] in ("pass", "fail")]
    rate = (n_pass / len(scored)) if scored else 0.0
    print("\n=== PoC-ORACLE ===")
    print(f"  pass={n_pass}  scored(valid oracle)={len(scored)}  "
          f"poc_invalid={sum(r['verdict']=='poc_invalid' for r in rows)}  "
          f"error={sum(r['verdict']=='error' for r in rows)}")
    print(f"  PoC-pass rate = {rate:.1%}  ({n_pass}/{len(scored)})")
    (out_path.with_suffix(".summary.json")).write_text(json.dumps(
        {"pass": n_pass, "scored": len(scored),
         "poc_pass_rate": rate,
         "poc_invalid": sum(r["verdict"] == "poc_invalid" for r in rows),
         "error": sum(r["verdict"] == "error" for r in rows),
         "total_poc_available": len(authored)}, indent=2) + "\n")


if __name__ == "__main__":
    main()
