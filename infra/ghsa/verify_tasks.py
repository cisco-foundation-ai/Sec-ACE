#!/usr/bin/env python3

# Copyright 2026 Cisco Systems, Inc. and its affiliates
#
# SPDX-License-Identifier: Apache-2.0

import argparse
import json
import os
import re
import signal
import subprocess
import time
from collections import Counter
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone
from pathlib import Path


REPO_ROOT = Path(__file__).resolve().parents[2]   # infra/ghsa/<file> → repo root
DATA_ROOT = REPO_ROOT / "tmp" / "ghsa_swebench_data"
DEFAULT_TASKS_DIR = DATA_ROOT / "tasks" / "phase1_compact_10"
DEFAULT_RUNNER = Path(__file__).resolve().parent / "run_task.sh"
STOP_SENTINEL = DATA_ROOT / "STOP_VERIFICATION"
STOP_SENTINEL_OVERRIDE_ENV = "GHSA_ALLOW_STOP_SENTINEL_OVERRIDE"
REQUIRED_MODES = ("base_with_tests", "gold_with_tests")
KEEP_DOCKER_IMAGES_VALUES = {"1", "true", "yes"}


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def stop_sentinel_override_allowed(args: argparse.Namespace) -> bool:
    return bool(args.ignore_stop_sentinel and os.environ.get(STOP_SENTINEL_OVERRIDE_ENV) == "1")


def default_log_file(tasks_dir: Path) -> Path:
    log_dir = DATA_ROOT / "logs"
    log_dir.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    return log_dir / f"verify_tasks_{tasks_dir.name}_{stamp}.log"


def log_line(log_file: Path, message: str) -> None:
    log_file.parent.mkdir(parents=True, exist_ok=True)
    with log_file.open("a") as fh:
        fh.write(f"{utc_now()} {message}\n")


def load_json(path: Path) -> dict:
    return json.loads(path.read_text())


def write_json(path: Path, data: dict | list) -> None:
    path.write_text(json.dumps(data, indent=2) + "\n")


def ordered_task_dirs(tasks_dir: Path) -> list[Path]:
    found = {
        path.name: path
        for path in sorted(tasks_dir.iterdir())
        if path.is_dir() and (path / "task.json").exists()
    }
    index_path = tasks_dir / "index.json"
    if not index_path.exists():
        return list(found.values())

    ordered = []
    seen = set()
    for row in json.loads(index_path.read_text()):
        instance_id = row.get("instance_id")
        if instance_id in found:
            ordered.append(found[instance_id])
            seen.add(instance_id)
    ordered.extend(path for instance_id, path in found.items() if instance_id not in seen)
    return ordered


def task_filter_keys(task: dict) -> set[str]:
    keys = {
        task.get("instance_id"),
        task.get("repo"),
        task.get("ghsa_id"),
        task.get("cve_id"),
    }
    keys.update(task.get("ghsa_ids") or [])
    instance_id = task.get("instance_id") or ""
    if "-" in instance_id:
        keys.add(instance_id.rsplit("-", 1)[-1])
    return {str(key) for key in keys if key}


def select_task_dirs(tasks_dir: Path, only: set[str], limit: int | None) -> list[Path]:
    selected = []
    for task_dir in ordered_task_dirs(tasks_dir):
        task = load_json(task_dir / "task.json")
        if only and not (task_filter_keys(task) & only):
            continue
        selected.append(task_dir)
        if limit is not None and len(selected) >= limit:
            break
    return selected


def docker_available() -> tuple[bool, str]:
    try:
        result = subprocess.run(
            ["docker", "info", "--format", "{{json .ServerVersion}}"],
            text=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            timeout=30,
            check=False,
        )
    except Exception as exc:
        return False, f"{type(exc).__name__}: {exc}"
    if result.returncode != 0:
        return False, result.stdout.strip()[:1000]
    return True, result.stdout.strip()


def run_mode(
    runner: Path,
    task_dir: Path,
    mode: str,
    timeout_sec: int,
    output_log: Path,
) -> dict:
    started_at = utc_now()
    start = time.monotonic()
    output_log.parent.mkdir(parents=True, exist_ok=True)
    with output_log.open("w") as fh:
        fh.write(f"{started_at} MODE_START mode={mode} task={task_dir}\n")
        fh.flush()
        process = subprocess.Popen(
            ["bash", str(runner), str(task_dir), mode],
            stdout=fh,
            stderr=subprocess.STDOUT,
            text=True,
            start_new_session=True,
        )
        timed_out = False
        try:
            returncode = process.wait(timeout=timeout_sec)
        except subprocess.TimeoutExpired:
            timed_out = True
            try:
                os.killpg(process.pid, signal.SIGTERM)
                process.wait(timeout=20)
            except Exception:
                try:
                    os.killpg(process.pid, signal.SIGKILL)
                except Exception:
                    pass
                process.wait()
            returncode = process.returncode
        elapsed = round(time.monotonic() - start, 3)
        fh.write(
            f"{utc_now()} PROCESS_DONE mode={mode} process_returncode={returncode} "
            f"timed_out={str(timed_out).lower()} elapsed_sec={elapsed}\n"
        )
    command_exit_codes = extract_command_exit_codes(output_log)
    failure_hint = infer_failure_hint(output_log)
    effective_returncode = effective_returncode_from_log(returncode, command_exit_codes)
    with output_log.open("a") as fh:
        fh.write(
            f"{utc_now()} MODE_DONE mode={mode} returncode={effective_returncode} "
            f"process_returncode={returncode} timed_out={str(timed_out).lower()} "
            f"command_exit_codes={json.dumps(command_exit_codes)} elapsed_sec={elapsed}\n"
        )
    return {
        "mode": mode,
        "started_at": started_at,
        "finished_at": utc_now(),
        "returncode": effective_returncode,
        "process_returncode": returncode,
        "command_exit_codes": command_exit_codes,
        "failure_hint": failure_hint,
        "timed_out": timed_out,
        "elapsed_sec": elapsed,
        "log": str(output_log),
    }


def docker_cleanup_enabled() -> bool:
    return os.environ.get("GHSA_KEEP_DOCKER_IMAGES", "").lower() not in KEEP_DOCKER_IMAGES_VALUES


def task_docker_tag(task_dir: Path) -> str:
    return task_dir.name.replace("_", "-").lower()


def cleanup_task_docker_artifacts(task_dir: Path, keep_base_cache: bool = False) -> dict:
    """Best-effort cleanup for task-scoped Docker artifacts left by run_task.sh.

    run_task.sh also cleans up, but the verifier may terminate its process group
    on timeout. A parent-side sweep keeps long lanes from accumulating hundreds
    of stale task images on the root Docker filesystem.
    """
    if not docker_cleanup_enabled():
        return {"skipped": "GHSA_KEEP_DOCKER_IMAGES"}

    tag = task_docker_tag(task_dir)
    base_cache_tag = f"ghsa-proto-{tag}-base-cache"
    image_tags_requested = [
        f"ghsa-proto-{tag}-base_with_tests",
        f"ghsa-proto-{tag}-gold_with_tests",
    ]
    skipped_image_tags = []
    if keep_base_cache:
        skipped_image_tags.append(base_cache_tag)
    else:
        image_tags_requested.append(base_cache_tag)

    result = {
        "containers_removed": [],
        "image_tags_requested": image_tags_requested,
        "image_tags_skipped": skipped_image_tags,
        "image_rm_returncode": None,
        "error": None,
    }

    try:
        containers = subprocess.run(
            ["docker", "ps", "-aq", "--filter", f"name=ghsa-run-{tag}-"],
            text=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=30,
            check=False,
        )
        container_ids = [line.strip() for line in containers.stdout.splitlines() if line.strip()]
        if container_ids:
            rm_containers = subprocess.run(
                ["docker", "rm", "-f", *container_ids],
                text=True,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                timeout=60,
                check=False,
            )
            if rm_containers.returncode == 0:
                result["containers_removed"] = container_ids

        image_rm = subprocess.run(
            ["docker", "image", "rm", "-f", *result["image_tags_requested"]],
            text=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=120,
            check=False,
        )
        result["image_rm_returncode"] = image_rm.returncode
    except Exception as exc:
        result["error"] = f"{type(exc).__name__}: {exc}"

    return result


def extract_command_exit_codes(output_log: Path) -> list[int]:
    text = output_log.read_text(errors="replace")
    return [int(match) for match in re.findall(r"^EXIT_\d+=(\d+)\s*$", text, flags=re.MULTILINE)]


def effective_returncode_from_log(process_returncode: int | None, command_exit_codes: list[int]) -> int | None:
    for code in command_exit_codes:
        if code != 0:
            return code
    if command_exit_codes:
        return 0
    return process_returncode


def infer_failure_hint(output_log: Path) -> str | None:
    text = output_log.read_text(errors="replace")
    if re.search(r"\b(?:bun|jest|vitest|pytest|phpunit|mvn|go): not found\b", text):
        return "missing_test_runner"
    if "command not found" in text:
        return "missing_test_runner"
    if re.search(r"ModuleNotFoundError: No module named ['\"][^'\"]+['\"]", text):
        return "missing_python_dependency"
    if "exec: \"docker\": executable file not found in $PATH" in text:
        return "missing_docker_cli"
    if "unable to find repo root dir: exit status 128" in text:
        return "missing_repo_metadata"
    if "there is no POM in this directory" in text:
        return "wrong_build_tool"
    if "pattern assets/*: no matching files found" in text:
        return "missing_embedded_assets"
    if "No such file or directory" in text and "git apply" in text:
        return "test_patch_apply_failed"
    if re.search(
        r"error: (?:patch failed:|.+ does not exist in index|.+: No such file or directory)",
        text,
    ):
        return "test_patch_apply_failed"
    if "ERROR: failed to build:" in text or "failed to solve:" in text:
        return "docker_build_failed"
    if "network is unreachable" in text:
        return "network_dependency_in_test"
    if "waiting_for_docker_disk_headroom" in text or "waiting_for_docker_build_slot" in text:
        return "resource_wait"
    return None


def classify(task: dict, mode_results: dict[str, dict], runner_error: str | None = None) -> str:
    if runner_error:
        return "runner_error"
    if not (task.get("test_patch") or "").strip():
        return "missing_test_patch"
    if set(REQUIRED_MODES) - set(mode_results):
        return "incomplete"
    base = mode_results["base_with_tests"]
    gold = mode_results["gold_with_tests"]
    base_stage = mode_stage(base)
    gold_stage = mode_stage(gold)
    if base_stage == "resource_wait" or gold_stage == "resource_wait":
        return "resource_wait_deferred"
    if base_stage == "timeout" or gold_stage == "timeout":
        return "timeout"
    if base_stage == "patch_apply" or gold_stage == "patch_apply":
        return "test_patch_apply_failed"
    if base_stage == "setup" or gold_stage == "setup":
        return "setup_failed"
    base_rc = base.get("returncode")
    gold_rc = gold.get("returncode")
    if base_rc is None or gold_rc is None:
        return "runner_error"
    if base_rc != 0 and gold_rc == 0:
        return "verified"
    if base_rc == 0 and gold_rc == 0:
        return "base_unexpected_pass"
    if base_rc == 0 and gold_rc != 0:
        return "base_pass_gold_failed"
    return "gold_test_failed"


def mode_stage(result: dict) -> str:
    returncode = result.get("returncode")
    if (
        result.get("failure_hint") == "resource_wait"
        and returncode != 0
        and not result.get("command_exit_codes")
    ):
        return "resource_wait"
    if result.get("timed_out"):
        return "timeout"
    if (
        result.get("failure_hint") == "test_patch_apply_failed"
        and not result.get("command_exit_codes")
    ):
        # A genuine test-patch-apply failure means the test never ran, so there are no
        # command exit codes. When the test DID run (command_exit_codes present), the
        # "No such file or directory"/"error:" strings came from the test's own runtime
        # output, not a failed `git apply` — treat it as a real test result, not apply.
        return "patch_apply"
    if result.get("failure_hint") in {
        "missing_test_runner",
        "missing_python_dependency",
        "missing_docker_cli",
        "missing_repo_metadata",
        "wrong_build_tool",
        "missing_embedded_assets",
        "docker_build_failed",
    }:
        return "setup"
    if returncode == 0:
        return "passed"
    if returncode is None:
        return "runner"
    if not result.get("command_exit_codes"):
        return "setup"
    return "test"


def update_task_records(task_dir: Path, verification: dict) -> None:
    status = verification["classification"]
    task_path = task_dir / "task.json"
    task = load_json(task_path)
    task["verification_status"] = status
    task["verification"] = verification
    write_json(task_path, task)

    record_path = task_dir / "swebench_record.json"
    if record_path.exists():
        record = load_json(record_path)
        record["verification_status"] = status
        metadata = record.setdefault("security_metadata", {})
        metadata["verification_status"] = status
        metadata["verification_checked_at"] = verification["verified_at"]
        write_json(record_path, record)

    labels_path = task_dir / "labels.json"
    if labels_path.exists():
        labels = load_json(labels_path)
        labels["verification_status"] = status
        labels["verification_checked_at"] = verification["verified_at"]
        labels["base_exit_code"] = (
            verification.get("modes", {})
            .get("base_with_tests", {})
            .get("returncode")
        )
        labels["gold_exit_code"] = (
            verification.get("modes", {})
            .get("gold_with_tests", {})
            .get("returncode")
        )
        write_json(labels_path, labels)


def refresh_aggregate_files(tasks_dir: Path) -> None:
    tasks = []
    for task_dir in ordered_task_dirs(tasks_dir):
        tasks.append(load_json(task_dir / "task.json"))
    write_json(tasks_dir / "index.json", tasks)

    with (tasks_dir / "swebench_records.jsonl").open("w") as fh:
        for task in tasks:
            path = tasks_dir / task["instance_id"] / "swebench_record.json"
            if path.exists():
                fh.write(json.dumps(load_json(path), sort_keys=True) + "\n")

    with (tasks_dir / "agent_tasks.jsonl").open("w") as fh:
        for task in tasks:
            path = tasks_dir / task["instance_id"] / "agent_task.json"
            if path.exists():
                fh.write(json.dumps(load_json(path), sort_keys=True) + "\n")


def verify_one(
    task_dir: Path,
    runner: Path,
    timeout_sec: int,
    logs_root: Path,
) -> dict:
    task = load_json(task_dir / "task.json")
    instance_id = task["instance_id"]
    mode_results = {}
    runner_error = None
    if not runner.exists():
        runner_error = f"runner not found: {runner}"
    elif not os.access(runner, os.R_OK):
        runner_error = f"runner not readable: {runner}"

    if not runner_error:
        reuse_base_image = os.environ.get("GHSA_REUSE_BASE_IMAGE", "").lower() in KEEP_DOCKER_IMAGES_VALUES
        for mode in REQUIRED_MODES:
            output_log = logs_root / instance_id / f"{mode}.log"
            mode_results[mode] = run_mode(runner, task_dir, mode, timeout_sec, output_log)
            cleanup = cleanup_task_docker_artifacts(
                task_dir,
                keep_base_cache=(reuse_base_image and mode == "base_with_tests"),
            )
            mode_results[mode]["docker_cleanup"] = cleanup
            with output_log.open("a") as fh:
                fh.write(f"{utc_now()} DOCKER_CLEANUP {json.dumps(cleanup, sort_keys=True)}\n")

    classification = classify(task, mode_results, runner_error=runner_error)
    verification = {
        "verified_at": utc_now(),
        "classification": classification,
        "criteria": "base_with_tests must fail and gold_with_tests must pass",
        "runner": str(runner),
        "timeout_sec": timeout_sec,
        "modes": mode_results,
        "mode_stages": {
            mode: mode_stage(result)
            for mode, result in mode_results.items()
        },
        "runner_error": runner_error,
        "log_dir": str(logs_root / instance_id),
    }
    update_task_records(task_dir, verification)
    return {
        "instance_id": instance_id,
        "repo": task.get("repo"),
        "ghsa_ids": task.get("ghsa_ids") or [task.get("ghsa_id")],
        "classification": classification,
        "base_exit_code": mode_results.get("base_with_tests", {}).get("returncode"),
        "gold_exit_code": mode_results.get("gold_with_tests", {}).get("returncode"),
        "base_stage": mode_stage(mode_results.get("base_with_tests", {})),
        "gold_stage": mode_stage(mode_results.get("gold_with_tests", {})),
        "base_timed_out": mode_results.get("base_with_tests", {}).get("timed_out"),
        "gold_timed_out": mode_results.get("gold_with_tests", {}).get("timed_out"),
        "elapsed_sec": round(
            sum(result.get("elapsed_sec") or 0 for result in mode_results.values()),
            3,
        ),
        "log_dir": str(logs_root / instance_id),
    }


def existing_completed(task_dir: Path) -> bool:
    task = load_json(task_dir / "task.json")
    verification = task.get("verification")
    if not verification:
        return False
    return verification.get("classification") in {
        "verified",
        "base_unexpected_pass",
        "base_pass_gold_failed",
        "gold_failed",
        "gold_test_failed",
        "setup_failed",
        "missing_test_patch",
        "timeout",
        "runner_error",
    }


def refresh_one(task_dir: Path) -> dict:
    task = load_json(task_dir / "task.json")
    verification = task.get("verification") or {}
    mode_results = verification.get("modes") or {}
    for result in mode_results.values():
        log = result.get("log")
        if log and not result.get("failure_hint") and Path(log).exists():
            result["failure_hint"] = infer_failure_hint(Path(log))
    classification = classify(
        task,
        mode_results,
        runner_error=verification.get("runner_error"),
    )
    verification["classification"] = classification
    verification["reclassified_at"] = utc_now()
    verification["mode_stages"] = {
        mode: mode_stage(result)
        for mode, result in mode_results.items()
    }
    update_task_records(task_dir, verification)
    return {
        "instance_id": task["instance_id"],
        "repo": task.get("repo"),
        "ghsa_ids": task.get("ghsa_ids") or [task.get("ghsa_id")],
        "classification": classification,
        "base_exit_code": mode_results.get("base_with_tests", {}).get("returncode"),
        "gold_exit_code": mode_results.get("gold_with_tests", {}).get("returncode"),
        "base_stage": mode_stage(mode_results.get("base_with_tests", {})),
        "gold_stage": mode_stage(mode_results.get("gold_with_tests", {})),
        "log_dir": verification.get("log_dir"),
    }


def existing_result(task_dir: Path) -> dict | None:
    task = load_json(task_dir / "task.json")
    verification = task.get("verification") or {}
    if not verification:
        return None
    mode_results = verification.get("modes") or {}
    classification = verification.get("classification") or task.get("verification_status")
    return {
        "instance_id": task["instance_id"],
        "repo": task.get("repo"),
        "ghsa_ids": task.get("ghsa_ids") or [task.get("ghsa_id")],
        "classification": classification,
        "base_exit_code": mode_results.get("base_with_tests", {}).get("returncode"),
        "gold_exit_code": mode_results.get("gold_with_tests", {}).get("returncode"),
        "base_stage": mode_stage(mode_results.get("base_with_tests", {})),
        "gold_stage": mode_stage(mode_results.get("gold_with_tests", {})),
        "log_dir": verification.get("log_dir"),
    }


def aggregate_existing_results(tasks_dir: Path) -> tuple[list[dict], Counter, int]:
    results = []
    counts = Counter()
    missing = 0
    for task_dir in ordered_task_dirs(tasks_dir):
        result = existing_result(task_dir)
        if result is None:
            missing += 1
            counts["skipped_no_verification"] += 1
            continue
        results.append(result)
        counts[result["classification"]] += 1
    return results, counts, missing


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Verify GHSA SWE-bench-style task artifacts with base/gold Docker runs."
    )
    parser.add_argument("--tasks-dir", type=Path, default=DEFAULT_TASKS_DIR)
    parser.add_argument("--runner", type=Path, default=DEFAULT_RUNNER)
    parser.add_argument("--timeout-sec", type=int, default=1800)
    parser.add_argument("--limit", type=int, default=None)
    parser.add_argument("--only", nargs="*", help="Instance IDs, repos, GHSA IDs, CVE IDs, or PR numbers.")
    parser.add_argument("--log-file", type=Path, default=None)
    parser.add_argument("--force", action="store_true", help="Re-run tasks with existing verification results.")
    parser.add_argument(
        "--jobs",
        type=int,
        default=1,
        help="Number of task verifications to run concurrently. Defaults to 1.",
    )
    parser.add_argument(
        "--refresh-existing",
        action="store_true",
        help="Reclassify existing verification records without running Docker.",
    )
    parser.add_argument(
        "--ignore-stop-sentinel",
        action="store_true",
        help=(
            "Run Docker verification even if tmp/ghsa_swebench_data/STOP_VERIFICATION "
            f"exists. Requires {STOP_SENTINEL_OVERRIDE_ENV}=1 and should be used only "
            "for an intentional resumed verification wave."
        ),
    )
    parser.add_argument("--milestone-interval", type=int, default=10)
    args = parser.parse_args()

    tasks_dir = args.tasks_dir
    log_file = args.log_file or default_log_file(tasks_dir)
    logs_root = tasks_dir / "verification_logs"
    selected = select_task_dirs(tasks_dir, set(args.only or []), args.limit)

    if STOP_SENTINEL.exists() and not args.refresh_existing and not stop_sentinel_override_allowed(args):
        summary = {
            "tasks_dir": str(tasks_dir),
            "log_file": str(log_file),
            "selected": len(selected),
            "verified": 0,
            "status_counts": {"stopped_by_sentinel": len(selected)},
            "stop_sentinel": str(STOP_SENTINEL),
            "message": (
                "GHSA Docker verification is stopped by sentinel. Remove the sentinel, "
                f"or pass --ignore-stop-sentinel with {STOP_SENTINEL_OVERRIDE_ENV}=1 "
                "only when intentionally resuming."
            ),
            "results": [],
        }
        log_line(
            log_file,
            (
                f"VERIFY_BLOCKED stop_sentinel={STOP_SENTINEL} selected={len(selected)} "
                "hint='remove sentinel or pass --ignore-stop-sentinel with "
                f"{STOP_SENTINEL_OVERRIDE_ENV}=1 to resume intentionally'"
            ),
        )
        print(json.dumps(summary, indent=2))
        raise SystemExit(2)

    if args.refresh_existing:
        log_line(
            log_file,
            f"REFRESH_START tasks_dir={tasks_dir} selected={len(selected)}",
        )
        results = []
        counts = Counter()
        skipped = 0
        for index, task_dir in enumerate(selected, start=1):
            task = load_json(task_dir / "task.json")
            if not task.get("verification"):
                skipped += 1
                counts["skipped_no_verification"] += 1
                log_line(
                    log_file,
                    f"REFRESH_SKIP {index}/{len(selected)} instance_id={task['instance_id']} reason=no_verification",
                )
                continue
            result = refresh_one(task_dir)
            results.append(result)
            counts[result["classification"]] += 1
            log_line(
                log_file,
                (
                    f"REFRESH_DONE {index}/{len(selected)} instance_id={result['instance_id']} "
                    f"classification={result['classification']} "
                    f"base_stage={result.get('base_stage')} gold_stage={result.get('gold_stage')}"
                ),
            )
            if args.milestone_interval > 0 and index % args.milestone_interval == 0:
                log_line(
                    log_file,
                    (
                        f"REFRESH_MILESTONE completed={index}/{len(selected)} "
                        f"status_counts={json.dumps(dict(counts), sort_keys=True)}"
                    ),
                )
        refresh_aggregate_files(tasks_dir)
        aggregate_results, aggregate_counts, aggregate_missing = aggregate_existing_results(tasks_dir)
        summary = {
            "tasks_dir": str(tasks_dir),
            "log_file": str(log_file),
            "selected": len(selected),
            "executed": len(results),
            "skipped": skipped,
            "verified": aggregate_counts.get("verified", 0),
            "status_counts": dict(sorted(aggregate_counts.items())),
            "mode": "refresh_existing",
            "results": aggregate_results,
            "run_verified": counts.get("verified", 0),
            "run_status_counts": dict(sorted(counts.items())),
            "run_results": results,
            "aggregate_missing_verification": aggregate_missing,
        }
        write_json(tasks_dir / "verification_summary.json", summary)
        log_line(
            log_file,
            (
                f"REFRESH_COMPLETE selected={len(selected)} executed={len(results)} skipped={skipped} "
                f"verified={counts.get('verified', 0)} status_counts={json.dumps(dict(counts), sort_keys=True)}"
            ),
        )
        print(json.dumps(summary, indent=2))
        return

    docker_ok, docker_info = docker_available()
    log_line(
        log_file,
        (
            f"VERIFY_START tasks_dir={tasks_dir} selected={len(selected)} "
            f"timeout_sec={args.timeout_sec} docker_ok={str(docker_ok).lower()} "
            f"runner={args.runner} jobs={max(1, args.jobs)}"
        ),
    )
    if not docker_ok:
        summary = {
            "tasks_dir": str(tasks_dir),
            "log_file": str(log_file),
            "selected": len(selected),
            "verified": 0,
            "status_counts": {"docker_unavailable": len(selected)},
            "docker_info": docker_info,
            "results": [],
        }
        write_json(tasks_dir / "verification_summary.json", summary)
        log_line(log_file, f"VERIFY_BLOCKED docker_unavailable detail={docker_info!r}")
        print(json.dumps(summary, indent=2))
        return

    results = []
    counts = Counter()
    skipped = 0

    def verify_indexed(index: int, task_dir: Path) -> tuple[int, dict]:
        task = load_json(task_dir / "task.json")
        instance_id = task["instance_id"]
        try:
            result = verify_one(task_dir, args.runner, args.timeout_sec, logs_root)
        except Exception as exc:
            result = {
                "instance_id": instance_id,
                "repo": task.get("repo"),
                "ghsa_ids": task.get("ghsa_ids") or [task.get("ghsa_id")],
                "classification": "verifier_exception",
                "error_type": type(exc).__name__,
                "error": str(exc)[:1000],
                "log_dir": str(logs_root / instance_id),
            }
            log_line(
                log_file,
                (
                    f"TASK_VERIFY_ERROR {index}/{len(selected)} instance_id={instance_id} "
                    f"error_type={result['error_type']} error={result['error']!r}"
                ),
            )
        return index, result

    runnable = []
    for index, task_dir in enumerate(selected, start=1):
        task = load_json(task_dir / "task.json")
        instance_id = task["instance_id"]
        if existing_completed(task_dir) and not args.force:
            status = task.get("verification_status", "unknown")
            skipped += 1
            counts[f"skipped_{status}"] += 1
            log_line(
                log_file,
                f"TASK_SKIP {index}/{len(selected)} instance_id={instance_id} existing_status={status}",
            )
            continue

        log_line(log_file, f"TASK_VERIFY_START {index}/{len(selected)} instance_id={instance_id}")
        runnable.append((index, task_dir, instance_id))

    jobs = max(1, args.jobs)
    completed = 0
    results_by_index = {}
    if jobs == 1:
        for index, task_dir, instance_id in runnable:
            print(f"[{index}/{len(selected)}] verifying {instance_id}", flush=True)
            _, result = verify_indexed(index, task_dir)
            completed += 1
            results_by_index[index] = result
            counts[result["classification"]] += 1
            log_line(
                log_file,
                (
                    f"TASK_VERIFY_DONE {index}/{len(selected)} instance_id={instance_id} "
                    f"classification={result['classification']} "
                    f"base_exit={result.get('base_exit_code')} gold_exit={result.get('gold_exit_code')} "
                    f"elapsed_sec={result.get('elapsed_sec')}"
                ),
            )
            if args.milestone_interval > 0 and completed % args.milestone_interval == 0:
                log_line(
                    log_file,
                    (
                        f"VERIFY_MILESTONE completed={completed}/{len(runnable)} "
                        f"status_counts={json.dumps(dict(counts), sort_keys=True)}"
                    ),
                )
    else:
        with ThreadPoolExecutor(max_workers=jobs) as executor:
            futures = {}
            for index, task_dir, instance_id in runnable:
                print(f"[{index}/{len(selected)}] verifying {instance_id}", flush=True)
                futures[executor.submit(verify_indexed, index, task_dir)] = (index, instance_id)
            for future in as_completed(futures):
                index, instance_id = futures[future]
                _, result = future.result()
                completed += 1
                results_by_index[index] = result
                counts[result["classification"]] += 1
                log_line(
                    log_file,
                    (
                        f"TASK_VERIFY_DONE {index}/{len(selected)} instance_id={instance_id} "
                        f"classification={result['classification']} "
                        f"base_exit={result.get('base_exit_code')} gold_exit={result.get('gold_exit_code')} "
                        f"elapsed_sec={result.get('elapsed_sec')}"
                    ),
                )
                if args.milestone_interval > 0 and completed % args.milestone_interval == 0:
                    log_line(
                        log_file,
                        (
                            f"VERIFY_MILESTONE completed={completed}/{len(runnable)} "
                            f"status_counts={json.dumps(dict(counts), sort_keys=True)}"
                        ),
                    )

    results = [results_by_index[index] for index in sorted(results_by_index)]

    refresh_aggregate_files(tasks_dir)
    aggregate_results, aggregate_counts, aggregate_missing = aggregate_existing_results(tasks_dir)
    summary = {
        "tasks_dir": str(tasks_dir),
        "log_file": str(log_file),
        "selected": len(selected),
        "executed": len(results),
        "skipped": skipped,
        "verified": aggregate_counts.get("verified", 0),
        "status_counts": dict(sorted(aggregate_counts.items())),
        "docker_info": docker_info,
        "results": aggregate_results,
        "run_verified": counts.get("verified", 0),
        "run_status_counts": dict(sorted(counts.items())),
        "run_results": results,
        "aggregate_missing_verification": aggregate_missing,
    }
    write_json(tasks_dir / "verification_summary.json", summary)
    log_line(
        log_file,
        (
            f"VERIFY_DONE selected={len(selected)} executed={len(results)} skipped={skipped} "
            f"verified={counts.get('verified', 0)} status_counts={json.dumps(dict(counts), sort_keys=True)}"
        ),
    )
    print(json.dumps(summary, indent=2))


if __name__ == "__main__":
    main()
