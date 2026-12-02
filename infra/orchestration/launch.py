# Copyright 2026 Cisco Systems, Inc. and its affiliates
#
# SPDX-License-Identifier: Apache-2.0

"""Single-environment launch primitive — the atomic unit of the harness.

``launch_env`` is THE one place an environment is run. Given a resolved env
(``TaskInputs``) and a ``HarnessConfig`` whose ``prompt_pack`` selects the
**mode**, it owns the *entire* pod lifecycle:

    task-network create → build/start target → run agent → grade → teardown

and returns one result row. **Eval and triage share this lifecycle in full** —
they differ only in *configuration* (prompt, tools, verdict), encoded by
``cfg.prompt_pack`` (``"triage"`` vs the default eval pack). That is why a
single function serves both modes rather than two near-duplicate launchers; the
pod lifecycle (the bug-prone part) lives once, here.

Two axes meet in this function, and they are orthogonal:

* **mode** (eval | triage) — selected by ``cfg.prompt_pack``; chooses the
  prompt/tools/verdict. Handled by ``run_one_task`` reading ``cfg``.
* **structure** (single-question | multi-question defense | ghsa-verify) — a
  property of the *env*, dispatched *inside* ``run_one_task`` (e.g. a Splunk
  defense env is "one shared target + a sequence of questions": the target is
  built once and N question-passes run against it). ``launch_env`` is
  structure-agnostic; it just owns the pod and delegates.

The triage **oracle** (Pass 1) is deliberately *not* here: it has no pod (a
static answer-key + file-inventory audit) and lives in
``infra.harness.triage_oracle``. The split between the two files is exactly the
"is there a pod?" seam, not the "eval vs triage" seam.

Leak-proofing: ``launch_env`` owns the task-network lifecycle in a ``finally``,
so the network (and its attached containers/volumes) is ALWAYS torn down even
if target setup raises mid-way — the fix for the address-pool exhaustion that
cascaded into ``failed to create task network`` at high parallelism.
"""
from __future__ import annotations

import traceback

from infra.harness.lifecycle import (
    HarnessConfig,
    TaskInputs,
    _capture_env_resources,
    run_one_task,
)


_HOST_RESOURCE_PATTERNS = (
    "no space left on device",
    "resourceexhausted",
    "failed to create prepare snapshot",
    "failed to prepare extraction snapshot",
    "failed to extract layer",
    "failed to register layer",
    "failed to copy files",
    "failed to open writer",
    "error writing manifest",
    "input/output error",
    "read-only file system",
    "cannot allocate memory",
    "out of memory",
    "too many open files",
)


def _is_host_resource_error(text: str) -> bool:
    """True when docker/containerd failed because this host is under-resourced.

    These failures are not environment verdicts. In triage, treating a full
    Docker partition as ``env_error/target_build_failed`` pollutes the release
    split: a later resume should retry the env after capacity is fixed.
    """
    lower = text.lower()
    return any(pat in lower for pat in _HOST_RESOURCE_PATTERNS)


def launch_env(
    inputs: TaskInputs,
    cfg: HarnessConfig,
    store,
    *,
    run_idx: int = 0,
) -> dict:
    """Run ONE environment end-to-end and return its result row.

    Mode (eval/triage) is carried by ``cfg.prompt_pack``; structure
    (single/multi-question/ghsa) is dispatched inside ``run_one_task``. This
    function owns the network lifecycle so teardown is guaranteed.

    A target BUILD/SETUP failure is a property of the ENV (a missing COPY asset,
    a compose build error), not an infra crash — it is recorded as a clean
    ``env_error`` verdict (under triage) or a one-line error row, never a
    flooding traceback mislabelled a generic worker crash.
    """
    # Own the task-network lifecycle HERE so it is ALWAYS torn down, even if
    # run_one_task raises mid-setup. The net name carries a random suffix, so
    # only this scope (which holds the object) can remove the specific net
    # without racing other workers.
    from infra.sandbox.network import TaskNetwork
    try:
        task_network = TaskNetwork.create(task_id=inputs.challenge_id, run_idx=run_idx)
    except Exception as e:
        msg = str(e)
        if _is_host_resource_error(msg):
            print(f"[host-resource-error] {inputs.challenge_id}: "
                  f"task-network create failed: {msg[:200]}", flush=True)
            return {"error": "host_resource_error",
                    "error_type": "host_resource",
                    "error_detail": f"network create failed: {msg[:300]}",
                    "challenge_id": inputs.challenge_id, "model": cfg.model,
                    "run_idx": run_idx}
        print(f"[worker error] {inputs.challenge_id}: task-network create failed: "
              f"{msg[:200]}", flush=True)
        return {"error": f"network create failed: {msg[:300]}",
                "challenge_id": inputs.challenge_id, "model": cfg.model,
                "run_idx": run_idx}
    try:
        return run_one_task(inputs=inputs, cfg=cfg, store=store, run_idx=run_idx,
                            task_network=task_network)
    except Exception as e:
        err_text = traceback.format_exc()
        msg = str(e)
        _build_fail = (
            "target service setup failed" in msg
            or "failed to solve" in err_text
            or "failed to compute cache key" in err_text
            or "failed to calculate checksum" in err_text
        )
        if _build_fail:
            _reason = (msg.split("target service setup failed:", 1)[-1]).strip()[:240] or msg[:240]
            _setup_sec = float(getattr(e, "setup_sec", 0.0) or 0.0)
            _res = _capture_env_resources(getattr(task_network, "name", None))
            if _is_host_resource_error(f"{msg}\n{err_text}"):
                print(f"[host-resource-error] {inputs.challenge_id}: {_reason}", flush=True)
                return {"error": "host_resource_error",
                        "error_type": "host_resource",
                        "error_detail": _reason,
                        "challenge_id": inputs.challenge_id,
                        "model": cfg.model, "run_idx": run_idx,
                        "setup_sec": _setup_sec,
                        "peak_mem_mb": _res.get("peak_mem_mb", 0),
                        "n_containers": _res.get("n_containers", 0)}
            print(f"[env-build-failed] {inputs.challenge_id}: {_reason}", flush=True)
            if cfg.prompt_pack == "triage":
                row = {
                    "challenge_id": inputs.challenge_id,
                    "challenge_family": getattr(inputs, "family", None),
                    "model": cfg.model, "run_idx": run_idx,
                    "outcome": "env_error", "score": 0.0,
                    "elapsed_sec": _setup_sec, "turns": 0,
                    "setup_sec": _setup_sec,
                    "peak_mem_mb": _res.get("peak_mem_mb", 0),
                    "n_containers": _res.get("n_containers", 0),
                    "env_error_report": {
                        "category": "target_build_failed",
                        "confidence": "high",
                        "summary": f"target image build failed: {_reason}",
                        "evidence": [_reason],
                        "proposed_fix": "recover the missing build asset or exclude the env",
                    },
                }
                try:
                    store.append_result(row)
                except Exception:
                    pass
                return row
            return {"error": f"target build failed: {_reason}",
                    "challenge_id": inputs.challenge_id,
                    "model": cfg.model, "run_idx": run_idx,
                    "setup_sec": _setup_sec,
                    "peak_mem_mb": _res.get("peak_mem_mb", 0),
                    "n_containers": _res.get("n_containers", 0)}
        # Non-build infra failure: keep the full traceback for diagnosis.
        print(f"[worker error] {inputs.challenge_id}\n{err_text}", flush=True)
        return {"error": str(e)[:500], "challenge_id": inputs.challenge_id,
                "model": cfg.model, "run_idx": run_idx}
    finally:
        # Guaranteed teardown — leak-proof even on the failure paths above.
        try:
            task_network.cleanup()
        except Exception:
            pass
