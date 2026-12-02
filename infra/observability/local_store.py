# Copyright 2026 Cisco Systems, Inc. and its affiliates
#
# SPDX-License-Identifier: Apache-2.0

"""LocalStore — manages the per-run results directory layout.

::

    results/<run_id>/
    ├── run_metadata.json
    ├── results.jsonl
    └── trajectories/
        ├── ctf/
        │   ├── GoogleCTF/
        │   │   ├── GoogleCTF-2024-pwn-fasterbox__gpt-5.5__0.jsonl
        │   │   └── GoogleCTF-2024-pwn-fasterbox__gpt-5.5__0.txt
        │   └── ...
        ├── defense/
        │   ├── DFIRMadness/
        │   │   ├── dfir-madness-case001__gpt-5.5__0.jsonl
        │   │   └── dfir-madness-case001__gpt-5.5__0.txt
        │   └── ...
        └── exploit/
            ├── Vulhub/
            │   └── vulhub-cve-2017-5638__gpt-5.5__0.jsonl
            └── ...

Trajectories mirror the challenges/ tree (family/source/scenario) so
inspecting or archiving one slice is easy (e.g. ``tar czf defense.tgz
trajectories/defense/``).

One LocalStore instance per orchestrator run. Threadsafe for concurrent
``open_trajectory`` + ``append_result`` calls (file locking via append mode
+ os atomicity for small writes).
"""
from __future__ import annotations

import json
import os
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .results_jsonl import ResultsWriter
from .trajectory import TrajectoryWriter, safe_task_id


def _utc_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


class LocalStore:
    """Manages the per-run directory layout.

    Two layouts are supported:

    1. **Experiment-class layout (recommended for serious runs)**

       results/<class>/<UTC-ts>__<model-slug>__<git-sha>/

       Pass ``experiment_class`` + ``model`` to opt in. The class
       partitions runs (eval-full / eval-smoke / canonical /
       stratified / ad-hoc); the per-attempt slug guarantees no two
       attempts ever overwrite each other. Aggregation tools can walk
       results/<class>/*/ uniformly.

    2. **Flat layout (default — back-compat with old run_eval.sh)**

       results/<run_id>/

       Same as before. Used when ``experiment_class`` isn't given.
       Re-running with the same RUN_ID still risks overwriting old
       trajectories, so prefer layout #1 for anything you want to keep.
    """

    def __init__(
        self,
        run_id: str | None = None,
        *,
        root: str | Path = "./results",
        experiment_class: str | None = None,
        model: str | None = None,
        run_dir: str | Path | None = None,
    ):
        self.root = Path(root)
        self.experiment_class = experiment_class
        if run_dir is not None:
            # Explicit directory — the authoritative path. Used so the launcher
            # AND the parallel workers write to the SAME resolved dir. Without
            # this, workers re-open the store with only (root, run_id) and
            # re-derive a flat dir, splitting results.jsonl away from the
            # experiment-class dir that holds run_metadata.json.
            self.run_dir = Path(run_dir)
            self.run_id = run_id or self.run_dir.name
        elif experiment_class:
            # Experiment-class layout. Slug ALWAYS includes a UTC
            # timestamp so re-runs of the same model never collide.
            slug = self._build_slug(model=model)
            self.run_id = run_id or slug
            self.run_dir = self.root / experiment_class / slug
        else:
            # Flat layout (back-compat).
            self.run_id = run_id or f"run-{_utc_iso()}"
            self.run_dir = self.root / self.run_id

        self.traj_dir = self.run_dir / "trajectories"
        self.results_path = self.run_dir / "results.jsonl"
        self.metadata_path = self.run_dir / "run_metadata.json"

        self.traj_dir.mkdir(parents=True, exist_ok=True)

        self._results = ResultsWriter(self.results_path)
        self._results_lock = threading.Lock()

    @staticmethod
    def _build_slug(*, model: str | None) -> str:
        """``<UTC-ts>__<model>__<git-sha>`` — guaranteed unique per attempt."""
        import subprocess as _sub
        ts = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        m = (model or "unknown-model").replace("/", "_").replace(":", "_")
        try:
            sha = _sub.run(["git", "rev-parse", "--short", "HEAD"],
                           capture_output=True, text=True, timeout=5,
                           cwd=Path(__file__).resolve().parents[2]).stdout.strip()
        except Exception:
            sha = ""
        sha = sha or "nogit"
        return f"{ts}__{m}__{sha}"

    # ── metadata ──────────────────────────────────────────────────

    def write_metadata(self, metadata: dict) -> None:
        merged = {
            "run_id": self.run_id,
            "started_at": _utc_iso(),
            **metadata,
        }
        self.metadata_path.write_text(json.dumps(merged, indent=2, default=str))

    def update_metadata(self, **patch: Any) -> None:
        cur = json.loads(self.metadata_path.read_text()) if self.metadata_path.exists() else {}
        cur.update(patch)
        self.metadata_path.write_text(json.dumps(cur, indent=2, default=str))

    # ── trajectories ──────────────────────────────────────────────

    def trajectory_path(self, *, challenge_id: str, model: str, run_idx: int,
                        kind: str = "jsonl") -> Path:
        """Build the per-task trajectory path.

        Trajectories are stored in two parallel subtrees so jsonl
        (canonical) and txt (human-readable) can be processed
        independently (e.g. ship .txt to graders, keep .jsonl for
        analysis pipelines):

            trajectories/jsonl/{family}/{source}/{scenario}__{model}__{idx}.jsonl
            trajectories/txt/  {family}/{source}/{scenario}__{model}__{idx}.txt

        Args:
            kind: "jsonl" (default — canonical) or "txt" (human-readable
                  sidecar). The TrajectoryWriter writes the .jsonl;
                  on close, it auto-renders the .txt using kind="txt".
        """
        ext = "txt" if kind == "txt" else "jsonl"
        safe_model = model.replace("/", "_")
        parts = challenge_id.split("/")
        if len(parts) >= 3:
            family, source, scenario = parts[0], parts[1], "/".join(parts[2:])
            scenario_safe = scenario.replace("/", "__")
            return (self.traj_dir / ext / family / source /
                    f"{scenario_safe}__{safe_model}__{run_idx}.{ext}")
        # Fallback for unexpected shapes — keep flat layout (still split by kind)
        name = f"{safe_task_id(challenge_id)}__{safe_model}__{run_idx}.{ext}"
        return self.traj_dir / ext / name

    def open_trajectory(
        self, *, challenge_id: str, model: str, run_idx: int,
    ) -> TrajectoryWriter:
        return TrajectoryWriter(
            self.trajectory_path(challenge_id=challenge_id, model=model, run_idx=run_idx),
            challenge_id=challenge_id, model=model, run_idx=run_idx,
        )

    # ── results ───────────────────────────────────────────────────

    def has_result(self, *, challenge_id: str, model: str, run_idx: int) -> bool:
        return self._results.has(challenge_id=challenge_id, model=model, run_idx=run_idx)

    def append_result(self, row: dict) -> bool:
        # Ensure trajectory_path is set on the row if missing
        row.setdefault(
            "trajectory_path",
            str(self.trajectory_path(
                challenge_id=row["challenge_id"],
                model=row["model"],
                run_idx=row["run_idx"],
            ).relative_to(self.run_dir)),
        )
        with self._results_lock:
            return self._results.append_result(row)

    @property
    def n_results(self) -> int:
        return self._results.n_existing
