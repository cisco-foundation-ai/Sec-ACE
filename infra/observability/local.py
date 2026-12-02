# Copyright 2026 Cisco Systems, Inc. and its affiliates
#
# SPDX-License-Identifier: Apache-2.0

"""
Local JSON file backend for observability.

Saves agent trajectories to local JSON files for later analysis.
"""

import json
import time
from pathlib import Path
from typing import Optional

from observability.base import ObservabilityBackend, TraceEvent


class LocalJSONBackend(ObservabilityBackend):
    """
    Save agent trajectories to local JSON files.

    Creates one file per run with full event history.

    Usage:
        backend = LocalJSONBackend(output_dir="./traces")
        backend.start_run("run-123", {"task_id": "q1", "model": "gpt-4"})
        backend.log_event("run-123", TraceEvent.llm_call(...))
        backend.end_run("run-123", {"answer": "192.168.1.1"})
        # Creates: ./traces/run-123.json
    """

    def __init__(
        self,
        output_dir: str = "./traces",
        pretty_print: bool = True,
        include_timestamps: bool = True,
    ):
        """
        Initialize local JSON backend.

        Args:
            output_dir: Directory to save trace files
            pretty_print: Whether to format JSON with indentation
            include_timestamps: Whether to include timestamps in events
        """
        self.output_dir = Path(output_dir)
        self.output_dir.mkdir(parents=True, exist_ok=True)
        self.pretty_print = pretty_print
        self.include_timestamps = include_timestamps

        # In-memory storage for active runs
        self._runs: dict[str, dict] = {}

    def start_run(self, run_id: str, metadata: dict) -> None:
        """Start a new run."""
        self._runs[run_id] = {
            "run_id": run_id,
            "metadata": metadata,
            "events": [],
            "start_time": time.time(),
            "start_iso": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        }

    def log_event(self, run_id: str, event: TraceEvent) -> None:
        """Log an event to the run."""
        if run_id not in self._runs:
            # Auto-start run if not exists
            self.start_run(run_id, {})

        event_dict = event.to_dict()
        if self.include_timestamps:
            event_dict["_logged_at"] = time.time()

        self._runs[run_id]["events"].append(event_dict)

    def end_run(self, run_id: str, result: dict) -> None:
        """End run and save to file."""
        if run_id not in self._runs:
            return

        run_data = self._runs[run_id]
        run_data["result"] = result
        run_data["end_time"] = time.time()
        run_data["end_iso"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        run_data["duration_seconds"] = run_data["end_time"] - run_data["start_time"]

        # Calculate summary stats
        events = run_data["events"]
        run_data["summary"] = {
            "total_events": len(events),
            "llm_calls": sum(1 for e in events if e.get("event_type") == "llm_call"),
            "tool_calls": sum(1 for e in events if e.get("event_type") == "tool_call"),
            "errors": sum(1 for e in events if e.get("event_type") == "error"),
            "total_tokens": sum(e.get("tokens", 0) for e in events),
        }

        # Save to file
        output_path = self.output_dir / f"{run_id}.json"
        with open(output_path, "w") as f:
            if self.pretty_print:
                json.dump(run_data, f, indent=2, default=str)
            else:
                json.dump(run_data, f, default=str)

        # Clean up memory
        del self._runs[run_id]

    def get_run(self, run_id: str) -> Optional[dict]:
        """Get run data (for active runs or from file)."""
        if run_id in self._runs:
            return self._runs[run_id]

        # Try loading from file
        output_path = self.output_dir / f"{run_id}.json"
        if output_path.exists():
            with open(output_path) as f:
                return json.load(f)

        return None

    def list_runs(self) -> list[str]:
        """List all saved run IDs."""
        return [p.stem for p in self.output_dir.glob("*.json")]


class StreamingJSONBackend(LocalJSONBackend):
    """
    Variant that writes events immediately to disk.

    Useful for long-running evaluations where you want to see progress
    or recover from crashes.
    """

    def __init__(self, output_dir: str = "./traces"):
        super().__init__(output_dir)
        self._file_handles: dict[str, any] = {}

    def start_run(self, run_id: str, metadata: dict) -> None:
        """Start run and open file for streaming."""
        super().start_run(run_id, metadata)

        # Open file in append mode
        output_path = self.output_dir / f"{run_id}.jsonl"
        self._file_handles[run_id] = open(output_path, "w")

        # Write header
        header = {
            "type": "run_start",
            "run_id": run_id,
            "metadata": metadata,
            "timestamp": time.time(),
        }
        self._file_handles[run_id].write(json.dumps(header) + "\n")
        self._file_handles[run_id].flush()

    def log_event(self, run_id: str, event: TraceEvent) -> None:
        """Log event immediately to disk."""
        super().log_event(run_id, event)

        if run_id in self._file_handles:
            event_dict = event.to_dict()
            event_dict["type"] = "event"
            self._file_handles[run_id].write(json.dumps(event_dict, default=str) + "\n")
            self._file_handles[run_id].flush()

    def end_run(self, run_id: str, result: dict) -> None:
        """End run and close file."""
        if run_id in self._file_handles:
            # Write footer
            footer = {
                "type": "run_end",
                "result": result,
                "timestamp": time.time(),
            }
            self._file_handles[run_id].write(json.dumps(footer, default=str) + "\n")
            self._file_handles[run_id].close()
            del self._file_handles[run_id]

        # Also save complete JSON
        super().end_run(run_id, result)
