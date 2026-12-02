# Copyright 2026 Cisco Systems, Inc. and its affiliates
#
# SPDX-License-Identifier: Apache-2.0

"""
LangSmith backend for observability.

Integrates with LangSmith for:
- Trace visualization
- Run comparison
- Dataset export for SFT (Supervised Fine-Tuning)

Setup:
    pip install langsmith
    export LANGCHAIN_API_KEY=ls_xxx
    export LANGCHAIN_PROJECT=sec-ace
"""

import os
import time
from typing import Optional, Any

from observability.base import ObservabilityBackend, TraceEvent


class LangSmithBackend(ObservabilityBackend):
    """
    LangSmith observability backend.

    Logs agent runs to LangSmith for visualization and analysis.
    Traces can later be exported as datasets for fine-tuning.

    Usage:
        backend = LangSmithBackend(project_name="sec-ace")
        backend.start_run("run-123", {"task_id": "q1", "model": "gpt-4"})
        backend.log_event("run-123", TraceEvent.llm_call(...))
        backend.end_run("run-123", {"answer": "192.168.1.1"})

    Export for SFT:
        # In LangSmith UI: Project -> Runs -> Export as Dataset
        # Or via API:
        from langsmith import Client
        client = Client()
        dataset = client.create_dataset("soc-agent-sft")
        for run in client.list_runs(project_name="sec-ace"):
            client.create_example(
                inputs={"question": run.inputs["question"]},
                outputs={"answer": run.outputs["answer"]},
                dataset_id=dataset.id,
            )
    """

    def __init__(
        self,
        project_name: str = "sec-ace",
        api_key: str = None,
        endpoint: str = None,
    ):
        """
        Initialize LangSmith backend.

        Args:
            project_name: LangSmith project name
            api_key: LangSmith API key (defaults to LANGCHAIN_API_KEY env var)
            endpoint: LangSmith endpoint (defaults to LANGCHAIN_ENDPOINT env var)
        """
        self.project_name = project_name
        self._api_key = api_key or os.getenv("LANGCHAIN_API_KEY")
        self._endpoint = endpoint or os.getenv("LANGCHAIN_ENDPOINT")

        if not self._api_key:
            raise ValueError(
                "LangSmith API key required. "
                "Set LANGCHAIN_API_KEY env var or pass api_key parameter."
            )

        # Set environment variables for langsmith
        os.environ["LANGCHAIN_TRACING_V2"] = "true"
        os.environ["LANGCHAIN_PROJECT"] = project_name
        if self._api_key:
            os.environ["LANGCHAIN_API_KEY"] = self._api_key

        self._client = None
        self._runs: dict[str, Any] = {}

    @property
    def client(self):
        """Lazy-load LangSmith client."""
        if self._client is None:
            try:
                from langsmith import Client
            except ImportError:
                raise ImportError(
                    "langsmith package required. Install with: pip install langsmith"
                )
            self._client = Client()
        return self._client

    def start_run(self, run_id: str, metadata: dict) -> None:
        """Start a new run in LangSmith."""
        from langsmith.run_trees import RunTree

        run = RunTree(
            name=f"agent-run-{run_id}",
            run_type="chain",
            inputs=metadata,
            project_name=self.project_name,
            extra={"metadata": metadata},
        )

        self._runs[run_id] = {
            "tree": run,
            "metadata": metadata,
            "events": [],
            "start_time": time.time(),
        }

    def log_event(self, run_id: str, event: TraceEvent) -> None:
        """Log an event to LangSmith."""
        if run_id not in self._runs:
            self.start_run(run_id, {})

        run_data = self._runs[run_id]
        run_data["events"].append(event)

        # Create child run for significant events
        if event.event_type == "llm_call":
            self._log_llm_event(run_id, event)
        elif event.event_type == "tool_call":
            self._log_tool_event(run_id, event)

    def _log_llm_event(self, run_id: str, event: TraceEvent) -> None:
        """Log LLM call as child run."""
        from langsmith.run_trees import RunTree

        parent = self._runs[run_id]["tree"]

        child = parent.create_child(
            name=f"llm-{event.data.get('model', 'unknown')}",
            run_type="llm",
            inputs={"messages": event.data.get("messages", [])},
        )

        child.end(
            outputs={"response": event.data.get("response", "")},
            extra={
                "tokens": event.tokens,
                "duration_ms": event.duration_ms,
            },
        )
        child.post()

    def _log_tool_event(self, run_id: str, event: TraceEvent) -> None:
        """Log tool call as child run."""
        parent = self._runs[run_id]["tree"]

        child = parent.create_child(
            name=f"tool-{event.data.get('tool', 'unknown')}",
            run_type="tool",
            inputs=event.data.get("args", {}),
        )

        child.end(
            outputs={"result": event.data.get("result", "")},
            extra={"duration_ms": event.duration_ms},
        )
        child.post()

    def end_run(self, run_id: str, result: dict) -> None:
        """End run and submit to LangSmith."""
        if run_id not in self._runs:
            return

        run_data = self._runs[run_id]
        tree = run_data["tree"]

        # End the parent run
        tree.end(
            outputs=result,
            extra={
                "duration_seconds": time.time() - run_data["start_time"],
                "event_count": len(run_data["events"]),
            },
        )
        tree.post()

        # Cleanup
        del self._runs[run_id]

    def get_run_url(self, run_id: str) -> Optional[str]:
        """Get URL to view run in LangSmith UI."""
        if run_id in self._runs:
            tree = self._runs[run_id]["tree"]
            return tree.get_url()
        return None


class LangSmithDatasetExporter:
    """
    Export LangSmith runs as datasets for fine-tuning.

    Usage:
        exporter = LangSmithDatasetExporter()

        # Export successful runs as SFT dataset
        exporter.export_for_sft(
            project_name="sec-ace",
            dataset_name="soc-agent-sft-v1",
            filter_correct_only=True,
        )

        # Download as JSONL
        exporter.download_dataset("soc-agent-sft-v1", "sft_data.jsonl")
    """

    def __init__(self, api_key: str = None):
        self._api_key = api_key or os.getenv("LANGCHAIN_API_KEY")
        self._client = None

    @property
    def client(self):
        if self._client is None:
            from langsmith import Client
            self._client = Client(api_key=self._api_key)
        return self._client

    def export_for_sft(
        self,
        project_name: str,
        dataset_name: str,
        filter_correct_only: bool = True,
    ) -> str:
        """
        Export runs as a dataset for supervised fine-tuning.

        Args:
            project_name: Source project name
            dataset_name: Name for the new dataset
            filter_correct_only: Only include runs with correct answers

        Returns:
            Dataset ID
        """
        # Create dataset
        dataset = self.client.create_dataset(
            dataset_name=dataset_name,
            description=f"SFT data from {project_name}",
        )

        # Export runs
        count = 0
        for run in self.client.list_runs(project_name=project_name):
            # Skip if filtering and not correct
            if filter_correct_only:
                outputs = run.outputs or {}
                if not outputs.get("correct", False):
                    continue

            # Create example
            inputs = run.inputs or {}
            outputs = run.outputs or {}

            self.client.create_example(
                inputs={
                    "question": inputs.get("question", ""),
                    "task_id": inputs.get("task_id", ""),
                },
                outputs={
                    "answer": outputs.get("answer", ""),
                    "trajectory": outputs.get("trajectory", []),
                },
                dataset_id=dataset.id,
            )
            count += 1

        print(f"Exported {count} examples to dataset '{dataset_name}'")
        return dataset.id

    def download_dataset(self, dataset_name: str, output_path: str) -> None:
        """Download dataset as JSONL file."""
        import json

        dataset = self.client.read_dataset(dataset_name=dataset_name)

        with open(output_path, "w") as f:
            for example in self.client.list_examples(dataset_id=dataset.id):
                f.write(json.dumps({
                    "input": example.inputs,
                    "output": example.outputs,
                }) + "\n")

        print(f"Downloaded dataset to {output_path}")
