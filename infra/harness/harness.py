# Copyright 2026 Cisco Systems, Inc. and its affiliates
#
# SPDX-License-Identifier: Apache-2.0

"""Main execution harness for Sec-ACE.

The harness is the **benchmark side** of the evaluation — it owns:
  - Task loading
  - Environment provisioning (sandbox + services)
  - Tool handler wiring
  - Grading and metrics

The **agent** is injected from outside.  The harness only knows about
``BaseAgent`` / ``TaskContext`` / ``AgentResult`` — it never touches agent
internals (prompts, compaction, reasoning strategy).

Lifecycle::

    harness = Harness(config, agent)
    metrics = harness.run()
    # 1. Load tasks
    # 2. For each task: provision sandbox → build TaskContext → agent.perform_task(ctx) → grade
    # 3. Aggregate metrics
"""

from __future__ import annotations

import json
import logging
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from agents.base import AgentResult, BaseAgent, TaskContext
from infra.dataset.loader import DatasetLoader
from infra.dataset.models import Task
from infra.environment_prompts import render_environment_prompt
from infra.evaluation.grader import Grader, MatchType
from infra.evaluation.metrics import (
    BenchmarkMetrics,
    TrialResult,
    compute_metrics,
)
from infra.sandbox.factory import create_sandbox
from infra.tools import ToolRegistry

logger = logging.getLogger(__name__)


@dataclass
class HarnessConfig:
    """Configuration for a harness run."""

    # Dataset
    dataset_path: Path | None = None
    dataset_name: str | None = None
    task_ids: list[str] | None = None
    n_tasks: int | None = None

    # Agent
    agent_type: str = "react"  # react | terminal | oracle
    model_name: str = "gpt-4o-mini"

    # Execution
    n_concurrent: int = 4
    n_attempts: int = 1
    global_timeout_sec: float | None = None

    # Output
    output_dir: Path = Path("results")
    run_id: str | None = None

    # Services (shared)
    splunk_host: str = "localhost"
    splunk_port: int = 8089
    splunk_user: str = "admin"
    splunk_password: str = "ctfbench123"


class Harness:
    """Main evaluation harness for Sec-ACE.

    The harness is benchmark infrastructure. It provisions environments,
    builds ``TaskContext`` objects, passes them to the agent, then grades
    the returned ``AgentResult``.

    The agent is injected — the harness never touches agent internals.
    """

    def __init__(self, config: HarnessConfig, agent: BaseAgent | None = None):
        self.config = config
        self._agent = agent
        self._grader = Grader()
        self._tool_registry = ToolRegistry()
        self._results: list[TrialResult] = []

        # Generate run ID if not provided
        if not config.run_id:
            config.run_id = datetime.now(timezone.utc).strftime(
                "eval_%Y%m%d_%H%M%S"
            )

        # Set up output directory
        self._run_dir = config.output_dir / config.run_id
        self._run_dir.mkdir(parents=True, exist_ok=True)

        # Load dataset
        self._dataset = DatasetLoader(
            path=config.dataset_path,
            name=config.dataset_name,
            task_ids=config.task_ids,
            n_tasks=config.n_tasks,
        )

        agent_name = agent.name() if agent else "(none)"
        logger.info(
            f"Harness initialized: {len(self._dataset)} tasks, "
            f"agent={agent_name}, model={config.model_name}, "
            f"concurrent={config.n_concurrent}"
        )

    def run(self) -> BenchmarkMetrics:
        """Execute the full evaluation pipeline.

        Returns:
            BenchmarkMetrics with all results and aggregated statistics.
        """
        logger.info(f"Starting run {self.config.run_id}")
        start_time = time.time()

        # Save run metadata
        self._save_metadata()

        # Execute tasks
        if self.config.n_concurrent <= 1:
            self._run_sequential()
        else:
            self._run_concurrent()

        # Compute and save metrics
        metrics = compute_metrics(self._results)
        metrics_dict = {
            "run_id": self.config.run_id,
            "model": self.config.model_name,
            "total_tasks": metrics.total_tasks,
            "accuracy": metrics.accuracy,
            "avg_f1": metrics.avg_f1,
            "avg_jaccard": metrics.avg_jaccard,
            "accuracy_by_team": metrics.accuracy_by_team,
            "accuracy_by_category": metrics.accuracy_by_category,
            "accuracy_by_difficulty": metrics.accuracy_by_difficulty,
            "avg_iterations": metrics.avg_iterations,
            "total_time_sec": time.time() - start_time,
            "status_counts": metrics.status_counts,
        }

        results_path = self._run_dir / "results.json"
        results_path.write_text(json.dumps(metrics_dict, indent=2))

        # Save per-task results
        tasks_path = self._run_dir / "task_results.jsonl"
        with open(tasks_path, "w") as f:
            for r in self._results:
                f.write(
                    json.dumps(
                        {
                            "task_id": r.task_id,
                            "team": r.team,
                            "category": r.category,
                            "difficulty": r.difficulty,
                            "exact_match": r.exact_match,
                            "f1_score": r.f1_score,
                            "jaccard_score": r.jaccard_score,
                            "iterations": r.iterations_used,
                            "time_sec": r.time_elapsed_sec,
                            "status": r.status,
                            "expected": r.expected_answer,
                            "submitted": r.submitted_answer,
                        }
                    )
                    + "\n"
                )

        self._print_summary(metrics)
        return metrics

    def _run_sequential(self) -> None:
        """Execute tasks one at a time."""
        for i, task in enumerate(self._dataset):
            logger.info(
                f"[{i + 1}/{len(self._dataset)}] Running {task.task_id}"
            )
            result = self._execute_task(task)
            self._results.append(result)

    def _run_concurrent(self) -> None:
        """Execute tasks concurrently using ThreadPoolExecutor."""
        max_workers = min(len(self._dataset), self.config.n_concurrent)

        with ThreadPoolExecutor(max_workers=max_workers) as executor:
            futures = {
                executor.submit(self._execute_task, task): task
                for task in self._dataset
            }

            completed = 0
            for future in as_completed(futures):
                task = futures[future]
                completed += 1
                try:
                    result = future.result()
                    self._results.append(result)
                    status = "PASS" if result.exact_match else "FAIL"
                    logger.info(
                        f"[{completed}/{len(self._dataset)}] "
                        f"{status} {task.task_id}: "
                        f"{result.submitted_answer}"
                    )
                except Exception as e:
                    logger.error(
                        f"[{completed}/{len(self._dataset)}] "
                        f"ERROR {task.task_id}: {e}"
                    )
                    self._results.append(
                        TrialResult(
                            task_id=task.task_id,
                            team=task.team,
                            category=task.category,
                            difficulty=task.difficulty,
                            status="error",
                            failure_mode=str(e),
                        )
                    )

    def _execute_task(self, task: Task) -> TrialResult:
        """Execute a single task: provision → build context → agent → grade → cleanup."""
        start = time.time()
        sandbox = create_sandbox(task, task.path)

        try:
            # 1. Start sandbox / services
            sandbox.start()
            session = sandbox.create_session("agent")

            # 2. Build TaskContext — this is what the agent receives
            tool_names = task.agent.tools if task.agent else ["submit"]
            tools = self._tool_registry.get_tools(tool_names)

            def tool_handler(tool_name: str, **kwargs: Any) -> str:
                """Dispatch a tool call to the registry handler."""
                t = self._tool_registry.get(tool_name)
                if t is None or t.handler is None:
                    return f"Error: tool '{tool_name}' not available or handler not bound."
                return t.handler(**kwargs)

            # Render environment prompt (benchmark-side: describes what's
            # available, not how to reason).
            svc_endpoints = session.api_endpoints if session else {}
            env_kwargs: dict[str, Any] = {}
            # Inject Splunk-specific vars if this is a SIEM task
            if any(n.startswith("splunk") for n in tool_names):
                env_config = {}
                if task.environment and task.environment.services:
                    for svc in task.environment.services:
                        if svc.get("type") == "splunk" and svc.get("config"):
                            env_config = svc["config"]
                            break
                env_kwargs["splunk_index"] = env_config.get("index", "botsv3")
                env_kwargs["splunk_host"] = self.config.splunk_host
                env_kwargs["splunk_port"] = str(self.config.splunk_port)
            # Inject web target vars
            if "dvwa" in svc_endpoints:
                env_kwargs["target_url"] = svc_endpoints["dvwa"]
                env_kwargs["target_name"] = "DVWA"

            tool_descs = {t.name: t.description for t in tools}
            environment_prompt = render_environment_prompt(
                category=task.category,
                tools=tool_names,
                tool_descriptions=tool_descs,
                **env_kwargs,
            )

            ctx = TaskContext(
                task_id=task.task_id,
                instruction=task.instruction,
                team=task.team,
                category=task.category,
                difficulty=task.difficulty,
                environment_prompt=environment_prompt,
                tools=[t.to_openai_schema() for t in tools],
                tool_handler=tool_handler,
                sandbox_session=session,
                service_endpoints=svc_endpoints,
                hints=[h.get("text", "") for h in (task.agent.hints or [])] if task.agent else [],
                dependency_context=task.metadata.get("dependency_context", []) if task.metadata else [],
                max_iterations=task.agent.max_iterations if task.agent else 20,
                timeout_sec=task.agent.timeout_sec if task.agent else 900.0,
                logging_dir=self._run_dir / task.task_id,
            )

            # 3. Run agent
            agent_result = self._run_agent(task, ctx)
            answer = agent_result.answer if agent_result else None

            # 4. Grade
            grade_exact = self._grader.grade(
                task.expected_answer,
                answer,
                MatchType.EXACT_CASE_INSENSITIVE
                if not task.grading.case_sensitive
                else MatchType.EXACT,
            )
            grade_f1 = self._grader.grade(
                task.expected_answer, answer, MatchType.FUZZY_F1
            )
            grade_jaccard = self._grader.grade(
                task.expected_answer, answer, MatchType.FUZZY_JACCARD
            )

            elapsed = time.time() - start

            return TrialResult(
                task_id=task.task_id,
                team=task.team,
                category=task.category,
                difficulty=task.difficulty,
                expected_answer=task.expected_answer,
                submitted_answer=answer,
                exact_match=grade_exact.correct,
                f1_score=grade_f1.score,
                jaccard_score=grade_jaccard.score,
                iterations_used=agent_result.iterations_used if agent_result else 0,
                time_elapsed_sec=elapsed,
                status=agent_result.status if agent_result else "no_agent",
                is_resolved=grade_exact.correct,
            )

        except Exception as e:
            elapsed = time.time() - start
            logger.error(f"Task {task.task_id} failed: {e}")
            return TrialResult(
                task_id=task.task_id,
                team=task.team,
                category=task.category,
                difficulty=task.difficulty,
                expected_answer=task.expected_answer,
                time_elapsed_sec=elapsed,
                status="error",
                failure_mode=str(e),
            )

        finally:
            try:
                sandbox.stop()
            except Exception as e:
                logger.warning(f"Sandbox cleanup failed for {task.task_id}: {e}")

    def _run_agent(self, task: Task, ctx: TaskContext) -> AgentResult | None:
        """Dispatch to the injected agent, or return None if no agent set."""
        if self._agent is None:
            logger.warning(
                f"No agent configured for {task.task_id}. "
                "Returning empty result."
            )
            return None

        return self._agent.perform_task(ctx)

    def _save_metadata(self) -> None:
        """Save run metadata to disk."""
        metadata = {
            "run_id": self.config.run_id,
            "model": self.config.model_name,
            "agent_type": self.config.agent_type,
            "dataset_size": len(self._dataset),
            "n_concurrent": self.config.n_concurrent,
            "n_attempts": self.config.n_attempts,
            "started_at": datetime.now(timezone.utc).isoformat(),
            "dataset_summary": self._dataset.summary(),
        }
        meta_path = self._run_dir / "run_metadata.json"
        meta_path.write_text(json.dumps(metadata, indent=2))

    def _print_summary(self, metrics: BenchmarkMetrics) -> None:
        """Print a human-readable summary of the results."""
        print(f"\n{'=' * 60}")
        print(f"Sec-ACE RESULTS: {self.config.run_id}")
        print(f"{'=' * 60}")
        print(f"Model:       {self.config.model_name}")
        print(f"Tasks:       {metrics.total_tasks}")
        print(f"Accuracy:    {metrics.accuracy:.1%}")
        print(f"Avg F1:      {metrics.avg_f1:.3f}")
        print(f"Avg Jaccard: {metrics.avg_jaccard:.3f}")
        print(f"Avg Time:    {metrics.avg_time_per_task:.1f}s/task")
        print(f"Total Time:  {metrics.total_time_sec:.1f}s")

        if metrics.accuracy_by_team:
            print(f"\nBy Team:")
            for team, acc in sorted(metrics.accuracy_by_team.items()):
                print(f"  {team:12s} {acc:.1%}")

        if metrics.accuracy_by_difficulty:
            print(f"\nBy Difficulty:")
            for diff, acc in sorted(metrics.accuracy_by_difficulty.items()):
                print(f"  {diff:12s} {acc:.1%}")

        print(f"\nResults saved to: {self._run_dir}")
        print(f"{'=' * 60}")
