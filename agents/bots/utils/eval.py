#!/usr/bin/env python3

# Copyright 2026 Cisco Systems, Inc. and its affiliates
#
# SPDX-License-Identifier: Apache-2.0

"""
Run evaluation with async ReAct agent for a SINGLE model.

For multi-model experiments, use eval_batch.py instead.

Usage:
    # Run with default model (gpt-4o-mini)
    python eval.py botsv3

    # Run with specific model
    python eval.py botsv3 --model gpt-4o

    # First N tasks only
    python eval.py botsv3 -n 10

Models are configured in agent/models.yaml. See that file for available models.
Datasets: botsv1, botsv2, botsv3, okta, corelight, dragos, all
"""

import asyncio
import json
import os
import sys
import argparse
from pathlib import Path
from datetime import datetime

# Load .env file
env_path = Path(__file__).parent / ".env"
if env_path.exists():
    with open(env_path) as f:
        for line in f:
            line = line.strip()
            if line and not line.startswith("#") and "=" in line:
                key, value = line.split("=", 1)
                os.environ.setdefault(key.strip(), value.strip())

# Dataset mapping
DATASETS = {
    "botsv1": "bots_data/botsv1.jsonl",
    "botsv2": "bots_data/botsv2.jsonl",
    "botsv3": "bots_data/botsv3.jsonl",
    "okta": "bots_data/okta.jsonl",
    "corelight": "bots_data/corelight.jsonl",
    "dragos": "bots_data/dragos.jsonl",
}


def load_tasks(dataset: str) -> list[dict]:
    """Load tasks from dataset name."""
    if dataset == "all":
        tasks = []
        for path in DATASETS.values():
            tasks.extend(_load_jsonl(path))
        return tasks
    elif dataset in DATASETS:
        return _load_jsonl(DATASETS[dataset])
    else:
        print(f"Unknown dataset: {dataset}")
        print(f"Available: {', '.join(DATASETS.keys())}, all")
        sys.exit(1)


def _load_jsonl(path: str) -> list[dict]:
    tasks = []
    with open(path) as f:
        for line in f:
            if line.strip():
                tasks.append(json.loads(line))
    return tasks


async def run_evaluation(args):
    """Run evaluation."""
    from agent import run_batch
    from agent.model_config import get_model, get_defaults
    from evaluation import Grader
    from evaluation.grader import MatchType

    # Get model config
    model_cfg = get_model(args.model)
    defaults = get_defaults()

    # Use defaults from config if not specified
    parallel = args.parallel or defaults.get("parallel", 32)
    max_iter = args.max_iter or defaults.get("max_iterations", 20)

    # Load tasks
    tasks = load_tasks(args.dataset)
    print(f"Loaded {len(tasks)} tasks from {args.dataset}")

    # Filter
    if args.ids:
        tasks = [t for t in tasks if t["task_id"] in args.ids]
        print(f"Filtered to {len(tasks)} tasks")
    if args.n:
        tasks = tasks[:args.n]
        print(f"Limited to {len(tasks)} tasks")

    if not tasks:
        print("No tasks.")
        return 1

    # Prepare questions with scenario and dependency context
    questions = [{
        "task_id": t["task_id"],
        "question": t["question"],
        "hints": [h.get("text", h) if isinstance(h, dict) else h for h in t.get("hints", [])][:1] or None,
        "scenario_text": t.get("scenario_text"),
        "dependency_context": t.get("dependency_context"),
        "answer_format": t.get("answer_format"),
    } for t in tasks]

    # Splunk config from environment
    splunk_host = os.getenv("SPLUNK_HOST", "localhost")
    splunk_port = int(os.getenv("SPLUNK_PORT", "8089"))
    splunk_user = os.getenv("SPLUNK_USER", "admin")
    splunk_pass = os.getenv("SPLUNK_PASSWORD", "socbench123")

    print(f"\n{'='*60}")
    print(f"Model:    {args.model} ({model_cfg.provider})")
    print(f"Tasks:    {len(tasks)}")
    print(f"Parallel: {parallel}")
    print(f"Max iter: {max_iter}")
    print(f"Splunk:   {splunk_host}:{splunk_port}")
    print(f"{'='*60}\n")

    start = datetime.now()

    # Run
    results = await run_batch(
        questions=questions,
        model=model_cfg.get_model_name(),
        api_base=model_cfg.api_base,
        api_key=model_cfg.get_api_key(),
        max_concurrent=parallel,
        splunk_host=splunk_host,
        splunk_port=splunk_port,
        splunk_user=splunk_user,
        splunk_password=splunk_pass,
        max_iterations=max_iter,
        verbose=args.verbose,
    )

    elapsed = (datetime.now() - start).total_seconds()

    # Grade
    grader = Grader()
    correct = 0

    output_path = Path(args.output)
    output_path.parent.mkdir(parents=True, exist_ok=True)
    if output_path.exists():
        output_path.unlink()

    f1_total = 0
    jaccard_total = 0

    lenient_correct = 0
    for result, task in zip(results, tasks):
        expected = task.get("expected_answer")
        grading_cfg = task.get("grading", {})
        case_sensitive = grading_cfg.get("case_sensitive", False)
        tolerance = grading_cfg.get("tolerance")

        # Strict: exact match (+ numeric tolerance if configured)
        match_type = MatchType.EXACT if case_sensitive else MatchType.EXACT_CASE_INSENSITIVE
        grade_exact = grader.grade(expected, result.answer, match_type)

        is_correct = grade_exact.correct
        if tolerance is not None and not is_correct:
            numeric_grader = Grader(numeric_tolerance=float(tolerance))
            grade_numeric = numeric_grader.grade(expected, result.answer, MatchType.NUMERIC)
            is_correct = grade_numeric.correct

        # Lenient: strict OR bidirectional contains (min 4 chars to avoid false positives)
        is_lenient = is_correct
        if not is_lenient and result.answer and expected:
            exp_lower = str(expected).lower().strip()
            ans_lower = str(result.answer).lower().strip()
            shorter = min(len(exp_lower), len(ans_lower))
            if shorter >= 4:
                is_lenient = exp_lower in ans_lower or ans_lower in exp_lower

        if is_correct:
            correct += 1
        if is_lenient:
            lenient_correct += 1

        record = {
            "task_id": result.task_id,
            "expected": expected,
            "answer": result.answer,
            "correct": is_correct,
            "lenient": is_lenient,
            "iterations": result.iterations_used,
            "status": result.status.value,
            "tool_usage": result.tool_usage,
        }
        with open(output_path, "a") as f:
            f.write(json.dumps(record) + "\n")

        # Save trajectory (txt + jsonl)
        traj_dir = output_path.parent / "trajectories" / args.model.replace("/", "_")
        result.save(traj_dir, expected_answer=expected, correct=is_correct)

        status = "✓" if is_correct else "~" if is_lenient else "✗"
        print(f"  {status} {result.task_id}: {result.answer}")

    # Summary
    n = len(tasks)
    acc = correct / n if n else 0
    lenient_acc = lenient_correct / n if n else 0

    print(f"\n{'='*60}")
    print(f"RESULTS")
    print(f"{'='*60}")
    print(f"Model:            {args.model}")
    print(f"Tasks:            {n}")
    print(f"Strict Accuracy:  {correct}/{n} ({acc:.1%})")
    print(f"Lenient Accuracy: {lenient_correct}/{n} ({lenient_acc:.1%})")
    print(f"Time:         {elapsed:.1f}s ({elapsed/n:.1f}s/task)")
    print(f"Output:       {output_path}")
    print(f"Trajectories: {output_path.parent}/trajectories/")

    return 0


def main():
    parser = argparse.ArgumentParser(description="Run ReAct agent evaluation")

    # Dataset
    parser.add_argument("dataset", help="botsv1/botsv2/botsv3/okta/corelight/dragos/all")
    parser.add_argument("-n", type=int, help="First N tasks only")
    parser.add_argument("--ids", nargs="+", help="Specific task IDs")

    # Model (configured in agent/models.yaml)
    parser.add_argument("--model", "-m", default="gpt-4o-mini", help="Model name (see agent/models.yaml)")

    # Execution (defaults from agent/models.yaml)
    parser.add_argument("--parallel", "-p", type=int, help="Concurrent tasks (default: from config)")
    parser.add_argument("--max-iter", type=int, help="Max iterations (default: from config)")

    # Output
    parser.add_argument("--output", "-o", default="results/eval_results.jsonl")
    parser.add_argument("--verbose", "-v", action="store_true")

    args = parser.parse_args()
    return asyncio.run(run_evaluation(args))


if __name__ == "__main__":
    sys.exit(main())
