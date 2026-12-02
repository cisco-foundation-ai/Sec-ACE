#!/usr/bin/env python3

# Copyright 2026 Cisco Systems, Inc. and its affiliates
#
# SPDX-License-Identifier: Apache-2.0

"""
Batch evaluation runner for multiple models and datasets.

Runs evaluations, computes aggregate scores, and generates analysis plots.

Usage:
    # Specific models
    python eval_batch.py --models gpt-4o gpt-4o-mini

    # Specific datasets
    python eval_batch.py --datasets botsv3 okta

    # First N tasks per dataset (for testing)
    python eval_batch.py -n 5

Models are configured in agent/models.yaml. See that file for available models.
"""

import asyncio
import json
import os
import sys
import argparse
from pathlib import Path
from datetime import datetime

# ANSI color codes
class Colors:
    HEADER = '\033[95m'      # Magenta
    BLUE = '\033[94m'
    CYAN = '\033[96m'
    GREEN = '\033[92m'
    YELLOW = '\033[93m'
    RED = '\033[91m'
    BOLD = '\033[1m'
    UNDERLINE = '\033[4m'
    END = '\033[0m'

# Load .env
env_path = Path(__file__).parent / ".env"
if env_path.exists():
    with open(env_path) as f:
        for line in f:
            line = line.strip()
            if line and not line.startswith("#") and "=" in line:
                key, value = line.split("=", 1)
                os.environ.setdefault(key.strip(), value.strip())


DATASETS = ["botsv1", "botsv2", "botsv3", "okta", "corelight", "dragos"]

# Difficulty weights for scoring
DIFFICULTY_POINTS = {"easy": 10, "medium": 20, "hard": 30}


# =============================================================================
# Experiment Runner (Pooled across datasets)
# =============================================================================

async def run_pooled_eval(
    model_name: str,
    datasets: list,
    n_tasks: int | None,
    output_dir: Path,
    parallel: int,
    max_iter: int,
    verbose: bool,
    use_hints: bool = False,
) -> list:
    """Run evaluation for one model on multiple datasets, pooled together for efficiency."""
    from agent import run_batch
    from agent.model_config import get_model
    from evaluation import Grader
    from evaluation.grader import MatchType
    import threading

    # Get model config
    model_cfg = get_model(model_name)

    # Splunk config
    splunk_host = os.getenv("SPLUNK_HOST", "localhost")
    splunk_port = int(os.getenv("SPLUNK_PORT", "8089"))
    splunk_user = os.getenv("SPLUNK_USER", "admin")
    splunk_pass = os.getenv("SPLUNK_PASSWORD", "socbench123")

    def get_hints(t):
        if not use_hints:
            return None
        hints = t.get("hints", [])
        if hints:
            return [h.get("text", h) if isinstance(h, dict) else h for h in hints]
        return None

    # Load all tasks from all datasets
    all_questions = []
    dataset_tasks = {}  # dataset -> list of tasks (for grading)
    dataset_counts = {}  # dataset -> total count

    for dataset in datasets:
        task_file = Path(f"bots_data/{dataset}.jsonl")
        if not task_file.exists():
            print(f"{Colors.YELLOW}Warning: {task_file} not found, skipping{Colors.END}")
            continue

        tasks = []
        with open(task_file) as f:
            for line in f:
                if line.strip():
                    tasks.append(json.loads(line))

        # Limit to n_tasks if specified
        if n_tasks:
            tasks = tasks[:min(n_tasks, len(tasks))]

        if not tasks:
            continue

        dataset_tasks[dataset] = tasks
        dataset_counts[dataset] = len(tasks)

        # Get splunk index from first task
        splunk_index = tasks[0].get("env", {}).get("index", dataset)

        # Prepare questions with dataset tag
        for t in tasks:
            all_questions.append({
                "task_id": t["task_id"],
                "question": t["question"],
                "hints": get_hints(t),
                "scenario_text": t.get("scenario_text"),
                "dependency_context": t.get("dependency_context"),
                "answer_format": t.get("answer_format"),
                "expected_answer": t.get("expected_answer"),
                "case_sensitive": t.get("grading", {}).get("case_sensitive", False),
                "dataset": dataset,
                "splunk_index": splunk_index,
                # Store original task for grading
                "_task": t,
            })

    if not all_questions:
        return []

    # Print dataset summary
    print(f"\n{Colors.BOLD}{Colors.CYAN}▶ Running {model_name} on {len(datasets)} datasets ({len(all_questions)} total questions)...{Colors.END}")
    for ds in datasets:
        if ds in dataset_counts:
            print(f"    • {ds}: {dataset_counts[ds]} questions")
    print(f"{Colors.BOLD}{Colors.CYAN}{'─' * 60}{Colors.END}", flush=True)

    start = datetime.now()

    # Track per-dataset completion
    dataset_completed = {ds: [] for ds in dataset_tasks}  # dataset -> list of (question, result)
    dataset_started = {ds: False for ds in dataset_tasks}
    grader = Grader()
    lock = threading.Lock()

    def on_task_complete(q: dict, result):
        """Called when each task completes - track per-dataset progress."""
        dataset = q.get("dataset")
        if not dataset:
            return

        with lock:
            # Mark dataset as started on first completion
            if not dataset_started[dataset]:
                dataset_started[dataset] = True
                print(f"\n{Colors.BOLD}{Colors.GREEN}    >>> Dataset '{dataset}' started ({dataset_counts[dataset]} questions) <<<{Colors.END}", flush=True)

            dataset_completed[dataset].append((q, result))

            # Check if dataset is complete
            if len(dataset_completed[dataset]) == dataset_counts[dataset]:
                # Calculate and print dataset summary
                correct = sum(1 for q, r in dataset_completed[dataset] if r.correct is True)
                n = dataset_counts[dataset]
                acc = correct / n if n else 0

                # Color-coded accuracy
                if acc >= 0.6:
                    color = Colors.GREEN
                elif acc >= 0.4:
                    color = Colors.YELLOW
                else:
                    color = Colors.RED

                print(f"{Colors.BOLD}{Colors.GREEN}    <<< Dataset '{dataset}' complete: {color}{acc:.1%}{Colors.GREEN} ({correct}/{n}) >>>{Colors.END}\n", flush=True)

    # Create trajectory dir
    traj_dir = output_dir / "trajectories" / model_name.replace('/', '_')

    # Run all questions in parallel
    results = await run_batch(
        questions=all_questions,
        model=model_cfg.get_model_name(),
        api_base=model_cfg.api_base,
        api_key=model_cfg.get_api_key(),
        max_concurrent=parallel,
        splunk_host=splunk_host,
        splunk_port=splunk_port,
        splunk_user=splunk_user,
        splunk_password=splunk_pass,
        splunk_index="*",  # Will be overridden per-question if needed
        max_iterations=max_iter,
        verbose=verbose,
        output_dir=str(traj_dir),
        on_task_complete=on_task_complete,
    )

    elapsed = (datetime.now() - start).total_seconds()

    # Grade and build results per dataset
    all_results = []
    question_results = dict(zip([q["task_id"] for q in all_questions], results))

    for dataset in datasets:
        if dataset not in dataset_tasks:
            continue

        tasks = dataset_tasks[dataset]
        correct = 0
        lenient_correct = 0
        weighted_score = 0
        weighted_max = 0
        records = []

        for task in tasks:
            task_id = task["task_id"]
            result = question_results.get(task_id)
            if not result:
                continue

            expected = task.get("expected_answer")
            grading_cfg = task.get("grading", {})
            case_sensitive = grading_cfg.get("case_sensitive", False)
            tolerance = grading_cfg.get("tolerance")
            difficulty = task.get("difficulty", "medium")
            points = DIFFICULTY_POINTS.get(difficulty, 20)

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
                weighted_score += points
            if is_lenient:
                lenient_correct += 1

            weighted_max += points

            records.append({
                "task_id": result.task_id,
                "expected": expected,
                "answer": result.answer,
                "correct": is_correct,
                "lenient": is_lenient,
                "difficulty": difficulty,
                "points": points,
                "iterations": result.iterations_used,
                "tool_usage": result.tool_usage,
            })

        # Save detailed results per dataset
        output_file = output_dir / f"{model_name.replace('/', '_')}_{dataset}.jsonl"
        with open(output_file, "w") as f:
            for r in records:
                f.write(json.dumps(r) + "\n")

        n = len(tasks)
        accuracy = correct / n if n else 0
        lenient_acc = lenient_correct / n if n else 0
        weighted_pct = weighted_score / weighted_max if weighted_max else 0

        all_results.append({
            "model": model_name,
            "dataset": dataset,
            "accuracy": accuracy,
            "correct": correct,
            "lenient_correct": lenient_correct,
            "lenient_accuracy": round(lenient_acc, 3),
            "n_tasks": n,
            "weighted_score": weighted_score,
            "weighted_max": weighted_max,
            "weighted_pct": round(weighted_pct, 3),
            "elapsed": elapsed,
            "output_file": str(output_file),
        })

    return all_results


async def run_experiment(args):
    """Run full experiment."""
    from agent.model_config import get_defaults

    # Get defaults from config
    defaults = get_defaults()
    parallel = args.parallel or defaults.get("parallel", 32)
    max_iter = args.max_iter or defaults.get("max_iterations", 20)

    # Models must be specified
    if not args.models:
        print("Error: --models is required")
        print("Example: python eval_batch.py --models gpt-4o gemini-3-pro-preview")
        return 1

    models = args.models
    datasets = args.datasets if args.datasets else DATASETS

    print(f"\n{'='*60}")
    print("SEC-ACE EXPERIMENT")
    print(f"{'='*60}")
    print(f"Models:   {models}")
    print(f"Datasets: {datasets}")
    print(f"Tasks:    {args.n or 'all'} per dataset")
    print(f"Parallel: {parallel}")
    print(f"Max iter: {max_iter}")
    print(f"Hints:    {'Yes' if args.hints else 'No'}")
    print(f"Agent:    {args.agent_name}")
    print(f"{'='*60}\n")

    # Output directory: use provided path directly if it looks like a run folder,
    # otherwise create [agent_name]_[timestamp] subfolder
    output_path = Path(args.output)
    if output_path.name.startswith(args.agent_name + "_"):
        # Path already looks like a run folder (e.g., react_agent_20240204_123456)
        output_dir = output_path
    else:
        # Create timestamped subfolder
        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        folder_name = f"{args.agent_name}_{timestamp}"
        output_dir = output_path / folder_name
    output_dir.mkdir(parents=True, exist_ok=True)
    print(f"Output:   {output_dir}")

    # Run evaluations - pooled across datasets for efficiency
    all_results = []

    for model_name in models:
        # Use per-model parallel setting if configured, else global default
        from agent.model_config import get_model_parallel
        model_parallel = get_model_parallel(model_name) or parallel

        # Run all datasets for this model in one pooled batch
        model_results = await run_pooled_eval(
            model_name=model_name,
            datasets=datasets,
            n_tasks=args.n,
            output_dir=output_dir,
            parallel=model_parallel,
            max_iter=max_iter,
            verbose=args.verbose,
            use_hints=args.hints,
        )
        all_results.extend(model_results)

        # Print model summary
        print(f"\n{Colors.BOLD}{Colors.CYAN}{'─' * 60}{Colors.END}")
        print(f"{Colors.BOLD}Model {model_name} Summary:{Colors.END}")
        for result in model_results:
            acc = result['accuracy']
            if acc >= 0.6:
                color = Colors.GREEN
            elif acc >= 0.4:
                color = Colors.YELLOW
            else:
                color = Colors.RED
            lenient_acc = result.get('lenient_accuracy', acc)
            print(f"    ✓ {result['dataset']}: {color}{acc:.1%}{Colors.END} ({result['correct']}/{result['n_tasks']}) lenient={lenient_acc:.1%} ({result.get('lenient_correct', result['correct'])}/{result['n_tasks']}) weighted={result['weighted_score']}/{result['weighted_max']}")
        print(f"{Colors.BOLD}{Colors.CYAN}{'─' * 60}{Colors.END}\n", flush=True)

    # Build summary data
    model_names = list(dict.fromkeys(r["model"] for r in all_results))
    dataset_names = list(dict.fromkeys(r["dataset"] for r in all_results))

    # Compute totals for each model
    model_totals = {}
    for model in model_names:
        model_results = [r for r in all_results if r["model"] == model]
        total_correct = sum(r["correct"] for r in model_results)
        total_lenient = sum(r["lenient_correct"] for r in model_results)
        total_tasks = sum(r["n_tasks"] for r in model_results)
        total_weighted = sum(r["weighted_score"] for r in model_results)
        total_max = sum(r["weighted_max"] for r in model_results)
        model_totals[model] = {
            "correct": total_correct,
            "lenient_correct": total_lenient,
            "n_tasks": total_tasks,
            "accuracy": total_correct / total_tasks if total_tasks else 0,
            "lenient_accuracy": total_lenient / total_tasks if total_tasks else 0,
            "weighted_score": total_weighted,
            "weighted_max": total_max,
            "weighted_pct": total_weighted / total_max if total_max else 0,
        }

    # Save summary JSON (includes metadata and totals for leaderboard)
    summary_data = {
        "metadata": {
            "run_id": output_dir.name,
            "timestamp": datetime.now().isoformat(),
            "agent": args.agent_name,
            "models": model_names,
            "datasets": dataset_names,
            "config": {
                "max_iterations": max_iter,
                "parallel": parallel,
                "hints": args.hints,
                "tasks_per_dataset": args.n or "all",
            },
            "total_tasks": sum(r["n_tasks"] for r in all_results),
            "total_weighted_max": sum(r["weighted_max"] for r in all_results),
        },
        "totals": model_totals,
        "results": all_results,
    }
    summary_file = output_dir / "summary.json"
    with open(summary_file, "w") as f:
        json.dump(summary_data, f, indent=2)

    # Generate summary text (for both console and file)
    summary_lines = []
    summary_lines.append("=" * 80)
    summary_lines.append("RESULTS SUMMARY")
    summary_lines.append("=" * 80)

    # Table 1: Strict Accuracy by Dataset
    summary_lines.append("\nStrict Accuracy (exact + numeric match):")
    col_w = 14
    header = f"{'Model':<25} | " + " | ".join(f"{d:>{col_w}}" for d in dataset_names) + f" | {'TOTAL':>{col_w}}"
    summary_lines.append(header)
    summary_lines.append("-" * len(header))

    for model in model_names:
        row = f"{model:<25} | "
        for dataset in dataset_names:
            r = next((x for x in all_results if x["model"] == model and x["dataset"] == dataset), None)
            if r:
                cell = f"{r['accuracy']:.1%} ({r['correct']}/{r['n_tasks']})"
                row += f"{cell:>{col_w}} | "
            else:
                row += f"{'N/A':>{col_w}} | "
        t = model_totals[model]
        total_cell = f"{t['accuracy']:.1%} ({t['correct']}/{t['n_tasks']})"
        row += f"{total_cell:>{col_w}}"
        summary_lines.append(row)

    # Table 2: Lenient Accuracy by Dataset
    summary_lines.append("\nLenient Accuracy (strict + contains match):")
    header = f"{'Model':<25} | " + " | ".join(f"{d:>{col_w}}" for d in dataset_names) + f" | {'TOTAL':>{col_w}}"
    summary_lines.append(header)
    summary_lines.append("-" * len(header))

    for model in model_names:
        row = f"{model:<25} | "
        for dataset in dataset_names:
            r = next((x for x in all_results if x["model"] == model and x["dataset"] == dataset), None)
            if r:
                cell = f"{r['lenient_accuracy']:.1%} ({r['lenient_correct']}/{r['n_tasks']})"
                row += f"{cell:>{col_w}} | "
            else:
                row += f"{'N/A':>{col_w}} | "
        t = model_totals[model]
        total_cell = f"{t['lenient_accuracy']:.1%} ({t['lenient_correct']}/{t['n_tasks']})"
        row += f"{total_cell:>{col_w}}"
        summary_lines.append(row)

    # Table 3: Weighted Score by Dataset
    summary_lines.append("\nWeighted Score by Dataset:")
    header = f"{'Model':<25} | " + " | ".join(f"{d:>{col_w}}" for d in dataset_names) + f" | {'TOTAL':>{col_w}}"
    summary_lines.append(header)
    summary_lines.append("-" * len(header))

    for model in model_names:
        row = f"{model:<25} | "
        for dataset in dataset_names:
            r = next((x for x in all_results if x["model"] == model and x["dataset"] == dataset), None)
            if r:
                cell = f"{r['weighted_score']}/{r['weighted_max']}"
                row += f"{cell:>{col_w}} | "
            else:
                row += f"{'N/A':>{col_w}} | "
        t = model_totals[model]
        total_cell = f"{t['weighted_score']}/{t['weighted_max']}"
        row += f"{total_cell:>{col_w}}"
        summary_lines.append(row)

    summary_lines.append("")

    # Save summary text file
    summary_txt = output_dir / "summary.txt"
    with open(summary_txt, "w") as f:
        f.write("\n".join(summary_lines))

    # Print to console
    for line in summary_lines:
        if line.startswith("=") or line.startswith("RESULTS") or line.startswith("\nStrict") or line.startswith("\nLenient") or line.startswith("\nWeighted"):
            print(f"{Colors.BOLD}{line}{Colors.END}")
        else:
            print(line)

    print(f"\nResults saved to: {output_dir}")

    # Generate plots if matplotlib available
    try:
        generate_plots(all_results, output_dir)
        print(f"Plots saved to: {output_dir}")
    except ImportError:
        print("(Install matplotlib for plots: pip install matplotlib)")

    return 0


def generate_plots(results: list, output_dir: Path):
    """Generate analysis plots with elegant Morandi color palette."""
    import matplotlib.pyplot as plt
    import matplotlib.colors as mcolors
    import numpy as np
    import seaborn as sns

    # Morandi color palette - soft, muted, elegant
    MORANDI_COLORS = [
        '#A89F91',  # Warm gray
        '#C4B7A6',  # Beige
        '#B5C4B1',  # Sage green
        '#9EB3C2',  # Dusty blue
        '#C9A9A6',  # Dusty rose
        '#D4C5B9',  # Sand
        '#8FA3A6',  # Teal gray
        '#C2B59B',  # Olive beige
    ]

    # Set elegant style
    sns.set_theme(style="whitegrid", font_scale=1.1)
    plt.rcParams['font.family'] = 'sans-serif'
    plt.rcParams['axes.spines.top'] = False
    plt.rcParams['axes.spines.right'] = False

    # Build accuracy matrix
    model_names = list(dict.fromkeys(r["model"] for r in results))
    dataset_names = list(dict.fromkeys(r["dataset"] for r in results))

    matrix = np.zeros((len(model_names), len(dataset_names)))
    for i, model in enumerate(model_names):
        for j, dataset in enumerate(dataset_names):
            r = next((x for x in results if x["model"] == model and x["dataset"] == dataset), None)
            matrix[i, j] = r["accuracy"] * 100 if r else 0

    # Create custom Morandi-style colormap for heatmap (soft green to soft rose)
    morandi_cmap = mcolors.LinearSegmentedColormap.from_list(
        'morandi', ['#C9A9A6', '#D4C5B9', '#B5C4B1']  # Rose -> Sand -> Sage
    )

    # 1. Heatmap with Morandi colors
    fig, ax = plt.subplots(figsize=(12, 6))
    sns.heatmap(
        matrix,
        annot=True,
        fmt='.0f',
        cmap=morandi_cmap,
        xticklabels=dataset_names,
        yticklabels=model_names,
        cbar_kws={'label': 'Accuracy (%)'},
        linewidths=0.5,
        linecolor='white',
        annot_kws={'size': 11, 'weight': 'medium'},
        ax=ax
    )
    ax.set_title('Sec-ACE: Model Accuracy by Dataset', fontsize=14, fontweight='bold', pad=20)
    ax.set_xlabel('Dataset', fontsize=11)
    ax.set_ylabel('Model', fontsize=11)
    plt.xticks(rotation=45, ha='right')
    plt.tight_layout()
    plt.savefig(output_dir / "heatmap.png", dpi=150, facecolor='white', edgecolor='none')
    plt.close()

    # 2. Horizontal bar chart - Average accuracy per model
    fig, ax = plt.subplots(figsize=(10, 6))
    avgs = matrix.mean(axis=1)
    sorted_indices = np.argsort(avgs)  # Sort by accuracy
    sorted_models = [model_names[i] for i in sorted_indices]
    sorted_avgs = avgs[sorted_indices]

    colors = [MORANDI_COLORS[i % len(MORANDI_COLORS)] for i in range(len(sorted_models))]
    bars = ax.barh(sorted_models, sorted_avgs, color=colors, edgecolor='white', linewidth=0.5)

    ax.set_xlabel('Average Accuracy (%)', fontsize=11)
    ax.set_title('Sec-ACE: Model Comparison', fontsize=14, fontweight='bold', pad=20)
    ax.set_xlim(0, 100)

    # Add value labels
    for bar, avg in zip(bars, sorted_avgs):
        ax.text(avg + 1.5, bar.get_y() + bar.get_height()/2, f'{avg:.1f}%',
                va='center', fontsize=10, fontweight='medium')

    ax.xaxis.grid(True, linestyle='--', alpha=0.3)
    ax.yaxis.grid(False)
    plt.tight_layout()
    plt.savefig(output_dir / "model_comparison.png", dpi=150, facecolor='white', edgecolor='none')
    plt.close()

    # 3. Grouped bar chart - Accuracy by dataset
    fig, ax = plt.subplots(figsize=(14, 7))
    x = np.arange(len(dataset_names))
    width = 0.8 / len(model_names)

    for i, model in enumerate(model_names):
        offset = (i - len(model_names)/2 + 0.5) * width
        values = matrix[i, :]
        bars = ax.bar(x + offset, values, width, label=model,
                     color=MORANDI_COLORS[i % len(MORANDI_COLORS)],
                     edgecolor='white', linewidth=0.5)

    ax.set_xlabel('Dataset', fontsize=11)
    ax.set_ylabel('Accuracy (%)', fontsize=11)
    ax.set_title('Sec-ACE: Accuracy Breakdown by Dataset', fontsize=14, fontweight='bold', pad=20)
    ax.set_xticks(x)
    ax.set_xticklabels(dataset_names)
    ax.set_ylim(0, 100)
    ax.legend(loc='upper right', framealpha=0.9)
    ax.yaxis.grid(True, linestyle='--', alpha=0.3)
    ax.xaxis.grid(False)

    plt.tight_layout()
    plt.savefig(output_dir / "accuracy_by_dataset.png", dpi=150, facecolor='white', edgecolor='none')
    plt.close()

    # 4. Weighted score comparison
    fig, ax = plt.subplots(figsize=(10, 6))
    weighted_scores = []
    weighted_max = []
    for model in model_names:
        model_results = [r for r in results if r["model"] == model]
        weighted_scores.append(sum(r["weighted_score"] for r in model_results))
        weighted_max.append(sum(r["weighted_max"] for r in model_results))

    sorted_indices = np.argsort(weighted_scores)
    sorted_models = [model_names[i] for i in sorted_indices]
    sorted_scores = [weighted_scores[i] for i in sorted_indices]
    sorted_max = [weighted_max[i] for i in sorted_indices]

    colors = [MORANDI_COLORS[i % len(MORANDI_COLORS)] for i in range(len(sorted_models))]
    bars = ax.barh(sorted_models, sorted_scores, color=colors, edgecolor='white', linewidth=0.5)

    ax.set_xlabel('Weighted Score', fontsize=11)
    ax.set_title('Sec-ACE: Weighted Score Comparison', fontsize=14, fontweight='bold', pad=20)
    ax.set_xlim(0, max(sorted_max) * 1.1)

    # Add value labels with fraction
    for bar, score, max_score in zip(bars, sorted_scores, sorted_max):
        ax.text(score + 50, bar.get_y() + bar.get_height()/2,
                f'{score}/{max_score}', va='center', fontsize=10, fontweight='medium')

    ax.xaxis.grid(True, linestyle='--', alpha=0.3)
    ax.yaxis.grid(False)
    plt.tight_layout()
    plt.savefig(output_dir / "weighted_scores.png", dpi=150, facecolor='white', edgecolor='none')
    plt.close()

    # Reset style
    plt.rcParams.update(plt.rcParamsDefault)


def main():
    parser = argparse.ArgumentParser(description="Run Sec-ACE experiments")

    parser.add_argument("--models", nargs="+", required=True, help="Models to evaluate (see agent/models.yaml)")
    parser.add_argument("--datasets", nargs="+", help="Datasets to evaluate (default: all)")
    parser.add_argument("-n", type=int, help="Tasks per dataset (for testing)")
    parser.add_argument("--parallel", "-p", type=int, help="Concurrent tasks (default: from config)")
    parser.add_argument("--max-iter", type=int, help="Max iterations (default: from config)")
    parser.add_argument("--hints", action="store_true", help="Provide hints to the model")
    parser.add_argument("--output", "-o", default="results")
    parser.add_argument("--verbose", "-v", action="store_true")
    parser.add_argument("--agent-name", default="react_agent", help="Agent name for result folder")

    args = parser.parse_args()
    return asyncio.run(run_experiment(args))


if __name__ == "__main__":
    sys.exit(main())
