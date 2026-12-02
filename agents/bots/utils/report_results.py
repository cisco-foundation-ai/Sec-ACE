#!/usr/bin/env python3

# Copyright 2026 Cisco Systems, Inc. and its affiliates
#
# SPDX-License-Identifier: Apache-2.0

"""
Generate a summary report of evaluation results.

Usage:
    python report_results.py results/react_agent_20240101_120000/
    python report_results.py results/react_agent_20240101_120000/ --format markdown
    python report_results.py results/react_agent_20240101_120000/ --format csv
"""

import argparse
import json
import sys
from pathlib import Path
from collections import defaultdict


def load_results(results_dir: Path) -> dict:
    """Load all result files from a results directory."""
    results = {}

    # Load individual result files
    for jsonl_file in results_dir.glob("*.jsonl"):
        if jsonl_file.name == "summary.json":
            continue

        model_dataset = jsonl_file.stem  # e.g., "gpt-4o_botsv3"
        tasks = []
        with open(jsonl_file) as f:
            for line in f:
                if line.strip():
                    tasks.append(json.loads(line))
        results[model_dataset] = tasks

    # Load summary if exists
    summary_file = results_dir / "summary.json"
    if summary_file.exists():
        with open(summary_file) as f:
            summary = json.load(f)
    else:
        summary = None

    return results, summary


def compute_stats(tasks: list) -> dict:
    """Compute statistics for a list of task results."""
    if not tasks:
        return {}

    correct = sum(1 for t in tasks if t.get("correct", False))
    total = len(tasks)

    f1_scores = [t.get("f1_score", 0) for t in tasks]
    jaccard_scores = [t.get("jaccard_score", 0) for t in tasks]

    # Weighted scoring
    points_earned = sum(t.get("points", 0) for t in tasks if t.get("correct", False))
    points_possible = sum(t.get("points", 10) for t in tasks)

    return {
        "correct": correct,
        "total": total,
        "accuracy": correct / total if total > 0 else 0,
        "avg_f1": sum(f1_scores) / len(f1_scores) if f1_scores else 0,
        "avg_jaccard": sum(jaccard_scores) / len(jaccard_scores) if jaccard_scores else 0,
        "points_earned": points_earned,
        "points_possible": points_possible,
        "weighted_pct": points_earned / points_possible if points_possible > 0 else 0,
    }


def print_table(headers: list, rows: list, col_widths: list = None):
    """Print a formatted table."""
    if col_widths is None:
        col_widths = [max(len(str(row[i])) for row in [headers] + rows) + 2
                      for i in range(len(headers))]

    # Header
    header_line = "│".join(str(h).center(w) for h, w in zip(headers, col_widths))
    separator = "┼".join("─" * w for w in col_widths)

    print("┌" + "┬".join("─" * w for w in col_widths) + "┐")
    print("│" + header_line + "│")
    print("├" + separator + "┤")

    # Rows
    for row in rows:
        row_line = "│".join(str(v).center(w) for v, w in zip(row, col_widths))
        print("│" + row_line + "│")

    print("└" + "┴".join("─" * w for w in col_widths) + "┘")


def print_markdown(headers: list, rows: list):
    """Print a markdown table."""
    print("| " + " | ".join(headers) + " |")
    print("| " + " | ".join(["---"] * len(headers)) + " |")
    for row in rows:
        print("| " + " | ".join(str(v) for v in row) + " |")


def print_csv(headers: list, rows: list):
    """Print CSV format."""
    print(",".join(headers))
    for row in rows:
        print(",".join(str(v) for v in row))


def main():
    parser = argparse.ArgumentParser(description="Generate evaluation results report")
    parser.add_argument("results_dir", type=Path, help="Path to results directory")
    parser.add_argument("--format", choices=["table", "markdown", "csv"], default="table",
                        help="Output format (default: table)")
    parser.add_argument("--by-model", action="store_true", help="Group results by model")
    parser.add_argument("--by-dataset", action="store_true", help="Group results by dataset")
    args = parser.parse_args()

    if not args.results_dir.exists():
        print(f"Error: Results directory not found: {args.results_dir}", file=sys.stderr)
        sys.exit(1)

    results, summary = load_results(args.results_dir)

    if not results:
        print("No result files found.", file=sys.stderr)
        sys.exit(1)

    # Parse model and dataset from filenames
    parsed_results = []
    for key, tasks in results.items():
        parts = key.rsplit("_", 1)
        if len(parts) == 2:
            model, dataset = parts
        else:
            model, dataset = key, "unknown"
        stats = compute_stats(tasks)
        parsed_results.append({
            "model": model,
            "dataset": dataset,
            **stats
        })

    # === Per-Model-Dataset Results ===
    print("\n" + "=" * 80)
    print("DETAILED RESULTS (Per Model × Dataset)")
    print("=" * 80 + "\n")

    headers = ["Model", "Dataset", "Correct", "Total", "Accuracy", "Avg F1", "Points"]
    rows = []
    for r in sorted(parsed_results, key=lambda x: (x["model"], x["dataset"])):
        rows.append([
            r["model"],
            r["dataset"],
            r["correct"],
            r["total"],
            f"{r['accuracy']:.1%}",
            f"{r['avg_f1']:.3f}",
            f"{r['points_earned']}/{r['points_possible']}"
        ])

    if args.format == "table":
        print_table(headers, rows)
    elif args.format == "markdown":
        print_markdown(headers, rows)
    else:
        print_csv(headers, rows)

    # === Aggregate by Model ===
    print("\n" + "=" * 80)
    print("AGGREGATE RESULTS (By Model)")
    print("=" * 80 + "\n")

    model_stats = defaultdict(lambda: {"correct": 0, "total": 0, "points": 0, "max_points": 0, "f1_sum": 0, "count": 0})
    for r in parsed_results:
        m = model_stats[r["model"]]
        m["correct"] += r["correct"]
        m["total"] += r["total"]
        m["points"] += r["points_earned"]
        m["max_points"] += r["points_possible"]
        m["f1_sum"] += r["avg_f1"] * r["total"]
        m["count"] += r["total"]

    headers = ["Model", "Correct", "Total", "Accuracy", "Avg F1", "Weighted Score"]
    rows = []
    for model in sorted(model_stats.keys()):
        m = model_stats[model]
        acc = m["correct"] / m["total"] if m["total"] > 0 else 0
        avg_f1 = m["f1_sum"] / m["count"] if m["count"] > 0 else 0
        weighted = m["points"] / m["max_points"] if m["max_points"] > 0 else 0
        rows.append([
            model,
            m["correct"],
            m["total"],
            f"{acc:.1%}",
            f"{avg_f1:.3f}",
            f"{m['points']}/{m['max_points']} ({weighted:.1%})"
        ])

    if args.format == "table":
        print_table(headers, rows)
    elif args.format == "markdown":
        print_markdown(headers, rows)
    else:
        print_csv(headers, rows)

    # === Aggregate by Dataset ===
    print("\n" + "=" * 80)
    print("AGGREGATE RESULTS (By Dataset)")
    print("=" * 80 + "\n")

    dataset_stats = defaultdict(lambda: {"correct": 0, "total": 0, "models": []})
    for r in parsed_results:
        d = dataset_stats[r["dataset"]]
        d["correct"] += r["correct"]
        d["total"] += r["total"]
        d["models"].append(r["model"])

    headers = ["Dataset", "Total Tasks", "Avg Correct", "Models Tested"]
    rows = []
    for dataset in sorted(dataset_stats.keys()):
        d = dataset_stats[dataset]
        n_models = len(set(d["models"]))
        tasks_per_model = d["total"] // n_models if n_models > 0 else 0
        avg_correct = d["correct"] / n_models if n_models > 0 else 0
        rows.append([
            dataset,
            tasks_per_model,
            f"{avg_correct:.1f}",
            n_models
        ])

    if args.format == "table":
        print_table(headers, rows)
    elif args.format == "markdown":
        print_markdown(headers, rows)
    else:
        print_csv(headers, rows)

    # === Summary ===
    print("\n" + "=" * 80)
    print("SUMMARY")
    print("=" * 80)

    total_correct = sum(r["correct"] for r in parsed_results)
    total_tasks = sum(r["total"] for r in parsed_results)
    total_points = sum(r["points_earned"] for r in parsed_results)
    total_max_points = sum(r["points_possible"] for r in parsed_results)

    print(f"\nTotal experiments: {len(parsed_results)}")
    print(f"Models evaluated: {len(model_stats)}")
    print(f"Datasets tested: {len(dataset_stats)}")
    print(f"\nOverall: {total_correct}/{total_tasks} correct ({total_correct/total_tasks:.1%})")
    print(f"Weighted: {total_points}/{total_max_points} points ({total_points/total_max_points:.1%})")
    print()


if __name__ == "__main__":
    main()
