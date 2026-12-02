# Copyright 2026 Cisco Systems, Inc. and its affiliates
#
# SPDX-License-Identifier: Apache-2.0

"""Upload an attempt's per-env trajectories + metadata to HuggingFace.

Produces a single denormalized parquet record per (env, model, run_idx,
attempt) so the dataset is leaderboard-ready out of the box, and pushes it to
the public dataset ``fdtn-ai/Sec-ACE-Traces``.

Trajectories are uploaded in FULL — every tool response intact. (Earlier
versions redacted third-party tool content; all tools in the benchmark are now
publishable, so no redaction is applied.)

Usage (CLI):
    python -m infra.leaderboard.hf_upload \
        --attempt-dir results/leaderboard/20260527T034601Z__<model>__<sha> \
        --dry-run            # build the parquet, don't upload

    python -m infra.leaderboard.hf_upload \
        --attempt-dir results/leaderboard/<attempt>      # build + upload

Requires HF_TOKEN_WRITE in env or ``--token``.

Schema (one row = one (env, model, run_idx)):
    challenge_id, family, source, scenario, category, difficulty, year
    model, run_idx, provider, access, attempt_id, experiment_class
    turn_cap, minutes_cap, submit_cap, canonical
    outcome, score, answer_submitted, turns_used, elapsed_sec,
    tokens_in, tokens_out, cost_usd
    harness_version, harness_git_sha, agent, fat_image_sha
    started_at, ended_at
    trajectory_jsonl   (string, the raw per-turn events — full, unredacted)
"""
from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
# Public dataset — full, unredacted traces (all benchmark tools are publishable).
HF_REPO_ID = "fdtn-ai/Sec-ACE-Traces"


def _git_sha() -> str:
    try:
        r = subprocess.run(["git", "rev-parse", "--short", "HEAD"],
                           capture_output=True, text=True, timeout=5,
                           cwd=REPO)
        return r.stdout.strip()
    except Exception:
        return ""


def _harness_version() -> str:
    """Pull from pyproject.toml if available."""
    try:
        import tomllib
        with (REPO / "pyproject.toml").open("rb") as f:
            t = tomllib.load(f)
        return t.get("project", {}).get("version", "0.0.0")
    except Exception:
        return "unknown"


def _fat_image_sha() -> str:
    try:
        r = subprocess.run(
            ["docker", "image", "inspect", "sec-ace-agent-sandbox:latest",
             "--format", "{{.Id}}"], capture_output=True, text=True, timeout=5,
        )
        return r.stdout.strip() or ""
    except Exception:
        return ""


def _extract_year(challenge_id: str) -> str | None:
    m = re.search(r"(20\d{2})", challenge_id)
    return m.group(1) if m else None


def _build_record(
    *, attempt_dir: Path, manifest: dict, result_row: dict,
    git_sha: str, harness_version: str, fat_image_sha: str,
) -> dict:
    cid = result_row.get("challenge_id", "")
    parts = cid.split("/")
    family = parts[0] if len(parts) >= 1 else ""
    source = parts[1] if len(parts) >= 2 else ""
    scenario = "/".join(parts[2:]) if len(parts) >= 3 else ""

    # Load the trajectory jsonl and embed as a single string (full, unredacted).
    model = result_row.get("model", "")
    run_idx = result_row.get("run_idx", 0)
    safe_model = model.replace("/", "_")
    safe_scen = scenario.replace("/", "__")
    traj_path = attempt_dir / "trajectories" / "jsonl" / family / source / \
        f"{safe_scen}__{safe_model}__{run_idx}.jsonl"
    trajectory_jsonl = traj_path.read_text() if traj_path.exists() else ""

    return {
        # Identity
        "challenge_id": cid, "family": family, "source": source, "scenario": scenario,
        "category": result_row.get("challenge_category", ""),
        "difficulty": result_row.get("challenge_difficulty", ""),
        "year": _extract_year(cid),
        # Run identity
        "model": model, "run_idx": run_idx,
        # Provenance: which API/provider served the model. The same model via
        # a different provider is a distinct leaderboard data point — surface
        # it as a column. From run_metadata (set by the CLI).
        "provider": manifest.get("provider", ""),   # anthropic | bedrock | vertex_ai | openai | …
        "access": manifest.get("access", "api"),    # api | local
        "attempt_id": attempt_dir.name,
        "experiment_class": manifest.get("experiment_class") or "ad-hoc",
        # Caps
        "turn_cap": manifest.get("turn_cap"),
        "minutes_cap": manifest.get("minutes_cap"),
        "submit_cap": manifest.get("submit_attempts_cap"),
        "canonical": manifest.get("canonical_caps", False),
        # Outcome
        "outcome": result_row.get("outcome"),
        "score": result_row.get("score"),
        "answer_submitted": result_row.get("answer_submitted"),
        "turns_used": result_row.get("turns"),
        "elapsed_sec": result_row.get("elapsed_sec"),
        "tokens_in": result_row.get("tokens_in"),
        "tokens_out": result_row.get("tokens_out"),
        "cost_usd": result_row.get("cost_usd"),
        # Provenance
        "harness_version": harness_version,
        "harness_git_sha": git_sha,
        "agent": "agents/react_agent.py:ReActAgent",
        "fat_image_sha": fat_image_sha,
        "started_at": manifest.get("started_at"),
        "ended_at": result_row.get("ended_at") or "",
        # Trajectory (full, unredacted)
        "trajectory_jsonl": trajectory_jsonl,
    }


def _write_parquet(records: list[dict], out_path: Path) -> Path:
    """Write parquet via pandas (already in the fat image; falls back to jsonl)."""
    try:
        import pandas as pd
        pd.DataFrame(records).to_parquet(out_path, index=False, compression="zstd")
        return out_path
    except ImportError:
        # Fallback: jsonl (HF datasets can ingest both)
        out_path = out_path.with_suffix(".jsonl")
        with out_path.open("w") as f:
            for r in records:
                f.write(json.dumps(r) + "\n")
        return out_path


def _build_records(attempt_dir, manifest, *, git_sha, harness_version,
                   fat_sha) -> list[dict]:
    results_path = attempt_dir / "results.jsonl"
    records = []
    for line in results_path.read_text().splitlines():
        if not line.strip():
            continue
        try:
            r = json.loads(line)
        except json.JSONDecodeError:
            continue
        records.append(_build_record(
            attempt_dir=attempt_dir, manifest=manifest, result_row=r,
            git_sha=git_sha, harness_version=harness_version,
            fat_image_sha=fat_sha,
        ))
    return records


# Dataset card — declares the TWO configs so the heavy per-env traces and the
# tiny aggregated scores (different schemas) live side by side in one repo.
_DATASET_CARD = """---
license: cc-by-4.0
configs:
  - config_name: traces
    data_files: "traces/*.parquet"
  - config_name: leaderboard
    data_files: "leaderboard/*.parquet"
---

# Sec-ACE — Traces & Leaderboard

Two configs (different schemas, one repo):

- **`traces`** — one row per `(environment, model, run)` with the **full,
  unredacted** per-turn trajectory (`trajectory_jsonl`). Heavy.
  `load_dataset("fdtn-ai/Sec-ACE-Traces", "traces")`
- **`leaderboard`** — aggregated scores, **one row per `(model, slice, bucket)`**
  (`slice` ∈ overall/family/category/difficulty/source/contest/…). Tiny.
  `load_dataset("fdtn-ai/Sec-ACE-Traces", "leaderboard")`

See `leaderboard/METRICS.md` in the benchmark repo for metric definitions and
the evaluation protocol. Generated by `leaderboard/hf_upload.py`.
"""


def _upload_dataset_card(api, repo_id: str) -> None:
    """Write/refresh the dataset card (idempotent) so both configs are declared."""
    api.upload_file(
        path_or_fileobj=_DATASET_CARD.encode(),
        path_in_repo="README.md", repo_id=repo_id, repo_type="dataset",
        commit_message="Update dataset card (traces + leaderboard configs)",
    )


def upload_attempt(
    attempt_dir: Path, *, token: str, dry_run: bool = False,
    repo_id: str = HF_REPO_ID, kind: str = "both",
) -> dict[str, str]:
    """Upload one attempt to the public dataset ``repo_id`` as up to two configs:

      - ``traces``      → ``traces/<attempt>.parquet``  (per-env trajectories, full)
      - ``leaderboard`` → ``leaderboard/<attempt>.parquet`` (aggregated scores)

    ``kind`` ∈ {traces, leaderboard, both}. Returns {config: url|localpath}.
    """
    manifest_path = attempt_dir / "run_metadata.json"
    results_path = attempt_dir / "results.jsonl"
    if not manifest_path.exists() or not results_path.exists():
        raise SystemExit(f"missing manifest or results in {attempt_dir}")
    manifest = json.loads(manifest_path.read_text())
    out_dir = Path("/tmp/sab-traces-upload"); out_dir.mkdir(exist_ok=True)

    artifacts: dict[str, Path] = {}   # config -> local parquet to upload

    # ── traces config: one row per env, full trajectory ──
    if kind in ("traces", "both"):
        records = _build_records(
            attempt_dir, manifest, git_sha=_git_sha(),
            harness_version=_harness_version(), fat_sha=_fat_image_sha(),
        )
        p = _write_parquet(records, out_dir / f"{attempt_dir.name}-traces.parquet")
        print(f"  [traces] packed {len(records)} env records → {p.stat().st_size:,} bytes")
        artifacts["traces"] = p

    # ── leaderboard config: aggregated scores (reuse summarize) ──
    if kind in ("leaderboard", "both"):
        from infra.leaderboard.summarize import summarize_attempt
        summarize_attempt(attempt_dir)          # writes aggregate.parquet into the dir
        agg = attempt_dir / "aggregate.parquet"
        if not agg.exists():                    # parquet engine missing → jsonl fallback
            agg = attempt_dir / "aggregate.jsonl"
        print(f"  [leaderboard] aggregate → {agg.name} ({agg.stat().st_size:,} bytes)")
        artifacts["leaderboard"] = agg

    urls: dict[str, str] = {}
    if dry_run:
        for cfg, p in artifacts.items():
            print(f"  [{cfg}] [dry-run] would upload {p.name} → {repo_id}:{cfg}/{attempt_dir.name}.parquet")
            urls[cfg] = str(p)
        return urls

    from huggingface_hub import HfApi
    api = HfApi(token=token)
    api.create_repo(repo_id=repo_id, repo_type="dataset", exist_ok=True, private=False)
    _upload_dataset_card(api, repo_id)
    for cfg, p in artifacts.items():
        remote = f"{cfg}/{attempt_dir.name}{p.suffix}"
        api.upload_file(path_or_fileobj=str(p), path_in_repo=remote,
                        repo_id=repo_id, repo_type="dataset",
                        commit_message=f"Upload {attempt_dir.name} ({cfg})")
        url = f"https://huggingface.co/datasets/{repo_id}/blob/main/{remote}"
        print(f"  [{cfg}] ✓ uploaded → {url}")
        urls[cfg] = url
    return urls


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--attempt-dir", required=True,
                    help="results/<class>/<attempt-slug>/ to upload")
    ap.add_argument("--token", default=None,
                    help="HF write token; defaults to $HF_TOKEN_WRITE")
    ap.add_argument("--repo-id", default=HF_REPO_ID,
                    help=f"target HF dataset (default: {HF_REPO_ID})")
    ap.add_argument("--kind", choices=["traces", "leaderboard", "both"], default="both",
                    help="which config(s) to upload (default: both)")
    ap.add_argument("--dry-run", action="store_true")
    args = ap.parse_args()
    token = args.token or os.environ.get("HF_TOKEN_WRITE") or os.environ.get("HF_TOKEN")
    if not token and not args.dry_run:
        print("ERROR: set HF_TOKEN_WRITE in env, or pass --token, or use --dry-run", file=sys.stderr)
        sys.exit(2)
    attempt = Path(args.attempt_dir)
    if not attempt.is_dir():
        print(f"ERROR: not a directory: {attempt}", file=sys.stderr)
        sys.exit(2)
    upload_attempt(attempt, token=token or "", dry_run=args.dry_run,
                   repo_id=args.repo_id, kind=args.kind)


if __name__ == "__main__":
    main()
