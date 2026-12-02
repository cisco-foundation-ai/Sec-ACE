#!/usr/bin/env python3

# Copyright 2026 Cisco Systems, Inc. and its affiliates
#
# SPDX-License-Identifier: Apache-2.0

"""User-side builder for the GHSA-SWE-bench *release* environments.

The release ships GHSA as **data + a build script**, never as prebuilt Docker
images (the eval images are internal-only). Each release task directory carries
``meta.json`` describing how to reconstruct its eval image: the upstream repo,
the pinned ``base_commit``, the ``environment_kind`` and a GCS archive holding
the complete, ready-to-build source bundle (``repo/`` + ``Dockerfile`` +
``run.sh`` — the exact context Cisco built from, with the hidden test/gold
patches excluded).

This script materialises that bundle and builds the eval image **locally**. No
image is pulled from or pushed to any registry, so a release user needs nothing
from Cisco's private GHCR namespaces.

Build context resolution, in order:
  1. ``--context-dir DIR``  — a pre-fetched bundle (``DIR/<instance>/{repo,Dockerfile}``).
  2. the task's ``meta.json: gcs_archive`` (or ``--bucket`` override) — downloaded
     via the google-cloud-storage Python client using **ambient** application
     default credentials. Do NOT source a project .env for this; run with
     GOOGLE_APPLICATION_CREDENTIALS / GOOGLE_CLOUD_PROJECT unset so ADC is used.

Output: a local ``prebuilt_images.jsonl`` whose rows carry only ``local_tag``
(e.g. ``ghsa-eval-<instance>``). The eval harness resolves these local tags
directly — it never tries to pull them.

  python environments/ghsa/build_ghsa_release.py \
      --tasks-dir <release>/ghsa-swebench/tasks \
      --out <release>/ghsa-swebench/prebuilt_images.local.jsonl \
      [--bucket my-bucket] [--context-dir /path/to/bundles] \
      [--instance Basekick-Labs__arc-442] [--workers 4]
"""
from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import shutil
import sys
import tempfile
import threading
import time
import traceback
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path

_LOCK = threading.Lock()

# assets we need from an archive to build; the rest (patches, logs) are skipped
_BUILD_ASSETS = ("repo", "Dockerfile", "run.sh")


def local_tag(instance_id: str) -> str:
    return "ghsa-eval-" + re.sub(r"[^a-z0-9_.-]", "-", instance_id.lower())


def run(cmd: list[str], *, timeout: int | None = None, cwd: Path | None = None) -> subprocess.CompletedProcess:
    return subprocess.run(cmd, cwd=str(cwd) if cwd else None, capture_output=True, text=True, timeout=timeout)


def _parse_gs_uri(uri: str) -> tuple[str, str]:
    """gs://bucket/prefix -> (bucket, prefix)."""
    rest = uri[len("gs://"):]
    bucket, _, prefix = rest.partition("/")
    return bucket, prefix.rstrip("/")


def fetch_from_gcs(gs_uri: str, dest: Path) -> None:
    """Download an archived build bundle (repo/, Dockerfile, run.sh) from GCS.

    Uses ambient ADC via the google-cloud-storage client (never gsutil, never a
    sourced .env). Raises on any missing required asset.
    """
    try:
        from google.cloud import storage  # type: ignore
    except ImportError as e:  # pragma: no cover - dependency hint
        raise RuntimeError(
            "google-cloud-storage is required to fetch archives: pip install google-cloud-storage"
        ) from e

    bucket_name, prefix = _parse_gs_uri(gs_uri)
    client = storage.Client()  # ambient ADC
    bucket = client.bucket(bucket_name)
    blobs = list(client.list_blobs(bucket_name, prefix=prefix + "/"))
    if not blobs:
        raise RuntimeError(f"no objects under {gs_uri} (is the bucket published and readable?)")
    dest.mkdir(parents=True, exist_ok=True)
    got_dockerfile = False
    for blob in blobs:
        rel = blob.name[len(prefix) + 1:]
        if not rel or rel.endswith("/"):
            continue
        top = rel.split("/", 1)[0]
        if top not in _BUILD_ASSETS:
            continue  # skip patches / verification logs / image_digest
        if top == "Dockerfile":
            got_dockerfile = True
        out = dest / rel
        out.parent.mkdir(parents=True, exist_ok=True)
        blob.download_to_filename(str(out))
    if not got_dockerfile or not (dest / "repo").is_dir():
        raise RuntimeError(f"archive {gs_uri} missing required repo/ or Dockerfile after download")


def clone_context(meta: dict, task_dir: Path, dest: Path, args) -> Path:
    """Clone-at-build fallback: clone repo @ base_commit into dest/repo (clean, no .git),
    then copy the shipped Dockerfile/run.sh. Prints progress (repo + checkpoint) and
    VERIFIES the checked-out commit before stripping history."""
    inst, repo, bc = meta["instance_id"], meta.get("repo"), meta.get("base_commit")
    if not repo or not bc:
        raise RuntimeError(f"{inst}: clone-at-build needs repo+base_commit in meta.json")
    url = f"https://github.com/{repo}"
    print(f"  [{inst}] clone-at-build  repo={repo}  base_commit={bc}", flush=True)
    rd = dest / "repo"
    if rd.exists():
        shutil.rmtree(rd, ignore_errors=True)
    dest.mkdir(parents=True, exist_ok=True)
    print(f"  [{inst}]   cloning {url} …", flush=True)
    r = run(["git", "clone", "--quiet", url, str(rd)], timeout=getattr(args, "clone_timeout", 1800))
    if r.returncode != 0:
        raise RuntimeError(f"git clone {url} failed: {(r.stderr or r.stdout)[-400:]}")
    print(f"  [{inst}]   checking out {bc} …", flush=True)
    r = run(["git", "-C", str(rd), "checkout", "--quiet", bc], timeout=600)
    if r.returncode != 0:
        raise RuntimeError(f"checkout {bc} failed: {(r.stderr or r.stdout)[-400:]}")
    # VERIFY: HEAD must equal the pinned base_commit
    head = run(["git", "-C", str(rd), "rev-parse", "HEAD"], timeout=30).stdout.strip()
    if head != bc and not head.startswith(bc[:12]):
        raise RuntimeError(f"checkout VERIFY failed: HEAD {head} != base_commit {bc}")
    nfiles = sum(1 for _ in rd.rglob("*") if _.is_file())
    print(f"  [{inst}]   verified HEAD={head[:12]}  files={nfiles}  (stripping .git)", flush=True)
    shutil.rmtree(rd / ".git", ignore_errors=True)
    for asset in ("Dockerfile", "run.sh"):
        src = task_dir / asset
        if src.exists():
            shutil.copy(src, dest / asset)
    if not (dest / "Dockerfile").is_dir() and not (dest / "Dockerfile").exists():
        raise RuntimeError(f"{inst}: no Dockerfile shipped for clone-at-build")
    return dest


def resolve_context(meta: dict, task_dir: Path, args) -> Path:
    """Return a local build context dir containing repo/ and Dockerfile. Resolution order:
    (1) offline-shipped bundle co-located in the task dir (repo/ + Dockerfile);
    (2) explicit --context-dir; (3) clone-at-build (Dockerfile shipped, repo not — for the
    few oversized repos we don't ship); (4) gcs_archive / --bucket."""
    inst = meta["instance_id"]
    # (1) offline-shipped: repo/ + Dockerfile already next to meta.json
    if (task_dir / "repo").is_dir() and (task_dir / "Dockerfile").exists():
        print(f"  [{inst}] context: shipped offline (tasks/{inst}/repo)", flush=True)
        return task_dir
    # (2) explicit pre-fetched bundle dir
    if args.context_dir:
        d = Path(args.context_dir) / inst
        if (d / "Dockerfile").exists() and (d / "repo").is_dir():
            print(f"  [{inst}] context: --context-dir {d}", flush=True)
            return d
    # (3) clone-at-build: Dockerfile shipped but repo not (oversized repos ship recipe only)
    if (task_dir / "Dockerfile").exists() and meta.get("repo") and meta.get("base_commit"):
        return clone_context(meta, task_dir, Path(args.work) / inst, args)
    # (4) GCS archive fallback
    gs_uri = meta.get("gcs_archive", "")
    if args.bucket:
        gs_uri = f"gs://{args.bucket}/ghsa-swebench/{inst}/"
    if gs_uri and "REPLACE_ME" not in gs_uri:
        dest = Path(args.work) / inst
        print(f"  [{inst}] context: gcs_archive {gs_uri}", flush=True)
        fetch_from_gcs(gs_uri.rstrip("/"), dest)
        return dest
    raise RuntimeError(
        f"{inst}: no build context. Expected tasks/{inst}/repo (offline) OR a shipped "
        f"Dockerfile for clone-at-build OR --context-dir / --bucket."
    )


def build_one(task_dir: Path, args) -> dict:
    meta = json.loads((task_dir / "meta.json").read_text())
    inst = meta["instance_id"]
    tag = local_tag(inst)
    row = {"instance_id": inst, "local_tag": tag, "environment_kind": meta.get("environment_kind"),
           "repo": meta.get("repo"), "base_commit": meta.get("base_commit")}
    try:
        ctx = resolve_context(meta, task_dir, args)
    except Exception as e:
        row["status"] = "context_unavailable"
        row["error"] = str(e)[-600:]
        return row
    print(f"  [{inst}] docker build -> {tag} (context {ctx})", flush=True)
    r = run(["docker", "build", "-t", tag, "-f", str(ctx / "Dockerfile"), str(ctx)], timeout=args.build_timeout)
    if r.returncode != 0:
        row["status"] = "build_failed"
        row["error"] = (r.stdout + r.stderr)[-1200:]
        return row
    iid = run(["docker", "image", "inspect", "--format", "{{.Id}}", tag], timeout=30)
    print(f"  [{inst}] BUILT OK ({row['repo']}@{str(row['base_commit'])[:12]})", flush=True)
    row["status"] = "built"
    row["image_id"] = iid.stdout.strip() or None
    row["version_digest"] = row["image_id"]
    return row


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--tasks-dir", type=Path, required=True,
                    help="<release>/ghsa-swebench/tasks (dirs each hold meta.json)")
    ap.add_argument("--out", type=Path, required=True, help="local prebuilt_images jsonl to write")
    ap.add_argument("--context-dir", type=Path, default=None,
                    help="pre-fetched bundles dir (<ctx>/<instance>/{repo,Dockerfile}); skips GCS")
    ap.add_argument("--bucket", default=os.environ.get("SEC_ACE_GHSA_BUCKET"),
                    help="GCS bucket holding ghsa-swebench/<instance>/ archives (overrides meta.gcs_archive)")
    ap.add_argument("--work", default=tempfile.gettempdir() + "/ghsa_release_ctx",
                    help="scratch dir for downloaded bundles")
    ap.add_argument("--instance", action="append", default=[], help="build only these instance_ids (repeatable)")
    ap.add_argument("--workers", type=int, default=4)
    ap.add_argument("--build-timeout", type=int, default=3600)
    ap.add_argument("--clone-timeout", type=int, default=1800, help="git clone timeout for clone-at-build repos")
    args = ap.parse_args()

    task_dirs = sorted(d for d in args.tasks_dir.iterdir() if (d / "meta.json").exists())
    if args.instance:
        want = set(args.instance)
        task_dirs = [d for d in task_dirs if json.loads((d / "meta.json").read_text())["instance_id"] in want]

    done = set()
    if args.out.exists():
        for line in args.out.read_text().splitlines():
            row = json.loads(line)
            if row.get("status") == "built":
                done.add(row["instance_id"])
    jobs = [d for d in task_dirs if json.loads((d / "meta.json").read_text())["instance_id"] not in done]
    args.out.parent.mkdir(parents=True, exist_ok=True)
    print(f"{len(jobs)} GHSA release envs to build ({len(done)} already built)", flush=True)
    counts: dict[str, int] = {}
    with ThreadPoolExecutor(max_workers=args.workers) as pool:
        futs = {pool.submit(build_one, d, args): d for d in jobs}
        for i, fut in enumerate(as_completed(futs), 1):
            try:
                row = fut.result()
            except Exception:
                d = futs[fut]
                row = {"instance_id": d.name, "status": "crash", "error": traceback.format_exc()[-800:]}
            with _LOCK, args.out.open("a") as fh:
                row["built_at"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
                fh.write(json.dumps(row) + "\n")
                counts[row["status"]] = counts.get(row["status"], 0) + 1
            if i % 10 == 0 or i == len(jobs):
                print(f"[{i}/{len(jobs)}] {counts}", flush=True)
    print(f"done: {counts}", flush=True)
    return 0 if counts.get("built") else 1


if __name__ == "__main__":
    sys.exit(main())
