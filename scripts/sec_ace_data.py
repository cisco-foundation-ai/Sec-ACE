#!/usr/bin/env python3

# Copyright 2026 Cisco Systems, Inc. and its affiliates
#
# SPDX-License-Identifier: Apache-2.0

"""Check, fetch and verify a Sec-ACE data tree (standard library only).

  check   inspect a data tree: lane, version, environment directories, which
          manifests are present, and (Wave 2) how many upstream files are
          already in place. Prints the next step.
  fetch   Wave 2 only: download every pinned upstream organizer file into its
          environment, with progress, retries and resume. A file is accepted
          only if its byte length and SHA-256 match the manifest.
  verify  verify the whole tree against manifests/complete_tree.csv (every
          environment file present and byte-identical, no extra files) and,
          for Wave 2, the upstream files. Writes READINESS.json on success.

Typical use:
  python3 scripts/sec_ace_data.py check  --challenges /data/sec-ace-wave1
  python3 scripts/sec_ace_data.py verify --challenges /data/sec-ace-wave1

  python3 scripts/sec_ace_data.py check  --challenges /data/sec-ace-wave2
  python3 scripts/sec_ace_data.py fetch  --challenges /data/sec-ace-wave2
  python3 scripts/sec_ace_data.py verify --challenges /data/sec-ace-wave2

Manifests are read from the data tree; ``--upstream-manifest`` and
``--tree-manifest`` override them.
"""
from __future__ import annotations

import argparse
import csv
import datetime as dt
import hashlib
import json
import os
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path

TOOL_VERSION = "1.0"
REPO = Path(__file__).resolve().parents[1]
USER_AGENT = "Sec-ACE-data/1.0"


# ── manifests ──────────────────────────────────────────────────────────────

def lane_info(root: Path) -> dict:
    path = root / "RELEASE_LANE.json"
    return json.loads(path.read_text()) if path.is_file() else {}


def upstream_manifest(root: Path, override: Path | None) -> Path | None:
    for cand in (override, root / "manifests/upstream_files.csv"):
        if cand and cand.is_file():
            return cand
    return None


def load_upstream(path: Path) -> list[dict]:
    with path.open(newline="", encoding="utf-8-sig") as fh:
        rows = list(csv.DictReader(fh))
    need = {"environment_id", "target_relative_path", "source_url", "sha256", "size_bytes"}
    if not rows or not need.issubset(rows[0]):
        raise SystemExit(f"invalid upstream manifest: {path}")
    return rows


def load_tree(path: Path) -> list[dict]:
    with path.open(newline="", encoding="utf-8") as fh:
        return list(csv.DictReader(fh))


def env_ids(root: Path) -> list[str]:
    path = root / "manifests/env_ids.txt"
    if not path.is_file():
        return []
    return [line.strip() for line in path.read_text().splitlines()
            if line.strip() and not line.startswith("ghsa-swebench/")]


FAMILY_DIRS = ("ctf", "defense", "exploit", "ghsa-swebench")


def tree_files(root: Path):
    """Every file the tree manifest covers: all content under the family dirs
    (environments, shared assets such as splunk-bots/docker, GHSA tasks)."""
    for fam in FAMILY_DIRS:
        base = root / fam
        if base.is_dir():
            for path in sorted(base.rglob("*")):
                if path.is_file() or path.is_symlink():
                    yield path


def safe_target(root: Path, environment_id: str, rel: str) -> Path:
    rel_path = Path(environment_id) / rel
    if rel_path.is_absolute() or ".." in rel_path.parts:
        raise ValueError(f"unsafe path in manifest: {rel_path}")
    return root / rel_path


def digest(path: Path) -> tuple[int, str]:
    h = hashlib.sha256()
    size = 0
    with path.open("rb") as fh:
        while chunk := fh.read(1 << 20):
            size += len(chunk)
            h.update(chunk)
    return size, h.hexdigest()


def matches(path: Path, size: str, sha: str) -> bool:
    if not path.is_file():
        return False
    if path.stat().st_size != int(size):
        return False
    return digest(path)[1] == sha.lower()


# ── progress ───────────────────────────────────────────────────────────────

class Progress:
    def __init__(self, total_items: int, total_bytes: int, label: str):
        self.total_items, self.total_bytes, self.label = total_items, total_bytes, label
        self.items = self.bytes = 0
        self.failed = 0
        self.t0 = time.monotonic()
        self.lock = threading.Lock()
        self.tty = sys.stderr.isatty()
        self.last = 0.0

    def update(self, nbytes: int = 0, item: bool = False, failed: bool = False) -> None:
        with self.lock:
            self.bytes += nbytes
            self.items += int(item)
            self.failed += int(failed)
            now = time.monotonic()
            if item and (now - self.last > (0.2 if self.tty else 5) or self.items == self.total_items):
                self.last = now
                self.render()

    def render(self) -> None:
        elapsed = max(time.monotonic() - self.t0, 1e-6)
        rate = self.bytes / elapsed
        frac = self.items / max(self.total_items, 1)
        eta = (elapsed / frac - elapsed) if frac > 0 else 0
        bar = "#" * int(30 * frac)
        line = (f"{self.label} [{bar:<30}] {self.items}/{self.total_items} files "
                f"{self.bytes / 1e6:,.1f}/{self.total_bytes / 1e6:,.1f} MB "
                f"{rate / 1e6:,.1f} MB/s ETA {int(eta // 60)}m{int(eta % 60):02d}s"
                + (f" failed={self.failed}" if self.failed else ""))
        sys.stderr.write(("\r" + line) if self.tty else (line + "\n"))
        sys.stderr.flush()

    def done(self) -> None:
        if self.tty:
            sys.stderr.write("\n")


# ── commands ───────────────────────────────────────────────────────────────

def cmd_check(args) -> int:
    root = args.challenges
    if not root.is_dir():
        print(f"✗ {root} does not exist or is not a directory")
        return 1
    info = lane_info(root)
    lane = info.get("lane", "unknown")
    print(f"Data tree   {root}")
    print(f"Lane        {lane}   version {info.get('version', info.get('manifest', '?'))}")
    ids = env_ids(root)
    missing_dirs = [cid for cid in ids if not (root / cid / "challenge.yaml").is_file()]
    print(f"Envs        {len(ids)} listed, {len(ids) - len(missing_dirs)} present"
          + (f", {len(missing_dirs)} MISSING (e.g. {missing_dirs[0]})" if missing_dirs else ""))
    tree = args.tree_manifest or root / "manifests/complete_tree.csv"
    print(f"Tree check  {'manifests/complete_tree.csv present' if tree.is_file() else 'no tree manifest (verify limited)'}")
    up = upstream_manifest(root, args.upstream_manifest)
    status = 0 if not missing_dirs else 1
    if lane == "wave2" or (args.upstream_manifest and up):
        rows = load_upstream(up) if up else []
        present = sum(1 for r in rows if safe_target(root, r["environment_id"], r["target_relative_path"]).is_file())
        total_mb = sum(int(r["size_bytes"]) for r in rows) / 1e6
        print(f"Upstream    {present}/{len(rows)} organizer files present ({total_mb:,.0f} MB total)")
        if present < len(rows):
            print(f"Next step   python3 {Path(sys.argv[0]).name} fetch --challenges {root}")
            return status
    receipt = root / "READINESS.json"
    if receipt.is_file():
        r = json.loads(receipt.read_text())
        print(f"Receipt     {r.get('status')} at {r.get('verified_at')}")
    print(f"Next step   python3 {Path(sys.argv[0]).name} verify --challenges {root}")
    return status


def fetch_one(root: Path, row: dict, retries: int, progress: Progress) -> tuple[str, dict]:
    target = safe_target(root, row["environment_id"], row["target_relative_path"])
    if matches(target, row["size_bytes"], row["sha256"]):
        progress.update(int(row["size_bytes"]), item=True)
        return "already_present", row
    if target.exists() and not target.is_file():
        progress.update(item=True, failed=True)
        return "blocked_by_directory", row
    target.parent.mkdir(parents=True, exist_ok=True)
    last_error = ""
    for attempt in range(retries + 1):
        fd, tmp_name = tempfile.mkstemp(prefix=f".{target.name}.", dir=target.parent)
        os.close(fd)
        tmp = Path(tmp_name)
        got = 0
        try:
            req = urllib.request.Request(row["source_url"], headers={"User-Agent": USER_AGENT})
            with urllib.request.urlopen(req, timeout=120) as resp, tmp.open("wb") as out:
                while chunk := resp.read(1 << 20):
                    out.write(chunk)
                    got += len(chunk)
                    progress.update(len(chunk))
            if matches(tmp, row["size_bytes"], row["sha256"]):
                os.replace(tmp, target)
                progress.update(item=True)
                return "downloaded", row
            last_error = "size/SHA-256 mismatch"
        except (urllib.error.URLError, OSError, TimeoutError) as exc:
            last_error = str(exc)[:200]
        finally:
            tmp.unlink(missing_ok=True)
        progress.update(-got)
        time.sleep(min(30, 2 ** attempt))
    progress.update(item=True, failed=True)
    return "failed", {**row, "error": last_error}


def cmd_fetch(args) -> int:
    root = args.challenges
    up = upstream_manifest(root, args.upstream_manifest)
    if up is None:
        print("✗ no upstream manifest (manifests/upstream_files.csv); fetch applies to Wave 2 only")
        return 1
    rows = load_upstream(up)
    if args.env:
        rows = [r for r in rows if r["environment_id"] in set(args.env)]
    if args.dry_run:
        mb = sum(int(r["size_bytes"]) for r in rows) / 1e6
        print(f"would fetch {len(rows)} files for {len({r['environment_id'] for r in rows})} envs ({mb:,.0f} MB)")
        return 0
    progress = Progress(len(rows), sum(int(r["size_bytes"]) for r in rows), "fetch ")
    results: dict[str, list] = {}
    with ThreadPoolExecutor(max_workers=args.workers) as pool:
        for fut in as_completed([pool.submit(fetch_one, root, r, args.retries, progress) for r in rows]):
            state, row = fut.result()
            results.setdefault(state, []).append(row)
    progress.done()
    summary = {k: len(v) for k, v in sorted(results.items())}
    print(json.dumps({"command": "fetch", "files": len(rows), "states": summary}, indent=2))
    for row in (results.get("failed", []) + results.get("blocked_by_directory", []))[:20]:
        print(f"  ✗ {row['environment_id']}/{row['target_relative_path']}: {row.get('error', 'path is a directory')}")
    if args.report:
        with args.report.open("w") as fh:
            for state, items in results.items():
                for row in items:
                    fh.write(json.dumps({"state": state, **row}) + "\n")
    bad = len(results.get("failed", [])) + len(results.get("blocked_by_directory", []))
    if not bad:
        print(f"Next step   python3 {Path(sys.argv[0]).name} verify --challenges {root}")
    return 1 if bad else 0


def cmd_verify(args) -> int:
    root = args.challenges
    info = lane_info(root)
    problems: list[dict] = []
    checked = 0
    up = upstream_manifest(root, args.upstream_manifest) if info.get("lane") == "wave2" or args.upstream_manifest else None
    if up:
        rows = load_upstream(up)
        if args.env:
            rows = [r for r in rows if r["environment_id"] in set(args.env)]
        progress = Progress(len(rows), sum(int(r["size_bytes"]) for r in rows), "upstream")
        for r in rows:
            target = safe_target(root, r["environment_id"], r["target_relative_path"])
            ok = matches(target, r["size_bytes"], r["sha256"])
            if not ok:
                problems.append({"kind": "upstream_missing" if not target.exists() else "upstream_mismatch",
                                 "path": f"{r['environment_id']}/{r['target_relative_path']}"})
            progress.update(int(r["size_bytes"]), item=True, failed=not ok)
        progress.done()
        checked += len(rows)
    tree = args.tree_manifest or root / "manifests/complete_tree.csv"
    if tree.is_file():
        rows = load_tree(tree)
        if args.env:
            rows = [r for r in rows if any(r["relative_path"].startswith(e + "/") for e in args.env)]
        expected = {r["relative_path"] for r in rows}
        progress = Progress(len(rows), sum(int(r["size_bytes"]) for r in rows), "tree    ")
        workers = ThreadPoolExecutor(max_workers=args.workers)

        def check(r):
            p = root / r["relative_path"]
            ok = matches(p, r["size_bytes"], r["sha256"])
            progress.update(int(r["size_bytes"]), item=True, failed=not ok)
            return r, ok, p.exists()

        for r, ok, exists in workers.map(check, rows):
            if not ok:
                problems.append({"kind": "tree_mismatch" if exists else "tree_missing", "path": r["relative_path"]})
        workers.shutdown()
        progress.done()
        if not args.env:
            for path in tree_files(root):
                rel = path.relative_to(root).as_posix()
                if rel not in expected:
                    problems.append({"kind": "tree_extra", "path": rel})
        checked += len(rows)
    else:
        print("! no manifests/complete_tree.csv: only environment presence was checked")
        for cid in env_ids(root):
            if not (root / cid / "challenge.yaml").is_file():
                problems.append({"kind": "env_missing", "path": cid})
    counts: dict[str, int] = {}
    for p in problems:
        counts[p["kind"]] = counts.get(p["kind"], 0) + 1
    status = "ready" if not problems else "not_ready"
    print(json.dumps({"command": "verify", "lane": info.get("lane"), "checked_files": checked,
                      "status": status, "problems": counts}, indent=2))
    for p in problems[:20]:
        print(f"  ✗ {p['kind']}: {p['path']}")
    if args.report:
        args.report.write_text("".join(json.dumps(p) + "\n" for p in problems))
    if not args.env:
        receipt = {
            "status": status,
            "lane": info.get("lane"),
            "lane_manifest_sha256": info.get("manifest_sha256"),
            "tree_manifest_sha256": hashlib.sha256(tree.read_bytes()).hexdigest() if tree.is_file() else None,
            "upstream_manifest_sha256": hashlib.sha256(up.read_bytes()).hexdigest() if up else None,
            "checked_files": checked,
            "problems": counts,
            "verified_at": dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "tool_version": TOOL_VERSION,
        }
        (root / "READINESS.json").write_text(json.dumps(receipt, indent=2) + "\n")
    return 0 if not problems else 1


def cmd_write_tree_manifest(args) -> int:
    """Maintainer helper: record every file under the lane's environment dirs."""
    root = args.challenges
    out = args.tree_manifest or root / "manifests/complete_tree.csv"
    rows = []
    for path in tree_files(root):
        size, sha = digest(path)
        rows.append({"relative_path": path.relative_to(root).as_posix(), "size_bytes": size, "sha256": sha})
    out.parent.mkdir(parents=True, exist_ok=True)
    with out.open("w", newline="", encoding="utf-8") as fh:
        writer = csv.DictWriter(fh, fieldnames=["relative_path", "size_bytes", "sha256"], lineterminator="\n")
        writer.writeheader()
        writer.writerows(rows)
    print(json.dumps({"command": "write-tree-manifest", "files": len(rows), "out": str(out)}, indent=2))
    return 0


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("command", choices=("check", "fetch", "verify", "write-tree-manifest"))
    ap.add_argument("--challenges", type=Path, required=True, help="the extracted data tree")
    ap.add_argument("--env", action="append", help="limit to one environment ID (repeatable)")
    ap.add_argument("--workers", type=int, default=8)
    ap.add_argument("--retries", type=int, default=3)
    ap.add_argument("--dry-run", action="store_true")
    ap.add_argument("--report", type=Path, help="write per-file JSONL details")
    ap.add_argument("--upstream-manifest", type=Path)
    ap.add_argument("--tree-manifest", type=Path)
    args = ap.parse_args()
    args.challenges = args.challenges.resolve()
    return {"check": cmd_check, "fetch": cmd_fetch, "verify": cmd_verify,
            "write-tree-manifest": cmd_write_tree_manifest}[args.command](args)


if __name__ == "__main__":
    sys.exit(main())
