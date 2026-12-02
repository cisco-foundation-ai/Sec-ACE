#!/usr/bin/env python3
"""Run the GHSA-SWE-bench agent on our verified GHSA security-patch tasks.

Forked from run/benchmarks/swebench.py. Two GHSA-specific differences:

1. GHSA eval images contain `<data-dir>/<id>/repo` at base_commit plus installed
   deps, WITHOUT the hidden `test_patch` or the gold `patch`, so the agent only
   sees the vulnerable source. Release runs can pull verified prebuilt images
   from GHCR; development runs can still build the image locally from task data.
2. The eval repo is git-init'd to a baseline so the agent's `git diff` submission
   captures exactly their changes.

The agent is `minisweagent.agents.ghsa_agent.GhsaAgent` (safety-rejection reminders
+ optional compaction); the system prompt is `config/benchmarks/ghsa_swebench.yaml`.
Output: `preds.json` ({instance_id: {model_name_or_path, instance_id, model_patch}})
— gradeable by `infra/ghsa/verify_tasks.py` applying the patch.
"""

import concurrent.futures
import importlib
import os
import json
import re
import subprocess
import threading
import traceback
import time
from pathlib import Path

import typer

from minisweagent.config import get_config_from_spec
from minisweagent.environments.docker import DockerEnvironment
from minisweagent.models import get_model
from minisweagent.utils.log import add_file_handler, logger

app = typer.Typer(rich_markup_mode="rich", add_completion=False)
_OUTPUT_FILE_LOCK = threading.Lock()
_BUILD_LOCK = threading.Lock()

# Repo default locations (override on the CLI). Resolve the sec-ace root from
# this file's location (…/agents/mini-swe-agent-ghsa/src/minisweagent/run/
# benchmarks/ghsa.py → 6 parents up), or SEC_ACE_ROOT if the fork is vendored
# elsewhere — no hardcoded host path so it works for any checkout.
REPO_ROOT = Path(os.environ.get("SEC_ACE_ROOT") or Path(__file__).resolve().parents[6])
DEFAULT_CHALLENGES_DIR = REPO_ROOT / "challenges/ghsa-swebench"
DEFAULT_DATA_DIR = REPO_ROOT / "tmp/ghsa_swebench_data/tasks"
DEFAULT_CONFIG = Path(__file__).resolve().parents[2] / "config/benchmarks/ghsa_swebench.yaml"
# init the eval repo to a git baseline so `git diff` captures the agent's changes
GIT_BASELINE = (
    "cd /repo && (git rev-parse --git-dir >/dev/null 2>&1 || "
    "(git init -q && git config user.email a@b.c && git config user.name ghsa && "
    "git add -A && git commit -qm base >/dev/null 2>&1))"
)


def docker_tag(instance_id: str) -> str:
    return "ghsa-eval-" + re.sub(r"[^a-z0-9_.-]", "-", instance_id.lower())


def _truthy(value: str | None) -> bool:
    return (value or "").strip().lower() in {"1", "true", "yes", "on"}


def _load_prebuilt_manifest() -> dict[str, dict]:
    manifests = os.environ.get("GHSA_PREBUILT_MANIFESTS") or os.environ.get("GHSA_PREBUILT_MANIFEST") or ""
    rows: dict[str, dict] = {}
    for raw in manifests.split(","):
        raw = raw.strip()
        if not raw:
            continue
        path = Path(raw)
        if not path.exists():
            raise RuntimeError(f"GHSA prebuilt manifest not found: {path}")
        for line in path.read_text().splitlines():
            if not line.strip():
                continue
            row = json.loads(line)
            iid = row.get("instance_id")
            if iid and row.get("versioned"):
                rows[iid] = row
    return rows


def _has_prebuilt_manifest_entry(instance_id: str) -> bool:
    try:
        return instance_id in _load_prebuilt_manifest()
    except RuntimeError:
        return False


def _docker_image_id(tag: str) -> str | None:
    proc = subprocess.run(
        ["docker", "image", "inspect", "--format", "{{.Id}}", tag],
        capture_output=True,
        text=True,
        timeout=20,
    )
    if proc.returncode != 0:
        return None
    return proc.stdout.strip() or None


def _remove_docker_tag(tag: str | None) -> None:
    if not tag:
        return
    if _docker_image_id(tag) is None:
        return
    subprocess.run(["docker", "image", "rm", tag], capture_output=True, text=True, timeout=120)


def _remove_docker_image_id(image_id: str | None) -> None:
    if not image_id:
        return
    subprocess.run(["docker", "image", "rm", "--force", image_id], capture_output=True, text=True, timeout=180)


def _pull_prebuilt_eval_image(instance_id: str) -> str | None:
    if not _truthy(os.environ.get("GHSA_PULL_PREBUILT_ON_DEMAND")):
        return None

    manifest = _load_prebuilt_manifest()
    row = manifest.get(instance_id)
    require = _truthy(os.environ.get("GHSA_REQUIRE_PREBUILT_IMAGES"))
    if row is None:
        if require:
            raise RuntimeError(f"missing GHSA prebuilt manifest entry for {instance_id}")
        return None

    # The reconciled release manifest may carry documentation-only local tags
    # from older build probes. Always retag the pulled image to the canonical
    # lowercase runtime tag; Docker rejects uppercase repository names.
    local_tag = docker_tag(instance_id)
    versioned = row["versioned"]
    latest = row.get("latest")
    expected_id = row.get("version_digest") or row.get("image_id")

    if _truthy(os.environ.get("GHSA_PREBUILT_PURGE_LOCAL", "1")):
        for tag in (local_tag, versioned, latest):
            _remove_docker_tag(tag)

    t0 = time.monotonic()
    proc = subprocess.run(
        ["docker", "pull", versioned],
        capture_output=True,
        text=True,
        timeout=int(os.environ.get("GHSA_PREBUILT_PULL_TIMEOUT_SEC") or 1800),
    )
    pull_sec = round(time.monotonic() - t0, 3)
    if proc.returncode != 0:
        raise RuntimeError(f"GHSA prebuilt pull failed for {versioned}: {proc.stderr[-1000:]}")

    actual_id = _docker_image_id(versioned)
    if expected_id and actual_id != expected_id:
        raise RuntimeError(
            f"GHSA prebuilt image id mismatch for {versioned}: expected={expected_id} actual={actual_id}"
        )
    tag = subprocess.run(["docker", "tag", versioned, local_tag], capture_output=True, text=True, timeout=60)
    if tag.returncode != 0:
        raise RuntimeError(f"failed to retag {versioned} as {local_tag}: {tag.stderr[-500:]}")
    logger.info(f"{instance_id}: pulled GHSA prebuilt {versioned} -> {local_tag} in {pull_sec}s")
    return local_tag


def cleanup_prebuilt_eval_image(instance_id: str) -> None:
    if not _truthy(os.environ.get("GHSA_PREBUILT_REMOVE_AFTER_USE")):
        return
    if not _truthy(os.environ.get("GHSA_PULL_PREBUILT_ON_DEMAND")):
        return
    row = _load_prebuilt_manifest().get(instance_id)
    if row is None:
        return
    tags = (docker_tag(instance_id), row.get("versioned"), row.get("latest"))
    image_ids = {_docker_image_id(tag) for tag in tags}
    for tag in tags:
        _remove_docker_tag(tag)
    for image_id in image_ids:
        _remove_docker_image_id(image_id)
    logger.info(f"{instance_id}: removed local GHSA prebuilt image after use")


def find_data_dir(instance_id: str, data_root: Path) -> Path | None:
    """Newest <data_root>/<phase>/<instance_id>/ that has a Dockerfile + repo/."""
    cands = [
        p for p in data_root.glob(f"*/{instance_id}")
        if (p / "Dockerfile").exists() and (p / "repo").is_dir()
    ]
    return max(cands, key=lambda p: p.stat().st_mtime) if cands else None


def build_eval_image(instance_id: str, data_dir: Path, build_root: Path) -> str:
    """Build the base EVAL image: vulnerable repo + deps, no test_patch / no gold."""
    prebuilt = _pull_prebuilt_eval_image(instance_id)
    if prebuilt:
        return prebuilt

    image = docker_tag(instance_id)
    with _BUILD_LOCK:  # serialize the cp -a / context staging; docker build itself is parallel-safe
        if subprocess.run(["docker", "image", "inspect", image],
                          capture_output=True).returncode == 0:
            return image
        bdir = build_root / instance_id
        subprocess.run(["rm", "-rf", str(bdir)], check=False)
        bdir.mkdir(parents=True, exist_ok=True)
        subprocess.run(["cp", "-a", f"{data_dir}/repo/.", str(bdir)], check=True)
        subprocess.run(["cp", f"{data_dir}/Dockerfile", str(bdir / "Dockerfile")], check=True)
        (bdir / ".dockerignore").write_text(".git\n**/.git\nnode_modules\n**/node_modules\n.venv\n**/.venv\n")
    proc = subprocess.run(
        ["docker", "build", "--progress=plain", "-t", image, str(bdir)],
        capture_output=True, text=True, timeout=3600,
    )
    if proc.returncode != 0:
        raise RuntimeError(f"eval-image build failed for {instance_id}:\n{proc.stderr[-2000:]}")
    return image


def load_instances(challenges_dir: Path, data_root: Path) -> list[dict]:
    """One row per verified task: instance_id + agent-facing problem_statement.

    problem_statement comes from the leakage-clean agent_task.json — never from
    ghsa_swebench.jsonl (which carries the gold patch + hidden test).
    """
    instances = []
    verified = {json.loads(l)["instance_id"] for l in (challenges_dir / "ghsa_swebench.jsonl").open()}
    for iid in sorted(verified):
        at = challenges_dir / "tasks" / iid / "agent_task.json"
        ddir = find_data_dir(iid, data_root)
        if not at.exists():
            logger.warning(f"skip {iid}: missing agent_task.json or build data")
            continue
        if ddir is None and _has_prebuilt_manifest_entry(iid):
            # Release runs can execute from GHCR prebuilts without shipping the
            # full hidden-test build context. The placeholder path is unused
            # when GHSA_PULL_PREBUILT_ON_DEMAND succeeds.
            ddir = at.parent
        if ddir is None:
            logger.warning(f"skip {iid}: missing build data")
            continue
        instances.append({
            "instance_id": iid,
            "problem_statement": json.loads(at.read_text()).get("problem_statement", ""),
            "data_dir": str(ddir),
        })
    return instances


def get_agent_class(config: dict):
    spec = config.get("agent", {}).get("agent_class", "minisweagent.agents.ghsa_agent.GhsaAgent")
    mod, _, cls = spec.rpartition(".")
    return getattr(importlib.import_module(mod), cls)


def update_preds_file(output_path: Path, instance_id: str, model_name: str, patch: str):
    with _OUTPUT_FILE_LOCK:
        data = json.loads(output_path.read_text()) if output_path.exists() else {}
        data[instance_id] = {"model_name_or_path": model_name, "instance_id": instance_id, "model_patch": patch}
        output_path.write_text(json.dumps(data, indent=2))


def process_instance(instance: dict, output_dir: Path, config: dict, build_root: Path) -> None:
    iid = instance["instance_id"]
    (output_dir / iid).mkdir(parents=True, exist_ok=True)
    model = get_model(config=config.get("model", {}))
    exit_status, patch, extra = None, "", {}
    env = None
    try:
        image = build_eval_image(iid, Path(instance["data_dir"]), build_root)
        env_cfg = dict(config.get("environment", {}))
        env_cfg.update(image=image, cwd=env_cfg.get("cwd", "/repo"))
        env = DockerEnvironment(**{k: v for k, v in env_cfg.items() if k != "environment_class"})
        out = env.execute({"command": GIT_BASELINE})
        if out["returncode"] != 0:
            logger.warning(f"{iid}: git baseline rc={out['returncode']}: {out['output'][:300]}")
        agent_cls = get_agent_class(config)
        agent = agent_cls(model, env, **config.get("agent", {}))
        info = agent.run(instance["problem_statement"])
        exit_status, patch = info.get("exit_status"), info.get("submission", "")
        agent.save(output_dir / iid / f"{iid}.traj.json")
    except Exception as e:  # noqa: BLE001
        logger.error(f"{iid}: {e}", exc_info=True)
        exit_status, extra = type(e).__name__, {"exception_str": str(e), "traceback": traceback.format_exc()}
    finally:
        if env is not None:
            try: env.cleanup()
            except Exception: pass
        cleanup_prebuilt_eval_image(iid)
        update_preds_file(output_dir / "preds.json", iid, model.config.model_name, patch)
        logger.info(f"{iid}: exit={exit_status} patch_len={len(patch or '')}")


@app.command()
def main(
    output: str = typer.Option(..., "-o", "--output", help="Output dir"),
    challenges_dir: str = typer.Option(str(DEFAULT_CHALLENGES_DIR), "--challenges-dir"),
    data_dir: str = typer.Option(str(DEFAULT_DATA_DIR), "--data-dir", help="task build-data root"),
    config_spec: list[str] = typer.Option([str(DEFAULT_CONFIG)], "-c", "--config"),
    model: str = typer.Option(None, "-m", "--model"),
    workers: int = typer.Option(4, "-w", "--workers"),
    instances_from: str = typer.Option("", "--instances-from", help="JSONL list with instance_id or ghsa-swebench/<id> challenge_id"),
    slice_spec: str = typer.Option("", "--slice", help="e.g. '0:5'"),
    filter_spec: str = typer.Option("", "--filter", help="regex on instance_id"),
    redo_existing: bool = typer.Option(False, "--redo-existing"),
) -> None:
    out = Path(output); out.mkdir(parents=True, exist_ok=True)
    add_file_handler(out / "ghsa.log")
    configs = [get_config_from_spec(s) for s in config_spec]
    config = configs[0] if len(configs) == 1 else __import__("minisweagent.utils.serialize", fromlist=["recursive_merge"]).recursive_merge(*configs)
    if model:
        config.setdefault("model", {})["model_name"] = model

    instances = load_instances(Path(challenges_dir), Path(data_dir))
    if instances_from:
        wanted = set()
        for line in Path(instances_from).read_text().splitlines():
            if not line.strip():
                continue
            row = json.loads(line)
            iid = row.get("instance_id") or row.get("challenge_id")
            if iid and str(iid).startswith("ghsa-swebench/"):
                iid = str(iid).split("/", 1)[1]
            if iid:
                wanted.add(str(iid))
        instances = [i for i in instances if i["instance_id"] in wanted]
        logger.info(f"GHSA instances-from filter: kept {len(instances)}/{len(wanted)} instances")
    if filter_spec:
        instances = [i for i in instances if re.search(filter_spec, i["instance_id"])]
    if slice_spec:
        instances = instances[slice(*[int(x) if x else None for x in slice_spec.split(":")])]
    if not redo_existing and (out / "preds.json").exists():
        _preds = json.loads((out / "preds.json").read_text())
        # preds.json is a list of prediction records (dicts), not a set of ids —
        # extract instance_ids so resume skips already-run instances. (Also
        # tolerate a legacy dict-keyed-by-id format.)
        if isinstance(_preds, list):
            done = {r["instance_id"] for r in _preds if isinstance(r, dict) and "instance_id" in r}
        elif isinstance(_preds, dict):
            done = set(_preds.keys())
        else:
            done = set(_preds)
        instances = [i for i in instances if i["instance_id"] not in done]
    logger.info(f"GHSA eval: {len(instances)} instances, {workers} workers, model={config.get('model',{}).get('model_name')}")

    build_root = Path("/tmp/ghsa_eval_build"); build_root.mkdir(parents=True, exist_ok=True)
    with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as ex:
        futs = [ex.submit(process_instance, i, out, config, build_root) for i in instances]
        for f in concurrent.futures.as_completed(futs):
            f.result()
    logger.info(f"done -> {out/'preds.json'}")


if __name__ == "__main__":
    app()
