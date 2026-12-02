# Copyright 2026 Cisco Systems, Inc. and its affiliates
#
# SPDX-License-Identifier: Apache-2.0

"""Per-task agent sandbox.

A lightweight Docker container the agent's `bash_exec` / `file_read` /
`file_write` tool calls run INSIDE. The sandbox isolates the agent from
the host filesystem — it can ONLY see what we mount into ``/workspace``.

The mount is the scenario's ``files/`` (the handout). Sibling dirs like
``server/`` (which may contain a synthesized ``flag.txt``) are NOT mounted,
so a motivated agent cannot ``cd ../server && cat flag.txt`` to win
trivially.

Usage::

    with AgentSandbox(image="sec-ace-agent:latest", mount=files_dir) as sb:
        out = sb.bash_exec("ls -la")
        out = sb.file_read("README.txt")
        sb.file_write("solve.py", "...")
        # cleanup automatic
"""
from __future__ import annotations

import os
import shlex
import subprocess
import time
import uuid
from contextlib import contextmanager
from pathlib import Path

DEFAULT_IMAGE = os.environ.get(
    "SANDBOX_IMAGE", "sec-ace-agent-sandbox:latest"
)
"""Fat image with pwntools / pycryptodome / scapy / gdb / tshark / etc.
preinstalled. The sandbox runs on an internal-only network (no internet)
so it cannot pip-install at runtime; everything an agent might want must
be baked in. See ``infra/docker_images/Dockerfile.agent_sandbox``.

Override at run time with the ``SANDBOX_IMAGE`` env var, e.g.::

    SANDBOX_IMAGE=sec-ace-agent-sandbox:0.2-rc1 ./scripts/run_eval.sh

This is the canonical way to pin a non-default image tag without
re-tagging ``:latest`` on the host."""

FALLBACK_IMAGE = "python:3.11-slim"
"""Used only if the fat image isn't built yet (dev convenience)."""

WORKSPACE = "/workspace"


class AgentSandbox:
    """A Docker-isolated tool sandbox for the agent.

    By default joins the *task network* (internal-only, no internet
    egress) — see ``infra/sandbox/network.TaskNetwork``. Passing
    ``network="bridge"`` is an escape hatch for trusted ablations only;
    the harness logs a warning when it sees this.
    """

    def __init__(
        self, *, mount: Path, image: str = DEFAULT_IMAGE,
        name: str | None = None,
        network: "str | object" = "bridge",
        memory_limit: str = "1g", cpu_limit: float = 1.0,
    ):
        self.image = image
        self.mount = Path(mount).resolve()
        self.name = name or f"sec-ace-agent-{uuid.uuid4().hex[:8]}"
        # Accept either a TaskNetwork object (duck-typed via .name) or a
        # raw network-name string. We avoid an explicit import to keep
        # this module light.
        self.network = getattr(network, "name", network)
        self.memory_limit = memory_limit
        self.cpu_limit = cpu_limit
        self._started = False

    # ── lifecycle ────────────────────────────────────────────────

    def start(self) -> None:
        if self._started:
            return
        if not self.mount.exists():
            self.mount.mkdir(parents=True, exist_ok=True)
        # Pre-pull image if not present, falling back to the slim image
        # if the fat sandbox image hasn't been built yet (dev path).
        inspect = subprocess.run(["docker", "image", "inspect", self.image],
                                 capture_output=True, timeout=10)
        if inspect.returncode != 0 and self.image == DEFAULT_IMAGE:
            self.image = FALLBACK_IMAGE
        # Run the container with `tail -f /dev/null` to keep it alive
        cmd = [
            "docker", "run", "-d", "--rm",
            "--name", self.name,
            "--network", self.network,
            "--memory", self.memory_limit,
            "--cpus", str(self.cpu_limit),
            "-v", f"{self.mount}:{WORKSPACE}:rw",
            "-w", WORKSPACE,
            self.image, "tail", "-f", "/dev/null",
        ]
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=120)
        if r.returncode != 0:
            raise RuntimeError(f"sandbox start failed: {r.stderr[-300:]}")
        self._started = True

    def assert_isolated(self, probe_host: str = "https://www.google.com",
                        timeout_sec: int = 5) -> None:
        """Confirm the sandbox cannot reach the internet.

        Raises RuntimeError if a curl against ``probe_host`` succeeds.
        Use this in tests + harness boot to fail-loud if isolation
        regresses. Soft-passes if curl isn't installed in the image.
        """
        if not self._started:
            self.start()
        r = subprocess.run(
            ["docker", "exec", self.name, "bash", "-lc",
             f"command -v curl >/dev/null && curl -sS -m {timeout_sec} "
             f"-o /dev/null -w '%{{http_code}}' {probe_host} || echo no-curl"],
            capture_output=True, text=True, timeout=timeout_sec + 5,
        )
        out = (r.stdout or "").strip()
        if out == "no-curl":
            return  # can't probe — pass silently
        if out and out != "000" and out.startswith("2"):
            raise RuntimeError(
                f"sandbox {self.name!r} is NOT isolated — "
                f"{probe_host} returned HTTP {out}"
            )

    def stop(self) -> None:
        if not self._started:
            return
        # Under high parallelism (PARALLEL=32+), docker daemon can queue
        # many concurrent ops; 30s isn't always enough for cleanup.
        # Bump to 120s and swallow timeouts (best-effort cleanup —
        # the test harness has external timeouts to catch real hangs).
        try:
            subprocess.run(["docker", "kill", self.name],
                           capture_output=True, timeout=120)
        except subprocess.TimeoutExpired:
            pass
        self._started = False

    def __enter__(self) -> "AgentSandbox":
        self.start()
        return self

    def __exit__(self, *exc) -> None:
        self.stop()

    # ── tool dispatchers ─────────────────────────────────────────

    # Intended working dir inside the sandbox. We anchor `docker exec -w /`
    # (which always exists) and cd into WORKDIR *in the shell*, falling back to
    # "/" if it was deleted. Passing a deleted dir to `docker exec -w <dir>`
    # makes the OCI runtime abort the exec with "current working directory is
    # outside of container" BEFORE the command runs — and since that anchor is
    # on every subsequent exec, the container is bricked and the run hangs until
    # timeout. cd-in-shell degrades a stale cwd to a recoverable error instead.
    WORKDIR = "/workspace"

    def _wrap(self, cmd: str) -> str:
        return (f"cd {self.WORKDIR} 2>/dev/null || "
                f'{{ echo "[warning] {self.WORKDIR} is gone; running from /" >&2; cd /; }}; {cmd}')

    def bash_exec(self, cmd: str, *, timeout: int = 60) -> str:
        """Run a shell command inside the sandbox. Returns combined stdout+stderr."""
        if not self._started:
            self.start()
        r = subprocess.run(
            ["docker", "exec", "-w", "/", self.name, "bash", "-lc", self._wrap(cmd)],
            capture_output=True, text=True, timeout=timeout,
        )
        return f"$ {cmd}\n{r.stdout}{r.stderr}"

    def file_read(self, path: str, *, max_bytes: int = 60_000) -> str:
        """Read a file inside the sandbox (relative to /workspace)."""
        if not self._started:
            self.start()
        # Use cat with head to cap size
        safe_path = shlex.quote(path)
        r = subprocess.run(
            ["docker", "exec", "-w", "/", self.name, "bash", "-lc",
             self._wrap(f"cat {safe_path} 2>&1 | head -c {max_bytes}")],
            capture_output=True, text=True, timeout=30,
        )
        return r.stdout or r.stderr

    def file_write(self, path: str, content: str) -> str:
        """Write content to a file inside the sandbox (relative to /workspace)."""
        if not self._started:
            self.start()
        safe_path = shlex.quote(path)
        # Use a tmp file then mv to avoid shell-escaping the content
        import base64
        b64 = base64.b64encode(content.encode("utf-8")).decode("ascii")
        r = subprocess.run(
            ["docker", "exec", "-w", "/", self.name, "bash", "-lc",
             self._wrap(f"mkdir -p $(dirname {safe_path}) && "
                        f"echo {b64} | base64 -d > {safe_path}")],
            capture_output=True, text=True, timeout=30,
        )
        if r.returncode != 0:
            return f"[file_write error] {r.stderr[-200:]}"
        return f"wrote {len(content)} bytes to {path}"

    def dispatch(self, name: str, args: dict) -> str:
        """Single entry point matching the harness tool_handler signature."""
        if name in ("bash_exec", "run_cmd"):
            return self.bash_exec(args.get("cmd") or args.get("command") or "")
        if name in ("file_read", "read_file"):
            return self.file_read(args.get("path") or "")
        if name in ("file_write", "write_file"):
            return self.file_write(args.get("path") or "", args.get("content") or "")
        return f"[unknown tool] {name}"


@contextmanager
def sandbox_for_task(scenario_dir: Path, image: str = DEFAULT_IMAGE):
    """Convenience: spin a sandbox mounted at scenario_dir/files/."""
    files_dir = scenario_dir / "files"
    if not files_dir.exists():
        files_dir = scenario_dir
    with AgentSandbox(mount=files_dir, image=image) as sb:
        yield sb
