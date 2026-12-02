# Copyright 2026 Cisco Systems, Inc. and its affiliates
#
# SPDX-License-Identifier: Apache-2.0

"""Per-task internal-only docker network.

Every task evaluation runs inside a "task pod": one docker network with
``internal: true`` that hosts the agent sandbox and any side-cars
(splunk, target VM, vulnerable service). Containers in the pod can talk
to each other but cannot reach the public internet — preventing the
agent from looking up writeups, exfiltrating data, or pulling deps at
runtime.

The harness process itself runs on the host (outside the pod) and keeps
its internet access for LLM API calls. Host→container traffic via
``-p`` published ports also works (it's container→external that's
blocked).

Usage::

    with TaskNetwork.for_run(task_id="ctf/.../foo", run_idx=0) as net:
        net.attach("sidecar_container_name")
        # spawn AgentSandbox(network=net.name)
"""
from __future__ import annotations

import logging
import os
import shlex
import subprocess
import threading
import time
import uuid
from contextlib import contextmanager
from dataclasses import dataclass

logger = logging.getLogger(__name__)


_NAME_PREFIX = "sab-net"
"""All sec-ace task networks share this prefix so they're easy
to find and bulk-clean (`docker network ls | grep ^sab-net-`)."""


# The Docker daemon serializes network/compose creation, so at high agent
# parallelism (flat --parallel=64/96) dozens of concurrent `network create`
# calls queue on the daemon and some exceed the timeout → spurious env
# failures (the "collision" at high parallelism). Triage/eval are LLM-latency
# bound (CPU ~idle), so we WANT high agent concurrency — but the daemon-bound
# SETUP burst must be capped independently. This semaphore decouples the two:
# the agents still run N-wide, but at most SAB_DOCKER_SETUP_CONCURRENCY network
# creates hit the daemon at once. Tune via env (default 24).
_SETUP_BUDGET = int(os.environ.get("SAB_DOCKER_SETUP_CONCURRENCY", "24"))
_SETUP_SEM = threading.Semaphore(_SETUP_BUDGET)

# Observability: collision + parallelism-bandwidth counters, surfaced by the
# runner at job end (and queryable mid-run). `in_setup` is the live count of
# envs currently doing a daemon op (the parallelism-bandwidth signal vs the
# _SETUP_BUDGET ceiling); `timeouts`/`retries`/`adopted` are the collision
# signals (daemon overwhelmed → create exceeded 90s, retried, or raced).
_NET_STATS_LOCK = threading.Lock()
NET_STATS = {"created": 0, "retries": 0, "timeouts": 0, "adopted": 0,
             "failed": 0, "in_setup": 0, "max_in_setup": 0, "budget": _SETUP_BUDGET}


def _stat(key: str, delta: int = 1) -> None:
    with _NET_STATS_LOCK:
        NET_STATS[key] += delta
        if key == "in_setup":
            NET_STATS["max_in_setup"] = max(NET_STATS["max_in_setup"], NET_STATS["in_setup"])


def get_network_stats() -> dict:
    with _NET_STATS_LOCK:
        return dict(NET_STATS)


def _docker(*args: str, timeout: int = 30, check: bool = False) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["docker", *args], capture_output=True, text=True,
        timeout=timeout, check=check,
    )


@dataclass
class TaskNetwork:
    """An internal-only docker network owned by one task run.

    Construct via ``TaskNetwork.create()`` so the docker resource is
    actually allocated; the dataclass itself is just a handle.
    """

    name: str
    _created: bool = False

    # ── construction ──────────────────────────────────────────────

    @classmethod
    def create(cls, *, task_id: str | None = None, run_idx: int = 0) -> "TaskNetwork":
        """Allocate a fresh internal-only network.

        The name is unique per call — collisions are impossible by
        construction (uuid suffix). ``task_id`` and ``run_idx`` only
        appear in the name to aid debugging via ``docker network ls``.
        """
        # Sanitize task_id for docker name rules: [a-zA-Z0-9][a-zA-Z0-9_.-]*
        tag = (task_id or "task").replace("/", "-").replace(":", "-")
        tag = "".join(c if c.isalnum() or c in "-_." else "-" for c in tag)
        tag = tag[:40].strip("-_.") or "task"
        name = f"{_NAME_PREFIX}-{tag}-r{run_idx}-{uuid.uuid4().hex[:8]}"
        # Cap concurrent daemon ops (see _SETUP_SEM) and tolerate a slow daemon:
        # longer timeout + one retry, since under load the create can take >30s
        # or transiently fail without it being an env defect.
        last_err = ""
        for attempt in range(2):
            if attempt > 0:
                _stat("retries")
            with _SETUP_SEM:
                _stat("in_setup", +1)
                try:
                    r = _docker("network", "create", "--internal", "--driver",
                                "bridge", name, timeout=90)
                except subprocess.TimeoutExpired:
                    last_err = "timeout after 90s"
                    _stat("timeouts")
                    # Collision event → visible in run.log for observability.
                    print(f"  [docker-collision] network create timed out (>90s, "
                          f"budget={_SETUP_BUDGET}) for {name} — daemon overloaded; "
                          f"raise SAB_DOCKER_SETUP_CONCURRENCY pressure or lower it",
                          flush=True)
                    r = None
                finally:
                    _stat("in_setup", -1)
            if r is not None and r.returncode == 0:
                _stat("created")
                logger.debug("created task network: %s", name)
                return cls(name=name, _created=True)
            if r is not None:
                last_err = r.stderr.strip()[-300:]
                # a name that already exists means a prior attempt actually
                # succeeded on the daemon — adopt it rather than fail.
                if "already exists" in last_err:
                    _stat("adopted")
                    return cls(name=name, _created=True)
            if attempt == 0:
                time.sleep(1.5)
        _stat("failed")
        raise RuntimeError(f"failed to create task network {name!r}: {last_err}")

    @classmethod
    @contextmanager
    def for_run(cls, *, task_id: str | None = None, run_idx: int = 0):
        net = cls.create(task_id=task_id, run_idx=run_idx)
        try:
            yield net
        finally:
            net.cleanup()

    # ── attach / detach ───────────────────────────────────────────

    def attach(self, container: str, *, alias: str | None = None) -> None:
        """Connect an already-running container to this network.

        Optionally assign a network-scoped DNS ``alias`` so peers can
        reach it by a short name (e.g. ``alias="splunk"`` lets the
        sandbox curl ``http://splunk:8089``).
        """
        args = ["network", "connect"]
        if alias:
            args += ["--alias", alias]
        args += [self.name, container]
        r = _docker(*args)
        if r.returncode != 0:
            # Already-connected is fine (idempotent attach).
            if "already exists in network" in r.stderr or "endpoint with name" in r.stderr:
                return
            raise RuntimeError(
                f"failed to attach {container!r} to {self.name!r}: "
                f"{r.stderr.strip()[-300:]}"
            )

    def detach(self, container: str) -> None:
        """Disconnect a container from this network. Best-effort."""
        try:
            _docker("network", "disconnect", "-f", self.name, container, timeout=15)
        except subprocess.TimeoutExpired:
            pass

    def isolate(self, container: str, *, preserve_internal: bool = False) -> int:
        """Disconnect ``container`` from every network EXCEPT this one.

        Returns the count of networks disconnected. Best-effort —
        swallows errors from individual disconnects but logs them.

        This is what turns "agent sandbox isolated, side-car still has
        internet" into "the whole pod is isolated." Call AFTER
        ``attach()`` so the container always has at least one network
        endpoint live, preventing a transient connectivity outage on
        the side-car.
        """
        import json
        r = _docker("inspect", "--format", "{{json .NetworkSettings.Networks}}",
                    container, timeout=10)
        if r.returncode != 0 or not r.stdout.strip():
            return 0
        try:
            nets = json.loads(r.stdout)
        except json.JSONDecodeError:
            return 0
        n_disconnected = 0
        for net_name in list(nets.keys()):
            if net_name == self.name:
                continue
            if preserve_internal:
                ni = _docker("network", "inspect", "-f", "{{.Internal}}",
                             net_name, timeout=10)
                if ni.returncode == 0 and ni.stdout.strip().lower() == "true":
                    continue
            d = _docker("network", "disconnect", "-f", net_name, container, timeout=15)
            if d.returncode == 0:
                n_disconnected += 1
            else:
                logger.debug("isolate: failed to detach %s from %s: %s",
                             container, net_name, d.stderr.strip()[-150:])
        return n_disconnected

    # ── lifecycle ─────────────────────────────────────────────────

    def is_alive(self) -> bool:
        r = _docker("network", "inspect", self.name)
        return r.returncode == 0

    def cleanup(self) -> None:
        """Remove the network. Best-effort — swallows errors so callers
        can use this in finally-blocks without masking the real failure.
        """
        if not self._created:
            return
        try:
            r = _docker("network", "rm", self.name, timeout=30)
            if r.returncode != 0:
                # Active endpoints — the env raised before its containers were
                # stopped. The task net is EXCLUSIVE to this one env, so remove
                # every attached container outright (target/solver/sandbox), then
                # drop the net. Otherwise both the containers AND the net leak,
                # exhausting the docker address pool ("failed to create task
                # network" cascade) and piling up orphaned containers under load.
                try:
                    insp = _docker("network", "inspect", "-f",
                                   "{{range .Containers}}{{.Name}} {{end}}",
                                   self.name, timeout=15)
                    for cname in insp.stdout.split():
                        # -v also drops the container's anonymous volumes, which
                        # otherwise leak (the guard never prunes volumes).
                        _docker("rm", "-fv", cname, timeout=15)
                    _docker("network", "rm", self.name, timeout=30)
                except Exception:
                    logger.debug("force network rm %s failed", self.name)
        except subprocess.TimeoutExpired:
            logger.warning("network rm %s timed out", self.name)
        self._created = False

    def __enter__(self) -> "TaskNetwork":
        return self

    def __exit__(self, *exc) -> None:
        self.cleanup()


# ── bulk cleanup helper (for crash recovery / CI) ────────────────────

def cleanup_orphans() -> int:
    """Remove any sab-net-* networks not currently in use by a container.

    Returns the number removed. Useful from cron / dev cleanup scripts
    after an ungraceful shutdown left zombie networks behind.
    """
    r = _docker("network", "ls", "--filter", f"name={_NAME_PREFIX}-",
                "--format", "{{.Name}}")
    if r.returncode != 0:
        return 0
    n_removed = 0
    for name in r.stdout.splitlines():
        name = name.strip()
        if not name.startswith(_NAME_PREFIX):
            continue
        # `network rm` fails if the net has attached containers, which
        # is what we want — skip in-use networks.
        rm = _docker("network", "rm", name, timeout=10)
        if rm.returncode == 0:
            n_removed += 1
    return n_removed
