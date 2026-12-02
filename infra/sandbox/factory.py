# Copyright 2026 Cisco Systems, Inc. and its affiliates
#
# SPDX-License-Identifier: Apache-2.0

"""Sandbox factory -- selects the appropriate sandbox based on task config."""

from __future__ import annotations

from pathlib import Path

from infra.dataset.models import EnvironmentType, SandboxMode, Task
from infra.sandbox.base import (
    BaseSandbox,
    DockerSandbox,
    HybridSandbox,
    NullSandbox,
    ProcessSandbox,
    ServiceSandbox,
)


def create_sandbox(task: Task, task_dir: Path | None = None) -> BaseSandbox:
    """Create the appropriate sandbox for a task.

    Selection logic:
    - EnvironmentType.NONE   -> NullSandbox
    - EnvironmentType.SERVICE -> ServiceSandbox
    - EnvironmentType.SANDBOX -> DockerSandbox or ProcessSandbox
    - EnvironmentType.HYBRID  -> HybridSandbox (Docker + Services)
    """
    env = task.environment

    if env.type == EnvironmentType.NONE:
        return NullSandbox()

    if env.type == EnvironmentType.SERVICE:
        services = [s.model_dump() for s in env.services]
        compose_path = _find_compose(task_dir) if task_dir else None
        return ServiceSandbox(services=services, compose_path=compose_path)

    if env.type == EnvironmentType.SANDBOX:
        if env.sandbox.mode == SandboxMode.PROCESS:
            return ProcessSandbox(
                memory_limit_mb=int(env.sandbox.memory.rstrip("m")),
            )
        else:
            compose_path = _find_compose(task_dir)
            if not compose_path:
                raise FileNotFoundError(
                    f"Docker sandbox requested but no docker-compose.yaml "
                    f"found in {task_dir}"
                )
            return DockerSandbox(
                docker_compose_path=compose_path,
                image_name=env.sandbox.base_image,
                memory_limit=env.sandbox.memory,
                cpu_limit=env.sandbox.cpu,
            )

    if env.type == EnvironmentType.HYBRID:
        compose_path = _find_compose(task_dir)
        if not compose_path:
            raise FileNotFoundError(
                f"Hybrid sandbox requested but no docker-compose.yaml "
                f"found in {task_dir}"
            )
        services = [s.model_dump() for s in env.services]
        return HybridSandbox(
            docker_compose_path=compose_path,
            services=services,
            image_name=env.sandbox.base_image,
        )

    return NullSandbox()


def _find_compose(task_dir: Path | None) -> Path | None:
    """Find docker-compose.yaml in a task directory."""
    if not task_dir:
        return None
    for name in ("docker-compose.yaml", "docker-compose.yml", "compose.yaml"):
        path = task_dir / name
        if path.exists():
            return path
    return None
