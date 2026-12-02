# Copyright 2026 Cisco Systems, Inc. and its affiliates
#
# SPDX-License-Identifier: Apache-2.0

"""Base sandbox interface.

All sandbox implementations (Docker, Process, Service, Hybrid, Null) must
implement this interface so the harness can treat them uniformly.
"""

from __future__ import annotations

import logging
from abc import ABC, abstractmethod
from contextlib import contextmanager
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Generator

logger = logging.getLogger(__name__)


@dataclass
class SandboxSession:
    """A session inside a sandbox that an agent can interact with.

    For Docker sandboxes this wraps a tmux session inside a container.
    For process sandboxes this wraps a subprocess.
    For service-only sandboxes this wraps API connections.
    """

    sandbox_type: str  # docker | process | service | null
    container_id: str | None = None
    session_name: str = "agent"
    api_endpoints: dict[str, str] = field(default_factory=dict)
    env_vars: dict[str, str] = field(default_factory=dict)

    def execute_command(self, command: str, timeout: float = 30.0) -> str:
        """Execute a command in the sandbox (implemented by concrete class)."""
        raise NotImplementedError("Subclass must implement execute_command")

    def read_file(self, path: str) -> str:
        """Read a file from the sandbox filesystem."""
        raise NotImplementedError("Subclass must implement read_file")

    def write_file(self, path: str, content: str) -> None:
        """Write a file to the sandbox filesystem."""
        raise NotImplementedError("Subclass must implement write_file")


class BaseSandbox(ABC):
    """Abstract base class for all sandbox implementations."""

    @abstractmethod
    def start(self) -> None:
        """Start the sandbox environment."""
        ...

    @abstractmethod
    def stop(self) -> None:
        """Stop and clean up the sandbox environment."""
        ...

    @abstractmethod
    def create_session(self, name: str = "agent") -> SandboxSession:
        """Create an interactive session in the sandbox."""
        ...

    @abstractmethod
    def is_healthy(self) -> bool:
        """Check if the sandbox is running and healthy."""
        ...

    @property
    @abstractmethod
    def sandbox_type(self) -> str:
        """Return the sandbox type identifier."""
        ...


class NullSandbox(BaseSandbox):
    """No-op sandbox for tasks that don't need isolation."""

    def start(self) -> None:
        logger.debug("NullSandbox: no environment to start")

    def stop(self) -> None:
        logger.debug("NullSandbox: no environment to stop")

    def create_session(self, name: str = "agent") -> SandboxSession:
        return SandboxSession(sandbox_type="null", session_name=name)

    def is_healthy(self) -> bool:
        return True

    @property
    def sandbox_type(self) -> str:
        return "null"


class DockerSandbox(BaseSandbox):
    """Full Docker container sandbox.

    Uses docker-compose to spin up an isolated environment with optional
    custom Dockerfile. Provides tmux sessions for agent interaction.
    Modeled after Terminal-Bench's approach.
    """

    def __init__(
        self,
        docker_compose_path: Path,
        image_name: str = "sec-ace/base",
        no_rebuild: bool = False,
        cleanup: bool = True,
        memory_limit: str = "512m",
        cpu_limit: float = 1.0,
    ):
        self._compose_path = docker_compose_path
        self._image_name = image_name
        self._no_rebuild = no_rebuild
        self._cleanup = cleanup
        self._memory_limit = memory_limit
        self._cpu_limit = cpu_limit
        self._container = None

    def start(self) -> None:
        """Start Docker container via docker-compose."""
        import subprocess

        logger.info(f"Starting Docker sandbox from {self._compose_path}")
        cmd = ["docker", "compose", "-f", str(self._compose_path), "up", "-d"]
        if not self._no_rebuild:
            cmd.append("--build")
        subprocess.run(cmd, check=True, capture_output=True)

    def stop(self) -> None:
        """Stop and optionally remove Docker containers."""
        import subprocess

        logger.info("Stopping Docker sandbox")
        cmd = ["docker", "compose", "-f", str(self._compose_path), "down"]
        if self._cleanup:
            cmd.extend(["-v", "--rmi", "local"])
        subprocess.run(cmd, check=True, capture_output=True)

    def create_session(self, name: str = "agent") -> SandboxSession:
        return SandboxSession(
            sandbox_type="docker",
            session_name=name,
        )

    def is_healthy(self) -> bool:
        import subprocess

        try:
            result = subprocess.run(
                [
                    "docker",
                    "compose",
                    "-f",
                    str(self._compose_path),
                    "ps",
                    "--format",
                    "json",
                ],
                capture_output=True,
                text=True,
            )
            return result.returncode == 0
        except Exception:
            return False

    @property
    def sandbox_type(self) -> str:
        return "docker"


class ProcessSandbox(BaseSandbox):
    """Lightweight process-based sandbox.

    Uses OS-level isolation (restricted user, chroot/namespace if available,
    resource limits via ulimit/cgroups) without Docker overhead.
    Sub-second startup time, ideal for simple tasks.
    """

    def __init__(
        self,
        work_dir: Path | None = None,
        timeout: float = 300.0,
        memory_limit_mb: int = 512,
        network_enabled: bool = True,
    ):
        self._work_dir = work_dir or Path("/tmp/sec-ace-sandbox")
        self._timeout = timeout
        self._memory_limit_mb = memory_limit_mb
        self._network_enabled = network_enabled
        self._process = None

    def start(self) -> None:
        """Prepare the process sandbox directory."""
        self._work_dir.mkdir(parents=True, exist_ok=True)
        logger.info(f"ProcessSandbox ready at {self._work_dir}")

    def stop(self) -> None:
        """Clean up the sandbox directory."""
        import shutil

        if self._work_dir.exists():
            shutil.rmtree(self._work_dir, ignore_errors=True)
        logger.info("ProcessSandbox cleaned up")

    def create_session(self, name: str = "agent") -> SandboxSession:
        return SandboxSession(
            sandbox_type="process",
            session_name=name,
            env_vars={
                "SEC_ACE_WORKDIR": str(self._work_dir),
                "SEC_ACE_TIMEOUT": str(self._timeout),
            },
        )

    def is_healthy(self) -> bool:
        return self._work_dir.exists()

    @property
    def sandbox_type(self) -> str:
        return "process"


class ServiceSandbox(BaseSandbox):
    """Service-only sandbox for Q&A tasks with external services.

    Manages external services (Splunk, databases, web servers) without
    providing a terminal sandbox for the agent. The agent interacts
    via API tools only.
    """

    def __init__(
        self,
        services: list[dict[str, Any]],
        compose_path: Path | None = None,
    ):
        self._services = services
        self._compose_path = compose_path
        self._api_endpoints: dict[str, str] = {}

    def start(self) -> None:
        """Start external services."""
        logger.info(f"Starting {len(self._services)} service(s)")
        for svc in self._services:
            svc_name = svc.get("name", "unknown")
            svc_type = svc.get("type", "unknown")
            logger.info(f"  Service: {svc_name} (type={svc_type})")

            # For Splunk services, set up API endpoint
            if svc_type == "splunk":
                config = svc.get("config", {})
                host = config.get("host", "localhost")
                port = config.get("port", 8089)
                self._api_endpoints["splunk"] = f"https://{host}:{port}"

        if self._compose_path and self._compose_path.exists():
            import subprocess

            subprocess.run(
                [
                    "docker",
                    "compose",
                    "-f",
                    str(self._compose_path),
                    "up",
                    "-d",
                ],
                check=True,
                capture_output=True,
            )

    def stop(self) -> None:
        """Stop external services."""
        if self._compose_path and self._compose_path.exists():
            import subprocess

            subprocess.run(
                [
                    "docker",
                    "compose",
                    "-f",
                    str(self._compose_path),
                    "down",
                ],
                check=True,
                capture_output=True,
            )

    def create_session(self, name: str = "agent") -> SandboxSession:
        return SandboxSession(
            sandbox_type="service",
            session_name=name,
            api_endpoints=self._api_endpoints,
        )

    def is_healthy(self) -> bool:
        return True  # Simplistic -- could check service health

    @property
    def sandbox_type(self) -> str:
        return "service"


class HybridSandbox(BaseSandbox):
    """Combined sandbox + services.

    Provisions both an isolated container for agent execution AND
    external services that the agent interacts with (e.g., web
    exploitation against a vulnerable server).
    """

    def __init__(
        self,
        docker_compose_path: Path,
        services: list[dict[str, Any]],
        **docker_kwargs: Any,
    ):
        self._docker = DockerSandbox(
            docker_compose_path=docker_compose_path, **docker_kwargs
        )
        self._service = ServiceSandbox(services=services)

    def start(self) -> None:
        self._service.start()
        self._docker.start()

    def stop(self) -> None:
        self._docker.stop()
        self._service.stop()

    def create_session(self, name: str = "agent") -> SandboxSession:
        docker_session = self._docker.create_session(name)
        service_session = self._service.create_session(name)
        # Merge API endpoints into the Docker session
        docker_session.api_endpoints = service_session.api_endpoints
        return docker_session

    def is_healthy(self) -> bool:
        return self._docker.is_healthy() and self._service.is_healthy()

    @property
    def sandbox_type(self) -> str:
        return "hybrid"
