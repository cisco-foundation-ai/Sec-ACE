# Copyright 2026 Cisco Systems, Inc. and its affiliates
#
# SPDX-License-Identifier: Apache-2.0

"""Terminal tools — bash_exec, file_read, file_write.

These tools execute inside the sandbox (Docker container, process sandbox,
or host) and return text output suitable for an LLM agent's observation.
"""

from __future__ import annotations

import asyncio
import os
from pathlib import Path
from typing import Optional

# Maximum bytes of command output before truncation (matches KIRA's 30 KB cap).
OUTPUT_CAP = 30_000


async def bash_exec(
    command: str,
    *,
    timeout: int = 30,
    cwd: Optional[str] = None,
) -> str:
    """Execute a bash command and return stdout + stderr.

    Args:
        command: Shell command to execute.
        timeout: Timeout in seconds (default 30).
        cwd: Working directory (default: current).

    Returns:
        Combined stdout/stderr output (capped at OUTPUT_CAP bytes).
    """
    try:
        proc = await asyncio.create_subprocess_shell(
            command,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.STDOUT,
            cwd=cwd,
        )
        stdout, _ = await asyncio.wait_for(proc.communicate(), timeout=timeout)
        output = stdout.decode("utf-8", errors="replace")

        if len(output) > OUTPUT_CAP:
            output = output[:OUTPUT_CAP] + f"\n\n... [output truncated at {OUTPUT_CAP} bytes]"

        if proc.returncode != 0:
            output += f"\n[exit code: {proc.returncode}]"

        return output or "(no output)"

    except asyncio.TimeoutError:
        return f"[ERROR] Command timed out after {timeout}s"
    except Exception as e:
        return f"[ERROR] {e}"


async def file_read(path: str, *, max_bytes: int = OUTPUT_CAP) -> str:
    """Read the contents of a file.

    Args:
        path: File path to read.
        max_bytes: Maximum bytes to read (default: OUTPUT_CAP).

    Returns:
        File contents (or error message).
    """
    try:
        p = Path(path).expanduser()
        if not p.exists():
            return f"[ERROR] File not found: {path}"
        if not p.is_file():
            return f"[ERROR] Not a file: {path}"

        size = p.stat().st_size
        content = p.read_text(errors="replace")

        if len(content) > max_bytes:
            content = content[:max_bytes] + f"\n\n... [file truncated, total size: {size} bytes]"

        return content or "(empty file)"

    except Exception as e:
        return f"[ERROR] {e}"


async def file_write(path: str, content: str) -> str:
    """Write content to a file.

    Args:
        path: File path to write.
        content: Content to write.

    Returns:
        Success message or error.
    """
    try:
        p = Path(path).expanduser()
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(content)
        return f"Wrote {len(content)} bytes to {path}"
    except Exception as e:
        return f"[ERROR] {e}"
