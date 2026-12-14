"""Constrained subprocess execution runner with shell=False and timeouts."""

import shutil
import subprocess
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Sequence

from core.exceptions import ScannerExecutionError


@dataclass(frozen=True, slots=True)
class SubprocessResult:
    """Result returned by SubprocessRunner."""

    command: list[str]
    exit_code: int
    stdout: str
    stderr: str
    duration_ms: int


class SubprocessRunner:
    """Executes local CLI binaries safely without shell interpolation."""

    @staticmethod
    def resolve_binary(binary_name: str) -> str | None:
        """Locate an executable on PATH or verify an explicit file path."""
        candidate = Path(binary_name)
        if candidate.is_file():
            return str(candidate.resolve())
        return shutil.which(binary_name)

    @classmethod
    def run(
        cls,
        binary_name: str,
        args: Sequence[str],
        *,
        cwd: Path,
        timeout_seconds: int = 300,
        env: dict[str, str] | None = None,
    ) -> SubprocessResult:
        """Execute binary_name with explicit args (`shell=False`) and timeout."""
        resolved = cls.resolve_binary(binary_name)
        if not resolved:
            raise ScannerExecutionError(
                f"Scanner executable '{binary_name}' is not installed or not on PATH.",
                details={"binary": binary_name},
            )

        cmd = [resolved, *args]
        started = time.perf_counter()
        try:
            proc = subprocess.run(
                cmd,
                cwd=str(cwd),
                env=env,
                capture_output=True,
                text=True,
                timeout=timeout_seconds,
                shell=False,
                check=False,
            )
        except subprocess.TimeoutExpired as exc:
            raise ScannerExecutionError(
                f"Scanner '{binary_name}' timed out after {timeout_seconds}s.",
                details={"binary": binary_name, "timeout_seconds": timeout_seconds},
            ) from exc
        except OSError as exc:
            raise ScannerExecutionError(
                f"Failed to launch '{binary_name}': {exc}",
                details={"binary": binary_name},
            ) from exc

        elapsed_ms = int((time.perf_counter() - started) * 1000)
        return SubprocessResult(
            command=cmd,
            exit_code=proc.returncode,
            stdout=proc.stdout,
            stderr=proc.stderr,
            duration_ms=elapsed_ms,
        )
