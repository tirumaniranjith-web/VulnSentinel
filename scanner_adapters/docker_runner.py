"""Isolated Docker container runner for sandboxed scanner execution."""

import shutil
import subprocess
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Sequence

from core.exceptions import ScannerExecutionError


@dataclass(frozen=True, slots=True)
class DockerRunResult:
    """Captured output from an isolated container invocation."""

    image: str
    exit_code: int
    stdout: str
    stderr: str
    duration_ms: int


class DockerRunner:
    """Runs containerized scanners with capability drops and resource limits."""

    @staticmethod
    def is_daemon_available(timeout_seconds: float = 1.5) -> tuple[bool, str]:
        """Check whether the docker CLI exists and the daemon responds."""
        docker_bin = shutil.which("docker")
        if not docker_bin:
            return False, "Docker CLI not found on PATH."
        try:
            proc = subprocess.run(
                [docker_bin, "info", "--format", "{{.ServerVersion}}"],
                capture_output=True,
                text=True,
                timeout=timeout_seconds,
                shell=False,
                check=False,
            )
        except (OSError, subprocess.TimeoutExpired) as exc:
            return False, f"Docker daemon probe failed: {exc}"

        if proc.returncode != 0:
            err = (proc.stderr or proc.stdout).strip() or "Docker daemon unreachable."
            return False, err
        return True, f"Docker Engine {proc.stdout.strip()}"

    @classmethod
    def image_exists(cls, image: str) -> bool:
        """Return True if the specified container image is pulled locally."""
        docker_bin = shutil.which("docker")
        if not docker_bin:
            return False
        try:
            proc = subprocess.run(
                [docker_bin, "image", "inspect", image],
                capture_output=True,
                text=True,
                timeout=5,
                shell=False,
                check=False,
            )
            return proc.returncode == 0
        except (OSError, subprocess.TimeoutExpired):
            return False

    @classmethod
    def run(
        cls,
        image: str,
        container_args: Sequence[str],
        *,
        work_dir: Path,
        network_mode: str = "none",
        memory_limit: str = "2g",
        cpu_limit: str = "2.0",
        timeout_seconds: int = 900,
    ) -> DockerRunResult:
        """Execute a container image with strict isolation flags."""
        ok, reason = cls.is_daemon_available()
        if not ok:
            raise ScannerExecutionError(
                f"Docker runtime unavailable for '{image}': {reason}",
                details={"image": image},
            )

        docker_bin = shutil.which("docker")
        assert docker_bin is not None

        cmd = [
            docker_bin,
            "run",
            "--rm",
            "--cap-drop=ALL",
            "--security-opt=no-new-privileges",
            f"--network={network_mode}",
            f"--memory={memory_limit}",
            f"--cpus={cpu_limit}",
            "-v",
            f"{work_dir.resolve()}:/workspace",
            "-w",
            "/workspace",
            image,
            *container_args,
        ]
        started = time.perf_counter()
        try:
            proc = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                timeout=timeout_seconds,
                shell=False,
                check=False,
            )
        except subprocess.TimeoutExpired as exc:
            raise ScannerExecutionError(
                f"Container '{image}' timed out after {timeout_seconds}s.",
                details={"image": image, "timeout_seconds": timeout_seconds},
            ) from exc
        except OSError as exc:
            raise ScannerExecutionError(
                f"Failed to invoke Docker for '{image}': {exc}",
                details={"image": image},
            ) from exc

        elapsed_ms = int((time.perf_counter() - started) * 1000)
        return DockerRunResult(
            image=image,
            exit_code=proc.returncode,
            stdout=proc.stdout,
            stderr=proc.stderr,
            duration_ms=elapsed_ms,
        )
