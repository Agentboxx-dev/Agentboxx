"""Docker containers using a configured gVisor runtime (runsc)."""
from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import warnings
from functools import wraps
from typing import Any

from .docker_backend import (
    DEFAULT_IMAGE,
    DockerNotAvailable,
    DockerSandbox,
    docker_available,
)
from .streaming import DEFAULT_MAX_STREAM_BYTES


class GVisorNotAvailable(RuntimeError):
    """Raised when gVisor (runsc) runtime is not installed or configured in Docker."""


def gvisor_available(runtime: str = "runsc") -> bool:
    """Return True if gVisor (runsc) binary or Docker runtime is installed and configured."""
    # 1. Direct binary check on PATH
    if shutil.which(runtime) or shutil.which("runsc"):
        return True

    # 2. Check Docker daemon configured runtimes
    if docker_available():
        try:
            res = subprocess.run(
                ["docker", "info", "--format", "{{json .Runtimes}}"],
                capture_output=True,
                text=True,
                timeout=5,
            )
            if res.returncode == 0 and res.stdout.strip():
                try:
                    runtimes = json.loads(res.stdout.strip())
                    if isinstance(runtimes, dict) and (runtime in runtimes or "runsc" in runtimes or "gvisor" in runtimes):
                        return True
                except json.JSONDecodeError:
                    if runtime in res.stdout or "runsc" in res.stdout:
                        return True
        except (subprocess.SubprocessError, OSError):
            pass

    return False


class GVisorSandbox(DockerSandbox):
    """Request gVisor's user-space kernel through Docker's runtime selection."""

    def __init__(
        self,
        workspace: str = "./workspace-gvisor",
        image: str = DEFAULT_IMAGE,
        runtime: str = "runsc",
        network: str = "none",
        memory: str = "512m",
        cpus: str = "1",
        pids: int = 128,
        resource_stats: bool = True,
        user: str | None = None,
        egress_policy: Any = None,
        require_gvisor: bool = True,
        fallback_to_docker: bool = False,
    ) -> None:
        """Initialize GVisorSandbox configuration.

        Args:
            workspace: Host workspace directory mounted inside container.
            image: Docker base image (default: python:3.12-slim).
            runtime: Name of gVisor runtime configured in Docker (default: 'runsc').
            network: Network isolation mode ('none' by default).
            memory: Memory constraint limit.
            cpus: CPU quota allocation.
            pids: Maximum PID count limit.
            resource_stats: Collect per-step resource consumption metrics.
            user: Container execution user 'uid:gid'.
            egress_policy: Optional EgressPolicy proxy filter.
            require_gvisor: If True, raise GVisorNotAvailable if runtime is missing.
            fallback_to_docker: If True and gVisor is missing, fall back to standard Docker with warning.
        """
        super().__init__(
            workspace=workspace,
            image=image,
            network=network,
            memory=memory,
            cpus=cpus,
            pids=pids,
            resource_stats=resource_stats,
            user=user,
            egress_policy=egress_policy,
        )
        self.runtime = runtime
        self.require_gvisor = require_gvisor
        self.fallback_to_docker = fallback_to_docker
        self._active_runtime: str | None = None
        self._fallback = False

    def describe(self) -> dict[str, Any]:
        """Distinguish the requested container runtime from Docker's report."""
        desc = super().describe()
        runtime = self._active_runtime if self.started else self.runtime
        fallback = self.started and self._fallback
        # A custom Docker runtime name alone cannot establish a kernel model.
        gvisor = not fallback and runtime in ("runsc", "gvisor")
        desc.update(
            backend="gvisor" if gvisor else "docker",
            requested_runtime=self.runtime,
            runtime=runtime,
            runtime_status="requested" if not self.started else ("inspected" if runtime else "unknown"),
            fallback=fallback,
            isolation_level="kernel_userspace" if gvisor else "container_cgroups",
            # Legacy user-space kernel flag, never a hardware isolation claim.
            virtualized=gvisor,
        )
        return desc

    def _inspect_runtime(self) -> str | None:
        """Read just the runtime name, without logging raw daemon output."""
        try:
            result = subprocess.run(
                ["docker", "inspect", "--format", "{{.HostConfig.Runtime}}", self.name],
                capture_output=True, text=True, timeout=5,
            )
        except (OSError, subprocess.SubprocessError, UnicodeError):
            return None
        name = result.stdout.strip()
        if result.returncode == 0 and re.fullmatch(r"[A-Za-z0-9_.-]{1,128}", name):
            return name
        return None

    def start(self) -> None:
        """Start container under gVisor (runsc) user-space kernel."""
        if not docker_available():
            raise DockerNotAvailable("Docker is not running or not installed.")

        fallback = False
        if self.runtime == "runc" or not gvisor_available(self.runtime):
            if self.fallback_to_docker:
                warnings.warn(
                    f"gVisor runtime '{self.runtime}' not available; falling back to standard Docker runtime.",
                    UserWarning,
                    stacklevel=2,
                )
                fallback = True
            elif self.require_gvisor:
                raise GVisorNotAvailable(
                    f"gVisor runtime '{self.runtime}' is not installed or configured in Docker. "
                    "Install runsc (https://gvisor.dev/docs/user_guide/install/) or pass fallback_to_docker=True."
                )

        os.makedirs(self.workspace, exist_ok=True)
        if self.egress_policy:
            from .egress_proxy import EgressProxy

            self._egress_proxy = EgressProxy(self.egress_policy)
            self._egress_proxy.start()

        network = "bridge" if (self.egress_policy and self.network == "none") else self.network
        cmd = [
            "docker",
            "run",
            "-d",
            "--rm",
            "--name",
            self.name,
            "--network",
            network,
            "--read-only",
            "--tmpfs",
            "/tmp:rw,noexec,nosuid,size=64m,mode=1777",
            "--cap-drop",
            "ALL",
            "--security-opt",
            "no-new-privileges:true",
            "--pids-limit",
            str(self.pids),
            "--memory",
            self.memory,
            "--memory-swap",
            self.memory,
            "--cpus",
            str(self.cpus),
            "--user",
            self.user,
            "-e",
            "HOME=/tmp",
            "-w",
            "/workspace",
            "-v",
            f"{self.workspace}:/workspace",
        ]

        if not fallback:
            cmd.extend(["--runtime", self.runtime])

        if self.egress_policy:
            cmd.extend(
                [
                    "-e",
                    f"HTTP_PROXY=http://127.0.0.1:{self._egress_proxy.port}",
                    "-e",
                    f"HTTPS_PROXY=http://127.0.0.1:{self._egress_proxy.port}",
                    "-e",
                    f"http_proxy=http://127.0.0.1:{self._egress_proxy.port}",
                    "-e",
                    f"https_proxy=http://127.0.0.1:{self._egress_proxy.port}",
                ]
            )

        cmd.extend([self.image, "tail", "-f", "/dev/null"])

        try:
            subprocess.run(cmd, check=True, capture_output=True, text=True)
        except subprocess.CalledProcessError as e:
            err = (e.stderr or "").strip()
            if "unknown flag: --runtime" in err or "Unknown runtime" in err or self.runtime in err:
                raise GVisorNotAvailable(
                    f"Docker failed to start with runtime '{self.runtime}': {err}"
                ) from e
            raise RuntimeError(f"Failed to start gVisor container: {err}") from e

        self._fallback = fallback
        self._active_runtime = self._inspect_runtime()
        self.started = True
        if not fallback and self._active_runtime and self._active_runtime != self.runtime:
            self.stop()
            raise GVisorNotAvailable("Docker reported a different runtime than the one requested.")
        self._start_event_watcher()

    def run(
        self,
        cmd: str,
        timeout_s: int = 60,
        max_output_bytes: int = DEFAULT_MAX_STREAM_BYTES,
    ) -> dict[str, Any]:
        """Include this launch's runtime metadata in the signed step."""
        obs = super().run(cmd, timeout_s, max_output_bytes)
        obs["isolation"] = self.describe()
        return obs


class MicroVMSandbox(GVisorSandbox):
    """Deprecated compatibility name for GVisorSandbox. No guest VM is created."""

    @wraps(GVisorSandbox.__init__)
    def __init__(self, *args, **kwargs):
        warnings.warn(
            "MicroVMSandbox is deprecated and does not create a VM. "
            "Use GVisorSandbox for gVisor containers.",
            DeprecationWarning,
            stacklevel=2,
        )
        super().__init__(*args, **kwargs)
