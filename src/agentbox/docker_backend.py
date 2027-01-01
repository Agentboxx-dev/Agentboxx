"""Run agent commands inside an isolated Docker container (v0.2).

The signing key and log files stay on the HOST. The container only sees
the workspace folder, has no network by default, a read-only filesystem,
no Linux capabilities, and resource limits.
"""
import os
import subprocess
import threading
import time
import uuid
from typing import Any

from .executor import build_observation
from .sandbox_stats import EventCounter, parse_state, parse_stats
from .streaming import DEFAULT_MAX_STREAM_BYTES, run_streaming

DEFAULT_IMAGE = "python:3.12-slim"


class DockerNotAvailable(RuntimeError):
    pass


def container_user() -> str:
    """The uid:gid the container runs as.

    Unix: the host user, so the mounted workspace stays writable.
    Windows has no uid or gid. Docker Desktop makes bind mounts writable for any user,
    so a fixed non-root user is used. The sandbox is never run as root by default.
    """
    getuid, getgid = getattr(os, "getuid", None), getattr(os, "getgid", None)
    if getuid and getgid:
        return f"{getuid()}:{getgid()}"
    return "1000:1000"


def docker_available() -> bool:
    try:
        r = subprocess.run(["docker", "info"], capture_output=True, timeout=20)
        return r.returncode == 0
    except (OSError, subprocess.TimeoutExpired):
        return False


class DockerSandbox:
    """Hardened Docker container sandbox.

    Commands run as a non-root user in a container with disabled network,
    read-only root filesystem, dropped Linux capabilities, and resource limits.
    The signing key and log files remain strictly on the host.
    """

    def __init__(
        self,
        workspace: str = "./workspace-docker",
        image: str = DEFAULT_IMAGE,
        network: str = "none",
        memory: str = "512m",
        cpus: str = "1",
        pids: int = 128,
        resource_stats: bool = True,
        user: str | None = None,
        egress_policy: Any = None,
    ) -> None:
        """Initialize the Docker sandbox configuration.

        Args:
            workspace: Host workspace directory mounted to /workspace inside container.
            image: Docker container base image.
            network: Docker network mode ('none', 'bridge', etc.).
            memory: Memory limit constraint (e.g. '512m').
            cpus: CPU quota allocation.
            pids: Maximum PID count limit.
            resource_stats: Whether to collect per-step resource consumption stats.
            user: Container execution user in 'uid:gid' format.
            egress_policy: Optional EgressPolicy for outbound connection filtering.
        """
        self.workspace = os.path.abspath(workspace)
        self.image, self.network = image, network
        self.memory, self.cpus, self.pids = memory, cpus, pids
        self.name = f"agentbox-{uuid.uuid4().hex[:8]}"
        self.started = False
        self.resource_stats = resource_stats   # adds about a second per step
        self.user = user or container_user()   # "uid:gid"; override if needed
        self.events = EventCounter()
        self._events_proc = None
        self.egress_policy = egress_policy
        self._egress_proxy = None

    def describe(self) -> dict[str, Any]:
        """Return a dict describing the sandbox configuration and isolation parameters."""
        desc = {"backend": "docker", "image": self.image, "network": self.network,
                "memory": self.memory, "cpus": self.cpus, "pids_limit": self.pids,
                "read_only_rootfs": True, "cap_drop": "ALL", "resource_stats": self.resource_stats, "user": self.user}
        if self.egress_policy:
            desc["egress"] = self.egress_policy.to_dict()
        return desc

    def _isolation_args(self, network: str) -> list[str]:
        """Shared container controls for manual and profiled launches."""
        return [
            "--network", network,
            "--read-only",
            "--tmpfs", "/tmp:rw,noexec,nosuid,size=64m,mode=1777",
            "--cap-drop", "ALL",
            "--security-opt", "no-new-privileges:true",
            "--pids-limit", str(self.pids),
            "--memory", self.memory, "--memory-swap", self.memory,
            "--cpus", str(self.cpus),
            "--user", self.user,
            "-e", "HOME=/tmp",
        ]

    def start(self) -> None:
        """Start the Docker container and background event watcher.

        Raises:
            DockerNotAvailable: If Docker is not installed or the daemon is unavailable.
        """
        if not docker_available():
            raise DockerNotAvailable("Docker is not running or not installed.")
        os.makedirs(self.workspace, exist_ok=True)
        if self.egress_policy:
            from .egress_proxy import EgressProxy
            self._egress_proxy = EgressProxy(self.egress_policy)
            self._egress_proxy.start()
        network = "bridge" if (self.egress_policy and self.network == "none") else self.network
        cmd = [
            "docker", "run", "-d", "--rm", "--name", self.name,
            *self._isolation_args(network),
        ]
        if self._egress_proxy:
            proxy_url = f"http://host.docker.internal:{self._egress_proxy.port}"
            cmd.extend([
                "--add-host=host.docker.internal:host-gateway",
                "-e", f"HTTP_PROXY={proxy_url}",
                "-e", f"HTTPS_PROXY={proxy_url}",
                "-e", f"http_proxy={proxy_url}",
                "-e", f"https_proxy={proxy_url}",
                "-e", "NO_PROXY=localhost,127.0.0.1",
            ])
        cmd.extend([
            "-v", f"{self.workspace}:/workspace",
            "-w", "/workspace",
            self.image, "sleep", "infinity",
        ])
        r = subprocess.run(cmd, capture_output=True, text=True)
        if r.returncode != 0:
            if self._egress_proxy:
                self._egress_proxy.stop()
                self._egress_proxy = None
            raise DockerNotAvailable(f"Could not start container: {r.stderr.strip()}")
        self.started = True
        self._start_event_watcher()

    def stop(self) -> None:
        """Stop and remove the running container and egress proxy."""
        if self.started:
            self._stop_event_watcher()
            subprocess.run(["docker", "rm", "-f", self.name], capture_output=True)
            self.started = False
        if self._egress_proxy:
            self._egress_proxy.stop()
            self._egress_proxy = None

    def _start_event_watcher(self):
        """Follow `docker events` for this container (host side, so the agent cannot touch it)."""
        since = str(int(time.time()) - 2)     # --since avoids missing events during start-up
        try:
            proc = subprocess.Popen(
                ["docker", "events", "--since", since, "--filter", f"container={self.name}",
                 "--format", "{{json .}}"],
                stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True)
        except OSError:
            return
        self._events_proc = proc

        def pump():
            for line in proc.stdout:
                self.events.feed(line)

        threading.Thread(target=pump, daemon=True).start()

    def _stop_event_watcher(self):
        if self._events_proc is not None:
            self._events_proc.terminate()
            self._events_proc = None

    def _snapshot(self, oom_before: int, code: int, exceeded: bool) -> dict:
        """What Docker says about the container after a step. Never raises."""
        snap: dict = {}
        try:
            r = subprocess.run(["docker", "inspect", "--format", "{{json .State}}", self.name],
                               capture_output=True, text=True, timeout=15)
            snap.update(parse_state(r.stdout))
        except (OSError, subprocess.TimeoutExpired):
            pass
        if self.resource_stats and snap.get("running", True):
            try:
                r = subprocess.run(["docker", "stats", "--no-stream", "--format", "{{json .}}", self.name],
                                   capture_output=True, text=True, timeout=30)
                lines = r.stdout.strip().splitlines()
                snap.update(parse_stats(lines[0] if lines else ""))
            except (OSError, subprocess.TimeoutExpired):
                pass
        if code == 137 and not exceeded:        # a kill: give the OOM event a moment to arrive
            deadline = time.monotonic() + 2.0
            while self.events.count("oom") == oom_before and time.monotonic() < deadline:
                time.sleep(0.1)
        snap["oom_events"] = self.events.count("oom") - oom_before
        return snap

    def _kill_stragglers(self):
        """Kill everything in the container except PID 1 (the idle `sleep`)."""
        try:
            subprocess.run(["docker", "exec", self.name, "sh", "-c", 'for p in /proc/[0-9]*; do pid=${p#/proc/}; if [ "$pid" -gt 1 ] && [ "$pid" != "$$" ]; then kill -9 "$pid" 2>/dev/null; fi; done'],
                           capture_output=True, timeout=15)
        except (OSError, subprocess.TimeoutExpired):
            pass

    def run(
        self,
        cmd: str,
        timeout_s: int = 60,
        max_output_bytes: int = DEFAULT_MAX_STREAM_BYTES,
    ) -> dict[str, Any]:
        """Execute a shell command inside the container and return the observation dict.

        Args:
            cmd: Command string executed with bash inside container.
            timeout_s: Execution timeout in seconds.
            max_output_bytes: Maximum output bytes before stream truncation.

        Returns:
            dict[str, Any]: Observation dict containing stdout, stderr, exit code, and metrics.
        """
        if not self.started:
            raise RuntimeError("Call start() before run().")
        argv = ["docker", "exec", "-w", "/workspace", self.name,
                "timeout", "-k", "2", str(timeout_s),
                "bash", "--noprofile", "--norc", "-c", cmd]
        oom_before = self.events.count("oom")
        t0 = time.monotonic()
        # The in-container `timeout` is the normal deadline (exit 124); the host-side
        # deadline is a backstop if `docker exec` itself hangs.
        code, out, err, timed_out, exceeded = run_streaming(
            argv, cwd=None, timeout_s=timeout_s + 10, max_bytes=max_output_bytes,
            cleanup=self._kill_stragglers)
        obs = build_observation(cmd, code, out, err, timed_out or code == 124, exceeded,
                                self.workspace, int((time.monotonic() - t0) * 1000))
        obs["sandbox"] = self._snapshot(oom_before, code, exceeded)
        if self._egress_proxy:
            obs["egress_events"] = self._egress_proxy.drain_events()
        return obs

    def run_eval(self, cmd: str, timeout_s: float = 30.0) -> dict:
        """Run an assertion command in a fresh, isolated ephemeral container."""
        return run_eval_container(
            cmd=cmd,
            workspace=self.workspace,
            image=self.image,
            timeout_s=timeout_s,
            memory=self.memory,
            cpus=self.cpus,
            pids=self.pids,
            user=self.user,
        )


def run_eval_container(
    cmd: str,
    workspace: str | os.PathLike,
    image: str = DEFAULT_IMAGE,
    timeout_s: float = 30.0,
    memory: str = "512m",
    cpus: str = "1",
    pids: int = 128,
    user: str | None = None,
) -> dict:
    """Execute a contract assertion command in a fresh, isolated ephemeral container.

    Security guarantees:
      - Ephemeral container with --rm; never reuses the agent's live container.
      - Workspace mounted strictly read-only (:ro).
      - Network completely disabled (--network none).
      - Linux capabilities dropped (--cap-drop ALL) and no-new-privileges:true.
      - Read-only rootfs with isolated tmpfs /tmp (size=64m, noexec, nosuid).
      - Strict memory, swap, cpu, and pids limits.
    """
    if not docker_available():
        raise DockerNotAvailable("Docker is not running or not installed.")

    ws = os.path.abspath(str(workspace))
    container_name = f"agentbox-eval-{uuid.uuid4().hex[:8]}"
    u = user or container_user()

    docker_cmd = [
        "docker", "run", "--rm",
        "--name", container_name,
        "--network", "none",
        "--read-only",
        "--tmpfs", "/tmp:rw,noexec,nosuid,size=64m,mode=1777",
        "--cap-drop", "ALL",
        "--security-opt", "no-new-privileges:true",
        "--pids-limit", str(pids),
        "--memory", memory, "--memory-swap", memory,
        "--cpus", str(cpus),
        "--user", u,
        "-e", "HOME=/tmp",
        "-e", "PYTEST_ADDOPTS=-o cache_dir=/tmp/.pytest_cache",
        "-v", f"{ws}:/workspace:ro",
        "-w", "/workspace",
        image,
        "bash", "--noprofile", "--norc", "-c", cmd,
    ]

    t0 = time.monotonic()
    try:
        proc = subprocess.run(
            docker_cmd,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout_s + 10,
        )
        duration_ms = int((time.monotonic() - t0) * 1000)
        return {
            "exit_code": proc.returncode,
            "stdout": proc.stdout,
            "stderr": proc.stderr,
            "timed_out": False,
            "duration_ms": duration_ms,
        }
    except subprocess.TimeoutExpired:
        subprocess.run(["docker", "rm", "-f", container_name], capture_output=True)
        return {
            "exit_code": 124,
            "stdout": "",
            "stderr": f"Command timed out after {timeout_s}s",
            "timed_out": True,
            "duration_ms": int((time.monotonic() - t0) * 1000),
        }
    except Exception as e:
        return {
            "exit_code": 1,
            "stdout": "",
            "stderr": str(e),
            "timed_out": False,
            "duration_ms": int((time.monotonic() - t0) * 1000),
        }
