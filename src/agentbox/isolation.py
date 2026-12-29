"""Opt-in Recorder profiles. Trust the local Docker daemon and its runtime mapping."""
import json
import re
import subprocess
from pathlib import Path

from .docker_backend import DockerSandbox, container_user

_RUNTIMES = {"docker": "runc", "gvisor": "runsc"}


class IsolationRefused(RuntimeError):
    """Only fixed reason codes and validated runtime names may enter evidence."""

    def __init__(self, status: str, reason: str, runtime: str | None = None):
        super().__init__(f"Isolation refused ({status}, {reason})")
        self.status = status
        self.reason = reason
        self.runtime = runtime


def _docker(*args: str) -> str:
    return subprocess.run(
        ["docker", *args], check=True, capture_output=True, timeout=20,
        text=True, encoding="utf-8",
    ).stdout.strip()


def _validate(info: dict, box: DockerSandbox, runtime: str, readonly: bool) -> None:
    """Check live daemon fields, including types. Missing evidence never passes."""
    if info["Id"] != box.name:
        raise IsolationRefused("unknown", "wrong_container")
    host = info["HostConfig"]
    actual = host["Runtime"]
    if not isinstance(actual, str) or not re.fullmatch(r"[A-Za-z0-9_.-]{1,128}", actual):
        raise IsolationRefused("unknown", "invalid_runtime")
    if actual != runtime:
        raise IsolationRefused("mismatch", "wrong_runtime", actual)
    if info["State"]["Running"] is not True:
        raise IsolationRefused("unavailable", "not_running", actual)
    mounts = info["Mounts"]
    if not (
        host["NetworkMode"] == "none"
        and host["ReadonlyRootfs"] is True
        and host["Privileged"] is False
        and host["CapDrop"] in (["ALL"], ["CAP_ALL"])
        and host["CapAdd"] in (None, [])
        and host["SecurityOpt"] in (["no-new-privileges:true"], ["no-new-privileges=true"],
                                    ["no-new-privileges"])
        and host["Memory"] == host["MemorySwap"] == 512 * 1024**2
        and host["NanoCpus"] == 10**9
        and host["PidsLimit"] == 128
        and info["Config"]["User"] == box.user
        and isinstance(mounts, list) and len(mounts) == 1
        and mounts[0]["Type"] == "bind"
        and mounts[0]["Source"] == box.workspace
        and mounts[0]["Destination"] == "/workspace"
        and mounts[0]["RW"] is (not readonly)
    ):
        raise IsolationRefused("mismatch", "unsafe_controls", actual)


class ProductionProfile:
    """Recorder-owned container. Only the idle process runs before inspection."""

    def __init__(self, profile: str, workspace: str, protected: list[Path]):
        if profile not in _RUNTIMES:
            raise ValueError("isolation_profile must be 'docker' or 'gvisor'")
        self.profile = profile
        self.runtime = _RUNTIMES[profile]
        self.workspace = Path(workspace).resolve()
        self.protected = protected
        user = container_user()
        if "0" in user.split(":"):
            user = "1000:1000"
        self.box = DockerSandbox(str(self.workspace), user=user, resource_stats=False)

    def describe(self) -> dict:
        return {**self.box.describe(), "backend": self.profile, "profile": self.profile,
                "requested_runtime": self.runtime, "runtime_status": "requested",
                "runtime": None, "fallback": False}

    def prepare(self, *, readonly: bool = False) -> DockerSandbox:
        box = self.box
        if not box.started:
            try:
                if any(path.resolve().is_relative_to(self.workspace) for path in self.protected):
                    raise IsolationRefused("unavailable", "workspace_overlap")
                self.workspace.mkdir(parents=True, exist_ok=True)
                # Never send agent text, inherit an image entrypoint or pull an image here.
                cid = _docker(
                    "create", "--rm", "--pull=never", "--runtime", self.runtime,
                    *box._isolation_args("none"),
                    "-v", f"{self.workspace}:/workspace" + (":ro" if readonly else ":rw"),
                    *(["-e", "PYTEST_ADDOPTS=-o cache_dir=/tmp/.pytest_cache"] if readonly else []),
                    "-w", "/workspace", "--entrypoint", "/bin/sleep", box.image, "infinity",
                )
                if not re.fullmatch("[0-9a-f]{64}", cid):
                    raise IsolationRefused("unknown", "invalid_container_id")
                # Inspect, execute, collect metrics and remove by the same full ID.
                box.name = cid
                box.started = True
                _docker("start", cid)
                box._start_event_watcher()
            except (OSError, ValueError, subprocess.SubprocessError) as exc:
                raise IsolationRefused("unavailable", "launch_failed") from exc

        try:
            info = json.loads(_docker("inspect", "--type", "container", "--format", "{{json .}}", box.name))
            _validate(info, box, self.runtime, readonly)
        except (OSError, subprocess.SubprocessError, ValueError, TypeError, KeyError, RecursionError) as exc:
            raise IsolationRefused("unknown", "inspection_failed") from exc
        return box

    def run_eval(self, cmd: str, timeout_s: float = 30.0) -> dict:
        """A separate, verified, read-only container for each contract assertion."""
        evaluation = ProductionProfile(self.profile, str(self.workspace), self.protected)
        try:
            box = evaluation.prepare(readonly=True)
            obs = box.run(cmd, timeout_s)
            if obs["output_limit_exceeded"]:
                raise RuntimeError("Evaluation output limit exceeded")
            return {"exit_code": obs["exit_code"], "timed_out": obs["timed_out"],
                    "verified_runtime": self.runtime}
        except IsolationRefused:
            raise
        except Exception:
            # Contract failures are signed. Never embed daemon diagnostics.
            raise RuntimeError("Profile evaluation failed") from None
        finally:
            evaluation.stop()

    def stop(self) -> None:
        self.box.stop()
