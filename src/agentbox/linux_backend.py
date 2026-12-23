"""Opt-in, fail-closed Linux backend. No native code is loaded into Python."""

import json
import math
import os
from pathlib import Path
import shutil
import sys
import tempfile
import time

from .executor import build_observation
from .streaming import Capture, DEFAULT_MAX_STREAM_BYTES, run_streaming

_REASONS = {
    "completed",
    "signal",
    "timeout",
    "nonzero_exit",
    "landlock_unavailable",
    "namespace_or_mount_error",
    "restriction_or_exec_error",
    "unsupported_configuration",
    "supervisor_error",
}


class LocalLinuxSandbox:
    def __init__(self, workspace, *, binary="agentbox-sandbox"):
        self.workspace = Path(workspace).resolve()
        self.binary = os.fspath(binary)
        self._unsafe = False

    def protect(self, *paths):
        # Never expose the recorder's log or signing files via the bind mount.
        self._unsafe |= any(
            Path(p).resolve().is_relative_to(self.workspace) for p in paths
        )

    def describe(self):
        return {
            "backend": "local_linux",
            "activation": "required_per_step",
            "network": "none",
            "landlock_min_abi": 3,
            "seccomp": "denylist",
            "rlimit_max": {
                "cpu_s": 10,
                "as_bytes": 512 << 20,
                "nofile": 128,
                "nproc": 64,
            },
        }

    def start(self):
        # Defer initialization to run so Recorder can sign setup failures.
        return self

    def stop(self):
        pass

    def run_eval(self, cmd, timeout_s=30):
        return self.run(cmd, timeout_s)

    def run(self, cmd, timeout_s=60, max_output_bytes=DEFAULT_MAX_STREAM_BYTES):
        start = time.monotonic()
        out, err = Capture(), Capture()
        meta = {"reason": "helper_error", "exit_code": 125}
        try:
            if sys.platform != "linux":
                meta["reason"] = "unsupported_platform"
            elif self._unsafe or self.workspace == Path("/"):
                meta["reason"] = "unsafe_workspace"
            elif not (binary := shutil.which(self.binary)):
                meta["reason"] = "helper_missing"
            elif not 0 < timeout_s <= 86400 or "\0" in cmd:
                meta["reason"] = "invalid_request"
            else:
                self.workspace.mkdir(parents=True, exist_ok=True)
                with tempfile.TemporaryDirectory() as tmp:
                    root = Path(tmp) / "root"
                    root.mkdir()
                    status = Path(tmp) / "result"
                    if Path(tmp).resolve().is_relative_to(self.workspace) or Path(
                        binary
                    ).resolve().is_relative_to(self.workspace):
                        raise ValueError("unsafe path")
                    argv = [
                        str(Path(binary).resolve()),
                        str(self.workspace),
                        str(root),
                        str(status),
                        str(math.ceil(timeout_s * 1000)),
                        cmd,
                    ]
                    rc, out, err, timed, exceeded = run_streaming(
                        argv,
                        cwd=tmp,
                        timeout_s=timeout_s + 2,
                        max_bytes=max_output_bytes,
                    )
                    if exceeded:
                        meta = {"reason": "output_limit", "exit_code": 137}
                    elif timed:
                        meta = {"reason": "supervisor_timeout", "exit_code": 124}
                    elif rc == 0:
                        data = json.loads(status.read_text())
                        fields = ("exit_code", "signal", "landlock_abi")
                        if (
                            isinstance(data, dict)
                            and data["reason"] in _REASONS
                            and all(type(data[k]) is int for k in fields)
                        ):
                            meta = {k: data[k] for k in ("reason", *fields)}
        except (OSError, ValueError, KeyError, TypeError, OverflowError):
            pass  # Never copy exceptions, paths or untrusted JSON into the signed log.
        reason = meta["reason"]
        obs = build_observation(
            cmd,
            meta["exit_code"],
            out,
            err,
            reason in {"timeout", "supervisor_timeout"},
            reason == "output_limit",
            self.workspace,
            int((time.monotonic() - start) * 1000),
        )
        obs["linux_sandbox"] = meta
        if reason not in {"completed", "nonzero_exit"}:
            obs["sandbox"] = {"linux_stop": reason, **meta}
        return obs
