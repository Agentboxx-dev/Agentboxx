"""Unit and integration tests for the Docker gVisor backend."""
import json
import subprocess
from unittest.mock import Mock

import pytest
from agentbox import (
    GVisorNotAvailable,
    GVisorSandbox,
    MicroVMSandbox,
    Recorder,
    gvisor_available,
)
from agentbox.signer import load_or_create_key, verify_log


def test_gvisor_available_boolean_check():
    """Verify gvisor_available() returns a boolean and does not crash."""
    available = gvisor_available()
    assert isinstance(available, bool)


def test_gvisor_sandbox_descriptor():
    """An unstarted container describes the requested configuration only."""
    sb = GVisorSandbox(
        workspace="./ws",
        image="python:3.12-slim",
        runtime="runsc",
        memory="1g",
        cpus="2",
    )
    desc = sb.describe()
    assert desc["runtime_status"] == "requested"
    assert desc["backend"] == "gvisor"
    assert desc["runtime"] == "runsc"
    assert desc["virtualized"] is True
    assert desc["isolation_level"] == "kernel_userspace"
    assert desc["read_only_rootfs"] is True
    assert desc["cap_drop"] == "ALL"
    assert desc["memory"] == "1g"
    assert desc["cpus"] == "2"


def test_microvm_sandbox_descriptor():
    """The legacy public import selects the same container as GVisorSandbox."""
    with pytest.warns(DeprecationWarning, match="does not create a VM"):
        sb = MicroVMSandbox("./ws", memory="1g")
    assert sb.describe() == GVisorSandbox("./ws", memory="1g").describe()
    assert sb.describe()["backend"] == "gvisor"
    assert sb.describe()["runtime"] == "runsc"


def test_gvisor_not_available_raises_when_required(monkeypatch):
    """When gVisor is not present and require_gvisor=True, start() raises GVisorNotAvailable."""
    monkeypatch.setattr("agentbox.gvisor_backend.docker_available", lambda: True)
    monkeypatch.setattr("agentbox.gvisor_backend.gvisor_available", lambda rt: False)

    sb = GVisorSandbox(workspace="./ws", require_gvisor=True, fallback_to_docker=False)
    with pytest.raises(GVisorNotAvailable, match="not installed or configured"):
        sb.start()


def test_gvisor_fallback_to_docker_mode(monkeypatch):
    """When fallback_to_docker=True and gVisor is missing, falls back with a warning."""
    monkeypatch.setattr("agentbox.gvisor_backend.docker_available", lambda: True)
    monkeypatch.setattr("agentbox.gvisor_backend.gvisor_available", lambda rt: False)

    calls = []

    def mock_run(cmd, **kwargs):
        calls.append(cmd)
        class Dummy:
            returncode = 0
            stdout = "runc" if cmd[1] == "inspect" else ""
            stderr = ""
        return Dummy()

    monkeypatch.setattr("subprocess.run", mock_run)

    sb = GVisorSandbox(workspace="./ws", fallback_to_docker=True)
    monkeypatch.setattr(sb, "_start_event_watcher", lambda: None)
    with pytest.warns(UserWarning, match="falling back to standard Docker"):
        sb.start()

    assert sb.started is True
    assert sb.describe()["runtime_status"] == "inspected"
    run_cmd = calls[0]
    assert "--runtime" not in run_cmd

    assert sb.describe()["runtime"] == "runc"
    assert sb.describe()["fallback"] is True
    assert sb.describe()["backend"] == "docker"
    assert sb.describe()["virtualized"] is False
    sb.stop()


def test_recorder_records_gvisor_request_in_signed_log(tmp_path):
    """Recorder records gVisor isolation parameters into signed session.start and verifies."""
    class FakeGVisor(GVisorSandbox):
        def start(self):
            self.started = True

        def run(self, cmd, timeout_s=60, **_):
            return {
                "exit_code": 0,
                "stdout": {"text": "hello from gvisor", "total_bytes": 19, "truncated": False},
                "stderr": {"text": "", "total_bytes": 0, "truncated": False},
                "duration_ms": 15,
                "timed_out": False,
                "output_limit_exceeded": False,
                "command": cmd,
                "command_fingerprint": "fp123",
                "error_signature": None,
                "error_class": None,
                "workspace_hash": "ws_hash",
                "redactions": {},
            }

        def stop(self):
            self.started = False

    sb = FakeGVisor(workspace=str(tmp_path / "ws"))
    key_path = tmp_path / "key"
    rec = Recorder("gvisor-audit-sess", workspace=str(tmp_path / "ws"), log_dir=str(tmp_path / "runs"),
                   key_path=key_path, sandbox=sb)

    out = rec.run("echo test")
    assert out["observation"]["stdout"]["text"] == "hello from gvisor"
    rec.close()

    lines = [json.loads(line) for line in rec.log_path.read_text(encoding="utf-8").splitlines()]
    start_event = next(r for r in lines if r["event"]["event_type"] == "session.start")

    isolation = start_event["event"]["data"]["isolation"]
    assert isolation["runtime_status"] == "requested"
    assert isolation["backend"] == "gvisor"
    assert isolation["runtime"] == "runsc"
    assert isolation["virtualized"] is True
    assert isolation["isolation_level"] == "kernel_userspace"

    problems, incomplete = verify_log(rec.log_path, load_or_create_key(key_path))
    assert not problems and not incomplete


@pytest.fixture
def docker_runtime(monkeypatch):
    """Exercise real start/stop logic with controlled Docker responses."""
    available = Mock(return_value=True)
    inspect = Mock(return_value="runsc")
    launches = []

    def docker(argv, **kwargs):
        if argv[1] == "run":
            launches.append(argv)
        if argv[1] == "inspect":
            assert argv[3] == "{{.HostConfig.Runtime}}"
            return subprocess.CompletedProcess(argv, 0, stdout=inspect())
        return subprocess.CompletedProcess(argv, 0, stdout="")

    monkeypatch.setattr("agentbox.gvisor_backend.docker_available", lambda: True)
    monkeypatch.setattr("agentbox.gvisor_backend.gvisor_available", available)
    monkeypatch.setattr(GVisorSandbox, "_start_event_watcher", lambda self: None)
    monkeypatch.setattr(subprocess, "run", docker)
    return available, inspect, launches


def test_fallback_uses_docker_default_and_resets_on_restart(tmp_path, docker_runtime):
    available, inspect, launches = docker_runtime
    available.side_effect = [False, True]
    inspect.side_effect = ["custom-default", "runsc"]
    with pytest.warns(DeprecationWarning):
        sb = MicroVMSandbox(str(tmp_path), fallback_to_docker=True)
    with pytest.warns(UserWarning, match="falling back"):
        sb.start()
    assert "--runtime" not in launches[0]
    assert sb.describe()["backend"] == "docker"
    assert sb.describe()["runtime"] == "custom-default"
    assert sb.describe()["requested_runtime"] == "runsc"
    sb.stop()
    assert sb.describe()["runtime_status"] == "requested"
    sb.start()
    assert launches[1][launches[1].index("--runtime") + 1] == "runsc"
    assert sb.describe()["backend"] == "gvisor"
    assert sb.describe()["runtime"] == "runsc"
    assert sb.describe()["fallback"] is False
    sb.stop()


@pytest.mark.parametrize("response", ["", "<no value>", "unexpected\noutput", OSError()])
def test_unavailable_runtime_metadata_is_unknown(tmp_path, docker_runtime, response):
    _, inspect, _ = docker_runtime
    inspect.side_effect = [response]
    sb = GVisorSandbox(str(tmp_path))
    sb.start()
    assert sb.describe()["runtime_status"] == "unknown"
    assert sb.describe()["runtime"] is None
    assert sb.describe()["backend"] == "docker"
    assert sb.describe()["virtualized"] is False
    sb.stop()


def test_mismatched_runtime_refuses_execution(tmp_path, docker_runtime):
    _, inspect, _ = docker_runtime
    inspect.return_value = "runc"
    sb = GVisorSandbox(str(tmp_path))
    with pytest.raises(GVisorNotAvailable, match="different runtime"):
        sb.start()
    assert not sb.started
    assert sb.describe()["runtime_status"] == "requested"


def test_strict_mode_rejects_plain_runc(tmp_path, docker_runtime):
    _, _, launches = docker_runtime
    sb = GVisorSandbox(str(tmp_path), runtime="runc")
    with pytest.raises(GVisorNotAvailable):
        sb.start()
    assert launches == []


def test_custom_runtime_does_not_claim_gvisor(tmp_path, docker_runtime):
    _, inspect, launches = docker_runtime
    inspect.return_value = "custom"
    sb = GVisorSandbox(str(tmp_path), runtime="custom")
    sb.start()
    assert launches[0][launches[0].index("--runtime") + 1] == "custom"
    assert sb.describe()["runtime"] == "custom"
    assert sb.describe()["backend"] == "docker"
    sb.stop()
