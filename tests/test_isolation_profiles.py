"""Runtime admission, refusal evidence and qualification against live daemons."""
import json
import subprocess
from pathlib import Path
from unittest.mock import Mock

import jsonschema
import pytest

from agentbox import (
    DockerSandbox, Recorder, RecorderClosedError, TaskContract, assert_command,
    docker_available, load_or_create_key, verify_log,
)
from agentbox.report import build_report_data, render_html
from agentbox.signer import generate_ed25519_keypair, receipt_path, verify_receipt
from agentbox.streaming import Capture

SCHEMA = jsonschema.Draft202012Validator(json.loads(
    (Path(__file__).resolve().parents[1] / "docs" / "schema.json").read_text(encoding="utf-8")
))
CID = "a" * 64


def recorder(root, profile="gvisor", **kwargs):
    private, _ = generate_ed25519_keypair(root / "private", root / "public")
    return Recorder("profile", workspace=str(root / "ws"), log_dir=str(root / "logs"),
                    key_path=root / "key", ed25519_key_path=private,
                    isolation_profile=profile, **kwargs)


def events(rec, root):
    path = rec.log_path
    assert verify_log(path, load_or_create_key(root / "key")) == ([], [])
    assert not verify_receipt(path, receipt_path(path), root / "public")[0]
    records = [json.loads(line) for line in path.read_bytes().splitlines()]
    for record in records:
        SCHEMA.validate(record)
    return [r["event"] for r in records]


@pytest.fixture
def daemon(monkeypatch, tmp_path):
    info = {
        "Id": CID, "State": {"Running": True}, "Config": {"User": "1000:1000"},
        "Mounts": [{"Source": str((tmp_path / "ws").resolve()), "Destination": "/workspace",
                    "Type": "bind", "RW": True}],
        "HostConfig": {
            "Runtime": "runsc", "NetworkMode": "none", "ReadonlyRootfs": True,
            "Privileged": False, "CapDrop": ["ALL"], "CapAdd": None,
            "SecurityOpt": ["no-new-privileges:true"], "Memory": 536870912,
            "MemorySwap": 536870912, "NanoCpus": 10**9, "PidsLimit": 128,
        },
    }

    def respond(operation, *args):
        return {"create": CID, "start": CID, "inspect": json.dumps(info)}[operation]

    control = Mock(side_effect=respond)
    execute = Mock(return_value=(0, Capture(), Capture(), False, False))
    remove = Mock()
    monkeypatch.setattr("agentbox.isolation.container_user", lambda: "1000:1000")
    monkeypatch.setattr("agentbox.isolation._docker", control)
    monkeypatch.setattr("agentbox.docker_backend.run_streaming", execute)
    monkeypatch.setattr(DockerSandbox, "_start_event_watcher", lambda self: None)
    monkeypatch.setattr(DockerSandbox, "_snapshot", lambda *args: {})
    monkeypatch.setattr("agentbox.docker_backend.subprocess.run", remove)
    monkeypatch.setattr("agentbox.recorder.run_command", lambda *args: pytest.fail("host dispatch"))
    return info, control, execute, remove


@pytest.mark.parametrize("profile", ["", "local", "microvm", "runsc"])
def test_invalid_profile_never_falls_back(tmp_path, profile):
    with pytest.raises(ValueError, match="isolation_profile"):
        recorder(tmp_path, profile)
    assert not (tmp_path / "logs").exists()


def test_manual_backend_conflict(tmp_path):
    with pytest.raises(ValueError, match="sandbox"):
        recorder(tmp_path, sandbox=DockerSandbox())


@pytest.mark.parametrize("fault,status,reason", [
    (FileNotFoundError("daemon-private"), "unavailable", "launch_failed"),
    (subprocess.CalledProcessError(1, "daemon-private"), "unavailable", "launch_failed"),
    ([CID, CID, subprocess.TimeoutExpired("inspect", 20)], "unknown", "inspection_failed"),
    ([CID, CID, "daemon-private"], "unknown", "inspection_failed"),
    ([CID, CID, "{}"], "unknown", "inspection_failed"),
    (["bad-id"], "unknown", "invalid_container_id"),
])
def test_failed_preflight_is_signed_without_execution(tmp_path, daemon, fault, status, reason):
    _, control, execute, _ = daemon
    control.side_effect = fault
    contract = TaskContract(assertions=[assert_command("never-evaluate", allow_unsafe_host_exec=True)])
    with recorder(tmp_path, contract=contract) as rec:
        result = rec.run("never-dispatch")
        assert result["blocked"] and result["observation"]["exit_code"] == 126
        assert rec.closed and rec.step_index == 0
        with pytest.raises(RecorderClosedError):
            rec.run("never-retry")
    execute.assert_not_called()
    assert all("never-dispatch" not in call.args for call in control.call_args_list)
    assert b"daemon-private" not in rec.log_path.read_bytes()
    assert b"never-dispatch" not in rec.log_path.read_bytes()
    start, refused, verdict, end = events(rec, tmp_path)
    assert start["data"]["isolation"]["runtime_status"] == "requested"
    assert refused["event_type"] == "sandbox.refused"
    assert refused["data"]["runtime_status"] == status
    assert refused["data"]["reason"] == reason
    assert not verdict["data"]["passed"] and verdict["data"]["assertions"] == []
    assert end["data"] == {"reason": f"isolation_refused:{reason}", "steps": 0}


@pytest.mark.parametrize("field,value", [
    ("Runtime", "runc"), ("Runtime", ""), ("Runtime", "bad name"),
    ("NetworkMode", "bridge"), ("Privileged", True), ("ReadonlyRootfs", False),
    ("CapDrop", []), ("CapAdd", ["SYS_ADMIN"]), ("SecurityOpt", []),
    ("PidsLimit", -1), ("Memory", 0), ("MemorySwap", -1), ("NanoCpus", 0),
])
def test_required_control_must_match(tmp_path, daemon, field, value):
    info, _, execute, remove = daemon
    info["HostConfig"][field] = value
    with recorder(tmp_path) as rec:
        assert rec.run("never")["blocked"]
    execute.assert_not_called()
    remove.assert_called_once_with(["docker", "rm", "-f", CID], capture_output=True)
    data = events(rec, tmp_path)[1]["data"]
    assert data["runtime_status"] == ("unknown" if value in ("", "bad name") else "mismatch")
    assert not data["fallback"]


@pytest.mark.parametrize("change,status", [
    ({"State": {"Running": False}}, "unavailable"),
    ({"Id": "b" * 64}, "unknown"),
    ({"Config": {"User": "0:0"}}, "mismatch"),
    ({"Mounts": []}, "mismatch"),
    ({"Mounts": [{"Source": "/other", "Destination": "/workspace", "Type": "bind", "RW": True}]}, "mismatch"),
])
def test_fresh_inspection_for_each_dispatch(tmp_path, daemon, change, status):
    info, control, execute, _ = daemon
    with recorder(tmp_path) as rec:
        rec.run("first")
        info.update(change)
        assert rec.run("second")["blocked"]
    assert [c.args[0] for c in control.call_args_list] == ["create", "start", "inspect", "inspect"]
    assert execute.call_count == 1
    assert execute.call_args.args[0][4] == CID
    start, step, refused, end = events(rec, tmp_path)
    assert step["data"]["isolation"]["runtime_status"] == "verified"
    assert refused["data"]["runtime_status"] == status and end["data"]["steps"] == 1
    assert "verified runsc" in render_html(build_report_data([start, step, refused, end]))


def test_close_during_inspection_prevents_dispatch(tmp_path, daemon):
    info, control, execute, _ = daemon
    with recorder(tmp_path) as rec:
        def inspect(operation, *args):
            if operation == "inspect":
                rec.close("operator")
                return json.dumps(info)
            return CID
        control.side_effect = inspect
        with pytest.raises(RecorderClosedError):
            rec.run("never")
    execute.assert_not_called()
    assert events(rec, tmp_path)[-1]["data"] == {"reason": "operator", "steps": 0}


def test_signing_material_inside_workspace_refused(tmp_path, daemon):
    _, control, execute, _ = daemon
    with Recorder("unsafe", workspace=str(tmp_path), key_path=tmp_path / "key",
                  log_dir=str(tmp_path / "logs"), isolation_profile="docker") as rec:
        assert rec.run("never")["isolation"]["reason"] == "workspace_overlap"
    control.assert_not_called()
    execute.assert_not_called()


def test_contract_rejects_writable_evaluation_mount(tmp_path, daemon):
    _, control, execute, _ = daemon
    with recorder(tmp_path, contract=TaskContract(assertions=[assert_command("never")])) as rec:
        pass
    create = control.call_args_list[0].args
    assert create[create.index("--runtime") + 1] == "runsc"
    assert create[create.index("-v") + 1].endswith(":/workspace:ro")
    execute.assert_not_called()
    verdict = events(rec, tmp_path)[1]["data"]
    assert not verdict["passed"] and "unsafe_controls" in verdict["assertions"][0]["details"]


def test_deadline_spent_in_preflight_prevents_execution(tmp_path, daemon):
    info, control, execute, _ = daemon
    with recorder(tmp_path, contract=TaskContract(deadline_s=60)) as rec:
        def inspect(operation, *args):
            if operation == "inspect":
                rec.start_wall_clock -= 61
                return json.dumps(info)
            return CID
        control.side_effect = inspect
        assert rec.run("never")["blocked"]
    execute.assert_not_called()
    assert events(rec, tmp_path)[-1]["data"]["reason"].startswith("contract_budget_exceeded")


@pytest.mark.parametrize("profile,runtime", [("docker", "runc"), ("gvisor", "runsc")])
def test_live_profile(tmp_path, profile, runtime):
    if not docker_available():
        pytest.skip("Docker unavailable")
    # Windows container engines can respond to docker info with null Runtimes.
    # Check the daemon OS, since the client and daemon can run on different hosts.
    os_type = subprocess.check_output(
        ["docker", "info", "--format", "{{.OSType}}"], text=True, timeout=15,
    ).strip()
    if os_type == "windows":
        pytest.skip("Linux containers required, Docker is in Windows container mode")
    assert os_type == "linux", f"Unexpected Docker daemon OS: {os_type!r}"
    runtimes = subprocess.check_output(
        ["docker", "info", "--format", "{{json .Runtimes}}"], text=True, timeout=15,
    )
    registered = json.loads(runtimes)
    assert isinstance(registered, dict), "Linux daemon did not report its runtime map"
    if runtime not in registered:
        pytest.skip(f"Docker has no {runtime} runtime")
    contract = TaskContract(assertions=[assert_command("test ! -w /workspace")])
    with recorder(tmp_path, profile, contract=contract) as rec:
        result = rec.run("test $(id -u) -ne 0 && echo ready")
        assert result["observation"]["exit_code"] == 0, result
        cid = rec.sandbox.box.name
        actual = subprocess.check_output(
            ["docker", "inspect", "--format", "{{.HostConfig.Runtime}}", cid], text=True, timeout=10,
        ).strip()
        assert actual == runtime
    assert not rec.sandbox.box.started
    assert cid not in subprocess.check_output(["docker", "ps", "-aq", "--no-trunc"], text=True)
    signed = events(rec, tmp_path)
    iso = next(e["data"]["isolation"] for e in signed if e["event_type"] == "step")
    assert iso["runtime_status"] == "verified" and iso["runtime"] == actual
    assert rec.contract_verdict.passed, rec.contract_verdict
    assert f"verified {runtime}" in rec.contract_verdict.assertions[0].details
