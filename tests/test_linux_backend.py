import json
import os
from pathlib import Path
import subprocess
import sys
import time

import jsonschema
import pytest

from agentbox import LocalLinuxSandbox, Recorder
from agentbox.signer import verify_log

ROOT = Path(__file__).resolve().parents[1]
HELPER = ROOT / "rust/agentbox-sandbox/target/debug/agentbox-sandbox"


def recorded(tmp_path, binary):
    ws = tmp_path / "ws"
    key = tmp_path / "key"
    runner = LocalLinuxSandbox(ws, binary=binary)
    rec = Recorder(
        "probe", workspace=str(ws), log_dir=str(tmp_path), key_path=key, sandbox=runner
    )
    obs = rec.run("echo isolated")["observation"]
    rec.close(reason=obs["linux_sandbox"]["reason"])
    assert verify_log(rec.log_path, bytes.fromhex(key.read_text())) == ([], [])
    records = [json.loads(row) for row in rec.log_path.read_text().splitlines()]
    schema = json.loads((ROOT / "docs/schema.json").read_text())
    for record in records:
        jsonschema.validate(record, schema)
    manifest = json.loads((tmp_path / "probe.manifest.json").read_text())
    jsonschema.validate(
        manifest, json.loads((ROOT / "docs/manifest.schema.json").read_text())
    )
    assert records[0]["event"]["data"]["isolation"]["backend"] == "local_linux"
    if obs["exit_code"]:
        assert any(r["event"]["event_type"] == "sandbox.crash" for r in records)
    return obs


def test_unavailable_never_runs_locally(tmp_path):
    result = recorded(tmp_path, tmp_path / "missing")
    assert result["exit_code"] == 125
    assert result["stdout"]["text"] == ""


def test_refuse_signing_directory(tmp_path):
    sandbox = LocalLinuxSandbox(tmp_path)
    sandbox.protect(tmp_path / "key")
    assert sandbox.run("true")["exit_code"] == 125


@pytest.fixture
def helper():
    if sys.platform != "linux" or not HELPER.is_file():
        pytest.skip("requires Linux and a debug build of agentbox-sandbox")
    return HELPER


def test_signed_setup_result(tmp_path, helper):
    obs = recorded(tmp_path, helper)
    if obs["exit_code"]:
        assert obs["linux_sandbox"]["reason"] in {
            "landlock_unavailable",
            "namespace_or_mount_error",
        }
        assert not obs["stdout"]["text"]
    else:
        assert obs["stdout"]["text"] == "isolated\n"


@pytest.fixture
def isolated(tmp_path, helper):
    backend = LocalLinuxSandbox(tmp_path / "work", binary=helper)
    result = backend.run("echo ready")
    reason = result["linux_sandbox"]["reason"]
    if reason == "landlock_unavailable":
        pytest.skip("Landlock ABI 3 unavailable")
    if reason == "namespace_or_mount_error":
        probe = subprocess.run(["unshare", "-Urmpnif", "true"], capture_output=True)
        if probe.returncode:
            pytest.skip("host blocks namespace creation")
    assert result["exit_code"] == 0, reason
    assert result["stdout"]["text"] == "ready\n"
    return backend


def test_utf8_capture_in_linux_sandbox(isolated):
    obs = isolated.run(r"printf '%1899s\342\202\254' ''")
    assert obs["exit_code"] == 0
    assert obs["stdout"]["text"] == " " * 1899 + "€"
    assert obs["stdout"]["total_bytes"] == 1902
    assert not obs["stdout"]["truncated"]


def test_network_blocked(isolated):
    if not Path("/usr/bin/python3").exists():
        pytest.skip("network probe needs /usr/bin/python3")
    obs = isolated.run("""/usr/bin/python3 -S -c 'import socket
try:
    socket.socket()
except PermissionError:
    print("blocked")
'""")
    assert obs["exit_code"] == 0
    assert obs["stdout"]["text"] == "blocked\n"


def test_workspace_only(isolated, tmp_path):
    outside = tmp_path / "outside"
    os.symlink(outside, isolated.workspace / "escape")
    assert isolated.run("echo ok > inside")["exit_code"] == 0
    assert (isolated.workspace / "inside").read_text() == "ok\n"
    assert isolated.run("echo bad > escape")["exit_code"] != 0
    assert isolated.run("echo bad > /outside")["exit_code"] != 0
    assert not outside.exists()


def test_timeout_tree(isolated):
    obs = isolated.run(
        "echo $$ > pid; (sleep 1; echo leak > late) & wait", timeout_s=0.4
    )
    assert obs["timed_out"]
    assert (isolated.workspace / "pid").read_text().strip() == "1"
    time.sleep(1.1)
    assert not (isolated.workspace / "late").exists()
