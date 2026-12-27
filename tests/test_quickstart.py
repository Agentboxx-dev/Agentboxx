"""Exercise the README examples with disposable workspaces and signing keys."""

import json
import os
from pathlib import Path
import subprocess
import sys

import pytest

from agentbox.docker_backend import docker_available


EXAMPLES = Path(__file__).resolve().parents[1] / "examples"
CLI = ("-m", "agentbox.cli")
LOG = "runs/demo.ndjson"
PUBLIC_KEY = ".agentbox/ed25519.pub"


@pytest.fixture
def run(tmp_path, monkeypatch):
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("USERPROFILE", str(tmp_path))
    monkeypatch.delenv("AGENTBOX_ED25519_KEY", raising=False)
    monkeypatch.setenv("PYTHONUTF8", "1")
    monkeypatch.setenv("PATH", str(Path(sys.executable).parent) + os.pathsep + os.environ["PATH"])

    def invoke(*args, expected=0):
        result = subprocess.run(
            [sys.executable, *args], cwd=tmp_path, capture_output=True,
            encoding="utf-8", timeout=120,
        )
        assert result.returncode == expected, (result.stdout, result.stderr)
        return result.stdout

    return invoke


def test_local_quickstart(tmp_path, run):
    run(*CLI, "keygen")
    run(EXAMPLES / "demo_agent.py")
    assert (tmp_path / "runs/demo.manifest.json").is_file()
    assert (tmp_path / "runs/demo.receipt.json").is_file()
    events = [json.loads(line)["event"] for line in (tmp_path / LOG).read_bytes().splitlines()]
    assert events[0]["data"]["isolation"]["backend"] == "local"
    steps = [e["data"] for e in events if e["event_type"] == "step"]
    interpreter = "python" if sys.platform == "win32" else "python3"
    assert all(s["command"] == f"{interpreter} main.py" for s in steps[1:])
    assert [s["exit_code"] for s in steps] == [0, 1, 1, 1, 1]
    assert all("ZeroDivisionError" in s["stderr"]["text"] for s in steps[1:])
    assert events[-1]["event_type"] == "session.end"

    run(*CLI, "report", LOG)
    assert "chain and signatures valid" in run(*CLI, "verify", LOG)
    assert "Ed25519 receipt verified" in run(*CLI, "verify", LOG, "--pubkey", PUBLIC_KEY)
    bundle = "demo.agentbox.zip"
    run(*CLI, "bundle", LOG, "-o", bundle)
    assert "Ed25519 receipt verified" in run(*CLI, "verify", bundle, "--pubkey", PUBLIC_KEY)
    run(*CLI, "replay", LOG, "--plain")


def test_keygen_does_not_sign_a_previous_session(tmp_path, run):
    run(EXAMPLES / "demo_agent.py")
    run(*CLI, "keygen")
    assert not (tmp_path / "runs/demo.receipt.json").exists()
    run(*CLI, "verify", LOG)
    output = run(*CLI, "verify", LOG, "--pubkey", PUBLIC_KEY, expected=2)
    assert "NO RECEIPT FOUND" in output


def test_docker_quickstart(tmp_path, run):
    if not docker_available():
        pytest.skip("Docker is unavailable")
    run(*CLI, "keygen")
    run(EXAMPLES / "demo_agent_loop.py")
    log = "runs/agent-demo.ndjson"
    events = [json.loads(line)["event"] for line in (tmp_path / log).read_bytes().splitlines()]
    assert events[0]["data"]["isolation"]["backend"] == "docker"
    steps = [e["data"] for e in events if e["event_type"] == "step"]
    assert steps[-1]["exit_code"] == 0
    assert steps[-1]["stdout"]["text"].strip() == "5.0"
    run(*CLI, "report", log)
    run(*CLI, "verify", log)
    assert "Ed25519 receipt verified" in run(*CLI, "verify", log, "--pubkey", PUBLIC_KEY)
