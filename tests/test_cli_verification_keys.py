"""Reader commands must never provision an HMAC key or change evidence on input errors."""
import os
from pathlib import Path
import subprocess
import sys

import pytest

from agentbox import cli
from agentbox.signer import ChainWriter, load_or_create_key


@pytest.fixture
def log(tmp_path, monkeypatch):
    home = tmp_path / "home"
    home.mkdir()
    for name in ("HOME", "USERPROFILE"):
        monkeypatch.setenv(name, str(home))
    monkeypatch.delenv("AGENTBOX_ED25519_KEY", raising=False)
    path = tmp_path / "runs" / "case.ndjson"
    writer = ChainWriter(path, load_or_create_key(tmp_path / "original"))
    writer.append("session.start", {"session_id": "recorded", "isolation": {"backend": "local"}})
    writer.append("step", {"command": "example", "step_index": 1, "exit_code": 0})
    writer.append("session.end", {"reason": "done", "steps": 1})
    writer.write_manifest()
    return path


def inventory(root):
    return {p.relative_to(root): p.read_bytes() if p.is_file() else None for p in root.rglob("*")}


def run_cli(tmp_path, *args):
    env = os.environ.copy()
    env["PYTHONPATH"] = str(Path(__file__).resolve().parents[1] / "src")
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    for name in ("TMPDIR", "TEMP", "TMP"):
        env[name] = str(tmp_path)
    before = inventory(tmp_path)
    result = subprocess.run(
        [sys.executable, "-m", "agentbox.cli", *map(str, args)],
        cwd=tmp_path, env=env, capture_output=True, text=True, timeout=30,
    )
    assert inventory(tmp_path) == before
    assert "Traceback" not in result.stderr
    return result


@pytest.mark.parametrize("command", ["verify", "replay", "recover"])
@pytest.mark.parametrize("explicit", [False, True])
def test_missing_key_is_an_input_error(tmp_path, log, command, explicit):
    args = ["--key", tmp_path / "absent" / "key"] if explicit else []
    result = run_cli(tmp_path, command, log, *args)
    assert result.returncode == cli.EXIT_ERROR
    assert "HMAC key" in result.stderr
    assert "TAMPERED" not in result.stdout


@pytest.mark.parametrize("contents", [b"", b"  \n", b"abc", b"private-invalid-data", b"\xff"])
def test_bad_key_is_redacted_and_never_replaced(tmp_path, log, contents, capsys):
    key = tmp_path / "home" / ".agentbox" / "key"
    key.parent.mkdir()
    key.write_bytes(contents)
    before = inventory(tmp_path)
    for command in ("verify", "recover", "replay"):
        assert cli.main([command, log]) == cli.EXIT_ERROR
        captured = capsys.readouterr()
        assert "HMAC key" in captured.err
        assert "private-invalid-data" not in captured.err + captured.out
        assert not captured.out
    assert inventory(tmp_path) == before


def test_explicit_bad_key_cannot_fall_back_to_usable_default(tmp_path, log):
    default = tmp_path / "home" / ".agentbox" / "key"
    default.parent.mkdir()
    default.write_bytes((tmp_path / "original").read_bytes())
    malformed = tmp_path / "malformed"
    malformed.write_text("private-invalid-data")
    result = run_cli(tmp_path, "verify", log, "-k", malformed)
    assert result.returncode == cli.EXIT_ERROR
    assert "private-invalid-data" not in result.stdout + result.stderr


def test_directory_and_unreadable_key(tmp_path, log, monkeypatch, capsys):
    assert cli.main(["verify", log, "-k", tmp_path]) == cli.EXIT_ERROR
    key = tmp_path / "original"
    read_text = Path.read_text

    def denied(path, *args, **kwargs):
        if path == key:
            raise PermissionError("private-error-detail")
        return read_text(path, *args, **kwargs)

    monkeypatch.setattr(Path, "read_text", denied)
    assert cli.main(["verify", log, "-k", key]) == cli.EXIT_ERROR
    err = capsys.readouterr().err
    assert "HMAC key" in err and "private-error-detail" not in err
