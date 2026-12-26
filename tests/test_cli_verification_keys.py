"""Reader commands must never provision an HMAC key or change evidence on input errors."""
import gzip
import hashlib
import os
from pathlib import Path
import subprocess
import sys

import pytest

from agentbox import Recorder, cli
from agentbox.bundle import create_bundle
from agentbox.signer import ChainWriter, generate_ed25519_keypair, load_or_create_key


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
    return {
        p.relative_to(root): hashlib.sha256(p.read_bytes()).digest() if p.is_file() else None
        for p in root.rglob("*")
    }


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


@pytest.mark.parametrize("malformed", [False, True])
def test_list_keeps_metadata_when_verification_is_unavailable(tmp_path, log, malformed):
    if malformed:
        key = tmp_path / "home" / ".agentbox" / "key"
        key.parent.mkdir()
        key.write_text("private-invalid-data")
    (log.parent / "empty.ndjson").touch()
    result = run_cli(tmp_path, "list", log.parent)
    assert result.returncode == cli.EXIT_OK
    assert "private-invalid-data" not in result.stdout + result.stderr
    rows = {line.split()[0]: line.split() for line in result.stdout.splitlines()[1:]}
    assert rows["recorded"][-2:] == ["1", "UNAVAILABLE"]
    assert rows["empty"][-1] == "EMPTY"


@pytest.mark.parametrize("kind", ["zip", "tar.gz", "gz"])
def test_archive_key_errors_leave_no_temp_files(tmp_path, log, kind):
    path = tmp_path / f"evidence.{kind}"
    if kind == "gz":
        path = log.with_suffix(".ndjson.gz")
        path.write_bytes(gzip.compress(log.read_bytes()))
    else:
        create_bundle(log, output=path, fmt=kind)
    result = run_cli(tmp_path, "verify", path)
    assert result.returncode == cli.EXIT_ERROR
    assert "HMAC key" in result.stderr
    assert run_cli(tmp_path, "verify", path, "-k", tmp_path / "original").returncode == cli.EXIT_OK


def test_receipt_modes_never_read_hmac_key(tmp_path, log, monkeypatch):
    private, public = generate_ed25519_keypair(tmp_path / "private", tmp_path / "public")
    with Recorder("public", log_dir=str(log.parent), workspace=str(tmp_path / "work"),
                  key_path=tmp_path / "original", ed25519_key_path=private) as rec:
        rec.record_step(command="example")
    bundle = create_bundle(rec.log_path, output=tmp_path / "public.zip", pubkey_path=public)
    monkeypatch.setattr(cli, "_read_hmac_key", lambda *args: pytest.fail("unexpected HMAC lookup"))
    missing = tmp_path / "absent"
    before = inventory(tmp_path)
    assert cli.main(["verify", rec.log_path, "--pubkey", public, "-k", missing]) == cli.EXIT_OK
    assert cli.main(["replay", rec.log_path, "--plain", "--pubkey", public, "-k", missing]) == cli.EXIT_OK
    assert cli.main(["verify", bundle]) == cli.EXIT_OK
    assert inventory(tmp_path) == before


def test_existing_hex_and_wrong_key_verdicts(tmp_path, log):
    original = tmp_path / "original"
    formatted = tmp_path / "formatted"
    formatted.write_text(bytes.fromhex(original.read_text()).hex(" ").upper() + "\n")
    wrong = tmp_path / "wrong"
    load_or_create_key(wrong)
    before = inventory(tmp_path)
    for command in (["verify", log], ["replay", log, "--plain"]):
        assert cli.main([*command, "--key", formatted]) == cli.EXIT_OK
        assert cli.main([*command, "--key", wrong]) == cli.EXIT_TAMPERED
    assert cli.main(["recover", log, "--key", wrong]) == cli.EXIT_TAMPERED
    assert inventory(tmp_path) == before


def test_incomplete_recovery_requires_existing_key(tmp_path, log):
    path = log.parent / "interrupted.ndjson"
    key = tmp_path / "original"
    writer = ChainWriter(path, load_or_create_key(key))
    writer.append("session.start", {"session_id": "interrupted"})
    before = inventory(tmp_path)
    assert cli.main(["verify", path, "-k", key]) == cli.EXIT_INCOMPLETE
    assert cli.main(["recover", path]) == cli.EXIT_ERROR
    assert inventory(tmp_path) == before
    assert cli.main(["recover", path, "-k", key]) == cli.EXIT_OK
    assert cli.main(["verify", path, "-k", key]) == cli.EXIT_OK
