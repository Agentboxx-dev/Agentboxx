"""Isolated storage faults at dispatch, close and offline recovery boundaries."""
import errno
import json
import os
from pathlib import Path
import subprocess
import sys
from unittest.mock import Mock

import pytest

from agentbox import ChainWriter, Recorder, RecorderClosedError, TaskContract, assert_command
from agentbox import _storage, cli
from agentbox.signer import (
    generate_ed25519_keypair, load_ed25519_private_key, load_or_create_key,
    manifest_path, receipt_path, recover_log, verify_log, verify_receipt,
)


@pytest.fixture
def evidence(tmp_path):
    private, public = generate_ed25519_keypair(tmp_path / "private", tmp_path / "public")
    key = load_or_create_key(tmp_path / "key")
    return tmp_path / "job.ndjson", key, load_ed25519_private_key(private), public


def session(root, **kwargs):
    backend = Mock()
    backend.describe.return_value = {"backend": "test"}
    return Recorder("job", log_dir=str(root), workspace=str(root / "work"),
                    key_path=root / "key", ed25519_key_path=root / "private",
                    sandbox=backend, **kwargs)


def snapshot(path):
    return {p: p.read_bytes() for p in (path, manifest_path(path), receipt_path(path)) if p.exists()}


def assert_sealed(evidence, kind):
    path, key, private, public = evidence
    original = snapshot(path)
    terminal, manifest, receipt = recover_log(path, key, private, reason="retry")
    assert snapshot(path) == original
    records = [json.loads(line) for line in path.read_bytes().splitlines()]
    assert terminal == records[-1]
    assert [r["event"]["event_type"] for r in records] == ["session.start", kind]
    assert verify_log(path, key) == ([], [])
    assert verify_receipt(path, receipt_path(path), public)[0] == []
    for sidecar in (manifest, receipt):
        if kind == "session.end":
            assert "status" not in sidecar["payload"]
        else:
            assert sidecar["payload"]["status"] == "interrupted"


@pytest.mark.parametrize("fault", ["full", "permission", "short", "sync"])
def test_uncertain_step_stops_recorder_without_finalizing(tmp_path, evidence, monkeypatch, fault):
    path, key, private, _ = evidence
    rec = session(tmp_path, contract=TaskContract(assertions=[assert_command("never")]))
    prefix = path.read_bytes()
    write = _storage._write

    def fail(file, data):
        if fault == "short":
            real = file.write
            proxy = Mock(write=lambda block: real(block[:7]))
            return write(proxy, data)
        if fault == "permission":
            raise PermissionError(errno.EACCES, "permission lost")
        raise OSError(errno.ENOSPC, "disk full")

    with monkeypatch.context() as patch:
        if fault == "sync":
            patch.setattr(os, "fsync", Mock(side_effect=OSError(errno.EIO, "sync failed")))
        else:
            patch.setattr(_storage, "_write", fail)
        with pytest.raises(OSError):
            rec.record_step(command="step")
    assert rec.closed and rec.writer.seq == 1
    assert rec.close_reason == "evidence_write_failed"
    assert rec.log_path.read_bytes().startswith(prefix)
    assert not manifest_path(path).exists() and not receipt_path(path).exists()
    original = snapshot(path)
    with pytest.raises(RecorderClosedError):
        rec.run("never")
    with pytest.raises(RecorderClosedError):
        rec.record_step(command="late")
    with pytest.raises(RuntimeError, match="evidence write"):
        rec.close()
    with pytest.raises(RuntimeError, match="failed evidence writer"):
        rec.writer.write_manifest()
    rec.sandbox.run.assert_not_called()
    rec.sandbox.run_eval.assert_not_called()
    rec.sandbox.stop.assert_called_once()
    assert snapshot(path) == original
    problems, incomplete = verify_log(path, key)
    if fault == "short":
        assert problems
        with pytest.raises(ValueError):
            recover_log(path, key, private)
        assert snapshot(path) == original
    else:
        assert not problems and incomplete
        assert len(path.read_bytes().splitlines()) == (2 if fault == "sync" else 1)


@pytest.mark.parametrize("kind", ["session.end", "session.recovered"])
@pytest.mark.parametrize("stage", ["manifest", "receipt"])
def test_failed_sidecar_publish_can_resume_once(tmp_path, evidence, monkeypatch, kind, stage):
    path, key, private, _ = evidence
    target = manifest_path(path) if stage == "manifest" else receipt_path(path)
    rec = session(tmp_path)
    prefix = path.read_bytes()
    publish = os.rename if os.name == "nt" else os.link

    def denied(src, dst):
        if dst == target:
            assert json.loads(Path(src).read_bytes())["payload"]["final_hash"]
            raise PermissionError(errno.EACCES, "permission lost")
        return publish(src, dst)

    with monkeypatch.context() as patch:
        patch.setattr(os, publish.__name__, denied)
        with pytest.raises(PermissionError):
            if kind == "session.end":
                rec.close("done")
            else:
                recover_log(path, key, private, reason="restart")
    assert not target.exists()
    assert not list(tmp_path.glob(".agentbox-*"))
    assert path.read_bytes().startswith(prefix)
    before = snapshot(path)
    problems, incomplete = verify_log(path, key)
    assert not problems and bool(incomplete) == (stage == "manifest")
    recover_log(path, key, private)
    assert all(p.read_bytes() == data for p, data in before.items())
    assert_sealed(evidence, kind)
    with pytest.raises((RuntimeError, OSError)):
        rec.close()
    assert_sealed(evidence, kind)


@pytest.mark.parametrize("kind", ["session.end", "session.recovered"])
def test_full_disk_during_manifest_write_keeps_terminal_record(tmp_path, evidence, monkeypatch, kind):
    path, key, private, _ = evidence
    writer = ChainWriter(path, key)
    writer.append("session.start", {"session_id": "job"})
    if kind == "session.end":
        writer.append(kind, {"reason": "done", "steps": 0})
    write = _storage._write

    def full(file, data):
        if b'"payload"' in data:
            file.write(data[:8])
            raise OSError(errno.ENOSPC, "disk full")
        write(file, data)

    with monkeypatch.context() as patch:
        patch.setattr(_storage, "_write", full)
        assert cli.main(["recover", path, "-k", tmp_path / "key"]) == cli.EXIT_ERROR
    assert not manifest_path(path).exists()
    assert not list(tmp_path.glob(".agentbox-*"))
    assert cli.main(["verify", path, "-k", tmp_path / "key"]) == cli.EXIT_INCOMPLETE
    original = path.read_bytes()
    recover_log(path, key, private)
    assert path.read_bytes() == original
    assert_sealed(evidence, kind)


@pytest.mark.parametrize("fault", ["torn", "utf8", "missing-newline", "manifest", "receipt", "tail", "late"])
def test_damaged_evidence_never_resealed(tmp_path, evidence, capsys, fault):
    path, key, _, _ = evidence
    writer = ChainWriter(path, key)
    writer.append("session.start", {"session_id": "job"})
    prefix = path.read_bytes()
    if fault in ("torn", "utf8"):
        path.write_bytes(prefix + (b'{"event":' if fault == "torn" else b"\xe2\x82"))
    elif fault == "missing-newline":
        path.write_bytes(prefix.rstrip(b"\r\n"))
    else:
        writer.append("session.end", {"steps": 0, "reason": "done"})
        if fault == "late":
            writer.append("step", {"step_index": 1})
        elif fault == "tail":
            writer.write_manifest()
            path.write_bytes(prefix)
        elif fault == "manifest":
            manifest_path(path).write_bytes(b'{"payload":')
        else:
            receipt_path(path).write_bytes(b'{"signature":')
    before = snapshot(path)
    args = ["recover", path, "-k", tmp_path / "key", "--ed25519-key", tmp_path / "private"]
    assert cli.main(args) == cli.EXIT_TAMPERED
    captured = capsys.readouterr()
    assert "CANNOT RECOVER" in captured.out and "OK:" not in captured.out
    assert snapshot(path) == before


@pytest.mark.parametrize("ended", [False, True])
def test_process_exit_and_repeated_cli_recovery(tmp_path, evidence, capsys, ended):
    path, key, _, _ = evidence
    env = os.environ.copy()
    env["PYTHONPATH"] = str(Path(__file__).resolve().parents[1] / "src")
    code = """
import os, sys
from agentbox import Recorder
rec = Recorder("job", log_dir=".", key_path="key", ed25519_key_path="private")
if sys.argv[1] == "True":
    rec.writer.write_manifest = lambda: os._exit(41)
    rec.close()
os._exit(40)
"""
    child = subprocess.run([sys.executable, "-c", code, str(ended)], cwd=tmp_path, env=env, timeout=30)
    assert child.returncode == (41 if ended else 40)
    prefix = path.read_bytes()
    assert verify_log(path, key)[1]
    args = ["recover", path, "-k", tmp_path / "key", "--ed25519-key", tmp_path / "private"]
    assert cli.main(args) == cli.EXIT_OK
    assert path.read_bytes().startswith(prefix)
    original = snapshot(path)
    assert cli.main(args) == cli.EXIT_OK
    assert snapshot(path) == original
    output = capsys.readouterr().out
    assert ("interrupted" in output) is (not ended)
    assert_sealed(evidence, "session.end" if ended else "session.recovered")


def test_recovery_excludes_active_operation_and_blocks_stale_dispatch(tmp_path, evidence):
    path, key, private, _ = evidence
    rec = session(tmp_path)
    before = snapshot(path)
    with rec.writer.operation():
        with pytest.raises(OSError):
            recover_log(path, key, private)
    assert snapshot(path) == before
    recover_log(path, key, private)
    with pytest.raises(OSError, match="changed outside"):
        rec.run("never")
    rec.sandbox.run.assert_not_called()
    assert rec.closed
    with pytest.raises(RuntimeError, match="evidence write"):
        rec.close()
    assert_sealed(evidence, "session.recovered")


@pytest.mark.parametrize("ended", [True, False])
def test_sync_retry_never_appends_another_terminal(tmp_path, evidence, monkeypatch, ended):
    path, key, private, _ = evidence
    writer = ChainWriter(path, key)
    writer.append("session.start", {"session_id": "job"})
    with monkeypatch.context() as patch:
        patch.setattr(os, "fsync", Mock(side_effect=OSError(errno.EIO, "sync failed")))
        with pytest.raises(OSError, match="sync failed"):
            if ended:
                writer.append("session.end", {"reason": "done", "steps": 0})
            else:
                recover_log(path, key, private)
        before = snapshot(path)
        with pytest.raises(OSError, match="sync failed"):
            recover_log(path, key, private)
        assert snapshot(path) == before
        assert not manifest_path(path).exists()
    recover_log(path, key, private)
    assert path.read_bytes() == before[path]
    assert_sealed(evidence, "session.end" if ended else "session.recovered")


def test_healthy_close_and_receipt_remain_byte_identical(tmp_path, evidence):
    path, key, private, _ = evidence
    rec = session(tmp_path)
    rec.close()
    before = snapshot(path)
    with pytest.raises(RuntimeError, match="original Ed25519 key"):
        recover_log(path, key)
    other, _ = generate_ed25519_keypair(tmp_path / "other", tmp_path / "other.pub")
    with pytest.raises(ValueError, match="conflicting receipt"):
        recover_log(path, key, load_ed25519_private_key(other))
    recover_log(path, key, private)
    assert snapshot(path) == before
    assert_sealed(evidence, "session.end")


def test_permission_loss_before_dispatch_preserves_log(tmp_path, evidence, monkeypatch):
    path, _, _, _ = evidence
    rec = session(tmp_path)
    original = snapshot(path)
    with monkeypatch.context() as patch:
        patch.setattr(_storage, "locked_log", Mock(side_effect=PermissionError("access denied")))
        with pytest.raises(PermissionError):
            rec.run("never")
    assert rec.closed
    with pytest.raises(RecorderClosedError):
        rec.run("still-blocked")
    rec.sandbox.run.assert_not_called()
    rec.sandbox.stop.assert_called_once()
    assert snapshot(path) == original


@pytest.mark.parametrize("sidecar", [manifest_path, receipt_path])
def test_orphan_sidecar_preserved_by_default(evidence, sidecar):
    path, key, _, _ = evidence
    sidecar(path).write_bytes(b"existing")
    with pytest.raises(FileExistsError):
        ChainWriter(path, key)
    assert sidecar(path).read_bytes() == b"existing"
    assert not path.exists()
