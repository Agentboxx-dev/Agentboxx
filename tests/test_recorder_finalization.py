"""Fault injection for the recorder's single finalization owner."""

import atexit
import json
from unittest.mock import Mock
import warnings

import pytest

from agentbox import Recorder, RecorderClosedError, TaskContract
from agentbox.signer import (
    generate_ed25519_keypair, manifest_path, receipt_path, verify_file, verify_log,
    verify_receipt,
)


def session(tmp_path, **kwargs):
    private, _ = generate_ed25519_keypair(tmp_path / "private", tmp_path / "public")
    backend = Mock()
    backend.describe.return_value = {"backend": "test"}
    return Recorder(
        "case", workspace=str(tmp_path / "work"), log_dir=str(tmp_path),
        key_path=tmp_path / "key", ed25519_key_path=private, sandbox=backend, **kwargs,
    )


def events(rec):
    return [json.loads(line)["event"] for line in rec.log_path.read_bytes().splitlines()]


def key(rec):
    return bytes.fromhex((rec.log_path.parent / "key").read_text())


def assert_terminal(rec):
    assert rec.closed
    rec.sandbox.stop.assert_called_once_with()
    original = rec.log_path.read_bytes()
    with pytest.raises(RecorderClosedError):
        rec.run("echo late")
    with pytest.raises(RuntimeError, match="finalization failed"):
        rec.close("again")
    rec._atexit_cleanup()
    assert rec.log_path.read_bytes() == original
    rec.sandbox.stop.assert_called_once_with()
    rec.sandbox.run.assert_not_called()


def test_manifest_collision_stops_backend_on_first_close(tmp_path, monkeypatch):
    rec = session(tmp_path)
    unregister = Mock(wraps=atexit.unregister)
    monkeypatch.setattr(atexit, "unregister", unregister)
    manifest_path(rec.log_path).mkdir()
    with pytest.raises((PermissionError, IsADirectoryError)):
        rec.close("finished")
    assert_terminal(rec)
    unregister.assert_called_once_with(rec._atexit_cleanup)
    assert [e["event_type"] for e in events(rec)] == ["session.start", "session.end"]
    assert verify_file(rec.log_path, key(rec)) == []
    assert not receipt_path(rec.log_path).exists()


@pytest.mark.parametrize("kind", ["contract.verdict", "session.end"])
@pytest.mark.parametrize("written", [False, True])
def test_uncertain_append_is_never_repeated(tmp_path, monkeypatch, kind, written):
    rec = session(tmp_path, contract=TaskContract())
    append = rec.writer.append
    attempts = []

    def fail(event, data):
        attempts.append(event)
        if event != kind or written:
            append(event, data)
        if event == kind:
            raise OSError("append failed")

    monkeypatch.setattr(rec.writer, "append", fail)
    with pytest.raises(OSError, match="append failed"):
        rec.close()
    assert_terminal(rec)
    expected = ["contract.verdict"] if kind == "contract.verdict" else ["contract.verdict", "session.end"]
    assert attempts == expected
    assert [e["event_type"] for e in events(rec)[1:]] == (expected if written else expected[:-1])
    assert not manifest_path(rec.log_path).exists()
    assert not receipt_path(rec.log_path).exists()
    problems, incomplete = verify_log(rec.log_path, key(rec))
    assert not problems and incomplete


def test_receipt_failure_preserves_manifest(tmp_path, monkeypatch):
    rec = session(tmp_path, require_receipt=True)
    receipt = Mock(side_effect=OSError("receipt unavailable"))
    monkeypatch.setattr(rec.writer, "write_receipt", receipt)
    with pytest.raises(OSError, match="receipt unavailable"):
        rec.close()
    assert_terminal(rec)
    receipt.assert_called_once()
    assert verify_log(rec.log_path, key(rec)) == ([], [])
    assert not receipt_path(rec.log_path).exists()


def test_warning_as_error_still_stops_backend(tmp_path):
    rec = session(tmp_path)
    rec.ed25519_key = None
    with warnings.catch_warnings():
        warnings.simplefilter("error", UserWarning)
        with pytest.raises(UserWarning, match="no Ed25519 key"):
            rec.close()
    assert_terminal(rec)
    assert events(rec)[-1]["data"]["receipt_skipped_reason"] == "no_ed25519_key"
    assert verify_log(rec.log_path, key(rec)) == ([], [])


def test_successful_close_stops_once_after_signing(tmp_path, monkeypatch):
    rec = session(tmp_path, contract=TaskContract())
    unregister = Mock(wraps=atexit.unregister)
    monkeypatch.setattr(atexit, "unregister", unregister)

    def stop():
        assert verify_log(rec.log_path, key(rec)) == ([], [])
        assert verify_receipt(rec.log_path, receipt_path(rec.log_path), tmp_path / "public")[0] == []

    rec.sandbox.stop.side_effect = stop
    rec.close("first")
    rec.close("second")
    rec._atexit_cleanup()
    rec.sandbox.stop.assert_called_once_with()
    unregister.assert_called_once_with(rec._atexit_cleanup)
    assert events(rec)[-1]["data"]["reason"] == "first"


def test_stop_failure_releases_exit_registration_and_preserves_evidence(tmp_path, monkeypatch):
    rec = session(tmp_path)
    unregister = Mock(wraps=atexit.unregister)
    monkeypatch.setattr(atexit, "unregister", unregister)
    rec.sandbox.stop.side_effect = RuntimeError("stop unavailable")
    with pytest.raises(RuntimeError, match="stop unavailable"):
        rec.close("done")
    assert_terminal(rec)
    unregister.assert_called_once_with(rec._atexit_cleanup)
    assert verify_log(rec.log_path, key(rec)) == ([], [])
    assert verify_receipt(rec.log_path, receipt_path(rec.log_path), tmp_path / "public")[0] == []
    with pytest.raises(RuntimeError, match="sandbox.stop"):
        rec.close()


def test_multiple_failures_preserve_first_error_and_report_stages(tmp_path, monkeypatch):
    rec = session(tmp_path)
    primary = OSError("storage unavailable")
    monkeypatch.setattr(rec.writer, "write_manifest", Mock(side_effect=primary))
    rec.sandbox.stop.side_effect = ValueError("private backend detail")
    original = atexit.unregister

    def unregister(callback):
        original(callback)
        raise RuntimeError("private registration detail")

    monkeypatch.setattr(atexit, "unregister", unregister)
    with pytest.raises(OSError) as caught:
        rec.close()
    assert caught.value is primary
    assert_terminal(rec)
    with pytest.raises(RuntimeError) as repeated:
        rec.close()
    assert "manifest, sandbox.stop, atexit.unregister" in str(repeated.value)
    assert "private" not in str(repeated.value)
    assert "private" not in rec.log_path.read_text(encoding="utf-8")


def test_body_exception_survives_cleanup_failure(tmp_path):
    rec = session(tmp_path)
    rec.sandbox.stop.side_effect = RuntimeError("stop unavailable")
    body_error = ValueError("application error")
    with pytest.raises(ValueError) as caught:
        with rec:
            raise body_error
    assert caught.value is body_error
    assert_terminal(rec)
    assert events(rec)[-1]["data"]["reason"] == "exception:ValueError"
    assert verify_log(rec.log_path, key(rec)) == ([], [])
