"""Fault injection for the recorder's single finalization owner."""

import atexit
from concurrent.futures import ThreadPoolExecutor
import json
from pathlib import Path
import subprocess
from threading import Event
from types import SimpleNamespace
from unittest.mock import Mock
import warnings

import jsonschema
import pytest

from agentbox import (
    CallbackApprover, CommandRule, PolicyAction, Recorder, RecorderClosedError,
    SecurityPolicy, TaskContract,
)
from agentbox.agent import run_agent
from agentbox.docker_backend import DockerSandbox, docker_available
from agentbox.integrations.openai_agents import _Callbacks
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


@pytest.mark.parametrize("budget_stop", [False, True])
def test_evaluation_failure_has_a_signed_failed_verdict(tmp_path, monkeypatch, budget_stop):
    contract = TaskContract(max_steps=0 if budget_stop else None)
    rec = session(tmp_path, contract=contract)
    primary = ValueError("private assertion detail")

    def fail(**kwargs):
        assert kwargs["sandbox"] is rec.sandbox
        rec.sandbox.stop.assert_not_called()
        raise primary

    evaluate = Mock(side_effect=fail)
    monkeypatch.setattr(contract, "evaluate", evaluate)
    with pytest.raises(ValueError) as caught:
        if budget_stop:
            rec.run("echo refused")
        else:
            rec.close("finished")
    assert caught.value is primary
    assert_terminal(rec)
    evaluate.assert_called_once()
    records = events(rec)
    assert [e["event_type"] for e in records] == ["session.start", "contract.verdict", "session.end"]
    verdict = records[-2]["data"]
    assert verdict == rec.contract_verdict.to_dict()
    assert verdict["passed"] is False
    assert verdict["assertions"] == []
    assert "evaluation failed" in verdict["summary"]
    expected = {"limit": "max_steps", "budget": 0, "actual": 1} if budget_stop else None
    assert verdict["budget_exceeded"] == expected
    reason = "contract_budget_exceeded:max_steps" if budget_stop else "finished"
    assert records[-1]["data"]["reason"] == reason
    assert "private assertion detail" not in rec.log_path.read_text(encoding="utf-8")
    assert verify_log(rec.log_path, key(rec)) == ([], [])
    assert verify_receipt(rec.log_path, receipt_path(rec.log_path), tmp_path / "public")[0] == []
    schema = Path(__file__).resolve().parents[1] / "docs" / "schema.json"
    validator = jsonschema.Draft202012Validator(json.loads(schema.read_bytes()))
    for line in rec.log_path.read_bytes().splitlines():
        validator.validate(json.loads(line))


def test_evaluation_and_verdict_write_failure_leave_original_prefix(tmp_path, monkeypatch):
    rec = session(tmp_path, contract=TaskContract())
    monkeypatch.setattr(rec.contract, "evaluate", Mock(side_effect=ValueError("evaluation failed")))
    append = Mock(side_effect=OSError("append failed"))
    monkeypatch.setattr(rec.writer, "append", append)
    with pytest.raises(ValueError, match="evaluation failed"):
        rec.close()
    assert_terminal(rec)
    append.assert_called_once()
    assert [e["event_type"] for e in events(rec)] == ["session.start"]
    assert not manifest_path(rec.log_path).exists()
    with pytest.raises(RuntimeError, match="contract evaluation, contract.verdict"):
        rec.close()


def test_missing_required_receipt_cannot_report_success(tmp_path):
    rec = session(tmp_path, require_receipt=True)
    rec.writer.ed25519_key = None
    with pytest.raises(RuntimeError, match="receipt"):
        rec.close()
    assert_terminal(rec)
    assert not receipt_path(rec.log_path).exists()
    assert verify_log(rec.log_path, key(rec)) == ([], [])


def test_concurrent_close_observes_failure_after_cleanup(tmp_path, monkeypatch):
    rec = session(tmp_path)
    stopping, resume, waiting = Event(), Event(), Event()
    monkeypatch.setattr(rec.writer, "write_manifest", Mock(side_effect=OSError("write failed")))

    def stop():
        stopping.set()
        assert resume.wait(5)

    def second_close():
        waiting.set()
        rec.close("other")

    rec.sandbox.stop.side_effect = stop
    with ThreadPoolExecutor(2) as pool:
        owner = pool.submit(rec.close, "first")
        try:
            assert stopping.wait(5)
            waiter = pool.submit(second_close)
            assert waiting.wait(5)
            assert not waiter.done()
            with pytest.raises(RecorderClosedError):
                rec.record_step(command="late")
        finally:
            resume.set()
        with pytest.raises(OSError, match="write failed"):
            owner.result(timeout=5)
        with pytest.raises(RuntimeError, match="finalization failed during manifest"):
            waiter.result(timeout=5)
    assert_terminal(rec)
    assert events(rec)[-1]["data"]["reason"] == "first"


def test_deadline_stop_surfaces_manifest_failure_and_ignores_late_span(tmp_path, monkeypatch):
    clock = Mock(return_value=1.0)
    monkeypatch.setattr("agentbox.recorder.time", SimpleNamespace(monotonic=clock))

    def approve(request):
        clock.return_value += 2
        return True

    policy = SecurityPolicy(rules=[CommandRule(PolicyAction.REQUIRE_APPROVAL, prefix="echo")])
    rec = session(tmp_path, contract=TaskContract(deadline_s=1), policy=policy,
                  approver=CallbackApprover(approve))
    processor = _Callbacks(rec)
    span = SimpleNamespace(trace_id="t", span_id="s", span_data=SimpleNamespace(type="function"))
    processor.on_span_start(span)
    monkeypatch.setattr(rec.writer, "write_manifest", Mock(side_effect=OSError("write failed")))
    model = Mock()
    model.next_action.return_value = {"command": "echo example"}
    with pytest.raises(OSError, match="write failed"):
        run_agent("example", model, rec, verbose=False)
    model.next_action.assert_called_once()
    before = rec.log_path.read_bytes()
    processor.on_span_end(span)
    processor.shutdown()
    assert_terminal(rec)
    assert rec.log_path.read_bytes() == before
    records = events(rec)
    assert [e["event_type"] for e in records] == [
        "session.start", "approval.requested", "approval.decision", "contract.verdict", "session.end",
    ]
    assert records[-2]["data"]["budget_exceeded"]["limit"] == "deadline_s"
    assert records[-1]["data"]["reason"] == "contract_budget_exceeded:deadline_s"
    problems, incomplete = verify_log(rec.log_path, key(rec))
    assert not problems and incomplete


def test_docker_manifest_failure_releases_container_and_watcher(tmp_path):
    if not docker_available():
        pytest.skip("Docker daemon unavailable")
    backend = DockerSandbox(str(tmp_path / "workspace"))
    backend.start()
    try:
        rec = Recorder(
            "docker", workspace=backend.workspace, sandbox=backend,
            key_path=tmp_path / "key", log_dir=str(tmp_path / "runs"),
        )
        watcher = backend._events_proc
        manifest_path(rec.log_path).mkdir()
        with pytest.raises((PermissionError, IsADirectoryError)):
            rec.close("finished")
        assert not backend.started
        assert backend._events_proc is None
        if watcher is not None:
            watcher.wait(timeout=10)
        listing = subprocess.run(
            ["docker", "ps", "-a", "--filter", f"name={backend.name}", "--format", "{{.Names}}"],
            capture_output=True, text=True, check=True, timeout=15,
        )
        assert backend.name not in listing.stdout.splitlines()
    finally:
        if backend.started:
            backend.stop()
