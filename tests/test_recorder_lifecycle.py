"""Session ownership across direct calls, the driver and framework callbacks."""

from concurrent.futures import ThreadPoolExecutor
import json
import signal
from threading import Event
import time
from types import SimpleNamespace
from unittest.mock import Mock
from uuid import uuid4

import pytest

from agentbox import (
    CallbackApprover, CommandRule, PolicyAction, Recorder, SecurityPolicy, TaskContract,
)
from agentbox.agent import run_agent
from agentbox.executor import build_observation
from agentbox.streaming import Capture
from agentbox.signer import (
    generate_ed25519_keypair, manifest_path, receipt_path, verify_log, verify_receipt,
)


def session(tmp_path, **kwargs):
    private, _ = generate_ed25519_keypair(tmp_path / "private", tmp_path / "public")
    return Recorder(
        "example", log_dir=str(tmp_path), workspace=str(tmp_path / "work"),
        key_path=tmp_path / "key", ed25519_key_path=private, require_receipt=True,
        **kwargs,
    )


def evidence(rec):
    path = rec.log_path
    return tuple(p.read_bytes() for p in (path, manifest_path(path), receipt_path(path)))


def verified(rec, reason, steps):
    path = rec.log_path
    key = bytes.fromhex((path.parent / "key").read_text())
    assert verify_log(path, key) == ([], [])
    assert verify_receipt(path, receipt_path(path), path.parent / "public")[0] == []
    events = [json.loads(line)["event"] for line in path.read_bytes().splitlines()]
    assert [e["event_type"] for e in events if e["event_type"] == "session.end"] == ["session.end"]
    assert events[-1]["event_type"] == "session.end"
    assert events[-1]["data"]["reason"] == reason
    assert events[-1]["data"]["steps"] == steps
    return events


@pytest.mark.parametrize("method, kwargs", [
    ("run", {"command": "echo example"}),
    ("record_step", {"command": "example"}),
    ("record_tool_call", {"tool_name": "example", "tool_source": "offline"}),
    ("set_goal", {"goal": "new goal"}),
])
def test_closed_recorder_is_immutable(tmp_path, monkeypatch, method, kwargs):
    rec = session(tmp_path)
    rec.close("finished")
    before = evidence(rec)
    dispatch = Mock(side_effect=AssertionError("unexpected dispatch"))
    monkeypatch.setattr("agentbox.recorder.run_command", dispatch)
    with pytest.raises(RuntimeError, match="closed"):
        getattr(rec, method)(**kwargs)
    rec.close("again")
    dispatch.assert_not_called()
    assert rec.step_index == 0 and rec.goal is None
    assert evidence(rec) == before
    verified(rec, "finished", 0)


def test_driver_stops_on_automatic_close(tmp_path, monkeypatch):
    rec = session(tmp_path, contract=TaskContract(deadline_s=1))
    model = Mock()
    model.next_action.return_value = {"command": "echo example"}

    def dispatch(command, workspace, timeout):
        rec.start_wall_clock -= 2
        return build_observation(command, 0, Capture(), Capture(), False, False, workspace, 1)

    run = Mock(side_effect=dispatch)
    monkeypatch.setattr("agentbox.recorder.run_command", run)
    result = run_agent("goal", model, rec, max_steps=3, verbose=False)
    reason = "contract_budget_exceeded:deadline_s"
    assert result == {"reason": reason, "final": None}
    assert run_agent("again", model, rec) == result
    assert rec.goal == "goal"
    model.next_action.assert_called_once()
    run.assert_called_once()
    assert verified(rec, reason, 1)[-2]["event_type"] == "contract.verdict"


def test_driver_discards_reply_after_close(tmp_path):
    rec = session(tmp_path)

    def reply(messages):
        rec.close("cancelled")
        return {"final": "late answer"}

    result = run_agent("goal", SimpleNamespace(next_action=reply), rec)
    assert result == {"reason": "cancelled", "final": None}
    verified(rec, "cancelled", 0)


@pytest.mark.parametrize("direct", [False, True], ids=["handler", "direct"])
def test_close_inside_approval_cancels_dispatch(tmp_path, monkeypatch, direct):
    def approve(request):
        rec.close("cancelled")
        return True

    policy = SecurityPolicy(rules=[CommandRule(PolicyAction.REQUIRE_APPROVAL, prefix="echo")])
    rec = session(tmp_path, policy=policy, approver=approve if direct else CallbackApprover(approve))
    monkeypatch.setattr("agentbox.recorder.run_command", Mock(side_effect=AssertionError))
    with pytest.raises(RuntimeError, match="closed"):
        rec.run("echo example")
    events = verified(rec, "cancelled", 0)
    assert [e["event_type"] for e in events[1:-1]] == ["approval.requested", "approval.decision"]


def test_close_drains_inflight_action_once(tmp_path):
    started, resume = Event(), Event()

    def dispatch(command, timeout):
        started.set()
        assert resume.wait(5)
        return build_observation(command, 0, Capture(), Capture(), False, False, rec.workspace, 1)

    backend = Mock()
    backend.describe.return_value = {"backend": "test"}
    backend.run.side_effect = dispatch
    rec = session(tmp_path, sandbox=backend)
    with ThreadPoolExecutor(2) as pool:
        action = pool.submit(rec.run, "echo example")
        assert started.wait(5)
        end = pool.submit(rec.close, "external")
        try:
            deadline = time.monotonic() + 5
            while not rec.closed and time.monotonic() < deadline:
                time.sleep(0.001)
            assert rec.closed and not manifest_path(rec.log_path).exists()
            with pytest.raises(RuntimeError, match="closed"):
                rec.record_step(command="late")
            assert not end.done()
        finally:
            resume.set()
        action.result(timeout=5)
        end.result(timeout=5)
    backend.stop.assert_called_once()
    assert verified(rec, "external", 1)[-2]["event_type"] == "step"


def test_langchain_discards_late_callbacks(tmp_path):
    pytest.importorskip("langchain_core")
    from agentbox.integrations.langchain import AgentboxxCallbackHandler

    rec = session(tmp_path)
    handler = AgentboxxCallbackHandler("example", recorder=rec)
    tool_id = uuid4()
    handler.on_tool_start({"name": "task"}, "input", run_id=tool_id)
    rec.close("caller")
    before = evidence(rec)
    assert not handler._pending_tools
    handler.on_tool_end("late", run_id=tool_id)
    handler.on_tool_error(ValueError(), run_id=tool_id)
    handler.on_tool_start({"name": "task"}, "late", run_id=uuid4())
    assert not handler._pending_tools
    assert evidence(rec) == before
    verified(rec, "caller", 0)


def test_openai_shutdown_after_caller_close(tmp_path):
    from agentbox.integrations.openai_agents import _Callbacks

    rec = session(tmp_path)
    processor = _Callbacks(rec)
    span = SimpleNamespace(trace_id="trace", span_id="span", span_data=SimpleNamespace(type="function"))
    processor.on_span_start(span)
    rec.close("caller")
    before = evidence(rec)
    assert not processor._pending
    processor.on_span_end(span)
    processor.on_trace_end(span)
    processor.shutdown()
    assert evidence(rec) == before
    verified(rec, "caller", 0)


def test_signal_during_append_seals_before_forwarding(tmp_path, monkeypatch):
    # Exercise the installed handler without sending a process-wide signal.
    handlers = {}
    forwarded = []

    def previous(signum, frame):
        forwarded.append((signum, evidence(rec)))

    monkeypatch.setattr(signal, "getsignal", lambda sig: previous)
    monkeypatch.setattr(signal, "signal", handlers.__setitem__)
    rec = session(tmp_path)
    append = rec.writer.append

    def interrupted(kind, data):
        if kind == "step":
            handlers[signal.SIGTERM](signal.SIGTERM, None)
        return append(kind, data)

    monkeypatch.setattr(rec.writer, "append", interrupted)
    rec.record_step(command="example")
    assert forwarded == [(signal.SIGTERM, evidence(rec))]
    verified(rec, "signal_sigterm", 1)


def test_failed_seal_does_not_reopen_or_retry(tmp_path, monkeypatch):
    rec = session(tmp_path)
    manifest = Mock(side_effect=OSError("storage unavailable"))
    monkeypatch.setattr(rec.writer, "write_manifest", manifest)
    with pytest.raises(OSError, match="storage unavailable"):
        rec.close("finished")
    original = rec.log_path.read_bytes()
    with pytest.raises(RuntimeError, match="closed"):
        rec.record_step(command="late")
    with pytest.raises(RuntimeError, match="finalization failed"):
        rec.close()
    manifest.assert_called_once()
    assert rec.log_path.read_bytes() == original


def test_late_openai_metadata_during_close(tmp_path, monkeypatch):
    from agentbox.integrations.openai_agents import _Callbacks

    rec = session(tmp_path)
    processor = _Callbacks(rec)
    append = rec._record_metadata

    def close_before_append(event, data):
        rec.close("caller")
        append(event, data)

    monkeypatch.setattr(rec, "_record_metadata", close_before_append)
    processor.on_trace_start(SimpleNamespace(trace_id="example"))
    assert len(verified(rec, "caller", 0)) == 2
