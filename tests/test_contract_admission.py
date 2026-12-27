"""Contract checks distinguish recorded actions from refused commands."""

import json
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock
from uuid import uuid4

import jsonschema
import pytest

from agentbox import (
    CallbackApprover, CommandRule, PolicyAction, Recorder, RecorderClosedError,
    SecurityPolicy, TaskContract, assert_file_exists,
)
from agentbox.agent import run_agent
from agentbox.executor import build_observation
from agentbox.signer import (
    generate_ed25519_keypair, manifest_path, receipt_path, verify_log, verify_receipt,
)
from agentbox.streaming import Capture


DOCS = Path(__file__).resolve().parents[1] / "docs"


def recorder(tmp_path, **kwargs):
    private, _ = generate_ed25519_keypair(tmp_path / "private", tmp_path / "public")
    return Recorder(
        "case", workspace=str(tmp_path / "work"), log_dir=str(tmp_path),
        key_path=tmp_path / "key", ed25519_key_path=private, require_receipt=True, **kwargs,
    )


def signed_stop(rec, limit, steps, actual):
    path = rec.log_path
    reason = f"contract_budget_exceeded:{limit}"
    assert rec.closed and rec.close_reason == reason
    rec.close("again")
    key = bytes.fromhex((path.parent / "key").read_text())
    assert verify_log(path, key) == ([], [])
    assert verify_receipt(path, receipt_path(path), path.parent / "public")[0] == []
    schema = jsonschema.Draft202012Validator(json.loads((DOCS / "schema.json").read_bytes()))
    records = [json.loads(line) for line in path.read_bytes().splitlines()]
    for record in records:
        schema.validate(record)
    manifest = json.loads(manifest_path(path).read_bytes())
    jsonschema.validate(manifest, json.loads((DOCS / "manifest.schema.json").read_bytes()))
    events = [r["event"] for r in records]
    kinds = [e["event_type"] for e in events]
    assert kinds[-2:] == ["contract.verdict", "session.end"]
    assert kinds.count("session.end") == kinds.count("contract.verdict") == 1
    verdict = events[-2]["data"]
    assert verdict["passed"] is False
    assert verdict["budget_exceeded"] == {
        "limit": limit, "budget": getattr(rec.contract, limit), "actual": actual,
    }
    assert events[-1]["data"]["reason"] == reason
    assert events[-1]["data"]["steps"] == rec.step_index == steps
    return kinds[1:-2]


@pytest.mark.parametrize("limit", ["max_steps", "max_duration_s", "deadline_s"])
def test_exact_limit_allows_completion_but_no_new_command(tmp_path, limit):
    contract = TaskContract(**{limit: 1})
    assert contract.evaluate(tmp_path, 1, 1, 1).passed
    refusal = contract.check_budgets(1, 1, 1, before_dispatch=True)
    assert refusal == {"limit": limit, "budget": 1, "actual": 2 if limit == "max_steps" else 1}
    verdict = contract.evaluate(tmp_path, 1, 1, 1, budget_exceeded=refusal)
    assert not verdict.passed
    assert verdict.budget_exceeded == refusal
    if limit != "max_steps":
        assert "exhausted" in verdict.summary


def test_budget_order_and_submillisecond_overrun():
    contract = TaskContract(max_steps=1, max_duration_s=1, deadline_s=1)
    assert contract.check_budgets(2, 2, 2)["limit"] == "max_steps"
    assert contract.check_budgets(1, 2, 2)["limit"] == "max_duration_s"
    assert contract.check_budgets(1, 1, 1.0001)["actual"] > 1


@pytest.mark.parametrize("source", ["step", "tool.call", "sandbox"])
def test_record_real_overrun_then_stop(tmp_path, source):
    backend = Mock()
    backend.describe.return_value = {"backend": "test"}
    rec = recorder(tmp_path, contract=TaskContract(max_duration_s=0.1), sandbox=backend)
    rec.record_step(command="prior", duration_ms=60)
    assert not rec.closed
    if source == "step":
        rec.record_step(command="completed", duration_ms=90)
    elif source == "tool.call":
        rec.record_tool_call(tool_name="lookup", tool_source="test", duration_ms=90)
    else:
        backend.run.return_value = build_observation(
            "example", 0, Capture(), Capture(), False, False, rec.workspace, 90
        )
        rec.run("example")
    assert rec.closed
    with pytest.raises(RecorderClosedError):
        rec.run("late")
    assert backend.run.call_count == (1 if source == "sandbox" else 0)
    backend.stop.assert_called_once()
    assert signed_stop(rec, "max_duration_s", 2, 0.15) == [
        "step", "tool.call" if source == "tool.call" else "step",
    ]


def test_negative_callback_duration_cannot_restore_budget(tmp_path):
    rec = recorder(tmp_path, contract=TaskContract(max_duration_s=0.1))
    rec.record_step(command="first", duration_ms=90)
    rec.record_step(command="second", duration_ms=-50)
    rec.record_tool_call(tool_name="third", tool_source="test", duration_ms=20)
    signed_stop(rec, "max_duration_s", 3, 0.11)


@pytest.mark.parametrize("steps", [0, 1, 2])
def test_step_refusal_counts_attempt_without_dispatch(tmp_path, monkeypatch, steps):
    rec = recorder(tmp_path, contract=TaskContract(max_steps=steps))
    dispatch = Mock(side_effect=lambda command, ws, timeout: build_observation(
        command, 0, Capture(), Capture(), False, False, ws, 1
    ))
    monkeypatch.setattr("agentbox.recorder.run_command", dispatch)
    for index in range(steps):
        rec.run(f"echo {index}")
        assert not rec.closed
    result = rec.run("echo refused")
    assert dispatch.call_count == steps
    assert result["blocked"] and result["signals"] == [] and result["sandbox"] is None
    assert result["observation"]["error_class"] == "ContractBudgetExceeded"
    assert result["observation"]["exit_code"] == 126
    assert result["budget_exceeded"] == rec.contract_verdict.budget_exceeded
    assert signed_stop(rec, "max_steps", steps, steps + 1) == ["step"] * steps
    assert "refused" not in rec.log_path.read_text(encoding="utf-8")


@pytest.mark.parametrize("limit", ["deadline_s", "max_duration_s"])
@pytest.mark.parametrize("seconds", [0, 1])
def test_spent_time_blocks_sandbox_at_equality(tmp_path, monkeypatch, seconds, limit):
    backend = Mock()
    backend.describe.return_value = {"backend": "test"}
    backend.run.side_effect = AssertionError("unexpected dispatch")
    clock = Mock(return_value=10.0)
    monkeypatch.setattr("agentbox.recorder.time", SimpleNamespace(monotonic=clock))
    rec = recorder(tmp_path, contract=TaskContract(**{limit: seconds}), sandbox=backend)
    if seconds:
        rec.record_step(command="prior", duration_ms=1000)
        clock.return_value += seconds
    assert not rec.closed
    assert rec.run("echo example")["blocked"]
    backend.run.assert_not_called()
    backend.stop.assert_called_once()
    assert signed_stop(rec, limit, seconds, seconds) == ["step"] * seconds


def test_completion_at_step_and_duration_limit_can_pass(tmp_path):
    rec = recorder(tmp_path, contract=TaskContract(max_steps=1, max_duration_s=0.1))
    rec.record_tool_call(tool_name="lookup", tool_source="test", duration_ms=100)
    assert not rec.closed
    rec.close("finished")
    assert rec.contract_verdict.passed
    assert rec.contract_verdict.budget_exceeded is None


def test_no_policy_or_approval_for_ineligible_command(tmp_path, monkeypatch):
    policy = SecurityPolicy(rules=[CommandRule(PolicyAction.REQUIRE_APPROVAL, prefix="echo")])
    decide = Mock(return_value=True)
    rec = recorder(tmp_path, contract=TaskContract(max_steps=1),
                   policy=policy, approver=CallbackApprover(decide))
    rec.record_tool_call(tool_name="first", tool_source="test")
    evaluate = Mock(wraps=policy.evaluate)
    monkeypatch.setattr(policy, "evaluate", evaluate)
    assert rec.run("echo example")["blocked"]
    evaluate.assert_not_called()
    decide.assert_not_called()
    assert signed_stop(rec, "max_steps", 1, 2) == ["tool.call"]


@pytest.mark.parametrize("direct", [False, True], ids=["handler", "direct"])
def test_deadline_expires_during_approval(tmp_path, monkeypatch, direct):
    clock = Mock(return_value=10.0)
    monkeypatch.setattr("agentbox.recorder.time", SimpleNamespace(monotonic=clock))
    dispatch = Mock(side_effect=AssertionError("unexpected dispatch"))
    monkeypatch.setattr("agentbox.recorder.run_command", dispatch)

    def approve(request):
        clock.return_value += 2
        return True

    policy = SecurityPolicy(rules=[CommandRule(PolicyAction.REQUIRE_APPROVAL, prefix="echo")])
    rec = recorder(tmp_path, contract=TaskContract(deadline_s=1),
                   policy=policy, approver=approve if direct else CallbackApprover(approve))
    result = rec.run("echo example")
    assert result["blocked"] and "policy" not in result
    dispatch.assert_not_called()
    assert signed_stop(rec, "deadline_s", 0, 2) == ["approval.requested", "approval.decision"]
    decision = json.loads(rec.log_path.read_bytes().splitlines()[2])["event"]
    assert decision["data"]["approved"] is True


def test_policy_block_consumes_one_step(tmp_path):
    policy = SecurityPolicy(rules=[CommandRule(PolicyAction.DENY, prefix="echo")])
    rec = recorder(tmp_path, contract=TaskContract(max_steps=1), policy=policy)
    assert rec.run("echo first")["observation"]["error_class"] == "PolicyViolation"
    assert rec.run("echo next")["observation"]["error_class"] == "ContractBudgetExceeded"
    assert signed_stop(rec, "max_steps", 1, 2) == ["policy.blocked"]


def test_driver_stops_at_first_refusal_and_preserves_evidence(tmp_path):
    backend = Mock()
    backend.describe.return_value = {"backend": "test"}
    rec = recorder(tmp_path, contract={"max_steps": 1}, sandbox=backend)
    backend.run.return_value = build_observation(
        "echo example", 0, Capture(), Capture(), False, False, rec.workspace, 1
    )
    model = Mock()
    model.next_action.return_value = {"command": "echo example"}
    result = run_agent("goal", model, rec, max_steps=3, verbose=False)
    assert result == {"reason": "contract_budget_exceeded:max_steps", "final": None}
    assert model.next_action.call_count == 2
    backend.run.assert_called_once()
    backend.stop.assert_called_once()
    paths = [rec.log_path, manifest_path(rec.log_path), receipt_path(rec.log_path)]
    before = [path.read_bytes() for path in paths]
    with pytest.raises(RecorderClosedError):
        rec.record_tool_call(tool_name="late", tool_source="test")
    assert signed_stop(rec, "max_steps", 1, 2) == ["step"]
    assert [path.read_bytes() for path in paths] == before


def test_refusal_retains_assertion_and_test_integrity_failures(tmp_path):
    workspace = tmp_path / "work"
    workspace.mkdir()
    fixture = workspace / "fixture.txt"
    fixture.write_text("original")
    contract = TaskContract(
        max_steps=0, test_files=["fixture.txt"], assertions=[assert_file_exists("missing.txt")]
    )
    rec = recorder(tmp_path, contract=contract)
    fixture.write_text("changed")
    assert rec.run("echo example")["blocked"]
    assert signed_stop(rec, "max_steps", 0, 1) == []
    verdict = rec.contract_verdict
    assert verdict.test_tampering
    assert "Security violation" in verdict.summary
    assert [item.kind for item in verdict.assertions] == ["file_exists", "test_integrity"]
    assert all(not item.passed for item in verdict.assertions)


def test_expiry_after_policy_write_is_checked_at_dispatch(tmp_path, monkeypatch):
    clock = Mock(return_value=10.0)
    monkeypatch.setattr("agentbox.recorder.time", SimpleNamespace(monotonic=clock))
    dispatch = Mock(side_effect=AssertionError("unexpected dispatch"))
    monkeypatch.setattr("agentbox.recorder.run_command", dispatch)
    policy = SecurityPolicy(rules=[CommandRule(PolicyAction.REQUIRE_APPROVAL, prefix="echo")])
    rec = recorder(tmp_path, contract=TaskContract(deadline_s=1), policy=policy,
                   approver=CallbackApprover(lambda request: True))
    append = rec.writer.append

    def write(kind, data):
        result = append(kind, data)
        if kind == "policy.approved":
            clock.return_value += 1
        return result

    monkeypatch.setattr(rec.writer, "append", write)
    assert rec.run("echo example")["blocked"]
    dispatch.assert_not_called()
    assert signed_stop(rec, "deadline_s", 0, 1) == [
        "approval.requested", "approval.decision", "policy.approved",
    ]


def test_langchain_keeps_completed_tool_when_duration_runs_over(tmp_path, monkeypatch):
    pytest.importorskip("langchain_core")
    from agentbox.integrations import langchain

    clock = Mock(return_value=10.0)
    monkeypatch.setattr(langchain, "time", SimpleNamespace(monotonic=clock))
    rec = recorder(tmp_path, contract=TaskContract(max_duration_s=0.1))
    handler = langchain.AgentboxxCallbackHandler("case", recorder=rec)
    first, other = uuid4(), uuid4()
    for uid in (first, other):
        handler.on_tool_start({"name": "example"}, "input", run_id=uid)
    clock.return_value += 0.25
    handler.on_tool_end("completed", run_id=first)
    assert rec.closed
    handler.on_tool_end("late", run_id=other)
    assert signed_stop(rec, "max_duration_s", 1, 0.25) == ["step"]


def test_openai_keeps_completed_tool_when_duration_runs_over(tmp_path, monkeypatch):
    pytest.importorskip("agents.tracing")
    from agentbox.integrations import openai_agents

    clock = Mock(return_value=10.0)
    monkeypatch.setattr(openai_agents, "time", SimpleNamespace(monotonic=clock))
    rec = recorder(tmp_path, contract=TaskContract(max_duration_s=0.1))
    processor = openai_agents.create_processor(rec)
    span = SimpleNamespace(
        trace_id="trace", span_id="span", parent_id=None, error=None,
        span_data=SimpleNamespace(type="function", name="lookup", mcp_data=None),
    )
    processor.on_span_start(span)
    clock.return_value += 0.25
    processor.on_span_end(span)
    assert rec.closed
    processor.on_trace_end(span)
    processor.shutdown()
    assert signed_stop(rec, "max_duration_s", 1, 0.25) == ["tool.call"]
