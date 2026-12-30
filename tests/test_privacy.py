"""Synthetic values only. Exercise both the signing and presentation boundaries."""
import csv
import hashlib
import json
import tarfile
import zipfile
from pathlib import Path
from unittest.mock import Mock

import jsonschema
import pytest

from agentbox import (
    ApprovalDecision, CommandRule, PolicyAction, Recorder, SecurityPolicy,
    TaskContract, assert_file_exists, cli,
)
from agentbox.bundle import create_bundle
from agentbox.redact import Redactor, redact_value
from agentbox.report import build_report_data
from agentbox.signer import generate_ed25519_keypair, manifest_path, receipt_path, verify_log, verify_receipt


CANARY = "synthetic-customer-48372"
SCHEMA = jsonschema.Draft202012Validator(json.loads(
    (Path(__file__).resolve().parents[1] / "docs/schema.json").read_text(encoding="utf-8")
))


def recorder(root, *, privacy="minimal", session="opaque", **kwargs):
    private, _ = generate_ed25519_keypair(root / "private", root / "public")
    return Recorder(session, log_dir=str(root / "runs"), workspace=str(root / "workspace"),
                    key_path=root / "key", ed25519_key_path=private, agent_id=CANARY,
                    privacy=privacy, **kwargs)


def verify(rec, root):
    log = rec.log_path
    assert verify_log(log, bytes.fromhex((root / "key").read_text())) == ([], [])
    assert not verify_receipt(log, receipt_path(log), root / "public")[0]
    records = [json.loads(line) for line in log.read_bytes().splitlines()]
    for record in records:
        SCHEMA.validate(record)
    return [record["event"] for record in records]


def evidence(rec):
    log = rec.log_path
    return tuple(p.read_bytes() for p in (log, manifest_path(log), receipt_path(log)))


def record_failed_work(rec):
    rec.record_step(command=CANARY, thought=CANARY, stdout=CANARY, stderr=f"Error: {CANARY}",
                    exit_code=1, tool=CANARY, usage={CANARY: 10}, workspace_hash_val=CANARY)
    rec.record_tool_call(tool_name=CANARY, tool_source=CANARY, thought=CANARY, is_error=True,
                         arguments={CANARY: [{"nested": CANARY, "number": 48372}]},
                         result={"error": [CANARY]}, usage={CANARY: 3})
    rec.close(reason=CANARY)


@pytest.mark.parametrize("redact", [redact_value, Redactor().redact_value])
def test_secret_context_survives_dicts_and_lists(redact):
    value = {"credentials": [{"response": {"text": CANARY}}, CANARY], "public": "ok"}
    clean, counts = redact(value)
    assert counts == {"secret_key": 2}
    assert clean["public"] == "ok"
    assert CANARY not in json.dumps(clean)
    assert value["credentials"][0]["response"]["text"] == CANARY


def test_minimal_evidence_preserves_outcomes_and_signatures(tmp_path):
    contract = TaskContract(description=CANARY, assertions=[assert_file_exists(CANARY, name=CANARY)])
    rec = recorder(tmp_path, contract=contract)
    record_failed_work(rec)
    assert CANARY.encode() not in b"".join(evidence(rec))
    events = verify(rec, tmp_path)
    by_kind = {e["event_type"]: e["data"] for e in events}
    assert by_kind["session.start"]["privacy"] == "minimal"
    step = by_kind["step"]
    assert step["exit_code"] == 1
    assert step["stderr"]["text"] == ""
    assert step["stderr"]["sha256"] == hashlib.sha256(b"").hexdigest()
    assert step["command_fingerprint"] == step["workspace_hash"] == "[omitted]"
    assert by_kind["tool.call"]["is_error"]
    assert by_kind["tool.call"]["arguments"] == by_kind["tool.call"]["result"] == "[omitted]"
    assert not by_kind["contract.verdict"]["assertions"][0]["passed"]
    assert by_kind["session.end"] == {"steps": 2, "reason": "[omitted]"}


def test_minimal_capture_does_not_change_execution_or_detection(tmp_path):
    box = Mock()
    box.describe.return_value = {"backend": "docker", "image": CANARY}

    def run(command, timeout):
        return {"command": command, "command_fingerprint": "same", "exit_code": 1,
                "stdout": {"text": CANARY, "total_chars": 24},
                "stderr": {"text": CANARY, "total_chars": 24, "truncated": True},
                "workspace_hash": "same", "duration_ms": 2, "timed_out": False,
                "error_signature": CANARY, "error_class": CANARY, "extra": CANARY,
                "sandbox": {"oom_killed": True, "error": CANARY, "mem_bytes": 32},
                "egress_events": [{"host": CANARY, "method": CANARY, "port": 80, "allowed": False}]}

    box.run.side_effect = run
    rec = recorder(tmp_path, sandbox=box)
    for _ in range(4):
        result = rec.run(CANARY)
        assert result["observation"]["stdout"]["text"] == CANARY
    assert box.run.call_args.args[0] == CANARY
    assert any(s["kind"] == "loop.exact" for s in result["signals"])
    rec.close()
    events = verify(rec, tmp_path)
    assert CANARY not in json.dumps(events)
    assert any(e["event_type"] == "analysis.signal" and e["data"]["kind"] == "loop.exact" for e in events)
    assert any(e["event_type"] == "network.egress" and not e["data"]["allowed"] for e in events)
    assert any(e["event_type"] == "sandbox.crash" and e["data"]["kind"] == "oom_kill" for e in events)
    assert any(e["event_type"] == "step" and e["data"]["stderr"]["truncated"] for e in events)


@pytest.mark.parametrize("privacy", ["standard", "minimal"])
def test_approval_uses_real_command_and_records_safe_decision(tmp_path, privacy):
    seen = []

    class Deny:
        def request_approval(self, request):
            seen.append(request.command)
            return ApprovalDecision(False, approver=CANARY, rationale=CANARY)

    rule = CommandRule(PolicyAction.REQUIRE_APPROVAL, prefix="touch", name="confirm", reason="write")
    rec = recorder(tmp_path, privacy=privacy, policy=SecurityPolicy(rules=[rule]),
                   approver=Deny(), redact_patterns=[("customer", CANARY)])
    command = f"touch {CANARY}"
    result = rec.run(command, thought=CANARY)
    rec.close()
    assert seen == [command] and result["blocked"]
    events = verify(rec, tmp_path)
    assert [e["event_type"] for e in events[1:4]] == [
        "approval.requested", "approval.decision", "policy.blocked",
    ]
    assert not events[2]["data"]["approved"]
    assert CANARY not in json.dumps(events[1:3])


def test_minimal_retains_budget_stop_and_hides_framework_metadata(tmp_path):
    rec = recorder(tmp_path, contract=TaskContract(max_steps=0))
    rec._record_metadata("openai.span", {"state": "failed", "name": CANARY, "trace": CANARY})
    rec._record_metadata("future.event", {"unknown": CANARY})
    rec.run(CANARY)
    events = verify(rec, tmp_path)
    assert CANARY not in json.dumps(events)
    assert events[1]["data"] == {"state": "failed"}
    assert events[2]["data"] == {}
    assert events[-2]["data"]["budget_exceeded"]["limit"] == "max_steps"
    assert events[-1]["data"]["reason"] == "contract_budget_exceeded:max_steps"


@pytest.mark.parametrize("fmt", ["zip", "tar.gz"])
def test_bundle_from_minimal_capture_has_no_private_content(tmp_path, fmt):
    rec = recorder(tmp_path, contract=TaskContract(description=CANARY, max_steps=10))
    record_failed_work(rec)
    before = evidence(rec)
    bundle = create_bundle(rec.log_path, output=tmp_path / f"sample.{fmt}",
                           pubkey_path=tmp_path / "public", fmt=fmt)
    if fmt == "zip":
        with zipfile.ZipFile(bundle) as z:
            files = {name: z.read(name) for name in z.namelist()}
    else:
        with tarfile.open(bundle) as tar:
            files = {m.name: tar.extractfile(m).read() for m in tar if m.isfile()}
    assert "viewer.html" in files
    assert not any(CANARY.encode() in content for content in files.values())
    assert (files["audit.ndjson"], files["manifest.json"], files["receipt.json"]) == before
    assert evidence(rec) == before
    verify(rec, tmp_path)


@pytest.mark.parametrize("fmt", ["text", "html", "json", "csv"])
def test_minimal_view_of_existing_evidence_is_read_only(tmp_path, fmt):
    rec = recorder(tmp_path, privacy="standard", session=CANARY)
    record_failed_work(rec)
    before = evidence(rec)
    assert CANARY.encode() in before[0]
    output = tmp_path / f"summary.{fmt}"
    command = "export" if fmt == "csv" else "report"
    args = [command, rec.log_path, "--format", fmt, "--minimal", "-o"]
    assert cli.main([*args, output]) == 0
    text = output.read_text(encoding="utf-8")
    assert CANARY not in text and "[omitted]" in text
    if fmt == "csv":
        assert list(csv.DictReader(text.splitlines()))[0]["exit_code"] == "1"
    if fmt == "json":
        report = json.loads(text)
        assert report["summary"]["failed_tool_calls"] == report["summary"]["failed_steps"] == 1
    for path in (output, rec.log_path, receipt_path(rec.log_path), manifest_path(rec.log_path)):
        assert cli.main([*args, path]) == cli.EXIT_ERROR
    assert evidence(rec) == before
    events = verify(rec, tmp_path)
    original = json.dumps(events)
    assert CANARY not in json.dumps(build_report_data(events, minimal=True))
    assert original == json.dumps(events)


def test_invalid_mode_fails_before_recording(tmp_path):
    with pytest.raises(ValueError, match="privacy"):
        Recorder("bad", log_dir=str(tmp_path), key_path=tmp_path / "key", privacy="minmal")
    assert not list(tmp_path.iterdir())
