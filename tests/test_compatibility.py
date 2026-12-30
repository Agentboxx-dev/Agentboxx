"""Consumer contracts and frozen evidence produced by published 0.5.x wheels."""

import inspect
import json
from pathlib import Path

import jsonschema
import pytest

import agentbox
from agentbox.cli import main
from agentbox.signer import verify_receipt


ROOT = Path(__file__).resolve().parents[1]
FIXTURES = ROOT / "tests/compatibility"
VERSIONS = ("0.5.0", "0.5.1")
TEST_KEY = bytes(range(32))  # Public test vector only.


def test_public_imports_are_additive():
    expected = set("""
        LoopConfig LoopDetector DockerSandbox LocalLinuxSandbox GVisorSandbox
        MicroVMSandbox gvisor_available GVisorNotAvailable docker_available
        DockerNotAvailable EgressPolicy Recorder RecorderClosedError SecurityPolicy
        ApprovalDecision ApprovalHandler ApprovalRequest CallbackApprover
        InteractiveApprover StaticApprover UnattendedApprovalError PolicyAction
        PolicyDecision CommandRule SemanticDriftConfig SemanticDriftDetector ChainWriter
        load_or_create_key verify_file verify_log TaskContract Assertion AssertionResult
        ContractVerdict assert_file_exists assert_file_contains assert_file_hash assert_command
    """.split())
    assert expected <= set(agentbox.__all__)
    for name in expected:
        assert getattr(agentbox, name) is not None


def test_recorder_call_shapes():
    # Bind historical calls without dispatching commands or creating a sandbox.
    recorder = agentbox.Recorder
    inspect.signature(recorder).bind("session", "workspace", "runs", key_path="key",
                                     require_receipt=True, ed25519_key_path="private")
    inspect.signature(recorder.run).bind(None, "cmd", "thought", 10, tool="shell", usage={})
    inspect.signature(recorder.record_step).bind(None, command="cmd", exit_code=1, stderr="error")
    inspect.signature(recorder.record_tool_call).bind(
        None, tool_name="name", tool_source="builtin", arguments={}, result={}, is_error=False
    )
    inspect.signature(recorder.close).bind(None, reason="done")


@pytest.mark.parametrize("version", VERSIONS)
def test_historical_session(version):
    source = FIXTURES / version
    log = source / "case.ndjson"
    manifest = json.loads((source / "case.manifest.json").read_bytes())
    records = [json.loads(line) for line in log.read_bytes().splitlines()]
    for record in records:
        jsonschema.validate(record, json.loads((ROOT / "docs/schema.json").read_bytes()))
        assert record["event"]["schema_version"] == "0.1"
    assert [r["event"]["event_type"] for r in records] == ["session.start", "tool.call", "session.end"]
    jsonschema.validate(manifest, json.loads((ROOT / "docs/manifest.schema.json").read_bytes()))
    assert agentbox.verify_file(log, TEST_KEY) == []
    assert agentbox.verify_log(log, TEST_KEY) == ([], [])
    problems, payload = verify_receipt(log, source / "case.receipt.json", source / "public.hex")
    assert not problems
    assert payload["version"] == 1
    assert payload["record_count"] == manifest["payload"]["records"] == len(records)
    assert payload["final_hash"] == manifest["payload"]["final_hash"] == records[-1]["hash"]


@pytest.mark.parametrize("version", VERSIONS)
def test_historical_cli_verdicts(version, tmp_path):
    source = FIXTURES / version
    key = tmp_path / "key"
    key.write_text(TEST_KEY.hex())
    original = source / "case.ndjson"
    receipt = source / "case.receipt.json"
    public = source / "public.hex"
    assert main(["verify", original, "-k", key]) == 0
    assert main(["verify", original, "-r", receipt, "-p", public]) == 0
    copy = tmp_path / original.name
    assert main(["verify", copy, "--key", key]) == 3
    copy.write_bytes(original.read_bytes())
    assert main(["verify", copy, "--key", key]) == 2  # No adjacent manifest.
    copy.write_bytes(copy.read_bytes().replace(b"hello", b"changed"))
    assert main(["verify", copy, "--receipt", receipt, "--pubkey", public]) == 1
