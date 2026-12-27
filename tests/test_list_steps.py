"""The list command counts actions independently of its integrity verdict."""

import json

import pytest

from agentbox import CommandRule, PolicyAction, Recorder, SecurityPolicy, TaskContract, cli
from agentbox.signer import ChainWriter, load_or_create_key, recover_log


@pytest.fixture
def key(tmp_path, monkeypatch):
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("USERPROFILE", str(tmp_path))
    return load_or_create_key()


def listed(directory, capsys):
    assert cli.main(["list", str(directory)]) == 0
    header, *lines = capsys.readouterr().out.splitlines()
    assert header.split() == ["SESSION", "STARTED", "STEPS", "VERIFIES"]
    return {line.split()[0]: line.split()[-2:] for line in lines}


def test_list_matches_recorder_totals(tmp_path, key, capsys):
    runs = tmp_path / "runs"

    def session(name, **options):
        return Recorder(name, workspace=str(tmp_path / "ws"), log_dir=str(runs), **options)

    with session("tool") as rec:
        rec.record_tool_call(tool_name="search", tool_source="mock")
    with session("nested") as rec:
        rec.record_step(command="parent")
        rec.record_tool_call(tool_name="lookup", tool_source="mock", parent_step=1)
        rec.record_step(command="child", parent_step=2)
    approve = SecurityPolicy(rules=[CommandRule(PolicyAction.REQUIRE_APPROVAL, prefix="echo")])
    with session("approved", policy=approve, approver=lambda request: True) as rec:
        assert rec.run("echo allowed")["observation"]["exit_code"] == 0
    deny = SecurityPolicy(rules=[CommandRule(PolicyAction.DENY, prefix="echo")])
    with session("blocked", policy=deny, contract=TaskContract(max_steps=1)) as rec:
        assert rec.run("echo denied")["observation"]["error_class"] == "PolicyViolation"
        assert rec.run("echo refused")["observation"]["error_class"] == "ContractBudgetExceeded"

    rows = listed(runs, capsys)
    for name, expected in {"tool": 1, "nested": 3, "approved": 1, "blocked": 1}.items():
        last = (runs / f"{name}.ndjson").read_bytes().splitlines()[-1]
        assert json.loads(last)["event"]["data"]["steps"] == expected
        assert rows[name] == [str(expected), "OK"]


def test_list_counts_distinct_actions_without_an_end_total(tmp_path, key, capsys):
    path = tmp_path / "partial.ndjson"
    writer = ChainWriter(path, key)
    writer.append("session.start", {"session_id": "partial"})
    writer.append("step", {"command": "legacy"})
    writer.append("tool.call", {"step_index": 3, "parent_step_index": 1})
    writer.append("policy.blocked", {"step_index": 2})
    writer.append("step", {"step_index": 1})
    writer.append("tool.call", {"step_index": 3})
    for kind in ("approval.requested", "policy.approved", "analysis.signal", "contract.verdict"):
        writer.append(kind, {"step_index": 4})

    assert listed(tmp_path, capsys)["partial"] == ["4", "INCOMPLETE"]
    recover_log(path, key)
    assert listed(tmp_path, capsys)["partial"] == ["4", "OK"]


def test_list_uses_the_terminal_total_only_when_verified(tmp_path, key, capsys):
    path = tmp_path / "case.ndjson"
    writer = ChainWriter(path, key)
    writer.append("tool.call", {"step_index": 1})
    writer.append("session.end", {"steps": 7})
    writer.write_manifest()
    assert listed(tmp_path, capsys)["case"] == ["7", "OK"]
    path.write_bytes(path.read_bytes().replace(b'"steps": 7', b'"steps": 9'))
    assert listed(tmp_path, capsys)["case"] == ["1", "TAMPERED"]


@pytest.mark.parametrize("total", [True, False, -1, "8", 2.5, None])
def test_invalid_totals_fall_back_to_observed_actions(tmp_path, key, capsys, total):
    writer = ChainWriter(tmp_path / "case.ndjson", key)
    writer.append("tool.call", {"step_index": 1})
    writer.append("policy.blocked", {"step_index": 2})
    writer.append("session.end", {"steps": total})
    writer.write_manifest()
    assert listed(tmp_path, capsys)["case"] == ["2", "OK"]


def test_unavailable_key_does_not_promote_closing_total(tmp_path, key, capsys, monkeypatch):
    writer = ChainWriter(tmp_path / "case.ndjson", key)
    writer.append("tool.call", {"step_index": 5})
    writer.append("session.end", {"steps": 8})
    writer.write_manifest()
    home = tmp_path / "other"
    home.mkdir()
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("USERPROFILE", str(home))
    assert listed(tmp_path, capsys)["case"] == ["1", "UNAVAILABLE"]
    assert not (home / ".agentbox").exists()


def test_only_a_final_session_end_supplies_a_total(tmp_path, key, capsys):
    writer = ChainWriter(tmp_path / "case.ndjson", key)
    writer.append("session.end", {"steps": 9})
    writer.append("step", {"step_index": 1})
    writer.write_manifest()
    assert listed(tmp_path, capsys)["case"] == ["1", "OK"]


def test_malformed_and_empty_rows_do_not_hide_other_sessions(tmp_path, key, capsys):
    (tmp_path / "empty.ndjson").touch()
    (tmp_path / "broken.ndjson").write_bytes(b'{"event":')
    writer = ChainWriter(tmp_path / "bad-index.ndjson", key)
    writer.append("tool.call", {"step_index": True})
    writer = ChainWriter(tmp_path / "metadata.ndjson", key)
    writer.append("approval.requested", {"step_index": 1})
    writer.append("policy.approved", {"step_index": 1})
    writer.append("contract.verdict", {"passed": False})
    assert listed(tmp_path, capsys) == {
        "empty": ["0", "EMPTY"],
        "broken": ["?", "TAMPERED"],
        "bad-index": ["?", "INCOMPLETE"],
        "metadata": ["0", "INCOMPLETE"],
    }


def test_sparse_tracking_is_bounded_without_limiting_ordered_logs(tmp_path, key, capsys, monkeypatch):
    monkeypatch.setattr(cli._ObservedSteps, "MAX_PENDING", 2)
    ordered = ChainWriter(tmp_path / "ordered.ndjson", key)
    sparse = ChainWriter(tmp_path / "sparse.ndjson", key)
    for index in range(1, 5):
        ordered.append("tool.call", {"step_index": index})
        sparse.append("tool.call", {"step_index": index * 2})
    assert listed(tmp_path, capsys) == {
        "ordered": ["4", "INCOMPLETE"],
        "sparse": ["?", "INCOMPLETE"],
    }
