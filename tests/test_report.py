"""Tests for text, JSON, and self-contained HTML reports."""
import gzip
import json
import re

import pytest

from agentbox import cli
from agentbox.recorder import Recorder
from agentbox.report import build_report_data, render_html, render_json, render_text
from agentbox.signer import ChainWriter, load_or_create_key, manifest_path, recover_log, verify_log


def test_report_distinguishes_requested_runtime_and_fallback():
    events = _sample_events()
    events[0]["data"]["isolation"] = {
        "backend": "gvisor", "requested_runtime": "runsc", "runtime_status": "requested",
    }
    events[1]["data"]["isolation"] = {
        "backend": "docker", "runtime": "runc", "runtime_status": "inspected", "fallback": True,
    }
    html = render_html(build_report_data(events))
    assert "gvisor requested (runsc) / executed with docker fallback (runc)" in html


def test_legacy_report_qualifies_label_without_changing_data():
    events = _sample_events()
    events[0]["data"]["isolation"] = {"backend": "microvm"}
    data = build_report_data(events)
    assert "legacy microvm label (isolation unconfirmed)" in render_html(data)
    assert data["session"]["isolation"]["backend"] == "microvm"


def _sample_events():
    return [
        {
            "seq": 1,
            "event_type": "session.start",
            "ts": 1700000000.0,
            "data": {
                "session_id": "test-sess-1",
                "isolation": {"backend": "local"},
                "agent_id": "test-agent",
            },
        },
        {
            "seq": 2,
            "event_type": "step",
            "ts": 1700000001.0,
            "data": {
                "step_index": 1,
                "command": "echo hello <script>alert(1)</script>",
                "exit_code": 0,
                "duration_ms": 15,
                "stdout": {"text": "hello\n", "total_bytes": 6, "truncated": False},
                "stderr": {"text": "", "total_bytes": 0, "truncated": False},
                "redactions": {"test_pattern": 2},
            },
        },
        {
            "seq": 3,
            "event_type": "step",
            "ts": 1700000002.0,
            "data": {
                "step_index": 2,
                "command": "cat nonexistent",
                "exit_code": 1,
                "duration_ms": 10,
                "thought": "Let's read the file",
                "error_class": "file_not_found",
                "error_signature": "No such file or directory",
                "stdout": {"text": "", "total_bytes": 0, "truncated": False},
                "stderr": {"text": "cat: nonexistent: No such file or directory\n", "total_bytes": 45, "truncated": False},
            },
        },
        {
            "seq": 4,
            "event_type": "analysis.signal",
            "ts": 1700000003.0,
            "data": {
                "step_index": 2,
                "kind": "error_repeat",
                "severity": "warn",
                "count": 2,
                "hint": "Check if file exists before reading",
            },
        },
        {
            "seq": 5,
            "event_type": "sandbox.crash",
            "ts": 1700000004.0,
            "data": {
                "step_index": 2,
                "kind": "oom",
                "exit_code": 137,
                "oom_killed": True,
            },
        },
        {
            "seq": 6,
            "event_type": "session.end",
            "ts": 1700000005.0,
            "data": {"reason": "completed", "steps": 2},
        },
    ]


def test_build_report_data_aggregates_correctly():
    events = _sample_events()
    data = build_report_data(events)
    assert data["session"]["session_id"] == "test-sess-1"
    assert data["session"]["duration_s"] == 5.0
    assert data["summary"]["total_steps"] == 2
    assert data["summary"]["successful_steps"] == 1
    assert data["summary"]["failed_steps"] == 1
    assert data["summary"]["signals"] == 1
    assert data["summary"]["crashes"] == 1
    assert data["summary"]["total_redactions"] == 2


@pytest.mark.parametrize("custom_reason", [None, 'host <restart> & "maintenance"'])
def test_recovered_session_report_preserves_evidence(tmp_path, capsys, custom_reason):
    path = tmp_path / "case.ndjson"
    key = load_or_create_key(tmp_path / "key")
    writer = ChainWriter(path, key)
    writer.append("session.start", {"session_id": "case", "isolation": {"backend": "local"}})
    options = {} if custom_reason is None else {"reason": custom_reason}
    terminal, _, _ = recover_log(path, key, **options)
    reason = custom_reason or "interrupted"
    original = (path.read_bytes(), manifest_path(path).read_bytes())

    assert cli.main(["report", path, "-f", "json"]) == cli.EXIT_OK
    session = json.loads(capsys.readouterr().out)["session"]
    assert session["reason"] == reason
    assert session["status"] == "interrupted"
    assert session["recovered_at"] == terminal["event"]["data"]["recovered_at"]
    assert session["ended_at"] is None and session["duration_s"] is None
    assert "verified" not in session

    assert cli.main(["report", path]) == cli.EXIT_OK
    text = capsys.readouterr().out
    assert "Session status: interrupted" in text
    assert f"Recovery reason: {reason}" in text
    assert "Recovered at:" in text
    assert "verified" not in text.lower()

    assert cli.main(["report", path, "-f", "html"]) == cli.EXIT_OK
    page = capsys.readouterr().out
    assert "Session status: interrupted" in page
    assert "Recovered at:" in page and "Recovery reason:" in page
    if custom_reason:
        assert 'host &lt;restart&gt; &amp; &quot;maintenance&quot;' in page
        assert custom_reason not in page
    assert "Nones" not in page and "verified" not in page.lower()
    assert (path.read_bytes(), manifest_path(path).read_bytes()) == original
    assert verify_log(path, key) == ([], [])


def test_compressed_report_uses_event_time_only_as_recovery_time(tmp_path):
    events = _sample_events()[:-1]
    events.append({"event_type": "session.recovered", "ts": 1700000020, "data": {"reason": "restart"}})
    path = tmp_path / "case.ndjson.gz"
    with gzip.open(path, "wt", encoding="utf-8") as stream:
        for event in events:
            stream.write(json.dumps({"event": event}) + "\n")
    output = tmp_path / "report.json"
    assert cli.main(["report", path, "-f", "json", "-o", output]) == cli.EXIT_OK
    session = json.loads(output.read_text(encoding="utf-8"))["session"]
    assert session["status"] == "interrupted" and session["reason"] == "restart"
    assert session["recovered_at"] == 1700000020
    assert session["ended_at"] is None and session["duration_s"] is None


@pytest.mark.parametrize("closed", [False, True], ids=["open", "ended"])
def test_session_status_without_recovery(closed):
    events = _sample_events()
    data = build_report_data(events if closed else events[:-1])
    session = data["session"]
    status = "ended" if closed else "open"
    assert session["status"] == status
    assert session["recovered_at"] is None
    assert session["reason"] == ("completed" if closed else None)
    assert session["ended_at"] == (1700000005.0 if closed else None)
    assert session["duration_s"] == (5.0 if closed else None)
    for output in (render_text(data), render_html(data)):
        assert f"Session status: {status}" in output
        assert "Recovered at:" not in output and "Nones" not in output


@pytest.mark.parametrize("fields,event_time,expected", [
    ({"recovered_at": 1700000010.5}, 1700000020, 1700000010.5),
    ({"recovered_at": 0}, 1700000020, 0),
    ({}, 1700000020, 1700000020),
    ({"recovered_at": None}, 1700000020, 1700000020),
    ({"recovered_at": "unknown"}, 1700000020, 1700000020),
    ("unavailable", 1700000020, 1700000020),
    ({"recovered_at": True}, None, None),
    ({"recovered_at": 10**30}, None, None),
    ({}, None, None),
])
def test_recovery_time_is_independent_of_session_end(fields, event_time, expected):
    events = _sample_events()[:-1]
    events.append({"event_type": "session.recovered", "ts": event_time, "data": fields})
    data = build_report_data(events)
    session = json.loads(render_json(data))["session"]
    assert session["status"] == "interrupted"
    assert session["reason"] is None
    assert session["recovered_at"] == expected
    assert session["ended_at"] is None and session["duration_s"] is None
    assert data["summary"]["total_steps"] == 2


@pytest.mark.parametrize("timestamp,display", [
    (None, "unknown"),
    (0, "1970-01-01 00:00:00 UTC"),
    (1700000020, "2023-11-14 22:13:40 UTC"),
])
def test_recovery_time_display_without_reason(timestamp, display):
    data = build_report_data([{"event_type": "session.recovered", "ts": timestamp}])
    for output in (render_text(data), render_html(data)):
        assert "Recovery reason: unknown" in output
        assert f"Recovered at: {display}" in output
    assert 'class="card-val">unknown</div>' in render_html(data)


def test_recovery_reason_is_safe_in_terminal_and_preserved_in_json():
    reason = "restart\n\x1b[2Jmaintenance"
    data = build_report_data([{"event_type": "session.recovered", "data": {"reason": reason}}])
    text = render_text(data)
    assert "\x1b" not in text
    assert "restart\n" not in text
    assert json.loads(render_json(data))["session"]["reason"] == reason


def test_render_json_valid_and_complete():
    events = _sample_events()
    data = build_report_data(events)
    out = render_json(data)
    parsed = json.loads(out)
    assert parsed["session"]["session_id"] == "test-sess-1"
    assert len(parsed["steps"]) == 2
    assert len(parsed["signals"]) == 1
    assert len(parsed["sandbox_crashes"]) == 1


def test_render_html_is_self_contained_and_escapes():
    events = _sample_events()
    data = build_report_data(events)
    html_out = render_html(data)

    # Valid HTML structure
    assert html_out.startswith("<!DOCTYPE html>")
    assert "</html>" in html_out
    assert "agentbox flight report" in html_out

    # Strictly self-contained: no external stylesheets, fonts, or scripts
    assert "<script" not in html_out.lower()
    assert "<link" not in html_out.lower()
    assert "@import" not in html_out.lower()
    assert not re.search(r"https?://", html_out)

    # Proper XSS escaping
    assert "<script>alert(1)</script>" not in html_out
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in html_out


def test_render_text_contains_steps_and_crashes():
    events = _sample_events()
    data = build_report_data(events)
    txt = render_text(data, color=False)
    assert "[  1] ok  exit=0" in txt
    assert "[  2] ERR exit=1" in txt
    assert "2 steps, 1 signals" in txt
    assert "crash [oom] exit=137" in txt


def test_cli_report_json_and_html(tmp_path, capsys):
    rec = Recorder("test-run", workspace=str(tmp_path / "ws"),
                   log_dir=str(tmp_path / "runs"), key_path=tmp_path / "key")
    rec.run("echo test_cli")
    rec.close("done")

    # JSON to stdout
    assert cli.main(["report", str(rec.log_path), "--format", "json"]) == cli.EXIT_OK
    out = capsys.readouterr().out
    parsed = json.loads(out)
    assert parsed["session"]["session_id"] == "test-run"
    assert parsed["summary"]["total_steps"] == 1

    # HTML to file
    html_file = tmp_path / "report.html"
    assert cli.main(["report", str(rec.log_path), "-f", "html", "-o", str(html_file)]) == cli.EXIT_OK
    assert html_file.exists()
    assert "<!DOCTYPE html>" in html_file.read_text(encoding="utf-8")

    # Bad output path fails cleanly
    bad_path = tmp_path / "missing_subdir" / "out.html"
    assert cli.main(["report", str(rec.log_path), "-o", str(bad_path)]) == cli.EXIT_ERROR
    assert "cannot write to" in capsys.readouterr().err
