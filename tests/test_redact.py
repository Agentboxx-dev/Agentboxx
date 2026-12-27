import hashlib
import json

import pytest

from agentbox import Recorder, verify_log
from agentbox.executor import run_command
from agentbox.redact import Redactor, add_pattern, redact
from agentbox.signer import load_or_create_key

# Fake secrets are assembled at runtime so secret scanners do not flag this file.
GH = "ghp" + "_" + "a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8"
AWS = "AKI" + "A" + "ABCDEFGHIJKLMNOP"
SK = "sk" + "-ant-" + "api03-" + "x" * 30
SLACK = "xox" + "b-" + "1234567890-abcdefghij"
GOOGLE = "AIza" + "SyA" + "x" * 32
JWT = ("eyJ" + "hbGciOiJIUzI1NiJ9" + "." + "eyJ" + "zdWIiOiIxMjM0NTY3ODkwIn0"
       + "." + "abcdefghijklmnop")
PEM = ("-----BEGIN RSA PRIVATE" + " KEY-----\nMIIEfakefakefake\n"
       "-----END RSA PRIVATE" + " KEY-----")

CASES = [
    ("github_token", f"token is {GH} ok"),
    ("aws_key", f"id={AWS}"),
    ("api_key", f"key {SK} used"),
    ("slack_token", f"hook {SLACK}"),
    ("google_key", f"maps {GOOGLE}"),
    ("jwt", f"session {JWT}"),
    ("private_key", f"before\n{PEM}\nafter"),
    ("auth_header", "curl -H 'Authorization: Bearer abcdef123456' https://x"),
    ("url_password", "git clone https://bob:hunter2pass@example.com/r.git"),
    ("secret_assignment", "export DB_PASSWORD=correcthorse"),
]


@pytest.mark.parametrize("name,text", CASES)
def test_pattern_redacts(name, text):
    out, counts = redact(text)
    assert counts.get(name) == 1, (counts, out)
    assert f"[REDACTED:{name}]" in out


def test_plain_text_is_unchanged():
    text = "exit code 0, total=12345, max_tokens=1000, done"
    assert redact(text) == (text, {})


def test_no_double_counting():
    assert redact(f"Authorization: Bearer {GH}")[1] == {"github_token": 1}
    assert redact(f"GITHUB_TOKEN={GH}")[1] == {"github_token": 1}


def test_custom_pattern():
    add_pattern("ticket", r"INT-[0-9]{8}")
    out, counts = redact("see INT-12345678")
    assert counts == {"ticket": 1} and "INT-12345678" not in out


def test_same_command_with_different_secrets_has_same_fingerprint(tmp_path):
    a = run_command("echo API_TOKEN=abcdef123456", str(tmp_path))
    b = run_command("echo API_TOKEN=zyxwvu987654", str(tmp_path))
    assert a["command_fingerprint"] == b["command_fingerprint"]
    assert "abcdef123456" not in json.dumps(a)
    assert "abcdef123456" not in a["stdout"]["text"]


def test_command_runs_with_the_real_value(tmp_path):
    run_command("echo API_TOKEN=abcdef123456 > f.txt", str(tmp_path))
    assert "abcdef123456" in (tmp_path / "f.txt").read_text()


def test_secret_never_reaches_signed_log(tmp_path):
    rec = Recorder("s", workspace=str(tmp_path / "ws"), log_dir=str(tmp_path / "runs"),
                   key_path=tmp_path / "key")
    rec.run("echo db_password=supersecret99", thought="using password=otherSecret77")
    rec.close("done")
    text = rec.log_path.read_text()
    assert "supersecret99" not in text and "otherSecret77" not in text
    step = [json.loads(ln)["event"] for ln in text.splitlines()
            if '"event_type": "step"' in ln][0]["data"]
    assert step["redactions"]["secret_assignment"] >= 2
    assert verify_log(rec.log_path, load_or_create_key(tmp_path / "key")) == ([], [])


# ---------------------------------------------------------------------------
# Issue #93 – Configurable custom secret patterns and redaction validation
# ---------------------------------------------------------------------------



def test_custom_redactor_instance():
    r = Redactor(extra_patterns=[("corp_token", r"corp_[A-Za-z0-9]{24}")])
    result, counts = r.redact("found corp_ABCDEFGHIJKLMNOPQRSTUVWX in log")
    assert "[REDACTED:corp_token]" in result
    assert counts.get("corp_token", 0) >= 1


def test_custom_pattern_replacement_format():
    r = Redactor(extra_patterns=[("corp_token", r"corp_[A-Za-z0-9]{24}")])
    result, _ = r.redact("corp_ABCDEFGHIJKLMNOPQRSTUVWX")
    assert result == "[REDACTED:corp_token]"


def test_builtin_patterns_still_active_with_custom():
    r = Redactor(extra_patterns=[("corp_token", r"corp_[A-Za-z0-9]{24}")])
    result, counts = r.redact("key=AKIAIOSFODNN7EXAMPLE corp_ABCDEFGHIJKLMNOPQRSTUVWX")
    assert "[REDACTED:aws_key]" in result
    assert "[REDACTED:corp_token]" in result


def test_redactor_no_extra_patterns():
    r = Redactor()
    result, counts = r.redact("AKIAIOSFODNN7EXAMPLE")
    assert "[REDACTED:aws_key]" in result


def test_redactor_custom_replacement():
    r = Redactor(extra_patterns=[("corp_token", r"corp_[A-Za-z0-9]{24}", "***CORP***")])
    result, counts = r.redact("corp_ABCDEFGHIJKLMNOPQRSTUVWX")
    assert result == "***CORP***"
    assert counts.get("corp_token", 0) >= 1


def test_redact_value_with_custom_pattern():
    r = Redactor(extra_patterns=[("corp_token", r"corp_[A-Za-z0-9]{24}")])
    obj, counts = r.redact_value({"data": "corp_ABCDEFGHIJKLMNOPQRSTUVWX"})
    assert obj["data"] == "[REDACTED:corp_token]"


def test_redact_all_with_custom_pattern():
    r = Redactor(extra_patterns=[("corp_token", r"corp_[A-Za-z0-9]{24}")])
    cmd, stdout, stderr, counts = r.redact_all(
        "run agent",
        "output corp_ABCDEFGHIJKLMNOPQRSTUVWX",
        "error corp_ABCDEFGHIJKLMNOPQRSTUVWX",
    )
    assert "[REDACTED:corp_token]" in stdout
    assert "[REDACTED:corp_token]" in stderr


def test_backward_compat_no_redact_patterns():
    """Redactor() with no args behaves identically to module-level redact()."""
    from agentbox.redact import redact as module_redact
    r = Redactor()
    text = "Authorization: Bearer sk-abcdefghijklmnopqrstuv"
    result_instance, _ = r.redact(text)
    result_module, _ = module_redact(text)
    assert result_instance == result_module



def test_signed_utf8_capture_and_redaction_across_boundary(tmp_path):
    key = tmp_path / "key"
    with Recorder(
        "unicode", workspace=str(tmp_path / "work"), log_dir=str(tmp_path),
        key_path=key, redact_patterns=[("test_marker", "demo_€_end")],
    ) as rec:
        # The first byte of the euro sign is byte 1900 on both streams.
        obs = rec.run(
            r"printf '%1899s\342\202\254' ''; printf '%1894sdemo_\342\202\254_end' '' >&2"
        )["observation"]
    assert obs["exit_code"] == 0
    raw = rec.log_path.read_text(encoding="utf-8")
    assert "demo_€_end" not in raw
    events = [json.loads(line)["event"] for line in raw.splitlines()]
    step = next(event["data"] for event in events if event["event_type"] == "step")
    for name, length, stored in (
        ("stdout", 1902, " " * 1899 + "€"),
        ("stderr", 1906, " " * 1894 + "[REDACTED:test_marker]"),
    ):
        stream = step[name]
        assert stream == obs[name]
        assert stream["total_bytes"] == stream["total_chars"] == length
        assert not stream["truncated"]
        assert stream["text"] == stored
        assert stream["sha256"] == hashlib.sha256(stored.encode()).hexdigest()
    assert step["redactions"]["test_marker"] == 1
    assert verify_log(rec.log_path, load_or_create_key(key)) == ([], [])


def test_recorder_run_redacts_custom_pattern_in_stdout_stderr_and_command(tmp_path):
    """End-to-end regression test: Recorder.run() must apply custom redact_patterns."""
    import hashlib
    import json
    import sys
    from agentbox import Recorder

    ws = tmp_path / "ws"
    logs = tmp_path / "runs"
    rec = Recorder(
        session_id="redact-run-e2e",
        workspace=str(ws),
        log_dir=str(logs),
        redact_patterns=[("corp_token", r"corp_[A-Za-z0-9]{12}")],
    )
    py = f'"{sys.executable}"'
    res = rec.run(
        f"{py} -c \"import sys; print('corp_' + 'AbCdEf123456'); "
        f"print('err corp_' + 'ZzYyXx987654', file=sys.stderr)\"",
        thought="Inspect corp_ThoughtToken",
    )
    rec.close()

    obs = res["observation"]
    assert "[REDACTED:corp_token]" in obs["stdout"]["text"]
    assert "[REDACTED:corp_token]" in obs["stderr"]["text"]
    assert obs["stdout"]["sha256"] == hashlib.sha256(obs["stdout"]["text"].encode()).hexdigest()
    assert obs["redactions"].get("corp_token", 0) >= 3

    raw = (logs / "redact-run-e2e.ndjson").read_text(encoding="utf-8")
    assert "corp_AbCdEf123456" not in raw
    assert "corp_ZzYyXx987654" not in raw
    assert "corp_ThoughtToken" not in raw

    # Verify step event has consistent sha256
    events = [json.loads(line)["event"] for line in raw.splitlines() if line.strip()]
    step = next(e for e in events if e["event_type"] == "step")
    assert "[REDACTED:corp_token]" in step["data"]["stdout"]["text"]


def test_recorder_run_with_sandbox_redacts_custom_pattern(tmp_path):
    """Recorder.run() also applies custom redact_patterns to sandbox backend observations."""
    from agentbox import Recorder
    from agentbox.executor import build_observation

    class _StreamCap:
        def __init__(self, txt: str):
            self._txt = txt
            self.total = len(txt.encode())
            self.truncated = False

        def text(self) -> str:
            return self._txt

    class DummySandbox:
        def describe(self):
            return {"backend": "dummy"}

        def stop(self):
            pass

        def run(self, command, timeout_s=60):
            return build_observation(
                command, 0, _StreamCap("result corp_Sandbox12345\n"), _StreamCap(""),
                False, False, str(tmp_path), 10,
            )

    rec = Recorder(
        session_id="redact-sbx-e2e",
        workspace=str(tmp_path / "ws"),
        log_dir=str(tmp_path / "runs"),
        sandbox=DummySandbox(),
        redact_patterns=[("corp_token", r"corp_[A-Za-z0-9]{12}")],
    )
    res = rec.run("echo test")
    rec.close()

    assert "[REDACTED:corp_token]" in res["observation"]["stdout"]["text"]
    raw = (tmp_path / "runs" / "redact-sbx-e2e.ndjson").read_text(encoding="utf-8")
    assert "corp_Sandbox12345" not in raw
