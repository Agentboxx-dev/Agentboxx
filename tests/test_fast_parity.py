"""Parity tests verifying _agentbox_fast matches pure-Python workspace_hash and redact."""
from importlib.util import find_spec
import inspect
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import time

import pytest

import agentbox.redact as rd
import agentbox.workspace as ws


@pytest.fixture
def native():
    if find_spec("_agentbox_fast") is None and os.getenv("AGENTBOXX_REQUIRE_FAST") != "1":
        pytest.skip("optional _agentbox_fast extension not installed")

    # Import directly so a broken wheel cannot silently select the fallback.
    import _agentbox_fast

    assert ws._agentbox_fast is rd._agentbox_fast is _agentbox_fast
    return _agentbox_fast


def test_fast_exports_native_operations(native):
    # A Python shim can pass the output comparisons without loading the wheel's binary.
    assert inspect.isbuiltin(native.workspace_hash)
    assert inspect.isbuiltin(native.redact_builtins)


@pytest.mark.skipif(sys.platform not in ("linux", "win32"), reason="PROD-005 worker metrics")
def test_capture_uses_both_backends_in_separate_workers(native, tmp_path):
    script = Path(__file__).resolve().parents[1] / "scripts/benchmark_capture.py"
    output = tmp_path / "both.json"
    subprocess.run([sys.executable, str(script), "--engine", "both", "--runner-class", "ci",
                    "--output", str(output), "--count", "3", "--repeats", "1"],
                   check=True, timeout=90)
    data = json.loads(output.read_bytes())
    assert data["agentboxx_fast"]
    assert [(r["workload"], r["engine"]) for r in data["runs"]] == [
        ("tool", "python"), ("tool", "native"), ("step", "python"), ("step", "native")
    ]


def test_workspace_hash_rust_python_parity(tmp_path, monkeypatch, native):
    work = tmp_path / "work"
    outside = tmp_path / "outside"
    work.mkdir()
    outside.mkdir()
    (outside / "secret.txt").write_text("external")

    (work / "a.txt").write_text("alpha")
    (work / "sub").mkdir()
    (work / "sub" / "b.txt").write_text("beta")
    (work / "big.bin").write_bytes(b"x" * 100)
    (work / ".git").mkdir()
    (work / ".git" / "HEAD").write_text("ignored")

    if os.name == "posix":
        (work / "link_file").symlink_to(outside / "secret.txt")
        (work / "link_dir").symlink_to(outside)
        (work / "broken").symlink_to(work / "does_not_exist")
        os.mkfifo(work / "pipe")

    old = time.time() - 10
    for p in (work / "a.txt", work / "sub" / "b.txt", work / "big.bin"):
        os.utime(p, (old, old))

    monkeypatch.setattr(ws, "_agentbox_fast", None)
    py_uncached = ws.workspace_hash(str(work), max_file_bytes=20, use_cache=False)

    monkeypatch.setattr(ws, "_agentbox_fast", native)
    rs_uncached = ws.workspace_hash(str(work), max_file_bytes=20, use_cache=False)
    assert rs_uncached == py_uncached

    rs_cached_1 = ws.workspace_hash(str(work), max_file_bytes=20, use_cache=True)
    rs_cached_2 = ws.workspace_hash(str(work), max_file_bytes=20, use_cache=True)
    assert rs_cached_1 == py_uncached
    assert rs_cached_2 == py_uncached


def test_redact_rust_python_parity(monkeypatch, native):
    gh = "ghp" + "_" + "a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8"
    aws = "AKI" + "A" + "ABCDEFGHIJKLMNOP"
    sk = "sk" + "-ant-" + "api03-" + "x" * 30
    slack = "xox" + "b-" + "1234567890-abcdefghij"
    google = "AIza" + "SyA" + "x" * 32
    jwt = "eyJ" + "hbGciOiJIUzI1NiJ9." + "eyJ" + "zdWIiOiIxMjM0NTY3ODkwIn0." + "abcdefghijklmnop"
    pem = "-----BEGIN RSA PRIVATE" + " KEY-----\nMIIEfake\n-----END RSA PRIVATE" + " KEY-----"
    unclosed_pem = "prefix\n-----BEGIN PRIVATE" + " KEY-----\nMIIEfake\ntrailer"

    samples = [
        f"gh={gh} aws={aws} sk={sk} slack={slack} g={google} jwt={jwt}",
        f"before\n{pem}\nafter",
        unclosed_pem,
        f"Authorization: Bearer {gh} and Authorization: Bearer tok123456",
        "git clone https://bob:hunter2pass@example.com/r.git",
        "DB_PASSWORD='quoted99' API_TOKEN=\"double88\" BAD_QUOTE='mismatch\" SHORT=abcde",
        "EMPTY='' PASS=secret1234;next=ok",
        ("long input " * 500) + gh,
    ]

    for sample in samples:
        monkeypatch.setattr(rd, "_agentbox_fast", None)
        py_out, py_counts = rd.redact(sample)
        monkeypatch.setattr(rd, "_agentbox_fast", native)
        assert rd.redact(sample) == (py_out, py_counts)


def test_custom_rules_with_python_fallback(monkeypatch):
    text = "AKI" + "A" + "ABCDEFGHIJKLMNOP INT-123456 keep_1 drop_99"
    rules = [("ticket", r"INT-[0-9]{6}"), ("lookahead", r"(?!keep)drop_[0-9]+")]
    actual = rd.Redactor(extra_patterns=rules).redact(text)
    monkeypatch.setattr(rd, "_agentbox_fast", None)
    assert actual == rd.Redactor(extra_patterns=rules).redact(text)
    assert actual == (
        "[REDACTED:aws_key] [REDACTED:ticket] keep_1 [REDACTED:lookahead]",
        {"aws_key": 1, "ticket": 1, "lookahead": 1},
    )


def test_native_literal_regex_and_unsupported_syntax(native):
    pattern = r"INT-[0-9]{6}"
    text = "INT-123456 and INT-654321"
    literal = "$1"
    compiled = rd._compile_fast_extra(pattern, literal)
    assert isinstance(compiled, native.FastLiteralRegex)
    assert compiled.subn(literal, text) == re.subn(pattern, literal, text)
    assert rd._compile_fast_extra(r"(?!keep)drop_[0-9]+", literal) is None
