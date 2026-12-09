"""Parity tests verifying _agentbox_fast matches pure-Python workspace_hash and redact."""
import os
import time

import pytest

import agentbox.redact as rd
import agentbox.workspace as ws


def test_workspace_hash_rust_python_parity(tmp_path, monkeypatch):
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

    fast_mod = ws._agentbox_fast
    monkeypatch.setattr(ws, "_agentbox_fast", None)
    py_uncached = ws.workspace_hash(str(work), max_file_bytes=20, use_cache=False)

    if fast_mod is None:
        pytest.skip("_agentbox_fast extension not built")

    monkeypatch.setattr(ws, "_agentbox_fast", fast_mod)
    rs_uncached = ws.workspace_hash(str(work), max_file_bytes=20, use_cache=False)
    assert rs_uncached == py_uncached

    rs_cached_1 = ws.workspace_hash(str(work), max_file_bytes=20, use_cache=True)
    rs_cached_2 = ws.workspace_hash(str(work), max_file_bytes=20, use_cache=True)
    assert rs_cached_1 == py_uncached
    assert rs_cached_2 == py_uncached


def test_redact_rust_python_parity(monkeypatch):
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
    ]

    fast_mod = rd._agentbox_fast
    for sample in samples:
        monkeypatch.setattr(rd, "_agentbox_fast", None)
        py_out, py_counts = rd.redact(sample)
        if fast_mod is not None:
            monkeypatch.setattr(rd, "_agentbox_fast", fast_mod)
            rs_out, rs_counts = rd.redact(sample)
            assert rs_out == py_out
            assert rs_counts == py_counts

    if fast_mod is not None:
        monkeypatch.setattr(rd, "_agentbox_fast", fast_mod)
        r = rd.Redactor(extra_patterns=[
            ("ticket", r"INT-[0-9]{6}"),
            ("lookahead", r"(?!keep)drop_[0-9]+"),
        ])
        out, counts = r.redact(f"{aws} INT-123456 keep_1 drop_99")
        assert "[REDACTED:aws_key]" in out
        assert "[REDACTED:ticket]" in out
        assert "[REDACTED:lookahead]" in out
        assert counts == {"aws_key": 1, "ticket": 1, "lookahead": 1}
