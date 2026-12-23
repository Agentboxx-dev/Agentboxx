"""Offline end-to-end check. Run after cargo build in this crate."""

import hashlib
import json
import os
from pathlib import Path
import secrets
import subprocess
import sys
import tempfile

import jsonschema
from agentbox.signer import generate_ed25519_keypair
from agentbox.workspace import workspace_hash

ROOT = Path(__file__).resolve().parents[2]
RUN = Path(
    os.environ.get("RUNNER", ROOT / "rust/agentbox-run/target/debug/agentbox-run")
).resolve()


def check(tmp):
    work = tmp / "workspace"
    work.mkdir()
    (work / "example").write_text("hello")
    key, private, public = (tmp / s for s in ("key", "private", "public"))
    key.write_text(secrets.token_hex(32))
    generate_ed25519_keypair(private, public)
    go = tmp / "go-verify"
    subprocess.run(
        ["go", "build", "-o", go, "."], cwd=ROOT / "verifiers/go", check=True
    )
    subprocess.run(
        ["cargo", "build", "-p", "agentbox-verify"],
        cwd=ROOT / "verifiers/rust",
        check=True,
    )
    verifiers = [
        ["agentbox", "verify"],
        [sys.executable, ROOT / "examples/verify_standalone.py"],
        [ROOT / "verifiers/rust/target/debug/agentbox-verify"],
        [go],
    ]
    schema = json.loads((ROOT / "docs/schema.json").read_text())
    manifest = json.loads((ROOT / "docs/manifest.schema.json").read_text())
    probe = """
import os, socket
from urllib.parse import urlsplit
proxy = urlsplit(os.environ['http_proxy'])
for line in ('GET http://denied.invalid/ HTTP/1.1', 'CONNECT 127.0.0.1:443 HTTP/1.1'):
    with socket.create_connection((proxy.hostname, proxy.port), timeout=5) as sock:
        sock.sendall((line + '\\r\\nHost: ignored\\r\\n\\r\\n').encode())
        assert b'403' in sock.makefile('rb').readline()
"""
    token = "sk" + "-" + secrets.token_hex(16)
    for reason, status, flags, cmd in [
        (
            "completed",
            0,
            [],
            [
                sys.executable,
                "-c",
                "import sys; print(sys.argv[1]); print('é',file=sys.stderr)",
                token,
            ],
        ),
        ("nonzero_exit", 7, [], [sys.executable, "-c", "raise SystemExit(7)"]),
        ("spawn_error", 127, [], ["/nonexistent-agentbox-binary"]),
        ("output_limit", 137, ["--max-output-bytes", "32"], ["printf", "x" * 80]),
        ("timeout", 124, ["--timeout", "1"], ["sh", "-c", "sleep 15 & wait"]),
        ("completed", 0, ["--allow-host", "127.0.0.1"], [sys.executable, "-c", probe]),
    ]:
        log = tmp / f"{secrets.token_hex(6)}.ndjson"
        args = [RUN, "--log", log, "--workspace", work, "--key-file", key]
        if not flags:
            args += ["--receipt-key", private]
        result = subprocess.run([*args, *flags, "--", *cmd], timeout=12)
        assert result.returncode == status, reason
        raw = log.read_text()
        assert token not in raw
        records = [json.loads(line) for line in raw.splitlines()]
        for record in records:
            jsonschema.validate(record, schema)
        jsonschema.validate(
            json.loads(log.with_suffix(".manifest.json").read_text()), manifest
        )
        events = [r["event"] for r in records]
        assert events[-1]["data"]["reason"] == reason
        step = events[-2]["data"]
        assert step["workspace_hash"] == workspace_hash(work)
        for name in ("stdout", "stderr"):
            stream = step[name]
            assert (
                hashlib.sha256(stream["text"].encode()).hexdigest() == stream["sha256"]
            )
        if token in cmd:
            assert (
                "REDACTED" in step["stdout"]["text"] and step["stderr"]["text"] == "é\n"
            )
        if probe in cmd:
            assert [e["data"]["blocked_reason"] for e in events[1:-2]] == [
                "domain_not_allowed",
                "private_ip",
            ]
        for verifier in verifiers:
            option = "--key" if verifier[0] == "agentbox" else "--key-file"
            subprocess.run([*verifier, log, option, key], check=True)
            if not flags:
                subprocess.run(
                    [
                        *verifier,
                        log,
                        "--receipt",
                        log.with_suffix(".receipt.json"),
                        "--pubkey",
                        public,
                    ],
                    check=True,
                )
    print("6 scenarios passed with Python, standalone, Rust and Go verifiers")


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as directory:
        check(Path(directory))
