#!/usr/bin/env python3
"""Extended cross-check for the Rust agentbox-verify binary."""
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
from agentbox.signer import ChainWriter, canon  # noqa: E402

BIN = str((ROOT / sys.argv[1]).resolve() if not Path(sys.argv[1]).is_absolute() else Path(sys.argv[1]).resolve())
failures = []


def check(name, cmd, want):
    res = subprocess.run(cmd, capture_output=True, text=True)
    ok = res.returncode == want
    print(f"{'ok  ' if ok else 'FAIL'} {name}: exit {res.returncode} (want {want})")
    if not ok:
        failures.append((name, res.stdout, res.stderr))


def main() -> int:
    tmp = Path(tempfile.mkdtemp())
    key = os.urandom(32)
    keyfile = tmp / "key"
    keyfile.write_text(key.hex())

    log = tmp / "run.ndjson"
    w = ChainWriter(log, key)
    w.append("session.start", {"session_id": "s", "isolation": {"backend": "local"}})
    w.append("step", {"command": "echo hi", "exit_code": 0, "ts_raw": 1.5e20})
    w.append("session.end", {"reason": "done", "steps": 1})
    w.write_manifest()

    priv = Ed25519PrivateKey.generate()
    pub_raw = priv.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    pub_hex = pub_raw.hex()
    payload = {
        "version": 1,
        "log": log.name,
        "record_count": w.seq,
        "final_hash": w.prev,
        "public_key": pub_hex,
    }
    receipt_sig = tmp / "receipt_signature.json"
    receipt_sig.write_text(json.dumps({"payload": payload, "signature": priv.sign(canon(payload)).hex()}))

    check("receipt 'signature' field + raw pubkey", [BIN, str(log), "--receipt", str(receipt_sig), "--pubkey", pub_hex], 0)

    # Mismatched public_key inside payload must be rejected even if signed with other key
    other = Ed25519PrivateKey.generate()
    other_hex = other.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw).hex()
    bad_pk_receipt = tmp / "bad_pk.json"
    bad_pk_receipt.write_text(json.dumps({"payload": payload, "signature": other.sign(canon(payload)).hex()}))
    check("wrong pubkey for payload.public_key", [BIN, str(log), "--receipt", str(bad_pk_receipt), "--pubkey", other_hex], 1)

    # Low-order public key (y=0, y=1) must be rejected
    for label, pt in (("y=0", "00" * 32), ("y=1", "01" + "00" * 31)):
        check(f"low-order pubkey ({label})", [BIN, str(log), "--receipt", str(receipt_sig), "--pubkey", pt], 1)

    # Tampered closing manifest must fail with exit 1 when --key-file is passed
    mpath = tmp / "run.manifest.json"
    mdata = json.loads(mpath.read_text(encoding="utf-8"))
    mdata["payload"]["records"] = 999
    mpath.write_text(json.dumps(mdata), encoding="utf-8")
    check("tampered closing manifest", [BIN, str(log), "--key-file", str(keyfile)], 1)

    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
