"""Tamper-evident event log: hash-chained records with HMAC and Ed25519 receipts."""
import hashlib
import hmac
import json
import os
import time
import uuid
from contextlib import ExitStack, contextmanager
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519

from . import _storage

GENESIS = "0" * 64
DEFAULT_ED25519_KEY_PATH = Path.home() / ".agentbox" / "ed25519.key"
DEFAULT_ED25519_PUB_PATH = Path.home() / ".agentbox" / "ed25519.pub"


def canon(obj) -> bytes:
    """Canonical JSON encoding for deterministic hashing and signing."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def load_or_create_key(path=None) -> bytes:
    """Load or generate the 32-byte symmetric HMAC key."""
    path = Path(path or Path.home() / ".agentbox" / "key")
    if path.exists():
        return bytes.fromhex(path.read_text().strip())
    path.parent.mkdir(parents=True, exist_ok=True)
    key = os.urandom(32)
    path.write_text(key.hex())
    try:
        path.chmod(0o600)
    except OSError:
        pass
    return key


# --- Ed25519 Key Management ---

def generate_ed25519_keypair(key_path=None, pub_path=None) -> tuple[Path, Path]:
    """Generate an Ed25519 keypair and write hex-encoded keys to disk."""
    key_path = Path(key_path or DEFAULT_ED25519_KEY_PATH)
    pub_path = Path(pub_path or DEFAULT_ED25519_PUB_PATH)
    key_path.parent.mkdir(parents=True, exist_ok=True)
    pub_path.parent.mkdir(parents=True, exist_ok=True)

    priv = ed25519.Ed25519PrivateKey.generate()
    raw_priv = priv.private_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PrivateFormat.Raw,
        encryption_algorithm=serialization.NoEncryption(),
    )
    raw_pub = priv.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )

    key_path.write_text(raw_priv.hex() + "\n", encoding="utf-8")
    try:
        key_path.chmod(0o600)
    except OSError:
        pass
    pub_path.write_text(raw_pub.hex() + "\n", encoding="utf-8")
    return key_path, pub_path


def load_ed25519_private_key(path=None):
    """Load an Ed25519 private key from path, env, or default location.

    Returns ed25519.Ed25519PrivateKey or None if not found and path is None.
    """
    if path is None:
        env_path = os.environ.get("AGENTBOX_ED25519_KEY")
        path = Path(env_path) if env_path else DEFAULT_ED25519_KEY_PATH
        if not path.exists():
            return None
    else:
        path = Path(path)
        if not path.exists():
            raise FileNotFoundError(f"Ed25519 private key not found: {path}")

    text = path.read_text(encoding="utf-8").strip()
    if text.startswith("-----BEGIN"):
        return serialization.load_pem_private_key(text.encode(), password=None)
    try:
        return ed25519.Ed25519PrivateKey.from_private_bytes(bytes.fromhex(text))
    except (ValueError, TypeError) as e:
        raise ValueError(f"Invalid Ed25519 private key in {path}: {e}")


def load_ed25519_public_key(source):
    """Load an Ed25519 public key from a file path, hex string, or raw bytes."""
    if isinstance(source, ed25519.Ed25519PublicKey):
        return source
    if isinstance(source, bytes):
        if len(source) == 32:
            return ed25519.Ed25519PublicKey.from_public_bytes(source)
        source = source.decode("utf-8").strip()
    if isinstance(source, (str, Path)):
        p = Path(source)
        if p.exists() and p.is_file():
            text = p.read_text(encoding="utf-8").strip()
        else:
            text = str(source).strip()
        if text.startswith("-----BEGIN"):
            return serialization.load_pem_public_key(text.encode())
        try:
            return ed25519.Ed25519PublicKey.from_public_bytes(bytes.fromhex(text))
        except ValueError as e:
            raise ValueError(f"Cannot parse Ed25519 public key: {e}")
    raise TypeError(f"Unsupported public key type: {type(source)}")


# --- Low-order point rejection ---

_P = 2**255 - 19
# y-coordinates (mod p) of the small-order points on edwards25519: 0, 1, p-1 and the
# two order-8 points. The sign bit and non-canonical encodings (y >= p) are normalised
# away before comparing, so every encoding of these points is covered.
_SMALL_ORDER_Y = frozenset({
    0,
    1,
    _P - 1,
    int.from_bytes(bytes.fromhex(
        "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a"), "little") & (2**255 - 1),
    int.from_bytes(bytes.fromhex(
        "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05"), "little") & (2**255 - 1),
})


def is_small_order_public_key(raw: bytes) -> bool:
    """True if the 32-byte encoded point has small order (identity, order 2/4/8)."""
    if len(raw) != 32:
        return False
    y = (int.from_bytes(raw, "little") & (2**255 - 1)) % _P
    return y in _SMALL_ORDER_Y


# --- ChainWriter ---

class ChainWriter:
    def __init__(self, path, key: bytes, overwrite: bool = False, ed25519_key=None):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        if self.path.exists() and self.path.stat().st_size > 0:
            if not overwrite:
                raise FileExistsError(
                    f"Log already exists: {self.path}. Use a new session id or pass overwrite=True.")
            self.path.write_text("")
        for sidecar in (manifest_path(self.path), receipt_path(self.path)):
            if overwrite:
                sidecar.unlink(missing_ok=True)
            elif _storage.present(sidecar):
                raise FileExistsError(f"Evidence already exists: {sidecar}. Use a new session id.")
        self.key, self.seq, self.prev = key, 0, GENESIS
        self.ed25519_key = ed25519_key
        self.started_at = None
        self._size = 0
        self.failed = False

    def _require_healthy(self):
        if self.failed:
            raise RuntimeError("Cannot resume a failed evidence writer")

    @contextmanager
    def operation(self):
        """Hold off recovery during dispatch or finalization. Reject stale writers."""
        self._require_healthy()
        with ExitStack() as stack:
            try:
                log = stack.enter_context(_storage.locked_log(self.path))
                if os.fstat(log.fileno()).st_size != self._size:
                    raise OSError("Log changed outside this writer")
            except BaseException:
                self.failed = True
                raise
            yield

    def write_manifest(self):
        """Write the signed closing manifest. Call after the final record."""
        self._require_healthy()
        write_manifest(self.path, self.key, self.seq, self.prev)

    def write_receipt(self, private_key=None, session_id: str | None = None) -> dict | None:
        """Write the Ed25519 run receipt if a private key is provided or configured."""
        self._require_healthy()
        pk = private_key if private_key is not None else self.ed25519_key
        if not pk:
            return None
        return write_receipt(
            self.path,
            pk,
            records=self.seq,
            final_hash=self.prev,
            session_id=session_id,
            started_at=self.started_at,
        )

    def append(self, event_type: str, data: dict) -> dict:
        self._require_healthy()
        ts = time.time()
        event = {
            "schema_version": "0.1",
            "event_id": str(uuid.uuid4()),
            "event_type": event_type,
            "ts": ts,
            "seq": self.seq + 1,
            "data": data,
        }
        chain_hash = _sha((self.prev + _sha(canon(event))).encode())
        sig = hmac.new(self.key, chain_hash.encode(), hashlib.sha256).hexdigest()
        record = {"event": event, "prev_hash": self.prev, "hash": chain_hash, "sig": sig}
        try:
            self._size = _storage.append_record(self.path, record, self._size)
        except BaseException:
            # The OS may already have written part or all of this record.
            self.failed = True
            raise
        self.seq += 1
        if self.started_at is None:
            self.started_at = ts
        self.prev = chain_hash
        return record


# --- Manifest & Receipt Paths ---

def manifest_path(log_path) -> Path:
    p = Path(log_path)
    return p.with_name(p.stem + ".manifest.json")


def receipt_path(log_path) -> Path:
    p = Path(log_path)
    return p.with_name(p.stem + ".receipt.json")


# --- Manifest (HMAC) ---

def write_manifest(log_path, key: bytes, records: int, final_hash: str, status: str | None = None) -> dict:
    """Signed summary written when a session closes: record count and last hash."""
    payload = {"log": Path(log_path).name, "records": records, "final_hash": final_hash}
    if status is not None:
        payload["status"] = status
    sig = hmac.new(key, canon(payload), hashlib.sha256).hexdigest()
    data = {"payload": payload, "sig": sig}
    _storage.publish_json(manifest_path(log_path), data)
    return data


# --- Receipt (Ed25519) ---

def write_receipt(
    log_path,
    private_key,
    records: int,
    final_hash: str,
    session_id: str | None = None,
    started_at: float | None = None,
    closed_at: float | None = None,
    status: str | None = None,
) -> dict:
    """Sign and write an Ed25519 run receipt for third-party verification."""
    pub = private_key.public_key()
    pub_bytes = pub.public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    pub_hex = pub_bytes.hex()
    key_id = f"sha256:{hashlib.sha256(pub_bytes).hexdigest()[:16]}"
    now = time.time()
    payload = {
        "version": 1,
        "session_id": session_id or Path(log_path).stem,
        "log": Path(log_path).name,
        "record_count": records,
        "final_hash": final_hash,
        "key_id": key_id,
        "public_key": pub_hex,
        "started_at": started_at if started_at is not None else now,
        "closed_at": closed_at if closed_at is not None else now,
    }
    if status is not None:
        payload["status"] = status
    sig = private_key.sign(canon(payload)).hex()
    receipt = {"payload": payload, "signature": sig}
    _storage.publish_json(receipt_path(log_path), receipt)
    return receipt


# --- Verification ---

def verify_file(path: str | Path, key: bytes) -> list[str]:
    """Verify the HMAC hash chain of an event log file.

    Args:
        path: Path to the .ndjson log file.
        key: 32-byte symmetric HMAC signing key.

    Returns:
        list[str]: List of human-readable problem descriptions. Empty list if log is intact.
    """
    problems, prev, expected = [], GENESIS, 1
    with open(path, encoding="utf-8") as f:
        for n, line in enumerate(f, 1):
            try:
                rec = json.loads(line)
                ev = rec["event"]
            except (json.JSONDecodeError, KeyError):
                problems.append(f"line {n}: unreadable record")
                continue
            if ev["seq"] != expected:
                problems.append(f"line {n}: sequence gap (expected {expected}, got {ev['seq']})")
            expected = ev["seq"] + 1
            if rec["prev_hash"] != prev:
                problems.append(f"line {n}: chain broken")
            good = _sha((rec["prev_hash"] + _sha(canon(ev))).encode())
            if good != rec["hash"]:
                problems.append(f"line {n}: content was modified")
            want = hmac.new(key, rec["hash"].encode(), hashlib.sha256).hexdigest()
            if not hmac.compare_digest(want, rec["sig"]):
                problems.append(f"line {n}: bad signature")
            prev = rec["hash"]
    return problems


def verify_receipt(log_path, receipt_file, pubkey) -> tuple[list[str], dict | None]:
    """Verify an Ed25519 run receipt against a log file using ONLY the public key.

    Returns (problems, receipt_payload). Empty problems = intact and untampered.
    """
    problems = []
    rp = Path(receipt_file)
    if not rp.exists():
        return [f"receipt file not found: {receipt_file}"], None

    try:
        receipt = json.loads(rp.read_text(encoding="utf-8"))
        payload = receipt["payload"]
        sig_bytes = bytes.fromhex(receipt["signature"])
    except Exception as e:
        return [f"receipt is unreadable or malformed: {e}"], None

    try:
        public_key = load_ed25519_public_key(pubkey)
    except Exception as e:
        return [f"invalid public key: {e}"], None

    pub_raw = public_key.public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    # 0. Reject low-order public keys (signature forgery / malleability protection)
    if is_small_order_public_key(pub_raw):
        problems.append("public key is a low-order point and is rejected")
        return problems, payload

    # 1. Verify Ed25519 signature
    try:
        public_key.verify(sig_bytes, canon(payload))
    except InvalidSignature:
        problems.append("receipt signature is invalid (wrong key or payload modified)")
    except Exception as e:
        problems.append(f"signature verification error: {e}")

    # Check key ID if present
    pub_bytes = public_key.public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    if payload.get("public_key") and payload["public_key"].lower() != pub_bytes.hex().lower():
        problems.append("public key does not match receipt's designated public key")

    # 2. Verify hash chain without HMAC secret
    lp = Path(log_path)
    if not lp.exists():
        problems.append(f"log file not found: {log_path}")
        return problems, payload

    records = 0
    prev_hash = GENESIS
    with open(lp, encoding="utf-8") as f:
        for n, line in enumerate(f, 1):
            try:
                rec = json.loads(line)
                ev = rec["event"]
            except (json.JSONDecodeError, KeyError):
                problems.append(f"line {n}: unreadable record")
                continue
            records += 1
            if ev["seq"] != records:
                problems.append(f"line {n}: sequence gap (expected {records}, got {ev['seq']})")
            if rec["prev_hash"] != prev_hash:
                problems.append(f"line {n}: chain broken")
            good = _sha((rec["prev_hash"] + _sha(canon(ev))).encode())
            if good != rec["hash"]:
                problems.append(f"line {n}: content was modified")
            prev_hash = rec["hash"]

    # 3. Verify match against signed receipt
    if payload.get("record_count") != records or payload.get("final_hash") != prev_hash:
        problems.append(
            f"log does not match signed receipt (expected {payload.get('record_count')} "
            f"records ending in {str(payload.get('final_hash'))[:12]}, but log has "
            f"{records} records ending in {prev_hash[:12]}): truncated or modified"
        )

    return problems, payload


def verify_log(path: str | Path, key: bytes) -> tuple[list[str], list[str]]:
    """Full check of an event log and its signed manifest using the symmetric HMAC key.

    Args:
        path: Path to the .ndjson log file.
        key: 32-byte symmetric HMAC signing key.

    Returns:
        tuple[list[str], list[str]]: (problems, incomplete) lists of issue strings.
    """
    problems = verify_file(path, key)
    last = {}
    with open(path, encoding="utf-8") as f:
        for line in f:
            try:
                rec = json.loads(line)
                last = {"seq": rec["event"]["seq"], "hash": rec["hash"],
                        "type": rec["event"]["event_type"]}
            except (ValueError, KeyError, TypeError):
                continue
    incomplete = []
    mp = manifest_path(path)
    if mp.exists():
        try:
            m = json.loads(mp.read_text(encoding="utf-8"))
            payload, sig = m["payload"], m["sig"]
            want = hmac.new(key, canon(payload), hashlib.sha256).hexdigest()
            if not hmac.compare_digest(want, sig):
                problems.append("manifest signature is invalid")
            elif last.get("seq") != payload["records"] or last.get("hash") != payload["final_hash"]:
                problems.append(
                    f"log does not match its signed manifest (expected {payload['records']} "
                    f"records ending in {payload['final_hash'][:12]}): truncated or modified")
        except (OSError, ValueError, KeyError, TypeError):
            problems.append("manifest is unreadable")
    else:
        if last.get("type") not in ("session.end", "session.recovered"):
            incomplete.append("no session.end record and no manifest: the session crashed, "
                              "is still running, or the end of the log was removed")
        else:
            incomplete.append("session is closed but its manifest is missing: "
                              "the manifest may have been deleted")
    return problems, incomplete

def recover_log(
    path: str | Path,
    key: bytes,
    ed25519_key=None,
    reason: str = "interrupted",
) -> tuple[dict, dict, dict | None]:
    """Seal a stopped log once. Return the actual terminal record and sidecars."""
    path = Path(path)
    with _storage.locked_log(path) as log:
        try:
            return _recover_locked(path, log, key, ed25519_key, reason)
        except (KeyError, TypeError, AttributeError, UnicodeError, json.JSONDecodeError) as error:
            raise ValueError("Cannot recover malformed evidence") from error


def _recover_locked(path, log, key, ed25519_key, reason):
    size = os.fstat(log.fileno()).st_size
    mp, rp = manifest_path(path), receipt_path(path)
    if not size:
        raise ValueError("Cannot recover an empty log")
    has_manifest, has_receipt = _storage.present(mp), _storage.present(rp)
    problems, _ = verify_log(path, key)
    if problems:
        raise ValueError("Cannot recover corrupt or conflicting evidence")

    started_at = None
    session_id = path.stem
    terminal = None
    with open(path, encoding="utf-8") as f:
        for number, line in enumerate(f, 1):
            if terminal is not None or not line.endswith("\n"):
                raise ValueError("Cannot recover records after a terminal event or an unterminated line")
            rec = json.loads(line)
            ev = rec["event"]
            if number == 1:
                if ev["event_type"] != "session.start":
                    raise ValueError("Cannot recover without a session.start")
                started_at = ev.get("ts")
                session_id = ev["data"].get("session_id", session_id)
            elif ev["event_type"] == "session.start":
                raise ValueError("Cannot recover multiple sessions in one log")
            if ev["event_type"] in ("session.end", "session.recovered"):
                terminal = rec

    # Never sign over conflicting evidence, even when the surviving prefix verifies.
    manifest = json.loads(mp.read_bytes()) if has_manifest else None
    receipt = None
    if terminal is None and (has_manifest or has_receipt):
        raise ValueError("Cannot recover a nonterminal log with existing sidecars")
    status = None if terminal and terminal["event"]["event_type"] == "session.end" else "interrupted"
    if manifest is not None and manifest["payload"].get("status") != status:
        raise ValueError("Cannot recover a conflicting manifest status")
    if has_receipt:
        if ed25519_key is None:
            raise RuntimeError("Supply the original Ed25519 key to check the existing receipt")
        problems, payload = verify_receipt(path, rp, ed25519_key.public_key())
        if problems or payload.get("status") != status:
            raise ValueError("Cannot recover with a conflicting receipt")
        receipt = json.loads(rp.read_bytes())

    if terminal is None:
        last_seq, prev_hash = ev["seq"], rec["hash"]
        seq = last_seq + 1
        ts = time.time()
        event = {
            "schema_version": "0.1",
            "event_id": str(uuid.uuid4()),
            "event_type": "session.recovered",
            "ts": ts,
            "seq": seq,
            "data": {
                "reason": reason,
                "status": "interrupted",
                "interrupted": True,
                "recovered_at": ts,
            },
        }
        chain_hash = _sha((prev_hash + _sha(canon(event))).encode())
        sig = hmac.new(key, chain_hash.encode(), hashlib.sha256).hexdigest()
        terminal = {"event": event, "prev_hash": prev_hash, "hash": chain_hash, "sig": sig}
        _storage.append_record(path, terminal, size)
    elif manifest is None:
        # The original terminal write may have reached the page cache and
        # then failed during sync. Retry the sync without repeating the record.
        os.fsync(log.fileno())

    seq, chain_hash = terminal["event"]["seq"], terminal["hash"]
    if manifest is None:
        manifest = write_manifest(path, key, records=seq, final_hash=chain_hash, status=status)
    skipped = terminal["event"]["data"].get("receipt_created") is False
    if receipt is None and ed25519_key is not None and not skipped:
        receipt = write_receipt(
            path,
            ed25519_key,
            records=seq,
            final_hash=chain_hash,
            session_id=session_id,
            started_at=started_at,
            status=status,
        )

    return terminal, manifest, receipt
