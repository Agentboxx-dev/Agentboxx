"""Offline transfer with independent trust and synthetic object store failures."""
import base64
import hashlib
import io
import json
import zipfile
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from datetime import datetime, timedelta, timezone
from uuid import uuid4

import pytest

from agentbox import ChainWriter, Recorder
from agentbox.archive import (
    MAX_ARCHIVE_BYTES, ArchiveError, DirectoryStore, EvidenceTrust, archive_session, restore_session,
)
from agentbox.keys import KeyRef, LocalVerificationProvider
from agentbox.s3_archive import S3ObjectLockStore
from agentbox.signer import (
    generate_ed25519_keypair, load_ed25519_private_key, load_or_create_key, manifest_path,
    receipt_path, recover_log, verify_log, verify_receipt,
)


def contents(log):
    return tuple(p.read_bytes() for p in (log, manifest_path(log), receipt_path(log)))


@pytest.fixture
def session(tmp_path):
    private, public = generate_ed25519_keypair(tmp_path / "private", tmp_path / "public")
    rec = Recorder("job", log_dir=str(tmp_path / "runs"), key_path=tmp_path / "key",
                   ed25519_key_path=private, require_receipt=True)
    rec.record_step(command="example", exit_code=1, stderr="example failure")
    rec.close(reason="stopped")
    ref = KeyRef("team", "v1")
    trust = EvidenceTrust("job", load_or_create_key(tmp_path / "key"),
                          LocalVerificationProvider({ref: public}), ref)
    (tmp_path / "objects").mkdir()
    return rec.log_path, trust, DirectoryStore(tmp_path / "objects")


def test_restore_after_worker_loss_without_private_key(tmp_path, session):
    log, trust, store = session
    original = contents(log)
    ref = archive_session(log, store=store, object_id=uuid4(), trust=trust)
    raw = store.read(ref.object_id, ref.version)
    with zipfile.ZipFile(io.BytesIO(raw)) as archive:
        assert archive.namelist() == ["audit.ndjson", "audit.manifest.json", "audit.receipt.json"]
        assert tuple(archive.read(name) for name in archive.namelist()) == original
    leaked = any(secret in raw for secret in (
        trust.hmac_key, trust.hmac_key.hex().encode(), (tmp_path / "private").read_bytes().strip(),
    ))
    assert not leaked
    for path in (log, manifest_path(log), receipt_path(log), tmp_path / "key", tmp_path / "private"):
        path.unlink()
    restored = restore_session(ref, store=store, directory=tmp_path, trust=trust)
    assert contents(restored) == original
    assert verify_log(restored, trust.hmac_key) == ([], [])
    assert not verify_receipt(restored, receipt_path(restored), tmp_path / "public")[0]
    again = restore_session(ref, store=store, directory=tmp_path, trust=trust)
    assert again.parent != restored.parent
    assert contents(again) == original
    assert not (tmp_path / "key").exists()


def test_recovered_evidence_stays_interrupted(tmp_path, session):
    _, trust, store = session
    log = tmp_path / "stopped.ndjson"
    writer = ChainWriter(log, trust.hmac_key)
    writer.append("session.start", {"session_id": trust.session_id})
    recover_log(log, trust.hmac_key, load_ed25519_private_key(tmp_path / "private"))
    ref = archive_session(log, store=store, object_id=uuid4(), trust=trust)
    restored = restore_session(ref, store=store, directory=tmp_path, trust=trust)
    assert contents(restored) == contents(log)
    for path in (manifest_path(restored), receipt_path(restored)):
        assert json.loads(path.read_bytes())["payload"]["status"] == "interrupted"


@pytest.mark.parametrize("member", [0, 1, 2])
@pytest.mark.parametrize("damage", ["missing", "modified"])
def test_refuse_incomplete_or_changed_source(session, member, damage):
    log, trust, store = session
    target = (log, manifest_path(log), receipt_path(log))[member]
    if damage == "missing":
        target.unlink()
    else:
        target.write_bytes(target.read_bytes()[:-4])
    with pytest.raises(ArchiveError):
        archive_session(log, store=store, object_id=uuid4(), trust=trust)
    assert not list(store.root.iterdir())


def test_concurrent_retries_and_conflicting_object(session):
    log, trust, store = session
    obj = uuid4()

    def upload(_):
        return archive_session(log, object_id=obj, trust=trust, store=store)

    with ThreadPoolExecutor(max_workers=4) as pool:
        results = list(pool.map(upload, range(4)))
    assert len(set(results)) == 1
    assert len(list(store.root.iterdir())) == 1
    existing = store.read(obj, None)
    # Same signed data, different bytes. Never overwrite or accept a near match.
    with manifest_path(log).open("ab") as stream:
        stream.write(b" ")
    with pytest.raises(ArchiveError, match="read-back"):
        upload(None)
    assert store.read(obj, None) == existing


def test_failed_publication_never_exposes_partial_object(monkeypatch, session):
    log, trust, store = session
    original = contents(log)

    def fail(*args):
        raise OSError("storage unavailable")

    with monkeypatch.context() as patch:
        patch.setattr("agentbox.archive.os.link", fail)
        with pytest.raises(ArchiveError):
            archive_session(log, store=store, object_id=uuid4(), trust=trust)
    assert contents(log) == original
    assert not list(store.root.iterdir())


@pytest.mark.parametrize("fault", ["digest", "hmac", "revoked", "session", "receipt", "manifest", "extra"])
def test_restore_never_trusts_the_object_alone(session, tmp_path, fault):
    log, trust, store = session
    ref = archive_session(log, store=store, object_id=uuid4(), trust=trust)
    if fault == "digest":
        ref = replace(ref, sha256="0" * 64)
    elif fault == "hmac":
        trust = replace(trust, hmac_key=b"x" * 32)
    elif fault == "session":
        trust = replace(trust, session_id="another")
    elif fault == "revoked":
        trust = replace(trust, provider=LocalVerificationProvider(
            {trust.key_ref: tmp_path / "public"}, revoked=[trust.key_ref]))
    else:
        # Even a matching catalog digest cannot replace signature checks.
        path = next(store.root.iterdir())
        with zipfile.ZipFile(path) as archive:
            files = {name: archive.read(name) for name in archive.namelist()}
        if fault == "extra":
            files["../unexpected"] = b"unexpected"
        else:
            name = f"audit.{fault}.json"
            value = json.loads(files[name])
            value["payload"]["record_count" if fault == "receipt" else "records"] = 0
            files[name] = json.dumps(value).encode()
        with zipfile.ZipFile(path, "w") as archive:
            for name, data in files.items():
                archive.writestr(name, data)
        ref = replace(ref, sha256=hashlib.sha256(path.read_bytes()).hexdigest())
    with pytest.raises(ArchiveError):
        restore_session(ref, store=store, directory=tmp_path, trust=trust)
    assert not list(tmp_path.glob("restore-*"))
    assert not (tmp_path / "unexpected").exists()


class Conflict(Exception):
    response = {"ResponseMetadata": {"HTTPStatusCode": 412}}


class FakeS3:
    def __init__(self, fault=None):
        self.fault = fault
        self.data = None
        self.version = "first-version"
        self.deadline = datetime.now(timezone.utc) + timedelta(days=30)

    def put_object(self, *, Bucket, Key, Body, IfNoneMatch, ChecksumSHA256):
        assert IfNoneMatch == "*"
        assert ChecksumSHA256 == base64.b64encode(hashlib.sha256(Body).digest()).decode("ascii")
        if self.data is not None:
            raise Conflict()
        if self.fault == "outage":
            raise OSError("private-provider-diagnostic")
        self.data = Body
        self.target = (Bucket, Key)
        if self.fault == "ack":
            raise TimeoutError("private-provider-diagnostic")
        return {"VersionId": self.version}

    def head_object(self, *, Bucket, Key, VersionId=None):
        assert self.target == (Bucket, Key)
        assert VersionId in (None, self.version)
        return {"VersionId": self.version,
                "ObjectLockMode": "GOVERNANCE" if self.fault == "mode" else "COMPLIANCE",
                "ObjectLockRetainUntilDate": self.deadline}

    def get_object(self, *, Bucket, Key, VersionId):
        assert (Bucket, Key) == self.target and VersionId == self.version
        if self.fault == "read":
            raise PermissionError("private-provider-diagnostic")
        self.stream = io.BytesIO(self.data[:-1] if self.fault == "short" else self.data)
        return {"Body": self.stream,
                "ContentLength": MAX_ARCHIVE_BYTES + 1 if self.fault == "large" else len(self.data),
                "VersionId": "other" if self.fault == "version" else self.version}


@pytest.mark.parametrize("fault", ["ack", "outage", "short", "read", "large", "version", "mode"])
def test_retry_requires_matching_locked_version_and_complete_readback(tmp_path, session, fault):
    log, trust, _ = session
    original = contents(log)
    client = FakeS3(fault)
    store = S3ObjectLockStore(client, "archive", retain_until=client.deadline)
    obj = uuid4()
    with pytest.raises(ArchiveError) as caught:
        archive_session(log, store=store, object_id=obj, trust=trust)
    assert "private-provider-diagnostic" not in str(caught.value)
    assert caught.value.__context__ is None
    assert contents(log) == original
    if hasattr(client, "stream"):
        assert client.stream.closed
    before = client.data
    client.fault = None
    ref = archive_session(log, store=store, object_id=obj, trust=trust)
    assert ref.version == client.version
    assert before is None or before == client.data
    reader = S3ObjectLockStore(client, "archive")
    restored = restore_session(ref, store=reader, directory=tmp_path, trust=trust)
    assert contents(restored) == original
    assert client.stream.closed


@pytest.mark.parametrize("fault", ["readonly", "expired", "short_lock", "unversioned"])
def test_fail_closed_on_unconfirmed_retention(session, fault):
    log, trust, _ = session
    client = FakeS3()
    deadline = client.deadline
    if fault == "readonly":
        deadline = None
    elif fault == "expired":
        deadline -= timedelta(days=60)
    elif fault == "short_lock":
        deadline += timedelta(days=1)
    else:
        client.version = "null"
    store = S3ObjectLockStore(client, "archive", retain_until=deadline)
    with pytest.raises(ArchiveError):
        archive_session(log, store=store, object_id=uuid4(), trust=trust)
    if fault in ("readonly", "expired"):
        assert client.data is None
