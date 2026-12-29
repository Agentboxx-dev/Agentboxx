"""Opt-in archival of sealed evidence. No credentials or trust roots in the archive."""
import hashlib
import io
import json
import os
import shutil
import tempfile
import zipfile
from dataclasses import dataclass
from pathlib import Path
from typing import Protocol
from uuid import UUID

from . import _storage
from .keys import KeyRef, VerificationKeyProvider, verify_session
from .signer import manifest_path, receipt_path, verify_log

MAX_ARCHIVE_BYTES = 64 * 1024 * 1024
_NAMES = ("audit.ndjson", "audit.manifest.json", "audit.receipt.json")


class ArchiveError(RuntimeError):
    """No verified handoff. Preserve the original evidence and retry safely."""


@dataclass(frozen=True)
class ArchiveRef:
    """Keep this result in the trusted job registry, separate from the object."""

    object_id: UUID
    sha256: str
    version: str | None = None


@dataclass(frozen=True, repr=False)
class EvidenceTrust:
    """Inputs from the trusted operator, never selected by archived content."""

    session_id: str
    hmac_key: bytes
    provider: VerificationKeyProvider
    key_ref: KeyRef


class EvidenceStore(Protocol):
    def put_if_absent(self, object_id: UUID, data: bytes) -> str | None:
        """Create atomically or preserve the existing object. Return its version."""
        ...

    def read(self, object_id: UUID, version: str | None) -> bytes:
        """Read exactly this version or raise. Bound the read to MAX_ARCHIVE_BYTES."""
        ...


def _name(object_id: UUID) -> str:
    if not isinstance(object_id, UUID):
        raise ValueError("Expected an archive UUID")
    return object_id.hex + ".zip"


def _read(path: Path, limit: int) -> bytes:
    if not _storage.present(path) or path.stat().st_size > limit:
        raise ArchiveError("Missing or oversized evidence")
    with path.open("rb") as stream:
        data = stream.read(limit + 1)
    if not data or len(data) > limit:
        raise ArchiveError("Invalid evidence size")
    return data


class DirectoryStore:
    """Create-only API on a private, pre-existing directory. No OS retention guarantee."""

    def __init__(self, root: Path):
        self.root = Path(root).resolve(strict=True)

    def put_if_absent(self, object_id: UUID, data: bytes) -> None:
        target = self.root / _name(object_id)
        tmp = tempfile.NamedTemporaryFile(dir=self.root, prefix=".upload-", delete=False)
        try:
            with tmp:
                _storage._write(tmp, data)
            try:
                os.link(tmp.name, target)
            except FileExistsError:
                pass  # Read-back must match before the caller acknowledges a retry.
        finally:
            Path(tmp.name).unlink(missing_ok=True)
        if os.name == "posix":
            fd = os.open(self.root, os.O_RDONLY)
            try:
                os.fsync(fd)
            finally:
                os.close(fd)

    def read(self, object_id: UUID, version: str | None) -> bytes:
        if version is not None:
            raise ArchiveError("Directory storage has no version IDs")
        return _read(self.root / _name(object_id), MAX_ARCHIVE_BYTES)


def _pack(log: Path) -> bytes:
    # Stable names, timestamps and platform metadata make retries byte-identical.
    output = io.BytesIO()
    with zipfile.ZipFile(output, "w") as archive:
        for name, path in zip(_NAMES, (log, manifest_path(log), receipt_path(log))):
            info = zipfile.ZipInfo(name, (1980, 1, 1, 0, 0, 0))
            info.create_system = 3
            info.external_attr = 0o600 << 16
            archive.writestr(info, _read(path, MAX_ARCHIVE_BYTES - output.tell()))
    if output.tell() > MAX_ARCHIVE_BYTES:
        raise ArchiveError("Archive too large")
    return output.getvalue()


def _stage(data: bytes, root: Path, trust: EvidenceTrust) -> Path:
    """Write fixed destinations only. Verify the snapshot, never a mutable source."""
    if not isinstance(trust.hmac_key, bytes) or not trust.hmac_key:
        raise ArchiveError("Original HMAC key required")
    with zipfile.ZipFile(io.BytesIO(data)) as archive:
        if tuple(archive.namelist()) != _NAMES:
            raise ArchiveError("Unexpected archive members")
        for name, member in zip(_NAMES, archive.infolist()):
            if member.compress_type != zipfile.ZIP_STORED or not 0 < member.file_size <= len(data):
                raise ArchiveError("Invalid archive member")
            with (root / name).open("xb") as stream:
                _storage._write(stream, archive.read(member))

    log = root / _NAMES[0]
    problems, incomplete = verify_log(log, trust.hmac_key)
    if problems or incomplete:
        raise ArchiveError("Log or manifest verification failed")
    problems, receipt = verify_session(
        log, provider=trust.provider, key_ref=trust.key_ref, session_id=trust.session_id,
    )
    if problems or not receipt:
        raise ArchiveError("Receipt verification failed")

    terminal = None
    with log.open(encoding="utf-8") as stream:
        for index, line in enumerate(stream):
            event = json.loads(line)["event"]
            kind = event["event_type"]
            if terminal or not line.endswith("\n"):
                raise ArchiveError("Invalid terminal record")
            if index == 0:
                if kind != "session.start" or event["data"]["session_id"] != trust.session_id:
                    raise ArchiveError("Unexpected session")
            elif kind == "session.start":
                raise ArchiveError("Multiple sessions")
            if kind in ("session.end", "session.recovered"):
                terminal = kind
    status = "interrupted" if terminal == "session.recovered" else None
    manifest = json.loads(manifest_path(log).read_bytes())["payload"]
    if not terminal or manifest.get("status") != status or receipt.get("status") != status:
        raise ArchiveError("Inconsistent session status")
    return log


def _guard(message, operation, *args):
    # Do not chain diagnostics that can contain credentials or untrusted data.
    try:
        return operation(*args)
    except Exception:
        pass
    raise ArchiveError(message)


def _snapshot(log_path, trust):
    data = _pack(Path(log_path))
    with tempfile.TemporaryDirectory(prefix="agentbox-check-") as tmp:
        _stage(data, Path(tmp), trust)
    return data


def archive_session(
    log_path: str | Path, *, store: EvidenceStore, object_id: UUID, trust: EvidenceTrust,
) -> ArchiveRef:
    """Return a catalog reference only after exact read-back. Reuse the UUID on retry."""
    _name(object_id)
    data = _guard("Cannot archive unverified evidence", _snapshot, log_path, trust)
    version = _guard("Archive write failed. Preserve the source and retry with the same UUID",
                     store.put_if_absent, object_id, data)
    restored = _guard("Archive read-back failed. Preserve the source",
                      store.read, object_id, version)
    if restored != data:
        raise ArchiveError("Archive read-back conflict. Preserve both copies")
    return ArchiveRef(object_id, hashlib.sha256(data).hexdigest(), version)


def _restore(ref, store, directory, trust):
    data = store.read(ref.object_id, ref.version)
    if len(data) > MAX_ARCHIVE_BYTES or hashlib.sha256(data).hexdigest() != ref.sha256:
        raise ArchiveError("Archive digest mismatch")
    root = Path(tempfile.mkdtemp(prefix="restore-", dir=directory))
    try:
        return _stage(data, root, trust)
    except BaseException:
        shutil.rmtree(root)
        raise


def restore_session(
    ref: ArchiveRef, *, store: EvidenceStore, directory: Path, trust: EvidenceTrust,
) -> Path:
    """Return a new private restore directory's log only after both verification passes."""
    _name(ref.object_id)
    return _guard("Archive retrieval or verification failed", _restore, ref, store, directory, trust)
