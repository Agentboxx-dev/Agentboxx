"""Host-selected signing identities and independent, public-only receipt trust."""
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Protocol

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from .signer import (
    load_ed25519_private_key,
    load_ed25519_public_key,
    receipt_path,
    verify_receipt,
)


class KeyUnavailable(RuntimeError):
    """No usable, authorized key. Never include provider diagnostics or material."""


@dataclass(frozen=True)
class KeyRef:
    """Opaque identifiers from trusted configuration, never evidence or filenames."""

    scope: str
    version: str

    def __post_init__(self):
        if not all(isinstance(s, str) and s.strip() for s in (self.scope, self.version)):
            raise ValueError("Key scope and version must be nonempty strings")


@dataclass(frozen=True, repr=False)
class SigningKeys:
    """One session's in-memory keys from a trusted secret provider."""

    hmac_key: bytes
    private_key: Ed25519PrivateKey


@dataclass(frozen=True, repr=False)
class SigningFiles:
    """Existing host files. Recorder checks workspace separation before use."""

    hmac_path: Path
    private_path: Path


class SigningKeyProvider(Protocol):
    def signing_keys(self, ref: KeyRef) -> SigningKeys | SigningFiles:
        """Return one authorized version or raise. Never provision on lookup."""
        ...


class VerificationKeyProvider(Protocol):
    def public_key(self, ref: KeyRef) -> Ed25519PublicKey:
        """Return an independently trusted public key or raise."""
        ...


class LocalSigningProvider:
    """A configuration snapshot with one active signing version per scope."""

    def __init__(self, active: Mapping[KeyRef, SigningFiles], *, revoked: Iterable[KeyRef] = ()):
        self._active = dict(active)
        if len({ref.scope for ref in self._active}) != len(self._active):
            raise ValueError("Only one signing version per scope can be active")
        self._revoked = frozenset(revoked)

    def signing_keys(self, ref: KeyRef) -> SigningFiles:
        if ref in self._revoked or ref not in self._active:
            raise KeyUnavailable("Signing key unavailable")
        return self._active[ref]


class LocalVerificationProvider:
    """Read only explicitly listed public files, including retired versions."""

    def __init__(self, trusted: Mapping[KeyRef, Path], *, revoked: Iterable[KeyRef] = ()):
        self._trusted = dict(trusted)
        self._revoked = frozenset(revoked)

    def public_key(self, ref: KeyRef) -> Ed25519PublicKey:
        if ref not in self._revoked and ref in self._trusted:
            try:
                path = self._trusted[ref]
                if not path.is_absolute():
                    raise KeyUnavailable()
                path = path.resolve(strict=True)
                if path.is_file():
                    key = load_ed25519_public_key(path)
                    if isinstance(key, Ed25519PublicKey):
                        return key
            except Exception:
                pass
        raise KeyUnavailable("Verification key unavailable")


def _load_signing_keys(
    provider: SigningKeyProvider, ref: KeyRef, workspaces: tuple[Path, ...],
    evidence: tuple[Path, ...],
) -> tuple[SigningKeys, tuple[Path, ...]]:
    """Resolve exactly once before creating evidence or starting any workload."""
    try:
        roots = tuple(root.resolve() for root in workspaces)
        outputs = tuple(path.resolve() for path in evidence)
        if any(path.is_relative_to(root) for path in outputs for root in roots):
            raise KeyUnavailable()
        selected = provider.signing_keys(ref)
        paths = ()
        if isinstance(selected, SigningFiles):
            if not selected.hmac_path.is_absolute() or not selected.private_path.is_absolute():
                raise KeyUnavailable()
            paths = (selected.hmac_path.resolve(strict=True), selected.private_path.resolve(strict=True))
            if paths[0] == paths[1]:
                raise KeyUnavailable()
            for path in paths:
                if (not path.is_file() or path.stat().st_nlink != 1
                        or path in outputs or any(path.is_relative_to(root) for root in roots)):
                    raise KeyUnavailable()
            selected = SigningKeys(
                bytes.fromhex(paths[0].read_text(encoding="ascii").strip()),
                load_ed25519_private_key(paths[1]),
            )
        if (isinstance(selected, SigningKeys)
                and isinstance(selected.hmac_key, bytes) and len(selected.hmac_key) == 32
                and isinstance(selected.private_key, Ed25519PrivateKey)):
            return selected, paths
    except Exception:
        # Provider errors may contain credentials. Raise outside the handler so
        # even an exception's __context__ cannot carry the original diagnostics.
        pass
    raise KeyUnavailable("Signing key unavailable")


def verify_session(
    log_path: str | Path, *, provider: VerificationKeyProvider, key_ref: KeyRef, session_id: str,
) -> tuple[list[str], dict | None]:
    """Verify the adjacent receipt and expected identity with public material only.

    KeyUnavailable means no verdict. As with verify_receipt, accept a payload
    only when the problem list is empty. Check completion separately.
    """
    if not isinstance(key_ref, KeyRef) or not isinstance(session_id, str) or not session_id:
        raise ValueError("An explicit key reference and expected session ID are required")
    try:
        key = provider.public_key(key_ref)
    except Exception:
        key = None
    if not isinstance(key, Ed25519PublicKey):
        raise KeyUnavailable("Verification key unavailable")
    problems, payload = verify_receipt(log_path, receipt_path(log_path), key)
    if not problems and (payload is None or payload.get("session_id") != session_id):
        problems.append("Receipt does not match the expected session")
    return problems, payload
