"""Use throwaway keys, local files and fake providers only."""
import hashlib
import os
from pathlib import Path
import traceback

import pytest

from agentbox import LocalLinuxSandbox, Recorder
from agentbox.keys import (
    KeyRef, KeyUnavailable, LocalSigningProvider, LocalVerificationProvider,
    SigningFiles, SigningKeys, verify_session,
)
from agentbox.signer import (
    generate_ed25519_keypair, load_ed25519_private_key, load_or_create_key,
    receipt_path, verify_log, verify_receipt,
)

OLD = KeyRef("payments", "2026-01")
NEW = KeyRef("payments", "2026-02")
OTHER = KeyRef("research", "2026-01")


def provision(root, name):
    private, public = generate_ed25519_keypair(root / name / "private", root / "trust" / name)
    secret = private.with_name("hmac")
    load_or_create_key(secret)
    return SigningFiles(secret, private), public


def start(root, name, provider, ref, **kwargs):
    return Recorder(name, workspace=str(root / "workspace"), log_dir=str(root / "logs"),
                    key_provider=provider, key_ref=ref, **kwargs)


def snapshot(root):
    return {p: hashlib.sha256(p.read_bytes()).digest() if p.is_file() else None
            for p in root.rglob("*")}


def test_overlap_rotation_and_public_only_history(tmp_path, monkeypatch):
    old, pub1 = provision(tmp_path, "first")
    new, pub2 = provision(tmp_path, "second")
    monkeypatch.setenv("AGENTBOX_ED25519_KEY", str(new.private_path))
    active = {OLD: old}
    first = start(tmp_path, "one", LocalSigningProvider(active), OLD)
    first.record_step(command="first")
    active.clear()
    active[NEW] = new
    rotated = LocalSigningProvider(active)
    with pytest.raises(KeyUnavailable):
        start(tmp_path, "retired", rotated, OLD)
    second = start(tmp_path, "two", rotated, NEW)
    second.record_step(command="second")
    second.close()
    first.close()

    for rec, files, public in [(first, old, pub1), (second, new, pub2)]:
        assert rec.require_receipt
        secret = bytes.fromhex(files.hmac_path.read_text())
        assert verify_log(rec.log_path, secret) == ([], [])
        assert not verify_receipt(rec.log_path, receipt_path(rec.log_path), public)[0]
        files.private_path.unlink()
        files.hmac_path.unlink()

    history = LocalVerificationProvider({OLD: pub1, NEW: pub2})
    before = snapshot(tmp_path)
    for rec, ref, wrong in [(first, OLD, NEW), (second, NEW, OLD)]:
        args = dict(provider=history, session_id=rec.session_id)
        assert verify_session(rec.log_path, key_ref=ref, **args)[0] == []
        assert verify_session(rec.log_path, key_ref=wrong, **args)[0]
        assert verify_session(rec.log_path, provider=history, key_ref=ref, session_id="unrelated")[0]
    assert snapshot(tmp_path) == before


def test_existing_local_session_and_explicit_trust(tmp_path):
    files, public = provision(tmp_path, "legacy")
    rec = Recorder("legacy", log_dir=str(tmp_path / "runs"), key_path=files.hmac_path,
                   ed25519_key_path=files.private_path)
    rec.close()
    trust = LocalVerificationProvider({OLD: public})
    assert not verify_session(rec.log_path, provider=trust, key_ref=OLD, session_id="legacy")[0]
    rec.log_path.write_text("", encoding="utf-8")
    assert verify_session(rec.log_path, provider=trust, key_ref=OLD, session_id="legacy")[0]


@pytest.mark.parametrize("case", ["missing", "malformed", "directory", "revoked", "wrong_scope"])
def test_no_verification_fallback_or_provisioning(tmp_path, case, monkeypatch):
    files, public = provision(tmp_path, "private")
    rec = start(tmp_path, "known", LocalSigningProvider({OLD: files}), OLD)
    rec.close()
    # Even a valid default and a genuine receipt with an embedded key are insufficient.
    monkeypatch.setattr("agentbox.signer.DEFAULT_ED25519_PUB_PATH", public)
    bad = tmp_path / "bad"
    bad.write_text("sensitive-invalid-material")
    paths = {"missing": tmp_path / "absent" / "key", "malformed": bad, "directory": tmp_path}
    provider = LocalVerificationProvider({OLD: paths.get(case, public)},
                                         revoked=[OLD] if case == "revoked" else [])
    before = snapshot(tmp_path)
    with pytest.raises(KeyUnavailable) as caught:
        verify_session(rec.log_path, provider=provider, session_id="known",
                       key_ref=OTHER if case == "wrong_scope" else OLD)
    assert caught.value.__context__ is None
    assert snapshot(tmp_path) == before


@pytest.mark.parametrize("case", ["hmac_missing", "short", "invalid", "private_missing", "revoked",
                                  "wrong_scope", "same_file", "workspace", "mount", "log", "alias"])
def test_signing_refusals_precede_any_evidence(tmp_path, case, monkeypatch):
    files, _ = provision(tmp_path, "secret")
    fallback, _ = provision(tmp_path, "other")
    monkeypatch.setenv("AGENTBOX_ED25519_KEY", str(fallback.private_path))
    monkeypatch.setattr(Path, "home", classmethod(lambda cls: tmp_path / "home"))
    kwargs = {}
    if case == "hmac_missing":
        files.hmac_path.unlink()
    if case == "short":
        files.hmac_path.write_text("00")
    if case == "invalid":
        files.private_path.write_text("sensitive-invalid-material")
    if case == "private_missing":
        files.private_path.unlink()
    if case == "same_file":
        files = SigningFiles(files.hmac_path, files.hmac_path)
    if case == "workspace":
        files, _ = provision(tmp_path, "workspace")
    if case == "mount":
        kwargs["sandbox"] = LocalLinuxSandbox(files.private_path.parent)
    if case == "log":
        target = tmp_path / "logs" / "test.ndjson"
        target.parent.mkdir()
        files.hmac_path.rename(target)
        files = SigningFiles(target, files.private_path)
        kwargs["overwrite"] = True
    if case == "alias":
        (tmp_path / "workspace").mkdir()
        os.link(files.hmac_path, tmp_path / "workspace" / "alias")
    provider = LocalSigningProvider({OLD: files}, revoked=[OLD] if case == "revoked" else [])
    before = snapshot(tmp_path)
    with pytest.raises(KeyUnavailable) as caught:
        start(tmp_path, "test", provider, OTHER if case == "wrong_scope" else OLD, **kwargs)
    assert caught.value.__context__ is None
    assert snapshot(tmp_path) == before


def test_external_provider_is_resolved_once_and_secrets_stay_private(tmp_path, capsys):
    files, public = provision(tmp_path, "vault")
    secret = bytes.fromhex(files.hmac_path.read_text())
    keys = SigningKeys(secret, load_ed25519_private_key(files.private_path))
    calls = []

    class Vault:
        def signing_keys(self, ref):
            calls.append(ref)
            return keys

    workspace = tmp_path / "workspace"
    workspace.mkdir()
    rec = start(tmp_path, "isolated", Vault(), OLD)
    rec.run("printf 'fixture' > marker")
    rec.close()
    assert calls == [OLD]
    assert (workspace / "marker").read_text() == "fixture"
    assert verify_log(rec.log_path, secret) == ([], [])
    assert not verify_receipt(rec.log_path, receipt_path(rec.log_path), public)[0]
    captured = capsys.readouterr()
    visible = (repr(keys) + captured.out + captured.err).encode()
    for directory in (workspace, rec.log_path.parent):
        visible += b"".join(p.read_bytes() for p in directory.rglob("*") if p.is_file())
    for path in (files.hmac_path, files.private_path):
        value = path.read_bytes().strip()
        leaked = value in visible or bytes.fromhex(value.decode()) in visible
        assert not leaked


@pytest.mark.parametrize("response", ["outage", "empty", "wrong_type"])
def test_provider_failure_is_sanitized_and_has_no_side_effects(tmp_path, response, capsys):
    class Broken:
        def signing_keys(self, ref):
            if response == "outage":
                raise PermissionError("private-provider-diagnostic")
            return None if response == "empty" else SigningKeys(b"x", object())

        public_key = signing_keys

    before = snapshot(tmp_path)
    with pytest.raises(KeyUnavailable) as sign:
        start(tmp_path, "test", Broken(), OLD)
    with pytest.raises(KeyUnavailable) as verify:
        verify_session(tmp_path / "absent", provider=Broken(), key_ref=OLD, session_id="test")
    captured = capsys.readouterr()
    for error in (sign.value, verify.value):
        assert error.__context__ is None
        assert "private-provider-diagnostic" not in "".join(traceback.format_exception(error))
    assert not captured.out and not captured.err
    assert snapshot(tmp_path) == before


def test_ambiguous_configuration_is_rejected(tmp_path):
    files, _ = provision(tmp_path, "files")
    with pytest.raises(ValueError):
        KeyRef("", "version")
    with pytest.raises(ValueError):
        LocalSigningProvider({OLD: files, NEW: files})
    provider = LocalSigningProvider({OLD: files})
    for kwargs in ({"key_path": files.hmac_path}, {"ed25519_key_path": files.private_path}):
        with pytest.raises(ValueError):
            start(tmp_path, "test", provider, OLD, **kwargs)
    with pytest.raises(ValueError):
        start(tmp_path, "test", provider, None)
    with pytest.raises(ValueError):
        start(tmp_path, "test", None, OLD)
    assert not (tmp_path / "logs").exists()


def test_changing_working_directory_cannot_select_trusted_files(tmp_path, monkeypatch):
    files, public = provision(tmp_path, "local")
    relative = SigningFiles(files.hmac_path.relative_to(tmp_path), files.private_path.relative_to(tmp_path))
    provider = LocalSigningProvider({OLD: relative})
    verifier = LocalVerificationProvider({OLD: public.relative_to(tmp_path)})
    monkeypatch.chdir(tmp_path)
    with pytest.raises(KeyUnavailable):
        start(tmp_path, "test", provider, OLD)
    with pytest.raises(KeyUnavailable):
        verifier.public_key(OLD)
    assert not (tmp_path / "logs").exists()
