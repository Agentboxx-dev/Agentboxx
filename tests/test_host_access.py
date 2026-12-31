"""Two synthetic tenants exercise the host example against real signed evidence."""

from dataclasses import replace
from datetime import datetime
import json
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock

import pytest

from agentbox import Recorder
from agentbox.keys import KeyRef, LocalSigningProvider, LocalVerificationProvider, SigningFiles
from agentbox.signer import generate_ed25519_keypair, load_or_create_key


@pytest.fixture
def host(tmp_path, monkeypatch):
    monkeypatch.syspath_prepend(str(Path(__file__).resolve().parents[1] / "examples"))
    import host_access as example

    events = []
    state = SimpleNamespace(sessions={}, grants={}, catalog={}, trust={}, audit=events.append)
    for tenant in ("alpha", "beta"):
        root = tmp_path / tenant
        private, public = generate_ed25519_keypair(root / "keys/private", root / "trust/public")
        files = SigningFiles(root / "keys/hmac", private)
        load_or_create_key(files.hmac_path)
        key = KeyRef(tenant, "v1")
        session_id = f"run-{tenant}"
        with Recorder(session_id, workspace=str(root / "work"), log_dir=str(root / "logs"),
                      key_provider=LocalSigningProvider({key: files}), key_ref=key,
                      privacy="minimal") as writer:
            writer.record_step(command="private-command", stdout="private-output")
        state.catalog[tenant, "shared-id"] = example.Evidence(session_id, writer.log_path, key)
        state.trust[tenant] = LocalVerificationProvider({key: public})
        # The same principal can have different rights in each tenant.
        identity = example.Identity(tenant, "person-1")
        state.sessions[f"credential-{tenant}"] = identity
        state.grants[identity] = "reader" if tenant == "alpha" else "operator"

    def request(session="credential-alpha", tenant="alpha", item="shared-id", action="verify"):
        return example.inspect_evidence(session, tenant, item, action, **vars(state))

    return SimpleNamespace(state=state, events=events, request=request, example=example)


def test_scoped_verdict_and_minimal_audit(host):
    assert host.request() == "verified"
    assert host.request("credential-beta", "beta", action="registered") == "registered"
    assert [r["outcome"] for r in host.events] == ["allowed", "verified", "allowed", "registered"]
    first, second = host.events[:2], host.events[2:]
    assert first[0]["request"] != second[0]["request"]
    for pair, tenant in ((first, "alpha"), (second, "beta")):
        assert pair[0]["request"] == pair[1]["request"]
        for event in pair:
            assert set(event) == {"time", "request", "tenant", "principal", "action", "resource", "outcome"}
            assert datetime.fromisoformat(event["time"]).tzinfo
            assert event["tenant"] == tenant and event["resource"] == f"run-{tenant}"
            assert event["principal"] == "person-1"
    raw = json.dumps(host.events)
    assert not any(term in raw for term in ("credential", "private", "shared-id", "ndjson"))


@pytest.mark.parametrize("session,tenant,action,stream", [
    ("credential-alpha", "beta", "verify", "alpha"),
    ("credential-beta", "beta", "verify", "beta"),
    ("credential-alpha", "alpha", "registered", "alpha"),
    ("credential-alpha", "alpha", "untrusted-action", "alpha"),
    ("unknown", "alpha", "verify", None),
])
def test_denial_precedes_catalog_lookup(host, session, tenant, action, stream):
    host.state.catalog = Mock()
    with pytest.raises(PermissionError, match="^Access denied$"):
        host.request(session, tenant, item="../private", action=action)
    host.state.catalog.get.assert_not_called()
    event, = host.events
    assert event["tenant"] == stream and event["outcome"] == "denied"
    assert event["resource"] is None and event["action"] != "untrusted-action"
    assert session not in json.dumps(event) and "../private" not in json.dumps(event)


@pytest.mark.parametrize("fault", ["absent", "scope", "version", "public-key", "receipt", "session", "revoked"])
def test_registry_and_receipt_fail_closed(host, fault):
    state = host.state
    slot = ("alpha", "shared-id")
    current, other = state.catalog[slot], state.catalog["beta", "shared-id"]
    if fault == "absent":
        del state.catalog[slot]
    elif fault == "scope":
        state.catalog[slot] = other
    elif fault == "version":
        state.catalog[slot] = replace(current, key=KeyRef("alpha", "unknown"))
    elif fault == "public-key":
        state.trust["alpha"] = LocalVerificationProvider({
            current.key: other.log.parents[1] / "trust/public",
        })
    elif fault == "receipt":
        state.catalog[slot] = replace(current, log=other.log, session_id=other.session_id)
    elif fault == "session":
        state.catalog[slot] = replace(current, session_id="unrelated")
    else:
        public = current.log.parents[1] / "trust/public"
        state.trust["alpha"] = LocalVerificationProvider({current.key: public}, revoked=[current.key])
    with pytest.raises(PermissionError, match="^Access denied$"):
        host.request()
    expected = ["denied"] if fault in ("absent", "scope") else ["allowed", "unverified"]
    assert [r["outcome"] for r in host.events] == expected


@pytest.mark.parametrize("revoke", ["grant", "session"])
def test_recheck_before_return_and_on_next_request(host, monkeypatch, revoke):
    assert host.request() == "verified"
    verify = host.example.verify_session

    def withdraw(*args, **kwargs):
        result = verify(*args, **kwargs)
        if revoke == "grant":
            host.state.grants.clear()
        else:
            host.state.sessions.clear()
        return result

    monkeypatch.setattr(host.example, "verify_session", withdraw)
    for _ in range(2):
        with pytest.raises(PermissionError):
            host.request()
    assert [e["outcome"] for e in host.events[-3:]] == ["allowed", "denied", "denied"]


@pytest.mark.parametrize("failed_event", ["allowed", "verified"])
def test_audit_outage_prevents_access(host, monkeypatch, failed_event):
    verify = Mock(wraps=host.example.verify_session)
    monkeypatch.setattr(host.example, "verify_session", verify)

    def unavailable(event):
        if event["outcome"] == failed_event:
            raise OSError("audit unavailable")
        host.events.append(event)

    host.state.audit = unavailable
    with pytest.raises(OSError, match="audit unavailable"):
        host.request()
    assert verify.call_count == (0 if failed_event == "allowed" else 1)
