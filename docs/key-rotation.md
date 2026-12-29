# Rotate a signing identity

Use this procedure when the trusted host selects the signing identity for
each run. Existing local calls, CLI flags, signatures and receipt formats
remain compatible. This optional Python API requires both a 32-byte HMAC
key and an Ed25519 private key. It always requires a receipt.

## Separate access

| Role | Required access |
| --- | --- |
| Provisioner | Create fresh keys and distribute approved public keys through an authenticated channel. |
| Recorder host | Read the active signing files for its own scope and write evidence. |
| Receipt verifier | Read the trusted public key history, log and receipt. No HMAC secret or private key is needed. |
| Workload | Access only its disposable workspace and authorized inputs. |

Choose a distinct key pair and HMAC secret for every scope and version.
Use a trusted job registry to associate each expected session ID with a
`KeyRef(scope, version)`. Keep the registry independent of the log, bundle
and receipt. Their contents, including the receipt key ID, cannot select
trust. The scope and version are operator policy outside the wire format.
Reusing keys across scopes would defeat that separation.

Use absolute key paths in operator-controlled directories on local storage.
Restrict their permissions or ACLs before provisioning. Keep paths and
parent directories stable and protected from substitution. Keep evidence,
trust stores, key files and provider credentials outside all workload mounts.
Recorder checks its workspace and a sandbox's declared workspace for
overlap with signing files and evidence. It rejects hard-linked signing
files. These checks cannot enforce host ACLs or inspect arbitrary mounts.
Follow the [threat model](threat-model.md) for execution isolation. Local
commands inherit host privileges. Never give untrusted code a Recorder,
provider, host credentials or host execution access.

## Provision and switch versions

1. Reserve a new version in the registry. Create a new **empty**, private
   directory per version. In the provisioning account, run
   `agentbox keygen --dir /srv/agentbox/private/v2` and call
   `load_or_create_key(Path("/srv/agentbox/private/v2/key"))` from
   `agentbox.signer` without printing the result. Never overwrite an old
   version. Existing local files can be registered as v1.
2. Distribute only the new `ed25519.pub` to the verifier. Authenticate it
   independently and retain the previous public key. Verify a test run
   with the new public key before directing production traffic to it.
3. Replace the signing provider and active reference together on every
   worker. Stop admitting sessions through stale provider instances.
   Record the expected identity in the registry before dispatch. A
   Recorder resolves both keys once. Sessions already running finish on
   their original version.
4. Verify both generations and check terminal status. Drain old workers
   and remove their access to retired secrets. Retain any HMAC material
   needed for historical manifest verification or offline recovery under
   separate restricted custody. A holder can also sign records. Apply
   retention and destruction policy after recovery obligations end.

For example, the recorder host can select v2 for a new session.

```python
from pathlib import Path
from agentbox import Recorder
from agentbox.keys import KeyRef, LocalSigningProvider, SigningFiles

current = KeyRef("payments", "v2")
root = Path("/srv/agentbox/private/v2")
signing = LocalSigningProvider({
    current: SigningFiles(root / "key", root / "ed25519.key"),
})
rec = Recorder("run-42", workspace="/srv/jobs/run-42", log_dir="/srv/evidence",
               key_provider=signing, key_ref=current)
rec.record_step(command="example", stdout="ok")
rec.close()
```

On the verifier, use the expected identity from the trusted registry.
In this example, the authenticated public files are named after the versions.

```python
from pathlib import Path
from agentbox.keys import KeyRef, LocalVerificationProvider, verify_session

previous = KeyRef("payments", "v1")
current = KeyRef("payments", "v2")
trust = LocalVerificationProvider({
    previous: Path("/srv/trust/v1.pub"),
    current: Path("/srv/trust/v2.pub"),
})
for session, expected in [("run-41", previous), ("run-42", current)]:
    problems, payload = verify_session(
        Path("/srv/evidence") / f"{session}.ndjson",
        provider=trust, key_ref=expected, session_id=session,
    )
    if problems:
        raise RuntimeError("Receipt verification failed")
```

This checks the adjacent receipt with the existing verifier and compares
the signed session ID. Check [completion](log-format.md) separately.
An authentic interrupted session remains interrupted. For older sessions
without receipts, keep using the original HMAC key with `agentbox verify
LOG --key PATH` in a trusted environment. Never sign historical evidence
with a replacement identity.

## Revocation and outages

- Retire a version by removing it from signing while retaining public trust.
  Revoke a compromised version by passing `revoked={previous}` to both local
  provider constructors and replacing all old instances. Revoke any aliases,
  disable upstream access, stop affected workers and quarantine their
  evidence for investigation. A policy update cannot recall keys already
  in memory. There is no trusted signing timestamp. Use the
  [private reporting process](../SECURITY.md) for sensitive findings.
- Treat `KeyUnavailable`, any exception or a nonempty problem list as a
  refusal. Missing, invalid, unavailable and revoked keys never trigger
  provisioning or fallback. A setup refusal occurs before a signed session
  exists. Record it in the host audit trail without secrets. Preserve any
  existing evidence and retry only after restoring authorized access.
- Local providers snapshot configuration. Legacy CLI and direct verifier
  calls do not consult that policy. Restrict alternate access paths.
  Do not mix provider mode with path arguments. It ignores the default
  key files and `AGENTBOX_ED25519_KEY`.

## Optional providers and review

Implement [SigningKeyProvider or VerificationKeyProvider](../src/agentbox/keys.py)
in trusted host code. Authorize the exact scope and version on each lookup.
Use `SigningFiles` for file-backed keys or `SigningKeys` for in-memory keys.
Return an Ed25519 public key from `public_key`. Raise on denial or outage.
Keep provider credentials, diagnostics and SDKs out of workloads. The
current writer needs key material in the trusted process. Remote signing
with non-exportable keys is outside this interface.

Run `python -m pytest -q tests/test_key_rotation.py`. Before accepting
[PROD-006](https://github.com/Agentboxx-dev/Agentboxx/issues/155), require a
reviewer independent of implementation to record the exact revision,
provider and deployment configuration, test access separation, rotation,
revocation and failure handling, and sign off after retesting fixes.
Follow the [review process](security-review.md) with the new revision in
scope. Keep sensitive evidence private. Independent review is pending.
