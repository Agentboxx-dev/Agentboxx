# Archive and restore signed evidence

Recorder still writes local files. A trusted host can now archive a sealed
session after close or [offline recovery](log-format.md). Keep the original
files until the archive, catalog and restore check have succeeded and the
applicable retention policy allows disposition.

## What gets stored

Each upload contains a deterministic, uncompressed ZIP with exactly three
files. The original bytes of the log, manifest and receipt become
`audit.ndjson`, `audit.manifest.json` and `audit.receipt.json`. No workspace,
viewer, executable, key file or provider configuration is added. The
receipt itself contains its public key. Never use it to choose trust.
Use the existing [bundle command](cli.md) for an interactive audit export.

The archive is limited to 64 MiB including ZIP headers and is processed in
memory. Reserve space for multiple copies and private temporary files.
Oversized, incomplete or unverifiable sessions fail without removing
source files. Sessions without receipts still support local HMAC verification.
Recovered sessions retain their interrupted status. Authenticity alone says
nothing about task success or completeness of observation.

Logs can contain personal data and secrets. Minimize collection **before**
signing, classify each workload and approve the retention schedule before
upload. Never rewrite a signed log to redact it. Keep evidence, the system
temporary directory, trust material and restore paths on protected storage
outside every workload mount. Encrypt storage and transport. This API
does not add telemetry or provide external witnessing.

## Local rehearsal

Provision private directories first. Use the trusted job registry to get
the session ID, signing version and object UUID. Generate a random UUID once
per session and **persist it before the first attempt**. Do not use log
contents or a public key supplied with evidence to populate this registry.

```python
from pathlib import Path
from uuid import UUID

from agentbox.archive import DirectoryStore, EvidenceTrust, archive_session, restore_session
from agentbox.keys import KeyRef, LocalVerificationProvider

key = KeyRef("payments", "v2")
trust = EvidenceTrust(
    session_id="run-42",
    hmac_key=bytes.fromhex(Path("/srv/vault/v2/key").read_text().strip()),
    provider=LocalVerificationProvider({key: Path("/srv/trust/v2.pub")}),
    key_ref=key,
)
store = DirectoryStore(Path("/srv/archive"))
reservation = UUID("8f232370-4992-4923-8e64-3cd25fe9ee78")  # Example registry entry
ref = archive_session("/srv/evidence/run-42.ndjson", store=store,
                      object_id=reservation, trust=trust)
# Persist ref.object_id, ref.sha256, ref.version and the storage location.
log = restore_session(ref, store=store, directory=Path("/srv/restore"), trust=trust)
```

DirectoryStore stages a synced file and publishes with an exclusive hard
link. Use a local filesystem with hard links. A host administrator or
another filesystem writer can still change the files. Use enforced
retention for production. Custom [EvidenceStore](../src/agentbox/archive.py)
adapters must atomically create or preserve the existing object, return a
stable version where supported and bound reads to the archive size limit.
The storage interface receives no signing credentials.

## Reference deployment with S3 Object Lock

1. Have a storage administrator provision a dedicated, versioned bucket
   with public access blocked, encryption, audit logging, Object Lock and
   a default **COMPLIANCE** retention period covering the approved schedule.
   Use separate buckets or policies for distinct retention classes. Test
   with synthetic evidence before loading any real data. Compliance locks
   cannot be shortened even by an administrator.
2. Limit the uploader to its `evidence/` prefix with `s3:PutObject`,
   `s3:GetObject`, `s3:GetObjectVersion` and `s3:GetObjectRetention` for
   upload and read-back. [Enforce conditional writes](https://docs.aws.amazon.com/AmazonS3/latest/userguide/conditional-writes-enforce.html)
   with `If-None-Match: *` in bucket policy. Deny deletion, retention
   changes, hold changes and bucket administration to uploaders. Give the
   restore role versioned read access only. Scope any encryption key
   permissions separately and preserve decryption capability for the
   required lifetime.
3. Supply an authorized host-side S3 client supporting conditional
   `put_object`, versioned `head_object` and `get_object`. A compatible
   boto3 client is optional. Configure timeouts, bounded retries and
   short-lived credentials in the host application. For upload, replace
   the local store in the example with the following code. Get the fixed,
   timezone-aware future retention minimum from the approved job policy.

```python
from agentbox.s3_archive import S3ObjectLockStore

store = S3ObjectLockStore(client, bucket, retain_until=approved_minimum)
```

The bucket sets retention. The adapter sends a SHA-256 checksum, requires
a real version ID and checks that version's compliance mode and deadline.
An insufficient lock can leave an uploaded object. Treat it as an incident,
preserve local evidence and have the storage administrator verify or
extend protection. Verify the account policy independently. A passing unit
test with a simulated client cannot establish live bucket enforcement.

## Retry and catalog rules

- A successful call means the exact bytes were read back. Commit the
  returned reference to a separate, access-controlled, backed-up catalog
  with the expected session, key reference, storage location, retention
  deadline and hold history. Never store secrets in that catalog.
- On interruption or outage, keep the original triplet and reservation.
  Retry with the same UUID, bytes and minimum date after resolving the
  cause. An existing S3 object (HTTP 412) still requires retention and
  read-back checks. Conflicting bytes, failed verification or unknown
  protection never authorize cleanup. Escalate persistent conflicts.
  Reconcile abandoned local staging files only after stopping writers.
- Object Lock protects individual versions. New versions and delete
  markers can obscure a current object. Never replace a cataloged version
  with the latest version. See [S3 Object Lock](https://docs.aws.amazon.com/AmazonS3/latest/userguide/object-lock.html)
  and [conditional writes](https://docs.aws.amazon.com/AmazonS3/latest/userguide/conditional-writes.html).

## Offline restore drill

1. Select a cataloged sample for every retained key generation. Download
   **the pinned version** through an authorized reader. Use
   `S3ObjectLockStore(reader, bucket).read(ref.object_id, ref.version)`.
   Transfer it to an isolated host as `<UUID hex without dashes>.zip`
   with exclusive creation. Transfer the trusted catalog independently.
2. Use a fresh private restore parent, a DirectoryStore rooted at the
   transfer directory and `ArchiveRef(ref.object_id, ref.sha256)` from
   `agentbox.archive` for the unversioned local copy. Keep the original
   version in the catalog. Call `restore_session` offline with the original
   HMAC secret and trusted public key from [separate custody](key-rotation.md).
   Use only the newly returned log path. The API checks the catalog digest,
   signed chain, manifest, receipt, expected session and terminal status.
3. Independently run `agentbox verify LOG --key HMAC_FILE` and
   `agentbox verify LOG --pubkey PUBLIC_FILE` on the restored log. Require
   both checks to succeed and review the terminal reason. A public auditor
   can check the receipt without receiving the HMAC secret. Record the
   version, outcomes, elapsed recovery time and reviewer. Repeat after
   rotation and policy changes. Secure any interrupted restore directories.

## Holds and authorized deletion

The adapter has no deletion or hold-management API. Assign separate
custodians to administer [version-specific legal holds](https://docs.aws.amazon.com/AmazonS3/latest/userguide/object-lock-managing.html).
On an authorized hold request, suspend disposition, identify all affected
versions and replicas, set legal hold ON and independently confirm it.
Record authority, case ID, version IDs and timestamps. Preserve the
catalog and required keys. A hold survives retention expiry. Require a
documented release, independent approval and verification before setting
the hold OFF. Existing retention still applies.

Before deletion, recheck every version's deadline, hold state, applicable
obligations and approved scope. Require authorized approval and a separate
deletion role. Delete only the approved, eligible versions and account for
replicas, staging copies, backups and restored files. Confirm disposition
by version ID and retain an access-controlled audit record. Never infer
deletion from a missing current object or retire keys still needed for
other records. Escalate uncertainty to the records owner.

Run `python -m pytest -q tests/test_evidence_archive.py` for the offline
fault and restoration suite.
