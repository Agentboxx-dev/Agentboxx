# Agentboxx operational runbooks

Use these procedures with the [deployment guide](deployment.md). The duty
operator can pause admission and preserve evidence. The incident owner
authorizes recovery or rollback. Key and storage custodians control access
to historical material. Record decisions and UTC times outside the recorder.

## Monitor each worker

Instrument the trusted host around recorder creation, dispatch, close,
verification and archival. Reconcile every admitted job with the independent
job registry. An unavailable signer or a failed write can prevent a signed
failure event. A quiet log directory is insufficient evidence of health.

| Signal | Trigger and response |
| --- | --- |
| Startup and isolation | On any key refusal, failed preflight or unexpected runtime, hold the affected worker. Follow [startup refusal](#startup-refusal). |
| Evidence writes and integrity | On a write or close error, a failed verification or a missing required sidecar after close, stop dispatch and preserve the directory. Follow [interruption](#interruption-or-storage-failure). |
| Progress and cleanup | Alert on a job past its approved deadline, an open log with a dead writer, or surviving children or containers after cleanup. Fence the worker, confirm ownership and inspect before any retry. |
| Capacity | Monitor free bytes, inodes, memory, handles, temporary space and queue age. Stop admission when remaining capacity cannot accommodate active sessions, recovery copies and archive staging. |
| Archive coverage | Count verified uploads and successful restores by key generation. Escalate any read-back or retention failure immediately. Pause new work before unarchived evidence exceeds the approved loss window. |

Send counts, timings, profile names and bounded reason codes to the
monitoring system. Keep correlation IDs in restricted incident records.
Exclude commands, tool data, credentials, paths and raw exception messages.
Configure alert destinations and test them during commissioning. The
[session soak](session-soak.md) measures a synthetic workload and does not
set universal operating limits.

## Check one session

Run these commands **separately** on the authorized host using paths from
the registry. Replace the examples with the actual paths. The HMAC holder
can sign evidence, so give public auditors only the second check.

```sh
agentbox verify review/job.ndjson --key private/v1/key
agentbox verify review/job.ndjson --receipt review/job.receipt.json --pubkey trust/v1.pub
agentbox report review/job.ndjson --minimal --format json
```

For provider-managed evidence, first enforce the registry's scope, version
and revocation policy with [verify_session](key-rotation.md#provision-and-switch-versions).
Require an empty problem list and the expected signed session ID. The CLI
does not enforce provider revocation. Never combine the two verification
commands into one. Receipt mode takes precedence over HMAC mode.

| Verify exit | Action |
| --- | --- |
| 0 | The selected check passed. Require every check specified by the job policy. |
| 1 | Hold evidence. Confirm the independently assigned keys and investigate corruption, conflicting sidecars or a trust mismatch. Do not reseal. |
| 2 | Check command syntax first. For a valid verification request, evidence is incomplete. Identify the missing material and follow the interruption procedure. |
| 3 | No verdict. Check permissions, file paths, key format and availability. Never provision replacement keys for a historical session. |

Read `session.status` only after checking integrity. An active writer can
be `open`. An `ended` session can contain a refusal or a failed contract.
Check terminal reason, task outcome and any required verdict separately.
An `interrupted` session remains interrupted after a successful restore.
Do not infer an end time or duration from the recovery time.

## Startup refusal

1. Remove the worker from admission. Save the build digest, configuration
   revision, requested profile, job reference and sanitized failure stage
   in the restricted host audit trail. Do not replay the command.
2. For `KeyUnavailable`, confirm the active scope, version, revocation
   status, absolute paths, access permissions and mount separation with the
   key custodian. No signed session may exist. Do not run key generation
   as an availability fix. For suspected compromise, stop affected workers,
   quarantine their evidence and follow [revocation](key-rotation.md#revocation-and-outages).
3. For a container refusal, expect `blocked=True` and synthetic exit 126.
   Where storage is healthy, check the signed `sandbox.refused` and terminal
   event. Inspect the daemon, preloaded image, workspace ownership, limits
   and exact runtime against the [profile requirements](sandboxing.md#production-profiles-for-recorderrun).
   Never remove the profile, grant broader access or enable fallback to retry.
4. Correct the underlying configuration. Rerun the affected host qualification,
   then issue a new synthetic canary with a fresh session ID. Resume only
   after verification, cleanup and the incident owner's approval.

## Interruption or storage failure

1. Stop admission, retries and the writer. Confirm there is no active
   writer or workload. Preserve the entire original directory, including
   partial files and staging files. Record observed job state independently.
   Do not call `close()` repeatedly to repair writes or resume the same ID.
2. Restore storage capacity and permissions on a trusted local filesystem.
   Copy the stopped writer's uncompressed log and **all** sidecars into
   an empty private review directory under their original names. Keep the
   originals read-only. Run the [session checks](#check-one-session).
3. If all required checks already pass, leave the copy alone. For a partial
   line, bad chain, conflicting receipt or unexpected terminal history,
   preserve and escalate through [private reporting](../SECURITY.md).
   Never discard a sidecar, truncate a log or edit signed bytes.
4. A valid surviving prefix cannot rule out deletion. Reconcile with the
   independent registry and authorize the exact copy and key generation
   before sealing. On a trusted signing host, for receipt-backed sessions,
   run the following once on **the copy only**.

   ```sh
   agentbox recover review/job.ndjson --key private/v1/key --ed25519-key private/v1/ed25519.key --reason storage-interruption
   ```

5. On any failure stop and preserve the new state. Repeat both verification
   checks and the status check. An existing `session.end` stays terminal.
   A newly sealed open prefix ends with `session.recovered`. Check any
   receipt requirement separately. For legacy HMAC-only sessions follow
   the [CLI procedure](cli.md#agentbox-recover) with default and environment
   signing keys excluded. Never attach an unrelated identity.
6. Retain original and reviewed evidence with the incident decision.
   Reconcile external side effects before authorizing a new attempt under
   a fresh ID. Recovery cannot determine whether a remote action completed.

## Back up and restore

1. After each seal, verify both signatures and the expected identity.
   Reserve and persist a unique archive UUID before upload. Use
   [archive_session](evidence-retention.md#local-rehearsal). Record the
   returned digest, object version and location with the session ID, key
   reference, status, retention deadline and holds in a separate catalog.
   Keep the source until read-back, catalog persistence, restore validation
   and retention policy all permit disposition.
2. Back up the catalog, public trust history, worker configuration and
   approved artifacts independently. Escrow required historical secrets
   separately under controlled access. Maintain an encrypted copy outside
   the worker's failure domain. A local `DirectoryStore` rehearsal supplies
   neither independent storage nor enforced retention.
3. On upload failure retain the source and reservation. Retry only the same
   bytes under the same UUID after correcting the cause. Stop on conflicting
   contents, unknown retention or missing catalog data. The archive API
   requires all three files and limits the ZIP to 64 MiB. Preserve oversized
   or legacy evidence intact for a separately approved backup path.
4. For restoration, select a known catalog entry and the exact stored
   version. Restore to a fresh protected directory on a separate recovery
   host with original HMAC access and independent public trust. No private
   Ed25519 key is needed for restore. Follow the [offline restore drill](evidence-retention.md#offline-restore-drill).
   Use only the path returned by `restore_session`. Run the
   [session checks](#check-one-session) and compare the status with the catalog.
5. On digest, identity or signature mismatch quarantine the copy and verify
   the catalog and storage history independently. Never reset the expected
   digest from the retrieved object. Test another authorized replica.
   Repeat after rotation, storage changes and at the agreed drill interval.
   Record elapsed time, newest recoverable session, gaps, reviewer and
   whether the recovery objectives were met.

## Upgrade and rollback

For a security update, check the [supported line and private escalation
channels](../SECURITY.md) and the [patch notice](releases/security-maintenance.md#decide-what-to-upgrade).

1. Save the known-good wheel, dependencies, configuration, trust policy
   and deployment record. Check their recoverability. Drain current jobs
   and reconcile sealed and archived evidence before replacement.
2. Follow the [migration checks](compatibility.md#migrate-an-existing-deployment)
   in a new environment. Verify old evidence there, run the
   [clean rehearsal](deployment.md#reproduce-a-clean-deployment), qualify
   the selected runtime and verify a new canary. Compare failure counts and
   archive lag with the prior deployment before expanding traffic.
3. On failure stop rollout and preserve both generations. Roll back the
   application and configuration together only if the previous build still
   enforces current isolation, key and privacy requirements. Never revert a
   revocation or weaken a required profile. Otherwise keep admission closed
   and escalate for a forward fix.
4. Restart workers, verify a previous and a new session and confirm archive
   read-back. Keep a compatible reader for evidence the old build cannot
   consume. Record who authorized the change and the actual recovery time.
