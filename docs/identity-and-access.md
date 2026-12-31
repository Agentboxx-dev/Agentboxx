# Identity and access for shared hosts

## Decision for PROD-014

Keep Agentboxx as a local SDK and CLI for this release. A trusted host
application authenticates people and services and controls access to each
tenant's workers and evidence. Agentboxx records and verifies sessions.
Possession of a valid receipt gives no permission to read a run.

This decision covers the reviewed checkout. It adds no hosted endpoint,
account database, identity provider, SSO integration, role engine in the
SDK or cloud dependencies. A future hosted service needs a separate
proposal, named service and incident owners, isolation and retention
design, deployment package and independent security review before launch.
Do not expose the CLI, a Recorder object or a filesystem as a shared API.

## Responsibilities

| Owner | Minimum access and duties |
| --- | --- |
| Host identity team | Authenticate each request, validate the session, map it to a stable principal and active tenant, refresh membership and revoke access. |
| Host operator | Admit or drain its tenant's workers and check registration. No evidence read, key export or role administration by default. |
| Tenant recorder service | Use its own active signing scope, fresh workspace and evidence directory. No other tenant's mounts or credentials. |
| Evidence reader | Verify an authorized session with its log, receipt, expected session ID and independently trusted public key. No HMAC secret or private key. |
| Key and recovery custodians | Provision, rotate and recover under separate approvals. An HMAC secret also permits signing. |
| Host security team | Protect access records, enforce tenant-specific retention, investigate denials and arrange independent review. |
| Agentboxx maintainers | Maintain the local evidence formats, key provider interfaces and verification behavior. |

## Request and evidence flow

1. Authenticate through the host. Validate issuer, audience, expiry and
   session status as appropriate to the chosen identity provider. Resolve
   current grants server-side on every request. A supplied tenant, role,
   path, key ID or session ID cannot establish authority.
2. Deny unknown operations, missing grants and tenant mismatches before
   consulting the evidence catalog. Use the same external denial for
   absent and inaccessible records. Apply the same policy to listing,
   export, restore, background jobs, caches and direct storage access.
3. Look up the object by **trusted tenant and opaque object ID** together.
   The host registry binds the expected session ID, immutable evidence
   location and approved key scope and version. Never concatenate request
   data into paths or use an embedded receipt key to select trust.
4. Persist an access decision before any protected operation. Fail closed
   if authentication, policy, registry or audit storage is unavailable.
   Give the reader service a tenant-specific public verification provider.
   Check the problem list and expected session identity. Check terminal
   status separately before accepting a run as complete.
5. Record the outcome before returning data. Route events using the
   authenticated tenant, including denied requests for a different tenant.
   Route unknown sessions to a separate security stream. Use UTC time,
   a host-generated correlation ID, opaque principal and resource IDs,
   normalized action, decision and outcome. Never log credentials, request
   bodies, raw paths, key material or arbitrary caller-controlled labels.
   Restrict reads, protect against alteration and alert on missing outcomes.
   These records are separate from signed run evidence. A denial before
   admission creates no recorder session. Preserve signed stops and failures
   for sessions already started.

Use distinct secrets, trust stores and service identities for each tenant.
Enforce separation with storage ACLs and isolated workers, including caches,
archives, backups and temporary files. A directory name alone cannot
isolate mutually untrusted workloads. Follow the [deployment guide](deployment.md)
and prefer [minimal capture](privacy.md) for sensitive data (PROD-008).

## Revocation and review

Invalidate the session and grants, cancel queued access and invalidate
cached decisions and download links. Recheck before longer operations
release data. Follow [key rotation](key-rotation.md) for compromised
keys (PROD-006). Replace providers and drain or isolate affected workers.
A running recorder may already hold signing keys. Revoking a grant cannot
recall those keys or distributed evidence. Preserve historical evidence
and distinguish untrusted keys from normally retired keys.

An independent reviewer should use the [PROD-002 review process](security-review.md)
with the exact **host and SDK revisions**. Check cross-tenant and role
denials, stale sessions, key revocation, storage ACLs, failed audit writes
and recovery under the deployed identities. Record the reviewer, scope,
results, exceptions and approval privately. Independent review is pending.
The historical 0.5.1 review scope does not cover this integration.

Further guidance from OWASP covers [authorization on every request](https://cheatsheetseries.owasp.org/cheatsheets/Authorization_Cheat_Sheet.html),
[tenant isolation](https://cheatsheetseries.owasp.org/cheatsheets/Multi_Tenant_Security_Cheat_Sheet.html)
and [safe logging](https://cheatsheetseries.owasp.org/cheatsheets/Logging_Cheat_Sheet.html).
