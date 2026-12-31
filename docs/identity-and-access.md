# Proposed hosted evidence verification service

## Decision requested for PROD-014

**Proposed for review. No service is approved or running.** Decide whether
Agentboxx should operate a read-only service for teams that need to check
execution evidence across workers without distributing credentials. Start
with two operations on a single opaque evidence ID. Operators check
registration and evidence readers request a verification verdict. Neither
operation returns raw logs, receipts, paths, user claims or key material.
Possession of a receipt gives no permission to read a run.

Today, Agentboxx is a local SDK and CLI. The embedding application still
owns authentication and authorization. The proposed service would be a
separate deployment and package with its own dependencies, operator,
security review and release decision. Merging this proposal does not
authorize hosting or change the current SDK support boundary.

**Non-goals** include a password store, an SDK role engine, a public
upload or export API, workload execution, access to private signing keys,
recovery, tenant administration and billing. Never expose the CLI, a
Recorder object or a filesystem as a shared API.

## Architecture and trust boundaries

| Component | Input and authority | Output |
| --- | --- | --- |
| Enterprise identity provider | Authenticate users. Issue service-specific access tokens. | Authenticated identity and active session status. |
| API and policy service | Accept a token over TLS. Resolve current principal, tenant membership and action from trusted configuration. | Denial or an authorized operation on one tenant and object. |
| Tenant catalog | Receive registration metadata from the trusted deployment through a separately controlled provisioning process. | Expected session, immutable artifact version, public key reference and evidence location. |
| Tenant verifier | Read only that tenant's log, receipt and independent public trust registry. Invoke `verify_session` using the expected identity. | Verification verdict only. It cannot sign, restore, publish or change grants. |
| Access audit service | Accept append-only events from the policy service. Partition reads by tenant. | Durable acknowledgement, protected investigation trail and alerts. |

Keep the evidence writer in the customer's trusted environment. Before a
pilot, agree on the trust channel for registrations, storage region,
retention, incident reporting and deletion obligations. Grant each verifier
a separate service identity with read access to immutable objects in one
tenant only. Enforce tenant scope in the data store as well as the API.
Keep tenant data out of shared caches and telemetry. Block direct client
access to the catalog, verifier, signing infrastructure and audit sink.

For interactive clients use the enterprise provider's authorization code
flow with [PKCE](https://www.rfc-editor.org/rfc/rfc9700.html#section-2.1.1).
The API accepts access tokens for its own audience. Use a maintained
identity integration and a configured issuer, with authenticated
[token introspection](https://www.rfc-editor.org/rfc/rfc7662.html#section-2.2)
to check active status. Require the expected issuer, audience, expiry,
subject and scope. Never use an ID token as an API credential. Map issuer
and subject together to an internal principal. Use current server-side
membership and grants for the chosen tenant. Deny on stale or missing
policy, revoked sessions and identity service outages.

## Responsibilities

| Owner | Minimum access and duties |
| --- | --- |
| Host identity team | Authenticate each request, validate the session, map it to a stable principal and active tenant, refresh membership and revoke access. |
| Tenant operator | Check registration only. No evidence read, key export or role administration. |
| Tenant recorder service | Use its own active signing scope, fresh workspace and evidence directory. No other tenant's mounts or credentials. |
| Evidence reader | Request verification of an authorized session. The verifier uses public trust only. A reader receives a verdict and cannot inspect registration separately. |
| Key and recovery custodians | Provision, rotate and recover under separate approvals. An HMAC secret also permits signing. |
| Host security team | Protect access records, enforce tenant-specific retention, investigate denials and arrange independent review. |
| Agentboxx maintainers | Maintain the local evidence formats, key provider interfaces and verification behavior. |

The proposed service owner would own availability, isolation, rollout,
on-call response and rollback. The enterprise administrator would own
membership and grant lifecycle. Both appointments and a named incident
lead are required before any pilot. No role inherits another implicitly.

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

For a suspected tenant boundary failure, stop admission, revoke affected
service identities, isolate the tenant and preserve restricted audit
evidence. Resume only after an independent retest. The rollback path is
to disable the hosted endpoint, remove its storage grants and keep local
recording and independent offline verification available.

An independent reviewer should use the [PROD-002 review process](security-review.md)
with the exact **host and SDK revisions**. Check cross-tenant and role
denials, stale sessions, key revocation, storage ACLs, failed audit writes
and recovery under the deployed identities. Record the reviewer, scope,
results, exceptions and approval privately. Independent review is pending.
The historical 0.5.1 review scope does not cover this integration.

## Approval gates

1. Before building a network service, record a product decision, named
   owners, target customers, operating costs and a reviewed threat model.
   If declined, keep identity and access entirely in the embedding host.
2. Before a pilot, run the denial and revocation cases below against a
   real identity provider, separate tenant accounts, durable audit storage
   and immutable artifacts in a disposable environment. Require zero
   unauthorized reads and zero released results on denial or audit failure.
   Confirm the next request fails after revocation. Check audit routing,
   in-flight revocation and rollback under identity and storage outages.
3. Before production, require written independent review, remediation
   evidence and explicit security and service owner sign-off. No reviewer
   approval, production isolation or compliance claim is implied by CI.

## Reproduce the policy checks offline

Use an isolated development environment with the checkout installed
according to [CONTRIBUTING.md](../CONTRIBUTING.md). From the repository root run

```sh
python -m pytest -q tests/test_host_access.py tests/test_key_rotation.py tests/test_privacy.py
```

The [example](../examples/host_access.py) models the decision after
authentication. Its [tests](../tests/test_host_access.py) use synthetic
session handles and grants, a disposable catalog, two sets of throwaway
keys, actual signed minimal logs and an in-memory event sink. The module
is outside the SDK. It has no server, durable storage or identity library.
The same principal is a reader in one tenant and an operator in another.
Both tenants use the same object ID.

| Case | Required observation |
| --- | --- |
| Reader verifies its own evidence | A correlated allow record and verified outcome. No payload leaves the verifier. |
| Operator checks its own registration | A registration result only. |
| Foreign tenant, wrong role, unknown session or action | Deny before catalog lookup. No target details in the audit event. |
| Wrong scope, version, public key, receipt or session ID | No successful verdict and no fallback to default trust. |
| Grant or session removed during verification | Withhold the result and deny the next request. |
| Audit failure before verification or at response time | Withhold the result. No evidence read if the initial write fails. |

The example trusts the host's input types and protected maps. Production
needs schema validation, authenticated sessions, consistent policy reads,
atomic access checks at the storage boundary, protected event delivery
and testing for concurrent changes. Do not use the example as middleware.

Further guidance from OWASP covers [authorization on every request](https://cheatsheetseries.owasp.org/cheatsheets/Authorization_Cheat_Sheet.html),
[tenant isolation](https://cheatsheetseries.owasp.org/cheatsheets/Multi_Tenant_Security_Cheat_Sheet.html)
and [safe logging](https://cheatsheetseries.owasp.org/cheatsheets/Logging_Cheat_Sheet.html).
