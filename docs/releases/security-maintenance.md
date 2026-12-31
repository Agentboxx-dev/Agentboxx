# Security maintenance and release communication

[SECURITY.md](../../SECURITY.md) defines the support window, private
channels and public response targets. Use this procedure to apply them.
Record actual owners, reports, evidence and decisions in restricted
storage. Keep customer names, contact details, reproducers and unredacted
logs out of public issues, commits, CI output and release notes.

## Decide what to upgrade

| Change | Maintainer action | Operator action |
| --- | --- | --- |
| Security patch in the current line | Identify the affected range, first fixed release, any urgent behavior change and remaining risk. | Apply the mitigation immediately where relevant. Stage and roll out the fixed patch promptly. |
| Stable minor or major transition | Announce the successor, migration path and exact retirement event. Update the [compatibility matrix](../compatibility.md) and changelog with the release. | Test the successor in advance where possible. Move to the current stable line for continued security fixes. |
| Prerelease or change on main | Identify the tested revision and outstanding release work. Keep the stable line unchanged. | Keep tracking stable releases. A merged change alone does not fix an installed package. |
| Optional component or integration | State the package, platform and versions involved. Check its own [release evidence](supply-chain.md). | Inventory enabled extras and runtime dependencies separately. Disable the affected feature if necessary. |

Announce a planned transition in advance when possible. State the actual
cutover in the stable release notice. An interface deprecation follows
the [compatibility notice period](../compatibility.md#deprecation-and-exceptions).
That period does not extend maintenance for a retired line. Document
any immediate safety exception, safer alternative and migration steps.

Organizations needing guaranteed response, an extended patch branch,
an on-call contact or other service levels must establish those terms
separately. A public report, contribution or installation creates no
support contract. Operators own their deployment inventory, internal
deadlines, incident response, rollback decisions and customer notices.

## Handle a private report

1. **Intake maintainer.** Check that the private reporting form is
   available and the fallback mailbox is monitored before advertising a
   channel. Restrict access to the case. Record receipt time in UTC, an
   opaque case ID and an owner. Acknowledge privately. Request a minimal
   synthetic reproduction and agree on a safe contact method.
2. **Security maintainer.** Determine affected released artifacts and
   configurations, the status of main and any relevant upstream dependency.
   Reproduce in a disposable environment. Record uncertainty, impact,
   immediate mitigations, a fix owner and the next private update.
3. **Escalate immediately** for active exploitation, suspected signing
   key exposure, broken isolation, unreliable verification or risk of
   evidence loss. Notify the release and incident owners privately.
   Pause affected releases. Advise operators to stop affected admission,
   preserve original evidence and follow [incident operations](../operations.md)
   and [key rotation](../key-rotation.md) as appropriate. Do not wait for
   the routine response window. If an owner is unavailable or a target
   will slip, escalate to another authorized maintainer where available,
   document a handoff and send a revised update time privately.
4. **Fix owner and reviewer.** Work in a restricted environment until
   disclosure is coordinated. Verify a regression before and after the fix.
   Review relevant keys, signed evidence, isolation, privacy and optional
   paths. Record residual risk and the decision to release or hold. Follow
   the [independent review process](../security-review.md) where applicable.

## Coordinate the patch and advisory

Agree with the reporter and affected upstreams on timing and attribution.
Before a public commit, tag or CI run reveals the problem, agree on the
public wording and a safe publication sequence. If exposure is urgent,
publish a reviewed mitigation notice when necessary. State what remains
unfixed and when to expect an update. Never imply a patch is available
while only a workaround exists.

1. **Prepare.** Record the affected and fixed versions per distribution,
   test the mitigation and review the private release decision. Prepare
   a sanitized changelog entry, advisory and operator instructions.
2. **Validate.** Follow the [protected release procedure](publishing.md).
   Require green checks on the exact approved revision. Exercise clean
   installation, upgrades, historical evidence and a new signed session.
   Hold on a failed gate, stale revision, unknown artifact or missing
   approval. Urgency does not bypass a release control.
3. **Verify availability.** After an authorized upload, check the complete
   file list, digests, attestations and clean index installation. On
   incomplete publication, stop and reconcile the public state. Follow
   [release recovery](publishing.md#verification-and-recovery). Keep
   mitigations active and correct any premature availability claim.
4. **Notify.** Publish the coordinated GitHub security advisory, link it
   from the GitHub release and changelog, and reply privately to the
   reporter. Include the affected range, fixed package and version,
   user impact, workaround, urgency, upgrade and verification steps,
   limitations and contact route. Use the same channels for corrections.
5. **Roll out and close.** Operators follow the
   [upgrade and rollback runbook](../operations.md#upgrade-and-rollback).
   If the prior build is unsafe, keep admission closed and pursue a
   forward fix. Retain the private timeline, patch review, artifact
   identities, test results, notices and any outstanding follow-ups.

Run the [synthetic advisory and patch exercise](security-drill.md) when
changing this process. A rehearsal does not authorize publication.
