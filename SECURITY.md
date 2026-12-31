# Security Policy

Agentboxx is a tamper-evident flight recorder and security isolation harness for AI agents. Because containment and cryptographic auditability are our core missions, security reports are handled with high priority.

## Supported Versions

Security maintenance covers the current stable minor series of `agentboxx`
and the `main` branch. Check `agentbox --version` against the
[latest stable release](https://github.com/Agentboxx-dev/Agentboxx/releases/latest)
and the [compatibility matrix](docs/compatibility.md). A checkout can report
the same version as a published wheel. Record its commit separately.

| Installation | Maintenance window and upgrade action |
| --- | --- |
| Current stable major.minor | From the first stable release of this line until a different major.minor becomes current. Install the newest patch. Fixes ship in new releases, with no separate patch stream for each older build. |
| Earlier stable lines | Retire when the next stable minor or major line becomes current. Upgrade to the current line. There is no guaranteed overlap or extended backport window. |
| `main` | Receives development fixes. Deploy a reviewed release for a stable compatibility baseline. |
| Prereleases and snapshots | No separate patch stream. A release candidate alone does not retire the stable line. |

For the optional `agentboxx-fast` package, check the
[accelerator matrix](rust/agentbox-fast/README.md). Its release numbers
and qualified wheels are separate. An advisory identifies the affected
package and first fixed version for each. Report suspected issues even
on retired versions so maintainers can assess supported builds.

---

## Reporting a Vulnerability

Please **do not open a public issue or discussion** for security vulnerabilities.

Use [GitHub private reporting](https://github.com/Agentboxx-dev/Agentboxx/security/advisories/new)
when **Report a vulnerability** is available. Otherwise email the maintainer
privately at **prathmeshkokate775@gmail.com**. Start the subject with
`[Agentboxx security]` and keep sensitive details out of the subject.
Do not post a public issue, discussion, pull request or comment to escalate.

Include the affected distribution and version or commit, OS, runtime,
impact, any immediate risk and minimal steps using synthetic data.
Never send credentials, signing material, customer data or raw evidence.
Request a private transfer method first if sensitive details are necessary.

### Public response targets

Targets run from receipt of the private report. Time needed to reproduce,
test and coordinate with other projects can affect delivery.

| Milestone | Maintainer target |
| --- | --- |
| Initial acknowledgement | Within 48 hours |
| Triage and reproduction | Within 5 business days |
| Fix delivery and coordinated disclosure | 14–30 days depending on severity, sooner when urgent and safe |

For suspected active exploitation or immediate risk to containment, keys
or evidence, flag the urgency privately and activate your incident process
immediately. If acknowledgement is overdue, follow up privately with the
original timestamp and reference. Use the email above if GitHub is unavailable.
Maintainers should communicate delays, available mitigations and the next
update through the private thread.

These are public maintenance goals. They create no contractual service
level, 24/7 coverage, guaranteed resolution time, long-term support or
dedicated incident response. Enterprise operators should use their own
escalation plan and any separately agreed written support terms.

Follow [published advisories](https://github.com/Agentboxx-dev/Agentboxx/security/advisories)
and [release notes](https://github.com/Agentboxx-dev/Agentboxx/releases)
for affected versions, mitigations, fixes and retirements. See the
[maintenance procedure](docs/releases/security-maintenance.md) for patch
decisions, communication and upgrade checks.

---

## Scope & Trust Boundaries

Use the [threat model](docs/threat-model.md) to identify what the host,
workload and verifier must each protect. The [independent review brief](docs/security-review.md)
lists the release artifacts, review questions and conditions for sign-off.
Send sensitive findings through the private channels above.

### In-Scope Vulnerabilities
- **Sandbox escapes:** Any technique allowing code inside the Docker sandbox to break out, write outside `/workspace`, or affect host files/processes.
- **Audit tampering:** Forging, altering, truncating, or reordering records without invalidating `agentbox verify` or the Ed25519 run receipt.
- **Secret leakage:** Key material (`~/.agentbox/key`, Ed25519 private keys) or unredacted secrets leaking into logs despite configured redaction patterns.
- **File assertion escapes:** Bypassing `_safe_resolve()` / `_safe_read()` using symlinks, hardlinks, FIFOs, device nodes, or path traversal to read host files or cause DoS/OOM.
- **Contract assertion bypasses:** Executing host code from an untrusted workspace via `assert_command` without the explicit `allow_unsafe_host_exec=True` safeguard.
- **Egress proxy bypasses:** Escaping the network proxy to reach non-allowlisted hosts or ports when an `EgressPolicy` is active.

### Out-of-Scope
- **Local Backend execution:** The local backend executes directly on the host with the caller's privileges and has **no isolation boundary**. It is explicitly dev-only and unsupported for untrusted workloads.
- **Host compromise:** Flaws that require prior root/administrator access or physical access to the host machine.
- **Third-party software vulnerabilities:** Zero-days in Docker Engine, containerd, the Linux kernel, or Python runtime (report these upstream).
- **Heuristic secret redaction limits:** RegEx redaction cannot detect completely arbitrary unstructured secrets. Report missed standard token formats privately using synthetic examples.

---

## Security Practices for Users

1. **Always use the Docker backend for untrusted agents:** Never use the local backend with untrusted models or unreviewed prompts.
2. **Protect your signing keys:** The HMAC secret key (`~/.agentbox/key`) and Ed25519 private key must remain readable only by your host user (`chmod 600`).
3. **Run inside a dedicated VM in production:** For multi-tenant or mission-critical environments, host the Docker daemon inside an ephemeral virtual machine.
