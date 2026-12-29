# Agentboxx threat model

This model covers the Python Recorder in Agentboxx 0.5.1, the optional
0.1.1 accelerator and the companion tools at the [review revisions](security-review.md).
It describes deployment assumptions and limits. Independent assessment is pending.

## Decide what the recorder can enforce

Consider a coding agent that asks to run tests on a repository supplied by a
customer. Treat the request, repository, test scripts and resulting output as
untrusted. A trusted application owns the Recorder and chooses the workspace,
policy, contract, backend and signing identity before accepting the request.

1. **Before execution**, route commands through [Recorder.run](../src/agentbox/recorder.py).
   The host checks session state, configured budgets, policy and approvals.
   Treat a refusal as terminal for that request. Never retry through a local shell.
2. **During execution**, the selected backend determines what the command can
   reach. A command approval is a decision about a request, not a guarantee
   about every operation performed by that command.
3. **After execution**, treat captured output, workspace contents and tool
   results as untrusted data. The Recorder records observations and signs the
   event stream. Preserve completion status, errors and any evidence of truncation.
4. **At verification**, identify the expected run, trusted key and required
   completion state independently of the files being inspected. Verify those
   files before using a verdict to promote a build.

There is a second path. Framework callbacks, `record_step` and `record_tool_call`
can describe work already performed elsewhere. The application must enforce
authorization and isolation at the actual execution point. Recording a tool
result cannot retroactively prevent its side effects. Code running inside the
trusted host process shares that process's privileges.

## Assets and boundaries

| Boundary | What could go wrong | Control and responsibility |
|---|---|---|
| Model or tool → application | Untrusted instructions influence execution or approval | Keep policy, budgets and approval authority on the trusted host. Treat loop hints as advisory. See [policy](policy.md). |
| Application → workload | A command can read sensitive files or affect neighboring jobs | Give each run a disposable workspace. Keep host credentials, signing material, evidence storage and runtime administration outside it. Select a suitable backend below. |
| Workload → evaluator | Agent-controlled files can influence a verdict | Keep expected values and evaluation inputs under operator control. Run command assertions involving untrusted files in an isolated evaluator. Keep unsafe host execution disabled. See [contracts](../src/agentbox/contract.py). |
| Workload → network | Data leaves the execution boundary | Prefer offline operation. When enabling access, constrain network routes independently and limit approved destinations. Check actual runtime configuration. |
| Output → evidence storage | Sensitive or excessive data persists in logs and reports | Minimize inputs, redact before signing and bound capture. Operators control storage access, retention, encryption and capacity. Pattern matching cannot recognize every secret. |
| Host → verifier | An incomplete, substituted or unrelated run is accepted | Verify the expected session, completion state and authenticated evidence with independently trusted material. Secure the verifier and its inputs separately. |
| Package source → trusted host | An unexpected component runs with host permissions | Check package identity and provenance before installation. Pin trusted binaries and images. The optional native module runs inside the host process. |

## Choose an execution boundary

| Execution path | Deployment decision |
|---|---|
| Local Python executor or [standalone Rust runner](../rust/agentbox-run/README.md) | Trusted commands only. Both use host permissions. A timeout, output limit or proxy setting does not provide isolation. |
| DockerSandbox | Requires a trusted Docker daemon, host kernel and image. Review actual mounts, user, network and resource settings. Use a dedicated ephemeral VM for sensitive multi-tenant deployments as described in [SECURITY.md](../SECURITY.md). |
| GVisorSandbox | Requires Docker configured with the expected runtime. If inspection is mandatory, reject unknown or unexpected runtime evidence before dispatch. Keep fallback disabled. The deprecated MicroVMSandbox name uses the same container path. |
| LocalLinuxSandbox | Experimental. Requires the trusted Rust helper and supported Linux controls. Setup failure must prevent execution. The host kernel is shared and operators must bound workspace disk usage separately. |

For a required VM boundary, provision and verify the VM independently. See
[sandbox prerequisites and limitations](sandboxing.md). A passing test for
one backend provides no evidence for an untested backend.

### Network and data handling

Docker defaults to offline execution. Enabling an egress policy can change
the network configuration. [Proxy decisions](network-egress.md) describe
traffic handled by the proxy. Operators who require exclusive proxy routing
must verify that the deployment enforces it. An allowed connection does not
prove delivery or establish what data crossed it. If using [TLS inspection](tls-inspection.md),
protect the CA key and limit access to plaintext. Model-provider requests
made by the host application have their own data handling requirements.

### Evidence and key custody

- **HMAC.** Anyone holding the shared secret can authenticate records.
  Restrict it to trusted parties. A chain-only consistency check cannot
  establish the producer's identity.
- **Ed25519.** For third-party verification, require a receipt and a public
  key obtained through a trusted channel. A public key shipped alongside
  evidence alone cannot establish who produced it. Use an independently
  obtained verifier rather than executing code from an untrusted bundle.
- **Completion.** Check the [manifest and terminal status](log-format.md)
  separately from the [verification result](verification.md). An authentic
  interruption is still an interruption. Preserve original files on failed
  finalization. Do not count missing evidence as a successful run.
- **Residual risk.** Signatures provide no confidentiality, trusted wall
  clock or guarantee of complete observation. A compromised host or signing
  identity is outside the trust assumption. Preserve independent copies
  and follow the operator's incident response procedures if trust is lost.

Revisit this model when execution paths, key custody, evidence consumers,
network routes or deployment isolation change. Report sensitive findings
through the [private reporting process](../SECURITY.md#reporting-a-vulnerability).
