# Independent review brief for Agentboxx 0.5.1

**Independent assessment is pending.** This brief defines the proposed
scope for [PROD-002](https://github.com/Agentboxx-dev/Agentboxx/issues/151).
The [release decision](releases/v0.5.1-signoff.md) deferred independent
review. Merging this document does not change that decision.

## Freeze the review inputs

Use the following separate source revisions. Record the exact build,
operating system, runtime configuration and optional dependencies for each
result. A review of today's default branch cannot establish what shipped.

| Target | Source commit | Distribution |
|---|---|---|
| Python package, CLI, adapters and companion source tools | [`8e677df08367dbf93ff92d1c3f02e679a933b480`](https://github.com/Agentboxx-dev/Agentboxx/tree/8e677df08367dbf93ff92d1c3f02e679a933b480) (v0.5.1) | [Base wheel and source archive](https://pypi.org/project/agentboxx/0.5.1/#files) |
| Optional native extension | [`15529d1293ec28a04fac244339499f32a737cf51`](https://github.com/Agentboxx-dev/Agentboxx/tree/15529d1293ec28a04fac244339499f32a737cf51) ([release run](https://github.com/Agentboxx-dev/Agentboxx/actions/runs/52338138104)) | [Three x86-64 wheels](https://pypi.org/project/agentboxx-fast/0.1.1/#files) |

Download all five files into an empty directory and place a trusted copy of
[the checksum manifest](releases/prod-002.sha256) alongside them. From that
directory on Linux, run the following command before installing anything.

```bash
sha256sum --check --strict prod-002.sha256
```

Require five matches. Independently validate the PyPI publishing provenance
against the repository, source revisions and expected publishing workflows
(`publish.yml` for base and `publish-fast.yml` for native). Matching a local
checksum list establishes file identity relative to that list only. Record
source-built companion binaries separately. The [current release procedures](releases/publishing.md)
postdate these builds.

## Agree on scope before testing

The release owner and a reviewer independent of the implementation should
record the reviewer's role, independence, authorized test environment, dates,
scope exclusions and private reporting channel. Use disposable infrastructure,
synthetic data and test-only keys. Keep customer data, live credentials and
production systems out of the exercise.

Review the [threat model](threat-model.md) against the pinned sources and
the intended deployment. The following repository tests are starting points
for reproducing behavior. The reviewer decides which additional evidence
is needed. Record skipped and unavailable environments separately.

| Review question | Starting evidence in the source checkout |
|---|---|
| Which requests can the host refuse before dispatch, including late requests and approvals? | `tests/test_contract_admission.py`, `tests/test_approval.py`, `tests/test_recorder_lifecycle.py` |
| Can consumers distinguish reported framework events from work mediated by the host? | `tests/test_langchain_integration.py`, `tests/test_openai_agents.py`, `tests/test_tool_call.py` |
| Which execution, filesystem and network controls were active on each host? | `tests/test_docker_backend.py`, `tests/test_gvisor_sandbox.py`, `tests/test_linux_backend.py`, `tests/test_egress_proxy.py` plus runtime evidence |
| How are secrets and evaluation inputs separated from workloads? | `tests/test_contract_safety.py`, `tests/test_assert_command_safety.py`, `tests/test_redact.py`, `tests/test_cli_verification_keys.py` |
| Can consumers distinguish completion, interruption, missing evidence and failed finalization? | `tests/test_manifest.py`, `tests/test_recovery.py`, `tests/test_recorder_finalization.py`, `tests/test_bundle.py` and the [verifier matrix](verification.md) |
| Does the native extension preserve observed results? | Compare the Python fallback with `tests/test_fast_parity.py` under `AGENTBOXX_REQUIRE_FAST=1` for each claimed native target. |

For isolation claims, record the observed runtime on real infrastructure.
Mocked launch tests alone cannot qualify Docker, gVisor or the experimental
Linux helper. State explicitly whether the standalone runner, helper and
individual verifiers were exercised or reviewed only as source.

## Record decisions privately

Keep a controlled record for each scope item with these fields.

| Field | Required evidence |
|---|---|
| Scope and identity | Reviewer, independence declaration, dates, release identifiers, artifact digests and tested configurations |
| Result | Expected control, observed outcome, evidence reference, exclusions and residual risk |
| Remediation | Private finding reference, severity, owner, fix revision and affected distributions |
| Independent retest | Reviewer, date, corrected artifact or revision, test evidence and disposition |
| Sign-off | Reviewer's signed scope and conclusion, release owner's decision and approved public wording |

Use the [private security reporting process](../SECURITY.md#reporting-a-vulnerability)
for findings. Restrict access to raw logs, reproduction details and private
reports. Retain the original review record when a corrected revision is
tested so readers can distinguish the two.

## Close the tracking issue only when

- [ ] An independent reviewer has signed off on the scope, exact revisions,
      tested environments, exclusions and conclusion.
- [ ] Every critical and high finding has a verified fix and successful
      independent retest. If none were identified, the reviewer recorded that
      conclusion explicitly. Other residual risks have owners and dispositions.
- [ ] The reviewer and release owner have approved a public summary containing
      only the scope, dates, versions, limitations and disclosure-safe outcome.
      Link that summary from the tracking issue and keep the private report private.
