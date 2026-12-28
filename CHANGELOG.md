# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.5.1] - 2026-12-28

### Fixed

- Closing a recorder stops new work. Late direct calls raise `RecorderClosedError`,
  and the LangChain and OpenAI Agents adapters ignore late callbacks.
  `run_agent` returns the recorder's stop reason after automatic closure.
- `Recorder.run` checks step, duration and deadline limits before launching a
  command, including after an approval wait. A refusal records a signed
  `contract.verdict` and `session.end` without adding a step for the command.
- A failure while sealing a log still triggers sandbox cleanup. A second
  `close()` reports the failed stages without repeating writes or cleanup.
  See [finalization failures](docs/log-format.md#if-finalization-fails).
- `Recorder(approver=...)` now accepts [direct approval callbacks](docs/policy.md#direct-recorder-callbacks)
  taking one request. Invalid decisions and callback errors deny execution.
  Existing handlers and two-argument policy callbacks retain their behavior.
- Complete stdout and stderr now preserve UTF-8 characters that span the
  capture buffers. Truncated output retains its omission marker. Existing
  signed logs and their hashes remain unchanged.
- Reports distinguish open, ended and interrupted sessions. Recovered logs
  show the recovery reason and time while execution end time and duration
  remain unknown. JSON reports add [session status and recovery time](docs/log-format.md#session-status-in-reports).
- The [manifest schema](docs/manifest.schema.json) now accepts the existing
  `"interrupted"` status from session recovery. Refresh cached schemas.
  Ordinary manifests still omit the field. Signed evidence is unchanged.
- CLI verification, replay and recovery now read an existing HMAC key and
  return input error 3 when it is unavailable or malformed. `agentbox list`
  shows `UNAVAILABLE` for unverified sessions in that case. See the
  [verification exit codes](docs/log-format.md#verification).
- Closed recorders no longer accumulate in process signal handlers. Overlapping
  sessions share handlers and preserve application replacements. Open sessions
  retain their normal [exit cleanup](docs/log-format.md#process-shutdown-and-signals).
- `agentbox list` uses the signed step total for completed sessions, including
  recorded tool calls.

### Packaging and documentation

- The optional `fast` extra now requires `agentboxx-fast>=0.1.1`. The extension
  targets the CPython 3.10 stable ABI and builds on standard CPython 3.14.
  See [local build and wheel checks](rust/agentbox-fast/README.md) if your
  package index lacks a compatible wheel. The base dependencies are unchanged.
- The source distribution includes the files needed to run its tests.
  [Windows test instructions](CONTRIBUTING.md#contract-symlink-tests-on-windows)
  explain how to distinguish missing link privileges from assertion failures.
- The [quick start](README.md#quick-start) generates keys before recording
  and verifies the resulting log and bundle. The [CLI reference](docs/cli.md)
  documents commands, verification exit codes and recovery.

### Deprecated

- Deprecated `MicroVMSandbox`, which uses the same Docker launch path as `GVisorSandbox`.
  New logs distinguish requested and inspected runtimes and identify fallback.
  Update filters using the [runtime evidence fields](docs/log-format.md#container-runtime-evidence).
  Historical signed logs remain unchanged.

## [0.5.0] - 2026-12-24

### Added

- **Optional Rust acceleration** ([#123](https://github.com/Agentboxx-dev/Agentboxx/pull/123))
  - Native acceleration for workspace hashing and secret redaction.
  - Python implementations remain available without Rust installation.

- **Standalone Rust CLI** ([#124](https://github.com/Agentboxx-dev/Agentboxx/pull/124))
  - Record executable commands through `agentbox-run` without a Python runtime.
  - Bounded stdout and stderr capture, process-group timeouts, redaction and workspace hashing.
  - Hash-chained NDJSON logs, HMAC manifests and optional Ed25519 receipts.
  - Optional asynchronous HTTP/CONNECT egress allow-list proxy.
  - Static Linux builds for x86_64 and ARM64.

- **Experimental daemonless Linux sandbox** ([#125](https://github.com/Agentboxx-dev/Agentboxx/pull/125))
  - Optional `LocalLinuxSandbox` backend.
  - User, mount, PID and network namespaces.
  - Landlock filesystem restrictions, seccomp filtering and resource limits.
  - Structured failure reporting and timeout cleanup.
  - Existing local and Docker execution options remain available.

- **OpenAI Agents SDK integration** ([#128](https://github.com/Agentboxx-dev/Agentboxx/pull/128))
  - Optional tracing processor for recording agent activity.
  - Support for traces, agent spans, tool calls, handoffs and MCP activity.
  - Install through `pip install "agentboxx[openai-agents]"`.
  - The OpenAI Agents SDK remains an optional dependency.

### Testing

- Added dedicated Linux sandbox isolation validation in CI ([#127](https://github.com/Agentboxx-dev/Agentboxx/pull/127)).
- Added cross-language verification checks for Rust runner evidence.
- Added offline integration tests for OpenAI Agents SDK recording.

### Documentation

- Updated the system architecture diagram.
- Documented Python and standalone Rust execution paths.
- Clarified sandbox trust boundaries and independent verification.

### Security and compatibility

- Standard Python installation does not require a Rust toolchain.
- The standalone Rust runner executes commands locally and does not provide sandbox isolation.
- The optional egress proxy cannot prevent direct connections that bypass it.
- The experimental Linux sandbox requires supported kernel capabilities and has not undergone an independent security audit.

## [0.4.2] - 2026-12-09

### Correction
- Earlier changelog and documentation entries for `0.4.0` and `0.4.1` overstated the loop detector work from [#65](https://github.com/Agentboxx-dev/Agentboxx/issues/65), [#105](https://github.com/Agentboxx-dev/Agentboxx/pull/105), [#107](https://github.com/Agentboxx-dev/Agentboxx/pull/107), and [#109](https://github.com/Agentboxx-dev/Agentboxx/pull/109). No real SWE-bench or GAIA data was downloaded or run, no calibration or window-size sweep took place, and `main` never contained any GAIA sequence. `examples/benchmark_detector.py` only tests 5 hand-written synthetic sequences (2 normal, 3 stuck), which also pass under the pre-existing default `LoopConfig()`. The `[0.4.0]` entries below have been corrected to reflect what was actually built, and `README.md`, `docs/detection.md`, `docs/architecture.svg`, and code docstrings have been updated accordingly.

### Fixed
- **Ed25519 Missing-Key Warning & `require_receipt`** (`recorder.py`, [#75](https://github.com/Agentboxx-dev/Agentboxx/issues/75), [#113](https://github.com/Agentboxx-dev/Agentboxx/pull/113)): warn on `Recorder.close()` when no Ed25519 key is configured, record receipt skip metadata in signed `session.end` events, and add `require_receipt=True` to fail closed.

### Documentation
- **Benchmark Claims & GitHub Action Refs** ([#114](https://github.com/Agentboxx-dev/Agentboxx/pull/114)): replaced overstated SWE-bench/GAIA/rate claims with synthetic scenario descriptions across docs and `examples/benchmark_detector.py`; updated GitHub Action examples from missing `@v1` to `@main` and fixed `docs/github-action.md` formatting.

## [0.4.1] - 2026-11-26

### Fixed
- **Custom Secret Redaction in `Recorder.run()`**: Apply `redact_patterns` consistently across live `command`, `stdout`, and `stderr` outputs for both local and sandbox backends (`_redact_observation()`), recomputing `sha256`, `command_fingerprint`, and `error_signature` on redacted content and syncing `obs["redactions"]`.

## [0.4.0] - 2026-11-26

### Added
- **gVisor container sandboxing** (`gvisor_backend.py`, [#103](https://github.com/Agentboxx-dev/Agentboxx/issues/103)):
  - Added `GVisorSandbox` (`runsc` user-space kernel isolation), `MicroVMSandbox`, `gvisor_available()`, and `GVisorNotAvailable`.
  - Configurable `require_gvisor=True` strict mode and `fallback_to_docker=True` dev fallback with warnings.
  - Recorded the sandbox description in signed `session.start` events. The historical `microvm` label did not establish VM isolation.
- **Pre-execution SecurityPolicy Engine** (`policy.py`, [#95](https://github.com/Agentboxx-dev/Agentboxx/issues/95)): allow/deny/ask command policy evaluation before execution.
- **Human-in-the-Loop (HITL) Approvals** (`approval.py`, [#96](https://github.com/Agentboxx-dev/Agentboxx/issues/96)):
  - Interactive terminal (`InteractiveApprover`) and programmatic (`CallbackApprover`) confirmation workflows with signed `approval.requested` / `approval.decision` audit records.
  - Configurable `on_unattended="deny" | "fail"` fallback for CI/CD runs.
- **Crash-Safe Session Finalization & Recovery** (`agentbox recover` CLI, [#94](https://github.com/Agentboxx-dev/Agentboxx/issues/94)).
- **Custom Secret Redaction Patterns & `redact-test` CLI** (`redact.py`, [#93](https://github.com/Agentboxx-dev/Agentboxx/issues/93)).
- **LoopConfig Preset Profiles & Synthetic Scenario Check** (`loop_detector.py`, `examples/benchmark_detector.py`, [#65](https://github.com/Agentboxx-dev/Agentboxx/issues/65), [#105](https://github.com/Agentboxx-dev/Agentboxx/pull/105)) *(Corrected in 0.4.2: previously mislabeled as calibrated SWE-bench / GAIA benchmarks with 0.0% FPR and 100% recall)*:
  - Added uncalibrated `LoopConfig.coding_agent()`, `conservative()`, `aggressive()`, and `default()` preset profiles plus a 5-scenario hand-written regression test script (`examples/benchmark_detector.py`).
- **Semantic Drift & Circular Reasoning Detector** (`semantic_detector.py`, [#30](https://github.com/Agentboxx-dev/Agentboxx/issues/30)): `semantic_loop` and `goal_drift` signals with optional `embeddings` extra (`fastembed>=0.2.0`).
- **Root Exports & Updated Architecture**: Exported `DockerSandbox`, `docker_available`, `GVisorSandbox`, and `MicroVMSandbox` in `agentbox` ([#102](https://github.com/Agentboxx-dev/Agentboxx/issues/102)); updated `README.md` and `docs/architecture.svg` ([#109](https://github.com/Agentboxx-dev/Agentboxx/pull/109)) *(Corrected in 0.4.2: removed unsupported benchmark and rate claims from diagram and README)*.


- Comprehensive detection guide in `docs/detection.md` and FAQ in README
- Pre-execution `SecurityPolicy` for `Recorder.run`: command prefix and regex rules (`ALLOW`/`DENY`/`REQUIRE_APPROVAL`), path blocklist and environment protection; `Recorder(policy=SecurityPolicy.default_strict())` ([#95](https://github.com/Agentboxx-dev/Agentboxx/issues/95))
- Signed `policy.blocked` and `policy.approved` events; a blocked command is not executed and returns a simulated error observation (exit code 126)

## [0.3.1] - 2026-11-01

### Changed
- Release version bump to 0.3.1 and dependency policy alignment
- SECURITY.md vulnerability reporting policy, refreshed architecture diagram, and documented threat model ([#57](https://github.com/Agentboxx-dev/Agentboxx/issues/57))

## [0.3.0] - 2026-10-01

### Added
- First-class MCP and function tool-call recording with payload capping (`tool.call` events, `record_tool_call` API) ([#50](https://github.com/Agentboxx-dev/Agentboxx/issues/50))
- Self-contained signed evidence bundles for offline auditing (`agentbox bundle`) ([#33](https://github.com/Agentboxx-dev/Agentboxx/issues/33))
- Error-signature extractors for Rust, Java, and Ruby ([#11](https://github.com/Agentboxx-dev/Agentboxx/issues/11))
- Interactive terminal replay for agent sessions with autoplay and tamper verdict banners (`agentbox replay`) ([#29](https://github.com/Agentboxx-dev/Agentboxx/issues/29))
- Network egress filtering proxy with domain allowlisting and signed connection audit events ([#24](https://github.com/Agentboxx-dev/Agentboxx/issues/24))
- Safe file assertions in task contracts rejecting symlinks, FIFOs, and path traversal ([#55](https://github.com/Agentboxx-dev/Agentboxx/issues/55))
- Contract `assert_command` runs inside clean, ephemeral sandboxes ([#54](https://github.com/Agentboxx-dev/Agentboxx/issues/54))
- RFC 8032 Ed25519 test vectors and comprehensive negative verification test coverage ([#47](https://github.com/Agentboxx-dev/Agentboxx/issues/47))

## [0.2.1] - 2026-08-01

### Added
- Standalone Go log and Ed25519 receipt verifier (`verifiers/go`) ([#42](https://github.com/Agentboxx-dev/Agentboxx/issues/42))
- Live model execution support for Gemini 2.5/3.5 thinking tokens and platform hints ([#40](https://github.com/Agentboxx-dev/Agentboxx/issues/40))
- Public-key signing using Ed25519 so third parties can verify logs ([#23](https://github.com/Agentboxx-dev/Agentboxx/issues/23))
- Live Model Execution and Task Contracts quickstart guides

## [0.2.0] - 2026-06-01

### Added
- Hardened Docker sandbox backend with read-only rootfs, dropped capabilities, non-root user, and resource limits
- Task Contracts with step budgets, duration limits, deadlines, and file assertions
- Sandbox resource sampling (`sandbox.resource`) and container crash/OOM events (`sandbox.crash`)
- Interactive session replay UI prototype
- Secret redaction before signing for API keys, bearer tokens, private keys, and passwords

## [0.1.0] - 2026-04-01

### Added
- Initial release of Agentboxx
- Tamper-evident hash-chained event log with HMAC signatures (`signer.py`)
- ReAct-style agent loop wired to host-side recorder (`agent.py`)
- State-aware loop detector with hint feedback for repeated commands, errors, and cycles (`loop_detector.py`)
- CLI commands: `agentbox verify`, `agentbox report`, `agentbox list`, `agentbox demo`
- Process-tree termination and output size limits on runaway commands
