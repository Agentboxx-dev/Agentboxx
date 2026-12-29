# Architecture

Agentboxx is a tamper-evident flight recorder for AI agents.
It records execution evidence that can be independently verified
without requiring the original agent or model provider.

![Agentboxx system architecture](architecture.svg)

## Design principles

1. **Stable evidence format.** Independent implementations can verify
   recorded sessions using the documented log format.
2. **Small Python core.** The core uses the Python standard library
   and cryptography. Framework integrations and Rust components are optional.
3. **Explicit isolation.** Execution backends provide different security
   guarantees. Local execution provides no kernel-level isolation.
4. **Independent verification.** Evidence can be checked outside the
   recording environment.
5. **Honest security claims.** Every capability documents its limitations.

## Execution paths

### Python Recorder

Applications can record agent activity through the Python API,
CLI, or optional framework integrations.

The Recorder supports execution policies, task contracts, secret
redaction, bounded output capture, workspace hashing, loop detection
and signed event recording.

Optional integrations include:

- LangChain callbacks
- OpenAI Agents SDK tracing

Framework callbacks record observed activity. They do not automatically
sandbox or intercept every action performed by a framework.

### Standalone Rust runner

The `agentbox-run` binary wraps executable commands without requiring
a Python runtime.

It supports:

- Bounded stdout and stderr capture
- Process-group timeout handling
- Secret redaction
- Workspace hashing
- Signed NDJSON logs and HMAC manifests
- Optional Ed25519 receipts
- Optional HTTP/CONNECT egress allow-list proxy

The runner executes commands locally. Its optional proxy controls
traffic routed through the proxy. Direct connections can bypass it.

See [agentbox-run](../rust/agentbox-run/README.md).

## Trust boundaries

For deployment decisions, see the [threat model](threat-model.md). It
distinguishes command admission from callback recording and explains the
trust required for each backend and verification mode.

| Component | Trust assumption | Responsibility |
|---|---|---|
| Recorder host | Trusted | Signing keys, evidence storage and execution controls |
| Local executor | Shares host permissions | Development and trusted commands |
| Isolated workload | Untrusted | Commands and workspace operations |
| Model provider | External | Processes data supplied by the application |
| Independent verifier | Separate verification environment | Checks evidence integrity and signatures |

Signing keys should remain outside untrusted workspaces.
Local execution requires particular care because processes may
share the permissions of the recording user.

## Execution backends

| Backend | Isolation | Requirements |
|---|---|---|
| Local executor | No kernel-level sandbox | Supported host environment |
| DockerSandbox | Container isolation | Docker |
| GVisorSandbox | Container with user-space kernel isolation | Docker and runsc |
| LocalLinuxSandbox | Namespaces, Landlock, seccomp and resource limits | Supported Linux host and Rust helper |

The experimental Linux sandbox operates without a container daemon.
It uses user, mount, PID and network namespaces, filesystem
restrictions and syscall filtering.

Explicitly selecting the Linux sandbox fails closed when required
isolation is unavailable.

The Linux sandbox shares the host kernel and has not undergone
an independent security audit.

See [Sandboxing](sandboxing.md) and
[Network egress](network-egress.md).

## Signed evidence

Agentboxx uses two complementary signing mechanisms.

### HMAC-SHA256

Recorded events form a SHA-256 hash chain and are authenticated
using HMAC-SHA256. A signed closing manifest accompanies completed
sessions.

HMAC verification requires access to the shared secret.

### Ed25519 receipts

When an Ed25519 signing key is configured, a completed session
can produce a signed receipt for independent public-key verification.

Receipts allow third parties to check recorded evidence without
receiving the HMAC secret.

A valid signature establishes evidence integrity and authenticity
under the relevant key. It does not establish that every recorded
action was safe or that an untrusted host reported events honestly.

| Artifact | Purpose |
|---|---|
| `.ndjson` | Hash-chained event records |
| `.manifest.json` | Authenticated session manifest |
| `.receipt.json` | Optional Ed25519 receipt |
| Evidence bundle | Portable evidence for offline auditing |

See [Log format](log-format.md),
[Event schema](schema.json),
[Manifest schema](manifest.schema.json) and
[Verification](verification.md).

## Components

| Component | Responsibility |
|---|---|
| Recorder | Session lifecycle and event recording |
| Task contracts | Execution budgets and assertions |
| Policy and approval | Execution decisions and human approval |
| Detectors | Repetition, errors, cycles and lack of progress |
| Execution backends | Local and isolated command execution |
| Egress proxy | Host allow-list filtering and connection events |
| Evidence layer | Hash chains, HMAC manifests and optional receipts |
| Integrations | LangChain and OpenAI Agents SDK recording |
| Reporting | Inspection, reports, replay and evidence bundles |

## Rust components

| Component | Purpose |
|---|---|
| [agentbox-fast](../rust/agentbox-fast/) | Optional workspace hashing and redaction acceleration |
| [agentbox-run](../rust/agentbox-run/) | Standalone command recording |
| [agentbox-sandbox](../rust/agentbox-sandbox/) | Experimental daemonless Linux isolation |

The Python package does not require a Rust toolchain for its
standard installation.

## Independent verification

Agentboxx provides multiple verification implementations:

- Python CLI through `agentbox verify`
- [Standalone Python verifier](../examples/verify_standalone.py)
- [Go verifier](../verifiers/go/)
- [Rust and WebAssembly verifiers](../verifiers/rust/)

The documented evidence format enables verification independently
of the original recording process.

## Plugin interfaces (planned)

These match how the code already behaves informally. Writing them down lets contributors add backends and detectors without touching the core. They are not enforced or registered through entry points yet.

~~~python
from typing import Protocol

class Sandbox(Protocol):
    def start(self) -> None: ...
    def run(self, cmd: str, timeout_s: int, max_output_bytes: int) -> dict: ...
    def stop(self) -> None: ...
    def describe(self) -> dict: ...

class Detector(Protocol):
    def observe(self, step: dict) -> list[dict]: ...

class ModelAdapter(Protocol):
    def next_action(self, messages: list[dict]) -> dict: ...

class Exporter(Protocol):
    def export(self, log_path: str, destination: str) -> None: ...
~~~

## Target layout (not a refactor to do now)

~~~text
src/agentbox/
  core/        events, recorder, policy, contract
  evidence/    chain, manifest, receipt, verify
  sandbox/     base, local, docker
  analysis/    detectors/, interventions
  redact/      patterns
  agents/      loop, models/
  export/      report, otel, html
  cli/
docs/          log-format.md, schema.json, network-egress.md, threat-model.md, architecture.md, vision.md
~~~

Files move in one mechanical change after the interfaces exist, so open pull requests are not disrupted.

## Release phases

| Version | Goal | Done when |
|---|---|---|
| v0.2 | Safe to run | Output cap and tree kill, resource and crash events (done) |
| v0.3 | Proven and verifiable | Ed25519 receipts, offline bundles, task contracts, egress proxy, safe assertions (done) |
| v0.4 | Extensible | Plugin interfaces, JSON and HTML export, OpenTelemetry |
| v0.5 | Stronger isolation | gVisor or bubblewrap backend |
| v1.0 | Stable | Frozen schema, outside review of the threat model, benchmark over 50+ recorded runs |

## Out of scope

Federation, delegation chains, agent-to-agent gateways, digital twins and multi-agent debate are recorded in [vision.md](vision.md) as ideas only.

## Project health

- A redacted public trace dataset, so detectors can be compared fairly
- A threat model updated with every feature, and `SECURITY.md`
- Fuzz and tamper tests for the verifier
- Semantic versioning, with the schema version in every record
