<div align="center">

<a href="https://github.com/Agentboxx-dev/Agentboxx">
  <img src="assets/box-logo.svg" alt="AGENTBOXX" width="600">
</a>

<p align="center">
  <a href="https://github.com/Agentboxx-dev/Agentboxx/actions/workflows/ci.yml"><img src="https://github.com/Agentboxx-dev/Agentboxx/actions/workflows/ci.yml/badge.svg" alt="CI Status"></a>
  <a href="https://pypi.org/project/agentboxx/"><img src="https://img.shields.io/pypi/v/agentboxx.svg?color=f97316" alt="PyPI version"></a>
  <a href="https://pypi.org/project/agentboxx/"><img src="https://img.shields.io/badge/python-3.10+-3776AB.svg" alt="Python Versions"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-Apache--2.0-blue.svg" alt="License"></a>
  <img src="https://img.shields.io/badge/status-MVP-green.svg" alt="Status">
</p>

</div>

> **Demo:** `agentbox demo` runs a scripted stuck-agent scenario locally (no Docker, no API key). To re-record the terminal GIF, see [`docs/RECORDING.md`](docs/RECORDING.md).

> [!NOTE]
> **v0.5.1** checks contract budgets before launching commands and prevents new work after a recorder closes. See [Upgrading from v0.5.0](#upgrading-from-v050) and the [changelog](CHANGELOG.md). Interfaces may evolve before v1.0. See [Limitations](#limitations).

---

## Why agentboxx

Most agent tooling records what the agent *says* it did, from inside the agent's own process. agentbox observes from the outside.

| | What it gives you |
|---|---|
| **Host-side capture** | Output, exit codes and timing are recorded by the host, not reported by the agent. |
| **Tamper-evident logs** | Every record is hash-chained and HMAC-signed with a key that never enters the sandbox. Edits, deletions and reordering are detected by `agentbox verify`. |
| **State-aware loop detection** | A repeated command only counts when the workspace did not change, which separates retrying from making progress. |
| **Preset loop profiles** | Built-in `LoopConfig` presets (`default`, `coding_agent`, `conservative`, `aggressive`) adjust window and repeat thresholds per workflow (uncalibrated). |
| **Hint feedback** | When the detector fires, a hint is added to the agent's next observation so it can change approach. |
| **Hardened sandbox** | [Docker containers with optional gVisor](docs/sandboxing.md), networking disabled by default, read-only root filesystem, dropped capabilities, non-root user and resource limits. |

Already using LangSmith, Langfuse or a cloud sandbox such as E2B? See [how agentbox compares and how they fit together](docs/comparisons.md).

## Architecture

<p align="center">
  <img src="docs/architecture.svg" alt="Agentboxx architecture showing the Python Recorder and standalone Rust CLI, execution backends, optional egress filtering, signed evidence, and independent verification" width="900">
</p>

| Module | Role |
|---|---|
| `signer.py` | Hash-chained event log, HMAC signatures, and Ed25519 run receipts |
| `contract.py` | Task contracts, step/duration/deadline budgets, safe file and command assertions |
| `bundle.py` | Self-contained signed evidence bundles for offline auditing (`agentbox bundle`) |
| `docker_backend.py` | Hardened container sandbox and ephemeral evaluation container |
| `egress_proxy.py` | Outbound network filtering proxy with connection audit logging |
| `loop_detector.py` | State-aware repeat, repeated error, no-progress, and cycle detection |
| `toolcall.py` | First-class MCP and function tool-call recording with payload capping |
| `executor.py` | Command execution, process-tree termination, workspace hashing |
| `recorder.py` | Main API: `Recorder.run()`, `record_step()`, `record_tool_call()` |
| `agent.py` | ReAct-style agent loop that injects detector hints back into observations |

## Upgrading from v0.5.0

Review the [compatibility and deprecation policy](docs/compatibility.md)
before upgrading. Run these commands in the environment that runs your agent.

~~~bash
python -m pip install --upgrade "agentboxx==0.5.1"
python -m pip check
agentbox --version
~~~

Expect `agentbox 0.5.1`. Restart long-running workers so they load the new
code. Keep existing logs with their manifests and receipts. Continue to
use the original verification keys from trusted storage. No log conversion
is needed.

- Start a new recorder for new work after closure. If `close()` fails,
  [preserve the evidence and check cleanup](docs/log-format.md#if-finalization-fails).
- Handle `blocked=True` from `Recorder.run`. A budget refusal records a
  [signed verdict](docs/log-format.md#contract-stops) without running the command.
- If you validate recovered sessions, refresh your copy of the
  [manifest schema](docs/manifest.schema.json) to accept `interrupted`.

## Quick start

Use Python 3.10+ and Bash. On Windows, use Git Bash from Git for Windows.
The local demos run scripted commands on your host and need no Docker or model API key.
Install the `agentboxx` package to get the `agentbox` CLI and Python module.

Workspace hashing and secret redaction work without Rust. To try the optional
`fast` extra, check the [wheel targets and installation instructions](rust/agentbox-fast/README.md).
If your index lacks a compatible wheel, use the base install or build from source.
See [capture benchmarks](docs/performance.md) to measure both paths on your hardware.

### Try a temporary session

Run these commands in an activated virtual environment.

~~~bash
python -m pip install agentboxx
agentbox demo
~~~

The agent repeats a failing command, uses a hint to fix it, then reports and
verifies the run. Its temporary directory disappears on exit. To keep a log,
start the following walkthrough in a fresh checkout.

### Record and verify a local session

Use a new directory for each walkthrough. The example overwrites
`workspace/main.py` and the `runs/demo` session files.

~~~bash
git clone https://github.com/Agentboxx-dev/Agentboxx.git
cd Agentboxx
~~~

Create and activate a virtual environment in the same shell. On Linux or macOS use

~~~bash
python3 -m venv .venv
source .venv/bin/activate
~~~

On Windows use Git Bash

~~~bash
python -m venv .venv
source .venv/Scripts/activate
~~~

Install the checkout on either platform.

~~~bash
python -m pip install -e .
~~~

**Before recording**, generate a test keypair once. This walkthrough uses
the default keys in `~/.agentbox` with `AGENTBOX_ED25519_KEY` unset. If you
already have a matching `ed25519.key` and `ed25519.pub`, skip key generation
and reuse them. If only one file exists, use a fresh test account to avoid
replacing a key. Generating keys later cannot sign a past session.

~~~bash
agentbox keygen
~~~

Keep the private key secret. Use your own trusted public key for both receipt
checks, even when the archive contains a copy. If your home directory differs
from `$HOME`, use the public key path printed by `keygen`.

For optional host-managed signing identities, see [key rotation](docs/key-rotation.md).
For installation, monitoring and recovery, see the [operator guide](docs/deployment.md).

~~~bash
python examples/demo_agent.py
agentbox report runs/demo.ndjson
agentbox verify runs/demo.ndjson
agentbox verify runs/demo.ndjson --pubkey "$HOME/.agentbox/ed25519.pub"
agentbox bundle runs/demo.ndjson -o demo.agentbox.zip
agentbox verify demo.agentbox.zip --pubkey "$HOME/.agentbox/ed25519.pub"
agentbox replay runs/demo.ndjson --plain
~~~

All four attempts deliberately raise `ZeroDivisionError` (exit 1). The first
`verify` checks the HMAC chain and `runs/demo.manifest.json`. The next two
verify the Ed25519 receipt for the log and bundle. All three should exit 0.
Keep `runs/demo.receipt.json` and the manifest alongside the log.

`report` uses color for errors and warnings when writing to a terminal. Set `NO_COLOR=1` to turn it off. It supports `--format text|json|html` (default: `text`) and `--output <file>` (or `-o`) to export reports; HTML reports are completely self-contained with no external assets.

### Optional Docker demo

Use the same checkout, activated environment and keypair. Start Docker with
Linux containers and make sure the `python:3.12-slim` image is available.
The recovery example resets `workspace-agent/` and replaces the
`runs/agent-demo.ndjson` log. Run it only in a disposable checkout.

~~~bash
python examples/demo_agent_loop.py
agentbox report runs/agent-demo.ndjson
agentbox verify runs/agent-demo.ndjson
agentbox verify runs/agent-demo.ndjson --pubkey "$HOME/.agentbox/ed25519.pub"
~~~

The scripted agent repeats a failing command. After the third identical failure on an unchanged workspace, the detector raises warnings and the next observation carries a hint:

~~~text
[2] Run it.
    $ python3 main.py  -> exit 1
[3] Run it.
    $ python3 main.py  -> exit 1
[4] Run it.
    $ python3 main.py  -> exit 1
    !! warn: loop.exact
    !! warn: loop.error_repeat
    !! warn: loop.no_progress
[5] The hint is right: x = 0 causes the crash. Fix the value.
    $ sed -i 's/x = 0/x = 2/' main.py  -> exit 0
[6] Run it again.
    $ python3 main.py  -> exit 0

Result: {'reason': 'final_answer', 'final': 'Fixed the divide-by-zero; script prints 5.0.'}
~~~

For a separate demonstration of sandbox restrictions, run
`python examples/demo_docker.py` in a fresh checkout. It writes `runs/docker-demo.ndjson`.

### Example: tamper detection

Change any value in a log file and verification fails:

~~~text
$ agentbox verify runs/demo.ndjson
LOG HAS BEEN TAMPERED WITH OR IS CORRUPT:
  - line 3: content was modified
~~~

## Use it in your own agent

~~~python
from agentbox import Recorder
from agentbox.docker_backend import DockerSandbox

sandbox = DockerSandbox("./workspace")   # no network by default
sandbox.start()
rec = Recorder("my-session", workspace="./workspace", sandbox=sandbox)

result = rec.run("pytest -x", thought="Run the tests")
print(result["signals"])                 # loop warnings, if any

rec.close("done")                        # also stops the container
~~~

Calling `close()` stops admission immediately. The recorder finishes any
in-flight action before sealing the log. The first reason is available as
`rec.close_reason` and repeated successful closes are safe. A close requested
inside an approval callback cancels dispatch and finishes as the call unwinds.
Late calls to `run`, `record_step`, `record_tool_call` or `set_goal` raise
`agentbox.RecorderClosedError` (a `RuntimeError`). Start a new session for
further work. The LangChain and OpenAI Agents adapters ignore late callbacks.
When the recorder closes automatically, `run_agent` returns its stop reason
and `final=None`.

If `close()` raises, preserve the log and any manifest or receipt already
written. The recorder attempts to stop its sandbox and unregister its exit
callback even if writing evidence fails. A failure in `sandbox.stop` requires
checking the backend for remaining resources. A second `close()` reports the
failed stages without repeating writes or cleanup. Start a new session for
new work.

`agentbox.agent.run_agent` wraps this in a ReAct-style loop. `ScriptedModel` needs no API key. `GeminiModel` connects to Google Gemini via standard-library REST (needs `GEMINI_API_KEY`, validated end-to-end). `AnthropicModel` is an optional adapter (`pip install anthropic`, set `ANTHROPIC_API_KEY`).

### Record tool calls (MCP and other agent frameworks)

Agents built on the Model Context Protocol, the OpenAI Agents SDK or LangChain act through tool calls, not shell commands. Record each one with `record_tool_call`:

~~~python
rec.record_tool_call(
    tool_name="search_issues",
    tool_source="mcp:github",            # free text: mcp:<server>, builtin, langchain, function...
    arguments={"query": "is:open label:bug"},
    result={"total": 3},
    duration_ms=412,
    is_error=False,
)
~~~

A tool call shares `step_index` with commands, counts toward a contract's `max_steps` and feeds the loop detectors. Standard recording applies pattern-based redaction to `arguments` and `result` before signing. Values larger than 64 KB are cut to their head and tail, with the size and a SHA-256 of the redacted value retained. See [tool calls](docs/log-format.md#tool-calls) and [privacy controls](docs/privacy.md) for the limits.

### OpenAI Agents SDK integration

Install with `pip install "agentboxx[openai-agents]"`. The example below runs
offline in a dedicated process. It replaces the SDK's process-wide processor
list for the duration of the example so the default exporter receives no spans.

~~~python
from agents.tracing import (
    agent_span, function_span, get_trace_processors, handoff_span,
    set_trace_processors, trace,
)
from agentbox import Recorder
from agentbox.integrations.openai_agents import create_processor

previous = list(get_trace_processors())
with Recorder("agents-demo") as recorder:
    processor = create_processor(recorder)
    set_trace_processors([processor])
    try:
        with trace("offline demo"), agent_span("triage"):
            with function_span("lookup"):
                pass
            with handoff_span("triage", "support"):
                pass
    finally:
        set_trace_processors(previous)
        processor.shutdown()
~~~

Run `agentbox verify runs/agents-demo.ndjson` to verify the session. For a
real application, replace the demo spans with your usual `Runner.run_sync(...)`
or awaited `Runner.run(...)`. Keep SDK tracing enabled. Install processors
before starting runs and wait for all callbacks before shutdown. For shared
services, register once at startup. Using `add_trace_processor` keeps existing
exporters active, including their own data collection policies.

One processor serializes callbacks into a dedicated recorder. Recording is
synchronous. The caller closes the recorder after processor shutdown.
Use non-sensitive names for agents, servers, tools and models. Only metadata
available on SDK spans is captured. See [event fields](docs/log-format.md#openai-agents-sdk).
Run `python -m pytest -q tests/test_openai_agents.py` with the dev and
openai-agents extras installed. No API key is required for those tests.

### LangChain & LangGraph integration

Agentboxx records LangChain tool executions into its cryptographic flight recorder:

~~~bash
pip install "agentboxx[langchain]"
~~~

Use `AgentboxxCallbackHandler` directly with tools, agents, or chains:

~~~python
from agentbox.integrations.langchain import AgentboxxCallbackHandler
from langchain_core.tools import tool

@tool
def calculate(expression: str) -> str:
    """Evaluate a math expression."""
    return str(eval(expression))

handler = AgentboxxCallbackHandler("session-langchain")
calculate.invoke({"expression": "10 * 4.2"}, config={"callbacks": [handler]})
handler.close("finished")
~~~

Run `agentbox verify runs/session-langchain.ndjson` to verify the log's cryptographic integrity.

### Task contracts & host-side assertions

Instead of trusting an agent's self-reported claim that a task succeeded, attach a `TaskContract` to enforce execution boundaries (maximum steps, cumulative duration, deadline) and execute objective host-side success assertions:

~~~python
from agentbox import (
    Recorder,
    TaskContract,
    assert_file_exists,
    assert_file_contains,
    assert_command,
)

contract = TaskContract(
    task_id="solve-issue-42",
    max_steps=15,
    deadline_s=120.0,
    assertions=[
        assert_file_exists("dist/bundle.js"),
        assert_file_contains("package.json", r'"version":\s*"1\.0\.0"'),
        assert_command("pytest tests/test_solution.py"),
    ],
)

rec = Recorder("eval-session", workspace="./workspace", contract=contract)
# Run agent actions...
rec.close("finished")
~~~

The evaluation verdict (`contract.verdict`) is HMAC-signed and hash-chained into the flight log, and surfaced in `agentbox report` (text, JSON, and HTML).

Before launching a command, `Recorder.run` checks the next step number,
the accumulated action duration (`max_duration_s`) and the elapsed time since
session start (`deadline_s`). Approval waits count toward the deadline.
A run can finish successfully at its limit. If another command would exceed
the step limit or no time remains, the recorder refuses it and closes.

For example, with `max_steps=1`, the first command can run. A second call
returns `blocked=True`, a `budget_exceeded` decision and a simulated observation
with exit code 126. The signed verdict reports attempted step 2 and
`session.end.steps` stays at 1. Further direct calls raise `RecorderClosedError`.

An admitted command can finish over budget. The recorder saves its result
and closes on an overrun. Use `timeout_s` to limit an individual command.
`record_step` and `record_tool_call` describe completed work, so frameworks
must enforce their own limits before starting external tools.

## What `agentbox verify` reports

| Result | Exit code | Meaning |
|---|---|---|
| `OK` | 0 | The selected checks passed. A recovered session may still be interrupted. |
| Verification failed | 1 | The evidence failed a check, for example because the key is wrong or a record changed. |
| `INCOMPLETE` | 2 | Required evidence is missing, such as a closing manifest or a requested receipt. |
| Input error | 3 | The CLI could not run the check. Check the file and key paths. |

For a plain log, `agentbox verify` uses the original HMAC key to check the
chain, record signatures and closing manifest. The manifest records the
final record count and hash. A missing manifest gives exit 2 even when
`session.end` is present.

For third-party verification, configure an Ed25519 key **before recording**.
The recorder writes `<session>.receipt.json` on close. Use `--pubkey` with
a trusted public key to verify the signed receipt and log chain without
sharing the HMAC secret. [CLI reference](docs/cli.md#agentbox-verify)
explains key selection and archive verification.

For long-term retention, see [archive and restore signed evidence](docs/evidence-retention.md).
The optional Python API checks the log, manifest and receipt before
upload and again during offline restoration.

## Replay a session in the terminal

`agentbox replay <log>` is an interactive player: step through a run one frame at a time and see the thought, command, exit code, output, detector signals and sandbox resources for each step, with the verification result on screen. It is for debugging an agent that looped, hallucinated or crashed, and for auditors reading a run.

~~~bash
pip install "agentboxx[ui]"                # the player uses the optional rich package
agentbox replay runs/demo.ndjson
~~~

| Key | Action |
|---|---|
| `→`, `Space`, `n` | next step |
| `←`, `p` | previous step |
| `Home` / `End` | first / last step |
| `a` | toggle autoplay |
| `v` | verify the log again |
| `q`, `Esc` | quit |

The header shows a dot per step (failed steps in red) and a badge: `VERIFIED ✓`, `TAMPERED ✗` or `INCOMPLETE ⚠`. Tampered and unclosed logs can still be replayed; the problem is shown in a banner. The exit code mirrors `agentbox verify` (0, 1, 2; 3 for a missing or unreadable file), so `agentbox replay --plain` works in scripts. Without a terminal, or with `--plain`, it prints one frame as plain text and needs no extra package. See [docs/cli.md](docs/cli.md) for all options.

## Detection signals

| Signal | Meaning |
|---|---|
| `loop.exact` | The same command was repeated on an unchanged workspace |
| `loop.error_repeat` | The same normalized error keeps recurring |
| `loop.no_progress` | The workspace stayed unchanged across several mostly failing steps |
| `loop.cycle` | A sequence of two or three command fingerprints repeated |
| `semantic_loop` | Consecutive nonempty thought texts have high similarity |
| `goal_drift` | Several thought texts have low similarity to the configured goal |

The recorder logs signals and returns them to the caller. The built-in
`run_agent` loop passes warning hints to the model and stops on a critical
signal. Custom loops choose their own response. See the
[detection guide](docs/detection.md) for defaults and examples.

### Detector Scenario Test

[examples/benchmark_detector.py](examples/benchmark_detector.py) runs `LoopDetector` with `LoopConfig.coding_agent()` against **five hand-written synthetic command sequences** (`2` normal iterative sequences and `3` stuck sequences). It is a deterministic regression test of the detector rules, **not** a measurement on real agent traces or external benchmarks (five hand-written cases cannot support rates). Threshold calibration on real recorded sessions is planned (see [Limitations](#limitations) and [Roadmap](#roadmap)).

| Hand-Written Scenario | Category | Expected Behavior | `LoopConfig.coding_agent()` Result |
|---|---|:---:|---|
| **Scenario: Test-Driven Development (edit-test cycle)** | Normal iteration | Clean (no signals) | Clean (`no signals`) |
| **Scenario: Codebase Navigation & Inspection** | Normal exploration | Clean (no signals) | Clean (`no signals`) |
| **Runaway Loop: Exact Command Repeat** | Stuck repeat | Flagged | Step 4 (`loop.exact`, `loop.error_repeat`) |
| **Runaway Loop: Cyclic Command Oscillation** | Stuck cycle (`A -> B -> A -> B`) | Flagged | Step 4 (`loop.cycle`) |
| **Runaway Loop: Unproductive Failing Commands** | Stuck dead end | Flagged | Step 6 (`loop.no_progress`) |

Run the scenario script locally:
```bash
python examples/benchmark_detector.py
```

## Sandbox resource and crash events

With the Docker backend, the host records two extra signed events after each step: `sandbox.resource` (memory, CPU, process count) and `sandbox.crash` (an out-of-memory kill, or a container that stopped). Everything is read on the host through Docker, so the agent cannot influence it.

- Resource sampling adds about a second per step. Turn it off with `DockerSandbox(resource_stats=False)`.
- A sample is a snapshot after the step, not a peak.
- The local backend has no equivalent, and `agentbox report` does not show these events yet.

## Error signatures

Repeated-error detection compares normalized error signatures, so the same failure matches even when line numbers, file paths or runtime versions differ.

| Language | Recognized output | Signature class |
|---|---|---|
| Python | Tracebacks | Exception name, e.g. `ZeroDivisionError` |
| Node.js | Uncaught errors with stack frames | e.g. `TypeError`, `Error[ERR_MODULE_NOT_FOUND]` |
| Go | Panics, fatal errors, compile errors | `GoPanic`, `GoFatalError`, `GoCompileError` |
| Rust | Panics, compile errors | `RustPanic`, `RustCompileError[E0308]` |
| Java | Exceptions, caused-by chains, compile errors | Exception class (e.g. `java.lang.NullPointerException`), `JavaCompileError[cannot find symbol]` |
| Ruby | Runtime errors, quote styles | Exception name, e.g. `ZeroDivisionError` |

Anything else falls back to hashing the last lines of stderr. To add a language, see `src/agentbox/error_signatures.py`.

## Secret redaction

Use `Recorder("opaque-id", privacy="minimal")` to keep free text and tool
payloads out of new signed logs. Use `agentbox report LOG --minimal` or
`agentbox export LOG --minimal` to share a reduced view of existing evidence.
Review the [field inventory and retention choices](docs/privacy.md) before
sharing a log or bundle.

Commands, output and the model's reasoning are redacted **before** they are signed, because a signed record cannot be edited afterward. Recognized: private key blocks, AWS, GitHub, Slack and Google keys, `sk-` style API keys, JWTs, `Authorization` headers, passwords in URLs, and `NAME=value` where the name contains `password`, `secret`, `token` or `api_key`. Each step records only a count per pattern, never the value.

Limits to know about:
- Patterns are heuristics. They miss some secrets (for example a secret with no recognizable name or format) and sometimes hide harmless values such as a long `*_token=` setting.
- The command itself still runs with the real value. Only the **record** is redacted.
- The agent loop can send output to the model. Unrecognized secrets can still appear there, even with minimal recording.
- Files in the workspace are not logged, but anything a command prints from them is covered by these patterns only.
- Add your own patterns with `agentbox.redact.add_pattern(name, regex)`.

## Log format

The log format is documented in [docs/log-format.md](docs/log-format.md) and described by JSON Schemas ([record](docs/schema.json), [manifest](docs/manifest.schema.json)). [examples/verify_standalone.py](examples/verify_standalone.py) verifies a log using only the Python standard library, as an independent check that the spec is complete.

## Threat model

- **Docker backend (Recommended & Primary Boundary):** Commands run as a non-root user in a container with disabled network (or explicit domain allowlisting via `EgressPolicy`), a read-only root filesystem, all Linux capabilities dropped (`--cap-drop ALL`), `no-new-privileges:true`, and strict CPU, memory and process limits. The signing key and logs remain strictly on the host and are never mounted into the container. Contract assertion commands (`assert_command`) execute in fresh, ephemeral containers with workspace mounted read-only (`:ro`).
- **Local backend (Dev-Only / Untrusted-Unsupported):** The local backend provides **no isolation boundary**. Commands execute with your host user privileges and could access host files or the signing key. It is strictly intended for local development, unit tests, and trusted experiments. Untrusted workloads are explicitly **unsupported** on the local backend. As a defense-in-depth safeguard, contract `assert_command` execution is refused on the local backend unless `allow_unsafe_host_exec=True` is explicitly specified (which emits a high-severity security warning).
- **File & Contract Assertions:** Host-side file assertions use `_safe_resolve()`, `_safe_read()`, and `_safe_lstat()` to reject symlinks, FIFOs, device nodes, and path traversal escaping the workspace. Test suite files are integrity-hashed prior to agent execution to detect and record any tampering.
- **Defense in depth:** Docker isolation is strong but not an absolute hypervisor boundary. In production or multi-tenant environments, run Docker inside disposable virtual machines.
- **Log integrity** depends on protecting signing keys and trusting the verification key. A valid receipt binds the recorded chain to its signer. It cannot establish model intent, task success or what happened outside the recorder.

## Limitations

- Windows is supported and tested in CI (Python 3.11–3.14 on `windows-latest`). Process-tree termination uses `taskkill /F /T` to kill runaway commands and all their children. The Docker backend runs as user `1000:1000` in the container (override with `DockerSandbox(user=...)`); Docker Desktop with Linux containers is required. The local backend automatically discovers Git Bash (in Program Files, LocalAppData, or on PATH), using `python` instead of Unix `python3`.
- Detector thresholds are initial values, not calibrated on real agent traces.
- Network egress: outbound connections are filtered by domain and recorded as signed audit events; full HTTP/HTTPS request and response payload capture is not recorded.
- Semantic detection uses supplied thought text. Goal drift requires a nonempty goal. Text similarity is a heuristic and cannot establish whether an action advances the task.
- Error signatures cover Python, Node.js, Go, Rust, Java and Ruby. Other languages use a generic fallback.

## Roadmap

- [x] Signed, hash-chained event log with verification
- [x] Docker sandbox backend
- [x] Loop detection with hint feedback
- [x] ReAct-style agent loop
- [x] Stable error signatures for Python, Node.js, Go, Rust, Java and Ruby
- [x] Truncation detection with a signed closing manifest
- [x] Secret redaction before signing
- [x] Output size cap and process-tree kill on timeout ([#22](https://github.com/Agentboxx-dev/Agentboxx/issues/22))
- [x] Sandbox resource and crash events (Docker backend)
- [x] Public-key signing so third parties can verify logs ([#23](https://github.com/Agentboxx-dev/Agentboxx/issues/23))
- [x] Validate against a live model ([#5](https://github.com/Agentboxx-dev/Agentboxx/issues/5))
- [x] Network egress filtering proxy & connection audit events ([#24](https://github.com/Agentboxx-dev/Agentboxx/issues/24))
- [x] Session replay UI ([#29](https://github.com/Agentboxx-dev/Agentboxx/issues/29))
- [x] First-class MCP tool-call recording ([#50](https://github.com/Agentboxx-dev/Agentboxx/issues/50))
- [x] Semantic drift detector ([#30](https://github.com/Agentboxx-dev/Agentboxx/issues/30))
- [ ] Threshold calibration on recorded sessions

## Live Model Execution & Task Contracts

You can connect real LLMs (Gemini, Claude, etc.) directly to Agentboxx with host-side task contracts:

```python
import os
from agentbox import (
    Recorder,
    TaskContract,
    assert_file_exists,
    assert_file_contains,
)
from agentbox.agent import GeminiModel, run_agent

# 1. Define a verifiable Task Contract
contract = TaskContract(
    task_id="prime-calculation",
    description="Calculate prime sum and write to file",
    max_steps=10,
    max_duration_s=60.0,
    assertions=[
        assert_file_exists("prime_sum.py"),
        assert_file_exists("result.txt"),
        assert_file_contains("result.txt", "1060"),
    ],
)

# 2. Set up Recorder
rec = Recorder(
    session_id="my-run",
    workspace="./workspace",
    contract=contract,
)

# 3. Run with live Gemini model (requires GEMINI_API_KEY)
model = GeminiModel(model="gemini-2.5-flash")
goal = "Write prime_sum.py to sum primes under 100, save to result.txt, and run it."

try:
    result = run_agent(goal, model, rec)
finally:
    rec.close("Finished")
```

### Inspect and Verify the Run

```bash
# View terminal summary with Task Contract verdict
agentbox report ./runs/my-run.ndjson

# Generate interactive HTML dashboard
agentbox report ./runs/my-run.ndjson --format html -o report.html

# Cryptographically verify the tamper-evident hash chain
agentbox verify ./runs/my-run.ndjson

# Verify using a custom key file (if key_path was customized)
agentbox verify ./runs/my-run.ndjson -k ./runs/key
```

## Contributing

Contributions are welcome. Start with [CONTRIBUTING.md](CONTRIBUTING.md) and the issues labeled [`good first issue`](https://github.com/Agentboxx-dev/Agentboxx/labels/good%20first%20issue).

## FAQ

**Is this safe to run untrusted code in?**
The Docker backend provides strong isolation: no network, read-only root filesystem, all Linux capabilities dropped, non-root user, and resource limits. The signing key never enters the container. That said, Docker is not an absolute hypervisor boundary. For multi-tenant or production use, run Docker inside a disposable VM. See the [Threat model](#threat-model) and [SECURITY.md](SECURITY.md) for the full picture.

**Why not just use X?**
agentboxx is not an agent framework or model SDK — it records what agents do from the outside, in a tamper-evident way. Most frameworks record what the agent reports; agentboxx records what actually happened (exit codes, stdout, timing) and signs it so the record cannot be edited afterward. Use it alongside any framework you already have.

**Can I use this without Docker?**
Yes. The local backend runs commands in your host shell. It is meant for development and testing with trusted code only; it provides no isolation boundary. See [Threat model](#threat-model).

**What Python versions are supported?**
Python 3.10 and later. Tested in CI on 3.10, 3.11, 3.12, 3.13 and 3.14.

## Used by / experiments

If you use agentboxx in a project or experiment, open a pull request to add your entry here:

| Project | Description | Author |
|---|---|---|
| *(add yours)* | *(one line summary)* | *(your GitHub handle)* |

## License

Apache-2.0. See [LICENSE](LICENSE).

### CI / CD: GitHub Action for PR Audit Gates

Verify agent-authored PRs automatically in your repository:

```yaml
- uses: Agentboxx-dev/Agentboxx/.github/actions/verify@main
  with:
    log-path: runs/session.ndjson
```

See [docs/github-action.md](docs/github-action.md) for full options and public-key receipt verification.
