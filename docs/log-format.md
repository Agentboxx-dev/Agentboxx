# Log format (version 0.1)

The recorder writes events to `<session>.ndjson`. On close it writes
`<session>.manifest.json` and, when an Ed25519 key is configured,
`<session>.receipt.json`. The [standalone verifier](../examples/verify_standalone.py)
can check a log without installing Agentboxx. The [record schema](schema.json)
and [manifest schema](manifest.schema.json) describe the JSON shapes.

## Records

The log is UTF-8 text, one JSON object per line (ndjson). Each line is a **record**:

~~~json
{
  "event": { "...": "see below" },
  "prev_hash": "64 hex characters",
  "hash": "64 hex characters",
  "sig": "64 hex characters"
}
~~~

The `event` object is the envelope:

| Field | Type | Meaning |
|---|---|---|
| `schema_version` | string | `"0.1"`. See Versioning |
| `event_id` | string | Random identifier, not used for verification |
| `event_type` | string | See Event types |
| `ts` | number | Unix time in seconds. Not trusted for ordering |
| `seq` | integer | 1, 2, 3, ... with no gaps. This is the ordering |
| `data` | object | Content that depends on `event_type` |

## Hash chain and signature

Let `canon(x)` be `json.dumps(x, sort_keys=True, separators=(",", ":"), ensure_ascii=False)` encoded as UTF-8, and let `GENESIS` be 64 zeros.

~~~text
body_hash = sha256_hex(canon(event))
hash      = sha256_hex( (prev_hash + body_hash) as UTF-8 )     # prev_hash and body_hash are the hex strings
sig       = hmac_sha256_hex( key, hash as UTF-8 )
~~~

The first record has `prev_hash = GENESIS`. Every later record has `prev_hash` equal to the previous record's `hash`. The key is 32 random bytes, stored as hex at `~/.agentbox/key` and never mounted into the sandbox.

## Event types

| `event_type` | When | Main `data` fields |
|---|---|---|
| `session.start` | Once, first | `session_id`, `isolation` (`backend`, plus image, network and limits for Docker), optional `agent_id`, optional `contract` |
| `step` | After each command | `step_index`, `thought`, `command`, `exit_code`, `timed_out`, `output_limit_exceeded`, `stdout`, `stderr`, `error_signature`, `error_class`, `workspace_hash`, `duration_ms`, `redactions`, optional `agent_id`, `tool`, `parent_step_index`, `usage` |
| `tool.call` | After each tool call (for example MCP) | `step_index`, `tool_name`, `tool_source`, `arguments`, `result`, `is_error`, `duration_ms`, `thought`, `workspace_hash`, `redactions`, optional `arguments_truncated`, `result_truncated`, `agent_id`, `parent_step_index`, `usage` |
| `analysis.signal` | A detector fired | `step_index`, `kind`, `severity`, `count`, `hint` |
| `sandbox.resource` | Docker backend, after each step | `step_index`, `mem_bytes`, `mem_limit_bytes`, `mem_pct`, `cpu_pct`, `pids` |
| `sandbox.crash` | OOM kill or stopped container | `step_index`, `kind`, `exit_code`, `running`, `oom_killed`, `oom_events` |
| `sandbox.refused` | A production profile prevented dispatch | `profile`, `requested_runtime`, `runtime`, `runtime_status`, `fallback`, `reason` |
| `network.egress` | Outbound request through egress proxy | `step_index`, `method`, `host`, `port`, `allowed`, `blocked_reason`, `ts` |
| `policy.blocked` | A `SecurityPolicy` stopped a command before it ran (the command was **not** executed) | `step_index`, `command`, `command_fingerprint`, `action`, `rule`, `reason`, `matched`, `approval`, `thought`, `redactions`, optional `agent_id`, `tool`, `parent_step_index`, `usage` |
| `policy.approved` | Authorization was granted. A subsequent `step` records execution if the final budget check permits dispatch. | same fields as `policy.blocked` |
| `approval.requested` | A `SecurityPolicy` required approval and execution paused to request confirmation | `step_index`, `command`, `command_fingerprint`, `rule`, `reason`, `requested_at`, optional `timeout_s`, `thought`, `tool`, `metadata` |
| `approval.decision` | Human operator or handler responded to the approval request | `approved`, `approver`, `rationale`, `decision_at`, `timed_out` |
| `contract.verdict` | Before close, if contract configured | `passed`, `summary`, `assertions` (`name`, `kind`, `passed`, `details`), optional `budget_exceeded` |
| `session.end` | Last event on recorder close | `reason`, `steps` |
| `session.recovered` | Last event when recovery seals a log with no terminal event | `reason`, `status` (`"interrupted"`), `interrupted` (`true`), `recovered_at` |

Commands, output and `thought` are redacted before they are hashed. `redactions` counts how many secrets were removed per pattern, never the values. `usage` holds token counts supplied by the caller; agentbox never computes them. A stream (`stdout`, `stderr`) holds `text` (the head and tail of the output), `total_bytes`, `truncated` and a `sha256` of the stored text.

### Container runtime evidence

[Production profiles](sandboxing.md#production-profiles-for-recorderrun)
record the request in `session.start.data.isolation` with `runtime: null`.
Each admitted command records the matching Docker runtime and
`runtime_status: verified` in `step.data.isolation`. This describes the
daemon's report at dispatch time. A command can still fail. Profiles always
set `fallback: false`.

A failed preflight adds `sandbox.refused` with a reason code and one of
the following statuses. Configuration fields describe the request.

* `unavailable` means the workspace, launch or running state prevented use.
* `unknown` means the container identity or inspection evidence was inconclusive.
* `mismatch` means Docker reported a different runtime or unsafe controls.

The refused command contributes no step. The recorder omits command text
and raw Docker diagnostics from this event. A configured contract receives
a failed verdict with assertions skipped. The normal terminal reason is
`isolation_refused:<reason>`. For command assertions evaluated at normal
close, read the separate runtime or refusal in the signed verdict details.

### Manually selected runtimes

For `GVisorSandbox` and its deprecated name `MicroVMSandbox`, `session.start.data.isolation`
describes the sandbox at recorder creation. Before launch, `runtime_status` is
`requested` and `runtime` equals `requested_runtime`. Each executed command's
`step.data.isolation` records the launch snapshot without changing the start event.

* `inspected` means Docker reported `runtime` in the container's `HostConfig.Runtime`.
* `unknown` means inspection was unavailable or inconclusive. The runtime is null.
* `fallback: true` means Docker selected its default runtime after explicit opt-in.
  The backend is `docker` for fallback, unknown or custom runtimes. The named
  runtimes `runsc` and `gvisor` use `gvisor` when explicitly selected.

For new filters, check the step's `runtime_status`, `runtime` and `fallback`.
Treat historical `backend: microvm` as a legacy label with unconfirmed isolation.
Keep original signed records unchanged. The legacy `virtualized` flag refers to
the user-space kernel classification. Signatures protect recorded metadata
and do not attest a guest kernel, hardware boundary or runtime binary.

### Contract stops

A budget refusal produces a failed `contract.verdict` followed by
`session.end` with reason `contract_budget_exceeded:<limit>`. The recorder
checks `max_steps`, `max_duration_s` and `deadline_s` in that order. The
verdict retains the first triggering decision even if another limit expires
during finalization. Assertions and test-integrity results remain in the verdict.

- For a refused command, `budget_exceeded.actual` holds the attempted ordinal
  for a step limit or the measured seconds for a time limit. Equality means
  the time allowance was spent before a new command could begin.
- The refusal adds no `step` or `policy.blocked` event. The synthetic observation
  is returned to the caller only. The terminal step count includes recorded
  commands, tools and policy blocks.
- A completed action that exceeds a limit retains its real observation and
  any analysis signals before the verdict. Its step counts toward the total.

### How `agentbox list` counts steps

The `STEPS` column uses the final `session.end` record's nonnegative integer
`steps` total when the session verifies as `OK`. Otherwise, the CLI counts
distinct positive `step_index` values across `step`, `tool.call` and
`policy.blocked`. Each legacy command without an index counts once.
Nested actions count by their own index. Approvals, detector signals and
budget refusals before dispatch add no steps.

For an open or recovered session, this count covers only recorded actions.
The CLI shows `?` when malformed records or too many unresolved gaps prevent
a reliable count. The `VERIFIES` column reports integrity independently.
A numeric count alone does not establish that the log is intact.

### Tool calls

The descriptions below cover standard recording. With
[`privacy="minimal"`](privacy.md), `session.start.data.privacy` is
`minimal`. Required content fields can contain `[omitted]`, empty text
or null where the schema allows it. Each stream digest covers the empty
stored text. Sizes and truncation flags still describe the observation.
Do not use omitted fingerprints to infer repeated commands. Signed
detection outcomes come from the observations before minimization.

Agents built on the Model Context Protocol, the OpenAI Agents SDK or LangChain act through tool calls rather than shell commands. `Recorder.record_tool_call(...)` records one as a `tool.call` event, signed and chained like every other record.

~~~python
rec.record_tool_call(tool_name="search_issues", tool_source="mcp:github",
                     arguments={"query": "is:open label:bug"}, result={"total": 3},
                     duration_ms=412)
~~~

- **It is a step.** A tool call takes the next `step_index`, shared with `step` events. It counts toward a contract's `max_steps`, feeds the loop detectors (the same tool with the same arguments on unchanged files repeats like a command does), and appears in `agentbox replay`.
- **`tool_source` is free text**, so verifiers never reject a custom value. Suggested forms: `mcp:<server>` (for example `mcp:filesystem`, `mcp:github`), `builtin`, `langchain`, `function`.
- **`arguments` and `result` are redacted before they are hashed.** Every string and key goes through the same patterns as commands. A string stored under a key named like a secret (`password`, `token`, `api_key`, `authorization`...) is replaced whole as `[REDACTED:secret_key]`, because structured data has no `name=value` text for a pattern to match. Numbers and booleans are kept. `redactions` counts what was removed, never the values.
- **Size cap: 64 KB** (65,536 serialized bytes) per field. A larger value is replaced by an object with `text` (head and tail), `total_bytes`, `truncated: true` and `sha256`, the hash of the whole redacted serialization, and `arguments_truncated` or `result_truncated` is `true`. Values that fit are stored unchanged.
- **`is_error`** marks a failed call. The error text in `result` feeds the same error-repeat detector as stderr does.
- **JSON only.** Values are made JSON-safe before they are written: keys become strings, bytes are decoded, and `NaN` or infinity become strings, so any verifier can read the log.

## The closing manifest

### Process shutdown and signals

Use `with Recorder(...)` or call `close()` explicitly. On normal interpreter
shutdown, the exit callback attempts to seal an open session with reason
`process_exit`, even if the caller has dropped its last reference.

Recorders created on the main thread share handlers for available, non-ignored
`SIGINT` and `SIGTERM` signals. A delivered signal requests closure with reason
`signal_sigint` or `signal_sigterm`. An earlier close reason takes precedence.
The active operation finishes writing before its owner seals the log. An
application handler runs once on the main thread and can unblock a busy worker.
If the worker is still writing, wait for it to finish before verifying the log.

The last main-thread close restores the previous handlers where Agentboxx
still owns them. An application replacement stays installed. A worker close
releases the session immediately. Call `close()` again on the main thread
after joining the worker to restore idle handlers promptly. Sessions created
on workers use exit cleanup only.

Signal handling is best effort. A hard kill, abrupt interpreter exit or
storage failure can leave incomplete evidence.

### If finalization fails

The recorder evaluates the contract while the sandbox is available. If
evaluation raises an exception and the writer is healthy, the recorder
signs a failed verdict with an empty assertion list, retains any triggering
budget decision and writes the original stop reason. The caller still
receives the evaluation error. A valid signature can authenticate a failed
task.

A write failure stops the sequence. Preserve the files as written and
check the log, manifest and any required receipt independently. A failed
append may already have written bytes. Repeating `close()` reports the
failure without retrying an append, generating a replacement manifest or
rerunning assertions. An existing `session.end` remains terminal even when
a later sidecar write failed.

An uncertain record write during an active operation closes the recorder
to new work and releases its sandbox. It propagates the storage error and
skips assertions and sealing. The recorder cannot safely add a failure
event to a potentially torn chain. The log may contain a complete record,
a partial record or only the earlier prefix. Use the
[offline recovery procedure](cli.md#agentbox-recover).

Recorder operations and recovery use nonblocking local file locks. A
recorder that sees a changed log length refuses further dispatch. Keep one
writer per log, stop it before recovery and prevent unrelated processes
from modifying the evidence directory. These checks assume cooperative
local processes. A size check cannot detect a same-length replacement.

The writer syncs each record before advancing its sequence. It stages each
sidecar in the destination directory and syncs the file before publication.
Windows uses a rename. POSIX requires hard links and directory sync support.
Each file is published separately. A crash can leave an unreferenced
`.agentbox-*` file or only the manifest. Retain any such files with the
original evidence. Filesystem and hardware durability still depend on the host.

### Manifest contents

~~~json
{
  "payload": { "log": "example.ndjson", "records": 3, "final_hash": "64 hex characters" },
  "sig": "64 hex characters"
}
~~~

`sig` is `hmac_sha256_hex(key, canon(payload))`. `records` is the `seq` of the last record and `final_hash` is its `hash`. The manifest sits next to the log, named by replacing `.ndjson` with `.manifest.json`.

### Interrupted sessions

An ordinary close omits `payload.status`, including when recovery completes
a missing manifest after `session.end`. A terminal `session.recovered` uses
`"status": "interrupted"` inside the signed manifest payload. This is the only
supported status value.
Refresh cached copies of the [manifest schema](manifest.schema.json) to validate
existing recovered manifests. Keep the signed files unchanged.

`agentbox recover` checks the existing chain and appends a signed
`session.recovered` event only if the log has no terminal event. The manifest
count and final hash include that event. Its `reason` defaults to `interrupted`
and can be set with `--reason`. The event's `ts` and `data.recovered_at` share
the recovery host's clock reading in Unix seconds. The actual interruption
time is unknown.

When an interrupted session is sealed with an Ed25519 private key, the receipt also includes
`payload.status` set to `"interrupted"`. Its `closed_at` records when the
receipt was generated and can differ from `recovered_at`. Successful
verification confirms the integrity of the recovered evidence without
establishing that the task finished.

### Session status in reports

`agentbox report` and the HTML viewer in evidence bundles describe events in
the log. Run `agentbox verify` separately to check integrity. A report can
describe recovery even when no manifest or verification key is available.

JSON reports add `session.status` and `session.recovered_at`. Consumers that
validate report keys strictly should allow both fields.

| Recorded events | `session.status` | `session.recovered_at` | `session.ended_at` and `session.duration_s` |
|---|---|---|---|
| No terminal event | `open` | `null` | Both `null` |
| `session.end` | `ended` | `null` | End timestamp and elapsed seconds when available |
| `session.recovered` | `interrupted` | Recovery time in Unix seconds, or `null` if unknown | Both `null` |

An open log can belong to a running session or a session that stopped without
writing a terminal event. An ended session can have a failure reason.
For interrupted sessions, `session.reason` holds the recorded recovery reason.
The report uses `data.recovered_at` when available and falls back to the
recovery event's `ts`. Text and HTML show recovery time in UTC. HTML also
shows the start time in UTC so the two timestamps are directly comparable.

## Run receipts (Ed25519)

For third-party verification, the recorder signs a receipt with the
Ed25519 private key loaded at session creation. The receipt has this shape.

~~~json
{
  "payload": {
    "version": 1,
    "session_id": "example-session",
    "log": "example.ndjson",
    "record_count": 3,
    "final_hash": "64 hex characters",
    "key_id": "sha256:16-char-fingerprint",
    "public_key": "64 hex characters (32 raw bytes)",
    "started_at": 1730000000.123,
    "closed_at": 1730000050.456
  },
  "signature": "128 hex characters (64 bytes Ed25519 signature)"
}
~~~

`signature` is `ed25519_sign(private_key, canon(payload))`. The receipt sits next to the log as `<session>.receipt.json`.

Supply `ed25519_key_path`, set `AGENTBOX_ED25519_KEY` or use the default
`~/.agentbox/ed25519.key`, in that order of precedence. With no key configured,
ordinary close records `receipt_created: false` and
`receipt_skipped_reason: "no_ed25519_key"` in `session.end` and emits a warning.
`Recorder(..., require_receipt=True)` rejects a missing key at construction.
If an explicit key path is invalid, loading it can itself raise an error.

### Public-key verification

Auditors verify the receipt with only the public key:
1. Obtain the trusted signer's public key independently and load it from `ed25519.pub` or a hex string.
2. Verify `signature` over `canon(payload)` using Ed25519.
3. Retrace the hash chain of `<session>.ndjson`: ensure every record's `hash` equals `sha256(prev_hash + sha256(canon(event)))`.
4. Ensure the total records and final hash match `payload.record_count` and `payload.final_hash`.

Before verifying the Ed25519 signature, the verifier rejects low-order public keys to protect against weak-point and signature malleability-related edge cases.

After [recording the local example](../README.md#record-and-verify-a-local-session)
with a keypair, verify its receipt from the checkout.
~~~bash
agentbox verify runs/demo.ndjson --receipt runs/demo.receipt.json --pubkey "$HOME/.agentbox/ed25519.pub"
python examples/verify_standalone.py runs/demo.ndjson --receipt runs/demo.receipt.json --pubkey "$HOME/.agentbox/ed25519.pub"
~~~

## Verification

For HMAC verification, `agentbox verify`, `replay` and `recover` read the original
hexadecimal key from `~/.agentbox/key` or the file supplied with `--key`. They
never create a key or its directory. An explicit path takes precedence even if
unusable. The same rules apply to HMAC verification of compressed logs and
evidence bundles. Ed25519 receipt verification skips HMAC key lookup entirely.

If the key is missing, unreadable, empty or malformed, exit code 3 means the
command could not verify the evidence. Supply the original key and rerun.
A readable hexadecimal key that fails signature verification still gives
exit code 1. Recovery checks the key and the existing chain before writing.

`agentbox list` continues to show session metadata and exits successfully when
the default key is unavailable. In that case `UNAVAILABLE` in the `VERIFIES`
column means verification did not run. Empty and unreadable logs retain their
own statuses.

Check the records first, then the manifest:

1. For each line: it must parse as JSON with an `event`; `seq` must equal the expected number; `prev_hash` must equal the previous `hash` (or `GENESIS`); `hash` and `sig` must match the formulas above. Any failure is a **problem**.
2. If the manifest exists: its `sig` must match, and `records` and `final_hash` must equal the last record's `seq` and `hash`. Otherwise add a **problem**.
3. A missing manifest makes HMAC verification **incomplete** even if the log ends in `session.end` or `session.recovered`.

| Result | Meaning | Exit code of `agentbox verify` |
|---|---|---|
| Intact | No problems, and the log is sealed by close or recovery | 0 |
| Tampered | One or more problems | 1 |
| Incomplete | No integrity problems found, but required evidence such as the manifest is missing | 2 |
| Bad input | Missing, unreadable or empty file, or an unusable HMAC key | 3 |

## Versioning

`schema_version` is `MAJOR.MINOR`. Adding optional fields or new event types is a minor change. Renaming or removing fields, or changing the hashing rules, is a major change. Readers must ignore unknown event types and unknown keys inside `data`. The envelope (`event`, `prev_hash`, `hash`, `sig`) is fixed.

## Limits

- **HMAC is symmetric.** Anyone holding the shared key can create or verify HMAC signatures. [Ed25519 receipts](#run-receipts-ed25519) let auditors check the log chain with a trusted public key. Receipt verification does not check the HMAC manifest.
- **Deleting the tail and the manifest** is reported as incomplete, not tampered, because it looks like a crash.
- **`ts` is a clock reading**, not proof of when something happened.
- **A valid log shows that records were not changed after writing.** It does not show that the agent's work was correct or that nothing bypassed the recorder.
- **Float formatting.** `ts` is a float, and the hash covers its text form as produced by Python. A verifier in another language must re-serialize floats the same way (shortest round-trip form), or hash the original text. This is a known rough edge.

## Example

First record of a real log (long values shortened):

~~~json
{
  "event": {
    "schema_version": "0.1",
    "event_id": "1f949d2e...",
    "event_type": "session.start",
    "ts": 1793248469.6843722,
    "seq": 1,
    "data": { "session_id": "example", "isolation": { "backend": "local" }, "agent_id": "coder-1" }
  },
  "prev_hash": "0000000000000000000000000000000000000000000000000000000000000000",
  "hash": "8c29f2773f8c...",
  "sig": "0e96f14a18dc..."
}
~~~

To check a log with the independent verifier:

~~~bash
python examples/verify_standalone.py runs/example.ndjson --key-file ~/.agentbox/key
~~~

### OpenAI Agents SDK

The optional processor writes two signed metadata event types. Existing readers
may ignore them. They do not consume command or tool step indexes.

- `openai.trace` carries a hashed trace identifier and state (started or ended).
- `openai.span` records agent invocations, handoffs, generation and response
  metadata, and MCP tool discovery. Fields include kind, trace, span, parent,
  state and elapsed milliseconds for finished spans. An unfinished tracked
  span is marked interrupted on trace end or processor shutdown.

Function invocations use the existing `tool.call` format. Local MCP functions
with SDK server metadata and hosted response items of type `mcp_call` use
`mcp:<server>`. Other functions use `openai-agents`. Calls count as steps.
The arguments.openai object stores SHA-256 identifiers for correlation and,
for hosted calls, the output index. The result contains the observed state.
Hosted calls have duration 0 because no individual duration is available.
A missing hosted status is treated as incomplete. Errors reflect SDK-reported
status, not independent confirmation of the operation's success.

The adapter omits prompts, tool inputs and outputs, trace metadata, headers,
and raw errors. Names pass through recorder redaction. Correlation identifiers
are hashed, not anonymized. A disabled trace or an SDK response without output
items cannot provide the corresponding hosted calls.
