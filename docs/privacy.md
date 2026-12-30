# Choose what to record and share

Use a randomly generated, non-identifying session ID. It is part of the
file name, signed session identity and optional receipt in both modes.
Choose the recording mode on the trusted host before opening the session.

```python
from uuid import uuid4
from agentbox import Recorder

with Recorder(uuid4().hex, privacy="minimal") as recorder:
    recorder.record_tool_call(tool_name="lookup", tool_source="example",
                              arguments={"id": 42}, result={"found": True})
```

## Collection inventory

Standard mode is the default. Fields depend on the backend, framework
and features in use. Minimal mode constructs a new payload at the signing
boundary. Unrecognized payload fields are excluded. It still records the
event type and order, event IDs, timestamps, chain hashes and signatures.

| Data | Standard recording | Minimal recording |
| --- | --- | --- |
| Session and isolation | Session and optional agent IDs, backend description, policy and contract configuration | Session ID, mode, recognized backend and runtime status, numeric contract limits |
| Command steps | Command, supplied thought, output, fingerprints, errors, workspace hash, tool label and optional usage | Index, parent, duration, exit status, timeout, output sizes and cap flags. Stream text is empty |
| Tool calls | Tool name and source, nested arguments and results, optional thought and usage, workspace hash | Index, parent, duration, error and truncation flags. Names and payloads become `[omitted]` |
| Approvals and policy | Requests, decisions, metadata, rules, matched text and rationales | Outcome, action, step, approval timing and timeout where applicable |
| Signals and verdicts | Detection hints, assertion names and details, test hashes and budget outcomes | Known signal kinds, severity, counts, assertion outcomes and budget measurements |
| Sandbox and egress | Runtime details, resources, crash diagnostics, destination, port and decision | Resource metrics, recognized refusal and crash codes, exit status, port and decision. Host and method are withheld |
| Framework callbacks | LangChain tools use command steps. OpenAI Agents tracing can include hashed IDs, labels, states and durations | Reduced step and tool fields, recognized lifecycle states and durations |
| Stop and sidecars | Stop reason, step count, manifest and optional receipt with public key and signed summary | Known stop codes, step count and receipt availability. Exception names and custom reasons are withheld. Existing sidecar formats are unchanged |

The same commands run, operators still see approval requests and detectors
still see their normal inputs. Applications receive the usual observations.
Minimal recording does **not** scrub process memory, workspaces, model
requests, other SDK processors, external logs or copies made by callers.
Lower-level `ChainWriter` and the standalone Rust runner do not use this
Python Recorder option. Keep offline recovery reasons free of private data.

## Limits of pattern matching

Standard mode applies built-in patterns to command and output text,
thoughts, structured tool data and approval events. Add deployment-specific
patterns with `redact_patterns` on the Recorder. Use neutral pattern names
and safe replacements. Recognized sensitive field names such as
`credentials` protect nested string values through dictionaries and lists.
Numbers, booleans, field names and application metadata may still disclose
information. Encoded, fragmented or unfamiliar values can evade matching.
A match can also conceal harmless data. Test with synthetic examples only.

In either mode, counts, time, event sequences, error outcomes and repeated
identifiers can reveal relationships. Review the actual files before
sharing. Keep secrets out of session identifiers and configuration.

## Existing evidence and retention

```sh
agentbox report runs/example.ndjson --minimal --format html -o review.html
agentbox export runs/example.ndjson --minimal -o review.csv
```

These commands only generate unsigned views. They withhold session IDs
as well as content. The report retains timestamps and operational metrics.
CSV keeps the step index, exit status, duration and recognized signals.
Use new file names or stdout. Avoid shell redirection to evidence files.
In Python, pass `minimal=True` to `agentbox.report.build_report_data`.
Verify the original evidence separately using trusted keys.

Bundles, compressed logs and retention archives preserve the original
signed records. A reduced report cannot sanitize a previously created
bundle. Keep full evidence restricted and share a reduced view when the
recipient needs only outcomes. Use minimal capture at the source when
a recipient needs independently verifiable evidence with less content.
Assess file names, receipt identity, public keys and generated bundle
materials separately.

Recorder has no automatic expiration. Set a retention period by data class
before capture. Restrict access to logs, temporary files, reports, backups
and key history. Track copies and honor holds during authorized disposal.
Follow the [retention and restore guide](evidence-retention.md).

Neither mode enables telemetry. External exporters and the proposed
[trace export](https://github.com/Agentboxx-dev/Agentboxx/issues/31) and
[streaming](https://github.com/Agentboxx-dev/Agentboxx/issues/66) require
separate review of destination, consent, fields and retention.
