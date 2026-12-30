# Agentbox CLI reference

Install `agentboxx` with Python 3.10 or newer. Run `agentbox --version` to
identify the installed build. Use `agentbox --help` for the command list
and `agentbox COMMAND --help` for a command's options. `-h` also works.
In the syntax below, brackets mark optional arguments and `|` separates
alternatives. Use one spelling of each flag.

The [local walkthrough](../README.md#record-and-verify-a-local-session)
creates the example log and signing keys. Run the examples from that
checkout with the same home directory. Choose fresh output paths to avoid
overwriting earlier evidence.

| Task | Command |
| --- | --- |
| Try a disposable session | [demo](#agentbox-demo) |
| Prepare receipt keys | [keygen](#agentbox-keygen) |
| Check a log or archive | [verify](#agentbox-verify) |
| Find sessions | [list](#agentbox-list) |
| Inspect a session | [report](#agentbox-report), [replay](#agentbox-replay) |
| Share or store results | [bundle](#agentbox-bundle), [export](#agentbox-export), [compress](#agentbox-compress) |
| Seal an interrupted log | [recover](#agentbox-recover) |
| Check sample redactions | [redact-test](#agentbox-redact-test) |

### Exit codes

Successful commands return 0. Invalid command syntax returns 2 with usage
text. Handled CLI input errors return 3 and print a diagnostic to stderr.
For `verify` and `replay`, use the following verdicts after argument parsing.

| Code | Meaning |
| --- | --- |
| 0 | The selected integrity checks passed. A recovered session can pass even if the task stopped early. |
| 1 | Verification failed. Check the supplied key as well as the evidence. |
| 2 | Required evidence is missing, such as an HMAC manifest or requested receipt. |
| 3 | The check could not run, for example because the log is unreadable or the HMAC key is unavailable. |

## `agentbox demo`

~~~text
agentbox demo
~~~

Runs a scripted local agent, prints its recovery, reports the session and
checks its HMAC log. The workspace and log are temporary. Use Bash and
`python3` on Unix, or Git Bash and `python` on Windows. Commands run on
the host with your privileges. No Docker daemon or model API key is needed.
The command returns the verification code, or 1 if the script did not
reach its final answer despite successful verification.

## `agentbox keygen`

~~~text
agentbox keygen [--dir DIR] [-f|--force]
~~~

Create an Ed25519 keypair **before** starting a recorder. The command writes
`ed25519.key` and `ed25519.pub` under `~/.agentbox` by default and prints
their paths and the public key. It leaves earlier sessions unchanged.

Use a new private directory or reuse a matching pair. An existing private
key causes exit 3 unless you request replacement with `--force`. Keep both
original files safe before replacing anything. If you use `--dir`, point
`AGENTBOX_ED25519_KEY` at that private key before recording and pass the
matching public key to verification. HMAC uses a separate secret.

## `agentbox verify`

~~~text
agentbox verify LOGFILE [-k|--key FILE] [-r|--receipt FILE] [-p|--pubkey FILE_OR_HEX]
~~~

Prints an integrity verdict for a log (`.ndjson` or `.ndjson.gz`) or evidence
archive (`.zip`, `.tar.gz` or `.tgz`). For compressed logs, keep the original
manifest and receipt next to the gzip file.

* **HMAC** checks the record chain, signatures and closing manifest. A
  plain log defaults to this mode. Supply the original hexadecimal key
  file with `--key` or keep it at `~/.agentbox/key`. Readers never create
  a missing key.
* **Ed25519** checks the chain and its signed receipt. Either `--pubkey`
  or `--receipt` selects this mode, even if `--key` is present. The defaults
  for the other input are the adjacent `<session>.receipt.json` file or
  `~/.agentbox/ed25519.pub`. This check works without the HMAC secret.
* **Bundles** can supply the receipt and public key automatically. For an
  independent check, pass a trusted public key obtained separately. A key
  supplied by the archive alone cannot establish who signed it.

~~~bash
agentbox verify runs/demo.ndjson
agentbox verify runs/demo.ndjson --pubkey "$HOME/.agentbox/ed25519.pub"
~~~

See the [log format](log-format.md#verification) for the checks and limits.

## `agentbox list`

~~~text
agentbox list [DIRECTORY]
~~~

Lists `*.ndjson` sessions in `./runs` by default. Rows show the session,
start time, [step total](log-format.md#how-agentbox-list-counts-steps)
and HMAC status. `UNAVAILABLE` means the default key was unusable.
`EMPTY` and `UNREADABLE` describe individual files. The command can return
0 with failed or incomplete rows, or with no logs. Use `verify` to gate on
one session. A missing directory returns 3.

## `agentbox report`

~~~text
agentbox report LOGFILE [-f|--format text|json|html] [--minimal] [-o|--output FILE]
~~~

Summarizes a plain or gzip log. Text is the default. Set `NO_COLOR=1` for
uncolored terminal output. Use `--output` to write a file or `-` for stdout.
JSON distinguishes `open`, `ended` and `interrupted` sessions. A successful
report means the records could be rendered. Verify integrity separately.

Use `--minimal` for an unsigned view without session identifiers, commands,
output text, tool content or custom labels. Use stdout or a new output file.
The original log, sidecars, replay and bundles retain the recorded content.

~~~bash
agentbox report runs/demo.ndjson --format json --output demo.json
~~~

## `agentbox replay`

~~~text
agentbox replay LOGFILE [--plain] [--frame N] [--loop] [--autoplay] [--delay SECONDS]
                       [-k|--key FILE] [-r|--receipt FILE] [-p|--pubkey FILE_OR_HEX]
~~~

Use an uncompressed log. Replay shows the recorded steps and the
[verification verdict](#agentbox-verify) without executing the commands.
The same key and receipt options apply. `--plain` or non-terminal input
or output prints one frame. `--frame` counts from 1.

For interactive playback install `python -m pip install "agentboxx[ui]"`.
`--loop` wraps at the last step. `--autoplay` advances automatically with
a positive `--delay` in seconds (default 1). Press `q` to quit.

~~~bash
agentbox replay runs/demo.ndjson --plain --frame 1
~~~

## `agentbox bundle`

~~~text
agentbox bundle LOGFILE [-o|--output FILE] [-f|--format zip|tar.gz] [-p|--pubkey FILE]
~~~

Packages a plain log, HTML viewer and instructions together with available
artifacts such as the manifest, receipt and public key. It prints the
archive path and contents. The default is `evidence-<session>.zip` beside
the log. Use `--format tar.gz` for a compressed tar archive.

`--pubkey` takes a public key **file** here. The default is
`~/.agentbox/ed25519.pub` if present. Never supply a private key or HMAC
secret. Check the output file list and verify the archive before sharing.

~~~bash
agentbox bundle runs/demo.ndjson --output demo.agentbox.zip
agentbox verify demo.agentbox.zip --pubkey "$HOME/.agentbox/ed25519.pub"
~~~

## `agentbox export`

~~~text
agentbox export LOGFILE [-f|--format csv] [--minimal] [-o|--output FILE]
~~~

Writes CSV to stdout or the selected file. Plain and gzip logs are accepted.
Each `step` row contains its index, command, exit code, duration in milliseconds
and matching signals. Tool calls and policy blocks have no CSV row, so
row counts can differ from `list`. Treat exported commands as untrusted text.

Use `--minimal` to replace commands and unknown signal labels with
`[omitted]` while keeping the CSV columns. Choose stdout or a new file.
See [privacy controls](privacy.md) for the remaining metadata.

~~~bash
agentbox export runs/demo.ndjson --output steps.csv
~~~

## `agentbox compress`

~~~text
agentbox compress LOGFILE
~~~

Writes a gzip copy beside the log, prints both paths and preserves the
original. The CLI looks for a manifest or `session.end` and rejects an
open or already compressed input with exit 3. Check integrity separately.

~~~bash
agentbox compress runs/demo.ndjson
agentbox verify runs/demo.ndjson.gz
~~~

## `agentbox recover`

~~~text
agentbox recover LOGFILE [-k|--key FILE] [--ed25519-key FILE] [--reason REASON]
~~~

**Recovery writes to the supplied paths.** Work on a copy of a stopped
writer's uncompressed log. A verified chain can still describe an unfinished task.

1. Stop the writer and any automated retries. Preserve the entire evidence
   directory, including partial files, with restricted access. Keep signing
   keys separate. Restore free space and write permissions on a trusted local
   filesystem before retrying.
2. Copy the log and **all** matching sidecars to a private working directory
   under their original names. Check the HMAC chain and any expected receipt
   separately with the original keys. If verification already passes for all
   required evidence, leave the files alone.
3. Exit 2 identifies missing evidence. A missing tail can also mean deletion.
   Compare against independent records and authorize recovery before sealing
   the surviving prefix. For corrupt records, a partial manifest, conflicting
   receipt or unexpected terminal history, stop and investigate. Never edit a
   line or discard an existing sidecar to force a pass.
4. Run recovery on the working copy. Verify again and retain both versions.
   Start future work under a new session ID. Never resume the original writer.

For example, on an authorized copy with HMAC evidence only, run each command
separately and review its result before continuing.

~~~bash
agentbox verify review/job.ndjson --key keys/original
agentbox recover review/job.ndjson --key keys/original --reason storage-interruption
agentbox verify review/job.ndjson --key keys/original
~~~

For receipt-backed runs, check with `agentbox verify review/job.ndjson
--pubkey keys/ed25519.pub`. Only a trusted signing host should run recovery
with `--ed25519-key keys/ed25519.key`. The environment and default key
locations also apply. Use the original key if a receipt exists. Recovery
checks that receipt before writing. If the original end explicitly skipped
a receipt, recovery preserves that decision. A missing required receipt
still needs attention even after HMAC verification passes.

| Last signed record | Recovery behavior |
| --- | --- |
| No terminal event | Append one `session.recovered` with the supplied reason (default `interrupted`) and seal the interrupted session. |
| `session.recovered` | Keep the original reason and recovery time. Finish missing sidecars with interrupted status. |
| `session.end` | Preserve the normal terminal record and omit interrupted status when rebuilding a missing manifest. |

Retries reuse matching files. Recovery returns 1 for conflicting or malformed
evidence and 3 for an input or storage error, including lock contention. On
any write error inspect the files again, since a write may have reached disk.
See [finalization failures](log-format.md#if-finalization-fails).

## `agentbox redact-test`

~~~text
agentbox redact-test [--pattern NAME:REGEX] [--sample TEXT] [--patterns-file FILE]
~~~

Test built-in and custom redaction rules with **synthetic data only**.
Unmatched text appears in the output and arguments may enter shell history.
Repeat `--pattern` and `--sample` as needed. The JSON file holds pairs
such as `[["ticket", "CASE-[0-9]+"]]`.

The CLI prints each result and pattern hit counts. It returns 0 if every
sample changed, 2 if any remained unchanged, or 1 for no samples, a missing
patterns file or a pattern argument without a separating colon.

~~~bash
agentbox redact-test --pattern 'ticket:CASE-[0-9]+' --sample 'CASE-123'
~~~
