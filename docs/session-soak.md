# Concurrent session qualification

Use a clean, pinned checkout on a dedicated Linux or Windows host with Python
3.10 or later, Bash (Git Bash on Windows) and an editable Agentboxx install.
Run `python -m pip install -e ".[dev]"` in a fresh virtual environment.
Use local storage with the [recorder's filesystem support](log-format.md#if-finalization-fails).
Allow enough free space for 17,280 logs and their manifests and receipts.

The harness runs fixed, generated shell commands as the current user. It
exercises local execution, signing, shutdown and storage recovery. It cannot
qualify a sandbox, an SDK integration, an arbitrary workload or a remote
filesystem. Use a host without production credentials.

## Short check

```sh
python -m pytest -q tests/test_session_soak.py
python scripts/soak_sessions.py --output runs/short --workers 4 --batches 2
```

The existing Linux and Windows pytest jobs exercise the short run. The
standalone command retains the artifacts for inspection. Each invocation
requires a **new private output directory**. Restrict the parent directory
on Windows. Never upload `keys/`, the full run directory or raw logs.

## 72-hour run for PROD-005

Start from the repository root. Keep the worker running and the machine
awake for the entire window. Run this separately from pull request CI.

```sh
python scripts/soak_sessions.py --output runs/qualification --duration-seconds 259200 --workers 4 --interval-seconds 60 --max-rss-mib 256 --max-fd-growth 16 --max-children 0
```

The schedule starts one batch every minute, including at time zero. Each
batch opens four recorders and waits at a barrier before dispatch. Each
worker slot has separate test keys and a workspace. Each session has a
unique ID and log. Slots rotate between normal close, failed terminal
append, a simulated full disk at manifest publication, and permission loss
at receipt publication. Faults affect one writer instance at a time and
never fill the host disk or change its permissions.

The worker verifies the surviving prefix, repeats close and recovery where
applicable, rejects late commands, and checks each chain, manifest, Ed25519
receipt, terminal status, step identity, output and workspace marker. It
also checks recorder release after garbage collection. A failed check stops
the run after that batch. Fix the cause and use a fresh output directory.
Do not combine separate runs or count skipped cases as passes.

| Budget | Measurement |
| --- | --- |
| 256 MiB peak resident memory | OS high-water mark for the Python worker, including startup. Excludes child memory. |
| At most 16 additional descriptors or handles | Compare the post-batch count with the first completed batch, after the thread pool warms up. |
| Zero remaining direct child processes | Sample after every batch and again after the pool exits. |

Linux uses procfs. Windows uses process counters, handle counts and a
process snapshot. Windows can [reuse a parent process ID](https://learn.microsoft.com/en-us/windows/win32/cimwin32prov/win32-process#properties).
For each matching parent ID, the monitor excludes processes created before
the worker and processes that have exited. A live process with the same
creation timestamp as the worker counts as a child. The monitor checks
immediately, with no grace period. Access denial or a failed timing or
liveness query fails the measurement.

Descriptor and child counts measure cleanup after work.
They exclude transient peaks and cannot detect reparented descendants.
These thresholds are qualification criteria for this workload. They do
not impose production limits.

## Inspect results

`samples.jsonl` starts with the run configuration and records each completed
batch with elapsed seconds, resource measurements, session outcomes and
budget violations. Each line is flushed and synced. `summary.json` records
the final status, UTC times, OS, Python and Agentboxx versions, Git revision
when available, observed maxima, skips and failures. Both reports are local
diagnostics. The signed evidence lives separately in `logs/`.

For the 72-hour qualification require **all** of the following.

- The expected Git revision and configuration match the pinned run.
- Exit code 0, status `passed` and elapsed time of at least 259,200 seconds.
- 4,320 complete batches and 17,280 sessions verified with no failures,
  skips, missed batches or resource violations.
- Review the per-batch measurements for growth before publishing an approved
  summary. Retain the private evidence according to the operator's policy.

Exit 1 means a failed check. Exit 2 indicates unsupported measurements or
a CLI/setup error. An interrupt can return 130. A missing, partial or
interrupted summary never establishes a pass. Preserve the artifacts and
follow [offline recovery](cli.md#agentbox-recover) if necessary. A repaired
log cannot turn an interrupted qualification into a successful one.
