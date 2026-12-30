# Recorder capture performance

Use this procedure to compare the same workload on a matched Linux or
Windows runner. It measures synchronous capture of an existing action.
It excludes model, network, sandbox and command execution time. The Python
Recorder still signs the evidence in both modes. The optional native wheel
accelerates redaction and workspace hashing.

The [Windows measurements](performance/windows.md) include the reference
and unchanged-code repeats. Use them to exercise the tooling. Collect a
separate baseline on your dedicated runner before enforcing a release gate.

## Reproduce

From the repository root, use a fresh virtual environment and a pinned
checkout. For the published example use CPython 3.14.0 on Windows 11 x64.

```sh
python -m pip install -e ".[dev]" "cryptography==51.0.1" "agentboxx-fast==0.1.1"
python -m pip check
python scripts/benchmark_capture.py --engine both --runner-class win11-i3-1215u-ntfs --count 128 --repeats 7 --output reference.json
python scripts/capture_budget.py reference.json
```

Use a new output filename each time. Set the class to a public description
of your own hardware, storage and OS. Never put a hostname, customer name,
asset tag or path in the label. For base-only installs omit the accelerator
and use `--engine python`. Selecting `native` or `both` requires the extension.
The Python worker excludes it before importing the recorder. Each worker
checks the backend selected by both modules. The parent alternates engine
order each repetition and runs one child at a time.

## Workload and measurement boundaries

| Workload | Input per call | Workspace |
| --- | --- | --- |
| `tool` | `record_tool_call` with an indexed lookup and 1,024-byte ASCII result | Empty |
| `step` | `record_step` with an indexed command label and 16,384-byte ASCII stdout | 16 unchanged files of 4,096 bytes each |

Each payload contains a synthetic assignment to exercise redaction. The
step workspace uses fixed old modification times to exercise normal cache
reuse. The process warms up on eight calls in a separate session. It times
each measured call with `perf_counter_ns`, including detection, hashing,
redaction, signing and synchronous writes. Throughput is the call count
divided by measured loop wall time. Neither timer includes worker startup,
fixture creation, opening or closing the recorder, or verification.

After close, the [PROD-005 monitor](../scripts/worker_resources.py) reads
the process lifetime high-water memory mark, including startup, warmup and
sealing. Windows reports peak working set and Linux reports VmHWM. Storage
is the sum of logical log, manifest and receipt bytes for the measured
session. It excludes keys, workspace, warmup, allocation overhead and
backups. A worker checks the signed log, manifest, receipt, session identity,
event count, terminal event, redaction and workspace hash before returning
measurements. Temporary evidence and generated keys stay out of the report.

## Regression decision

Freeze the accepted reference. On the candidate revision, repeat the same
benchmark command with `--output candidate.json`. Record both source
commits and wheel versions. Match processor, filesystem, power policy,
thread count, interpreter, dependencies and background load. The comparison
checks recorded environment and workload fields. The operator must check
conditions the script cannot observe.

Before using a dedicated runner for release decisions, rerun the reference
revision as a control. Require that comparison to pass. If it alerts,
investigate the runner and repeat the control before judging any candidate.
Keep the original measurements and limits during investigation.

```sh
python scripts/capture_budget.py reference.json candidate.json
python -m pytest -q -s tests/test_capture_budget.py::test_controlled_regression_alert
```

1. Require at least five complete repetitions and 100 timed calls per
   run. For each engine and workload compute the nearest-rank p50, p95 and
   p99 within each run. For each metric, including calls/s, peak MiB and
   evidence bytes, compare the median across runs.
2. For a baseline median **M**, let **D** be the median absolute distance
   of the run values from M. Set the fractional allowance to
   `max(0.05, 3 × 1.4826 × D / M)`. The 5% floor avoids reacting to tiny
   changes when dispersion is near zero. The scaled deviation accommodates
   measured variation. This operating rule provides no statistical confidence guarantee.
   An allowance of 100% or more invalidates the baseline.
3. Flag latency, peak memory or evidence size above `M × (1 + allowance)`
   and throughput below `M × (1 - allowance)`. Equality passes. Use the
   unrounded limits computed from reference data. A candidate never sets
   its own allowance.
4. Exit 0 indicates a valid summary or a comparison within limits. Exit 1
   means at least one `ALERT`. Exit 2 means invalid or incomparable input.
   Preserve a failing sample. Recheck conditions and repeat the complete
   candidate run on the same dedicated runner. Hold release for a repeated
   breach of the same metric until investigated and reviewed. A mismatch
   or an inconsistent repeat needs investigation before clearance.

The controlled fixture first compares identical samples, then doubles only
the tool latencies and loop time. It requires exit 1 and exactly four
alerts, covering the three latency percentiles and throughput. Shared CI
tests the policy and real capture paths without enforcing machine-specific
timings. Do not adjust detector thresholds to clear a performance alert.
The [72-hour resource qualification](session-soak.md) is a separate check.
