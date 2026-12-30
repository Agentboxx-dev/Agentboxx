# Windows capture measurements

**Advisory only.** This machine also ran the independent 72-hour
qualification. Repeated measurements of the same code crossed several
limits. An alert here indicates a measurement to investigate. No change
in product performance can be inferred from these samples.

## Inputs

- Agentboxx source at [0d51040](https://github.com/Agentboxx-dev/Agentboxx/commit/0d510401742db6eaf557ea4c9b37b3d5fbdc03b5),
  reporting 0.5.1. The harness in this change ran against that checkout's
  `src` tree. No product files changed across measurements.
- Windows 11 AMD64, Intel Core i3-1215U, eight logical processors visible,
  local NTFS temporary storage, CPython 3.14.0 and cryptography 51.0.1.
  The optional extension used the [approved Windows wheel](../releases/prod-002.sha256)
  for agentboxx-fast 0.1.1. Child processes used two Rayon threads and
  `PYTHONHASHSEED=0`.
- Each batch has seven independent workers per engine and workload, each
  with eight warmup calls and 128 measured calls. That gives 28 measured
  sessions and 3,584 timed calls per batch. The same host ran all batches
  sequentially. Background activity and processor frequency were uncontrolled.
- The raw files contain only environment and workload descriptions,
  iteration indices, timings and byte counts. Each latency sample is in
  nanoseconds. JSON whitespace was compacted for review.

## Reference

Run the following from the repository root. See the
[workload definitions and collection commands](../performance.md#reproduce)
for new measurements.

```sh
python scripts/capture_budget.py docs/performance/reference.json
```

Each column is the median of seven run-level values. The latency columns
summarize percentiles calculated separately within each run.

| Path | Workload | p50 ms | p95 ms | p99 ms | Calls/s | Peak MiB | Evidence bytes |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Python | Tool | 22.9201 | 27.8264 | 30.1679 | 42.9448 | 37.5234 | 219,824 |
| Native | Tool | 22.9105 | 27.0993 | 30.7502 | 43.4723 | 39.3281 | 219,819 |
| Python | Step | 34.6846 | 42.6983 | 48.2845 | 28.3464 | 37.8359 | 2,304,599 |
| Native | Step | 30.7846 | 35.8974 | 40.8366 | 32.1777 | 39.4727 | 2,304,597 |

The report also prints p50, p95 and p99 across runs for resource use
and throughput. With seven repetitions the nearest-rank p95 and p99 both
select the maximum. Within each 128-call run p99 selects the second
slowest call. These tails are sensitive to scheduling and storage stalls.

## Reference alert limits

The [comparison rule](../performance.md#regression-decision) gives the
following one-sided limits. Display values are rounded. The command
computes limits from the raw reference without rounding.

| Path | Workload | Max p50 ms | Max p95 ms | Max p99 ms | Min calls/s | Max peak MiB | Max evidence bytes |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Python | Tool | 24.0661 | 32.0563 | 35.3709 | 40.7976 | 39.3996 | 230,815.20 |
| Native | Tool | 24.1697 | 32.3401 | 42.1139 | 41.2987 | 41.2945 | 230,809.95 |
| Python | Step | 36.4188 | 48.7206 | 64.5052 | 26.7024 | 39.7277 | 2,419,828.95 |
| Native | Step | 33.4422 | 37.6923 | 46.2923 | 29.0554 | 41.4463 | 2,419,826.85 |

## Unchanged-code controls

The [reference](reference.json) yielded allowances from 5% to 36.95%.
The [first repeat](repeat.json) crossed 7 of 24 limits. The
[confirmation](confirmation.json) crossed 15, including all seven from
the first repeat. Both commands below therefore exit 1.

```sh
python scripts/capture_budget.py docs/performance/reference.json docs/performance/repeat.json
python scripts/capture_budget.py docs/performance/reference.json docs/performance/confirmation.json
```

| Path | Workload | Metrics outside limits in both controls |
| --- | --- | --- |
| Python | Tool | Throughput, p95 and p99 latency |
| Native | Tool | None |
| Python | Step | Throughput and p50 latency |
| Native | Step | p95 and p99 latency |

All memory and storage measurements compared within budget. With the
same source in all three batches, even a repeated timing alert here
cannot establish a code regression. This host failed the stability check
for release gating. Collect a fresh reference and a passing unchanged-code
control on a dedicated runner before evaluating release candidates.
