"""Summarize repeated capture runs and flag regressions against a fixed reference."""

import argparse
from collections import defaultdict
import json
import math
from pathlib import Path
from statistics import median
import sys

from benchmark_capture import THREADS, WARMUP, WORKLOADS


def percentile(values, percent):
    """Nearest rank, without interpolation."""
    return sorted(values)[math.ceil(len(values) * percent / 100) - 1]


def positive(value):
    return type(value) is int and value > 0


def summarize(report):
    count, repeats = report["count"], report["repeats"]
    env = report["environment"]
    if (not all(isinstance(env[field], str) and env[field].strip() for field in (
            "runner_class", "os", "release", "arch", "python", "implementation", "cryptography"))
            or not positive(env["logical_cpus"])):
        raise ValueError("missing runner information")
    if (not isinstance(report["agentboxx"], str) or not report["agentboxx"]
            or report["schema"] != 1 or report["workloads"] != WORKLOADS
            or report["warmup"] != WARMUP or report["environment"]["rayon_threads"] != THREADS):
        raise ValueError("unknown benchmark protocol")
    if not positive(count) or count < 100 or not positive(repeats) or repeats < 5:
        raise ValueError("need at least 100 captures per run and five repeats")
    if report["engines"] not in (["python"], ["native"], ["python", "native"]):
        raise ValueError("invalid engine selection")
    fast = report["agentboxx_fast"]
    if ("native" in report["engines"]) != (isinstance(fast, str) and bool(fast)):
        raise ValueError("native version and engine selection disagree")
    if len(report["runs"]) != len(report["engines"]) * len(WORKLOADS) * repeats:
        raise ValueError("wrong number of runs")
    expected = {(engine, workload, i) for engine in report["engines"]
                for workload in WORKLOADS for i in range(1, repeats + 1)}
    metrics = defaultdict(list)
    for run in report["runs"]:
        engine, workload = run["engine"], run["workload"]
        key = (engine, workload, run["repeat"])
        if not positive(run["repeat"]) or key not in expected:
            raise ValueError("unexpected or duplicate run")
        expected.remove(key)
        samples = run["latency_ns"]
        sizes = [run[name] for name in ("log_bytes", "manifest_bytes", "receipt_bytes")]
        elapsed, peak = run["elapsed_ns"], run["peak_rss_bytes"]
        if (len(samples) != count or not all(map(positive, [elapsed, peak, *sizes, *samples]))
                or sum(samples) > elapsed):
            raise ValueError("invalid timings or resource measurements")
        for p in (50, 95, 99):
            metrics[engine, workload, f"p{p}_ms"].append(percentile(samples, p) / 1e6)
        metrics[engine, workload, "calls_per_s"].append(count * 1e9 / elapsed)
        metrics[engine, workload, "peak_MiB"].append(peak / 2**20)
        metrics[engine, workload, "evidence_bytes"].append(sum(sizes))
    if expected:
        raise ValueError("missing runs")
    return metrics


def budget(metric, values):
    center = median(values)
    mad = median(abs(x - center) for x in values)
    tolerance = max(0.05, 3 * 1.4826 * mad / center)
    if tolerance >= 1:
        raise ValueError(f"unstable baseline for {metric}, repeat on a quieter host")
    direction = -1 if metric == "calls_per_s" else 1
    return center, mad, tolerance, center * (1 + direction * tolerance)


def evaluate(reference, candidate=None):
    baseline = summarize(reference)
    current = None
    if candidate is not None:
        for field in ("environment", "count", "repeats", "engines"):
            if reference[field] != candidate[field]:
                raise ValueError(f"incompatible {field}")
        current = summarize(candidate)
    alerts = []
    print("engine workload metric median MAD tolerance limit candidate verdict")
    for key, values in sorted(baseline.items()):
        metric = key[-1]
        center, mad, tolerance, limit = budget(metric, values)
        result = "- BASELINE"
        if current is not None:
            actual = median(current[key])
            failed = actual < limit if metric == "calls_per_s" else actual > limit
            if failed:
                alerts.append(key)
            result = f"{actual:.4f} {'ALERT' if failed else 'OK'}"
        print(*key, f"{center:.4f} {mad:.4f} {tolerance:.2%} {limit:.4f} {result}")
    if current is None:
        print("\nAcross runs (nearest rank)")
        print("engine workload metric p50 p95 p99")
        for key, values in sorted(baseline.items()):
            if key[-1] in ("peak_MiB", "evidence_bytes", "calls_per_s"):
                print(*key, *(f"{percentile(values, p):.4f}" for p in (50, 95, 99)))
    return int(bool(alerts))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("reference", type=Path)
    parser.add_argument("candidate", type=Path, nargs="?")
    args = parser.parse_args()
    try:
        reference = json.loads(args.reference.read_bytes())
        if not isinstance(reference, dict):
            raise ValueError("expected a reference object")
        candidate = None
        if args.candidate:
            candidate = json.loads(args.candidate.read_bytes())
            if not isinstance(candidate, dict):
                raise ValueError("expected a candidate object")
        return evaluate(reference, candidate)
    except (OSError, KeyError, ValueError, TypeError, OverflowError) as error:
        parser.error(str(error))


if __name__ == "__main__":
    sys.exit(main())
