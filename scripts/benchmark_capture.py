"""Measure synchronous Recorder capture on synthetic data in fresh worker processes."""

import argparse
import importlib.metadata
import json
import os
from pathlib import Path
import platform
import re
import subprocess
import sys
import tempfile
from time import perf_counter_ns

from worker_resources import measure


WORKLOADS = {
    "tool": {"payload_bytes": 1024, "files": 0, "file_bytes": 0},
    "step": {"payload_bytes": 16384, "files": 16, "file_bytes": 4096},
}
WARMUP = 8
THREADS = 2


def worker(engine, workload, count):
    # Only the child imports Agentboxx. Never change another caller's backend.
    if engine == "python":
        sys.modules["_agentbox_fast"] = None
    from agentbox import Recorder, redact, workspace
    from agentbox.signer import (
        generate_ed25519_keypair, load_or_create_key, manifest_path, receipt_path,
        verify_log, verify_receipt,
    )

    if any((module._agentbox_fast is not None) != (engine == "native")
           for module in (redact, workspace)):
        raise RuntimeError(f"Requested {engine} backend unavailable")

    spec = WORKLOADS[workload]
    payload = "password=synthetic ".ljust(spec["payload_bytes"], "x")
    with tempfile.TemporaryDirectory(prefix="capture-") as tmp:
        root = Path(tmp)
        work = root / "workspace"
        work.mkdir()
        for i in range(spec["files"]):
            path = work / f"input-{i}"
            path.write_bytes(b"x" * spec["file_bytes"])
            # Stable workspace, outside the cache's recent-write exclusion.
            os.utime(path, (1609459200, 1609459200))
        key = load_or_create_key(root / "key")
        private, public = generate_ed25519_keypair(root / "private", root / "public")

        def capture(writer, index):
            if workload == "tool":
                writer.record_tool_call(tool_name="lookup", tool_source="builtin",
                                        arguments={"index": index}, result=payload)
            else:
                writer.record_step(command=f"inspect item_{index}", stdout=payload)

        def session(name):
            return Recorder(name, workspace=str(work), log_dir=str(root / "logs"),
                            key_path=root / "key", ed25519_key_path=private, require_receipt=True)

        with session("warmup") as writer:
            for i in range(WARMUP):
                capture(writer, i)
        with session("measured") as writer:
            samples = []
            start = perf_counter_ns()
            for i in range(count):
                before = perf_counter_ns()
                capture(writer, i)
                samples.append(perf_counter_ns() - before)
            elapsed = perf_counter_ns() - start
        resources = measure()
        log = writer.log_path
        receipt = receipt_path(log)
        problems, summary = verify_receipt(log, receipt, public)
        if (problems or not summary or summary["session_id"] != "measured"
                or verify_log(log, key) != ([], [])):
            raise RuntimeError("Evidence verification failed")
        expected = "tool.call" if workload == "tool" else "step"
        events = [json.loads(line)["event"] for line in log.read_bytes().splitlines()]
        calls = [item["data"] for item in events if item["event_type"] == expected]
        if (len(calls) != count or events[-1]["event_type"] != "session.end"
                or events[-1]["data"]["steps"] != count
                or any(not call["redactions"] or not call["workspace_hash"] for call in calls)):
            raise RuntimeError("Capture workload incomplete")
        return {
            "latency_ns": samples, "elapsed_ns": elapsed,
            "peak_rss_bytes": resources["peak_rss_bytes"],
            "log_bytes": log.stat().st_size,
            "manifest_bytes": manifest_path(log).stat().st_size,
            "receipt_bytes": receipt.stat().st_size,
        }


def collect(engines, repeats, count, runner):
    import agentbox

    env = dict(os.environ, RAYON_NUM_THREADS=str(THREADS), PYTHONHASHSEED="0")
    report = {
        "schema": 1,
        "environment": {
            "runner_class": runner, "os": platform.system(), "arch": platform.machine(),
            "release": platform.release().split("-")[0],
            "logical_cpus": os.cpu_count(), "python": platform.python_version(),
            "implementation": platform.python_implementation(),
            "cryptography": importlib.metadata.version("cryptography"),
            "rayon_threads": THREADS,
        },
        "agentboxx": agentbox.__version__,
        "agentboxx_fast": importlib.metadata.version("agentboxx-fast") if "native" in engines else None,
        "workloads": WORKLOADS, "warmup": WARMUP, "count": count, "repeats": repeats,
        "engines": engines, "runs": [],
    }
    for repeat in range(repeats):
        for workload in WORKLOADS:
            for engine in (engines[::-1] if repeat % 2 else engines):
                result = subprocess.check_output(
                    [sys.executable, str(Path(__file__).resolve()), "--worker", workload,
                     "--engine", engine, "--count", str(count)],
                    env=env, timeout=300,
                )
                report["runs"].append(dict(repeat=repeat + 1, engine=engine, workload=workload,
                                           **json.loads(result)))
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--engine", choices=("python", "native", "both"), default="python")
    parser.add_argument("--output", type=Path)
    parser.add_argument("--runner-class", help="Public hardware/OS/storage class, never a host identifier")
    parser.add_argument("--count", type=int, default=128)
    parser.add_argument("--repeats", type=int, default=7)
    parser.add_argument("--worker", choices=WORKLOADS, help=argparse.SUPPRESS)
    args = parser.parse_args()
    if args.count < 1 or args.repeats < 1:
        parser.error("counts must be positive")
    if args.worker:
        print(json.dumps(worker(args.engine, args.worker, args.count)))
        return
    if not args.output or args.output.exists():
        parser.error("choose a new --output file")
    if not re.fullmatch(r"[a-z0-9][a-z0-9-]{0,47}", args.runner_class or ""):
        parser.error("specify a public --runner-class using lowercase letters, digits and hyphens")
    engines = ["python", "native"] if args.engine == "both" else [args.engine]
    try:
        report = collect(engines, args.repeats, args.count, args.runner_class)
    except importlib.metadata.PackageNotFoundError as exc:
        parser.error(f"missing distribution: {exc.name}")
    with args.output.open("x", encoding="utf-8", newline="\n") as stream:
        json.dump(report, stream, indent=2)
        stream.write("\n")
    print(f"Verified {len(report['runs'])} runs with {args.count} captures each")


if __name__ == "__main__":
    main()
