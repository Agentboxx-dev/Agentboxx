"""Exercise concurrent Recorder sessions in a persistent local worker."""
import argparse
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
import errno
import gc
import json
import os
from pathlib import Path
import platform
import subprocess
import sys
import threading
import time
from unittest.mock import patch
import weakref

from worker_resources import measure

from agentbox import Recorder, RecorderClosedError, __version__
from agentbox.signer import (
    generate_ed25519_keypair, load_ed25519_private_key, load_or_create_key,
    manifest_path, receipt_path, recover_log, verify_log, verify_receipt,
)
from agentbox.workspace import workspace_hash

FAULTS = {
    "end_write": ("append", errno.EIO),
    "manifest_full": ("write_manifest", errno.ENOSPC),
    "receipt_denied": ("write_receipt", errno.EACCES),
}
CASES = ("normal", *FAULTS)


class CheckFailure(Exception):
    """A fixed harness diagnostic safe to include in the measurements."""


def require(condition, message):
    if not condition:
        raise CheckFailure(message)


def interrupt(rec, case, key, private):
    """Inject only into this recorder's writer, leaving concurrent peers alone."""
    method, code = FAULTS[case]
    with patch.object(rec.writer, method, side_effect=OSError(code, "injected")) as fault:
        try:
            rec.close("finished")
        except OSError as error:
            require(error.errno == code and fault.call_count == 1, "unexpected close error")
        else:
            raise CheckFailure("close failure suppressed")
    try:
        rec.close("retry")
    except RuntimeError as error:
        require("finalization failed" in str(error), "wrong retry error")
    else:
        raise CheckFailure("close retried")
    path = rec.log_path
    prefix = path.read_bytes()
    problems, missing = verify_log(path, key)
    require(not problems and bool(missing) == (case != "receipt_denied"), "wrong prefix verdict")
    require(not receipt_path(path).exists(), "premature receipt")
    recover_log(path, key, private)
    require(path.read_bytes().startswith(prefix), "prefix changed")
    files = (path, manifest_path(path), receipt_path(path))
    snapshot = [p.read_bytes() for p in files]
    recover_log(path, key, private)
    require(snapshot == [p.read_bytes() for p in files], "recovery changed sealed evidence")


def verify_session(path, key, public, workspace, name, command, case):
    require(verify_log(path, key) == ([], []), "chain or manifest")
    errors, receipt = verify_receipt(path, receipt_path(path), public)
    require(not errors and receipt["session_id"] == name, "receipt or identity")
    events = [json.loads(line)["event"] for line in path.read_bytes().splitlines()]
    interrupted = case == "end_write"
    terminal = "session.recovered" if interrupted else "session.end"
    require([e["event_type"] for e in events] == ["session.start", "step", terminal], "event order")
    status = "interrupted" if interrupted else None
    manifest = json.loads(manifest_path(path).read_bytes())["payload"]
    require(manifest.get("status") == receipt.get("status") == status, "terminal status")
    start, step, end = (event["data"] for event in events)
    require(start["session_id"] == step["session_id"] == name, "session identity")
    require(step["command"] == command and step["stdout"]["text"] == name, "command separation")
    require(step["step_index"] == 1 and step["exit_code"] == 0, "command failed")
    require(end["reason"] == ("interrupted" if interrupted else "finished"), "close reason")
    marker = workspace / "owner"
    require(list(workspace.iterdir()) == [marker] and marker.read_text() == name, "workspace separation")
    require(step["workspace_hash"] == workspace_hash(str(workspace), use_cache=False), "workspace hash")


def session(root, batch, slot, barrier):
    name = f"b{batch:06d}-w{slot:03d}"
    case = CASES[(batch + slot) % len(CASES)]
    workspace = root / "work" / str(slot)
    keys = root / "keys" / str(slot)
    result = {"id": name, "case": case, "verified": False}
    stage = "initialize"
    try:
        key = bytes.fromhex((keys / "hmac").read_text())
        private = load_ed25519_private_key(keys / "private")
        rec = Recorder(name, workspace=str(workspace), log_dir=str(root / "logs"),
                       key_path=keys / "hmac", ed25519_key_path=keys / "private",
                       require_receipt=True)
        try:
            stage = "overlap"
            barrier.wait(timeout=30)
            stage = "execute"
            command = f"printf %s {name} > owner && printf %s {name}"
            rec.run(command, timeout_s=15)
            stage = "close"
            if case == "normal":
                rec.close("finished")
                rec.close("retry")
            else:
                interrupt(rec, case, key, private)
            try:
                rec.run("printf late")
            except RecorderClosedError:
                pass
            else:
                raise CheckFailure("late dispatch admitted")
        finally:
            # The fault cases already checked that repeated close reports the failure.
            if not rec.closed:
                rec.close("harness_error")
        stage = "verify"
        verify_session(rec.log_path, key, keys / "public", workspace, name, command, case)
        result["verified"] = True
        return result, weakref.ref(rec)
    except Exception as error:
        barrier.abort()
        result.update(stage=stage, error=type(error).__name__)
        if isinstance(error, CheckFailure):
            result["check"] = str(error)
        return result, None


def run_batch(pool, args, batch):
    gate = threading.Barrier(args.workers)
    futures = [pool.submit(session, args.output, batch, i, gate) for i in range(args.workers)]
    results = [future.result() for future in futures]
    gc.collect()
    for result, reference in results:
        if reference is not None and reference() is not None:
            result.update(error="retained_recorder", stage="cleanup")
    return [r for r, _ in results]


def check_limits(sample, report):
    baseline = report.setdefault("baseline", sample)
    growth = sample["descriptors"] - baseline["descriptors"]
    report["peak_rss_bytes"] = sample["peak_rss_bytes"]
    report["max_observed_growth"] = max(report.get("max_observed_growth", 0), growth)
    report["max_observed_children"] = max(report.get("max_observed_children", 0), sample["children"])
    for failure, exceeded in (
        ("peak_rss", sample["peak_rss_bytes"] > report["max_rss_mib"] * 1024**2),
        ("descriptor_growth", growth > report["max_fd_growth"]),
        ("children", sample["children"] > report["max_children"]),
    ):
        if exceeded and failure not in report["errors"]:
            report["errors"].append(failure)


def revision():
    try:
        return subprocess.check_output(
            ["git", "rev-parse", "HEAD"], cwd=Path(__file__).resolve().parents[1],
            stderr=subprocess.DEVNULL, text=True, timeout=5,
        ).strip()
    except (OSError, subprocess.SubprocessError):
        return None


def checkpoint(stream, data):
    stream.write(json.dumps(data, sort_keys=True) + "\n")
    stream.flush()
    os.fsync(stream.fileno())


def exercise(args, report, stream):
    for slot in range(args.workers):
        keys = args.output / "keys" / str(slot)
        generate_ed25519_keypair(keys / "private", keys / "public")
        load_or_create_key(keys / "hmac")
    with ThreadPoolExecutor(max_workers=args.workers) as pool:
        start, wall = time.monotonic(), time.time()
        for batch in range(args.batches):
            due = batch * args.interval_seconds
            time.sleep(max(0, start + due - time.monotonic()))
            elapsed = max(time.monotonic() - start, time.time() - wall)
            if args.interval_seconds and elapsed >= due + args.interval_seconds:
                report["errors"].append("missed_batch")
                break
            results = run_batch(pool, args, batch)
            sample = measure()
            check_limits(sample, report)
            report["batches"] += 1
            report["sessions"] += len(results)
            report["verified"] += sum(r["verified"] for r in results)
            report["failures"] += sum("error" in r for r in results)
            checkpoint(stream, dict(batch=batch, elapsed_seconds=time.monotonic() - start,
                                    started_after_seconds=elapsed,
                                    resources=sample, sessions=results, violations=report["errors"]))
            if report["failures"] or report["errors"]:
                break
        if not report["failures"] and not report["errors"] and args.duration_seconds:
            time.sleep(max(0, start + args.duration_seconds - time.monotonic()))
            if max(time.monotonic() - start, time.time() - wall) >= args.duration_seconds + args.interval_seconds:
                report["errors"].append("missed_finish")
    report["elapsed_seconds"] = time.monotonic() - start
    report["final"] = measure()
    check_limits(report["final"], report)
    if report["verified"] != args.workers * args.batches:
        report["errors"].append("unverified_sessions")


def run(args):
    root = args.output
    root.mkdir(mode=0o700, parents=True, exist_ok=False)
    report = dict(status="running", started_utc=datetime.now(timezone.utc).isoformat(),
                  os=platform.platform(), python=platform.python_version(), agentbox=__version__,
                  revision=revision(), pid=os.getpid(), concurrency=args.workers,
                  descriptor_unit="handles" if os.name == "nt" else "file descriptors",
                  duration_seconds=args.duration_seconds, requested_batches=args.batches,
                  interval_seconds=args.interval_seconds, max_rss_mib=args.max_rss_mib,
                  max_fd_growth=args.max_fd_growth, max_children=args.max_children,
                  batches=0, sessions=0, verified=0, failures=0, skips=0, errors=[])
    start = time.monotonic()
    try:
        with (root / "samples.jsonl").open("x", encoding="utf-8") as stream:
            checkpoint(stream, {"configuration": report})
            measure()
            exercise(args, report, stream)
            report["status"] = "failed" if report["errors"] or report["failures"] else "passed"
    except NotImplementedError:
        report.update(status="skipped", skips=1, errors=["unsupported_platform"])
    except KeyboardInterrupt:
        report.update(status="interrupted")
    except Exception as error:
        report.update(status="failed")
        report["errors"].append(type(error).__name__)
    report.setdefault("elapsed_seconds", time.monotonic() - start)
    report["ended_utc"] = datetime.now(timezone.utc).isoformat()
    with (root / "summary.json").open("x", encoding="utf-8") as stream:
        checkpoint(stream, report)
    print(json.dumps(report, sort_keys=True))
    return {"passed": 0, "skipped": 2, "interrupted": 130}.get(report["status"], 1)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--workers", type=int, default=4)
    length = parser.add_mutually_exclusive_group()
    length.add_argument("--batches", type=int)
    length.add_argument("--duration-seconds", type=int)
    parser.add_argument("--interval-seconds", type=int)
    parser.add_argument("--max-rss-mib", type=int, default=256)
    parser.add_argument("--max-fd-growth", type=int, default=16)
    parser.add_argument("--max-children", type=int, default=0)
    args = parser.parse_args()
    if not 2 <= args.workers <= 64 or args.max_rss_mib < 1 or min(args.max_fd_growth, args.max_children) < 0:
        parser.error("use 2 to 64 workers, positive memory and nonnegative budgets")
    if args.interval_seconds is None:
        args.interval_seconds = 60 if args.duration_seconds is not None else 0
    if args.duration_seconds is not None:
        if args.interval_seconds <= 0 or args.duration_seconds <= 0:
            parser.error("timed runs require positive duration and interval")
        args.batches = (args.duration_seconds - 1) // args.interval_seconds + 1
    if args.batches is None:
        args.batches = 2
    if args.batches < 1 or args.interval_seconds < 0:
        parser.error("use positive batches and a nonnegative interval")
    try:
        return run(args)
    except OSError as error:
        parser.error(f"cannot create or update the run directory ({type(error).__name__})")


if __name__ == "__main__":
    sys.exit(main())
