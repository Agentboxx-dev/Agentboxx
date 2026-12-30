"""CI runs the same worker and evidence checks as the long qualification."""
import json
import os
from pathlib import Path
import subprocess
import sys
from types import SimpleNamespace

import pytest

from agentbox.signer import manifest_path, receipt_path, verify_log, verify_receipt

ROOT = Path(__file__).resolve().parents[1]
SCRIPTS = ROOT / "scripts"
supported = pytest.mark.skipif(sys.platform not in ("win32", "linux"), reason="OS metrics unavailable")


@pytest.fixture
def soak(monkeypatch):
    monkeypatch.syspath_prepend(str(SCRIPTS))
    import soak_sessions
    return soak_sessions


def invoke(root, *options):
    env = os.environ.copy()
    env["PYTHONPATH"] = str(ROOT / "src")
    env.pop("AGENTBOX_ED25519_KEY", None)
    return subprocess.run(
        [sys.executable, str(SCRIPTS / "soak_sessions.py"), "--output", str(root), *options],
        cwd=root.parent, env=env, text=True, capture_output=True, timeout=90,
    )


@supported
def test_concurrent_sessions_release_resources_and_keep_evidence_separate(tmp_path):
    root = tmp_path / "worker"
    completed = invoke(root, "--batches", "2")
    if completed.returncode:
        if not completed.stdout.strip():
            pytest.fail(f"soak worker exited {completed.returncode} without a summary")
        failed = json.loads(completed.stdout)
        pytest.fail(f"soak worker exited {completed.returncode}: " + json.dumps({
            key: failed.get(key) for key in (
                "errors", "batches", "verified", "failures", "max_observed_children",
                "max_observed_growth", "peak_rss_bytes", "final",
            )
        }))
    report = json.loads((root / "summary.json").read_bytes())
    assert report == json.loads(completed.stdout)
    assert report["os"] and report["elapsed_seconds"] > 0
    assert report["status"] == "passed" and not report["errors"]
    assert report["failures"] == report["skips"] == 0
    assert report["verified"] == report["sessions"] == 8
    assert report["batches"] == 2 and report["concurrency"] == 4
    assert 0 < report["peak_rss_bytes"] <= report["max_rss_mib"] * 1024**2
    assert report["max_observed_growth"] <= report["max_fd_growth"]
    assert report["max_observed_children"] == 0
    config, *samples = map(json.loads, (root / "samples.jsonl").read_bytes().splitlines())
    assert config["configuration"]["pid"] == report["pid"]
    assert len(samples) == 2
    assert not list((root / "logs").glob(".agentbox-*"))
    assert len(list((root / "logs").iterdir())) == 24
    for batch, sample in enumerate(samples):
        assert sample["batch"] == batch and not sample["violations"]
        assert sample["resources"]["children"] == 0
        assert sample["resources"]["descriptors"] > 0
        assert {r["case"] for r in sample["sessions"]} == {
            "normal", "end_write", "manifest_full", "receipt_denied",
        }
        for slot, item in enumerate(sample["sessions"]):
            assert item["verified"] and item["id"] == f"b{batch:06d}-w{slot:03d}"
            log = root / "logs" / (item["id"] + ".ndjson")
            keys = root / "keys" / str(slot)
            other = root / "keys" / str((slot + 1) % 4)
            assert verify_log(log, bytes.fromhex((keys / "hmac").read_text())) == ([], [])
            assert verify_receipt(log, receipt_path(log), keys / "public")[0] == []
            assert verify_log(log, bytes.fromhex((other / "hmac").read_text()))[0]
            assert verify_receipt(log, receipt_path(log), other / "public")[0]
            manifest = json.loads(manifest_path(log).read_bytes())["payload"]
            assert manifest["records"] == 3
            assert (manifest.get("status") == "interrupted") == (item["case"] == "end_write")


@supported
def test_budget_failure_reports_measurements_and_stops(tmp_path):
    root = tmp_path / "budget"
    completed = invoke(root, "--max-rss-mib", "1")
    assert completed.returncode == 1
    report = json.loads(completed.stdout)
    assert report["status"] == "failed" and "peak_rss" in report["errors"]
    assert report["batches"] == 1 and report["verified"] == 4
    assert report["peak_rss_bytes"] > 1024**2
    summary = (root / "summary.json").read_bytes()
    assert invoke(root).returncode != 0
    assert (root / "summary.json").read_bytes() == summary


@pytest.mark.parametrize("handles,children,expected", [
    (116, 0, []), (117, 0, ["descriptor_growth"]), (100, 1, ["children"]),
])
def test_cleanup_budgets_are_inclusive(soak, handles, children, expected):
    report = dict(max_rss_mib=1, max_fd_growth=16, max_children=0,
                  baseline={"descriptors": 100}, errors=[])
    soak.check_limits(dict(peak_rss_bytes=1024**2, descriptors=handles, children=children), report)
    assert report["errors"] == expected


windows = pytest.mark.skipif(sys.platform != "win32", reason="Windows process snapshot")


@windows
def test_windows_snapshot_excludes_children_of_previous_pid_owner(soak, monkeypatch):
    import worker_resources as resources

    # Two processes inherited the same numeric parent PID from an earlier
    # worker. A third was created in the same clock tick as this worker.
    kernel = resources.kernel
    worker = kernel.GetCurrentProcess()
    started = {worker: 100, 11: 98, 12: 99, 13: 100}
    entries = iter([11, 12, 13])
    closed = []

    def advance(snapshot, entry):
        pid = next(entries, None)
        if pid is None:
            resources.ct.set_last_error(18)  # ERROR_NO_MORE_FILES
            return False
        entry._obj.pid = pid
        entry._obj.parent = os.getpid()
        return True

    def times(handle, created, *unused):
        created._obj.dwLowDateTime = started[handle]
        return True

    monkeypatch.setattr(kernel, "CreateToolhelp32Snapshot", lambda flags, pid: 99)
    monkeypatch.setattr(kernel, "Process32FirstW", advance)
    monkeypatch.setattr(kernel, "Process32NextW", advance)
    monkeypatch.setattr(kernel, "OpenProcess", lambda access, inherit, pid: pid)
    monkeypatch.setattr(kernel, "GetProcessTimes", times)
    monkeypatch.setattr(kernel, "WaitForSingleObject", lambda handle, timeout: 258)
    monkeypatch.setattr(kernel, "CloseHandle", closed.append)
    assert resources.measure()["children"] == 1
    assert sorted(closed) == [11, 12, 13, 99]


@windows
@pytest.mark.parametrize("stage", ["open", "times", "wait"])
def test_windows_child_inspection_failure_is_not_a_pass(soak, monkeypatch, stage):
    import worker_resources as resources

    kernel = resources.kernel
    closed = []

    def fail(*args):
        resources.ct.set_last_error(5)  # ERROR_ACCESS_DENIED
        return 0xFFFFFFFF if stage == "wait" else 0

    monkeypatch.setattr(kernel, "OpenProcess", fail if stage == "open" else lambda *args: 42)
    monkeypatch.setattr(kernel, "GetProcessTimes", fail if stage == "times" else lambda *args: True)
    monkeypatch.setattr(kernel, "WaitForSingleObject", fail)
    monkeypatch.setattr(kernel, "CloseHandle", closed.append)
    with pytest.raises(OSError) as exc:
        resources._live_child(123, 0)
    assert exc.value.winerror == 5
    assert closed == ([] if stage == "open" else [42])


@windows
def test_windows_process_disappeared_after_snapshot(soak, monkeypatch):
    import worker_resources as resources

    def missing(*args):
        resources.ct.set_last_error(87)  # ERROR_INVALID_PARAMETER
        return None

    monkeypatch.setattr(resources.kernel, "OpenProcess", missing)
    assert not resources._live_child(123, 0)


@windows
def test_windows_child_lifetime(soak):
    import worker_resources as resources

    # Block on stdin so the child cannot exit before the first sample.
    with subprocess.Popen([sys.executable, "-c", "import sys; sys.stdin.read()"],
                          stdin=subprocess.PIPE) as child:
        try:
            assert resources.measure()["children"] >= 1
        finally:
            child.stdin.close()
        assert child.wait(timeout=30) == 0
        # Simulate a snapshot row for the now-exited process.
        assert not resources._live_child(child.pid, 0)


def test_missing_metrics_never_count_as_a_pass(tmp_path, monkeypatch, soak):
    def unavailable():
        raise NotImplementedError
    monkeypatch.setattr(soak, "measure", unavailable)
    root = tmp_path / "unsupported"
    monkeypatch.setattr(sys, "argv", ["soak", "--output", str(root)])
    assert soak.main() == 2
    report = json.loads((root / "summary.json").read_bytes())
    assert report["status"] == "skipped" and report["skips"] == 1 and report["verified"] == 0


@pytest.mark.parametrize("pause", [False, True])
def test_timed_schedule_requires_every_batch_and_full_duration(tmp_path, monkeypatch, soak, pause):
    # Exercise the scheduler without sleeping in CI or asserting a real soak result.
    now = 0

    def sleep(delay):
        nonlocal now
        now += delay + (60 if pause and delay else 0)

    def batch(pool, args, number):
        return [{"verified": True} for _ in range(args.workers)]

    root = tmp_path / "clock"
    clock = SimpleNamespace(monotonic=lambda: now, time=lambda: now, sleep=sleep)
    monkeypatch.setattr(soak, "time", clock)
    monkeypatch.setattr(soak, "measure", lambda: dict(peak_rss_bytes=100, descriptors=4, children=0))
    monkeypatch.setattr(soak, "run_batch", batch)
    monkeypatch.setattr(sys, "argv", ["soak", "--output", str(root), "--duration-seconds", "121"])
    assert soak.main() == (1 if pause else 0)
    report = json.loads((root / "summary.json").read_bytes())
    assert report["requested_batches"] == 3
    if pause:
        assert report["batches"] == 1 and "missed_batch" in report["errors"]
    else:
        assert report["elapsed_seconds"] == 121 and report["batches"] == 3


@supported
def test_receipt_failure_is_reported_for_every_session(tmp_path, monkeypatch, soak):
    root = tmp_path / "bad-receipts"
    monkeypatch.setattr(soak, "verify_receipt", lambda *args: (["invalid receipt"], None))
    monkeypatch.setattr(sys, "argv", ["soak", "--output", str(root)])
    assert soak.main() == 1
    report = json.loads((root / "summary.json").read_bytes())
    assert report["failures"] == 4 and report["verified"] == 0
    sample = json.loads((root / "samples.jsonl").read_bytes().splitlines()[-1])
    assert all(item["stage"] == "verify" and not item["verified"] for item in sample["sessions"])


@pytest.mark.parametrize("options", [
    ["--workers", "1"], ["--batches", "0"], ["--duration-seconds", "0"],
    ["--duration-seconds", "10", "--interval-seconds", "0"],
    ["--max-fd-growth", "-1"], ["--max-children", "-1"],
])
def test_invalid_configuration_does_not_start(tmp_path, monkeypatch, soak, options):
    root = tmp_path / "unused"
    monkeypatch.setattr(sys, "argv", ["soak", "--output", str(root), *options])
    with pytest.raises(SystemExit) as exit_info:
        soak.main()
    assert exit_info.value.code == 2 and not root.exists()
