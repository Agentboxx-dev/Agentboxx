"""Offline budget fixtures and a small signed capture smoke test. No wall-clock gates."""

from copy import deepcopy
import json
from pathlib import Path
import subprocess
import sys

import pytest


SCRIPTS = Path(__file__).resolve().parents[1] / "scripts"


@pytest.fixture
def policy(monkeypatch):
    monkeypatch.syspath_prepend(str(SCRIPTS))
    import capture_budget
    return capture_budget


@pytest.fixture
def baseline(policy):
    return {
        "schema": 1, "engines": ["python"], "agentboxx": "fixture", "agentboxx_fast": None,
        "environment": dict(runner_class="fixture", os="Linux", release="6", arch="x86_64",
                            logical_cpus=4, python="3.12", implementation="CPython",
                            cryptography="fixture", rayon_threads=policy.THREADS),
        "warmup": policy.WARMUP, "workloads": policy.WORKLOADS, "count": 100, "repeats": 5,
        "runs": [
            dict(engine="python", workload=name, repeat=i, latency_ns=[1_000_000] * 100,
                 elapsed_ns=100_000_000, peak_rss_bytes=2**24, log_bytes=900,
                 manifest_bytes=40, receipt_bytes=60)
            for name in policy.WORKLOADS for i in range(1, 6)
        ],
    }


def test_nearest_rank_and_variance(policy):
    samples = list(range(100, 0, -1))
    assert [policy.percentile(samples, p) for p in (50, 95, 99)] == [50, 95, 99]
    median, mad, tolerance, limit = policy.budget("p95_ms", [9, 10, 10, 11, 99])
    assert (median, mad) == (10, 1)
    assert tolerance == pytest.approx(0.44478)
    assert limit == pytest.approx(14.4478)
    with pytest.raises(ValueError, match="unstable"):
        policy.budget("calls_per_s", [1, 2, 4, 6, 7])


def test_controlled_regression_alert(tmp_path, baseline):
    # Double every measured tool duration in the candidate only.
    reference = tmp_path / "reference.json"
    candidate = tmp_path / "candidate.json"
    reference.write_text(json.dumps(baseline))
    changed = deepcopy(baseline)
    for run in changed["runs"]:
        if run["workload"] == "tool":
            run["latency_ns"] = [2 * x for x in run["latency_ns"]]
            run["elapsed_ns"] *= 2
    candidate.write_text(json.dumps(changed))
    cmd = [sys.executable, str(SCRIPTS / "capture_budget.py"), str(reference)]
    control = subprocess.run(cmd + [str(reference)], capture_output=True, text=True, check=True)
    assert "ALERT" not in control.stdout
    regression = subprocess.run(cmd + [str(candidate)], capture_output=True, text=True)
    alerts = [row for row in regression.stdout.splitlines() if row.endswith("ALERT")]
    assert regression.returncode == 1
    assert {tuple(row.split()[:3]) for row in alerts} == {
        ("python", "tool", name) for name in ("p50_ms", "p95_ms", "p99_ms", "calls_per_s")
    }
    print(*alerts, sep="\n")


def test_resources_and_boundary(policy, baseline, capsys):
    candidate = deepcopy(baseline)
    for run in candidate["runs"]:
        run["log_bytes"] += 50
    assert policy.evaluate(baseline, candidate) == 0  # exactly at 5%
    for run in candidate["runs"]:
        run["log_bytes"] += 1
        run["peak_rss_bytes"] *= 2
    assert policy.evaluate(baseline, candidate) == 1
    rows = [line.split()[2] for line in capsys.readouterr().out.splitlines() if line.endswith("ALERT")]
    assert sorted(rows) == ["evidence_bytes"] * 2 + ["peak_MiB"] * 2


@pytest.mark.parametrize("fault", ["host", "duplicate", "missing", "short", "negative", "elapsed", "repeats"])
def test_incomparable_or_incomplete_data_fails(policy, baseline, fault):
    changed = deepcopy(baseline)
    runs = changed["runs"]
    if fault == "host":
        changed["environment"]["runner_class"] = "different"
    elif fault == "duplicate":
        runs[1] = runs[0]
    elif fault == "missing":
        runs.pop()
    elif fault == "short":
        runs[0]["latency_ns"].pop()
    elif fault == "negative":
        runs[0]["peak_rss_bytes"] = -1
    elif fault == "elapsed":
        runs[0]["elapsed_ns"] = 1
    else:
        changed["repeats"] = 1
    with pytest.raises(ValueError):
        policy.evaluate(baseline, changed)


@pytest.mark.skipif(sys.platform not in ("linux", "win32"), reason="PROD-005 worker metrics")
def test_verified_python_capture_and_sanitized_output(tmp_path):
    output = tmp_path / "raw.json"
    cmd = [sys.executable, str(SCRIPTS / "benchmark_capture.py"), "--output", str(output),
           "--runner-class", "ci", "--count", "3", "--repeats", "1"]
    subprocess.run(cmd, check=True, timeout=90)
    raw = output.read_bytes()
    report = json.loads(raw)
    assert not any(value in raw for value in (b"password", b"synthetic", b"session_id", b"private"))
    assert report["engines"] == ["python"]
    assert {run["workload"] for run in report["runs"]} == {"step", "tool"}
    for run in report["runs"]:
        assert len(run["latency_ns"]) == 3
        assert run["elapsed_ns"] >= sum(run["latency_ns"]) > 0
        assert run["log_bytes"] > run["receipt_bytes"] > 0
    assert subprocess.run(cmd, capture_output=True).returncode == 2
    assert output.read_bytes() == raw
