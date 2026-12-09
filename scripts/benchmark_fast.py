#!/usr/bin/env python3
"""Reproducible benchmark comparing pure-Python vs _agentbox_fast (Issue #118)."""
import shutil
import tempfile
import time
from pathlib import Path

import agentbox.redact as rd
import agentbox.workspace as ws


def bench(fn, runs=3):
    best = float("inf")
    out = None
    for _ in range(runs):
        t0 = time.perf_counter()
        out = fn()
        best = min(best, time.perf_counter() - t0)
    return best, out


def main() -> int:
    fast_ws = ws._agentbox_fast
    fast_rd = rd._agentbox_fast
    if fast_ws is None or fast_rd is None:
        print("ERROR: _agentbox_fast not installed. Build with: cd rust/agentbox-fast && maturin develop --release")
        return 1

    tmp = Path(tempfile.mkdtemp(prefix="agentbox_bench_"))
    try:
        for d in range(20):
            sub = tmp / f"pkg_{d}"
            sub.mkdir()
            for f in range(100):
                (sub / f"mod_{f}.py").write_text(f"# file {d}/{f}\nVALUE = {d * 100 + f}\n")

        ws._agentbox_fast = None
        t_py_ws, h_py = bench(lambda: ws.workspace_hash(str(tmp), use_cache=False))
        ws._agentbox_fast = fast_ws
        t_rs_ws, h_rs = bench(lambda: ws.workspace_hash(str(tmp), use_cache=False))
        assert h_py == h_rs, f"hash mismatch: {h_py} != {h_rs}"

        gh = "ghp" + "_" + "a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8"
        chunk = f"INFO step ok password=abcde Authorization: Bearer {gh} DB_PASSWORD=secretpass99\n"
        payload = chunk * 20_000  # ~1.9 MB

        rd._agentbox_fast = None
        t_py_rd, (o_py, c_py) = bench(lambda: rd.redact(payload))
        rd._agentbox_fast = fast_rd
        t_rs_rd, (o_rs, c_rs) = bench(lambda: rd.redact(payload))
        assert o_py == o_rs and c_py == c_rs

        print(f"workspace_hash (2,000 files, uncached): Python={t_py_ws*1000:.1f}ms  Rust={t_rs_ws*1000:.1f}ms  ({t_py_ws/t_rs_ws:.2f}x)")
        print(f"redact         (~1.9 MB log):           Python={t_py_rd*1000:.1f}ms  Rust={t_rs_rd*1000:.1f}ms  ({t_py_rd/t_rs_rd:.2f}x)")
        return 0
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    raise SystemExit(main())
