# agentboxx-fast (`_agentbox_fast`)

Optional Rust acceleration for `agentboxx` (`workspace.workspace_hash` and `redact.redact`), keeping `pip install agentboxx` pure Python standard library by default.

## Local Build & Verification

~~~bash
cd rust/agentbox-fast
cargo test
pip install maturin
maturin develop --release
cd ../..
pytest -q tests/test_workspace.py tests/test_redact.py tests/test_fast_parity.py
python3 scripts/benchmark_fast.py
~~~
