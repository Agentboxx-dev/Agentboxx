# agentboxx-fast (`_agentbox_fast`)

The optional `_agentbox_fast` module handles workspace hashing and built-in
secret redaction. The base install (`python -m pip install agentboxx`) uses
`cryptography` and includes Python implementations of both operations.
It does not require this extension or a Rust compiler.

## Install from a checkout

The `fast` extra requires `agentboxx-fast>=0.1.1`. Until a compatible build
is published on your package index, supply the extension explicitly. If pip
cannot resolve the extra, installation fails before the Python fallback can
run. Omit the extra to use the base package.

From the repository root in an activated virtual environment with stable
Rust, Cargo and a platform linker installed, run

~~~bash
python -m pip install ".[fast]" ./rust/agentbox-fast
python -m pip check
python -c "import _agentbox_fast as fast; print(fast.__file__)"
~~~

The extension targets the CPython 3.10 stable ABI (`cp310-abi3`) for standard
GIL-enabled builds. Each wheel still needs a matching platform and architecture.
The `fast-rust` CI job builds and tests the extension on Ubuntu with CPython
3.12. The base package's Python test matrix does not establish native support.
Check each target interpreter before distributing a wheel, including 3.14.

## Verify a staged wheel

Build into an empty wheel directory from the repository root. The last
command collects the base dependency and test tools for the current interpreter.

~~~bash
cargo test --locked --manifest-path rust/agentbox-fast/Cargo.toml
python -m pip install build "maturin>=1.9.4,<2"
python -m build --wheel --outdir wheelhouse
maturin build --locked --release --manifest-path rust/agentbox-fast/Cargo.toml --interpreter python --out wheelhouse
python -m pip download --only-binary=:all: --dest wheelhouse "cryptography>=41" pytest
~~~

Activate a fresh environment for the same target and run

~~~bash
python -m pip install --no-index --find-links wheelhouse "agentboxx[fast]" pytest
python -m pip check
python -c "import _agentbox_fast as fast; print(fast.__file__)"
AGENTBOXX_REQUIRE_FAST=1 python -m pytest -q tests/test_fast_parity.py tests/test_workspace.py tests/test_redact.py
~~~

Use Bash or Git Bash for the inline environment variable. In PowerShell set
`$env:AGENTBOXX_REQUIRE_FAST = "1"` before running pytest. This makes a missing
extension fail the parity tests. To check the fallback, use another fresh
environment, install `agentboxx` without the extra and leave the variable
unset. Native-only tests should skip there. A staged install verifies the
local artifacts only. Check index availability separately before advertising
`pip install "agentboxx[fast]"`.
