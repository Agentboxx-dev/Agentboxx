# agentboxx-fast (`_agentbox_fast`)

The optional `_agentbox_fast` module handles workspace hashing and built-in
secret redaction. The base install (`python -m pip install agentboxx`) uses
`cryptography` and includes Python implementations of both operations.
It does not require this extension or a Rust compiler.

## Install the optional extra

On an index with a compatible wheel, use the extra to install both Agentboxx
and the extension in a fresh environment.

~~~bash
python -m pip install --only-binary=:all: "agentboxx[fast]==0.5.1"
python -m pip check
python -c "import _agentbox_fast as fast; print(fast.__file__)"
~~~

The 0.1.1 wheel targets are x86-64 Windows and x86-64 Linux with glibc 2.28+
or musl 1.2+, on standard GIL-enabled CPython 3.10 through 3.14.
Check [the available files](https://pypi.org/project/agentboxx-fast/0.1.1/#files)
before relying on an index install. Other architectures, macOS, PyPy and
free-threaded builds are outside this release matrix. Use the base install
for the Python fallback.

## Install from a checkout

The `fast` extra requires `agentboxx-fast>=0.1.1`. If your package index
lacks a compatible build, supply the extension explicitly. If pip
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
The dedicated accelerator workflow checks each wheel across all five
interpreter versions. The base package's test matrix alone cannot establish
native support.

## Candidate targets

The qualification workflow also builds Linux ARM64 (glibc 2.28+) on
`ubuntu-24.04-arm` and Apple Silicon on `macos-15`. These are staged
candidates for ARM servers and developer Macs. Use the base install on
these platforms until a new accelerator release passes public verification.
The macOS deployment tag identifies the build target. Testing on macOS 15
alone cannot establish compatibility with every older OS release.

For each target the workflow installs the published base extra into a
fresh environment on each CPython minor from 3.10 through 3.14. A pip
constraint selects the candidate only if the extra actually requests it.
The checks verify the native interpreter architecture, wheel filename,
origin, SHA-256, compiled exports and parity with Python. Current x86-64
targets also run a separate clean PyPI install against the approved 0.1.1
hashes. See the [release procedure](../../docs/releases/publishing.md#optional-accelerator)
for the separate post-publication checks.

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
