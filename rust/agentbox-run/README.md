# agentbox-run

Record one local Linux command in the Agentboxx flight log format. The binary
runs without Python, Docker or a daemon. Use it with trusted workloads.

## Build and run

From the repository root, with a current stable Rust toolchain installed:

```bash
cd rust/agentbox-run
cargo build --locked
mkdir -p /tmp/agentbox-demo
target/debug/agentbox-run --workspace /tmp/agentbox-demo -- printf 'hello\n'
```

The wrapper prints the log path to stderr. It captures child output in the log.
Use a fresh filename for every session. Without overrides, it creates or reads
~/.agentbox/key and writes under ~/.agentbox/runs. Store keys and logs outside
the workspace. Existing log or sidecar paths cause the run to fail before spawn.

For an optional receipt, use an existing Agentboxx Ed25519 key pair (created
with `agentbox keygen` in a separate provisioning step).

```bash
out=$(mktemp -d)
target/debug/agentbox-run --log "$out/demo.ndjson" \
  --receipt-key "$HOME/.agentbox/ed25519.key" \
  --timeout 15 --max-output-bytes 65536 --workspace /tmp/agentbox-demo \
  --allow-host example.org --allow-host '*.example.net' -- printf 'recorded\n'
agentbox verify "$out/demo.ndjson"
agentbox verify "$out/demo.ndjson" --receipt "$out/demo.receipt.json" \
  --pubkey "$HOME/.agentbox/ed25519.pub"
```

Use `--key-file PATH` for an existing HMAC key and `agentbox verify LOG --key PATH`
for verification. Both private key files contain 32 raw bytes encoded as hex.
Trust a public key obtained separately from the receipt.

## Behavior and limits

- Arguments after `--` go directly to the executable. Stdin is closed.
  Only PATH, LANG, LC_ALL and TERM are inherited. The runner adds proxy variables
  when configured. Keep secrets out of argv, environment, names and output.
  Pattern-based redaction cannot recognize arbitrary secret data.
- Each stream is read concurrently up to the configured byte limit plus one
  detection byte (default 10 MiB, maximum 64 MiB). The log stores redacted
  head and tail text, byte counts and a hash of stored text. Interrupted lines
  may be withheld. Counts cover bytes read before stopping.
- The default timeout is 60 seconds. Timeout (124), output limit (137),
  SIGINT (130) and SIGTERM (143) trigger a process-group kill. A descendant
  that creates a separate session can escape the group. Spawn failure returns
  127, runner errors 125. Normal child exits propagate. See session.end for the
  reason. An unavailable signing key or unwritable log can prevent recording.
  A crash or SIGKILL may leave an incomplete session.
- Repeating `--allow-host` enables a loopback HTTP proxy. A wildcard also
  matches its base domain. The proxy checks resolved addresses, rejects private
  destinations and connects to a checked address. HTTP uses one request per
  connection, up to 64 headers and 16 KiB of header bytes. Use Content-Length
  for uploads. Transfer-Encoding, upgrades and Expect are rejected. CONNECT
  tunnels are opaque. Proxy events describe policy decisions, not confirmation
  of upstream delivery. The relay deadline is 120 seconds.
- This is local execution. Direct sockets bypass proxy variables. Other local
  processes can reach the loopback listener. A child with the same filesystem
  permissions can access user files including keys and logs. Use separate
  credentials, external isolation and a firewall for untrusted workloads.

## Static Linux builds and verification

From this crate directory:

```bash
rustup target add x86_64-unknown-linux-musl aarch64-unknown-linux-musl
export CARGO_TARGET_AARCH64_UNKNOWN_LINUX_MUSL_LINKER=rust-lld
cargo build --release --locked --target x86_64-unknown-linux-musl --target aarch64-unknown-linux-musl
file target/*-unknown-linux-musl/release/agentbox-run
cargo fmt --all -- --check
cargo clippy --all-targets -- -D warnings
cargo test
RUNNER=target/x86_64-unknown-linux-musl/release/agentbox-run python cross_check.py
```

The cross-check requires the repository's Python dev install, Cargo and Go
1.21 or newer. Use the native architecture for RUNNER. It creates temporary
keys, validates both schemas and invokes four independent verifier entry points.
Tests use local sockets and require no external endpoint. The reused fast crate
also declares a cdylib, which Cargo drops for static musl builds.
