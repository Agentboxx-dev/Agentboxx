# Agentboxx Rust & WASM Verifier (`verifiers/rust`)

Independent Rust verifier implementing [`docs/log-format.md`](../../docs/log-format.md), matching the CLI flags and exit codes of [`verifiers/go/main.go`](../go/main.go):

- `agentbox-verifier-core`: Pure-Rust verification library (hash chain, HMAC-SHA256, closing manifest, strict Ed25519 receipt verification with low-order public-key rejection, verbatim raw-number canonical JSON).
- `agentbox-verify`: Static CLI binary (`0` intact, `1` tampered/corrupt, `2` incomplete, `3` bad input).
- `agentbox-verifier-wasm`: `wasm-bindgen` crate compiling to `wasm32-unknown-unknown` for client-side browser verification.

## Build & Test

~~~bash
cd verifiers/rust
cargo test
cargo build -p agentbox-verify --release
./target/release/agentbox-verify ../../runs/example.ndjson --receipt ../../runs/example.receipt.json --pubkey ~/.agentbox/ed25519.pub
~~~

## WebAssembly (`wasm32`) Build

~~~bash
rustup target add wasm32-unknown-unknown
cd verifiers/rust
cargo build -p agentbox-verifier-wasm --target wasm32-unknown-unknown --release
~~~

The exported JS function `verify_log_json(log_text, receipt_json?, pubkey_hex?, manifest_json?, hmac_key_hex?)` returns a JSON report (`exit_code`, `status`, `record_count`, `last_hash`, `problems`, `summary`).
