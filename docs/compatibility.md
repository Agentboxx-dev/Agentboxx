# Compatibility and upgrades

The current stable line is **0.5.x**. Upgrade baselines are the published
**0.5.0** and **0.5.1** wheels. Use the newest patch in the current minor
line. The [security policy](../SECURITY.md) covers that line and main.
Only released packages establish a compatibility baseline. A checkout of
main can contain unreleased changes while reporting the latest version.

For example, another stable 0.5 patch would keep this line current.
A 0.6 release candidate would also leave it current. The first stable
0.6 release would retire 0.5.x. These examples set no release date.
Plan the migration before that transition. Historical upgrade fixtures
test evidence readability and confer no backport entitlement. See the
[maintenance procedure](releases/security-maintenance.md) for urgent
exceptions, notices and rollout decisions.

## What applications can rely on

Patch releases preserve documented calls, CLI usage and the ability to
read existing signed evidence, subject to the safety exceptions below.
New optional parameters, additional output fields and new commands may
appear. Code should select fields by name and tolerate additions.

| Surface | Contract within the current line |
| --- | --- |
| Python | Install `agentboxx`, import `agentbox`. Names in `agentbox.__all__` and documented public calls retain their calling conventions and result meanings. Existing `Recorder` context manager, `run`, `record_step`, `record_tool_call` and `close` calls remain valid. `verify_log` returns separate problem and incomplete lists. Underscored helpers, internal modules and exact error text can change. |
| CLI | Keep the [documented commands, arguments, aliases and exit codes](cli.md). For `verify`, 0 means the requested checks passed, 1 verification failure, 2 incomplete evidence and 3 input error. Argument parsing can also return 2. Automate against exit codes and documented JSON fields. Human reports, colors and help text can change. |
| Events | [Schema 0.1](schema.json) has its own version. Keep the envelope and ordering rules. Readers must preserve every original record for verification, even if they skip an unknown event or data field for display. See [format versioning](log-format.md#versioning) for additive and breaking changes. |
| Manifest | The [closing manifest](manifest.schema.json) signs `log`, `records` and `final_hash`. Ordinary closes omit `status`. Recovery can include `status: interrupted`. Missing, invalid and interrupted are distinct outcomes. |
| Receipt | Version 1 uses the signed payload with `record_count`, `final_hash` and key identity, plus `signature`. Use a trusted public key. An intact receipt does not prove task success or validate the HMAC manifest. Preserve all signed fields and their original values. |
| LangChain | Install `agentboxx[langchain]`. `agentbox.integrations.langchain.AgentboxxCallbackHandler` matches tool callbacks by run ID, records success or error, and closes on the outermost chain end. A nested chain end leaves the recorder open. |
| OpenAI Agents | Install `agentboxx[openai-agents]`. `agentbox.integrations.openai_agents.create_processor(recorder)` returns a tracing processor. The caller registers and shuts it down and closes the recorder. Both adapters ignore late callbacks after closure. |

Supported core Python starts at 3.10. The regression matrix covers Linux
3.10–3.14 and Windows 3.11–3.14. Clean wheel, upgrade and SDK checks use
Python 3.12 on both. These checks exercise the SDK versions resolved by pip
for the declared extras, without live API calls. They do not certify every
upstream release. Review the [dependency checks](releases/supply-chain.md)
before enabling extras. The optional native accelerator has its own
[version and platform matrix](../rust/agentbox-fast/README.md).

### LangChain on main

The unreleased `langchain` extra requires `langchain-core>=1.3.3`. Existing
applications pinned below that floor should resolve their framework and
callback dependencies together in a fresh environment. Run `python -m pip check`
and exercise a successful tool call, a failed tool call and nested
chain completion before rollout. If the constraints conflict, keep the
integration off until the application can upgrade. Base installs do not
require LangChain.

The [Poetry lock range](https://python-poetry.org/docs/pyproject/#requires-python)
covers Python 3 from 3.10 onward. It lets the resolver select SDK releases
that declare a Python 4 upper bound. It does not change the wheel's core
Python requirement or extend the tested matrix. A successful callback
test alone does not clear the [strict extras review](releases/supply-chain.md).

## Deprecation and exceptions

Before retiring a public interface, announce the replacement, migration
example and earliest removal version in the [changelog](../CHANGELOG.md)
and relevant reference. Emit a caller-facing `DeprecationWarning` for
Python calls or a diagnostic on stderr for CLI usage. Keep the old path
through at least one published release carrying the notice. Remove it no
earlier than a subsequent minor release while pre-1.0. Run application
tests with `python -W default::DeprecationWarning -m pytest` before upgrading.

For example, replace `from agentbox import MicroVMSandbox` with
`from agentbox import GVisorSandbox` and use the same constructor options.
The old name remains available. This backend uses containers and provides
no guest VM. Treat old `backend: microvm` labels as unconfirmed isolation.

An urgent security, evidence integrity or data loss fix can reject unsafe
behavior immediately. Document the affected calls, safe alternative and
first fixed version when disclosure is safe. Never turn an unverifiable
log into a success to keep an old client working. Breaking evidence formats
require explicit versioning, historical reader coverage and migration
guidance. Keep the original log, manifest and receipt unchanged.

## Migrate an existing deployment

1. Stop new work, let active sessions close and preserve the logs, manifests,
   receipts and trusted key references. Keep private keys in protected
   storage. Verify a known complete session before changing the environment.
2. In a staging environment with the same extras, run the following for
   the 0.5.0 to 0.5.1 upgrade. Include any extras in the install specification,
   for example `"agentboxx[langchain]==0.5.1"`.

   ```sh
   python -m pip install --upgrade "agentboxx==0.5.1"
   python -m pip check
   agentbox --version
   agentbox verify runs/example.ndjson --key /trusted/hmac-key
   agentbox verify runs/example.ndjson --receipt runs/example.receipt.json --pubkey /trusted/ed25519.pub
   ```

3. Substitute your own paths. Check receipts only for sessions that have
   one. Refresh cached schemas. From 0.5.1, start a fresh recorder after
   closure, handle `RecorderClosedError` and check `blocked` before assuming
   a command ran. Readers need the original key and never create a missing
   one. Review [0.5.1 changes](../CHANGELOG.md) for recovery and stop behavior.
4. Restart workers, record a disposable session and verify both old and
   new evidence again. On failure, pause rollout and preserve both sets.
   Restore the previous isolated environment only if safe. Keep a compatible
   reader for new evidence. Never overwrite logs or regenerate keys to
   address a failed verification.

## Reproduce the checks

From a clean checkout with Python 3.12 and the development dependencies,
use the exact filenames on shells that do not expand wildcards.

```sh
python -m pip install build
python -m build
python scripts/check_sdist.py dist/*.tar.gz dist/*.whl
python scripts/check_upgrade.py dist/*.whl
python -m pytest -q tests/test_compatibility.py
```

The upgrade script needs PyPI access. It creates separate temporary
environments for a clean install and each pinned baseline. It checks
the prior wheel digest, installs the candidate, verifies installed source
against the wheel, and checks existing keys and evidence byte for byte.
When versions match it forces a reinstall to exercise the candidate code.

The offline fixtures in [tests/compatibility](../tests/compatibility)
were recorded by each published wheel's `Recorder` with one synthetic
`record_tool_call`, public test bytes `bytes(range(32))` for HMAC and a
disposable Ed25519 keypair. Only the public half is retained. Never use
these inputs as operational credentials. Add new fixtures from the
published producer with its reviewed wheel hash. Keep prior vectors and
update the baseline list and archive checks together.

The [CI workflow](../.github/workflows/ci.yml) runs the shared
`scripts/crosscheck_go.py` harness against both native verifiers and the
standalone Python reader. It builds the Rust WASM target, generates Node
bindings matching the locked crate and runs `scripts/crosscheck_wasm.cjs`
on the same vectors. WASM coverage exercises the exported function in
Node. Browser UI and live model services are outside this check.
