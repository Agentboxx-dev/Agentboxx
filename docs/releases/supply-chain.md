# Dependency and release evidence checklist

## Review dependencies before approval

The read-only **Supply chain** workflow runs on pull requests, main pushes,
Mondays at 05:27 UTC and manual dispatch. It checks Poetry lock freshness
and sends public package names and exact versions from the root Python lock
and every Rust lock to [OSV](https://google.github.io/osv.dev/post-v1-querybatch/).
These are reviewed resolutions. A downstream pip installation may resolve
different versions. Inspect its inventory separately.

Use Python 3.12 in a clean virtual environment at the repository root.

```sh
python -m pip install poetry==2.5.1 PyYAML==6.0.5
poetry check --lock
python -m unittest discover -s .github/scripts -v
python .github/scripts/dependencies.py --report-extras
python .github/scripts/dependencies.py
```

The first scan blocks on core Python and all registry Rust matches. Optional
Python matches generate a warning and **withhold extras sign-off**. The
second command is strict for all packages. Require it before approving the
full integration set. Service failures, unexpected responses, stale exceptions
and missing locks fail the check. Use `--details` only in a private terminal.
Never put the output in public issues or PRs.

1. The release owner triages matches before approval. Confirm the affected
   resolution, supported interpreters and reachable features. Use the private
   channel in [SECURITY.md](../../SECURITY.md) for sensitive findings.
2. Prefer a compatible update. Regenerate the affected locks, inspect the
   diff, test each consumer with locked Cargo builds or clean Python installs,
   then repeat the scans. If no fix is available, withhold affected releases.
3. For a justified exception, obtain maintainer review through a separate PR
   touching `.github/dependency-exceptions.json`. Include only a public-safe
   rationale and keep investigation details private. Each entry covers one
   exact ecosystem, normalized package name, version and OSV ID. Set a named
   owner, start and exclusive expiry in UTC, at most 30 days apart. Remove
   it as soon as the match clears. Each renewal requires a new review.

Synthetic example for the JSON list, never a blanket approval

```json
[{"ecosystem":"PyPI","package":"demo","version":"1.0","advisory":"TEST-001","owner":"reviewer","reason":"Synthetic fixture only","issued":"2026-01-01","expires":"2026-01-08"}]
```

[Dependabot](https://docs.github.com/en/code-security/dependabot/working-with-dependabot/dependabot-options-reference)
checks Python, all four Cargo projects and GitHub Actions weekly. Review each
update manually. Match action commit pins to the upstream release, inspect
the intervening diff and transitive actions, and check runner support,
permissions and artifact handling. Keep checkout credentials disabled and
OIDC confined to the two upload jobs. Require the guard tests, build and
transfer checks and applicable platform matrix. Never auto-merge an update.

## Check approved files without installing them

Start from a trusted checkout containing independently reviewed hashes and
run identities. In a separate Python 3.12 virtual environment run

```sh
python -m pip install pypi-attestations==0.0.32
python .github/scripts/verify_release.py
```

The verifier downloads the exact approved file sets into temporary storage.
It compares [reviewed checksums](prod-002.sha256), PyPI metadata and local
SHA-256 values. It checks the published [PyPI attestations](https://docs.pypi.org/attestations/consuming-attestations/)
against the archived records and verifies the signed distribution, predicate,
GitHub issuer, workflow identity, ref, source commit and run attempt. Publisher
metadata must also match the expected repository and environment. A valid
attestation identifies the publisher and artifact. It cannot establish that
the code is free of defects.

The [archived record](prod-009/release.json) covers [agentboxx 0.5.1](https://github.com/Agentboxx-dev/Agentboxx/actions/runs/52323242732/attempts/1)
and [agentboxx-fast 0.1.1](https://github.com/Agentboxx-dev/Agentboxx/actions/runs/52338138104/attempts/1).
The original base release predates runtime inventory capture. The archived
base inventory is a retrospective Windows CPython 3.14 installation of the
verified wheel, with its local URL replaced by the matching PyPI URL.
The native reports came directly from the three verified wheels. JSON
formatting may differ. Compare parsed content.

## Retain evidence and respond to mismatches

1. Review build outputs before publishing. The base job compares the existing
   CycloneDX report to the installed package list, including pip, then covers
   both reports and source information with the transfer checksum manifest.
   Each accelerator build checks the embedded inventory against the locked
   normal and build dependencies for its target with the extension enabled.
2. Immediately after an approved upload, before the 90-day artifact expiry,
   store the build artifacts, approval, source record, checksums and job URLs
   in access-controlled release storage. Preserve originals. Commit public
   inventories and release records in a new versioned directory under
   `docs/releases/` through a reviewed PR. Keep previous snapshots in Git.
3. Copy `installed.json` and `runtime.cdx.json` from the verified base
   artifact. Extract each wheel's single `.cyclonedx.json` as
   `<wheel>.cdx.json`. Archive PyPI's
   `/integrity/<project>/<version>/<filename>/provenance` response as
   `<filename>.provenance.json`. Remove private paths from public inventory
   copies and document transformations. Never edit signed statements.
4. Record both packages in `release.json` using approved GitHub runs and a
   new digest file from trusted build output. Carry forward unchanged package
   evidence. Update the verifier's archive and checksum paths, review identities
   independently of PyPI, then repeat verification. Never publish to test CI.
5. If evidence is unavailable, hold sign-off and retry once the source recovers.
   On any mismatch stop distribution, preserve the files and logs privately,
   notify the security contact, assess publisher access and affected versions,
   and follow [release recovery](publishing.md#verification-and-recovery).
   Do not replace expected values simply to clear a failure.
