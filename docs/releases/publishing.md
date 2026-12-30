# Publishing Agentboxx

Base and accelerator releases use separate PyPI trusted publishers. No API
token is needed. Treat changes to workflows, build inputs and release scripts
as security-sensitive. Review the diff before approving a release.

## Repository settings

GitHub enforces these controls outside the checkout. Check them after
transferring or recreating a repository.

- Protect `main` from direct pushes, deletion and force pushes. Require a
  current PR, resolved conversations, the 15 regular CI jobs and both base
  distribution checks. Use the GitHub Actions integration for each status.
  Keep this rule separate from any review exception. Update required job
  names in coordination with workflow changes.
- Require one approval and review by the designated code owner on owned paths.
  Dismiss stale approvals. While the project has only one maintainer, allow
  repository admins to bypass the approval rule only through a PR. Record the
  reason in the PR and arrange independent review for sensitive changes.
  Add another trusted owner and remove the exception when staffing permits.
- Restrict creation of `v*` tags to repository admins. Block release tag
  updates and deletion with a separate rule without exemptions.
- Limit environment `pypi` to tags matching `v*` and `pypi-fast` to the
  branch `main`. A branch named like a tag must not qualify. Keep the
  environment and workflow filenames aligned with PyPI's publisher records.
- Pin workflow actions to reviewed upstream commits. Leave the default
  workflow token read-only. Only upload jobs need `id-token: write`.

## Before either release

1. Merge the reviewed version change and changelog. Wait for successful push
   CI on the exact current `main` commit. Check the release PR's packaging
   results and any applicable native matrix. If main moves, review again.
2. Confirm the target version is unused on PyPI and record the release
   decision. Review package contents, upgrade results and any deferred checks.
3. Use a stable three-part version. Never put credentials in release inputs.

## Base package

Publish a GitHub release for `vX.Y.Z` targeting that exact commit, with
`X.Y.Z` equal to the version in the root `pyproject.toml`. This runs
`publish.yml`. Drafts and prereleases do not publish to PyPI. A manual
dispatch must select the matching **tag**. Dispatching from a branch is
rejected. Use one trigger only.

The build job tests the guards, builds the source archive and wheel, checks
metadata and test inputs, installs the wheel and verifies its CLI. The
`base-release` artifact includes SHA-256 checksums, source commit, run URL
and a CycloneDX inventory of the sample Linux Python 3.12 installation.
Other platforms and extras can resolve different dependencies. The transfer
check downloads the same artifact and verifies its contents on PRs too.
The publisher repeats those checks without checking out or building code.

## Optional accelerator

Use `publish-fast.yml` on `main` with the accelerator version without a
leading v. This is a separate manual operation. Check the three native
wheels, their embedded CycloneDX inventories and the staged installation
matrix. The workflow repeats the matrix against PyPI after upload.

## Verification and recovery

Follow the [dependency and evidence checklist](supply-chain.md) before
sign-off and again after upload. A green base check does not clear extras.

- Check the PyPI file list, file hashes and publishing attestations against
  the release workflow. Test a fresh install and an upgrade in clean
  environments. Verify a previous session and a new signed log.
- Archive artifacts and run metadata before the configured 90-day retention
  period expires. Preserve the release decision with that evidence.
- If an upload fails, inspect PyPI before retrying. If nothing was uploaded,
  correct the cause and rerun the failed jobs for the same approved revision.
  If any files are live, stop and reconcile their hashes first. Never
  overwrite a version, move the tag or suppress a duplicate upload error.
  For a defective release, assess yanking and issue a new reviewed version.
- To test locally without publishing, install PyYAML in an isolated Python
  3.12 environment and run `python -m unittest discover -s .github/scripts -v`.
  Pull requests exercise the base package transfer without PyPI access for
  uploads. Accelerator-related PRs additionally exercise the native matrix.
