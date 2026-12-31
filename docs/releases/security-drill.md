# Synthetic advisory and patch exercise

**Exercise only.** The following case, product, timeline and notices are
fictional. They describe no Agentboxx vulnerability. Do not submit an
advisory, send mail, create tags, dispatch a workflow or upload files.
Use a disposable checkout, generated evidence and test-only keys. Run
without production credentials, incident material or customer data.

## Walk through the decisions

Use the [maintenance procedure](security-maintenance.md). Assign an intake
maintainer, reviewer, release owner and operator for the exercise. One
person may walk through all four roles for a rehearsal. This supplies
neither independent review nor release approval.

| Simulated event | Decision and record |
| --- | --- |
| Monday 09:00 UTC. A reporter says the fictional Sample Exporter 1.2.2 includes a synthetic private marker. The private reporting form is unavailable. | Choose the private email fallback. Record `DRILL-01`, the intake owner and receipt time locally. Acknowledge at 10:00 UTC in the simulation. Do not forward the marker or ask for raw logs. |
| Monday 11:00 UTC. The reporter suggests ongoing exposure. | Escalate immediately to the incident and release owners. Pause exports and the pending release. Preserve originals privately. Draft a mitigation and schedule a private update for 15:00 UTC. |
| Tuesday. Assume the reviewer confirms the issue in 1.2.2 and clears the simulated patch for testing. | Check both the current line and main. Reject a different tag and a stale CI result. Rehearse the candidate with the correct tag and matching green commit. |
| The simulated index has a missing file or changed bytes. | Hold the rollout. Reconcile the discrepancy, keep exports paused and withhold the fixed-version notice. Never change the expected digest to make a check pass. |
| Assume corrected files, verified provenance, working upgrades and an approved disclosure time. | Rehearse the fixed-version notice, operator canary and private follow-up. If verification fails, keep the feature disabled and seek a forward fix. Do not roll back into the affected configuration. |
| A 1.3 preview appears, then 1.3 becomes stable. | Keep 1.2 current through the preview. Announce retirement at stable cutover. Preserve historical verification coverage. |

### Drafts for the exercise

**Private acknowledgement** — We received DRILL-01 and assigned it to the
exercise maintainer. Please retain original evidence locally. We will
update this thread by 15:00 UTC today.

**Mitigation notice** — Sample Exporter 1.2.2 may include private data
in exports. Pause exports and restrict existing copies. A patch is under
review. The next update is due at 15:00 UTC.

**Fixed-version notice, only after the simulated gates pass** — Sample
Exporter 1.2.2 is affected. The first fixed version is 1.2.3. Upgrade
before resuming exports. Check the package digest and test a synthetic
export in staging. Keep the feature disabled if verification fails.
The update cannot recall prior exports. Review their recipients and use
the private security contact for follow-up.

## Exercise the actual release checks

From the checkout root use a fresh Python 3.12 environment with the
development dependencies and an empty `dist/`. Use the exact wheel and
archive names produced by the build. The commands below assume Bash.
PowerShell users can pass `(Get-ChildItem dist/*.whl).FullName` and the
equivalent archive path instead of wildcard arguments.

```sh
python -m pip install -e ".[dev]" build PyYAML
python -m unittest discover -s .github/scripts -v
python -m pytest -q tests/test_compatibility.py
python -m build
python scripts/check_sdist.py dist/*.tar.gz dist/*.whl
python scripts/check_upgrade.py dist/*.whl
```

1. In [the release guard tests](../../.github/scripts/test_release.py),
   check that the simulated `v1.2.3` release passes only with the expected
   source and successful matching CI. Confirm the wrong tag, branch,
   repository and stale, failed or missing CI cases are rejected.
2. In [the supply-chain tests](../../.github/scripts/test_supply_chain.py),
   confirm missing, duplicate, yanked and hash-mismatched files fail
   validation and altered bytes stop before attestation verification.
   These tests use offline fixtures. A passing negative test means the
   unsafe input was refused.
3. The build and [upgrade exercise](../../scripts/check_upgrade.py) use
   real Agentboxx version metadata, separate from the fictional version.
   Dependency installation and baseline downloads require an index.
   Require a clean install and each pinned upgrade path to pass, including
   a forced reinstall for an equal version. Compare historical evidence
   and keys byte for byte. Verify old and fresh sessions and the operator
   recovery drill. Stop on any missing gate.

Record the tested commit, platform, interpreter, gate outcomes, blockers
and follow-up owners. Keep simulated decisions separate from observed
test results. This procedure cannot demonstrate mailbox delivery, actual
response times, live incident handling or successful public distribution.
