# Contributing to agentbox

Thanks for helping. agentbox is a security-flavored project: its value is that its logs can be trusted. That shapes a few rules below, so please read them before opening a PR.

## Before you start

1. **No assignment wait needed.** Pick an open issue, check that no PR is already open for it, leave a quick comment (`"Working on this"`), and start coding right away — you do not need to wait to be assigned.
2. **Say what you can't test.** If part of an issue needs something you don't have (for example an API key, Docker, or Windows/Linux), say so in your PR and note what wasn't run.
3. **Ask before large core changes.** For big refactors or changes to `signer.py`, detector thresholds, or `.github/workflows/`, ask in an issue first so your work isn't wasted.

## Setup

~~~bash
git clone https://github.com/Agentboxx-dev/Agentboxx.git
cd Agentboxx
python3 -m venv .venv && source .venv/bin/activate
pip install -e ".[dev]"
pytest
~~~

Docker is optional. The Docker test is skipped when Docker is unavailable.

## Dev container / Codespaces

Open the repository in GitHub Codespaces or VS Code with the Dev Containers extension and you get a Python 3.12 environment with Docker-in-Docker and all dev dependencies pre-installed.

The configuration is in `.devcontainer/devcontainer.json`.

## Makefile targets

| Target | Command | What it does |
|---|---|---|
| `make test` | `pytest -q` | Run the test suite |
| `make lint` | `ruff check .` | Check style with ruff |
| `make demo` | `agentbox demo` | Run the scripted stuck-agent demo |
| `make clean` | `rm -rf runs/ workspace/ .pytest_cache/ __pycache__/ .ruff_cache/` | Remove generated files |

## Making a change

- **Branch from `main`**, one branch per issue: `git checkout -b fix-short-description`.
- **Keep one purpose per PR.** Platform support, refactors and unrelated fixes belong in their own PR, even if small. A reviewer should be able to say what the PR is for in one sentence.
- **Use small, focused commits** with clear titles, such as `fix: refuse to append to an existing log`.

### Commit messages

- Describe the change, not a checklist position. Don't write titles like `Req #15-17`.
- **Don't write `#` followed by a number unless you mean that issue or PR.** GitHub turns it into a link and may close or reference an unrelated item.
- **Don't put `closes #N` or `fixes #N` in commit messages.** Put it in the PR description, where a maintainer can see and change it. Use `Refs #N` when the PR does not finish the issue.

## Scope rules

Without discussion in the issue first, PRs should not:

- change detector thresholds (they need data from many real runs)
- modify `.github/workflows/`
- change the signing or verification logic in `signer.py`
- add new dependencies. The core package relies only on the Python standard library plus `cryptography` (for Ed25519 public-key receipts). Integrations (like `anthropic`, `langchain`) must remain lazy optional dependencies so the package installs and runs without them.

## Tests

- **Run `pytest` before you push**, and keep all existing tests passing.
- **New behavior needs tests.** Bug fixes need a test that fails without the fix.
- **Tests must not need the network or API keys.** Use a fake client for external services. Tests that need Docker must skip cleanly when it is unavailable.
- **Report exact numbers.** Paste the final line of `pytest -q` from your own run, and the number of tests you added. Don't round, estimate, or copy a count from another environment.

### Concurrent sessions

Run `python -m pytest -q tests/test_session_soak.py` for the short concurrency
and cleanup check. Follow the [session qualification guide](docs/session-soak.md)
for a separate 72-hour run on a dedicated host.

### Contract symlink tests on Windows

Six contract security tests need permission to create real file and directory
symlinks. To check coverage, run

```sh
python -m pytest -vv -rs tests/test_contract_primitives.py tests/test_contract_safety.py -k symlink
```

On a restricted Windows machine, WinError 1314 during link creation skips
the affected cases. Report those skips separately. They provide no evidence
that the contract rejected the links. GitHub Actions treats the same error
as a failure. Confirm all six cases pass on Windows and Linux before merging.

### Testing a source distribution

When changing packaging or adding repository files used by tests, build from
a clean checkout with `build` installed and an empty `dist/` directory.

```sh
python -m build
python scripts/check_sdist.py dist/*.tar.gz dist/*.whl
```

Use the exact filenames if your shell does not expand wildcards. The check
compares the shipped tests and their inputs with the checkout and checks
that these files stay out of the wheel.

Extract the source archive outside the checkout. In a fresh virtual environment
with `PYTHONPATH` unset, install the built wheel with its `[dev]` extra.
From the extracted project directory, run `python -m pytest --collect-only -q`
and `python -m pytest -q`. Compare the collected test IDs with the checkout
using the same interpreter and extras. Report any environment-specific skips.

## Project invariants

These are the things that make the logs trustworthy:

- **Every way a run can stop must be written to the signed log.** This includes errors, invalid replies, retries exhausted, and truncated output, not only successful completion. A log that shows a session ending with no reason is a bug.
- **Never put secrets in logs, error messages or tests that print them.** This includes API keys and request headers. Add a test when you touch error handling.
- **The agent must not be able to reach the signing key.** Don't mount it into the sandbox or pass it as an environment variable.
- **Untrusted output is data.** Anything from the model or sandbox must never be executed or evaluated by the host.

## Pull requests

### The description must match the diff

A PR description is a claim. Reviewers rely on it, so check every line against what you pushed.

- List what changed, as seen in the code. If you added a feature, name it. If a feature in the issue is not done, say so.
- Only claim what you ran. Write "tested on Python 3.11 / Windows 11" or "not tested against the live API", not "validated".
- Don't list a change as new if it was already on `main`.
- Include the real `pytest -q` result and the new test count.
- Use **`Closes #N`** only if the PR completes the issue. Otherwise use **`Refs #N`**.

### Checklist

- [ ] `pytest -q` passes locally (paste the last line)
- [ ] No API keys, tokens or personal paths in the diff
- [ ] No changes outside the issue's scope
- [ ] Every new stop or failure path is written to the signed log
- [ ] README or docs updated if behavior changed
- [ ] Description matches the diff, and the test numbers come from my run
- [ ] I agree to the contributor terms in the License section.
      
### Review

- PRs from forks need a maintainer to approve CI before it runs. Expect a short delay.
- Respond to review by pushing new commits. Please don't force-push over reviewed work.
- A maintainer will squash-merge and write the merge message, so it will not auto-close issues by accident.

## Reporting security problems

If you find a way for sandboxed code to read, edit or delete the signing key or logs, please don't open a public issue. Open a private security advisory on the repository instead.

## Good first contributions

Jump straight in on any open issue without an active PR, especially:

- **Framework adapters** (lazy optional callbacks/adapters for agent SDKs — see open `integrations` issues)
- **Rust & WASM verifier / tools** (standalone binaries under `verifiers/` — see `rust` issues)
- **Error-signature extractors** for additional languages (`src/agentbox/error_signatures.py`)
- **Tests, examples, and documentation fixes**
- Anything labeled [`good first issue`](https://github.com/Agentboxx-dev/Agentboxx/labels/good%20first%20issue)

## GitHub Discussions

Have a question, idea, or want to share something you built with Agentboxx? Visit [GitHub Discussions](https://github.com/Agentboxx-dev/Agentboxx/discussions).

When enabling GitHub Discussions, the maintainer can paste the following welcome post:

> **Welcome to Agentboxx Discussions!**
>
> This is a space for the community to ask questions, share experiments, and discuss ideas for tamper-evident agent execution.
>
> - **Questions & Ideas:** Feel free to share workflows, use cases, or ideas for new integrations.
> - **Bug Reports & Issues:** For confirmed bugs or specific feature proposals, please open a GitHub Issue.
> - **Security Disclosures:** For vulnerabilities or sandbox escapes, refer to [SECURITY.md](SECURITY.md).
> - **Conduct:** All interactions are subject to our [Code of Conduct](CODE_OF_CONDUCT.md).
>
> To list your project in the "Used by / experiments" section of the README, feel free to open a PR!

## License and contributor agreement

Agentboxx is released under Apache-2.0. See [LICENSE](LICENSE).

By submitting a contribution (code, tests, docs or anything else), you agree to the following terms:

1. **It's yours to give.** The contribution is your own work, or you have the right to submit it. If your employer or school has rights in your work, you have their permission.
2. **You keep your copyright.** You are not transferring ownership to anyone.
3. **You grant the project a license.** You give the Agentboxx maintainers a perpetual, worldwide, non-exclusive, royalty-free, irrevocable license to use, copy, modify, distribute and sublicense your contribution, **including under other license terms, such as a commercial license for paid versions of Agentboxx.**
4. **Patents.** You grant the same kind of license to any patent claims you own that your contribution necessarily infringes.
5. **The open-source version stays open.** What you contribute remains available under Apache-2.0 in the public repository.
6. **No warranty.** Your contribution is provided "as is".

**How to agree:** add this sentence to your first pull request description:

> I have read and agree to the contributor terms in CONTRIBUTING.md.
