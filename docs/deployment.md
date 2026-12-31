# Deploy and qualify an Agentboxx worker

Agentboxx runs inside a trusted Python application. The application owns
admission, worker supervision, storage and alerts. There is no separate
Agentboxx server to start. Begin with one worker and synthetic evidence.
Use the [operational runbooks](operations.md) if any check fails.
For shared hosts, see the [hosted access proposal](identity-and-access.md).
Today the embedding application must enforce all tenant and role checks.

## Choose the build and profile

This guide targets the **reviewed checkout containing this guide**. The
published 0.5.1 wheel predates the host key providers, checked profiles,
minimal recording and archive API. A checkout may still print 0.5.1.
Pin the source commit and the exact wheel digest in the deployment record.
For the published package alone use its [release documentation](https://github.com/Agentboxx-dev/Agentboxx/tree/v0.5.1)
and [compatibility guidance](compatibility.md). Do not assume features on
main are available in the latest package.

| Profile | Use and limits | Required evidence before admission |
| --- | --- | --- |
| Trusted recorder, Linux or Windows | The supported clean deployment below records existing activity with `record_tool_call` or `record_step`. The application controls execution elsewhere. | Clean install, signed canary, recovery and restore drill. No daemon or SDK needed. |
| Checked Docker, Linux | Use `Recorder(..., isolation_profile="docker")` for commands on a qualified local Linux Docker Engine with `runc`. | Base checks plus a live test of that runtime on the target host. |
| Checked gVisor, Linux | Use `isolation_profile="gvisor"` with the exact runtime `runsc`. This is container isolation, without a guest VM. | Base checks plus a live `runsc` test on the target host. |
| Experimental daemonless Linux | `LocalLinuxSandbox` requires the separately built helper and kernel controls. | Evaluate separately using the [experimental instructions](sandboxing.md#optional-daemonless-linux-backend-experimental). Excluded from this production procedure. |

Omitting the profile and calling `run` executes on the host by default.
Never use that path for untrusted commands. SDK callbacks only observe
work. Manual sandboxes, translated Docker Desktop mounts and remote daemons
are outside the checked profiles. No automatic fallback is acceptable.

## Reproduce a clean deployment

Use a disposable account with Python 3.12, Git and a trusted package index.
Start in a fresh checkout of the exact revision approved for evaluation.
Use local storage with hard links, locking and sync support. Restrict the
checkout, temporary directory and staging parent to the operator. Keep
workload credentials and production keys out of this machine.

1. Compare `git rev-parse HEAD` with the independently supplied commit.
   Require empty `git status --porcelain` output and no existing `dist/`,
   `build/` or virtual environments. Use a fresh directory if uncertain.
2. Build under a separate environment. Run each block from the repository
   root. Stop at any error. These are Linux Bash commands.

   ```bash
   umask 077
   stage=$(mktemp -d)
   python3.12 -m venv "$stage/build"
   "$stage/build/bin/python" -m pip install build==1.6.1 setuptools==84.2.1 wheel==0.48.0
   "$stage/build/bin/python" -m build --no-isolation
   "$stage/build/bin/python" scripts/check_sdist.py dist/*.tar.gz dist/*.whl
   sha256sum dist/*.whl
   ```

   On Windows use PowerShell in a private account with a restricted temp directory.

   ```powershell
   $stage = New-Item -ItemType Directory -Path (Join-Path $env:TEMP ([guid]::NewGuid().ToString()))
   py -3.12 -m venv "$stage/build"
   $build = "$stage/build/Scripts/python.exe"
   & $build -m pip install build==1.6.1 setuptools==84.2.1 wheel==0.48.0
   & $build -m build --no-isolation
   $wheel = (Get-ChildItem dist/*.whl).FullName
   & $build scripts/check_sdist.py (Get-ChildItem dist/*.tar.gz).FullName $wheel
   Get-FileHash -Algorithm SHA256 $wheel
   ```

3. Require one wheel and one source archive. Record the digest with the
   reviewed build. A locally computed digest identifies these bytes only.
   For deployment, transfer the approved wheel and matching drill through
   trusted storage and compare the digest with the separate build record
   before installation. Use the approved dependency set for the target
   platform. Preserve the previous environment for rollback.
4. Install in a new runtime environment, independent of build tools. Keep
   all three `PASS` scenario lines and the final result.

   ```bash
   python3.12 -m venv "$stage/runtime"
   bin="$stage/runtime/bin"
   "$bin/python" -m pip install dist/*.whl
   "$bin/python" -m pip check
   "$bin/agentbox" --version
   "$bin/python" -I examples/operations_drill.py
   ```

   ```powershell
   py -3.12 -m venv "$stage/runtime"
   $bin = "$stage/runtime/Scripts"
   & "$bin/python.exe" -m pip install $wheel
   & "$bin/python.exe" -m pip check
   & "$bin/agentbox.exe" --version
   & "$bin/python.exe" -I examples/operations_drill.py
   ```

   Require a clean dependency check, the expected version and exit 0 with
   exactly these results. Installation needs access to the package source.
   [The drill](../examples/operations_drill.py) runs offline.

   ```text
   PASS missing signing files refused before recording
   PASS ended verified and restored byte for byte
   PASS interrupted verified and restored byte for byte
   PASS operational drill
   ```

The drill uses a private temporary tree, synthetic data, disposable keys
and a local archive. Only its own child exits early. It checks the original
open prefix, recovers a copy, rejects an incorrect catalog digest, restores
each triplet and verifies its bytes, signatures and status. No operational
evidence is taken as input. Dispose of the rehearsal environment according
to local policy. The two CI wheel jobs run the same drill against the clean
installation via [check_upgrade.py](../scripts/check_upgrade.py).

## Prepare the target host

Use separate accounts or equivalent isolation. Provision directories before
starting a worker. Keep all parent directories operator-controlled. On
Linux use owner-only directories and files by default, granting only the
necessary read access to separate roles. On Windows review inherited ACLs.
Never put credentials, evidence, backups or the trust registry under a
workspace mount. Protect temporary storage to the same standard as logs.

| Identity | Minimum access |
| --- | --- |
| Provisioner | Generate the active key generation and distribute the authenticated public key. No workload execution. |
| Recorder host | Read the active signing files for one scope. Write its own evidence and disposable workspace. No catalog administration or archive deletion. |
| Workload | Only its dedicated workspace and approved inputs. No recorder object, keys, daemon socket, backup credentials or host home. |
| Auditor | Read the expected session and trusted public key from the registry, plus the log and receipt. No signing access. |
| Archive and recovery custodians | Authorize narrowly scoped reads of original HMAC material for verification. Separate upload, restore and disposition. Grant original private signing access only for approved recovery. |

1. Follow [key provisioning and rotation](key-rotation.md). Register the
   expected opaque session ID, scope, key version and policy before dispatch.
   Keep a protected, independently recoverable trust history. Never select
   trust from the evidence itself.
2. Configure a fresh workspace per job, a separate local log directory,
   one writer per session and a host-selected `KeyRef` and signing provider.
   Set `privacy="minimal"` where possible. Review [what is still recorded](privacy.md).
   Use the [provider example](key-rotation.md#provision-and-switch-versions)
   for a synthetic canary under the actual service account. Preserve the
   signed triplet and run the [acceptance checks](operations.md#check-one-session).
3. For command execution, use a dedicated disposable Linux VM with the
   approved image preloaded under `python:3.12-slim`. Verify its digest and
   runtime registration against the host inventory. Treat access to a
   rootful [Docker daemon](https://docs.docker.com/engine/install/linux-postinstall/)
   as root-level access. Keep it restricted to the trusted controller.
   Follow the [profile prerequisites](sandboxing.md#production-profiles-for-recorderrun).
4. On that host use a separate test environment containing the approved
   wheel and its dev extra. For Docker run
   `python -m pytest -vv -rs tests/test_isolation_profiles.py -k "live_profile and runc"`.
   For gVisor use `-k "live_profile and runsc"`. Require one selected pass
   and zero skips for each requested profile. A runtime listed by the daemon
   alone is insufficient. Keep recording-only workers free of daemon access.
5. Rehearse [backup and restore](operations.md#back-up-and-restore) on the
   target storage, check alert delivery, set a recovery deadline and maximum
   acceptable data loss, and assign an incident owner. Admit one canary job
   before expanding traffic. Stop on a failed check.

## Independent operator acceptance

A second operator should use this guide alone on a fresh host and record
the following in the private deployment record for [#160](https://github.com/Agentboxx-dev/Agentboxx/issues/160).
CI and the author's rehearsal cannot provide this approval.

| Field | Evidence to record |
| --- | --- |
| Operator, date and target | Independent reviewer, UTC time, profile, OS, filesystem and Python version |
| Clean inputs | Reviewed commit, wheel digest, dependency inventory and CLI version |
| Rehearsal | Dependency check, all four PASS lines, exit code, elapsed time and any manual corrections |
| Host qualification | Key separation, canary verification, runtime result if applicable, alert receipt, restore result and recovery time against objectives |
| Decision | Pass or hold, blockers, owner and retest date |

Keep the gate open until the operator records a successful clean reproduction.
Share only a sanitized outcome publicly. Exclude raw logs, paths, keys,
tenant details, registry entries and internal infrastructure identifiers.
