# Container and Linux sandboxing in Agentboxx

Both Docker backends launch containers. Neither creates a guest VM or guarantees
hardware isolation. If your deployment requires a VM boundary, provision and
verify it independently before running agent commands.

## Docker runtime selection

| Class | What Agentboxx requests |
|---|---|
| `DockerSandbox` | Docker's default runtime with resource limits and dropped capabilities. |
| `GVisorSandbox` | A named Docker runtime, normally `runsc` for gVisor's user-space kernel. |

`MicroVMSandbox` is a deprecated compatibility name for `GVisorSandbox`.
The launch path is identical. Replace the old class name with `GVisorSandbox`
if a container meets your requirements.

Configure Docker to use `runsc` before starting the sandbox. By default, a
missing runtime or a reported mismatch stops startup. Only enable
`fallback_to_docker=True` if Docker's default runtime is acceptable. When
the availability check fails, this option emits a warning and omits
`--runtime`. A failed launch is never retried with weaker settings.

## Python API Usage

```python
from agentbox import GVisorSandbox, Recorder

# Initialize with gVisor user-space kernel isolation
sandbox = GVisorSandbox(
    workspace='./workspace',
    memory='512m',
    cpus='1',
    require_gvisor=True,
)

with Recorder('session-1', workspace='./workspace', sandbox=sandbox) as rec:
    sandbox.start()
    rec.run('echo hello')
```

The recorder closes the sandbox on exit. The example records the request at
session start and Docker's reported runtime on the command step. If inspection
fails, startup can still succeed with an unknown runtime. Check
`sandbox.describe()["runtime_status"]` before running commands if your policy
requires inspection. A runtime name alone cannot establish how the daemon is
configured. See the [log format](log-format.md#container-runtime-evidence).

## Optional daemonless Linux backend (experimental)

Build a trusted helper from the repository root. Python installation does not
require Cargo. Keep the helper, logs and signing keys outside the workspace.

```sh
cargo build --locked --manifest-path rust/agentbox-sandbox/Cargo.toml
pytest -q -rs tests/test_linux_backend.py
```

```python
from pathlib import Path
from agentbox import LocalLinuxSandbox, Recorder

helper = Path("rust/agentbox-sandbox/target/debug/agentbox-sandbox").resolve()
sandbox = LocalLinuxSandbox("./scratch-job", binary=helper)
with Recorder("job-01", workspace="./scratch-job", sandbox=sandbox) as recorder:
    result = recorder.run("echo hello > example.txt", timeout_s=3)
    print(result["observation"]["linux_sandbox"])
```

The backend creates fresh user, PID, mount, network, IPC and UTS namespaces
per command. A temporary root exposes the workspace writable at /workspace
and the system bin and library directories read-only. The shell receives
only PATH and HOME. The workspace mount is noexec. No host home, /proc,
device tree or /etc is mounted. Programs that require these paths may fail.

Use a dedicated, disposable workspace without secrets, hard links to host
files, or concurrent host writers. Use a trusted absolute helper path or
trusted PATH. System binaries and libraries must not contain private data.
The helper shares the kernel with the host. Its seccomp denylist complements
namespace isolation and Landlock. It has not undergone a security audit.

Linux x86-64 and arm64 require unprivileged user namespaces, mount and
pivot_root permission, seccomp filters, and Landlock ABI 3 or newer.
Unavailable isolation fails closed with exit 125. Other platforms can keep
using the existing local executor or DockerSandbox. No automatic downgrade
occurs when LocalLinuxSandbox is explicitly selected.

The signed session describes requested controls. Each step records
linux_sandbox.reason, exit_code and, when available, signal and landlock_abi.
Timeout returns 124. Output limits return 137. Setup failures and abnormal
stops also emit sandbox.crash. A signal alone does not establish OOM.
Timeout kills namespace init, causing Linux to clean up its descendants.
CPU (10 seconds), address space (512 MiB), open files (128) and process
count (64) use rlimits. Inherited lower ceilings apply. These limits are
per process or real UID, not aggregate cgroup budgets. Workspace disk usage
is not limited. No startup latency guarantee is made.

Run the tests on a Linux host with these controls enabled and /usr/bin/python3
available. A skipped isolation test is not a pass. The network test attempts
socket creation without contacting any remote endpoint.
