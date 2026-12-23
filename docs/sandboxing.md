# Zero-Trust Sandboxing & Hardware Isolation in Agentboxx

Autonomous agents executing untrusted code or arbitrary shell commands require runtime containment.
Agentboxx provides a multi-tiered sandboxing model ranging from lightweight containerization to zero-trust user-space kernel virtualization.

## Sandbox Isolation Tiers

| Sandbox Tier | Class | Isolation Boundary | Kernel Model | Primary Use Case |
|---|---|---|---|---|
| **Standard Docker** | `DockerSandbox` | cgroups, namespaces, capabilities | Shared host Linux kernel | Local development, trusted scripts, CI |
| **gVisor Zero-Trust** | `GVisorSandbox` | User-space Sentry kernel (`runsc`) | Dedicated user-space kernel | Multi-tenant SaaS, untrusted agent code, SOC 2 / HIPAA compliance |
| **MicroVM Hypervisor**| `MicroVMSandbox` | Hypervisor / KVM hardware virtualization | Virtualized guest kernel | High-security enterprise environments |

## How gVisor (`runsc`) Works

Standard Docker containers share the host operating system kernel. A kernel vulnerability allows code inside the container to compromise the entire host.
Under `GVisorSandbox`, every system call made by the agent is intercepted by **gVisor Sentry** in user-space, so the container never directly talks to the host Linux kernel.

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

rec = Recorder('session-1', workspace='./workspace', sandbox=sandbox)
rec.run('echo hello')
rec.close()
```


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
