# The agent-workspace recipe, enforced by the host kernel

Maps every field of
[`rocky10-agent-workspace.toml`](../config/examples/rocky10-agent-workspace.toml)
to the Linux feature that could enforce it, and compares that with what the
native backend does today. It follows from the
[root idea audit](../ROOT_IDEA_AUDIT.md). It is evidence for a decision, not a
decision, and nothing here is implemented.

**Result.** Every rule in this recipe has a kernel feature that enforces it, and
no system call has to be stopped. What is left over is information: the kernel
shows the host's processor, memory and hardware details, which Ginux hides.

## What was run

On 2026-12-22, Linux 6.12 (Rocky 10 family), Landlock version 6, at `4c5203dd`,
without real root (subordinate ids in a user namespace).

One small program tried each operation, first as the init of a Ginux native
instance, then under kernel features only. Both used this recipe with smaller
limits (64 MiB, 16 processes), test ports in place of 443 and 53, no hooks, and
a minimal root. The Ginux run started the runtime directly, not through the
instance commands; the host helper sets no memory or process limit either.

| Attempt | Recipe says | Ginux native | Kernel features |
|---|---|---|---|
| Create in `/workspace`, `/tmp` | allow | allowed | allowed |
| Create in `/etc`, `/usr` | deny | refused | refused |
| **Create in `/home`** | not granted, default deny | **allowed** | refused |
| Open `/dev/null` for writing | allow | allowed | allowed |
| **Open `/dev/random` for writing** | not granted | **allowed** | refused |
| TCP to the allowed port, and to another | allow, deny | allowed, refused | allowed, refused |
| UDP to the allowed port, and to another | allow, deny | allowed, refused | allowed, refused |
| Listen on a TCP port | deny | refused | refused |
| Raw socket, mount, new namespace, ptrace | deny | refused | refused |
| Write under `/proc/sys` | deny | refused | refused |
| **Start 40 processes, limit 16** | 16 | **40 started** | stopped at 13 plus helpers |
| **Use 256 MiB, limit 64 MiB** | 64 MiB | **256 MiB used** | killed at the limit |

Separately, the recipe's pinned Rocky image was booted with systemd as init in a
rootless container, with a read-only root and `/run`, `/tmp`, `/var` and
`/workspace` writable. `multi-user.target` was active and the system state was
`running` within about 2 seconds, with no failed units and without the recipe's
hooks. Creating files in `/etc`, `/usr` and `/home` failed; `/workspace` worked.
That run had no network, and used the container tool's own call filter rather
than the rules in the table above.

## Rules the native backend does not enforce

The four bold rows are not kernel advantages. They are contract rules that
Ginux accepts and then does not apply:

- **Filesystem and device lists.** Any non-empty `write` or `create` list
  grants writing everywhere (`crates/ginux-instance/src/lib.rs:648`). Only the
  `deny` list is checked by path. The `read` lists, and `proc_read` and
  `sys_read`, are widened the same way; that was read in the code, not run.
  One use of `filesystem.read` is checked by path: a watch (`inotify`, or
  `fcntl` `F_NOTIFY`) on a path outside a non-empty list is EPERM. Opening or
  listing that path is not refused. A watch on a listed path reports what
  anyone does there, programs outside the instance included.
- **`max_processes`, `max_threads`.** Validated, but the native backend never
  reads them. The `launch` lane refuses other values for that reason
  (`crates/ginux-init/src/launch.rs:601`).
- **`memory_mib`.** Only reported to the program as the machine's size
  (`crates/ginux-init/src/main.rs:10988`).

[`configurable-contract.md`](configurable-contract.md) says every section is
default deny. For these fields that is not true today.

## The map

"Run" means tried above. "Read" means it follows from kernel documentation or
known behaviour and was not tried here.

| Field | Kernel feature | Left over | Evidence |
|---|---|---|---|
| `instance.root` | Overlay mount, already used | None | Read |
| `instance.init`, `args`, `environment` | Process namespace, so init is process 1 | None | Run |
| `identity.hostname` | Hostname namespace | None | Run |
| `resources.vcpus` | Processor affinity as today, or a cgroup limit | `/proc/cpuinfo` shows all processors | Read |
| `resources.memory_mib` | cgroup `memory.max` | `/proc/meminfo` shows the host's memory | Run |
| `contract.deny` `mmio`, `dma` | Those device files are absent; creating them is refused | None | Read |
| `contract.deny` `packet.raw` | No capabilities in the network namespace | None | Run |
| `contract.syscalls` | Seccomp filter returning an error | None for `allow = ["*"]` | Run |
| `filesystem.read = ["/"]` | The instance's own root | None | Run |
| `filesystem.write`, `create` | Read-only root with writable mounts, plus Landlock | Error is "read-only file system" instead of "not permitted" | Run |
| `filesystem.deny` | Not writable unless listed. A denied path inside a writable one needs a read-only mount there | None in this recipe | Run |
| `network.inbound = []` | Landlock refuses TCP listening; packet filter drops incoming UDP | None | TCP run, UDP read |
| `network.outbound` | Network namespace with packet filter; Landlock also covers TCP | Needs a way out of the namespace, such as `pasta` | Filter run, real route read |
| `devices.read`, `write` | Only the listed device files are mounted; Landlock for write | None | Run |
| `devices.create = []` | Landlock and no capability | None | Read |
| `privileges.setuid`, `setgid = []` | `NoNewPrivs` | A non-empty list would need more thought | Read |
| `process.max_processes`, `max_threads` | cgroup `pids.max` | It counts threads, so one number covers both limits | Run |
| `process.signals = ["*"]` | Process namespace; Landlock signal scope | None | Read |
| `process.ptrace`, `namespace_*` | Seccomp filter | None | Run; joining a namespace read |
| `kernel.proc_read`, `proc_write` | Own `/proc` in the process namespace; Landlock for write | Host facts such as uptime, load, processors | Run |
| `kernel.sys_read`, `sys_write` | Own `/sys`, read-only, or none | Host hardware is visible | Read |
| `storage`, `[devices]` assignments | Overlay and mounts | None | Read |
| `hooks.pre_boot` | Run in the same namespaces before the root becomes read-only | None | Read |
| `audit.enabled = false` | Nothing needed | With `true`, a record of every call needs a stop or kernel tracing | Read |
| `failure.policy = "stop"` | Ending the process namespace ends everything in it | None | Read |

## What this does not settle

- **Host details.** If hiding processor, memory and hardware facts is a firm
  requirement, cover the few files that show them with generated ones. That
  needs no stopped calls for files, but the `sysinfo` call and the processor's
  own identification would still tell.
- **Host kernel exposure.** Namespaces let the workload reach more kernel code
  than a tight filter would. The filter used here was short and is not a
  security review.
- **Not tried together.** systemd was not booted under the exact Landlock,
  packet and call rules from the table. Console login and package updates were
  not tried.
- **Other hosts.** Older kernels lack some Landlock features, and some
  distributions restrict user namespaces.
- **Other recipes** may need answers the kernel cannot give. Only this one was
  mapped, and the repository's own escape tests were not run against it.
