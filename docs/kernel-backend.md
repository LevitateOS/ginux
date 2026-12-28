# Kernel backend

`[execution] profile = "balanced"`, `backend = "kernel"` runs a workload under
rules that the Linux kernel enforces by itself. The other native backend,
`ptrace-native`, stops the workload at every call that names a file, starts a
program or moves data; here nothing stops at an allowed call. It is meant for
batch work such as compiling. It is new, has seen no production use, and is
never chosen by itself.

## What enforces what

| Rule | Enforced by |
|---|---|
| Files | `pivot_root` into the instance root; Landlock for reads, writes and creation; denied paths also mounted read-only |
| Devices | A private `/dev` with null, zero, random and urandom; no other device node opens |
| Identity | A user namespace with one UID and GID, no capability, `no_new_privs` |
| Calls | A seccomp allow list, cut down to what the contract grants |
| Network | A network namespace without interfaces. The guard process makes each granted TCP socket outside it; Landlock limits the ports |
| Processes | Two nested PID namespaces: when the supervisor ends, for whatever reason, the kernel ends everything else |
| Threads and processes | One limit for both together, `max_threads` |

`uname` and `sysinfo` are answered by the guard with the same values as in the
other native backend.

## Requirements

Root, Linux 6.12 or later with Landlock enabled, and `/proc` and `/dev`
directories in the root. A host that lacks a feature, or a configuration this
backend cannot enforce, is refused at start with the reason. Among those:
init systems, hooks, volumes, storage assignments, set-ID grants, inbound or
UDP rules, `tcp:*`, and a denied path inside a writable one. A caller that is
not root on the host needs a hard core size limit (`ulimit -H -c`) above 0.

## Differences from `ptrace-native`

- The contract's write and create lists apply everywhere, so `/tmp` has to be
  granted by name.
- Allowed calls leave no audit record. A refused call does; a path or port
  that Landlock refuses does not.
- Some refusals carry another error code: `EACCES` or `EROFS` for a file,
  `EACCES` for a port, `EAFNOSUPPORT` for a socket type.
- The workload is PID 2, below a small init that collects orphans.
- The workload sees its own `/proc/<pid>` files. `/proc/self/mountinfo` names
  the host's filesystems and the path of the root on them.
- `stat` and similar calls work on paths outside the read list. Opening does
  not.
- Memory that is writable and executable at once is refused, so a just-in-time
  compiler has to switch between the two.
- `proc.process.read` is not looked at: a workload can always read its own
  `/proc/<pid>` files.
- The core size limit is fixed, so that no crash handler of the host's starts;
  setting it seems to succeed. It does not stop a handler that listens on a
  socket (a `core_pattern` that starts with `@`).
- `memory_mib` is reported, not enforced, as in the other backend.
- Output to a file is cut off after 256 MiB per stream.
- Keys typed at an attached console do not become signals.
- A signal that arrives in the microseconds before the guard reads a `uname`,
  `sysinfo` or TCP `socket` call, or one that sets the core size limit and asks
  for the old one, can end it with `EINTR`, when its handler was set without
  `SA_RESTART`.

## Check

`make test-kernel-backend` tries to get out from inside, and checks exits,
stops and refused configurations. It needs no root but a sub-UID range.
