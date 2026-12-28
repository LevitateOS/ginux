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
| Files | `pivot_root` into the instance root; Landlock for reads, writes and creation; for modes, owners and times, everything outside the writable paths is mounted read-only (with several writable paths there is an exception, see below) |
| Devices | A private `/dev` with null and those of zero, random and urandom that the configuration names; no other device node opens |
| Identity | A user namespace with one UID and GID, no capability, `no_new_privs` |
| Calls | A seccomp allow list, cut down to what the contract grants |
| Network | A network namespace without interfaces. The guard process makes each granted TCP socket outside it; Landlock limits the ports. Of Unix sockets only connected pairs can be made, so none that listens in the root is reachable. A standard input that could still be pointed at one is refused at start. |
| Processes | Two nested PID namespaces: when the supervisor ends, for whatever reason, the kernel ends everything else |
| Threads and processes | One limit for both together, `max_threads` |
| Waiting signals and timers | 256 per run, counted in its user namespace |
| Output | Pipes of the guard's, which copies to the caller's file, pipe or socket. A terminal is handed over as it is, when Ginux is in its foreground |

`uname` and `sysinfo` are answered by the guard with the same values as in the
other native backend.

## Requirements

Root, Linux 6.12 or later with Landlock enabled, and `/proc` and `/dev`
directories in the root. A host that lacks a feature, or a configuration this
backend cannot enforce, is refused at start with the reason. Among those:
init systems, hooks, volumes, storage assignments, set-ID grants, inbound or
UDP rules, `tcp:*`, `control = "paranoid"`, a denied path inside a writable
one, a create path that is a file, and a socket as standard input
other than a connected Unix stream or packet one or a TCP connection. With a
network grant, one TCP connection cannot be both standard input and error: the
workload could connect it to another address, and the log with it. A caller that is
not root on the host needs a hard core size limit (`ulimit -H -c`) above 0.

## When a run fails

The exit code and the result file tell how the workload ended. When Ginux does
not know that, or when output or a refusal record could not be written (a full
disk), it exits with 1 and leaves the result file empty, whatever the workload
did. A reader that closes its end of a pipe or socket, or a terminal that is
closed, is no such failure: the workload gets `SIGPIPE`, as it would without
Ginux, and refusal records that nobody reads are not missed. The exception is
one socket for both standard input and error: the workload can shut that down
itself, so a record that does not get through fails the run.

A closed standard stream is opened on `/dev/null`. A terminal is handed to the
workload only when Ginux is in its foreground at the start. In any other case,
also when Linux does not tell (a terminal that does not control the session, or
a process group outside the PID namespace), input is `/dev/null` and output is
copied by the guard, so that the workload cannot read what is typed for another
program. After Ctrl-Z it can, as in `ptrace-native`: only Ginux itself stops.
The flags of a terminal that was handed over are put back at the end when Ginux
is in its foreground then too. Its modes are only when input and output are
both that terminal: in a pipeline a pager or a selector may be using it. A
workload that changes them there has to put them back itself, as in
`ptrace-native`. The flags of another standard input are always put back.
Nothing is when Ginux itself was killed.

## Differences from `ptrace-native`

- The contract's write and create lists apply everywhere, so `/tmp` has to be
  granted by name.
- Allowed calls leave no audit record. A refused call does; a path or port
  that Landlock refuses does not, and neither does a 32-bit program, which
  Linux ends with `SIGSYS` at its first call.
- Some refusals carry another error code: `EACCES` or `EROFS` for a file,
  `EACCES` for a port, `EAFNOSUPPORT` for a socket type.
- The workload is PID 2, below a small init that collects orphans.
- The workload sees its own `/proc/<pid>` files. `/proc/self/mountinfo` names
  the host's filesystems and the path of the root on them.
- `stat` and similar calls work on paths outside the read list. Opening does
  not.
- Memory that is writable and executable at once is refused, so a just-in-time
  compiler has to switch between the two. A program file can still ask for
  such a segment: Linux maps it when the program starts.
- `inotify` does not exist: Linux checks a watch against no list, and reports
  what every process of the host does with the file. Programs fall back to
  looking again.
- `setsockopt` takes a short list of usual options. Among the refused ones are
  those that choose a network interface or a route.
- A Unix datagram pair is refused. On a stream or packet pair, `read`, `write`
  and `recvfrom` work, as in `ptrace-native`, and `sendto` without an address.
  `sendmsg`, `recvmsg`, `shutdown` and the calls for names and options need a
  network grant.
- `/dev/stdin` cannot be opened by name when it is the caller's pipe, nor any
  of `/dev/stdin`, `/dev/stdout` and `/dev/stderr` on a terminal. The open
  descriptors work.
- The size of a terminal cannot be set.
- Another process's `/proc` files are readable only where the reader could
  trace it, so init's are not.
- `proc.process.read` is not looked at: a workload can always read its own
  `/proc/<pid>` files.
- The core size limit is fixed, so that no crash handler of the host's starts;
  setting it seems to succeed. It does not stop a handler that listens on a
  socket (a `core_pattern` that starts with `@`).
- `memory_mib` is reported, not enforced, as in the other backend.
- Output to a file is cut off after 256 MiB per stream.
- Output is copied by the guard, to a pipe or socket in whole lines of up to
  4096 bytes, so that runs can share one. A longer line can be cut by another
  writer's, and so can one whose rest comes later. Ginux's own first line, on
  both backends, is written in pieces. The guard waits for a slow reader before it records
  a refusal, and the workload's refused calls wait with it. A terminal that is not handed
  over and is stopped with Ctrl-S is such a slow reader; there `uname`,
  `sysinfo`, `socket` and the other output stream can wait too.
- Keys typed at an attached console do not become signals.
- A signal that arrives in the microseconds before the guard reads a `uname`,
  `sysinfo` or TCP `socket` call, or one that sets the core size limit and asks
  for the old one, can end it with `EINTR`, when its handler was set without
  `SA_RESTART`.

## Not a difference, but good to know

- A file lock is a real one on the host, also on a read-only or denied file,
  as in `ptrace-native`. Do not share files into the root that the host locks.
- Every run has the same host identity. What Linux counts per user is shared
  by all runs, and by the host's `nobody`. The limits on tasks, waiting signals
  and timers count each run apart. Others that Linux has per user, such as the
  memory held in pipes, one run can use up for the rest.
- A file given as standard input is the host's own. Where it belongs to the
  workload's host identity, the workload can change its mode and times through
  the open descriptor.
- With one writable path, only that path is writable: the root, everything else
  in it, and whatever the host puts there during the run are read-only.
- Several writable paths on one filesystem stay on one mount, so that files can
  be renamed from one to another. The deepest directory that holds them all,
  and those between it and each path, are on that mount too: for `/work` and
  `/out` that is the root itself. Nothing can be created or removed in these
  directories, but where one belongs to the workload's host identity, as in a
  managed instance, the workload can change its mode and times. With `chmod 0`
  on the root it can so keep later runs in the same root from starting, until
  the host sets the mode right. What stands beside the writable paths at the
  start is read-only. Each such entry takes a mount: 20,000 of them take seconds
  to start, 40,000 most of a minute, and above `fs.mount-max` the start fails. What the host puts there, or renames to there, during the
  run is protected against writing, but its mode and times are not.
- `sync` and `syncfs` are refused by the contract catalog itself.

## Check

`make test-kernel-backend` tries to get out from inside, and checks exits,
stops and refused configurations. It needs no root but a sub-UID range.
