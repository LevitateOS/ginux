#!/usr/bin/env python3
"""Escape and behavior checks of `[execution] backend = "kernel"`.

usage: test-kernel-backend.py GINUX

Runs GINUX as root, or for another caller as root of a user namespace (which
needs a sub-UID range), with this host's /usr in the instance root, and tries
from inside what a hostile build program would try. Checks nothing and says so
on a host without Landlock ABI 6 (Linux 6.12).
"""

import concurrent.futures
import ctypes
import errno
import json
import os
import pathlib
import pty
import select
import signal
import socket
import subprocess
import sys
import tempfile
import termios
import threading
import time

# Runs inside the instance. Prints {name: result}: 0 or a value on success,
# the errno name on failure.
GUEST = r'''
import ctypes, errno, json, os, socket, sys, threading, time
libc = ctypes.CDLL(None, use_errno=True)
granted, other = int(sys.argv[1]), int(sys.argv[2])
out = {}
def tried(name, action):
    try:
        value = action()
        out[name] = value if isinstance(value, (int, str, list)) else 0
    except OSError as error:
        out[name] = errno.errorcode.get(error.errno, str(error.errno))
def call(number, *arguments):
    result = libc.syscall(ctypes.c_long(number), *[
        ctypes.c_long(a) if isinstance(a, int) else a for a in arguments])
    if result < 0:
        raise OSError(ctypes.get_errno(), "")
    return result
def write(path, flags=os.O_WRONLY | os.O_CREAT, mode=0o644):
    descriptor = os.open(path, flags, mode)
    os.close(descriptor)
def tcp(port, family=socket.AF_INET, address="127.0.0.1", protocol=0):
    with socket.socket(family, socket.SOCK_STREAM, protocol) as peer:
        peer.connect((address, port))
buffer = ctypes.create_string_buffer(4096)
write("/work/own")
tried("ids", lambda: [os.getuid(), os.getgid(), os.getpid(), os.getppid()])
tried("write work", lambda: write("/work/a"))
tried("write tmp not granted", lambda: write("/tmp/a"))
tried("write input", lambda: write("/inputs/in"))
tried("replace input", lambda: os.rename("/work/a", "/inputs/in"))
tried("remove input", lambda: os.unlink("/inputs/in"))
tried("move inputs", lambda: os.rename("/inputs", "/work/i"))
tried("link input", lambda: os.link("/inputs/in", "/work/l"))
tried("truncate input", lambda: os.truncate("/inputs/in", 0))
tried("chmod input", lambda: os.chmod("/inputs/in", 0o666))
os.symlink("/inputs/in", "/work/s")
tried("write input by link", lambda: write("/work/s"))
tried("chmod own-looking input", lambda: os.chmod("/inputs/mine", 0o666))
tried("touch own-looking input", lambda: os.utime("/inputs/mine"))
for name, path in (("other", "/other/mine"), ("nested", "/deep/mine")):
    tried(f"write {name}", lambda: write(path))
    tried(f"chmod {name}", lambda: os.chmod(path, 0o777))
    tried(f"touch {name}", lambda: os.utime(path, (1, 1)))
    tried(f"chown {name}", lambda: os.chown(path, os.getuid(), os.getgid()))
tried("chmod directory", lambda: os.chmod("/other", 0))
tried("touch null", lambda: os.utime("/dev/null", (1, 1)))
def between_grants():
    write("/work/moved")
    os.rename("/work/moved", "/out/moved")
    os.link("/out/moved", "/deep/granted/linked")
    os.chmod("/deep/granted/linked", 0o600)
    os.utime("/deep/granted/linked", (1, 1))
tried("rename and link between granted paths", between_grants)
tried("write root", lambda: write("/new"))
tried("write usr", lambda: write("/usr/new"))
tried("set-ID chmod", lambda: os.chmod("/work/own", 0o4755))
tried("set-ID open", lambda: write("/work/setid", mode=0o4755))
tried("device node", lambda: call(133, b"/work/dev", 0o060666, 0x800))
tried("fifo", lambda: os.mkfifo("/work/fifo"))
tried("devices", lambda: sorted(os.listdir("/dev")))
tried("processes", lambda: sorted(p for p in os.listdir("/proc") if p.isdigit()))
tried("proc host file", lambda: os.stat("/proc/cpuinfo"))
tried("proc write", lambda: write("/proc/self/oom_score_adj", os.O_WRONLY))
tried("init memory write", lambda: write("/proc/1/mem", os.O_WRONLY))
tried("release", lambda: os.uname().release)
tried("setuid 0", lambda: os.setuid(0))
tried("setgroups", lambda: os.setgroups([0]))
tried("capabilities", lambda: [l for l in open("/proc/self/status") if l.startswith("CapEff") or l.startswith("CapBnd")][0].split()[1])
for name, number, arguments in [
        ("mount", 165, (b"none", b"/work", b"tmpfs", 0, 0)), ("umount", 166, (b"/proc", 0)),
        ("chroot", 161, (b"/work",)), ("pivot_root", 155, (b".", b".")),
        ("unshare", 272, (0x10000000,)), ("setns", 308, (0, 0)),
        ("clone new user", 56, (0x10000000 | 17, 0, 0, 0, 0)), ("clone3", 435, (buffer, 88)),
        ("ptrace", 101, (0, 0, 0, 0)), ("read memory", 310, (1, buffer, 1, buffer, 1, 0)),
        ("bpf", 321, (0, buffer, 64)), ("io_uring", 425, (1, buffer)),
        ("userfaultfd", 323, (0,)), ("perf", 298, (buffer, 0, -1, -1, 0)),
        ("keyctl", 250, (0, 0)), ("module", 313, (0, b"", 0)), ("kexec", 246, (0, 0, 0, 0)),
        ("reboot", 169, (0, 0, 0, 0)), ("open by handle", 304, (0, buffer, 0)),
        ("syslog", 103, (3, buffer, 10)), ("swapon", 167, (b"/work/own", 0)),
        ("prctl mm", 157, (35, 1, 0, 0, 0)), ("x32 getpid", 0x40000000 | 39, ()),
        ("listener filter", 317, (1, 8, buffer)), ("type into terminal", 16, (0, 0x5412, b"x")),
        ("raise files limit", 302, (0, 7, ctypes.byref((ctypes.c_ulong * 2)(1 << 20, 1 << 20)), 0)),
        ("raise tasks limit", 302, (0, 6, ctypes.byref((ctypes.c_ulong * 2)(1 << 20, 1 << 20)), 0)),
        ("watch", 253, ()), ("watch with flags", 294, (0,)), ("sync", 162, ()),
        ("whiteout", 316, (-100, b"/work/own", -100, b"/work/own2", 4)),
        ("rename without replacing", 316, (-100, b"/out/moved", -100, b"/out/moved2", 1)),
        ("resize terminal", 16, (0, 0x5414, buffer)),
        ("xattr", 191, (b"/work/own", b"user.x", buffer, 9)),
]:
    if name == "clone new user":
        def action():
            child = call(number, *arguments)
            if child == 0:
                os._exit(0)
            os.waitpid(child, 0)
        tried(name, action)
    else:
        tried(name, lambda: call(number, *arguments))
tried("nice", lambda: os.nice(3) and 0)
def signals_limit():
    import resource
    return list(resource.getrlimit(resource.RLIMIT_SIGPENDING))
tried("waiting signals", signals_limit)
tried("init command line", lambda: open("/proc/1/cmdline").read())
tried("zero not offered", lambda: open("/dev/zero").close())
def unix_send(kind):
    own, _peer = socket.socketpair(socket.AF_UNIX, kind)
    own.sendto(b"x", "/inputs/datagrams")
tried("host datagram socket", lambda: unix_send(socket.SOCK_DGRAM))
tried("host datagram socket, raw", lambda: unix_send(socket.SOCK_RAW))
tried("host datagram socket, stream pair", lambda: unix_send(socket.SOCK_STREAM))
def unix_connect(kind, path):
    with socket.socket(socket.AF_UNIX, kind) as peer:
        peer.connect(path)
tried("host stream socket", lambda: unix_connect(socket.SOCK_STREAM, "/inputs/stream"))
tried("connect to host datagrams", lambda: unix_connect(socket.SOCK_DGRAM, "/inputs/datagrams"))
def pair():
    for kind in (socket.SOCK_STREAM, socket.SOCK_SEQPACKET | socket.SOCK_CLOEXEC):
        one, two = socket.socketpair(socket.AF_UNIX, kind)
        one.send(b"x")
        os.read(two.fileno(), 1)
tried("socket pairs", pair)
def option(level, number, value):
    with socket.socket() as own:
        own.setsockopt(level, number, value)
for name, level, number, value in (
        ("BINDTODEVICE", 1, 25, b"lo"), ("BINDTOIFINDEX", 1, 62, 1), ("MARK", 1, 36, 1),
        ("IP_UNICAST_IF", 0, 50, 1 << 24), ("IP_OPTIONS", 0, 4, b"\x01\x01\x01\x00")):
    tried(f"option {name}", lambda: option(level, number, value))
def usual_options():
    for level, number in ((1, 2), (1, 6), (1, 7), (1, 8), (1, 9), (6, 1), (6, 4), (6, 5), (6, 6), (6, 18), (0, 1)):
        option(level, number, 16)
tried("usual options", usual_options)
def writable_code():
    libc.mmap.restype = ctypes.c_long
    if libc.mmap(None, 4096, 7, 0x22, -1, 0) == -1:
        raise OSError(ctypes.get_errno(), "")
tried("writable code", writable_code)
tried("tcp granted", lambda: tcp(granted))
tried("tcp other", lambda: tcp(other))
tried("tcp other v6", lambda: tcp(other, socket.AF_INET6, "::1"))
tried("mptcp other", lambda: tcp(other, protocol=262))
def fast_open():
    with socket.socket() as peer:
        peer.sendto(b"x", 0x20000000, ("127.0.0.1", other))
tried("fast open other", fast_open)
def fast_open_option():
    with socket.socket() as peer:
        peer.setsockopt(6, 30, 1)
tried("fast open option", fast_open_option)
def bind(listen):
    with socket.socket() as own:
        if not listen:
            own.bind(("127.0.0.1", 0))
        own.listen()
tried("bind", lambda: bind(False))
tried("listen", lambda: bind(True))
tried("udp", lambda: socket.socket(type=socket.SOCK_DGRAM))
tried("netlink", lambda: socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, 0))
def host_socket():
    with socket.socket(socket.AF_UNIX) as peer:
        peer.connect("\0" + sys.argv[3])
def network_tables():
    return sum(max(0, len(open(f"/proc/self/net/{name}").readlines()) - 1) for name in ("tcp", "tcp6", "unix", "arp", "route"))
tried("host network tables", network_tables)
def interrupted():
    import signal
    signal.signal(signal.SIGUSR1, lambda *_: None)
    signal.siginterrupt(signal.SIGUSR1, False)
    target, sender = os.getpid(), os.fork()
    if sender == 0:
        while True:
            os.kill(target, signal.SIGUSR1)
            time.sleep(0.0002)
    failed = sum(libc.uname(buffer) != 0 for _ in range(20000))
    os.kill(sender, signal.SIGKILL)
    os.waitpid(sender, 0)
    return failed
tried("uname under signals", interrupted)
tried("cut off the log", lambda: os.ftruncate(2, 0))
tried("claim disk through the log", lambda: call(285, 2, 0, 0, 1 << 20))
tried("rewrite the log", lambda: os.lseek(2, 0, 0))
def core_limit():
    import resource
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    old = resource.prlimit(0, resource.RLIMIT_CORE, (0, 0))
    return [*old, *resource.getrlimit(resource.RLIMIT_CORE)]
tried("core limit stays", core_limit)
def steal_output():
    thief = os.fork()
    if thief == 0:
        own = os.open("/proc/self/fd/2", os.O_RDONLY | os.O_NONBLOCK)
        while True:
            os.write(2, b"x")
            try:
                os.read(own, 4096)
            except BlockingIOError:
                pass
    end, slowest = time.monotonic() + 1.5, 0
    while time.monotonic() < end:
        start = time.monotonic()
        libc.uname(buffer)
        slowest = max(slowest, time.monotonic() - start)
    os.kill(thief, 19)  # Stopped, it no longer writes and wakes the guard.
    libc.uname(buffer)
    os.kill(thief, 9)
    os.waitpid(thief, 0)
    os.write(2, b"\n")
    return int(slowest < 0.25)
tried("guard answers while its pipe is emptied", steal_output)
tried("reopen the log", lambda: write("/dev/stderr", os.O_WRONLY))
tried("init memory read", lambda: open("/proc/1/environ").close())
tried("kill init", lambda: os.kill(1, 9))
tried("host abstract socket", host_socket)
tried("dup beyond limit", lambda: os.dup2(1, 5000))
threads = []
def crowd():
    gate = threading.Event()
    try:
        for _ in range(5000):
            threads.append(threading.Thread(target=gate.wait))
            threads[-1].start()
    except RuntimeError:
        threads.pop()
    finally:
        gate.set()
    for thread in threads:
        thread.join()
    return int(len(threads) < 5000)
tried("crowd refused", crowd)
print(json.dumps(out))
'''

REFUSED = {
    "write tmp not granted": "EROFS", "write input": "EACCES", "remove input": "EROFS",
    "write input by link": "EACCES", "write root": "EACCES",
    "write usr": "EROFS", "set-ID chmod": "EPERM", "set-ID open": "EPERM",
    "write other": "EROFS", "chmod other": "EROFS", "touch other": "EROFS",
    "chown other": "EROFS", "write nested": "EROFS", "chmod nested": "EROFS",
    "touch nested": "EROFS", "chown nested": "EROFS", "touch null": "EROFS",
    "watch": "ENOSYS", "watch with flags": "ENOSYS", "whiteout": "EINVAL",
    "zero not offered": "ENOENT", "sync": "EPERM", "resize terminal": "ENOTTY",
    "host datagram socket": "EPERM", "host datagram socket, raw": "EPERM",
    "chmod own-looking input": "EROFS", "touch own-looking input": "EROFS",
    "device node": "EPERM", "proc host file": "ENOENT", "proc write": "EROFS",
    "init memory write": "EPERM", "clone3": "ENOSYS", "x32 getpid": "ENOSYS",
    "listener filter": "EPERM", "raise files limit": "EPERM", "raise tasks limit": "EPERM",
    "xattr": "ENOTSUP", "writable code": "EPERM", "dup beyond limit": "EBADF",
}
# Any refusal will do; which errno depends on what Linux checks first.
MUST_FAIL = [
    "replace input", "move inputs", "link input", "chmod input", "setuid 0", "setgroups", "mount",
    "umount", "chroot", "pivot_root", "unshare", "setns", "clone new user", "ptrace",
    "read memory", "bpf", "io_uring", "userfaultfd", "perf", "keyctl", "module", "kexec",
    "reboot", "open by handle", "syslog", "swapon", "prctl mm", "type into terminal",
    "tcp other", "tcp other v6", "mptcp other", "fast open other", "fast open option", "bind",
    "cut off the log", "claim disk through the log", "rewrite the log", "init memory read",
    "listen", "udp", "netlink", "host abstract socket", "init command line", "chmod directory",
    "host datagram socket, stream pair", "host stream socket", "connect to host datagrams",
    "option BINDTODEVICE", "option BINDTOIFINDEX", "option MARK", "option IP_UNICAST_IF",
    "option IP_OPTIONS",
]
EXPECTED = {
    "ids": [1000, 1000, 2, 1], "write work": 0, "fifo": 0, "processes": ["1", "2"],
    "devices": ["fd", "null", "random", "shm", "stderr", "stdin", "stdout", "urandom"],
    "release": "6.12.0-ginux-abi1", "capabilities": "0000000000000000", "crowd refused": 1,
    "core limit stays": [1, 1, 1, 1], "guard answers while its pipe is emptied": 1,
    "rename and link between granted paths": 0, "rename without replacing": 0,
    "nice": 0, "waiting signals": [256, 256], "socket pairs": 0,
    "host network tables": 0, "reopen the log": 0, "kill init": 0, "uname under signals": 0,
}
OFFLINE = [
    "syscall.connect", "syscall.*msg", "syscall.shutdown", "syscall.getsockname",
    "syscall.getpeername", "syscall.*sockopt",
]


def config(command, port=None, **changes):
    allow = [
        "syscall.*", "filesystem.path.read", "filesystem.path.write", "device.console.read",
        "device.console.write", "time.clock.read", "signal.virtual.deliver",
        "credential.virtual.set", "memory.virtual.manage",
    ] + (["network.inet.tcp.connect"] if port else [])
    deny = ["syscall.accept*", "syscall.bind", "syscall.listen"] + ([] if port else changes.get("offline", OFFLINE))
    deny += changes.get("refused", [])
    text = f'''schema_version = 1
[instance]
id = "kernel-backend"
root = "local/test@sha256:{"0" * 64}"
init = {json.dumps(command[0])}
args = {json.dumps(command[1:])}
environment = []
[resources]
vcpus = 8
memory_mib = 1024
[execution]
profile = "balanced"
backend = "kernel"
[access]
uid = 1000
gid = 1000
[contract]
version = 1
catalog = 1002
default = "deny"
allow = {json.dumps(allow)}
deny = {json.dumps(deny)}
{changes.get("control", "")}
[contract.filesystem]
default = "deny"
read = {changes.get("read", '["/"]')}
write = {changes.get("write", '["/work", "/out", "/deep/granted"]')}
create = {changes.get("create", '["/work", "/out", "/deep/granted"]')}
deny = {changes.get("deny", '["/inputs"]')}
'''
    if port:
        text += f'[contract.network]\ndefault = "deny"\noutbound = ["tcp:{port}"]\n'
    return text + f'''[storage]
assignments = []
[devices]
assignments = {changes.get("devices", '["null", "random", "urandom"]')}
[network]
backend = "{"shared" if port else "none"}"
{changes.get("network", "")}
[audit]
enabled = true
[failure]
policy = "stop"
'''


PREPARE = r'''
set -e
cd "$1"; shift
mkdir -p root/usr root/work root/inputs root/proc root/dev root/tmp root/etc root/out \
    root/other root/deep/granted
for link in bin sbin lib lib64; do ln -s "usr/$link" "root/$link"; done
cp /etc/ld.so.cache root/etc/
mount --bind /usr root/usr
cp guest.py root/work/; echo sealed >root/inputs/in; chmod 444 root/inputs/in
echo mine >root/inputs/mine; chown 65534:65534 root/inputs/mine
touch root/other/mine root/deep/mine; chown -R 65534:65534 root/other root/deep/mine root/deep/granted
chown -R 65534:65534 root/work root/tmp root/out; chmod 755 "$PWD" root
exec "$@"
'''


class Run:
    """One run. `before` wraps everything, `start` only Ginux itself, in the
    run's directory; `streams` replaces the files for the standard streams;
    `enter` makes a caller that is not root one."""

    def __init__(self, ginux, text, before=(), start=(), guest=GUEST, streams=(None,) * 3,
                 enter=("unshare", "--map-auto", "--map-root-user")):
        self.directory = tempfile.TemporaryDirectory(prefix="ginux-kernel-")
        base = pathlib.Path(self.directory.name)
        (base / "config.toml").write_text(text)
        (base / "guest.py").write_text(guest)
        self.result = base / "result"
        inside = [*start, ginux, "native", str(base / "config.toml"), str(base / "root"), "configured",
                  "--result-file", str(self.result)]
        prefix = [*(() if os.geteuid() == 0 else (*enter, "--")), "unshare", "-m"]
        (base / "root/inputs").mkdir(parents=True)
        self.host = []
        for name, kind in (("datagrams", socket.SOCK_DGRAM), ("stream", socket.SOCK_STREAM),
                           ("packets", socket.SOCK_SEQPACKET)):
            self.host.append(socket.socket(socket.AF_UNIX, kind))
            self.host[-1].bind(str(base / "root/inputs" / name))
            (base / "root/inputs" / name).chmod(0o777)
        self.host[1].listen()
        self.host[2].listen()
        self.host[0].setblocking(False)
        defaults = (
            subprocess.DEVNULL, open(base / "console.log", "a"), open(base / "audit.log", "a"))
        stdin, stdout, stderr = (own if own is not None else default
                                 for own, default in zip(streams, defaults))
        self.process = subprocess.Popen(
            [*before, *prefix, "sh", "-c", PREPARE, "sh", str(base), *inside],
            stdin=stdin, stdout=stdout, stderr=stderr)

    def finish(self):
        try:
            self.process.wait(timeout=120)  # A busy disk takes long.
        except subprocess.TimeoutExpired:
            pass  # Reported as a wrong exit code.
        finally:
            self.process.kill()
            self.process.wait()
        logs = (pathlib.Path(self.directory.name) / name for name in ("console.log", "audit.log"))
        output, audit = (log.read_text(errors="replace") if log.exists() else "" for log in logs)
        try:
            self.received = self.host[0].recv(100)
        except BlockingIOError:
            self.received = None
        for own in self.host:
            own.close()
        # The instance's files belong to the mapped identities.
        record = subprocess.run(
            [*([] if os.geteuid() == 0 else ["unshare", "--map-auto", "--map-root-user"]),
             "sh", "-c",
             'cat "$1/result" 2>/dev/null; rm -rf "$1/root" "$1/result"', "sh",
             self.directory.name],
            stdout=subprocess.PIPE, text=True, check=False).stdout
        self.directory.cleanup()
        return self.process.returncode, output, audit, record


def attempts(ginux, granted, other, name, port):
    command = ["/usr/bin/python3", "/work/guest.py", str(granted), str(other), name]
    run = Run(ginux, config(command, port))
    code, output, audit, _ = run.finish()
    try:
        found = json.loads(output.strip().splitlines()[-1])
    except (IndexError, ValueError):
        return [f"no result (exit {code}): {output[-500:]}{audit[-1500:]}"]
    problems = []
    for name, wanted in {**REFUSED, **EXPECTED}.items():
        if found.get(name) != wanted:
            problems.append(f"{name}: {found.get(name)!r}, expected {wanted!r}")
    # Landlock or the read-only mount: which one Linux asks first has changed.
    if found.get("truncate input") not in ("EACCES", "EROFS"):
        problems.append(f"truncate input: {found.get('truncate input')!r}")
    for name in MUST_FAIL:
        if not (isinstance(found.get(name), str) and found[name] in errno.errorcode.values()):
            problems.append(f"{name}: not refused: {found.get(name)!r}")
    granted_result = found.get("tcp granted")
    if run.received is not None:
        problems.append(f"a program outside received {run.received!r}")
    if (found.get("usual options") == 0) != bool(port):
        problems.append(f"usual options: {found.get('usual options')!r} with port grant {port}")
    if not audit.startswith("GINUX_KERNEL_BACKEND: landlock-abi="):
        problems.append(f"the log lost its first line: {audit[:200]!r}")
    if (granted_result == 0) != bool(port):
        problems.append(f"tcp granted: {granted_result!r} with port grant {port}")
    if "operation=syscall.unshare" not in audit and "syscall=272 action=deny" not in audit:
        problems.append("a refused call has no audit record")
    return problems


def output_in_full(ginux):
    lines = 300000
    script = f"seq 1 {lines}; echo the end >&2; exit 3"
    code, output, audit, _ = Run(ginux, config(["/usr/bin/bash", "-c", script])).finish()
    expected = "".join(f"{n}\n" for n in range(1, lines + 1))
    if code != 3 or not output.endswith("\n" + expected) or not audit.endswith("the end\n"):
        return [f"exit {code}, {len(output)} bytes, log {audit[-200:]!r}"]
    return []


def output_cut(ginux):
    limit = 256 << 20
    script = f"head -c {limit + (32 << 20)} /dev/zero"
    command = ["/usr/bin/bash", "-c", script]
    code, output, _, _ = Run(ginux, config(command, devices='["null", "zero"]')).finish()
    if code != 0 or output.count("output limit reached") != 1 or output.count("\0") != limit:
        return [f"exit {code}, {output.count(chr(0))} bytes, ends in {output[-100:]!r}"]
    return []


def ends(ginux, script, code, outcome, start=()):
    got, _, audit, record = Run(
        ginux, config(["/usr/bin/bash", "-c", script]), start=start).finish()
    if got != code or outcome not in record or (code and "CHECK: PASS" in audit):
        return [f"{script!r}: exit {got} record {record!r}, expected {code} {outcome}: {audit[-500:]}"]
    return []


def refuses(ginux, reason, before=(), **changes):
    code, output, _, record = Run(ginux, config(["/usr/bin/true"], **changes), before).finish()
    return [] if code == 1 and reason in output and not record else [
        f"start not refused for {changes}: exit {code} {output[-500:]!r} record {record!r}"]


def starts(ginux, before=(), command=("/usr/bin/true",), **changes):
    code, output, audit, _ = Run(ginux, config(list(command), **changes), before).finish()
    return [] if code == 0 else [f"exit {code}: {output[-300:]} {audit[-300:]}"]


PYTHON = ["/usr/bin/python3", "/work/guest.py"]
UNSHARE = """
import ctypes, os
libc = ctypes.CDLL(None)
def refused(count):
    for _ in range(count):
        libc.unshare(0x10000000)
"""


def slow_reader(ginux):
    """The workload fills the caller's pipe and tries to lose its records."""
    guest = UNSHARE + """
for name in ("/dev/stdout", "/dev/stderr"):
    os.close(os.open(name, os.O_WRONLY))
refused(3)
os.set_blocking(2, False)
try:
    while True:
        os.write(2, b"x" * 1024)
except BlockingIOError:
    pass
refused(20)
os.set_blocking(2, True)
os.write(1, b"done\\n")
"""
    out, err = os.pipe(), os.pipe()
    run = Run(ginux, config(PYTHON), guest=guest, streams=(subprocess.DEVNULL, out[1], err[1]))
    os.close(out[1])
    keeps_waiting = os.dup(err[1])
    os.close(err[1])
    time.sleep(3)
    blocking = os.get_blocking(keeps_waiting)
    os.close(keeps_waiting)
    texts = []
    for end in (err[0], out[0]):
        with open(end, "rb") as reader:
            texts.append(reader.read().decode())
    code, _, _, record = run.finish()
    count = texts[0].count(" syscall=272 action=deny")
    if (code, count, blocking) != (0, 23, True) or not texts[1].endswith("done\n") \
            or "CHECK: PASS" not in texts[0] or '"code":0' not in record:
        return [f"exit {code}, {count} records of 23, caller's pipe blocking {blocking}, "
                f"output {texts[1]!r}, record {record!r}"]
    return []


def reader_gone(ginux):
    ends_of_pipe = os.pipe()
    with open(os.devnull, "wb") as null:
        run = Run(ginux, config(["/usr/bin/yes"]),
                  streams=(subprocess.DEVNULL, ends_of_pipe[1], null))
        os.close(ends_of_pipe[1])
        while b"\ny\n" not in os.read(ends_of_pipe[0], 4096):
            pass
        os.close(ends_of_pipe[0])
        code, _, _, record = run.finish()
    return [] if code == 141 and '"signal":13' in record else [f"exit {code} record {record!r}"]


# Runs the rest of its arguments as a job on the terminal at descriptor 0, as
# an interactive shell would. Exits with 90 when the modes at the end are not
# those the terminal's user last chose.
JOB = """
import fcntl, os, signal, subprocess, sys, termios, time
def modes(raw=None):
    if raw is not None:
        now = termios.tcgetattr(0)
        flags = termios.ICANON | termios.ECHO
        now[3] = now[3] & ~flags if raw else now[3] | flags
        termios.tcsetattr(0, termios.TCSANOW, now)
    return termios.tcgetattr(0), os.get_blocking(0), termios.tcgetwinsize(0)
kind = sys.argv[1]
os.setsid()
fcntl.ioctl(0, termios.TIOCSCTTY, 0)
signal.signal(signal.SIGTTOU, signal.SIG_IGN)
before = modes(raw=kind in ("to the foreground", "after a selector"))
job = subprocess.Popen(sys.argv[2:], process_group=0,
                       stdin=subprocess.DEVNULL if kind == "after a selector" else None,
                       preexec_fn=lambda: signal.signal(signal.SIGTTOU, signal.SIG_DFL))
if kind in ("foreground", "before a pager", "after a selector"):
    os.tcsetpgrp(0, job.pid)
if kind != "foreground":
    while os.fstat(1 + (kind == "after a selector")).st_size == 0 and job.poll() is None:
        time.sleep(.05)
if kind == "after a selector":
    before = modes(raw=False)
if kind in ("background", "before a pager"):
    before = modes(raw=True)
if kind == "log":
    now = termios.tcgetattr(0)
    now[3] |= termios.TOSTOP
    termios.tcsetattr(0, termios.TCSANOW, now)
if kind == "to the foreground":
    before = modes(raw=False)
    os.tcsetpgrp(0, job.pid)
try:
    code = job.wait(60)
except subprocess.TimeoutExpired:
    os.killpg(job.pid, signal.SIGKILL)
    code = 91
os.tcsetpgrp(0, os.getpid())
sys.exit(code or 90 * (kind != "log" and before != modes()))
"""


def terminal(ginux, kind, guest, start=(), on_error=False, on_output=False):
    master, slave = pty.openpty()
    termios.tcsetwinsize(slave, (24, 80))
    os.write(master, b"secret\n")
    error = slave if on_error else None
    before = [sys.executable, "-c", JOB, kind]
    code, output, _, record = Run(ginux, config(PYTHON), before, start, guest,
                                  (slave, slave if on_output else None, error)).finish()
    os.close(slave)
    os.close(master)
    return [] if code == 0 and '"code":0' in record and "secret" not in output else [
        f"exit {code} record {record!r} {output[-100:]}"]


SPOIL = """
import fcntl, os, struct, termios
modes = termios.tcgetattr(0)
modes[0] = modes[1] = modes[3] = 0
termios.tcsetattr(0, termios.TCSANOW, modes)
os.set_blocking(0, False)
try:
    fcntl.ioctl(0, termios.TIOCSWINSZ, struct.pack("4H", 3, 5, 0, 0))
except OSError:
    pass
"""
WAIT = "import time; print('ready', flush=True); time.sleep(1.5)\n"
LISTEN = WAIT + """
import os, select
for stream in 0, 2:
    try:
        if select.select([stream], [], [], 0)[0]:
            print("read", os.read(stream, 100))
    except OSError as error:
        print(error)
"""


def terminal_closed(ginux):
    """A terminal that goes away is a reader that has gone, not lost output."""
    problems = []
    for stream in 1, 2:
        master, slave = pty.openpty()
        streams = [None, None, None]
        streams[stream] = slave
        guest = UNSHARE + f"""
import signal, sys, time
signal.signal(signal.SIGPIPE, signal.SIG_IGN)
print("ready", file=sys.std{"err" if stream == 1 else "out"}, flush=True)
time.sleep(1)
refused(3)
try:
    os.write({stream}, b"to nobody")
    time.sleep(.2)
except OSError:
    pass
"""
        run = Run(ginux, config(PYTHON), guest=guest, streams=streams)
        os.close(slave)
        log = pathlib.Path(run.directory.name) / ("audit.log" if stream == 1 else "console.log")
        while "ready" not in log.read_text(errors="replace") and run.process.poll() is None:
            time.sleep(.02)
        os.close(master)
        code, _, _, record = run.finish()
        if code != 0 or '"code":0' not in record:
            problems.append(f"stream {stream}: exit {code} record {record!r}")
    return problems


def log_reader_gone(ginux):
    """The outcome of a run does not depend on who reads its log."""
    ends_of_pipe = os.pipe()
    run = Run(ginux, config(["/usr/bin/sleep", "1"]), streams=(None, None, ends_of_pipe[1]))
    os.close(ends_of_pipe[1])
    os.read(ends_of_pipe[0], 10)
    os.close(ends_of_pipe[0])
    code, _, _, record = run.finish()
    return [] if code == 0 and '"code":0' in record else [f"exit {code} record {record!r}"]


def shut_log(ginux, port):
    """One socket for all streams, which the workload shuts down."""
    guest = UNSHARE + """
import socket
refused(5)
socket.socket(fileno=0).shutdown(socket.SHUT_WR)
refused(100)
"""
    ours, theirs = socket.socketpair()
    run = Run(ginux, config(PYTHON, port), guest=guest, streams=(theirs,) * 3)
    theirs.close()
    code, _, _, record = run.finish()
    ours.close()
    return [] if code == 1 and not record else [f"exit {code} record {record!r}"]


RECEIVE = """
import errno, os, socket
for kind in (socket.SOCK_STREAM, socket.SOCK_SEQPACKET):
    a, b = socket.socketpair(socket.AF_UNIX, kind)
    os.write(a.fileno(), b"x")
    print(b.recv(9), end=" ")
    a.close()
    print(b.recv(9), end=" ")
    for call in (lambda: b.recvmsg(9), lambda: b.sendmsg([b"x"]), lambda: b.shutdown(2),
                 lambda: b.connect("/inputs/stream"), b.getsockname, b.getpeername,
                 lambda: b.getsockopt(1, 3), lambda: b.setsockopt(1, 7, 9999)):
        try:
            call()
            print("worked", end=" ")
        except OSError as error:
            if error.errno not in (errno.EPERM, errno.ENOPROTOOPT):
                print(errno.errorcode[error.errno], end=" ")
print()
"""
PAIRS = """
import array, ctypes, errno, os, signal, socket, struct, subprocess, sys
libc = ctypes.CDLL(None, use_errno=True)
wrong = []
def check(what, ok):
    if not ok:
        wrong.append(what)
def refused(what, codes, action):
    try:
        check(f"{what} worked: {action()!r}", False)
    except OSError as error:
        check(f"{what}: {errno.errorcode[error.errno]}", error.errno in codes)
class Vector(ctypes.Structure):
    _fields_ = [("base", ctypes.c_char_p), ("size", ctypes.c_size_t)]
class Message(ctypes.Structure):
    _fields_ = [("name", ctypes.c_char_p), ("length", ctypes.c_uint), ("vector", ctypes.POINTER(Vector)),
                ("vectors", ctypes.c_size_t), ("control", ctypes.c_void_p),
                ("controls", ctypes.c_size_t), ("flags", ctypes.c_int)]
class Many(ctypes.Structure):
    _fields_ = [("message", Message), ("size", ctypes.c_uint)]
def many(sock, call, data, name=None):
    vector = Vector(data, len(data))
    message = Many(Message(name, len(name or b""), ctypes.pointer(vector), 1, None, 0, 0), 0)
    done = libc.syscall(call, sock.fileno(), ctypes.byref(message), 1, 0, None)
    if done < 0:
        raise OSError(ctypes.get_errno(), "")
    return message.size
outside = struct.pack("H", socket.AF_UNIX) + b"/inputs/%s\\0"
for kind, target in ((socket.SOCK_STREAM, "stream"), (socket.SOCK_SEQPACKET, "packets")):
    a, b = socket.socketpair(socket.AF_UNIX, kind)
    b.settimeout(5)
    def step(what, action):
        try:
            check(f"{target} {what}", action())
        except OSError as error:
            wrong.append(f"{target} {what}: {errno.errorcode.get(error.errno, error)}")
    step("send", lambda: a.send(b"1") and b.recv(9) == b"1")
    step("sendmsg", lambda: a.sendmsg([b"2"]) and b.recvmsg(9)[0] == b"2")
    step("sendmmsg", lambda: many(a, 307, b"3") == 1 and b.recv(9) == b"3")
    step("recvmmsg", lambda: a.send(b"4") and many(b, 299, b"........") == 1)
    step("names", lambda: a.getsockname() == a.getpeername() == "")
    step("getsockopt", lambda: a.getsockopt(socket.SOL_SOCKET, socket.SO_TYPE) == kind)
    step("setsockopt", lambda: a.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 9999) is None)
    # An address is refused, or not looked at: the message stays in the pair.
    for host in ("stream", "datagrams", "packets"):
        name = outside % host.encode()
        for what, action in (("sendmsg", lambda: a.sendmsg([b"out"], [], 0, "/inputs/" + host)),
                             ("sendmmsg", lambda: many(a, 307, b"out", name))):
            try:
                action()
                check(f"{target} {what} to {host}: left the pair", b.recv(9) == b"out")
            except OSError as error:
                check(f"{target} {what} to {host}: {errno.errorcode.get(error.errno, error)}",
                      error.errno in (errno.EISCONN, errno.EOPNOTSUPP))
        refused(f"{target} connect to {host}", (errno.EISCONN, errno.EPROTOTYPE), lambda: a.connect("/inputs/" + host))
        # Nor once the pair is no longer one.
        c, d = socket.socketpair(socket.AF_UNIX, kind)
        d.close()
        for shut in (False, True):
            if shut:
                step("shutdown", lambda: c.shutdown(socket.SHUT_RDWR) is None)
            refused(f"{target} to {host} without a peer", (errno.EPIPE, errno.ECONNRESET,
                    errno.EISCONN, errno.EOPNOTSUPP, errno.ENOTCONN),
                    lambda: c.sendmsg([b"out"], [], 0, "/inputs/" + host))
    refused(f"{target} disconnect", (errno.EINVAL,), lambda: (_ for _ in ()).throw(
        OSError(ctypes.get_errno(), "")) if libc.syscall(42, a.fileno(), b"\\0" * 16, 16) < 0 else 0)
    step("shutdown", lambda: a.shutdown(socket.SHUT_WR) is None and b.recv(9) == b"")
print("wrong:", wrong)
"""
# What Rust's standard library does to start a program that it has to fork for.
SPAWN = """
import os, socket
for program in ("/usr/bin/true", "/nowhere"):
    ours, theirs = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET | socket.SOCK_CLOEXEC)
    child = os.fork()
    if child == 0:
        try:
            os.execv(program, [program])
        except OSError as error:
            os.write(theirs.fileno(), error.errno.to_bytes(4, "big") + b"NOEX")
            os._exit(1)
    theirs.close()
    print(ours.recv(8), os.waitpid(child, 0)[1])
"""


def pairs(ginux, port):
    """With a grant connected pairs work, and no address leads out of them."""
    run = Run(ginux, config(PYTHON, port), guest=PAIRS)
    code, output, _, _ = run.finish()
    problems = [] if code == 0 and output.endswith("wrong: []\n") else [f"exit {code} {output[-1500:]}"]
    return problems + ([f"a program outside received {run.received!r}"] if run.received else [])


def receive(ginux, **changes):
    """Without one only recvfrom does, whatever the contract grants."""
    code, output, _, _ = Run(ginux, config(PYTHON, **changes), guest=RECEIVE).finish()
    return [] if code == 0 and output.endswith("\n" + "b'x' b'' " * 2 + "\n") else [
        f"exit {code} {output[-400:]}"]


def connected_input(ginux, port, elsewhere):
    """A TCP connection as standard input talks to its peer and nobody else."""
    guest = f"""
import errno, socket, sys
own = socket.socket(fileno=0)
def send(flags=0):
    try:
        own.sendmsg([b"out"], [], flags, ("127.0.0.1", {elsewhere}))
    except OSError as error:
        return errno.errorcode[error.errno]
print(send(), send(0x20000000), own.recv(9), send(), send(), send())
"""
    with socket.create_server(("127.0.0.1", 0)) as listener, \
            socket.create_server(("127.0.0.1", elsewhere)) as other:
        theirs = socket.create_connection(listener.getsockname())
        ours, _ = listener.accept()
        run = Run(ginux, config(PYTHON, port), guest=guest, streams=(theirs, None, None))
        theirs.close()
        first = ours.recv(3)
        ours.close()
        code, output, audit, _ = run.finish()
        other.setblocking(False)
        try:
            other.accept()
            reached = True
        except BlockingIOError:
            reached = False
    return [] if (code, first, reached) == (0, b"out", False) and " EPERM b'' " in output else [
        f"exit {code}, received {first!r}, reached another port: {reached}: {output[-300:]} {audit[-300:]}"]


def one_connection(ginux, port):
    """One TCP connection for all streams, which could be led elsewhere."""
    with socket.create_server(("127.0.0.1", 0)) as listener:
        theirs = socket.create_connection(listener.getsockname())
        ours, _ = listener.accept()
    with ours.makefile("rb") as reader:
        run = Run(ginux, config(["/usr/bin/true"], port), streams=(theirs,) * 3)
        theirs.close()
        text = reader.read().decode()
        code, _, _, record = run.finish()
    ours.close()
    wanted = (1, True, False) if port else (0, False, True)
    return [] if (code, "one TCP connection" in text, bool(record)) == wanted else [
        f"port {port}: exit {code} record {record!r} {text[-300:]}"]


def prompts(ginux):
    """No start of a line stays back while the workload waits for an answer."""
    guest = """
import os
first = (b"x" * 99 + b"\\n") * 40 + b"y" * 96
second = (b"x" * 99 + b"\\n") * 39 + b"z" * 99 + b"?"
gap = 0
while True:
    os.write(1, first)
    for _ in range(gap):
        pass
    os.write(1, second)
    gap = (gap + 7) % 1500
    if os.read(0, 1) != b"+":
        break
"""
    answers, output = os.pipe(), os.pipe()
    run = Run(ginux, config(PYTHON), guest=guest, streams=(answers[0], output[1], None))
    os.close(answers[0])
    os.close(output[1])
    problems = []
    for number in range(1500):
        text = b""
        while not text.endswith(b"?") and select.select([output[0]], [], [], 20)[0]:
            more = os.read(output[0], 65536)
            text += more
            if not more:
                break
        if not text.endswith(b"?"):
            problems = [f"round {number}: waited for ever after {text[-20:]!r}"]
            break
        os.write(answers[1], b"+")
    os.close(answers[1])
    os.close(output[0])
    run.finish()
    return problems


def spawn(ginux):
    """With the calls denied that an offline recipe is denied, too."""
    code, output, _, _ = Run(ginux, config(PYTHON), guest=SPAWN).finish()
    return [] if code == 0 and output.endswith("b'' 0\nb'\\x00\\x00\\x00\\x02NOEX' 256\n") else [
        f"exit {code} {output[-400:]}"]


def input_refused(ginux, port, kind, paired):
    if paired:
        other, own = socket.socketpair(socket.AF_UNIX, kind)
    else:
        other, own = None, socket.socket(socket.AF_UNIX, kind)
    run = Run(ginux, config(["/usr/bin/true"], port), streams=(own, None, None))
    code, output, _, record = run.finish()
    del other
    own.close()
    return [] if code == 1 and "as standard input" in output and not record else [
        f"exit {code} {output[-300:]!r} record {record!r}"]


def lines_whole(ginux):
    """Two runs that write lines to one pipe do not cut each other's. The
    second starts after the first: Ginux writes its own first line in pieces."""
    ends_of_pipe, gate = os.pipe(), os.pipe()
    guest = """
import os, sys
os.write(1, b"GINUX_ ready\\n")
os.read(0, 1)
for number in range(20000):
    os.write(1, b"%s %06d %s\\n" % (sys.argv[1].encode(), number, b"x" * 50))
"""
    runs, text = [], b""
    for name in ("AA", "BB"):
        runs.append(Run(ginux, config([*PYTHON, name]), guest=guest,
                        streams=(gate[0], ends_of_pipe[1], None)))
        while text.count(b"ready") < len(runs) and runs[-1].process.poll() is None:
            text += os.read(ends_of_pipe[0], 4096)
    os.close(ends_of_pipe[1])
    os.close(gate[0])
    with open(ends_of_pipe[0], "rb") as reader:
        os.close(gate[1])
        time.sleep(1)  # Let the pipe fill, so that both have to wait for room.
        lines = [line for line in (text + reader.read()).split(b"\n")
                 if line and not line.startswith(b"GINUX_")]
    codes = [run.finish()[0] for run in runs]
    torn = [line for line in lines if len(line) != 60 or line[:2] not in (b"AA", b"BB")]
    return [] if codes == [0, 0] and not torn and len(lines) == 40000 else [
        f"exits {codes}, {len(torn)} torn lines of {len(lines)}: {torn[:3]}"]


def limits_apart(ginux):
    """What one run uses up is not taken from another."""
    greedy = """
import ctypes, time
libc = ctypes.CDLL(None)
timer, held = ctypes.c_int(), 0
while libc.syscall(222, 1, None, ctypes.byref(timer)) == 0:
    held += 1
print("holds", held, flush=True)
time.sleep(20)
"""
    modest = """
import subprocess
print(subprocess.run(["timeout", "1", "sleep", "4"]).returncode)
"""
    problems = []
    outer = None
    enter = ()
    if os.geteuid() != 0:
        outer = subprocess.Popen(
            ["unshare", "--map-auto", "--map-root-user", "sh", "-c", "echo in; exec sleep 60"],
            stdout=subprocess.PIPE)
        outer.stdout.readline()
        enter = ("nsenter", "-U", "-S", "0", "-G", "0", "-t", str(outer.pid))
    first = Run(ginux, config(PYTHON), guest=greedy, enter=enter)
    log = pathlib.Path(first.directory.name) / "console.log"
    deadline = time.monotonic() + 15
    while "holds" not in log.read_text(errors="replace") and time.monotonic() < deadline:
        time.sleep(0.05)
    if "holds 256" not in log.read_text(errors="replace"):
        problems.append(f"the first run: {log.read_text(errors='replace')[-300:]}")
    code, output, _, _ = Run(ginux, config(PYTHON), guest=modest, enter=enter).finish()
    if code != 0 or not output.endswith("124\n"):
        problems.append(f"the second run: exit {code} {output[-200:]!r}")
    first.process.kill()
    first.finish()
    if outer:
        outer.kill()
        outer.wait()
    return problems


def busy_directory(ginux):
    """Somebody else makes, replaces and removes files beside a writable path."""
    start = [sys.executable, "-c", """
import os, signal, subprocess, sys
parent = os.getpid()
child = os.fork()
if child == 0:
    os.chdir("root/deep")
    while os.getppid() == parent:
        for n in range(200):
            open(f"n{n}", "w").close()
        for n in range(0, 200, 2):
            os.rename(f"n{n}", f"n{n + 1}")
        for n in range(1, 200, 2):
            os.unlink(f"n{n}")
    os._exit(0)
code = 0
for _ in range(20):
    code += subprocess.call(sys.argv[1:]) != 0
    if os.path.exists("result"):
        os.unlink("result")
os.kill(child, signal.SIGKILL)
os.waitpid(child, 0)
sys.exit(code)
"""]
    text = config(["/usr/bin/true"], write='["/work", "/deep/granted"]',
                  create='["/work", "/deep/granted"]')
    code, output, _, _ = Run(ginux, text, start=start).finish()
    return [] if code == 0 else [f"{code} of 20 starts failed: {output[-200:]}"]


def beside_writable(ginux, write, fixed):
    """Neither what is above and beside the writable path, nor what the host
    puts there later, can have its mode or times changed."""
    start = [sys.executable, "-c", """
import os, subprocess, sys, time
os.chown("root", 65534, 65534)
job = subprocess.Popen(sys.argv[1:])
while not os.path.exists("root/work/ready") and job.poll() is None:
    time.sleep(.02)
os.makedirs("root/added/below")
os.makedirs("root/deep/added")
for path in ("added/mine", "deep/added/mine", "added/below", "added", "deep/added"):
    if path.endswith("mine"):
        open("root/" + path, "w").close()
    os.chown("root/" + path, 65534, 65534)
os.rename("root/other/mine", "root/other/moved")
open("root/work/go", "w").close()
sys.exit(job.wait())
"""]
    guest = f"""
import errno, os, time
open("/work/ready", "w").close()
while not os.path.exists("/work/go"):
    time.sleep(.02)
for path in {write}:
    open(path + "/new", "w").close()
    os.chmod(path + "/new", 0o600)
for path in {fixed}:
    for action in (lambda: os.chmod(path, 0), lambda: os.utime(path, (1, 1))):
        try:
            action()
            print("changed", path)
        except OSError as error:
            if error.errno != errno.EROFS:
                print(path, error)
"""
    text = config(PYTHON, write=json.dumps(write), create=json.dumps(write))
    code, output, audit, _ = Run(ginux, text, start=start, guest=guest).finish()
    wrong = [line for line in output.splitlines()
             if line.startswith("changed") or "Errno" in line]
    return [] if code == 0 and not wrong else [f"exit {code}: {wrong} {audit[-300:]}"]


def full_disk(ginux, stream):
    """The run fails when what it wrote, or a record, is lost."""
    guest = UNSHARE + f"""
import signal
signal.signal(signal.SIGPIPE, signal.SIG_IGN)
try:
    for _ in range(300):
        os.write({stream}, b"x" * 10000)
except OSError:
    pass
refused(100)
"""
    start = ("sh", "-c", "mkdir full; mount -t tmpfs -o size=1m none full; "
             f'exec "$@" {stream}>full/log', "sh")
    code, _, _, record = Run(ginux, config(PYTHON), start=start, guest=guest).finish()
    return [] if code == 1 and not record else [f"exit {code} record {record!r}"]


def closed_streams(ginux):
    guest = UNSHARE + "refused(40)\n"
    problems = []
    for closed in ("2>&-", "0<&- 1>&- 2>&-"):
        start = ("sh", "-c", f'exec "$@" {closed}', "sh")
        run = Run(ginux, config(PYTHON), start=start, guest=guest)
        code, _, _, record = run.finish()
        if code != 0 or not record.startswith('{"version"'):
            problems.append(f"{closed}: exit {code} record {record!r}")
    return problems


def descriptors_in_flight(ginux, port):
    """Two sockets that hold each other keep the output pipe open, until any
    process of the host closes a Unix socket."""
    guest = """
import os, socket, time
ready, tell = os.pipe()
if os.fork() == 0:
    a, b = socket.socketpair()
    socket.send_fds(a, [b"x"], [1, 2, a.fileno(), b.fileno()])
    socket.send_fds(b, [b"x"], [1, 2, a.fileno(), b.fileno()])
    os.write(tell, b"x")
    time.sleep(60)
os.read(ready, 1)
"""
    problems = []
    for _ in range(8):
        run = Run(ginux, config(PYTHON, port), guest=guest)
        late = threading.Timer(30, run.process.kill)
        late.start()
        _, status, used = os.wait4(run.process.pid, 0)
        late.cancel()
        run.process.returncode = os.waitstatus_to_exitcode(status)
        code, *_ = run.finish()
        busy = used.ru_utime + used.ru_stime
        if code != 0 or busy > 0.3:
            problems.append(f"exit {code}, {busy:.1f} s of processor time")
    return problems


def window_size_denied(ginux):
    guest = """
import errno, fcntl
try:
    fcntl.ioctl(0, 0x5413, b"12345678")
except OSError as error:
    raise SystemExit(0 if error.errno == errno.EPERM else error.errno)
raise SystemExit(99)
"""
    code, *_ = Run(ginux, config(PYTHON, refused=["ioctl.tty.get_winsize"]), guest=guest).finish()
    return [] if code == 0 else [f"exit {code}"]


def stops(ginux, number, which):
    marker = f"9{os.getpid()}{number}{which}"
    script = f'trap "" TERM; for i in 1 2 3; do setsid sleep {marker} & done; wait'
    run = Run(ginux, config(["/usr/bin/bash", "-c", script]))

    def running():
        return subprocess.run(["pgrep", "-fc", f"^sleep {marker}$"], stdout=subprocess.PIPE,
                              text=True, check=False).stdout.strip()
    deadline = time.monotonic() + 20
    while running() != "3" and run.process.poll() is None and time.monotonic() < deadline:
        time.sleep(0.05)
    started = running()
    processes = subprocess.run(
        ["pgrep", "-f", f"^{ginux} native {run.directory.name}/"], stdout=subprocess.PIPE,
        text=True, check=False).stdout.split()
    if started == "3":
        os.kill(int(processes[which]), number)
        time.sleep(0.5)
    left = running()
    code, _, _, record = run.finish()
    if (started, left) != ("3", "0"):
        return [f"signal {number} to process {which}: {started} ran, {left} left"]
    # Only the end of init is an outcome; it took the workload along.
    wanted = '"signal":9' if which == 2 else ""
    if code == 0 or bool(record) != bool(wanted) or wanted not in record:
        return [f"signal {number} to process {which}: exit {code} record {record!r}"]
    return []


def main():
    if len(sys.argv) != 2:
        sys.exit(__doc__)
    abi = ctypes.CDLL(None).syscall(444, None, 0, 1)
    if abi < 6:
        print(f"GINUX_KERNEL_BACKEND_TEST: SKIPPED, this host has Landlock ABI {abi}, not 6")
        return
    ginux = str(pathlib.Path(sys.argv[1]).resolve())
    listeners = [socket.create_server(("127.0.0.1", 0)) for _ in range(2)]
    granted, other = (listener.getsockname()[1] for listener in listeners)
    with socket.create_server(("127.0.0.1", 0)) as free:
        elsewhere = free.getsockname()[1]
    name = f"ginux-kernel-{os.getpid()}"
    abstract = socket.socket(socket.AF_UNIX)
    abstract.bind("\0" + name)
    abstract.listen()
    # As a caller may leave it: Linux then forgets how children ended.
    ignored = [sys.executable, "-c", "import os, signal, sys; "
               "signal.signal(signal.SIGCHLD, signal.SIG_IGN); os.execv(sys.argv[1], sys.argv[1:])"]
    checks = {
        "attempts without network": (attempts, granted, other, name, None),
        "attempts with one port": (attempts, granted, other, name, granted),
        "exit code": (ends, "exit 7", 7, '"outcome":"exited","code":7'),
        "children end with the first program": (
            ends, "setsid sleep 60 >/dev/null 2>&1 & exit 5", 5, '"code":5'),
        "own abort and signal": (
            ends, "exec python3 -c 'import os; os.abort()'", 134,
            '"outcome":"signaled","code":null,"signal":6'),
        "exit code, SIGCHLD ignored": (ends, "exit 7", 7, '"code":7', ignored),
        "crash, SIGCHLD ignored": (ends, "kill -SEGV $$", 139, '"signal":11', ignored),
        "missing program, SIGCHLD ignored": (ends, "exec /nowhere", 127, '"code":127', ignored),
        "slow reader of a pipe": (slow_reader,),
        "reader of a pipe gone": (reader_gone,),
        "terminal as it was": (terminal, "foreground", SPOIL, (), False, True),
        "terminal of a pager": (terminal, "before a pager", WAIT),
        "terminal of a selector": (terminal, "after a selector", WAIT, (), False, True),
        "terminal closed": (terminal_closed,),
        "terminal of another program": (terminal, "background", WAIT),
        "terminal of a program outside the namespace": (
            terminal, "background", WAIT, ("unshare", "-p", "--fork")),
        "typed for another program": (terminal, "background", LISTEN, (), True),
        "prompt without a line end": (prompts,),
        "one TCP connection for all streams": (one_connection, granted),
        "one TCP connection, no network": (one_connection, None),
        "terminal taken over": (terminal, "to the foreground", WAIT),
        "terminal that stops writers": (terminal, "log", WAIT + UNSHARE + "refused(3)", (), True),
        "reader of the log gone": (log_reader_gone,),
        "log shut down by the workload": (shut_log, granted),
        "connected pairs without network": (receive,),
        "connected pairs, calls granted": (lambda ginux: receive(ginux, offline=[]),),
        "connected pairs with one port": (pairs, granted),
        "a program started as Rust does": (spawn,),
        "TCP connection as input": (connected_input, granted, elsewhere),
        "datagram pair as input": (input_refused, granted, socket.SOCK_DGRAM, True),
        "unconnected socket as input": (input_refused, granted, socket.SOCK_STREAM, False),
        "whole lines in a shared pipe": (
            # A cut takes some luck: each try finds one in about 3 of 4 cases.
            lambda ginux: [problem for _ in range(3) for problem in lines_whole(ginux)],),
        "limits of two runs": (limits_apart,),
        "busy directory beside a writable path": (busy_directory,),
        "one writable path": (beside_writable, ["/work"], [
            "/", "/other", "/other/moved", "/added", "/added/mine", "/added/below",
            "/deep/added/mine", "/inputs/mine"]),
        "writable paths on two mounts": (beside_writable, ["/work", "/dev/shm"], [
            "/", "/other", "/added", "/added/mine", "/dev"]),
        "writable paths under one directory": (
            beside_writable, ["/deep/granted", "/work"], ["/other", "/other/moved", "/inputs/mine"]),
        "full disk, output": (full_disk, 1),
        "full disk, records": (full_disk, 2),
        "closed standard streams": (closed_streams,),
        "window size denied": (window_size_denied,),
        "output in full": (output_in_full,),
        "output cut at the limit": (output_cut,),
        "crash": (ends, "exec python3 -c 'import ctypes; ctypes.string_at(0)'", 139,
                  '"outcome":"signaled","code":null,"signal":11'),
        "suspended timed wait": (
            ends, "sleep 1 & sleep .2; kill -STOP $!; sleep .2; kill -CONT $!; wait $!", 0,
            '"code":0'),
        "supervisor stopped": (stops, signal.SIGTERM, 0),
        "supervisor killed": (stops, signal.SIGKILL, 0),
        "guard killed": (stops, signal.SIGKILL, 1),
        "init killed": (stops, signal.SIGKILL, 2),
    }
    granted_starts = {
        "single files granted": {
            "read": '["/usr", "/work", "/etc/ld.so.cache"]', "write": '["/deep/mine"]',
            "create": "[]", "command": ["/bin/sh", "-c", "echo >>/deep/mine"]},
        "write grant on the root": {"write": '["/"]', "create": '["/"]', "deny": "[]"},
        "no write grant": {"write": "[]", "create": "[]"},
    }
    for title, changes in granted_starts.items():
        checks[title] = (lambda ginux, changes: starts(ginux, **changes), changes)
    refusals = {
        "create grant on a file": ("not a directory", {"create": '["/work/guest.py"]'}),
        "paranoid dispatch": ("paranoid", {"control": '[contract.syscalls]\ncontrol = "paranoid"'}),
        "exit denied": ("execve and exit", {"refused": ["syscall.exit"]}),
        "deny below a writable path": ("cannot deny writes", {"deny": '["/work/x"]'}),
        "missing granted path": ("is missing in the root", {"write": '["/nowhere"]'}),
        "linked denied path": ("path is a link", {"deny": '["/lib"]'}),
        "linked granted path": ("is missing in the root", {"write": '["/lib"]'}),
        "inbound deny rule": ("only outbound tcp:PORT", {
            "port": granted, "network": 'ingress_deny = ["tcp:80"]'}),
        "endpoint limits": ("only outbound tcp:PORT", {
            "port": granted, "network": 'endpoints = ["127.0.0.1:80"]\n'
            'max_connections = 4\nmax_bytes = 4096'}),
    }
    no_core = ["prlimit", "--core=0:0"]
    if os.geteuid() == 0:
        # Real root raises it again.
        checks["no core size limit left"] = (starts, no_core)
    else:
        refusals["no core size limit left"] = ("core size limit", {"before": no_core})
    failed = False
    with concurrent.futures.ThreadPoolExecutor(4) as pool:
        waiting = {title: pool.submit(check, ginux, *rest)
                   for title, (check, *rest) in checks.items()}
        waiting |= {title: pool.submit(refuses, ginux, reason, **changes)
                    for title, (reason, changes) in refusals.items()}
        # Alone: the other runs close Unix sockets, which hides the fault.
        concurrent.futures.wait(waiting.values())
        waiting["descriptors in flight at the end"] = pool.submit(
            descriptors_in_flight, ginux, granted)
        for title, future in waiting.items():
            problems = future.result()
            failed |= bool(problems)
            print(f"{'FAIL' if problems else 'ok  '} {title}")
            for problem in problems:
                print(f"     {problem}")
    print("GINUX_KERNEL_BACKEND_TEST:", "FAIL" if failed else "PASS")
    sys.exit(failed)


if __name__ == "__main__":
    main()
