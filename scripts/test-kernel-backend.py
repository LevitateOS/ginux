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
import signal
import socket
import subprocess
import sys
import tempfile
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
    "write tmp not granted": "EACCES", "write input": "EACCES", "remove input": "EROFS",
    "truncate input": "EROFS", "write input by link": "EACCES", "write root": "EACCES",
    "write usr": "EACCES", "set-ID chmod": "EPERM", "set-ID open": "EPERM",
    "chmod own-looking input": "EROFS", "touch own-looking input": "EROFS",
    "device node": "EPERM", "proc host file": "ENOENT", "proc write": "EACCES",
    "init memory write": "EACCES", "clone3": "ENOSYS", "x32 getpid": "ENOSYS",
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
    "listen", "udp", "netlink", "host abstract socket",
]
EXPECTED = {
    "ids": [1000, 1000, 2, 1], "write work": 0, "fifo": 0, "processes": ["1", "2"],
    "devices": ["fd", "null", "random", "shm", "stderr", "stdin", "stdout", "urandom", "zero"],
    "release": "6.12.0-ginux-abi1", "capabilities": "0000000000000000", "crowd refused": 1,
    "core limit stays": [1, 1, 1, 1], "guard answers while its pipe is emptied": 1,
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
    deny = ["syscall.accept*", "syscall.bind", "syscall.listen"] + ([] if port else OFFLINE)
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
[contract.filesystem]
default = "deny"
read = ["/"]
write = {changes.get("write", '["/work"]')}
create = ["/work"]
deny = {changes.get("deny", '["/inputs"]')}
'''
    if port:
        text += f'[contract.network]\ndefault = "deny"\noutbound = ["tcp:{port}"]\n'
    return text + f'''[storage]
assignments = []
[devices]
assignments = ["null", "random", "urandom"]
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
mkdir -p root/usr root/work root/inputs root/proc root/dev root/tmp root/etc
for link in bin sbin lib lib64; do ln -s "usr/$link" "root/$link"; done
cp /etc/ld.so.cache root/etc/
mount --bind /usr root/usr
cp guest.py root/work/; echo sealed >root/inputs/in; chmod 444 root/inputs/in
echo mine >root/inputs/mine; chown 65534:65534 root/inputs/mine
chown -R 65534:65534 root/work root/tmp; chmod 755 "$PWD" root
exec "$@"
'''


class Run:
    def __init__(self, ginux, text, before=()):
        self.directory = tempfile.TemporaryDirectory(prefix="ginux-kernel-")
        base = pathlib.Path(self.directory.name)
        (base / "config.toml").write_text(text)
        (base / "guest.py").write_text(GUEST)
        self.result = base / "result"
        inside = [ginux, "native", str(base / "config.toml"), str(base / "root"), "configured",
                  "--result-file", str(self.result)]
        prefix = ["unshare", "-m"] if os.geteuid() == 0 else [
            "unshare", "--map-auto", "--map-root-user", "-m"]
        self.process = subprocess.Popen(
            [*before, *prefix, "sh", "-c", PREPARE, "sh", str(base), *inside],
            stdin=subprocess.DEVNULL, stdout=open(base / "console.log", "a"),
            stderr=open(base / "audit.log", "a"))

    def finish(self):
        try:
            self.process.wait(timeout=30)
        except subprocess.TimeoutExpired:
            pass  # Reported as a wrong exit code.
        finally:
            self.process.kill()
            self.process.wait()
        output, audit = (
            (pathlib.Path(self.directory.name) / name).read_text(errors="replace")
            for name in ("console.log", "audit.log"))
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
    code, output, audit, _ = Run(ginux, config(command, port)).finish()
    try:
        found = json.loads(output.strip().splitlines()[-1])
    except (IndexError, ValueError):
        return [f"no result (exit {code}): {output[-500:]}{audit[-1500:]}"]
    problems = []
    for name, wanted in {**REFUSED, **EXPECTED}.items():
        if found.get(name) != wanted:
            problems.append(f"{name}: {found.get(name)!r}, expected {wanted!r}")
    for name in MUST_FAIL:
        if not (isinstance(found.get(name), str) and found[name] in errno.errorcode.values()):
            problems.append(f"{name}: not refused: {found.get(name)!r}")
    granted_result = found.get("tcp granted")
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
    code, output, _, _ = Run(ginux, config(["/usr/bin/bash", "-c", script])).finish()
    if code != 0 or output.count("output limit reached") != 1 or output.count("\0") != limit:
        return [f"exit {code}, {output.count(chr(0))} bytes, ends in {output[-100:]!r}"]
    return []


def ends(ginux, script, code, outcome):
    got, _, audit, record = Run(ginux, config(["/usr/bin/bash", "-c", script])).finish()
    if got != code or outcome not in record:
        return [f"{script!r}: exit {got} record {record!r}, expected {code} {outcome}: {audit[-500:]}"]
    return []


def refuses(ginux, reason, before=(), **changes):
    code, output, _, record = Run(ginux, config(["/usr/bin/true"], **changes), before).finish()
    return [] if code == 1 and reason in output and not record else [
        f"start not refused for {changes}: exit {code} {output[-500:]!r} record {record!r}"]


def starts(ginux, before):
    code, output, audit, _ = Run(ginux, config(["/usr/bin/true"]), before).finish()
    return [] if code == 0 else [f"exit {code}: {output[-300:]} {audit[-300:]}"]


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
    run.finish()
    return [] if (started, left) == ("3", "0") else [
        f"signal {number} to process {which}: {started} ran, {left} left"]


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
    name = f"ginux-kernel-{os.getpid()}"
    abstract = socket.socket(socket.AF_UNIX)
    abstract.bind("\0" + name)
    abstract.listen()
    checks = {
        "attempts without network": (attempts, granted, other, name, None),
        "attempts with one port": (attempts, granted, other, name, granted),
        "exit code": (ends, "exit 7", 7, '"outcome":"exited","code":7'),
        "children end with the first program": (
            ends, "setsid sleep 60 >/dev/null 2>&1 & exit 5", 5, '"code":5'),
        "own abort and signal": (
            ends, "exec python3 -c 'import os; os.abort()'", 134,
            '"outcome":"signaled","code":null,"signal":6'),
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
    }
    refusals = {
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
