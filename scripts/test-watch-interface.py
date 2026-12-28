#!/usr/bin/env python3
"""Watches follow the contract's read list; sockets do not pick an interface."""
import json
import os
import pathlib
import socket
import subprocess
import sys
import tempfile

GUEST = r'''
import ctypes, errno, json, os, select, socket, struct, sys
libc = ctypes.CDLL(None, use_errno=True)
found = {}
def tried(name, action):
    try:
        found[name] = action() or 0
    except OSError as error:
        found[name] = errno.errorcode.get(error.errno, error.errno)
def watch(path, flags=0):
    own = libc.inotify_init1(0o4000)
    if own < 0:
        raise OSError(ctypes.get_errno(), "")
    if libc.inotify_add_watch(own, path.encode(), 0x100 | flags) < 0:
        code = ctypes.get_errno()
        os.close(own)
        raise OSError(code, "")
    return own
def checked(path, flags=0):
    os.close(watch(path, flags))
if sys.argv[1] == "watch":
    tried("listed", lambda: checked("/work"))
    tried("below listed", lambda: checked("/work/sub"))
    tried("listed file", lambda: checked("/listed/file"))
    tried("outside", lambda: checked("/secret"))
    tried("file outside", lambda: checked("/secret/f"))
    tried("same beginning", lambda: checked("/workshop"))
    tried("root", lambda: checked("/"))
    tried("dots", lambda: checked("/work/../secret"))
    os.chdir("/work")
    tried("relative", lambda: checked("../secret"))
    tried("relative listed", lambda: checked("sub"))
    os.symlink("/secret", "/work/way-out")
    os.symlink("/work/sub", "/work/way-in")
    tried("link outside", lambda: checked("/work/way-out"))
    tried("below link outside", lambda: checked("/work/way-out/f"))
    tried("link itself", lambda: checked("/work/way-out", 0x2000000))
    tried("link inside", lambda: checked("/work/way-in"))
    tried("absent", lambda: checked("/work/absent"))
    def descriptor(path):
        fd = os.open(path, os.O_PATH)
        checked(f"/proc/self/fd/{fd}")
    tried("descriptor listed", lambda: descriptor("/work/sub"))
    tried("descriptor outside", lambda: descriptor("/secret"))
    def notified():
        own = watch("/work/sub")
        open("/work/sub/new", "w").close()
        select.select([own], [], [], 5)
        return os.read(own, 4096)[16:].split(b"\0")[0].decode()
    tried("event", notified)
    def notify(path):
        if libc.fcntl(os.open(path, os.O_RDONLY), 1026, 4) < 0:
            raise OSError(ctypes.get_errno(), "")
    tried("notify listed", lambda: notify("/work"))
    tried("notify outside", lambda: notify("/secret"))
else:
    port = int(sys.argv[2])
    options = {
        "SO_BINDTODEVICE": (1, 25, b"lo"), "SO_MARK": (1, 36, 0), "SO_BINDTOIFINDEX": (1, 62, 1),
        "IP_OPTIONS": (0, 4, b"\1\1\1\0"), "IP_UNICAST_IF": (0, 50, struct.pack("!I", 1)),
        "IP_MULTICAST_IF": (0, 32, struct.pack("4s4si", b"", b"", 1)),
        "IPV6_MULTICAST_IF": (41, 17, 1), "IPV6_UNICAST_IF": (41, 76, struct.pack("!I", 1)),
        "IPV6_PKTINFO": (41, 50, bytes(16) + struct.pack("i", 1)),
        "SO_REUSEADDR": (1, 2, 1), "SO_KEEPALIVE": (1, 9, 1), "SO_RCVBUF": (1, 8, 65536),
        "TCP_NODELAY": (6, 1, 1), "IP_TOS": (0, 1, 16), "IPV6_V6ONLY": (41, 26, 1),
    }
    def option(level, number, value):
        with socket.socket(socket.AF_INET6 if level == 41 else socket.AF_INET) as own:
            own.setsockopt(level, number, value)
    for name, arguments in options.items():
        tried(name, lambda: option(*arguments))
    def tcp():
        with socket.create_connection(("127.0.0.1", port), 5) as peer:
            peer.sendall(b"tcp")
    tried("connect", tcp)
    if sys.argv[3] == "udp":
        def send(*control):
            with socket.socket(type=socket.SOCK_DGRAM) as own:
                own.sendmsg([b"udp"], control, 0, ("127.0.0.1", port))
        source = socket.inet_aton("127.0.0.1")
        tried("send", send)
        tried("send with source", lambda: send((0, 8, struct.pack("i4s4s", 0, source, b""))))
        tried("send with interface", lambda: send((0, 8, struct.pack("i4s4s", 1, source, b""))))
        tried("second message", lambda: send((0, 2, struct.pack("i", 9)),
                                              (0, 8, struct.pack("i4s4s", 1, b"", b""))))
        tried("send with mark", lambda: send((1, 36, struct.pack("i", 0))))
        def send6(*control):
            with socket.socket(socket.AF_INET6, socket.SOCK_DGRAM) as own:
                own.sendmsg([b"udp"], control, 0, ("::1", port))
        tried("send6", send6)
        tried("send6 with interface", lambda: send6((41, 50, bytes(16) + struct.pack("i", 1))))
print(json.dumps(found))
'''

PREPARE = r'''
set -e
cd "$1"; shift
mkdir -p root/usr root/work/sub root/workshop root/secret root/listed root/proc root/dev root/tmp \
    root/etc
for link in bin sbin lib lib64; do ln -s "usr/$link" "root/$link"; done
cp /etc/ld.so.cache root/etc/
mount --bind /usr root/usr
cp guest.py root/work/; echo f >root/secret/f; echo f >root/listed/file
chown -R 65534:65534 root/work; chmod 755 "$PWD" root
exec "$@"
'''

READ = ["/usr", "/etc", "/lib64", "/dev", "/work", "/listed/file"]
FINE = {"SO_REUSEADDR", "SO_KEEPALIVE", "SO_RCVBUF", "TCP_NODELAY", "IP_TOS", "IPV6_V6ONLY"}


def config(backend, command, read, port=None, udp=False, chosen=""):
    allow = [
        "syscall.*", "filesystem.path.read", "filesystem.path.write", "device.console.read",
        "device.console.write", "time.clock.read", "signal.virtual.deliver",
        "credential.virtual.set", "memory.virtual.manage",
    ]
    network = ""
    if port:
        allow.append("network.inet.tcp.connect")
        outbound = [f"tcp:{port}"]
        if udp:
            allow.append("network.inet.udp.*")
            outbound.append(f"udp:{port}")
        network = f'[contract.network]\ndefault = "deny"\noutbound = {json.dumps(outbound)}\n'
    return f'''schema_version = 1
[instance]
id = "watch-interface"
root = "local/test@sha256:{"0" * 64}"
init = {json.dumps(command[0])}
args = {json.dumps(command[1:])}
environment = []
[resources]
vcpus = 2
memory_mib = 1024
[execution]
profile = "balanced"
backend = "{backend}"
[access]
uid = 1000
gid = 1000
[contract]
version = 1
catalog = 1002
default = "deny"
allow = {json.dumps(allow)}
deny = ["syscall.accept*", "syscall.listen"]
[contract.filesystem]
default = "deny"
read = {json.dumps(read)}
write = ["/work"]
create = ["/work"]
deny = []
{network}[storage]
assignments = []
[devices]
assignments = ["null"]
[network]
backend = "{"shared" if port else "none"}"
{chosen}[audit]
enabled = true
[failure]
policy = "stop"
'''


def run(ginux, text):
    with tempfile.TemporaryDirectory(prefix="ginux-watch-") as directory:
        base = pathlib.Path(directory)
        (base / "config.toml").write_text(text)
        (base / "guest.py").write_text(GUEST)
        inside = [] if os.geteuid() == 0 else ["--map-auto", "--map-root-user"]
        try:
            done = subprocess.run(
                ["unshare", *inside, "-m", "sh", "-c", PREPARE, "sh", directory, ginux, "native",
                 str(base / "config.toml"), str(base / "root"), "configured"],
                capture_output=True, text=True, errors="replace", timeout=60, check=False)
        finally:
            subprocess.run(["unshare", *inside, "rm", "-rf", str(base / "root")], check=False)
    lines = [line for line in done.stdout.splitlines() if line.startswith("{")]
    if not lines:
        sys.exit(f"no result (exit {done.returncode}): {done.stdout[-1500:]}{done.stderr[-1500:]}")
    return json.loads(lines[-1])


def main():
    if len(sys.argv) not in (2, 3):
        sys.exit("usage: test-watch-interface.py <ginux> [backend]")
    ginux = str(pathlib.Path(sys.argv[1]).resolve())
    backend = sys.argv[2] if len(sys.argv) == 3 else "ptrace-native"
    kernel = backend == "kernel"
    command = ["/usr/bin/python3", "/work/guest.py"]
    failures = 0

    def check(name, found, expected):
        nonlocal failures
        wrong = {key: (found.get(key), want) for key, want in expected.items()
                 if found.get(key) != want}
        failures += bool(wrong)
        print(f"{'FAILED' if wrong else 'ok'}: {name}")
        for key, (got, want) in wrong.items():
            print(f"    {key}: {got!r}, expected {want!r}")

    allowed = {"listed", "below listed", "listed file", "relative listed", "link itself",
               "link inside", "descriptor listed", "notify listed"}
    refused = {"outside", "file outside", "same beginning", "root", "dots", "relative",
               "link outside", "below link outside", "descriptor outside",
               "notify outside"}
    if kernel:  # It has no watches at all.
        every = dict.fromkeys(allowed | refused | {"absent", "event"}, "ENOSYS")
        every |= dict.fromkeys(("notify listed", "notify outside"), "EPERM")
        check("no watches", run(ginux, config(backend, command + ["watch"], ["/"])), every)
    else:
        listed = run(ginux, config(backend, command + ["watch"], READ))
        check("watches with a read list", listed,
              {**dict.fromkeys(allowed, 0), **dict.fromkeys(refused, "EPERM"),
               "absent": "ENOENT", "event": "new"})
        whole = run(ginux, config(backend, command + ["watch"], ["/"]))
        check("watches with everything readable", whole,
              {**dict.fromkeys(allowed | refused, 0), "absent": "ENOENT", "event": "new"})

    with socket.create_server(("127.0.0.1", 0)) as server, \
            socket.socket(type=socket.SOCK_DGRAM) as datagrams, \
            socket.socket(socket.AF_INET6, socket.SOCK_DGRAM) as datagrams6:
        port = server.getsockname()[1]
        datagrams.bind(("127.0.0.1", port))
        datagrams6.bind(("::1", port))
        arguments = ["interface", str(port), "tcp" if kernel else "udp"]
        found = run(ginux, config(backend, command + arguments, ["/"], port, not kernel))
        refusal = "ENOPROTOOPT" if kernel else "EPERM"
        expected = {name: 0 if name in FINE else refusal for name in found
                    if name.upper() == name or name.startswith("IPV6")}
        expected["connect"] = 0
        if not kernel:
            expected |= {
                "send": 0, "send with source": 0, "send with interface": "EPERM",
                "second message": "EPERM", "send with mark": "EPERM", "send6": 0,
                "send6 with interface": "EPERM"}
        check("interface and route", found, expected)
        if not kernel:
            chosen = 'interface = "lo"\nsource = "127.0.0.1"\n'
            found = run(ginux, config(backend, command + ["interface", str(port), "tcp"], ["/"], port,
                                      chosen=chosen))
            check("interface and source from the contract", found,
                  {"connect": 0, "SO_BINDTODEVICE": "EPERM"})
        received = 0
        for own in (datagrams, datagrams6):
            own.setblocking(False)
            while True:
                try:
                    own.recv(100)
                    received += 1
                except BlockingIOError:
                    break
        check("only the permitted messages arrived", {"count": received},
              {"count": 0 if kernel else 3})
    sys.exit(bool(failures))


if __name__ == "__main__":
    main()
