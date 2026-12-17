#!/usr/bin/env python3
"""Run real C libraries (glibc and musl) under `ginux native` (Linux/root).

usage (as root): test-native-libc.py <ginux binary> <gnu fixture> <musl fixture>

The fixture is tests/fixtures/native-libc-fixture.rs, built once for
x86_64-unknown-linux-gnu (dynamic, the host's glibc, copied into the root with
the loader) and once for x86_64-unknown-linux-musl (static). Every case runs
in its own instance for each library, under a 30 s limit. All cases run before
the verdict, so one run shows every failure.
"""
import os
import re
import shutil
import signal
import subprocess
import sys
import tempfile
from pathlib import Path

LIMIT = 30
PROGRAM = "/usr/bin/native-libc-fixture"
ROBUST = "130,0,0,0"
# case name -> the value the C library must report
CASES = {
    "robust-thread": ROBUST,
    "robust-fork": ROBUST,
    "robust-fork-killed": ROBUST,
    "robust-exec": ROBUST,
    "robust-waiter": ROBUST,
    # For musl these two are controls: it forks with a plain clone that carries
    # no tid cells, so they pass also where the supervisor cannot store one.
    "dumpable-fork": "5",
    "dumpable-thread": "7",
    "dumpable-socket": "90",
    "thread-list": "4,0",
    "detached-thread": "42",
    "plain-fork": "5",
}
# musl asks for robust mutexes with get_robust_list, which is not admitted.
GLIBC_ONLY = {case for case in CASES if case.startswith("robust-")}
SHARED_NETWORK = {"dumpable-socket"}
BUILD_ALLOW = ('allow = ["syscall.*", "filesystem.path.read", '
                '"filesystem.path.write", "device.console.read", '
                '"device.console.write", "time.clock.read", '
                '"signal.virtual.deliver", "credential.virtual.set", '
                '"memory.virtual.manage"]')


def copy_with_links(source, root, done):
    """Copy a host file to the same path under root, keeping symlinks and copying their targets."""
    source = Path(source)
    # Resolve directory symlinks (/lib64 -> usr/lib64) so the file sits in its real directory.
    path = Path(os.path.realpath(source.parent)) / source.name
    if path in done:
        return
    done.add(path)
    destination = root / str(path).lstrip("/")
    destination.parent.mkdir(parents=True, exist_ok=True)
    if path.is_symlink():
        target = os.readlink(path)
        if destination.is_symlink() or destination.exists():
            destination.unlink()
        os.symlink(target, destination)
        copy_with_links(target if os.path.isabs(target) else path.parent / target, root, done)
    else:
        shutil.copy2(path, destination)
        destination.chmod(0o755)


def ldd_paths(binary):
    output = subprocess.run(["ldd", str(binary)], capture_output=True, text=True).stdout
    paths = []
    for line in output.splitlines():
        found = re.search(r"=> (/\S+)", line) or re.match(r"\s*(/\S+)", line)
        if found:
            paths.append(found.group(1))
    return paths


def build_root(root, libc, fixture):
    for name in ("usr/bin", "tmp"):
        (root / name).mkdir(parents=True, exist_ok=True)
    # The tracee drops to an unprivileged user and must reach everything.
    for name in ("usr", "usr/bin"):
        (root / name).chmod(0o755)
    root.chmod(0o755)
    (root / "tmp").chmod(0o1777)
    # Top-level links as the host has them (lib64 -> usr/lib64 and so on).
    for name in ("bin", "sbin", "lib", "lib64"):
        host = Path("/") / name
        if host.is_symlink() and libc == "gnu":
            os.symlink(os.readlink(host), root / name)
    shutil.copy2(fixture, root / PROGRAM.lstrip("/"))
    (root / PROGRAM.lstrip("/")).chmod(0o755)
    if libc == "gnu":
        done = set()
        for library in ldd_paths(fixture):
            copy_with_links(library, root, done)


def instance_config(template, case):
    text = template.replace('init = "/bin/bash"', f'init = "{PROGRAM}"')
    if 'args = []' not in text:
        raise RuntimeError("the instance template has no `args = []` line")
    text = text.replace('args = []', f'args = ["{case}"]', 1)
    if case in SHARED_NETWORK:
        text = text.replace('[network]\nbackend = "none"', '[network]\nbackend = "shared"')
        if 'backend = "shared"' not in text:
            raise RuntimeError("the shared network backend was not selected")
    text += """
[contract.filesystem]
read = ["/"]
write = ["/"]
create = ["/"]
[contract.kernel]
proc_read = ["/"]
sys_read = ["/"]
"""
    # Catalog 1002 adds tkill and tgkill, which catalog 2 refuses on purpose;
    # the top-level allow becomes that of a package build and the syscall
    # table grants nothing of its own, so
    # `syscall.*` is what admits each call. Same steps as
    # test-native-supervision.py.
    text = text.replace("catalog = 2", "catalog = 1002")
    if "catalog = 1002" not in text:
        raise RuntimeError("catalog 1002 was not selected")
    allow = BUILD_ALLOW
    if case in SHARED_NETWORK:
        # The supervisor judges bind and connect on every stream socket,
        # AF_UNIX included, as these two operations, and a package build
        # does not grant them. Only this case adds them.
        allow = allow.replace('"memory.virtual.manage"]',
                              '"memory.virtual.manage", "network.inet.tcp.bind", '
                              '"network.inet.tcp.connect"]')
        if "network.inet.tcp.bind" not in allow:
            raise RuntimeError("the network operations were not added")
    text = text.replace('allow = ["*"]', allow, 1)
    text = text.replace('allow = ["*"]\ndeny = []', 'allow = []\ndeny = []')
    if allow not in text:
        raise RuntimeError("the build allow was not installed")
    if 'allow = ["*"]' in text:
        raise RuntimeError("the contract still grants every syscall")
    return text


def run_instance(ginux, config, root):
    command = [str(ginux), "native", str(config), str(root), "configured"]
    process = subprocess.Popen(command, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                               stderr=subprocess.PIPE, start_new_session=True)
    try:
        stdout, stderr = process.communicate(timeout=LIMIT)
        code = process.returncode
    except subprocess.TimeoutExpired:
        code = "timeout"
        try:
            os.killpg(process.pid, signal.SIGKILL)  # only the group started here
        except ProcessLookupError:
            pass
        try:
            stdout, stderr = process.communicate(timeout=5)
        except subprocess.TimeoutExpired:
            stdout = stderr = b""
    # Audit records and fixture output have separate writers: merge after
    # capture so an audit fragment cannot prefix a fixture line.
    return code, ((stdout or b"") + (stderr or b"")).decode(errors="replace")


def relevant(output):
    """Fixture lines, failure reasons and refused calls only; the last 40."""
    keep = [line for line in output.splitlines()
            if line.startswith("GINUX_LIBC: ") or "reason=" in line or "FAIL" in line
            or "action=deny" in line]
    return "\n".join(keep[-40:])


def main():
    if len(sys.argv) != 4 or os.geteuid() != 0:
        sys.exit("usage (as root): test-native-libc.py <ginux binary> <gnu fixture> <musl fixture>")
    ginux = Path(sys.argv[1]).resolve()
    fixtures = {"glibc": ("gnu", Path(sys.argv[2]).resolve()),
                "musl": ("musl", Path(sys.argv[3]).resolve())}
    template = (Path(__file__).resolve().parent.parent / "config/instance-gate5.toml").read_text()
    failures = []
    with tempfile.TemporaryDirectory(prefix="ginux-native-libc-") as directory:
        work = Path(directory)
        work.chmod(0o755)
        shutil.copyfile(ginux, work / "ginux")
        (work / "ginux").chmod(0o755)
        for label, (libc, fixture) in fixtures.items():
            for case, value in CASES.items():
                if libc != "gnu" and case in GLIBC_ONLY:
                    continue
                name = f"{case} ({label})"
                root = work / "root"
                shutil.rmtree(root, ignore_errors=True)
                build_root(root, libc, fixture)
                config = work / "instance.toml"
                config.write_text(instance_config(template, case))
                code, output = run_instance(work / "ginux", config, root)
                shutil.rmtree(root, ignore_errors=True)
                lines = [line for line in output.splitlines() if line.startswith("GINUX_LIBC: ")]
                expected = [f"GINUX_LIBC: {case}={value}"]
                if code == 0 and lines == expected:
                    print(f"PASS native-libc {name}", flush=True)
                else:
                    print(f"FAIL native-libc {name}: exit={code} expected {expected} got {lines}\n"
                          f"{relevant(output)}", flush=True)
                    failures.append(name)
    if failures:
        sys.exit(f"test-native-libc: {len(failures)} failed: {', '.join(failures)}")
    print("test-native-libc: PASS")


if __name__ == "__main__":
    main()
