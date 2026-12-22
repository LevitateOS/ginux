#!/usr/bin/env python3
"""Check that `ginux native` applies the write, create and device lists, the
process and thread limits and --memory-cgroup (Linux/root)."""
import errno
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile

CGROUPS = Path("/sys/fs/cgroup")
EPERM, ENOENT, EEXIST, EAGAIN = (-getattr(errno, name) for name in
                                 ("EPERM", "ENOENT", "EEXIST", "EAGAIN"))
RESTRICTED = {
    "create-listed": 0, "create-unlisted": EPERM, "create-root": EPERM,
    "create-neighbour": EPERM, "create-denied": EPERM, "create-through-link": EPERM,
    "create-dotdot": EPERM, "write-unlisted": EPERM, "write-unlisted-missing": ENOENT,
    "read-unlisted": 0, "truncate-unlisted": EPERM, "chmod-unlisted": EPERM,
    "unlink-unlisted": EPERM, "unlink-unlisted-missing": ENOENT, "mkdir-listed": 0,
    "mkdir-unlisted": EPERM, "mkdir-unlisted-exists": EEXIST, "symlink-unlisted": EPERM,
    "rename-out": EPERM, "rename-in": EPERM, "link-in": EPERM, "fchmod-unlisted": EPERM,
    "write-only-write": 0, "write-only-create": EPERM, "rename-write-only": EPERM,
    "create-only-create": 0, "create-only-write": EPERM, "create-only-replace": EPERM,
    "null-listed": 0, "random-unlisted": EPERM, "random-read": 0, "dev-file": EPERM,
    # Six processes and nine tasks, the first process included.
    "processes": 5, "process-refusal": EAGAIN, "clone3-refusal": EAGAIN,
    "threads": 3, "thread-refusal": EAGAIN, "after-reaping": 0, "done": 1,
}
# The same workload where the lists cover the whole root.
OPEN = {"create-unlisted": 0, "create-root": 0, "create-neighbour": 0, "create-denied": 0,
        "unlink-unlisted": 0, "random-unlisted": 0, "dev-file": 0, "processes": 32,
        "threads": 8, "done": 1}


def main():
    if len(sys.argv) != 3 or os.geteuid() != 0:
        sys.exit("usage (as root): test-native-enforcement.py <ginux binary> <enforcement fixture>")
    binary, fixture = (Path(argument).resolve() for argument in sys.argv[1:])
    template = Path(__file__).resolve().parent.parent / "config/instance-gate5.toml"
    with tempfile.TemporaryDirectory(prefix="ginux-enforcement-") as directory:
        work = Path(directory)
        work.chmod(0o755)
        shutil.copyfile(binary, work / "ginux")
        (work / "ginux").chmod(0o755)

        def run(name, rules, options=()):
            root = work / name
            for path in ("usr/bin", "work/locked", "work-other", "home", "data", "drop", "dev"):
                (root / path).mkdir(parents=True)
            shutil.copyfile(fixture, root / "usr/bin/bash")
            (root / "usr/bin/bash").chmod(0o755)
            for path in ("home/old", "data/old", "drop/old", "dev/random"):
                (root / path).write_text("old")
            (root / "work/link-home").symlink_to("/home")
            # As the lifecycle prepares it: the workload owns its root, so only
            # the contract can refuse.
            for path in [root, *root.rglob("*")]:
                os.chown(path, 65534, 65534, follow_symlinks=False)
            config = work / f"{name}.toml"
            config.write_text(template.read_text().replace(
                'init = "/bin/bash"', 'init = "/usr/bin/bash"') + rules)
            result = subprocess.run(
                [work / "ginux", "native", config, root, "configured", *options],
                stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                timeout=60)
            text = result.stdout.decode(errors="replace")
            values = {key: int(value) for key, value in
                      re.findall(r"^([a-z0-9-]+)=(-?\d+)\r?$", text, re.M)}
            return values, text, root

        def expect(name, values, text, expected):
            wrong = {key: (values.get(key), value) for key, value in expected.items()
                     if values.get(key) != value}
            if wrong:
                sys.exit(f"{name}: (got, expected) {wrong}\n{text[-4000:]}")
            print(f"PASS native-enforcement {name}")

        values, text, root = run("restricted", """
[contract.filesystem]
read = ["/"]
write = ["/work", "/data"]
create = ["/work", "/drop"]
deny = ["/work/locked"]
[contract.devices]
read = ["/dev/null", "/dev/random"]
write = ["/dev/null"]
[contract.process]
max_processes = 6
max_threads = 9
signals = ["*"]
""")
        expect("restricted", values, text, RESTRICTED)
        if (root / "home/old").read_text() != "old" or len(list((root / "home").iterdir())) != 1:
            sys.exit("restricted: /home changed")

        whole = """
[contract.filesystem]
read = ["/"]
write = ["/"]
create = ["/"]
[contract.process]
signals = ["*"]
"""
        values, text, _ = run("whole-root", whole)
        expect("whole-root", values, text, OPEN)

        group = CGROUPS / f"ginux-enforcement-test-{os.getpid()}"
        try:
            group.mkdir()
            (group / "memory.max").write_text(str(32 << 20))
        except OSError as error:
            if group.is_dir():
                group.rmdir()
            print(f"SKIP native-enforcement memory: no writable memory cgroup ({error})")
            return
        try:
            if (group / "memory.swap.max").exists():
                (group / "memory.swap.max").write_text("0")
            values, text, _ = run("memory", whole, ["--memory-cgroup", group])
            # The process that took too much is killed; the instance goes on.
            expect("memory", values, text, {"memory-status": 9, "done": 1})
        finally:
            group.rmdir()
        values, text, _ = run("missing-cgroup", whole, ["--memory-cgroup", group])
        if values:
            sys.exit(f"missing-cgroup: the workload ran without its limit\n{text[-2000:]}")
        print("PASS native-enforcement missing-cgroup")


main()
