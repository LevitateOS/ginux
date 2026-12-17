#!/usr/bin/env python3
"""Run coreutils' `timeout` as a `ginux native` workload (Linux/root).

usage (as root): test-native-timeout.py <ginux binary> [uutils=PATH] [busybox=PATH]

The host's own timeout, sleep and true are always used. The two arguments name
multi-call binaries that are tried as well. The three implementations wait in
different ways: GNU with a timer and rt_sigsuspend, uutils with a timer and
rt_sigtimedwait, busybox without either: it runs the command in its own place
and has a child sleep and send the SIGTERM, so an expired command ends as 143.
"""
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

TOOLS = ("timeout", "sleep", "true")
# Arguments, exit status, and the least and most seconds it may take.
CASES = ((("2", "sleep", "10"), 124, 2, 6),
         (("5", "true"), 0, 0, 4),
         (("-s", "KILL", "1", "sleep", "10"), 137, 1, 5))


def install(binary, name, root):
    """Copy BINARY as /usr/bin/NAME with the libraries it is linked to."""
    shutil.copyfile(binary, root / "usr/bin" / name)
    (root / "usr/bin" / name).chmod(0o755)
    libraries = subprocess.run(["ldd", str(binary)], capture_output=True, text=True).stdout
    for library in re.findall(r"(/\S+) \(0x", libraries):
        target = root / library.lstrip("/")
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(library, target)
        target.chmod(0o755)


def main():
    extra = dict(argument.partition("=")[::2] for argument in sys.argv[2:])
    if len(sys.argv) < 2 or not set(extra) <= {"uutils", "busybox"} or os.geteuid() != 0:
        sys.exit(__doc__)
    config = Path(__file__).resolve().parent.parent / "config/instance-gate5.toml"
    with tempfile.TemporaryDirectory(prefix="ginux-timeout-") as directory:
        work = Path(directory)
        # The workload runs as UID 65534 and must reach the copies.
        work.chmod(0o755)
        shutil.copyfile(sys.argv[1], work / "ginux")
        (work / "ginux").chmod(0o755)
        for flavour in ("host", *extra):
            root = work / flavour
            (root / "usr/bin").mkdir(parents=True)
            if flavour == "host":
                for tool in TOOLS:
                    install(shutil.which(tool), tool, root)
            else:
                install(Path(extra[flavour]).resolve(), flavour, root)
                for tool in TOOLS:
                    (root / "usr/bin" / tool).symlink_to(flavour)
            for arguments, status, least, most in CASES:
                if flavour == "busybox" and status == 124:
                    status = 128 + 15
                name = f"{flavour}: timeout {' '.join(arguments)}"
                instance = work / "instance.toml"
                listed = ", ".join(f'"{argument}"' for argument in arguments)
                instance.write_text(config.read_text()
                                    .replace('init = "/bin/bash"', 'init = "/usr/bin/timeout"')
                                    .replace("args = []", f"args = [{listed}]")
                                    .replace("catalog = 2", "catalog = 1002") + """
[contract.filesystem]
read = ["/"]
[contract.kernel]
proc_read = ["/"]
sys_read = ["/"]
""")
                start = time.monotonic()
                try:
                    done = subprocess.run(
                        [str(work / "ginux"), "native", str(instance), str(root), "configured"],
                        stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                        stderr=subprocess.STDOUT, timeout=15)
                    code, output = done.returncode, done.stdout
                except subprocess.TimeoutExpired as expired:
                    code, output = "none, stopped after 15 s", expired.stdout or b""
                seconds = time.monotonic() - start
                if code != status or not least <= seconds <= most:
                    tail = output[-6000:].decode(errors="replace")
                    raise RuntimeError(f"{name}: exit={code} (expected {status}) "
                                       f"after {seconds:.1f} s\n{tail}")
                print(f"PASS {name}: exit={code} after {seconds:.1f} s")
    print("test-native-timeout: PASS")


if __name__ == "__main__":
    main()
