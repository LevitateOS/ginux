#!/usr/bin/env python3
"""Check `ginux native` supervision edges with a fixture as /usr/bin/bash (Linux/root)."""
import os
import array
import fcntl
import pty
import resource
import socket
import stat
import threading
import tty
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import time


def main():
    if len(sys.argv) not in (3, 4) or os.geteuid() != 0:
        sys.exit("usage (as root): test-native-supervision.py <ginux binary> <native fixture>")
    binary, fixture = (str(Path(arg).resolve()) for arg in sys.argv[1:3])
    config = Path(__file__).resolve().parent.parent / "config/instance-gate5.toml"
    with tempfile.TemporaryDirectory(prefix="ginux-native-") as directory:
        work = Path(directory)
        # The tracee drops to UID 65534 and must be able to execute the copies.
        shutil.copyfile(binary, work / "ginux")
        (work / "ginux").chmod(0o755)
        root = work / "root"
        (root / "usr/bin").mkdir(parents=True)
        shutil.copyfile(fixture, root / "usr/bin/bash")
        (root / "usr/bin/bash").chmod(0o755)
        (root / "tmp").mkdir()
        (root / "tmp").chmod(0o1777)
        (root / "large").write_bytes(b"r" * (1024 * 1024 + 1))
        work.chmod(0o755)
        # The systemd profile supervises fork; derive it from the same instance.
        systemd_config = work / "systemd.toml"
        (root / "sbin").mkdir()
        shutil.copyfile(root / "usr/bin/bash", root / "sbin/init")
        (root / "sbin/init").chmod(0o755)
        systemd_config.write_text(config.read_text().replace(
            'init = "/bin/bash"', 'init = "/sbin/init"') +
            '\n[contract.filesystem]\nread = ["/"]\nwrite = ["/"]\ncreate = ["/"]\n'
            '[contract.kernel]\nproc_read = ["/"]\nsys_read = ["/"]\n')

        configured = work / "configured.toml"
        configured.write_text(config.read_text().replace('init = "/bin/bash"',
            'init = "/usr/bin/bash"') + """
[contract.filesystem]
read = ["/"]
write = ["/"]
create = ["/"]
[contract.kernel]
proc_read = ["/"]
sys_read = ["/"]
""")

        # Catalog 1002 is Recipe's configured namespace. It adds lstat,
        # sched_getaffinity and sigaltstack to the base catalog, and a
        # `syscall.*` allow must admit them for a Rust toolchain to run.
        catalog = work / "catalog.toml"
        catalog.write_text(configured.read_text().replace("catalog = 2", "catalog = 1002"))
        if "catalog = 1002" not in catalog.read_text():
            raise RuntimeError("catalog 1002 was not selected")

        # Recipe's build base grants `syscall.*`, the console, and the other
        # semantic families, but not the refined `ioctl.tty.get_winsize`. A
        # terminal-size query is a read-only console request and must still
        # reach the kernel on the standard streams.
        recipe_allow = ('allow = ["syscall.*", "filesystem.path.read", '
                        '"filesystem.path.write", "device.console.read", '
                        '"device.console.write", "time.clock.read", '
                        '"signal.virtual.deliver", "credential.virtual.set", '
                        '"memory.virtual.manage"]')
        recipe_contract = work / "recipe-contract.toml"
        # Only the top-level `[contract]` allow becomes Recipe's build base;
        # Recipe emits no `[contract.syscalls]` grant, so the refined
        # `ioctl.tty.get_winsize` stays at its default deny while `syscall.*`
        # admits `syscall.ioctl`.
        recipe = catalog.read_text().replace('allow = ["*"]', recipe_allow, 1)
        recipe = recipe.replace('allow = ["*"]\ndeny = []', 'allow = []\ndeny = []')
        recipe_contract.write_text(recipe)
        if recipe_allow not in recipe_contract.read_text():
            raise RuntimeError("the Recipe build-base allow was not installed")
        if 'allow = ["*"]' in recipe_contract.read_text():
            raise RuntimeError("the Recipe contract still grants every syscall")

        def run(scenario, instance=config, stdin=None, stdout=subprocess.PIPE,
                stderr=subprocess.PIPE, configured_launch=False, timeout=30, **options):
            (root / "scenario").write_text(scenario)
            proc = subprocess.run([str(work / "ginux"), "native", str(instance), str(root)]
                                  + (["configured"] if instance == configured or configured_launch else []),
                                  stdin=stdin, stdout=stdout, stderr=stderr, timeout=timeout, **options)
            # Audit records and fixture output have separate writers. Merge
            # only after capture so a concurrent audit fragment cannot prefix
            # an otherwise complete fixture line.
            output = (proc.stdout or b"") + (proc.stderr or b"")
            return proc.returncode, output.decode(errors="replace")

        def check(name, ok, code, output):
            if not ok:
                raise RuntimeError(f"{name}: exit={code}\n{output}")
            print(f"PASS native {name}")

        def run_pty(scenario, instance, timeout=30):
            """Run a configured instance with a pty on stdin, stdout and stderr.

            The fixture's winsize queries need a real terminal on every
            standard stream, and the audit plus fixture output are drained
            while the instance runs so the pty buffer cannot block it."""
            master, slave = pty.openpty()
            tty.setraw(slave)
            (root / "scenario").write_text(scenario)
            proc = subprocess.Popen(
                [str(work / "ginux"), "native", str(instance), str(root), "configured"],
                stdin=slave, stdout=slave, stderr=slave)
            os.close(slave)
            output = []

            def drain():
                while True:
                    try:
                        chunk = os.read(master, 4096)
                    except OSError:
                        break
                    if not chunk:
                        break
                    output.append(chunk)

            reader = threading.Thread(target=drain)
            reader.start()
            try:
                code = proc.wait(timeout=timeout)
            except subprocess.TimeoutExpired:
                proc.kill()
                code = proc.wait()
            reader.join(timeout=5)
            os.close(master)
            return code, b"".join(output).decode(errors="replace")

        # Gate 11 direct dispatch must preserve explicit denial in both modes.
        for dispatch in ("selective", "paranoid"):
            for denied in (False, True):
                instance = work / f"yield-{dispatch}-{denied}.toml"
                text = config.read_text().replace('control = "paranoid"',
                                                  f'control = "{dispatch}"')
                if denied:
                    text = text.replace('deny = []', 'deny = ["sched_yield"]')
                instance.write_text(text)
                code, out = run("w-yield", instance)
                expected = -1 if denied else 0
                check(f"{dispatch} yield {'denied' if denied else 'allowed'}",
                      code == 0 and f"GINUX_FIXTURE: yield={expected}\n" in out,
                      code, out)
        if len(sys.argv) == 4 and sys.argv[3] == "dispatch":
            print("test-native-dispatch: PASS")
            return

        # Host directories must not reach the chrooted workload: as a
        # standard stream the instance does not start, and every other
        # inherited descriptor is closed. A closed stream starts as before.
        outside = work / "outside"
        outside.mkdir()
        directory = os.open(outside, os.O_RDONLY | os.O_DIRECTORY)
        try:
            for stream, reason in (("stdin", "input"), ("stdout", "output"), ("stderr", "error")):
                code, out = run("fork", **{stream: directory})
                # With stdout a directory the refusal has nowhere to print.
                check(f"directory {stream} refused", code == 1
                      and "GINUX_FIXTURE" not in out
                      and (stream == "stdout" or f"standard {reason} is a directory" in out),
                      code, out)
            for number in (239, 242, 300):
                os.dup2(directory, number, inheritable=True)
            try:
                code, out = run("descriptors", pass_fds=(239, 242, 300))
            finally:
                for number in (239, 242, 300):
                    os.close(number)
            check("inherited descriptors closed", code == 0
                  and all(f"GINUX_FIXTURE: fd-{number}=-9\n" in out for number in (239, 242, 300))
                  and "GINUX_FIXTURE: fd-240=0\n" in out and "GINUX_FIXTURE: fd-241=0\n" in out,
                  code, out)
        finally:
            os.close(directory)
        path_directory = os.open(outside, os.O_PATH | os.O_DIRECTORY)
        try:
            code, out = run("fork", stdin=path_directory)
            check("O_PATH directory stdin refused", code == 1
                  and "standard input is a directory" in out, code, out)
        finally:
            os.close(path_directory)
        with (work / "regular").open("w+") as stream:
            code, out = run("fork", stdin=stream)
            check("regular stdin starts", code == 0
                  and "GINUX_FIXTURE: fork=-38\n" in out, code, out)
        code, out = run("fork", preexec_fn=lambda: os.close(0))
        check("closed stdin starts", code == 0 and "GINUX_FIXTURE: fork=-38\n" in out, code, out)

        # Without child supervision a host fork would run unsupervised.
        code, out = run("fork")
        check("fork denied", code == 0 and "GINUX_FIXTURE: fork=-38\n" in out
              and "unsupervised child ran" not in out and "GINUX_NATIVE_CHECK: PASS" in out, code, out)

        # A link target of 512 bytes or more must not be resolved from its
        # first 512 bytes: the full target reaches the denied directory.
        (root / "denied").mkdir(exist_ok=True)
        (root / "denied").chmod(0o777)
        (root / "denied/file").write_text("keep")
        (root / "denied/file").chmod(0o666)
        denied_write = work / "denied-write.toml"
        denied_write.write_text(configured.read_text().replace(
            'write = ["/"]\n', 'write = ["/"]\ndeny = ["/denied"]\n', 1))
        if denied_write.read_text() == configured.read_text():
            raise RuntimeError("write deny was not added to the configuration")
        code, out = run("3", denied_write, configured_launch=True)
        check("long link target write denied", code == 0
              and "GINUX_FIXTURE: long-link-setup=1\n" in out
              and "GINUX_FIXTURE: long-link-open=-1\n" in out
              and (root / "denied/file").read_text() == "keep", code, out)

        # fcntl cannot make the host kernel signal another process.
        code, out = run("guard")
        check("signal-driven I/O refused", code == 0
              and all(f"GINUX_FIXTURE: {name}=-1\n" in out
                      for name in ("setown", "setown-ex", "setsig", "async"))
              and "GINUX_FIXTURE: nonblock=0\n" in out, code, out)

        # Invalid FDs make the baseline safe: an admitted host ioctl returns
        # EBADF; the argument guard must instead return EPERM before dispatch.
        code, out = run("quiet-ioctl", configured)
        check("native ioctl signal routing refused", code == 0
              and all(f"GINUX_FIXTURE: {name}=-1\n" in out for name in
                      ("fioasync", "fiosetown", "siocspgrp", "high-fioasync"))
              and "GINUX_FIXTURE: tcgets=-9\n" in out, code, out)

        # Recipe's build base grants `syscall.*` and the console but not
        # `ioctl.tty.get_winsize`. The refined operation's default deny must
        # not override the granted ioctl for a read-only query on a terminal:
        # before the console classification it answered ENOSYS (-38), which
        # broke rustc's first spawn in the `tool-crate` build.
        code, out = run_pty("q-winsize", recipe_contract)
        fixture = [line for line in out.splitlines() if line.startswith("GINUX_FIXTURE: ")]
        check("native winsize query on the standard streams reaches the terminal",
              code == 0 and fixture == [
                  "GINUX_FIXTURE: winsize-stdin=0",
                  "GINUX_FIXTURE: winsize-stdout=0",
                  "GINUX_FIXTURE: winsize-stderr=0",
                  "GINUX_FIXTURE: winsize-alias=0"], code, out)

        # rustc reads its own /proc/self/statm, /proc/self/maps and
        # /proc/self/cgroup while starting a build script, and its linker
        # wrapper reads /proc/self/exe to find itself. Recipe's build base
        # grants `syscall.*` and `filesystem.path.read`, not the refined
        # `proc.process.read`, whose default deny broke the first rustc spawn
        # in the `tool-crate` build. The caller's own entry is a plain read.
        # Bun's `--compile` also opens its own exe and preads it, so that open
        # must return the real ELF image (opened by the caller's own instance
        # path), not the link text. Another task's entry and the canonical
        # `..` spelling that lands on it name no task the virtual kernel
        # exposes, so it answers ENOENT (-2) for a read and EINVAL (-22) for a
        # link and the run records no `proc.process.read` grant at all: the
        # fix cannot read across processes.
        code, out = run("proc-self", recipe_contract, configured_launch=True)
        fixture = [line for line in out.splitlines() if line.startswith("GINUX_FIXTURE: ")]
        refusals = [line for line in out.splitlines()
                    if "surface=virtual-kernel-open result=-2" in line]
        check("native /proc/self reads reach only the caller's own process",
              code == 0 and fixture == [
                  "GINUX_FIXTURE: proc-self-statm=1",
                  "GINUX_FIXTURE: proc-self-maps=1",
                  "GINUX_FIXTURE: proc-self-cgroup=1",
                  "GINUX_FIXTURE: proc-other=-2",
                  "GINUX_FIXTURE: proc-other-indirect=-2",
                  "GINUX_FIXTURE: proc-self-exe=13",
                  "GINUX_FIXTURE: proc-self-exe-path=1",
                  "GINUX_FIXTURE: proc-other-exe=-22",
                  "GINUX_FIXTURE: proc-other-exe-indirect=-22",
                  "GINUX_FIXTURE: proc-other-exe-open=-2",
                  "GINUX_FIXTURE: proc-self-exe-open=1",
                  "GINUX_FIXTURE: proc-self-exe-magic=1",
                  "GINUX_FIXTURE: proc-self-exe-pread=1",
                  "GINUX_FIXTURE: proc-self-exe-seek=1",
                  "GINUX_FIXTURE: proc-self-exe-size=1",
                  "GINUX_FIXTURE: proc-self-exe-close=0",
                  "GINUX_FIXTURE: proc-self-exe-open-syscall=1",
                  "GINUX_FIXTURE: proc-thread-self-exe-open=1",
                  "GINUX_FIXTURE: proc-own-exe-open=1",
                  "GINUX_FIXTURE: proc-self-statx=0",
                  "GINUX_FIXTURE: proc-self-statx-mode=32768",
                  "GINUX_FIXTURE: proc-self-fstatat=0",
                  "GINUX_FIXTURE: proc-self-fstatat-mode=32768"]
              and "operation=proc.process.read" not in out
              and len(refusals) == 3
              and all("path=/proc" in line for line in refusals)
              and any("path=/proc/2/statm " in line for line in refusals)
              and any("path=/proc/2/exe " in line for line in refusals), code, out)

        # A thread that creates and waits for a process child, the way Rust's
        # `Command` does inside a rustc codegen thread. The child belongs to
        # the thread group, so the wait must find it from any thread of the
        # group; comparing against the calling thread's own pid answered
        # ECHILD for a child that existed.
        code, out = run("tspawn", recipe_contract, configured_launch=True)
        fixture = [line for line in out.splitlines() if line.startswith("GINUX_FIXTURE: ")]
        check("native thread wait finds its process child",
              code == 0 and fixture == [
                  "GINUX_FIXTURE: thread-spawn-wait=1",
                  "GINUX_FIXTURE: thread-spawn-status=0"], code, out)

        # getcwd answers the caller's own cwd inside the instance root, and its
        # buffer size cannot overrun anything: the kernel writes at most
        # PATH_MAX bytes and answers ERANGE for less. `char cwd[PATH_MAX + 1]`
        # (4097), libiberty's `getpwd` guess, is the canonical idiom. Capping
        # the size at PATH_MAX denied it with EPERM; binutils' `as -g` (run
        # with a cleared environment, so its $PWD shortcut fails) then
        # dereferenced the NULL, which ended the `tool-crate` build in strlen.
        code, out = run("$", recipe_contract, configured_launch=True)
        fixture = [line for line in out.splitlines() if line.startswith("GINUX_FIXTURE: ")]
        check("native getcwd serves the caller's own instance directory",
              code == 0 and fixture == [
                  "GINUX_FIXTURE: getcwd-created=1",
                  "GINUX_FIXTURE: getcwd-entered=0",
                  "GINUX_FIXTURE: getcwd-path-max=14",
                  "GINUX_FIXTURE: getcwd-path=/tmp/deep/dir",
                  "GINUX_FIXTURE: getcwd-large=14",
                  "GINUX_FIXTURE: getcwd-short=-34",
                  "GINUX_FIXTURE: getcwd-null=-1"], code, out)

        # A virtual /proc file has a descriptor number like any other file: it
        # answers for the number until the number is replaced or closed, in
        # every task that shares the table and in none that has its own, and
        # what it replaced is closed. The first digit of the pairs is what the
        # number read before the change, the second what it reads after it:
        # 0 the null device, 1 and 2 two virtual files, 3 an ordinary file,
        # 9 a closed number.
        table_config = work / "table.toml"
        # The shared network backend lets the workload make AF_UNIX sockets.
        table_config.write_text(catalog.read_text().replace(
            '[network]\nbackend = "none"', '[network]\nbackend = "shared"'))
        if 'backend = "shared"' not in table_config.read_text():
            raise RuntimeError("descriptor table config not derived")
        code, out = run("}", table_config, configured_launch=True)
        fixture = [line for line in out.splitlines() if line.startswith("GINUX_FIXTURE: ")]
        check("descriptor numbers follow the kernel for virtual files",
              code == 0 and fixture == [
                  "GINUX_FIXTURE: table-dup2=10",
                  "GINUX_FIXTURE: table-dup3=10",
                  "GINUX_FIXTURE: table-child=0",
                  "GINUX_FIXTURE: table-virtual-onto-virtual=12",
                  "GINUX_FIXTURE: table-refused-changes=0",
                  "GINUX_FIXTURE: table-covered-pread=-1",
                  "GINUX_FIXTURE: table-covered-file=19",
                  "GINUX_FIXTURE: table-covered-pipe=0",
                  "GINUX_FIXTURE: table-number-taken-twice=0",
                  "GINUX_FIXTURE: table-number-given=23",
                  "GINUX_FIXTURE: table-close-on-exec=1011",
                  "GINUX_FIXTURE: table-close-range=92",
                  "GINUX_FIXTURE: table-forked=2111",
                  "GINUX_FIXTURE: table-shared-process=2029",
                  "GINUX_FIXTURE: table-shared-thread=3029",
                  "GINUX_FIXTURE: table-own-thread=111",
                  "GINUX_FIXTURE: table-unshared-thread=92111",
                  "GINUX_FIXTURE: table-listed=1",
                  "GINUX_FIXTURE: table-exec=19990",
                  "GINUX_FIXTURE: table-exec-status=0"], code, out)
        # A limit above 10000 lets the kernel reach the virtual files' numbers.
        code, out = run("}high", table_config, configured_launch=True,
                        preexec_fn=lambda: resource.setrlimit(resource.RLIMIT_NOFILE, (20000, 20000)))
        fixture = [line for line in out.splitlines() if line.startswith("GINUX_FIXTURE: ")]
        check("a replaced virtual file number is an ordinary descriptor",
              code == 0 and fixture == [
                  "GINUX_FIXTURE: table-high-dup2=10",
                  "GINUX_FIXTURE: table-high-fcntl=10"], code, out)

        # A thread killed out of a reported ptrace stop by its own group's
        # exit: exit_group SIGKILLs every thread of the group, including one
        # whose stop the supervisor has already been told about and not yet
        # resumed. The register read that opens the stop then fails with ESRCH.
        # The stop is retired and its death report retires the task; treating
        # it as fatal ended the instance in rustc's `tool-crate` build, where a
        # tool process's worker threads are stopped when its main thread exits.
        code, out = run("!exit-group-threads", recipe_contract, configured_launch=True)
        fixture = [line for line in out.splitlines() if line.startswith("GINUX_FIXTURE: ")]
        check("native stops retired by their thread group's exit",
              code == 0 and fixture == [
                  "GINUX_FIXTURE: exit-group-children=8",
                  "GINUX_FIXTURE: exit-group-threads=PASS"], code, out)

        # rustc also reads /sys/fs/cgroup/cpu.max to size its parallelism.
        # That is a read of the instance's own virtual cgroup view, not a
        # hierarchy mutation, so the refined `cgroup.virtual.manage` default
        # deny must not override the granted `filesystem.path.read`. Missing
        # entries and writes stay under the refined rule and are denied.
        code, out = run("cgroup-self", recipe_contract, configured_launch=True)
        fixture = [line for line in out.splitlines() if line.startswith("GINUX_FIXTURE: ")]
        denials = [line for line in out.splitlines()
                   if "operation=cgroup.virtual.manage" in line]
        check("native cgroup reads serve only the instance's own view",
              code == 0 and fixture == [
                  "GINUX_FIXTURE: cgroup-self-cpu-max-open=0",
                  "GINUX_FIXTURE: cgroup-self-cpu-max-value=1",
                  "GINUX_FIXTURE: cgroup-self-readonly-write=-1",
                  "GINUX_FIXTURE: cgroup-other=-38",
                  "GINUX_FIXTURE: cgroup-self-write=-38"]
              and len(denials) == 2
              and any("path=/sys/fs/cgroup/host.slice/cpu.max " in line
                      and " action=deny " in line for line in denials)
              and any("path=/sys/fs/cgroup/cpu.max " in line
                      and " action=deny " in line for line in denials), code, out)

        # The thread identity matches the virtual pid: set_tid_address returns
        # it instead of the host tid, and PI futexes, which would store the
        # host tid in the futex word, are denied.
        code, out = run("virtual-tid")
        fixture = [line for line in out.splitlines() if line.startswith("GINUX_FIXTURE: ")]
        check("thread identity is virtual", code == 0 and fixture == [
            "GINUX_FIXTURE: set_tid_address=4242", "GINUX_FIXTURE: getpid=4242",
            "GINUX_FIXTURE: gettid=-38", "GINUX_FIXTURE: futex_lock_pi=-1",
            "GINUX_FIXTURE: pi_word=0", "GINUX_FIXTURE: futex_lock_pi_flags=-1",
            "GINUX_FIXTURE: pi_flags_word=0"] and "GINUX_NATIVE_CHECK: PASS" in out, code, out)

        code, out = run("virtual-tid", configured)
        fixture = [line for line in out.splitlines() if line.startswith("GINUX_FIXTURE: ")]
        check("configured thread identity is virtual", code == 0 and fixture == [
            "GINUX_FIXTURE: set_tid_address=1", "GINUX_FIXTURE: getpid=1",
            "GINUX_FIXTURE: gettid=1", "GINUX_FIXTURE: futex_lock_pi=-1",
            "GINUX_FIXTURE: pi_word=0", "GINUX_FIXTURE: futex_lock_pi_flags=-1",
            "GINUX_FIXTURE: pi_flags_word=0"] and "GINUX_NATIVE_CHECK: PASS" in out, code, out)

        # Catalog 1002 exact-allows lstat, sched_getaffinity and sigaltstack
        # through `syscall.*`. Before the native decision table carried these
        # arms, the contract admitted them and the supervisor still answered
        # ENOSYS, which broke rustc's `tool-crate` build. lstat still runs
        # through the caller pathname snapshot; the other two carry no path.
        code, out = run("catalog", catalog, configured_launch=True)
        fixture = [line for line in out.splitlines() if line.startswith("GINUX_FIXTURE: ")]
        check("catalog 1002 signal and affinity calls are mediated",
              code == 0 and fixture == [
                  "GINUX_FIXTURE: catalog-lstat=1",
                  "GINUX_FIXTURE: catalog-getaffinity=1",
                  "GINUX_FIXTURE: catalog-sigaltstack=1"], code, out)

        # Catalog 1002 exact-allows `readv` too, and Alpine binutils `as`
        # reads its assembly input with it. The native systemd-contract lane
        # had no arm for 19 and answered ENOSYS after the contract admitted
        # the call, so `as` failed with "Function not implemented". It is a
        # read of the caller's own descriptor and must be mediated as `read`.
        (root / "allowed").write_bytes(b"readv-two-iov")
        code, out = run("readv", catalog, configured_launch=True)
        fixture = [line for line in out.splitlines() if line.startswith("GINUX_FIXTURE: ")]
        check("catalog 1002 readv is mediated as read",
              code == 0 and fixture == [
                  "GINUX_FIXTURE: readv-open=1",
                  "GINUX_FIXTURE: readv=13",
                  "GINUX_FIXTURE: readv-data=1",
                  "GINUX_FIXTURE: readv-close=0"], code, out)
        if "operation=syscall.readv policy-source=exact-allow" not in out:
            raise RuntimeError(f"readv audit missing:\n{out}")

        # A signal taken with rt_sigtimedwait has no delivery stop; its record
        # names the sender by virtual pid and uid all the same.
        code, out = run(")waited-sender", catalog, configured_launch=True)
        fixture = [line for line in out.splitlines() if line.startswith("GINUX_FIXTURE: ")]
        check("rt_sigtimedwait names senders by virtual ids", code == 0 and fixture == [
            "GINUX_FIXTURE: waited-kill=1", "GINUX_FIXTURE: waited-kill-pid=1",
            "GINUX_FIXTURE: waited-kill-uid=1", "GINUX_FIXTURE: waited-tgkill=1",
            "GINUX_FIXTURE: waited-sigchld=1", "GINUX_FIXTURE: waited-sigchld-pid=1",
            "GINUX_FIXTURE: waited-reaped-sender=1", "GINUX_FIXTURE: waited-null=10",
            "GINUX_FIXTURE: waited-bad=-14"], code, out)

        # Catalog 1002 serves POSIX timers and rt_sigsuspend, which coreutils'
        # `timeout` waits with. A timer reaches only the process that made it.
        code, out = run("|life", catalog, configured_launch=True)
        fixture = [line for line in out.splitlines() if line.startswith("GINUX_FIXTURE: ")]
        check("a timer signals its own process and allows only known clocks",
              code == 0 and fixture == [
                  "GINUX_FIXTURE: timer-default=0", "GINUX_FIXTURE: timer-arm=0",
                  "GINUX_FIXTURE: timer-default-signal=1", "GINUX_FIXTURE: timer-event-signal=1",
                  "GINUX_FIXTURE: timer-gettime=1", "GINUX_FIXTURE: timer-delete=0",
                  "GINUX_FIXTURE: timer-delete-again=-22", "GINUX_FIXTURE: timer-arm-deleted=-22",
                  "GINUX_FIXTURE: timer-none=1", "GINUX_FIXTURE: timer-sigchld=1",
                  "GINUX_FIXTURE: timer-cpu-clock=0", "GINUX_FIXTURE: timer-coarse-clock=-22",
                  "GINUX_FIXTURE: timer-alarm-clock=-22", "GINUX_FIXTURE: timer-process-clock=-22",
                  "GINUX_FIXTURE: timer-bad-event=-14", "GINUX_FIXTURE: timer-bad-signal=-22",
                  "GINUX_FIXTURE: timer-bad-notify=-22", "GINUX_FIXTURE: timer-stop-signal=-95",
                  "GINUX_FIXTURE: timer-kill-signal=-95"],
              code, out)
        code, out = run("|bound", catalog, configured_launch=True)
        fixture = [line for line in out.splitlines() if line.startswith("GINUX_FIXTURE: ")]
        check("the timers of an instance are bounded", code == 0 and fixture == [
            "GINUX_FIXTURE: timers-made=256", "GINUX_FIXTURE: timers-refused=-11",
            "GINUX_FIXTURE: timers-child-refused=1",
            "GINUX_FIXTURE: timers-deleted-then-made=1",
            "GINUX_FIXTURE: timers-exited-children=3", "GINUX_FIXTURE: timers-queued=1",
            "GINUX_FIXTURE: timers-queued-refused=-11",
            "GINUX_FIXTURE: timers-taken-then-made=1"], code, out)
        code, out = run("|suspend", catalog, configured_launch=True)
        fixture = [line for line in out.splitlines() if line.startswith("GINUX_FIXTURE: ")]
        check("rt_sigsuspend wakes on a signal and restores the mask", code == 0 and fixture == [
            "GINUX_FIXTURE: suspend-timer=1", "GINUX_FIXTURE: suspend-mask=1",
            "GINUX_FIXTURE: suspend-kill=1", "GINUX_FIXTURE: suspend-kill-mask=1",
            "GINUX_FIXTURE: suspend-reaped=1", "GINUX_FIXTURE: suspend-size=-22",
            "GINUX_FIXTURE: suspend-pointer=-14", "GINUX_FIXTURE: suspend-sibling-files=1",
            "GINUX_FIXTURE: suspend-thread=1", "GINUX_FIXTURE: suspend-killed=1"], code, out)

        # A timer may name a thread, by its virtual id and in its own process
        # only. The workload's host id is looked up from outside and handed in:
        # it must mean nothing to the program.
        def children(pid):
            found = []
            for listing in Path(f"/proc/{pid}/task").glob("*/children"):
                for child in listing.read_text().split():
                    found += [int(child), *children(int(child))]
            return found

        host_tid = root / "host-tid"
        (root / "scenario").write_text("|thread")
        with (work / "timer-thread-output").open("w+b") as output:
            proc = subprocess.Popen(
                [str(work / "ginux"), "native", str(catalog), str(root), "configured"],
                stdin=subprocess.DEVNULL, stdout=output, stderr=output)
            try:
                deadline = time.monotonic() + 15
                while time.monotonic() < deadline and proc.poll() is None:
                    if b"GINUX_FIXTURE: timer-ready=1\n" in os.pread(output.fileno(), 1 << 20, 0):
                        # The workload's only process is the last descendant.
                        (work / "host-tid").write_text(f"{children(proc.pid)[-1]}\n")
                        (work / "host-tid").chmod(0o644)
                        (work / "host-tid").rename(host_tid)
                        break
                    time.sleep(0.02)
                code = proc.wait(timeout=20)
            finally:
                if proc.poll() is None:
                    proc.kill()
                    proc.wait()
                host_tid.unlink(missing_ok=True)
            output.seek(0)
            out = output.read().decode(errors="replace")
        check("a timer names only a thread of its own process",
              code == 0 and all(f"GINUX_FIXTURE: {line}\n" in out for line in (
                  "timer-thread=1", "timer-thread-arrived=1", "timer-own-thread=1",
                  "timer-other-process=-22", "timer-unknown-thread=-22",
                  "timer-host-id-known=1", "timer-host-thread=-22")), code, out)

        # Catalog 1002 exact-allows the path xattr calls as well, and the same
        # gap answered ENOSYS, which Python's shutil.copystat does not
        # tolerate: `meson install` died. The descriptor forms had an arm, but
        # ran on the host file. The confined filesystem has no extended
        # attributes, so the attribute put on the host file here must be
        # neither found, listed, replaced nor removed, and every path must
        # resolve as stat resolves it.
        xattrs = root / "xattr"
        (xattrs / "private").mkdir(parents=True)
        (xattrs / "private").chmod(0o700)
        (xattrs / "private/file").write_bytes(b"p")
        labelled = xattrs / "file"
        labelled.write_bytes(b"x")
        os.chown(labelled, 65534, 65534)
        for link, target in (("dangling", "/xattr/nowhere"), ("loop", "loop"),
                             ("via-dir", "/xattr"), ("outside", str(outside))):
            (xattrs / link).symlink_to(target)
        try:
            os.setxattr(labelled, "user.ginux", b"host")
        except OSError:
            pass  # No user attributes on this filesystem: only the answers count.
        host_xattrs = lambda: {name: os.getxattr(labelled, name) for name in os.listxattr(labelled)}
        labels = host_xattrs()
        absent = [f"GINUX_FIXTURE: {prefix}{call}xattr={result}"
                  for call, result in (("set", -95), ("get", -61), ("list", 0), ("remove", -95))
                  for prefix in ("", "l", "f")]
        for name, instance in (("catalog 1002", catalog), ("the Recipe build base", recipe_contract)):
            code, out = run("~xattr", instance, configured_launch=True)
            fixture = [line for line in out.splitlines() if line.startswith("GINUX_FIXTURE: ")]
            check(f"{name} xattr calls find no attributes",
                  code == 0 and fixture == absent + [
                      "GINUX_FIXTURE: listxattr-directory=0",
                      "GINUX_FIXTURE: listxattr-size-query=0",
                      "GINUX_FIXTURE: listxattr-missing=-2",
                      "GINUX_FIXTURE: getxattr-dangling=-2",
                      "GINUX_FIXTURE: lgetxattr-dangling=-61",
                      "GINUX_FIXTURE: listxattr-below-file=-20",
                      "GINUX_FIXTURE: listxattr-loop=-40",
                      "GINUX_FIXTURE: llistxattr-loop=0",
                      "GINUX_FIXTURE: listxattr-unsearchable=-13",
                      "GINUX_FIXTURE: listxattr-null-path=-14",
                      "GINUX_FIXTURE: listxattr-long-path=-36",
                      "GINUX_FIXTURE: xattr-paths-as-stat=1",
                      "GINUX_FIXTURE: getxattr-empty-name=-34",
                      "GINUX_FIXTURE: getxattr-long-name=-34",
                      "GINUX_FIXTURE: removexattr-null-name=-14",
                      "GINUX_FIXTURE: setxattr-flags=-22",
                      "GINUX_FIXTURE: setxattr-size=-7",
                      "GINUX_FIXTURE: setxattr-value=-14",
                      "GINUX_FIXTURE: fsetxattr-flags=-22",
                      "GINUX_FIXTURE: fsetxattr-size=-7",
                      "GINUX_FIXTURE: fgetxattr-empty-name=-34",
                      "GINUX_FIXTURE: fxattr-closed=1",
                      "GINUX_FIXTURE: fxattr-negative=1",
                      "GINUX_FIXTURE: fxattr-o-path=1",
                      "GINUX_FIXTURE: fxattr-procfs=1",
                      "GINUX_FIXTURE: fxattr-device=1",
                      "GINUX_FIXTURE: fxattr-pipe=1",
                      "GINUX_FIXTURE: fxattr-console=1",
                      "GINUX_FIXTURE: xattr-buffer-untouched=1"]
                  and host_xattrs() == labels, code, out)
            for call in ("syscall.listxattr", "syscall.setxattr", "syscall.fgetxattr"):
                if f"operation={call} " not in out:
                    raise RuntimeError(f"{call} audit missing:\n{out}")
        # The calls keep their answers and the caller's registers while
        # signals arrive at any stage and a sibling thread issues them too.
        code, out = run("~signals", catalog, configured_launch=True, timeout=120)
        fixture = [line for line in out.splitlines() if line.startswith("GINUX_FIXTURE: ")]
        check("xattr calls survive signals and a sibling thread",
              code == 0 and fixture == absent + [
                  "GINUX_FIXTURE: xattr-signal-rounds=240",
                  "GINUX_FIXTURE: xattr-thread-rounds=240",
                  "GINUX_FIXTURE: xattr-signals-handled=1"] and host_xattrs() == labels, code, out)
        # A contract decision comes first. Catalog 2 has only the descriptor
        # forms, so the others stay ENOSYS, an explicitly denied operation and
        # a change below a deny list are EPERM, and the balanced surface has
        # no xattr call.
        refused = work / "xattr-refused.toml"
        refused.write_text(catalog.read_text().replace(
            "deny = []", 'deny = ["listxattr", "lsetxattr", "fgetxattr"]'))
        listed = work / "xattr-deny-list.toml"
        listed.write_text(catalog.read_text().replace(
            'create = ["/"]\n', 'create = ["/"]\ndeny = ["/xattr"]\n', 1))
        for name, instance, answers in (
                ("catalog 2", configured, {
                    f"{prefix}{call}": -38 for prefix in ("", "l")
                    for call in ("set", "get", "list", "remove")}),
                ("a denied operation", refused, {"list": -1, "lset": -1, "fget": -1}),
                ("a deny list", listed, {
                    f"{prefix}{call}": -1 for prefix in ("", "l", "f")
                    for call in ("set", "remove")}),
                ("the balanced surface", config, {
                    f"{prefix}{call}": -38 for prefix in ("", "l", "f")
                    for call in ("set", "get", "list", "remove")})):
            expected = []
            for line in absent:
                call = line.removeprefix("GINUX_FIXTURE: ").split("xattr=")[0]
                expected.append(f"GINUX_FIXTURE: {call}xattr={answers[call]}"
                                if call in answers else line)
            code, out = run("~denied", instance, configured_launch=instance != config)
            fixture = [line for line in out.splitlines() if line.startswith("GINUX_FIXTURE: ")]
            check(f"{name} decides xattr calls first",
                  code == 0 and fixture == expected and host_xattrs() == labels, code, out)
        shutil.rmtree(xattrs)

        # A thread other than its group's leader may exec, in a child process
        # and in the instance's first process. Linux kills the other threads,
        # blocked in a futex or held in a deferred mkdir, and the new program
        # goes on under the leader's virtual pid. It keeps its parent and the
        # calling thread's descriptors, and no descriptor barrier or
        # filesystem lease stays behind to block its open and mkdir.
        code, out = run(">-thread-exec", configured)
        fixture = [line for line in out.splitlines() if line.startswith("GINUX_FIXTURE: ")]
        check("a thread's exec continues as its process", code == 0 and fixture == [
            "GINUX_FIXTURE: thread-exec-idle=1",
            "GINUX_FIXTURE: thread-exec-pid=2", "GINUX_FIXTURE: thread-exec-tid=2",
            "GINUX_FIXTURE: thread-exec-ppid=1", "GINUX_FIXTURE: thread-exec-virtual-read=8",
            "GINUX_FIXTURE: thread-exec-open=1", "GINUX_FIXTURE: thread-exec-mkdir=0",
            "GINUX_FIXTURE: thread-exec-child-status=7",
            "GINUX_FIXTURE: thread-exec-deferred-status=9",
            "GINUX_FIXTURE: thread-exec-holder-status=0",
            "GINUX_FIXTURE: thread-exec-pid=1", "GINUX_FIXTURE: thread-exec-tid=1",
            "GINUX_FIXTURE: thread-exec-ppid=0", "GINUX_FIXTURE: thread-exec-virtual-read=8",
            "GINUX_FIXTURE: thread-exec-open=1", "GINUX_FIXTURE: thread-exec-mkdir=0"]
              and (root / "tmp/thread-exec-child").is_dir()
              and (root / "tmp/thread-exec-init").is_dir()
              and "GINUX_NATIVE_CHECK: PASS" in out, code, out)
        # The same in many processes one after another, with threads that are
        # busy or exec too, with and without a common descriptor table, and
        # with the process killed at any moment. More rounds than there are
        # task slots show that nothing of the old threads stays behind.
        code, out = run(">rounds-of-thread-exec", configured)
        fixture = [line for line in out.splitlines() if line.startswith("GINUX_FIXTURE: ")]
        check("threads exec in many processes", code == 0 and fixture == [
            "GINUX_FIXTURE: thread-exec-shared-table=140",
            "GINUX_FIXTURE: thread-exec-own-table=140",
            "GINUX_FIXTURE: thread-exec-killed=160"]
              and "GINUX_NATIVE_CHECK: PASS" in out, code, out)

        # Threads are joined over a futex and never reaped by wait4, so each
        # finished thread must free its task slot: more threads one after
        # another than the table holds still run, and a child process stays
        # waitable. A task killed while its stop is deferred must not have
        # that stop replayed on its dead pid.
        code, out = run("^-thread-exit", configured)
        check("finished threads free their slots", code == 0
              and "GINUX_FIXTURE: thread-exits=200\n" in out
              and "GINUX_FIXTURE: thread-exit-child-status=7\n" in out
              and "GINUX_FIXTURE: deferred-victim-signal=9\n" in out
              and "GINUX_FIXTURE: deferred-holder-status=0\n" in out
              and "GINUX_NATIVE_CHECK: PASS" in out, code, out)

        code, out = run("ysinfo")
        fixture = [line for line in out.splitlines() if line.startswith("GINUX_FIXTURE: ")]
        check("sysinfo is deterministic and private", code == 0 and fixture == [
            "GINUX_FIXTURE: sysinfo=0", "GINUX_FIXTURE: sysinfo-private=1",
            "GINUX_FIXTURE: totalram=268435456",
            "GINUX_FIXTURE: mem-unit=1", "GINUX_FIXTURE: sysinfo-null=-14"]
            and "GINUX_NATIVE_CHECK: PASS" in out, code, out)

        code, out = run("oversized")
        check("oversized I/O uses short transfers",
              code == 0 and "GINUX_FIXTURE: read=1048576\n" in out
              and "GINUX_FIXTURE: pread=1048576\n" in out
              and "GINUX_NATIVE_CHECK: PASS" in out, code, out)

        code, out = run("random")
        check("getrandom is a bounded short read",
              code == 0 and "GINUX_FIXTURE: getrandom=256\n" in out
              and "GINUX_NATIVE_CHECK: PASS" in out, code, out)

        # A plain SIGTRAP stop is not a syscall stop; supervision must fail
        # closed instead of treating the next syscall entry as an exit.
        code, out = run("trap")
        check("signal stop fails closed", code == 1 and "GINUX_FIXTURE: uname-before=-38\n" in out
              and "uname-after" not in out
              and "GINUX_INSTANCE: failed reason=unexpected native trace stop" in out, code, out)
        # The same failure in a thread while the leader spins. The killed
        # thread stays a zombie until Ginux reaps it, and the leader is not
        # reported before then: a reap of the leader alone never returns, and
        # the run hits the 30 second timeout. Where the thread's lifetime pin
        # fails, the instance fails at the thread's creation instead, also
        # with the thread alive, so any failure reason is accepted.
        code, out = run("Thread-trap", configured)
        check("failure with a live thread exits", code == 1
              and "GINUX_FIXTURE: thread=" not in out
              and "GINUX_INSTANCE: failed reason=" in out, code, out)
        # int 0x80 selects the i386 table; supervision must stop instead of
        # classifying i386 fork (2) as x86-64 open. Without IA32 emulation the
        # host raises SIGSEGV on int 0x80, which ends supervision as an
        # unexpected stop instead.
        code, out = run("int80")
        check("i386 syscall ABI fails closed", code == 1 and "unsupervised child ran" not in out
              and "int80-fork" not in out
              and ("GINUX_INSTANCE: failed reason=native requires the x86-64 syscall ABI" in out
                   or "GINUX_INSTANCE: failed reason=unexpected native trace stop" in out),
              code, out)
        # A parent that catches SIGCHLD with a handler, as OpenRC, busybox and
        # shells do, must get it: the supervisor resumes the SIGCHLD stop with
        # the signal instead of discarding it. Checked under the systemd
        # profile (which execs /bin/bash and materializes /proc identity) and
        # under configured native supervision.
        (root / "bin").symlink_to("usr/bin")
        (root / "proc/1").mkdir(parents=True)
        (root / "proc/sys/kernel").mkdir(parents=True)
        for instance in (systemd_config, configured):
            for scenario in ("sigchld-busy", "sigchld"):
                code, out = run(scenario, instance)
                fixture = [line for line in out.splitlines() if line.startswith("GINUX_FIXTURE: ")]
                expected = ["GINUX_FIXTURE: sigaction=0", "GINUX_FIXTURE: fork-ok=1"]
                if scenario == "sigchld-busy":
                    expected.append("GINUX_FIXTURE: sigchld-userspace=1")
                expected += ["GINUX_FIXTURE: sigchld-poll=1", "GINUX_FIXTURE: sigchld-handled=1",
                             "GINUX_FIXTURE: wait-ok=1", "GINUX_FIXTURE: child-status=7"]
                check(f"SIGCHLD reaches a handler ({scenario}, {instance.stem})",
                      code == 0 and fixture == expected, code, out)
        # systemd 258+ waits for children through waitid(P_PIDFD), with no
        # fallback.
        code, out = run("pidfd-wait", configured)
        fixture = [line for line in out.splitlines() if line.startswith("GINUX_FIXTURE: ")]
        check("waitid(P_PIDFD) reaps a managed child", code == 0 and fixture == [
            "GINUX_FIXTURE: pidfd-open-ok=1", "GINUX_FIXTURE: waitid-self=-10",
            "GINUX_FIXTURE: waitid-not-pidfd=-9", "GINUX_FIXTURE: waitid-invalid=-9",
            "GINUX_FIXTURE: waitid-high=0", "GINUX_FIXTURE: waitid=0",
            "GINUX_FIXTURE: waited-child=1", "GINUX_FIXTURE: child-status=7"], code, out)
        # Early denials must finish their audit record: an unfinished record
        # keeps the audit lock, and the next audited syscall deadlocks (the
        # run then hits the 30 second timeout).
        code, out = run("bad-selectors", configured)
        fixture = [line for line in out.splitlines() if line.startswith("GINUX_FIXTURE: ")]
        check("early denials finish their audit records", code == 0 and fixture == [
            "GINUX_FIXTURE: pidfd-open-unknown=-3", "GINUX_FIXTURE: waitid-unknown-pid=-1",
            "GINUX_FIXTURE: waitid-bad-type=-1", "GINUX_FIXTURE: getpid-after=1"]
              and out.count("deny result=-3 reason=unknown-process\n") == 1
              and out.count("deny result=-1 reason=unknown-process\n") == 1
              and out.count("deny result=-1 reason=unsupported-wait-id-type\n") == 1,
              code, out)
        # glibc 2.41+ posix_spawn starts children with clone3 CLONE_INTO_CGROUP.
        # The scenario name must not be `cgroup-*`: the fixture's cgroup
        # virtual-view scenario owns that spelling (`scenario[1] == 'g'`).
        (root / "sys/fs/cgroup").mkdir(parents=True, exist_ok=True)
        code, out = run("clone3-cgroup", configured)
        fixture = [line for line in out.splitlines() if line.startswith("GINUX_FIXTURE: ")]
        check("clone3 CLONE_INTO_CGROUP starts a child", code == 0 and fixture == [
            "GINUX_FIXTURE: clone3-invalid=-9", "GINUX_FIXTURE: clone3-ordinary=-9",
            "GINUX_FIXTURE: cgroup-open-ok=1", "GINUX_FIXTURE: clone3-ok=1",
            "GINUX_FIXTURE: wait-ok=1", "GINUX_FIXTURE: child-status=7"], code, out)
        code, out = run("Clone-policy", configured)
        fixture = [line for line in out.splitlines() if line.startswith("GINUX_FIXTURE: ")]
        check("unsafe clone flags are denied before host effect", code == 0 and fixture == [
            "GINUX_FIXTURE: clone-untraced=-38",
            "GINUX_FIXTURE: clone3-untraced=-38"], code, out)
        # musl passes the legacy CLONE_DETACHED bit with every thread; the
        # kernel ignores it in clone and refuses it in clone3.
        code, out = run(":-detached-thread", configured)
        fixture = [line for line in out.splitlines() if line.startswith("GINUX_FIXTURE: ")]
        check("legacy CLONE_DETACHED thread starts", code == 0 and fixture == [
            "GINUX_FIXTURE: detached-thread=1",
            "GINUX_FIXTURE: detached-clone3=-22",
            "GINUX_FIXTURE: clone3-after-refusal=1"], code, out)
        # A child belongs to the process: a thread that is not the group
        # leader waits for the leader's child, and the leader for the thread's.
        code, out = run("<-thread-wait", configured)
        fixture = [line for line in out.splitlines() if line.startswith("GINUX_FIXTURE: ")]
        check("any thread of a process waits for its children", code == 0 and fixture == [
            "GINUX_FIXTURE: thread-waits-main-child=1",
            "GINUX_FIXTURE: main-waits-thread-child=1",
            "GINUX_FIXTURE: thread-waits-non-child=-10",
            "GINUX_FIXTURE: thread-gets-sigchld=1"], code, out)
        code, out = run("arguments", configured)
        fixture = [line for line in out.splitlines() if line.startswith("GINUX_FIXTURE: ")]
        check("immutable clone3 arguments and cleanup", code == 0
              and out.count("GINUX_POLICY_AUDIT: action=deny policy=clone-arguments result=-1") == 5
              and fixture == [
            "GINUX_FIXTURE: readonly-clone=1", "GINUX_FIXTURE: readonly-unchanged=1",
            "GINUX_FIXTURE: clone-zero-tail=1", "GINUX_FIXTURE: clone-pidfd=1", "GINUX_FIXTURE: pidfd-input=1",
            "GINUX_FIXTURE: clone-vfork=1", "GINUX_FIXTURE: vfork-unchanged=1",
            "GINUX_FIXTURE: clone-short=-22", "GINUX_FIXTURE: clone-large=-7",
            "GINUX_FIXTURE: clone-unreadable=-14", "GINUX_FIXTURE: clone-short-cgroup=-22",
            "GINUX_FIXTURE: clone-kernel-error=-38", "GINUX_FIXTURE: error-unchanged=1",
            "GINUX_FIXTURE: clone-tail=-7", "GINUX_FIXTURE: clone-version0=1",
            "GINUX_FIXTURE: snapshot-mmap=-1", "GINUX_FIXTURE: snapshot-mprotect=-1",
            "GINUX_FIXTURE: snapshot-munmap=-1", "GINUX_FIXTURE: snapshot-madvise=-1",
            "GINUX_FIXTURE: snapshot-mremap=-1", "GINUX_FIXTURE: snapshot-repeated=160"], code, out)
        # fchmod on descriptors 0-2 is judged by the file behind them, the
        # same as on any other descriptor.
        denied_config = work / "denied.toml"
        denied_config.write_text(configured.read_text().replace(
            'create = ["/"]\n', 'create = ["/"]\ndeny = ["/denied"]\n', 1))
        for name, mode in (("denied/secret", 0o600), ("open/file", 0o640)):
            (root / name).parent.mkdir(exist_ok=True)
            (root / name).write_text("data")
            (root / name).chmod(mode)
            os.chown(root / name, 65534, 65534)
        code, out = run("6-low-fd-fchmod", denied_config, configured_launch=True)
        fixture = [line for line in out.splitlines() if line.startswith("GINUX_FIXTURE: ")]
        check("fchmod on a low descriptor honours the write deny list", code == 0 and fixture == [
            "GINUX_FIXTURE: low-fd-denied-open=1", "GINUX_FIXTURE: low-fd-denied-fchmod=1",
            "GINUX_FIXTURE: low-fd-allowed-open=1", "GINUX_FIXTURE: low-fd-allowed-fchmod=1"]
              and (root / "denied/secret").stat().st_mode & 0o777 == 0o600
              and (root / "open/file").stat().st_mode & 0o777 == 0o600, code, out)
        # PIDFD_GET_INFO must not reach the host: it reports host pids.
        code, out = run("host-info", configured)
        fixture = [line for line in out.splitlines() if line.startswith("GINUX_FIXTURE: ")]
        check("PIDFD_GET_INFO is ENOTTY", code == 0 and fixture == [
            "GINUX_FIXTURE: pidfd-open-ok=1", "GINUX_FIXTURE: pidfd-info=-25",
            "GINUX_FIXTURE: pidfd-info-high=-25", "GINUX_FIXTURE: pidfd-info-invalid=-25",
            "GINUX_FIXTURE: unrelated-ioctl=-9", "GINUX_FIXTURE: wait-ok=1"], code, out)
        # A thread-group member is joined over a futex, never reaped by wait4.
        # Each exiting thread must still release its managed and host slots,
        # or 200 sequential threads exhaust the 128-slot tables and the loop
        # fails with "native virtual child failed: process table full".
        code, out = run("thread-exit-loop", configured, timeout=120)
        check("thread exits release their slots", code == 0
              and "GINUX_FIXTURE: thread-exit-loop=200\n" in out
              and "table full" not in out, code, out)
        # A clone3 is replayed from a private snapshot page that the caller
        # unmaps when the call completes. A CLONE_VM child shares that address
        # space, so its own cleanup must never unmap the page: with eight vcpus
        # the late unmap removes the page a back-to-back second clone3 has
        # just mapped at the same address. Every creation must return a tid,
        # and each child must start with the caller's rdi and rsi.
        storm_config = work / "storm.toml"
        storm_config.write_text(configured.read_text().replace("vcpus = 1", "vcpus = 8"))
        if "vcpus = 8" not in storm_config.read_text():
            raise RuntimeError("the eight-vcpu instance was not written")
        code, out = run("tclone-storm", storm_config, configured_launch=True, timeout=120)
        fixture = [line for line in out.splitlines() if line.startswith("GINUX_FIXTURE: ")]
        check("back-to-back clone3 threads keep their snapshot page", code == 0 and fixture == [
            "GINUX_FIXTURE: thread-clone-storm=4800",
            "GINUX_FIXTURE: thread-clone-storm-registers=1"]
              and "snapshot" not in out, code, out)
        # One native pwrite64 is bounded by the same 256 MiB request bound as
        # a read, not by 1 MiB: libelf writes a whole section in one call. A
        # larger request is refused before the kernel sees its pointer.
        code, out = run("pwrite-large", configured, timeout=120)
        fixture = [line for line in out.splitlines() if line.startswith("GINUX_FIXTURE: ")]
        check("native pwrite64 admits large requests up to the bound", code == 0 and fixture == [
            "GINUX_FIXTURE: pwrite-1m-count=1048577", "GINUX_FIXTURE: pwrite-1m-data=1",
            "GINUX_FIXTURE: pwrite-4m-count=4194304", "GINUX_FIXTURE: pwrite-4m-data=1",
            "GINUX_FIXTURE: pwrite-at-bound=-14", "GINUX_FIXTURE: pwrite-over-bound=-1"], code, out)
        # The Recipe worker's first command-reader thread is a musl detached
        # pthread: clone(0x7d0f00), which carries the ignored CLONE_DETACHED
        # bit. The lane must accept the shape, and a CLONE_PIDFD thread (the
        # only pidfd combination the kernel allows: no CLONE_PARENT_SETTID)
        # must hand the caller a valid, closable descriptor.
        code, out = run("tmask-clone", configured)
        fixture = [line for line in out.splitlines() if line.startswith("GINUX_FIXTURE: ")]
        check("detached and pidfd thread clone flags are accepted", code == 0 and fixture == [
            "GINUX_FIXTURE: clone-detached=1", "GINUX_FIXTURE: clone-detached-finished=1",
            "GINUX_FIXTURE: clone-detached-parent-tid=1",
            "GINUX_FIXTURE: clone-detached-parent-tid-match=1",
            "GINUX_FIXTURE: clone-detached-ctid-clear=1", "GINUX_FIXTURE: clone-pidfd=1",
            "GINUX_FIXTURE: clone-pidfd-fd=1", "GINUX_FIXTURE: clone-pidfd-close=1"], code, out)
        # musl's `__membarrier` fallback sends SIGSYNCCALL to every sibling
        # with tkill and waits once per sibling for the handler's sem_post.
        # tkill/tgkill must translate the virtual tid to the target host
        # thread and deliver the signal; denying them (or leaving the host
        # tid in the clone CLONE_PARENT_SETTID cell) makes that wait hang.
        # tkill/tgkill are catalog-1002 additions; catalog 2 default-denies
        # them, so the signal fallback needs the configured build base.
        code, out = run("=thread-signal", catalog, configured_launch=True)
        fixture = [line for line in out.splitlines() if line.startswith("GINUX_FIXTURE: ")]
        check("thread-directed signals reach virtual siblings", code == 0 and fixture == [
            "GINUX_FIXTURE: thread-signal-tkill0=0",
            "GINUX_FIXTURE: thread-signal-tkill1=0",
            "GINUX_FIXTURE: thread-signal-tgkill=0",
            "GINUX_FIXTURE: thread-signal-self=0",
            "GINUX_FIXTURE: thread-signal-bogus=-3",
            "GINUX_FIXTURE: thread-signal-handled=4",
            "GINUX_FIXTURE: thread-signal-parent-tid=1",
            "GINUX_FIXTURE: thread-signal-virtual-tid=1",
            "GINUX_FIXTURE: clone3-cleartid-marker-kept=1",
            "GINUX_FIXTURE: clone3-cleartid-parent-tid=1",
            "GINUX_FIXTURE: clone3-cleartid-cleared=1"], code, out)
        # The sender fields of a signal name virtual ids: glibc ignores its
        # setuid and cancellation signals when si_pid is not its own getpid().
        code, out = run("]sender", catalog, configured_launch=True)
        fixture = [line for line in out.splitlines() if line.startswith("GINUX_FIXTURE: ")]
        check("signal sender fields carry virtual pids", code == 0 and fixture == [
            "GINUX_FIXTURE: sender-tgkill=1",
            "GINUX_FIXTURE: sender-kill-self=1",
            "GINUX_FIXTURE: sender-kill-child=1",
            "GINUX_FIXTURE: sender-sigchld=1",
            "GINUX_FIXTURE: sender-uid=1",
            "GINUX_FIXTURE: sender-reaped=1"], code, out)
        # The kernel frees a dead owner's robust lock when the lock word holds
        # the host tid, and the workload writes its virtual one. Without the
        # exit stop, where the supervisor puts the host tid into the word,
        # every such lock stays taken for ever and its waiters sleep on.
        code, out = run("*robust-owner", catalog, configured_launch=True)
        fixture = [line for line in out.splitlines() if line.startswith("GINUX_FIXTURE: ")]
        check("robust locks of dead owners can be taken", code == 0 and fixture == [
            "GINUX_FIXTURE: robust-exec-program=1",
            "GINUX_FIXTURE: robust-thread-exit=1",
            "GINUX_FIXTURE: robust-thread-killed=1",
            "GINUX_FIXTURE: robust-forked-child=1",
            "GINUX_FIXTURE: robust-pending=1",
            "GINUX_FIXTURE: robust-killed-child=1",
            "GINUX_FIXTURE: robust-held-at-exec=1",
            "GINUX_FIXTURE: robust-failed-exec-keeps-owner=1",
            "GINUX_FIXTURE: robust-many-kept=1",
            "GINUX_FIXTURE: robust-many-freed=300",
            "GINUX_FIXTURE: robust-waiter-woken=1",
            "GINUX_FIXTURE: robust-waiter-lock=1",
            "GINUX_FIXTURE: robust-hostile-lists-ended=6"], code, out)
        # A task that ends with a long list keeps its place in the task table
        # while the list is followed. However fast such tasks end, they must
        # not fill the table, and each gets at least its first eight locks
        # followed, also when a hundred end at once.
        code, out = run("*fill", catalog, configured_launch=True)
        fixture = [line for line in out.splitlines() if line.startswith("GINUX_FIXTURE: ")]
        check("tasks that end with long lists do not fill the task table",
              code == 0 and fixture == [
                  "GINUX_FIXTURE: robust-fill-100=400",
                  "GINUX_FIXTURE: robust-fill-2048=400",
                  "GINUX_FIXTURE: robust-fill-processes=6",
                  "GINUX_FIXTURE: robust-together-freed=800"], code, out)
        # musl refuses robust mutexes when get_robust_list fails, so the
        # supervisor answers it for the calling thread from its own record.
        # A catalog-1002 addition; another thread's list stays refused.
        code, out = run("{robust-query", catalog, configured_launch=True)
        fixture = [line for line in out.splitlines() if line.startswith("GINUX_FIXTURE: ")]
        check("a thread can ask for its own robust list", code == 0 and fixture == [
            "GINUX_FIXTURE: robust-query-unset=0",
            "GINUX_FIXTURE: robust-query-unset-answer=1",
            "GINUX_FIXTURE: robust-query-self=0",
            "GINUX_FIXTURE: robust-query-self-answer=1",
            "GINUX_FIXTURE: robust-query-bad-head=-14",
            "GINUX_FIXTURE: robust-query-bad-length=-14",
            "GINUX_FIXTURE: robust-query-new-thread=1",
            "GINUX_FIXTURE: robust-query-new-process-and-exec=1"], code, out)
        # posix_spawn, as Rust's Command uses, creates its child with
        # clone(CLONE_VM|CLONE_VFORK|SIGCHLD), no CLONE_THREAD, then execs.
        # Those children are processes, not threads: each must be waitable
        # and released, so 200 of them cannot exhaust the process table.
        code, out = run("posix-spawn-loop", configured, timeout=120)
        check("posix_spawn children are processes, not threads", code == 0
              and "GINUX_FIXTURE: posix-spawn-loop=PASS\n" in out
              and "process table full" not in out, code, out)
        # The pathname replay address is per live task, not per task lifetime:
        # 5000 sequential children reuse the freed task slot instead of
        # exhausting the 4096-lifetime snapshot range.
        code, out = run("child-lifetime-loop", configured, timeout=120)
        check("child lifetimes reuse path snapshot slots", code == 0
              and "GINUX_FIXTURE: child-lifetime-loop=5000\n" in out
              and "path snapshot lifetime limit" not in out, code, out)
        # systemd reaps with waitid; each reaped child must free its slot.
        code, out = run("many-reap", configured)
        fixture = [line for line in out.splitlines() if line.startswith("GINUX_FIXTURE: ")]
        check("waitid releases reaped children", code == 0 and fixture == [
            "GINUX_FIXTURE: waitid-peek=0", "GINUX_FIXTURE: waitid-after-peek=0",
            "GINUX_FIXTURE: waitid-reaped=200"], code, out)
        code, out = run("null-wait", configured,
                        preexec_fn=lambda: resource.setrlimit(resource.RLIMIT_NOFILE, (512, 512)))
        fixture = [line for line in out.splitlines() if line.startswith("GINUX_FIXTURE: ")]
        check("null-siginfo waitid and private pin reuse", code == 0 and fixture == [
            "GINUX_FIXTURE: null-nohang=0", "GINUX_FIXTURE: null-peek=0",
            "GINUX_FIXTURE: null-selector-preserved=1",
            "GINUX_FIXTURE: null-after-peek=0", "GINUX_FIXTURE: null-rewait=-10",
            "GINUX_FIXTURE: null-invalid-options=-22", "GINUX_FIXTURE: null-rusage-fault=-14",
            "GINUX_FIXTURE: fault-rewait=-10", "GINUX_FIXTURE: null-reaped=800"], code, out)
        # A translated pid selector goes back to the guest's virtual pid, also
        # when an SA_RESTART handler makes the kernel reissue the wait.
        code, out = run("juggled-pids", configured)
        fixture = [line for line in out.splitlines() if line.startswith("GINUX_FIXTURE: ")]
        check("translated pid selectors are restored", code == 0 and fixture == [
            "GINUX_FIXTURE: kill-self=0", "GINUX_FIXTURE: kill-selector-preserved=1",
            "GINUX_FIXTURE: pidfd-open-ok=1", "GINUX_FIXTURE: pidfd-selector-preserved=1",
            "GINUX_FIXTURE: restarted-wait=1", "GINUX_FIXTURE: child-status=7",
            "GINUX_FIXTURE: signal-handled=1", "GINUX_FIXTURE: helper-wait=1"], code, out)
        # A child's exit interrupts each timed call (under ptrace its SIGCHLD,
        # ignored by default, stops the task). poll, relative clock_nanosleep
        # and a timed futex wait return ERESTART_RESTARTBLOCK and continue as
        # restart_syscall, admitted as the continuation of the call under the
        # operation that admitted it; ppoll restarts as itself. Each runs to
        # its timeout, a poll interrupted twice too. With a SIGCHLD handler the poll returns
        # EINTR; restart_syscall on its own, also right after the handler
        # ran, stays unknown to the contract (ENOSYS).
        code, out = run("%-restart", configured)
        fixture = [line for line in out.splitlines() if line.startswith("GINUX_FIXTURE: ")]
        operations = {"7": "syscall.poll", "230": "syscall.clock_nanosleep",
                      "202": "syscall.futex"}
        continuations = [(line.split(" restart-of=", 1)[1].split()[0],
                          line.split(" operation=", 1)[1].split()[0])
                         for line in out.splitlines()
                         if "surface=restart-continuation" in line]
        check("interrupted timed calls continue through restart_syscall", code == 0
              and fixture == ["GINUX_FIXTURE: restart-bare=-38",
                              "GINUX_FIXTURE: restart-poll=0",
                              "GINUX_FIXTURE: restart-ppoll=0",
                              "GINUX_FIXTURE: restart-clock-nanosleep=0",
                              "GINUX_FIXTURE: restart-futex=-110",
                              "GINUX_FIXTURE: restart-poll-twice=0",
                              "GINUX_FIXTURE: restart-handler-installed=0",
                              "GINUX_FIXTURE: restart-handled-poll=-4",
                              "GINUX_FIXTURE: restart-handled-bare=-38",
                              "GINUX_FIXTURE: restart-handler-ran=1",
                              "GINUX_FIXTURE: restart-bare-after=-38"]
              and set(operations) <= {number for number, _ in continuations}
              # One poll interrupted once and one twice: at least three.
              and sum(number == "7" for number, _ in continuations) >= 3
              and all(operations.get(number) == operation
                      for number, operation in continuations), code, out)
        # musl's sleep is nanosleep, which catalog 1002 allows. It sleeps,
        # reports the time left after a handler, and continues after an
        # ignored signal as clock_nanosleep does above.
        code, out = run("(-nanosleep", catalog, configured_launch=True)
        fixture = [line for line in out.splitlines() if line.startswith("GINUX_FIXTURE: ")]
        check("nanosleep sleeps and continues through restart_syscall", code == 0
              and fixture == ["GINUX_FIXTURE: nanosleep=0",
                              "GINUX_FIXTURE: nanosleep-lasted=1",
                              "GINUX_FIXTURE: nanosleep-handled=-4",
                              "GINUX_FIXTURE: nanosleep-handler-ran=1",
                              "GINUX_FIXTURE: nanosleep-rest=1",
                              "GINUX_FIXTURE: nanosleep-ignored=0",
                              "GINUX_FIXTURE: nanosleep-continued=1",
                              "GINUX_FIXTURE: nanosleep-invalid=-22",
                              "GINUX_FIXTURE: nanosleep-pointer=-14"]
              and out.count(" operation=syscall.nanosleep ") >= 6
              and " restart-of=35 action=mediate surface=restart-continuation" in out, code, out)
        credential_config = work / "credential.toml"
        credential_config.write_text(configured.read_text().replace(
            '[network]\nbackend = "none"', '[network]\nbackend = "shared"'))
        network_config = work / "network.toml"
        network_config.write_text(configured.read_text().replace(
            '[network]\nbackend = "none"', '''[contract.network]
default = "deny"
inbound = ["udp:18081"]
outbound = ["udp:18081"]

[network]
backend = "shared"'''))
        code, out = run("Network-sends", network_config, configured_launch=True)
        fixture = [line for line in out.splitlines() if line.startswith("GINUX_FIXTURE: ")]
        check("shared-network sends use bounded immutable destinations", code == 0 and fixture == [
            "GINUX_FIXTURE: sendto-allowed=1", "GINUX_FIXTURE: sendto-denied=-1",
            "GINUX_FIXTURE: sendmsg-allowed=1", "GINUX_FIXTURE: sendmsg-denied=-1",
            "GINUX_FIXTURE: sendmmsg-allowed=2", "GINUX_FIXTURE: sendmmsg-lengths=1",
            "GINUX_FIXTURE: sendmmsg-denied=-1", "GINUX_FIXTURE: sendto-family=-22",
            "GINUX_FIXTURE: sendmsg-oversized=-7", "GINUX_FIXTURE: sendmsg-many-iov=-7",
            "GINUX_FIXTURE: sendmmsg-many=-22", "GINUX_FIXTURE: connect=0",
            "GINUX_FIXTURE: connected-sendto=1", "GINUX_FIXTURE: connected-sendmsg=1"],
            code, out)
        # A write open of /proc/self/fd/N writes the file N names, and a link
        # of it names that file again, so the write-deny list covers both,
        # also through an O_PATH descriptor of a symlink; reading and
        # read-only reopens still work.
        locked = root / "locked"
        locked.mkdir()
        (locked / "file").write_bytes(b"original")
        (locked / "file").chmod(0o666)
        reopen_config = work / "proc-fd-reopen.toml"
        reopen_config.write_text(configured.read_text().replace(
            'create = ["/"]\n', 'create = ["/"]\ndeny = ["/locked"]\n', 1))
        if 'deny = ["/locked"]' not in reopen_config.read_text():
            raise RuntimeError("write-deny list was not added to the configuration")
        code, out = run("4-proc-fd-reopen", reopen_config, configured_launch=True)
        fixture = [line for line in out.splitlines() if line.startswith("GINUX_FIXTURE: ")]
        content = (locked / "file").read_bytes()
        created = [name for name in ("locked-alias", "locked-alias-follow")
                   if (root / "tmp" / name).exists()]
        allowed, allowed_alias = root / "tmp/allowed-file", root / "tmp/allowed-alias"
        allowed_linked = (allowed.exists() and allowed_alias.exists()
                          and os.path.samefile(allowed, allowed_alias)
                          and allowed_alias.read_bytes() == b"allowed")
        shutil.rmtree(locked)
        for name in ("locked-link", "locked-alias", "locked-alias-follow", "allowed-file",
                     "allowed-alias"):
            (root / "tmp" / name).unlink(missing_ok=True)
        check("proc fd write reopen and link honour the write-deny list", code == 0 and fixture == [
            "GINUX_FIXTURE: locked-read-open=1", "GINUX_FIXTURE: locked-symlink=0",
            "GINUX_FIXTURE: locked-link-path-open=1", "GINUX_FIXTURE: allowed-create=1",
            "GINUX_FIXTURE: allowed-write=7", "GINUX_FIXTURE: allowed-directory=1",
            "GINUX_FIXTURE: locked-write-open=-1", "GINUX_FIXTURE: locked-write-openat=-1",
            # The fork serves a write reopen as a copy of N, which an O_PATH
            # descriptor cannot give: EACCES, and EINVAL for O_NOFOLLOW,
            # which a copy cannot honour (upstream: EPERM and ELOOP).
            "GINUX_FIXTURE: locked-link-write-openat=-13",
            "GINUX_FIXTURE: locked-link-nofollow-openat=-22",
            "GINUX_FIXTURE: locked-hardlink=-1", "GINUX_FIXTURE: locked-hardlink-follow=-1",
            "GINUX_FIXTURE: locked-alias-write-open=-2", "GINUX_FIXTURE: allowed-hardlink=0",
            "GINUX_FIXTURE: locked-read-reopen=1", "GINUX_FIXTURE: locked-read=8",
            "GINUX_FIXTURE: locked-read-reopen-open=1", "GINUX_FIXTURE: locked-read-content=1"]
              and content == b"original" and not created and allowed_linked, code,
              f"{out}locked file: {content!r} created links: {created} "
              f"allowed alias linked: {allowed_linked}")
        # link(2) (86) is the plain two-path call cpio uses for RPM
        # hardlinks. It must be mediated like linkat: both relative names are
        # snapshotted and judged, the alias shares one inode, chmod through
        # either name changes both, and only an owned source links. Before the
        # fix the contract decision answered it with ENOSYS before any path
        # policy ran, so cpio reported "Function not implemented".
        (root / "work").mkdir(exist_ok=True)
        (root / "work").chmod(0o1777)
        code, out = run("9-link-owned", configured_launch=True)
        fixture = [line for line in out.splitlines() if line.startswith("GINUX_FIXTURE: ")]
        work_left = sorted(name.name for name in (root / "work").iterdir())
        shutil.rmtree(root / "work")
        check("link(2) mediates both owned names", code == 0 and fixture == [
            "GINUX_FIXTURE: link-owned=0",
            "GINUX_FIXTURE: link-owned-chmod-source=0",
            "GINUX_FIXTURE: link-owned-chmod-alias=0",
            "GINUX_FIXTURE: link-owned-shared-inode=1",
            "GINUX_FIXTURE: link-owned-alias-content=1",
            "GINUX_FIXTURE: link-owned-foreign=-1",
            "GINUX_FIXTURE: link-owned-foreign-absent=1",
            "GINUX_FIXTURE: link-owned-removed=1",
            "GINUX_FIXTURE: link-owned-names-gone=1",
            "GINUX_FIXTURE: link-owned=PASS"] and not work_left, code,
            f"{out}work left: {work_left}")
        # The supervisor makes systemd's propagation link itself. Neither
        # `..` nor a symlink the workload plants on /run/systemd/propagate or
        # below it may send that link to a host directory outside the
        # instance root, and a descriptor of a host file (stdin here) may
        # not get a name inside the instance.
        propagate_outside = work / "propagate-outside"
        propagate_outside.mkdir()
        propagate_outside.chmod(0o1777)
        propagate_host = work / "propagate-host"
        propagate_host.write_bytes(b"host")
        propagate_host.chmod(0o666)
        (root / "run/systemd").mkdir(parents=True)
        for directory in (root / "run", root / "run/systemd"):
            directory.chmod(0o777)
        (root / "propagate-outside").write_text(str(propagate_outside))
        with propagate_host.open("rb") as stream:
            code, out = run("+-propagate-link", configured, stdin=stream)
        fixture = [line for line in out.splitlines() if line.startswith("GINUX_FIXTURE: ")]
        escaped = sorted(path.name for path in propagate_outside.iterdir())
        propagate_file = root / "tmp/propagate-file"
        propagated_directory = root / "run/systemd/propagated"
        staged = propagated_directory / ".os-release-stage/os-release"
        tmpfile = propagated_directory / ".os-release-stage/tmpfile"
        long_staged = propagated_directory / ("d" * 200) / ("l" * 200)
        propagated = (propagate_file.exists() and staged.exists() and long_staged.exists()
                      and os.path.samefile(propagate_file, staged)
                      and os.path.samefile(propagate_file, long_staged)
                      and staged.read_bytes() == b"propagated"
                      and tmpfile.exists() and tmpfile.read_bytes() == b"tmpfile")
        refused = [name for name in ("dot", "host") if (propagated_directory / name).exists()]
        host_links = propagate_host.stat().st_nlink
        shutil.rmtree(root / "run")
        propagate_file.unlink(missing_ok=True)
        (root / "propagate-outside").unlink()
        check("propagation link stays inside the instance root", code == 0 and fixture == [
            "GINUX_FIXTURE: propagate-create=1", "GINUX_FIXTURE: propagate-write=10",
            "GINUX_FIXTURE: propagate-mkdir=0", "GINUX_FIXTURE: propagate-stage-mkdir=0",
            "GINUX_FIXTURE: propagate-tmpfile=1", "GINUX_FIXTURE: propagate-tmpfile-write=7",
            "GINUX_FIXTURE: propagate-link=0", "GINUX_FIXTURE: propagate-tmpfile-link=0",
            "GINUX_FIXTURE: propagate-long-mkdir=0", "GINUX_FIXTURE: propagate-long-link=0",
            "GINUX_FIXTURE: propagate-dotdot-link=-1", "GINUX_FIXTURE: propagate-dot-link=-1",
            "GINUX_FIXTURE: propagate-host-link=-18",
            "GINUX_FIXTURE: propagate-inner-symlink=0",
            "GINUX_FIXTURE: propagate-inner-link=-40", "GINUX_FIXTURE: propagate-rename=0",
            "GINUX_FIXTURE: propagate-symlink=0", "GINUX_FIXTURE: propagate-escape-link=-40"]
              and not escaped and propagated and not refused and host_links == 1, code,
              f"{out}outside directory: {escaped} propagated: {propagated} "
              f"created: {refused} host file links: {host_links}")
        alias_config = work / "network-alias.toml"
        alias_config.write_text(network_config.read_text().replace(
            'backend = "shared"', '''backend = "shared"
interface = "lo"
source = "127.0.0.1"
port_forwards = ["udp/lo/18083/18081"]'''))
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as denied_receiver:
            denied_receiver.bind(("127.0.0.1", 18082))
            denied_receiver.settimeout(0.1)
            code, out = run("Alias-sockets", alias_config, configured_launch=True)
            fixture = [line for line in out.splitlines() if line.startswith("GINUX_FIXTURE: ")]
            try:
                denied_packet = denied_receiver.recv(1)
            except TimeoutError:
                denied_packet = b""
        check("socket aliases retain network authority", code == 0 and fixture == [
            "GINUX_FIXTURE: socket-alias-created=1",
            "GINUX_FIXTURE: socket-dup-denied=-1",
            "GINUX_FIXTURE: socket-dup2-denied=-1",
            "GINUX_FIXTURE: socket-dup3-denied=-1",
            "GINUX_FIXTURE: socket-fcntl-denied=-1",
            "GINUX_FIXTURE: socket-fcntl-cloexec-denied=-1",
            "GINUX_FIXTURE: socket-alias-allowed=1",
            "GINUX_FIXTURE: socket-connect=0",
            "GINUX_FIXTURE: socket-connect-alias=0",
            "GINUX_FIXTURE: socket-connected-alias=1",
            "GINUX_FIXTURE: socket-translated-bind=1",
            "GINUX_FIXTURE: socket-translated-alias=1",
            "GINUX_FIXTURE: netlink-alias-fail-closed=1",
            "GINUX_FIXTURE: socket-dup3-invalid=-22",
            "GINUX_FIXTURE: socket-after-failed-dup=-1",
            "GINUX_FIXTURE: socket-dup2-invalid=-9",
            "GINUX_FIXTURE: socket-after-failed-replace=-1",
            "GINUX_FIXTURE: socket-close-range-invalid=-22",
            "GINUX_FIXTURE: socket-after-failed-close-range=-1",
            "GINUX_FIXTURE: socket-close-invalid=-9",
            "GINUX_FIXTURE: socket-after-failed-close=-1",
            "GINUX_FIXTURE: socket-private-fork=1",
            "GINUX_FIXTURE: socket-shared-close=1",
            "GINUX_FIXTURE: socket-replaced=1",
            "GINUX_FIXTURE: socket-closed=1",
            "GINUX_FIXTURE: socket-close-range=1",
            "GINUX_FIXTURE: socket-survivor-denied=-1",
            "GINUX_FIXTURE: scm-rights-denied=-1",
            "GINUX_FIXTURE: scm-rights-multiple-denied=-1",
            "GINUX_FIXTURE: scm-rights-not-received=1",
            "GINUX_FIXTURE: socket-alias-capacity=1",
            "GINUX_FIXTURE: socket-after-capacity=-1",
            "GINUX_FIXTURE: socket-exec-dropped=1",
            "GINUX_FIXTURE: socket-exec-kept=1",
            "GINUX_FIXTURE: socket-exec-policy=-1"] and denied_packet == b"",
            code, out)

        # SCM_RIGHTS from a trusted host peer must not leave an unclassified
        # descriptor in the instance. Exercise both receive APIs and multiple
        # descriptors in one control message.
        rights_path = root / "tmp/inbound-rights.sock"
        rights_errors = []
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as rights_server:
            rights_server.bind(str(rights_path))
            rights_path.chmod(0o777)
            rights_server.listen(1)
            rights_server.settimeout(10)
            first = os.open(work / "regular", os.O_RDONLY)
            second = os.open("/dev/null", os.O_RDONLY)

            def send_rights():
                try:
                    connection, _ = rights_server.accept()
                    with connection:
                        connection.settimeout(10)
                        if connection.recv(1) != b"1":
                            raise RuntimeError("recvmsg rights handshake failed")
                        connection.sendmsg(
                            [b"x"],
                            [(socket.SOL_SOCKET, socket.SCM_RIGHTS,
                              array.array("i", [first, second]))])
                        if connection.recv(1) != b"2":
                            raise RuntimeError("recvmmsg rights handshake failed")
                        connection.sendmsg(
                            [b"y"],
                            [(socket.SOL_SOCKET, socket.SCM_RIGHTS,
                              array.array("i", [first]))])
                except BaseException as error:
                    rights_errors.append(error)

            rights_thread = threading.Thread(target=send_rights)
            rights_thread.start()
            try:
                code, out = run("Inbound-rights", credential_config,
                                configured_launch=True)
            finally:
                rights_thread.join(timeout=12)
                os.close(first)
                os.close(second)
        if rights_thread.is_alive():
            raise RuntimeError(f"inbound SCM_RIGHTS sender did not finish: exit={code}\n{out}")
        if rights_errors:
            raise RuntimeError(
                f"inbound SCM_RIGHTS sender failed: {rights_errors[0]} exit={code}\n{out}")
        fixture = [line for line in out.splitlines()
                   if line.startswith("GINUX_FIXTURE: ")]
        check("inbound SCM_RIGHTS descriptors are reclaimed", code == 0 and fixture == [
            "GINUX_FIXTURE: inbound-rights-recvmsg=-1",
            "GINUX_FIXTURE: inbound-rights-recvmsg-closed=1",
            "GINUX_FIXTURE: inbound-rights-recvmmsg=-1",
            "GINUX_FIXTURE: inbound-rights-recvmmsg-closed=1"], code, out)
        code, out = run("W-socket-families", credential_config, configured_launch=True)
        fixture = [line for line in out.splitlines() if line.startswith("GINUX_FIXTURE: ")]
        check("unsupported socket families fail before host effect", code == 0 and fixture == [
            "GINUX_FIXTURE: abstract-unix-send=-1",
            "GINUX_FIXTURE: netlink-socket=-97"], code, out)
        code, out = run("expired-credentials", credential_config, configured_launch=True)
        fixture = [line for line in out.splitlines() if line.startswith("GINUX_FIXTURE: ")]
        check("queued credentials survive sender reap", code == 0 and fixture == [
            "GINUX_FIXTURE: credential-wait=0", "GINUX_FIXTURE: credential-recv=1",
            "GINUX_FIXTURE: credential-pid=1", "GINUX_FIXTURE: credential-uid=1",
            "GINUX_FIXTURE: credential-gid=1"], code, out)
        # A denied file's timestamps and extended attributes stay as they
        # were through a descriptor (futimens, AT_EMPTY_PATH, fsetxattr,
        # fremovexattr), a path, a directory descriptor and a followed
        # symlink; the same calls on an allowed file, and utimensat on the
        # symlink itself, still work. AT_EMPTY_PATH (also with AT_FDCWD) is judged
        # by the file or directory it acts on; a pipe is refused. ftruncate
        # and fallocate work on a memfd, but not on an unlinked denied file
        # that is called like one (stdin here, open for writing).
        metadata_config = work / "metadata-deny.toml"
        metadata_config.write_text(configured.read_text().replace(
            'create = ["/"]\n', 'create = ["/"]\ndeny = ["/deny"]\n', 1))
        (root / "deny").mkdir()
        denied_file, allowed_file = root / "deny/file", root / "allowed"
        for path in (denied_file, allowed_file):
            path.write_bytes(b"m")
            os.chown(path, 65534, 65534)
            os.utime(path, (1500000000, 1500000000))
        (root / "allowdir").mkdir()
        os.chown(root / "allowdir", 65534, 65534)
        os.utime(root / "allowdir", (1500000000, 1500000000))
        os.utime(root / "deny", (1500000000, 1500000000))
        os.chown(root / "deny", 65534, 65534)
        for path in (denied_file, allowed_file):
            path.chmod(0o644)
        (root / "via-link").symlink_to("/deny/file")
        os.lchown(root / "via-link", 65534, 65534)
        try:
            os.setxattr(denied_file, "user.ginux", b"keep")
            xattrs_kept = lambda: os.getxattr(denied_file, "user.ginux") == b"keep"
        except OSError:
            # No user xattrs on this filesystem: Ginux must still answer
            # EPERM, which the fixture lines below prove.
            xattrs_kept = lambda: True
        # Standard input for the memfd checks: an unlinked file called
        # "memfd:x" inside the denied directory.
        named_memfd = root / "deny/memfd:x"
        named_memfd.write_bytes(b"keep")
        with open(named_memfd, "r+b", buffering=0) as stdin_file:
            named_memfd.unlink()
            os.utime(root / "deny", (1500000000, 1500000000))
            code, out = run("5-metadata-deny", metadata_config, stdin=stdin_file,
                            configured_launch=True)
            named_memfd_size = os.fstat(stdin_file.fileno()).st_size
        fixture = [line for line in out.splitlines() if line.startswith("GINUX_FIXTURE: ")]
        check("write-deny covers utimensat, fsetxattr and fremovexattr", code == 0 and fixture == [
            "GINUX_FIXTURE: metadata-futimens-denied=-1",
            "GINUX_FIXTURE: metadata-utimensat-denied=-1",
            "GINUX_FIXTURE: metadata-utimensat-relative-denied=-1",
            "GINUX_FIXTURE: metadata-utimensat-symlink-followed-denied=-1",
            "GINUX_FIXTURE: metadata-utimensat-empty-denied=-1",
            "GINUX_FIXTURE: metadata-fsetxattr-denied=-1",
            "GINUX_FIXTURE: metadata-fremovexattr-denied=-1",
            "GINUX_FIXTURE: metadata-ftruncate-denied=-1",
            "GINUX_FIXTURE: metadata-fallocate-denied=-1",
            "GINUX_FIXTURE: metadata-utimensat-allowed=0",
            "GINUX_FIXTURE: metadata-futimens-allowed=0",
            "GINUX_FIXTURE: metadata-ftruncate-allowed=0",
            "GINUX_FIXTURE: metadata-fallocate-allowed=0",
            "GINUX_FIXTURE: metadata-ftruncate-readonly-allowed=-22",
            "GINUX_FIXTURE: metadata-fallocate-readonly-allowed=-9",
            "GINUX_FIXTURE: metadata-utimensat-empty-allowed=0",
            "GINUX_FIXTURE: metadata-utimensat-symlink-itself-allowed=0",
            "GINUX_FIXTURE: metadata-fchmodat-dirty-r10-allowed=0",
            "GINUX_FIXTURE: metadata-fchmodat2-dirty-r10-denied=-1",
            "GINUX_FIXTURE: metadata-fchmodat2-empty-denied=-1",
            "GINUX_FIXTURE: metadata-fchmodat2-empty-allowed=0",
            "GINUX_FIXTURE: metadata-empty-pipe-denied=-1",
            "GINUX_FIXTURE: metadata-ftruncate-pipe-denied=-1",
            "GINUX_FIXTURE: metadata-cwd-chdir-allowed=0",
            "GINUX_FIXTURE: metadata-cwd-empty-allowed=0",
            "GINUX_FIXTURE: metadata-cwd-chdir-denied=0",
            "GINUX_FIXTURE: metadata-cwd-empty-denied=-1",
            "GINUX_FIXTURE: metadata-memfd-created=1",
            "GINUX_FIXTURE: metadata-memfd-ftruncate=0",
            "GINUX_FIXTURE: metadata-memfd-ftruncate-size=100",
            "GINUX_FIXTURE: metadata-memfd-fallocate=0",
            "GINUX_FIXTURE: metadata-memfd-fallocate-size=200",
            "GINUX_FIXTURE: metadata-memfd-futimens-denied=-1",
            "GINUX_FIXTURE: metadata-memfd-fsetxattr-denied=-1",
            "GINUX_FIXTURE: metadata-memfd-fchmod-denied=-1",
            "GINUX_FIXTURE: metadata-pipe-ftruncate-denied=-1",
            "GINUX_FIXTURE: metadata-pipe-fchmod-denied=-1",
            "GINUX_FIXTURE: metadata-named-memfd-ftruncate-denied=-1"]
            and named_memfd_size == 4
            and (os.stat(denied_file).st_mode & 0o777) == 0o644
            and (os.stat(allowed_file).st_mode & 0o777) == 0o600
            and os.stat(root / "allowdir").st_mtime == 1000000000
            and os.stat(root / "deny").st_mtime == 1500000000
            and os.stat(denied_file).st_mtime == 1500000000
            and os.stat(denied_file).st_atime == 1500000000 and xattrs_kept()
            and os.stat(allowed_file).st_mtime == 1000000000
            and os.lstat(root / "via-link").st_mtime == 1000000000, code, out)
        # An inherited memfd passed in as stdin can also be sized under a
        # write-deny list.
        inherited_memfd = os.memfd_create("inherited")
        try:
            with os.fdopen(inherited_memfd, "r+b", buffering=0) as stdin_memfd:
                code, out = run("5m-memfd-stdin", metadata_config, stdin=stdin_memfd,
                                configured_launch=True)
                inherited_size = os.fstat(stdin_memfd.fileno()).st_size
        except BaseException:
            try:
                os.close(inherited_memfd)
            except OSError:
                pass
            raise
        fixture = [line for line in out.splitlines() if line.startswith("GINUX_FIXTURE: ")]
        check("inherited memfd stream can be sized under write-deny", code == 0 and fixture == [
            "GINUX_FIXTURE: inherited-memfd-ftruncate=0",
            "GINUX_FIXTURE: inherited-memfd-fallocate=0"]
            and inherited_size == 234, code, out)
        # Without a filesystem write-deny list, fchmod on a memfd or pipe
        # reaches the kernel instead of returning EPERM.
        code, out = run("5f-fchmod-empty-deny", configured)
        fixture = [line for line in out.splitlines() if line.startswith("GINUX_FIXTURE: ")]
        check("fchmod on memfd and pipe works without write-deny", code == 0 and fixture == [
            "GINUX_FIXTURE: fchmod-empty-deny-memfd=0",
            "GINUX_FIXTURE: fchmod-empty-deny-pipe=0",
            "GINUX_FIXTURE: fchmod-empty-deny-memfd-setid=-1",
            "GINUX_FIXTURE: fchmod-empty-deny-null-fd=-1"], code, out)
        # ftruncate judges a descriptor and runs on it as one step: while a
        # thread keeps replacing descriptor 7 with the denied file's
        # descriptor and an allowed file's, truncating 7 refuses the denied
        # file and keeps its bytes, and both outcomes occur.
        (root / "allowed").write_bytes(b"m")
        denied_file.write_bytes(b"keep")
        with open(denied_file, "r+b", buffering=0) as stdin_file:
            code, out = run(";-resize-race", metadata_config, stdin=stdin_file,
                            configured_launch=True)
        fixture = [line for line in out.splitlines() if line.startswith("GINUX_FIXTURE: ")]
        check("ftruncate on a descriptor swapped by a thread keeps the denied file",
              code == 0 and fixture == ["GINUX_FIXTURE: resize-race-allowed-seen=1",
                                        "GINUX_FIXTURE: resize-race-denied-seen=1",
                                        "GINUX_FIXTURE: resize-race-other=0",
                                        "GINUX_FIXTURE: resize-race-denied-size=4"]
              and denied_file.read_bytes() == b"keep", code, out)
        shutil.rmtree(root / "deny")
        shutil.rmtree(root / "allowdir")
        for name in ("allowed", "via-link"):
            (root / name).unlink()
        denied = work / "denied-waitid.toml"
        denied.write_text(configured.read_text().replace('allow = ["*"]\ndeny = []',
                                                       'allow = ["*"]\ndeny = ["waitid"]'))
        code, out = run("zero-effects", denied)
        fixture = [line for line in out.splitlines() if line.startswith("GINUX_FIXTURE: ")]
        check("denied waitid preserves caller registers", code == 0 and fixture == [
            "GINUX_FIXTURE: denied-waitid=-1", "GINUX_FIXTURE: denied-selector-preserved=1"], code, out)

        # Console descriptor tracking follows the host descriptor table:
        # CLONE_FILES children and threads share it, other children own a
        # copy, and exec drops the close-on-exec descriptors, which an open
        # of /dev/console with O_CLOEXEC must make. With console writes
        # denied, a write on a number the exec freed is a plain write.
        denied_console = work / "denied-console-write.toml"
        denied_console.write_text(configured.read_text().replace(
            'deny = ["device.mmio.direct"', 'deny = ["device.console.write", "device.mmio.direct"'))
        if denied_console.read_text() == configured.read_text():
            raise RuntimeError("console write deny was not added to the configuration")
        with open(work / "console-output", "w+b") as console:
            code, out = run("L-console-tracking", denied_console, stdin=console, configured_launch=True)
            fixture = [line for line in out.splitlines() if line.startswith("GINUX_FIXTURE: ")]
            check("console tracking follows shared tables and exec", code == 0
                  and fixture == ["GINUX_FIXTURE: protected-close-console=1",
                                  "GINUX_FIXTURE: console-open-ok=1",
                                  "GINUX_FIXTURE: high-bits-dup-console=1",
                                  "GINUX_FIXTURE: shared-dup-console=1",
                                  "GINUX_FIXTURE: shared-reuse-same-number=1",
                                  "GINUX_FIXTURE: shared-reuse-console=0",
                                  "GINUX_FIXTURE: private-close-console=1",
                                  "GINUX_FIXTURE: thread-dup-console=1",
                                  "GINUX_FIXTURE: write-thread-open=-1",
                                  "GINUX_FIXTURE: overwritten-console=0",
                                  "GINUX_FIXTURE: closed-range-console=0",
                                  "GINUX_FIXTURE: console-cloexec=1",
                                  "GINUX_FIXTURE: open-arguments-kept=1",
                                  "GINUX_FIXTURE: cloexec-range-console=1",
                                  "GINUX_FIXTURE: exec-reused-console=0",
                                  "GINUX_FIXTURE: exec-write-reused=-9",
                                  "GINUX_FIXTURE: exec-dropped-console=0",
                                  "GINUX_FIXTURE: exec-kept-console=4"], code, out)

        # `pipe` (22) is the legacy `pipe2` without flags. Busybox's `sh` and
        # Acorn's desktop-app builds issue it, while catalog 2 only lists
        # `pipe2` (293); the supervisor must mediate it as the same task pipe
        # rather than denying it with ENOSYS and leaving the pair unwritten.
        # The fixture passes a stale non-flags rsi to prove it is not read.
        code, out = run("F1-pipe-legacy", systemd_config)
        fixture = [line for line in out.splitlines() if line.startswith("GINUX_FIXTURE: ")]
        check("legacy pipe(22) is mediated as a task pipe", code == 0
              and fixture == ["GINUX_FIXTURE: pipe=0",
                              "GINUX_FIXTURE: pipe-fds=1",
                              "GINUX_FIXTURE: pipe-flags=0",
                              "GINUX_FIXTURE: pipe-write=6",
                              "GINUX_FIXTURE: pipe-read=6",
                              "GINUX_FIXTURE: pipe-data=1",
                              "GINUX_FIXTURE: pipe-close=1"]
              and out.count("surface=task-pipe ") == 3
              and "syscall=22 action=deny" not in out, code, out)

        # Pipe descriptor tracking follows the host descriptor table too:
        # pipes a CLONE_FILES child closes, pipe ends a dup2 replaces and
        # close-on-exec pipes an exec drops leave it, a pipe end dup2 copies
        # onto itself stays, and a workload that makes many more pipes than
        # it holds open at once keeps running.
        # Each pipe2 and each close of a tracked pipe end is one task-pipe
        # record: 16 shared rounds of three, the replaced pair's pipe2 and
        # the close of its write end after the dup2 onto itself (the
        # replaced read end's close is not one), three close-on-exec pipe2
        # calls, and after the exec four pipe2 calls and eight closes.
        code, out = run("F-pipe-tracking", configured)
        fixture = [line for line in out.splitlines() if line.startswith("GINUX_FIXTURE: ")]
        check("pipe tracking follows shared tables, dup2 and exec", code == 0
              and fixture == ["GINUX_FIXTURE: shared-close-released=16",
                              "GINUX_FIXTURE: dup2-over-pipe=1",
                              "GINUX_FIXTURE: dup2-self-pipe=1",
                              "GINUX_FIXTURE: exec-pipes=8",
                              "GINUX_FIXTURE: exec-reused-close=0"]
              and out.count("surface=task-pipe ") == 16 * 3 + 2 + 3 + 4 + 8, code, out)

        # bash reopens the script it holds through /dev/fd/N after unlinking
        # it. The root has no /proc (the image's /dev/fd is a link into it),
        # so Ginux reopens the descriptor: a linked file by its path from its
        # start; an unlinked file, a pipe and the console as a copy sharing
        # the descriptor's offset and status flags; from a thread too; no
        # access the descriptor lacks, no number with a leading zero or one
        # that wraps onto another; O_APPEND where it changes nothing and
        # O_NONBLOCK where the descriptor has it. O_TRUNC truncates an
        # unlinked file inside the root but never a host file outside it
        # (stdin here, like a host log on a standard stream).
        (root / "dev").mkdir(exist_ok=True)
        (root / "dev/fd").unlink(missing_ok=True)
        (root / "dev/fd").symlink_to("/proc/self/fd")
        host_file = work / "host-stdin"
        host_file.write_bytes(b"keep\n")
        with host_file.open("r+b") as stream:
            code, out = run("Z-dev-fd-reopen", configured, stdin=stream)
        fixture = [line for line in out.splitlines() if line.startswith("GINUX_FIXTURE: ")]
        check("/dev/fd and /proc/self/fd reopen the caller's descriptor", code == 0
              and fixture == ["GINUX_FIXTURE: dev-fd-unlinked=1",
                              "GINUX_FIXTURE: dev-fd-shared-offset=15",
                              "GINUX_FIXTURE: proc-fd-at-shared-offset=0",
                              "GINUX_FIXTURE: proc-fd-unlinked=1",
                              "GINUX_FIXTURE: proc-fd-cloexec=1",
                              "GINUX_FIXTURE: thread-reopen=1",
                              "GINUX_FIXTURE: dev-fd-upgrade=-13",
                              "GINUX_FIXTURE: dev-fd-append-regular=-22",
                              "GINUX_FIXTURE: dev-fd-leading-zero=-2",
                              "GINUX_FIXTURE: dev-fd-linked=1",
                              "GINUX_FIXTURE: dev-fd-pipe=1",
                              "GINUX_FIXTURE: dev-fd-append-pipe=1",
                              "GINUX_FIXTURE: dev-fd-nonblock-blocking=-22",
                              "GINUX_FIXTURE: dev-fd-nonblock-same=1",
                              "GINUX_FIXTURE: stderr-append=1",
                              "GINUX_FIXTURE: dev-fd-console=1",
                              "GINUX_FIXTURE: host-trunc-open=1",
                              "GINUX_FIXTURE: dev-fd-trunc-inside=1",
                              "GINUX_FIXTURE: dev-fd-closed=-2",
                              "GINUX_FIXTURE: dev-fd-wrapped=-2"]
              and host_file.read_bytes() == b"keep\n"
              and not (root / "tmp/dev-fd-script").exists(), code, out)

        # A filesystem deny entry: a link is resolved before the `..` after
        # it, a path longer than 511 bytes in a writable directory works (also
        # through its descriptor: fchmod, fstatfs, readlink), and
        # unlink and rename act on a link to a denied file, not on the file.
        # linkat of /proc/self/fd/N is judged by the file N names (through
        # an O_PATH link with AT_SYMLINK_FOLLOW, by the file the link
        # reaches), so a denied file gets no new writable name, not even
        # through the systemd propagation link Ginux makes, which is made
        # beneath the root and follows no link. An AF_UNIX bind is a create,
        # also on a socketpair end, which Ginux does not track.
        # With AT_FDCWD,
        # an empty path and AT_EMPTY_PATH the working directory is judged.
        # Every ioctl but a known query on a read-only descriptor of a denied
        # file is refused by Ginux (EPERM and a policy line), whether or not
        # the filesystem supports it; queries and pipe ioctls pass.
        deny_config = work / "deny.toml"
        # The shared network backend lets the workload make AF_UNIX sockets.
        deny_config.write_text(configured.read_text().replace(
            'create = ["/"]\n[contract.kernel]',
            'create = ["/"]\ndeny = ["/denied"]\n[contract.kernel]').replace(
            '[network]\nbackend = "none"', '[network]\nbackend = "shared"'))
        if ('deny = ["/denied"]' not in deny_config.read_text()
                or 'backend = "shared"' not in deny_config.read_text()):
            raise RuntimeError("deny config not derived")
        (root / "denied/sub").mkdir(parents=True)
        (root / "denied").chmod(0o777)
        (root / "denied/sub").chmod(0o777)
        (root / "denied/file").write_bytes(b"protected")
        (root / "denied/file").chmod(0o666)
        os.chown(root / "denied/file", 65534, 65534)
        # Owned by the workload, so only the deny list refuses a change to
        # the directory itself.
        os.chown(root / "denied", 65534, 65534)
        # Ginux makes systemd's propagation links into /run/systemd/propagate.
        (root / "run/systemd/propagate").mkdir(parents=True, exist_ok=True)
        (root / "run/systemd/propagate").chmod(0o777)
        # Earlier scenarios may leave their own files in /denied; this one
        # must add nothing there.
        denied_names = sorted(p.name for p in (root / "denied").iterdir())
        code, out = run("2-deny-resolution", deny_config, configured_launch=True)
        fixture = [line for line in out.splitlines() if line.startswith("GINUX_FIXTURE: ")]
        # Inode flag ioctls reach the kernel for an allowed file: 0 where the
        # filesystem has FS_IOC_SETFLAGS, ENOTTY or EOPNOTSUPP where not.
        flags_allowed = next((line.split("=", 1)[1] for line in fixture
                              if line.startswith("GINUX_FIXTURE: setflags-allowed=")), None)

        def inode_flags(path):
            descriptor = os.open(path, os.O_RDONLY)
            try:
                flags = array.array("i", [0])
                fcntl.ioctl(descriptor, 0x80086601, flags, True)  # FS_IOC_GETFLAGS
                return flags[0]
            finally:
                os.close(descriptor)
        check("deny list resolves links before .., long paths and link names", code == 0
              and fixture == ["GINUX_FIXTURE: long-path=1",
                              "GINUX_FIXTURE: long-fd-fchmod=0",
                              "GINUX_FIXTURE: long-fd-fstatfs=0",
                              "GINUX_FIXTURE: long-fd-readlink=1",
                              "GINUX_FIXTURE: link-dir=0",
                              "GINUX_FIXTURE: dotdot-bypass=-1",
                              "GINUX_FIXTURE: denied-create=-1",
                              "GINUX_FIXTURE: unlink-link-to-denied=0",
                              "GINUX_FIXTURE: rename-link-to-denied=0",
                              "GINUX_FIXTURE: denied-unlink=-1",
                              "GINUX_FIXTURE: reopen-write-denied=-1",
                              "GINUX_FIXTURE: proc-reopen-write-denied=-1",
                              "GINUX_FIXTURE: utimensat-denied=-1",
                              "GINUX_FIXTURE: futimens-denied=-1",
                              "GINUX_FIXTURE: setxattr-denied=-1",
                              "GINUX_FIXTURE: fsetxattr-denied=-1",
                              "GINUX_FIXTURE: removexattr-denied=-1",
                              "GINUX_FIXTURE: empty-path-chmod-denied=-1",
                              "GINUX_FIXTURE: proc-fd-link-denied=-1",
                              "GINUX_FIXTURE: proc-fd-link-alias-write=-2",
                              "GINUX_FIXTURE: proc-fd-link-follow-denied=-1",
                              "GINUX_FIXTURE: proc-fd-link-propagate-denied=-1",
                              f"GINUX_FIXTURE: setflags-allowed={flags_allowed}",
                              "GINUX_FIXTURE: setflags-denied=-1",
                              "GINUX_FIXTURE: fssetxattr-denied=-1",
                              "GINUX_FIXTURE: enable-verity-denied=-1",
                              "GINUX_FIXTURE: setversion-denied=-1",
                              "GINUX_FIXTURE: getflags-denied-passes=1",
                              "GINUX_FIXTURE: pipe-ioctl-passes=-25",
                              "GINUX_FIXTURE: closed-fd-ioctl=-1",
                              "GINUX_FIXTURE: fchmod-stdin-denied=-1",
                              "GINUX_FIXTURE: empty-path-chmod-allowed=0",
                              "GINUX_FIXTURE: empty-path-utimens-allowed=0",
                              "GINUX_FIXTURE: cwd-utimens-denied=-1",
                              "GINUX_FIXTURE: cwd-utimens-allowed=0",
                              "GINUX_FIXTURE: proc-fd-link-allowed=0",
                              "GINUX_FIXTURE: propagate-link-allowed=0",
                              "GINUX_FIXTURE: linkat-o-tmpfile-allowed=0",
                              "GINUX_FIXTURE: unix-bind-denied=-1",
                              "GINUX_FIXTURE: unix-bind-relative-denied=-1",
                              "GINUX_FIXTURE: unix-bind-allowed=0",
                              "GINUX_FIXTURE: unix-bind-abstract=-1",
                              "GINUX_FIXTURE: unix-pair-bind-denied=-1",
                              "GINUX_FIXTURE: unix-pair-bind-allowed=0",
                              "GINUX_FIXTURE: unix-pair-bind-abstract=-1"]
              and "GINUX_POLICY_PATH: requested=/tmp/deny-dir-link/../escape" in out
              and sorted(p.name for p in (root / "denied").iterdir()) == denied_names
              and {"file", "sub"} <= set(denied_names)
              and (root / "denied/file").read_bytes() == b"protected"
              and not (root / "tmp/into-denied").is_symlink()
              and (root / "tmp/renamed-link").is_symlink()
              and (root / "denied/file").stat().st_mode & 0o7777 == 0o666
              and (root / "tmp" / ("a" * 200) / ("b" * 200) / ("c" * 200) / "file")
              .stat().st_mode & 0o7777 == 0o600
              and int((root / "denied").stat().st_mtime) != 1
              and int((root / "tmp/cwd-allowed").stat().st_mtime) == 1
              and flags_allowed in ("0", "-25", "-95")
              and all(f"GINUX_POLICY_PATH: requested=fd:{number} resolved=/denied/file" in out
                      for number in (77, 78, 79, 80))
              and (flags_allowed != "0"
                   or (inode_flags(root / "denied/file") & 0x40 == 0
                       and inode_flags(root / "tmp/flags-allowed") & 0x40 != 0))
              and not os.path.lexists(root / "tmp/denied-alias")
              and not os.path.lexists(root / "tmp/denied-alias-follow")
              and not os.path.lexists(root / "run/systemd/propagate/denied-alias")
              and (root / "tmp/allowed-alias").stat().st_ino
              == (root / "tmp/allowed").stat().st_ino
              and (root / "run/systemd/propagate/allowed-link").stat().st_ino
              == (root / "tmp/allowed").stat().st_ino
              and (root / "tmp/o-tmpfile-link").is_file()
              and stat.S_ISSOCK((root / "tmp/allowed.sock").lstat().st_mode)
              and stat.S_ISSOCK((root / "tmp/pair.sock").lstat().st_mode), code, out)

        # git: pack-objects, a fork child with a pipe dup2'd onto 1 and 2,
        # closes stdout itself; fstat(1) then fails with EBADF, so git does
        # not close it again. fstat of a standard stream that is not the
        # console is the kernel's (a FIFO here), through fstat and through
        # newfstatat(fd, "", AT_EMPTY_PATH), for a glibc-style clone,
        # fork(2) and a grandchild that inherits the duplicates.
        # readlink of /proc/self/fd/N is /dev/console only for the console
        # (stdin), not for the piped stdout (pipe:[...], through the
        # thread-self and task forms too), a closed descriptor or another
        # process's descriptor is ENOENT, fchmodat2 with AT_EMPTY_PATH of the
        # console is answered as the console, and fchmod of a regular file
        # duplicated onto stdout changes that file. An exec of
        # /proc/self/fd/N runs the systemd executor, here a fixture copy. A
        # link of a pipe through /proc/self/fd/N is EXDEV, and without a deny
        # list fchmod of a pipe reaches the kernel.
        (root / "usr/lib/systemd").mkdir(parents=True, exist_ok=True)
        shutil.copyfile(root / "usr/bin/bash", root / "usr/lib/systemd/systemd-executor")
        (root / "usr/lib/systemd/systemd-executor").chmod(0o755)
        # stdin is a host file outside the root, on the root's filesystem.
        (root / "run/systemd/propagate").mkdir(parents=True, exist_ok=True)
        (root / "run/systemd/propagate").chmod(0o777)
        host_stdin = work / "host-stdin-propagate"
        host_stdin.write_bytes(b"host\n")
        # Owned by the workload's identity, so the kernel alone would link it.
        os.chown(host_stdin, 65534, 65534)
        with host_stdin.open("rb") as stdin_file:
            code, out = run("1-git-stdout", configured, stdin=stdin_file)
        fixture = [line for line in out.splitlines() if line.startswith("GINUX_FIXTURE: ")]
        check("fork children see their duplicated standard streams", code == 0
              and fixture == ["GINUX_FIXTURE: glibc-fork-child=255",
                              "GINUX_FIXTURE: grandchild=255",
                              "GINUX_FIXTURE: fork-child=255",
                              "GINUX_FIXTURE: readlink-console-stdin=1",
                              "GINUX_FIXTURE: readlink-pipe-console=0",
                              "GINUX_FIXTURE: readlink-pipe-name=1",
                              "GINUX_FIXTURE: readlink-thread-self-pipe=1",
                              "GINUX_FIXTURE: readlink-task-console=1",
                              "GINUX_FIXTURE: readlink-closed=-2",
                              "GINUX_FIXTURE: readlink-other-process=-2",
                              "GINUX_FIXTURE: fchmodat2-console=0",
                              "GINUX_FIXTURE: fchmod-stdout-file=0",
                              "GINUX_FIXTURE: executor-exec=42",
                              "GINUX_FIXTURE: proc-fd-link-pipe=-18",
                              "GINUX_FIXTURE: fchmod-pipe=0",
                              "GINUX_FIXTURE: propagate-link-host-file=-18"]
              and (root / "tmp/fchmod-stdout").stat().st_mode & 0o7777 == 0o600
              and not os.path.lexists(root / "run/systemd/propagate/host-stdin"), code, out)

        # A sibling thread dup2s a read-only file onto the number an O_TRUNC
        # reopen returns, in a loop: only the checked open file is truncated.
        code, out = run("0-reopen-truncate-race", configured, timeout=120)
        fixture = [line for line in out.splitlines() if line.startswith("GINUX_FIXTURE: ")]
        check("O_TRUNC reopen truncates only the checked open file", code == 0
              and fixture == ["GINUX_FIXTURE: race-opened=1", "GINUX_FIXTURE: race-ro-intact=1"]
              and (root / "tmp/race-ro").read_bytes() == b"precious\n", code, out)

        # Force a shared-table mutation to remain in the host kernel while a
        # sibling reaches another descriptor operation. The host process owns
        # the conflicting byte-range lock; without the supervisor barrier the
        # sibling dup completes before that lock is released.
        barrier_output = work / "descriptor-barrier-output"
        with barrier_output.open("w+b") as output:
            fcntl.lockf(output, fcntl.LOCK_EX, 1)
            (root / "scenario").write_text("M-descriptor-barrier")
            proc = subprocess.Popen(
                [str(work / "ginux"), "native", str(denied_console), str(root), "configured"],
                stdin=subprocess.DEVNULL, stdout=output, stderr=subprocess.PIPE)
            try:
                deadline = time.monotonic() + 30
                while time.monotonic() < deadline:
                    output.flush()
                    if b"GINUX_FIXTURE: barrier-start=1\n" in os.pread(output.fileno(), 4096, 0):
                        break
                    time.sleep(0.05)
                else:
                    raise RuntimeError("descriptor barrier fixture did not start")
                time.sleep(2)
                fcntl.lockf(output, fcntl.LOCK_UN, 1)
                _, error = proc.communicate(timeout=30)
            finally:
                if proc.poll() is None:
                    proc.kill()
                    proc.wait()
                fcntl.lockf(output, fcntl.LOCK_UN, 1)
            output.flush()
            output.seek(0)
            out = output.read().decode(errors="replace") + (error or b"").decode(errors="replace")
        fixture = [line for line in out.splitlines() if line.startswith("GINUX_FIXTURE: ")]
        check("shared descriptor mutations are serialized", proc.returncode == 0 and fixture == [
            "GINUX_FIXTURE: barrier-threads=1",
            "GINUX_FIXTURE: barrier-start=1",
            "GINUX_FIXTURE: sibling-deferred=1",
            "GINUX_FIXTURE: mutation-result=0",
            "GINUX_FIXTURE: sibling-console=1"], proc.returncode, out)

        # With a write-deny list, paths over 511 bytes are judged like short
        # ones: allowed long creates succeed, whole or relative to a long
        # cwd, and a denied one is refused by the policy and leaves no file.
        long_deny = work / "long-path-deny.toml"
        long_deny.write_text(configured.read_text().replace(
            'create = ["/"]\n', 'create = ["/"]\ndeny = ["/tmp/long-denied"]\n', 1))
        if long_deny.read_text() == configured.read_text():
            raise RuntimeError("write deny was not added to the configuration")
        long_dirs = {}
        for base in ("long-allowed", "long-denied"):
            directory = root / "tmp" / base
            for level in range(7):
                if level:
                    directory = directory / ("n" * 100)
                directory.mkdir()
                os.chown(directory, 65534, 65534)
            long_dirs[base] = directory
        code, out = run("8-long-deny-paths", long_deny, configured_launch=True)
        fixture = [line for line in out.splitlines() if line.startswith("GINUX_FIXTURE: ")]
        check("write deny judges paths over 511 bytes", code == 0 and fixture == [
            "GINUX_FIXTURE: long-mkdir=0",
            "GINUX_FIXTURE: long-allowed-write=1",
            "GINUX_FIXTURE: long-denied-write=-1",
            "GINUX_FIXTURE: long-relative-write=1"]
              and "GINUX_POLICY_PATH: requested=/tmp/long-denied/nnn" in out
              and (long_dirs["long-allowed"] / "made/file").is_file()
              and (long_dirs["long-allowed"] / "made/relative").is_file()
              and not (long_dirs["long-denied"] / "file").exists(), code, out)
        # Every descriptor the supervisor tracks as the console, and the
        # vectored and positional writes on it, belong to device.console.write.
        denied_console = work / "denied-console-write.toml"
        denied_console.write_text(configured.read_text().replace(
            'deny = ["device.mmio.direct"', 'deny = ["device.console.write", "device.mmio.direct"'))
        with open(work / "console-output", "w+b") as console:
            code, out = run("K-console-descriptors", denied_console, stdin=console, configured_launch=True)
            fixture = [line for line in out.splitlines() if line.startswith("GINUX_FIXTURE: ")]
            check("denied console write covers duplicates and vectored writes", code == 0
                  and fixture == ["GINUX_FIXTURE: stdin-console=1",
                                  "GINUX_FIXTURE: stdout-console=0",
                                  "GINUX_FIXTURE: stderr-console=0",
                                  "GINUX_FIXTURE: console-open-ok=1",
                                  "GINUX_FIXTURE: stderr-after-dup-console=1",
                                  "GINUX_FIXTURE: write-stderr-console=-1",
                                  "GINUX_FIXTURE: write-duplicate=-1",
                                  "GINUX_FIXTURE: writev-console=-1",
                                  "GINUX_FIXTURE: pwrite-duplicate=-1",
                                  "GINUX_FIXTURE: reused-same-number=1",
                                  "GINUX_FIXTURE: write-reused=-9"]
                  and (work / "console-output").read_bytes() == b"", code, out)
        with open(work / "console-output", "w+b") as console:
            code, out = run("K-console-descriptors", configured, stdin=console)
            fixture = [line for line in out.splitlines() if line.startswith("GINUX_FIXTURE: ")]
            check("allowed console write still reaches the console", code == 0
                  and fixture[:8] == ["GINUX_FIXTURE: stdin-console=1",
                                      "GINUX_FIXTURE: stdout-console=0",
                                      "GINUX_FIXTURE: stderr-console=0",
                                      "GINUX_FIXTURE: console-open-ok=1",
                                      "GINUX_FIXTURE: stderr-after-dup-console=1",
                                      "GINUX_FIXTURE: write-stderr-console=2",
                                      "GINUX_FIXTURE: write-duplicate=2",
                                      "GINUX_FIXTURE: writev-console=2"]
                  and (work / "console-output").read_bytes().startswith(b"K\nK\nK\n"), code, out)

        # fstat of a standard stream, and readlink of /proc/self/fd/0-2, are
        # the virtual console's only for a descriptor tracked as the console
        # (the console stdin). stdout is a pipe here, and in a child a pipe dup2'd over stdin is a FIFO and
        # a closed stdout is EBADF, all from the kernel.
        with open(work / "console-output", "w+b") as console:
            code, out = run("7-fstat-std-streams", configured, stdin=console)
            fixture = [line for line in out.splitlines() if line.startswith("GINUX_FIXTURE: ")]
            check("standard streams are virtual only for the console", code == 0
                  and fixture == ["GINUX_FIXTURE: console-stdin-virtual=1",
                                  "GINUX_FIXTURE: stdout-pipe-fifo=1",
                                  "GINUX_FIXTURE: readlink-console=1",
                                  "GINUX_FIXTURE: readlink-pipe-not-console=1",
                                  "GINUX_FIXTURE: child-std-streams=7"], code, out)

        # The workload runs as host uid and gid 65534. Through fstat,
        # newfstatat of the descriptor with AT_EMPTY_PATH, stat, lstat (as
        # glibc's newfstatat with AT_SYMLINK_NOFOLLOW), newfstatat and statx
        # (git compares lstat's owner with geteuid) a file of that host
        # identity reads as the virtual identity, [access] uid = 1000 and
        # gid = 1000 or root without it; any other owner reads as 65534, uid
        # and gid separately, so root's /scenario and a file of another user
        # never read as the workload's own. A statx with a NULL buffer does
        # not disturb the next fstat.
        identity_config = work / "identity.toml"
        identity_config.write_text(configured.read_text() + "\n[access]\nuid = 1000\ngid = 1000\n")
        (root / "other-owned").write_text("other\n")
        os.chown(root / "other-owned", 4242, 4243)
        (root / "mixed-uid").write_text("mixed\n")
        os.chown(root / "mixed-uid", 65534, 4243)
        (root / "mixed-gid").write_text("mixed\n")
        os.chown(root / "mixed-gid", 4242, 65534)
        methods = ("fstat", "fstatat-empty", "stat", "lstat", "fstatat", "statx")
        for name, instance, virtual_uid, virtual_gid in (
                ("[access] 1000:1000", identity_config, 1000, 1000),
                ("root without [access]", configured, 0, 0)):
            code, out = run("@", instance, configured_launch=True)
            fixture = [line for line in out.splitlines() if line.startswith("GINUX_FIXTURE: ")]
            owners = (("own", virtual_uid, virtual_gid), ("root", 65534, 65534),
                      ("other", 65534, 65534), ("mixed-uid", virtual_uid, 65534),
                      ("mixed-gid", 65534, virtual_gid))
            check(f"stat-family owners follow the virtual identity ({name})", code == 0
                  and fixture == [f"GINUX_FIXTURE: process-geteuid={virtual_uid}:{virtual_gid}"]
                  + [f"GINUX_FIXTURE: {file}-{method}={uid}:{gid}"
                     for file, uid, gid in owners for method in methods]
                  + ["GINUX_FIXTURE: statx-null-buffer=-14",
                     f"GINUX_FIXTURE: own-fstat-after-null-statx={virtual_uid}:{virtual_gid}",
                     "GINUX_FIXTURE: own-mode-after-null-statx=32768"]
                  and (root / "tmp/owner-probe").stat().st_uid == 65534, code, out)
        for name in ("other-owned", "mixed-uid", "mixed-gid"):
            os.unlink(root / name)

        # The protected null (240) and console (241) descriptors survive every
        # call that would close, replace or mark them close-on-exec, with
        # descriptor arguments read as 32 bits; a duplicate onto them fails
        # with EPERM, or EBADF from a closed source. Each step runs in its
        # own child, which then writes through both and checks their flags.
        # A range from them still reaches the workload's descriptors above
        # them and unshares. A range from below that goes past them runs in
        # two parts and closes or marks the workload's descriptors from 239
        # to 242 and up to its last descriptor, not 301; a closed console
        # copy at 250 leaves the console view; the caller keeps its argument
        # registers.
        with open(work / "protected-console", "w+b") as console:
            code, out = run("P-protected-descriptors", configured, stdin=console)
            fixture = [line for line in out.splitlines() if line.startswith("GINUX_FIXTURE: ")]
            steps = [("close-high-console", 0), ("close-high-null", 0), ("dup2-console", -1),
                     ("dup2-high-console", -1), ("dup2-console-self", 241), ("dup3-null", -1),
                     ("dup3-high-console", -1), ("dup2-closed-console", -9),
                     ("dup3-closed-null", -9), ("setfd-console", 0), ("setfd-high-null", 0),
                     ("fioclex-console", 0), ("fioclex-high-null", 0), ("fionclex-console", 0),
                     ("console-range", 0), ("inverted-high-range", -22)]
            # F_GETFD of the workload's descriptors 239, 242, 250, 300 and 301
            # after each range (-9 closed, 1 close-on-exec, 0 untouched), and
            # whether 250, a console copy, is still tracked as the console.
            ranges = [("cloexec-range", (1, 1, 1, 1, 1, 1)),
                      ("high-range", (-9, -9, -9, -9, -9, 0)),
                      ("null-range", (0, -9, -9, -9, 0, 0)),
                      ("null-cloexec-range", (0, 1, 1, 1, 0, 1)),
                      ("unshare-range", (-9, -9, -9, -9, 0, 0)),
                      ("span-range", (-9, -9, -9, -9, 0, 0)),
                      ("span-cloexec-range", (1, 1, 1, 1, 0, 1)),
                      ("span-unshare-range", (-9, -9, -9, -9, 0, 0))]
            probes = ("fd-239", "fd-242", "fd-250", "fd-300", "fd-301", "console-250")
            expected = [line for name, result in steps for line in (
                f"GINUX_FIXTURE: {name}={result}", f"GINUX_FIXTURE: {name}-intact=1")]
            expected += ["GINUX_FIXTURE: fd-239=239", "GINUX_FIXTURE: fd-242=242",
                         "GINUX_FIXTURE: fd-250=250", "GINUX_FIXTURE: console-250=1",
                         "GINUX_FIXTURE: fd-300=300", "GINUX_FIXTURE: fd-301=301"]
            expected += [line for name, values in ranges for line in (
                f"GINUX_FIXTURE: {name}=0",
                *(f"GINUX_FIXTURE: {name}-{probe}={value}" for probe, value in zip(probes, values)),
                f"GINUX_FIXTURE: {name}-intact=1")]
            expected += ["GINUX_FIXTURE: span-unshare-files=1",
                         "GINUX_FIXTURE: unshare-console-range=1",
                         "GINUX_FIXTURE: cut-range-arguments-kept=1",
                         "GINUX_FIXTURE: protected-range-arguments-kept=1",
                         "GINUX_FIXTURE: span-range-arguments-kept=1"]
            check("protected descriptors survive close, dup, close-on-exec and close_range",
                  code == 0 and fixture == expected
                  and (work / "protected-console").read_bytes()
                  == b"P\n" * (len(steps) + len(ranges)), code, out)

        # Upstream owns cgroups in memory. Retain the public API and
        # containment regressions without requiring obsolete host files.
        cgroup_outside = work / "cgroup-outside"
        cgroup_outside.mkdir()
        sentinel = cgroup_outside / "sentinel"
        sentinel.write_bytes(b"preserve")
        (root / "sys/fs/cgroup").mkdir(parents=True, exist_ok=True)
        (root / "sys/fs/cgroup/escape").symlink_to(cgroup_outside)
        # A thread is a task of its process: getpid names the process from
        # every thread, the process's own pid still names the caller, and
        # setpgid and setsid act for the whole process.
        code, out = run("&-thread-identity", configured)
        fixture = [line for line in out.splitlines() if line.startswith("GINUX_FIXTURE: ")]
        check("a thread acts for its process", code == 0 and fixture == [
            "GINUX_FIXTURE: thread-getpid-equals-main=1",
            "GINUX_FIXTURE: thread-gettid-differs=1", "GINUX_FIXTURE: thread-getpriority=20",
            "GINUX_FIXTURE: thread-prlimit=0", "GINUX_FIXTURE: thread-readlink-fd=1",
            "GINUX_FIXTURE: thread-status-names-process=1",
            "GINUX_FIXTURE: thread-status-by-tid=1", "GINUX_FIXTURE: main-status-pid=1",
            "GINUX_FIXTURE: thread-setpgid-child=0",
            "GINUX_FIXTURE: thread-setpgid-child-group=1", "GINUX_FIXTURE: thread-setsid=1",
            "GINUX_FIXTURE: thread-session=1", "GINUX_FIXTURE: main-session=1",
            "GINUX_FIXTURE: setsid-child-exit=1", "GINUX_FIXTURE: setpgid-exited-child=0"]
              and "GINUX_NATIVE_CHECK: PASS" in out, code, out)

        code, out = run("layout-cgroup", configured)
        fixture = [line for line in out.splitlines() if line.startswith("GINUX_FIXTURE: ")]
        check("virtual cgroup mkdir and containment", code == 0 and fixture == [
            "GINUX_FIXTURE: mkdir=0", "GINUX_FIXTURE: procs-open-ok=1",
            "GINUX_FIXTURE: procs-write=2", "GINUX_FIXTURE: mkdir-again=-17",
            "GINUX_FIXTURE: mkdirat=0", "GINUX_FIXTURE: mkdirat-relative=0",
            "GINUX_FIXTURE: events-open-ok=1", "GINUX_FIXTURE: kill-open-ok=1",
            "GINUX_FIXTURE: mkdir-via-symlink=-2"]
            and sentinel.read_bytes() == b"preserve"
            and sorted(p.name for p in cgroup_outside.iterdir()) == ["sentinel"]
            and sorted(p.name for p in (root / "sys/fs/cgroup").iterdir()) == ["escape"], code, out)

        # A program that hides its memory: it cleared its dumpable flag, or
        # runs a file it may not read (mode 0111). The kernel refuses the
        # supervisor's normal copies for it alone. Its threads, children,
        # sockets, messages and waits work, its AF_UNIX addresses and the
        # descriptors in its messages are still judged, and nothing of it under
        # /proc that the kernel hides is answered as if it did not exist. An
        # ordinary program beside it keeps the normal copies: its read-only tid
        # cell keeps its value.
        shutil.copyfile(root / "sbin/init", root / "usr/bin/unreadable")
        (root / "usr/bin/unreadable").chmod(0o111)
        hidden_calls = [
            ("fork", 1), ("clone-thread", 15), ("clone3-thread", 15), ("waitid", 0),
            ("waitid-pid", 1), ("robust-thread", 1), ("robust-child", 1), ("robust-killed", 1),
            ("sigtimedwait", 10), ("signal-left", -11), ("timer", 1), ("open", 1), ("fstat", 0),
            ("exe-link", -13), ("fd-link", -13), ("fd-reopen", -13), ("proc-stat", 1), ("pipe", 0), ("unix-bind", 0),
            ("unix-bind-denied", -1), ("unix-listen", 0), ("unix-connect", 0), ("unix-byte", 1),
            ("peercred", 0), ("peercred-pid", 1), ("sendmsg", 1), ("recvmsg", 1),
            ("recvmsg-pid", 1), ("scm-rights", -1), ("recvmsg-empty", -11)]
        first = ["GINUX_FIXTURE: ordinary-fork=1"]
        ordinary = ["GINUX_FIXTURE: ordinary-read-only-cell=77777",
                    "GINUX_FIXTURE: ordinary-clone3-thread=15"]

        def hidden_lines(*results):
            return [f"GINUX_FIXTURE: hidden-{name}={value}" for name, value in results]

        (root / "denied").mkdir(exist_ok=True)
        # Catalog 1002 has the timer calls.
        hidden_config = work / "hidden.toml"
        hidden_config.write_text(
            deny_config.read_text().replace("catalog = 2", "catalog = 1002"))
        if "catalog = 1002" not in hidden_config.read_text():
            raise RuntimeError("hidden program config not derived")
        for scenario, name, before, after in (
                ("#d", "a program that cleared its dumpable flag",
                 first + hidden_lines(("prctl", 0), ("dumpable", 0)),
                 hidden_lines(("still-dumpable", 0), ("exec-dumpable", 1), ("exec-tid", 1),
                              ("exec-fork", 1))),
                ("#x", "a program file that may be run but not read",
                 ["GINUX_FIXTURE: unreadable-hidden=1"], [])):
            for path in ("tmp/hidden.sock", "tmp/unreadable.sock"):
                (root / path).unlink(missing_ok=True)
            code, out = run(scenario, hidden_config, configured_launch=True)
            fixture_lines = [line for line in out.splitlines()
                             if line.startswith("GINUX_FIXTURE: ")]
            check(f"{name} is supervised like any other", code == 0
                  and fixture_lines == before + hidden_lines(*hidden_calls) + after
                  + hidden_lines(("end", 0)) + ordinary
                  and not (root / "denied/hidden").exists()
                  # Recorded only when the very first copy was refused.
                  and out.count("tracee-write=ptrace-fallback process_vm_writev=-1\n")
                  == (scenario == "#x")
                  and "GINUX_NATIVE_CHECK: PASS" in out, code, out)

        # A program that ends while one of its tasks is inside a call the
        # supervisor runs in several steps does not end the instance, and
        # what it leaves in a shared address space disturbs nobody.
        for case, call in (("o", "open"), ("m", "sendmsg"), ("t", "clone-thread"),
                           ("3", "clone3-thread"), ("f", "fork"), ("c", "clone3"),
                           ("v", "vfork")):
            code, out = run(f",{case}", hidden_config, configured_launch=True)
            fixture_lines = [line for line in out.splitlines()
                             if line.startswith("GINUX_FIXTURE: ")]
            check(f"a program killed during {call} ends alone", code == 0
                  and fixture_lines == [
                      *(f"GINUX_FIXTURE: {what}-{call}=40"
                        for what in ("killed-in", "killed-in-shared", "right-after")),
                      "GINUX_FIXTURE: fork-after=1"]
                  and "GINUX_NATIVE_CHECK: PASS" in out, code, out)
        code, out = run(",x", hidden_config, configured_launch=True)
        fixture_lines = [line for line in out.splitlines() if line.startswith("GINUX_FIXTURE: ")]
        check("an exec ends threads that are creating processes", code == 0
              and fixture_lines == ["GINUX_FIXTURE: exec-among-forks=60",
                                    "GINUX_FIXTURE: fork-after=1"], code, out)

        # The source address of an instance is set through a duplicate of the
        # program's socket, which the kernel refuses as well: the send fails
        # and nothing leaves without the address.
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as receiver:
            receiver.bind(("127.0.0.1", 18081))
            receiver.settimeout(0.1)
            code, out = run("#s", alias_config, configured_launch=True)
            try:
                packet = receiver.recv(1)
            except TimeoutError:
                packet = b""
        fixture_lines = [line for line in out.splitlines() if line.startswith("GINUX_FIXTURE: ")]
        check("a hidden program's socket sends nothing without the source address", code == 0
              and packet == b"" and fixture_lines == first + hidden_lines(
                  ("prctl", 0), ("dumpable", 0), ("source-send", -1), ("source-connect", -1),
                  ("end", 0)) + ordinary
              and "action=source-bind address=127.0.0.1 result=-1\n" in out, code, out)

        # A worker thread's socket gets the source address too, in the thread's
        # own descriptor table: with a table of its own, the creator's socket of
        # the same number stays unbound. 16777343 is 127.0.0.1.
        code, out = run("#t", alias_config, configured_launch=True)
        fixture_lines = [line for line in out.splitlines() if line.startswith("GINUX_FIXTURE: ")]
        check("a worker thread's own socket gets the source address", code == 0
              and fixture_lines == [f"GINUX_FIXTURE: {line}" for line in (
                  "private-thread=15", "private-thread-connect=0",
                  "private-thread-address=16777343", "creator-address=0", "shared-thread=15",
                  "shared-thread-connect=0", "shared-thread-address=16777343",
                  "creator-address=16777343")], code, out)

        # Started without CAP_SYS_PTRACE, the supervisor cannot reach a hidden
        # program's memory at all. Each call that needs it fails for that
        # program, a tid store is audited, no address and no descriptor passes
        # unjudged, its dead owners' robust locks stay taken, and the instance
        # goes on. Only the selective mode starts this way: the paranoid one
        # duplicates a descriptor of the first process, which needs the
        # capability.
        unprivileged = work / "unprivileged.toml"
        unprivileged.write_text(hidden_config.read_text().replace(
            'control = "paranoid"', 'control = "selective"'))
        (root / "scenario").write_text("#r")

        def run_unprivileged():
            proc = subprocess.run(
                ["setpriv", "--bounding-set", "-sys_ptrace", "--inh-caps", "-sys_ptrace",
                 str(work / "ginux"), "native", str(unprivileged), str(root), "configured"],
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=30)
            return proc.returncode, (proc.stdout + proc.stderr).decode(errors="replace")

        code, out = run_unprivileged()
        fixture_lines = [line for line in out.splitlines() if line.startswith("GINUX_FIXTURE: ")]
        refused = {"fork": 0, "clone-thread": 13, "waitid-pid": 0, "robust-thread": 0,
                   "robust-child": 0, "robust-killed": 0, "signal-left": 10, "pipe": 0,
                   "unix-listen": -22}
        check("a hidden program out of reach gets errors and the instance lives", code == 0
              and fixture_lines == first + hidden_lines(
                  ("prctl", 0), ("dumpable", 0),
                  *((call, refused.get(call, -14)) for call, _ in hidden_calls
                    if call not in ("unix-byte", "peercred", "peercred-pid", "sendmsg",
                                    "recvmsg", "recvmsg-pid")),
                  ("still-dumpable", 0), ("end", 0)) + ordinary
              and out.count("GINUX_NATIVE_PROCESS_AUDIT: tid store fault") == 4
              and "GINUX_NATIVE_CHECK: PASS" in out, code, out)

        # One program never ends the instance by taking the result of its own
        # call away: the result lies at the end of a mapping, or a thread
        # unmaps it, hides it or ends the program at that moment. The call
        # answers what Linux would, or EFAULT when Ginux cannot translate the
        # result. Every case ends with an ordinary fork.
        alive = "GINUX_FIXTURE: fork-after=1"
        for case, name, config in (
                ("p", "pipe2", deny_config), ("w", "wait4", deny_config),
                ("i", "waitid", deny_config), ("g", "getsockname", alias_config),
                ("c", "SO_PEERCRED", deny_config), ("s", "fstat", deny_config)):
            code, out = run(f"#m{case}", config, configured_launch=True)
            fixture_lines = [line for line in out.splitlines()
                             if line.startswith("GINUX_FIXTURE: ")]
            check(f"a result of {name} taken away ends nothing", code == 0 and fixture_lines == [
                "GINUX_FIXTURE: page-end-result=1", "GINUX_FIXTURE: right-rounds=200", alive],
                code, out)
        for case, name, expected in (
                ("r", "a message taken away ends at most its reader",
                 ["page-end-result=1", "receiver-end=1"]),
                ("f", "children reaped by a failed wait4 free their slots",
                 ["reaped-unseen=140"]),
                ("k", "a program ended during its calls ends nothing else",
                 ["ended-during-call=1000"])):
            code, out = run(f"#m{case}", deny_config, configured_launch=True)
            fixture_lines = [line for line in out.splitlines()
                             if line.startswith("GINUX_FIXTURE: ")]
            check(name, code == 0 and fixture_lines == [
                f"GINUX_FIXTURE: {line}" for line in expected] + [alive], code, out)

        # A descriptor from outside is closed again in these cases, also when
        # the program hid its memory meanwhile. Where the kernel installed it
        # and then could not store the message header, or where the message
        # went out of reach, the program ends, and only that one.
        late_path = root / "tmp/late-rights.sock"
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as late_server:
            late_server.bind(str(late_path))
            late_path.chmod(0o777)
            late_server.listen(4)
            late_server.settimeout(10)

            def send_late():
                try:
                    connection, _ = late_server.accept()
                    with connection:
                        connection.settimeout(10)
                        while request := connection.recv(1):
                            if request == b"l":
                                time.sleep(0.3)
                            if request == b"p":
                                connection.send(b"p")
                            else:
                                socket.send_fds(connection, [b"r"], [0])
                except OSError:
                    pass  # The receiver was ended.

            ended = ["receiver-end=9"]
            for case, name, unprivileged_run, expected in (
                    ("h", "hidden meanwhile is closed", False,
                     ["hidden-wait=1792", "wait-end=0", "passed-descriptor=-1",
                      "descriptor-there=0", "receiver-end=0"]),
                    ("h", "hidden for good ends the receiver", True,
                     ["hidden-wait=1792", "wait-end=0"] + ended),
                    ("o", "with a read-only header ends the receiver", False,
                     ["no-header=-14", "read-only-header=-14"] + ended),
                    ("u", "with an unmapped header ends the receiver", False, ended)):
                sender = threading.Thread(target=send_late)
                sender.start()
                try:
                    if unprivileged_run:
                        (root / "scenario").write_text(f"#m{case}")
                        code, out = run_unprivileged()
                    else:
                        code, out = run(f"#m{case}", deny_config, configured_launch=True)
                finally:
                    sender.join(timeout=12)
                fixture_lines = [line for line in out.splitlines()
                                 if line.startswith("GINUX_FIXTURE: ")]
                check(f"a received descriptor {name}", code == 0 and not sender.is_alive()
                      and fixture_lines == [f"GINUX_FIXTURE: {line}" for line in expected]
                      + [alive]
                      and out.count("action=kill reason=received-descriptors-out-of-reach")
                      == (expected[-1:] == ended), code, out)

        # Calls that are replayed from a copy answer EFAULT when the program
        # is out of reach before the copy is in place.
        (root / "scenario").write_text("#mt")
        code, out = run_unprivileged()
        fixture_lines = [line for line in out.splitlines() if line.startswith("GINUX_FIXTURE: ")]
        check("a program that hides during a replayed call ends nothing", code == 0
              and fixture_lines == ["GINUX_FIXTURE: replays-end=0", alive], code, out)
    print("test-native-supervision: PASS")


if __name__ == "__main__":
    main()
