#![no_std]
#![no_main]

use core::arch::global_asm;
use core::cell::Cell;
use core::panic::PanicInfo;
use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use ginux_contract::{
    Action as ContractAction, AuditBudget, AuditDisposition, EffectiveContract, EffectiveRule,
};
use ginux_core::native_timer;
use ginux_core::{
    balanced_arguments_allowed, balanced_identity_result, balanced_mediated_result,
    balanced_surface, decide, decide_systemd, systemd_surface, Action, SYS_EXIT, SYS_EXIT_GROUP,
    SYS_GETPID, SYS_UNAME, SYS_WRITE,
};
use ginux_fs_policy::{
    identity_token, AuthorityContext, CallContext, Capability, CapabilityKind,
    ContractAuthorization, InstanceContext, ObjectId, Rights, TaskContext,
};
use ginux_instance::{AuditMode, HookFailurePolicy};

mod channel_hooks;
mod checkpoint_control;
mod clock_hooks;
mod descriptors;
mod device_hooks;
mod dispatch;
mod event_hooks;
mod exec_image;
mod exec_script;
mod file_locks;
mod file_mapping;
mod fs_hooks;
mod launch;
mod launch_storage;
mod launch_tasks;
mod memory_cgroup;
mod native_clone;
mod native_network;
mod native_path;
mod native_result;
mod network_hooks;
mod path_hooks;
mod process_hooks;
mod robust_list;
mod stack_view;
mod storage_export;
mod storage_memory;
mod storage_restore;
mod supervisor;
mod task_signals;
mod tracee_io;

use crate::dispatch::{balanced_surface_name, decide_native, process_entry, Lane, NativeDecision};
use crate::launch::{
    c_string_bytes, c_string_equals, config_rejected, launch_main, launch_usage, load_config,
    parse_argv, print_effective_config, read_file, read_index, usage, Command, ELF_BYTES,
    VFS_INDEX_BYTES,
};
use crate::process_hooks::{
    dup3_flags_valid, exec_mediated, fcntl_supported, pipe2_flags_valid, thread_supported,
    FD_CLOEXEC, F_DUPFD, F_DUPFD_CLOEXEC, F_GETFD, F_GETFL, F_SETFD, O_CLOEXEC, PTRACE_EVENT_CLONE,
    PTRACE_EVENT_VFORK, PTRACE_O_TRACECLONE, PTRACE_O_TRACEVFORK, SYS_ARCH_PRCTL, SYS_CLOSE,
    SYS_DUP, SYS_DUP2, SYS_DUP3, SYS_FCNTL, SYS_FUTEX, SYS_GETTID, SYS_GET_ROBUST_LIST, SYS_PIPE,
    SYS_PIPE2, SYS_READ, SYS_RSEQ, SYS_SET_ROBUST_LIST, SYS_SET_TID_ADDRESS,
};
use crate::supervisor::{
    descriptor_object_id, drop_capabilities, exit_process, host_root_is_real, install_trace_filter,
    line, managed_host_identity, ptrace, read_tracee_word, standard_stream_refusal, stopped,
    syscall0, syscall1, syscall2, syscall3, syscall4, syscall5, syscall6, virtual_sysinfo, wait,
    write_all, write_i64, write_u64, UserRegs, AT_FDCWD, CLOCK_MONOTONIC, CLOCK_PROCESS_CPUTIME_ID,
    EACCES, EBADF, ECHILD, EEXIST, EINVAL, EMFILE, ENOSYS, EPERM, ESRCH, O_RDONLY, O_RDWR,
    PR_SET_NO_NEW_PRIVS, PTRACE_CONT, PTRACE_EVENT_EXEC, PTRACE_EVENT_FORK, PTRACE_EVENT_SECCOMP,
    PTRACE_GETEVENTMSG, PTRACE_GETREGS, PTRACE_KILL, PTRACE_O_EXITKILL, PTRACE_O_TRACEEXEC,
    PTRACE_O_TRACEFORK, PTRACE_O_TRACESECCOMP, PTRACE_O_TRACESYSGOOD, PTRACE_PEEKTEXT,
    PTRACE_POKETEXT, PTRACE_SETOPTIONS, PTRACE_SETREGS, PTRACE_SYSCALL, PTRACE_SYSEMU,
    PTRACE_TRACEME, SIGCHLD, SIGCONT, SIGINT, SIGKILL, SIGSTOP, SIGTERM, SIGTSTP, SIG_BLOCK,
    SYS_CHDIR, SYS_CHROOT, SYS_CLOCK_GETTIME, SYS_CLOSE_HOST, SYS_EXECVE, SYS_EXIT_HOST, SYS_FORK,
    SYS_FSTAT, SYS_FSYNC, SYS_KILL, SYS_OPENAT_HOST, SYS_PAUSE, SYS_PIDFD_GETFD, SYS_PIDFD_OPEN,
    SYS_PRCTL, SYS_PREAD64, SYS_PTRACE, SYS_PWRITE64, SYS_READ_HOST, SYS_RT_SIGPROCMASK,
    SYS_SETGID, SYS_SETGROUPS, SYS_SETUID, SYS_SIGNALFD4, SYS_WAIT4, SYS_WRITE_HOST, VIRTUAL_PID,
};
use crate::supervisor::{
    fault_errno, tracee_memory_in_reach, write_tracee_bytes as write_tracee_bytes_result, EFAULT,
};
use crate::supervisor::{PTRACE_EVENT_EXIT, PTRACE_O_TRACEEXIT, SYS_TGKILL};
use ginux_devices::{
    BlockBackend, DeviceError, DeviceKind, DeviceName, DeviceRegistry, DeviceView, IsolatedNetwork,
    Partition, IOCTL_CONSOLE_GET_SIZE,
};
use ginux_instance::{
    DispatchMode, ExecutionBackend, ExecutionProfile, FilesystemChange, Instance, InstanceConfig,
    NetworkBackend, NetworkProtocol,
};
use ginux_kernel_views::{
    CgroupFs, IdentityFs, IdentityView, MemoryView, MountView, NamespaceView, ProcFs, SysFs,
    ViewError,
};
use ginux_process::{
    ChildStatus, Credentials, EventFd, EventPoll, FdKind, FutexTable, NewTask, PipeSpace,
    ProcessError, ProcessTable, SignalAction, SignalDelivery, TaskId, TaskState, TaskView,
    TimerTable, VirtualClock, WaitTarget, EVENT_READ, EVENT_WRITE, WAIT_ALLOWED_OPTIONS, WNOHANG,
};
use ginux_runtime::{execute, AddressSpace, AuditAction, LoadError};
use ginux_vfs::{BaseReader, Index, VfsError, VirtualFs, O_CREATE, O_READ, O_WRITE};

global_asm!(
    ".global _start",
    ".type _start,@function",
    "_start:",
    "xor %rbp, %rbp",
    "mov %rsp, %rdi",
    "andq $-16, %rsp",
    "call rust_main",
    "ud2",
    options(att_syntax)
);

const SYS_DUP_HOST: usize = 32;
const SYS_FCNTL_HOST: usize = 72;
const SYS_SCHED_SETAFFINITY_HOST: usize = 203;
#[allow(dead_code)]
const SYS_GETDENTS64_HOST: usize = 217;
const SYS_OPENAT2_HOST: usize = 437;
#[allow(dead_code)]
const O_CREATE_HOST: usize = 0x40;
const O_TRUNC_HOST: usize = 0x200;
const O_DIRECTORY_HOST: usize = 0x1_0000;
const MS_RDONLY: u64 = 1;
const MS_NOSUID: u64 = 2;
const MS_NODEV: u64 = 4;
const MS_NOEXEC: u64 = 8;
const MS_REMOUNT: u64 = 32;
const MS_BIND: u64 = 4096;
const MS_MOVE: u64 = 8192;
const MS_REC: u64 = 16384;
const CLOCK_REALTIME: usize = 0;
const GINUX_ABI_RELEASE: &[u8] = b"6.12.0-ginux-abi1";
const GINUX_VERSION: &str = concat!("Ginux userspace kernel ", env!("CARGO_PKG_VERSION"));
const PTRACE_PEEKDATA: usize = 2;
const SYS_IOCTL_HOST: usize = 16;
const TIOCSCTTY: u64 = 0x540e;
const TIOCGPGRP: u64 = 0x540f;
const TIOCGWINSZ: u64 = 0x5413;
const TIOCSPGRP: u64 = 0x5410;
const SYS_MMAP_HOST: usize = 9;
const SYS_FUTEX_HOST: usize = 202;
const SYS_NEWFSTATAT_HOST: usize = 262;
const SYS_CLOSE_RANGE_HOST: usize = 436;
const FUTEX_WAIT: usize = 0;
const FUTEX_WAKE: usize = 1;
const EAFNOSUPPORT: i64 = 97;
const EAGAIN: i64 = 11;
const PR_SET_PDEATHSIG: usize = 1;
const SECCOMP_IOCTL_NOTIF_RECV: usize = 0xc050_2100;
const SECCOMP_IOCTL_NOTIF_SEND: usize = 0xc018_2101;
const SECCOMP_IOCTL_NOTIF_ID_VALID: usize = 0x4008_2102;
const PROT_READ_WRITE: usize = 1 | 2;
const MAP_SHARED_ANONYMOUS: usize = 1 | 0x20;
const INSTANCE_NULL_FD: usize = 240;
const INSTANCE_CONSOLE_FD: usize = 241;
const NATIVE_PROC_FD_LIMIT: usize = 512;
/// PATH_MAX: the longest path, NUL included, the kernel accepts.
const NATIVE_PATH_MAX: usize = 4096;
const AT_SYMLINK_NOFOLLOW: u64 = 0x100;
const AT_EMPTY_PATH: u64 = 0x1000;
const NATIVE_SOCKET_FD_LIMIT: usize = 64;
const NATIVE_SOCKET_OBJECT_LIMIT: usize = 128;
const NATIVE_VIRTUAL_KERNEL_FD_LIMIT: usize = 256;
const NATIVE_VIRTUAL_DIRECTORY_LIMIT: usize = 128;
const VIRTUAL_KERNEL_FD_BASE: i64 = 10_000;
// The ioctl requests that clear and set close-on-exec on any descriptor.
const FIONCLEX: u32 = 0x5450;
const FIOCLEX: u32 = 0x5451;
#[panic_handler]
fn panic(_info: &PanicInfo<'_>) -> ! {
    fail(b"panic")
}

#[no_mangle]
unsafe extern "C" fn memcpy(
    destination: *mut core::ffi::c_void,
    source: *const core::ffi::c_void,
    length: usize,
) -> *mut core::ffi::c_void {
    let destination_bytes = destination.cast::<u8>();
    let source_bytes = source.cast::<u8>();
    let mut index = 0;
    while index < length {
        core::ptr::write_volatile(
            destination_bytes.add(index),
            core::ptr::read_volatile(source_bytes.add(index)),
        );
        index += 1;
    }
    destination
}

#[no_mangle]
unsafe extern "C" fn memmove(
    destination: *mut core::ffi::c_void,
    source: *const core::ffi::c_void,
    length: usize,
) -> *mut core::ffi::c_void {
    let destination_bytes = destination.cast::<u8>();
    let source_bytes = source.cast::<u8>();
    if (destination_bytes as usize) <= (source_bytes as usize) {
        let mut index = 0usize;
        while index < length {
            core::ptr::write_volatile(
                destination_bytes.add(index),
                core::ptr::read_volatile(source_bytes.add(index)),
            );
            index += 1;
        }
    } else {
        let mut index = length;
        while index != 0 {
            index -= 1;
            core::ptr::write_volatile(
                destination_bytes.add(index),
                core::ptr::read_volatile(source_bytes.add(index)),
            );
        }
    }
    destination
}

#[no_mangle]
unsafe extern "C" fn memset(
    destination: *mut core::ffi::c_void,
    value: i32,
    length: usize,
) -> *mut core::ffi::c_void {
    let destination_bytes = destination.cast::<u8>();
    let mut index = 0;
    while index < length {
        core::ptr::write_volatile(destination_bytes.add(index), value as u8);
        index += 1;
    }
    destination
}

#[no_mangle]
unsafe extern "C" fn bcmp(
    left: *const core::ffi::c_void,
    right: *const core::ffi::c_void,
    length: usize,
) -> i32 {
    let left = left.cast::<u8>();
    let right = right.cast::<u8>();
    let mut index = 0;
    while index < length {
        if core::ptr::read_volatile(left.add(index)) != core::ptr::read_volatile(right.add(index)) {
            return 1;
        }
        index += 1;
    }
    0
}

#[no_mangle]
unsafe extern "C" fn memcmp(
    left: *const core::ffi::c_void,
    right: *const core::ffi::c_void,
    length: usize,
) -> i32 {
    let left = left.cast::<u8>();
    let right = right.cast::<u8>();
    let mut index = 0;
    while index < length {
        let left_byte = core::ptr::read_volatile(left.add(index));
        let right_byte = core::ptr::read_volatile(right.add(index));
        if left_byte != right_byte {
            return left_byte as i32 - right_byte as i32;
        }
        index += 1;
    }
    0
}

#[no_mangle]
extern "C" fn rust_main(initial_stack: *const usize) -> ! {
    let argc = unsafe { *initial_stack };
    let argv = unsafe { initial_stack.add(1) };
    match parse_argv(argc, argv) {
        Some(Command::Runtime(path)) => runtime_main(path),
        Some(Command::Config(config_path)) => config_main(config_path),
        Some(Command::ConfigMerge(config_path, count, overrides)) => {
            config_merge_main(config_path, count, overrides)
        }
        Some(Command::InstancePlan(config_path)) => instance_plan_main(config_path),
        Some(Command::InstanceValidate(config_path)) => instance_validate_main(config_path),
        Some(Command::InstanceExplain(config_path, operation)) => {
            instance_explain_main(config_path, operation)
        }
        Some(Command::InstanceDiff(left, right)) => instance_diff_main(left, right),
        Some(Command::InstanceInspect(config_path)) => instance_inspect_main(config_path),
        Some(Command::HookPlan(config_path)) => hook_plan_main(config_path),
        Some(Command::Lifecycle(config_path)) => lifecycle_main(config_path),
        Some(Command::Vfs(config_path, rootfs_path, index_path)) => {
            vfs_main(config_path, rootfs_path, index_path)
        }
        Some(Command::Native(config_path, root_path, mode)) => {
            native_main(config_path, root_path, mode, None)
        }
        Some(Command::NativeConfigured(config_path, root_path, result_path, memory_cgroup)) => {
            if !result_path.is_null() {
                native_result::set(result_path);
            }
            if !memory_cgroup.is_null() {
                memory_cgroup::set(memory_cgroup);
            }
            native_main(config_path, root_path, 3, None)
        }
        Some(Command::NativeHook(config_path, root_path, index)) => {
            native_main(config_path, root_path, 3, Some(index))
        }
        Some(Command::Instance(config_path, fixture_path)) => {
            instance_main(config_path, fixture_path)
        }
        Some(Command::Process(config_path)) => process_main(config_path),
        Some(Command::ProcessNative(config_path, fixture_path)) => {
            process_native_main(config_path, fixture_path)
        }
        Some(Command::Devices(config_path, block_path)) => devices_main(config_path, block_path),
        Some(Command::DeviceBench(config_path, block_path, kind)) => {
            device_bench_main(config_path, block_path, kind)
        }
        Some(Command::KernelViews(config_path)) => kernel_views_main(config_path),
        Some(Command::Launch(
            config_path,
            root_path,
            result_path,
            export_path,
            control_fd,
            restore_path,
        )) => launch_main(
            config_path,
            root_path,
            result_path,
            export_path,
            control_fd,
            restore_path,
        ),
        Some(Command::LaunchUsage) => launch_usage(),
        Some(Command::Usage) => usage(),
        None => gate1_main(),
    }
}

fn kernel_views_main(config_path: *const u8) -> ! {
    let config = load_config(config_path);
    let mut instance = Instance::create(config);
    if instance.start().is_err() {
        kernel_views_fail(b"instance start failed");
    }
    let mut processes: ProcessTable<4> = ProcessTable::new();
    let init = processes
        .create_init(Credentials::root())
        .unwrap_or_else(|_| kernel_views_fail(b"virtual init failed"));
    let child = processes
        .fork(init)
        .unwrap_or_else(|_| kernel_views_fail(b"virtual child failed"));
    processes
        .credentials_mut(child)
        .and_then(|credentials| credentials.set_uid(1000))
        .unwrap_or_else(|_| kernel_views_fail(b"virtual credentials failed"));
    let mut tasks = [processes.view(init).unwrap(); 4];
    let task_count = processes.views(&mut tasks);
    let identity = IdentityView {
        hostname: b"gate8-instance",
        machine_id: b"0123456789abcdef0123456789abcdef",
        boot_id: b"11111111-2222-3333-4444-555555555555",
    };
    let mounts = [
        MountView {
            source: b"ginux-root",
            target: b"/",
            filesystem: b"ginuxfs",
            options: b"ro",
        },
        MountView {
            source: b"proc",
            target: b"/proc",
            filesystem: b"proc",
            options: b"rw,nosuid,nodev,noexec",
        },
    ];
    let procfs = ProcFs::new(
        &tasks[..task_count],
        child.pid,
        12_340_000_000,
        MemoryView {
            total_bytes: 512 * 1024 * 1024,
            available_bytes: 384 * 1024 * 1024,
        },
        identity,
        &mounts,
    );
    let mut output = [0u8; 512];
    let status_len = procfs
        .read(b"/proc/2/status", &mut output)
        .unwrap_or_else(|_| kernel_views_fail(b"proc status failed"));
    if !contains(&output[..status_len], b"Pid:\t2\n")
        || !contains(&output[..status_len], b"PPid:\t1\n")
        || procfs.read(b"/proc/424242/status", &mut output) != Err(ViewError::NotFound)
        || procfs.write(b"/proc/sys/kernel/hostname", b"host") != Err(ViewError::ReadOnly)
    {
        kernel_views_fail(b"proc isolation failed");
    }
    line(b"GINUX_VIEWS: proc pids=1,2 host-pid=absent mutation=denied");

    let mut registry: DeviceRegistry<6, 2> = DeviceRegistry::new();
    if registry
        .assign(7, 100, DeviceName::new(b"vda").unwrap(), DeviceKind::Block)
        .is_err()
        || registry
            .assign(
                7,
                101,
                DeviceName::new(b"net0").unwrap(),
                DeviceKind::Network,
            )
            .is_err()
        || registry
            .assign(
                8,
                102,
                DeviceName::new(b"host-only").unwrap(),
                DeviceKind::Block,
            )
            .is_err()
    {
        kernel_views_fail(b"device assignment failed");
    }
    let placeholder = DeviceView {
        name: DeviceName::new(b"none").unwrap(),
        kind: DeviceKind::Null,
        major: 0,
        minor: 0,
    };
    let mut devices = [placeholder; 6];
    let device_count = registry.views(7, &mut devices);
    let sysfs = SysFs::new(&devices[..device_count], 2);
    if sysfs
        .read(b"/sys/class/block/vda/dev", &mut output)
        .is_err()
        || sysfs
            .read(b"/sys/class/net/net0/type", &mut output)
            .is_err()
        || sysfs.read(b"/sys/class/block/host-only/dev", &mut output) != Err(ViewError::NotFound)
        || sysfs.write(b"/sys/class/block/vda/dev", b"8:0") != Err(ViewError::ReadOnly)
    {
        kernel_views_fail(b"sysfs isolation failed");
    }
    line(b"GINUX_VIEWS: sys devices=vda,net0 host-device=absent mutation=denied");

    let mut cgroups: CgroupFs<4> = CgroupFs::new();
    if cgroups.create(b"/system.slice", 0).is_err()
        || cgroups
            .write(b"/cgroup.subtree_control", b"+cpu +memory +pids\n", 0)
            .is_err()
        || cgroups.write(b"/system.slice/pids.max", b"4\n", 0).is_err()
        || cgroups.attach(b"/system.slice", child.pid, 0).is_err()
        || cgroups.create(b"/host.slice", 1000) != Err(ViewError::PermissionDenied)
    {
        kernel_views_fail(b"cgroup isolation failed");
    }
    line(b"GINUX_VIEWS: cgroup path=/system.slice pid=2 host-mutation=denied");

    let identities = IdentityFs::new(
        &tasks[..task_count],
        identity,
        NamespaceView {
            mount: 101,
            pid: 102,
            uts: 103,
            cgroup: 104,
        },
    );
    if identities.read(b"/etc/machine-id", &mut output).is_err()
        || identities.readlink(b"/proc/1/ns/mnt", &mut output).is_err()
        || identities.readlink(b"/proc/424242/ns/pid", &mut output) != Err(ViewError::NotFound)
    {
        kernel_views_fail(b"identity isolation failed");
    }
    line(b"GINUX_VIEWS: identity hostname=gate8-instance namespaces=virtual host-id=absent");

    if processes.shutdown(0) != 2
        || processes.reap_all() != 2
        || instance.task_exited(true).is_err()
    {
        kernel_views_fail(b"cleanup failed");
    }
    line(b"GATE8_VIEWS: PASS");
    exit_process(0)
}

fn kernel_views_fail(reason: &[u8]) -> ! {
    write_all(b"GATE8_VIEWS: FAIL: ");
    line(reason);
    exit_process(1)
}

fn process_main(config_path: *const u8) -> ! {
    let config = load_config(config_path);
    let mut instance = Instance::create(config);
    if instance.start().is_err() {
        process_fail(b"instance start failed");
    }
    let mut processes: ProcessTable<8> = ProcessTable::new();
    let init = processes
        .create_init(Credentials::root())
        .unwrap_or_else(|_| process_fail(b"virtual init failed"));
    if init.pid != 1 || processes.view(init).map(|view| view.parent) != Ok(0) {
        process_fail(b"virtual init identity failed");
    }
    line(b"GINUX_PROCESS: init=1 parent=0 host-pid=unexposed");

    let mut final_child = init;
    for iteration in 0..256u32 {
        let child = processes
            .fork(init)
            .unwrap_or_else(|_| process_fail(b"fork failed"));
        let thread = processes
            .clone_thread(child)
            .unwrap_or_else(|_| process_fail(b"clone thread failed"));
        if processes.view(thread).map(|view| view.tgid) != Ok(child.pid)
            || processes.exec(child) != Ok(1)
        {
            process_fail(b"thread or exec identity failed");
        }
        processes
            .exit(thread, 0)
            .unwrap_or_else(|_| process_fail(b"thread exit failed"));
        processes
            .exit(child, iteration as i32)
            .unwrap_or_else(|_| process_fail(b"child exit failed"));
        // Thread-group members are joined over a futex, never reaped: a
        // wait naming the thread must fail while the leader reaps normally.
        if processes
            .wait(init, WaitTarget::Specific(thread.pid), 0)
            .is_ok()
            || processes
                .wait(init, WaitTarget::Specific(child.pid), 0)
                .map(|result| result.status)
                != Ok(ChildStatus::Exited(iteration as i32))
        {
            process_fail(b"wait or reap failed");
        }
        // Thread-group members are never reaped by `wait`; reclaim the
        // joined thread the way the supervision loop's final cleanup does,
        // or the bounded table would fill before iteration 256.
        if processes.reap_all() != 1 {
            process_fail(b"thread reap failed");
        }
        final_child = child;
    }
    if processes.view(final_child) != Err(ProcessError::InvalidTask) || processes.active() != 1 {
        process_fail(b"stale identity or lifecycle leak");
    }
    line(b"GINUX_PROCESS: fork-clone-exec-wait iterations=256 stale-id=denied active=1");

    let signal_child = processes
        .fork(init)
        .unwrap_or_else(|_| process_fail(b"signal child failed"));
    processes
        .set_signal_action(signal_child, 10, SignalAction::Handler(0x4000))
        .unwrap_or_else(|_| process_fail(b"signal action failed"));
    processes
        .signal(signal_child, 10)
        .unwrap_or_else(|_| process_fail(b"signal queue failed"));
    if processes.blocking_interrupted(signal_child) != Ok(true)
        || processes.begin_signal(signal_child)
            != Ok(Some(SignalDelivery::Handler {
                signal: 10,
                address: 0x4000,
            }))
        || processes.signal_return(signal_child).is_err()
    {
        process_fail(b"signal delivery or return failed");
    }
    line(b"GINUX_PROCESS: signal=10 blocked-wait=interrupted handler=0x4000 return=PASS");

    let credentials = processes
        .credentials_mut(signal_child)
        .unwrap_or_else(|_| process_fail(b"credentials lookup failed"));
    if credentials.set_groups(&[10, 20]).is_err()
        || credentials.set_gid(1000).is_err()
        || credentials.set_uid(1000).is_err()
        || credentials.capabilities != 0
        || credentials.set_uid(0) != Err(ProcessError::PermissionDenied)
    {
        process_fail(b"virtual credential transition failed");
    }
    line(b"GINUX_PROCESS: virtual-uid=1000 virtual-gid=1000 host-credentials=unchanged regain-root=denied");

    let mut futex: FutexTable<2> = FutexTable::new();
    if futex.wait(signal_child, 0x1000, 7, 7).is_err() {
        process_fail(b"futex wait failed");
    }
    let mut woken = [init; 1];
    if futex.wake(0x1000, 1, &mut woken) != Ok(1) || woken[0] != signal_child {
        process_fail(b"futex wake failed");
    }
    let mut event = EventFd::new(0, false);
    let mut poll: EventPoll<2> = EventPoll::new();
    if poll.add(7, EVENT_READ | EVENT_WRITE).is_err()
        || event.write(9).is_err()
        || poll.ready(7, EVENT_READ) != Ok(EVENT_READ)
        || event.read() != Ok(9)
    {
        process_fail(b"eventfd or epoll failed");
    }
    let mut clock = VirtualClock::new();
    let mut timers: TimerTable<2> = TimerTable::new();
    let timer = timers
        .create()
        .unwrap_or_else(|_| process_fail(b"timer create failed"));
    if timers.arm(timer, 0, 50, 25).is_err() || clock.advance(125).is_err() {
        process_fail(b"timer arm failed");
    }
    timers.update(clock.monotonic_ns());
    if timers.read(timer) != Ok(4) {
        process_fail(b"timer expiration failed");
    }
    line(b"GINUX_PROCESS: futex-wake=1 eventfd=9 epoll=readable timer-expirations=4");

    if processes.shutdown(137) != 2 || processes.reap_all() != 2 || processes.active() != 0 {
        process_fail(b"shutdown cleanup failed");
    }
    if instance.task_exited(true).is_err() {
        process_fail(b"instance cleanup failed");
    }
    line(b"GINUX_PROCESS: shutdown tasks=0 waiters=0 events=0 timers=0 resources=released");
    line(b"GATE7_PROCESS: PASS");
    exit_process(0)
}

fn process_fail(reason: &[u8]) -> ! {
    write_all(b"GATE7_PROCESS: FAIL: ");
    line(reason);
    exit_process(1)
}

#[derive(Clone, Copy)]
struct NativeProcessTask {
    host_pid: usize,
    virtual_id: ginux_process::TaskId,
    awaiting_exit: bool,
    override_result: bool,
    result: i64,
    syscall: u64,
    translated_rdi: u64,
    /// A blocking `wait4` with nothing reportable parks the caller at its
    /// entry stop (the host call never executes) until a matching child
    /// state change wakes it. The selector/options/pointers snapshot the
    /// parked request; registers stay untouched while parked.
    wait_pending: bool,
    wait_selector: i64,
    wait_options: u32,
    wait_status: usize,
    wait_rusage: usize,
    /// A termination signal interrupted this task's `wait4` (parked or about
    /// to park): the skipped call's exit stop rewinds it to its `syscall`
    /// instruction, so the pending signal is delivered first and an ignored
    /// one leaves the wait blocking, as on Linux. Always restarting is right
    /// only because no handler can exist (`rt_sigaction` is `-ENOSYS` in this
    /// lane); with a handler Linux returns `-EINTR` unless `SA_RESTART` is set.
    wait_restart: bool,
    fork_result_pending: u32,
    fork_breakpoint_rip: usize,
    fork_breakpoint_word: usize,
    fork_variant_event: u32,
    exec_pending: bool,
    exec_event_seen: bool,
    /// A mediated descriptor entry stashed for its exit stop: the syscall
    /// number plus its arguments (pipefd pointer or oldfd, newfd or flags,
    /// flags). Zero when no descriptor call is in flight.
    desc_syscall: u64,
    desc_arg0: u64,
    desc_arg1: u64,
    desc_arg2: u64,
    tracing: bool,
    thread_pending: bool,
    clone_ptid: usize,
    set_tid_pending: bool,
    clone_files: bool,
    clone_ctid: usize,
    child_tid: usize,
    held_status: i32,
    created_virtual: u32,
    /// The host killed this task while it sat in a reported, unresumed stop
    /// (see [`tracee_killed`]); only its death report may follow.
    killed: bool,
}

fn process_native_main(config_path: *const u8, fixture_path: *const u8) -> ! {
    let config = load_config(config_path);
    let mut instance = Instance::create(config);
    if instance.start().is_err() {
        process_fail(b"native process instance start failed");
    }
    let child = unsafe { syscall0(SYS_FORK) };
    if child < 0 {
        process_fail(b"native process tracee fork failed");
    }
    if child == 0 {
        process_native_tracee(fixture_path);
    }
    supervise_process_native(child as usize, &mut instance)
}

fn process_native_tracee(fixture_path: *const u8) -> ! {
    const SYS_CLOSE_RANGE: usize = 436;
    const SYS_RT_SIGACTION: usize = 13;
    const SYS_SETRLIMIT: usize = 160;
    const RLIMIT_CORE: usize = 4;
    const SIGPIPE: usize = 13;
    if unsafe { syscall3(SYS_CLOSE_RANGE, 3, u32::MAX as usize, 0) } < 0 {
        native_tracee_setup_fail(132);
    }
    // Forwarded core-dumping signals must not make the host write a core
    // of an instance task; the tracee cannot raise the limit (setrlimit and
    // prlimit64 are `-ENOSYS` in this lane). SIGPIPE starts at its default
    // action whatever the launcher ignored, as exec keeps `SIG_IGN`.
    let no_core = [0usize; 2];
    let default_action = [0usize; 4];
    if unsafe { syscall2(SYS_SETRLIMIT, RLIMIT_CORE, no_core.as_ptr() as usize) } < 0
        || unsafe {
            syscall4(
                SYS_RT_SIGACTION,
                SIGPIPE,
                default_action.as_ptr() as usize,
                0,
                8,
            )
        } < 0
        || unsafe { syscall4(SYS_PTRACE, PTRACE_TRACEME, 0, 0, 0) } < 0
    {
        native_tracee_setup_fail(130);
    }
    let host_identity = managed_host_identity();
    if host_identity.drop_root
        && (unsafe { syscall2(SYS_SETGROUPS, 0, 0) } < 0
            || unsafe { syscall1(SYS_SETGID, host_identity.gid) } < 0
            || unsafe { syscall1(SYS_SETUID, host_identity.uid) } < 0)
    {
        native_tracee_setup_fail(133);
    }
    if unsafe { syscall5(SYS_PRCTL, PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) } < 0 {
        native_tracee_setup_fail(130);
    }
    let argv = [fixture_path, core::ptr::null()];
    let environment: [*const u8; 1] = [core::ptr::null()];
    unsafe {
        syscall3(
            SYS_EXECVE,
            fixture_path as usize,
            argv.as_ptr() as usize,
            environment.as_ptr() as usize,
        );
        syscall1(SYS_EXIT_HOST, 131);
    }
    loop {
        core::hint::spin_loop();
    }
}

fn supervise_process_native(root_host_pid: usize, instance: &mut Instance) -> ! {
    let mut status = 0i32;
    if wait(root_host_pid, &mut status) < 0 || !stopped(status) {
        write_all(b"GINUX_NATIVE_PROCESS: initial-status=");
        write_i64(status as i64);
        write_all(b"\n");
        native_fail(
            instance,
            root_host_pid,
            b"process fixture did not stop after exec",
        );
    }
    let options = PTRACE_O_TRACESYSGOOD
        | PTRACE_O_TRACEFORK
        | PTRACE_O_TRACEVFORK
        | PTRACE_O_TRACECLONE
        | PTRACE_O_TRACEEXEC
        | PTRACE_O_EXITKILL;
    if ptrace(PTRACE_SETOPTIONS, root_host_pid, 0, options) < 0 {
        native_fail(instance, root_host_pid, b"process ptrace options failed");
    }
    let mut processes: ProcessTable<8> = ProcessTable::new();
    // Descriptor mirror: pipe pairs, dups, and close-on-exec ends as
    // supervisor-owned instance objects, keyed by virtual pid. Every mutation
    // below follows a host outcome the loop observed.
    let mut pipes: PipeSpace<8, 16, 16> = PipeSpace::new();
    let root_virtual = processes
        .create_init(Credentials::unprivileged(1000, 1000))
        .unwrap_or_else(|_| process_native_fail(instance, root_host_pid, b"virtual init failed"));
    let mut tasks: [Option<NativeProcessTask>; 8] = [None; 8];
    // wait4 may report a new tracee's initial SIGSTOP before its parent's
    // creation event. Keep it stopped until GETEVENTMSG identifies its owner.
    let mut newborn_stops: [Option<(usize, i32)>; 8] = [None; 8];
    tasks[0] = Some(NativeProcessTask {
        host_pid: root_host_pid,
        virtual_id: root_virtual,
        awaiting_exit: false,
        override_result: false,
        result: 0,
        syscall: 0,
        translated_rdi: 0,
        fork_result_pending: 0,
        fork_breakpoint_rip: 0,
        fork_breakpoint_word: 0,
        fork_variant_event: 0,
        exec_pending: false,
        exec_event_seen: false,
        desc_syscall: 0,
        desc_arg0: 0,
        desc_arg1: 0,
        desc_arg2: 0,
        tracing: true,
        thread_pending: false,
        clone_ptid: 0,
        set_tid_pending: false,
        clone_files: false,
        clone_ctid: 0,
        child_tid: 0,
        held_status: 0,
        created_virtual: 0,
        wait_pending: false,
        wait_selector: 0,
        wait_options: 0,
        wait_status: 0,
        wait_rusage: 0,
        wait_restart: false,
        killed: false,
    });
    let mut root_exited = false;
    let mut root_failed = false;
    if ptrace(PTRACE_SYSCALL, root_host_pid, 0, 0) < 0 {
        process_native_fail(instance, root_host_pid, b"process initial resume failed");
    }
    line(b"GINUX_NATIVE_PROCESS: virtual-init=1 host-pid=unexposed ptrace=attached");

    loop {
        status = 0;
        // A sibling exec can kill a task even while it is ptrace-stopped.
        // Hold its stop until exec succeeds (and removes it) or fails; on
        // failure process the saved stop normally before executing anything.
        let ready = tasks.iter().position(|entry| {
            entry.is_some_and(|task| {
                task.held_status != 0 && !group_exec_pending(&tasks, &processes, task.virtual_id)
            })
        });
        let waited = if let Some(index) = ready {
            let held = tasks[index].as_mut().unwrap();
            status = held.held_status;
            held.held_status = 0;
            held.host_pid as isize
        } else {
            unsafe {
                syscall4(
                    SYS_WAIT4,
                    (-1isize) as usize,
                    &mut status as *mut _ as usize,
                    0,
                    0,
                )
            }
        };
        if waited <= 0 {
            process_native_fail(instance, root_host_pid, b"process wait-any failed");
        }
        let host_pid = waited as usize;
        let mut former_tid = host_pid;
        if stopped(status)
            && (status as usize) >> 16 == PTRACE_EVENT_EXEC
            && ptrace(
                PTRACE_GETEVENTMSG,
                host_pid,
                0,
                &mut former_tid as *mut _ as usize,
            ) < 0
        {
            process_native_fail(instance, root_host_pid, b"exec former tid read failed");
        }
        let Some(task_index) = tasks
            .iter()
            .position(|task| task.is_some_and(|task| task.host_pid == former_tid))
        else {
            if status == (19 << 8) | 0x7f
                && tasks.iter().flatten().any(|task| {
                    task.tracing
                        && task.awaiting_exit
                        && !task.override_result
                        && matches!(task.syscall, 56..=58)
                })
                && !newborn_stops
                    .iter()
                    .flatten()
                    .any(|&(pid, _)| pid == host_pid)
            {
                let Some(slot) = newborn_stops.iter_mut().find(|slot| slot.is_none()) else {
                    process_native_fail(instance, root_host_pid, b"newborn stop table full");
                };
                *slot = Some((host_pid, status));
                line(b"GINUX_NATIVE_PROCESS_AUDIT: newborn-stop=deferred");
                continue;
            }
            process_native_fail(instance, root_host_pid, b"unknown host tracee");
        };
        let task = tasks[task_index].unwrap();
        if task.killed && stopped(status) {
            process_native_fail(instance, root_host_pid, b"killed process stopped again");
        }
        // A group exit (a fatal signal or exit_group in a sibling thread) or
        // a sibling's exec SIGKILLs this task even while it sits in the stop
        // handled below, and every later ptrace request on it then fails.
        // Such a failure is no supervision loss: the killed task cannot run
        // workload code or its pending syscall, and its death report follows.
        // Mark it and wait for that report ([`killed_or_fail`] followed by
        // `continue`); any other failure fails closed.
        if stopped(status)
            && (status as usize) >> 16 == 0
            && group_exec_pending(&tasks, &processes, task.virtual_id)
        {
            tasks[task_index].as_mut().unwrap().held_status = status;
            continue;
        }

        if !stopped(status) {
            // A zero low byte is a normal exit; anything else is death by
            // that signal number (core-dump bit excluded). Both outcomes
            // live in the virtual table so managed waits report them; the
            // shell-style code below is diagnostics only.
            let child_status = if status & 0x7f == 0 {
                ChildStatus::Exited(status >> 8)
            } else {
                ChildStatus::Signaled((status & 0x7f) as u8)
            };
            let exit_status = child_status.shell_code();
            write_all(b"GINUX_NATIVE_TASK: virtual-pid=");
            write_u64(task.virtual_id.pid as u64);
            write_all(b" exit-status=");
            write_i64(exit_status as i64);
            write_all(b"\n");
            let recorded = match child_status {
                ChildStatus::Exited(code) => processes.exit(task.virtual_id, code),
                ChildStatus::Signaled(signal) => processes.signaled(task.virtual_id, signal),
            };
            if recorded.is_err() {
                process_native_fail(instance, root_host_pid, b"virtual exit failed");
            }
            // The host closed every descriptor with the task. Release
            // the mirror's ends now, so the pipe objects die their last
            // close here and no stale write end can hide an EOF elsewhere.
            pipes.release_task(task.virtual_id.pid);
            // Thread exit with cleanup: a task whose tgid differs from its
            // pid is a thread-group member. Threads are joined over a futex
            // on shared memory, never reaped by `wait4`, so the host slot is
            // dropped and its managed slot reclaimed now. The host kernel
            // already performed the
            // `CLONE_CHILD_CLEARTID` clear and wakeup as part of this exit.
            let thread_exit = processes
                .view(task.virtual_id)
                .is_ok_and(|view| view.tgid != view.id.pid);
            if thread_exit {
                write_all(b"GINUX_NATIVE_PROCESS_AUDIT: thread-exit virtual-tid=");
                write_u64(task.virtual_id.pid as u64);
                write_all(b" status=");
                write_i64(exit_status as i64);
                write_all(b"\n");
                processes.reap_thread(task.virtual_id).unwrap_or_else(|_| {
                    process_native_fail(instance, root_host_pid, b"thread reap failed")
                });
                tasks[task_index] = None;
            } else if let Some(entry) = tasks[task_index].as_mut() {
                entry.tracing = false;
                // A parked waiter can never complete its own wait once dead.
                entry.wait_pending = false;
            }
            if !thread_exit {
                // Queue virtual SIGCHLD for the parent and wake every
                // parked wait this state change satisfies. Thread exits
                // queue nothing: the host sends no SIGCHLD for them and no
                // wait consumes them.
                wake_waiters_for_child(
                    instance,
                    root_host_pid,
                    &mut processes,
                    &mut tasks,
                    task.virtual_id,
                );
            }
            if task.virtual_id == root_virtual {
                root_exited = true;
                if exit_status != 0 {
                    root_failed = true;
                }
            }
            // The main thread may exit while joined-or-detached siblings are
            // still draining (thread death reports arrive in kernel order, not
            // creation order), so a zero root exit waits for the remaining
            // traced tasks instead of failing. A nonzero root exit fails fast.
            if root_failed {
                write_all(b"GINUX_NATIVE_PROCESS: root-exit=");
                write_i64(exit_status as i64);
                write_all(b" tracing-remaining=");
                write_u64(tasks.iter().flatten().filter(|entry| entry.tracing).count() as u64);
                write_all(b"\n");
                process_native_fail(instance, root_host_pid, b"native process fixture failed");
            }
            if root_exited && !tasks.iter().flatten().any(|entry| entry.tracing) {
                // Descriptor leak audit: every end died with its task (last close
                // is the host's), so no pipe object may survive full reap.
                write_all(b"GINUX_NATIVE_PROCESS_AUDIT: descriptors live-pipes=");
                write_u64(pipes.active_pipes() as u64);
                write_all(b"\n");
                if processes.reap_all() == 0 || processes.active() != 0 {
                    process_native_fail(instance, root_host_pid, b"native process cleanup failed");
                }
                if instance.task_exited(true).is_err() {
                    process_native_fail(instance, root_host_pid, b"native instance exit failed");
                }
                line(b"GINUX_NATIVE_PROCESS: fork=mediated child=ptrace-attached pid-translation=PASS");
                line(
                    b"GINUX_NATIVE_PROCESS: wait=translated child-status=real tasks=0 cleanup=PASS",
                );
                line(b"GATE7_NATIVE_PROCESS: PASS");
                exit_process(0);
            }
            continue;
        }

        let event = (status as usize) >> 16;
        if event == PTRACE_EVENT_FORK || event == PTRACE_EVENT_VFORK || event == PTRACE_EVENT_CLONE
        {
            let mut child_host_pid = 0usize;
            if ptrace(
                PTRACE_GETEVENTMSG,
                host_pid,
                0,
                &mut child_host_pid as *mut _ as usize,
            ) < 0
            {
                process_native_fail(instance, root_host_pid, b"fork event read failed");
            }
            // A creation whose entry carried a supported `CLONE_THREAD`
            // shape shares the existing managed-task path as a thread-group
            // member (same tgid, fresh virtual tid); every other shape is an
            // ordinary parent/child process pair. The entry arm recorded
            // which one this is before the host call executed.
            let is_thread = tasks[task_index]
                .as_ref()
                .is_some_and(|parent| parent.thread_pending);
            let child_virtual = if is_thread {
                processes.clone_thread(task.virtual_id).unwrap_or_else(|_| {
                    process_native_fail(instance, root_host_pid, b"virtual thread failed")
                })
            } else {
                processes.fork(task.virtual_id).unwrap_or_else(|_| {
                    process_native_fail(instance, root_host_pid, b"virtual fork failed")
                })
            };
            // Mirror the actual CLONE_FILES choice, including non-thread
            // processes that share files and threads that do not.
            let inheritance = if task.clone_files {
                pipes.share(child_virtual.pid, task.virtual_id.pid)
            } else {
                pipes.inherit(child_virtual.pid, task.virtual_id.pid)
            };
            if inheritance.is_err() {
                process_native_fail(instance, root_host_pid, b"descriptor inherit failed");
            }
            let Some(child_slot) = tasks.iter().position(Option::is_none) else {
                process_native_fail(instance, root_host_pid, b"host task table full");
            };
            tasks[child_slot] = Some(NativeProcessTask {
                host_pid: child_host_pid,
                virtual_id: child_virtual,
                awaiting_exit: false,
                override_result: false,
                result: 0,
                syscall: 0,
                translated_rdi: 0,
                fork_result_pending: 0,
                fork_breakpoint_rip: 0,
                fork_breakpoint_word: 0,
                fork_variant_event: 0,
                exec_pending: false,
                exec_event_seen: false,
                desc_syscall: 0,
                desc_arg0: 0,
                desc_arg1: 0,
                desc_arg2: 0,
                tracing: true,
                thread_pending: false,
                clone_ptid: 0,
                set_tid_pending: false,
                clone_files: false,
                clone_ctid: 0,
                child_tid: 0,
                held_status: 0,
                created_virtual: 0,
                wait_pending: false,
                wait_selector: 0,
                wait_options: 0,
                wait_status: 0,
                wait_rusage: 0,
                wait_restart: false,
                killed: false,
            });
            tasks[child_slot].as_mut().unwrap().child_tid = task.clone_ctid;
            if let Some(slot) = newborn_stops
                .iter_mut()
                .find(|slot| slot.is_some_and(|(pid, _)| pid == child_host_pid))
            {
                tasks[child_slot].as_mut().unwrap().held_status = slot.take().unwrap().1;
                line(b"GINUX_NATIVE_PROCESS_AUDIT: newborn-stop=registered");
            }
            if event == PTRACE_EVENT_FORK {
                // Separate address space (raw fork, or clone without address
                // sharing, which the lane entry already enforced): the
                // breakpoint below is invisible to the child, so translate
                // the parent's observed result when it fires.
                let mut parent_registers = core::mem::MaybeUninit::<UserRegs>::uninit();
                if ptrace(
                    PTRACE_GETREGS,
                    host_pid,
                    0,
                    parent_registers.as_mut_ptr() as usize,
                ) < 0
                {
                    killed_or_fail(
                        &mut tasks,
                        task_index,
                        instance,
                        root_host_pid,
                        b"fork breakpoint registers failed",
                    );
                    continue;
                }
                let parent_registers = unsafe { parent_registers.assume_init() };
                let breakpoint_rip = parent_registers.rip as usize;
                let mut breakpoint_word = 0usize;
                if ptrace(
                    PTRACE_PEEKTEXT,
                    host_pid,
                    breakpoint_rip,
                    &mut breakpoint_word as *mut _ as usize,
                ) < 0
                {
                    killed_or_fail(
                        &mut tasks,
                        task_index,
                        instance,
                        root_host_pid,
                        b"fork breakpoint read failed",
                    );
                    continue;
                }
                if ptrace(
                    PTRACE_POKETEXT,
                    host_pid,
                    breakpoint_rip,
                    (breakpoint_word & !0xff) | 0xcc,
                ) < 0
                {
                    killed_or_fail(
                        &mut tasks,
                        task_index,
                        instance,
                        root_host_pid,
                        b"fork breakpoint install failed",
                    );
                    continue;
                }
                let parent = tasks[task_index].as_mut().unwrap();
                parent.awaiting_exit = false;
                parent.override_result = false;
                parent.fork_result_pending = child_virtual.pid;
                parent.fork_breakpoint_rip = breakpoint_rip;
                parent.fork_breakpoint_word = breakpoint_word;
                parent.fork_variant_event = event as u32;
                if ptrace(PTRACE_CONT, host_pid, 0, 0) < 0 {
                    killed_or_fail(
                        &mut tasks,
                        task_index,
                        instance,
                        root_host_pid,
                        b"fork parent breakpoint resume failed",
                    );
                    continue;
                }
                continue;
            }
            // vfork/clone children may share the parent's text, where a
            // breakpoint would also trap the child: resume with SYSCALL and
            // translate the host child pid at the creation exit stop below.
            // The entry left `awaiting_exit` set, and `fork_result_pending`
            // stays clear so the breakpoint branch above is skipped.
            let parent = tasks[task_index].as_mut().unwrap();
            parent.fork_variant_event = event as u32;
            parent.created_virtual = child_virtual.pid;
            if ptrace(PTRACE_SYSCALL, host_pid, 0, 0) < 0 {
                killed_or_fail(
                    &mut tasks,
                    task_index,
                    instance,
                    root_host_pid,
                    b"fork parent resume failed",
                );
                continue;
            }
            continue;
        }
        if event == PTRACE_EVENT_EXEC {
            // Executable replacement: the host kernel already performed the
            // shebang/loader transition. The virtual task keeps its identity
            // (same host pid, same virtual pid) with a bumped exec epoch and
            // reset signal state, and stays attached: `awaiting_exit` remains
            // set so the execve exit stop below only consumes the pending
            // entry instead of looking like a fresh entry.
            if !task.exec_pending {
                process_native_fail(instance, root_host_pid, b"unexpected exec event");
            }
            let group = processes
                .view(task.virtual_id)
                .unwrap_or_else(|_| {
                    process_native_fail(instance, root_host_pid, b"exec tgid lookup failed")
                })
                .tgid;
            pipes.unshare(task.virtual_id.pid).unwrap_or_else(|_| {
                process_native_fail(instance, root_host_pid, b"exec descriptor unshare failed")
            });
            let scrubbed = pipes.exec_scrub(task.virtual_id.pid);
            for entry in &mut tasks {
                if let Some(sibling) = *entry {
                    if sibling.virtual_id != task.virtual_id
                        && processes
                            .view(sibling.virtual_id)
                            .is_ok_and(|view| view.tgid == group)
                    {
                        pipes.release_task(sibling.virtual_id.pid);
                        *entry = None;
                    }
                }
            }
            let (identity, epoch) = processes.exec_group(task.virtual_id).unwrap_or_else(|_| {
                process_native_fail(instance, root_host_pid, b"virtual exec failed")
            });
            pipes.rename_task(task.virtual_id.pid, identity.pid);
            let current = tasks[task_index].as_mut().unwrap();
            current.host_pid = host_pid;
            current.virtual_id = identity;
            current.tracing = true;
            if identity == root_virtual {
                root_exited = false;
            }
            write_all(b"GINUX_NATIVE_PROCESS_AUDIT: exec syscall=");
            write_u64(task.syscall);
            write_all(b" host-pid=");
            write_u64(host_pid as u64);
            write_all(b" virtual-pid=");
            write_u64(identity.pid as u64);
            write_all(b" epoch=");
            write_u64(epoch as u64);
            write_all(b" cloexec-dropped=");
            write_u64(scrubbed as u64);
            write_all(b"\n");
            tasks[task_index].as_mut().unwrap().exec_event_seen = true;
            if ptrace(PTRACE_SYSCALL, host_pid, 0, 0) < 0 {
                killed_or_fail(
                    &mut tasks,
                    task_index,
                    instance,
                    root_host_pid,
                    b"exec event resume failed",
                );
                continue;
            }
            continue;
        }

        let signal = ((status >> 8) & 0xff) as u8;
        if signal == 5 && tasks[task_index].unwrap().fork_result_pending != 0 {
            let mut parent_registers = core::mem::MaybeUninit::<UserRegs>::uninit();
            if ptrace(
                PTRACE_GETREGS,
                host_pid,
                0,
                parent_registers.as_mut_ptr() as usize,
            ) < 0
            {
                killed_or_fail(
                    &mut tasks,
                    task_index,
                    instance,
                    root_host_pid,
                    b"fork result read failed",
                );
                continue;
            }
            let mut parent_registers = unsafe { parent_registers.assume_init() };
            let pending = tasks[task_index].unwrap();
            let virtual_pid = pending.fork_result_pending;
            if ptrace(
                PTRACE_POKETEXT,
                host_pid,
                pending.fork_breakpoint_rip,
                pending.fork_breakpoint_word,
            ) < 0
            {
                killed_or_fail(
                    &mut tasks,
                    task_index,
                    instance,
                    root_host_pid,
                    b"fork breakpoint restore failed",
                );
                continue;
            }
            write_all(b"GINUX_NATIVE_PROCESS_AUDIT: fork variant=");
            if pending.fork_variant_event == PTRACE_EVENT_VFORK as u32 {
                write_all(b"vfork");
            } else if pending.fork_variant_event == PTRACE_EVENT_CLONE as u32 {
                write_all(b"clone");
            } else {
                write_all(b"fork");
            }
            write_all(b" host-result=");
            write_i64(parent_registers.rax as i64);
            write_all(b" virtual-result=");
            write_u64(virtual_pid as u64);
            write_all(b"\n");
            parent_registers.rip = pending.fork_breakpoint_rip as u64;
            parent_registers.rax = virtual_pid as u64;
            if pending.clone_ptid != 0
                && store_tracee_tid(host_pid, pending.clone_ptid, virtual_pid).is_err()
            {
                killed_or_fail(
                    &mut tasks,
                    task_index,
                    instance,
                    root_host_pid,
                    b"clone parent tid store failed",
                );
                continue;
            }
            if ptrace(
                PTRACE_SETREGS,
                host_pid,
                0,
                &parent_registers as *const _ as usize,
            ) < 0
            {
                killed_or_fail(
                    &mut tasks,
                    task_index,
                    instance,
                    root_host_pid,
                    b"fork result translation failed",
                );
                continue;
            }
            let parent = tasks[task_index].as_mut().unwrap();
            parent.fork_result_pending = 0;
            parent.fork_breakpoint_rip = 0;
            parent.fork_breakpoint_word = 0;
            parent.fork_variant_event = 0;
            if ptrace(PTRACE_SYSCALL, host_pid, 0, 0) < 0 {
                killed_or_fail(
                    &mut tasks,
                    task_index,
                    instance,
                    root_host_pid,
                    b"fork parent resume failed",
                );
                continue;
            }
            continue;
        }
        if signal == 19 {
            if task.child_tid != 0 {
                if store_tracee_tid(host_pid, task.child_tid, task.virtual_id.pid).is_err() {
                    killed_or_fail(
                        &mut tasks,
                        task_index,
                        instance,
                        root_host_pid,
                        b"child tid store failed",
                    );
                    continue;
                }
                tasks[task_index].as_mut().unwrap().child_tid = 0;
            }
            let _ = ptrace(PTRACE_SETOPTIONS, host_pid, 0, options);
            if ptrace(PTRACE_SYSCALL, host_pid, 0, 0) < 0 {
                killed_or_fail(
                    &mut tasks,
                    task_index,
                    instance,
                    root_host_pid,
                    b"fork child resume failed",
                );
                continue;
            }
            continue;
        }
        if signal == SIGCHLD as u8 {
            // The host kernel queued SIGCHLD for a managed child state
            // change: deliver it so the parent's disposition observes the
            // notification. The default disposition discards it, and no
            // handler installation is mediated yet, so delivery is safe.
            write_all(b"GINUX_NATIVE_PROCESS_AUDIT: sigchld delivered parent=");
            write_u64(task.virtual_id.pid as u64);
            write_all(b"\n");
            if ptrace(PTRACE_SYSCALL, host_pid, 0, SIGCHLD) < 0 {
                killed_or_fail(
                    &mut tasks,
                    task_index,
                    instance,
                    root_host_pid,
                    b"SIGCHLD mediation failed",
                );
                continue;
            }
            continue;
        }
        // A forwarded termination signal first arrives as a delivery stop
        // for the task: forward normal termination signals, including
        // self-signals and delivery to a sibling in the target group, and
        // the kernel-generated fatal signals (SIGPIPE, SIGSEGV, ...). No
        // handler can exist, so the default action kills the task and its
        // death reaches the virtual table through the exit path above.
        if fatal_default_signal(signal) {
            write_all(b"GINUX_NATIVE_PROCESS_AUDIT: terminating signal=");
            write_u64(signal as u64);
            write_all(b" virtual-pid=");
            write_u64(task.virtual_id.pid as u64);
            write_all(b"\n");
            if ptrace(PTRACE_SYSCALL, host_pid, 0, signal as usize) < 0 {
                killed_or_fail(
                    &mut tasks,
                    task_index,
                    instance,
                    root_host_pid,
                    b"terminating signal resume failed",
                );
                continue;
            }
            continue;
        }
        if signal != (5 | 0x80) {
            write_all(b"GINUX_NATIVE_PROCESS: unexpected-signal=");
            write_u64(signal as u64);
            write_all(b" event=");
            write_u64(event as u64);
            write_all(b" host-pid=");
            write_u64(host_pid as u64);
            write_all(b" virtual-pid=");
            write_u64(task.virtual_id.pid as u64);
            let mut diagnostic_registers = core::mem::MaybeUninit::<UserRegs>::uninit();
            if ptrace(
                PTRACE_GETREGS,
                host_pid,
                0,
                diagnostic_registers.as_mut_ptr() as usize,
            ) >= 0
            {
                let diagnostic_registers = unsafe { diagnostic_registers.assume_init() };
                write_all(b" rip=");
                write_u64(diagnostic_registers.rip);
                write_all(b" orig-syscall=");
                write_u64(diagnostic_registers.orig_rax);
            }
            write_all(b"\n");
            process_native_fail(instance, root_host_pid, b"unexpected process trace stop");
        }
        let mut registers = core::mem::MaybeUninit::<UserRegs>::uninit();
        if ptrace(PTRACE_GETREGS, host_pid, 0, registers.as_mut_ptr() as usize) < 0 {
            killed_or_fail(
                &mut tasks,
                task_index,
                instance,
                root_host_pid,
                b"process registers read failed",
            );
            continue;
        }
        let mut registers = unsafe { registers.assume_init() };
        let mut current = tasks[task_index].unwrap();
        if current.awaiting_exit {
            // Only mediated kills rewrite the pid argument now; waits are
            // fully emulated at entry, so the host wait result never appears
            // here. A woken parked waiter lands on `override_result` below
            // with its status word already stored.
            let restore_translated_argument =
                matches!(current.syscall, 62 | 274) && current.translated_rdi != 0;
            if current.desc_syscall != 0 && !current.override_result {
                // Descriptor exit: the host executed, so the tracee
                // keeps the real host result. The mirror follows the
                // outcome; failures leave it untouched.
                let desc_result = registers.rax as i64;
                match current.desc_syscall {
                    SYS_PIPE | SYS_PIPE2 => {
                        if desc_result == 0 {
                            match read_tracee_pipefds(host_pid, current.desc_arg0 as usize) {
                                Ok((read_fd, write_fd)) => {
                                    let cloexec = current.desc_syscall == SYS_PIPE2
                                        && current.desc_arg1 & O_CLOEXEC != 0;
                                    if pipes
                                        .create_pipe(
                                            current.virtual_id.pid,
                                            read_fd,
                                            write_fd,
                                            cloexec,
                                        )
                                        .is_err()
                                    {
                                        process_native_fail(
                                            instance,
                                            root_host_pid,
                                            b"pipe mirror full",
                                        );
                                    }
                                    write_all(b"GINUX_NATIVE_PROCESS_AUDIT: pipe task=");
                                    write_u64(current.virtual_id.pid as u64);
                                    write_all(b" read=");
                                    write_u64(read_fd as u64);
                                    write_all(b" write=");
                                    write_u64(write_fd as u64);
                                    write_all(b" cloexec=");
                                    write_u64(if cloexec { 1 } else { 0 });
                                    write_all(b"\n");
                                }
                                Err(()) => {
                                    killed_or_fail(
                                        &mut tasks,
                                        task_index,
                                        instance,
                                        root_host_pid,
                                        b"pipe result read failed",
                                    );
                                    continue;
                                }
                            }
                        }
                    }
                    SYS_DUP => {
                        if desc_result >= 0 {
                            if pipes
                                .duplicate(
                                    current.virtual_id.pid,
                                    current.desc_arg0 as u32,
                                    desc_result as u32,
                                    false,
                                )
                                .is_err()
                            {
                                process_native_fail(instance, root_host_pid, b"dup mirror failed");
                            }
                            write_all(b"GINUX_NATIVE_PROCESS_AUDIT: dup task=");
                            write_u64(current.virtual_id.pid as u64);
                            write_all(b" old=");
                            write_u64(current.desc_arg0);
                            write_all(b" new=");
                            write_u64(desc_result as u64);
                            write_all(b"\n");
                        }
                    }
                    SYS_DUP2 | SYS_DUP3 => {
                        if desc_result >= 0 {
                            // `old == new` is a successful no-op: the host
                            // changed nothing, so the mirror keeps its entry.
                            if current.desc_arg0 as u32 != desc_result as u32 {
                                let cloexec = current.desc_syscall == SYS_DUP3
                                    && current.desc_arg2 & O_CLOEXEC != 0;
                                if pipes
                                    .duplicate(
                                        current.virtual_id.pid,
                                        current.desc_arg0 as u32,
                                        desc_result as u32,
                                        cloexec,
                                    )
                                    .is_err()
                                {
                                    process_native_fail(
                                        instance,
                                        root_host_pid,
                                        b"dup mirror failed",
                                    );
                                }
                            }
                            write_all(b"GINUX_NATIVE_PROCESS_AUDIT: dup task=");
                            write_u64(current.virtual_id.pid as u64);
                            write_all(b" old=");
                            write_u64(current.desc_arg0);
                            write_all(b" new=");
                            write_u64(desc_result as u64);
                            write_all(b"\n");
                        }
                    }
                    SYS_CLOSE => {
                        if desc_result == 0
                            && pipes
                                .close(current.virtual_id.pid, current.desc_arg0 as u32)
                                .unwrap_or(false)
                        {
                            write_all(b"GINUX_NATIVE_PROCESS_AUDIT: close task=");
                            write_u64(current.virtual_id.pid as u64);
                            write_all(b" fd=");
                            write_u64(current.desc_arg0);
                            write_all(b"\n");
                        }
                    }
                    SYS_FCNTL if desc_result >= 0 => {
                        if current.desc_arg1 == F_DUPFD || current.desc_arg1 == F_DUPFD_CLOEXEC {
                            let cloexec = current.desc_arg1 == F_DUPFD_CLOEXEC;
                            if pipes
                                .duplicate(
                                    current.virtual_id.pid,
                                    current.desc_arg0 as u32,
                                    desc_result as u32,
                                    cloexec,
                                )
                                .is_err()
                            {
                                process_native_fail(
                                    instance,
                                    root_host_pid,
                                    b"fcntl mirror failed",
                                );
                            }
                            write_all(b"GINUX_NATIVE_PROCESS_AUDIT: fcntl-dup task=");
                            write_u64(current.virtual_id.pid as u64);
                            write_all(b" old=");
                            write_u64(current.desc_arg0);
                            write_all(b" new=");
                            write_u64(desc_result as u64);
                            write_all(b"\n");
                        } else if current.desc_arg1 == F_SETFD {
                            let _ = pipes.set_cloexec(
                                current.virtual_id.pid,
                                current.desc_arg0 as u32,
                                current.desc_arg2 & FD_CLOEXEC != 0,
                            );
                        } else if current.desc_arg1 == F_GETFD {
                            // Observed only: the host already reported
                            // the live flag, and the mirror holds no
                            // copy of its own to update.
                        }
                    }
                    _ => {}
                }
                current.desc_syscall = 0;
                current.desc_arg0 = 0;
                current.desc_arg1 = 0;
                current.desc_arg2 = 0;
            } else if current.syscall >= 56
                && current.syscall <= 58
                && registers.rax as i64 > 0
                && current.fork_variant_event != 0
            {
                // Creation exit on the SYSCALL-resumed vfork/clone path (no
                // breakpoint could be planted in shared text): the kernel
                // reports the host child pid, which maps to the virtual
                // child created at the fork-event stop. Thread creation
                // shares this path: the parent observes the virtual tid, and
                // the parent-tid cell (which the host kernel filled with the
                // host tid) is republished with the virtual tid so every tid
                // observation agrees.
                // The child may have exited and been retired before the
                // parent reaches this stop; retain the event's identity.
                if current.created_virtual != 0 {
                    let virtual_pid = current.created_virtual;
                    write_all(b"GINUX_NATIVE_PROCESS_AUDIT: fork variant=");
                    if current.thread_pending {
                        write_all(b"thread");
                    } else if current.fork_variant_event == PTRACE_EVENT_VFORK as u32 {
                        write_all(b"vfork");
                    } else {
                        write_all(b"clone");
                    }
                    write_all(b" host-result=");
                    write_i64(registers.rax as i64);
                    write_all(b" virtual-result=");
                    write_u64(virtual_pid as u64);
                    write_all(b"\n");
                    registers.rax = virtual_pid as u64;
                    current.override_result = true;
                    if current.clone_ptid != 0 {
                        match store_tracee_tid(host_pid, current.clone_ptid, virtual_pid) {
                            Err(()) => {
                                killed_or_fail(
                                    &mut tasks,
                                    task_index,
                                    instance,
                                    root_host_pid,
                                    b"thread tid store failed",
                                );
                                continue;
                            }
                            Ok(true) => {
                                write_all(b"GINUX_NATIVE_PROCESS_AUDIT: thread-tid virtual-tid=");
                                write_u64(virtual_pid as u64);
                                write_all(b"\n");
                            }
                            Ok(false) => {}
                        }
                    }
                }
                current.thread_pending = false;
                current.clone_ptid = 0;
            } else if current.syscall == SYS_SET_TID_ADDRESS
                && current.set_tid_pending
                && registers.rax as i64 > 0
            {
                // `set_tid_address` returns the caller's tid: publish the
                // virtual tid instead of the host one.
                write_all(b"GINUX_NATIVE_PROCESS_AUDIT: set-tid virtual-tid=");
                write_u64(current.virtual_id.pid as u64);
                write_all(b"\n");
                registers.rax = current.virtual_id.pid as u64;
                current.override_result = true;
                current.set_tid_pending = false;
            } else if (current.syscall == 59 || current.syscall == 322) && current.exec_pending {
                // Replacement exit: a recorded EXEC event means the new image
                // is already running under supervision and this stop (return
                // 0) only consumes the pending entry. A negative return is an
                // explicit failure such as ENOENT and the old image continues
                // under supervision. Success without a prior event is handled
                // defensively the same way the event handles it.
                if current.exec_event_seen {
                    if registers.rax as i64 != 0 {
                        process_native_fail(instance, root_host_pid, b"exec event without success");
                    }
                    write_all(b"GINUX_NATIVE_PROCESS_AUDIT: exec-complete virtual-pid=");
                    write_u64(current.virtual_id.pid as u64);
                    write_all(b"\n");
                } else if registers.rax as i64 == 0 {
                    process_native_fail(
                        instance,
                        root_host_pid,
                        b"exec completed without an event",
                    );
                } else {
                    write_all(b"GINUX_NATIVE_PROCESS_AUDIT: exec-failed errno=");
                    write_i64(-(registers.rax as i64));
                    write_all(b" virtual-pid=");
                    write_u64(current.virtual_id.pid as u64);
                    write_all(b"\n");
                }
                current.exec_pending = false;
                current.exec_event_seen = false;
            } else if current.wait_restart {
                // Interrupted wait: back over the two-byte `syscall` with
                // the number restored; the arguments stayed untouched.
                registers.rip -= 2;
                registers.rax = current.syscall;
            } else if current.override_result {
                registers.rax = current.result as u64;
            }
            if restore_translated_argument {
                registers.rdi = current.translated_rdi;
            }
            if (current.override_result || current.wait_restart || restore_translated_argument)
                && ptrace(PTRACE_SETREGS, host_pid, 0, &registers as *const _ as usize) < 0
            {
                killed_or_fail(
                    &mut tasks,
                    task_index,
                    instance,
                    root_host_pid,
                    b"process result translation failed",
                );
                continue;
            }
            // A SIGINT or SIGTERM the host accepted stays pending in a waiter
            // of the target group parked at its entry stop; resume those.
            if current.syscall == 62
                && restore_translated_argument
                && registers.rax == 0
                && (registers.rsi == SIGINT as u64 || registers.rsi == SIGTERM as u64)
            {
                interrupt_parked_waiters(
                    instance,
                    root_host_pid,
                    &processes,
                    &mut tasks,
                    current.translated_rdi as u32,
                );
            }
            current.awaiting_exit = false;
            current.override_result = false;
            current.wait_restart = false;
            current.translated_rdi = 0;
            current.fork_variant_event = 0;
            current.created_virtual = 0;
            current.exec_pending = false;
            current.exec_event_seen = false;
            current.desc_syscall = 0;
            current.desc_arg0 = 0;
            current.desc_arg1 = 0;
            current.desc_arg2 = 0;
            tasks[task_index] = Some(current);
            if ptrace(PTRACE_SYSCALL, host_pid, 0, 0) < 0 {
                killed_or_fail(
                    &mut tasks,
                    task_index,
                    instance,
                    root_host_pid,
                    b"process exit resume failed",
                );
                continue;
            }
            continue;
        }

        const PTRACE_GET_SYSCALL_INFO: usize = 0x420e;
        let mut syscall_info = [0u64; 11];
        if ptrace(
            PTRACE_GET_SYSCALL_INFO,
            host_pid,
            core::mem::size_of_val(&syscall_info),
            syscall_info.as_mut_ptr() as usize,
        ) < 24
            || syscall_info[0] as u8 != 1
            || (syscall_info[0] >> 32) as u32 != 0xc000003e
        {
            killed_or_fail(
                &mut tasks,
                task_index,
                instance,
                root_host_pid,
                b"process requires the x86-64 syscall ABI",
            );
            continue;
        }
        current.syscall = registers.orig_rax;
        current.awaiting_exit = true;
        if let Some(result) = process_entry(
            registers.orig_rax,
            registers.rdi,
            registers.rsi,
            registers.rdx,
        ) {
            current.result = result;
            current.override_result = true;
            registers.orig_rax = u64::MAX;
        } else {
            match registers.orig_rax {
                39 | 110 | SYS_GETTID => {
                    let view = processes.view(current.virtual_id).unwrap_or_else(|_| {
                        process_native_fail(instance, root_host_pid, b"identity lookup failed")
                    });
                    // `getpid` reports the thread-group id (the leader's pid
                    // for every member), `gettid` the virtual tid (leader pid
                    // for the main thread, the fresh virtual tid for created
                    // threads), `getppid` the virtual parent. Host tids never
                    // leak.
                    current.result = if registers.orig_rax == 110 {
                        view.parent as i64
                    } else if registers.orig_rax == SYS_GETTID {
                        view.id.pid as i64
                    } else {
                        view.tgid as i64
                    };
                    current.override_result = true;
                    registers.orig_rax = u64::MAX;
                }
                56..=58 => {
                    // A supported thread creation records its parent-tid cell
                    // so the creation exit stop can publish the virtual tid
                    // there. Unsupported thread shapes never reach this arm:
                    // the lane entry already emulated `-ENOSYS` for them, so
                    // they never execute. Any other creation shape resets the
                    // pending thread state.
                    current.thread_pending =
                        registers.orig_rax == 56 && thread_supported(registers.rdi);
                    current.clone_files = registers.orig_rax == 56
                        && registers.rdi & crate::process_hooks::CLONE_FILES != 0;
                    current.clone_ptid = if registers.orig_rax == 56
                        && registers.rdi & crate::process_hooks::CLONE_PARENT_SETTID != 0
                        && registers.rdi & crate::process_hooks::CLONE_PIDFD == 0
                    {
                        // With CLONE_PIDFD the same argument is the pidfd
                        // destination: the kernel writes the descriptor there
                        // and the virtual-tid rewrite must not replace it.
                        // (The kernel also refuses that combination with
                        // CLONE_PARENT_SETTID, so no successful call has it.)
                        registers.rdx as usize
                    } else {
                        0
                    };
                    current.clone_ctid = if registers.orig_rax == 56
                        && registers.rdi & crate::process_hooks::CLONE_CHILD_SETTID != 0
                    {
                        registers.r10 as usize
                    } else {
                        0
                    };
                    if processes.active() == tasks.len() || tasks.iter().all(Option::is_some) {
                        current.result = -11;
                        current.override_result = true;
                        registers.orig_rax = u64::MAX;
                    }
                }
                SYS_ARCH_PRCTL | SYS_SET_ROBUST_LIST | SYS_RSEQ => {}
                SYS_FUTEX => {
                    // PI futexes encode host tids in workload memory and need
                    // translation that this process contract does not provide.
                    if matches!(registers.rsi & 0x7f, 6..=8 | 11..=13) {
                        current.result = -ENOSYS;
                        current.override_result = true;
                        registers.orig_rax = u64::MAX;
                    }
                }
                SYS_GET_ROBUST_LIST => {
                    if registers.rdi == current.virtual_id.pid as u64 {
                        current.translated_rdi = registers.rdi;
                        registers.rdi = 0;
                    } else if registers.rdi != 0 {
                        current.result = -ENOSYS;
                        current.override_result = true;
                        registers.orig_rax = u64::MAX;
                    }
                }
                SYS_SET_TID_ADDRESS => {
                    // Per-thread exit-clear registration; the returned caller
                    // tid is translated to the virtual tid at the exit stop.
                    current.set_tid_pending = true;
                }
                59 | 322 => {
                    // Executable replacement: the mediated shapes execute on
                    // the host with the tracee still attached, and the EXEC
                    // event records the virtual transition. Shapes needing
                    // descriptor-table plumbing never execute and fail here.
                    if exec_mediated(registers.orig_rax, registers.rdi, registers.r8) {
                        current.exec_pending = true;
                        current.exec_event_seen = false;
                    } else {
                        current.result = -ENOSYS;
                        current.override_result = true;
                        registers.orig_rax = u64::MAX;
                    }
                }
                61 => {
                    // Managed wait4: fully emulated, so the host call never
                    // executes and supervisor-side reaping can never race
                    // the tracee for a child. Selectors follow wait4 pid
                    // semantics; unknown option bits and stale selectors
                    // fail explicitly with errno, never with lost children.
                    let selector = registers.rdi as i32 as i64;
                    let status_ptr = registers.rsi as usize;
                    let options = registers.rdx as u32;
                    let rusage_ptr = registers.r10 as usize;
                    if options & !WAIT_ALLOWED_OPTIONS != 0 {
                        current.result = -EINVAL;
                        current.override_result = true;
                        registers.orig_rax = u64::MAX;
                    } else if let Some(target) =
                        resolve_wait_target(selector, &processes, current.virtual_id)
                    {
                        match processes.wait(current.virtual_id, target, options) {
                            Ok(done) => {
                                // The virtual child is reaped: drop its host
                                // slot before the stores, which a killed
                                // caller may skip. As on Linux, the child
                                // stays reaped when a store faults.
                                clear_host_slot(&mut tasks, done.child);
                                match store_wait_results(
                                    host_pid,
                                    status_ptr,
                                    rusage_ptr,
                                    done.status.word(),
                                ) {
                                    Ok(()) => {
                                        write_all(b"GINUX_NATIVE_PROCESS_AUDIT: wait selector=");
                                        write_i64(selector);
                                        write_all(b" virtual-result=");
                                        write_u64(done.child.pid as u64);
                                        write_all(b" status=");
                                        write_i64(done.status.shell_code() as i64);
                                        write_all(b"\n");
                                        current.result = done.child.pid as i64;
                                    }
                                    Err(error) if error == -EFAULT => {
                                        write_wait_fault(current.virtual_id.pid, done.child.pid);
                                        current.result = -EFAULT;
                                    }
                                    Err(_) => {
                                        killed_or_fail(
                                            &mut tasks,
                                            task_index,
                                            instance,
                                            root_host_pid,
                                            b"wait result store failed",
                                        );
                                        continue;
                                    }
                                }
                                current.override_result = true;
                                registers.orig_rax = u64::MAX;
                            }
                            Err(ProcessError::NotChild) => {
                                current.result = -ECHILD;
                                current.override_result = true;
                                registers.orig_rax = u64::MAX;
                            }
                            Err(ProcessError::NoExitedChild) => {
                                if options & WNOHANG != 0 {
                                    current.result = 0;
                                    current.override_result = true;
                                    registers.orig_rax = u64::MAX;
                                } else if termination_pending(host_pid) {
                                    // A termination signal is already queued:
                                    // skip and restart the call instead of
                                    // parking, so the signal is delivered.
                                    current.wait_restart = true;
                                    registers.orig_rax = u64::MAX;
                                    write_all(
                                        b"GINUX_NATIVE_PROCESS_AUDIT: wait interrupted caller=",
                                    );
                                    write_u64(current.virtual_id.pid as u64);
                                    write_all(b"\n");
                                } else {
                                    // Blocking wait with nothing reportable
                                    // yet: park the caller at this entry stop
                                    // until a matching child state change
                                    // wakes it. The host call never runs.
                                    current.wait_pending = true;
                                    current.wait_selector = selector;
                                    current.wait_options = options;
                                    current.wait_status = status_ptr;
                                    current.wait_rusage = rusage_ptr;
                                    registers.orig_rax = u64::MAX;
                                    tasks[task_index] = Some(current);
                                    if ptrace(
                                        PTRACE_SETREGS,
                                        host_pid,
                                        0,
                                        &registers as *const _ as usize,
                                    ) < 0
                                    {
                                        killed_or_fail(
                                            &mut tasks,
                                            task_index,
                                            instance,
                                            root_host_pid,
                                            b"wait park failed",
                                        );
                                        continue;
                                    }
                                    write_all(b"GINUX_NATIVE_PROCESS_AUDIT: wait parked caller=");
                                    write_u64(current.virtual_id.pid as u64);
                                    write_all(b" selector=");
                                    write_i64(selector);
                                    write_all(b"\n");
                                    continue;
                                }
                            }
                            Err(_) => {
                                process_native_fail(
                                    instance,
                                    root_host_pid,
                                    b"wait selector invalid",
                                );
                            }
                        }
                    } else {
                        current.result = -ECHILD;
                        current.override_result = true;
                        registers.orig_rax = u64::MAX;
                    }
                }
                62 => {
                    // Managed kill: the existence probe (signal 0) and the
                    // normal termination signals are decided against the
                    // virtual table. Supported terminators execute on the
                    // host with the pid translated; the exit stop restores
                    // the virtual argument. Anything else fails explicitly
                    // and never executes, so no task escapes supervision.
                    let selector = registers.rdi as i32 as i64;
                    let signal = registers.rsi;
                    if selector <= 0 {
                        // Broadcast and group selectors have no managed
                        // delivery path yet.
                        current.result = -EINVAL;
                        current.override_result = true;
                        registers.orig_rax = u64::MAX;
                    } else {
                        let pid = selector as u32;
                        match processes.lookup(pid) {
                            None => {
                                current.result = -ESRCH;
                                current.override_result = true;
                                registers.orig_rax = u64::MAX;
                            }
                            Some(view)
                                if !(0..=64).contains(&(signal as i32))
                                    || view.id.pid != view.tgid
                                    || (signal != 0
                                        && signal != SIGINT as u64
                                        && signal != SIGTERM as u64
                                        && signal != SIGKILL as u64) =>
                            {
                                // Numbers outside the signal range are invalid
                                // arguments for any existing target, as on
                                // Linux. Signals to thread-group members would
                                // hit the whole host group, and only the normal
                                // termination signals have a managed meaning.
                                current.result = if !(0..=64).contains(&(signal as i32)) {
                                    -EINVAL
                                } else if view.id.pid != view.tgid {
                                    -EPERM
                                } else {
                                    -ENOSYS
                                };
                                current.override_result = true;
                                registers.orig_rax = u64::MAX;
                            }
                            Some(view) => {
                                let live = view.state == TaskState::Running;
                                if !live || signal == 0 {
                                    // Zombies and existence probes need no
                                    // host effect: the kernel reports success
                                    // without delivering anything.
                                    current.result = 0;
                                    current.override_result = true;
                                    registers.orig_rax = u64::MAX;
                                } else {
                                    let Some(host) = tasks
                                        .iter()
                                        .flatten()
                                        .find(|entry| entry.virtual_id.pid == pid)
                                        .map(|entry| entry.host_pid)
                                    else {
                                        process_native_fail(
                                            instance,
                                            root_host_pid,
                                            b"kill host pid unknown",
                                        );
                                    };
                                    current.translated_rdi = registers.rdi;
                                    registers.rdi = host as u64;
                                }
                            }
                        }
                    }
                }
                SYS_READ => {
                    // Managed read: pre-supervision stdio and tracked
                    // pipe ends execute on the host; anything else is not a
                    // instance object and fails closed.
                    let tracked = pipes
                        .lookup(current.virtual_id.pid, registers.rdi as u32)
                        .is_some();
                    if !tracked && !matches!(registers.rdi, 0..=2) {
                        current.result = -EBADF;
                        current.override_result = true;
                        registers.orig_rax = u64::MAX;
                    }
                }
                1 => {
                    // Managed write: the existing bounded console path
                    // is unchanged; tracked pipe ends execute regardless of
                    // length so shell pipelines move arbitrary bytes. A stdio
                    // alias (dup, dup2, dup3, F_DUPFD) follows the rule of the
                    // stdio it names, so it cannot widen it. Beyond that the
                    // old denial shape stays (ENOSYS for stdio with an
                    // overlong write, EBADF past it).
                    let stdio = match pipes.lookup(current.virtual_id.pid, registers.rdi as u32) {
                        Some(entry) if entry.kind == FdKind::External => Some(entry.origin as u64),
                        Some(_) => None,
                        None => Some(registers.rdi),
                    };
                    let denied = match stdio {
                        Some(1 | 2) if registers.rdx <= 4096 => None,
                        Some(0..=2) => Some(-ENOSYS),
                        Some(_) => Some(-EBADF),
                        None => None,
                    };
                    if let Some(result) = denied {
                        current.result = result;
                        current.override_result = true;
                        registers.orig_rax = u64::MAX;
                    }
                }
                SYS_PIPE | SYS_DUP | SYS_DUP2 | SYS_CLOSE | SYS_FCNTL | SYS_DUP3 | SYS_PIPE2 => {
                    // Descriptor mediation: flag shapes the mirror
                    // cannot represent fail here before the host runs.
                    // Everything else executes on the host and the exit stop
                    // below mirrors the outcome.
                    let duplicates = matches!(
                        registers.orig_rax,
                        SYS_DUP | SYS_DUP2 | SYS_DUP3 | SYS_FCNTL
                    );
                    if duplicates
                        && registers.rdi > 2
                        && pipes
                            .lookup(current.virtual_id.pid, registers.rdi as u32)
                            .is_none()
                    {
                        current.result = -EBADF;
                        current.override_result = true;
                        registers.orig_rax = u64::MAX;
                    } else if (registers.orig_rax == SYS_PIPE2 && !pipe2_flags_valid(registers.rsi))
                        || (registers.orig_rax == SYS_DUP3 && !dup3_flags_valid(registers.rdx))
                    {
                        current.result = -EINVAL;
                        current.override_result = true;
                        registers.orig_rax = u64::MAX;
                    } else if registers.orig_rax == SYS_FCNTL && !fcntl_supported(registers.rsi) {
                        current.result = -ENOSYS;
                        current.override_result = true;
                        registers.orig_rax = u64::MAX;
                    } else {
                        current.desc_syscall = registers.orig_rax;
                        current.desc_arg0 = registers.rdi;
                        current.desc_arg1 = registers.rsi;
                        current.desc_arg2 = registers.rdx;
                    }
                }
                60 | 231 => {}
                _ => {
                    current.result = -ENOSYS;
                    current.override_result = true;
                    registers.orig_rax = u64::MAX;
                }
            }
        }
        tasks[task_index] = Some(current);
        if ptrace(PTRACE_SETREGS, host_pid, 0, &registers as *const _ as usize) < 0
            || ptrace(PTRACE_SYSCALL, host_pid, 0, 0) < 0
        {
            killed_or_fail(
                &mut tasks,
                task_index,
                instance,
                root_host_pid,
                b"process syscall dispatch failed",
            );
            continue;
        }
    }
}

/// Signals whose default action terminates the task (with or without a
/// core dump). Forwarding a delivery stop for one runs no workload code
/// only because `rt_sigaction` stays `-ENOSYS` in this lane and exec resets
/// inherited handlers: no handler can exist, so the task dies (or, under an
/// inherited `SIG_IGN`, carries on as on Linux). Mediating `rt_sigaction`
/// must revisit this. SIGKILL never stops; SIGCHLD and SIGSTOP have their
/// own paths. SIGCONT, SIGTSTP, SIGTTIN, SIGTTOU, SIGURG and SIGWINCH are not
/// forwarded and still fail the instance, although Linux stops the task or
/// ignores them by default. SIGTRAP stays out: a plain trap stop may be the supervisor's
/// fork-result breakpoint hit by a sibling thread of the forking parent,
/// which must fail the instance instead of passing as a workload crash.
fn fatal_default_signal(signal: u8) -> bool {
    matches!(signal, 1..=4 | 6..=8 | 10..=16 | 24..=27 | 29..=64)
}

/// Whether a tracee that was in a reported, not yet resumed ptrace stop has
/// been killed out of it. Only SIGKILL ends such a stop without a resume
/// request, and afterwards every ptrace request on the task fails with
/// `ESRCH`: it is no longer stopped (or is already a zombie). A task still in
/// its stop answers the probe, so a genuine request failure stays fatal.
fn tracee_killed(host_pid: usize) -> bool {
    let mut message = 0usize;
    ptrace(
        PTRACE_GETEVENTMSG,
        host_pid,
        0,
        &mut message as *mut _ as usize,
    ) == -ESRCH as isize
}

/// Whether a task has left the stop the native supervisor holds it in because
/// it was killed. It is on its way to its exit stop (`ESRCH`) or already in
/// it. There it answers every request, so only the kind of stop tells, and a
/// resume request meant for the old stop would let the task die before its
/// exit stop is handled. That stop is still to be reported by the next wait.
fn native_left_stop(host_pid: usize) -> bool {
    let code = native_stop_code(host_pid);
    code == Err(-ESRCH as isize) || code == Ok(NATIVE_EXIT_STOP)
}

/// What [`native_stop_code`] gives for the exit stop: SIGTRAP and the event.
const NATIVE_EXIT_STOP: i32 = 5 | (PTRACE_EVENT_EXIT as i32) << 8;

/// The `si_code` of the stop a task is in, or the errno, `-ESRCH` for a task
/// that is in none.
fn native_stop_code(host_pid: usize) -> Result<i32, isize> {
    const PTRACE_GETSIGINFO: usize = 0x4202;
    // siginfo_t: 128 bytes, si_code at offset 8.
    let mut info = [0u64; 16];
    let read = ptrace(PTRACE_GETSIGINFO, host_pid, 0, info.as_mut_ptr() as usize);
    (read >= 0).then_some(info[1] as i32).ok_or(read)
}

/// The calls that can kill other tasks of the instance while they run: those
/// that end the caller's threads (a permitted reboot runs as exit_group) and
/// those that send a signal.
const fn native_call_kills(syscall: u64) -> bool {
    matches!(
        syscall,
        59 | 62
            | SYS_EXIT_GROUP
            | ginux_core::SYS_REBOOT
            | ginux_core::SYS_TKILL
            | ginux_core::SYS_TGKILL
            | ginux_core::SYS_PIDFD_SEND_SIGNAL
    )
}

/// Record a [`tracee_killed`] task so the loop awaits its death report.
fn mark_killed(tasks: &mut [Option<NativeProcessTask>; 8], index: usize) -> bool {
    let Some(task) = tasks[index].as_mut() else {
        return false;
    };
    task.killed = tracee_killed(task.host_pid);
    if task.killed {
        write_all(b"GINUX_NATIVE_PROCESS_AUDIT: killed-in-stop virtual-pid=");
        write_u64(task.virtual_id.pid as u64);
        write_all(b"\n");
    }
    task.killed
}

/// Fail the instance for a ptrace request on the handled stop of task `index`
/// unless [`mark_killed`] finds the task killed out of that stop. Returns only
/// for such a killed task; the caller then goes back to waiting for its death
/// report.
fn killed_or_fail(
    tasks: &mut [Option<NativeProcessTask>; 8],
    index: usize,
    instance: &mut Instance,
    root_host_pid: usize,
    reason: &[u8],
) {
    if !mark_killed(tasks, index) {
        process_native_fail(instance, root_host_pid, reason);
    }
}

/// Fail the instance for a ptrace request on the handled stop of the balanced
/// supervisor's task `host_pid` unless [`native_left_stop`] finds the task killed
/// out of that stop. A sibling's fatal signal or `exit_group` SIGKILLs a task
/// while it still sits in the stop being handled, and every later request on
/// it then fails. Such a failure is no supervision loss: the killed task can
/// run neither workload code nor its pending syscall, and its death report
/// follows. Returns only for such a killed task; the caller stores the task
/// back and resumes the wait loop. Any other failure fails the instance, so
/// adding a `continue` after this call changes behavior only for a task that
/// is already dead.
///
/// This is the balanced-backend counterpart of [`killed_or_fail`], which
/// serves the process-native loop and its own task table.
fn native_killed_or_fail(instance: &mut Instance, pid: usize, host_pid: usize, reason: &[u8]) {
    if !native_left_stop(host_pid) {
        native_fail(instance, pid, reason);
    }
    write_all(b"GINUX_NATIVE: killed-in-stop host-pid=");
    write_u64(host_pid as u64);
    write_all(b"\n");
}

/// Whether a signal that is not blocked and whose default action terminates
/// the task is queued for the stopped host task, privately or for its whole
/// thread group. A blocked signal stays queued without interrupting the wait,
/// so counting it would restart the call forever. An unreadable mask keeps
/// the plain park.
fn termination_pending(host_pid: usize) -> bool {
    const PTRACE_PEEKSIGINFO: usize = 0x4209;
    const PTRACE_GETSIGMASK: usize = 0x420a;
    const PTRACE_PEEKSIGINFO_SHARED: u32 = 1;
    #[repr(C)]
    struct PeekSiginfoArgs {
        offset: u64,
        flags: u32,
        count: i32,
    }
    let mut blocked = 0u64;
    if ptrace(
        PTRACE_GETSIGMASK,
        host_pid,
        core::mem::size_of_val(&blocked),
        &mut blocked as *mut _ as usize,
    ) < 0
    {
        return false;
    }
    let mut info = [0i32; 32];
    for flags in [0, PTRACE_PEEKSIGINFO_SHARED] {
        let mut offset = 0;
        loop {
            let arguments = PeekSiginfoArgs {
                offset,
                flags,
                count: 1,
            };
            if ptrace(
                PTRACE_PEEKSIGINFO,
                host_pid,
                &arguments as *const _ as usize,
                info.as_mut_ptr() as usize,
            ) != 1
            {
                break;
            }
            if (1..=64).contains(&info[0])
                && blocked & (1u64 << (info[0] - 1)) == 0
                && fatal_default_signal(info[0] as u8)
            {
                return true;
            }
            offset += 1;
        }
    }
    false
}

/// Resume every `wait4` waiter of thread group `tgid` parked at its entry
/// stop, after a SIGINT or SIGTERM was sent to that group. Only SIGKILL ends
/// a ptrace stop by itself, so a parked waiter would hold any other signal
/// pending forever. Each resumed waiter skips its call, and its exit stop
/// restarts it (see `wait_restart`): the signal is delivered on the way back
/// to user space and kills the task through the usual forwarding, or,
/// ignored, lets the wait park again. Tasks of the group that are not parked
/// are left alone; they take the signal on their own.
fn interrupt_parked_waiters(
    instance: &mut Instance,
    root_host_pid: usize,
    processes: &ProcessTable<8>,
    tasks: &mut [Option<NativeProcessTask>; 8],
    tgid: u32,
) {
    for index in 0..tasks.len() {
        let Some(entry) = tasks[index] else {
            continue;
        };
        if !entry.wait_pending
            || !entry.tracing
            || entry.killed
            || !processes
                .view(entry.virtual_id)
                .is_ok_and(|view| view.tgid == tgid)
        {
            continue;
        }
        if let Some(slot) = tasks[index].as_mut() {
            slot.wait_pending = false;
            slot.wait_restart = true;
        }
        write_all(b"GINUX_NATIVE_PROCESS_AUDIT: wait interrupted caller=");
        write_u64(entry.virtual_id.pid as u64);
        write_all(b"\n");
        if ptrace(PTRACE_SYSCALL, entry.host_pid, 0, 0) < 0 && !mark_killed(tasks, index) {
            process_native_fail(instance, root_host_pid, b"wait interrupt resume failed");
        }
    }
}

fn group_exec_pending(
    tasks: &[Option<NativeProcessTask>; 8],
    processes: &ProcessTable<8>,
    caller: ginux_process::TaskId,
) -> bool {
    let Ok(view) = processes.view(caller) else {
        return false;
    };
    tasks.iter().flatten().any(|other| {
        other.virtual_id != caller
            && other.exec_pending
            && processes
                .view(other.virtual_id)
                .is_ok_and(|other_view| other_view.tgid == view.tgid)
    })
}

/// Resolve a `wait4` pid selector against the virtual table. `None` means
/// the caller has no matching unwaited-for child, so the entry fails with
/// `-ECHILD`, matching the kernel even for blocking waits.
fn resolve_wait_target(
    selector: i64,
    processes: &ProcessTable<8>,
    caller: ginux_process::TaskId,
) -> Option<WaitTarget> {
    let target = if selector == -1 {
        WaitTarget::Any
    } else if selector == 0 {
        WaitTarget::Group(processes.view(caller).ok()?.process_group)
    } else if selector < -1 {
        WaitTarget::Group(selector.checked_neg()? as u32)
    } else {
        WaitTarget::Specific(selector as u32)
    };
    if processes.has_waitable_child(caller, target).ok()? {
        Some(target)
    } else {
        None
    }
}

/// Drop the supervisor's host-side slot for a virtually reaped child. The
/// host child was already reaped by the supervisor's own wait loop when its
/// outcome was recorded; the slot only lingered so exits could be attributed.
fn clear_host_slot(tasks: &mut [Option<NativeProcessTask>; 8], child: ginux_process::TaskId) {
    if let Some(position) = tasks
        .iter()
        .position(|entry| entry.is_some_and(|entry| entry.virtual_id == child))
    {
        tasks[position] = None;
    }
}

/// Complete one managed child state change for every parked `wait4` waiter
/// it satisfies, and queue virtual SIGCHLD for the parent. Called from the
/// supervisor's child-reaping path after the virtual outcome is recorded.
/// Each resumed waiter carries the real host SIGCHLD queued for this death,
/// so the parent's disposition observes the notification (ignored by
/// default); the virtual pending bit is bookkeeping for future disposition
/// mediation.
fn wake_waiters_for_child(
    instance: &mut Instance,
    root_host_pid: usize,
    processes: &mut ProcessTable<8>,
    tasks: &mut [Option<NativeProcessTask>; 8],
    dead: ginux_process::TaskId,
) {
    if let Ok(view) = processes.view(dead) {
        // The root task has no managed parent; only real children queue.
        if view.parent != 0 {
            if let Some(parent) = tasks
                .iter()
                .flatten()
                .find(|entry| entry.virtual_id.pid == view.parent)
                .map(|entry| entry.virtual_id)
            {
                let _ = processes.signal(parent, SIGCHLD as u8);
            }
            write_all(b"GINUX_NATIVE_PROCESS_AUDIT: sigchld queued parent=");
            write_u64(view.parent as u64);
            write_all(b" child=");
            write_u64(dead.pid as u64);
            write_all(b"\n");
        }
    }
    let mut index = 0;
    while index < tasks.len() {
        let waiter = tasks[index];
        let Some(entry) = waiter else {
            index += 1;
            continue;
        };
        if !entry.wait_pending || !entry.tracing || entry.killed {
            index += 1;
            continue;
        }
        // Another waiter may have consumed the last matching child during
        // this wakeup pass. That ends this wait with ECHILD; only a wait
        // with a remaining, non-reportable child should stay parked.
        let result = if let Some(target) =
            resolve_wait_target(entry.wait_selector, processes, entry.virtual_id)
        {
            let done = match processes.wait(entry.virtual_id, target, entry.wait_options) {
                Ok(done) => done,
                Err(ProcessError::NoExitedChild) => {
                    index += 1;
                    continue;
                }
                Err(_) => process_native_fail(instance, root_host_pid, b"wait wakeup failed"),
            };
            clear_host_slot(tasks, done.child);
            match store_wait_results(
                entry.host_pid,
                entry.wait_status,
                entry.wait_rusage,
                done.status.word(),
            ) {
                Ok(()) => {
                    write_all(b"GINUX_NATIVE_PROCESS_AUDIT: wait wakeup caller=");
                    write_u64(entry.virtual_id.pid as u64);
                    write_all(b" child=");
                    write_u64(done.child.pid as u64);
                    write_all(b" status=");
                    write_i64(done.status.shell_code() as i64);
                    write_all(b"\n");
                    done.child.pid as i64
                }
                Err(error) if error == -EFAULT => {
                    write_wait_fault(entry.virtual_id.pid, done.child.pid);
                    -EFAULT
                }
                Err(_) => {
                    // A parked waiter killed by its own group exit only
                    // awaits its death report now, like a killed task in the
                    // main loop.
                    if !mark_killed(tasks, index) {
                        process_native_fail(instance, root_host_pid, b"wait result store failed");
                    }
                    index += 1;
                    continue;
                }
            }
        } else {
            -ECHILD
        };
        if let Some(slot) = tasks[index].as_mut() {
            slot.wait_pending = false;
            slot.override_result = true;
            slot.result = result;
        }
        // The exit stop queued for this parked entry applies the pid result;
        // resume carrying the host SIGCHLD so delivery is observed.
        write_all(b"GINUX_NATIVE_PROCESS_AUDIT: sigchld delivered parent=");
        write_u64(entry.virtual_id.pid as u64);
        write_all(b"\n");
        if ptrace(PTRACE_SYSCALL, entry.host_pid, 0, SIGCHLD) < 0 && !mark_killed(tasks, index) {
            process_native_fail(instance, root_host_pid, b"wait wakeup resume failed");
        }
        index += 1;
    }
}

/// Read the two `int` fds the host `pipe`/`pipe2` just stored at the
/// tracee's `pipefd` pointer, without touching neighboring tracee memory.
/// Each byte is fetched with its own aligned `PTRACE_PEEKTEXT` read, so an
/// unaligned two-word array is assembled correctly. Any unreadable word
/// fails explicitly; the caller treats that as supervision failure, never
/// as invented descriptors.
fn read_tracee_pipefds(host_pid: usize, user_pipefd: usize) -> Result<(u32, u32), ()> {
    let mut bytes = [0u8; 8];
    let mut index = 0;
    while index < 8 {
        let address = user_pipefd.wrapping_add(index);
        let aligned = address & !0x7;
        let shift = (address & 0x7) * 8;
        let mut word = 0usize;
        if ptrace(
            PTRACE_PEEKTEXT,
            host_pid,
            aligned,
            &mut word as *mut _ as usize,
        ) < 0
        {
            return Err(());
        }
        bytes[index] = ((word >> shift) & 0xff) as u8;
        index += 1;
    }
    Ok((
        u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]),
        u32::from_le_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]),
    ))
}

/// Store a completed wait into the caller's `wait4` buffers as the kernel
/// does after reaping the child: the full status word first, then the
/// `rusage`, each skipped for a null pointer. Exited children report the code
/// in bits 8-15; signaled children report the signal number in bits 0-6 with
/// no core-dump bit. Without usage accounting the honest bounded `rusage`
/// content is zeros. Both stores go through [`write_tracee_bytes`] and so
/// honor the caller's page protections (except on its ptrace fallback, where
/// only unmapped memory faults): a buffer the caller cannot write fails with
/// `-EFAULT`, and a failed status store skips the `rusage`. Like the
/// kernel's copy, a faulting `rusage` keeps the bytes before the fault.
fn store_wait_results(
    host_pid: usize,
    user_status: usize,
    user_rusage: usize,
    status: u32,
) -> Result<(), i64> {
    const RUSAGE_BYTES: usize = 144;
    if user_status != 0 {
        store_tracee_u32(host_pid, user_status, status)?;
    }
    if user_rusage != 0 {
        write_tracee_bytes_result(host_pid, user_rusage, &[0; RUSAGE_BYTES])?;
    }
    Ok(())
}

/// Store a 4-byte word (a wait status or a clone tid) all or nothing, as
/// the kernel's single 4-byte `put_user` does. A word that crosses a page
/// boundary is written in two parts, the second page first: if that part
/// faults nothing is written, and if the first page then faults, the second
/// part gets its previous bytes back.
fn store_tracee_u32(host_pid: usize, address: usize, value: u32) -> Result<(), i64> {
    const PAGE_SIZE: usize = 4096;
    let bytes = value.to_le_bytes();
    let head = PAGE_SIZE - (address & (PAGE_SIZE - 1));
    if head >= bytes.len() {
        return write_tracee_bytes_result(host_pid, address, &bytes);
    }
    let Some(tail) = address.checked_add(head) else {
        return Err(-EFAULT);
    };
    // The page-aligned tail starts a ptrace word; a page that cannot be read
    // cannot be written either.
    let mut previous = 0usize;
    let read = ptrace(
        PTRACE_PEEKTEXT,
        host_pid,
        tail,
        &mut previous as *mut _ as usize,
    );
    if read < 0 {
        return Err(fault_errno(read as i64));
    }
    write_tracee_bytes_result(host_pid, tail, &bytes[head..])?;
    if let Err(error) = write_tracee_bytes_result(host_pid, address, &bytes[..head]) {
        let _ = write_tracee_bytes_result(
            host_pid,
            tail,
            &previous.to_le_bytes()[..bytes.len() - head],
        );
        return Err(error);
    }
    Ok(())
}

fn write_wait_fault(caller: u32, child: u32) {
    write_all(b"GINUX_NATIVE_PROCESS_AUDIT: wait store fault caller=");
    write_u64(caller as u64);
    write_all(b" reaped=");
    write_u64(child as u64);
    write_all(b"\n");
}

/// Publish the virtual tid into a `clone` tid cell: the parent's for
/// `CLONE_PARENT_SETTID`, the child's for `CLONE_CHILD_SETTID`. The host
/// kernel stored the host tid there; thread identity requires the virtual
/// tid instead. The store goes through [`store_tracee_u32`] and so honors the
/// page protections like the kernel's `put_user` (except on the ptrace
/// fallback of [`write_tracee_bytes`], where only unmapped memory faults).
/// The kernel ignores a failed tid store and `clone` still succeeds, so a
/// fault is only audited here and returns `Ok(false)`; any other error, such
/// as `ESRCH` for a tracee that is gone, is reported.
fn store_tracee_tid(host_pid: usize, user_tid: usize, tid: u32) -> Result<bool, ()> {
    match store_tracee_u32(host_pid, user_tid, tid) {
        Ok(()) => Ok(true),
        Err(error) if error == -EFAULT => {
            write_all(b"GINUX_NATIVE_PROCESS_AUDIT: tid store fault virtual-tid=");
            write_u64(tid as u64);
            write_all(b"\n");
            Ok(false)
        }
        Err(_) => Err(()),
    }
}

/// Publish a virtual tid for the configured lane and record it. A cell that
/// cannot be written concerns one program only: a refused or unmapped one is a
/// fault, and a task killed meanwhile reports its own end. Both are audited and
/// the instance goes on, as the kernel ignores its own failed store.
fn native_publish_tid(host_pid: usize, user_tid: usize, tid: u32, cell: &[u8]) {
    match store_tracee_tid(host_pid, user_tid, tid) {
        Ok(true) => {
            write_all(b"GINUX_NATIVE: ");
            write_all(cell);
            write_all(b"-tid virtual-tid=");
            write_u64(tid as u64);
            write_all(b"\n");
        }
        Ok(false) => {}
        Err(()) => {
            write_all(b"GINUX_NATIVE_PROCESS_AUDIT: tid store failed virtual-tid=");
            write_u64(tid as u64);
            write_all(b"\n");
        }
    }
}

/// Answer a call with `EFAULT` because its result, which names things of the
/// host, could not be translated: while the call ran, another thread unmapped
/// the buffer or hid the memory. The caller must not take the host's values
/// for its own. Nothing Ginux recorded depends on them.
fn native_result_out_of_reach(host_pid: usize, registers: &mut UserRegs) -> bool {
    write_all(b"GINUX_NATIVE_PROCESS_AUDIT: result out of reach syscall=");
    write_u64(registers.orig_rax);
    write_all(b" result=-");
    write_u64(EFAULT as u64);
    write_all(b"\n");
    registers.rax = (-EFAULT) as u64;
    ptrace(PTRACE_SETREGS, host_pid, 0, registers as *const _ as usize) >= 0
}

/// Turn the replayed call at its entry stop into an `EFAULT`: the program hid
/// its memory since the call was read, so its translated path cannot be put
/// into the replay's own mapping.
fn native_refuse_replay(task: &mut NativeSupervisorTask, registers: &mut UserRegs) {
    registers.orig_rax = u64::MAX;
    task.override_exit = true;
    task.override_result = -EFAULT;
}

/// End the program of `task` and every other one that shares its descriptor
/// table. Their children and the rest of the instance go on.
fn native_end_descriptor_holders(
    tasks: &[Option<NativeSupervisorTask>; 128],
    task: NativeSupervisorTask,
) {
    write_all(b"GINUX_NATIVE_PROCESS_AUDIT: action=kill reason=received-descriptors-out-of-reach virtual-pid=");
    write_u64(task.virtual_id.pid as u64);
    write_all(b"\n");
    for holder in tasks.iter().flatten() {
        if holder.tracing && holder.descriptor_table == task.descriptor_table {
            let _ = unsafe { syscall2(SYS_KILL, holder.host_pid, SIGKILL) };
        }
    }
}

fn process_native_fail(instance: &mut Instance, _root_pid: usize, reason: &[u8]) -> ! {
    // Every caller runs after PTRACE_SETOPTIONS set PTRACE_O_EXITKILL, which
    // fork, vfork and clone children inherit, so the exit below kills every
    // tracee. No kill or reap of its own: the root may already be reaped (its
    // pid free for reuse), and traced threads may still hold its group open.
    instance_fail(instance, reason)
}

struct HostBlock {
    descriptor: usize,
    len: u64,
}

/// Partition the devices gate and the block benchmark place on the backing file.
const BLOCK_PARTITION_START: u64 = 1024;
const BLOCK_PARTITION_LEN: u64 = 2048;

impl HostBlock {
    /// Wraps an open backing file, taking its length from `fstat`. Fails with
    /// `stat_reason` if the size cannot be read and with `size_reason` if the
    /// file does not cover the partition, before anything is written to it.
    fn open(descriptor: usize, stat_reason: &[u8], size_reason: &[u8]) -> Self {
        // struct stat on x86_64 is 144 bytes; st_size is the 64-bit field at
        // byte offset 48.
        let mut stat = [0u64; 18];
        if unsafe { syscall2(SYS_FSTAT, descriptor, stat.as_mut_ptr() as usize) } != 0 {
            device_fail(stat_reason);
        }
        let len = stat[6];
        if len < BLOCK_PARTITION_START + BLOCK_PARTITION_LEN {
            device_fail(size_reason);
        }
        Self { descriptor, len }
    }
}

impl BlockBackend for HostBlock {
    fn len(&self) -> u64 {
        self.len
    }

    fn read_at(&mut self, offset: u64, output: &mut [u8]) -> Result<(), DeviceError> {
        let result = unsafe {
            syscall4(
                SYS_PREAD64,
                self.descriptor,
                output.as_mut_ptr() as usize,
                output.len(),
                offset as usize,
            )
        };
        if result == output.len() as isize {
            Ok(())
        } else {
            Err(DeviceError::Backend)
        }
    }

    fn write_at(&mut self, offset: u64, input: &[u8]) -> Result<(), DeviceError> {
        let result = unsafe {
            syscall4(
                SYS_PWRITE64,
                self.descriptor,
                input.as_ptr() as usize,
                input.len(),
                offset as usize,
            )
        };
        if result == input.len() as isize {
            Ok(())
        } else {
            Err(DeviceError::Backend)
        }
    }

    fn flush(&mut self) -> Result<(), DeviceError> {
        if unsafe { syscall1(SYS_FSYNC, self.descriptor) } == 0 {
            Ok(())
        } else {
            Err(DeviceError::Backend)
        }
    }

    fn close(&mut self) -> Result<(), DeviceError> {
        if unsafe { syscall1(SYS_CLOSE_HOST, self.descriptor) } == 0 {
            Ok(())
        } else {
            Err(DeviceError::Backend)
        }
    }
}

fn devices_main(config_path: *const u8, block_path: *const u8) -> ! {
    let config = load_config(config_path);
    let instance_id = 6u64;
    let mut registry: DeviceRegistry<8, 8> = DeviceRegistry::new();
    let specifications = [
        (b"console".as_slice(), DeviceKind::Console, 1u64),
        (b"null".as_slice(), DeviceKind::Null, 2),
        (b"zero".as_slice(), DeviceKind::Zero, 3),
        (b"random".as_slice(), DeviceKind::Random, 4),
        (b"block0".as_slice(), DeviceKind::Block, 100),
        (b"net0".as_slice(), DeviceKind::Network, 200),
    ];
    for (name, kind, backend) in specifications {
        if text_list_contains(config.devices.as_slice(), name)
            && registry
                .assign(
                    instance_id,
                    backend,
                    DeviceName::new(name).unwrap_or_else(|_| device_fail(b"invalid device name")),
                    kind,
                )
                .is_err()
        {
            device_fail(b"device assignment failed");
        }
    }
    if !text_list_contains(config.storage.as_slice(), b"block0")
        || config.network_backend != ginux_instance::NetworkBackend::Mediated
    {
        device_fail(b"required normalized assignment missing");
    }
    let mut visible = [DeviceName::new(b"unused").unwrap(); 8];
    let visible_count = registry.visible(instance_id, &mut visible);
    if visible_count != 6 {
        device_fail(b"unexpected device projection");
    }
    line(b"GINUX_DEVICES: visible=console,null,zero,random,block0,net0 unassigned=hidden");

    let zero = registry
        .open(instance_id, b"zero")
        .unwrap_or_else(|_| device_fail(b"zero open failed"));
    let mut zeros = [1u8; 16];
    if registry.read(
        instance_id,
        zero,
        &mut zeros,
        &mut crate::device_hooks::HostEntropy,
    ) != Ok(16)
        || zeros != [0; 16]
    {
        device_fail(b"zero read failed");
    }
    let console = registry
        .open(instance_id, b"console")
        .unwrap_or_else(|_| device_fail(b"console open failed"));
    let mut window = [0u8; 8];
    if registry
        .ioctl(instance_id, console, IOCTL_CONSOLE_GET_SIZE, &mut window)
        .is_err()
        || registry
            .ioctl(instance_id, console, 0xdead, &mut [])
            .is_ok()
        || registry.map(instance_id, console).is_ok()
    {
        device_fail(b"ioctl or mapping policy failed");
    }
    line(b"GINUX_DEVICES: handles=virtual pseudo=PASS ioctl-unknown=denied mmap=denied");

    let host_descriptor =
        unsafe { syscall4(SYS_OPENAT_HOST, AT_FDCWD, block_path as usize, O_RDWR, 0) };
    if host_descriptor < 0 {
        device_fail(b"block backend open failed");
    }
    let backend = HostBlock::open(
        host_descriptor as usize,
        b"block backend stat failed",
        b"block backend smaller than partition",
    );
    let mut partition = Partition::new(backend, BLOCK_PARTITION_START, BLOCK_PARTITION_LEN, false)
        .unwrap_or_else(|_| device_fail(b"partition creation failed"));
    if partition.write_at(0, b"GINUX-BLOCK").is_err() || partition.flush().is_err() {
        device_fail(b"partition write failed");
    }
    let mut block_value = [0u8; 11];
    if partition.read_at(0, &mut block_value).is_err()
        || &block_value != b"GINUX-BLOCK"
        || partition.write_at(2047, b"xx").is_ok()
    {
        device_fail(b"partition confinement failed");
    }
    if partition.close().is_err() {
        device_fail(b"partition close failed");
    }
    line(b"GINUX_BLOCK: backend=file partition=1024:2048 rw=PASS flush=PASS bounds=denied");

    let mut network: IsolatedNetwork<4> = IsolatedNetwork::new();
    if network.send(b"instance-packet").is_err() {
        device_fail(b"network send failed");
    }
    let mut packet = [0u8; 64];
    if network.receive(&mut packet) != Ok(15)
        || &packet[..15] != b"instance-packet"
        || network.control(1).is_ok()
    {
        device_fail(b"network mediation failed");
    }
    network.close();
    line(
        b"GINUX_NETWORK: backend=isolated-queue send=PASS receive=PASS control=denied host-fd=none",
    );

    if registry.assign(
        7,
        100,
        DeviceName::new(b"otherdisk").unwrap(),
        DeviceKind::Block,
    ) != Err(DeviceError::AssignmentConflict)
    {
        device_fail(b"exclusive conflict accepted");
    }
    registry.revoke(instance_id);
    if registry
        .assign(
            7,
            100,
            DeviceName::new(b"otherdisk").unwrap(),
            DeviceKind::Block,
        )
        .is_err()
        || registry.write(instance_id, console, b"revoked").is_ok()
    {
        device_fail(b"revocation failed");
    }
    line(b"GINUX_DEVICES: conflict=denied teardown=flushed,released,reusable");
    line(b"GATE6_DEVICES: PASS");
    exit_process(0)
}

fn text_list_contains<const N: usize>(values: &[ginux_instance::Text<N>], expected: &[u8]) -> bool {
    values.iter().any(|value| value.as_bytes() == expected)
}

fn device_fail(reason: &[u8]) -> ! {
    write_all(b"GATE6_DEVICES: FAIL: ");
    line(reason);
    exit_process(1)
}

#[repr(C)]
struct Timespec {
    seconds: i64,
    nanoseconds: i64,
}

fn clock_nanoseconds(clock: usize) -> u64 {
    let mut value = Timespec {
        seconds: 0,
        nanoseconds: 0,
    };
    if unsafe { syscall2(SYS_CLOCK_GETTIME, clock, &mut value as *mut _ as usize) } != 0
        || value.seconds < 0
        || value.nanoseconds < 0
    {
        device_fail(b"benchmark clock failed");
    }
    value.seconds as u64 * 1_000_000_000 + value.nanoseconds as u64
}

fn device_bench_main(config_path: *const u8, block_path: *const u8, kind: *const u8) -> ! {
    let config = load_config(config_path);
    let repetitions = 1024u64;
    let operations = repetitions * 2;
    let (bytes, wall_ns, cpu_ns) = if c_string_equals(kind, b"block") {
        if !text_list_contains(config.storage.as_slice(), b"block0") {
            device_fail(b"block benchmark assignment missing");
        }
        let descriptor =
            unsafe { syscall4(SYS_OPENAT_HOST, AT_FDCWD, block_path as usize, O_RDWR, 0) };
        if descriptor < 0 {
            device_fail(b"benchmark block open failed");
        }
        let backend = HostBlock::open(
            descriptor as usize,
            b"benchmark block stat failed",
            b"benchmark block backend smaller than partition",
        );
        let mut partition =
            Partition::new(backend, BLOCK_PARTITION_START, BLOCK_PARTITION_LEN, false)
                .unwrap_or_else(|_| device_fail(b"benchmark partition failed"));
        let data = [0x5au8; 256];
        let mut output = [0u8; 256];
        let wall_start = clock_nanoseconds(CLOCK_MONOTONIC);
        let cpu_start = clock_nanoseconds(CLOCK_PROCESS_CPUTIME_ID);
        for iteration in 0..repetitions {
            let offset = (iteration % 8) * 256;
            if partition.write_at(offset, &data).is_err()
                || partition.read_at(offset, &mut output).is_err()
            {
                device_fail(b"benchmark block I/O failed");
            }
        }
        // Stop the clocks before close(), which flushes: the fsync is not one
        // of the measured read/write operations.
        let wall_ns = clock_nanoseconds(CLOCK_MONOTONIC) - wall_start;
        let cpu_ns = clock_nanoseconds(CLOCK_PROCESS_CPUTIME_ID) - cpu_start;
        if partition.close().is_err() {
            device_fail(b"benchmark block close failed");
        }
        (repetitions * 512, wall_ns, cpu_ns)
    } else if c_string_equals(kind, b"network") {
        if config.network_backend != ginux_instance::NetworkBackend::Mediated {
            device_fail(b"network benchmark assignment missing");
        }
        let mut network: IsolatedNetwork<2> = IsolatedNetwork::new();
        let frame = [0xabu8; 64];
        let mut output = [0u8; 64];
        let wall_start = clock_nanoseconds(CLOCK_MONOTONIC);
        let cpu_start = clock_nanoseconds(CLOCK_PROCESS_CPUTIME_ID);
        for _ in 0..repetitions {
            if network.send(&frame).is_err() || network.receive(&mut output) != Ok(64) {
                device_fail(b"benchmark network I/O failed");
            }
        }
        network.close();
        (
            repetitions * 128,
            clock_nanoseconds(CLOCK_MONOTONIC) - wall_start,
            clock_nanoseconds(CLOCK_PROCESS_CPUTIME_ID) - cpu_start,
        )
    } else {
        device_fail(b"unknown benchmark kind");
    };
    let throughput = bytes.saturating_mul(1_000_000_000) / wall_ns.max(1);
    let latency = wall_ns / operations;
    write_all(b"GINUX_BENCH: kind=");
    if c_string_equals(kind, b"block") {
        write_all(b"block");
    } else {
        write_all(b"network");
    }
    write_all(b" workload=rw-pairs repetitions=");
    write_u64(repetitions);
    write_all(b" operations=");
    write_u64(operations);
    write_all(b" bytes=");
    write_u64(bytes);
    write_all(b" wall_ns=");
    write_u64(wall_ns);
    write_all(b" cpu_ns=");
    write_u64(cpu_ns);
    write_all(b" throughput_Bps=");
    write_u64(throughput);
    write_all(b" latency_ns_per_op=");
    write_u64(latency);
    write_all(b" environment=rocky10-x86_64-qemu-tcg\n");
    line(b"GINUX_BENCH: PASS");
    exit_process(0)
}

struct HostRootfs {
    descriptor: usize,
}

impl BaseReader for HostRootfs {
    fn read_at(&mut self, offset: u64, output: &mut [u8]) -> Result<(), VfsError> {
        let result = unsafe {
            syscall4(
                SYS_PREAD64,
                self.descriptor,
                output.as_mut_ptr() as usize,
                output.len(),
                offset as usize,
            )
        };
        if result == output.len() as isize {
            Ok(())
        } else {
            Err(VfsError::Io)
        }
    }
}

fn vfs_main(config_path: *const u8, rootfs_path: *const u8, index_path: *const u8) -> ! {
    const OVERLAY_VALUE: &[u8] = b"instance-local";
    let config = load_config(config_path);
    let mut instance = Instance::create(config);
    if instance.start().is_err() {
        instance_fail(&mut instance, b"invalid start transition");
    }
    let index_length =
        read_index(index_path).unwrap_or_else(|reason| instance_fail(&mut instance, reason));
    let index_bytes = unsafe {
        core::slice::from_raw_parts(
            core::ptr::addr_of!(VFS_INDEX_BYTES).cast::<u8>(),
            index_length,
        )
    };
    let index = match Index::new(index_bytes) {
        Ok(index) => index,
        Err(_) => instance_fail(&mut instance, b"invalid VFS index"),
    };
    let descriptor =
        unsafe { syscall4(SYS_OPENAT_HOST, AT_FDCWD, rootfs_path as usize, O_RDONLY, 0) };
    if descriptor < 0 {
        instance_fail(&mut instance, b"rootfs open failed");
    }
    let reader = HostRootfs {
        descriptor: descriptor as usize,
    };
    let mut vfs: VirtualFs<'_, HostRootfs, 8, 4096, 8> = VirtualFs::new(index, reader);

    let os_fd = match vfs.open(b"/etc/os-release", O_READ) {
        Ok(value) => value,
        Err(_) => vfs_fail(
            &mut instance,
            &mut vfs,
            descriptor as usize,
            b"os-release lookup failed",
        ),
    };
    let mut os_release = [0u8; 512];
    let os_length = match vfs.read(os_fd, &mut os_release) {
        Ok(value) => value,
        Err(_) => vfs_fail(
            &mut instance,
            &mut vfs,
            descriptor as usize,
            b"os-release read failed",
        ),
    };
    let _ = vfs.close(os_fd);
    if !contains(&os_release[..os_length], b"Rocky Linux") {
        vfs_fail(
            &mut instance,
            &mut vfs,
            descriptor as usize,
            b"Rocky identity missing",
        );
    }

    let bash_fd = match vfs.open(b"/usr/bin/bash", O_READ) {
        Ok(value) => value,
        Err(_) => vfs_fail(
            &mut instance,
            &mut vfs,
            descriptor as usize,
            b"bash lookup failed",
        ),
    };
    let mut magic = [0u8; 4];
    if vfs.read(bash_fd, &mut magic) != Ok(4) || &magic != b"\x7fELF" {
        vfs_fail(
            &mut instance,
            &mut vfs,
            descriptor as usize,
            b"bash ELF read failed",
        );
    }
    let _ = vfs.close(bash_fd);

    let overlay_fd = match vfs.open(b"/ginux-overlay-proof", O_READ | O_WRITE | O_CREATE) {
        Ok(value) => value,
        Err(_) => vfs_fail(
            &mut instance,
            &mut vfs,
            descriptor as usize,
            b"overlay create failed",
        ),
    };
    if vfs.write(overlay_fd, OVERLAY_VALUE) != Ok(OVERLAY_VALUE.len()) {
        vfs_fail(
            &mut instance,
            &mut vfs,
            descriptor as usize,
            b"overlay write failed",
        );
    }
    let _ = vfs.close(overlay_fd);

    write_all(b"GINUX_VFS: root=");
    line(config.root.as_bytes());
    line(b"GINUX_VFS: base=/etc/os-release identity=Rocky-Linux");
    line(b"GINUX_VFS: base=/usr/bin/bash format=ELF64-x86_64");
    write_all(b"GINUX_VFS: overlay=/ginux-overlay-proof value=");
    line(OVERLAY_VALUE);
    line(b"GINUX_VFS: managed-host-paths=unexposed managed-host-fds=unexposed");
    vfs.teardown();
    let _ = unsafe { syscall1(SYS_CLOSE_HOST, descriptor as usize) };
    if instance.task_exited(true).is_err() {
        instance_fail(&mut instance, b"invalid task-exit transition");
    }
    line(b"GINUX_VFS: teardown overlay-files=0 descriptors=0");
    line(b"GINUX_VFS_CHECK: PASS");
    exit_process(0)
}

fn vfs_fail(
    instance: &mut Instance,
    vfs: &mut VirtualFs<'_, HostRootfs, 8, 4096, 8>,
    descriptor: usize,
    reason: &[u8],
) -> ! {
    vfs.teardown();
    let _ = unsafe { syscall1(SYS_CLOSE_HOST, descriptor) };
    instance_fail(instance, reason)
}

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    needle.is_empty()
        || haystack
            .windows(needle.len())
            .any(|window| window == needle)
}

fn contract_label(config: &ginux_instance::InstanceConfig) -> &[u8] {
    if config.contract_recipe_version == 0 {
        config.contract_profile.as_bytes()
    } else {
        b"self-contained-v1"
    }
}

fn native_main(
    config_path: *const u8,
    root_path: *const u8,
    mode: usize,
    hook_index: Option<usize>,
) -> ! {
    // `host_root_is_real` caches its answer; read it here, where `/proc` is
    // still reachable. The tracee asks again after `chroot`, where it is not.
    let _ = host_root_is_real();
    let config = load_config(config_path);
    let contract = config
        .effective_contract()
        .unwrap_or_else(|error| config_rejected(error));
    if hook_index.is_some_and(|index| index >= config.pre_boot_hooks.as_slice().len()) {
        config_rejected(ginux_instance::ConfigError::InvalidValue);
    }
    print_instance_start_summary(&config);
    let systemd_contract = matches!(
        config.contract_profile.as_bytes(),
        b"gate9-systemd-v1" | b"strict-v1"
    ) || (config.contract_recipe_version != 0
        && config.init.as_bytes() == b"/sbin/init");
    let mode = if mode == 0 && systemd_contract {
        3
    } else {
        mode
    };
    let direct_yield = config.dispatch_mode == DispatchMode::Selective
        && contract.syscall_rule(24).is_some_and(|rule| {
            rule.operation.direct_safe && rule.action == ContractAction::Mediate
        });
    let mut instance = Instance::create(config);
    if instance.start().is_err() {
        instance_fail(&mut instance, b"invalid native start transition");
    }
    // Before any descriptor is opened here, which would take the number of
    // a closed standard stream.
    if let Some(reason) = standard_stream_refusal() {
        instance_fail(&mut instance, reason);
    }
    // Create the result file now, with the caller's identity: the supervisor
    // gives that identity up before the workload runs and keeps only the
    // descriptor. The tracee closes its copy before anything else.
    native_result::open();
    let root_descriptor = unsafe {
        syscall4(
            SYS_OPENAT_HOST,
            AT_FDCWD,
            root_path as usize,
            O_RDONLY | O_DIRECTORY_HOST,
            0,
        )
    };
    if root_descriptor < 0 {
        instance_fail(&mut instance, b"native root open failed");
    }
    let child = unsafe { syscall0(SYS_FORK) };
    if child < 0 {
        instance_fail(&mut instance, b"native tracee fork failed");
    }
    if child == 0 {
        native_tracee(root_path, mode, hook_index, &config, direct_yield);
    }
    if let Some(index) = hook_index {
        write_all(b"GINUX_HOOK_AUDIT: action=start index=");
        write_u64(index as u64);
        write_all(b" context=instance mediated=true uid=");
        write_u64(config.access_uid);
        write_all(b" gid=");
        write_u64(config.access_gid);
        write_all(b"\n");
    }
    supervise_native(
        child as usize,
        &mut instance,
        mode,
        root_descriptor as usize,
        contract,
        hook_index.is_some(),
        direct_yield,
    )
}

fn native_tracee(
    root_path: *const u8,
    mode: usize,
    hook_index: Option<usize>,
    config: &InstanceConfig,
    direct_yield: bool,
) -> ! {
    static ROOT: &[u8] = b"/\0";
    static BASH: &[u8] = b"/usr/bin/bash\0";
    static ARG1: &[u8] = b"--noprofile\0";
    static ARG2: &[u8] = b"--norc\0";
    static ARG3: &[u8] = b"-c\0";
    static SH: &[u8] = b"/bin/sh\0";
    static COMMAND: &[u8] = b"printf 'GINUX_NATIVE_SHELL: PASS\\n'\0";
    static HOLD_COMMAND: &[u8] = b"printf 'GINUX_NATIVE_HOLD: READY\\n'; while :; do :; done\0";
    static PROBE_COMMAND: &[u8] = b"if : > /tmp/ginux-mutation; then exit 90; else printf 'GINUX_BALANCED_MUTATION: BLOCKED\\n'; fi; if exec 9<>/dev/tcp/127.0.0.1/9; then exit 91; else printf 'GINUX_BALANCED_NETWORK: BLOCKED\\n'; fi\0";
    static ENV_PATH: &[u8] = b"PATH=/usr/bin:/bin\0";
    static ENV_HOME: &[u8] = b"HOME=/\0";
    static ENV_LOCALE: &[u8] = b"LC_ALL=C\0";
    static HOST_DEV_NULL: &[u8] = b"/dev/null\0";

    // Inherit nothing beyond the standard streams, at any descriptor number:
    // a descriptor left open to a host directory would anchor paths outside
    // the root, and the supervisor's instance-root and result descriptors
    // are its own. The protected null and console descriptors are made after.
    if unsafe {
        syscall3(
            ginux_core::SYS_CLOSE_RANGE as usize,
            3,
            u32::MAX as usize,
            0,
        )
    } < 0
    {
        native_tracee_setup_fail(127);
    }
    if !memory_cgroup::join() {
        write_all(b"GINUX_MEMORY_CGROUP: result=failed\n");
        native_tracee_setup_fail(119);
    }
    let null_fd = unsafe {
        syscall4(
            SYS_OPENAT_HOST,
            AT_FDCWD,
            HOST_DEV_NULL.as_ptr() as usize,
            O_RDWR,
            0,
        )
    };
    if null_fd < 0 {
        native_tracee_setup_fail(119);
    }
    let protected_null = unsafe { syscall3(SYS_FCNTL_HOST, null_fd as usize, 0, INSTANCE_NULL_FD) };
    let _ = unsafe { syscall1(SYS_CLOSE_HOST, null_fd as usize) };
    if protected_null != INSTANCE_NULL_FD as isize {
        native_tracee_setup_fail(119);
    }
    let protected_console = unsafe { syscall3(SYS_FCNTL_HOST, 0, 0, INSTANCE_CONSOLE_FD) };
    if protected_console != INSTANCE_CONSOLE_FD as isize {
        native_tracee_setup_fail(119);
    }

    if unsafe { syscall1(SYS_CHROOT, root_path as usize) } < 0 {
        native_tracee_setup_fail(120);
    }
    if unsafe { syscall1(SYS_CHDIR, ROOT.as_ptr() as usize) } < 0 {
        native_tracee_setup_fail(121);
    }
    if unsafe { syscall4(SYS_PTRACE, PTRACE_TRACEME, 0, 0, 0) } < 0 {
        native_tracee_setup_fail(122);
    }
    let host_identity = managed_host_identity();
    if host_identity.drop_root {
        if unsafe { syscall2(SYS_SETGROUPS, 0, 0) } < 0 {
            native_tracee_setup_fail(123);
        }
        if unsafe { syscall1(SYS_SETGID, host_identity.gid) } < 0 {
            native_tracee_setup_fail(124);
        }
        if unsafe { syscall1(SYS_SETUID, host_identity.uid) } < 0 {
            native_tracee_setup_fail(125);
        }
    }
    // After chroot, which needs CAP_SYS_CHROOT, and after any uid change.
    if !drop_capabilities() {
        native_tracee_setup_fail(129);
    }
    if unsafe { syscall5(SYS_PRCTL, PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) } < 0 {
        native_tracee_setup_fail(126);
    }
    // Give the parent a stop at which it can enable PTRACE_O_TRACESECCOMP
    // before this process installs the mandatory all-syscall trace filter.
    let self_pid = unsafe { syscall0(39) };
    if self_pid <= 0 || unsafe { syscall2(SYS_KILL, self_pid as usize, SIGSTOP) } < 0 {
        native_tracee_setup_fail(127);
    }
    let notify_yield = !direct_yield
        && config.effective_contract().is_ok_and(|contract| {
            contract
                .syscall_rule(24)
                .is_some_and(|rule| rule.action == ContractAction::Mediate)
        });
    let filter_result = install_trace_filter(direct_yield, notify_yield);
    if (notify_yield && filter_result != 3) || (!notify_yield && filter_result != 0) {
        native_tracee_setup_fail(128);
    }
    let bash_argv = [
        BASH.as_ptr(),
        ARG1.as_ptr(),
        ARG2.as_ptr(),
        ARG3.as_ptr(),
        match mode {
            1 => HOLD_COMMAND.as_ptr(),
            2 => PROBE_COMMAND.as_ptr(),
            _ => COMMAND.as_ptr(),
        },
        core::ptr::null(),
    ];
    let mut configured_init = [0u8; 129];
    copy_c_string(config.init.as_bytes(), &mut configured_init);
    let mut configured_args = [[0u8; 129]; 7];
    let mut configured_argv = [core::ptr::null::<u8>(); 9];
    configured_argv[0] = configured_init.as_ptr();
    for (index, argument) in config.args.as_slice().iter().enumerate() {
        copy_c_string(argument.as_bytes(), &mut configured_args[index]);
        configured_argv[index + 1] = configured_args[index].as_ptr();
    }
    let mut configured_environment = [[0u8; 257]; 8];
    let mut environment = [core::ptr::null::<u8>(); 12];
    environment[0] = ENV_PATH.as_ptr();
    environment[1] = ENV_HOME.as_ptr();
    environment[2] = ENV_LOCALE.as_ptr();
    for (index, variable) in config.environment.as_slice().iter().enumerate() {
        copy_c_string(variable.as_bytes(), &mut configured_environment[index]);
        environment[index + 3] = configured_environment[index].as_ptr();
    }
    let mut hook_command = [0u8; 513];
    let hook_argv = if let Some(index) = hook_index {
        copy_c_string(
            config.pre_boot_hooks.as_slice()[index].as_bytes(),
            &mut hook_command,
        );
        [
            SH.as_ptr(),
            ARG3.as_ptr(),
            hook_command.as_ptr(),
            core::ptr::null(),
        ]
    } else {
        [core::ptr::null(); 4]
    };
    unsafe {
        syscall3(
            SYS_EXECVE,
            if hook_index.is_some() {
                SH.as_ptr() as usize
            } else if mode == 3 {
                configured_init.as_ptr() as usize
            } else {
                BASH.as_ptr() as usize
            },
            if hook_index.is_some() {
                hook_argv.as_ptr() as usize
            } else if mode == 3 {
                configured_argv.as_ptr() as usize
            } else {
                bash_argv.as_ptr() as usize
            },
            environment.as_ptr() as usize,
        );
        syscall1(SYS_EXIT_HOST, 127);
    }
    loop {
        core::hint::spin_loop();
    }
}

fn copy_c_string(source: &[u8], destination: &mut [u8]) {
    if source.len() >= destination.len() {
        native_tracee_setup_fail(118);
    }
    destination[..source.len()].copy_from_slice(source);
    destination[source.len()] = 0;
}

fn native_tracee_setup_fail(code: usize) -> ! {
    unsafe { syscall1(SYS_EXIT_HOST, code) };
    loop {
        core::hint::spin_loop();
    }
}

#[derive(Clone, Copy)]
struct NativeSupervisorTask {
    host_pid: usize,
    // The task-table slot is the replay identity: one live task per slot, so
    // the private pathname mapping address can be reused when the slot is.
    // A successful exec from a still-live shared address space retains the
    // mapping there; the supervisor then replaces that slot's own mapping if
    // it meets it again (see abandoned_path_slots).
    path_snapshot_slot: usize,
    clone_call: native_clone::Pending,
    network_call: native_network::Pending,
    path_call: native_path::Pending,
    filesystem_lease: ginux_fs_policy::namespace_commit::Lease,
    filesystem_wait: ginux_fs_policy::namespace_commit::Lease,
    replay_signal_mask: NativeReplaySignalMask,
    lifetime_pidfd: isize,
    virtual_id: TaskId,
    start_ticks: u64,
    // A CLONE or VFORK event shares the caller's address space. Private replay
    // mappings can disappear with an ordinary forked task, but a shared-VM
    // task cannot leave one behind for a sibling.
    shared_vm: bool,
    // What a fork or clone that was let through is creating, until it is in
    // the process table.
    creating_task: Option<NewTask>,
    awaiting_exit: bool,
    override_exit: bool,
    override_result: i64,
    // The admitted call now running on the host and the rule that admitted
    // it, and the call the kernel left a restart block for (see
    // NativeRestartBlock).
    entry_call: Option<NativeRestartBlock>,
    restart_block: Option<NativeRestartBlock>,
    pending_console_open: bool,
    pending_console_duplicate: i8,
    pending_console_cloexec: bool,
    pending_device_arguments: Option<[u64; 3]>,
    // A duplicate onto a protected descriptor runs as F_GETFD of its source.
    pending_protected_duplicate: bool,
    // A duplicate of a virtual descriptor onto a number of the caller's
    // choice runs as dup3 of the null device (NativeVirtualKernelFd).
    pending_virtual_duplicate: bool,
    // The supervisor itself made the virtual descriptor the call returns.
    virtual_descriptor_made: bool,
    // The supervisor's own duplicate of the open file a reopen through
    // /dev/fd/N with O_TRUNC truncates once its copy exists, or -1
    // (native_reopen_copy).
    pending_reopen_truncate: isize,
    // Index into the supervisor-owned descriptor table pool. CLONE_FILES
    // tasks use the same entry rather than copied state.
    descriptor_table: usize,
    // Table whose mutation barrier this task currently owns, or usize::MAX.
    descriptor_barrier: usize,
    // Destination of an in-flight `pipe` (22) or `pipe2` (293): the pair the
    // host wrote there is mirrored into `pipe_fds` at the exit stop.
    pipefd_address: usize,
    // A forked (non-shared-VM) child's `CLONE_CHILD_SETTID` cell: the host
    // tid the kernel stored in the child's private copy becomes the virtual
    // tid at the child's initial stop.
    child_tid: usize,
    // The list of robust locks this task registered, or 0. As in the kernel a
    // new task has none, and a successful exec drops it. A task that ends has
    // the rest of that list here (see robust_list).
    robust_list: u64,
    robust_walk: Option<ginux_process::robust_list::Walk>,
    pending_socket_duplicate: i16,
    pending_socket_cloexec: bool,
    pending_socket_family: u16,
    pending_socket_type: u8,
    pending_getsockname: usize,
    cgroup_procs_fds: [u64; NATIVE_PROC_FD_LIMIT / 64],
    pending_cgroup_procs_open: bool,
    capability_bounding: u64,
    personality: u64,
    seccomp_filtered: bool,
    pending_mountinfo_open: bool,
    mountinfo_fd: i64,
    pending_recvmsg: usize,
    scm_rights_cleanup: NativeScmRightsCleanup,
    pending_peercred: usize,
    // The result buffer of an admitted stat-family call whose owner is
    // translated at its exit (see native_rewrite_owner): a struct statx when
    // pending_statx, otherwise a struct stat.
    pending_stat: usize,
    pending_statx: bool,
    // An in-flight timer_create counted in the instance's timers.
    pending_timer: bool,
    close_range_first: i64,
    close_range_last: i64,
    close_range_split: NativeCloseRangeSplit,
    syscall: u64,
    translated_rdi: u64,
    waitid_info: u64,
    waitid_selector: u64,
    initial_stop_pending: bool,
    initial_exec_pending: bool,
    job_stop_pending: bool,
    job_stopped: bool,
    tracing: bool,
    limits: [[u64; 2]; 16],
}

/// An admitted call the kernel interrupted with ERESTART_RESTARTBLOCK (a
/// timed poll, nanosleep, relative clock_nanosleep or timed futex wait that a
/// signal or a stop interrupted). When no handler runs, Linux resumes it at
/// the task's next entry as restart_syscall, which continues the call from
/// the kernel's restart block. That entry is admitted as the continuation of
/// this call under the rule that admitted it; any other entry first ends the
/// continuation (a handler's calls, its rt_sigreturn included: after a
/// handler Linux returns EINTR instead), and restart_syscall is never
/// admitted on its own.
#[derive(Clone, Copy)]
struct NativeRestartBlock {
    syscall: u64,
    rule: EffectiveRule,
    // The instruction after the interrupted `syscall`, where Linux's restart
    // re-enters (it rewinds the frame by the 2-byte instruction).
    rip: u64,
}

/// The calls whose interruption leaves a restart block: poll, nanosleep,
/// futex (a timed wait) and clock_nanosleep (a relative sleep).
const fn native_restart_block_call(syscall: u64) -> bool {
    matches!(syscall, 7 | 35 | 202 | 230)
}

const SYS_RESTART_SYSCALL: u64 = 219;
const ERESTART_RESTARTBLOCK: i64 = -516;

#[derive(Clone, Copy)]
struct NativeScmRightsCleanup {
    active: bool,
    fds: [i32; native_network::MAX_RECEIVED_RIGHTS],
    count: usize,
    current: usize,
    rip: u64,
    arguments: [u64; 6],
}

#[derive(Clone, Copy)]
struct NativeReplaySignalMask {
    caller: u64,
    active: bool,
    blocked: bool,
}

const EMPTY_REPLAY_SIGNAL_MASK: NativeReplaySignalMask = NativeReplaySignalMask {
    caller: 0,
    active: false,
    blocked: false,
};

fn native_signal_mask_set(host_pid: usize, mask: u64) -> bool {
    ptrace(
        supervisor::PTRACE_SETSIGMASK,
        host_pid,
        core::mem::size_of_val(&mask),
        &mask as *const _ as usize,
    ) >= 0
}

fn native_signal_mask_get_and_block(host_pid: usize, caller: &mut u64) -> bool {
    const PTRACE_GETSIGMASK: usize = 0x420a;
    let read = ptrace(
        PTRACE_GETSIGMASK,
        host_pid,
        core::mem::size_of_val(caller),
        caller as *mut _ as usize,
    );
    // A task killed out of its stop needs no mask: it never runs again.
    if read < 0 && read != -ESRCH as isize {
        return false;
    }
    native_signal_mask_set(host_pid, u64::MAX)
}

fn native_replay_signal_begin(host_pid: usize, state: &mut NativeReplaySignalMask) -> bool {
    if state.active {
        return false;
    }
    let mut caller = 0;
    if !native_signal_mask_get_and_block(host_pid, &mut caller) {
        return false;
    }
    *state = NativeReplaySignalMask {
        caller,
        active: true,
        blocked: true,
    };
    true
}

fn native_replay_signal_enter_call(host_pid: usize, state: &mut NativeReplaySignalMask) -> bool {
    if !state.active || !state.blocked || !native_signal_mask_set(host_pid, state.caller) {
        return false;
    }
    state.blocked = false;
    true
}

fn native_replay_signal_enter_private(host_pid: usize, state: &mut NativeReplaySignalMask) -> bool {
    if !state.active || state.blocked || !native_signal_mask_set(host_pid, u64::MAX) {
        return false;
    }
    state.blocked = true;
    true
}

fn native_replay_signal_finish(host_pid: usize, state: &mut NativeReplaySignalMask) -> bool {
    if !state.active || !state.blocked || !native_signal_mask_set(host_pid, state.caller) {
        return false;
    }
    *state = EMPTY_REPLAY_SIGNAL_MASK;
    true
}

const EMPTY_SCM_RIGHTS_CLEANUP: NativeScmRightsCleanup = NativeScmRightsCleanup {
    active: false,
    fds: [-1; native_network::MAX_RECEIVED_RIGHTS],
    count: 0,
    current: 0,
    rip: 0,
    arguments: [0; 6],
};

#[derive(Clone, Copy)]
struct NativeDescriptorTable {
    in_use: bool,
    generation: u64,
    console_fd: i64,
    console_fds: [u64; NATIVE_PROC_FD_LIMIT / 64],
    // Descriptors pipe2 created, until they are closed, replaced or dropped
    // by exec. Numbers past the bitmap are not followed.
    pipe_fds: [u64; NATIVE_PROC_FD_LIMIT / 64],
    // Close-on-exec flags are meaningful only for console_fds and pipe_fds
    // entries.
    cloexec: [u64; NATIVE_PROC_FD_LIMIT / 64],
    socket_aliases: [NativeSocketAlias; NATIVE_SOCKET_FD_LIMIT],
    // Host PID of the tracee executing a descriptor-table mutation.
    mutation_owner: usize,
}

const EMPTY_NATIVE_DESCRIPTOR_TABLE: NativeDescriptorTable = NativeDescriptorTable {
    in_use: false,
    generation: 0,
    console_fd: -1,
    console_fds: [0; NATIVE_PROC_FD_LIMIT / 64],
    pipe_fds: [0; NATIVE_PROC_FD_LIMIT / 64],
    cloexec: [0; NATIVE_PROC_FD_LIMIT / 64],
    socket_aliases: [EMPTY_SOCKET_ALIAS; NATIVE_SOCKET_FD_LIMIT],
    mutation_owner: 0,
};

fn native_descriptor_barrier_syscall(syscall: u64, has_write_deny: bool) -> bool {
    matches!(
        syscall,
        2 | 3
            | 16
            | 32
            | 33
            | 47
            | 56
            | 57
            | 58
            | 59
            | 72
            | 81
            | 85
            | 91
            | 190
            | 199
            | 257..=269
            | 280
            | 292
            | 293
            | SYS_PIPE
            | 299
            | 316
            | 332
            | 435..=437
            | 439
            | 452
    ) || (has_write_deny && matches!(syscall, 77 | 190 | 199 | 285))
}

#[derive(Clone, Copy)]
struct NativeRetiredCredential {
    host_pid: usize,
    virtual_pid: u32,
    uid: u32,
    gid: u32,
    lifetime_pidfd: isize,
}

const EMPTY_RETIRED_CREDENTIAL: NativeRetiredCredential = NativeRetiredCredential {
    host_pid: 0,
    virtual_pid: 0,
    uid: 0,
    gid: 0,
    lifetime_pidfd: -1,
};

#[derive(Clone, Copy)]
struct NativeSocketObject {
    in_use: bool,
    references: u16,
    address_family: u16,
    protocol: u8,
    source_bound: bool,
    internal_port: u16,
    external_port: u16,
    netlink_sequences: [u32; 4],
    netlink_count: usize,
}

#[derive(Clone, Copy)]
struct NativeSocketAlias {
    fd: i64,
    object: u16,
    close_on_exec: bool,
}

/// A descriptor that names a virtual /proc or /sys file. The records belong
/// to a descriptor table, as the kernel's own entries do: `owner` is what
/// native_virtual_fd_owner gives for the table, or 0 for a free record.
///
/// An open gives a number from VIRTUAL_KERNEL_FD_BASE on, which the kernel
/// does not know. A duplicate onto a number of the program's choice occupies
/// that number in the kernel as well, with a copy of the null device
/// (`placeholder`): the kernel then closes what the number named before,
/// gives the number to nothing else while the record lives, and copies,
/// marks and closes it together with the record.
#[derive(Clone, Copy)]
struct NativeVirtualKernelFd {
    owner: usize,
    fd: i64,
    placeholder: bool,
    path: [u8; 192],
    path_len: usize,
    offset: u64,
    flags: u64,
    close_on_exec: bool,
}

#[derive(Clone, Copy)]
struct NativeVirtualDirectory {
    path: [u8; 192],
    path_len: usize,
}

const EMPTY_VIRTUAL_DIRECTORY: NativeVirtualDirectory = NativeVirtualDirectory {
    path: [0; 192],
    path_len: 0,
};

struct NativeVirtualKernelState {
    directories: [NativeVirtualDirectory; NATIVE_VIRTUAL_DIRECTORY_LIMIT],
}

impl NativeVirtualKernelState {
    const fn new() -> Self {
        Self {
            directories: [EMPTY_VIRTUAL_DIRECTORY; NATIVE_VIRTUAL_DIRECTORY_LIMIT],
        }
    }

    fn cgroup_directory_exists(&self, path: &[u8]) -> bool {
        path == b"/sys/fs/cgroup"
            || self.directories.iter().any(|directory| {
                directory.path_len == path.len() && directory.path[..directory.path_len] == *path
            })
    }

    fn create_cgroup_directory(&mut self, path: &[u8]) -> i64 {
        if path == b"/sys/fs/cgroup" || self.cgroup_directory_exists(path) {
            return -17;
        }
        if !path.starts_with(b"/sys/fs/cgroup/") || path.len() > 192 {
            return -EPERM;
        }
        let Some(separator) = path.iter().rposition(|byte| *byte == b'/') else {
            return -2;
        };
        if !self.cgroup_directory_exists(&path[..separator]) {
            return -2;
        }
        let Some(slot) = self
            .directories
            .iter_mut()
            .find(|directory| directory.path_len == 0)
        else {
            return -28;
        };
        slot.path[..path.len()].copy_from_slice(path);
        slot.path_len = path.len();
        0
    }

    fn remove_cgroup_directory(&mut self, path: &[u8]) -> i64 {
        if path == b"/sys/fs/cgroup" || !path.starts_with(b"/sys/fs/cgroup/") {
            return -EPERM;
        }
        let Some(index) = self.directories.iter().position(|directory| {
            directory.path_len == path.len() && directory.path[..directory.path_len] == *path
        }) else {
            return -2;
        };
        if self.directories.iter().any(|directory| {
            directory.path_len > path.len()
                && directory.path[..path.len()] == *path
                && directory.path[path.len()] == b'/'
        }) {
            return -39;
        }
        self.directories[index] = EMPTY_VIRTUAL_DIRECTORY;
        0
    }
}

const EMPTY_VIRTUAL_KERNEL_FD: NativeVirtualKernelFd = NativeVirtualKernelFd {
    owner: 0,
    fd: -1,
    placeholder: false,
    path: [0; 192],
    path_len: 0,
    offset: 0,
    flags: 0,
    close_on_exec: false,
};

const EMPTY_SOCKET_OBJECT: NativeSocketObject = NativeSocketObject {
    in_use: false,
    references: 0,
    address_family: 0,
    protocol: 0,
    source_bound: false,
    internal_port: 0,
    external_port: 0,
    netlink_sequences: [0; 4],
    netlink_count: 0,
};

const EMPTY_SOCKET_ALIAS: NativeSocketAlias = NativeSocketAlias {
    fd: -1,
    object: 0,
    close_on_exec: false,
};

struct NativeProcSample {
    name: [u8; 64],
    name_len: usize,
    cmdline: [u8; 256],
    cmdline_len: usize,
    state: u8,
    minflt: u64,
    cminflt: u64,
    majflt: u64,
    cmajflt: u64,
    utime: u64,
    stime: u64,
    cutime: i64,
    cstime: i64,
    priority: i64,
    nice: i64,
    threads: u64,
    starttime: u64,
    vsize: u64,
    rss_pages: i64,
}

impl NativeProcSample {
    fn name(&self) -> &[u8] {
        &self.name[..self.name_len]
    }

    fn cmdline(&self) -> &[u8] {
        &self.cmdline[..self.cmdline_len]
    }
}

/// The owner of the virtual descriptor records of descriptor table `table`.
fn native_virtual_fd_owner(table: usize) -> usize {
    table + 1
}

/// The record of descriptor `fd`, which the kernel reads as 32 bits.
fn native_virtual_kernel_fd(
    entries: &[NativeVirtualKernelFd; NATIVE_VIRTUAL_KERNEL_FD_LIMIT],
    owner: usize,
    fd: i64,
) -> Option<&NativeVirtualKernelFd> {
    let fd = i64::from(fd as u32);
    entries
        .iter()
        .find(|entry| entry.owner == owner && entry.fd == fd)
}

fn native_virtual_kernel_fd_mut(
    entries: &mut [NativeVirtualKernelFd; NATIVE_VIRTUAL_KERNEL_FD_LIMIT],
    owner: usize,
    fd: i64,
) -> Option<&mut NativeVirtualKernelFd> {
    let fd = i64::from(fd as u32);
    entries
        .iter_mut()
        .find(|entry| entry.owner == owner && entry.fd == fd)
}

fn native_virtual_kernel_close(
    entries: &mut [NativeVirtualKernelFd; NATIVE_VIRTUAL_KERNEL_FD_LIMIT],
    owner: usize,
    fd: i64,
) -> bool {
    let Some(entry) = native_virtual_kernel_fd_mut(entries, owner, fd) else {
        return false;
    };
    *entry = EMPTY_VIRTUAL_KERNEL_FD;
    true
}

fn native_virtual_kernel_clear_owner(
    entries: &mut [NativeVirtualKernelFd; NATIVE_VIRTUAL_KERNEL_FD_LIMIT],
    owner: usize,
) {
    for entry in entries.iter_mut().filter(|entry| entry.owner == owner) {
        *entry = EMPTY_VIRTUAL_KERNEL_FD;
    }
}

fn native_virtual_kernel_close_range(
    entries: &mut [NativeVirtualKernelFd; NATIVE_VIRTUAL_KERNEL_FD_LIMIT],
    owner: usize,
    first: u32,
    last: u32,
    close_on_exec: bool,
) {
    for entry in entries.iter_mut().filter(|entry| {
        entry.owner == owner && entry.fd >= i64::from(first) && entry.fd <= i64::from(last)
    }) {
        if close_on_exec {
            entry.close_on_exec = true;
        } else {
            *entry = EMPTY_VIRTUAL_KERNEL_FD;
        }
    }
}

/// Copy the records of table `parent` for its new copy `child`.
fn native_virtual_kernel_fork(
    entries: &mut [NativeVirtualKernelFd; NATIVE_VIRTUAL_KERNEL_FD_LIMIT],
    parent: usize,
    child: usize,
) -> bool {
    let snapshot = *entries;
    for inherited in snapshot.iter().filter(|entry| entry.owner == parent) {
        let Some(slot) = entries.iter_mut().find(|entry| entry.owner == 0) else {
            return false;
        };
        *slot = *inherited;
        slot.owner = child;
    }
    true
}

fn native_virtual_kernel_exec(
    entries: &mut [NativeVirtualKernelFd; NATIVE_VIRTUAL_KERNEL_FD_LIMIT],
    owner: usize,
) {
    for entry in entries
        .iter_mut()
        .filter(|entry| entry.owner == owner && entry.close_on_exec)
    {
        *entry = EMPTY_VIRTUAL_KERNEL_FD;
    }
}

fn native_virtual_kernel_allocate(
    entries: &mut [NativeVirtualKernelFd; NATIVE_VIRTUAL_KERNEL_FD_LIMIT],
    owner: usize,
    path: &[u8],
    flags: u64,
    close_on_exec: bool,
) -> Option<i64> {
    if path.len() > 192 {
        return None;
    }
    let mut candidate = VIRTUAL_KERNEL_FD_BASE;
    while entries
        .iter()
        .any(|entry| entry.owner == owner && entry.fd == candidate)
    {
        candidate = candidate.checked_add(1)?;
    }
    let slot = entries.iter_mut().find(|entry| entry.owner == 0)?;
    *slot = EMPTY_VIRTUAL_KERNEL_FD;
    slot.owner = owner;
    slot.fd = candidate;
    slot.path[..path.len()].copy_from_slice(path);
    slot.path_len = path.len();
    slot.flags = flags;
    slot.close_on_exec = close_on_exec;
    Some(candidate)
}

fn native_virtual_kernel_duplicate(
    entries: &mut [NativeVirtualKernelFd; NATIVE_VIRTUAL_KERNEL_FD_LIMIT],
    owner: usize,
    old_fd: i64,
    requested: Option<i64>,
    close_on_exec: bool,
) -> Option<i64> {
    let original = *native_virtual_kernel_fd(entries, owner, old_fd)?;
    let new_fd = requested.unwrap_or_else(|| {
        let mut candidate = VIRTUAL_KERNEL_FD_BASE;
        while entries
            .iter()
            .any(|entry| entry.owner == owner && entry.fd == candidate)
        {
            candidate += 1;
        }
        candidate
    });
    if new_fd == old_fd {
        return Some(new_fd);
    }
    if let Some(existing) = native_virtual_kernel_fd_mut(entries, owner, new_fd) {
        *existing = EMPTY_VIRTUAL_KERNEL_FD;
    }
    let slot = entries.iter_mut().find(|entry| entry.owner == 0)?;
    *slot = original;
    slot.fd = new_fd;
    slot.placeholder = false;
    slot.close_on_exec = close_on_exec;
    Some(new_fd)
}

/// Before the kernel duplicates the null device onto the target of a
/// duplicate of virtual descriptor `old_fd`: set the new record aside, with
/// no number, so that the table cannot fill up meanwhile. The caller holds
/// the descriptor barrier, so a table has at most one.
fn native_virtual_kernel_reserve(
    entries: &mut [NativeVirtualKernelFd; NATIVE_VIRTUAL_KERNEL_FD_LIMIT],
    owner: usize,
    old_fd: i64,
    close_on_exec: bool,
) -> bool {
    let Some(original) = native_virtual_kernel_fd(entries, owner, old_fd).copied() else {
        return false;
    };
    let Some(slot) = entries.iter_mut().find(|entry| entry.owner == 0) else {
        return false;
    };
    *slot = NativeVirtualKernelFd {
        fd: -1,
        placeholder: true,
        close_on_exec,
        ..original
    };
    true
}

/// After that call: the reserved record takes the number the kernel
/// returned, in place of any record the number had, or is dropped.
fn native_virtual_kernel_settle(
    entries: &mut [NativeVirtualKernelFd; NATIVE_VIRTUAL_KERNEL_FD_LIMIT],
    owner: usize,
    result: i64,
) {
    if result >= 0 {
        native_virtual_kernel_close(entries, owner, result);
    }
    if let Some(reserved) = entries
        .iter_mut()
        .find(|entry| entry.owner == owner && entry.fd < 0)
    {
        if result >= 0 {
            reserved.fd = result;
        } else {
            *reserved = EMPTY_VIRTUAL_KERNEL_FD;
        }
    }
}

/// The descriptors a successful call made or replaced, judged by the
/// caller's own call and arguments: whatever a number named before, it now
/// names what this call gave it. dup2 onto itself gives nothing.
///
/// The numbers of a pair are in the program's memory. One that another thread
/// took out of reach or changed by now leaves a stale record, at most for a
/// number from VIRTUAL_KERNEL_FD_BASE on, because the kernel gives out no
/// number of a placeholder. The program then finds its own virtual file there
/// instead of its own pipe, which tells it nothing new. Dropping every record
/// it could be would take virtual files from a program that did nothing wrong.
fn native_installed_descriptors(
    host_pid: usize,
    syscall: u64,
    registers: &UserRegs,
) -> [Option<i64>; 2] {
    let result = registers.rax as i64;
    let pair = match syscall {
        _ if result < 0 => return [None; 2],
        SYS_PIPE | SYS_PIPE2 => registers.rdi,
        53 => registers.r10,
        SYS_DUP2 if registers.rdi as u32 == registers.rsi as u32 => return [None; 2],
        SYS_FCNTL if !matches!(registers.rsi as u32 as u64, F_DUPFD | F_DUPFD_CLOEXEC) => {
            return [None; 2]
        }
        // open, openat; dup, dup2, dup3, fcntl; socket, accept, accept4;
        // epoll_create, epoll_create1; inotify_init, inotify_init1;
        // timerfd_create; signalfd4; eventfd2; memfd_create; pidfd_open.
        2
        | 257
        | SYS_DUP
        | SYS_DUP2
        | SYS_DUP3
        | SYS_FCNTL
        | 41
        | 43
        | 288
        | 213
        | 291
        | 253
        | 294
        | 283
        | 289
        | 290
        | ginux_core::SYS_MEMFD_CREATE
        | ginux_core::SYS_PIDFD_OPEN => return [Some(result), None],
        _ => return [None; 2],
    };
    [pair, pair + 4].map(|address| read_tracee_u32(host_pid, address as usize).map(i64::from))
}

fn native_virtual_kernel_duplicate_at_least(
    entries: &mut [NativeVirtualKernelFd; NATIVE_VIRTUAL_KERNEL_FD_LIMIT],
    owner: usize,
    old_fd: i64,
    minimum: i64,
    close_on_exec: bool,
) -> Option<i64> {
    let mut candidate = core::cmp::max(minimum, VIRTUAL_KERNEL_FD_BASE);
    while entries
        .iter()
        .any(|entry| entry.owner == owner && entry.fd == candidate)
    {
        candidate = candidate.checked_add(1)?;
    }
    native_virtual_kernel_duplicate(entries, owner, old_fd, Some(candidate), close_on_exec)
}

fn native_virtual_kernel_path(
    host_pid: usize,
    owner: usize,
    directory_fd: i64,
    address: usize,
    entries: &[NativeVirtualKernelFd; NATIVE_VIRTUAL_KERNEL_FD_LIMIT],
    output: &mut [u8; 192],
) -> Option<usize> {
    let mut input = [0u8; 192];
    let input_len = read_tracee_c_string(host_pid, address, &mut input)?;
    let mut length = 0usize;
    if input.first() != Some(&b'/') {
        let directory = native_virtual_kernel_fd(entries, owner, directory_fd)?;
        native_buffer_append(output, &mut length, &directory.path[..directory.path_len])?;
        if length > 1 && output[length - 1] != b'/' {
            native_buffer_append(output, &mut length, b"/")?;
        }
    }
    for component in input[..input_len].split(|byte| *byte == b'/') {
        if component.is_empty() || component == b"." {
            continue;
        }
        if component == b".." {
            if length <= 1 {
                length = 1;
                continue;
            }
            while length > 1 && output[length - 1] == b'/' {
                length -= 1;
            }
            while length > 1 && output[length - 1] != b'/' {
                length -= 1;
            }
            if length > 1 {
                length -= 1;
            }
            continue;
        }
        if length == 0 || output[length - 1] != b'/' {
            native_buffer_append(output, &mut length, b"/")?;
        }
        native_buffer_append(output, &mut length, component)?;
    }
    if length == 0 {
        output[0] = b'/';
        length = 1;
    }
    if matches!(
        output.get(..length),
        Some(path) if path == b"/proc" || path.starts_with(b"/proc/")
            || path == b"/sys" || path.starts_with(b"/sys/")
    ) {
        Some(length)
    } else {
        None
    }
}

/// The virtual kernel path a stat-family call acts on. With `AT_EMPTY_PATH`
/// and an empty pathname the call acts on `dirfd` itself, so the virtual
/// descriptor's own path answers it. The generic resolver would instead join
/// the descriptor path with a separator and leave the leaf dangling
/// (`/proc/self/statm/`), which names nothing, so a statx or newfstatat of the
/// caller's own virtual descriptor failed with ENOENT where a real procfs
/// succeeds. A pathname that is not empty, or a call without AT_EMPTY_PATH,
/// keeps the existing resolution unchanged.
fn native_virtual_kernel_stat_path(
    host_pid: usize,
    owner: usize,
    directory_fd: i64,
    address: usize,
    empty_path: bool,
    entries: &[NativeVirtualKernelFd; NATIVE_VIRTUAL_KERNEL_FD_LIMIT],
    output: &mut [u8; 192],
) -> Option<usize> {
    if empty_path && tracee_string_equals(host_pid, address, b"") {
        let descriptor = native_virtual_kernel_fd(entries, owner, directory_fd)?;
        let length = descriptor.path_len;
        output[..length].copy_from_slice(&descriptor.path[..length]);
        return Some(length);
    }
    native_virtual_kernel_path(host_pid, owner, directory_fd, address, entries, output)
}

/// Whether a canonical path names the caller's own process entry. `/proc/self`
/// is the tracee's own task, not another task in the instance: reading it is a
/// plain read of the caller's own process data. Every other `/proc/<pid>`
/// spelling stays a cross-task `proc.process.read`.
fn native_proc_self_path(path: &[u8]) -> bool {
    path == b"/proc/self" || path.starts_with(b"/proc/self/")
}

/// Whether a canonical path names the caller's own executable link. The
/// virtual kernel answers `/proc/self/exe`, `/proc/thread-self/exe` and the
/// caller's own `/proc/<pid>/exe` from the caller's image, the path the
/// instance launched it with. Every other `/proc/<pid>/exe` stays unexposed.
fn native_proc_self_exe_path(path: &[u8], current: TaskId, processes: &ProcessTable<128>) -> bool {
    let Some(rest) = path.strip_prefix(b"/proc/") else {
        return false;
    };
    let Some(id) = rest.strip_suffix(b"/exe") else {
        return false;
    };
    id == b"self"
        || id == b"thread-self"
        || native_parse_u64(id).is_some_and(|pid| native_names_caller(processes, current, pid))
}

/// Whether an open of the caller's own executable link may be served by
/// opening the executable itself. Only a plain read-only open does: a write
/// and O_PATH, O_NOFOLLOW, O_DIRECTORY, O_CREAT, O_EXCL or O_TRUNC ask about
/// the procfs link, not the file's bytes, and keep the virtual tree's answer.
fn native_proc_self_exe_read_only(flags: u64) -> bool {
    const O_EXCL_HOST: u64 = 0x80;
    const O_APPEND_HOST: u64 = 0x400;
    const O_NOFOLLOW_HOST: u64 = 0x2_0000;
    const O_PATH_HOST: u64 = 0x20_0000;
    flags & 3 == 0
        && flags
            & (O_CREATE_HOST as u64
                | O_EXCL_HOST
                | O_TRUNC_HOST as u64
                | O_APPEND_HOST
                | O_DIRECTORY_HOST as u64
                | O_NOFOLLOW_HOST
                | O_PATH_HOST)
            == 0
}

/// The NUL-terminated instance path of the caller's own executable: the same
/// image link the readlink arm answers, read from the caller's own
/// `/proc/<host pid>/exe` and rooted at its chroot. `image_link` refuses a
/// link outside the instance root and one procfs marks deleted, and it is
/// always the caller's own host pid, so another task's executable is never
/// named. The tracee then opens that path as an ordinary file inside its
/// root, where read, pread64, lseek, fstat and mmap behave natively.
fn native_proc_self_exe_target(host_pid: usize, output: &mut [u8]) -> Result<usize, i64> {
    let image = crate::tracee_io::image_link(host_pid, b"/exe")?;
    let path = image.as_bytes();
    if path.is_empty() || path.len() >= output.len() {
        return Err(-36);
    }
    output[..path.len()].copy_from_slice(path);
    output[path.len()] = 0;
    Ok(path.len() + 1)
}

/// Whether a canonical path names the instance's own synthetic cgroup view.
/// The virtual tree exposes only the instance hierarchy; no host cgroup is
/// reachable through it. Reading a file that exists there is a plain read,
/// not a hierarchy mutation, so it does not need `cgroup.virtual.manage`.
fn native_virtual_cgroup_path(path: &[u8]) -> bool {
    path == b"/sys/fs/cgroup" || path.starts_with(b"/sys/fs/cgroup/")
}

/// Whether a virtual kernel file accepts writes. Every other entry is a
/// read-only view: the virtual kernel must not hand out a writable descriptor
/// for it, whatever the contract says about the call.
fn native_virtual_kernel_writable(path: &[u8]) -> bool {
    path.ends_with(b"/cgroup.procs")
        || path.ends_with(b"/cgroup.subtree_control")
        || path.ends_with(b"/cgroup.kill")
        || path.ends_with(b"/oom_score_adj")
}

/// Whether a pid argument names the caller: its process or, as on Linux, the
/// thread itself.
fn native_names_caller(processes: &ProcessTable<128>, current: TaskId, pid: u64) -> bool {
    pid == u64::from(current.pid)
        || processes
            .view(current)
            .is_ok_and(|view| pid == u64::from(view.tgid))
}

/// Copy the process group the table holds into the broker's map for every
/// live task of thread group `tgid`. The group belongs to the process, and
/// the broker signals the foreground group one task at a time.
fn native_sync_process_group(
    pid_map: &BrokerPidMap,
    processes: &ProcessTable<128>,
    tasks: &[Option<NativeSupervisorTask>; 128],
    tgid: u32,
) -> bool {
    tasks
        .iter()
        .flatten()
        .filter(|task| task.tracing)
        .all(|task| match processes.view(task.virtual_id) {
            Ok(view) if view.tgid == tgid => {
                pid_map.update_process_group(task.host_pid, view.process_group)
            }
            _ => true,
        })
}

fn native_virtual_task<'p, 'a>(
    path: &'p [u8],
    current: TaskId,
    processes: &'a ProcessTable<128>,
    tasks: &'a [Option<NativeSupervisorTask>; 128],
) -> Option<(TaskView, &'a NativeSupervisorTask, &'p [u8])> {
    let rest = path.strip_prefix(b"/proc/")?;
    let slash = rest
        .iter()
        .position(|byte| *byte == b'/')
        .unwrap_or(rest.len());
    // The process id a worker thread gets from getpid() names the process;
    // as /proc/self it answers for the calling thread, so both spellings
    // reach the same task. Only the thread's own id shows it as a thread.
    let named = native_parse_u64(&rest[..slash]);
    let own_process = &rest[..slash] == b"self"
        || named.is_some_and(|pid| {
            pid != u64::from(current.pid) && native_names_caller(processes, current, pid)
        });
    let virtual_pid = if own_process {
        current.pid
    } else {
        u32::try_from(named?).ok()?
    };
    let supervisor = tasks
        .iter()
        .flatten()
        .find(|task| task.tracing && task.virtual_id.pid == virtual_pid)?;
    let mut view = processes.view(supervisor.virtual_id).ok()?;
    if own_process {
        view.id.pid = view.tgid;
    }
    let leaf = if slash == rest.len() {
        b"".as_slice()
    } else {
        &rest[slash + 1..]
    };
    Some((view, supervisor, leaf))
}

fn native_virtual_kernel_directory(
    path: &[u8],
    current: TaskId,
    processes: &ProcessTable<128>,
    tasks: &[Option<NativeSupervisorTask>; 128],
    state: &NativeVirtualKernelState,
) -> bool {
    if matches!(
        path,
        b"/proc"
            | b"/proc/pressure"
            | b"/proc/sys"
            | b"/proc/sys/fs"
            | b"/proc/sys/kernel"
            | b"/proc/sys/kernel/random"
            | b"/sys"
            | b"/sys/kernel"
            | b"/sys/kernel/security"
            | b"/sys/fs"
            | b"/sys/class"
            | b"/sys/class/block"
            | b"/sys/class/net"
            | b"/sys/class/tty"
            | b"/sys/class/misc"
            | b"/sys/devices"
            | b"/sys/devices/system"
            | b"/sys/devices/system/cpu"
    ) {
        return true;
    }
    if path == b"/sys/fs/cgroup" || path.starts_with(b"/sys/fs/cgroup/") {
        return state.cgroup_directory_exists(path);
    }
    native_virtual_task(path, current, processes, tasks)
        .is_some_and(|(_, _, leaf)| leaf.is_empty() || matches!(leaf, b"fd" | b"fdinfo" | b"ns"))
}

fn native_virtual_kernel_exists(
    path: &[u8],
    current: TaskId,
    processes: &ProcessTable<128>,
    tasks: &[Option<NativeSupervisorTask>; 128],
    state: &NativeVirtualKernelState,
    virtual_fds: &[NativeVirtualKernelFd; NATIVE_VIRTUAL_KERNEL_FD_LIMIT],
) -> bool {
    if native_virtual_kernel_directory(path, current, processes, tasks, state) {
        return true;
    }
    if matches!(
        path,
        b"/proc/stat"
            | b"/proc/uptime"
            | b"/proc/meminfo"
            | b"/proc/mounts"
            | b"/proc/loadavg"
            | b"/proc/cpuinfo"
            | b"/proc/version"
            | b"/proc/pressure/cpu"
            | b"/proc/sys/fs/file-max"
            | b"/proc/sys/fs/nr_open"
            | b"/proc/sys/kernel/cap_last_cap"
            | b"/proc/sys/kernel/hostname"
            | b"/proc/sys/kernel/ostype"
            | b"/proc/sys/kernel/osrelease"
            | b"/proc/sys/kernel/version"
            | b"/proc/sys/kernel/random/boot_id"
            | b"/sys/kernel/security/lsm"
            | b"/sys/devices/system/cpu/online"
            | b"/sys/fs/cgroup/cgroup.controllers"
            | b"/sys/fs/cgroup/cgroup.procs"
            | b"/sys/fs/cgroup/cgroup.subtree_control"
    ) {
        return true;
    }
    if path.starts_with(b"/sys/fs/cgroup/") {
        let Some(separator) = path.iter().rposition(|byte| *byte == b'/') else {
            return false;
        };
        if state.cgroup_directory_exists(&path[..separator])
            && matches!(
                &path[separator + 1..],
                b"cgroup.controllers"
                    | b"cgroup.procs"
                    | b"cgroup.subtree_control"
                    | b"cgroup.events"
                    | b"cgroup.kill"
                    | b"cpu.max"
                    | b"cpu.weight"
                    | b"memory.current"
                    | b"memory.events"
                    | b"memory.high"
                    | b"memory.low"
                    | b"memory.max"
                    | b"memory.min"
                    | b"pids.current"
                    | b"pids.events"
                    | b"pids.max"
            )
        {
            return true;
        }
    }
    if path.starts_with(b"/sys/class/") {
        return matches!(
            path.rsplit(|byte| *byte == b'/').next().unwrap_or_default(),
            b"dev" | b"type" | b"uevent"
        );
    }
    native_virtual_task(path, current, processes, tasks).is_some_and(|(_, supervisor, leaf)| {
        // The maps view exists only for the caller's own task: it is the
        // caller's stack boundary, not another task's mapping summary.
        if leaf == b"maps" {
            return supervisor.virtual_id.pid == current.pid;
        }
        if let Some(digits) = leaf
            .strip_prefix(b"fd/")
            .or_else(|| leaf.strip_prefix(b"fdinfo/"))
        {
            let Some(fd) = native_parse_u64(digits).and_then(|value| usize::try_from(value).ok())
            else {
                return false;
            };
            let owner = native_virtual_fd_owner(supervisor.descriptor_table);
            if native_virtual_kernel_fd(virtual_fds, owner, fd as i64).is_some() {
                return true;
            }
            let mut live = [0u64; NATIVE_PROC_FD_LIMIT / 64];
            return native_tracee_fd_snapshot(supervisor.host_pid, &mut live)
                && native_fd_contains(&live, fd);
        }
        matches!(
            leaf,
            b"stat"
                | b"statm"
                | b"maps"
                | b"comm"
                | b"cgroup"
                | b"status"
                | b"cmdline"
                | b"oom_score_adj"
                | b"mountinfo"
                | b"root"
                | b"ns/mnt"
                | b"ns/pid"
                | b"ns/uts"
                | b"ns/cgroup"
        )
    })
}

fn native_virtual_kernel_symlink(
    path: &[u8],
    current: TaskId,
    processes: &ProcessTable<128>,
    tasks: &[Option<NativeSupervisorTask>; 128],
) -> bool {
    path == b"/proc/self"
        || native_virtual_task(path, current, processes, tasks).is_some_and(|(_, _, leaf)| {
            leaf == b"root" || leaf.starts_with(b"ns/") || leaf.starts_with(b"fd/")
        })
}

fn native_default_limits() -> [[u64; 2]; 16] {
    let mut limits = [[u64::MAX; 2]; 16];
    limits[3] = [8 * 1024 * 1024, u64::MAX];
    limits[6] = [4096, 4096];
    limits[7] = [4096, 4096];
    limits[8] = [64 * 1024, 64 * 1024];
    limits
}

fn native_pidfd_reaped(fd: isize) -> Option<bool> {
    #[repr(C)]
    struct PollFd {
        fd: i32,
        events: i16,
        revents: i16,
    }
    let mut descriptor = PollFd {
        fd: fd as i32,
        events: 1,
        revents: 0,
    };
    let result = unsafe { syscall3(7, &mut descriptor as *mut _ as usize, 1, 0) };
    if result < 0 || descriptor.revents & 32 != 0 {
        return None;
    }
    Some(descriptor.revents & 16 != 0)
}

fn native_retire_credential(
    task: NativeSupervisorTask,
    processes: &ProcessTable<128>,
    retired: &mut [NativeRetiredCredential; 128],
    next: &mut usize,
) -> bool {
    // Reclaim the full task/process slot while retaining the small identity
    // that queued UNIX messages and connected peers may still report. Keeping
    // the pidfd open pins the numeric host PID, so the bounded cache cannot
    // translate a reused PID as an older virtual sender.
    if task.pending_reopen_truncate >= 0 {
        let _ = unsafe { syscall1(SYS_CLOSE_HOST, task.pending_reopen_truncate as usize) };
    }
    if task.lifetime_pidfd < 0 {
        return true;
    }
    let Ok(view) = processes.view(task.virtual_id) else {
        return false;
    };
    let slot = retired
        .iter()
        .position(|credential| credential.lifetime_pidfd < 0)
        .unwrap_or_else(|| {
            let slot = *next % retired.len();
            *next = next.wrapping_add(1);
            slot
        });
    if retired[slot].lifetime_pidfd >= 0 {
        let _ = unsafe { syscall1(SYS_CLOSE_HOST, retired[slot].lifetime_pidfd as usize) };
    }
    retired[slot] = NativeRetiredCredential {
        host_pid: task.host_pid,
        virtual_pid: task.virtual_id.pid,
        uid: view.credentials.uid,
        gid: view.credentials.gid,
        lifetime_pidfd: task.lifetime_pidfd,
    };
    true
}

fn native_pidfd_host_target(caller_host_pid: usize, fd: usize) -> Option<usize> {
    let mut host_path = [0u8; 96];
    let mut host_path_len = 0usize;
    if native_buffer_append(&mut host_path, &mut host_path_len, b"/proc/").is_none()
        || native_buffer_append_u32(
            &mut host_path,
            &mut host_path_len,
            u32::try_from(caller_host_pid).unwrap_or(u32::MAX),
        )
        .is_none()
        || native_buffer_append(&mut host_path, &mut host_path_len, b"/fdinfo/").is_none()
        || native_buffer_append_u32(
            &mut host_path,
            &mut host_path_len,
            u32::try_from(fd).unwrap_or(u32::MAX),
        )
        .is_none()
        || host_path_len >= host_path.len()
    {
        return None;
    }
    host_path[host_path_len] = 0;

    let descriptor = unsafe {
        syscall4(
            SYS_OPENAT_HOST,
            AT_FDCWD,
            host_path.as_ptr() as usize,
            O_RDONLY,
            0,
        )
    };
    if descriptor < 0 {
        return None;
    }
    let mut host_info = [0u8; 512];
    let count = unsafe {
        syscall3(
            SYS_READ_HOST,
            descriptor as usize,
            host_info.as_mut_ptr() as usize,
            host_info.len(),
        )
    };
    let _ = unsafe { syscall1(SYS_CLOSE_HOST, descriptor as usize) };
    if count <= 0 {
        return None;
    }

    let host_info = &host_info[..count as usize];
    let pid_field = host_info.windows(5).position(|field| field == b"Pid:\t")?;
    let mut target_host_pid = 0usize;
    let mut digits = 0usize;
    for byte in &host_info[pid_field + 5..] {
        if !byte.is_ascii_digit() {
            break;
        }
        target_host_pid = target_host_pid
            .saturating_mul(10)
            .saturating_add(usize::from(*byte - b'0'));
        digits += 1;
    }
    if digits == 0 {
        return None;
    }
    Some(target_host_pid)
}

fn native_fd_set(entries: &mut [u64; NATIVE_PROC_FD_LIMIT / 64], fd: usize) -> bool {
    if fd >= NATIVE_PROC_FD_LIMIT {
        return false;
    }
    entries[fd / 64] |= 1u64 << (fd % 64);
    true
}

fn native_fd_contains(entries: &[u64; NATIVE_PROC_FD_LIMIT / 64], fd: usize) -> bool {
    fd < NATIVE_PROC_FD_LIMIT && entries[fd / 64] & (1u64 << (fd % 64)) != 0
}

fn native_fd_clear(entries: &mut [u64; NATIVE_PROC_FD_LIMIT / 64], fd: usize) {
    if fd < NATIVE_PROC_FD_LIMIT {
        entries[fd / 64] &= !(1u64 << (fd % 64));
    }
}

fn native_fd_assign(entries: &mut [u64; NATIVE_PROC_FD_LIMIT / 64], fd: usize, value: bool) {
    if value {
        native_fd_set(entries, fd);
    } else {
        native_fd_clear(entries, fd);
    }
}

fn native_fd_clear_range(
    entries: &mut [u64; NATIVE_PROC_FD_LIMIT / 64],
    first: usize,
    last: usize,
) {
    if first >= NATIVE_PROC_FD_LIMIT || first > last {
        return;
    }
    let last = core::cmp::min(last, NATIVE_PROC_FD_LIMIT.saturating_sub(1));
    for fd in first..=last {
        native_fd_clear(entries, fd);
    }
}

fn native_tracee_fd_snapshot(
    host_pid: usize,
    entries: &mut [u64; NATIVE_PROC_FD_LIMIT / 64],
) -> bool {
    entries.fill(0);
    let mut host_path = [0u8; 64];
    let mut host_path_len = 0usize;
    if native_buffer_append(&mut host_path, &mut host_path_len, b"/proc/").is_none()
        || native_buffer_append_u64(&mut host_path, &mut host_path_len, host_pid as u64).is_none()
        || native_buffer_append(&mut host_path, &mut host_path_len, b"/fd").is_none()
        || host_path_len >= host_path.len()
    {
        return false;
    }
    host_path[host_path_len] = 0;
    let directory = unsafe {
        syscall4(
            SYS_OPENAT_HOST,
            AT_FDCWD,
            host_path.as_ptr() as usize,
            O_RDONLY | O_DIRECTORY_HOST,
            0,
        )
    };
    if directory < 0 {
        return false;
    }
    let mut buffer = [0u8; 4096];
    let mut success = true;
    loop {
        let count = unsafe {
            syscall3(
                SYS_GETDENTS64_HOST,
                directory as usize,
                buffer.as_mut_ptr() as usize,
                buffer.len(),
            )
        };
        if count < 0 {
            success = false;
            break;
        }
        if count == 0 {
            break;
        }
        let mut offset = 0usize;
        while offset < count as usize {
            if offset.saturating_add(19) > count as usize {
                success = false;
                break;
            }
            let record_length =
                u16::from_ne_bytes([buffer[offset + 16], buffer[offset + 17]]) as usize;
            if record_length < 20 || offset.saturating_add(record_length) > count as usize {
                success = false;
                break;
            }
            let mut fd = 0usize;
            let mut digits = 0usize;
            for byte in &buffer[offset + 19..offset + record_length] {
                if *byte == 0 {
                    break;
                }
                if !byte.is_ascii_digit() {
                    digits = 0;
                    break;
                }
                fd = fd
                    .saturating_mul(10)
                    .saturating_add(usize::from(*byte - b'0'));
                digits += 1;
            }
            if digits > 0
                && fd < NATIVE_PROC_FD_LIMIT
                && !matches!(fd, INSTANCE_NULL_FD | INSTANCE_CONSOLE_FD)
            {
                native_fd_set(entries, fd);
            }
            offset += record_length;
        }
        if !success {
            break;
        }
    }
    let _ = unsafe { syscall1(SYS_CLOSE_HOST, directory as usize) };
    success
}

fn native_host_proc_read(host_pid: usize, leaf: &[u8], output: &mut [u8]) -> Option<usize> {
    let mut path = [0u8; 96];
    let mut length = 0usize;
    native_buffer_append(&mut path, &mut length, b"/proc/")?;
    native_buffer_append_u64(&mut path, &mut length, host_pid as u64)?;
    native_buffer_append(&mut path, &mut length, b"/")?;
    native_buffer_append(&mut path, &mut length, leaf)?;
    if length >= path.len() {
        return None;
    }
    path[length] = 0;
    native_host_file_read(&path, output)
}

fn native_host_file_read(path: &[u8], output: &mut [u8]) -> Option<usize> {
    let descriptor = unsafe {
        syscall4(
            SYS_OPENAT_HOST,
            AT_FDCWD,
            path.as_ptr() as usize,
            O_RDONLY,
            0,
        )
    };
    if descriptor < 0 {
        return None;
    }
    let mut length = 0usize;
    while length < output.len() {
        let count = unsafe {
            syscall3(
                SYS_READ_HOST,
                descriptor as usize,
                output.as_mut_ptr().add(length) as usize,
                output.len() - length,
            )
        };
        if count < 0 {
            let _ = unsafe { syscall1(SYS_CLOSE_HOST, descriptor as usize) };
            return None;
        }
        if count == 0 {
            break;
        }
        length = length.checked_add(count as usize)?;
    }
    let _ = unsafe { syscall1(SYS_CLOSE_HOST, descriptor as usize) };
    Some(length)
}

fn native_parse_u64(input: &[u8]) -> Option<u64> {
    if input.is_empty() || !input.iter().all(u8::is_ascii_digit) {
        return None;
    }
    input.iter().try_fold(0u64, |value, byte| {
        value.checked_mul(10)?.checked_add(u64::from(*byte - b'0'))
    })
}

fn native_parse_i64(input: &[u8]) -> Option<i64> {
    let (negative, digits) = match input.first() {
        Some(b'-') => (true, &input[1..]),
        Some(b'+') => (false, &input[1..]),
        Some(_) => (false, input),
        None => return None,
    };
    let value = native_parse_u64(digits)?;
    if negative {
        i64::try_from(value).ok()?.checked_neg()
    } else {
        i64::try_from(value).ok()
    }
}

fn native_proc_sample(host_pid: usize) -> Option<NativeProcSample> {
    let mut stat = [0u8; 1024];
    let stat_len = native_host_proc_read(host_pid, b"stat", &mut stat)?;
    let stat = &stat[..stat_len];
    let name_start = stat.iter().position(|byte| *byte == b'(')?.checked_add(1)?;
    let name_end = stat.iter().rposition(|byte| *byte == b')')?;
    if name_end <= name_start || name_end.checked_add(3)? > stat.len() {
        return None;
    }
    let tail = &stat[name_end + 2..];
    let state = *tail.first()?;
    if tail.get(1) != Some(&b' ') {
        return None;
    }
    let mut fields = [&[][..]; 21];
    let mut count = 0usize;
    for field in tail[2..]
        .split(|byte| *byte == b' ' || *byte == b'\n')
        .filter(|field| !field.is_empty())
    {
        if count == fields.len() {
            break;
        }
        fields[count] = field;
        count += 1;
    }
    if count != fields.len() {
        return None;
    }

    let source_name = &stat[name_start..name_end];
    let mut name = [0u8; 64];
    let name_len = core::cmp::min(source_name.len(), name.len());
    name[..name_len].copy_from_slice(&source_name[..name_len]);

    let mut cmdline = [0u8; 256];
    let mut cmdline_len = native_host_proc_read(host_pid, b"cmdline", &mut cmdline)?;
    if cmdline_len == 0 {
        cmdline[..name_len].copy_from_slice(&name[..name_len]);
        cmdline_len = name_len;
        if cmdline_len < cmdline.len() {
            cmdline[cmdline_len] = 0;
            cmdline_len += 1;
        }
    }

    Some(NativeProcSample {
        name,
        name_len,
        cmdline,
        cmdline_len,
        state,
        minflt: native_parse_u64(fields[6])?,
        cminflt: native_parse_u64(fields[7])?,
        majflt: native_parse_u64(fields[8])?,
        cmajflt: native_parse_u64(fields[9])?,
        utime: native_parse_u64(fields[10])?,
        stime: native_parse_u64(fields[11])?,
        cutime: native_parse_i64(fields[12])?,
        cstime: native_parse_i64(fields[13])?,
        priority: native_parse_i64(fields[14])?,
        nice: native_parse_i64(fields[15])?,
        threads: native_parse_u64(fields[16])?,
        starttime: native_parse_u64(fields[18])?,
        vsize: native_parse_u64(fields[19])?,
        rss_pages: native_parse_i64(fields[20])?,
    })
}

fn native_proc_stat(task: TaskView, sample: &NativeProcSample, output: &mut [u8]) -> Option<usize> {
    let mut length = 0usize;
    native_buffer_append_u32(output, &mut length, task.id.pid)?;
    native_buffer_append(output, &mut length, b" (")?;
    native_buffer_append(output, &mut length, sample.name())?;
    native_buffer_append(output, &mut length, b") ")?;
    native_buffer_append(output, &mut length, &[sample.state])?;
    native_buffer_append(output, &mut length, b" ")?;
    native_buffer_append_u32(output, &mut length, task.parent)?;
    native_buffer_append(output, &mut length, b" ")?;
    native_buffer_append_u32(output, &mut length, task.process_group)?;
    native_buffer_append(output, &mut length, b" ")?;
    native_buffer_append_u32(output, &mut length, task.session)?;
    native_buffer_append(output, &mut length, b" 0 -1 0 ")?;
    for value in [sample.minflt, sample.cminflt, sample.majflt, sample.cmajflt] {
        native_buffer_append_u64(output, &mut length, value)?;
        native_buffer_append(output, &mut length, b" ")?;
    }
    native_buffer_append_u64(output, &mut length, sample.utime)?;
    native_buffer_append(output, &mut length, b" ")?;
    native_buffer_append_u64(output, &mut length, sample.stime)?;
    native_buffer_append(output, &mut length, b" ")?;
    native_buffer_append_i64(output, &mut length, sample.cutime)?;
    native_buffer_append(output, &mut length, b" ")?;
    native_buffer_append_i64(output, &mut length, sample.cstime)?;
    native_buffer_append(output, &mut length, b" ")?;
    native_buffer_append_i64(output, &mut length, sample.priority)?;
    native_buffer_append(output, &mut length, b" ")?;
    native_buffer_append_i64(output, &mut length, sample.nice)?;
    native_buffer_append(output, &mut length, b" ")?;
    native_buffer_append_u64(output, &mut length, sample.threads)?;
    native_buffer_append(output, &mut length, b" 0 ")?;
    native_buffer_append_u64(output, &mut length, sample.starttime)?;
    native_buffer_append(output, &mut length, b" ")?;
    native_buffer_append_u64(output, &mut length, sample.vsize)?;
    native_buffer_append(output, &mut length, b" ")?;
    native_buffer_append_i64(output, &mut length, sample.rss_pages)?;
    native_buffer_append(
        output,
        &mut length,
        b" 0 0 0 0 0 0 0 0 0 0 0 0 0 0 17 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0\n",
    )?;
    Some(length)
}

fn native_proc_status(
    task: TaskView,
    sample: &NativeProcSample,
    output: &mut [u8],
) -> Option<usize> {
    let mut length = 0usize;
    native_buffer_append(output, &mut length, b"Name:\t")?;
    native_buffer_append(output, &mut length, sample.name())?;
    native_buffer_append(output, &mut length, b"\nState:\t")?;
    native_buffer_append(output, &mut length, &[sample.state])?;
    native_buffer_append(output, &mut length, b"\nTgid:\t")?;
    native_buffer_append_u32(output, &mut length, task.tgid)?;
    native_buffer_append(output, &mut length, b"\nPid:\t")?;
    native_buffer_append_u32(output, &mut length, task.id.pid)?;
    native_buffer_append(output, &mut length, b"\nPPid:\t")?;
    native_buffer_append_u32(output, &mut length, task.parent)?;
    native_buffer_append(output, &mut length, b"\nTracerPid:\t0\nUid:\t")?;
    for _ in 0..4 {
        native_buffer_append_u32(output, &mut length, task.credentials.uid)?;
        native_buffer_append(output, &mut length, b"\t")?;
    }
    native_buffer_append(output, &mut length, b"\nGid:\t")?;
    for _ in 0..4 {
        native_buffer_append_u32(output, &mut length, task.credentials.gid)?;
        native_buffer_append(output, &mut length, b"\t")?;
    }
    native_buffer_append(output, &mut length, b"\nGroups:\t\nNStgid:\t")?;
    native_buffer_append_u32(output, &mut length, task.tgid)?;
    native_buffer_append(output, &mut length, b"\nNSpid:\t")?;
    native_buffer_append_u32(output, &mut length, task.id.pid)?;
    native_buffer_append(output, &mut length, b"\nNSpgid:\t")?;
    native_buffer_append_u32(output, &mut length, task.process_group)?;
    native_buffer_append(output, &mut length, b"\nNSsid:\t")?;
    native_buffer_append_u32(output, &mut length, task.session)?;
    native_buffer_append(output, &mut length, b"\nThreads:\t")?;
    native_buffer_append_u64(output, &mut length, sample.threads)?;
    native_buffer_append(output, &mut length, b"\nVmSize:\t")?;
    native_buffer_append_u64(output, &mut length, sample.vsize / 1024)?;
    native_buffer_append(output, &mut length, b" kB\nVmRSS:\t")?;
    native_buffer_append_i64(
        output,
        &mut length,
        sample.rss_pages.saturating_mul(4).max(0),
    )?;
    native_buffer_append(output, &mut length, b" kB\n\n")?;
    Some(length)
}

fn native_buffer_append(output: &mut [u8], length: &mut usize, bytes: &[u8]) -> Option<()> {
    let end = length.checked_add(bytes.len())?;
    if end > output.len() {
        return None;
    }
    output[*length..end].copy_from_slice(bytes);
    *length = end;
    Some(())
}

fn native_buffer_append_u32(output: &mut [u8], length: &mut usize, mut value: u32) -> Option<()> {
    let mut digits = [0u8; 10];
    let mut start = digits.len();
    if value == 0 {
        return native_buffer_append(output, length, b"0");
    }
    while value != 0 {
        start -= 1;
        digits[start] = b'0' + (value % 10) as u8;
        value /= 10;
    }
    native_buffer_append(output, length, &digits[start..])
}

fn native_buffer_append_u64(output: &mut [u8], length: &mut usize, mut value: u64) -> Option<()> {
    let mut digits = [0u8; 20];
    let mut start = digits.len();
    if value == 0 {
        return native_buffer_append(output, length, b"0");
    }
    while value != 0 {
        start -= 1;
        digits[start] = b'0' + (value % 10) as u8;
        value /= 10;
    }
    native_buffer_append(output, length, &digits[start..])
}

fn native_buffer_append_i64(output: &mut [u8], length: &mut usize, value: i64) -> Option<()> {
    if value < 0 {
        native_buffer_append(output, length, b"-")?;
    }
    native_buffer_append_u64(output, length, value.unsigned_abs())
}

fn native_buffer_append_hundredths(
    output: &mut [u8],
    length: &mut usize,
    value: u64,
) -> Option<()> {
    native_buffer_append(output, length, &[b'0' + ((value / 10) % 10) as u8])?;
    native_buffer_append(output, length, &[b'0' + (value % 10) as u8])
}

fn native_identity_bytes(instance_id: &[u8]) -> [u8; 16] {
    let mut first = 0xcbf2_9ce4_8422_2325u64;
    let mut second = 0x8422_2325_cbf2_9ce4u64;
    for byte in instance_id {
        first ^= u64::from(*byte);
        first = first.wrapping_mul(0x100_0000_01b3);
        second ^= u64::from(*byte).wrapping_add(0x9d);
        second = second.wrapping_mul(0x100_0000_01b3);
    }
    let mut identity = [0u8; 16];
    identity[..8].copy_from_slice(&first.to_be_bytes());
    identity[8..].copy_from_slice(&second.to_be_bytes());
    // Present the stable per-instance value as an RFC 4122 variant/version UUID.
    identity[6] = (identity[6] & 0x0f) | 0x40;
    identity[8] = (identity[8] & 0x3f) | 0x80;
    identity
}

fn native_buffer_append_identity_uuid(
    output: &mut [u8],
    length: &mut usize,
    instance_id: &[u8],
) -> Option<()> {
    let identity = native_identity_bytes(instance_id);
    const HEX: &[u8; 16] = b"0123456789abcdef";
    for (index, byte) in identity.iter().enumerate() {
        if matches!(index, 4 | 6 | 8 | 10) {
            native_buffer_append(output, length, b"-")?;
        }
        native_buffer_append(output, length, &[HEX[(byte >> 4) as usize]])?;
        native_buffer_append(output, length, &[HEX[(byte & 0x0f) as usize]])?;
    }
    Some(())
}

struct NativeVirtualIdentity<'a> {
    instance_id: &'a [u8],
    hostname: &'a [u8],
    contract_profile: &'a [u8],
}

fn native_virtual_kernel_read(
    path: &[u8],
    current: TaskId,
    processes: &ProcessTable<128>,
    tasks: &[Option<NativeSupervisorTask>; 128],
    global: [u64; 4],
    identity: NativeVirtualIdentity<'_>,
    output: &mut [u8],
) -> Option<usize> {
    let mut length = 0usize;
    match path {
        b"/proc/version" => {
            native_buffer_append(output, &mut length, GINUX_VERSION.as_bytes())?;
            native_buffer_append(output, &mut length, b" (Linux ABI personality ")?;
            native_buffer_append(output, &mut length, GINUX_ABI_RELEASE)?;
            native_buffer_append(output, &mut length, b"; contract ")?;
            native_buffer_append(output, &mut length, identity.contract_profile)?;
            native_buffer_append(output, &mut length, b"; x86_64)\n")?;
        }
        b"/proc/mounts" => native_buffer_append(
            output,
            &mut length,
            b"ginux-root / ginuxfs rw 0 0\nproc /proc proc rw,nosuid,nodev,noexec 0 0\nsysfs /sys sysfs ro,nosuid,nodev,noexec 0 0\n",
        )?,
        b"/proc/pressure/cpu" => native_buffer_append(
            output,
            &mut length,
            b"some avg10=0.00 avg60=0.00 avg300=0.00 total=0\n",
        )?,
        b"/proc/sys/fs/file-max" => {
            native_buffer_append(output, &mut length, b"9223372036854775807\n")?
        }
        b"/proc/sys/fs/nr_open" => native_buffer_append(output, &mut length, b"1048576\n")?,
        b"/proc/sys/kernel/cap_last_cap" => {
            native_buffer_append(output, &mut length, b"40\n")?
        }
        b"/proc/sys/kernel/hostname" => {
            native_buffer_append(output, &mut length, identity.hostname)?;
            native_buffer_append(output, &mut length, b"\n")?;
        }
        b"/proc/sys/kernel/ostype" => native_buffer_append(output, &mut length, b"Linux\n")?,
        b"/proc/sys/kernel/osrelease" => {
            native_buffer_append(output, &mut length, GINUX_ABI_RELEASE)?;
            native_buffer_append(output, &mut length, b"\n")?;
        }
        b"/proc/sys/kernel/version" => {
            native_buffer_append(output, &mut length, GINUX_VERSION.as_bytes())?;
            native_buffer_append(output, &mut length, b"\n")?;
        }
        b"/proc/sys/kernel/random/boot_id" => {
            native_buffer_append_identity_uuid(output, &mut length, identity.instance_id)?;
            native_buffer_append(output, &mut length, b"\n")?;
        }
        b"/sys/kernel/security/lsm" => {}
        b"/sys/devices/system/cpu/online" => {
            native_buffer_append(output, &mut length, b"0")?;
            if global[2] > 1 {
                native_buffer_append(output, &mut length, b"-")?;
                native_buffer_append_u64(output, &mut length, global[2] - 1)?;
            }
            native_buffer_append(output, &mut length, b"\n")?;
        }
        b"/sys/fs/cgroup/cgroup.controllers" => {
            native_buffer_append(output, &mut length, b"cpu memory pids\n")?
        }
        b"/sys/fs/cgroup/cgroup.procs" | b"/sys/fs/cgroup/cgroup.subtree_control" => {}
        b"/proc/cpuinfo" => {
            return native_virtual_cpuinfo(global[2], output);
        }
        b"/proc/stat" | b"/proc/uptime" | b"/proc/meminfo" | b"/proc/loadavg" => {
            return native_virtual_proc_global(path, processes, tasks, global, output);
        }
        _ if path.starts_with(b"/sys/fs/cgroup/") => {
            match path.rsplit(|byte| *byte == b'/').next().unwrap_or_default() {
                b"cgroup.controllers" => {
                    native_buffer_append(output, &mut length, b"cpu memory pids\n")?
                }
                b"cgroup.procs" => {}
                b"cgroup.subtree_control" => {}
                b"cgroup.events" => {
                    native_buffer_append(output, &mut length, b"populated 1\nfrozen 0\n")?
                }
                b"cgroup.kill" => {}
                b"cpu.max" => native_buffer_append(output, &mut length, b"max 100000\n")?,
                b"cpu.weight" => native_buffer_append(output, &mut length, b"100\n")?,
                b"memory.current" => {
                    let mut rss_pages = 0u64;
                    for task in tasks.iter().flatten().filter(|task| task.tracing) {
                        let view = processes.view(task.virtual_id).ok()?;
                        if view.tgid == view.id.pid {
                            let sample = native_proc_sample(task.host_pid)?;
                            rss_pages = rss_pages.saturating_add(sample.rss_pages.max(0) as u64);
                        }
                    }
                    native_buffer_append_u64(
                        output,
                        &mut length,
                        rss_pages.saturating_mul(4096),
                    )?;
                    native_buffer_append(output, &mut length, b"\n")?;
                }
                b"memory.events" => native_buffer_append(
                    output,
                    &mut length,
                    b"low 0\nhigh 0\nmax 0\noom 0\noom_kill 0\n",
                )?,
                b"memory.high" => native_buffer_append(output, &mut length, b"max\n")?,
                b"memory.max" => {
                    native_buffer_append_u64(
                        output,
                        &mut length,
                        global[3].saturating_mul(1024 * 1024),
                    )?;
                    native_buffer_append(output, &mut length, b"\n")?;
                }
                b"memory.low" | b"memory.min" | b"pids.current" => {
                    native_buffer_append(output, &mut length, b"0\n")?
                }
                b"pids.events" => {
                    native_buffer_append(output, &mut length, b"max 0\n")?
                }
                b"pids.max" => native_buffer_append(output, &mut length, b"max\n")?,
                _ => return None,
            }
        }
        _ if path.starts_with(b"/sys/class/") => {
            let leaf = path.rsplit(|byte| *byte == b'/').next().unwrap_or_default();
            match leaf {
                b"dev" => native_buffer_append(output, &mut length, b"1:3\n")?,
                b"type" => native_buffer_append(output, &mut length, b"1\n")?,
                b"uevent" => native_buffer_append(output, &mut length, b"DEVTYPE=virtual\n")?,
                _ => return None,
            }
        }
        _ => {
            let (view, supervisor, leaf) =
                native_virtual_task(path, current, processes, tasks)?;
            // The stack view is the one map range the instance exposes: it
            // is the caller's own stack boundary and names no host file,
            // matching the configured lane's stack snapshot. Any other
            // task's maps stays absent.
            if leaf == b"maps" {
                if supervisor.virtual_id.pid != current.pid {
                    return None;
                }
                let snapshot = crate::stack_view::snapshot(supervisor.host_pid).ok()?;
                native_buffer_append(output, &mut length, snapshot.as_bytes())?;
                return Some(length);
            }
            let mut sample = native_proc_sample(supervisor.host_pid)?;
            sample.starttime = supervisor.start_ticks;
            match leaf {
                b"stat" => return native_proc_stat(view, &sample, output),
                b"status" => return native_proc_status(view, &sample, output),
                b"statm" => {
                    let size_pages = sample.vsize / 4096;
                    let resident_pages = sample.rss_pages.max(0) as u64;
                    native_buffer_append_u64(output, &mut length, size_pages)?;
                    native_buffer_append(output, &mut length, b" ")?;
                    native_buffer_append_u64(output, &mut length, resident_pages)?;
                    native_buffer_append(output, &mut length, b" 0 0 0 ")?;
                    native_buffer_append_u64(
                        output,
                        &mut length,
                        size_pages.saturating_sub(resident_pages),
                    )?;
                    native_buffer_append(output, &mut length, b" 0\n")?;
                }
                b"comm" => {
                    native_buffer_append(output, &mut length, sample.name())?;
                    native_buffer_append(output, &mut length, b"\n")?;
                }
                b"cmdline" => native_buffer_append(output, &mut length, sample.cmdline())?,
                b"cgroup" => native_buffer_append(output, &mut length, b"0::/\n")?,
                b"oom_score_adj" => native_buffer_append(output, &mut length, b"0\n")?,
                b"mountinfo" => native_buffer_append(
                    output,
                    &mut length,
                    b"1 0 0:1 / / rw,nosuid,nodev - ginuxfs ginux-root rw\n2 1 0:2 / /proc rw,nosuid,nodev,noexec - proc proc rw\n3 1 0:3 / /sys ro,nosuid,nodev,noexec - sysfs sysfs ro\n",
                )?,
                _ if leaf.starts_with(b"fdinfo/") => {
                    native_buffer_append(
                        output,
                        &mut length,
                        b"pos:\t0\nflags:\t02000002\nmnt_id:\t1\nino:\t1\n",
                    )?;
                    let descriptor = usize::try_from(native_parse_u64(
                        leaf.strip_prefix(b"fdinfo/")?,
                    )?)
                    .ok()?;
                    if let Some(target_host_pid) =
                        native_pidfd_host_target(supervisor.host_pid, descriptor)
                    {
                        native_buffer_append(output, &mut length, b"Pid:\t")?;
                        let target_virtual_pid = tasks
                            .iter()
                            .flatten()
                            .find(|task| task.tracing && task.host_pid == target_host_pid)
                            .map(|task| task.virtual_id.pid);
                        if let Some(target_virtual_pid) = target_virtual_pid {
                            native_buffer_append_u32(output, &mut length, target_virtual_pid)?;
                        } else {
                            native_buffer_append(output, &mut length, b"-1")?;
                        }
                        native_buffer_append(output, &mut length, b"\nNSpid:\t")?;
                        if let Some(target_virtual_pid) = target_virtual_pid {
                            native_buffer_append_u32(output, &mut length, target_virtual_pid)?;
                        } else {
                            native_buffer_append(output, &mut length, b"-1")?;
                        }
                        native_buffer_append(output, &mut length, b"\n")?;
                    }
                }
                _ => return None,
            }
        }
    }
    Some(length)
}

fn native_virtual_cpuinfo(vcpus: u64, output: &mut [u8]) -> Option<usize> {
    let mut source = [0u8; 256 * 1024];
    let input_len = native_host_file_read(b"/proc/cpuinfo\0", &mut source)?;
    let mut input_offset = 0usize;
    let mut output_len = 0usize;
    let mut processors = 0u64;
    while input_offset < input_len && processors < vcpus {
        let remaining = &source[input_offset..input_len];
        let block_len = remaining
            .windows(2)
            .position(|window| window == b"\n\n")
            .map_or(remaining.len(), |offset| offset + 2);
        if source[input_offset..input_offset + block_len].starts_with(b"processor") {
            native_buffer_append(
                output,
                &mut output_len,
                &source[input_offset..input_offset + block_len],
            )?;
            processors += 1;
        }
        input_offset += block_len;
    }
    (processors == vcpus && output_len > 0).then_some(output_len)
}

fn native_virtual_proc_global(
    path: &[u8],
    processes: &ProcessTable<128>,
    tasks: &[Option<NativeSupervisorTask>; 128],
    global: [u64; 4],
    output: &mut [u8],
) -> Option<usize> {
    let now_ns = clock_nanoseconds(CLOCK_MONOTONIC);
    let elapsed_ns = now_ns.saturating_sub(global[0]);
    let elapsed_ticks = elapsed_ns / 10_000_000;
    let mut user_ticks = 0u64;
    let mut system_ticks = 0u64;
    let mut rss_pages = 0u64;
    let mut active = 0u64;
    let mut last_pid = 1u32;
    for task in tasks.iter().flatten().filter(|task| task.tracing) {
        let view = processes.view(task.virtual_id).ok()?;
        let sample = native_proc_sample(task.host_pid)?;
        user_ticks = user_ticks.saturating_add(sample.utime);
        system_ticks = system_ticks.saturating_add(sample.stime);
        if view.tgid == view.id.pid {
            rss_pages = rss_pages.saturating_add(sample.rss_pages.max(0) as u64);
        }
        active += 1;
        last_pid = core::cmp::max(last_pid, view.id.pid);
    }
    let mut length = 0usize;
    match path {
        b"/proc/stat" => {
            let total = elapsed_ticks.saturating_mul(core::cmp::max(global[2], 1));
            native_buffer_append(output, &mut length, b"cpu  ")?;
            native_buffer_append_u64(output, &mut length, user_ticks)?;
            native_buffer_append(output, &mut length, b" 0 ")?;
            native_buffer_append_u64(output, &mut length, system_ticks)?;
            native_buffer_append(output, &mut length, b" ")?;
            native_buffer_append_u64(
                output,
                &mut length,
                total.saturating_sub(user_ticks.saturating_add(system_ticks)),
            )?;
            native_buffer_append(output, &mut length, b" 0 0 0 0 0 0\nbtime ")?;
            native_buffer_append_u64(output, &mut length, global[1])?;
            native_buffer_append(output, &mut length, b"\nprocesses ")?;
            native_buffer_append_u32(output, &mut length, last_pid)?;
            native_buffer_append(output, &mut length, b"\nprocs_running ")?;
            native_buffer_append_u64(output, &mut length, active)?;
            native_buffer_append(output, &mut length, b"\nprocs_blocked 0\n")?;
        }
        b"/proc/uptime" => {
            let hundredths = elapsed_ns / 10_000_000;
            native_buffer_append_u64(output, &mut length, hundredths / 100)?;
            native_buffer_append(output, &mut length, b".")?;
            native_buffer_append_hundredths(output, &mut length, hundredths % 100)?;
            native_buffer_append(output, &mut length, b" 0.00\n")?;
        }
        b"/proc/meminfo" => {
            let total = global[3].saturating_mul(1024);
            let available = total.saturating_sub(rss_pages.saturating_mul(4));
            for (label, value) in [
                (b"MemTotal:       ".as_slice(), total),
                (b"MemFree:        ".as_slice(), available),
                (b"MemAvailable:   ".as_slice(), available),
                (b"Buffers:        ".as_slice(), 0),
                (b"Cached:         ".as_slice(), 0),
                (b"SwapTotal:      ".as_slice(), 0),
                (b"SwapFree:       ".as_slice(), 0),
            ] {
                native_buffer_append(output, &mut length, label)?;
                native_buffer_append_u64(output, &mut length, value)?;
                native_buffer_append(output, &mut length, b" kB\n")?;
            }
        }
        b"/proc/loadavg" => {
            native_buffer_append(output, &mut length, b"0.00 0.00 0.00 ")?;
            native_buffer_append_u64(output, &mut length, active)?;
            native_buffer_append(output, &mut length, b"/")?;
            native_buffer_append_u64(output, &mut length, active)?;
            native_buffer_append(output, &mut length, b" ")?;
            native_buffer_append_u32(output, &mut length, last_pid)?;
            native_buffer_append(output, &mut length, b"\n")?;
        }
        _ => return None,
    }
    Some(length)
}

fn native_virtual_kernel_stat(
    path: &[u8],
    directory: bool,
    symbolic_link: bool,
    size: u64,
) -> [u8; 144] {
    let mut stat = [0u8; 144];
    stat[0..8].copy_from_slice(&1u64.to_ne_bytes());
    stat[8..16].copy_from_slice(&1u64.to_ne_bytes());
    stat[16..24].copy_from_slice(&(if directory { 2u64 } else { 1u64 }).to_ne_bytes());
    let mode = if symbolic_link {
        0o120_777u32
    } else if directory {
        0o040_555u32
    } else {
        0o100_444u32
    };
    stat[24..28].copy_from_slice(&mode.to_ne_bytes());
    stat[28..32].copy_from_slice(&0u32.to_ne_bytes());
    stat[32..36].copy_from_slice(&0u32.to_ne_bytes());
    stat[48..56].copy_from_slice(&size.to_ne_bytes());
    stat[56..64].copy_from_slice(&4096i64.to_ne_bytes());
    stat[64..72].copy_from_slice(&size.div_ceil(512).to_ne_bytes());
    let mut hash = 1u64;
    for byte in path {
        hash = hash
            .wrapping_mul(1099511628211)
            .wrapping_add(u64::from(*byte));
    }
    stat[8..16].copy_from_slice(&hash.to_ne_bytes());
    stat
}

fn native_virtual_dirent(
    output: &mut [u8],
    length: &mut usize,
    index: u64,
    name: &[u8],
    file_type: u8,
) -> Option<()> {
    let record_len = (19usize.checked_add(name.len())?.checked_add(1)? + 7) & !7;
    let end = length.checked_add(record_len)?;
    if end > output.len() {
        return None;
    }
    output[*length..end].fill(0);
    output[*length..*length + 8].copy_from_slice(&(index + 1).to_ne_bytes());
    output[*length + 8..*length + 16].copy_from_slice(&((index + 1) as i64).to_ne_bytes());
    output[*length + 16..*length + 18].copy_from_slice(&(record_len as u16).to_ne_bytes());
    output[*length + 18] = file_type;
    output[*length + 19..*length + 19 + name.len()].copy_from_slice(name);
    *length = end;
    Some(())
}

#[allow(clippy::too_many_arguments)]
fn native_virtual_kernel_getdents(
    path: &[u8],
    current: TaskId,
    processes: &ProcessTable<128>,
    tasks: &[Option<NativeSupervisorTask>; 128],
    state: &NativeVirtualKernelState,
    virtual_fds: &[NativeVirtualKernelFd; NATIVE_VIRTUAL_KERNEL_FD_LIMIT],
    start: u64,
    output: &mut [u8],
) -> Option<(usize, u64)> {
    let mut length = 0usize;
    let mut index = 0u64;
    let mut add = |name: &[u8], file_type: u8| -> Option<()> {
        let selected = index >= start;
        if selected && native_virtual_dirent(output, &mut length, index, name, file_type).is_none()
        {
            return None;
        }
        index += 1;
        Some(())
    };
    add(b".", 4)?;
    add(b"..", 4)?;
    match path {
        b"/proc" => {
            for (name, directory) in [
                (b"self".as_slice(), 10),
                (b"stat", 8),
                (b"uptime", 8),
                (b"meminfo", 8),
                (b"mounts", 8),
                (b"loadavg", 8),
                (b"cpuinfo", 8),
                (b"version", 8),
                (b"pressure", 4),
                (b"sys", 4),
            ] {
                add(name, directory)?;
            }
            for task in tasks.iter().flatten().filter(|task| task.tracing) {
                let mut name = [0u8; 10];
                let mut name_len = 0usize;
                native_buffer_append_u32(&mut name, &mut name_len, task.virtual_id.pid)?;
                add(&name[..name_len], 4)?;
            }
        }
        b"/proc/pressure" => add(b"cpu", 8)?,
        b"/proc/sys" => {
            add(b"fs", 4)?;
            add(b"kernel", 4)?;
        }
        b"/proc/sys/fs" => {
            add(b"file-max", 8)?;
            add(b"nr_open", 8)?;
        }
        b"/proc/sys/kernel" => {
            for (name, directory) in [
                (b"cap_last_cap".as_slice(), 8),
                (b"hostname", 8),
                (b"ostype", 8),
                (b"osrelease", 8),
                (b"version", 8),
                (b"random", 4),
            ] {
                add(name, directory)?;
            }
        }
        b"/proc/sys/kernel/random" => add(b"boot_id", 8)?,
        b"/sys" => {
            add(b"kernel", 4)?;
            add(b"fs", 4)?;
            add(b"class", 4)?;
            add(b"devices", 4)?;
        }
        b"/sys/kernel" => add(b"security", 4)?,
        b"/sys/kernel/security" => add(b"lsm", 8)?,
        b"/sys/fs" => add(b"cgroup", 4)?,
        b"/sys/fs/cgroup" => {
            add(b"cgroup.controllers", 8)?;
            add(b"cgroup.procs", 8)?;
            add(b"cgroup.subtree_control", 8)?;
            for directory in state.directories.iter().filter(|directory| {
                directory.path_len > path.len()
                    && directory.path[..path.len()] == *path
                    && directory.path[path.len()] == b'/'
                    && !directory.path[path.len() + 1..directory.path_len].contains(&b'/')
            }) {
                add(&directory.path[path.len() + 1..directory.path_len], 4)?;
            }
        }
        _ if path.starts_with(b"/sys/fs/cgroup/") => {
            add(b"cgroup.controllers", 8)?;
            add(b"cgroup.procs", 8)?;
            add(b"cgroup.subtree_control", 8)?;
            add(b"cgroup.events", 8)?;
            add(b"cgroup.kill", 8)?;
            add(b"cpu.max", 8)?;
            add(b"cpu.weight", 8)?;
            add(b"memory.current", 8)?;
            add(b"memory.events", 8)?;
            add(b"memory.high", 8)?;
            add(b"memory.low", 8)?;
            add(b"memory.max", 8)?;
            add(b"memory.min", 8)?;
            add(b"pids.current", 8)?;
            add(b"pids.events", 8)?;
            add(b"pids.max", 8)?;
            for directory in state.directories.iter().filter(|directory| {
                directory.path_len > path.len()
                    && directory.path[..path.len()] == *path
                    && directory.path[path.len()] == b'/'
                    && !directory.path[path.len() + 1..directory.path_len].contains(&b'/')
            }) {
                add(&directory.path[path.len() + 1..directory.path_len], 4)?;
            }
        }
        b"/sys/class" => {
            for class in [b"block".as_slice(), b"net", b"tty", b"misc"] {
                add(class, 4)?;
            }
        }
        b"/sys/devices" => add(b"system", 4)?,
        b"/sys/devices/system" => add(b"cpu", 4)?,
        b"/sys/devices/system/cpu" => add(b"online", 8)?,
        _ => {
            let (_, supervisor, leaf) = native_virtual_task(path, current, processes, tasks)?;
            match leaf {
                b"fd" | b"fdinfo" => {
                    let mut live = [0u64; NATIVE_PROC_FD_LIMIT / 64];
                    if !native_tracee_fd_snapshot(supervisor.host_pid, &mut live) {
                        return None;
                    }
                    for fd in 0..NATIVE_PROC_FD_LIMIT {
                        if native_fd_contains(&live, fd) {
                            let mut name = [0u8; 20];
                            let mut name_len = 0usize;
                            native_buffer_append_u64(&mut name, &mut name_len, fd as u64)?;
                            add(&name[..name_len], if leaf == b"fd" { 10 } else { 8 })?;
                        }
                    }
                    // A placeholder is in the kernel's own list already.
                    let owner = native_virtual_fd_owner(supervisor.descriptor_table);
                    for descriptor in virtual_fds.iter().filter(|descriptor| {
                        descriptor.owner == owner
                            && descriptor.fd >= 0
                            && !native_fd_contains(&live, descriptor.fd as usize)
                    }) {
                        let mut name = [0u8; 20];
                        let mut name_len = 0usize;
                        native_buffer_append_u64(&mut name, &mut name_len, descriptor.fd as u64)?;
                        add(&name[..name_len], if leaf == b"fd" { 10 } else { 8 })?;
                    }
                    return Some((length, index));
                }
                b"ns" => {
                    for name in [b"mnt".as_slice(), b"pid", b"uts", b"cgroup"] {
                        add(name, 10)?;
                    }
                    return Some((length, index));
                }
                b"" => {}
                _ => return Some((length, index)),
            }
            for (name, directory) in [
                (b"stat".as_slice(), 8),
                (b"statm", 8),
                (b"comm", 8),
                (b"cgroup", 8),
                (b"status", 8),
                (b"cmdline", 8),
                (b"oom_score_adj", 8),
                (b"mountinfo", 8),
                (b"fd", 4),
                (b"fdinfo", 4),
                (b"ns", 4),
                (b"root", 10),
            ] {
                add(name, directory)?;
            }
            // The maps view is the caller's own stack boundary, so only the
            // caller's own task directory names it, matching its existence.
            if supervisor.virtual_id.pid == current.pid {
                add(b"maps", 8)?;
            }
        }
    }
    Some((length, index))
}

fn native_virtual_kernel_link(
    path: &[u8],
    current: TaskId,
    host_pid: usize,
    processes: &ProcessTable<128>,
    output: &mut [u8],
) -> Option<usize> {
    let mut length = 0usize;
    if path == b"/proc/self" {
        native_buffer_append_u32(output, &mut length, processes.view(current).ok()?.tgid)?;
    } else if native_proc_self_exe_path(path, current, processes) {
        // Rust's std::env::current_exe reads /proc/self/exe; rustc's linker
        // wrapper refuses to run when that read fails. The image link is the
        // caller's own executable as seen from the instance root, not a host
        // path, and another task's link is not answered here.
        let image = crate::tracee_io::image_link(host_pid, b"/exe").ok()?;
        native_buffer_append(output, &mut length, image.as_bytes())?;
    } else if path.ends_with(b"/root") {
        native_buffer_append(output, &mut length, b"/")?;
    } else if path.contains(&b'/') && path.windows(4).any(|part| part == b"/ns/") {
        let namespace = path.rsplit(|byte| *byte == b'/').next()?;
        native_buffer_append(output, &mut length, namespace)?;
        native_buffer_append(output, &mut length, b":[1]")?;
    } else {
        return None;
    }
    Some(length)
}

/// The answer for a virtual path with no link to read: EINVAL, as for any
/// file that is no link, but EACCES for the caller's own executable when the
/// kernel hides it (see `read_tracee_memory`).
fn native_no_link_error(
    path: &[u8],
    current: TaskId,
    host_pid: usize,
    processes: &ProcessTable<128>,
) -> i64 {
    if native_proc_self_exe_path(path, current, processes)
        && crate::tracee_io::image_link(host_pid, b"/exe") == Err(-EACCES)
    {
        -EACCES
    } else {
        -EINVAL
    }
}

/// The descriptor number a `/proc` link path names for the calling task:
/// `/proc/self/fd/N`, `/proc/<own pid>/fd/N`, `/proc/thread-self/fd/N` and
/// `/proc/{self,<own pid>}/task/<own tid>/fd/N`. Another task's descriptor
/// is None.
fn native_virtual_proc_fd_number(
    path: &[u8],
    current: TaskId,
    processes: &ProcessTable<128>,
) -> Option<usize> {
    let own = |id: &[u8]| {
        id == b"self"
            || native_parse_u64(id).is_some_and(|pid| native_names_caller(processes, current, pid))
    };
    let rest = path.strip_prefix(b"/proc/")?;
    let rest = match rest.strip_prefix(b"thread-self/") {
        Some(rest) => rest,
        None => {
            let separator = rest.iter().position(|byte| *byte == b'/')?;
            if !own(&rest[..separator]) {
                return None;
            }
            let rest = &rest[separator + 1..];
            match rest.strip_prefix(b"task/") {
                Some(task) => {
                    let separator = task.iter().position(|byte| *byte == b'/')?;
                    if native_parse_u64(&task[..separator]) != Some(u64::from(current.pid)) {
                        return None;
                    }
                    &task[separator + 1..]
                }
                None => rest,
            }
        }
    };
    let digits = rest.strip_prefix(b"fd/")?;
    usize::try_from(native_parse_u64(digits)?).ok()
}

/// The answer for a descriptor of the tracee whose `/proc/HOST/fd` entry the
/// supervisor could not look up: EACCES when the kernel hides the whole
/// directory (see `read_tracee_memory`), since the descriptor may well be open,
/// and otherwise ENOENT for a closed one.
fn native_tracee_fd_error(error: isize) -> i64 {
    if error as i64 == -EACCES {
        -EACCES
    } else {
        -2
    }
}

/// What readlink of `/proc/self/fd/N` answers for the caller's descriptor N
/// when it is no virtual kernel descriptor: its instance path; /dev/console
/// for a console descriptor (`console`); the kernel's own name for a pipe, a
/// socket or an anonymous inode (`pipe:[ino]`, `socket:[ino]`,
/// `anon_inode:[eventfd]`); `/memfd:ginux-instance` for any other file,
/// which lies outside the root and whose host name is not shown; ENOENT for
/// a descriptor that is not open, EACCES when the program hides them all.
#[inline(never)]
fn native_fd_link_answer(
    host_pid: usize,
    fd: usize,
    console: bool,
    output: &mut [u8],
) -> Result<usize, i64> {
    if let Some(length) = native_fd_instance_target(host_pid, fd, output) {
        return Ok(length);
    }
    let mut host = [0u8; 256];
    let link: &[u8] = if console {
        b"/dev/console"
    } else {
        let mut path = [0u8; 64];
        native_task_fd_path(&mut path, host_pid, b"/fd/", fd).ok_or(-2i64)?;
        let count = unsafe {
            syscall4(
                ginux_core::SYS_READLINKAT as usize,
                AT_FDCWD,
                path.as_ptr() as usize,
                host.as_mut_ptr() as usize,
                host.len(),
            )
        };
        if count < 0 {
            return Err(native_tracee_fd_error(count));
        }
        let name = &host[..count as usize];
        if (name.starts_with(b"pipe:[")
            || name.starts_with(b"socket:[")
            || name.starts_with(b"anon_inode:"))
            && name.len() < host.len()
        {
            name
        } else {
            b"/memfd:ginux-instance"
        }
    };
    if link.len() > output.len() {
        return Err(-36);
    }
    output[..link.len()].copy_from_slice(link);
    Ok(link.len())
}

fn native_virtual_kernel_override(host_pid: usize, registers: &mut UserRegs, result: i64) -> bool {
    registers.orig_rax = u64::MAX;
    ptrace(PTRACE_SETREGS, host_pid, 0, registers as *const _ as usize) >= 0
        && (native_left_stop(host_pid) || ptrace(PTRACE_SYSCALL, host_pid, 0, 0) >= 0)
        && {
            registers.rax = result as u64;
            true
        }
}

#[repr(C)]
struct SeccompData {
    nr: i32,
    arch: u32,
    instruction_pointer: u64,
    args: [u64; 6],
}

#[repr(C)]
struct SeccompNotification {
    id: u64,
    pid: u32,
    flags: u32,
    data: SeccompData,
}

#[repr(C)]
struct SeccompNotificationResponse {
    id: u64,
    value: i64,
    error: i32,
    flags: u32,
}

struct BrokerPidMap {
    audit_lock: AtomicU32,
    foreground_group: AtomicU32,
    entries: [AtomicU64; 128],
    process_groups: [AtomicU32; 128],
    suspend_requests: [AtomicU32; 128],
}

impl BrokerPidMap {
    fn new() -> Self {
        Self {
            audit_lock: AtomicU32::new(0),
            foreground_group: AtomicU32::new(0),
            entries: [const { AtomicU64::new(0) }; 128],
            process_groups: [const { AtomicU32::new(0) }; 128],
            suspend_requests: [const { AtomicU32::new(0) }; 128],
        }
    }

    fn lock_audit(&self) {
        if self
            .audit_lock
            .compare_exchange(0, 1, Ordering::Acquire, Ordering::Relaxed)
            .is_ok()
        {
            return;
        }
        loop {
            if self.audit_lock.swap(2, Ordering::Acquire) == 0 {
                return;
            }
            let _ = unsafe {
                syscall6(
                    SYS_FUTEX_HOST,
                    &self.audit_lock as *const AtomicU32 as usize,
                    FUTEX_WAIT,
                    2,
                    0,
                    0,
                    0,
                )
            };
        }
    }

    fn unlock_audit(&self) {
        if self.audit_lock.fetch_sub(1, Ordering::Release) == 1 {
            return;
        }
        self.audit_lock.store(0, Ordering::Release);
        let _ = unsafe {
            syscall6(
                SYS_FUTEX_HOST,
                &self.audit_lock as *const AtomicU32 as usize,
                FUTEX_WAKE,
                1,
                0,
                0,
                0,
            )
        };
    }

    fn set(&self, host_pid: usize, virtual_pid: u32, process_group: u32) -> bool {
        let encoded = ((host_pid as u64) << 32) | u64::from(virtual_pid);
        for (index, entry) in self.entries.iter().enumerate() {
            let current = entry.load(Ordering::Acquire);
            if current >> 32 == host_pid as u64 {
                self.suspend_requests[index].store(0, Ordering::Release);
                self.process_groups[index].store(process_group, Ordering::Release);
                entry.store(encoded, Ordering::Release);
                return true;
            }
            if current == 0
                && entry
                    .compare_exchange(0, encoded, Ordering::AcqRel, Ordering::Acquire)
                    .is_ok()
            {
                self.suspend_requests[index].store(0, Ordering::Release);
                self.process_groups[index].store(process_group, Ordering::Release);
                return true;
            }
        }
        false
    }

    fn remove(&self, host_pid: usize) {
        for (index, entry) in self.entries.iter().enumerate() {
            let current = entry.load(Ordering::Acquire);
            if current >> 32 == host_pid as u64 {
                entry.store(0, Ordering::Release);
                self.process_groups[index].store(0, Ordering::Release);
                self.suspend_requests[index].store(0, Ordering::Release);
                return;
            }
        }
    }

    fn update_process_group(&self, host_pid: usize, process_group: u32) -> bool {
        for (index, entry) in self.entries.iter().enumerate() {
            if entry.load(Ordering::Acquire) >> 32 == host_pid as u64 {
                self.process_groups[index].store(process_group, Ordering::Release);
                return true;
            }
        }
        false
    }

    fn set_foreground_group(&self, process_group: u32) {
        self.foreground_group
            .store(process_group, Ordering::Release);
    }

    fn foreground_group(&self) -> u32 {
        self.foreground_group.load(Ordering::Acquire)
    }

    fn signal_foreground(&self, signal: usize) -> bool {
        let foreground = self.foreground_group.load(Ordering::Acquire);
        let mut delivered = false;
        for (index, entry) in self.entries.iter().enumerate() {
            let encoded = entry.load(Ordering::Acquire);
            if encoded != 0 && self.process_groups[index].load(Ordering::Acquire) == foreground {
                let host_pid = (encoded >> 32) as usize;
                if signal == SIGTSTP {
                    self.suspend_requests[index].store(1, Ordering::Release);
                }
                if unsafe { syscall2(SYS_KILL, host_pid, signal) } == 0 {
                    delivered = true;
                } else if signal == SIGTSTP {
                    self.suspend_requests[index].store(0, Ordering::Release);
                }
            }
        }
        delivered
    }

    fn take_suspend_request(&self, host_pid: usize) -> bool {
        for (index, entry) in self.entries.iter().enumerate() {
            if entry.load(Ordering::Acquire) >> 32 == host_pid as u64 {
                return self.suspend_requests[index].swap(0, Ordering::AcqRel) != 0;
            }
        }
        false
    }

    fn virtual_pid(&self, host_pid: u32) -> Option<u32> {
        self.entries.iter().find_map(|entry| {
            let encoded = entry.load(Ordering::Acquire);
            (encoded >> 32 == u64::from(host_pid)).then_some(encoded as u32)
        })
    }
}

fn native_shared_pid_map() -> Option<&'static BrokerPidMap> {
    let address = unsafe {
        syscall6(
            SYS_MMAP_HOST,
            0,
            core::mem::size_of::<BrokerPidMap>(),
            PROT_READ_WRITE,
            MAP_SHARED_ANONYMOUS,
            usize::MAX,
            0,
        )
    };
    if address < 0 {
        return None;
    }
    let map = address as *mut BrokerPidMap;
    unsafe { map.write(BrokerPidMap::new()) };
    Some(unsafe { &*map })
}

fn native_console_control_broker(pid_map: &'static BrokerPidMap, root_descriptor: usize) -> isize {
    const PR_SET_PDEATHSIG: usize = 1;
    const CONTROL_FD: usize = 10;
    let child = unsafe { syscall0(SYS_FORK) };
    if child != 0 {
        return child;
    }
    if unsafe { syscall2(SYS_PRCTL, PR_SET_PDEATHSIG, SIGKILL) } < 0 {
        exit_process(130);
    }
    let _ = unsafe { syscall1(SYS_CLOSE_HOST, root_descriptor) };
    native_result::close_in_child();
    let mut command = 0u8;
    loop {
        let read = unsafe {
            syscall3(
                SYS_READ_HOST,
                CONTROL_FD,
                &mut command as *mut u8 as usize,
                1,
            )
        };
        if read != 1 {
            exit_process(131);
        }
        if command == b'I' {
            let _ = pid_map.signal_foreground(SIGINT);
        } else if command == b'S' {
            let _ = pid_map.signal_foreground(SIGTSTP);
        }
    }
}

fn native_duplicate_listener(pid: usize, descriptor: usize) -> isize {
    let pidfd = unsafe { syscall2(SYS_PIDFD_OPEN, pid, 0) };
    if pidfd < 0 {
        return pidfd;
    }
    let listener = unsafe { syscall3(SYS_PIDFD_GETFD, pidfd as usize, descriptor, 0) };
    let _ = unsafe { syscall1(SYS_CLOSE_HOST, pidfd as usize) };
    listener
}

fn native_yield_broker(
    listener: usize,
    audit_mode: AuditMode,
    instance_id: &[u8],
    contract: &EffectiveContract,
    pid_map: &BrokerPidMap,
) -> ! {
    const AUDIT_EVENT_LIMIT: u64 = 8192;
    const ENOENT: isize = 2;
    const EINTR: isize = 4;
    let _ = unsafe { syscall5(SYS_PRCTL, PR_SET_PDEATHSIG, SIGKILL, 0, 0, 0) };
    let rule = contract
        .syscall_rule(24)
        .filter(|rule| matches!(rule.action, ContractAction::Mediate))
        .filter(|_| matches!(decide_systemd(24, false).action, Action::Mediate))
        .unwrap_or_else(|| exit_process(130));
    let mut budget = AuditBudget::new(AUDIT_EVENT_LIMIT);
    let adaptive_spin = native_broker_online_cpus() > 1;
    let mut active_burst = false;
    loop {
        if adaptive_spin && active_burst {
            active_burst = native_listener_wait_briefly(listener);
        }
        let mut notification = SeccompNotification {
            id: 0,
            pid: 0,
            flags: 0,
            data: SeccompData {
                nr: 0,
                arch: 0,
                instruction_pointer: 0,
                args: [0; 6],
            },
        };
        let received = unsafe {
            syscall3(
                SYS_IOCTL_HOST,
                listener,
                SECCOMP_IOCTL_NOTIF_RECV,
                &mut notification as *mut _ as usize,
            )
        };
        // A signal can take the caller out of its yield before the receive,
        // leaving a stale wakeup that fails with ENOENT. Since Linux 6.11 it
        // also fails with ENOENT once no instance task remains, which the
        // listener reports as a hang-up. Before 6.6, stopping, freezing or
        // attaching to this broker fails the receive with EINTR.
        if received == -EINTR || (received == -ENOENT && !native_listener_hung_up(listener)) {
            continue;
        }
        if received < 0 {
            exit_process(0);
        }
        if notification.data.nr != 24 {
            exit_process(130);
        }
        let Some(virtual_pid) = pid_map.virtual_pid(notification.pid) else {
            // Killed after the receive and removed from the map by now: its
            // yield is over, so there is nobody to answer.
            let valid = unsafe {
                syscall3(
                    SYS_IOCTL_HOST,
                    listener,
                    SECCOMP_IOCTL_NOTIF_ID_VALID,
                    &notification.id as *const _ as usize,
                )
            };
            if valid == -ENOENT {
                continue;
            }
            exit_process(133);
        };
        match if audit_mode == AuditMode::Disabled {
            AuditDisposition::Drop
        } else {
            budget.admit()
        } {
            AuditDisposition::Emit => {
                let mut record = [0u8; 512];
                let mut length = 0usize;
                if native_buffer_append(&mut record, &mut length, b"GINUX_NATIVE_AUDIT: sequence=")
                    .is_none()
                    || native_buffer_append_u64(&mut record, &mut length, notification.id).is_none()
                    || native_buffer_append(&mut record, &mut length, b" instance=").is_none()
                    || native_buffer_append(&mut record, &mut length, instance_id).is_none()
                    || native_buffer_append(&mut record, &mut length, b" virtual-pid=").is_none()
                    || native_buffer_append_u64(&mut record, &mut length, u64::from(virtual_pid))
                        .is_none()
                    || native_buffer_append(&mut record, &mut length, b" contract=").is_none()
                    || native_buffer_append(&mut record, &mut length, contract.digest()).is_none()
                    || native_buffer_append(
                        &mut record,
                        &mut length,
                        b" operation=syscall.sched_yield policy-source=",
                    )
                    .is_none()
                    || native_buffer_append(&mut record, &mut length, rule.source.as_bytes())
                        .is_none()
                    || native_buffer_append(&mut record, &mut length, b" policy-rule=").is_none()
                    || native_buffer_append_u64(&mut record, &mut length, rule.source_rule as u64)
                        .is_none()
                    || native_buffer_append(
                        &mut record,
                        &mut length,
                        b" phase=entry syscall=24 action=mediate surface=task-yield result=0\n",
                    )
                    .is_none()
                {
                    exit_process(131);
                }
                pid_map.lock_audit();
                write_all_to(2, &record[..length]);
                pid_map.unlock_audit();
            }
            AuditDisposition::Drop => {}
            AuditDisposition::DropAndReport(dropped) => {
                pid_map.lock_audit();
                write_all_to(2, b"GINUX_AUDIT_DROPPED: instance=");
                write_all_to(2, instance_id);
                write_all_to(2, b" contract=");
                write_all_to(2, contract.digest());
                write_all_to(2, b" limit=");
                write_u64_to(2, AUDIT_EVENT_LIMIT);
                write_all_to(2, b" dropped=");
                write_u64_to(2, dropped);
                write_all_to(2, b"\n");
                pid_map.unlock_audit();
            }
        }
        let response = SeccompNotificationResponse {
            id: notification.id,
            value: 0,
            error: 0,
            // Receiving the notification has already descheduled the caller
            // and let other runnable work proceed. Return Linux's defined
            // success result directly instead of executing a second host
            // sched_yield after the mediated yield has completed.
            flags: 0,
        };
        let sent = unsafe {
            syscall3(
                SYS_IOCTL_HOST,
                listener,
                SECCOMP_IOCTL_NOTIF_SEND,
                &response as *const _ as usize,
            )
        };
        // ENOENT: a signal took the caller out of its yield after the
        // receive, and Linux has already returned EINTR or restarted it.
        if sent < 0 && sent != -ENOENT {
            exit_process(132);
        }
        active_burst = true;
    }
}

fn native_broker_online_cpus() -> u32 {
    const SYS_SCHED_GETAFFINITY: usize = 204;
    let mut mask = [0u64; 16];
    let bytes = unsafe {
        syscall3(
            SYS_SCHED_GETAFFINITY,
            0,
            core::mem::size_of_val(&mask),
            mask.as_mut_ptr() as usize,
        )
    };
    if bytes <= 0 {
        return 1;
    }
    let words = ((bytes as usize) / core::mem::size_of::<u64>()).min(mask.len());
    mask[..words].iter().map(|w| w.count_ones()).sum()
}

fn native_listener_wait_briefly(listener: usize) -> bool {
    #[repr(C)]
    struct PollFd {
        fd: i32,
        events: i16,
        revents: i16,
    }
    for _ in 0..256 {
        let mut descriptor = PollFd {
            fd: listener as i32,
            events: 1,
            revents: 0,
        };
        let ready = unsafe { syscall3(7, &mut descriptor as *mut _ as usize, 1, 0) };
        if ready != 0 {
            return true;
        }
        for _ in 0..16 {
            core::hint::spin_loop();
        }
    }
    false
}

fn native_listener_hung_up(listener: usize) -> bool {
    #[repr(C)]
    struct PollFd {
        fd: i32,
        events: i16,
        revents: i16,
    }
    let mut descriptor = PollFd {
        fd: listener as i32,
        events: 1,
        revents: 0,
    };
    let result = unsafe { syscall3(7, &mut descriptor as *mut _ as usize, 1, 0) };
    result < 0 || descriptor.revents & 16 != 0
}

/// A new task whose first stop came before its creator's event, the only report
/// that names it. The kernel traces it and filters its calls from its creation
/// on, and the supervisor does not resume it before it is in its table.
#[derive(Clone, Copy)]
struct UnclaimedChild {
    host_pid: usize,
    /// The slots one of which created it. A creator that is killed before its
    /// event is reported never names its child.
    creators: u128,
}

const EMPTY_UNCLAIMED_CHILD: UnclaimedChild = UnclaimedChild {
    host_pid: 0,
    creators: 0,
};

/// Ends the new tasks that no creator can name any more, as if the creator had
/// been killed just before it made them. A new thread ends with its group: a
/// thread is only ever killed with all the threads there are, or by an exec of
/// another one, which ends them too. A `tgkill` that takes the id for a whole
/// process therefore finds processes only.
///
/// Called before every wait, so a named child has left the list by then.
fn native_end_unclaimed(unclaimed: &[UnclaimedChild; 16]) {
    for child in unclaimed {
        if child.host_pid != 0 && child.creators == 0 {
            let _ = unsafe { syscall3(SYS_TGKILL, child.host_pid, child.host_pid, SIGKILL) };
        }
    }
}

/// The slot's creation call is over, with its event handled if it had one.
fn native_retire_creator(slot: usize, creators: &mut u128, unclaimed: &mut [UnclaimedChild; 16]) {
    *creators &= !(1u128 << slot);
    for child in unclaimed {
        child.creators &= !(1u128 << slot);
    }
}

fn supervise_native(
    pid: usize,
    instance: &mut Instance,
    mode: usize,
    root_descriptor: usize,
    contract: EffectiveContract,
    bootstrap_phase: bool,
    direct_yield: bool,
) -> ! {
    // The host pseudo-terminal process group also contains this supervisor.
    // Ctrl-C must interrupt the attached instance task without terminating
    // Ginux itself. The tracee was forked before this point, so blocking
    // SIGINT here affects only the supervisor; instance tasks retain normal
    // terminal interrupt semantics.
    let interrupt_mask = (1u64 << (SIGINT - 1)) | (1u64 << (SIGTSTP - 1));
    if unsafe {
        syscall4(
            SYS_RT_SIGPROCMASK,
            SIG_BLOCK,
            &interrupt_mask as *const _ as usize,
            0,
            core::mem::size_of::<u64>(),
        )
    } < 0
    {
        native_fail(instance, pid, b"native supervisor SIGINT mask failed");
    }
    const AUDIT_EVENT_LIMIT: u64 = 8192;
    const AUDIT_PREFIX: &[u8] = b"GINUX_NATIVE_AUDIT: sequence=";
    let audit_mode = instance.config().audit_mode;
    let audit_instance_id = instance.config().id;
    let audit_budget = Cell::new(AuditBudget::new(AUDIT_EVENT_LIMIT));
    let suppress_audit_record = Cell::new(false);
    let audit_locked = Cell::new(false);
    let pid_map = native_shared_pid_map()
        .unwrap_or_else(|| native_fail(instance, pid, b"native broker PID map failed"));
    let write_all = |bytes: &[u8]| {
        if bytes == AUDIT_PREFIX {
            let disposition = if audit_mode == AuditMode::Disabled {
                AuditDisposition::Drop
            } else {
                let mut budget = audit_budget.get();
                let disposition = budget.admit();
                audit_budget.set(budget);
                disposition
            };
            match disposition {
                AuditDisposition::Emit => {
                    pid_map.lock_audit();
                    audit_locked.set(true);
                    suppress_audit_record.set(false);
                }
                AuditDisposition::Drop => suppress_audit_record.set(true),
                AuditDisposition::DropAndReport(dropped) => {
                    suppress_audit_record.set(true);
                    pid_map.lock_audit();
                    write_all_to(2, b"GINUX_AUDIT_DROPPED: instance=");
                    write_all_to(2, audit_instance_id.as_bytes());
                    write_all_to(2, b" contract=");
                    write_all_to(2, contract.digest());
                    write_all_to(2, b" limit=");
                    write_u64_to(2, AUDIT_EVENT_LIMIT);
                    write_all_to(2, b" dropped=");
                    write_u64_to(2, dropped);
                    write_all_to(2, b"\n");
                    pid_map.unlock_audit();
                }
            }
        }
        if !suppress_audit_record.get() {
            write_all_to(2, bytes);
        }
        if bytes.ends_with(b"\n") {
            if audit_locked.replace(false) {
                pid_map.unlock_audit();
            }
            suppress_audit_record.set(false);
        }
    };
    let write_u64 = |value: u64| {
        if !suppress_audit_record.get() {
            write_u64_to(2, value);
        }
    };
    let write_i64 = |value: i64| {
        if !suppress_audit_record.get() {
            write_i64_to(2, value);
        }
    };
    let write_tracee_string = |pid: usize, address: usize| {
        if !suppress_audit_record.get() {
            write_tracee_string_to(2, pid, address);
        }
    };
    let line = |message: &[u8]| {
        write_all(message);
        write_all(b"\n");
    };
    let instance_start_ns = clock_nanoseconds(CLOCK_MONOTONIC);
    let instance_start_realtime_seconds = clock_nanoseconds(CLOCK_REALTIME) / 1_000_000_000;
    let instance_token = identity_token(instance.config().id.as_bytes());
    let root_object = descriptor_object_id(root_descriptor)
        .unwrap_or_else(|| native_fail(instance, pid, b"native root capability lost"));
    let root_capability = Capability::new(
        CapabilityKind::Root,
        instance_token,
        instance_start_ns.max(1),
        1,
        root_object,
        Rights::LOOKUP.union(Rights::READ),
    );
    // The tracee kernel fs context owns cwd.  Ginux never reconstructs it
    // from a host pathname; chdir/fchdir and CLONE_FS operate on that same
    // same-instance kernel object under continuous supervision.
    let cwd_capability = Capability::new(
        CapabilityKind::WorkingDirectory,
        instance_token,
        instance_start_ns.max(1),
        1,
        root_object,
        Rights::LOOKUP,
    );

    let mut status = 0i32;
    if wait(pid, &mut status) < 0 {
        native_fail(instance, pid, b"native tracee wait after exec failed");
    }
    if !stopped(status) || ((status >> 8) & 0xff) as usize != SIGSTOP {
        write_all(b"GINUX_NATIVE: pre-filter-status=");
        write_i64(status as i64);
        write_all(b"\n");
        native_fail(
            instance,
            pid,
            b"native tracee did not stop before filter install",
        );
    }
    if mode == 3 && !native_limit_cpus(pid, instance.config().vcpus) {
        native_fail(instance, pid, b"native vcpu affinity failed");
    }
    let options = PTRACE_O_TRACESYSGOOD
        | PTRACE_O_TRACEFORK
        | PTRACE_O_TRACEVFORK
        | PTRACE_O_TRACECLONE
        | PTRACE_O_TRACEEXEC
        | PTRACE_O_TRACEEXIT
        | PTRACE_O_TRACESECCOMP
        | PTRACE_O_EXITKILL;
    if ptrace(PTRACE_SETOPTIONS, pid, 0, options) < 0 {
        native_fail(instance, pid, b"native ptrace setup failed");
    }
    if ptrace(PTRACE_CONT, pid, 0, 0) < 0 {
        native_fail(instance, pid, b"native ptrace resume failed");
    }
    if mode == 3 {
        write_all(
            b"GINUX_NATIVE: backend=ptrace-native profile=balanced elf-loader=host contract=",
        );
        line(contract_label(instance.config()));
        line(b"GINUX_NATIVE: virtual-pid=1 virtual-ppid=0 root=oci-overlay");
    } else {
        write_all(
            b"GINUX_NATIVE: backend=ptrace-native profile=balanced elf-loader=host contract=",
        );
        line(contract_label(instance.config()));
        // The same decision `native_tracee` applied before exec.
        let identity = managed_host_identity();
        write_all(b"GINUX_NATIVE: tracee-uid=");
        write_u64(identity.uid as u64);
        write_all(b" tracee-gid=");
        write_u64(identity.gid as u64);
        line(b" root=oci-read-only");
    }

    let mut sequence = 0u64;
    let mut processes: ProcessTable<128> = ProcessTable::new();
    let virtual_credentials = if mode == 3 {
        if instance.config().access_uid == 0 && instance.config().access_gid == 0 {
            Credentials::root()
        } else {
            Credentials::unprivileged(
                instance.config().access_uid as u32,
                instance.config().access_gid as u32,
            )
        }
    } else {
        Credentials::unprivileged(1000, 1000)
    };
    // The host identity the tracee runs as, chosen by the same decision
    // native_tracee applied before exec. A metadata result owned by it is
    // the workload's own file and reads as owned by its virtual identity.
    let tracee_host_identity = managed_host_identity();
    let tracee_host_owner = (
        tracee_host_identity.uid as u32,
        tracee_host_identity.gid as u32,
    );
    let root_virtual = processes
        .create_init(virtual_credentials)
        .unwrap_or_else(|_| native_fail(instance, pid, b"native virtual init failed"));
    let root_view = processes
        .view(root_virtual)
        .unwrap_or_else(|_| native_fail(instance, pid, b"native root process view failed"));
    if !pid_map.set(pid, root_virtual.pid, root_view.process_group) {
        native_fail(instance, pid, b"native broker PID map full");
    }
    pid_map.set_foreground_group(root_view.process_group);
    let control_available = unsafe { syscall2(SYS_FCNTL as usize, 10, F_GETFD as usize) } >= 0;
    let mut control_broker_pid = 0isize;
    let mut tasks: [Option<NativeSupervisorTask>; 128] = [None; 128];
    let mut network_buffers: [native_network::Buffer; 128] =
        core::array::from_fn(|_| native_network::Buffer::empty());
    let mut path_buffers: [native_path::Buffer; 128] =
        core::array::from_fn(|_| native_path::Buffer::empty());
    let mut timers = native_timer::Timers::new();
    let mut retired_credentials = [EMPTY_RETIRED_CREDENTIAL; 128];
    let mut next_retired_credential = 0usize;
    let mut virtual_kernel_fds = [EMPTY_VIRTUAL_KERNEL_FD; NATIVE_VIRTUAL_KERNEL_FD_LIMIT];
    let mut virtual_kernel_state = NativeVirtualKernelState::new();
    let mut socket_objects = [EMPTY_SOCKET_OBJECT; NATIVE_SOCKET_OBJECT_LIMIT];
    let mut unclaimed = [EMPTY_UNCLAIMED_CHILD; 16];
    // Task slots inside a call that can create a task, until their next stop
    // has been handled.
    let mut creators = 0u128;
    let mut peak_managed_tasks = 1usize;
    let mut yield_broker_pid = 0usize;
    let mut root_console_fds = [0u64; NATIVE_PROC_FD_LIMIT / 64];
    // The protected console aliases inherited stdin. Stdout and stderr keep
    // their actual inherited file descriptions and become console
    // descriptors only if the workload duplicates a console onto them.
    for descriptor in [0, INSTANCE_CONSOLE_FD] {
        if !native_fd_set(&mut root_console_fds, descriptor) {
            native_fail(instance, pid, b"native console descriptor table full");
        }
    }
    let mut descriptor_tables = [EMPTY_NATIVE_DESCRIPTOR_TABLE; 128];
    descriptor_tables[0] = NativeDescriptorTable {
        in_use: true,
        generation: 1,
        console_fd: INSTANCE_CONSOLE_FD as i64,
        console_fds: root_console_fds,
        pipe_fds: [0; NATIVE_PROC_FD_LIMIT / 64],
        cloexec: [0; NATIVE_PROC_FD_LIMIT / 64],
        socket_aliases: [EMPTY_SOCKET_ALIAS; NATIVE_SOCKET_FD_LIMIT],
        mutation_owner: 0,
    };
    let mut next_descriptor_generation = 2u64;
    // Slots whose private pathname mapping a successful exec retained in a
    // still-live shared address space (a vfork parent or thread-group
    // sibling). The mapping belongs to this supervisor and the reserved
    // replay range, so the next snapshot at that slot replaces it instead of
    // failing on the occupied address. Task slots are reused, so without this
    // an exec per child would collide with the previous child's mapping. A task
    // killed in the middle of a replay leaves its mapping in the same way.
    let mut abandoned_path_slots = 0u128;
    // The same for the network and clone snapshots of killed tasks.
    let mut abandoned_network_slots = 0u128;
    let mut abandoned_clone_slots = 0u128;
    let mut deferred_stops = [0i32; 128];
    // Task slots whose running call or delivered signal can kill other tasks,
    // until their next stop. Such a task may be killed out of the stop that is
    // being handled; resuming it then would skip its exit stop, which is left
    // to the next wait instead (see native_left_stop).
    let killers = Cell::new(0u128);
    // Task slots held in their exit stop until their list of robust locks is
    // done, and how many other stops may still come before the next part. Then
    // the locks each slot's running execve names by the host tid.
    let mut robust_exits = ginux_process::robust_list::Held::NONE;
    let mut robust_delay = 0u8;
    let mut robust_execs = [robust_list::Words::NONE; 128];
    // The next task slot to look at for a task that is ending and whose stop
    // goes before all others, 128 for none (see native_slots_short).
    let mut sweep = 128usize;
    let ptrace = |request: usize, target: usize, address: usize, data: usize| {
        if matches!(request, PTRACE_CONT | PTRACE_SYSCALL)
            && killers.get() != 0
            && native_left_stop(target)
        {
            return 0;
        }
        ptrace(request, target, address, data)
    };
    let mut filesystem_barrier = ginux_fs_policy::namespace_commit::Barrier::new();
    tasks[0] = Some(NativeSupervisorTask {
        host_pid: pid,
        path_snapshot_slot: 0,
        clone_call: native_clone::Pending::empty(),
        network_call: native_network::Pending::empty(),
        path_call: native_path::Pending::empty(),
        filesystem_lease: ginux_fs_policy::namespace_commit::Lease::None,
        filesystem_wait: ginux_fs_policy::namespace_commit::Lease::None,
        replay_signal_mask: EMPTY_REPLAY_SIGNAL_MASK,
        lifetime_pidfd: -1,
        virtual_id: root_virtual,
        start_ticks: 0,
        shared_vm: false,
        creating_task: None,
        awaiting_exit: false,
        override_exit: false,
        override_result: 0,
        entry_call: None,
        restart_block: None,
        pending_console_open: false,
        pending_console_duplicate: 0,
        pending_console_cloexec: false,
        pending_device_arguments: None,
        pending_protected_duplicate: false,
        pending_virtual_duplicate: false,
        virtual_descriptor_made: false,
        pending_reopen_truncate: -1,
        descriptor_table: 0,
        descriptor_barrier: usize::MAX,
        pipefd_address: 0,
        child_tid: 0,
        robust_list: 0,
        robust_walk: None,
        pending_socket_duplicate: 0,
        pending_socket_cloexec: false,
        pending_socket_family: 0,
        pending_socket_type: 0,
        pending_getsockname: 0,
        cgroup_procs_fds: [0; NATIVE_PROC_FD_LIMIT / 64],
        pending_cgroup_procs_open: false,
        capability_bounding: (1u64 << 41) - 1,
        personality: 0,
        seccomp_filtered: false,
        pending_mountinfo_open: false,
        mountinfo_fd: -1,
        pending_recvmsg: 0,
        scm_rights_cleanup: EMPTY_SCM_RIGHTS_CLEANUP,
        pending_peercred: 0,
        pending_stat: 0,
        pending_statx: false,
        pending_timer: false,
        close_range_first: -1,
        close_range_last: -1,
        close_range_split: NativeCloseRangeSplit::IDLE,
        syscall: 0,
        translated_rdi: 0,
        waitid_info: 0,
        waitid_selector: 0,
        initial_stop_pending: false,
        initial_exec_pending: true,
        job_stop_pending: false,
        job_stopped: false,
        tracing: true,
        limits: native_default_limits(),
    });
    let memfd_device = native_probe_memfd_device();
    loop {
        // Every stop's handling finishes its audit record before it goes
        // back to waiting, because the record's newline releases the audit
        // lock the brokers share. The only exception is a task killed out of
        // its stop mid-record (native_killed_or_fail): finish that record
        // here rather than hold the lock across the wait, where the next
        // record would wait for it forever. A record dropped by the audit
        // budget holds no lock, but its newline still ends the suppression,
        // which would otherwise swallow the next stop's network and policy
        // audit lines.
        if audit_locked.get() || suppress_audit_record.get() {
            write_all(b" result=killed-in-stop\n");
        }
        native_end_unclaimed(&unclaimed);
        if robust_delay == 0 {
            // One part of one list, when nobody else has anything to report
            // or after eight others had their turn.
            if let Some(slot) = robust_exits.next_turn() {
                robust_delay = 8;
                if tasks[slot].as_mut().is_none_or(native_end_task) {
                    robust_exits.remove(slot);
                }
            }
        }
        let deferred_ready = |slot: usize, status: &i32| {
            if *status == 0 {
                return false;
            }
            tasks[slot].is_some_and(|candidate| {
                let owner = descriptor_tables[candidate.descriptor_table].mutation_owner;
                (owner == 0 || owner == candidate.host_pid)
                    && filesystem_barrier.can_acquire(
                        slot,
                        candidate.host_pid,
                        candidate.filesystem_wait,
                    )
            })
        };
        let ready_deferred = deferred_stops
            .iter()
            .enumerate()
            .position(|(slot, status)| deferred_ready(slot, status));
        let waited = if let Some(slot) = ready_deferred {
            status = deferred_stops[slot];
            deferred_stops[slot] = 0;
            let host_pid = tasks[slot].map_or(0, |candidate| candidate.host_pid);
            if native_left_stop(host_pid) {
                continue;
            }
            host_pid as isize
        } else {
            status = 0;
            let mut wait = |pid: usize, options: usize| unsafe {
                syscall4(SYS_WAIT4, pid, &mut status as *mut _ as usize, options, 0)
            };
            let mut waited = 0;
            while waited <= 0 && sweep < 128 {
                if let Some(task) = &tasks[sweep] {
                    if killers.get() >> sweep & 1 == 1
                        || native_stop_code(task.host_pid) == Ok(NATIVE_EXIT_STOP)
                    {
                        waited = wait(task.host_pid, 1); // WNOHANG
                    }
                }
                sweep += 1;
            }
            if waited <= 0 {
                waited = wait(-1isize as usize, !robust_exits.is_empty() as usize);
            }
            waited
        };
        if waited == 0 && !robust_exits.is_empty() {
            robust_delay = 0;
            continue;
        }
        robust_delay = robust_delay.saturating_sub(1);
        if waited <= 0 {
            native_fail(instance, pid, b"native wait-any failed");
        }
        let host_pid = waited as usize;
        if host_pid == yield_broker_pid {
            let exit_status = if status & 0x7f == 0 {
                status >> 8
            } else {
                128 + (status & 0x7f)
            };
            yield_broker_pid = 0;
            if exit_status != 0 {
                native_fail(instance, pid, b"native yield broker failed");
            }
            continue;
        }
        if control_broker_pid > 0 && host_pid == control_broker_pid as usize {
            native_fail(instance, pid, b"native console control broker exited");
        }
        let mut task_index = tasks
            .iter()
            .position(|task| task.is_some_and(|task| task.host_pid == host_pid));
        // A thread that execs takes its leader's host PID, and the exec event
        // is reported under that PID. Linux reports the end of every other
        // thread before it, but never the old leader's. So the one thread
        // still recorded beside the leader is the caller. It goes on as the
        // leader: same PID, parent and children.
        if let Some((leader_slot, caller_slot)) = task_index
            .filter(|_| stopped(status) && (status as usize) >> 16 == PTRACE_EVENT_EXEC)
            .and_then(|slot| Some((slot, native_group_thread(&tasks, &processes, slot)?)))
        {
            let mut leader = tasks[leader_slot].unwrap();
            let mut caller = tasks[caller_slot].unwrap();
            let former_tid = caller.host_pid;
            if !native_release_task(
                leader_slot,
                &mut leader,
                &tasks,
                &mut deferred_stops,
                &mut filesystem_barrier,
                &mut descriptor_tables,
                &mut socket_objects,
                &mut virtual_kernel_fds,
            ) || !filesystem_barrier.release(caller_slot, former_tid, caller.filesystem_lease)
            {
                native_fail(instance, pid, b"native exec filesystem barrier lost");
            }
            native_abandon_snapshots(
                leader_slot,
                &mut leader,
                &mut abandoned_path_slots,
                &mut abandoned_network_slots,
                &mut abandoned_clone_slots,
            );
            tasks[leader_slot] = None;
            killers.set(killers.get() & !(1u128 << leader_slot));
            robust_exits.remove(leader_slot);
            native_retire_creator(leader_slot, &mut creators, &mut unclaimed);
            pid_map.remove(former_tid);
            if caller.descriptor_barrier != usize::MAX {
                descriptor_tables[caller.descriptor_barrier].mutation_owner = host_pid;
            }
            (caller.virtual_id, _) = processes
                .exec_group(caller.virtual_id)
                .unwrap_or_else(|_| native_fail(instance, pid, b"native virtual exec failed"));
            caller.filesystem_lease = ginux_fs_policy::namespace_commit::Lease::None;
            caller.host_pid = host_pid;
            caller.lifetime_pidfd = leader.lifetime_pidfd;
            caller.start_ticks = leader.start_ticks;
            tasks[caller_slot] = Some(caller);
            task_index = Some(caller_slot);
        }
        let exiting = stopped(status) && (status as usize) >> 16 == PTRACE_EVENT_EXIT;
        let Some(task_index) = task_index else {
            if exiting {
                // Killed before its creator's event named it. It holds no
                // lock yet.
                let _ = crate::supervisor::ptrace(PTRACE_CONT, host_pid, 0, 0);
                continue;
            }
            if !stopped(status) {
                // Its creator was killed as well, or its event fails below.
                for child in unclaimed.iter_mut() {
                    if child.host_pid == host_pid {
                        *child = EMPTY_UNCLAIMED_CHILD;
                    }
                }
                continue;
            }
            if ((status >> 8) & 0xff) as u8 != 19 {
                native_fail(instance, pid, b"unknown native tracee");
            }
            let Some(slot) = unclaimed.iter_mut().find(|child| child.host_pid == 0) else {
                native_fail(instance, pid, b"pending native child table full");
            };
            *slot = UnclaimedChild { host_pid, creators };
            continue;
        };
        let mut task = tasks[task_index].unwrap();
        killers.set(killers.get() & !(1u128 << task_index));
        robust_exits.remove(task_index);
        if exiting {
            // The task can run no more workload code, its memory is still
            // there, and the kernel has not looked at its robust locks yet.
            // This stop is never deferred: an execve that owns the descriptor
            // barrier waits for its sibling threads to get past it. A stop
            // deferred earlier ended with the kill.
            deferred_stops[task_index] = 0;
            robust_execs[task_index] = robust_list::Words::NONE;
            if task.robust_list != 0 {
                task.robust_walk = robust_list::follow(host_pid, task.robust_list);
                task.robust_list = 0;
            }
            native_retire_creator(task_index, &mut creators, &mut unclaimed);
            task.creating_task = None;
            // Its end can kill children that asked for it (PR_SET_PDEATHSIG).
            killers.set(killers.get() | 1u128 << task_index);
            let held = !native_end_task(&mut task);
            tasks[task_index] = Some(task);
            if held {
                robust_exits.add(task_index);
                native_let_go(&mut robust_exits, &mut tasks, &processes);
            }
            continue;
        }
        if !robust_execs[task_index].is_empty() {
            // The execve is over. If it failed, the task still holds its
            // locks; otherwise they are gone with the old program.
            if stopped(status) && (status as usize) >> 16 != PTRACE_EVENT_EXEC {
                robust_list::restore_owner(
                    host_pid,
                    &robust_execs[task_index],
                    host_pid as u32,
                    task.virtual_id.pid,
                );
            }
            robust_execs[task_index] = robust_list::Words::NONE;
        }
        if stopped(status) {
            let owner = descriptor_tables[task.descriptor_table].mutation_owner;
            if owner != 0 && owner != task.host_pid {
                if deferred_stops[task_index] != 0 {
                    native_fail(instance, pid, b"native descriptor stop already deferred");
                }
                deferred_stops[task_index] = status;
                continue;
            }
        }
        native_retire_creator(task_index, &mut creators, &mut unclaimed);
        if !stopped(status) {
            // A thread killed between the point where its exec took the
            // leader's PID and the exec event ends under that PID. Nothing
            // else reports its end; a leader's own comes after that of every
            // other thread.
            while let Some(slot) = native_group_thread(&tasks, &processes, task_index) {
                let mut thread = tasks[slot].unwrap();
                if !native_release_task(
                    slot,
                    &mut thread,
                    &tasks,
                    &mut deferred_stops,
                    &mut filesystem_barrier,
                    &mut descriptor_tables,
                    &mut socket_objects,
                    &mut virtual_kernel_fds,
                ) || processes.exit(thread.virtual_id, 0).is_err()
                    || processes.reap_thread(thread.virtual_id).is_err()
                {
                    native_fail(instance, pid, b"native exec thread release failed");
                }
                native_abandon_snapshots(
                    slot,
                    &mut thread,
                    &mut abandoned_path_slots,
                    &mut abandoned_network_slots,
                    &mut abandoned_clone_slots,
                );
                native_retire_creator(slot, &mut creators, &mut unclaimed);
                pid_map.remove(thread.host_pid);
                tasks[slot] = None;
            }
            native_abandon_snapshots(
                task_index,
                &mut task,
                &mut abandoned_path_slots,
                &mut abandoned_network_slots,
                &mut abandoned_clone_slots,
            );
            if !native_release_task(
                task_index,
                &mut task,
                &tasks,
                &mut deferred_stops,
                &mut filesystem_barrier,
                &mut descriptor_tables,
                &mut socket_objects,
                &mut virtual_kernel_fds,
            ) {
                native_fail(instance, pid, b"native filesystem barrier release failed");
            }
            let exit_status = if status & 0x7f == 0 {
                status >> 8
            } else {
                128 + (status & 0x7f)
            };
            if processes.exit(task.virtual_id, exit_status).is_err() {
                native_fail(instance, pid, b"native virtual exit failed");
            }
            // A task whose tgid differs from its pid is a thread-group
            // member. Threads are joined over a futex, never reaped by
            // `wait4`, so nothing else would ever free its process entry or
            // task slot. The kernel sends the group's parent no SIGCHLD for
            // a thread exit either.
            let thread_exit = processes
                .view(task.virtual_id)
                .is_ok_and(|view| view.tgid != view.id.pid);
            let parent_virtual_pid = if thread_exit {
                0
            } else {
                timers.exited(task.virtual_id.pid);
                processes
                    .view(task.virtual_id)
                    .map(|view| view.parent)
                    .unwrap_or(0)
            };
            pid_map.remove(task.host_pid);
            task.tracing = false;
            // A caller killed inside a two-part close_range or a duplicate's
            // source check leaves no pending state behind.
            task.close_range_split = NativeCloseRangeSplit::IDLE;
            task.pending_protected_duplicate = false;
            task.pending_device_arguments = None;
            if thread_exit {
                processes
                    .reap_thread(task.virtual_id)
                    .unwrap_or_else(|_| native_fail(instance, pid, b"native thread reap failed"));
                tasks[task_index] = None;
            } else {
                tasks[task_index] = Some(task);
            }
            // Linux may report the parent's SIGCHLD delivery stop before the
            // tracer receives the child's final exit status. That early
            // notification is suppressed below because the virtual child is
            // not reportable yet. Queue a replacement only after recording
            // the exit, so an asynchronous shell handler can reap it.
            if parent_virtual_pid != 0 {
                if let Some(parent) = tasks.iter().flatten().find(|candidate| {
                    candidate.virtual_id.pid == parent_virtual_pid && candidate.tracing
                }) {
                    let _ = unsafe { syscall2(SYS_KILL, parent.host_pid, SIGCHLD) };
                }
            }
            if task.virtual_id == root_virtual {
                for descendant in tasks.iter().flatten() {
                    if descendant.tracing {
                        let _ = ptrace(PTRACE_KILL, descendant.host_pid, 0, 0);
                    }
                }
                if yield_broker_pid != 0 {
                    let _ = unsafe { syscall2(SYS_KILL, yield_broker_pid, SIGKILL) };
                    let mut broker_status = 0i32;
                    let _ = wait(yield_broker_pid, &mut broker_status);
                }
                if control_broker_pid > 0 {
                    let _ = unsafe { syscall2(SYS_KILL, control_broker_pid as usize, SIGKILL) };
                    let mut control_status = 0i32;
                    let _ = wait(control_broker_pid as usize, &mut control_status);
                }
                if instance.task_exited(exit_status == 0).is_err() {
                    instance_fail(instance, b"native exit transition failed");
                }
                if direct_yield {
                    line(b"GINUX_NATIVE: supervisor=attached dispatch=selective direct-safe-syscalls=1");
                } else {
                    line(b"GINUX_NATIVE: supervisor=attached dispatch=paranoid direct-safe-syscalls=0");
                }
                write_all(b"GINUX_NATIVE_MEASURE: peak-managed-tasks=");
                write_u64(peak_managed_tasks as u64);
                write_all(b"\n");
                if exit_status == 0 {
                    line(b"GINUX_NATIVE_CHECK: PASS");
                }
                native_result::finish(status);
                exit_process(exit_status as usize)
            }
            continue;
        }
        // With PTRACE_O_TRACESYSGOOD every syscall stop reports SIGTRAP | 0x80.
        // Any other stop, such as a plain SIGTRAP from int3, would otherwise
        // be taken as a syscall stop and swap entry and exit tracking.
        let signal = ((status >> 8) & 0xff) as u8;
        let event = ((status as usize) >> 16) & 0xffff;
        let seccomp_entry = event == PTRACE_EVENT_SECCOMP;
        if task.scm_rights_cleanup.active && !seccomp_entry && !(event == 0 && signal == (5 | 0x80))
        {
            native_fail(instance, pid, b"native SCM_RIGHTS cleanup interrupted");
        }
        if matches!(
            event,
            PTRACE_EVENT_FORK | PTRACE_EVENT_VFORK | PTRACE_EVENT_CLONE
        ) {
            let mut child_host_pid = 0usize;
            let event_message = |message: &mut usize| {
                ptrace(PTRACE_GETEVENTMSG, host_pid, 0, message as *mut _ as usize) >= 0
            };
            // If the creator was killed and is in its exit stop by now, the
            // message may be its exit code. It no longer changes there, so a
            // second read tells.
            let exit_code = |message: usize| {
                let mut again = 0usize;
                native_left_stop(host_pid) && event_message(&mut again) && again == message
            };
            if !event_message(&mut child_host_pid)
                || child_host_pid == 0
                || exit_code(child_host_pid)
            {
                // Its child is ended like any other that nobody can name.
                native_killed_or_fail(instance, pid, host_pid, b"native child event read failed");
                tasks[task_index] = Some(task);
                continue;
            }
            // Nothing of the instance can kill a task it does not know yet
            // without its creator. This one has died and been reaped, so
            // its end could not be reported to its parent any more.
            if unsafe { syscall2(SYS_KILL, child_host_pid, 0) } == -ESRCH as isize {
                native_fail(instance, pid, b"native child ended before its event");
            }
            // Only an entry that carried `CLONE_THREAD` creates a
            // thread-group member; the rest are ordinary processes. A
            // replayed clone3 carries its flags in the private snapshot;
            // every other creation is read once from the parent's registers
            // at the reporting stop (fork(2) reads 0). The same flags also
            // decide CLONE_FILES, for fork and vfork events too.
            let mut parent_tid = 0usize;
            let mut child_tid = 0usize;
            let clone_flags = if task.clone_call.phase == native_clone::Phase::Call {
                parent_tid = task.clone_call.parent_tid() as usize;
                child_tid = task.clone_call.child_tid() as usize;
                task.clone_call.flags()
            } else {
                let mut registers = core::mem::MaybeUninit::<UserRegs>::uninit();
                if ptrace(PTRACE_GETREGS, host_pid, 0, registers.as_mut_ptr() as usize) < 0 {
                    native_killed_or_fail(
                        instance,
                        pid,
                        host_pid,
                        b"native child creation read failed",
                    );
                    tasks[task_index] = Some(task);
                    continue;
                }
                let registers = unsafe { registers.assume_init() };
                if registers.orig_rax == 56 {
                    if registers.rdi & crate::process_hooks::CLONE_PARENT_SETTID != 0 {
                        parent_tid = registers.rdx as usize;
                    }
                    if registers.rdi & crate::process_hooks::CLONE_CHILD_SETTID != 0 {
                        child_tid = registers.r10 as usize;
                    }
                    registers.rdi
                } else {
                    0
                }
            };
            let is_thread = event == PTRACE_EVENT_CLONE
                && clone_flags & crate::process_hooks::CLONE_THREAD != 0;
            native_let_go(&mut robust_exits, &mut tasks, &processes);
            if native_slots_short(&processes) {
                sweep = 0;
            }
            let child_result = if is_thread {
                processes.clone_thread(task.virtual_id)
            } else {
                processes.fork(task.virtual_id)
            };
            let child_virtual = match child_result {
                Ok(child) => child,
                Err(ProcessError::InvalidParent) => native_fail(
                    instance,
                    pid,
                    b"native virtual child failed: invalid parent (parent not running)",
                ),
                Err(ProcessError::TableFull) => native_fail(
                    instance,
                    pid,
                    b"native virtual child failed: process table full",
                ),
                Err(ProcessError::InvalidTask) => native_fail(
                    instance,
                    pid,
                    b"native virtual child failed: parent task missing",
                ),
                Err(ProcessError::StaleTask) => native_fail(
                    instance,
                    pid,
                    b"native virtual child failed: parent task stale",
                ),
                Err(_) => native_fail(
                    instance,
                    pid,
                    b"native virtual child failed: other process error",
                ),
            };
            // The kernel wrote the host tid into the clone tid cells. Thread
            // identity inside the instance is the virtual tid, exactly as
            // `gettid` and `set_tid_address` report it, so publish that value
            // before the child or its siblings can run. A shared-VM child
            // reads the parent's cell; a forked child's private copy is
            // rewritten at its initial stop.
            if parent_tid != 0 {
                native_publish_tid(host_pid, parent_tid, child_virtual.pid, b"parent");
            }
            if child_tid != 0 && clone_flags & crate::process_hooks::CLONE_VM != 0 {
                native_publish_tid(host_pid, child_tid, child_virtual.pid, b"child");
            }
            let child_view = processes.view(child_virtual).unwrap_or_else(|_| {
                native_fail(instance, pid, b"native virtual child view failed")
            });
            if !pid_map.set(child_host_pid, child_virtual.pid, child_view.process_group) {
                native_fail(instance, pid, b"native broker PID map full");
            }
            let child_start_ticks =
                clock_nanoseconds(CLOCK_MONOTONIC).saturating_sub(instance_start_ns) / 10_000_000;
            let Some(child_slot) = tasks.iter().position(Option::is_none) else {
                native_fail(instance, pid, b"native task table full");
            };
            let pending_child_slot = unclaimed
                .iter()
                .position(|child| child.host_pid == child_host_pid);
            // Pin this exact host task before it can leave its initial stop.
            // POLLHUP distinguishes final reaping from an exited zombie and
            // remains meaningful even if the numeric host PID is reused.
            let mut lifetime_pidfd = unsafe { syscall2(SYS_PIDFD_OPEN, child_host_pid, 0) };
            // A non-leader thread is not waitid-reapable and older pidfd
            // ABIs cannot open it: EINVAL, or ENOENT on newer kernels such as
            // 7.0. Preserve that existing thread lane.
            if is_thread && matches!(lifetime_pidfd, -22 | -3 | -2) {
                lifetime_pidfd = -1;
            } else if lifetime_pidfd < 0 {
                native_fail(instance, pid, b"native child lifetime pin failed");
            }
            // Mirror the actual CLONE_FILES choice, including non-thread
            // processes that share files and threads that do not. The same
            // flags decide it for fork and vfork events too.
            let shares_files = clone_flags & crate::process_hooks::CLONE_FILES != 0;
            let descriptor_table = if shares_files {
                task.descriptor_table
            } else {
                let Some(table) = descriptor_tables.iter().position(|table| !table.in_use) else {
                    native_fail(instance, pid, b"native descriptor table pool full");
                };
                descriptor_tables[table] = descriptor_tables[task.descriptor_table];
                native_socket_retain_table(&descriptor_tables[table], &mut socket_objects)
                    .unwrap_or_else(|| {
                        native_fail(instance, pid, b"native socket reference overflow")
                    });
                descriptor_tables[table].in_use = true;
                descriptor_tables[table].generation = next_descriptor_generation;
                next_descriptor_generation = next_descriptor_generation
                    .checked_add(1)
                    .unwrap_or_else(|| {
                        native_fail(instance, pid, b"native descriptor generation exhausted")
                    });
                descriptor_tables[table].mutation_owner = 0;
                if mode == 3
                    && !native_virtual_kernel_fork(
                        &mut virtual_kernel_fds,
                        native_virtual_fd_owner(task.descriptor_table),
                        native_virtual_fd_owner(table),
                    )
                {
                    native_fail(instance, pid, b"native virtual descriptor table full");
                }
                table
            };
            tasks[child_slot] = Some(NativeSupervisorTask {
                host_pid: child_host_pid,
                path_snapshot_slot: child_slot,
                clone_call: if task.clone_call.phase == native_clone::Phase::Call {
                    task.clone_call.child()
                } else {
                    native_clone::Pending::empty()
                },
                network_call: native_network::Pending::empty(),
                path_call: native_path::Pending::empty(),
                filesystem_lease: ginux_fs_policy::namespace_commit::Lease::None,
                filesystem_wait: ginux_fs_policy::namespace_commit::Lease::None,
                replay_signal_mask: EMPTY_REPLAY_SIGNAL_MASK,
                lifetime_pidfd,
                virtual_id: child_virtual,
                start_ticks: child_start_ticks,
                shared_vm: event == PTRACE_EVENT_CLONE || event == PTRACE_EVENT_VFORK,
                creating_task: None,
                awaiting_exit: false,
                override_exit: false,
                override_result: 0,
                entry_call: None,
                restart_block: None,
                pending_console_open: false,
                pending_console_duplicate: 0,
                pending_console_cloexec: false,
                pending_device_arguments: None,
                pending_protected_duplicate: false,
                pending_virtual_duplicate: false,
                virtual_descriptor_made: false,
                pending_reopen_truncate: -1,
                descriptor_table,
                descriptor_barrier: usize::MAX,
                pipefd_address: 0,
                child_tid: if clone_flags & crate::process_hooks::CLONE_VM == 0 {
                    child_tid
                } else {
                    0
                },
                robust_list: 0,
                robust_walk: None,
                pending_socket_duplicate: 0,
                pending_socket_cloexec: false,
                pending_socket_family: 0,
                pending_socket_type: 0,
                pending_getsockname: 0,
                cgroup_procs_fds: task.cgroup_procs_fds,
                pending_cgroup_procs_open: false,
                capability_bounding: task.capability_bounding,
                personality: task.personality,
                seccomp_filtered: task.seccomp_filtered,
                pending_mountinfo_open: false,
                mountinfo_fd: task.mountinfo_fd,
                pending_recvmsg: 0,
                scm_rights_cleanup: EMPTY_SCM_RIGHTS_CLEANUP,
                pending_peercred: 0,
                pending_stat: 0,
                pending_statx: false,
                pending_timer: false,
                close_range_first: -1,
                close_range_last: -1,
                close_range_split: NativeCloseRangeSplit::IDLE,
                syscall: 0,
                translated_rdi: 0,
                waitid_info: 0,
                waitid_selector: 0,
                initial_stop_pending: pending_child_slot.is_none(),
                initial_exec_pending: false,
                job_stop_pending: false,
                job_stopped: false,
                tracing: true,
                limits: task.limits,
            });
            peak_managed_tasks = core::cmp::max(peak_managed_tasks, processes.active());
            if let Some(pending_slot) = pending_child_slot {
                unclaimed[pending_slot] = EMPTY_UNCLAIMED_CHILD;
                let _ = ptrace(PTRACE_SETOPTIONS, child_host_pid, 0, options);
                // These requests are on the new child, which a group kill or
                // its own fatal signal can end while the parent's event stop
                // is in hand. A killed child only drops its own setup: its
                // death report follows, and the parent's stop goes on.
                if let Some(child) = tasks[child_slot].as_mut() {
                    if native_clone_start_child(child).is_none() {
                        native_killed_or_fail(
                            instance,
                            pid,
                            child_host_pid,
                            b"native child clone cleanup failed",
                        );
                    }
                    if child.child_tid != 0 {
                        native_publish_tid(
                            child_host_pid,
                            child.child_tid,
                            child.virtual_id.pid,
                            b"child",
                        );
                        child.child_tid = 0;
                    }
                }
                // Its first stop was held back until now; it may have been
                // killed in the meantime.
                if !native_left_stop(child_host_pid)
                    && ptrace(PTRACE_CONT, child_host_pid, 0, 0) < 0
                {
                    native_killed_or_fail(
                        instance,
                        pid,
                        child_host_pid,
                        b"pending native child resume failed",
                    );
                }
            }
            // Translate the host child ID at the parent's syscall-exit stop.
            // A software breakpoint in the parent's text is unsafe here:
            // multithreaded workloads share that text, so an unrelated
            // sibling can hit the breakpoint and bring down the instance.
            task.awaiting_exit = true;
            task.creating_task = None;
            task.override_exit = true;
            task.override_result = child_virtual.pid as i64;
            tasks[task_index] = Some(task);
            if ptrace(PTRACE_SYSCALL, host_pid, 0, 0) < 0 {
                native_killed_or_fail(
                    instance,
                    pid,
                    host_pid,
                    b"native parent resume after child failed",
                );
            }
            continue;
        }
        if event == PTRACE_EVENT_EXEC {
            // The successful exec replaced this task's private pathname
            // mapping with its new address space. Release the read generation
            // here because Linux reports the exec event instead of the
            // ordinary syscall-exit cleanup path.
            if task.path_call.phase != native_path::Phase::Idle {
                if task.shared_vm {
                    // A vfork parent or an unaffected thread-group sibling
                    // keeps the old address space, including this task's
                    // unmapped replay mapping.
                    abandoned_path_slots |= 1u128 << task.path_snapshot_slot;
                }
                task.path_call = native_path::Pending::empty();
            }
            if task.filesystem_lease != ginux_fs_policy::namespace_commit::Lease::None {
                if !filesystem_barrier.release(task_index, task.host_pid, task.filesystem_lease) {
                    native_fail(instance, pid, b"native exec filesystem barrier lost");
                }
                task.filesystem_lease = ginux_fs_policy::namespace_commit::Lease::None;
            }
            // The real exec ran with the caller's signal mask restored.  It
            // replaces the old address space before the private cleanup phase,
            // so there is no mapping to unmap and no blocked mask to restore;
            // only the supervisor bookkeeping remains to be retired.
            if task.replay_signal_mask.active {
                if task.replay_signal_mask.blocked {
                    native_fail(instance, pid, b"native exec replay mask remained blocked");
                }
                task.replay_signal_mask = EMPTY_REPLAY_SIGNAL_MASK;
            }
            // PTRACE_EVENT_EXEC replaces the successful exec's ordinary
            // syscall-exit stop. The new program therefore has no host call
            // pending when it begins, including if a signal stop arrives
            // before its first seccomp entry.
            task.awaiting_exit = false;
            task.override_exit = false;
            task.shared_vm = false;
            task.robust_list = 0;
            timers.executed(native_task_process(&processes, task.virtual_id));
            task.pending_timer = false;
            let _ = processes.exec(task.virtual_id);
            // Exec first unshares the descriptor table, then closes every
            // close-on-exec descriptor. Without its latest console open the
            // program is back to the instance console, as at its start.
            let old_table = task.descriptor_table;
            let shared = tasks.iter().enumerate().any(|(slot, candidate)| {
                slot != task_index
                    && candidate.is_some_and(|candidate| {
                        candidate.tracing && candidate.descriptor_table == old_table
                    })
            });
            if shared {
                let Some(table) = descriptor_tables.iter().position(|table| !table.in_use) else {
                    native_fail(instance, pid, b"native descriptor table pool full");
                };
                descriptor_tables[table] = descriptor_tables[old_table];
                native_socket_retain_table(&descriptor_tables[table], &mut socket_objects)
                    .unwrap_or_else(|| {
                        native_fail(instance, pid, b"native socket reference overflow")
                    });
                descriptor_tables[table].in_use = true;
                descriptor_tables[table].generation = next_descriptor_generation;
                next_descriptor_generation = next_descriptor_generation
                    .checked_add(1)
                    .unwrap_or_else(|| {
                        native_fail(instance, pid, b"native descriptor generation exhausted")
                    });
                descriptor_tables[table].mutation_owner = 0;
                if mode == 3
                    && !native_virtual_kernel_fork(
                        &mut virtual_kernel_fds,
                        native_virtual_fd_owner(old_table),
                        native_virtual_fd_owner(table),
                    )
                {
                    native_fail(instance, pid, b"native virtual descriptor table full");
                }
                task.descriptor_table = table;
            }
            native_virtual_kernel_exec(
                &mut virtual_kernel_fds,
                native_virtual_fd_owner(task.descriptor_table),
            );
            let table = &mut descriptor_tables[task.descriptor_table];
            native_socket_exec(table, &mut socket_objects);
            let latest_open = native_fd_contains(&table.console_fds, table.console_fd as usize);
            for (console, cloexec) in table.console_fds.iter_mut().zip(table.cloexec) {
                *console &= !cloexec;
            }
            for (pipe, cloexec) in table.pipe_fds.iter_mut().zip(table.cloexec) {
                *pipe &= !cloexec;
            }
            if latest_open && !native_fd_contains(&table.console_fds, table.console_fd as usize) {
                table.console_fd = INSTANCE_CONSOLE_FD as i64;
            }
            if task.descriptor_barrier != usize::MAX {
                if descriptor_tables[old_table].mutation_owner == task.host_pid {
                    descriptor_tables[old_table].mutation_owner = 0;
                }
                task.descriptor_barrier = usize::MAX;
            }
            tasks[task_index] = Some(task);
            if ptrace(PTRACE_CONT, host_pid, 0, 0) < 0 {
                native_killed_or_fail(instance, pid, host_pid, b"native resume after exec failed");
            }
            continue;
        }
        if event != 0 && !seccomp_entry {
            native_fail(instance, pid, b"unexpected native ptrace event");
        }
        if signal == 19 {
            if task.job_stop_pending {
                task.job_stop_pending = false;
                task.job_stopped = true;
                tasks[task_index] = Some(task);
                continue;
            }
            if !task.initial_stop_pending {
                native_fail(instance, pid, b"unexpected native trace stop");
            }
            task.initial_stop_pending = false;
            if native_clone_start_child(&mut task).is_none() {
                native_killed_or_fail(
                    instance,
                    pid,
                    host_pid,
                    b"native child clone cleanup failed",
                );
                tasks[task_index] = Some(task);
                continue;
            }
            if task.child_tid != 0 {
                native_publish_tid(host_pid, task.child_tid, task.virtual_id.pid, b"child");
                task.child_tid = 0;
            }
            tasks[task_index] = Some(task);
            let _ = ptrace(PTRACE_SETOPTIONS, host_pid, 0, options);
            if ptrace(PTRACE_CONT, host_pid, 0, 0) < 0 {
                native_killed_or_fail(
                    instance,
                    pid,
                    host_pid,
                    b"native child initial resume failed",
                );
            }
            continue;
        }
        if signal == 17 && task.clone_call.phase != native_clone::Phase::Idle {
            task.clone_call.sigchld |= tasks.iter().flatten().any(|candidate| {
                !candidate.tracing
                    && processes.view(candidate.virtual_id).is_ok_and(|view| {
                        view.parent == native_task_process(&processes, task.virtual_id)
                            && matches!(view.state, TaskState::Exited(_) | TaskState::Signaled(_))
                    })
            }) || native_timer_signal(host_pid);
            let request = if task.awaiting_exit {
                PTRACE_SYSCALL
            } else {
                PTRACE_CONT
            };
            tasks[task_index] = Some(task);
            if ptrace(request, host_pid, 0, 0) < 0 {
                native_killed_or_fail(
                    instance,
                    pid,
                    host_pid,
                    b"native clone signal deferral failed",
                );
            }
            continue;
        }
        if signal == 17 {
            let exited_child = native_exited_child(task, &tasks, &processes);
            let reportable_child = exited_child.is_some();
            // Suppress a host notification that raced ahead of Ginux's
            // virtual exit record. The exit path queues a replacement after
            // the child is reportable.
            // A program's own timer may use SIGCHLD too.
            let delivered_signal = if reportable_child || native_timer_signal(host_pid) {
                SIGCHLD
            } else {
                0
            };
            // Preserve the hybrid loop's phase: a userspace delivery stop
            // has no syscall exit to collect, while a blocked call does.
            let request = if task.awaiting_exit {
                PTRACE_SYSCALL
            } else {
                PTRACE_CONT
            };
            if delivered_signal != 0 {
                native_project_signal_sender(
                    host_pid,
                    signal,
                    exited_child,
                    &tasks,
                    &retired_credentials,
                    task,
                    &processes,
                );
            }
            if ptrace(request, host_pid, 0, delivered_signal) < 0 {
                native_killed_or_fail(instance, pid, host_pid, b"native SIGCHLD resume failed");
            }
            continue;
        }
        if signal as usize == SIGTSTP && pid_map.take_suspend_request(host_pid) {
            task.job_stop_pending = true;
            tasks[task_index] = Some(task);
            let request = if task.awaiting_exit {
                PTRACE_SYSCALL
            } else {
                PTRACE_CONT
            };
            if ptrace(request, host_pid, 0, SIGSTOP) < 0 {
                native_killed_or_fail(instance, pid, host_pid, b"native foreground suspend failed");
            }
            continue;
        }
        if signal as usize == SIGCONT && task.job_stopped {
            task.job_stopped = false;
            tasks[task_index] = Some(task);
            let request = if task.awaiting_exit {
                PTRACE_SYSCALL
            } else {
                PTRACE_CONT
            };
            native_project_signal_sender(
                host_pid,
                signal,
                None,
                &tasks,
                &retired_credentials,
                task,
                &processes,
            );
            if ptrace(request, host_pid, 0, SIGCONT) < 0 {
                native_killed_or_fail(instance, pid, host_pid, b"native foreground resume failed");
            }
            continue;
        }
        if signal == 5 && !seccomp_entry {
            native_fail(instance, pid, b"unexpected native trace stop");
        }
        if !seccomp_entry && signal != (5 | 0x80) {
            write_all(b"GINUX_NATIVE: unexpected-signal=");
            write_u64(signal as u64);
            write_all(b" event=");
            write_u64(event as u64);
            write_all(b" host-pid=");
            write_u64(host_pid as u64);
            write_all(b" virtual-pid=");
            write_u64(task.virtual_id.pid as u64);
            write_all(b"\n");
            tasks[task_index] = Some(task);
            native_project_signal_sender(
                host_pid,
                signal,
                None,
                &tasks,
                &retired_credentials,
                task,
                &processes,
            );
            killers.set(killers.get() | 1u128 << task_index);
            if ptrace(PTRACE_CONT, host_pid, 0, signal as usize) < 0 {
                native_killed_or_fail(instance, pid, host_pid, b"native signal delivery failed");
            }
            continue;
        }
        let mut entry_registers = None;
        let entry_syscall = if seccomp_entry {
            // struct ptrace_syscall_info: op in byte 0, the filter's data at
            // byte 80. Unlike the event message it also tells when the task
            // was killed and is in its exit stop by now, where a new private
            // call must not be started for it.
            const PTRACE_GET_SYSCALL_INFO: usize = 0x420e;
            const SYSCALL_INFO_SECCOMP: u8 = 3;
            let mut info = [0u64; 11];
            let message = ptrace(
                PTRACE_GET_SYSCALL_INFO,
                host_pid,
                core::mem::size_of_val(&info),
                info.as_mut_ptr() as usize,
            );
            if message < 0 {
                native_killed_or_fail(instance, pid, host_pid, b"native seccomp event read failed");
                tasks[task_index] = Some(task);
                continue;
            }
            if info[0] as u8 != SYSCALL_INFO_SECCOMP {
                continue;
            }
            if info[10] as u32 == 0xffff {
                native_fail(instance, pid, b"native requires the x86-64 syscall ABI");
            }
            let mut registers = core::mem::MaybeUninit::<UserRegs>::uninit();
            if ptrace(PTRACE_GETREGS, host_pid, 0, registers.as_mut_ptr() as usize) < 0 {
                native_killed_or_fail(instance, pid, host_pid, b"native register read failed");
                tasks[task_index] = Some(task);
                continue;
            }
            let registers = unsafe { registers.assume_init() };
            let syscall = registers.orig_rax;
            if native_call_kills(syscall) {
                killers.set(killers.get() | 1u128 << task_index);
            }
            if matches!(syscall, 56..=58 | 435) {
                creators |= 1u128 << task_index;
            }
            entry_registers = Some(registers);
            Some(syscall)
        } else {
            None
        };

        // Every syscall entry ends a pending continuation; only the
        // restart_syscall entry that directly follows the interrupted call
        // continues it (handled below).
        let restart_block = if seccomp_entry {
            if let Some(stored) = tasks[task_index].as_mut() {
                stored.entry_call = None;
                stored.restart_block = None;
            }
            task.entry_call = None;
            task.restart_block.take()
        } else {
            None
        };

        if task.scm_rights_cleanup.active && seccomp_entry {
            let cleanup = task.scm_rights_cleanup;
            let registers = entry_registers.unwrap_or_else(|| {
                native_fail(
                    instance,
                    pid,
                    b"native SCM_RIGHTS cleanup registers missing",
                )
            });
            if entry_syscall != Some(SYS_CLOSE)
                || registers.rdi as u32 as i32 != cleanup.fds[cleanup.current]
                || registers.rip != cleanup.rip
            {
                native_fail(instance, pid, b"native SCM_RIGHTS cleanup entry mismatch");
            }
            task.awaiting_exit = true;
            tasks[task_index] = Some(task);
            if ptrace(PTRACE_SYSCALL, host_pid, 0, 0) < 0 {
                native_killed_or_fail(
                    instance,
                    pid,
                    host_pid,
                    b"native SCM_RIGHTS cleanup resume failed",
                );
            }
            continue;
        }

        if task.initial_exec_pending && entry_syscall == Some(59) {
            let mut listener = -1isize;
            if !direct_yield
                && contract
                    .syscall_rule(24)
                    .is_some_and(|rule| rule.action == ContractAction::Mediate)
            {
                listener = native_duplicate_listener(host_pid, 3);
                if listener < 0 {
                    native_fail(instance, pid, b"native seccomp listener duplication failed");
                }
            }
            reduce_native_supervisor_authority(
                instance,
                pid,
                root_descriptor,
                if listener >= 0 {
                    listener as usize
                } else {
                    usize::MAX
                },
            );
            if control_available {
                control_broker_pid = native_console_control_broker(pid_map, root_descriptor);
                if control_broker_pid < 0 {
                    native_fail(instance, pid, b"native console control broker failed");
                }
            }
            if listener >= 0 {
                let broker = unsafe { syscall0(SYS_FORK) };
                if broker < 0 {
                    let _ = unsafe { syscall1(SYS_CLOSE_HOST, listener as usize) };
                    native_fail(instance, pid, b"native yield broker fork failed");
                }
                if broker == 0 {
                    let _ = unsafe { syscall1(SYS_CLOSE_HOST, root_descriptor) };
                    let _ = unsafe { syscall1(SYS_CLOSE_HOST, 10) };
                    native_result::close_in_child();
                    native_yield_broker(
                        listener as usize,
                        audit_mode,
                        audit_instance_id.as_bytes(),
                        &contract,
                        pid_map,
                    );
                }
                yield_broker_pid = broker as usize;
                let _ = unsafe { syscall1(SYS_CLOSE_HOST, listener as usize) };
            }
            sequence += 1;
            task.initial_exec_pending = false;
            write_all(b"GINUX_NATIVE_AUDIT: sequence=");
            write_u64(sequence);
            write_all(b" instance=");
            write_all(audit_instance_id.as_bytes());
            write_all(b" virtual-pid=");
            write_u64(task.virtual_id.pid as u64);
            write_all(b" contract=");
            write_all(contract.digest());
            line(b" operation=launch.configured-init policy-source=launch phase=entry syscall=59 action=mediate surface=configured-init result=pending");
            tasks[task_index] = Some(task);
            if ptrace(PTRACE_CONT, host_pid, 0, 0) < 0 {
                native_killed_or_fail(
                    instance,
                    pid,
                    host_pid,
                    b"native configured init resume failed",
                );
            }
            continue;
        }

        if entry_syscall == Some(24)
            && contract
                .syscall_rule(24)
                .is_some_and(|rule| rule.action == ContractAction::Mediate)
        {
            let rule = contract
                .syscall_rule(24)
                .filter(|rule| matches!(rule.action, ContractAction::Mediate));
            if rule.is_none() || !matches!(decide_systemd(24, false).action, Action::Mediate) {
                native_fail(instance, pid, b"native yield contract mismatch");
            }
            sequence += 1;
            write_all(AUDIT_PREFIX);
            let mut record = [0u8; 512];
            let mut length = 0usize;
            let rule = rule.unwrap();
            if native_buffer_append_u64(&mut record, &mut length, sequence).is_none()
                || native_buffer_append(&mut record, &mut length, b" instance=").is_none()
                || native_buffer_append(&mut record, &mut length, audit_instance_id.as_bytes())
                    .is_none()
                || native_buffer_append(&mut record, &mut length, b" virtual-pid=").is_none()
                || native_buffer_append_u64(&mut record, &mut length, task.virtual_id.pid as u64)
                    .is_none()
                || native_buffer_append(&mut record, &mut length, b" contract=").is_none()
                || native_buffer_append(&mut record, &mut length, contract.digest()).is_none()
                || native_buffer_append(
                    &mut record,
                    &mut length,
                    b" operation=syscall.sched_yield policy-source=",
                )
                .is_none()
                || native_buffer_append(&mut record, &mut length, rule.source.as_bytes()).is_none()
                || native_buffer_append(&mut record, &mut length, b" policy-rule=").is_none()
                || native_buffer_append_u64(&mut record, &mut length, rule.source_rule as u64)
                    .is_none()
                || native_buffer_append(
                    &mut record,
                    &mut length,
                    b" phase=entry syscall=24 action=mediate surface=task-yield result=0\n",
                )
                .is_none()
            {
                native_fail(instance, pid, b"native yield audit overflow");
            }
            write_all(&record[..length]);
            tasks[task_index] = Some(task);
            if ptrace(PTRACE_CONT, host_pid, 0, 0) < 0 {
                native_killed_or_fail(instance, pid, host_pid, b"native yield resume failed");
            }
            continue;
        }
        let mut registers = if let Some(registers) = entry_registers {
            registers
        } else {
            let mut registers = core::mem::MaybeUninit::<UserRegs>::uninit();
            if ptrace(PTRACE_GETREGS, host_pid, 0, registers.as_mut_ptr() as usize) < 0 {
                native_killed_or_fail(instance, pid, host_pid, b"native register read failed");
                tasks[task_index] = Some(task);
                continue;
            }
            unsafe { registers.assume_init() }
        };

        // The call that was to create a task is over. A clone3 replay first
        // maps its snapshot, and that stop is not the end of the call.
        if matches!(
            task.clone_call.phase,
            native_clone::Phase::Idle | native_clone::Phase::Unmap
        ) {
            task.creating_task = None;
        }

        // A mode-3 pathname's first stop only snapshots its caller bytes. Its
        // replay stop is the policy/commit boundary. Acquire namespace and
        // descriptor protection there, before restoring the caller's signal
        // mask for the real operation. A conflicting replay remains safely in
        // its private blocked-mask phase while deferred.
        let starts_path_snapshot = seccomp_entry
            && mode == 3
            && task.path_call.phase == native_path::Phase::Idle
            && native_path::has_snapshot(registers.orig_rax);
        if seccomp_entry && !starts_path_snapshot {
            let syscall = registers.orig_rax;
            let requested_filesystem_lease = if task.filesystem_wait.is_waiting() {
                task.filesystem_wait
            } else if mode == 3
                && syscall == 49
                && instance.config().filesystem_changes_restricted()
                && matches!(
                    native_socket_family(
                        &descriptor_tables[task.descriptor_table],
                        &socket_objects,
                        registers.rdi,
                    ),
                    Some(1) | None
                )
            {
                // A bind that may name an AF_UNIX path (on a tracked AF_UNIX
                // socket or an untracked descriptor) creates a name the deny
                // list judges; like the other namespace changes it holds the
                // exclusive generation from the check to its exit.
                ginux_fs_policy::namespace_commit::Lease::Write
            } else {
                ginux_fs_policy::namespace_commit::lease_for(syscall)
            };
            if task.filesystem_lease == ginux_fs_policy::namespace_commit::Lease::None
                && requested_filesystem_lease.is_waiting()
            {
                if !filesystem_barrier.acquire(
                    task_index,
                    task.host_pid,
                    requested_filesystem_lease,
                ) {
                    if deferred_stops[task_index] != 0 {
                        native_fail(instance, pid, b"native filesystem stop already deferred");
                    }
                    task.filesystem_wait = requested_filesystem_lease;
                    deferred_stops[task_index] = status;
                    tasks[task_index] = Some(task);
                    continue;
                }
                task.filesystem_lease = requested_filesystem_lease;
                task.filesystem_wait = ginux_fs_policy::namespace_commit::Lease::None;
            }
            // Namespace acquisition precedes descriptor-table acquisition.
            // The reverse order can deadlock when a shared-table sibling owns
            // the namespace generation and must reach its exit stop.
            if native_descriptor_barrier_syscall(
                syscall,
                !instance
                    .config()
                    .filesystem_write_deny
                    .as_slice()
                    .is_empty(),
            ) && task.descriptor_barrier == usize::MAX
            {
                let table = task.descriptor_table;
                if descriptor_tables[table].mutation_owner != 0 {
                    native_fail(
                        instance,
                        pid,
                        b"native descriptor mutation barrier collision",
                    );
                }
                descriptor_tables[table].mutation_owner = task.host_pid;
                task.descriptor_barrier = table;
            }
        }

        if seccomp_entry
            && matches!(
                task.clone_call.phase,
                native_clone::Phase::Call | native_clone::Phase::Unmap
            )
        {
            if !task.clone_call.matches_entry(&registers) {
                native_fail(instance, pid, b"native clone replay mismatch");
            }
            if task.clone_call.phase == native_clone::Phase::Call
                && !native_replay_signal_enter_call(host_pid, &mut task.replay_signal_mask)
            {
                native_killed_or_fail(
                    instance,
                    pid,
                    host_pid,
                    b"native clone call mask restore failed",
                );
                tasks[task_index] = Some(task);
                continue;
            }
            task.awaiting_exit = true;
            tasks[task_index] = Some(task);
            if ptrace(PTRACE_SYSCALL, host_pid, 0, 0) < 0 {
                native_killed_or_fail(
                    instance,
                    pid,
                    host_pid,
                    b"native clone replay resume failed",
                );
            }
            continue;
        }
        if seccomp_entry
            && matches!(
                task.network_call.phase,
                native_network::Phase::Call | native_network::Phase::Unmap
            )
        {
            if !task.network_call.matches_entry(&registers) {
                native_fail(instance, pid, b"native network replay mismatch");
            }
            if task.network_call.phase == native_network::Phase::Call
                && !native_replay_signal_enter_call(host_pid, &mut task.replay_signal_mask)
            {
                native_killed_or_fail(
                    instance,
                    pid,
                    host_pid,
                    b"native network call mask restore failed",
                );
                tasks[task_index] = Some(task);
                continue;
            }
            task.awaiting_exit = true;
            tasks[task_index] = Some(task);
            if ptrace(PTRACE_SYSCALL, host_pid, 0, 0) < 0 {
                native_killed_or_fail(
                    instance,
                    pid,
                    host_pid,
                    b"native network replay resume failed",
                );
            }
            continue;
        }
        if seccomp_entry
            && (task.path_call.phase == native_path::Phase::Map
                && task.path_call.matches_entry(&registers)
                || task.network_call.phase == native_network::Phase::Map
                    && task.network_call.matches_entry(&registers)
                || task.clone_call.phase == native_clone::Phase::Map
                    && task.clone_call.matches_entry(&registers))
        {
            // A replace replay runs as a fresh syscall, so it reaches this
            // entry stop (the first map piggybacks on the caller's). Await its
            // exit without policy: the range is supervisor-owned.
            task.awaiting_exit = true;
            tasks[task_index] = Some(task);
            if ptrace(PTRACE_SYSCALL, host_pid, 0, 0) < 0 {
                native_fail(instance, pid, b"native snapshot replace resume failed");
            }
            continue;
        }
        if seccomp_entry
            && matches!(
                task.path_call.phase,
                native_path::Phase::Call | native_path::Phase::Unmap
            )
        {
            if !task.path_call.matches_entry(&registers) {
                native_fail(instance, pid, b"native path replay mismatch");
            }
            if task.path_call.phase == native_path::Phase::Unmap {
                task.awaiting_exit = true;
                tasks[task_index] = Some(task);
                if ptrace(PTRACE_SYSCALL, host_pid, 0, 0) < 0 {
                    native_killed_or_fail(
                        instance,
                        pid,
                        host_pid,
                        b"native path cleanup resume failed",
                    );
                }
                continue;
            }
            if !native_replay_signal_enter_call(host_pid, &mut task.replay_signal_mask) {
                native_killed_or_fail(
                    instance,
                    pid,
                    host_pid,
                    b"native path call mask restore failed",
                );
                tasks[task_index] = Some(task);
                continue;
            }
        }
        if seccomp_entry && task.close_range_split.stage == NativeCloseRangeStage::Upper {
            // The upper part of a close_range that spans the protected
            // descriptors (see NativeCloseRangeSplit). The caller's entry
            // record names its bounds; its exit stop restores the caller's
            // arguments and signal mask, keeps the upper part's result and
            // releases the descriptor barrier the caller still holds.
            const CLOSE_RANGE_CLOEXEC: u64 = 4;
            if !task.close_range_split.matches_entry(&registers) {
                native_fail(instance, pid, b"native close range replay mismatch");
            }
            let [first, last, flags] = task.close_range_split.upper;
            if flags & CLOSE_RANGE_CLOEXEC == 0 {
                task.close_range_first = first as i64;
                task.close_range_last = last as i64;
            }
            task.pending_device_arguments = Some(task.close_range_split.caller);
            task.close_range_split.stage = NativeCloseRangeStage::Running;
            task.syscall = ginux_core::SYS_CLOSE_RANGE;
            task.awaiting_exit = true;
            tasks[task_index] = Some(task);
            if ptrace(PTRACE_SYSCALL, host_pid, 0, 0) < 0 {
                native_killed_or_fail(
                    instance,
                    pid,
                    host_pid,
                    b"native close range replay resume failed",
                );
            }
            continue;
        }
        if !seccomp_entry && !task.awaiting_exit && registers.orig_rax == u64::MAX {
            tasks[task_index] = Some(task);
            if ptrace(PTRACE_CONT, host_pid, 0, 0) < 0 {
                native_killed_or_fail(
                    instance,
                    pid,
                    host_pid,
                    b"native child phase synchronization failed",
                );
            }
            continue;
        }

        if !seccomp_entry && task.awaiting_exit && task.scm_rights_cleanup.active {
            let cleanup = &mut task.scm_rights_cleanup;
            cleanup.current += 1;
            if cleanup.current < cleanup.count {
                native_scm_rights_cleanup_replay(cleanup, &mut registers);
                task.awaiting_exit = false;
                tasks[task_index] = Some(task);
                if ptrace(PTRACE_SETREGS, host_pid, 0, &registers as *const _ as usize) < 0
                    || ptrace(PTRACE_CONT, host_pid, 0, 0) < 0
                {
                    native_fail(
                        instance,
                        pid,
                        b"native SCM_RIGHTS cleanup continuation failed",
                    );
                }
                continue;
            }
            registers.rip = cleanup.rip;
            registers.rax = (-EPERM) as u64;
            registers.orig_rax = task.syscall;
            [
                registers.rdi,
                registers.rsi,
                registers.rdx,
                registers.r10,
                registers.r8,
                registers.r9,
            ] = cleanup.arguments;
            task.scm_rights_cleanup = EMPTY_SCM_RIGHTS_CLEANUP;
            task.awaiting_exit = false;
            task.override_exit = false;
            if !native_replay_signal_finish(host_pid, &mut task.replay_signal_mask) {
                native_fail(instance, pid, b"native SCM_RIGHTS mask restore failed");
            }
            if task.descriptor_barrier == usize::MAX
                || descriptor_tables[task.descriptor_barrier].mutation_owner != task.host_pid
            {
                native_fail(instance, pid, b"native SCM_RIGHTS cleanup barrier lost");
            }
            descriptor_tables[task.descriptor_barrier].mutation_owner = 0;
            task.descriptor_barrier = usize::MAX;
            tasks[task_index] = Some(task);
            if ptrace(PTRACE_SETREGS, host_pid, 0, &registers as *const _ as usize) < 0
                || ptrace(PTRACE_CONT, host_pid, 0, 0) < 0
            {
                native_fail(
                    instance,
                    pid,
                    b"native SCM_RIGHTS cleanup completion failed",
                );
            }
            continue;
        }

        // An exit that ends a path, network or clone replay restores the
        // caller's frame around the private call's result; it is never the
        // plain exit of an interrupted call (see NativeRestartBlock).
        let replay_exit = !seccomp_entry
            && (task.path_call.phase != native_path::Phase::Idle
                || task.network_call.phase != native_network::Phase::Idle
                || task.clone_call.phase != native_clone::Phase::Idle);
        if !seccomp_entry && task.awaiting_exit && task.path_call.phase != native_path::Phase::Idle
        {
            use native_path::Phase;
            match task.path_call.phase {
                Phase::Map if registers.rax as i64 >= 0 || registers.rax as i64 == -EEXIST => {
                    if let Err(error) =
                        task.path_call
                            .mapped(host_pid, &path_buffers[task_index], &mut registers)
                    {
                        if error == -EFAULT {
                            // Hidden since its path was read: the call never
                            // runs and only the mapping is taken down.
                            task.syscall = task.path_call.syscall();
                            task.path_call.unmap(&mut registers, -EFAULT);
                            sequence += 1;
                            line(b"emulate surface=immutable-filesystem-path result=-14");
                            task.awaiting_exit = false;
                            tasks[task_index] = Some(task);
                            if ptrace(PTRACE_SETREGS, host_pid, 0, &registers as *const _ as usize)
                                < 0
                                || ptrace(PTRACE_CONT, host_pid, 0, 0) < 0
                            {
                                native_killed_or_fail(
                                    instance,
                                    pid,
                                    host_pid,
                                    b"native path cleanup start failed",
                                );
                            }
                            continue;
                        }
                        if error != -EEXIST
                            || abandoned_path_slots & (1u128 << task.path_snapshot_slot) == 0
                        {
                            native_killed_or_fail(
                                instance,
                                pid,
                                host_pid,
                                b"native path snapshot write failed",
                            );
                            tasks[task_index] = Some(task);
                            continue;
                        }
                        // An earlier exec from this address space retained
                        // the slot's mapping. The replay range is
                        // supervisor-owned, so replace that mapping with this
                        // task's own.
                        task.path_call.map_replace(&mut registers);
                        tasks[task_index] = Some(task);
                        if ptrace(PTRACE_SETREGS, host_pid, 0, &registers as *const _ as usize) < 0
                            || ptrace(PTRACE_CONT, host_pid, 0, 0) < 0
                        {
                            native_killed_or_fail(
                                instance,
                                pid,
                                host_pid,
                                b"native path snapshot replace failed",
                            );
                        }
                        continue;
                    }
                    task.awaiting_exit = false;
                    tasks[task_index] = Some(task);
                    if ptrace(PTRACE_SETREGS, host_pid, 0, &registers as *const _ as usize) < 0
                        || ptrace(PTRACE_CONT, host_pid, 0, 0) < 0
                    {
                        native_killed_or_fail(
                            instance,
                            pid,
                            host_pid,
                            b"native path snapshot resume failed",
                        );
                    }
                    continue;
                }
                Phase::Call => {
                    if !native_replay_signal_enter_private(host_pid, &mut task.replay_signal_mask) {
                        native_killed_or_fail(
                            instance,
                            pid,
                            host_pid,
                            b"native path cleanup mask failed",
                        );
                        tasks[task_index] = Some(task);
                        continue;
                    }
                    let result = if task.override_exit {
                        task.override_result
                    } else if let (0, Some(xattr)) =
                        (registers.rax, ginux_core::xattr_call(task.syscall))
                    {
                        // The path resolved (see the xattr arm below).
                        xattr.result
                    } else {
                        registers.rax as i64
                    };
                    task.path_call.unmap(&mut registers, result);
                    task.awaiting_exit = false;
                    task.override_exit = false;
                    tasks[task_index] = Some(task);
                    if ptrace(PTRACE_SETREGS, host_pid, 0, &registers as *const _ as usize) < 0
                        || ptrace(PTRACE_CONT, host_pid, 0, 0) < 0
                    {
                        native_killed_or_fail(
                            instance,
                            pid,
                            host_pid,
                            b"native path cleanup start failed",
                        );
                    }
                    continue;
                }
                Phase::Map | Phase::Unmap => {
                    if task.path_call.phase == Phase::Map {
                        // The program has no room for the mapping; the call
                        // never runs.
                        task.syscall = task.path_call.syscall();
                        task.path_call.result = registers.rax as i64;
                        sequence += 1;
                        line(b"emulate surface=immutable-filesystem-path result=unmapped");
                    } else if registers.rax as i64 != 0 {
                        native_fail(instance, pid, b"native path snapshot cleanup failed");
                    }
                    let _reissued = task.path_call.restore(&mut registers);
                    if !native_replay_signal_finish(host_pid, &mut task.replay_signal_mask) {
                        native_killed_or_fail(
                            instance,
                            pid,
                            host_pid,
                            b"native path mask restore failed",
                        );
                        tasks[task_index] = Some(task);
                        continue;
                    }
                    task.override_exit = true;
                    task.override_result = registers.rax as i64;
                }
                Phase::Idle => {}
            }
        }

        let mut network_reissued = false;
        if !seccomp_entry
            && task.awaiting_exit
            && task.network_call.phase != native_network::Phase::Idle
        {
            use native_network::Phase;
            match task.network_call.phase {
                Phase::Map if registers.rax as i64 >= 0 => {
                    match task.network_call.mapped(
                        host_pid,
                        &network_buffers[task_index],
                        &mut registers,
                    ) {
                        Ok(()) => {}
                        // Hidden since its arguments were read: the call never
                        // runs and only the mapping is taken down.
                        Err(error) if error == -EFAULT => {
                            task.network_call.unmap(&mut registers, -EFAULT)
                        }
                        Err(_) => {
                            native_killed_or_fail(
                                instance,
                                pid,
                                host_pid,
                                b"native network snapshot write failed",
                            );
                            tasks[task_index] = Some(task);
                            continue;
                        }
                    }
                    task.awaiting_exit = false;
                    tasks[task_index] = Some(task);
                    if ptrace(PTRACE_SETREGS, host_pid, 0, &registers as *const _ as usize) < 0
                        || ptrace(PTRACE_CONT, host_pid, 0, 0) < 0
                    {
                        native_killed_or_fail(
                            instance,
                            pid,
                            host_pid,
                            b"native network snapshot resume failed",
                        );
                    }
                    continue;
                }
                Phase::Map
                    if registers.rax as i64 == -EEXIST
                        && abandoned_network_slots & (1u128 << task_index) != 0 =>
                {
                    task.network_call.map_replace(&mut registers);
                    task.awaiting_exit = false;
                    tasks[task_index] = Some(task);
                    if ptrace(PTRACE_SETREGS, host_pid, 0, &registers as *const _ as usize) < 0
                        || ptrace(PTRACE_CONT, host_pid, 0, 0) < 0
                    {
                        native_fail(instance, pid, b"native network snapshot replace failed");
                    }
                    continue;
                }
                Phase::Call => {
                    if !native_replay_signal_enter_private(host_pid, &mut task.replay_signal_mask) {
                        native_killed_or_fail(
                            instance,
                            pid,
                            host_pid,
                            b"native network cleanup mask failed",
                        );
                        tasks[task_index] = Some(task);
                        continue;
                    }
                    if task
                        .network_call
                        .completed_call(host_pid, &mut registers)
                        .is_err()
                    {
                        native_killed_or_fail(
                            instance,
                            pid,
                            host_pid,
                            b"native network snapshot result failed",
                        );
                        tasks[task_index] = Some(task);
                        continue;
                    }
                    task.awaiting_exit = false;
                    tasks[task_index] = Some(task);
                    if ptrace(PTRACE_SETREGS, host_pid, 0, &registers as *const _ as usize) < 0
                        || ptrace(PTRACE_CONT, host_pid, 0, 0) < 0
                    {
                        native_killed_or_fail(
                            instance,
                            pid,
                            host_pid,
                            b"native network cleanup resume failed",
                        );
                    }
                    continue;
                }
                Phase::Map | Phase::Unmap => {
                    if task.network_call.phase == Phase::Map {
                        task.network_call.result = registers.rax as i64;
                    } else if registers.rax as i64 != 0 {
                        native_fail(instance, pid, b"native network snapshot cleanup failed");
                    }
                    network_reissued = task.network_call.restore(&mut registers);
                    if !native_replay_signal_finish(host_pid, &mut task.replay_signal_mask) {
                        native_killed_or_fail(
                            instance,
                            pid,
                            host_pid,
                            b"native network mask restore failed",
                        );
                        tasks[task_index] = Some(task);
                        continue;
                    }
                    task.override_exit = true;
                    task.override_result = registers.rax as i64;
                }
                Phase::Idle => {}
            }
        }

        if !seccomp_entry && task.awaiting_exit {
            use native_clone::Phase;
            let mut reissued = network_reissued;
            match task.clone_call.phase {
                Phase::Map if registers.rax as i64 >= 0 => {
                    if let Err(error) = task.clone_call.mapped(host_pid, &mut registers) {
                        match error {
                            // Hidden since its arguments were read: the call
                            // never runs and only the mapping is taken down.
                            native_clone::MapError::Write(errno) if errno == -EFAULT => {
                                task.clone_call.unmap(&mut registers, -EFAULT)
                            }
                            native_clone::MapError::Write(_) if native_left_stop(host_pid) => {
                                tasks[task_index] = Some(task);
                                continue;
                            }
                            native_clone::MapError::Write(errno) => native_fail_number(
                                instance,
                                pid,
                                b"native clone snapshot write failed errno=",
                                errno.unsigned_abs(),
                            ),
                            native_clone::MapError::Elsewhere(address) => native_fail_number(
                                instance,
                                pid,
                                b"native clone snapshot mapped elsewhere address=",
                                address,
                            ),
                        }
                    }
                    task.awaiting_exit = false;
                    tasks[task_index] = Some(task);
                    if ptrace(PTRACE_SETREGS, host_pid, 0, &registers as *const _ as usize) < 0
                        || ptrace(PTRACE_CONT, host_pid, 0, 0) < 0
                    {
                        native_killed_or_fail(
                            instance,
                            pid,
                            host_pid,
                            b"native clone snapshot resume failed",
                        );
                    }
                    continue;
                }
                Phase::Map
                    if registers.rax as i64 == -EEXIST
                        && abandoned_clone_slots & (1u128 << task_index) != 0 =>
                {
                    task.clone_call.map_replace(&mut registers);
                    task.awaiting_exit = false;
                    tasks[task_index] = Some(task);
                    if ptrace(PTRACE_SETREGS, host_pid, 0, &registers as *const _ as usize) < 0
                        || ptrace(PTRACE_CONT, host_pid, 0, 0) < 0
                    {
                        native_fail(instance, pid, b"native clone snapshot replace failed");
                    }
                    continue;
                }
                Phase::Call => {
                    let result = if task.override_exit {
                        task.override_result
                    } else {
                        registers.rax as i64
                    };
                    if !native_replay_signal_enter_private(host_pid, &mut task.replay_signal_mask) {
                        native_killed_or_fail(
                            instance,
                            pid,
                            host_pid,
                            b"native clone cleanup mask failed",
                        );
                        tasks[task_index] = Some(task);
                        continue;
                    }
                    task.clone_call.unmap(&mut registers, result);
                    task.awaiting_exit = false;
                    task.override_exit = false;
                    tasks[task_index] = Some(task);
                    if ptrace(PTRACE_SETREGS, host_pid, 0, &registers as *const _ as usize) < 0
                        || ptrace(PTRACE_CONT, host_pid, 0, 0) < 0
                    {
                        native_killed_or_fail(
                            instance,
                            pid,
                            host_pid,
                            b"native clone cleanup resume failed",
                        );
                    }
                    continue;
                }
                Phase::Map | Phase::Unmap => {
                    if task.clone_call.phase == Phase::Map {
                        task.clone_call.result = registers.rax as i64;
                    } else if registers.rax as i64 != 0 {
                        native_fail(instance, pid, b"native clone snapshot cleanup failed");
                    }
                    reissued = task.clone_call.restore(&mut registers);
                    if !native_replay_signal_finish(host_pid, &mut task.replay_signal_mask) {
                        native_killed_or_fail(
                            instance,
                            pid,
                            host_pid,
                            b"native clone mask restore failed",
                        );
                        tasks[task_index] = Some(task);
                        continue;
                    }
                    task.override_exit = true;
                    task.override_result = registers.rax as i64;
                }
                _ => {}
            }
            // The wait may have collected a child that was ended before the
            // program could know it: its creating thread was killed by an exec
            // in another one, which goes on with the children. Ask again.
            const WNOWAIT: u64 = 0x0100_0000;
            let collected = match task.syscall {
                61 if registers.rax as i64 > 0 => Some(registers.rax as u32),
                247 if registers.rax == 0
                    && task.waitid_info != 0
                    && registers.r10 & WNOWAIT == 0 =>
                {
                    read_tracee_u32(host_pid, task.waitid_info as usize + 16)
                }
                _ => None,
            };
            if collected.is_some_and(|child| {
                child != 0
                    && !tasks
                        .iter()
                        .flatten()
                        .any(|candidate| candidate.host_pid == child as usize)
            }) {
                if task.syscall == 247 {
                    registers.rsi = task.waitid_selector;
                }
                if task.translated_rdi != 0 {
                    registers.rdi = task.translated_rdi;
                }
                registers.rax = task.syscall;
                registers.rip -= 2;
                task.translated_rdi = 0;
                task.waitid_info = 0;
                task.awaiting_exit = false;
                task.override_exit = false;
                tasks[task_index] = Some(task);
                if ptrace(PTRACE_SETREGS, host_pid, 0, &registers as *const _ as usize) < 0
                    || ptrace(PTRACE_CONT, host_pid, 0, 0) < 0
                {
                    native_killed_or_fail(
                        instance,
                        pid,
                        host_pid,
                        b"native wait continuation failed",
                    );
                }
                continue;
            }
            if task.syscall == 247 && registers.rax as i64 == 0 && task.waitid_info != 0 {
                let address = task.waitid_info as usize + 16;
                let translated = match read_tracee_u32(host_pid, address) {
                    Some(0) => true, // WNOHANG and no child
                    Some(waited_host) => tasks
                        .iter()
                        .flatten()
                        .find(|candidate| candidate.host_pid == waited_host as usize)
                        .is_some_and(|waited| {
                            let virtual_pid = waited.virtual_id.pid.to_ne_bytes();
                            write_tracee_bytes(host_pid, address, &virtual_pid)
                        }),
                    None => false,
                };
                if !translated && !native_result_out_of_reach(host_pid, &mut registers) {
                    native_killed_or_fail(
                        instance,
                        pid,
                        host_pid,
                        b"native waitid result override failed",
                    );
                    tasks[task_index] = Some(task);
                    continue;
                }
            }
            // WNOWAIT intentionally leaves a waitable child behind. Retiring
            // its virtual identity after the peek makes the following reap
            // return a host PID that no longer has a managed translation.
            // A wait4 that cannot store its status or rusage has reaped the
            // child too, and does not say which.
            if (task.syscall == 247 && registers.r10 & WNOWAIT == 0)
                || (task.syscall == 61 && registers.rax as i64 == -EFAULT)
            {
                for slot in 0..tasks.len() {
                    let Some(child) = tasks[slot] else {
                        continue;
                    };
                    if child.tracing || child.lifetime_pidfd < 0 {
                        continue;
                    }
                    let state = native_pidfd_reaped(child.lifetime_pidfd).unwrap_or_else(|| {
                        native_fail(instance, pid, b"native child lifetime check failed")
                    });
                    if !state {
                        continue;
                    }
                    let parent = processes
                        .view(child.virtual_id)
                        .ok()
                        .and_then(|view| {
                            tasks
                                .iter()
                                .flatten()
                                .find(|candidate| candidate.virtual_id.pid == view.parent)
                        })
                        .map(|parent| parent.virtual_id)
                        .unwrap_or_else(|| {
                            native_fail(instance, pid, b"native waitid parent unknown")
                        });
                    if !native_retire_credential(
                        child,
                        &processes,
                        &mut retired_credentials,
                        &mut next_retired_credential,
                    ) {
                        native_fail(instance, pid, b"native waitid credential retirement failed");
                    }
                    if processes
                        .wait(parent, WaitTarget::Specific(child.virtual_id.pid), 0)
                        .is_err()
                    {
                        native_fail(instance, pid, b"native virtual waitid result invalid");
                    }
                    deferred_stops[slot] = 0;
                    tasks[slot] = None;
                }
            }
            if task.syscall == 61 && registers.rax as i64 > 0 {
                let waited_host = registers.rax as usize;
                let Some(waited_task) = tasks
                    .iter()
                    .flatten()
                    .find(|candidate| candidate.host_pid == waited_host)
                    .copied()
                else {
                    native_fail(instance, pid, b"native wait result unknown");
                };
                // Whether the child is gone or only stopped or continued is
                // asked of the kernel: the status word is the program's own
                // memory, which another thread may have changed or unmapped.
                let child_state_only = !native_pidfd_reaped(waited_task.lifetime_pidfd)
                    .unwrap_or_else(|| {
                        native_fail(instance, pid, b"native child lifetime check failed")
                    });
                if !child_state_only
                    && !native_retire_credential(
                        waited_task,
                        &processes,
                        &mut retired_credentials,
                        &mut next_retired_credential,
                    )
                {
                    native_fail(instance, pid, b"native wait credential retirement failed");
                }
                if !child_state_only
                    && processes
                        .wait(
                            task.virtual_id,
                            WaitTarget::Specific(waited_task.virtual_id.pid),
                            0,
                        )
                        .is_err()
                {
                    native_fail(instance, pid, b"native virtual wait result invalid");
                }
                registers.rax = waited_task.virtual_id.pid as u64;
                task.override_exit = true;
                if !child_state_only {
                    if let Some(waited_slot_index) = tasks.iter().position(|candidate| {
                        candidate.is_some_and(|candidate| candidate.host_pid == waited_host)
                    }) {
                        deferred_stops[waited_slot_index] = 0;
                        tasks[waited_slot_index] = None;
                    }
                }
            }
            if task.syscall == 247 {
                // P_PID translates RSI internally; return its original ABI
                // value even on errors/restarts, rather than a host PID.
                registers.rsi = task.waitid_selector;
                if !task.override_exit {
                    task.override_exit = true;
                    task.override_result = registers.rax as i64;
                }
            }
            if task.translated_rdi != 0 {
                // Like RSI above: the guest keeps its virtual selector, and a
                // restarted call is translated again at its next entry.
                registers.rdi = task.translated_rdi;
                if !task.override_exit {
                    task.override_exit = true;
                    task.override_result = registers.rax as i64;
                }
            }
            if task.syscall == SYS_SET_ROBUST_LIST
                && registers.orig_rax == SYS_SET_ROBUST_LIST
                && registers.rax == 0
            {
                task.robust_list = registers.rdi;
            }
            if mode == 3 && task.syscall == SYS_SET_TID_ADDRESS && registers.rax as i64 > 0 {
                // The host must retain the clear-on-exit registration, but
                // its return value is the caller's host TID. Publish the
                // configured workload's virtual identity instead.
                task.override_exit = true;
                task.override_result = task.virtual_id.pid as i64;
            }
            // The close_range bookkeeping below follows the bounds and flags
            // the kernel ran with, which the restore replaces.
            let (ran_first, ran_last, ran_flags) = (registers.rdi, registers.rsi, registers.rdx);
            // The lower part of a close_range that spans the protected
            // descriptors returned. After 0 the upper part runs next, and
            // its exit stop ends the call and writes the exit record. An
            // error ends the call here.
            let close_range_upper = task.close_range_split.stage == NativeCloseRangeStage::Lower
                && registers.rax as i64 == 0;
            if task.close_range_split.stage == NativeCloseRangeStage::Lower && !close_range_upper {
                task.close_range_split = NativeCloseRangeSplit::IDLE;
            }
            if task.close_range_split.stage == NativeCloseRangeStage::Running {
                // The upper part returned. The caller's own signal mask
                // comes back, and a signal blocked between the parts is
                // delivered as the call returns.
                let mask = task.close_range_split.mask;
                task.close_range_split = NativeCloseRangeSplit::IDLE;
                if !native_signal_mask_set(host_pid, mask) {
                    native_killed_or_fail(
                        instance,
                        pid,
                        host_pid,
                        b"native close range mask restore failed",
                    );
                    tasks[task_index] = Some(task);
                    continue;
                }
            }
            if task.pending_protected_duplicate {
                // A duplicate onto a protected descriptor ran as F_GETFD of
                // its source. Linux checks the source first, so a closed one
                // fails with EBADF; otherwise Ginux refuses with EPERM.
                task.pending_protected_duplicate = false;
                task.override_exit = true;
                task.override_result = if registers.rax as i64 == -EBADF {
                    -EBADF
                } else {
                    -EPERM
                };
            }
            if task.pending_reopen_truncate >= 0 {
                native_reopen_truncate(
                    task.pending_reopen_truncate as usize,
                    registers.rax as i64 >= 0,
                );
                task.pending_reopen_truncate = -1;
            }
            if task.syscall == 128
                && registers.orig_rax == 128
                && registers.rax as i64 > 0
                && registers.rsi != 0
                && !native_project_waited_sender(
                    host_pid,
                    registers.rsi as usize,
                    registers.rax as u8,
                    &tasks,
                    &retired_credentials,
                    task,
                    &processes,
                )
            {
                // The record the kernel just wrote there is gone, so the
                // caller gets no signal it could not identify.
                task.override_exit = true;
                task.override_result = -EFAULT;
            }
            if let Some([rdi, rsi, rdx]) = task.pending_device_arguments.take() {
                // The syscall ABI preserves the arguments, which the copy of
                // a device open or the bounds of a close_range replaced.
                registers.rdi = rdi;
                registers.rsi = rsi;
                registers.rdx = rdx;
                if !task.override_exit {
                    task.override_exit = true;
                    task.override_result = registers.rax as i64;
                }
            }
            if registers.orig_rax == SYS_FCNTL {
                if let Some(xattr) = ginux_core::xattr_call(task.syscall) {
                    // A descriptor xattr call ran as F_GETFL of its
                    // descriptor (see the xattr arm below): EBADF for a
                    // closed one and, as Linux's fdget, an O_PATH reference.
                    registers.orig_rax = task.syscall;
                    task.override_result = if (registers.rax as i64) < 0 {
                        registers.rax as i64
                    } else {
                        native_fd_xattr_result(host_pid, xattr, registers.rax, &registers)
                    };
                }
            }
            if task.override_exit {
                if task.syscall != 61 || registers.rax as i64 <= 0 {
                    registers.rax = task.override_result as u64;
                }
                if ptrace(PTRACE_SETREGS, host_pid, 0, &registers as *const _ as usize) < 0 {
                    native_killed_or_fail(
                        instance,
                        pid,
                        host_pid,
                        b"native result override failed",
                    );
                    tasks[task_index] = Some(task);
                    continue;
                }
            }
            // One of the restart-block calls that ran on the host as itself
            // (not a replay, not rewritten) and returns ERESTART_RESTARTBLOCK
            // left the kernel a restart block (see NativeRestartBlock); a
            // continuation interrupted again keeps its original call.
            let entry_call = task.entry_call.take();
            task.restart_block = entry_call
                .filter(|call| {
                    let ran = if task.syscall == SYS_RESTART_SYSCALL {
                        SYS_RESTART_SYSCALL
                    } else {
                        call.syscall
                    };
                    mode == 3
                        && native_restart_block_call(call.syscall)
                        && task.syscall == ran
                        && registers.orig_rax == ran
                        && !replay_exit
                        && !reissued
                        && registers.rax as i64 == ERESTART_RESTARTBLOCK
                })
                .map(|call| NativeRestartBlock {
                    rip: registers.rip,
                    ..call
                });
            if !close_range_upper {
                write_all(b"GINUX_NATIVE_AUDIT: sequence=");
                write_u64(sequence);
                write_all(b" instance=");
                write_all(audit_instance_id.as_bytes());
                write_all(b" virtual-pid=");
                write_u64(task.virtual_id.pid as u64);
                write_all(b" contract=");
                write_all(contract.digest());
                write_all(b" phase=exit result=");
                // A restart-coded staged call is restored into the caller's
                // syscall frame so Linux applies its signal restart rules;
                // audit the private call's result before that delivery.
                write_i64(if reissued {
                    task.clone_call.result
                } else {
                    registers.rax as i64
                });
                write_all(b"\n");
            }
            let table = &mut descriptor_tables[task.descriptor_table];
            if task.pending_console_open {
                table.console_fd = registers.rax as i64;
                if registers.rax as i64 >= 0
                    && !native_fd_set(&mut table.console_fds, registers.rax as usize)
                {
                    native_fail(instance, pid, b"native console descriptor table full");
                }
                native_fd_assign(
                    &mut table.cloexec,
                    registers.rax as usize,
                    task.pending_console_cloexec,
                );
                task.pending_console_open = false;
            }
            if task.pending_console_duplicate != 0 {
                if registers.rax as i64 >= 0 {
                    let duplicated = registers.rax as usize;
                    native_fd_clear(&mut table.console_fds, duplicated);
                    if task.pending_console_duplicate > 0
                        && !native_fd_set(&mut table.console_fds, duplicated)
                    {
                        native_fail(instance, pid, b"native console descriptor table full");
                    }
                    native_fd_assign(&mut table.cloexec, duplicated, task.pending_console_cloexec);
                }
                task.pending_console_duplicate = 0;
            }
            if task.pending_socket_duplicate != 0 {
                if registers.rax as i64 >= 0 {
                    let object = (task.pending_socket_duplicate > 0)
                        .then_some((task.pending_socket_duplicate - 1) as usize);
                    native_socket_remove_alias(table, &mut socket_objects, registers.rax);
                    if let Some(object) = object {
                        native_socket_insert_alias(
                            table,
                            &mut socket_objects,
                            registers.rax,
                            object,
                            task.pending_socket_cloexec,
                        )
                        .unwrap_or_else(|| {
                            native_fail(instance, pid, b"native socket alias table full")
                        });
                    }
                }
                task.pending_socket_duplicate = 0;
                task.pending_socket_cloexec = false;
            }
            // fcntl F_SETFD and ioctl FIOCLEX/FIONCLEX set the flag too. The
            // kernel reads descriptors and commands as 32-bit values.
            let cloexec = match task.syscall {
                SYS_FCNTL if registers.rsi as u32 as u64 == F_SETFD => {
                    Some(registers.rdx & FD_CLOEXEC != 0)
                }
                16 if matches!(registers.rsi as u32, FIONCLEX | FIOCLEX) => {
                    Some(registers.rsi as u32 == FIOCLEX)
                }
                _ => None,
            };
            if let Some(cloexec) =
                cloexec.filter(|_| registers.rax == 0 && registers.orig_rax != u64::MAX)
            {
                native_fd_assign(&mut table.cloexec, registers.rdi as u32 as usize, cloexec);
                native_socket_set_cloexec(table, registers.rdi, cloexec);
                if let Some(entry) = native_virtual_kernel_fd_mut(
                    &mut virtual_kernel_fds,
                    native_virtual_fd_owner(task.descriptor_table),
                    registers.rdi as i64,
                ) {
                    entry.close_on_exec = cloexec;
                }
            }
            // A duplicate is not a pipe2 descriptor, and dup2 and dup3 over a
            // pipe end replace it; dup2 onto itself changes nothing. Emulated
            // calls ran as something else.
            let duplicated = match registers.orig_rax {
                SYS_DUP | SYS_DUP3 => true,
                SYS_DUP2 => registers.rdi as u32 != registers.rsi as u32,
                SYS_FCNTL => matches!(registers.rsi as u32 as u64, F_DUPFD | F_DUPFD_CLOEXEC),
                _ => false,
            };
            if duplicated && registers.rax as i64 >= 0 {
                native_fd_clear(&mut table.pipe_fds, registers.rax as usize);
            }
            // The one place where a number gets its new meaning for the
            // virtual descriptor records: the call has succeeded, and its
            // result names the virtual file it duplicated or a file of the
            // kernel's, never what the number named before.
            if mode == 3 && !core::mem::take(&mut task.virtual_descriptor_made) {
                let owner = native_virtual_fd_owner(task.descriptor_table);
                if core::mem::take(&mut task.pending_virtual_duplicate) {
                    native_virtual_kernel_settle(
                        &mut virtual_kernel_fds,
                        owner,
                        registers.rax as i64,
                    );
                } else {
                    for fd in native_installed_descriptors(host_pid, task.syscall, &registers)
                        .into_iter()
                        .flatten()
                    {
                        native_virtual_kernel_close(&mut virtual_kernel_fds, owner, fd);
                    }
                }
            }
            if task.pending_mountinfo_open {
                if registers.rax as i64 >= 0 {
                    task.mountinfo_fd = registers.rax as i64;
                }
                task.pending_mountinfo_open = false;
            }
            if task.pending_cgroup_procs_open {
                if registers.rax as i64 >= 0
                    && !native_fd_set(&mut task.cgroup_procs_fds, registers.rax as usize)
                {
                    native_fail(instance, pid, b"native cgroup descriptor table full");
                }
                task.pending_cgroup_procs_open = false;
            }
            // A result the program took out of reach before it was translated.
            let mut out_of_reach = false;
            if task.pending_recvmsg != 0 {
                let result = registers.rax as i64;
                // Only an AF_UNIX socket, which an untracked one may be,
                // carries descriptors.
                let may_carry_rights = matches!(
                    native_socket_family(table, &socket_objects, registers.rdi),
                    Some(1) | None
                );
                let received = if result == -EFAULT {
                    if native_network::faulted_call_may_hold_rights(
                        host_pid,
                        task.pending_recvmsg as u64,
                    ) {
                        Err(-EFAULT)
                    } else {
                        Ok(native_network::ReceivedRights::empty())
                    }
                } else if result < 0 {
                    Ok(native_network::ReceivedRights::empty())
                } else if task.syscall == 47 {
                    native_network::recvmsg_scm_rights(host_pid, task.pending_recvmsg as u64)
                } else {
                    native_network::recvmmsg_scm_rights(
                        host_pid,
                        task.pending_recvmsg as u64,
                        registers.rax,
                    )
                };
                if received.is_err() && may_carry_rights {
                    // The program may hold descriptors nobody judged, under
                    // numbers it took out of reach. They cannot be closed, so
                    // it ends, with whoever shares its descriptor table. The
                    // kill itself takes it out of this stop; a resume could
                    // take it past its exit stop unseen.
                    native_end_descriptor_holders(&tasks, task);
                    tasks[task_index] = Some(task);
                    continue;
                }
                if let Ok(received) = received {
                    if received.count != 0 {
                        task.pending_recvmsg = 0;
                        task.scm_rights_cleanup = NativeScmRightsCleanup {
                            active: true,
                            fds: received.fds,
                            count: received.count,
                            current: 0,
                            rip: registers.rip,
                            arguments: [
                                registers.rdi,
                                registers.rsi,
                                registers.rdx,
                                registers.r10,
                                registers.r8,
                                registers.r9,
                            ],
                        };
                        if !native_replay_signal_begin(host_pid, &mut task.replay_signal_mask) {
                            native_fail(instance, pid, b"native SCM_RIGHTS mask block failed");
                        }
                        write_all(b"GINUX_NETWORK_AUDIT: action=deny-scm-rights direction=receive descriptors=");
                        write_u64(received.count as u64);
                        write_all(b" result=-1\n");
                        native_scm_rights_cleanup_replay(&task.scm_rights_cleanup, &mut registers);
                        task.awaiting_exit = false;
                        tasks[task_index] = Some(task);
                        if ptrace(PTRACE_SETREGS, host_pid, 0, &registers as *const _ as usize) < 0
                            || ptrace(PTRACE_CONT, host_pid, 0, 0) < 0
                        {
                            native_killed_or_fail(
                                instance,
                                pid,
                                host_pid,
                                b"native SCM_RIGHTS cleanup start failed",
                            );
                        }
                        continue;
                    }
                }
                if registers.rax as i64 >= 0 {
                    let socket = native_socket_object_index(table, registers.rdi)
                        .and_then(|object| socket_objects.get_mut(object))
                        .filter(|socket| socket.address_family == 16 && socket.netlink_count != 0);
                    if let Some(socket) = socket {
                        let accepted = native_network::accept_loopback_ack(
                            host_pid,
                            task.pending_recvmsg,
                            &socket.netlink_sequences[..socket.netlink_count],
                        )
                        .ok()
                        .flatten();
                        if let Some(accepted) = accepted {
                            socket
                                .netlink_sequences
                                .copy_within(accepted + 1..socket.netlink_count, accepted);
                            socket.netlink_count -= 1;
                        }
                    }
                }
                if registers.rax as i64 >= 0
                    && !native_rewrite_recvmsg_credentials(
                        host_pid,
                        task.pending_recvmsg,
                        &tasks,
                        &retired_credentials,
                        task,
                        &processes,
                    )
                {
                    out_of_reach = true;
                }
                task.pending_recvmsg = 0;
            }
            if task.pending_peercred != 0 {
                if registers.rax as i64 == 0
                    && !native_rewrite_ucred(
                        host_pid,
                        task.pending_peercred,
                        &tasks,
                        &retired_credentials,
                        task,
                        &processes,
                    )
                {
                    out_of_reach = true;
                }
                task.pending_peercred = 0;
            }
            if core::mem::take(&mut task.pending_timer) && registers.rax as i64 != 0 {
                timers.refund(native_task_process(&processes, task.virtual_id));
            }
            if task.syscall == ginux_core::SYS_TIMER_DELETE && registers.rax as i64 == 0 {
                timers.deleted(native_task_process(&processes, task.virtual_id));
            }
            if task.pending_stat != 0 {
                if registers.rax as i64 == 0 {
                    let view = processes.view(task.virtual_id).unwrap_or_else(|_| {
                        native_fail(instance, pid, b"native stat identity failed")
                    });
                    if !native_rewrite_owner(
                        host_pid,
                        task.pending_stat,
                        task.pending_statx,
                        tracee_host_owner,
                        (view.credentials.uid, view.credentials.gid),
                    ) {
                        out_of_reach = true;
                    }
                }
                task.pending_stat = 0;
                task.pending_statx = false;
            }
            if task.syscall == 41 && registers.rax as i64 >= 0 && task.pending_socket_type != 0 {
                native_socket_allocate(
                    table,
                    &mut socket_objects,
                    registers.rax,
                    task.pending_socket_family,
                    task.pending_socket_type,
                    registers.rsi & O_CLOEXEC != 0,
                )
                .unwrap_or_else(|| {
                    native_fail(instance, pid, b"native socket descriptor table full")
                });
            }
            if matches!(task.syscall, 43 | 288) && registers.rax as i64 >= 0 {
                let listener = native_socket_object_index(table, registers.rdi)
                    .and_then(|object| socket_objects.get(object))
                    .copied()
                    .filter(|object| object.in_use && object.protocol != 0);
                if let Some(listener) = listener {
                    native_socket_allocate(
                        table,
                        &mut socket_objects,
                        registers.rax,
                        listener.address_family,
                        listener.protocol,
                        task.syscall == 288 && registers.r10 & O_CLOEXEC != 0,
                    )
                    .unwrap_or_else(|| {
                        native_fail(instance, pid, b"native accepted socket table full")
                    });
                }
            }
            if task.syscall == 3 {
                // Linux releases a valid descriptor early in close(2), even
                // when later writeback reports an error. EBADF is the only
                // result that proves the host table was unchanged. A close
                // emulated for a protected descriptor never ran.
                let host_consumed =
                    registers.orig_rax != u64::MAX && registers.rax as i64 != -EBADF;
                if host_consumed {
                    native_fd_clear(&mut table.console_fds, registers.rdi as u32 as usize);
                    native_fd_clear(&mut table.pipe_fds, registers.rdi as u32 as usize);
                    native_socket_remove_alias(table, &mut socket_objects, registers.rdi);
                    native_virtual_kernel_close(
                        &mut virtual_kernel_fds,
                        native_virtual_fd_owner(task.descriptor_table),
                        registers.rdi as i64,
                    );
                }
            }
            if task.syscall == 49 && registers.rax as i64 == 0 {
                if let Some(socket) = native_socket_object_index(table, registers.rdi)
                    .and_then(|object| socket_objects.get_mut(object))
                {
                    socket.source_bound = true;
                }
            }
            if task.pending_getsockname != 0 && registers.rax as i64 == 0 {
                let internal_port = task.descriptor_table;
                let internal_port =
                    native_socket_object_index(&descriptor_tables[internal_port], registers.rdi)
                        .and_then(|object| socket_objects.get(object))
                        .map_or(0, |object| object.internal_port);
                if internal_port != 0 {
                    out_of_reach |= !write_tracee_bytes(
                        host_pid,
                        task.pending_getsockname + 2,
                        &internal_port.to_be_bytes(),
                    );
                }
                task.pending_getsockname = 0;
            }
            if matches!(task.syscall, SYS_PIPE | SYS_PIPE2)
                && registers.rax as i64 == 0
                && task.pipefd_address != 0
            {
                let read_fd = read_tracee_u32(host_pid, task.pipefd_address);
                let write_fd = read_tracee_u32(host_pid, task.pipefd_address + 4);
                // Numbers the program took out of reach by now stay unknown:
                // `pipe_fds` only names the surface in the record of a close.
                // For the same reason a number another thread wrote there
                // must not change what is known of the console.
                // `pipe` has no flags argument: rsi is not an input, so both
                // ends start without close-on-exec, exactly as the kernel made
                // them. `pipe2` mirrors its validated O_CLOEXEC onto the pair.
                let cloexec = task.syscall == SYS_PIPE2 && registers.rsi & O_CLOEXEC != 0;
                let table = &mut descriptor_tables[task.descriptor_table];
                for pipe_fd in [read_fd, write_fd].into_iter().flatten() {
                    let pipe_fd = pipe_fd as usize;
                    if native_fd_contains(&table.console_fds, pipe_fd) {
                        continue;
                    }
                    native_fd_set(&mut table.pipe_fds, pipe_fd);
                    native_fd_assign(&mut table.cloexec, pipe_fd, cloexec);
                }
            }
            if out_of_reach && !native_result_out_of_reach(host_pid, &mut registers) {
                native_fail(instance, pid, b"native result override failed");
            }
            if task.syscall == ginux_core::SYS_CLOSE_RANGE && registers.rax as i64 == 0 {
                // A range without CLOSE_RANGE_CLOEXEC, with the bounds this
                // call (or this part of a spanning one) ran with.
                if task.close_range_first >= 0 && task.close_range_last >= 0 {
                    native_fd_clear_range(
                        &mut task.cgroup_procs_fds,
                        task.close_range_first as usize,
                        task.close_range_last as usize,
                    );
                }
                // The descriptor views follow every admitted close_range as the
                // kernel ran it (the arguments may have been bounded above,
                // and a spanning range runs as two parts, each followed at
                // its own exit stop): CLOSE_RANGE_UNSHARE first gives this
                // task a private table, and CLOSE_RANGE_CLOEXEC marks the
                // range instead of closing.
                const CLOSE_RANGE_UNSHARE: u64 = 2;
                const CLOSE_RANGE_CLOEXEC: u64 = 4;
                let first = ran_first as u32 as usize;
                let last = ran_last as u32 as usize;
                if ran_flags & CLOSE_RANGE_UNSHARE != 0 {
                    let old_table = task.descriptor_table;
                    let shared = tasks.iter().enumerate().any(|(slot, candidate)| {
                        slot != task_index
                            && candidate.is_some_and(|candidate| {
                                candidate.tracing && candidate.descriptor_table == old_table
                            })
                    });
                    if shared {
                        let Some(new_table) =
                            descriptor_tables.iter().position(|table| !table.in_use)
                        else {
                            native_fail(instance, pid, b"native descriptor table pool full");
                        };
                        descriptor_tables[new_table] = descriptor_tables[old_table];
                        native_socket_retain_table(
                            &descriptor_tables[new_table],
                            &mut socket_objects,
                        )
                        .unwrap_or_else(|| {
                            native_fail(instance, pid, b"native socket reference overflow")
                        });
                        descriptor_tables[new_table].in_use = true;
                        descriptor_tables[new_table].generation = next_descriptor_generation;
                        next_descriptor_generation = next_descriptor_generation
                            .checked_add(1)
                            .unwrap_or_else(|| {
                                native_fail(
                                    instance,
                                    pid,
                                    b"native descriptor generation exhausted",
                                )
                            });
                        descriptor_tables[new_table].mutation_owner = 0;
                        if mode == 3
                            && !native_virtual_kernel_fork(
                                &mut virtual_kernel_fds,
                                native_virtual_fd_owner(old_table),
                                native_virtual_fd_owner(new_table),
                            )
                        {
                            native_fail(instance, pid, b"native virtual descriptor table full");
                        }
                        task.descriptor_table = new_table;
                    }
                }
                native_virtual_kernel_close_range(
                    &mut virtual_kernel_fds,
                    native_virtual_fd_owner(task.descriptor_table),
                    first as u32,
                    last as u32,
                    ran_flags & CLOSE_RANGE_CLOEXEC != 0,
                );
                let table = &mut descriptor_tables[task.descriptor_table];
                native_socket_close_range(
                    table,
                    &mut socket_objects,
                    first as u32,
                    last as u32,
                    ran_flags & CLOSE_RANGE_CLOEXEC != 0,
                );
                if ran_flags & CLOSE_RANGE_CLOEXEC != 0 {
                    for fd in first..=core::cmp::min(last, NATIVE_PROC_FD_LIMIT - 1) {
                        native_fd_set(&mut table.cloexec, fd);
                    }
                } else {
                    native_fd_clear_range(&mut table.console_fds, first, last);
                    native_fd_clear_range(&mut table.pipe_fds, first, last);
                }
            }
            // A spanning close_range is one descriptor-table mutation: the
            // caller keeps the barrier of the table it works on from the
            // lower part's exit until the upper part's, so no CLONE_FILES
            // sibling's call runs between the parts. A lower part with
            // CLOSE_RANGE_UNSHARE moves it to the caller's new private table.
            if task.descriptor_barrier != usize::MAX
                && !(close_range_upper && task.descriptor_barrier == task.descriptor_table)
            {
                let barrier = task.descriptor_barrier;
                if descriptor_tables[barrier].mutation_owner == task.host_pid {
                    descriptor_tables[barrier].mutation_owner = 0;
                }
                task.descriptor_barrier = usize::MAX;
            }
            if task.filesystem_lease != ginux_fs_policy::namespace_commit::Lease::None {
                if !filesystem_barrier.release(task_index, task.host_pid, task.filesystem_lease) {
                    native_fail(instance, pid, b"native filesystem barrier lost");
                }
                task.filesystem_lease = ginux_fs_policy::namespace_commit::Lease::None;
            }
            if close_range_upper && task.descriptor_barrier == usize::MAX {
                descriptor_tables[task.descriptor_table].mutation_owner = task.host_pid;
                task.descriptor_barrier = task.descriptor_table;
            }
            task.awaiting_exit = false;
            task.override_exit = false;
            task.translated_rdi = 0;
            task.waitid_info = 0;
            task.pipefd_address = 0;
            task.pending_socket_family = 0;
            task.pending_socket_type = 0;
            task.pending_getsockname = 0;
            task.close_range_first = -1;
            task.close_range_last = -1;
            if close_range_upper {
                // Block every signal the kernel lets a tracer block until the
                // upper part's exit stop, keeping the caller's mask.
                let mut mask = 0u64;
                if !native_signal_mask_get_and_block(host_pid, &mut mask) {
                    native_killed_or_fail(
                        instance,
                        pid,
                        host_pid,
                        b"native close range mask failed",
                    );
                    tasks[task_index] = Some(task);
                    continue;
                }
                task.close_range_split.replay(&mut registers, mask);
                if ptrace(PTRACE_SETREGS, host_pid, 0, &registers as *const _ as usize) < 0 {
                    native_killed_or_fail(
                        instance,
                        pid,
                        host_pid,
                        b"native close range replay failed",
                    );
                    tasks[task_index] = Some(task);
                    continue;
                }
            }
            tasks[task_index] = Some(task);
            let signal = if task.clone_call.sigchld { 17 } else { 0 };
            task.clone_call.sigchld = false;
            tasks[task_index] = Some(task);
            if ptrace(PTRACE_CONT, host_pid, 0, signal) < 0 {
                native_killed_or_fail(instance, pid, host_pid, b"native resume failed");
            }
            continue;
        }

        if !seccomp_entry {
            native_fail(instance, pid, b"unexpected native syscall-exit stop");
        }

        if seccomp_entry
            && mode == 3
            && task.path_call.phase == native_path::Phase::Idle
            && native_path::has_snapshot(registers.orig_rax)
        {
            match native_path::Pending::snapshot(
                host_pid,
                task.path_snapshot_slot,
                &registers,
                &mut path_buffers[task_index],
            ) {
                Ok(snapshot) => {
                    task.path_call = snapshot;
                    if !native_replay_signal_begin(host_pid, &mut task.replay_signal_mask) {
                        native_killed_or_fail(
                            instance,
                            pid,
                            host_pid,
                            b"native path mask block failed",
                        );
                        task.path_call = native_path::Pending::empty();
                        tasks[task_index] = Some(task);
                        continue;
                    }
                    task.path_call.map(&mut registers);
                    task.awaiting_exit = true;
                    tasks[task_index] = Some(task);
                    if ptrace(PTRACE_SETREGS, host_pid, 0, &registers as *const _ as usize) < 0
                        || ptrace(PTRACE_SYSCALL, host_pid, 0, 0) < 0
                    {
                        native_killed_or_fail(
                            instance,
                            pid,
                            host_pid,
                            b"native path snapshot setup failed",
                        );
                    }
                    continue;
                }
                Err(error) => {
                    sequence += 1;
                    task.syscall = registers.orig_rax;
                    registers.orig_rax = u64::MAX;
                    task.awaiting_exit = true;
                    task.override_exit = true;
                    task.override_result = error;
                    line(b"emulate surface=immutable-filesystem-path result=invalid");
                    tasks[task_index] = Some(task);
                    if ptrace(PTRACE_SETREGS, host_pid, 0, &registers as *const _ as usize) < 0
                        || ptrace(PTRACE_SYSCALL, host_pid, 0, 0) < 0
                    {
                        native_killed_or_fail(
                            instance,
                            pid,
                            host_pid,
                            b"native path snapshot denial failed",
                        );
                    }
                    continue;
                }
            }
        }
        sequence += 1;
        let syscall = entry_syscall.unwrap_or_else(|| {
            native_fail(instance, pid, b"native syscall entry missing seccomp event")
        });
        if registers.orig_rax != syscall {
            native_fail(instance, pid, b"native seccomp syscall identity mismatch");
        }
        task.syscall = syscall;
        let virtual_owner = native_virtual_fd_owner(task.descriptor_table);
        if let Some(original) = restart_block.filter(|original| {
            mode == 3 && syscall == SYS_RESTART_SYSCALL && registers.rip == original.rip
        }) {
            // The kernel resumes the interrupted call from its restart block;
            // it runs under the operation and rule that admitted the call.
            write_all(b"GINUX_NATIVE_AUDIT: sequence=");
            write_u64(sequence);
            write_all(b" instance=");
            write_all(audit_instance_id.as_bytes());
            write_all(b" virtual-pid=");
            write_u64(task.virtual_id.pid as u64);
            write_all(b" contract=");
            write_all(contract.digest());
            write_all(b" operation=");
            write_all(original.rule.operation.id.as_bytes());
            write_all(b" policy-source=");
            write_all(original.rule.source.as_bytes());
            write_all(b" policy-rule=");
            write_u64(original.rule.source_rule as u64);
            write_all(b" phase=entry syscall=");
            write_u64(syscall);
            write_all(b" restart-of=");
            write_u64(original.syscall);
            line(b" action=mediate surface=restart-continuation");
            task.entry_call = Some(original);
            task.awaiting_exit = true;
            tasks[task_index] = Some(task);
            if ptrace(PTRACE_SYSCALL, host_pid, 0, 0) < 0 {
                native_killed_or_fail(
                    instance,
                    pid,
                    host_pid,
                    b"native restart continuation failed",
                );
            }
            continue;
        }
        let transfer_limit = if mode != 3 {
            match syscall {
                0 | 17 => Some(1024 * 1024),
                1 if matches!(registers.rdi, 1 | 2) => Some(4096),
                _ => None,
            }
        } else {
            None
        };
        if transfer_limit.is_some_and(|limit| registers.rdx > limit) {
            registers.rdx = transfer_limit.unwrap_or(registers.rdx);
            if ptrace(PTRACE_SETREGS, host_pid, 0, &registers as *const _ as usize) < 0 {
                native_killed_or_fail(instance, pid, host_pid, b"native transfer clamp failed");
                tasks[task_index] = Some(task);
                continue;
            }
        }
        if syscall == 318 && registers.rsi > 256 {
            registers.rsi = 256;
            if ptrace(PTRACE_SETREGS, host_pid, 0, &registers as *const _ as usize) < 0 {
                native_killed_or_fail(instance, pid, host_pid, b"native getrandom clamp failed");
                tasks[task_index] = Some(task);
                continue;
            }
        }
        if syscall == 247 {
            task.waitid_selector = registers.rsi;
        }
        // The results of these calls are read or translated in the program's
        // memory after they ran, and a message is judged by what it carries.
        // A program that hides its memory is out of reach altogether when the
        // trace was set up without CAP_SYS_PTRACE (see read_tracee_memory).
        // Its call fails here, before it has an effect nobody could follow.
        // The call's own instruction is mapped, so only a refusal fails.
        if (matches!(syscall, 5 | 46 | 47 | 51 | 55 | 247 | 299 | 307)
            || syscall == 128 && registers.rsi != 0)
            && !tracee_memory_in_reach(host_pid, registers.rip as usize - 2)
        {
            write_all(b"emulate surface=hidden-tracee-memory result=-");
            write_u64(EFAULT as u64);
            write_all(b"\n");
            registers.orig_rax = u64::MAX;
            task.awaiting_exit = true;
            task.override_exit = true;
            task.override_result = -EFAULT;
            tasks[task_index] = Some(task);
            if ptrace(PTRACE_SETREGS, host_pid, 0, &registers as *const _ as usize) < 0
                || ptrace(PTRACE_SYSCALL, host_pid, 0, 0) < 0
            {
                native_fail(instance, pid, b"native hidden-memory refusal failed");
            }
            continue;
        }
        // A message header that cannot be read is an EFAULT before anything is
        // received. Answered here, so that an EFAULT from the kernel means that
        // the header went out of reach during the call (see below, where its
        // descriptors are judged).
        if mode == 3
            && (syscall == 47 || syscall == 299 && registers.rdx as u32 != 0)
            && supervisor::read_tracee_memory(host_pid, registers.rsi as usize, &mut [0; 56]) != 56
        {
            write_all(b"emulate surface=unreadable-message-header result=-");
            write_u64(EFAULT as u64);
            write_all(b"\n");
            registers.orig_rax = u64::MAX;
            task.awaiting_exit = true;
            task.override_exit = true;
            task.override_result = -EFAULT;
            tasks[task_index] = Some(task);
            if ptrace(PTRACE_SETREGS, host_pid, 0, &registers as *const _ as usize) < 0
                || ptrace(PTRACE_SYSCALL, host_pid, 0, 0) < 0
            {
                native_fail(instance, pid, b"native message header refusal failed");
            }
            continue;
        }
        let shared_network =
            mode == 3 && instance.config().network_backend == NetworkBackend::Shared;
        let socket_alias_available = descriptor_tables[task.descriptor_table]
            .socket_aliases
            .iter()
            .any(|alias| alias.fd < 0);
        let socket_object_available = socket_objects.iter().any(|object| !object.in_use);
        let accepting_managed_socket = shared_network
            && matches!(syscall, 43 | 288)
            && native_socket_object_index(&descriptor_tables[task.descriptor_table], registers.rdi)
                .is_some();
        let socket_table_full = shared_network
            && (syscall == 41 || accepting_managed_socket)
            && (!socket_alias_available || !socket_object_available);
        let socket_duplicate_source =
            native_socket_object_index(&descriptor_tables[task.descriptor_table], registers.rdi);
        let socket_duplicate_needs_slot = socket_duplicate_source.is_some()
            && match syscall {
                SYS_DUP => true,
                SYS_DUP2 | SYS_DUP3 => {
                    registers.rdi as u32 != registers.rsi as u32
                        && native_socket_object_index(
                            &descriptor_tables[task.descriptor_table],
                            registers.rsi,
                        )
                        .is_none()
                }
                SYS_FCNTL if matches!(registers.rsi as u32 as u64, F_DUPFD | F_DUPFD_CLOEXEC) => {
                    true
                }
                _ => false,
            };
        let socket_duplicate_table_full =
            shared_network && socket_duplicate_needs_slot && !socket_alias_available;
        let unsupported_socket_family =
            shared_network && syscall == 41 && !matches!(registers.rdi, 1 | 2 | 10);
        if shared_network && syscall == 41 && registers.rdi == 16 && registers.rdx == 9 {
            line(b"emulate surface=instance-audit-netlink result=-97");
            registers.orig_rax = u64::MAX;
            task.awaiting_exit = true;
            task.override_exit = true;
            task.override_result = -97;
            tasks[task_index] = Some(task);
            if ptrace(PTRACE_SETREGS, host_pid, 0, &registers as *const _ as usize) < 0
                || ptrace(PTRACE_SYSCALL, host_pid, 0, 0) < 0
            {
                native_killed_or_fail(
                    instance,
                    pid,
                    host_pid,
                    b"native audit-netlink refusal failed",
                );
            }
            continue;
        }
        if shared_network && syscall == 41 && !socket_table_full && !unsupported_socket_family {
            task.pending_socket_family = registers.rdi as u16;
            task.pending_socket_type = (registers.rsi & 0xf) as u8;
        }
        if shared_network
            && syscall == 51
            && native_socket_object_index(&descriptor_tables[task.descriptor_table], registers.rdi)
                .and_then(|object| socket_objects.get(object))
                .is_some_and(|object| object.external_port != 0)
        {
            task.pending_getsockname = registers.rsi as usize;
        }
        // A connect or bind that may name an AF_UNIX address is copied once
        // and replayed from that copy: on a socket Ginux tracks as AF_UNIX,
        // and, while any path rule is set, on any descriptor whose family it
        // does not track (a socketpair end, an inherited socket). The copy
        // alone decides what the address is; a filesystem path is what the
        // path rules judge for a bind. A tracked AF_UNIX socket may use only
        // filesystem paths, as may an untracked descriptor in the host's
        // network namespace (shared backend); an untracked descriptor's copy
        // that is no AF_UNIX address is replayed unchanged, so the kernel
        // answers it exactly as before (EINVAL, ENOTSOCK, an Internet bind).
        let mut unix_address = None;
        let deny_list = instance.config().filesystem_changes_restricted();
        let unix_socket_family = if mode == 3 && matches!(syscall, 42 | 49) {
            native_socket_family(
                &descriptor_tables[task.descriptor_table],
                &socket_objects,
                registers.rdi,
            )
        } else {
            None
        };
        if mode == 3
            && matches!(syscall, 42 | 49)
            && match unix_socket_family {
                Some(1) => true,
                None => deny_list,
                Some(_) => false,
            }
        {
            let tracked = unix_socket_family == Some(1);
            let unix_error = if tracked && !(3..=110).contains(&registers.rdx) {
                Some(-EPERM)
            } else {
                match native_network::Pending::snapshot_unix_address(
                    host_pid,
                    task_index,
                    &registers,
                    &mut network_buffers[task_index],
                ) {
                    Ok(snapshot) => {
                        let buffer = &network_buffers[task_index];
                        let allowed = if snapshot.unix_path(buffer).is_some() {
                            true
                        } else if snapshot.unix_family(buffer) {
                            // An abstract name or an autobind.
                            !tracked && !shared_network
                        } else {
                            !tracked
                        };
                        if allowed {
                            unix_address = Some(snapshot);
                            None
                        } else {
                            Some(-EPERM)
                        }
                    }
                    Err(error) => Some(error),
                }
            };
            if let Some(error) = unix_error {
                write_all(b"emulate surface=unsupported-unix-address length=");
                write_u64(registers.rdx);
                write_all(b" result=");
                write_i64(error);
                write_all(b"\n");
                registers.orig_rax = u64::MAX;
                task.awaiting_exit = true;
                task.override_exit = true;
                task.override_result = error;
                tasks[task_index] = Some(task);
                if ptrace(PTRACE_SETREGS, host_pid, 0, &registers as *const _ as usize) < 0
                    || ptrace(PTRACE_SYSCALL, host_pid, 0, 0) < 0
                {
                    native_killed_or_fail(
                        instance,
                        pid,
                        host_pid,
                        b"native Unix-address denial failed",
                    );
                }
                continue;
            }
        }
        if shared_network && matches!(syscall, 42 | 49) {
            let socket_family = unix_socket_family;
            if matches!(socket_family, Some(2 | 10)) {
                let protocol = native_socket_protocol(
                    &descriptor_tables[task.descriptor_table],
                    &socket_objects,
                    registers.rdi,
                );
                let ingress = syscall == 49;
                let network_protocol = match protocol {
                    1 => Some(NetworkProtocol::Tcp),
                    2 => Some(NetworkProtocol::Udp),
                    _ => None,
                };
                let mut snapshot = native_network::Pending::snapshot_sockaddr(
                    host_pid,
                    task_index,
                    &registers,
                    &mut network_buffers[task_index],
                );
                let mut error = None;
                let port = snapshot
                    .as_ref()
                    .ok()
                    .and_then(|candidate| candidate.destinations().first().copied().flatten())
                    .map(|destination| destination.port);
                let disconnect = snapshot
                    .as_ref()
                    .is_ok_and(native_network::Pending::is_disconnect);
                if network_protocol.is_none() {
                    error = Some(-EPERM);
                } else if disconnect {
                    // Dissolving an association reaches no peer, so no port
                    // policy applies; the copied address is replayed as is.
                } else if let Some(port) = port {
                    if !instance.config().network_allows(
                        ingress,
                        network_protocol.unwrap_or(NetworkProtocol::Tcp),
                        port,
                    ) {
                        error = Some(-EPERM);
                    }
                } else if let Err(snapshot_error) = &snapshot {
                    error = Some(*snapshot_error);
                } else {
                    error = Some(-EINVAL);
                }
                if error == Some(-EPERM) {
                    write_all(b"GINUX_NETWORK_AUDIT: action=deny direction=");
                    write_all(if ingress { b"ingress" } else { b"egress" });
                    write_all(b" port=");
                    write_u64(port.unwrap_or_default() as u64);
                    write_all(b" result=-");
                    write_u64(EPERM as u64);
                    write_all(b"\n");
                }
                if error.is_none() && !ingress {
                    if let Some(source) = instance.config().network_source_ipv4() {
                        let socket_index = native_socket_object_index(
                            &descriptor_tables[task.descriptor_table],
                            registers.rdi,
                        );
                        let source_bound = socket_index
                            .and_then(|index| socket_objects.get(index))
                            .is_some_and(|object| object.source_bound);
                        if !source_bound {
                            let bound =
                                native_bind_socket_source(host_pid, registers.rdi as i64, source);
                            if !bound {
                                error = Some(-EPERM);
                            }
                            if let Some(index) = socket_index {
                                socket_objects[index].source_bound = bound;
                            }
                            write_all(b"GINUX_NETWORK_AUDIT: action=source-bind address=");
                            write_all(instance.config().network_source.as_bytes());
                            if !bound {
                                write_all(b" result=-");
                                write_u64(EPERM as u64);
                            }
                            write_all(b"\n");
                        }
                    }
                }
                if error.is_none() && ingress {
                    let candidate = snapshot.as_mut().unwrap_or_else(|_| unreachable!());
                    let word = candidate.sockaddr_word();
                    let port = port.unwrap_or_default();
                    let mut translated = word;
                    if let Some(source) = instance.config().network_source_ipv4() {
                        if word & 0xffff == 2 {
                            translated = native_sockaddr_with_source(translated, source);
                        }
                    }
                    if let Some(external) = instance
                        .config()
                        .translated_port(network_protocol.unwrap_or(NetworkProtocol::Tcp), port)
                    {
                        translated = native_sockaddr_with_port(translated, external);
                        if let Some(socket) = native_socket_object_index(
                            &descriptor_tables[task.descriptor_table],
                            registers.rdi,
                        )
                        .and_then(|object| socket_objects.get_mut(object))
                        {
                            socket.internal_port = port;
                            socket.external_port = external;
                        }
                        write_all(b"GINUX_NETWORK_AUDIT: action=translate protocol=");
                        write_all(if protocol == 1 { b"tcp" } else { b"udp" });
                        write_all(b" internal=");
                        write_u64(port as u64);
                        write_all(b" external=");
                        write_u64(external as u64);
                        write_all(b"\n");
                    }
                    if translated != word {
                        candidate.set_sockaddr_word(&mut network_buffers[task_index], translated);
                    }
                }
                task.awaiting_exit = true;
                match (snapshot, error) {
                    (Ok(snapshot), None) => {
                        task.network_call = snapshot;
                        if !native_replay_signal_begin(host_pid, &mut task.replay_signal_mask) {
                            native_killed_or_fail(
                                instance,
                                pid,
                                host_pid,
                                b"native network mask block failed",
                            );
                            task.network_call = native_network::Pending::empty();
                            tasks[task_index] = Some(task);
                            continue;
                        }
                        task.network_call.map(&mut registers);
                        line(b"mediate surface=immutable-network-address result=pending");
                    }
                    (_, Some(error)) => {
                        write_all(b"emulate surface=immutable-network-address result=");
                        write_i64(error);
                        write_all(b"\n");
                        registers.orig_rax = u64::MAX;
                        task.override_exit = true;
                        task.override_result = error;
                    }
                    _ => unreachable!(),
                }
                tasks[task_index] = Some(task);
                if ptrace(PTRACE_SETREGS, host_pid, 0, &registers as *const _ as usize) < 0
                    || ptrace(PTRACE_SYSCALL, host_pid, 0, 0) < 0
                {
                    native_fail(
                        instance,
                        pid,
                        b"native network-address snapshot setup failed",
                    );
                }
                continue;
            }
        }
        let transfers_descriptor = shared_network
            && match syscall {
                46 => matches!(
                    native_network::sendmsg_has_scm_rights(host_pid, registers.rsi),
                    Ok(true)
                ),
                307 => matches!(
                    native_network::sendmmsg_has_scm_rights(host_pid, registers.rsi, registers.rdx,),
                    Ok(true)
                ),
                _ => false,
            };
        if transfers_descriptor {
            line(b"emulate surface=scm-rights result=-1");
            registers.orig_rax = u64::MAX;
            task.awaiting_exit = true;
            task.override_exit = true;
            task.override_result = -EPERM;
            tasks[task_index] = Some(task);
            if ptrace(PTRACE_SETREGS, host_pid, 0, &registers as *const _ as usize) < 0
                || ptrace(PTRACE_SYSCALL, host_pid, 0, 0) < 0
            {
                native_killed_or_fail(instance, pid, host_pid, b"native SCM_RIGHTS denial failed");
            }
            continue;
        }
        if shared_network
            && matches!(syscall, 44 | 46)
            && native_socket_family(
                &descriptor_tables[task.descriptor_table],
                &socket_objects,
                registers.rdi,
            ) == Some(16)
        {
            let snapshot = native_network::Pending::snapshot_loopback_netlink(
                host_pid,
                task_index,
                &registers,
                &mut network_buffers[task_index],
            );
            task.awaiting_exit = true;
            match snapshot {
                Ok(snapshot) => {
                    let sequence = snapshot.netlink_sequence;
                    if let Some(socket) = native_socket_object_index(
                        &descriptor_tables[task.descriptor_table],
                        registers.rdi,
                    )
                    .and_then(|object| socket_objects.get_mut(object))
                    {
                        if socket.netlink_count == socket.netlink_sequences.len() {
                            native_fail(
                                instance,
                                pid,
                                b"native netlink acknowledgement queue full",
                            );
                        }
                        socket.netlink_sequences[socket.netlink_count] = sequence;
                        socket.netlink_count += 1;
                    }
                    task.network_call = snapshot;
                    if !native_replay_signal_begin(host_pid, &mut task.replay_signal_mask) {
                        native_killed_or_fail(
                            instance,
                            pid,
                            host_pid,
                            b"native netlink mask block failed",
                        );
                        task.network_call = native_network::Pending::empty();
                        tasks[task_index] = Some(task);
                        continue;
                    }
                    task.network_call.map(&mut registers);
                    line(b"mediate surface=validated-loopback-netlink result=pending");
                }
                Err(error) => {
                    write_all(b"emulate surface=unsupported-netlink result=");
                    write_i64(error);
                    write_all(b"\n");
                    registers.orig_rax = u64::MAX;
                    task.override_exit = true;
                    task.override_result = error;
                }
            }
            tasks[task_index] = Some(task);
            if ptrace(PTRACE_SETREGS, host_pid, 0, &registers as *const _ as usize) < 0
                || ptrace(PTRACE_SYSCALL, host_pid, 0, 0) < 0
            {
                native_killed_or_fail(
                    instance,
                    pid,
                    host_pid,
                    b"native netlink snapshot setup failed",
                );
            }
            continue;
        }
        if shared_network
            && matches!(syscall, 44 | 46 | 307)
            && native_socket_family(
                &descriptor_tables[task.descriptor_table],
                &socket_objects,
                registers.rdi,
            )
            .is_some_and(|family| family != 2 && family != 10)
        {
            let family = native_socket_family(
                &descriptor_tables[task.descriptor_table],
                &socket_objects,
                registers.rdi,
            )
            .unwrap_or_default();
            if family != 1 {
                // Non-Internet socket families have no generic host-send
                // route. Every family needs a separate bounded owner.
                line(b"emulate surface=unsupported-socket-family result=-1");
                registers.orig_rax = u64::MAX;
                task.awaiting_exit = true;
                task.override_exit = true;
                task.override_result = -EPERM;
                tasks[task_index] = Some(task);
                if ptrace(PTRACE_SETREGS, host_pid, 0, &registers as *const _ as usize) < 0
                    || ptrace(PTRACE_SYSCALL, host_pid, 0, 0) < 0
                {
                    native_killed_or_fail(
                        instance,
                        pid,
                        host_pid,
                        b"native socket-family denial failed",
                    );
                }
                continue;
            }
            let snapshot = native_network::Pending::snapshot_unix(
                host_pid,
                task_index,
                &registers,
                &mut network_buffers[task_index],
            );
            task.awaiting_exit = true;
            match snapshot {
                Ok(snapshot) => {
                    task.network_call = snapshot;
                    if !native_replay_signal_begin(host_pid, &mut task.replay_signal_mask) {
                        native_killed_or_fail(
                            instance,
                            pid,
                            host_pid,
                            b"native Unix-send mask block failed",
                        );
                        task.network_call = native_network::Pending::empty();
                        tasks[task_index] = Some(task);
                        continue;
                    }
                    task.network_call.map(&mut registers);
                    line(b"mediate surface=immutable-unix-send result=pending");
                }
                Err(error) => {
                    write_all(b"emulate surface=immutable-unix-send result=");
                    write_i64(error);
                    write_all(b"\n");
                    registers.orig_rax = u64::MAX;
                    task.override_exit = true;
                    task.override_result = error;
                }
            }
            tasks[task_index] = Some(task);
            if ptrace(PTRACE_SETREGS, host_pid, 0, &registers as *const _ as usize) < 0
                || ptrace(PTRACE_SYSCALL, host_pid, 0, 0) < 0
            {
                native_killed_or_fail(
                    instance,
                    pid,
                    host_pid,
                    b"native Unix-send snapshot setup failed",
                );
            }
            continue;
        }
        if shared_network
            && matches!(syscall, 44 | 46 | 307)
            && native_socket_is_ip(
                &descriptor_tables[task.descriptor_table],
                &socket_objects,
                registers.rdi,
            )
        {
            let protocol = native_socket_protocol(
                &descriptor_tables[task.descriptor_table],
                &socket_objects,
                registers.rdi,
            );
            let network_protocol = match protocol {
                1 => Some(NetworkProtocol::Tcp),
                2 => Some(NetworkProtocol::Udp),
                _ => None,
            };
            let snapshot = native_network::Pending::snapshot(
                host_pid,
                task_index,
                &registers,
                &mut network_buffers[task_index],
            );
            let mut error = None;
            if network_protocol.is_none() {
                error = Some(-EPERM);
            }
            if let Ok(candidate) = &snapshot {
                for destination in candidate.destinations().iter().flatten() {
                    if !instance.config().network_allows(
                        false,
                        network_protocol.unwrap_or(NetworkProtocol::Tcp),
                        destination.port,
                    ) {
                        write_all(b"GINUX_NETWORK_AUDIT: action=deny direction=egress port=");
                        write_u64(destination.port as u64);
                        write_all(b" result=-");
                        write_u64(EPERM as u64);
                        write_all(b"\n");
                        error = Some(-EPERM);
                        break;
                    }
                }
            } else if error.is_none() {
                let Err(snapshot_error) = &snapshot else {
                    unreachable!();
                };
                error = Some(*snapshot_error);
            }
            if error.is_none() {
                if let Some(source) = instance.config().network_source_ipv4() {
                    let socket_index = native_socket_object_index(
                        &descriptor_tables[task.descriptor_table],
                        registers.rdi,
                    );
                    let source_bound = socket_index
                        .and_then(|index| socket_objects.get(index))
                        .is_some_and(|object| object.source_bound);
                    if !source_bound {
                        let bound =
                            native_bind_socket_source(host_pid, registers.rdi as i64, source);
                        if !bound {
                            error = Some(-EPERM);
                        }
                        if let Some(index) = socket_index {
                            socket_objects[index].source_bound = bound;
                        }
                        write_all(b"GINUX_NETWORK_AUDIT: action=source-bind address=");
                        write_all(instance.config().network_source.as_bytes());
                        if !bound {
                            write_all(b" result=-");
                            write_u64(EPERM as u64);
                        }
                        write_all(b"\n");
                    }
                }
            }
            task.awaiting_exit = true;
            match (snapshot, error) {
                (Ok(snapshot), None) => {
                    task.network_call = snapshot;
                    if !native_replay_signal_begin(host_pid, &mut task.replay_signal_mask) {
                        native_killed_or_fail(
                            instance,
                            pid,
                            host_pid,
                            b"native network mask block failed",
                        );
                        task.network_call = native_network::Pending::empty();
                        tasks[task_index] = Some(task);
                        continue;
                    }
                    task.network_call.map(&mut registers);
                    line(b"mediate surface=immutable-network-send result=pending");
                }
                (_, Some(error)) => {
                    write_all(b"emulate surface=immutable-network-send result=");
                    write_i64(error);
                    write_all(b"\n");
                    registers.orig_rax = u64::MAX;
                    task.override_exit = true;
                    task.override_result = error;
                }
                _ => unreachable!(),
            }
            tasks[task_index] = Some(task);
            if ptrace(PTRACE_SETREGS, host_pid, 0, &registers as *const _ as usize) < 0
                || ptrace(PTRACE_SYSCALL, host_pid, 0, 0) < 0
            {
                native_killed_or_fail(
                    instance,
                    pid,
                    host_pid,
                    b"native network snapshot setup failed",
                );
            }
            continue;
        }
        // An open of `/dev/fd/N`, `/proc/self/fd/N` or `/dev/stdin`,
        // `/dev/stdout`, `/dev/stderr` reopens the caller's descriptor N; the
        // tracee's root has no /proc to resolve it. The path is read once
        // here and everything below judges and serves this one reading
        // (native_reopen_request). Virtual kernel descriptors keep their own
        // handling.
        let reopen = if mode == 3 && matches!(syscall, 2 | 257) {
            let (address, flags) = if syscall == 2 {
                (registers.rdi as usize, registers.rsi)
            } else {
                (registers.rsi as usize, registers.rdx)
            };
            native_reopen_request(host_pid, virtual_owner, address, flags, &virtual_kernel_fds)
        } else {
            None
        };
        // A linkat whose source is `/proc/self/fd/N` links the file N names:
        // the source is rewritten to that file's instance path
        // (translate_proc_self_fd_target), read here once. The path rules
        // judge this reading as well as the literal path, and the call then
        // consumes exactly these bytes from the replay mapping. The
        // descriptor barrier held for linkat keeps N from changing in
        // between. The outer None is a source that is no such path, the
        // inner one a descriptor whose file has no instance path.
        let mut linkat_fd_source = [0u8; NATIVE_PATH_MAX];
        let linkat_fd_source_len = if mode == 3
            && syscall == ginux_core::SYS_LINKAT
            && tracee_decimal_fd_path(host_pid, registers.rsi as usize)
        {
            Some(translate_proc_self_fd_target(
                host_pid,
                registers.rsi as usize,
                &mut linkat_fd_source,
            ))
        } else {
            None
        };
        // A target with no remaining name (an unnamed O_TMPFILE, or a file
        // unlinked after it was opened) has no instance path to rewrite the
        // source to: procfs marks its path " (deleted)", and the supervisor
        // links the tracee's own descriptor instead
        // (native_link_unlinked_tracee_fd_into_instance).
        let linkat_fd_source_unlinked = linkat_fd_source_len.is_some_and(|length| {
            length.is_some_and(|length| linkat_fd_source[..length].ends_with(b" (deleted)"))
        });
        // Whether a descriptor argument is the console, which has no instance
        // path for the path rules to judge.
        let console_descriptor = |fd: u64| {
            native_fd_contains(
                &descriptor_tables[task.descriptor_table].console_fds,
                fd as u32 as usize,
            )
        };
        let path_policy_denied = mode == 3
            && !bootstrap_phase
            && !instance
                .config()
                .filesystem_write_deny
                .as_slice()
                .is_empty()
            && match syscall {
                2 | 257 if reopen.is_some() => reopen
                    .as_ref()
                    .is_some_and(|reopen| native_reopen_write_denied(instance.config(), reopen)),
                2 if registers.rsi & 3 != 0
                    || registers.rsi & (O_CREATE_HOST | O_TRUNC_HOST) as u64 != 0 =>
                {
                    native_write_path_denied(
                        instance.config(),
                        root_descriptor,
                        host_pid,
                        AT_FDCWD as u64,
                        registers.rdi as usize,
                        true,
                        if registers.rsi & O_CREATE_HOST as u64 != 0 {
                            PathChange::OpenCreate
                        } else {
                            PathChange::Write
                        },
                    )
                }
                76 | 83 | 84 | 85 | 87 | 90 | 133 => native_write_path_denied(
                    instance.config(),
                    root_descriptor,
                    host_pid,
                    AT_FDCWD as u64,
                    registers.rdi as usize,
                    matches!(syscall, 76 | 85 | 90),
                    match syscall {
                        83 | 133 => PathChange::CreateNew,
                        85 => PathChange::OpenCreate,
                        _ => PathChange::Write,
                    },
                ),
                82 | 86 => {
                    native_write_path_denied(
                        instance.config(),
                        root_descriptor,
                        host_pid,
                        AT_FDCWD as u64,
                        registers.rdi as usize,
                        false,
                        PathChange::Write,
                    ) || native_write_path_denied(
                        instance.config(),
                        root_descriptor,
                        host_pid,
                        AT_FDCWD as u64,
                        registers.rsi as usize,
                        false,
                        PathChange::Create,
                    )
                }
                88 => native_write_path_denied(
                    instance.config(),
                    root_descriptor,
                    host_pid,
                    AT_FDCWD as u64,
                    registers.rsi as usize,
                    false,
                    PathChange::CreateNew,
                ),
                // The console has no instance path; any other descriptor,
                // standard streams included, is judged by its file.
                91 => native_fd_write_denied(
                    instance.config(),
                    host_pid,
                    registers.rdi,
                    console_descriptor(registers.rdi),
                ),
                257 if registers.rdx & 3 != 0
                    || registers.rdx & (O_CREATE_HOST | O_TRUNC_HOST) as u64 != 0 =>
                {
                    native_write_path_denied(
                        instance.config(),
                        root_descriptor,
                        host_pid,
                        registers.rdi,
                        registers.rsi as usize,
                        true,
                        if registers.rdx & O_CREATE_HOST as u64 != 0 {
                            PathChange::OpenCreate
                        } else {
                            PathChange::Write
                        },
                    )
                }
                258 | 259 | 263 | 268 => native_write_path_denied(
                    instance.config(),
                    root_descriptor,
                    host_pid,
                    registers.rdi,
                    registers.rsi as usize,
                    syscall == 268,
                    if matches!(syscall, 258 | 259) {
                        PathChange::CreateNew
                    } else {
                        PathChange::Write
                    },
                ),
                452 => native_at_write_denied(
                    instance.config(),
                    root_descriptor,
                    host_pid,
                    registers.rdi,
                    registers.rsi as usize,
                    registers.r10 & AT_SYMLINK_NOFOLLOW == 0,
                    registers.r10 & AT_EMPTY_PATH != 0,
                    console_descriptor(registers.rdi),
                ),
                188 | 197 => native_write_path_denied(
                    instance.config(),
                    root_descriptor,
                    host_pid,
                    AT_FDCWD as u64,
                    registers.rdi as usize,
                    true,
                    PathChange::Write,
                ),
                189 | 198 => native_write_path_denied(
                    instance.config(),
                    root_descriptor,
                    host_pid,
                    AT_FDCWD as u64,
                    registers.rdi as usize,
                    false,
                    PathChange::Write,
                ),
                // An ioctl may change the inode of the descriptor's file
                // whatever its access mode; only known queries pass unjudged.
                16 if !native_read_only_ioctl(registers.rsi) => native_ioctl_write_denied(
                    instance.config(),
                    host_pid,
                    registers.rdi,
                    console_descriptor(registers.rdi),
                ),
                // fsetxattr, fremovexattr, ftruncate and fallocate act on the
                // descriptor's file. An O_RDONLY open passes the open-time
                // write judgment, so the descriptor's target is judged here.
                190 | 199 => native_fd_write_denied(
                    instance.config(),
                    host_pid,
                    registers.rdi,
                    console_descriptor(registers.rdi),
                ),
                77 | 285 => native_fd_resize_denied(
                    instance.config(),
                    host_pid,
                    registers.rdi,
                    console_descriptor(registers.rdi),
                    memfd_device,
                ),
                // utimensat with a NULL path is futimens on the descriptor.
                280 if registers.rsi == 0 => native_fd_write_denied(
                    instance.config(),
                    host_pid,
                    registers.rdi,
                    console_descriptor(registers.rdi),
                ),
                280 => native_at_write_denied(
                    instance.config(),
                    root_descriptor,
                    host_pid,
                    registers.rdi,
                    registers.rsi as usize,
                    registers.r10 & AT_SYMLINK_NOFOLLOW == 0,
                    registers.r10 & AT_EMPTY_PATH != 0,
                    console_descriptor(registers.rdi),
                ),
                264 | 316 => {
                    native_write_path_denied(
                        instance.config(),
                        root_descriptor,
                        host_pid,
                        registers.rdi,
                        registers.rsi as usize,
                        false,
                        PathChange::Write,
                    ) || native_write_path_denied(
                        instance.config(),
                        root_descriptor,
                        host_pid,
                        registers.rdx,
                        registers.r10 as usize,
                        false,
                        PathChange::Create,
                    )
                }
                265 => {
                    linkat_fd_source_len.is_some_and(|length| {
                        native_proc_fd_link_denied(
                            instance.config(),
                            root_descriptor,
                            length.map(|length| &linkat_fd_source[..length]),
                            registers.r8 & 0x400 != 0,
                        )
                    }) || native_at_write_denied(
                        instance.config(),
                        root_descriptor,
                        host_pid,
                        registers.rdi,
                        registers.rsi as usize,
                        registers.r8 & 0x400 != 0,
                        registers.r8 & AT_EMPTY_PATH != 0,
                        console_descriptor(registers.rdi),
                    ) || native_write_path_denied(
                        instance.config(),
                        root_descriptor,
                        host_pid,
                        registers.rdx,
                        registers.r10 as usize,
                        false,
                        PathChange::CreateNew,
                    )
                }
                266 => native_write_path_denied(
                    instance.config(),
                    root_descriptor,
                    host_pid,
                    registers.rsi,
                    registers.rdx as usize,
                    false,
                    PathChange::CreateNew,
                ),
                // A bind of an AF_UNIX socket to a path creates the socket's
                // inode there: judged from the copied address.
                49 => unix_address.as_ref().is_some_and(|snapshot| {
                    snapshot
                        .unix_path(&network_buffers[task_index])
                        .is_some_and(|path| {
                            native_write_name_denied(
                                instance.config(),
                                root_descriptor,
                                host_pid,
                                path,
                            )
                        })
                }),
                _ => false,
            };
        let setid_policy_denied = mode == 3
            && match syscall {
                90 => native_setid_path_denied(
                    instance.config(),
                    root_descriptor,
                    host_pid,
                    AT_FDCWD as u64,
                    registers.rdi as usize,
                    registers.rsi,
                ),
                91 => native_setid_fd_denied(
                    instance.config(),
                    host_pid,
                    registers.rdi as u32 as usize,
                    registers.rsi,
                ),
                268 | 452 => native_setid_path_denied(
                    instance.config(),
                    root_descriptor,
                    host_pid,
                    registers.rdi,
                    registers.rsi as usize,
                    registers.rdx,
                ),
                _ => false,
            };
        let device_node_policy_denied = mode == 3
            && match syscall {
                133 if matches!(registers.rsi & 0o170000, 0o020000 | 0o060000) => {
                    native_device_create_denied(
                        instance.config(),
                        root_descriptor,
                        host_pid,
                        AT_FDCWD as u64,
                        registers.rdi as usize,
                    )
                }
                259 if matches!(registers.rdx & 0o170000, 0o020000 | 0o060000) => {
                    native_device_create_denied(
                        instance.config(),
                        root_descriptor,
                        host_pid,
                        registers.rdi,
                        registers.rsi as usize,
                    )
                }
                _ => false,
            };
        let clone_memory_denied = mode == 3 && native_clone::changes_snapshot(syscall, &registers);
        let network_memory_denied =
            mode == 3 && native_network::changes_snapshot(syscall, &registers);
        let path_memory_denied = mode == 3 && native_path::changes_snapshot(syscall, &registers);
        let local_policy_denied = clone_memory_denied
            || network_memory_denied
            || path_memory_denied
            || path_policy_denied
            || setid_policy_denied
            || device_node_policy_denied;
        if local_policy_denied {
            write_all(b"GINUX_POLICY_AUDIT: action=deny policy=");
            write_all(if clone_memory_denied {
                b"clone-arguments"
            } else if network_memory_denied {
                b"network-arguments"
            } else if path_memory_denied {
                b"filesystem-path-snapshot"
            } else if path_policy_denied {
                b"filesystem-write"
            } else if setid_policy_denied {
                b"setid"
            } else {
                b"device-node"
            });
            write_all(b" result=-1\n");
        }

        // Descriptor numbers have no special meaning here. Console authority
        // follows the shared descriptor table across dup, close, exec, and
        // reuse exactly like the underlying Linux file description.
        let descriptor_table = &descriptor_tables[task.descriptor_table];
        let on_console = native_fd_contains(&descriptor_table.console_fds, registers.rdi as usize);
        // A terminal-size query is a read-only console request. Recipe's build
        // base grants `syscall.*` and the console, not this refined operation,
        // so the refined operation's default deny would otherwise override the
        // granted ioctl and answer ENOSYS. Decide a query on a console, a
        // standard stream or a descriptor that names no file (a pipe, socket
        // or terminal) as the console read it is; a regular file keeps the
        // refined rule, as does an explicit grant or denial of it.
        let winsize_console = syscall == SYS_IOCTL_HOST as u64
            && registers.rsi as u32 == TIOCGWINSZ as u32
            && (on_console
                || registers.rdi < 3
                || !native_fd_names_file(host_pid, registers.rdi as u32 as usize))
            && contract
                .operation_rule("ioctl.tty.get_winsize")
                .is_some_and(|rule| rule.provenance == ginux_contract::Provenance::DefaultDeny);
        // The canonical `/proc`/`/sys` path, used both to classify the call
        // and to serve it below. It resolves `.`/`..` and relative names
        // against the caller's dirfd exactly as the virtual kernel does, so a
        // path that only looks like the caller's own is judged by where it
        // actually lands.
        let mut virtual_path = [0u8; 192];
        let virtual_path_len = if mode != 3 {
            None
        } else {
            match syscall {
                2 | 21 | 83 | 84 | 89 | 188 | 189 | 191 | 192 | 194 | 195 | 197 | 198 => {
                    native_virtual_kernel_path(
                        host_pid,
                        virtual_owner,
                        AT_FDCWD as i64,
                        registers.rdi as usize,
                        &virtual_kernel_fds,
                        &mut virtual_path,
                    )
                }
                262 => native_virtual_kernel_stat_path(
                    host_pid,
                    virtual_owner,
                    registers.rdi as i32 as i64,
                    registers.rsi as usize,
                    registers.r10 & AT_EMPTY_PATH != 0,
                    &virtual_kernel_fds,
                    &mut virtual_path,
                ),
                332 => native_virtual_kernel_stat_path(
                    host_pid,
                    virtual_owner,
                    registers.rdi as i32 as i64,
                    registers.rsi as usize,
                    registers.rdx & AT_EMPTY_PATH != 0,
                    &virtual_kernel_fds,
                    &mut virtual_path,
                ),
                257 | 258 | 263 | 267 | 269 | 439 => native_virtual_kernel_path(
                    host_pid,
                    virtual_owner,
                    registers.rdi as i32 as i64,
                    registers.rsi as usize,
                    &virtual_kernel_fds,
                    &mut virtual_path,
                ),
                _ => None,
            }
        };
        // Reading the caller's own `/proc/self` entry is a read of the
        // instance's own process data, not a cross-task `proc.process.read`.
        // Recipe's build base grants `filesystem.path.read`, not the refined
        // operation, so the refined default deny would otherwise answer
        // ENOSYS for rustc's own `/proc/self/statm`, `/proc/self/maps` and
        // `/proc/self/cgroup` reads. Judge the canonical path: `/proc/self`
        // is the caller; `/proc/<pid>` and `/proc/self/../<pid>` are not. An
        // explicit grant or denial of `proc.process.read` keeps that rule.
        // The caller's own executable link is the same kind of read: its
        // `/proc/thread-self/exe` and `/proc/<own pid>/exe` spellings name the
        // caller's own image, not another task's process data.
        let proc_self_read = mode == 3
            && syscall == 257
            && virtual_path_len.is_some_and(|length| {
                let path = &virtual_path[..length];
                native_proc_self_path(path)
                    || native_proc_self_exe_path(path, task.virtual_id, &processes)
            })
            && registers.rdx & 3 == 0
            && registers.rdx & (O_CREATE_HOST | O_TRUNC_HOST) as u64 == 0
            && contract
                .operation_rule("proc.process.read")
                .is_some_and(|rule| rule.provenance == ginux_contract::Provenance::DefaultDeny);
        // Reading a file of the instance's own virtual cgroup tree is a plain
        // read of instance state, not a hierarchy mutation, so the refined
        // `cgroup.virtual.manage` operation (which Recipe's build base does
        // not grant) must not override the granted `filesystem.path.read`.
        // rustc reads `/sys/fs/cgroup/cpu.max` to size its parallelism. Judge
        // the canonical path against the virtual tree: only an existing entry
        // of the instance's own view qualifies, while missing entries and any
        // write keep the refined rule. An explicit grant or denial of
        // `cgroup.virtual.manage` also keeps that rule.
        let cgroup_virtual = mode == 3
            && syscall == 257
            && virtual_path_len.is_some_and(|length| {
                let path = &virtual_path[..length];
                native_virtual_cgroup_path(path)
                    && native_virtual_kernel_exists(
                        path,
                        task.virtual_id,
                        &processes,
                        &tasks,
                        &virtual_kernel_state,
                        &virtual_kernel_fds,
                    )
            });
        let cgroup_self_read = cgroup_virtual
            && registers.rdx & 3 == 0
            && registers.rdx & (O_CREATE_HOST | O_TRUNC_HOST) as u64 == 0
            && contract
                .operation_rule("cgroup.virtual.manage")
                .is_some_and(|rule| rule.provenance == ginux_contract::Provenance::DefaultDeny);
        let semantic_operation = if mode == 3 && syscall == 257 {
            if proc_self_read || cgroup_self_read {
                Some("filesystem.path.read")
            } else if tracee_string_starts_with(host_pid, registers.rsi as usize, b"/proc") {
                Some("proc.process.read")
            } else if cgroup_virtual
                || tracee_string_starts_with(host_pid, registers.rsi as usize, b"/sys/fs/cgroup")
            {
                Some("cgroup.virtual.manage")
            } else if tracee_string_starts_with(host_pid, registers.rsi as usize, b"/sys") {
                Some("sys.device.read")
            } else if registers.rdx & 3 != 0
                || registers.rdx & (O_CREATE_HOST | O_TRUNC_HOST) as u64 != 0
            {
                Some("filesystem.path.write")
            } else {
                Some("filesystem.path.read")
            }
        } else if winsize_console || (matches!(syscall, 0 | 17 | 19 | 295 | 327) && on_console) {
            Some("device.console.read")
        } else if matches!(syscall, 1 | 18 | 20 | 296 | 328) && on_console {
            Some("device.console.write")
        } else if mode == 3 && matches!(syscall, 42 | 49) {
            match (
                native_socket_protocol(descriptor_table, &socket_objects, registers.rdi),
                syscall,
            ) {
                (1, 42) => Some("network.inet.tcp.connect"),
                (1, 49) => Some("network.inet.tcp.bind"),
                (2, 42) => Some("network.inet.udp.connect"),
                (2, 49) => Some("network.inet.udp.bind"),
                _ => None,
            }
        } else {
            ginux_contract::syscall_semantic_operation(syscall, registers.rsi)
        };
        // link(2) is linkat(AT_FDCWD, old, AT_FDCWD, new, 0). Catalog 2,
        // which the recipe-derived contract pins, has no separate link
        // operation (link is only a configured-catalog addition there), so
        // the legacy spelling takes linkat's rule and audit identity. The
        // call still runs and is judged as link(2): both pathname operands
        // were snapshotted and checked above, and the kernel creates the
        // alias against the instance's own root and cwd.
        let contract_syscall = if syscall == 86 && contract.syscall_rule(86).is_none() {
            ginux_core::SYS_LINKAT
        } else if syscall == 268 && contract.syscall_rule(268).is_none() {
            // fchmodat is chmod's directory-fd spelling; catalog 2 has no
            // separate operation for it.
            90
        } else if mode == 3 && syscall == SYS_PIPE && contract.syscall_rule(SYS_PIPE).is_none() {
            // `pipe` is `pipe2`'s legacy spelling with no flags; catalog 2
            // (owned by upstream Gate 11) has only `pipe2`, and a shell that
            // issues the plain call would otherwise be denied before the
            // handler. A catalog that carries its own `pipe` (the configured
            // 1002 namespace) keeps that rule instead.
            SYS_PIPE2
        } else {
            syscall
        };
        let contract_rule = contract.runtime_rule(contract_syscall, semantic_operation);
        task.entry_call = contract_rule.map(|rule| NativeRestartBlock {
            syscall,
            rule: *rule,
            rip: 0,
        });
        let contract_action = contract_rule
            .map(|rule| rule.action)
            .unwrap_or(ContractAction::Deny(38));
        let table_generation = descriptor_tables[task.descriptor_table].generation;
        let descriptor_capability = Capability::new(
            CapabilityKind::DescriptorTable,
            instance_token,
            instance_start_ns.max(1),
            table_generation,
            ObjectId {
                device: instance_token,
                inode: table_generation,
            },
            Rights::LOOKUP
                .union(Rights::READ)
                .union(Rights::WRITE)
                .union(Rights::CREATE)
                .union(Rights::METADATA),
        );
        let call = CallContext::x86_64(
            syscall,
            [
                registers.rdi,
                registers.rsi,
                registers.rdx,
                registers.r10,
                registers.r8,
                registers.r9,
            ],
            TaskContext {
                host: host_pid as u64,
                virtual_id: task.virtual_id.pid as u64,
                generation: task.virtual_id.generation() as u64,
            },
            InstanceContext {
                identity: instance_token,
                lifetime: instance_start_ns.max(1),
                root_generation: 1,
            },
            AuthorityContext {
                root: root_capability,
                cwd: cwd_capability,
                descriptor_table: descriptor_capability,
                cwd_generation: 1,
                descriptor_generation: table_generation,
            },
            ContractAuthorization::from(contract_action),
        );
        // Preserve the contract's exact unsupported errno. Descriptor
        // authority is an additional guard only for admitted operations; a
        // contract denial must not be rewritten to EPERM merely because the
        // route correctly refuses a denied authorization.
        let descriptor_authority_denied = !matches!(contract_action, ContractAction::Deny(_))
            && ginux_fs_policy::operation(syscall)
                .is_some_and(|operation| operation.owner == ginux_fs_policy::Owner::DescriptorCore)
            && ginux_fs_policy::descriptor_kernel_route(&call).is_err();
        let explicit_filesystem_denial = ginux_fs_policy::operation(syscall)
            .filter(|operation| operation.owner == ginux_fs_policy::Owner::ExplicitDeny)
            .map(|operation| operation.unsupported_errno);
        let implementation_decision = if local_policy_denied
            || descriptor_authority_denied
            || matches!(contract_action, ContractAction::Deny(_))
        {
            NativeDecision::Contract(ginux_core::Decision {
                syscall,
                action: Action::Deny(EPERM as i32),
            })
        } else if let Some(errno) = explicit_filesystem_denial {
            NativeDecision::Contract(ginux_core::Decision {
                syscall,
                action: Action::Deny(errno),
            })
        } else if mode == 3 {
            if fs_hooks::claims(syscall) {
                match fs_hooks::claim(&call, !local_policy_denied) {
                    fs_hooks::Claim::Denied(result) => NativeDecision::Hooked {
                        lane: Lane::Filesystem,
                        result,
                    },
                    fs_hooks::Claim::Continue => {
                        NativeDecision::Contract(decide_systemd(syscall, shared_network))
                    }
                    fs_hooks::Claim::Unclaimed => {
                        NativeDecision::Contract(decide_systemd(syscall, shared_network))
                    }
                }
            } else if let Some(result) =
                process_hooks::claim(syscall, registers.rdi, registers.rsi, registers.rdx)
            {
                NativeDecision::Contract(ginux_core::Decision {
                    syscall,
                    action: Action::Deny((-result) as i32),
                })
            } else {
                NativeDecision::Contract(decide_systemd(syscall, shared_network))
            }
        } else {
            decide_native(&call)
        };
        if !local_policy_denied
            && !descriptor_authority_denied
            && !matches!(contract_action, ContractAction::Deny(_))
        {
            if let NativeDecision::Hooked { lane, result } = implementation_decision {
                let lane_name: &[u8] = match lane {
                    Lane::Process => b"process",
                    Lane::Filesystem => b"filesystem",
                    Lane::Device => b"device",
                    Lane::Channel => b"channel",
                    Lane::Contract => b"contract",
                };
                write_all(b"emulate surface=lane-");
                write_all(lane_name);
                write_all(b" result=");
                write_i64(result);
                write_all(b"\n");
                registers.orig_rax = u64::MAX;
                task.awaiting_exit = true;
                task.override_exit = true;
                task.override_result = result;
                tasks[task_index] = Some(task);
                if ptrace(PTRACE_SETREGS, host_pid, 0, &registers as *const _ as usize) < 0
                    || ptrace(PTRACE_SYSCALL, host_pid, 0, 0) < 0
                {
                    native_killed_or_fail(instance, pid, host_pid, b"native lane emulation failed");
                }
                continue;
            }
        }
        // clone3 is judged where its arguments are copied.
        let creates_task = mode == 3 && !bootstrap_phase && matches!(syscall, 56..=58);
        let clone_flags = if syscall == process_hooks::SYS_CLONE {
            registers.rdi
        } else {
            0
        };
        let task_limit_reached = creates_task
            && native_task_limit_reached(
                instance.config(),
                &processes,
                &tasks,
                task_index,
                clone_flags,
            );
        let decision = if local_policy_denied || descriptor_authority_denied {
            ginux_core::Decision {
                syscall,
                action: Action::Deny(EPERM as i32),
            }
        } else if task_limit_reached && !matches!(contract_action, ContractAction::Deny(_)) {
            ginux_core::Decision {
                syscall,
                action: Action::Deny(EAGAIN as i32),
            }
        } else {
            match contract_action {
                ContractAction::Deny(errno) => ginux_core::Decision {
                    syscall,
                    action: Action::Deny(errno),
                },
                ContractAction::Emulate | ContractAction::Mediate => {
                    match implementation_decision {
                        NativeDecision::Contract(decision) => decision,
                        NativeDecision::Park { .. }
                        | NativeDecision::ParkPoll
                        | NativeDecision::SignalWait { .. } => {
                            native_fail(instance, pid, b"unexpected configured channel wait")
                        }
                        NativeDecision::Hooked { .. } => {
                            native_fail(instance, pid, b"native lane authorization state invalid")
                        }
                    }
                }
            }
        };
        if creates_task && !matches!(decision.action, Action::Deny(_)) {
            task.creating_task = Some(NewTask::from_clone_flags(clone_flags));
        }
        write_all(b"GINUX_NATIVE_AUDIT: sequence=");
        write_u64(sequence);
        write_all(b" instance=");
        write_all(audit_instance_id.as_bytes());
        write_all(b" virtual-pid=");
        write_u64(task.virtual_id.pid as u64);
        write_all(b" contract=");
        write_all(contract.digest());
        write_all(b" operation=");
        if let Some(rule) = contract_rule {
            write_all(rule.operation.id.as_bytes());
            write_all(b" policy-source=");
            write_all(rule.source.as_bytes());
            write_all(b" policy-rule=");
            write_u64(rule.source_rule as u64);
        } else {
            write_all(b"unknown");
            write_all(b" policy-source=default-deny");
        }
        write_all(b" phase=entry syscall=");
        write_u64(syscall);
        if mode == 3 && syscall == 59 {
            write_all(b" path=");
            write_tracee_string(host_pid, registers.rdi as usize);
        } else if mode == 3 && matches!(syscall, 257 | ginux_core::SYS_READLINKAT) {
            write_all(b" path=");
            write_tracee_string(host_pid, registers.rsi as usize);
        } else if mode == 3 && syscall == 16 {
            write_all(b" fd=");
            write_u64(registers.rdi);
            write_all(b" request=");
            write_u64(registers.rsi);
        } else if mode == 3 && syscall == 165 {
            write_all(b" source=");
            write_tracee_string(host_pid, registers.rdi as usize);
            write_all(b" target=");
            write_tracee_string(host_pid, registers.rsi as usize);
            write_all(b" type=");
            write_tracee_string(host_pid, registers.rdx as usize);
            write_all(b" flags=");
            write_u64(registers.r10);
        } else if mode == 3 && matches!(syscall, 33 | 292) {
            write_all(b" source-fd=");
            write_u64(registers.rdi);
            write_all(b" target-fd=");
            write_u64(registers.rsi);
            if syscall == 292 {
                write_all(b" flags=");
                write_u64(registers.rdx);
            }
        } else if mode == 3 && syscall == 247 {
            write_all(b" idtype=");
            write_u64(registers.rdi);
            write_all(b" id=");
            write_u64(registers.rsi);
            write_all(b" options=");
            write_u64(registers.r10);
        } else if mode == 3 && syscall == process_hooks::SYS_CLONE {
            write_all(b" flags=");
            write_u64(registers.rdi);
        } else if mode == 3 && syscall == 72 {
            write_all(b" fd=");
            write_u64(registers.rdi);
            write_all(b" command=");
            write_u64(registers.rsi);
            write_all(b" argument=");
            write_u64(registers.rdx);
        } else if mode == 3 && syscall == ginux_core::SYS_CLOSE_RANGE {
            write_all(b" first=");
            write_u64(registers.rdi);
            write_all(b" last=");
            write_u64(registers.rsi);
            write_all(b" flags=");
            write_u64(registers.rdx);
        } else if mode == 3 && syscall == ginux_core::SYS_PIDFD_SEND_SIGNAL {
            write_all(b" fd=");
            write_u64(registers.rdi);
            write_all(b" signal=");
            write_u64(registers.rsi);
            write_all(b" info=");
            write_u64(registers.rdx);
            write_all(b" flags=");
            write_u64(registers.r10);
        } else if mode == 3 && syscall == 86 {
            // link(2) is linkat(AT_FDCWD, old, AT_FDCWD, new, 0) for policy:
            // both paths are judged on each end and both are snapshotted.
            write_all(b" old-path=");
            write_tracee_string(host_pid, registers.rdi as usize);
            write_all(b" new-path=");
            write_tracee_string(host_pid, registers.rsi as usize);
        } else if mode == 3 && syscall == ginux_core::SYS_LINKAT {
            write_all(b" old-dirfd=");
            write_i64(registers.rdi as i32 as i64);
            write_all(b" old-path=");
            write_tracee_string(host_pid, registers.rsi as usize);
            write_all(b" new-dirfd=");
            write_i64(registers.rdx as i32 as i64);
            write_all(b" new-path=");
            write_tracee_string(host_pid, registers.r10 as usize);
            write_all(b" flags=");
            write_u64(registers.r8);
        } else if mode == 3 && syscall == 61 {
            write_all(b" selector=");
            write_i64(registers.rdi as i64);
            write_all(b" options=");
            write_u64(registers.r10);
        } else if mode == 3 && syscall == 98 {
            write_all(b" who=");
            write_i64(registers.rdi as i64);
            write_all(b" usage=");
            write_u64(registers.rsi);
        } else if mode == 3 && syscall == 62 {
            write_all(b" target=");
            write_i64(registers.rdi as i64);
            write_all(b" signal=");
            write_u64(registers.rsi);
        } else if mode == 3 && syscall == 157 {
            write_all(b" option=");
            write_u64(registers.rdi);
            write_all(b" argument2=");
            write_u64(registers.rsi);
            write_all(b" argument3=");
            write_u64(registers.rdx);
        } else if mode == 3 && syscall == 126 {
            write_all(b" header=");
            write_u64(registers.rdi);
            write_all(b" data=");
            write_u64(registers.rsi);
        } else if mode == 3 && matches!(syscall, 128 | 133 | 135 | 259 | 317 | 442) {
            write_all(b" argument1=");
            write_u64(registers.rdi);
            write_all(b" argument2=");
            write_u64(registers.rsi);
            write_all(b" argument3=");
            write_u64(registers.rdx);
            write_all(b" argument4=");
            write_u64(registers.r10);
        } else if mode == 3 && matches!(syscall, 253..=255) {
            write_all(b" fd=");
            write_u64(registers.rdi);
            write_all(b" path-or-flags=");
            write_u64(registers.rsi);
            write_all(b" mask=");
            write_u64(registers.rdx);
        }
        let cgroup_procs_path = mode == 3
            && syscall == 257
            && tracee_cgroup_procs_path(host_pid, registers.rsi as usize);
        let proc_link_source_fd = if mode == 3 && syscall == ginux_core::SYS_LINKAT {
            tracee_proc_self_fd_number(host_pid, registers.rsi as usize)
        } else {
            None
        };
        let mut inotify_host_path = [0u8; NATIVE_PATH_MAX];
        let inotify_host_path_len = if mode == 3
            && syscall == 254
            && tracee_decimal_fd_path(host_pid, registers.rsi as usize)
        {
            translate_proc_self_fd_target(host_pid, registers.rsi as usize, &mut inotify_host_path)
        } else {
            None
        };
        let virtual_inotify_watch = if mode == 3 && syscall == 254 {
            tracee_proc_self_fd_number(host_pid, registers.rsi as usize).is_some_and(|fd| {
                native_virtual_kernel_fd(&virtual_kernel_fds, virtual_owner, fd as i64).is_some()
            })
        } else {
            false
        };
        // The kernel also looks at the robust locks when a task execs; it
        // makes no stop in between, so the owner is renamed at the entry, and
        // back if the call fails. Only the head of the list is, so that an
        // execve costs a bounded time: locks further down stay locked. A
        // thread that is not the leader takes the leader's tid first, and
        // Linux leaves all its locks locked. At the exit of a single thread
        // the head comes before its exit stop, which a kill of the whole
        // process at that moment would cut short.
        let robust_owner_leaves = match syscall {
            SYS_EXIT => true,
            59 => {
                matches!(decision.action, Action::Mediate)
                    && processes
                        .view(task.virtual_id)
                        .is_ok_and(|view| view.tgid == view.id.pid)
            }
            _ => false,
        };
        if robust_owner_leaves && task.robust_list != 0 {
            let mut walk = robust_list::follow(host_pid, task.robust_list);
            let renamed = robust_list::replace_owner(
                host_pid,
                &mut walk,
                task.virtual_id.pid,
                host_pid as u32,
            );
            if syscall == SYS_EXIT {
                task.robust_list = 0;
                task.robust_walk = walk;
                tasks[task_index] = Some(task);
            } else {
                robust_execs[task_index] = renamed;
            }
        }
        let xattr = ginux_core::xattr_call(syscall);
        write_all(b" action=");
        match decision.action {
            Action::Mediate if syscall == 99 => {
                let result = write_tracee_bytes_result(
                    host_pid,
                    registers.rdi as usize,
                    &virtual_sysinfo(instance.config().memory_mib),
                )
                .map_or_else(|error| error, |_| 0);
                write_all(b"emulate surface=virtual-system result=");
                write_i64(result);
                write_all(b"\n");
                registers.orig_rax = u64::MAX;
                task.awaiting_exit = true;
                task.override_exit = true;
                task.override_result = result;
                if ptrace(PTRACE_SETREGS, host_pid, 0, &registers as *const _ as usize) < 0
                    || ptrace(PTRACE_SYSCALL, host_pid, 0, 0) < 0
                {
                    native_killed_or_fail(
                        instance,
                        pid,
                        host_pid,
                        b"native sysinfo emulation failed",
                    );
                    tasks[task_index] = Some(task);
                    continue;
                }
            }
            Action::Mediate if unsupported_socket_family => {
                write_all(b"deny surface=virtual-network result=-");
                write_u64(EAFNOSUPPORT as u64);
                write_all(b" reason=unsupported-address-family\n");
                registers.orig_rax = u64::MAX;
                task.awaiting_exit = true;
                task.override_exit = true;
                task.override_result = -EAFNOSUPPORT;
                if ptrace(PTRACE_SETREGS, host_pid, 0, &registers as *const _ as usize) < 0
                    || ptrace(PTRACE_SYSCALL, host_pid, 0, 0) < 0
                {
                    native_killed_or_fail(
                        instance,
                        pid,
                        host_pid,
                        b"native socket family denial failed",
                    );
                    tasks[task_index] = Some(task);
                    continue;
                }
            }
            Action::Mediate if socket_table_full => {
                write_all(b"deny surface=virtual-network result=-");
                write_u64(EMFILE as u64);
                write_all(b" reason=descriptor-limit\n");
                registers.orig_rax = u64::MAX;
                task.awaiting_exit = true;
                task.override_exit = true;
                task.override_result = -EMFILE;
                if ptrace(PTRACE_SETREGS, host_pid, 0, &registers as *const _ as usize) < 0
                    || ptrace(PTRACE_SYSCALL, host_pid, 0, 0) < 0
                {
                    native_killed_or_fail(
                        instance,
                        pid,
                        host_pid,
                        b"native socket limit denial failed",
                    );
                    tasks[task_index] = Some(task);
                    continue;
                }
            }
            Action::Mediate if socket_duplicate_table_full => {
                write_all(b"deny surface=managed-descriptor-dup result=-");
                write_u64(EMFILE as u64);
                write_all(b" reason=descriptor-limit\n");
                registers.orig_rax = u64::MAX;
                task.awaiting_exit = true;
                task.override_exit = true;
                task.override_result = -EMFILE;
                if ptrace(PTRACE_SETREGS, host_pid, 0, &registers as *const _ as usize) < 0
                    || ptrace(PTRACE_SYSCALL, host_pid, 0, 0) < 0
                {
                    native_killed_or_fail(
                        instance,
                        pid,
                        host_pid,
                        b"native socket alias limit denial failed",
                    );
                    tasks[task_index] = Some(task);
                    continue;
                }
            }
            Action::Mediate if reopen.as_ref().and_then(NativeReopen::by_path).is_some() => {
                // A read-only reopen of a linked file opens its path,
                // installed in the call's read-only replay mapping. It is
                // absolute, so openat's dirfd is ignored.
                let path = reopen
                    .as_ref()
                    .and_then(NativeReopen::by_path)
                    .unwrap_or(b"/\0");
                if task
                    .path_call
                    .install_translated_c_string(
                        host_pid,
                        if syscall == 2 { 0 } else { 1 },
                        path,
                        &mut registers,
                    )
                    .is_err()
                {
                    native_refuse_replay(&mut task, &mut registers);
                }
                write_all(b"mediate surface=virtual-proc-fd result=pending\n");
                task.awaiting_exit = true;
                if ptrace(PTRACE_SETREGS, host_pid, 0, &registers as *const _ as usize) < 0
                    || ptrace(PTRACE_SYSCALL, host_pid, 0, 0) < 0
                {
                    native_killed_or_fail(
                        instance,
                        pid,
                        host_pid,
                        b"native proc fd open resume failed",
                    );
                    tasks[task_index] = Some(task);
                    continue;
                }
            }
            Action::Mediate if reopen.is_some() => {
                let reopen = reopen.as_ref().unwrap_or_else(|| unreachable!());
                let fd = reopen.fd;
                match native_reopen_copy(
                    host_pid,
                    reopen,
                    native_fd_contains(&descriptor_tables[task.descriptor_table].console_fds, fd),
                )
                .map(|truncate| (fd, truncate))
                {
                    Err(result) => {
                        write_all(b"emulate surface=virtual-proc-fd result=");
                        write_i64(result);
                        write_all(b"\n");
                        registers.orig_rax = u64::MAX;
                        task.awaiting_exit = true;
                        task.override_exit = true;
                        task.override_result = result;
                        if ptrace(PTRACE_SETREGS, host_pid, 0, &registers as *const _ as usize) < 0
                            || ptrace(PTRACE_SYSCALL, host_pid, 0, 0) < 0
                        {
                            native_fail(instance, pid, b"native proc fd reopen denial failed");
                        }
                    }
                    Ok((fd, truncate)) => {
                        let flags = reopen.flags;
                        // The open becomes a copy of descriptor N, as for the
                        // instance devices: F_DUPFD from 0 takes the lowest free
                        // number, as open does, and carries close-on-exec. A
                        // copy of a console descriptor is a console descriptor.
                        task.pending_console_open = native_fd_contains(
                            &descriptor_tables[task.descriptor_table].console_fds,
                            fd,
                        );
                        task.pending_console_cloexec = flags & O_CLOEXEC != 0;
                        task.pending_reopen_truncate = truncate;
                        line(b"mediate surface=virtual-proc-fd copy=descriptor result=pending");
                        // The caller's own arguments, not the path snapshot
                        // replay's (native_path), are restored at exit.
                        task.pending_device_arguments =
                            Some(task.path_call.caller_arguments(&registers));
                        registers.orig_rax = SYS_FCNTL;
                        registers.rdi = fd as u64;
                        registers.rsi = if flags & O_CLOEXEC != 0 {
                            F_DUPFD_CLOEXEC
                        } else {
                            F_DUPFD
                        };
                        registers.rdx = 0;
                        task.awaiting_exit = true;
                        if ptrace(PTRACE_SETREGS, host_pid, 0, &registers as *const _ as usize) < 0
                            || ptrace(PTRACE_SYSCALL, host_pid, 0, 0) < 0
                        {
                            native_fail(instance, pid, b"native proc fd reopen failed");
                        }
                    }
                }
            }
            Action::Mediate
                if mode == 3
                    && matches!(syscall, 2 | 257)
                    && virtual_path_len.is_some_and(|length| {
                        native_proc_self_exe_path(
                            &virtual_path[..length],
                            task.virtual_id,
                            &processes,
                        )
                    })
                    && native_proc_self_exe_read_only(if syscall == 2 {
                        registers.rsi
                    } else {
                        registers.rdx
                    }) =>
            {
                // The tracee's root has no procfs, and the virtual tree can
                // only describe the caller's own executable link, not hand
                // out the image file behind it. Bun's `--compile` opens,
                // preads, seeks and mmaps its own executable, so the
                // descriptor must name the real image. The caller's own image
                // path is the same link the readlink arm answers; opening it
                // in the tracee's own root yields an ordinary regular-file
                // descriptor. Only the caller's own link reaches this arm:
                // native_proc_self_exe_path matches the canonical self,
                // thread-self and own-pid spellings and every other
                // `/proc/<pid>/exe` stays unexposed.
                let mut target = [0u8; NATIVE_PATH_MAX];
                match native_proc_self_exe_target(host_pid, &mut target) {
                    Err(result) => {
                        write_all(b"emulate surface=virtual-proc-self-exe result=");
                        write_i64(result);
                        write_all(b"\n");
                        registers.orig_rax = u64::MAX;
                        task.awaiting_exit = true;
                        task.override_exit = true;
                        task.override_result = result;
                        if ptrace(PTRACE_SETREGS, host_pid, 0, &registers as *const _ as usize) < 0
                            || ptrace(PTRACE_SYSCALL, host_pid, 0, 0) < 0
                        {
                            native_fail(instance, pid, b"native proc self exe denial failed");
                        }
                    }
                    Ok(target_len) => {
                        if task
                            .path_call
                            .install_translated_c_string(
                                host_pid,
                                if syscall == 2 { 0 } else { 1 },
                                &target[..target_len],
                                &mut registers,
                            )
                            .is_err()
                        {
                            native_refuse_replay(&mut task, &mut registers);
                        }
                        line(b"mediate surface=virtual-proc-self-exe result=pending");
                        task.awaiting_exit = true;
                        if ptrace(PTRACE_SETREGS, host_pid, 0, &registers as *const _ as usize) < 0
                            || ptrace(PTRACE_SYSCALL, host_pid, 0, 0) < 0
                        {
                            native_fail(instance, pid, b"native proc self exe open resume failed");
                        }
                    }
                }
            }
            Action::Mediate
                if mode == 3 && matches!(syscall, 2 | 257) && virtual_path_len.is_some() =>
            {
                let path = &virtual_path[..virtual_path_len.unwrap_or(0)];
                let flags = if syscall == 2 {
                    registers.rsi
                } else {
                    registers.rdx
                };
                let directory = native_virtual_kernel_directory(
                    path,
                    task.virtual_id,
                    &processes,
                    &tasks,
                    &virtual_kernel_state,
                );
                let exists = native_virtual_kernel_exists(
                    path,
                    task.virtual_id,
                    &processes,
                    &tasks,
                    &virtual_kernel_state,
                    &virtual_kernel_fds,
                );
                // The virtual tree exposes read-only views. A writable open is
                // served only for the control files that accept writes: never
                // for an ordinary entry such as `cpu.max`, which has no write
                // path and no hierarchy mutation to perform. Answering ENOSYS,
                // the refined `cgroup.virtual.manage` default-deny errno, also
                // covers a path whose classifier did not select that rule.
                let write_intent =
                    flags & 3 != 0 || flags & (O_CREATE_HOST | O_TRUNC_HOST) as u64 != 0;
                let result = if !exists {
                    -2
                } else if write_intent && directory {
                    -21
                } else if write_intent && !native_virtual_kernel_writable(path) {
                    -ENOSYS
                } else if flags & O_DIRECTORY_HOST as u64 != 0 && !directory {
                    -20
                } else {
                    native_virtual_kernel_allocate(
                        &mut virtual_kernel_fds,
                        virtual_owner,
                        path,
                        flags,
                        flags & O_CLOEXEC != 0,
                    )
                    .unwrap_or(-EMFILE)
                };
                if result >= 0
                    && (path == b"/proc/self/mountinfo"
                        || path
                            .strip_prefix(b"/proc/")
                            .and_then(|rest| rest.strip_suffix(b"/mountinfo"))
                            .and_then(native_parse_u64)
                            .is_some_and(|pid| {
                                native_names_caller(&processes, task.virtual_id, pid)
                            }))
                {
                    task.mountinfo_fd = result;
                }
                task.virtual_descriptor_made = result >= 0;
                write_all(b"emulate surface=virtual-kernel-open result=");
                write_i64(result);
                write_all(b"\n");
                task.awaiting_exit = true;
                task.override_exit = true;
                task.override_result = result;
                if !native_virtual_kernel_override(host_pid, &mut registers, result) {
                    native_fail(instance, pid, b"native virtual open emulation failed");
                }
            }
            Action::Mediate
                if mode == 3 && matches!(syscall, 21 | 269 | 439) && virtual_path_len.is_some() =>
            {
                let path = &virtual_path[..virtual_path_len.unwrap_or(0)];
                let result = if native_virtual_kernel_exists(
                    path,
                    task.virtual_id,
                    &processes,
                    &tasks,
                    &virtual_kernel_state,
                    &virtual_kernel_fds,
                ) {
                    0
                } else {
                    -2
                };
                write_all(b"emulate surface=virtual-kernel-access result=");
                write_i64(result);
                write_all(b"\n");
                task.awaiting_exit = true;
                task.override_exit = true;
                task.override_result = result;
                if !native_virtual_kernel_override(host_pid, &mut registers, result) {
                    native_fail(instance, pid, b"native virtual access emulation failed");
                }
            }
            // The confined filesystem has no extended attributes, and no
            // xattr call runs on the host as itself: host attributes, security
            // labels included, are never read, listed, set or removed. A path
            // form runs as the existence check of the same snapshotted path
            // and a descriptor form as F_GETFL of its descriptor; the exit
            // stop turns success into the call's answer and restores the
            // caller's registers.
            Action::Mediate if mode == 3 && xattr.is_some() => {
                let xattr = xattr.unwrap_or_else(|| unreachable!());
                let answer = if xattr.follow.is_none() {
                    // A virtual kernel descriptor has no host descriptor.
                    native_virtual_kernel_fd(
                        &virtual_kernel_fds,
                        virtual_owner,
                        registers.rdi as u32 as i64,
                    )
                    .map(|entry| native_fd_xattr_result(host_pid, xattr, entry.flags, &registers))
                } else if let Err(error) = tracee_io::xattr_arguments(host_pid, xattr, &registers) {
                    Some(error)
                } else if let Some(length) = virtual_path_len {
                    Some(
                        if native_virtual_kernel_exists(
                            &virtual_path[..length],
                            task.virtual_id,
                            &processes,
                            &tasks,
                            &virtual_kernel_state,
                            &virtual_kernel_fds,
                        ) {
                            xattr.result
                        } else {
                            -2
                        },
                    )
                } else {
                    // newfstatat answers for the virtual console itself.
                    tracee_string_equals(host_pid, registers.rdi as usize, b"/dev/console")
                        .then_some(xattr.result)
                };
                task.awaiting_exit = true;
                if let Some(result) = answer {
                    write_all(b"emulate surface=absent-xattr result=");
                    write_i64(result);
                    write_all(b"\n");
                    task.override_exit = true;
                    task.override_result = result;
                    if !native_virtual_kernel_override(host_pid, &mut registers, result) {
                        native_fail(instance, pid, b"native xattr emulation failed");
                    }
                } else {
                    line(b"mediate surface=absent-xattr result=pending");
                    if let Some(follow) = xattr.follow {
                        tracee_io::xattr_resolution(&mut registers, follow);
                    } else {
                        task.pending_device_arguments =
                            Some([registers.rdi, registers.rsi, registers.rdx]);
                        registers.orig_rax = SYS_FCNTL;
                        registers.rsi = F_GETFL;
                    }
                    if ptrace(PTRACE_SETREGS, host_pid, 0, &registers as *const _ as usize) < 0
                        || ptrace(PTRACE_SYSCALL, host_pid, 0, 0) < 0
                    {
                        native_fail(instance, pid, b"native xattr resolution failed");
                    }
                }
            }
            Action::Mediate
                if mode == 3
                    && matches!(syscall, 83 | 84 | 258 | 263)
                    && virtual_path_len.is_some() =>
            {
                let path = &virtual_path[..virtual_path_len.unwrap_or(0)];
                let creating = matches!(syscall, 83 | 258);
                let result = if creating {
                    virtual_kernel_state.create_cgroup_directory(path)
                } else {
                    virtual_kernel_state.remove_cgroup_directory(path)
                };
                write_all(b"emulate surface=virtual-kernel-tree result=");
                write_i64(result);
                write_all(b"\n");
                task.awaiting_exit = true;
                task.override_exit = true;
                task.override_result = result;
                if !native_virtual_kernel_override(host_pid, &mut registers, result) {
                    native_fail(instance, pid, b"native virtual tree emulation failed");
                }
            }
            Action::Mediate
                if mode == 3
                    && matches!(syscall, 17..=20)
                    && native_virtual_kernel_fd(
                        &virtual_kernel_fds,
                        virtual_owner,
                        registers.rdi as i64,
                    )
                    .is_some_and(|entry| entry.placeholder) =>
            {
                // pread64, pwrite64, readv and writev are not served on a
                // virtual file. The host would read the null device as an
                // empty file and drop what is written; refuse them as for the
                // numbers from VIRTUAL_KERNEL_FD_BASE on.
                line(b"emulate surface=virtual-kernel-transfer result=-1");
                task.awaiting_exit = true;
                task.override_exit = true;
                task.override_result = -EPERM;
                if !native_virtual_kernel_override(host_pid, &mut registers, -EPERM) {
                    native_fail(instance, pid, b"native virtual transfer denial failed");
                }
            }
            Action::Mediate
                if mode == 3
                    && syscall == SYS_READ
                    && native_virtual_kernel_fd(
                        &virtual_kernel_fds,
                        virtual_owner,
                        registers.rdi as i64,
                    )
                    .is_some() =>
            {
                let descriptor = *native_virtual_kernel_fd(
                    &virtual_kernel_fds,
                    virtual_owner,
                    registers.rdi as i64,
                )
                .unwrap();
                let path = &descriptor.path[..descriptor.path_len];
                let mut content = [0u8; 256 * 1024];
                let generated = if native_virtual_kernel_directory(
                    path,
                    task.virtual_id,
                    &processes,
                    &tasks,
                    &virtual_kernel_state,
                ) {
                    None
                } else {
                    native_virtual_kernel_read(
                        path,
                        task.virtual_id,
                        &processes,
                        &tasks,
                        [
                            instance_start_ns,
                            instance_start_realtime_seconds,
                            instance.config().vcpus,
                            instance.config().memory_mib,
                        ],
                        NativeVirtualIdentity {
                            instance_id: instance.config().id.as_bytes(),
                            hostname: instance.config().hostname.as_bytes(),
                            contract_profile: contract_label(instance.config()),
                        },
                        &mut content,
                    )
                };
                let result = if native_virtual_kernel_directory(
                    path,
                    task.virtual_id,
                    &processes,
                    &tasks,
                    &virtual_kernel_state,
                ) {
                    -21
                } else if let Some(length) = generated {
                    let start = core::cmp::min(descriptor.offset as usize, length);
                    let count = core::cmp::min(registers.rdx as usize, length - start);
                    if write_tracee_bytes(
                        host_pid,
                        registers.rsi as usize,
                        &content[start..start + count],
                    ) {
                        if let Some(entry) = native_virtual_kernel_fd_mut(
                            &mut virtual_kernel_fds,
                            virtual_owner,
                            registers.rdi as i64,
                        ) {
                            entry.offset = entry.offset.saturating_add(count as u64);
                        }
                        count as i64
                    } else {
                        -EFAULT
                    }
                } else {
                    -ENOSYS
                };
                write_all(b"emulate surface=virtual-kernel-read result=");
                write_i64(result);
                write_all(b"\n");
                task.awaiting_exit = true;
                task.override_exit = true;
                task.override_result = result;
                if !native_virtual_kernel_override(host_pid, &mut registers, result) {
                    native_fail(instance, pid, b"native virtual read emulation failed");
                }
            }
            Action::Mediate
                if mode == 3
                    && syscall == SYS_WRITE
                    && native_virtual_kernel_fd(
                        &virtual_kernel_fds,
                        virtual_owner,
                        registers.rdi as i64,
                    )
                    .is_some() =>
            {
                let descriptor = *native_virtual_kernel_fd(
                    &virtual_kernel_fds,
                    virtual_owner,
                    registers.rdi as i64,
                )
                .unwrap();
                let path = &descriptor.path[..descriptor.path_len];
                // A read-only view never accepts a write, and a descriptor
                // opened read-only never reaches a writable control file.
                let result = if !native_virtual_kernel_writable(path) {
                    -EPERM
                } else if descriptor.flags & 3 == 0 {
                    -EBADF
                } else {
                    registers.rdx as i64
                };
                write_all(b"emulate surface=virtual-kernel-write result=");
                write_i64(result);
                write_all(b"\n");
                task.awaiting_exit = true;
                task.override_exit = true;
                task.override_result = result;
                if !native_virtual_kernel_override(host_pid, &mut registers, result) {
                    native_fail(instance, pid, b"native virtual write emulation failed");
                }
            }
            Action::Mediate
                if mode == 3
                    && syscall == SYS_GETDENTS64_HOST as u64
                    && native_virtual_kernel_fd(
                        &virtual_kernel_fds,
                        virtual_owner,
                        registers.rdi as i64,
                    )
                    .is_some() =>
            {
                let descriptor = *native_virtual_kernel_fd(
                    &virtual_kernel_fds,
                    virtual_owner,
                    registers.rdi as i64,
                )
                .unwrap();
                let path = &descriptor.path[..descriptor.path_len];
                let mut entries = [0u8; 32 * 1024];
                let limit = core::cmp::min(registers.rdx as usize, entries.len());
                let generated = native_virtual_kernel_getdents(
                    path,
                    task.virtual_id,
                    &processes,
                    &tasks,
                    &virtual_kernel_state,
                    &virtual_kernel_fds,
                    descriptor.offset,
                    &mut entries[..limit],
                );
                let result = if let Some((length, next)) = generated {
                    if write_tracee_bytes(host_pid, registers.rsi as usize, &entries[..length]) {
                        if let Some(entry) = native_virtual_kernel_fd_mut(
                            &mut virtual_kernel_fds,
                            virtual_owner,
                            registers.rdi as i64,
                        ) {
                            entry.offset = next;
                        }
                        length as i64
                    } else {
                        -EFAULT
                    }
                } else {
                    -20
                };
                write_all(b"emulate surface=virtual-kernel-directory result=");
                write_i64(result);
                write_all(b"\n");
                task.awaiting_exit = true;
                task.override_exit = true;
                task.override_result = result;
                if !native_virtual_kernel_override(host_pid, &mut registers, result) {
                    native_fail(instance, pid, b"native virtual directory emulation failed");
                }
            }
            Action::Mediate
                if mode == 3
                    && syscall == 16
                    && (registers.rsi as u32) & 0xc000_ffff == 0xc000_ff0b =>
            {
                // PIDFD_GET_INFO (Linux 6.13; the struct size in the request
                // grows with the kernel) reports host pid, tgid, ppid and
                // credentials. The 6.12 ABI personality has no such ioctl;
                // callers (systemd 258+) fall back to /proc/self/fdinfo,
                // which Ginux virtualizes.
                write_all(b"emulate surface=virtual-pidfd-info result=-25\n");
                registers.orig_rax = u64::MAX;
                task.awaiting_exit = true;
                task.override_exit = true;
                task.override_result = -25;
                if ptrace(PTRACE_SETREGS, host_pid, 0, &registers as *const _ as usize) < 0
                    || ptrace(PTRACE_SYSCALL, host_pid, 0, 0) < 0
                {
                    native_killed_or_fail(
                        instance,
                        pid,
                        host_pid,
                        b"native pidfd info denial failed",
                    );
                    tasks[task_index] = Some(task);
                    continue;
                }
            }
            Action::Mediate
                if mode == 3
                    && syscall == 16
                    && native_virtual_kernel_fd(
                        &virtual_kernel_fds,
                        virtual_owner,
                        registers.rdi as i64,
                    )
                    .is_some_and(|entry| {
                        !entry.placeholder || !matches!(registers.rsi as u32, FIONCLEX | FIOCLEX)
                    }) =>
            {
                // Every descriptor takes the two close-on-exec requests; a
                // placeholder takes them in the kernel.
                let result = if matches!(registers.rsi as u32, FIONCLEX | FIOCLEX) {
                    if let Some(entry) = native_virtual_kernel_fd_mut(
                        &mut virtual_kernel_fds,
                        virtual_owner,
                        registers.rdi as i64,
                    ) {
                        entry.close_on_exec = registers.rsi as u32 == FIOCLEX;
                    }
                    0
                } else {
                    -25
                };
                write_all(b"emulate surface=virtual-kernel-ioctl result=");
                write_i64(result);
                write_all(b"\n");
                task.awaiting_exit = true;
                task.override_exit = true;
                task.override_result = result;
                if !native_virtual_kernel_override(host_pid, &mut registers, result) {
                    native_fail(instance, pid, b"native virtual ioctl emulation failed");
                }
            }
            Action::Mediate
                if mode == 3
                    && syscall == 5
                    && native_virtual_kernel_fd(
                        &virtual_kernel_fds,
                        virtual_owner,
                        registers.rdi as i64,
                    )
                    .is_some() =>
            {
                let descriptor = *native_virtual_kernel_fd(
                    &virtual_kernel_fds,
                    virtual_owner,
                    registers.rdi as i64,
                )
                .unwrap();
                let path = &descriptor.path[..descriptor.path_len];
                let stat = native_virtual_kernel_stat(
                    path,
                    native_virtual_kernel_directory(
                        path,
                        task.virtual_id,
                        &processes,
                        &tasks,
                        &virtual_kernel_state,
                    ),
                    false,
                    0,
                );
                let result = if write_tracee_bytes(host_pid, registers.rsi as usize, &stat) {
                    0
                } else {
                    -EFAULT
                };
                write_all(b"emulate surface=virtual-kernel-stat result=");
                write_i64(result);
                write_all(b"\n");
                task.awaiting_exit = true;
                task.override_exit = true;
                task.override_result = result;
                if !native_virtual_kernel_override(host_pid, &mut registers, result) {
                    native_fail(instance, pid, b"native virtual fstat emulation failed");
                }
            }
            Action::Mediate if mode == 3 && syscall == 262 && virtual_path_len.is_some() => {
                let path = &virtual_path[..virtual_path_len.unwrap_or(0)];
                let exists = native_virtual_kernel_exists(
                    path,
                    task.virtual_id,
                    &processes,
                    &tasks,
                    &virtual_kernel_state,
                    &virtual_kernel_fds,
                );
                let symbolic_link = registers.r10 & 0x100 != 0
                    && native_virtual_kernel_symlink(path, task.virtual_id, &processes, &tasks);
                let stat = native_virtual_kernel_stat(
                    path,
                    !symbolic_link
                        && native_virtual_kernel_directory(
                            path,
                            task.virtual_id,
                            &processes,
                            &tasks,
                            &virtual_kernel_state,
                        ),
                    symbolic_link,
                    0,
                );
                let result = if !exists {
                    -2
                } else if write_tracee_bytes(host_pid, registers.rdx as usize, &stat) {
                    0
                } else {
                    -EFAULT
                };
                write_all(b"emulate surface=virtual-kernel-stat result=");
                write_i64(result);
                write_all(b"\n");
                task.awaiting_exit = true;
                task.override_exit = true;
                task.override_result = result;
                if !native_virtual_kernel_override(host_pid, &mut registers, result) {
                    native_fail(instance, pid, b"native virtual stat emulation failed");
                }
            }
            Action::Mediate if mode == 3 && syscall == 332 && virtual_path_len.is_some() => {
                let path = &virtual_path[..virtual_path_len.unwrap_or(0)];
                let exists = native_virtual_kernel_exists(
                    path,
                    task.virtual_id,
                    &processes,
                    &tasks,
                    &virtual_kernel_state,
                    &virtual_kernel_fds,
                );
                let mut statx = [0u8; 256];
                let symbolic_link = registers.rdx & 0x100 != 0
                    && native_virtual_kernel_symlink(path, task.virtual_id, &processes, &tasks);
                statx[0..4].copy_from_slice(&0x7fffu32.to_ne_bytes());
                statx[4..8].copy_from_slice(&4096u32.to_ne_bytes());
                statx[16..20].copy_from_slice(&1u32.to_ne_bytes());
                statx[28..30].copy_from_slice(
                    &(if symbolic_link {
                        0o120_777u16
                    } else if native_virtual_kernel_directory(
                        path,
                        task.virtual_id,
                        &processes,
                        &tasks,
                        &virtual_kernel_state,
                    ) {
                        0o040_555u16
                    } else {
                        0o100_444u16
                    })
                    .to_ne_bytes(),
                );
                statx[32..40].copy_from_slice(&1u64.to_ne_bytes());
                let result = if !exists {
                    -2
                } else if write_tracee_bytes(host_pid, registers.r8 as usize, &statx) {
                    0
                } else {
                    -EFAULT
                };
                write_all(b"emulate surface=virtual-kernel-statx result=");
                write_i64(result);
                write_all(b"\n");
                task.awaiting_exit = true;
                task.override_exit = true;
                task.override_result = result;
                if !native_virtual_kernel_override(host_pid, &mut registers, result) {
                    native_fail(instance, pid, b"native virtual statx emulation failed");
                }
            }
            Action::Mediate
                if mode == 3
                    && matches!(syscall, 89 | ginux_core::SYS_READLINKAT)
                    && virtual_path_len.is_some() =>
            {
                let path = &virtual_path[..virtual_path_len.unwrap_or(0)];
                let mut target = [0u8; NATIVE_PATH_MAX];
                let target_len = if let Some(fd) =
                    native_virtual_proc_fd_number(path, task.virtual_id, &processes)
                {
                    match native_virtual_kernel_fd(&virtual_kernel_fds, virtual_owner, fd as i64) {
                        Some(descriptor) => {
                            let count = core::cmp::min(descriptor.path_len, target.len());
                            target[..count].copy_from_slice(&descriptor.path[..count]);
                            Ok(count)
                        }
                        None => native_fd_link_answer(
                            host_pid,
                            fd,
                            native_fd_contains(
                                &descriptor_tables[task.descriptor_table].console_fds,
                                fd,
                            ),
                            &mut target,
                        ),
                    }
                } else if path.windows(4).any(|part| part == b"/fd/") {
                    // Another task's descriptor: not one this task can see.
                    Err(-2)
                } else {
                    native_virtual_kernel_link(
                        path,
                        task.virtual_id,
                        host_pid,
                        &processes,
                        &mut target,
                    )
                    .ok_or_else(|| {
                        native_no_link_error(path, task.virtual_id, host_pid, &processes)
                    })
                };
                let (address, capacity) = if syscall == 89 {
                    (registers.rsi as usize, registers.rdx as usize)
                } else {
                    (registers.rdx as usize, registers.r10 as usize)
                };
                let result = match target_len {
                    Ok(length) => {
                        let count = core::cmp::min(length, capacity);
                        if write_tracee_bytes(host_pid, address, &target[..count]) {
                            count as i64
                        } else {
                            -EFAULT
                        }
                    }
                    Err(error) => error,
                };
                write_all(b"emulate surface=virtual-kernel-link result=");
                write_i64(result);
                write_all(b"\n");
                task.awaiting_exit = true;
                task.override_exit = true;
                task.override_result = result;
                if !native_virtual_kernel_override(host_pid, &mut registers, result) {
                    native_fail(instance, pid, b"native virtual link emulation failed");
                }
            }
            Action::Mediate
                if mode == 3
                    && syscall == 8
                    && native_virtual_kernel_fd(
                        &virtual_kernel_fds,
                        virtual_owner,
                        registers.rdi as i64,
                    )
                    .is_some() =>
            {
                let entry = native_virtual_kernel_fd_mut(
                    &mut virtual_kernel_fds,
                    virtual_owner,
                    registers.rdi as i64,
                )
                .unwrap();
                let result = match registers.rdx {
                    0 => {
                        entry.offset = registers.rsi;
                        entry.offset as i64
                    }
                    1 => {
                        entry.offset = entry.offset.saturating_add(registers.rsi);
                        entry.offset as i64
                    }
                    _ => -22,
                };
                write_all(b"emulate surface=virtual-kernel-seek result=");
                write_i64(result);
                write_all(b"\n");
                task.awaiting_exit = true;
                task.override_exit = true;
                task.override_result = result;
                if !native_virtual_kernel_override(host_pid, &mut registers, result) {
                    native_fail(instance, pid, b"native virtual seek emulation failed");
                }
            }
            Action::Mediate
                if mode == 3
                    && native_protected_descriptor_result(syscall, &registers).is_some() =>
            {
                let result = native_protected_descriptor_result(syscall, &registers).unwrap_or(0);
                // Linux looks up a duplicate's source before its target, so
                // a closed source fails with EBADF. The source check runs as
                // F_GETFD, unless the source is a virtual kernel descriptor,
                // which has no host descriptor and is open.
                if matches!(syscall, SYS_DUP2 | SYS_DUP3)
                    && native_virtual_kernel_fd(
                        &virtual_kernel_fds,
                        virtual_owner,
                        registers.rdi as u32 as i64,
                    )
                    .is_none()
                {
                    write_all(
                        b"mediate surface=protected-descriptor check=source result=pending\n",
                    );
                    task.pending_device_arguments =
                        Some([registers.rdi, registers.rsi, registers.rdx]);
                    task.pending_protected_duplicate = true;
                    registers.orig_rax = SYS_FCNTL;
                    registers.rsi = F_GETFD;
                } else {
                    write_all(b"emulate surface=protected-descriptor result=");
                    write_i64(result);
                    write_all(b"\n");
                    registers.orig_rax = u64::MAX;
                    task.override_exit = true;
                    task.override_result = result;
                }
                task.awaiting_exit = true;
                if ptrace(PTRACE_SETREGS, host_pid, 0, &registers as *const _ as usize) < 0
                    || ptrace(PTRACE_SYSCALL, host_pid, 0, 0) < 0
                {
                    native_fail(
                        instance,
                        pid,
                        b"native protected descriptor emulation failed",
                    );
                }
            }
            Action::Mediate
                if mode == 3
                    && syscall == 3
                    // The kernel closes a placeholder, as any other number.
                    && native_virtual_kernel_fd(
                        &virtual_kernel_fds,
                        virtual_owner,
                        registers.rdi as i64,
                    )
                    .is_some_and(|entry| !entry.placeholder) =>
            {
                if registers.rdi as i64 == task.mountinfo_fd {
                    task.mountinfo_fd = -1;
                }
                let result = if native_virtual_kernel_close(
                    &mut virtual_kernel_fds,
                    virtual_owner,
                    registers.rdi as i64,
                ) {
                    0
                } else {
                    -EBADF
                };
                write_all(b"emulate surface=virtual-kernel-close result=");
                write_i64(result);
                write_all(b"\n");
                task.awaiting_exit = true;
                task.override_exit = true;
                task.override_result = result;
                if !native_virtual_kernel_override(host_pid, &mut registers, result) {
                    native_fail(instance, pid, b"native virtual close emulation failed");
                }
            }
            Action::Mediate
                if mode == 3
                    && matches!(syscall, 32 | 33 | 292)
                    && native_virtual_kernel_fd(
                        &virtual_kernel_fds,
                        virtual_owner,
                        registers.rdi as i64,
                    )
                    .is_some() =>
            {
                let source = registers.rdi as u32;
                let target = (syscall != SYS_DUP).then_some(registers.rsi as u32);
                let flags = if syscall == SYS_DUP3 {
                    registers.rdx as u32 as u64
                } else {
                    0
                };
                let close_on_exec = flags & O_CLOEXEC != 0;
                let invalid =
                    syscall == SYS_DUP3 && (target == Some(source) || flags & !O_CLOEXEC != 0);
                // A target that the kernel knows, or may come to know: it
                // must close what the number names now, or refuse it.
                let in_kernel = !invalid
                    && target.is_some_and(|target| {
                        target != source
                            && native_virtual_kernel_fd(
                                &virtual_kernel_fds,
                                virtual_owner,
                                i64::from(target),
                            )
                            .is_none_or(|entry| entry.placeholder)
                    });
                if in_kernel
                    && native_virtual_kernel_reserve(
                        &mut virtual_kernel_fds,
                        virtual_owner,
                        i64::from(source),
                        close_on_exec,
                    )
                {
                    line(b"mediate surface=virtual-kernel-duplicate result=pending");
                    task.pending_virtual_duplicate = true;
                    task.pending_socket_duplicate = -1;
                    task.pending_console_duplicate = -1;
                    task.pending_device_arguments =
                        Some([registers.rdi, registers.rsi, registers.rdx]);
                    registers.orig_rax = SYS_DUP3;
                    registers.rdi = INSTANCE_NULL_FD as u64;
                    registers.rdx = flags;
                    task.awaiting_exit = true;
                    tasks[task_index] = Some(task);
                    if ptrace(PTRACE_SETREGS, host_pid, 0, &registers as *const _ as usize) < 0
                        || ptrace(PTRACE_SYSCALL, host_pid, 0, 0) < 0
                    {
                        native_fail(instance, pid, b"native virtual duplicate resume failed");
                    }
                    continue;
                }
                let result = if invalid {
                    -EINVAL
                } else if in_kernel {
                    -EMFILE
                } else {
                    native_virtual_kernel_duplicate(
                        &mut virtual_kernel_fds,
                        virtual_owner,
                        i64::from(source),
                        target.map(i64::from),
                        close_on_exec,
                    )
                    .unwrap_or(-EMFILE)
                };
                task.virtual_descriptor_made = result >= 0;
                write_all(b"emulate surface=virtual-kernel-duplicate result=");
                write_i64(result);
                write_all(b"\n");
                task.awaiting_exit = true;
                task.override_exit = true;
                task.override_result = result;
                if !native_virtual_kernel_override(host_pid, &mut registers, result) {
                    native_fail(instance, pid, b"native virtual duplicate emulation failed");
                }
            }
            Action::Mediate
                if mode == 3
                    && syscall == 72
                    // A placeholder's close-on-exec flag is the kernel's too.
                    && native_virtual_kernel_fd(
                        &virtual_kernel_fds,
                        virtual_owner,
                        registers.rdi as i64,
                    )
                    .is_some_and(|entry| {
                        !entry.placeholder || registers.rsi as u32 as u64 != F_SETFD
                    }) =>
            {
                let descriptor = *native_virtual_kernel_fd(
                    &virtual_kernel_fds,
                    virtual_owner,
                    registers.rdi as i64,
                )
                .unwrap();
                let result = match registers.rsi {
                    F_GETFD => i64::from(descriptor.close_on_exec) * FD_CLOEXEC as i64,
                    3 => descriptor.flags as i64,
                    4 => {
                        if let Some(entry) = native_virtual_kernel_fd_mut(
                            &mut virtual_kernel_fds,
                            virtual_owner,
                            registers.rdi as i64,
                        ) {
                            entry.flags = (entry.flags & 3) | (registers.rdx & !3);
                        }
                        0
                    }
                    F_SETFD => {
                        if let Some(entry) = native_virtual_kernel_fd_mut(
                            &mut virtual_kernel_fds,
                            virtual_owner,
                            registers.rdi as i64,
                        ) {
                            entry.close_on_exec = registers.rdx & FD_CLOEXEC != 0;
                        }
                        0
                    }
                    F_DUPFD | F_DUPFD_CLOEXEC => native_virtual_kernel_duplicate_at_least(
                        &mut virtual_kernel_fds,
                        virtual_owner,
                        registers.rdi as i64,
                        registers.rdx as i64,
                        registers.rsi == F_DUPFD_CLOEXEC,
                    )
                    .unwrap_or(-EMFILE),
                    _ => -22,
                };
                task.virtual_descriptor_made =
                    matches!(registers.rsi, F_DUPFD | F_DUPFD_CLOEXEC) && result >= 0;
                write_all(b"emulate surface=virtual-kernel-fcntl result=");
                write_i64(result);
                write_all(b"\n");
                task.awaiting_exit = true;
                task.override_exit = true;
                task.override_result = result;
                if !native_virtual_kernel_override(host_pid, &mut registers, result) {
                    native_fail(instance, pid, b"native virtual fcntl emulation failed");
                }
            }
            Action::Emulate if native_identity_result(syscall, mode).is_some() => {
                let result = if mode == 3 {
                    let view = processes
                        .view(task.virtual_id)
                        .unwrap_or_else(|_| native_fail(instance, pid, b"native identity failed"));
                    match syscall {
                        SYS_GETPID => view.tgid as i64,
                        ginux_core::SYS_GETTID => view.id.pid as i64,
                        ginux_core::SYS_GETPPID => view.parent as i64,
                        ginux_core::SYS_GETPGRP => view.process_group as i64,
                        ginux_core::SYS_GETUID | ginux_core::SYS_GETEUID => {
                            i64::from(view.credentials.uid)
                        }
                        ginux_core::SYS_GETGID | ginux_core::SYS_GETEGID => {
                            i64::from(view.credentials.gid)
                        }
                        _ => native_identity_result(syscall, mode).unwrap_or(0),
                    }
                } else {
                    native_identity_result(syscall, mode).unwrap_or(0)
                };
                write_all(b"emulate surface=virtual-identity result=");
                write_i64(result);
                write_all(b"\n");
                registers.orig_rax = u64::MAX;
                task.awaiting_exit = true;
                task.override_exit = true;
                task.override_result = result;
                if ptrace(PTRACE_SETREGS, host_pid, 0, &registers as *const _ as usize) < 0
                    || ptrace(PTRACE_SYSCALL, host_pid, 0, 0) < 0
                {
                    native_killed_or_fail(
                        instance,
                        pid,
                        host_pid,
                        b"native getpid emulation failed",
                    );
                    tasks[task_index] = Some(task);
                    continue;
                }
            }
            Action::Emulate if mode == 3 && syscall == ginux_core::SYS_GETPRIORITY => {
                let self_process = registers.rdi == 0
                    && (registers.rsi == 0
                        || native_names_caller(&processes, task.virtual_id, registers.rsi));
                let result = if self_process { 20 } else { -EPERM };
                write_all(b"emulate surface=virtual-priority result=");
                write_i64(result);
                write_all(b"\n");
                registers.orig_rax = u64::MAX;
                task.awaiting_exit = true;
                task.override_exit = true;
                task.override_result = result;
                if ptrace(PTRACE_SETREGS, host_pid, 0, &registers as *const _ as usize) < 0
                    || ptrace(PTRACE_SYSCALL, host_pid, 0, 0) < 0
                {
                    native_killed_or_fail(
                        instance,
                        pid,
                        host_pid,
                        b"native priority emulation failed",
                    );
                    tasks[task_index] = Some(task);
                    continue;
                }
            }
            Action::Emulate if mode == 3 && syscall == ginux_core::SYS_SETPRIORITY => {
                let no_op_self = registers.rdi == 0
                    && (registers.rsi == 0
                        || native_names_caller(&processes, task.virtual_id, registers.rsi))
                    && registers.rdx == 0;
                let result = if no_op_self { 0 } else { -EPERM };
                write_all(b"emulate surface=virtual-priority result=");
                write_i64(result);
                write_all(b"\n");
                registers.orig_rax = u64::MAX;
                task.awaiting_exit = true;
                task.override_exit = true;
                task.override_result = result;
                if ptrace(PTRACE_SETREGS, host_pid, 0, &registers as *const _ as usize) < 0
                    || ptrace(PTRACE_SYSCALL, host_pid, 0, 0) < 0
                {
                    native_killed_or_fail(
                        instance,
                        pid,
                        host_pid,
                        b"native priority update emulation failed",
                    );
                    tasks[task_index] = Some(task);
                    continue;
                }
            }
            Action::Mediate if mode == 3 && syscall == 302 => {
                let self_process = registers.rdi == 0
                    || native_names_caller(&processes, task.virtual_id, registers.rdi);
                let resource = usize::try_from(registers.rsi).unwrap_or(usize::MAX);
                let old_limit = if resource < task.limits.len() {
                    task.limits[resource]
                } else {
                    [0; 2]
                };
                let result = if !self_process {
                    -EPERM
                } else if resource >= task.limits.len() {
                    -22
                } else if registers.rdx != 0 {
                    if let Some(new_limit) = read_tracee_u64_pair(host_pid, registers.rdx as usize)
                    {
                        if new_limit[0] > new_limit[1] {
                            -22
                        } else {
                            task.limits[resource] = new_limit;
                            0
                        }
                    } else {
                        -14
                    }
                } else {
                    0
                };
                let result = if result == 0 && registers.r10 != 0 {
                    let mut encoded = [0u8; 16];
                    encoded[..8].copy_from_slice(&old_limit[0].to_ne_bytes());
                    encoded[8..].copy_from_slice(&old_limit[1].to_ne_bytes());
                    if write_tracee_bytes(host_pid, registers.r10 as usize, &encoded) {
                        0
                    } else {
                        -14
                    }
                } else {
                    result
                };
                write_all(b"emulate surface=virtual-rlimit result=");
                write_i64(result);
                write_all(b"\n");
                registers.orig_rax = u64::MAX;
                task.awaiting_exit = true;
                task.override_exit = true;
                task.override_result = result;
                if ptrace(PTRACE_SETREGS, host_pid, 0, &registers as *const _ as usize) < 0
                    || ptrace(PTRACE_SYSCALL, host_pid, 0, 0) < 0
                {
                    native_killed_or_fail(
                        instance,
                        pid,
                        host_pid,
                        b"native rlimit emulation failed",
                    );
                    tasks[task_index] = Some(task);
                    continue;
                }
            }
            Action::Mediate if mode == 3 && syscall == 126 => {
                let mut header = 0u64;
                let readable = registers.rdi != 0
                    && registers.rsi != 0
                    && ptrace(
                        PTRACE_PEEKDATA,
                        host_pid,
                        registers.rdi as usize,
                        &mut header as *mut _ as usize,
                    ) >= 0;
                let version = header as u32;
                let requested_pid = (header >> 32) as u32 as i32;
                let valid_version = matches!(version, 0x1998_0330 | 0x2007_1026 | 0x2008_0522);
                let self_process = requested_pid == 0
                    || u32::try_from(requested_pid).ok() == Some(task.virtual_id.pid);
                let result = if readable && valid_version && self_process {
                    0
                } else {
                    -EPERM
                };
                write_all(b"emulate surface=virtual-capabilities result=");
                write_i64(result);
                write_all(b"\n");
                registers.orig_rax = u64::MAX;
                task.awaiting_exit = true;
                task.override_exit = true;
                task.override_result = result;
                if ptrace(PTRACE_SETREGS, host_pid, 0, &registers as *const _ as usize) < 0
                    || ptrace(PTRACE_SYSCALL, host_pid, 0, 0) < 0
                {
                    native_killed_or_fail(instance, pid, host_pid, b"native virtual capset failed");
                    tasks[task_index] = Some(task);
                    continue;
                }
            }
            Action::Mediate if mode == 3 && syscall == 157 && matches!(registers.rdi, 23 | 24) => {
                let capability = usize::try_from(registers.rsi).unwrap_or(usize::MAX);
                let valid = capability < 41;
                let result = if !valid {
                    -22
                } else if registers.rdi == 23 {
                    if task.capability_bounding & (1u64 << capability) != 0 {
                        1
                    } else {
                        0
                    }
                } else {
                    task.capability_bounding &= !(1u64 << capability);
                    0
                };
                write_all(b"emulate surface=virtual-capability-bounding-set result=");
                write_i64(result);
                write_all(b"\n");
                registers.orig_rax = u64::MAX;
                task.awaiting_exit = true;
                task.override_exit = true;
                task.override_result = result;
                if ptrace(PTRACE_SETREGS, host_pid, 0, &registers as *const _ as usize) < 0
                    || ptrace(PTRACE_SYSCALL, host_pid, 0, 0) < 0
                {
                    native_killed_or_fail(
                        instance,
                        pid,
                        host_pid,
                        b"native virtual capability prctl failed",
                    );
                    tasks[task_index] = Some(task);
                    continue;
                }
            }
            Action::Mediate if mode == 3 && syscall == 135 => {
                const PERSONALITY_QUERY: u64 = u32::MAX as u64;
                let result = if registers.rdi == PERSONALITY_QUERY {
                    task.personality as i64
                } else if registers.rdi <= u32::MAX as u64 {
                    let previous = task.personality;
                    task.personality = registers.rdi;
                    previous as i64
                } else {
                    -22
                };
                write_all(b"emulate surface=virtual-personality result=");
                write_i64(result);
                write_all(b"\n");
                registers.orig_rax = u64::MAX;
                task.awaiting_exit = true;
                task.override_exit = true;
                task.override_result = result;
                if ptrace(PTRACE_SETREGS, host_pid, 0, &registers as *const _ as usize) < 0
                    || ptrace(PTRACE_SYSCALL, host_pid, 0, 0) < 0
                {
                    native_killed_or_fail(
                        instance,
                        pid,
                        host_pid,
                        b"native virtual personality failed",
                    );
                    tasks[task_index] = Some(task);
                    continue;
                }
            }
            Action::Mediate if mode == 3 && syscall == 317 => {
                const SECCOMP_SET_MODE_FILTER: u64 = 1;
                const SECCOMP_FILTER_FLAG_ALLOWED: u64 = 1 | 2 | 4 | 16;
                let valid = registers.rdi == SECCOMP_SET_MODE_FILTER
                    && registers.rsi & !SECCOMP_FILTER_FLAG_ALLOWED == 0
                    && registers.rdx != 0;
                let result = if valid {
                    task.seccomp_filtered = true;
                    0
                } else {
                    -22
                };
                write_all(b"emulate surface=virtual-seccomp result=");
                write_i64(result);
                write_all(b"\n");
                registers.orig_rax = u64::MAX;
                task.awaiting_exit = true;
                task.override_exit = true;
                task.override_result = result;
                if ptrace(PTRACE_SETREGS, host_pid, 0, &registers as *const _ as usize) < 0
                    || ptrace(PTRACE_SYSCALL, host_pid, 0, 0) < 0
                {
                    native_killed_or_fail(
                        instance,
                        pid,
                        host_pid,
                        b"native virtual seccomp failed",
                    );
                    tasks[task_index] = Some(task);
                    continue;
                }
            }
            Action::Emulate if mode == 3 && syscall == ginux_core::SYS_REBOOT => {
                const LINUX_REBOOT_MAGIC1: u64 = 0xfee1_dead;
                const LINUX_REBOOT_MAGIC2: u64 = 0x2812_1969;
                const LINUX_REBOOT_CMD_POWER_OFF: u64 = 0x4321_fedc;
                let root_init = task.virtual_id == root_virtual
                    && processes
                        .view(task.virtual_id)
                        .is_ok_and(|view| view.credentials.uid == 0);
                let allowed = root_init
                    && registers.rdi == LINUX_REBOOT_MAGIC1
                    && registers.rsi == LINUX_REBOOT_MAGIC2
                    && registers.rdx == LINUX_REBOOT_CMD_POWER_OFF;
                if allowed {
                    write_all(b"translate surface=virtual-poweroff result=instance-shutdown\n");
                    line_to(
                        2,
                        b"GINUX_LIFECYCLE_AUDIT: action=translate surface=virtual-poweroff result=instance-shutdown",
                    );
                    registers.orig_rax = ginux_core::SYS_EXIT_GROUP;
                    registers.rdi = 0;
                    task.awaiting_exit = false;
                    task.override_exit = false;
                } else {
                    write_all(b"deny result=-1 reason=invalid-virtual-poweroff\n");
                    line_to(
                        2,
                        b"GINUX_LIFECYCLE_AUDIT: action=deny result=-1 reason=invalid-virtual-poweroff",
                    );
                    registers.orig_rax = u64::MAX;
                    task.awaiting_exit = true;
                    task.override_exit = true;
                    task.override_result = -EPERM;
                }
                if ptrace(PTRACE_SETREGS, host_pid, 0, &registers as *const _ as usize) < 0
                    || ptrace(PTRACE_SYSCALL, host_pid, 0, 0) < 0
                {
                    native_killed_or_fail(
                        instance,
                        pid,
                        host_pid,
                        b"native virtual poweroff failed",
                    );
                    tasks[task_index] = Some(task);
                    continue;
                }
            }
            Action::Emulate if mode == 3 && syscall == 63 => {
                let mut uts = [0u8; 65 * 6];
                write_uts_field(&mut uts, 0, b"Linux");
                write_uts_field(&mut uts, 1, instance.config().hostname.as_bytes());
                write_uts_field(&mut uts, 2, GINUX_ABI_RELEASE);
                write_uts_field(&mut uts, 3, GINUX_VERSION.as_bytes());
                write_uts_field(&mut uts, 4, b"x86_64");
                write_uts_field(&mut uts, 5, b"localinstance");
                let allowed = write_tracee_bytes(host_pid, registers.rdi as usize, &uts);
                write_all(b"emulate surface=virtual-identity result=");
                write_i64(if allowed { 0 } else { -EPERM });
                write_all(b"\n");
                registers.orig_rax = u64::MAX;
                task.awaiting_exit = true;
                task.override_exit = true;
                task.override_result = if allowed { 0 } else { -EPERM };
                if ptrace(PTRACE_SETREGS, host_pid, 0, &registers as *const _ as usize) < 0
                    || ptrace(PTRACE_SYSCALL, host_pid, 0, 0) < 0
                {
                    native_killed_or_fail(
                        instance,
                        pid,
                        host_pid,
                        b"native uname emulation failed",
                    );
                    tasks[task_index] = Some(task);
                    continue;
                }
            }
            Action::Emulate if mode == 3 && matches!(syscall, 165 | 166) => {
                let proc_mount = tracee_string_equals(host_pid, registers.rdi as usize, b"proc")
                    && tracee_string_equals(host_pid, registers.rdx as usize, b"proc");
                let sysfs_mount = tracee_string_equals(host_pid, registers.rdi as usize, b"sysfs")
                    && tracee_string_equals(host_pid, registers.rdx as usize, b"sysfs");
                let dev_mount = tracee_string_equals(host_pid, registers.rdi as usize, b"devtmpfs")
                    && tracee_string_equals(host_pid, registers.rdx as usize, b"devtmpfs");
                let tmpfs_mount = tracee_string_equals(host_pid, registers.rdi as usize, b"tmpfs")
                    && tracee_string_equals(host_pid, registers.rdx as usize, b"tmpfs");
                let cgroup_mount =
                    tracee_string_equals(host_pid, registers.rdi as usize, b"cgroup2")
                        && tracee_string_equals(host_pid, registers.rdx as usize, b"cgroup2");
                let legacy_cgroup_mount =
                    tracee_string_equals(host_pid, registers.rdi as usize, b"cgroup")
                        && tracee_string_equals(host_pid, registers.rdx as usize, b"cgroup");
                let type_ok = proc_mount
                    || sysfs_mount
                    || dev_mount
                    || tmpfs_mount
                    || cgroup_mount
                    || legacy_cgroup_mount;
                let target_ok = tracee_decimal_fd_path(host_pid, registers.rsi as usize)
                    || (proc_mount
                        && tracee_string_equals(host_pid, registers.rsi as usize, b"/proc"));
                let credentials_read_only_remount = registers.rdi == 0
                    && registers.rdx == 0
                    && matches!(
                        registers.r10,
                        flags if flags == MS_RDONLY | MS_NOSUID | MS_NODEV | MS_REMOUNT | MS_BIND
                            || flags
                                == MS_RDONLY
                                    | MS_NOSUID
                                    | MS_NODEV
                                    | MS_NOEXEC
                                    | MS_REMOUNT
                                    | MS_BIND
                    )
                    && tracee_decimal_fd_path(host_pid, registers.rsi as usize);
                let credentials_move = registers.rdx == 0
                    && registers.r10 == MS_MOVE
                    && tracee_single_component_below(
                        host_pid,
                        registers.rdi as usize,
                        b"/run/systemd/temporary-credentials/",
                    )
                    && tracee_decimal_fd_path(host_pid, registers.rsi as usize);
                let private_root = registers.rdi == 0
                    && tracee_string_equals(host_pid, registers.rsi as usize, b"/")
                    && registers.rdx == 0
                    && registers.r10 == (MS_REC | 0x4_0000);
                let allowed = if syscall == 165 {
                    (target_ok && type_ok)
                        || credentials_read_only_remount
                        || credentials_move
                        || private_root
                } else {
                    tracee_decimal_fd_path(host_pid, registers.rdi as usize)
                };
                write_all(b"emulate surface=virtual-mount result=");
                write_i64(if allowed { 0 } else { -EPERM });
                write_all(b"\n");
                registers.orig_rax = u64::MAX;
                task.awaiting_exit = true;
                task.override_exit = true;
                task.override_result = if allowed { 0 } else { -EPERM };
                if ptrace(PTRACE_SETREGS, host_pid, 0, &registers as *const _ as usize) < 0
                    || ptrace(PTRACE_SYSCALL, host_pid, 0, 0) < 0
                {
                    native_killed_or_fail(
                        instance,
                        pid,
                        host_pid,
                        b"native virtual mount emulation failed",
                    );
                    tasks[task_index] = Some(task);
                    continue;
                }
            }
            Action::Emulate if mode == 3 && syscall == 112 => {
                let result = processes
                    .create_session(task.virtual_id)
                    .map(i64::from)
                    .unwrap_or(-EPERM);
                if result >= 0
                    && !native_sync_process_group(pid_map, &processes, &tasks, result as u32)
                {
                    native_fail(instance, pid, b"native session PID map update failed");
                }
                write_all(b"emulate surface=virtual-session result=");
                write_i64(result);
                write_all(b"\n");
                registers.orig_rax = u64::MAX;
                task.awaiting_exit = true;
                task.override_exit = true;
                task.override_result = result;
                if ptrace(PTRACE_SETREGS, host_pid, 0, &registers as *const _ as usize) < 0
                    || ptrace(PTRACE_SYSCALL, host_pid, 0, 0) < 0
                {
                    native_killed_or_fail(instance, pid, host_pid, b"native virtual setsid failed");
                    tasks[task_index] = Some(task);
                    continue;
                }
            }
            Action::Emulate if mode == 3 && syscall == 124 => {
                let target = u32::try_from(registers.rdi).ok();
                let result = match target {
                    Some(0) => processes
                        .view(task.virtual_id)
                        .map(|view| i64::from(view.session))
                        .unwrap_or(-ESRCH),
                    Some(target) => processes
                        .lookup(target)
                        .map(|view| i64::from(view.session))
                        .unwrap_or(-ESRCH),
                    None => -ESRCH,
                };
                write_all(b"emulate surface=virtual-session-query result=");
                write_i64(result);
                write_all(b"\n");
                registers.orig_rax = u64::MAX;
                task.awaiting_exit = true;
                task.override_exit = true;
                task.override_result = result;
                if ptrace(PTRACE_SETREGS, host_pid, 0, &registers as *const _ as usize) < 0
                    || ptrace(PTRACE_SYSCALL, host_pid, 0, 0) < 0
                {
                    native_killed_or_fail(instance, pid, host_pid, b"native virtual getsid failed");
                    tasks[task_index] = Some(task);
                    continue;
                }
            }
            Action::Emulate if mode == 3 && syscall == 121 => {
                let target = u32::try_from(registers.rdi).ok();
                let result = match target {
                    Some(0) => processes
                        .view(task.virtual_id)
                        .map(|view| i64::from(view.process_group))
                        .unwrap_or(-ESRCH),
                    Some(target) => processes
                        .lookup(target)
                        .map(|view| i64::from(view.process_group))
                        .unwrap_or(-ESRCH),
                    None => -ESRCH,
                };
                write_all(b"emulate surface=virtual-process-group-query result=");
                write_i64(result);
                write_all(b"\n");
                registers.orig_rax = u64::MAX;
                task.awaiting_exit = true;
                task.override_exit = true;
                task.override_result = result;
                if ptrace(PTRACE_SETREGS, host_pid, 0, &registers as *const _ as usize) < 0
                    || ptrace(PTRACE_SYSCALL, host_pid, 0, 0) < 0
                {
                    native_killed_or_fail(
                        instance,
                        pid,
                        host_pid,
                        b"native virtual getpgid failed",
                    );
                    tasks[task_index] = Some(task);
                    continue;
                }
            }
            Action::Emulate if mode == 3 && syscall == 109 => {
                let changed_task = u32::try_from(registers.rdi)
                    .ok()
                    .zip(u32::try_from(registers.rsi).ok())
                    .and_then(|(target, group)| {
                        processes
                            .set_process_group_for(task.virtual_id, target, group)
                            .ok()
                    });
                let result = if let Some(changed_task) = changed_task {
                    if !native_sync_process_group(pid_map, &processes, &tasks, changed_task.pid) {
                        native_fail(instance, pid, b"native process group PID map update failed");
                    }
                    0
                } else {
                    -EPERM
                };
                write_all(b"emulate surface=virtual-process-group result=");
                write_i64(result);
                write_all(b"\n");
                registers.orig_rax = u64::MAX;
                task.awaiting_exit = true;
                task.override_exit = true;
                task.override_result = result;
                if ptrace(PTRACE_SETREGS, host_pid, 0, &registers as *const _ as usize) < 0
                    || ptrace(PTRACE_SYSCALL, host_pid, 0, 0) < 0
                {
                    native_killed_or_fail(
                        instance,
                        pid,
                        host_pid,
                        b"native virtual setpgid failed",
                    );
                    tasks[task_index] = Some(task);
                    continue;
                }
            }
            Action::Emulate
                if mode == 3
                    && matches!(
                        syscall,
                        ginux_core::SYS_SETUID
                            | ginux_core::SYS_SETGID
                            | ginux_core::SYS_SETREUID
                            | ginux_core::SYS_SETREGID
                            | ginux_core::SYS_SETGROUPS
                            | ginux_core::SYS_SETRESUID
                            | ginux_core::SYS_SETRESGID
                    ) =>
            {
                let current = processes.view(task.virtual_id).unwrap_or_else(|_| {
                    native_fail(instance, pid, b"native credential view failed")
                });
                let result = match syscall {
                    ginux_core::SYS_SETUID => u32::try_from(registers.rdi)
                        .map_err(|_| ProcessError::InvalidCredential)
                        .and_then(|uid| {
                            processes
                                .credentials_mut(task.virtual_id)
                                .and_then(|credentials| credentials.set_uid(uid))
                        }),
                    ginux_core::SYS_SETGID => u32::try_from(registers.rdi)
                        .map_err(|_| ProcessError::InvalidCredential)
                        .and_then(|gid| {
                            processes
                                .credentials_mut(task.virtual_id)
                                .and_then(|credentials| credentials.set_gid(gid))
                        }),
                    ginux_core::SYS_SETREUID | ginux_core::SYS_SETRESUID => {
                        let values = if syscall == ginux_core::SYS_SETREUID {
                            [registers.rdi, registers.rsi, u64::MAX]
                        } else {
                            [registers.rdi, registers.rsi, registers.rdx]
                        };
                        virtual_credential_target(current.credentials.uid, &values)
                            .ok_or(ProcessError::InvalidCredential)
                            .and_then(|uid| {
                                processes
                                    .credentials_mut(task.virtual_id)
                                    .and_then(|credentials| credentials.set_uid(uid))
                            })
                    }
                    ginux_core::SYS_SETREGID | ginux_core::SYS_SETRESGID => {
                        let values = if syscall == ginux_core::SYS_SETREGID {
                            [registers.rdi, registers.rsi, u64::MAX]
                        } else {
                            [registers.rdi, registers.rsi, registers.rdx]
                        };
                        virtual_credential_target(current.credentials.gid, &values)
                            .ok_or(ProcessError::InvalidCredential)
                            .and_then(|gid| {
                                processes
                                    .credentials_mut(task.virtual_id)
                                    .and_then(|credentials| credentials.set_gid(gid))
                            })
                    }
                    ginux_core::SYS_SETGROUPS => {
                        let count = registers.rdi as usize;
                        if count > ginux_process::MAX_GROUPS {
                            Err(ProcessError::GroupLimit)
                        } else {
                            let mut groups = [0u32; ginux_process::MAX_GROUPS];
                            let mut valid = true;
                            for (index, group) in groups[..count].iter_mut().enumerate() {
                                let Some(value) = read_tracee_u32(
                                    host_pid,
                                    registers.rsi as usize + index * core::mem::size_of::<u32>(),
                                ) else {
                                    valid = false;
                                    break;
                                };
                                *group = value;
                            }
                            if valid {
                                processes
                                    .credentials_mut(task.virtual_id)
                                    .and_then(|credentials| {
                                        credentials.set_groups(&groups[..count])
                                    })
                            } else {
                                Err(ProcessError::InvalidCredential)
                            }
                        }
                    }
                    _ => Err(ProcessError::InvalidCredential),
                };
                let result = if result.is_ok() { 0 } else { -EPERM };
                write_all(b"emulate surface=virtual-credentials result=");
                write_i64(result);
                write_all(b"\n");
                registers.orig_rax = u64::MAX;
                task.awaiting_exit = true;
                task.override_exit = true;
                task.override_result = result;
                if ptrace(PTRACE_SETREGS, host_pid, 0, &registers as *const _ as usize) < 0
                    || ptrace(PTRACE_SYSCALL, host_pid, 0, 0) < 0
                {
                    native_killed_or_fail(
                        instance,
                        pid,
                        host_pid,
                        b"native virtual credential update failed",
                    );
                    tasks[task_index] = Some(task);
                    continue;
                }
            }
            Action::Emulate if mode == 3 && matches!(syscall, 92 | 93 | 94 | 260) => {
                let root = processes
                    .view(task.virtual_id)
                    .is_ok_and(|view| view.credentials.uid == 0);
                let allowed = match syscall {
                    92 | 94 => tracee_string_bounded(host_pid, registers.rdi as usize, false),
                    93 => registers.rdi < INSTANCE_NULL_FD as u64,
                    260 => {
                        let directory = registers.rdi as u32 == (-100i32) as u32
                            || registers.rdi < INSTANCE_NULL_FD as u64;
                        let flags = registers.r8;
                        directory
                            && flags & !(0x100 | 0x1000) == 0
                            && tracee_string_bounded(
                                host_pid,
                                registers.rsi as usize,
                                flags & 0x1000 != 0,
                            )
                    }
                    _ => false,
                };
                write_all(b"emulate surface=virtual-file-owner result=");
                write_i64(if root && allowed { 0 } else { -EPERM });
                write_all(b"\n");
                registers.orig_rax = u64::MAX;
                task.awaiting_exit = true;
                task.override_exit = true;
                task.override_result = if root && allowed { 0 } else { -EPERM };
                if ptrace(PTRACE_SETREGS, host_pid, 0, &registers as *const _ as usize) < 0
                    || ptrace(PTRACE_SYSCALL, host_pid, 0, 0) < 0
                {
                    native_killed_or_fail(
                        instance,
                        pid,
                        host_pid,
                        b"native virtual file ownership failed",
                    );
                    tasks[task_index] = Some(task);
                    continue;
                }
            }
            Action::Mediate
                if mode == 3
                    && syscall == 84
                    && tracee_string_starts_with(
                        host_pid,
                        registers.rdi as usize,
                        b"/sys/fs/cgroup/",
                    ) =>
            {
                write_all(b"emulate surface=virtual-cgroup-remove result=0\n");
                registers.orig_rax = u64::MAX;
                task.awaiting_exit = true;
                task.override_exit = true;
                task.override_result = 0;
                if ptrace(PTRACE_SETREGS, host_pid, 0, &registers as *const _ as usize) < 0
                    || ptrace(PTRACE_SYSCALL, host_pid, 0, 0) < 0
                {
                    native_killed_or_fail(
                        instance,
                        pid,
                        host_pid,
                        b"native virtual cgroup removal failed",
                    );
                    tasks[task_index] = Some(task);
                    continue;
                }
            }
            Action::Mediate
                if mode == 3
                    && syscall == 90
                    && registers.rsi & !0o7777 == 0
                    && tracee_string_equals(host_pid, registers.rdi as usize, b"/dev/console") =>
            {
                write_all(b"emulate surface=virtual-console-mode result=0\n");
                registers.orig_rax = u64::MAX;
                task.awaiting_exit = true;
                task.override_exit = true;
                task.override_result = 0;
                if ptrace(PTRACE_SETREGS, host_pid, 0, &registers as *const _ as usize) < 0
                    || ptrace(PTRACE_SYSCALL, host_pid, 0, 0) < 0
                {
                    native_killed_or_fail(
                        instance,
                        pid,
                        host_pid,
                        b"native virtual console chmod failed",
                    );
                    tasks[task_index] = Some(task);
                    continue;
                }
            }
            Action::Mediate
                if mode == 3
                    && syscall == 268
                    && registers.rdx & !0o7777 == 0
                    && registers.r10 & !0x100 == 0
                    && tracee_string_equals(host_pid, registers.rsi as usize, b"/dev/console") =>
            {
                write_all(b"emulate surface=virtual-console-mode result=0\n");
                registers.orig_rax = u64::MAX;
                task.awaiting_exit = true;
                task.override_exit = true;
                task.override_result = 0;
                if ptrace(PTRACE_SETREGS, host_pid, 0, &registers as *const _ as usize) < 0
                    || ptrace(PTRACE_SYSCALL, host_pid, 0, 0) < 0
                {
                    native_killed_or_fail(
                        instance,
                        pid,
                        host_pid,
                        b"native virtual console fchmodat failed",
                    );
                    tasks[task_index] = Some(task);
                    continue;
                }
            }
            Action::Mediate
                if mode == 3
                    && syscall == 452
                    && registers.rdx & !0o7777 == 0
                    && registers.r10 == 0x1000
                    && tracee_string_equals(host_pid, registers.rsi as usize, b"")
                    && native_fd_contains(
                        &descriptor_tables[task.descriptor_table].console_fds,
                        registers.rdi as u32 as usize,
                    ) =>
            {
                write_all(b"emulate surface=virtual-console-mode result=0\n");
                registers.orig_rax = u64::MAX;
                task.awaiting_exit = true;
                task.override_exit = true;
                task.override_result = 0;
                if ptrace(PTRACE_SETREGS, host_pid, 0, &registers as *const _ as usize) < 0
                    || ptrace(PTRACE_SYSCALL, host_pid, 0, 0) < 0
                {
                    native_killed_or_fail(
                        instance,
                        pid,
                        host_pid,
                        b"native virtual console fchmodat2 failed",
                    );
                    tasks[task_index] = Some(task);
                    continue;
                }
            }
            Action::Mediate
                if mode == 3
                    && syscall == 91
                    && (native_fd_contains(
                        &descriptor_tables[task.descriptor_table].console_fds,
                        registers.rdi as u32 as usize,
                    ) || {
                        let mut target = [0u8; 64];
                        native_fd_instance_target(host_pid, registers.rdi as usize, &mut target)
                            .is_some_and(|length| &target[..length] == b"/dev/console")
                    }) =>
            {
                let allowed = registers.rsi & !0o7777 == 0;
                write_all(b"emulate surface=virtual-console-mode result=");
                write_i64(if allowed { 0 } else { -EPERM });
                write_all(b"\n");
                registers.orig_rax = u64::MAX;
                task.awaiting_exit = true;
                task.override_exit = true;
                task.override_result = if allowed { 0 } else { -EPERM };
                if ptrace(PTRACE_SETREGS, host_pid, 0, &registers as *const _ as usize) < 0
                    || ptrace(PTRACE_SYSCALL, host_pid, 0, 0) < 0
                {
                    native_killed_or_fail(
                        instance,
                        pid,
                        host_pid,
                        b"native virtual console fchmod failed",
                    );
                    tasks[task_index] = Some(task);
                    continue;
                }
            }
            Action::Emulate if mode == 3 && syscall == 153 => {
                write_all(b"emulate surface=virtual-console-hangup result=0\n");
                registers.orig_rax = u64::MAX;
                task.awaiting_exit = true;
                task.override_exit = true;
                task.override_result = 0;
                if ptrace(PTRACE_SETREGS, host_pid, 0, &registers as *const _ as usize) < 0
                    || ptrace(PTRACE_SYSCALL, host_pid, 0, 0) < 0
                {
                    native_killed_or_fail(
                        instance,
                        pid,
                        host_pid,
                        b"native virtual console vhangup failed",
                    );
                    tasks[task_index] = Some(task);
                    continue;
                }
            }
            Action::Emulate if syscall == SYS_EXIT || syscall == SYS_EXIT_GROUP => {
                line(b"mediate surface=lifecycle result=pending");
                task.awaiting_exit = false;
                task.override_exit = false;
                if ptrace(PTRACE_SYSCALL, host_pid, 0, 0) < 0 {
                    native_killed_or_fail(
                        instance,
                        pid,
                        host_pid,
                        b"native lifecycle resume failed",
                    );
                    tasks[task_index] = Some(task);
                    continue;
                }
            }
            Action::Mediate
                if mode == 3
                    && matches!(syscall, ginux_core::SYS_TKILL | ginux_core::SYS_TGKILL) =>
            {
                // Thread-directed signals name virtual tids. A signal for a
                // thread of the caller's own process runs as `tgkill` with
                // the caller's own host thread group and the target's host
                // thread, so the kernel itself refuses any thread outside
                // that group; an id that is not a running task of this
                // instance is ESRCH and never reaches the host. Other
                // processes of the instance get only the `kill` subset.
                let (tgid, tid, signal) = if syscall == ginux_core::SYS_TGKILL {
                    (
                        Some(registers.rdi as i32),
                        registers.rsi as i32,
                        registers.rdx,
                    )
                } else {
                    (None, registers.rdi as i32, registers.rsi)
                };
                let delivery = if tid <= 0 || tgid.is_some_and(|tgid| tgid <= 0) {
                    Err(-22i64)
                } else {
                    let target = processes
                        .thread_signal_target(
                            task.virtual_id,
                            tgid.map(|tgid| tgid as u32),
                            tid as u32,
                        )
                        .ok()
                        .and_then(|(view, own)| {
                            tasks
                                .iter()
                                .position(|candidate| {
                                    candidate.as_ref().is_some_and(|candidate| {
                                        candidate.tracing && candidate.virtual_id == view.id
                                    })
                                })
                                .map(|index| (index, own))
                        });
                    match target {
                        None => Err(-3i64),
                        Some((target_index, own_process)) => {
                            let target_host = tasks[target_index].as_ref().unwrap().host_pid;
                            let default_stop = matches!(signal, 20..=22)
                                && crate::task_signals::Signals::read(target_host)
                                    .is_none_or(|signals| signals.default_action(signal as usize));
                            match ginux_core::thread_signal(signal, own_process, default_stop) {
                                ginux_core::ThreadSignal::Exists => Ok((0i64, None)),
                                ginux_core::ThreadSignal::Refuse(errno) => Err(errno),
                                ginux_core::ThreadSignal::Kill => {
                                    let result =
                                        unsafe { syscall2(SYS_KILL, target_host, SIGKILL) } as i64;
                                    Ok((result, None))
                                }
                                ginux_core::ThreadSignal::Deliver => {
                                    let Some((thread_group, _)) =
                                        crate::tracee_io::native_identity(host_pid)
                                    else {
                                        native_fail(
                                            instance,
                                            pid,
                                            b"native thread signal identity failed",
                                        )
                                    };
                                    Ok((0, Some((thread_group, target_host))))
                                }
                            }
                        }
                    }
                };
                match delivery {
                    Ok((_, Some((thread_group, target_host)))) => {
                        write_all(b"mediate surface=own-process-thread-signal signal=");
                        write_u64(signal);
                        write_all(b"\n");
                        registers.orig_rax = ginux_core::SYS_TGKILL;
                        // The kernel preserves argument registers across a
                        // syscall, so the caller may keep live values in
                        // rdi/rsi/rdx that the original tkill never changed.
                        // Restore them at the exit stop, exactly as the
                        // device-argument replays do.
                        task.pending_device_arguments =
                            Some([registers.rdi, registers.rsi, registers.rdx]);
                        registers.rdi = thread_group as u64;
                        registers.rsi = target_host as u64;
                        registers.rdx = signal;
                        task.awaiting_exit = true;
                        if ptrace(PTRACE_SETREGS, host_pid, 0, &registers as *const _ as usize) < 0
                            || ptrace(PTRACE_SYSCALL, host_pid, 0, 0) < 0
                        {
                            native_fail(instance, pid, b"native thread signal translation failed");
                        }
                    }
                    other => {
                        let result = match other {
                            Ok((result, _)) | Err(result) => result,
                        };
                        write_all(b"emulate surface=own-process-thread-signal result=");
                        write_i64(result);
                        write_all(b"\n");
                        registers.orig_rax = u64::MAX;
                        task.awaiting_exit = true;
                        task.override_exit = true;
                        task.override_result = result;
                        if ptrace(PTRACE_SETREGS, host_pid, 0, &registers as *const _ as usize) < 0
                            || ptrace(PTRACE_SYSCALL, host_pid, 0, 0) < 0
                        {
                            native_fail(instance, pid, b"native thread signal emulation failed");
                        }
                    }
                }
            }
            Action::Mediate if mode == 3 && syscall == ginux_core::SYS_TIMER_CREATE => {
                // The event is read once and the kernel gets that private
                // copy, in which a named thread is the host thread. Only a
                // running thread of the caller's own process has one.
                let process = native_task_process(&processes, task.virtual_id);
                let buffer = &mut network_buffers[task_index];
                let call = if registers.rsi == 0 {
                    Ok(None)
                } else {
                    native_network::Pending::snapshot_sigevent(
                        host_pid, task_index, &registers, buffer,
                    )
                    .map(Some)
                };
                let call = call.and_then(|call| {
                    if !native_timer::clock_allowed(registers.rdi) {
                        return Err(-EINVAL);
                    }
                    let event = match call {
                        Some(_) => native_timer::event(buffer.sigevent())?,
                        None => native_timer::DEFAULT_EVENT,
                    };
                    if let Some(tid) = event.thread {
                        let target = processes
                            .thread_signal_target(task.virtual_id, Some(process), tid)
                            .ok()
                            .and_then(|(view, _)| {
                                tasks.iter().flatten().find(|candidate| {
                                    candidate.tracing && candidate.virtual_id == view.id
                                })
                            })
                            .ok_or(-EINVAL)?;
                        buffer.set_sigevent_thread(target.host_pid as u32);
                    }
                    let admitted = timers.reserve(
                        process,
                        event.signals,
                        |process| processes.lookup(process).is_some(),
                        |process, signals| {
                            tasks.iter().flatten().any(|candidate| {
                                native_task_process(&processes, candidate.virtual_id) == process
                                    && crate::task_signals::Signals::read(candidate.host_pid)
                                        .map_or(candidate.tracing, |held| held.queued(signals))
                            })
                        },
                    );
                    if admitted {
                        Ok(call)
                    } else {
                        Err(-EAGAIN)
                    }
                });
                task.awaiting_exit = true;
                match call {
                    Ok(call) => {
                        line(b"mediate surface=own-process-timer result=pending");
                        task.pending_timer = true;
                        if let Some(call) = call {
                            task.network_call = call;
                            if !native_replay_signal_begin(host_pid, &mut task.replay_signal_mask) {
                                native_fail(instance, pid, b"native timer mask block failed");
                            }
                            task.network_call.map(&mut registers);
                        }
                    }
                    Err(result) => {
                        write_all(b"emulate surface=own-process-timer result=");
                        write_i64(result);
                        write_all(b"\n");
                        registers.orig_rax = u64::MAX;
                        task.override_exit = true;
                        task.override_result = result;
                    }
                }
                if ptrace(PTRACE_SETREGS, host_pid, 0, &registers as *const _ as usize) < 0
                    || ptrace(PTRACE_SYSCALL, host_pid, 0, 0) < 0
                {
                    native_fail(instance, pid, b"native timer setup failed");
                }
            }
            Action::Mediate if mode == 3 && syscall == SYS_GET_ROBUST_LIST => {
                // The caller's own list, from the supervisor's record, in the
                // kernel's order: the length, then the head. A thread of the
                // instance is not told about another one's.
                let own = registers.rdi as u32 == 0 || registers.rdi as u32 == task.virtual_id.pid;
                let store = |address: u64, value: u64| {
                    write_tracee_bytes_result(host_pid, address as usize, &value.to_ne_bytes())
                };
                let result = if !own {
                    -EPERM
                } else if store(registers.rdx, ginux_process::robust_list::HEAD_BYTES as u64)
                    .and_then(|()| store(registers.rsi, task.robust_list))
                    .is_err()
                {
                    -EFAULT
                } else {
                    0
                };
                write_all(b"emulate surface=own-robust-list result=");
                write_i64(result);
                write_all(b"\n");
                registers.orig_rax = u64::MAX;
                task.awaiting_exit = true;
                task.override_exit = true;
                task.override_result = result;
                if ptrace(PTRACE_SETREGS, host_pid, 0, &registers as *const _ as usize) < 0
                    || ptrace(PTRACE_SYSCALL, host_pid, 0, 0) < 0
                {
                    native_fail(instance, pid, b"native robust list query failed");
                }
            }
            Action::Mediate if mode == 3 && syscall == 62 => {
                const SYSTEMD_SIGRTMIN_POWER_OFF: u64 = 38;
                let privileged = processes
                    .view(task.virtual_id)
                    .is_ok_and(|view| view.credentials.uid == 0);
                let poweroff = privileged
                    && registers.rdi == u64::from(root_virtual.pid)
                    && registers.rsi == SYSTEMD_SIGRTMIN_POWER_OFF;
                if poweroff {
                    line(b"mediate surface=virtual-systemd-poweroff result=pending");
                    task.translated_rdi = registers.rdi;
                    registers.rdi = pid as u64;
                    task.awaiting_exit = true;
                    if ptrace(PTRACE_SETREGS, host_pid, 0, &registers as *const _ as usize) < 0
                        || ptrace(PTRACE_SYSCALL, host_pid, 0, 0) < 0
                    {
                        native_killed_or_fail(
                            instance,
                            pid,
                            host_pid,
                            b"native systemd poweroff signal failed",
                        );
                        tasks[task_index] = Some(task);
                        continue;
                    }
                } else if privileged
                    && (registers.rdi as u32 as i32) < 0
                    && matches!(registers.rsi, 1 | 9 | 15 | 18 | 19)
                {
                    let selector = registers.rdi as u32 as i32;
                    let mut selected = 0usize;
                    if matches!(registers.rsi, 18 | 19) {
                        selected = 1;
                    } else {
                        for candidate in tasks.iter().flatten() {
                            if !candidate.tracing || candidate.host_pid == host_pid {
                                continue;
                            }
                            let matches_selector = selector == -1
                                || processes.view(candidate.virtual_id).is_ok_and(|view| {
                                    view.process_group == selector.unsigned_abs()
                                });
                            if matches_selector {
                                let _ = unsafe {
                                    syscall2(SYS_KILL, candidate.host_pid, registers.rsi as usize)
                                };
                                selected += 1;
                            }
                        }
                    }
                    write_all(b"emulate surface=virtual-group-signal targets=");
                    write_u64(selected as u64);
                    write_all(b" result=");
                    write_i64(if selected == 0 { -3 } else { 0 });
                    write_all(b"\n");
                    registers.orig_rax = u64::MAX;
                    task.awaiting_exit = true;
                    task.override_exit = true;
                    task.override_result = if selected == 0 { -3 } else { 0 };
                    if ptrace(PTRACE_SETREGS, host_pid, 0, &registers as *const _ as usize) < 0
                        || ptrace(PTRACE_SYSCALL, host_pid, 0, 0) < 0
                    {
                        native_killed_or_fail(
                            instance,
                            pid,
                            host_pid,
                            b"native group signal emulation failed",
                        );
                        tasks[task_index] = Some(task);
                        continue;
                    }
                } else if privileged && registers.rdi > 0 && registers.rsi <= 64 {
                    let selected = registers.rdi as u32;
                    let target = tasks.iter().flatten().find(|candidate| {
                        candidate.tracing && candidate.virtual_id.pid == selected
                    });
                    if let Some(target) = target {
                        line(b"translate surface=virtual-task-signal result=pending");
                        task.translated_rdi = registers.rdi;
                        registers.rdi = target.host_pid as u64;
                        task.awaiting_exit = true;
                        if ptrace(PTRACE_SETREGS, host_pid, 0, &registers as *const _ as usize) < 0
                            || ptrace(PTRACE_SYSCALL, host_pid, 0, 0) < 0
                        {
                            native_killed_or_fail(
                                instance,
                                pid,
                                host_pid,
                                b"native task signal translation failed",
                            );
                            tasks[task_index] = Some(task);
                            continue;
                        }
                    } else {
                        line(b"deny result=-3 reason=unknown-virtual-signal-target");
                        registers.orig_rax = u64::MAX;
                        task.awaiting_exit = true;
                        task.override_exit = true;
                        task.override_result = -3;
                        if ptrace(PTRACE_SETREGS, host_pid, 0, &registers as *const _ as usize) < 0
                            || ptrace(PTRACE_SYSCALL, host_pid, 0, 0) < 0
                        {
                            native_fail(
                                instance,
                                pid,
                                b"native unknown signal target denial failed",
                            );
                        }
                    }
                } else {
                    line(b"deny result=-1 reason=invalid-virtual-signal");
                    registers.orig_rax = u64::MAX;
                    task.awaiting_exit = true;
                    task.override_exit = true;
                    task.override_result = -EPERM;
                    if ptrace(PTRACE_SETREGS, host_pid, 0, &registers as *const _ as usize) < 0
                        || ptrace(PTRACE_SYSCALL, host_pid, 0, 0) < 0
                    {
                        native_killed_or_fail(
                            instance,
                            pid,
                            host_pid,
                            b"native virtual signal denial failed",
                        );
                        tasks[task_index] = Some(task);
                        continue;
                    }
                }
            }
            Action::Mediate if mode == 3 && syscall == ginux_core::SYS_PIDFD_SEND_SIGNAL => {
                let target_host_pid = native_pidfd_host_target(host_pid, registers.rdi as usize);
                let managed_target = target_host_pid.is_some_and(|selected| {
                    tasks
                        .iter()
                        .flatten()
                        .any(|candidate| candidate.host_pid == selected)
                });
                let allowed = managed_target
                    && registers.rsi <= 64
                    && registers.rdx == 0
                    && registers.r10 == 0;
                if allowed && registers.rsi == 18 {
                    line(b"emulate surface=virtual-pidfd-signal result=0");
                    registers.orig_rax = u64::MAX;
                    task.awaiting_exit = true;
                    task.override_exit = true;
                    task.override_result = 0;
                    if ptrace(PTRACE_SETREGS, host_pid, 0, &registers as *const _ as usize) < 0
                        || ptrace(PTRACE_SYSCALL, host_pid, 0, 0) < 0
                    {
                        native_killed_or_fail(
                            instance,
                            pid,
                            host_pid,
                            b"native pidfd continue emulation failed",
                        );
                        tasks[task_index] = Some(task);
                        continue;
                    }
                } else if allowed {
                    line(b"mediate surface=virtual-pidfd-signal result=pending");
                    task.awaiting_exit = true;
                    if ptrace(PTRACE_SYSCALL, host_pid, 0, 0) < 0 {
                        native_killed_or_fail(
                            instance,
                            pid,
                            host_pid,
                            b"native pidfd signal resume failed",
                        );
                        tasks[task_index] = Some(task);
                        continue;
                    }
                } else {
                    line(b"deny result=-1 reason=invalid-virtual-pidfd-signal");
                    registers.orig_rax = u64::MAX;
                    task.awaiting_exit = true;
                    task.override_exit = true;
                    task.override_result = -EPERM;
                    if ptrace(PTRACE_SETREGS, host_pid, 0, &registers as *const _ as usize) < 0
                        || ptrace(PTRACE_SYSCALL, host_pid, 0, 0) < 0
                    {
                        native_killed_or_fail(
                            instance,
                            pid,
                            host_pid,
                            b"native pidfd signal denial failed",
                        );
                        tasks[task_index] = Some(task);
                        continue;
                    }
                }
            }
            Action::Mediate
                if mode == 3
                    && syscall == 59
                    && tracee_decimal_fd_path(host_pid, registers.rdi as usize) =>
            {
                let executor = b"/usr/lib/systemd/systemd-executor\0";
                if task
                    .path_call
                    .install_translated_c_string(host_pid, 0, executor, &mut registers)
                    .is_err()
                {
                    native_refuse_replay(&mut task, &mut registers);
                }
                write_all(b"translate surface=immutable-systemd-executor result=pending\n");
                task.awaiting_exit = true;
                if ptrace(PTRACE_SETREGS, host_pid, 0, &registers as *const _ as usize) < 0
                    || ptrace(PTRACE_SYSCALL, host_pid, 0, 0) < 0
                {
                    native_killed_or_fail(
                        instance,
                        pid,
                        host_pid,
                        b"native executor resume failed",
                    );
                    tasks[task_index] = Some(task);
                    continue;
                }
            }
            // Only a descriptor tracked as the console has the virtual
            // console's status. Any other one, a standard stream included,
            // gets the kernel's answer: a pipe duplicated onto 1 is a FIFO,
            // and a closed descriptor is EBADF (git checks fstat(1) before
            // closing a stdout that pack-objects already closed).
            Action::Mediate
                if mode == 3
                    && syscall == 5
                    && native_fd_contains(
                        &descriptor_tables[task.descriptor_table].console_fds,
                        registers.rdi as u32 as usize,
                    ) =>
            {
                let stat = virtual_console_stat();
                let allowed = write_tracee_bytes(host_pid, registers.rsi as usize, &stat);
                write_all(b"emulate surface=virtual-console-stat result=");
                write_i64(if allowed { 0 } else { -EPERM });
                write_all(b"\n");
                registers.orig_rax = u64::MAX;
                task.awaiting_exit = true;
                task.override_exit = true;
                task.override_result = if allowed { 0 } else { -EPERM };
                if ptrace(PTRACE_SETREGS, host_pid, 0, &registers as *const _ as usize) < 0
                    || ptrace(PTRACE_SYSCALL, host_pid, 0, 0) < 0
                {
                    native_killed_or_fail(
                        instance,
                        pid,
                        host_pid,
                        b"native virtual console fstat failed",
                    );
                    tasks[task_index] = Some(task);
                    continue;
                }
            }
            Action::Mediate
                if mode == 3
                    && syscall == 262
                    && tracee_string_equals(host_pid, registers.rsi as usize, b"/dev/console") =>
            {
                let stat = virtual_console_stat();
                let allowed = write_tracee_bytes(host_pid, registers.rdx as usize, &stat);
                write_all(b"emulate surface=virtual-console-stat result=");
                write_i64(if allowed { 0 } else { -EPERM });
                write_all(b"\n");
                registers.orig_rax = u64::MAX;
                task.awaiting_exit = true;
                task.override_exit = true;
                task.override_result = if allowed { 0 } else { -EPERM };
                if ptrace(PTRACE_SETREGS, host_pid, 0, &registers as *const _ as usize) < 0
                    || ptrace(PTRACE_SYSCALL, host_pid, 0, 0) < 0
                {
                    native_killed_or_fail(
                        instance,
                        pid,
                        host_pid,
                        b"native virtual console stat failed",
                    );
                    tasks[task_index] = Some(task);
                    continue;
                }
            }
            Action::Mediate
                if mode == 3
                    && syscall == 16
                    && registers.rdi as i64
                        == descriptor_tables[task.descriptor_table].console_fd
                    && registers.rsi == 21_505 =>
            {
                line(b"mediate surface=virtual-console-termios result=pending");
                task.awaiting_exit = true;
                if ptrace(PTRACE_SYSCALL, host_pid, 0, 0) < 0 {
                    native_killed_or_fail(
                        instance,
                        pid,
                        host_pid,
                        b"native virtual console termios failed",
                    );
                    tasks[task_index] = Some(task);
                    continue;
                }
            }
            Action::Mediate
                if mode == 3
                    && syscall == 16
                    && native_fd_contains(
                        &descriptor_tables[task.descriptor_table].console_fds,
                        registers.rdi as usize,
                    )
                    && registers.rsi == TIOCSCTTY =>
            {
                let task_view = processes.view(task.virtual_id).unwrap_or_else(|_| {
                    native_fail(instance, pid, b"native controlling terminal view failed")
                });
                pid_map.set_foreground_group(task_view.process_group);
                write_all(b"emulate surface=virtual-console-control result=0\n");
                registers.orig_rax = u64::MAX;
                task.awaiting_exit = true;
                task.override_exit = true;
                task.override_result = 0;
                if ptrace(PTRACE_SETREGS, host_pid, 0, &registers as *const _ as usize) < 0
                    || ptrace(PTRACE_SYSCALL, host_pid, 0, 0) < 0
                {
                    native_killed_or_fail(
                        instance,
                        pid,
                        host_pid,
                        b"native virtual console control failed",
                    );
                    tasks[task_index] = Some(task);
                    continue;
                }
            }
            Action::Mediate
                if mode == 3
                    && syscall == 16
                    && native_fd_contains(
                        &descriptor_tables[task.descriptor_table].console_fds,
                        registers.rdi as usize,
                    )
                    && matches!(registers.rsi, TIOCGPGRP | TIOCSPGRP) =>
            {
                let task_view = processes.view(task.virtual_id).unwrap_or_else(|_| {
                    native_fail(instance, pid, b"native job control view failed")
                });
                let allowed = if registers.rsi == TIOCGPGRP {
                    write_tracee_bytes(
                        host_pid,
                        registers.rdx as usize,
                        &pid_map.foreground_group().to_ne_bytes(),
                    )
                } else {
                    read_tracee_u32(host_pid, registers.rdx as usize).is_some_and(|group| {
                        if task_view.session != 0
                            && processes
                                .process_group_in_session(task.virtual_id, group)
                                .unwrap_or(false)
                        {
                            pid_map.set_foreground_group(group);
                            true
                        } else {
                            false
                        }
                    })
                };
                write_all(b"emulate surface=virtual-console-job-control result=");
                write_i64(if allowed { 0 } else { -EPERM });
                write_all(b"\n");
                registers.orig_rax = u64::MAX;
                task.awaiting_exit = true;
                task.override_exit = true;
                task.override_result = if allowed { 0 } else { -EPERM };
                if ptrace(PTRACE_SETREGS, host_pid, 0, &registers as *const _ as usize) < 0
                    || ptrace(PTRACE_SYSCALL, host_pid, 0, 0) < 0
                {
                    native_killed_or_fail(
                        instance,
                        pid,
                        host_pid,
                        b"native virtual console job control failed",
                    );
                    tasks[task_index] = Some(task);
                    continue;
                }
            }
            Action::Mediate if mode == 3 && syscall == 32 => {
                line(b"mediate surface=managed-descriptor-dup result=pending");
                task.pending_socket_duplicate = native_socket_object_index(
                    &descriptor_tables[task.descriptor_table],
                    registers.rdi,
                )
                .map_or(-1, |object| object as i16 + 1);
                task.pending_socket_cloexec = false;
                task.pending_console_duplicate = if native_fd_contains(
                    &descriptor_tables[task.descriptor_table].console_fds,
                    registers.rdi as u32 as usize,
                ) {
                    1
                } else {
                    -1
                };
                task.pending_console_cloexec = false;
                task.awaiting_exit = true;
                if ptrace(PTRACE_SYSCALL, host_pid, 0, 0) < 0 {
                    native_killed_or_fail(
                        instance,
                        pid,
                        host_pid,
                        b"native managed descriptor dup failed",
                    );
                    tasks[task_index] = Some(task);
                    continue;
                }
            }
            Action::Mediate if mode == 3 && syscall == 292 && registers.rdx & !0x8_0000 == 0 => {
                line(b"mediate surface=managed-descriptor-dup result=pending");
                task.pending_socket_duplicate = native_socket_object_index(
                    &descriptor_tables[task.descriptor_table],
                    registers.rdi,
                )
                .map_or(-1, |object| object as i16 + 1);
                task.pending_socket_cloexec = registers.rdx & O_CLOEXEC != 0;
                task.pending_console_duplicate = if native_fd_contains(
                    &descriptor_tables[task.descriptor_table].console_fds,
                    registers.rdi as u32 as usize,
                ) {
                    1
                } else {
                    -1
                };
                task.pending_console_cloexec = registers.rdx & O_CLOEXEC != 0;
                task.awaiting_exit = true;
                if ptrace(PTRACE_SYSCALL, host_pid, 0, 0) < 0 {
                    native_killed_or_fail(
                        instance,
                        pid,
                        host_pid,
                        b"native managed descriptor dup3 failed",
                    );
                    tasks[task_index] = Some(task);
                    continue;
                }
            }
            Action::Mediate if mode == 3 && syscall == 292 => {
                line(b"emulate surface=managed-descriptor-dup result=-22");
                registers.orig_rax = u64::MAX;
                task.awaiting_exit = true;
                task.override_exit = true;
                task.override_result = -EINVAL;
                if ptrace(PTRACE_SETREGS, host_pid, 0, &registers as *const _ as usize) < 0
                    || ptrace(PTRACE_SYSCALL, host_pid, 0, 0) < 0
                {
                    native_killed_or_fail(
                        instance,
                        pid,
                        host_pid,
                        b"native invalid dup3 flags denial failed",
                    );
                    tasks[task_index] = Some(task);
                    continue;
                }
            }
            Action::Mediate if mode == 3 && syscall == 33 => {
                line(b"mediate surface=managed-descriptor-dup result=pending");
                // dup2 onto the same descriptor changes nothing, not even
                // its close-on-exec flag.
                task.pending_socket_duplicate = if registers.rdi as u32 == registers.rsi as u32 {
                    0
                } else {
                    native_socket_object_index(
                        &descriptor_tables[task.descriptor_table],
                        registers.rdi,
                    )
                    .map_or(-1, |object| object as i16 + 1)
                };
                task.pending_socket_cloexec = false;
                task.pending_console_duplicate = if registers.rdi as u32 == registers.rsi as u32 {
                    0
                } else if native_fd_contains(
                    &descriptor_tables[task.descriptor_table].console_fds,
                    registers.rdi as u32 as usize,
                ) {
                    1
                } else {
                    -1
                };
                task.pending_console_cloexec = false;
                task.awaiting_exit = true;
                if ptrace(PTRACE_SYSCALL, host_pid, 0, 0) < 0 {
                    native_killed_or_fail(
                        instance,
                        pid,
                        host_pid,
                        b"native managed descriptor dup2 failed",
                    );
                    tasks[task_index] = Some(task);
                    continue;
                }
            }
            Action::Mediate
                if mode == 3
                    && syscall == SYS_FCNTL
                    && matches!(registers.rsi as u32 as u64, F_DUPFD | F_DUPFD_CLOEXEC) =>
            {
                line(b"mediate surface=managed-descriptor-fcntl-dup result=pending");
                task.pending_socket_duplicate = native_socket_object_index(
                    &descriptor_tables[task.descriptor_table],
                    registers.rdi,
                )
                .map_or(-1, |object| object as i16 + 1);
                task.pending_socket_cloexec = registers.rsi as u32 as u64 == F_DUPFD_CLOEXEC;
                task.pending_console_duplicate = if native_fd_contains(
                    &descriptor_tables[task.descriptor_table].console_fds,
                    registers.rdi as u32 as usize,
                ) {
                    1
                } else {
                    -1
                };
                task.pending_console_cloexec = registers.rsi as u32 as u64 == F_DUPFD_CLOEXEC;
                task.awaiting_exit = true;
                if ptrace(PTRACE_SYSCALL, host_pid, 0, 0) < 0 {
                    native_killed_or_fail(
                        instance,
                        pid,
                        host_pid,
                        b"native managed descriptor fcntl dup failed",
                    );
                    tasks[task_index] = Some(task);
                    continue;
                }
            }
            Action::Mediate
                if mode == 3
                    && syscall == SYS_WRITE
                    && native_fd_contains(&task.cgroup_procs_fds, registers.rdi as usize)
                    && registers.rsi != 0
                    && registers.rdx > 0
                    && registers.rdx <= 64 * 1024 =>
            {
                line(b"emulate surface=virtual-cgroup-membership result=pending");
                registers.orig_rax = u64::MAX;
                task.awaiting_exit = true;
                task.override_exit = true;
                task.override_result = registers.rdx as i64;
                if ptrace(PTRACE_SETREGS, host_pid, 0, &registers as *const _ as usize) < 0
                    || ptrace(PTRACE_SYSCALL, host_pid, 0, 0) < 0
                {
                    native_killed_or_fail(
                        instance,
                        pid,
                        host_pid,
                        b"native cgroup membership emulation failed",
                    );
                    tasks[task_index] = Some(task);
                    continue;
                }
            }
            Action::Mediate
                if mode == 3
                    && matches!(syscall, 1 | 20)
                    && registers.rdi as i64
                        == descriptor_tables[task.descriptor_table].console_fd
                    && ((syscall == 1 && registers.rdx <= 4096)
                        || (syscall == 20 && registers.rdx <= 16)) =>
            {
                line(b"mediate surface=virtual-console result=pending");
                task.awaiting_exit = true;
                if ptrace(PTRACE_SYSCALL, host_pid, 0, 0) < 0 {
                    native_killed_or_fail(
                        instance,
                        pid,
                        host_pid,
                        b"native virtual console write failed",
                    );
                    tasks[task_index] = Some(task);
                    continue;
                }
            }
            Action::Mediate
                if mode == 3
                    && syscall == 137
                    && (tracee_string_equals(host_pid, registers.rdi as usize, b"/proc")
                        || tracee_string_equals(host_pid, registers.rdi as usize, b"/proc/")
                        || tracee_string_equals(
                            host_pid,
                            registers.rdi as usize,
                            b"/sys/fs/cgroup",
                        )
                        || tracee_string_equals(
                            host_pid,
                            registers.rdi as usize,
                            b"/sys/fs/cgroup/",
                        )) =>
            {
                let mut statfs = [0u8; 120];
                let procfs = tracee_string_equals(host_pid, registers.rdi as usize, b"/proc")
                    || tracee_string_equals(host_pid, registers.rdi as usize, b"/proc/");
                statfs[..8].copy_from_slice(
                    &(if procfs { 0x9fa0u64 } else { 0x6367_7270u64 }).to_ne_bytes(),
                );
                statfs[8..16].copy_from_slice(&4096u64.to_ne_bytes());
                statfs[64..72].copy_from_slice(&255u64.to_ne_bytes());
                statfs[72..80].copy_from_slice(&4096u64.to_ne_bytes());
                let allowed = write_tracee_bytes(host_pid, registers.rsi as usize, &statfs);
                write_all(if procfs {
                    b"emulate surface=virtual-procfs result="
                } else {
                    b"emulate surface=virtual-cgroup result="
                });
                write_i64(if allowed { 0 } else { -EPERM });
                write_all(b"\n");
                registers.orig_rax = u64::MAX;
                task.awaiting_exit = true;
                task.override_exit = true;
                task.override_result = if allowed { 0 } else { -EPERM };
                if ptrace(PTRACE_SETREGS, host_pid, 0, &registers as *const _ as usize) < 0
                    || ptrace(PTRACE_SYSCALL, host_pid, 0, 0) < 0
                {
                    native_killed_or_fail(
                        instance,
                        pid,
                        host_pid,
                        b"native virtual cgroup statfs failed",
                    );
                    tasks[task_index] = Some(task);
                    continue;
                }
            }
            Action::Mediate if mode == 3 && syscall == 138 => {
                let virtual_path = native_virtual_kernel_fd(
                    &virtual_kernel_fds,
                    virtual_owner,
                    registers.rdi as i64,
                )
                .map(|entry| &entry.path[..entry.path_len]);
                let mut target = [0u8; NATIVE_PATH_MAX];
                let target_len = if virtual_path.is_none() {
                    native_fd_instance_target(host_pid, registers.rdi as usize, &mut target)
                } else {
                    None
                };
                let target_path =
                    virtual_path.or_else(|| target_len.map(|length| &target[..length]));
                let fs_type = target_path.and_then(|path| {
                    if path == b"/proc" || path.starts_with(b"/proc/") {
                        Some(0x9fa0u64)
                    } else if path == b"/sys/fs/cgroup" || path.starts_with(b"/sys/fs/cgroup/") {
                        Some(0x6367_7270u64)
                    } else if path.starts_with(b"/") {
                        // The descriptor resolver above proves that this
                        // object is below the tracee's chroot. Return a
                        // stable generic filesystem view rather than
                        // leaking host mount identity or passing the
                        // request through to the host.
                        Some(0xef53u64)
                    } else {
                        None
                    }
                });
                let Some(fs_type) = fs_type else {
                    line(b"deny result=-1 reason=non-virtual-fstatfs");
                    registers.orig_rax = u64::MAX;
                    task.awaiting_exit = true;
                    task.override_exit = true;
                    task.override_result = -EPERM;
                    if ptrace(PTRACE_SETREGS, host_pid, 0, &registers as *const _ as usize) < 0
                        || ptrace(PTRACE_SYSCALL, host_pid, 0, 0) < 0
                    {
                        native_killed_or_fail(
                            instance,
                            pid,
                            host_pid,
                            b"native invalid fstatfs denial failed",
                        );
                        tasks[task_index] = Some(task);
                        continue;
                    }
                    tasks[task_index] = Some(task);
                    continue;
                };
                let mut statfs = [0u8; 120];
                statfs[..8].copy_from_slice(&fs_type.to_ne_bytes());
                statfs[8..16].copy_from_slice(&4096u64.to_ne_bytes());
                statfs[64..72].copy_from_slice(&255u64.to_ne_bytes());
                statfs[72..80].copy_from_slice(&4096u64.to_ne_bytes());
                let allowed = write_tracee_bytes(host_pid, registers.rsi as usize, &statfs);
                write_all(match fs_type {
                    0x9fa0 => b"emulate surface=virtual-procfs result=",
                    0x6367_7270 => b"emulate surface=virtual-cgroup result=",
                    _ => b"emulate surface=instance-filesystem result=",
                });
                write_i64(if allowed { 0 } else { -EPERM });
                write_all(b"\n");
                registers.orig_rax = u64::MAX;
                task.awaiting_exit = true;
                task.override_exit = true;
                task.override_result = if allowed { 0 } else { -EPERM };
                if ptrace(PTRACE_SETREGS, host_pid, 0, &registers as *const _ as usize) < 0
                    || ptrace(PTRACE_SYSCALL, host_pid, 0, 0) < 0
                {
                    native_killed_or_fail(
                        instance,
                        pid,
                        host_pid,
                        b"native virtual fstatfs failed",
                    );
                    tasks[task_index] = Some(task);
                    continue;
                }
            }
            Action::Mediate
                if mode == 3
                    && syscall == 3
                    && native_fd_contains(&task.cgroup_procs_fds, registers.rdi as usize) =>
            {
                native_fd_clear(&mut task.cgroup_procs_fds, registers.rdi as usize);
                line(b"mediate surface=virtual-cgroup result=pending");
                task.awaiting_exit = true;
                if ptrace(PTRACE_SYSCALL, host_pid, 0, 0) < 0 {
                    native_killed_or_fail(
                        instance,
                        pid,
                        host_pid,
                        b"native cgroup descriptor close failed",
                    );
                    tasks[task_index] = Some(task);
                    continue;
                }
            }
            Action::Mediate
                if mode == 3
                    && syscall == 3
                    && registers.rdi as u32 as usize == INSTANCE_NULL_FD =>
            {
                line(b"mediate surface=virtual-device result=protected");
                registers.orig_rax = u64::MAX;
                task.awaiting_exit = true;
                task.override_exit = true;
                task.override_result = 0;
                if ptrace(PTRACE_SETREGS, host_pid, 0, &registers as *const _ as usize) < 0
                    || ptrace(PTRACE_SYSCALL, host_pid, 0, 0) < 0
                {
                    native_killed_or_fail(
                        instance,
                        pid,
                        host_pid,
                        b"native protected device close failed",
                    );
                    tasks[task_index] = Some(task);
                    continue;
                }
            }
            Action::Mediate
                if mode == 3
                    && syscall == 3
                    && registers.rdi as u32 as usize == INSTANCE_CONSOLE_FD =>
            {
                line(b"mediate surface=virtual-console result=protected");
                registers.orig_rax = u64::MAX;
                task.awaiting_exit = true;
                task.override_exit = true;
                task.override_result = 0;
                if ptrace(PTRACE_SETREGS, host_pid, 0, &registers as *const _ as usize) < 0
                    || ptrace(PTRACE_SYSCALL, host_pid, 0, 0) < 0
                {
                    native_killed_or_fail(
                        instance,
                        pid,
                        host_pid,
                        b"native protected console close failed",
                    );
                    tasks[task_index] = Some(task);
                    continue;
                }
            }
            Action::Mediate
                if mode == 3 && syscall == 3 && registers.rdi as i64 == task.mountinfo_fd =>
            {
                task.mountinfo_fd = -1;
                line(b"mediate surface=virtual-mount-watch result=pending");
                task.awaiting_exit = true;
                if ptrace(PTRACE_SYSCALL, host_pid, 0, 0) < 0 {
                    native_killed_or_fail(
                        instance,
                        pid,
                        host_pid,
                        b"native mount watch close failed",
                    );
                    tasks[task_index] = Some(task);
                    continue;
                }
            }
            Action::Mediate
                if mode == 3
                    && syscall == 3
                    && native_fd_contains(
                        &descriptor_tables[task.descriptor_table].pipe_fds,
                        registers.rdi as u32 as usize,
                    ) =>
            {
                line(b"mediate surface=task-pipe result=pending");
                task.awaiting_exit = true;
                if ptrace(PTRACE_SYSCALL, host_pid, 0, 0) < 0 {
                    native_killed_or_fail(
                        instance,
                        pid,
                        host_pid,
                        b"native task pipe close failed",
                    );
                    tasks[task_index] = Some(task);
                    continue;
                }
            }
            Action::Mediate
                if mode == 3
                    && matches!(syscall, 2 | 257)
                    && (tracee_string_equals(
                        host_pid,
                        if syscall == 2 {
                            registers.rdi as usize
                        } else {
                            registers.rsi as usize
                        },
                        b"/dev/null",
                    ) || tracee_string_equals(
                        host_pid,
                        if syscall == 2 {
                            registers.rdi as usize
                        } else {
                            registers.rsi as usize
                        },
                        b"/dev/console",
                    ) || tracee_string_equals(
                        host_pid,
                        if syscall == 2 {
                            registers.rdi as usize
                        } else {
                            registers.rsi as usize
                        },
                        b"/dev/tty",
                    )) =>
            {
                let path_address = if syscall == 2 {
                    registers.rdi as usize
                } else {
                    registers.rsi as usize
                };
                let null_device = tracee_string_equals(host_pid, path_address, b"/dev/null");
                let source = if null_device {
                    INSTANCE_NULL_FD
                } else {
                    INSTANCE_CONSOLE_FD
                };
                let flags = if syscall == 2 {
                    registers.rsi
                } else {
                    registers.rdx
                };
                task.pending_console_open = !null_device;
                task.pending_console_cloexec = flags & O_CLOEXEC != 0;
                line(b"mediate surface=virtual-device result=pending");
                task.pending_device_arguments = Some(task.path_call.caller_arguments(&registers));
                // The open becomes a copy of the instance device descriptor.
                // Of its flags only close-on-exec belongs to the new
                // descriptor rather than to the device's shared open file,
                // so the copy carries it; F_DUPFD from 0 takes the lowest
                // free number, as dup and open do.
                if task.pending_console_cloexec {
                    registers.orig_rax = SYS_FCNTL;
                    registers.rsi = F_DUPFD_CLOEXEC;
                    registers.rdx = 0;
                } else {
                    registers.orig_rax = SYS_DUP_HOST as u64;
                }
                registers.rdi = source as u64;
                task.awaiting_exit = true;
                if ptrace(PTRACE_SETREGS, host_pid, 0, &registers as *const _ as usize) < 0
                    || ptrace(PTRACE_SYSCALL, host_pid, 0, 0) < 0
                {
                    native_killed_or_fail(
                        instance,
                        pid,
                        host_pid,
                        b"native virtual device open failed",
                    );
                    tasks[task_index] = Some(task);
                    continue;
                }
            }
            Action::Mediate if mode == 3 && matches!(syscall, SYS_PIPE | SYS_PIPE2) => {
                line(b"mediate surface=task-pipe result=pending");
                task.pipefd_address = registers.rdi as usize;
                task.awaiting_exit = true;
                if ptrace(PTRACE_SYSCALL, host_pid, 0, 0) < 0 {
                    native_killed_or_fail(instance, pid, host_pid, b"native pipe resume failed");
                    tasks[task_index] = Some(task);
                    continue;
                }
            }
            Action::Mediate if virtual_inotify_watch => {
                line(b"emulate surface=virtual-inotify-watch result=1");
                task.awaiting_exit = true;
                task.override_exit = true;
                task.override_result = 1;
                if !native_virtual_kernel_override(host_pid, &mut registers, 1) {
                    native_fail(
                        instance,
                        pid,
                        b"native virtual inotify watch emulation failed",
                    );
                }
            }
            Action::Mediate if mode == 3 && syscall == 254 && inotify_host_path_len.is_some() => {
                let path_len = inotify_host_path_len.unwrap_or(0);
                if task
                    .path_call
                    .install_translated_c_string(
                        host_pid,
                        1,
                        &inotify_host_path[..=path_len],
                        &mut registers,
                    )
                    .is_err()
                {
                    native_refuse_replay(&mut task, &mut registers);
                }
                line(b"translate surface=virtual-inotify-path result=pending");
                task.awaiting_exit = true;
                if ptrace(PTRACE_SETREGS, host_pid, 0, &registers as *const _ as usize) < 0
                    || ptrace(PTRACE_SYSCALL, host_pid, 0, 0) < 0
                {
                    native_killed_or_fail(instance, pid, host_pid, b"native inotify resume failed");
                    tasks[task_index] = Some(task);
                    continue;
                }
            }
            Action::Mediate
                if mode == 3
                    && syscall == 233
                    && native_virtual_kernel_fd(
                        &virtual_kernel_fds,
                        virtual_owner,
                        registers.rdx as i64,
                    )
                    .is_some()
                    && matches!(registers.rsi, 1..=3) =>
            {
                line(b"emulate surface=virtual-kernel-watch result=0");
                registers.orig_rax = u64::MAX;
                task.awaiting_exit = true;
                task.override_exit = true;
                task.override_result = 0;
                if ptrace(PTRACE_SETREGS, host_pid, 0, &registers as *const _ as usize) < 0
                    || ptrace(PTRACE_SYSCALL, host_pid, 0, 0) < 0
                {
                    native_fail(
                        instance,
                        pid,
                        b"native virtual kernel watch emulation failed",
                    );
                }
            }
            Action::Mediate
                if mode == 3
                    && syscall == ginux_core::SYS_CLOSE_RANGE
                    && registers.rdi as u32 as usize <= INSTANCE_CONSOLE_FD
                    && registers.rsi as u32 >= registers.rdi as u32
                    // Only CLOSE_RANGE_UNSHARE (2) and CLOSE_RANGE_CLOEXEC (4).
                    && registers.rdx as u32 & !6 == 0 =>
            {
                const CLOSE_RANGE_CLOEXEC: u64 = 4;
                // The kernel reads the bounds and flags as 32 bits. Its range
                // never reaches the protected descriptors: one from below
                // them stops at 239, one from them starts at 242, and one
                // within them becomes the empty range at u32::MAX, which the
                // kernel accepts and which still unshares the table. One
                // from below them that goes past 241 runs in two parts: this
                // call stops at 239, and its exit stop runs the rest from 242
                // (see NativeCloseRangeSplit).
                let requested_first = registers.rdi as u32 as u64;
                let requested_last = registers.rsi as u32 as u64;
                let (first, last) = if requested_first < INSTANCE_NULL_FD as u64 {
                    (
                        requested_first,
                        core::cmp::min(requested_last, INSTANCE_NULL_FD as u64 - 1),
                    )
                } else if requested_last > INSTANCE_CONSOLE_FD as u64 {
                    (INSTANCE_CONSOLE_FD as u64 + 1, requested_last)
                } else {
                    (u64::from(u32::MAX), u64::from(u32::MAX))
                };
                if requested_first < INSTANCE_NULL_FD as u64
                    && requested_last > INSTANCE_CONSOLE_FD as u64
                {
                    task.close_range_split =
                        NativeCloseRangeSplit::lower(&registers, requested_last);
                }
                if registers.rdx & CLOSE_RANGE_CLOEXEC == 0 {
                    task.close_range_first = first as i64;
                    task.close_range_last = last as i64;
                }
                write_all(b"mediate surface=task-close-range first=");
                write_u64(first);
                write_all(b" last=");
                write_u64(last);
                if task.close_range_split.stage == NativeCloseRangeStage::Lower {
                    write_all(b" upper-first=");
                    write_u64(task.close_range_split.upper[0]);
                    write_all(b" upper-last=");
                    write_u64(task.close_range_split.upper[1]);
                }
                write_all(b" result=pending\n");
                task.pending_device_arguments = Some([registers.rdi, registers.rsi, registers.rdx]);
                registers.rdi = first;
                registers.rsi = last;
                task.awaiting_exit = true;
                if ptrace(PTRACE_SETREGS, host_pid, 0, &registers as *const _ as usize) < 0
                    || ptrace(PTRACE_SYSCALL, host_pid, 0, 0) < 0
                {
                    native_killed_or_fail(
                        instance,
                        pid,
                        host_pid,
                        b"native close range resume failed",
                    );
                    tasks[task_index] = Some(task);
                    continue;
                }
            }
            Action::Mediate
                if mode == 3
                    && syscall == ginux_core::SYS_LINKAT
                    && registers.rdi as u32 == (-100i32) as u32
                    && registers.rdx as u32 == (-100i32) as u32
                    && registers.r8 == 0x400
                    && proc_link_source_fd.is_some()
                    && !linkat_fd_source_unlinked =>
            {
                // A descriptor whose file is outside the instance root, such
                // as an inherited standard stream, gets no name inside it:
                // EXDEV, as for a link across mounts. O_TMPFILE and unlinked
                // files under the root have an instance path and link. The
                // descriptor barrier keeps N from changing before the link.
                let result = if !matches!(linkat_fd_source_len, Some(Some(_))) {
                    -18
                } else {
                    native_link_tracee_fd_into_instance(
                        host_pid,
                        root_descriptor,
                        proc_link_source_fd.unwrap_or(usize::MAX),
                        registers.r10 as usize,
                    )
                };
                write_all(b"emulate surface=virtual-proc-fd-link result=");
                write_i64(result);
                write_all(b"\n");
                registers.orig_rax = u64::MAX;
                task.awaiting_exit = true;
                task.override_exit = true;
                task.override_result = result;
                if ptrace(PTRACE_SETREGS, host_pid, 0, &registers as *const _ as usize) < 0
                    || ptrace(PTRACE_SYSCALL, host_pid, 0, 0) < 0
                {
                    native_killed_or_fail(
                        instance,
                        pid,
                        host_pid,
                        b"native proc fd link emulation failed",
                    );
                    tasks[task_index] = Some(task);
                    continue;
                }
            }
            Action::Mediate if mode == 3 && syscall == 435 => {
                let snapshot = native_clone::Pending::snapshot(host_pid, task_index, &registers)
                    .and_then(|mut snapshot| {
                        if let Some(error) =
                            process_hooks::clone3_denial(snapshot.flags(), snapshot.exit_signal())
                        {
                            return Err(error);
                        }
                        if !bootstrap_phase
                            && native_task_limit_reached(
                                instance.config(),
                                &processes,
                                &tasks,
                                task_index,
                                snapshot.flags(),
                            )
                        {
                            return Err(-EAGAIN);
                        }
                        if snapshot.flags() & 0x2_0000_0000 != 0 {
                            let owned = native_virtual_kernel_fd(
                                &virtual_kernel_fds,
                                virtual_owner,
                                snapshot.cgroup() as i64,
                            )
                            .is_some_and(|entry| {
                                virtual_kernel_state
                                    .cgroup_directory_exists(&entry.path[..entry.path_len])
                            });
                            if !owned {
                                return Err(-EBADF);
                            }
                            snapshot.clear_cgroup();
                        }
                        Ok(snapshot)
                    });
                task.awaiting_exit = true;
                match snapshot {
                    Ok(snapshot) => {
                        task.clone_call = snapshot;
                        task.creating_task =
                            Some(NewTask::from_clone_flags(task.clone_call.flags()));
                        if !native_replay_signal_begin(host_pid, &mut task.replay_signal_mask) {
                            native_killed_or_fail(
                                instance,
                                pid,
                                host_pid,
                                b"native clone mask block failed",
                            );
                            task.clone_call = native_clone::Pending::empty();
                            task.creating_task = None;
                            tasks[task_index] = Some(task);
                            continue;
                        }
                        task.clone_call.map(&mut registers);
                        line(b"mediate surface=immutable-clone-arguments result=pending");
                    }
                    Err(error) => {
                        write_all(b"emulate surface=immutable-clone-arguments result=");
                        write_i64(error);
                        write_all(b"\n");
                        registers.orig_rax = u64::MAX;
                        task.override_exit = true;
                        task.override_result = error;
                    }
                }
                if ptrace(PTRACE_SETREGS, host_pid, 0, &registers as *const _ as usize) < 0
                    || ptrace(PTRACE_SYSCALL, host_pid, 0, 0) < 0
                {
                    native_killed_or_fail(
                        instance,
                        pid,
                        host_pid,
                        b"native clone snapshot setup failed",
                    );
                    tasks[task_index] = Some(task);
                    continue;
                }
            }
            Action::Mediate if native_arguments_allowed(host_pid, syscall, &registers, mode) => {
                if cgroup_procs_path {
                    task.pending_cgroup_procs_open = true;
                }
                if mode == 3 && matches!(syscall, 47 | 299) {
                    task.pending_recvmsg = registers.rsi as usize;
                }
                if mode == 3 && syscall == 55 && registers.rsi == 1 && registers.rdx == 17 {
                    task.pending_peercred = registers.r10 as usize;
                }
                if mode == 3 {
                    // stat, fstat, lstat, newfstatat and statx report the
                    // owner as getuid and getgid do (native_rewrite_owner).
                    // lstat (6) is not in catalog 2 and is denied before
                    // this arm there; glibc's lstat is newfstatat.
                    // Every arm sets the buffer kind: a statx with a NULL
                    // buffer arms nothing and must not leave its kind behind.
                    task.pending_statx = syscall == 332;
                    match syscall {
                        4..=6 => task.pending_stat = registers.rsi as usize,
                        262 => task.pending_stat = registers.rdx as usize,
                        332 => task.pending_stat = registers.r8 as usize,
                        _ => {}
                    }
                }
                if mode == 3 && syscall == ginux_core::SYS_PIDFD_OPEN {
                    let selected = registers.rdi as u32;
                    let target_host_pid = if selected == task.virtual_id.pid {
                        Some(task.host_pid)
                    } else {
                        tasks
                            .iter()
                            .flatten()
                            .find(|candidate| candidate.virtual_id.pid == selected)
                            .map(|candidate| candidate.host_pid)
                    };
                    let Some(target_host_pid) = target_host_pid else {
                        task.awaiting_exit = true;
                        task.override_exit = true;
                        task.override_result = -3;
                        // Finish the record before the early continue: the
                        // audit lock is released by its newline.
                        write_all(b"deny result=-3 reason=unknown-process\n");
                        registers.orig_rax = u64::MAX;
                        tasks[task_index] = Some(task);
                        if ptrace(PTRACE_SETREGS, host_pid, 0, &registers as *const _ as usize) < 0
                            || ptrace(PTRACE_SYSCALL, host_pid, 0, 0) < 0
                        {
                            native_killed_or_fail(
                                instance,
                                pid,
                                host_pid,
                                b"native invalid pidfd denial failed",
                            );
                        }
                        continue;
                    };
                    task.translated_rdi = registers.rdi;
                    registers.rdi = target_host_pid as u64;
                    if ptrace(PTRACE_SETREGS, host_pid, 0, &registers as *const _ as usize) < 0 {
                        native_killed_or_fail(
                            instance,
                            pid,
                            host_pid,
                            b"native pidfd selector translation failed",
                        );
                        tasks[task_index] = Some(task);
                        continue;
                    }
                }
                if let Some(target_len) = linkat_fd_source_len {
                    // The source the path rules judged, installed in the
                    // call's read-only replay mapping. It is absolute, so the
                    // kernel ignores olddirfd.
                    let Some(target_len) = target_len else {
                        // N's file has no instance path (a pipe, a socket, a
                        // file outside the root). Linux refuses to link it
                        // to a name on another filesystem: EXDEV.
                        write_all(b"emulate surface=virtual-proc-fd-link result=-18\n");
                        registers.orig_rax = u64::MAX;
                        task.awaiting_exit = true;
                        task.override_exit = true;
                        task.override_result = -18;
                        tasks[task_index] = Some(task);
                        if ptrace(PTRACE_SETREGS, host_pid, 0, &registers as *const _ as usize) < 0
                            || ptrace(PTRACE_SYSCALL, host_pid, 0, 0) < 0
                        {
                            native_fail(instance, pid, b"native proc fd link refusal failed");
                        }
                        continue;
                    };
                    // An inode with no remaining name (an unnamed O_TMPFILE,
                    // or a file unlinked after it was opened) cannot be
                    // linked by its instance path. The supervisor follows the
                    // tracee's own descriptor at /proc/<pid>/fd/N into the
                    // destination directory, which the policy already judged;
                    // the source stays the workload's descriptor.
                    if linkat_fd_source_unlinked && registers.r8 & 0x400 != 0 {
                        let result = native_link_unlinked_tracee_fd_into_instance(
                            host_pid,
                            root_descriptor,
                            proc_link_source_fd.unwrap_or(usize::MAX),
                            registers.rdx,
                            registers.r10 as usize,
                        );
                        write_all(b"emulate surface=virtual-proc-fd-link result=");
                        write_i64(result);
                        write_all(b"\n");
                        registers.orig_rax = u64::MAX;
                        task.awaiting_exit = true;
                        task.override_exit = true;
                        task.override_result = result;
                        tasks[task_index] = Some(task);
                        if ptrace(PTRACE_SETREGS, host_pid, 0, &registers as *const _ as usize) < 0
                            || ptrace(PTRACE_SYSCALL, host_pid, 0, 0) < 0
                        {
                            native_killed_or_fail(
                                instance,
                                pid,
                                host_pid,
                                b"native unlinked fd link emulation failed",
                            );
                        }
                        continue;
                    }
                    if task
                        .path_call
                        .install_translated_c_string(
                            host_pid,
                            1,
                            &linkat_fd_source[..=target_len],
                            &mut registers,
                        )
                        .is_err()
                    {
                        native_refuse_replay(&mut task, &mut registers);
                    }
                    if ptrace(PTRACE_SETREGS, host_pid, 0, &registers as *const _ as usize) < 0 {
                        native_killed_or_fail(
                            instance,
                            pid,
                            host_pid,
                            b"native linkat register translation failed",
                        );
                        tasks[task_index] = Some(task);
                        continue;
                    }
                }
                if mode == 3
                    && syscall == 257
                    && tracee_string_equals(
                        host_pid,
                        registers.rsi as usize,
                        b"/proc/self/mountinfo",
                    )
                {
                    task.pending_mountinfo_open = true;
                }
                if mode == 3 && syscall == 247 {
                    task.waitid_info = registers.rdx;
                    if registers.rdi == 1 && registers.rsi != 0 {
                        let selected = registers.rsi as u32;
                        let Some(target) = tasks.iter().flatten().find(|candidate| {
                            candidate.virtual_id.pid == selected
                                || candidate.host_pid == selected as usize
                        }) else {
                            task.awaiting_exit = true;
                            task.override_exit = true;
                            task.override_result = -EPERM;
                            // Finish the record before the early continue: the
                            // audit lock is released by its newline.
                            write_all(b"deny result=-");
                            write_u64(EPERM as u64);
                            write_all(b" reason=unknown-process\n");
                            registers.orig_rax = u64::MAX;
                            tasks[task_index] = Some(task);
                            if ptrace(PTRACE_SETREGS, host_pid, 0, &registers as *const _ as usize)
                                < 0
                                || ptrace(PTRACE_SYSCALL, host_pid, 0, 0) < 0
                            {
                                native_killed_or_fail(
                                    instance,
                                    pid,
                                    host_pid,
                                    b"native invalid waitid denial failed",
                                );
                            }
                            continue;
                        };
                        registers.rsi = target.host_pid as u64;
                        if ptrace(PTRACE_SETREGS, host_pid, 0, &registers as *const _ as usize) < 0
                        {
                            native_fail(
                                instance,
                                pid,
                                b"native waitid selector translation failed",
                            );
                        }
                    } else if registers.rdi == 3 {
                        // Linux consumes id_t as 32 bits, including for P_PIDFD.
                        let selected_fd = registers.rsi as u32 as usize;
                        let target_host_pid = native_pidfd_host_target(host_pid, selected_fd);
                        let managed = target_host_pid.is_some_and(|selected| {
                            tasks
                                .iter()
                                .flatten()
                                .any(|candidate| candidate.host_pid == selected)
                        });
                        if !managed {
                            task.awaiting_exit = true;
                            task.override_exit = true;
                            task.override_result = if target_host_pid.is_some() {
                                -ECHILD
                            } else {
                                -EBADF
                            };
                            // Finish the record before the early continue: the
                            // audit lock is released by its newline.
                            write_all(b"emulate surface=virtual-pidfd-wait result=");
                            write_i64(task.override_result);
                            write_all(b"\n");
                            registers.orig_rax = u64::MAX;
                            tasks[task_index] = Some(task);
                            if ptrace(PTRACE_SETREGS, host_pid, 0, &registers as *const _ as usize)
                                < 0
                                || ptrace(PTRACE_SYSCALL, host_pid, 0, 0) < 0
                            {
                                native_fail(
                                    instance,
                                    pid,
                                    b"native invalid pidfd wait denial failed",
                                );
                            }
                            continue;
                        }
                    } else if registers.rdi != 0 {
                        task.awaiting_exit = true;
                        task.override_exit = true;
                        task.override_result = -EPERM;
                        // Finish the record before the early continue: the
                        // audit lock is released by its newline.
                        write_all(b"deny result=-");
                        write_u64(EPERM as u64);
                        write_all(b" reason=unsupported-wait-id-type\n");
                        registers.orig_rax = u64::MAX;
                        tasks[task_index] = Some(task);
                        if ptrace(PTRACE_SETREGS, host_pid, 0, &registers as *const _ as usize) < 0
                            || ptrace(PTRACE_SYSCALL, host_pid, 0, 0) < 0
                        {
                            native_killed_or_fail(
                                instance,
                                pid,
                                host_pid,
                                b"native unsupported waitid denial failed",
                            );
                        }
                        continue;
                    }
                }
                if mode == 3 && syscall == 61 {
                    let selector = registers.rdi as u32 as i32;
                    if selector == -1 {
                        registers.rdi = u64::MAX;
                    } else if selector > 0 {
                        let selected = selector as u32;
                        let process = native_task_process(&processes, task.virtual_id);
                        let target = tasks.iter().flatten().find(|candidate| {
                            candidate.virtual_id.pid == selected
                                && processes
                                    .view(candidate.virtual_id)
                                    .is_ok_and(|view| view.parent == process)
                        });
                        let Some(target) = target else {
                            write_all(b"mediate surface=task-wait result=-");
                            write_u64(ECHILD as u64);
                            write_all(b"\n");
                            task.awaiting_exit = true;
                            task.override_exit = true;
                            task.override_result = -ECHILD;
                            registers.orig_rax = u64::MAX;
                            tasks[task_index] = Some(task);
                            if ptrace(PTRACE_SETREGS, host_pid, 0, &registers as *const _ as usize)
                                < 0
                                || ptrace(PTRACE_SYSCALL, host_pid, 0, 0) < 0
                            {
                                native_killed_or_fail(
                                    instance,
                                    pid,
                                    host_pid,
                                    b"native invalid wait denial failed",
                                );
                            }
                            continue;
                        };
                        task.translated_rdi = registers.rdi;
                        registers.rdi = target.host_pid as u64;
                        if ptrace(PTRACE_SETREGS, host_pid, 0, &registers as *const _ as usize) < 0
                        {
                            native_killed_or_fail(
                                instance,
                                pid,
                                host_pid,
                                b"native wait selector translation failed",
                            );
                            tasks[task_index] = Some(task);
                            continue;
                        }
                    } else {
                        write_all(b"deny result=-");
                        write_u64(ENOSYS as u64);
                        write_all(b" reason=unsupported-wait-process-group\n");
                        task.awaiting_exit = true;
                        task.override_exit = true;
                        task.override_result = -ENOSYS;
                        registers.orig_rax = u64::MAX;
                        tasks[task_index] = Some(task);
                        if ptrace(PTRACE_SETREGS, host_pid, 0, &registers as *const _ as usize) < 0
                            || ptrace(PTRACE_SYSCALL, host_pid, 0, 0) < 0
                        {
                            native_killed_or_fail(
                                instance,
                                pid,
                                host_pid,
                                b"native process-group wait denial failed",
                            );
                        }
                        continue;
                    }
                }
                if let Some(snapshot) = unix_address {
                    // The call replays the address that was judged.
                    task.network_call = snapshot;
                    if !native_replay_signal_begin(host_pid, &mut task.replay_signal_mask) {
                        native_fail(instance, pid, b"native Unix-address mask block failed");
                    }
                    task.network_call.map(&mut registers);
                    if ptrace(PTRACE_SETREGS, host_pid, 0, &registers as *const _ as usize) < 0 {
                        native_fail(instance, pid, b"native Unix-address snapshot setup failed");
                    }
                }
                write_all(b"mediate surface=");
                line(balanced_surface_name(if mode == 3 {
                    systemd_surface(syscall, shared_network)
                } else {
                    balanced_surface(syscall)
                }));
                task.awaiting_exit = true;
                if mode != 3 {
                    if let Some(result) = balanced_mediated_result(syscall) {
                        task.override_exit = true;
                        task.override_result = result;
                    }
                }
                if ptrace(PTRACE_SYSCALL, host_pid, 0, 0) < 0 {
                    native_killed_or_fail(
                        instance,
                        pid,
                        host_pid,
                        b"native mediated syscall failed",
                    );
                    tasks[task_index] = Some(task);
                    continue;
                }
            }
            Action::Mediate => {
                line(b"deny result=-1 reason=invalid-arguments");
                registers.orig_rax = u64::MAX;
                task.awaiting_exit = true;
                task.override_exit = true;
                task.override_result = -EPERM;
                if ptrace(PTRACE_SETREGS, host_pid, 0, &registers as *const _ as usize) < 0
                    || ptrace(PTRACE_SYSCALL, host_pid, 0, 0) < 0
                {
                    native_killed_or_fail(
                        instance,
                        pid,
                        host_pid,
                        b"native argument denial failed",
                    );
                    tasks[task_index] = Some(task);
                    continue;
                }
            }
            Action::Deny(errno) => {
                write_all(b"deny result=-");
                write_u64(errno as u64);
                write_all(b"\n");
                registers.orig_rax = u64::MAX;
                task.awaiting_exit = true;
                task.override_exit = true;
                task.override_result = -(errno as i64);
                if ptrace(PTRACE_SETREGS, host_pid, 0, &registers as *const _ as usize) < 0
                    || ptrace(PTRACE_SYSCALL, host_pid, 0, 0) < 0
                {
                    native_killed_or_fail(instance, pid, host_pid, b"native syscall denial failed");
                    tasks[task_index] = Some(task);
                    continue;
                }
            }
            _ => native_fail(instance, pid, b"invalid native contract decision"),
        }
        tasks[task_index] = Some(task);
    }
}

/// Follow the next part of the list of robust locks of a task held in its exit
/// stop, and let it end when the list is done. Returns whether it is. A task
/// that has been killed out of that stop is left alone: its PID may by now be
/// that of a thread that took it over with an exec.
fn native_end_task(task: &mut NativeSupervisorTask) -> bool {
    if native_stop_code(task.host_pid) != Ok(NATIVE_EXIT_STOP) {
        return true;
    }
    robust_list::replace_owner(
        task.host_pid,
        &mut task.robust_walk,
        task.virtual_id.pid,
        task.host_pid as u32,
    );
    if task.robust_walk.is_some() {
        return false;
    }
    let _ = ptrace(PTRACE_CONT, task.host_pid, 0, 0);
    true
}

/// Whether one more task would exceed `max_processes` or `max_threads`. Forks
/// and clones of other tasks that are under way count too, so simultaneous
/// calls cannot exceed a limit together.
fn native_task_limit_reached(
    config: &InstanceConfig,
    processes: &ProcessTable<128>,
    tasks: &[Option<NativeSupervisorTask>; 128],
    caller: usize,
    clone_flags: u64,
) -> bool {
    let creating = |kind| {
        tasks
            .iter()
            .enumerate()
            .filter(|(slot, task)| {
                *slot != caller && task.is_some_and(|task| task.creating_task == Some(kind))
            })
            .count()
    };
    processes.limit_reached(
        NewTask::from_clone_flags(clone_flags),
        creating(NewTask::Process),
        creating(NewTask::Thread),
        config.process_max_processes,
        config.process_max_threads,
    )
}

/// Whether three quarters of the task table are in use. The instance ends when
/// it is full, and tasks that have ended keep their places until their last
/// stops are handled. The kernel reports the first program and the newest tasks
/// first, so on a busy machine those of others could wait for ever. When the
/// table runs short they are therefore handled before the next task is created.
fn native_slots_short(processes: &ProcessTable<128>) -> bool {
    processes.active() >= 96
}

/// Let the oldest held tasks end when there are too many. After one more part
/// the rest of their robust locks stays locked.
///
/// A held task keeps its place in the task table and gives it up only some stops
/// after it was let go. So nobody is held any more once the table runs short.
fn native_let_go(
    held: &mut ginux_process::robust_list::Held,
    tasks: &mut [Option<NativeSupervisorTask>; 128],
    processes: &ProcessTable<128>,
) {
    if held.is_empty() {
        return;
    }
    let most = if native_slots_short(processes) {
        0
    } else {
        ginux_process::robust_list::HELD_LIMIT
    };
    while let Some(slot) = held.over(most) {
        if let Some(task) = tasks[slot].as_mut() {
            if !native_end_task(task) {
                task.robust_walk = None;
                let _ = ptrace(PTRACE_CONT, task.host_pid, 0, 0);
            }
        }
    }
}

/// The slot of a live thread recorded beside the leader of its group in
/// `leader_slot`; none if the task there is not a leader.
fn native_group_thread(
    tasks: &[Option<NativeSupervisorTask>; 128],
    processes: &ProcessTable<128>,
    leader_slot: usize,
) -> Option<usize> {
    let leader = tasks[leader_slot]?.virtual_id;
    tasks.iter().position(|candidate| {
        candidate.is_some_and(|candidate| {
            candidate.tracing
                && candidate.virtual_id != leader
                && processes
                    .view(candidate.virtual_id)
                    .is_ok_and(|view| view.tgid == leader.pid)
        })
    })
}

/// Drop the private snapshots of a task that died in the middle of a replay.
/// They go away with the address space. Where another task still uses that
/// space they stay there, read-only and in the reserved range, until the
/// slot's next snapshot replaces them, and nothing refers to them any more.
fn native_abandon_snapshots(
    slot: usize,
    task: &mut NativeSupervisorTask,
    paths: &mut u128,
    networks: &mut u128,
    clones: &mut u128,
) {
    if task.path_call.phase != native_path::Phase::Idle {
        *paths |= 1u128 << task.path_snapshot_slot;
        task.path_call = native_path::Pending::empty();
    }
    if task.network_call.phase != native_network::Phase::Idle {
        *networks |= 1u128 << slot;
        task.network_call = native_network::Pending::empty();
    }
    if task.clone_call.phase != native_clone::Phase::Idle {
        *clones |= 1u128 << slot;
        task.clone_call = native_clone::Pending::empty();
    }
}

/// Release what a task that never runs again still holds: its filesystem
/// lease, its descriptor barrier, its deferred stop and, unless another task
/// uses it, its descriptor table. Returns false when the lease was lost.
#[allow(clippy::too_many_arguments)]
fn native_release_task(
    slot: usize,
    task: &mut NativeSupervisorTask,
    tasks: &[Option<NativeSupervisorTask>; 128],
    deferred_stops: &mut [i32; 128],
    filesystem_barrier: &mut ginux_fs_policy::namespace_commit::Barrier,
    descriptor_tables: &mut [NativeDescriptorTable; 128],
    socket_objects: &mut [NativeSocketObject; NATIVE_SOCKET_OBJECT_LIMIT],
    virtual_fds: &mut [NativeVirtualKernelFd; NATIVE_VIRTUAL_KERNEL_FD_LIMIT],
) -> bool {
    if !filesystem_barrier.release(slot, task.host_pid, task.filesystem_lease) {
        return false;
    }
    task.filesystem_lease = ginux_fs_policy::namespace_commit::Lease::None;
    task.filesystem_wait = ginux_fs_policy::namespace_commit::Lease::None;
    let virtual_owner = native_virtual_fd_owner(task.descriptor_table);
    if task.pending_virtual_duplicate {
        native_virtual_kernel_settle(virtual_fds, virtual_owner, -EBADF);
        task.pending_virtual_duplicate = false;
    }
    if task.descriptor_barrier != usize::MAX {
        let barrier = task.descriptor_barrier;
        if descriptor_tables[barrier].mutation_owner == task.host_pid {
            descriptor_tables[barrier].mutation_owner = 0;
        }
        task.descriptor_barrier = usize::MAX;
    }
    // A stop deferred for this task must never be replayed: not on the dead
    // task, and not on the next task in its slot.
    deferred_stops[slot] = 0;
    if !tasks.iter().enumerate().any(|(index, candidate)| {
        index != slot
            && candidate.is_some_and(|candidate| {
                candidate.tracing && candidate.descriptor_table == task.descriptor_table
            })
    }) {
        native_socket_release_table(&descriptor_tables[task.descriptor_table], socket_objects);
        native_virtual_kernel_clear_owner(virtual_fds, virtual_owner);
        descriptor_tables[task.descriptor_table] = EMPTY_NATIVE_DESCRIPTOR_TABLE;
    }
    true
}

fn native_clone_start_child(task: &mut NativeSupervisorTask) -> Option<()> {
    if task.clone_call.phase != native_clone::Phase::Child {
        return Some(());
    }
    let mut registers = core::mem::MaybeUninit::<UserRegs>::uninit();
    let read = ptrace(
        PTRACE_GETREGS,
        task.host_pid,
        0,
        registers.as_mut_ptr() as usize,
    );
    if read == -ESRCH as isize {
        // Killed in its first stop: it never runs.
        return Some(());
    }
    if read < 0 {
        return None;
    }
    let mut registers = unsafe { registers.assume_init() };
    if task.clone_call.shares_address_space() {
        task.clone_call.start_shared(&mut registers);
    } else {
        if !native_replay_signal_begin(task.host_pid, &mut task.replay_signal_mask) {
            return None;
        }
        task.clone_call.unmap(&mut registers, 0);
    }
    if ptrace(
        PTRACE_SETREGS,
        task.host_pid,
        0,
        &registers as *const _ as usize,
    ) < 0
    {
        return None;
    }
    Some(())
}

/// Bootstrap opens the instance root and establishes tracing while privileged.
/// Once the tracee is stopped under `PTRACE_O_EXITKILL`, the supervisor needs
/// only stdio, the optional controller channel (fd 10), its already-open
/// instance-root descriptor, and the result file `native_result::open`
/// created (kept below 256, never 10). Drop every other inherited descriptor,
/// host root identity, supplementary group, and privilege-gain path before
/// resuming any managed instruction.
fn reduce_native_supervisor_authority(
    instance: &mut Instance,
    pid: usize,
    root_descriptor: usize,
    preserved_descriptor: usize,
) {
    let result_descriptor = native_result::descriptor();
    let mut descriptor = 3usize;
    while descriptor < 256 {
        if descriptor != root_descriptor
            && descriptor != preserved_descriptor
            && descriptor != result_descriptor
            && descriptor != 10
        {
            let _ = unsafe { syscall1(SYS_CLOSE_HOST, descriptor) };
        }
        descriptor += 1;
    }
    let _ = unsafe { syscall3(SYS_CLOSE_RANGE_HOST, 256, u32::MAX as usize, 0) };

    let host_identity = managed_host_identity();
    if host_identity.drop_root
        && (unsafe { syscall2(SYS_SETGROUPS, 0, 0) } < 0
            || unsafe { syscall1(SYS_SETGID, host_identity.gid) } < 0
            || unsafe { syscall1(SYS_SETUID, host_identity.uid) } < 0)
    {
        native_fail(
            instance,
            pid,
            b"native supervisor identity reduction failed",
        );
    }
    // A namespaced root keeps its uid, and with it the namespaced capability
    // set the line below promises is gone.
    if !drop_capabilities() {
        native_fail(instance, pid, b"native supervisor capability drop failed");
    }
    if unsafe { syscall5(SYS_PRCTL, PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) } < 0 {
        native_fail(instance, pid, b"native supervisor no-new-privileges failed");
    }
    write_all(b"GINUX_NATIVE_AUTHORITY: supervisor-uid=");
    write_u64(host_identity.uid as u64);
    write_all(b" supervisor-gid=");
    write_u64(host_identity.gid as u64);
    line(b" capabilities=none no-new-privileges=1 inherited-fds=bounded root=instance-only");
}

fn native_identity_result(syscall: u64, mode: usize) -> Option<i64> {
    if mode == 3 {
        match syscall {
            SYS_GETPID | ginux_core::SYS_GETTID => Some(1),
            ginux_core::SYS_GETPPID => Some(0),
            ginux_core::SYS_GETPGRP => Some(1),
            _ => balanced_identity_result(syscall),
        }
    } else {
        balanced_identity_result(syscall)
    }
}

fn virtual_credential_target(current: u32, values: &[u64]) -> Option<u32> {
    let mut target = None;
    for value in values {
        if *value == u64::MAX || *value == u64::from(u32::MAX) {
            continue;
        }
        let value = u32::try_from(*value).ok()?;
        if target.is_some_and(|selected| selected != value) {
            return None;
        }
        target = Some(value);
    }
    Some(target.unwrap_or(current))
}

/// The result Ginux returns, without running the call, for a call that
/// would replace or mark close-on-exec the protected null or console
/// descriptor (close and close_range are handled where they are mediated).
/// The kernel reads descriptors and commands as 32 bits. As with close,
/// marking one close-on-exec only seems to succeed. A duplicate onto one
/// fails with EPERM: the number is a valid descriptor, and Ginux refuses to
/// replace it because it holds the instance's own null device or console.
/// Where it is applied, a duplicate from a closed source fails with EBADF
/// first, as on Linux.
fn native_protected_descriptor_result(syscall: u64, registers: &UserRegs) -> Option<i64> {
    let protected = |fd: u64| matches!(fd as u32 as usize, INSTANCE_NULL_FD | INSTANCE_CONSOLE_FD);
    match syscall {
        // dup2 onto itself changes nothing, and dup3 onto itself or with
        // unknown flags fails before the kernel checks the number.
        SYS_DUP2 | SYS_DUP3
            if protected(registers.rsi)
                && registers.rdi as u32 != registers.rsi as u32
                && (syscall == SYS_DUP2 || registers.rdx as u32 as u64 & !O_CLOEXEC == 0) =>
        {
            Some(-EPERM)
        }
        SYS_FCNTL if protected(registers.rdi) && registers.rsi as u32 as u64 == F_SETFD => Some(0),
        16 if protected(registers.rdi) && matches!(registers.rsi as u32, FIONCLEX | FIOCLEX) => {
            Some(0)
        }
        _ => None,
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum NativeCloseRangeStage {
    Idle,
    /// The caller's call is running as the lower part.
    Lower,
    /// The lower part returned 0, and the upper part is set up at the
    /// caller's `syscall` instruction but has not entered yet.
    Upper,
    /// The upper part entered and its exit stop is pending.
    Running,
}

/// A close_range whose range spans the protected null (240) and console
/// (241) descriptors runs as two calls, the way the clone3 and network
/// snapshots replay theirs: the caller's call runs as the lower part, ending
/// at 239, and its exit stop sets up the upper part, from 242 to the caller's
/// last descriptor, at the caller's `syscall` instruction. The seccomp entry
/// of that replay is admitted without a new decision, and its exit stop ends
/// the call. The caller sees one call: the upper part's result, with its own
/// rdi, rsi and rdx.
///
/// - The upper part drops CLOSE_RANGE_UNSHARE: the lower part already gave
///   the caller a private table, which the upper part works on.
/// - A lower part that fails ends the call with its error; the upper part
///   never runs.
/// - The descriptor bookkeeping follows each part at its own exit stop, so
///   it always matches what the kernel did, also when the caller is killed
///   between the parts. Together the two parts cover the requested range
///   except 240 and 241.
/// - close_range is not interruptible on Linux, so no handler may run
///   between the parts. From the lower part's exit stop to the upper part's
///   every signal but SIGKILL and SIGSTOP is blocked, and the caller's own
///   mask is kept here. A signal that arrives meanwhile stays pending and is
///   delivered when the call returns, as on Linux.
/// - The two parts are one descriptor-table mutation: the caller holds the
///   table's mutation barrier from its entry to the upper part's exit stop,
///   so a CLONE_FILES sibling's descriptor call runs before or after the
///   whole call. A failed lower part releases the barrier as for any other
///   call. A CLONE_FILES sibling's `execve` is a deferred stop and cannot run
///   between the two parts; a thread with its OWN descriptor table that execs
///   kills a non-leader caller, which then releases the barrier in the exit
///   path.
#[derive(Clone, Copy)]
struct NativeCloseRangeSplit {
    stage: NativeCloseRangeStage,
    rip: u64,
    caller: [u64; 3],
    upper: [u64; 3],
    mask: u64,
}

impl NativeCloseRangeSplit {
    const IDLE: Self = Self {
        stage: NativeCloseRangeStage::Idle,
        rip: 0,
        caller: [0; 3],
        upper: [0; 3],
        mask: 0,
    };

    /// At the caller's seccomp entry, with the caller's registers.
    fn lower(registers: &UserRegs, last: u64) -> Self {
        const CLOSE_RANGE_UNSHARE: u64 = 2;
        Self {
            stage: NativeCloseRangeStage::Lower,
            rip: registers.rip,
            caller: [registers.rdi, registers.rsi, registers.rdx],
            upper: [
                INSTANCE_CONSOLE_FD as u64 + 1,
                last,
                registers.rdx as u32 as u64 & !CLOSE_RANGE_UNSHARE,
            ],
            mask: 0,
        }
    }

    /// At the lower part's exit stop, after it returned 0, with the caller's
    /// signal mask, which is blocked until the upper part's exit stop.
    fn replay(&mut self, registers: &mut UserRegs, mask: u64) {
        self.stage = NativeCloseRangeStage::Upper;
        self.mask = mask;
        registers.orig_rax = ginux_core::SYS_CLOSE_RANGE;
        registers.rax = ginux_core::SYS_CLOSE_RANGE;
        [registers.rdi, registers.rsi, registers.rdx] = self.upper;
        registers.rip = self.rip - 2;
    }

    fn matches_entry(&self, registers: &UserRegs) -> bool {
        registers.rip == self.rip
            && registers.orig_rax == ginux_core::SYS_CLOSE_RANGE
            && [registers.rdi, registers.rsi, registers.rdx] == self.upper
    }
}

/// Whether a pathname call's `dirfd` names the caller's cwd or an instance
/// descriptor, the two authorities a filesystem continuation may use.
fn instance_dirfd(dirfd: u64) -> bool {
    dirfd as u32 == (-100i32) as u32 || dirfd < INSTANCE_NULL_FD as u64
}

fn native_arguments_allowed(pid: usize, syscall: u64, registers: &UserRegs, mode: usize) -> bool {
    if ginux_core::signal_driven_io(syscall, registers.rsi, registers.rdx) {
        return false;
    }
    if mode == 3 {
        match syscall {
            ginux_core::SYS_PIDFD_OPEN => registers.rdi > 0 && registers.rsi == 0,
            299 => registers.rdx <= 16,
            // `pipe` takes only the destination; `pipe2` additionally takes
            // the flags the mirror can represent (O_CLOEXEC, O_NONBLOCK).
            SYS_PIPE => registers.rdi != 0,
            SYS_PIPE2 => registers.rdi != 0 && registers.rsi & !(0x8_0000 | 0x800) == 0,
            ginux_core::SYS_CLOSE_RANGE => true,
            268 => {
                instance_dirfd(registers.rdi) && registers.rsi != 0 && registers.rdx & !0o7777 == 0
            }
            452 => {
                instance_dirfd(registers.rdi)
                    && registers.rsi != 0
                    && registers.rdx & !0o7777 == 0
                    && registers.r10 & !(0x100 | 0x400 | 0x800 | 0x1000) == 0
            }
            128 => registers.rdi != 0 && registers.r10 == 8,
            // The kernel judges the mask size and the timer id, which names
            // only a timer of the caller's own process.
            ginux_core::SYS_RT_SIGSUSPEND
            | ginux_core::SYS_TIMER_SETTIME
            | ginux_core::SYS_TIMER_GETTIME
            | ginux_core::SYS_TIMER_DELETE => true,
            133 => {
                const S_IFMT: u64 = 0o170000;
                const S_IFIFO: u64 = 0o010000;
                registers.rdi != 0
                    && registers.rsi & S_IFMT == S_IFIFO
                    && registers.rsi & !(S_IFMT | 0o7777) == 0
                    && registers.rdx == 0
            }
            259 => {
                const S_IFMT: u64 = 0o170000;
                const S_IFIFO: u64 = 0o010000;
                (registers.rdi as u32 == (-100i32) as u32
                    || registers.rdi < INSTANCE_NULL_FD as u64)
                    && registers.rsi != 0
                    && registers.rdx & S_IFMT == S_IFIFO
                    && registers.rdx & !(S_IFMT | 0o7777) == 0
                    && registers.r10 == 0
            }
            0 | 17 => {
                registers.rdi < VIRTUAL_KERNEL_FD_BASE as u64
                    && registers.rdx <= ginux_core::CONFIGURED_READ_BOUND
            }
            // The same request bound as a read: a writer may emit a whole
            // section or object in one pwrite64. Anything larger is refused
            // before its pointer is looked at.
            18 => {
                registers.rdi < VIRTUAL_KERNEL_FD_BASE as u64
                    && registers.rdx <= ginux_core::CONFIGURED_READ_BOUND
            }
            // readv reads the caller's own descriptor into its vectors, as
            // read does. The vectors stay in the caller's memory and the
            // host executes the call in place, so only the descriptor, the
            // kernel's vector count and the summed length are bounded: the
            // same 256 MiB request bound as one native read, with the sum
            // taken from a snapshot of the stopped caller's array. An array
            // the kernel itself rejects keeps its own EFAULT or EINVAL.
            19 => {
                const UIO_MAXIOV: u64 = 1024;
                registers.rdi < VIRTUAL_KERNEL_FD_BASE as u64
                    && u64::from(registers.rdx as u32) <= UIO_MAXIOV
                    && ginux_core::configured_vectors_allowed(crate::tracee_io::vector_total(
                        pid,
                        registers.rsi,
                        registers.rdx,
                    ))
            }
            25 => {
                registers.rsi <= 1024 * 1024 * 1024
                    && registers.rdx <= 1024 * 1024 * 1024
                    && registers.r10 & !1 == 0
            }
            73 => registers.rdi < INSTANCE_NULL_FD as u64 && registers.rsi & !15 == 0,
            74 | 75 => registers.rdi < INSTANCE_NULL_FD as u64,
            77 | 91 => registers.rdi < INSTANCE_NULL_FD as u64,
            98 => {
                (registers.rdi <= 1 || registers.rdi == u64::from(u32::MAX)) && registers.rsi != 0
            }
            // The kernel writes the caller's own cwd into the buffer, at most
            // PATH_MAX bytes, and answers ERANGE when the buffer is smaller:
            // the size cannot make it write past what the caller handed over.
            // `char cwd[PATH_MAX + 1]` (4097) is the canonical idiom (libiberty's
            // getpwd asks for MAXPATHLEN + 1), and capping it at PATH_MAX
            // denied the call, after which `as -g` dereferenced its NULL.
            79 => registers.rdi != 0,
            81 | 306 => registers.rdi < INSTANCE_NULL_FD as u64,
            280 => {
                (registers.rdi as u32 == (-100i32) as u32
                    || registers.rdi < INSTANCE_NULL_FD as u64)
                    && registers.r10 & !(0x100 | 0x1000) == 0
            }
            285 => {
                registers.rdi < INSTANCE_NULL_FD as u64
                    && registers.rsi == 0
                    && registers.r10 <= 1024 * 1024 * 1024
            }
            ginux_core::SYS_LINKAT => {
                let old_directory = registers.rdi as u32 == (-100i32) as u32
                    || registers.rdi < INSTANCE_NULL_FD as u64;
                let new_directory = registers.rdx as u32 == (-100i32) as u32
                    || registers.rdx < INSTANCE_NULL_FD as u64;
                old_directory && new_directory && registers.r8 & !(0x1000 | 0x400) == 0
            }
            // Answered by their own arm; the host never runs an xattr call.
            ginux_core::SYS_SETXATTR..=ginux_core::SYS_FREMOVEXATTR => false,
            1
            | 2
            | 7
            | 15
            | 16
            | 20
            | 24
            | 32
            | 56
            | 57
            | 58
            | 59
            | 61
            | 62
            | 76
            | 80
            | 82
            | 83
            | 84
            | 86
            | 87
            | 88
            | 90
            | 95
            | 112
            | 125
            | 126
            | 135
            | 137
            | 138
            | 157
            | 213
            | 232
            | 233
            | 247
            | 253
            | 254
            | 255
            | 257
            | 258
            | ginux_core::SYS_UNLINKAT
            | ginux_core::SYS_RENAMEAT
            | ginux_core::SYS_SYMLINKAT
            | ginux_core::SYS_READLINKAT
            | 270
            | 271
            | 281
            | 283
            | 286
            | 287
            | 289
            | 290
            | 291
            | 294
            | 317
            | ginux_core::SYS_MEMFD_CREATE
            | 435
            | 441 => true,
            _ if ginux_core::is_shared_network_syscall(syscall) => true,
            _ => balanced_arguments_allowed(syscall, registers.rdi, registers.rsi, registers.rdx),
        }
    } else {
        balanced_arguments_allowed(syscall, registers.rdi, registers.rsi, registers.rdx)
    }
}

fn native_socket_object_index(table: &NativeDescriptorTable, fd: u64) -> Option<usize> {
    table
        .socket_aliases
        .iter()
        .find(|alias| alias.fd == fd as u32 as i64)
        .map(|alias| alias.object as usize)
}

fn native_socket_protocol(
    table: &NativeDescriptorTable,
    objects: &[NativeSocketObject; NATIVE_SOCKET_OBJECT_LIMIT],
    fd: u64,
) -> u8 {
    native_socket_object_index(table, fd)
        .and_then(|object| objects.get(object))
        .filter(|object| object.in_use)
        .map_or(0, |object| object.protocol)
}

fn native_socket_family(
    table: &NativeDescriptorTable,
    objects: &[NativeSocketObject; NATIVE_SOCKET_OBJECT_LIMIT],
    fd: u64,
) -> Option<u16> {
    native_socket_object_index(table, fd)
        .and_then(|object| objects.get(object))
        .filter(|object| object.in_use)
        .map(|object| object.address_family)
}

fn native_socket_is_ip(
    table: &NativeDescriptorTable,
    objects: &[NativeSocketObject; NATIVE_SOCKET_OBJECT_LIMIT],
    fd: u64,
) -> bool {
    native_socket_family(table, objects, fd).is_some_and(|family| matches!(family, 2 | 10))
}

fn native_socket_retain(
    objects: &mut [NativeSocketObject; NATIVE_SOCKET_OBJECT_LIMIT],
    object: usize,
) -> Option<()> {
    let socket = objects.get_mut(object)?;
    if !socket.in_use {
        return None;
    }
    socket.references = socket.references.checked_add(1)?;
    Some(())
}

fn native_socket_release(
    objects: &mut [NativeSocketObject; NATIVE_SOCKET_OBJECT_LIMIT],
    object: usize,
) {
    let Some(socket) = objects.get_mut(object).filter(|socket| socket.in_use) else {
        return;
    };
    if socket.references > 1 {
        socket.references -= 1;
    } else {
        *socket = EMPTY_SOCKET_OBJECT;
    }
}

fn native_socket_remove_alias(
    table: &mut NativeDescriptorTable,
    objects: &mut [NativeSocketObject; NATIVE_SOCKET_OBJECT_LIMIT],
    fd: u64,
) {
    if let Some(slot) = table
        .socket_aliases
        .iter_mut()
        .find(|alias| alias.fd == fd as u32 as i64)
    {
        let object = slot.object as usize;
        *slot = EMPTY_SOCKET_ALIAS;
        native_socket_release(objects, object);
    }
}

fn native_socket_insert_alias(
    table: &mut NativeDescriptorTable,
    objects: &mut [NativeSocketObject; NATIVE_SOCKET_OBJECT_LIMIT],
    fd: u64,
    object: usize,
    close_on_exec: bool,
) -> Option<()> {
    native_socket_remove_alias(table, objects, fd);
    let slot = table.socket_aliases.iter_mut().find(|alias| alias.fd < 0)?;
    native_socket_retain(objects, object)?;
    *slot = NativeSocketAlias {
        fd: fd as u32 as i64,
        object: u16::try_from(object).ok()?,
        close_on_exec,
    };
    Some(())
}

fn native_socket_allocate(
    table: &mut NativeDescriptorTable,
    objects: &mut [NativeSocketObject; NATIVE_SOCKET_OBJECT_LIMIT],
    fd: u64,
    address_family: u16,
    protocol: u8,
    close_on_exec: bool,
) -> Option<usize> {
    let object = objects.iter().position(|object| !object.in_use)?;
    objects[object] = NativeSocketObject {
        in_use: true,
        references: 0,
        address_family,
        protocol,
        source_bound: false,
        internal_port: 0,
        external_port: 0,
        netlink_sequences: [0; 4],
        netlink_count: 0,
    };
    if native_socket_insert_alias(table, objects, fd, object, close_on_exec).is_none() {
        objects[object] = EMPTY_SOCKET_OBJECT;
        return None;
    }
    Some(object)
}

fn native_socket_retain_table(
    table: &NativeDescriptorTable,
    objects: &mut [NativeSocketObject; NATIVE_SOCKET_OBJECT_LIMIT],
) -> Option<()> {
    for (retained, alias) in table
        .socket_aliases
        .iter()
        .filter(|alias| alias.fd >= 0)
        .enumerate()
    {
        if native_socket_retain(objects, alias.object as usize).is_none() {
            for rollback in table
                .socket_aliases
                .iter()
                .filter(|alias| alias.fd >= 0)
                .take(retained)
            {
                native_socket_release(objects, rollback.object as usize);
            }
            return None;
        }
    }
    Some(())
}

fn native_socket_release_table(
    table: &NativeDescriptorTable,
    objects: &mut [NativeSocketObject; NATIVE_SOCKET_OBJECT_LIMIT],
) {
    for alias in table.socket_aliases.iter().filter(|alias| alias.fd >= 0) {
        native_socket_release(objects, alias.object as usize);
    }
}

fn native_socket_set_cloexec(table: &mut NativeDescriptorTable, fd: u64, close_on_exec: bool) {
    if let Some(alias) = table
        .socket_aliases
        .iter_mut()
        .find(|alias| alias.fd == fd as u32 as i64)
    {
        alias.close_on_exec = close_on_exec;
    }
}

fn native_socket_exec(
    table: &mut NativeDescriptorTable,
    objects: &mut [NativeSocketObject; NATIVE_SOCKET_OBJECT_LIMIT],
) {
    for index in 0..table.socket_aliases.len() {
        if table.socket_aliases[index].fd >= 0 && table.socket_aliases[index].close_on_exec {
            let object = table.socket_aliases[index].object as usize;
            table.socket_aliases[index] = EMPTY_SOCKET_ALIAS;
            native_socket_release(objects, object);
        }
    }
}

fn native_socket_close_range(
    table: &mut NativeDescriptorTable,
    objects: &mut [NativeSocketObject; NATIVE_SOCKET_OBJECT_LIMIT],
    first: u32,
    last: u32,
    close_on_exec: bool,
) {
    for index in 0..table.socket_aliases.len() {
        let alias = table.socket_aliases[index];
        if alias.fd >= i64::from(first) && alias.fd <= i64::from(last) {
            if close_on_exec {
                table.socket_aliases[index].close_on_exec = true;
            } else {
                table.socket_aliases[index] = EMPTY_SOCKET_ALIAS;
                native_socket_release(objects, alias.object as usize);
            }
        }
    }
}

fn native_scm_rights_cleanup_replay(cleanup: &NativeScmRightsCleanup, regs: &mut UserRegs) {
    regs.orig_rax = SYS_CLOSE;
    regs.rax = SYS_CLOSE;
    regs.rdi = cleanup.fds[cleanup.current] as u32 as u64;
    regs.rsi = 0;
    regs.rdx = 0;
    regs.r10 = 0;
    regs.r8 = 0;
    regs.r9 = 0;
    regs.rip = cleanup.rip - 2;
}

/// Bind the tracee's Internet socket to the instance's source address through
/// a duplicate of it, so that the kernel judges the bind of that very socket.
/// False when the socket cannot be reached (the kernel refuses a duplicate from
/// a program that hides itself, see `read_tracee_memory`) or cannot be bound.
/// The caller then refuses the call, since it must not leave with another
/// address.
fn native_bind_socket_source(pid: usize, fd: i64, source: [u8; 4]) -> bool {
    const SYS_BIND: usize = 49;
    let Ok(duplicate) = native_descriptor_pin(pid, fd as usize) else {
        return false;
    };
    let mut address = [0u8; 16];
    address[0] = 2;
    address[4..8].copy_from_slice(&source);
    let result = unsafe {
        syscall3(
            SYS_BIND,
            duplicate as usize,
            address.as_ptr() as usize,
            address.len(),
        )
    };
    let _ = unsafe { syscall1(SYS_CLOSE_HOST, duplicate as usize) };
    result == 0
}

fn native_sockaddr_with_port(word: u64, port: u16) -> u64 {
    let network = port.to_be_bytes();
    (word & !0xffff_0000) | (u64::from(network[0]) << 16) | (u64::from(network[1]) << 24)
}

fn native_sockaddr_with_source(word: u64, source: [u8; 4]) -> u64 {
    let mut value = word & 0x0000_0000_ffff_ffff;
    value |= u64::from(source[0]) << 32;
    value |= u64::from(source[1]) << 40;
    value |= u64::from(source[2]) << 48;
    value |= u64::from(source[3]) << 56;
    value
}

/// The process a task belongs to. A child's parent is recorded as the
/// creating task's process, and Linux lets any thread of that process wait
/// for it, so comparisons use this and not the waiting task's own pid, which
/// equals the process id only for the thread-group leader.
fn native_task_process(processes: &ProcessTable<128>, virtual_id: TaskId) -> u32 {
    processes
        .view(virtual_id)
        .map(|view| view.tgid)
        .unwrap_or(virtual_id.pid)
}

fn native_fail(instance: &mut Instance, pid: usize, reason: &[u8]) -> ! {
    kill_tracee(pid);
    instance_fail(instance, reason)
}

/// `native_fail` for a reason that ends in a decimal number, which the
/// instance's failure line carries as one record.
fn native_fail_number(instance: &mut Instance, pid: usize, reason: &[u8], mut number: u64) -> ! {
    let mut line = [0u8; 96];
    let mut digits = [0u8; 20];
    let mut count = 0;
    loop {
        digits[count] = b'0' + (number % 10) as u8;
        count += 1;
        number /= 10;
        if number == 0 {
            break;
        }
    }
    let length = reason.len().min(line.len() - digits.len());
    line[..length].copy_from_slice(&reason[..length]);
    for place in 0..count {
        line[length + place] = digits[count - 1 - place];
    }
    native_fail(instance, pid, &line[..length + count])
}

/// Ends a traced child with `kill(2)` and `SIGKILL` and reaps it, as
/// `launch_fail` does. `PTRACE_KILL` only as a fallback: a seccomp policy that
/// refuses ptrace requests may refuse it as well, and the reap would then block
/// with the tracee left in its stop (and running on, untraced, once the
/// supervisor is gone before `PTRACE_O_EXITKILL` is set).
///
/// Some callers have already reaped the child with the wait that reported it
/// gone. A nonblocking wait first tells them apart: it fails once the child is
/// reaped and reaps it if it has exited, so `kill(2)` only targets a child that
/// is still ours and whose pid cannot have been reused.
///
/// The reap waits for any child, not for `pid` alone: a killed traced thread
/// stays a zombie until its tracer reaps it, and until then the kernel does not
/// report the group leader, so a wait for the leader alone never returns.
fn kill_tracee(pid: usize) {
    let mut status = 0i32;
    let reaped = unsafe {
        syscall4(
            SYS_WAIT4,
            pid,
            &mut status as *mut _ as usize,
            WNOHANG as usize,
            0,
        )
    };
    if reaped < 0 || (reaped as usize == pid && !stopped(status)) {
        return;
    }
    // The native supervisor traces exits. A killed task stays in its exit stop
    // until it is resumed, whatever is sent to it, and the leader waits for
    // its threads.
    let resume_exit_stop = |waited: isize, status: i32| {
        let exiting = waited > 0 && stopped(status) && (status as usize) >> 16 == PTRACE_EVENT_EXIT;
        if exiting {
            let _ = ptrace(PTRACE_CONT, waited as usize, 0, 0);
        }
        exiting
    };
    resume_exit_stop(reaped, status);
    if unsafe { syscall2(SYS_KILL, pid, SIGKILL) } < 0 {
        let _ = ptrace(PTRACE_KILL, pid, 0, 0);
    }
    loop {
        let waited = unsafe {
            syscall4(
                SYS_WAIT4,
                (-1isize) as usize,
                &mut status as *mut _ as usize,
                0,
                0,
            )
        };
        if waited < 0 || (waited as usize == pid && !stopped(status)) {
            return;
        }
        if resume_exit_stop(waited, status) {
            continue;
        }
        // Before Linux 5.19, PTRACE_KILL only resumes a stopped tracee: after
        // the fallback, the leader can stop again instead of exiting.
        if waited as usize == pid {
            let _ = ptrace(PTRACE_KILL, pid, 0, 0);
        }
    }
}

fn config_main(config_path: *const u8) -> ! {
    let config = load_config(config_path);
    print_effective_config(&config);
    line(b"GINUX_CONFIG: PASS");
    exit_process(0)
}

fn config_merge_main(config_path: *const u8, count: usize, overrides: *const usize) -> ! {
    let mut config = load_config(config_path);
    let mut index = 0usize;
    while index < count {
        let argument = unsafe { *overrides.add(index) as *const u8 };
        let bytes = c_string_bytes(argument, 1024).unwrap_or_else(|error| config_rejected(error));
        let equals = bytes
            .iter()
            .position(|byte| *byte == b'=')
            .unwrap_or_else(|| config_rejected(ginux_instance::ConfigError::InvalidSyntax));
        let key = &bytes[..equals];
        let value = &bytes[equals + 1..];
        if key.is_empty() || value.is_empty() {
            config_rejected(ginux_instance::ConfigError::InvalidSyntax);
        }
        config
            .apply_override(key, value)
            .unwrap_or_else(|error| config_rejected(error));
        index += 1;
    }
    let normalized = config
        .normalized()
        .unwrap_or_else(|error| config_rejected(error));
    write_all(normalized.as_bytes());
    exit_process(0)
}

fn instance_plan_main(config_path: *const u8) -> ! {
    let config = load_config(config_path);
    let contract = config
        .effective_contract()
        .unwrap_or_else(|error| config_rejected(error));
    write_all(b"GINUX_CONTRACT: catalog=");
    write_u64(contract.catalog_version() as u64);
    write_all(b" instance=");
    write_all(config.id.as_bytes());
    write_all(b" profile=");
    if config.contract_recipe_version == 0 {
        write_all(config.contract_profile.as_bytes());
    } else {
        write_all(b"self-contained-v1");
    }
    write_all(b" digest=");
    write_all(contract.digest());
    write_all(b" operations=");
    write_u64(contract.rules().len() as u64);
    write_all(b"\n");
    for rule in contract.rules() {
        write_all(b"GINUX_CONTRACT_RULE: operation=");
        write_all(rule.operation.id.as_bytes());
        write_all(b" action=");
        write_all(rule.action.name().as_bytes());
        write_all(b" provenance=");
        write_all(rule.provenance.name().as_bytes());
        write_all(b" source=");
        write_all(rule.source.as_bytes());
        write_all(b" source-rule=");
        write_u64(rule.source_rule as u64);
        write_all(b" status=");
        write_all(rule.operation.status.name().as_bytes());
        write_all(b"\n");
    }
    line(b"GINUX_CONTRACT: PASS");
    exit_process(0)
}

fn instance_validate_main(config_path: *const u8) -> ! {
    let config = load_config(config_path);
    let contract = config
        .effective_contract()
        .unwrap_or_else(|error| config_rejected(error));
    write_all(b"Contract valid: instance=");
    write_all(config.id.as_bytes());
    write_all(b" catalog=");
    write_u64(contract.catalog_version() as u64);
    write_all(b" digest=");
    write_all(contract.digest());
    write_all(b" operations=");
    write_u64(contract.rules().len() as u64);
    write_all(b" configured-network-audit=1 configured-denial-audit=1 configured-devices=");
    for (index, (name, _)) in crate::device_hooks::LAUNCH_DEVICES.iter().enumerate() {
        if index != 0 {
            write_all(b",");
        }
        write_all(name);
    }
    write_all(b"\n");
    exit_process(0)
}

fn instance_explain_main(config_path: *const u8, operation: *const u8) -> ! {
    let config = load_config(config_path);
    let operation = c_string_bytes(operation, 128).unwrap_or_else(|error| config_rejected(error));
    let contract = config
        .effective_contract()
        .unwrap_or_else(|error| config_rejected(error));
    let Some(rule) = contract
        .rules()
        .iter()
        .find(|rule| rule.operation.id.as_bytes() == operation)
    else {
        line(b"Contract operation is not present in the selected catalog.");
        exit_process(2)
    };
    write_all(b"Operation: ");
    line(rule.operation.id.as_bytes());
    write_all(b"Decision: ");
    line(rule.action.name().as_bytes());
    write_all(b"Rule: ");
    write_all(rule.provenance.name().as_bytes());
    write_all(b" source=");
    write_all(rule.source.as_bytes());
    write_all(b" index=");
    write_u64(rule.source_rule as u64);
    write_all(b"\nStatus: ");
    line(rule.operation.status.name().as_bytes());
    write_all(b"Constraint: ");
    line(rule.operation.constraint.as_bytes());
    write_all(b"Limitation: ");
    line(rule.operation.limitation.as_bytes());
    exit_process(0)
}

fn instance_diff_main(left_path: *const u8, right_path: *const u8) -> ! {
    let left = load_config(left_path)
        .effective_contract()
        .unwrap_or_else(|error| config_rejected(error));
    let right = load_config(right_path)
        .effective_contract()
        .unwrap_or_else(|error| config_rejected(error));
    let mut changes = 0u64;
    for left_rule in left.rules() {
        match right.operation_rule(left_rule.operation.id) {
            Some(right_rule) if left_rule.action == right_rule.action => {}
            Some(right_rule) => {
                changes += 1;
                write_all(b"Changed: ");
                write_all(left_rule.operation.id.as_bytes());
                write_all(b" ");
                write_all(left_rule.action.name().as_bytes());
                write_all(b" -> ");
                line(right_rule.action.name().as_bytes());
            }
            None => {
                changes += 1;
                write_all(b"Removed: ");
                line(left_rule.operation.id.as_bytes());
            }
        }
    }
    for rule in right.rules() {
        if left.operation_rule(rule.operation.id).is_none() {
            changes += 1;
            write_all(b"Added: ");
            line(rule.operation.id.as_bytes());
        }
    }
    write_all(b"Contract differences: ");
    write_u64(changes);
    write_all(b"\n");
    exit_process(0)
}

fn instance_inspect_main(config_path: *const u8) -> ! {
    let config = load_config(config_path);
    let contract = config
        .effective_contract()
        .unwrap_or_else(|error| config_rejected(error));
    let mut emulate = 0u64;
    let mut mediate = 0u64;
    let mut deny = 0u64;
    for rule in contract.rules() {
        match rule.action {
            ContractAction::Emulate => emulate += 1,
            ContractAction::Mediate => mediate += 1,
            ContractAction::Deny(_) => deny += 1,
        }
    }
    write_all(b"Contract: instance=");
    write_all(config.id.as_bytes());
    write_all(b" catalog=");
    write_u64(contract.catalog_version() as u64);
    write_all(b" digest=");
    write_all(contract.digest());
    write_all(b"\nDecisions: emulate=");
    write_u64(emulate);
    write_all(b" mediate=");
    write_u64(mediate);
    write_all(b" deny=");
    write_u64(deny);
    write_all(b" total=");
    write_u64(contract.rules().len() as u64);
    write_all(b"\n");
    exit_process(0)
}

fn hook_plan_main(config_path: *const u8) -> ! {
    let config = load_config(config_path);
    write_u64(config.pre_boot_hooks.as_slice().len() as u64);
    write_all(b" ");
    write_u64(config.hook_timeout_seconds);
    write_all(b" ");
    line(match config.hook_failure_policy {
        HookFailurePolicy::Stop => b"stop",
        HookFailurePolicy::Continue => b"continue",
    });
    exit_process(0)
}

fn instance_main(config_path: *const u8, fixture_path: *const u8) -> ! {
    let config = load_config(config_path);
    print_effective_config(&config);
    let mut instance = Instance::create(config);
    lifecycle_state(&instance);
    if instance.start().is_err() {
        instance_fail(&mut instance, b"invalid start transition");
    }
    lifecycle_state(&instance);

    let length =
        read_file(fixture_path).unwrap_or_else(|reason| instance_fail(&mut instance, reason));
    let elf =
        unsafe { core::slice::from_raw_parts(core::ptr::addr_of!(ELF_BYTES).cast::<u8>(), length) };
    let mut memory = AddressSpace::new();
    let loaded = match memory.load_elf(elf) {
        Ok(loaded) => loaded,
        Err(_) => instance_fail(&mut instance, b"managed ELF rejected"),
    };

    let mut argv: [&[u8]; 8] = [&[]; 8];
    argv[0] = config.init.as_bytes();
    let mut argc = 1;
    for argument in config.args.as_slice() {
        argv[argc] = argument.as_bytes();
        argc += 1;
    }
    let mut environment: [&[u8]; 8] = [&[]; 8];
    let mut envc = 0;
    for variable in config.environment.as_slice() {
        environment[envc] = variable.as_bytes();
        envc += 1;
    }
    let stack = match memory.build_stack(&argv[..argc], &environment[..envc]) {
        Ok(stack) => stack,
        Err(_) => instance_fail(&mut instance, b"managed stack rejected"),
    };
    let report = match execute(&memory, loaded.entry, stack, 10_000) {
        Ok(report) => report,
        Err(_) => instance_fail(&mut instance, b"managed execution failed"),
    };
    if report.exit_code != 0 {
        instance_fail(&mut instance, b"managed task failed");
    }
    write_all(b"GINUX_INSTANCE: managed-output=");
    write_all(&report.output[..report.output_len]);
    write_all(b"\n");
    if instance.task_exited(true).is_err() {
        instance_fail(&mut instance, b"invalid task-exit transition");
    }
    lifecycle_state(&instance);
    line(b"GINUX_INSTANCE: cleanup resources=false managed-task=false");
    line(b"GATE4: PASS");
    exit_process(0)
}

fn lifecycle_main(config_path: *const u8) -> ! {
    let config = load_config(config_path);
    let mut instance = Instance::create(config);
    lifecycle_state(&instance);
    if instance.start().is_err() {
        instance_fail(&mut instance, b"invalid start transition");
    }

    let mask = 1u64 << (SIGTERM - 1);
    if unsafe {
        syscall4(
            SYS_RT_SIGPROCMASK,
            SIG_BLOCK,
            &mask as *const _ as usize,
            0,
            core::mem::size_of::<u64>(),
        )
    } < 0
    {
        instance_fail(&mut instance, b"signal mask setup failed");
    }
    let signal_fd = unsafe {
        syscall4(
            SYS_SIGNALFD4,
            usize::MAX,
            &mask as *const _ as usize,
            core::mem::size_of::<u64>(),
            0,
        )
    };
    if signal_fd < 0 {
        instance_fail(&mut instance, b"signalfd setup failed");
    }
    let child = unsafe { syscall0(SYS_FORK) };
    if child < 0 {
        let _ = unsafe { syscall1(SYS_CLOSE_HOST, signal_fd as usize) };
        instance_fail(&mut instance, b"helper fork failed");
    }
    if child == 0 {
        loop {
            let _ = unsafe { syscall0(SYS_PAUSE) };
        }
    }

    write_all(b"GINUX_LIFECYCLE: state=running helper-pid=");
    write_u64(child as u64);
    write_all(b" resources=true\n");
    let mut signal_info = [0u8; 128];
    let signal_read = unsafe {
        syscall3(
            SYS_READ_HOST,
            signal_fd as usize,
            signal_info.as_mut_ptr() as usize,
            signal_info.len(),
        )
    };
    if signal_read != signal_info.len() as isize {
        let _ = unsafe { syscall2(SYS_KILL, child as usize, SIGKILL) };
        let mut status = 0;
        let _ = wait(child as usize, &mut status);
        let _ = unsafe { syscall1(SYS_CLOSE_HOST, signal_fd as usize) };
        instance_fail(&mut instance, b"signal wait failed");
    }
    line(b"GINUX_LIFECYCLE: signal=SIGTERM decision=stop");
    let _ = unsafe { syscall2(SYS_KILL, child as usize, SIGKILL) };
    let mut status = 0;
    if wait(child as usize, &mut status) != child {
        let _ = unsafe { syscall1(SYS_CLOSE_HOST, signal_fd as usize) };
        instance_fail(&mut instance, b"helper reap failed");
    }
    let _ = unsafe { syscall1(SYS_CLOSE_HOST, signal_fd as usize) };
    if instance.stop().is_err() {
        instance_fail(&mut instance, b"invalid stop transition");
    }
    line(b"GINUX_LIFECYCLE: helper=reaped zombies=0");
    lifecycle_state(&instance);
    line(b"GINUX_INSTANCE: cleanup resources=false managed-task=false");
    line(b"GATE4_LIFECYCLE: PASS");
    exit_process(0)
}

fn print_instance_start_summary(config: &InstanceConfig) {
    write_all(b"GINUX_INSTANCE_START: id=");
    write_all(config.id.as_bytes());
    write_all(b" init=\"");
    write_all(config.init.as_bytes());
    for argument in config.args.as_slice() {
        write_all(b" ");
        write_all(argument.as_bytes());
    }
    write_all(b"\" resources=");
    write_u64(config.vcpus);
    write_all(b"-vcpu,");
    write_u64(config.memory_mib);
    write_all(b"-MiB execution=");
    write_all(match config.execution_profile {
        ExecutionProfile::Security => b"security",
        ExecutionProfile::Balanced => b"balanced",
        ExecutionProfile::Performance => b"performance",
    });
    write_all(b"/");
    write_all(match config.execution_backend {
        ExecutionBackend::Interpreter => b"interpreter",
        ExecutionBackend::PtraceSysemu => b"ptrace-sysemu",
        ExecutionBackend::PtraceNative => b"ptrace-native",
    });
    write_all(b" dispatch=");
    write_all(match config.dispatch_mode {
        DispatchMode::Paranoid => b"paranoid",
        DispatchMode::Selective => b"selective",
    });
    write_all(b" network=");
    line(match config.network_backend {
        NetworkBackend::None => b"none",
        NetworkBackend::Mediated => b"mediated",
        NetworkBackend::Shared => b"shared",
    });
}
fn lifecycle_state(instance: &Instance) {
    write_all(b"GINUX_LIFECYCLE: state=");
    write_all(instance.state().as_str().as_bytes());
    write_all(b" resources=");
    write_all(if instance.resources_acquired() {
        b"true"
    } else {
        b"false"
    });
    write_all(b" managed-task=");
    line(if instance.managed_task() {
        b"true"
    } else {
        b"false"
    });
}

fn instance_fail(instance: &mut Instance, reason: &[u8]) -> ! {
    let _ = instance.task_exited(false);
    write_all(b"GINUX_INSTANCE: failed reason=");
    line(reason);
    lifecycle_state(instance);
    line(b"GINUX_INSTANCE: cleanup resources=false managed-task=false");
    exit_process(1)
}

fn gate1_main() -> ! {
    line(b"GINUX: interception platform=ptrace-sysemu");

    let child = unsafe { syscall0(SYS_FORK) };
    if child < 0 {
        fail(b"fork failed");
    }
    if child == 0 {
        tracee();
    }

    supervise(child as usize)
}

fn runtime_main(path: *const u8) -> ! {
    line(b"GINUX_RUNTIME: backend=x86_64-interpreter");
    let length = read_file(path).unwrap_or_else(|reason| runtime_fail(reason));
    let elf =
        unsafe { core::slice::from_raw_parts(core::ptr::addr_of!(ELF_BYTES).cast::<u8>(), length) };
    let mut memory = AddressSpace::new();
    let loaded = match memory.load_elf(elf) {
        Ok(loaded) => loaded,
        Err(error) => runtime_load_fail(error),
    };
    let stack = match memory.build_stack(&[b"runtime-fixture", b"fixture-arg"], &[b"GINUX_GATE=3"])
    {
        Ok(stack) => stack,
        Err(_) => runtime_fail(b"initial stack rejected"),
    };
    line(b"GINUX_RUNTIME: elf=loaded class=ELF64 machine=x86_64 type=static");
    line(b"GINUX_RUNTIME: memory=ginux-owned host-pointers=unreachable protections=enforced");
    line(b"GINUX_RUNTIME: stack=linux-x86_64 argc=2 envc=1");

    let report = match execute(&memory, loaded.entry, stack, 10_000) {
        Ok(report) => report,
        Err(_) => runtime_fail(b"interpreter execution failed"),
    };
    if report.exit_code != 0 || &report.output[..report.output_len] != b"fixture-argGINUX_GATE=3" {
        runtime_fail(b"managed fixture reported failure");
    }
    write_all(b"GINUX_RUNTIME: managed-output=");
    write_all(&report.output[..report.output_len]);
    write_all(b"\n");
    for record in report.audit.iter().take(report.audit_len) {
        write_all(b"GINUX_AUDIT: sequence=");
        write_u64(record.sequence as u64);
        write_all(b" syscall=");
        write_u64(record.syscall);
        write_all(b" action=");
        write_all(match record.action {
            AuditAction::Emulate => b"emulate",
            AuditAction::Mediate => b"mediate",
            AuditAction::Deny => b"deny",
        });
        write_all(b" result=");
        write_i64(record.result);
        write_all(b"\n");
    }
    if report.audit_len != 5
        || report.audit[2].syscall != 999
        || report.audit[2].action != AuditAction::Deny
        || report.audit[2].result != -38
    {
        runtime_fail(b"expected deny audit missing");
    }
    line(b"GINUX_RUNTIME: direct-host-syscalls=impossible interpreted-syscall=internal-event");
    line(b"GATE3: PASS");
    exit_process(0)
}

fn runtime_load_fail(error: LoadError) -> ! {
    write_all(b"GATE3: FAIL: elf rejected reason=");
    line(match error {
        LoadError::Truncated => b"truncated",
        LoadError::InvalidMagic => b"invalid-magic",
        LoadError::UnsupportedClass => b"unsupported-class",
        LoadError::UnsupportedEndian => b"unsupported-endian",
        LoadError::UnsupportedType => b"unsupported-type",
        LoadError::UnsupportedMachine => b"unsupported-machine",
        LoadError::InvalidProgramHeaders => b"invalid-program-headers",
        LoadError::UnsupportedInterpreter => b"dynamic-interpreter",
        LoadError::InvalidSegment => b"invalid-segment",
        LoadError::SegmentOverlap => b"segment-overlap",
        LoadError::WriteExecuteSegment => b"write-execute-segment",
        LoadError::InvalidEntry => b"invalid-entry",
    });
    exit_process(1)
}

fn runtime_fail(reason: &[u8]) -> ! {
    write_all(b"GATE3: FAIL: ");
    line(reason);
    exit_process(1)
}

fn tracee() -> ! {
    let traced = unsafe { syscall4(SYS_PTRACE, PTRACE_TRACEME, 0, 0, 0) };
    if traced < 0 {
        unsafe { syscall1(SYS_EXIT_HOST, 110) };
        loop {
            core::hint::spin_loop();
        }
    }

    let host_identity = managed_host_identity();
    if host_identity.drop_root
        && (unsafe { syscall2(SYS_SETGROUPS, 0, 0) } < 0
            || unsafe { syscall1(SYS_SETGID, host_identity.gid) } < 0
            || unsafe { syscall1(SYS_SETUID, host_identity.uid) } < 0)
    {
        unsafe { syscall1(SYS_EXIT_HOST, 112) };
        loop {
            core::hint::spin_loop();
        }
    }
    if unsafe { syscall5(SYS_PRCTL, PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) } < 0 {
        unsafe { syscall1(SYS_EXIT_HOST, 113) };
        loop {
            core::hint::spin_loop();
        }
    }

    static PATH: &[u8] = b"/var/tmp/ginux-managed-payload\0";
    let argv = [PATH.as_ptr(), core::ptr::null()];
    let envp: [*const u8; 1] = [core::ptr::null()];
    unsafe {
        syscall3(
            SYS_EXECVE,
            PATH.as_ptr() as usize,
            argv.as_ptr() as usize,
            envp.as_ptr() as usize,
        );
        syscall1(SYS_EXIT_HOST, 111);
    }
    loop {
        core::hint::spin_loop();
    }
}

fn supervise_setup_fail(pid: usize, reason: &[u8]) -> ! {
    kill_tracee(pid);
    fail(reason)
}

fn supervise(pid: usize) -> ! {
    let mut status = 0i32;
    if wait(pid, &mut status) < 0 || !stopped(status) {
        fail(b"payload did not stop after exec");
    }

    // Until PTRACE_O_EXITKILL is in place, exiting would detach the stopped
    // payload and let it run untraced. Both setup failures kill and reap it
    // before reporting, so it never runs past its stop after execve.
    let options = PTRACE_O_TRACESYSGOOD | PTRACE_O_EXITKILL;
    if ptrace(PTRACE_SETOPTIONS, pid, 0, options) < 0 {
        supervise_setup_fail(pid, b"PTRACE_SETOPTIONS failed");
    }
    if ptrace(PTRACE_SYSEMU, pid, 0, 0) < 0 {
        supervise_setup_fail(pid, b"PTRACE_SYSEMU unavailable");
    }

    let mut saw_getpid = false;
    let mut saw_write = false;
    let mut saw_uname = false;

    loop {
        status = 0;
        if wait(pid, &mut status) < 0 {
            fail(b"wait4 failed");
        }
        if !stopped(status) {
            fail(b"payload exited outside Ginux dispatch");
        }

        let signal = ((status >> 8) & 0xff) as u8;
        if signal != (5 | 0x80) && signal != 5 {
            fail(b"unexpected trace stop");
        }

        let mut regs = core::mem::MaybeUninit::<UserRegs>::uninit();
        if ptrace(PTRACE_GETREGS, pid, 0, regs.as_mut_ptr() as usize) < 0 {
            fail(b"PTRACE_GETREGS failed");
        }
        // PTRACE_GETREGS initializes the complete architecture register set.
        let mut regs = unsafe { regs.assume_init() };

        let decision = decide(regs.orig_rax);
        match decision.action {
            Action::Emulate if decision.syscall == SYS_GETPID => {
                saw_getpid = true;
                regs.rax = VIRTUAL_PID;
                line(b"GINUX: syscall=getpid decision=emulate result=4242");
            }
            Action::Mediate if decision.syscall == SYS_WRITE => {
                saw_write = true;
                if regs.rdi != 1 || regs.rdx == 0 || regs.rdx > 4096 {
                    regs.rax = (-EPERM) as u64;
                    line(b"GINUX: syscall=write decision=deny reason=invalid-arguments");
                } else if !read_tracee_word(pid, regs.rsi as usize) {
                    regs.rax = (-EPERM) as u64;
                    line(b"GINUX: syscall=write decision=deny reason=invalid-memory");
                } else {
                    regs.rax = regs.rdx;
                    line(b"GINUX: syscall=write decision=mediate host-write=not-executed");
                }
            }
            Action::Deny(errno) if decision.syscall == SYS_UNAME => {
                saw_uname = true;
                regs.rax = (-(errno as i64)) as u64;
                line(b"GINUX: syscall=uname decision=deny errno=EPERM");
            }
            Action::Emulate if decision.syscall == SYS_EXIT => {
                let success = regs.rdi == 0 && saw_getpid && saw_write && saw_uname;
                kill_tracee(pid);
                if success {
                    line(b"GINUX: direct-host-syscall bypass=not-observed");
                    line(b"GATE1: PASS");
                    exit_process(0);
                }
                fail(b"payload reported failure");
            }
            Action::Deny(errno) => {
                regs.rax = (-(errno as i64)) as u64;
                line(b"GINUX: syscall=unknown decision=deny errno=ENOSYS");
            }
            _ => {
                regs.rax = (-ENOSYS) as u64;
                line(b"GINUX: syscall=unexpected decision=deny errno=ENOSYS");
            }
        }

        if ptrace(PTRACE_SETREGS, pid, 0, &regs as *const _ as usize) < 0 {
            fail(b"PTRACE_SETREGS failed");
        }
        if ptrace(PTRACE_SYSEMU, pid, 0, 0) < 0 {
            fail(b"PTRACE_SYSEMU resume failed");
        }
    }
}

fn native_limit_cpus(pid: usize, vcpus: u64) -> bool {
    if vcpus == 0 || vcpus > 64 {
        return false;
    }
    let mask = if vcpus == 64 {
        u64::MAX
    } else {
        (1u64 << vcpus) - 1
    };
    unsafe {
        syscall3(
            SYS_SCHED_SETAFFINITY_HOST,
            pid,
            core::mem::size_of::<u64>(),
            &mask as *const _ as usize,
        ) >= 0
    }
}

fn read_tracee_u32(pid: usize, address: usize) -> Option<u32> {
    let mut value = [0u8; 4];
    read_tracee_bytes(pid, address, &mut value).then(|| u32::from_ne_bytes(value))
}

fn virtual_console_stat() -> [u8; 144] {
    let mut stat = [0u8; 144];
    stat[0..8].copy_from_slice(&1u64.to_ne_bytes());
    stat[8..16].copy_from_slice(&1u64.to_ne_bytes());
    stat[16..24].copy_from_slice(&1u64.to_ne_bytes());
    stat[24..28].copy_from_slice(&0o20_600u32.to_ne_bytes());
    stat[40..48].copy_from_slice(&0x500u64.to_ne_bytes());
    stat[56..64].copy_from_slice(&4096i64.to_ne_bytes());
    stat
}

fn tracee_string_equals(pid: usize, address: usize, expected: &[u8]) -> bool {
    if address == 0 {
        return false;
    }
    let mut offset = 0usize;
    while offset <= expected.len() {
        let mut word = 0u64;
        if ptrace(
            PTRACE_PEEKDATA,
            pid,
            address.saturating_add(offset),
            &mut word as *mut _ as usize,
        ) < 0
        {
            return false;
        }
        let bytes = word.to_ne_bytes();
        for byte in bytes {
            if offset == expected.len() {
                return byte == 0;
            }
            if byte != expected[offset] {
                return false;
            }
            offset += 1;
        }
    }
    false
}

fn tracee_string_bounded(pid: usize, address: usize, allow_empty: bool) -> bool {
    if address == 0 {
        return false;
    }
    let mut offset = 0usize;
    while offset < 4096 {
        let mut word = 0u64;
        if ptrace(
            PTRACE_PEEKDATA,
            pid,
            address.saturating_add(offset),
            &mut word as *mut _ as usize,
        ) < 0
        {
            return false;
        }
        for byte in word.to_ne_bytes() {
            if byte == 0 {
                return allow_empty || offset != 0;
            }
            offset += 1;
            if offset >= 4096 {
                return false;
            }
        }
    }
    false
}

fn tracee_string_starts_with(pid: usize, address: usize, prefix: &[u8]) -> bool {
    if address == 0 || prefix.is_empty() {
        return false;
    }
    let mut offset = 0usize;
    while offset < prefix.len() {
        let mut word = 0u64;
        if ptrace(
            PTRACE_PEEKDATA,
            pid,
            address.saturating_add(offset),
            &mut word as *mut _ as usize,
        ) < 0
        {
            return false;
        }
        for byte in word.to_ne_bytes() {
            if offset == prefix.len() {
                return true;
            }
            if byte != prefix[offset] {
                return false;
            }
            offset += 1;
        }
    }
    true
}

fn tracee_cgroup_procs_path(pid: usize, address: usize) -> bool {
    const PREFIX: &[u8] = b"/sys/fs/cgroup/";
    const SUFFIX: &[u8] = b"/cgroup.procs";
    if address == 0 {
        return false;
    }
    let mut path = [0u8; 512];
    let mut length = 0usize;
    while length < path.len() {
        let mut word = 0u64;
        if ptrace(
            PTRACE_PEEKDATA,
            pid,
            address.saturating_add(length),
            &mut word as *mut _ as usize,
        ) < 0
        {
            return false;
        }
        for byte in word.to_ne_bytes() {
            if byte == 0 {
                return length > PREFIX.len() + SUFFIX.len()
                    && path[..PREFIX.len()] == *PREFIX
                    && path[..length].ends_with(SUFFIX);
            }
            if length >= path.len() {
                return false;
            }
            path[length] = byte;
            length += 1;
        }
    }
    false
}

fn tracee_single_component_below(pid: usize, address: usize, prefix: &[u8]) -> bool {
    if address == 0 {
        return false;
    }
    let mut offset = 0usize;
    let mut component_length = 0usize;
    while offset < 256 {
        let mut word = 0u64;
        if ptrace(
            PTRACE_PEEKDATA,
            pid,
            address.saturating_add(offset),
            &mut word as *mut _ as usize,
        ) < 0
        {
            return false;
        }
        for byte in word.to_ne_bytes() {
            if offset < prefix.len() {
                if byte != prefix[offset] {
                    return false;
                }
            } else if byte == 0 {
                return component_length > 0;
            } else if byte == b'/' || !byte.is_ascii_graphic() {
                return false;
            } else {
                component_length += 1;
            }
            offset += 1;
            if offset >= 256 {
                return false;
            }
        }
    }
    false
}

#[allow(dead_code)]
fn translate_proc_self_path(
    host_pid: usize,
    address: usize,
    virtual_pid: u32,
    output: &mut [u8],
) -> Option<usize> {
    const PREFIX: &[u8] = b"/proc/self/";
    let mut input = [0u8; 96];
    let mut length = 0usize;
    while length < input.len() {
        let mut word = 0u64;
        if ptrace(
            PTRACE_PEEKDATA,
            host_pid,
            address.saturating_add(length),
            &mut word as *mut _ as usize,
        ) < 0
        {
            return None;
        }
        for byte in word.to_ne_bytes() {
            if byte == 0 {
                if length <= PREFIX.len() || input[..PREFIX.len()] != *PREFIX {
                    return None;
                }
                let mut output_len = 0usize;
                native_buffer_append(output, &mut output_len, b"/proc/")?;
                native_buffer_append_u32(output, &mut output_len, virtual_pid)?;
                native_buffer_append(output, &mut output_len, b"/")?;
                native_buffer_append(output, &mut output_len, &input[PREFIX.len()..length])?;
                if output_len >= output.len() {
                    return None;
                }
                output[output_len] = 0;
                return Some(output_len);
            }
            input[length] = byte;
            length += 1;
            if length >= input.len() {
                return None;
            }
        }
    }
    None
}

fn translate_proc_self_fd_target(
    host_pid: usize,
    address: usize,
    output: &mut [u8],
) -> Option<usize> {
    const PREFIX: &[u8] = b"/proc/self/fd/";
    let mut input = [0u8; 64];
    let mut input_len = 0usize;
    loop {
        let mut word = 0u64;
        if ptrace(
            PTRACE_PEEKDATA,
            host_pid,
            address.saturating_add(input_len),
            &mut word as *mut _ as usize,
        ) < 0
        {
            return None;
        }
        for byte in word.to_ne_bytes() {
            if byte == 0 {
                if input_len <= PREFIX.len() || input[..PREFIX.len()] != *PREFIX {
                    return None;
                }
                let digits = &input[PREFIX.len()..input_len];
                if digits.is_empty() || !digits.iter().all(u8::is_ascii_digit) {
                    return None;
                }

                let mut fd = 0usize;
                for digit in digits {
                    fd = fd.checked_mul(10)?.checked_add((digit - b'0') as usize)?;
                }
                return native_fd_instance_target(host_pid, fd, output);
            }
            if input_len >= input.len() {
                return None;
            }
            input[input_len] = byte;
            input_len += 1;
        }
    }
}

/// Whether a linkat whose source is `/proc/self/fd/N` is refused by the
/// filesystem path rules. `target` is the instance path the source is
/// rewritten to (translate_proc_self_fd_target), None when N's file has no
/// instance path. It is resolved in the instance root as the kernel will
/// resolve the rewritten source, following its final link only with
/// AT_SYMLINK_FOLLOW (`follow_final`), so an O_PATH descriptor of a link into
/// a denied directory is judged by the file the link reaches. A source that
/// cannot be judged is denied. With no deny entries this returns at once.
#[inline(never)]
fn native_proc_fd_link_denied(
    config: &InstanceConfig,
    root_descriptor: usize,
    target: Option<&[u8]>,
    follow_final: bool,
) -> bool {
    if !config.filesystem_changes_restricted() {
        return false;
    }
    let Some(target) = target else {
        return true;
    };
    let mut resolved = [0u8; NATIVE_PATH_MAX + 1];
    let Some(resolved_len) =
        native_resolve_instance_path(root_descriptor, target, follow_final, &mut resolved)
    else {
        return true;
    };
    let denied =
        config.filesystem_change_denied(&resolved[..resolved_len], FilesystemChange::Write);
    if denied {
        write_all(b"GINUX_POLICY_PATH: requested=");
        write_all(target);
        write_all(b" resolved=");
        write_all(&resolved[..resolved_len]);
        write_all(b"\n");
    }
    denied
}

fn read_tracee_c_string(pid: usize, address: usize, output: &mut [u8]) -> Option<usize> {
    if address == 0 || output.is_empty() {
        return None;
    }
    let mut length = 0usize;
    while length < output.len() {
        let mut word = 0u64;
        if ptrace(
            PTRACE_PEEKDATA,
            pid,
            address.saturating_add(length),
            &mut word as *mut _ as usize,
        ) < 0
        {
            return None;
        }
        for byte in word.to_ne_bytes() {
            if byte == 0 {
                if length >= output.len() {
                    return None;
                }
                output[length] = 0;
                return Some(length);
            }
            if length + 1 >= output.len() {
                return None;
            }
            output[length] = byte;
            length += 1;
        }
    }
    None
}

fn native_proc_link_instance_target(
    host_pid: usize,
    suffix: &[u8],
    output: &mut [u8],
) -> Option<usize> {
    let mut root_link = [0u8; 64];
    let mut root_len = 0usize;
    native_buffer_append(&mut root_link, &mut root_len, b"/proc/")?;
    native_buffer_append_u32(&mut root_link, &mut root_len, u32::try_from(host_pid).ok()?)?;
    native_buffer_append(&mut root_link, &mut root_len, b"/root")?;
    root_link[root_len] = 0;

    let mut target_link = [0u8; 96];
    let mut target_len = 0usize;
    native_buffer_append(&mut target_link, &mut target_len, b"/proc/")?;
    native_buffer_append_u32(
        &mut target_link,
        &mut target_len,
        u32::try_from(host_pid).ok()?,
    )?;
    native_buffer_append(&mut target_link, &mut target_len, suffix)?;
    target_link[target_len] = 0;

    let mut root_target = [0u8; NATIVE_PATH_MAX];
    let root_count = unsafe {
        syscall4(
            ginux_core::SYS_READLINKAT as usize,
            AT_FDCWD,
            root_link.as_ptr() as usize,
            root_target.as_mut_ptr() as usize,
            root_target.len(),
        )
    };
    let mut target = [0u8; NATIVE_PATH_MAX];
    let target_count = unsafe {
        syscall4(
            ginux_core::SYS_READLINKAT as usize,
            AT_FDCWD,
            target_link.as_ptr() as usize,
            target.as_mut_ptr() as usize,
            target.len(),
        )
    };
    if root_count <= 0
        || target_count < root_count
        || root_count as usize >= root_target.len()
        || target_count as usize >= target.len()
    {
        return None;
    }
    let root_count = root_count as usize;
    let target_count = target_count as usize;
    if target[..root_count] != root_target[..root_count] {
        return None;
    }
    let suffix = if target_count == root_count {
        b"/".as_slice()
    } else {
        if target[root_count] != b'/' {
            return None;
        }
        &target[root_count..target_count]
    };
    if suffix.len() >= output.len() {
        return None;
    }
    output[..suffix.len()].copy_from_slice(suffix);
    Some(suffix.len())
}

/// The absolute instance path a path argument names: relative paths are
/// joined to the caller's cwd or `dirfd` (both already resolved names). It
/// is not normalised: `..` may only be applied after the component before it
/// has been resolved (native_resolve_instance_path), or a link such as
/// `/work/y -> /inputs/sub` in `/work/y/../f` would be skipped.
fn native_instance_path(
    host_pid: usize,
    dirfd: u64,
    address: usize,
    output: &mut [u8],
) -> Option<usize> {
    let mut raw = [0u8; NATIVE_PATH_MAX];
    let raw_len = read_tracee_c_string(host_pid, address, &mut raw)?;
    if raw_len == 0 {
        return None;
    }
    let mut length = 0usize;
    if raw[0] != b'/' {
        let mut base = [0u8; NATIVE_PATH_MAX];
        let base_len = if dirfd as u32 == (-100i32) as u32 {
            native_proc_link_instance_target(host_pid, b"/cwd", &mut base)?
        } else {
            native_fd_instance_target(host_pid, dirfd as usize, &mut base)?
        };
        native_buffer_append(output, &mut length, &base[..base_len])?;
        native_buffer_append(output, &mut length, b"/")?;
    }
    native_buffer_append(output, &mut length, &raw[..raw_len])?;
    Some(length)
}

/// Resolve an absolute instance path (native_instance_path) the way the
/// kernel walks it, inside the instance root: each component is looked up
/// in the resolved, link-free prefix before it; a symbolic link is replaced
/// by its target (absolute targets restart at the instance root) before any
/// later `..` is applied, so `..` always leaves a real directory. The final
/// component is followed only with `follow_final` (calls that remove,
/// rename or create a name act on the link itself). At most 40 links are
/// followed, as by the kernel, and at most 256 components are walked, link
/// targets included. Once a component does not exist, the rest of the path
/// cannot name a link and is applied by name. A path that cannot be resolved
/// within those bounds (too long, a link that cannot be read, too many links
/// or components) is None, which callers treat as denied.
fn native_resolve_instance_path(
    root_descriptor: usize,
    path: &[u8],
    follow_final: bool,
    output: &mut [u8],
) -> Option<usize> {
    const AT_SYMLINK_NOFOLLOW: usize = 0x100;
    const S_IFMT: u32 = 0o170000;
    const S_IFLNK: u32 = 0o120000;
    const MAX_SYMLINKS: usize = 40;
    const MAX_COMPONENTS: usize = 256;

    // `pending[position..pending_len]` is what is left to walk; `current`
    // the resolved prefix, relative to the root and NUL-terminated.
    let mut pending = [0u8; 2 * NATIVE_PATH_MAX];
    let mut pending_len = 0usize;
    native_buffer_append(&mut pending, &mut pending_len, path)?;
    let mut position = 0usize;
    let mut current = [0u8; NATIVE_PATH_MAX];
    let mut current_len = 0usize;
    let mut links = 0usize;
    let mut components = 0usize;
    let mut missing = false;
    loop {
        while position < pending_len && pending[position] == b'/' {
            position += 1;
        }
        if position >= pending_len {
            break;
        }
        let component_end = pending[position..pending_len]
            .iter()
            .position(|byte| *byte == b'/')
            .map_or(pending_len, |offset| position + offset);
        let (start, end) = (position, component_end);
        position = component_end;
        components += 1;
        if components > MAX_COMPONENTS {
            return None;
        }
        let last = pending[position..pending_len]
            .iter()
            .all(|byte| *byte == b'/');
        if &pending[start..end] == b"." {
            continue;
        }
        if &pending[start..end] == b".." {
            current_len = current[..current_len]
                .iter()
                .rposition(|byte| *byte == b'/')
                .unwrap_or(0);
            current[current_len] = 0;
            continue;
        }
        let parent_len = current_len;
        if current_len != 0 {
            current[current_len] = b'/';
            current_len += 1;
        }
        if current_len + (end - start) + 1 > current.len() {
            return None;
        }
        current[current_len..current_len + (end - start)].copy_from_slice(&pending[start..end]);
        current_len += end - start;
        current[current_len] = 0;
        if missing || (last && !follow_final) {
            continue;
        }
        let mut stat = [0u8; 144];
        let result = unsafe {
            syscall4(
                SYS_NEWFSTATAT_HOST,
                root_descriptor,
                current.as_ptr() as usize,
                stat.as_mut_ptr() as usize,
                AT_SYMLINK_NOFOLLOW,
            )
        };
        if result < 0 {
            missing = true;
            continue;
        }
        let mode = u32::from_ne_bytes([stat[24], stat[25], stat[26], stat[27]]);
        if mode & S_IFMT != S_IFLNK {
            continue;
        }
        links += 1;
        if links > MAX_SYMLINKS {
            return None;
        }
        let mut target = [0u8; NATIVE_PATH_MAX];
        let target_len = unsafe {
            syscall4(
                ginux_core::SYS_READLINKAT as usize,
                root_descriptor,
                current.as_ptr() as usize,
                target.as_mut_ptr() as usize,
                target.len(),
            )
        };
        if target_len <= 0 || target_len as usize >= target.len() {
            return None;
        }
        let target_len = target_len as usize;
        let mut next = [0u8; 2 * NATIVE_PATH_MAX];
        let mut next_len = 0usize;
        native_buffer_append(&mut next, &mut next_len, &target[..target_len])?;
        native_buffer_append(&mut next, &mut next_len, b"/")?;
        native_buffer_append(&mut next, &mut next_len, &pending[position..pending_len])?;
        pending[..next_len].copy_from_slice(&next[..next_len]);
        pending_len = next_len;
        position = 0;
        current_len = if target[0] == b'/' { 0 } else { parent_len };
        current[current_len] = 0;
    }
    let mut length = 0usize;
    native_buffer_append(output, &mut length, b"/")?;
    native_buffer_append(output, &mut length, &current[..current_len])?;
    Some(length)
}

/// What a call does to the path it names.
#[derive(Clone, Copy, Eq, PartialEq)]
enum PathChange {
    /// Changes, renames away or removes what is there.
    Write,
    /// An open that makes the file if it is missing and writes it otherwise.
    OpenCreate,
    /// Puts a name there, replacing what has it (a rename).
    Create,
    /// Makes a new name, and fails without effect if it exists.
    CreateNew,
}

/// Whether `resolved`, a link-free path in the instance root, may not be
/// changed as `call` does. Where only the missing grant refuses it and the
/// call can have no effect (making a name that exists, changing one that does
/// not), it is left to the kernel, whose EEXIST or ENOENT programs rely on:
/// nobody in the instance may make or remove that name in between. An
/// explicit deny always refuses.
fn native_change_denied(
    config: &InstanceConfig,
    root_descriptor: usize,
    resolved: &[u8],
    call: PathChange,
) -> bool {
    if config.filesystem_write_denied(resolved) {
        return true;
    }
    let denied = |change| config.filesystem_change_denied(resolved, change);
    let exists = || native_instance_name_exists(root_descriptor, resolved);
    match call {
        PathChange::Write => {
            denied(FilesystemChange::Write)
                && (ginux_instance::is_standard_device(resolved) || exists())
        }
        PathChange::Create => {
            denied(FilesystemChange::Create) || (denied(FilesystemChange::Write) && exists())
        }
        PathChange::CreateNew => denied(FilesystemChange::Create) && !exists(),
        // The supervisor serves the standard devices itself, so they need no
        // file in the root.
        PathChange::OpenCreate if ginux_instance::is_standard_device(resolved) => {
            denied(FilesystemChange::Write)
        }
        PathChange::OpenCreate => {
            let (write, create) = (
                denied(FilesystemChange::Write),
                denied(FilesystemChange::Create),
            );
            if write == create || exists() {
                write
            } else {
                create
            }
        }
    }
}

fn native_instance_name_exists(root_descriptor: usize, resolved: &[u8]) -> bool {
    const SYS_NEWFSTATAT_HOST: usize = 262;
    const AT_SYMLINK_NOFOLLOW: usize = 0x100;
    let relative = resolved.strip_prefix(b"/").unwrap_or(resolved);
    let mut name = [0u8; NATIVE_PATH_MAX + 1];
    if relative.is_empty() {
        return true;
    }
    if relative.len() >= name.len() {
        return false;
    }
    name[..relative.len()].copy_from_slice(relative);
    let mut stat = [0u8; 144];
    unsafe {
        syscall4(
            SYS_NEWFSTATAT_HOST,
            root_descriptor,
            name.as_ptr() as usize,
            stat.as_mut_ptr() as usize,
            AT_SYMLINK_NOFOLLOW,
        ) == 0
    }
}

/// Whether a write to the path argument is refused by the filesystem and
/// device lists. With no such rules this returns at once, without touching the
/// buffers native_write_path_resolved_denied needs. `follow_final` is false
/// for calls that act on the final name itself (unlink, rmdir, rename,
/// link, symlink, mkdir, mknod), so a link to a denied file can be removed or
/// replaced. A path that cannot be resolved is denied.
fn native_write_path_denied(
    config: &InstanceConfig,
    root_descriptor: usize,
    host_pid: usize,
    dirfd: u64,
    address: usize,
    follow_final: bool,
    call: PathChange,
) -> bool {
    if !config.filesystem_changes_restricted() {
        return false;
    }
    native_write_path_resolved_denied(
        config,
        root_descriptor,
        host_pid,
        dirfd,
        address,
        follow_final,
        call,
    )
}

#[inline(never)]
fn native_write_path_resolved_denied(
    config: &InstanceConfig,
    root_descriptor: usize,
    host_pid: usize,
    dirfd: u64,
    address: usize,
    follow_final: bool,
    call: PathChange,
) -> bool {
    let mut path = [0u8; 2 * NATIVE_PATH_MAX];
    let Some(length) = native_instance_path(host_pid, dirfd, address, &mut path) else {
        return true;
    };
    let mut resolved = [0u8; NATIVE_PATH_MAX + 1];
    let Some(resolved_len) = native_resolve_instance_path(
        root_descriptor,
        &path[..length],
        follow_final,
        &mut resolved,
    ) else {
        return true;
    };
    let denied = native_change_denied(config, root_descriptor, &resolved[..resolved_len], call);
    if denied {
        write_all(b"GINUX_POLICY_PATH: requested=");
        write_all(&path[..length]);
        write_all(b" resolved=");
        write_all(&resolved[..resolved_len]);
        write_all(b"\n");
    }
    denied
}

/// A write open of `/dev/fd/N` is a write to the file descriptor N names, so
/// the path rules apply to that file's instance path, read once with the
/// request (native_reopen_request); an unlinked file is judged by its last
/// path. It reserves no buffer of its own, so it costs nothing with an empty
/// path rules. A descriptor whose file has no instance path (a pipe, a socket,
/// the console, a file outside the root) is not judged: a write reopen is
/// always served as a copy of N (NativeReopen::by_path), and a copy cannot
/// give more access than N already has.
fn native_reopen_write_denied(config: &InstanceConfig, reopen: &NativeReopen) -> bool {
    if !config.filesystem_changes_restricted() || !reopen.write_intent() {
        return false;
    }
    let Some(target) = reopen.target() else {
        return false;
    };
    let target = target.strip_suffix(b" (deleted)").unwrap_or(target);
    let denied = config.filesystem_change_denied(target, FilesystemChange::Write);
    if denied {
        write_all(b"GINUX_POLICY_PATH: requested=/dev/fd/");
        write_u64(reopen.fd as u64);
        write_all(b" resolved=");
        write_all(target);
        write_all(b"\n");
    }
    denied
}

/// A write to the file the tracee's descriptor `fd` names (fsetxattr,
/// futimens, an AT_EMPTY_PATH call), judged by that file's instance path; an
/// unlinked file by its last path. With no deny entries this returns at once.
/// A descriptor whose file has no instance path (a pipe, a socket, a file
/// outside the root) cannot be judged and is denied, except the console
/// (`console`), whose host file is never one the path rules cover.
fn native_fd_write_denied(
    config: &InstanceConfig,
    host_pid: usize,
    fd: u64,
    console: bool,
) -> bool {
    if !config.filesystem_changes_restricted() {
        return false;
    }
    native_fd_resolved_write_denied(config, host_pid, Some(fd as u32), console)
}

/// native_fd_write_denied for descriptor `fd`, or for the caller's working
/// directory when `fd` is None (AT_FDCWD with an empty path).
#[inline(never)]
fn native_fd_resolved_write_denied(
    config: &InstanceConfig,
    host_pid: usize,
    fd: Option<u32>,
    console: bool,
) -> bool {
    let mut target = [0u8; NATIVE_PATH_MAX];
    let resolved = match fd {
        Some(fd) => native_fd_instance_target(host_pid, fd as usize, &mut target),
        None => native_proc_link_instance_target(host_pid, b"/cwd", &mut target),
    };
    let Some(length) = resolved else {
        return !console;
    };
    let target = &target[..length];
    let target = target.strip_suffix(b" (deleted)").unwrap_or(target);
    let denied = config.filesystem_change_denied(target, FilesystemChange::Write);
    if denied {
        match fd {
            Some(fd) => {
                write_all(b"GINUX_POLICY_PATH: requested=fd:");
                write_u64(fd as u64);
            }
            None => write_all(b"GINUX_POLICY_PATH: requested=cwd"),
        }
        write_all(b" resolved=");
        write_all(target);
        write_all(b"\n");
    }
    denied
}

/// Build the NUL-terminated `/proc/<host_pid>/fd/<fd>` path in `output`.
fn native_proc_fd_link(host_pid: usize, fd: usize, output: &mut [u8]) -> Option<usize> {
    let mut length = 0usize;
    native_buffer_append(output, &mut length, b"/proc/")?;
    native_buffer_append_u32(output, &mut length, u32::try_from(host_pid).ok()?)?;
    native_buffer_append(output, &mut length, b"/fd/")?;
    native_buffer_append_u32(output, &mut length, u32::try_from(fd).ok()?)?;
    if length >= output.len() {
        return None;
    }
    output[length] = 0;
    Some(length)
}

/// Probe the device number of the kernel's shared memfd mount once at
/// supervisor startup. Returns `None` if `memfd_create` is unavailable.
fn native_probe_memfd_device() -> Option<u64> {
    const MFD_CLOEXEC: usize = 1;
    const MFD_NOEXEC_SEAL: usize = 8;
    let mut own = unsafe {
        syscall2(
            ginux_core::SYS_MEMFD_CREATE as usize,
            c"ginux-memfd-probe".as_ptr() as usize,
            MFD_CLOEXEC | MFD_NOEXEC_SEAL,
        )
    };
    if own < 0 {
        own = unsafe {
            syscall2(
                ginux_core::SYS_MEMFD_CREATE as usize,
                c"ginux-memfd-probe".as_ptr() as usize,
                MFD_CLOEXEC,
            )
        };
    }
    if own < 0 {
        return None;
    }
    let mut own_stat = [0u64; 18];
    let result = unsafe { syscall2(SYS_FSTAT, own as usize, own_stat.as_mut_ptr() as usize) };
    let _ = unsafe { syscall1(SYS_CLOSE_HOST, own as usize) };
    (result == 0).then_some(own_stat[0])
}

/// Whether the tracee's descriptor `fd` is open on a memfd. It has no
/// instance path, so a deny entry cannot name it. The `/memfd:` link prefix
/// is checked first so other host filesystems (such as a slow or hung NFS
/// mount) are never stat'd; the real check is link count 0 on the shared
/// memfd mount's device recorded at startup. A huge page memfd is on another
/// device and stays refused, as does anything that cannot be examined.
fn native_fd_is_memfd(host_pid: usize, fd: u64, memfd_device: Option<u64>) -> bool {
    let Some(memfd_device) = memfd_device else {
        return false;
    };
    let mut path = [0u8; 64];
    if native_proc_fd_link(host_pid, fd as u32 as usize, &mut path).is_none() {
        return false;
    }
    let mut prefix = [0u8; 7];
    let link_len = unsafe {
        syscall4(
            ginux_core::SYS_READLINKAT as usize,
            AT_FDCWD,
            path.as_ptr() as usize,
            prefix.as_mut_ptr() as usize,
            prefix.len(),
        )
    };
    if link_len != prefix.len() as isize || &prefix != b"/memfd:" {
        return false;
    }
    let mut stat = [0u64; 18];
    let stat_result = unsafe {
        syscall4(
            SYS_NEWFSTATAT_HOST,
            AT_FDCWD,
            path.as_ptr() as usize,
            stat.as_mut_ptr() as usize,
            0,
        )
    };
    stat_result == 0 && stat[2] == 0 && stat[0] == memfd_device
}

/// ioctl requests that only read: terminal queries, FIONREAD, the
/// descriptor flag requests (FIONBIO, FIOCLEX, FIONCLEX) and the inode and
/// extent queries. The kernel reads the request as 32 bits. Every other
/// request is judged by the path rules (native_ioctl_write_denied), since
/// many change the file their descriptor names, on a read-only descriptor
/// too (FS_IOC_SETFLAGS, FS_IOC_FSSETXATTR, FS_IOC_SETVERSION,
/// FS_IOC_ENABLE_VERITY, encryption policies, btrfs snapshots, ...).
const fn native_read_only_ioctl(request: u64) -> bool {
    matches!(
        request as u32,
        0x5401 // TCGETS
            | 0x5405 // TCGETA
            | 0x540f // TIOCGPGRP
            | 0x5411 // TIOCOUTQ
            | 0x5413 // TIOCGWINSZ
            | 0x5415 // TIOCMGET
            | 0x5419 // TIOCGSOFTCAR
            | 0x541b // FIONREAD
            | 0x5424 // TIOCGETD
            | 0x5429 // TIOCGSID
            | 0x802c_542a // TCGETS2
            | 0x8004_5430 // TIOCGPTN
            | 0x8004_5432 // TIOCGDEV
            | 0x8004_5438 // TIOCGPKT
            | 0x8004_5439 // TIOCGPTLCK
            | 0x8004_5440 // TIOCGEXCL
            | 0x5421 // FIONBIO
            | 0x5450 // FIONCLEX
            | 0x5451 // FIOCLEX
            | 0x5460 // FIOQSIZE
            | 0x8008_6601 // FS_IOC_GETFLAGS
            | 0x8004_6601 // FS_IOC32_GETFLAGS
            | 0x801c_581f // FS_IOC_FSGETXATTR
            | 0x8008_7601 // FS_IOC_GETVERSION
            | 0x8004_7601 // FS_IOC32_GETVERSION
            | 0x2 // FIGETBSZ
            | 0xc020_660b // FS_IOC_FIEMAP
            | 0xc004_6686 // FS_IOC_MEASURE_VERITY
    )
}

/// Whether an ioctl that is not a known query (native_read_only_ioctl) is
/// refused by the path rules: it is judged as a write to the file its
/// descriptor names (native_fd_write_denied). A descriptor that has an
/// instance path is judged by it whatever its type. One without an
/// instance path whose host file is not a regular file or a directory (a
/// pipe, a socket, an event or terminal descriptor) is, like the console,
/// nothing the path rules cover, so its requests reach the kernel; a regular
/// file or directory without an instance path, or a descriptor that cannot
/// be examined, cannot be judged and is denied. With no deny entries this
/// returns at once.
fn native_ioctl_write_denied(
    config: &InstanceConfig,
    host_pid: usize,
    fd: u64,
    console: bool,
) -> bool {
    if !config.filesystem_changes_restricted() {
        return false;
    }
    let exempt = console || !native_fd_names_file(host_pid, fd as u32 as usize);
    native_fd_resolved_write_denied(config, host_pid, Some(fd as u32), exempt)
}

/// Whether the tracee's descriptor `fd` is open on a regular file or a
/// directory. A descriptor whose file cannot be examined counts as one, so
/// it is judged (fail closed).
fn native_fd_names_file(host_pid: usize, fd: usize) -> bool {
    const S_IFMT: u32 = 0o170000;
    native_fd_stat(host_pid, fd)
        .is_none_or(|stat| matches!(stat[3] as u32 & S_IFMT, 0o100000 | 0o040000))
}

/// The host `struct stat` of the file the tracee's descriptor `fd` is open
/// on, from `/proc/HOST/fd/N` of the calling task.
fn native_fd_stat(host_pid: usize, fd: usize) -> Option<[u64; 18]> {
    const SYS_NEWFSTATAT_HOST: usize = 262;
    let mut path = [0u8; 64];
    native_task_fd_path(&mut path, host_pid, b"/fd/", fd)?;
    let mut stat = [0u64; 18];
    let result = unsafe {
        syscall4(
            SYS_NEWFSTATAT_HOST,
            AT_FDCWD,
            path.as_ptr() as usize,
            stat.as_mut_ptr() as usize,
            0,
        )
    };
    (result >= 0).then_some(stat)
}

/// Whether ftruncate or fallocate on descriptor `fd` is refused by the deny
/// list: judged as native_fd_write_denied judges it, except that a memfd,
/// which has no name a deny entry could cover, reaches the kernel. A file
/// with an instance path is judged by it whatever it is called. With no deny
/// entries this returns at once.
fn native_fd_resize_denied(
    config: &InstanceConfig,
    host_pid: usize,
    fd: u64,
    console: bool,
    memfd_device: Option<u64>,
) -> bool {
    if !config.filesystem_changes_restricted() {
        return false;
    }
    let exempt = console || native_fd_is_memfd(host_pid, fd, memfd_device);
    native_fd_resolved_write_denied(config, host_pid, Some(fd as u32), exempt)
}

/// A write through `dirfd` and a path (native_write_path_denied). With
/// AT_EMPTY_PATH and an empty path the call acts on the file `dirfd` names,
/// or on the working directory for AT_FDCWD, which is judged instead
/// (native_fd_write_denied; `console` is whether `dirfd` is the console); an
/// empty path without it stays unresolvable and is denied.
#[allow(clippy::too_many_arguments)]
fn native_at_write_denied(
    config: &InstanceConfig,
    root_descriptor: usize,
    host_pid: usize,
    dirfd: u64,
    address: usize,
    follow_final: bool,
    empty_path: bool,
    console: bool,
) -> bool {
    if !config.filesystem_changes_restricted() {
        return false;
    }
    if empty_path && tracee_string_equals(host_pid, address, b"") {
        return if dirfd as u32 == AT_FDCWD as u32 {
            native_fd_resolved_write_denied(config, host_pid, None, false)
        } else {
            native_fd_resolved_write_denied(config, host_pid, Some(dirfd as u32), console)
        };
    }
    native_write_path_resolved_denied(
        config,
        root_descriptor,
        host_pid,
        dirfd,
        address,
        follow_final,
        PathChange::Write,
    )
}

/// Whether creating the name `name`, a path already copied from the tracee
/// (an AF_UNIX bind address), is refused by the path rules. It is judged as
/// native_write_path_denied judges a path argument that acts on the final
/// name: relative to the caller's cwd, resolved in the instance root without
/// following its last component. A name that cannot be resolved is denied.
/// With no deny entries this returns at once.
#[inline(never)]
fn native_write_name_denied(
    config: &InstanceConfig,
    root_descriptor: usize,
    host_pid: usize,
    name: &[u8],
) -> bool {
    if !config.filesystem_changes_restricted() {
        return false;
    }
    if name.is_empty() {
        return true;
    }
    let mut path = [0u8; 2 * NATIVE_PATH_MAX];
    let mut length = 0usize;
    if name[0] != b'/' {
        let mut base = [0u8; NATIVE_PATH_MAX];
        let Some(base_len) = native_proc_link_instance_target(host_pid, b"/cwd", &mut base) else {
            return true;
        };
        if native_buffer_append(&mut path, &mut length, &base[..base_len]).is_none()
            || native_buffer_append(&mut path, &mut length, b"/").is_none()
        {
            return true;
        }
    }
    if native_buffer_append(&mut path, &mut length, name).is_none() {
        return true;
    }
    let mut resolved = [0u8; NATIVE_PATH_MAX + 1];
    let Some(resolved_len) =
        native_resolve_instance_path(root_descriptor, &path[..length], false, &mut resolved)
    else {
        return true;
    };
    let denied =
        config.filesystem_change_denied(&resolved[..resolved_len], FilesystemChange::Create);
    if denied {
        write_all(b"GINUX_POLICY_PATH: requested=");
        write_all(&path[..length]);
        write_all(b" resolved=");
        write_all(&resolved[..resolved_len]);
        write_all(b"\n");
    }
    denied
}

fn native_setid_path_denied(
    config: &InstanceConfig,
    root_descriptor: usize,
    host_pid: usize,
    dirfd: u64,
    address: usize,
    mode: u64,
) -> bool {
    if mode & 0o6000 == 0 {
        return false;
    }
    let mut path = [0u8; 2 * NATIVE_PATH_MAX];
    let Some(length) = native_instance_path(host_pid, dirfd, address, &mut path) else {
        return true;
    };
    let mut resolved = [0u8; NATIVE_PATH_MAX + 1];
    let Some(resolved_len) =
        native_resolve_instance_path(root_descriptor, &path[..length], true, &mut resolved)
    else {
        return true;
    };
    config.privilege_setid_denied(
        &resolved[..resolved_len],
        mode & 0o4000 != 0,
        mode & 0o2000 != 0,
    )
}

fn native_setid_fd_denied(config: &InstanceConfig, host_pid: usize, fd: usize, mode: u64) -> bool {
    if mode & 0o6000 == 0 {
        return false;
    }
    let mut path = [0u8; NATIVE_PATH_MAX];
    let Some(length) = native_fd_instance_target(host_pid, fd, &mut path) else {
        return true;
    };
    config.privilege_setid_denied(&path[..length], mode & 0o4000 != 0, mode & 0o2000 != 0)
}

fn native_device_create_denied(
    config: &InstanceConfig,
    root_descriptor: usize,
    host_pid: usize,
    dirfd: u64,
    address: usize,
) -> bool {
    let mut path = [0u8; 2 * NATIVE_PATH_MAX];
    let Some(length) = native_instance_path(host_pid, dirfd, address, &mut path) else {
        return true;
    };
    let mut resolved = [0u8; NATIVE_PATH_MAX + 1];
    let Some(resolved_len) =
        native_resolve_instance_path(root_descriptor, &path[..length], false, &mut resolved)
    else {
        return true;
    };
    config.device_create_denied(&resolved[..resolved_len])
}

/// Emulates systemd's propagation link, linkat(AT_FDCWD, "/proc/self/fd/N",
/// AT_FDCWD, "/run/systemd/propagate/...", AT_SYMLINK_FOLLOW). The parent of
/// the new name is opened from the instance root without following any
/// symlink. A walk of /proc/<pid>/root/... keeps the supervisor's root, so
/// `..` at the instance root, or an absolute symlink the workload planted
/// on the path, would leave the instance.
#[inline(never)]
fn native_link_tracee_fd_into_instance(
    host_pid: usize,
    root_descriptor: usize,
    source_fd: usize,
    destination_address: usize,
) -> i64 {
    const O_PATH: u64 = 0o10_000_000;
    const O_CLOEXEC: u64 = 0o2_000_000;
    // RESOLVE_NO_SYMLINKS also refuses magic links.
    const RESOLVE_NO_SYMLINKS: u64 = 0x04;
    const RESOLVE_IN_ROOT: u64 = 0x10;
    const AT_SYMLINK_FOLLOW: usize = 0x400;

    let mut source = [0u8; 96];
    if native_proc_fd_link(host_pid, source_fd, &mut source).is_none() {
        return -22;
    }

    let mut instance_path = [0u8; NATIVE_PATH_MAX];
    let Some(instance_path_len) =
        read_tracee_c_string(host_pid, destination_address, &mut instance_path)
    else {
        return -EFAULT;
    };
    // `.` and `..` would let the name leave the propagation directory.
    if instance_path_len == 0
        || instance_path[0] != b'/'
        || !instance_path[..instance_path_len].starts_with(b"/run/systemd/propagate/")
        || instance_path[..instance_path_len]
            .split(|byte| *byte == b'/')
            .any(|component| component == b"." || component == b"..")
    {
        return -EPERM;
    }
    // The new name follows the last slash; the read left it NUL-terminated.
    // Ending the parent at that slash leaves it relative to the root.
    let slash = instance_path[..instance_path_len]
        .iter()
        .rposition(|byte| *byte == b'/')
        .unwrap_or(0);
    if slash + 1 == instance_path_len {
        return -2;
    }
    instance_path[slash] = 0;

    let how = [
        O_PATH | O_DIRECTORY_HOST as u64 | O_CLOEXEC,
        0,
        RESOLVE_IN_ROOT | RESOLVE_NO_SYMLINKS,
    ];
    // RESOLVE_IN_ROOT answers EAGAIN when a rename or mount raced the walk;
    // it is tried again, and a walk that keeps racing is refused (EPERM). A
    // kernel without openat2 (ENOSYS, before Linux 5.6) cannot confine the
    // walk, so the link is not made: EXDEV, which linkat callers such as
    // systemd take as "copy instead".
    let mut parent = -11;
    for _ in 0..3 {
        parent = unsafe {
            syscall4(
                SYS_OPENAT2_HOST,
                root_descriptor,
                instance_path[1..].as_ptr() as usize,
                how.as_ptr() as usize,
                core::mem::size_of_val(&how),
            )
        };
        if parent != -11 {
            break;
        }
    }
    match parent {
        -11 => return -EPERM,
        -38 => return -18,
        error if error < 0 => return error as i64,
        _ => {}
    }
    let result = unsafe {
        syscall5(
            ginux_core::SYS_LINKAT as usize,
            AT_FDCWD,
            source.as_ptr() as usize,
            parent as usize,
            instance_path[slash + 1..].as_ptr() as usize,
            AT_SYMLINK_FOLLOW,
        ) as i64
    };
    let _ = unsafe { syscall1(SYS_CLOSE_HOST, parent as usize) };
    result
}

/// Link a tracee descriptor whose inode has no remaining name — an unnamed
/// O_TMPFILE, or a file unlinked while open — at the destination a
/// `linkat(AT_FDCWD, "/proc/self/fd/N", newdirfd, name, AT_SYMLINK_FOLLOW)`
/// asked for. The tracee's root has no /proc, so the supervisor follows
/// `/proc/<host_pid>/fd/N` itself. Only an inode whose proc target lies under
/// the instance root reaches here (native_link_instance_target), and the
/// destination directory is resolved beneath the instance root, never through
/// the supervisor's own paths (openat2 RESOLVE_IN_ROOT), before the new name
/// is created there as linkat creates it (EEXIST when it is taken). The caller
/// has already judged the source and the destination, and turns the result
/// into the tracee's return value.
#[inline(never)]
fn native_link_unlinked_tracee_fd_into_instance(
    host_pid: usize,
    root_descriptor: usize,
    source_fd: usize,
    newdirfd: u64,
    destination_address: usize,
) -> i64 {
    #[repr(C)]
    struct OpenHow {
        flags: u64,
        mode: u64,
        resolve: u64,
    }
    let mut source = [0u8; 64];
    let mut source_len = 0usize;
    if native_buffer_append(&mut source, &mut source_len, b"/proc/").is_none()
        || native_buffer_append_u32(
            &mut source,
            &mut source_len,
            u32::try_from(host_pid).unwrap_or(u32::MAX),
        )
        .is_none()
        || native_buffer_append(&mut source, &mut source_len, b"/fd/").is_none()
        || native_buffer_append_u32(
            &mut source,
            &mut source_len,
            u32::try_from(source_fd).unwrap_or(u32::MAX),
        )
        .is_none()
        || source_len >= source.len()
    {
        return -EINVAL;
    }
    source[source_len] = 0;

    // The destination as the tracee named it, relative to its dirfd or cwd
    // and rooted at the instance root. `..` is applied by the walk below, not
    // here.
    let mut destination = [0u8; NATIVE_PATH_MAX];
    let Some(destination_len) =
        native_instance_path(host_pid, newdirfd, destination_address, &mut destination)
    else {
        return -EFAULT;
    };
    let Some(separator) = destination[..destination_len]
        .iter()
        .rposition(|byte| *byte == b'/')
    else {
        return -EINVAL;
    };
    let leaf = &destination[separator + 1..destination_len];
    if leaf.is_empty() || leaf == b"." || leaf == b".." {
        return -EINVAL;
    }
    let mut parent_path = [0u8; NATIVE_PATH_MAX];
    let parent_len = if separator <= 1 {
        parent_path[0] = b'.';
        1
    } else {
        parent_path[..separator - 1].copy_from_slice(&destination[1..separator]);
        separator - 1
    };
    parent_path[parent_len] = 0;
    // Absolute links restart at the root and `..` stops there, as under the
    // tracee's chroot; no magic link is followed.
    let how = OpenHow {
        // O_PATH | O_DIRECTORY | O_CLOEXEC
        flags: 0x29_0000,
        mode: 0,
        // RESOLVE_NO_MAGICLINKS | RESOLVE_IN_ROOT
        resolve: 0x02 | 0x10,
    };
    let mut parent = -11;
    for _ in 0..3 {
        parent = unsafe {
            syscall4(
                SYS_OPENAT2_HOST,
                root_descriptor,
                parent_path.as_ptr() as usize,
                &how as *const OpenHow as usize,
                core::mem::size_of::<OpenHow>(),
            )
        };
        if parent != -11 {
            break;
        }
    }
    match parent {
        -11 => return -EPERM,
        -38 => return -18,
        error if error < 0 => return error as i64,
        _ => {}
    }
    let mut leaf_with_nul = [0u8; NATIVE_PATH_MAX];
    leaf_with_nul[..leaf.len()].copy_from_slice(leaf);
    let result = unsafe {
        syscall5(
            ginux_core::SYS_LINKAT as usize,
            AT_FDCWD,
            source.as_ptr() as usize,
            parent as usize,
            leaf_with_nul.as_ptr() as usize,
            0x400,
        ) as i64
    };
    let _ = unsafe { syscall1(SYS_CLOSE_HOST, parent as usize) };
    result
}

fn native_fd_instance_target(host_pid: usize, fd: usize, output: &mut [u8]) -> Option<usize> {
    native_link_instance_target(host_pid, host_pid, fd, output)
}

/// The instance path of descriptor `fd` of process `owner` (the tracee, or
/// the supervisor for a duplicate it holds), relative to the root of the
/// tracee `host_pid`.
fn native_link_instance_target(
    host_pid: usize,
    owner: usize,
    fd: usize,
    output: &mut [u8],
) -> Option<usize> {
    let mut root_link = [0u8; 64];
    let mut root_link_len = 0usize;
    native_buffer_append(&mut root_link, &mut root_link_len, b"/proc/")?;
    native_buffer_append_u32(
        &mut root_link,
        &mut root_link_len,
        u32::try_from(host_pid).ok()?,
    )?;
    native_buffer_append(&mut root_link, &mut root_link_len, b"/root")?;
    root_link[root_link_len] = 0;

    let mut fd_link = [0u8; 80];
    native_proc_fd_link(owner, fd, &mut fd_link)?;

    let mut root_target = [0u8; NATIVE_PATH_MAX];
    let root_count = unsafe {
        syscall4(
            ginux_core::SYS_READLINKAT as usize,
            AT_FDCWD,
            root_link.as_ptr() as usize,
            root_target.as_mut_ptr() as usize,
            root_target.len(),
        )
    };
    let mut fd_target = [0u8; NATIVE_PATH_MAX];
    let fd_count = unsafe {
        syscall4(
            ginux_core::SYS_READLINKAT as usize,
            AT_FDCWD,
            fd_link.as_ptr() as usize,
            fd_target.as_mut_ptr() as usize,
            fd_target.len(),
        )
    };
    // readlink truncates silently: a full buffer may hold only a prefix of
    // the name, which must not be taken for the file.
    if root_count <= 0
        || fd_count < root_count
        || root_count as usize >= root_target.len()
        || fd_count as usize >= fd_target.len()
    {
        return None;
    }
    let root_count = root_count as usize;
    let fd_count = fd_count as usize;
    if fd_target[..root_count] != root_target[..root_count] {
        return None;
    }
    if fd_count == root_count {
        output[0] = b'/';
        output[1] = 0;
        return Some(1);
    }
    if fd_target[root_count] != b'/' {
        return None;
    }
    let suffix = &fd_target[root_count..fd_count];
    if suffix.len() >= output.len() {
        return None;
    }
    output[..suffix.len()].copy_from_slice(suffix);
    output[suffix.len()] = 0;
    Some(suffix.len())
}

fn write_uts_field(output: &mut [u8; 65 * 6], field: usize, value: &[u8]) {
    let start = field * 65;
    let count = core::cmp::min(value.len(), 64);
    output[start..start + count].copy_from_slice(&value[..count]);
}

fn read_tracee_bytes(pid: usize, address: usize, output: &mut [u8]) -> bool {
    address != 0 && supervisor::peek_tracee_bytes(pid, address, output) == output.len() as i64
}

/// The identity a stat-family result reports for an owner that is neither the
/// tracee's host identity nor given a virtual identity: Linux's default
/// overflowuid and overflowgid, the id the kernel shows for an unmapped id.
/// Ginux has no per-file virtual owner record (the emulated chown, fchown,
/// lchown and fchownat change nothing) and no id map, so every other host
/// owner, root's image files included, reads as this id. A workload whose
/// virtual uid or gid is this value cannot tell its own files from them.
const NATIVE_OVERFLOW_ID: u32 = 65534;

/// Translate the owner in a successful stat-family result, for uid and gid
/// independently: the tracee's host uid (gid) reads as its virtual uid (gid),
/// as getuid and getgid report them, so a program that compares a file's
/// owner with geteuid (git's safe.directory check) finds its own files its
/// own; any other owner reads as NATIVE_OVERFLOW_ID, never as a host id.
///
/// x86-64 struct stat stores st_uid and st_gid (32 bits each) at byte offsets
/// 28 and 32. struct statx stores stx_uid and stx_gid at 20 and 24, valid
/// only where its stx_mask (offset 0) has STATX_UID and STATX_GID; a field
/// outside the mask is not an owner and stays as the kernel left it.
/// Returns false when the buffer cannot be read or written.
fn native_rewrite_owner(
    tracee_pid: usize,
    address: usize,
    statx: bool,
    host: (u32, u32),
    virtual_owner: (u32, u32),
) -> bool {
    const STATX_UID: u32 = 0x8;
    const STATX_GID: u32 = 0x10;
    let (offset, mask) = if statx {
        let Some(mask) = read_tracee_u32(tracee_pid, address) else {
            return false;
        };
        (20, mask)
    } else {
        (28, STATX_UID | STATX_GID)
    };
    let mut identity = [0u8; 8];
    if !read_tracee_bytes(tracee_pid, address.saturating_add(offset), &mut identity) {
        return false;
    }
    let uid = u32::from_ne_bytes([identity[0], identity[1], identity[2], identity[3]]);
    let gid = u32::from_ne_bytes([identity[4], identity[5], identity[6], identity[7]]);
    let mapped_uid = match (mask & STATX_UID != 0, uid == host.0) {
        (false, _) => uid,
        (true, true) => virtual_owner.0,
        (true, false) => NATIVE_OVERFLOW_ID,
    };
    let mapped_gid = match (mask & STATX_GID != 0, gid == host.1) {
        (false, _) => gid,
        (true, true) => virtual_owner.1,
        (true, false) => NATIVE_OVERFLOW_ID,
    };
    if (mapped_uid, mapped_gid) == (uid, gid) {
        return true;
    }
    identity[..4].copy_from_slice(&mapped_uid.to_ne_bytes());
    identity[4..].copy_from_slice(&mapped_gid.to_ne_bytes());
    write_tracee_bytes(tracee_pid, address.saturating_add(offset), &identity)
}

fn native_virtual_ucred(
    sender_host_pid: usize,
    tasks: &[Option<NativeSupervisorTask>; 128],
    retired: &[NativeRetiredCredential; 128],
    current: NativeSupervisorTask,
    processes: &ProcessTable<128>,
) -> Option<[u8; 12]> {
    let sender = if current.host_pid == sender_host_pid {
        Some(current)
    } else {
        tasks
            .iter()
            .flatten()
            .find(|candidate| candidate.host_pid == sender_host_pid)
            .copied()
    };
    let mut encoded = [0u8; 12];
    if let Some(sender) = sender {
        encoded[..4].copy_from_slice(&sender.virtual_id.pid.to_ne_bytes());
        if let Ok(view) = processes.view(sender.virtual_id) {
            encoded[4..8].copy_from_slice(&view.credentials.uid.to_ne_bytes());
            encoded[8..12].copy_from_slice(&view.credentials.gid.to_ne_bytes());
        }
    } else if let Some(sender) = retired
        .iter()
        .find(|candidate| candidate.lifetime_pidfd >= 0 && candidate.host_pid == sender_host_pid)
    {
        encoded[..4].copy_from_slice(&sender.virtual_pid.to_ne_bytes());
        encoded[4..8].copy_from_slice(&sender.uid.to_ne_bytes());
        encoded[8..12].copy_from_slice(&sender.gid.to_ne_bytes());
    } else {
        // A queued datagram can outlive its already-reaped sender. Never expose
        // an unmatched host PID or host credentials through the virtual ABI.
        encoded[4..8].copy_from_slice(&65534u32.to_ne_bytes());
        encoded[8..12].copy_from_slice(&65534u32.to_ne_bytes());
    }
    Some(encoded)
}

/// A child of the caller's process whose exit is recorded but not yet
/// collected, as SIGCHLD names it: virtual pid, uid, si_code and si_status.
fn native_exited_child(
    current: NativeSupervisorTask,
    tasks: &[Option<NativeSupervisorTask>; 128],
    processes: &ProcessTable<128>,
) -> Option<(u32, u32, i32, i32)> {
    let process = native_task_process(processes, current.virtual_id);
    tasks.iter().flatten().find_map(|candidate| {
        if candidate.tracing {
            return None;
        }
        let view = processes.view(candidate.virtual_id).ok()?;
        if view.parent != process {
            return None;
        }
        match view.state {
            TaskState::Exited(status) => Some((view.tgid, view.credentials.uid, 1, status)),
            TaskState::Signaled(number) => {
                Some((view.tgid, view.credentials.uid, 2, i32::from(number)))
            }
            TaskState::Running => None,
        }
    })
}

/// The `si_code` of a POSIX timer's signal. Its record names the timer where a
/// sender would stand.
const SI_TIMER: i32 = -2;

/// Whether a task is at the delivery stop of a POSIX timer's signal.
fn native_timer_signal(host_pid: usize) -> bool {
    let mut info = [0u64; 16];
    ptrace(0x4202, host_pid, 0, info.as_mut_ptr() as usize) >= 0 && info[1] as i32 == SI_TIMER
}

/// Rewrites the sender recorded in a signal-delivery stop from host to virtual
/// identity. The kernel stores the sender's host thread-group id and host uid;
/// a program that compares `si_pid` with its own `getpid()` (glibc does for
/// the setuid and cancellation signals) would otherwise ignore the signal.
/// Stops without a siginfo (group stops) and tasks that just died are left
/// alone; no failure here may end the instance.
fn native_project_signal_sender(
    host_pid: usize,
    signal: u8,
    exited_child: Option<(u32, u32, i32, i32)>,
    tasks: &[Option<NativeSupervisorTask>; 128],
    retired: &[NativeRetiredCredential; 128],
    current: NativeSupervisorTask,
    processes: &ProcessTable<128>,
) {
    let mut info = [0u64; 16];
    if ptrace(0x4202, host_pid, 0, info.as_mut_ptr() as usize) < 0 {
        return;
    }
    let bytes = unsafe { &mut *info.as_mut_ptr().cast::<[u8; 128]>() };
    if native_virtual_sender(
        bytes,
        signal,
        exited_child,
        tasks,
        retired,
        current,
        processes,
    ) {
        let _ = ptrace(0x4203, host_pid, 0, info.as_ptr() as usize);
    }
}

/// The same translation for a signal taken with rt_sigtimedwait. Such a signal
/// never has a delivery stop: the kernel writes its record straight to the
/// caller's buffer. Returns false when the record cannot be read or written.
fn native_project_waited_sender(
    host_pid: usize,
    address: usize,
    signal: u8,
    tasks: &[Option<NativeSupervisorTask>; 128],
    retired: &[NativeRetiredCredential; 128],
    current: NativeSupervisorTask,
    processes: &ProcessTable<128>,
) -> bool {
    // The fields of every record lie in the first 48 bytes; the kernel clears
    // the rest of the 128.
    let mut info = [0u8; 128];
    read_tracee_bytes(host_pid, address, &mut info[..48])
        && (!native_virtual_sender(
            &mut info,
            signal,
            native_exited_child(current, tasks, processes),
            tasks,
            retired,
            current,
            processes,
        ) || write_tracee_bytes(host_pid, address, &info[..48]))
}

/// Translates the sender fields of one siginfo record; false leaves the record
/// as it is. Only sender-bearing records are touched: SIGCHLD and user, queue
/// and tkill signals. Faults, timers and every other record keep their union.
///
/// `exited_child` is (virtual pid, uid, si_code, si_status) of a child whose
/// exit is recorded. A SIGCHLD the supervisor queued itself after recording
/// that exit comes from no task, so it takes the child's identity and the
/// child-state code the kernel's own notification would have carried.
fn native_virtual_sender(
    bytes: &mut [u8; 128],
    signal: u8,
    exited_child: Option<(u32, u32, i32, i32)>,
    tasks: &[Option<NativeSupervisorTask>; 128],
    retired: &[NativeRetiredCredential; 128],
    current: NativeSupervisorTask,
    processes: &ProcessTable<128>,
) -> bool {
    let code = i32::from_ne_bytes(bytes[8..12].try_into().unwrap());
    if code == SI_TIMER || signal != SIGCHLD as u8 && !matches!(code, 0 | -1 | -6) {
        return false;
    }
    let source = u32::from_ne_bytes(bytes[16..20].try_into().unwrap()) as usize;
    let Some(identity) = native_virtual_ucred(source, tasks, retired, current, processes) else {
        return false;
    };
    bytes[16..24].copy_from_slice(&identity[..8]);
    if signal == SIGCHLD as u8 && code == 0 && identity[..4] == [0; 4] {
        if let Some((child_pid, child_uid, child_code, child_status)) = exited_child {
            bytes[8..12].copy_from_slice(&child_code.to_ne_bytes());
            bytes[16..20].copy_from_slice(&child_pid.to_ne_bytes());
            bytes[20..24].copy_from_slice(&child_uid.to_ne_bytes());
            bytes[24..28].copy_from_slice(&child_status.to_ne_bytes());
            bytes[32..48].fill(0);
        }
    }
    true
}

fn native_rewrite_ucred(
    tracee_pid: usize,
    address: usize,
    tasks: &[Option<NativeSupervisorTask>; 128],
    retired: &[NativeRetiredCredential; 128],
    current: NativeSupervisorTask,
    processes: &ProcessTable<128>,
) -> bool {
    let Some(sender_host_pid) = read_tracee_u32(tracee_pid, address).map(|pid| pid as usize) else {
        return false;
    };
    let Some(encoded) = native_virtual_ucred(sender_host_pid, tasks, retired, current, processes)
    else {
        return false;
    };
    write_tracee_bytes(tracee_pid, address, &encoded)
}

fn native_rewrite_recvmsg_credentials(
    tracee_pid: usize,
    message_address: usize,
    tasks: &[Option<NativeSupervisorTask>; 128],
    retired: &[NativeRetiredCredential; 128],
    current: NativeSupervisorTask,
    processes: &ProcessTable<128>,
) -> bool {
    let mut message = [0u8; 56];
    if !read_tracee_bytes(tracee_pid, message_address, &mut message) {
        return false;
    }
    let control_address = u64::from_ne_bytes(message[32..40].try_into().unwrap_or([0; 8])) as usize;
    let control_length = u64::from_ne_bytes(message[40..48].try_into().unwrap_or([0; 8])) as usize;
    if control_address == 0 || control_length == 0 {
        return true;
    }
    let bounded_length = core::cmp::min(control_length, 1024);
    let mut control = [0u8; 1024];
    if !read_tracee_bytes(tracee_pid, control_address, &mut control[..bounded_length]) {
        return false;
    }
    let mut offset = 0usize;
    while offset.saturating_add(16) <= bounded_length {
        let length =
            u64::from_ne_bytes(control[offset..offset + 8].try_into().unwrap_or([0; 8])) as usize;
        if length < 16 || offset.saturating_add(length) > bounded_length {
            break;
        }
        let level = u32::from_ne_bytes(
            control[offset + 8..offset + 12]
                .try_into()
                .unwrap_or([0; 4]),
        );
        let kind = u32::from_ne_bytes(
            control[offset + 12..offset + 16]
                .try_into()
                .unwrap_or([0; 4]),
        );
        if level == 1 && kind == 2 && length >= 28 {
            let credential_address = control_address.saturating_add(offset).saturating_add(16);
            if !native_rewrite_ucred(
                tracee_pid,
                credential_address,
                tasks,
                retired,
                current,
                processes,
            ) {
                return false;
            }
        }
        offset = offset.saturating_add((length + 7) & !7);
    }
    true
}

fn write_tracee_bytes(pid: usize, address: usize, input: &[u8]) -> bool {
    address != 0 && supervisor::poke_tracee_bytes(pid, address, input).is_ok()
}

fn read_tracee_u64_pair(pid: usize, address: usize) -> Option<[u64; 2]> {
    if address == 0 {
        return None;
    }
    let mut values = [0u64; 2];
    for (index, value) in values.iter_mut().enumerate() {
        if ptrace(
            PTRACE_PEEKDATA,
            pid,
            address.saturating_add(index * 8),
            value as *mut _ as usize,
        ) < 0
        {
            return None;
        }
    }
    Some(values)
}

/// The descriptor an open path reopens: N of `/dev/fd/N` or
/// `/proc/self/fd/N`, and 0, 1 and 2 for `/dev/stdin`, `/dev/stdout` and
/// `/dev/stderr`. A number past the kernel's 32-bit descriptor range, or one
/// written with a leading zero (procfs has no `05`), names no descriptor
/// (usize::MAX, which native_reopen_copy answers with ENOENT) rather than
/// wrapping onto another one.
fn tracee_reopen_fd_number(pid: usize, address: usize) -> Option<usize> {
    let mut bytes = [0u8; 32];
    let length = read_tracee_c_string(pid, address, &mut bytes)?;
    let path = &bytes[..length];
    let digits = match path {
        b"/dev/stdin" => return Some(0),
        b"/dev/stdout" => return Some(1),
        b"/dev/stderr" => return Some(2),
        _ => path
            .strip_prefix(b"/dev/fd/")
            .or_else(|| path.strip_prefix(b"/proc/self/fd/"))?,
    };
    let fd = native_parse_u64(digits)?;
    if digits.len() > 1 && digits[0] == b'0' {
        return Some(usize::MAX);
    }
    Some(usize::try_from(fd).unwrap_or(usize::MAX))
}

/// `/proc/HOST/fd/N` or `/proc/HOST/fdinfo/N`, NUL-terminated, in `output`.
fn native_task_fd_path(
    output: &mut [u8; 64],
    host_pid: usize,
    leaf: &[u8],
    fd: usize,
) -> Option<()> {
    let mut length = 0usize;
    native_buffer_append(output, &mut length, b"/proc/")?;
    native_buffer_append_u64(output, &mut length, host_pid as u64)?;
    native_buffer_append(output, &mut length, leaf)?;
    native_buffer_append_u64(output, &mut length, fd as u64)?;
    if length >= output.len() {
        return None;
    }
    output[length] = 0;
    Some(())
}

/// The answer of a descriptor xattr call whose descriptor is open with the
/// file status flags `flags`: EBADF for an `O_PATH` reference, then the name
/// and value checks, then a file without extended attributes.
fn native_fd_xattr_result(
    host_pid: usize,
    xattr: ginux_core::XattrCall,
    flags: u64,
    registers: &UserRegs,
) -> i64 {
    const O_PATH: u64 = 0o10000000;
    if flags & O_PATH != 0 {
        return -EBADF;
    }
    tracee_io::xattr_arguments(host_pid, xattr, registers)
        .map_or_else(|error| error, |()| xattr.result)
}

/// The file status flags of the tracee's descriptor `fd` (the `flags:` line
/// of `/proc/HOST/fdinfo/N`, in octal), read from the task itself, so a
/// thread with its own descriptor table answers for that table.
fn native_task_fd_flags(host_pid: usize, fd: usize) -> Option<u64> {
    let mut path = [0u8; 64];
    native_task_fd_path(&mut path, host_pid, b"/fdinfo/", fd)?;
    let file = unsafe {
        syscall4(
            SYS_OPENAT_HOST,
            AT_FDCWD,
            path.as_ptr() as usize,
            O_RDONLY,
            0,
        )
    };
    if file < 0 {
        return None;
    }
    let mut text = [0u8; 256];
    let count = unsafe {
        syscall3(
            SYS_READ_HOST,
            file as usize,
            text.as_mut_ptr() as usize,
            text.len(),
        )
    };
    let _ = unsafe { syscall1(SYS_CLOSE_HOST, file as usize) };
    let text = text.get(..usize::try_from(count).ok()?)?;
    let line = text
        .split(|byte| *byte == b'\n')
        .find_map(|line| line.strip_prefix(b"flags:"))?;
    let digits = line.trim_ascii();
    if digits.is_empty() || !digits.iter().all(|digit| (b'0'..=b'7').contains(digit)) {
        return None;
    }
    digits.iter().try_fold(0u64, |value, digit| {
        value.checked_mul(8)?.checked_add(u64::from(digit - b'0'))
    })
}

/// An open of `/dev/fd/N` (tracee_reopen_fd_number), read from the tracee
/// once per stop: the descriptor, the open flags and the instance path of
/// N's file. Everything that judges or serves the open uses this reading.
struct NativeReopen {
    fd: usize,
    flags: u64,
    target: [u8; NATIVE_PATH_MAX],
    target_len: Option<usize>,
}

impl NativeReopen {
    /// O_WRONLY, O_RDWR, O_CREAT, O_TRUNC or O_APPEND.
    fn write_intent(&self) -> bool {
        const O_APPEND: u64 = 0o2000;
        self.flags & 3 != 0
            || self.flags & (O_CREATE_HOST as u64 | O_TRUNC_HOST as u64 | O_APPEND) != 0
    }

    /// The instance path of N's file, if it has one.
    fn target(&self) -> Option<&[u8]> {
        self.target_len.map(|length| &self.target[..length])
    }

    /// The NUL-terminated path a read-only reopen of a file still linked in
    /// the instance root opens: a new open file, as on Linux. Every other
    /// reopen, and every reopen with write intent, is a copy of N
    /// (native_reopen_copy), which cannot exceed N's own access and does not
    /// depend on the path rules. The path, NUL included, fits the replay
    /// mapping's translated string (native_path).
    fn by_path(&self) -> Option<&[u8]> {
        let length = self.target_len?;
        (!self.write_intent() && !self.target[..length].ends_with(b" (deleted)"))
            .then(|| &self.target[..=length])
    }
}

fn native_reopen_request(
    host_pid: usize,
    owner: usize,
    address: usize,
    flags: u64,
    virtual_fds: &[NativeVirtualKernelFd; NATIVE_VIRTUAL_KERNEL_FD_LIMIT],
) -> Option<NativeReopen> {
    let fd = tracee_reopen_fd_number(host_pid, address)?;
    if native_virtual_kernel_fd(virtual_fds, owner, fd as i64).is_some() {
        return None;
    }
    let mut reopen = NativeReopen {
        fd,
        flags,
        target: [0u8; NATIVE_PATH_MAX],
        target_len: None,
    };
    reopen.target_len = native_fd_instance_target(host_pid, fd, &mut reopen.target);
    Some(reopen)
}

/// Check that an open may be served as a copy of the tracee's descriptor N
/// (F_DUPFD of N in the tracee). The type of N's file comes from
/// `/proc/HOST/fd/N` and its status flags from `/proc/HOST/fdinfo/N`, both of
/// the calling task, so a thread is answered for its own table. These only
/// choose the answer: the copy is the tracee's own F_DUPFD, which cannot give
/// more than the descriptor it copies.
///
/// A copy shares the open file of descriptor N: its offset and its status
/// flags, unlike the fresh open file of a Linux reopen. So it must not grant
/// more than N does: the access asked for must be one N has (EACCES
/// otherwise), N must not be an O_PATH descriptor (EACCES), and a socket
/// cannot be opened (ENXIO, as on Linux). A closed descriptor is ENOENT.
/// O_APPEND is accepted when N already appends or its file is not a regular
/// file (where it changes nothing), and O_NONBLOCK when N is non-blocking
/// too; flags that would otherwise change the shared open file (O_APPEND,
/// O_NONBLOCK, O_DIRECT, ...) or that a copy cannot honour are EINVAL.
/// O_CREAT is accepted (the file exists), O_CREAT with O_EXCL is EEXIST, and
/// O_DIRECTORY needs a directory. A console descriptor's reads and writes are
/// mediated whatever its host access mode or kind, so a copy of one is
/// limited by neither, as for an open of /dev/tty or /dev/console.
///
/// O_TRUNC truncates only a regular file inside the instance root, and is
/// ignored for a file outside it (one the instance inherited, such as a host
/// log on a standard stream). The truncation never goes through a name or
/// the supervisor's credentials: the supervisor takes its own duplicate of
/// N's open file now (native_descriptor_pin), checks that exact open file (a
/// writable, non-O_PATH regular file whose name is inside the root), and
/// returns it; ftruncate on it once the copy exists (native_reopen_truncate)
/// is allowed by that open file's write mode alone. Returns that duplicate,
/// or -1 for no truncation.
fn native_reopen_copy(host_pid: usize, reopen: &NativeReopen, console: bool) -> Result<isize, i64> {
    const SYS_NEWFSTATAT_HOST: usize = 262;
    const O_EXCL: u64 = 0o200;
    const O_NOCTTY: u64 = 0o400;
    const O_APPEND: u64 = 0o2000;
    const O_NONBLOCK: u64 = 0o4000;
    const O_LARGEFILE: u64 = 0o100000;
    const O_PATH: u64 = 0o10000000;
    const S_IFMT: u32 = 0o170000;
    const S_IFREG: u32 = 0o100000;
    const S_IFDIR: u32 = 0o040000;
    const S_IFSOCK: u32 = 0o140000;
    let (fd, flags) = (reopen.fd, reopen.flags);
    if fd > i32::MAX as usize {
        return Err(-2);
    }
    let mut path = [0u8; 64];
    native_task_fd_path(&mut path, host_pid, b"/fd/", fd).ok_or(-2)?;
    let mut stat = [0u64; 18];
    let found = unsafe {
        syscall4(
            SYS_NEWFSTATAT_HOST,
            AT_FDCWD,
            path.as_ptr() as usize,
            stat.as_mut_ptr() as usize,
            0,
        )
    };
    if found < 0 {
        return Err(native_tracee_fd_error(found));
    }
    let status = native_task_fd_flags(host_pid, fd).ok_or(-2)?;
    let kind = stat[3] as u32 & S_IFMT;
    if kind == S_IFSOCK && !console {
        return Err(-6);
    }
    let append_ok = kind != S_IFREG || status & O_APPEND != 0;
    let nonblock_ok = status & O_NONBLOCK != 0;
    if flags
        & !(3
            | O_CLOEXEC
            | O_CREATE_HOST as u64
            | O_EXCL
            | O_NOCTTY
            | O_LARGEFILE
            | O_TRUNC_HOST as u64
            | O_DIRECTORY_HOST as u64
            | if append_ok { O_APPEND } else { 0 }
            | if nonblock_ok { O_NONBLOCK } else { 0 })
        != 0
        || flags & 3 == 3
    {
        return Err(-EINVAL);
    }
    if flags & O_CREATE_HOST as u64 != 0 && flags & O_EXCL != 0 {
        return Err(-17);
    }
    if flags & O_DIRECTORY_HOST as u64 != 0 && kind != S_IFDIR {
        return Err(-20);
    }
    let truncate =
        flags & O_TRUNC_HOST as u64 != 0 && kind == S_IFREG && reopen.target_len.is_some();
    let readable = |mode: u64| mode & 3 != 1;
    let writable = |mode: u64| mode & 3 != 0;
    if status & O_PATH != 0
        || (!console
            && ((readable(flags) && !readable(status))
                || ((writable(flags) || truncate) && !writable(status))))
    {
        return Err(-EACCES);
    }
    if !truncate {
        return Ok(-1);
    }
    let pinned = native_descriptor_pin(host_pid, fd)?;
    // The checks that allow the truncation are made on the pinned open file
    // itself, not on the tracee's table, which a sibling may change.
    let mut pinned_stat = [0u64; 18];
    let pinned_status = unsafe {
        syscall3(SYS_FCNTL_HOST, pinned as usize, 3 /* F_GETFL */, 0)
    };
    let regular = unsafe {
        syscall2(
            SYS_FSTAT,
            pinned as usize,
            pinned_stat.as_mut_ptr() as usize,
        )
    } >= 0
        && pinned_stat[3] as u32 & S_IFMT == S_IFREG;
    let pinned_status = pinned_status as u64;
    let mut name = [0u8; NATIVE_PATH_MAX];
    let inside = native_link_instance_target(
        host_pid,
        native_supervisor_pid(),
        pinned as usize,
        &mut name,
    )
    .is_some();
    if !regular || !inside {
        let _ = unsafe { syscall1(SYS_CLOSE_HOST, pinned as usize) };
        return Ok(-1);
    }
    if (pinned_status as i64) < 0 || pinned_status & O_PATH != 0 || !writable(pinned_status) {
        let _ = unsafe { syscall1(SYS_CLOSE_HOST, pinned as usize) };
        return Err(-EACCES);
    }
    Ok(pinned)
}

/// The supervisor's own duplicate of the tracee's descriptor `fd`: pidfd_getfd
/// through a pidfd of that exact task (PIDFD_THREAD, Linux 6.9), or of the
/// task when it leads its thread group on an older kernel. It is the task's
/// own table that is read, also for a thread that does not share its leader's.
/// A non-leader thread on a kernel without PIDFD_THREAD cannot be pinned: its
/// O_TRUNC reopen is EINVAL, and its unbound socket sends nothing.
fn native_descriptor_pin(host_pid: usize, fd: usize) -> Result<isize, i64> {
    const PIDFD_THREAD: usize = 0o200;
    let mut pidfd = unsafe { syscall2(SYS_PIDFD_OPEN, host_pid, PIDFD_THREAD) };
    if pidfd < 0 {
        pidfd = unsafe { syscall2(SYS_PIDFD_OPEN, host_pid, 0) };
    }
    if pidfd < 0 {
        return Err(-EINVAL);
    }
    let pinned = unsafe { syscall3(SYS_PIDFD_GETFD, pidfd as usize, fd, 0) };
    let _ = unsafe { syscall1(SYS_CLOSE_HOST, pidfd as usize) };
    if pinned < 0 {
        return Err(-2);
    }
    Ok(pinned)
}

fn native_supervisor_pid() -> usize {
    const SYS_GETPID: usize = 39;
    unsafe { syscall0(SYS_GETPID) as usize }
}

/// Truncate the open file a reopen with O_TRUNC pinned (native_reopen_copy)
/// when its copy exists, then release it. ftruncate on that descriptor needs
/// only its own write mode.
fn native_reopen_truncate(pinned: usize, copied: bool) {
    const SYS_FTRUNCATE: usize = 77;
    if copied {
        let _ = unsafe { syscall2(SYS_FTRUNCATE, pinned, 0) };
    }
    let _ = unsafe { syscall1(SYS_CLOSE_HOST, pinned) };
}

fn tracee_decimal_fd_path(pid: usize, address: usize) -> bool {
    const PREFIX: &[u8] = b"/proc/self/fd/";
    if address == 0 {
        return false;
    }
    let mut bytes = [0u8; 32];
    let mut offset = 0usize;
    while offset < bytes.len() {
        let mut word = 0u64;
        if ptrace(
            PTRACE_PEEKDATA,
            pid,
            address.saturating_add(offset),
            &mut word as *mut _ as usize,
        ) < 0
        {
            return false;
        }
        for byte in word.to_ne_bytes() {
            if byte == 0 {
                return offset > PREFIX.len()
                    && bytes[..PREFIX.len()] == *PREFIX
                    && bytes[PREFIX.len()..offset].iter().all(u8::is_ascii_digit);
            }
            bytes[offset] = byte;
            offset += 1;
            if offset >= bytes.len() {
                return false;
            }
        }
    }
    false
}

fn tracee_proc_self_fd_number(pid: usize, address: usize) -> Option<usize> {
    const PREFIX: &[u8] = b"/proc/self/fd/";
    if address == 0 {
        return None;
    }
    let mut bytes = [0u8; 32];
    let mut offset = 0usize;
    while offset < bytes.len() {
        let mut word = 0u64;
        if ptrace(
            PTRACE_PEEKDATA,
            pid,
            address.saturating_add(offset),
            &mut word as *mut _ as usize,
        ) < 0
        {
            return None;
        }
        for byte in word.to_ne_bytes() {
            if byte == 0 {
                if offset <= PREFIX.len()
                    || bytes[..PREFIX.len()] != *PREFIX
                    || !bytes[PREFIX.len()..offset].iter().all(u8::is_ascii_digit)
                {
                    return None;
                }
                let mut fd = 0usize;
                for digit in &bytes[PREFIX.len()..offset] {
                    fd = fd
                        .checked_mul(10)?
                        .checked_add(usize::from(*digit - b'0'))?;
                }
                return Some(fd);
            }
            if offset >= bytes.len() {
                return None;
            }
            bytes[offset] = byte;
            offset += 1;
        }
    }
    None
}

#[allow(dead_code)]
fn tracee_decimal_fdinfo_path(pid: usize, address: usize) -> Option<usize> {
    const PREFIX: &[u8] = b"/proc/self/fdinfo/";
    if address == 0 {
        return None;
    }
    let mut bytes = [0u8; 48];
    let mut offset = 0usize;
    while offset < bytes.len() {
        let mut word = 0u64;
        if ptrace(
            PTRACE_PEEKDATA,
            pid,
            address.saturating_add(offset),
            &mut word as *mut _ as usize,
        ) < 0
        {
            return None;
        }
        for byte in word.to_ne_bytes() {
            if byte == 0 {
                if offset <= PREFIX.len()
                    || bytes[..PREFIX.len()] != *PREFIX
                    || !bytes[PREFIX.len()..offset].iter().all(u8::is_ascii_digit)
                {
                    return None;
                }
                let mut fd = 0usize;
                for digit in &bytes[PREFIX.len()..offset] {
                    fd = fd
                        .checked_mul(10)?
                        .checked_add(usize::from(*digit - b'0'))?;
                }
                return Some(fd);
            }
            if offset >= bytes.len() {
                return None;
            }
            bytes[offset] = byte;
            offset += 1;
        }
    }
    None
}

fn write_tracee_string_to(fd: usize, pid: usize, address: usize) {
    if address == 0 {
        write_all_to(fd, b"(null)");
        return;
    }
    let mut offset = 0usize;
    while offset < 256 {
        let mut word = 0u64;
        if ptrace(
            PTRACE_PEEKDATA,
            pid,
            address.saturating_add(offset),
            &mut word as *mut _ as usize,
        ) < 0
        {
            write_all_to(fd, b"(unreadable)");
            return;
        }
        for byte in word.to_ne_bytes() {
            if byte == 0 {
                return;
            }
            if byte.is_ascii_graphic() || byte == b' ' {
                let printable = [byte];
                write_all_to(fd, &printable);
            } else {
                write_all_to(fd, b"?");
            }
            offset += 1;
            if offset >= 256 {
                return;
            }
        }
    }
}

fn line_to(fd: usize, message: &[u8]) {
    write_all_to(fd, message);
    write_all_to(fd, b"\n");
}

fn write_all_to(fd: usize, bytes: &[u8]) {
    let mut offset = 0;
    while offset < bytes.len() {
        let result = unsafe {
            syscall3(
                SYS_WRITE_HOST,
                fd,
                bytes.as_ptr().add(offset) as usize,
                bytes.len() - offset,
            )
        };
        if result <= 0 {
            return;
        }
        offset += result as usize;
    }
}

fn write_u64_to(fd: usize, mut value: u64) {
    let mut buffer = [0u8; 20];
    let mut index = buffer.len();
    if value == 0 {
        write_all_to(fd, b"0");
        return;
    }
    while value != 0 {
        index -= 1;
        buffer[index] = b'0' + (value % 10) as u8;
        value /= 10;
    }
    write_all_to(fd, &buffer[index..]);
}

fn write_i64_to(fd: usize, value: i64) {
    if value < 0 {
        write_all_to(fd, b"-");
        write_u64_to(fd, value.unsigned_abs());
    } else {
        write_u64_to(fd, value as u64);
    }
}
fn fail(reason: &[u8]) -> ! {
    write_all(b"GATE1: FAIL: ");
    line(reason);
    exit_process(1)
}
