//! Low-level supervision plumbing for the native supervisor.
//!
//! Owner: G-launch. Raw ptrace/wait loop helpers, host syscall shims, and the
//! supervisor console writers shared by every entry point. No workload policy
//! lives here; dispatch decisions belong to `dispatch`.

use core::arch::asm;
use core::sync::atomic::{AtomicU8, Ordering};

pub const SYS_WRITE_HOST: usize = 1;
pub const SYS_READ_HOST: usize = 0;
pub const SYS_CLOSE_HOST: usize = 3;
pub const SYS_FSTAT: usize = 5;
pub const SYS_RT_SIGPROCMASK: usize = 14;
pub const SYS_PREAD64: usize = 17;
pub const SYS_PWRITE64: usize = 18;
pub const SYS_FSYNC: usize = 74;
pub const SYS_CLOCK_GETTIME: usize = 228;
pub const SYS_CHDIR: usize = 80;
pub const SYS_SETGID: usize = 106;
pub const SYS_SETUID: usize = 105;
pub const SYS_SETGROUPS: usize = 116;
pub const SYS_GETUID: usize = 102;
pub const SYS_GETGID: usize = 104;
pub const SYS_PRCTL: usize = 157;
pub const SYS_CHROOT: usize = 161;
pub const SYS_PAUSE: usize = 34;
pub const SYS_FORK: usize = 57;
pub const SYS_EXECVE: usize = 59;
pub const SYS_EXIT_HOST: usize = 60;
pub const SYS_WAIT4: usize = 61;
pub const SYS_KILL: usize = 62;
pub const SYS_TGKILL: usize = 234;
pub const SYS_PTRACE: usize = 101;
pub const SYS_OPENAT_HOST: usize = 257;
pub const SYS_MKDIRAT_HOST: usize = 258;
pub const SYS_SIGNALFD4: usize = 289;
pub const SYS_PROCESS_VM_READV: usize = 310;
pub const SYS_PROCESS_VM_WRITEV: usize = 311;
pub const SYS_SECCOMP: usize = 317;
pub const SYS_PIDFD_OPEN: usize = 434;
pub const SYS_PIDFD_GETFD: usize = 438;
pub const AT_FDCWD: usize = (-100isize) as usize;
pub const O_RDONLY: usize = 0;
pub const O_RDWR: usize = 2;
pub const CLOCK_MONOTONIC: usize = 1;
pub const CLOCK_PROCESS_CPUTIME_ID: usize = 2;

pub const PTRACE_TRACEME: usize = 0;
pub const PTRACE_SEIZE: usize = 0x4206;
pub const PTRACE_INTERRUPT: usize = 0x4207;
pub const PTRACE_PEEKTEXT: usize = 1;
pub const PTRACE_POKETEXT: usize = 4;
pub const PTRACE_POKEDATA: usize = 5;
pub const PTRACE_CONT: usize = 7;
pub const PTRACE_PEEKDATA: usize = 2;
pub const PTRACE_KILL: usize = 8;
pub const PTRACE_GETREGS: usize = 12;
pub const PTRACE_SETREGS: usize = 13;
pub const PTRACE_SYSCALL: usize = 24;
pub const PTRACE_SYSEMU: usize = 31;
pub const PTRACE_SETOPTIONS: usize = 0x4200;
pub const PTRACE_SETSIGMASK: usize = 0x420b;
pub const PTRACE_GETEVENTMSG: usize = 0x4201;
pub const PTRACE_O_TRACESYSGOOD: usize = 1;
pub const PTRACE_O_TRACEFORK: usize = 1 << 1;
pub const PTRACE_O_TRACEEXEC: usize = 1 << 4;
pub const PTRACE_O_TRACEEXIT: usize = 1 << 6;
pub const PTRACE_O_TRACESECCOMP: usize = 1 << 7;
pub const PTRACE_O_EXITKILL: usize = 1 << 20;
pub const PTRACE_EVENT_FORK: usize = 1;
pub const PTRACE_EVENT_EXEC: usize = 4;
pub const PTRACE_EVENT_EXIT: usize = 6;
pub const PTRACE_EVENT_SECCOMP: usize = 7;

pub const EPERM: i64 = 1;
pub const ESRCH: i64 = 3;
pub const EBADF: i64 = 9;
pub const ECHILD: i64 = 10;
pub const EIO: i64 = 5;
pub const EFAULT: i64 = 14;
pub const EACCES: i64 = 13;
pub const EEXIST: i64 = 17;
pub const EINVAL: i64 = 22;
pub const EMFILE: i64 = 24;
pub const ENOSYS: i64 = 38;
pub const VIRTUAL_PID: u64 = 4242;
pub const SIG_BLOCK: usize = 0;
pub const SIGINT: usize = 2;
pub const SIGTERM: usize = 15;
pub const SIGKILL: usize = 9;
pub const SIGCONT: usize = 18;
pub const SIGSTOP: usize = 19;
pub const SIGTSTP: usize = 20;
pub const SIGCHLD: usize = 17;
pub const PR_SET_NO_NEW_PRIVS: usize = 38;
pub const SECCOMP_RET_ALLOW: u32 = 0x7fff_0000;
pub const SECCOMP_RET_TRACE: u32 = 0x7ff0_0000;
pub const SECCOMP_RET_USER_NOTIF: u32 = 0x7fc0_0000;
pub const SECCOMP_SET_MODE_FILTER: usize = 1;
pub const SECCOMP_FILTER_FLAG_NEW_LISTENER: usize = 1 << 3;
pub const HOST_NOBODY_UID: usize = 65_534;
pub const HOST_NOBODY_GID: usize = 65_534;

pub struct ManagedHostIdentity {
    pub uid: usize,
    pub gid: usize,
    pub drop_root: bool,
}

#[repr(C)]
pub struct SockFilter {
    code: u16,
    jt: u8,
    jf: u8,
    k: u32,
}

#[repr(C)]
pub struct SockFprog {
    len: u16,
    filter: *const SockFilter,
}

/// Install the compiled instance dispatch filter. Paranoid mode routes the
/// direct-safe yield operation through Ginux user notification and therefore
/// requests a notification listener. Selective mode executes that independently
/// cataloged and contract-approved operation directly and does not create an
/// unused listener; all other calls still enter Ginux through ptrace seccomp
/// events. Denied yield operations also use the trace path so the ordinary
/// contract owner returns the configured denial without starting a broker.
pub fn install_trace_filter(direct_yield: bool, notify_yield: bool) -> isize {
    const BPF_LD_W_ABS: u16 = 0x20;
    const BPF_JMP_JEQ_K: u16 = 0x15;
    const BPF_RET_K: u16 = 0x06;
    const AUDIT_ARCH_X86_64: u32 = 0xc000_003e;
    const INVALID_ARCH_DATA: u32 = 0xffff;
    let yield_action = if direct_yield {
        SECCOMP_RET_ALLOW
    } else if notify_yield {
        SECCOMP_RET_USER_NOTIF
    } else {
        SECCOMP_RET_TRACE
    };
    let paranoid_filter = [
        SockFilter {
            code: BPF_LD_W_ABS,
            jt: 0,
            jf: 0,
            k: 4,
        },
        SockFilter {
            code: BPF_JMP_JEQ_K,
            jt: 1,
            jf: 0,
            k: AUDIT_ARCH_X86_64,
        },
        SockFilter {
            code: BPF_RET_K,
            jt: 0,
            jf: 0,
            k: SECCOMP_RET_TRACE | INVALID_ARCH_DATA,
        },
        SockFilter {
            code: BPF_LD_W_ABS,
            jt: 0,
            jf: 0,
            k: 0,
        },
        SockFilter {
            code: BPF_JMP_JEQ_K,
            jt: 0,
            jf: 1,
            k: 24,
        },
        SockFilter {
            code: BPF_RET_K,
            jt: 0,
            jf: 0,
            k: yield_action,
        },
        SockFilter {
            code: BPF_RET_K,
            jt: 0,
            jf: 0,
            k: SECCOMP_RET_TRACE,
        },
    ];
    let program = SockFprog {
        len: paranoid_filter.len() as u16,
        filter: paranoid_filter.as_ptr(),
    };
    let flags = if notify_yield {
        SECCOMP_FILTER_FLAG_NEW_LISTENER
    } else {
        0
    };
    unsafe {
        syscall3(
            SYS_SECCOMP,
            SECCOMP_SET_MODE_FILTER,
            flags,
            &program as *const _ as usize,
        )
    }
}

/// The data the configured-launch filter attaches to its x86-64 trace
/// result. A seccomp stop carrying other data comes from a filter the
/// workload installed after this one, which won the tie between equal
/// actions.
pub const LAUNCH_FILTER_DATA: u32 = 0x4c47;

/// Install the configured-launch filter in the calling task, the bootstrap
/// tracee just before it executes the workload. Every later syscall of the
/// workload and of everything it creates stops in the tracer as a
/// `PTRACE_EVENT_SECCOMP` event before it can run, so the tracer may resume
/// tasks with `PTRACE_CONT` and still see each call at its entry. The tracer
/// must already trace this task with `PTRACE_O_TRACESECCOMP`; without it the
/// kernel fails each call with `ENOSYS` instead of running it unseen. A call
/// from another architecture stops with distinct data, as in
/// [`install_trace_filter`]. Returns the raw `seccomp(2)` result.
pub fn install_launch_filter() -> isize {
    const BPF_LD_W_ABS: u16 = 0x20;
    const BPF_JMP_JEQ_K: u16 = 0x15;
    const BPF_RET_K: u16 = 0x06;
    const AUDIT_ARCH_X86_64: u32 = 0xc000_003e;
    const INVALID_ARCH_DATA: u32 = 0xffff;
    let filter = [
        SockFilter {
            code: BPF_LD_W_ABS,
            jt: 0,
            jf: 0,
            k: 4,
        },
        SockFilter {
            code: BPF_JMP_JEQ_K,
            jt: 1,
            jf: 0,
            k: AUDIT_ARCH_X86_64,
        },
        SockFilter {
            code: BPF_RET_K,
            jt: 0,
            jf: 0,
            k: SECCOMP_RET_TRACE | INVALID_ARCH_DATA,
        },
        SockFilter {
            code: BPF_RET_K,
            jt: 0,
            jf: 0,
            k: SECCOMP_RET_TRACE | LAUNCH_FILTER_DATA,
        },
    ];
    let program = SockFprog {
        len: filter.len() as u16,
        filter: filter.as_ptr(),
    };
    unsafe {
        syscall3(
            SYS_SECCOMP,
            SECCOMP_SET_MODE_FILTER,
            0,
            &program as *const _ as usize,
        )
    }
}

const HOST_ROOT_UNKNOWN: u8 = 0;
const HOST_ROOT_REAL: u8 = 1;
const HOST_ROOT_NAMESPACED: u8 = 2;
static HOST_ROOT: AtomicU8 = AtomicU8::new(HOST_ROOT_UNKNOWN);

/// Whether this process holds host root, as opposed to a root that exists
/// only inside a user namespace.
///
/// The initial user namespace always maps the whole identity space as
/// `0 0 4294967295`. Any other mapping means `uid 0` is namespaced: it holds
/// no authority over the host, the host's `nobody` is usually not even mapped,
/// and there is nothing to drop to. A nested namespace that does map the full
/// range could only have been created by real root, so treating that as host
/// root is the safe reading.
///
/// Cached, because it is consulted again after `chroot`, where `/proc` is no
/// longer reachable. An unreadable map answers "host root", so an unknown
/// environment still drops privilege.
pub fn host_root_is_real() -> bool {
    match HOST_ROOT.load(Ordering::Relaxed) {
        HOST_ROOT_REAL => return true,
        HOST_ROOT_NAMESPACED => return false,
        _ => {}
    }
    let answer = if initial_user_namespace() {
        HOST_ROOT_REAL
    } else {
        HOST_ROOT_NAMESPACED
    };
    HOST_ROOT.store(answer, Ordering::Relaxed);
    answer == HOST_ROOT_REAL
}

fn initial_user_namespace() -> bool {
    const PATH: &[u8] = b"/proc/self/uid_map\0";
    const AT_FDCWD_HOST: usize = (-100_isize) as usize;
    let fd = unsafe { syscall4(SYS_OPENAT_HOST, AT_FDCWD_HOST, PATH.as_ptr() as usize, 0, 0) };
    if fd < 0 {
        return true;
    }
    let mut buffer = [0u8; 128];
    let read = unsafe {
        syscall3(
            SYS_READ_HOST,
            fd as usize,
            buffer.as_mut_ptr() as usize,
            buffer.len(),
        )
    };
    let _ = unsafe { syscall1(SYS_CLOSE_HOST, fd as usize) };
    if read <= 0 {
        return true;
    }
    let mut fields = [0u64; 3];
    let mut found = 0usize;
    let mut index = 0usize;
    let bytes = &buffer[..read as usize];
    while index < bytes.len() && found < 3 {
        if bytes[index] == b'\n' {
            break;
        }
        if !bytes[index].is_ascii_digit() {
            index += 1;
            continue;
        }
        let mut value = 0u64;
        while index < bytes.len() && bytes[index].is_ascii_digit() {
            let Some(scaled) = value.checked_mul(10) else {
                return true;
            };
            let Some(next) = scaled.checked_add((bytes[index] - b'0') as u64) else {
                return true;
            };
            value = next;
            index += 1;
        }
        fields[found] = value;
        found += 1;
    }
    found == 3 && fields[0] == 0 && fields[1] == 0 && fields[2] == u32::MAX as u64
}

/// Shed every capability the task holds.
///
/// Dropping to an unprivileged uid clears capabilities as a side effect, so
/// a host-root launch ends with none. A namespaced root has no uid to drop
/// to, and would otherwise keep the full namespaced set: `CapEff` of
/// `000001ffffffffff` against `0000000000000000` for the same workload. The
/// difference is not theoretical -- `console-getty` asks for `TTYVHangup`,
/// which needs `CAP_SYS_TTY_CONFIG`; where that harmlessly fails for an
/// unprivileged instance it succeeds for a namespaced-root one and hangs up
/// the console out from under `agetty`.
///
/// The bounding set goes first, while `CAP_SETPCAP` is still held.
pub fn drop_capabilities() -> bool {
    const SYS_CAPSET: usize = 126;
    const PR_CAPBSET_DROP: usize = 24;
    const LINUX_CAPABILITY_VERSION_3: u32 = 0x2008_0522;
    #[repr(C)]
    struct CapHeader {
        version: u32,
        pid: i32,
    }
    #[repr(C)]
    struct CapData {
        effective: u32,
        permitted: u32,
        inheritable: u32,
    }
    // Every index the 64-bit sets can name, not just those this build knows
    // of: a newer kernel's capabilities are in the bounding set too. Indices
    // past the kernel's last capability report EINVAL, and any drop without
    // CAP_SETPCAP reports EPERM; capset below is what makes the end state
    // authoritative.
    for capability in 0..64 {
        let _ = unsafe { syscall5(SYS_PRCTL, PR_CAPBSET_DROP, capability, 0, 0, 0) };
    }
    let header = CapHeader {
        version: LINUX_CAPABILITY_VERSION_3,
        pid: 0,
    };
    let data = [
        CapData {
            effective: 0,
            permitted: 0,
            inheritable: 0,
        },
        CapData {
            effective: 0,
            permitted: 0,
            inheritable: 0,
        },
    ];
    let cleared = unsafe {
        syscall2(
            SYS_CAPSET,
            &header as *const _ as usize,
            data.as_ptr() as usize,
        )
    };
    cleared >= 0
}

/// Select the real host identity for managed code. Virtual credentials are
/// maintained separately by Ginux and never derive authority from this value.
pub fn managed_host_identity() -> ManagedHostIdentity {
    let uid = unsafe { syscall0(SYS_GETUID) } as usize;
    let gid = unsafe { syscall0(SYS_GETGID) } as usize;
    if uid == 0 && !host_root_is_real() {
        // Root inside a user namespace. It already holds no host authority,
        // and the identity it would drop to is typically not mapped at all,
        // so the drop would fail rather than reduce anything.
        return ManagedHostIdentity {
            uid,
            gid,
            drop_root: false,
        };
    }
    if uid == 0 {
        ManagedHostIdentity {
            uid: HOST_NOBODY_UID,
            gid: HOST_NOBODY_GID,
            drop_root: true,
        }
    } else {
        ManagedHostIdentity {
            uid,
            gid,
            drop_root: false,
        }
    }
}

#[repr(C)]
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct UserRegs {
    pub r15: u64,
    pub r14: u64,
    pub r13: u64,
    pub r12: u64,
    pub rbp: u64,
    pub rbx: u64,
    pub r11: u64,
    pub r10: u64,
    pub r9: u64,
    pub r8: u64,
    pub rax: u64,
    pub rcx: u64,
    pub rdx: u64,
    pub rsi: u64,
    pub rdi: u64,
    pub orig_rax: u64,
    pub rip: u64,
    pub cs: u64,
    pub eflags: u64,
    pub rsp: u64,
    pub ss: u64,
    pub fs_base: u64,
    pub gs_base: u64,
    pub ds: u64,
    pub es: u64,
    pub fs: u64,
    pub gs: u64,
}

pub fn wait(pid: usize, status: &mut i32) -> isize {
    unsafe { syscall4(SYS_WAIT4, pid, status as *mut _ as usize, 0, 0) }
}

pub fn stopped(status: i32) -> bool {
    status & 0xff == 0x7f
}

/// Issue a ptrace request, tolerating the one failure that is not a
/// supervision loss. A task can leave its reported stop before the request
/// runs: a sibling thread's `exit_group`, or an exec in another thread of the
/// group, sends SIGKILL to it even while the tracer holds that stop, and every
/// request on it then answers `ESRCH` (it is no longer stopped, see
/// [`crate::tracee_killed`]). A request that only changes or runs a stopped
/// task has nothing left to do for such a task: its death report follows and
/// retires it, so the request is reported as accepted and the caller finishes
/// the stop's bookkeeping and returns to its wait. A request that must return
/// data (registers, words, event messages, masks) keeps the kernel's failure:
/// its caller answers that, and the native supervisor retires the stop there.
pub fn ptrace(request: usize, pid: usize, addr: usize, data: usize) -> isize {
    let result = unsafe { syscall4(SYS_PTRACE, request, pid, addr, data) };
    if result == -ESRCH as isize
        && matches!(
            request,
            PTRACE_CONT
                | PTRACE_SYSCALL
                | PTRACE_SETREGS
                | PTRACE_POKEDATA
                | PTRACE_POKETEXT
                | PTRACE_SETSIGMASK
        )
    {
        // One write to the supervisor's diagnostics stream (stderr, like the
        // other native supervisor records), so it cannot interleave with the
        // workload's own console output. The host pid is all this level knows;
        // the stop the caller handled names the virtual task.
        let record = b"GINUX_NATIVE: request-retired\n";
        let _ = unsafe { syscall3(SYS_WRITE_HOST, 2, record.as_ptr() as usize, record.len()) };
        return 0;
    }
    result
}

pub fn read_tracee_word(pid: usize, address: usize) -> bool {
    let mut word = 0u64;
    ptrace(PTRACE_PEEKDATA, pid, address, &mut word as *mut _ as usize) >= 0
}

/// Copy tracee memory at `address` into `output` the way the kernel's own copy
/// from user memory would. Returns the number of bytes copied, which is short
/// when a later page cannot be read, or the negative errno when the first
/// byte cannot be.
///
/// `process_vm_readv` does this, except for a program that hides its memory:
/// one that cleared its dumpable flag (`PR_SET_DUMPABLE`, as ssh-agent does) or
/// that runs a file it may not read (mode 0111). The kernel refuses that call
/// for such a program with `EPERM`, because the supervisor gave up its
/// privileges; only this one copy then goes through ptrace, which the kernel
/// judges by the credentials the trace was set up with. The program stays
/// hidden and every other program keeps the normal way.
///
/// Ptrace ignores the program's own page protections, so for a hidden program:
/// - a page it made unreadable (`PROT_NONE`) is read where the normal copy
///   answers `EFAULT`;
/// - a read-only page of a private mapping is written where the normal copy
///   answers `EFAULT`. The program gets its own copy of that page, and a
///   mapped file never changes;
/// - a read-only page of a shared mapping cannot be written: `EFAULT`.
///
/// The address is always one of the program's own address space, so this
/// reaches no memory of another program, of a file or of the kernel beyond
/// what the program has mapped. It only lets a program that passes such an
/// address do to itself what it could do after an `mprotect` (which it may
/// have given up, by `mseal` or a filter of its own).
///
/// If the trace was set up without `CAP_SYS_PTRACE`, ptrace is refused too.
/// The kernel answers that like an unmapped address, so it is `EFAULT` here.
pub fn read_tracee_memory(pid: usize, address: usize, output: &mut [u8]) -> i64 {
    let read = process_vm(
        SYS_PROCESS_VM_READV,
        pid,
        address,
        output.as_mut_ptr() as usize,
        output.len(),
    );
    if memory_refused(read) {
        peek_tracee_bytes(pid, address, output)
    } else {
        read
    }
}

/// Copy `input` into tracee memory at `address` the way the kernel's own copy
/// to user memory would; the counterpart of [`read_tracee_memory`], with the
/// same result and the same way around a program that hides its memory.
pub fn write_tracee_memory(pid: usize, address: usize, input: &[u8]) -> i64 {
    let written = process_vm_write_bytes(pid, address, input);
    if memory_refused(written) {
        copied(poke_tracee_prefix(pid, address, input))
    } else {
        written
    }
}

/// Whether the supervisor can reach this program's memory at all, tried at
/// `address`, which must be mapped.
pub fn tracee_memory_in_reach(pid: usize, address: usize) -> bool {
    peek_tracee_bytes(pid, address, &mut [0]) == 1
}

/// Whether the kernel refused a cross-memory copy for this program, as
/// opposed to a bad address (`EFAULT`) or a missing call (`ENOSYS`).
pub fn memory_refused(result: i64) -> bool {
    matches!(-result, EPERM | EACCES)
}

/// The result of a ptrace copy as the cross-memory calls report it: the bytes
/// before the first failure, or its errno when there are none.
fn copied((count, error): (usize, i64)) -> i64 {
    if count == 0 {
        fault_errno(error)
    } else {
        count as i64
    }
}

/// What is known of `process_vm_writev` on this host. Kernels built without
/// `CONFIG_CROSS_MEMORY_ATTACH` return `ENOSYS` for every program.
static VM_WRITE: AtomicU8 = AtomicU8::new(VM_WRITE_UNKNOWN);
const VM_WRITE_UNKNOWN: u8 = 0;
const VM_WRITE_TRIED: u8 = 1;
const VM_WRITE_MISSING: u8 = 2;

/// Copy `bytes` into tracee memory at `address` the way the kernel's own copy
/// to user memory would: a read-only or unmapped range fails with `-EFAULT`,
/// and the bytes before the first unwritable one are written. This uses
/// `process_vm_writev`, which honors the tracee's page protections.
///
/// A refused copy (`EPERM` or `EACCES`) goes through ptrace with the reduced
/// fidelity [`read_tracee_memory`] describes. It says nothing about the next
/// program, so the normal way is tried again every time. Only a missing call
/// (`ENOSYS`) sends every later copy through ptrace. A first copy that takes
/// the ptrace way is recorded, since a seccomp profile around the supervisor
/// can also refuse the call for everyone. Returns the negative errno on
/// failure.
pub fn write_tracee_bytes(pid: usize, address: usize, bytes: &[u8]) -> Result<(), i64> {
    let state = VM_WRITE.load(Ordering::Relaxed);
    if state != VM_WRITE_MISSING {
        let written = process_vm_write_bytes(pid, address, bytes);
        if written != -ENOSYS && !memory_refused(written) {
            if written >= 0 {
                VM_WRITE.store(VM_WRITE_TRIED, Ordering::Relaxed);
            }
            return complete_write(written, bytes.len());
        }
        VM_WRITE.store(
            if written == -ENOSYS {
                VM_WRITE_MISSING
            } else {
                VM_WRITE_TRIED
            },
            Ordering::Relaxed,
        );
        if state == VM_WRITE_UNKNOWN {
            write_all(b"GINUX_SUPERVISOR_AUDIT: tracee-write=ptrace-fallback process_vm_writev=");
            write_i64(written);
            write_all(b"\n");
        }
    }
    poke_tracee_bytes(pid, address, bytes).map_err(fault_errno)
}

/// Copy with the guest's page protections authoritative: there is no ptrace
/// write where `process_vm_writev` is missing, only for a program the kernel
/// refuses it for ([`write_tracee_memory`]).
pub fn write_tracee_bytes_strict(pid: usize, address: usize, bytes: &[u8]) -> Result<(), i64> {
    address.checked_add(bytes.len()).ok_or(-EFAULT)?;
    complete_write(write_tracee_memory(pid, address, bytes), bytes.len())
}

fn complete_write(written: i64, length: usize) -> Result<(), i64> {
    if written == length as i64 {
        Ok(())
    } else if written < 0 {
        Err(written)
    } else {
        Err(-EFAULT)
    }
}

fn process_vm_write_bytes(pid: usize, address: usize, bytes: &[u8]) -> i64 {
    process_vm(
        SYS_PROCESS_VM_WRITEV,
        pid,
        address,
        bytes.as_ptr() as usize,
        bytes.len(),
    )
}

fn process_vm(call: usize, pid: usize, address: usize, buffer: usize, length: usize) -> i64 {
    let local = [buffer, length];
    let remote = [address, length];
    (unsafe {
        syscall6(
            call,
            pid,
            local.as_ptr() as usize,
            1,
            remote.as_ptr() as usize,
            1,
            0,
        )
    }) as i64
}

/// Deterministic x86-64 `struct sysinfo`: total memory comes from the instance
/// configuration, no host counters are exposed, and `mem_unit = 1` keeps
/// libc's memory calculations well-defined.
pub fn virtual_sysinfo(memory_mib: u64) -> [u8; 112] {
    let mut info = [0u8; 112];
    let totalram = memory_mib.saturating_mul(1024 * 1024);
    info[32..40].copy_from_slice(&totalram.to_ne_bytes());
    info[104..108].copy_from_slice(&1u32.to_ne_bytes());
    info
}

/// Map a failed ptrace access to the errno a user copy would report: an
/// unmapped address (`EIO` or `EFAULT`) is `-EFAULT`; anything else, such as
/// `ESRCH` for a tracee that is gone, stays as it is.
pub fn fault_errno(error: i64) -> i64 {
    if error == -EIO || error == -EFAULT {
        -EFAULT
    } else {
        error
    }
}

/// The word ptrace uses for the bytes from `address` on: the 8 bytes that
/// start there, or the last 8 of its page. A word that crossed into the next
/// page would fail when only that page is missing.
fn ptrace_word(address: usize) -> usize {
    address.min((address | 4095) - 7)
}

/// Read `output.len()` bytes of tracee memory with `PTRACE_PEEKDATA`, which
/// ignores page protections. The result is that of [`read_tracee_memory`].
pub fn peek_tracee_bytes(pid: usize, address: usize, output: &mut [u8]) -> i64 {
    let mut index = 0;
    while index < output.len() {
        let Some(current) = address.checked_add(index) else {
            return copied((index, -EFAULT));
        };
        let start = ptrace_word(current);
        let mut word = 0usize;
        let result = ptrace(PTRACE_PEEKDATA, pid, start, &mut word as *mut _ as usize);
        if result < 0 {
            return copied((index, result as i64));
        }
        let lanes = &word.to_ne_bytes()[current - start..];
        let count = lanes.len().min(output.len() - index);
        output[index..index + count].copy_from_slice(&lanes[..count]);
        index += count;
    }
    index as i64
}

/// Write `bytes` into tracee memory with `PTRACE_PEEKDATA` and
/// `PTRACE_POKETEXT`, preserving every neighboring byte. Ptrace writes ignore
/// page protections. Returns the raw negative errno of the first failed
/// access; the words before it are written.
pub fn poke_tracee_bytes(pid: usize, address: usize, bytes: &[u8]) -> Result<(), i64> {
    match poke_tracee_prefix(pid, address, bytes) {
        (_, 0) => Ok(()),
        (_, error) => Err(error),
    }
}

/// [`poke_tracee_bytes`] into a page Ginux mapped to replay a call from. A task
/// killed out of its stop never runs that call: as for every request that only
/// changes a stopped task (see [`ptrace`]), the write is reported as accepted.
/// The page is there, so any other failure means that the program hid its
/// memory from a trace without `CAP_SYS_PTRACE`: `EFAULT`.
pub fn poke_replay_bytes(pid: usize, address: usize, bytes: &[u8]) -> Result<(), i64> {
    poke_tracee_bytes(pid, address, bytes).or_else(|error| match -error {
        ESRCH => Ok(()),
        _ => Err(fault_errno(error)),
    })
}

/// [`poke_tracee_bytes`] with the number of bytes written before the first
/// failure, and its errno or 0.
///
/// Ptrace writes 8 bytes at a time. A shorter piece, such as a 4-byte tid
/// cell, is merged into a word read just before, so a thread that changes a
/// neighboring byte between that read and the write loses its change. The
/// neighbors are therefore the bytes after the piece, never those before it
/// (except in the last 8 bytes of a page): the thread libraries keep the rest
/// of the new thread's own record there, which nothing uses yet, and in an
/// array of cells filled in order the cell after belongs to a thread that does
/// not exist yet, while the one before may be cleared at any moment by the
/// exit of a running thread.
fn poke_tracee_prefix(pid: usize, address: usize, bytes: &[u8]) -> (usize, i64) {
    let mut index = 0;
    while index < bytes.len() {
        let Some(current) = address.checked_add(index) else {
            return (index, -EFAULT);
        };
        let start = ptrace_word(current);
        let lane = current - start;
        let count = (8 - lane).min(bytes.len() - index);
        let mut word = 0usize;
        if count < 8 {
            let result = ptrace(PTRACE_PEEKDATA, pid, start, &mut word as *mut _ as usize);
            if result < 0 {
                return (index, result as i64);
            }
        }
        let mut lanes = word.to_ne_bytes();
        lanes[lane..lane + count].copy_from_slice(&bytes[index..index + count]);
        let result = ptrace(PTRACE_POKETEXT, pid, start, usize::from_ne_bytes(lanes));
        if result < 0 {
            return (index, result as i64);
        }
        index += count;
    }
    (index, 0)
}

/// Why a chrooted workload cannot start with its standard streams, if it
/// cannot: it keeps descriptors 0 to 2, and a directory there would anchor
/// openat, fchdir and the other *at calls outside its root. A closed stream
/// anchors nothing; one that cannot be examined is refused.
pub fn standard_stream_refusal() -> Option<&'static [u8]> {
    const S_IFMT: u64 = 0o170000;
    const S_IFDIR: u64 = 0o040000;
    const REFUSALS: [[&[u8]; 2]; 3] = [
        [
            b"standard input is a directory",
            b"standard input cannot be checked",
        ],
        [
            b"standard output is a directory",
            b"standard output cannot be checked",
        ],
        [
            b"standard error is a directory",
            b"standard error cannot be checked",
        ],
    ];
    (0..3).find_map(|fd| {
        // x86_64 struct stat: st_mode is the u32 at byte offset 24.
        let mut stat = [0u64; 18];
        match unsafe { syscall2(SYS_FSTAT, fd, stat.as_mut_ptr() as usize) } {
            0 if stat[3] & S_IFMT == S_IFDIR => Some(REFUSALS[fd][0]),
            0 => None,
            error if error == -(EBADF as isize) => None,
            _ => Some(REFUSALS[fd][1]),
        }
    })
}

/// Stable object identity for an already-open host descriptor. Future
/// filesystem operation gates authorize against this identity rather than
/// reopening a pathname. The layout is the Linux x86-64 `struct stat` ABI.
pub fn descriptor_object_id(fd: usize) -> Option<ginux_fs_policy::ObjectId> {
    let mut stat = [0u64; 18];
    if unsafe { syscall2(SYS_FSTAT, fd, stat.as_mut_ptr() as usize) } != 0 {
        return None;
    }
    let object = ginux_fs_policy::ObjectId {
        device: stat[0],
        inode: stat[1],
    };
    object.is_available().then_some(object)
}

pub fn line(message: &[u8]) {
    write_all(message);
    write_all(b"\n");
}

pub fn write_all(bytes: &[u8]) {
    let mut offset = 0;
    while offset < bytes.len() {
        let result = unsafe {
            syscall3(
                SYS_WRITE_HOST,
                1,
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

pub fn write_u64(mut value: u64) {
    let mut buffer = [0u8; 20];
    let mut index = buffer.len();
    if value == 0 {
        write_all(b"0");
        return;
    }
    while value != 0 {
        index -= 1;
        buffer[index] = b'0' + (value % 10) as u8;
        value /= 10;
    }
    write_all(&buffer[index..]);
}

pub fn write_i64(value: i64) {
    if value < 0 {
        write_all(b"-");
        write_u64(value.unsigned_abs());
    } else {
        write_u64(value as u64);
    }
}

pub fn exit_process(code: usize) -> ! {
    unsafe { syscall1(SYS_EXIT_HOST, code) };
    loop {
        core::hint::spin_loop();
    }
}

#[inline(always)]
pub unsafe fn syscall0(number: usize) -> isize {
    let result: isize;
    asm!(
        "syscall",
        inlateout("rax") number as isize => result,
        lateout("rcx") _,
        lateout("r11") _,
        options(nostack)
    );
    result
}

#[inline(always)]
pub unsafe fn syscall1(number: usize, a1: usize) -> isize {
    let result: isize;
    asm!(
        "syscall",
        inlateout("rax") number as isize => result,
        in("rdi") a1,
        lateout("rcx") _,
        lateout("r11") _,
        options(nostack)
    );
    result
}

#[inline(always)]
pub unsafe fn syscall2(number: usize, a1: usize, a2: usize) -> isize {
    let result: isize;
    asm!(
        "syscall",
        inlateout("rax") number as isize => result,
        in("rdi") a1,
        in("rsi") a2,
        lateout("rcx") _,
        lateout("r11") _,
        options(nostack)
    );
    result
}

#[inline(always)]
pub unsafe fn syscall3(number: usize, a1: usize, a2: usize, a3: usize) -> isize {
    let result: isize;
    asm!(
        "syscall",
        inlateout("rax") number as isize => result,
        in("rdi") a1,
        in("rsi") a2,
        in("rdx") a3,
        lateout("rcx") _,
        lateout("r11") _,
        options(nostack)
    );
    result
}

#[inline(always)]
pub unsafe fn syscall4(number: usize, a1: usize, a2: usize, a3: usize, a4: usize) -> isize {
    let result: isize;
    asm!(
        "syscall",
        inlateout("rax") number as isize => result,
        in("rdi") a1,
        in("rsi") a2,
        in("rdx") a3,
        in("r10") a4,
        lateout("rcx") _,
        lateout("r11") _,
        options(nostack)
    );
    result
}

#[inline(always)]
pub unsafe fn syscall5(
    number: usize,
    a1: usize,
    a2: usize,
    a3: usize,
    a4: usize,
    a5: usize,
) -> isize {
    let result: isize;
    asm!(
        "syscall",
        inlateout("rax") number as isize => result,
        in("rdi") a1,
        in("rsi") a2,
        in("rdx") a3,
        in("r10") a4,
        in("r8") a5,
        lateout("rcx") _,
        lateout("r11") _,
        options(nostack)
    );
    result
}

#[inline(always)]
pub unsafe fn syscall6(
    number: usize,
    a1: usize,
    a2: usize,
    a3: usize,
    a4: usize,
    a5: usize,
    a6: usize,
) -> isize {
    let result: isize;
    asm!(
        "syscall",
        inlateout("rax") number as isize => result,
        in("rdi") a1,
        in("rsi") a2,
        in("rdx") a3,
        in("r10") a4,
        in("r8") a5,
        in("r9") a6,
        lateout("rcx") _,
        lateout("r11") _,
        options(nostack)
    );
    result
}
