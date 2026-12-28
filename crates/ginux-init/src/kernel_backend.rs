//! `[execution] backend = "kernel"`: the contract is handed to the Linux
//! kernel before the workload starts, and the kernel refuses what it does not
//! grant. Nothing stops at an allowed call.
//!
//! Three processes:
//! - the supervisor (this process) keeps the result file and waits;
//! - the guard is PID 1 of an outer PID namespace. It answers the few calls
//!   that would show the host (`uname`, `sysinfo`), makes the granted TCP
//!   sockets, copies output that goes to a file, and records refusals. It
//!   dies with the supervisor, and the kernel then ends everything below it;
//! - init is PID 1 of an inner PID namespace, with its own mount, IPC, UTS,
//!   cgroup and network namespace. It starts the workload, collects orphans
//!   and reports how the workload ended; everything else then ends with it.
//!
//! What enforces what:
//! - the files: the instance root by `pivot_root`, contents by Landlock,
//!   modes, owners and times by read-only mounts around the writable paths,
//!   device nodes by `nodev` and a private `/dev`;
//! - the network: a namespace of its own without any interface. A TCP socket
//!   is made by the guard outside it and handed over; Landlock limits the
//!   ports it can connect to. So `/proc/self/net` shows nothing of the host.
//!   A Unix socket in the root belongs to no network namespace, so the
//!   workload gets connected pairs only, never a socket it can point at one;
//! - the identity: a user namespace with one mapped UID and GID, and no
//!   capability in it;
//! - the calls: a seccomp allow list, [`PLAIN_CALLS`] and [`checked_calls`],
//!   cut down to what the contract allows. A call in neither is refused. The
//!   filter only looks at register values, never at memory, so there is
//!   nothing a sibling thread can change after the check.
//!
//! A configuration this backend cannot enforce exactly is refused at start
//! ([`unsupported`]); so is a host that lacks one of the features. It never
//! runs with fewer rules. A path or port that Landlock refuses has no audit
//! record; a refused call has one. A run whose records or output could not be
//! written, or whose end is unknown, fails.

use crate::supervisor::{
    exit_process, syscall0, syscall1, syscall2, syscall3, syscall4, syscall5, virtual_sysinfo,
    wait, SockFilter, SockFprog, AT_FDCWD, EFAULT, EINVAL, ENOSYS, EPERM, HOST_NOBODY_GID,
    HOST_NOBODY_UID, PR_SET_NO_NEW_PRIVS, SECCOMP_FILTER_FLAG_NEW_LISTENER, SECCOMP_RET_ALLOW,
    SECCOMP_RET_USER_NOTIF, SECCOMP_SET_MODE_FILTER, SIGKILL, SYS_CHDIR, SYS_CLOSE_HOST,
    SYS_EXECVE, SYS_OPENAT_HOST, SYS_PIDFD_GETFD, SYS_PIDFD_OPEN, SYS_PRCTL, SYS_PROCESS_VM_WRITEV,
    SYS_READ_HOST, SYS_SECCOMP, SYS_SETGID, SYS_SETGROUPS, SYS_SETUID, SYS_WRITE_HOST,
};
use crate::{
    instance_fail, native_limit_cpus, native_result, write_uts_field, SeccompData,
    SeccompNotification, SeccompNotificationResponse, GINUX_ABI_RELEASE, GINUX_VERSION,
    PR_SET_PDEATHSIG, SECCOMP_IOCTL_NOTIF_RECV, SECCOMP_IOCTL_NOTIF_SEND, SYS_CLOSE_RANGE_HOST,
    SYS_IOCTL_HOST, SYS_OPENAT2_HOST,
};
use core::sync::atomic::{AtomicBool, Ordering};
use ginux_contract::{Action, AuditBudget, AuditDisposition, EffectiveContract};
use ginux_instance::{
    AuditMode, DispatchMode, Instance, InstanceConfig, NetworkBackend, NetworkProtocol,
};

const SYS_FSTAT_HOST: usize = 5;
const SYS_POLL_HOST: usize = 7;
const SYS_RT_SIGACTION_HOST: usize = 13;
const SYS_RT_SIGPROCMASK_HOST: usize = 14;
const SYS_SOCKET_HOST: usize = 41;
const SYS_FCNTL_HOST: usize = 72;
const SYS_FCHOWN_HOST: usize = 93;
const SYS_CLONE_HOST: usize = 56;
const SYS_GETPEERNAME_HOST: usize = 52;
const SYS_SOCKETPAIR_HOST: usize = 53;
const SYS_GETSOCKOPT_HOST: usize = 55;
const SYS_MKDIR_HOST: usize = 83;
const SYS_SYMLINK_HOST: usize = 88;
const SYS_CHMOD_HOST: usize = 90;
const SYS_UMASK_HOST: usize = 95;
const SYS_SETSID_HOST: usize = 112;
const SYS_GETPGID_HOST: usize = 121;
const SYS_SETRESUID_HOST: usize = 117;
const SYS_SETRESGID_HOST: usize = 119;
const SYS_PIVOT_ROOT_HOST: usize = 155;
const SYS_MOUNT_HOST: usize = 165;
const SYS_UMOUNT2_HOST: usize = 166;
const SYS_SETHOSTNAME_HOST: usize = 170;
const SYS_UNSHARE_HOST: usize = 272;
const SYS_PIPE2_HOST: usize = 293;
const SYS_STATX_HOST: usize = 332;
const SYS_GETDENTS64_HOST: usize = 217;
const SYS_PRLIMIT64_HOST: usize = 302;
const SYS_OPEN_TREE_HOST: usize = 428;
const SYS_MOVE_MOUNT_HOST: usize = 429;
const SYS_MOUNT_SETATTR_HOST: usize = 442;
const SYS_LANDLOCK_CREATE_RULESET: usize = 444;
const SYS_LANDLOCK_ADD_RULE: usize = 445;
const SYS_LANDLOCK_RESTRICT_SELF: usize = 446;

const O_CLOEXEC: usize = 0o2000000;
const O_PATH: usize = 0o10000000;
const O_NONBLOCK: usize = 0o4000;
const O_NOFOLLOW: usize = 0o400000;
const PR_SET_DUMPABLE: usize = 4;
/// The caller of a handed-over call sleeps until it is answered; only a fatal
/// signal ends the wait. A signal in the microseconds before the guard reads
/// the call still interrupts it: Linux then restarts it, or fails it with
/// EINTR when the handler was set without SA_RESTART.
const SECCOMP_FILTER_FLAG_WAIT_KILLABLE_RECV: usize = 1 << 5;
const SECCOMP_IOCTL_NOTIF_ADDFD: usize = 0x4018_2103;
const CLONE_NEWNS: usize = 0x0002_0000;
const CLONE_NEWCGROUP: usize = 0x0200_0000;
const CLONE_NEWUTS: usize = 0x0400_0000;
const CLONE_NEWIPC: usize = 0x0800_0000;
const CLONE_NEWUSER: usize = 0x1000_0000;
const CLONE_NEWPID: usize = 0x2000_0000;
const CLONE_NEWNET: usize = 0x4000_0000;
const CLONE_NEWTIME: usize = 0x80;
const SIGPIPE: usize = 13;
const SIGCHLD: usize = 17;
const SIGTTOU: usize = 22;
const SIGXFSZ: usize = 25;
const MS_RDONLY: usize = 1;
const MS_NOSUID: usize = 2;
const MS_NODEV: usize = 4;
const MS_NOEXEC: usize = 8;
const MS_BIND: usize = 4096;
const MS_REC: usize = 16384;
const MS_PRIVATE: usize = 1 << 18;
const MNT_DETACH: usize = 2;
const AT_RECURSIVE: usize = 0x8000;
const AT_EMPTY_PATH: usize = 0x1000;
const EINTR: isize = 4;
const ENOENT: isize = 2;
const ENOSPC: isize = 28;
const EAGAIN: isize = 11;
const EIO: isize = 5;
const EPIPE: isize = 32;
const ECONNRESET: isize = 104;
const ENOTTY: i64 = 25;
const EAFNOSUPPORT: i64 = 97;
const ENOPROTOOPT: i64 = 92;
const EOPNOTSUPP: u32 = 95;
const AUDIT_EVENT_LIMIT: u64 = 8192;
/// How much of the workload's output is copied into one file. The rest is
/// read and dropped, so that a run cannot fill the host's disk with it.
const OUTPUT_LIMIT: u64 = 256 * 1024 * 1024;

/// Landlock ABI 6 (Linux 6.12) is the first with the scopes for abstract Unix
/// sockets and signals, which this backend relies on.
const LANDLOCK_ABI: isize = 6;
const FS_EXECUTE: u64 = 1;
const FS_WRITE_FILE: u64 = 1 << 1;
const FS_READ_FILE: u64 = 1 << 2;
const FS_READ_DIR: u64 = 1 << 3;
const FS_REMOVE_DIR: u64 = 1 << 4;
const FS_REMOVE_FILE: u64 = 1 << 5;
const FS_MAKE_DIR: u64 = 1 << 7;
const FS_MAKE_REG: u64 = 1 << 8;
const FS_MAKE_SOCK: u64 = 1 << 9;
const FS_MAKE_FIFO: u64 = 1 << 10;
const FS_MAKE_SYM: u64 = 1 << 12;
const FS_REFER: u64 = 1 << 13;
const FS_TRUNCATE: u64 = 1 << 14;
const FS_ALL: u64 = 0xffff;
const FS_READ: u64 = FS_EXECUTE | FS_READ_FILE | FS_READ_DIR;
const FS_WRITE: u64 = FS_WRITE_FILE | FS_TRUNCATE;
/// The rights that mean something on a path that is not a directory.
const FS_ON_FILE: u64 = FS_EXECUTE | FS_READ_FILE | FS_WRITE;
const FS_CREATE: u64 = FS_REMOVE_DIR
    | FS_REMOVE_FILE
    | FS_MAKE_DIR
    | FS_MAKE_REG
    | FS_MAKE_SOCK
    | FS_MAKE_FIFO
    | FS_MAKE_SYM
    | FS_REFER;
const NET_BIND_TCP: u64 = 1;
const NET_CONNECT_TCP: u64 = 2;

/// Calls that act only on the caller's own memory, descriptors, processes
/// (its PID namespace) and files (Landlock), so the kernel needs no look at
/// their arguments. `restart_syscall` (219) is entered by the kernel itself
/// after a stop during a timed wait. The inotify calls are left out on purpose:
/// Linux checks a watch against no list, and it reports what every process on
/// the host does with the watched file or directory.
const PLAIN_CALLS: &[u16] = &[
    0, 1, 3, 4, 5, 6, 7, 8, 11, 12, 13, 14, 15, 17, 18, 19, 20, 21, 22, 24, 25, 28, 32, 33, 35, 39,
    40, 45, 57, 58, 59, 60, 61, 62, 73, 74, 75, 76, 77, 79, 80, 81, 82, 83, 84, 86, 87, 88, 89, 92,
    93, 94, 95, 98, 100, 102, 104, 105, 106, 107, 108, 109, 110, 111, 112, 113, 114, 115, 116, 117,
    118, 119, 120, 121, 124, 125, 126, 127, 128, 130, 131, 137, 138, 140, 141, 158, 186, 187, 200,
    204, 213, 217, 218, 219, 221, 222, 223, 224, 226, 228, 229, 230, 231, 232, 233, 234, 247, 258,
    260, 262, 263, 264, 265, 266, 267, 269, 270, 271, 273, 274, 275, 280, 281, 283, 285, 286, 287,
    289, 290, 291, 292, 293, 295, 306, 318, 319, 322, 326, 327, 332, 334, 424, 434, 436, 439, 441,
];

/// Calls on a TCP connection, only with a network grant. `bind`, `listen` and
/// `accept` are in no list: this backend has no inbound network. `recvfrom` is
/// a plain call, as programs read from their own connected pairs with it.
const NETWORK_CALLS: &[u16] = &[42, 47, 48, 51, 52, 55, 299];

/// ioctl requests with no effect beyond the caller's own descriptor, terminal
/// or writable file. TIOCSTI and TIOCLINUX, which type into the terminal, and
/// TIOCSWINSZ, which would outlast the run, are not among them.
const IOCTLS: &[u32] = &[
    0x5401,      // TCGETS
    0x5402,      // TCSETS
    0x5403,      // TCSETSW
    0x5404,      // TCSETSF
    0x5405,      // TCGETA
    0x5409,      // TCSBRK
    0x540b,      // TCFLSH
    0x540f,      // TIOCGPGRP
    0x5410,      // TIOCSPGRP
    0x5411,      // TIOCOUTQ
    0x541b,      // FIONREAD
    0x5421,      // FIONBIO
    0x5429,      // TIOCGSID
    0x5450,      // FIONCLEX
    0x5451,      // FIOCLEX
    0x802c_542a, // TCGETS2
    0x402c_542b, // TCSETS2
    0x402c_542c, // TCSETSW2
    0x402c_542d, // TCSETSF2
    0x4004_9409, // FICLONE
    0x4020_940d, // FICLONERANGE
    0x8008_6601, // FS_IOC_GETFLAGS
    0x2,         // FIGETBSZ
    0xc020_660b, // FS_IOC_FIEMAP
];

const TIOCGWINSZ: u32 = 0x5413;

/// Socket options `(level, options)` that shape the caller's own connection.
/// Not among them: what picks the interface or the route, attaches a filter,
/// or connects without connect(2).
const SOCKET_OPTIONS: &[(u32, &[u32])] = &[
    // SO_REUSEADDR, BROADCAST, SNDBUF, RCVBUF, KEEPALIVE, OOBINLINE, LINGER, PASSCRED,
    // RCVLOWAT, RCVTIMEO, SNDTIMEO, and the last two in their 64-bit form.
    (1, &[2, 6, 7, 8, 9, 10, 13, 16, 18, 20, 21, 66, 67]),
    // TCP_NODELAY, MAXSEG, CORK, KEEPIDLE, KEEPINTVL, KEEPCNT, SYNCNT,
    // LINGER2, WINDOW_CLAMP, QUICKACK, USER_TIMEOUT, NOTSENT_LOWAT.
    (6, &[1, 2, 3, 4, 5, 6, 7, 8, 10, 12, 18, 25]),
    // IP_TOS, IP_TTL.
    (0, &[1, 2]),
    // IPV6_UNICAST_HOPS, V6ONLY, TCLASS.
    (41, &[16, 26, 67]),
];

/// prctl options that only concern the caller. PR_SET_MM, PR_SET_SECCOMP and
/// PR_SET_SYSCALL_USER_DISPATCH, among others, are refused.
const PRCTLS: &[u32] = &[
    1,           // PR_SET_PDEATHSIG
    2,           // PR_GET_PDEATHSIG
    3,           // PR_GET_DUMPABLE
    4,           // PR_SET_DUMPABLE
    7,           // PR_GET_KEEPCAPS
    8,           // PR_SET_KEEPCAPS
    15,          // PR_SET_NAME
    16,          // PR_GET_NAME
    21,          // PR_GET_SECCOMP
    23,          // PR_CAPBSET_READ
    24,          // PR_CAPBSET_DROP, which needs a capability it lacks
    27,          // PR_GET_SECUREBITS
    29,          // PR_SET_TIMERSLACK
    30,          // PR_GET_TIMERSLACK
    36,          // PR_SET_CHILD_SUBREAPER
    37,          // PR_GET_CHILD_SUBREAPER
    38,          // PR_SET_NO_NEW_PRIVS
    39,          // PR_GET_NO_NEW_PRIVS
    41,          // PR_SET_THP_DISABLE
    42,          // PR_GET_THP_DISABLE
    47,          // PR_CAP_AMBIENT, likewise
    52,          // PR_GET_SPECULATION_CTRL
    0x5356_4d41, // PR_SET_VMA
];

/// Commands of fcntl without those that choose a signal target or a lease.
const FCNTLS: &[u32] = &[
    0, 1, 2, 3, 5, 6, 7, 9, 11, 16, 36, 37, 38, 1030, 1031, 1032, 1033, 1034,
];

const LOAD_WORD: u16 = 0x20;
const AND: u16 = 0x54;
const JUMP_EQUAL: u16 = 0x15;
const JUMP_ANY_BIT: u16 = 0x45;
const RETURN: u16 = 0x06;
const RET_KILL_PROCESS: u32 = 0x8000_0000;
const RET_ERRNO: u32 = 0x0005_0000;
const ALLOW: u32 = SECCOMP_RET_ALLOW;
/// Refused calls and the answered ones: the guard decides which.
const ASK: u32 = SECCOMP_RET_USER_NOTIF;
const PROGRAM_LIMIT: usize = 1024;

struct Program {
    filter: [SockFilter; PROGRAM_LIMIT],
    length: usize,
    overflow: bool,
}

impl Program {
    const fn new() -> Self {
        Self {
            filter: [const {
                SockFilter {
                    code: RETURN,
                    jt: 0,
                    jf: 0,
                    k: RET_KILL_PROCESS,
                }
            }; PROGRAM_LIMIT],
            length: 0,
            overflow: false,
        }
    }

    fn push(&mut self, code: u16, jt: u8, jf: u8, k: u32) {
        if let Some(slot) = self.filter.get_mut(self.length) {
            *slot = SockFilter { code, jt, jf, k };
            self.length += 1;
        } else {
            self.overflow = true;
        }
    }

    fn give(&mut self, verdict: u32) {
        self.push(RETURN, 0, 0, verdict);
    }

    /// Load the low word of argument `index`. Every argument checked here is
    /// a 32-bit value to the kernel.
    fn argument(&mut self, index: u32) {
        self.push(LOAD_WORD, 0, 0, 16 + 8 * index);
    }

    fn equal(&mut self, value: u32, verdict: u32) {
        self.push(JUMP_EQUAL, 0, 1, value);
        self.give(verdict);
    }

    fn any_bit(&mut self, mask: u32, verdict: u32) {
        self.push(JUMP_ANY_BIT, 0, 1, mask);
        self.give(verdict);
    }

    /// Run `body`, which must end in a verdict, when the loaded word matches.
    fn when(&mut self, code: u16, value: u32, body: impl FnOnce(&mut Self)) {
        let jump = self.length;
        self.push(code, 0, 0, value);
        body(self);
        match u8::try_from(self.length - jump - 1) {
            Ok(distance) if !self.overflow => self.filter[jump].jf = distance,
            _ => self.overflow = true,
        }
    }
}

fn granted(contract: &EffectiveContract, call: u16) -> bool {
    granted_request(contract, call, 0)
}

/// As [`granted`], for an ioctl with this request.
fn granted_request(contract: &EffectiveContract, call: u16, request: u32) -> bool {
    // The kernel enters restart_syscall for a call the contract allowed.
    call == 219
        || contract
            .runtime_rule(
                u64::from(call),
                ginux_contract::syscall_semantic_operation(u64::from(call), u64::from(request)),
            )
            .is_some_and(|rule| !matches!(rule.action, Action::Deny(_)))
}

/// The calls whose arguments decide. Each body starts with the call number
/// loaded and ends in a verdict.
fn checked_calls(
    program: &mut Program,
    contract: &EffectiveContract,
    network: bool,
    setid_modes: bool,
) {
    let mut call = |number: u16, body: &dyn Fn(&mut Program)| {
        if granted(contract, number) {
            program.when(JUMP_EQUAL, u32::from(number), body);
        }
    };
    const SETID: u32 = 0o6000;
    // open, openat: no new set-ID file. The mode counts only with O_CREAT or
    // __O_TMPFILE; without them it is whatever was in the register.
    for (number, flags) in [(2u16, 1u32), (257, 2)] {
        call(number, &|p| {
            p.argument(flags);
            if !setid_modes {
                p.when(JUMP_ANY_BIT, 0o100 | 0o20000000, |p| {
                    p.argument(flags + 1);
                    p.any_bit(SETID, ASK);
                    p.give(ALLOW);
                });
            }
            p.give(ALLOW);
        });
    }
    // mmap, mprotect: never writable and executable at once.
    for number in [9u16, 10] {
        call(number, &|p| {
            p.argument(2);
            p.push(AND, 0, 0, 2 | 4);
            p.equal(2 | 4, ASK);
            p.give(ALLOW);
        });
    }
    // futex: no priority inheritance.
    call(202, &|p| {
        p.argument(1);
        p.push(AND, 0, 0, 0x7f);
        for command in [6, 7, 8, 11, 12, 13] {
            p.equal(command, ASK);
        }
        p.give(ALLOW);
    });
    call(72, &|p| {
        p.argument(1);
        for &command in FCNTLS {
            p.equal(command, ALLOW);
        }
        // F_SETFL without O_ASYNC.
        p.when(JUMP_EQUAL, 4, |p| {
            p.argument(2);
            p.any_bit(0o20000, ASK);
            p.give(ALLOW);
        });
        p.give(ASK);
    });
    call(16, &|p| {
        p.argument(1);
        for &request in IOCTLS {
            p.equal(request, ALLOW);
        }
        if granted_request(contract, 16, TIOCGWINSZ) {
            p.equal(TIOCGWINSZ, ALLOW);
        }
        p.give(ASK);
    });
    call(157, &|p| {
        p.argument(0);
        for &option in PRCTLS {
            p.equal(option, ALLOW);
        }
        p.give(ASK);
    });
    // prlimit64: the core limit of 1 stays, see `init_main`. A change only
    // seems to succeed, because scripts lower it to 0 as a matter of course.
    // The guard fills in the old limit when the call asks for it too.
    call(302, &|p| {
        p.argument(1);
        p.when(JUMP_EQUAL, 4, |p| {
            let set = |p: &mut Program| {
                p.argument(3);
                p.any_bit(u32::MAX, ASK);
                p.push(LOAD_WORD, 0, 0, 16 + 8 * 3 + 4);
                p.any_bit(u32::MAX, ASK);
                p.give(RET_ERRNO);
            };
            p.argument(2);
            p.when(JUMP_ANY_BIT, u32::MAX, set);
            p.push(LOAD_WORD, 0, 0, 16 + 8 * 2 + 4);
            p.when(JUMP_ANY_BIT, u32::MAX, set);
            p.give(ALLOW);
        });
        p.give(ALLOW);
    });
    // clone: no new namespace. clone3 keeps its flags in memory, so it does
    // not exist here, and the C library falls back to clone.
    call(56, &|p| {
        p.argument(0);
        p.any_bit(
            (CLONE_NEWNS
                | CLONE_NEWCGROUP
                | CLONE_NEWUTS
                | CLONE_NEWIPC
                | CLONE_NEWUSER
                | CLONE_NEWPID
                | CLONE_NEWNET
                | CLONE_NEWTIME) as u32,
            ASK,
        );
        p.give(ALLOW);
    });
    call(435, &|p| p.give(RET_ERRNO | ENOSYS as u32));
    // renameat2: no RENAME_WHITEOUT, which leaves a device node behind.
    call(316, &|p| {
        p.argument(4);
        p.any_bit(4, ASK);
        p.give(ALLOW);
    });
    // personality: as in the native backend, a change only seems to succeed.
    call(135, &|p| p.give(RET_ERRNO));
    // A filter of the workload's own can only take more away.
    call(317, &|p| {
        p.argument(0);
        p.when(JUMP_EQUAL, SECCOMP_SET_MODE_FILTER as u32, |p| {
            p.argument(1);
            p.any_bit(SECCOMP_FILTER_FLAG_NEW_LISTENER as u32, ASK);
            p.give(ALLOW);
        });
        p.give(ASK);
    });
    // chmod, fchmod, fchmodat, fchmodat2.
    for (number, mode) in [(90u16, 1u32), (91, 1), (268, 2), (452, 2)] {
        call(number, &|p| {
            p.argument(mode);
            if !setid_modes {
                p.any_bit(SETID, ASK);
            }
            p.give(ALLOW);
        });
    }
    // mknod, mknodat: FIFOs.
    for (number, mode) in [(133u16, 1u32), (259, 2)] {
        call(number, &|p| {
            p.argument(mode);
            p.push(AND, 0, 0, 0o170000);
            p.equal(0o010000, ALLOW);
            p.give(ASK);
        });
    }
    // Extended attributes would show the host's labels: none are supported.
    for number in 188..=199 {
        call(number, &|p| p.give(RET_ERRNO | EOPNOTSUPP));
    }
    // socketpair: Unix, and connected for good, so not SOCK_DGRAM (or
    // SOCK_RAW, which Linux takes for it). A datagram socket can be pointed
    // at any socket in the root, also one a program of the host's listens on.
    call(53, &|p| {
        p.argument(0);
        p.when(JUMP_EQUAL, 1, |p| {
            p.argument(1);
            p.push(AND, 0, 0, 0xf);
            p.equal(1, ALLOW);
            p.equal(5, ALLOW);
            p.give(ASK);
        });
        p.give(ASK);
    });
    // sendto, sendmsg, sendmmsg: no TCP fast open, which connects without
    // connect(2) and so without Landlock's port check. Without a network no
    // address either: standard input may be a socket of the caller's.
    for (number, flags) in [(44u16, 3u32), (46, 2), (307, 3)] {
        if network || number == 44 {
            call(number, &|p| {
                p.argument(flags);
                p.any_bit(0x2000_0000, ASK);
                if !network {
                    p.argument(4);
                    p.any_bit(u32::MAX, ASK);
                    p.push(LOAD_WORD, 0, 0, 16 + 8 * 4 + 4);
                    p.any_bit(u32::MAX, ASK);
                }
                p.give(ALLOW);
            });
        }
    }
    // socket is in no list: the guard makes the TCP ones (`tcp_socket`). A
    // Unix one could only reach a program outside, as there is no bind.
    if !network {
        return;
    }
    call(54, &|p| {
        p.argument(1);
        for &(level, options) in SOCKET_OPTIONS {
            p.when(JUMP_EQUAL, level, |p| {
                p.argument(2);
                for &option in options {
                    p.equal(option, ALLOW);
                }
                p.give(ASK);
            });
        }
        p.give(ASK);
    });
}

fn build_filter(program: &mut Program, contract: &EffectiveContract, network: bool, setid: bool) {
    const AUDIT_ARCH_X86_64: u32 = 0xc000_003e;
    program.push(LOAD_WORD, 0, 0, 4);
    program.push(JUMP_EQUAL, 1, 0, AUDIT_ARCH_X86_64);
    program.give(RET_KILL_PROCESS);
    program.push(LOAD_WORD, 0, 0, 0);
    checked_calls(program, contract, network, setid);
    let network_calls = if network { NETWORK_CALLS } else { &[] };
    for &call in PLAIN_CALLS.iter().chain(network_calls) {
        if granted(contract, call) {
            program.equal(u32::from(call), ALLOW);
        }
    }
    program.give(ASK);
}

/// Why this backend cannot enforce the configuration exactly.
fn unsupported(config: &InstanceConfig, contract: &EffectiveContract) -> Option<&'static [u8]> {
    let allowed = |id: &str| {
        contract
            .operation_rule(id)
            .is_some_and(|rule| !matches!(rule.action, Action::Deny(_)))
    };
    if config.contract_recipe_version != 1 {
        return Some(b"kernel backend needs a version 1 contract");
    }
    if config.init.as_bytes() == b"/sbin/init" {
        return Some(b"kernel backend does not run an init system");
    }
    if config.dispatch_mode == DispatchMode::Paranoid {
        return Some(b"kernel backend cannot send every call through the dispatcher (paranoid)");
    }
    if !config.pre_boot_hooks.as_slice().is_empty() || !config.volumes.as_slice().is_empty() {
        return Some(b"kernel backend does not support hooks or volumes");
    }
    if !config.device_read.as_slice().is_empty()
        || !config.device_write.as_slice().is_empty()
        || !config.device_create.as_slice().is_empty()
        || !config.kernel_proc_read.as_slice().is_empty()
        || !config.kernel_proc_write.as_slice().is_empty()
        || !config.kernel_sys_read.as_slice().is_empty()
        || !config.kernel_sys_write.as_slice().is_empty()
        || !config.process_namespace_create.as_slice().is_empty()
        || !config.process_namespace_join.as_slice().is_empty()
        || config.process_ptrace
        || config.filesystem_device_nodes
        || !config.process_signals.as_slice().is_empty()
    {
        return Some(
            b"kernel backend does not support device, proc, sys, namespace, signal or ptrace rules",
        );
    }
    if config.process_max_processes != config.process_max_threads {
        return Some(
            b"kernel backend counts processes and threads together: set both limits alike",
        );
    }
    if !config.storage.as_slice().is_empty() || config.storage_archive_import {
        return Some(b"kernel backend does not support storage assignments");
    }
    if [
        "device.console.read",
        "device.console.write",
        "time.clock.read",
        "signal.virtual.deliver",
        "credential.virtual.set",
        "memory.virtual.manage",
    ]
    .iter()
    .any(|operation| !allowed(operation))
    {
        return Some(
            b"kernel backend cannot deny console, clock, signal, credential or memory use",
        );
    }
    if config.devices.as_slice().iter().any(|device| {
        !matches!(
            device.as_bytes(),
            b"null" | b"zero" | b"random" | b"urandom"
        )
    }) {
        return Some(b"kernel backend offers only the null, zero, random and urandom devices");
    }
    if !config.privilege_setuid.as_slice().is_empty()
        || !config.privilege_setgid.as_slice().is_empty()
    {
        return Some(b"kernel backend does not support set-ID grants");
    }
    if config.network_backend == NetworkBackend::Mediated
        || !config.ingress_allow.as_slice().is_empty()
        || !config.ingress_deny.as_slice().is_empty()
        || !config.port_forwards.as_slice().is_empty()
        || !config.network_endpoints.as_slice().is_empty()
        || !config.network_interface.is_empty()
        || !config.network_source.is_empty()
        || !config.egress_deny.as_slice().is_empty()
        || config
            .egress_allow
            .as_slice()
            .iter()
            .any(|rule| tcp_port(rule.as_bytes()).is_none())
    {
        return Some(b"kernel backend supports only outbound tcp:PORT network rules");
    }
    if !allowed("filesystem.path.read") || config.filesystem_read.as_slice().is_empty() {
        return Some(b"kernel backend needs a filesystem read grant");
    }
    // Landlock grants subtrees and cannot take a part of one away.
    for denied in config.filesystem_write_deny.as_slice() {
        if config
            .filesystem_write
            .as_slice()
            .iter()
            .chain(config.filesystem_create.as_slice())
            .any(|granted| {
                below(denied.as_bytes(), granted.as_bytes())
                    || below(granted.as_bytes(), denied.as_bytes())
            })
        {
            return Some(b"kernel backend cannot deny writes inside a writable path");
        }
    }
    // The handover to the workload uses these after the filter is on, and a
    // program that cannot be started has to end.
    if [0, 1, 3, 59, 60]
        .iter()
        .any(|&call| !granted(contract, call))
    {
        return Some(b"kernel backend needs read, write, close, execve and exit");
    }
    None
}

/// Whether `path` is `parent` or lies below it.
fn below(path: &[u8], parent: &[u8]) -> bool {
    let parent = parent.strip_suffix(b"/").unwrap_or(parent);
    path.strip_prefix(parent)
        .is_some_and(|rest| rest.is_empty() || rest[0] == b'/')
}

fn network_granted(config: &InstanceConfig, contract: &EffectiveContract) -> bool {
    config.network_backend == NetworkBackend::Shared
        && !config.egress_allow.as_slice().is_empty()
        && contract
            .operation_rule("network.inet.tcp.connect")
            .is_some_and(|rule| !matches!(rule.action, Action::Deny(_)))
}

fn tcp_port(rule: &[u8]) -> Option<u16> {
    core::str::from_utf8(rule.strip_prefix(b"tcp:")?)
        .ok()?
        .parse::<u16>()
        .ok()
        .filter(|port| *port != 0)
}

/// Setup steps, in the order of their messages, as sent to the supervisor.
#[derive(Clone, Copy)]
#[repr(u8)]
enum Step {
    Guard,
    GuardProc,
    GuardAuthority,
    Clone,
    IdMap,
    Listener,
    Root,
    Proc,
    Devices,
    Identity,
    Limits,
    UserNamespace,
    Capabilities,
    Landlock,
    Path,
    Filter,
    CoreLimit,
    Outcome,
    Mounts,
}

/// One byte is how Linux is told to start no crash handler for a piped core
/// pattern: that is a program of the host's. At 0 it would start.
const CORE_LIMIT: u64 = 1;

const STEPS: [&[u8]; 19] = [
    b"kernel backend: guard setup failed",
    b"kernel backend: guard proc mount failed",
    b"kernel backend: guard authority reduction failed",
    b"kernel backend: namespace creation failed",
    b"kernel backend: identity map failed",
    b"kernel backend: refusal listener failed",
    b"kernel backend: instance root setup failed",
    b"kernel backend: instance proc mount failed (the root needs /proc)",
    b"kernel backend: instance devices failed (the root needs /dev)",
    b"kernel backend: workload identity failed",
    b"kernel backend: workload limits failed",
    b"kernel backend: user namespace creation failed",
    b"kernel backend: capability removal failed",
    b"kernel backend: Landlock rules failed",
    b"kernel backend: a granted path or the working directory is missing in the root, a named path is a link, or a create path is not a directory",
    b"kernel backend: call filter failed",
    b"kernel backend: the core size limit cannot be set to 1 byte: the caller's hard limit is 0 and it may not raise it. Start Ginux as root, or with a higher hard limit (ulimit -H -c)",
    b"kernel backend: how the workload ended is unknown",
    b"kernel backend: too many entries beside the writable paths, each takes a mount (sysctl fs.mount-max): keep the writable paths in a small directory, or grant one path that holds them",
];

/// Write everything, waiting where the descriptor would not. `Err` holds the
/// errno.
fn put(target: usize, mut bytes: &[u8]) -> Result<(), isize> {
    while !bytes.is_empty() {
        let written =
            unsafe { syscall3(SYS_WRITE_HOST, target, bytes.as_ptr() as usize, bytes.len()) };
        match written {
            1.. => bytes = &bytes[written as usize..],
            0 => return Err(EIO),
            _ if written == -EINTR => {}
            _ if written == -EAGAIN => {
                poll(&mut [PollFd::new(target as i32, POLLOUT)], -1);
            }
            _ => return Err(-written),
        }
    }
    Ok(())
}

/// Set in the guard when output or a record could not be written, for another
/// reason than that its reader has gone.
static LOST: AtomicBool = AtomicBool::new(false);

/// As [`put`], for the guard. False when nothing more can be written.
fn deliver(target: usize, bytes: &[u8]) -> bool {
    match put(target, bytes) {
        Ok(()) => true,
        Err(error) => {
            // EIO: the terminal has been closed. For a file it is a lost write.
            let gone = error == EIO
                && TERMINALS
                    .get(target)
                    .is_some_and(|terminal| terminal.load(Ordering::Relaxed));
            if error != EPIPE && error != ECONNRESET && !gone {
                LOST.store(true, Ordering::Relaxed);
            }
            false
        }
    }
}

/// Which standard streams were a terminal at the start.
static TERMINALS: [AtomicBool; 3] = [const { AtomicBool::new(false) }; 3];

/// Whether standard input and error are the same socket, which the workload
/// then can shut down.
static LOG_ON_INPUT: AtomicBool = AtomicBool::new(false);

/// Write a record of a refused call.
fn record(line: &Line) {
    if !deliver(2, line.as_bytes()) && LOG_ON_INPUT.load(Ordering::Relaxed) {
        LOST.store(true, Ordering::Relaxed);
    }
}

/// One line of the log, written with one call.
struct Line {
    bytes: [u8; 1024],
    length: usize,
}

impl Line {
    fn new() -> Self {
        Self {
            bytes: [0; 1024],
            length: 0,
        }
    }

    /// The parts are bounded by the configuration format, far below the size.
    fn text(mut self, text: &[u8]) -> Self {
        for (place, &byte) in self.bytes[self.length..].iter_mut().zip(text) {
            *place = byte;
            self.length += 1;
        }
        self
    }

    fn number(self, number: u64) -> Self {
        let digits = numbered(b"", number as usize, b"");
        let length = digits.iter().take_while(|&&byte| byte != 0).count();
        self.text(&digits[..length])
    }

    fn as_bytes(&self) -> &[u8] {
        &self.bytes[..self.length]
    }
}

const TCGETS2: usize = 0x802c_542a;
const TCSETS2: usize = 0x402c_542b;

/// `struct termios2` of a terminal; `None` for anything else.
fn terminal_modes(descriptor: usize) -> Option<[u32; 11]> {
    let mut modes = [0u32; 11];
    (unsafe {
        syscall3(
            SYS_IOCTL_HOST,
            descriptor,
            TCGETS2,
            modes.as_mut_ptr() as usize,
        )
    } == 0)
        .then_some(modes)
}

/// Whether this process group is the one the terminal listens to. Another
/// one's program has its own modes on it, and what is typed is meant for that.
/// Not where that is unknown: a group outside the PID namespace has number 0,
/// and a terminal that does not control this session does not tell.
fn in_foreground(terminal: usize) -> bool {
    const TIOCGPGRP: usize = 0x540f;
    let mut group = 0i32;
    unsafe {
        syscall3(
            SYS_IOCTL_HOST,
            terminal,
            TIOCGPGRP,
            &mut group as *mut _ as usize,
        ) == 0
            && group > 0
            && group as isize == syscall1(SYS_GETPGID_HOST, 0)
    }
}

/// What the workload can change on the caller's standard streams it is handed:
/// the terminal's modes and the open file's flags. Of standard output and
/// error it is handed only a terminal.
struct Streams([Option<(isize, Option<[u32; 11]>)>; 3]);

impl Streams {
    fn flags(descriptor: usize) -> isize {
        unsafe { syscall3(SYS_FCNTL_HOST, descriptor, 3, 0) } // F_GETFL
    }

    /// Nothing of a terminal that another program uses, now or at the end.
    fn save() -> Self {
        Self([0, 1, 2].map(|descriptor| {
            let modes = terminal_modes(descriptor);
            let ours = match modes {
                Some(_) => in_foreground(descriptor),
                None => descriptor == 0,
            };
            ours.then(|| (Self::flags(descriptor), modes))
        }))
    }

    /// Whether the workload gets this stream's terminal itself. From another
    /// one's it could read what is typed there: it is in a session of its own,
    /// where Linux does not stop it for that.
    fn hands_over(&self, descriptor: usize) -> bool {
        matches!(self.0[descriptor], Some((_, Some(_))))
    }

    /// The modes only when input and output are both this terminal. Otherwise
    /// another program of a pipeline may be using it: a pager after this one
    /// has set modes of its own, a selector before it had when they were saved.
    fn restore(&self) {
        let alone = self.hands_over(0) && self.hands_over(1) && same_file(0, 1);
        for (descriptor, saved) in self.0.iter().enumerate() {
            let Some((flags, modes)) = saved else {
                continue;
            };
            if modes.is_some() && !in_foreground(descriptor) {
                continue;
            }
            if *flags >= 0 && Self::flags(descriptor) != *flags {
                unsafe { syscall3(SYS_FCNTL_HOST, descriptor, 4, *flags as usize) };
            }
            if let Some(modes) = modes.as_ref().filter(|_| alone) {
                if terminal_modes(descriptor).as_ref() != Some(modes) {
                    unsafe {
                        syscall3(SYS_IOCTL_HOST, descriptor, TCSETS2, modes.as_ptr() as usize)
                    };
                }
            }
        }
    }
}

/// Whether standard input is a socket that could still be pointed at another
/// one. It belongs to the host, so the network rules would not hold for it.
/// Only a connected Unix stream or packet socket, or TCP stream, cannot.
fn unsettled_socket() -> bool {
    // SOL_SOCKET with SO_TYPE, SO_PROTOCOL or SO_DOMAIN.
    let option = |name: usize| {
        let mut value = 0i32;
        let mut size = 4u32;
        let result = unsafe {
            syscall5(
                SYS_GETSOCKOPT_HOST,
                0,
                1,
                name,
                &mut value as *mut _ as usize,
                &mut size as *mut _ as usize,
            )
        };
        if result < 0 {
            Err(-result)
        } else {
            Ok(value)
        }
    };
    const ENOTSOCK: isize = 88;
    let kind = option(3);
    if kind == Err(ENOTSOCK) {
        return false;
    }
    let settles = matches!(
        (option(39), kind, option(38)),
        (Ok(1), Ok(1 | 5), _) | (Ok(2 | 10), Ok(1), Ok(6))
    );
    let mut address = [0u64; 16];
    let mut length = core::mem::size_of_val(&address) as u32;
    !settles
        || unsafe {
            syscall3(
                SYS_GETPEERNAME_HOST,
                0,
                address.as_mut_ptr() as usize,
                &mut length as *mut _ as usize,
            )
        } < 0
}

fn log_on_tcp_input() -> bool {
    let mut address = [0u16; 64];
    let mut length = core::mem::size_of_val(&address) as u32;
    same_file(0, 2)
        && unsafe {
            syscall3(
                SYS_GETPEERNAME_HOST,
                0,
                address.as_mut_ptr() as usize,
                &mut length as *mut _ as usize,
            )
        } == 0
        && address[0] != 1 // AF_UNIX
}

fn same_file(one: usize, other: usize) -> bool {
    // struct stat: st_dev, st_ino.
    let mut files = [[0u64; 18]; 2];
    let known = unsafe {
        syscall2(SYS_FSTAT_HOST, one, files[0].as_mut_ptr() as usize) == 0
            && syscall2(SYS_FSTAT_HOST, other, files[1].as_mut_ptr() as usize) == 0
    };
    known && files[0][..2] == files[1][..2]
}

/// Open /dev/null for each standard stream that is closed. Otherwise the
/// result file or a socket of the guard's would get its number, and what is
/// written to the stream.
pub fn open_closed_streams() -> bool {
    loop {
        let opened = unsafe {
            syscall4(
                SYS_OPENAT_HOST,
                AT_FDCWD,
                c"/dev/null".as_ptr() as usize,
                2,
                0,
            )
        };
        if !(0..3).contains(&opened) {
            if opened >= 0 {
                unsafe { syscall1(SYS_CLOSE_HOST, opened as usize) };
            }
            return opened >= 0;
        }
    }
}

const SIG_DFL: u64 = 0;
const SIG_IGN: u64 = 1;

fn set_signal(signal: usize, handler: u64) -> bool {
    // struct sigaction: handler, flags, restorer, mask.
    let action = [handler, 0, 0, 0];
    unsafe {
        syscall4(
            SYS_RT_SIGACTION_HOST,
            signal,
            action.as_ptr() as usize,
            0,
            8,
        ) == 0
    }
}

/// Output of the workload on its way to the caller's file, pipe or socket.
/// The workload gets a pipe of the guard's: with the caller's own it could
/// cut off or rewrite a file, claim disk space with one call, or change the
/// flags the caller and the guard write with. A terminal it does get, as
/// programs ask for its size and modes.
#[derive(Clone, Copy)]
struct Output {
    pipe: i32,
    target: usize,
    file: bool,
    left: u64,
    cut: bool,
    /// Whether the guard waits for the target rather than for the pipe.
    blocked: bool,
    /// The start of a line whose rest is still to be read, for a pipe or
    /// socket: other writers may share it, and only whole writes stay whole.
    held: [u8; ATOMIC],
    holds: usize,
}

/// What a pipe takes in one piece (PIPE_BUF).
const ATOMIC: usize = 4096;

enum Copied {
    Some,
    /// Nothing there now.
    Nothing,
    /// Nothing will come any more, or nobody takes it.
    End,
}

impl Output {
    /// Put pipes in place of standard output and error, except a terminal that
    /// is handed over, and /dev/null in place of one that is not as input;
    /// one pipe for both when they are the same object. The workload takes
    /// the returned write ends.
    fn prepare(streams: &Streams) -> Result<([Output; 2], [i32; 2]), ()> {
        let mut input = [0u64; 18];
        done(unsafe { syscall2(SYS_FSTAT_HOST, 0, input.as_mut_ptr() as usize) })?;
        if terminal_modes(0).is_some() && !streams.hands_over(0) {
            unsafe {
                let nothing = done(syscall4(
                    SYS_OPENAT_HOST,
                    AT_FDCWD,
                    c"/dev/null".as_ptr() as usize,
                    O_CLOEXEC,
                    0,
                ))?;
                done(syscall3(crate::SYS_DUP3_HOST, nothing, 0, 0))?;
                syscall1(SYS_CLOSE_HOST, nothing);
            }
        }
        let mut outputs = [Output {
            pipe: -1,
            target: 0,
            file: false,
            left: u64::MAX,
            cut: false,
            blocked: false,
            held: [0; ATOMIC],
            holds: 0,
        }; 2];
        let mut ends = [-1i32; 2];
        let mut files = [[0u64; 18]; 2];
        for (index, file) in files.iter_mut().enumerate() {
            done(unsafe { syscall2(SYS_FSTAT_HOST, index + 1, file.as_mut_ptr() as usize) })?;
        }
        LOG_ON_INPUT.store(
            input[..2] == files[1][..2] && input[3] as u32 & 0o170000 == 0o140000,
            Ordering::Relaxed,
        );
        for index in 0..2 {
            TERMINALS[index + 1].store(terminal_modes(index + 1).is_some(), Ordering::Relaxed);
            if streams.hands_over(index + 1) {
                continue;
            }
            // struct stat: st_dev, st_ino, st_nlink, st_mode.
            if index == 1 && ends[0] >= 0 && files[0][..2] == files[1][..2] {
                ends[1] = ends[0];
                continue;
            }
            let mut pipe = [0i32; 2];
            unsafe {
                done(syscall2(
                    SYS_PIPE2_HOST,
                    pipe.as_mut_ptr() as usize,
                    O_CLOEXEC,
                ))?;
                // The workload can empty the pipe before the guard reads it.
                done(syscall3(
                    SYS_FCNTL_HOST,
                    pipe[0] as usize,
                    4, // F_SETFL
                    O_NONBLOCK,
                ))?;
                // So that the workload can open /dev/stderr.
                done(syscall3(
                    SYS_FCHOWN_HOST,
                    pipe[1] as usize,
                    HOST_NOBODY_UID,
                    HOST_NOBODY_GID,
                ))?;
            }
            let output = &mut outputs[index];
            output.pipe = pipe[0];
            output.target = index + 1;
            output.file = files[index][3] as u32 & 0o170000 == 0o100000;
            if output.file {
                output.left = OUTPUT_LIMIT;
            }
            ends[index] = pipe[1];
        }
        Ok((outputs, ends))
    }

    /// Whether the target takes a small write at once.
    fn ready(&self) -> bool {
        self.file || poll(&mut [PollFd::new(self.target as i32, POLLOUT)], 0) != 0
    }

    /// Copy what one read gives. At the end the pipe is closed, so that a
    /// workload that still writes learns that nobody takes it.
    fn copy(&mut self) -> Copied {
        let mut buffer = [0u8; 16384];
        // A pipe or socket that is ready takes this much without waiting.
        let size = if self.file { buffer.len() } else { ATOMIC };
        let held = core::mem::take(&mut self.holds);
        buffer[..held].copy_from_slice(&self.held[..held]);
        let count = unsafe {
            syscall3(
                SYS_READ_HOST,
                self.pipe as usize,
                buffer.as_mut_ptr() as usize + held,
                size - held,
            )
        };
        let nothing = count == -EINTR || count == -EAGAIN;
        let filled = held + usize::try_from(count).unwrap_or(0);
        // More may follow a full buffer, so the last line can be incomplete.
        let mut whole = filled;
        if !self.file && filled == size {
            if let Some(end) = buffer[..filled].iter().rposition(|&byte| byte == b'\n') {
                whole = end + 1;
                self.holds = filled - whole;
                self.held[..self.holds].copy_from_slice(&buffer[whole..filled]);
            }
        }
        let taken = self.write(&buffer[..whole]);
        if taken && nothing {
            return Copied::Nothing;
        }
        if taken && count > 0 {
            return Copied::Some;
        }
        self.close();
        Copied::End
    }

    /// Pass on `bytes`, up to the limit; false when nobody takes them.
    fn write(&mut self, bytes: &[u8]) -> bool {
        let kept = (bytes.len() as u64).min(self.left);
        self.left -= kept;
        let cut = kept < bytes.len() as u64 && !self.cut;
        self.cut |= cut;
        deliver(self.target, &bytes[..kept as usize])
            && (!cut
                || deliver(
                    self.target,
                    b"\nGINUX_KERNEL_BACKEND: output limit reached, the rest is dropped\n",
                ))
    }

    fn close(&mut self) {
        unsafe { syscall1(SYS_CLOSE_HOST, self.pipe as usize) };
        self.pipe = -1;
        self.holds = 0;
    }

    /// Act on what poll said about `descriptor`, and set what to wait for
    /// next. The guard never waits here for a slow reader: it also has to
    /// answer calls.
    fn advance(&mut self, descriptor: &mut PollFd) {
        if descriptor.revents == 0 {
            return;
        }
        self.blocked = !self.blocked && !self.ready();
        if !self.blocked {
            let _ = self.copy();
            // Do not keep the start of a line back while nothing follows. It
            // is passed on without another read, which could hold more back.
            if self.holds > 0 && poll(&mut [PollFd::new(self.pipe, POLLIN)], 0) == 0 {
                self.blocked = !self.ready();
                if !self.blocked {
                    let held = self.held;
                    let count = core::mem::take(&mut self.holds);
                    if !self.write(&held[..count]) {
                        self.close();
                    }
                }
            }
        }
        *descriptor = if self.blocked {
            PollFd::new(self.target as i32, POLLOUT)
        } else {
            PollFd::new(self.pipe, POLLIN)
        };
    }
}

/// What a child reports: `[kind, value]`.
const REPORT_FAILED: i32 = 1;
const REPORT_ENDED: i32 = 2;
const REPORT_READY: i32 = 3;
/// The workload ended, but output or records were lost.
const REPORT_LOST: i32 = 4;

fn send(descriptor: usize, kind: i32, value: i32) -> bool {
    let record = [kind, value];
    unsafe {
        syscall3(
            SYS_WRITE_HOST,
            descriptor,
            record.as_ptr() as usize,
            core::mem::size_of_val(&record),
        ) == 8
    }
}

fn receive(descriptor: usize) -> Option<[i32; 2]> {
    let mut record = [0i32; 2];
    loop {
        let count = unsafe {
            syscall3(
                SYS_READ_HOST,
                descriptor,
                record.as_mut_ptr() as usize,
                core::mem::size_of_val(&record),
            )
        };
        if count != -EINTR {
            return (count == 8).then_some(record);
        }
    }
}

fn give_up(channel: usize, step: Step) -> ! {
    let _ = send(channel, REPORT_FAILED, step as i32);
    exit_process(125)
}

/// `Err` for a failed call.
fn done(result: isize) -> Result<usize, ()> {
    usize::try_from(result).map_err(|_| ())
}

fn reduce_authority() -> Result<(), ()> {
    unsafe {
        done(syscall2(SYS_SETGROUPS, 0, 0))?;
        done(syscall1(SYS_SETGID, HOST_NOBODY_GID))?;
        done(syscall1(SYS_SETUID, HOST_NOBODY_UID))?;
        done(syscall5(SYS_PRCTL, PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0))?;
    }
    Ok(())
}

/// Run the configured workload and record its outcome. The caller has checked
/// the standard streams and opened the result file.
pub fn run(
    instance: &mut Instance,
    config: &InstanceConfig,
    contract: &EffectiveContract,
    root_path: *const u8,
) -> ! {
    if let Some(reason) = unsupported(config, contract) {
        instance_fail(instance, reason);
    }
    if !crate::supervisor::managed_host_identity().drop_root {
        instance_fail(instance, b"kernel backend needs to be started as root");
    }
    let abi = unsafe { syscall3(SYS_LANDLOCK_CREATE_RULESET, 0, 0, 1) };
    if abi < LANDLOCK_ABI {
        instance_fail(
            instance,
            b"kernel backend needs Landlock ABI 6 (Linux 6.12) enabled in this kernel",
        );
    }
    // With SIGCHLD ignored, as a caller may leave it, Linux throws away how a
    // child ended. The guard and init inherit this.
    if !set_signal(SIGCHLD, SIG_DFL) {
        instance_fail(instance, b"kernel backend: child signal setup failed");
    }
    if unsettled_socket() {
        instance_fail(
            instance,
            b"kernel backend does not take a datagram or unconnected socket as standard input",
        );
    }
    // Such a one can be connected to another granted address, and the records
    // would go there.
    if network_granted(config, contract) && log_on_tcp_input() {
        instance_fail(
            instance,
            b"kernel backend with a network grant does not take one TCP connection as both standard input and standard error",
        );
    }
    let streams = Streams::save();
    // The guard reports on the first pipe. The second is never written: its
    // end tells the guard that the supervisor is gone.
    let (mut report, mut alive) = ([0i32; 2], [0i32; 2]);
    for pipe in [&mut report, &mut alive] {
        if unsafe { syscall2(SYS_PIPE2_HOST, pipe.as_mut_ptr() as usize, O_CLOEXEC) } < 0 {
            instance_fail(instance, b"kernel backend: pipe failed");
        }
    }
    let guard = unsafe {
        syscall5(
            SYS_CLONE_HOST,
            CLONE_NEWPID | CLONE_NEWNS | SIGCHLD,
            0,
            0,
            0,
            0,
        )
    };
    if guard < 0 {
        instance_fail(instance, b"kernel backend: guard creation failed");
    }
    if guard == 0 {
        native_result::close_in_child();
        unsafe {
            syscall1(SYS_CLOSE_HOST, report[0] as usize);
            syscall1(SYS_CLOSE_HOST, alive[1] as usize);
        }
        guard_main(
            config,
            contract,
            root_path,
            &streams,
            report[1] as usize,
            alive[0] as usize,
        );
    }
    // A reader of the log that has gone, a full disk, or a terminal that lets
    // no background program write (TOSTOP, which the workload can set), must
    // not keep the outcome out of the result file.
    set_signal(SIGTTOU, SIG_IGN);
    set_signal(SIGPIPE, SIG_IGN);
    set_signal(SIGXFSZ, SIG_IGN);
    unsafe {
        syscall1(SYS_CLOSE_HOST, report[1] as usize);
        syscall1(SYS_CLOSE_HOST, alive[0] as usize);
    }
    if reduce_authority().is_err() {
        unsafe { syscall2(crate::supervisor::SYS_KILL, guard as usize, SIGKILL) };
        instance_fail(instance, b"kernel backend: supervisor authority failed");
    }
    let first = Line::new()
        .text(b"GINUX_KERNEL_BACKEND: landlock-abi=")
        .number(abi as u64)
        .text(b" calls=seccomp-allow-list namespaces=user,pid,mount,ipc,uts,cgroup refused-calls=recorded allowed-calls=not-recorded\n");
    let _ = put(2, first.as_bytes());
    let outcome = receive(report[0] as usize);
    let mut guard_status = 0i32;
    while wait(guard as usize, &mut guard_status) == -EINTR {}
    streams.restore();
    let status = match outcome {
        Some([REPORT_ENDED, status]) => status,
        Some([REPORT_FAILED, step]) => instance_fail(
            instance,
            STEPS
                .get(step as usize)
                .copied()
                .unwrap_or(b"kernel backend: setup failed"),
        ),
        Some([REPORT_LOST, _]) => instance_fail(
            instance,
            b"kernel backend: the workload ended, but its output or a refusal record could not be written in full (is the disk full?)",
        ),
        _ => instance_fail(instance, b"kernel backend: guard ended without an outcome"),
    };
    let code = if status & 0x7f == 0 {
        (status >> 8) & 0xff
    } else {
        128 + (status & 0x7f)
    };
    if instance.task_exited(code == 0).is_err() {
        instance_fail(instance, b"native exit transition failed");
    }
    if code == 0 {
        let _ = put(2, b"GINUX_NATIVE_CHECK: PASS\n");
    }
    native_result::finish(status);
    exit_process(code as usize)
}

fn mount(source: &[u8], target: &[u8], kind: &[u8], flags: usize, data: &[u8]) -> Result<(), ()> {
    debug_assert!([source, target, kind, data]
        .iter()
        .all(|text| text.ends_with(b"\0")));
    done(unsafe {
        syscall5(
            SYS_MOUNT_HOST,
            source.as_ptr() as usize,
            target.as_ptr() as usize,
            kind.as_ptr() as usize,
            flags,
            data.as_ptr() as usize,
        )
    })
    .map(|_| ())
}

/// A NUL-terminated path with one decimal number in it.
fn numbered(prefix: &[u8], number: usize, suffix: &[u8]) -> [u8; 64] {
    let mut path = [0u8; 64];
    let mut digits = [0u8; 20];
    let mut count = 0;
    let mut rest = number;
    loop {
        digits[count] = b'0' + (rest % 10) as u8;
        count += 1;
        rest /= 10;
        if rest == 0 {
            break;
        }
    }
    let text = prefix
        .iter()
        .chain(digits[..count].iter().rev())
        .chain(suffix);
    for (place, &byte) in path.iter_mut().zip(text) {
        *place = byte;
    }
    path
}

fn write_file(path: &[u8], bytes: &[u8]) -> Result<(), ()> {
    let file = done(unsafe {
        syscall4(
            SYS_OPENAT_HOST,
            AT_FDCWD,
            path.as_ptr() as usize,
            1 | O_CLOEXEC,
            0,
        )
    })?;
    let written = unsafe { syscall3(SYS_WRITE_HOST, file, bytes.as_ptr() as usize, bytes.len()) };
    unsafe { syscall1(SYS_CLOSE_HOST, file) };
    if written == bytes.len() as isize {
        Ok(())
    } else {
        Err(())
    }
}

/// One line of a uid_map or gid_map: `INSIDE OUTSIDE 1`.
fn map_identity(pid: usize, file: &[u8], inside: u64, outside: usize) -> Result<(), ()> {
    let path = numbered(b"/proc/", pid, file);
    let inside = numbered(b"", inside as usize, b" ");
    let outside = numbered(b"", outside, b" 1\n");
    let mut line = [0u8; 64];
    let text = inside
        .iter()
        .chain(&outside)
        .copied()
        .filter(|&byte| byte != 0);
    let length = line
        .iter_mut()
        .zip(text)
        .map(|(place, byte)| *place = byte)
        .count();
    write_file(&path, &line[..length])
}

#[repr(C)]
struct PollFd {
    fd: i32,
    events: i16,
    revents: i16,
}

impl PollFd {
    const fn new(fd: i32, events: i16) -> Self {
        Self {
            fd,
            events,
            revents: 0,
        }
    }
}

const POLLIN: i16 = 1;
const POLLOUT: i16 = 4;
const POLLHUP: i16 = 16;

fn poll(descriptors: &mut [PollFd], timeout: isize) -> isize {
    unsafe {
        syscall3(
            SYS_POLL_HOST,
            descriptors.as_mut_ptr() as usize,
            descriptors.len(),
            timeout as usize,
        )
    }
}

fn guard_main(
    config: &InstanceConfig,
    contract: &EffectiveContract,
    root_path: *const u8,
    streams: &Streams,
    report: usize,
    alive: usize,
) -> ! {
    let network = network_granted(config, contract);
    let check =
        |result: Result<usize, ()>, step: Step| result.unwrap_or_else(|()| give_up(report, step));
    unsafe { syscall5(SYS_PRCTL, PR_SET_PDEATHSIG, SIGKILL, 0, 0, 0) };
    // A private view of the mounts, with the /proc of this PID namespace.
    check(
        mount(b"none\0", b"/\0", b"none\0", MS_REC | MS_PRIVATE, b"\0")
            .and_then(|()| {
                mount(
                    b"proc\0",
                    b"/proc\0",
                    b"proc\0",
                    MS_NOSUID | MS_NODEV | MS_NOEXEC,
                    b"\0",
                )
            })
            .map(|()| 0),
        Step::GuardProc,
    );
    let mut channel = [0i32; 2];
    check(
        done(unsafe {
            syscall4(
                SYS_SOCKETPAIR_HOST,
                1,
                1 | O_CLOEXEC,
                0,
                channel.as_mut_ptr() as usize,
            )
        }),
        Step::Guard,
    );
    let (mut outputs, ends) =
        Output::prepare(streams).unwrap_or_else(|()| give_up(report, Step::Guard));
    let namespaces =
        CLONE_NEWPID | CLONE_NEWNS | CLONE_NEWIPC | CLONE_NEWUTS | CLONE_NEWCGROUP | CLONE_NEWNET;
    let child = check(
        done(unsafe { syscall5(SYS_CLONE_HOST, namespaces | SIGCHLD, 0, 0, 0, 0) }),
        Step::Clone,
    );
    if child == 0 {
        for (index, end) in ends.iter().enumerate() {
            if *end >= 0
                && unsafe { syscall3(crate::SYS_DUP3_HOST, *end as usize, index + 1, 0) } < 0
            {
                give_up(channel[1] as usize, Step::Guard);
            }
        }
        init_main(config, contract, root_path, network, channel[1] as usize);
    }
    // A write that fails must not end the guard: it reports the failure. Nor
    // may one to a terminal it has no turn on wait for ever: a PID 1 does not
    // stop.
    set_signal(SIGTTOU, SIG_IGN);
    set_signal(SIGPIPE, SIG_IGN);
    set_signal(SIGXFSZ, SIG_IGN);
    for end in ends.iter().chain(&channel[1..]) {
        if *end >= 0 {
            unsafe { syscall1(SYS_CLOSE_HOST, *end as usize) };
        }
    }
    let channel = channel[0] as usize;
    let next = |step: Step| match receive(channel) {
        Some([REPORT_READY, value]) => value as usize,
        Some([REPORT_FAILED, failed]) => {
            let _ = send(report, REPORT_FAILED, failed);
            exit_process(125)
        }
        _ => give_up(report, step),
    };
    let pidfd = check(
        done(unsafe { syscall2(SYS_PIDFD_OPEN, child, 0) }),
        Step::Guard,
    );
    if !native_limit_cpus(child, config.vcpus) {
        give_up(report, Step::Limits);
    }
    next(Step::UserNamespace);
    check(
        map_identity(child, b"/uid_map", config.access_uid, HOST_NOBODY_UID)
            .and_then(|()| write_file(&numbered(b"/proc/", child, b"/setgroups"), b"deny"))
            .and_then(|()| map_identity(child, b"/gid_map", config.access_gid, HOST_NOBODY_GID))
            .map(|()| 0),
        Step::IdMap,
    );
    let _ = send(channel, REPORT_READY, 0);
    let remote = next(Step::Filter);
    let listener = check(
        done(unsafe { syscall3(SYS_PIDFD_GETFD, pidfd, remote, 0) }),
        Step::Listener,
    );
    check(reduce_authority().map(|()| 0), Step::GuardAuthority);
    // A change of identity clears the parent-death signal. If the supervisor
    // ended before it was set again, its pipe has hung up.
    unsafe { syscall5(SYS_PRCTL, PR_SET_PDEATHSIG, SIGKILL, 0, 0, 0) };
    let mut supervisor = [PollFd::new(alive as i32, POLLIN)];
    if poll(&mut supervisor, 0) != 0 {
        exit_process(125);
    }
    let _ = send(channel, REPORT_READY, 0);
    serve(config, contract, network, listener, pidfd, &mut outputs);
    let mut status = 0i32;
    let waited = loop {
        let waited = wait(child, &mut status);
        if waited != -EINTR {
            break waited;
        }
    };
    // Every process that could write has ended, so an empty pipe stays empty,
    // even where a descriptor in flight between two sockets keeps it open.
    for output in &mut outputs {
        while output.pipe >= 0 && matches!(output.copy(), Copied::Some) {}
    }
    let status = match receive(channel) {
        Some([REPORT_ENDED, status]) => status,
        // Without a report, init itself was killed. Anything else says
        // nothing about the workload, least of all that it succeeded.
        None if waited == child as isize && status & 0x7f != 0 => status,
        _ => give_up(report, Step::Outcome),
    };
    let kind = if LOST.load(Ordering::Relaxed) {
        REPORT_LOST
    } else {
        REPORT_ENDED
    };
    let _ = send(report, kind, status);
    exit_process(0)
}

/// Answer the calls the filter hands over until the workload has ended.
fn serve(
    config: &InstanceConfig,
    contract: &EffectiveContract,
    network: bool,
    listener: usize,
    pidfd: usize,
    outputs: &mut [Output; 2],
) {
    let mut budget = AuditBudget::new(AUDIT_EVENT_LIMIT);
    let mut sequence = 0u64;
    // poll skips a negative descriptor.
    let mut descriptors = [
        listener as i32,
        pidfd as i32,
        outputs[0].pipe,
        outputs[1].pipe,
    ]
    .map(|fd| PollFd::new(fd, POLLIN));
    loop {
        if poll(&mut descriptors, -1) < 0 {
            continue;
        }
        if descriptors[1].revents != 0 {
            return;
        }
        for (output, descriptor) in outputs.iter_mut().zip(&mut descriptors[2..]) {
            output.advance(descriptor);
        }
        // The workload is gone, but init may still be ending what is left.
        if descriptors[0].revents & POLLHUP != 0 {
            descriptors[0].fd = -1;
        }
        if descriptors[0].revents & POLLIN == 0 {
            continue;
        }
        let mut request = SeccompNotification {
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
        if unsafe {
            syscall3(
                SYS_IOCTL_HOST,
                listener,
                SECCOMP_IOCTL_NOTIF_RECV,
                &mut request as *mut _ as usize,
            )
        } < 0
        {
            // The caller was killed or interrupted before it could be read.
            continue;
        }
        let number = request.data.nr as u32;
        let call = u16::try_from(number).unwrap_or(u16::MAX);
        let error = match call {
            63 if granted(contract, 63) => {
                let mut uts = [0u8; 65 * 6];
                write_uts_field(&mut uts, 0, b"Linux");
                write_uts_field(&mut uts, 1, config.hostname.as_bytes());
                write_uts_field(&mut uts, 2, GINUX_ABI_RELEASE);
                write_uts_field(&mut uts, 3, GINUX_VERSION.as_bytes());
                write_uts_field(&mut uts, 4, b"x86_64");
                write_uts_field(&mut uts, 5, b"localinstance");
                answer(request.pid as usize, request.data.args[0] as usize, &uts)
            }
            99 if granted(contract, 99) => answer(
                request.pid as usize,
                request.data.args[0] as usize,
                &virtual_sysinfo(config.memory_mib),
            ),
            // The filter asks only about a change of the core limit.
            302 if granted(contract, 302) => {
                let mut limits = [0u8; 16];
                limits[..8].copy_from_slice(&CORE_LIMIT.to_ne_bytes());
                limits[8..].copy_from_slice(&CORE_LIMIT.to_ne_bytes());
                answer(request.pid as usize, request.data.args[3] as usize, &limits)
            }
            41 if network && granted(contract, 41) && tcp_socket_requested(&request.data) => {
                match tcp_socket(listener, &request) {
                    0 => continue,
                    error => error,
                }
            }
            _ => {
                sequence += 1;
                refuse(config, contract, &mut budget, sequence, &request.data)
            }
        };
        let response = SeccompNotificationResponse {
            id: request.id,
            value: 0,
            error: -(error as i32),
            flags: 0,
        };
        // ENOENT: the caller ended meanwhile.
        let _ = unsafe {
            syscall3(
                SYS_IOCTL_HOST,
                listener,
                SECCOMP_IOCTL_NOTIF_SEND,
                &response as *const _ as usize,
            )
        };
    }
}

fn tcp_socket_requested(data: &SeccompData) -> bool {
    const FLAGS: u32 = (O_CLOEXEC | O_NONBLOCK) as u32;
    matches!(data.args[0] as u32, 2 | 10)
        && data.args[1] as u32 & !FLAGS == 1
        && matches!(data.args[2] as u32, 0 | 6)
}

/// Make the TCP socket the workload asked for in the guard's network
/// namespace, and return it from the workload's own call.
fn tcp_socket(listener: usize, request: &SeccompNotification) -> i64 {
    #[repr(C)]
    struct AddDescriptor {
        id: u64,
        flags: u32,
        source: u32,
        target: u32,
        target_flags: u32,
    }
    const ADDFD_FLAG_SEND: u32 = 2;
    let kind = request.data.args[1] as u32 as usize;
    unsafe {
        let socket = syscall3(
            SYS_SOCKET_HOST,
            request.data.args[0] as u32 as usize,
            kind | O_CLOEXEC,
            6,
        );
        if socket < 0 {
            return -socket as i64;
        }
        let add = AddDescriptor {
            id: request.id,
            flags: ADDFD_FLAG_SEND,
            source: socket as u32,
            target: 0,
            target_flags: (kind & O_CLOEXEC) as u32,
        };
        let added = syscall3(
            SYS_IOCTL_HOST,
            listener,
            SECCOMP_IOCTL_NOTIF_ADDFD,
            &add as *const _ as usize,
        );
        syscall1(SYS_CLOSE_HOST, socket as usize);
        if added < 0 {
            -added as i64
        } else {
            0
        }
    }
}

/// Write an answer into the caller's own buffer, with the caller's page
/// protections. The guard has no more rights over memory than the workload's
/// host identity has, so a stale PID cannot reach anything else.
fn answer(pid: usize, address: usize, bytes: &[u8]) -> i64 {
    let local = [bytes.as_ptr() as usize, bytes.len()];
    let remote = [address, bytes.len()];
    let written = unsafe {
        crate::supervisor::syscall6(
            SYS_PROCESS_VM_WRITEV,
            pid,
            local.as_ptr() as usize,
            1,
            remote.as_ptr() as usize,
            1,
            0,
        )
    };
    if written == bytes.len() as isize {
        0
    } else {
        EFAULT
    }
}

/// Record a refusal and return its errno: the contract's own when it denies
/// the call, otherwise the one Linux gives for an unsupported argument.
fn refuse(
    config: &InstanceConfig,
    contract: &EffectiveContract,
    budget: &mut AuditBudget,
    sequence: u64,
    data: &SeccompData,
) -> i64 {
    let number = data.nr as u32;
    let rule = contract.runtime_rule(
        u64::from(number),
        ginux_contract::syscall_semantic_operation(u64::from(number), data.args[1]),
    );
    let error = match rule.map(|rule| rule.action) {
        None => ENOSYS,
        Some(Action::Deny(error)) => i64::from(error),
        Some(_) => match number {
            16 => ENOTTY,
            41 => EAFNOSUPPORT,
            54 => ENOPROTOOPT,
            157 | 316 => EINVAL,
            202 | 253 | 294 => ENOSYS,
            _ => EPERM,
        },
    };
    let disposition = if config.audit_mode == AuditMode::Disabled {
        AuditDisposition::Drop
    } else {
        budget.admit()
    };
    match disposition {
        AuditDisposition::Drop => {}
        AuditDisposition::Emit => {
            let line = Line::new()
                .text(b"GINUX_NATIVE_AUDIT: sequence=")
                .number(sequence)
                .text(b" instance=")
                .text(config.id.as_bytes())
                .text(b" contract=")
                .text(contract.digest())
                .text(b" operation=")
                .text(
                    rule.map_or("syscall.unknown", |rule| rule.operation.id)
                        .as_bytes(),
                )
                .text(b" policy-source=")
                .text(rule.map_or("default-deny", |rule| rule.source).as_bytes())
                .text(b" policy-rule=")
                .number(rule.map_or(0, |rule| u64::from(rule.source_rule)))
                .text(b" phase=entry syscall=")
                .number(u64::from(number))
                .text(b" action=deny surface=kernel-backend result=-")
                .number(error as u64)
                .text(b"\n");
            record(&line);
        }
        AuditDisposition::DropAndReport(dropped) => {
            let line = Line::new()
                .text(b"GINUX_AUDIT_DROPPED: instance=")
                .text(config.id.as_bytes())
                .text(b" contract=")
                .text(contract.digest())
                .text(b" limit=")
                .number(AUDIT_EVENT_LIMIT)
                .text(b" dropped=")
                .number(dropped)
                .text(b"\n");
            record(&line);
        }
    }
    error
}

fn c_path(source: &[u8]) -> Result<[u8; 129], ()> {
    let mut path = [0u8; 129];
    path.get_mut(..source.len())
        .filter(|_| source.len() < 129)
        .ok_or(())?
        .copy_from_slice(source);
    Ok(path)
}

/// Whether the workload gets this `/dev/NAME\0`. As in the native backend,
/// null is always there.
fn offered(config: &InstanceConfig, node: &[u8]) -> bool {
    let name = &node[b"/dev/".len()..node.len() - 1];
    name == b"null"
        || config
            .devices
            .as_slice()
            .iter()
            .any(|device| device.as_bytes() == name)
}

/// Make the instance root this mount namespace's root, with its own /proc and
/// /dev, and let go of the host's.
fn enter_root(config: &InstanceConfig, writes: bool, root_path: *const u8, channel: usize) {
    let check =
        |result: Result<usize, ()>, step: Step| result.unwrap_or_else(|()| give_up(channel, step));
    const DEVICES: [(&[u8], &[u8]); 4] = [
        (b"/dev/null\0", b"/dev/null\0"),
        (b"/dev/zero\0", b"/dev/zero\0"),
        (b"/dev/random\0", b"/dev/random\0"),
        (b"/dev/urandom\0", b"/dev/urandom\0"),
    ];
    let open_path = |path: *const u8, flags: usize| {
        done(unsafe {
            syscall4(
                SYS_OPENAT_HOST,
                AT_FDCWD,
                path as usize,
                O_PATH | O_CLOEXEC | flags,
                0,
            )
        })
    };
    let sources = DEVICES.map(|(host, _)| {
        offered(config, host).then(|| check(open_path(host.as_ptr(), 0), Step::Devices))
    });
    let prepare = || -> Result<(), ()> {
        let bind = MS_BIND | MS_REC;
        unsafe {
            done(syscall5(
                SYS_MOUNT_HOST,
                root_path as usize,
                root_path as usize,
                0,
                bind,
                0,
            ))?;
            // struct mount_attr: attr_set, attr_clr, propagation, userns_fd.
            let attributes = [(MS_NOSUID | MS_NODEV) as u64, 0, 0, 0];
            done(syscall5(
                SYS_MOUNT_SETATTR_HOST,
                AT_FDCWD,
                root_path as usize,
                AT_RECURSIVE,
                attributes.as_ptr() as usize,
                core::mem::size_of_val(&attributes),
            ))?;
            done(syscall1(SYS_CHDIR, root_path as usize))?;
            // The old root ends up on top of the new one at ".".
            let here = c".".as_ptr() as usize;
            done(syscall2(SYS_PIVOT_ROOT_HOST, here, here))?;
        }
        Ok(())
    };
    check(prepare().map(|()| 0), Step::Root);
    // From here every absolute path is inside the instance root. The host's
    // mounts stay until the device nodes are bound.
    check(
        mount(
            b"proc\0",
            b"/proc\0",
            b"proc\0",
            MS_NOSUID | MS_NODEV | MS_NOEXEC,
            // init's files show host paths, such as its command line.
            b"subset=pid,hidepid=1\0",
        )
        .map(|()| 0),
        Step::Proc,
    );
    let devices = || -> Result<(), ()> {
        mount(
            b"tmpfs\0",
            b"/dev\0",
            b"tmpfs\0",
            MS_NOSUID | MS_NOEXEC,
            b"mode=755\0",
        )?;
        for ((_, node), source) in DEVICES.iter().zip(sources) {
            const CREATE: usize = 0o100 | 0o200 | O_CLOEXEC;
            let Some(source) = source else { continue };
            unsafe {
                let file = done(syscall4(
                    SYS_OPENAT_HOST,
                    AT_FDCWD,
                    node.as_ptr() as usize,
                    CREATE,
                    0o666,
                ))?;
                syscall1(SYS_CLOSE_HOST, file);
            }
            mount(
                &numbered(b"/proc/self/fd/", source, b""),
                node,
                b"none\0",
                MS_BIND,
                b"\0",
            )?;
        }
        for (target, link) in [
            (&b"/proc/self/fd\0"[..], &b"/dev/fd\0"[..]),
            (b"/proc/self/fd/0\0", b"/dev/stdin\0"),
            (b"/proc/self/fd/1\0", b"/dev/stdout\0"),
            (b"/proc/self/fd/2\0", b"/dev/stderr\0"),
        ] {
            done(unsafe {
                syscall2(
                    SYS_SYMLINK_HOST,
                    target.as_ptr() as usize,
                    link.as_ptr() as usize,
                )
            })?;
        }
        unsafe {
            let shared = c"/dev/shm".as_ptr() as usize;
            done(syscall2(SYS_MKDIR_HOST, shared, 0o1777))?;
            done(syscall2(SYS_CHMOD_HOST, shared, 0o1777))?;
        }
        Ok(())
    };
    check(devices().map(|()| 0), Step::Devices);
    check(
        done(unsafe { syscall2(SYS_UMOUNT2_HOST, c".".as_ptr() as usize, MNT_DETACH) }),
        Step::Root,
    );
    check(
        done(unsafe { syscall1(SYS_CHDIR, c"/".as_ptr() as usize) }),
        Step::Root,
    );
    protect_metadata(config, writes, channel);
}

/// Set read-only on the mount at `path` below `directory`, with
/// AT_RECURSIVE in `flags` on everything mounted below it too.
fn read_only(directory: usize, path: *const u8, flags: usize) -> Result<(), ()> {
    let attributes = [MS_RDONLY as u64, 0, 0, 0];
    done(unsafe {
        syscall5(
            SYS_MOUNT_SETATTR_HOST,
            directory,
            path as usize,
            flags,
            attributes.as_ptr() as usize,
            core::mem::size_of_val(&attributes),
        )
    })
    .map(|_| ())
}

/// A detached copy of what is mounted at the open location `place` and below
/// it. `Err` holds the errno.
fn detached(place: usize) -> Result<usize, isize> {
    const OPEN_TREE_CLONE: usize = 1;
    let copy = unsafe {
        syscall3(
            SYS_OPEN_TREE_HOST,
            place,
            c"".as_ptr() as usize,
            OPEN_TREE_CLONE | O_CLOEXEC | AT_RECURSIVE | AT_EMPTY_PATH,
        )
    };
    usize::try_from(copy).map_err(|_| -copy)
}

/// Mount the detached `copy` on the open location `place`, whatever its name
/// is by now. `Err` holds the errno.
fn attach(copy: usize, place: usize) -> Result<(), isize> {
    const EMPTY_PATHS: usize = 0x04 | 0x40; // MOVE_MOUNT_F_, MOVE_MOUNT_T_
    let nothing = c"".as_ptr() as usize;
    match unsafe {
        syscall5(
            SYS_MOVE_MOUNT_HOST,
            copy,
            nothing,
            place,
            nothing,
            EMPTY_PATHS,
        )
    } {
        0 => Ok(()),
        error => Err(-error),
    }
}

/// The number of the mount an open location is on.
fn mount_of(place: usize) -> Result<u64, ()> {
    const STATX_MNT_ID: usize = 0x1000;
    let mut status = [0u64; 32];
    done(unsafe {
        syscall5(
            SYS_STATX_HOST,
            place,
            c"".as_ptr() as usize,
            AT_EMPTY_PATH,
            STATX_MNT_ID,
            status.as_mut_ptr() as usize,
        )
    })?;
    // struct statx: stx_mask at 0, stx_mnt_id at 144.
    if status[0] & STATX_MNT_ID as u64 == 0 {
        return Err(());
    }
    Ok(status[18])
}

/// The deepest directory that is or holds both paths; "" is the root.
fn common<'a>(one: &'a [u8], other: &[u8]) -> &'a [u8] {
    let mut end = 0;
    for at in 0..=one.len().min(other.len()) {
        let whole = |path: &[u8]| at == path.len() || path[at] == b'/';
        if one[..at] != other[..at] {
            break;
        }
        if whole(one) && whole(other) {
            end = at;
        }
    }
    &one[..end]
}

/// Writable paths on one mount, which have to stay on one so that a file can
/// be renamed from one to another.
#[derive(Clone, Copy)]
struct Shared<'a> {
    mount: u64,
    /// The one path, or the deepest directory that holds them all.
    top: &'a [u8],
    copy: usize,
}

/// Landlock has no right for modes, owners and times, so everything that must
/// not be written is also mounted read-only: the whole root, with the writable
/// paths mounted over it. Several on one mount need the directory above them
/// all on it too, and in there only what is beside them can be sealed.
fn protect_metadata(config: &InstanceConfig, writes: bool, channel: usize) {
    let fail = |step: Step| -> ! { give_up(channel, step) };
    let open = |path: &[u8]| {
        let path =
            c_path(if path.is_empty() { b"/" } else { path }).unwrap_or_else(|()| fail(Step::Path));
        open_without_links(&path).unwrap_or_else(|_| fail(Step::Path))
    };
    let close = |descriptor: usize| unsafe { syscall1(SYS_CLOSE_HOST, descriptor) };
    // Denied paths lie outside the writable ones ([`unsupported`]). A link
    // could lead into one.
    for path in config.filesystem_write_deny.as_slice() {
        let path = c_path(path.as_bytes()).unwrap_or_else(|()| fail(Step::Path));
        match open_without_links(&path) {
            Ok(found) => close(found),
            // Nothing there, and nobody may create it.
            Err(ENOENT) => continue,
            Err(_) => fail(Step::Path),
        };
    }
    const PATHS: usize = 2 * ginux_instance::FILESYSTEM_RULE_ITEMS;
    // The writable paths with the mount each is on, without those below
    // another.
    let mut paths = [(&b""[..], 0u64); PATHS];
    let mut count = 0;
    let writable = || {
        config
            .filesystem_write
            .as_slice()
            .iter()
            .chain(config.filesystem_create.as_slice())
            .map(|path| path.as_bytes())
            .map(|path| path.strip_suffix(b"/").unwrap_or(path))
            .filter(|_| writes)
    };
    for (index, path) in writable().enumerate() {
        if writable().enumerate().any(|(other_index, other)| {
            below(path, other) && (other.len() < path.len() || other_index < index)
        }) {
            continue;
        }
        let place = open(path);
        paths[count] = (path, mount_of(place).unwrap_or_else(|()| fail(Step::Root)));
        count += 1;
        close(place);
    }
    let paths = &paths[..count];
    let mut groups = [Shared {
        mount: 0,
        top: b"",
        copy: 0,
    }; PATHS];
    let mut count = 0;
    for &(path, mount) in paths {
        if let Some(group) = groups[..count]
            .iter_mut()
            .find(|group| group.mount == mount)
        {
            group.top = common(group.top, path);
        } else {
            groups[count] = Shared {
                mount,
                top: path,
                copy: 0,
            };
            count += 1;
        }
    }
    let groups = &mut groups[..count];
    // The copies first, while what they copy is still writable.
    for group in groups.iter_mut().filter(|group| !group.top.is_empty()) {
        let place = open(group.top);
        group.copy = detached(place).unwrap_or_else(|_| fail(Step::Root));
        close(place);
    }
    // Nothing can be mounted over the root itself: when it has to stay
    // writable, everything in it is sealed one by one.
    if groups.iter().all(|group| !group.top.is_empty())
        && read_only(AT_FDCWD, c"/".as_ptr().cast(), AT_RECURSIVE).is_err()
    {
        fail(Step::Root);
    }
    // The shortest first: a longer one may lie below it.
    for length in 0..129 {
        for group in groups.iter().filter(|group| group.top.len() == length) {
            if length > 0 {
                let place = open(group.top);
                if attach(group.copy, place).is_err() {
                    fail(Step::Root);
                }
                close(place);
                close(group.copy);
            }
            let own = || {
                paths
                    .iter()
                    .filter(|(_, mount)| *mount == group.mount)
                    .map(|(path, _)| *path)
            };
            // Every directory from there down to a path of it, once.
            for (index, path) in own().enumerate() {
                for end in (length..path.len()).filter(|&at| path[at] == b'/') {
                    let above = &path[..end];
                    let seen = |path: &[u8]| below(path, above) && path.len() > above.len();
                    if own().take(index).any(seen) {
                        continue;
                    }
                    let place = open(above);
                    if let Err(step) = seal_siblings(place, above, &own) {
                        fail(step);
                    }
                    close(place);
                }
            }
        }
    }
}

/// Mount every entry of the directory `above`, open at `place`, read-only,
/// except those that are or hold a writable path. The directory itself stays
/// as it is, being on the same mount as the writable path: nothing can be added
/// to it or removed, but where it belongs to the workload its mode and times
/// can change, as those of anything the host puts into it later.
fn seal_siblings<'a, I: Iterator<Item = &'a [u8]>>(
    place: usize,
    above: &[u8],
    writable: &impl Fn() -> I,
) -> Result<(), Step> {
    const O_DIRECTORY: usize = 0o200000;
    let directory = done(unsafe {
        syscall4(
            SYS_OPENAT_HOST,
            place,
            c".".as_ptr() as usize,
            O_DIRECTORY | O_CLOEXEC,
            0,
        )
    })
    .map_err(|()| Step::Root)?;
    let mut entries = [0u64; 1024];
    loop {
        let filled = done(unsafe {
            syscall3(
                SYS_GETDENTS64_HOST,
                directory,
                entries.as_mut_ptr() as usize,
                core::mem::size_of_val(&entries),
            )
        })
        .map_err(|()| Step::Root)?;
        if filled == 0 {
            break;
        }
        // SAFETY: the buffer is larger than `filled` and any byte is a u8.
        let bytes = unsafe { core::slice::from_raw_parts(entries.as_ptr().cast::<u8>(), filled) };
        let mut at = 0;
        while at < filled {
            // struct linux_dirent64: d_reclen at 16, d_name at 19.
            let length = usize::from(u16::from_ne_bytes([bytes[at + 16], bytes[at + 17]]));
            let field = &bytes[at + 19..at + length];
            at += length;
            let end = field.iter().position(|&byte| byte == 0).ok_or(Step::Root)?;
            let name = &field[..end];
            let holds_writable = |path: &[u8]| {
                path.strip_prefix(above)
                    .and_then(|rest| rest.strip_prefix(b"/"))
                    .and_then(|rest| rest.strip_prefix(name))
                    .is_some_and(|rest| rest.is_empty() || rest[0] == b'/')
            };
            if name == b"." || name == b".." || writable().any(holds_writable) {
                continue;
            }
            match seal(place, &field[..=end]) {
                // Whoever else uses the directory has removed it since.
                Ok(()) | Err(ENOENT) => {}
                Err(ENOSPC) => return Err(Step::Mounts),
                Err(_) => return Err(Step::Root),
            }
        }
    }
    unsafe { syscall1(SYS_CLOSE_HOST, directory) };
    Ok(())
}

/// Mount the entry `name` (NUL-terminated) of `directory` read-only, with
/// everything mounted below it. A link is not followed. The name is looked up
/// once, so another object that gets it meanwhile is not covered by this one.
/// `Err` holds the errno; ENOENT means that the entry is gone.
fn seal(directory: usize, name: &[u8]) -> Result<(), isize> {
    let found = unsafe {
        syscall4(
            SYS_OPENAT_HOST,
            directory,
            name.as_ptr() as usize,
            O_PATH | O_CLOEXEC | O_NOFOLLOW,
            0,
        )
    };
    let place = usize::try_from(found).map_err(|_| -found)?;
    let close = |descriptor: usize| unsafe { syscall1(SYS_CLOSE_HOST, descriptor) };
    let result = detached(place).and_then(|copy| {
        let result = read_only(copy, c"".as_ptr().cast(), AT_EMPTY_PATH | AT_RECURSIVE)
            .map_err(|()| EIO)
            .and_then(|()| attach(copy, place));
        close(copy);
        result
    });
    close(place);
    result
}

/// Lower a limit to `soft` and `hard`; never raise one.
fn limit(resource: usize, soft: u64, hard: u64) -> Result<(), ()> {
    let mut current = [0u64; 2];
    unsafe {
        done(syscall4(
            SYS_PRLIMIT64_HOST,
            0,
            resource,
            0,
            current.as_mut_ptr() as usize,
        ))?;
        let hard = hard.min(current[1]);
        let wanted = [soft.min(hard), hard];
        done(syscall4(
            SYS_PRLIMIT64_HOST,
            0,
            resource,
            wanted.as_ptr() as usize,
            0,
        ))?;
    }
    Ok(())
}

/// Open a path as a location only. `Err` holds the errno.
fn open_without_links(path: &[u8; 129]) -> Result<usize, isize> {
    const RESOLVE_NO_SYMLINKS: u64 = 4;
    let how = [(O_PATH | O_CLOEXEC) as u64, 0, RESOLVE_NO_SYMLINKS];
    let opened = unsafe {
        syscall4(
            SYS_OPENAT2_HOST,
            AT_FDCWD,
            path.as_ptr() as usize,
            how.as_ptr() as usize,
            core::mem::size_of_val(&how),
        )
    };
    usize::try_from(opened).map_err(|_| -opened)
}

/// Grant `access` below `path`, which must exist and not be a link.
fn grant(ruleset: usize, path: &[u8], access: u64) -> Result<(), ()> {
    #[repr(C, packed)]
    struct PathRule {
        access: u64,
        parent: i32,
    }
    let parent = open_without_links(&c_path(path)?).map_err(|_| ())?;
    unsafe {
        let mut status = [0u64; 18];
        done(syscall2(
            SYS_FSTAT_HOST,
            parent,
            status.as_mut_ptr() as usize,
        ))?;
        // Landlock takes no directory rights for a file. A create grant is
        // nothing else, so it fails.
        let access = if status[3] as u32 & 0o170000 == 0o040000 {
            access
        } else {
            access & FS_ON_FILE
        };
        let rule = PathRule {
            access,
            parent: parent as i32,
        };
        done(syscall4(
            SYS_LANDLOCK_ADD_RULE,
            ruleset,
            1,
            &rule as *const _ as usize,
            0,
        ))?;
        syscall1(SYS_CLOSE_HOST, parent);
    }
    Ok(())
}

fn writes_allowed(contract: &EffectiveContract) -> bool {
    contract
        .operation_rule("filesystem.path.write")
        .is_some_and(|rule| !matches!(rule.action, Action::Deny(_)))
}

fn restrict_files_and_ports(
    config: &InstanceConfig,
    contract: &EffectiveContract,
    network: bool,
    channel: usize,
) {
    let check =
        |result: Result<usize, ()>, step: Step| result.unwrap_or_else(|()| give_up(channel, step));
    // struct landlock_ruleset_attr: files, ports, scopes (abstract Unix
    // sockets and signals stay inside).
    let attributes = [FS_ALL, NET_BIND_TCP | NET_CONNECT_TCP, 1 | 2];
    let ruleset = check(
        done(unsafe {
            syscall3(
                SYS_LANDLOCK_CREATE_RULESET,
                attributes.as_ptr() as usize,
                core::mem::size_of_val(&attributes),
                0,
            )
        }),
        Step::Landlock,
    );
    let allow = |path: &[u8], access: u64| {
        check(grant(ruleset, path, access).map(|()| 0), Step::Path);
    };
    for path in config.filesystem_read.as_slice() {
        allow(path.as_bytes(), FS_READ);
    }
    if writes_allowed(contract) {
        for path in config.filesystem_write.as_slice() {
            allow(path.as_bytes(), FS_WRITE);
        }
        for path in config.filesystem_create.as_slice() {
            allow(path.as_bytes(), FS_CREATE);
        }
    }
    allow(b"/proc", FS_READ_FILE | FS_READ_DIR);
    for (node, access) in [
        (&b"/dev/null\0"[..], FS_READ_FILE | FS_WRITE),
        (b"/dev/zero\0", FS_READ_FILE | FS_WRITE),
        (b"/dev/random\0", FS_READ_FILE),
        (b"/dev/urandom\0", FS_READ_FILE),
    ] {
        if offered(config, node) {
            allow(&node[..node.len() - 1], access);
        }
    }
    if network {
        for rule in config.egress_allow.as_slice() {
            let Some(port) = tcp_port(rule.as_bytes())
                .filter(|port| config.network_allows(false, NetworkProtocol::Tcp, *port))
            else {
                give_up(channel, Step::Landlock);
            };
            let rule = [NET_CONNECT_TCP, u64::from(port)];
            check(
                done(unsafe {
                    syscall4(SYS_LANDLOCK_ADD_RULE, ruleset, 2, rule.as_ptr() as usize, 0)
                }),
                Step::Landlock,
            );
        }
    }
    check(
        done(unsafe { syscall2(SYS_LANDLOCK_RESTRICT_SELF, ruleset, 0) }),
        Step::Landlock,
    );
    unsafe { syscall1(SYS_CLOSE_HOST, ruleset) };
}

/// PID 1 of the instance: set everything up but the call filter, start the
/// workload, and report how it ended. A PID 1 cannot end by a signal of its
/// own, so the workload is not it.
fn init_main(
    config: &InstanceConfig,
    contract: &EffectiveContract,
    root_path: *const u8,
    network: bool,
    inherited: usize,
) -> ! {
    // Keep the standard streams and the channel, nothing else: every other
    // descriptor could name something outside the root.
    const CHANNEL: usize = 3;
    if inherited != CHANNEL
        && unsafe { syscall3(crate::SYS_DUP3_HOST, inherited, CHANNEL, O_CLOEXEC) } < 0
    {
        give_up(inherited, Step::Guard);
    }
    let channel = CHANNEL;
    let check =
        |result: Result<usize, ()>, step: Step| result.unwrap_or_else(|()| give_up(channel, step));
    check(
        done(unsafe { syscall3(SYS_CLOSE_RANGE_HOST, CHANNEL + 1, u32::MAX as usize, 0) }),
        Step::Guard,
    );
    let mask = unsafe { syscall1(SYS_UMASK_HOST, 0) };
    enter_root(config, writes_allowed(contract), root_path, channel);
    unsafe { syscall1(SYS_UMASK_HOST, mask as usize) };
    let identity = || -> Result<(), ()> {
        unsafe {
            let hostname = config.hostname.as_bytes();
            done(syscall2(
                SYS_SETHOSTNAME_HOST,
                hostname.as_ptr() as usize,
                hostname.len(),
            ))?;
            done(syscall0(SYS_SETSID_HOST))?;
            // Stack and open files as the native backend reports them.
            limit(3, 8 * 1024 * 1024, u64::MAX)?;
            limit(7, 4096, 4096)?;
            done(syscall2(SYS_SETGROUPS, 0, 0))?;
            let (uid, gid) = (HOST_NOBODY_UID, HOST_NOBODY_GID);
            done(syscall3(SYS_SETRESGID_HOST, gid, gid, gid))?;
            done(syscall3(SYS_SETRESUID_HOST, uid, uid, uid))?;
            Ok(())
        }
    };
    // The caller may have started with 0 (sudo does), so set it outright,
    // while this process is still root.
    let core = [CORE_LIMIT; 2];
    check(
        done(unsafe { syscall4(SYS_PRLIMIT64_HOST, 0, 4, core.as_ptr() as usize, 0) }),
        Step::CoreLimit,
    );
    check(identity().map(|()| 0), Step::Identity);
    check(
        done(unsafe { syscall1(SYS_UNSHARE_HOST, CLONE_NEWUSER) }),
        Step::UserNamespace,
    );
    // The change of identity took this away, and with it the guard's access
    // to the map files when it is root only in a user namespace itself.
    unsafe { syscall5(SYS_PRCTL, PR_SET_DUMPABLE, 1, 0, 0, 0) };
    if !send(channel, REPORT_READY, 0) || receive(channel).is_none() {
        exit_process(125);
    }
    // Counted for this user namespace alone, so per run: processes and threads
    // together, and init with them; locked memory, as the native backend
    // reports it; waiting signals and timers. Set before the namespace is
    // made, each would also bound what all runs have together, as they share
    // one host user. Without CAP_SYS_RESOURCE they cannot be raised.
    let tasks = config.process_max_threads + 1;
    for (resource, most) in [(6, tasks), (8, 64 * 1024), (11, 256)] {
        check(limit(resource, most, most).map(|()| 0), Step::Limits);
    }
    if !crate::launch::drop_namespace_privileges() {
        give_up(channel, Step::Capabilities);
    }
    check(
        done(unsafe { syscall5(SYS_PRCTL, PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) }),
        Step::Capabilities,
    );
    restrict_files_and_ports(config, contract, network, channel);
    let workdir =
        c_path(config.workdir.as_bytes()).unwrap_or_else(|()| give_up(channel, Step::Path));
    check(
        done(unsafe { syscall1(SYS_CHDIR, workdir.as_ptr() as usize) }),
        Step::Path,
    );

    // The caller's blocked signals are its own state, not the workload's.
    let none = 0u64;
    check(
        done(unsafe {
            syscall4(
                SYS_RT_SIGPROCMASK_HOST,
                2, // SIG_SETMASK
                &none as *const _ as usize,
                0,
                8,
            )
        }),
        Step::Identity,
    );
    // Same identity as the workload, which must not reach into this process.
    unsafe { syscall5(SYS_PRCTL, PR_SET_DUMPABLE, 0, 0, 0, 0) };
    // The child shares the descriptor table until its execve, so the guard
    // finds the refusal listener in this process.
    const CLONE_FILES: usize = 0x400;
    let workload = check(
        done(unsafe { syscall5(SYS_CLONE_HOST, CLONE_FILES | SIGCHLD, 0, 0, 0, 0) }),
        Step::Clone,
    );
    if workload == 0 {
        start_workload(config, contract, network, channel);
    }
    let mut status = 0i32;
    loop {
        let ended = wait(usize::MAX, &mut status);
        if ended == workload as isize {
            break;
        }
        if ended < 0 && ended != -EINTR {
            exit_process(125);
        }
    }
    let _ = send(channel, REPORT_ENDED, status);
    exit_process(0)
}

/// Put the call filter on and become the workload.
fn start_workload(
    config: &InstanceConfig,
    contract: &EffectiveContract,
    network: bool,
    channel: usize,
) -> ! {
    let check =
        |result: Result<usize, ()>, step: Step| result.unwrap_or_else(|()| give_up(channel, step));
    check(done(unsafe { syscall0(SYS_SETSID_HOST) }), Step::Identity);
    let mut texts = [[0u8; 257]; 17];
    let mut arguments = [core::ptr::null::<u8>(); 9];
    let mut environment = [core::ptr::null::<u8>(); 12];
    let mut used = 0;
    let mut text = |bytes: &[u8]| {
        let slot = &mut texts[used];
        used += 1;
        if bytes.len() >= slot.len() {
            give_up(channel, Step::Path);
        }
        slot[..bytes.len()].copy_from_slice(bytes);
        slot.as_ptr()
    };
    arguments[0] = text(config.init.as_bytes());
    for (place, argument) in arguments[1..8].iter_mut().zip(config.args.as_slice()) {
        *place = text(argument.as_bytes());
    }
    environment[0] = c"PATH=/usr/bin:/bin".as_ptr().cast::<u8>();
    environment[1] = c"HOME=/".as_ptr().cast::<u8>();
    environment[2] = c"LC_ALL=C".as_ptr().cast::<u8>();
    for (place, variable) in environment[3..11]
        .iter_mut()
        .zip(config.environment.as_slice())
    {
        *place = text(variable.as_bytes());
    }

    static mut PROGRAM: Program = Program::new();
    // SAFETY: this process has one thread, and nothing else names PROGRAM.
    let program = unsafe { &mut *core::ptr::addr_of_mut!(PROGRAM) };
    build_filter(program, contract, network, false);
    if program.overflow {
        give_up(channel, Step::Filter);
    }
    let filter = SockFprog {
        len: program.length as u16,
        filter: program.filter.as_ptr(),
    };
    let listener = check(
        done(unsafe {
            syscall3(
                SYS_SECCOMP,
                SECCOMP_SET_MODE_FILTER,
                SECCOMP_FILTER_FLAG_NEW_LISTENER | SECCOMP_FILTER_FLAG_WAIT_KILLABLE_RECV,
                &filter as *const _ as usize,
            )
        }),
        Step::Filter,
    );
    // Only read, write, close, execve and exit from here on: nobody answers a
    // refused call until the guard has the listener. The kernel made it
    // close-on-exec, like the channel.
    if !send(channel, REPORT_READY, listener as i32) || receive(channel).is_none() {
        exit_process(125);
    }
    unsafe {
        syscall1(SYS_CLOSE_HOST, listener);
        syscall3(
            SYS_EXECVE,
            arguments[0] as usize,
            arguments.as_ptr() as usize,
            environment.as_ptr() as usize,
        );
    }
    exit_process(127)
}
