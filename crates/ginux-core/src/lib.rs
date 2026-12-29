#![no_std]

pub mod native_timer;

pub const SYS_WRITE: u64 = 1;
pub const SYS_STAT: u64 = 4;
pub const SYS_LSTAT: u64 = 6;
pub const SYS_READV: u64 = 19;
pub const SYS_PIPE: u64 = 22;
pub const SYS_GETPID: u64 = 39;
pub const SYS_FORK: u64 = 57;
pub const SYS_EXIT: u64 = 60;
pub const SYS_WAIT4: u64 = 61;
pub const SYS_UNAME: u64 = 63;
pub const SYS_GETUID: u64 = 102;
pub const SYS_GETGID: u64 = 104;
pub const SYS_GETEUID: u64 = 107;
pub const SYS_GETEGID: u64 = 108;
pub const SYS_SETUID: u64 = 105;
pub const SYS_SETGID: u64 = 106;
pub const SYS_SETREUID: u64 = 113;
pub const SYS_SETREGID: u64 = 114;
pub const SYS_SETGROUPS: u64 = 116;
pub const SYS_SETRESUID: u64 = 117;
pub const SYS_SETRESGID: u64 = 119;
pub const SYS_GETPPID: u64 = 110;
pub const SYS_GETPGRP: u64 = 111;
pub const SYS_RT_SIGSUSPEND: u64 = 130;
pub const SYS_TKILL: u64 = 200;
pub const SYS_FUTEX: u64 = 202;
pub const SYS_SET_TID_ADDRESS: u64 = 218;
pub const SYS_TIMER_CREATE: u64 = 222;
pub const SYS_TIMER_SETTIME: u64 = 223;
pub const SYS_TIMER_GETTIME: u64 = 224;
pub const SYS_TIMER_DELETE: u64 = 226;
pub const SYS_TGKILL: u64 = 234;
pub const SYS_GET_ROBUST_LIST: u64 = 274;
pub const SYS_GETPRIORITY: u64 = 140;
pub const SYS_SETPRIORITY: u64 = 141;
pub const SYS_REBOOT: u64 = 169;
pub const SYS_GETTID: u64 = 186;
pub const SYS_EXIT_GROUP: u64 = 231;
pub const SYS_NEWFSTATAT: u64 = 262;
pub const SYS_UNLINKAT: u64 = 263;
pub const SYS_RENAMEAT: u64 = 264;
pub const SYS_LINKAT: u64 = 265;
pub const SYS_SYMLINKAT: u64 = 266;
pub const SYS_READLINKAT: u64 = 267;
pub const SYS_FACCESSAT: u64 = 269;
pub const SYS_MEMFD_CREATE: u64 = 319;
pub const SYS_CLOSE_RANGE: u64 = 436;
pub const SYS_PIDFD_OPEN: u64 = 434;
pub const SYS_PIDFD_SEND_SIGNAL: u64 = 424;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Action {
    Emulate,
    Mediate,
    Deny(i32),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Decision {
    pub syscall: u64,
    pub action: Action,
}

pub const fn decide(syscall: u64) -> Decision {
    let action = match syscall {
        SYS_GETPID | SYS_EXIT => Action::Emulate,
        SYS_WRITE => Action::Mediate,
        SYS_UNAME => Action::Deny(1),
        _ => Action::Deny(38),
    };
    Decision { syscall, action }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BalancedSurface {
    ImageRead,
    InstanceWrite,
    Memory,
    Task,
    Console,
    Random,
    Network,
    VirtualIdentity,
    Lifecycle,
    Denied,
}

pub const fn is_shared_network_syscall(syscall: u64) -> bool {
    matches!(syscall, 41..=55 | 288 | 299 | 307)
}

/// Locate a completed, validated loopback netlink request without changing
/// the kernel's acknowledgement payload. Both success (`0`) and failure
/// (negative errno) retire the matching sequence.
pub fn loopback_netlink_ack_index(payload: &[u8], sequences: &[u32]) -> Result<Option<usize>, i64> {
    let mut offset = 0usize;
    while offset + 16 <= payload.len() {
        let message_length =
            u32::from_ne_bytes(payload[offset..offset + 4].try_into().unwrap()) as usize;
        if message_length < 16 || offset + message_length > payload.len() {
            return Err(-22);
        }
        let kind = u16::from_ne_bytes(payload[offset + 4..offset + 6].try_into().unwrap());
        if kind == 2 && message_length >= 20 {
            let acknowledgement =
                i32::from_ne_bytes(payload[offset + 16..offset + 20].try_into().unwrap());
            let sequence = u32::from_ne_bytes(payload[offset + 8..offset + 12].try_into().unwrap());
            if acknowledgement <= 0 {
                if let Some(index) = sequences
                    .iter()
                    .position(|candidate| *candidate == sequence)
                {
                    return Ok(Some(index));
                }
            }
        }
        offset = offset.checked_add((message_length + 3) & !3).ok_or(-22)?;
    }
    Ok(None)
}

pub const fn decide_systemd(syscall: u64, shared_network: bool) -> Decision {
    if shared_network && is_shared_network_syscall(syscall) {
        return Decision {
            syscall,
            action: Action::Mediate,
        };
    }
    let action = match syscall {
        162 | 306 => Action::Deny(1),
        63 | 92 | 93 | 94 | 109 | 112 | 121 | 124 | 153 | 165 | 166 | 260 | SYS_GETPRIORITY
        | SYS_SETPRIORITY | SYS_GETTID | SYS_SETUID | SYS_SETGID | SYS_SETREUID | SYS_SETREGID
        | SYS_SETGROUPS | SYS_SETRESUID | SYS_SETRESGID | SYS_REBOOT => Action::Emulate,
        6
        | 7
        | 15
        | 16
        | 18
        | 19
        | 24
        | 25
        | 32
        | 33
        | 35
        | 45
        | 53
        | 56
        | 57
        | 58
        | 59
        | 61
        | 62
        | 73
        | 74
        | 75
        | 76
        | 77
        | 79
        | 80
        | 81
        | 82
        | 83
        | 84
        | 86
        | 87
        | 88
        | 90
        | 91
        | 95
        | 125
        | 126
        | 137
        | 138
        | 157
        | SYS_SETXATTR..=SYS_FREMOVEXATTR
        | 128
        | 131
        | 133
        | 135
        | 204
        | 213
        | 228
        | 230
        | 232
        | 233
        | 247
        | 253
        | 254
        | 255
        | 258
        | 259
        | SYS_UNLINKAT
        | SYS_RENAMEAT
        | SYS_LINKAT
        | SYS_SYMLINKAT
        | SYS_READLINKAT
        | SYS_FACCESSAT
        | 270
        | 271
        | 280
        | 281
        | 283
        | 285
        | 286
        | 287
        | 289
        | 290
        | 291
        | 292
        | 293
        | 294
        | SYS_PIPE
        | 317
        | SYS_MEMFD_CREATE
        | SYS_TKILL
        | SYS_TGKILL
        | SYS_RT_SIGSUSPEND
        | SYS_TIMER_CREATE
        | SYS_TIMER_SETTIME
        | SYS_TIMER_GETTIME
        | SYS_TIMER_DELETE
        | SYS_GET_ROBUST_LIST
        | SYS_PIDFD_SEND_SIGNAL
        | SYS_PIDFD_OPEN
        | 435
        | SYS_CLOSE_RANGE
        | 441
        | 268
        | 452 => Action::Mediate,
        _ => decide_balanced(syscall).action,
    };
    Decision { syscall, action }
}

pub const fn systemd_surface(syscall: u64, shared_network: bool) -> BalancedSurface {
    if shared_network && is_shared_network_syscall(syscall) {
        BalancedSurface::Network
    } else if syscall == SYS_REBOOT {
        BalancedSurface::Lifecycle
    } else if matches!(syscall, SYS_GETPRIORITY | SYS_SETPRIORITY) {
        BalancedSurface::VirtualIdentity
    } else if matches!(
        syscall,
        18 | 73
            | 74
            | 75
            | 76
            | 77
            | 82
            | 83
            | 84
            | 86
            | 87
            | 88
            | 90
            | 91
            | 92
            | 93
            | 94
            | 133
            | 188..=190
            | 196..=199
            | 258
            | 259
            | 260
            | 268
            | 280
            | 285
            | 306
            | SYS_UNLINKAT
            | SYS_RENAMEAT
            | SYS_LINKAT
            | SYS_SYMLINKAT
    ) {
        BalancedSurface::InstanceWrite
    } else if syscall == 153 {
        BalancedSurface::Console
    } else if matches!(syscall, 25 | SYS_MEMFD_CREATE) {
        BalancedSurface::Memory
    } else if matches!(
        syscall,
        SYS_SETUID
            | SYS_SETGID
            | SYS_SETREUID
            | SYS_SETREGID
            | SYS_SETGROUPS
            | SYS_SETRESUID
            | SYS_SETRESGID
    ) {
        BalancedSurface::VirtualIdentity
    } else if matches!(
        syscall,
        6 | 137 | 138 | 191..=195 | SYS_READLINKAT | SYS_FACCESSAT | SYS_READV
    ) {
        BalancedSurface::ImageRead
    } else if matches!(
        syscall,
        7 | 15
            | 16
            | 24
            | 32
            | 33
            | 35
            | 45
            | 53
            | 56
            | 57
            | 58
            | 59
            | 61
            | 62
            | 79
            | 80
            | 81
            | 95
            | 109
            | 112
            | 121
            | 124
            | 125
            | 126
            | 128
            | 131
            | 135
            | 157
            | 204
            | 213
            | 228
            | 230
            | 232
            | 233
            | 247
            | 253
            | 254
            | 255
            | 270
            | 271
            | 281
            | 283
            | 286
            | 287
            | 289
            | 290
            | 291
            | 292
            | 293
            | 294
            | SYS_PIPE
            | SYS_TKILL
            | SYS_TGKILL
            | SYS_RT_SIGSUSPEND
            | SYS_TIMER_CREATE
            | SYS_TIMER_SETTIME
            | SYS_TIMER_GETTIME
            | SYS_TIMER_DELETE
            | SYS_GET_ROBUST_LIST
            | 317
            | SYS_PIDFD_SEND_SIGNAL
            | SYS_PIDFD_OPEN
            | 435
            | SYS_CLOSE_RANGE
            | 441
            | 452
    ) {
        if syscall == 452 {
            BalancedSurface::InstanceWrite
        } else {
            BalancedSurface::Task
        }
    } else {
        balanced_surface(syscall)
    }
}

pub const fn balanced_surface(syscall: u64) -> BalancedSurface {
    match syscall {
        0 | 2 | 3 | 4 | 5 | 8 | 17 | 21 | 72 | 89 | 217 | 257 | 262 | 332 | 439 => {
            BalancedSurface::ImageRead
        }
        9 | 10 | 11 | 12 | 28 => BalancedSurface::Memory,
        13 | 14 | 15 | 24 | SYS_FORK | SYS_WAIT4 | 98 | 99 | 100 | 158 | 202 | 218 | 273 | 302
        | 334 => BalancedSurface::Task,
        1 | 20 => BalancedSurface::Console,
        318 => BalancedSurface::Random,
        SYS_GETPID | SYS_GETUID | SYS_GETGID | SYS_GETEUID | SYS_GETEGID | SYS_GETPPID
        | SYS_GETPGRP => BalancedSurface::VirtualIdentity,
        SYS_EXIT | SYS_EXIT_GROUP => BalancedSurface::Lifecycle,
        _ => BalancedSurface::Denied,
    }
}

pub const fn decide_balanced(syscall: u64) -> Decision {
    surface_decision(syscall, balanced_surface(syscall))
}

/// Configured launch mediates every read-only form of an image read that
/// programs issue, not only the forms the balanced surface lists: `readv`
/// on an image descriptor (musl stdio reads into the caller's buffer and its
/// own buffer at once), and `readlinkat` and `faccessat` on an image path as
/// `readlink` and `access` are. They take the same image mediation: the
/// descriptor owner translates only a registered native image descriptor,
/// and an image path is resolved and rewritten to its canonical form, which
/// never names a hidden subtree, `/proc` or `/sys`. `preadv` reads an image
/// descriptor at an offset as `pread64` does, with `readv`'s vectors and
/// bound; `preadv2` reaches the kernel only as `readv` or `preadv`, once its
/// flags are known to be zero. The other configured file calls without a
/// native form here (`readahead`, `fadvise64`, the xattr calls, `sendfile`,
/// `copy_file_range`) are answered by the supervisor and stay outside this
/// surface, so the kernel never runs them. Native balanced policy keeps
/// `balanced_surface`.
pub const fn configured_surface(syscall: u64) -> BalancedSurface {
    match syscall {
        SYS_READV | SYS_READLINKAT | SYS_FACCESSAT | SYS_PREADV => BalancedSurface::ImageRead,
        _ => balanced_surface(syscall),
    }
}

pub const fn decide_configured(syscall: u64) -> Decision {
    surface_decision(syscall, configured_surface(syscall))
}

const fn surface_decision(syscall: u64, surface: BalancedSurface) -> Decision {
    let action = match surface {
        BalancedSurface::VirtualIdentity | BalancedSurface::Lifecycle => Action::Emulate,
        BalancedSurface::Denied => Action::Deny(38),
        _ => Action::Mediate,
    };
    Decision { syscall, action }
}

/// The virtual pid of the single task in the balanced contract. The task
/// has no threads (thread creation is denied), so it is also its tid.
pub const BALANCED_VIRTUAL_PID: i64 = 4242;

pub const fn balanced_identity_result(syscall: u64) -> Option<i64> {
    match syscall {
        SYS_GETPID => Some(BALANCED_VIRTUAL_PID),
        SYS_GETPPID => Some(1),
        SYS_GETPGRP => Some(BALANCED_VIRTUAL_PID),
        SYS_GETUID | SYS_GETGID | SYS_GETEUID | SYS_GETEGID => Some(0),
        _ => None,
    }
}

/// Result reported for a mediated call whose host result is the caller's
/// host tid. `set_tid_address` executes on the host for its clear-on-exit
/// registration, but its return value is the caller's tid, so the task
/// sees its virtual tid instead. `None` keeps the host result.
pub const fn balanced_mediated_result(syscall: u64) -> Option<i64> {
    match syscall {
        SYS_SET_TID_ADDRESS => Some(BALANCED_VIRTUAL_PID),
        _ => None,
    }
}

/// Whether a futex operation word selects a priority-inheritance operation.
/// PI futexes keep the owner's tid in the futex word: `FUTEX_LOCK_PI`,
/// `FUTEX_LOCK_PI2` and `FUTEX_TRYLOCK_PI` store the caller's host tid in
/// workload memory, and `FUTEX_UNLOCK_PI` and the requeue-PI operations
/// compare the word against it. The command is classified by its low 7 bits
/// alone, so any combination of flag bits above it is covered:
/// `FUTEX_PRIVATE_FLAG` and `FUTEX_CLOCK_REALTIME`, and the additional flag
/// bits newer kernels accept.
pub const fn futex_priority_inheritance(op: u64) -> bool {
    const FUTEX_COMMAND: u64 = 0x7f;
    matches!(op & FUTEX_COMMAND, 6..=8 | 11..=13)
}

/// Whether a futex operation word selects a wait that a signal or a tracer
/// stop can end with the kernel's internal `ERESTART_RESTARTBLOCK`:
/// `FUTEX_WAIT` and `FUTEX_WAIT_BITSET`, whose timed waits restart through
/// `restart_syscall`. Classified by the low 7 bits as
/// [`futex_priority_inheritance`] is, so every flag combination is covered.
pub const fn futex_restart_block(op: u64) -> bool {
    const FUTEX_COMMAND: u64 = 0x7f;
    matches!(op & FUTEX_COMMAND, 0 | 9)
}

/// Whether a call can change the caller's seccomp filters: any `seccomp`
/// operation, or `prctl(PR_SET_SECCOMP)`. The kernel reads the `prctl`
/// option as a 32-bit value. Configured launch denies both: its supervisor
/// relies on no filter of the workload's outranking its own.
pub const fn seccomp_change_request(syscall: u64, arg0: u64) -> bool {
    const SYS_PRCTL: u64 = 157;
    const SYS_SECCOMP: u64 = 317;
    const PR_SET_SECCOMP: u64 = 22;
    syscall == SYS_SECCOMP || syscall == SYS_PRCTL && arg0 as u32 as u64 == PR_SET_SECCOMP
}

/// One host descriptor change that brings a host table closer to giving its
/// next allocation exactly the number `slot`, as Linux gives the lowest free
/// number.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum NumberStep {
    /// Close the placeholder that holds `slot`.
    Release(usize),
    /// Fill this free number below `slot` with a placeholder.
    Occupy(usize),
}

/// The next step that makes a host table whose numbers are held by real
/// descriptors (`native`) and by inert placeholders (`placeholder`) allocate
/// `slot` next: release a placeholder at `slot`, then fill the lowest free
/// number below it. `None` once the next allocation yields `slot`, or when a
/// real descriptor holds `slot`: nothing may close that one, and no step
/// helps. A number past either slice holds nothing.
pub fn descriptor_number_step(
    slot: usize,
    native: &[bool],
    placeholder: &[bool],
) -> Option<NumberStep> {
    let held = |table: &[bool], n: usize| table.get(n).copied().unwrap_or(false);
    if held(native, slot) {
        return None;
    }
    if held(placeholder, slot) {
        return Some(NumberStep::Release(slot));
    }
    (0..slot)
        .find(|&n| !held(native, n) && !held(placeholder, n))
        .map(NumberStep::Occupy)
}

/// Whether an `fcntl` or `ioctl` request would set up signal-driven I/O, so
/// that the host kernel signals a process when a descriptor becomes ready.
/// The workload could name any host process its credentials may signal
/// (`F_SETOWN`, `F_SETOWN_EX`, `FIOSETOWN`, `SIOCSPGRP`); `getpid()` gives its
/// virtual pid, so even naming itself would name an unrelated host process.
/// Enabling the I/O alone (`F_SETFL` with `O_ASYNC`, `FIOASYNC`) signals a
/// descriptor's existing owner, such as the foreground process group of a
/// terminal it inherited, which includes the supervisor; and `F_SETSIG`
/// chooses the signal an existing owner receives. The kernel reads requests
/// as 32-bit values. Other commands are not refused here; they do not let the
/// workload choose a signal target.
pub const fn signal_driven_io(syscall: u64, request: u64, argument: u64) -> bool {
    const SYS_IOCTL: u64 = 16;
    const SYS_FCNTL: u64 = 72;
    const F_SETFL: u32 = 4;
    const F_SETOWN: u32 = 8;
    const F_SETSIG: u32 = 10;
    const F_SETOWN_EX: u32 = 15;
    const O_ASYNC: u64 = 0o20000;
    const FIOASYNC: u32 = 0x5452;
    const FIOSETOWN: u32 = 0x8901;
    const SIOCSPGRP: u32 = 0x8902;
    match syscall {
        SYS_FCNTL => match request as u32 {
            F_SETOWN | F_SETOWN_EX | F_SETSIG => true,
            F_SETFL => argument & O_ASYNC != 0,
            _ => false,
        },
        SYS_IOCTL => matches!(request as u32, FIOASYNC | FIOSETOWN | SIOCSPGRP),
        _ => false,
    }
}

pub const fn balanced_arguments_allowed(syscall: u64, arg0: u64, arg1: u64, arg2: u64) -> bool {
    const O_ACCMODE: u64 = 3;
    const O_CREAT: u64 = 0o100;
    const O_EXCL: u64 = 0o200;
    const O_TRUNC: u64 = 0o1000;
    const O_APPEND: u64 = 0o2000;
    // O_TMPFILE is __O_TMPFILE | O_DIRECTORY. Only the __O_TMPFILE bit marks
    // a mutating open; masking the composite also rejected a plain
    // O_DIRECTORY, which glibc opendir() always passes.
    const O_TMPFILE_BIT: u64 = 0o20000000;
    const MUTATING_OPEN_FLAGS: u64 = O_CREAT | O_EXCL | O_TRUNC | O_APPEND | O_TMPFILE_BIT;
    const PROT_WRITE: u64 = 2;
    const PROT_EXEC: u64 = 4;
    match syscall {
        0 => arg2 <= 1024 * 1024,
        1 => matches!(arg0, 1 | 2) && arg2 <= 4096,
        20 => matches!(arg0, 1 | 2) && arg2 <= 16,
        2 => arg1 & (O_ACCMODE | MUTATING_OPEN_FLAGS) == 0,
        9 | 10 => arg2 & (PROT_WRITE | PROT_EXEC) != (PROT_WRITE | PROT_EXEC),
        17 => arg2 <= 1024 * 1024,
        // ioctl is outside the balanced surface. Native mode also checks
        // signal_driven_io before its broader ioctl admission.
        16 | 72 => !signal_driven_io(syscall, arg1, arg2),
        257 => arg2 & (O_ACCMODE | MUTATING_OPEN_FLAGS) == 0,
        302 => arg0 == 0 && arg1 <= 15,
        318 => arg1 <= 256,
        SYS_WAIT4 => arg0 == u64::MAX || arg0 > 0,
        SYS_FUTEX => !futex_priority_inheritance(arg1),
        _ => true,
    }
}

/// The finite request bound of one image read, in bytes: large enough to cover
/// the largest toolchain executable a configured build may read in one pread.
/// Configured launch and the native systemd-contract lane share this bound,
/// and the native lane applies it to one `pwrite64` as well, so a writer can
/// emit a whole object file section in one call.
pub const CONFIGURED_READ_BOUND: u64 = 256 * 1024 * 1024;

/// Configured image reads have a separate finite request bound. Native callers
/// retain the balanced policy and its existing transfer errors.
pub const fn configured_arguments_allowed(syscall: u64, arg0: u64, arg1: u64, arg2: u64) -> bool {
    match syscall {
        0 | 17 => arg2 <= CONFIGURED_READ_BOUND,
        _ => balanced_arguments_allowed(syscall, arg0, arg1, arg2),
    }
}

/// Whether a configured `readv` requesting `total` bytes, the sum of its
/// vector lengths, is within the bound of one image read. `None` is an
/// array the kernel itself rejects (EFAULT, or EINVAL above `UIO_MAXIOV`
/// entries or `SSIZE_MAX` bytes), so the call carries its own error.
pub const fn configured_vectors_allowed(total: Option<u64>) -> bool {
    match total {
        Some(total) => total <= CONFIGURED_READ_BOUND,
        None => true,
    }
}

/// The `newfstatat` call a legacy `stat` or `lstat` entry is defined as, as
/// `[dirfd, path, buffer, flags]`: `stat(path, buffer)` is
/// `newfstatat(AT_FDCWD, path, buffer, 0)` and `lstat(path, buffer)` is
/// `newfstatat(AT_FDCWD, path, buffer, AT_SYMLINK_NOFOLLOW)`. Both use the
/// same `struct stat` layout on x86-64. `None` for every other syscall.
pub const fn legacy_stat_arguments(syscall: u64, path: u64, buffer: u64) -> Option<[u64; 4]> {
    const AT_FDCWD: u64 = -100i64 as u64;
    const AT_SYMLINK_NOFOLLOW: u64 = 0x100;
    match syscall {
        SYS_STAT => Some([AT_FDCWD, path, buffer, 0]),
        SYS_LSTAT => Some([AT_FDCWD, path, buffer, AT_SYMLINK_NOFOLLOW]),
        _ => None,
    }
}

/// The kind of an open file, as the advice and transfer calls distinguish
/// it. `Other` is an anonymous object such as an event counter or epoll
/// instance.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FileKind {
    Regular,
    Directory,
    Fifo,
    Socket,
    Character,
    Block,
    Other,
}

impl FileKind {
    /// The kind of a Linux `st_mode`.
    pub const fn from_mode(mode: u32) -> Self {
        match mode & 0o170000 {
            0o100000 => FileKind::Regular,
            0o040000 => FileKind::Directory,
            0o010000 => FileKind::Fifo,
            0o140000 => FileKind::Socket,
            0o020000 => FileKind::Character,
            0o060000 => FileKind::Block,
            _ => FileKind::Other,
        }
    }

    /// Whether Linux gives an open of this kind positional I/O
    /// (`FMODE_PREAD`): pipes, FIFOs, sockets and anonymous objects refuse
    /// an explicit offset with ESPIPE.
    pub const fn positional(self) -> bool {
        !matches!(self, FileKind::Fifo | FileKind::Socket | FileKind::Other)
    }
}

/// What the advice and transfer calls need to know about one open file
/// description: its access mode, append mode, kind, size and identity.
/// `identity` tells two descriptions of the same file apart from two files;
/// its first word names the owner (an owned backend or the host device), so
/// identities of different owners never compare equal.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct FileView {
    pub readable: bool,
    pub writable: bool,
    pub append: bool,
    pub kind: FileKind,
    pub size: u64,
    pub identity: (u64, u64),
}

pub const SYS_SENDFILE: u64 = 40;
pub const SYS_SETXATTR: u64 = 188;
pub const SYS_FREMOVEXATTR: u64 = 199;
pub const SYS_READAHEAD: u64 = 187;
pub const SYS_FADVISE64: u64 = 221;
pub const SYS_PREADV: u64 = 295;
pub const SYS_COPY_FILE_RANGE: u64 = 326;
pub const SYS_PREADV2: u64 = 327;

/// The plain call a configured `preadv` or `preadv2` entry is, decided from
/// its offset before the descriptor is looked up, as Linux does: `preadv`
/// is `preadv` (295) at a nonnegative offset; `preadv2` at offset -1 is
/// `readv` (19) at the current position and at a nonnegative offset is
/// `preadv`. Any other negative offset is EINVAL. On x86-64 the offset is
/// the whole low word; the high word is ignored.
pub const fn vectored_read_form(syscall: u64, offset: u64) -> Result<u64, i64> {
    match syscall {
        SYS_PREADV2 if offset as i64 == -1 => Ok(SYS_READV),
        SYS_PREADV | SYS_PREADV2 if (offset as i64) >= 0 => Ok(SYS_PREADV),
        SYS_PREADV | SYS_PREADV2 => Err(-22),
        _ => Err(-38),
    }
}

/// `preadv2` flags configured launch serves: none. Linux answers an
/// unsupported `RWF_*` flag with EOPNOTSUPP, and every flag (`RWF_HIPRI`,
/// `RWF_NOWAIT`, ...) would change how the host performs the read, so each
/// gets that answer once the descriptor is known to be open. `rwf_t` is a C
/// `int`: only the low 32 bits count.
pub const fn vectored_read_flags(flags: u64) -> Result<(), i64> {
    if flags as u32 == 0 {
        Ok(())
    } else {
        Err(-95)
    }
}

/// `readahead(fd, offset, count)` on an open, non-`O_PATH` descriptor: 0
/// with no host effect for a readable regular file (or block device), EBADF
/// for a descriptor not open for reading, EINVAL for anything else, in
/// Linux's order. The offset and count are advisory and never checked.
pub const fn readahead_result(view: FileView) -> i64 {
    if !view.readable {
        -9
    } else if matches!(view.kind, FileKind::Regular | FileKind::Block) {
        0
    } else {
        -22
    }
}

/// `fadvise64(fd, offset, length, advice)` on an open, non-`O_PATH`
/// descriptor: ESPIPE for a pipe or FIFO, EINVAL for a negative length or an
/// advice other than `POSIX_FADV_NORMAL` .. `POSIX_FADV_NOREUSE` (0..=5),
/// otherwise 0 with no host effect. Like Linux, the access mode does not
/// matter, a socket or anonymous object accepts the advice, and the offset is
/// never checked. `advice` is a C `int`.
pub const fn fadvise_result(kind: FileKind, length: u64, advice: u64) -> i64 {
    if matches!(kind, FileKind::Fifo) {
        -29
    } else if (length as i64) < 0 || !matches!(advice as u32 as i32, 0..=5) {
        -22
    } else {
        0
    }
}

/// How a configured xattr call resolves its file, and what it answers once
/// that file resolves. The confined filesystem has no extended attributes:
/// a read finds none (ENODATA), a list is empty (0) and a change is not
/// supported (ENOTSUP). Host attributes, security labels included, are never
/// read, listed, changed or revealed.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct XattrCall {
    /// `None` for the descriptor forms; otherwise whether the path follows a
    /// final symlink (`stat`) or not (`lstat`).
    pub follow: Option<bool>,
    /// Whether the call takes an attribute name (all but the list forms).
    pub named: bool,
    /// Whether the call carries a value and flags to validate (set forms).
    pub value: bool,
    /// Whether the call would change the file, which decides its policy
    /// operation (`filesystem.path.write` rather than `.read`).
    pub write: bool,
    /// The result once the name, value and file are all valid.
    pub result: i64,
}

/// The xattr call of `syscall`, `None` for every other number.
pub const fn xattr_call(syscall: u64) -> Option<XattrCall> {
    let (named, value, write, result) = match syscall {
        188..=190 => (true, true, true, -95),
        191..=193 => (true, false, false, -61),
        194..=196 => (false, false, false, 0),
        197..=199 => (true, false, true, -95),
        _ => return None,
    };
    let follow = match (syscall - 188) % 3 {
        0 => Some(true),
        1 => Some(false),
        _ => None,
    };
    Some(XattrCall {
        follow,
        named,
        value,
        write,
        result,
    })
}

/// Linux's answer to an attribute name of which `copied` is the readable
/// prefix, at most `XATTR_NAME_MAX + 1` (256) bytes: ERANGE for an empty
/// name or one with no terminator within 256 bytes, EFAULT when it becomes
/// unreadable before its terminator, otherwise `None`.
pub fn xattr_name_error(copied: &[u8]) -> Option<i64> {
    const LIMIT: usize = 256;
    match copied.iter().position(|byte| *byte == 0) {
        Some(0) => Some(-34),
        Some(_) => None,
        None if copied.len() >= LIMIT => Some(-34),
        None => Some(-14),
    }
}

/// The set forms' flag check, which Linux makes before reading the name:
/// only `XATTR_CREATE` and `XATTR_REPLACE` exist. `flags` is a C `int`.
pub const fn xattr_flags_error(flags: u64) -> Option<i64> {
    if flags as u32 & !3 != 0 {
        Some(-22)
    } else {
        None
    }
}

/// The set forms' size check, made after the name and before the value is
/// read: a value above `XATTR_SIZE_MAX` (65536) is E2BIG.
pub const fn xattr_size_error(size: u64) -> Option<i64> {
    if size > 65536 {
        Some(-7)
    } else {
        None
    }
}

/// Linux's `MAX_RW_COUNT` on x86-64: one transfer's count is cut to this.
pub const MAX_RW_COUNT: u64 = 0x7fff_f000;

/// The most bytes one configured `sendfile` or `copy_file_range` moves.
/// A short count is a legal result; callers loop for the rest. Sinks with a
/// smaller per-call bound (the console and devices, 4096 bytes) cut it
/// further, as their `write` does.
pub const TRANSFER_BOUND: u64 = 1024 * 1024;

/// Linux's `rw_verify_area` for one transfer side: EINVAL for a negative
/// position, a count beyond `SSIZE_MAX` or a range past the largest offset.
/// The count is cut to `MAX_RW_COUNT`.
pub const fn transfer_range(position: u64, count: u64) -> Result<u64, i64> {
    if (count as i64) < 0 || (position as i64) < 0 {
        return Err(-22);
    }
    if (position as i64).checked_add(count as i64).is_none() {
        return Err(-22);
    }
    Ok(if count > MAX_RW_COUNT {
        MAX_RW_COUNT
    } else {
        count
    })
}

/// `sendfile`'s check of its input once the descriptor is open: EBADF for a
/// descriptor not open for reading, ESPIPE for an explicit offset on a file
/// without positional reads.
pub const fn sendfile_input(input: FileView, offset: bool) -> Result<(), i64> {
    if !input.readable {
        Err(-9)
    } else if offset && !input.kind.positional() {
        Err(-29)
    } else {
        Ok(())
    }
}

/// `sendfile`'s check of its output against its input, in Linux's order:
/// EBADF for an output not open for writing, EINVAL for an append-mode
/// output other than a pipe and for an input that is not a regular file (or
/// block device). `served` says whether configured launch writes into this
/// output (an owned file, an assigned device or the inherited console, of
/// whatever kind). An owned channel endpoint (pipe, FIFO, local socket,
/// event object) and a TCP socket are not served: EINVAL, without consuming
/// input. Linux splices into those; callers fall back to read and write, as
/// they do for configured `splice`.
pub const fn sendfile_output(input: FileView, output: FileView, served: bool) -> Result<(), i64> {
    if !output.writable {
        Err(-9)
    } else if (output.append && !matches!(output.kind, FileKind::Fifo))
        || !matches!(input.kind, FileKind::Regular | FileKind::Block)
        || !served
    {
        Err(-22)
    } else {
        Ok(())
    }
}

/// `copy_file_range`'s checks once both descriptors are open and both
/// offsets read, in Linux's order: EINVAL for flags, EISDIR for a directory,
/// EINVAL for any other non-regular file, EBADF for an input not open for
/// reading or an output not open for writing or open for appending.
pub const fn copy_range_files(input: FileView, output: FileView, flags: u64) -> Result<(), i64> {
    if flags as u32 != 0 {
        return Err(-22);
    }
    if matches!(input.kind, FileKind::Directory) || matches!(output.kind, FileKind::Directory) {
        return Err(-21);
    }
    if !matches!(input.kind, FileKind::Regular) || !matches!(output.kind, FileKind::Regular) {
        return Err(-22);
    }
    if !input.readable || !output.writable || output.append {
        return Err(-9);
    }
    Ok(())
}

/// The count `copy_file_range` copies from `input` at `from` to `output` at
/// `to`, in Linux's order: EOVERFLOW when either range wraps, the count cut
/// at the input's end of file, EINVAL for overlapping ranges of one file,
/// then each side's `transfer_range`. Configured launch serves the copy
/// whether or not the two files share a filesystem, as Linux 5.3 to 5.18 did;
/// later kernels answer EXDEV there, which callers also handle.
pub const fn copy_range_count(
    input: FileView,
    from: u64,
    output: FileView,
    to: u64,
    count: u64,
) -> Result<u64, i64> {
    if from.checked_add(count).is_none() || to.checked_add(count).is_none() {
        return Err(-75);
    }
    let count = if from >= input.size {
        0
    } else if count < input.size - from {
        count
    } else {
        input.size - from
    };
    if input.identity.0 == output.identity.0
        && input.identity.1 == output.identity.1
        && to + count > from
        && to < from + count
    {
        return Err(-22);
    }
    match transfer_range(from, count) {
        Ok(_) => transfer_range(to, count),
        Err(error) => Err(error),
    }
}

/// What a thread-directed signal (`tkill`, `tgkill`) does once its target
/// thread is known to be a running task of the same instance.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ThreadSignal {
    /// Signal 0: the target exists and nothing is sent.
    Exists,
    /// The kernel queues the signal on a thread of the caller's own process,
    /// with the caller's own identity, exactly as `raise` and `pthread_kill`
    /// expect.
    Deliver,
    /// SIGKILL to another process of the instance, as `kill` allows.
    Kill,
    /// Refused with this negative errno.
    Refuse(i64),
}

/// Decide a thread-directed signal. `own_process` says whether the target is
/// a thread of the caller's own process. `default_stop` says whether the
/// target would take the default action of SIGTSTP, SIGTTIN or SIGTTOU (no
/// handler, not ignored). Stopping a process is a group stop, which
/// supervised execution does not offer, so SIGSTOP and default-action stop
/// signals are refused like the other signals `kill` does not support.
/// Another process of the instance can only be probed or killed, as with
/// `kill`.
pub const fn thread_signal(signal: u64, own_process: bool, default_stop: bool) -> ThreadSignal {
    const SIGKILL: u64 = 9;
    const SIGSTOP: u64 = 19;
    if signal > 64 {
        return ThreadSignal::Refuse(-22);
    }
    if signal == 0 {
        return ThreadSignal::Exists;
    }
    if !own_process {
        return if signal == SIGKILL {
            ThreadSignal::Kill
        } else {
            ThreadSignal::Refuse(-95)
        };
    }
    if signal == SIGSTOP || (matches!(signal, 20..=22) && default_stop) {
        return ThreadSignal::Refuse(-95);
    }
    ThreadSignal::Deliver
}

/// Record semantics of a configured local socket pair.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LocalSocketKind {
    /// `SOCK_STREAM`: an ordered byte stream in each direction.
    Stream,
    /// `SOCK_SEQPACKET`: ordered records whose boundaries are preserved.
    SequencedPacket,
}

impl LocalSocketKind {
    /// The `SO_TYPE` value Linux reports for this kind.
    pub const fn socket_type(self) -> i32 {
        match self {
            LocalSocketKind::Stream => 1,
            LocalSocketKind::SequencedPacket => 5,
        }
    }
}

/// An admitted `socketpair` request: two connected, unnamed endpoints.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct LocalSocketPair {
    pub kind: LocalSocketKind,
    pub cloexec: bool,
    pub nonblock: bool,
}

/// Decide `socketpair(family, type, protocol)` for a supervisor-owned pair.
/// Only `AF_UNIX` with `SOCK_STREAM` or `SOCK_SEQPACKET` (optionally with
/// `SOCK_CLOEXEC` and `SOCK_NONBLOCK`) and protocol 0 or `PF_UNIX` qualify.
/// Such a pair has no name, binds and connects nothing and carries no
/// descriptors, so it grants no network or filesystem naming authority.
/// Every other family, type, flag or protocol, including `SOCK_DGRAM`, is
/// EOPNOTSUPP; arguments are compared at full register width, as configured
/// `pipe2` compares its flags.
pub const fn local_socket_pair(
    family: u64,
    kind: u64,
    protocol: u64,
) -> Result<LocalSocketPair, i64> {
    const AF_UNIX: u64 = 1;
    const SOCK_NONBLOCK: u64 = 0o4000;
    const SOCK_CLOEXEC: u64 = 0o2000000;
    if family != AF_UNIX || !matches!(protocol, 0 | 1) {
        return Err(-95);
    }
    let kind_only = match kind & !(SOCK_CLOEXEC | SOCK_NONBLOCK) {
        1 => LocalSocketKind::Stream,
        5 => LocalSocketKind::SequencedPacket,
        _ => return Err(-95),
    };
    Ok(LocalSocketPair {
        kind: kind_only,
        cloexec: kind & SOCK_CLOEXEC != 0,
        nonblock: kind & SOCK_NONBLOCK != 0,
    })
}

/// Directions a local socket `shutdown(how)` closes, as
/// `(receive, send)` from the caller's endpoint. Linux applies the mirrored
/// state to the connected peer: a closed send direction is the peer's
/// end-of-file, and a closed receive direction makes the peer's writes EPIPE.
pub const fn local_socket_shutdown(how: u64) -> Result<(bool, bool), i64> {
    match how {
        0 => Ok((true, false)),
        1 => Ok((false, true)),
        2 => Ok((true, true)),
        _ => Err(-22),
    }
}

/// The `getsockopt` value of a local socket pair endpoint. Only identity and
/// state queries are answered; credentials (`SO_PEERCRED`) and every other
/// option are ENOPROTOOPT, and levels other than `SOL_SOCKET` EOPNOTSUPP.
pub const fn local_socket_option(
    level: u64,
    name: u64,
    kind: LocalSocketKind,
    buffer: usize,
) -> Result<i32, i64> {
    if level != 1 {
        return Err(-95);
    }
    match name {
        // SO_TYPE
        3 => Ok(kind.socket_type()),
        // SO_ERROR, SO_ACCEPTCONN and SO_PROTOCOL
        4 | 30 | 38 => Ok(0),
        // SO_SNDBUF and SO_RCVBUF: the fixed per-direction bound
        7 | 8 => Ok(buffer as i32),
        // The socket family option: AF_UNIX
        39 => Ok(1),
        _ => Err(-92),
    }
}

/// Validate a local socket pair `setsockopt`. Buffer-size requests
/// (`SO_SNDBUF`, `SO_RCVBUF`) succeed without changing the fixed bound, as a
/// clamped Linux request would; every other option is ENOPROTOOPT and other
/// levels are EOPNOTSUPP. Linux rejects a value shorter than an int first.
pub const fn local_socket_set_option(level: u64, name: u64, length: u64) -> Result<(), i64> {
    if level != 1 {
        return Err(-95);
    }
    // The kernel reads the length as an unsigned int.
    if (length as u32) < 4 {
        return Err(-22);
    }
    match name {
        7 | 8 => Ok(()),
        _ => Err(-92),
    }
}

/// Linux poll readiness of a local socket endpoint. `inbound` bytes are
/// queued for this endpoint; `read_closed` means the peer can no longer send
/// (its endpoint closed or either side shut the direction down); `room` means
/// a write can make progress; `write_closed` means this endpoint can no longer
/// send. A closed receive direction is readable end-of-file with RDHUP, both
/// closed directions are HUP, and a closed send direction stays writable so
/// the next write reports EPIPE rather than hanging.
pub const fn local_socket_readiness(
    inbound: usize,
    read_closed: bool,
    room: bool,
    write_closed: bool,
) -> u16 {
    const POLLIN: u16 = 0x1 | 0x40;
    const POLLOUT: u16 = 0x4 | 0x100;
    const POLLHUP: u16 = 0x10;
    const POLLRDHUP: u16 = 0x2000;
    (if inbound != 0 || read_closed {
        POLLIN
    } else {
        0
    }) | (if room || write_closed { POLLOUT } else { 0 })
        | (if read_closed { POLLRDHUP } else { 0 })
        | (if read_closed && write_closed {
            POLLHUP
        } else {
            0
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn netlink_ack(sequence: u32, acknowledgement: i32) -> [u8; 20] {
        let mut message = [0u8; 20];
        message[0..4].copy_from_slice(&20u32.to_ne_bytes());
        message[4..6].copy_from_slice(&2u16.to_ne_bytes());
        message[8..12].copy_from_slice(&sequence.to_ne_bytes());
        message[16..20].copy_from_slice(&acknowledgement.to_ne_bytes());
        message
    }

    #[test]
    fn loopback_ack_retires_success_without_mutating_payload() {
        let message = netlink_ack(41, 0);
        let original = message;
        assert_eq!(loopback_netlink_ack_index(&message, &[40, 41]), Ok(Some(1)));
        assert_eq!(message, original);
    }

    #[test]
    fn loopback_ack_retires_failure_without_rewriting_errno() {
        let message = netlink_ack(41, -1);
        let original = message;
        assert_eq!(loopback_netlink_ack_index(&message, &[40, 41]), Ok(Some(1)));
        assert_eq!(i32::from_ne_bytes(message[16..20].try_into().unwrap()), -1);
        assert_eq!(message, original);
    }

    #[test]
    fn loopback_ack_ignores_untracked_or_non_ack_messages() {
        assert_eq!(
            loopback_netlink_ack_index(&netlink_ack(42, -1), &[41]),
            Ok(None)
        );
        assert_eq!(
            loopback_netlink_ack_index(&netlink_ack(41, 1), &[41]),
            Ok(None)
        );
    }

    #[test]
    fn local_socket_pair_admits_only_unnamed_unix_streams_and_packets() {
        let stream = local_socket_pair(1, 1 | 0o2000000, 0).unwrap();
        assert_eq!(stream.kind, LocalSocketKind::Stream);
        assert!(stream.cloexec && !stream.nonblock);
        let packet = local_socket_pair(1, 5 | 0o4000, 1).unwrap();
        assert_eq!(packet.kind, LocalSocketKind::SequencedPacket);
        assert!(!packet.cloexec && packet.nonblock);
        assert_eq!(local_socket_pair(1, 1, 0).unwrap().kind.socket_type(), 1);
        assert_eq!(packet.kind.socket_type(), 5);
        // Other families keep EOPNOTSUPP, including inet and netlink.
        for family in [0, 2, 10, 16, 1 << 32 | 1] {
            assert_eq!(local_socket_pair(family, 1, 0), Err(-95));
        }
        // Datagrams, raw and unknown types, unknown flags and protocols.
        for kind in [0, 2, 3, 4, 6, 10, 1 | 0o40, 1 | 1 << 32] {
            assert_eq!(local_socket_pair(1, kind, 0), Err(-95));
        }
        for protocol in [2, 6, 17, 1 << 32] {
            assert_eq!(local_socket_pair(1, 1, protocol), Err(-95));
        }
    }

    #[test]
    fn local_socket_shutdown_maps_linux_modes() {
        assert_eq!(local_socket_shutdown(0), Ok((true, false)));
        assert_eq!(local_socket_shutdown(1), Ok((false, true)));
        assert_eq!(local_socket_shutdown(2), Ok((true, true)));
        for how in [3, u64::MAX, 1 << 32] {
            assert_eq!(local_socket_shutdown(how), Err(-22));
        }
    }

    #[test]
    fn local_socket_options_answer_identity_only() {
        let stream = LocalSocketKind::Stream;
        assert_eq!(local_socket_option(1, 3, stream, 65536), Ok(1));
        assert_eq!(
            local_socket_option(1, 3, LocalSocketKind::SequencedPacket, 65536),
            Ok(5)
        );
        assert_eq!(local_socket_option(1, 39, stream, 65536), Ok(1));
        for name in [4, 30, 38] {
            assert_eq!(local_socket_option(1, name, stream, 65536), Ok(0));
        }
        assert_eq!(local_socket_option(1, 7, stream, 65536), Ok(65536));
        // SO_PEERCRED, SO_PEERSEC, SO_PASSCRED and unknown options.
        for name in [17, 31, 16, 999] {
            assert_eq!(local_socket_option(1, name, stream, 65536), Err(-92));
        }
        assert_eq!(local_socket_option(0, 3, stream, 65536), Err(-95));
        assert_eq!(local_socket_set_option(1, 7, 4), Ok(()));
        assert_eq!(local_socket_set_option(1, 8, 8), Ok(()));
        assert_eq!(local_socket_set_option(1, 8, 3), Err(-22));
        assert_eq!(local_socket_set_option(1, 8, 1 << 32 | 2), Err(-22));
        assert_eq!(local_socket_set_option(1, 16, 4), Err(-92));
        assert_eq!(local_socket_set_option(6, 1, 4), Err(-95));
    }

    #[test]
    fn local_socket_readiness_follows_linux_unix_poll() {
        assert_eq!(local_socket_readiness(0, false, true, false), 0x104);
        assert_eq!(local_socket_readiness(3, false, false, false), 0x41);
        // Peer shut its sending side: readable EOF with RDHUP, not HUP.
        assert_eq!(local_socket_readiness(0, true, true, false), 0x2145);
        // Peer gone: every direction closed, still writable for EPIPE.
        assert_eq!(local_socket_readiness(0, true, false, true), 0x2155);
        assert_eq!(local_socket_readiness(0, false, false, true), 0x104);
    }

    const fn view(kind: FileKind, readable: bool, writable: bool) -> FileView {
        FileView {
            readable,
            writable,
            append: false,
            kind,
            size: 100,
            identity: (1, 1),
        }
    }

    #[test]
    fn vectored_reads_are_their_plain_forms() {
        // preadv2 at -1 is readv at the current position; elsewhere both
        // are preadv; any other negative offset is EINVAL before the
        // descriptor is looked up.
        assert_eq!(vectored_read_form(SYS_PREADV2, u64::MAX), Ok(SYS_READV));
        for offset in [0, 1, 4096, i64::MAX as u64] {
            assert_eq!(vectored_read_form(SYS_PREADV, offset), Ok(SYS_PREADV));
            assert_eq!(vectored_read_form(SYS_PREADV2, offset), Ok(SYS_PREADV));
        }
        assert_eq!(vectored_read_form(SYS_PREADV, u64::MAX), Err(-22));
        for offset in [-2i64, -5, i64::MIN] {
            assert_eq!(vectored_read_form(SYS_PREADV, offset as u64), Err(-22));
            assert_eq!(vectored_read_form(SYS_PREADV2, offset as u64), Err(-22));
        }
        assert_eq!(vectored_read_form(SYS_READV, 0), Err(-38));
        // Only zero flags; every RWF_* flag, known or not, is EOPNOTSUPP.
        assert_eq!(vectored_read_flags(0), Ok(()));
        assert_eq!(vectored_read_flags(1 << 32), Ok(()));
        for flags in [1, 2, 4, 8, 16, 0x100, u32::MAX as u64] {
            assert_eq!(vectored_read_flags(flags), Err(-95));
        }
        // The plain forms reach the kernel only through the image surface.
        assert_eq!(configured_surface(SYS_PREADV), BalancedSurface::ImageRead);
        assert_eq!(decide_configured(SYS_PREADV2).action, Action::Deny(38));
    }

    #[test]
    fn readahead_answers_as_linux_without_reading() {
        assert_eq!(readahead_result(view(FileKind::Regular, true, false)), 0);
        assert_eq!(readahead_result(view(FileKind::Regular, true, true)), 0);
        assert_eq!(readahead_result(view(FileKind::Block, true, false)), 0);
        // Not open for reading comes before the kind.
        assert_eq!(readahead_result(view(FileKind::Regular, false, true)), -9);
        assert_eq!(readahead_result(view(FileKind::Fifo, false, true)), -9);
        for kind in [
            FileKind::Directory,
            FileKind::Fifo,
            FileKind::Socket,
            FileKind::Character,
            FileKind::Other,
        ] {
            assert_eq!(readahead_result(view(kind, true, true)), -22);
        }
    }

    #[test]
    fn fadvise_answers_as_linux_without_advising() {
        for kind in [
            FileKind::Regular,
            FileKind::Directory,
            FileKind::Socket,
            FileKind::Character,
            FileKind::Block,
            FileKind::Other,
        ] {
            for advice in 0..=5 {
                assert_eq!(fadvise_result(kind, 0, advice), 0);
                assert_eq!(fadvise_result(kind, u32::MAX as u64, advice), 0);
            }
            assert_eq!(fadvise_result(kind, 0, 6), -22);
            assert_eq!(fadvise_result(kind, 0, u64::MAX), -22);
            assert_eq!(fadvise_result(kind, u64::MAX, 0), -22);
            // advice is an int: high bits are ignored.
            assert_eq!(fadvise_result(kind, 0, (1 << 32) | 4), 0);
        }
        // A pipe or FIFO is ESPIPE, before the length and advice checks.
        assert_eq!(fadvise_result(FileKind::Fifo, 0, 0), -29);
        assert_eq!(fadvise_result(FileKind::Fifo, u64::MAX, 99), -29);
    }

    #[test]
    fn xattr_calls_find_no_attributes() {
        for syscall in 188..=199 {
            let call = xattr_call(syscall).unwrap();
            let index = (syscall - 188) as usize;
            // path (stat), path (lstat), descriptor (fstat) in every group.
            assert_eq!(call.follow, [Some(true), Some(false), None][index % 3]);
            let (named, value, write, result) = match index / 3 {
                0 => (true, true, true, -95),   // setxattr: ENOTSUP
                1 => (true, false, false, -61), // getxattr: ENODATA
                2 => (false, false, false, 0),  // listxattr: empty
                _ => (true, false, true, -95),  // removexattr: ENOTSUP
            };
            assert_eq!(
                (call.named, call.value, call.write, call.result),
                (named, value, write, result),
                "{syscall}"
            );
        }
        for syscall in [0, 187, 200, 221, u64::MAX] {
            assert_eq!(xattr_call(syscall), None);
        }
        // Linux's name import: empty or unterminated within 256 bytes is
        // ERANGE, a fault before the terminator EFAULT.
        assert_eq!(xattr_name_error(b"user.x\0"), None);
        assert_eq!(xattr_name_error(b"\0"), Some(-34));
        assert_eq!(xattr_name_error(b""), Some(-14));
        assert_eq!(xattr_name_error(b"user"), Some(-14));
        let mut long = [b'a'; 256];
        assert_eq!(xattr_name_error(&long), Some(-34));
        long[255] = 0;
        assert_eq!(xattr_name_error(&long), None);
        // Set flags and sizes.
        for flags in [0, 1, 2, 3, 1 << 32] {
            assert_eq!(xattr_flags_error(flags), None);
        }
        for flags in [4, 8, u32::MAX as u64] {
            assert_eq!(xattr_flags_error(flags), Some(-22));
        }
        assert_eq!(xattr_size_error(65536), None);
        assert_eq!(xattr_size_error(65537), Some(-7));
        assert_eq!(xattr_size_error(u64::MAX), Some(-7));
        // The supervisor answers every form; none reaches the kernel.
        for syscall in 188..=199 {
            assert_eq!(decide_configured(syscall).action, Action::Deny(38));
        }
    }

    #[test]
    fn transfers_check_as_linux_and_stay_bounded() {
        let file = view(FileKind::Regular, true, true);
        let read_only = view(FileKind::Regular, true, false);
        let write_only = view(FileKind::Regular, false, true);
        // rw_verify_area.
        assert_eq!(transfer_range(0, 10), Ok(10));
        assert_eq!(transfer_range(0, u64::MAX >> 1), Ok(MAX_RW_COUNT));
        assert_eq!(transfer_range(u64::MAX, 10), Err(-22));
        assert_eq!(transfer_range(0, u64::MAX), Err(-22));
        assert_eq!(transfer_range(i64::MAX as u64, 1), Err(-22));
        const { assert!(TRANSFER_BOUND <= MAX_RW_COUNT) };
        // sendfile input.
        assert_eq!(sendfile_input(read_only, true), Ok(()));
        assert_eq!(sendfile_input(write_only, false), Err(-9));
        assert_eq!(
            sendfile_input(view(FileKind::Fifo, true, false), true),
            Err(-29)
        );
        assert_eq!(
            sendfile_input(view(FileKind::Fifo, true, false), false),
            Ok(())
        );
        assert_eq!(
            sendfile_input(view(FileKind::Character, true, false), true),
            Ok(())
        );
        // sendfile output, then the input kind, then whether it is served.
        assert_eq!(sendfile_output(read_only, file, true), Ok(()));
        let device = view(FileKind::Character, false, true);
        assert_eq!(sendfile_output(read_only, device, true), Ok(()));
        // A console pipe or socket is served; a closed or read-only output
        // is EBADF before anything else.
        for kind in [FileKind::Fifo, FileKind::Socket] {
            assert_eq!(
                sendfile_output(read_only, view(kind, false, true), true),
                Ok(())
            );
            assert_eq!(
                sendfile_output(read_only, view(kind, true, false), false),
                Err(-9)
            );
        }
        assert_eq!(sendfile_output(read_only, read_only, true), Err(-9));
        let append = FileView {
            append: true,
            ..file
        };
        assert_eq!(sendfile_output(read_only, append, true), Err(-22));
        let append_pipe = FileView {
            append: true,
            ..view(FileKind::Fifo, false, true)
        };
        assert_eq!(sendfile_output(read_only, append_pipe, true), Ok(()));
        for kind in [
            FileKind::Directory,
            FileKind::Fifo,
            FileKind::Socket,
            FileKind::Character,
        ] {
            assert_eq!(
                sendfile_output(view(kind, true, false), file, true),
                Err(-22)
            );
        }
        assert_eq!(
            sendfile_output(view(FileKind::Block, true, false), file, true),
            Ok(())
        );
        // Owned channels and TCP sockets are not served.
        for kind in [FileKind::Fifo, FileKind::Socket, FileKind::Other] {
            assert_eq!(
                sendfile_output(read_only, view(kind, true, true), false),
                Err(-22)
            );
        }
        // copy_file_range files.
        assert_eq!(copy_range_files(read_only, file, 0), Ok(()));
        assert_eq!(copy_range_files(read_only, file, 1), Err(-22));
        assert_eq!(
            copy_range_files(view(FileKind::Directory, true, false), file, 0),
            Err(-21)
        );
        assert_eq!(
            copy_range_files(read_only, view(FileKind::Directory, true, false), 0),
            Err(-21)
        );
        assert_eq!(
            copy_range_files(view(FileKind::Fifo, true, false), file, 0),
            Err(-22)
        );
        assert_eq!(
            copy_range_files(read_only, view(FileKind::Character, true, true), 0),
            Err(-22)
        );
        assert_eq!(copy_range_files(write_only, file, 0), Err(-9));
        assert_eq!(copy_range_files(read_only, read_only, 0), Err(-9));
        assert_eq!(copy_range_files(read_only, append, 0), Err(-9));
        // copy_file_range count: cut at end of file, overlap in one file.
        let other = FileView {
            identity: (1, 2),
            ..file
        };
        assert_eq!(copy_range_count(file, 0, other, 0, 10), Ok(10));
        assert_eq!(copy_range_count(file, 95, other, 0, 10), Ok(5));
        assert_eq!(copy_range_count(file, 100, other, 0, 10), Ok(0));
        assert_eq!(copy_range_count(file, 500, other, 0, 10), Ok(0));
        assert_eq!(copy_range_count(file, 0, file, 10, 10), Ok(10));
        assert_eq!(copy_range_count(file, 0, file, 5, 10), Err(-22));
        assert_eq!(copy_range_count(file, 10, file, 5, 10), Err(-22));
        assert_eq!(copy_range_count(file, 95, file, 99, 10), Err(-22));
        assert_eq!(copy_range_count(file, 100, file, 100, 10), Ok(0));
        assert_eq!(copy_range_count(file, u64::MAX, other, 0, 10), Err(-75));
        assert_eq!(copy_range_count(file, 0, other, u64::MAX - 5, 10), Err(-75));
        assert_eq!(
            copy_range_count(file, 0, other, (-1i64) as u64, 0),
            Err(-22)
        );
        // Different owners never share an identity.
        let native = FileView {
            identity: (2, 1),
            ..file
        };
        assert_eq!(copy_range_count(file, 0, native, 5, 10), Ok(10));
        // None of them reaches the kernel.
        for syscall in [
            SYS_SENDFILE,
            SYS_COPY_FILE_RANGE,
            SYS_READAHEAD,
            SYS_FADVISE64,
        ] {
            assert_eq!(decide_configured(syscall).action, Action::Deny(38));
        }
        assert_eq!(FileKind::from_mode(0o100644), FileKind::Regular);
        assert_eq!(FileKind::from_mode(0o010600), FileKind::Fifo);
        assert_eq!(FileKind::from_mode(0o140777), FileKind::Socket);
        assert_eq!(FileKind::from_mode(0o020666), FileKind::Character);
        assert_eq!(FileKind::from_mode(0o120777), FileKind::Other);
    }

    #[test]
    fn legacy_stat_calls_are_their_newfstatat_form() {
        const AT_FDCWD: u64 = -100i64 as u64;
        assert_eq!(
            legacy_stat_arguments(SYS_STAT, 0x1000, 0x2000),
            Some([AT_FDCWD, 0x1000, 0x2000, 0])
        );
        assert_eq!(
            legacy_stat_arguments(SYS_LSTAT, 0x1000, 0x2000),
            Some([AT_FDCWD, 0x1000, 0x2000, 0x100])
        );
        // Faulting addresses are passed through for the shared path to report.
        assert_eq!(
            legacy_stat_arguments(SYS_LSTAT, 0, u64::MAX),
            Some([AT_FDCWD, 0, u64::MAX, 0x100])
        );
        // fstat (5), newfstatat itself, statx and the other legacy path
        // calls keep their own form.
        for syscall in [5, 21, 89, SYS_NEWFSTATAT, 332] {
            assert_eq!(legacy_stat_arguments(syscall, 0x1000, 0x2000), None);
        }
        // The rewritten call is mediated on the same image surface.
        assert_eq!(balanced_surface(SYS_NEWFSTATAT), BalancedSurface::ImageRead);
    }

    #[test]
    fn thread_signals_stay_inside_the_callers_process_except_probe_and_kill() {
        // raise(), abort() and pthread_kill() within one process.
        for signal in [1, 6, 9, 10, 11, 12, 15, 17, 18, 34, 64] {
            assert_eq!(thread_signal(signal, true, true), ThreadSignal::Deliver);
        }
        assert_eq!(thread_signal(0, true, false), ThreadSignal::Exists);
        assert_eq!(thread_signal(0, false, false), ThreadSignal::Exists);
        assert_eq!(thread_signal(65, true, false), ThreadSignal::Refuse(-22));
        assert_eq!(
            thread_signal(u64::MAX, false, false),
            ThreadSignal::Refuse(-22)
        );
        // Group stops are never started.
        assert_eq!(thread_signal(19, true, false), ThreadSignal::Refuse(-95));
        for signal in 20..=22 {
            assert_eq!(thread_signal(signal, true, true), ThreadSignal::Refuse(-95));
            assert_eq!(thread_signal(signal, true, false), ThreadSignal::Deliver);
        }
        // Another process of the instance: the kill subset only.
        assert_eq!(thread_signal(9, false, false), ThreadSignal::Kill);
        for signal in [1, 6, 10, 15, 19] {
            assert_eq!(
                thread_signal(signal, false, false),
                ThreadSignal::Refuse(-95)
            );
        }
    }

    #[test]
    fn configured_image_reads_allow_large_headers_with_a_finite_bound() {
        for syscall in [0, 17] {
            assert!(configured_arguments_allowed(syscall, 3, 0x1000, 1_862_989));
            assert!(configured_arguments_allowed(
                syscall,
                3,
                0x1000,
                256 * 1024 * 1024
            ));
            assert!(!configured_arguments_allowed(
                syscall,
                3,
                0x1000,
                256 * 1024 * 1024 + 1
            ));
            assert!(!configured_arguments_allowed(syscall, 3, 0x1000, u64::MAX));
            assert!(balanced_arguments_allowed(syscall, 3, 0x1000, 1024 * 1024));
            assert!(!balanced_arguments_allowed(
                syscall,
                3,
                0x1000,
                1024 * 1024 + 1
            ));
        }
    }

    #[test]
    fn configured_vectored_reads_share_the_image_read_bound() {
        // musl stdio's {1, N} and {0, N} shapes, and the bound itself.
        assert!(configured_vectors_allowed(Some(1 + 1024)));
        assert!(configured_vectors_allowed(Some(1024)));
        assert!(configured_vectors_allowed(Some(0)));
        assert!(configured_vectors_allowed(Some(CONFIGURED_READ_BOUND)));
        assert!(!configured_vectors_allowed(Some(CONFIGURED_READ_BOUND + 1)));
        assert!(!configured_vectors_allowed(Some(u64::MAX)));
        // An array the kernel rejects is answered by the kernel.
        assert!(configured_vectors_allowed(None));
    }

    #[test]
    fn configured_surface_mediates_every_read_only_image_form() {
        // readv, readlinkat and faccessat are image reads in configured
        // launch, as read, readlink and access are in both.
        for (configured, balanced) in [
            (SYS_READV, 0),
            (SYS_READLINKAT, 89),
            (SYS_FACCESSAT, 21),
            (SYS_PREADV, 17),
        ] {
            assert_eq!(configured_surface(configured), BalancedSurface::ImageRead);
            assert_eq!(decide_configured(configured).action, Action::Mediate);
            assert_eq!(balanced_surface(balanced), BalancedSurface::ImageRead);
            // Native balanced policy is unchanged.
            assert_eq!(balanced_surface(configured), BalancedSurface::Denied);
            assert_eq!(decide_balanced(configured).action, Action::Deny(38));
        }
        // Every other number keeps its balanced classification and decision.
        for syscall in 0..1024 {
            if matches!(
                syscall,
                SYS_READV | SYS_READLINKAT | SYS_FACCESSAT | SYS_PREADV
            ) {
                continue;
            }
            assert_eq!(configured_surface(syscall), balanced_surface(syscall));
            assert_eq!(decide_configured(syscall), decide_balanced(syscall));
        }
        // Writing, vectored writing and the calls the supervisor answers
        // itself never reach the kernel: pwritev, writev to an image,
        // preadv2 (rewritten as readv or preadv first), readahead,
        // fadvise64, every xattr call, sendfile and copy_file_range.
        for syscall in [20, 296, 327, 187, 221, 40, 326]
            .into_iter()
            .chain(188..=199)
        {
            assert_ne!(configured_surface(syscall), BalancedSurface::ImageRead);
            if syscall != 20 {
                assert_eq!(decide_configured(syscall).action, Action::Deny(38));
            }
        }
        assert_eq!(decide_configured(u64::MAX).action, Action::Deny(38));
    }

    #[test]
    fn systemd_mediated_syscalls_have_a_surface() {
        for syscall in 0..512 {
            if matches!(decide_systemd(syscall, false).action, Action::Mediate) {
                assert_ne!(
                    systemd_surface(syscall, false),
                    BalancedSurface::Denied,
                    "syscall {syscall} is mediated but has no surface"
                );
            }
        }
    }

    #[test]
    fn systemd_surface_labels_ordinary_mediated_calls() {
        for syscall in [83, 258] {
            assert_eq!(
                systemd_surface(syscall, false),
                BalancedSurface::InstanceWrite
            );
        }
        for syscall in [137, 138] {
            assert_eq!(systemd_surface(syscall, false), BalancedSurface::ImageRead);
        }
        for syscall in [16, 59, 80, 95, 125, 126, 157] {
            assert_eq!(systemd_surface(syscall, false), BalancedSurface::Task);
        }
    }

    #[test]
    fn emulates_virtual_identity() {
        assert_eq!(decide(SYS_GETPID).action, Action::Emulate);
    }

    #[test]
    fn mediates_output_instead_of_continuing_it() {
        assert_eq!(decide(SYS_WRITE).action, Action::Mediate);
    }

    #[test]
    fn denies_selected_and_unknown_syscalls() {
        assert_eq!(decide(SYS_UNAME).action, Action::Deny(1));
        assert_eq!(decide(0xffff).action, Action::Deny(38));
    }

    #[test]
    fn balanced_contract_is_classified_and_fail_closed() {
        assert_eq!(balanced_surface(257), BalancedSurface::ImageRead);
        assert_eq!(balanced_surface(9), BalancedSurface::Memory);
        assert_eq!(balanced_surface(1), BalancedSurface::Console);
        assert_eq!(balanced_surface(SYS_FORK), BalancedSurface::Task);
        assert_eq!(balanced_surface(SYS_WAIT4), BalancedSurface::Task);
        // rt_sigaction and rt_sigprocmask without rt_sigreturn would let a
        // handler run but never return.
        assert_eq!(balanced_surface(15), BalancedSurface::Task);
        assert_eq!(decide_balanced(15).action, Action::Mediate);
        assert_eq!(decide_balanced(0).action, Action::Mediate);
        assert_eq!(decide_balanced(SYS_GETPID).action, Action::Emulate);
        assert_eq!(balanced_identity_result(SYS_GETUID), Some(0));
        assert_eq!(decide_balanced(16).action, Action::Deny(38));
        assert_eq!(decide_balanced(41).action, Action::Deny(38));
        assert_eq!(decide_balanced(999).action, Action::Deny(38));
    }

    #[test]
    fn balanced_contract_rejects_sensitive_and_mutating_operations() {
        assert!(balanced_arguments_allowed(257, 0, 0, 0));
        assert!(!balanced_arguments_allowed(257, 0, 0, 0o100));
        assert!(!balanced_arguments_allowed(257, 0, 0, 1));
        assert!(!balanced_arguments_allowed(10, 0, 0, 6));
        assert_eq!(balanced_surface(16), BalancedSurface::Denied);
        assert_eq!(balanced_surface(41), BalancedSurface::Denied);
        assert_eq!(balanced_surface(105), BalancedSurface::Denied);
        assert!(balanced_arguments_allowed(0, 3, 0x1000, 1024 * 1024));
        assert!(!balanced_arguments_allowed(0, 3, 0x1000, 1024 * 1024 + 1));
        assert!(balanced_arguments_allowed(1, 1, 0x1000, 4096));
        assert!(!balanced_arguments_allowed(1, 1, 0x1000, 4097));
        assert!(balanced_arguments_allowed(17, 3, 0x1000, 1024 * 1024));
        assert!(!balanced_arguments_allowed(17, 3, 0x1000, 1024 * 1024 + 1));
        assert!(balanced_arguments_allowed(318, 0x1000, 256, 0));
        assert!(!balanced_arguments_allowed(318, 0x1000, 257, 0));
        assert!(balanced_arguments_allowed(318, 0x1000, 32, 4));
    }

    #[test]
    fn balanced_contract_reports_the_virtual_tid() {
        // set_tid_address stays mediated for its clear-on-exit registration,
        // but reports the same virtual id as getpid instead of the host tid.
        assert_eq!(decide_balanced(SYS_SET_TID_ADDRESS).action, Action::Mediate);
        assert!(balanced_arguments_allowed(
            SYS_SET_TID_ADDRESS,
            0x1000,
            0,
            0
        ));
        assert_eq!(
            balanced_mediated_result(SYS_SET_TID_ADDRESS),
            balanced_identity_result(SYS_GETPID)
        );
        for syscall in [0, 1, 9, SYS_FUTEX, SYS_WAIT4, 273, 334] {
            assert_eq!(balanced_mediated_result(syscall), None);
        }
    }

    #[test]
    fn balanced_contract_refuses_signal_driven_io() {
        const SYS_IOCTL: u64 = 16;
        const SYS_FCNTL: u64 = 72;
        const F_DUPFD: u64 = 0;
        const F_GETFD: u64 = 1;
        const F_SETFD: u64 = 2;
        const F_GETFL: u64 = 3;
        const F_SETFL: u64 = 4;
        const F_SETLK: u64 = 6;
        const F_SETOWN: u64 = 8;
        const F_SETSIG: u64 = 10;
        const F_SETOWN_EX: u64 = 15;
        const F_DUPFD_CLOEXEC: u64 = 1030;
        const O_NONBLOCK: u64 = 0o4000;
        const O_ASYNC: u64 = 0o20000;
        const HIGH: u64 = 0xffff_ffff_0000_0000;
        const FIOASYNC: u64 = 0x5452;
        const FIOSETOWN: u64 = 0x8901;
        const SIOCSPGRP: u64 = 0x8902;
        const TIOCGWINSZ: u64 = 0x5413;
        for command in [F_DUPFD, F_GETFD, F_SETFD, F_GETFL, F_SETLK, F_DUPFD_CLOEXEC] {
            assert!(balanced_arguments_allowed(SYS_FCNTL, 1, command, 0));
            // The kernel ignores register bits above the 32-bit command.
            assert!(balanced_arguments_allowed(SYS_FCNTL, 1, command | HIGH, 0));
        }
        for command in [F_SETOWN, F_SETSIG, F_SETOWN_EX] {
            assert!(!balanced_arguments_allowed(SYS_FCNTL, 1, command, 0));
            assert!(!balanced_arguments_allowed(SYS_FCNTL, 1, command | HIGH, 0));
        }
        assert!(balanced_arguments_allowed(
            SYS_FCNTL, 1, F_SETFL, O_NONBLOCK
        ));
        assert!(balanced_arguments_allowed(
            SYS_FCNTL,
            1,
            F_SETFL,
            O_ASYNC << 32
        ));
        assert!(!balanced_arguments_allowed(
            SYS_FCNTL,
            1,
            F_SETFL,
            O_NONBLOCK | O_ASYNC
        ));
        assert!(!balanced_arguments_allowed(
            SYS_FCNTL,
            1,
            F_SETFL | HIGH,
            O_ASYNC | HIGH
        ));
        for request in [FIOASYNC, FIOSETOWN, SIOCSPGRP] {
            assert!(signal_driven_io(SYS_IOCTL, request, 0));
            assert!(!balanced_arguments_allowed(SYS_IOCTL, 1, request | HIGH, 0));
        }
        assert!(balanced_arguments_allowed(SYS_IOCTL, 1, TIOCGWINSZ, 0));
    }

    #[test]
    fn balanced_contract_rejects_priority_inheritance_futexes() {
        const PRIVATE: u64 = 128;
        const CLOCK_REALTIME: u64 = 256;
        // LOCK_PI, UNLOCK_PI, TRYLOCK_PI, WAIT_REQUEUE_PI, CMP_REQUEUE_PI,
        // LOCK_PI2 keep the owner's host tid in the futex word.
        for command in [6, 7, 8, 11, 12, 13] {
            for op in [
                command,
                command | PRIVATE,
                command | CLOCK_REALTIME,
                command | PRIVATE | CLOCK_REALTIME,
                command | PRIVATE | 512,
                command | PRIVATE | 1024,
                command | 1 << 20,
                // Register bits above the 32-bit operation word.
                command | 0xffff_ffff_0000_0000,
            ] {
                assert!(futex_priority_inheritance(op), "{op:#x}");
                assert!(!balanced_arguments_allowed(SYS_FUTEX, 0x1000, op, 0));
            }
        }
        // WAIT, WAKE, FD, REQUEUE, CMP_REQUEUE, WAKE_OP, WAIT_BITSET,
        // WAKE_BITSET and unknown commands stay mediated.
        for command in [0, 1, 2, 3, 4, 5, 9, 10, 14, 0x46] {
            for op in [
                command,
                command | PRIVATE,
                command | PRIVATE | CLOCK_REALTIME,
            ] {
                assert!(!futex_priority_inheritance(op), "{op:#x}");
                assert!(balanced_arguments_allowed(SYS_FUTEX, 0x1000, op, 0));
            }
        }
    }

    #[test]
    fn futex_restart_block_covers_waits_only() {
        const PRIVATE: u64 = 128;
        const CLOCK_REALTIME: u64 = 256;
        for command in [0, 9] {
            for op in [
                command,
                command | PRIVATE,
                command | CLOCK_REALTIME,
                command | PRIVATE | CLOCK_REALTIME,
                command | 0xffff_ffff_0000_0000,
            ] {
                assert!(futex_restart_block(op), "{op:#x}");
            }
        }
        for command in [1, 2, 3, 4, 5, 6, 7, 8, 10, 11, 12, 13] {
            assert!(!futex_restart_block(command | PRIVATE), "{command:#x}");
        }
    }

    #[test]
    fn configured_launch_denies_seccomp_changes() {
        for (syscall, arg0) in [
            (317, 0),
            (317, 1),
            (317, 2),
            (157, 22),
            (157, 0x1_0000_0016),
        ] {
            assert!(seccomp_change_request(syscall, arg0), "{syscall} {arg0:#x}");
            assert_eq!(decide_configured(syscall).action, Action::Deny(38));
        }
        assert!(!seccomp_change_request(157, 21));
        assert!(!seccomp_change_request(157, 38));
        assert!(!seccomp_change_request(24, 22));
    }

    #[test]
    fn descriptor_number_step_aligns_the_next_allocation() {
        let mut native = [false; 8];
        let mut placeholder = [false; 8];
        // Nothing held: the lowest free number is already the slot.
        assert_eq!(descriptor_number_step(0, &native, &placeholder), None);
        native[0] = true;
        native[1] = true;
        assert_eq!(descriptor_number_step(2, &native, &placeholder), None);
        // Free numbers below the slot fill from the lowest.
        native[1] = false;
        assert_eq!(
            descriptor_number_step(4, &native, &placeholder),
            Some(NumberStep::Occupy(1))
        );
        placeholder[1] = true;
        assert_eq!(
            descriptor_number_step(4, &native, &placeholder),
            Some(NumberStep::Occupy(2))
        );
        placeholder[2] = true;
        placeholder[3] = true;
        assert_eq!(descriptor_number_step(4, &native, &placeholder), None);
        // A placeholder at the slot goes first.
        placeholder[4] = true;
        placeholder[1] = false;
        assert_eq!(
            descriptor_number_step(4, &native, &placeholder),
            Some(NumberStep::Release(4))
        );
        // A real descriptor at the slot is never closed: no step helps.
        native[4] = true;
        assert_eq!(descriptor_number_step(4, &native, &placeholder), None);
        // Numbers past the tables hold nothing.
        assert_eq!(
            descriptor_number_step(9, &[true; 8], &[false; 8]),
            Some(NumberStep::Occupy(8))
        );
        assert_eq!(descriptor_number_step(8, &[true; 8], &[false; 8]), None);
    }

    #[test]
    fn balanced_contract_allows_read_only_directory_opens() {
        const AT_FDCWD: u64 = -100i64 as u64;
        const O_WRONLY: u64 = 1;
        const O_RDWR: u64 = 2;
        const O_CREAT: u64 = 0o100;
        const O_TRUNC: u64 = 0o1000;
        const O_APPEND: u64 = 0o2000;
        const O_NONBLOCK: u64 = 0o4000;
        const O_DIRECTORY: u64 = 0o200000;
        const O_CLOEXEC: u64 = 0o2000000;
        const O_TMPFILE: u64 = 0o20200000;
        // glibc opendir(): openat(AT_FDCWD, path, O_RDONLY|O_NONBLOCK|O_CLOEXEC|O_DIRECTORY)
        let opendir = O_NONBLOCK | O_CLOEXEC | O_DIRECTORY;
        assert!(balanced_arguments_allowed(257, AT_FDCWD, 0x1000, opendir));
        assert!(balanced_arguments_allowed(2, 0x1000, O_DIRECTORY, 0));
        // O_DIRECTORY does not unlock anything mutating, and O_TMPFILE stays
        // denied with or without its O_DIRECTORY bit.
        for flags in [
            O_DIRECTORY | O_WRONLY,
            O_DIRECTORY | O_RDWR,
            O_DIRECTORY | O_CREAT,
            O_DIRECTORY | O_TRUNC,
            O_DIRECTORY | O_APPEND,
            O_TMPFILE,
            O_TMPFILE & !O_DIRECTORY,
        ] {
            assert!(!balanced_arguments_allowed(257, AT_FDCWD, 0x1000, flags));
            assert!(!balanced_arguments_allowed(2, 0x1000, flags, 0));
        }
    }

    #[test]
    fn systemd_contract_adds_shared_network_without_changing_balanced_policy() {
        assert_eq!(decide_balanced(41).action, Action::Deny(38));
        assert_eq!(decide_systemd(41, false).action, Action::Deny(38));
        assert_eq!(decide_systemd(41, true).action, Action::Mediate);
        assert_eq!(systemd_surface(42, true), BalancedSurface::Network);
        assert_eq!(decide_systemd(59, true).action, Action::Mediate);
        assert_eq!(
            decide_systemd(SYS_GETPRIORITY, true).action,
            Action::Emulate
        );
        assert_eq!(
            systemd_surface(SYS_GETPRIORITY, true),
            BalancedSurface::VirtualIdentity
        );
        assert_eq!(
            decide_systemd(SYS_SETPRIORITY, true).action,
            Action::Emulate
        );
        assert_eq!(
            systemd_surface(SYS_SETPRIORITY, true),
            BalancedSurface::VirtualIdentity
        );
        assert_eq!(decide_systemd(165, true).action, Action::Emulate);
        assert_eq!(decide_systemd(166, true).action, Action::Emulate);
        assert_eq!(decide_systemd(63, true).action, Action::Emulate);
        assert_eq!(decide_systemd(291, true).action, Action::Mediate);
        assert_eq!(decide_systemd(289, true).action, Action::Mediate);
        assert_eq!(decide_systemd(294, true).action, Action::Mediate);
        assert_eq!(decide_systemd(283, true).action, Action::Mediate);
        assert_eq!(decide_systemd(56, true).action, Action::Mediate);
        assert_eq!(decide_systemd(62, true).action, Action::Mediate);
        assert_eq!(systemd_surface(62, true), BalancedSurface::Task);
        assert_eq!(decide_systemd(112, true).action, Action::Emulate);
        assert_eq!(systemd_surface(112, true), BalancedSurface::Task);
        assert_eq!(decide_systemd(124, true).action, Action::Emulate);
        assert_eq!(systemd_surface(124, true), BalancedSurface::Task);
        assert_eq!(decide_systemd(121, true).action, Action::Emulate);
        assert_eq!(systemd_surface(121, true), BalancedSurface::Task);
        assert_eq!(decide_systemd(109, true).action, Action::Emulate);
        assert_eq!(systemd_surface(109, true), BalancedSurface::Task);
        assert_eq!(decide_systemd(93, true).action, Action::Emulate);
        assert_eq!(systemd_surface(93, true), BalancedSurface::InstanceWrite);
        assert_eq!(decide_systemd(153, true).action, Action::Emulate);
        assert_eq!(systemd_surface(153, true), BalancedSurface::Console);
        assert_eq!(decide_systemd(SYS_REBOOT, true).action, Action::Emulate);
        assert_eq!(
            systemd_surface(SYS_REBOOT, true),
            BalancedSurface::Lifecycle
        );
        assert_eq!(decide_balanced(SYS_REBOOT).action, Action::Deny(38));
        assert_eq!(decide_systemd(91, true).action, Action::Mediate);
        assert_eq!(systemd_surface(91, true), BalancedSurface::InstanceWrite);
        assert_eq!(decide_systemd(270, true).action, Action::Mediate);
        assert_eq!(systemd_surface(270, true), BalancedSurface::Task);
        assert_eq!(decide_systemd(290, true).action, Action::Mediate);
        assert_eq!(systemd_surface(290, true), BalancedSurface::Task);
        assert_eq!(decide_systemd(7, true).action, Action::Mediate);
        assert_eq!(systemd_surface(7, true), BalancedSurface::Task);
        assert_eq!(decide_systemd(100, true).action, Action::Mediate);
        assert_eq!(systemd_surface(100, true), BalancedSurface::Task);
        assert_eq!(decide_systemd(98, true).action, Action::Mediate);
        assert_eq!(systemd_surface(98, true), BalancedSurface::Task);
        assert_eq!(decide_systemd(228, true).action, Action::Mediate);
        assert_eq!(systemd_surface(228, true), BalancedSurface::Task);
        assert_eq!(decide_systemd(271, true).action, Action::Mediate);
        assert_eq!(systemd_surface(271, true), BalancedSurface::Task);
        assert_eq!(decide_systemd(292, true).action, Action::Mediate);
        assert_eq!(systemd_surface(292, true), BalancedSurface::Task);
        assert_eq!(decide_systemd(293, true).action, Action::Mediate);
        assert_eq!(systemd_surface(293, true), BalancedSurface::Task);
        // `pipe` (22) is the legacy spelling of `pipe2` (293) without flags;
        // the native systemd lane mediates it as the same task pipe. The
        // balanced surface still denies it, so this widens only that table.
        assert_eq!(decide_systemd(SYS_PIPE, true).action, Action::Mediate);
        assert_eq!(systemd_surface(SYS_PIPE, true), BalancedSurface::Task);
        assert_eq!(decide_balanced(SYS_PIPE).action, Action::Deny(38));
        assert_eq!(decide_systemd(32, true).action, Action::Mediate);
        assert_eq!(systemd_surface(32, true), BalancedSurface::Task);
        assert_eq!(decide_systemd(33, true).action, Action::Mediate);
        assert_eq!(systemd_surface(33, true), BalancedSurface::Task);
        assert_eq!(decide_systemd(77, true).action, Action::Mediate);
        assert_eq!(systemd_surface(77, true), BalancedSurface::InstanceWrite);
        assert_eq!(systemd_surface(18, true), BalancedSurface::InstanceWrite);
        assert_eq!(systemd_surface(73, true), BalancedSurface::InstanceWrite);
        assert_eq!(systemd_surface(74, true), BalancedSurface::InstanceWrite);
        assert_eq!(systemd_surface(75, true), BalancedSurface::InstanceWrite);
        assert_eq!(systemd_surface(76, true), BalancedSurface::InstanceWrite);
        assert_eq!(systemd_surface(90, true), BalancedSurface::InstanceWrite);
        assert_eq!(systemd_surface(92, true), BalancedSurface::InstanceWrite);
        assert_eq!(systemd_surface(93, true), BalancedSurface::InstanceWrite);
        assert_eq!(systemd_surface(94, true), BalancedSurface::InstanceWrite);
        assert_eq!(systemd_surface(260, true), BalancedSurface::InstanceWrite);
        assert_eq!(systemd_surface(280, true), BalancedSurface::InstanceWrite);
        assert_eq!(systemd_surface(306, true), BalancedSurface::InstanceWrite);
        assert_eq!(decide_systemd(162, true).action, Action::Deny(1));
        assert_eq!(decide_systemd(306, true).action, Action::Deny(1));
        assert_eq!(systemd_surface(79, true), BalancedSurface::Task);
        assert_eq!(systemd_surface(81, true), BalancedSurface::Task);
        assert_eq!(systemd_surface(190, true), BalancedSurface::InstanceWrite);
        assert_eq!(systemd_surface(196, true), BalancedSurface::InstanceWrite);
        assert_eq!(systemd_surface(199, true), BalancedSurface::InstanceWrite);
        assert_eq!(decide_systemd(25, true).action, Action::Mediate);
        assert_eq!(systemd_surface(25, true), BalancedSurface::Memory);
        assert_eq!(systemd_surface(82, true), BalancedSurface::InstanceWrite);
        assert_eq!(systemd_surface(87, true), BalancedSurface::InstanceWrite);
        assert_eq!(systemd_surface(84, true), BalancedSurface::InstanceWrite);
        assert_eq!(systemd_surface(193, true), BalancedSurface::ImageRead);
        assert_eq!(
            systemd_surface(SYS_SETUID, true),
            BalancedSurface::VirtualIdentity
        );
        assert_eq!(
            systemd_surface(SYS_SETGID, true),
            BalancedSurface::VirtualIdentity
        );
        assert_eq!(
            systemd_surface(SYS_SETGROUPS, true),
            BalancedSurface::VirtualIdentity
        );
        assert_eq!(
            systemd_surface(SYS_SETREUID, true),
            BalancedSurface::VirtualIdentity
        );
        assert_eq!(
            systemd_surface(SYS_SETREGID, true),
            BalancedSurface::VirtualIdentity
        );
        assert_eq!(
            systemd_surface(SYS_CLOSE_RANGE, true),
            BalancedSurface::Task
        );
        assert_eq!(decide_systemd(435, true).action, Action::Mediate);
        assert_eq!(decide_systemd(SYS_PIDFD_OPEN, true).action, Action::Mediate);
        assert_eq!(systemd_surface(SYS_PIDFD_OPEN, true), BalancedSurface::Task);
        assert_eq!(
            decide_systemd(SYS_PIDFD_SEND_SIGNAL, true).action,
            Action::Mediate
        );
        assert_eq!(decide_systemd(452, true).action, Action::Mediate);
        assert_eq!(systemd_surface(452, true), BalancedSurface::InstanceWrite);
        assert_eq!(decide_systemd(247, true).action, Action::Mediate);
        assert_eq!(decide_systemd(SYS_READLINKAT, true).action, Action::Mediate);
        // faccessat is access from a directory descriptor, as faccessat2 is.
        assert_eq!(decide_systemd(SYS_FACCESSAT, true).action, Action::Mediate);
        assert_eq!(
            systemd_surface(SYS_FACCESSAT, true),
            systemd_surface(439, true)
        );
        assert_eq!(decide_systemd(88, true).action, Action::Mediate);
        assert_eq!(decide_systemd(SYS_UNLINKAT, true).action, Action::Mediate);
        assert_eq!(decide_systemd(SYS_RENAMEAT, true).action, Action::Mediate);
        // link(2) is the same two-path mutation as linkat(AT_FDCWD, ..., 0):
        // its absence from this table answered the call with ENOSYS before
        // any pathname policy ran.
        assert_eq!(decide_systemd(86, true).action, Action::Mediate);
        assert_eq!(systemd_surface(86, true), BalancedSurface::InstanceWrite);
        assert_eq!(decide_systemd(SYS_LINKAT, true).action, Action::Mediate);
        assert_eq!(decide_systemd(SYS_SYMLINKAT, true).action, Action::Mediate);
        assert_eq!(
            decide_systemd(SYS_MEMFD_CREATE, true).action,
            Action::Mediate
        );
        assert_eq!(decide_systemd(SYS_GETTID, true).action, Action::Emulate);
        assert_eq!(
            systemd_surface(SYS_READLINKAT, true),
            BalancedSurface::ImageRead
        );
        assert_eq!(systemd_surface(88, true), BalancedSurface::InstanceWrite);
        assert_eq!(
            systemd_surface(SYS_UNLINKAT, true),
            BalancedSurface::InstanceWrite
        );
        assert_eq!(
            systemd_surface(SYS_RENAMEAT, true),
            BalancedSurface::InstanceWrite
        );
        assert_eq!(decide_balanced(86).action, Action::Deny(38));
        assert_eq!(
            systemd_surface(SYS_LINKAT, true),
            BalancedSurface::InstanceWrite
        );
        assert_eq!(
            systemd_surface(SYS_SYMLINKAT, true),
            BalancedSurface::InstanceWrite
        );
        assert_eq!(decide_balanced(SYS_READLINKAT).action, Action::Deny(38));
        assert_eq!(decide_balanced(88).action, Action::Deny(38));
        assert_eq!(decide_balanced(SYS_UNLINKAT).action, Action::Deny(38));
        assert_eq!(decide_balanced(SYS_RENAMEAT).action, Action::Deny(38));
        assert_eq!(decide_balanced(SYS_LINKAT).action, Action::Deny(38));
        assert_eq!(decide_balanced(SYS_SYMLINKAT).action, Action::Deny(38));
        assert_eq!(decide_balanced(SYS_MEMFD_CREATE).action, Action::Deny(38));
        assert_eq!(decide_balanced(SYS_GETTID).action, Action::Deny(38));
        assert_eq!(decide_balanced(63).action, Action::Deny(38));
        assert_eq!(decide_balanced(291).action, Action::Deny(38));
        assert_eq!(decide_balanced(289).action, Action::Deny(38));
        assert_eq!(decide_balanced(294).action, Action::Deny(38));
        assert_eq!(decide_balanced(283).action, Action::Deny(38));
        assert_eq!(decide_balanced(56).action, Action::Deny(38));
        assert_eq!(decide_balanced(62).action, Action::Deny(38));
        assert_eq!(decide_balanced(435).action, Action::Deny(38));
        assert_eq!(decide_balanced(247).action, Action::Deny(38));
    }

    #[test]
    fn configured_catalog_signal_and_affinity_calls_are_mediated_natively() {
        // Catalog 1002 adds these through `syscall.*`, but they are not on the
        // balanced surface. Without a mode-3 arm the decision table answered
        // them with ENOSYS after the contract had exact-allowed them, which
        // broke a Rust toolchain's `tool-crate` build.
        for syscall in [SYS_LSTAT, 131, 204] {
            assert_eq!(decide_systemd(syscall, false).action, Action::Mediate);
        }
        assert_eq!(
            systemd_surface(SYS_LSTAT, false),
            BalancedSurface::ImageRead
        );
        assert_eq!(systemd_surface(131, false), BalancedSurface::Task);
        assert_eq!(systemd_surface(204, false), BalancedSurface::Task);
        // Catalog 2 still has no rule for them, so the balanced surface
        // remains the native balanced policy and the contract still denies.
        for syscall in [SYS_LSTAT, 131, 204] {
            assert_eq!(decide_balanced(syscall).action, Action::Deny(38));
        }
    }

    #[test]
    fn configured_thread_directed_signals_are_mediated_natively() {
        // Catalog 1002 exact-allows tkill/tgkill as same-process thread
        // signals, but the mode-3 table had no arm and answered ENOSYS.
        // musl's `__membarrier` fallback sends SIGSYNCCALL to every sibling
        // with tkill and waits once per sibling for the handler, so a denied
        // tkill deadlocks the dynamic linker while it installs new TLS.
        for syscall in [SYS_TKILL, SYS_TGKILL] {
            assert_eq!(decide_systemd(syscall, false).action, Action::Mediate);
            assert_eq!(systemd_surface(syscall, false), BalancedSurface::Task);
        }
        // The balanced contract still has no thread-signal surface and keeps
        // its existing denial.
        for syscall in [SYS_TKILL, SYS_TGKILL] {
            assert_eq!(decide_balanced(syscall).action, Action::Deny(38));
        }
    }

    #[test]
    fn configured_nanosleep_is_mediated_natively() {
        // Catalog 1002 exact-allows `nanosleep`, which is the sleep of musl
        // programs, but the mode-3 table had no arm and answered ENOSYS, so
        // they did not sleep at all. It is `clock_nanosleep` on one clock.
        for syscall in [35, 230] {
            for shared_network in [false, true] {
                assert_eq!(
                    decide_systemd(syscall, shared_network).action,
                    Action::Mediate
                );
                assert_eq!(
                    systemd_surface(syscall, shared_network),
                    BalancedSurface::Task
                );
            }
            // The balanced contract has no sleep surface and still denies.
            assert_eq!(decide_balanced(syscall).action, Action::Deny(38));
        }
    }

    #[test]
    fn configured_timers_and_sigsuspend_are_mediated_natively() {
        // coreutils' `timeout` arms a timer and sleeps in rt_sigsuspend; with
        // either one missing it never ends. alarm (37), setitimer (38) and
        // timer_getoverrun (225) stay out.
        for syscall in [130, 222, 223, 224, 226] {
            assert_eq!(decide_systemd(syscall, false).action, Action::Mediate);
            assert_eq!(systemd_surface(syscall, false), BalancedSurface::Task);
            assert_eq!(decide_balanced(syscall).action, Action::Deny(38));
        }
        for syscall in [37, 38, 225] {
            assert_eq!(decide_systemd(syscall, false).action, Action::Deny(38));
        }
    }

    #[test]
    fn configured_robust_list_query_is_mediated_natively() {
        // musl asks for its own list before it makes a robust mutex.
        let query = SYS_GET_ROBUST_LIST;
        assert_eq!(decide_systemd(query, false).action, Action::Mediate);
        assert_eq!(systemd_surface(query, false), BalancedSurface::Task);
        assert_eq!(decide_balanced(query).action, Action::Deny(38));
    }

    #[test]
    fn configured_vectored_read_is_mediated_natively() {
        // Catalog 1002 exact-allows `readv` for musl stdio and for Alpine
        // binutils `as`, but the mode-3 table had no arm and answered ENOSYS
        // after the contract had allowed it. A readv reads the caller's own
        // descriptor as `read` does, so the native systemd lane mediates it
        // as an image read, not as a network call.
        assert_eq!(decide_systemd(SYS_READV, false).action, Action::Mediate);
        assert_eq!(decide_systemd(SYS_READV, true).action, Action::Mediate);
        assert_eq!(
            systemd_surface(SYS_READV, false),
            BalancedSurface::ImageRead
        );
        assert_eq!(systemd_surface(SYS_READV, true), BalancedSurface::ImageRead);
        // The balanced contract still has no vectored read surface, so this
        // widens only the native decision table.
        assert_eq!(balanced_surface(SYS_READV), BalancedSurface::Denied);
        assert_eq!(decide_balanced(SYS_READV).action, Action::Deny(38));
    }

    #[test]
    fn configured_xattr_calls_are_mediated_natively() {
        // Catalog 1002 exact-allows the path forms beside catalog 2's
        // descriptor forms, but the mode-3 table had no arm for the path
        // forms and answered ENOSYS after the contract had allowed them,
        // which Python's shutil.copystat does not tolerate. Only an allowed
        // call reaches this table; the balanced surface still has none.
        for syscall in SYS_SETXATTR..=SYS_FREMOVEXATTR {
            for shared_network in [false, true] {
                assert_eq!(
                    decide_systemd(syscall, shared_network).action,
                    Action::Mediate
                );
            }
            if xattr_call(syscall).unwrap().write {
                assert_eq!(
                    systemd_surface(syscall, false),
                    BalancedSurface::InstanceWrite
                );
            }
            assert_eq!(balanced_surface(syscall), BalancedSurface::Denied);
            assert_eq!(decide_balanced(syscall).action, Action::Deny(38));
        }
    }

    #[test]
    fn native_socketpair_is_a_local_pair_not_a_network_operation() {
        // `socketpair(AF_UNIX, SOCK_SEQPACKET)` is the unnamed connected pair
        // std's `Command` uses for its CLOEXEC/pidfd status pipe on Linux, the
        // path rustc takes to spawn its linker. It names no address and can
        // reach no host network: it is a local channel like `pipe2` (293).
        // The decision table omitted it and the balanced-surface fallback
        // answered ENOSYS after the contract had exact-allowed `syscall.*`,
        // so every fork-based spawn failed with "Function not implemented".
        // Reading that pair is `recvfrom` (45), the read half of the same
        // local channel: a write-only admission still failed at the first
        // status read.
        for syscall in [45, 53] {
            assert_eq!(decide_systemd(syscall, false).action, Action::Mediate);
            assert_eq!(systemd_surface(syscall, false), BalancedSurface::Task);
            // With the shared network backend both keep their network surface.
            assert_eq!(decide_systemd(syscall, true).action, Action::Mediate);
            assert_eq!(systemd_surface(syscall, true), BalancedSurface::Network);
            // The balanced contract has no local-channel surface and still
            // denies, so this widens only the native decision table.
            assert_eq!(decide_balanced(syscall).action, Action::Deny(38));
        }
    }

    #[test]
    fn writev_admission_pins_fd_and_iovec_boundaries() {
        // writev (20) mirrors write: only stdout/stderr, bounded iovec count.
        for fd in 0u64..6 {
            for iovcnt in [0u64, 1, 15, 16, 17, 32, 100] {
                let allowed = matches!(fd, 1 | 2) && iovcnt <= 16;
                assert_eq!(
                    balanced_arguments_allowed(20, fd, 0, iovcnt),
                    allowed,
                    "writev fd {fd} iovcnt {iovcnt}"
                );
            }
        }
    }

    #[test]
    fn balanced_identity_reports_virtual_parent_and_group() {
        assert_eq!(
            balanced_identity_result(SYS_GETPID),
            Some(BALANCED_VIRTUAL_PID)
        );
        assert_eq!(balanced_identity_result(SYS_GETPPID), Some(1));
        assert_eq!(
            balanced_identity_result(SYS_GETPGRP),
            Some(BALANCED_VIRTUAL_PID)
        );
        assert_eq!(balanced_identity_result(SYS_GETUID), Some(0));
        assert_eq!(balanced_identity_result(999), None);
    }

    #[test]
    fn balanced_surface_maps_random_and_lifecycle() {
        assert_eq!(balanced_surface(318), BalancedSurface::Random);
        assert_eq!(balanced_surface(SYS_EXIT), BalancedSurface::Lifecycle);
        assert_eq!(balanced_surface(SYS_EXIT_GROUP), BalancedSurface::Lifecycle);
        assert_eq!(balanced_surface(1), BalancedSurface::Console);
        assert_eq!(balanced_surface(9), BalancedSurface::Memory);
        assert_eq!(balanced_surface(999), BalancedSurface::Denied);
    }

    #[test]
    fn netlink_ack_rejects_malformed_and_matches_sequence() {
        // Valid ACK: len=20, kind=2, seq=42, ack=0
        let mut msg = [0u8; 20];
        msg[0..4].copy_from_slice(&20u32.to_ne_bytes());
        msg[4..6].copy_from_slice(&2u16.to_ne_bytes());
        msg[8..12].copy_from_slice(&42u32.to_ne_bytes());
        msg[16..20].copy_from_slice(&0i32.to_ne_bytes());
        assert_eq!(loopback_netlink_ack_index(&msg, &[40, 42]), Ok(Some(1)));
        assert_eq!(loopback_netlink_ack_index(&msg, &[99]), Ok(None));
        // Positive ack -> not matched
        msg[16..20].copy_from_slice(&1i32.to_ne_bytes());
        assert_eq!(loopback_netlink_ack_index(&msg, &[42]), Ok(None));
        // Malformed: message_length < 16
        let mut bad = [0u8; 20];
        bad[0..4].copy_from_slice(&12u32.to_ne_bytes());
        assert_eq!(loopback_netlink_ack_index(&bad, &[42]), Err(-22));
        // Malformed: exceeds payload
        bad[0..4].copy_from_slice(&100u32.to_ne_bytes());
        assert_eq!(loopback_netlink_ack_index(&bad, &[42]), Err(-22));
        // Too-short payload
        assert_eq!(loopback_netlink_ack_index(&[0; 12], &[42]), Ok(None));
        // Multi-message: non-ACK (kind=3) then ACK at aligned offset
        let mut multi = [0u8; 44];
        // First msg: len=21 (needs padding to 24), kind=3 (not ACK)
        multi[0..4].copy_from_slice(&21u32.to_ne_bytes());
        multi[4..6].copy_from_slice(&3u16.to_ne_bytes());
        // Second msg at offset 24: len=20, kind=2, seq=7, ack=-1
        multi[24..28].copy_from_slice(&20u32.to_ne_bytes());
        multi[28..30].copy_from_slice(&2u16.to_ne_bytes());
        multi[32..36].copy_from_slice(&7u32.to_ne_bytes());
        multi[40..44].copy_from_slice(&(-1i32).to_ne_bytes());
        assert_eq!(loopback_netlink_ack_index(&multi, &[7]), Ok(Some(0)));
    }

    #[test]
    fn prctl_admission_pins_option_and_arg_bounds() {
        // option must be 0, arg1 <= 15
        assert!(balanced_arguments_allowed(302, 0, 0, 0));
        assert!(balanced_arguments_allowed(302, 0, 15, 0));
        assert!(!balanced_arguments_allowed(302, 0, 16, 0));
        assert!(!balanced_arguments_allowed(302, 1, 0, 0));
        assert!(!balanced_arguments_allowed(302, 0, 100, 0));
    }

    #[test]
    fn mmap_mprotect_reject_wx_and_wait4_rejects_pid_zero() {
        for prot in 0u64..8 {
            let wx = prot & 2 != 0 && prot & 4 != 0;
            assert_eq!(
                balanced_arguments_allowed(9, 0, 0x1000, prot),
                !wx,
                "mmap prot {prot}"
            );
            assert_eq!(
                balanced_arguments_allowed(10, 0, 0x1000, prot),
                !wx,
                "mprotect prot {prot}"
            );
        }
        assert!(!balanced_arguments_allowed(9, 0, 0x1000, 6 | 0x100));
        assert!(!balanced_arguments_allowed(SYS_WAIT4, 0, 0, 0));
        assert!(balanced_arguments_allowed(SYS_WAIT4, u64::MAX, 0, 0));
        assert!(balanced_arguments_allowed(SYS_WAIT4, 1, 0, 0));
    }

    #[test]
    fn write_admission_rejects_stdin_and_netlink_requires_ack_kind() {
        // write(1) is console-only: stdin (fd 0) must never be admitted
        assert!(!balanced_arguments_allowed(1, 0, 0x1000, 1));
        assert!(balanced_arguments_allowed(1, 1, 0x1000, 1));
        assert!(balanced_arguments_allowed(1, 2, 0x1000, 1));
        assert!(!balanced_arguments_allowed(1, 3, 0x1000, 1));
        // a well-formed non-ACK message (kind=3) must not retire a sequence
        let mut msg = [0u8; 20];
        msg[0..4].copy_from_slice(&20u32.to_ne_bytes());
        msg[4..6].copy_from_slice(&3u16.to_ne_bytes());
        msg[8..12].copy_from_slice(&7u32.to_ne_bytes());
        msg[16..20].copy_from_slice(&0i32.to_ne_bytes());
        assert_eq!(loopback_netlink_ack_index(&msg, &[7]), Ok(None));
        // same bytes with kind=2 do retire it
        msg[4..6].copy_from_slice(&2u16.to_ne_bytes());
        assert_eq!(loopback_netlink_ack_index(&msg, &[7]), Ok(Some(0)));
    }
}
