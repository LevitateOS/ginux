#![no_std]

use core::fmt;

pub const CATALOG_VERSION: u32 = 2;
pub const MAX_OPERATIONS: usize = 224;
pub const DIGEST_HEX_BYTES: usize = 64;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AuditDisposition {
    Emit,
    Drop,
    DropAndReport(u64),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct AuditBudget {
    limit: u64,
    emitted: u64,
    dropped: u64,
}

impl AuditBudget {
    pub const fn new(limit: u64) -> Self {
        Self {
            limit,
            emitted: 0,
            dropped: 0,
        }
    }

    pub fn admit(&mut self) -> AuditDisposition {
        if self.emitted < self.limit {
            self.emitted += 1;
            return AuditDisposition::Emit;
        }
        self.dropped = self.dropped.saturating_add(1);
        if self.dropped.is_power_of_two() {
            AuditDisposition::DropAndReport(self.dropped)
        } else {
            AuditDisposition::Drop
        }
    }

    pub const fn emitted(self) -> u64 {
        self.emitted
    }

    pub const fn dropped(self) -> u64 {
        self.dropped
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Action {
    Emulate,
    Mediate,
    Deny(i32),
}

impl Action {
    pub const fn name(self) -> &'static str {
        match self {
            Self::Emulate => "emulate",
            Self::Mediate => "mediate",
            Self::Deny(_) => "deny",
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Status {
    Complete,
    Partial,
    Denied,
    Planned,
    OutOfScope,
}

impl Status {
    pub const fn name(self) -> &'static str {
        match self {
            Self::Complete => "complete",
            Self::Partial => "partial",
            Self::Denied => "denied",
            Self::Planned => "planned",
            Self::OutOfScope => "out-of-scope",
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Kind {
    Syscall,
    Ioctl,
    Network,
    Device,
    Filesystem,
    Proc,
    Sys,
    Cgroup,
    Credential,
    Signal,
    Time,
    Memory,
}

impl Kind {
    pub const fn name(self) -> &'static str {
        match self {
            Self::Syscall => "syscall",
            Self::Ioctl => "ioctl",
            Self::Network => "network",
            Self::Device => "device",
            Self::Filesystem => "filesystem",
            Self::Proc => "proc",
            Self::Sys => "sys",
            Self::Cgroup => "cgroup",
            Self::Credential => "credential",
            Self::Signal => "signal",
            Self::Time => "time",
            Self::Memory => "memory",
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Operation {
    pub id: &'static str,
    pub kind: Kind,
    pub abi_number: Option<u64>,
    pub status: Status,
    pub action: Action,
    pub direct_safe: bool,
    pub constraint: &'static str,
    pub evidence: &'static str,
    pub limitation: &'static str,
}

macro_rules! syscall {
    ($name:literal, $number:literal, $status:ident, $action:expr, $constraint:literal, $evidence:literal) => {
        Operation {
            id: concat!("syscall.", $name),
            kind: Kind::Syscall,
            abi_number: Some($number),
            status: Status::$status,
            action: $action,
            direct_safe: false,
            constraint: $constraint,
            evidence: $evidence,
            limitation: "x86-64 Linux ABI only",
        }
    };
}

macro_rules! direct_syscall {
    ($name:literal, $number:literal, $status:ident, $action:expr, $constraint:literal, $evidence:literal) => {
        Operation {
            id: concat!("syscall.", $name),
            kind: Kind::Syscall,
            abi_number: Some($number),
            status: Status::$status,
            action: $action,
            direct_safe: true,
            constraint: $constraint,
            evidence: $evidence,
            limitation: "x86-64 Linux ABI only",
        }
    };
}

macro_rules! operation {
    ($id:literal, $kind:ident, $status:ident, $action:expr, $constraint:literal, $evidence:literal, $limitation:literal) => {
        Operation {
            id: $id,
            kind: Kind::$kind,
            abi_number: None,
            status: Status::$status,
            action: $action,
            direct_safe: false,
            constraint: $constraint,
            evidence: $evidence,
            limitation: $limitation,
        }
    };
}

/// Explicit configured-launch additions in a downstream version namespace.
/// Upstream catalog versions retain their upstream meaning.
pub const CONFIGURED_CATALOG_VERSION: u32 = 1002;
pub static CONFIGURED_OPERATIONS: &[Operation] = &[
    syscall!(
        "lstat",
        6,
        Partial,
        Action::Mediate,
        "instance path",
        "test-launch-directories"
    ),
    syscall!(
        "readv",
        19,
        Partial,
        Action::Mediate,
        "bounded instance vectors",
        "test-launch-pipes"
    ),
    syscall!(
        "pipe",
        22,
        Partial,
        Action::Mediate,
        "owned bounded pipe",
        "test-launch-pipes"
    ),
    syscall!(
        "nanosleep",
        35,
        Partial,
        Action::Mediate,
        "bounded configured monotonic wait",
        "test-launch"
    ),
    syscall!(
        "sendfile",
        40,
        Partial,
        Action::Mediate,
        "regular file into owned file, device or console; bounded copy",
        "test-launch-image-io"
    ),
    syscall!(
        "link",
        86,
        Partial,
        Action::Mediate,
        "owned shared inode",
        "test-launch-directories"
    ),
    syscall!(
        "rt_sigpending",
        127,
        Partial,
        Action::Mediate,
        "calling thread pending signal set",
        "test-launch-signals"
    ),
    syscall!(
        "rt_sigsuspend",
        130,
        Partial,
        Action::Mediate,
        "calling thread signal mask",
        "test-native-supervision"
    ),
    syscall!(
        "sigaltstack",
        131,
        Partial,
        Action::Mediate,
        "calling thread signal stack",
        "test-launch"
    ),
    syscall!(
        "readahead",
        187,
        Partial,
        Action::Mediate,
        "readable regular descriptor; no host effect",
        "test-launch-image-io"
    ),
    syscall!(
        "setxattr",
        188,
        Partial,
        Action::Mediate,
        "instance path; no attributes, ENOTSUP",
        "test-launch-image-io"
    ),
    syscall!(
        "lsetxattr",
        189,
        Partial,
        Action::Mediate,
        "instance path; no attributes, ENOTSUP",
        "test-launch-image-io"
    ),
    syscall!(
        "getxattr",
        191,
        Partial,
        Action::Mediate,
        "instance path; no attributes, ENODATA",
        "test-launch-image-io"
    ),
    syscall!(
        "lgetxattr",
        192,
        Partial,
        Action::Mediate,
        "instance path; no attributes, ENODATA",
        "test-launch-image-io"
    ),
    syscall!(
        "listxattr",
        194,
        Partial,
        Action::Mediate,
        "instance path; empty list",
        "test-launch-image-io"
    ),
    syscall!(
        "llistxattr",
        195,
        Partial,
        Action::Mediate,
        "instance path; empty list",
        "test-launch-image-io"
    ),
    syscall!(
        "removexattr",
        197,
        Partial,
        Action::Mediate,
        "instance path; no attributes, ENOTSUP",
        "test-launch-image-io"
    ),
    syscall!(
        "lremovexattr",
        198,
        Partial,
        Action::Mediate,
        "instance path; no attributes, ENOTSUP",
        "test-launch-image-io"
    ),
    syscall!(
        "tkill",
        200,
        Partial,
        Action::Mediate,
        "own virtual process; kill subset elsewhere",
        "test-launch-signals"
    ),
    syscall!(
        "sched_getaffinity",
        204,
        Partial,
        Action::Mediate,
        "virtual task and operator CPU mask",
        "test-launch-tasks"
    ),
    syscall!(
        "fadvise64",
        221,
        Partial,
        Action::Mediate,
        "instance descriptor; advice ignored",
        "test-launch-image-io"
    ),
    syscall!(
        "timer_create",
        222,
        Partial,
        Action::Mediate,
        "own process; instance limit",
        "test-native-supervision"
    ),
    syscall!(
        "timer_settime",
        223,
        Partial,
        Action::Mediate,
        "own process timer",
        "test-native-supervision"
    ),
    syscall!(
        "timer_gettime",
        224,
        Partial,
        Action::Mediate,
        "own process timer",
        "test-native-supervision"
    ),
    syscall!(
        "timer_delete",
        226,
        Partial,
        Action::Mediate,
        "own process timer",
        "test-native-supervision"
    ),
    syscall!(
        "clock_getres",
        229,
        Partial,
        Action::Mediate,
        "supported global clocks only",
        "test-launch"
    ),
    syscall!(
        "tgkill",
        234,
        Partial,
        Action::Mediate,
        "own virtual process; kill subset elsewhere",
        "test-launch-signals"
    ),
    syscall!(
        "fchmodat",
        268,
        Partial,
        Action::Mediate,
        "instance path and bounded mode",
        "test-launch-opath"
    ),
    syscall!(
        "faccessat",
        269,
        Partial,
        Action::Mediate,
        "instance path and access mode",
        "test-launch-storage"
    ),
    syscall!(
        "get_robust_list",
        274,
        Partial,
        Action::Mediate,
        "calling thread; native supervision only",
        "test-native-supervision"
    ),
    syscall!(
        "splice",
        275,
        Partial,
        Action::Mediate,
        "unsupported transfers return EINVAL without consuming input",
        "test-launch-poll"
    ),
    syscall!(
        "preadv",
        295,
        Partial,
        Action::Mediate,
        "bounded instance vectors at an offset",
        "test-launch-image-io"
    ),
    syscall!(
        "renameat2",
        316,
        Partial,
        Action::Mediate,
        "owned paths and validated flags",
        "test-launch-directories"
    ),
    syscall!(
        "execveat",
        322,
        Partial,
        Action::Mediate,
        "owned or image executable",
        "test-launch-exec"
    ),
    syscall!(
        "copy_file_range",
        326,
        Partial,
        Action::Mediate,
        "regular files; bounded copy",
        "test-launch-image-io"
    ),
    syscall!(
        "preadv2",
        327,
        Partial,
        Action::Mediate,
        "bounded instance vectors; flags 0",
        "test-launch-image-io"
    ),
];

pub static CATALOG: &[Operation] = &[
    syscall!(
        "read",
        0,
        Partial,
        Action::Mediate,
        "bounded descriptor and length",
        "test-systemd"
    ),
    syscall!(
        "write",
        1,
        Partial,
        Action::Mediate,
        "bounded descriptor and length",
        "test-systemd"
    ),
    syscall!(
        "open",
        2,
        Partial,
        Action::Mediate,
        "instance path and validated flags",
        "test-native-vfs"
    ),
    syscall!(
        "close",
        3,
        Complete,
        Action::Mediate,
        "instance descriptor",
        "test-systemd"
    ),
    syscall!(
        "stat",
        4,
        Partial,
        Action::Mediate,
        "instance path",
        "test-systemd"
    ),
    syscall!(
        "fstat",
        5,
        Partial,
        Action::Mediate,
        "instance descriptor",
        "test-systemd"
    ),
    syscall!(
        "poll",
        7,
        Partial,
        Action::Mediate,
        "bounded descriptor set",
        "test-systemd"
    ),
    syscall!(
        "lseek",
        8,
        Complete,
        Action::Mediate,
        "instance descriptor",
        "test-systemd"
    ),
    syscall!(
        "mmap",
        9,
        Partial,
        Action::Mediate,
        "W^X and bounded mapping",
        "test-runtime"
    ),
    syscall!(
        "mprotect",
        10,
        Partial,
        Action::Mediate,
        "W^X",
        "test-runtime"
    ),
    syscall!(
        "munmap",
        11,
        Complete,
        Action::Mediate,
        "managed mapping",
        "test-runtime"
    ),
    syscall!(
        "brk",
        12,
        Complete,
        Action::Mediate,
        "managed address space",
        "test-runtime"
    ),
    syscall!(
        "rt_sigaction",
        13,
        Partial,
        Action::Mediate,
        "virtual signal state",
        "test-process"
    ),
    syscall!(
        "rt_sigprocmask",
        14,
        Partial,
        Action::Mediate,
        "virtual signal state",
        "test-process"
    ),
    syscall!(
        "rt_sigreturn",
        15,
        Partial,
        Action::Mediate,
        "supervised frame",
        "test-process"
    ),
    syscall!(
        "ioctl",
        16,
        Partial,
        Action::Mediate,
        "cataloged request families; no signal-driven I/O",
        "test-devices"
    ),
    syscall!(
        "pread64",
        17,
        Partial,
        Action::Mediate,
        "bounded instance descriptor",
        "test-native-vfs"
    ),
    syscall!(
        "pwrite64",
        18,
        Partial,
        Action::Mediate,
        "bounded instance descriptor",
        "test-systemd"
    ),
    syscall!(
        "writev",
        20,
        Partial,
        Action::Mediate,
        "bounded vectors",
        "test-systemd"
    ),
    syscall!(
        "access",
        21,
        Partial,
        Action::Mediate,
        "instance path",
        "test-native-vfs"
    ),
    direct_syscall!(
        "sched_yield",
        24,
        Complete,
        Action::Mediate,
        "pre-effect contract approval",
        "bench"
    ),
    syscall!(
        "mremap",
        25,
        Partial,
        Action::Mediate,
        "managed mapping",
        "test-systemd"
    ),
    syscall!(
        "madvise",
        28,
        Partial,
        Action::Mediate,
        "managed mapping",
        "test-runtime"
    ),
    syscall!(
        "dup",
        32,
        Complete,
        Action::Mediate,
        "instance descriptor",
        "test-systemd"
    ),
    syscall!(
        "dup2",
        33,
        Complete,
        Action::Mediate,
        "instance descriptor",
        "test-systemd"
    ),
    syscall!(
        "getpid",
        39,
        Complete,
        Action::Emulate,
        "virtual identity",
        "test-process"
    ),
    syscall!(
        "socket",
        41,
        Partial,
        Action::Mediate,
        "configured families and protocols",
        "test-gate975-network"
    ),
    syscall!(
        "connect",
        42,
        Partial,
        Action::Mediate,
        "egress policy",
        "test-gate975-network"
    ),
    syscall!(
        "accept",
        43,
        Partial,
        Action::Mediate,
        "ingress policy",
        "test-gate975-network"
    ),
    syscall!(
        "sendto",
        44,
        Partial,
        Action::Mediate,
        "egress policy and bounded payload",
        "test-gate975-network"
    ),
    syscall!(
        "recvfrom",
        45,
        Partial,
        Action::Mediate,
        "ingress policy and bounded payload",
        "test-gate975-network"
    ),
    syscall!(
        "sendmsg",
        46,
        Partial,
        Action::Mediate,
        "bounded message",
        "test-systemd"
    ),
    syscall!(
        "recvmsg",
        47,
        Partial,
        Action::Mediate,
        "bounded message",
        "test-systemd"
    ),
    syscall!(
        "shutdown",
        48,
        Partial,
        Action::Mediate,
        "socket owned by instance",
        "test-gate975-network"
    ),
    syscall!(
        "bind",
        49,
        Partial,
        Action::Mediate,
        "ingress policy and translation",
        "test-gate975-network"
    ),
    syscall!(
        "listen",
        50,
        Partial,
        Action::Mediate,
        "socket owned by instance",
        "test-gate975-network"
    ),
    syscall!(
        "getsockname",
        51,
        Partial,
        Action::Mediate,
        "virtual translated address",
        "test-gate975-network"
    ),
    syscall!(
        "getpeername",
        52,
        Partial,
        Action::Mediate,
        "socket owned by instance",
        "test-gate975-network"
    ),
    syscall!(
        "socketpair",
        53,
        Partial,
        Action::Mediate,
        "local instance only",
        "test-systemd"
    ),
    syscall!(
        "setsockopt",
        54,
        Partial,
        Action::Mediate,
        "cataloged options",
        "test-systemd"
    ),
    syscall!(
        "getsockopt",
        55,
        Partial,
        Action::Mediate,
        "cataloged options",
        "test-systemd"
    ),
    syscall!(
        "clone",
        56,
        Partial,
        Action::Mediate,
        "validated process/thread flags",
        "test-process"
    ),
    syscall!(
        "fork",
        57,
        Partial,
        Action::Mediate,
        "supervised child",
        "test-process"
    ),
    syscall!(
        "vfork",
        58,
        Partial,
        Action::Mediate,
        "supervised child",
        "test-process"
    ),
    syscall!(
        "execve",
        59,
        Partial,
        Action::Mediate,
        "instance path and environment",
        "test-systemd"
    ),
    syscall!(
        "exit",
        60,
        Complete,
        Action::Emulate,
        "virtual lifecycle",
        "test-process"
    ),
    syscall!(
        "wait4",
        61,
        Partial,
        Action::Mediate,
        "virtual child selector",
        "test-process"
    ),
    syscall!(
        "kill",
        62,
        Partial,
        Action::Mediate,
        "virtual task selector",
        "test-process"
    ),
    syscall!(
        "uname",
        63,
        Complete,
        Action::Emulate,
        "virtual kernel identity",
        "test-systemd-interactive"
    ),
    syscall!(
        "fcntl",
        72,
        Partial,
        Action::Mediate,
        "commands other than signal-driven I/O",
        "test-launch"
    ),
    syscall!(
        "flock",
        73,
        Partial,
        Action::Mediate,
        "instance descriptor",
        "test-systemd"
    ),
    syscall!(
        "fsync",
        74,
        Complete,
        Action::Mediate,
        "instance descriptor",
        "test-systemd"
    ),
    syscall!(
        "fdatasync",
        75,
        Complete,
        Action::Mediate,
        "instance descriptor",
        "test-systemd"
    ),
    syscall!(
        "truncate",
        76,
        Partial,
        Action::Mediate,
        "instance path",
        "test-systemd"
    ),
    syscall!(
        "ftruncate",
        77,
        Partial,
        Action::Mediate,
        "instance descriptor",
        "test-systemd"
    ),
    syscall!(
        "getcwd",
        79,
        Complete,
        Action::Mediate,
        "instance path",
        "test-systemd"
    ),
    syscall!(
        "chdir",
        80,
        Partial,
        Action::Mediate,
        "instance path",
        "test-systemd"
    ),
    syscall!(
        "fchdir",
        81,
        Partial,
        Action::Mediate,
        "instance descriptor",
        "test-systemd"
    ),
    syscall!(
        "rename",
        82,
        Partial,
        Action::Mediate,
        "instance paths",
        "test-systemd"
    ),
    syscall!(
        "mkdir",
        83,
        Partial,
        Action::Mediate,
        "instance path",
        "test-systemd"
    ),
    syscall!(
        "rmdir",
        84,
        Partial,
        Action::Mediate,
        "instance path",
        "test-systemd"
    ),
    syscall!(
        "unlink",
        87,
        Partial,
        Action::Mediate,
        "instance path",
        "test-systemd"
    ),
    syscall!(
        "symlink",
        88,
        Partial,
        Action::Mediate,
        "instance paths",
        "test-systemd"
    ),
    syscall!(
        "readlink",
        89,
        Partial,
        Action::Mediate,
        "instance path",
        "test-native-vfs"
    ),
    syscall!(
        "chmod",
        90,
        Partial,
        Action::Mediate,
        "instance path and bounded mode",
        "test-systemd"
    ),
    syscall!(
        "fchmod",
        91,
        Partial,
        Action::Mediate,
        "instance descriptor and bounded mode",
        "test-systemd"
    ),
    syscall!(
        "chown",
        92,
        Partial,
        Action::Emulate,
        "virtual credentials",
        "test-systemd"
    ),
    syscall!(
        "fchown",
        93,
        Partial,
        Action::Emulate,
        "virtual credentials",
        "test-systemd"
    ),
    syscall!(
        "lchown",
        94,
        Partial,
        Action::Emulate,
        "virtual credentials",
        "test-systemd"
    ),
    syscall!(
        "umask",
        95,
        Complete,
        Action::Mediate,
        "instance process",
        "test-systemd"
    ),
    syscall!(
        "getrusage",
        98,
        Partial,
        Action::Mediate,
        "virtual task",
        "test-process"
    ),
    syscall!(
        "sysinfo",
        99,
        Partial,
        Action::Mediate,
        "virtual system view",
        "test-systemd"
    ),
    syscall!(
        "times",
        100,
        Partial,
        Action::Mediate,
        "virtual task",
        "test-process"
    ),
    syscall!(
        "getuid",
        102,
        Complete,
        Action::Emulate,
        "virtual credentials",
        "test-systemd"
    ),
    syscall!(
        "getgid",
        104,
        Complete,
        Action::Emulate,
        "virtual credentials",
        "test-systemd"
    ),
    syscall!(
        "setuid",
        105,
        Partial,
        Action::Emulate,
        "virtual credentials only",
        "test-systemd"
    ),
    syscall!(
        "setgid",
        106,
        Partial,
        Action::Emulate,
        "virtual credentials only",
        "test-systemd"
    ),
    syscall!(
        "geteuid",
        107,
        Complete,
        Action::Emulate,
        "virtual credentials",
        "test-systemd"
    ),
    syscall!(
        "getegid",
        108,
        Complete,
        Action::Emulate,
        "virtual credentials",
        "test-systemd"
    ),
    syscall!(
        "setpgid",
        109,
        Partial,
        Action::Emulate,
        "virtual process group",
        "test-systemd"
    ),
    syscall!(
        "getppid",
        110,
        Complete,
        Action::Emulate,
        "virtual identity",
        "test-process"
    ),
    syscall!(
        "getpgrp",
        111,
        Complete,
        Action::Emulate,
        "virtual process group",
        "test-systemd"
    ),
    syscall!(
        "setsid",
        112,
        Partial,
        Action::Emulate,
        "virtual session",
        "test-systemd"
    ),
    syscall!(
        "setreuid",
        113,
        Partial,
        Action::Emulate,
        "virtual credentials only",
        "test-systemd"
    ),
    syscall!(
        "setregid",
        114,
        Partial,
        Action::Emulate,
        "virtual credentials only",
        "test-systemd"
    ),
    syscall!(
        "setgroups",
        116,
        Partial,
        Action::Emulate,
        "virtual credentials only",
        "test-systemd"
    ),
    syscall!(
        "setresuid",
        117,
        Partial,
        Action::Emulate,
        "virtual credentials only",
        "test-systemd"
    ),
    syscall!(
        "setresgid",
        119,
        Partial,
        Action::Emulate,
        "virtual credentials only",
        "test-systemd"
    ),
    syscall!(
        "getpgid",
        121,
        Complete,
        Action::Emulate,
        "virtual process group",
        "test-systemd"
    ),
    syscall!(
        "getsid",
        124,
        Complete,
        Action::Emulate,
        "virtual session",
        "test-systemd"
    ),
    syscall!(
        "capget",
        125,
        Partial,
        Action::Mediate,
        "virtual capability view",
        "test-systemd"
    ),
    syscall!(
        "capset",
        126,
        Partial,
        Action::Mediate,
        "authority reduction only",
        "test-systemd"
    ),
    syscall!(
        "rt_sigtimedwait",
        128,
        Partial,
        Action::Mediate,
        "virtual signal state",
        "test-systemd"
    ),
    syscall!(
        "mknod",
        133,
        Partial,
        Action::Mediate,
        "FIFO only",
        "test-systemd"
    ),
    syscall!(
        "personality",
        135,
        Partial,
        Action::Mediate,
        "bounded personality",
        "test-systemd"
    ),
    syscall!(
        "statfs",
        137,
        Partial,
        Action::Mediate,
        "instance path",
        "test-systemd"
    ),
    syscall!(
        "fstatfs",
        138,
        Partial,
        Action::Mediate,
        "instance descriptor",
        "test-systemd"
    ),
    syscall!(
        "getpriority",
        140,
        Partial,
        Action::Emulate,
        "virtual task",
        "test-systemd"
    ),
    syscall!(
        "setpriority",
        141,
        Partial,
        Action::Emulate,
        "virtual task",
        "test-systemd"
    ),
    syscall!(
        "vhangup",
        153,
        Partial,
        Action::Emulate,
        "virtual console",
        "test-systemd"
    ),
    syscall!(
        "prctl",
        157,
        Partial,
        Action::Mediate,
        "cataloged commands",
        "test-systemd"
    ),
    syscall!(
        "arch_prctl",
        158,
        Partial,
        Action::Mediate,
        "TLS operations",
        "test-systemd"
    ),
    syscall!(
        "sync",
        162,
        Complete,
        Action::Deny(1),
        "host-global filesystem writeback is prohibited",
        "contract-deny-negative"
    ),
    syscall!(
        "mount",
        165,
        Partial,
        Action::Emulate,
        "systemd virtual mount subset",
        "test-systemd"
    ),
    syscall!(
        "umount2",
        166,
        Partial,
        Action::Emulate,
        "systemd virtual unmount subset",
        "test-systemd"
    ),
    syscall!(
        "reboot",
        169,
        Partial,
        Action::Emulate,
        "instance shutdown only",
        "test-systemd"
    ),
    syscall!(
        "gettid",
        186,
        Complete,
        Action::Emulate,
        "virtual identity",
        "test-process"
    ),
    syscall!(
        "fsetxattr",
        190,
        Partial,
        Action::Mediate,
        "instance descriptor",
        "test-systemd"
    ),
    syscall!(
        "fgetxattr",
        193,
        Partial,
        Action::Mediate,
        "instance descriptor",
        "test-systemd"
    ),
    syscall!(
        "flistxattr",
        196,
        Partial,
        Action::Mediate,
        "instance descriptor",
        "test-systemd"
    ),
    syscall!(
        "fremovexattr",
        199,
        Partial,
        Action::Mediate,
        "instance descriptor",
        "test-systemd"
    ),
    syscall!(
        "futex",
        202,
        Partial,
        Action::Mediate,
        "non-PI operations",
        "test-process"
    ),
    syscall!(
        "epoll_create",
        213,
        Partial,
        Action::Mediate,
        "instance descriptors",
        "test-systemd"
    ),
    syscall!(
        "getdents64",
        217,
        Partial,
        Action::Mediate,
        "instance descriptor",
        "test-systemd"
    ),
    syscall!(
        "set_tid_address",
        218,
        Partial,
        Action::Mediate,
        "virtual tid result",
        "test-process"
    ),
    syscall!(
        "clock_gettime",
        228,
        Partial,
        Action::Mediate,
        "read-only time",
        "test-process"
    ),
    syscall!(
        "clock_nanosleep",
        230,
        Partial,
        Action::Mediate,
        "bounded wait",
        "test-process"
    ),
    syscall!(
        "exit_group",
        231,
        Complete,
        Action::Emulate,
        "virtual lifecycle",
        "test-process"
    ),
    syscall!(
        "epoll_wait",
        232,
        Partial,
        Action::Mediate,
        "instance descriptors",
        "test-systemd"
    ),
    syscall!(
        "epoll_ctl",
        233,
        Partial,
        Action::Mediate,
        "instance descriptors",
        "test-systemd"
    ),
    syscall!(
        "waitid",
        247,
        Partial,
        Action::Mediate,
        "virtual child selector",
        "test-process"
    ),
    syscall!(
        "inotify_init",
        253,
        Partial,
        Action::Mediate,
        "instance filesystem",
        "test-systemd"
    ),
    syscall!(
        "inotify_add_watch",
        254,
        Partial,
        Action::Mediate,
        "instance path",
        "test-systemd"
    ),
    syscall!(
        "inotify_rm_watch",
        255,
        Partial,
        Action::Mediate,
        "instance descriptor",
        "test-systemd"
    ),
    syscall!(
        "openat",
        257,
        Partial,
        Action::Mediate,
        "instance path and validated flags",
        "test-native-vfs"
    ),
    syscall!(
        "mkdirat",
        258,
        Partial,
        Action::Mediate,
        "instance path",
        "test-systemd"
    ),
    syscall!(
        "mknodat",
        259,
        Partial,
        Action::Mediate,
        "FIFO only",
        "test-systemd"
    ),
    syscall!(
        "fchownat",
        260,
        Partial,
        Action::Emulate,
        "virtual credentials",
        "test-systemd"
    ),
    syscall!(
        "newfstatat",
        262,
        Partial,
        Action::Mediate,
        "instance path",
        "test-systemd"
    ),
    syscall!(
        "unlinkat",
        263,
        Partial,
        Action::Mediate,
        "instance path",
        "test-systemd"
    ),
    syscall!(
        "renameat",
        264,
        Partial,
        Action::Mediate,
        "instance paths",
        "test-systemd"
    ),
    syscall!(
        "linkat",
        265,
        Partial,
        Action::Mediate,
        "instance paths",
        "test-systemd"
    ),
    syscall!(
        "symlinkat",
        266,
        Partial,
        Action::Mediate,
        "instance paths",
        "test-systemd"
    ),
    syscall!(
        "readlinkat",
        267,
        Partial,
        Action::Mediate,
        "instance path",
        "test-systemd"
    ),
    syscall!(
        "pselect6",
        270,
        Partial,
        Action::Mediate,
        "bounded descriptor set",
        "test-systemd"
    ),
    syscall!(
        "ppoll",
        271,
        Partial,
        Action::Mediate,
        "bounded descriptor set",
        "test-systemd"
    ),
    syscall!(
        "set_robust_list",
        273,
        Partial,
        Action::Mediate,
        "virtual task",
        "test-process"
    ),
    syscall!(
        "utimensat",
        280,
        Partial,
        Action::Mediate,
        "instance path",
        "test-systemd"
    ),
    syscall!(
        "epoll_pwait",
        281,
        Partial,
        Action::Mediate,
        "instance descriptors",
        "test-systemd"
    ),
    syscall!(
        "timerfd_create",
        283,
        Partial,
        Action::Mediate,
        "virtual timer",
        "test-process"
    ),
    syscall!(
        "fallocate",
        285,
        Partial,
        Action::Mediate,
        "instance descriptor",
        "test-systemd"
    ),
    syscall!(
        "timerfd_settime",
        286,
        Partial,
        Action::Mediate,
        "virtual timer",
        "test-process"
    ),
    syscall!(
        "timerfd_gettime",
        287,
        Partial,
        Action::Mediate,
        "virtual timer",
        "test-process"
    ),
    syscall!(
        "accept4",
        288,
        Partial,
        Action::Mediate,
        "ingress policy",
        "test-gate975-network"
    ),
    syscall!(
        "signalfd4",
        289,
        Partial,
        Action::Mediate,
        "virtual signal state",
        "test-systemd"
    ),
    syscall!(
        "eventfd2",
        290,
        Partial,
        Action::Mediate,
        "virtual event state",
        "test-process"
    ),
    syscall!(
        "epoll_create1",
        291,
        Partial,
        Action::Mediate,
        "instance descriptors",
        "test-systemd"
    ),
    syscall!(
        "dup3",
        292,
        Complete,
        Action::Mediate,
        "instance descriptor",
        "test-systemd"
    ),
    syscall!(
        "pipe2",
        293,
        Partial,
        Action::Mediate,
        "validated flags",
        "test-process"
    ),
    syscall!(
        "inotify_init1",
        294,
        Partial,
        Action::Mediate,
        "instance filesystem",
        "test-systemd"
    ),
    syscall!(
        "recvmmsg",
        299,
        Partial,
        Action::Mediate,
        "bounded messages",
        "test-gate975-network"
    ),
    syscall!(
        "prlimit64",
        302,
        Partial,
        Action::Mediate,
        "virtual resource limits",
        "test-systemd"
    ),
    syscall!(
        "syncfs",
        306,
        Complete,
        Action::Deny(1),
        "host-global superblock writeback is prohibited",
        "contract-deny-negative"
    ),
    syscall!(
        "sendmmsg",
        307,
        Partial,
        Action::Mediate,
        "bounded messages",
        "test-gate975-network"
    ),
    syscall!(
        "seccomp",
        317,
        Partial,
        Action::Mediate,
        "authority reduction only",
        "test-systemd"
    ),
    syscall!(
        "getrandom",
        318,
        Partial,
        Action::Mediate,
        "bounded bytes",
        "test-systemd"
    ),
    syscall!(
        "memfd_create",
        319,
        Partial,
        Action::Mediate,
        "instance memory",
        "test-systemd"
    ),
    syscall!(
        "statx",
        332,
        Partial,
        Action::Mediate,
        "instance path",
        "test-native-vfs"
    ),
    syscall!(
        "rseq",
        334,
        Partial,
        Action::Mediate,
        "virtual task",
        "test-process"
    ),
    syscall!(
        "pidfd_send_signal",
        424,
        Partial,
        Action::Mediate,
        "virtual task selector",
        "test-process"
    ),
    syscall!(
        "pidfd_open",
        434,
        Partial,
        Action::Mediate,
        "virtual task selector",
        "test-process"
    ),
    syscall!(
        "clone3",
        435,
        Partial,
        Action::Mediate,
        "validated process/thread flags",
        "test-process"
    ),
    syscall!(
        "close_range",
        436,
        Partial,
        Action::Mediate,
        "bounded instance descriptors",
        "test-systemd"
    ),
    syscall!(
        "faccessat2",
        439,
        Partial,
        Action::Mediate,
        "instance path",
        "test-native-vfs"
    ),
    syscall!(
        "epoll_pwait2",
        441,
        Partial,
        Action::Mediate,
        "instance descriptors",
        "test-systemd"
    ),
    syscall!(
        "fchmodat2",
        452,
        Partial,
        Action::Mediate,
        "instance path and bounded mode",
        "test-systemd"
    ),
    operation!(
        "ioctl.tty.get_winsize",
        Ioctl,
        Partial,
        Action::Emulate,
        "virtual console",
        "test-devices",
        "other tty ioctls denied"
    ),
    operation!(
        "network.inet.tcp.bind",
        Network,
        Partial,
        Action::Mediate,
        "ingress policy and translation",
        "test-gate975-network",
        "host-shared backend"
    ),
    operation!(
        "network.inet.tcp.connect",
        Network,
        Partial,
        Action::Mediate,
        "egress policy",
        "test-gate975-network",
        "host-shared backend"
    ),
    operation!(
        "network.inet.udp.bind",
        Network,
        Partial,
        Action::Mediate,
        "ingress policy and translation",
        "test-gate975-network",
        "host-shared backend"
    ),
    operation!(
        "network.inet.udp.connect",
        Network,
        Partial,
        Action::Mediate,
        "egress policy",
        "test-gate975-network",
        "host-shared backend"
    ),
    operation!(
        "device.console.read",
        Device,
        Partial,
        Action::Mediate,
        "assigned console",
        "test-devices",
        "bootstrap console"
    ),
    operation!(
        "device.console.write",
        Device,
        Partial,
        Action::Mediate,
        "assigned console",
        "test-devices",
        "bootstrap console"
    ),
    operation!(
        "filesystem.path.read",
        Filesystem,
        Partial,
        Action::Mediate,
        "instance root only",
        "test-native-vfs",
        "subset of Linux VFS"
    ),
    operation!(
        "filesystem.path.write",
        Filesystem,
        Partial,
        Action::Mediate,
        "instance overlay only",
        "test-systemd",
        "subset of Linux VFS"
    ),
    operation!(
        "proc.process.read",
        Proc,
        Partial,
        Action::Emulate,
        "virtual tasks only",
        "test-kernel-views",
        "synthetic subset"
    ),
    operation!(
        "proc.system.read",
        Proc,
        Partial,
        Action::Emulate,
        "virtual system values",
        "test-kernel-views",
        "synthetic subset"
    ),
    operation!(
        "sys.device.read",
        Sys,
        Partial,
        Action::Emulate,
        "assigned devices only",
        "test-kernel-views",
        "synthetic subset"
    ),
    operation!(
        "cgroup.virtual.manage",
        Cgroup,
        Partial,
        Action::Emulate,
        "instance hierarchy only",
        "test-kernel-views",
        "synthetic cgroup v2 subset"
    ),
    operation!(
        "credential.virtual.set",
        Credential,
        Partial,
        Action::Emulate,
        "no host privilege increase",
        "test-systemd",
        "virtual credentials"
    ),
    operation!(
        "signal.virtual.deliver",
        Signal,
        Partial,
        Action::Mediate,
        "virtual task selector",
        "test-process",
        "supported signal subset"
    ),
    operation!(
        "time.clock.read",
        Time,
        Partial,
        Action::Mediate,
        "read-only",
        "test-process",
        "host clock source"
    ),
    operation!(
        "memory.virtual.manage",
        Memory,
        Partial,
        Action::Mediate,
        "W^X",
        "test-runtime",
        "host VM backing"
    ),
    operation!(
        "device.mmio.direct",
        Device,
        Denied,
        Action::Deny(1),
        "never exposed to an instance",
        "contract-deny-negative",
        "direct hardware authority is prohibited"
    ),
    operation!(
        "network.packet.raw",
        Network,
        Planned,
        Action::Deny(38),
        "not admitted by catalog version 1",
        "catalog-planned-deny",
        "future design requires a mediated packet contract"
    ),
    operation!(
        "device.dma.direct",
        Device,
        OutOfScope,
        Action::Deny(1),
        "never exposed to an instance",
        "catalog-out-of-scope-deny",
        "userspace Ginux does not own host DMA programming"
    ),
];

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ContractError {
    UnknownProfile,
    UnknownTemplate,
    InvalidSelector,
    UnmatchedSelector,
    TooManyOperations,
    DuplicateOperation,
    UnsupportedPromotion,
    UnknownCatalog,
}

impl fmt::Display for ContractError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::UnknownProfile => "unknown-contract-profile",
            Self::UnknownTemplate => "unknown-contract-template",
            Self::InvalidSelector => "invalid-contract-selector",
            Self::UnmatchedSelector => "unmatched-contract-selector",
            Self::TooManyOperations => "contract-operation-capacity",
            Self::DuplicateOperation => "duplicate-catalog-operation",
            Self::UnsupportedPromotion => "unsupported-contract-promotion",
            Self::UnknownCatalog => "unsupported-contract-catalog",
        })
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Provenance {
    DefaultDeny,
    BaseProfile,
    Template,
    InstanceAllow,
    InstanceDeny,
    RecipeAllow,
    RecipeDeny,
    ExactAllow,
    ExactDeny,
}

impl Provenance {
    pub const fn name(self) -> &'static str {
        match self {
            Self::DefaultDeny => "default-deny",
            Self::BaseProfile => "base-profile",
            Self::Template => "template",
            Self::InstanceAllow => "instance-allow",
            Self::InstanceDeny => "instance-deny",
            Self::RecipeAllow => "recipe-allow",
            Self::RecipeDeny => "recipe-deny",
            Self::ExactAllow => "exact-allow",
            Self::ExactDeny => "exact-deny",
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AccessVerb {
    Read,
    Write,
    Execute,
    Connect,
    Listen,
    Process,
    System,
}

impl AccessVerb {
    pub const fn name(self) -> &'static str {
        match self {
            Self::Read => "read",
            Self::Write => "write",
            Self::Execute => "execute",
            Self::Connect => "connect",
            Self::Listen => "listen",
            Self::Process => "process",
            Self::System => "system",
        }
    }
}

#[derive(Clone, Copy)]
pub struct Recipe<'a> {
    pub allow: &'a [&'a [u8]],
    pub deny_all: &'a [&'a [u8]],
    pub read: &'a [&'a [u8]],
    pub write: &'a [&'a [u8]],
    pub execute: &'a [&'a [u8]],
    pub connect: &'a [&'a [u8]],
    pub listen: &'a [&'a [u8]],
    pub process: &'a [&'a [u8]],
    pub system: &'a [&'a [u8]],
    pub deny: &'a [&'a [u8]],
    pub syscall_allow: &'a [&'a [u8]],
    pub syscall_deny: &'a [&'a [u8]],
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct EffectiveRule {
    pub operation: &'static Operation,
    pub action: Action,
    pub provenance: Provenance,
    pub source: &'static str,
    pub source_rule: u16,
}

const EMPTY_OPERATION: Operation = Operation {
    id: "",
    kind: Kind::Syscall,
    abi_number: None,
    status: Status::Denied,
    action: Action::Deny(38),
    direct_safe: false,
    constraint: "",
    evidence: "",
    limitation: "",
};

const EMPTY_RULE: EffectiveRule = EffectiveRule {
    operation: &EMPTY_OPERATION,
    action: Action::Deny(38),
    provenance: Provenance::DefaultDeny,
    source: "default-deny",
    source_rule: 0,
};

const SYSCALL_RULE_SLOTS: usize = 512;
const NO_SYSCALL_RULE: u16 = u16::MAX;

#[derive(Clone, Copy)]
pub struct EffectiveContract {
    catalog_version: u32,
    rules: [EffectiveRule; MAX_OPERATIONS],
    syscall_rules: [u16; SYSCALL_RULE_SLOTS],
    len: usize,
    digest: [u8; DIGEST_HEX_BYTES],
}

impl EffectiveContract {
    pub const fn empty() -> Self {
        Self {
            catalog_version: CATALOG_VERSION,
            rules: [EMPTY_RULE; MAX_OPERATIONS],
            syscall_rules: [NO_SYSCALL_RULE; SYSCALL_RULE_SLOTS],
            len: 0,
            digest: [0; DIGEST_HEX_BYTES],
        }
    }

    pub const fn catalog_version(&self) -> u32 {
        self.catalog_version
    }

    pub fn rules(&self) -> &[EffectiveRule] {
        &self.rules[..self.len]
    }

    pub const fn digest(&self) -> &[u8; DIGEST_HEX_BYTES] {
        &self.digest
    }

    pub fn syscall_action(&self, number: u64) -> Action {
        self.syscall_rule(number)
            .map(|rule| rule.action)
            .unwrap_or(Action::Deny(38))
    }

    pub fn syscall_rule(&self, number: u64) -> Option<&EffectiveRule> {
        if let Ok(number) = usize::try_from(number) {
            if let Some(index) = self.syscall_rules.get(number).copied() {
                if index != NO_SYSCALL_RULE {
                    return self.rules.get(usize::from(index));
                }
            }
        }
        self.rules()
            .iter()
            .find(|rule| rule.operation.abi_number == Some(number))
    }

    pub fn operation_rule(&self, id: &str) -> Option<&EffectiveRule> {
        self.rules().iter().find(|rule| rule.operation.id == id)
    }
    /// The rule that decides a syscall at runtime. A denial of its semantic
    /// operation wins, unless the operation is merely not granted and the
    /// syscall is explicitly denied; otherwise the syscall's own rule decides,
    /// so a semantic allowance cannot grant a syscall the contract does not
    /// list or denies.
    ///
    /// A timer is a signal the caller sends itself later, so the timer calls
    /// are decided as signal delivery, not as a clock read, where the catalog
    /// has them. Where it has not, they stay unknown.
    pub fn runtime_rule(&self, number: u64, semantic: Option<&str>) -> Option<&EffectiveRule> {
        let syscall = self.syscall_rule(number);
        let semantic = match number {
            222..=224 | 226 if syscall.is_some() => Some("signal.virtual.deliver"),
            _ => semantic,
        };
        let explicit_deny = |rule: &EffectiveRule| {
            matches!(rule.action, Action::Deny(_)) && rule.provenance != Provenance::DefaultDeny
        };
        match semantic
            .and_then(|id| self.operation_rule(id))
            .filter(|rule| matches!(rule.action, Action::Deny(_)))
        {
            Some(rule)
                if rule.provenance == Provenance::DefaultDeny
                    && syscall.is_some_and(explicit_deny) =>
            {
                syscall
            }
            Some(rule) => Some(rule),
            None => syscall,
        }
    }

    fn index_syscalls(&mut self) {
        for index in 0..self.len {
            let Some(number) = self.rules[index].operation.abi_number else {
                continue;
            };
            let Ok(number) = usize::try_from(number) else {
                continue;
            };
            if let Some(slot) = self.syscall_rules.get_mut(number) {
                *slot = index as u16;
            }
        }
    }
}

/// The `ioctl` request that opens a bulk archive import stream on an owned
/// directory descriptor: `_IOW('G', 1, struct { u32 flags; u32 reserved[3]; })`.
/// It is a filesystem write and is decided as one. See `docs/archive-import.md`.
pub const ARCHIVE_IMPORT_REQUEST: u32 = 0x4010_4701;

/// The semantic operation of a syscall whose number alone decides it (for
/// ioctl, together with its request). Path- and descriptor-dependent
/// operations are classified by the lane that can inspect them.
pub const fn syscall_semantic_operation(number: u64, request: u64) -> Option<&'static str> {
    match number {
        // The kernel reads an ioctl request as a 32-bit value.
        16 if request as u32 == 0x5413 => Some("ioctl.tty.get_winsize"),
        16 if request as u32 == ARCHIVE_IMPORT_REQUEST => Some("filesystem.path.write"),
        9..=12 | 25 | 28 => Some("memory.virtual.manage"),
        13..=15 | 62 | 127..=130 | 200 | 234 | 289 | 424 => Some("signal.virtual.deliver"),
        96 | 228 | 229 => Some("time.clock.read"),
        105 | 106 | 113 | 114 | 116 | 117 | 119 | 122 | 123 => Some("credential.virtual.set"),
        _ => None,
    }
}

/// The filesystem family of a configured catalog-1002 file call whose
/// number alone decides it, as its plain counterpart is decided: the
/// vectored and advisory reads (`preadv`, `preadv2`, `readahead`,
/// `fadvise64`) as `pread64`, the xattr reads and lists as `stat`, and the
/// xattr changes as `chmod`. Configured launch only; native policy keeps
/// [`syscall_semantic_operation`]. `sendfile` and `copy_file_range` are
/// decided by their descriptors and are not listed here.
pub const fn configured_semantic_operation(number: u64) -> Option<&'static str> {
    match number {
        187 | 191..=196 | 221 | 295 | 327 => Some("filesystem.path.read"),
        188..=190 | 197..=199 => Some("filesystem.path.write"),
        _ => None,
    }
}

fn catalog_operations(version: u32) -> impl Iterator<Item = &'static Operation> {
    CATALOG.iter().chain(
        if version == CONFIGURED_CATALOG_VERSION {
            CONFIGURED_OPERATIONS
        } else {
            &[]
        }
        .iter(),
    )
}

pub fn validate_catalog() -> Result<(), ContractError> {
    if CATALOG.len() + CONFIGURED_OPERATIONS.len() > MAX_OPERATIONS {
        return Err(ContractError::TooManyOperations);
    }
    for (index, operation) in catalog_operations(CONFIGURED_CATALOG_VERSION).enumerate() {
        if catalog_operations(CONFIGURED_CATALOG_VERSION)
            .take(index)
            .any(|existing| {
                existing.id == operation.id
                    || (operation.abi_number.is_some()
                        && existing.abi_number == operation.abi_number)
            })
        {
            return Err(ContractError::DuplicateOperation);
        }
    }
    Ok(())
}

pub fn resolve(
    profile: &[u8],
    templates: &[&[u8]],
    allow: &[&[u8]],
    deny: &[&[u8]],
) -> Result<EffectiveContract, ContractError> {
    validate_catalog()?;
    let catalog = if profile == b"configured-balanced-v2" {
        CONFIGURED_CATALOG_VERSION
    } else {
        CATALOG_VERSION
    };
    let mut effective = EffectiveContract::empty();
    effective.catalog_version = catalog;
    for operation in catalog_operations(catalog) {
        effective.rules[effective.len] = EffectiveRule {
            operation,
            action: Action::Deny(38),
            provenance: Provenance::DefaultDeny,
            source: "default-deny",
            source_rule: 0,
        };
        effective.len += 1;
    }
    effective.index_syscalls();
    apply_profile(&mut effective, profile)?;
    for template in templates {
        apply_template(&mut effective, template)?;
    }
    for selector in allow {
        apply_selector(
            &mut effective,
            selector,
            None,
            Provenance::InstanceAllow,
            "instance-allow",
        )?;
    }
    for selector in deny {
        apply_selector(
            &mut effective,
            selector,
            Some(Action::Deny(1)),
            Provenance::InstanceDeny,
            "instance-deny",
        )?;
    }
    effective.digest = contract_digest(&effective);
    Ok(effective)
}

pub fn resolve_recipe(recipe: Recipe<'_>) -> Result<EffectiveContract, ContractError> {
    resolve_recipe_catalog(CATALOG_VERSION, recipe)
}

pub fn resolve_recipe_catalog(
    catalog: u32,
    recipe: Recipe<'_>,
) -> Result<EffectiveContract, ContractError> {
    if !matches!(catalog, CATALOG_VERSION | CONFIGURED_CATALOG_VERSION) {
        return Err(ContractError::UnknownCatalog);
    }
    validate_catalog()?;
    let mut effective = EffectiveContract::empty();
    effective.catalog_version = catalog;
    for operation in catalog_operations(catalog) {
        effective.rules[effective.len] = EffectiveRule {
            operation,
            action: Action::Deny(38),
            provenance: Provenance::DefaultDeny,
            source: "default-deny",
            source_rule: 0,
        };
        effective.len += 1;
    }
    effective.index_syscalls();
    for (verb, selectors) in [
        (AccessVerb::Read, recipe.read),
        (AccessVerb::Write, recipe.write),
        (AccessVerb::Execute, recipe.execute),
        (AccessVerb::Connect, recipe.connect),
        (AccessVerb::Listen, recipe.listen),
        (AccessVerb::Process, recipe.process),
        (AccessVerb::System, recipe.system),
    ] {
        for (index, selector) in selectors.iter().enumerate() {
            apply_recipe_selector(&mut effective, verb, selector, index, false)?;
        }
    }
    for (index, selector) in recipe.allow.iter().enumerate() {
        apply_exact_selector(&mut effective, selector, index, false)?;
    }
    for (index, selector) in recipe.syscall_allow.iter().enumerate() {
        apply_exact_selector(&mut effective, selector, index, false)?;
    }
    for (index, selector) in recipe.deny.iter().enumerate() {
        apply_recipe_deny(&mut effective, selector, index, Provenance::RecipeDeny)?;
    }
    for (index, selector) in recipe.deny_all.iter().enumerate() {
        apply_exact_selector(&mut effective, selector, index, true)?;
    }
    for (index, selector) in recipe.syscall_deny.iter().enumerate() {
        apply_exact_selector(&mut effective, selector, index, true)?;
    }
    effective.digest = contract_digest(&effective);
    Ok(effective)
}

fn apply_recipe_selector(
    effective: &mut EffectiveContract,
    verb: AccessVerb,
    selector: &[u8],
    index: usize,
    deny: bool,
) -> Result<(), ContractError> {
    validate_resource_selector(selector)?;
    let mut matched = 0usize;
    let mut unsupported = 0usize;
    for rule in &mut effective.rules[..effective.len] {
        if resource_selector_matches(selector, rule.operation.id.as_bytes())
            && operation_access(rule.operation) == verb
        {
            if !deny && !matches!(rule.operation.status, Status::Complete | Status::Partial) {
                unsupported += 1;
                continue;
            }
            matched += 1;
            rule.action = if deny {
                Action::Deny(1)
            } else {
                rule.operation.action
            };
            rule.provenance = if deny {
                Provenance::RecipeDeny
            } else {
                Provenance::RecipeAllow
            };
            rule.source = verb.name();
            rule.source_rule = index as u16;
        }
    }
    if matched == 0 {
        return Err(if unsupported != 0 {
            ContractError::UnsupportedPromotion
        } else {
            ContractError::UnmatchedSelector
        });
    }
    Ok(())
}

fn apply_recipe_deny(
    effective: &mut EffectiveContract,
    selector: &[u8],
    index: usize,
    provenance: Provenance,
) -> Result<(), ContractError> {
    validate_resource_selector(selector)?;
    let mut matched = 0usize;
    for rule in &mut effective.rules[..effective.len] {
        if resource_selector_matches(selector, rule.operation.id.as_bytes()) {
            matched += 1;
            rule.action = Action::Deny(1);
            rule.provenance = provenance;
            rule.source = "deny";
            rule.source_rule = index as u16;
        }
    }
    if matched == 0 {
        return Err(ContractError::UnmatchedSelector);
    }
    Ok(())
}

fn apply_exact_selector(
    effective: &mut EffectiveContract,
    selector: &[u8],
    index: usize,
    deny: bool,
) -> Result<(), ContractError> {
    validate_selector(selector)?;
    let mut matched = 0usize;
    let mut unsupported = 0usize;
    for rule in &mut effective.rules[..effective.len] {
        if !selector_matches(selector, rule.operation.id.as_bytes()) {
            continue;
        }
        if !deny && !matches!(rule.operation.status, Status::Complete | Status::Partial) {
            unsupported += 1;
            continue;
        }
        matched += 1;
        rule.action = if deny {
            Action::Deny(1)
        } else {
            rule.operation.action
        };
        rule.provenance = if deny {
            Provenance::ExactDeny
        } else {
            Provenance::ExactAllow
        };
        rule.source = if deny { "exact-deny" } else { "exact-allow" };
        rule.source_rule = index as u16;
    }
    if matched == 0 {
        return Err(if unsupported != 0 {
            ContractError::UnsupportedPromotion
        } else {
            ContractError::UnmatchedSelector
        });
    }
    Ok(())
}

pub fn validate_resource_selector(selector: &[u8]) -> Result<(), ContractError> {
    if selector.is_empty()
        || selector[0] == b'.'
        || selector[selector.len() - 1] == b'.'
        || selector.windows(2).any(|pair| pair == b"..")
        || selector.iter().any(|byte| {
            !byte.is_ascii_lowercase()
                && !byte.is_ascii_digit()
                && !matches!(*byte, b'.' | b'_' | b'-' | b'*')
        })
    {
        return Err(ContractError::InvalidSelector);
    }
    for component in selector.split(|byte| *byte == b'.') {
        if component.contains(&b'*') && component != b"*" && component != b"**" {
            return Err(ContractError::InvalidSelector);
        }
    }
    Ok(())
}

pub fn resource_selector_matches(selector: &[u8], operation: &[u8]) -> bool {
    resource_components_match(selector, operation, true)
}

fn resource_components_match(pattern: &[u8], value: &[u8], first: bool) -> bool {
    let (pattern_head, pattern_tail) = split_component(pattern);
    let (value_head, value_tail) = split_component(value);
    if pattern_head == b"**" {
        if pattern_tail.is_empty() {
            return true;
        }
        return resource_components_match(pattern_tail, value, false)
            || (!value_tail.is_empty() && resource_components_match(pattern, value_tail, false));
    }
    if value_head.is_empty() {
        return false;
    }
    let head_matches = pattern_head == b"*"
        || pattern_head == value_head
        || (first && pattern_head == b"fs" && value_head == b"filesystem")
        || (first && pattern_head == b"dev" && value_head == b"device");
    head_matches
        && if pattern_tail.is_empty() {
            value_tail.is_empty()
        } else {
            !value_tail.is_empty() && resource_components_match(pattern_tail, value_tail, false)
        }
}

fn split_component(value: &[u8]) -> (&[u8], &[u8]) {
    match value.iter().position(|byte| *byte == b'.') {
        Some(index) => (&value[..index], &value[index + 1..]),
        None => (value, &[]),
    }
}

pub fn operation_access(operation: &Operation) -> AccessVerb {
    let id = operation.id.as_bytes();
    if operation.kind == Kind::Proc
        || operation.kind == Kind::Sys
        || id.ends_with(b".read")
        || id.starts_with(b"syscall.read")
        || id.starts_with(b"syscall.pread")
        || id.starts_with(b"syscall.stat")
        || id.starts_with(b"syscall.fstat")
        || id.starts_with(b"syscall.newfstat")
        || id.starts_with(b"syscall.getdents")
        || id.starts_with(b"syscall.access")
        || id.starts_with(b"syscall.faccess")
    {
        AccessVerb::Read
    } else if id.ends_with(b".write")
        || id.starts_with(b"syscall.write")
        || id.starts_with(b"syscall.pwrite")
        || id.starts_with(b"syscall.truncate")
        || id.starts_with(b"syscall.ftruncate")
        || id.starts_with(b"syscall.mkdir")
        || id.starts_with(b"syscall.unlink")
        || id.starts_with(b"syscall.rename")
        || id.starts_with(b"syscall.link")
        || id.starts_with(b"syscall.symlink")
        || id.starts_with(b"syscall.chmod")
        || id.starts_with(b"syscall.fchmod")
        || id.starts_with(b"syscall.fallocate")
        || id.starts_with(b"syscall.fsync")
        || id.starts_with(b"syscall.fdatasync")
        || id.starts_with(b"syscall.syncfs")
    {
        AccessVerb::Write
    } else if id == b"syscall.execve" {
        AccessVerb::Execute
    } else if id.ends_with(b".connect")
        || id.starts_with(b"syscall.connect")
        || id.starts_with(b"syscall.send")
        || id.starts_with(b"syscall.recv")
        || id.starts_with(b"syscall.getsock")
        || id.starts_with(b"syscall.getpeer")
        || id.starts_with(b"syscall.setsock")
        || id.starts_with(b"syscall.shutdown")
    {
        AccessVerb::Connect
    } else if id.ends_with(b".bind")
        || id == b"syscall.bind"
        || id == b"syscall.listen"
        || id.starts_with(b"syscall.accept")
    {
        AccessVerb::Listen
    } else if operation.kind == Kind::Signal
        || operation.kind == Kind::Credential
        || id.starts_with(b"syscall.clone")
        || id == b"syscall.fork"
        || id == b"syscall.vfork"
        || id.starts_with(b"syscall.wait")
        || id.starts_with(b"syscall.kill")
        || id.starts_with(b"syscall.pidfd")
        || id.starts_with(b"syscall.rt_sig")
    {
        AccessVerb::Process
    } else {
        AccessVerb::System
    }
}

fn apply_profile(effective: &mut EffectiveContract, profile: &[u8]) -> Result<(), ContractError> {
    match profile {
        b"minimal-v1" | b"strict-v1" => {
            for selector in [
                b"syscall.getpid".as_slice(),
                b"syscall.getppid".as_slice(),
                b"syscall.gettid".as_slice(),
                b"syscall.write".as_slice(),
                b"syscall.exit".as_slice(),
                b"syscall.exit_group".as_slice(),
            ] {
                apply_selector(
                    effective,
                    selector,
                    None,
                    Provenance::BaseProfile,
                    if profile == b"strict-v1" {
                        "strict-v1"
                    } else {
                        "minimal-v1"
                    },
                )?;
            }
        }
        b"gate5-balanced-v1" | b"gate9-systemd-v1" | b"configured-balanced-v2" => {
            let source = if profile == b"gate5-balanced-v1" {
                "gate5-balanced-v1"
            } else if profile == b"configured-balanced-v2" {
                "configured-balanced-v2"
            } else {
                "gate9-systemd-v1"
            };
            for rule in &mut effective.rules[..effective.len] {
                if rule.operation.status != Status::Denied {
                    rule.action = rule.operation.action;
                    rule.provenance = Provenance::BaseProfile;
                    rule.source = source;
                }
            }
        }
        _ => return Err(ContractError::UnknownProfile),
    }
    Ok(())
}

fn apply_template(effective: &mut EffectiveContract, template: &[u8]) -> Result<(), ContractError> {
    let selectors: &[&[u8]] = match template {
        b"network-client-v1" => &[
            b"syscall.socket",
            b"syscall.connect",
            b"syscall.send*",
            b"syscall.recv*",
            b"syscall.getsock*",
            b"syscall.getpeername",
            b"syscall.setsockopt",
            b"network.inet.*.connect",
        ],
        b"read-only-time-v1" => &[b"syscall.clock_*", b"time.clock.read"],
        b"virtual-kernel-views-v1" => &[b"proc.*", b"sys.*", b"cgroup.*"],
        _ => return Err(ContractError::UnknownTemplate),
    };
    let source = match template {
        b"network-client-v1" => "network-client-v1",
        b"read-only-time-v1" => "read-only-time-v1",
        b"virtual-kernel-views-v1" => "virtual-kernel-views-v1",
        _ => return Err(ContractError::UnknownTemplate),
    };
    for selector in selectors {
        apply_selector(effective, selector, None, Provenance::Template, source)?;
    }
    Ok(())
}

fn apply_selector(
    effective: &mut EffectiveContract,
    selector: &[u8],
    forced: Option<Action>,
    provenance: Provenance,
    source: &'static str,
) -> Result<(), ContractError> {
    validate_selector(selector)?;
    let exact = !selector.contains(&b'*');
    let mut matches = 0;
    for rule in &mut effective.rules[..effective.len] {
        if selector_matches(selector, rule.operation.id.as_bytes()) {
            matches += 1;
            rule.action = forced.unwrap_or(rule.operation.action);
            rule.provenance = provenance;
            rule.source = source;
        }
    }
    if matches == 0 {
        return Err(ContractError::UnmatchedSelector);
    }
    if exact && matches != 1 {
        return Err(ContractError::InvalidSelector);
    }
    Ok(())
}

pub fn validate_selector(selector: &[u8]) -> Result<(), ContractError> {
    if selector.is_empty()
        || selector[0] == b'.'
        || selector[selector.len() - 1] == b'.'
        || selector.windows(2).any(|pair| pair == b"..")
        || selector.iter().any(|byte| {
            !byte.is_ascii_lowercase()
                && !byte.is_ascii_digit()
                && !matches!(*byte, b'.' | b'_' | b'-' | b'*')
        })
    {
        return Err(ContractError::InvalidSelector);
    }
    let stars = selector.iter().filter(|byte| **byte == b'*').count();
    if stars > 1 {
        return Err(ContractError::InvalidSelector);
    }
    Ok(())
}

pub fn selector_matches(selector: &[u8], operation: &[u8]) -> bool {
    let Some(star) = selector.iter().position(|byte| *byte == b'*') else {
        return selector == operation;
    };
    let prefix = &selector[..star];
    let suffix = &selector[star + 1..];
    operation.len() >= prefix.len() + suffix.len()
        && operation.starts_with(prefix)
        && operation.ends_with(suffix)
}

fn contract_digest(contract: &EffectiveContract) -> [u8; DIGEST_HEX_BYTES] {
    // FNV-1a is used only as a stable identity, not as a trust primitive. The
    // catalog and normalized configuration remain the authoritative inputs.
    let mut hash = 0xcbf29ce484222325u64;
    hash = hash_bytes(hash, &contract.catalog_version.to_le_bytes());
    for rule in contract.rules() {
        hash = hash_bytes(hash, rule.operation.id.as_bytes());
        hash = hash_bytes(hash, &[rule.operation.direct_safe as u8]);
        hash = hash_bytes(hash, rule.action.name().as_bytes());
        hash = hash_bytes(hash, rule.provenance.name().as_bytes());
        hash = hash_bytes(hash, rule.source.as_bytes());
        hash = hash_bytes(hash, &rule.source_rule.to_le_bytes());
    }
    let mut digest = [b'0'; DIGEST_HEX_BYTES];
    // Four independently salted FNV lanes produce a fixed 256-bit identity.
    for lane in 0usize..4 {
        let value = hash_bytes(
            hash ^ (lane as u64).wrapping_mul(0x9e3779b97f4a7c15),
            &[lane as u8],
        );
        for nibble in 0..16 {
            let shift = (15 - nibble) * 4;
            digest[lane * 16 + nibble] = b"0123456789abcdef"[((value >> shift) & 0xf) as usize];
        }
    }
    digest
}

const fn hash_bytes(mut hash: u64, bytes: &[u8]) -> u64 {
    let mut index = 0;
    while index < bytes.len() {
        hash ^= bytes[index] as u64;
        hash = hash.wrapping_mul(0x100000001b3);
        index += 1;
    }
    hash
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn configured_catalog_requires_an_explicit_opt_in() {
        let original = resolve(b"gate5-balanced-v1", &[], &[], &[]).unwrap();
        let configured = resolve(b"configured-balanced-v2", &[], &[], &[]).unwrap();
        assert_eq!(original.catalog_version(), CATALOG_VERSION);
        assert_eq!(configured.catalog_version(), CONFIGURED_CATALOG_VERSION);
        assert_ne!(original.digest(), configured.digest());
        for operation in CONFIGURED_OPERATIONS {
            let number = operation.abi_number.unwrap();
            assert!(original.syscall_rule(number).is_none());
            // Catalog 2 default-denies the addition. The shared mode-3
            // dispatch table may carry an arm for it because configured
            // launch needs one, but the contract denial is applied before
            // dispatch, so only catalog 1002 admits it.
            assert_eq!(original.syscall_action(number), Action::Deny(38));
            assert_eq!(configured.syscall_action(number), Action::Mediate);
        }
        for (old, new) in original.rules().iter().zip(configured.rules()) {
            assert_eq!(old.operation.id, new.operation.id);
            assert_eq!(old.action, new.action);
        }
        assert_eq!(
            resolve(b"gate5-balanced-v1", &[], &[b"syscall.nanosleep"], &[]).err(),
            Some(ContractError::UnmatchedSelector)
        );
    }

    #[test]
    fn runtime_rule_keeps_semantic_and_syscall_denials() {
        let semantic =
            resolve(b"gate5-balanced-v1", &[], &[], &[b"filesystem.path.write"]).unwrap();
        let rule = semantic
            .runtime_rule(2, Some("filesystem.path.write"))
            .unwrap();
        assert_eq!(rule.action, Action::Deny(1));
        assert_eq!(rule.provenance, Provenance::InstanceDeny);
        assert_eq!(rule.operation.id, "filesystem.path.write");
        let syscall = resolve(b"gate5-balanced-v1", &[], &[], &[b"syscall.open"]).unwrap();
        assert_eq!(
            syscall
                .runtime_rule(2, Some("filesystem.path.write"))
                .unwrap()
                .action,
            Action::Deny(1)
        );
        assert!(syscall
            .runtime_rule(999, Some("filesystem.path.write"))
            .is_none());
        let minimal = resolve(b"minimal-v1", &[], &[b"filesystem.path.read"], &[]).unwrap();
        assert_eq!(
            minimal
                .runtime_rule(2, Some("filesystem.path.read"))
                .unwrap()
                .action,
            Action::Deny(38)
        );
        // An explicit syscall denial wins over a family that is only not
        // granted, so the operator's rule decides and is audited.
        let write = resolve(b"minimal-v1", &[], &[], &[b"syscall.write"]).unwrap();
        let rule = write.runtime_rule(1, Some("device.console.write")).unwrap();
        assert_eq!(rule.action, Action::Deny(1));
        assert_eq!(rule.operation.id, "syscall.write");
    }

    #[test]
    fn configured_build_calls_keep_explicit_denials() {
        let denied = resolve(
            b"configured-balanced-v2",
            &[],
            &[],
            &[b"filesystem.path.write", b"syscall.splice"],
        )
        .unwrap();
        for number in [90, 91, 268, 452] {
            let rule = denied
                .runtime_rule(number, Some("filesystem.path.write"))
                .unwrap();
            assert_eq!(rule.action, Action::Deny(1), "syscall {number}");
            assert_eq!(rule.provenance, Provenance::InstanceDeny);
        }
        assert_eq!(denied.syscall_action(275), Action::Deny(1));
        let exact = resolve(b"configured-balanced-v2", &[], &[], &[b"syscall.fchmodat"]).unwrap();
        assert_eq!(
            exact
                .runtime_rule(268, Some("filesystem.path.write"))
                .unwrap()
                .action,
            Action::Deny(1)
        );
    }

    #[test]
    fn host_global_sync_is_deliberately_denied() {
        let contract = resolve(b"gate9-systemd-v1", &[], &[b"syscall.*"], &[]).unwrap();
        for number in [162, 306] {
            let rule = contract.runtime_rule(number, None).unwrap();
            assert_eq!(rule.action, Action::Deny(1), "syscall {number}");
        }
    }

    #[test]
    fn syscall_semantic_operations_are_catalogued() {
        for number in 0..512 {
            for request in [0, 0x5413, ARCHIVE_IMPORT_REQUEST as u64] {
                if let Some(id) = syscall_semantic_operation(number, request) {
                    assert!(CATALOG.iter().any(|operation| operation.id == id), "{id}");
                }
            }
        }
        assert_eq!(syscall_semantic_operation(16, 0), None);
        assert_eq!(
            syscall_semantic_operation(16, (1 << 32) | 0x5413),
            Some("ioctl.tty.get_winsize")
        );
        assert_eq!(
            syscall_semantic_operation(16, (1 << 32) | ARCHIVE_IMPORT_REQUEST as u64),
            Some("filesystem.path.write")
        );
        assert_eq!(syscall_semantic_operation(0, 0), None);
        // mremap, madvise, rt_sigreturn (which installs a signal mask),
        // pidfd_send_signal, setreuid and setregid belong to the family their
        // syscall acts on, so its denial covers them.
        for (number, id) in [
            (25, "memory.virtual.manage"),
            (28, "memory.virtual.manage"),
            (15, "signal.virtual.deliver"),
            (424, "signal.virtual.deliver"),
            (200, "signal.virtual.deliver"),
            (234, "signal.virtual.deliver"),
            (130, "signal.virtual.deliver"),
            (113, "credential.virtual.set"),
            (114, "credential.virtual.set"),
        ] {
            assert_eq!(syscall_semantic_operation(number, 0), Some(id));
        }
    }

    #[test]
    fn timers_and_sigsuspend_need_the_signal_grant() {
        // Granted as syscalls only, they stay unavailable; a denied family
        // or a denied call is refused as policy.
        let resolved = |allow: &[&[u8]], deny: &[&[u8]]| {
            resolve_recipe_catalog(
                CONFIGURED_CATALOG_VERSION,
                Recipe {
                    allow,
                    deny_all: deny,
                    read: &[],
                    write: &[],
                    execute: &[],
                    connect: &[],
                    listen: &[],
                    process: &[],
                    system: &[],
                    deny: &[],
                    syscall_allow: &[],
                    syscall_deny: &[],
                },
            )
            .unwrap()
        };
        let action = |contract: &EffectiveContract, number| {
            contract
                .runtime_rule(number, syscall_semantic_operation(number, 0))
                .unwrap()
                .action
        };
        let syscalls = b"syscall.*".as_slice();
        let signals = b"signal.virtual.deliver".as_slice();
        for number in [130, 222, 223, 224, 226] {
            let granted = resolved(&[syscalls, signals], &[]);
            assert_eq!(action(&granted, number), Action::Mediate, "{number}");
            let absent = resolved(&[syscalls], &[]);
            assert_eq!(action(&absent, number), Action::Deny(38), "{number}");
            let denied = resolved(&[syscalls, signals], &[signals]);
            assert_eq!(action(&denied, number), Action::Deny(1), "{number}");
            // Catalog 2 has none of them.
            let base = resolve(b"gate9-systemd-v1", &[], &[], &[]).unwrap();
            assert!(base.syscall_rule(number).is_none(), "{number}");
        }
        // Where signals are denied too, a timer call the catalog lacks is
        // unknown, not refused; 225 is in no catalog.
        let base = resolve(b"gate9-systemd-v1", &[], &[], &[signals]).unwrap();
        let configured = resolved(&[syscalls, signals], &[signals]);
        for number in 222..=226 {
            let semantic = syscall_semantic_operation(number, 0);
            assert!(base.runtime_rule(number, semantic).is_none(), "{number}");
        }
        assert!(configured
            .runtime_rule(225, syscall_semantic_operation(225, 0))
            .is_none());
        for number in [37, 38, 225] {
            assert!(!catalog_operations(CONFIGURED_CATALOG_VERSION)
                .any(|operation| operation.abi_number == Some(number)));
        }
    }

    #[test]
    fn configured_file_calls_take_their_counterparts_family() {
        for (number, id) in [
            (295, "filesystem.path.read"),
            (327, "filesystem.path.read"),
            (187, "filesystem.path.read"),
            (221, "filesystem.path.read"),
            (191, "filesystem.path.read"),
            (192, "filesystem.path.read"),
            (193, "filesystem.path.read"),
            (194, "filesystem.path.read"),
            (195, "filesystem.path.read"),
            (196, "filesystem.path.read"),
            (188, "filesystem.path.write"),
            (189, "filesystem.path.write"),
            (190, "filesystem.path.write"),
            (197, "filesystem.path.write"),
            (198, "filesystem.path.write"),
            (199, "filesystem.path.write"),
        ] {
            assert_eq!(configured_semantic_operation(number), Some(id), "{number}");
            assert!(CATALOG.iter().any(|operation| operation.id == id));
            // Each is a catalogued call of catalog 1002.
            assert!(catalog_operations(CONFIGURED_CATALOG_VERSION)
                .any(|operation| operation.abi_number == Some(number)));
        }
        // Descriptor-decided transfers and every other number are not.
        for number in [0, 17, 19, 40, 326, 200, 4096] {
            assert_eq!(configured_semantic_operation(number), None);
        }
        // Native policy is unchanged: none of them has a number-only family.
        for number in [40, 187, 221, 295, 326, 327].into_iter().chain(188..=199) {
            assert_eq!(syscall_semantic_operation(number, 0), None);
        }
        // A family denial denies the configured calls of that family, and
        // their own syscall denial is kept.
        let denied = resolve(
            b"configured-balanced-v2",
            &[],
            &[],
            &[b"filesystem.path.read"],
        )
        .unwrap();
        for number in [295, 327, 187, 221, 191, 194] {
            let rule = denied
                .runtime_rule(number, configured_semantic_operation(number))
                .unwrap();
            assert_eq!(rule.action, Action::Deny(1), "{number}");
            assert_eq!(rule.operation.id, "filesystem.path.read");
        }
        let exact = resolve(b"configured-balanced-v2", &[], &[], &[b"syscall.lsetxattr"]).unwrap();
        let rule = exact
            .runtime_rule(189, configured_semantic_operation(189))
            .unwrap();
        assert_eq!(rule.action, Action::Deny(1));
        assert_eq!(rule.operation.id, "syscall.lsetxattr");
        assert_eq!(exact.syscall_action(188), Action::Mediate);
    }

    #[test]
    fn catalog_is_unique_and_bounded() {
        validate_catalog().unwrap();
        assert!(CATALOG.len() <= MAX_OPERATIONS);
        assert!(CATALOG.iter().any(|entry| entry.id == "syscall.ioctl"));
        assert!(CATALOG.iter().any(|entry| entry.id == "proc.process.read"));
    }

    #[test]
    fn minimal_is_deny_by_default() {
        let contract = resolve(b"minimal-v1", &[], &[], &[]).unwrap();
        assert_eq!(contract.syscall_action(39), Action::Emulate);
        assert_eq!(contract.syscall_action(41), Action::Deny(38));
    }

    #[test]
    fn strict_profile_keeps_the_small_bootstrap_surface() {
        let contract = resolve(b"strict-v1", &[], &[], &[]).unwrap();
        assert_eq!(contract.syscall_action(39), Action::Emulate);
        assert_eq!(contract.syscall_action(228), Action::Deny(38));
        assert_eq!(contract.syscall_action(41), Action::Deny(38));
    }

    #[test]
    fn systemd_profile_mediates_sched_yield_through_the_index() {
        let contract = resolve(b"gate9-systemd-v1", &[], &[], &[]).unwrap();
        let rule = contract.syscall_rule(24).unwrap();
        assert_eq!(rule.operation.id, "syscall.sched_yield");
        assert_eq!(rule.action, Action::Mediate);
        assert!(rule.operation.direct_safe);
        assert_eq!(contract.syscall_action(24), Action::Mediate);
    }

    #[test]
    fn templates_and_overrides_are_deterministic() {
        let first = resolve(
            b"minimal-v1",
            &[b"network-client-v1"],
            &[b"syscall.clock_*"],
            &[b"syscall.connect"],
        )
        .unwrap();
        let second = resolve(
            b"minimal-v1",
            &[b"network-client-v1"],
            &[b"syscall.clock_*"],
            &[b"syscall.connect"],
        )
        .unwrap();
        assert_eq!(first.digest(), second.digest());
        assert_eq!(first.syscall_action(42), Action::Deny(1));
        assert_eq!(first.syscall_action(228), Action::Mediate);
    }

    #[test]
    fn semantic_deny_does_not_rewrite_unrelated_syscall_authority() {
        let contract = resolve(
            b"gate9-systemd-v1",
            &[],
            &[],
            &[b"network.inet.tcp.connect"],
        )
        .unwrap();
        assert_eq!(contract.syscall_action(42), Action::Mediate);
        assert_eq!(
            contract
                .operation_rule("network.inet.tcp.connect")
                .unwrap()
                .action,
            Action::Deny(1)
        );
        assert_eq!(
            contract
                .operation_rule("network.inet.udp.connect")
                .unwrap()
                .action,
            Action::Mediate
        );
    }

    #[test]
    fn malformed_and_unmatched_selectors_fail_closed() {
        assert_eq!(
            resolve(b"minimal-v1", &[], &[b"syscall:nope"], &[])
                .err()
                .unwrap(),
            ContractError::InvalidSelector
        );
        assert_eq!(
            resolve(b"minimal-v1", &[], &[b"syscall.nope*"], &[])
                .err()
                .unwrap(),
            ContractError::UnmatchedSelector
        );
        assert!(resolve(b"unversioned", &[], &[], &[]).is_err());
    }

    #[test]
    fn old_selector_does_not_expand_without_reresolution() {
        let contract = resolve(b"minimal-v1", &[], &[b"syscall.clock_*"], &[]).unwrap();
        let selected = contract
            .rules()
            .iter()
            .filter(|rule| rule.provenance == Provenance::InstanceAllow)
            .count();
        assert_eq!(selected, 2);
        assert_eq!(CATALOG_VERSION, 2);
    }

    #[test]
    fn systemd_dispatch_and_catalog_are_consistent() {
        for number in 0..=512 {
            let implementation = ginux_core::decide_systemd(number, true).action;
            let base = CATALOG
                .iter()
                .find(|operation| operation.abi_number == Some(number));
            let configured = CONFIGURED_OPERATIONS
                .iter()
                .find(|operation| operation.abi_number == Some(number));
            match (implementation, base, configured) {
                (ginux_core::Action::Deny(_), None, _) => {}
                (ginux_core::Action::Emulate, Some(operation), _) => {
                    assert_eq!(operation.action, Action::Emulate, "syscall {number}");
                }
                (ginux_core::Action::Mediate, Some(operation), _) => {
                    assert_eq!(operation.action, Action::Mediate, "syscall {number}");
                }
                (ginux_core::Action::Deny(errno), Some(operation), _) => {
                    assert_eq!(operation.action, Action::Deny(errno), "syscall {number}");
                }
                // The mode-3 table is shared with configured launch. A
                // non-deny arm for a catalog-1002 addition is documented
                // there while catalog 2 still denies it.
                (ginux_core::Action::Emulate, None, Some(operation)) => {
                    assert_eq!(operation.action, Action::Emulate, "syscall {number}");
                }
                (ginux_core::Action::Mediate, None, Some(operation)) => {
                    assert_eq!(operation.action, Action::Mediate, "syscall {number}");
                }
                (_, None, None) => {
                    panic!("implemented syscall {number} is missing from the catalog")
                }
            }
        }
    }

    #[test]
    fn resource_globs_are_component_bounded_and_support_aliases() {
        assert!(resource_selector_matches(b"fs.**", b"filesystem.path.read"));
        assert!(resource_selector_matches(
            b"network.*.tcp.connect",
            b"network.inet.tcp.connect"
        ));
        assert!(!resource_selector_matches(
            b"network.*.connect",
            b"network.inet.tcp.connect"
        ));
        assert_eq!(
            validate_resource_selector(b"network.in*.connect"),
            Err(ContractError::InvalidSelector)
        );
    }

    #[test]
    fn self_contained_recipe_matches_the_systemd_authority_surface() {
        let all = &[b"**".as_slice()];
        let deny = &[
            b"dev.mmio.direct".as_slice(),
            b"dev.dma.direct".as_slice(),
            b"network.packet.raw".as_slice(),
        ];
        let recipe = resolve_recipe(Recipe {
            allow: &[],
            deny_all: &[],
            read: all,
            write: all,
            execute: all,
            connect: all,
            listen: all,
            process: all,
            system: all,
            deny,
            syscall_allow: &[],
            syscall_deny: &[],
        })
        .unwrap();
        let legacy = resolve(b"gate9-systemd-v1", &[], &[], &[]).unwrap();
        for rule in recipe.rules() {
            let legacy_action = legacy.operation_rule(rule.operation.id).unwrap().action;
            assert_eq!(
                matches!(rule.action, Action::Deny(_)),
                matches!(legacy_action, Action::Deny(_)),
                "{}",
                rule.operation.id
            );
            if !matches!(rule.action, Action::Deny(_)) {
                assert_eq!(rule.action, legacy_action, "{}", rule.operation.id);
            }
        }
    }

    #[test]
    fn recipe_denies_win_and_unsupported_authority_cannot_be_promoted() {
        let recipe = resolve_recipe(Recipe {
            allow: &[],
            deny_all: &[],
            read: &[b"fs.**"],
            write: &[b"fs.**"],
            execute: &[],
            connect: &[],
            listen: &[],
            process: &[],
            system: &[],
            deny: &[b"fs.path.write"],
            syscall_allow: &[],
            syscall_deny: &[],
        })
        .unwrap();
        let denied = recipe.operation_rule("filesystem.path.write").unwrap();
        assert_eq!(denied.action, Action::Deny(1));
        assert_eq!(denied.provenance, Provenance::RecipeDeny);
        assert_eq!(denied.source_rule, 0);
        assert_eq!(
            resolve_recipe(Recipe {
                allow: &[],
                deny_all: &[],
                read: &[],
                write: &[],
                execute: &[],
                connect: &[],
                listen: &[],
                process: &[],
                system: &[],
                deny: &[],
                syscall_allow: &[b"device.mmio.direct"],
                syscall_deny: &[],
            })
            .err(),
            Some(ContractError::UnsupportedPromotion)
        );
    }

    #[test]
    fn audit_budget_is_bounded_and_reports_drops_logarithmically() {
        let mut budget = AuditBudget::new(2);
        assert_eq!(budget.admit(), AuditDisposition::Emit);
        assert_eq!(budget.admit(), AuditDisposition::Emit);
        assert_eq!(budget.admit(), AuditDisposition::DropAndReport(1));
        assert_eq!(budget.admit(), AuditDisposition::DropAndReport(2));
        assert_eq!(budget.admit(), AuditDisposition::Drop);
        assert_eq!(budget.admit(), AuditDisposition::DropAndReport(4));
        assert_eq!(budget.emitted(), 2);
        assert_eq!(budget.dropped(), 4);
    }

    #[test]
    fn audit_budget_invariants_hold_for_all_limits_and_loads() {
        for limit in [0u64, 1, 2, 3, 7, 16, 100] {
            let mut budget = AuditBudget::new(limit);
            let mut emitted = 0u64;
            let mut dropped = 0u64;
            for n in 1..=200u64 {
                let disposition = budget.admit();
                if n <= limit {
                    assert_eq!(
                        disposition,
                        AuditDisposition::Emit,
                        "limit {limit} admit {n}"
                    );
                    emitted += 1;
                } else {
                    dropped += 1;
                    let expected = if dropped.is_power_of_two() {
                        AuditDisposition::DropAndReport(dropped)
                    } else {
                        AuditDisposition::Drop
                    };
                    assert_eq!(
                        disposition, expected,
                        "limit {limit} admit {n} dropped {dropped}"
                    );
                }
                assert_eq!(budget.emitted(), emitted, "limit {limit} admit {n}");
                assert_eq!(budget.dropped(), dropped, "limit {limit} admit {n}");
                assert!(budget.emitted() <= limit, "limit {limit} admit {n}");
            }
        }
    }
}
