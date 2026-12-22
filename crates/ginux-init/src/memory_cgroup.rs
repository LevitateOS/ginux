//! Memory limit for `native CONFIG ROOT configured --memory-cgroup DIR`.
//!
//! The caller makes the control group and sets its limit; the workload's first
//! process joins it before it gives up the caller's identity, and everything
//! it starts stays in it. The supervisor stays outside, so the kernel never
//! picks it when the workload runs out of memory. Without the option nothing
//! here runs and `[resources] memory_mib` is only what the instance is told.

use crate::supervisor::{
    syscall1, syscall3, syscall4, AT_FDCWD, SYS_CLOSE_HOST, SYS_OPENAT_HOST, SYS_WRITE_HOST,
};
use core::sync::atomic::{AtomicUsize, Ordering};

const O_WRONLY: usize = 0o1;
const O_DIRECTORY: usize = 0o200000;
const O_CLOEXEC: usize = 0o2000000;

/// The directory from argv (a NUL-terminated string on the initial stack,
/// valid for the life of the process), or 0 when none was given.
static DIRECTORY: AtomicUsize = AtomicUsize::new(0);

pub fn set(path: *const u8) {
    DIRECTORY.store(path as usize, Ordering::Relaxed);
}

/// Move the calling process into the group. Call it in the tracee, once it
/// has closed what it inherited and before it changes root and identity.
/// False when a group was given and could not be joined.
pub fn join() -> bool {
    let path = DIRECTORY.load(Ordering::Relaxed);
    if path == 0 {
        return true;
    }
    let directory =
        unsafe { syscall4(SYS_OPENAT_HOST, AT_FDCWD, path, O_DIRECTORY | O_CLOEXEC, 0) };
    if directory < 0 {
        return false;
    }
    let members = unsafe {
        syscall4(
            SYS_OPENAT_HOST,
            directory as usize,
            c"cgroup.procs".as_ptr() as usize,
            O_WRONLY | O_CLOEXEC,
            0,
        )
    };
    let _ = unsafe { syscall1(SYS_CLOSE_HOST, directory as usize) };
    if members < 0 {
        return false;
    }
    // Process 0 is the writer.
    let written = unsafe { syscall3(SYS_WRITE_HOST, members as usize, c"0".as_ptr() as usize, 1) };
    let _ = unsafe { syscall1(SYS_CLOSE_HOST, members as usize) };
    written == 1
}
