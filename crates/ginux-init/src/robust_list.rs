//! Robust locks whose owner ends in native supervision.
//!
//! A lock word names its owner by the tid the program knows, the virtual one.
//! When a task ends, the kernel marks the words on the task's robust list
//! that hold the tid the kernel knows, so it would leave the lock of a dead
//! owner locked for ever. Just before the kernel looks, the supervisor puts
//! the host tid into the words the stopped task owns; marking them and waking
//! a waiter stay the kernel's.
use crate::supervisor::{syscall6, SYS_PROCESS_VM_WRITEV};
use crate::tracee_io::copy_memory;
use ginux_process::robust_list::{lock_words, OWNER_MASK, WAITERS};

/// Replace owner `from` by `to` in every lock word the stopped task's list
/// names. The list is workload data: whatever it holds, this ends, and a word
/// that cannot be read or written stays as it is.
pub fn replace_owner(host_pid: usize, head: u64, from: u32, to: u32) {
    if head == 0 || from == to {
        return;
    }
    let read = |address: u64, output: &mut [u8]| {
        copy_memory(host_pid, address, output, false) == Ok(output.len() as i64)
    };
    lock_words(head, read, |address| {
        let mut word = [0u8; 4];
        if !read(address, &mut word) {
            return false;
        }
        u32::from_ne_bytes(word) & OWNER_MASK != from || store_owner(host_pid, address, to)
    });
}

/// Store owner `tid` with the waiters bit into a lock word whose owner is
/// stopped.
///
/// There is no compare-and-swap on another process's memory. None is needed:
/// the owner cannot run, and all that others do to an owned word is to add
/// the waiters bit, which is set here in any case (at the cost of at most one
/// needless wake-up). But the kernel may copy even four bytes one at a time,
/// and a half-replaced owner could read as none, which is a free lock. So the
/// word passes through an owner nobody can be: first the top byte, with the
/// waiters bit and a bit above every tid, then the rest, then the top byte
/// without that bit. The three parts are written in this order, and a write
/// of one byte cannot be split.
fn store_owner(host_pid: usize, address: u64, tid: u32) -> bool {
    /// Above the largest tid the kernel gives out (2^22).
    const NOBODY: u32 = 0x2000_0000;
    let word = (tid | WAITERS).to_le_bytes();
    let marked = (tid | WAITERS | NOBODY).to_le_bytes();
    let address = address as usize;
    let local = [
        [marked[3..].as_ptr() as usize, 1],
        [word.as_ptr() as usize, 3],
        [word[3..].as_ptr() as usize, 1],
    ];
    let remote = [[address + 3, 1], [address, 3], [address + 3, 1]];
    let written = unsafe {
        syscall6(
            SYS_PROCESS_VM_WRITEV,
            host_pid,
            local.as_ptr() as usize,
            local.len(),
            remote.as_ptr() as usize,
            remote.len(),
            0,
        )
    };
    written == 5
}
