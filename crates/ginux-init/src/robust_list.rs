//! Robust locks whose owner ends in native supervision.
//!
//! A lock word names its owner by the tid the program knows, the virtual one.
//! When a task ends, the kernel marks the words on the task's robust list
//! that hold the tid the kernel knows, so it would leave the lock of a dead
//! owner locked for ever. Just before the kernel looks, the supervisor puts
//! the host tid into the words the stopped task owns; marking them and waking
//! a waiter stay the kernel's.
//!
//! The list is workload data and may name 2048 locks, while every other task
//! waits for the supervisor. So a task that ends is held in its exit stop and
//! its list is followed in parts of [`PART`] locks, with the stops of other
//! tasks in between. An execve makes no stop it could be held in; there only
//! the first part is handled.
use crate::supervisor::{
    memory_refused, ptrace, syscall6, PTRACE_PEEKDATA, PTRACE_POKEDATA, SYS_PROCESS_VM_READV,
    SYS_PROCESS_VM_WRITEV,
};
use crate::tracee_io::copy_memory;
use ginux_process::robust_list::{Walk, HEAD_BYTES, OWNER_MASK, WAITERS};

/// The locks handled before other tasks get a turn. With four, a program that
/// keeps ending threads or failing an execve with full lists holds others up
/// about as much as one that keeps opening files.
const PART: usize = 4;

/// The addresses of at most [`PART`] lock words.
#[derive(Clone, Copy)]
pub struct Words {
    addresses: [u64; PART],
    count: usize,
}

impl Words {
    pub const NONE: Self = Self {
        addresses: [0; PART],
        count: 0,
    };

    fn push(&mut self, address: u64) {
        self.addresses[self.count] = address;
        self.count += 1;
    }

    fn as_slice(&self) -> &[u64] {
        &self.addresses[..self.count]
    }

    pub fn is_empty(&self) -> bool {
        self.count == 0
    }
}

/// Start following the list at `head`; `None` if there is nothing on it.
pub fn follow(host_pid: usize, head: u64) -> Option<Walk> {
    let mut fields = [0u8; HEAD_BYTES];
    if head == 0 || copy_memory(host_pid, head, &mut fields, false) != Ok(HEAD_BYTES as i64) {
        return None;
    }
    Some(Walk::new(head, &fields)).filter(|walk| !walk.ended())
}

/// Replace owner `from` by `to` in the next [`PART`] lock words the stopped
/// task's list names. Returns the words that were changed; `walk` is `None`
/// once the list is done. Whatever the list holds, a word that cannot be read
/// or written stays as it is.
pub fn replace_owner(host_pid: usize, walk: &mut Option<Walk>, from: u32, to: u32) -> Words {
    let mut words = Words::NONE;
    let Some(list) = walk else {
        return words;
    };
    for _ in 0..PART {
        if list.ended() {
            break;
        }
        match list.step(|entry, word| read_lock(host_pid, entry, word)) {
            Some((address, word)) if word & OWNER_MASK == from => words.push(address),
            _ => {}
        }
    }
    if !store_owner(host_pid, &words, to) || list.ended() {
        *walk = None;
    }
    words
}

/// Put owner `to` back into `words` where they still name `from`.
pub fn restore_owner(host_pid: usize, words: &Words, from: u32, to: u32) {
    let mut values = [0u32; PART];
    let remote = words.addresses.map(|address| [address as usize, 4]);
    let local = [values.as_mut_ptr() as usize, words.count * 4];
    let read = process_vm(
        SYS_PROCESS_VM_READV,
        host_pid,
        &[local],
        &remote[..words.count],
    );
    let mut still = Words::NONE;
    for (&address, value) in words.as_slice().iter().zip(&mut values) {
        if read != local[1] as isize {
            *value = read_lock(host_pid, None, address).1.unwrap_or(0);
        }
        if *value & OWNER_MASK == from {
            still.push(address);
        }
    }
    store_owner(host_pid, &still, to);
}

/// The entry after `entry` and the lock word at `word`, as far as they can be
/// read. Both take one call, since a list is followed while others wait.
fn read_lock(host_pid: usize, entry: Option<u64>, word: u64) -> (Option<u64>, Option<u32>) {
    let mut bytes = [0u8; 12];
    if let Some(entry) = entry {
        let local = [bytes.as_mut_ptr() as usize, bytes.len()];
        let remote = [[entry as usize, 8], [word as usize, 4]];
        if process_vm(SYS_PROCESS_VM_READV, host_pid, &[local], &remote) != 12 {
            let (next, value) = bytes.split_at_mut(8);
            let read = |address: u64, output: &mut [u8]| {
                copy_memory(host_pid, address, output, false) == Ok(output.len() as i64)
            };
            let (next_read, word_read) = (read(entry, next), read(word, value));
            let (next, value) = split(&bytes);
            return (next_read.then_some(next), word_read.then_some(value));
        }
        let (next, value) = split(&bytes);
        return (Some(next), Some(value));
    }
    let read = copy_memory(host_pid, word, &mut bytes[8..], false) == Ok(4);
    (None, read.then(|| split(&bytes).1))
}

fn split(bytes: &[u8; 12]) -> (u64, u32) {
    let (mut next, mut word) = ([0u8; 8], [0u8; 4]);
    next.copy_from_slice(&bytes[..8]);
    word.copy_from_slice(&bytes[8..]);
    (u64::from_ne_bytes(next), u32::from_ne_bytes(word))
}

/// Store owner `tid` with the waiters bit into lock words whose owner is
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
fn store_owner(host_pid: usize, words: &Words, tid: u32) -> bool {
    /// Above the largest tid the kernel gives out (2^22).
    const NOBODY: u32 = 0x2000_0000;
    if words.is_empty() {
        return true;
    }
    let word = (tid | WAITERS).to_le_bytes();
    let marked = (tid | WAITERS | NOBODY).to_le_bytes();
    let parts: [(usize, &[u8]); 3] = [(3, &marked[3..]), (0, &word[..3]), (3, &word[3..])];
    let mut local = [[0usize; 2]; PART * 3];
    let mut remote = local;
    for (index, &address) in words.as_slice().iter().enumerate() {
        for (part, (at, bytes)) in parts.into_iter().enumerate() {
            local[index * 3 + part] = [bytes.as_ptr() as usize, bytes.len()];
            remote[index * 3 + part] = [address as usize + at, bytes.len()];
        }
    }
    let count = words.count * 3;
    let written = process_vm(
        SYS_PROCESS_VM_WRITEV,
        host_pid,
        &local[..count],
        &remote[..count],
    );
    if memory_refused(written as i64) {
        return words.as_slice().iter().all(|&address| {
            parts
                .into_iter()
                .all(|(at, bytes)| poke_part(host_pid, address as usize + at, bytes))
        });
    }
    written == words.count as isize * 5
}

/// One cross-memory copy between lists of `[address, length]`.
fn process_vm(call: usize, host_pid: usize, local: &[[usize; 2]], remote: &[[usize; 2]]) -> isize {
    unsafe {
        syscall6(
            call,
            host_pid,
            local.as_ptr() as usize,
            local.len(),
            remote.as_ptr() as usize,
            remote.len(),
            0,
        )
    }
}

/// Write one part of a lock word of a program that hides its memory, through
/// ptrace (see `read_tracee_memory`).
///
/// Ptrace writes 8 bytes, so four neighboring bytes are read just before and
/// written back, and a change another thread makes to them in between is lost.
/// These are the bytes that share the lock word's aligned 8: in glibc's mutex
/// the recursion count, which only the owner changes, and in musl's the type,
/// which never changes. Every other byte of the 8 gets the value it has, so
/// the order of the parts holds also where the kernel copies byte by byte.
fn poke_part(host_pid: usize, address: usize, bytes: &[u8]) -> bool {
    let start = address & !7;
    let at = address - start;
    let mut window = 0usize;
    let read = ptrace(
        PTRACE_PEEKDATA,
        host_pid,
        start,
        &mut window as *mut _ as usize,
    );
    let mut lanes = window.to_ne_bytes();
    lanes[at..at + bytes.len()].copy_from_slice(bytes);
    read >= 0
        && ptrace(
            PTRACE_POKEDATA,
            host_pid,
            start,
            usize::from_ne_bytes(lanes),
        ) >= 0
}
