//! The list of robust locks a task registers with `set_robust_list`, read as
//! the kernel reads it when the task ends (`exit_robust_list`). Everything in
//! it is workload data: any address, any length, cycles included.

/// `struct robust_list_head`: the first entry, the offset from an entry to
/// its lock word, and the entry of a lock being taken or released.
pub const HEAD_BYTES: usize = 24;
/// The most entries the kernel follows (`ROBUST_LIST_LIMIT`).
pub const ENTRY_LIMIT: usize = 2048;

/// The bits of a lock word that name its owner, and the bit that asks for a
/// wake-up when the owner lets go.
pub const OWNER_MASK: u32 = 0x3fff_ffff;
pub const WAITERS: u32 = 0x8000_0000;

/// Calls `visit` with the address of every lock word the kernel would look
/// at, in its order, each entry once even when it is also the pending one.
/// `read` copies workload memory and answers whether all of it was read. The
/// walk ends where the kernel's does: at the head, after [`ENTRY_LIMIT`]
/// entries, at an unreadable entry, or when `visit` answers `false` for a
/// word that cannot be used.
pub fn lock_words(
    head: u64,
    mut read: impl FnMut(u64, &mut [u8]) -> bool,
    mut visit: impl FnMut(u64) -> bool,
) {
    // Bit 0 of an entry marks a priority-inheritance lock.
    const ENTRY: u64 = !1;
    let mut fields = [0u8; HEAD_BYTES];
    if !read(head, &mut fields) {
        return;
    }
    let field = |index: usize| {
        let mut bytes = [0u8; 8];
        bytes.copy_from_slice(&fields[index * 8..index * 8 + 8]);
        u64::from_ne_bytes(bytes)
    };
    let (mut entry, offset, pending) = (field(0) & ENTRY, field(1), field(2) & ENTRY);
    // The offset is signed (musl's is negative), so the sum wraps.
    let mut visit = |entry: u64| {
        let word = entry.wrapping_add(offset);
        word % 4 == 0 && visit(word)
    };
    for _ in 0..ENTRY_LIMIT {
        if entry == head {
            break;
        }
        // The next entry first: the lock may be reused once its word changes.
        let mut next = [0u8; 8];
        let more = read(entry, &mut next);
        if (entry != pending && !visit(entry)) || !more {
            return;
        }
        entry = u64::from_ne_bytes(next) & ENTRY;
    }
    if pending != 0 {
        visit(pending);
    }
}

#[cfg(test)]
mod tests {
    extern crate std;
    use super::*;
    use std::collections::BTreeMap;
    use std::vec::Vec;

    const HEAD: u64 = 0x1000;

    fn walk(memory: &[(u64, u64)], unusable: Option<u64>) -> (Vec<u64>, usize) {
        let memory: BTreeMap<u64, u64> = memory.iter().copied().collect();
        let (mut words, mut reads) = (Vec::new(), 0);
        lock_words(
            HEAD,
            |address, output| {
                reads += 1;
                output.chunks_mut(8).enumerate().all(|(index, bytes)| {
                    address
                        .checked_add(index as u64 * 8)
                        .and_then(|address| memory.get(&address))
                        .map(|value| bytes.copy_from_slice(&value.to_ne_bytes()))
                        .is_some()
                })
            },
            |word| {
                words.push(word);
                Some(word) != unusable
            },
        );
        (words, reads)
    }

    fn head(first: u64, offset: i64, pending: u64) -> [(u64, u64); 3] {
        [
            (HEAD, first),
            (HEAD + 8, offset as u64),
            (HEAD + 16, pending),
        ]
    }

    fn list(head: [(u64, u64); 3], entries: &[(u64, u64)]) -> Vec<(u64, u64)> {
        head.iter().chain(entries).copied().collect()
    }

    #[test]
    fn follows_entries_and_the_pending_one_once() {
        // An empty list costs one read.
        assert_eq!(walk(&head(HEAD, 0, 0), None), (std::vec![], 1));
        // A negative offset, and a PI mark on one link.
        let entries = [(0x2000, 0x3000 | 1), (0x3000, HEAD)];
        assert_eq!(
            walk(&list(head(0x2000, -8, 0), &entries), None).0,
            [0x1ff8, 0x2ff8]
        );
        // The pending entry comes last, also when it is on the list.
        assert_eq!(
            walk(&list(head(0x2000, 4, 0x2000 | 1), &entries), None).0,
            [0x3004, 0x2004]
        );
        assert_eq!(walk(&head(HEAD, 4, 0x9000), None).0, [0x9004]);
    }

    #[test]
    fn hostile_lists_end() {
        // An unreadable head, a first entry nobody can read, a null entry.
        assert_eq!(walk(&[], None), (std::vec![], 1));
        assert_eq!(walk(&head(0x5000, 0, 0x9000), None).0, [0x5000]);
        assert_eq!(walk(&head(0, 0, 0x9000), None).0, [0]);
        // A cycle that never returns to the head.
        let cycle = [(0x2000, 0x3000), (0x3000, 0x2000)];
        let (words, reads) = walk(&list(head(0x2000, 0, 0x9000), &cycle), None);
        assert_eq!((words.len(), reads), (ENTRY_LIMIT + 1, ENTRY_LIMIT + 1));
        // Addresses that wrap: the sum is what the kernel computes.
        let last = u64::MAX - 7;
        assert_eq!(walk(&head(last, 16, 0), None).0, [8]);
        // A misaligned or unusable word ends the walk, the pending one too.
        assert!(walk(&list(head(0x2000, 2, 0x9002), &cycle), None)
            .0
            .is_empty());
        assert_eq!(
            walk(&list(head(0x2000, 0, 0x9000), &cycle), Some(0x3000)).0,
            [0x2000, 0x3000]
        );
    }
}
