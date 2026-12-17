//! The list of robust locks a task registers with `set_robust_list`, read as
//! the kernel reads it when the task ends (`exit_robust_list`). Everything in
//! it is workload data: any address, any length, cycles included.

/// `struct robust_list_head`: the first entry, the offset from an entry to
/// its lock word, and the entry of a lock being taken or released.
pub const HEAD_BYTES: usize = 24;
/// The most entries the kernel follows (`ROBUST_LIST_LIMIT`).
pub const ENTRY_LIMIT: u16 = 2048;

/// The bits of a lock word that name its owner, and the bit that asks for a
/// wake-up when the owner lets go.
pub const OWNER_MASK: u32 = 0x3fff_ffff;
pub const WAITERS: u32 = 0x8000_0000;

/// Bit 0 of an entry marks a priority-inheritance lock.
const ENTRY: u64 = !1;

/// A walk over the lock words the kernel would look at, which can be followed
/// a few steps at a time. It ends where the kernel's does: at the head, after
/// [`ENTRY_LIMIT`] entries, or at an entry or word that cannot be read. The
/// entry of the lock being taken or released comes first, not last, so that a
/// walk that is cut short has seen it; if it is on the list as well, its word
/// comes twice.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Walk {
    head: u64,
    offset: u64,
    entry: u64,
    pending: u64,
    left: u16,
}

impl Walk {
    /// The walk of the list at `head`, whose [`HEAD_BYTES`] are `fields`.
    pub fn new(head: u64, fields: &[u8; HEAD_BYTES]) -> Self {
        let field = |index: usize| {
            let mut bytes = [0u8; 8];
            bytes.copy_from_slice(&fields[index * 8..index * 8 + 8]);
            u64::from_ne_bytes(bytes)
        };
        let entry = field(0) & ENTRY;
        Self {
            head,
            offset: field(1),
            entry,
            pending: field(2) & ENTRY,
            left: if entry == head { 0 } else { ENTRY_LIMIT },
        }
    }

    pub fn ended(&self) -> bool {
        self.pending == 0 && self.left == 0
    }

    /// Takes one step and returns a lock word's address and value, or `None`
    /// when the step met none. `read` gets the address of an entry, or `None`
    /// for the pending one, and that of its lock word, and returns the next
    /// entry and the word as far as they can be read.
    pub fn step(
        &mut self,
        read: impl FnOnce(Option<u64>, u64) -> (Option<u64>, Option<u32>),
    ) -> Option<(u64, u32)> {
        let pending = core::mem::take(&mut self.pending);
        let entry = if pending == 0 { self.entry } else { pending };
        // The offset is signed (musl's is negative), so the sum wraps.
        let address = entry.wrapping_add(self.offset);
        let usable = address % 4 == 0;
        if pending != 0 {
            let word = usable.then(|| read(None, address).1).flatten()?;
            return Some((address, word));
        }
        if self.left == 0 {
            return None;
        }
        let (next, word) = if usable {
            read(Some(entry), address)
        } else {
            (None, None)
        };
        self.left = match (next, word) {
            (Some(next), Some(_)) if next & ENTRY != self.head => {
                self.entry = next & ENTRY;
                self.left - 1
            }
            _ => 0,
        };
        Some((address, word?))
    }
}

/// The most tasks held back at their end until their lists are done.
pub const HELD_LIMIT: usize = 16;

/// The slots of the tasks held back at their end, the oldest first.
pub struct Held {
    slots: [usize; HELD_LIMIT + 1],
    count: usize,
    turn: usize,
}

impl Held {
    pub const NONE: Self = Self {
        slots: [0; HELD_LIMIT + 1],
        count: 0,
        turn: 0,
    };

    pub fn is_empty(&self) -> bool {
        self.count == 0
    }

    /// Add `slot`; after it, [`Self::over`] must bring the number back to at
    /// most [`HELD_LIMIT`].
    pub fn add(&mut self, slot: usize) {
        self.slots[self.count] = slot;
        self.count += 1;
    }

    pub fn remove(&mut self, slot: usize) {
        let held = &self.slots[..self.count];
        if let Some(at) = held.iter().position(|&held| held == slot) {
            self.slots.copy_within(at + 1..self.count, at);
            self.count -= 1;
            self.turn -= usize::from(at < self.turn);
        }
    }

    /// The slot whose turn it is. Each gets one before any gets another.
    pub fn next_turn(&mut self) -> Option<usize> {
        if self.turn >= self.count {
            self.turn = 0;
        }
        let slot = *self.slots[..self.count].get(self.turn)?;
        self.turn += 1;
        Some(slot)
    }

    /// Take out the oldest slot if there are more than `most`.
    pub fn over(&mut self, most: usize) -> Option<usize> {
        let oldest = (self.count > most).then_some(self.slots[0])?;
        self.remove(oldest);
        Some(oldest)
    }
}

#[cfg(test)]
mod tests {
    extern crate std;
    use super::*;
    use std::collections::BTreeMap;
    use std::vec::Vec;

    const HEAD: u64 = 0x1000;

    /// The words a walk finds in `memory`, and how many steps read something.
    /// The word at `unusable` cannot be read.
    fn walk(memory: &[(u64, u64)], fields: [u64; 3], unusable: Option<u64>) -> (Vec<u64>, usize) {
        let memory: BTreeMap<u64, u64> = memory.iter().copied().collect();
        let (mut words, mut reads) = (Vec::new(), 0);
        let mut bytes = [0u8; HEAD_BYTES];
        for (index, field) in fields.iter().enumerate() {
            bytes[index * 8..index * 8 + 8].copy_from_slice(&field.to_ne_bytes());
        }
        let mut walk = Walk::new(HEAD, &bytes);
        while !walk.ended() {
            let found = walk.step(|entry, word| {
                reads += 1;
                (
                    entry.and_then(|entry| memory.get(&entry).copied()),
                    (Some(word) != unusable).then_some(7),
                )
            });
            if let Some((address, word)) = found {
                assert_eq!(word, 7);
                words.push(address);
            }
        }
        (words, reads)
    }

    #[test]
    fn follows_the_pending_entry_and_the_list() {
        // An empty list costs nothing more.
        assert_eq!(walk(&[], [HEAD, 0, 0], None), (std::vec![], 0));
        // A negative offset, and a PI mark on one link.
        let entries = [(0x2000, 0x3000 | 1), (0x3000, HEAD)];
        assert_eq!(
            walk(&entries, [0x2000, -8i64 as u64, 0], None).0,
            [0x1ff8, 0x2ff8]
        );
        // The pending entry comes first, and again if it is on the list.
        assert_eq!(
            walk(&entries, [0x2000, 4, 0x2000 | 1], None).0,
            [0x2004, 0x2004, 0x3004]
        );
        assert_eq!(walk(&[], [HEAD, 4, 0x9000], None).0, [0x9004]);
    }

    #[test]
    fn held_tasks_take_turns_and_the_oldest_goes_first() {
        let mut held = Held::NONE;
        assert_eq!((held.next_turn(), held.over(0)), (None, None));
        for slot in [7, 3, 9] {
            held.add(slot);
        }
        assert_eq!([held.next_turn(), held.next_turn()], [Some(7), Some(3)]);
        // Removing one that had its turn makes nobody miss a turn.
        held.remove(7);
        held.remove(50);
        assert_eq!([held.next_turn(), held.next_turn()], [Some(9), Some(3)]);
        assert_eq!((held.over(2), held.over(1)), (None, Some(3)));
        assert_eq!((held.over(0), held.is_empty()), (Some(9), true));
        for slot in 0..=HELD_LIMIT {
            held.add(slot);
        }
        assert_eq!(
            (held.over(HELD_LIMIT), held.over(HELD_LIMIT)),
            (Some(0), None)
        );
    }

    #[test]
    fn hostile_lists_end() {
        // A first entry nobody can read, a null entry.
        assert_eq!(walk(&[], [0x5000, 0, 0], None).0, [0x5000]);
        assert_eq!(walk(&[], [0, 0, 0], None).0, [0]);
        // A cycle that never returns to the head.
        let cycle = [(0x2000, 0x3000), (0x3000, 0x2000)];
        let (words, reads) = walk(&cycle, [0x2000, 0, 0x9000], None);
        let limit = usize::from(ENTRY_LIMIT) + 1;
        assert_eq!((words.len(), reads), (limit, limit));
        // Addresses that wrap: the sum is what the kernel computes.
        assert_eq!(walk(&[], [u64::MAX - 7, 16, 0], None).0, [8]);
        // A misaligned or unreadable word ends the walk.
        assert!(walk(&cycle, [0x2000, 2, 0x9000], None).0.is_empty());
        assert_eq!(walk(&cycle, [0x2000, 0, 0], Some(0x3000)).0, [0x2000]);
    }
}
