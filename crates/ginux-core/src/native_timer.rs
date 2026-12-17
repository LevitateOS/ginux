//! POSIX timers of native programs: which timers may be created, and how many.
//!
//! A timer only ever signals the process that created it. The kernel keeps a
//! queue entry for each one and counts it against RLIMIT_SIGPENDING of the
//! host uid, which every instance running under that uid shares with the
//! host's own programs. The supervisor therefore bounds the entries one
//! instance can hold.

/// Queue entries the timers of one instance may hold: two for each of its 128
/// tasks, a small part of the allowance even where that is a few thousand.
pub const LIMIT: u32 = 256;

const EINVAL: i64 = 22;
const EOPNOTSUPP: i64 = 95;

/// The clocks a timer may use: the global ones that can be read, and the CPU
/// time of the calling process and thread. A negative id is the CPU clock of
/// any host process or a device, and the alarm clocks wake the host. The
/// kernel reads the id as 32 bits.
pub const fn clock_allowed(clock: u64) -> bool {
    matches!(clock as u32, 0..=3 | 7)
}

/// What a `struct sigevent` asks for.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Event {
    /// The signals the timer can queue, as a signal set.
    pub signals: u64,
    /// The virtual thread id that SIGEV_THREAD_ID names.
    pub thread: Option<u32>,
}

/// The event of a timer created without one: SIGALRM for the process.
pub const DEFAULT_EVENT: Event = Event {
    signals: 1 << (14 - 1),
    thread: None,
};

/// Reads an event as Linux does. SIGSTOP and SIGTRAP are refused: the
/// supervisor cannot tell them from the stops tracing itself causes. So is
/// SIGKILL: it ends a program without a stop, at a moment the supervisor
/// cannot foresee, so it would miss the program's robust locks.
pub fn event(bytes: &[u8; 64]) -> Result<Event, i64> {
    const SIGEV_SIGNAL: i32 = 0;
    const SIGEV_NONE: i32 = 1;
    const SIGEV_THREAD: i32 = 2;
    const SIGEV_THREAD_ID: i32 = 4;
    let field = |at: usize| i32::from_ne_bytes(bytes[at..at + 4].try_into().unwrap());
    let (signal, notify) = (field(8), field(12));
    if notify == SIGEV_NONE {
        return Ok(Event {
            signals: 0,
            thread: None,
        });
    }
    if !matches!(notify, SIGEV_SIGNAL | SIGEV_THREAD | SIGEV_THREAD_ID)
        || !(1..=64).contains(&signal)
    {
        return Err(-EINVAL);
    }
    if matches!(signal, 5 | 9 | 19) {
        return Err(-EOPNOTSUPP);
    }
    let thread = if notify == SIGEV_THREAD_ID {
        Some(u32::try_from(field(16)).map_err(|_| -EINVAL)?)
    } else {
        None
    };
    Ok(Event {
        signals: 1 << (signal - 1),
        thread,
    })
}

/// The queue entries one process holds through its timers.
#[derive(Clone, Copy)]
struct Entry {
    /// Virtual process id, or 0 for a free entry.
    process: u32,
    live: u32,
    /// Timers that are gone, but whose signal may still be queued. The kernel
    /// gives such an entry back only when the signal is taken.
    queued: u32,
    /// Every signal the timers of this process could queue.
    signals: u64,
}

const EMPTY: Entry = Entry {
    process: 0,
    live: 0,
    queued: 0,
    signals: 0,
};

pub struct Timers {
    entries: [Entry; 128],
}

impl Default for Timers {
    fn default() -> Self {
        Self::new()
    }
}

impl Timers {
    pub const fn new() -> Self {
        Self {
            entries: [EMPTY; 128],
        }
    }

    fn held(&self) -> u32 {
        self.entries
            .iter()
            .map(|entry| entry.live + entry.queued)
            .sum()
    }

    fn entry(&mut self, process: u32) -> Option<&mut Entry> {
        self.entries
            .iter_mut()
            .find(|entry| entry.process == process)
    }

    /// Counts a timer `process` is about to create, or returns false when the
    /// instance holds its limit. `exists` says whether a process is still in
    /// the table (one that exited is, until it is waited for), and `pending`
    /// whether any of a set of signals may be queued for a process. That is
    /// only asked at the limit.
    pub fn reserve(
        &mut self,
        process: u32,
        signals: u64,
        exists: impl Fn(u32) -> bool,
        pending: impl Fn(u32, u64) -> bool,
    ) -> bool {
        for entry in self.entries.iter_mut() {
            if entry.process != 0 && !exists(entry.process) {
                *entry = EMPTY;
            }
        }
        if self.held() >= LIMIT {
            for entry in self.entries.iter_mut() {
                if entry.queued != 0 && !pending(entry.process, entry.signals) {
                    entry.queued = 0;
                }
            }
        }
        if self.held() >= LIMIT {
            return false;
        }
        if self.entry(process).is_none() {
            let Some(free) = self.entry(0) else {
                return false;
            };
            free.process = process;
        }
        if let Some(entry) = self.entry(process) {
            entry.live += 1;
            entry.signals |= signals;
        }
        true
    }

    /// A counted timer was not created.
    pub fn refund(&mut self, process: u32) {
        if let Some(entry) = self.entry(process) {
            entry.live = entry.live.saturating_sub(1);
        }
    }

    pub fn deleted(&mut self, process: u32) {
        if let Some(entry) = self.entry(process).filter(|entry| entry.live != 0) {
            entry.live -= 1;
            entry.queued += 1;
        }
    }

    /// The process ended. What it had queued stays until it is waited for.
    pub fn exited(&mut self, process: u32) {
        if let Some(entry) = self.entry(process) {
            entry.queued += entry.live;
            entry.live = 0;
        }
    }

    /// A successful exec deletes the timers and drops their queued signals.
    pub fn executed(&mut self, process: u32) {
        if let Some(entry) = self.entry(process) {
            *entry = EMPTY;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sigevent(signal: i32, notify: i32, thread: i32) -> [u8; 64] {
        let mut bytes = [0u8; 64];
        bytes[8..12].copy_from_slice(&signal.to_ne_bytes());
        bytes[12..16].copy_from_slice(&notify.to_ne_bytes());
        bytes[16..20].copy_from_slice(&thread.to_ne_bytes());
        bytes
    }

    #[test]
    fn only_global_and_own_cpu_clocks_are_allowed() {
        for clock in [0, 1, 2, 3, 7, 1 << 32] {
            assert!(clock_allowed(clock), "{clock}");
        }
        // Coarse and raw clocks, the alarm clocks, TAI, another process's CPU
        // clock and a device clock.
        for clock in [4, 5, 6, 8, 9, 11, -6i32 as u32 as u64, -5i64 as u64] {
            assert!(!clock_allowed(clock), "{clock}");
        }
    }

    #[test]
    fn events_are_read_as_linux_does() {
        let to = |signals, thread| Ok(Event { signals, thread });
        assert_eq!(event(&sigevent(14, 0, 77)), to(1 << 13, None));
        assert_eq!(event(&sigevent(64, 2, 0)), to(1 << 63, None));
        assert_eq!(event(&sigevent(34, 4, 7)), to(1 << 33, Some(7)));
        // SIGEV_NONE looks at nothing else.
        assert_eq!(event(&sigevent(-1, 1, -1)), to(0, None));
        for refused in [(0, 0, 0), (65, 0, 0), (14, 3, 0), (14, 5, 1), (14, 4, -1)] {
            let (signal, notify, thread) = refused;
            assert_eq!(event(&sigevent(signal, notify, thread)), Err(-22));
        }
        assert_eq!(event(&sigevent(19, 0, 0)), Err(-95));
        assert_eq!(event(&sigevent(5, 4, 1)), Err(-95));
        assert_eq!(event(&sigevent(9, 0, 0)), Err(-95));
    }

    #[test]
    fn the_limit_is_shared_by_the_instance() {
        let mut timers = Timers::new();
        for at in 0..LIMIT {
            assert!(timers.reserve(1 + at % 3, 1, |_| true, |_, _| true));
        }
        assert!(!timers.reserve(1, 1, |_| true, |_, _| false));
        timers.refund(1);
        assert!(timers.reserve(4, 1, |_| true, |_, _| false));
        assert!(!timers.reserve(4, 1, |_| true, |_, _| false));
        // An exec or a collected process gives everything back.
        timers.executed(2);
        assert!(timers.reserve(4, 1, |_| true, |_, _| true));
        assert!(timers.reserve(4, 1, |process| process == 4, |_, _| true));
        assert_eq!(timers.held(), 3);
    }

    #[test]
    fn a_deleted_timer_counts_while_its_signal_may_be_queued() {
        let mut timers = Timers::new();
        for _ in 0..LIMIT {
            assert!(timers.reserve(1, 1 << 33, |_| true, |_, _| true));
            timers.deleted(1);
        }
        assert!(!timers.reserve(1, 1, |_| true, |_, signals| signals & 1 << 33 != 0));
        assert!(timers.reserve(1, 1, |_| true, |_, _| false));
        assert_eq!(timers.held(), 1);
        // So does one of a process that exited and was not waited for.
        timers.exited(1);
        for _ in 1..LIMIT {
            assert!(timers.reserve(2, 1, |_| true, |_, _| true));
        }
        assert!(!timers.reserve(2, 1, |_| true, |_, _| true));
        assert!(timers.reserve(2, 1, |_| true, |process, _| process != 1));
    }
}
