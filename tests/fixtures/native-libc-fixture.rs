//! Exercises the real C libraries (glibc and musl) under `ginux native`.
//!
//! Built with plain `rustc` for x86_64-unknown-linux-gnu and
//! x86_64-unknown-linux-musl, no crates: the C library is reached through
//! `extern "C"` declarations only. Every case prints one line
//! `GINUX_LIBC: <name>=<value>`; the first argument picks the case.
//!
//! Children print nothing: they report through their exit status or through
//! the shared page, and the parent prints.

use std::ffi::{c_char, c_int, c_long, c_ulong, c_void};
use std::sync::atomic::{AtomicI32, AtomicUsize, Ordering};

// The pthread types are opaque to this file. The buffers are larger and more
// strictly aligned than glibc's and musl's x86_64 types, so the library never
// writes past them.
#[repr(C, align(16))]
struct Opaque([u64; 16]);

#[repr(C)]
struct Timespec {
    sec: i64,
    nsec: i64,
}

#[repr(C)]
struct SockaddrUn {
    family: u16,
    path: [u8; 108],
}

extern "C" {
    fn pthread_mutexattr_init(attr: *mut Opaque) -> c_int;
    fn pthread_mutexattr_setrobust(attr: *mut Opaque, robust: c_int) -> c_int;
    fn pthread_mutexattr_setpshared(attr: *mut Opaque, shared: c_int) -> c_int;
    fn pthread_mutex_init(mutex: *mut Opaque, attr: *const Opaque) -> c_int;
    fn pthread_mutex_lock(mutex: *mut Opaque) -> c_int;
    fn pthread_mutex_timedlock(mutex: *mut Opaque, until: *const Timespec) -> c_int;
    fn pthread_mutex_consistent(mutex: *mut Opaque) -> c_int;
    fn pthread_mutex_unlock(mutex: *mut Opaque) -> c_int;
    fn pthread_create(
        thread: *mut c_ulong,
        attr: *const Opaque,
        start: extern "C" fn(*mut c_void) -> *mut c_void,
        arg: *mut c_void,
    ) -> c_int;
    fn pthread_join(thread: c_ulong, result: *mut *mut c_void) -> c_int;
    fn pthread_detach(thread: c_ulong) -> c_int;
    fn pthread_kill(thread: c_ulong, signal: c_int) -> c_int;
    fn signal(signal: c_int, handler: usize) -> usize;
    fn fork() -> c_int;
    fn waitpid(pid: c_int, status: *mut c_int, options: c_int) -> c_int;
    fn execve(path: *const c_char, argv: *const *const c_char, envp: *const *const c_char)
        -> c_int;
    fn kill(pid: c_int, signal: c_int) -> c_int;
    fn _exit(code: c_int) -> !;
    fn mmap(
        addr: *mut c_void,
        len: usize,
        prot: c_int,
        flags: c_int,
        fd: c_int,
        offset: c_long,
    ) -> *mut c_void;
    fn open(path: *const c_char, flags: c_int, ...) -> c_int;
    fn ftruncate(fd: c_int, len: c_long) -> c_int;
    fn close(fd: c_int) -> c_int;
    fn unlink(path: *const c_char) -> c_int;
    fn prctl(option: c_int, a: c_ulong, b: c_ulong, c: c_ulong, d: c_ulong) -> c_int;
    fn socket(family: c_int, kind: c_int, protocol: c_int) -> c_int;
    fn bind(fd: c_int, address: *const SockaddrUn, length: u32) -> c_int;
    fn listen(fd: c_int, backlog: c_int) -> c_int;
    fn connect(fd: c_int, address: *const SockaddrUn, length: u32) -> c_int;
    fn accept(fd: c_int, address: *mut c_void, length: *mut u32) -> c_int;
    fn send(fd: c_int, buffer: *const c_void, len: usize, flags: c_int) -> isize;
    fn recv(fd: c_int, buffer: *mut c_void, len: usize, flags: c_int) -> isize;
    fn usleep(microseconds: u32) -> c_int;
    fn clock_gettime(clock: c_int, into: *mut Timespec) -> c_int;
    fn setuid(uid: u32) -> c_int;
    fn getuid() -> u32;
    fn alarm(seconds: u32) -> u32;
    fn write(fd: c_int, buffer: *const c_void, len: usize) -> isize;
}

const SIGKILL: c_int = 9;
const SIGUSR1: c_int = 10;
const WNOHANG: c_int = 1;
const PR_SET_DUMPABLE: c_int = 4;
const EXEC_IMAGE: &str = "robust-exec-image";
const DEFAULT_SELF: &str = "/usr/bin/native-libc-fixture";

// One page shared between processes: the mutex, then plain integer slots.
#[repr(C)]
struct Shared {
    mutex: Opaque,
    owner_ready: AtomicI32,
    slots: [AtomicI32; 4],
}

fn out(name: &str, value: &str) {
    let line = format!("GINUX_LIBC: {name}={value}\n");
    unsafe { write(1, line.as_ptr().cast(), line.len()) };
}

/// A failure message that names the call and what it answered: the pthread
/// functions return the error number, the others set errno after -1.
fn failed(call: &str, answer: impl std::fmt::Display) -> String {
    format!("{call}={answer}")
}

fn errno_of(call: &str, result: impl std::fmt::Display) -> String {
    let errno = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
    format!("{call}={result},errno={errno}")
}

fn pause_ms(ms: u32) {
    unsafe { usleep(ms * 1000) };
}

/// True once `ready` holds within `limit_ms`; polls in 5 ms steps.
fn wait_for(limit_ms: u32, mut ready: impl FnMut() -> bool) -> bool {
    for _ in 0..limit_ms / 5 {
        if ready() {
            return true;
        }
        pause_ms(5);
    }
    ready()
}

fn cstring(text: &str) -> Vec<u8> {
    let mut bytes = text.as_bytes().to_vec();
    bytes.push(0);
    bytes
}

fn map_shared(file: Option<&str>) -> *mut Shared {
    unsafe {
        let (flags, fd) = match file {
            Some(path) => {
                let path = cstring(path);
                let fd = open(path.as_ptr().cast(), 0o2 | 0o100, 0o666);
                if fd < 0 || ftruncate(fd, 4096) != 0 {
                    _exit(90);
                }
                (1, fd)
            }
            None => (1 | 0x20, -1),
        };
        let page = mmap(std::ptr::null_mut(), 4096, 3, flags, fd, 0);
        if page as isize == -1 {
            _exit(91);
        }
        if fd >= 0 {
            close(fd);
        }
        page.cast()
    }
}

fn init_robust(mutex: *mut Opaque, process_shared: bool) -> Result<(), String> {
    unsafe {
        let mut attr = Opaque([0; 16]);
        let attr: *mut Opaque = &mut attr;
        let steps = [
            ("mutexattr_init", pthread_mutexattr_init(attr)),
            ("mutexattr_setrobust", pthread_mutexattr_setrobust(attr, 1)),
            (
                "mutexattr_setpshared",
                if process_shared {
                    pthread_mutexattr_setpshared(attr, 1)
                } else {
                    0
                },
            ),
            ("mutex_init", pthread_mutex_init(mutex, attr)),
        ];
        for (call, answer) in steps {
            if answer != 0 {
                return Err(format!("init-failed:{}", failed(call, answer)));
            }
        }
        Ok(())
    }
}

/// Locks with a 3 second limit so that a stuck mutex shows as ETIMEDOUT.
fn timed_lock(mutex: *mut Opaque) -> c_int {
    unsafe {
        let mut until = Timespec { sec: 0, nsec: 0 };
        clock_gettime(0, &mut until);
        until.sec += 3;
        pthread_mutex_timedlock(mutex, &until)
    }
}

/// The right answer after an owner died: EOWNERDEAD (130), then consistent,
/// unlock and a second lock all succeed.
fn robust_answer(mutex: *mut Opaque) -> String {
    let first = timed_lock(mutex);
    if first != 130 {
        return failed("timedlock", first);
    }
    unsafe {
        let consistent = pthread_mutex_consistent(mutex);
        let unlocked = pthread_mutex_unlock(mutex);
        let again = timed_lock(mutex);
        pthread_mutex_unlock(mutex);
        format!("{first},{consistent},{unlocked},{again}")
    }
}

fn reap(pid: c_int) -> c_int {
    let mut status = 0;
    unsafe { waitpid(pid, &mut status, 0) };
    status
}

/// The exit code of a child that exited normally, else a negative marker.
fn exit_code(status: c_int) -> c_int {
    if status & 0x7f == 0 {
        (status >> 8) & 0xff
    } else {
        -(status & 0x7f)
    }
}

extern "C" fn hold_and_exit(arg: *mut c_void) -> *mut c_void {
    unsafe { pthread_mutex_lock(arg.cast()) };
    std::ptr::null_mut()
}

fn robust_thread() -> String {
    let shared = map_shared(None);
    let mutex = unsafe { &mut (*shared).mutex as *mut Opaque };
    if let Err(message) = init_robust(mutex, false) {
        return message;
    }
    let mut thread = 0;
    unsafe {
        let created = pthread_create(&mut thread, std::ptr::null(), hold_and_exit, mutex.cast());
        if created != 0 {
            return format!("create-failed:{}", failed("pthread_create", created));
        }
        pthread_join(thread, std::ptr::null_mut());
    }
    robust_answer(mutex)
}

/// The child takes the lock; with `killed` it then waits for the parent's
/// SIGKILL, otherwise it just exits holding the lock. With `exec` it replaces
/// itself with another case, which exits at once.
fn robust_process(file: Option<&str>, killed: bool, exec: Option<&str>) -> String {
    let shared = map_shared(file);
    let mutex = unsafe { &mut (*shared).mutex as *mut Opaque };
    if let Err(message) = init_robust(mutex, true) {
        return message;
    }
    let pid = unsafe { fork() };
    if pid < 0 {
        return format!("fork-failed:{}", errno_of("fork", pid));
    }
    if pid == 0 {
        unsafe {
            if pthread_mutex_lock(mutex) != 0 {
                _exit(1);
            }
            (*shared).owner_ready.store(1, Ordering::SeqCst);
            if let Some(path) = exec {
                let program = cstring(path);
                let case = cstring(EXEC_IMAGE);
                let argv = [
                    program.as_ptr().cast(),
                    case.as_ptr().cast(),
                    std::ptr::null(),
                ];
                let envp = [std::ptr::null()];
                execve(program.as_ptr().cast(), argv.as_ptr(), envp.as_ptr());
                _exit(2);
            }
            if killed {
                // The parent kills this child; 10 s only bounds a broken run.
                pause_ms(10_000);
            }
            _exit(0);
        }
    }
    let ready = wait_for(
        3000,
        || unsafe { (*shared).owner_ready.load(Ordering::SeqCst) } == 1,
    );
    if killed && ready {
        unsafe { kill(pid, SIGKILL) };
    }
    reap(pid);
    if let Some(path) = file {
        unsafe { unlink(cstring(path).as_ptr().cast()) };
    }
    if !ready {
        return "owner-not-ready:owner never took the lock in 3 s".into();
    }
    robust_answer(mutex)
}

fn robust_waiter() -> String {
    let shared = map_shared(None);
    let mutex = unsafe { &mut (*shared).mutex as *mut Opaque };
    if let Err(message) = init_robust(mutex, true) {
        return message;
    }
    let owner = unsafe { fork() };
    if owner < 0 {
        return format!("fork-failed:{}", errno_of("fork", owner));
    }
    if owner == 0 {
        unsafe {
            if pthread_mutex_lock(mutex) != 0 {
                _exit(1);
            }
            (*shared).owner_ready.store(1, Ordering::SeqCst);
            pause_ms(10_000);
            _exit(0);
        }
    }
    if !wait_for(
        3000,
        || unsafe { (*shared).owner_ready.load(Ordering::SeqCst) } == 1,
    ) {
        unsafe { kill(owner, SIGKILL) };
        reap(owner);
        return "owner-not-ready:owner never took the lock in 3 s".into();
    }
    let waiter = unsafe { fork() };
    if waiter < 0 {
        let message = format!("fork-failed:{}", errno_of("fork", waiter));
        unsafe { kill(owner, SIGKILL) };
        reap(owner);
        return message;
    }
    if waiter == 0 {
        unsafe {
            (*shared).slots[3].store(1, Ordering::SeqCst);
            let first = pthread_mutex_lock(mutex);
            (*shared).slots[0].store(first, Ordering::SeqCst);
            if first == 130 {
                (*shared).slots[1].store(pthread_mutex_consistent(mutex), Ordering::SeqCst);
                (*shared).slots[2].store(pthread_mutex_unlock(mutex), Ordering::SeqCst);
            }
            _exit(0);
        }
    }
    // Slot 3 says the waiter is about to lock; the pause lets it fall asleep.
    wait_for(
        3000,
        || unsafe { (*shared).slots[3].load(Ordering::SeqCst) } == 1,
    );
    pause_ms(300);
    unsafe { kill(owner, SIGKILL) };
    reap(owner);
    let mut status = 0;
    let finished = wait_for(
        3000,
        || unsafe { waitpid(waiter, &mut status, WNOHANG) } == waiter,
    );
    if !finished {
        unsafe { kill(waiter, SIGKILL) };
        reap(waiter);
        return "waiter-stuck:pthread_mutex_lock did not return in 3 s after the owner was killed"
            .into();
    }
    let (first, consistent, unlocked) = unsafe {
        (
            (*shared).slots[0].load(Ordering::SeqCst),
            (*shared).slots[1].load(Ordering::SeqCst),
            (*shared).slots[2].load(Ordering::SeqCst),
        )
    };
    if first != 130 {
        return failed("timedlock", first);
    }
    let again = timed_lock(mutex);
    unsafe { pthread_mutex_unlock(mutex) };
    format!("{first},{consistent},{unlocked},{again}")
}

/// A fork child that exits with `code`; returns the child's exit code.
fn fork_and_reap(code: c_int) -> Result<c_int, String> {
    let pid = unsafe { fork() };
    if pid < 0 {
        return Err(format!("fork-failed:{}", errno_of("fork", pid)));
    }
    if pid == 0 {
        unsafe { _exit(code) };
    }
    Ok(exit_code(reap(pid)))
}

/// One ordinary fork, then the program makes itself non-dumpable.
fn become_non_dumpable() -> Result<(), String> {
    let first = fork_and_reap(0).map_err(|message| format!("first-{message}"))?;
    if first != 0 {
        return Err(failed("first-fork-child-exit", first));
    }
    let set = unsafe { prctl(PR_SET_DUMPABLE, 0, 0, 0, 0) };
    if set != 0 {
        return Err(format!("prctl-failed:{}", errno_of("prctl", set)));
    }
    Ok(())
}

extern "C" fn return_seven(_: *mut c_void) -> *mut c_void {
    7 as *mut c_void
}

fn dumpable_thread() -> String {
    if let Err(message) = become_non_dumpable() {
        return message;
    }
    let mut thread = 0;
    let mut result: *mut c_void = std::ptr::null_mut();
    unsafe {
        let created = pthread_create(
            &mut thread,
            std::ptr::null(),
            return_seven,
            std::ptr::null_mut(),
        );
        if created != 0 {
            return format!("create-failed:{}", failed("pthread_create", created));
        }
        pthread_join(thread, &mut result);
    }
    (result as usize).to_string()
}

fn unix_address(path: &str) -> SockaddrUn {
    let mut address = SockaddrUn {
        family: 1,
        path: [0; 108],
    };
    address.path[..path.len()].copy_from_slice(path.as_bytes());
    address
}

fn dumpable_socket() -> String {
    const PATH: &str = "/tmp/dumpable-socket.sock";
    if let Err(message) = become_non_dumpable() {
        return message;
    }
    let address = unix_address(PATH);
    let length = std::mem::size_of::<SockaddrUn>() as u32;
    let path = cstring(PATH);
    let mut byte = 0x5au8;
    unsafe {
        unlink(path.as_ptr().cast());
        let server = socket(1, 1, 0);
        let client = socket(1, 1, 0);
        let answer = if server < 0 || client < 0 {
            format!(
                "socket-failed:{}",
                errno_of("socket", format!("{server}/{client}"))
            )
        } else if let Some(result) = Some(bind(server, &address, length)).filter(|r| *r != 0) {
            format!("bind-failed:{}", errno_of("bind", result))
        } else if let Some(result) = Some(listen(server, 1)).filter(|r| *r != 0) {
            format!("listen-failed:{}", errno_of("listen", result))
        } else if let Some(result) = Some(connect(client, &address, length)).filter(|r| *r != 0) {
            format!("connect-failed:{}", errno_of("connect", result))
        } else {
            let peer = accept(server, std::ptr::null_mut(), std::ptr::null_mut());
            if peer < 0 {
                format!("accept-failed:{}", errno_of("accept", peer))
            } else {
                let sent = send(client, (&byte as *const u8).cast(), 1, 0);
                if sent != 1 {
                    format!("send-failed:{}", errno_of("send", sent))
                } else {
                    byte = 0;
                    let got = recv(peer, (&mut byte as *mut u8).cast(), 1, 0);
                    close(peer);
                    if got != 1 {
                        format!("recv-failed:{}", errno_of("recv", got))
                    } else {
                        byte.to_string()
                    }
                }
            }
        };
        close(client);
        close(server);
        unlink(path.as_ptr().cast());
        answer
    }
}

static SIGNALS: AtomicUsize = AtomicUsize::new(0);
static RUNNING: AtomicUsize = AtomicUsize::new(0);
static STOP: AtomicI32 = AtomicI32::new(0);

extern "C" fn count_signal(_: c_int) {
    SIGNALS.fetch_add(1, Ordering::SeqCst);
}

extern "C" fn idle_thread(_: *mut c_void) -> *mut c_void {
    RUNNING.fetch_add(1, Ordering::SeqCst);
    // Short sleeps with a limit: a broken run ends this thread by itself.
    for _ in 0..4000 {
        if STOP.load(Ordering::SeqCst) == 1 {
            break;
        }
        pause_ms(1);
    }
    std::ptr::null_mut()
}

/// Several live threads, a signal to each, then setuid with the threads alive:
/// both libraries signal every thread and wait for the answers.
fn thread_list() -> String {
    const COUNT: usize = 4;
    let mut threads = [0 as c_ulong; COUNT];
    unsafe { signal(SIGUSR1, count_signal as *const () as usize) };
    for thread in threads.iter_mut() {
        let created =
            unsafe { pthread_create(thread, std::ptr::null(), idle_thread, std::ptr::null_mut()) };
        if created != 0 {
            STOP.store(1, Ordering::SeqCst);
            return format!("create-failed:{}", failed("pthread_create", created));
        }
    }
    let mut kill_error = 0;
    wait_for(3000, || RUNNING.load(Ordering::SeqCst) == COUNT);
    for thread in threads {
        let sent = unsafe { pthread_kill(thread, SIGUSR1) };
        if sent != 0 {
            kill_error = sent;
        }
    }
    wait_for(3000, || SIGNALS.load(Ordering::SeqCst) == COUNT);
    let changed = unsafe { setuid(getuid()) };
    STOP.store(1, Ordering::SeqCst);
    for thread in threads {
        unsafe { pthread_join(thread, std::ptr::null_mut()) };
    }
    if changed != 0 || kill_error != 0 {
        return format!(
            "failed:{},{},signals={}",
            failed("pthread_kill", kill_error),
            errno_of("setuid", changed),
            SIGNALS.load(Ordering::SeqCst)
        );
    }
    format!("{},{changed}", SIGNALS.load(Ordering::SeqCst))
}

static DETACHED_DONE: AtomicI32 = AtomicI32::new(0);

extern "C" fn finish_detached(_: *mut c_void) -> *mut c_void {
    DETACHED_DONE.store(42, Ordering::SeqCst);
    std::ptr::null_mut()
}

fn detached_thread() -> String {
    let mut thread = 0;
    unsafe {
        let created = pthread_create(
            &mut thread,
            std::ptr::null(),
            finish_detached,
            std::ptr::null_mut(),
        );
        if created != 0 {
            return format!("create-failed:{}", failed("pthread_create", created));
        }
        pthread_detach(thread);
    }
    wait_for(3000, || DETACHED_DONE.load(Ordering::SeqCst) == 42);
    // A detached thread cannot be joined: give it time to leave, so that the
    // process does not end while the thread is still exiting.
    pause_ms(200);
    DETACHED_DONE.load(Ordering::SeqCst).to_string()
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let case = args.last().map(String::as_str).unwrap_or("");
    // The suite's own limit is 30 s; this ends a stuck run by itself first.
    unsafe { alarm(25) };
    if case == EXEC_IMAGE {
        return;
    }
    let program = match args.first() {
        Some(path) if path.contains('/') => path.clone(),
        _ => DEFAULT_SELF.to_string(),
    };
    let value = match case {
        "robust-thread" => robust_thread(),
        "robust-fork" => robust_process(None, false, None),
        "robust-fork-killed" => robust_process(None, true, None),
        "robust-exec" => robust_process(Some("/tmp/robust-exec.mutex"), false, Some(&program)),
        "robust-waiter" => robust_waiter(),
        "dumpable-fork" => match become_non_dumpable().and_then(|()| fork_and_reap(5)) {
            Ok(code) => code.to_string(),
            Err(message) => message,
        },
        "dumpable-thread" => dumpable_thread(),
        "dumpable-socket" => dumpable_socket(),
        "thread-list" => thread_list(),
        "detached-thread" => detached_thread(),
        "plain-fork" => match fork_and_reap(5) {
            Ok(code) => code.to_string(),
            Err(message) => message,
        },
        _ => {
            out("error", &format!("unknown-case:{case}"));
            std::process::exit(2);
        }
    };
    out(case, &value);
}
