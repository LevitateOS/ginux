/* Freestanding x86-64 workload installed as /usr/bin/bash for `ginux native`
 * supervision checks. `native` always runs bash with fixed arguments, so the
 * scenario is read from /scenario in the instance root. */
typedef unsigned long word;

void *memset(void *destination, int value, word length)
{
    unsigned char *bytes = destination;
    for (word at = 0; at < length; ++at) bytes[at] = (unsigned char)value;
    return destination;
}

#ifdef CLONE_SNAPSHOT_COLLISION
__attribute__((used, section(".ginux_clone_collision")))
static const char occupied_snapshot_page[4096] = {0x5a};
#endif

static long call3(long number, word a, word b, word c)
{
    long result;
    __asm__ volatile("syscall" : "=a"(result)
                     : "a"(number), "D"(a), "S"(b), "d"(c)
                     : "rcx", "r11", "memory");
    return result;
}

static long call4(long number, word a, word b, word c, word d)
{
    long result;
    register word r10 __asm__("r10") = d;
    __asm__ volatile("syscall" : "=a"(result)
                     : "a"(number), "D"(a), "S"(b), "d"(c), "r"(r10)
                     : "rcx", "r11", "memory");
    return result;
}

static long call5(long number, word a, word b, word c, word d, word e)
{
    long result;
    register word r10 __asm__("r10") = d;
    register word r8 __asm__("r8") = e;
    __asm__ volatile("syscall" : "=a"(result)
                     : "a"(number), "D"(a), "S"(b), "d"(c), "r"(r10), "r"(r8)
                     : "rcx", "r11", "memory");
    return result;
}

static long call6(long number, word a, word b, word c, word d, word e, word f)
{
    long result;
    register word r10 __asm__("r10") = d;
    register word r8 __asm__("r8") = e;
    register word r9 __asm__("r9") = f;
    __asm__ volatile("syscall" : "=a"(result)
                     : "a"(number), "D"(a), "S"(b), "d"(c), "r"(r10), "r"(r8), "r"(r9)
                     : "rcx", "r11", "memory");
    return result;
}

static void print(const char *value)
{
    word count = 0;
    while (value[count]) ++count;
    call3(1, 1, (word)value, count);
}

/* One write per line: supervisor audit lines share stdout. */
static void print_result(const char *label, long value)
{
    char line[96];
    char digits[24];
    word length = 0, at = sizeof digits;
    word magnitude = value < 0 ? -(word)value : (word)value;
    do digits[--at] = '0' + magnitude % 10; while (magnitude /= 10);
    if (value < 0) digits[--at] = '-';
    while (*label && length < sizeof line - 26) line[length++] = *label++;
    while (at < sizeof digits) line[length++] = digits[at++];
    line[length++] = '\n';
    call3(1, 1, (word)line, length);
}

/* The supervisor answers TIOCGPGRP itself on a descriptor it tracks as the
 * console; any other descriptor gets the host's answer (ENOTTY or EBADF). */
static long tracked_as_console(long fd)
{
    int group = 0;
    return call3(16, fd, 0x540f /* TIOCGPGRP */, (word)&group) == 0;
}

/* Run one call in a child, which owns a copy of the descriptor table, and
 * report whether 240 is still the instance /dev/null and 241 the console,
 * neither one close-on-exec. With probe labels the child also reports
 * F_GETFD of the workload's descriptors 239, 242, 250, 300 and 301 after
 * the call, and whether 250, a console copy, is still tracked as one. */
static void protected_step(const char *label, const char *intact, const char *const *probes,
                           long number, word a, word b, word c)
{
    static const long probed[5] = {239, 242, 250, 300, 301};
    int status = 0;
    long pid = call3(57, 0, 0, 0);
    if (pid == 0) {
        print_result(label, call3(number, a, b, c));
        for (int at = 0; probes && at < 5; ++at)
            print_result(probes[at], call3(72, probed[at], 1 /* F_GETFD */, 0));
        if (probes) print_result(probes[5], tracked_as_console(250));
        call3(231, call3(72, 240, 1, 0) == 0 && call3(72, 241, 1, 0) == 0
                   && call3(1, 240, (word)"P\n", 2) == 2 && call3(1, 241, (word)"P\n", 2) == 2
                   && tracked_as_console(241), 0, 0);
    }
    print_result(intact, pid > 0 && call4(61, pid, (word)&status, 0, 0) == pid
                         && status == 256);
}

/* PREFIX followed by the decimal NUMBER, terminated, in OUTPUT. */
static const char *fd_path(char *output, const char *prefix, word number)
{
    char digits[24];
    word count = 0, at = 0;
    do digits[count++] = (char)('0' + number % 10); while ((number /= 10) != 0);
    while (*prefix) output[at++] = *prefix++;
    while (count) output[at++] = digits[--count];
    output[at] = 0;
    return output;
}

/* Read up to 63 bytes of FD and report whether they are exactly EXPECTED. */
static long reads_exactly(long fd, const char *expected)
{
    char buffer[64];
    long count = fd < 0 ? fd : call3(0, fd, (word)buffer, sizeof buffer - 1);
    long at = 0;
    if (count < 0) return 0;
    while (at < count && expected[at] && buffer[at] == expected[at]) ++at;
    return at == count && expected[at] == 0;
}

/* Whether COUNT bytes at LEFT and RIGHT are equal. */
static int bytes_equal(const char *left, const char *right, word count)
{
    for (word at = 0; at < count; ++at)
        if (left[at] != right[at]) return 0;
    return 1;
}

/* What descriptor FD reads from its start, as one digit: 0 an empty file or
 * the null device, 1 /proc/self/stat, 2 /proc/version, 3 /tmp/table-file,
 * 9 a closed descriptor, 8 any other error. */
static long table_state(long fd)
{
    char byte = 0;
    call3(8, fd, 0, 0);
    long count = call3(0, fd, (word)&byte, 1);
    if (count <= 0) return count == 0 ? 0 : count == -9 ? 9 : 8;
    return byte >= '0' && byte <= '9' ? 1 : byte == 'G' ? 2 : 3;
}

static long table_is_virtual(long fd)
{
    char path[48], link[64];
    return call3(89, (word)fd_path(path, "/proc/self/fd/", fd), (word)link, sizeof link) >= 6
        && bytes_equal(link, "/proc/", 6);
}

static volatile long table_stat, table_version, table_null, table_opened, table_seen;

/* Replace 50, put a virtual file on 51 and close 52, in whichever table the
 * caller has. */
static void table_change(void)
{
    call3(33, table_null, 50, 0);
    call3(33, table_version, 51, 0);
    call3(3, 52, 0, 0);
    table_opened = call3(2, (word)"/proc/version", 0, 0);
}

/* Leave the shared table, and close 50 in the caller's own one only. */
static void table_unshare(void)
{
    call3(436, 50, 50, 2 /* CLOSE_RANGE_UNSHARE */);
    table_seen = table_state(50) * 10 + table_state(51);
}

/* The exit status of a forked or cloned CHILD, or -1. */
static long table_wait(long child)
{
    int status = -1;
    return child > 0 && call4(61, child, (word)&status, 0, 0) == child && (status & 127) == 0
        ? status >> 8 : -1;
}

static volatile long thread_open_result = -1000;
static volatile long thread_spawn_wait = -1000;
static volatile long thread_spawn_status = -1;

/* A CLONE_THREAD child that opens PATH read-only, stores the result in
 * thread_open_result and exits. */
long native_thread_open(word flags, word stack, const char *path);
__asm__(".global native_thread_open\n"
        "native_thread_open:\n"
        "push %r12\n"
        "mov %rdx, %r12\n"
        "xor %edx, %edx\n"
        "xor %r10d, %r10d\n"
        "xor %r8d, %r8d\n"
        "mov $56, %eax\n"
        "syscall\n"
        "test %rax, %rax\n"
        "jnz 2f\n"
        "mov $2, %eax\n"
        "mov %r12, %rdi\n"
        "xor %esi, %esi\n"
        "xor %edx, %edx\n"
        "syscall\n"
        "mov %rax, thread_open_result(%rip)\n"
        "mov $60, %eax\n"
        "xor %edi, %edi\n"
        "syscall\n"
        "ud2\n"
        "2: pop %r12\n"
        "ret\n");

static volatile long dup2_loop_stop;
static volatile long dup2_loop_done;

/* A CLONE_THREAD child that, until dup2_loop_stop is set, puts SOURCE on
 * TARGET with dup2 and closes TARGET again, then sets dup2_loop_done. */
long native_dup2_loop(word flags, word stack, word source, word target);
__asm__(".global native_dup2_loop\n"
        "native_dup2_loop:\n"
        "push %r12\n"
        "push %r13\n"
        "mov %rdx, %r12\n"
        "mov %rcx, %r13\n"
        "xor %edx, %edx\n"
        "xor %r10d, %r10d\n"
        "xor %r8d, %r8d\n"
        "mov $56, %eax\n"
        "syscall\n"
        "test %rax, %rax\n"
        "jnz 2f\n"
        "1: cmpq $0, dup2_loop_stop(%rip)\n"
        "jne 3f\n"
        "mov $33, %eax\n"
        "mov %r12, %rdi\n"
        "mov %r13, %rsi\n"
        "syscall\n"
        "mov $3, %eax\n"
        "mov %r13, %rdi\n"
        "syscall\n"
        "jmp 1b\n"
        "3: movq $1, dup2_loop_done(%rip)\n"
        "mov $60, %eax\n"
        "xor %edi, %edi\n"
        "syscall\n"
        "ud2\n"
        "2: pop %r13\n"
        "pop %r12\n"
        "ret\n");

static volatile long yield_signals;

static void yield_signal_handler(int signal)
{
    (void)signal;
    ++yield_signals;
}

static int sigchld_pipe = -1;
static volatile int sigchld_seen;

static void sigchld_handler(int signal)
{
    (void)signal;
    sigchld_seen = 1;
    call3(1, sigchld_pipe, (word)"c", 1);
}

/* Wait in userspace, with no syscall, until *cell leaves its initial value.
 * The bound is a few seconds, so a broken supervisor fails the check. */
static void wait_for_cell(volatile long *cell, long initial)
{
    for (long spins = 0; *cell == initial && spins < 100000000; ++spins)
        __asm__ volatile("pause");
}

/* Wait until the kernel has cleared a CLONE_CHILD_CLEARTID cell: the thread is
 * then gone, and nothing of it is left to be caught in a stop at exit. */
static void join_thread(volatile int *ctid)
{
    for (long spins = 0; *ctid != 0 && spins < 100000000; ++spins)
        __asm__ volatile("pause");
}

static volatile long thread_sigchld_tid;

static void thread_sigchld_handler(int signal)
{
    (void)signal;
    thread_sigchld_tid = call3(186, 0, 0, 0);
}

static volatile int restart_signals;

void sigchld_restorer(void);

static void restart_handler(int signal)
{
    (void)signal;
    ++restart_signals;
}

/* Run NUMBER while CHILDREN children exit, 50 ms and 300 ms into it. Under
 * ptrace a child's SIGCHLD, ignored by default, still interrupts the call; a
 * timed poll, relative clock_nanosleep or timed futex wait then returns
 * ERESTART_RESTARTBLOCK and Linux continues it as restart_syscall. */
static long while_children_exit(int children, long number, word a, word b, word c, word d)
{
    static const word delays[2][2] = {{0, 50000000}, {0, 300000000}};
    long pids[2] = {0, 0};
    int status = 0;
    for (int at = 0; at < children; ++at) {
        pids[at] = call3(57, 0, 0, 0);
        if (pids[at] == 0) {
            call4(230, 1 /* CLOCK_MONOTONIC */, 0, (word)delays[at], 0);
            call3(231, 0, 0, 0);
        }
    }
    long result = call4(number, a, b, c, d);
    for (int at = 0; at < children; ++at) call4(61, pids[at], (word)&status, 0, 0);
    return result;
}

/* What a SIGUSR1 handler saw in its ucontext: count, rip, rax, rdi, rsi.
 * scripts/test-native-replay-signal.py reads it from the fixture's memory. */
static volatile word replay_signal_context[5];

static void replay_signal_handler(int signal, void *info, void *context)
{
    /* x86-64 ucontext: uc_flags, uc_link, uc_stack (24 bytes), then
     * sigcontext r8..r15, rdi, rsi, rbp, rbx, rdx, rax, rcx, rsp, rip. */
    const word *registers = (const word *)((const char *)context + 40);
    (void)signal;
    (void)info;
    replay_signal_context[1] = registers[16];
    replay_signal_context[2] = registers[13];
    replay_signal_context[3] = registers[8];
    replay_signal_context[4] = registers[9];
    ++replay_signal_context[0];
}

/* A CLONE_THREAD child that stores its virtual tid in *child_tid, then spins
 * until *go is nonzero and exits. The parent_tid argument is the clone
 * CLONE_PARENT_SETTID cell the caller passes in rdx. */
long native_thread_record_tid(word flags, word stack, volatile long *parent_tid,
                              volatile long *child_tid, volatile long *go);
__asm__(".global native_thread_record_tid\n"
        "native_thread_record_tid:\n"
        "push %r12\n"
        "push %r13\n"
        "push %r14\n"
        "mov %rdx, %r12\n"
        "mov %rcx, %r13\n"
        "mov %r8, %r14\n"
        "xor %r10d, %r10d\n"
        "xor %r8d, %r8d\n"
        "mov $56, %eax\n"
        "syscall\n"
        "test %rax, %rax\n"
        "jnz 2f\n"
        "mov $186, %eax\n"
        "syscall\n"
        "mov %rax, (%r13)\n"
        "1: mov (%r14), %rax\n"
        "test %rax, %rax\n"
        "jz 1b\n"
        "mov $60, %eax\n"
        "xor %edi, %edi\n"
        "syscall\n"
        "ud2\n"
        "2: pop %r14\n"
        "pop %r13\n"
        "pop %r12\n"
        "ret\n");

static volatile long thread_signals;

static void thread_signal_handler(int signal)
{
    (void)signal;
    __sync_fetch_and_add(&thread_signals, 1);
}

/* The sender fields of the last SA_SIGINFO signal seen: index 0 is the
 * signal sent by kill and tgkill, index 1 is SIGCHLD. */
static volatile long sender_hits[2], sender_pid[2], sender_uid[2], sender_code[2],
    sender_status[2];

static void sender_handler(int signal, void *info, void *context)
{
    unsigned char *record = info;
    int at = signal == 17;
    (void)context;
    sender_code[at] = *(int *)(record + 8);
    sender_pid[at] = *(int *)(record + 16);
    sender_uid[at] = *(unsigned *)(record + 20);
    sender_status[at] = *(int *)(record + 24);
    __sync_fetch_and_add(&sender_hits[at], 1);
}

/* A CLONE_THREAD child that calls function(argument) on its own stack and
 * exits. */
long robust_thread_run(word flags, word stack, volatile int *parent_tid,
                       volatile int *child_tid, void (*function)(void *), void *argument);
__asm__(".global robust_thread_run\n"
        "robust_thread_run:\n"
        "push %r12\n"
        "push %r13\n"
        "mov %r8, %r12\n"
        "mov %r9, %r13\n"
        "mov %rcx, %r10\n"
        "xor %r8d, %r8d\n"
        "mov $56, %eax\n"
        "syscall\n"
        "test %rax, %rax\n"
        "jnz 1f\n"
        "mov %r13, %rdi\n"
        "call *%r12\n"
        "mov $60, %eax\n"
        "xor %edi, %edi\n"
        "syscall\n"
        "ud2\n"
        "1: pop %r13\n"
        "pop %r12\n"
        "ret\n");

/* VM|FS|FILES|SIGHAND|THREAD|SYSVSEM|PARENT_SETTID|CHILD_CLEARTID */
#define JOINED_THREAD 0x350f00
#define PAUSE_MS 1000000

/* Wait at most 3 seconds for *CELL to stop being VALUE. */
static int wait_changed(volatile int *cell, int value)
{
    const word pause[2] = {0, 50 * PAUSE_MS};
    for (int at = 0; at < 60 && *cell == value; ++at)
        call4(202, (word)cell, 0 /* FUTEX_WAIT */, (word)value, (word)pause);
    return *cell != value;
}

/* struct robust_list_head of linux/futex.h, and a lock whose word is its
 * owner's tid with bit 31 for waiters. */
struct robust_list { void *first; long offset; void *pending; };
struct robust_lock { void *next; volatile int owner; int unused; };

/* What the owner of a robust lock needs, in memory that outlives it. */
struct robust_owner {
    struct robust_lock lock;
    struct robust_list list;
    volatile int tid, joined, ready;
};

/* Lock LOCK as TID and put it on LIST, or only name it there as the lock
 * being taken. */
static void robust_take(struct robust_list *list, struct robust_lock *lock, int tid, int pending)
{
    list->offset = (long)((char *)&lock->owner - (char *)lock);
    list->pending = pending ? lock : 0;
    list->first = pending ? (void *)list : lock;
    lock->next = list;
    call3(273, (word)list, sizeof *list, 0);
    lock->owner = tid;
}

/* Whether the kernel took the lock from a dead owner: FUTEX_OWNER_DIED is set
 * and no tid is left. */
static int robust_freed(const struct robust_lock *lock)
{
    return (lock->owner & 0x7fffffff) == 0x40000000;
}

/* The owner's part of a thread that returns, or is held until it is killed. */
static void robust_thread(void *argument)
{
    struct robust_owner *owner = argument;
    robust_take(&owner->list, &owner->lock, owner->tid, 0);
    owner->ready = 1;
}

static void robust_thread_held(void *argument)
{
    static volatile int never;
    robust_thread(argument);
    wait_changed(&never, 0);
}

/* Whether get_robust_list says that the caller has no list. */
static volatile int robust_none;

static void robust_query_none(void *argument)
{
    word head = 1, length = 1;
    (void)argument;
    robust_none = call3(274, 0, (word)&head, (word)&length) == 0 && head == 0 && length == 24;
}

/* A thread that ends with a list of locks, and says so just before. */
static struct robust_list robust_long_list;
static volatile int robust_ending;

static void robust_end_with_list(void *argument)
{
    (void)argument;
    call3(273, (word)&robust_long_list, sizeof robust_long_list, 0);
    __sync_fetch_and_add(&robust_ending, 1);
    call3(202, (word)&robust_ending, 1 /* FUTEX_WAKE */, 1);
}

/* Start COUNT such threads, each when the one before it is ending, so that few
 * are alive at any time. The list has LENGTH locks of somebody else. */
static long robust_fill(int length, int count)
{
    static struct robust_lock locks[2048];
    static char stacks[8][4096] __attribute__((aligned(16)));
    int unused, at;
    for (at = 0; at < length; ++at) locks[at].next = &locks[at + 1], locks[at].owner = 0x7777;
    locks[length - 1].next = &robust_long_list;
    robust_long_list.first = locks;
    robust_long_list.offset = (long)((char *)&locks->owner - (char *)locks);
    for (at = 0; at < count; ++at) {
        if (robust_thread_run(0x10f00 /* VM|FS|FILES|SIGHAND|THREAD */,
                              (word)(stacks[at % 8] + sizeof stacks[0]), &unused, &unused,
                              robust_end_with_list, 0) <= 0)
            break;
        while (robust_ending <= at) wait_changed(&robust_ending, at);
    }
    return at;
}

/* Threads that own eight locks each and end together; how many are freed. */
enum { TOGETHER = 100, EACH = 8 };
static struct robust_lock together_locks[TOGETHER][EACH];
static volatile int together_ready, together_go;

static void robust_end_together(void *argument)
{
    struct robust_lock *locks = argument;
    struct robust_list list;
    int tid = (int)call3(186, 0, 0, 0);
    robust_take(&list, &locks[EACH - 1], tid, 0);
    for (int at = EACH - 1; at-- > 0; locks[at].owner = tid) locks[at].next = &locks[at + 1];
    list.first = locks;
    __sync_fetch_and_add(&together_ready, 1);
    call3(202, (word)&together_ready, 1 /* FUTEX_WAKE */, 1);
    wait_changed(&together_go, 0);
}

static long robust_together(void)
{
    static char stacks[TOGETHER][4096] __attribute__((aligned(16)));
    static volatile int joined[TOGETHER];
    int tid, seen;
    long freed = 0;
    for (int at = 0; at < TOGETHER; ++at) {
        joined[at] = 1;
        if (robust_thread_run(JOINED_THREAD, (word)(stacks[at] + sizeof stacks[0]), &tid,
                              &joined[at], robust_end_together, together_locks[at]) <= 0)
            return -1;
    }
    while ((seen = together_ready) < TOGETHER) wait_changed(&together_ready, seen);
    together_go = 1;
    call3(202, (word)&together_go, 1 /* FUTEX_WAKE */, TOGETHER);
    for (int at = 0; at < TOGETHER; ++at) {
        wait_changed(&joined[at], 1);
        for (int lock = 0; lock < EACH; ++lock) freed += robust_freed(&together_locks[at][lock]);
    }
    return freed;
}

/* Reap PID and report whether its wait status is EXPECTED. */
static int reaped_with(long pid, int expected)
{
    int status = -1;
    long waited = -1;
    for (int at = 0; pid > 0 && at < 100 && waited != pid; ++at)
        waited = call4(61, pid, (word)&status, 0, 0);
    return waited == pid && status == expected;
}

/* The list or value buffer of the xattr calls below, which none may write. */
static unsigned char xattr_buffer[64];

static int xattr_buffer_untouched(void)
{
    for (word at = 0; at < sizeof xattr_buffer; ++at)
        if (xattr_buffer[at] != 0xa5) return 0;
    return 1;
}

/* One xattr call of any form on FILE, a path or a descriptor: its result, or
 * -1000 if it changed an argument register or the buffer. The value of a set
 * form is the buffer, its size 64 and its flags 0. */
static long xattr_on(long number, word file)
{
    register word r10 __asm__("r10") = sizeof xattr_buffer;
    register word r8 __asm__("r8") = 0;
    register word r9 __asm__("r9") = 0x0909;
    int list = number >= 194 && number <= 196;
    word rdi = file, rdx = list ? sizeof xattr_buffer : (word)xattr_buffer;
    word second = list ? (word)xattr_buffer : (word)"user.ginux", rsi = second, third = rdx;
    long result = number;
    __asm__ volatile("syscall"
                     : "+a"(result), "+D"(rdi), "+S"(rsi), "+d"(rdx), "+r"(r10), "+r"(r8),
                       "+r"(r9)
                     : : "rcx", "r11", "memory");
    if (rdi != file || rsi != second || rdx != third || r10 != sizeof xattr_buffer || r8 != 0
        || r9 != 0x0909 || !xattr_buffer_untouched()) {
        memset(xattr_buffer, 0xa5, sizeof xattr_buffer);
        return -1000;
    }
    return result;
}

/* What an xattr call answers once its file resolves. */
static long xattr_absent(long number)
{
    return number >= 194 && number <= 196 ? 0 : number >= 191 && number <= 193 ? -61 : -95;
}

/* Whether every path form answers for PATH as newfstatat and faccessat2
 * resolve it, followed or not. */
static int xattr_path_parity(const char *path)
{
    static char status[144];
    for (long number = 188; number < 200; ++number) {
        if ((number - 188) % 3 == 2) continue;
        long flags = (number - 188) % 3 ? 0x100 /* AT_SYMLINK_NOFOLLOW */ : 0;
        long found = call4(262, (word)-100, (word)path, (word)status, flags);
        if (found == 0) found = xattr_absent(number);
        if (xattr_on(number, (word)path) != found) return 0;
    }
    return 1;
}

static long xattr_rounds(long rounds)
{
    long kept = 0;
    for (long round = 0; round < rounds; ++round) {
        long number = 188 + round % 12;
        word file = (number - 188) % 3 == 2 ? 0 : (word)"/xattr/file";
        kept += xattr_on(number, file) == xattr_absent(number);
    }
    return kept;
}

static volatile long xattr_thread_kept = -1;

__attribute__((used)) static void xattr_thread(void)
{
    xattr_thread_kept = xattr_rounds(240);
}

/* A CLONE_THREAD child that runs xattr_thread on its own stack and exits. */
long native_thread_xattr(word flags, word stack);
__asm__(".global native_thread_xattr\n"
        "native_thread_xattr:\n"
        "xor %edx, %edx\n"
        "xor %r10d, %r10d\n"
        "xor %r8d, %r8d\n"
        "mov $56, %eax\n"
        "syscall\n"
        "test %rax, %rax\n"
        "jnz 2f\n"
        "call xattr_thread\n"
        "mov $60, %eax\n"
        "xor %edi, %edi\n"
        "syscall\n"
        "ud2\n"
        "2: ret\n");

static void print_replay_signal(word caller_rdi, word caller_rsi)
{
    print_result("GINUX_FIXTURE: replay-signal-handled=", replay_signal_context[0]);
    print_result("GINUX_FIXTURE: replay-signal-handler-args-match=",
                 replay_signal_context[0] == 0
                     || (replay_signal_context[3] == caller_rdi
                         && replay_signal_context[4] == caller_rsi));
}

static long replay_signal_blocking_send(int restart)
{
    struct address { unsigned short family, port; unsigned address; char zero[8]; };
    struct address loopback = {2, restart ? 0xa446 : 0xa346,
                               0x0100007f, {0}}; /* 18083 or 18084 */
    static char fill[4096], payload = 'r', drained[65536];
    int send_buffer = 1024, status = 0;
    struct { word seconds, nanoseconds; } pause = {0, 50000000};
    struct { word handler, flags, restorer, mask; } action = {
        (word)replay_signal_handler,
        0x04000004 | (restart ? 0x10000000 : 0) /* SA_RESTORER | SA_SIGINFO | SA_RESTART */,
        (word)sigchld_restorer, 0};
    long listener = call3(41, 2, 1 /* SOCK_STREAM */, 0);
    long sender = call3(41, 2, 1, 0);
    if (listener < 0 || sender < 0
        || call5(54, sender, 1 /* SOL_SOCKET */, 7 /* SO_SNDBUF */,
                 (word)&send_buffer, sizeof send_buffer) < 0
        || call5(54, listener, 1 /* SOL_SOCKET */, 8 /* SO_RCVBUF */,
                 (word)&send_buffer, sizeof send_buffer) < 0
        || call3(49, listener, (word)&loopback, sizeof loopback) < 0
        || call3(50, listener, 1, 0) < 0
        || call3(42, sender, (word)&loopback, sizeof loopback) < 0)
        return -100;
    long receiver = call3(43, listener, 0, 0);
    if (receiver < 0 || call3(72, sender, 4 /* F_SETFL */, 0x800 /* O_NONBLOCK */) < 0)
        return -101;
    long filled = 0;
    for (int attempt = 0; attempt < 1024; ++attempt) {
        long sent = call6(44, sender, (word)fill, sizeof fill, 0, 0, 0);
        if (sent == -11) break;
        if (sent <= 0) return -102;
        filled += sent;
    }
    if (filled == 0 || call3(72, sender, 4 /* F_SETFL */, 0) < 0
        || call4(13, 10, (word)&action, 0, 8) != 0)
        return -103;
    long child = call3(57, 0, 0, 0);
    if (child == 0) {
        call3(72, receiver, 4 /* F_SETFL */, 0x800 /* O_NONBLOCK */);
        for (int round = 0; round < 10; ++round) {
            call3(35, (word)&pause, 0, 0);
            while (call6(45, receiver, (word)drained, sizeof drained, 0, 0, 0) > 0) {}
        }
        call3(231, 0, 0, 0);
    }
    if (child < 0) return -104;
    print_result("GINUX_FIXTURE: replay-signal-ready=", 1);
    long result = call6(44, sender, (word)&payload, 1, 0, 0, 0);
    call4(61, child, (word)&status, 0, 0);
    print_result("GINUX_FIXTURE: replay-signal-blocking-send=", result);
    print_replay_signal(sender, (word)&payload);
    return result;
}

static volatile int close_range_signals;
static volatile long close_range_handler_250 = 1, close_range_handler_fd = -1;

/* A handler for a signal sent during a close_range runs after the whole
 * call: the workload's 250 is already closed, and a descriptor it opens
 * stays open. */
static void close_range_handler(int signal)
{
    (void)signal;
    ++close_range_signals;
    close_range_handler_250 = call3(72, 250, 1 /* F_GETFD */, 0);
    close_range_handler_fd = call3(2, (word)"/scenario", 0, 0);
}

void sigchld_restorer(void);
__asm__(".global sigchld_restorer\n"
        "sigchld_restorer:\n"
        "mov $15, %rax\n"
        "syscall\n");

long native_thread_trap(word flags, word stack);
__asm__(".global native_thread_trap\n"
        "native_thread_trap:\n"
        "xor %edx, %edx\n"
        "xor %r10d, %r10d\n"
        "xor %r8d, %r8d\n"
        "mov $56, %eax\n"
        "syscall\n"
        "test %rax, %rax\n"
        "jnz 1f\n"
        "int3\n"
        "ud2\n"
        "1: ret\n");

long native_clone_spawn(void *args, word size);
__asm__(".global native_clone_spawn\n"
        "native_clone_spawn:\n"
        "mov $435, %rax\n"
        "syscall\n"
        "test %rax, %rax\n"
        "jnz 1f\n"
        "mov $7, %edi\n"
        "mov $231, %eax\n"
        "syscall\n"
        "ud2\n"
        "1: ret\n");

/* clone3(args, size) of a CLONE_THREAD child that, as its first act, stores the
 * rdi and rsi it sees into the two words at rdx (the syscall ABI preserves
 * every register but rax, rcx and r11) and exits. The caller gets the clone3
 * result. */
long native_clone3_thread_regs(void *args, word size, volatile word *seen);
__asm__(".global native_clone3_thread_regs\n"
        "native_clone3_thread_regs:\n"
        "mov $435, %eax\n"
        "syscall\n"
        "test %rax, %rax\n"
        "jnz 1f\n"
        "mov %rdi, (%rdx)\n"
        "mov %rsi, 8(%rdx)\n"
        "mov $60, %eax\n"
        "xor %edi, %edi\n"
        "syscall\n"
        "ud2\n"
        "1: ret\n");

/* What the SA_SIGINFO handler of the timer scenarios saw last, and in which
 * thread it ran. */
static volatile long timer_hits, timer_code, timer_first, timer_thread;

static void timer_handler(int signal, void *info, void *context)
{
    (void)signal;
    (void)context;
    timer_code = ((int *)info)[2];
    timer_first = ((int *)info)[4];
    timer_thread = call3(186, 0, 0, 0);
    __sync_fetch_and_add(&timer_hits, 1);
}

/* timer_create(CLOCK_MONOTONIC) with the given event; the id or an errno. */
static long make_timer(int notify, int signal, long thread, word value)
{
    struct { word value; int signal, notify, thread, unused[11]; } event = {
        value, signal, notify, (int)thread, {0}};
    int id = -1;
    long result = call3(222, 1, (word)&event, (word)&id);
    return result == 0 ? id : result;
}

static long arm_timer(long id, word nanoseconds)
{
    word setting[4] = {0, 0, nanoseconds / 1000000000, nanoseconds % 1000000000};
    return call4(223, (word)id, 0, (word)setting, 0);
}

/* Sleep until *counter reaches WANTED, for at most five seconds. */
static void await_count(const volatile long *counter, long wanted)
{
    const word step[2] = {0, 5000000};
    for (int at = 0; at < 1000 && *counter < wanted; ++at)
        call4(230, 1, 0, (word)step, 0);
}

/* clone3(args, size) of a CLONE_THREAD child that sets *alive, spins until
 * *go is nonzero, and exits. Both cells arrive in rdx and r8, which the
 * syscall ABI preserves. The caller gets the clone3 result. */
long native_clone3_thread_hold(void *args, word size, volatile long *go, word unused,
                               volatile long *alive);
__asm__(".global native_clone3_thread_hold\n"
        "native_clone3_thread_hold:\n"
        "mov $435, %eax\n"
        "syscall\n"
        "test %rax, %rax\n"
        "jnz 2f\n"
        "movq $1, (%r8)\n"
        "1: mov (%rdx), %rax\n"
        "test %rax, %rax\n"
        "jz 1b\n"
        "mov $60, %eax\n"
        "xor %edi, %edi\n"
        "syscall\n"
        "ud2\n"
        "2: ret\n");

/* A CLONE_THREAD child that loops in getpid until its thread group is killed.
 * The group exit (exit_group in another thread, or a SIGKILL) ends this
 * thread even while its ptrace stop is reported and unhandled. */
long native_thread_spin(word flags, word stack);
__asm__(".global native_thread_spin\n"
        "native_thread_spin:\n"
        "push %r12\n"
        "xor %edx, %edx\n"
        "xor %r10d, %r10d\n"
        "xor %r8d, %r8d\n"
        "mov $56, %eax\n"
        "syscall\n"
        "test %rax, %rax\n"
        "jnz 2f\n"
        "1: mov $39, %eax\n"
        "syscall\n"
        "jmp 1b\n"
        "2: pop %r12\n"
        "ret\n");

/* A CLONE_THREAD child that stores the result of syscall `number` with
 * arguments a and b in *result and exits. */
long native_thread_call(word flags, word stack, word number, word a, word b,
                        volatile long *result);
__asm__(".global native_thread_call\n"
        "native_thread_call:\n"
        "push %r12\n"
        "push %r13\n"
        "push %r14\n"
        "push %r15\n"
        "mov %rdx, %r12\n"
        "mov %rcx, %r13\n"
        "mov %r8, %r14\n"
        "mov %r9, %r15\n"
        "xor %edx, %edx\n"
        "xor %r10d, %r10d\n"
        "xor %r8d, %r8d\n"
        "mov $56, %eax\n"
        "syscall\n"
        "test %rax, %rax\n"
        "jnz 1f\n"
        "mov %r12, %rax\n"
        "mov %r13, %rdi\n"
        "mov %r14, %rsi\n"
        "xor %edx, %edx\n"
        "syscall\n"
        "mov %rax, (%r15)\n"
        "mov $60, %eax\n"
        "xor %edi, %edi\n"
        "syscall\n"
        "ud2\n"
        "1: pop %r15\n"
        "pop %r14\n"
        "pop %r13\n"
        "pop %r12\n"
        "ret\n");

/* A CLONE_THREAD child that stores the result of wait4(pid, status, 0, 0) in
 * *result and exits. Unlike native_thread_call it takes the child tid cell
 * that CLONE_CHILD_CLEARTID needs. */
long native_thread_wait4(word flags, word stack, word pid, volatile int *status,
                         volatile long *result, volatile int *ctid);
__asm__(".global native_thread_wait4\n"
        "native_thread_wait4:\n"
        "push %r12\n"
        "push %r13\n"
        "push %r14\n"
        "mov %rdx, %r12\n"
        "mov %rcx, %r13\n"
        "mov %r8, %r14\n"
        "mov %r9, %r10\n"
        "xor %edx, %edx\n"
        "xor %r8d, %r8d\n"
        "mov $56, %eax\n"
        "syscall\n"
        "test %rax, %rax\n"
        "jnz 1f\n"
        "mov $61, %eax\n"
        "mov %r12, %rdi\n"
        "mov %r13, %rsi\n"
        "xor %edx, %edx\n"
        "xor %r10d, %r10d\n"
        "syscall\n"
        "mov %rax, (%r14)\n"
        "mov $60, %eax\n"
        "xor %edi, %edi\n"
        "syscall\n"
        "ud2\n"
        "1: pop %r14\n"
        "pop %r13\n"
        "pop %r12\n"
        "ret\n");

/* A CLONE_THREAD child that forks, stores the new process's id in *result and
 * exits. The forked process exits with status 7. */
long native_thread_fork(word flags, word stack, volatile long *result, volatile int *ctid);
__asm__(".global native_thread_fork\n"
        "native_thread_fork:\n"
        "push %r12\n"
        "mov %rdx, %r12\n"
        "mov %rcx, %r10\n"
        "xor %edx, %edx\n"
        "xor %r8d, %r8d\n"
        "mov $56, %eax\n"
        "syscall\n"
        "test %rax, %rax\n"
        "jnz 2f\n"
        "mov $17, %edi\n"
        "xor %esi, %esi\n"
        "xor %edx, %edx\n"
        "xor %r10d, %r10d\n"
        "xor %r8d, %r8d\n"
        "mov $56, %eax\n"
        "syscall\n"
        "test %rax, %rax\n"
        "jnz 1f\n"
        "mov $7, %edi\n"
        "mov $231, %eax\n"
        "syscall\n"
        "ud2\n"
        "1: mov %rax, (%r12)\n"
        "mov $60, %eax\n"
        "xor %edi, %edi\n"
        "syscall\n"
        "ud2\n"
        "2: pop %r12\n"
        "ret\n");

/* A CLONE_THREAD child that stores its tid in *tid, then spins in userspace
 * until *stop is nonzero and exits. */
long native_thread_idle(word flags, word stack, volatile long *tid, volatile long *stop,
                        volatile int *ctid);
__asm__(".global native_thread_idle\n"
        "native_thread_idle:\n"
        "push %r12\n"
        "push %r13\n"
        "mov %rdx, %r12\n"
        "mov %rcx, %r13\n"
        "mov %r8, %r10\n"
        "xor %edx, %edx\n"
        "xor %r8d, %r8d\n"
        "mov $56, %eax\n"
        "syscall\n"
        "test %rax, %rax\n"
        "jnz 2f\n"
        "mov $186, %eax\n"
        "syscall\n"
        "mov %rax, (%r12)\n"
        "1: pause\n"
        "cmpq $0, (%r13)\n"
        "je 1b\n"
        "mov $60, %eax\n"
        "xor %edi, %edi\n"
        "syscall\n"
        "ud2\n"
        "2: pop %r13\n"
        "pop %r12\n"
        "ret\n");

/* A CLONE_THREAD child that sets *ran to 1 and exits, with the tid cells and
 * TLS pointer given to clone. */
long native_thread_flag(word flags, word stack, word ptid, word ctid, word tls,
                        volatile long *ran);
__asm__(".global native_thread_flag\n"
        "native_thread_flag:\n"
        "push %r12\n"
        "mov %r9, %r12\n"
        "mov %rcx, %r10\n"
        "mov $56, %eax\n"
        "syscall\n"
        "test %rax, %rax\n"
        "jnz 1f\n"
        "movq $1, (%r12)\n"
        "mov $60, %eax\n"
        "xor %edi, %edi\n"
        "syscall\n"
        "ud2\n"
        "1: pop %r12\n"
        "ret\n");

static volatile long descriptor_mutation_start;
static volatile long descriptor_mutation_entered;
static volatile long descriptor_mutation_result = -1000;
static volatile long descriptor_sibling_start;
static volatile long descriptor_sibling_entered;
static volatile long descriptor_sibling_result = -1000;

/* Two CLONE_FILES threads used to force a descriptor-table interleaving. The
 * first blocks in F_SETLKW while the host test owns the conflicting lock. The
 * second attempts dup only after the first entered its syscall. */
long native_gated_fcntl(word flags, word stack, const void *lock);
__asm__(".global native_gated_fcntl\n"
        "native_gated_fcntl:\n"
        "push %r12\n"
        "mov %rdx, %r12\n"
        "xor %edx, %edx\n"
        "xor %r10d, %r10d\n"
        "xor %r8d, %r8d\n"
        "mov $56, %eax\n"
        "syscall\n"
        "test %rax, %rax\n"
        "jnz 2f\n"
        "1: cmpl $0, descriptor_mutation_start(%rip)\n"
        "je 1b\n"
        "movq $1, descriptor_mutation_entered(%rip)\n"
        "mov $72, %eax\n"
        "mov $1, %edi\n"
        "mov $7, %esi\n"
        "mov %r12, %rdx\n"
        "syscall\n"
        "mov %rax, descriptor_mutation_result(%rip)\n"
        "mov $60, %eax\n"
        "xor %edi, %edi\n"
        "syscall\n"
        "ud2\n"
        "2: pop %r12\n"
        "ret\n");

long native_gated_dup(word flags, word stack, word source);
__asm__(".global native_gated_dup\n"
        "native_gated_dup:\n"
        "push %r12\n"
        "mov %rdx, %r12\n"
        "xor %edx, %edx\n"
        "xor %r10d, %r10d\n"
        "xor %r8d, %r8d\n"
        "mov $56, %eax\n"
        "syscall\n"
        "test %rax, %rax\n"
        "jnz 2f\n"
        "1: cmpl $0, descriptor_sibling_start(%rip)\n"
        "je 1b\n"
        "movq $1, descriptor_sibling_entered(%rip)\n"
        "mov $32, %eax\n"
        "mov %r12, %rdi\n"
        "syscall\n"
        "mov %rax, descriptor_sibling_result(%rip)\n"
        "mov $60, %eax\n"
        "xor %edi, %edi\n"
        "syscall\n"
        "ud2\n"
        "2: pop %r12\n"
        "ret\n");

static volatile long descriptor_gap_ready;
static volatile long descriptor_gap_result = -1000;

/* A CLONE_FILES thread that sets descriptor_gap_ready once it runs, past
 * its first trace stop, then calls dup2(source, target) once the byte at
 * *gate, a shared mapping of a file the host test writes, is set. It makes
 * no system call in between, so its dup2 is its next trace stop. */
long native_gap_dup2(word flags, word stack, const volatile char *gate, word source,
                     word target);
__asm__(".global native_gap_dup2\n"
        "native_gap_dup2:\n"
        "push %r12\n"
        "push %r13\n"
        "push %r14\n"
        "mov %rdx, %r12\n"
        "mov %rcx, %r13\n"
        "mov %r8, %r14\n"
        "xor %edx, %edx\n"
        "xor %r10d, %r10d\n"
        "xor %r8d, %r8d\n"
        "mov $56, %eax\n"
        "syscall\n"
        "test %rax, %rax\n"
        "jnz 2f\n"
        "movq $1, descriptor_gap_ready(%rip)\n"
        "1: pause\n"
        "cmpb $0, (%r12)\n"
        "je 1b\n"
        "mov $33, %eax\n"
        "mov %r13, %rdi\n"
        "mov %r14, %rsi\n"
        "syscall\n"
        "mov %rax, descriptor_gap_result(%rip)\n"
        "mov $60, %eax\n"
        "xor %edi, %edi\n"
        "syscall\n"
        "ud2\n"
        "2: pop %r14\n"
        "pop %r13\n"
        "pop %r12\n"
        "ret\n");

/* A CLONE_FILES thread that spins with no system call until *stop is set. */
long native_spin(word flags, word stack, volatile long *stop);
__asm__(".global native_spin\n"
        "native_spin:\n"
        "push %r12\n"
        "mov %rdx, %r12\n"
        "xor %edx, %edx\n"
        "xor %r10d, %r10d\n"
        "xor %r8d, %r8d\n"
        "mov $56, %eax\n"
        "syscall\n"
        "test %rax, %rax\n"
        "jnz 2f\n"
        "1: pause\n"
        "cmpq $0, (%r12)\n"
        "je 1b\n"
        "mov $60, %eax\n"
        "xor %edi, %edi\n"
        "syscall\n"
        "ud2\n"
        "2: pop %r12\n"
        "ret\n");

/* A CLONE_FILES thread that dup2s `denied` and `allowed` onto `target` in
 * turn until *stop is set, then exits. */
long native_dup2_alternate(word flags, word stack, word denied, word allowed, word target,
                           volatile long *stop);
__asm__(".global native_dup2_alternate\n"
        "native_dup2_alternate:\n"
        "push %r12\n"
        "push %r13\n"
        "push %r14\n"
        "push %r15\n"
        "mov %rdx, %r12\n"
        "mov %rcx, %r13\n"
        "mov %r8, %r14\n"
        "mov %r9, %r15\n"
        "xor %edx, %edx\n"
        "xor %r10d, %r10d\n"
        "xor %r8d, %r8d\n"
        "mov $56, %eax\n"
        "syscall\n"
        "test %rax, %rax\n"
        "jnz 2f\n"
        "1: mov $33, %eax\n"
        "mov %r12, %rdi\n"
        "mov %r14, %rsi\n"
        "syscall\n"
        "mov $33, %eax\n"
        "mov %r13, %rdi\n"
        "mov %r14, %rsi\n"
        "syscall\n"
        "cmpq $0, (%r15)\n"
        "je 1b\n"
        "mov $60, %eax\n"
        "xor %edi, %edi\n"
        "syscall\n"
        "ud2\n"
        "2: pop %r15\n"
        "pop %r14\n"
        "pop %r13\n"
        "pop %r12\n"
        "ret\n");

/* Append TEXT, or the decimal VALUE, to LINE at *LENGTH. */
static void append_text(char *line, word *length, const char *text)
{
    while (*text) line[(*length)++] = *text++;
}

static void append_decimal(char *line, word *length, long value)
{
    char digits[24];
    word at = sizeof digits;
    word magnitude = value < 0 ? -(word)value : (word)value;
    do digits[--at] = '0' + magnitude % 10; while (magnitude /= 10);
    if (value < 0) digits[--at] = '-';
    while (at < sizeof digits) line[(*length)++] = digits[at++];
}

/* A CLONE_THREAD child that exits at once. The kernel clears *ctid and wakes
 * its futex when the thread is gone. */
long native_thread_exit_spawn(word flags, word stack, volatile int *ctid);
__asm__(".global native_thread_exit_spawn\n"
        "native_thread_exit_spawn:\n"
        "mov %rdx, %r10\n"
        "xor %edx, %edx\n"
        "xor %r8d, %r8d\n"
        "mov $56, %eax\n"
        "syscall\n"
        "test %rax, %rax\n"
        "jnz 1f\n"
        "mov $60, %eax\n"
        "xor %edi, %edi\n"
        "syscall\n"
        "ud2\n"
        "1: ret\n");

/* GINUX_FIXTURE: FILE-METHOD=UID:GID, or the error the call returned. */
static void print_owner(const char *file, const char *method, long result,
                        unsigned int uid, unsigned int gid)
{
    char line[96];
    word length = 0;
    append_text(line, &length, "GINUX_FIXTURE: ");
    append_text(line, &length, file);
    append_text(line, &length, "-");
    append_text(line, &length, method);
    append_text(line, &length, "=");
    if (result != 0) {
        append_decimal(line, &length, result);
    } else {
        append_decimal(line, &length, uid);
        append_text(line, &length, ":");
        append_decimal(line, &length, gid);
    }
    line[length++] = '\n';
    call3(1, 1, (word)line, length);
}

/* The owner of PATH through every stat-family call: fstat of an open
 * descriptor and newfstatat of it with AT_EMPTY_PATH, stat, lstat as glibc
 * issues it (newfstatat with AT_SYMLINK_NOFOLLOW; lstat(2) itself is not in
 * catalog 2), newfstatat and statx. x86-64 struct stat has st_uid and st_gid
 * at 32-bit words 7 and 8; struct statx has stx_mask at word 0 and stx_uid
 * and stx_gid at words 5 and 6, valid with STATX_UID and STATX_GID (0x18) in
 * the mask. */
static void report_owners(const char *file, const char *path)
{
    unsigned int st[36], sx[64];
    long fd = call3(2, (word)path, 0 /* O_RDONLY */, 0), result;
    st[7] = st[8] = 0;
    result = call3(5, fd, (word)st, 0);
    print_owner(file, "fstat", result, st[7], st[8]);
    st[7] = st[8] = 0;
    result = call4(262, fd, (word)"", (word)st, 0x1000 /* AT_EMPTY_PATH */);
    print_owner(file, "fstatat-empty", result, st[7], st[8]);
    call3(3, fd, 0, 0);
    st[7] = st[8] = 0;
    result = call3(4, (word)path, (word)st, 0);
    print_owner(file, "stat", result, st[7], st[8]);
    st[7] = st[8] = 0;
    result = call4(262, (word)-100, (word)path, (word)st, 0x100 /* AT_SYMLINK_NOFOLLOW */);
    print_owner(file, "lstat", result, st[7], st[8]);
    st[7] = st[8] = 0;
    result = call4(262, (word)-100, (word)path, (word)st, 0);
    print_owner(file, "fstatat", result, st[7], st[8]);
    sx[0] = sx[5] = sx[6] = 0;
    result = call5(332, (word)-100, (word)path, 0, 0x7ff /* STATX_BASIC_STATS */, (word)sx);
    if (result == 0 && (sx[0] & 0x18) != 0x18) result = -1000;
    print_owner(file, "statx", result, sx[5], sx[6]);
}

/* A CLONE_THREAD child that runs entry() and exits. With CLONE_CHILD_CLEARTID
 * in flags, the kernel clears *ctid and wakes its futex when the thread is
 * gone. */
long native_thread_run(word flags, word stack, word ctid, void (*entry)(void));
__asm__(".global native_thread_run\n"
        "native_thread_run:\n"
        "push %r12\n"
        "mov %rcx, %r12\n"
        "mov %rdx, %r10\n"
        "xor %edx, %edx\n"
        "xor %r8d, %r8d\n"
        "mov $56, %eax\n"
        "syscall\n"
        "test %rax, %rax\n"
        "jnz 1f\n"
        "call *%r12\n"
        "mov $60, %eax\n"
        "xor %edi, %edi\n"
        "syscall\n"
        "ud2\n"
        "1: pop %r12\n"
        "ret\n");

/* Wait, bounded, until the kernel has cleared the join cell of a thread. */
static void identity_join_thread(volatile int *cell)
{
    static const word step[2] = {0, 100000000};
    for (int at = 0; *cell && at < 30; ++at)
        call6(202, (word)cell, 0 /* FUTEX_WAIT */, 1, (word)step, 0, 0);
}

/* The second thread of the timer scenarios: one waits to be signalled, the
 * other sleeps in rt_sigsuspend with only signal 34 let through. */
static volatile long timer_waiter, timer_release, timer_suspended;

static void timer_wait_thread(void)
{
    timer_waiter = call3(186, 0, 0, 0);
    await_count(&timer_release, 1);
}

static void timer_suspend_thread(void)
{
    static const word only_realtime = ~(1UL << 33);
    timer_suspended = call3(130, (word)&only_realtime, 8, 0);
}

static volatile long identity_pid = -1000, identity_tid = -1000, identity_priority = -1000;
static volatile long identity_limit = -1000, identity_link = -1000, identity_setpgid = -1000;
static volatile long identity_child, identity_fd;
static volatile long session_result = -1000, session_id = -1000;

static word path_text(char *out, word at, const char *text)
{
    while (*text) out[at++] = *text++;
    return at;
}

static word path_number(char *out, word at, long value)
{
    char digits[24];
    word count = 0;
    do digits[count++] = '0' + value % 10; while (value /= 10);
    while (count) out[at++] = digits[--count];
    return at;
}

static volatile long identity_status[3];

/* The number on the "Pid:" line of /proc/WHO/status, or an error. */
static long status_pid(long who)
{
    char path[40], text[512];
    word at = path_text(path, 0, "/proc/");
    at = who ? path_number(path, at, who) : path_text(path, at, "self");
    path[path_text(path, at, "/status")] = 0;
    long fd = call3(2, (word)path, 0, 0), value = 0;
    if (fd < 0) return fd;
    long length = call3(0, fd, (word)text, sizeof text);
    call3(3, fd, 0, 0);
    for (long from = 0; from + 6 < length; ++from) {
        long digit = from + 6;
        for (long same = 0; same < 6 && digit; ++same)
            if (text[from + same] != "\nPid:\t"[same]) digit = 0;
        if (!digit) continue;
        while (digit < length && text[digit] >= '0' && text[digit] <= '9')
            value = value * 10 + text[digit++] - '0';
        return value;
    }
    return -1000;
}

/* The calls that name the caller's process, made by a thread. */
static void identity_thread(void)
{
    char path[48], link[48];
    word at;
    identity_pid = call3(39, 0, 0, 0);
    identity_tid = call3(186, 0, 0, 0);
    identity_priority = call3(140, 0 /* PRIO_PROCESS */, identity_pid, 0);
    identity_limit = call4(302, identity_pid, 7 /* RLIMIT_NOFILE */, 0, 0);
    at = path_text(path, 0, "/proc/");
    at = path_number(path, at, identity_pid);
    at = path_number(path, path_text(path, at, "/fd/"), identity_fd);
    path[at] = 0;
    long length = call3(89, (word)path, (word)link, sizeof link);
    identity_link = length == 9;
    for (word index = 0; index < 9 && identity_link; ++index)
        identity_link = link[index] == "/scenario"[index];
    identity_setpgid = call3(109, identity_child, identity_child, 0);
    identity_status[0] = status_pid(0);
    identity_status[1] = status_pid(identity_pid);
    identity_status[2] = status_pid(identity_tid);
}

static void session_thread(void)
{
    session_result = call3(112, 0, 0, 0);
    session_id = call3(124, 0, 0, 0);
}

static volatile int thread_exec_leader, thread_exec_idle, thread_exec_moved;
static const char *thread_exec_argument;

static void thread_exec_sleep(word milliseconds)
{
    word pause[2] = {0, milliseconds * 1000000};
    call4(230, 1 /* CLOCK_MONOTONIC */, 0, (word)pause, 0);
}

/* Wait, for at most ten seconds, until a thread is blocked in FUTEX_WAIT on
 * CELL. Only a blocked thread can be moved to another futex, and moving it
 * does not wake it. */
static int thread_exec_blocked(volatile int *cell)
{
    for (int at = 0; at < 1000; ++at) {
        if (call6(202, (word)cell, 4 /* FUTEX_CMP_REQUEUE */, 0, 1,
                  (word)&thread_exec_moved, 0) == 1)
            return 1;
        thread_exec_sleep(10);
    }
    return 0;
}

static void thread_exec_run(void)
{
    const char *argv[] = {"/usr/bin/bash", thread_exec_argument, 0};
    if (!thread_exec_blocked(&thread_exec_leader)) return;
    /* A virtual descriptor of this thread only, the first it opens. */
    call3(2, (word)"/proc/version", 0, 0);
    call3(59, (word)argv[0], (word)argv, 0);
}

/* Run the fixture again with ARGUMENT from a second thread while this one,
 * the leader, waits. Returns only when that failed. */
static long thread_exec_from_thread(word stack_top, const char *argument)
{
    static const word limit[2] = {10, 0};
    thread_exec_argument = argument;
    if (native_thread_run(0x50f00, stack_top, 0, thread_exec_run) > 0)
        call6(202, (word)&thread_exec_leader, 0 /* FUTEX_WAIT */, 0, (word)limit, 0, 0);
    return 99;
}

static void thread_exec_again(void)
{
    const char *argv[] = {"/usr/bin/bash", "held", 0};
    call3(59, (word)argv[0], (word)argv, 0);
}

static void thread_exec_open(void)
{
    for (;;) call3(3, call3(2, (word)"/scenario", 0, 0), 0, 0);
}

/* Programs of five threads, ROUNDS times: the main thread waits, one opens a
 * file again and again, one sleeps, and one or two exec. FLAGS says what they
 * share. Returns how often the exec's program ended as it should and a
 * directory could be made and removed here afterwards. With KILLED the whole
 * process is killed at some moment, and only the directory counts. */
static long thread_exec_rounds(word flags, int killed, long rounds)
{
    /* Thread N starts at the end of stack N - 1. */
    static char stacks[5][8192] __attribute__((aligned(16)));
    static volatile long unused;
    long good = 0;
    for (long round = 0; round < rounds; ++round) {
        int status = 0;
        long child = call3(57, 0, 0, 0);
        if (child == 0) {
            native_thread_run(flags, (word)stacks[1], 0, thread_exec_open);
            native_thread_call(flags, (word)stacks[2], 34 /* pause */, 0, 0, &unused);
            native_thread_run(flags, (word)stacks[3], 0, thread_exec_again);
            if (round % 2) native_thread_run(flags, (word)stacks[4], 0, thread_exec_again);
            for (;;) call3(34, 0, 0, 0);
        }
        if (killed) {
            for (volatile long spin = 0; spin < round % 40 * 20000; ++spin) {}
            call3(62, child, 9, 0);
        }
        if (call4(61, child, (word)&status, 0, 0) != child) break;
        good += (killed || status == 9 << 8) && call3(83, (word)"/tmp/thread-exec-free", 0755, 0) == 0
                && call3(84, (word)"/tmp/thread-exec-free", 0, 0) == 0;
    }
    return good;
}

/* The exit status of child PID, or -1 if it has none after ten seconds. */
static long thread_exec_wait(long pid)
{
    int status = 0;
    for (int at = 0; pid > 0 && at < 1000; ++at) {
        long waited = call4(61, pid, (word)&status, 1 /* WNOHANG */, 0);
        if (waited != 0) return waited == pid && (status & 0x7f) == 0 ? status >> 8 : -1;
        thread_exec_sleep(10);
    }
    return -1;
}

/* A process that hides its memory: it cleared its dumpable flag, or runs a
 * file it may not read. The kernel then refuses the supervisor's
 * process_vm_readv and process_vm_writev for it, and only for it. */

static struct { volatile int before, tid, after; } hidden_cells;
static volatile long hidden_thread_tid;
static void (*volatile hidden_thread_work)(void);

__attribute__((used)) static void hidden_thread(void)
{
    if (hidden_thread_work) hidden_thread_work();
    hidden_thread_tid = call3(186 /* gettid */, 0, 0, 0);
}

/* Syscall `number` (clone or clone3) with arguments a to e, whose CLONE_THREAD
 * child runs hidden_thread on its own stack and exits. */
long native_hidden_clone(long number, word a, word b, word c, word d, word e);
__asm__(".global native_hidden_clone\n"
        "native_hidden_clone:\n"
        "mov %rdi, %rax\n"
        "mov %rsi, %rdi\n"
        "mov %rdx, %rsi\n"
        "mov %rcx, %rdx\n"
        "mov %r8, %r10\n"
        "mov %r9, %r8\n"
        "syscall\n"
        "test %rax, %rax\n"
        "jnz 1f\n"
        "call hidden_thread\n"
        "mov $60, %eax\n"
        "xor %edi, %edi\n"
        "syscall\n"
        "ud2\n"
        "1: ret\n");

/* A worker thread's first use of an unbound UDP socket, which Ginux binds to
 * the instance's source address through the thread's own descriptor table. */
static long source_socket;
static volatile long source_connect, source_address;
static const struct { unsigned short family, port; unsigned address, zero[2]; } source_peer = {
    2, 0xa146 /* 18081 */, 0x0100007f, {0, 0}};

/* The IPv4 address a socket is bound to, 0 when it is unbound. */
static long source_bound_address(void)
{
    unsigned name[4] = {0, 0, 0, 0}, size = sizeof name;
    long result = call3(51 /* getsockname */, source_socket, (word)name, (word)&size);
    return result < 0 ? result : (long)name[1];
}

static void source_work(void)
{
    source_connect = call3(42, source_socket, (word)&source_peer, sizeof source_peer);
    source_address = source_bound_address();
}

/* The same in a thread with a table of its own, where the number names another
 * socket than in the creator's table. */
static void source_private_work(void)
{
    call3(3, source_socket, 0, 0);
    if (call3(41, 2, 2, 0) != source_socket) return;
    source_work();
}

/* Create a thread as a thread library does, with its tid published in a cell
 * that its exit clears, and join it: bit 0, the thread ran and knows itself by
 * the tid its creator got; bit 1, the cell held that tid or was cleared; bit 2,
 * the words around the cell kept their values; bit 3, the join ended. */
static long hidden_thread_round(int clone3)
{
    static char stack[8192] __attribute__((aligned(16)));
    /* VM|FS|FILES|SIGHAND|THREAD|SYSVSEM|PARENT_SETTID|CHILD_CLEARTID, without
     * FILES for source_private_work. */
    const word flags = hidden_thread_work == source_private_work ? 0x350b00 : 0x350f00;
    const word cell = (word)&hidden_cells.tid;
    hidden_cells.before = 0x5a5a;
    hidden_cells.after = 0x6b6b;
    hidden_cells.tid = -1;
    hidden_thread_tid = 0;
    word args[8] = {flags, 0, cell, cell, 0, (word)stack, sizeof stack, 0};
    long tid = clone3
        ? native_hidden_clone(435, (word)args, sizeof args, 0, 0, 0)
        : native_hidden_clone(56, flags, (word)(stack + sizeof stack), cell, cell, 0);
    if (tid <= 0) return tid;
    int published = hidden_cells.tid;
    long result = published == tid || published == 0 ? 2 : 0;
    const word timeout[2] = {1, 0};
    for (int tries = 0; (published = hidden_cells.tid) != 0 && tries < 5; ++tries)
        call4(202, cell, 0 /* FUTEX_WAIT */, (word)published, (word)timeout);
    if (published == 0) result |= 8;
    if (hidden_thread_tid == tid) result |= 1;
    if (hidden_cells.before == 0x5a5a && hidden_cells.after == 0x6b6b) result |= 4;
    return result;
}

/* The end of a page with nothing mapped behind it. A copy that reads or writes
 * whole words must stay before it. */
static char *hidden_page_end(void)
{
    static char *end;
    if (!end) {
        end = (char *)call6(9, 0, 8192, 3, 0x22, (word)-1, 0) + 4096;
        call3(11, (word)end, 4096, 0);
    }
    return end;
}

/* Fork with a child tid cell in the last word of a page, read by the child in
 * its own copy, and reap: 1 when the cell, gettid and getpid agree in the child,
 * the word before the cell is untouched and wait4 returns the child. */
static long hidden_fork_round(void)
{
    volatile int *cell = (volatile int *)hidden_page_end() - 1;
    int status = -1;
    cell[-1] = 0x5a5a;
    cell[0] = -1;
    long child = call5(56, 0x1000011 /* CLONE_CHILD_SETTID|SIGCHLD */, 0, 0,
                       (word)cell, 0);
    if (child == 0) {
        long self = call3(186, 0, 0, 0);
        call3(231, self == cell[0] && cell[-1] == 0x5a5a && self == call3(39, 0, 0, 0) ? 0 : 3,
              0, 0);
    }
    if (child < 0) return child;
    long waited = call4(61, child, (word)&status, 0, 0);
    if (waited < 0) {
        /* Reap it anyway: wait4 without a status has nothing to copy. */
        if (call4(61, child, 0, 0, 0) != child) return -1000;
        return waited;
    }
    return waited == child && status == 0;
}

static long hidden_bind(const char *path, long *fd)
{
    struct { unsigned short family; char path[40]; } address = {1 /* AF_UNIX */, {0}};
    for (int at = 0; path[at]; ++at) address.path[at] = path[at];
    *fd = call3(41, 1, 1 /* SOCK_STREAM */, 0);
    return *fd < 0 ? *fd : call3(49, *fd, (word)&address, sizeof address);
}

/* A message carrying `length` bytes of control data at `control`. */
static long hidden_message(long number, long fd, void *control, word length, word *received)
{
    char byte = 'm';
    word vector[2] = {(word)&byte, 1};
    struct { word name; unsigned name_length, pad; word vector, count, control, control_length;
             int flags; } message = {0, 0, 0, (word)vector, 1, (word)control, length, 0};
    long result = call3(number, fd, (word)&message, 0x40 /* MSG_DONTWAIT */);
    if (received) *received = message.control_length;
    return result;
}

/* A robust lock whose owner, a thread or a child of a hidden process, ends or
 * is killed while it holds the lock: 1 when it can be taken and the word next
 * to it, which the supervisor must write back, is as before. */
static void hidden_robust_owner(void *argument)
{
    struct robust_owner *owner = argument;
    owner->tid = (int)call3(186, 0, 0, 0);
    robust_thread(owner);
}

static long hidden_robust_round(int thread, int killed)
{
    static char stack[8192] __attribute__((aligned(16)));
    struct robust_owner *owner = (void *)call6(9, 0, 4096, 3, 0x21 /* SHARED|ANONYMOUS */,
                                               (word)-1, 0);
    int ended;
    if ((word)owner > -4096UL) return (long)owner;
    owner->lock.unused = 0x5a5a;
    owner->joined = 1;
    if (thread) {
        robust_thread_run(JOINED_THREAD, (word)(stack + sizeof stack), &owner->tid,
                          &owner->joined, hidden_robust_owner, owner);
        ended = wait_changed(&owner->joined, 1);
    } else {
        static volatile int never;
        long child = call3(57, 0, 0, 0);
        if (child == 0) {
            hidden_robust_owner(owner);
            if (killed) wait_changed(&never, 0);
            call3(231, 0, 0, 0);
        }
        wait_changed(&owner->ready, 0);
        if (killed) call3(62, child, 9, 0);
        ended = call4(61, child, 0, 0, 0) == child;
    }
    return ended && robust_freed(&owner->lock) && owner->lock.unused == 0x5a5a;
}

/* What a hidden process does with the calls whose arguments or results the
 * supervisor copies itself. It opened nothing before it was hidden. */
static void hidden_calls(const char *path)
{
    struct { unsigned short family; char path[40]; } address = {1, {0}};
    struct { word length; int level, type, pid, uid, gid, pad; } control;
    struct { word length; int level, type, fd, pad; } rights = {20, 1, 1 /* SCM_RIGHTS */, 1, 0};
    int pair[2] = {-1, -1}, peer[3] = {0, 0, 0}, size = sizeof peer, on = 1;
    int information[32] = {0};
    long listener = -1, client, server, denied;
    word stat[18], received = 0;
    char byte = 0;

    print_result("GINUX_FIXTURE: hidden-fork=", hidden_fork_round());
    print_result("GINUX_FIXTURE: hidden-clone-thread=", hidden_thread_round(0));
    print_result("GINUX_FIXTURE: hidden-clone3-thread=", hidden_thread_round(1));
    long child = call3(57, 0, 0, 0);
    if (child == 0) call3(231, 0, 0, 0);
    long waited = call5(247, 1 /* P_PID */, child, (word)information, 4 /* WEXITED */, 0);
    print_result("GINUX_FIXTURE: hidden-waitid=", waited);
    print_result("GINUX_FIXTURE: hidden-waitid-pid=", information[4] == child);
    if (waited < 0) call4(61, child, 0, 0, 0);
    print_result("GINUX_FIXTURE: hidden-robust-thread=", hidden_robust_round(1, 0));
    print_result("GINUX_FIXTURE: hidden-robust-child=", hidden_robust_round(0, 0));
    print_result("GINUX_FIXTURE: hidden-robust-killed=", hidden_robust_round(0, 1));
    /* A waited signal: its sender is named, or the signal is not taken. */
    word user = 1UL << 9, mask = 0;
    const word soon[2] = {0, 0};
    call4(14, 0 /* SIG_BLOCK */, (word)&user, (word)&mask, 8);
    call3(62, call3(39, 0, 0, 0), 10, 0);
    long taken = call4(128 /* rt_sigtimedwait */, (word)&user, (word)information, (word)soon, 8);
    print_result("GINUX_FIXTURE: hidden-sigtimedwait=",
                 taken == 10 && information[4] != call3(39, 0, 0, 0) ? -1000 : taken);
    print_result("GINUX_FIXTURE: hidden-signal-left=",
                 call4(128, (word)&user, 0, (word)soon, 8));
    const word limit[2] = {2, 0};
    long timer = make_timer(0, 10, 0, 0);
    if (timer >= 0) {
        arm_timer(timer, 1000000);
        timer = call4(128, (word)&user, (word)information, (word)limit, 8) == 10;
    }
    print_result("GINUX_FIXTURE: hidden-timer=", timer);
    call4(14, 2 /* SIG_SETMASK */, (word)&mask, 0, 8);

    long fd = call3(2, (word)"/large", 0, 0);
    print_result("GINUX_FIXTURE: hidden-open=", fd < 0 ? fd : call3(0, fd, (word)&byte, 1));
    print_result("GINUX_FIXTURE: hidden-fstat=", call3(5, fd < 0 ? 0 : fd, (word)stat, 0));
    /* What the kernel shows of a program only under /proc: refused, as for any
     * hidden program, never answered as if it did not exist. */
    char link[64], name[64];
    const word number = fd < 0 ? 0 : (word)fd;
    print_result("GINUX_FIXTURE: hidden-exe-link=",
                 call3(89, (word)"/proc/self/exe", (word)link, sizeof link));
    print_result("GINUX_FIXTURE: hidden-fd-link=",
                 call3(89, (word)fd_path(name, "/proc/self/fd/", number), (word)link, sizeof link));
    print_result("GINUX_FIXTURE: hidden-fd-reopen=",
                 call3(2, (word)fd_path(name, "/dev/fd/", number), 0, 0));
    fd = call3(2, (word)"/proc/stat", 0, 0);
    print_result("GINUX_FIXTURE: hidden-proc-stat=", fd < 0 ? fd : call3(0, fd, (word)&byte, 1));
    long piped = call3(22, (word)pair, 0, 0);
    print_result("GINUX_FIXTURE: hidden-pipe=", piped);

    for (int at = 0; path[at]; ++at) address.path[at] = path[at];
    char *at_end = hidden_page_end() - sizeof address;
    for (word at = 0; at < sizeof address; ++at) at_end[at] = ((char *)&address)[at];
    print_result("GINUX_FIXTURE: hidden-unix-bind=", hidden_bind(path, &listener));
    print_result("GINUX_FIXTURE: hidden-unix-bind-denied=", hidden_bind("/denied/hidden", &denied));
    print_result("GINUX_FIXTURE: hidden-unix-listen=", call3(50, listener, 1, 0));
    client = call3(41, 1, 1, 0);
    long connected = call3(42, client, (word)at_end, sizeof address);
    print_result("GINUX_FIXTURE: hidden-unix-connect=", connected);
    if (connected == 0) {
        server = call3(43, listener, 0, 0);
        call3(1, client, (word)"u", 1);
        print_result("GINUX_FIXTURE: hidden-unix-byte=",
                     call3(0, server, (word)&byte, 1) == 1 && byte == 'u');
        print_result("GINUX_FIXTURE: hidden-peercred=",
                     call5(55, server, 1, 17 /* SO_PEERCRED */, (word)peer, (word)&size));
        print_result("GINUX_FIXTURE: hidden-peercred-pid=", peer[0] == call3(39, 0, 0, 0));
        call5(54, server, 1, 16 /* SO_PASSCRED */, (word)&on, sizeof on);
        print_result("GINUX_FIXTURE: hidden-sendmsg=", hidden_message(46, client, 0, 0, 0));
        print_result("GINUX_FIXTURE: hidden-recvmsg=",
                     hidden_message(47, server, &control, sizeof control, &received));
        print_result("GINUX_FIXTURE: hidden-recvmsg-pid=", received != 0 && control.type == 2
                     && control.pid == call3(39, 0, 0, 0));
    }
    /* Ginux does not track the family of a socketpair, so only the content of
     * the message tells that it passes a descriptor. */
    pair[0] = pair[1] = -1;
    call4(53, 1, 1, 0, (word)pair);
    print_result("GINUX_FIXTURE: hidden-scm-rights=",
                 hidden_message(46, pair[0], &rights, sizeof rights, 0));
    print_result("GINUX_FIXTURE: hidden-recvmsg-empty=", hidden_message(47, pair[1], 0, 0, 0));
}

/* Calls whose result another thread takes away while they run: it unmaps the
 * page of the result, hides the memory of the program, or ends it. The thread
 * has a descriptor table of its own, because Ginux holds the stops of those
 * that share the table of a pipe2 or recvmsg until that call is over. */

enum { RACE_ROUNDS = 200, RACE_SPINS = 1 << 27 };
static char *race_page;
static volatile int race_round, race_done, race_cell;
static volatile long race_started;

static void short_sleep(long milliseconds)
{
    const word time[2] = {0, milliseconds * 1000000};
    call4(230, 1 /* CLOCK_MONOTONIC */, 0, (word)time, 0);
}

static void race_spin(volatile int *value, int until)
{
    for (long spins = 0; *value != until && spins < RACE_SPINS; ++spins)
        __asm__ volatile("pause");
}

/* Start work() in a thread of its own descriptor table. */
static long race_thread(void (*work)(void))
{
    static char stack[8192] __attribute__((aligned(16)));
    hidden_thread_work = work;
    race_cell = -1;
    /* VM|FS|SIGHAND|THREAD|SYSVSEM|PARENT_SETTID|CHILD_CLEARTID */
    return native_hidden_clone(56, 0x350b00, (word)(stack + sizeof stack), (word)&race_cell,
                               (word)&race_cell, 0);
}

static void race_join(void)
{
    const word timeout[2] = {1, 0};
    for (int tid, tries = 0; (tid = race_cell) != 0 && tries < 5; ++tries)
        call4(202, (word)&race_cell, 0 /* FUTEX_WAIT */, (word)tid, (word)timeout);
}

static void race_unmap(void)
{
    for (int round = 1; round <= RACE_ROUNDS; ++round) {
        race_spin(&race_round, round);
        for (int delay = round % 50 * 20; delay; --delay) __asm__ volatile("pause");
        call3(11, (word)race_page, 4096, 0);
        race_done = round;
    }
}

static void race_hide(void)
{
    short_sleep(100);
    call3(157, 4 /* PR_SET_DUMPABLE */, 0, 0);
}

static void race_unmap_later(void)
{
    short_sleep(100);
    call3(11, (word)race_page, 4096, 0);
}

static word race_stat[18];
static long race_file;
static void race_stat_loop(void)
{
    race_started = 1;
    for (int at = 0; at < 100000; ++at) call3(5, race_file, (word)race_stat, 0);
}

static void race_map(int protection)
{
    race_page = (char *)call6(9, (word)race_page, 4096, protection,
                              race_page ? 0x32 /* PRIVATE|ANONYMOUS|FIXED */ : 0x22, (word)-1, 0);
}

struct race_message { word name, name_length, vector, count, control, control_length, flags; };

/* A call that stores its result at `result`, of which the kernel writes the
 * first bytes named here: its return value is 1 for a right result. */
static long race_call(char which, char *result, const int *sockets, int *fault)
{
    static unsigned length;
    static char byte;
    static word vector[2];
    int *value = (int *)result;
    long child, answer;
    *fault = 0;
    switch (which) {
    case 'p':
        answer = call3(293, (word)result, 0, 0);
        break;
    case 'w':
    case 'i':
        child = call3(57, 0, 0, 0);
        if (child == 0) call3(231, 7, 0, 0);
        answer = which == 'w' ? call4(61, child, (word)result, 0, 0) - child
                              : call5(247, 1, child, (word)result, 4 /* WEXITED */, 0);
        if (answer + (which == 'w' ? child : 0) == -14) answer = -14;
        /* The child is reaped in any case. */
        if (call4(61, child, 0, 0, 0) != -10) return -2;
        break;
    case 'g':
        length = 4;
        answer = call3(51, sockets[0], (word)result, (word)&length);
        break;
    case 'c':
        length = 12;
        answer = call5(55, sockets[0], 1, 17 /* SO_PEERCRED */, (word)result, (word)&length);
        break;
    case 's':
        answer = call3(5, race_file, (word)result, 0);
        break;
    default: {
        struct race_message *message = (struct race_message *)result;
        vector[0] = (word)&byte;
        vector[1] = 1;
        message->vector = (word)vector;
        message->count = 1;
        call3(1, sockets[1], (word)"m", 1);
        race_round = race_round + 1;
        answer = call3(47, sockets[0], (word)result, 0) - 1;
        if (answer + 1 == -14) answer = -14;
    }
    }
    *fault = answer == -14;
    if (answer) return answer;
    if (race_round) return 1;
    switch (which) {
    case 'p': return call3(3, value[0], 0, 0) == 0 && call3(3, value[1], 0, 0) == 0;
    case 'w': return value[0] == 7 << 8;
    case 'g': return (unsigned)value[0] == 0xa1460002 /* port 18081 */;
    case 'c': return value[0] == call3(39, 0, 0, 0);
    }
    return 1;
}

/* First the result at the very end of a mapping, then rounds in which the
 * thread unmaps the page at about the time the call returns. */
static long race_unmapped_result(char which)
{
    int sockets[2] = {-1, -1}, fault;
    long edge = 1;
    const word size = which == 'p' ? 8 : which == 'c' ? 12 : 4;
    if (which == 'g') {
        struct { unsigned short family, port; unsigned address, zero[2]; } name = {
            2, 0xa146 /* 18081 */, 0, {0, 0}};
        sockets[0] = (int)call3(41, 2, 2, 0);
        if (call3(49, sockets[0], (word)&name, sizeof name)) return -1;
    } else {
        call4(53, 1, 1, 0, (word)sockets);
    }
    if (which == 'p' || which == 'w' || which == 'g' || which == 'c')
        edge = race_call(which, hidden_page_end() - size, sockets, &fault);
    print_result("GINUX_FIXTURE: page-end-result=", edge);
    race_map(3);
    if (race_thread(race_unmap) <= 0) return -2;
    long right = 0;
    for (int round = 1; round <= RACE_ROUNDS; ++round) {
        race_map(3);
        if (which != 'r') race_round = round;
        long result = race_call(which, race_page, sockets, &fault);
        right += result == 1 || fault;
        race_spin(&race_done, round);
    }
    race_join();
    return right;
}

/* Receive a descriptor from a program outside the instance while the header of
 * the message is read-only ('o'), or is unmapped ('u') or hidden ('h') by a
 * thread during the call. Print the answer and whether the descriptor is
 * there. The peer answers 'p' with a byte, 'r' with a byte and a descriptor,
 * and 'l' likewise a little later. */
static long race_receive(char which)
{
    static const struct { unsigned short family; char path[108]; } server = {
        1 /* AF_UNIX */, "/tmp/late-rights.sock"};
    static char byte, control[24] __attribute__((aligned(8)));
    static word vector[2] = {0, 1};
    const long peer = call3(41, 1, 1 /* SOCK_STREAM */, 0);
    if (call3(42, peer, (word)&server, sizeof server)) return 1;
    const long next = call3(32, 0, 0, 0);
    call3(3, next, 0, 0);
    vector[0] = (word)&byte;
    race_map(3);
    struct race_message *message = (struct race_message *)race_page;
    message->vector = (word)vector;
    message->count = 1;
    message->control = (word)control;
    message->control_length = sizeof control;
    if (which == 'o') {
        /* A wrong address is a plain EFAULT, and so is a message without
         * descriptors, whatever the unused buffer for them holds. */
        for (word at = 0; at < sizeof control; ++at) control[at] = 0x55;
        call3(10, (word)race_page, 4096, 1 /* PROT_READ */);
        print_result("GINUX_FIXTURE: no-header=", call3(47, peer, 8, 0));
        call3(1, peer, (word)"p", 1);
        print_result("GINUX_FIXTURE: read-only-header=", call3(47, peer, (word)message, 0));
        call3(1, peer, (word)"r", 1);
    } else {
        if (race_thread(which == 'u' ? race_unmap_later : race_hide) <= 0) return 2;
        call3(1, peer, (word)"l", 1);
    }
    print_result("GINUX_FIXTURE: passed-descriptor=", call3(47, peer, (word)message, 0));
    print_result("GINUX_FIXTURE: descriptor-there=", call3(72, next, 1 /* F_GETFD */, 0) >= 0);
    if (which != 'o') race_join();
    return 0;
}

/* wait4 with a status word while a thread hides the memory of the program. */
static long race_hidden_wait(void)
{
    int status = -1;
    long child = call3(57, 0, 0, 0);
    if (child == 0) {
        short_sleep(300);
        call3(231, 7, 0, 0);
    }
    if (race_thread(race_hide) <= 0) return 1;
    long waited = call4(61, child, (word)&status, 0, 0);
    race_join();
    print_result("GINUX_FIXTURE: hidden-wait=", waited == child ? status : waited);
    return 0;
}

static long race_process(long (*work)(char), char which)
{
    int status = -1;
    long child = call3(57, 0, 0, 0);
    if (child == 0) call3(231, work(which), 0, 0);
    long waited = call4(61, child, (word)&status, 0, 0);
    return waited == child ? status : waited;
}

static long race_unmapped_message(char which)
{
    return race_unmapped_result(which) != RACE_ROUNDS;
}

static long race_killed(char which)
{
    (void)which;
    race_started = 0;
    race_thread(race_stat_loop);
    for (long spins = 0; !race_started && spins < RACE_SPINS; ++spins) __asm__ volatile("pause");
    return 0;
}

static void race_toggle(void)
{
    for (int at = 0; at < 100000 && !race_done; ++at) call3(157, 4, at & 1, 0);
}

/* Calls that Ginux copies at their start and replays from a page of its own,
 * while a thread hides and shows the memory of the program: each does its work
 * or answers EFAULT. The path under /proc may also get EACCES, as for any
 * hidden program, or ENOENT when it can no longer be recognized. */
static long race_replays(char which)
{
    char name[64];
    int pair[2], lengths = 0;
    char byte = 0;
    word vector[2] = {(word)&byte, 1};
    struct { struct race_message message; word length; } messages[2] = {
        {{0, 0, (word)vector, 1, 0, 0, 0}, 0}, {{0, 0, (word)vector, 1, 0, 0, 0}, 0}};
    long right = 0;
    (void)which;
    call4(53, 1, 1, 0, (word)pair);
    fd_path(name, "/proc/self/fd/", (word)race_file);
    if (race_thread(race_toggle) <= 0) return 1;
    for (int round = 0; round < RACE_ROUNDS; ++round) {
        long opened = call3(2, (word)"/large", 0, 0);
        long reopened = call3(2, (word)name, 0, 0);
        long child = call3(57, 0, 0, 0);
        if (child == 0) call3(231, 0, 0, 0);
        long reaped = child > 0 ? call4(61, child, 0, 0, 0) : child;
        long sent = call4(307, pair[0], (word)messages, 2, 0x40 /* MSG_DONTWAIT */);
        for (long left = sent; left > 0; --left) lengths += call3(0, pair[1], (word)&byte, 1);
        right += (opened >= 0 || opened == -14)
            && (reopened >= 0 || reopened == -14 || reopened == -13 || reopened == -2)
            && reaped == child && (child > 0 || child == -14) && (sent > 0 || sent == -14);
        if (opened >= 0) call3(3, opened, 0, 0);
        if (reopened >= 0) call3(3, reopened, 0, 0);
    }
    race_done = 1;
    race_join();
    return right != RACE_ROUNDS;
}

static long race_wait(char which)
{
    (void)which;
    return race_hidden_wait();
}

static long race_main(char which)
{
    race_file = call3(2, (word)"/large", 0, 0);
    if (which == 'f') {
        /* More children than Ginux has task slots, each reaped by a wait4
         * that cannot store the status. */
        long reaped = 0;
        for (int round = 0; round < 140; ++round) {
            long child = call3(57, 0, 0, 0);
            if (child == 0) call3(231, 0, 0, 0);
            reaped += call4(61, child, 8, 0, 0) == -14 && call4(61, child, 0, 0, 0) == -10;
        }
        print_result("GINUX_FIXTURE: reaped-unseen=", reaped);
    } else if (which == 'k') {
        long ended = 0;
        for (int round = 0; round < 1000; ++round) ended += race_process(race_killed, which) == 0;
        print_result("GINUX_FIXTURE: ended-during-call=", ended);
    } else if (which == 'h') {
        print_result("GINUX_FIXTURE: wait-end=", race_process(race_wait, which));
        print_result("GINUX_FIXTURE: receiver-end=", race_process(race_receive, which));
    } else if (which == 't') {
        print_result("GINUX_FIXTURE: replays-end=", race_process(race_replays, which));
    } else if (which == 'o' || which == 'u') {
        print_result("GINUX_FIXTURE: receiver-end=", race_process(race_receive, which));
    } else if (which == 'r') {
        /* Ends by itself, or is ended because nobody can tell what it got. */
        long status = race_process(race_unmapped_message, which);
        print_result("GINUX_FIXTURE: receiver-end=", status == 0 || status == 9);
    } else {
        print_result("GINUX_FIXTURE: right-rounds=", race_unmapped_result(which));
    }
    print_result("GINUX_FIXTURE: fork-after=", hidden_fork_round());
    return 0;
}

/* A program that is killed in the middle of one of its calls: what its tasks
 * do all the time, whether that went right, and where they run. */
struct kill_task {
    int (*call)(struct kill_task *);
    volatile int ready, right;
    volatile int joined, unused;
    char stack[8192] __attribute__((aligned(16)));
    char inner[8192] __attribute__((aligned(16)));
};

static int kill_socket;

static int kill_open(struct kill_task *task)
{
    (void)task;
    long file = call3(2, (word)"/large", 0, 0);
    if (file >= 0) call3(3, file, 0, 0);
    return file >= 0;
}

static int kill_send(struct kill_task *task)
{
    char byte = 'k';
    struct { void *base; word length; } vector = {&byte, 1};
    struct { void *name; word name_length; void *vector; word vectors; void *control;
             word control_length, flags; } message = {0, 0, &vector, 1, 0, 0, 0};
    (void)task;
    return call3(46, kill_socket, (word)&message, 0) == -107 /* ENOTCONN */;
}

static void kill_nothing(void *argument)
{
    (void)argument;
}

static int kill_clone_thread(struct kill_task *task)
{
    task->joined = 1;
    long thread = robust_thread_run(JOINED_THREAD, (word)(task->inner + sizeof task->inner),
                                    &task->unused, &task->joined, kill_nothing, 0);
    return thread > 0 && wait_changed(&task->joined, 1);
}

static int kill_clone3_thread(struct kill_task *task)
{
    static volatile long go = 1;
    volatile long alive = 0;
    struct {
        word flags, pidfd, child_tid, parent_tid, exit_signal, stack, stack_size, tls,
            set_tid, set_tid_size, cgroup;
    } arguments = {.flags = JOINED_THREAD, .child_tid = (word)&task->joined,
                   .parent_tid = (word)&task->unused, .stack = (word)task->inner,
                   .stack_size = sizeof task->inner};
    task->joined = 1;
    long thread = native_clone3_thread_hold(&arguments, sizeof arguments, &go, 0, &alive);
    return thread > 0 && wait_changed(&task->joined, 1) && alive == 1;
}

static int kill_fork(struct kill_task *task)
{
    (void)task;
    long child = call3(57, 0, 0, 0);
    if (child == 0) call3(231, 0, 0, 0);
    return reaped_with(child, 0);
}

static int kill_clone3(struct kill_task *task)
{
    word arguments[11] = {[4] = 17 /* exit_signal */};
    (void)task;
    long child = call3(435, (word)arguments, sizeof arguments, 0);
    if (child == 0) call3(231, 0, 0, 0);
    return reaped_with(child, 0);
}

static int kill_vfork(struct kill_task *task)
{
    long child = robust_thread_run(0x4111, (word)(task->inner + sizeof task->inner), 0, 0,
                                   kill_nothing, 0);
    return reaped_with(child, 0);
}

static void kill_loop(void *argument)
{
    struct kill_task *task = argument;
    task->right = task->call(task);
    task->ready = (int)call3(39, 0, 0, 0);
    call3(202, (word)&task->ready, 1 /* FUTEX_WAKE */, 1);
    for (;;) {
        /* Leave the supervisor time for the other tasks. */
        for (volatile int at = 0; at < 2000; ++at)
            ;
        task->call(task);
    }
}

static void kill_delay(int round)
{
    for (volatile int at = 0; at < (round * 7919) % 100000; ++at)
        ;
}

/* A thread that kills each busy process its own process waits for. */
static void kill_shared(void *argument)
{
    struct kill_task *task = argument;
    for (int round = 0; task->call; ++round) {
        wait_changed(&task->ready, 0);
        int process = task->ready;
        kill_delay(round);
        task->ready = 0;
        if (process > 0) call3(62, process, 9, 0);
    }
}

/* Programs with two busy threads that end by exit_group or a SIGKILL of their
 * own, and then busy vfork children, which use the caller's address space and
 * are killed by its other thread. Each of those must find its first call
 * answered right, whatever the one before it left behind. */
static void kill_rounds(const char *name, int (*call)(struct kill_task *), int rounds)
{
    static struct kill_task busy[2];
    long ended = 0, right = 0;
    for (int round = 0; round < rounds; ++round) {
        long child = call3(57, 0, 0, 0);
        if (child == 0) {
            for (int at = 0; at < 2; ++at) {
                busy[at].call = call;
                robust_thread_run(0x10f00 /* VM|FS|FILES|SIGHAND|THREAD */,
                                  (word)(busy[at].stack + sizeof busy[at].stack), 0, 0,
                                  kill_loop, &busy[at]);
            }
            wait_changed(&busy[round % 2].ready, 0);
            kill_delay(round);
            if (round % 4 < 2) call3(62, call3(39, 0, 0, 0), 9, 0);
            call3(231, 0, 0, 0);
        }
        ended += reaped_with(child, round % 4 < 2 ? 9 : 0);
        while (call4(61, (word)-1, 0, 1 /* WNOHANG */, 0) > 0)
            ;
    }
    print("GINUX_FIXTURE: killed-in-");
    print(name);
    print_result("=", ended);
    static struct kill_task killer;
    ended = 0;
    busy[0].call = call;
    busy[0].ready = 0;
    killer.joined = 1;
    /* With descriptors of its own: the caller's wait while it is in vfork. */
    robust_thread_run(JOINED_THREAD & ~0x400, (word)(killer.stack + sizeof killer.stack), &killer.unused,
                      &killer.joined, kill_shared, &busy[0]);
    for (int round = 0; round < rounds; ++round) {
        busy[0].right = 0;
        long child = robust_thread_run(0x4111 /* VFORK|VM|SIGCHLD */,
                                       (word)(busy[0].stack + sizeof busy[0].stack), 0, 0,
                                       kill_loop, &busy[0]);
        ended += reaped_with(child, 9);
        right += busy[0].right;
        while (call4(61, (word)-1, 0, 1 /* WNOHANG */, 0) > 0)
            ;
    }
    busy[0].call = 0;
    busy[0].ready = -1;
    call3(202, (word)&busy[0].ready, 1 /* FUTEX_WAKE */, 1);
    ended += wait_changed(&killer.joined, 1) - 1;
    print("GINUX_FIXTURE: killed-in-shared-");
    print(name);
    print_result("=", ended);
    print("GINUX_FIXTURE: right-after-");
    print(name);
    print_result("=", right);
}

long native_fixture_main(const word *stack)
{
    /* A posix-spawn-loop child execs this fixture as /usr/bin/bash with this
     * marker: it stands in for /usr/bin/true and exits successfully without
     * reading the scenario. */
    if ((long)stack[0] > 1) {
        const char *argument = (const char *)stack[2];
        const char *marker = "posix-spawn-true";
        while (*marker && *argument == *marker) ++argument, ++marker;
        if (*marker == 0 && *argument == 0) return 0;
        argument = (const char *)stack[2];
        marker = "robust-none";
        while (*marker && *argument == *marker) ++argument, ++marker;
        if (*marker == 0 && *argument == 0) {
            robust_query_none(0);
            return !robust_none;
        }
        argument = (const char *)stack[2];
        marker = "reap-all";
        while (*marker && *argument == *marker) ++argument, ++marker;
        if (*marker == 0 && *argument == 0) {
            int information[32] = {0};
            long waited = call5(247, 0 /* P_ALL */, 0, (word)information, 4 /* WEXITED */, 0);
            if (waited != 0 && waited != -10) return 2;
            while ((waited = call4(61, (word)-1, 0, 0, 0)) > 0)
                ;
            return waited != -10 /* ECHILD */;
        }
        /* "robust-exec": take the robust lock in the memory open on
         * descriptor 200 and end, owning it. */
        argument = (const char *)stack[2];
        marker = "robust-exec";
        while (*marker && *argument == *marker) ++argument, ++marker;
        if (*marker == 0 && *argument == 0) {
            struct robust_owner *owner = (void *)call6(9, 0, 4096, 3, 1 /* MAP_SHARED */, 200, 0);
            if ((word)owner > -4096UL) return 1;
            robust_take(&owner->list, &owner->lock,
                        (int)call3(218 /* set_tid_address */, (word)&owner->joined, 0, 0), 0);
            return 0;
        }
    }
    char scenario[16] = {0};
    long fd = call3(2, (word)"/scenario", 0, 0);
    if (fd < 0 || call3(0, fd, (word)scenario, sizeof scenario - 1) <= 0) return 80;
    switch (scenario[0]) {
    case 'w': {
        print_result("GINUX_FIXTURE: yield=", call3(24, 0, 0, 0));
        return 0;
    }
    case 'X': {
        /* Deterministic FS-T02 namespace commit window. The reader blocks in
         * a FIFO open while holding a shared namespace generation. After the
         * host releases the rename child, rename must remain stopped until a
         * later FIFO writer is admitted under another shared lease. Without
         * the commit barrier the directory replacement moves the FIFO before
         * its peer can open it. */
        static const char first[] = "/tmp/ginux-fs-a";
        static const char second[] = "/tmp/ginux-fs-b";
        static const char fifo[] = "/tmp/ginux-fs-a/gate";
        static const char moved_fifo[] = "/tmp/ginux-fs-b/gate";
        const word at_fdcwd = (word)(long)-100;
        int report[2] = {-1, -1}, statuses[3] = {0, 0, 0};
        char byte = 0;
        if (call3(83, (word)first, 0700, 0) < 0
            || call3(83, (word)second, 0700, 0) < 0
            || call3(133, (word)fifo, 0010600, 0) < 0
            || call3(293, (word)report, 0, 0) < 0)
            return 90;

        long reader = call3(57, 0, 0, 0);
        if (reader == 0) {
            long input = call3(2, (word)fifo, 0, 0);
            long read = input < 0 ? input : call3(0, input, (word)&byte, 1);
            call3(231, read == 1 && byte == 'x' ? 0 : 91, 0, 0);
        }
        if (reader < 0) return 92;

        long exchange = call3(57, 0, 0, 0);
        if (exchange == 0) {
            call3(3, report[0], 0, 0);
            if (call3(0, 0, (word)&byte, 1) != 1
                || call3(1, report[1], (word)"r", 1) != 1)
                call3(231, 93, 0, 0);
            long result = call3(82, (word)first, (word)second, 0);
            call3(231, result == 0 ? 0 : 94, 0, 0);
        }
        if (exchange < 0) return 95;
        call3(3, report[1], 0, 0);
        if (call3(0, report[0], (word)&byte, 1) != 1) return 96;
        print("GINUX_FIXTURE: fs-commit-exchange-entering=1\n");
        /* The host writes this byte only after observing the exchange task in
         * a persistent tracing stop. */
        if (call3(0, 0, (word)&byte, 1) != 1) return 97;

        long writer = call3(57, 0, 0, 0);
        if (writer == 0) {
            long output = call3(2, (word)fifo, 1, 0);
            long wrote = output < 0 ? output : call3(1, output, (word)"x", 1);
            call3(231, wrote == 1 ? 0 : 98, 0, 0);
        }
        if (writer < 0) return 99;

        long waited_reader = call4(61, reader, (word)&statuses[0], 0, 0);
        long waited_writer = call4(61, writer, (word)&statuses[1], 0, 0);
        long waited_exchange = call4(61, exchange, (word)&statuses[2], 0, 0);
        char stat[144];
        long moved = call4(262, at_fdcwd, (word)moved_fifo, (word)stat, 0);
        int passed = waited_reader == reader && waited_writer == writer
                     && waited_exchange == exchange
                     && statuses[0] == 0 && statuses[1] == 0 && statuses[2] == 0
                     && moved == 0;
        print_result("GINUX_FIXTURE: fs-commit-reader=", statuses[0] == 0);
        print_result("GINUX_FIXTURE: fs-commit-peer=", statuses[1] == 0);
        print_result("GINUX_FIXTURE: fs-commit-exchange=", statuses[2] == 0);
        print_result("GINUX_FIXTURE: fs-commit-object-moved-after=", moved == 0);
        if (!passed) return 100;

        /* A task killed while blocked in the host open syscall must release
         * only its own read lease. The waiting rename then commits without a
         * stale owner or a replacement task inheriting authority. */
        static const char death_first[] = "/tmp/ginux-fs-c";
        static const char death_second[] = "/tmp/ginux-fs-d";
        static const char death_fifo[] = "/tmp/ginux-fs-c/gate";
        static const char death_moved_fifo[] = "/tmp/ginux-fs-d/gate";
        int death_report[2] = {-1, -1}, death_statuses[2] = {0, 0};
        if (call3(83, (word)death_first, 0700, 0) < 0
            || call3(83, (word)death_second, 0700, 0) < 0
            || call3(133, (word)death_fifo, 0010600, 0) < 0
            || call3(293, (word)death_report, 0, 0) < 0)
            return 101;

        long doomed_reader = call3(57, 0, 0, 0);
        if (doomed_reader == 0) {
            (void)call3(2, (word)death_fifo, 0, 0);
            call3(231, 102, 0, 0);
        }
        if (doomed_reader < 0) return 103;

        long death_exchange = call3(57, 0, 0, 0);
        if (death_exchange == 0) {
            call3(3, death_report[0], 0, 0);
            if (call3(0, 0, (word)&byte, 1) != 1
                || call3(1, death_report[1], (word)"d", 1) != 1)
                call3(231, 104, 0, 0);
            long result = call3(82, (word)death_first, (word)death_second, 0);
            call3(231, result == 0 ? 0 : 105, 0, 0);
        }
        if (death_exchange < 0) return 106;
        call3(3, death_report[1], 0, 0);
        if (call3(0, death_report[0], (word)&byte, 1) != 1) return 107;
        print("GINUX_FIXTURE: fs-commit-death-exchange-entering=1\n");

        long waited_doomed = call4(61, doomed_reader, (word)&death_statuses[0], 0, 0);
        long waited_death_exchange = call4(61, death_exchange, (word)&death_statuses[1], 0, 0);
        long death_moved = call4(262, at_fdcwd, (word)death_moved_fifo, (word)stat, 0);
        int death_passed = waited_doomed == doomed_reader
                           && waited_death_exchange == death_exchange
                           && death_statuses[0] != 0 && death_statuses[1] == 0
                           && death_moved == 0;
        print_result("GINUX_FIXTURE: fs-commit-death-reader-reaped=",
                     waited_doomed == doomed_reader && death_statuses[0] != 0);
        print_result("GINUX_FIXTURE: fs-commit-death-release=",
                     death_statuses[1] == 0 && death_moved == 0);
        return death_passed ? 0 : 108;
    }
    case '3': {
        /* A link target of 512 bytes or more, reaching a denied directory by
         * way of a short-looking prefix: /tmp///...///x/../../denied/file. */
        static char target[600];
        const char tail[] = "/../../denied/file";
        word length = 0;
        target[length++] = '/';
        target[length++] = 't';
        target[length++] = 'm';
        target[length++] = 'p';
        while (length < 511) target[length++] = '/';
        target[length++] = 'x';
        for (word at = 0; tail[at]; ++at) target[length++] = tail[at];
        target[length] = 0;
        long made = call3(83, (word)"/tmp/x", 0700, 0);
        long linked = call3(88, (word)target, (word)"/tmp/l", 0);
        long fd = call3(2, (word)"/tmp/l", 01 | 01000 /* O_WRONLY|O_TRUNC */, 0);
        print_result("GINUX_FIXTURE: long-link-setup=", made == 0 && linked == 0);
        print_result("GINUX_FIXTURE: long-link-open=", fd);
        if (fd >= 0) call3(3, fd, 0, 0);
        return 0;
    }
    case 'f': {
        /* fork: the native loop has no child supervision, so it must be denied. */
        long pid = call3(57, 0, 0, 0);
        if (pid == 0) {
            print("GINUX_FIXTURE: unsupervised child ran\n");
            return 0;
        }
        print_result("GINUX_FIXTURE: fork=", pid);
        return 0;
    }
    case 'g': {
        /* owner: fcntl cannot set up signal-driven I/O; descriptor and
         * status flags still work on the test's stdout pipe. */
        struct { int type, pid; } owner = {1 /* F_OWNER_PID */, 0};
        long flags = call3(72, 1, 3, 0);
        print_result("GINUX_FIXTURE: setown=", call3(72, 1, 8, 0));
        print_result("GINUX_FIXTURE: setown-ex=", call3(72, 1, 15, (word)&owner));
        print_result("GINUX_FIXTURE: setsig=", call3(72, 1, 10, 15));
        print_result("GINUX_FIXTURE: async=", call3(72, 1, 4, flags | 020000));
        print_result("GINUX_FIXTURE: nonblock=", call3(72, 1, 4, flags | 04000));
        call3(72, 1, 4, flags);
        return 0;
    }
    case 'q': {
        if (scenario[1] == '-') {
            /* A terminal-size query is read-only and must reach the kernel on
             * every standard stream, including an alias of one, even when the
             * contract grants `syscall.*` and the console but not the refined
             * `ioctl.tty.get_winsize`. The harness runs this on a pty. */
            unsigned short window[4];
            print_result("GINUX_FIXTURE: winsize-stdin=",
                         call3(16, 0, 0x5413, (word)window));
            print_result("GINUX_FIXTURE: winsize-stdout=",
                         call3(16, 1, 0x5413, (word)window));
            print_result("GINUX_FIXTURE: winsize-stderr=",
                         call3(16, 2, 0x5413, (word)window));
            print_result("GINUX_FIXTURE: winsize-alias=",
                         call3(33, 1, 3, 0) == 3
                             ? call3(16, 3, 0x5413, (word)window)
                             : -1);
            return 0;
        }
        print_result("GINUX_FIXTURE: fioasync=", call3(16, -1, 0x5452, 0));
        print_result("GINUX_FIXTURE: fiosetown=", call3(16, -1, 0x8901, 0));
        print_result("GINUX_FIXTURE: siocspgrp=", call3(16, -1, 0x8902, 0));
        print_result("GINUX_FIXTURE: high-fioasync=", call3(16, -1, 0xfeed000000005452UL, 0));
        print_result("GINUX_FIXTURE: tcgets=", call3(16, -1, 0x5401, 0));
        return 0;
    }
    case 't': {
        if (scenario[1] == 'h') {
            /* thread-exit-loop: 200 short-lived thread-group members, each
             * allowed to exit before the next starts. Every exit must retire
             * both its managed process entry and its host task slot; leaked
             * entries fill the 128-slot tables and the next creation fails
             * with "native virtual child failed: process table full" (or
             * "native task table full" once only the managed slot is freed).
             */
            static char stacks[2][1 << 16] __attribute__((aligned(16)));
            static volatile long finished;
            const word thread = 0x50f00; /* VM|FS|FILES|SIGHAND|THREAD|SYSVSEM */
            long created = 0;
            for (long at = 0; at < 200; ++at) {
                long tid = call5(56, thread, (word)(stacks[at & 1] + sizeof stacks[0]), 0, 0, 0);
                if (tid == 0) {
                    ++finished;
                    call3(60, 0, 0, 0);
                }
                if (tid < 0) break;
                ++created;
                while (finished < created) __asm__ volatile("pause");
            }
            print_result("GINUX_FIXTURE: thread-exit-loop=", created);
            return created == 200 ? 0 : 1;
        }
        if (scenario[1] == 'c') {
            /* tclone-storm: bursts of raw clone3 thread creations from one
             * thread, back to back. Every thread shares the caller's address
             * space; each creation must return a positive tid however soon
             * the previous child ran, and each child must start with the
             * caller's own rdi and rsi. A stack is reused only after the
             * kernel cleared its tid cell at the thread's exit. */
            enum { BURST = 6, ROUNDS = 800 };
            static char stacks[BURST][8192] __attribute__((aligned(16)));
            static volatile word tid_cell[BURST];
            static volatile word seen[BURST][2];
            struct {
                word flags, pidfd, child_tid, parent_tid, exit_signal, stack, stack_size, tls;
            } args[BURST];
            /* VM|FS|FILES|SIGHAND|THREAD|SYSVSEM|PARENT_SETTID|CHILD_CLEARTID */
            const word flags = 0x100 | 0x200 | 0x400 | 0x800 | 0x10000 | 0x40000 | 0x100000 | 0x200000;
            long created = 0, failed = 0, registers_ok = 1;
            for (int slot = 0; slot < BURST; ++slot) {
                args[slot].flags = flags;
                args[slot].pidfd = 0;
                args[slot].child_tid = args[slot].parent_tid = (word)&tid_cell[slot];
                args[slot].exit_signal = 0;
                args[slot].stack = (word)stacks[slot];
                args[slot].stack_size = sizeof stacks[slot];
                args[slot].tls = 0;
            }
            for (long round = 0; round < ROUNDS && !failed; ++round) {
                for (int slot = 0; slot < BURST; ++slot) {
                    tid_cell[slot] = 1;
                    seen[slot][0] = seen[slot][1] = 0;
                    long tid = native_clone3_thread_regs(&args[slot], sizeof args[slot],
                                                         seen[slot]);
                    if (tid <= 0) {
                        print_result("GINUX_FIXTURE: thread-clone-storm-error=", tid);
                        failed = 1;
                        break;
                    }
                    ++created;
                }
                for (int slot = 0; slot < BURST; ++slot) {
                    for (long spin = 0; tid_cell[slot] != 0 && spin < 400000000L; ++spin)
                        __asm__ volatile("pause");
                    if (tid_cell[slot] != 0) { failed = 1; continue; }
                    if (seen[slot][0] != (word)&args[slot] || seen[slot][1] != sizeof args[slot])
                        registers_ok = 0;
                }
            }
            print_result("GINUX_FIXTURE: thread-clone-storm=", created);
            print_result("GINUX_FIXTURE: thread-clone-storm-registers=", registers_ok);
            return created == BURST * ROUNDS && registers_ok && !failed ? 0 : 1;
        }
        if (scenario[1] == 's') {
            /* A thread-group member creates a process child and waits for it
             * with wait4. The child's parent is the process, not the creating
             * thread: the wait must find it from inside the thread. Rust's
             * `Command` spawns and waits this way inside rustc's codegen
             * threads; comparing against the thread's own pid answered ECHILD
             * for a child that existed. */
            static char thread_stack[1 << 16] __attribute__((aligned(16)));
            static char child_stack[1 << 16] __attribute__((aligned(16)));
            const word thread = 0x50f00; /* VM|FS|FILES|SIGHAND|THREAD|SYSVSEM */
            long tid = call5(56, thread, (word)(thread_stack + sizeof thread_stack), 0, 0, 0);
            if (tid == 0) {
                long pid = call5(56, 0x4111 /* VM|VFORK|SIGCHLD */,
                                 (word)(child_stack + sizeof child_stack), 0, 0, 0);
                if (pid == 0) call3(60, 0, 0, 0);
                int status = 0;
                long waited = pid < 0 ? pid : call4(61, pid, (word)&status, 0, 0);
                thread_spawn_status = status;
                thread_spawn_wait = waited;
                call3(60, 0, 0, 0);
            }
            while (thread_spawn_wait == -1000) __asm__ volatile("pause");
            print_result("GINUX_FIXTURE: thread-spawn-wait=", thread_spawn_wait > 0);
            print_result("GINUX_FIXTURE: thread-spawn-status=", thread_spawn_status);
            return thread_spawn_wait > 0 && thread_spawn_status == 0 ? 0 : 1;
        }
        if (scenario[1] == 'm') {
            /* The clone flag word a musl `pthread_create` emits for a detached
             * thread: VM|FS|FILES|SIGHAND|THREAD|SYSVSEM|SETTLS|
             * PARENT_SETTID|CHILD_CLEARTID|DETACHED. CLONE_DETACHED is
             * ignored by the kernel, but the supervision lane must not deny
             * the whole shape with ENOSYS. The Recipe worker realizes its
             * first command-reader thread with exactly this word. */
            static char detached_stack[1 << 16] __attribute__((aligned(16)));
            static char pidfd_stack[1 << 16] __attribute__((aligned(16)));
            static volatile long detached_finished;
            static volatile long pidfd_finished;
            static volatile int detached_parent_tid;
            static volatile int detached_child_tid;
            static volatile int detached_ctid;
            static volatile int pidfd_ctid;
            int pidfd = -1;
            long detached = call5(56, 0x7d0f00, (word)(detached_stack + sizeof detached_stack),
                                  (word)&detached_parent_tid, (word)&detached_ctid, 0);
            if (detached == 0) {
                detached_child_tid = (int)call3(186, 0, 0, 0);
                ++detached_finished;
                call3(60, 0, 0, 0);
            }
            if (detached > 0) {
                while (detached_finished == 0) __asm__ volatile("pause");
                while (detached_ctid != 0)
                    call6(202, (word)&detached_ctid, 0, (word)detached_ctid, 0, 0, 0);
            }
            print_result("GINUX_FIXTURE: clone-detached=", detached > 0 ? 1 : detached);
            print_result("GINUX_FIXTURE: clone-detached-finished=", detached_finished == 1);
            print_result("GINUX_FIXTURE: clone-detached-parent-tid=", detached_parent_tid > 0);
            print_result("GINUX_FIXTURE: clone-detached-parent-tid-match=",
                         detached_parent_tid == detached_child_tid && detached_parent_tid < 1000);
            print_result("GINUX_FIXTURE: clone-detached-ctid-clear=", detached_ctid == 0);
            /* CLONE_PIDFD with CLONE_THREAD and no CLONE_PARENT_SETTID, the
             * only combination the kernel accepts: the pidfd descriptor is
             * written to the parent-tid argument and must reach the caller
             * unmodified and be closable. */
            long threaded = call5(56, 0x2d1f00, (word)(pidfd_stack + sizeof pidfd_stack),
                                  (word)&pidfd, (word)&pidfd_ctid, 0);
            if (threaded == 0) {
                ++pidfd_finished;
                call3(60, 0, 0, 0);
            }
            if (threaded > 0) {
                while (pidfd_finished == 0) __asm__ volatile("pause");
                while (pidfd_ctid != 0)
                    call6(202, (word)&pidfd_ctid, 0, (word)pidfd_ctid, 0, 0, 0);
            }
            long pidfd_flags = pidfd < 0 ? pidfd : call3(72, pidfd, 1 /* F_GETFD */, 0);
            long pidfd_closed = pidfd < 0 ? pidfd : call3(3, pidfd, 0, 0);
            print_result("GINUX_FIXTURE: clone-pidfd=", threaded > 0 ? 1 : threaded);
            print_result("GINUX_FIXTURE: clone-pidfd-fd=", pidfd_flags >= 0);
            print_result("GINUX_FIXTURE: clone-pidfd-close=", pidfd_closed == 0);
            return detached > 0 && detached_finished == 1 && detached_parent_tid > 0
                           && detached_ctid == 0 && threaded > 0 && pidfd_flags >= 0
                           && pidfd_closed == 0
                       ? 0
                       : 1;
        }
        /* A plain SIGTRAP stop between syscalls; uname stays denied before and
         * after it unless supervision has lost track of entry and exit stops. */
        char buffer[6 * 65];
        print_result("GINUX_FIXTURE: uname-before=", call3(63, (word)buffer, 0, 0));
        __asm__ volatile("int3");
        print_result("GINUX_FIXTURE: uname-after=", call3(63, (word)buffer, 0, 0));
        return 0;
    }
    case 'T': {
        /* A thread takes a plain SIGTRAP stop while the leader spins without
         * syscalls, so supervision fails the instance with a traced thread
         * still alive. Native supervision denies nanosleep, and a write or
         * exit by the leader would race the thread's stop. */
        word stack = call6(9, 0, 16384, 3, 0x22, -1, 0);
        const word thread = 0x50f00; /* VM|FS|FILES|SIGHAND|THREAD|SYSVSEM */
        long created = native_thread_trap(thread, stack + 16384);
        if (created > 0)
            for (volatile long spin = 0; spin < 4000000000L; ++spin) {}
        print_result("GINUX_FIXTURE: thread=", created);
        return 0;
    }
    case 'i': {
        /* int 0x80 eax=2 is i386 fork; it must not be read as x86-64 open.
         * rsi = 0 makes it pass the x86-64 open flag check. */
        long pid;
        __asm__ volatile("int $0x80" : "=a"(pid) : "a"(2L), "b"(0L), "c"(0L), "d"(0L), "S"(0L)
                         : "memory");
        if (pid == 0) {
            print("GINUX_FIXTURE: unsupervised child ran\n");
            return 0;
        }
        print_result("GINUX_FIXTURE: int80-fork=", pid);
        return 0;
    }
    case '=': {
        /* Thread-directed signals name virtual tids, and musl's
         * `__membarrier` fallback sends SIGSYNCCALL to every sibling and
         * waits for each handler. A native lane that denies tkill leaves
         * that wait forever. The parent_tid cells must also hold the virtual
         * tid, or the workload's own pthread list carries host tids. */
        struct { word handler, flags, restorer, mask; } action = {
            (word)thread_signal_handler, 0x04000000 | 0x10000000,
            (word)sigchld_restorer, 0};
        static char stacks[2][1 << 16] __attribute__((aligned(16)));
        static volatile long parent_tids[2], child_tids[2], go[2];
        if (call4(13, 34, (word)&action, 0, 8) != 0) return 84;
        for (int at = 0; at < 2; ++at) {
            long created = native_thread_record_tid(
                0x150f00 /* VM|FS|FILES|SIGHAND|THREAD|SYSVSEM|PARENT_SETTID */,
                (word)(stacks[at] + sizeof stacks[at]), &parent_tids[at],
                &child_tids[at], &go[at]);
            if (created <= 0) return 85;
        }
        for (int at = 0; at < 2; ++at)
            for (volatile long spin = 0; child_tids[at] == 0 && spin < 20000000; ++spin)
                __asm__ volatile("pause");
        long tkill0 = call3(200, (word)parent_tids[0], 34, 0);
        long tkill1 = call3(200, (word)parent_tids[1], 34, 0);
        for (volatile long spin = 0; thread_signals < 2 && spin < 20000000; ++spin)
            __asm__ volatile("pause");
        long tgkill0 = call5(234, call3(39, 0, 0, 0), (word)parent_tids[0], 34, 0, 0);
        for (volatile long spin = 0; thread_signals < 3 && spin < 20000000; ++spin)
            __asm__ volatile("pause");
        long self = call3(200, call3(186, 0, 0, 0), 34, 0);
        for (volatile long spin = 0; thread_signals < 4 && spin < 20000000; ++spin)
            __asm__ volatile("pause");
        long bogus = call3(200, 0x7ffffff0, 34, 0);
        go[0] = 1;
        go[1] = 1;
        print_result("GINUX_FIXTURE: thread-signal-tkill0=", tkill0);
        print_result("GINUX_FIXTURE: thread-signal-tkill1=", tkill1);
        print_result("GINUX_FIXTURE: thread-signal-tgkill=", tgkill0);
        print_result("GINUX_FIXTURE: thread-signal-self=", self);
        print_result("GINUX_FIXTURE: thread-signal-bogus=", bogus);
        print_result("GINUX_FIXTURE: thread-signal-handled=", thread_signals);
        print_result("GINUX_FIXTURE: thread-signal-parent-tid=",
                     parent_tids[0] == child_tids[0] && parent_tids[1] == child_tids[1]);
        print_result("GINUX_FIXTURE: thread-signal-virtual-tid=",
                     parent_tids[0] > 0 && parent_tids[0] < 1000
                         && parent_tids[1] > 0 && parent_tids[1] < 1000);
        /* glibc 2.44 pthread_create: clone3 with PARENT_SETTID|CHILD_CLEARTID
         * and two different cells, child_tid being the join state word. The
         * kernel never writes child_tid at creation (no CHILD_SETTID), so the
         * marker must survive while the thread lives and become 0 at exit. */
        static char clear_stack[1 << 16] __attribute__((aligned(16)));
        static volatile long clear_parent, clear_child, clear_go, clear_alive;
        struct {
            word flags, pidfd, child_tid, parent_tid, exit_signal, stack, stack_size, tls;
        } clear_args = {
            0x100 | 0x200 | 0x400 | 0x800 | 0x10000 | 0x40000 | 0x100000 | 0x200000,
            0, (word)&clear_child, (word)&clear_parent, 0, (word)clear_stack,
            sizeof clear_stack, 0};
        clear_child = 0x5a5a5a5a;
        long clear_tid = native_clone3_thread_hold(&clear_args, sizeof clear_args,
                                                   &clear_go, 0, &clear_alive);
        if (clear_tid <= 0) return 86;
        for (volatile long spin = 0; !clear_alive && spin < 20000000; ++spin)
            __asm__ volatile("pause");
        long clear_kept = clear_child == 0x5a5a5a5a;
        long clear_virtual = clear_parent > 0 && clear_parent < 1000;
        clear_go = 1;
        for (volatile long spin = 0; clear_child != 0 && spin < 400000000L; ++spin)
            __asm__ volatile("pause");
        long clear_cleared = clear_child == 0;
        print_result("GINUX_FIXTURE: clone3-cleartid-marker-kept=", clear_kept);
        print_result("GINUX_FIXTURE: clone3-cleartid-parent-tid=", clear_virtual);
        print_result("GINUX_FIXTURE: clone3-cleartid-cleared=", clear_cleared);
        return !clear_kept || !clear_virtual || !clear_cleared ? 1 : tkill0 == 0 && tkill1 == 0 && tgkill0 == 0 && self == 0
                       && bogus == -3 && thread_signals == 4
                       && parent_tids[0] == child_tids[0]
                       && parent_tids[1] == child_tids[1]
                   ? 0
                   : 1;
    }
    case ']': {
        /* si_pid names the sender as the program knows it: glibc ignores its
         * setuid and cancellation signals unless si_pid equals getpid(). The
         * kernel records the host id, so the supervisor must rewrite it for
         * tgkill to a sibling, kill to itself, kill from a child that exits
         * at once, and the SIGCHLD of that exit. */
        struct { word handler, flags, restorer, mask; } action = {
            (word)sender_handler, 0x04000000 | 0x10000000 | 4 /* SA_SIGINFO */,
            (word)sigchld_restorer, 0};
        static char sender_stack[1 << 16] __attribute__((aligned(16)));
        static volatile long sender_parent, sender_child, sender_go, sender_alive;
        struct {
            word flags, pidfd, child_tid, parent_tid, exit_signal, stack, stack_size, tls;
        } sender_args = {
            0x100 | 0x200 | 0x400 | 0x800 | 0x10000 | 0x40000 | 0x100000 | 0x200000,
            0, (word)&sender_child, (word)&sender_parent, 0, (word)sender_stack,
            sizeof sender_stack, 0};
        if (call4(13, 34, (word)&action, 0, 8) != 0) return 84;
        if (call4(13, 17, (word)&action, 0, 8) != 0) return 84;
        sender_child = 0x5a5a5a5a;
        if (native_clone3_thread_hold(&sender_args, sizeof sender_args, &sender_go, 0,
                                      &sender_alive) <= 0)
            return 85;
        for (volatile long spin = 0; !sender_alive && spin < 20000000; ++spin)
            __asm__ volatile("pause");
        long me = call3(39, 0, 0, 0);
        long tgkill_sent = call5(234, me, (word)sender_parent, 34, 0, 0);
        for (volatile long spin = 0; sender_hits[0] < 1 && spin < 20000000; ++spin)
            __asm__ volatile("pause");
        long tgkill_pid = sender_pid[0], tgkill_code = sender_code[0];
        long kill_sent = call3(62, me, 34, 0);
        for (volatile long spin = 0; sender_hits[0] < 2 && spin < 20000000; ++spin)
            __asm__ volatile("pause");
        long kill_pid = sender_pid[0], kill_code = sender_code[0];
        long child = call3(57, 0, 0, 0);
        if (child == 0) {
            call3(62, me, 34, 0);
            call3(231, 7, 0, 0);
        }
        for (volatile long spin = 0;
             (sender_hits[0] < 3 || sender_hits[1] < 1) && spin < 40000000; ++spin)
            __asm__ volatile("pause");
        int status = 0;
        long reaped = call4(61, child, (word)&status, 0, 0);
        sender_go = 1;
        for (volatile long spin = 0; sender_child != 0 && spin < 400000000L; ++spin)
            __asm__ volatile("pause");
        print_result("GINUX_FIXTURE: sender-tgkill=", tgkill_sent == 0 && tgkill_pid == me
                                                        && tgkill_code == -6);
        print_result("GINUX_FIXTURE: sender-kill-self=", kill_sent == 0 && kill_pid == me
                                                           && kill_code == 0);
        print_result("GINUX_FIXTURE: sender-kill-child=", child > 0 && sender_hits[0] == 3
                                                            && sender_pid[0] == child
                                                            && sender_code[0] == 0);
        print_result("GINUX_FIXTURE: sender-sigchld=", sender_hits[1] >= 1
                                                         && sender_pid[1] == child
                                                         && sender_code[1] == 1
                                                         && sender_status[1] == 7);
        print_result("GINUX_FIXTURE: sender-uid=", sender_uid[0] == (long)call3(102, 0, 0, 0)
                                                     && sender_uid[1] == sender_uid[0]);
        print_result("GINUX_FIXTURE: sender-reaped=", reaped == child && status == 7 << 8
                                                        && sender_child == 0);
        return 0;
    }
    case '*': {
        /* A robust lock whose owner ends is marked by the kernel, which
         * compares the owner in the lock word with the host tid; the program
         * only knows the virtual one. Every way to learn the own tid and
         * every way to end while owning a lock must leave it takeable. */
        if (scenario[1] == 'f') {
            /* Tasks that end with long lists, one after another. */
            long filled = 0;
            int status;
            for (int at = 0; at < 6; ++at)
                if (call3(57, 0, 0, 0) == 0) call3(231, robust_fill(20, 100) != 100, 0, 0);
            print_result("GINUX_FIXTURE: robust-fill-100=", robust_fill(100, 400));
            robust_ending = 0;
            print_result("GINUX_FIXTURE: robust-fill-2048=", robust_fill(2048, 400));
            for (int at = 0; at < 6; ++at)
                filled += call4(61, (word)-1, (word)&status, 0, 0) > 0 && status == 0;
            print_result("GINUX_FIXTURE: robust-fill-processes=", filled);
            print_result("GINUX_FIXTURE: robust-together-freed=", robust_together());
            return 0;
        }
        static char stacks[2][1 << 14] __attribute__((aligned(16)));
        char *const program[] = {(char *)"/usr/bin/bash", (char *)"robust-exec", 0};
        char *const nothing[] = {(char *)"/usr/bin/bash", (char *)"posix-spawn-true", 0};
        char *const environment[] = {0};
        long memory = call3(319 /* memfd_create */, (word)"robust", 0, 0);
        if (memory < 0 || call3(77, memory, 4096, 0) != 0 || call3(33, memory, 200, 0) != 200)
            return 90;
        struct robust_owner *owners = (void *)call6(9, 0, 4096, 3, 1 /* MAP_SHARED */, 200, 0);
        if ((word)owners > -4096UL) return 91;

        /* The program after an exec uses the first owner; the kernel gives it
         * its tid as the result of set_tid_address. */
        long child = call3(57, 0, 0, 0);
        if (child == 0) {
            call3(59, (word)program[0], (word)program, (word)environment);
            call3(231, 1, 0, 0);
        }
        print_result("GINUX_FIXTURE: robust-exec-program=",
                     reaped_with(child, 0) && robust_freed(&owners[0].lock));

        /* A thread that returns; its tid comes from the clone cell. */
        struct robust_owner *owner = &owners[1];
        owner->joined = 1;
        long thread = robust_thread_run(JOINED_THREAD, (word)(stacks[0] + sizeof stacks[0]),
                                        &owner->tid, &owner->joined, robust_thread, owner);
        print_result("GINUX_FIXTURE: robust-thread-exit=",
                     thread > 0 && wait_changed(&owner->joined, 1) && robust_freed(&owner->lock));

        /* A thread that its process's exit kills. */
        owner = &owners[2];
        child = call3(57, 0, 0, 0);
        if (child == 0) {
            robust_thread_run(JOINED_THREAD, (word)(stacks[1] + sizeof stacks[1]), &owner->tid,
                              &owner->joined, robust_thread_held, owner);
            call3(231, !wait_changed(&owner->ready, 0), 0, 0);
        }
        print_result("GINUX_FIXTURE: robust-thread-killed=",
                     reaped_with(child, 0) && robust_freed(&owner->lock));

        /* A forked child, which asks gettid, with the lock on its list and
         * with the lock only named as being taken. */
        for (int pending = 0; pending < 2; ++pending) {
            owner = &owners[3 + pending];
            child = call3(57, 0, 0, 0);
            if (child == 0) {
                robust_take(&owner->list, &owner->lock, (int)call3(186, 0, 0, 0), pending);
                call3(231, 0, 0, 0);
            }
            print_result(pending ? "GINUX_FIXTURE: robust-pending="
                                 : "GINUX_FIXTURE: robust-forked-child=",
                         reaped_with(child, 0) && robust_freed(&owner->lock));
        }

        /* A child killed while it sleeps with the lock. */
        owner = &owners[5];
        child = call3(57, 0, 0, 0);
        if (child == 0) {
            owner->tid = (int)call3(186, 0, 0, 0);
            robust_thread_held(owner);
            call3(231, 1, 0, 0);
        }
        wait_changed(&owner->ready, 0);
        if (child > 0) call3(62, child, 9, 0);
        print_result("GINUX_FIXTURE: robust-killed-child=",
                     reaped_with(child, 9) && robust_freed(&owner->lock));

        /* An exec with the lock held gives it up, a failed one does not. */
        owner = &owners[6];
        child = call3(57, 0, 0, 0);
        if (child == 0) {
            int tid = (int)call3(186, 0, 0, 0);
            robust_take(&owner->list, &owner->lock, tid, 0);
            long missing = call3(59, (word)"/missing", (word)nothing, (word)environment);
            owner->ready = missing == -2 && (owner->lock.owner & 0x3fffffff) == tid;
            call3(59, (word)nothing[0], (word)nothing, (word)environment);
            call3(231, 1, 0, 0);
        }
        print_result("GINUX_FIXTURE: robust-held-at-exec=",
                     reaped_with(child, 0) && robust_freed(&owner->lock));
        print_result("GINUX_FIXTURE: robust-failed-exec-keeps-owner=", owner->ready);

        /* More locks than the supervisor handles at once: all are given up at
         * the end, and a failed exec changes none. */
        enum { MANY = 300 };
        struct robust_lock *many = (void *)call6(9, 0, MANY * sizeof *many, 3, 0x21, -1, 0);
        long kept = 0, freed = 0;
        owner = &owners[6];
        child = call3(57, 0, 0, 0);
        if (child == 0) {
            int tid = (int)call3(186, 0, 0, 0);
            robust_take(&owner->list, &many[MANY - 1], tid, 0);
            for (int at = MANY - 1; at-- > 0; many[at].owner = tid) many[at].next = &many[at + 1];
            owner->list.first = many;
            call3(59, (word)"/missing", (word)nothing, (word)environment);
            for (int at = 0; at < MANY; ++at) kept += (many[at].owner & 0x3fffffff) == tid;
            call3(231, kept != MANY, 0, 0);
        }
        kept = reaped_with(child, 0);
        for (int at = 0; at < MANY; ++at) freed += robust_freed(&many[at]);
        print_result("GINUX_FIXTURE: robust-many-kept=", kept);
        print_result("GINUX_FIXTURE: robust-many-freed=", freed);

        /* A waiter that sleeps on the lock when its owner ends is woken. */
        owner = &owners[7];
        child = call3(57, 0, 0, 0);
        if (child == 0) {
            const word pause[2] = {0, 200 * PAUSE_MS};
            static int never;
            owner->tid = (int)call3(186, 0, 0, 0);
            robust_thread(owner);
            call4(202, (word)&never, 0, 0, (word)pause);
            call3(231, 0, 0, 0);
        }
        wait_changed(&owner->ready, 0);
        int held = __sync_or_and_fetch(&owner->lock.owner, (int)0x80000000);
        const word limit[2] = {3, 0};
        long woken = call4(202, (word)&owner->lock.owner, 0, (word)held, (word)limit);
        print_result("GINUX_FIXTURE: robust-waiter-woken=", woken == 0);
        print_result("GINUX_FIXTURE: robust-waiter-lock=",
                     reaped_with(child, 0) && robust_freed(&owner->lock));

        /* Lists no library makes: each owner must still end, and with it
         * neither the supervisor nor the instance. */
        long ended = 0;
        for (int at = 0; at < 6; ++at) {
            child = call3(57, 0, 0, 0);
            if (child == 0) {
                static struct robust_list list;
                static struct robust_lock first, second;
                int tid = (int)call3(186, 0, 0, 0);
                robust_take(&list, &first, tid, 0);
                second.owner = tid;
                if (at == 0) first.next = &second, second.next = &first; /* a cycle */
                if (at == 1) list.first = (void *)16;                    /* unmapped */
                if (at == 2) list.offset += 1;                           /* misaligned */
                if (at == 3) list.first = (void *)-8L, list.offset = 24; /* wraps */
                if (at == 4) list.offset = -(long)&first + 16;
                if (at == 5) call3(273, 16, sizeof list, 0); /* an unmapped head */
                call3(231, 0, 0, 0);
            }
            ended += reaped_with(child, 0);
        }
        print_result("GINUX_FIXTURE: robust-hostile-lists-ended=", ended);
        return 0;
    }
    case '{': {
        /* get_robust_list answers for the calling thread alone, with the list
         * it registered: a new thread, a new process and a program after an
         * exec have none. musl asks this before it makes a robust mutex. */
        static char stack[1 << 14] __attribute__((aligned(16)));
        static struct robust_list list;
        static volatile int tid, joined = 1;
        char *const program[] = {(char *)"/usr/bin/bash", (char *)"robust-none", 0};
        char *const environment[] = {0};
        word head = 1, length = 1;
        list.first = &list;
        print_result("GINUX_FIXTURE: robust-query-unset=",
                     call3(274, 0, (word)&head, (word)&length));
        print_result("GINUX_FIXTURE: robust-query-unset-answer=", head == 0 && length == 24);
        call3(273, (word)&list, sizeof list, 0);
        call3(273, 1, 8, 0); /* refused, so it changes nothing */
        length = 1;
        print_result("GINUX_FIXTURE: robust-query-self=",
                     call3(274, call3(186, 0, 0, 0), (word)&head, (word)&length));
        print_result("GINUX_FIXTURE: robust-query-self-answer=",
                     head == (word)&list && length == 24);
        print_result("GINUX_FIXTURE: robust-query-bad-head=", call3(274, 0, 16, (word)&length));
        print_result("GINUX_FIXTURE: robust-query-bad-length=", call3(274, 0, (word)&head, 16));
        robust_thread_run(JOINED_THREAD, (word)(stack + sizeof stack), &tid, &joined,
                          robust_query_none, 0);
        wait_changed(&joined, 1);
        print_result("GINUX_FIXTURE: robust-query-new-thread=", robust_none);
        long child = call3(57, 0, 0, 0);
        if (child == 0) {
            robust_query_none(0);
            if (!robust_none || call3(274, 1, (word)&head, (word)&length) != -1)
                call3(231, 1, 0, 0);
            call3(273, (word)&list, sizeof list, 0);
            call3(59, (word)program[0], (word)program, (word)environment);
            call3(231, 2, 0, 0);
        }
        print_result("GINUX_FIXTURE: robust-query-new-process-and-exec=", reaped_with(child, 0));
        return 0;
    }
    case 'v': {
        /* Thread identity: set_tid_address returns the caller's tid, which
         * for a single-threaded task equals getpid, and FUTEX_LOCK_PI on a
         * free word stores the caller's tid in it, also with flag bits above
         * the command (1024). Neither may expose the host tid next to the
         * virtual pid. */
        static int clear_tid;
        static int pi_word;
        static int pi_flags_word;
        print_result("GINUX_FIXTURE: set_tid_address=", call3(218, (word)&clear_tid, 0, 0));
        print_result("GINUX_FIXTURE: getpid=", call3(39, 0, 0, 0));
        print_result("GINUX_FIXTURE: gettid=", call3(186, 0, 0, 0));
        print_result("GINUX_FIXTURE: futex_lock_pi=", call4(202, (word)&pi_word, 6 | 128, 0, 0));
        print_result("GINUX_FIXTURE: pi_word=", pi_word);
        print_result("GINUX_FIXTURE: futex_lock_pi_flags=",
                     call4(202, (word)&pi_flags_word, 6 | 128 | 1024, 0, 0));
        print_result("GINUX_FIXTURE: pi_flags_word=", pi_flags_word);
        return 0;
    }
    case 'Y': {
        /* scripts/test-native-yield-broker.py releases each sched_yield with
         * a byte on stdin and interrupts the first two while the paranoid
         * broker holds their notifications. Without SA_RESTART an
         * interrupted yield returns -EINTR. Only for "Yield-broker" a child
         * reads one more byte and is killed in its yield. */
        struct { word handler, flags, restorer, mask; } action = {
            (word)yield_signal_handler, 0x04000000 /* SA_RESTORER */, (word)sigchld_restorer, 0};
        static const char *const labels[] = {"GINUX_FIXTURE: yield-before-receive=",
                                             "GINUX_FIXTURE: yield-before-reply=",
                                             "GINUX_FIXTURE: yield-after=", 0};
        char go;
        if (call4(13, 10, (word)&action, 0, 8) != 0) return 82;
        for (const char *const *label = labels; *label; ++label) {
            if (!label[1] && scenario[6] == 'b') {
                long child = call3(57, 0, 0, 0);
                if (child == 0) {
                    call3(0, 0, (word)&go, 1);
                    call3(24, 0, 0, 0);
                    call3(231, 0, 0, 0);
                }
                print_result("GINUX_FIXTURE: yield-killed=", reaped_with(child, 9));
            }
            if (call3(0, 0, (word)&go, 1) != 1) return 83;
            print_result(*label, call3(24, 0, 0, 0));
        }
        print_result("GINUX_FIXTURE: yield-signals=", yield_signals);
        return 0;
    }
    case 'y': {
        unsigned char info[112];
        for (word i = 0; i < sizeof info; ++i) info[i] = 0xaa;
        long result = call3(99, (word)info, 0, 0);
        word private = 1;
        for (word i = 0; i < sizeof info; ++i) {
            if ((i < 32 || i >= 40) && (i < 104 || i >= 108))
                private &= info[i] == 0;
        }
        print_result("GINUX_FIXTURE: sysinfo=", result);
        print_result("GINUX_FIXTURE: sysinfo-private=", private);
        print_result("GINUX_FIXTURE: totalram=", *(unsigned long *)(info + 32));
        print_result("GINUX_FIXTURE: mem-unit=", *(unsigned int *)(info + 104));
        print_result("GINUX_FIXTURE: sysinfo-null=", call3(99, 0, 0, 0));
        return 0;
    }
    case 'o': {
        static char input[1024 * 1024 + 1];
        long input_fd = call3(2, (word)"/large", 0, 0);
        if (input_fd < 0) return 82;
        print_result("GINUX_FIXTURE: read=", call3(0, input_fd, (word)input, sizeof input));
        print_result("GINUX_FIXTURE: pread=", call4(17, input_fd, (word)input, sizeof input, 0));
        return 0;
    }
    case 'r': {
        if (scenario[1] == 'e') {
            /* readv of the caller's own regular file: Alpine binutils `as`
             * reads its assembly input with readv (19). Before the native
             * systemd-contract lane carried a readv arm, the contract
             * exact-allowed the call and the supervisor still answered
             * ENOSYS. Two vectors must arrive in order, the second continuing
             * the first, and the result is their sum. */
            struct { char *base; word length; } vectors[2];
            static char first[4], second[9];
            int status = 0;
            long fd = call4(257, (word)-100, (word)"/allowed", 0, 0);
            vectors[0].base = first;
            vectors[0].length = sizeof first;
            vectors[1].base = second;
            vectors[1].length = sizeof second;
            long count = fd < 0 ? fd : call3(19, fd, (word)vectors, 2);
            print_result("GINUX_FIXTURE: readv-open=", fd >= 0);
            print_result("GINUX_FIXTURE: readv=", count);
            print_result("GINUX_FIXTURE: readv-data=",
                         count == 13 && bytes_equal(first, "read", 4)
                             && bytes_equal(second, "v-two-iov", 9));
            if (fd >= 0) status = (int)call3(3, fd, 0, 0);
            print_result("GINUX_FIXTURE: readv-close=", status);
            return 0;
        }
        static char random[512];
        print_result("GINUX_FIXTURE: getrandom=", call3(318, (word)random, sizeof random, 0));
        return 0;
    }
    case '4': {
        /* A write open of /proc/self/fd/N writes the file N names, and a
         * link of it names that file again. The test denies /locked and
         * makes /locked/file world-writable, so only the write-deny list
         * can refuse these. fds[1] is an O_PATH descriptor of a symlink to
         * /locked/file, whose reopen or followed link reaches that file.
         * fds[2] is a file the workload creates in /tmp; linking it through
         * /proc/self/fd with a directory as olddirfd must still work. */
        static const char original[] = "original";
        char paths[3][32], content[16];
        long fds[3], result, directory;
        word matches = 1;
        fds[0] = call3(2, (word)"/locked/file", 0, 0);
        print_result("GINUX_FIXTURE: locked-read-open=", fds[0] >= 0);
        if (fds[0] < 0) return 90;
        print_result("GINUX_FIXTURE: locked-symlink=",
                     call3(88, (word)"/locked/file", (word)"/tmp/locked-link", 0));
        fds[1] = call3(2, (word)"/tmp/locked-link", 010000000 | 0400000 /* O_PATH|O_NOFOLLOW */, 0);
        print_result("GINUX_FIXTURE: locked-link-path-open=", fds[1] >= 0);
        if (fds[1] < 0) return 91;
        fds[2] = call3(2, (word)"/tmp/allowed-file", 01101 /* O_WRONLY|O_CREAT|O_TRUNC */, 0644);
        print_result("GINUX_FIXTURE: allowed-create=", fds[2] >= 0);
        if (fds[2] < 0) return 93;
        print_result("GINUX_FIXTURE: allowed-write=", call3(1, fds[2], (word)"allowed", 7));
        directory = call3(2, (word)"/tmp", 0200000 /* O_DIRECTORY */, 0);
        print_result("GINUX_FIXTURE: allowed-directory=", directory >= 0);
        if (directory < 0) return 94;
        for (word i = 0; i < 3; ++i) {
            const char *prefix = "/proc/self/fd/";
            char digits[8];
            word length = 0, count = 0, value = fds[i];
            while (*prefix) paths[i][length++] = *prefix++;
            do digits[count++] = '0' + value % 10; while (value /= 10);
            while (count) paths[i][length++] = digits[--count];
            paths[i][length] = 0;
        }
        result = call3(2, (word)paths[0], 01001 /* O_WRONLY|O_TRUNC */, 0);
        print_result("GINUX_FIXTURE: locked-write-open=", result < 0 ? result : 1);
        result = call4(257, -100, (word)paths[0], 01001, 0);
        print_result("GINUX_FIXTURE: locked-write-openat=", result < 0 ? result : 1);
        result = call4(257, -100, (word)paths[1], 01001, 0);
        print_result("GINUX_FIXTURE: locked-link-write-openat=", result < 0 ? result : 1);
        result = call4(257, -100, (word)paths[1], 01 | 0400000 /* O_WRONLY|O_NOFOLLOW */, 0);
        print_result("GINUX_FIXTURE: locked-link-nofollow-openat=", result < 0 ? result : 1);
        print_result("GINUX_FIXTURE: locked-hardlink=",
                     call5(265, -100, (word)paths[0], -100, (word)"/tmp/locked-alias", 0));
        print_result("GINUX_FIXTURE: locked-hardlink-follow=",
                     call5(265, fds[0], (word)paths[1], -100, (word)"/tmp/locked-alias-follow",
                           0x400 /* AT_SYMLINK_FOLLOW */));
        result = call3(2, (word)"/tmp/locked-alias", 01001, 0);
        print_result("GINUX_FIXTURE: locked-alias-write-open=", result < 0 ? result : 1);
        print_result("GINUX_FIXTURE: allowed-hardlink=",
                     call5(265, directory, (word)paths[2], -100, (word)"/tmp/allowed-alias", 0));
        result = call4(257, -100, (word)paths[0], 0, 0);
        print_result("GINUX_FIXTURE: locked-read-reopen=", result < 0 ? result : 1);
        if (result < 0) return 92;
        print_result("GINUX_FIXTURE: locked-read=", call3(0, result, (word)content, sizeof content));
        result = call3(2, (word)paths[0], 0, 0);
        print_result("GINUX_FIXTURE: locked-read-reopen-open=", result < 0 ? result : 1);
        if (result < 0) return 95;
        if (call3(0, result, (word)content, sizeof content) != 8) matches = 0;
        for (word i = 0; i < 8; ++i) matches &= content[i] == original[i];
        print_result("GINUX_FIXTURE: locked-read-content=", matches);
        return 0;
    }
    case '+': {
        /* The supervisor makes systemd's propagation link, a linkat of
         * /proc/self/fd/N to a name under /run/systemd/propagate, itself.
         * /propagate-outside names a host directory the test owns, next to
         * the instance root. Neither `..` nor a symlink the workload plants
         * inside or in place of the propagation directory may take the link
         * there, and fd 0, a host file outside the instance root, may not
         * get a name. Links into real directories still work: of a file, of
         * an O_TMPFILE file as systemd makes them, and with a name longer
         * than 384 bytes. */
        char outside[256], sources[2][32], long_path[448];
        const char *prefix;
        long fds[2], read;
        word length;
        long fd = call3(2, (word)"/propagate-outside", 0, 0);
        if (fd < 0) return 90;
        read = call3(0, fd, (word)outside, sizeof outside - 1);
        call3(3, fd, 0, 0);
        if (read <= 0) return 91;
        outside[read] = 0;
        fds[0] = call3(2, (word)"/tmp/propagate-file", 01101 /* O_WRONLY|O_CREAT|O_TRUNC */, 0644);
        print_result("GINUX_FIXTURE: propagate-create=", fds[0] >= 0);
        if (fds[0] < 0) return 92;
        print_result("GINUX_FIXTURE: propagate-write=", call3(1, fds[0], (word)"propagated", 10));
        print_result("GINUX_FIXTURE: propagate-mkdir=",
                     call3(83, (word)"/run/systemd/propagate", 0755, 0));
        print_result("GINUX_FIXTURE: propagate-stage-mkdir=",
                     call3(83, (word)"/run/systemd/propagate/.os-release-stage", 0755, 0));
        fds[1] = call3(2, (word)"/run/systemd/propagate/.os-release-stage",
                       020200001 /* O_TMPFILE|O_WRONLY */, 0644);
        print_result("GINUX_FIXTURE: propagate-tmpfile=", fds[1] >= 0);
        if (fds[1] < 0) return 93;
        print_result("GINUX_FIXTURE: propagate-tmpfile-write=",
                     call3(1, fds[1], (word)"tmpfile", 7));
        for (word i = 0; i < 2; ++i) {
            char digits[8];
            word count = 0, value = fds[i];
            length = 0;
            prefix = "/proc/self/fd/";
            while (*prefix) sources[i][length++] = *prefix++;
            do digits[count++] = '0' + value % 10; while (value /= 10);
            while (count) sources[i][length++] = digits[--count];
            sources[i][length] = 0;
        }
        print_result("GINUX_FIXTURE: propagate-link=",
                     call5(265, -100, (word)sources[0], -100,
                           (word)"/run/systemd/propagate/.os-release-stage/os-release",
                           0x400 /* AT_SYMLINK_FOLLOW */));
        print_result("GINUX_FIXTURE: propagate-tmpfile-link=",
                     call5(265, -100, (word)sources[1], -100,
                           (word)"/run/systemd/propagate/.os-release-stage/tmpfile", 0x400));
        length = 0;
        prefix = "/run/systemd/propagate/";
        while (*prefix) long_path[length++] = *prefix++;
        while (length < 223) long_path[length++] = 'd';
        long_path[length] = 0;
        print_result("GINUX_FIXTURE: propagate-long-mkdir=", call3(83, (word)long_path, 0755, 0));
        long_path[length++] = '/';
        while (length < 424) long_path[length++] = 'l';
        long_path[length] = 0;
        print_result("GINUX_FIXTURE: propagate-long-link=",
                     call5(265, -100, (word)sources[0], -100, (word)long_path, 0x400));
        /* Four `..` from the propagation directory leave the instance root. */
        print_result("GINUX_FIXTURE: propagate-dotdot-link=",
                     call5(265, -100, (word)sources[0], -100,
                           (word)"/run/systemd/propagate/../../../../propagate-outside/dotdot",
                           0x400));
        print_result("GINUX_FIXTURE: propagate-dot-link=",
                     call5(265, -100, (word)sources[0], -100,
                           (word)"/run/systemd/propagate/./dot", 0x400));
        print_result("GINUX_FIXTURE: propagate-host-link=",
                     call5(265, -100, (word)"/proc/self/fd/0", -100,
                           (word)"/run/systemd/propagate/host", 0x400));
        print_result("GINUX_FIXTURE: propagate-inner-symlink=",
                     call3(88, (word)outside, (word)"/run/systemd/propagate/outside", 0));
        print_result("GINUX_FIXTURE: propagate-inner-link=",
                     call5(265, -100, (word)sources[0], -100,
                           (word)"/run/systemd/propagate/outside/inner", 0x400));
        print_result("GINUX_FIXTURE: propagate-rename=",
                     call3(82, (word)"/run/systemd/propagate", (word)"/run/systemd/propagated", 0));
        print_result("GINUX_FIXTURE: propagate-symlink=",
                     call3(88, (word)outside, (word)"/run/systemd/propagate", 0));
        print_result("GINUX_FIXTURE: propagate-escape-link=",
                     call5(265, -100, (word)sources[0], -100,
                           (word)"/run/systemd/propagate/escaped", 0x400));
        return 0;
    }
    case 'N': {
        struct address { unsigned short family, port; unsigned address; char zero[8]; };
        struct iovec { void *base; word length; };
        struct message {
            void *name; unsigned name_length, name_padding;
            struct iovec *iov; word iov_count;
            void *control; word control_length;
            unsigned flags, flags_padding;
        };
        struct multimessage { struct message message; unsigned length, padding; };
        struct address allowed = {2, 0xa146, 0x0100007f, {0}}; /* 18081 */
        struct address denied = {2, 0xa246, 0x0100007f, {0}}; /* 18082 */
        struct address unsupported = {1, 0, 0, {0}};
        char payload = 'x';
        static char oversized[17000];
        struct iovec iov = {&payload, 1}, large = {oversized, sizeof oversized};
        struct iovec many[17];
        struct message allowed_message = {&allowed, sizeof allowed, 0, &iov, 1, 0, 0, 0, 0};
        struct message denied_message = {&denied, sizeof denied, 0, &iov, 1, 0, 0, 0, 0};
        struct message connected_message = {0, 0, 0, &iov, 1, 0, 0, 0, 0};
        struct message large_message = {&allowed, sizeof allowed, 0, &large, 1, 0, 0, 0, 0};
        struct message many_message = {&allowed, sizeof allowed, 0, many, 17, 0, 0, 0, 0};
        struct multimessage batch[17] = {0};
        long receiver = call3(41, 2, 2, 0), sender = call3(41, 2, 2, 0);
        if (receiver < 0 || sender < 0 || call3(49, receiver, (word)&allowed, sizeof allowed) < 0)
            return 89;
        print_result("GINUX_FIXTURE: sendto-allowed=",
                     call6(44, sender, (word)&payload, 1, 0, (word)&allowed, sizeof allowed));
        print_result("GINUX_FIXTURE: sendto-denied=",
                     call6(44, sender, (word)&payload, 1, 0, (word)&denied, sizeof denied));
        print_result("GINUX_FIXTURE: sendmsg-allowed=", call3(46, sender, (word)&allowed_message, 0));
        print_result("GINUX_FIXTURE: sendmsg-denied=", call3(46, sender, (word)&denied_message, 0));
        batch[0].message = allowed_message; batch[1].message = allowed_message;
        print_result("GINUX_FIXTURE: sendmmsg-allowed=", call4(307, sender, (word)batch, 2, 0));
        print_result("GINUX_FIXTURE: sendmmsg-lengths=", batch[0].length == 1 && batch[1].length == 1);
        batch[0].message = denied_message;
        print_result("GINUX_FIXTURE: sendmmsg-denied=", call4(307, sender, (word)batch, 1, 0));
        print_result("GINUX_FIXTURE: sendto-family=",
                     call6(44, sender, (word)&payload, 1, 0, (word)&unsupported, sizeof unsupported));
        print_result("GINUX_FIXTURE: sendmsg-oversized=", call3(46, sender, (word)&large_message, 0));
        print_result("GINUX_FIXTURE: sendmsg-many-iov=", call3(46, sender, (word)&many_message, 0));
        print_result("GINUX_FIXTURE: sendmmsg-many=", call4(307, sender, (word)batch, 17, 0));
        print_result("GINUX_FIXTURE: connect=", call3(42, sender, (word)&allowed, sizeof allowed));
        print_result("GINUX_FIXTURE: connected-sendto=",
                     call6(44, sender, (word)&payload, 1, 0, 0, 0));
        print_result("GINUX_FIXTURE: connected-sendmsg=",
                     call3(46, sender, (word)&connected_message, 0));
        return 0;
    }
    case 'A': {
        /* Every descriptor alias of a managed socket must retain the same
         * network authority. The exec at the end runs this scenario again
         * with "alias-exec" and verifies descriptor-local CLOEXEC state. */
        struct address { unsigned short family, port; unsigned address; char zero[8]; };
        struct iovec { void *base; word length; };
        struct message {
            void *name; unsigned name_length, name_padding;
            struct iovec *iov; word iov_count;
            void *control; word control_length;
            unsigned flags, flags_padding;
        };
        struct multimessage { struct message message; unsigned length, padding; };
        const char *expected = "alias-exec";
        const char *argument = stack[0] > 1 ? (const char *)stack[2] : "";
        while (*expected && *argument == *expected) ++argument, ++expected;
        static struct address allowed = {2, 0xa146, 0x0100007f, {0}}; /* 18081 */
        static struct address denied = {2, 0xa246, 0x0100007f, {0}}; /* 18082 */
        char payload = 'a';
        if (*expected == 0 && *argument == 0) {
            print_result("GINUX_FIXTURE: socket-exec-dropped=",
                         call3(72, 110, 1 /* F_GETFD */, 0) == -9
                         && call3(72, 111, 1, 0) == -9
                         && call3(72, 112, 1, 0) == -9
                         && call3(72, 113, 1, 0) == -9
                         && call3(72, 114, 1, 0) == -9);
            print_result("GINUX_FIXTURE: socket-exec-kept=",
                         call3(72, 115, 1, 0) == 0 && call3(72, 116, 1, 0) == 0);
            print_result("GINUX_FIXTURE: socket-exec-policy=",
                         call6(44, 116, (word)&payload, 1, 0,
                               (word)&denied, sizeof denied));
            return 0;
        }

        long sender = call3(41, 2, 2, 0);
        if (sender < 0) return 92;
        long duplicate = call3(32, sender, 0, 0);
        long duplicate2 = call3(33, sender, 100, 0);
        long duplicate3 = call3(292, sender, 101, 0);
        long fcntl_duplicate = call3(72, sender, 0 /* F_DUPFD */, 102);
        long fcntl_cloexec = call3(72, sender, 1030 /* F_DUPFD_CLOEXEC */, 103);
        print_result("GINUX_FIXTURE: socket-alias-created=",
                     duplicate >= 0 && duplicate2 == 100 && duplicate3 == 101
                     && fcntl_duplicate >= 102 && fcntl_cloexec >= 103);
        print_result("GINUX_FIXTURE: socket-dup-denied=",
                     call6(44, duplicate, (word)&payload, 1, 0,
                           (word)&denied, sizeof denied));
        print_result("GINUX_FIXTURE: socket-dup2-denied=",
                     call6(44, duplicate2, (word)&payload, 1, 0,
                           (word)&denied, sizeof denied));
        print_result("GINUX_FIXTURE: socket-dup3-denied=",
                     call6(44, duplicate3, (word)&payload, 1, 0,
                           (word)&denied, sizeof denied));
        print_result("GINUX_FIXTURE: socket-fcntl-denied=",
                     call6(44, fcntl_duplicate, (word)&payload, 1, 0,
                           (word)&denied, sizeof denied));
        print_result("GINUX_FIXTURE: socket-fcntl-cloexec-denied=",
                     call6(44, fcntl_cloexec, (word)&payload, 1, 0,
                           (word)&denied, sizeof denied));
        print_result("GINUX_FIXTURE: socket-alias-allowed=",
                     call6(44, duplicate, (word)&payload, 1, 0,
                           (word)&allowed, sizeof allowed));
        print_result("GINUX_FIXTURE: socket-connect=",
                     call3(42, sender, (word)&allowed, sizeof allowed));
        print_result("GINUX_FIXTURE: socket-connect-alias=",
                     call3(42, duplicate, (word)&allowed, sizeof allowed));
        print_result("GINUX_FIXTURE: socket-connected-alias=",
                     call6(44, duplicate, (word)&payload, 1, 0, 0, 0));

        long translated = call3(41, 2, 2, 0);
        long translated_alias = translated >= 0 ? call3(32, translated, 0, 0) : -1;
        struct address observed = {0};
        unsigned observed_length = sizeof observed;
        print_result("GINUX_FIXTURE: socket-translated-bind=",
                     translated_alias >= 0
                     && call3(49, translated, (word)&allowed, sizeof allowed) == 0);
        print_result("GINUX_FIXTURE: socket-translated-alias=",
                     call3(51, translated_alias, (word)&observed,
                           (word)&observed_length) == 0
                     && observed.port == allowed.port);

        long route = call3(41, 16 /* AF_NETLINK */, 3 /* SOCK_RAW */, 0);
        long route_alias = route >= 0 ? call3(32, route, 0, 0) : -1;
        print_result("GINUX_FIXTURE: netlink-alias-fail-closed=",
                     route == -97 && route_alias == -1);

        /* Failed descriptor mutations do not change the surviving alias. */
        print_result("GINUX_FIXTURE: socket-dup3-invalid=",
                     call3(292, duplicate, 105, 1));
        print_result("GINUX_FIXTURE: socket-after-failed-dup=",
                     call6(44, duplicate, (word)&payload, 1, 0,
                           (word)&denied, sizeof denied));
        call3(33, duplicate, 106, 0);
        print_result("GINUX_FIXTURE: socket-dup2-invalid=", call3(33, -1, 106, 0));
        print_result("GINUX_FIXTURE: socket-after-failed-replace=",
                     call6(44, 106, (word)&payload, 1, 0,
                           (word)&denied, sizeof denied));
        print_result("GINUX_FIXTURE: socket-close-range-invalid=",
                     call3(436, duplicate, duplicate, 8));
        print_result("GINUX_FIXTURE: socket-after-failed-close-range=",
                     call6(44, duplicate, (word)&payload, 1, 0,
                           (word)&denied, sizeof denied));
        print_result("GINUX_FIXTURE: socket-close-invalid=", call3(3, -1, 0, 0));
        print_result("GINUX_FIXTURE: socket-after-failed-close=",
                     call6(44, duplicate, (word)&payload, 1, 0,
                           (word)&denied, sizeof denied));

        /* A non-sharing fork receives a descriptor-table copy. */
        int status = 0;
        call3(33, duplicate, 108, 0);
        long pid = call3(57, 0, 0, 0);
        if (pid == 0) call3(231, call3(3, 108, 0, 0) == 0 ? 0 : 1, 0, 0);
        if (pid > 0) call4(61, pid, (word)&status, 0, 0);
        print_result("GINUX_FIXTURE: socket-private-fork=",
                     status == 0 && call6(44, 108, (word)&payload, 1, 0,
                                           (word)&denied, sizeof denied) == -1);

        /* CLONE_FILES shares one authoritative table: closing in the child
         * invalidates the parent's alias too. */
        call3(33, duplicate, 107, 0);
        pid = call5(56, 0x400 /* CLONE_FILES */ | 17, 0, 0, 0, 0);
        if (pid == 0) call3(231, call3(3, 107, 0, 0) == 0 ? 0 : 1, 0, 0);
        if (pid > 0) call4(61, pid, (word)&status, 0, 0);
        print_result("GINUX_FIXTURE: socket-shared-close=",
                     status == 0 && call6(44, 107, (word)&payload, 1, 0,
                                           (word)&denied, sizeof denied) == -9);

        /* Replacement, close and close_range remove only their aliases. */
        call3(33, fd, duplicate2, 0);
        print_result("GINUX_FIXTURE: socket-replaced=",
                     call6(44, duplicate2, (word)&payload, 1, 0,
                           (word)&denied, sizeof denied) == -88);
        call3(3, duplicate3, 0, 0);
        print_result("GINUX_FIXTURE: socket-closed=",
                     call6(44, duplicate3, (word)&payload, 1, 0,
                           (word)&denied, sizeof denied) == -9);
        call3(436, fcntl_duplicate, fcntl_duplicate, 0);
        print_result("GINUX_FIXTURE: socket-close-range=",
                     call6(44, fcntl_duplicate, (word)&payload, 1, 0,
                           (word)&denied, sizeof denied) == -9);
        print_result("GINUX_FIXTURE: socket-survivor-denied=",
                     call6(44, duplicate, (word)&payload, 1, 0,
                           (word)&denied, sizeof denied));

        /* SCM_RIGHTS is rejected before the host can enqueue the message. */
        struct control { word length; int level, kind, passed, padding; };
        struct iovec iov = {&payload, 1};
        struct control control = {20, 1 /* SOL_SOCKET */, 1 /* SCM_RIGHTS */,
                                  (int)fd, 0};
        struct message message = {0, 0, 0, &iov, 1,
                                  &control, sizeof control, 0, 0};
        int pair[2] = {-1, -1};
        if (call4(53, 1, 2 | 04000 /* SOCK_NONBLOCK */, 0, (word)pair) < 0) return 93;
        print_result("GINUX_FIXTURE: scm-rights-denied=",
                     call3(46, pair[0], (word)&message, 0));
        struct multimessage multiple = {message, 0, 0};
        print_result("GINUX_FIXTURE: scm-rights-multiple-denied=",
                     call4(307, pair[0], (word)&multiple, 1, 0));
        struct message received = {0, 0, 0, &iov, 1, &control, sizeof control, 0, 0};
        print_result("GINUX_FIXTURE: scm-rights-not-received=",
                     call3(47, pair[1], (word)&received, 0) == -11);

        /* Capacity is checked before the host creates an untracked alias. */
        long capacity = 0;
        int capacity_count = 0;
        while (capacity_count < 80
               && (capacity = call3(72, duplicate, 0 /* F_DUPFD */, 200)) >= 0)
            ++capacity_count;
        print_result("GINUX_FIXTURE: socket-alias-capacity=",
                     capacity == -24 /* EMFILE */ && capacity_count > 0);
        print_result("GINUX_FIXTURE: socket-after-capacity=",
                     call6(44, duplicate, (word)&payload, 1, 0,
                           (word)&denied, sizeof denied));
        call3(436, 200, 1000, 0);

        /* CLOEXEC belongs to aliases, not to their shared socket object. */
        call3(292, duplicate, 110, 0x80000 /* O_CLOEXEC */);
        call3(72, duplicate, 1030 /* F_DUPFD_CLOEXEC */, 111);
        call3(72, call3(72, duplicate, 0 /* F_DUPFD */, 112),
              2 /* F_SETFD */, 1 /* FD_CLOEXEC */);
        call3(16, call3(72, duplicate, 0, 113), 0x5451 /* FIOCLEX */, 0);
        call3(72, duplicate, 0, 114);
        call3(436, 114, 114, 4 /* CLOSE_RANGE_CLOEXEC */);
        call3(292, duplicate, 115, 0x80000);
        call3(16, 115, 0x5450 /* FIONCLEX */, 0);
        call3(33, duplicate, 116, 0);
        word exec_argv[] = {(word)"/usr/bin/bash", (word)"alias-exec", 0};
        word exec_env[] = {0};
        print_result("GINUX_FIXTURE: socket-exec=",
                     call3(59, (word)"/usr/bin/bash", (word)exec_argv, (word)exec_env));
        return 0;
    }
    case 'I': {
        /* A host peer may attach descriptors to an otherwise ordinary Unix
         * stream. Ginux must reclaim every installed descriptor and report
         * EPERM before this task resumes after recvmsg or recvmmsg. */
        struct local_address { unsigned short family; char path[108]; };
        struct iovec { void *base; word length; };
        struct message {
            void *name; unsigned name_length, name_padding;
            struct iovec *iov; word iov_count;
            void *control; word control_length;
            unsigned flags, flags_padding;
        };
        struct multimessage { struct message message; unsigned length, padding; };
        static struct local_address server = {1, "/tmp/inbound-rights.sock"};
        char payload = 0;
        struct iovec iov = {&payload, 1};
        word control[16] = {0};
        struct message message = {0, 0, 0, &iov, 1,
                                  control, sizeof control, 0, 0};
        long receiver = call3(41, 1 /* AF_UNIX */, 1 /* SOCK_STREAM */, 0);
        if (receiver < 0
            || call3(42, receiver, (word)&server, sizeof server) < 0
            || call3(1, receiver, (word)"1", 1) != 1) return 94;
        long received = call3(47, receiver, (word)&message, 0);
        int *passed = (int *)((char *)control + 16);
        print_result("GINUX_FIXTURE: inbound-rights-recvmsg=", received);
        print_result("GINUX_FIXTURE: inbound-rights-recvmsg-closed=",
                     received == -1 && message.control_length >= 24
                     && call3(72, passed[0], 1 /* F_GETFD */, 0) == -9
                     && call3(72, passed[1], 1, 0) == -9);

        for (word index = 0; index < sizeof control / sizeof control[0]; ++index)
            control[index] = 0;
        message.control_length = sizeof control;
        struct multimessage multiple = {message, 0, 0};
        if (call3(1, receiver, (word)"2", 1) != 1) return 95;
        received = call5(299, receiver, (word)&multiple, 1, 0, 0);
        passed = (int *)((char *)control + 16);
        print_result("GINUX_FIXTURE: inbound-rights-recvmmsg=", received);
        print_result("GINUX_FIXTURE: inbound-rights-recvmmsg-closed=",
                     received == -1 && multiple.message.control_length >= 24
                     && call3(72, passed[0], 1 /* F_GETFD */, 0) == -9);
        return 0;
    }
    case 'J': {
        /* A signal queued while Ginux closes denied inbound SCM_RIGHTS must
         * run only after every received fd is closed and recvmsg is restored. */
        struct local_address { unsigned short family; char path[108]; };
        struct iovec { void *base; word length; };
        struct message {
            void *name; unsigned name_length, name_padding;
            struct iovec *iov; word iov_count;
            void *control; word control_length;
            unsigned flags, flags_padding;
        };
        static struct local_address server = {1, "/tmp/inbound-rights.sock"};
        char payload = 0;
        struct iovec iov = {&payload, 1};
        word control[16] = {0};
        struct message message = {0, 0, 0, &iov, 1,
                                  control, sizeof control, 0, 0};
        struct { word handler, flags, restorer, mask; } action = {
            (word)replay_signal_handler, 0x04000004 /* SA_RESTORER | SA_SIGINFO */,
            (word)sigchld_restorer, 0};
        long receiver = call3(41, 1 /* AF_UNIX */, 1 /* SOCK_STREAM */, 0);
        if (receiver < 0
            || call3(42, receiver, (word)&server, sizeof server) < 0
            || call4(13, 10, (word)&action, 0, 8) != 0
            || call3(1, receiver, (word)"1", 1) != 1) return 94;
        print_result("GINUX_FIXTURE: replay-signal-context=", (word)replay_signal_context);
        print_result("GINUX_FIXTURE: replay-signal-ready=", 1);
        long received = call3(47, receiver, (word)&message, 0);
        int *passed = (int *)((char *)control + 16);
        print_result("GINUX_FIXTURE: inbound-rights-signal-recvmsg=", received);
        print_result("GINUX_FIXTURE: inbound-rights-signal-closed=",
                     received == -1 && message.control_length >= 24
                     && call3(72, passed[0], 1 /* F_GETFD */, 0) == -9
                     && call3(72, passed[1], 1, 0) == -9);
        print_replay_signal(receiver, (word)&message);
        return 0;
    }
    case 'U': {
        /* The outer regression mutates this message after Ginux snapshots it.
         * The host must still see the original pathname and payload. */
        struct local_address { unsigned short family; char path[108]; };
        struct iovec { void *base; word length; };
        struct message {
            void *name; unsigned name_length, name_padding;
            struct iovec *iov; word iov_count;
            void *control; word control_length;
            unsigned flags, flags_padding;
        };
        static struct local_address destination = {1, "/tmp/unix-snap-a.sock"};
        static char payload = 'A';
        struct iovec iov = {&payload, 1};
        struct message message = {&destination, sizeof destination, 0, &iov, 1,
                                  0, 0, 0, 0};
        long sender = call3(41, 1 /* AF_UNIX */, 2 /* SOCK_DGRAM */, 0);
        if (sender < 0) return 96;
        print_result("GINUX_FIXTURE: unix-race-address=", (word)&destination);
        print_result("GINUX_FIXTURE: unix-race-payload=", (word)&payload);
        print_result("GINUX_FIXTURE: unix-race-send=",
                     call3(46, sender, (word)&message, 0));
        print_result("GINUX_FIXTURE: unix-race-mutated=",
                     payload == 'B' && destination.path[15] == 'b');
        return 0;
    }
    case 'W': {
        struct local_address { unsigned short family; char path[108]; };
        struct local_address abstract = {1, {0, 'g', 'i', 'n', 'u', 'x'}};
        char payload = 'x';
        long local = call3(41, 1, 2, 0);
        long route = call3(41, 16, 3, 0);
        if (local < 0) return 91;
        print_result("GINUX_FIXTURE: abstract-unix-send=",
                     call6(44, local, (word)&payload, 1, 0, (word)&abstract, sizeof abstract));
        print_result("GINUX_FIXTURE: netlink-socket=", route);
        return 0;
    }
    case '5': {
        if (scenario[1] == 'm') {
            print_result("GINUX_FIXTURE: inherited-memfd-ftruncate=", call3(77, 0, 123, 0));
            print_result("GINUX_FIXTURE: inherited-memfd-fallocate=", call4(285, 0, 0, 0, 234));
            return 0;
        }
        if (scenario[1] == 'f') {
            long memfd = call3(319, (word)"x", 0, 0);
            int pipe_fds[2] = {-1, -1};
            print_result("GINUX_FIXTURE: fchmod-empty-deny-memfd=",
                         memfd < 0 ? -1000 : call3(91, memfd, 0600, 0));
            print_result("GINUX_FIXTURE: fchmod-empty-deny-pipe=",
                         call3(293, (word)pipe_fds, 0, 0) < 0
                             ? -1000 : call3(91, pipe_fds[1], 0600, 0));
            print_result("GINUX_FIXTURE: fchmod-empty-deny-memfd-setid=",
                         memfd < 0 ? -1000 : call3(91, memfd, 02755, 0));
            print_result("GINUX_FIXTURE: fchmod-empty-deny-null-fd=",
                         call3(91, 240, 0, 0));
            return 0;
        }
        /* Metadata changes through a denied file: timestamps and xattrs. */
        static long stamp[4] = {1000000000, 0, 1000000000, 0};
        long denied = call3(2, (word)"/deny/file", 0 /* O_RDONLY */, 0);
        long allowed = call3(2, (word)"/allowed", 0, 0);
        long directory = call3(2, (word)"/deny", 0x10000 /* O_DIRECTORY */, 0);
        if (denied < 0 || allowed < 0 || directory < 0) return 93;
        print_result("GINUX_FIXTURE: metadata-futimens-denied=",
                     call4(280, denied, 0, (word)stamp, 0));
        print_result("GINUX_FIXTURE: metadata-utimensat-denied=",
                     call4(280, -100 /* AT_FDCWD */, (word)"/deny/file", (word)stamp, 0));
        print_result("GINUX_FIXTURE: metadata-utimensat-relative-denied=",
                     call4(280, directory, (word)"file", (word)stamp, 0));
        print_result("GINUX_FIXTURE: metadata-utimensat-symlink-followed-denied=",
                     call4(280, -100, (word)"/via-link", (word)stamp, 0));
        print_result("GINUX_FIXTURE: metadata-utimensat-empty-denied=",
                     call4(280, denied, (word)"", (word)stamp, 0x1000 /* AT_EMPTY_PATH */));
        print_result("GINUX_FIXTURE: metadata-fsetxattr-denied=",
                     call5(190, denied, (word)"user.ginux", (word)"x", 1, 0));
        print_result("GINUX_FIXTURE: metadata-fremovexattr-denied=",
                     call3(199, denied, (word)"user.ginux", 0));
        /* ftruncate and fallocate mutate the file through the descriptor.
         * On this O_RDONLY descriptor the kernel itself would fail them
         * (EINVAL / EBADF, FMODE_WRITE required); the supervisor write-deny
         * judgment must win first and return EPERM, exactly as futimens and
         * fsetxattr do on the same descriptor above. A write-open descriptor
         * to a denied path cannot be obtained inside the guest (open-time
         * judgment denies it); an inherited or pre-policy write descriptor
         * is the real-world bypass this guard closes. */
        print_result("GINUX_FIXTURE: metadata-ftruncate-denied=",
                     call3(77, denied, 0, 0));
        print_result("GINUX_FIXTURE: metadata-fallocate-denied=",
                     call4(285, denied, 0, 0, 4096));
        print_result("GINUX_FIXTURE: metadata-utimensat-allowed=",
                     call4(280, -100, (word)"/allowed", (word)stamp, 0));
        print_result("GINUX_FIXTURE: metadata-futimens-allowed=",
                     call4(280, allowed, 0, (word)stamp, 0));
        {
            /* ftruncate/fallocate need a write-open descriptor; /allowed is
             * outside the deny list so the open-time judgment admits it. */
            long writable = call3(2, (word)"/allowed", 1 /* O_WRONLY */, 0);
            print_result("GINUX_FIXTURE: metadata-ftruncate-allowed=",
                         call3(77, writable, 1, 0));
            print_result("GINUX_FIXTURE: metadata-fallocate-allowed=",
                         call4(285, writable, 0, 0, 4096));
        }
        /* Same syscalls on the O_RDONLY *allowed* descriptor: no policy deny,
         * so the kernel FMODE_WRITE check shows through (EINVAL / EBADF).
         * This proves the -1 on the denied descriptor above is the policy. */
        print_result("GINUX_FIXTURE: metadata-ftruncate-readonly-allowed=",
                     call3(77, allowed, 1, 0));
        print_result("GINUX_FIXTURE: metadata-fallocate-readonly-allowed=",
                     call4(285, allowed, 0, 0, 4096));
        print_result("GINUX_FIXTURE: metadata-utimensat-empty-allowed=",
                     call4(280, allowed, (word)"", (word)stamp, 0x1000));
        print_result("GINUX_FIXTURE: metadata-utimensat-symlink-itself-allowed=",
                     call4(280, -100, (word)"/via-link", (word)stamp, 0x100 /* AT_SYMLINK_NOFOLLOW */));
        /* fchmodat takes three arguments; r10 is not one of them and glibc
         * leaves it dirty, so a dirty r10 must not refuse the mode change.
         * fchmodat2 does take flags in r10, and an unknown one is still refused. */
        print_result("GINUX_FIXTURE: metadata-fchmodat-dirty-r10-allowed=",
                     call4(268, -100 /* AT_FDCWD */, (word)"/allowed", 0640, 0xdeadbeef));
        print_result("GINUX_FIXTURE: metadata-fchmodat2-dirty-r10-denied=",
                     call4(452, -100 /* AT_FDCWD */, (word)"/allowed", 0640, 0xdeadbeef));
        /* fchmodat2(fd, "", mode, AT_EMPTY_PATH) acts on the descriptor's file. */
        print_result("GINUX_FIXTURE: metadata-fchmodat2-empty-denied=",
                     call4(452, denied, (word)"", 0600, 0x1000));
        print_result("GINUX_FIXTURE: metadata-fchmodat2-empty-allowed=",
                     call4(452, allowed, (word)"", 0600, 0x1000));
        {
            int pipe_fds[2] = {-1, -1};
            print_result("GINUX_FIXTURE: metadata-empty-pipe-denied=",
                         call3(293, (word)pipe_fds, 0, 0) < 0
                             ? -1000 : call4(452, pipe_fds[0], (word)"", 0600, 0x1000));
            print_result("GINUX_FIXTURE: metadata-ftruncate-pipe-denied=",
                         call3(77, pipe_fds[1], 0, 0));
        }
        /* AT_FDCWD with an empty path acts on the working directory. */
        print_result("GINUX_FIXTURE: metadata-cwd-chdir-allowed=", call3(80, (word)"/allowdir", 0, 0));
        print_result("GINUX_FIXTURE: metadata-cwd-empty-allowed=",
                     call4(280, -100, (word)"", (word)stamp, 0x1000));
        print_result("GINUX_FIXTURE: metadata-cwd-chdir-denied=", call3(80, (word)"/deny", 0, 0));
        print_result("GINUX_FIXTURE: metadata-cwd-empty-denied=",
                     call4(280, -100, (word)"", (word)stamp, 0x1000));
        /* A memfd has no instance path and no name a deny entry could cover:
         * sizing it works. A pipe stays refused, as does stdin, which the
         * test makes an unlinked file called "memfd:x" in the denied
         * directory: its name is judged, not recognised as a memfd. */
        {
            long memfd = call3(319, (word)"x", 0, 0);
            print_result("GINUX_FIXTURE: metadata-memfd-created=", memfd >= 0);
            print_result("GINUX_FIXTURE: metadata-memfd-ftruncate=", call3(77, memfd, 100, 0));
            print_result("GINUX_FIXTURE: metadata-memfd-ftruncate-size=",
                         call3(8, memfd, 0, 2 /* SEEK_END */));
            print_result("GINUX_FIXTURE: metadata-memfd-fallocate=",
                         call4(285, memfd, 0, 0, 200));
            print_result("GINUX_FIXTURE: metadata-memfd-fallocate-size=",
                         call3(8, memfd, 0, 2));
            print_result("GINUX_FIXTURE: metadata-memfd-futimens-denied=",
                         call4(280, memfd, 0, (word)stamp, 0));
            print_result("GINUX_FIXTURE: metadata-memfd-fsetxattr-denied=",
                         call6(190, memfd, (word)"user.ginux", (word)"denied", 6, 0, 0));
            print_result("GINUX_FIXTURE: metadata-memfd-fchmod-denied=",
                         call3(91, memfd, 0600, 0));
            int pipe_fds[2] = {-1, -1};
            long pipe_ok = call3(293, (word)pipe_fds, 0, 0) == 0;
            print_result("GINUX_FIXTURE: metadata-pipe-ftruncate-denied=",
                         !pipe_ok ? -1000 : call3(77, pipe_fds[1], 0, 0));
            print_result("GINUX_FIXTURE: metadata-pipe-fchmod-denied=",
                         !pipe_ok ? -1000 : call3(91, pipe_fds[1], 0600, 0));
            print_result("GINUX_FIXTURE: metadata-named-memfd-ftruncate-denied=",
                         call3(77, 0, 0, 0));
        }
        return 0;
    }
    case ';': {
        /* stdin is a writable descriptor of a denied file. One thread puts
         * it and an allowed file onto number 7 in turn while this one
         * truncates 7 to one byte: each call must be judged and run on the
         * same file, so the denied file never shrinks. */
        static volatile long stop;
        static long stamp[2];
        word stack = call6(9, 0, 16384, 3, 0x22, -1, 0);
        word spin_stack = call6(9, 0, 16384, 3, 0x22, -1, 0);
        long allowed = call3(2, (word)"/allowed", 1 /* O_WRONLY */, 0);
        long accepted = 0, refused = 0, other = 0, size = 4;
        if (allowed < 0 || call3(33, allowed, 7, 0) != 7) return 93;
        /* The instance has one CPU. A thread that only spins keeps the
         * resumed ftruncate caller waiting, which gives the other thread's
         * dup2 time to land between the judgment and the call. */
        if (native_spin(0x50f00, spin_stack + 16384, &stop) <= 0) return 95;
        if (native_dup2_alternate(0x50f00, stack + 16384, 0, allowed, 7, &stop) <= 0) return 94;
        call3(228, 1 /* CLOCK_MONOTONIC */, (word)stamp, 0);
        long start = stamp[0] * 1000 + stamp[1] / 1000000;
        for (;;) {
            for (int round = 0; round < 64; ++round) {
                long result = call3(77, 7, 1, 0);
                if (result == 0) ++accepted;
                else if (result == -1) ++refused;
                else ++other;
            }
            size = call3(8, 0, 0, 2 /* SEEK_END */);
            call3(228, 1, (word)stamp, 0);
            if (size != 4 || stamp[0] * 1000 + stamp[1] / 1000000 - start >= 2000) break;
        }
        stop = 1;
        print_result("GINUX_FIXTURE: resize-race-allowed-seen=", accepted > 0);
        print_result("GINUX_FIXTURE: resize-race-denied-seen=", refused > 0);
        print_result("GINUX_FIXTURE: resize-race-other=", other);
        print_result("GINUX_FIXTURE: resize-race-denied-size=", size);
        return 0;
    }
    case 'R': {
        struct address { unsigned short family, port; unsigned address; char zero[8]; };
        static struct address allowed = {2, 0xa146, 0x0100007f, {0}};
        char payload = 'x', received = 0;
        long receiver = call3(41, 2, 2, 0), sender = call3(41, 2, 2, 0);
        if (receiver < 0 || sender < 0 || call3(49, receiver, (word)&allowed, sizeof allowed) < 0)
            return 90;
        print_result("GINUX_FIXTURE: network-race-address=", (word)&allowed);
        print_result("GINUX_FIXTURE: network-race-send=",
                     call6(44, sender, (word)&payload, 1, 0, (word)&allowed, sizeof allowed));
        print_result("GINUX_FIXTURE: network-race-recv=",
                     call6(45, receiver, (word)&received, 1, 0, 0, 0));
        print_result("GINUX_FIXTURE: network-race-mutated=", allowed.port == 0xa246);
        return 0;
    }
    case 'B': {
        struct address { unsigned short family, port; unsigned address; char zero[8]; };
        static struct address allowed = {2, 0xa146, 0x0100007f, {0}};
        struct address actual = {0};
        unsigned actual_length = sizeof actual;
        long socket = call3(41, 2, 2, 0);
        if (socket < 0) return 97;
        print_result("GINUX_FIXTURE: network-race-address=", (word)&allowed);
        print_result("GINUX_FIXTURE: network-race-bind=",
                     call3(49, socket, (word)&allowed, sizeof allowed));
        print_result("GINUX_FIXTURE: network-race-bound-allowed=",
                     call3(51, socket, (word)&actual, (word)&actual_length) == 0
                     && actual.port == 0xa146);
        print_result("GINUX_FIXTURE: network-race-mutated=", allowed.port == 0xa246);
        return 0;
    }
    case 'D': {
        struct address { unsigned short family, port; unsigned address; char zero[8]; };
        static struct address allowed = {2, 0xa146, 0x0100007f, {0}};
        char payload = 'x', received = 0;
        long receiver = call3(41, 2, 2, 0), sender = call3(41, 2, 2, 0);
        if (receiver < 0 || sender < 0
            || call3(49, receiver, (word)&allowed, sizeof allowed) < 0)
            return 98;
        print_result("GINUX_FIXTURE: network-race-address=", (word)&allowed);
        print_result("GINUX_FIXTURE: network-race-connect=",
                     call3(42, sender, (word)&allowed, sizeof allowed));
        print_result("GINUX_FIXTURE: network-race-connected-send=",
                     call6(44, sender, (word)&payload, 1, 0, 0, 0));
        print_result("GINUX_FIXTURE: network-race-connected-recv=",
                     call6(45, receiver, (word)&received, 1, 0, 0, 0));
        print_result("GINUX_FIXTURE: network-race-mutated=", allowed.port == 0xa246);
        return 0;
    }
    case 'd': {
        /* descriptors: the launcher passed a host directory as 239, 242 and
         * 300; only the protected null (240) and console (241) stay open. */
        print_result("GINUX_FIXTURE: fd-239=", call3(72, 239, 1, 0));
        print_result("GINUX_FIXTURE: fd-240=", call3(72, 240, 1, 0));
        print_result("GINUX_FIXTURE: fd-241=", call3(72, 241, 1, 0));
        print_result("GINUX_FIXTURE: fd-242=", call3(72, 242, 1, 0));
        print_result("GINUX_FIXTURE: fd-300=", call3(72, 300, 1, 0));
        return 0;
    }
    case 's': {
        /* SIGCHLD reaches a handler (systemd profile, where fork is
         * supervised): the parent catches SIGCHLD with a handler that writes
         * to a pipe, as OpenRC, busybox and shells do, forks a child that
         * exits, then polls the pipe. systemd reads SIGCHLD from a signalfd
         * instead, so it never depends on this delivery. */
        struct kernel_sigaction {
            word handler, flags, restorer, mask;
        } action = {(word)sigchld_handler, 0x04000000 /* SA_RESTORER */,
                    (word)sigchld_restorer, 0};
        struct pollfd_word {
            int fd;
            short events, revents;
        } poll_fd;
        int fds[2];
        int start_fds[2];
        int userspace = scenario[7] == '-';
        int status = 0;
        long pid;
        if (call4(293, (word)fds, 0, 0, 0) < 0) return 82;
        if (userspace && call4(293, (word)start_fds, 0, 0, 0) < 0) return 83;
        sigchld_pipe = fds[1];
        print_result("GINUX_FIXTURE: sigaction=", call4(13, 17, (word)&action, 0, 8));
        pid = call3(57, 0, 0, 0);
        if (pid == 0) {
            char go;
            if (userspace && call3(0, start_fds[0], (word)&go, 1) != 1) return 84;
            return 7;
        }
        print_result("GINUX_FIXTURE: fork-ok=", pid > 0);
        if (userspace) {
            /* Let the child exit only after the parent is ready to stay in
             * userspace. No poll or other syscall can supply an exit stop
             * while the parent waits for the actual signal handler. */
            if (call3(1, start_fds[1], (word)"g", 1) != 1) return 85;
            while (!sigchld_seen) __asm__ volatile("pause");
            print_result("GINUX_FIXTURE: sigchld-userspace=", sigchld_seen);
        }
        poll_fd.fd = fds[0];
        poll_fd.events = 1; /* POLLIN */
        poll_fd.revents = 0;
        long ready;
        /* A handler run interrupts the poll (EINTR) or makes the pipe readable. */
        do ready = call3(7, (word)&poll_fd, 1, 2000);
        while (ready == -4);
        print_result("GINUX_FIXTURE: sigchld-poll=", ready);
        print_result("GINUX_FIXTURE: sigchld-handled=", sigchld_seen);
        print_result("GINUX_FIXTURE: wait-ok=", call4(61, -1, (word)&status, 0, 0) == pid);
        print_result("GINUX_FIXTURE: child-status=", (status >> 8) & 0xff);
        return 0;
    }
    case 'p': {
        if (scenario[1] == 'w') {
            /* pwrite-large: single pwrite64 calls above 1 MiB at a non-zero
             * offset must write everything and read back intact; a request
             * above the 256 MiB request bound is refused before the kernel
             * sees it, so a bogus pointer gives the refusal, never EFAULT. */
            static unsigned char out[4 * 1024 * 1024], in[4 * 1024 * 1024];
            const word sizes[2] = {1024 * 1024 + 1, 4 * 1024 * 1024};
            const char *const counts[2] = {"GINUX_FIXTURE: pwrite-1m-count=",
                                           "GINUX_FIXTURE: pwrite-4m-count="};
            const char *const data[2] = {"GINUX_FIXTURE: pwrite-1m-data=",
                                         "GINUX_FIXTURE: pwrite-4m-data="};
            for (word at = 0; at < sizeof out; ++at) out[at] = (unsigned char)(at * 31 + (at >> 8));
            for (int trial = 0; trial < 2; ++trial) {
                long fd = call3(2, (word)"/tmp/pwrite-large", 0x242, 0600);
                long written = fd < 0 ? fd : call4(18, fd, (word)out, sizes[trial], 4096);
                print_result(counts[trial], written);
                long ok = written == (long)sizes[trial];
                for (word got = 0; ok && got < sizes[trial];) {
                    long step = call4(17, fd, (word)in + got, sizes[trial] - got, 4096 + got);
                    if (step <= 0) { ok = 0; break; }
                    got += step;
                }
                for (word at = 0; ok && at < sizes[trial]; ++at)
                    if (in[at] != out[at]) ok = 0;
                print_result(data[trial], ok);
                if (fd >= 0) call3(3, fd, 0, 0);
            }
            long fd = call3(2, (word)"/tmp/pwrite-large", 0x2, 0);
            /* Exactly at the bound the call reaches the kernel, which finds
             * the bogus pointer. */
            print_result("GINUX_FIXTURE: pwrite-at-bound=",
                         fd < 0 ? fd : call4(18, fd, 1, 256UL * 1024 * 1024, 0));
            print_result("GINUX_FIXTURE: pwrite-over-bound=",
                         fd < 0 ? fd : call4(18, fd, 1, 256UL * 1024 * 1024 + 1, 0));
            if (fd >= 0) call3(3, fd, 0, 0);
            return 0;
        }
        if (scenario[1] == 'r') {
            /* rustc reads its own /proc/self/statm, /proc/self/maps and
             * /proc/self/cgroup while starting a build script. The caller's
             * own entry is a plain read; another task's entry and a `..`
             * spelling that lands on it stay under the refined
             * proc.process.read operation, which Recipe's build base denies. */
            static const char *const own[] = {
                "/proc/self/statm", "/proc/self/maps", "/proc/self/cgroup"};
            static const char *const labels[] = {
                "GINUX_FIXTURE: proc-self-statm=",
                "GINUX_FIXTURE: proc-self-maps=",
                "GINUX_FIXTURE: proc-self-cgroup="};
            for (int at = 0; at < 3; ++at) {
                char buffer[256];
                long fd = call4(257, (word)-100, (word)own[at], 0, 0);
                long count = fd < 0 ? fd : call3(0, fd, (word)buffer, sizeof buffer);
                if (fd >= 0) call3(3, fd, 0, 0);
                print_result(labels[at], fd < 0 ? fd : count > 0);
            }
            print_result("GINUX_FIXTURE: proc-other=",
                         call4(257, (word)-100, (word)"/proc/2/statm", 0, 0));
            print_result("GINUX_FIXTURE: proc-other-indirect=",
                         call4(257, (word)-100, (word)"/proc/self/../2/statm", 0, 0));
            /* Rust's std::env::current_exe reads /proc/self/exe, and rustc's
             * linker wrapper refuses to run when that read fails. The caller
             * gets the image path it was launched with; another process's
             * link stays unexposed. */
            char link[64];
            for (int at = 0; at < (int)sizeof link; ++at) link[at] = 0;
            long exe = call3(89, (word)"/proc/self/exe", (word)link, sizeof link);
            print_result("GINUX_FIXTURE: proc-self-exe=", exe);
            print_result("GINUX_FIXTURE: proc-self-exe-path=",
                         exe == 13 && bytes_equal(link, "/usr/bin/bash", 13));
            print_result("GINUX_FIXTURE: proc-other-exe=",
                         call3(89, (word)"/proc/2/exe", (word)link, sizeof link));
            print_result("GINUX_FIXTURE: proc-other-exe-indirect=",
                         call3(89, (word)"/proc/self/../2/exe", (word)link, sizeof link));
            /* Opening another task's exe is not the caller's own image and
             * stays absent, as the readlink above does. */
            print_result("GINUX_FIXTURE: proc-other-exe-open=",
                         call4(257, (word)-100, (word)"/proc/2/exe", 0, 0));
            /* Bun's `--compile` opens its own executable and reads, preads,
             * seeks and mmaps it. The virtual tree can only describe the link,
             * not the image file, so the compiler's read and pread could not
             * see the ELF header. A read-only open of the caller's own exe
             * must now be the real image file: the caller's own instance path,
             * the same link the readlink above answers. Only the caller's own
             * three spellings are served; another task's exe stays
             * unexposed. */
            long exe_fd = call4(257, (word)-100, (word)"/proc/self/exe", 0, 0);
            unsigned char exe_head[4] = {0, 0, 0, 0};
            long exe_head_count = exe_fd < 0 ? exe_fd : call3(0, exe_fd, (word)exe_head, 4);
            print_result("GINUX_FIXTURE: proc-self-exe-open=", exe_fd >= 0);
            print_result("GINUX_FIXTURE: proc-self-exe-magic=",
                         exe_head_count == 4 && exe_head[0] == 0x7f
                             && exe_head[1] == 'E' && exe_head[2] == 'L'
                             && exe_head[3] == 'F');
            unsigned char exe_mid[3] = {0, 0, 0};
            long exe_mid_count =
                exe_fd < 0 ? exe_fd : call4(17, exe_fd, (word)exe_mid, 3, 1);
            print_result("GINUX_FIXTURE: proc-self-exe-pread=",
                         exe_mid_count == 3 && exe_mid[0] == 'E'
                             && exe_mid[1] == 'L' && exe_mid[2] == 'F');
            print_result("GINUX_FIXTURE: proc-self-exe-seek=",
                         exe_fd < 0 ? exe_fd : call3(8, exe_fd, 1, 0 /* SEEK_SET */));
            unsigned int exe_stat[36];
            for (int at = 0; at < 36; ++at) exe_stat[at] = 0;
            long exe_stat_result =
                exe_fd < 0 ? exe_fd : call3(5, exe_fd, (word)exe_stat, 0);
            print_result("GINUX_FIXTURE: proc-self-exe-size=",
                         exe_stat_result == 0
                             && (exe_stat[12] != 0 || exe_stat[13] != 0));
            print_result("GINUX_FIXTURE: proc-self-exe-close=",
                         exe_fd < 0 ? exe_fd : call3(3, exe_fd, 0, 0));
            /* The legacy open(2) spelling is the same own executable. */
            long exe_open_fd = call3(2, (word)"/proc/self/exe", 0, 0);
            unsigned char exe_open_head[4] = {0, 0, 0, 0};
            long exe_open_count =
                exe_open_fd < 0 ? exe_open_fd
                                : call3(0, exe_open_fd, (word)exe_open_head, 4);
            if (exe_open_fd >= 0) call3(3, exe_open_fd, 0, 0);
            print_result("GINUX_FIXTURE: proc-self-exe-open-syscall=",
                         exe_open_count == 4 && exe_open_head[0] == 0x7f
                             && exe_open_head[1] == 'E' && exe_open_head[2] == 'L'
                             && exe_open_head[3] == 'F');
            static const char *const own_exe[] = {
                "/proc/thread-self/exe", "/proc/1/exe"};
            static const char *const own_exe_labels[] = {
                "GINUX_FIXTURE: proc-thread-self-exe-open=",
                "GINUX_FIXTURE: proc-own-exe-open="};
            for (int at = 0; at < 2; ++at) {
                long own_fd = call4(257, (word)-100, (word)own_exe[at], 0, 0);
                unsigned char own_head[4] = {0, 0, 0, 0};
                long own_count =
                    own_fd < 0 ? own_fd : call3(0, own_fd, (word)own_head, 4);
                if (own_fd >= 0) call3(3, own_fd, 0, 0);
                print_result(own_exe_labels[at],
                             own_count == 4 && own_head[0] == 0x7f
                                 && own_head[1] == 'E' && own_head[2] == 'L'
                                 && own_head[3] == 'F');
            }
            /* The stat-family calls on a virtual descriptor act on the
             * descriptor's file, as a real procfs does: statx and newfstatat
             * with AT_EMPTY_PATH must report the same regular read-only file
             * fstat does, not ENOENT for a path the descriptor does not name.
             * Rust's File::metadata issues exactly this statx on its own
             * /proc/self/statm. */
            unsigned int st[36], sx[64];
            for (int at = 0; at < 36; ++at) st[at] = 0;
            for (int at = 0; at < 64; ++at) sx[at] = 0;
            long statm = call4(257, (word)-100, (word)"/proc/self/statm", 0, 0);
            long statx_result = statm < 0
                                    ? statm
                                    : call5(332, statm, (word)"",
                                            0x1000 /* AT_EMPTY_PATH */,
                                            0x7ff /* STATX_BASIC_STATS */, (word)sx);
            long fstatat_result =
                statm < 0 ? statm
                          : call4(262, statm, (word)"", (word)st, 0x1000 /* AT_EMPTY_PATH */);
            if (statm >= 0) call3(3, statm, 0, 0);
            print_result("GINUX_FIXTURE: proc-self-statx=", statx_result);
            print_result("GINUX_FIXTURE: proc-self-statx-mode=", sx[7] & 0170000);
            print_result("GINUX_FIXTURE: proc-self-fstatat=", fstatat_result);
            print_result("GINUX_FIXTURE: proc-self-fstatat-mode=", st[6] & 0170000);
            return 0;
        }
        if (scenario[1] == 'o') {
            /* posix-spawn-loop: 200 sequential spawns shaped like glibc
             * posix_spawn, which is what Rust's Command uses: one
             * clone(CLONE_VM|CLONE_VFORK|SIGCHLD) per child (no
             * CLONE_THREAD) then execve in the child, and a wait4 in the
             * parent. The exec target is a marker copy of this fixture that
             * stands in for /usr/bin/true and exits 0 without a scenario.
             * A run that allocates these children as threads exhausts the
             * 128-slot process table. */
            static char child_stack[1 << 16] __attribute__((aligned(16)));
            char *const argv[] = {(char *)"/usr/bin/bash", (char *)"posix-spawn-true", 0};
            char *const envp[] = {0};
            long failed = 0;
            for (long at = 0; at < 200; ++at) {
                long pid = call5(56, 0x4111 /* CLONE_VM|CLONE_VFORK|SIGCHLD */,
                                 (word)(child_stack + sizeof child_stack), 0, 0, 0);
                if (pid == 0) {
                    call3(59, (word)"/usr/bin/bash", (word)argv, (word)envp);
                    call3(231, 127, 0, 0);
                }
                int status = 0;
                if (pid < 0 || call4(61, pid, (word)&status, 0, 0) != pid || status != 0)
                    ++failed;
            }
            if (failed) {
                print_result("GINUX_FIXTURE: posix-spawn-loop-failed=", failed);
                return 1;
            }
            print("GINUX_FIXTURE: posix-spawn-loop=PASS\n");
            return 0;
        }
        /* waitid(P_PIDFD), as systemd 258+ waits for its children: the result
         * names the child by its virtual pid. A pidfd of a non-child is
         * ECHILD and a descriptor that is not a pidfd is EBADF. */
        struct { int signo, error, code, pad, pid, uid, status, rest[25]; } info = {0};
        long pid = call3(57, 0, 0, 0);
        if (pid == 0) return 7;
        long pidfd = call3(434, pid, 0, 0);
        long self = call3(434, call3(39, 0, 0, 0), 0, 0);
        print_result("GINUX_FIXTURE: pidfd-open-ok=", pidfd >= 0 && self >= 0);
        print_result("GINUX_FIXTURE: waitid-self=", call5(247, 3, self, (word)&info, 4, 0));
        print_result("GINUX_FIXTURE: waitid-not-pidfd=", call5(247, 3, 1, (word)&info, 4, 0));
        print_result("GINUX_FIXTURE: waitid-invalid=", call5(247, 3, -1, (word)&info, 4, 0));
        print_result("GINUX_FIXTURE: waitid-high=", call5(247, 3, (word)pidfd | 0xfeed000000000000UL, (word)&info, 0x01000004, 0));
        print_result("GINUX_FIXTURE: waitid=", call5(247, 3, pidfd, (word)&info, 4, 0));
        print_result("GINUX_FIXTURE: waited-child=", info.pid == pid);
        print_result("GINUX_FIXTURE: child-status=", info.status);
        return 0;
    }
    case 'b': {
        /* Early denials of virtual-pid lookups: each must finish its audit
         * record, or the next audited syscall waits on the audit lock. */
        struct { int signo, error, code, pad, pid, uid, status, rest[25]; } info = {0};
        print_result("GINUX_FIXTURE: pidfd-open-unknown=", call3(434, 0x7ffffff0, 0, 0));
        print_result("GINUX_FIXTURE: waitid-unknown-pid=", call5(247, 1, 0x7ffffff0, (word)&info, 4, 0));
        print_result("GINUX_FIXTURE: waitid-bad-type=", call5(247, 7, 1, (word)&info, 4, 0));
        print_result("GINUX_FIXTURE: getpid-after=", call3(39, 0, 0, 0) > 0);
        return 0;
    }
    case 'c': {
        if (scenario[1] == 'a') {
            /* Catalog 1002 exact-allows lstat, sched_getaffinity and
             * sigaltstack through `syscall.*`. The mode-3 native decision
             * table must mediate them instead of answering ENOSYS: lstat's
             * path is snapshotted by the caller path policy, and the other
             * two have no path. */
            char stat[144];
            word mask[16];
            struct { word sp; int flags; word size; } alt = {0};
            long lstat = call3(6, (word)"/scenario", (word)stat, 0);
            long affinity = call3(204, 0, sizeof mask, (word)mask);
            long sigalt = call3(131, 0, (word)&alt, 0);
            print_result("GINUX_FIXTURE: catalog-lstat=", lstat == 0);
            print_result("GINUX_FIXTURE: catalog-getaffinity=", affinity > 0);
            print_result("GINUX_FIXTURE: catalog-sigaltstack=", sigalt == 0);
            return 0;
        }
        if (scenario[1] == 'g') {
            /* Reading the instance's own cgroup view is a plain read.
             * Recipe's build base grants filesystem.path.read but not the
             * refined cgroup.virtual.manage; rustc reads cpu.max to size its
             * parallelism. Missing entries and writes keep the refined rule
             * and stay denied. */
            long fd = call4(257, (word)-100, (word)"/sys/fs/cgroup/cpu.max", 0, 0);
            long served = fd < 0 ? fd : reads_exactly(fd, "max 100000\n");
            /* The same read-only descriptor carries no write path: a write
             * to the virtual view must fail, and closing it must not be
             * confused with the emulated write. */
            long readonly_write = fd < 0
                ? fd : call3(1, fd, (word)"max 100000\n", 11);
            if (fd >= 0) call3(3, fd, 0, 0);
            print_result("GINUX_FIXTURE: cgroup-self-cpu-max-open=", fd < 0 ? fd : 0);
            print_result("GINUX_FIXTURE: cgroup-self-cpu-max-value=", served);
            print_result("GINUX_FIXTURE: cgroup-self-readonly-write=",
                         readonly_write < 0 ? readonly_write : 0);
            print_result("GINUX_FIXTURE: cgroup-other=",
                         call4(257, (word)-100,
                               (word)"/sys/fs/cgroup/host.slice/cpu.max", 0, 0));
            print_result("GINUX_FIXTURE: cgroup-self-write=",
                         call4(257, (word)-100, (word)"/sys/fs/cgroup/cpu.max",
                               1 /* O_WRONLY */, 0));
            return 0;
        }
        if (scenario[1] == 'h') {
            /* child-lifetime-loop: 5000 sequential child processes, each
             * exiting immediately. At most one child is live at a time, so
             * the 128-slot task table is enough; the per-task pathname replay
             * address must be reused with the freed task slot instead of
             * consuming one slot per task lifetime (which fails at 4096 with
             * "native path snapshot lifetime limit"). */
            long completed = 0;
            for (long at = 0; at < 5000; ++at) {
                long pid = call5(56, 17 /* SIGCHLD */, 0, 0, 0, 0);
                if (pid == 0) call3(231, 0, 0, 0);
                int status = 0;
                if (pid < 0 || call4(61, pid, (word)&status, 0, 0) != pid || status != 0) break;
                ++completed;
            }
            print_result("GINUX_FIXTURE: child-lifetime-loop=", completed);
            return completed == 5000 ? 0 : 1;
        }
        /* clone3 CLONE_INTO_CGROUP, as glibc 2.41+ posix_spawn starts every
         * systemd 258+ service: the cgroup is a directory of the virtual tree. */
        struct {
            word flags, pidfd, child_tid, parent_tid, exit_signal, stack, stack_size, tls,
                set_tid, set_tid_size, cgroup;
        } args = {0};
        int status = 0;
        long cgroup = call3(2, (word)"/sys/fs/cgroup", 0x10000 /* O_DIRECTORY */, 0);
        args.flags = 0x200000000UL; /* CLONE_INTO_CGROUP */
        args.exit_signal = 17;
        args.cgroup = (word)cgroup;
        args.cgroup = (word)-1;
        print_result("GINUX_FIXTURE: clone3-invalid=", call3(435, (word)&args, sizeof args, 0));
        args.cgroup = 1;
        print_result("GINUX_FIXTURE: clone3-ordinary=", call3(435, (word)&args, sizeof args, 0));
        args.cgroup = (word)cgroup;
        long pid = call3(435, (word)&args, sizeof args, 0);
        if (pid == 0) return 7;
        print_result("GINUX_FIXTURE: cgroup-open-ok=", cgroup >= 0);
        print_result("GINUX_FIXTURE: clone3-ok=", pid > 0);
        print_result("GINUX_FIXTURE: wait-ok=", pid > 0 && call4(61, pid, (word)&status, 0, 0) == pid);
        print_result("GINUX_FIXTURE: child-status=", (status >> 8) & 0xff);
        return 0;
    }
    case ')': {
        /* rt_sigtimedwait takes a blocked signal without a delivery stop, so
         * the record it returns must name the sender by virtual ids too: the
         * caller itself, a child that is already gone, and an exited child.
         * A null record is allowed, and a bad one is this call's EFAULT. */
        const word user = 1UL << 9, realtime = 1UL << 33, child_exit = 1UL << 16;
        word mask = user | realtime | child_exit;
        const word limit[2] = {2, 0};
        int info[32], status = 0;
        long me = call3(39, 0, 0, 0), uid = call3(102, 0, 0, 0);
        if (call4(14, 0, (word)&mask, 0, 8) != 0) return 84;
        for (int at = 0; at < 32; ++at) info[at] = 0x5a5a5a5a;
        call3(62, me, 10, 0);
        long taken = call4(128, (word)&user, (word)info, (word)limit, 8);
        print_result("GINUX_FIXTURE: waited-kill=", taken == 10 && info[0] == 10 && info[2] == 0);
        print_result("GINUX_FIXTURE: waited-kill-pid=", info[4] == me);
        print_result("GINUX_FIXTURE: waited-kill-uid=", info[5] == uid);
        call3(234, me, me, 34);
        taken = call4(128, (word)&realtime, (word)info, (word)limit, 8);
        print_result("GINUX_FIXTURE: waited-tgkill=", taken == 34 && info[2] == -6
                                                          && info[4] == me && info[5] == uid);
        long child = call3(57, 0, 0, 0);
        if (child == 0) {
            call3(62, me, 34, 0);
            call3(231, 7, 0, 0);
        }
        taken = call4(128, (word)&child_exit, (word)info, (word)limit, 8);
        print_result("GINUX_FIXTURE: waited-sigchld=", taken == 17 && info[2] == 1
                                                           && info[6] == 7);
        print_result("GINUX_FIXTURE: waited-sigchld-pid=", info[4] == child && info[5] == uid);
        long reaped = call4(61, child, (word)&status, 0, 0);
        taken = call4(128, (word)&realtime, (word)info, (word)limit, 8);
        print_result("GINUX_FIXTURE: waited-reaped-sender=", reaped == child && taken == 34
                                                                 && info[4] == child);
        call3(62, me, 10, 0);
        print_result("GINUX_FIXTURE: waited-null=",
                     call4(128, (word)&user, 0, (word)limit, 8));
        call3(62, me, 10, 0);
        print_result("GINUX_FIXTURE: waited-bad=",
                     call4(128, (word)&user, 8, (word)limit, 8));
        return 0;
    }
    case '|': {
        const word limit[2] = {2, 0};
        const word alarm = 1UL << 13, realtime = 1UL << 33;
        struct { word handler, flags, restorer, mask; } action = {
            (word)timer_handler, 0x04000000 | 4 /* SA_SIGINFO */, (word)sigchld_restorer, 0};
        int info[32], status = 0;
        static char timer_stack[1 << 16] __attribute__((aligned(16)));
        static volatile int timer_join = 1;
        const word joined = 0x250f00; /* VM|FS|FILES|SIGHAND|THREAD|SYSVSEM|CHILD_CLEARTID */
        if (scenario[1] == 'l') {
            /* The life of a timer; its record names the timer, not a sender. */
            word blocked = alarm | realtime, setting[4] = {0, 0, 0, 0};
            int id = -1;
            if (call4(14, 0, (word)&blocked, 0, 8) != 0) return 84;
            print_result("GINUX_FIXTURE: timer-default=", call3(222, 0, 0, (word)&id));
            print_result("GINUX_FIXTURE: timer-arm=", arm_timer(id, 20000000));
            long taken = call4(128, (word)&alarm, (word)info, (word)limit, 8);
            print_result("GINUX_FIXTURE: timer-default-signal=", taken == 14 && info[2] == -2
                                                                   && info[6] == id);
            long other = make_timer(0, 34, 0, 0x1234abcd);
            arm_timer(other, 20000000);
            taken = call4(128, (word)&realtime, (word)info, (word)limit, 8);
            print_result("GINUX_FIXTURE: timer-event-signal=", taken == 34 && info[2] == -2
                                                                 && info[6] == 0x1234abcd);
            arm_timer(id, 100000000000);
            long read = call3(224, (word)id, (word)setting, 0);
            print_result("GINUX_FIXTURE: timer-gettime=", read == 0 && setting[0] == 0
                                                            && setting[2] > 50
                                                            && setting[2] <= 100);
            print_result("GINUX_FIXTURE: timer-delete=", call3(226, (word)id, 0, 0));
            print_result("GINUX_FIXTURE: timer-delete-again=", call3(226, (word)id, 0, 0));
            print_result("GINUX_FIXTURE: timer-arm-deleted=", arm_timer(id, 1));
            print_result("GINUX_FIXTURE: timer-none=", make_timer(1, 0, 0, 0) >= 0);
            /* SIGCHLD through a handler is the signal the supervisor holds
             * back unless a child of its own table has exited. */
            if (call4(13, 17, (word)&action, 0, 8) != 0) return 84;
            other = make_timer(0, 17, 0, 5);
            arm_timer(other, 20000000);
            await_count(&timer_hits, 1);
            print_result("GINUX_FIXTURE: timer-sigchld=", timer_hits == 1 && timer_code == -2
                                                            && timer_first == other);
            print_result("GINUX_FIXTURE: timer-cpu-clock=", call3(222, 2, 0, (word)&id));
            print_result("GINUX_FIXTURE: timer-coarse-clock=", call3(222, 6, 0, (word)&id));
            print_result("GINUX_FIXTURE: timer-alarm-clock=", call3(222, 9, 0, (word)&id));
            print_result("GINUX_FIXTURE: timer-process-clock=",
                         call3(222, ~(word)1 << 3 | 2, 0, (word)&id));
            print_result("GINUX_FIXTURE: timer-bad-event=", call3(222, 1, 8, (word)&id));
            print_result("GINUX_FIXTURE: timer-bad-signal=", make_timer(0, 65, 0, 0));
            print_result("GINUX_FIXTURE: timer-bad-notify=", make_timer(3, 14, 0, 0));
            print_result("GINUX_FIXTURE: timer-stop-signal=", make_timer(0, 19, 0, 0));
            print_result("GINUX_FIXTURE: timer-kill-signal=", make_timer(0, 9, 0, 0));
            return 0;
        }
        if (scenario[1] == 't') {
            /* SIGEV_THREAD_ID names a virtual thread of the own process.
             * /host-tid holds this thread's host id, put there by the test. */
            const word step[2] = {0, 10000000};
            char digits[24] = {0};
            if (call4(13, 34, (word)&action, 0, 8) != 0) return 84;
            long thread = native_thread_run(joined, (word)(timer_stack + sizeof timer_stack),
                                            (word)&timer_join, timer_wait_thread);
            if (thread <= 0) return 85;
            await_count(&timer_waiter, 1);
            long id = make_timer(4, 34, thread, 0);
            print_result("GINUX_FIXTURE: timer-thread=", id >= 0);
            arm_timer(id, 20000000);
            await_count(&timer_hits, 1);
            print_result("GINUX_FIXTURE: timer-thread-arrived=", timer_hits == 1
                                                                   && timer_code == -2
                                                                   && timer_first == id
                                                                   && timer_thread == thread);
            print_result("GINUX_FIXTURE: timer-own-thread=",
                         make_timer(4, 34, call3(186, 0, 0, 0), 0) >= 0);
            long child = call3(57, 0, 0, 0);
            if (child == 0) {
                for (int at = 0; at < 1000; ++at) call4(230, 1, 0, (word)step, 0);
                return 0;
            }
            print_result("GINUX_FIXTURE: timer-other-process=", make_timer(4, 34, child, 0));
            call3(62, child, 9, 0);
            call4(61, child, (word)&status, 0, 0);
            print_result("GINUX_FIXTURE: timer-unknown-thread=", make_timer(4, 34, 0x7ffffff0, 0));
            print_result("GINUX_FIXTURE: timer-ready=", 1);
            long file = -1, host = 0;
            for (int at = 0; at < 500 && file < 0; ++at) {
                file = call3(2, (word)"/host-tid", 0, 0);
                if (file < 0) call4(230, 1, 0, (word)step, 0);
            }
            if (file < 0 || call3(0, file, (word)digits, sizeof digits - 1) <= 0) return 86;
            for (int at = 0; digits[at] >= '0' && digits[at] <= '9'; ++at)
                host = host * 10 + digits[at] - '0';
            print_result("GINUX_FIXTURE: timer-host-id-known=", host > 1);
            print_result("GINUX_FIXTURE: timer-host-thread=", make_timer(4, 34, host, 0));
            timer_release = 1;
            identity_join_thread(&timer_join);
            return 0;
        }
        if (scenario[1] == 'b') {
            /* One instance holds at most 256 queue entries through timers,
             * across processes, and a deleted timer counts for as long as its
             * signal is queued. */
            word blocked = realtime;
            long made = 0, last = 0, first = -1;
            if (call4(14, 0, (word)&blocked, 0, 8) != 0) return 84;
            for (int at = 0; at < 1000 && (last = make_timer(0, 34, 0, 0)) >= 0; ++at) {
                if (made++ == 0) first = last;
            }
            print_result("GINUX_FIXTURE: timers-made=", made);
            print_result("GINUX_FIXTURE: timers-refused=", last);
            long child = call3(57, 0, 0, 0);
            if (child == 0) return make_timer(0, 34, 0, 0) == -11 ? 7 : 8;
            call4(61, child, (word)&status, 0, 0);
            print_result("GINUX_FIXTURE: timers-child-refused=", status == 7 << 8);
            for (long at = 0; at < made; ++at) call3(226, (word)(first + at), 0, 0);
            print_result("GINUX_FIXTURE: timers-deleted-then-made=", make_timer(0, 34, 0, 0) >= 0);
            /* Three children, one after the other, use most of the allowance
             * and exit with their timers. */
            long collected = 0;
            for (int at = 0; at < 3; ++at) {
                child = call3(57, 0, 0, 0);
                if (child == 0) {
                    made = 0;
                    while (made < 200 && make_timer(0, 34, 0, 0) >= 0) ++made;
                    return made == 200 ? 7 : 8;
                }
                call4(61, child, (word)&status, 0, 0);
                collected += status == 7 << 8;
            }
            print_result("GINUX_FIXTURE: timers-exited-children=", collected);
            for (made = 0; made < 1000; ++made) {
                long id = make_timer(0, 34, 0, 0);
                if (id < 0) {
                    last = id;
                    break;
                }
                arm_timer(id, 1);
                call3(226, (word)id, 0, 0);
            }
            print_result("GINUX_FIXTURE: timers-queued=", made > 200 && made <= 256);
            print_result("GINUX_FIXTURE: timers-queued-refused=", last);
            const word now[2] = {0, 0};
            while (call4(128, (word)&realtime, 0, (word)now, 8) == 34) {}
            print_result("GINUX_FIXTURE: timers-taken-then-made=", make_timer(0, 34, 0, 0) >= 0);
            return 0;
        }
        /* rt_sigsuspend: woken by a timer and by a child's kill, with the
         * caller's mask back afterwards. The child that only exits has no
         * handler and must not end the wait. */
        word blocked = alarm | realtime | 1UL << 9, mask = 0, only_alarm = ~alarm,
             only_realtime = ~realtime;
        const word moment[2] = {0, 20000000};
        for (int signal = 14; signal <= 34; signal += 20)
            if (call4(13, (word)signal, (word)&action, 0, 8) != 0) return 84;
        if (call4(14, 0, (word)&blocked, 0, 8) != 0) return 84;
        long exits = call3(57, 0, 0, 0);
        if (exits == 0) return 0;
        arm_timer(make_timer(0, 14, 0, 0), 200000000);
        long result = call3(130, (word)&only_alarm, 8, 0);
        print_result("GINUX_FIXTURE: suspend-timer=", result == -4 && timer_hits == 1
                                                          && timer_code == -2);
        call4(14, 0, 0, (word)&mask, 8);
        print_result("GINUX_FIXTURE: suspend-mask=", mask == blocked);
        long me = call3(39, 0, 0, 0), child = call3(57, 0, 0, 0);
        if (child == 0) {
            call4(230, 1, 0, (word)moment, 0);
            call3(62, me, 34, 0);
            return 0;
        }
        result = call3(130, (word)&only_realtime, 8, 0);
        print_result("GINUX_FIXTURE: suspend-kill=", result == -4 && timer_hits == 2
                                                         && timer_code == 0
                                                         && timer_first == child);
        mask = 0;
        call4(14, 0, 0, (word)&mask, 8);
        print_result("GINUX_FIXTURE: suspend-kill-mask=", mask == blocked);
        print_result("GINUX_FIXTURE: suspend-reaped=",
                     call4(61, exits, (word)&status, 0, 0) == exits
                         && call4(61, child, (word)&status, 0, 0) == child);
        print_result("GINUX_FIXTURE: suspend-size=", call3(130, (word)&only_alarm, 4, 0));
        print_result("GINUX_FIXTURE: suspend-pointer=", call3(130, 8, 8, 0));
        /* A suspended thread holds up nobody: descriptors and names stay
         * usable for its siblings. */
        long thread = native_thread_run(joined, (word)(timer_stack + sizeof timer_stack),
                                        (word)&timer_join, timer_suspend_thread);
        call4(230, 1, 0, (word)moment, 0);
        long file = call3(2, (word)"/tmp/suspend", 0102 /* O_CREAT|O_RDWR */, 0600);
        long copied = call3(33, (word)file, 20, 0);
        call3(3, (word)file, 0, 0);
        print_result("GINUX_FIXTURE: suspend-sibling-files=",
                     copied == 20 && timer_suspended == 0 && call3(87, (word)"/tmp/suspend", 0, 0) == 0);
        call5(234, (word)me, (word)thread, 34, 0, 0);
        identity_join_thread(&timer_join);
        print_result("GINUX_FIXTURE: suspend-thread=", timer_suspended == -4
                                                           && timer_thread == thread);
        child = call3(57, 0, 0, 0);
        if (child == 0) return (int)call3(130, (word)&only_alarm, 8, 0);
        call4(230, 1, 0, (word)moment, 0);
        call3(62, child, 9, 0);
        print_result("GINUX_FIXTURE: suspend-killed=",
                     call4(61, child, (word)&status, 0, 0) == child && status == 9);
        return 0;
    }
    case 'C': {
        /* Configured-native process creation must apply the same managed
         * shape policy before either clone ABI can reach the host kernel. */
        word stack = call6(9, 0, 16384, 3, 0x22, -1, 0);
        const word unsafe = 0x00800000 | 0x00000100 | 17; /* UNTRACED|VM|SIGCHLD */
        print_result("GINUX_FIXTURE: clone-untraced=",
                     call6(56, unsafe, stack + 16384, 0, 0, 0, 0));
        struct {
            word flags, pidfd, child_tid, parent_tid, exit_signal, stack, stack_size, tls,
                set_tid, set_tid_size, cgroup;
        } args = {0};
        args.flags = 0x00800000 | 0x00000100; /* UNTRACED|VM */
        args.exit_signal = 17;
        args.stack = stack;
        args.stack_size = 16384;
        print_result("GINUX_FIXTURE: clone3-untraced=",
                     call3(435, (word)&args, sizeof args, 0));
        return 0;
    }
    case ':': {
        /* A musl pthread_create passes the legacy CLONE_DETACHED bit (0x400000)
         * in its clone flags; Linux ignores it for clone(2) and refuses it in
         * clone3 with EINVAL. */
        static volatile long ran;
        static volatile int ptid, ctid;
        static char tls[64];
        word stack = call6(9, 0, 16384, 3, 0x22, -1, 0);
        /* VM|FS|FILES|SIGHAND|SETTLS|THREAD|SYSVSEM|PARENT_SETTID|CHILD_CLEARTID|DETACHED */
        long created;
        ctid = -1;
        created = native_thread_flag(0x7d0f00, stack + 16384, (word)&ptid, (word)&ctid,
                                     (word)tls, &ran);
        while (created > 0 && ctid != 0)
            call6(202, (word)&ctid, 0 /* FUTEX_WAIT */, (word)ctid, 0, 0, 0);
        print_result("GINUX_FIXTURE: detached-thread=", created > 0 && ran == 1 && ctid == 0);
        struct {
            word flags, pidfd, child_tid, parent_tid, exit_signal, stack, stack_size, tls,
                set_tid, set_tid_size, cgroup;
        } args = {0};
        args.flags = 0x400000; /* DETACHED alone: claim admits it, the kernel refuses */
        args.exit_signal = 17;
        print_result("GINUX_FIXTURE: detached-clone3=", native_clone_spawn(&args, sizeof args));
        /* The refused call must leave the clone state usable: a plain clone3
         * fork still works and its child is reaped. */
        int status = -1;
        args.flags = 0;
        long pid = native_clone_spawn(&args, sizeof args);
        print_result("GINUX_FIXTURE: clone3-after-refusal=",
                     pid > 0 && call4(61, pid, (word)&status, 0, 0) == pid && status == 1792);
        return 0;
    }
    case '<': {
        /* A child belongs to the process, so any thread of it may wait for
         * the child, whichever thread created it. */
        /* VM|FS|FILES|SIGHAND|THREAD|SYSVSEM|CHILD_CLEARTID. Every thread gets a join
         * cell, so none is still running when the scenario ends. */
        const word thread = 0x250f00;
        volatile int joined = 1;
        volatile long result = -1000;
        volatile int status = -1;
        long pid = call3(57, 0, 0, 0);
        if (pid == 0) call3(231, 7, 0, 0);
        /* A second thread waits for the main thread's child by pid. */
        word stack = call6(9, 0, 16384, 3, 0x22, -1, 0);
        if (pid > 0 && native_thread_wait4(thread, stack + 16384, pid, &status, &result,
                                           &joined) > 0) {
            wait_for_cell(&result, -1000);
            join_thread(&joined);
        }
        print_result("GINUX_FIXTURE: thread-waits-main-child=", result == pid && status == 1792);
        /* The main thread waits for a child a second thread created. */
        result = -1000;
        status = -1;
        stack = call6(9, 0, 16384, 3, 0x22, -1, 0);
        joined = 1;
        if (native_thread_fork(thread, stack + 16384, &result, &joined) > 0) {
            wait_for_cell(&result, -1000);
            join_thread(&joined);
        }
        print_result("GINUX_FIXTURE: main-waits-thread-child=",
                     result > 0 && call4(61, result, (word)&status, 0, 0) == result
                         && status == 1792);
        /* A process that is no child of this one is still ECHILD. */
        result = -1000;
        stack = call6(9, 0, 16384, 3, 0x22, -1, 0);
        joined = 1;
        if (native_thread_wait4(thread, stack + 16384, call3(39, 0, 0, 0), 0, &result,
                                &joined) > 0) {
            wait_for_cell(&result, -1000);
            join_thread(&joined);
        }
        print_result("GINUX_FIXTURE: thread-waits-non-child=", result);
        /* SIGCHLD belongs to the process. With the main thread blocking it,
         * the kernel can only deliver it to the second thread, whose handler
         * must run. */
        struct kernel_sigaction {
            word handler, flags, restorer, mask;
        } action = {(word)thread_sigchld_handler, 0x04000000 /* SA_RESTORER */,
                    (word)sigchld_restorer, 0};
        const word sigchld_set = 1 << 16;
        volatile long thread_tid = 0, stop = 0;
        int child_status = -1;
        stack = call6(9, 0, 16384, 3, 0x22, -1, 0);
        if (call4(13, 17, (word)&action, 0, 8) != 0) return 82;
        joined = 1;
        if (native_thread_idle(thread, stack + 16384, &thread_tid, &stop, &joined) <= 0)
            return 83;
        wait_for_cell(&thread_tid, 0);
        if (thread_tid == 0 || call4(14, 0 /* SIG_BLOCK */, (word)&sigchld_set, 0, 8) != 0)
            return 84;
        pid = call3(57, 0, 0, 0);
        if (pid == 0) call3(231, 7, 0, 0);
        wait_for_cell(&thread_sigchld_tid, 0);
        print_result("GINUX_FIXTURE: thread-gets-sigchld=",
                     pid > 0 && thread_sigchld_tid == thread_tid);
        if (pid > 0) call4(61, pid, (word)&child_status, 0, 0);
        stop = 1;
        join_thread(&joined);
        return 0;
    }
    case '@': {
        /* scripts/test-native-supervision.py runs this with [access] uid =
         * 1000 and gid = 1000 while the workload runs as another host uid. A
         * file the workload made reads as owned by geteuid and getegid
         * through every stat-family call; any other owner (/scenario is
         * root's, /other-owned is 4242:4243) reads as 65534, uid and gid
         * separately: /mixed-uid has the workload's host uid and another
         * gid, /mixed-gid the reverse. */
        unsigned int euid = (unsigned int)call3(107, 0, 0, 0);
        print_owner("process", "geteuid", 0, euid, (unsigned int)call3(108, 0, 0, 0));
        call3(3, call4(2, (word)"/tmp/owner-probe", 0x241 /* O_WRONLY|O_CREAT|O_TRUNC */,
                       0644, 0), 0, 0);
        report_owners("own", "/tmp/owner-probe");
        report_owners("root", "/scenario");
        report_owners("other", "/other-owned");
        report_owners("mixed-uid", "/mixed-uid");
        report_owners("mixed-gid", "/mixed-gid");
        /* A statx with a NULL buffer fails with EFAULT and must not make the
         * next fstat be read as a struct statx. */
        unsigned int st[36];
        long null_statx = call5(332, (word)-100, (word)"/tmp/owner-probe", 0,
                                0x7ff /* STATX_BASIC_STATS */, 0);
        long probe = call3(2, (word)"/tmp/owner-probe", 0 /* O_RDONLY */, 0);
        long probed = call3(5, probe, (word)st, 0);
        print_result("GINUX_FIXTURE: statx-null-buffer=", null_statx);
        print_owner("own", "fstat-after-null-statx", probed, st[7], st[8]);
        print_result("GINUX_FIXTURE: own-mode-after-null-statx=", st[6] & 0170000);
        return 0;
    }
    case '6': {
        /* A low descriptor is an ordinary descriptor: after close(0), a
         * read-only open lands on 0 and fchmod on it is judged by its file. */
        call3(3, 0, 0, 0);
        long denied = call3(2, (word)"/denied/secret", 0, 0);
        print_result("GINUX_FIXTURE: low-fd-denied-open=", denied == 0);
        print_result("GINUX_FIXTURE: low-fd-denied-fchmod=", call3(91, 0, 0777, 0) == -1);
        call3(3, 0, 0, 0);
        long allowed = call3(2, (word)"/open/file", 0, 0);
        print_result("GINUX_FIXTURE: low-fd-allowed-open=", allowed == 0);
        print_result("GINUX_FIXTURE: low-fd-allowed-fchmod=", call3(91, 0, 0600, 0) == 0);
        return 0;
    }
    case 'a': {
        struct clone_args { word flags, pidfd, child_tid, parent_tid, exit_signal,
            stack, stack_size, tls, set_tid, set_tid_size, cgroup; };
        long cgroup = call3(2, (word)"/sys/fs/cgroup", 0x10000, 0);
        struct clone_args *args = (void *)call6(9, 0, 4096, 3, 0x22, -1, 0);
        if ((word)args > (word)-4096) return 83;
        args->flags = 0x300000000UL; /* INTO_CGROUP and CLEAR_SIGHAND */
        args->exit_signal = 17; args->cgroup = cgroup;
        struct { word handler, flags, restorer, mask; } action = {0x1234, 0, 0, 0}, old = {0};
        if (call4(13, 10, (word)&action, 0, 8) != 0) return 84;
        if (call3(10, (word)args, 4096, 1) != 0) return 85;
        long pid = call3(435, (word)args, sizeof *args, 0);
        if (pid == 0) {
            if (call4(13, 10, 0, (word)&old, 8) != 0 || old.handler != 0) return 86;
            return args->flags == 0x300000000UL ? 7 : 87;
        }
        int status = 0;
        print_result("GINUX_FIXTURE: readonly-clone=", pid > 0 && call4(61, pid, (word)&status, 0, 0) == pid && status == 1792);
        print_result("GINUX_FIXTURE: readonly-unchanged=", args->flags == 0x300000000UL);
        pid = native_clone_spawn(args, 96); /* zero extension tail */
        print_result("GINUX_FIXTURE: clone-zero-tail=", pid > 0 && call4(61, pid, (word)&status, 0, 0) == pid && status == 1792);
        int child_pidfd = -1;
        call3(10, (word)args, 4096, 3);
        args->flags = 0x300001000UL; /* preserve the declared PIDFD output */
        args->pidfd = (word)&child_pidfd;
        call3(10, (word)args, 4096, 1);
        pid = native_clone_spawn(args, 88);
        print_result("GINUX_FIXTURE: clone-pidfd=", pid > 0 && call4(61, pid, (word)&status, 0, 0) == pid && status == 1792 && child_pidfd >= 0 && call3(72, child_pidfd, 1, 0) == 1);
        print_result("GINUX_FIXTURE: pidfd-input=", args->flags == 0x300001000UL && args->pidfd == (word)&child_pidfd);
        if (child_pidfd >= 0) call3(3, child_pidfd, 0, 0);
        call3(10, (word)args, 4096, 3);
        args->pidfd = 0;
        call3(10, (word)args, 4096, 1);
        word child_stack = call6(9, 0, 16384, 3, 0x22, -1, 0);
        call3(10, (word)args, 4096, 3);
        args->flags = 0x300004100UL; /* VM | VFORK | CLEAR_SIGHAND | INTO_CGROUP */
        args->stack = child_stack; args->stack_size = 16384;
        call3(10, (word)args, 4096, 1);
        pid = native_clone_spawn(args, 88);
        print_result("GINUX_FIXTURE: clone-vfork=", pid > 0 && call4(61, pid, (word)&status, 0, 0) == pid && status == 1792);
        print_result("GINUX_FIXTURE: vfork-unchanged=", args->flags == 0x300004100UL && args->stack == child_stack && args->stack_size == 16384);
        call3(10, (word)args, 4096, 3);
        args->flags = 0x300000000UL; args->stack = 0; args->stack_size = 0;
        call3(10, (word)args, 4096, 1);
        print_result("GINUX_FIXTURE: clone-short=", call3(435, (word)args, 63, 0));
        print_result("GINUX_FIXTURE: clone-large=", call3(435, (word)args, 4097, 0));
        print_result("GINUX_FIXTURE: clone-unreadable=", call3(435, 1, 88, 0));
        print_result("GINUX_FIXTURE: clone-short-cgroup=", call3(435, (word)args, 80, 0));
        call3(10, (word)args, 4096, 3);
        args->flags = 0x200010000UL; /* invalid THREAD without SIGHAND */
        call3(10, (word)args, 4096, 1);
        print_result("GINUX_FIXTURE: clone-kernel-error=", call3(435, (word)args, 88, 0));
        print_result("GINUX_FIXTURE: error-unchanged=", args->flags == 0x200010000UL);
        call3(10, (word)args, 4096, 3);
        ((char *)args)[88] = 1;
        print_result("GINUX_FIXTURE: clone-tail=", call3(435, (word)args, 89, 0));
        ((char *)args)[88] = 0;
        args->flags = 0; /* version 0 remains a real clone3 */
        pid = call3(435, (word)args, 64, 0);
        if (pid == 0) return 7;
        print_result("GINUX_FIXTURE: clone-version0=", pid > 0 && call4(61, pid, (word)&status, 0, 0) == pid && status == 1792);
        args->flags = 0x300000000UL;
        call3(10, (word)args, 4096, 1);
        const word reserved = 0x600000000000UL;
        print_result("GINUX_FIXTURE: snapshot-mmap=", call6(9, reserved, 4096, 3, 0x100022, -1, 0));
        print_result("GINUX_FIXTURE: snapshot-mprotect=", call3(10, reserved, 4096, 3));
        print_result("GINUX_FIXTURE: snapshot-munmap=", call3(11, reserved, 4096, 0));
        print_result("GINUX_FIXTURE: snapshot-madvise=", call3(28, reserved, 4096, 4));
        print_result("GINUX_FIXTURE: snapshot-mremap=", call6(25, (word)args, 4096, 4096, 3, reserved, 0));
        long repeated = 0;
        for (int round = 0; round < 160; ++round) {
            pid = call3(435, (word)args, 88, 0);
            if (pid == 0) return 7;
            if (pid <= 0 || call4(61, pid, (word)&status, 0, 0) != pid || status != 1792) break;
            ++repeated;
        }
        print_result("GINUX_FIXTURE: snapshot-repeated=", repeated);
        return 0;
    }
    case 'u': {
        struct { word flags, pidfd, child_tid, parent_tid, exit_signal, stack,
            stack_size, tls, set_tid, set_tid_size, cgroup; } args = {0};
        args.flags = 0x300000000UL; args.exit_signal = 17;
        args.cgroup = call3(2, (word)"/sys/fs/cgroup", 0x10000, 0);
        print_result("GINUX_FIXTURE: race-args=", (word)&args);
        long pid = call3(435, (word)&args, sizeof args, 0);
        if (pid == 0) return 7;
        int status = 0;
        print_result("GINUX_FIXTURE: race-child=", pid > 0 && call4(61, pid, (word)&status, 0, 0) == pid && status == 1792);
        print_result("GINUX_FIXTURE: race-caller-mutation=", args.flags == 0x8000000200000000UL);
        return 0;
    }
    case 'Q': {
        /* scripts/test-native-close-range-signal.py queues SIGUSR1 while
         * Ginux sets up the upper part of a close_range that spans the
         * protected descriptors. As on Linux the call is not interrupted:
         * it closes both sides, the caller keeps its arguments, and the
         * handler runs once, after the call. */
        struct { word handler, flags, restorer, mask; } action = {
            (word)close_range_handler, 0x04000000 /* SA_RESTORER */, (word)sigchld_restorer, 0};
        const word high = 1UL << 32;
        if (call4(13, 10, (word)&action, 0, 8) != 0) return 82;
        if (call3(72, fd, 0 /* F_DUPFD */, 239) != 239 || call3(72, fd, 0, 242) != 242
            || call3(72, fd, 0, 250) != 250 || call3(72, fd, 0, 300) != 300
            || call3(72, fd, 0, 301) != 301) return 83;
        word first = 3, last = 300, flags = high | 2 /* CLOSE_RANGE_UNSHARE */;
        long result;
        __asm__ volatile("syscall" : "=a"(result), "+D"(first), "+S"(last), "+d"(flags)
                         : "a"(436L)
                         : "rcx", "r11", "memory");
        print_result("GINUX_FIXTURE: signal-close-range=", result);
        print_result("GINUX_FIXTURE: signal-close-range-arguments-kept=",
                     first == 3 && last == 300 && flags == (high | 2));
        print_result("GINUX_FIXTURE: signal-close-range-closed=",
                     call3(72, 239, 1 /* F_GETFD */, 0) == -9 && call3(72, 242, 1, 0) == -9
                     && call3(72, 250, 1, 0) == -9 && call3(72, 300, 1, 0) == -9
                     && call3(72, 301, 1, 0) == 0 && call3(72, 240, 1, 0) == 0
                     && call3(72, 241, 1, 0) == 0);
        print_result("GINUX_FIXTURE: signal-close-range-signals=", close_range_signals);
        print_result("GINUX_FIXTURE: signal-close-range-handler-250=", close_range_handler_250);
        print_result("GINUX_FIXTURE: signal-close-range-handler-fd-open=",
                     close_range_handler_fd >= 0
                     && call3(72, close_range_handler_fd, 1, 0) == 0);
        return 0;
    }
    case 'x': {
        /* scripts/test-native-clone-restart.py queues an ignored SIGUSR1
         * while the replayed clone3 runs; the kernel abandons that call with
         * ERESTARTNOINTR, which the caller must never observe. */
        struct { word flags, pidfd, child_tid, parent_tid, exit_signal, stack,
            stack_size, tls, set_tid, set_tid_size, cgroup; } args = {0};
        struct { word handler, flags, restorer, mask; } ignore = {1 /* SIG_IGN */, 0, 0, 0};
        args.exit_signal = 17;
        if (call4(13, 10, (word)&ignore, 0, 8) != 0) return 88;
        long pid = call3(435, (word)&args, sizeof args, 0);
        if (pid == 0) return 7;
        int status = 0;
        print_result("GINUX_FIXTURE: restart-clone3=", pid > 0 ? 1 : pid);
        print_result("GINUX_FIXTURE: restart-child=", pid > 0 && call4(61, pid, (word)&status, 0, 0) == pid && status == 1792);
        return 0;
    }
    case 'S': {
        /* scripts/test-native-replay-signal.py queues a SIGUSR1 with a
         * handler at a stage boundary of Ginux's private clone3 replay. */
        struct { word flags, pidfd, child_tid, parent_tid, exit_signal, stack,
            stack_size, tls, set_tid, set_tid_size, cgroup; } args = {0};
        struct { word handler, flags, restorer, mask; } action = {
            (word)replay_signal_handler, 0x04000004 /* SA_RESTORER | SA_SIGINFO */,
            (word)sigchld_restorer, 0};
        args.exit_signal = 17;
        if (call4(13, 10, (word)&action, 0, 8) != 0) return 88;
        print_result("GINUX_FIXTURE: replay-signal-context=", (word)replay_signal_context);
        long pid = call3(435, (word)&args, sizeof args, 0);
        if (pid == 0) return 7;
        int status = 0;
        print_result("GINUX_FIXTURE: replay-signal-clone3=", pid > 0 ? 1 : pid);
        print_result("GINUX_FIXTURE: replay-signal-child=", pid > 0 && call4(61, pid, (word)&status, 0, 0) == pid && status == 1792);
        print_replay_signal((word)&args, sizeof args);
        return 0;
    }
    case 'V': {
        /* As 'S', for the shared-network sendto snapshot replay. */
        struct address { unsigned short family, port; unsigned address; char zero[8]; };
        static struct address allowed = {2, 0xa146, 0x0100007f, {0}};
        static char payload = 'x';
        char received = 0;
        struct { word handler, flags, restorer, mask; } action = {
            (word)replay_signal_handler, 0x04000004 /* SA_RESTORER | SA_SIGINFO */,
            (word)sigchld_restorer, 0};
        long receiver = call3(41, 2, 2, 0), sender = call3(41, 2, 2, 0);
        if (receiver < 0 || sender < 0 || call3(49, receiver, (word)&allowed, sizeof allowed) < 0)
            return 90;
        if (call4(13, 10, (word)&action, 0, 8) != 0) return 88;
        print_result("GINUX_FIXTURE: replay-signal-context=", (word)replay_signal_context);
        print_result("GINUX_FIXTURE: replay-signal-send=",
                     call6(44, sender, (word)&payload, 1, 0, (word)&allowed, sizeof allowed));
        print_result("GINUX_FIXTURE: replay-signal-recv=",
                     call6(45, receiver, (word)&received, 1, 0, 0, 0) == 1 && received == 'x');
        print_replay_signal(sender, (word)&payload);
        return 0;
    }
    case 'O': {
        /* Ginux replays sendmmsg as individual sendmsg calls. The first
         * zero-length stream message completes even when the send buffer is
         * full; a signal interrupts the second blocking message, so Linux
         * requires the completed count rather than EINTR. */
        struct local_address { unsigned short family; char path[108]; };
        struct iovec { void *base; word length; };
        struct message {
            void *name; unsigned name_length, name_padding;
            struct iovec *iov; word iov_count;
            void *control; word control_length;
            unsigned flags, flags_padding;
        };
        struct multimessage { struct message message; unsigned length, padding; };
        static struct local_address allowed = {1, "/tmp/sendmmsg-partial.sock"};
        static char fill[4096], payload = 'b';
        int send_buffer = 1024;
        struct iovec iov[2] = {{&payload, 0}, {&payload, 1}};
        struct multimessage batch[2] = {0};
        struct { word handler, flags, restorer, mask; } action = {
            (word)replay_signal_handler, 0x04000004 /* SA_RESTORER | SA_SIGINFO */,
            (word)sigchld_restorer, 0};
        long listener = call3(41, 1 /* AF_UNIX */, 1 /* SOCK_STREAM */, 0);
        long sender = call3(41, 1, 1, 0);
        if (listener < 0 || sender < 0
            || call5(54, sender, 1 /* SOL_SOCKET */, 7 /* SO_SNDBUF */,
                     (word)&send_buffer, sizeof send_buffer) < 0
            || call3(49, listener, (word)&allowed, sizeof allowed) < 0
            || call3(50, listener, 1, 0) < 0
            || call3(42, sender, (word)&allowed, sizeof allowed) < 0) return 95;
        long receiver = call3(43, listener, 0, 0);
        if (receiver < 0 || call3(72, sender, 4 /* F_SETFL */, 0x800 /* O_NONBLOCK */) < 0)
            return 96;
        long filled = 0;
        for (int attempt = 0; attempt < 1024; ++attempt) {
            long sent = call6(44, sender, (word)fill, sizeof fill, 0, 0, 0);
            if (sent == -11) break;
            if (sent <= 0) return 97;
            filled += sent;
        }
        if (filled == 0 || call3(72, sender, 4 /* F_SETFL */, 0) < 0
            || call4(13, 10, (word)&action, 0, 8) != 0) return 98;
        for (int at = 0; at < 2; ++at) {
            batch[at].message.iov = &iov[at];
            batch[at].message.iov_count = 1;
        }
        print_result("GINUX_FIXTURE: replay-signal-context=", (word)replay_signal_context);
        print_result("GINUX_FIXTURE: replay-signal-ready=", 1);
        print_result("GINUX_FIXTURE: replay-signal-sendmmsg-partial=",
                     call4(307, sender, (word)batch, 2, 0));
        print_replay_signal(sender, (word)batch);
        return 0;
    }
    case 'E': {
        /* A handled signal without SA_RESTART interrupts a blocked send. */
        replay_signal_blocking_send(0);
        return 0;
    }
    case 'H': {
        /* SA_RESTART restarts the blocked send after the handler returns. */
        replay_signal_blocking_send(1);
        return 0;
    }
    case '7': {
        /* fstat on a standard stream is the supervisor's virtual console
         * status only while the descriptor is tracked as the console (stdin
         * here); a pipe, or a closed descriptor, gets the kernel's answer.
         * The child reports in its exit status: 1 fstat(1) is a FIFO, 2 a
         * FIFO read end dup2'd over the console stdin is a FIFO, 4 fstat(1)
         * is EBADF after close(1). */
        word stat[18];
        print_result("GINUX_FIXTURE: console-stdin-virtual=",
                     call3(5, 0, (word)stat, 0) == 0 && ((unsigned)stat[3] & 0170000) == 0020000
                         && stat[5] == 0x500);
        print_result("GINUX_FIXTURE: stdout-pipe-fifo=",
                     call3(5, 1, (word)stat, 0) == 0 && ((unsigned)stat[3] & 0170000) == 0010000);
        /* readlink of /proc/self/fd/N names /dev/console only for the console. */
        char link[32];
        long length = call3(89, (word)"/proc/self/fd/0", (word)link, sizeof link);
        print_result("GINUX_FIXTURE: readlink-console=",
                     length == 12 && link[0] == '/' && link[5] == 'c' && link[11] == 'e');
        length = call3(89, (word)"/proc/self/fd/1", (word)link, sizeof link);
        print_result("GINUX_FIXTURE: readlink-pipe-not-console=",
                     !(length == 12 && link[0] == '/' && link[5] == 'c' && link[11] == 'e'));
        int pipe[2] = {-1, -1};
        if (call3(293, (word)pipe, 0x80000 /* O_CLOEXEC */, 0) != 0) return 82;
        long pid = call3(57, 0, 0, 0);
        if (pid == 0) {
            long code = 0;
            if (call3(5, 1, (word)stat, 0) == 0 && ((unsigned)stat[3] & 0170000) == 0010000)
                code |= 1;
            if (call3(33, pipe[0], 0, 0) == 0 && call3(5, 0, (word)stat, 0) == 0
                && ((unsigned)stat[3] & 0170000) == 0010000)
                code |= 2;
            call3(3, 1, 0, 0);
            if (call3(5, 1, (word)stat, 0) == -9) code |= 4;
            call3(231, code, 0, 0);
        }
        int status = 0;
        long waited = call4(61, pid, (word)&status, 0, 0);
        print_result("GINUX_FIXTURE: child-std-streams=", waited == pid ? (status >> 8) & 0xff : -1);
        return 0;
    }
    case '&': {
        /* A thread is a task of its process: getpid answers the process id
         * from every thread, a pid argument naming the process is the
         * caller's own, and setpgid and setsid act for the whole process. */
        static volatile int identity_join, session_join;
        static const word idle_step[2] = {0, 100000000};
        static int idle;
        const word thread = 0x250f00; /* VM|FS|FILES|SIGHAND|THREAD|SYSVSEM|CHILD_CLEARTID */
        word thread_stack = call6(9, 0, 16384, 3, 0x22, -1, 0);
        long main_pid = call3(39, 0, 0, 0);
        int status = 0, held[2] = {-1, -1};
        char byte;
        /* A child for the thread to move into its own group. It blocks in
         * one read until the parent closes the write end. */
        call3(293, (word)held, 0, 0);
        identity_fd = call3(2, (word)"/scenario", 0 /* O_RDONLY */, 0);
        identity_child = call3(57, 0, 0, 0);
        if (identity_child == 0) {
            call3(3, held[1], 0, 0);
            call3(0, held[0], (word)&byte, 1);
            call3(231, 0, 0, 0);
        }
        identity_join = 1;
        if (native_thread_run(thread, thread_stack + 16384, (word)&identity_join,
                              identity_thread) > 0)
            identity_join_thread(&identity_join);
        print_result("GINUX_FIXTURE: thread-getpid-equals-main=", identity_pid == main_pid);
        print_result("GINUX_FIXTURE: thread-gettid-differs=",
                     identity_tid > 0 && identity_tid != main_pid);
        print_result("GINUX_FIXTURE: thread-getpriority=", identity_priority);
        print_result("GINUX_FIXTURE: thread-prlimit=", identity_limit);
        print_result("GINUX_FIXTURE: thread-readlink-fd=", identity_link);
        print_result("GINUX_FIXTURE: thread-status-names-process=",
                     identity_status[0] == main_pid && identity_status[1] == main_pid);
        print_result("GINUX_FIXTURE: thread-status-by-tid=", identity_status[2] == identity_tid);
        print_result("GINUX_FIXTURE: main-status-pid=",
                     status_pid(0) == main_pid && status_pid(main_pid) == main_pid);
        print_result("GINUX_FIXTURE: thread-setpgid-child=", identity_setpgid);
        print_result("GINUX_FIXTURE: thread-setpgid-child-group=",
                     call3(121, identity_child, 0, 0) == identity_child);
        call3(3, held[1], 0, 0);
        call3(3, held[0], 0, 0);
        if (identity_child > 0) call4(61, identity_child, (word)&status, 0, 0);
        /* In a child process, a thread starts a session. */
        long session_child = call3(57, 0, 0, 0);
        if (session_child == 0) {
            long self = call3(39, 0, 0, 0);
            session_join = 1;
            if (native_thread_run(thread, thread_stack + 16384, (word)&session_join,
                                  session_thread) > 0)
                identity_join_thread(&session_join);
            print_result("GINUX_FIXTURE: thread-setsid=", session_result == self);
            print_result("GINUX_FIXTURE: thread-session=", session_id == self);
            print_result("GINUX_FIXTURE: main-session=", call3(124, 0, 0, 0) == self);
            call3(231, 0, 0, 0);
        }
        status = -1;
        print_result("GINUX_FIXTURE: setsid-child-exit=",
                     session_child > 0
                     && call4(61, session_child, (word)&status, 0, 0) == session_child
                     && status == 0);
        /* A child that has exited and is not yet reaped can still be moved
         * into its own group. EOF on the pipe comes as the child goes; the
         * short sleep is only there to let the supervisor see the exit. */
        int exited[2] = {-1, -1};
        call3(293, (word)exited, 0, 0);
        long zombie = call3(57, 0, 0, 0);
        if (zombie == 0) {
            call3(3, exited[0], 0, 0);
            call3(231, 0, 0, 0);
        }
        call3(3, exited[1], 0, 0);
        call3(0, exited[0], (word)&byte, 1);
        call6(202, (word)&idle, 0 /* FUTEX_WAIT */, 0, (word)idle_step, 0, 0);
        print_result("GINUX_FIXTURE: setpgid-exited-child=", call3(109, zombie, zombie, 0));
        call3(3, exited[0], 0, 0);
        if (zombie > 0) call4(61, zombie, (word)&status, 0, 0);
        return 0;
    }
#ifdef CLONE_SNAPSHOT_COLLISION
    case 'k': {
        struct { word flags, pidfd, child_tid, parent_tid, exit_signal, stack,
            stack_size, tls, set_tid, set_tid_size, cgroup; } args = {0};
        args.flags = 0x200000000UL; args.exit_signal = 17;
        args.cgroup = call3(2, (word)"/sys/fs/cgroup", 0x10000, 0);
        print_result("GINUX_FIXTURE: snapshot-collision=", call3(435, (word)&args, sizeof args, 0));
        print_result("GINUX_FIXTURE: collision-input=", args.flags == 0x200000000UL);
        const volatile unsigned char *page = (void *)0x600000000000UL;
        int intact = page[0] == 0x5a;
        for (int i = 1; i < 4096; ++i) if (page[i] != 0) intact = 0;
        print_result("GINUX_FIXTURE: collision-mapping=", intact);
        return 0;
    }
#endif
    case 'h': {
        /* PIDFD_GET_INFO (Linux 6.13) would report the child's host pid and
         * credentials; the 6.12 ABI personality has no such ioctl. */
        word info[8] = {1 /* PIDFD_INFO_PID */};
        int status = 0;
        long pid = call3(57, 0, 0, 0);
        if (pid == 0) return 0;
        long pidfd = call3(434, pid, 0, 0);
        print_result("GINUX_FIXTURE: pidfd-open-ok=", pidfd >= 0);
        print_result("GINUX_FIXTURE: pidfd-info=", call3(16, pidfd, 0xc040ff0b, (word)info));
        print_result("GINUX_FIXTURE: pidfd-info-high=", call3(16, pidfd, 0xfeed0000c008ff0bUL, (word)info));
        print_result("GINUX_FIXTURE: pidfd-info-invalid=", call3(16, -1, 0xc080ff0b, 0));
        print_result("GINUX_FIXTURE: unrelated-ioctl=", call3(16, -1, 0x5401, 0));
        print_result("GINUX_FIXTURE: wait-ok=", call4(61, pid, (word)&status, 0, 0) == pid);
        return 0;
    }
    case 'm': {
        /* Children reaped by waitid release their process slots: more children
         * than the native process table holds, one at a time. A WNOWAIT peek
         * first must leave the child to be reaped. */
        struct { int signo, error, code, pad, pid, uid, status, rest[25]; } info = {0};
        long reaped = 0;
        long pid = call3(57, 0, 0, 0);
        if (pid == 0) return 0;
        print_result("GINUX_FIXTURE: waitid-peek=", call5(247, 1, pid, (word)&info, 0x01000004, 0));
        print_result("GINUX_FIXTURE: waitid-after-peek=", call5(247, 1, pid, (word)&info, 4, 0));
        for (int round = 0; round < 200; ++round) {
            pid = call3(57, 0, 0, 0);
            if (pid == 0) return 0;
            if (pid < 0 || call5(247, 1, pid, (word)&info, 4, 0) != 0) break;
            ++reaped;
        }
        print_result("GINUX_FIXTURE: waitid-reaped=", reaped);
        return 0;
    }
    case 'n': {
        int status = 0, fds[2];
        struct { int signo, error, code, pad, pid, uid, status, rest[25]; } info = {0};
        if (call3(293, (word)fds, 0, 0) < 0) return 83;
        long pid = call3(57, 0, 0, 0);
        if (pid == 0) { char go; call3(0, fds[0], (word)&go, 1); return 7; }
        print_result("GINUX_FIXTURE: null-nohang=", call5(247, 1, pid, 0, 5, 0));
        call3(1, fds[1], (word)"g", 1);
        word selected = pid;
        long result;
        register word r10 __asm__("r10") = 0x01000004;
        register word r8 __asm__("r8") = 0;
        __asm__ volatile("syscall" : "=a"(result), "+S"(selected)
                         : "a"(247L), "D"(1L), "d"(0L), "r"(r10), "r"(r8)
                         : "rcx", "r11", "memory");
        print_result("GINUX_FIXTURE: null-peek=", result);
        print_result("GINUX_FIXTURE: null-selector-preserved=", selected == (word)pid);
        print_result("GINUX_FIXTURE: null-after-peek=", call5(247, 1, pid, 0, 4, 0));
        print_result("GINUX_FIXTURE: null-rewait=", call4(61, pid, (word)&status, 0, 0));
        pid = call3(57, 0, 0, 0);
        if (pid == 0) return 7;
        print_result("GINUX_FIXTURE: null-invalid-options=", call5(247, 1, pid, 0, 0x84, 0));
        print_result("GINUX_FIXTURE: null-rusage-fault=", call5(247, 1, pid, 0, 4, 1));
        print_result("GINUX_FIXTURE: fault-rewait=", call4(61, pid, (word)&status, 0, 0));
        long reaped = 0;
        for (int round = 0; round < 800; ++round) {
            pid = call3(57, 0, 0, 0);
            if (pid == 0) return 7;
            long pidfd = round % 3 == 2 ? call3(434, pid, 0, 0) : -1;
            long which = round % 3 == 0 ? 1 : round % 3 == 1 ? 0 : 3;
            long selected = which == 1 ? pid : which == 3 ? pidfd : 0;
            if (round % 20 == 0 && call5(247, which, selected, (word)&info, 0x01000004, 0) != 0) return 84;
            word usage[18] = {0};
            if (pid < 0 || call5(247, which, selected, 0, 4, (word)usage) != 0) break;
            if (pidfd >= 0) call3(3, pidfd, 0, 0);
            ++reaped;
        }
        print_result("GINUX_FIXTURE: null-reaped=", reaped);
        return 0;
    }
    case 'j': {
        /* Translated pid selectors: kill and pidfd_open leave the caller's
         * virtual pid in RDI, as the syscall ABI preserves it, and a wait4
         * that an SA_RESTART handler interrupts selects the same child when
         * the kernel restarts it. */
        struct kernel_sigaction {
            word handler, flags, restorer, mask;
        } action = {(word)restart_handler, 0x14000000 /* SA_RESTORER | SA_RESTART */,
                    (word)sigchld_restorer, 0};
        int fds[2], status = 0;
        long self = call3(39, 0, 0, 0), result;
        word selected = self;
        __asm__ volatile("syscall" : "=a"(result), "+D"(selected)
                         : "a"(62L), "S"(0L)
                         : "rcx", "r11", "memory");
        print_result("GINUX_FIXTURE: kill-self=", result);
        print_result("GINUX_FIXTURE: kill-selector-preserved=", selected == (word)self);
        selected = self;
        __asm__ volatile("syscall" : "=a"(result), "+D"(selected)
                         : "a"(434L), "S"(0L)
                         : "rcx", "r11", "memory");
        print_result("GINUX_FIXTURE: pidfd-open-ok=", result >= 0);
        print_result("GINUX_FIXTURE: pidfd-selector-preserved=", selected == (word)self);
        if (call4(293, (word)fds, 0, 0, 0) < 0) return 82;
        if (call4(13, 10, (word)&action, 0, 8) != 0) return 83;
        long slow = call3(57, 0, 0, 0);
        if (slow == 0) {
            char go;
            call3(0, fds[0], (word)&go, 1);
            return 7;
        }
        long helper = call3(57, 0, 0, 0);
        if (helper == 0) {
            /* Interrupt the parent's wait repeatedly before the slow child
             * may exit. */
            for (int round = 0; round < 20; ++round) {
                call3(7, 0, 0, 10);
                call3(62, self, 10, 0);
            }
            call3(1, fds[1], (word)"g", 1);
            return 0;
        }
        long waited = call4(61, slow, (word)&status, 0, 0);
        print_result("GINUX_FIXTURE: restarted-wait=", waited == slow);
        print_result("GINUX_FIXTURE: child-status=", (status >> 8) & 0xff);
        print_result("GINUX_FIXTURE: signal-handled=", restart_signals > 0);
        print_result("GINUX_FIXTURE: helper-wait=", call4(61, helper, (word)&status, 0, 0) == helper);
        return 0;
    }
    case '(': {
        /* nanosleep, which musl's sleep uses: it lasts as long as asked, a
         * handled signal ends it with the time that is left, and an ignored
         * one, which still stops a traced task, does not. */
        struct { word handler, flags, restorer, mask; } action = {
            (word)restart_handler, 0x04000000 /* SA_RESTORER */, (word)sigchld_restorer, 0},
            ignore = {1 /* SIG_IGN */, 0x04000000, (word)sigchld_restorer, 0};
        const word moment[2] = {0, 50000000};
        word before[2], after[2], rest[2] = {0, 0};
        word request[2] = {0, 200000000};
        int status = 0;
        call3(228, 1, (word)before, 0);
        long result = call3(35, (word)request, 0, 0);
        call3(228, 1, (word)after, 0);
        long slept = (long)(after[0] - before[0]) * 1000
                   + ((long)after[1] - (long)before[1]) / 1000000;
        print_result("GINUX_FIXTURE: nanosleep=", result);
        print_result("GINUX_FIXTURE: nanosleep-lasted=", slept >= 199 && slept < 5000);
        if (call4(13, 10, (word)&action, 0, 8) != 0 || call4(13, 12, (word)&ignore, 0, 8) != 0)
            return 84;
        long me = call3(39, 0, 0, 0), child = call3(57, 0, 0, 0);
        if (child == 0) {
            call4(230, 1, 0, (word)moment, 0);
            call3(62, me, 10, 0);
            return 0;
        }
        request[0] = 3;
        request[1] = 0;
        result = call3(35, (word)request, (word)rest, 0);
        print_result("GINUX_FIXTURE: nanosleep-handled=", result);
        print_result("GINUX_FIXTURE: nanosleep-handler-ran=", restart_signals);
        print_result("GINUX_FIXTURE: nanosleep-rest=", rest[0] < 3 && (rest[0] || rest[1]));
        call4(61, child, (word)&status, 0, 0);
        /* Two interruptions: an ignored SIGUSR2 and the child's SIGCHLD. */
        child = call3(57, 0, 0, 0);
        if (child == 0) {
            call4(230, 1, 0, (word)moment, 0);
            call3(62, me, 12, 0);
            call4(230, 1, 0, (word)moment, 0);
            return 0;
        }
        request[0] = 0;
        request[1] = 500000000;
        call3(228, 1, (word)before, 0);
        result = call3(35, (word)request, (word)rest, 0);
        call3(228, 1, (word)after, 0);
        slept = (long)(after[0] - before[0]) * 1000 + ((long)after[1] - (long)before[1]) / 1000000;
        print_result("GINUX_FIXTURE: nanosleep-ignored=", result);
        print_result("GINUX_FIXTURE: nanosleep-continued=", slept >= 499 && slept < 5000);
        call4(61, child, (word)&status, 0, 0);
        request[1] = 1000000000;
        print_result("GINUX_FIXTURE: nanosleep-invalid=", call3(35, (word)request, 0, 0));
        print_result("GINUX_FIXTURE: nanosleep-pointer=", call3(35, 8, 0, 0));
        return 0;
    }
    case '%': {
        /* Each timed call below is interrupted by a child's exit and
         * continues to its timeout: poll, ppoll (which Linux restarts as
         * itself) and clock_nanosleep return 0 and the futex wait
         * ETIMEDOUT; a poll interrupted twice still times
         * out. With a SIGCHLD handler the interrupted poll returns EINTR
         * instead, and restart_syscall right after it, like restart_syscall
         * on its own, stays unknown to the contract: ENOSYS. */
        static const word sleep_for[2] = {1, 0};
        static const word futex_timeout[2] = {1, 0};
        static int futex_word = 0;
        int fds[2] = {-1, -1}, status = 0;
        print_result("GINUX_FIXTURE: restart-bare=", call3(219, 0, 0, 0));
        if (call3(293, (word)fds, 0, 0) != 0) return 82;
        int pollfd[2] = {fds[0], 1 /* events POLLIN, revents 0 */};
        print_result("GINUX_FIXTURE: restart-poll=",
                     while_children_exit(1, 7, (word)pollfd, 1, 1000, 0));
        word ppoll_timeout[2] = {1, 0};
        print_result("GINUX_FIXTURE: restart-ppoll=",
                     while_children_exit(1, 271, (word)pollfd, 1, (word)ppoll_timeout, 0));
        print_result("GINUX_FIXTURE: restart-clock-nanosleep=",
                     while_children_exit(1, 230, 1 /* CLOCK_MONOTONIC */, 0, (word)sleep_for, 0));
        print_result("GINUX_FIXTURE: restart-futex=",
                     while_children_exit(1, 202, (word)&futex_word, 128 /* FUTEX_WAIT_PRIVATE */,
                                         0, (word)futex_timeout));
        print_result("GINUX_FIXTURE: restart-poll-twice=",
                     while_children_exit(2, 7, (word)pollfd, 1, 1000, 0));
        struct { word handler, flags, restorer, mask; } action = {
            (word)restart_handler, 0x04000000 /* SA_RESTORER */, (word)sigchld_restorer, 0};
        print_result("GINUX_FIXTURE: restart-handler-installed=",
                     call4(13, 17 /* SIGCHLD */, (word)&action, 0, 8));
        /* restart_syscall right after the handled interruption, with no
         * other call between: the handler's rt_sigreturn ended any
         * continuation (Linux itself answers EINTR). */
        long child = call3(57, 0, 0, 0);
        if (child == 0) {
            static const word delay[2] = {0, 50000000};
            call4(230, 1 /* CLOCK_MONOTONIC */, 0, (word)delay, 0);
            call3(231, 0, 0, 0);
        }
        long handled_poll = call4(7, (word)pollfd, 1, 1000, 0);
        long handled_bare = call3(219, 0, 0, 0);
        call4(61, child, (word)&status, 0, 0);
        print_result("GINUX_FIXTURE: restart-handled-poll=", handled_poll);
        print_result("GINUX_FIXTURE: restart-handled-bare=", handled_bare);
        print_result("GINUX_FIXTURE: restart-handler-ran=", restart_signals > 0);
        print_result("GINUX_FIXTURE: restart-bare-after=", call3(219, 0, 0, 0));
        return 0;
    }
    case 'e': {
        /* A receiver can consume SCM_CREDENTIALS after waitid has reaped the
         * short-lived sender. The queued identity must stay virtual. */
        struct iovec { void *base; word length; };
        struct message {
            void *name; unsigned name_length, name_padding;
            struct iovec *iov; word iov_count;
            void *control; word control_length;
            unsigned flags, flags_padding;
        };
        struct credentials { int pid; unsigned uid, gid; };
        struct control_header { word length; int level, type; };
        int fds[2] = {-1, -1}, enabled = 1;
        char payload = 0;
        word control[8] = {0};
        struct iovec iov = {&payload, 1};
        struct message message = {0, 0, 0, &iov, 1, control, sizeof control, 0, 0};
        struct { int signo, error, code, pad, pid, uid, status, rest[25]; } info = {0};
        if (call4(53, 1, 2, 0, (word)fds) < 0
            || call5(54, fds[0], 1, 16, (word)&enabled, sizeof enabled) < 0) return 85;
        long pid = call3(57, 0, 0, 0);
        if (pid == 0) {
            call3(1, fds[1], (word)"x", 1);
            call3(231, 0, 0, 0);
            return 86;
        }
        long waited = call5(247, 1, pid, (word)&info, 4, 0);
        long received = call3(47, fds[0], (word)&message, 0);
        struct control_header *header = (void *)control;
        struct credentials *credentials = (void *)(header + 1);
        print_result("GINUX_FIXTURE: credential-wait=", waited);
        print_result("GINUX_FIXTURE: credential-recv=", received);
        print_result("GINUX_FIXTURE: credential-pid=",
                     header->length >= 28 && header->level == 1 && header->type == 2
                     && credentials->pid == pid);
        print_result("GINUX_FIXTURE: credential-uid=", credentials->uid == 0);
        print_result("GINUX_FIXTURE: credential-gid=", credentials->gid == 0);
        return 0;
    }
    case 'z': {
        word selected = 0xfeed000000000007UL;
        long result;
        register word r10 __asm__("r10") = 4;
        register word r8 __asm__("r8") = 0;
        __asm__ volatile("syscall" : "=a"(result), "+S"(selected)
                         : "a"(247L), "D"(1L), "d"(0L), "r"(r10), "r"(r8)
                         : "rcx", "r11", "memory");
        print_result("GINUX_FIXTURE: denied-waitid=", result);
        print_result("GINUX_FIXTURE: denied-selector-preserved=", selected == 0xfeed000000000007UL);
        return 0;
    }
    case 'l': {
        /* mkdir in the virtual cgroup tree creates the interface files a
         * service manager attaches through, and stays inside the instance
         * root even through a symlink in the tree. */
        long made = call3(83, (word)"/sys/fs/cgroup/ginux-test.slice", 0755, 0);
        long procs = call4(257, (word)-100, (word)"/sys/fs/cgroup/ginux-test.slice/cgroup.procs",
                           1 /* O_WRONLY */, 0);
        print_result("GINUX_FIXTURE: mkdir=", made);
        print_result("GINUX_FIXTURE: procs-open-ok=", procs >= 0);
        print_result("GINUX_FIXTURE: procs-write=", procs >= 0 ? call3(1, procs, (word)"0\n", 2) : procs);
        print_result("GINUX_FIXTURE: mkdir-again=",
                     call3(83, (word)"/sys/fs/cgroup/ginux-test.slice", 0755, 0));
        print_result("GINUX_FIXTURE: mkdirat=",
                     call4(258, -100, (word)"/sys/fs/cgroup/at.slice", 0755, 0));
        long dir = call3(2, (word)"/sys/fs/cgroup/ginux-test.slice", 0x10000, 0);
        print_result("GINUX_FIXTURE: mkdirat-relative=",
                     call4(258, dir, (word)"child.slice", 0755, 0));
        print_result("GINUX_FIXTURE: events-open-ok=",
                     call3(2, (word)"/sys/fs/cgroup/ginux-test.slice/cgroup.events", 0, 0) >= 0);
        print_result("GINUX_FIXTURE: kill-open-ok=",
                     call3(2, (word)"/sys/fs/cgroup/ginux-test.slice/cgroup.kill", 1, 0) >= 0);
        print_result("GINUX_FIXTURE: mkdir-via-symlink=",
                     call3(83, (word)"/sys/fs/cgroup/escape/ginux-cgroup-escape-check", 0755, 0));
        return 0;
    }
    case 'L': {
        /* Console descriptor tracking follows the host descriptor table.
         * The exec at the end runs this scenario again with "after-exec". */
        const char *expected = "after-exec", *argument = stack[0] > 1 ? (const char *)stack[2] : "";
        while (*expected && *argument == *expected) ++argument, ++expected;
        if (*expected == 0 && *argument == 0) {
            /* After the exec below: the scenario descriptor reused the
             * number of the close-on-exec open of the console and is a plain
             * file, the close-on-exec copies 30-32, 36-37 and 42 are gone, and
             * 33-35 and 38 are still the console. */
            print_result("GINUX_FIXTURE: exec-reused-console=", tracked_as_console(fd));
            print_result("GINUX_FIXTURE: exec-write-reused=", call3(1, fd, (word)"L\n", 2));
            print_result("GINUX_FIXTURE: exec-dropped-console=",
                         tracked_as_console(30) + tracked_as_console(31) + tracked_as_console(32)
                         + tracked_as_console(36) + tracked_as_console(37) + tracked_as_console(42));
            print_result("GINUX_FIXTURE: exec-kept-console=",
                         tracked_as_console(33) + tracked_as_console(34) + tracked_as_console(35)
                         + tracked_as_console(38));
            return 0;
        }
        struct { word flags, pidfd, child_tid, parent_tid, exit_signal, stack,
            stack_size, tls, set_tid, set_tid_size, cgroup; } args = {0};
        int status = 0;
        /* The protected console descriptor survives close, which is only
         * emulated. */
        call3(3, 241, 0, 0);
        print_result("GINUX_FIXTURE: protected-close-console=", tracked_as_console(241));
        long console = call3(2, (word)"/dev/console", 1 /* O_WRONLY */, 0);
        print_result("GINUX_FIXTURE: console-open-ok=", console >= 0);
        /* The kernel reads a descriptor argument as 32 bits. */
        long high = call3(32, (1UL << 32) | (word)console, 0, 0);
        print_result("GINUX_FIXTURE: high-bits-dup-console=", tracked_as_console(high));
        call3(3, high, 0, 0);
        /* A CLONE_FILES child shares the table: its duplicate is the
         * parent's console descriptor too. */
        long pid = call5(56, 0x400 /* CLONE_FILES */ | 17, 0, 0, 0, 0);
        if (pid == 0) call3(231, call3(32, console, 0, 0), 0, 0);
        long shared = pid > 0 && call4(61, pid, (word)&status, 0, 0) == pid ? (status >> 8) & 0xff : -1;
        print_result("GINUX_FIXTURE: shared-dup-console=", tracked_as_console(shared));
        /* A console descriptor it closes and reuses for a file is not. */
        long copy = call3(32, console, 0, 0);
        args.flags = 0x400; args.exit_signal = 17;
        pid = call3(435, (word)&args, sizeof args, 0);
        if (pid == 0) {
            call3(3, copy, 0, 0);
            call3(231, call3(2, (word)"/scenario", 0, 0) == copy, 0, 0);
        }
        print_result("GINUX_FIXTURE: shared-reuse-same-number=",
                     pid > 0 && call4(61, pid, (word)&status, 0, 0) == pid && status == 256);
        print_result("GINUX_FIXTURE: shared-reuse-console=", tracked_as_console(copy));
        /* Without CLONE_FILES the child closes only its own copy. */
        long kept = call3(32, console, 0, 0);
        pid = call3(57, 0, 0, 0);
        if (pid == 0) call3(231, call3(3, kept, 0, 0), 0, 0);
        if (pid > 0) call4(61, pid, (word)&status, 0, 0);
        print_result("GINUX_FIXTURE: private-close-console=", tracked_as_console(kept));
        /* A thread shares the table as well, and its open of the console is
         * the latest open for the other threads too. */
        volatile long threaded = -1000, opened = -1000;
        word thread_stack = call6(9, 0, 16384, 3, 0x22, -1, 0);
        const word thread = 0x50f00; /* VM|FS|FILES|SIGHAND|THREAD|SYSVSEM */
        if (native_thread_call(thread, thread_stack + 16384, 32, console, 0, &threaded) > 0)
            while (threaded == -1000) call3(24, 0, 0, 0);
        print_result("GINUX_FIXTURE: thread-dup-console=", tracked_as_console(threaded));
        if (native_thread_call(thread, thread_stack + 16384, 2, (word)"/dev/console", 1,
                               &opened) > 0)
            while (opened == -1000) call3(24, 0, 0, 0);
        print_result("GINUX_FIXTURE: write-thread-open=", call3(1, opened, (word)"L\n", 2));
        /* dup2 and dup3 of a file over a console copy replace it. */
        call3(72, console, 0, 39);
        call3(33, fd, 39, 0);
        call3(72, console, 0, 40);
        call3(292, fd, 40, 0x80000);
        print_result("GINUX_FIXTURE: overwritten-console=",
                     tracked_as_console(39) + tracked_as_console(40));
        /* close_range without flags closes. */
        call3(72, console, 0, 41);
        call3(436, 41, 41, 0);
        print_result("GINUX_FIXTURE: closed-range-console=", tracked_as_console(41));
        call3(3, console, 0, 0);
        call3(3, shared, 0, 0);
        call3(3, copy, 0, 0);
        call3(3, kept, 0, 0);
        call3(3, threaded, 0, 0);
        call3(3, opened, 0, 0);
        /* Exec closes the close-on-exec descriptors, however they got the
         * flag, and keeps the rest. The open itself must give the kernel
         * descriptor the flag and leave the caller's arguments in place. */
        word path = (word)"/dev/console", flags = 1 | 0x80000 /* O_CLOEXEC */, mode = 0;
        __asm__ volatile("syscall" : "=a"(console), "+D"(path), "+S"(flags), "+d"(mode)
                         : "a"(2L)
                         : "rcx", "r11", "memory");
        print_result("GINUX_FIXTURE: console-cloexec=", call3(72, console, 1 /* F_GETFD */, 0));
        print_result("GINUX_FIXTURE: open-arguments-kept=",
                     path == (word)"/dev/console" && flags == (1 | 0x80000) && mode == 0);
        call3(292, console, 30, 0x80000);
        call3(72, console, 1030 /* F_DUPFD_CLOEXEC */, 31);
        call3(72, call3(72, console, 0 /* F_DUPFD */, 32), 2 /* F_SETFD */, 1 /* FD_CLOEXEC */);
        call3(72, console, 0, 33);
        call3(33, console, 34, 0);
        call3(72, call3(72, console, 1030, 35), 2, 0);
        call3(16, call3(72, console, 0, 36), 0x5451 /* FIOCLEX */, 0);
        call3(72, console, 0, 37);
        call3(436, 37, 37, 4 /* CLOSE_RANGE_CLOEXEC */);
        print_result("GINUX_FIXTURE: cloexec-range-console=", tracked_as_console(37));
        call3(292, console, 38, 0x80000);
        call3(16, 38, 0x5450 /* FIONCLEX */, 0);
        call3(72, console, 1030, 42);
        call3(33, 42, 42, 0); /* dup2 onto itself keeps close-on-exec */
        word exec_argv[] = {(word)"/usr/bin/bash", (word)"after-exec", 0}, exec_env[] = {0};
        print_result("GINUX_FIXTURE: exec=",
                     call3(59, (word)"/usr/bin/bash", (word)exec_argv, (word)exec_env));
        return 0;
    }
    case 'F': {
        if (scenario[1] == '1') {
            /* `pipe` (22) is the legacy spelling of `pipe2` (293): the one
             * argument is the int[2] destination and there are no flags. The
             * supervisor must mediate it as the same task pipe, so the pair
             * carries data, is tracked for close, and starts without
             * close-on-exec whatever stale value rsi holds (the O_CLOEXEC bit
             * is deliberately set in it). */
            int fds[2] = {-1, -1};
            char buffer[8] = {0};
            const char payload[] = "legacy";
            long created = call3(22, (word)fds, 0xdeadbeef /* not a flags word */, 0);
            long flags = created == 0
                         ? call3(72, fds[0], 1 /* F_GETFD */, 0)
                               | call3(72, fds[1], 1, 0)
                         : -1;
            long wrote = created == 0 ? call3(1, fds[1], (word)payload, 6) : created;
            long read = wrote == 6 ? call3(0, fds[0], (word)buffer, sizeof buffer) : wrote;
            long matched = read == 6;
            for (word at = 0; matched && at < 6; ++at)
                matched = buffer[at] == payload[at];
            long closed = created == 0
                          && call3(3, fds[0], 0, 0) == 0
                          && call3(3, fds[1], 0, 0) == 0
                          && call3(72, fds[0], 1 /* F_GETFD */, 0) == -9
                          && call3(72, fds[1], 1, 0) == -9;
            print_result("GINUX_FIXTURE: pipe=", created);
            print_result("GINUX_FIXTURE: pipe-fds=",
                         created == 0 && fds[0] >= 0 && fds[1] >= 0 && fds[0] != fds[1]);
            print_result("GINUX_FIXTURE: pipe-flags=", flags);
            print_result("GINUX_FIXTURE: pipe-write=", wrote);
            print_result("GINUX_FIXTURE: pipe-read=", read);
            print_result("GINUX_FIXTURE: pipe-data=", matched);
            print_result("GINUX_FIXTURE: pipe-close=", closed);
            return 0;
        }
        /* Pipe descriptor tracking follows the host descriptor table: a
         * pipe a CLONE_FILES child closes is closed for its creator too, a
         * file duplicated over a pipe end replaces it, a pipe end duplicated
         * onto itself stays one, and exec drops the
         * close-on-exec pipes. Many more pipes than are open at once run
         * through it. The exec at the end runs this scenario again with
         * "after-exec". */
        int fds[2] = {-1, -1};
        const char *expected = "after-exec", *argument = stack[0] > 1 ? (const char *)stack[2] : "";
        while (*expected && *argument == *expected) ++argument, ++expected;
        if (*expected == 0 && *argument == 0) {
            /* The scenario open reused the number of a close-on-exec pipe
             * end, and closing it is not a pipe close. */
            int kept[8];
            long made = 0;
            while (made < 8 && call3(293, (word)&kept[made], 0, 0) == 0) made += 2;
            print_result("GINUX_FIXTURE: exec-pipes=", made);
            for (long index = 0; index < made; ++index) call3(3, kept[index], 0, 0);
            print_result("GINUX_FIXTURE: exec-reused-close=", call3(3, fd, 0, 0));
            return 0;
        }
        int status = 0;
        long released = 0;
        for (int round = 0; round < 16; ++round) {
            if (call3(293, (word)fds, 0x80000 /* O_CLOEXEC */, 0) != 0) break;
            long pid = call5(56, 0x400 /* CLONE_FILES */ | 17, 0, 0, 0, 0);
            if (pid == 0) call3(231, call3(3, fds[0], 0, 0) | call3(3, fds[1], 0, 0), 0, 0);
            if (pid < 0 || call4(61, pid, (word)&status, 0, 0) != pid || status != 0
                || call3(72, fds[0], 1 /* F_GETFD */, 0) != -9
                || call3(72, fds[1], 1, 0) != -9) break;
            ++released;
        }
        print_result("GINUX_FIXTURE: shared-close-released=", released);
        if (call3(293, (word)fds, 0, 0) != 0) return 82;
        print_result("GINUX_FIXTURE: dup2-over-pipe=", call3(33, fd, fds[0], 0) == fds[0]);
        /* dup2 onto itself leaves the write end a pipe end. */
        print_result("GINUX_FIXTURE: dup2-self-pipe=", call3(33, fds[1], fds[1], 0) == fds[1]);
        call3(3, fds[0], 0, 0);
        call3(3, fds[1], 0, 0);
        for (int round = 0; round < 3; ++round)
            if (call3(293, (word)fds, 0x80000, 0) != 0) return 83;
        word exec_argv[] = {(word)"/usr/bin/bash", (word)"after-exec", 0}, exec_env[] = {0};
        print_result("GINUX_FIXTURE: exec=",
                     call3(59, (word)"/usr/bin/bash", (word)exec_argv, (word)exec_env));
        return 0;
    }
    case '8': {
        /* scripts/test-native-supervision.py denies writes below
         * /tmp/long-denied and makes six 100-byte directories below it and
         * below /tmp/long-allowed, so each path here is over 600 bytes. A
         * long write path, given whole or relative to a long cwd, is judged
         * by the write-deny list like a short one. */
        static char allowed[720], denied[720];
        char *const paths[2] = {allowed, denied};
        const char *const bases[2] = {"/tmp/long-allowed", "/tmp/long-denied"};
        word ends[2] = {0, 0};
        for (int which = 0; which < 2; ++which) {
            word at = 0;
            for (const char *base = bases[which]; *base; ++base) paths[which][at++] = *base;
            for (int level = 0; level < 6; ++level) {
                paths[which][at++] = '/';
                for (int count = 0; count < 100; ++count) paths[which][at++] = 'n';
            }
            paths[which][at] = 0;
            ends[which] = at;
        }
        for (const char *leaf = "/made"; *leaf; ++leaf) allowed[ends[0]++] = *leaf;
        print_result("GINUX_FIXTURE: long-mkdir=", call3(83, (word)allowed, 0700, 0));
        long cwd = call3(80, (word)allowed, 0, 0);
        for (const char *leaf = "/file"; *leaf; ++leaf) allowed[ends[0]++] = *leaf;
        for (const char *leaf = "/file"; *leaf; ++leaf) denied[ends[1]++] = *leaf;
        long file = call3(2, (word)allowed, 0x41 /* O_WRONLY|O_CREAT */, 0600);
        print_result("GINUX_FIXTURE: long-allowed-write=", file < 0 ? file : 1);
        print_result("GINUX_FIXTURE: long-denied-write=",
                     call3(2, (word)denied, 0x41, 0600));
        file = cwd < 0 ? cwd : call3(2, (word)"relative", 0x41, 0600);
        print_result("GINUX_FIXTURE: long-relative-write=", file < 0 ? file : 1);
        return 0;
    }
    case 'M': {
        /* stdout is a regular file whose conflicting host-process lock is
         * released after this test observes the sibling waiting. */
        struct {
            short type, whence;
            long start, length;
            int pid;
        } lock = {0 /* F_RDLCK */, 0 /* SEEK_SET */, 0, 1, 0};
        const word thread = 0x50f00; /* VM|FS|FILES|SIGHAND|THREAD|SYSVSEM */
        word first_stack = call6(9, 0, 16384, 3, 0x22, -1, 0);
        word second_stack = call6(9, 0, 16384, 3, 0x22, -1, 0);
        long console = call3(2, (word)"/dev/console", 1 /* O_WRONLY */, 0);
        long first = native_gated_fcntl(thread, first_stack + 16384, &lock);
        long second = native_gated_dup(thread, second_stack + 16384, console);
        print_result("GINUX_FIXTURE: barrier-threads=", first > 0 && second > 0);
        print_result("GINUX_FIXTURE: barrier-start=", 1);
        descriptor_mutation_start = 1;
        while (!descriptor_mutation_entered) __asm__ volatile("pause");
        /* Give the first thread time to reach the blocked host fcntl before
         * the sibling reaches its seccomp stop. */
        for (volatile word spin = 0; spin < 1000000; ++spin) __asm__ volatile("pause");
        descriptor_sibling_start = 1;
        while (!descriptor_sibling_entered) __asm__ volatile("pause");
        for (volatile word spin = 0; spin < 10000000; ++spin) __asm__ volatile("pause");
        print_result("GINUX_FIXTURE: sibling-deferred=", descriptor_sibling_result == -1000);
        while (descriptor_mutation_result == -1000 || descriptor_sibling_result == -1000)
            __asm__ volatile("pause");
        print_result("GINUX_FIXTURE: mutation-result=", descriptor_mutation_result);
        print_result("GINUX_FIXTURE: sibling-console=",
                     tracked_as_console(descriptor_sibling_result));
        return 0;
    }
    case 'G': {
        /* scripts/test-native-close-range-gap.py releases a CLONE_FILES
         * thread's dup2 into 260 while Ginux sets up the upper part of a
         * close_range from 3 to 300 and has Ginux take that dup2's stop
         * first. The two parts are one table mutation, so the dup2 runs
         * after the whole call and its 260 stays open. */
        const word thread = 0x50f00; /* VM|FS|FILES|SIGHAND|THREAD|SYSVSEM */
        word stack = call6(9, 0, 16384, 3, 0x22, -1, 0);
        long gate_fd = call3(2, (word)"/gap", 0 /* O_RDONLY */, 0);
        if (gate_fd < 0) return 84;
        long gate = call6(9, 0, 4096, 1 /* PROT_READ */, 1 /* MAP_SHARED */, gate_fd, 0);
        if (gate < 0 || call3(72, fd, 0 /* F_DUPFD */, 250) != 250
            || call3(72, fd, 0, 301) != 301) return 83;
        if (native_gap_dup2(thread, stack + 16384, (const volatile char *)gate, 301, 260) <= 0)
            return 85;
        while (!descriptor_gap_ready) __asm__ volatile("pause");
        long result = call3(436, 3, 300, 0);
        while (descriptor_gap_result == -1000) __asm__ volatile("pause");
        print_result("GINUX_FIXTURE: gap-close-range=", result);
        print_result("GINUX_FIXTURE: gap-dup2=", descriptor_gap_result);
        print_result("GINUX_FIXTURE: gap-closed=",
                     call3(72, 250, 1 /* F_GETFD */, 0) == -9 && call3(72, 301, 1, 0) == 0
                     && call3(72, 240, 1, 0) == 0 && call3(72, 241, 1, 0) == 0);
        print_result("GINUX_FIXTURE: gap-dup2-open=", call3(72, 260, 1, 0));
        return 0;
    }
    case 'P': {
        /* Nothing the workload calls closes, replaces or marks close-on-exec
         * the protected null and console descriptors, with descriptor
         * arguments read as the kernel reads them, as 32 bits. */
        const word high = 1UL << 32;
        int status = 0;
#define PROTECTED_STEP(name, number, a, b, c) \
        protected_step("GINUX_FIXTURE: " name "=", "GINUX_FIXTURE: " name "-intact=", 0, \
                       number, a, b, c)
#define PROTECTED_RANGE_STEP(name, a, b, c) \
        protected_step("GINUX_FIXTURE: " name "=", "GINUX_FIXTURE: " name "-intact=", \
                       (const char *const[]){"GINUX_FIXTURE: " name "-fd-239=", \
                                             "GINUX_FIXTURE: " name "-fd-242=", \
                                             "GINUX_FIXTURE: " name "-fd-250=", \
                                             "GINUX_FIXTURE: " name "-fd-300=", \
                                             "GINUX_FIXTURE: " name "-fd-301=", \
                                             "GINUX_FIXTURE: " name "-console-250="}, \
                       436, a, b, c)
        PROTECTED_STEP("close-high-console", 3, high | 241, 0, 0);
        PROTECTED_STEP("close-high-null", 3, high | 240, 0, 0);
        PROTECTED_STEP("dup2-console", 33, fd, 241, 0);
        PROTECTED_STEP("dup2-high-console", 33, fd, high | 241, 0);
        PROTECTED_STEP("dup2-console-self", 33, 241, 241, 0);
        PROTECTED_STEP("dup3-null", 292, fd, 240, 0x80000 /* O_CLOEXEC */);
        PROTECTED_STEP("dup3-high-console", 292, fd, high | 241, 0);
        /* As on Linux, a closed source fails first. */
        PROTECTED_STEP("dup2-closed-console", 33, 200, 241, 0);
        PROTECTED_STEP("dup3-closed-null", 292, 200, 240, 0);
        PROTECTED_STEP("setfd-console", 72, 241, 2 /* F_SETFD */, 1 /* FD_CLOEXEC */);
        PROTECTED_STEP("setfd-high-null", 72, high | 240, high | 2, 1);
        PROTECTED_STEP("fioclex-console", 16, 241, 0x5451 /* FIOCLEX */, 0);
        PROTECTED_STEP("fioclex-high-null", 16, high | 240, 0x5451, 0);
        PROTECTED_STEP("fionclex-console", 16, 241, 0x5450 /* FIONCLEX */, 0);
        PROTECTED_STEP("console-range", 436, 241, 241, 0);
        /* A range the kernel rejects closes nothing either. */
        PROTECTED_STEP("inverted-high-range", 436, 3, high | 2, 0);
        /* A range from a protected descriptor still closes, or marks, the
         * workload's descriptors above them. One from below that goes past
         * them closes, or marks, the workload's descriptors on both sides,
         * with any flags, from 239 to 242 and up to its last descriptor but
         * not past it; the console copy at 250 leaves Ginux's console view
         * when it is closed. */
        long console = call3(2, (word)"/dev/console", 1 /* O_WRONLY */, 0);
        print_result("GINUX_FIXTURE: fd-239=", call3(72, fd, 0 /* F_DUPFD */, 239));
        print_result("GINUX_FIXTURE: fd-242=", call3(72, fd, 0, 242));
        print_result("GINUX_FIXTURE: fd-250=", call3(33, console, 250, 0));
        print_result("GINUX_FIXTURE: console-250=", tracked_as_console(250));
        print_result("GINUX_FIXTURE: fd-300=", call3(72, fd, 0, 300));
        print_result("GINUX_FIXTURE: fd-301=", call3(72, fd, 0, 301));
        call3(3, console, 0, 0);
        PROTECTED_RANGE_STEP("cloexec-range", 3, ~0U, 4 /* CLOSE_RANGE_CLOEXEC */);
        PROTECTED_RANGE_STEP("high-range", high | 3, ~0U, 0);
        PROTECTED_RANGE_STEP("null-range", 240, 300, 0);
        PROTECTED_RANGE_STEP("null-cloexec-range", 240, 300, 4 /* CLOSE_RANGE_CLOEXEC */);
        PROTECTED_RANGE_STEP("unshare-range", 239, 300, 2 /* CLOSE_RANGE_UNSHARE */);
        PROTECTED_RANGE_STEP("span-range", 3, 300, 0);
        PROTECTED_RANGE_STEP("span-cloexec-range", 3, 300, 4);
        PROTECTED_RANGE_STEP("span-unshare-range", 3, 300, 2);
#undef PROTECTED_RANGE_STEP
#undef PROTECTED_STEP
        /* In a CLONE_FILES child a spanning range with CLOSE_RANGE_UNSHARE
         * closes the child's private copy on both sides of 240-241, and
         * this table's descriptors and console view stay as they were. */
        long sharer = call5(56, 0x400 /* CLONE_FILES */ | 17, 0, 0, 0, 0);
        if (sharer == 0) {
            long result = call3(436, 3, 300, 2 /* CLOSE_RANGE_UNSHARE */);
            call3(231, result == 0 && call3(72, 239, 1, 0) == -9 && call3(72, 242, 1, 0) == -9
                       && call3(72, 250, 1, 0) == -9 && call3(72, 300, 1, 0) == -9
                       && call3(72, 301, 1, 0) == 0 && !tracked_as_console(250)
                       && call3(72, 240, 1, 0) == 0 && call3(72, 241, 1, 0) == 0, 0, 0);
        }
        print_result("GINUX_FIXTURE: span-unshare-files=",
                     sharer > 0 && call4(61, sharer, (word)&status, 0, 0) == sharer
                     && status == 256 && call3(72, 239, 1, 0) == 0
                     && call3(72, 242, 1, 0) == 0 && call3(72, 250, 1, 0) == 0
                     && call3(72, 300, 1, 0) == 0 && call3(72, 301, 1, 0) == 0
                     && tracked_as_console(250));
        /* A range within them still gives a CLONE_FILES child a private
         * table: its open does not appear in this one. */
        long pid = call5(56, 0x400 /* CLONE_FILES */ | 17, 0, 0, 0, 0);
        if (pid == 0) {
            long result = call3(436, 241, 241, 2 /* CLOSE_RANGE_UNSHARE */);
            long opened = call3(2, (word)"/scenario", 0, 0);
            call3(231, result == 0 && call3(72, 241, 1, 0) == 0 ? opened : 255, 0, 0);
        }
        long opened = pid > 0 && call4(61, pid, (word)&status, 0, 0) == pid
                      ? (status >> 8) & 0xff : 255;
        print_result("GINUX_FIXTURE: unshare-console-range=",
                     opened < 255 && call3(72, opened, 1, 0) == -9);
        /* The caller keeps its arguments when Ginux changes the bounds the
         * kernel gets: 239-241 runs as 239-239, 240-241 as an empty range. */
        word first = 239, last = 241, flags = 0;
        long result;
        __asm__ volatile("syscall" : "=a"(result), "+D"(first), "+S"(last), "+d"(flags)
                         : "a"(436L)
                         : "rcx", "r11", "memory");
        print_result("GINUX_FIXTURE: cut-range-arguments-kept=",
                     result == 0 && first == 239 && last == 241 && flags == 0);
        first = 240;
        __asm__ volatile("syscall" : "=a"(result), "+D"(first), "+S"(last), "+d"(flags)
                         : "a"(436L)
                         : "rcx", "r11", "memory");
        print_result("GINUX_FIXTURE: protected-range-arguments-kept=",
                     result == 0 && first == 240 && last == 241 && flags == 0);
        /* 239-300 with CLOSE_RANGE_UNSHARE runs as 239-239 with it and
         * 242-300 without it; the caller sees its own arguments, high bits
         * included, the workload's 242 to 300 closed and 301 open. */
        first = 239;
        last = 300;
        flags = high | 2 /* CLOSE_RANGE_UNSHARE */;
        __asm__ volatile("syscall" : "=a"(result), "+D"(first), "+S"(last), "+d"(flags)
                         : "a"(436L)
                         : "rcx", "r11", "memory");
        print_result("GINUX_FIXTURE: span-range-arguments-kept=",
                     result == 0 && first == 239 && last == 300 && flags == (high | 2)
                     && call3(72, 242, 1, 0) == -9 && call3(72, 250, 1, 0) == -9
                     && call3(72, 300, 1, 0) == -9 && call3(72, 301, 1, 0) == 0
                     && !tracked_as_console(250) && call3(72, 240, 1, 0) == 0
                     && call3(72, 241, 1, 0) == 0);
        return 0;
    }
    case 'Z': {
        /* bash reopens a script it holds open through /dev/fd/N, also once
         * the file is unlinked. The chrooted root has no /proc, so Ginux
         * reopens the descriptor: a linked file by its path, from its start;
         * an unlinked file, a pipe and the console by a copy of it, which
         * shares N's offset and status flags (unlike a Linux reopen). */
        static const char text[] = "dev-fd-content\n";
        char path[48], buffer[64];
        long made = call4(2, (word)"/tmp/dev-fd-script", 0x242 /* O_RDWR|O_CREAT|O_TRUNC */,
                          0600, 0);
        if (made < 0 || call3(1, made, (word)text, sizeof text - 1) != sizeof text - 1)
            return 82;
        call3(3, made, 0, 0);
        long held = call3(2, (word)"/tmp/dev-fd-script", 0 /* O_RDONLY */, 0);
        if (held < 0 || call3(87, (word)"/tmp/dev-fd-script", 0, 0) != 0) return 83;
        long reopened = call3(2, (word)fd_path(path, "/dev/fd/", held), 0, 0);
        print_result("GINUX_FIXTURE: dev-fd-unlinked=", reads_exactly(reopened, text));
        call3(3, reopened, 0, 0);
        /* The copy's read moved held's offset too. */
        print_result("GINUX_FIXTURE: dev-fd-shared-offset=", call3(8, held, 0, 1 /* SEEK_CUR */));
        reopened = call4(257, (word)-100, (word)fd_path(path, "/proc/self/fd/", held),
                         0x80000 /* O_CLOEXEC */, 0);
        print_result("GINUX_FIXTURE: proc-fd-at-shared-offset=",
                     call3(0, reopened, (word)buffer, sizeof buffer));
        /* Seeking the copy seeks held. */
        call3(8, reopened, 0, 0 /* SEEK_SET */);
        print_result("GINUX_FIXTURE: proc-fd-unlinked=", reads_exactly(held, text));
        print_result("GINUX_FIXTURE: proc-fd-cloexec=", call3(72, reopened, 1 /* F_GETFD */, 0));
        call3(3, reopened, 0, 0);
        /* A thread reopens from its own task. */
        call3(8, held, 0, 0 /* SEEK_SET */);
        word stack = call6(9, 0, 16384, 3, 0x22, -1, 0);
        if (native_thread_open(0x50f00 /* VM|FS|FILES|SIGHAND|THREAD|SYSVSEM */, stack + 16384,
                               fd_path(path, "/dev/fd/", held)) <= 0)
            return 85;
        while (thread_open_result == -1000) __asm__ volatile("pause");
        print_result("GINUX_FIXTURE: thread-reopen=", reads_exactly(thread_open_result, text));
        call3(3, thread_open_result, 0, 0);
        /* A read-only descriptor does not reopen for writing, and O_APPEND
         * would change its regular file's shared open file. */
        print_result("GINUX_FIXTURE: dev-fd-upgrade=",
                     call3(2, (word)fd_path(path, "/dev/fd/", held), 1 /* O_WRONLY */, 0));
        print_result("GINUX_FIXTURE: dev-fd-append-regular=",
                     call3(2, (word)fd_path(path, "/dev/fd/", held), 0x400 /* O_APPEND */, 0));
        print_result("GINUX_FIXTURE: dev-fd-leading-zero=",
                     call3(2, (word)fd_path(path, "/dev/fd/0", held), 0, 0));
        /* /scenario was read to its end on fd; a linked file reopens by path. */
        reopened = call3(2, (word)fd_path(path, "/dev/fd/", fd), 0, 0);
        print_result("GINUX_FIXTURE: dev-fd-linked=", reads_exactly(reopened, "Z-dev-fd-reopen"));
        call3(3, reopened, 0, 0);
        int pipe[2] = {-1, -1};
        if (call3(293, (word)pipe, 0, 0) != 0) return 84;
        reopened = call3(2, (word)fd_path(path, "/dev/fd/", pipe[0]), 0, 0);
        call3(1, pipe[1], (word)"pipe\n", 5);
        print_result("GINUX_FIXTURE: dev-fd-pipe=", reads_exactly(reopened, "pipe\n"));
        call3(3, reopened, 0, 0);
        /* `>>/dev/fd/W` on a pipe: O_APPEND changes nothing there. O_NONBLOCK
         * is accepted when the descriptor already has it. */
        reopened = call3(2, (word)fd_path(path, "/dev/fd/", pipe[1]),
                         0x441 /* O_WRONLY|O_CREAT|O_APPEND */, 0);
        print_result("GINUX_FIXTURE: dev-fd-append-pipe=",
                     call3(1, reopened, (word)"more\n", 5) == 5 && reads_exactly(pipe[0], "more\n"));
        call3(3, reopened, 0, 0);
        print_result("GINUX_FIXTURE: dev-fd-nonblock-blocking=",
                     call3(2, (word)fd_path(path, "/dev/fd/", pipe[0]), 0x800 /* O_NONBLOCK */, 0));
        int quick[2] = {-1, -1};
        if (call3(293, (word)quick, 0x800 /* O_NONBLOCK */, 0) != 0) return 86;
        reopened = call3(2, (word)fd_path(path, "/dev/fd/", quick[0]), 0x800, 0);
        print_result("GINUX_FIXTURE: dev-fd-nonblock-same=",
                     call3(0, reopened, (word)buffer, sizeof buffer) == -11 /* EAGAIN */);
        call3(3, reopened, 0, 0);
        /* fopen("/dev/stderr", "a") */
        reopened = call3(2, (word)"/dev/stderr", 0x441, 0);
        print_result("GINUX_FIXTURE: stderr-append=", reopened >= 0);
        call3(3, reopened, 0, 0);
        reopened = call3(2, (word)fd_path(path, "/dev/fd/", 241), 1 /* O_WRONLY */, 0);
        print_result("GINUX_FIXTURE: dev-fd-console=", tracked_as_console(reopened));
        call3(3, reopened, 0, 0);
        /* `>/dev/stdin` where stdin is a host file outside the root: the
         * open succeeds and O_TRUNC is ignored (the test checks the file). */
        reopened = call3(2, (word)"/dev/stdin", 0x241 /* O_WRONLY|O_CREAT|O_TRUNC */, 0);
        print_result("GINUX_FIXTURE: host-trunc-open=", reopened >= 0);
        call3(3, reopened, 0, 0);
        /* O_TRUNC on an unlinked file inside the root truncates it. */
        long writer = call4(2, (word)"/tmp/dev-fd-trunc", 0x242, 0600, 0);
        if (writer < 0 || call3(1, writer, (word)text, sizeof text - 1) != sizeof text - 1
            || call3(87, (word)"/tmp/dev-fd-trunc", 0, 0) != 0)
            return 87;
        reopened = call3(2, (word)fd_path(path, "/dev/fd/", writer), 0x201 /* O_WRONLY|O_TRUNC */, 0);
        print_result("GINUX_FIXTURE: dev-fd-trunc-inside=",
                     reopened >= 0 && call3(8, writer, 0, 2 /* SEEK_END */) == 0);
        call3(3, reopened, 0, 0);
        print_result("GINUX_FIXTURE: dev-fd-closed=", call3(2, (word)"/dev/fd/999", 0, 0));
        print_result("GINUX_FIXTURE: dev-fd-wrapped=",
                     call3(2, (word)fd_path(path, "/dev/fd/", 4294967296UL + held), 0, 0));
        return 0;
    }
    case '2': {
        /* scripts/test-native-supervision.py denies writes below /denied.
         * The deny list resolves a link before the `..` after it, accepts
         * paths longer than 511 bytes, and judges unlink and rename by the
         * link itself, not the file it points at. */
        char deep[700];
        word at = 0;
        const char *prefix = "/tmp/";
        while (*prefix) deep[at++] = *prefix++;
        long made = 0;
        for (int level = 0; level < 3; ++level) {
            if (level) deep[at++] = '/';
            for (int count = 0; count < 200; ++count) deep[at++] = (char)('a' + level);
            deep[at] = 0;
            made += call3(83, (word)deep, 0755, 0) == 0;
        }
        const char *leaf = "/file";
        while (*leaf) deep[at++] = *leaf++;
        deep[at] = 0;
        long deep_file = call4(2, (word)deep, 0x41 /* O_WRONLY|O_CREAT */, 0644, 0);
        print_result("GINUX_FIXTURE: long-path=", made == 3 && deep_file >= 0 && at > 511);
        /* Its descriptor resolves to the whole path for fchmod, fstatfs and
         * readlink of /proc/self/fd/N. */
        char deep_link[48], deep_target[700];
        word deep_statfs[15];
        print_result("GINUX_FIXTURE: long-fd-fchmod=", call3(91, deep_file, 0600, 0));
        print_result("GINUX_FIXTURE: long-fd-fstatfs=",
                     call3(138, deep_file, (word)deep_statfs, 0));
        print_result("GINUX_FIXTURE: long-fd-readlink=",
                     call3(89, (word)fd_path(deep_link, "/proc/self/fd/", deep_file),
                           (word)deep_target, sizeof deep_target) == (long)at);
        print_result("GINUX_FIXTURE: link-dir=",
                     call3(88, (word)"/denied/sub", (word)"/tmp/deny-dir-link", 0));
        print_result("GINUX_FIXTURE: dotdot-bypass=",
                     call4(2, (word)"/tmp/deny-dir-link/../escape", 0x41, 0644, 0));
        print_result("GINUX_FIXTURE: denied-create=",
                     call4(2, (word)"/denied/new", 0x41, 0644, 0));
        call3(88, (word)"/denied/file", (word)"/tmp/into-denied", 0);
        print_result("GINUX_FIXTURE: unlink-link-to-denied=",
                     call3(87, (word)"/tmp/into-denied", 0, 0));
        call3(88, (word)"/denied/file", (word)"/tmp/into-denied-2", 0);
        print_result("GINUX_FIXTURE: rename-link-to-denied=",
                     call3(82, (word)"/tmp/into-denied-2", (word)"/tmp/renamed-link", 0));
        print_result("GINUX_FIXTURE: denied-unlink=", call3(87, (word)"/denied/file", 0, 0));
        /* /denied/file belongs to the workload's uid and is writable, so the
         * kernel alone would allow each of these; the deny list refuses them,
         * through a reopen, a descriptor, an xattr and an empty path too. */
        char path[48];
        long ro = call3(2, (word)"/denied/file", 0 /* O_RDONLY */, 0);
        print_result("GINUX_FIXTURE: reopen-write-denied=",
                     call3(2, (word)fd_path(path, "/dev/fd/", ro), 1 /* O_WRONLY */, 0));
        print_result("GINUX_FIXTURE: proc-reopen-write-denied=",
                     call4(257, (word)-100, (word)fd_path(path, "/proc/self/fd/", ro),
                           2 /* O_RDWR */, 0));
        print_result("GINUX_FIXTURE: utimensat-denied=",
                     call4(280, (word)-100, (word)"/denied/file", 0, 0));
        print_result("GINUX_FIXTURE: futimens-denied=", call4(280, ro, 0, 0, 0));
        print_result("GINUX_FIXTURE: setxattr-denied=",
                     call5(188, (word)"/denied/file", (word)"user.ginux", (word)"v", 1, 0));
        print_result("GINUX_FIXTURE: fsetxattr-denied=",
                     call5(190, ro, (word)"user.ginux", (word)"v", 1, 0));
        print_result("GINUX_FIXTURE: removexattr-denied=",
                     call3(197, (word)"/denied/file", (word)"user.ginux", 0));
        print_result("GINUX_FIXTURE: empty-path-chmod-denied=",
                     call4(452, ro, (word)"", 0644, 0x1000 /* AT_EMPTY_PATH */));
        /* linkat of /proc/self/fd/N links the file N names, which is judged:
         * a read-only descriptor of a denied file gets no writable name, nor
         * does an O_PATH descriptor of a link to it with AT_SYMLINK_FOLLOW
         * (olddirfd is not AT_FDCWD, so the call is not the systemd
         * propagation link below), nor does the propagation link Ginux makes
         * itself for an AT_FDCWD, AT_SYMLINK_FOLLOW call into
         * /run/systemd/propagate/. */
        print_result("GINUX_FIXTURE: proc-fd-link-denied=",
                     call5(265, (word)-100, (word)fd_path(path, "/proc/self/fd/", ro), (word)-100,
                           (word)"/tmp/denied-alias", 0));
        print_result("GINUX_FIXTURE: proc-fd-link-alias-write=",
                     call3(2, (word)"/tmp/denied-alias", 1 /* O_WRONLY */, 0));
        call3(88, (word)"/denied/file", (word)"/tmp/denied-symlink", 0);
        long symlink_fd = call3(2, (word)"/tmp/denied-symlink",
                                0x220000 /* O_PATH|O_NOFOLLOW */, 0);
        long tmp_directory = call3(2, (word)"/tmp", 0x10000 /* O_DIRECTORY */, 0);
        print_result("GINUX_FIXTURE: proc-fd-link-follow-denied=",
                     call5(265, tmp_directory, (word)fd_path(path, "/proc/self/fd/", symlink_fd),
                           (word)-100, (word)"/tmp/denied-alias-follow", 0x400 /* AT_SYMLINK_FOLLOW */));
        print_result("GINUX_FIXTURE: proc-fd-link-propagate-denied=",
                     call5(265, (word)-100, (word)fd_path(path, "/proc/self/fd/", ro), (word)-100,
                           (word)"/run/systemd/propagate/denied-alias", 0x400));
        /* Inode flag and attribute ioctls change the file of a read-only
         * descriptor too. A probe on an allowed file shows whether the
         * filesystem has them; on the denied file (through descriptors 77,
         * 78 and 79, which the policy lines name) they are refused before
         * the kernel sees them, so the answer is EPERM either way. */
        int inode_flags = 0;
        long flags_probe = call4(2, (word)"/tmp/flags-allowed", 0x41 /* O_WRONLY|O_CREAT */,
                                 0644, 0);
        call3(16, flags_probe, 0x80086601 /* FS_IOC_GETFLAGS */, (word)&inode_flags);
        inode_flags |= 0x40 /* FS_NODUMP_FL */;
        print_result("GINUX_FIXTURE: setflags-allowed=",
                     call3(16, flags_probe, 0x40086602 /* FS_IOC_SETFLAGS */, (word)&inode_flags));
        inode_flags = 0;
        call3(16, ro, 0x80086601, (word)&inode_flags);
        inode_flags |= 0x40;
        call3(33, ro, 77, 0);
        print_result("GINUX_FIXTURE: setflags-denied=",
                     call3(16, 77, 0x40086602, (word)&inode_flags));
        struct { unsigned xflags, extsize, nextents, projid, cowextsize; char pad[8]; } fsx;
        memset(&fsx, 0, sizeof fsx);
        call3(16, ro, 0x801c581f /* FS_IOC_FSGETXATTR */, (word)&fsx);
        fsx.xflags |= 0x80 /* FS_XFLAG_NODUMP */;
        call3(33, ro, 78, 0);
        print_result("GINUX_FIXTURE: fssetxattr-denied=",
                     call3(16, 78, 0x401c5820 /* FS_IOC_FSSETXATTR */, (word)&fsx));
        struct { unsigned version, hash_algorithm, block_size, salt_size; word salt;
                 unsigned signature_size, reserved; word signature, more[11]; } verity;
        memset(&verity, 0, sizeof verity);
        verity.version = 1;
        verity.hash_algorithm = 1 /* SHA-256 */;
        verity.block_size = 4096;
        call3(33, ro, 79, 0);
        print_result("GINUX_FIXTURE: enable-verity-denied=",
                     call3(16, 79, 0x40806685 /* FS_IOC_ENABLE_VERITY */, (word)&verity));
        /* Any request that is not a known query is judged (descriptor 80);
         * a query passes, and so does any request on a pipe, which is no
         * file the deny list covers (the kernel answers ENOTTY). */
        call3(33, ro, 80, 0);
        print_result("GINUX_FIXTURE: setversion-denied=",
                     call3(16, 80, 0x40087602 /* FS_IOC_SETVERSION */, (word)&inode_flags));
        print_result("GINUX_FIXTURE: getflags-denied-passes=",
                     call3(16, 77, 0x80086601, (word)&inode_flags) != -1);
        int flags_pipe[2] = {-1, -1};
        call3(293, (word)flags_pipe, 0, 0);
        print_result("GINUX_FIXTURE: pipe-ioctl-passes=",
                     call3(16, flags_pipe[0], 0x40086602, (word)&inode_flags));
        /* A descriptor that cannot be examined (not open) is judged. */
        print_result("GINUX_FIXTURE: closed-fd-ioctl=",
                     call3(16, 900, 0x40086602, (word)&inode_flags));
        call3(33, ro, 0, 0);
        print_result("GINUX_FIXTURE: fchmod-stdin-denied=", call3(91, 0, 0644, 0));
        long allowed = call4(2, (word)"/tmp/allowed", 0x42 /* O_RDWR|O_CREAT */, 0644, 0);
        print_result("GINUX_FIXTURE: empty-path-chmod-allowed=",
                     call4(452, allowed, (word)"", 0600, 0x1000));
        print_result("GINUX_FIXTURE: empty-path-utimens-allowed=",
                     call4(280, allowed, (word)"", 0, 0x1000));
        /* With AT_FDCWD, an empty path and AT_EMPTY_PATH utimensat acts on
         * the working directory, which is judged like any other target. */
        static const long old_times[4] = {1, 0, 1, 0};
        call3(80, (word)"/denied", 0, 0);
        print_result("GINUX_FIXTURE: cwd-utimens-denied=",
                     call4(280, (word)-100, (word)"", (word)old_times, 0x1000));
        call3(83, (word)"/tmp/cwd-allowed", 0755, 0);
        call3(80, (word)"/tmp/cwd-allowed", 0, 0);
        print_result("GINUX_FIXTURE: cwd-utimens-allowed=",
                     call4(280, (word)-100, (word)"", (word)old_times, 0x1000));
        call3(80, (word)"/", 0, 0);
        /* An allowed file links through /proc/self/fd/N, olddirfd ignored. */
        print_result("GINUX_FIXTURE: proc-fd-link-allowed=",
                     call5(265, tmp_directory, (word)fd_path(path, "/proc/self/fd/", allowed),
                           (word)-100, (word)"/tmp/allowed-alias", 0));
        /* Ginux makes the systemd propagation link beneath the instance root:
         * a real directory there gets the new name. */
        print_result("GINUX_FIXTURE: propagate-link-allowed=",
                     call5(265, (word)-100, (word)fd_path(path, "/proc/self/fd/", allowed),
                           (word)-100, (word)"/run/systemd/propagate/allowed-link", 0x400));
        /* An unnamed descriptor has no instance path to rewrite the
         * /proc/self/fd/N source to; Ginux links the descriptor's own inode
         * into the destination directory the call named. */
        long unlinked_tmpfile = call4(2, (word)"/tmp", 020200002 /* O_TMPFILE|O_RDWR */, 0600, 0);
        print_result("GINUX_FIXTURE: linkat-o-tmpfile-allowed=",
                     call5(265, (word)-100, (word)fd_path(path, "/proc/self/fd/", unlinked_tmpfile),
                           tmp_directory, (word)"o-tmpfile-link", 0x400 /* AT_SYMLINK_FOLLOW */));
        /* Binding an AF_UNIX socket to a path creates its inode there: a
         * denied path, also relative to a denied cwd, is refused; an allowed
         * one is bound. */
        struct unix_address { unsigned short family; char path[108]; };
        static const struct unix_address unix_denied = {1, "/denied/sock"},
                                         unix_relative = {1, "relative.sock"},
                                         unix_allowed = {1, "/tmp/allowed.sock"};
        print_result("GINUX_FIXTURE: unix-bind-denied=",
                     call3(49, call3(41, 1 /* AF_UNIX */, 1 /* SOCK_STREAM */, 0),
                           (word)&unix_denied, sizeof unix_denied));
        call3(80, (word)"/denied", 0, 0);
        print_result("GINUX_FIXTURE: unix-bind-relative-denied=",
                     call3(49, call3(41, 1, 1, 0), (word)&unix_relative, sizeof unix_relative));
        call3(80, (word)"/", 0, 0);
        print_result("GINUX_FIXTURE: unix-bind-allowed=",
                     call3(49, call3(41, 1, 1, 0), (word)&unix_allowed, sizeof unix_allowed));
        static const struct unix_address unix_abstract = {1, "\0ginux-abstract"};
        print_result("GINUX_FIXTURE: unix-bind-abstract=",
                     call3(49, call3(41, 1, 1, 0), (word)&unix_abstract, 18));
        /* A socketpair end is no socket Ginux tracks: its bind is judged
         * the same, and in the host's network namespace it gets no abstract
         * name either. */
        static const struct unix_address pair_denied = {1, "/denied/pair.sock"},
                                         pair_allowed = {1, "/tmp/pair.sock"};
        int unix_pair[2] = {-1, -1}, abstract_pair[2] = {-1, -1};
        call4(53, 1 /* AF_UNIX */, 1 /* SOCK_STREAM */, 0, (word)unix_pair);
        call4(53, 1, 5 /* SOCK_SEQPACKET */, 0, (word)abstract_pair);
        print_result("GINUX_FIXTURE: unix-pair-bind-denied=",
                     call3(49, unix_pair[0], (word)&pair_denied, sizeof pair_denied));
        print_result("GINUX_FIXTURE: unix-pair-bind-allowed=",
                     call3(49, unix_pair[1], (word)&pair_allowed, sizeof pair_allowed));
        print_result("GINUX_FIXTURE: unix-pair-bind-abstract=",
                     call3(49, abstract_pair[0], (word)&unix_abstract, 18));
        return 0;
    }
    case '}': {
        /* A descriptor number means what the last call that gave it says. A
         * virtual /proc file never answers for a number that was replaced or
         * closed since, in any task that shares or inherited the table, and
         * the file it replaced does not come back. */
        static char thread_stack[1 << 14] __attribute__((aligned(16)));
        static char entries[4096], reopened[32];
        static const struct { unsigned short family; char path[18]; } address = {
            1 /* AF_UNIX */, "/tmp/table-socket"};
        static const word signals = 1UL << 40;
        static volatile int running;
        int ends[2] = {-1, -1};
        long refused = 0, in_use = 0, given = 0, child, seen;
        if (*(const char *)stack[1] == 't') {
            /* "table-exec": what is left for the program after the exec. */
            for (seen = 0, child = 50; child < 55; ++child) seen = seen * 10 + table_state(child);
            print_result("GINUX_FIXTURE: table-exec=", seen);
            return 0;
        }
        long file = call3(2, (word)"/tmp/table-file", 0x242 /* O_RDWR|O_CREAT|O_TRUNC */, 0644);
        table_stat = call3(2, (word)"/proc/self/stat", 0, 0);
        table_version = call3(2, (word)"/proc/version", 0, 0);
        table_null = call3(2, (word)"/dev/null", 0, 0);
        if (file < 0 || table_stat < 0 || table_version < 0 || table_null < 0
            || call3(1, file, (word)"file\n", 5) != 5)
            return 90;
        if (scenario[1] == 'h') {
            /* With a high enough limit the kernel gives out the numbers that
             * the virtual files get, too. */
            seen = call3(33, table_null, table_stat, 0) == table_stat;
            print_result("GINUX_FIXTURE: table-high-dup2=",
                         seen * 10 + table_is_virtual(table_stat));
            seen = call3(72, table_null, 0 /* F_DUPFD */, table_version);
            print_result("GINUX_FIXTURE: table-high-fcntl=",
                         (seen >= table_version) * 10 + table_is_virtual(seen));
            return 0;
        }

        /* The shell's `exec < /proc/self/stat`, then `exec < /dev/null`. */
        call3(33, table_stat, 0, 0);
        seen = 10 * table_state(0);
        call3(33, table_null, 0, 0);
        print_result("GINUX_FIXTURE: table-dup2=", seen + table_state(0));
        call3(292, table_stat, 0, 0);
        seen = 10 * table_state(0);
        call3(292, table_null, 0, 0);
        print_result("GINUX_FIXTURE: table-dup3=", seen + table_state(0));
        child = call3(57, 0, 0, 0);
        if (child == 0) call3(231, table_state(0), 0, 0);
        print_result("GINUX_FIXTURE: table-child=", table_wait(child));

        /* Virtual onto virtual, onto itself, and calls that fail. */
        call3(33, table_stat, 50, 0);
        seen = 10 * table_state(50);
        call3(33, table_version, 50, 0);
        print_result("GINUX_FIXTURE: table-virtual-onto-virtual=", seen + table_state(50));
        refused |= (call3(33, 50, 50, 0) != 50) << 0;
        refused |= (call3(292, 50, 50, 0) != -22) << 1;
        refused |= (call3(33, table_stat, table_stat, 0) != table_stat) << 2;
        refused |= (call3(292, table_stat, table_stat, 0) != -22) << 3;
        refused |= (call3(33, 900, 50, 0) != -9) << 4;
        refused |= (call3(292, 900, 50, 0) != -9) << 5;
        refused |= (call3(292, table_null, 50, 1) != -22) << 6;
        refused |= (call3(292, table_stat, 50, 1) != -22) << 7;
        refused |= (call3(33, table_stat, (word)-1, 0) != -9) << 8;
        refused |= (table_state(50) != 2 || table_state(table_stat) != 1) << 9;
        print_result("GINUX_FIXTURE: table-refused-changes=", refused);

        /* A virtual file replaces a file and the last write end of a pipe. */
        call3(33, file, 50, 0);
        call3(33, table_stat, 50, 0);
        print_result("GINUX_FIXTURE: table-covered-pread=", call4(17, 50, (word)entries, 5, 0));
        seen = 10 * table_state(50);
        call3(3, 50, 0, 0);
        print_result("GINUX_FIXTURE: table-covered-file=", seen + table_state(50));
        call3(293, (word)ends, 0x800 /* O_NONBLOCK */, 0);
        call3(33, table_stat, ends[1], 0);
        print_result("GINUX_FIXTURE: table-covered-pipe=", call3(0, ends[0], (word)entries, 1));
        call3(3, ends[1], 0, 0);
        call3(3, ends[0], 0, 0);

        /* The lowest free number is not given out again while a virtual file
         * has it, and is an ordinary one when it is given out after that. */
        long listener = call3(41, 1, 0x801 /* SOCK_STREAM|SOCK_NONBLOCK */, 0);
        call3(49, listener, (word)&address, sizeof address);
        call3(50, listener, 8, 0);
        const word calls[][5] = {
            {2, (word)"/tmp/table-file"}, {257, (word)-100, (word)"/tmp/table-file"},
            {2, (word)"/dev/null"}, {2, (word)"/dev/null", 0x80000 /* O_CLOEXEC */},
            {2, (word)fd_path(reopened, "/dev/fd/", table_null)}, {32, table_null},
            {72, table_null, 0 /* F_DUPFD */}, {72, table_null, 1030 /* F_DUPFD_CLOEXEC */},
            {41, 1, 1}, {43, listener},
            {288, listener}, {213, 1}, {291}, {253}, {294}, {283, 1},
            {289, (word)-1, (word)&signals, 8}, {290}, {319, (word)"table"},
            {434, call3(39, 0, 0, 0)}, {22, (word)ends}, {293, (word)ends},
            {53, 1, 1, 0, (word)ends}};
        for (word at = 0; at < sizeof calls / sizeof *calls; ++at) {
            const word *call = calls[at];
            long free = call3(32, table_null, 0, 0);
            call3(3, free, 0, 0);
            call3(33, table_stat, free, 0);
            for (int round = 0; round < 2; ++round) {
                int pair = call[0] == 22 || call[0] == 293 || call[0] == 53;
                long peer = -1;
                if (call[0] == 43 || call[0] == 288) {
                    /* Its number is far from the one under test. */
                    long made = call3(41, 1, 1, 0);
                    peer = call3(72, made, 0, 100);
                    call3(3, made, 0, 0);
                    call3(42, peer, (word)&address, sizeof address);
                }
                long result = call4(call[0], call[1], call[2], call[3], call[4]);
                if (pair && result == 0) result = ends[0];
                if (round == 0) {
                    in_use += result == free || result < 0 || !table_is_virtual(free);
                    if (result != free) call3(3, result, 0, 0);
                } else {
                    given += result == free && !table_is_virtual(free);
                }
                if (pair) call3(3, ends[1], 0, 0);
                if (peer >= 0) call3(3, peer, 0, 0);
                call3(3, free, 0, 0);
            }
        }
        print_result("GINUX_FIXTURE: table-number-taken-twice=", in_use);
        print_result("GINUX_FIXTURE: table-number-given=", given);

        /* close_range and the close-on-exec flag. */
        call3(33, table_stat, 50, 0);
        call3(33, table_version, 51, 0);
        seen = call3(72, 50, 1 /* F_GETFD */, 0);
        call3(72, 50, 2 /* F_SETFD */, 1);
        seen = seen * 10 + call3(72, 50, 1, 0);
        call3(16, 50, 0x5450 /* FIONCLEX */, 0);
        seen = seen * 10 + call3(72, 50, 1, 0);
        call3(436, 50, 50, 4 /* CLOSE_RANGE_CLOEXEC */);
        seen = seen * 10 + call3(72, 50, 1, 0);
        call3(16, table_stat, 0x5451 /* FIOCLEX */, 0);
        print_result("GINUX_FIXTURE: table-close-on-exec=",
                     seen * 10 + call3(72, table_stat, 1, 0));
        call3(436, 50, 50, 0);
        print_result("GINUX_FIXTURE: table-close-range=",
                     table_state(50) * 10 + table_state(51));

        /* A forked child has its own table; one with CLONE_FILES, a thread
         * or not, changes ours, also after its end; one without does not. */
        for (int kind = 0; kind < 5; ++kind) {
            static const char *const labels[] = {
                "GINUX_FIXTURE: table-forked=", "GINUX_FIXTURE: table-shared-process=",
                "GINUX_FIXTURE: table-shared-thread=", "GINUX_FIXTURE: table-own-thread=",
                "GINUX_FIXTURE: table-unshared-thread="};
            for (int fd = 50; fd < 53; ++fd) call3(33, table_stat, fd, 0);
            table_opened = table_seen = -1;
            if (kind < 2) {
                child = call5(56, kind ? 0x411 /* CLONE_FILES|SIGCHLD */ : 17, 0, 0, 0, 0);
                if (child == 0) {
                    table_change();
                    call3(231, table_state(50) == 0 && table_state(51) == 2
                                   && table_state(52) == 9 && table_state(table_opened) == 2, 0, 0);
                }
                table_seen = table_wait(child);
            } else {
                running = 1;
                native_thread_run(kind == 3 ? 0x250b00 /* no CLONE_FILES */ : 0x250f00,
                                  (word)(thread_stack + sizeof thread_stack), (word)&running,
                                  kind == 4 ? table_unshare : table_change);
                identity_join_thread(&running);
                /* The thread's record in the supervisor ends after the join. */
                call3(57, 0, 0, 0) == 0 ? call3(231, 0, 0, 0) : call4(61, (word)-1, 0, 0, 0);
            }
            seen = table_state(50) * 100 + table_state(51) * 10 + table_state(52);
            if (kind == 2) table_seen = table_state(table_opened);
            print_result(labels[kind], (table_seen + 1) * 1000 + seen);
        }

        /* /proc/self/fd names a replaced number once. */
        call3(33, file, 50, 0);
        call3(33, table_stat, 50, 0);
        long directory = call3(2, (word)"/proc/self/fd", 0x10000 /* O_DIRECTORY */, 0);
        long length = call3(217, directory, (word)entries, sizeof entries);
        seen = 0;
        for (long at = 0; at < length; at += *(unsigned short *)(entries + at + 16))
            seen += bytes_equal(entries + at + 19, "50", 3);
        print_result("GINUX_FIXTURE: table-listed=", seen);

        /* An exec closes what is marked, with the file below it, and keeps
         * the rest: 50 is kept, 51 to 53 are marked in three ways, 54 was
         * replaced by the null device. */
        char *const program[] = {(char *)"table-exec", 0}, *const environment[] = {0};
        child = call3(57, 0, 0, 0);
        if (child == 0) {
            for (int fd = 51; fd < 54; ++fd) call3(33, file, fd, 0);
            call3(292, table_stat, 51, 0x80000 /* O_CLOEXEC */);
            call3(33, table_stat, 52, 0);
            call3(72, 52, 2 /* F_SETFD */, 1);
            call3(33, table_stat, 53, 0);
            call3(436, 53, 53, 4 /* CLOSE_RANGE_CLOEXEC */);
            call3(33, table_stat, 54, 0);
            call3(33, table_null, 54, 0);
            call3(59, (word)"/usr/bin/bash", (word)program, (word)environment);
            call3(231, 99, 0, 0);
        }
        print_result("GINUX_FIXTURE: table-exec-status=", table_wait(child));
        call3(87, (word)"/tmp/table-file", 0, 0);
        call3(87, (word)address.path, 0, 0);
        return 0;
    }
    case '9': {
        /* link(2), the plain two-path call cpio uses for RPM hardlinks, with
         * the same relative shape: both names are relative to the instance
         * cwd, both are judged and replayed by the supervisor, the alias
         * shares one inode, chmod through either name changes both, and the
         * workload removes both. A link from a file the workload does not own
         * (/scenario is the test harness's) must be refused. */
        static const char source[] = "work/link-owned-source";
        static const char alias[] = "work/link-owned-alias";
        static const char foreign[] = "work/link-owned-foreign";
        static const char payload[] = "shared inode bytes";
        const word at_fdcwd = (word)(long)-100;
        char source_stat[144], alias_stat[144];
        long made = call4(257, at_fdcwd, (word)source, 0x241 /* O_WRONLY|O_CREAT|O_TRUNC */,
                          0644);
        if (made < 0 || call3(1, made, (word)payload, sizeof payload - 1) != sizeof payload - 1)
            return 90;
        call3(3, made, 0, 0);
        long linked = call3(86, (word)source, (word)alias, 0);
        long mode_source = call3(90, (word)source, 0600, 0);
        long mode_alias = call3(90, (word)alias, 0640, 0);
        long probed_source = call4(262, at_fdcwd, (word)source, (word)source_stat, 0);
        long probed_alias = call4(262, at_fdcwd, (word)alias, (word)alias_stat, 0);
        /* x86-64 struct stat: st_ino at 8, st_mode at 24. */
        int same_inode = probed_source == 0 && probed_alias == 0
                         && bytes_equal(source_stat + 8, alias_stat + 8, 8)
                         && bytes_equal(source_stat + 24, alias_stat + 24, 4);
        long reopened = call4(257, at_fdcwd, (word)alias, 0, 0);
        long content = reopened < 0 ? reopened : reads_exactly(reopened, payload);
        if (reopened >= 0) call3(3, reopened, 0, 0);
        long foreign_link = call3(86, (word)"/scenario", (word)foreign, 0);
        long foreign_probe = call4(257, at_fdcwd, (word)foreign, 0, 0);
        if (foreign_probe >= 0) call3(3, foreign_probe, 0, 0);
        long removed_source = call3(87, (word)source, 0, 0);
        long removed_alias = call3(87, (word)alias, 0, 0);
        long gone_source = call4(257, at_fdcwd, (word)source, 0, 0);
        long gone_alias = call4(257, at_fdcwd, (word)alias, 0, 0);
        if (gone_source >= 0) call3(3, gone_source, 0, 0);
        if (gone_alias >= 0) call3(3, gone_alias, 0, 0);
        int passed = linked == 0 && mode_source == 0 && mode_alias == 0 && same_inode
                     && content == 1 && foreign_link < 0 && foreign_probe == -2
                     && removed_source == 0 && removed_alias == 0
                     && gone_source == -2 && gone_alias == -2;
        print_result("GINUX_FIXTURE: link-owned=", linked);
        print_result("GINUX_FIXTURE: link-owned-chmod-source=", mode_source);
        print_result("GINUX_FIXTURE: link-owned-chmod-alias=", mode_alias);
        print_result("GINUX_FIXTURE: link-owned-shared-inode=", same_inode);
        print_result("GINUX_FIXTURE: link-owned-alias-content=", content);
        print_result("GINUX_FIXTURE: link-owned-foreign=", foreign_link);
        print_result("GINUX_FIXTURE: link-owned-foreign-absent=", foreign_probe == -2);
        print_result("GINUX_FIXTURE: link-owned-removed=",
                     removed_source == 0 && removed_alias == 0);
        print_result("GINUX_FIXTURE: link-owned-names-gone=",
                     gone_source == -2 && gone_alias == -2);
        if (!passed) return 91;
        print("GINUX_FIXTURE: link-owned=PASS\n");
        return 0;
    }
    case '0': {
        /* A sibling thread puts a read-only file on the number a reopen
         * with O_TRUNC is about to return, over and over. The truncation
         * reaches only the open file the reopen was checked against. */
        static const char precious[] = "precious\n";
        char path[48];
        long made = call4(2, (word)"/tmp/race-ro", 0x242 /* O_RDWR|O_CREAT|O_TRUNC */, 0644, 0);
        if (made < 0 || call3(1, made, (word)precious, sizeof precious - 1) != sizeof precious - 1)
            return 82;
        call3(3, made, 0, 0);
        long ro = call3(2, (word)"/tmp/race-ro", 0 /* O_RDONLY */, 0);
        long writer = call4(2, (word)"/tmp/race-rw", 0x242, 0600, 0);
        if (ro < 0 || writer < 0 || call3(87, (word)"/tmp/race-rw", 0, 0) != 0) return 83;
        long next = call3(32, ro, 0, 0);
        call3(3, next, 0, 0);
        word stack = call6(9, 0, 16384, 3, 0x22, -1, 0);
        if (native_dup2_loop(0x50f00 /* VM|FS|FILES|SIGHAND|THREAD|SYSVSEM */, stack + 16384,
                             ro, next) <= 0)
            return 84;
        fd_path(path, "/dev/fd/", writer);
        long opened = 0;
        for (int round = 0; round < 3000; ++round) {
            long copy = call3(2, (word)path, 0x201 /* O_WRONLY|O_TRUNC */, 0);
            if (copy >= 0) {
                ++opened;
                call3(3, copy, 0, 0);
            }
        }
        dup2_loop_stop = 1;
        while (!dup2_loop_done) __asm__ volatile("pause");
        print_result("GINUX_FIXTURE: race-opened=", opened > 0);
        long check = call3(2, (word)"/tmp/race-ro", 0, 0);
        print_result("GINUX_FIXTURE: race-ro-intact=", reads_exactly(check, precious));
        return 0;
    }
    case '1': {
        /* git upload-pack runs pack-objects as a fork child with a pipe on
         * its standard output; pack-objects closes that descriptor when the
         * pack is written, and git then checks fstat(1) before closing
         * stdout again ("Somebody closed stdout?"). Each child reports in
         * its exit status: 1 fstat(1) is a FIFO after dup2, 2 its write
         * arrived, 4 close(1) is 0, 8 fstat(1) is EBADF after it, 16 close(1)
         * again is EBADF, 32 fstat(2) is a FIFO after dup2 onto 2, 64 and 128
 * the same two fstat(1) answers through newfstatat(1, "", AT_EMPTY_PATH),
 * which newer glibc uses for fstat. Round 0
         * forks as glibc does (CLONE_CHILD_SETTID|CLONE_CHILD_CLEARTID),
         * round 1 has that child fork a grandchild that inherits the
         * duplicated descriptors and does the work, round 2 is fork(2). */
        static int tid;
        /* The exec at the end, rewritten to the systemd executor (a copy of
         * this fixture), runs this scenario again with "executor-probe". */
        const char *probe = "executor-probe", *argument = stack[0] > 1 ? (const char *)stack[2] : "";
        while (*probe && *argument == *probe) ++argument, ++probe;
        if (*probe == 0 && *argument == 0) return 42;
        for (int round = 0; round < 3; ++round) {
            int pipe[2] = {-1, -1};
            if (call3(293, (word)pipe, 0x80000 /* O_CLOEXEC */, 0) != 0) return 82;
            long pid = round == 2
                ? call3(57, 0, 0, 0)
                : call5(56, 0x01200000 | 17 /* CHILD_SETTID|CHILD_CLEARTID|SIGCHLD */, 0, 0,
                        (word)&tid, 0);
            if (pid == 0) {
                if (call3(33, pipe[1], 1, 0) != 1 || call3(33, pipe[1], 2, 0) != 2) call3(231, 90, 0, 0);
                call3(3, pipe[1], 0, 0);
                call3(3, pipe[0], 0, 0);
                if (round == 1) {
                    long grandchild = call3(57, 0, 0, 0);
                    if (grandchild > 0) {
                        int status = 0;
                        call3(3, 1, 0, 0);
                        call3(3, 2, 0, 0);
                        call4(61, grandchild, (word)&status, 0, 0);
                        call3(231, (status >> 8) & 0xff, 0, 0);
                    }
                }
                word stat[18];
                long code = 0;
                if (call3(5, 1, (word)stat, 0) == 0 && ((unsigned)stat[3] & 0170000) == 0010000)
                    code |= 1;
                if (call3(5, 2, (word)stat, 0) == 0 && ((unsigned)stat[3] & 0170000) == 0010000)
                    code |= 32;
                if (call4(262, 1, (word)"", (word)stat, 0x1000 /* AT_EMPTY_PATH */) == 0
                    && ((unsigned)stat[3] & 0170000) == 0010000)
                    code |= 64;
                if (call3(1, 1, (word)"pack\n", 5) == 5) code |= 2;
                call3(3, 2, 0, 0);
                if (call3(3, 1, 0, 0) == 0) code |= 4;
                if (call3(5, 1, (word)stat, 0) == -9) code |= 8;
                if (call4(262, 1, (word)"", (word)stat, 0x1000) == -9) code |= 128;
                if (call3(3, 1, 0, 0) == -9) code |= 16;
                call3(231, code, 0, 0);
            }
            call3(3, pipe[1], 0, 0);
            int status = 0;
            long waited = call4(61, pid, (word)&status, 0, 0);
            long got = reads_exactly(pipe[0], "pack\n");
            call3(3, pipe[0], 0, 0);
            print_result(round == 0 ? "GINUX_FIXTURE: glibc-fork-child=" :
                         round == 1 ? "GINUX_FIXTURE: grandchild=" : "GINUX_FIXTURE: fork-child=",
                         waited == pid && got ? (status >> 8) & 0xff : -1);
        }
        /* readlink of /proc/self/fd/N answers /dev/console only for a
         * descriptor tracked as the console: stdin, not the piped stdout. */
        char link[64];
        long count = call3(89, (word)"/proc/self/fd/0", (word)link, sizeof link);
        print_result("GINUX_FIXTURE: readlink-console-stdin=",
                     count == 12 && link[5] == 'c' && link[11] == 'e');
        count = call3(89, (word)"/proc/self/fd/1", (word)link, sizeof link);
        print_result("GINUX_FIXTURE: readlink-pipe-console=",
                     count == 12 && link[5] == 'c' && link[11] == 'e');
        /* A pipe reads back as the kernel names it, through the thread and
         * task forms too; the console through its task form; a closed
         * descriptor and another process's descriptor are not found. */
        print_result("GINUX_FIXTURE: readlink-pipe-name=",
                     call3(89, (word)"/proc/self/fd/1", (word)link, sizeof link) > 6
                     && link[0] == 'p' && link[4] == ':' && link[5] == '[');
        print_result("GINUX_FIXTURE: readlink-thread-self-pipe=",
                     call3(89, (word)"/proc/thread-self/fd/1", (word)link, sizeof link) > 6
                     && link[0] == 'p' && link[5] == '[');
        char task_link[64];
        const char *task_prefix = "/proc/self/task/";
        word task_at = 0;
        while (*task_prefix) task_link[task_at++] = *task_prefix++;
        fd_path(task_link + task_at, "", (word)call3(186 /* gettid */, 0, 0, 0));
        while (task_link[task_at]) ++task_at;
        const char *task_suffix = "/fd/0";
        while (*task_suffix) task_link[task_at++] = *task_suffix++;
        task_link[task_at] = 0;
        count = call3(89, (word)task_link, (word)link, sizeof link);
        print_result("GINUX_FIXTURE: readlink-task-console=",
                     count == 12 && link[5] == 'c' && link[11] == 'e');
        print_result("GINUX_FIXTURE: readlink-closed=",
                     call3(89, (word)"/proc/self/fd/999", (word)link, sizeof link));
        print_result("GINUX_FIXTURE: readlink-other-process=",
                     call3(89, (word)"/proc/99999/fd/0", (word)link, sizeof link));
        /* fchmodat2 with AT_EMPTY_PATH on the console is the console's. */
        print_result("GINUX_FIXTURE: fchmodat2-console=",
                     call4(452, 0, (word)"", 0600, 0x1000 /* AT_EMPTY_PATH */));
        /* fchmod of a real file on a standard stream reaches it. */
        long saved = call3(32, 1, 0, 0);
        long file = call4(2, (word)"/tmp/fchmod-stdout", 0x42 /* O_RDWR|O_CREAT */, 0644, 0);
        call3(33, file, 1, 0);
        long changed = call3(91, 1, 0600, 0);
        call3(33, saved, 1, 0);
        print_result("GINUX_FIXTURE: fchmod-stdout-file=", changed);
        /* systemd execs its executor through /proc/self/fd/N; Ginux runs
         * /usr/lib/systemd/systemd-executor instead. */
        long executor = call3(57, 0, 0, 0);
        if (executor == 0) {
            char executor_path[48];
            word probe_argv[] = {(word)"/usr/bin/bash", (word)"executor-probe", 0},
                 probe_env[] = {0};
            call3(59, (word)fd_path(executor_path, "/proc/self/fd/", fd), (word)probe_argv,
                  (word)probe_env);
            call3(231, 90, 0, 0);
        }
        int executor_status = 0;
        print_result("GINUX_FIXTURE: executor-exec=",
                     executor > 0 && call4(61, executor, (word)&executor_status, 0, 0) == executor
                         ? (executor_status >> 8) & 0xff : -1);
        /* A pipe has no name to link to: EXDEV, as on Linux. */
        int link_pipe[2] = {-1, -1};
        call3(293, (word)link_pipe, 0, 0);
        char pipe_path[48];
        print_result("GINUX_FIXTURE: proc-fd-link-pipe=",
                     call5(265, (word)-100, (word)fd_path(pipe_path, "/proc/self/fd/", link_pipe[0]),
                           (word)-100, (word)"/tmp/pipe-link", 0));
        /* Without a deny list fchmod of a pipe is the kernel's. */
        print_result("GINUX_FIXTURE: fchmod-pipe=", call3(91, link_pipe[0], 0600, 0));
        /* stdin is a host file outside the root: it gets no name inside it. */
        print_result("GINUX_FIXTURE: propagate-link-host-file=",
                     call5(265, (word)-100, (word)"/proc/self/fd/0", (word)-100,
                           (word)"/run/systemd/propagate/host-stdin", 0x400));
        return 0;
    }
    case 'K': {
        /* console writes through a duplicate and through the vectored and
         * positional calls are console writes like write on the open itself. */
        print_result("GINUX_FIXTURE: stdin-console=", tracked_as_console(0));
        print_result("GINUX_FIXTURE: stdout-console=", tracked_as_console(1));
        print_result("GINUX_FIXTURE: stderr-console=", tracked_as_console(2));
        long console = call3(2, (word)"/dev/console", 1 /* O_WRONLY */, 0);
        long copy = call3(32, console, 0, 0);
        struct { const char *base; word length; } vector = {"K\n", 2};
        print_result("GINUX_FIXTURE: console-open-ok=", console >= 0);
        call3(33, console, 2, 0);
        print_result("GINUX_FIXTURE: stderr-after-dup-console=", tracked_as_console(2));
        print_result("GINUX_FIXTURE: write-stderr-console=", call3(1, 2, (word)"K\n", 2));
        print_result("GINUX_FIXTURE: write-duplicate=", call3(1, copy, (word)"K\n", 2));
        print_result("GINUX_FIXTURE: writev-console=", call3(20, console, (word)&vector, 1));
        print_result("GINUX_FIXTURE: pwrite-duplicate=", call4(18, copy, (word)"K\n", 2, 0));
        /* A number freed by close and reused is no longer the console. */
        call3(3, console, 0, 0);
        call3(3, copy, 0, 0);
        long reused = call3(2, (word)"/scenario", 0, 0);
        print_result("GINUX_FIXTURE: reused-same-number=", reused == console);
        print_result("GINUX_FIXTURE: write-reused=", call3(1, reused, (word)"K\n", 2));
        return 0;
    }
    case '!': {
        /* Thread stops retired by their own group's exit: exit_group SIGKILLs
         * every thread of the group, including one whose ptrace stop the
         * supervisor has reported and not yet resumed. The register read that
         * opens such a stop then fails with ESRCH; the stop is retired and its
         * death report retires the task. Treating it as fatal ended the
         * instance during a Rust build's tool processes. Repeated at volume,
         * with more spinning threads than the instance's vcpus, because the
         * window is between the wait that reports the stop and the read. */
        static char stacks[4][1 << 16] __attribute__((aligned(16)));
        long completed = 0;
        for (long round = 0; round < 4; ++round) {
            for (long child = 0; child < 2; ++child) {
                long pid = call3(57, 0, 0, 0);
                if (pid == 0) {
                    for (long at = 0; at < 3; ++at)
                        native_thread_spin(0x50f00, (word)(stacks[at] + sizeof stacks[at]));
                    for (volatile long spin = 0; spin < 100000; ++spin) {}
                    call3(231, 1, 0, 0);
                }
                if (pid < 0) { print_result("GINUX_FIXTURE: fork=", pid); return 90; }
                int status = 0;
                long waited = call4(61, pid, (word)&status, 0, 0);
                if (waited != pid) {
                    print_result("GINUX_FIXTURE: waited=", waited);
                    print_result("GINUX_FIXTURE: status=", status);
                    return 91;
                }
                ++completed;
            }
        }
        print_result("GINUX_FIXTURE: exit-group-children=", completed);
        print("GINUX_FIXTURE: exit-group-threads=PASS\n");
        return 0;
    }
    case '$': {
        /* getcwd is the caller's own working directory inside the instance
         * root: the kernel writes at most PATH_MAX bytes and answers ERANGE
         * for a shorter buffer, so the size cannot overrun the caller's
         * buffer. `char cwd[PATH_MAX + 1]` (4097) is the canonical idiom and
         * what libiberty's getpwd asks for; rejecting it with EPERM made
         * binutils' `as -g` (whose caller cleared $PWD) dereference the NULL
         * its getcwd returned. The path must be the instance's own, never the
         * host directory that backs it. */
        char path[8193];
        long created = call3(83, (word)"/tmp/deep", 0700, 0);
        long nested = call3(83, (word)"/tmp/deep/dir", 0700, 0);
        long entered = call3(80, (word)"/tmp/deep/dir", 0, 0);
        print_result("GINUX_FIXTURE: getcwd-created=",
                     (created == 0 || created == -17) && (nested == 0 || nested == -17));
        print_result("GINUX_FIXTURE: getcwd-entered=", entered);
        long length = call3(79, (word)path, 4097, 0);
        print_result("GINUX_FIXTURE: getcwd-path-max=", length);
        if (length > 0 && length < (long)sizeof path) {
            /* One write per line: the supervisor's audit records share stderr,
             * and a path split over writes could be read apart from its label. */
            static char line[64];
            const char *label = "GINUX_FIXTURE: getcwd-path=";
            word used = 0;
            while (*label) line[used++] = *label++;
            for (long at = 0; at < length - 1; ++at) line[used++] = path[at];
            line[used++] = '\n';
            call3(1, 1, (word)line, used);
        }
        print_result("GINUX_FIXTURE: getcwd-large=", call3(79, (word)path, 8192, 0));
        print_result("GINUX_FIXTURE: getcwd-short=", call3(79, (word)path, 1, 0));
        print_result("GINUX_FIXTURE: getcwd-null=", call3(79, 0, 4096, 0));
        return 0;
    }
    case '~': {
        /* The confined filesystem has no extended attributes: once its
         * arguments are valid and its path or descriptor resolves, a read
         * finds none, a list is empty and a change is not supported. */
        static const char *const forms[12] = {
            "GINUX_FIXTURE: setxattr=", "GINUX_FIXTURE: lsetxattr=",
            "GINUX_FIXTURE: fsetxattr=", "GINUX_FIXTURE: getxattr=",
            "GINUX_FIXTURE: lgetxattr=", "GINUX_FIXTURE: fgetxattr=",
            "GINUX_FIXTURE: listxattr=", "GINUX_FIXTURE: llistxattr=",
            "GINUX_FIXTURE: flistxattr=", "GINUX_FIXTURE: removexattr=",
            "GINUX_FIXTURE: lremovexattr=", "GINUX_FIXTURE: fremovexattr="};
        static char long_name[300], long_path[5000];
        const char *file = "/xattr/file", *name = "user.ginux";
        memset(xattr_buffer, 0xa5, sizeof xattr_buffer);
        memset(long_name, 'n', sizeof long_name - 1);
        memset(long_path, '/', sizeof long_path - 1);
        long fd = call3(2, (word)file, 0, 0);
        if (fd < 0) return 91;
        for (long at = 0; at < 12; ++at)
            print_result(forms[at], xattr_on(188 + at, at % 3 == 2 ? (word)fd : (word)file));
        if (scenario[1] == 'd') return 0;
        if (scenario[1] == 's') {
            /* Signals with a handler arriving at any stage of the calls, and
             * a thread issuing the same calls in the same address space. */
            static char stack[1 << 16] __attribute__((aligned(16)));
            struct { word handler, flags, restorer, mask; } action = {
                (word)restart_handler, 0x14000000 /* SA_RESTORER | SA_RESTART */,
                (word)sigchld_restorer, 0};
            int status = 0;
            long parent = call3(39, 0, 0, 0);
            if (call4(13, 10, (word)&action, 0, 8) != 0) return 92;
            call3(33, fd, 0, 0); /* xattr_rounds uses descriptor 0 */
            long child = call3(57, 0, 0, 0);
            if (child == 0) {
                for (int at = 0; at < 60; ++at) call3(62, parent, 10, 0);
                call3(231, 0, 0, 0);
            }
            long thread = native_thread_xattr(0x50f00, (word)(stack + sizeof stack));
            print_result("GINUX_FIXTURE: xattr-signal-rounds=", xattr_rounds(240));
            long waited = call4(61, child, (word)&status, 0, 0);
            for (long spin = 0; xattr_thread_kept < 0 && spin < 4000000000L; ++spin)
                __asm__ volatile("pause");
            print_result("GINUX_FIXTURE: xattr-thread-rounds=", thread > 0 ? xattr_thread_kept : thread);
            print_result("GINUX_FIXTURE: xattr-signals-handled=",
                         waited == child && status == 0 && restart_signals > 0);
            return 0;
        }
        print_result("GINUX_FIXTURE: listxattr-directory=", xattr_on(194, (word)"/xattr"));
        print_result("GINUX_FIXTURE: listxattr-size-query=", call3(194, (word)file, 0, 0));
        print_result("GINUX_FIXTURE: listxattr-missing=", xattr_on(194, (word)"/xattr/missing"));
        print_result("GINUX_FIXTURE: getxattr-dangling=", xattr_on(191, (word)"/xattr/dangling"));
        print_result("GINUX_FIXTURE: lgetxattr-dangling=", xattr_on(192, (word)"/xattr/dangling"));
        print_result("GINUX_FIXTURE: listxattr-below-file=", xattr_on(194, (word)"/xattr/file/x"));
        print_result("GINUX_FIXTURE: listxattr-loop=", xattr_on(194, (word)"/xattr/loop"));
        print_result("GINUX_FIXTURE: llistxattr-loop=", xattr_on(195, (word)"/xattr/loop"));
        print_result("GINUX_FIXTURE: listxattr-unsearchable=",
                     xattr_on(194, (word)"/xattr/private/file"));
        print_result("GINUX_FIXTURE: listxattr-null-path=", xattr_on(194, 0));
        print_result("GINUX_FIXTURE: listxattr-long-path=", xattr_on(194, (word)long_path));
        static const char *const paths[] = {
            "/", ".", "", "xattr/file", "/xattr/./../xattr/file", "/xattr/file/", "/xattr/via-dir/file",
            "/xattr/outside", "/proc", "/proc/self/status", "/proc/self/missing", "/proc/self/exe",
            "/proc/1", "/proc/999999", "/sys/fs/cgroup", "/sys/missing", "/dev", "/dev/null",
            "/dev/console", "/dev/missing", "/tmp", 0};
        long parity = 0, checked = 0;
        for (; paths[checked]; ++checked) {
            int same = xattr_path_parity(paths[checked]);
            if (!same) print_result("GINUX_FIXTURE: xattr-path-differs=", checked);
            parity += same;
        }
        print_result("GINUX_FIXTURE: xattr-paths-as-stat=", parity == checked);
        print_result("GINUX_FIXTURE: getxattr-empty-name=",
                     call4(191, (word)file, (word)"", (word)xattr_buffer, 64));
        print_result("GINUX_FIXTURE: getxattr-long-name=",
                     call4(191, (word)file, (word)long_name, (word)xattr_buffer, 64));
        print_result("GINUX_FIXTURE: removexattr-null-name=", call3(197, (word)file, 0, 0));
        print_result("GINUX_FIXTURE: setxattr-flags=",
                     call5(188, (word)file, (word)name, (word)"v", 1, 4));
        print_result("GINUX_FIXTURE: setxattr-size=",
                     call5(188, (word)file, (word)name, (word)"v", 65537, 0));
        print_result("GINUX_FIXTURE: setxattr-value=",
                     call5(188, (word)file, (word)name, 1, 1, 0));
        print_result("GINUX_FIXTURE: fsetxattr-flags=",
                     call5(190, fd, (word)name, (word)"v", 1, 4));
        print_result("GINUX_FIXTURE: fsetxattr-size=",
                     call5(190, fd, (word)name, (word)"v", 65537, 0));
        print_result("GINUX_FIXTURE: fgetxattr-empty-name=",
                     call4(193, fd, (word)"", (word)xattr_buffer, 64));
        long reference = call3(2, (word)file, 0x200000 /* O_PATH */, 0);
        long process = call3(2, (word)"/proc/self/status", 0, 0);
        long null = call3(2, (word)"/dev/null", 0, 0);
        int ends[2] = {-1, -1};
        call3(293, (word)ends, 0, 0);
        const struct { const char *label; word fd; int open; } descriptors[] = {
            {"GINUX_FIXTURE: fxattr-closed=", 200, 0}, {"GINUX_FIXTURE: fxattr-negative=", (word)-1, 0},
            {"GINUX_FIXTURE: fxattr-o-path=", (word)reference, 0},
            {"GINUX_FIXTURE: fxattr-procfs=", (word)process, 1},
            {"GINUX_FIXTURE: fxattr-device=", (word)null, 1},
            {"GINUX_FIXTURE: fxattr-pipe=", (word)ends[0], 1},
            {"GINUX_FIXTURE: fxattr-console=", 1, 1}};
        for (word at = 0; at < sizeof descriptors / sizeof *descriptors; ++at) {
            int as_expected = 1;
            for (long number = 190; number < 200; number += 3)
                as_expected &= xattr_on(number, descriptors[at].fd)
                    == (descriptors[at].open ? xattr_absent(number) : -9);
            print_result(descriptors[at].label, as_expected);
        }
        print_result("GINUX_FIXTURE: xattr-buffer-untouched=", xattr_buffer_untouched());
        return 0;
    }
    case '>': {
        /* A thread that is not its group's leader execs: Linux kills the
         * other threads and the new program goes on as the leader. A child
         * process does it first, so that its parent can give up waiting. The
         * exec runs this scenario again with "held" or "after-exec". */
        const char *argument = stack[0] > 1 ? (const char *)stack[2] : "";
        if (*argument == 'h') return 9;
        if (scenario[1] == 'r') {
            print_result("GINUX_FIXTURE: thread-exec-shared-table=",
                         thread_exec_rounds(0x50f00, 0, 140));
            print_result("GINUX_FIXTURE: thread-exec-own-table=",
                         thread_exec_rounds(0x50b00, 0, 140));
            print_result("GINUX_FIXTURE: thread-exec-killed=",
                         thread_exec_rounds(0x50f00, 1, 80) + thread_exec_rounds(0x50b00, 1, 80));
            return 0;
        }
        if (*argument == 'a') {
            char version[8];
            long self = call3(39, 0, 0, 0);
            print_result("GINUX_FIXTURE: thread-exec-pid=", self);
            print_result("GINUX_FIXTURE: thread-exec-tid=", call3(186, 0, 0, 0));
            print_result("GINUX_FIXTURE: thread-exec-ppid=", call3(110, 0, 0, 0));
            print_result("GINUX_FIXTURE: thread-exec-virtual-read=",
                         call3(0, 10000, (word)version, sizeof version));
            print_result("GINUX_FIXTURE: thread-exec-open=",
                         call3(2, (word)"/scenario", 0, 0) >= 0);
            print_result("GINUX_FIXTURE: thread-exec-mkdir=",
                         call3(83, (word)(self == 1 ? "/tmp/thread-exec-init"
                                                    : "/tmp/thread-exec-child"), 0755, 0));
            return self == 1 ? 0 : 7;
        }
        const word thread = 0x50f00; /* VM|FS|FILES|SIGHAND|THREAD|SYSVSEM */
        word stacks = call6(9, 0, 32768, 3, 0x22, -1, 0);
        static volatile long unused;

        long child = call3(57, 0, 0, 0);
        if (child == 0) {
            native_thread_call(thread, stacks + 16384, 202, (word)&thread_exec_idle,
                               0 /* FUTEX_WAIT */, &unused);
            print_result("GINUX_FIXTURE: thread-exec-idle=",
                         thread_exec_blocked(&thread_exec_idle));
            return thread_exec_from_thread(stacks + 32768, "after-exec");
        }
        long status = thread_exec_wait(child);
        print_result("GINUX_FIXTURE: thread-exec-child-status=", status);
        if (status != 7) return 1;

        /* The exec also ends a thread whose call waits in the supervisor: the
         * open of a FIFO holds the filesystem read lease and a mkdir is
         * deferred behind it. */
        call3(133, (word)"/tmp/thread-exec-gate", 0010600, 0);
        long holder = call3(57, 0, 0, 0);
        if (holder == 0) call3(231, call3(2, (word)"/tmp/thread-exec-gate", 0, 0) < 0, 0, 0);
        /* Bounded sleeps stand in for knowing that the holder is blocked in
         * its open and the thread is waiting in its mkdir. */
        thread_exec_sleep(200);
        child = call3(57, 0, 0, 0);
        if (child == 0) {
            native_thread_call(thread, stacks + 16384, 83, (word)"/tmp/thread-exec-deferred",
                               0755, &unused);
            thread_exec_sleep(200);
            return thread_exec_from_thread(stacks + 32768, "held");
        }
        status = thread_exec_wait(child);
        print_result("GINUX_FIXTURE: thread-exec-deferred-status=", status);
        if (status != 9) return 1;
        call3(2, (word)"/tmp/thread-exec-gate", 1 /* O_WRONLY */, 0);
        print_result("GINUX_FIXTURE: thread-exec-holder-status=", thread_exec_wait(holder));

        /* The same from the instance's first process. */
        return thread_exec_from_thread(stacks + 32768, "after-exec");
    }
    case '#': {
        /* Processes that hide their memory from the supervisor. 'd' clears the
         * dumpable flag, 'r' does so and does not run another program at the
         * end, 's' does so and sends to the network, 'x' runs a program file of
         * mode 0111. The process that started them stays ordinary and checks
         * that it is still treated so. With 't' nothing is hidden: worker
         * threads send to the network. 'm' takes the result of a call away
         * while it runs; a third letter names the case (see race_main). */
        if (scenario[1] == 'm') return race_main(scenario[2]);
        if (scenario[1] == 't') {
            source_socket = call3(41, 2, 2, 0);
            source_connect = source_address = -1000;
            hidden_thread_work = source_private_work;
            print_result("GINUX_FIXTURE: private-thread=", hidden_thread_round(0));
            print_result("GINUX_FIXTURE: private-thread-connect=", source_connect);
            print_result("GINUX_FIXTURE: private-thread-address=", source_address);
            print_result("GINUX_FIXTURE: creator-address=", source_bound_address());
            hidden_thread_work = source_work;
            print_result("GINUX_FIXTURE: shared-thread=", hidden_thread_round(0));
            print_result("GINUX_FIXTURE: shared-thread-connect=", source_connect);
            print_result("GINUX_FIXTURE: shared-thread-address=", source_address);
            print_result("GINUX_FIXTURE: creator-address=", source_bound_address());
            return 0;
        }
        if ((long)stack[0] > 1) {
            const char *role = (const char *)stack[2];
            if (*role == 'a') {
                /* After an exec a readable program is dumpable again. */
                print_result("GINUX_FIXTURE: hidden-exec-dumpable=", call3(157, 3, 0, 0) == 1);
                call3(157, 4, 0, 0);
                long tid = call3(218 /* set_tid_address */, (word)&hidden_cells.tid, 0, 0);
                print_result("GINUX_FIXTURE: hidden-exec-tid=", tid == call3(186, 0, 0, 0)
                             && tid == call3(39, 0, 0, 0));
                print_result("GINUX_FIXTURE: hidden-exec-fork=", hidden_fork_round());
                return 0;
            }
            print_result("GINUX_FIXTURE: unreadable-hidden=", call3(157, 3, 0, 0) != 1);
            hidden_calls("/tmp/unreadable.sock");
            return 0;
        }
        static const char *const again[] = {"/usr/bin/bash", "again", 0};
        static const char *const unreadable[] = {"/usr/bin/unreadable", "unreadable", 0};
        int status = -1;
        /* The supervisor's first copy into a program is an ordinary one here,
         * and with 'x' one into the hidden program. */
        if (scenario[1] != 'x')
            print_result("GINUX_FIXTURE: ordinary-fork=", hidden_fork_round());
        long child = call3(57, 0, 0, 0);
        if (child == 0) {
            if (scenario[1] == 'x') {
                print_result("GINUX_FIXTURE: unreadable-exec=",
                             call3(59, (word)unreadable[0], (word)unreadable, 0));
                return 1;
            }
            print_result("GINUX_FIXTURE: hidden-prctl=", call3(157, 4 /* PR_SET_DUMPABLE */, 0, 0));
            print_result("GINUX_FIXTURE: hidden-dumpable=", call3(157, 3, 0, 0));
            if (scenario[1] == 's') {
                /* Its socket cannot be bound to the instance's source address. */
                struct { unsigned short family, port; unsigned address, zero[2]; } to = {
                    2, 0xa146 /* 18081 */, 0x0100007f, {0, 0}};
                long udp = call3(41, 2, 2, 0);
                print_result("GINUX_FIXTURE: hidden-source-send=",
                             call6(44, udp, (word)"s", 1, 0, (word)&to, sizeof to));
                print_result("GINUX_FIXTURE: hidden-source-connect=",
                             call3(42, udp, (word)&to, sizeof to));
                return 0;
            }
            hidden_calls("/tmp/hidden.sock");
            print_result("GINUX_FIXTURE: hidden-still-dumpable=", call3(157, 3, 0, 0));
            if (scenario[1] == 'r') return 0;
            call3(59, (word)again[0], (word)again, 0);
            return 1;
        }
        long waited = call4(61, child, (word)&status, 0, 0);
        print_result("GINUX_FIXTURE: hidden-end=", waited == child ? status : waited);
        /* An ordinary program's read-only cell stays as it was, as the normal
         * copy leaves it; only a copy through ptrace would change it. */
        volatile int *cell = (volatile int *)call6(9, 0, 4096, 3, 0x22, (word)-1, 0);
        *cell = 77777;
        call3(10, (word)cell, 4096, 1 /* PROT_READ */);
        child = call5(56, 0x100011 /* CLONE_PARENT_SETTID|SIGCHLD */, 0, (word)cell, 0, 0);
        if (child == 0) call3(231, 0, 0, 0);
        call4(61, child, 0, 0, 0);
        print_result("GINUX_FIXTURE: ordinary-read-only-cell=", *cell);
        print_result("GINUX_FIXTURE: ordinary-clone3-thread=", hidden_thread_round(1));
        return 0;
    }
    case ',': {
        /* The death of a program in the middle of a call is its own affair:
         * the instance and every other program go on. */
        kill_socket = (int)call3(41, 1, 2 /* SOCK_DGRAM */, 0);
        if (kill_socket < 0) return 82;
        const char which = scenario[1];
        if (which == 'o') kill_rounds("open", kill_open, 40);
        if (which == 'm') kill_rounds("sendmsg", kill_send, 40);
        if (which == 't') kill_rounds("clone-thread", kill_clone_thread, 40);
        if (which == '3') kill_rounds("clone3-thread", kill_clone3_thread, 40);
        if (which == 'f') kill_rounds("fork", kill_fork, 40);
        if (which == 'c') kill_rounds("clone3", kill_clone3, 40);
        if (which == 'v') kill_rounds("vfork", kill_vfork, 40);
        if (which == 'x') {
            /* An exec ends the other threads one by one, while they create
             * processes. The new program has whatever children were made.
             * Threads with descriptors of their own do not hold the exec up
             * while they are inside a fork. */
            static struct kill_task busy[2];
            long waited = 0;
            for (int round = 0; round < 60; ++round) {
                long child = call3(57, 0, 0, 0);
                if (child == 0) {
                    char *const program[] = {(char *)"/usr/bin/bash", (char *)"reap-all", 0};
                    for (int at = 0; at < 2; ++at) {
                        busy[at].call = at ? kill_fork : kill_clone3;
                        robust_thread_run(0x10b00, (word)(busy[at].stack + sizeof busy[at].stack),
                                          0, 0, kill_loop, &busy[at]);
                    }
                    wait_changed(&busy[round % 2].ready, 0);
                    kill_delay(round);
                    call3(59, (word)program[0], (word)program, 0);
                    call3(231, 1, 0, 0);
                }
                waited += reaped_with(child, 0);
            }
            print_result("GINUX_FIXTURE: exec-among-forks=", waited);
        }
        print_result("GINUX_FIXTURE: fork-after=", hidden_fork_round());
        return 0;
    }
    case '^': {
        /* Threads are joined over a futex and never reaped by wait4, so more
         * of them one after another than the instance has task slots must
         * still run. A child process stays waitable afterwards. */
        static volatile int tid_cell;
        word thread_stack = call6(9, 0, 16384, 3, 0x22, -1, 0);
        /* VM|FS|FILES|SIGHAND|THREAD|SYSVSEM|CHILD_CLEARTID */
        const word thread = 0x250f00;
        long exits = 0;
        for (int at = 0; at < 200; ++at) {
            tid_cell = 1;
            if (native_thread_exit_spawn(thread, thread_stack + 16384, &tid_cell) <= 0) break;
            /* The cell clears once the kernel has finished with the thread. */
            while (tid_cell) call6(202, (word)&tid_cell, 0 /* FUTEX_WAIT */, 1, 0, 0, 0);
            ++exits;
        }
        print_result("GINUX_FIXTURE: thread-exits=", exits);
        int status = 0;
        long pid = call3(57, 0, 0, 0);
        if (pid == 0) call3(231, 7, 0, 0);
        long waited = pid > 0 ? call4(61, pid, (word)&status, 0, 0) : -1;
        print_result("GINUX_FIXTURE: thread-exit-child-status=",
                     waited == pid ? (status >> 8) & 0xff : -1);
        /* A task killed while its stop is deferred must not have that stop
         * replayed on its dead pid. A blocks in open on a FIFO and holds the
         * filesystem read lease; B's mkdir is deferred behind it. */
        static const word pause[2] = {0, 200000000};
        static int pause_word = 0;
        call3(133, (word)"/tmp/gate", 0010600, 0);
        long holder = call3(57, 0, 0, 0);
        if (holder == 0) call3(231, call3(2, (word)"/tmp/gate", 0, 0) < 0, 0, 0);
        /* Bounded sleeps stand in for knowing that A is blocked in its open
         * and B is waiting in its mkdir. */
        call6(202, (word)&pause_word, 128 /* FUTEX_WAIT_PRIVATE */, 0, (word)pause, 0, 0);
        long victim = call3(57, 0, 0, 0);
        if (victim == 0) call3(231, call3(83, (word)"/tmp/deferred", 0755, 0), 0, 0);
        call6(202, (word)&pause_word, 128, 0, (word)pause, 0, 0);
        call3(62, victim, 9, 0);
        waited = call4(61, victim, (word)&status, 0, 0);
        print_result("GINUX_FIXTURE: deferred-victim-signal=",
                     waited == victim ? status & 0x7f : -1);
        call3(2, (word)"/tmp/gate", 1 /* O_WRONLY */, 0);
        waited = call4(61, holder, (word)&status, 0, 0);
        print_result("GINUX_FIXTURE: deferred-holder-status=",
                     waited == holder ? (status >> 8) & 0xff : -1);
        return 0;
    }
    default:
        return 81;
    }
}

__asm__(".global _start\n"
        "_start:\n"
        "mov %rsp, %rdi\n"
        "and $-16, %rsp\n"
        "call native_fixture_main\n"
        "mov %rax, %rdi\n"
        "mov $231, %rax\n"
        "syscall\n");
