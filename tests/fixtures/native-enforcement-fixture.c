/* Freestanding x86-64 workload for scripts/test-native-enforcement.py: tries
 * changes inside and outside what the recipe grants, then its limits, and
 * prints one `NAME=result` line for each. */
typedef unsigned long word;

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
#define CALL(n, a, b, c) call6(n, (word)(a), (word)(b), (word)(c), 0, 0, 0)
#define CWD ((word)-100)

static void report(const char *name, long value)
{
    char line[96];
    int at = 0;
    while (name[at]) { line[at] = name[at]; ++at; }
    line[at++] = '=';
    if (value < 0) { line[at++] = '-'; value = -value; }
    char digits[24];
    int count = 0;
    do { digits[count++] = (char)('0' + value % 10); value /= 10; } while (value);
    while (count) line[at++] = digits[--count];
    line[at++] = '\n';
    CALL(1, 1, line, at);
}

/* 0 for a descriptor, which is closed. */
static long opened(const char *path, int flags)
{
    long fd = CALL(2, path, flags, 0644);
    if (fd < 0) return fd;
    CALL(3, fd, 0, 0);
    return 0;
}

static void files(void)
{
    enum { WRITE = 1, CREATE = 0100, TRUNCATE = 01000 };
    report("create-listed", opened("/work/new", WRITE | CREATE));
    report("create-unlisted", opened("/home/new", WRITE | CREATE));
    report("create-root", opened("/new", WRITE | CREATE));
    report("create-neighbour", opened("/work-other/new", WRITE | CREATE));
    report("create-denied", opened("/work/locked/new", WRITE | CREATE));
    report("create-through-link", opened("/work/link-home/new", WRITE | CREATE));
    report("create-dotdot", opened("/work/../home/new", WRITE | CREATE));
    report("write-unlisted", opened("/home/old", WRITE));
    report("write-unlisted-missing", opened("/home/none", WRITE));
    report("read-unlisted", opened("/home/old", 0));
    report("truncate-unlisted", CALL(76, "/home/old", 0, 0));
    report("chmod-unlisted", CALL(90, "/home/old", 0600, 0));
    report("unlink-unlisted", CALL(87, "/home/old", 0, 0));
    report("unlink-unlisted-missing", CALL(87, "/home/none", 0, 0));
    report("mkdir-listed", CALL(83, "/work/dir", 0755, 0));
    report("mkdir-unlisted", CALL(83, "/home/dir", 0755, 0));
    report("mkdir-unlisted-exists", CALL(83, "/home", 0755, 0));
    report("symlink-unlisted", CALL(88, "/x", "/home/link", 0));
    report("rename-out", CALL(82, "/work/new", "/home/new", 0));
    report("rename-in", CALL(82, "/home/old", "/work/old", 0));
    report("link-in", call6(265, CWD, (word)"/home/old", CWD, (word)"/work/old", 0, 0));
    long fd = CALL(2, "/home/old", 0, 0);
    report("fchmod-unlisted", CALL(91, fd, 0600, 0));
    CALL(3, fd, 0, 0);
    /* /data is in `write` only. */
    report("write-only-write", opened("/data/old", WRITE | CREATE | TRUNCATE));
    report("write-only-create", opened("/data/new", WRITE | CREATE));
    report("rename-write-only", CALL(82, "/data/old", "/data/new", 0));
    /* /drop is in `create` only. */
    report("create-only-create", opened("/drop/new", WRITE | CREATE));
    report("create-only-write", opened("/drop/old", WRITE | CREATE));
    report("create-only-replace", CALL(82, "/work/new", "/drop/old", 0));
    report("null-listed", opened("/dev/null", WRITE | CREATE | TRUNCATE));
    report("random-unlisted", opened("/dev/random", WRITE));
    report("random-read", opened("/dev/random", 0));
    report("dev-file", opened("/dev/file", WRITE | CREATE));
}

static char stacks[8][4096] __attribute__((aligned(16)));

/* A pipe nobody writes to: reading it waits until the reader is killed. */
__attribute__((used)) static int never[2];
__attribute__((used)) static char unread;

static long thread(char *top)
{
    long result;
    /* VM, FS, FILES, SIGHAND, THREAD, SYSVSEM */
    __asm__ volatile("syscall\n"
                     "test %%rax, %%rax\n"
                     "jnz 1f\n"
                     "2: xor %%eax, %%eax\n"
                     "movslq never(%%rip), %%rdi\n"
                     "lea unread(%%rip), %%rsi\n"
                     "mov $1, %%edx\n"
                     "syscall\n"
                     "jmp 2b\n"
                     "1:\n"
                     : "=a"(result)
                     : "a"(56L), "D"(0x50f00L), "S"(top), "d"(0L)
                     : "rcx", "r11", "memory");
    return result;
}

static void processes(void)
{
    long children[32], last = CALL(22, never, 0, 0);
    report("pipe", last);
    int count = 0;
    while (count < 32) {
        last = CALL(57, 0, 0, 0);
        if (last == 0) for (;;) CALL(0, never[0], &unread, 1);
        if (last < 0) break;
        children[count++] = last;
    }
    report("processes", count);
    report("process-refusal", last < 0 ? last : 0);
    /* clone3 with only an exit signal. */
    word arguments[8] = {0, 0, 0, 0, 17, 0, 0, 0};
    last = CALL(435, arguments, sizeof arguments, 0);
    if (last == 0) CALL(231, 0, 0, 0);
    report("clone3-refusal", last < 0 ? last : 0);
    /* Threads do not count against the process limit, only the other one. */
    int threads = 0;
    while (threads < 8) {
        last = thread(stacks[threads] + 4096);
        if (last < 0) break;
        ++threads;
    }
    report("threads", threads);
    report("thread-refusal", last < 0 ? last : 0);
    for (int at = 0; at < count; ++at) {
        CALL(62, children[at], 9, 0);
        call6(61, (word)children[at], 0, 0, 0, 0, 0);
    }
    last = CALL(57, 0, 0, 0);
    if (last == 0) CALL(231, 0, 0, 0);
    report("after-reaping", last < 0 ? last : 0);
    if (last > 0) call6(61, (word)last, 0, 0, 0, 0, 0);
}

static void memory(void)
{
    int status = 0;
    long child = CALL(57, 0, 0, 0);
    if (child == 0) {
        for (int mib = 0; mib < 128; ++mib) {
            char *page = (char *)call6(9, 0, 1 << 20, 3, 0x22, (word)-1, 0);
            if ((word)page > (word)-4096) CALL(231, 2, 0, 0);
            for (int at = 0; at < 1 << 20; at += 4096) ((volatile char *)page)[at] = 1;
        }
        CALL(231, 0, 0, 0);
    }
    call6(61, (word)child, (word)&status, 0, 0, 0, 0);
    report("memory-status", status);
}

__attribute__((used)) int enforcement_main(void)
{
    files();
    memory();
    processes();
    report("done", 1);
    return 0;
}

__asm__(".global _start\n"
        "_start:\n"
        "and $-16, %rsp\n"
        "call enforcement_main\n"
        "mov %rax, %rdi\n"
        "mov $231, %rax\n"
        "syscall\n");
