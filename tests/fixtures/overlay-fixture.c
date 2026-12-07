/* Freestanding x86-64 workload for scripts/test-overlay-root.sh, installed as
 * /usr/bin/bash. The scenario is the first byte of /scenario in the instance
 * root:
 *
 *   w  exit 0 at once;
 *   d  read 16 bytes from /dev/zero (all zero) and 16 from /dev/urandom:
 *      exit 0, or 10 to 15 naming the step that failed;
 *   f  write 1 MiB blocks to /fill until a write fails: exit 28 for ENOSPC,
 *      29 for EDQUOT, 2 for another error, 3 when 64 GiB went in without one;
 *   p  sleep for ten minutes (a run to kill), then exit 0.
 */
typedef unsigned long word;

void *memset(void *destination, int value, word length)
{
    unsigned char *bytes = destination;
    for (word at = 0; at < length; ++at) bytes[at] = (unsigned char)value;
    return destination;
}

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

enum { READ = 0, WRITE = 1, CLOSE = 3, NANOSLEEP = 35, EXIT_GROUP = 231, OPENAT = 257 };
enum { AT_FDCWD = -100, O_RDONLY = 0, O_WRONLY = 1, O_CREAT = 0100, O_TRUNC = 01000 };

static __attribute__((noreturn)) void finish(int code)
{
    for (;;) call3(EXIT_GROUP, (word)code, 0, 0);
}

static long open_path(const char *path, long flags)
{
    return call4(OPENAT, (word)AT_FDCWD, (word)path, (word)flags, 0644);
}

/* 16 bytes from DEVICE; with `zero`, all must be zero. */
static int read_device(const char *device, int zero)
{
    unsigned char buffer[16];
    long descriptor = open_path(device, O_RDONLY);
    if (descriptor < 0) return 0;
    word got = 0;
    while (got < sizeof buffer) {
        long count = call3(READ, (word)descriptor, (word)(buffer + got), sizeof buffer - got);
        if (count <= 0) break;
        got += (word)count;
    }
    call3(CLOSE, (word)descriptor, 0, 0);
    if (got != sizeof buffer) return 0;
    if (zero) {
        for (word at = 0; at < sizeof buffer; ++at)
            if (buffer[at]) return 0;
    }
    return 1;
}

static unsigned char block[1 << 20];

static int fill(void)
{
    long descriptor = open_path("/fill", O_WRONLY | O_CREAT | O_TRUNC);
    if (descriptor < 0) return descriptor == -28 ? 28 : descriptor == -122 ? 29 : 2;
    for (word index = 0; index < sizeof block; ++index) block[index] = (unsigned char)(index * 31 + 7);
    for (word written = 0; written < (64ul << 30);) {
        long count = call3(WRITE, (word)descriptor, (word)block, sizeof block);
        if (count == -28) return 28;
        if (count == -122) return 29;
        if (count <= 0) return 2;
        written += (word)count;
    }
    return 3;
}

void _start(void)
{
    char scenario = 0;
    long descriptor = open_path("/scenario", O_RDONLY);
    if (descriptor >= 0) {
        call3(READ, (word)descriptor, (word)&scenario, 1);
        call3(CLOSE, (word)descriptor, 0, 0);
    }
    switch (scenario) {
    case 'w':
        finish(0);
    case 'd':
        if (!read_device("/dev/zero", 1)) finish(10);
        if (!read_device("/dev/urandom", 0)) finish(11);
        finish(0);
    case 'f':
        finish(fill());
    case 'p': {
        word interval[2] = {600, 0};
        call3(NANOSLEEP, (word)interval, 0, 0);
        finish(0);
    }
    default:
        finish(81);
    }
}
