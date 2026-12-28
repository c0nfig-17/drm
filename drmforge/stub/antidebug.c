#define _GNU_SOURCE
#include "antidebug.h"
#include "sha256.h"

#include <fcntl.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/ptrace.h>
#include <sys/types.h>
#include <sys/wait.h>

/* Lee un fichero pequeño por completo. Devuelve bytes leídos o -1. */
static ssize_t read_all(const char *path, char *buf, size_t cap) {
    int fd = open(path, O_RDONLY);
    if (fd < 0) return -1;
    ssize_t total = 0;
    for (;;) {
        ssize_t n = read(fd, buf + total, cap - 1 - total);
        if (n < 0) { close(fd); return -1; }
        if (n == 0) break;
        total += n;
        if ((size_t)total >= cap - 1) break;
    }
    close(fd);
    buf[total] = '\0';
    return total;
}

int drmf_check_tracerpid(void) {
    char buf[4096];
    if (read_all("/proc/self/status", buf, sizeof(buf)) < 0) return DRMF_ERROR;
    char *p = strstr(buf, "TracerPid:");
    if (!p) return DRMF_ERROR;
    long pid = strtol(p + 10, NULL, 10);
    return pid != 0 ? DRMF_DETECTED : DRMF_CLEAN;
}

int drmf_check_ptrace_self(void) {
    /* Hijo que intenta auto-trazarse. Si ya hay un tracer en el árbol (el
     * debugger sigue forks), PTRACE_TRACEME devuelve -1. El hijo NO hace
     * execve, así que el proceso principal queda intacto para su propio
     * execve posterior. */
    pid_t pid = fork();
    if (pid < 0) return DRMF_ERROR;
    if (pid == 0) {
        long r = ptrace(PTRACE_TRACEME, 0, 0, 0);
        _exit(r == -1 ? 1 : 0);
    }
    int st;
    if (waitpid(pid, &st, 0) < 0) return DRMF_ERROR;
    if (!WIFEXITED(st)) return DRMF_ERROR;
    return WEXITSTATUS(st) == 1 ? DRMF_DETECTED : DRMF_CLEAN;
}

static inline uint64_t rdtsc(void) {
    uint32_t a, d;
    __asm__ volatile("rdtsc" : "=a"(a), "=d"(d));
    return ((uint64_t)d << 32) | a;
}

int drmf_check_timing_rdtsc(uint64_t threshold) {
    if (threshold == 0) threshold = 300000ULL; /* conservador; audit por defecto */
    /* Tomamos el mínimo de varias medidas de un tramo corto: el single-step
     * de un debugger infla enormemente incluso el mínimo. */
    uint64_t best = (uint64_t)-1;
    for (int r = 0; r < 8; r++) {
        uint64_t t0 = rdtsc();
        volatile uint64_t acc = 0;
        for (int i = 0; i < 32; i++) acc += (uint64_t)i * 2654435761ULL;
        uint64_t t1 = rdtsc();
        uint64_t d = t1 - t0;
        if (d < best) best = d;
        (void)acc;
    }
    return best > threshold ? DRMF_DETECTED : DRMF_CLEAN;
}

int drmf_check_parent(void) {
    char path[64];
    char comm[256];
    pid_t ppid = getppid();
    snprintf(path, sizeof(path), "/proc/%d/comm", (int)ppid);
    if (read_all(path, comm, sizeof(comm)) < 0) return DRMF_ERROR;
    char *nl = strchr(comm, '\n');
    if (nl) *nl = '\0';
    static const char *bad[] = {
        "gdb", "lldb", "strace", "ltrace", "radare2", "r2", "rr",
        "valgrind", "drinfo", "ida", "ida64", "edb", "x64dbg", NULL};
    for (int i = 0; bad[i]; i++) {
        if (strstr(comm, bad[i])) return DRMF_DETECTED;
    }
    return DRMF_CLEAN;
}

int drmf_check_ldpreload(void) {
    if (getenv("LD_PRELOAD")) return DRMF_DETECTED;
    if (getenv("LD_AUDIT")) return DRMF_DETECTED;
    return DRMF_CLEAN;
}

void drmf_sha256_region(const void *start, size_t len, unsigned char out[32]) {
    drmf_sha256(start, len, out);
}

size_t drmf_count_int3(const void *start, size_t len) {
    const unsigned char *p = (const unsigned char *)start;
    size_t n = 0;
    for (size_t i = 0; i < len; i++)
        if (p[i] == 0xCC) n++;
    return n;
}
