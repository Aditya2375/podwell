/* Static in-container test binary. Prints CHECK lines that the isolation
 * runner asserts on. No NSS calls, so static glibc linking is safe. */
#define _GNU_SOURCE
#include <dirent.h>
#include <errno.h>
#include <ifaddrs.h>
#include <net/if.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/ptrace.h>
#include <fcntl.h>
#include <sys/reboot.h>
#include <sys/wait.h>
#include <unistd.h>

static void check(const char *name, int pass, const char *detail) {
    printf("CHECK %s %s %s\n", name, pass ? "PASS" : "FAIL", detail);
    fflush(stdout);
}

static long capeff(void) {
    FILE *f = fopen("/proc/self/status", "r");
    if (!f) return -1;
    char line[256];
    long val = -1;
    while (fgets(line, sizeof line, f))
        if (strncmp(line, "CapEff:", 7) == 0) { val = strtol(line + 7, NULL, 16); break; }
    fclose(f);
    return val;
}

static int mode_report(void) {
    char host[256] = {0};
    gethostname(host, sizeof host - 1);
    printf("INFO pid %ld\n", (long)getpid());
    printf("INFO hostname %s\n", host);
    check("pid-one", getpid() == 1, "container init must be pid 1");
    check("hostname", strcmp(host, "pw-test-host") == 0, host);

    long cap = capeff();
    char detail[64];
    snprintf(detail, sizeof detail, "CapEff=0x%lx", cap);
    check("no-capabilities", cap == 0, detail);

    struct ifaddrs *ifa = NULL;
    int up_links = 0;
    if (getifaddrs(&ifa) == 0) {
        for (struct ifaddrs *p = ifa; p; p = p->ifa_next)
            /* a fresh net namespace can still contain downed virtual tunnel
             * devices on some kernels; what must be empty is live links */
            if (p->ifa_name && strcmp(p->ifa_name, "lo") != 0 &&
                (p->ifa_flags & IFF_UP)) up_links++;
        freeifaddrs(ifa);
    }
    snprintf(detail, sizeof detail, "up non-loopback links=%d", up_links);
    check("no-network", up_links == 0, detail);

    int entries = 0;
    DIR *d = opendir("/");
    if (d) { while (readdir(d)) entries++; closedir(d); }
    snprintf(detail, sizeof detail, "root entries=%d", entries);
    check("small-rootfs", entries > 0 && entries < 16, detail);

    errno = 0;
    int rc = mount("none", "/mnt", "tmpfs", 0, NULL);
    snprintf(detail, sizeof detail, "errno=%d", errno);
    check("mount-blocked", rc < 0 && errno == EPERM, detail);

    /* ptrace needs no capability and is not filesystem-dependent, so EPERM
     * here can only come from the seccomp filter, not from dropped caps */
    errno = 0;
    rc = ptrace(PTRACE_TRACEME, 0, 0, 0);
    snprintf(detail, sizeof detail, "errno=%d", errno);
    check("ptrace-blocked", rc < 0 && errno == EPERM, detail);

    errno = 0;
    rc = reboot(0x1234567);
    snprintf(detail, sizeof detail, "errno=%d", errno);
    check("reboot-blocked", rc < 0 && errno == EPERM, detail);
    return 0;
}

static int mode_memhog(void) {
    /* backstop: even a missed OOM must not hold the harness forever */
    alarm(50);
    /* decisive diagnostic: which cgroup is this process actually in, and
     * what limit does it see? (cgroup-ns view, /proc only) */
    {
        char b[256];
        int f = open("/proc/self/cgroup", O_RDONLY);
        if (f >= 0) { ssize_t r = read(f, b, sizeof b - 1); close(f);
            if (r > 0) { b[r] = 0; printf("INFO self-cgroup %s", b); } }
        f = open("/proc/self/uid_map", O_RDONLY);
        if (f >= 0) { ssize_t r = read(f, b, sizeof b - 1); close(f);
            if (r > 0) { b[r] = 0; printf("INFO uid_map %s", b); } }
        fflush(stdout);
    }
    size_t total = 256L * 1024 * 1024, chunk = 1024 * 1024;
    for (size_t off = 0; off < total; off += chunk) {
        char *p = malloc(chunk);
        if (!p) { puts("INFO malloc returned NULL"); return 3; }
        memset(p, 1, chunk);
    }
    puts("INFO survived 256MiB");
    return 0;
}

static int mode_forkbomb(void) {
    int spawned = 0, failed = 0;
    for (int i = 0; i < 50; i++) {
        pid_t p = fork();
        if (p == 0) _exit(0);
        if (p < 0) failed++;
        else spawned++;
    }
    while (wait(NULL) > 0) {}
    printf("INFO spawned %d forkfail %d\n", spawned, failed);
    check("pids-capped", failed > 0, "fork must hit pids.max");
    return 0;
}

static int mode_sleep(void) {
    puts("INFO sleeping");
    fflush(stdout);
    for (;;) pause();
    return 0; /* unreachable */
}

static int mode_env(void) {
    const char *v = getenv("PWTEST");
    const char *veq = getenv("PWEQ");
    char cwd[512];
    char detail[600];
    snprintf(detail, sizeof detail, "PWTEST=%s", v ? v : "(unset)");
    check("env-passed", v && strcmp(v, "kolkata-22") == 0, detail);
    /* covers the --env=KEY=VALUE equals form end to end */
    snprintf(detail, sizeof detail, "PWEQ=%s", veq ? veq : "(unset)");
    check("env-equals-form", veq && strcmp(veq, "dumdum-7") == 0, detail);
    if (!getcwd(cwd, sizeof cwd)) cwd[0] = '\0';
    snprintf(detail, sizeof detail, "cwd=%s", cwd);
    check("workdir", strcmp(cwd, "/etc") == 0, detail);
    return 0;
}

static int mode_rotest(void) {
    char detail[64];
    int fd = open("/etc/passwd", O_WRONLY | O_APPEND);
    int e = errno;
    if (fd >= 0) close(fd);
    /* EROFS from the read-only mount; real root can see EACCES first when
     * the file mode bits deny the write before the ro mount is consulted */
    snprintf(detail, sizeof detail, "errno=%d", e);
    check("rootfs-readonly", fd < 0 && (e == EROFS || e == EACCES), detail);
    return 0;
}

int main(int argc, char **argv) {
    const char *mode = argc > 1 ? argv[1] : "report";
    if (strcmp(mode, "report") == 0) return mode_report();
    if (strcmp(mode, "exit42") == 0) return 42;
    if (strcmp(mode, "memhog") == 0) return mode_memhog();
    if (strcmp(mode, "forkbomb") == 0) return mode_forkbomb();
    if (strcmp(mode, "sleep") == 0) return mode_sleep();
    if (strcmp(mode, "env") == 0) return mode_env();
    if (strcmp(mode, "rotest") == 0) return mode_rotest();
    fprintf(stderr, "payload: unknown mode %s\n", mode);
    return 2;
}
