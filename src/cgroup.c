/* cgroup v2 limits. One directory per container under
 * /sys/fs/cgroup/podwell/<id>; removed when the container exits. */
#define _GNU_SOURCE
#include "podwell.h"
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#define PW_CG_ROOT "/sys/fs/cgroup/podwell"

static void cg_path(const struct pw_config *cfg, char *out, size_t n) {
    snprintf(out, n, "%s/%s", PW_CG_ROOT, cfg->id);
}

static int cg_write(const char *dir, const char *name, const char *data) {
    char file[320];
    snprintf(file, sizeof file, "%s/%s", dir, name);
    int fd = open(file, O_WRONLY | O_CLOEXEC);
    if (fd < 0) return -1;
    size_t len = strlen(data), off = 0;
    while (off < len) {
        ssize_t w = write(fd, data + off, len - off);
        if (w < 0) {
            if (errno == EINTR) continue;
            int e = errno;
            close(fd);
            errno = e;
            return -1;
        }
        off += (size_t)w;
    }
    return close(fd);
}

/* a controller's files exist in a cgroup only when the parent enabled the
 * controller in its subtree_control; best effort, because the limit write
 * below fails loudly if enabling did not take */
static void cg_enable(const char *dir, const char *controller) {
    char val[16];
    snprintf(val, sizeof val, "+%s", controller);
    cg_write(dir, "cgroup.subtree_control", val);
}

int pw_cgroup_create(const struct pw_config *cfg, pid_t child) {
    if (!cfg->memory_max_mb && !cfg->pids_max) return 0;
    char dir[256], val[64];
    if (mkdir(PW_CG_ROOT, 0755) < 0 && errno != EEXIST) return -1;
    if (cfg->memory_max_mb) {
        cg_enable("/sys/fs/cgroup", "memory");
        cg_enable(PW_CG_ROOT, "memory");
    }
    if (cfg->pids_max) {
        cg_enable("/sys/fs/cgroup", "pids");
        cg_enable(PW_CG_ROOT, "pids");
    }
    cg_path(cfg, dir, sizeof dir);
    if (mkdir(dir, 0755) < 0) return -1;
    int ok = 1, e = 0;
    if (cfg->memory_max_mb) {
        snprintf(val, sizeof val, "%ld", cfg->memory_max_mb * 1024L * 1024L);
        if (cg_write(dir, "memory.max", val) < 0) { ok = 0; e = errno; }
        /* without a swap pin, a capped cgroup swaps anonymous pages out
         * instead of OOM-killing: current stays at the limit while the
         * process chews through gigabytes. Pin swap to zero so the limit
         * means what it says. Best effort: where the file is absent there
         * is no swap accounting to escape through. */
        cg_write(dir, "memory.swap.max", "0");
    }
    if (ok && cfg->pids_max) {
        snprintf(val, sizeof val, "%ld", cfg->pids_max);
        if (cg_write(dir, "pids.max", val) < 0) { ok = 0; e = errno; }
    }
    if (ok) {
        snprintf(val, sizeof val, "%ld", (long)child);
        if (cg_write(dir, "cgroup.procs", val) < 0) { ok = 0; e = errno; }
    }
    if (!ok) {
        rmdir(dir); /* leave nothing behind for the cleanup checks to trip on */
        errno = e ? e : EIO;
        return -1;
    }
    return 0;
}

void pw_cgroup_remove(const struct pw_config *cfg) {
    if (!cfg->memory_max_mb && !cfg->pids_max) return;
    char dir[256], file[320];
    cg_path(cfg, dir, sizeof dir);
    /* kill every remaining member first: an OOM-thrashing task can sit in
     * direct reclaim for a long time, and while it lives it pins the cgroup
     * and any output pipe it inherited */
    snprintf(file, sizeof file, "%s/cgroup.kill", dir);
    int fd = open(file, O_WRONLY | O_CLOEXEC);
    if (fd >= 0) {
        ssize_t unused = write(fd, "1", 1);
        (void)unused;
        close(fd);
    }
    /* a freshly OOM-killed memcg can stay busy while the kernel reclaims its
     * charges; give it real time before giving up */
    for (int i = 0; i < 100; i++) {
        if (rmdir(dir) == 0) return; /* cgroup v2 removes an empty, dead cgroup with rmdir */
        if (errno != EBUSY) return;
        usleep(100000);
    }
}
