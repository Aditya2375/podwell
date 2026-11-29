/* Container state under $PODWELL_STATE_DIR, $XDG_RUNTIME_DIR/podwell or
 * /tmp/podwell-<uid>. Enough for ps, stop and rm; nothing daemonised. */
#define _GNU_SOURCE
#include "podwell.h"
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

static void state_dir(char *out, size_t n) {
    const char *dir = getenv("PODWELL_STATE_DIR");
    if (!dir || !*dir) {
        const char *xdg = getenv("XDG_RUNTIME_DIR");
        if (xdg && *xdg) snprintf(out, n, "%s/podwell", xdg);
        else snprintf(out, n, "/tmp/podwell-%ld", (long)getuid());
        dir = out;
        return;
    }
    snprintf(out, n, "%s", dir);
}

static int id_valid(const char *id) {
    size_t n = strlen(id);
    if (n == 0 || n > PODWELL_ID_LEN) return 0;
    for (size_t i = 0; i < n; i++)
        if (!((id[i] >= 'a' && id[i] <= 'z') || (id[i] >= '0' && id[i] <= '9'))) return 0;
    return 1;
}

/* 1 trusted, 0 present-but-untrusted, -1 absent. A state dir under /tmp is
 * shared ground: anything ps/stop/rm reads must come from a real directory
 * owned by the caller with mode exactly 0700. */
static int state_dir_check(const char *dir) {
    struct stat st;
    if (lstat(dir, &st) < 0) return -1;
    if (!S_ISDIR(st.st_mode) || st.st_uid != geteuid() || (st.st_mode & 0777) != 0700) return 0;
    return 1;
}

void pw_state_prepare(void) {
    char dir[512];
    state_dir(dir, sizeof dir);
    if (mkdir(dir, 0700) < 0 && errno != EEXIST) pw_die_errno(dir);
    if (state_dir_check(dir) == 0)
        pw_die("state dir %s must be a real directory owned by you with mode 0700", dir);
}

/* field 22 of /proc/<pid>/stat: the process start time in jiffies. comm is
 * parenthesised and may contain spaces or parens, so parse after the last
 * ')' and count fields from there (field 3 is the first). Returns 0 on
 * failure. */
static int proc_starttime(pid_t pid, unsigned long long *out) {
    char path[64], buf[4096];
    snprintf(path, sizeof path, "/proc/%ld/stat", (long)pid);
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return 0;
    ssize_t n = read(fd, buf, sizeof buf - 1);
    close(fd);
    if (n <= 0) return 0;
    buf[n] = '\0';
    char *p = strrchr(buf, ')');
    if (!p) return 0;
    p += 2; /* skip ") " -> field 3 (state) */
    for (int field = 3; field <= 22; field++) {
        while (*p == ' ') p++;
        if (field == 3) { p++; continue; }            /* state char */
        if (field == 22) {
            *out = strtoull(p, NULL, 10);
            return 1;
        }
        while (*p && *p != ' ') p++;                  /* skip numeric field */
    }
    return 0;
}

/* Returns 0 on success, -1 on failure: the caller still owns the child it
 * spawned and must kill and reap it before giving up. */
int pw_state_save(const struct pw_config *cfg, pid_t pid) {
    char dir[512], path[1200], body[256];
    state_dir(dir, sizeof dir);
    if (state_dir_check(dir) != 1) return -1;
    unsigned long long starttime = 0;
    if (!proc_starttime(pid, &starttime)) return -1;
    snprintf(path, sizeof path, "%s/%s", dir, cfg->id);
    int fd = open(path, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600);
    if (fd < 0) return -1;
    snprintf(body, sizeof body, "%ld\n%llu\n%ld\n", (long)pid, starttime, (long)time(NULL));
    if (write(fd, body, strlen(body)) < 0) { close(fd); return -1; }
    if (close(fd) < 0) return -1;
    return 0;
}

void pw_state_clear(const char *id) {
    if (!id_valid(id)) return;
    char dir[512], path[1200];
    state_dir(dir, sizeof dir);
    snprintf(path, sizeof path, "%s/%s", dir, id);
    unlink(path);
}

/* read <id> state: pid_out set, returns 1 when a live process holds the pid */
static int state_read(const char *id, pid_t *pid_out, long *started_out) {
    char dir[512], path[1200];
    state_dir(dir, sizeof dir);
    if (state_dir_check(dir) != 1) return 0; /* untrusted ground: read nothing */
    snprintf(path, sizeof path, "%s/%s", dir, id);
    FILE *f = fopen(path, "r");
    if (!f) return 0;
    long pid = 0, started = 0;
    unsigned long long starttime = 0;
    int ok = fscanf(f, "%ld\n%llu\n%ld", &pid, &starttime, &started) == 3;
    fclose(f);
    if (!ok || pid <= 1) return 0;
    if (kill((pid_t)pid, 0) < 0 && errno == ESRCH) return 0; /* dead */
    /* pids get recycled: only trust the entry when the live process is the
     * same one we recorded, proven by its start time */
    unsigned long long live = 0;
    if (!proc_starttime((pid_t)pid, &live) || live != starttime) return 0;
    *pid_out = (pid_t)pid;
    if (started_out) *started_out = started;
    return 1;
}

int pw_state_list(void) {
    char dir[512];
    state_dir(dir, sizeof dir);
    DIR *d = opendir(dir);
    if (!d) return 0;
    struct dirent *de;
    int count = 0;
    while ((de = readdir(d))) {
        if (!id_valid(de->d_name)) continue;
        pid_t pid;
        long started;
        if (!state_read(de->d_name, &pid, &started)) {
            pw_state_clear(de->d_name); /* stale file from a dead container */
            continue;
        }
        printf("%s  pid %ld  up since %ld\n", de->d_name, (long)pid, started);
        count++;
    }
    closedir(d);
    return count;
}

int pw_state_stop(const char *id) {
    if (!id_valid(id)) return -1;
    pid_t pid;
    if (!state_read(id, &pid, NULL)) return -1;
    /* the container init is pid 1 in its namespace: the kernel drops signals
     * it has no handler for, so a plain SIGTERM can be ignored. Give it a
     * short grace period, then SIGKILL, which a namespace init cannot block
     * when sent from the ancestor namespace. */
    if (kill(pid, SIGTERM) < 0) return -1;
    for (int i = 0; i < 40; i++) {
        if (kill(pid, 0) < 0 && errno == ESRCH) return 0;
        usleep(50000);
    }
    if (kill(pid, SIGKILL) < 0 && errno != ESRCH) return -1;
    return 0;
}

int pw_state_remove(const char *id) {
    if (!id_valid(id)) return -1;
    pid_t pid;
    if (state_read(id, &pid, NULL)) return -2; /* still running */
    pw_state_clear(id);
    return 0;
}
