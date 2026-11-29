/* Namespace setup, filesystem pivot and the supervisor loop. */
#define _GNU_SOURCE
#include "podwell.h"
#include <errno.h>
#include <fcntl.h>
#include <sched.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <linux/capability.h>
#include <sys/mount.h>
#include <sys/prctl.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

struct child_ctx {
    struct pw_config *cfg;
    int sync_read; /* parent writes one byte when maps and cgroups are ready */
};

static void child_die(const char *what) {
    dprintf(STDERR_FILENO, "podwell child: %s: %s\n", what, strerror(errno));
    _exit(127);
}

static void mkdir_if_missing(const char *path, mode_t mode) {
    if (mkdir(path, mode) < 0 && errno != EEXIST) child_die(path);
}

/* bind one host device node into the new rootfs, best effort for tty */
static void bind_dev(const char *rootfs, const char *name, int required) {
    char target[PODWELL_MAX_PATH + 16], source[32];
    snprintf(target, sizeof target, "%s/dev/%s", rootfs, name);
    snprintf(source, sizeof source, "/dev/%s", name);
    int fd = open(target, O_CREAT | O_WRONLY | O_CLOEXEC, 0666);
    if (fd < 0) {
        if (required) child_die(target);
        return;
    }
    close(fd);
    if (mount(source, target, NULL, MS_BIND, NULL) < 0 && required) child_die(target);
}

static void apply_env(struct pw_config *cfg) {
    clearenv();
    setenv("PATH", "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin", 1);
    setenv("HOME", "/", 1);
    setenv("HOSTNAME", cfg->hostname, 1);
    setenv("container", "podwell", 1);
    for (int i = 0; i < cfg->env_len; i++) {
        char *kv = strdup(cfg->env[i]);
        if (!kv) child_die("strdup");
        char *eq = strchr(kv, '=');
        if (!eq) { free(kv); continue; }
        *eq = '\0';
        if (setenv(kv, eq + 1, 1) < 0) child_die("setenv");
        free(kv);
    }
}

static long cap_last_cap(void) {
    /* the running kernel's highest capability, not the build headers' */
    char buf[32];
    int fd = open("/proc/sys/kernel/cap_last_cap", O_RDONLY | O_CLOEXEC);
    if (fd >= 0) {
        ssize_t r = read(fd, buf, sizeof buf - 1);
        close(fd);
        if (r > 0) {
            buf[r] = '\0';
            char *end;
            long v = strtol(buf, &end, 10);
            if (end != buf && v >= 0 && v < 1024) return v;
        }
    }
    return CAP_LAST_CAP;
}

static void drop_capabilities(void) {
    /* empty the bounding set first so a later exec of a uid-0 process cannot
     * regain anything, then zero the live sets; no_new_privs suppresses the
     * "root gets every capability back on exec" rule */
    for (long cap = 0; cap <= cap_last_cap(); cap++) {
        if (prctl(PR_CAPBSET_DROP, cap, 0, 0, 0) < 0 && errno != EINVAL)
            child_die("PR_CAPBSET_DROP");
    }
    struct __user_cap_header_struct hdr = {
        .version = _LINUX_CAPABILITY_VERSION_3,
        .pid = 0,
    };
    struct __user_cap_data_struct data[2];
    memset(data, 0, sizeof data);
    if (syscall(SYS_capset, &hdr, data) < 0) child_die("capset");
    if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) < 0) child_die("no_new_privs");
}

static int child_main(void *arg) {
    struct child_ctx *ctx = arg;
    struct pw_config *cfg = ctx->cfg;
    char byte;
    /* wait for the parent to finish uid/gid maps and cgroup placement */
    while (read(ctx->sync_read, &byte, 1) < 0) {
        if (errno != EINTR) child_die("sync read");
    }
    close(ctx->sync_read);

    /* die with the supervisor: an orphaned container init would outlive every
     * limit and signal path podwell has, and as pid-1-in-its-namespace it
     * cannot be reached by anything else */
    if (prctl(PR_SET_PDEATHSIG, SIGKILL, 0, 0, 0) < 0) child_die("pdeathsig");

    if (sethostname(cfg->hostname, strlen(cfg->hostname)) < 0) child_die("sethostname");
    if (mount(NULL, "/", NULL, MS_REC | MS_PRIVATE, NULL) < 0) child_die("make mounts private");
    if (mount(cfg->rootfs, cfg->rootfs, NULL, MS_BIND | MS_REC, NULL) < 0) child_die("bind rootfs");

    char path[PODWELL_MAX_PATH + 32];
    /* every directory the setup needs must exist before a read-only
     * remount freezes the rootfs: proc, dev and the pivot scratch dir */
    snprintf(path, sizeof path, "%s/proc", cfg->rootfs);
    mkdir_if_missing(path, 0755);
    snprintf(path, sizeof path, "%s/dev", cfg->rootfs);
    mkdir_if_missing(path, 0755);
    snprintf(path, sizeof path, "%s/.podwell-old", cfg->rootfs);
    mkdir_if_missing(path, 0755);
    if (cfg->read_only &&
        mount(NULL, cfg->rootfs, NULL, MS_BIND | MS_REMOUNT | MS_REC | MS_RDONLY, NULL) < 0)
        child_die("remount rootfs read-only");

    snprintf(path, sizeof path, "%s/dev", cfg->rootfs);
    if (mount("tmpfs", path, "tmpfs", MS_NOSUID | MS_NODEV, "mode=755") < 0) child_die("mount dev tmpfs");
    bind_dev(cfg->rootfs, "null", 1);
    bind_dev(cfg->rootfs, "zero", 1);
    bind_dev(cfg->rootfs, "urandom", 1);
    bind_dev(cfg->rootfs, "tty", 0); /* no controlling terminal under most CI */
    snprintf(path, sizeof path, "%s/proc", cfg->rootfs);
    /* proc must be mounted before pivot_root and carried across it: on
     * current kernels a fresh proc mount after pivot_root fails EPERM.
     * The instance belongs to the new pid namespace because the child is
     * already inside it. */
    if (mount("proc", path, "proc", MS_NOSUID | MS_NOEXEC | MS_NODEV, NULL) < 0)
        child_die("mount /proc");
    snprintf(path, sizeof path, "%s/.podwell-old", cfg->rootfs);

    if (syscall(SYS_pivot_root, cfg->rootfs, path) < 0) child_die("pivot_root");
    if (chdir("/") < 0) child_die("chdir /");
    if (umount2("/.podwell-old", MNT_DETACH) < 0) child_die("detach old root");
    rmdir("/.podwell-old");

    apply_env(cfg);
    if (chdir(cfg->workdir) < 0) child_die(cfg->workdir);
    drop_capabilities();
    if (cfg->seccomp && pw_seccomp_install() < 0) child_die("seccomp");
    execvp(cfg->cmd[0], cfg->cmd);
    child_die(cfg->cmd[0]);
    return 127; /* unreachable */
}

static void write_mapping(pid_t child, const char *file, long inside, long outside) {
    char path[64], body[64];
    snprintf(path, sizeof path, "/proc/%ld/%s", (long)child, file);
    snprintf(body, sizeof body, "%ld %ld 1", inside, outside);
    pw_write_file(path, body);
}

pid_t pw_spawn(struct pw_config *cfg) {
    int sync_pipe[2];
    if (pipe(sync_pipe) < 0) pw_die_errno("pipe");
    struct child_ctx ctx = { .cfg = cfg, .sync_read = sync_pipe[0] };
    char *stack = pw_xmalloc(1024 * 1024);
    int flags = CLONE_NEWNS | CLONE_NEWPID | CLONE_NEWUTS | CLONE_NEWIPC |
                CLONE_NEWCGROUP | SIGCHLD;
    if (cfg->no_net) flags |= CLONE_NEWNET;
    int use_userns = cfg->rootless || geteuid() != 0;
    if (use_userns) flags |= CLONE_NEWUSER;
    pid_t child = clone(child_main, stack + 1024 * 1024, flags, &ctx);
    if (child < 0) pw_die_errno("clone (user namespaces may be disabled)");
    close(sync_pipe[0]);
    if (use_userns) {
        /* deny setgroups first, then map the caller's uid/gid to root inside;
         * all three writes must land before the child touches the filesystem */
        char path[64];
        snprintf(path, sizeof path, "/proc/%ld/setgroups", (long)child);
        int fd = open(path, O_WRONLY | O_CLOEXEC);
        if (fd >= 0) {
            ssize_t unused = write(fd, "deny", 4);
            (void)unused; /* kernels without setgroups are already incapable */
            close(fd);
        }
        write_mapping(child, "uid_map", 0, (long)geteuid());
        write_mapping(child, "gid_map", 0, (long)getegid());
    }
    if (pw_cgroup_create(cfg, child) < 0) {
        kill(child, SIGKILL);
        waitpid(child, NULL, 0);
        pw_die("cgroup setup failed (need root or a delegated v2 cgroup): %s", strerror(errno));
    }
    if (write(sync_pipe[1], "g", 1) != 1) pw_die_errno("sync write");
    close(sync_pipe[1]);
    return child;
}

int pw_supervise(struct pw_config *cfg, pid_t child) {
    int status;
    pid_t w;
    do {
        w = waitpid(child, &status, 0);
    } while (w < 0 && errno == EINTR);
    pw_cgroup_remove(cfg);
    pw_state_clear(cfg->id);
    if (w < 0) pw_die_errno("waitpid");
    if (WIFEXITED(status)) return WEXITSTATUS(status);
    if (WIFSIGNALED(status)) {
        if (WTERMSIG(status) == SIGKILL && cfg->memory_max_mb)
            fprintf(stderr, "podwell: container %s killed (likely over the memory limit)\n", cfg->id);
        return 128 + WTERMSIG(status);
    }
    return 1;
}
