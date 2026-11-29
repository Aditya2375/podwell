/* podwell - a small Linux container runtime.
 * Shared declarations. C11, Linux only. */
#ifndef PODWELL_H
#define PODWELL_H

#include <stddef.h>
#include <sys/types.h>

#define PODWELL_VERSION "1.0.0"
#define PODWELL_ID_LEN 12
#define PODWELL_MAX_ENV 64
#define PODWELL_MAX_PATH 4096

/* Run configuration, built by arg parsing and consumed by the supervisor. */
struct pw_config {
    char rootfs[PODWELL_MAX_PATH];
    char hostname[256];
    char id[PODWELL_ID_LEN + 1];
    char workdir[PODWELL_MAX_PATH];
    const char *env[PODWELL_MAX_ENV];
    int env_len;
    char **cmd;          /* argv for the container init, NULL-terminated */
    long memory_max_mb;  /* 0 = no cgroup memory limit */
    long pids_max;       /* 0 = no cgroup pids limit */
    int no_net;          /* CLONE_NEWNET */
    int read_only;       /* remount rootfs read-only */
    int rootless;        /* force user namespace even when euid == 0 */
    int seccomp;         /* install the default seccomp-bpf profile */
};

void pw_die(const char *fmt, ...) __attribute__((noreturn, format(printf, 1, 2)));
void pw_die_errno(const char *what) __attribute__((noreturn));
void *pw_xmalloc(size_t n);
void pw_write_file(const char *path, const char *data);
int pw_path_safe(const char *path);          /* 1 if absolute and free of ".." */
void pw_gen_id(char out[PODWELL_ID_LEN + 1]);

/* spec.c: the single definition of the default isolation profile. */
void pw_spec_print_json(void);               /* stdout */
int pw_spec_syscall_count(void);
const char *pw_spec_syscall_name(int index);

/* seccomp.c */
int pw_seccomp_install(void);                /* 0 ok, -1 unsupported */

/* cgroup.c: v2 only. Returns 0 ok; -1 with errno set. */
int pw_cgroup_create(const struct pw_config *cfg, pid_t child);
void pw_cgroup_remove(const struct pw_config *cfg);

/* state.c: container state dir for ps/stop/rm. */
void pw_state_prepare(void);                 /* create + validate before spawn */
int pw_state_save(const struct pw_config *cfg, pid_t pid); /* 0 ok, -1 fail */
void pw_state_clear(const char *id);
int pw_state_list(void);                     /* prints rows, returns count */
int pw_state_stop(const char *id);           /* SIGTERM, 0 ok */
int pw_state_remove(const char *id);         /* 0 ok */

/* ns.c */
pid_t pw_spawn(struct pw_config *cfg);       /* returns container pid */
int pw_supervise(struct pw_config *cfg, pid_t child); /* exit status */

/* main.c arg parsing, exposed for unit tests */
void pw_config_defaults(struct pw_config *cfg);
int pw_parse_run(struct pw_config *cfg, int argc, char **argv, char *err, size_t errlen);

#endif
