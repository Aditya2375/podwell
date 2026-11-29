/* Run-flag parsing and config defaults, shared by main and the unit tests. */
#define _GNU_SOURCE
#include "podwell.h"
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void set_err(char *err, size_t errlen, const char *msg) {
    if (err && errlen) snprintf(err, errlen, "%s", msg);
}


void pw_config_defaults(struct pw_config *cfg) {
    memset(cfg, 0, sizeof *cfg);
    snprintf(cfg->hostname, sizeof cfg->hostname, "podwell");
    snprintf(cfg->workdir, sizeof cfg->workdir, "/");
    pw_gen_id(cfg->id);
    cfg->seccomp = 1;
}

/* parse run flags from argv[0..argc) where argv[0] is the first token after
 * "run"; on success cfg->cmd points into argv. Returns 0 ok, -1 with err. */
int pw_parse_run(struct pw_config *cfg, int argc, char **argv, char *err, size_t errlen) {
    int have_rootfs = 0;
    int i = 0;
    for (; i < argc; i++) {
        const char *a = argv[i];
        if (strcmp(a, "--") == 0) { i++; break; }
        const char *val = NULL;
        char flag[64];
        const char *eq = strchr(a, '=');
        /* split at the first '=': the value may itself contain '=', as in
         * --env=KEY=VALUE, so no flag is exempt from the split */
        if (eq) {
            size_t fl = (size_t)(eq - a);
            if (fl >= sizeof flag) { set_err(err, errlen, "flag name too long"); return -1; }
            memcpy(flag, a, fl);
            flag[fl] = '\0';
            val = eq + 1;
            a = flag;
        } else {
            flag[0] = '\0';
        }
        if (strcmp(a, "--rootfs") == 0 || strcmp(a, "--hostname") == 0 ||
            strcmp(a, "--id") == 0 || strcmp(a, "--workdir") == 0 ||
            strcmp(a, "--memory-max") == 0 || strcmp(a, "--pids-max") == 0 ||
            strcmp(a, "--env") == 0) {
            if (!val) {
                if (i + 1 >= argc) { set_err(err, errlen, "flag needs a value"); return -1; }
                val = argv[++i];
            }
            if (strcmp(a, "--rootfs") == 0) {
                if (!pw_path_safe(val)) { set_err(err, errlen, "rootfs must be an absolute path without '..'"); return -1; }
                snprintf(cfg->rootfs, sizeof cfg->rootfs, "%s", val);
                have_rootfs = 1;
            } else if (strcmp(a, "--hostname") == 0) {
                if (strlen(val) >= sizeof cfg->hostname || strcspn(val, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-.") != 0) {
                    set_err(err, errlen, "bad hostname"); return -1;
                }
                snprintf(cfg->hostname, sizeof cfg->hostname, "%s", val);
            } else if (strcmp(a, "--id") == 0) {
                size_t n = strlen(val);
                if (n == 0 || n > PODWELL_ID_LEN || strcspn(val, "abcdefghijklmnopqrstuvwxyz0123456789") != 0) {
                    set_err(err, errlen, "id must be 1-12 lowercase letters or digits"); return -1;
                }
                snprintf(cfg->id, sizeof cfg->id, "%s", val);
            } else if (strcmp(a, "--workdir") == 0) {
                if (!pw_path_safe(val)) { set_err(err, errlen, "workdir must be an absolute path without '..'"); return -1; }
                snprintf(cfg->workdir, sizeof cfg->workdir, "%s", val);
            } else if (strcmp(a, "--memory-max") == 0) {
                char *end;
                errno = 0;
                long mb = strtol(val, &end, 10);
                if (errno || *end || mb < 4 || mb > 1048576) { set_err(err, errlen, "memory-max must be 4..1048576 MB"); return -1; }
                cfg->memory_max_mb = mb;
            } else if (strcmp(a, "--pids-max") == 0) {
                char *end;
                errno = 0;
                long p = strtol(val, &end, 10);
                if (errno || *end || p < 1 || p > 100000) { set_err(err, errlen, "pids-max must be 1..100000"); return -1; }
                cfg->pids_max = p;
            } else { /* --env */
                if (!strchr(val, '=') || val[0] == '=') { set_err(err, errlen, "env must be KEY=VALUE"); return -1; }
                if (cfg->env_len >= PODWELL_MAX_ENV) { set_err(err, errlen, "too many --env flags"); return -1; }
                cfg->env[cfg->env_len++] = val;
            }
        } else if (strcmp(a, "--no-net") == 0) cfg->no_net = 1;
        else if (strcmp(a, "--read-only") == 0) cfg->read_only = 1;
        else if (strcmp(a, "--rootless") == 0) cfg->rootless = 1;
        else if (strcmp(a, "--no-seccomp") == 0) cfg->seccomp = 0;
        else { set_err(err, errlen, "unknown flag"); return -1; }
    }
    if (!have_rootfs) { set_err(err, errlen, "--rootfs is required"); return -1; }
    if (i >= argc) { set_err(err, errlen, "no command after --"); return -1; }
    cfg->cmd = &argv[i];
    return 0;
}

