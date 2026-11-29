/* Unit tests for the pure pieces: arg parsing, path safety, id generation,
 * the spec list, and a cBPF interpreter run over the real seccomp program. */
#include "../src/podwell.h"
#include <stdio.h>
#include <string.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <linux/audit.h>
#include <errno.h>

size_t pw_seccomp_build(struct sock_filter *insns, size_t cap);

static int failures, checks;
#define CHECK(cond) do { checks++; if (!(cond)) { failures++; \
    printf("FAIL %s:%d %s\n", __FILE__, __LINE__, #cond); } } while (0)

/* interpret the built filter for one syscall number on x86-64 */
static unsigned bpf_run(const struct sock_filter *in, size_t n, int nr) {
    size_t pc = 0;
    unsigned a = 0;
    while (pc < n) {
        const struct sock_filter *f = &in[pc];
        switch (f->code) {
        case BPF_LD | BPF_W | BPF_ABS:
            if (f->k == 0) a = nr;                       /* seccomp_data.nr */
            else if (f->k == 4) a = AUDIT_ARCH_X86_64;   /* seccomp_data.arch */
            else a = 0xdeadbeef;
            pc++;
            break;
        case BPF_JMP | BPF_JEQ | BPF_K:
            pc += (a == f->k) ? f->jt + 1 : f->jf + 1;
            break;
        case BPF_RET | BPF_K:
            return f->k;
        default:
            return 0xdeadbeef;
        }
    }
    return 0xdeadbeef;
}

int main(void) {
    /* path safety */
    CHECK(pw_path_safe("/") == 1);
    CHECK(pw_path_safe("/a/b/c") == 1);
    CHECK(pw_path_safe("relative") == 0);
    CHECK(pw_path_safe("/a/../b") == 0);
    CHECK(pw_path_safe("/a//b") == 1);
    CHECK(pw_path_safe("/..") == 0);
    CHECK(pw_path_safe("") == 0);

    /* id generation */
    for (int t = 0; t < 50; t++) {
        char id[PODWELL_ID_LEN + 1];
        pw_gen_id(id);
        CHECK(strlen(id) == PODWELL_ID_LEN);
        for (int i = 0; i < PODWELL_ID_LEN; i++)
            CHECK((id[i] >= 'a' && id[i] <= 'z') || (id[i] >= '0' && id[i] <= '9'));
    }

    /* spec list: unique, non-empty, known-dangerous members present */
    int n = pw_spec_syscall_count();
    CHECK(n >= 25);
    int seen_reboot = 0, seen_mount = 0, seen_ptrace = 0;
    for (int i = 0; i < n; i++) {
        const char *a = pw_spec_syscall_name(i);
        CHECK(a && strlen(a) > 2);
        for (int j = i + 1; j < n; j++) CHECK(strcmp(a, pw_spec_syscall_name(j)) != 0);
        if (!strcmp(a, "reboot")) seen_reboot = 1;
        if (!strcmp(a, "mount")) seen_mount = 1;
        if (!strcmp(a, "ptrace")) seen_ptrace = 1;
    }
    CHECK(seen_reboot && seen_mount && seen_ptrace);
    CHECK(pw_spec_syscall_name(-1) == NULL);
    CHECK(pw_spec_syscall_name(n) == NULL);

    /* arg parsing */
    struct pw_config cfg;
    char err[128];
    char *good[] = { "--rootfs", "/x", "--hostname", "h1", "--memory-max", "64",
                     "--pids-max", "20", "--env", "A=B", "--no-net", "--read-only",
                     "--rootless", "--workdir", "/etc", "--id", "abc123",
                     "--", "/bin/sh", "-c", "true" };
    pw_config_defaults(&cfg);
    CHECK(pw_parse_run(&cfg, 21, good, err, sizeof err) == 0);
    CHECK(!strcmp(cfg.rootfs, "/x") && !strcmp(cfg.hostname, "h1"));
    CHECK(cfg.memory_max_mb == 64 && cfg.pids_max == 20);
    CHECK(cfg.env_len == 1 && !strcmp(cfg.env[0], "A=B"));
    CHECK(cfg.no_net && cfg.read_only);
    CHECK(cfg.no_net && cfg.read_only && cfg.rootless && cfg.seccomp);
    CHECK(!strcmp(cfg.workdir, "/etc") && !strcmp(cfg.id, "abc123"));
    CHECK(cfg.cmd == &good[18] && !strcmp(cfg.cmd[0], "/bin/sh"));

    char *eqform[] = { "--rootfs=/x", "--hostname=h", "--", "/bin/true" };
    pw_config_defaults(&cfg);
    CHECK(pw_parse_run(&cfg, 4, eqform, err, sizeof err) == 0);
    CHECK(!strcmp(cfg.rootfs, "/x") && !strcmp(cfg.hostname, "h"));

    char *norootfs[] = { "--", "/bin/true" };
    pw_config_defaults(&cfg);
    CHECK(pw_parse_run(&cfg, 2, norootfs, err, sizeof err) < 0 && strstr(err, "rootfs"));
    char *nocmd[] = { "--rootfs", "/x" };
    pw_config_defaults(&cfg);
    CHECK(pw_parse_run(&cfg, 2, nocmd, err, sizeof err) < 0 && strstr(err, "command"));
    char *dotdot[] = { "--rootfs", "/x/../y", "--", "/bin/true" };
    pw_config_defaults(&cfg);
    CHECK(pw_parse_run(&cfg, 4, dotdot, err, sizeof err) < 0);
    char *badmem[] = { "--rootfs", "/x", "--memory-max", "1", "--", "/bin/true" };
    pw_config_defaults(&cfg);
    CHECK(pw_parse_run(&cfg, 5, badmem, err, sizeof err) < 0);
    char *badid[] = { "--rootfs", "/x", "--id", "UPPER", "--", "/bin/true" };
    pw_config_defaults(&cfg);
    CHECK(pw_parse_run(&cfg, 5, badid, err, sizeof err) < 0);
    char *badenv[] = { "--rootfs", "/x", "--env", "NOEQUALS", "--", "/bin/true" };
    pw_config_defaults(&cfg);
    CHECK(pw_parse_run(&cfg, 5, badenv, err, sizeof err) < 0);
    /* equals form: --env=KEY=VALUE must split at the first '=' only */
    char *enveq[] = { "--rootfs=/x", "--env=GREETING=hello world", "--", "/bin/true" };
    pw_config_defaults(&cfg);
    CHECK(pw_parse_run(&cfg, 4, enveq, err, sizeof err) == 0);
    CHECK(cfg.env_len == 1 && !strcmp(cfg.env[0], "GREETING=hello world"));
    CHECK(!strcmp(cfg.rootfs, "/x"));
    char *badenveq[] = { "--rootfs", "/x", "--env==VALUE", "--", "/bin/true" };
    pw_config_defaults(&cfg);
    CHECK(pw_parse_run(&cfg, 5, badenveq, err, sizeof err) < 0);
    char *badflag[] = { "--rootfs", "/x", "--frobnicate", "--", "/bin/true" };
    pw_config_defaults(&cfg);
    CHECK(pw_parse_run(&cfg, 5, badflag, err, sizeof err) < 0);
    char *badhost[] = { "--rootfs", "/x", "--hostname", "bad host!", "--", "/bin/true" };
    pw_config_defaults(&cfg);
    CHECK(pw_parse_run(&cfg, 5, badhost, err, sizeof err) < 0);

    /* seccomp program: shape and verdicts via the interpreter */
    struct sock_filter prog[128];
    size_t len = pw_seccomp_build(prog, 128);
    CHECK(len > 6 && len < 128);
    int allows = 0, eperms = 0, kills = 0;
    for (size_t i = 0; i < len; i++) {
        if (prog[i].code == (BPF_RET | BPF_K)) {
            if (prog[i].k == SECCOMP_RET_ALLOW) allows++;
            else if ((prog[i].k & SECCOMP_RET_ACTION_FULL) == SECCOMP_RET_ERRNO) eperms++;
            else if (prog[i].k == SECCOMP_RET_KILL_PROCESS) kills++;
        }
        if (prog[i].code == (BPF_JMP | BPF_JEQ | BPF_K)) {
            CHECK((size_t)(i + prog[i].jt + 1) < len);
            CHECK((size_t)(i + prog[i].jf + 1) <= len);
        }
    }
    CHECK(allows == 1 && eperms == 1 && kills == 1);
    /* getpid/execve/read must pass, the denylist must EPERM */
    CHECK(bpf_run(prog, len, 39) == SECCOMP_RET_ALLOW);   /* getpid */
    CHECK(bpf_run(prog, len, 59) == SECCOMP_RET_ALLOW);   /* execve */
    CHECK(bpf_run(prog, len, 0) == SECCOMP_RET_ALLOW);    /* read */
    CHECK((bpf_run(prog, len, 169) & SECCOMP_RET_ACTION_FULL) == SECCOMP_RET_ERRNO); /* reboot */
    CHECK((bpf_run(prog, len, 101) & SECCOMP_RET_ACTION_FULL) == SECCOMP_RET_ERRNO); /* ptrace */
    CHECK((bpf_run(prog, len, 165) & SECCOMP_RET_ACTION_FULL) == SECCOMP_RET_ERRNO); /* mount */
    CHECK((bpf_run(prog, len, 169) & SECCOMP_RET_DATA) == EPERM);

    printf("unit: %d checks, %d failures\n", checks, failures);
    return failures ? 1 : 0;
}
