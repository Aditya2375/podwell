/* Default seccomp-bpf profile: allow everything except the denylist in
 * spec.c, which returns EPERM. Non-x86-64 processes are killed, so the
 * syscall numbers below can never be read through a different ABI. */
#include "podwell.h"
#include <errno.h>
#include <stddef.h>
#include <stdio.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <linux/audit.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <unistd.h>

#if defined(__x86_64__)
#define PW_ARCH AUDIT_ARCH_X86_64
#else
#define PW_ARCH 0
#endif

/* syscall number for a spec.c denylist name, or -1 when this kernel header
 * does not know it (older headers lack the newest mount API names). */
static long nr_for(const char *name, int *present) {
    struct { const char *name; long nr; } map[] = {
#ifdef __NR_acct
        { "acct", __NR_acct },
#endif
#ifdef __NR_bpf
        { "bpf", __NR_bpf },
#endif
#ifdef __NR_create_module
        { "create_module", __NR_create_module },
#endif
#ifdef __NR_delete_module
        { "delete_module", __NR_delete_module },
#endif
#ifdef __NR_fanotify_init
        { "fanotify_init", __NR_fanotify_init },
#endif
#ifdef __NR_finit_module
        { "finit_module", __NR_finit_module },
#endif
#ifdef __NR_init_module
        { "init_module", __NR_init_module },
#endif
#ifdef __NR_ioperm
        { "ioperm", __NR_ioperm },
#endif
#ifdef __NR_iopl
        { "iopl", __NR_iopl },
#endif
#ifdef __NR_kexec_file_load
        { "kexec_file_load", __NR_kexec_file_load },
#endif
#ifdef __NR_kexec_load
        { "kexec_load", __NR_kexec_load },
#endif
#ifdef __NR_mount
        { "mount", __NR_mount },
#endif
#ifdef __NR_mount_setattr
        { "mount_setattr", __NR_mount_setattr },
#endif
#ifdef __NR_move_mount
        { "move_mount", __NR_move_mount },
#endif
#ifdef __NR_open_tree
        { "open_tree", __NR_open_tree },
#endif
#ifdef __NR_perf_event_open
        { "perf_event_open", __NR_perf_event_open },
#endif
#ifdef __NR_pivot_root
        { "pivot_root", __NR_pivot_root },
#endif
#ifdef __NR_process_vm_readv
        { "process_vm_readv", __NR_process_vm_readv },
#endif
#ifdef __NR_process_vm_writev
        { "process_vm_writev", __NR_process_vm_writev },
#endif
#ifdef __NR_ptrace
        { "ptrace", __NR_ptrace },
#endif
#ifdef __NR_quotactl
        { "quotactl", __NR_quotactl },
#endif
#ifdef __NR_reboot
        { "reboot", __NR_reboot },
#endif
#ifdef __NR_setns
        { "setns", __NR_setns },
#endif
#ifdef __NR_swapon
        { "swapon", __NR_swapon },
#endif
#ifdef __NR_swapoff
        { "swapoff", __NR_swapoff },
#endif
#ifdef __NR_sysfs
        { "sysfs", __NR_sysfs },
#endif
#ifdef __NR_umount2
        { "umount2", __NR_umount2 },
#endif
#ifdef __NR_unshare
        { "unshare", __NR_unshare },
#endif
#ifdef __NR_vm86
        { "vm86", __NR_vm86 },
#endif
#ifdef __NR_vm86old
        { "vm86old", __NR_vm86old },
#endif
    };
    for (size_t i = 0; i < sizeof map / sizeof map[0]; i++)
        if (map[i].name && strcmp(map[i].name, name) == 0) {
            *present = 1;
            return map[i].nr;
        }
    *present = 0;
    return -1;
}

/* Build the filter into caller-provided storage; exposed to unit tests. */
size_t pw_seccomp_build(struct sock_filter *insns, size_t cap) {
    size_t n = 0;
    int deny_total = 0;
    /* count how many deny rules we will emit to size jump offsets */
    for (int i = 0; i < pw_spec_syscall_count(); i++) {
        int present;
        nr_for(pw_spec_syscall_name(i), &present);
        if (present) deny_total++;
    }
#define PW_PUSH(_code, _jt, _jf, _k) do { \
        if (n >= cap) return 0; \
        insns[n].code = (_code); insns[n].jt = (_jt); \
        insns[n].jf = (_jf); insns[n].k = (__u32)(_k); n++; \
    } while (0)
    /* 0: load arch, 1: kill if not x86-64, 2: load syscall nr */
    PW_PUSH(BPF_LD | BPF_W | BPF_ABS, 0, 0, offsetof(struct seccomp_data, arch));
    PW_PUSH(BPF_JMP | BPF_JEQ | BPF_K, 1, 0, PW_ARCH);
    PW_PUSH(BPF_RET | BPF_K, 0, 0, SECCOMP_RET_KILL_PROCESS);
    PW_PUSH(BPF_LD | BPF_W | BPF_ABS, 0, 0, offsetof(struct seccomp_data, nr));
    int emitted = 0;
    for (int i = 0; i < pw_spec_syscall_count(); i++) {
        int present;
        long nr = nr_for(pw_spec_syscall_name(i), &present);
        if (!present) continue;
        emitted++;
        /* on a match, skip the remaining rule checks and the ALLOW return,
         * landing exactly on the EPERM return */
        PW_PUSH(BPF_JMP | BPF_JEQ | BPF_K,
                (__u8)(deny_total - emitted + 1), 0, (unsigned long)nr);
    }
    PW_PUSH(BPF_RET | BPF_K, 0, 0, SECCOMP_RET_ALLOW);
    PW_PUSH(BPF_RET | BPF_K, 0, 0, SECCOMP_RET_ERRNO | (SECCOMP_RET_DATA & EPERM));
#undef PW_PUSH
    return n;
}

int pw_seccomp_install(void) {
#if defined(__x86_64__)
    struct sock_filter insns[128];
    size_t n = pw_seccomp_build(insns, sizeof insns / sizeof insns[0]);
    if (n == 0) return -1;
    struct sock_fprog prog = { .len = (unsigned short)n, .filter = insns };
    if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) < 0) return -1;
    if (prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &prog) < 0) return -1;
    return 0;
#else
    return -1;
#endif
}
