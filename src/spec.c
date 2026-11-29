/* The default isolation profile, defined once and consumed by the runtime,
 * the unit tests and the browser workbench (via `podwell spec --json`). */
#define _GNU_SOURCE
#include "podwell.h"
#include <stdio.h>

/* Syscalls the default seccomp profile turns into EPERM. The runtime never
 * needs them after setup; a payload that tries one gets a plain error, not
 * a kill, so tests can observe the block. */
static const char *const DENIED_SYSCALLS[] = {
    "acct", "bpf", "create_module", "delete_module", "fanotify_init",
    "finit_module", "init_module", "ioperm", "iopl", "kexec_file_load",
    "kexec_load", "mount", "mount_setattr", "move_mount", "open_tree",
    "perf_event_open", "pivot_root", "process_vm_readv",
    "process_vm_writev", "ptrace", "quotactl", "reboot", "setns",
    "swapon", "swapoff", "sysfs", "umount2", "unshare", "vm86",
    "vm86old",
};

int pw_spec_syscall_count(void) {
    return (int)(sizeof DENIED_SYSCALLS / sizeof DENIED_SYSCALLS[0]);
}

const char *pw_spec_syscall_name(int index) {
    if (index < 0 || index >= pw_spec_syscall_count()) return NULL;
    return DENIED_SYSCALLS[index];
}

void pw_spec_print_json(void) {
    int n = pw_spec_syscall_count();
    printf("{\n");
    printf("  \"runtime\": \"podwell\",\n");
    printf("  \"version\": \"%s\",\n", PODWELL_VERSION);
    printf("  \"namespaces\": {\n");
    printf("    \"mount\": true,\n    \"pid\": true,\n    \"uts\": true,\n");
    printf("    \"ipc\": true,\n    \"cgroup\": true,\n");
    printf("    \"network\": \"flag\",\n    \"user\": \"when-rootless\"\n");
    printf("  },\n");
    printf("  \"filesystem\": {\n");
    printf("    \"root\": \"pivot_root into --rootfs\",\n");
    printf("    \"proc\": \"fresh procfs on /proc\",\n");
    printf("    \"dev\": \"tmpfs with null, zero, urandom, tty binds only\",\n");
    printf("    \"read_only\": \"flag\"\n");
    printf("  },\n");
    printf("  \"capabilities\": { \"effective\": 0, \"permitted\": 0, \"inheritable\": 0, \"no_new_privs\": true },\n");
    printf("  \"seccomp\": {\n");
    printf("    \"default\": \"allow\",\n");
    printf("    \"arch\": \"x86-64 only, other architectures killed\",\n");
    printf("    \"deny_errno\": [");
    for (int i = 0; i < n; i++) printf("%s\"%s\"", i ? ", " : "", DENIED_SYSCALLS[i]);
    printf("]\n  },\n");
    printf("  \"cgroups\": {\n");
    printf("    \"version\": 2,\n");
    printf("    \"limits\": [\"memory.max\", \"pids.max\"],\n");
    printf("    \"rootless\": \"needs a delegated cgroup, otherwise run as root\"\n");
    printf("  }\n}\n");
}
