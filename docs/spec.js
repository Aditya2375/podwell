// Generated from `podwell spec --json` (make spec-js). Do not edit by hand.
export const SPEC = {
  "runtime": "podwell",
  "version": "1.0.0",
  "namespaces": {
    "mount": true,
    "pid": true,
    "uts": true,
    "ipc": true,
    "cgroup": true,
    "network": "flag",
    "user": "when-rootless"
  },
  "filesystem": {
    "root": "pivot_root into --rootfs",
    "proc": "fresh procfs on /proc",
    "dev": "tmpfs with null, zero, urandom, tty binds only",
    "read_only": "flag"
  },
  "capabilities": { "effective": 0, "permitted": 0, "inheritable": 0, "no_new_privs": true },
  "seccomp": {
    "default": "allow",
    "arch": "x86-64 only, other architectures killed",
    "deny_errno": ["acct", "bpf", "create_module", "delete_module", "fanotify_init", "finit_module", "init_module", "ioperm", "iopl", "kexec_file_load", "kexec_load", "mount", "mount_setattr", "move_mount", "open_tree", "perf_event_open", "pivot_root", "process_vm_readv", "process_vm_writev", "ptrace", "quotactl", "reboot", "setns", "swapon", "swapoff", "sysfs", "umount2", "unshare", "vm86", "vm86old"]
  },
  "cgroups": {
    "version": 2,
    "limits": ["memory.max", "pids.max"],
    "rootless": "needs a delegated cgroup, otherwise run as root"
  }
}
;
