// The workbench model. Behavioural parity with the C runtime is enforced by
// tests/parity.mjs, which runs the real binary against these functions.
import { SPEC } from "./spec.js";

export function profileSummary(spec = SPEC) {
  if (!spec || spec.runtime !== "podwell") throw Error("Not a podwell spec");
  const deny = spec.seccomp?.deny_errno;
  if (!Array.isArray(deny) || deny.length === 0) throw Error("Missing seccomp rules");
  return {
    namespaces: Object.keys(spec.namespaces).length,
    denyCount: deny.length,
    limits: spec.cgroups.limits.length,
    deny: [...deny],
  };
}

// x86-64 syscall numbers for the explorer. ABI constants, not runtime data.
export const SYSCALLS = {
  read: 0, write: 1, getpid: 39, execve: 59, mount: 165, reboot: 169,
  ptrace: 101, unshare: 272, bpf: 321, setns: 308, swapon: 167,
};

// Mirrors the cBPF filter verdicts in src/seccomp.c: the architecture gate
// kills anything that is not x86-64, a denylisted number earns EPERM and
// everything else is allowed. Returns { verdict, reason, steps }.
export function verdictFor(nr, arch = "x86-64", spec = SPEC) {
  if (!Number.isInteger(nr) || nr < 0 || nr > 4096)
    throw Error("syscall number must be an integer in 0..4096");
  const steps = [];
  steps.push({ at: "load arch", detail: "filter reads the process architecture" });
  if (arch !== "x86-64") {
    steps.push({ at: "arch gate", detail: `${arch} is not x86-64` });
    return { verdict: "kill", reason: "non-x86-64 process, killed at the gate", steps };
  }
  steps.push({ at: "arch gate", detail: "x86-64, continue" });
  const name = Object.entries(SYSCALLS).find(([, v]) => v === nr)?.[0] ?? null;
  const denied = spec.seccomp.deny_errno.includes(name);
  steps.push({
    at: "rule scan",
    detail: denied
      ? `nr ${nr} matches the "${name}" rule`
      : `nr ${nr} matches none of the ${spec.seccomp.deny_errno.length} rules`,
  });
  return denied
    ? { verdict: "errno", reason: `EPERM, the caller sees a plain error`, steps }
    : { verdict: "allow", reason: "allowed through", steps };
}

// What each namespace changes for the container, in plain terms.
export const NAMESPACE_EFFECTS = {
  mount: {
    inside: "sees only the rootfs you gave it, after pivot_root",
    outside: "host mounts and files stay untouched and invisible",
  },
  pid: {
    inside: "its init is pid 1 and it sees only its own processes",
    outside: "host processes keep their real pids, unaffected",
  },
  uts: {
    inside: "hostname becomes the one you chose",
    outside: "the host keeps its own hostname",
  },
  ipc: {
    inside: "fresh message queues and shared memory, empty at birth",
    outside: "host IPC objects stay unreachable",
  },
  network: {
    inside: "only loopback, and even that is down until configured",
    outside: "host interfaces and routes unchanged",
  },
  cgroup: {
    inside: "memory and pid limits apply to everything it spawns",
    outside: "the accounting disappears when the cgroup is removed",
  },
  user: {
    inside: "uid 0 that maps to an ordinary user outside",
    outside: "root in the container is not root on the host",
  },
};

export function namespaceEffect(name) {
  const e = NAMESPACE_EFFECTS[name];
  if (!e) throw Error(`unknown namespace: ${name}`);
  return e;
}

// One line about why each denied syscall is on the list.
export function denyReason(name) {
  const reasons = {
    reboot: "shutting down the host is never a container's call",
    mount: "the filesystem was arranged before the filter went on",
    umount2: "what was mounted stays mounted",
    pivot_root: "the root was chosen once, at birth",
    ptrace: "no reaching into other processes' memory",
    process_vm_readv: "no reading memory across a boundary",
    process_vm_writev: "no writing memory across a boundary",
    bpf: "no loading kernel programs",
    perf_event_open: "no watching the host's performance counters",
    setns: "no slipping into another namespace",
    unshare: "no making new namespaces from inside",
    kexec_load: "no replacing the running kernel",
    kexec_file_load: "no replacing the running kernel",
    init_module: "no loading kernel modules",
    finit_module: "no loading kernel modules",
    delete_module: "no unloading kernel modules",
    create_module: "no loading kernel modules",
    acct: "process accounting belongs to the host",
    swapon: "memory policy is set outside",
    swapoff: "memory policy is set outside",
    quotactl: "disk quotas belong to the host",
    sysfs: "a legacy door with nothing behind it",
    ioperm: "raw I/O ports are hardware access",
    iopl: "raw I/O privilege is hardware access",
    vm86: "legacy 16-bit mode has no place here",
    vm86old: "legacy 16-bit mode has no place here",
    fanotify_init: "no watching the host's filesystem events",
    move_mount: "the mount table was arranged already",
    open_tree: "the mount table was arranged already",
    mount_setattr: "mount attributes were arranged already",
  };
  return reasons[name] ?? "kept out by policy";
}
