# podwell

A single-binary Linux container runtime, written from scratch in C. No runc, no
libcontainer, no libseccomp. `podwell run --rootfs DIR -- CMD` gives the command
its own namespaces, mount table, capabilities, and syscall filter, and
`podwell spec` prints the complete isolation profile as JSON.

The companion workbench at <https://aditya2375.github.io/podwell/> renders that
profile in the browser: the namespace map, every seccomp deny rule with its
reason, and a step-by-step trace of what the compiled BPF filter does with any
chosen syscall.

## Quickstart

```sh
make            # builds podwell, the test payload, and the build/rootfs fixture
./build/podwell run --rootfs "$PWD/build/rootfs" --hostname pw-test-host --no-net -- /bin/payload report
./build/podwell spec                          # the isolation profile as JSON
```

`--rootfs` takes an absolute path, hence the `$PWD`. The report payload checks
its own environment, so the flags matter: without `--hostname pw-test-host` and
`--no-net` it reports the defaults it sees as FAIL lines. Run it exactly as
written and every line passes.

Rootless by default: when the caller is not root it uses a user namespace, so
no sudo is needed for the namespace, mount, capability, and seccomp isolation.
Limits and lifecycle:

```sh
sudo ./build/podwell run --rootfs "$PWD/build/rootfs" --memory-max 128 --pids-max 64 -- /bin/payload report
./build/podwell ps                 # live containers
./build/podwell stop ID            # SIGTERM, then SIGKILL if init ignores it
./build/podwell rm ID              # remove state
```

## What a container gets

- **Namespaces**: mount, PID, UTS, IPC, and cgroup always; a user namespace in
  the default rootless mode (or as root with `--rootless`); a fresh network
  namespace only with `--no-net`. A default run shares the host network.
- **A private mount table**: the given root directory becomes `/` via
  `pivot_root`, the old root is detached, a fresh `/proc` is mounted, and
  `tmpfs` covers `/dev` with only null, zero, urandom and tty bound in. The
  rootfs is remounted read-only only with `--read-only`.
- **A seccomp filter built from scratch**: the BPF program is assembled
  instruction by instruction (no libseccomp). 30 dangerous syscalls return
  `EPERM`: mount, ptrace, reboot, bpf, the namespace-manipulation family, and
  the rest, each with a written reason. Non-x86-64 architectures are killed at
  the gate because syscall numbers differ per arch. On by default; `--no-seccomp`
  disables it.
- **Zero capabilities**: the bounding set is emptied up to the running kernel's
  `cap_last_cap`, the live sets are zeroed, and `no_new_privs` is set before
  exec, so even uid 0 inside holds nothing.
- **Optional cgroup v2 limits**: `--memory-max MB` and `--pids-max N`. These
  need root (or a delegated v2 cgroup) and are off by default. They are what
  stops the memory-hog and fork-bomb tests.

## Honest limits

- Not OCI-compatible: it runs a directory as a rootfs, not OCI images, and it
  does not speak to registries.
- No network configuration: without `--no-net` the container shares the host
  network; with it the container gets loopback only. There is no bridge, NAT,
  or port mapping.
- x86-64 Linux only: the syscall table and BPF filter are arch-specific by
  design.
- One process group per container: there is no exec-into-a-running-container.
- cgroup limits require root; rootless runs get everything else.
- On Ubuntu 23.10+ (AppArmor user-namespace mediation), an unprofiled binary
  gets a capability-less user namespace and rootless runs fail at the first
  mount. Either run
  `sudo sysctl -w kernel.apparmor_restrict_unprivileged_userns=0` or install
  an AppArmor profile for the binary. CI uses the sysctl.
- It is an educational runtime, not a production one. It shares the design of
  real runtimes but not their audit history.

## Testing

```sh
make test                # C unit checks, incl. a BPF interpreter over the filter
make test-isolation      # rootless end-to-end scenarios, each on a pristine fixture
sudo make test-isolation-sudo   # adds cgroup memory cap, pids cap, root run, cleanup
npm install && npm test          # workbench model + C/JS spec parity
npm run test:browser             # real Chromium across 1280/768/320 widths
```

## Layout

```
src/      the runtime: CLI, namespace setup, mounts, seccomp builder, cgroups, state
docs/     the workbench (static, no network, CSP locked)
tests/    payload program, unit suite, isolation scripts, web/parity/browser tests
```

MIT licensed.
