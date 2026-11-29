#!/bin/sh
# End-to-end isolation scenarios against the real runtime.
# Usage: tests/isolation.sh [--sudo]   (--sudo adds the cgroup scenarios)
#
# Every scenario runs against its own pristine copy of the fixture: a run
# leaves proc/ and dev/ directories behind in the rootfs it was given, so
# sharing one rootfs between scenarios would make results depend on order.
# The read-only scenario runs first on purpose: it is the one that regresses
# when setup forgets a directory before the remount.
set -u
cd "$(dirname "$0")/.."
PW=./build/podwell
FIXTURE="$PWD/build/rootfs"
STATE=/tmp/podwell-test-state-$$
WORK=/tmp/podwell-test-work-$$
export PODWELL_STATE_DIR="$STATE"
pass=0; fail=0
ok()   { pass=$((pass+1)); printf 'ok   %s\n' "$1"; }
bad()  { fail=$((fail+1)); printf 'BAD  %s\n' "$1"; }
need() { command -v "$1" >/dev/null || { echo "missing tool: $1"; exit 2; }; }
need gcc; need timeout

[ -x "$PW" ] || { echo "build/podwell missing; run make first"; exit 2; }
[ -x "$FIXTURE/bin/payload" ] || { echo "fixture missing; run make fixture"; exit 2; }

# the runtime refuses a state dir that is not owner-only 0700
mkdir -p "$STATE" && chmod 700 "$STATE"
mkdir -p "$WORK"
cp -a "$FIXTURE" "$WORK/template"
fresh() { # fresh NAME -> $rf is a pristine rootfs copy
  rf="$WORK/rootfs-$1"
  rm -rf "$rf"
  cp -a "$WORK/template" "$rf"
}

# R5: read-only rootfs, first and on a clean copy
fresh ro
out=$(timeout -s KILL 30 "$PW" run --rootfs "$rf" --hostname pw-test-host --read-only -- /bin/payload rotest 2>&1)
printf '%s' "$out" | grep -q 'rootfs-readonly PASS' && ok "R5 read-only rootfs (clean fixture, first)" || { bad "R5 read-only"; printf '%s\n' "$out"; }

# R1: full report, every CHECK line must pass
fresh report
out=$(timeout -s KILL 30 "$PW" run --rootfs "$rf" --hostname pw-test-host --no-net -- /bin/payload report 2>&1)
rc=$?
[ $rc -eq 0 ] && ! printf '%s' "$out" | grep -q 'FAIL' && printf '%s' "$out" | grep -q 'pid-one PASS' \
  && ok "R1 report all checks pass" || { bad "R1 report (rc=$rc)"; printf '%s\n' "$out"; }

# R2: exit code propagation
fresh exitcode
timeout -s KILL 30 "$PW" run --rootfs "$rf" -- /bin/payload exit42 >/dev/null 2>&1
[ $? -eq 42 ] && ok "R2 exit code 42 propagates" || bad "R2 exit code"

# R3: ps / stop / rm lifecycle
fresh lifecycle
timeout -s KILL 60 "$PW" run --rootfs "$rf" --id sleepsvc -- /bin/payload sleep >/dev/null 2>&1 &
runner=$!
for i in 1 2 3 4 5 6 7 8 9 10; do "$PW" ps 2>/dev/null | grep -q sleepsvc && break; sleep 0.3; done
"$PW" ps | grep -q sleepsvc && ok "R3 ps lists running container" || bad "R3 ps"
"$PW" stop sleepsvc >/dev/null 2>&1 && ok "R3 stop accepted" || bad "R3 stop"
wait $runner
rc=$?
# a pid-namespace init has no SIGTERM handler, so the kernel drops the TERM
# and podwell's SIGKILL fallback delivers 137; 143 means TERM landed directly
[ $rc -eq 137 ] || [ $rc -eq 143 ] && ok "R3 stopped, exit $rc" || bad "R3 exit was $rc"
"$PW" ps | grep -q sleepsvc && bad "R3 still listed" || ok "R3 gone from ps"
"$PW" rm sleepsvc 2>/dev/null; [ $? -le 1 ] && ok "R3 rm" || bad "R3 rm"

# R4: env (both forms) and workdir land inside
fresh env
out=$(timeout -s KILL 30 "$PW" run --rootfs "$rf" --hostname pw-test-host --env PWTEST=kolkata-22 --env=PWEQ=dumdum-7 --workdir /etc -- /bin/payload env 2>&1)
printf '%s' "$out" | grep -q 'env-passed PASS' && printf '%s' "$out" | grep -q 'workdir PASS' \
  && printf '%s' "$out" | grep -q 'env-equals-form PASS' && ok "R4 env (split and equals form) + workdir" || { bad "R4 env/workdir"; printf '%s\n' "$out"; }

# R6: no-seccomp control - ptrace must NOT be blocked, proving the filter is the cause
fresh control
out=$(timeout -s KILL 30 "$PW" run --rootfs "$rf" --hostname pw-test-host --no-seccomp -- /bin/payload report 2>&1)
printf '%s' "$out" | grep -q 'ptrace-blocked FAIL errno=0' && ok "R6 control: no filter, ptrace free" || { bad "R6 control"; printf '%s\n' "$out"; }

if [ "${1:-}" = "--sudo" ]; then
  echo "sudo section: starting S1 (memory cap)"
  # S1: memory limit via cgroup v2. Output goes to a file, not a pipe: a
  # doomed process thrashing in direct reclaim can hold an inherited pipe
  # open long after the supervisor died, and a pipe would hang the script.
  fresh mem
  timeout -s KILL 60 "$PW" run --rootfs "$rf" --hostname pw-test-host --id s1mem --memory-max 32 -- /bin/payload memhog >"$STATE/s1.out" 2>&1 &
  s1pid=$!
  for i in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20; do
    [ -f /sys/fs/cgroup/podwell/s1mem/memory.max ] && break; sleep 0.5
  done
  cg=/sys/fs/cgroup/podwell/s1mem
  echo "diag root subtree_control: $(cat /sys/fs/cgroup/cgroup.subtree_control 2>&1)"
  echo "diag podwell subtree_control: $(cat /sys/fs/cgroup/podwell/cgroup.subtree_control 2>&1)"
  echo "diag s1mem memory.max: $(cat $cg/memory.max 2>&1)"
  echo "diag s1mem memory.current: $(cat $cg/memory.current 2>&1)"
  echo "diag s1mem cgroup.procs: $(cat $cg/cgroup.procs 2>&1 | tr '\n' ' ')"
  wait $s1pid; rc=$?
  echo "diag s1mem memory.events: $(cat $cg/memory.events 2>&1 | tr '\n' ' ')"
  out=$(tail -c 2000 "$STATE/s1.out")
  [ $rc -eq 137 ] && ok "S1 memory.max kills the hog" || { bad "S1 memory (rc=$rc)"; printf '%s\n' "$out"; }

  echo "sudo section: starting S2 (pids cap)"
  # S2: pids limit via cgroup v2 (file redirect for the same reason as S1)
  fresh pids
  timeout -s KILL 60 "$PW" run --rootfs "$rf" --hostname pw-test-host --pids-max 8 -- /bin/payload forkbomb >"$STATE/s2.out" 2>&1
  out=$(tail -c 2000 "$STATE/s2.out")
  printf '%s' "$out" | grep -q 'pids-capped PASS' && ok "S2 pids.max caps forks" || { bad "S2 pids"; printf '%s\n' "$out"; }

  echo "sudo section: starting S3 (root run)"
  # S3: as real root (no user namespace)
  fresh root
  out=$(timeout -s KILL 30 "$PW" run --rootfs "$rf" --hostname pw-test-host --no-net -- /bin/payload report 2>&1)
  [ $? -eq 0 ] && ! printf '%s' "$out" | grep -q 'FAIL' && ok "S3 report as root without userns" || { bad "S3 root run"; printf '%s\n' "$out"; }

  echo "sudo section: starting S4 (cleanup)"
  # S4: cgroup directory cleaned up afterwards
  # controller interface files always exist; only container directories count
  leftover=$(find /sys/fs/cgroup/podwell -mindepth 1 -type d 2>/dev/null | head -5)
  if [ -n "$leftover" ]; then
    echo "S4 leftovers: $leftover"
    bad "S4 cgroup leftovers"
  else
    ok "S4 cgroups removed"
  fi
fi

rm -rf "$STATE" "$WORK"
echo "isolation: $pass passed, $fail failed"
[ $fail -eq 0 ]
