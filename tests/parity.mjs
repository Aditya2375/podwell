// C <-> JS parity: the shipped spec module must be byte-equivalent to what
// the real binary prints, and the JS verdicts must agree with the verdicts
// the C unit tests prove for the compiled BPF program.
import { execFileSync } from "node:child_process";
import { SPEC } from "../docs/spec.js";
import { verdictFor } from "../docs/core.js";

let n = 0, bad = 0;
function ok(cond, label) { n++; if (!cond) { bad++; console.log("FAIL", label); } }

const live = JSON.parse(execFileSync("./build/podwell", ["spec", "--json"], { encoding: "utf8" }));
ok(JSON.stringify(live) === JSON.stringify(SPEC), "spec.js matches podwell spec --json exactly");

// The C unit suite asserts these against the compiled filter; JS must agree.
const expectations = [
  [39, "allow"], [59, "allow"], [0, "allow"],   // getpid, execve, read
  [169, "errno"], [101, "errno"], [165, "errno"], // reboot, ptrace, mount
];
for (const [nr, want] of expectations) {
  const got = verdictFor(nr).verdict;
  ok(got === want, `nr ${nr}: C says ${want}, JS says ${got}`);
}
ok(SPEC.seccomp.deny_errno.length === 30, "deny count stable");

console.log(`parity: ${n} checks, ${bad} failures`);
process.exit(bad ? 1 : 0);
