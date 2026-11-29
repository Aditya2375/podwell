// Headless checks over the workbench model and the shipped docs files.
import { readFileSync, existsSync } from "node:fs";
import { profileSummary, verdictFor, SYSCALLS, NAMESPACE_EFFECTS, namespaceEffect, denyReason } from "../docs/core.js";
import { SPEC } from "../docs/spec.js";
import { TRANSCRIPT } from "../docs/transcript.js";

let n = 0, bad = 0;
function ok(cond, label) { n++; if (!cond) { bad++; console.log("FAIL", label); } }

const s = profileSummary(SPEC);
ok(s.namespaces === 7, "seven namespaces");
ok(s.denyCount === 30, "thirty deny rules");
ok(s.limits === 2, "two cgroup limits");
ok(new Set(s.deny).size === s.deny.length, "rules unique");
for (const name of s.deny) ok(denyReason(name).length > 10, `reason for ${name}`);

for (const [name, nr] of Object.entries(SYSCALLS)) {
  const v = verdictFor(nr);
  const expectDeny = SPEC.seccomp.deny_errno.includes(name);
  ok(v.verdict === (expectDeny ? "errno" : "allow"), `verdict ${name}`);
  ok(v.steps.length >= 3, `steps for ${name}`);
}
ok(verdictFor(39, "arm64").verdict === "kill", "non-x86-64 killed at the gate");

for (const name of Object.keys(NAMESPACE_EFFECTS)) {
  const e = namespaceEffect(name);
  ok(e.inside.length > 10 && e.outside.length > 10, `effect text ${name}`);
}
try { namespaceEffect("bogus"); ok(false, "bogus namespace must throw"); } catch { ok(true, "bogus namespace throws"); }
try { verdictFor(-1); ok(false, "negative nr must throw"); } catch { ok(true, "negative nr throws"); }

ok(TRANSCRIPT.includes("pid-one PASS"), "transcript has the live run");
ok(TRANSCRIPT.includes("rc=42"), "transcript has exit-code evidence");

const html = readFileSync("docs/index.html", "utf8");
for (const id of ["stats", "ns-grid", "ns-view", "syscall", "verdict-path", "verdict", "rules", "transcript"])
  ok(html.includes(`id="${id}"`), `index has #${id}`);
ok(html.includes("Content-Security-Policy"), "CSP header present");
ok(!/fetch\(|XMLHttpRequest|WebSocket|sendBeacon/.test(readFileSync("docs/app.js", "utf8")), "app.js makes no network calls");
for (const f of ["docs/style.css", "docs/icon.svg", "docs/spec.js", "docs/transcript.js", "docs/core.js", "docs/app.js"])
  ok(existsSync(f), `${f} exists`);

console.log(`web: ${n} checks, ${bad} failures`);
process.exit(bad ? 1 : 0);
