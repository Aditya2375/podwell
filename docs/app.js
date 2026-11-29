import { SPEC } from "./spec.js";
import { TRANSCRIPT } from "./transcript.js";
import {
  profileSummary,
  verdictFor,
  SYSCALLS,
  NAMESPACE_EFFECTS,
  namespaceEffect,
  denyReason,
} from "./core.js";

const $ = (id) => document.getElementById(id);

function renderStats() {
  const s = profileSummary(SPEC);
  $("stat-ns").textContent = String(s.namespaces);
  $("stat-rules").textContent = String(s.denyCount);
  $("stat-limits").textContent = String(s.limits);
}

function renderNamespaces() {
  const grid = $("ns-grid");
  const view = $("ns-view");
  for (const name of Object.keys(NAMESPACE_EFFECTS)) {
    const b = document.createElement("button");
    b.type = "button";
    b.className = "ns-chip";
    b.textContent = name;
    b.setAttribute("aria-pressed", "false");
    b.addEventListener("click", () => {
      grid.querySelectorAll(".ns-chip").forEach((c) => {
        c.classList.remove("on");
        c.setAttribute("aria-pressed", "false");
      });
      b.classList.add("on");
      b.setAttribute("aria-pressed", "true");
      const e = namespaceEffect(name);
      view.replaceChildren();
      const inside = document.createElement("p");
      const outside = document.createElement("p");
      const ia = document.createElement("strong");
      const oa = document.createElement("strong");
      ia.textContent = "Inside: ";
      oa.textContent = "Outside: ";
      inside.append(ia, e.inside);
      outside.append(oa, e.outside);
      view.append(inside, outside);
    });
    grid.append(b);
  }
}

function renderFilter() {
  const select = $("syscall");
  for (const name of Object.keys(SYSCALLS)) {
    const o = document.createElement("option");
    o.value = name;
    o.textContent = name;
    select.append(o);
  }
  const show = () => {
    const name = select.value;
    const nr = SYSCALLS[name];
    const { verdict, reason, steps } = verdictFor(nr, "x86-64", SPEC);
    const path = $("verdict-path");
    path.replaceChildren();
    for (const s of steps) {
      const li = document.createElement("li");
      const at = document.createElement("strong");
      at.textContent = `${s.at}: `;
      li.append(at, s.detail);
      path.append(li);
    }
    const v = $("verdict");
    v.textContent = `${name}(${nr}) → ${verdict.toUpperCase()}, ${reason}`;
    v.dataset.verdict = verdict;
  };
  select.addEventListener("change", show);
  select.value = "reboot";
  show();
}

function renderRules() {
  const ul = $("rules");
  for (const name of SPEC.seccomp.deny_errno) {
    const li = document.createElement("li");
    const code = document.createElement("code");
    code.textContent = name;
    li.append(code, `, ${denyReason(name)}`);
    ul.append(li);
  }
}

function renderTranscript() {
  $("transcript").textContent = TRANSCRIPT;
}

renderStats();
renderNamespaces();
renderFilter();
renderRules();
renderTranscript();
