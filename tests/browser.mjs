// Real-browser checks of the served workbench across widths.
import { chromium } from "@playwright/test";
import { createServer } from "node:http";
import { readFileSync, existsSync } from "node:fs";
import { extname, join } from "node:path";

const types = { ".html": "text/html", ".css": "text/css", ".js": "text/javascript", ".svg": "image/svg+xml", ".txt": "text/plain" };
const server = createServer((req, res) => {
  const path = join("docs", req.url === "/" ? "index.html" : decodeURIComponent(req.url.split("?")[0]));
  if (!existsSync(path)) { res.writeHead(404); res.end(); return; }
  res.writeHead(200, { "content-type": types[extname(path)] ?? "application/octet-stream" });
  res.end(readFileSync(path));
});
await new Promise((r) => server.listen(0, r));
const base = `http://127.0.0.1:${server.address().port}`;

let n = 0, bad = 0;
function ok(cond, label) { n++; if (!cond) { bad++; console.log("FAIL", label); } }

const browser = await chromium.launch();
for (const width of [1280, 768, 320]) {
  const page = await browser.newPage({ viewport: { width, height: 900 } });
  const errors = [], failedReqs = [];
  page.on("pageerror", (e) => errors.push(String(e)));
  page.on("console", (m) => m.type() === "error" && errors.push(m.text()));
  page.on("requestfailed", (r) => failedReqs.push(r.url()));
  await page.goto(base + "/", { waitUntil: "load" });

  ok((await page.title()).includes("Podwell"), `title @${width}`);
  ok((await page.textContent("#stat-rules")) === "30", `stat rules @${width}`);
  ok((await page.textContent("#stat-ns")) === "7", `stat ns @${width}`);

  await page.click('.ns-chip:text-is("mount")');
  const view = await page.textContent("#ns-view");
  ok(view.includes("pivot_root"), `namespace view @${width}`);

  await page.selectOption("#syscall", "ptrace");
  const verdict = await page.textContent("#verdict");
  ok(verdict.includes("ERRNO"), `ptrace verdict @${width}`);
  const vpath = await page.textContent("#verdict-path");
  ok(vpath.includes("arch gate") && vpath.includes("rule scan"), `verdict path @${width}`);

  await page.selectOption("#syscall", "getpid");
  ok((await page.textContent("#verdict")).includes("ALLOW"), `getpid verdict @${width}`);

  const rules = await page.$$eval("#rules li", (els) => els.length);
  ok(rules === 30, `30 rule rows @${width}`);

  const transcript = await page.textContent("#transcript");
  ok(transcript.includes("pid-one PASS"), `transcript @${width}`);

  const overflow = await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth);
  ok(overflow <= 1, `no horizontal overflow @${width} (got ${overflow})`);

  ok(errors.length === 0, `no console errors @${width}: ${errors.join("; ")}`);
  ok(failedReqs.length === 0, `no failed requests @${width}: ${failedReqs.join("; ")}`);
  await page.close();
}
await browser.close();
server.close();
console.log(`browser: ${n} checks, ${bad} failures`);
process.exit(bad ? 1 : 0);
