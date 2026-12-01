// Local smoke check: open every view, assert the mandatory elements render, fail on console
// errors, and save screenshots (light and dark) to ./screenshots. Uses the machine's Playwright.
// Usage: node scripts/smoke.mjs [baseUrl] [scale]
import { mkdirSync } from "node:fs";
import { createRequire } from "node:module";

const require = createRequire(import.meta.url);
const { chromium } = require("playwright");
const base = process.argv[2] ?? "http://127.0.0.1:3100";
const scale = Number(process.argv[3] ?? 1);
const views = [
  ["deployment", ["Config proposals", "Family 1 · packet quarantine", "Audit log"]],
  ["crucible", ["CREDENTIAL ISSUED", "Deterministic for the WebAssembly tier"]],
  ["firewall", ["Quarantine inspector", "Firewall telemetry"]],
  ["settlement", ["Settlement queue", "Proof window monitor", "private from the public ledger and external observers"]],
  ["dev/components", ["LOCALLY FINAL (2f+1)", "Revoke & purge baseline"]],
];
mkdirSync("screenshots", { recursive: true });
const browser = await chromium.launch();
let failed = 0;
for (const theme of ["light", "dark"]) {
  const ctx = await browser.newContext({ viewport: { width: 1600, height: 1000 }, deviceScaleFactor: scale });
  await ctx.addInitScript((t) => localStorage.setItem("ff-theme", t), theme);
  const page = await ctx.newPage();
  const errors = [];
  page.on("console", (m) => m.type() === "error" && errors.push(m.text()));
  page.on("pageerror", (e) => errors.push(String(e)));
  for (const [path, texts] of views) {
    await page.goto(`${base}/${path}`, { waitUntil: "networkidle" });
    await page.waitForTimeout(1500);
    for (const t of texts) {
      const n = await page.getByText(t, { exact: false }).count();
      if (n === 0) {
        console.error(`FAIL ${theme} /${path}: missing "${t}"`);
        failed++;
      }
    }
    const radius = await page.evaluate(() =>
      [...document.querySelectorAll("button, section, span, input")].filter((e) => getComputedStyle(e).borderRadius !== "0px").length,
    );
    if (radius) {
      console.error(`FAIL ${theme} /${path}: ${radius} elements with non-zero radius`);
      failed++;
    }
    await page.screenshot({ path: `screenshots/${path.replace("/", "-")}-${theme}.png`, fullPage: true });
  }
  const real = errors.filter((e) => !/EventSource|stream|ERR_CONNECTION_REFUSED|Failed to load resource/.test(e));
  if (real.length) {
    console.error(`FAIL ${theme}: console errors`, real);
    failed++;
  }
  await ctx.close();
}
await browser.close();
console.log(failed ? `smoke: ${failed} failure(s)` : "smoke: all views OK");
process.exit(failed ? 1 : 0);
