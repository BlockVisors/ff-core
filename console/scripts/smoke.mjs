// Local smoke check: sign in (dev SSO code flow through the callback page + software passkey), open every view, assert the mandatory
// elements render, run one proposal through a wallet-signed approval, fail on console errors,
// and save screenshots (light and dark) to ./screenshots. Uses the machine's Playwright.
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
  page.on("console", (m) => m.type() === "error" && errors.push(`${m.text()} @ ${m.location().url}:${m.location().lineNumber}`));
  page.on("pageerror", (e) => errors.push(String(e)));
  const signIn = async (user) => {
    await page.goto(`${base}/deployment`, { waitUntil: "networkidle" });
    if (await page.getByRole("button", { name: "Sign out" }).count()) {
      await page.getByRole("button", { name: "Sign out" }).click();
    }
    await page.getByLabel("Dev identity provider account").selectOption(user);
    if (theme === "light" && user === "operator-a") await page.screenshot({ path: "screenshots/sign-in-light.png" });
    await page.getByRole("button", { name: /Sign in with dev SSO/ }).click();
    await page.getByTestId("signed-in-user").waitFor({ timeout: 10_000 });
    if ((await page.evaluate(() => document.cookie)).includes("ff_session")) {
      console.error(`FAIL ${theme}: session cookie readable by page scripts`);
      failed++;
    }
    const who = await page.getByTestId("signed-in-user").innerText();
    if (!who.toLowerCase().startsWith(user)) {
      console.error(`FAIL ${theme}: signed in as "${who}", expected ${user}`);
      failed++;
    }
  };
  // Signed out, a view shows the sign-in panel and no control-plane data.
  await page.goto(`${base}/deployment`, { waitUntil: "networkidle" });
  await page.getByRole("heading", { name: "Sign in" }).waitFor({ timeout: 10_000 }).catch(() => {});
  if ((await page.getByText("Config proposals").count()) !== 0 || (await page.getByRole("heading", { name: "Sign in" }).count()) === 0) {
    console.error(`FAIL ${theme}: control-plane view visible before sign-in`);
    failed++;
  }
  await signIn("operator-a");
  if (theme === "light") {
    // One proposal end to end: operator proposes, approver signs in and approves from the wallet.
    await page.getByRole("button", { name: "Propose removal" }).first().click();
    await page.getByText("Proposal created").waitFor({ timeout: 10_000 });
    await signIn("approver-1");
    await page.getByRole("button", { name: "Approve" }).first().click();
    await page.getByText(/signed in your wallet with ops key 0/).waitFor({ timeout: 10_000 }).catch(() => {
      console.error("FAIL light: wallet-signed approval did not go through");
      failed++;
    });
    await page.screenshot({ path: "screenshots/approved-in-wallet-light.png", fullPage: true });
  }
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
