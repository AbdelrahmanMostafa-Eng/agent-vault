// @ts-check
/**
 * End-to-end smoke and accessibility checks against a served build.
 *
 *   node tests/smoke.mjs [base-url]    (default: starts scripts/serve.mjs on dist)
 *
 * For every page, in light and dark themes at 360 and 1440 px: HTTP status,
 * security headers, no console errors or CSP violations, no horizontal page
 * scroll, no scripts, and axe-core with the WCAG 2.0/2.1/2.2 A and AA rules.
 * Then a keyboard pass: the skip link is the first stop and every focus stop
 * shows a visible outline.
 */
import { spawn } from "node:child_process";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import AxeBuilder from "@axe-core/playwright";
import { chromium } from "playwright";

const WEB = dirname(dirname(fileURLToPath(import.meta.url)));
const PAGES = ["/", "/docs", "/docs/quickstart", "/docs/cli", "/docs/schema", "/docs/backup", "/docs/recovery", "/docs/troubleshooting", "/security", "/changelog"];
const REQUIRED_HEADERS = ["content-security-policy", "strict-transport-security", "x-content-type-options", "referrer-policy", "permissions-policy", "x-frame-options"];

let base = process.argv[2];
let server = null;
if (!base) {
  server = spawn(process.execPath, [join(WEB, "scripts", "serve.mjs"), "dist", "4174"], { stdio: "ignore" });
  base = "http://localhost:4174";
  await new Promise((resolve) => setTimeout(resolve, 600));
}

/** @type {string[]} */
const problems = [];
const browser = await chromium.launch();
try {
  for (const theme of /** @type {const} */ (["light", "dark"])) {
    for (const width of [360, 1440]) {
      const context = await browser.newContext({ viewport: { width, height: 900 }, colorScheme: theme });
      for (const path of [...PAGES, "/this-page-does-not-exist"]) {
        const page = await context.newPage();
        /** @type {string[]} */
        const errors = [];
        page.on("console", (message) => {
          if (message.type() === "error" && !(path.startsWith("/this-page") && message.text().includes("404"))) errors.push(message.text());
        });
        page.on("pageerror", (error) => errors.push(error.message));
        const response = await page.goto(base + path, { waitUntil: "networkidle" });
        const label = `${path} (${theme}, ${width}px)`;
        if (!response) {
          problems.push(`${label}: no response`);
          continue;
        }
        const expected = path.startsWith("/this-page") ? 404 : 200;
        if (response.status() !== expected) problems.push(`${label}: status ${response.status()}, expected ${expected}`);
        const headers = response.headers();
        for (const header of REQUIRED_HEADERS) if (!headers[header]) problems.push(`${label}: missing header ${header}`);
        if (errors.length) problems.push(`${label}: console errors ${errors.join(" | ")}`);
        const overflow = await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth);
        if (overflow > 0) problems.push(`${label}: horizontal page overflow ${overflow}px`);
        const scripts = await page.locator("script").count();
        if (scripts) problems.push(`${label}: ${scripts} script element(s)`);
        const results = await new AxeBuilder({ page: /** @type {any} */ (page) })
          .withTags(["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22aa"])
          .analyze();
        for (const violation of results.violations) {
          problems.push(`${label}: axe ${violation.id} (${violation.impact}): ${violation.nodes.length} node(s), e.g. ${violation.nodes[0].target.join(" ")}`);
        }
        await page.close();
      }
      await context.close();
    }
  }

  const context = await browser.newContext({ viewport: { width: 1440, height: 900 } });
  for (const path of PAGES) {
    const page = await context.newPage();
    await page.goto(base + path, { waitUntil: "networkidle" });
    await page.keyboard.press("Tab");
    const first = await page.evaluate(() => document.activeElement?.className);
    if (first !== "skip") problems.push(`${path}: first Tab stop is "${first}", expected the skip link`);
    for (let stop = 0; stop < 40; stop += 1) {
      const outline = await page.evaluate(() => {
        const element = document.activeElement;
        if (!element || element === document.body) return "none";
        const style = getComputedStyle(element);
        return `${style.outlineStyle} ${style.outlineWidth}`;
      });
      if (outline === "none") break;
      if (!outline.startsWith("solid") || outline.endsWith(" 0px")) {
        problems.push(`${path}: focus stop ${stop} has no visible outline (${outline})`);
        break;
      }
      await page.keyboard.press("Tab");
    }
    await page.close();
  }
  await context.close();
} finally {
  await browser.close();
  if (server) server.kill();
}

if (problems.length) {
  console.error(problems.join("\n"));
  process.exit(1);
}
console.log(`${PAGES.length + 1} pages x 2 themes x 2 widths: statuses, headers, console, overflow and axe WCAG 2.2 AA all clean; keyboard pass clean`);
