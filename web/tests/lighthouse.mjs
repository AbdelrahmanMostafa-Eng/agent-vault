// @ts-check
/**
 * Lighthouse (mobile) on every page of a served build.
 *
 *   node tests/lighthouse.mjs [base-url]   (default: starts scripts/serve.mjs on dist)
 *
 * Gates: Performance, Accessibility, Best Practices and SEO at least 95;
 * Largest Contentful Paint under 2.0 s and Cumulative Layout Shift under 0.05.
 * One documented exception: the 404 page is noindex on purpose, so its
 * "is-crawlable" audit must fail and its SEO score as Lighthouse computes it is
 * low (63). The gate there applies to the other SEO audits, and each run
 * prints both numbers.
 * The Chromium that Playwright provides is used.
 */
import { spawn } from "node:child_process";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import * as chromeLauncher from "chrome-launcher";
import lighthouse from "lighthouse";
import { chromium } from "playwright";

const WEB = dirname(dirname(fileURLToPath(import.meta.url)));
// Every route. A real 404 response cannot be audited (Lighthouse stops with
// ERRORED_DOCUMENT_REQUEST), so the not-found page is audited at /404, where
// the same page is served with status 200; the smoke test checks the 404 status.
const PAGE_TYPES = {
  home: "/",
  "docs index": "/docs",
  quickstart: "/docs/quickstart",
  reference: "/docs/cli",
  schema: "/docs/schema",
  backup: "/docs/backup",
  recovery: "/docs/recovery",
  troubleshooting: "/docs/troubleshooting",
  security: "/security",
  changelog: "/changelog",
  "not found": "/404",
};
let base = process.argv[2];
let server = null;
if (!base) {
  server = spawn(process.execPath, [join(WEB, "scripts", "serve.mjs"), "dist", "4175"], { stdio: "ignore" });
  base = "http://localhost:4175";
  for (let attempt = 0; ; attempt += 1) {
    try {
      await fetch(base);
      break;
    } catch (error) {
      if (attempt > 100) throw error;
      await new Promise((resolve) => setTimeout(resolve, 100));
    }
  }
}

const chrome = await chromeLauncher.launch({
  chromePath: process.env.CHROME_PATH || chromium.executablePath(),
  chromeFlags: ["--headless=new", "--no-sandbox"],
});
const failures = [];
const rows = [];
try {
  for (const [type, path] of Object.entries(PAGE_TYPES)) {
    const result = await lighthouse(base + path, { port: chrome.port, output: "json", logLevel: "error" });
    if (!result) throw new Error(`no Lighthouse result for ${path}`);
    const { categories, audits } = result.lhr;
    const scores = Object.fromEntries(
      ["performance", "accessibility", "best-practices", "seo"].map((key) => [key, Math.round((categories[key].score ?? 0) * 100)]),
    );
    let note = "";
    if (type === "not found") {
      // The one exception to the SEO gate, reported on every run: the page is
      // noindex on purpose, so "is-crawlable" must fail and the raw score is
      // low. The gate applies to the other SEO audits.
      if (audits["is-crawlable"].score !== 0) failures.push(`${type}: the 404 page should be noindex`);
      const refs = categories.seo.auditRefs.filter((ref) => ref.id !== "is-crawlable" && ref.weight > 0 && audits[ref.id].score !== null);
      const weight = refs.reduce((sum, ref) => sum + ref.weight, 0);
      note = `  (SEO ${scores.seo} as scored; noindex on purpose, so is-crawlable fails; ${refs.length} other SEO audits score ${Math.round((100 * refs.reduce((sum, ref) => sum + ref.weight * Number(audits[ref.id].score), 0)) / weight)})`;
      scores.seo = Math.round((100 * refs.reduce((sum, ref) => sum + ref.weight * Number(audits[ref.id].score), 0)) / weight);
    }
    const lcp = Number(audits["largest-contentful-paint"].numericValue);
    const cls = Number(audits["cumulative-layout-shift"].numericValue);
    rows.push(`${type.padEnd(15)} ${path.padEnd(22)} perf ${scores.performance} a11y ${scores.accessibility} bp ${scores["best-practices"]} seo ${scores.seo}  LCP ${(lcp / 1000).toFixed(2)} s  CLS ${cls.toFixed(3)}${note}`);
    for (const [key, score] of Object.entries(scores)) {
      if (score < 95) {
        const failing = Object.values(audits)
          .filter((audit) => audit.score !== null && audit.score < 1 && audit.scoreDisplayMode !== "informative" && audit.scoreDisplayMode !== "notApplicable")
          .map((audit) => audit.id)
          .slice(0, 8);
        failures.push(`${type}: ${key} ${score} (${failing.join(", ")})`);
      }
    }
    if (lcp >= 2000) failures.push(`${type}: LCP ${lcp.toFixed(0)} ms`);
    if (cls >= 0.05) failures.push(`${type}: CLS ${cls.toFixed(3)}`);
  }
} finally {
  await chrome.kill();
  if (server) server.kill();
}
console.log(rows.join("\n"));
if (failures.length) {
  console.error(failures.join("\n"));
  process.exit(1);
}
