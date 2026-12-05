// @ts-check
/**
 * Lighthouse (mobile) on every page of a served build.
 *
 *   node tests/lighthouse.mjs [base-url]   (default: starts scripts/serve.mjs on dist)
 *
 * Each page is audited three times. Performance and Largest Contentful Paint
 * are taken from the median run, as Lighthouse recommends for its run-to-run
 * variance; Accessibility, Best Practices, SEO and Cumulative Layout Shift are
 * taken from the worst run.
 * Gates: Performance, Accessibility, Best Practices and SEO at least 95;
 * Largest Contentful Paint under 2.0 s and Cumulative Layout Shift under 0.05.
 * A run in which Lighthouse itself fails is retried at most twice; a run
 * that still has no Largest Contentful Paint or layout-shift value fails.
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
import { computeMedianRun } from "lighthouse/core/lib/median-run.js";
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
const RUNS = 3;
/** @type {string[]} */
const retries = [];
const failures = [];
const rows = [];
try {
  for (const [type, path] of Object.entries(PAGE_TYPES)) {
    /** @type {import("lighthouse").Result[]} */
    const runs = [];
    for (let run = 0; run < RUNS; run += 1) {
      // A run where Lighthouse itself fails (a runtimeError such as NO_NAVSTART,
      // seen on the first run in a new browser) measured nothing; it is run
      // again, at most twice, and every such retry is printed.
      for (let attempt = 1; ; attempt += 1) {
        const result = await lighthouse(base + path, { port: chrome.port, output: "json", logLevel: "error" });
        if (!result) throw new Error(`no Lighthouse result for ${path}`);
        const error = result.lhr.runtimeError;
        if (!error || attempt === 3) {
          runs.push(result.lhr);
          break;
        }
        retries.push(`${type}: run ${run + 1} retried after a Lighthouse error (${error.code})`);
      }
    }
    const missing = runs.flatMap((lhr, index) =>
      ["first-contentful-paint", "interactive", "largest-contentful-paint", "cumulative-layout-shift"]
        .filter((id) => !Number.isFinite(lhr.audits[id]?.numericValue))
        .map((id) => `run ${index + 1} has no ${id} value${lhr.runtimeError ? ` (${lhr.runtimeError.code})` : ""}`),
    );
    if (missing.length) {
      failures.push(`${type}: ${missing.join("; ")}`);
      continue;
    }
    const median = computeMedianRun(runs);
    const { categories, audits } = median;
    /** @param {string} key */
    const worst = (key) => Math.min(...runs.map((lhr) => Math.round((lhr.categories[key].score ?? 0) * 100)));
    const scores = {
      performance: Math.round((categories.performance.score ?? 0) * 100),
      accessibility: worst("accessibility"),
      "best-practices": worst("best-practices"),
      seo: worst("seo"),
    };
    let note = "";
    if (type === "not found") {
      // The one exception to the SEO gate, reported on every run: the page is
      // noindex on purpose, so "is-crawlable" must fail and the raw score is
      // low. The gate applies to the other SEO audits, in the worst run.
      if (runs.some((lhr) => lhr.audits["is-crawlable"].score !== 0)) failures.push(`${type}: the 404 page should be noindex`);
      const others = runs.map((lhr) => {
        const refs = lhr.categories.seo.auditRefs.filter((ref) => ref.id !== "is-crawlable" && ref.weight > 0 && lhr.audits[ref.id].score !== null);
        const weight = refs.reduce((sum, ref) => sum + ref.weight, 0);
        return { count: refs.length, score: Math.round((100 * refs.reduce((sum, ref) => sum + ref.weight * Number(lhr.audits[ref.id].score), 0)) / weight) };
      });
      const lowest = others.reduce((a, b) => (b.score < a.score ? b : a));
      note = `  (SEO ${scores.seo} as scored; noindex on purpose, so is-crawlable fails; ${lowest.count} other SEO audits score ${lowest.score})`;
      scores.seo = lowest.score;
    }
    const lcp = Number(audits["largest-contentful-paint"].numericValue);
    const cls = Math.max(...runs.map((lhr) => Number(lhr.audits["cumulative-layout-shift"].numericValue)));
    const spread = runs.map((lhr) => (Number(lhr.audits["largest-contentful-paint"].numericValue) / 1000).toFixed(2)).join("/");
    rows.push(`${type.padEnd(15)} ${path.padEnd(22)} perf ${scores.performance} a11y ${scores.accessibility} bp ${scores["best-practices"]} seo ${scores.seo}  LCP ${(lcp / 1000).toFixed(2)} s (runs ${spread})  CLS ${cls.toFixed(3)}${note}`);
    for (const [key, score] of Object.entries(scores)) {
      if (score < 95) {
        const source = key === "performance" ? median : runs.reduce((a, b) => ((b.categories[key].score ?? 0) < (a.categories[key].score ?? 0) ? b : a));
        const failing = Object.values(source.audits)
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
if (retries.length) console.log(retries.join("\n"));
if (failures.length) {
  console.error(failures.join("\n"));
  process.exit(1);
}
