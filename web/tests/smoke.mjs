// @ts-check
/**
 * End-to-end smoke and accessibility checks against a served build.
 *
 *   node tests/smoke.mjs [base-url]    (default: starts scripts/serve.mjs on dist)
 *
 * For every page, in light and dark themes at 360 and 1440 px: HTTP status,
 * security headers, no console errors or CSP violations, no horizontal page
 * scroll, no scripts, and axe-core with the WCAG 2.0/2.1/2.2 A and AA rules.
 * Every page also has a unique title, a plain-text description of a useful
 * length, and complete link-preview metadata. At 320, 390, 768 and 1024 px with
 * reduced motion: no horizontal page scroll, every scrolling element is a
 * keyboard stop, every other keyboard stop scrolls at 320 px, and nothing
 * moves. On the home page, selecting the
 * JSON panel gives exactly the captured CLI output, indentation included. Then a
 * keyboard pass at both widths: the skip link is the first stop and every focus
 * stop, until focus leaves the page, shows a visible outline.
 */
import { spawn } from "node:child_process";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import AxeBuilder from "@axe-core/playwright";
import { chromium } from "playwright";

const WEB = dirname(dirname(fileURLToPath(import.meta.url)));
const PAGES = ["/", "/docs", "/docs/quickstart", "/docs/cli", "/docs/schema", "/docs/backup", "/docs/recovery", "/docs/troubleshooting", "/security", "/changelog"];
const FETCH_OUTPUT = JSON.parse(readFileSync(join(WEB, "content", "record.json"), "utf8")).fetch_output.trimEnd();
const REQUIRED_HEADERS = ["content-security-policy", "strict-transport-security", "x-content-type-options", "referrer-policy", "permissions-policy", "x-frame-options"];

let base = process.argv[2];
let server = null;
if (!base) {
  server = spawn(process.execPath, [join(WEB, "scripts", "serve.mjs"), "dist", "4174"], { stdio: "ignore" });
  base = "http://localhost:4174";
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

/** @type {string[]} */
const problems = [];
/** @type {Set<string>} */
const titles = new Set();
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
        if (theme === "light" && width === 1440) await checkMetadata(page, path);
        if (theme === "light" && width === 1440) await checkDetails(page, path);
        if (path === "/") {
          const selected = await page.evaluate(() => {
            const range = document.createRange();
            range.selectNodeContents(/** @type {Node} */ (document.querySelector("pre.json")));
            const selection = /** @type {Selection} */ (getSelection());
            selection.removeAllRanges();
            selection.addRange(range);
            const text = selection.toString();
            selection.removeAllRanges();
            return text;
          });
          if (selected.trimEnd() !== FETCH_OUTPUT) problems.push(`${label}: the JSON panel does not copy as the captured output`);
        }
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

  // More widths, with reduced motion: no page scrolls sideways, whatever
  // scrolls can be reached with the keyboard, a keyboard stop that is only
  // there for scrolling scrolls at the narrowest width, and nothing moves.
  for (const width of [320, 390, 768, 1024]) {
    const context = await browser.newContext({ viewport: { width, height: 900 }, reducedMotion: "reduce" });
    const page = await context.newPage();
    for (const path of PAGES) {
      await page.goto(base + path, { waitUntil: "networkidle" });
      const found = await page.evaluate((narrowest) => {
        const overflow = document.documentElement.scrollWidth - document.documentElement.clientWidth;
        /** @type {string[]} */
        const unreachable = [];
        /** @type {string[]} */
        const idle = [];
        /** @type {string[]} */
        const moving = [];
        for (const element of document.querySelectorAll("body *")) {
          const style = getComputedStyle(element);
          const name = `${element.tagName.toLowerCase()}${element.className ? `.${String(element.className).split(" ")[0]}` : ""}`;
          const scrolls = /auto|scroll/.test(style.overflowX) && element.scrollWidth > element.clientWidth;
          if (scrolls && element.getAttribute("tabindex") !== "0") unreachable.push(name);
          // Legend entries are stops for their highlight, not for scrolling.
          if (narrowest && element.matches('[tabindex="0"]:not(.record-legend li)') && !scrolls) idle.push(name);
          const durations = `${style.transitionDuration},${style.animationDuration}`.split(",");
          if (durations.some((value) => parseFloat(value) > 0)) moving.push(name);
        }
        return { overflow, unreachable, idle, moving };
      }, width === 320);
      const label = `${path} (${width}px)`;
      if (found.overflow > 0) problems.push(`${label}: horizontal page overflow ${found.overflow}px`);
      if (found.unreachable.length) problems.push(`${label}: scrolls but is not a keyboard stop: ${found.unreachable.join(", ")}`);
      if (found.idle.length) problems.push(`${label}: keyboard stop that never scrolls: ${found.idle.join(", ")}`);
      if (found.moving.length) problems.push(`${label}: moves although reduced motion is requested: ${found.moving.join(", ")}`);
    }
    await context.close();
  }

  // Every width from 320 to 1600 px, with the web fonts and with fallback
  // fonts: the page never scrolls sideways, whatever scrolls is a keyboard
  // stop, and a code block that is not a keyboard stop (a hex dump, a short
  // command) leaves 5% of its room spare, so a browser that rounds character
  // widths differently (as CI's did) still fits it without scrolling.
  for (const fonts of ["web fonts", "fallback fonts"]) {
    const page = await browser.newPage({ viewport: { width: 320, height: 900 } });
    if (fonts === "fallback fonts") await page.route("**/fonts/**", (route) => route.abort());
    for (const path of PAGES) {
      await page.setViewportSize({ width: 320, height: 900 });
      await page.goto(base + path, { waitUntil: "networkidle" });
      await page.evaluate(() => document.fonts.ready);
      /** @type {Map<string, number[]>} */
      const found = new Map();
      for (let width = 320; width <= 1600; width += 1) {
        await page.setViewportSize({ width, height: 900 });
        const faults = await page.evaluate(() => {
          /** @type {string[]} */
          const faults = [];
          const overflow = document.documentElement.scrollWidth - document.documentElement.clientWidth;
          if (overflow > 0) faults.push("the page scrolls sideways");
          for (const element of document.querySelectorAll("body *")) {
            const style = getComputedStyle(element);
            const name = `${element.tagName.toLowerCase()}${element.className ? `.${String(element.className).split(" ").join(".")}` : ""}`;
            const scrolls = /auto|scroll/.test(style.overflowX) && element.scrollWidth > element.clientWidth;
            if (scrolls && element.getAttribute("tabindex") !== "0") faults.push(`${name} scrolls but is not a keyboard stop`);
          }
          for (const pre of document.querySelectorAll('pre:not([tabindex="0"])')) {
            const style = getComputedStyle(pre);
            if (!pre.getClientRects().length || style.whiteSpace !== "pre") continue;
            // Blocks whose lines wrap (the JSON) never need the room.
            if ([...pre.querySelectorAll("*")].some((element) => !/^(pre|nowrap)$/.test(getComputedStyle(element).whiteSpace))) continue;
            const room = pre.clientWidth - parseFloat(style.paddingLeft) - parseFloat(style.paddingRight);
            const probe = document.createElement("div");
            probe.style.cssText = "position:absolute;visibility:hidden;white-space:pre;";
            for (const html of pre.innerHTML.split("\n")) {
              const line = document.createElement("div");
              line.style.width = "max-content";
              line.innerHTML = html;
              probe.append(line);
            }
            pre.append(probe);
            const widest = Math.max(...[...probe.children].map((line) => line.getBoundingClientRect().width));
            probe.remove();
            if (widest > room * 0.95) faults.push(`pre${pre.className ? `.${pre.className.split(" ").join(".")}` : ""} has under 5% spare room`);
          }
          return faults;
        });
        for (const fault of faults) found.set(fault, [...(found.get(fault) ?? []), width]);
      }
      for (const [fault, widths] of found) {
        /** @type {string[]} */
        const ranges = [];
        for (const width of widths) {
          const last = ranges.at(-1);
          if (last && Number(last.split("-").at(-1)) === width - 1) ranges[ranges.length - 1] = `${last.split("-")[0]}-${width}`;
          else ranges.push(String(width));
        }
        problems.push(`${path} (${fonts}): ${fault} at ${ranges.join(", ")} px`);
      }
    }
    await page.close();
  }

  for (const [width, theme] of /** @type {const} */ ([[1440, "light"], [360, "dark"]])) {
    const context = await browser.newContext({ viewport: { width, height: 900 }, colorScheme: theme });
    for (const path of PAGES) {
      const page = await context.newPage();
      await page.goto(base + path, { waitUntil: "networkidle" });
      await page.keyboard.press("Tab");
      const first = await page.evaluate(() => document.activeElement?.className);
      if (first !== "skip") problems.push(`${path} (${width}px): first Tab stop is "${first}", expected the skip link`);
      let left = false;
      for (let stop = 0; stop < 500; stop += 1) {
        const outline = await page.evaluate(() => {
          const element = document.activeElement;
          if (!element || element === document.body) return "none";
          const style = getComputedStyle(element);
          return `${style.outlineStyle} ${style.outlineWidth}`;
        });
        if (outline === "none") {
          left = true;
          break;
        }
        if (!outline.startsWith("solid") || outline.endsWith(" 0px")) {
          problems.push(`${path} (${width}px): focus stop ${stop} has no visible outline (${outline})`);
          left = true;
          break;
        }
        await page.keyboard.press("Tab");
      }
      if (!left) problems.push(`${path} (${width}px): focus never left the page after 500 Tab presses`);
      await page.close();
    }
    await context.close();
  }
} finally {
  await browser.close();
  if (server) server.kill();
}

/**
 * Details axe does not see: every record field highlights in both views when
 * its legend entry has focus; decorative markers are not read aloud; and the
 * monospace face, shipped at 400 and 500 only, is never synthesized in bold.
 * @param {import("playwright").Page} page @param {string} path
 */
async function checkDetails(page, path) {
  if (path === "/") {
    // Without the fade, the highlight is there as soon as focus moves.
    await page.emulateMedia({ reducedMotion: "reduce" });
    const keys = await page.locator(".record-legend li[data-f]").evaluateAll((items) => items.map((item) => /** @type {string} */ (item.getAttribute("data-f"))));
    for (const key of keys) {
      await page.locator(`.record-legend li[data-f="${key}"]`).focus();
      const unlit = await page.locator(`.record [data-f="${key}"]`).evaluateAll((nodes) =>
        nodes.length === 0 ? ["no element"] : nodes.filter((node) => getComputedStyle(node).backgroundColor === "rgba(0, 0, 0, 0)").map((node) => node.className),
      );
      if (unlit.length) problems.push(`${path}: focusing the "${key}" legend entry does not highlight it in the record (${unlit.join(", ")})`);
    }
    await page.emulateMedia({ reducedMotion: null });
  }
  for (const selector of [".ledger", "table"]) {
    for (const region of await page.locator(selector).all()) {
      if ((await region.ariaSnapshot()).includes("×")) problems.push(`${path}: a decorative "×" marker is exposed to assistive technology in ${selector}`);
    }
  }
  const synthesized = await page.locator("code, kbd, pre").evaluateAll((nodes) =>
    nodes.filter((node) => {
      const style = getComputedStyle(node);
      return Number(style.fontWeight) > 500 && style.fontSynthesisWeight !== "none";
    }).length,
  );
  if (synthesized) problems.push(`${path}: ${synthesized} monospace element(s) would be drawn in a synthesized bold`);
}

/**
 * Title, description and link-preview metadata of one page.
 * @param {import("playwright").Page} page @param {string} path
 */
async function checkMetadata(page, path) {
  const meta = await page.evaluate(() => {
    /** @param {string} selector @param {string} attribute */
    const value = (selector, attribute) => document.querySelector(selector)?.getAttribute(attribute) ?? "";
    return {
      title: document.title,
      description: value('meta[name="description"]', "content"),
      canonical: value('link[rel="canonical"]', "href"),
      robots: value('meta[name="robots"]', "content"),
      ogTitle: value('meta[property="og:title"]', "content"),
      ogDescription: value('meta[property="og:description"]', "content"),
      ogUrl: value('meta[property="og:url"]', "content"),
      ogImage: value('meta[property="og:image"]', "content"),
      card: value('meta[name="twitter:card"]', "content"),
    };
  });
  const missing = path.startsWith("/this-page");
  if (!meta.title || titles.has(meta.title)) problems.push(`${path}: title "${meta.title}" is empty or not unique`);
  titles.add(meta.title);
  const { description } = meta;
  if (description.length < 40 || description.length > 160) problems.push(`${path}: description is ${description.length} characters`);
  if (/[<>`*_]|…$|:$/.test(description)) problems.push(`${path}: description is not finished plain text: ${description}`);
  if (meta.ogTitle !== meta.title || meta.ogDescription !== description) problems.push(`${path}: og:title or og:description differs from the page`);
  if (!/^https:\/\/[^/]+\/og\.png$/.test(meta.ogImage) || meta.card !== "summary_large_image") problems.push(`${path}: link-preview image metadata is incomplete`);
  if (missing) {
    if (meta.canonical || meta.ogUrl || meta.robots !== "noindex") problems.push(`${path}: the 404 page must be noindex, without a canonical URL`);
  } else {
    const expected = path === "/" ? "/" : path;
    if (!meta.canonical.startsWith("https://") || new URL(meta.canonical).pathname !== expected) problems.push(`${path}: canonical URL ${meta.canonical}`);
    if (meta.ogUrl !== meta.canonical) problems.push(`${path}: og:url ${meta.ogUrl} differs from canonical ${meta.canonical}`);
  }
}

if (problems.length) {
  console.error(problems.join("\n"));
  process.exit(1);
}
console.log(`${PAGES.length + 1} pages x 2 themes x 2 widths: statuses, headers, metadata, console, overflow and axe WCAG 2.2 AA all clean; record highlights, markers, fonts and JSON copy clean; at 320/390/768/1024 px no overflow, every scroller reachable, no idle stops, no motion; at every width from 320 to 1600 px, with web and fallback fonts, no overflow, every scroller reachable and 5% spare room in code that does not scroll; keyboard pass clean at 360 and 1440 px`);
