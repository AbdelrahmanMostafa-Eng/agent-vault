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
 * length, and complete link-preview metadata. With reduced motion nothing
 * moves. On the home page, selecting the JSON panel gives exactly the captured
 * CLI output, indentation included, and the first screen of a small phone shows
 * bytes of the record. At every width from 320 to 1920 px, with web and
 * fallback fonts: no sideways scroll, no idle keyboard stop, room to spare in
 * code that cannot wrap, and diagram text no smaller than 10.5 px. Then a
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
// Text must arrive compressed, as Vercel serves it and as Lighthouse measures it.
const COMPRESSED_ENCODINGS = ["br", "gzip", "zstd"];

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
        /** @type {string[]} */
        const uncompressed = [];
        page.on("response", (reply) => {
          const { pathname } = new URL(reply.url());
          const text = reply.request().resourceType() === "document" || /\.(css|svg|xml|txt)$/.test(pathname);
          if (text && reply.status() !== 308 && !COMPRESSED_ENCODINGS.includes(reply.headers()["content-encoding"] || "")) uncompressed.push(pathname);
        });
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
        if (uncompressed.length) problems.push(`${label}: sent uncompressed: ${[...new Set(uncompressed)].join(", ")}`);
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

  // With reduced motion, nothing moves.
  for (const width of [320, 1024]) {
    const context = await browser.newContext({ viewport: { width, height: 900 }, reducedMotion: "reduce" });
    const page = await context.newPage();
    for (const path of PAGES) {
      await page.goto(base + path, { waitUntil: "networkidle" });
      const moving = await page.evaluate(() =>
        [...document.querySelectorAll("body *")]
          .filter((element) => {
            const style = getComputedStyle(element);
            return `${style.transitionDuration},${style.animationDuration}`.split(",").some((value) => parseFloat(value) > 0);
          })
          .map((element) => `${element.tagName.toLowerCase()}${element.className ? `.${String(element.className).split(" ")[0]}` : ""}`),
      );
      if (moving.length) problems.push(`${path} (${width}px): moves although reduced motion is requested: ${moving.join(", ")}`);
    }
    await context.close();
  }

  // The first screen of a small phone shows real bytes of the record.
  for (const [width, height] of [[360, 740], [375, 667], [390, 844]]) {
    const page = await browser.newPage({ viewport: { width, height } });
    await page.goto(base + "/", { waitUntil: "networkidle" });
    const bottom = await page.locator(".peek-code").first().evaluate((node) => {
      const line = document.createRange();
      line.setStart(node, 0);
      line.setEnd(node, 1);
      return line.getBoundingClientRect().bottom;
    });
    if (bottom > height) problems.push(`/ (${width}x${height}): the first line of the record peek is below the first screen (at ${Math.round(bottom)} px)`);
    await page.close();
  }

  // Each keyboard stop in the record highlights its field where it can be
  // seen, on a phone and on a desktop screen.
  for (const [width, height] of [[375, 667], [1440, 900]]) {
    const page = await browser.newPage({ viewport: { width, height }, reducedMotion: "reduce" });
    await page.goto(base + "/", { waitUntil: "networkidle" });
    const stops = await page.locator(".record-figure").evaluate((figure) =>
      [...figure.querySelectorAll("a[href], [tabindex='0']")].filter((node) => node.getClientRects().length).length,
    );
    if (!stops) problems.push(`/ (${width}x${height}): the record has no keyboard stops`);
    for (let index = 0; index < stops; index += 1) {
      const unseen = await page.locator(".record-figure").evaluate((figure, at) => {
        const stop = /** @type {HTMLElement} */ ([...figure.querySelectorAll("a[href], [tabindex='0']")].filter((node) => node.getClientRects().length)[at]);
        stop.focus();
        const key = stop.getAttribute("data-f");
        const lit = [...figure.querySelectorAll(`[data-f="${key}"]`)].filter((node) => getComputedStyle(node).backgroundColor !== "rgba(0, 0, 0, 0)" && node !== stop.closest("li"));
        const seen = lit.some((node) => [...node.getClientRects()].some((rect) => rect.bottom > 0 && rect.top < innerHeight && rect.width > 0));
        return seen ? null : key;
      }, index);
      if (unseen) problems.push(`/ (${width}x${height}): the keyboard stop for "${unseen}" highlights nothing on screen`);
    }
    await page.close();
  }

  // Every width from 320 to 1920 px, with the web fonts and with fallback
  // fonts:
  // - the page never scrolls sideways, and nothing scrolls without being a
  //   keyboard stop;
  // - no keyboard stop is idle;
  // - no short word in a code block runs past the block's edge;
  // - a code block that cannot wrap (a hex dump) leaves 5% of its room spare,
  //   whether the browser draws characters at their exact width or rounds
  //   each to whole pixels, as CI's Chromium does;
  // - the diagram's text is never drawn smaller than 10.5 px.
  for (const fonts of ["web fonts", "fallback fonts"]) {
    const page = await browser.newPage({ viewport: { width: 320, height: 900 } });
    if (fonts === "fallback fonts") await page.route("**/fonts/**", (route) => route.abort());
    for (const path of PAGES) {
      await page.setViewportSize({ width: 320, height: 900 });
      await page.goto(base + path, { waitUntil: "networkidle" });
      await page.evaluate(() => document.fonts.ready);
      /** @type {Map<string, number[]>} */
      const found = new Map();
      for (let width = 320; width <= 1920; width += 1) {
        await page.setViewportSize({ width, height: 900 });
        const faults = await page.evaluate(() => {
          /** @type {string[]} */
          const faults = [];
          /** @param {Element} element */
          const name = (element) => `${element.tagName.toLowerCase()}${element.className && typeof element.className === "string" ? `.${element.className.split(" ").join(".")}` : ""}`;
          const overflow = document.documentElement.scrollWidth - document.documentElement.clientWidth;
          if (overflow > 0) faults.push("the page scrolls sideways");
          for (const element of document.querySelectorAll("body *")) {
            const style = getComputedStyle(element);
            const scrolls = /auto|scroll/.test(style.overflowX) && element.scrollWidth > element.clientWidth;
            const stop = element.getAttribute("tabindex") === "0";
            if (scrolls && !stop) faults.push(`${name(element)} scrolls but is not a keyboard stop`);
            if (stop && !scrolls) faults.push(`${name(element)} is a keyboard stop that does not scroll`);
          }
          for (const pre of document.querySelectorAll('pre:not([tabindex="0"])')) {
            const style = getComputedStyle(pre);
            if (!pre.getClientRects().length || style.whiteSpace !== "pre") continue;
            // Blocks whose lines wrap never need the room.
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
            let widest = 0;
            for (const line of probe.children) {
              const width = line.getBoundingClientRect().width;
              const characters = (line.textContent ?? "").length;
              // A line in one monospace font is as wide as its characters
              // rounded to whole pixels, where the browser rounds them.
              const oneFont = [...line.querySelectorAll("*")].every((element) => getComputedStyle(element).fontFamily === style.fontFamily);
              const rounded = oneFont && characters ? characters * Math.round(width / characters) : 0;
              widest = Math.max(widest, width, rounded);
            }
            probe.remove();
            if (widest > room * 0.95) faults.push(`${name(pre)} has under 5% spare room`);
          }
          for (const pre of document.querySelectorAll("pre.code, pre.json")) {
            if (!pre.getClientRects().length) continue;
            const box = pre.getBoundingClientRect();
            const right = box.right - parseFloat(getComputedStyle(pre).paddingRight) - parseFloat(getComputedStyle(pre).borderRightWidth);
            for (const word of pre.querySelectorAll(".nw")) {
              if ([...word.getClientRects()].some((rect) => rect.right > right + 0.5)) faults.push(`a word in ${name(pre)} runs past its edge`);
            }
          }
          for (const svg of document.querySelectorAll("svg.dg")) {
            if (!svg.getClientRects().length) continue;
            const scale = svg.getBoundingClientRect().width / /** @type {SVGSVGElement} */ (svg).viewBox.baseVal.width;
            const smallest = Math.min(...[...svg.querySelectorAll("text")].map((text) => parseFloat(text.getAttribute("font-size") ?? "16") * scale));
            if (smallest < 10.5) faults.push(`${name(svg)} draws text under 10.5 px`);
          }
          return faults;
        });
        for (const fault of new Set(faults)) found.set(fault, [...(found.get(fault) ?? []), width]);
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
 * its legend entry has focus; decorative markers are not read aloud; code
 * blocks copy as their exact text; inline code never breaks inside a short
 * word; bytes readable without the key are marked by more than color; and the
 * monospace face, shipped at 400 and 500 only, is never synthesized in bold.
 * @param {import("playwright").Page} page @param {string} path
 */
async function checkDetails(page, path) {
  if (path === "/") {
    // Without the fade, the highlight is there as soon as focus moves.
    await page.emulateMedia({ reducedMotion: "reduce" });
    const keys = await page.locator(".record-legend li[data-f]").evaluateAll((items) => items.map((item) => /** @type {string} */ (item.getAttribute("data-f"))));
    for (const key of keys) {
      const stop = page.locator(`.record pre.hex a[data-f="${key}"]`).filter({ visible: true });
      if ((await stop.count()) !== 1) {
        problems.push(`${path}: the "${key}" field has ${await stop.count()} keyboard stops in the visible bytes, not one`);
        continue;
      }
      await stop.focus();
      const unlit = await page.locator(`.record [data-f="${key}"]`).evaluateAll((nodes) =>
        nodes.length === 0 ? ["no element"] : nodes.filter((node) => getComputedStyle(node).backgroundColor === "rgba(0, 0, 0, 0)").map((node) => node.className),
      );
      if (unlit.length) problems.push(`${path}: focusing the first bytes of "${key}" does not highlight it in the record (${unlit.join(", ")})`);
    }
    await page.emulateMedia({ reducedMotion: null });
  }
  for (const selector of [".ledger", "table"]) {
    for (const region of await page.locator(selector).all()) {
      if ((await region.ariaSnapshot()).includes("×")) problems.push(`${path}: a decorative "×" marker is exposed to assistive technology in ${selector}`);
    }
  }
  // Code blocks wrap instead of scrolling; a copy is still the exact text,
  // one line per line, blank lines included.
  const garbled = await page.locator("pre:has(> code)").evaluateAll((blocks) =>
    blocks.filter((block) => {
      const expected = [...block.querySelectorAll(".ln")].map((line) => line.textContent).join("\n");
      const range = document.createRange();
      range.selectNodeContents(block);
      const selection = /** @type {Selection} */ (getSelection());
      selection.removeAllRanges();
      selection.addRange(range);
      const copied = selection.toString().replace(/\n$/, "");
      selection.removeAllRanges();
      return !block.querySelector(".ln") || copied !== expected;
    }).length,
  );
  if (garbled) problems.push(`${path}: ${garbled} code block(s) do not copy as their exact lines`);
  // No short word in a code block or the JSON panel can break across lines.
  const breakable = await page.locator("pre.code .ln, pre.json .ln").evaluateAll((lines) =>
    lines.flatMap((line) => {
      const walker = document.createTreeWalker(line, NodeFilter.SHOW_TEXT);
      /** @type {string[]} */
      const words = [];
      for (let node = walker.nextNode(); node; node = walker.nextNode()) {
        if (node.parentElement?.closest(".nw")) continue;
        words.push(...(node.textContent ?? "").split(" ").filter((word) => word && word.length <= 24));
      }
      return words;
    }),
  );
  if (breakable.length) problems.push(`${path}: code can break inside ${breakable.slice(0, 5).map((word) => `"${word}"`).join(", ")}`);
  // Without the stylesheet (a reader view), code still reads line by line.
  const unstyled = await page.evaluate(() => {
    for (const sheet of document.styleSheets) sheet.disabled = true;
    const blocks = [...document.querySelectorAll("pre:has(> code), pre.json")].filter((block) => {
      const expected = [...block.querySelectorAll(".ln")].map((line) => line.textContent).join("\n");
      return /** @type {HTMLElement} */ (block).innerText.replace(/\n$/, "") !== expected;
    }).length;
    for (const sheet of document.styleSheets) sheet.disabled = false;
    return blocks;
  });
  if (unstyled) problems.push(`${path}: ${unstyled} code block(s) run their lines together without the stylesheet`);
  // Inline code breaks between words, never inside a short one such as an
  // option name (long paths and URLs may still break anywhere).
  const broken = await page.locator(":not(pre) > code").evaluateAll((nodes) =>
    nodes.flatMap((node) => {
      if (getComputedStyle(node).whiteSpace === "nowrap") return [];
      return [...node.childNodes]
        .filter((child) => child.nodeType === Node.TEXT_NODE)
        .flatMap((child) => (child.textContent ?? "").split(" "))
        .filter((word) => word && word.length <= 24);
    }),
  );
  if (broken.length) problems.push(`${path}: inline code can break inside ${broken.slice(0, 5).map((word) => `"${word}"`).join(", ")}`);
  // What is readable without the key is marked by more than its color.
  const colorOnly = await page.locator(".record .f.plain, .peek-code .r, .legend-key .sample").evaluateAll((nodes) =>
    nodes.filter((node) => !getComputedStyle(node).textDecorationLine.includes("underline")).length,
  );
  if (path === "/" && colorOnly) problems.push(`${path}: ${colorOnly} readable-without-the-key mark(s) differ by color alone`);
  if (path === "/" && !(await page.locator(".legend-key .sample").count())) problems.push(`${path}: the legend does not show the mark used for readable bytes`);
  if (path === "/") {
    // Safari before 26.2 drops a text-decoration shorthand that has a style or
    // a thickness, and with it the mark; the longhands work everywhere.
    const href = await page.locator('link[rel="stylesheet"]').first().getAttribute("href");
    const css = await (await page.request.get(new URL(String(href), page.url()).href)).text();
    const shorthands = [...css.matchAll(/text-decoration\s*:\s*([^;}]+)/g)].map((match) => match[1].trim()).filter((value) => !/^(none|underline|overline|line-through)$/.test(value));
    if (shorthands.length) problems.push(`${path}: the stylesheet sets text-decoration to "${shorthands.join('", "')}", which Safari before 26.2 ignores`);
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
console.log(`${PAGES.length + 1} pages x 2 themes x 2 widths: statuses, headers, compression, metadata, console, overflow and axe WCAG 2.2 AA all clean; record highlights, markers, fonts, code and JSON copy, code without the stylesheet, unbreakable short words, inline code and readable-byte marks clean; every record keyboard stop lights its field on screen at 375x667 and 1440x900; no motion with reduced motion; record bytes on the first screen at 360x740, 375x667 and 390x844; at every width from 320 to 1920 px, with web and fallback fonts, no overflow, no idle or unreachable stops, 5% spare room in code that cannot wrap and diagram text of 10.5 px or more; keyboard pass clean at 360 and 1440 px`);
