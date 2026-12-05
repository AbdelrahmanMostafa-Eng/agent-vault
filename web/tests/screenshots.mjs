// @ts-check
/**
 * Screenshot every page at 320, 360, 390, 768, 1024, 1280, 1440 and 1920 px in light and dark themes,
 * and report console errors and horizontal page overflow.
 *
 *   node tests/screenshots.mjs http://localhost:4173 OUTPUT_DIR [page ...]
 */
import { mkdirSync } from "node:fs";
import { join } from "node:path";
import { chromium } from "playwright";

const [base = "http://localhost:4173", out = "screenshots", ...only] = process.argv.slice(2);
const PAGES = ["/", "/docs", "/docs/quickstart", "/docs/cli", "/docs/schema", "/docs/backup", "/docs/recovery", "/docs/troubleshooting", "/security", "/changelog", "/missing-page"];
const WIDTHS = [320, 360, 390, 768, 1024, 1280, 1440, 1920];
const THEMES = /** @type {const} */ (["light", "dark"]);

mkdirSync(out, { recursive: true });
const browser = await chromium.launch();
const problems = [];
for (const theme of THEMES) {
  for (const width of WIDTHS) {
    const context = await browser.newContext({ viewport: { width, height: 900 }, colorScheme: theme, deviceScaleFactor: 1 });
    for (const path of only.length ? only : PAGES) {
      const page = await context.newPage();
      page.on("console", (message) => {
        // The missing page's own 404 response is expected, not an error.
        const expected = path === "/missing-page" && message.text().includes("404");
        if ((message.type() === "error" || message.type() === "warning") && !expected) problems.push(`${theme} ${width} ${path}: console ${message.type()}: ${message.text()}`);
      });
      page.on("pageerror", (error) => problems.push(`${theme} ${width} ${path}: page error ${error.message}`));
      await page.goto(base + path, { waitUntil: "networkidle" });
      await page.evaluate(() => document.fonts.ready);
      const overflow = await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth);
      if (overflow > 0) problems.push(`${theme} ${width} ${path}: horizontal page overflow of ${overflow}px`);
      const name = `${path === "/" ? "home" : path.slice(1).replaceAll("/", "-")}-${width}-${theme}.png`;
      await page.screenshot({ path: join(out, name), fullPage: true });
      await page.close();
    }
    await context.close();
  }
}
await browser.close();
if (problems.length) {
  console.log(problems.join("\n"));
  process.exitCode = 1;
} else {
  console.log(`no console errors and no horizontal overflow on ${PAGES.length} pages x ${WIDTHS.length} widths x 2 themes`);
}
