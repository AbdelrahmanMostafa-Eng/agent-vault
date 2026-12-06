// Nothing moves when the web fonts arrive late: with every font held back for
// 1.5 s, no page shifts its layout at phone, tablet or desktop widths.
// Run: npm run test:fonts (after npm run build). Uses the test server on port 4176.
import { spawn } from "node:child_process";
import { fileURLToPath } from "node:url";
import { chromium } from "playwright";

const WEB = fileURLToPath(new URL("..", import.meta.url));
const PORT = 4176;
const PAGES = ["/", "/docs", "/docs/quickstart", "/docs/cli", "/docs/schema", "/docs/backup", "/docs/recovery", "/docs/troubleshooting", "/security", "/changelog", "/404"];
const WIDTHS = [326, 412, 600, 1350];

const server = spawn(process.execPath, ["scripts/serve.mjs", "dist", String(PORT)], { cwd: WEB, stdio: ["ignore", "ignore", "pipe"] });
let serverError = "";
server.stderr.on("data", (chunk) => (serverError += chunk));
const exited = new Promise((resolve) => server.on("exit", resolve));
for (let i = 0; ; i++) {
  if (server.exitCode !== null) throw new Error(`test server exited: ${serverError}`);
  try { if ((await fetch(`http://localhost:${PORT}/`)).ok) break; } catch { /* not up yet */ }
  if (i > 50) throw new Error("test server did not start");
  await new Promise((resolve) => setTimeout(resolve, 100));
}

const browser = await chromium.launch();
const failures = [];
try {
  for (const path of PAGES) {
    for (const width of WIDTHS) {
      const page = await browser.newPage({ viewport: { width, height: 823 } });
      await page.route("**/*.woff2", async (route) => {
        await new Promise((resolve) => setTimeout(resolve, 1500));
        await route.continue();
      });
      await page.addInitScript(() => {
        /** @type {any} */ (window).__shift = 0;
        new PerformanceObserver((list) => {
          for (const entry of list.getEntries()) /** @type {any} */ (window).__shift += /** @type {any} */ (entry).value;
        }).observe({ type: "layout-shift", buffered: true });
      });
      await page.goto(`http://localhost:${PORT}${path}`);
      await page.waitForTimeout(2200);
      const shift = await page.evaluate(() => /** @type {any} */ (window).__shift);
      if (shift > 0.001) failures.push(`${path} at ${width} px: layout shift ${shift.toFixed(3)} when the fonts arrive`);
      await page.close();
    }
  }
} finally {
  await browser.close();
  server.kill();
  await exited;
}
if (failures.length) {
  console.error(failures.join("\n"));
  process.exit(1);
}
console.log(`fonts: ${PAGES.length} pages x ${WIDTHS.length} widths, no layout shift with fonts 1.5 s late`);
