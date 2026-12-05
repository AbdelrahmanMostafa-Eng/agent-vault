// @ts-check
/**
 * Code blocks as scripts/code.mjs writes them, in the built stylesheet:
 * - a copy is the exact text, blank lines included;
 * - without the stylesheet (a reader view) the block still reads line by line;
 * - at every width from 320 to 1000 px, no short word (an option name, a
 *   value) breaks across lines or runs past the block's edge, however deep
 *   the line's indent, and the block never scrolls.
 *
 *   node tests/code-blocks.mjs   (after npm run build)
 */
import { readdirSync, readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { chromium } from "playwright";
import { codeBlock } from "../scripts/code.mjs";

const WEB = dirname(dirname(fileURLToPath(import.meta.url)));
const dist = join(WEB, "dist");
const stylesheet = readdirSync(dist).find((name) => /^styles\.[0-9a-f]+\.css$/.test(name));
if (!stylesheet) throw new Error("no built stylesheet; run npm run build first");
const css = readFileSync(join(dist, stylesheet), "utf8").replace(/url\(\/fonts\//g, `url(file://${dist}/fonts/`);

const SAMPLE = [
  "agent-vault record --kind constraint --tag architecture --sensitivity private --source design.md",
  "",
  "usage: agent-vault [-h] {init,record,fetch,status,verify,rotate-key,backup,restore,migrate,forget} ...",
  "                   [--source SOURCE] [--sensitivity {normal,private,secret}] [--path PATH]",
  '      "content": "Use SQLite with a rollback journal & one lock file per vault",',
  "",
  "",
  "end",
].join("\n");

/** @type {string[]} */
const problems = [];
const browser = await chromium.launch();
try {
  const page = await browser.newPage({ viewport: { width: 320, height: 900 } });
  await page.setContent(`<!doctype html><html lang="en"><head><style>${css}</style></head><body><main class="page"><div class="body">${codeBlock(SAMPLE)}</div></main></body></html>`);
  await page.evaluate(() => document.fonts.ready);

  const copied = await page.evaluate(() => {
    const range = document.createRange();
    range.selectNodeContents(/** @type {Node} */ (document.querySelector("pre.code")));
    const selection = /** @type {Selection} */ (getSelection());
    selection.removeAllRanges();
    selection.addRange(range);
    const text = selection.toString();
    selection.removeAllRanges();
    return text.replace(/\n$/, "");
  });
  if (copied !== SAMPLE) problems.push(`a copy is not the exact text: ${JSON.stringify(copied)}`);

  for (let width = 320; width <= 1000; width += 1) {
    await page.setViewportSize({ width, height: 900 });
    const faults = await page.evaluate(() => {
      const pre = /** @type {HTMLElement} */ (document.querySelector("pre.code"));
      const box = pre.getBoundingClientRect();
      const right = box.right - parseFloat(getComputedStyle(pre).paddingRight) - parseFloat(getComputedStyle(pre).borderRightWidth);
      /** @type {string[]} */
      const faults = [];
      if (pre.scrollWidth > pre.clientWidth) faults.push("the block scrolls");
      for (const word of pre.querySelectorAll(".nw")) {
        const rects = word.getClientRects();
        if (rects.length !== 1) faults.push(`"${word.textContent}" breaks across lines`);
        else if (rects[0].right > right + 0.5) faults.push(`"${word.textContent}" runs past the edge`);
      }
      for (const line of pre.querySelectorAll(".ln")) {
        for (const node of line.childNodes) {
          if (node.nodeType !== Node.TEXT_NODE) continue;
          for (const word of (node.textContent ?? "").split(" ")) if (word && word.length <= 24) faults.push(`"${word}" can break`);
        }
      }
      return faults;
    });
    for (const fault of faults) problems.push(`${width} px: ${fault}`);
  }

  const unstyled = await page.evaluate(() => {
    for (const sheet of document.styleSheets) sheet.disabled = true;
    return /** @type {HTMLElement} */ (document.querySelector("pre.code")).innerText.replace(/\n$/, "");
  });
  if (unstyled !== SAMPLE) problems.push(`without the stylesheet the block reads ${JSON.stringify(unstyled)}`);
} finally {
  await browser.close();
}
if (problems.length) {
  console.error([...new Set(problems)].slice(0, 40).join("\n"));
  process.exit(1);
}
console.log("code blocks: exact copy with blank lines, line by line without the stylesheet, no short word broken or past the edge at 320-1000 px");
