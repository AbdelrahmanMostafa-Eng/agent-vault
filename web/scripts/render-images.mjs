// @ts-check
/**
 * Render the social card (og.png) and the PNG icons from the site's own fonts
 * and the captured record. Run after capture_record.py; the output is
 * committed in web/public.
 *
 *   node scripts/render-images.mjs           # renders the images
 *   node scripts/render-images.mjs --check   # fails if og.png is not from the current record
 *
 * og.png carries the SHA-256 of the page it was rendered from in a tEXt chunk,
 * so the check needs no browser and does not depend on font rasterization.
 */
import { createHash } from "node:crypto";
import { readFileSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { crc32 } from "node:zlib";

const WEB = dirname(dirname(fileURLToPath(import.meta.url)));
const record = JSON.parse(readFileSync(join(WEB, "content", "record.json"), "utf8"));
const font = (/** @type {string} */ path) => `data:font/woff2;base64,${readFileSync(join(WEB, "node_modules", path)).toString("base64")}`;
const archivo = font("@fontsource-variable/archivo/files/archivo-latin-wdth-normal.woff2");
const plex = font("@fontsource/ibm-plex-mono/files/ibm-plex-mono-latin-400-normal.woff2");

/** @param {string} value */
const escape = (value) => value.replaceAll("&", "&amp;").replaceAll("<", "&lt;").replaceAll(">", "&gt;");

const bytes = Buffer.from(record.record_hex, "hex");
const idField = record.fields.find((/** @type {{key: string}} */ field) => field.key === "id");
const start = idField.offset - record.record_offset;
const rows = [];
for (let row = 0; row < 7; row += 1) {
  const slice = bytes.subarray(start + row * 12, start + row * 12 + 12);
  const offset = (idField.offset + row * 12).toString(16).padStart(6, "0");
  const plainEnd = record.fields.find((/** @type {{key: string}} */ field) => field.key === "kind_token").offset - record.record_offset;
  const cells = [...slice].map((byte, index) => {
    const position = start + row * 12 + index;
    const hex = byte.toString(16).padStart(2, "0");
    return position < plainEnd ? `<i>${hex}</i>` : hex;
  });
  rows.push(`<span class="o">${offset}</span> ${cells.join(" ")}`);
}
// Lines of the captured output, apart from their indent; a line too long for
// the card is cut, and the cut is marked outside the JSON.
/** @param {string} key */
const outputLine = (key) => {
  const line = /** @type {string} */ (record.fetch_output).split("\n").find((text) => text.trimStart().startsWith(`"${key}": `));
  if (!line) throw new Error(`the captured fetch output has no "${key}" line`);
  return line.trim();
};
/** @param {string} text @param {number} limit */
const cut = (text, limit) => (text.length <= limit ? escape(text) : `${escape(text.slice(0, text.lastIndexOf(" ", limit)))} <span class="o">…</span>`);
const json = [`<i>${escape(outputLine("id"))}</i>`, escape(outputLine("kind")), cut(outputLine("content"), 46)];
const changelog = readFileSync(join(WEB, "content", "CHANGELOG.md"), "utf8");
const version = record.captured_with.replace("agent-vault ", "");
const heading = changelog.match(new RegExp(`^## \\[${version.replaceAll(".", "\\.")}\\] - (.+)$`, "m"));
if (!heading) throw new Error(`CHANGELOG.md has no entry for ${version}`);
const versionLabel = /unreleased/i.test(heading[1]) ? `${version}, unreleased` : version;

const card = `<!doctype html><html><head><style>
@font-face{font-family:A;src:url(${archivo}) format("woff2");font-weight:100 900;font-stretch:62% 125%}
@font-face{font-family:M;src:url(${plex}) format("woff2")}
*{box-sizing:border-box}body{margin:0;width:1200px;height:630px;background:#fff;color:#111;font-family:A;display:grid;grid-template-columns:560px 1fr;}
.l{padding:64px 0 56px 64px;display:flex;flex-direction:column;justify-content:space-between;border-right:1px solid #111}
h1{font-stretch:87.5%;font-weight:680;font-size:76px;line-height:1;margin:0;letter-spacing:-.02em}
p{font-size:30px;line-height:1.3;margin:28px 40px 0 0;max-width:15em}
.u{font-size:20px;color:#4a4a4a}
.r{padding:64px 56px 56px 48px;font-family:M;font-size:19px;line-height:1.65;color:#4a4a4a;display:flex;flex-direction:column;gap:30px}
.r b{display:block;font-family:A;font-stretch:87.5%;font-weight:640;color:#111;font-size:20px;margin-bottom:8px}
i{font-style:normal;color:#b83a0b;text-decoration-line:underline;text-decoration-style:dotted;text-decoration-thickness:2px;text-underline-offset:5px;text-decoration-skip-ink:none}.o{color:#8a8a8a}pre{margin:0;font:inherit;white-space:pre}
.k{display:flex;align-items:center;gap:10px;font-family:A;font-size:18px}.k i{font-family:M;font-size:19px}
</style></head><body>
<div class="l"><div><h1>Agent-Vault</h1><p>An encrypted, local memory store for AI agents.</p></div><div class="u">Version ${escape(versionLabel)} · MIT · Python CLI</div></div>
<div class="r"><div><b>In context.db</b><pre>${rows.join("\n")}</pre></div><div><b>Lines agent-vault fetch printed</b><pre>${json.join("\n")}</pre></div><div class="k"><i>7b</i>Readable without the key</div></div>
</body></html>`;

const OG = join(WEB, "public", "og.png");
const SOURCE_KEY = "agent-vault-source";
const sourceHash = createHash("sha256").update(card).digest("hex");

/** The text of a PNG's tEXt chunk with the given keyword, if any. @param {Buffer} png @param {string} keyword */
function pngText(png, keyword) {
  for (let at = 8; at < png.length; ) {
    const length = png.readUInt32BE(at);
    const type = png.toString("latin1", at + 4, at + 8);
    if (type === "tEXt") {
      const data = png.subarray(at + 8, at + 8 + length);
      const split = data.indexOf(0);
      if (data.toString("latin1", 0, split) === keyword) return data.toString("latin1", split + 1);
    }
    at += 12 + length;
  }
  return null;
}

/** Insert a tEXt chunk before IEND. @param {Buffer} png @param {string} keyword @param {string} text */
function withText(png, keyword, text) {
  const data = Buffer.from(`${keyword}\0${text}`, "latin1");
  const chunk = Buffer.alloc(12 + data.length);
  chunk.writeUInt32BE(data.length, 0);
  chunk.write("tEXt", 4, "latin1");
  data.copy(chunk, 8);
  chunk.writeUInt32BE(crc32(chunk.subarray(4, 8 + data.length)), 8 + data.length);
  const end = png.length - 12;
  return Buffer.concat([png.subarray(0, end), chunk, png.subarray(end)]);
}

if (process.argv.includes("--check")) {
  // As on the page, readable bytes are marked by more than their color, and
  // the legend shows that mark.
  const marks = card.match(/(?:^|[}\n])i\{([^}]*)\}/);
  if (!marks || !/text-decoration-line:underline/.test(marks[1]) || !/text-decoration-style:dotted/.test(marks[1]) || !/<div class="k"><i>/.test(card)) {
    console.error("the card marks readable bytes by color alone, or its legend does not show the mark");
    process.exit(1);
  }
  if (pngText(readFileSync(OG), SOURCE_KEY) !== sourceHash) {
    console.error("public/og.png was not rendered from the current record and template; run node scripts/render-images.mjs");
    process.exit(1);
  }
  console.log("og.png matches the current record");
  process.exit(0);
}

const icon = (/** @type {number} */ size) => `<!doctype html><html><body style="margin:0"><img src="data:image/svg+xml;base64,${readFileSync(join(WEB, "public", "favicon.svg")).toString("base64")}" width="${size}" height="${size}" style="display:block"></body></html>`;

const { chromium } = await import("playwright");
const browser = await chromium.launch();
const page = await browser.newPage({ viewport: { width: 1200, height: 630 }, colorScheme: "light" });
await page.setContent(card);
await page.evaluate(() => document.fonts.ready);
writeFileSync(OG, withText(await page.screenshot(), SOURCE_KEY, sourceHash));
for (const [size, name] of [[32, "favicon-32.png"], [180, "apple-touch-icon.png"]]) {
  await page.setViewportSize({ width: Number(size), height: Number(size) });
  await page.setContent(icon(Number(size)));
  await page.screenshot({ path: join(WEB, "public", String(name)) });
}
await browser.close();
console.log("rendered og.png, favicon-32.png, apple-touch-icon.png");
