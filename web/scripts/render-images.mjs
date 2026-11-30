// @ts-check
/**
 * Render the social card (og.png) and the PNG icons from the site's own fonts
 * and the captured record. Run after capture_record.py; the output is
 * committed in web/public.
 *
 *   node scripts/render-images.mjs
 */
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { chromium } from "playwright";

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
const json = [
  `<i>${escape(`"id": ${JSON.stringify(record.memory.id)}`)}</i>`,
  escape('"kind": "decision"'),
  escape('"content": "Use SQLite for the local memory…"'),
];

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
i{font-style:normal;color:#b83a0b}.o{color:#8a8a8a}pre{margin:0;font:inherit;white-space:pre}
.k{display:flex;align-items:center;gap:10px;font-family:A;font-size:18px}.k span{width:12px;height:12px;background:#b83a0b}
</style></head><body>
<div class="l"><div><h1>Agent-Vault</h1><p>An encrypted, local memory store for AI agents.</p></div><div class="u">Version ${escape(record.captured_with.replace("agent-vault ", ""))} · MIT · Python CLI</div></div>
<div class="r"><div><b>In context.db</b><pre>${rows.join("\n")}</pre></div><div><b>From agent-vault fetch</b><pre>${json.join("\n")}</pre></div><div class="k"><span></span>Readable without the key</div></div>
</body></html>`;

const icon = (/** @type {number} */ size) => `<!doctype html><html><body style="margin:0"><img src="data:image/svg+xml;base64,${readFileSync(join(WEB, "public", "favicon.svg")).toString("base64")}" width="${size}" height="${size}" style="display:block"></body></html>`;

const browser = await chromium.launch();
const page = await browser.newPage({ viewport: { width: 1200, height: 630 }, colorScheme: "light" });
await page.setContent(card);
await page.evaluate(() => document.fonts.ready);
await page.screenshot({ path: join(WEB, "public", "og.png") });
for (const [size, name] of [[32, "favicon-32.png"], [180, "apple-touch-icon.png"]]) {
  await page.setViewportSize({ width: Number(size), height: Number(size) });
  await page.setContent(icon(Number(size)));
  await page.screenshot({ path: join(WEB, "public", String(name)) });
}
await browser.close();
console.log("rendered og.png, favicon-32.png, apple-touch-icon.png");
