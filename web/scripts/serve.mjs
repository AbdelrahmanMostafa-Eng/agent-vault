// @ts-check
/**
 * Serve web/dist the way the Vercel configuration does: clean URLs, no
 * trailing slashes, 404.html with status 404, and the headers in vercel.json.
 * Used by the screenshot, accessibility and smoke tests.
 *
 *   node scripts/serve.mjs dist [port]
 */
import { createReadStream, existsSync, readFileSync, statSync } from "node:fs";
import { createServer } from "node:http";
import { dirname, extname, join, normalize } from "node:path";
import { fileURLToPath } from "node:url";

const WEB = dirname(dirname(fileURLToPath(import.meta.url)));
const ROOT = join(WEB, process.argv[2] || "dist");
const PORT = Number(process.argv[3] || 4173);
const config = JSON.parse(readFileSync(join(WEB, "vercel.json"), "utf8"));

/** @type {Record<string, string>} */
const TYPES = {
  ".html": "text/html; charset=utf-8",
  ".css": "text/css; charset=utf-8",
  ".woff2": "font/woff2",
  ".svg": "image/svg+xml",
  ".png": "image/png",
  ".xml": "application/xml",
  ".txt": "text/plain; charset=utf-8",
};

/** @param {string} pathname */
function headersFor(pathname) {
  /** @type {Record<string, string>} */
  const result = {};
  for (const rule of config.headers) {
    const pattern = new RegExp(
      `^${rule.source.split("(.*)").map((/** @type {string} */ part) => part.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")).join(".*")}$`,
    );
    if (pattern.test(pathname)) for (const header of rule.headers) result[header.key] = header.value;
  }
  return result;
}

/** @param {string} pathname */
function resolve(pathname) {
  const clean = normalize(decodeURIComponent(pathname)).replace(/^(\.\.[/\\])+/, "");
  const candidates = clean === "/" ? ["index.html"] : [clean.slice(1), `${clean.slice(1)}.html`];
  for (const candidate of candidates) {
    const file = join(ROOT, candidate);
    if (file.startsWith(ROOT) && existsSync(file) && statSync(file).isFile()) {
      if (candidate.endsWith(".html") && !clean.endsWith(".html")) return file;
      if (!candidate.endsWith(".html")) return file;
    }
  }
  return null;
}

createServer((request, response) => {
  const url = new URL(request.url || "/", "http://localhost");
  const pathname = url.pathname;
  if (pathname.length > 1 && pathname.endsWith("/")) {
    response.writeHead(308, { Location: pathname.slice(0, -1) });
    response.end();
    return;
  }
  if (pathname.endsWith(".html")) {
    response.writeHead(308, { Location: pathname === "/index.html" ? "/" : pathname.slice(0, -5) });
    response.end();
    return;
  }
  const file = resolve(pathname);
  const status = file ? 200 : 404;
  const target = file || join(ROOT, "404.html");
  response.writeHead(status, {
    "Content-Type": TYPES[extname(target)] || "application/octet-stream",
    ...headersFor(pathname),
  });
  createReadStream(target).pipe(response);
}).listen(PORT, () => console.log(`serving ${ROOT} on http://localhost:${PORT}`));
