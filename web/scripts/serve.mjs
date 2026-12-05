// @ts-check
/**
 * Serve web/dist the way the Vercel configuration does: clean URLs, no
 * trailing slashes, 404.html with status 404, and the headers in vercel.json.
 * Text files are compressed as Vercel compresses them (Brotli, else gzip, when
 * the client accepts it), so Lighthouse measures the bytes visitors download.
 * Used by the screenshot, accessibility, smoke and Lighthouse tests.
 *
 *   node scripts/serve.mjs dist [port]
 */
import { createReadStream, existsSync, readFileSync, statSync } from "node:fs";
import { createServer } from "node:http";
import { dirname, extname, join, normalize } from "node:path";
import { fileURLToPath } from "node:url";
import { brotliCompressSync, constants, gzipSync } from "node:zlib";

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

const COMPRESSED = new Set([".html", ".css", ".svg", ".xml", ".txt"]);
/** @type {Map<string, Buffer>} */
const compressed = new Map();

/**
 * The encoding Vercel would use for this file and request, or null.
 * @param {import("node:http").IncomingMessage} request
 * @param {string} file
 */
function encodingFor(request, file) {
  if (!COMPRESSED.has(extname(file))) return null;
  const accepted = String(request.headers["accept-encoding"] || "").split(",").map((part) => part.trim().split(";")[0]);
  if (accepted.includes("br")) return "br";
  if (accepted.includes("gzip")) return "gzip";
  return null;
}

/**
 * The file compressed once and kept, so compression adds no time to responses.
 * @param {string} file
 * @param {"br" | "gzip"} encoding
 */
function compressedBody(file, encoding) {
  const key = `${encoding}:${file}`;
  let body = compressed.get(key);
  if (!body) {
    const raw = readFileSync(file);
    body = encoding === "br" ? brotliCompressSync(raw, { params: { [constants.BROTLI_PARAM_QUALITY]: 11 } }) : gzipSync(raw, { level: 9 });
    compressed.set(key, body);
  }
  return body;
}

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
  /** @type {Record<string, string | number>} */
  const headers = {
    "Content-Type": TYPES[extname(target)] || "application/octet-stream",
    ...headersFor(pathname),
  };
  if (COMPRESSED.has(extname(target))) headers.Vary = "Accept-Encoding";
  const encoding = encodingFor(request, target);
  if (encoding) {
    const body = compressedBody(target, encoding);
    response.writeHead(status, { ...headers, "Content-Encoding": encoding, "Content-Length": body.length });
    response.end(body);
    return;
  }
  response.writeHead(status, headers);
  createReadStream(target).pipe(response);
}).listen(PORT, () => console.log(`serving ${ROOT} on http://localhost:${PORT}`));
