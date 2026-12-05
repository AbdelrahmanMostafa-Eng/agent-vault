// @ts-check
/**
 * The test server (scripts/serve.mjs) serves what is on disk now: a file
 * changed by a rebuild is sent at once, compressed or not, and an encoding
 * the client refuses (q=0) is never used.
 *
 *   node tests/serve.mjs
 */
import { spawn } from "node:child_process";
import { mkdtempSync, rmSync, utimesSync, writeFileSync } from "node:fs";
import { request } from "node:http";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { brotliDecompressSync, gunzipSync } from "node:zlib";

const WEB = dirname(dirname(fileURLToPath(import.meta.url)));
const PORT = 4197;
const root = mkdtempSync(join(tmpdir(), "agent-vault-serve-"));
const page = join(root, "index.html");

/**
 * @param {string} acceptEncoding
 * @returns {Promise<{ encoding: string, body: string }>}
 */
function get(acceptEncoding) {
  return new Promise((resolve, reject) => {
    request({ host: "127.0.0.1", port: PORT, path: "/", headers: { "Accept-Encoding": acceptEncoding } }, (response) => {
      /** @type {Buffer[]} */
      const chunks = [];
      response.on("data", (chunk) => chunks.push(chunk));
      response.on("end", () => {
        const raw = Buffer.concat(chunks);
        const encoding = String(response.headers["content-encoding"] || "identity");
        const body = encoding === "br" ? brotliDecompressSync(raw) : encoding === "gzip" ? gunzipSync(raw) : raw;
        resolve({ encoding, body: body.toString("utf8") });
      });
    })
      .on("error", reject)
      .end();
  });
}

writeFileSync(page, "<p>first build</p>");
const server = spawn(process.execPath, [join(WEB, "scripts", "serve.mjs"), root, String(PORT)], { stdio: "ignore" });
/** @type {string[]} */
const problems = [];
try {
  for (let attempt = 0; ; attempt += 1) {
    try {
      await get("identity");
      break;
    } catch (error) {
      if (attempt > 100) throw error;
      await new Promise((resolve) => setTimeout(resolve, 100));
    }
  }
  for (const accept of ["br", "gzip"]) {
    const { body } = await get(accept);
    if (body !== "<p>first build</p>") problems.push(`${accept}: served ${JSON.stringify(body)} before the rebuild`);
  }
  writeFileSync(page, "<p>second build, longer</p>");
  const later = new Date(Date.now() + 5000);
  utimesSync(page, later, later);
  for (const accept of ["br", "gzip", "identity"]) {
    const { body } = await get(accept);
    if (body !== "<p>second build, longer</p>") problems.push(`${accept}: served ${JSON.stringify(body)} after the rebuild`);
  }
  for (const [accept, expected] of [["br;q=0, gzip", "gzip"], ["gzip;q=0, br;q=0", "identity"], ["*", "br"], ["br, *;q=0", "br"], ["gzip;q=0.5, br;q=0.8", "br"]]) {
    const { encoding } = await get(accept);
    if (encoding !== expected) problems.push(`Accept-Encoding "${accept}": sent ${encoding}, expected ${expected}`);
  }
} finally {
  server.kill();
  rmSync(root, { recursive: true, force: true });
}
if (problems.length) {
  console.error(problems.join("\n"));
  process.exit(1);
}
console.log("test server: a rebuild is served at once, compressed or not, and refused encodings are never used");
