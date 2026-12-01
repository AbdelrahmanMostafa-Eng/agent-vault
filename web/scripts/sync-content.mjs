// @ts-check
/**
 * Copy the repository's documentation into web/content so the site is built
 * from the same files as the repository (and so a Vercel build rooted at web/
 * needs nothing outside it).
 *
 *   node scripts/sync-content.mjs          # copy
 *   node scripts/sync-content.mjs --check  # fail if web/content is stale
 */
import { existsSync, mkdirSync, readFileSync, readdirSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const WEB = dirname(dirname(fileURLToPath(import.meta.url)));
const REPO = dirname(WEB);
const CONTENT = join(WEB, "content");

/** @returns {Map<string, string>} target file name -> content */
function sources() {
  const files = new Map();
  for (const name of readdirSync(join(REPO, "docs")).sort()) {
    if (name.endsWith(".md")) {
      files.set(join("docs", name), readFileSync(join(REPO, "docs", name), "utf8"));
    }
  }
  files.set("CHANGELOG.md", readFileSync(join(REPO, "CHANGELOG.md"), "utf8"));
  const init = readFileSync(join(REPO, "src", "agent_vault", "__init__.py"), "utf8");
  const match = init.match(/__version__ = "([^"]+)"/);
  if (!match) throw new Error("version not found in src/agent_vault/__init__.py");
  files.set("version.json", JSON.stringify({ version: match[1] }, null, 2) + "\n");
  return files;
}

const check = process.argv.includes("--check");
const stale = [];
for (const [name, content] of sources()) {
  const target = join(CONTENT, name);
  const current = existsSync(target) ? readFileSync(target, "utf8") : null;
  if (current === content) continue;
  if (check) {
    stale.push(name);
  } else {
    mkdirSync(dirname(target), { recursive: true });
    writeFileSync(target, content);
    console.log(`synced ${name}`);
  }
}
if (check && stale.length) {
  console.error(`web/content is stale (${stale.join(", ")}); run npm run sync`);
  process.exit(1);
}
