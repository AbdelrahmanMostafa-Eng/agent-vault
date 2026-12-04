// @ts-check
/**
 * Check every internal link, anchor and asset reference in the built site.
 * External links must go to the project's repository, the site's own origin
 * (canonical and link-preview URLs) or pipx's documentation; with --external,
 * each one is also fetched and must answer with a success or a redirect.
 *
 *   node scripts/check-links.mjs dist [--external]
 */
import { existsSync, readdirSync, readFileSync, statSync } from "node:fs";
import { join, relative } from "node:path";

const root = process.argv.slice(2).find((argument) => !argument.startsWith("--")) || "dist";
const fetchExternal = process.argv.includes("--external");

/** @param {string} directory @returns {string[]} */
function htmlFiles(directory) {
  return readdirSync(directory).flatMap((name) => {
    const path = join(directory, name);
    if (statSync(path).isDirectory()) return htmlFiles(path);
    return name.endsWith(".html") ? [path] : [];
  });
}

/** @param {string} pathname */
function targetFile(pathname) {
  if (pathname === "/") return join(root, "index.html");
  const direct = join(root, pathname.slice(1));
  if (existsSync(direct) && statSync(direct).isFile()) return direct;
  const html = `${direct}.html`;
  return existsSync(html) ? html : null;
}

/** @param {string} file */
function ids(file) {
  return new Set([...readFileSync(file, "utf8").matchAll(/\sid="([^"]+)"/g)].map((match) => match[1]));
}

const problems = [];
const external = new Set();
let checked = 0;
for (const file of htmlFiles(root)) {
  const html = readFileSync(file, "utf8");
  const page = `/${relative(root, file).replace(/\.html$/, "").replace(/^index$/, "")}`;
  for (const match of html.matchAll(/\s(?:href|src)="([^"]+)"/g)) {
    const reference = match[1];
    checked += 1;
    if (/^https?:\/\//.test(reference)) {
      external.add(reference);
      continue;
    }
    if (reference.startsWith("mailto:")) continue;
    const [pathname, hash] = reference.split("#");
    const target = pathname === "" ? file : targetFile(pathname);
    if (!target) {
      problems.push(`${page}: broken link ${reference}`);
      continue;
    }
    if (hash && target.endsWith(".html") && !ids(target).has(hash)) {
      problems.push(`${page}: missing anchor ${reference}`);
    }
  }
}
const canonical = readFileSync(join(root, "index.html"), "utf8").match(/<link rel="canonical" href="([^"]+)"/);
const origin = canonical ? new URL(canonical[1]).origin : null;
if (!origin) problems.push("index.html has no canonical URL to take the site's origin from");
/** @param {string} reference */
const allowed = (reference) =>
  reference === "https://github.com/AbdelrahmanMostafa-Eng/agent-vault" ||
  reference.startsWith("https://github.com/AbdelrahmanMostafa-Eng/agent-vault/") ||
  (origin !== null && (reference === origin || reference.startsWith(`${origin}/`))) ||
  reference.startsWith("https://pipx.pypa.io/");
for (const reference of external) {
  if (!allowed(reference)) problems.push(`unexpected external link ${reference}`);
}
if (fetchExternal) {
  for (const reference of external) {
    if (origin !== null && reference.startsWith(origin)) continue; // the site itself, checked by the smoke test
    try {
      const response = await fetch(reference, { method: "GET", redirect: "follow" });
      if (!response.ok) problems.push(`external link ${reference} answered ${response.status}`);
    } catch (error) {
      problems.push(`external link ${reference} failed: ${error instanceof Error ? error.message : error}`);
    }
  }
}
if (problems.length) {
  console.error(problems.join("\n"));
  process.exit(1);
}
console.log(`checked ${checked} references in ${htmlFiles(root).length} pages; ${external.size} external links, all to the project's own repository, this site or documented tools${fetchExternal ? ", and each one answered" : ""}`);
