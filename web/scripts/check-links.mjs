// @ts-check
/**
 * Check every internal link, anchor and asset reference in the built site.
 *
 *   node scripts/check-links.mjs dist
 */
import { existsSync, readdirSync, readFileSync, statSync } from "node:fs";
import { join, relative } from "node:path";

const root = process.argv[2] || "dist";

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
for (const reference of external) {
  if (!reference.startsWith("https://github.com/AbdelrahmanMostafa-Eng/agent-vault") && !reference.startsWith("https://agent-vault") && !/^https:\/\/pipx\.pypa\.io/.test(reference)) {
    problems.push(`unexpected external link ${reference}`);
  }
}
if (problems.length) {
  console.error(problems.join("\n"));
  process.exit(1);
}
console.log(`checked ${checked} references in ${htmlFiles(root).length} pages; ${external.size} external links, all to the project's own repository or documented tools`);
