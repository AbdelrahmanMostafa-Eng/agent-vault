// @ts-check
/**
 * The Vercel "ignored build step" in vercel.json, run against a throwaway Git
 * repository. Vercel skips the build when the command exits 0 and builds on
 * any other exit, and it sets VERCEL_GIT_PREVIOUS_SHA to the last commit
 * deployed from the branch (empty on its first deployment).
 *
 *   node tests/ignore-command.mjs
 *
 * A push whose last commit leaves web/ alone must still build when an earlier
 * commit of the same push changed it.
 */
import { execFileSync, spawnSync } from "node:child_process";
import { mkdtempSync, mkdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const WEB = dirname(dirname(fileURLToPath(import.meta.url)));
const command = JSON.parse(readFileSync(join(WEB, "vercel.json"), "utf8")).ignoreCommand;
const repo = mkdtempSync(join(tmpdir(), "ignore-command-"));
/** @param {string[]} args */
const git = (...args) => execFileSync("git", ["-c", "user.name=test", "-c", "user.email=test@example.invalid", "-c", "commit.gpgsign=false", ...args], { cwd: repo, encoding: "utf8" }).trim();
/** @param {string} path @param {string} text @param {string} message */
const commit = (path, text, message) => {
  mkdirSync(dirname(join(repo, path)), { recursive: true });
  writeFileSync(join(repo, path), text);
  git("add", "-A");
  git("commit", "-q", "-m", message);
  return git("rev-parse", "HEAD");
};

/** @type {string[]} */
const problems = [];
try {
  git("init", "-q");
  const deployed = commit("web/index.html", "one", "site");
  const site = commit("web/index.html", "two", "site change");
  const readme = commit("README.md", "readme", "readme only");
  /** @param {string} name @param {string | undefined} previous @param {boolean} build */
  const expect = (name, previous, build) => {
    const env = { ...process.env, VERCEL_GIT_PREVIOUS_SHA: previous ?? "" };
    const result = spawnSync("sh", ["-c", command], { cwd: join(repo, "web"), env });
    const built = result.status !== 0;
    if (built !== build) problems.push(`${name}: ${built ? "built" : "skipped"}, expected ${build ? "a build" : "a skip"}`);
  };
  expect("first deployment of a branch", undefined, true);
  expect("web/ changed earlier in the same push", deployed, true);
  expect("only README.md changed since the last deployment", site, false);
  expect("nothing changed", readme, false);
  expect("last deployment not in the clone", "0".repeat(40), true);
} finally {
  rmSync(repo, { recursive: true, force: true });
}

if (problems.length) {
  console.error(problems.join("\n"));
  process.exit(1);
}
console.log("ignored build step: builds on a first deployment, on any change to web/ since the last deployment and when that deployment is unknown; skips otherwise");
