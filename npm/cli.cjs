#!/usr/bin/env node
const { spawnSync } = require("node:child_process");
const { version } = require("./package.json");

const result = spawnSync(
  "pipx",
  ["run", "--spec", `diarist==${version}`, "diarist", ...process.argv.slice(2)],
  { stdio: "inherit" },
);

if (result.error) {
  console.error(result.error.code === "ENOENT"
    ? "Diarist requires pipx on PATH. Install it from https://pipx.pypa.io/"
    : result.error.message);
}
if (result.signal) process.kill(process.pid, result.signal);
process.exitCode = result.status ?? 1;
