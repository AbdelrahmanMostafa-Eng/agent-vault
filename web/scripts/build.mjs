// @ts-check
/**
 * Build the Agent-Vault website into web/dist.
 *
 * Every page is static HTML with one external stylesheet and no scripts.
 * Content comes from web/content, which scripts/sync-content.mjs copies from
 * the repository's docs/ and CHANGELOG.md, and from content/record.json, which
 * scripts/capture_record.py captures from the real CLI.
 */
import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import { copyFileSync, existsSync, mkdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { Marked } from "marked";
import { renderPaths } from "./diagram.mjs";

const WEB = dirname(dirname(fileURLToPath(import.meta.url)));
const CONTENT = join(WEB, "content");
const DIST = join(WEB, "dist");
const REPO_URL = "https://github.com/AbdelrahmanMostafa-Eng/agent-vault";
const BLOB = `${REPO_URL}/blob/main`;

const productionHost = process.env.VERCEL_PROJECT_PRODUCTION_URL;
const SITE = (process.env.SITE_URL || (productionHost ? `https://${productionHost}` : "https://agent-vault-kappa.vercel.app")).replace(/\/$/, "");

/** @returns {string} */
function commit() {
  const fromVercel = process.env.VERCEL_GIT_COMMIT_SHA;
  if (fromVercel) return fromVercel.slice(0, 7);
  try {
    return execFileSync("git", ["rev-parse", "--short=7", "HEAD"], { cwd: WEB }).toString().trim();
  } catch {
    return "unknown";
  }
}

const VERSION = JSON.parse(readFileSync(join(CONTENT, "version.json"), "utf8")).version;
const COMMIT = commit();
const CHANGELOG_SOURCE = readFileSync(join(CONTENT, "CHANGELOG.md"), "utf8");
const releaseHeading = CHANGELOG_SOURCE.match(new RegExp(`^## \\[${VERSION.replaceAll(".", "\\.")}\\] - (.+)$`, "m"));
if (!releaseHeading) throw new Error(`CHANGELOG.md has no entry for ${VERSION}`);
/** True once the CHANGELOG gives this version a release date. */
const RELEASED = !/unreleased/i.test(releaseHeading[1]);
const VERSION_LABEL = RELEASED ? VERSION : `${VERSION}, unreleased`;

/** @param {string} value */
function escapeHtml(value) {
  return value
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;");
}

/** @param {string} text */
function slug(text) {
  return text
    .toLowerCase()
    .replace(/<[^>]+>/g, "")
    .replace(/&[a-z]+;/g, "")
    .replace(/[^\p{L}\p{N}\s-]/gu, "")
    .trim()
    .replace(/\s+/g, "-")
    .replace(/^(?=[^a-z])/, "s-");
}

// --- Code blocks ------------------------------------------------------------------

/** Deepest indent a code line hangs from; deeper lines hang from this one. */
const MAX_INDENT = 40;

/**
 * One block per line of code. A line keeps its leading spaces, so a copy is
 * the exact text; a line too long for the screen wraps two characters deeper
 * than its own indent (the i<N> classes, generated with the stylesheet).
 * @param {string} line plain text of one line
 * @param {string} [html] its markup, when it is not just the escaped text
 */
function codeLine(line, html = escapeHtml(line)) {
  const indent = Math.min(line.length - line.trimStart().length, MAX_INDENT);
  return `<span class="ln i${indent}">${html}</span>`;
}

/**
 * A code block. Its lines wrap rather than scroll, so it is never a keyboard
 * stop that does nothing at some widths, and never cut off at others.
 * @param {string} text plain text of the block
 */
function codeBlock(text) {
  return `<pre class="code"><code>${text.split("\n").map((line) => codeLine(line)).join("")}</code></pre>`;
}

/**
 * Inline code that may break between its words, never inside a short word
 * such as an option name; long paths and URLs may still break anywhere.
 * @param {string} html escaped text of the code
 */
function inlineCode(html) {
  /** Length as read, counting each character reference as one character. @param {string} text */
  const length = (text) => text.replace(/&(?:[a-z]+|#\d+);/g, "x").length;
  /** @param {string} word */
  const unit = (word) => (length(word) <= 24 ? `<span class="nw">${word}</span>` : word);
  const words = html.split(" ");
  if (words.length === 1) return `<code${length(html) <= 24 ? ' class="nw"' : ""}>${html}</code>`;
  return `<code>${words.map(unit).join(" ")}</code>`;
}

/**
 * Give hand-written inline code (in this file and the diagram) the same
 * treatment as Markdown's.
 * @param {string} html
 */
function keepCodeWords(html) {
  return html.replace(/<code>([^<]*)<\/code>/g, (_, text) => inlineCode(text));
}

// --- Routes -----------------------------------------------------------------------

const DOCS = [
  {
    file: "quickstart.md",
    route: "/docs/quickstart",
    label: "Quick start",
    about: "Install Agent-Vault, create a vault, record and fetch memories, then check the vault and back it up.",
  },
  {
    file: "cli-reference.md",
    route: "/docs/cli",
    label: "CLI reference",
    about: "Every command and option, generated from the argument parser, with exit codes and environment variables.",
  },
  {
    file: "memory-schema.md",
    route: "/docs/schema",
    label: "JSON schema",
    about: "The JSON that `fetch` and `record` print: every field, its type, the order of memories, filters and paging.",
  },
  {
    file: "backup-and-restore.md",
    route: "/docs/backup",
    label: "Backup and restore",
    about: "What a backup archive contains, how `backup` verifies it before publishing, and how `restore` installs it.",
  },
  {
    file: "recovery.md",
    route: "/docs/recovery",
    label: "Recovery",
    about: "What an interrupted command leaves behind, what `verify --repair` does, and leftovers from 1.0.0.",
  },
  {
    file: "troubleshooting.md",
    route: "/docs/troubleshooting",
    label: "Troubleshooting",
    about: "Each error message, what it means and what to do about it.",
  },
];

/** A summary as plain text, for descriptions: commands are marked as `code` in the summaries. */
/** @param {string} about */
const plain = (about) => about.replaceAll("`", "");

const SECURITY_ABOUT = "What the encryption protects, what it does not, what is readable without the key, and what to do if a vault was committed to Git.";
const CHANGELOG_ABOUT = "Every release, with upgrade notes.";

/** @type {Record<string, string>} */
const LINK_MAP = Object.fromEntries([
  ...DOCS.map((doc) => [doc.file, doc.route]),
  ["security-model.md", "/security"],
  ["CHANGELOG.md", "/changelog"],
  ["../CHANGELOG.md", "/changelog"],
]);

/** @param {string} href */
function rewriteHref(href) {
  if (/^[a-z]+:/i.test(href) || href.startsWith("#") || href.startsWith("/")) return href;
  const [path, hash] = href.split("#");
  const name = path.replace(/^\.\//, "").replace(/^docs\//, "");
  if (LINK_MAP[name]) return LINK_MAP[name] + (hash ? `#${hash}` : "");
  const repoPath = path.replace(/^(\.\.\/|\.\/)+/, "");
  return `${BLOB}/${repoPath}${hash ? `#${hash}` : ""}`;
}

// --- Markdown ---------------------------------------------------------------------

function markdown() {
  const parser = new Marked();
  parser.use({
    gfm: true,
    walkTokens(token) {
      if (token.type === "link") token.href = rewriteHref(token.href);
    },
    renderer: {
      heading({ tokens, depth }) {
        const html = this.parser.parseInline(tokens);
        return `<h${depth} id="${slug(html)}">${html}</h${depth}>\n`;
      },
      code({ text }) {
        return `${codeBlock(text)}\n`;
      },
      codespan({ text }) {
        return inlineCode(escapeHtml(text));
      },
    },
  });
  return parser;
}

/**
 * Render a Markdown document; returns its title (the first H1) and the HTML body.
 * @param {string} source
 */
function renderDocument(source) {
  const match = source.match(/^# (.+)\n/);
  const title = match ? match[1].trim() : "";
  const body = match ? source.slice(match[0].length) : source;
  const html = labelTables(/** @type {string} */ (markdown().parse(body)));
  return { title, html };
}

/**
 * Wrap tables for horizontal scrolling and give each cell its column's name,
 * which the small-screen layout shows above the cell.
 * @param {string} html
 */
function labelTables(html) {
  return html.replace(/<table>([\s\S]*?)<\/table>/g, (_whole, /** @type {string} */ inner) => {
    const headers = [...inner.matchAll(/<th[^>]*>([\s\S]*?)<\/th>/g)].map((match) => match[1].replace(/<[^>]+>/g, "").trim());
    const rows = inner.replace(/<tr>([\s\S]*?)<\/tr>/g, (_row, /** @type {string} */ cells) => {
      let column = 0;
      return `<tr>${cells.replace(/<td([^>]*)>/g, (_cell, /** @type {string} */ attributes) => `<td${attributes} data-label="${escapeHtml(headers[column++] || "")}">`)}</tr>`;
    });
    return `<div class="table-scroll"><table class="cols-${headers.length}">${rows}</table></div>`;
  });
}

// --- Layout -----------------------------------------------------------------------

const NAV = [
  { route: "/docs", label: "Docs", match: "/docs" },
  { route: "/security", label: "Security", match: "/security" },
  { route: "/changelog", label: "Changelog", match: "/changelog" },
  { route: REPO_URL, label: "Source", match: "" },
];

/**
 * @param {{ route: string, title: string, description: string, body: string, bodyClass?: string }} page
 */
function layout(page) {
  const canonical = page.route === "/" ? `${SITE}/` : `${SITE}${page.route}`;
  const fullTitle = page.route === "/" ? `Agent-Vault: ${page.title}` : `${page.title} · Agent-Vault`;
  const nav = NAV.map((item) => {
    const current = item.match && (page.route === item.match || page.route.startsWith(`${item.match}/`));
    return `<li><a href="${item.route}"${current ? ' aria-current="page"' : ""}>${item.label}</a></li>`;
  }).join("");
  return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>${escapeHtml(fullTitle)}</title>
<meta name="description" content="${escapeHtml(page.description)}">
${page.route === "/404" ? '<meta name="robots" content="noindex">' : `<link rel="canonical" href="${canonical}">`}
<meta name="color-scheme" content="light dark">
<meta name="theme-color" content="#ffffff" media="(prefers-color-scheme: light)">
<meta name="theme-color" content="#0e0e0e" media="(prefers-color-scheme: dark)">
<meta property="og:type" content="website">
<meta property="og:site_name" content="Agent-Vault">
<meta property="og:title" content="${escapeHtml(fullTitle)}">
<meta property="og:description" content="${escapeHtml(page.description)}">
${page.route === "/404" ? "" : `<meta property="og:url" content="${canonical}">\n`}<meta property="og:image" content="${SITE}/og.png">
<meta property="og:image:width" content="1200">
<meta property="og:image:height" content="630">
<meta property="og:image:alt" content="Agent-Vault: one memory as stored on disk and as returned by fetch.">
<meta name="twitter:card" content="summary_large_image">
<link rel="icon" href="/favicon.svg" type="image/svg+xml">
<link rel="icon" href="/favicon-32.png" sizes="32x32" type="image/png">
<link rel="apple-touch-icon" href="/apple-touch-icon.png">
<link rel="preload" href="/fonts/archivo-latin-wdth-normal.woff2" as="font" type="font/woff2" crossorigin>
<link rel="preload" href="/fonts/ibm-plex-mono-latin-400-normal.woff2" as="font" type="font/woff2" crossorigin>
<link rel="stylesheet" href="${STYLESHEET}">
</head>
<body${page.bodyClass ? ` class="${page.bodyClass}"` : ""}>
<a class="skip" href="#main">Skip to content</a>
<header class="site-header">
<div class="wrap">
<a class="wordmark" href="/">Agent-Vault<span>${VERSION_LABEL}</span></a>
<nav class="site-nav" aria-label="Site"><ul>${nav}</ul></nav>
</div>
</header>
<main id="main" class="wrap">
${keepCodeWords(page.body)}
</main>
<footer class="site-footer">
<div class="wrap">
<p class="colophon">Agent-Vault ${VERSION_LABEL} · MIT license</p>
<p class="facts">Built from commit <a href="${REPO_URL}/commit/${COMMIT}">${COMMIT}</a> of the <a href="${REPO_URL}">repository</a>. This site loads no scripts and sets no cookies. Type: Archivo and IBM Plex Mono, both under the SIL Open Font License.</p>
</div>
</footer>
</body>
</html>
`;
}

// --- Record view --------------------------------------------------------------------

const record = JSON.parse(readFileSync(join(CONTENT, "record.json"), "utf8"));

/**
 * The record's bytes as a hex dump, each field wrapped in a span. Rows that hold
 * nothing but ciphertext are collapsed to one line after the first two, keeping
 * the last two, so the plaintext fields stay in view.
 * @param {number} width bytes per row
 */
function hexDump(width) {
  const bytes = Buffer.from(record.record_hex, "hex");
  /** @type {{ key: string, plaintext: boolean, offset: number, length: number }[]} */
  const fields = record.fields;
  const base = record.record_offset;
  /** @param {number} index */
  const fieldAt = (index) => fields.find((field) => index >= field.offset - base && index < field.offset - base + field.length);
  /** @type {{ html: string, ciphertext: boolean }[]} */
  const rows = [];
  const start = base - (base % width);
  for (let rowStart = start; rowStart < base + bytes.length; rowStart += width) {
    /** @type {string[]} */
    const hexParts = [];
    /** @type {string[]} */
    const asciiParts = [];
    /** @type {{ key: string | null, plain: boolean, hex: string[], ascii: string[] } | null} */
    let group = null;
    let ciphertext = true;
    const flush = () => {
      if (!group) return;
      const cls = group.key ? `f${group.plain ? " plain" : ""}` : "";
      const attrs = group.key ? ` class="${cls}" data-f="${group.key}"` : "";
      hexParts.push(group.key ? `<span${attrs}>${group.hex.join(" ")}</span>` : group.hex.join(" "));
      asciiParts.push(group.key ? `<span${attrs}>${escapeHtml(group.ascii.join(""))}</span>` : escapeHtml(group.ascii.join("")));
      group = null;
    };
    for (let position = rowStart; position < rowStart + width; position += 1) {
      const index = position - base;
      const inside = index >= 0 && index < bytes.length;
      const field = inside ? fieldAt(index) : undefined;
      const key = field ? field.key : null;
      if (key !== "payload") ciphertext = false;
      const hex = inside ? bytes[index].toString(16).padStart(2, "0") : "  ";
      const ascii = inside ? (bytes[index] >= 0x20 && bytes[index] < 0x7f ? String.fromCharCode(bytes[index]) : ".") : " ";
      if (!group || group.key !== key) {
        flush();
        group = { key, plain: Boolean(field && field.plaintext), hex: [], ascii: [] };
      }
      group.hex.push(hex);
      group.ascii.push(ascii);
    }
    flush();
    // The offset column (with its separator) is one element, so the narrowest
    // layout can leave it out.
    const offset = `<span class="off">${rowStart.toString(16).padStart(6, "0")}  </span>`;
    rows.push({ html: `${offset}${hexParts.join(" ")}  ${asciiParts.join("")}`, ciphertext });
  }
  const first = rows.findIndex((row) => row.ciphertext);
  let last = first;
  while (last + 1 < rows.length && rows[last + 1].ciphertext) last += 1;
  const keep = 2;
  if (first >= 0 && last - first + 1 > 2 * keep + 1) {
    const hidden = last - first + 1 - 2 * keep;
    const marker = `<span class="gap" data-f="payload"><span class="off">${" ".repeat(8)}</span>${hidden} more lines of ciphertext (${hidden * width} bytes)</span>`;
    rows.splice(first + keep, hidden, { html: marker, ciphertext: true });
  }
  return rows.map((row) => row.html).join("\n");
}

/** Map each line of the captured fetch output to the stored field it came from. */
function annotatedJson() {
  /** @type {Record<string, [string, string]>} */
  const projectKeys = {
    project_id: ["project", "plain"],
    name: ["project", "plain"],
    root_path: ["project", "plain"],
  };
  /** @type {Record<string, [string, string]>} */
  const memoryKeys = {
    id: ["id", "plain"],
    kind: ["payload", "secret"],
    content: ["payload", "secret"],
    tags: ["payload", "secret"],
    source: ["payload", "secret"],
    sensitivity: ["payload", "secret"],
    created_at: ["created_at", "plain"],
  };
  let section = "";
  let inTags = false;
  return record.fetch_output
    .trimEnd()
    .split("\n")
    .map((/** @type {string} */ line) => {
      const keyMatch = line.match(/^\s*"([a-z_]+)":/);
      if (keyMatch && keyMatch[1] === "project") section = "project";
      if (keyMatch && keyMatch[1] === "memories") section = "memories";
      const key = keyMatch ? keyMatch[1] : "";
      let mapping = null;
      if (section === "project" && key in projectKeys) mapping = projectKeys[key];
      if (section === "project" && key === "created_at") mapping = ["project", "plain"];
      if (section === "memories" && key in memoryKeys) mapping = memoryKeys[key];
      if (key === "tags") inTags = !line.includes("]");
      else if (inTags) {
        mapping = ["payload", "secret"];
        if (line.includes("]")) inTags = false;
      }
      const indent = line.length - line.trimStart().length;
      const text = escapeHtml(line.slice(indent));
      const content = mapping ? `<span class="f ${mapping[1]}" data-f="${mapping[0]}">${text}</span>` : text;
      return codeLine(line, `${" ".repeat(indent)}${content}`);
    })
    .join("");
}

/**
 * A few lines of the captured record for the first screen: where the id starts,
 * and where the payload starts, with the matching lines of fetch output.
 */
function recordPeek() {
  const bytes = Buffer.from(record.record_hex, "hex");
  /** @type {{ key: string, plaintext: boolean, offset: number, length: number }[]} */
  const fields = record.fields;
  const base = record.record_offset;
  /** @param {string} key */
  const field = (key) => /** @type {{ key: string, plaintext: boolean, offset: number, length: number }} */ (fields.find((item) => item.key === key));
  /** @param {number} from @param {number} count */
  const lines = (from, count) => {
    const out = [];
    for (let line = 0; line < count; line += 1) {
      const at = from + line * 8;
      const cells = [...bytes.subarray(at - base, at - base + 8)].map((byte, index) => {
        const position = at + index;
        const owner = fields.find((item) => position >= item.offset && position < item.offset + item.length);
        const hex = byte.toString(16).padStart(2, "0");
        return owner && owner.plaintext ? `<span class="r">${hex}</span>` : hex;
      });
      out.push(`<span class="off">${at.toString(16).padStart(6, "0")}</span> ${cells.join(" ")}`);
    }
    return out.join("\n");
  };
  const id = field("id");
  const token = field("token_header");
  /** Three lines of the captured output, exactly as printed apart from their indent. */
  /** @param {string} key */
  const outputLine = (key) => {
    const line = /** @type {string} */ (record.fetch_output).split("\n").find((text) => text.trimStart().startsWith(`"${key}": `));
    if (!line) throw new Error(`the captured fetch output has no "${key}" line`);
    return escapeHtml(line.trim());
  };
  const json = [`<span class="r">${outputLine("id")}</span>`, outputLine("kind"), outputLine("content")]
    .map((line) => `<span class="ln">${line}</span>`)
    .join("");
  return `<aside class="peek" aria-labelledby="peek-title">
<p class="peek-title" id="peek-title">One memory, captured from the CLI</p>
<p class="peek-label">In <code>context.db</code></p>
<pre class="peek-code">${lines(id.offset, 3)}\n<span class="off">     …</span>\n${lines(token.offset, 2)}</pre>
<p class="peek-label">Three of the lines <code>agent-vault fetch</code> printed</p>
<pre class="peek-code peek-json">${json}</pre>
<p class="legend-key"><span class="sample" aria-hidden="true">7b</span>Readable without the key</p>
<p class="peek-more"><a href="#record-title">The whole record, field by field</a></p>
</aside>`;
}

function recordFigure() {
  /** @type {{ key: string, label: string, note: string, plaintext: boolean, length: number }[]} */
  const fields = record.fields;
  const legend = fields
    .map((field) => {
      const name = /^[a-z_]+$/.test(field.label) ? `<code>${escapeHtml(field.label)}</code>` : escapeHtml(field.label);
      return `<li class="${field.plaintext ? "plain" : ""}" data-f="${field.key}" tabindex="0"><b>${name}</b>${escapeHtml(field.note)} <span class="bytes">${field.length} bytes.</span></li>`;
    })
    .join("\n");
  const bytes = Buffer.from(record.record_hex, "hex").length;
  return `<figure class="record-figure" aria-labelledby="record-title">
<div class="record">
<section class="record-panel" aria-label="Bytes in context.db">
<div class="record-head"><b>In <code>.agentvault/context.db</code></b><span class="muted">offset ${record.record_offset.toLocaleString("en-US")} of ${record.database_bytes.toLocaleString("en-US")} bytes</span></div>
<pre class="hex hex-wide">${hexDump(16)}</pre>
<pre class="hex hex-narrow">${hexDump(8)}</pre>
</section>
<section class="record-panel" aria-label="Output of agent-vault fetch">
<div class="record-head"><b><code>${escapeHtml(record.command)}</code></b><span class="muted">${escapeHtml(record.captured_with)}</span></div>
<pre class="json">${annotatedJson()}</pre>
</section>
</div>
<ul class="record-legend">
${legend}
</ul>
<figcaption class="record-caption">One memory, captured from the CLI with synthetic data by <a href="${BLOB}/web/scripts/capture_record.py">capture_record.py</a>: the ${bytes} bytes of its row in the database, from SQLite's cell prefix to the end of the payload, and the JSON <code>fetch</code> printed for it. The memory text, kind, tags and source appear only inside the encrypted payload; its size and the time it was encrypted do not. Point at a field, or move to it with the Tab key, to find it in the bytes and, where <code>fetch</code> prints it, in the JSON.</figcaption>
</figure>`;
}

// --- Ledger from the security model ----------------------------------------------

const securitySource = readFileSync(join(CONTENT, "docs", "security-model.md"), "utf8");

/** @param {string} heading */
function sectionTableRows(heading) {
  const start = securitySource.indexOf(`## ${heading}`);
  const next = securitySource.indexOf("\n## ", start + 3);
  const block = securitySource.slice(start, next < 0 ? undefined : next);
  return block
    .split("\n")
    .filter((line) => line.startsWith("| ") && !line.startsWith("| ---"))
    .slice(1)
    .map((line) => line.split("|")[1].trim());
}

/** @param {string} text */
function inline(text) {
  return /** @type {string} */ (markdown().parseInline(text));
}

// --- Pages ------------------------------------------------------------------------

/**
 * One highlight rule per field of the captured record, so every field the
 * record view shows can be found in both views (and none can be forgotten).
 */
function highlightRules() {
  const keys = [.../** @type {{ key: string }[]} */ (record.fields).map((field) => field.key), "project"];
  /** @param {string} target */
  const rule = (target) => keys.map((key) => `.record-figure:has([data-f="${key}"]:is(:hover, :focus)) ${target}[data-f="${key}"]`).join(",\n");
  return `
/* Generated by scripts/build.mjs from content/record.json. */
${rule("")} {
  background: var(--neutral-wash);
  box-shadow: 0 0 0 1px var(--neutral-wash);
}

${rule(".plain")} {
  background: var(--signal-wash);
  box-shadow: 0 0 0 1px var(--signal-wash);
}

/* Forced colors drop backgrounds and shadows: outline the field instead. */
@media (forced-colors: active) {
${rule("")} {
  outline: 2px solid Highlight;
}
}
`;
}

/** Hanging indents for code lines: a wrapped line continues two characters past its indent. */
function indentRules() {
  const rules = [];
  for (let indent = 0; indent <= MAX_INDENT; indent += 1) rules.push(`.ln.i${indent} { padding-left: ${indent + 2}ch; text-indent: -${indent + 2}ch; }`);
  return `\n/* Generated by scripts/build.mjs. */\n${rules.join("\n")}\n`;
}

const STYLESHEET_SOURCE = readFileSync(join(WEB, "src", "styles.css"), "utf8") + highlightRules() + indentRules();
const STYLESHEET = `/styles.${createHash("sha256").update(STYLESHEET_SOURCE).digest("hex").slice(0, 10)}.css`;

function homePage() {
  const protects = sectionTableRows("What Agent-Vault protects");
  const doesNot = sectionTableRows("What Agent-Vault does not protect");
  const body = `
<section class="section masthead" aria-labelledby="intro">
<div class="margin"><p class="title">Encrypted, local memory for AI agents</p><p>Version ${VERSION}${RELEASED ? "" : ", not yet released"}. Python 3.10 or newer on Linux, macOS and Windows. MIT license.</p></div>
<div class="body">
<div class="intro">
<div class="intro-text">
<h1 id="intro">Agent-Vault keeps an agent's project memory in an encrypted database inside the project.</h1>
<p class="lede">Agents record decisions, facts, constraints and to-dos with <code class="nw">agent-vault record</code> and read the project's state back as one JSON document with <code class="nw">agent-vault fetch</code>. It is a command-line program that runs on your machine; there is no server or account, and it makes no network connections.</p>
</div>
${recordPeek()}
</div>
<p class="install-label">Install from the repository (it is not published on PyPI)</p>
${codeBlock(`pipx install "git+${REPO_URL}.git"`)}
<ul class="facts">
<li><b>Stored</b><span>One SQLite file in <code class="nw">.agentvault/</code>, which also tells Git to ignore it. Every command takes a lock, so several agents can share a vault.</span></li>
<li><b>Encrypted</b><span>Each memory is encrypted and authenticated with Fernet (AES-128-CBC, HMAC-SHA-256) under a key derived from a random 256-bit master key.</span></li>
<li><b>Limited</b><span>The key is stored next to the database. Anything that can read <code class="nw">.agentvault/</code> can read the memories. <a href="/security">Read the security model</a>.</span></li>
</ul>
</div>
</section>

<section class="section" aria-labelledby="record-title">
<div class="margin"><h2 id="record-title">One record, twice</h2></div>
<div class="body record-intro"><p>The same memory where it is stored and where an agent receives it. Everything in the signal color, underlined with dots, can be read by anyone with the file, without the key.</p><p class="legend-key"><span class="sample" aria-hidden="true">7b</span>Readable without the key</p></div>
<div class="full">${recordFigure()}</div>
</section>

<section class="section paths-section" aria-labelledby="paths-title">
<div class="margin"><h2 id="paths-title">Paths through the vault</h2><p>Every command on an existing vault follows one of the first three paths. A change is either complete on disk or absent; a killed process leaves the vault in one of the two states, and the fourth path, run by the next command that writes, finishes or discards the rest. <code>init</code>, and <code>restore</code> into a new directory, build the vault in a temporary directory and rename it into place; <code>verify --repair</code> removes one that a killed command left. <a href="/docs/recovery">How recovery works</a>.</p></div>
<div class="body">${renderPaths()}</div>
</section>

<section class="section" aria-labelledby="ledger-title">
<div class="margin"><h2 id="ledger-title">What it protects, and what it does not</h2><p>From the <a href="/security">security model</a>, which gives the mechanism and the reason for each line.</p></div>
<div class="body">
<div class="ledger">
<div><h3>Protects</h3><ul>${protects.map((item) => `<li>${inline(item)}</li>`).join("")}</ul></div>
<div class="not"><h3>Does not protect</h3><ul>${doesNot.map((item) => `<li>${inline(item)}</li>`).join("")}</ul></div>
</div>
</div>
</section>

<section class="section" aria-labelledby="start-title">
<div class="margin"><h2 id="start-title">Start</h2><p>Run in the project's root directory.</p></div>
<div class="body">
${codeBlock(`agent-vault init . --name "Checkout Service"
agent-vault record "Use SQLite for the local memory store" --kind decision --tag storage
printf '%s' 'Private note' | agent-vault record --stdin --sensitivity private
agent-vault fetch . --pretty
agent-vault verify .
agent-vault backup ~/agent-vault-backups/checkout.zip --path .`)}
<p>Next: the <a href="/docs/quickstart">quick start</a>, the <a href="/docs/cli">CLI reference</a> and the <a href="/docs/schema">JSON schema</a>. Upgrading from 1.0.0: see the <a href="/changelog">changelog</a>.</p>
</div>
</section>
`;
  return layout({
    route: "/",
    title: "encrypted local memory for AI agents",
    description:
      "Agent-Vault keeps an AI agent's project memory in an encrypted SQLite database inside the project. Local CLI, no server. What it protects and what it does not.",
    body,
    bodyClass: "home",
  });
}

/** The documentation navigation shown in the margin of every manual page. */
/** @param {string} current */
function docsNav(current) {
  const items = [
    ...DOCS.map((doc) => ({ route: doc.route, label: doc.label })),
    { route: "/security", label: "Security model" },
    { route: "/changelog", label: "Changelog" },
  ];
  const list = items
    .map((item) => `<li><a href="${item.route}"${item.route === current ? ' aria-current="page"' : ""}>${item.label}</a></li>`)
    .join("");
  return `<nav class="margin" aria-label="Documentation"><ul class="docs-index">${list}</ul></nav>`;
}

/** Every page of the manual with a one-line summary, for the docs index and the 404 page. */
function pageList() {
  const entries = [
    ...DOCS.map((doc) => ({ route: doc.route, label: doc.label, about: doc.about })),
    { route: "/security", label: "Security model", about: SECURITY_ABOUT },
    { route: "/changelog", label: "Changelog", about: CHANGELOG_ABOUT },
  ];
  return `<ul class="page-list">${entries
    .map((entry) => `<li><a href="${entry.route}">${entry.label}</a><p>${inline(entry.about)}</p></li>`)
    .join("")}</ul>`;
}

/**
 * @param {{ file: string, route: string, label: string, about: string }} doc
 */
function docPage(doc) {
  const source = readFileSync(join(CONTENT, "docs", doc.file), "utf8");
  const { title, html } = renderDocument(source);
  const body = `
<div class="section">
${docsNav(doc.route)}
<article class="body prose">
<h1 class="page-title">${escapeHtml(title)}</h1>
${html}
<p class="source muted">Source: <a href="${BLOB}/docs/${doc.file}">docs/${doc.file}</a></p>
</article>
</div>`;
  return layout({ route: doc.route, title, description: plain(doc.about), body });
}

function docsIndex() {
  const body = `
<div class="section">
<div class="margin"><p>Built from the <code class="nw">docs/</code> directory and <code class="nw">CHANGELOG.md</code> of the repository at commit <a href="${REPO_URL}/commit/${COMMIT}">${COMMIT}</a>.</p></div>
<div class="body prose">
<h1 class="page-title">Documentation</h1>
${pageList()}
</div>
</div>`;
  return layout({
    route: "/docs",
    title: "Documentation",
    description: "Agent-Vault documentation: quick start, CLI reference, JSON schema, backup and restore, recovery and troubleshooting.",
    body,
  });
}

function securityPage() {
  const rendered = renderDocument(securitySource);
  const title = rendered.title;
  /** @param {string} id @param {string} cls @param {string} source */
  const mark = (id, cls, source) =>
    source.replace(
      new RegExp(`(<h2 id="${id}">[\\s\\S]*?)<div class="table-scroll"`),
      `$1<div class="table-scroll ${cls}"`,
    );
  const html = mark(
    "what-agent-vault-does-not-protect",
    "not-protected",
    mark("what-agent-vault-protects", "protected", rendered.html),
  );
  const body = `
<div class="section">
${docsNav("/security")}
<article class="body prose security">
<h1 class="page-title">${escapeHtml(title)}</h1>
${html}
<p class="source muted">Source: <a href="${BLOB}/docs/security-model.md">docs/security-model.md</a></p>
</article>
</div>`;
  return layout({ route: "/security", title, description: `Agent-Vault security model: ${SECURITY_ABOUT.charAt(0).toLowerCase()}${SECURITY_ABOUT.slice(1)}`, body });
}

function changelogPage() {
  const { title, html } = renderDocument(CHANGELOG_SOURCE);
  const parts = html.split(/(?=<h2 id=")/);
  const intro = parts[0];
  /** @type {{ anchor: string, version: string, date: string }[]} */
  const index = [];
  const releases = parts
    .slice(1)
    .map((part) => {
      const heading = part.match(/^<h2 id="([^"]*)">([\s\S]*?)<\/h2>\n?/);
      if (!heading) return part;
      const label = heading[2];
      const versionMatch = label.match(/\[?([0-9.]+)\]?\s*-\s*(.+)/);
      const version = versionMatch ? versionMatch[1] : label;
      const date = versionMatch ? versionMatch[2] : "";
      const anchor = `v${version.replaceAll(".", "-")}`;
      index.push({ anchor, version, date });
      const rest = part.slice(heading[0].length).replace(/<h3 id="/g, `<h3 id="${anchor}-`);
      return `<section class="section release" aria-labelledby="${anchor}">
<div class="margin"><h2 id="${anchor}">${escapeHtml(version)}</h2><p class="date">${escapeHtml(date)}</p></div>
<div class="body prose">${rest}</div>
</section>`;
    })
    .join("\n");
  const releaseNav = `<nav class="margin" aria-label="Releases"><ul class="docs-index">${index
    .map((entry) => `<li><a href="#${entry.anchor}">${escapeHtml(entry.version)}<span>${escapeHtml(entry.date)}</span></a></li>`)
    .join("")}</ul></nav>`;
  const body = `
<div class="section">
${releaseNav}
<div class="body prose"><h1 class="page-title">${escapeHtml(title)}</h1>${intro}<p class="source muted">Source: <a href="${BLOB}/CHANGELOG.md">CHANGELOG.md</a></p></div>
</div>
${releases}`;
  return layout({
    route: "/changelog",
    title,
    description: "Agent-Vault release history, with upgrade notes for each version.",
    body,
  });
}

function notFoundPage() {
  const body = `
<div class="section notfound">
<div class="margin"><p>HTTP status 404.</p></div>
<div class="body prose">
<h1 class="page-title">There is no page at this address.</h1>
<p>It may have moved when the documentation was regenerated. Start from the <a href="/">overview</a>, or go to one of these pages:</p>
${pageList()}
</div>
</div>`;
  return layout({
    route: "/404",
    title: "Page not found",
    description: "There is no Agent-Vault page at this address.",
    body,
  });
}

// --- Write -------------------------------------------------------------------------

/** @param {string} relative @param {string | Buffer} content */
function write(relative, content) {
  const target = join(DIST, relative);
  mkdirSync(dirname(target), { recursive: true });
  writeFileSync(target, content);
}

rmSync(DIST, { recursive: true, force: true });
mkdirSync(DIST, { recursive: true });

write(STYLESHEET.slice(1), STYLESHEET_SOURCE);
write("index.html", homePage());
write("docs.html", docsIndex());
for (const doc of DOCS) write(`${doc.route.slice(1)}.html`, docPage(doc));
write("security.html", securityPage());
write("changelog.html", changelogPage());
write("404.html", notFoundPage());

const fonts = [
  ["@fontsource-variable/archivo/files/archivo-latin-wdth-normal.woff2", "archivo-latin-wdth-normal.woff2"],
  ["@fontsource/ibm-plex-mono/files/ibm-plex-mono-latin-400-normal.woff2", "ibm-plex-mono-latin-400-normal.woff2"],
  ["@fontsource/ibm-plex-mono/files/ibm-plex-mono-latin-500-normal.woff2", "ibm-plex-mono-latin-500-normal.woff2"],
];
for (const [source, name] of fonts) {
  mkdirSync(join(DIST, "fonts"), { recursive: true });
  copyFileSync(join(WEB, "node_modules", source), join(DIST, "fonts", name));
}
for (const name of ["OFL-Archivo.txt", "OFL-IBM-Plex-Mono.txt"]) {
  const source = name.includes("Archivo")
    ? join(WEB, "node_modules", "@fontsource-variable/archivo/LICENSE")
    : join(WEB, "node_modules", "@fontsource/ibm-plex-mono/LICENSE");
  copyFileSync(source, join(DIST, "fonts", name));
}

for (const name of ["favicon.svg", "favicon-32.png", "apple-touch-icon.png", "og.png"]) {
  const source = join(WEB, "public", name);
  if (existsSync(source)) copyFileSync(source, join(DIST, name));
}

const routes = ["/", "/docs", ...DOCS.map((doc) => doc.route), "/security", "/changelog"];
write(
  "sitemap.xml",
  `<?xml version="1.0" encoding="UTF-8"?>\n<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">\n${routes
    .map((route) => `  <url><loc>${route === "/" ? `${SITE}/` : `${SITE}${route}`}</loc></url>`)
    .join("\n")}\n</urlset>\n`,
);
write("robots.txt", `User-agent: *\nAllow: /\n\nSitemap: ${SITE}/sitemap.xml\n`);

console.log(`built ${routes.length + 1} pages for ${SITE} (commit ${COMMIT}, version ${VERSION})`);
