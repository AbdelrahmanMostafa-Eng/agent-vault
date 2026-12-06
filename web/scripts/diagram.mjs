// @ts-check
/**
 * The "paths through the vault" figure. For each kind of command: the files in
 * .agentvault/ on one row each, what they hold between the command's steps, the
 * one step that makes the change take effect, and the points where killing the
 * process leaves the vault, with what the next command does about it.
 *
 * Steps are instants on a time axis (the ticks); bars are the state of a file
 * between them. The same model is drawn twice: a wide SVG with file names to
 * the left, and a narrow one with file names above each row.
 */

/**
 * @typedef {"old" | "new" | "held"} Kind
 * @typedef {[from: number, to: number, long: string, short: string, kind: Kind]} Segment
 * @typedef {{ file: string, segments: Segment[] }} Lane
 * @typedef {{ letter: string, at: number, html: string }} Crash
 * @typedef {{ id: string, heading: string, label: string, steps: [string, string][], lanes: Lane[], switchAt?: number, crashes: Crash[], note?: string }} Plate
 */

/** @type {Plate[]} */
export const PLATES = [
  {
    id: "write",
    heading: "<code>record</code><span>also <code>forget</code> and <code>migrate</code></span>",
    label: "record",
    steps: [
      ["Exclusive lock", "Lock"],
      ["Begin", "Begin"],
      ["Encrypt, insert", "Insert"],
      ["Commit", "Commit"],
      ["Unlock", "Unlock"],
      ["Print JSON", "Print"],
    ],
    lanes: [
      { file: ".operation.lock", segments: [[0, 4, "held exclusively", "exclusive", "held"]] },
      { file: "context.db-journal", segments: [[2, 3, "old pages", "old", "old"]] },
      {
        file: "context.db",
        segments: [
          [0, 3, "without the memory", "before", "old"],
          [3, 6, "with the memory", "after", "new"],
        ],
      },
    ],
    switchAt: 3,
    crashes: [
      {
        letter: "A",
        at: 2.5,
        html: "Killed before the commit: the next command to open the database rolls the journal back. Nothing was stored and nothing was printed.",
      },
      {
        letter: "B",
        at: 3.5,
        html: "Killed after the commit: the memory is stored, but <code>record</code> may not have printed it. Check with <code>fetch</code> before recording it again.",
      },
    ],
  },
  {
    id: "read",
    heading: "<code>fetch</code><span>also <code>status</code>, <code>verify</code> and <code>backup</code></span>",
    label: "fetch",
    steps: [
      ["Shared lock", "Lock"],
      ["Select rows", "Select"],
      ["Decrypt, check id", "Decrypt"],
      ["Unlock", "Unlock"],
      ["Print JSON", "Print"],
    ],
    lanes: [
      { file: ".operation.lock", segments: [[0, 3, "shared with other readers", "shared", "held"]] },
      { file: "context.db", segments: [[0, 3, "read, writes refused (query_only)", "reading", "old"]] },
    ],
    crashes: [],
    note: "Rows come back newest first, by the second they were recorded, then by id; the kind and tag tokens are only used to filter with <code>--kind</code> and <code>--tag</code>. A reader changes no memory, so killing it at any step leaves the vault as it was. Readers share the lock; a writer waits for all of them.",
  },
  {
    id: "switch",
    heading: "Key switch<span><code>rotate-key</code> and <code>restore --force</code></span>",
    label: "key switch",
    steps: [
      ["Exclusive lock", "Lock"],
      ["Write pending key", "Pending"],
      ["Switch database", "Switch"],
      ["Rename key", "Rename"],
      ["Unlock", "Unlock"],
    ],
    lanes: [
      { file: ".operation.lock", segments: [[0, 4, "held exclusively", "exclusive", "held"]] },
      { file: "context.key.pending", segments: [[1, 3, "new key, synced", "new", "new"]] },
      {
        file: "context.key",
        segments: [
          [0, 3, "old key", "old", "old"],
          [3, 5, "new key", "new", "new"],
        ],
      },
      {
        file: "context.db",
        segments: [
          [0, 2, "needs the old key", "old", "old"],
          [2, 5, "needs the new key", "new", "new"],
        ],
      },
    ],
    switchAt: 2,
    crashes: [
      {
        letter: "A",
        at: 1.5,
        html: "Killed before the switch: the database still needs the old key, which is still in <code>context.key</code>. The next writer deletes the pending file. The vault is as it was.",
      },
      {
        letter: "B",
        at: 2.5,
        html: "Killed after the switch: the database needs the new key, which is in <code>context.key.pending</code>. Readers find it there; the next writer renames it. The change is complete.",
      },
    ],
  },
  {
    id: "recover",
    heading: "Recovery<span>run by the next command that writes, before its own work</span>",
    label: "recovery",
    steps: [
      ["Exclusive lock", "Lock"],
      ["Remove leftovers", "Clean"],
      ["Open, roll back", "Open"],
      ["Settle pending key", "Key"],
      ["Its own command", "Run"],
    ],
    lanes: [
      { file: ".operation.lock", segments: [[0, 5, "held exclusively", "exclusive", "held"]] },
      { file: ".*.tmp, .staging-*", segments: [[0, 1, "left by a kill", "left", "old"]] },
      { file: "context.db-journal", segments: [[0, 2, "old pages", "old", "old"]] },
      {
        file: "context.db",
        segments: [
          [0, 2, "partly written", "partial", "old"],
          [2, 5, "as at the last commit", "committed", "new"],
        ],
      },
      { file: "context.key.pending", segments: [[0, 3, "from a killed switch", "pending", "old"]] },
      {
        file: "context.key",
        segments: [
          [0, 3, "maybe the old key", "old?", "old"],
          [3, 5, "the key the database needs", "needed", "new"],
        ],
      },
    ],
    crashes: [
      {
        letter: "A",
        at: 2.5,
        html: "Killed during recovery: each step can run again, so the next writer starts over and reaches the same state.",
      },
    ],
    note: "SQLite rolls the journal back for whichever command opens the database first. The pending key is renamed into place if the database was switched to it, and deleted if not. Readers do not run the other steps: a reader uses the pending key if the database needs it. <code>verify --repair</code> runs the same steps and also rebuilds the search index.",
  },
];

/** @param {string} value */
function escapeXml(value) {
  return value.replaceAll("&", "&amp;").replaceAll("<", "&lt;").replaceAll(">", "&gt;").replaceAll('"', "&quot;");
}

/** Rough advance width of a label, to decide whether it fits in its bar. */
/** @param {string} text @param {number} size */
function textWidth(text, size) {
  return text.length * size * 0.62;
}

/** One sentence per file, for the SVG's accessible name. */
/** @param {Plate} plate */
function description(plate) {
  const step = (/** @type {number} */ index) => plate.steps[index]?.[0].toLowerCase();
  const lanes = plate.lanes.map((lane) => {
    const parts = lane.segments.map(([from, to, long]) => {
      const start = from === 0 ? "" : ` from ${step(from)}`;
      const end = to >= plate.steps.length ? "" : ` until ${step(to)}`;
      return `${long}${start}${end}`;
    });
    return `${lane.file}: ${parts.join(", then ")}.`;
  });
  return `${plate.label}, step by step. ${lanes.join(" ")}`;
}

/**
 * @param {Plate} plate
 * @param {"wide" | "narrow"} mode
 */
function svg(plate, mode) {
  const wide = mode === "wide";
  // The narrow drawing is 312 wide so that, drawn 288 px wide at 320 px, its
  // smallest text is still 10.5 px.
  const width = wide ? 840 : 312;
  const labelWidth = wide ? 176 : 0;
  const stepSize = wide ? 13 : 12;
  const segSize = wide ? 12.5 : 11.5;
  const top = 34;
  const laneGap = wide ? 42 : 56;
  const fileGap = wide ? 0 : 20;
  const bar = 24;
  const columns = plate.steps.length;
  const columnWidth = (width - labelWidth) / columns;
  const x = (/** @type {number} */ position) => labelWidth + position * columnWidth;
  const lanesBottom = top + plate.lanes.length * laneGap + (wide ? 0 : 6);
  const markerTop = lanesBottom + 6;
  const height = plate.crashes.length ? markerTop + 24 : lanesBottom + 4;
  const parts = [];
  parts.push(`<line class="dg-axis" x1="${labelWidth}" y1="${top - 10}" x2="${width}" y2="${top - 10}"/>`);
  plate.steps.forEach(([long, short], index) => {
    parts.push(`<line class="dg-tick" x1="${x(index)}" y1="${top - 16}" x2="${x(index)}" y2="${lanesBottom}"/>`);
    parts.push(`<text class="dg-step" x="${x(index) + 5}" y="${top - 16}" font-size="${stepSize}">${escapeXml(wide ? long : short)}</text>`);
  });
  for (const crash of plate.crashes) {
    const cx = x(crash.at);
    parts.push(`<line class="dg-crash" x1="${cx}" y1="${top - 4}" x2="${cx}" y2="${markerTop}"/>`);
  }
  /** @type {string[]} */
  const labels = [];
  plate.lanes.forEach((lane, index) => {
    const y = top + index * laneGap + fileGap;
    const fileY = wide ? y + bar / 2 + 4.5 : y - 6;
    const fileSize = wide ? 13 : 12;
    // Narrow labels sit above their row, where ticks and rules cross: they get
    // a background and are drawn last, so no line runs through a name.
    if (!wide) labels.push(`<rect class="dg-label-bg" x="0" y="${fileY - fileSize + 1}" width="${textWidth(lane.file, fileSize) + 4}" height="${fileSize + 4}"/>`);
    labels.push(`<text class="dg-file" x="0" y="${fileY}" font-size="${fileSize}">${escapeXml(lane.file)}</text>`);
    parts.push(`<line class="dg-lane" x1="${labelWidth}" y1="${y + bar / 2}" x2="${width}" y2="${y + bar / 2}"/>`);
    for (const [from, to, long, short, kind] of lane.segments) {
      const x1 = x(from) + 1.5;
      const x2 = Math.min(x(to), width) - 1.5;
      parts.push(`<rect class="dg-seg dg-${kind}" x="${x1}" y="${y}" width="${x2 - x1}" height="${bar}"/>`);
      const label = [wide ? long : short, short].find((text) => textWidth(text, segSize) < x2 - x1 - 12);
      if (label) {
        parts.push(`<text class="dg-seg-text dg-on-${kind}" x="${x1 + 7}" y="${y + bar / 2 + 4.2}" font-size="${segSize}">${escapeXml(label)}</text>`);
      }
    }
  });
  if (plate.switchAt !== undefined) {
    const sx = x(plate.switchAt);
    parts.push(`<line class="dg-switch" x1="${sx}" y1="${top - 10}" x2="${sx}" y2="${lanesBottom}"/>`);
  }
  parts.push(...labels);
  for (const crash of plate.crashes) {
    const cx = x(crash.at);
    parts.push(`<rect class="dg-marker" x="${cx - 10}" y="${markerTop}" width="20" height="20"/>`);
    parts.push(`<text class="dg-marker-text" x="${cx}" y="${markerTop + 14.5}" text-anchor="middle" font-size="12.5">${crash.letter}</text>`);
  }
  const titleId = `dg-${plate.id}-${mode}`;
  return `<svg class="dg dg-${mode}" viewBox="0 0 ${width} ${height}" width="${width}" height="${height}" role="img" aria-labelledby="${titleId}"><title id="${titleId}">${escapeXml(description(plate))}</title>${parts.join("")}</svg>`;
}

/** The whole figure: one plate per path, each with what a kill at each marked point leaves. */
export function renderPaths() {
  const plates = PLATES.map((plate) => {
    const crashes = plate.crashes.length
      ? `<ol class="dg-notes">${plate.crashes.map((crash) => `<li><b>${crash.letter}</b><span>${crash.html}</span></li>`).join("")}</ol>`
      : "";
    const notes = `${crashes}${plate.note ? `<p class="dg-note">${plate.note}</p>` : ""}`;
    return `<div class="plate" id="path-${plate.id}">
<h3 class="plate-title">${plate.heading}</h3>
${svg(plate, "wide")}${svg(plate, "narrow")}
${notes}
</div>`;
  }).join("\n");
  return `<figure class="paths">
${plates}
<figcaption>Each row is a file in <code>.agentvault/</code>; ticks are the steps of one command, in order. A filled bar is the state after the change. The heavy rule is the one step that makes the change take effect: a single SQLite commit or a single rename. Lettered points are where a killed process stops; the crash tests kill a real process at each of them and at every other durable step.</figcaption>
</figure>`;
}
