# Agent-Vault website: design brief

## Reader and job

Developers deciding whether to trust Agent-Vault with their agents' memory. In ten
seconds they need: what it is (an encrypted, project-local memory store driven by a
CLI), proof that it works (one real record, on disk and as `fetch` returns it), and
its limits. Everything else is reference material they will come back to.

## Direction

A precise engineering manual for a piece of security hardware. Calm, dense where it
helps, specific to this product. The page should read like a manual that was set by
a typographer: a margin column for headings and notes, hairline rules, tables that
are actually tables, and no decoration that does not carry information.

## Type

- **Archivo** (variable: weight 100-900, width 62-125%, SIL OFL 1.1, Omnibus-Type),
  self-hosted. Body at 100% width, 17/27 px. Headings at 87.5% width (semi-condensed),
  weight 620-680, tight tracking: the narrower width gives headings the feel of
  printed equipment labels without switching families. Numerals tabular where they
  align (tables, hex offsets).
- **IBM Plex Mono** (400/500, SIL OFL 1.1), self-hosted, used only for real code,
  commands, file names and captured output.
- Scale (minor third, rounded) for prose and headings: 14, 15.5, 17, 20, 24, 30,
  40, 52, with smaller steps where the screen narrows. Dense parts (the record
  and its legend, the diagram, code, tables) use in-between sizes from 12 to
  19 px, chosen so a line of code or hex fits its column. Sentence case
  everywhere; no tracked-out uppercase labels.

## Color

True neutrals (no warm or cool tint) plus one signal color with one meaning.

| Token | Light | Dark |
| --- | --- | --- |
| paper | #FFFFFF | #0E0E0E |
| panel | #F4F4F4 | #171717 |
| ink | #111111 | #EDEDED |
| ink-2 (secondary text) | #4A4A4A | #A6A6A6 |
| rule | #D6D6D6 | #2E2E2E |
| signal | #B83A0B | #FF8A4C |

**Signal = "readable without the key."** It marks plaintext that sits on disk next
to the ciphertext (IDs, timestamps, the project name, and the unencrypted header of
each payload token). It is never used for links or buttons, and not for the "does
not protect" lists, which use a neutral cross marker (a dash marks what is
protected) so that color carries one meaning only.
Links are ink with an underline. All text pairs meet WCAG 2.2 AA in both themes.

## Grid

12 columns, 1200 px max, 24 px gutters, 32 px outer margin (24 px up to 900 px,
16 px up to 620 px).
Sections start with a full-width hairline rule. Columns 1-3 hold the section title
and short margin notes; columns 4-12 hold the content. The rule and the margin
column are the visible grid. Below 900 px it collapses to one column and the
margin title sits above its content.

## Signature element: one real record, twice

A captured record, produced by `web/scripts/capture_record.py` from the final CLI with
synthetic data: on the left, the actual bytes of that row inside `context.db` (hex
and ASCII, with offsets), from SQLite's cell prefix to the end of the payload; on
the right, the JSON `agent-vault fetch` printed for it. A legend lists every field
(cell prefix, record header, id, created_at, sort key, kind token, token header,
payload) with its size. Plaintext fields (the cell prefix and record header, the id,
the timestamps and the token header, whose time is readable without the key) are
marked in the signal color and with a dotted underline, so the meaning survives
forced colors and monochrome screens (with the `text-decoration` longhands,
which every browser keeps); the kind token and the ciphertext are not. Hovering
a field or its legend entry highlights it in both panels (CSS `:has()`, no
script; one rule per field, generated from the record by the build; in forced
colors the highlight is an outline). The keyboard stops are the first bytes of
each field in the dump on screen: focusing them highlights the field where it
can be seen, and they link to the field's legend entry, which is highlighted
when it is the target. The social card marks its readable bytes the same way. The panels stack up to 819 px. The hex
dump shows sixteen bytes per line beside the JSON from 1200 px and in the
stacked view from 660 px, eight bytes per line otherwise, and leaves out the
offset column below 380 px; it never wraps, and the smoke test checks at every
width that each line has room to spare, even where a browser rounds characters
to whole pixels. The JSON keeps its real indentation and wraps with a hanging
indent, so a copy is the captured output.

The first screen shows a peek at the same record: the hex lines of its id and of
its token header, and three lines of the `fetch` output, exactly as printed, beside the headline from
1024 px and straight after it below that (the lede follows), so a small phone's
first screen shows bytes, with a link to the full view.
`capture_record.py --check` compares the committed capture with a fresh one, and
the social card (`og.png`) is rendered from it and checked by a hash.

## Diagram

"Paths through the vault": four plates on a shared design, one per kind of command:
`record` (also `forget` and `migrate`), `fetch` (also `status`, `verify` and
`backup`), the key switch (`rotate-key` and `restore --force`), and recovery, which
the next writing command runs first. Each plate has one row per file in
`.agentvault/`, ticks for the command's steps, bars for what each file holds between
them, a heavy rule at the one step that makes the change take effect, and lettered
points where a killed process stops, explained below the plate. Drawn twice from
one model (`scripts/diagram.mjs`): a wide SVG with file names to the left, a narrow
one (up to 819 px) with names above each row. From 901 to 1199 px the section is
one column, so the wide drawing is not squeezed into the body column; no label
is drawn under 10.5 px at any width. Hairlines and labels only, in
`currentColor`.

## Code

Code blocks wrap rather than scroll: one block per line, the indent kept in the
text, and a wrapped line hanging two characters past its own indent, but never
so deep that a 24-character word no longer fits beside it. Words of up to 24
characters (option names, values) never break; longer ones (URLs, long choice
lists) may. The lines are separated by newlines too, so a reader view without
the stylesheet shows them line by line, and an empty line holds a `<br>`, so a
copy keeps it. A copy is the exact text, nothing scrolls sideways, and no code
block is a keyboard stop. Inline code follows the same rule for short words.
The markup is written by `scripts/code.mjs`, tested on its own by
`tests/code-blocks.mjs`.

## Pages

- **Home**: masthead (name, one-sentence definition, the record peek, install
  command, three facts with their limits); the record; paths through the vault
  (diagram); protects / does not protect, as two columns of equal weight; start.
- **Docs**: left index (quick start, CLI reference, JSON schema, backup, recovery,
  troubleshooting); long-form pages generated from `docs/*.md`; the CLI reference
  generated from the argument parser.
- **Security model**: threat model, then two stacked tables, what is protected and
  what is not, each with the mechanism or the reason; key handling; Git exposure.
- **Changelog**: generated from `CHANGELOG.md`; versions in the margin column.
- **404**: a short page in the manual's voice with the index of the manual.

## Motion

None by default. The only transition is the field highlight in the record view
(120 ms background change), disabled under `prefers-reduced-motion`.

## Constraints

No client JavaScript, no third-party requests, no cookies; content readable with
JavaScript off. Strict CSP. Every claim matches the code at the commit it was built
from; numbers on the site come from captured output, never written by hand.
