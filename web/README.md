# Agent-Vault website

A static site with no client-side JavaScript, generated from the repository's
own files so it cannot drift from them:

| Source | Becomes |
| --- | --- |
| `docs/*.md`, `CHANGELOG.md` (copied into `content/` by `npm run sync`) | the documentation, security model and changelog pages |
| `docs/cli-reference.md` (generated from the CLI's argument parser) | the CLI reference |
| `content/record.json` (captured from the real CLI by `scripts/capture_record.py`) | the record view on the home page and the social card |

The design brief is in [DESIGN.md](DESIGN.md).

## Build

Node 22 (22.12 or newer; the Vercel build and CI use Node 22):

```bash
npm ci
npm run sync     # copy docs/ and CHANGELOG.md into content/
npm run build    # write dist/
npm run serve    # serve dist/ like Vercel (clean URLs, 404 status, vercel.json headers)
```

After changing the CLI, regenerate the captured record and images from the
repository root (Python environment with Agent-Vault's dev extras):

```bash
python scripts/generate_cli_reference.py
python web/scripts/capture_record.py
cd web && npm run sync && node scripts/render-images.mjs
```

## Checks (run in CI)

```bash
npm run sync -- --check            # content/ matches docs/ and CHANGELOG.md
npm run check:types                # TypeScript checking of the build and test scripts
npm run build
npm run lint                       # ESLint and html-validate on dist/
npm run test:links                 # every internal link, anchor and asset
npm run test:serve                 # the test server serves the current build, compressed as asked
npm run test:code                  # code blocks: exact copy, blank lines, reader view, no short word broken
npm run test:fonts                 # no layout shift when the web fonts arrive late (font-display: optional)
npm run test:e2e                   # statuses, headers, compression, console, axe WCAG 2.2 AA, keyboard, every width 320-1920
npm run test:lighthouse            # mobile Lighthouse >= 95 in all categories, LCP < 2 s, CLS < 0.05 (*)
npm run test:ignore                # Vercel builds whenever web/ changed since the last deployment
node tests/screenshots.mjs http://localhost:4173 screenshots   # 320 to 1920 px, both themes
```

Without a URL, `test:e2e` and `test:lighthouse` start `scripts/serve.mjs`
(also `npm run serve`, for the screenshots), which serves `dist/` as Vercel
does: clean URLs, the headers in `vercel.json`, a 404 status for missing pages,
and HTML, CSS, SVG, XML and text compressed with Brotli (or gzip). Give them the
production URL to check the live site the same way.

(*) Every page is audited three times. Performance and LCP come from the median
run, as Lighthouse recommends for its run-to-run variance; the other scores and
CLS come from the worst run. A run in which Lighthouse itself fails (for
example `NO_NAVSTART`) is retried at most twice and reported; a page without an
LCP or CLS value fails. One exception: the 404 page is `noindex` on
purpose, so Lighthouse's "is-crawlable" audit fails there and its SEO score as
computed is 63. The test requires that audit to fail, holds the other SEO audits
to the gate, and prints both numbers. Lighthouse cannot audit a response with
a 404 status at all, so it audits the same page at `/404`, which is served with
status 200; `test:e2e` checks that a missing page returns 404.

## Deployment

Vercel project with root directory `web/`, framework preset "Other". `vercel.json`
sets the build and install commands, the output directory, clean URLs, the
security headers (CSP without scripts, HSTS, nosniff, referrer and permissions
policies, frame denial) and an ignored-build rule that skips builds when nothing
under `web/` changed. `SITE_URL` (or Vercel's `VERCEL_PROJECT_PRODUCTION_URL`)
sets the canonical origin.
