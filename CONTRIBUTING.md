# Contributing to Agent-Vault

Agent-Vault holds data people cannot afford to lose or leak. Changes are judged
first on whether they keep the guarantees in [ARCHITECTURE.md](ARCHITECTURE.md)
and [docs/recovery.md](docs/recovery.md): one lock protocol, one atomic switch
for key changes, typed errors with safe messages, and compatibility with vaults
and archives made by earlier releases.

## Setup

Python 3.10 or newer:

```bash
python -m venv .venv
. .venv/bin/activate
python -m pip install -e '.[dev]'
```

## Required checks

CI runs all of these on Linux, macOS and Windows for Python 3.10 to 3.14:

```bash
ruff format --check src tests scripts
ruff check src tests scripts
mypy --platform linux src
mypy --platform win32 src
mypy --platform darwin src
pytest -m "not slow" --cov=agent_vault --cov-report=term-missing
pytest -m slow --no-cov
python scripts/generate_cli_reference.py --check
pip-audit --skip-editable
```

Coverage is measured across the CLI subprocesses the tests start and must stay
at or above 98% on every platform. Lines that can only run on one platform are
marked `# pragma: windows-only`, `posix-only` or `darwin-only`; do not use a
plain `no cover`. Every warning fails the test run, so an unclosed SQLite
connection is a failure.

If you change the CLI, regenerate `docs/cli-reference.md` with
`python scripts/generate_cli_reference.py`. If you change `docs/` or
`CHANGELOG.md`, the website picks them up; run the website checks in `web/`
(see `web/README.md`).

## Tests

Tests are split by subsystem (see the table in ARCHITECTURE.md). For a fix:

1. write a test that fails on the current code for the reason the defect
   describes (CLI tests can run against another tree with
   `AGENT_VAULT_TEST_SRC=/path/to/src`);
2. fix the root cause;
3. keep the test.

Do not weaken or delete a test to get a pass. If a test asserts behavior that
is itself the defect, change it and explain why in a comment.

Anything that changes files on disk must keep the crash tests
(`tests/test_crash_safety.py`) passing: they kill a real process at every
`fs.durable_step` and before every SQLite commit. New steps that change what a
later process sees must call `fs.durable_step("name")`.

`tests/fixtures/v1.0.0` was produced by the unmodified 1.0.0 release with
`tests/fixtures/make_v1_0_0_fixtures.py` (see its docstring). It contains only
synthetic data and throwaway keys. Never put a real vault, key or backup in the
repository.

## Design rules

- All file operations go through `agent_vault.fs`, all SQLite connections
  through `agent_vault.db`, and every vault access through
  `agent_vault.vault.open_vault` (which takes the lock).
- Recovery and migration run only under the exclusive lock. Readers never
  write to the database.
- Use the `cryptography` package's primitives; do not implement cryptography.
- No network access in the core.
- Error messages must be safe to print: no keys, plaintext or ciphertext.
- The public JSON envelope (`schema_version` `1.0`) changes only additively.
  An on-disk format change needs a new internal schema version, a
  transactional migration with an automatic backup, and must make older
  releases refuse the new format cleanly.

## Pull requests

Describe the problem, the change, compatibility impact, security impact and
test evidence. Keep changes focused and update the documentation in the same
pull request. Do not include exploit steps for an unfixed problem in a public
pull request or issue; see [docs/security-model.md](docs/security-model.md).

## Releases

The version is defined once, in `src/agent_vault/__init__.py`. Update it and
`CHANGELOG.md` together, run every check from a clean checkout, build with
`python -m build`, and smoke-test the wheel with `python -I
scripts/smoke_test.py` from a fresh virtual environment. Tags, GitHub releases
and any package-index upload are done by the maintainer.
