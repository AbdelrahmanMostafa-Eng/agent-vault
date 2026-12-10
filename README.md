# Diarist

**Diarist is a local, encrypted memory store for AI agents.** It keeps a
project's decisions, facts, constraints, to-dos and notes in an SQLite database
inside the project (`.diarist/`), with every memory encrypted. Agents write
memories with `diarist record` and read the whole state back as one JSON
document with `diarist fetch`, so a new session can start from what earlier
sessions learned. There is no server, account or network access.

Documentation: [Quick start](docs/quickstart.md) and [CLI reference](docs/cli-reference.md).

```bash
diarist init . --name "Checkout Service"
diarist record "Use SQLite for the local memory store" --kind decision --tag storage
diarist fetch . --pretty
```

## Install

Diarist requires Python 3.10 or newer on Linux, macOS or Windows. To install the repository version with pipx:

```bash
pipx install "git+https://github.com/AbdelrahmanMostafa-Eng/diarist.git"
```

or, inside a virtual environment:

```bash
python -m pip install "git+https://github.com/AbdelrahmanMostafa-Eng/diarist.git"
```

The 2.x Python distribution, import package and console command are all named `diarist`.

To test 2.0.0 before release, run `pipx install .` from a checkout of the
rename branch. The npm launcher requires pipx on PATH and runs the matching
Python release. Publish the Python package first when releasing both.

## Commands

| Command | Does |
| --- | --- |
| `diarist init [PATH] [--name NAME]` | Create a vault in `PATH/.diarist` (key, database, lock, `.gitignore`). |
| `diarist record [CONTENT] [--stdin \| --file FILE] [--kind KIND] [--tag TAG]... [--source SOURCE] [--sensitivity LEVEL] [--path PATH]` | Encrypt and store one memory. Use `--stdin` or `--file` for sensitive text. |
| `diarist fetch [PATH] [--kind KIND] [--tag TAG] [--limit N] [--offset N] [--pretty]` | Print the project and matching memories as JSON, newest first. |
| `diarist status [PATH]` | Report vault state without decrypting anything. |
| `diarist verify [PATH] [--repair]` | Check the key, the database, every memory and the search index; `--repair` also finishes interrupted operations, migrates, rebuilds the index and restricts permissions. |
| `diarist migrate-name [PATH]` | Verify and move an existing `.agentvault` directory to `.diarist`. |
| `diarist migrate [PATH]` | Upgrade a vault made by 1.0.0, after an automatic backup. |
| `diarist backup ARCHIVE [--path PATH] [--force]` | Write a verified ZIP backup. It contains the key. |
| `diarist restore ARCHIVE [--path PATH] [--force]` | Verify an archive completely, then install it. |
| `diarist rotate-key [PATH]` | Re-encrypt every memory under a new key. |
| `diarist forget ID [--path PATH]` | Permanently delete one memory. |

Success prints one JSON document and exits 0. Failures print one
`diarist: error: ...` line and exit 1 (2 for malformed usage, 130 for
Ctrl+C), never a traceback, key or plaintext. The full reference is
[docs/cli-reference.md](docs/cli-reference.md), generated from the parser.

## What it protects, and what it does not

Memories are encrypted with Fernet (AES-128-CBC with HMAC-SHA-256) under a key
derived from a random 256-bit master key; kind and tag filters use keyed
HMAC tokens under a separate derived key. The vault directory ignores itself in
Git, files are restricted to their owner, and every command takes a lock so
concurrent agents cannot corrupt the vault.

**The key is stored next to the database**, in `.diarist/context.key`.
Encryption protects the database when it leaves the project without the key;
it does not protect against anyone or anything that can read the whole
`.diarist` directory, including programs running as you. Ids, timestamps,
memory sizes, the project name and path, and which memories share a kind or tag
are readable without the key. Backups contain the key. Read the full
[security model](docs/security-model.md) before trusting the vault with secrets.

## Upgrading from Agent-Vault

Stop the 1.x clients that share the project and install Diarist for each client.
Use a fresh Python environment, or uninstall the old `agent-vault-cli`
distribution before installing Diarist in the same environment. Both
distributions supply the `agent-vault` executable.
Run `diarist verify PATH`, then `diarist migrate-name PATH`. The command verifies
the complete vault, moves the directory and verifies it again. You can repeat
it after an interruption. If both names exist, keep both and verify them in
separate project directories before choosing one. Existing 1.x backup archives
can be restored directly with `diarist restore ARCHIVE --path NEW_PROJECT`.

While only `.agentvault` exists, Diarist opens it in place. The `agent-vault`
command remains a deprecated alias in 2.x. Its warning goes to standard error.
`DIARIST_LOCK_TIMEOUT` and `DIARIST_DEBUG` each take precedence over their
`AGENT_VAULT_*` equivalents, including when set to an empty string.

### Database upgrades from 1.0.0

Diarist opens vaults and backups made by 1.0.0. Reading a 1.0.0 vault does not
upgrade it or change its memories; `diarist migrate`, or the first `record`, `rotate-key` or
`verify --repair`, upgrades it to the new internal format after writing a verified backup to `.diarist/backups/`.
Agent-Vault 1.0.0 cannot open an upgraded vault, so upgrade every agent that
shares it. Leftovers from interrupted 1.0.0 commands are recovered
automatically or with `diarist verify --repair`, except the working folder
of an interrupted 1.0.0 backup (`agent-vault-backup-*`, beside the archive),
which `backup` reports for you to delete. See [Recovery](docs/recovery.md) and
the [changelog](CHANGELOG.md).

1.0.0 did not stop Git from committing `.agentvault/`. Check with
`git log --all --oneline -- .agentvault .diarist`; if anything is listed, follow
[If your vault was ever committed to Git](docs/security-model.md#if-your-vault-was-ever-committed-to-git).
Rotating the key does not protect memories that were already committed.

## Documentation

- [Quick start](docs/quickstart.md)
- [CLI reference](docs/cli-reference.md)
- [JSON schema](docs/memory-schema.md)
- [Backup and restore](docs/backup-and-restore.md)
- [Recovery](docs/recovery.md)
- [Troubleshooting](docs/troubleshooting.md)
- [Security model](docs/security-model.md)
- [Architecture](ARCHITECTURE.md)

## Repository

```text
diarist/
├── src/diarist/          the package (cli, vault, lifecycle, archive, crypto, ...)
├── tests/                pytest suite; tests/fixtures/v1.0.0 holds 1.0.0-made fixtures
├── scripts/              CLI reference generator, clean-install smoke test
├── docs/                 user documentation (also rendered on the website)
├── web/                  the website (static, generated from docs/ and CHANGELOG.md)
└── .github/workflows/    CI
```

## Development

```bash
python -m venv .venv
. .venv/bin/activate
python -m pip install -e '.[dev]'
ruff format --check src tests scripts
ruff check src tests scripts
mypy --platform linux src && mypy --platform win32 src && mypy --platform darwin src
pytest -m "not slow" --cov=diarist
pytest -m slow --no-cov
python scripts/generate_cli_reference.py --check
```

CI runs these on Linux, macOS and Windows for Python 3.10 to 3.14, builds the
wheel and smoke-tests a clean install on each system. See
[CONTRIBUTING.md](CONTRIBUTING.md).

## License

MIT. See [LICENSE](LICENSE).
