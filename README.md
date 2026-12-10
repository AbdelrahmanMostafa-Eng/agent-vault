# Agent-Vault

**Agent-Vault is a local, encrypted memory store for AI agents.** It keeps a
project's decisions, facts, constraints, to-dos and notes in an SQLite database
inside the project (`.agentvault/`), with every memory encrypted. Agents write
memories with `agent-vault record` and read the whole state back as one JSON
document with `agent-vault fetch`, so a new session can start from what earlier
sessions learned. There is no server, account or network access.

Website and documentation: <https://agent-vault-kappa.vercel.app>

```bash
agent-vault init . --name "Checkout Service"
agent-vault record "Use SQLite for the local memory store" --kind decision --tag storage
agent-vault fetch . --pretty
```

## Install

Diarist requires Python 3.10 or newer. To install from this repository now:

```bash
pipx install "git+https://github.com/AbdelrahmanMostafa-Eng/diarist.git"
```

After the first registry release, install with `pipx install diarist` or run
`npx diarist --help`. The npm launcher requires `pipx` on your PATH and uses
it to install the matching Python release in an isolated environment.
Both `diarist` and `agent-vault` are available with the Python installation.

## Commands

| Command | Does |
| --- | --- |
| `agent-vault init [PATH] [--name NAME]` | Create a vault in `PATH/.agentvault` (key, database, lock, `.gitignore`). |
| `agent-vault record [CONTENT] [--stdin \| --file FILE] [--kind KIND] [--tag TAG]... [--source SOURCE] [--sensitivity LEVEL] [--path PATH]` | Encrypt and store one memory. Use `--stdin` or `--file` for sensitive text. |
| `agent-vault fetch [PATH] [--kind KIND] [--tag TAG] [--limit N] [--offset N] [--pretty]` | Print the project and matching memories as JSON, newest first. |
| `agent-vault status [PATH]` | Report vault state without decrypting anything. |
| `agent-vault verify [PATH] [--repair]` | Check the key, the database, every memory and the search index; `--repair` also finishes interrupted operations, migrates, rebuilds the index and restricts permissions. |
| `agent-vault migrate [PATH]` | Upgrade a vault made by 1.0.0, after an automatic backup. |
| `agent-vault backup ARCHIVE [--path PATH] [--force]` | Write a verified ZIP backup. It contains the key. |
| `agent-vault restore ARCHIVE [--path PATH] [--force]` | Verify an archive completely, then install it. |
| `agent-vault rotate-key [PATH]` | Re-encrypt every memory under a new key. |
| `agent-vault forget ID [--path PATH]` | Permanently delete one memory. |

Success prints one JSON document and exits 0. Failures print one
`agent-vault: error: ...` line and exit 1 (2 for malformed usage, 130 for
Ctrl+C), never a traceback, key or plaintext. The full reference is
[docs/cli-reference.md](docs/cli-reference.md), generated from the parser.

## What it protects, and what it does not

Memories are encrypted with Fernet (AES-128-CBC with HMAC-SHA-256) under a key
derived from a random 256-bit master key; kind and tag filters use keyed
HMAC tokens under a separate derived key. The vault directory ignores itself in
Git, files are restricted to their owner, and every command takes a lock so
concurrent agents cannot corrupt the vault.

**The key is stored next to the database**, in `.agentvault/context.key`.
Encryption protects the database when it leaves the project without the key;
it does not protect against anyone or anything that can read the whole
`.agentvault` directory, including programs running as you. Ids, timestamps,
memory sizes, the project name and path, and which memories share a kind or tag
are readable without the key. Backups contain the key. Read the full
[security model](docs/security-model.md) before trusting the vault with secrets.

## Upgrading from 1.0.0

1.1.0 opens vaults and backups made by 1.0.0. Reading a 1.0.0 vault does not
upgrade it or change its memories; `agent-vault migrate`, or the first `record`, `rotate-key` or
`verify --repair`, upgrades it to the new internal format after writing a verified backup to `.agentvault/backups/`.
Agent-Vault 1.0.0 cannot open an upgraded vault, so upgrade every agent that
shares it. Leftovers from interrupted 1.0.0 commands are recovered
automatically or with `agent-vault verify --repair`, except the working folder
of an interrupted 1.0.0 backup (`agent-vault-backup-*`, beside the archive),
which `backup` reports for you to delete. See [Recovery](docs/recovery.md) and
the [changelog](CHANGELOG.md).

1.0.0 did not stop Git from committing `.agentvault/`. Check with
`git log --all --oneline -- .agentvault`; if anything is listed, follow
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
agent-vault/
├── src/agent_vault/      the package (cli, vault, lifecycle, archive, crypto, ...)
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
pytest -m "not slow" --cov=agent_vault
pytest -m slow --no-cov
python scripts/generate_cli_reference.py --check
```

CI runs these on Linux, macOS and Windows for Python 3.10 to 3.14, builds the
wheel and smoke-tests a clean install on each system. See
[CONTRIBUTING.md](CONTRIBUTING.md).

## License

MIT. See [LICENSE](LICENSE).
