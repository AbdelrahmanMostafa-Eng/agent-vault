# Quick start

Agent-Vault keeps an AI agent's project memory (decisions, facts, constraints,
to-dos, notes) in an encrypted SQLite database inside the project, at
`.agentvault/`. Agents write with `agent-vault record` and read the whole state
back as JSON with `agent-vault fetch`. There is no server, account or network
access.

## Install

Agent-Vault needs Python 3.10 or newer on Linux, macOS or Windows. It is not
published on PyPI; install it from the Git repository. With
[pipx](https://pipx.pypa.io/), which puts the `agent-vault` command on your
`PATH` in its own environment:

```bash
pipx install "git+https://github.com/AbdelrahmanMostafa-Eng/agent-vault.git"
```

Or into an existing virtual environment:

```bash
python -m pip install "git+https://github.com/AbdelrahmanMostafa-Eng/agent-vault.git"
```

Both install the current `main` branch. To pin an exact version, append
`@<commit>` to the URL. Do not run `pip install agent-vault`: no package by
that name is published by this project, and a package with that name from
anyone else would not be this software.

Check the installation:

```bash
agent-vault --version
```

## Create a vault

Run this in the project's root directory:

```bash
agent-vault init . --name "Checkout Service"
```

This creates `.agentvault/` with a new random key (`context.key`), the
database (`context.db`), a lock file and a `.gitignore` that makes Git ignore
the whole directory. Nothing in it should ever be committed.

## Record memories

```bash
agent-vault record "Use SQLite for the local memory store" --kind decision --tag storage
agent-vault record "The service must stay usable offline" --kind constraint --tag architecture
```

Text given as an argument is visible in shell history and in the process list
while the command runs. For anything sensitive, pass it on standard input or in
a file:

```bash
printf '%s' 'The recovery contact is the on-call owner.' |
  agent-vault record --stdin --kind fact --sensitivity private
agent-vault record --file note.txt --kind note --sensitivity secret
```

Text read with `--stdin` or `--file` is stored as it is, including a final
newline; `printf '%s'` adds none.

Kinds are `decision`, `fact`, `constraint`, `todo` and `note`. Tags are stored
in lower case; up to 32 per memory. The sensitivity label is stored inside the
encrypted payload; every memory is encrypted the same way whatever its label.

## Fetch

```bash
agent-vault fetch . --pretty
agent-vault fetch . --kind decision --limit 20
agent-vault fetch . --tag architecture --offset 20 --limit 20
```

`fetch` prints one JSON document: the project and the matching memories,
newest first. The format is described in the [JSON schema](memory-schema.md).

## Check and back up

```bash
agent-vault verify .
agent-vault backup ~/agent-vault-backups/checkout-service.zip --path .
```

`verify` decrypts every memory and checks the database and its search index.
A backup archive contains the key, so keep it somewhere private and outside
the project and outside any Git repository. See
[Backup and restore](backup-and-restore.md).

## Next

- [CLI reference](cli-reference.md): every command and option.
- [Recovery](recovery.md): what happens when a command is interrupted.
- [Security model](security-model.md): what Agent-Vault protects, and what it
  does not.
- [Troubleshooting](troubleshooting.md): what each error means.
