# Quick start

Diarist keeps an AI agent's project memory (decisions, facts, constraints,
to-dos, notes) in an encrypted SQLite database inside the project, at
`.diarist/`. Agents write with `diarist record` and read the whole state
back as JSON with `diarist fetch`. There is no server, account or network
access.

## Install

Diarist needs Python 3.10 or newer on Linux, macOS or Windows. Install the repository version with
[pipx](https://pipx.pypa.io/), which puts the `diarist` command on your
`PATH` in its own environment:

```bash
pipx install "git+https://github.com/AbdelrahmanMostafa-Eng/diarist.git"
```

Or into an existing virtual environment:

```bash
python -m pip install "git+https://github.com/AbdelrahmanMostafa-Eng/diarist.git"
```

Both install the current `main` branch. To pin an exact version, append
`@<commit>` to the URL. If upgrading from Agent-Vault, stop the old clients and run
`diarist migrate-name PATH` for each project.

Check the installation:

```bash
diarist --version
```

## Create a vault

Run this in the project's root directory:

```bash
diarist init . --name "Checkout Service"
```

This creates `.diarist/` with a new random key (`context.key`), the
database (`context.db`), a lock file and a `.gitignore` that makes Git ignore
the whole directory. Nothing in it should ever be committed.

## Record memories

```bash
diarist record "Use SQLite for the local memory store" --kind decision --tag storage
diarist record "The service must stay usable offline" --kind constraint --tag architecture
```

Text given as an argument is visible in shell history and in the process list
while the command runs. For anything sensitive, pass it on standard input or in
a file:

```bash
printf '%s' 'The recovery contact is the on-call owner.' |
  diarist record --stdin --kind fact --sensitivity private
diarist record --file note.txt --kind note --sensitivity secret
```

Text read with `--stdin` or `--file` is stored as it is, including a final
newline; `printf '%s'` adds none.

Kinds are `decision`, `fact`, `constraint`, `todo` and `note`. Tags are stored
in lower case; up to 32 per memory. The sensitivity label is stored inside the
encrypted payload; every memory is encrypted the same way whatever its label.

## Fetch

```bash
diarist fetch . --pretty
diarist fetch . --kind decision --limit 20
diarist fetch . --tag architecture --offset 20 --limit 20
```

`fetch` prints one JSON document: the project and the matching memories,
newest first. The format is described in the [JSON schema](memory-schema.md).

## Check and back up

```bash
diarist verify .
diarist backup ~/diarist-backups/checkout-service.zip --path .
```

`verify` decrypts every memory and checks the database and its search index.
A backup archive contains the key, so keep it somewhere private and outside
the project and outside any Git repository. See
[Backup and restore](backup-and-restore.md).

## Next

- [CLI reference](cli-reference.md): every command and option.
- [Recovery](recovery.md): what happens when a command is interrupted.
- [Security model](security-model.md): what Diarist protects, and what it
  does not.
- [Troubleshooting](troubleshooting.md): what each error means.
