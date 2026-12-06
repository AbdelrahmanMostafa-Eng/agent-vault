# Troubleshooting

Every failure prints one line, `agent-vault: error: ...`, and exits with code
1 (or 2 for malformed usage). Each entry below quotes the message from the code,
then says what it means and what to do.

## Setup

### Vault not found

> `Agent-Vault is not initialized at PATH. Run 'agent-vault init' first.`

There is no `.agentvault` directory in `PATH`. Check that you are in the
project root, or pass the path.

### Vault already exists

> `Agent-Vault is already initialized at PATH/.agentvault`

`init` never overwrites a vault. Use `status` or `verify` on it.

### Interrupted 1.0.0 restore

> `Agent-Vault found an interrupted restore from Agent-Vault 1.0.0 (...)`

A 1.0.0 `restore --force` was interrupted after moving the vault aside. Run
`agent-vault verify --repair PATH` to put it back; see [Recovery](recovery.md).

### Missing database or key

> `Agent-Vault repository is incomplete; restore or reinitialize it`

The database or the key file is missing. Restore both from a backup. Without
the key, the memories cannot be decrypted by anyone.

## Keys and permissions

### Key readable by others

> `Encryption key permissions are too broad (...)`

Another account can read `context.key` (on POSIX, its mode allows group or
other access; on Windows, its access-control list lists other accounts). Run
`agent-vault verify --repair PATH` to restrict it, and consider
`agent-vault rotate-key PATH`: someone may already have read the key. On
Windows this also happens after copying a vault, because copied files inherit
the folder's access list.

### Key and database do not match

> `The encryption key does not belong to this database (fingerprint mismatch).`

`context.key` is not the key this database was encrypted with, for example
after copying files from two different backups. Nothing was changed. Restore
the database and key together from one archive.

### Vault file is a link

> `Encryption key must not be a symlink`
>
> `Agent-Vault database must not be a symlink`

Vault files must be real files inside `.agentvault`. Replace the link with the
file it points to.

### Vault on read-only storage

> `This vault has no lock file and one cannot be created here (...)`
>
> `The Agent-Vault database cannot be opened from storage that is read-only for you. (...)`

The vault is on a read-only disk or mount, and it has no lock file yet, or
SQLite cannot open it read-only because it uses SQLite's write-ahead log: it is
still in the Agent-Vault 1.0.0 format, or an Agent-Vault 1.0.0 command opened
it (1.0.0 switches every vault it opens to that mode, even one it then refuses).
Some such vaults can be read there, others cannot. Open it once where it is
writable and run `agent-vault migrate` (any command creates the lock file;
`migrate` upgrades the format and switches the journal back), or work on a
writable copy. `forget` does not upgrade a vault, so it does not help here.

## Concurrency

### Vault busy

> `Agent-Vault is busy: another agent-vault process is using this vault (waited 30s for a ... lock).`

Another command held the vault longer than the wait time, for example a
`rotate-key` or `restore` of a large vault. Try again, or set
`AGENT_VAULT_LOCK_TIMEOUT` to a larger number of seconds.

## Integrity

### Search index out of date

> `The search index does not match the encrypted memories (N problem(s)); run 'agent-vault verify --repair' to rebuild it from the payloads`

The kind and tag index (used by `fetch --kind` and `--tag`) does not match the
memories. Run the repair; it only rebuilds derived data.

### Row changed outside Agent-Vault

> `Memory ID does not match the identifier sealed in its encrypted payload; the row was changed outside Agent-Vault`

Someone changed the database directly: a row's id was edited, or payloads were
swapped or copied between rows. Restore from a backup, or remove the row with
`agent-vault forget ID`.

### Memory does not decrypt

> `Memory ID is corrupted or invalid`
>
> `Memory ID failed integrity verification`

The encrypted payload does not authenticate with this key or does not decode.
Do not try to edit ciphertext. Restore from a backup, or `forget` the memory.

### Database damaged

> `Agent-Vault database is unavailable or corrupted`
>
> `Agent-Vault database integrity check failed`

SQLite cannot read the file or its integrity check fails. Stop writing, keep a
copy of `.agentvault`, and restore from a verified backup.

### Vault from a newer release

> `Database schema version X is newer than this release; upgrade Agent-Vault to open it`

The vault was written by a newer Agent-Vault. Agent-Vault 1.0.0 reports
`Database schema version 2.0 is newer than this release` for a vault that 1.1
has upgraded (its `verify` reports `Unsupported database schema version: 2.0`);
upgrade every agent that uses the vault.

## Backup and restore

### Backup destination inside a vault

> `Refusing to write a backup inside an Agent-Vault directory (...)`

The destination is inside a `.agentvault` directory (or one an interrupted
command left beside it: `.agentvault.tmp-*`, `.agentvault.previous-*`,
`.agentvault.restore-*`), inside another vault
directory seen under another name (a bind mount or share), or it is named like
a vault file (`context.db`, `context.key`, ..., in any letter case) in a folder
that holds a database and a key. A backup there could replace the key or
database and would be lost with the vault. Choose a path outside every vault.

### Backup destination has other hard links

> `Refusing to replace a backup destination that has other hard links; one of them could be a vault file`

Pick a new file name, or remove the existing file yourself.

### Backup file exists

> `Backup archive already exists: PATH`

Use `--force` to replace it.

### Restore over an existing vault

> `Repository already exists; use --force to replace it`

`restore` into a project that already has a vault needs `--force`. The replaced
vault is kept in `.agentvault/backups/`.

### Archive rejected

> `Backup archive is encrypted or password-protected; Agent-Vault archives never are`
>
> `Backup archive contains unexpected, duplicate, or missing files`
>
> `Backup archive contains an unsafe member`
>
> `Backup archive is invalid or damaged`
>
> `Backup manifest does not match staged repository content`

The file is not an intact Agent-Vault archive. Nothing was extracted into the
project.

### Backup failed its own check

> `Backup archive content does not match its manifest`

`backup` reads every archive back with the checks `restore` applies before
publishing it, and the archive it had just written did not pass (for example
after a disk error). Nothing was published at the destination. Check the disk,
then run `backup` again.

### Database too large to back up

> `Backup archive member context.db is larger than the supported 4294967296 bytes`

The database is over the 4 GiB archive limit; `backup` refuses rather than
writing an archive that `restore` would reject.

## Input

### Text is not UTF-8

> `stdin content must be valid UTF-8`

> `content file must be valid UTF-8`

> `content is not valid Unicode text (it contains lone surrogate code points, usually from bytes that are not UTF-8); check the input encoding`

The text came from bytes that are not UTF-8. Convert the input to UTF-8.
`--stdin` and `--file` read bytes and report the first two messages; text
given as an argument has already been decoded by the shell and Python, so
bytes that are not UTF-8 show up as the third.

### Control characters

> `content contains unsupported control characters`

Control characters (other than tab, newline and carriage return in content)
are refused, including C1 controls such as U+009B, which terminals treat as
escape sequences.

### Number out of range

> `limit must be between 1 and 9223372036854775807`

Exit code 2. `--limit` and `--offset` take whole numbers within the 64-bit
range.
