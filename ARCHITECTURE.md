# Diarist architecture

Diarist is a command-line program and a small Python package. It has no
daemon, service, account or network access. Each command opens the vault,
does one thing under a lock, and exits. This document describes how, for
version 2.0.0.

## Modules

| Module | Owns |
| --- | --- |
| `cli` | Argument parsing, command dispatch, exit codes, and turning every failure into one safe error line. |
| `output` | UTF-8 JSON on standard output and escaped messages on standard error. |
| `errors` | The typed error hierarchy (`DiaristError` and subclasses) and safe descriptions of OS errors. |
| `validation` | Input and stored-value validation, timestamps, path rules. |
| `models` | `Memory` and `ProjectState` and their JSON form. |
| `crypto` | Key files, HKDF subkeys, Fernet payload encryption, search tokens. |
| `fs` | Every file and directory operation: owner-only creation, atomic replacement, fsync, link checks, `.gitignore`. |
| `_winsec` | Windows access-control lists (owner-only DACLs) through `ctypes`. |
| `locking` | The vault lock (`flock` on POSIX, `LockFileEx` on Windows). |
| `db` | Every SQLite connection: configuration, transactions, error translation, always closed. |
| `schema` | Internal schema versions, layout, and checks that a database has a layout Diarist created. |
| `vault` | The state machine: paths, sessions, key resolution, recovery, migration, initialization, queries. |
| `legacy` | Recovery from what interrupted Agent-Vault 1.0.0 commands left behind. |
| `archive` | The backup archive format and the size contract shared by backup and restore. |
| `lifecycle` | `status`, `verify`/`--repair`, `migrate`, `backup`, `restore`, `rotate-key`, `forget`. |
| `storage` | The persistence API names kept from 1.0.0 (`initialize`, `add_memory`, `fetch_state`, ...). |
| `gitguard` | Asking Git whether vault files are tracked or a backup would be picked up. |

## On disk

```text
<project>/.diarist/
├── .gitignore           "*": Git ignores the whole directory
├── .operation.lock      the vault lock (contents unused)
├── context.db           SQLite, internal schema 2.0, rollback journal
├── context.key          32-byte master key, URL-safe base64 (Fernet format)
├── context.key.pending  only between the steps of a key switch
└── backups/             automatic backups (pre-migration, pre-restore)
```

Directories are owner-only (POSIX `0700`, files `0600`; on Windows a protected
DACL granting full control to `OWNER RIGHTS` only). Files Diarist writes
itself (keys, archives, extracted members) are created exclusively and
owner-only from the start (POSIX: `O_EXCL` with mode `0600`; Windows:
`CreateFileW`/`CreateDirectoryW` with the protected DACL, not shared). Files
SQLite creates (the database, its journal, snapshots) and copied files are
created inside owner-only directories and restricted afterwards. Key files are
read through the open descriptor so they cannot be swapped between the check
and the read. Links (symlinks, Windows junctions) are refused for every vault
path. Temporary directories are deleted without ever following a link, even
one swapped in while the deletion runs: on Linux and macOS every step goes
through an open directory descriptor (`O_NOFOLLOW`); on Windows each directory
is held open, without delete sharing, while it is emptied, so it cannot be
renamed or replaced by a junction, and a link found inside is removed, never
entered.

### Database (internal schema 2.0)

| Table | Content | Plaintext |
| --- | --- | --- |
| `metadata` | `schema_version` (`2.0`), `key_id` (fingerprint of the key the database needs) | yes |
| `schema_migrations` | applied versions and times | yes |
| `project` | project id, name, path, creation time | yes |
| `memories` | `id`, `created_at`, `sort_key` (UTC, fixed width), `kind_token`, `payload` | id and times only |
| `memory_tags` | `memory_id`, `tag_token` | id only |

`payload` is the whole memory as canonical JSON, encrypted with Fernet. Kind and
tag tokens are `HMAC-SHA-256(index_key, domain || 0x00 || NFC(value))` with
domain `kind` or `tag`. Every connection sets `foreign_keys`, `secure_delete`,
`synchronous = EXTRA` (the directory is synced after the journal is deleted, which is the commit), `trusted_schema = OFF` and `cell_size_check`
(`fullfsync` on macOS). Readers' connections are `query_only`.

### Keys

`context.key` holds the master key. HKDF-SHA-256 (salt `agent-vault/schema-2`)
derives the payload key (`payload-encryption`), the token key (`search-index`)
and the fingerprint (`key-id`, first 16 bytes). The master key is never used
directly in schema 2.0.

## The lock protocol

Every command opens the vault through `vault.open_vault`, which takes
`.diarist/.operation.lock`:

- readers (`fetch`, `status`, `verify`, `backup`) take a shared lock and open
  the database `query_only` (SQLite may still roll back a hot journal or
  checkpoint a 1.0.0 WAL file when a reader opens or closes it; the content
  does not change);
- writers (`record`, `forget`, `migrate`, `rotate-key`, `restore --force`,
  `verify --repair`) take the exclusive lock;
- waiting is bounded by `DIARIST_LOCK_TIMEOUT` (default 30 s), polling with
  non-blocking attempts;
- after acquiring, the holder checks that the locked file is still the file at
  the lock path (device and inode), and retries if it was replaced;
- a shared lock is never upgraded: a reader that finds 1.0.0 leftovers releases
  its lock, recovers under the exclusive lock, then takes a new shared lock and
  re-reads the state;
- recovery and migration run only under the exclusive lock.

On POSIX the lock is `flock` on the same file 1.0.0 used, so a 1.0.0 writer and
a 1.1 process exclude each other. The vault directory is created once by an
atomic rename and never replaced, so the lock file is stable.

### Renaming the vault directory

A command selects the live directory once per operation. If both names exist,
it stops before opening the key, database or lock. `migrate-name` takes the
exclusive operation lock, verifies every row and index with a read-only
session, and closes SQLite before renaming the whole directory. The system
call refuses an existing destination. The command flushes the parent and
verifies the vault again under the same lock. Either visible name describes a
complete vault after interruption. Repeating the command verifies the result.

On Windows the command opens the same lock via a hard link in a private,
Git-ignored temporary directory outside the vault. This lets Windows move the
directory while the lock remains held. Filesystems without the required
hard-link or exclusive-rename support report an error and retain the source.
Stop 1.0.0 readers before renaming because that release did not lock reads.

## Changing state

**Memories.** `record` and `forget` are single SQLite transactions
(`BEGIN IMMEDIATE` ... `COMMIT`) under the exclusive lock.

**Keys: one atomic switch.** `rotate-key` and `restore --force` change which key
the database needs:

1. write the new key to `context.key.pending` (new file, fsync, rename, fsync
   the directory);
2. switch: `rotate-key` re-encrypts every payload, recomputes every token and
   updates `metadata.key_id` in **one transaction**; `restore` replaces
   `context.db` with the fully verified staged database in **one rename**
   (after making sure no journal or WAL file of the old database remains);
3. rename `context.key.pending` over `context.key`.

States and recovery (`vault.finalize_pending_key`, run by every writer):

| State | Database needs | Key files | Recovery |
| --- | --- | --- | --- |
| before 1 | old key | `context.key` = old | none |
| between 1 and 2 | old key | old in `context.key`, new in `.pending` | delete `.pending` |
| between 2 and 3 | new key | old in `context.key`, new in `.pending` | rename `.pending` over `context.key` |
| after 3 | new key | `context.key` = new | none |

Readers resolve the key by fingerprint, so they read both middle states
correctly. If no key file matches the fingerprint, nothing is changed and the
command fails. Temporary files and staging directories that no state refers to
are deleted by the next writer.

**New vaults.** `init` and `restore` into a new directory build a complete vault
in `.diarist.tmp-<random>` (Git-ignored from its first file) and rename it to
`.diarist` in one step.

**Migration from 1.x.** Writers migrate under the exclusive lock: every 1.x
payload is decrypted and checked first; a verified backup is written to
`backups/pre-migration-<version>-<time>.zip`; then one transaction rebuilds
`memories` with re-encrypted payloads and new tokens, recreates the index
tables and records `key_id` and `schema_version = 2.0`. The journal mode is
switched from WAL to the rollback journal before that transaction. Readers
never migrate; they read 1.x vaults with the 1.x scheme and filter by
decrypting. A 1.0.0 command switches any database it opens to WAL before it
reads the version and refuses a 2.0 vault, so recovery (exclusive lock) also
switches a 2.0 database found in WAL mode back to the rollback journal.

**1.0.0 leftovers** (`legacy`). For `.rotation-*` directories, every database
and key in the live vault and the leftover are paired and probed on scratch
copies (integrity check, layout, every payload decrypted). The live pair stays
if it contains every memory any verified pair contains; otherwise the verified
pair that does is installed. Disagreement or no verified pair stops recovery
with every file kept. For `.agentvault.previous-*` after an interrupted 1.0.0
restore, `verify --repair` verifies the moved-aside vault and renames it back.

## Backups

`archive` defines one contract for writer and reader: exactly `manifest.json`,
`context.db` and `context.key`; regular, unencrypted, STORED or DEFLATE members;
at most 64 KiB, 4 GiB and 1 KiB; declared size at most 1000 times the compressed
size; total size bounded. `backup` takes a shared lock, verifies every memory,
snapshots the database with SQLite's backup API, writes the ZIP inside a
private, Git-ignored temporary directory next to the destination, re-reads it
with the restore-side checks
(including CRC-32 and SHA-256 of every member), and renames it into place.
`restore` streams members into a private staging directory, checks digests
against the manifest, decrypts every memory, upgrades 1.x copies, sets the
project path, and then installs it (new directory: one rename; existing vault:
the key switch above, after saving the replaced vault in `backups/`).

## Errors and output

All expected failures are `DiaristError` subclasses whose messages are safe
to print. SQLite errors are translated in `db`, OS errors in `fs`/`errors`. The
CLI prints one line per failure and exits 1 (2 for usage, 130 for Ctrl+C); an
unexpected exception prints only its type unless `DIARIST_DEBUG` is set.
JSON output is written as UTF-8 bytes with terminal-active characters escaped.

## Tests

| File | Covers |
| --- | --- |
| `test_recovery_protocol.py` | Lock discipline and 1.0.0 crash leftovers, driven through the CLI. |
| `test_crash_safety.py` | Kills a real CLI process at every crash point of every mutating command, and separately interrupts it there with Ctrl+C (`KeyboardInterrupt`), which runs every exception handler. |
| `test_restore_safety.py` | Restore decides everything on the staged copy; 1.0.0 leftovers of a replaced vault are never applied. |
| `test_stress.py` | Many processes on one vault; restore racing readers. |
| `test_properties.py`, `test_fuzz.py` | Hypothesis properties; damaged databases, journals and archives. |
| `test_archive_contract.py`, `test_git_and_destinations.py`, `test_search_index.py`, `test_integrity_and_forget.py` | Backup limits and streaming; Git and destination rules; index integrity and key separation; row identity and `forget`. |
| `test_windows_acl.py` | Windows only: private files and directories are owner-only from the moment they are created. |
| `test_storage.py`, `test_lifecycle.py`, `test_cli.py`, `test_crypto.py`, `test_validation.py`, `test_branches.py` | Unit and integration behavior and every error path. |

`tests/fixtures/v1.0.0` holds vaults, an archive and crash leftovers produced by
the unmodified 1.0.0 release (`make_v1_0_0_fixtures.py`, with provenance).
Coverage is measured across subprocesses and gated at 98% per platform; lines
that only run on one platform carry `windows-only`, `posix-only` or
`darwin-only` pragmas, which are excluded only on the other platforms.
