# Changelog

All notable changes to Diarist are documented here.

## [2.0.0] - Unreleased

Agent-Vault is now Diarist. The Python distribution, module and CLI are named
`diarist`. New vaults live in `.diarist`. Existing vaults and backup archives
from 1.0.0 and 1.1.0 retain their encryption and database formats.

1. Stop the old clients, including 1.0.0 readers, and install Diarist for each client.
2. Run `diarist verify PATH`. To keep a separate backup, use
   `diarist backup PRIVATE_ARCHIVE --path PATH` with a fresh destination.
3. Run `diarist migrate-name PATH`. The exclusive vault lock covers verification,
   the atomic directory move, and verification at the new name. If interrupted,
   repeat the command. If both directories exist, preserve them in separate
   project directories and verify each before choosing which one to use.
4. Update integrations to call `diarist` and set `DIARIST_LOCK_TIMEOUT` or
   `DIARIST_DEBUG` as needed. The old `agent-vault` command warns on stderr.
   The old `AGENT_VAULT_*` variables work when their new equivalents are unset.
5. Restore a 1.x archive with `diarist restore ARCHIVE --path NEW_PROJECT`.
   Folder renaming is independent of the existing `diarist migrate` schema upgrade.

## [1.1.0] - 2026-12-06

This release makes a vault safe to share between concurrent agents and safe to
interrupt, keeps keys out of Git, and fixes data-loss and key-exposure defects
in 1.0.0. The public JSON envelope stays at `1.0`. The internal database schema
moves to `2.0`; see "Upgrading" below.

### Upgrading from 1.0.0

- Vaults and backup archives made by 1.0.0 keep working. Reading a 1.0.0 vault
  does not upgrade it or change its memories. `agent-vault migrate`, or the first `record`,
  `rotate-key` or `verify --repair`, upgrades it to internal schema 2.0 in one transaction, after writing a verified backup to
  `.agentvault/backups/pre-migration-<1.0 or 1.1>-<time>.zip`.
- Agent-Vault 1.0.0 cannot open an upgraded vault ("Database schema version
  2.0 is newer than this release"; its `verify` says "Unsupported database
  schema version: 2.0"). Upgrade every agent that shares a vault, and stop
  1.0.0 agents before upgrading: 1.0.0 readers do not take the lock. A 1.0.0
  command that refuses an upgraded vault still switches its database to
  SQLite's write-ahead log; the next 1.1 write switches it back.
- If 1.0.0 was ever used in a Git repository, check whether the vault was
  committed (`git log --all --oneline -- .agentvault`). If it was, the key and
  the memories in those commits are readable by anyone with the history;
  `rotate-key` protects only memories written afterwards. See the security
  model for the steps.
- Leftovers of interrupted 1.0.0 `rotate-key` runs are recovered automatically
  the next time the vault is opened; an interrupted 1.0.0 `restore --force` is
  reported and put back with `agent-vault verify --repair`.

### Fixed

- A command run while `rotate-key` was in progress, or after a crashed
  rotation, could replace the live database with an incomplete copy. Every
  command now takes the vault lock (shared for reads, exclusive for writes,
  with a timeout), recovery runs only under the exclusive lock, and key changes
  use one atomic switch recorded in the database. Leftovers from 1.0.0 are
  recovered only from copies that fully verify; if copies disagree, nothing is
  changed.
- An empty or unreadable rotation journal no longer blocks the vault.
- An interrupted `restore --force` could leave the vault only in a
  `.agentvault.previous-*` directory, after which `init` created a new empty
  vault. Restore now stages and verifies everything, saves the replaced vault
  in `.agentvault/backups/`, and switches in one step; leftovers from 1.0.0 are
  detected, `init` refuses to run over them, and `verify --repair` restores them.
- Reads no longer run a schema migration, and nothing deletes SQLite sidecar
  files while another connection may use them.
- `init` did not keep `.agentvault/` (key, database, lock) out of Git. Vaults
  now contain a `.gitignore` that ignores everything, added to existing vaults
  on first use, and commands warn when Git already tracks vault files.
- `backup` could overwrite the vault's own key. Destinations inside any vault
  directory, under any spelling, and files with other hard links are refused.
- `backup` could write archives that `restore` rejected (databases over
  100 MiB). Both now share one contract (4 GiB database member), backup re-reads
  each archive with the restore checks before publishing it, and members are
  streamed instead of read into memory.
- Text with invalid Unicode (from input that is not UTF-8) was stored and then
  broke every later `fetch` under strict UTF-8 output. Such input is refused,
  output is always UTF-8, and memories already stored by 1.0.0 print as JSON
  escapes and can be removed with `forget`.
- `verify` reported "ok" when the kind/tag index was damaged, and when a row's
  id had been changed. It now checks the index against the decrypted memories
  and each row against the identifier sealed in its payload; `verify --repair`
  rebuilds the index.
- After a 1.0.0 `rotate-key`, `fetch --kind` and `fetch --tag` returned nothing
  because the search tokens kept the old key. Such vaults are read correctly
  and the index is rebuilt on upgrade.
- The encryption key was also used as the HMAC key for search tokens, and the
  kind `fact` and the tag `fact` produced the same token. Schema 2.0 derives
  separate subkeys with HKDF and separates the token domains.
- `fetch` reported the original project path after a restore into another
  directory; it now reports the vault's actual location.
- SQLite connections were never closed. Every connection is now closed, and
  the test suite fails on any `ResourceWarning`.
- Very large `--limit`/`--offset` values, encrypted or unusual archives and
  damaged rotation journals produced tracebacks (and, for archives, left a
  staging directory). They now produce one error line and exit 1 or 2.
- Memories with timestamps in different UTC offsets were ordered by spelling
  rather than by time; Python 3.10 refused timestamps that later versions
  accept.
- `rotate-key` left ciphertext under the old key in the database file's free
  space; SQLite `secure_delete` now overwrites it.
- Windows: the package could not be imported (it required `fcntl`). Windows is
  now supported, with `LockFileEx` locking and owner-only access-control lists.
- Restores into `/tmp` and other system-symlinked directories (macOS) were
  refused; only symlinks owned by other accounts are refused now.
- `init` in a directory whose name held control characters or more than 200
  characters created a vault that no later command could open, and a directory
  name that is not valid UTF-8 caused an internal error. The default project
  name now replaces such characters and is cut to 200 characters; a path that is
  not valid UTF-8 is refused with a clear message; vaults that 1.0.0 created
  this way open again.
- Documentation named files and errors that did not exist and omitted
  `--offset`.

### Fixed during the 1.1.0 review

These were found by independent reviews of the new code before release.

- A power loss right after `record` or `forget` reported success could undo the
  change: the journal's deletion (the commit) is now synced to disk
  (`synchronous = EXTRA`).
- `forget` works on a vault still in the 1.0.0 format that holds a memory that
  no longer decrypts, which used to block every command.
- Leftovers of a 1.0.0 restore next to an existing vault are made Git-ignored
  and moved into `backups/` by `verify --repair`.
- The upgrade from 1.0.0 builds every table from the current definitions and
  checks the result before it commits; schema 2.0 databases must match those
  definitions exactly, so a crafted archive cannot bring its own constraints.
- `verify --repair` no longer removes a temporary vault directory that a slow
  `init` or restore is still building, and the next write removes what a killed
  automatic backup left in `backups/` (it holds the key).
- Ctrl+C while a backup archive is being written is reported as an interrupt;
  its message no longer claims that nothing changed.
- Reading works on a read-only file system for vaults in the current format,
  using a read-only lock file. A vault without a lock file yet, or a
  1.0.0-format vault that SQLite cannot open read-only, is refused there with a
  message saying to open it once where it is writable.
- Error messages escape newlines and tabs, and suggested repair commands quote
  the path.
- A `..` after a symlink no longer skips the check of who owns that symlink.
- Timestamps before year 1000 or at the edges of the supported range no longer
  break the order of memories or make a vault unreadable.
- `restore` refuses an archive with more than three members, or a large
  directory, before parsing it, reading the archive's end records exactly as
  Python's `zipfile` does and from the same open file.
- A `restore` that succeeded is no longer reported as failed when another agent
  writes to the restored vault at once; every check runs before the switch.
- Saved directories in `backups/` (a replaced vault that could not be verified,
  moved 1.0.0 leftovers) are listed by `status`, `verify` and `forget`.
- A killed `backup` leaves its unfinished archive inside a directory that Git
  ignores, not as a file `git add` would pick up.
- Suggested repair commands on Windows quote the path for both cmd.exe and
  PowerShell, or leave it out when no quoting is safe.
- New timestamps are parsed the same way on Python 3.10 and later versions.
- The parent-directory link check follows links the way the system does.
- A 1.0.0-format vault whose search index 1.0.0 left stale can still be backed
  up before it is upgraded; the stale index is reported as a warning.
- Deleting a temporary directory removes its `.gitignore` last, so an
  interruption never leaves a key or a database copy visible to Git.
- A backup can no longer replace another vault's database or key reached
  under another name (a bind mount or network share).
- Two backups to the same path no longer remove each other's working
  directories: directories in use are locked, and only stale, unlocked ones
  are removed.
- Timestamps must use ASCII digits.
- Deleting temporary directories never follows a link, even one that appears
  while the deletion runs, and very deep trees are refused instead of crashing
  the command.
- A backup whose working directory could not be removed afterwards (or whose
  destination does not support file locks) is no longer reported as failed.
- The backup destination check no longer refuses ordinary folders, such as one
  holding an extracted backup; it refuses replacing a vault file instead.
- `status`, `init` and `restore` also make 1.0.0 restore leftovers Git-ignored.
- `--limit` and `--offset` accept ASCII digits only.
- On Windows, deleting a temporary directory holds each directory open while it
  is emptied, so a junction swapped in meanwhile is never entered (Linux and
  macOS already used open directory descriptors).
- Backup cleanup removes only the exact names a backup creates; before, a
  folder of yours with a similar name next to the archive could be deleted.
- Vault file names are refused as backup destinations in any letter case, and
  nothing is written inside another vault directory seen under another name.
- Two backups to the same new path no longer replace each other's archive
  without `--force`, on file systems with hard links (elsewhere the check and
  the move are still separate steps).
- A backup working directory whose lock is busy is never used unlocked.
- A folder beside the archive with a backup workspace's name that you cannot
  open (another account's, in a shared folder) no longer makes `backup` fail,
  and a forced backup no longer refuses an archive whose temporary hard link
  another backup removes while it checks.
- A refused backup (for example, of a folder that is not a vault) no longer
  creates the destination's folders first, as in 1.0.0.
- `backup` removes the temporary archive an interrupted 1.0.0 backup left
  beside the archive (once it is ten minutes old) and warns about the
  `agent-vault-backup-*` working folder it left, which can hold the key.
- `restore --force` is reported as done when it is done, even if removing its
  staging copy fails afterwards; a cleanup error no longer hides why a restore
  failed; a migration with a verified backup is not failed by a cleanup error.
  Leftovers are inside the vault directory and the next writer removes them.
- Search tokens are computed with the `cryptography` package's HMAC (same
  values as before).
- Windows: a vault or a backup destination on a network share
  (`\\server\share\...`) failed with "unavailable or corrupted"; SQLite
  refused the server name in the database URI.
- A vault that a 1.0.0 command had opened (and switched to SQLite's
  write-ahead log before refusing it) could no longer be read from read-only
  storage, and no later write switched it back. The next write now does.
- The warning about vault files that Git tracks now suggests a `git rm --cached`
  command naming exactly those files (it named `.agentvault` even for a tracked
  `.agentvault.zip` backup), and no longer flags unrelated names such as
  `.agentvaultrc`.
- On Windows and macOS, `backup` finds what an interrupted backup to the same
  file left even when the path was typed in another letter case (it holds the
  key), and a forced backup no longer refuses the archive because of such a
  leftover's hard link.
- A backup may be named `.agentvault.zip` or written to a folder such as
  `.agentvault.old`, as in 1.0.0; only `.agentvault` and the folders an
  interrupted command leaves beside it (`.agentvault.tmp-*`,
  `.agentvault.previous-*`, `.agentvault.restore-*`) are refused.

### Added

- `agent-vault forget ID` deletes one memory and its index entries, overwriting
  the freed space in the database file. It reports automatic backups that may
  still contain the memory.
- `agent-vault verify --repair`.
- `status` reports interrupted operations, automatic backups, a pending key
  switch, whether migration is needed, and vault files tracked by Git.
- Internal schema 2.0: derived subkeys, key fingerprint, chronological sort
  key, rollback journal.
- Environment variable `AGENT_VAULT_LOCK_TIMEOUT`; `AGENT_VAULT_DEBUG` for
  tracebacks of unexpected internal errors.
- Exit code 130 for Ctrl+C. Each change to the vault is atomic, so an interrupted
  command leaves it consistent, though possibly with only some of the command's
  steps done (for example an upgrade).
- `py.typed`; the version is defined once, in `agent_vault.__version__`.
- Tests that kill a real process at every crash point of every mutating
  command, multiprocess stress tests, Hypothesis property tests, fuzzing of
  damaged databases, journals and archives, and fixtures produced by the
  unmodified 1.0.0 release.
- CI on Linux, macOS and Windows for Python 3.10 to 3.14, actions pinned to
  commit SHAs, and a clean-install smoke test of the built wheel on each system.
- A website generated from these documents.

### Changed

- An invalid `--limit` or `--offset` is now malformed usage (exit code 2).
- `restore` recomputes the search index and sort keys from the decrypted
  memories and runs every `verify` check on the staged copy before it replaces
  anything. Leftovers of an interrupted 1.0.0 key rotation in the vault being
  replaced are kept in `.agentvault/backups/` instead of being applied later.
- Git is run only from absolute `PATH` entries, never from the current
  directory.
- Internal schema 2.0 uses SQLite's rollback journal instead of WAL, so a vault
  is a single database file between commands.

## [1.0.0] - 2026-09-09

This release promoted Agent-Vault from alpha and described it as a production-ready local component. It was not: 1.1.0 fixes serious defects found in it since, among them commands that could replace the database with an incomplete copy during or after a key rotation, and vault keys that `git add` could commit. The public JSON envelope remains compatible at version `1.0`; the internal SQLite schema is version `1.1`.

### Added

- `status`, `verify`, `migrate`, `backup`, `restore`, and `rotate-key` lifecycle commands.
- Transactional initialization with temporary-directory cleanup and duplicate-initialization protection.
- Authenticated Fernet encryption for complete memory payloads, with restrictive key and storage permissions.
- Keyed HMAC metadata tokens for private kind and tag filtering without plaintext metadata indexes.
- Secure `--stdin` and `--file` recording modes for avoiding shell-history and process-argument exposure.
- Path, symlink, archive-member, timestamp, metadata, content, tag, source, sensitivity, and schema validation.
- SQLite WAL mode, busy timeouts, foreign keys, explicit transaction boundaries, schema upgrades, and corruption checks.
- Atomic backup/restore workflows and transactional key rotation with rollback of updated payloads on key replacement failure.
- Strict mypy configuration, 98% coverage enforcement (this entry originally said 95%; the configured gate was 98%), Python 3.10–3.13 CI matrix, wheel/sdist build validation, and dependency auditing.
- Expanded unit, integration, subprocess, security, corruption, migration, recovery, and packaging-entrypoint tests.

### Changed

- Operational errors now return safe concise messages without tracebacks; malformed usage is separated with exit code `2`.
- Documentation now reflects the actual CLI, public schema, internal migration behavior, threat model, backup requirements, limitations, and release process.
- CI workflow is located at `.github/workflows/ci.yml` with least-privilege read-only repository permissions.

### Security notes

Backup archives include `context.key` because the database cannot be recovered without it. Treat backups as secrets and verify restored repositories before deleting the source. Agent-Vault remains a single-user local component and does not provide remote synchronization, multi-user access control, or cloud key escrow.

## [0.1.0] - 2026-08-16

### Added

- Initial local project initialization under `.agentvault/`.
- Encrypted SQLite-backed memory recording for decisions, facts, constraints, todos, and notes.
- Versioned JSON project-state retrieval with kind, tag, and limit filters.
- Initial interoperability schema and architecture documentation.
