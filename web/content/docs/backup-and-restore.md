# Backup and restore

## What a backup contains

`agent-vault backup ARCHIVE --path PROJECT` writes a ZIP archive with exactly
three files:

| File | Content |
| --- | --- |
| `manifest.json` | Format version, creation time, project id, internal schema version, memory count, SHA-256 digests and size of the database and key, and the key fingerprint. |
| `context.db` | A consistent snapshot of the database, taken with SQLite's online backup API. Memory payloads inside it are encrypted. |
| `context.key` | The key. Without it the database cannot be decrypted. |

**An archive contains the key, so anyone who has the archive can read every
memory in it.** Store archives as you would store the key: outside the project,
outside any Git repository, readable only by you. `backup` warns when it
writes an archive inside a Git work tree where it is not ignored.

## How backup works

1. The vault is opened with a shared lock: other readers continue, writers wait.
2. Every memory is decrypted and checked, and the search index is verified
   (for a vault still in the 1.0.0 format, a stale index is reported as a
   warning: 1.1 does not use it, and repairing it would upgrade the vault).
3. The snapshot and the archive are written into private temporary
   directories next to the destination. They ignore themselves in Git, so an
   interrupted backup never leaves the key where `git add` would pick it up.
4. The finished archive is read back with exactly the checks `restore` applies
   (names, sizes, compression, CRC-32 and SHA-256 of every member). Only then
   is it renamed over the destination.

A backup that `restore` would refuse is never published. If a backup is
interrupted, no partial archive appears at the destination (one killed just as
it publishes leaves a complete, verified archive); the next backup to the same
destination removes the temporary directories the interrupted one left, even
if it then refuses to replace the archive (after ten minutes, so a backup still
running is not disturbed). Only
names a backup creates are removed (on Windows and macOS, where file names
ignore letter case, in any letter case). On a destination that does not support file
locks (some network file systems), a running backup cannot be told from an
interrupted one, so these directories are left in place: they ignore
themselves in Git, but they hold a copy of the key, so delete them yourself
when no backup is running (`.<archive name>.<hex>.tmp` and
`.<archive name>.snapshot-<hex>`). What an interrupted 1.0.0 backup left is
described in [Recovery](recovery.md).

Refused destinations: anything inside a `.agentvault` directory, in any project,
or inside the folders an interrupted command leaves beside one
(`.agentvault.tmp-*`, `.agentvault.previous-*`, `.agentvault.restore-*`),
whatever the spelling (relative paths, `..`, symlinked routes, case variants);
anything inside another project's vault directory seen under another name
(through a bind mount or share; it is recognized by its database, key and lock
file); a vault file name (`context.db`, `context.key`, ..., in any letter case)
in any folder that holds a database and a key, such as an extracted backup; and
a destination file that has other hard links. Existing archives are only
replaced with `--force`, and two backups to the same new path never replace
each other's archive without it. The exception is a file system without hard
links (FAT, exFAT, some FUSE and network file systems): there the check for an
existing archive and the move into place are separate steps, as in 1.0.0, so
an archive that appears between them can be replaced.

## Limits

The same limits apply when writing and when reading:

| Member | Limit |
| --- | --- |
| `context.db` | 4 GiB |
| `context.key` | 1 KiB |
| `manifest.json` | 64 KiB |

Members must be stored or DEFLATE-compressed, unencrypted regular files. A
member whose declared size is more than 1000 times its compressed size is
refused; `backup` stores the database uncompressed if compressing it would
cross that ratio. Members are streamed in 1 MiB chunks, so memory use does not
grow with the archive. Free disk space is checked before writing or extracting.

## Restore into a new directory

```bash
agent-vault restore ~/agent-vault-backups/checkout-service.zip --path recovered
agent-vault verify recovered
```

The archive is extracted into a private temporary directory, every member is
checked against the manifest, every memory is decrypted, and the copy is
upgraded to the current format if it came from 1.0.0. The search index and sort
keys are recomputed from the decrypted memories, and every check `verify` makes
runs on the copy. Only then is the directory renamed to `.agentvault`, in one
step. If anything fails, nothing in the project changes. The stored project
path is set to the new location.

## Restore over an existing vault

```bash
agent-vault restore backup.zip --path . --force
```

With `--force`, the archive is staged and verified completely first. Then:

1. The vault being replaced is saved as a verified backup in
   `.agentvault/backups/pre-restore-<time>.zip`; if it cannot be verified
   (because it is damaged), its raw files are copied to
   `.agentvault/backups/pre-restore-unverified-<time>-<id>/` instead.
   Leftovers of an interrupted Agent-Vault 1.0.0 key rotation in the vault being
   replaced are moved to `.agentvault/backups/pre-restore-1.0.0-rotation-<time>-<id>/`.
2. The archive's key is written to `context.key.pending`.
3. The database is replaced in one atomic rename.
4. `context.key.pending` is renamed to `context.key`.

At every moment the vault is either the old one or the new one; see
[Recovery](recovery.md). The output names the saved copy of the replaced vault
as `previous_vault_backup`, and moved 1.0.0 leftovers as
`previous_vault_leftovers`.

## Automatic backups

Agent-Vault writes backups on its own in two cases, into
`.agentvault/backups/`: before migrating a 1.0.0 vault to the current format
(`pre-migration-<1.0 or 1.1>-<time>.zip`) and before `restore --force` replaces a vault
(`pre-restore-<time>.zip`). They are never deleted automatically. `status`
lists them, `verify` reminds you they exist, and `forget` names the ones that
may still contain the memory it removed. Delete them when you no longer need
them; they contain the key.

## Archives from Agent-Vault 1.0.0

Archives written by 1.0.0 (manifest format version `1`) restore normally,
including ones with a database larger than 100 MiB, which 1.0.0 itself could
write but not restore. The restored copy is upgraded to the current format.
