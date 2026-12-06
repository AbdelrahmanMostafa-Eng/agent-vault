# Recovery

This page describes what Agent-Vault guarantees when a command is interrupted
(killed, Ctrl+C) or runs at the same time as another command, and what to do
when something is left behind.

## The guarantee

After any interruption, the vault is either exactly as it was before the
command or exactly as the command would have left it. Every memory that a
`record` command acknowledged (by printing its JSON) is kept. Nothing needs to
be repaired by hand: the next command that changes the vault finishes or
discards whatever the interrupted one left inside it. The one exception is an
interrupted `backup`: its private, Git-ignored temporary directories next to
the archive (they hold a copy of the key) are removed by the next backup to
the same path once they are ten minutes old, or you can delete them. On a
destination without file locks they are never removed automatically; see
[Backup and restore](backup-and-restore.md).

The test suite checks this by killing a real `agent-vault` process, and
separately interrupting it with Ctrl+C, at every named step where a change
becomes durable (including just before and just after each SQLite commit) for
`init`, `record`, `forget`, `migrate`, `rotate-key`, `backup`, `restore` and
`verify --repair`, and then checking the vault. Clean-up steps between those
points (deleting temporary files) are covered by targeted tests instead.

For power loss, Agent-Vault flushes each file and directory change to disk
(`fsync`; `F_FULLFSYNC` on macOS; SQLite with `synchronous = EXTRA`, which also
syncs the directory after the journal is deleted) before any step that depends
on it, so the same guarantee holds as long as the storage
device and file system honor flush requests. The tests simulate killed
processes, not power cuts. On Windows, directory changes are not flushed
separately (Windows cannot open a directory for flushing; NTFS journals them).

## How it works

**One lock.** Every command takes the lock file `.agentvault/.operation.lock`:
reading commands (`fetch`, `status`, `verify`, `backup`) share it, changing
commands (`record`, `forget`, `migrate`, `rotate-key`, `restore --force`,
`verify --repair`) take it alone. A command waits up to
`AGENT_VAULT_LOCK_TIMEOUT` seconds (default 30), then fails with "Agent-Vault
is busy". Reading commands never change memories or the database format. They
may add a missing `.gitignore` to the vault directory (under the shared lock)
and to 1.0.0 restore leftovers next to it, and recover the 1.0.0 leftovers
described below under the exclusive lock. And when a process was interrupted in the middle of a
transaction, SQLite itself rolls the transaction back (or, for a 1.0.0 vault in
WAL mode, folds committed changes into the database file) the next time any
command opens the database, a reader included: that changes the file's bytes,
not what it contains. The lock is the same one Agent-Vault 1.0.0 used, so a 1.0.0
writer and a 1.1 process on the same vault exclude each other too. (1.0.0's own
readers did not take the lock; stop old agents before upgrading.)

**Transactions.** Each change to memories is one SQLite transaction with full
synchronization, using a rollback journal: it is either committed and on disk,
or rolled back the next time the database is opened.

**One atomic switch for keys.** The database records the fingerprint of the
key it needs. `rotate-key` and `restore --force` change both the key and the
database, so they:

1. write the new key to `.agentvault/context.key.pending` and flush it;
2. switch the database in one step (`rotate-key`: one transaction that
   re-encrypts every memory and records the new fingerprint; `restore`: one
   rename of the verified database file);
3. rename `context.key.pending` to `context.key`.

Interrupted before step 2, the database still needs the old key, which is still
in `context.key`; the pending file is unused and the next changing command
deletes it. Interrupted after step 2, the database needs the new key, which is
in `context.key.pending`; readers find it there, and the next changing command
finishes the rename. No journal is trusted and nothing is guessed: if neither
key file matches the database, the command stops and changes nothing.

**New vaults appear in one step.** `init` and `restore` into a new directory
build the vault in a private `.agentvault.tmp-*` directory and rename it to
`.agentvault` only when it is complete. An interrupted run can leave the
temporary directory (Git-ignored, never holding the only copy of anything);
`status` lists it under `incomplete_initializations`, and `verify --repair`
removes it once it is ten minutes old.

## `verify --repair`

`agent-vault verify --repair PATH` is the one explicit repair command. It:

- puts back a vault that an interrupted Agent-Vault 1.0.0 `restore --force`
  moved to `.agentvault.previous-*` (see below);
- resolves leftovers of an interrupted Agent-Vault 1.0.0 `rotate-key`;
- finishes a pending key switch;
- migrates a 1.0.0 vault to the current format, after an automatic backup;
- rebuilds the kind and tag search index from the encrypted memories;
- restricts the vault directory, database and key to their owner, and tells
  you if the key had been readable by others (consider `rotate-key` then);
- removes `.agentvault.tmp-*` directories that an interrupted `init` or
  restore left (only once they are ten minutes old and no running command holds
  them).

It reports what it did in the `repaired` list, then runs a full `verify`.

It does not invent data. A memory whose ciphertext fails authentication, or
whose row was changed so that it no longer matches the identifier sealed inside
its encrypted payload, is reported, not repaired: restore it from a backup, or
remove it with `agent-vault forget ID`. `forget` works on a vault still in the
1.0.0 format without upgrading it first, because the upgrade refuses while any
memory fails to decrypt.

## Leftovers from Agent-Vault 1.0.0

Agent-Vault 1.0.0 could leave three kinds of debris when interrupted, and could
make it worse when the next command ran at the wrong moment.

**`.agentvault/.rotation-*` directories** (interrupted `rotate-key`). They are
handled automatically, under the exclusive lock, by the first command that
opens the vault. The journal inside is ignored. Every database and key in the
live vault and in the leftover directory is tried in pairs, each on a scratch
copy; a pair counts only if SQLite's integrity check passes and every memory
decrypts. The live pair is kept if it contains every memory found in any
verified copy; otherwise the verified copy that contains all of them is
installed. If verified copies disagree (each has a memory the other lacks), or
none verifies, nothing is changed and the command fails with a message that
names the directory. All files are kept for you to inspect. `restore --force`
over such a vault replaces it anyway, as asked, and moves the leftovers into
`.agentvault/backups/`. Leftovers found next to a database already in the 1.1
format cannot belong to it (1.0.0 cannot open that format), so they are moved
into `.agentvault/backups/` with a warning, never applied.

**`.agentvault.previous-*` and `.agentvault.restore-*` next to a missing
`.agentvault`** (interrupted `restore --force`: the old vault was moved aside
before the new one was installed). Agent-Vault 1.1 does not mistake this for an
empty project: `status` lists it under `interrupted_restore`, `init` refuses to
create a new vault over it, and other commands point you to the repair:

```bash
agent-vault verify --repair .
```

That verifies the moved-aside vault and renames it back to `.agentvault`. If
only the staged restore copy verifies, that copy is installed instead. Other
leftover directories are kept and made Git-ignored; delete them when you no
longer need them (they contain a key).

**The same directories next to an existing `.agentvault`** (1.0.0 was killed
after installing the new vault and before deleting the old one). They hold an
older database and key. Every command makes them Git-ignored, `status` lists
them, and `verify --repair` moves them into `.agentvault/backups/`, where they
are kept until you delete them.

**Files beside a backup archive** (interrupted `backup`). 1.0.0 wrote its
temporary archive as `.<archive name>.<32 hex digits>.tmp` and the database and
key to an `agent-vault-backup-<8 characters>` folder, both beside the archive.
Both can hold the key, and Git does not ignore them. The next backup to the
same archive deletes the temporary archive once it is ten minutes old. The
folder's name does not say which archive it was for, so it is never deleted:
a backup into the same folder reports it as a warning. Delete it yourself when
no 1.0.0 backup is running.

1.0.0 also had a defect where `rotate-key` kept the search tokens computed with
the old key, so `fetch --kind` and `fetch --tag` returned nothing afterwards.
Version 1.1 reads such vaults correctly (it filters 1.0.0-format vaults by
decrypting), `verify` reports the stale index, and `verify --repair` (or
`migrate`, `record` or `rotate-key`, which upgrade the format) rebuilds it.
