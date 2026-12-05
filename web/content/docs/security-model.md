# Security model

Agent-Vault is a local store for one person's (or one machine account's)
project memory. This page says what it protects, by which mechanism, and what
it does not protect. Agent-Vault has not had an independent security review.

## The most important limit

**The key is stored next to the database**, in `.agentvault/context.key`.
Anyone or anything that can read the `.agentvault` directory can decrypt every
memory: you, every program running under your account (including the agents
that use the vault, their plugins and any malware), administrators and root,
backup and sync software that copies the project folder, and anyone who gets a
copy of the directory or of a backup archive. Encryption protects the database
when it is exposed **without** the key: a `context.db` copied, uploaded or
attached on its own, or committed to Git on its own.

## What Agent-Vault protects

| Threat | Mechanism |
| --- | --- |
| Reading memory content from the database file without the key | Every memory (content, kind, tags, source, sensitivity, id, timestamp) is serialized to JSON and encrypted with Fernet (AES-128-CBC with HMAC-SHA-256, from the `cryptography` package). The Fernet key is derived from a 256-bit random master key with HKDF-SHA-256. |
| Undetected changes to a memory's ciphertext | Fernet authenticates every payload; a changed byte makes decryption fail and `fetch` and `verify` report the memory. |
| Rows moved, swapped or duplicated in the database | The memory's id is sealed inside its encrypted payload; `fetch` and `verify` compare it with the row's id. |
| A tampered search index returning the wrong memories | Kind and tag filters use HMAC-SHA-256 tokens under a separate derived key, with the kind and tag domains separated. `fetch` re-checks each returned memory against the filter after decrypting it; `verify` recomputes every token. |
| Committing the vault to Git by accident | `.agentvault/` contains a `.gitignore` with `*`, written by `init` and added to older vaults on first use. `init`, `record`, `status` and `verify` warn when Git already tracks vault files; `backup` warns when the archive lands in a Git work tree unignored. |
| Other local accounts reading vault files | POSIX: the directory is mode `0700` and files `0600`; a key readable by others is refused. Windows: a protected access-control list gives full control to the file's owner only (the `OWNER RIGHTS` SID), and a key with any other entry is refused. |
| Symlink, junction and path tricks | Vault files and the project root must not be links. Backups are refused inside any `.agentvault` directory (and the `.agentvault.tmp-*`, `.agentvault.previous-*` and `.agentvault.restore-*` folders an interrupted command leaves) however the path is spelled, inside another vault directory seen under another name (a bind mount or share), and over files with other hard links. Temporary directories are deleted without following links, even ones swapped in during the deletion. On Linux and macOS, a symlink among the project path's parent directories is refused unless root or you own it; on Windows, parent directories are not checked for links. |
| Malicious or damaged backup archives | Exactly three members; regular files only; no encryption flag; STORED or DEFLATE only; size and compression-ratio limits; CRC-32 and SHA-256 of every member checked while streaming; the database layout checked (no triggers or views, SQLite `trusted_schema` off); every memory decrypted before anything is installed. |
| Terminal escape injection through stored text | New text with control characters (including C1 controls) or invalid Unicode is refused. Output escapes C1 controls, bidirectional overrides and line separators as JSON `\uXXXX` escapes. |
| Losing memories to crashes or concurrent commands | One lock for all commands, SQLite transactions, and a single atomic switch for key changes; see [Recovery](recovery.md). |
| Network exposure | The core makes no network connections. |

## What Agent-Vault does not protect

| Not protected | Why, and what limits the risk |
| --- | --- |
| Anyone who can read `.agentvault/` | The key is in the same directory as the database. Keep the project out of shared and synced folders you do not control; treat the project directory as sensitive. |
| Backup archives | An archive contains the key by design: without it the database is useless. Store archives privately, outside the project and outside Git. |
| Programs running as you | Agents, editor plugins and anything else running under your account can read the key and call `fetch`. Agent-Vault is not a sandbox. |
| Administrators, root, backup software | They can read any file. On Windows, administrators can take ownership and backup software with backup privileges bypasses access lists. |
| Metadata in the database file | Readable without the key: each memory's id, its creation time, the number of memories, each payload's size (close to the content's length), the time each payload was encrypted (Fernet stores it unencrypted in the token), which memories share a kind or a tag (equal tokens), and the project's name, id, path and creation time. |
| Deleted rows and rolled-back databases | Someone who can write the database can delete whole memories or put back an older copy of the file; `verify` cannot tell, because nothing outside the vault records what it should contain. |
| Plaintext outside the vault | Text passed as an argument to `record` is visible in shell history and the process list (use `--stdin` or `--file`). Whatever reads `fetch` output (an agent's context, logs, terminal scrollback) holds plaintext. Process memory and swap can hold plaintext while commands run. |
| Erasing a memory everywhere | `forget` deletes the memory and its index rows with SQLite `secure_delete`, which overwrites the freed space in the database file. Backups made earlier (including automatic ones in `.agentvault/backups/`), Git history, copies and file-system snapshots still contain it, and SSDs and copy-on-write file systems can keep old blocks physically. |
| Data already committed to Git | If `context.key` and `context.db` were ever committed (Agent-Vault 1.0.0 did not prevent it), anyone with that history can decrypt the memories committed with them. `rotate-key` protects only data written after it. |
| A lost key | There is no escrow or recovery service. Without `context.key` or a backup archive, the memories are gone. |
| Vaults on network file systems | Locking relies on `flock` (POSIX) and `LockFileEx` (Windows), which network file systems may not enforce. Do not share a vault over NFS or SMB between machines. |
| The `sensitivity` label | It is metadata for your agents. Every memory is encrypted the same way. |

## Keys

- `context.key` holds 32 random bytes from the operating system's CSPRNG, in
  Fernet's URL-safe base64 format (unchanged since 1.0.0).
- From it, HKDF-SHA-256 derives three independent values: the payload
  encryption key, the search-token key, and a 128-bit fingerprint stored in the
  database so that the vault can tell which key file belongs to which database.
  The fingerprint reveals nothing about the other two.
- `rotate-key` generates a new key, re-encrypts every memory and recomputes
  every token in one transaction, then replaces the key file. The old
  ciphertext is overwritten in the database file (SQLite `secure_delete`).
  Backups and copies made before the rotation still open with the old key.

Agent-Vault 1.0.0 used the master key directly for both encryption and search
tokens, so the kind `fact` and the tag `fact` produced the same token.
Version 1.1 upgrades such vaults to separate derived keys on their first
write, after an automatic backup.

## If your vault was ever committed to Git

Agent-Vault 1.0.0 did not stop `git add -A` from staging `.agentvault/`. Check:

```bash
git log --all --oneline -- .agentvault
```

If this prints anything, every memory that existed in a committed version, and
the key that opens it, are in the repository history and in every clone and
fork of it. Then:

1. Stop tracking the files: `git rm -r --cached .agentvault` and commit.
2. Rotate the key (`agent-vault rotate-key`) so that new memories use a key that
   was never committed.
3. Treat the memories that were committed as disclosed to everyone who can read
   the repository. Removing them from history requires rewriting it (for
   example with `git filter-repo`) and replacing every clone; rewriting does not
   recall copies that others already have.

## Reporting a security problem

Private vulnerability reporting is not enabled on the GitHub repository yet.
Until it is, open an issue that says only that you have a security report and
asks the maintainer for a private channel. Do not put details or reproduction
steps in a public issue.
