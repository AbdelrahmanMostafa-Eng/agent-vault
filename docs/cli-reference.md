# CLI reference

Generated from the argument parser of agent-vault 1.1.0 by
`scripts/generate_cli_reference.py`. Do not edit by hand.

```text
agent-vault [-h] [--version] {init,record,fetch,status,migrate,rotate-key,verify,forget,backup,restore} ...
```

Every command that takes `PATH` (or `--path`) works on the vault in
`PATH/.agentvault`; the default is the current directory.

## `init`

Create a new vault in a project directory.

```text
agent-vault init [-h] [--name NAME] [path]
```

| Argument | Meaning |
| --- | --- |
| `PATH` (optional) | Project directory that holds .agentvault (default: the current directory). |
| `--name` `NAME` | Human-readable project name (default: the directory name). |

## `record`

Encrypt and store one memory.

```text
agent-vault record [-h] [--stdin | --file FILE] [--kind {decision,fact,constraint,todo,note}] [--tag TAG] [--source SOURCE] [--sensitivity {normal,private,secret}] [--path PATH] [content]
```

| Argument | Meaning |
| --- | --- |
| `CONTENT` (optional) | Memory text. It is visible in shell history and the process list; use --stdin or --file for anything sensitive. |
| `--stdin` | Read the memory text from standard input (UTF-8). |
| `--file` `FILE` | Read the memory text from a UTF-8 file; symlinks are refused. |
| `--kind` `KIND` | What kind of memory this is. One of `decision`, `fact`, `constraint`, `todo`, `note`. Default: `note`. |
| `--tag` `TAG` | Label for filtering; repeat for several (up to 32, stored in lower case). |
| `--source` `SOURCE` | Where the memory came from, such as a file or an agent name. |
| `--sensitivity` `SENSITIVITY` | A label kept inside the encrypted payload; every memory is encrypted either way. One of `normal`, `private`, `secret`. Default: `normal`. |
| `--path` `PATH` | Project directory that holds .agentvault (default: the current directory). |

## `fetch`

Print project metadata and matching memories as JSON.

```text
agent-vault fetch [-h] [--kind {decision,fact,constraint,todo,note}] [--tag TAG] [--limit LIMIT] [--offset OFFSET] [--pretty] [path]
```

| Argument | Meaning |
| --- | --- |
| `PATH` (optional) | Project directory that holds .agentvault (default: the current directory). |
| `--kind` `KIND` | Only memories of this kind. One of `decision`, `fact`, `constraint`, `todo`, `note`. |
| `--tag` `TAG` | Only memories that carry this tag. |
| `--limit` `LIMIT` | Return at most this many memories (newest first). |
| `--offset` `OFFSET` | Skip this many matching memories first. |
| `--pretty` | Indent the JSON. |

## `status`

Report vault state without decrypting memories.

```text
agent-vault status [-h] [path]
```

| Argument | Meaning |
| --- | --- |
| `PATH` (optional) | Project directory that holds .agentvault (default: the current directory). |

## `migrate`

Upgrade a 1.0.0 vault to the current format after an automatic backup.

```text
agent-vault migrate [-h] [path]
```

| Argument | Meaning |
| --- | --- |
| `PATH` (optional) | Project directory that holds .agentvault (default: the current directory). |

## `rotate-key`

Re-encrypt every memory under a newly generated key.

```text
agent-vault rotate-key [-h] [path]
```

| Argument | Meaning |
| --- | --- |
| `PATH` (optional) | Project directory that holds .agentvault (default: the current directory). |

## `verify`

Check the key, database integrity, every encrypted payload and the search index.

```text
agent-vault verify [-h] [--repair] [path]
```

| Argument | Meaning |
| --- | --- |
| `PATH` (optional) | Project directory that holds .agentvault (default: the current directory). |
| `--repair` | Also finish interrupted operations (including those left by 1.0.0), migrate, rebuild the search index and restrict file permissions. |

## `forget`

Permanently delete one memory by id.

```text
agent-vault forget [-h] [--path PATH] id
```

| Argument | Meaning |
| --- | --- |
| `ID` | The memory id, as printed by fetch or record. |
| `--path` `PATH` | Project directory that holds .agentvault (default: the current directory). |

## `backup`

Write a verified backup archive (it contains the key).

```text
agent-vault backup [-h] [--path PATH] [--force] archive
```

| Argument | Meaning |
| --- | --- |
| `ARCHIVE` | Destination ZIP file; must be outside every .agentvault directory. |
| `--path` `PATH` | Project directory that holds .agentvault (default: the current directory). |
| `--force` | Replace an existing archive at the destination. |

## `restore`

Verify a backup archive completely, then install it.

```text
agent-vault restore [-h] [--path PATH] [--force] archive
```

| Argument | Meaning |
| --- | --- |
| `ARCHIVE` | Backup ZIP file written by agent-vault backup. |
| `--path` `PATH` | Project directory to restore into (created if missing). |
| `--force` | Replace an existing vault; the replaced vault is kept in .agentvault/backups. |

## Exit codes and output

| Code | Meaning |
| --- | --- |
| `0` | Success. Standard output holds exactly one JSON document. |
| `1` | Operational failure (missing or damaged vault, busy lock, refused path). One `agent-vault: error: ...` line on standard error. |
| `2` | Malformed usage (unknown option, missing argument, invalid number). |
| `130` | Interrupted with Ctrl+C. Nothing partial is committed. |

Errors never print a traceback, a key, plaintext memory content or ciphertext.
Warnings (for example vault files tracked by Git) go to standard error as
`agent-vault: warning: ...` lines and do not change the exit code. JSON is
written as UTF-8 whatever the console encoding; characters that terminals act
on (C1 controls, bidirectional overrides, line separators) are written as
`\uXXXX` escapes, which decode to the same JSON value.

## Environment variables

| Variable | Effect |
| --- | --- |
| `AGENT_VAULT_LOCK_TIMEOUT` | Seconds to wait for another agent-vault process to release the vault (default `30`, `0`-`86400`). |
| `AGENT_VAULT_DEBUG` | When set, an unexpected internal error prints its traceback. |
