## Exit codes and output

| Code | Meaning |
| --- | --- |
| `0` | Success. Standard output holds exactly one JSON document. |
| `1` | Operational failure (missing or damaged vault, busy lock, refused path). One `diarist: error: ...` line on standard error. |
| `2` | Malformed usage (unknown option, missing argument, invalid number). |
| `130` | Interrupted with Ctrl+C. Each change to the vault is atomic, so the vault is consistent, but the command may have finished only some of its steps (for example an upgrade or a backup); `status` and `fetch` show the result. |

Errors never print a traceback, a key, plaintext memory content or ciphertext.
Warnings (for example vault files tracked by Git) go to standard error as
`diarist: warning: ...` lines and do not change the exit code. JSON is
written as UTF-8 whatever the console encoding; characters that terminals act
on (C1 controls, bidirectional overrides, line separators) are written as
`\uXXXX` escapes, which decode to the same JSON value.

The `agent-vault` command remains available in 2.x and prints its deprecation warning on stderr.

## Environment variables

| Variable | Effect |
| --- | --- |
| `DIARIST_LOCK_TIMEOUT` | Seconds to wait for another diarist process to release the vault (default `30`, `0`-`86400`). |
| `DIARIST_DEBUG` | A nonempty value enables tracebacks for unexpected internal errors. |

Each variable falls back to its `AGENT_VAULT_*` equivalent only when the `DIARIST_*` name is unset.
