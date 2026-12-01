## Exit codes and output

| Code | Meaning |
| --- | --- |
| `0` | Success. Standard output holds exactly one JSON document. |
| `1` | Operational failure (missing or damaged vault, busy lock, refused path). One `agent-vault: error: ...` line on standard error. |
| `2` | Malformed usage (unknown option, missing argument, invalid number). |
| `130` | Interrupted with Ctrl+C. Every change is one atomic step, so the command either completed or changed nothing; `status` shows which. |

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
