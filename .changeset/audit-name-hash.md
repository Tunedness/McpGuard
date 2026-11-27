---
'@tunedness/mcpguard': patch
---

The default audit log of `wrap --name <name>` no longer maps different names to the same file. A
name is turned into a file name by replacing every character other than letters, digits, `.`, `_`
and `-` with `_` and cutting it at 64 characters, so `a/b`, `a b` and `a_b` all wrote
`.mcpguard/audit-a_b.jsonl`, and running two of them at once was refused by the audit lock. When that
conversion changes the name, the first 8 hex characters of the name's SHA-256 are now appended
(`audit-a_b-<hash8>.jsonl`); a name that needs no change keeps its plain file name
(`audit-a_b.jsonl`), so the logs of ordinary names are found where they always were.
`mcpguard audit verify|show --server <name>` applies the same rule, so it finds the log of a name
such as `a/b`. A log that an earlier build wrote for a name that is now hashed is still at the old
file name: give its path to `audit verify`.
