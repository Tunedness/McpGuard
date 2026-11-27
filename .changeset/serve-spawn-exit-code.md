---
'@tunedness/mcpguard': patch
---

`mcpguard serve -- <command>` now exits with code 70 (runtime failure) when the command cannot be
found or is not executable, the same as `mcpguard wrap`. It exited with 2 (usage) before, which a
script could not tell from a mistyped flag. Flag and policy errors keep their codes (2 and 3), and
so does an upstream command defined in the policy (`servers.<name>.upstream`): a missing one is
still a policy error (3). A command that is executable but fails when it is spawned (a script whose
`#!` line names a missing interpreter) is not changed: `serve` starts and reports that upstream as
unavailable.
