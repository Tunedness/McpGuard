---
'@tunedness/mcpguard': minor
'@tunedness/mcpguard-core': minor
---

An audit log now has one writer at a time, and the default log is per process.

Two processes appending to the same audit file each continued the chain from the same head and
forked it. A process now takes `<audit.path>.lock` before it reads the chain tail, and removes it
when it stops. The lock file holds the process's pid, its host name and its start time. If the lock
belongs to a running process on the same host, the start is refused with exit code 70 and a message
that names the holder and the way out; the file is not touched. If it belongs to a process on this
host that is gone (for example one that was killed), the lock is taken over, and that is written to
stderr (`audit_lock_taken_over`) and sent as a security event. A lock that names the new process's own
pid but another start time (a container restarted with the same pid) is an old one and is taken over
too. Takeovers queue on `<audit.path>.lock.takeover`, which names its owner the same way; one left
by a process that died inside it is cleared by the next start (another host's is refused, with the
way to delete it by hand). `audit.enabled: false` takes no lock.

**The lock is for one host.** A lock that names another host name is never taken over, whatever its
pid: a pid says nothing about a process in another container or on another machine, so the start
stops with exit code 70 and says to delete the lock by hand once that process is gone. Do not share
one audit log between hosts or containers; give each its own `audit.path`. A container that is
recreated with a new host name leaves a lock that has to be removed by hand.

**Behavior change: the default audit path.** When the policy does not set `audit.path`, the log is
no longer the shared `.mcpguard/audit.jsonl`:

- `wrap --name <name>` writes `.mcpguard/audit-<name>.jsonl`.
- `wrap` without `--name` writes `.mcpguard/audit-<command>-<hash>.jsonl`, where `<command>` is the
  base name of the upstream command (or of its script, for `node server.mjs`) and `<hash>` is the
  first 8 hex characters of the SHA-256 of the whole command line. Only the file name is derived:
  the server is still called `server` in the rules and in the records. The path is written to stderr
  at start (`audit_path`). Two unnamed wraps of the same command still share a file, and the second is
  refused (the message says to give it a `--name`).
- `serve` writes `.mcpguard/audit.jsonl`.

A policy that sets `audit.path` keeps its path, and two processes that share it are now refused
instead of forking the chain. In the policy schema `audit.path` no longer has a default value.
`mcpguard init` no longer writes the path (it shows the default as a comment).

`mcpguard audit verify|show` find the log without a path: `--server <name>` reads a named wrap
server's log, and with no flag the only log under `.mcpguard/` is used (several logs ask you to
choose, by path). After upgrading, a `wrap` that wrote `.mcpguard/audit.jsonl` starts a new log at
the new path; verify the old file by giving its path.

`serve` now publishes a final audit checkpoint when it stops, as `wrap` already does: a session that
ends between two `audit.checkpoint_every` checkpoints no longer leaves its last records under no
published head.
