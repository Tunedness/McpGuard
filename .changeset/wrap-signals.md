---
'@tunedness/mcpguard': patch
'@tunedness/mcpguard-proxy': patch
---

`mcpguard wrap` now stops cleanly on SIGINT and SIGTERM. Until now a signal ended the process on
the spot: a wrapped server that ignores the end of its stdin was left running with nobody to stop it,
the audit lock file stayed behind and the last checkpoint was never published.

The first signal is a normal stop, the same as a client that closes stdin: the replies still owed to
the client go out, the connection is closed, the wrapped server is stopped (it is asked to stop by
closing its stdin, then terminated, then killed, each after a short wait), the final audit
checkpoint is published, the lock is released and `wrap` exits with code 0. A second signal stops
waiting and kills the wrapped server at once. `shutdown_requested` (and `shutdown_forced`) are
written to stderr.
