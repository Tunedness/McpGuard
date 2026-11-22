---
'@tunedness/mcpguard': patch
'@tunedness/mcpguard-proxy': patch
---

`mcpguard wrap` now exits when its client closes stdin, which is how a real MCP client ends a
connection. Until now it ignored the end of stdin and kept running, with the wrapped server behind
it, in both protocol eras; only a client that killed the process stopped it.

On the end of stdin `wrap` gives requests still waiting for a reply up to ten seconds, closes the
connection, stops the wrapped server (it is asked to stop by closing its stdin, then terminated,
then killed, each after a short wait) and exits with code 0 once the server is gone. A client that
closes stdin before it has said anything makes `wrap` exit with 0 as well.

The opposite case is fixed too: when the wrapped server exits on its own, `wrap` used to stay up
with nothing behind it. It now closes the connection and exits with the runtime exit code 70.

`wrap` also publishes the audit chain head as a last checkpoint when a session ends. Until now a
checkpoint went out only every `audit.checkpoint_every` records, so a session that ended between two
of them (or, with the default of 100, any short session) left its final records under no published
head, and a log cut back to before them still verified. The last checkpoint has the same form as the
periodic ones and goes to the same place (`audit.checkpoint_to`); it is skipped when the session wrote
no record or when its last record already carried one.
