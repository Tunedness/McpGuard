---
'@tunedness/mcpguard': patch
'@tunedness/mcpguard-proxy': patch
---

Two gaps at the end of a session, both older than the interrupted-call work.

`wrap` and `serve` now send what the telemetry sink still holds when they stop. The sink posts a
batch of 32 events, and a session that ends before it fills used to drop the rest: a typical short
session delivered no `security_event` at all, including the lock takeover and `call_interrupted`
events. The flush runs after the final audit checkpoint and the lock release, waits for posts a full
batch had already started, and is bounded: the final checkpoint gets at most 1 second to fail (a
syslog peer that refuses the connection raises its own `security_event` a few ticks after the
write, so the flush waits for it; one that has not answered by then is reported as failed with the
code `ETIMEDOUT`, on stderr and as a `security_event`, rather than assumed delivered), and the
collector at most 3 seconds in all, so a peer or collector that never answers delays the exit by
about 3 seconds and no more. The syslog wait applies with or without telemetry. A post that runs while the process is
up is limited to 30 seconds, and the collector's reply body is no longer read. A failed post is
still reported as `telemetry_error` on stderr and never changes the exit code.

A call in flight on a legacy-era `serve` session whose upstream dies now ends with a JSON-RPC
error. The session's transport was closed in the same moment the upstream went away, so the error
that ends the call was never written and the client waited out its own timeout against an empty
stream. The session still leaves the pool at once (its next request is a 404), but its transport
is closed only after the answers it owes have been read out, or after 5 seconds. The modern era and
`wrap` were not affected.
