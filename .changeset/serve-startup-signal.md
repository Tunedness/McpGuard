---
'@tunedness/mcpguard': patch
'@tunedness/mcpguard-proxy': patch
---

`mcpguard serve` now treats SIGINT and SIGTERM that arrive while it is starting as a normal stop.
The signal handler used to be installed only after the gateway had probed its upstreams (which
starts every stdio upstream and can take seconds), so a signal in that window ended the process on
the spot: the audit lock file stayed behind and an upstream that ignores the end of its stdin was
left running. The handler is now armed before the audit lock is taken. A signal during the probe
abandons the opening of the upstreams (a stdio upstream is stopped even if it never answered, and so
is the connection a legacy client is opening at that moment, whose connection is closed), stops the
gateway, publishes the final checkpoint, releases the lock and exits with code 0, the same as
`wrap`. `shutdown_requested` is written to stderr.

Stopping the upstreams of `serve` takes at most 10 seconds from the first signal; the last steps (the
final checkpoint attempt, releasing the lock, the telemetry flush) then take a few seconds more. When
the 10 seconds have passed, or on a second signal, `serve` kills the upstream processes it started,
does those steps, writes `shutdown_forced` and ends the process, with exit code 0. Signals after the
second change nothing. Only the processes `serve` started are reached: an upstream run through a
wrapper (`sh -c`, `npx`) is a grandchild and can outlive either command; `serve` still ends its
process, while `wrap` can keep running until the grandchild lets go of the pipe.

`@tunedness/mcpguard-proxy`: `connectUpstream` takes an optional `signal`; `SharedUpstream` hands one
to its `connect` function that is aborted by `close()`, and the gateway aborts the one of every legacy
session being opened when it closes. `close()` waits (at most 8 seconds) for the openings it
abandoned and for the legacy sessions that are still being closed (a stdio child is stopped in
steps that take seconds), so a connection that is still being opened is neither left running nor
added to a gateway that has closed, and a session that its client has just deleted does not leave
its child behind. `HttpGateway` has a new `kill()` that SIGKILLs the stdio children it started, and
`ConnectOptions` an optional `track`, which is how it finds them (it also hands over a promise that settles when the transport closes, and `UpstreamChild.snapshot()` keeps the child's pid together with whether the process has exited; `kill()` signals a child only while its process has not exited, so a pid of a process that is gone, as when a wrapper died and its own child holds the pipes, is left alone).
