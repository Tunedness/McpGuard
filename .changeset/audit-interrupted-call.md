---
'@tunedness/mcpguard': patch
'@tunedness/mcpguard-core': minor
---

A `tools/call` that was let through and then never produced an answer now leaves an audit
record. Until now the record was written only after the upstream replied, so an upstream that
died or answered with an error, a client that cancelled, or a scan that threw left no trace of
the call in the log, which is the one thing the log is for.

The record is a normal `tool_call` record with `action: "error"`, a `call.<reason>` finding
(`cancelled`, `timeout`, `connection_closed`, `upstream_error`, `forward_failed` or
`scan_failed`; `connection_closed` covers the upstream's connection dropping and the caller's
own connection closing), and no content: the masked text carries only the reason and the fingerprint is
taken over the empty string, as for any other record with nothing to fingerprint. The error's
own message is never written, since an upstream can echo the arguments it was given. A
`security_event` with the new kind `call_interrupted` and a stderr diagnostic go with it, and
the caller still gets the original error. A caller that cancels is recorded as `cancelled`, not
as a timeout, although the SDK reports both with the same error code. The audit record is
written first; if that write fails it is reported as `audit_write_failed` on stderr, a failing
telemetry sink or stderr write is reported under its own name, and the original error is still
the one thrown.

The record format, the chain hash and `audit verify` are unchanged, and `action` stays a plain
string, so existing logs stay valid and readers that do not know `error` keep working.
`@tunedness/mcpguard-core` adds `call_interrupted` to `SecurityEventKind`.
