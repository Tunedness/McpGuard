# @tunedness/mcpguard

## 0.2.0

### Minor Changes

- d466a66: An audit log now has one writer at a time, and the default log is per process.
  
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
- bd00024: PII masking gains an opt-in health profile. `pii.profile: health` adds five
  recognisers: `health_ref` (a hospital, e-prescription or insurer number after an
  anchor word such as `protokol no`, `MRN`), `health_date` (a real calendar date
  beside `doğum tarihi`, `DOB`, `taburcu` and the like), `gs1_serial` (a medicine
  pack's GTIN and serial together; a GTIN alone is never masked), `ssn_us` and
  `mbi_us`. Two more, `icd10` and `atc`, are never switched on by the profile: a
  diagnosis or a drug class is what a clinical agent often needs to read, so they
  run only when named in `pii.recognizers`. With the profile off, which is the
  default, nothing changes: the same six recognisers run and the output is
  byte-for-byte what it was.
  
  The keyword lists live in the ruleset (`@tunedness/mcpguard-ruleset/pii/`), as
  words and never as patterns, with their own digest. A verdict carries it as
  `piiDigest`, and only when the health profile was on or a recogniser that is not a
  base kind was named; the
  ruleset's `digest` does not cover it. The same lists carry exclusion words
  (`kargo`, `courier`, `webhook`...) that keep a courier's tracking number or a
  Kubernetes admission date from being masked as clinical, but never override a
  plainly clinical anchor (`reçete no`, `hasta no`, `MRN`, `date of birth`, and
  the health-claim and plan anchors `claim #`, `member id`, `subscriber id`, `insurance id`). When two recognisers match the same text
  the longest wins.
  
  Two changes can break an existing policy:
  
  - **`pii.recognizers` now rejects an id that does not exist.** An unknown id used
    to be skipped in silence, so a typo such as `tckm` quietly switched a
    recogniser off. It is now a load error naming the id.
  - **A non-empty `pii.recognizers` is the complete list.** That was already how it
    behaved; it is now stated, and `pii.profile: health` adds no recogniser to it. To
    run the health recognisers beside others, list them or leave the list empty. The
    profile's extra keywords for the `tckn` and `phone` recognisers (`hasta`,
    `sigortalı`, `faks`...) still apply when those two are in the list.
  
  `@tunedness/mcpguard-detect`: `PiiScanConfig` takes `profile`, `ScanVerdict` takes
  an optional `piiDigest`, a ruleset takes an optional `pii` section, and
  `CompiledRuleset` an optional `pii`. A scan that asks for the health profile
  against a ruleset without that section throws `PiiDataMissingError`.
- c65bd6d: `servers.<name>.roles` now decides access. It was in the policy schema and was
  silently ignored. When it names any role, only a caller holding one of them may
  send that server a request at all: `tools/list`, `tools/call`, `resources/*`,
  `prompts/*` and every other request that would be forwarded. A caller with no
  identity, or none of those roles, gets a JSON-RPC error under `mode: enforce`
  (`tools/call` keeps its `isError` result) and is flagged and let through under
  `mode: flag`, in `wrap` and in `serve` alike. `initialize`, `ping` and
  `server/discover` are connection-level and not covered. It combines with the
  `tools` rules and the stricter wins. An empty or unset list leaves the server
  open to everyone, as before.
  
  Two changes in this release are breaking:
  
  - **A server name the policy does not carry now stops the start under
    `mode: enforce`.** The rules under `servers.<name>` are looked up by the name
    the server runs under, so a name that matches nothing used to run without them,
    roles included. When the policy has a `servers` section, `mcpguard wrap` and
    `mcpguard serve` (for its command-line upstream, `--upstream` included) now exit
    with code 3 if the name (`--name`, or `server` by default) is not one of its
    keys. A setup that worked yesterday, such as `mcpguard wrap -- node server.js`
    against a policy that only has `servers.x.pii`, will not start until you either
    pass `--name <key>` or add an empty entry for the server to the policy:
    `servers: { <name>: {} }`. Under `mode: flag` nothing stops: the start goes on
    with a `server_unmatched` line on stderr and a `security_event` of that kind.
    A policy with no `servers` section is not affected.
  - **`@tunedness/mcpguard-proxy`: `Gates` has a new required member, `onRequest`.**
    It is the gate for every request that has no gate of its own (`resources/list`,
    `prompts/get`, and so on). Code that builds its own `Gates` for `createBridge` or
    the HTTP gateway must add it, for instance `onRequest: (request, forward) => forward()`
    to let everything through.
- bb97ebb: Two telemetry gaps closed, with no new dependency.
  
  A request's W3C trace context now reaches the telemetry. A valid `_meta.traceparent` (or, on
  `serve`, the `traceparent` header; `_meta` wins) is written to the OTLP log record's `traceId` and
  `spanId`, so McpGuard's events join the caller's trace, and AgentFuse's, in one collector. A
  malformed value is ignored and never throws. It correlates and nothing else: no decision reads it
  and the audit record is unchanged. The session ladder's trace rung and the telemetry now read the
  header with one parser, so a session named by a trace id is always a record that carries that trace;
  as a consequence a `traceparent` that is not well-formed W3C (a zero span id, version `ff`, a
  non-hex flags field) no longer names a session and falls to the next rung.
  
  `audit.checkpoint_to: syslog` now works instead of being refused at startup. The chain-head
  checkpoint goes out as an RFC 5424 line to `audit.syslog.target`, which is required and has no
  default: `udp://127.0.0.1:514`, `tcp://logs.example.com:514` or `unix:///run/mcpguard/syslog.sock`
  (a stream socket; `/dev/log` is a datagram socket Node cannot open). `validate` and startup refuse
  a syslog policy with no target and show the three forms.
  
  Delivery differs by transport, and the docs say so. UDP gives no delivery guarantee: with nothing
  listening, a checkpoint can be lost; use `tcp://` or `unix://` when it must arrive. The UDP socket is
  connected, so what the local stack learns (a refused loopback port, a failed lookup or send) comes
  back as an error. For every transport, a failure never stops a call and is never silent: each
  checkpoint that was refused, dropped or not delivered is written to stderr as `checkpoint_error` and
  emitted as a `security_event` (`audit_checkpoint`, action `checkpoint_failed`).
  A sink failure never takes the process down, whatever the transport: a host that does not resolve,
  a refused connection, a connection dropped mid-write and a missing socket file are each reported
  with their real cause, and the next checkpoint resolves and connects afresh. At most 16 checkpoints
  wait on a UDP socket that is still connecting; the rest are dropped and reported.
- ac44331: An opt-in tier-2 judge for what the deterministic scan cannot settle. It is off by
  default (`judge.enabled: false`): with it off nothing connects anywhere, no model
  runtime joins the dependency tree, and the bytes forwarded, the scores and the audit
  records are what they were.
  
  Turned on, the proxy asks a local OpenAI-compatible endpoint (Ollama, llama-server,
  vLLM; the global `fetch`, no new dependency) about items whose tier-1 score lies in
  `[judge.band_from, block_at)` (`band_from` defaults to `flag_at`), and about a score
  at or above `block_at` that tier 1 could not confirm with a second family. The judge
  only ever raises a decision: an `injection` answer flags what tier 1 let through,
  and on a tool set to `block` it is the second opinion tier 1 was missing. `benign`,
  a timeout, an error or a malformed answer leave tier 1's decision alone, and the
  bytes forwarded are always the ones tier 1 produced. The judge sees the text as the policy masks it
  inside a per-request boundary, and its answer is a label and an integer; none of its
  words reach a record.
  
  The endpoint must be on this machine unless `judge.allow_remote: true`, and then it
  must be `https`. A call has a timeout (`judge.timeout`, 5000ms), at most
  `judge.max_inflight` calls at once (1) with none queued, a circuit breaker
  (`judge.circuit_failures` 5, `judge.circuit_open_for` 30s) and a 256-entry cache. The
  defaults come from one measurement on one setup: gemma4:12b Q4_K_M through Ollama,
  one request at a time, 124 calls: p50 2.7s, p95 3.3s, p99 3.6s. A faster server can shorten them,
  and concurrency is bounded by the model server's own (Ollama queues the rest).
  
  An audit record gains `tier1Action` and `judge` (`adapter`, `model`, `modelRevision`,
  `latencyMs`, `truncated`, `cached`, and the item's own `score`, `tier1Action`, `outcome`,
  `confidence`, `effect`; `judge.items` lists every item when a call had more than one)
  only when the judge was consulted. The final action is the worst of `tier1Action` and
  `applyJudge` run on each recorded item, a pure function exported from
  `@tunedness/mcpguard-core`. A `security_event` carries
  `tunedness.judge_model`, `tunedness.judge_outcome` and `tunedness.judge_effect`, and
  `judge_unavailable` is emitted once when the breaker opens. `ScanVerdict` gains
  `corroborated` and `maskedText`; the score path is untouched.
  
  `judge.reasoning_effort` (sent as `reasoning_effort`, default `none`) and `judge.max_tokens`
  (default 32) exist for models that think before answering: with the default budget such a model
  returns an empty answer. `reasoning_effort: omit` leaves the field out of the request, for a server that does not
  know it; one that rejects the field fails every call (`http_400`) and there is no retry
  or guess. A failed call records why (`output_truncated`, `empty_content`, `no_content`,
  `bad_envelope`, `unparseable`, `http_<n>`, `network`).
  
  The judge sees the text as the policy masks it: with `pii.enabled: false` (or a server
  override of it) a judge on this machine sees the raw text. A remote judge with masking off
  is refused at start-up (`wrap`, `serve`, `validate`): turn masking on, or use a loopback judge.
  
  `npm run bench:judge` reports where tier 1 scores paraphrased injections and what each
  `band_from` costs. Read `bench/judge/distribution.md` before relying on the default
  band: it reaches no paraphrase tier 1 misses.
- 6bdac80: McpGuard v0.2.0: the guard now works over HTTP, and the documentation says plainly what it
  protects and what it does not. This note covers the HTTP gateway; the health profile, the tier-2
  judge, `servers.<name>.roles` and the telemetry changes have notes of their own, and the
  breaking changes in them stay in force; they are listed together under "Upgrading from 0.1.1" at
  the end of this note.
  
  `mcpguard serve` was a command that refused to run. It is now a guarded HTTP gateway: the three
  gates `wrap` has (`tools/call`, `resources/read`, `tools/list`) run on the same code, one path per
  server (`/mcp/<name>`), each with its own rules, its own `guardlock.json` entry and its own
  connections. Servers come from `servers.<name>.upstream` in the policy (`{ url }` or
  `{ command, args }`) or from the command line (`--upstream <url>` or `-- <command>`); naming the
  same server in both is a start-up error. Tool names, URIs and capabilities pass through
  untouched: there is no merging and no name prefix.
  
  Both MCP protocol eras are served side by side, the legacy one with sessions and the modern one
  without, and nothing is translated between them: a request whose era the upstream does not
  speak is refused. A request is attributed to a session on the ADR-006 ladder (the trace id of
  `_meta.traceparent`, then the `tunedness.session-id` baggage member, then `Mcp-Session-Id` on the
  legacy era, then a best-effort guess from `clientInfo` and the remote address), and the record says
  which rung answered and whether it was exact. McpGuard writes `tunedness.session-id` into the
  `_meta` it forwards (an existing member is left alone), so an inner proxy such as AgentFuse adopts the same session.
  `session.max_sessions`, `session.max_upstream_connections` and `session.idle_timeout` bound what a
  caller can make it hold; a full connection table answers `503` with `Retry-After` and evicts no
  one. The gateway never retries a `tools/call`.
  
  The caller's identity ladder gains a `token` rung: `auth.tokens` holds the SHA-256 of each static
  bearer token and the identity it stands for. With tokens defined, a request without a valid one
  gets `401`, and the token is never written to a log. That identity is exact; `clientInfo` stays
  the inexact fallback, and in `serve` it is read on every modern-era request (from the request's
  `_meta`) and at `initialize` in the legacy era, so without tokens any caller can claim any name.
  
  The defaults are conservative. It binds `127.0.0.1` (port 8766). Host and Origin are always
  checked and no CORS header is written. A bind to anything but loopback does not start without
  `auth.tokens` and `http.allowed_hosts` (exit code 3). A POST that is not JSON gets `415`, and
  `http.max_body_bytes`, `http.max_upstream_response_bytes` and `http.max_inflight` bound the rest.
  There is no TLS: the gateway says at start-up that it speaks plain HTTP, and it is meant to sit
  on loopback or behind something that terminates TLS.
  
  What it does not do, stated so nobody has to find out:
  
  - A modern multi-round-trip (`input_required`) result does not pass through the shared upstream
    connection; the call fails. A test pins it.
  - "Exact" identity is the caller's declaration, not proof. The threat model is an injected model,
    not a malicious client, which can split a sequence across trace ids to get around a
    combination rule.
  - Legacy sessions live in the process's memory, so running several gateways needs sticky routing.
  - mTLS and trusted-header identity are not implemented; neither are OAuth token exchange and
    the Tunedness Control Plane.
  
  The manifest halt is now sticky, in `wrap` and in `serve`. A server whose tools stopped matching
  its pin stays refused for every session, including ones opened later, until `lock --accept` or a
  restart; a later list that happens to match the pin does not reopen the gate. Without this, a
  server that alternates between two lists could reopen the gate for itself.
  
  Not covered, and written down as the product's boundary: only `tools/call` results,
  `resources/read` contents and `tools/list` are scanned. `prompts/get`, `sampling/createMessage`,
  elicitation and every method outside the spec are forwarded untouched.
  
  Measured, and not a promise: the scan's p95 stays under 20 ms up to 32 KB per result on every run
  made for this release, and past that depends on the machine. The health recognisers meet their
  gates on a synthetic corpus written by the same hands as the recognisers (in-sample); on a holdout
  of 48 non-clinical collisions, all 48 were over-masked, so the exclusion lists do not
  generalise. The judge's latency and catch rate are one model on one machine. The figures
  and where they come from are in the README.
  
  `mcpguard serve` and `servers.<name>.upstream`, `auth`, `http` and `session` are new in the policy
  schema; `@tunedness/mcpguard-proxy` exports the gateway handler.
  
  Upgrading from 0.1.1:
  
  - A policy with a `servers` section must name the server you run. Under `mode: enforce`, `wrap`
    and `serve` stop at start-up with exit code 3 when `--name` (or `server`, the default) is not
    one of its keys. Fix it with `--name` or by adding `servers: { <name>: {} }`; under `mode: flag`
    the run goes on and a `server_unmatched` event is written.
  - The `Gates.onRequest` member of `@tunedness/mcpguard-proxy` is now required for anyone
    implementing the `Gates` interface.
  - The manifest halt is sticky: after a mismatch the server stays refused until `lock --accept` or
    a restart.
  - An unknown id in `pii.recognizers` is a load error.
  - `checkpoint_to: syslog` now works, and `audit.syslog.target` is required. (0.1.1 already
    refused a syslog policy; it did not deliver anything.)
  - Audit chain: a log written by an earlier run is now continued from its last record. If its last
    line cannot be trusted, start-up stops with exit code 5 and leaves the file alone. A log has one
    writer at a time: a second process on the same file is refused (exit code 70) while the first
    runs, so the chain cannot be split; with no `audit.path` every `wrap` server and `serve` get a log
    of their own (see the single-writer change).

### Patch Changes

- b39af93: `mcpguard wrap` and `mcpguard serve` no longer die by SIGINT or SIGTERM in the last moments of a
  stop. A signal that arrived after the stop had done everything it owed (the child stopped, the
  final checkpoint published, the lock released) but before the process was gone found the default
  for the signal back in force, because Node takes its signal listeners down as it leaves, and
  ended the process by that signal instead of with the exit code the command had returned (0 for a
  stop the operator asked for). The signal listeners are now kept for good once a command has asked
  to be told of a stop, and the process leaves with `process.exit()`, after what it wrote has been
  flushed, which keeps them until it is gone.

- b4fd8ac: The audit hash chain now continues across processes. Every `wrap` and `serve` process used
  to start the chain from the genesis hash, so a second process writing to the same audit file
  made `mcpguard audit verify` report a tampered log that nobody had touched. A process now reads
  the last record of an existing log, checks that record's own hash, and carries on from its `seq`
  and hash; a missing or empty file still starts at genesis. The record format, the chain hash
  and `audit verify` are unchanged, so existing logs stay valid.
  
  If the last line cannot be continued (a half-written record without its newline, a line that is
  not a record, or a record whose hash does not match) the process refuses to start with exit code
  5 and leaves the file untouched; falling back to genesis would bury the evidence. Inspect it with
  `mcpguard audit verify`, then move or archive the file to start a new chain. A log has one writer
  at a time (a lock file next to it, see the single-writer change): a second process on the same
  file is refused instead of writing into the chain from a head that is already out of date.
  
  `@tunedness/mcpguard-core` exports `recordHashHolds`, which checks one record's stored hash.
- 76ae5fa: A `tools/call` that was let through and then never produced an answer now leaves an audit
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
- ea7b997: The default audit log of `wrap --name <name>` no longer maps different names to the same file. A
  name is turned into a file name by replacing every character other than letters, digits, `.`, `_`
  and `-` with `_` and cutting it at 64 characters, so `a/b`, `a b` and `a_b` all wrote
  `.mcpguard/audit-a_b.jsonl`, and running two of them at once was refused by the audit lock. When that
  conversion changes the name, the first 8 hex characters of the name's SHA-256 are now appended
  (`audit-a_b-<hash8>.jsonl`); a name that needs no change keeps its plain file name
  (`audit-a_b.jsonl`), so the logs of ordinary names are found where they always were.
  `mcpguard audit verify|show --server <name>` applies the same rule, so it finds the log of a name
  such as `a/b`. A log that an earlier build wrote for a name that is now hashed is still at the old
  file name: give its path to `audit verify`.
- 81beb49: Two gaps at the end of a session, both older than the interrupted-call work.
  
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
- c6f247c: The gateway no longer builds the request URL from the `Host` header. A `Host` such as
  `127.0.0.1:3000/mcp/b#` made the URL's path diverge from the request target the client
  actually sent, so the path the gateway routed on could be chosen through a header. The URL is
  now built from the address the socket is bound to, with an IPv6 address in brackets
  (`http://[::1]:3000/`; `--host ::1` is a valid binding). `Host` stays among the request headers
  and the gateway still validates it against its allowed hosts, so a `Host` that is not allowed is
  refused as before. A `Host` the URL parser cannot read is no longer a `400` from the transport;
  it is judged by that same validation.
- ea7b997: `mcpguard serve -- <command>` now exits with code 70 (runtime failure) when the command cannot be
  found or is not executable, the same as `mcpguard wrap`. It exited with 2 (usage) before, which a
  script could not tell from a mistyped flag. Flag and policy errors keep their codes (2 and 3), and
  so does an upstream command defined in the policy (`servers.<name>.upstream`): a missing one is
  still a policy error (3). A command that is executable but fails when it is spawned (a script whose
  `#!` line names a missing interpreter) is not changed: `serve` starts and reports that upstream as
  unavailable.
- ea7b997: `mcpguard serve` now treats SIGINT and SIGTERM that arrive while it is starting as a normal stop.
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
- ea7b997: `mcpguard wrap` now stops cleanly on SIGINT and SIGTERM. Until now a signal ended the process on
  the spot: a wrapped server that ignores the end of its stdin was left running with nobody to stop it,
  the audit lock file stayed behind and the last checkpoint was never published.
  
  The first signal is a normal stop, the same as a client that closes stdin: the replies still owed to
  the client go out, the connection is closed, the wrapped server is stopped (it is asked to stop by
  closing its stdin, then terminated, then killed, each after a short wait), the final audit
  checkpoint is published, the lock is released and `wrap` exits with code 0. A second signal stops
  waiting and kills the wrapped server at once. `shutdown_requested` (and `shutdown_forced`) are
  written to stderr.
- 52d9b4b: `mcpguard wrap` now exits when its client closes stdin, which is how a real MCP client ends a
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
- Updated dependencies [b4fd8ac]
- Updated dependencies [76ae5fa]
- Updated dependencies [d466a66]
- Updated dependencies [81beb49]
- Updated dependencies [c6f247c]
- Updated dependencies [bd00024]
- Updated dependencies [ea7b997]
- Updated dependencies [c65bd6d]
- Updated dependencies [bb97ebb]
- Updated dependencies [ac44331]
- Updated dependencies [6bdac80]
- Updated dependencies [ea7b997]
- Updated dependencies [52d9b4b]
  - @tunedness/mcpguard-core@0.2.0
  - @tunedness/mcpguard-proxy@0.2.0
  - @tunedness/mcpguard-detect@0.2.0
  - @tunedness/mcpguard-ruleset@0.2.0

## 0.1.1

### Patch Changes

- Four behaviours that v0.1.0 described but did not do now work and are locked by
  tests. The audit fingerprint is a keyed HMAC of the raw upstream text (it was
  computed from the byte count), and still never stores the raw text. The
  correlation key comes from the environment variable named by the new
  `pii.correlation_key_env` policy field and is bound to the masking. The caller
  identity ladder (`wrap --identity`, `MCPGUARD_IDENTITY`, then the client name on
  the legacy protocol era) feeds access decisions and is recorded as
  `callerIdentity` on audit records and as `tunedness.identity*` attributes on
  telemetry events; records written without the field still verify. `mcpguard
  validate` and `wrap` refuse to start when correlation tags are on without a key,
  and when `checkpoint_to: syslog` is configured, which is not implemented yet.
- The manifest gate is wired into `tools/list`, so a changed tool definition now
  halts instead of passing through. The first contact with a server pins its tools
  in `guardlock.json` (`on_first_use: write`, or refuses with `require`); later
  sessions compare against the pin and either `halt` (the default) or `flag`
  (`on_mismatch`). Tool descriptions are scanned and findings are written to the
  lock without removing the tool. A paged `tools/list` is compared as a whole, and
  a `tools/call` is refused while the last list was rejected or could not be
  verified. The new `mcpguard lock show | --diff | --accept` command shows the
  difference and records an explicit acceptance for one server.
- The packages are published under the `tunedness` npm organisation: the command
  line tool as `@tunedness/mcpguard` (the binary is still `mcpguard`, so
  `npx @tunedness/mcpguard` and `mcpguard wrap -- <server>` work as before) and
  the libraries as `@tunedness/mcpguard-core`, `@tunedness/mcpguard-detect`,
  `@tunedness/mcpguard-ruleset` and `@tunedness/mcpguard-proxy`. There is no
  unscoped `mcpguard` package and no `@mcpguard` scope.
  
  Packaging fixes that came with it: the `./testing` export of core and detect and
  the `pii/` entries of the ruleset package pointed at files that do not exist and
  are gone; the packages declare their repository, so provenance-signed
  publishing is accepted; the internal dependencies are real ranges instead of
  `*` (the CLI pins core, detect and proxy to its own version; the ruleset stays a
  caret range so rule updates can ship without an engine release); and every
  package's version constant is checked against its manifest by a test.
- Three gaps in `wrap` closed. A modern-era MCP client could not connect because
  `wrap` only served the legacy era: it now serves whichever era the client opens
  with and refuses a mismatch between the client's and the upstream server's era
  instead of translating. The client's capabilities (roots, sampling and the like)
  now reach the upstream server, on `initialize` in the legacy era and on every
  request in the modern one. The combination rules (tools that are dangerous only when both are called
  within a time window) are evaluated on every call; they were defined and never
  run. With `deny` and enforce mode the completing call is refused, otherwise it is
  flagged and recorded.
- Updated dependencies [45c36fd]
  - @tunedness/mcpguard-core@0.1.1
  - @tunedness/mcpguard-proxy@0.1.1
  - @tunedness/mcpguard-detect@0.1.1
  - @tunedness/mcpguard-ruleset@0.1.1

## 0.1.0

> Not published to npm; the first published version is 0.1.1.

### Minor Changes

- 1d5bdf6: McpGuard v0.1.0 — a security proxy between an AI client and its MCP servers.
  
  `mcpguard wrap -- <server>` puts a transparent guard in front of one stdio MCP
  server. It scans tool results and resource contents for prompt injection with a
  deterministic rule engine, masks PII on the way through, applies per-tool and
  per-role access rules, pins each server's tool definitions against a rug-pull,
  and writes every decision to a hash-chained, tamper-evident audit log. The
  default posture is observe mode: every decision is computed and recorded and
  nothing is blocked, so an operator can measure what enforcement would do to
  their own traffic before switching it on.
  
  **Injection detection** is tier-1 and deterministic: signature rules shipped as
  a separately-versioned data package, plus imperative-mood, hidden-Unicode,
  encoded-payload, egress-beacon and chat-frame detectors, in Turkish and English.
  The score path is integer arithmetic, so the verdict is byte-identical on every
  platform and a committed snapshot pins it with no tolerance. Measured against the
  committed 700-item corpus: **100% catch, 0% false positives** — stated plainly
  as an in-sample ceiling, because the corpus and the ruleset share an author; the
  paraphrase gap a rule engine cannot close is what ADR-003's tier-2 judge is for.
  
  **PII masking** covers Turkish national id, tax number, IBAN and card
  (checksum-gated), phone and e-mail, on its own axis from the injection action.
  **The audit log** never stores raw content — only masked content and a keyed
  fingerprint of the raw. **Manifest pinning** is trust-on-first-use plus a hash
  lock. **Telemetry** is optional, off by default, and hand-written OTLP with no
  OpenTelemetry dependency in the tree.
  
  Latency: added scan cost is **p95 < 20 ms on the reference workload** (the corpus
  median item is 188 bytes, where p95 is a fifth of a millisecond); the cost curve
  by size is published, and a result above ~64 KB costs more, with items over
  256 KB sampled rather than scanned in full.
  
  **Not in this release:** the guarded HTTP gateway (`serve` is deferred to P1;
  protection is in `wrap` mode), health-data PHI redaction (the claim is identifier
  masking), and the local SLM judge (tier 1 is fully deterministic).

### Patch Changes

- Updated dependencies [1d5bdf6]
  - @tunedness/mcpguard-core@0.1.0
  - @tunedness/mcpguard-detect@0.1.0
  - @tunedness/mcpguard-ruleset@0.1.0
  - @tunedness/mcpguard-proxy@0.1.0
