# @tunedness/mcpguard-detect

## 0.2.0

### Minor Changes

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

## 0.1.1

### Patch Changes

- 45c36fd: The ruleset digest now covers the lexicons as well as the rules. The imperative
  and encoding detectors read the lexicons and they move the score, so two
  rulesets with the same rules and different lexicons used to carry the same
  digest and could decide differently. Every ruleset's digest changes with this
  release. Audit records written by an earlier engine version carry the old
  formula; reproduce them with that engine version, which ADR-009 already
  requires.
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
