# @tunedness/mcpguard-ruleset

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

## 0.1.1

### Patch Changes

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

- The ruleset's `engineRange` moves from `^0.0.0` to `^0.1.0`. Before 1.0 the
  minor is the compatibility line, so the rules in this package now load on
  `@tunedness/mcpguard-detect` 0.1.x and no longer on 0.0.x. Rules, lexicons and
  the ruleset version (`0.1.0`) are unchanged.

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
