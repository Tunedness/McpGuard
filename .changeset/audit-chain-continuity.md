---
'@tunedness/mcpguard': patch
'@tunedness/mcpguard-core': patch
---

The audit hash chain now continues across processes. Every `wrap` and `serve` process used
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
