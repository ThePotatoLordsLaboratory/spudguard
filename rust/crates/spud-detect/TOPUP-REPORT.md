# Wazuh rule top-up (2026-11-03)

What the top-up added to the typed corpus, and its limits. The interface is in `REPLAY.md`.

## Rules added

Implemented: 591, 40112, 40101, 503, 501, 502, 506, 80710, 5403, 31516, 5719.
Typed dependencies added: 1, 4, 7, 500, 40111; existing decoder parents, 5715/5718 and the
existing failure summaries are reused. Generic success-group rules accept groups the engine
assigned, not groups an event claims.

Three IDs were unresolved then. 547 and 544 have since been recorded as adapter signatures (UniFi
event classes: an ingest mapping, no rule). 11 is still blocked: it seems built into the upstream
engine, and no kept raw alert shows its shape.

## Census

At the top-up, `census.json` had 235 entries: 145 implemented, 80 not yet, 7 adapter signatures,
3 blocked. On 2026-12-10 it has 238: 226 implemented (218 typed and 8 native), 2 not yet, 9 adapter
signatures, 1 blocked. `tests/live_census.rs` checks it against the code.

## State and qualification limits

The first-seen store (FTS) keeps exact typed tuples, at most 192 entries and 64 KiB of component
bytes. FIFO eviction counts `first_seen_evictions` and the aggregate `coverage_gaps`. It is in
memory only, and what may enter it is decided by the normalized adapter. A 256-byte legacy string
form is opt-in and collision-tested. FTS is consumed at decoder admission, including for stop
events and higher-priority siblings; the specification leaves the upstream update timing and
malformed-field behavior unsettled.

Category defaults preserve the normalized API; an explicit category takes precedence. The
single-summary group-history behavior follows the specification's inferred default and was not
tested against upstream. The complete upstream graph, decoder, persistence, resource and live
parity remain unqualified.

The historical generator `build_corpus.py` refuses to overwrite this now hand-maintained corpus and
its fixtures. Tests: `tests/topup.rs`.
