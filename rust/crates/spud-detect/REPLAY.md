# Detection replay contract

`baseline_rules()` returns 218 independently authored revision-1 definitions.
`RuleEngine` selects one terminal ID/level, including zero-level terminals. `log`
separates positive `no_log` seeds from alert-visible matches. This API has no AI,
notification, persistence, transport or response connection. Existing BN-01/02/07
`Detector` remains a separate admission API. Neither API enables the other.

Callers supply authenticated `asset` and a borrowed normalized field map; its
strings remain untrusted evidence. Static keys used by this corpus are `decoder`,
`message` (predecoded body), `url` (raw, never decoded), `status`, `user` (destination
user with source-user fallback, for rule predicates only), `srcip`, `dstip`,
`dstport`, `file`, `fim.kind`, `audit.*`, and `defense_flow_type`. For a same-user
clause use `dstuser`, never the fallback `user`. Names are normalized by the
adapter; values preserve original spelling. FIM scan/baseline events must not be
normalized into change kinds. Decoder selection, provenance checking and audit
assembly happen before this API; this crate does not authenticate field content.

Clock is injected manager processing-wall seconds, in admission order. This is
REA compatibility mode; source/log timestamps do not drive frequency or ignore.
A backward processing clock is rejected without advancing history; this safety
choice differs from upstream wall-clock rollback. BN-07's existing event-time
joins and monotonic liveness remain independent. No clock reads, sleeps or I/O
occur in the engine.

Event time (opt-in, 2026-11-12): `RuleEngine::with_event_time(window)` builds a
separate engine whose `submit(token, event, event_seconds, processing_seconds)`
counts by each event's own time with a per-asset reorder window of at most 3600 s;
`evaluate` is refused there and unchanged everywhere else. Events are held and
evaluated per asset in event-time order; one more than `window` behind its asset's
newest event, or older than one already evaluated, is late: direct match only, no
counting. The exact guarantee, its limits and bounds are in the module comment of
`src/engine/event_time.rs`. Snapshots of such an engine use schema v2 (v1 plus
per-asset clocks); v1 snapshots still load. `Predicate::IfMatched` fires only after
an earlier rule's match for the same asset (and chosen same fields) within a window.

Parent lists are OR attachment points. Zero-level priority comes first, then
numeric level descending, then authored installation order; the first returning
child wins. Only positive final terminals referenced by a stateful consumer enter history. Timeframe equality is
inclusive. Same-field selectors require presence and raw-string equality;
different-static selectors exclude equal present values without computing a
unique set. Correlation marks the first eligible prior seed (except frequency 2)
and current record before rule-wide ignore; ignored children fall back to their
current parent. Cooldowns span all assets sharing this engine instance. Use one
instance for a replay partition with shared rule-wide cooldown ownership.

Input is limited to 16 KiB, 32 fields, 128-byte names and asset ID. History is
partitioned by consuming rule, authenticated asset and that rule's same-field tuple
(a "key"). Each key has at most 192 records and 32 KiB conservatively charged storage.
Only same/different fields are copied. Expired records are removed before evaluation,
preserving inclusive timeframe boundaries.

Key bounds (since review F1, 2026-11-27). One rule holds at most 32 keys for one
machine (`HISTORY_KEYS_PER_RULE`) and at most 1024 keys over all machines
(`HISTORY_KEYS_PER_RULE_ALL_ASSETS`); all rules together hold at most 4096 records and
2 MiB charged (unchanged). A new key is no longer refused at a bound:
- at the per-machine bound, that machine's least useful key of the rule gives way;
- at the all-machines bound, the machine holding the most keys of the rule gives one up
  (on a tie the event's own machine, then the first by name);
- at the record or byte total, the machine holding the most charged bytes (on a tie the
  event's own) gives up its least useful key of any rule.

"Least useful" is: least progress toward the rule's threshold (records since the rule last
fired, capped at the records the threshold needs), then the key whose newest record is
oldest, then the key created first. So a key close to firing is kept while keys with fewer
records exist, and a flood of single-record keys gives way to itself. One machine's keys are
given up for another machine only at an all-machines bound, and then the heaviest machine
gives way first. The key being admitted is never given up; if it is the only key left on
that machine its own oldest record makes room, and if it holds nothing the new record is
refused. Same-key pressure replaces only that key's oldest record, as before. Below the
bounds nothing changes.

Every record lost (refused, or with a key given up) increments
`history_evictions[consumer_id]` and `coverage_gaps`; ordinary expiry does not. Keys given
up or refused are counted per rule in `key_losses` (`given_up`, `refused`, `last_second`,
`until`; not saved, so they restart at zero), and `rules_losing_keys(now)` lists the rules
that lost a key within their counting window, so a manager can show "this rule is not
seeing everything". The caller must persist a coverage-degraded observation. The saved
state format did not change: an older build reads a newer state and trims it to its own
32-keys-per-rule bound, counting each dropped record as a loss.

Rules whose same fields an attacker can choose (the source address in a log line, which a
remote client picks, and which any local user who can write to syslog can write): every
rule keyed on `srcip` (5551, 5703, 5712, 5720, 5763, 31151 to 31154, 31161 to 31163,
100765, group rules 40111 and 40112), and 100761 (`srcip`, `dstip`). Rules 5705, 5714
and 5719 have no same field: one key per machine. `history_bytes()` reports conservative charged
storage, and the offline CLI surfaces all these counters. Retained history is
bounded by 2,621,440 bytes including its preallocated record array (compile-time
record-size assertion), excluding allocator bookkeeping and authored rules.
These finite budgets cannot guarantee correlation after reported capacity loss;
large thresholds or high tuple cardinality require operator sizing/partitioning. This is not an unbounded production history or a
measured 4 MiB aggregate-memory receipt. Corpus and configuration counts are
bounded; patterns use Rust byte regex, ASCII classes and fixed compiler/DFA
budgets. Runtime event fields never become regex syntax or commands. No regex
backreferences, lookaround, script/plugin loader or upstream dialect interpreter
exists. Author-controlled IR is trusted configuration, not a remote rule API.

`routine::RoutineSessions::classify` accepts bounded strict JSON and returns a
"routine" label. Inside this crate the label changes no rule match, severity or
enforcement state. It is not retention only, though: in the manager (`spudd`) a record
labelled routine is still evaluated by the rules (it can seed and count toward a rule),
but no case is made from it, even when a rule matched it. The live follower counts it
(`routine` in its poll report) and stores no copy of it; the original stays only in the
followed source file. Replay marks it `admission: "routine"`. The manager does not call
this module today: it uses the routine classifier in `spud-ingest` (same site file and
rules); this copy serves replay and parity tests. Either way the label is decided from
fields the watched machine writes (program name, rule, decoder, command text, process
id), so a local user who can write such a line can make it look routine; binding the
label to an authenticated source is not done here (review F11).
The adapter supplies authenticated collector identity, scopes each session object
to collector/device/inode/epoch and commits its context with the source checkpoint.
It must reset context on source replacement;
this in-memory replay object does not open production checkpoint storage. Labels
cover fixed integrations, admin key/PID sessions, exact nas-exec stopgaps, exact
supervisor run-as and every enumerated routine audit argv. Production counter
names and database disposition remain integration responsibilities.

`census.json` has an explicit status for each of 238 IDs: 226 implemented (218 typed rules and
eight native rules, `native:<Rule>`), nine `adapter_signature`, two not yet implemented and one
blocked.
`live_census.rs::census_matches_the_code` fails when census and code drift (ids,
levels, statuses, totals).
Implemented means normalized minimal-subtree fixtures, not qualified live parity.
It records the 30 unnamed external descendants that cannot be inventoried from
these inputs. Nothing is owner-approved for dropping or deployment. Complete
category/group graph installation, remaining audit/web rules and remaining external
descendants block replacement. Owner canary/vulnerability predicates now have normalized replay fixtures; full alert projection remains unqualified.

Additional parity gaps: no complete decoder or legacy expression dialect port,
full groups/downstream alert projection, exact first-occurrence attachment graph,
different-dynamic missing-field semantics, persistent
rule-generation/reload/overwrite fencing, durable dedup/outbox, event-time reorder,
or eviction fair between sources inside one machine (keys are fair between machines). Caller must deduplicate replay admissions. Native range,
upstream differential, fuzz campaign, performance and shadow qualification have
not been run.


Live-gap addition (offline): `tests/fixtures/live_ids.json`
contains all supplied observed IDs without counts. `live_census.rs` requires a
unique census entry for each snapshot ID. Refresh that fixture when a new live
inventory is supplied; this test does not contact production or discover new IDs.

`adapter_signature` means an existing Python ingest mapping, not a Rust rule or
Wazuh rule. UniFi 400/401/402/403/200 use the adapter default classification;
203 has the explicit firewall mapping. SYSTEM:ESCALATION uses NAS metadata.
Owning sources and ingest mappings are recorded per census entry.
No signatures were derived from the disabled synthetic telemetry adapter.

The own-source rules 100500 and 100720–100723 use normalized JSON fields.
100720 is the required parent for the three suffix children. Matching is
case-sensitive, preserving the authored anchors and non-whitespace predicate.
The original no_full_log option has no equivalent in this rule-selection IR;
no full-log suppression or transport qualification is claimed. ID 11 remains blocked: nothing retained shows what produces it.


Top-up adoption (2026-11-03): category roots 1/4/7 and parent 500 are typed.
Explicit category wins; for backward-compatible normalized callers, omitted
category defaults to syslog for su/sudo/pam/sshd/auditd, web-log for that decoder,
and ossec for that decoder. Another web decoder must supply category=web-log.
This is an adapter convention, not a raw-log decoder. No native decoder was added.

`Predicate::Group` is immutable author-assigned metadata. `CurrentGroup` attaches
a rule to a currently traversed member; event fields cannot add memberships.
Final selected history stores only that terminal's own groups. 40111 counts
12 individual failures within 160s, same raw srcip and asset. 40112 requires one
prior failure summary within 240s, same raw srcip and asset. 40101 is installed
first at equal priority and resolves present dstuser before srcuser. Existing
PAM and SSH success parents are labeled; other installed families can supply
a qualified typed group node without changing these generic rules. Unimplemented
service parsers and abstract group indexes are not implicitly enabled. Group
search marks the selected prior summary (and current record); this follows the
specification's inferred single-summary contract, not measured Wazuh parity.

Decoder-qualified normalized input sets `fts.eligible=true` only after a valid
FTS child capture, with nonempty location and srcuser (sudo/su) or extra_data (ossec).
The reported decoder name is the `decoder` field. Caller body/user strings alone
do not establish decoder qualification. State stores the exact tuple, preserving
component boundaries (TypedV1). It is bounded by 192 tuples AND 64 KiB of component
bytes, excluding allocation overhead. FIFO eviction increments both
`first_seen_evictions` and aggregate `coverage_gaps`. Restart clears the store.
FTS is independent of asset/srcip/target user/command and is consumed before rule
selection, including stop events and higher-priority siblings. Missing/empty
components do not consume state. These update-order/malformed-field choices are
explicit local behavior; the specification leaves upstream edge parity unsettled.
`with_legacy_fts()` explicitly opts into space-joined, 256-byte-truncated keys;
separator/long-field collisions are intentional in that mode and fixture-tested,
not an assertion of fully qualified legacy persistence/update timing.

Tests for the new paths are in `tests/topup.rs`; the historical generator is
fenced against overwriting the now hand-maintained corpus and fixture inventory.
See `TOPUP-REPORT.md` for what that addition covered and its limits.

Native second opinion (2026-11-12): `native_finding(&NativeRecord)` returns at most one
native finding for one sensor record (code, level floor, plain-words label from
`native_label`, one to three category words), pure and bounded like the Detector.
A typed alert for the same record names the case; neither suppresses the other.
