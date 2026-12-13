# Projected native feed API

`native::validate_unifi(&Value)` and `native::validate_nas(&Value, &[&str])`
return an unchanged `Map` after Python-compatible validation. The NAS endpoint
allowlist must come from private site configuration; empty means deny all.
These validators include valid retention-only records. Use
`native::validate_for_admission(event, format, endpoints, now)` at manager intake:
it additionally refuses retention-only records and NAS times over `now + 5`.
Read JSON lines with `strict::Limits::EVENT` (65536 bytes), preserving number
forms and refusing duplicate keys/nonfinite values before these functions.
Do not run these events through `intake::normalize` or recompute their source
digests from the projected object. Wazuh normalization is unchanged.

UniFi codes: `invalid_schema`, `invalid_occurrence`, `invalid_class`,
`invalid_fixed_fields`, `invalid_time`, `invalid_digest`, `invalid_ip`,
`invalid_port`, `invalid_transport`, `invalid_severity`, `invalid_event_hash`.
Malformed IP exceptions from Python's ipaddress library become the fixed
`invalid_ip` code rather than disclosing the address in exception text.

NAS codes: `nas_event_schema`, `nas_endpoint`, `nas_metadata`, `nas_audit_id`,
`nas_occurrence`, `nas_event_integrity`.

Admission adds `retention_only_event`, `nas_retention_only`, `nas_future_event`,
`nas_health_number` (invalid trusted clock), and `unsupported_event` (format).
Both validators enforce the queue's canonical size bound with
`normalized_event_integrity` (`intake.WorkQueue.enqueue_many`). Strict parser
errors belong to the caller. No rejected value is repaired or guessed.

`intake::to_alert` supplies a lossless typed view; it does not grant notification
eligibility or replace validation. `native::queue_priority` takes a validated
native map and returns Python's score/floor: low 25, medium 50. Any other severity
returns `invalid_detector_severity`. Neither format has critical bypass. Python
`intake.priority` can add context/freshness uncertainties without changing score.
Neither format qualifies for `notifications.admit`: both lack verified local
manager provenance and high/critical severity.

Manager obligations, from `unifi_admit.admit`, `nas_sync.admit` and
`intake.WorkQueue.enqueue_many` (constants also in `native`):

- Validate the whole batch before writing: UniFi 1..5, NAS 0..5 (empty probe).
- At most 100 pending/processing per format and ten new IDs per rolling 300 seconds.
- Durably deduplicate across hot, archived and sealed cases, also within batches;
  duplicates use no new budget. Compare archived/sealed body digests.
- Recent IDs are the union of queue creation and admission-history IDs; prune
  admission history after 86400 seconds. Serialize and commit admission atomically.
- Enforce queue byte/event capacity and ordinary-event reservations as well.
- Apply stdin/batch size, process locks and queue permission checks at that boundary.

No receiver/collector/exporter, queue storage, rate limiting, notification sending
or health snapshot publication is implemented here. JSON-lines file ownership,
retry and cursor handling belong to the manager/exporter packages.

`tests/native_vectors/generate.py` was run with python3 against the private
reference source, using only synthetic input. It substitutes only the site-bound
source comparison and NAS endpoint allowlist with example identities. It executes
reference projectors, validators, pre-queue admission gates, priority and
notification eligibility. Fixtures include canonical bytes, IDs, every projected
validator rejection branch, retention/future refusals, occurrence changes,
integer/float/-0.0 time and stored-ID tampering. `SOURCES.txt` fingerprints the
reference files. A fake queue stops execution at the first SQL statement: these
vectors do not claim to test manager-side admission limits or database behavior.

## Context records (`event_context`)

`validate_nas` and `validate_unifi` accept their events only in the exact shape, and an event's
id is a digest of its whole body. Facts that do not fit that shape travel in companion records,
one file each, keyed by `event_id`, written by `spud-feeds` (see its `FEEDSD-INSTALL.md`):

- `spudguard.truenas-audit-context.v1` (`check_audit_context`): who and what for a storage
  audit event: account, login user id, the program without its arguments, session, canonical
  address, the row's own `success`, and a `state` saying why when nothing could be read.
- `spudguard.gateway-event-context.v1` (`check_gateway_context`): for a firewall block, whether
  it is shaped like a late reply between private addresses (`reply_shape`, fixed reason words);
  for a class the decoder does not name, the gateway's own title and its extension key names.

Each check takes exactly the producer's members and bounds and recomputes the record's id. The
records are data for a reader: they never change an event, its severity or its admission.
`spudd` reads them when the site file names them (`[feeds.truenas_audit_context]`,
`[feeds.gateway_context]`), keeps the newest record per `event_id`, and shows them beside the case
and in the brief (`spudd/CONTEXT-BESIDE-CASES.md`).
