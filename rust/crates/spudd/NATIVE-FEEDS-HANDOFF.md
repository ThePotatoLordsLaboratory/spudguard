# Native feeds: event formats and admission limits

The shapes of the projected UniFi and NAS events, and the limits on admitting them. How `spudd`
follows input files is described in [the install guide](SHADOW-INSTALL.md). See also [feed checks](../spud-ingest/NATIVE-FEEDS.md).

## UniFi (`unifi-cef-v1`)

The receiver's row has exactly `id`, `received_at`, `source_ip`, `raw_b64`, `sha256` and
`canonical_json`. The row ID is a positive integer; the stream identifier is 32 lowercase hex
digits. The source address must equal the site's configured one. The timestamp is timezone-aware
ISO text, at most 64 characters. Raw base64 text is at most 87,384 characters; decoded, it is
nonempty UTF-8 of at most 65,536 bytes that matches the lowercase SHA256. A CEF prefix must begin
within the first 1,024 bytes. Stored parsed JSON (at most 1,000,000 characters) must match a fresh
CEF parse canonically; duplicate JSON keys and nonfinite values are refused.

The CEF parse bounds each nonempty header field to 1,024 bytes, extension keys to 128 bytes, the
extension count to 128, and decoded extension values to 8,192 bytes. It checks vendor and product
and its restricted escape grammar, and rejects duplicate extension keys and malformed or control
characters. Projection validates IPs, refuses conflicting source and client IPs, accepts decimal
string ports 1..65535, and maps only TCP/UDP/ICMP/ICMPv6 (otherwise `unknown`). Class IDs use
`0|[1-9][0-9]{0,9}`. Raw severity accepts decimal 0..10 or the five named severities; any other is
rejected.

The normalized event has collector `unifi-cef-receiver`, the raw packet's SHA256 as
`source_digest`, the decimal class as `signature_id`, and medium severity except for the retention
classes 404/545/546/548/549 (low). Class 203 is firewall traffic blocked; other non-retention
classes are unclassified. Source occurrence is `{stream, sequence}`, sequence a positive signed
64-bit integer. Two occurrences of identical packet bytes share a source digest but have distinct
event IDs: the event ID hashes the whole canonical body except itself. Raw CEF names, messages and
admin fields are not copied into the event.

## NAS (`truenas-audit-v1`)

The projector accepts an endpoint from the site's allowlist and exactly `audit_id`,
`message_timestamp`, `event`, `success` and `service`. Services are SYSTEM and SUDO. The timestamp
is an integer 0..4102444800; success is a real boolean; event is 1..128 ASCII characters from
`[A-Za-z0-9_.:-]`. Audit ID is null or 1..64 hex or hyphen characters. Occurrence is an integer
0..6399. Source occurrence is `{endpoint, metadata, occurrence}`, and its canonical digest is
`source_digest`.

The collector is `truenas-audit-` plus the endpoint; the signature ID is `service:event`. Failures
and SYSTEM:ESCALATION get medium severity and the investigate disposition; other successes are low
and only retained. Validation rebuilds the complete expected event and requires canonical
equality, event ID included. No actor, command, address or file body is kept in the event.

Number forms matter to the digests: UniFi's observed time is a float, the NAS message time an
integer.

## Admission limits and deduplication

IDs are checked across hot, archived and sealed cases before new ones are budgeted; a duplicate
uses no budget. Per format, new IDs face 100 pending or processing events and 10 admissions in a
rolling 300-second window. Admission history older than a day is pruned. A refused batch accepts no
IDs and is retried later.

High and critical events (by `detector_severity`) have an allowance of their own: 30
per 300-second window (`manager_feed_urgent`, refusal `feed_urgent_window_limit`) and
50 pending places beyond the 100; they are not counted in the 10 of lower events. When
a lower line waits (its window, the pending limit, or no room in the working store but
the high share), the manager reads up to 200 lines behind it, at most once a minute, and
admits the high and critical ones now; the position does not move, so the in-order read
reaches them later as duplicates (same event id) and each is stored once. A flood of
lower lines therefore delays only lower lines (10 per window) and high lines more than
200 lines behind the waiting one; a flood of forged high lines uses up their 30 per
window, and real high lines then wait in order behind it.

The queue checks native events again (hash, the 65,536-byte normalized limit, duplicates within a
batch, archived and sealed body digests), and its own byte and event caps apply. Native events
never go through Wazuh normalization, and their source digests are never recomputed from projected
JSON.
