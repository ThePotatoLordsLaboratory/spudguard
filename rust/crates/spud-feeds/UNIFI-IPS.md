# UniFi class-200 metadata projection

The source change is not deployed. Class 200 is a gateway-reported threat detection, not proof of a successful exploit or a blocked packet. UDP source filtering does not authenticate the event. Existing source/trust limitations, medium source severity and queue priority stay in force.

New projections add exactly `ips: {"signature_id": <digits or null>, "mapping": "unresolved"}`. Only `UNIFIipsSignatureId` is mapped: 1–20 ASCII digits; other values become null. Signature name, policy and risk are not invented. The summary says a signature was detected; it does not claim that IDS blocked anything. The console labels the bounded identifier as a gateway signature number. There is no routine binding, suppression, closing, action or notification change.

The normalizer keeps its existing content-hash event ID. Legacy objects without `ips` retain their exact bytes and ID, including unclassified class-200 objects. New class-200 objects have intentionally different normalized bytes and IDs. Presence of the exact `ips` object selects the new projection; unknown extension fields and extensions on another class refuse. Two new projections of the same source occurrence remain identical. Retained old events are never normalized again merely to add metadata.

A deployment must pair the new collector with a manager that accepts the extension, preserve the occurrence checkpoint and document how rollback handles already-retained new objects. The old manager does not gain forward compatibility from this source change. Synthetic fixture and source-review acceptance do not establish that rollback or a production migration has happened.

## Mapping version 2: class-200 details and named classes

Status: implemented in `spud-ingest` (validator) and `spud-feeds` (writer); **not deployed**. The receiver writes version 2 by default (`unifi.mapping_version`, see `FEEDSD-INSTALL.md`); `unifi::project` still gives version 1 for parity.

**The marker.** A gateway record with the top-level member `"mapping_version": 2` follows the version 2 rules; a record without it is version 1 and is validated exactly as before (both shapes: the legacy key set, or that set plus the two-member class-200 `ips`), so every stored record keeps its bytes, event id and digest. A record whose `mapping_version` is anything but the integer 2 (1, 3, `"2"`, `2.0`, null) is refused as `invalid_mapping_version`; version 1 is never written explicitly. `schema_version` stays 1 and `source_format` stays `unifi-cef-v1`.

**Version 2 rules.** Exactly the version 1 key set plus `mapping_version`, plus `ips` on class 200 (required there, refused elsewhere). Class-200 `ips` has exactly five members, each always present: `signature_id` (1 to 20 digits or null), `mapping` (`"unresolved"`), `signature_name` and `policy_name` (null, or 1 to 128 characters of printable ASCII, space to `~`, without leading or trailing space), and `risk` (null, `low`, `medium` or `high`). The bounds are one shared definition (`spud_ingest::native::{ips_signature_id_ok, ips_name_ok, IPS_RISKS}`), so the writer and the validator cannot disagree. A value present in the message but refused is written as null and counted in the receiver's `ips_values_dropped`. `signature`, `category`, `action` and `detector_severity` are fixed per class by `native::UNIFI_CLASS_NAMES`; any other class is "Unclassified UniFi event" / `unclassified` / `observed`. Severity, retention-only membership and queue priority are exactly version 1's for every class.

Example (documentation addresses, made-up signature):

    {"action":"detected","category":"ips_detection","collector_id":"unifi-cef-receiver","detector_severity":"medium",
     "detector_severity_raw":"5","dst_ip":"198.51.100.2","dst_port":443,"event_id":"evt-b6caa6e8...",
     "identity_assurance":"unresolved",
     "ips":{"mapping":"unresolved","policy_name":"Example Policy 1","risk":"high","signature_id":"2009967",
            "signature_name":"ET SCAN Example Probe Seen"},
     "limitations":[...],"mapping_version":2,"observed_at":1767225600.0,"provenance":"source_filtered_udp_unverified",
     "schema_version":1,"signature":"Gateway IPS signature detected","signature_id":"200","signature_revision":null,
     "source_digest":"...","source_format":"unifi-cef-v1","source_occurrence":{"sequence":1,"stream":"aaaa..."},
     "src_ip":"192.0.2.1","src_port":123,"transport":"tcp"}

The full bytes are `canonical_v2` in `tests/fixtures/unifi-class-200.json`.

**Class names.** Counted from the old system's local archive of a gateway's messages; each name was given only where the gateway's own event title and message text made the meaning certain.

| Class | Name (version 2) | Category | Severity |
|---|---|---|---|
| 107 | Internet connection restored | wan_status | medium |
| 200 | Gateway IPS signature detected (unchanged) | ips_detection | medium |
| 203 | Firewall traffic blocked (unchanged) | firewall_policy | medium |
| 400 | Wireless client connected | client_lifecycle | low, retention-only |
| 401 | Wireless client disconnected | client_lifecycle | low, retention-only |
| 402 | Wireless client roamed | client_lifecycle | low, retention-only |
| 403 | Wired client connected | client_lifecycle | low, retention-only |
| 404 | Wired client disconnected (unchanged) | client_lifecycle | low, retention-only |
| 510 | Network device firmware updated | software_update | medium |
| 520 | VPN client connected | vpn_session | medium |
| 521 | VPN client disconnected | vpn_session | medium |
| 544 | Administrator signed in to the network application | admin_access | medium |
| 545, 546, 548, 549 | Configuration item created / changed / resumed / removed | configuration_audit | low, retention-only |
| 547 | Configuration item paused | configuration_audit | medium |
| 575, 576 | Access point joined / left a wireless mesh | device_status | medium |
| 578 | Network application updated | software_update | medium |

Every other class, including 11 and 201 (not seen in the archive), stays "Unclassified UniFi event". By design: configuration classes keep today's severity and retention-only status, because most archived configuration events were made by the old defence system itself and raising them without a way to recognise self-made changes would add noise; 544 is medium (as it already was). The staged table's medium for 545, 546, 548 and 549 was not adopted.

**What the manager does with it.** The queue boundary (`spudd` `feeds::Validator`), feed admission, the review (`review_native`) and playbook recognition all go through `validate_unifi` or read only `signature_id`, `category` and `ips.signature_id`, so both versions are handled without a `spudd` change. Playbook recognition is unchanged: a class-200 detection's rule is its `ips.signature_id` in both versions; newly named classes are still not IPS detections. The review shows the version 2 name (for example `administrator_signed_in_to_the_network_application`) and the signature id; it does not show the gateway's own signature name, policy name or risk (showing them needs a `spud-ai` evidence field; not done). The live console lists its fixed fields and does not show `ips` or `mapping_version`.

**Rollback and upgrade order.** A manager built before version 2 checks the key set first, so every version 2 record fails there with `invalid_schema`: the feed counts it under `rejected_invalid_schema` on the gateway input (per-input follow counters; the sixteenth distinct code onward goes to `rejected_other`), moves past the line and carries on. No crash and no retry loop, but the event is not queued by that manager; it stays only in the receiver's output file until rotation. Upgrade the manager first, then the receiver. To roll the manager back, first set the receiver's `unifi.mapping_version` to 1 (or roll the receiver back too). Version 2 cases already queued stay in an older manager's queue (the queue checks the format only at entry) and its playbooks and console still read them, but its model review re-validates the event and refuses to build their evidence: each is recorded as not asked with `evidence_refused`, not reviewed.

A receiver writing version 2 also produces new event ids for occurrences a version 1 receiver already wrote (the marker and words are part of the hashed body), as the class-200 `ips` change did; occurrence checkpoints are unchanged, so a receiver upgrade does not re-read old input.
