# Context beside cases: package activity, who did it, reply shapes

*What the manager shows beside a case, from the sensor's package records and the receiver's two
context files; and the storage method list, which is held twice.*

**Shown only.** Nothing in this note decides anything (since 2026-11-28 the reviewer is shown it
too, as `explain_context`: see the end of part 1). No case is made, closed, raised, lowered
or folded by it; the closing step, the case level, the folding step, the reserved lane and the
playbooks do not read it. The modules (`package_context`, `event_context`) are called only from
the console's case page (`live_console`) and the daily brief (`daily_brief`), both read-only. A
test decides a PAM change with and without a package update beside it and finds the same rule,
level and outcome (`tests/daily_brief.rs`,
`a_package_update_at_the_same_time_is_said_and_changes_nothing_else`).

## 1. Package activity beside a file change (`src/package_context.rs`)

From the sensor (`../spud-agent/docs/PACKAGE-ACTIVITY.md`): `tail` records with
`data.kind = "package_activity"`, and the `owner_package`, `matches_package`, `package_check`
fields of a file-watch record.

- **Window:** two minutes before the change to ten seconds after, by the times the sensor read each
  record. The file watch sends a change after one second of quiet (at most five; thirty for a writer
  that never closes); the package log is read every second; a package's settings script runs after
  dpkg logs that package's `configure`, and in a long upgrade the unpack lines come a minute or more
  before. dpkg's own times have no zone and are never compared.
- **Looked at:** the evidence store's rows of the same device, at most 4,096 stored before the
  file-watch record and 1,024 after, of source `tail` whose bytes hold `package_activity`; at most 64
  decoded, nearest first. Each is checked again (fixed words, the sensor's character sets and
  lengths); one of another shape is left out and counted; a repeat (same event id) is shown once.
- **Words**, every time with the weak-evidence sentences:
  - "The package manager: dpkg configured libexample-runtime 1.0-2, 2 s before; dpkg upgraded
    libexample-modules 1.0-1 to 1.0-2, 3 s before. The log is root's file, in a folder others than
    root may write. A package log line is weak evidence too: root can write any line in it."
  - origin `unverified`: "(the log could be written by others, so this does not explain the
    change)", and when every line is such: "it does not explain the change."
  - none: "No package manager action reached the manager from 2 min before to 10 s after the change
    (a sensor without a package log source sends none)."
  - the file's answer: "Listed by package libexample-runtime; its content equals what the package
    database records. A match with the package database is weak evidence: whoever can write as root
    can rewrite the database too." (or "differs from it", "the database has no checksum for it", and
    one plain phrase per `package_check` code).
- **Where:** the console's case page of a hot sensor case whose naming record is kept
  (`manager_case_facts.record`): "Package activity", "Package records left out", "Package database".
  The daily brief: a listed high item from sensor records whose naming record is a file change with
  package activity in the window carries `package` = "a package update ran at the same time" (or,
  when every line came from a log others could write, "a package log that others could write shows
  an update at the same time"), said at the end of its text line.

### Shown to the reviewer too, as evidence version 2's `explain_context` (2026-11-28)

The library (`spud_ai::evidence_v2::explain`) now has one optional context item for this note's
three kinds of context, `explain_context`, and the manager fills it in `review_gather::gather`
(file change) and `review_native::gather` (storage, gateway). It is
one item with typed parts, so the
document keeps one place for "what may explain this", the front line has one kind to leave out,
and the budget has one step. Its parts: `package_log` (window, at most four actions with `at`,
`manager`, `origin`, `action` and the package and versions under `untrusted`; `more`,
`left_out`), `package_database` (`listed`, `packages`, `matches`, `check`, the package under
`untrusted`), `who`, `rhythm`, `reply_shape`, `gateway_title`. The actions on the file's own
package come first, then the nearest.

- **Only line 2 and the big model see it.** The front line's state leaves it out, byte for byte.
- **Nothing that decides reads it.** The test `nothing_that_decides_reads_the_context` now also
  names `explain_context` and the functions that make it; a review citing it is read by the
  closing step as citing any context item (`review_gather`,
  `nothing_that_decides_reads_explain_context_differently`).
- **Absent means unchanged.** A case with nothing to say gets no item and no `not_shown` entry;
  its document is byte for byte what it was. A store that is busy longer than the console's holds
  (200 ms wait, 400 ms hold) names the layer `not_available`; the review goes on.
- **Weak evidence, said once, in the instruction**, not in the document (seven lines).
- **Budget:** the first thing left out (before the seed's line is shortened).
- **The export shows it too** (2026-11-28): `spudd export-review-cases` reads the layer with the
  same two functions as live review (`review_gather::package_context_in`, `event_context_in`),
  with the same holds and the same rule when a store is busy or cannot be read, so an exported
  case carries exactly the document the reviewer is sent
  (`an_exported_case_carries_the_explanation_the_reviewer_is_shown`).
- **Practised too** (2026-12-10): the practice-case generator (`spud_ai::verdict_eval::training`)
  writes cases with it, in two stories, `Explained` and `Unexplained`, whose cases show the same
  beside it, so a model has to read it.

## 2. Who did it, and reply shapes (`src/event_context.rs`)

From the receiver (`../spud-feeds/FEEDSD-INSTALL.md`, "Who and what for storage audit
events" and "Gateway event context"; checkers `spud_ingest::event_context`).

- **Settings** (site file, both off unless declared; same members as the record files:
  `path`, `stale_after_seconds`, `new_path_start`):

  ```toml
  [feeds.truenas_audit_context]
  path = "/var/lib/spud-feeds/out/truenas-audit-context.jsonl"

  [feeds.gateway_context]
  path = "/var/lib/spud-feeds/out/unifi-context.jsonl"
  ```

  **An older manager refuses a site file with either section.** Remove them
  before going back to such a build. The new store `event-context.sqlite` is simply not read by an
  older build; nothing else in the state changes.
- **Read:** each file followed from its own place in `follow.sqlite` (`feed:truenas_audit_context`,
  `feed:gateway_context`), 256 lines a poll; every line checked with the receiver's own checker,
  refused lines counted by code and never kept.
- **Kept:** `event-context.sqlite`, the newest record per event id, at most 20,000 per file (the
  oldest stored go first, counted `pruned`); day counts of records, of blocks, and of blocks by
  reply shape and reason (kept 400 days). A record read again replaces its row and is counted
  `repeated`, never twice in the day counts.
- **Repeats:** a storage event with the same server, service, outcome, account and program as the
  64 stored before it: steady when the last four or more gaps are all within a tenth (at least 30 s)
  of their median and the median is at least a minute. "The same event has come every 60 minutes
  for the last 39 hours (40 times)."
- **Words:** "account root (user id 0) ran /usr/sbin/example-task (its arguments are not kept), from
  192.0.2.10, session 3"; an account name that does not look like one is never shown ("an account
  name that does not look like one (21 characters, not shown)"); "Not known: the server returned no
  such row." (one phrase per state). A block: "Looks like a late reply between two of our own
  machines (its source port is a well-known service port). It judges a shape, not intent; the block
  is kept as it was." A class the decoder does not name: "The gateway's own title for this class:
  Example Unnamed Event (device text)."
- **Where:** the console's case page of a storage or gateway case ("Who", "Repeats", "Reply shape",
  "Gateway title"); the brief's listed storage and gateway cases (`event_id`, `source`, `who`,
  `repeats`, `reply`, `title`, said at the end of the line); the brief's "what happened" line
  "Firewall blocks whose context was read: 32 of 40 looked like late replies between two of our own
  machines. Each stays as it was." (`what_happened.event_context`). The counts are by the day the
  manager read the context, not the event's own time (a gateway context record carries no time).
- **Brief and device text.** The listed storage lines now hold the account (only when it looks like an account name), the program
  (printable ASCII, at most 160) and the address.
- **Health:** `feeds.truenas_audit_context`, `feeds.gateway_context` (as the record files, plus
  `repeated`), and `event_context` (`rows`, `rows_bound_per_file`, `pruned`, `store_error`).

## 3. The storage method list is held twice

`spud_ingest::feed_records::WATCHED_METHODS` (the checker the manager runs) and
`spud_feeds::nas_extra::WATCHED_METHODS` (what the receiver writes) are two copies. Today they are
the same 32 names.

**What the manager did before 2026-11-28** with a `METHOD_CALL` record of a method the receiver
watches and its own list does not know: the checker refused the line as `record_shape`; the
manager counted it under `feeds.truenas_middleware.rejected.record_shape`, moved past it and kept
nothing. No finding, nothing in the brief, and the count could not be told apart from any other
broken line: lost, apart from one shared number.

**What it does now:** the same refusal and the same count (nothing renamed), and also: the line is
probed once more with the method put back as one the list knows; if it then passes the checker
whole, the call is counted `methods_not_known` (durable, in the follow store) and its method name
kept in `methods_not_known_by_name` (since the manager started, at most 16 names). The daily brief
says it on a standing line: "Storage audit: 3 call(s) of a method the receiver watches were refused
because this manager's list does not know it (cronjob.create). They are counted, not judged: the
manager needs the newer list." Such a call is still not judged: no finding is made from a record the
shared checker refused.

**To hold the list once, in this order:**

1. `spud-ingest`: make `feed_records::WATCHED_METHODS` the one list (it is the shared crate), and
   have the checker accept a `METHOD_CALL` of any method of the checked form (`method_ok`), marking
   it in the record (`Middleware::watched: bool`) instead of refusing it. Keep the old refusal code
   for every other shape fault.
2. `spud-feeds`: delete `nas_extra::WATCHED_METHODS` and use `spud_ingest::feed_records::WATCHED_METHODS`;
   add the methods it lacks (`cronjob.*`, `initshutdownscript.*`, `system.reboot`,
   `system.shutdown`, `pool.dataset.update`, ACL and permission changes, `rsynctask.*`,
   `cloudsync.*`, `keychaincredential.create/update`) once checked against the server's method
   list.
3. `spudd`: a record whose method is not in the manager's list (`watched == false`) gives the
   generic "other watched call" finding in shadow, and `methods_not_known` stays as the count of
   those. Deploy the manager **before** the receiver whose list grew; with step 1 done first, an
   older manager meeting a newer receiver still refuses only those lines, counted as now.

## Compatibility

- A manager with these features starts on an older manager's state: no table of an existing store
  is changed; the new store is made only when one of the two new sections is declared.
- An older manager starts on the state this one leaves, as long as the site file has neither new
  section.
- Health keys and brief keys are only added: `agent_devices.watch_holes.{sensors_naming,
  sensors_by_root, unnamed_holes, roots_more, groups, hole_detail_omitted}`,
  `agent_devices.named[].health.{fim_hole_roots, fim_hole_roots_more}`,
  `feeds.truenas_middleware.{methods_not_known, methods_not_known_by_name}`,
  `feeds.truenas_audit_context`, `feeds.gateway_context`, `event_context`; brief
  `watch_holes.{named_sensors, groups, by_sensor, by_sensor_more}`, listed items' `package`,
  `event_id`, `source`, `who`, `repeats`, `reply`, `title`, `what_happened.event_context`,
  `storage_methods_not_known`. The settings snapshot gains `inputs.truenas_audit_context` and
  `inputs.gateway_context`.
