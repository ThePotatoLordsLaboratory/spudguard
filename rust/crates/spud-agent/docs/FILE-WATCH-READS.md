# The file watch's reads, and every "not recovered"

*Plain record of every place where the file watch, or what it keeps, reads something and a failure could be dropped or turned into a default,
and of every condition that makes the sensor say "not recovered". Nothing here is "silent, reason
unknown". Each row is one of:*

- **SORTED**: the failure is put in one of three kinds ([`read_failure`](../src/fim_watch.rs)):
  *gone* (ENOENT, ENOTDIR, ELOOP, another inode or kind under the read: nothing to read, the
  thing's own event or the next scan says what happened), *closed* (EACCES, EPERM: a hole, the
  closed folder named), *unread* (anything else: I/O error, ENFILE, EMFILE, ENOMEM, an EINTR that
  persists after three tries). Unread is counted, recorded (a gap row and a `fim_loss` latch with
  its own cause) and makes what it belongs to known not whole.
- **DELIBERATE**: ignored or defaulted on purpose, with why it cannot hide a change or leave a
  "not recovered" standing.

## 1. Reads of the file system and of the sensor's own state

| File, function | What is read | What a failure does now | Kind |
|---|---|---|---|
| fim_watch.rs, `enumerate` | a scan's walk: open of each folder, its listing, each entry's metadata | gone: skipped; closed: the folder becomes a hole (`fim_scan_denied_unlisted`, at most 256 per walk, the rest counted); unread: `fim_scan_unread_reads`, the scan not whole and proves no deletion, a gap and latch `fim_scan_unread` once per scan and root. EINTR tried three times | SORTED |
| fim_watch.rs, `enumerate` | `fs_type` of a folder | an unreadable type is not "excluded", so the folder is read | DELIBERATE: the failure only ever makes the walk read more |
| fim_watch.rs, `reader_enumerate` | the root reader's view of a covered root | no usable view, or a partial one: the scan is cut short (`fim_scan_truncated`, not whole) | SORTED |
| fim_watch.rs, `observe` | the open of the entry's folder, the entry's metadata, a link's target | gone (or replaced) under the read: no outcome, its own event follows (no deletion claimed from a race); a plain "not there": absent; closed: `Denied(folder)`, the closed folder becomes a hole, nothing under it reported gone; unread: in a scan, the scan not whole with a gap and latch `fim_scan_unread`; for an event, see `event_read_failed` | SORTED |
| fim_watch.rs, `reader_observe` | an entry in the reader's view | not listed while the view is partial: no outcome (the scan is already cut short). Hash deferred by the reader's per-run budget: its metadata is used (`hash_status: "deferred"`, no content hash; a change of size, mode, owner, times or inode is reported, the content said to be unverified; the same metadata and an old hash keep the old hash, as for `metadata_only`), and the scan is not whole (`fim_reader_unread_entries`; no latch of its own: it would latch every scan on a healthy machine whose reader place outgrows the budget; deletions still reported, the listing was complete) | SORTED. The reader uses again the previous run's hash of a file whose fields are unchanged, and verifies every kept hash by a full read again within a bounded number of runs (docs/ROOT-READER.md, with the bounds), so an over-budget place is hashed in full over a bounded number of runs and is not deferred at every run. **Remaining limit**: where the files written between two runs exceed the changed files' share (12 MiB) at every run, a file far down that place can wait as long as that lasts |
| fim_watch.rs, step 1 (events) and `event_read_failed` | an event's path read after it settles | unread: the path stays pending and is read again, 5 reads in all, 1, 2, 4 and 8 s apart (about 15 s); then `fim_event_unread_paths`, a gap and latch `fim_event_unread`, and a request to read the root again: a request of its own, which the end of a scan under way does not clear (that scan, which passed the path, is marked not whole). The root becomes eligible for that re-read at once when no such re-read started in the last 5 minutes, otherwise when those 5 minutes from the start of the last one are over (`EVENT_UNREAD_RESCAN_MS`); it then starts at the next scan start, that is when the scan under way (one root's, at any time) has finished and no scheduled scan overdue by more than 10 minutes (`SCAN_OVERDUE_MS`) comes first; any scan of the root that starts answers it. Lost paths that come while a request is pending share it, and no path moves the window. Not kept across a restart: every root is scanned at start anyway. Counted in `fim_event_rereads` | SORTED |
| fim_watch.rs, `advance_jobs` | the look after a hash that did not finish (changed, unreadable, gone) | unread: an event's path as above; a scan's entry makes that scan (or, once finished, its root's newest scan) not whole, with the gap and latch `fim_scan_unread` (`root_unread`); closed: a hole | SORTED; reached in the tests by fault injection (`a_failure_reaches_the_owning_scan_even_after_an_event`, cause `unread`: the content read fails, then this look fails) |
| fim_watch.rs, `advance_jobs` | the open of a hashing job's folder | any failure: the job ends and the entry is looked at again by `observe`, which sorts it | DELIBERATE: handed to a sorted read |
| fim_watch.rs, `drive`; fim_hash.rs, `HashJob::feed` | a file's content for its hash | a file that changed under the read (another identity, size or times): read again, at most 4 tries, then `unstable`; gone: looked at again; any read that failed: `unreadable` | SORTED (told in the record itself) |
| fim_watch.rs, `drive` | the look at the path after its content was read in full | the same file: the hash stands; another file at the name: read again (as a change); gone: looked at again; closed or unread (EACCES, EIO, ...): `unreadable`, never "changed" | SORTED |
| fim_watch.rs, `advance_jobs` | a hash spread over several steps whose content read failed | the entry is looked at again for its metadata and keeps `unreadable` (the look, with its tries used, would have said `unstable`) | SORTED |
| fim_watch.rs, scan step and `root_content_unread` | an entry of a scan whose content could not be read where a hash is expected (`unreadable`, from the sensor or the reader) | counted (`fim_scan_content_unread`); the scan (or, when the hash ended after the scan, the root's newest scan) is not whole: it proves nothing about the content; and it is told to the manager, as what is true now, in the rich record's `fim_coverage` (`by_cause.content_unread`, `content_unread_files`) until the root's next whole scan. No latch of its own: a file the sensor's account may not read would latch every scan on a healthy machine | SORTED |
| fim_watch.rs, `judge` | content not read (`unreadable`, `metadata_only`, `deferred`, a link not followed) with the metadata exactly as in the baseline, which has a hash | no record; the baseline keeps its hash; counted (`fim_hash_kept_unread`) | DELIBERATE: knowing less of a file is not a change, and keeping the old hash keeps the next real change comparable. It is not silent: an `unreadable` or `deferred` content in a scan makes the scan not whole (rows above), and that reaches the manager in every rich record (unless the record is cut for size, in the order of section 3), with no latch, as `fim_coverage` (the cause and the file count), until a whole scan |
| fsutil.rs, `open_regular_at` | opening a file to hash it | a store error the mapping does not name: EIO | DELIBERATE: the cautious kind; the hash then ends `unreadable` |
| fim_watch.rs, `watch_root` | making a root's watches: open, listing, each entry's metadata | gone: nothing; closed: a hole (`fim_watch_denied_unlisted`); unread: `fim_watch_unread_reads`, `watch_whole=0`, a gap and latch `fim_watch_unread` once per establishment and root, made again after 60 s, then twice as long after each further failure, at most an hour (`REWATCH_MS`, `REWATCH_MAX_MS`). "One root a step" bounds only these scheduled re-watches; other work also makes watches in a step: a scan's start (one root), the minute's look for absent roots, a new folder. A file root (no walk) sets its watch evidence to "does not apply" | SORTED |
| fim_watch.rs, `watch_new_subtree` | a folder that arrived (made or moved in): its open and listing | gone: nothing; closed: a hole; unread: `fim_watch_unread_reads`, `watch_whole=0`, a gap and latch `fim_watch_unread`, the root's watches made again: a reconciliation at once, then the scheduled re-watch, 60 s after a failure and twice as long after each further one, at most an hour. This failure and a reconciliation's re-watch failing in the same step count as two, so the first wait is then 120 s | SORTED |
| fim_watch.rs, `add_watch` | the open of a folder to watch | the root missing: an `absent` hole; a folder below replaced under the walk: gone; closed: a standing hole; anything else: an `unresolvable` hole that latches `fim_loss`. EINTR tried three times | SORTED |
| fim_watch.rs, `add_watch` | the kernel's watch (`inotify_add_watch`) | over the user's limit: `failed` hole (latches); no permission: standing hole; other: `failed` hole (latches) | SORTED (the kernel call is not interrupted by signals) |
| fim_watch.rs, `drain` | the kernel's event queue | a read error: counted (`fim_inotify_read_errors`), the next step reads again | DELIBERATE: a failed read consumes no event; the events stay queued; a full queue is its own event (`fim_inotify_overflow`, a loss with its re-read) |
| fim_watch.rs, `drain` | removing a watch after `IN_IGNORED`, an unmount, or the folder moved or removed (`IN_MOVE_SELF` does not drop the kernel's watch, so its removal is attempted) | the result of the removal is ignored | DELIBERATE: whatever the removal does, the loss itself is recorded independently (`fim_watch_invalidated`, a re-read of the root), and the watch is made again by that re-read |
| fim_watch.rs, `drain` | the targets of an event's descriptor | none known: the event is not attributed | DELIBERATE: a descriptor no longer in the map belongs to a watch already dropped, whose loss was recorded |
| fim_watch.rs, `created_not_written` | whether a new path is a regular file of one link | any failure: not waited for, looked at now | DELIBERATE: only decides when to look; the look itself is sorted |
| fim_watch.rs, `holder_is_the_systems` | the owner and mode of the folder holding a new file | any failure: held to the account rule (stricter) | DELIBERATE: a file refused by that rule is told once per scan (`fim_inventory_full`, a gap and latch) |
| fim_watch.rs, `compare` | a file's content for its package checksum | any failure: the record says it could not be compared | DELIBERATE: the content hash is already in the record; only the extra comparison is missing, and it says so |
| fim_watch.rs, `end_gone_holes` | whether a hole's folder still exists | only gone (ENOENT, ENOTDIR, not a folder) ends a hole; any other failure keeps it | DELIBERATE: a failure never ends a hole |
| fim_watch.rs, `closed_folder` | which folder on the way is closed | not found (the path changed meanwhile): the whole path is named | DELIBERATE: a hole is still made, for a deeper name |
| fim_watch.rs, `watch_reader_dir` | the root reader's folder, to watch it | not there or refused: no watch (`fim_reader_watch_failed` for a refusal) | DELIBERATE: the watch only makes the sensor look sooner; the reader is looked at every 5 s anyway, and that look is sorted (below) |
| fim_reader.rs, `look` | the reader's folder and state file | not there: `missing` (or `not_installed` before first use); anything else: `refused` with a code; the roots go back to the sensor's own reads, its denied folders are holes labelled by why, and `fim_reader` latches after prior reader use and its grace (a reader never yet usable does not latch it) | SORTED (as reader status) |
| fim_watch.rs, `baseline`, `apply`, `known_hashed`, step counts | the sensor's own baseline rows | no row: a new entry; a value that does not convert (a negative number, an unknown kind or hash status): a default | DELIBERATE: this code writes only valid values (a default is reached only by a row damaged outside the sensor, which a default may then match on disk, an owner 0 for example); a hash status an older build does not know reads as `metadata_only` there |
| fim_watch.rs, `start`, `cover_failed_episode`, `standing_gap`, `hole` and the rest | the sensor's own FIM tables | every database error is returned (the step fails, the supervisor counts it); a failed re-read stored without its place (a draft never released) is covered by any later whole scan | DELIBERATE: no error is dropped; the draft case only removes a "not recovered" |
| fim_watch.rs, `start` | the kernel's file watch (`Inotify::init`) | none given: `fim_watch_now.realtime = 0`, a gap and latch `fim_realtime_unavailable`, the roots' watch evidence "does not apply" | SORTED (Table 2 has the condition) |
| fim_watch.rs, `identity_from_passwd` | the account list, for an approved account's roots | not readable or no such account: the source does not start (`fim_identity_unknown`, a failing source) | DELIBERATE: told as a failing source |
| fim_watch.rs, lookups of `roots`, `dirty`, `jobs`, `holes`, `reader`, `packages` by index or key | memory, not a read | a missing entry: nothing to do | DELIBERATE: the indexes come from the same collections; a missing reader or package index means it is not configured |
| fsutil.rs, `io_errno` | the error number of an I/O error | none given: EIO | DELIBERATE: sorted as unread, the cautious kind |
| fsutil.rs, `Stat::from_raw` | a file's size | negative: 0 | DELIBERATE: the kernel never gives one; a 0 would differ from the baseline and show as a change |
| state.rs, `counter`, `sequence`, `latch_rows`, `order_now` | counters, sequences, latch rows | a missing name: 0; a value that does not convert: 0 or the largest | DELIBERATE: a missing counter has counted nothing; every value is written by this code within range |
| state.rs, `count_syncs` | SQLite's automatic checkpoint | the result is ignored | DELIBERATE: as SQLite's own automatic checkpoint; a later commit tries again |
| state.rs, `latch_with` | rolling back a failed latch write | the rollback's own result is ignored; the first error is returned | DELIBERATE: a rollback fails only with the connection broken; the caller sees the write fail either way |
| state.rs, `prune_marks` | the marks against their latch rows | rows that do not match are removed | DELIBERATE: it can only remove an answer, never give one |
| health.rs, `fim_keys`, `hole_list`, `fim_loss_causes` | the FIM tables, for the record | no table or row: the member absent or null; a row of another shape (a root id or reason this build does not write): left out of the names and counted in `fim_watch_hole_list_rest` (holes), or left out (causes) | DELIBERATE: rows not of this build's shape cannot be shown safely; the counts still say how many holes there are |
| recovery.rs, `recovered`, `fim_known_broken`, `delivered` | marks, evidence stamps, FIM state, the spool's acknowledgement | no mark: no answer; no evidence, no table, no acknowledgement: not recovered (or, for `fim_loss`, no condition) | DELIBERATE: every default is "no answer" or "not recovered", never "recovered" |

## 2. Every condition that makes a kind say "not recovered"

"Healthy work" below is what a machine with nothing wrong does by itself. "The next scan" of a
root comes, by default, 12 hours after its previous scan ended (scans run one after another, so
a slow scan delays the others; the interval is the build's setting, valid up to seven days): a
default, not a deadline. After a rollback to `4b26af4` (or `d521919`) and back: the older build
does not write the order, the marks, the new flags or `last_episode`; on re-upgrade the start
removes every mark that no longer matches its latch row (an occurrence the older build retired,
made again or counted since: that fault gets no answer); a mark that still matches an untouched
occurrence stays, which is safe, since its evidence is the same as before the rollback. Every
flag below is set again by this build's own work as given.

| Kind | Condition | Set by | Cleared by | Why it cannot stay set where nothing is wrong |
|---|---|---|---|---|
| `uplink_incomplete`, `audit_incomplete` | records spooled up to the fault not acknowledged, or no acknowledgement since | the fault's mark | the manager's acknowledgement of them | a working uplink is acknowledged within about a minute; a mark from before a rollback is removed at start when it no longer matches its occurrence, and kept (rightly) when it does |
| `source_loss`, `journal_loss` | the above, or a gap row given out up to the fault still waiting for acknowledgement | the mark and the gap rows | each gap's report acknowledged (rows are reported one per health turn, about one a minute) | the rows drain by themselves; an older build reports and releases the same rows |
| `fim_reader` | the reader not `ok`, or no check since the fault | the latch (after the reader stayed bad past its grace) | a check that finds it `ok` (saved on a change of status and at each new state file) | each reader run writes a new state file, so a healthy reader is checked and saved; after a rollback the older build keeps `checked_ord` as it was, and the next run after re-upgrade writes it |
| `source_incomplete` | no turn saved since the fault began, or a source failing now | the latch; the source's status | a saved turn begun after it, and every source `ok`, `new` or `retired` | turns are saved whenever a source is served or the clock mark is due; a healthy source is `ok` |
| `health_incomplete` | no health record built after the fault admitted | the latch | the next admitted record | records are admitted every minute |
| `audit_retirement_incomplete`, `scheduling_clock_uncertain` | no turn saved since the fault began | the latch | a saved turn begun after it | as above |
| `fim_loss` | a re-read after lost events under way (`open_ms`) | an event loss | the re-read finishing, or an hour later as `late`, or the next start as `open_at_start` | at most an hour, or until the next start |
| `fim_loss` | the last re-read failed (`last_episode` `cut_short`, `late`, `open_at_start`) | a failed re-read | a later loss with a good re-read (`recovered`), or every root's next whole scan begun after it (`covered`, a full scan standing in for the re-read: never "recovered") | every root is scanned at start and at each next scan. **Except** on a machine where a root is never scanned whole: a reader place over its hashing budget (row below), a file whose content the sensor may not read, a listing over its bounds. There the failure is never `covered`, and it stands until a later loss is re-read whole or the latch retires |
| (no kind: the rich record's `fim_coverage`) | a root's newest finished scan not whole, with its causes | `finish_scan`, `root_unread`, `root_content_unread` | the root's next whole scan; the root leaving the pack | it says what is true now and is replaced by each root's next finished scan; absent when every root's newest scan was whole. It is not a "not recovered": it is told with or without a latch |
| `fim_loss` | a root's newest finished scan not whole (`last_scan_whole=0`) | a scan cut short, with a read that failed, with content that could not be read where a hash is expected, with an entry the reader deferred, or ended at its limit (`hash_unfinished`, `walk_unfinished`, section 6) | that root's next whole scan; the root leaving the pack (cleared at start, every such row) | cleared by the root's next whole scan (at start, minutes; then the next scan, 12 hours by default); a stale 0 from before a rollback is replaced by the first scan after re-upgrade. **Except** where the cause is standing: a file the sensor's account may not read stays `unreadable`; a reader place whose files written between runs exceed the reader's share for changed files (12 MiB) at every run keeps entries deferred. On such a machine a `fim_loss` latched for another reason says "not recovered" until the latch retires (24 hours of running without it recurring; a further loss starts that again), not within the next scan. That is true, not stale: part of that root is not read |
| `fim_loss` | a root's watch last made with a read that failed (`watch_whole=0`) | `watch_root`, `watch_new_subtree` | its watches made again without a failure (every scan, and after a failure 60 s, then twice as long each time, at most an hour); "does not apply" (null) when no watch is made: a start with real-time watching off or unavailable, a root whose id is now a file root, a root covered by the reader; the root leaving the pack | made again within the wait while it fails and at every scan; and evidence that no longer applies is set to "does not apply", never left at 0 |
| `fim_loss` | the real-time watch not made at the last start (`fim_watch_now.realtime=0`) | the start | the next start that makes it (or real-time watching not configured) | written at every start |
| `fim_loss` | a folder with no watch and nothing covering it (a hole other than `absent` and `covered_by_reader`) | `hole`: a watch refused, a link, the watch bound, a closed folder, a reader not covering now | the folder watched, gone, or covered by the reader; all holes of the pack's roots are made again at every start; a root that left the pack loses its holes at start | the holes are what is true now: each is rebuilt at start and ends as soon as its cause does. A folder closed on purpose stays a hole: that is a real lack of coverage, and it makes `fim_loss` say not recovered only while `fim_loss` is latched |
| any kind | its latch has no mark of its own (an older build made it or counted it since) | — | — | no answer at all, not "not recovered" |

## 3. What the manager is told about coverage now

The rich health record's `fim_coverage` (absent when every watched root's newest finished scan
was whole):

`{"by_cause":{"content_unread":1},"content_unread_files":1,"reader_deferred_files":0,"roots_not_whole":1}`

- `roots_not_whole`: roots whose newest finished scan was not whole; a root that left the pack
  is cleared at start and not counted.
- `by_cause`: of those, how many had each cause at that scan (only causes above zero): `cut_short`
  (a listing or scan cut short by a bound), `unread` (a read that failed), `content_unread`
  (content not read where a hash is expected), `reader_deferred` (entries the root reader put
  off), `hash_unfinished` and `walk_unfinished` (the scan ended at its limit, section 6). A root
  can count under several.
- `content_unread_files`, `reader_deferred_files`: those of the newest scans, summed over the
  roots, each at most 4,096.
- Kept per root (`fim_roots.last_scan_causes`, `last_scan_content_unread`,
  `last_scan_reader_deferred`), so it survives a restart. Rich record only.
- When the record would not fit it gives way after `fim_loss_roots`, `fim_loss_last`,
  `fim_loss_causes`, `latch_recovered` and a true `fault_recovered`: first cut to
  `{"roots_not_whole": N}`, then removed; both before anything the manager at `9a5d87f` reads.

## 4. Turns of scans, and what belongs to a scan

- **Which root is scanned next** (one scan at a time): a scheduled scan overdue by more than 10
  minutes (`SCAN_OVERDUE_MS`) first, the longest overdue first; then re-reads after lost events
  (reconciliations and requested re-reads); then scheduled scans, the oldest first. So re-reads
  asked for again and again for one root cannot hold another root back: an overdue root starts
  once the scan under way and the scans of roots overdue longer than it have finished. Re-reads
  are still served between them.
- **A scan's own hashes**: a file a scan hands to a hash spread over several steps belongs to that
  scan, and the scan does not finish while such a hash runs. A content read that fails, or a look
  that fails after it, is applied to that scan (not whole, `content_unread` or `unread`), never to
  a later one, and a later scan cannot write "whole" over it without reading the file itself. A
  scan that passes over a file another read found unreadable in the same step counts it as
  `content_unread` too.
- **Coverage after a rollback**: coverage counts only when written by
  a scan of this very run of the sensor (`fim_roots.coverage_run` equal to `fim_watch_now.run_ord`,
  section 5). An older build does not write `coverage_run`, and every start takes a new run number,
  so a row an older build (or an earlier run, or a restored state file) left is not known: left
  out of `fim_coverage`, and no `fim_loss` answer on its account, until this run's own scan of that
  root. `coverage_scan_ms` is still written beside it but no longer decides anything.
- **Coverage delivery**: `fim_coverage` reaches the manager in every rich record unless the
  record is cut for size, in the order of section 3.

## 5. Who owns a failed read, progress, and what cannot be bounded

- **Ownership**: a failure in a hash that a scan started belongs to that scan first, whatever an
  event did to the path meanwhile: the scan is not whole (`content_unread` or `unread`); the
  event's own retries come on top.
- **Progress**: hashes in progress are served oldest-started first, whoever owns them, so a
  scan's hash is never kept waiting by event hashes that started after it. While a scan is under
  way, events leave it 8 of a step's 32 records (`SCAN_RESERVED_EVENTS`), a
  quarter of the step's and of the minute's hashing bytes and one of the 4 hash slots (section
  6). This does not promise that a walk finishes: the walk can still wait at a
  file while the scan's own hashes hold its slots, and the limit below ends it then.
- **The limit**: section 6.
- **Told while it lasts**: a scan open longer than 10 minutes (`SCAN_OPEN_TELL_MS`) is in the rich
  record: `"fim_scan_open": {"open_s": <seconds>, "root_id": "<root id or null>"}`, absent
  otherwise; it gives way, when the record would not fit, after `fim_coverage` is cut to its count.
- **Coverage is this run's**: at every start the file watch takes a new number in the order
  (`fim_watch_now.run_ord`); a root's coverage counts only when written by a scan of this run
  (`fim_roots.coverage_run`). What an earlier run, an older build or a restored state file left is
  not known: absent from `fim_coverage` and no `fim_loss` answer on its account, until this run's
  own scan of that root has finished (every root is scanned at a start, so minutes on a healthy
  machine). The stored columns stay for the record.
- **A read that hangs in the kernel** (a failing disk; network file systems are not descended into)
  cannot be bounded from the one thread that reads: the read is synchronous. Interrupted reads are
  tried again at most 3 times in a row, in the sensor and in the root reader; a read that never
  returns stops the sensor's turn. Then: the service's watchdog (`WatchdogSec=180`, a `WATCHDOG=1`
  after every completed turn, `src/service.rs`) stops and restarts the sensor after 3 minutes when
  the process can be stopped; if the read holds it in an uninterruptible wait, it cannot be, and
  its health records stop (they are written at the end of the same turn, `Supervisor::tick`), so the
  manager's silence limit (`silent_after_seconds`, 900 s by default, `agent_silent`; in the running
  manager's `agent_watch.rs`) says the sensor is silent.

## 6. One limit per scan, the shares, and the bounds

- **The limit** (`SCAN_LIMIT_MS`, 30 minutes): checked near the top of every step of the file
  watch, before the spool can refuse the step's records and before the step's hashing, scan turn
  and baseline transaction. Not before everything:
  three pieces of database work come first and return their error before it is reached, the
  file watch's `start` (first step only) and the ending of a re-read past its one-hour deadline
  (`settle_episode`), both before the monotonic clock is read, and then the ending of an aborted
  scan (`end_aborted_scan`). While one of those keeps failing, no step reaches the limit. The
  time is counted on the process's monotonic clock
  (`std::time::Instant`, which neither goes back nor stands still while the process runs; a
  test stands in for it with `with_monotonic_clock`), not on wall time: a wall clock held still
  or set back changes nothing. Wall time stays for records (`fim_scan_open`'s `open_s`, the stored start) and for
  scheduling (when a root is due). At the limit
  the scan's own hashes are dropped (`fim_scan_hash_unfinished` counts them; the root's next scan
  reads those files again) and the scan ends not whole (`fim_scan_limit_reached`): cause
  `hash_unfinished` when its walk was complete, `walk_unfinished` when it was not (then also
  `hash_unfinished` when hashes were dropped). A walk that did not finish proves no removal: no
  path it did not reach is reported deleted. Both causes are in `fim_coverage.by_cause` (bits 16
  and 32 of `fim_roots.last_scan_causes`), with no latch of their own, until the root's next
  whole scan; they make a failed re-read after lost events stay failed (not `covered`).
- **The shares, both ways**. One formula for the
  step and for the minute: what a side (the scan's reads, or the events', which include package
  comparisons) may read now is the budget, less all bytes used in the window (this step; the
  last 60 seconds), less the OTHER side's guarantee that it has not used yet in that window.
  While a scan is under way each side's guarantee is a quarter (`SCAN_SHARE_DIVISOR`: 512 KiB of
  the default 2 MiB step, 16 MiB of the default 64 MiB minute); with no scan, events have
  everything. The minute's window keeps each side's bytes apart as it moves, so bytes a side used
  count against it until they expire, and neither side can take what the other is still owed.
  The shares apply from the moment a scan starts, also within that step.
- **Slots**: no side ever holds more than three of the four hash slots (`MAX_HASH_JOBS`), scan
  under way or not. So a scan that starts always finds a free slot, whatever the events hold, and
  events always keep one. Hashes in progress are still served oldest first.
- **Bounds, with their assumptions.**
  - A scan ends at most 30 minutes of the monotonic clock plus one step of the file watch after it
    started.
  - An overdue root waits at most (number of roots in the pack) x (30 minutes + one step) after it
    became overdue by more than 10 minutes (`SCAN_OVERDUE_MS`): the scan under way and the scans
    of roots overdue longer than it each end within their limit, and the next scan starts in the
    same step or the next.
  - The EVENT SIDE, while scans keep the window full, is owed a quarter of the minute's and of
    the step's hashing bytes that the scans cannot take (16 MiB a minute and 512 KiB a step with
    the defaults). That is a rate for all event work together, not a bound for one event: one event's own wait also depends on the event
    hashes and settled paths ahead of it (served oldest first), which use the same quarter, and on
    package comparison reads, which are counted on the event side too (up to their own per-step
    cap, `PACKAGE_COMPARE_STEP_BYTES`). Only with no other event work ahead of it is an event of S
    bytes read within about ceil(S / (minute budget / 4)) minutes. Tested that way: 64 KiB a
    minute, one 40 KiB event, within 3 minutes.
  - A scan with a file to read gets a slot at its next step (events hold three at most) and at
    least a quarter of the step's and the minute's bytes.

  These hold only while:
  - the sensor's turns keep running: a read that hangs in the kernel stops every turn (section 5),
    and with it the limit;
  - the database work each step needs succeeds: the three pieces named under "The limit" come
    before it, and a step that fails later does not finish a scan (an aborted one ends at the
    next step that gets that far, not whole);
  - "when a root is due" is wall-clock time: a wall clock set back delays the START of a scheduled
    scan by as much (the end of a scan under way is not affected). A wall clock that jumps forward
    makes roots due sooner. When a jump makes a re-read's own one-hour deadline
    (`LOSS_RECOVERY_MS`, wall time) fall due in the same step as a scan's limit, that deadline is
    judged first, so the re-read is told `late`;
  - the minute's window moves on wall time (its seconds): a wall clock held still keeps the
    window's bytes in it, so hashing stops when the window is full (scans then end at their limit,
    not whole; events wait). This is a known limit;
  - the configured budgets are at least 4 bytes (a smaller one gives a quarter of nothing).
- **One first-scan rule for every root**. The first scan of a root
  that ENDS, whole or not (cut short, at its limit), is its baseline, also for a place the root
  reader covers: what first appears after it is `created`, and alerts. Noise once rather than
  silence for ever, in exactly the most sensitive places; that the root was never listed whole is
  told in `fim_coverage`. What a cut walk did not reach may be called created once when a later
  scan reaches it. An entry the reader listed but could not hash yet is known, not new
  (`deferred`).

  **One exception, a decision still open to change.** While a place the reader covers has no
  reader view at all (no usable state file for it: missing, stale or refused), its scans list
  nothing, and they do not count as its baseline. That interval is an initial-baseline interval:
  the previously unseen entries the reader lists the first time it lists the place (entries
  already in the baseline are compared with their old rows as usual) are labelled `baseline`, with
  `initial_baseline: true` and the retain-only route, including a key, crontab or sudoers file
  that was really made during the interval. Such a creation is **suppressed**: it does not alert
  as `created`. Why: taking a scan that listed nothing as the baseline would make every file of
  the place `created` at once when the reader starts working, a burst of false alerts in the most
  sensitive places. Meanwhile the place is told as not covered: its folder stays in
  `fim_watch_holes` (labelled by why the reader does not cover it), the reader's own state is told
  (`fim_reader_state`, and the `fim_reader` latch after prior reader use and its grace: a reader
  that has never been usable on the machine does not latch it), and its scans are not whole in
  `fim_coverage`. Once a scan with the reader's view has ended (whole or partial), the rule above
  applies and a later creation alerts.
- **A scan never dropped by an error**. Before, a database error while
  the scan was taken out of the pack for its turn dropped it: its stored start
  (`fim_watch_now.scan_root`, `scan_started_ms`) stayed behind, so `fim_scan_open` went on telling
  it; its root's due time did not move, so it was scanned again, but nothing recorded that this
  scan ended, its hashes kept running with no scan to report to, and a re-read after lost events it
  stood for was lost with it (the episode could then close as recovered without that re-read).
  Now the scan is put back before the error is returned. When the step had taken entries off it
  (what they found was not kept), or when a hash the scan
  owns had left the hash list with a result in that step (the result is the scan's until the
  step's baseline transaction commits: a failure in the look after the hash, in `conclude`, in a
  count, or in the transaction itself loses it), it is marked, and the next step ends it not whole (`cut_short`,
  counted in `fim_scan_aborted`; no removal is told, a re-read it stood for fails), drops its
  hashes and makes its root due again (after the back-off below). Finishing a scan that fails in the database puts it
  back the same way. A step refused by the spool gives its listed entries back as before and is
  not marked for them; a finished hash of the scan is not given back (its path goes to the
  events), so a refused step in which one finished still aborts the scan.
- **"Whole" is a whitelist**. A scan is whole only by COUNTING, on top of everything required before:
  - **The counts cover every PATH the scan takes**, not only
    the content reads it begins. `reads_started`: every path the scan takes from its listing or
    from its removal list, counted when taken (kept in its `owed` set, so a path given back and
    taken again counts once). Every path the scan TAKES ends through ONE function
    (`scan_path_end`) with one of three answers: **settled**, **owed** (its read is held by
    someone else now: its own hash spread over steps, or the events), or **not complete** (with
    a cause); or it goes back to the queue and stays counted (an entry deferred for hashing
    bytes, read at a later step; the same when the spool refuses a step's records). There is no
    other way out: a path that leaves any other way never reaches a count, and the scan is not
    whole (`hash_unfinished`, `fim_scan_reads_lost`).
  - **What earns a credit (`reads_committed`) is ONE list** (`path_end_of` in `fim_watch.rs`),
    applied only after the step's baseline transaction committed, to the scan's own looks and
    to reads the events hold for it alike:
    1. the content was read in full and its hash goes into the baseline (`hashed`; a link target
       the root reader hashed, `target_hashed`);
    2. the path is gone and its row is taken out (`Absent`);
    3. complete without content BY POLICY: a folder, a link, a file whose content is never read
       here (`metadata_only`: a name never opened, a place kept without content, a file of more
       than one link not hashed here, a node), a file over the size bound (`oversize`), and,
       because each is a true whole inside a limit told elsewhere, a file that kept changing while it was read (`unstable`: its own record says
       so and its next change is read again), a folder closed by permission (a hole, told in
       `fim_watch_holes`), a new file an account root over its share refuses (told as
       `fim_inventory_full`), and a record whose baseline row is not stored by policy (a system
       root full, told as `fim_baseline_not_stored`).

    Not a fresh read: a hash KEPT from before under the identity, size and time rule (the first
    scan after a start keeps the saved hash of a file whose device, inode, size and both times
    are what they were) counts as item 1 by that rule, not because the content was read again.
  - **Everything else earns NO credit, with the cause it already has:** content that could not
    be read (`unreadable`: `content_unread`), an entry the root reader put off or could not
    resolve (`reader_deferred`), a read that failed (`unread`), a path that could not be resolved
    between two of the sensor's own reads (`Unresolvable`: only a path whose kind or identity
    changed between two reads, or a link whose target could not be read because the link went
    away after its metadata was read; `hash_unfinished`: nothing settled its baseline row and
    nothing would tell the manager; no removal is claimed, no event is waited for, its root is
    due again by the back-off and a later scan settles it), any status outside the
    list (`hash_unfinished`). A FILE that is gone when its content is opened is not that case: it is gone now, so it is `Absent`, its row is taken out and its
    removal is told (item 2). If the file is there again a moment later (removed and made
    anew, not renamed over), that is a removal followed by a creation, and the event that follows
    the re-creation tells the creation; a rename over the path never leaves the name missing, so
    it is never taken for a removal. This holds whoever read the path: an event's read of a path the scan
    owns that ends unreadable gives the scan `content_unread`. Counted in
    `reads_incomplete`; the scan is whole only when every path it took is settled
    (`reads_started == reads_committed`). Every end not complete applies its cause to the scan
    on every route, its own look, its own spread hash and the events';
    applying a cause already there changes nothing (its file counts are counted once).
  - **ONE fact decides everything at a scan's ending**: was the scan whole (the
    count and every requirement above)? If it was not, whatever its cause flags say: an episode
    of lost events it covers is NOT recovered; its root is due by the back-off; and its stored
    and exported coverage carries at least one cause (`hash_unfinished` when no other was set:
    "not whole" is never without a reason). No decision at the ending reads the cause flags to
    decide any of these. Decisions elsewhere that read a flag were looked at:
    the removal list is built only when the listing was complete and read (`truncated`,
    `unread`: whether absence proves a removal, not whether the scan is whole: kept); the
    manager's answers read the stored `last_scan_whole` and `whole_scan_ord`, written from the one
    fact; `fim_coverage` reads the stored causes, which now always have one when not whole.
  - **Owed**: a content event that cancels a hash the scan owns HANDS the read over (the path is
    kept as the scan's, `handed_over`); a path the events hold when the scan reaches it, from its
    listing or its removal list, is owed the same way. The
    scan stays open while such a path is still waiting to settle or being hashed for the event,
    at most 60 seconds after its own work (below), and the event's end of it is the scan's, by
    the same list. A path the events drop (overflow, reads that keep failing until the event
    gives up, a reader taking the root over) is never counted: not whole. A path whose event
    read has already failed when the scan reaches it also makes the scan `unread`.
  - The abort marks end a scan early and say why (`cut_short`). The
    counts are the net under them; a test switches the marks off and shows the counts alone
    keep a scan whose read was lost in a failed transaction from ending whole.
  - **A scan's ending changes nothing until it has succeeded** (one
    mechanism for the whole ending, `finish_scan`). Before it, the ending keeps what it may change
    in memory: the scan with its obligations, the handed-over paths, the episode of lost events
    (which the ending may settle, `settle_episode`, or cover, `cover_failed_episode`), and the
    root's baseline flag and next scan time. Its database work is one savepoint: its counters
    (`fim_scan_aborted`, `fim_scan_limit_reached`, `fim_scan_hash_unfinished`,
    `fim_scan_reads_lost`, `fim_scan_retry_backoff`, `fim_loss_recovered` and the rest of the
    episode's), its rows, and its marks. What it changes in memory only on success (the
    back-off, the reader's baseline mark, the scan's own hashes dropped at the limit or on an
    abort) is applied after the savepoint is released. A failure at ANY point (creating the
    savepoint, inside the episode's settlement, after it, at the release) rolls the database
    back and puts every kept part back: the scan stays present and marked (`aborted`), with its
    obligations and the episode it covers, and is ended again at the next step (not whole,
    `cut_short`). So a scan that covers an episode can never be lost by a failed ending and the
    episode then closed as recovered without its re-read, and memory
    never says the episode is closed while the database says it is open. If the
    rollback itself fails, the state of the database connection is not known: the
    log says `fim_db_state_uncertain` with the error, the file watch fails every step from then
    on with that code, and the supervisor ends the service with it; the service manager starts it
    again (`Restart=on-failure`), and a start reads its state fresh and scans every root. The
    same for the rollback of the run number's transaction at the file watch's start.
- **The scan waits for the event side 60 seconds at most** (`SCAN_EVENT_WAIT_MS`
  = 60,000, on the monotonic clock). Once its own work is done (its listing, its removals and its
  own hashes), a scan waits for the reads the event side owes it (handed over, or met on its
  way) at most 60 seconds. A read still owed then is never counted: the scan ends not whole
  (`hash_unfinished`, `fim_scan_reads_lost`). One busy file does not hold a scan, and every root
  behind it, for its 30-minute limit. When nothing is being written, the events owe nothing and
  the scan ends as soon as its own work is done; when a file is written once and closed while
  the scan passes it, the scan waits for that event's read (the debounce, about a second, and
  the read).
- **No rescan loop: one back-off** (`SCAN_RETRY_MS` = 600,000). A root whose scan
  ended not whole because a read it owned did not reach the baseline (a lost read, the event
  wait, the 30-minute limit, an abort after a database error or a refused spool) is due again
  10 minutes later, then 20, 40, 80, ..., doubled each time it ends so again, never beyond the
  root's normal interval (12 hours by default). A whole scan puts it back to the normal interval
  and the back-off back to 10 minutes. EVERY ending not whole follows it, whatever its cause: also a listing cut short by a bound, a
  read that failed, content that could not be read, an entry the reader deferred. Where such a
  condition stands (a file the sensor's account may not read, for example), the root is
  scanned again at 10, 30, 70, 150, 310 and 630 minutes after a start and then every 12 hours:
  about six scans more in the first ten hours after each start; the record does not change by
  it. The back-off is kept in memory: a restart scans every root at once, as before.
  - **How it meets the re-reads** an episode of lost events needs, and the re-read an event's
    give-up asks for: those start a scan of the root whatever its due time (`reconcile`,
    `reread_asked`: the back-off does not delay them). The episode keeps its own one-hour
    deadline (`LOSS_RECOVERY_MS`): if its re-read scan ends not whole it is failed (`cut_short`
    and the rest), and that root then also follows the back-off for its scheduled scans.
- **What a machine with a file that never settles shows**: a file in a watched
  root that is written again and again (never quiet for the close wait, 30 seconds, before the
  write cap, 5 minutes) keeps an event read owed whenever a scan of its root passes it. Each such
  scan ends 60 seconds after its own work, not whole for `hash_unfinished`; the rich record's
  `fim_coverage` names the root (`roots_not_whole`, `by_cause.hash_unfinished`) for as long as it
  lasts; the root is scanned again at 10, then 20, 40, ... minutes, at most at its normal
  interval; other roots are scanned in between; the file's own changes are still reported by its
  events when they settle. A scan after the file is left alone ends whole and clears it. Which watched files are
  written that often depends on the machine.
- **The run number** (`fim_watch_now.run_ord`, section 5) is read, added to and stored in one
  immediate transaction (a savepoint inside the caller's transaction when there is one), and an
  overflow is an error, not a wrap.
