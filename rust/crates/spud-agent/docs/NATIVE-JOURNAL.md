# The native journal reader

A `native_journal` source normally reads the systemd journal through a helper
process, `journalctl` ([`src/journal_helper.rs`](../src/journal_helper.rs)). With

```toml
[[sources]]
id = "journal"
kind = "native_journal"
journal_reader = "native"
```

the sensor reads the journal files itself, in-process
([`src/journal_native.rs`](../src/journal_native.rs)). The default is
`journal_reader = "journalctl"`: a host changes only when its configuration says
so. The option is refused on any other source kind (`source_journal_reader`).

## Containers with systemd 252: use the native reader

The journalctl helper does not work under the unit's `ProtectProc=invisible` on
systemd 252 in a container. `journalctl --follow` starts, opens the journal files,
sleeps and never prints a new entry; it writes no error. Without that one setting it
follows normally, and newer systemd versions work with it. Where it does
not work, the sensor reads nothing, and only the check below shows it. The native reader runs
no helper and is the reader for such machines (`journal_reader = "native"`). The unit
keeps `ProtectProc=invisible`.

Whatever the cause, a journal source that reads nothing while the journal is being
written is now reported failing ([`src/journal_silence.rs`](../src/journal_silence.rs)):

- Every minute the sensor reads the header of each active journal file (at most 64
  files, 272 bytes each, nothing mapped, no program run). journald updates that header
  with every entry it writes.
- A new entry found there while the reader moved nothing since the last look marks
  the time. Any record read, or any move of the durable cursor, removes the mark.
- Thirty minutes after the mark the source is failing with `journal_source_silent`.
  Its detail says how long, how many times the reader started since it last read a
  record, and whether a cursor exists, for example
  `journal_source_silent: journal written, nothing read for 1800 s; reader starts 3; cursor none`.
- A quiet machine writes no entry, changes no header and is never marked. Files the
  sensor's account cannot open are not looked at (the reader cannot read them either).
- It clears by itself with the first record read. The check is held in memory: after
  a sensor restart it starts again.

Why the helper restarted about every ten minutes in that state: the helper is
recycled after ten minutes of life (`recycle_ms`, counted as `journal_helper_recycles`)
whether or not it delivered. With no record ever read there is no cursor, so each
new helper starts "from now" again (`journal_resume_now`). The rich health record now
carries `helper_recycles` and `silent` in its `journal_native` object.

## Why

journalctl costs about 8 MB of program and maps the journal pages it reads. On a
host with many large archives it alone reached 17–21 MB, which put sensor plus
helper over the 32,000,000-byte endpoint budget despite file selection, windows
and restart bounds. The native reader has no helper process and maps nothing.

## What it delivers

The same records, with the same fields and cursors, as the helper: each entry
becomes the field map journalctl's JSON output gives for the helper's
`--output-fields`, and goes through the helper's own parser. Cursors are
journald's (`s=;i=;b=;m=;t=;x=`), so a source can switch between the two readers
in either direction without a gap or a repeat. The continuity probe, the durable
cursor, the lost-cursor catch-up from a time, the start from now, user journals,
batch redelivery and the live rate limit behave as with the helper.

It merges system and user files in journald's order, positions each file as
journald does (by sequence number, by monotonic time within a boot through the
boot's data object, or by realtime, with journald's bisection along the
entry-array chain), and follows the active files: their headers are read again on
every call and the directories listed again every second, so growth, rotation and
a new user's file are read once each, without a restart.

## Formats

Regular and compact files; keyed hash (SipHash-2-4) and Jenkins lookup3; fields
compressed with zstd (`ruzstd`, MIT; a window above 2 MiB, which journald never
writes, is refused as an unreadable field), lz4 and xz (decoded by this crate); archives,
active files, set-aside `.journal~` files and files left online by a crash. An
unreadable object is skipped as journalctl skips it (a field, or an entry), and an
archived file whose header or entry-array chain cannot be read is left out from then
on (`journal_native_files_broken`). A header entry count larger than its arena can
hold is damage, and reading stops where the entry-array chain ends whatever the
header says (journalctl stops there too). Offsets, sizes and counts read from a file
are checked before use, so a damaged file is left out, never a panic.

A live file (a name without `@`, which journald may still write) can look damaged
for a moment while journald grows it. Its header is read before its length, and when
it still looks damaged it is not dropped: it is re-opened and positioned again after
1, 2, 4, 8, 16 and 32 seconds (`journal_native_files_retried`). After six failures in
a row it is reported set aside (`journal_native_live_set_aside`, and the source fails
with that status while the other files are still read), and it is re-checked every
5 minutes; a good re-check clears it.

## Entries are bounded while they are read

An entry is turned into a record field by field, and each value's JSON length is
counted before the value is built. The read stops, and the entry is treated as an
over-long line, as soon as the running length passes 64 KiB (the helper's line
bound), a field name has more than 64 values, more than 1,024 fields are kept, or
more than 4,096 value bytes would become arrays of byte values (journalctl's form for
a value that is not printable text; each such byte costs a whole JSON value). Such an
entry is a `journal_truncated` gap, counted in `journal_oversize_lines`, and its
header goes out as a skip, so the durable cursor moves past it and a restart does not
read it again. One such entry costs the reader well under 1 MB; the 2026-11-27 test
entry (300 binary identifiers of about 4,000 bytes) cost 39 MB before this bound.

## What falls back to journalctl

The source switches to the journalctl helper, from the durable cursor and with its
continuity probe, when the native reader meets:

- an incompatible header flag it does not know (`journal_native_incompatible_flag`);
- an entry with more than 4,096 fields (`journal_native_entry_items`);
- a journal directory layout the file selection does not understand
  (`journal_native_layout`), or more than 256 files (`journal_native_too_many_files`;
  each open file is one descriptor and the service allows 1,024 in all). Running out of
  descriptors while opening a file is the same fallback, never a skipped file.

The switch counts `journal_native_fallback` and the reason, and lasts until the
sensor restarts. With the native reader selected the journalctl binary is not
checked at start; if it is missing when a fallback happens, the source fails as a
helper source would (`journal_helper_unavailable`) and is retried.

## Resources

- Reads: `pread` into fixed buffers; a 32-page (128 KiB) cache of bytes that can no
  longer change; entry-array items 64 at a time.
- Compressed fields: decoded only up to the 4,096 bytes journalctl prints (longer
  fields are `null` in its JSON), so a large field costs no more memory than that.
- Open files: one descriptor per journal file (no mapping), at most 256.
- A source that finds no journal file it can read fails with
  `journal_native_no_files` (and is tried again) instead of reporting `ok` with
  nothing read.

For a measurement procedure, see [Measuring sensor overhead](../MEASUREMENTS.md).

## Counters

`journal_native_starts` (a stream started: first start, resync, or after a
failure), `journal_native_files_opened` (a file appeared after the first listing:
rotation or a new user), `journal_native_files_skipped` (a file journalctl would
also leave out; counted once per file, tried again when its size or change time
moves, forgotten once it is gone), `journal_native_files_broken`,
`journal_native_files_retried`, `journal_native_live_set_aside`,
`journal_native_bad_fields`, `journal_native_bad_entries`, `journal_native_resyncs`,
`journal_native_fallback` and its reason, `journal_text_masked` (records whose
carried message had secrets masked). The helper's own counters
(`journal_filtered`, `journal_identity_unverified`, `journal_rate_deferred`,
`journal_batch_redelivered`, `journal_oversize_lines`, the gap codes) keep their
meaning.

The loss counters reach the manager in the health record (2026-11-27): their sum
as `journal_native_faults` in every record, and each one above zero by name in
the rich record's `journal_native` object (keys in `units/spud-agent.service`,
section on the health record, and `health::NATIVE_JOURNAL_COUNTERS`).

## Known differences from journalctl

- An archive deleted while it still holds unread entries is read to its end
  through the open descriptor; journalctl drops it at once.
- journald keeps a cache of where its last bisection ended and may start the next
  one there. The native reader always walks the chain from its start. On a file in
  time order both land on the same entry.

## Checking it on a host (read only)

`examples/journal_native_equal` compares the two readers on the host's own
journal: `fields START` (every field, against `journalctl -o json`) and `items
START` (what the source delivers, helper against native) for `cursor:<c>`,
`since:<seconds>`, `head`, `now` and `lost:<c>`. It prints counts and the first
difference by record index and field name, never a value.

Since 2026-11-27 `items since:<seconds>` really starts there: both readers start as
after a lost cursor whose last record was at that second (a gap each, then
`--since=@<seconds>`, no overlap, at most 30 days back). Before, it started both
"now" and compared nothing. `items head` runs the helper as one journalctl with no
planned restarts, as the native reader reads: a helper restart resumes from a cursor,
and where files of different sequence-number ids meet (old boots, set-aside files,
clock steps) journald finds a cursor's place in each file again by time, which need
not be where a continuous read had got to. A reader counts as finished after 30
seconds with no record (2 seconds for `now`); 2 seconds used to end the helper side
during one of its restarts (a start's continuity probe may take 15 seconds). Each side
prints its counters, and a difference in cursor says where the other reader has that
record. The sensor itself never starts from the oldest record: its first start is
"now", and a lost cursor resumes at a time.
