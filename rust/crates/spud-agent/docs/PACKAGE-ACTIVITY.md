# Package activity: context for file changes

*Added 2026-11-27. Two parts: a source that reads the package manager's log, and two
fields on the file watch's records. Neither closes, rates or decides anything. Neither runs
a program.*

## Why

An unattended security update can rewrite sign-in files (`/etc/pam.d/common-*`) in the
same second the package manager runs. Without anything else in the evidence, five changed
sign-in files look like tampering. The manager is about to rate such changes high. It needs
to see, next to the change, whether a package update ran and whether the file is what a
package ships, so that it can explain the change honestly — or not.

## Part 1: the package log source (`dpkg_log`, `pacman_log`)

### What is read

The distribution's own package log, tailed by the sensor's tail reader with its usual
limits (records and bytes per turn, rotation followed, a gap recorded for anything lost):

| Kind | Usual file | Distributions |
|---|---|---|
| `dpkg_log` | `/var/log/dpkg.log` | Debian, Ubuntu |
| `pacman_log` | `/var/log/pacman.log` | Arch |

Settings (in `agent.toml`, like any other source):

```toml
[[sources]]
id = "packages"
kind = "dpkg_log"              # or "pacman_log"
path = "/var/log/dpkg.log"     # or "/var/log/pacman.log"
# expected_uid = 0             # the default: the file must be root's (the tail reader's rule)
# interval_ms = 1000           # the default
# from_start = false           # the default: a new source starts at the end of the file
```

`path` is required. `root`, `root_id` and `boot_id` are refused. A new source starts after
the last complete line already in the file (one marker record says where), unless
`from_start = true`. A log that was not there when the source started is read from its
beginning once it appears (its first lines are the first package run after the start).

A file that is not there is **absent**, not a fault: the source's status stays `ok`, no
latch, nothing counted as a failure; it is looked for again with the source's backoff (at
most a minute). The rich health record says `absent` (below). A rotation (rename, or
copy and truncate, as logrotate does) is followed like any tailed log.

### Which lines are decoded

Only these fixed shapes. Package names, architectures, versions, states and the time are
checked against fixed character sets and lengths (package ≤ 128, version ≤ 128,
architecture ≤ 32, line ≤ 1,024 bytes, printable ASCII only):

- dpkg: `DATE TIME status STATE PKG:ARCH VERSION` (STATE one of dpkg's eight states), and
  `DATE TIME ACTION PKG:ARCH OLD NEW` for `install`, `upgrade`, `remove`, `purge`,
  `configure`, `trigproc` (`<none>` is no version);
- pacman: `[TIME] [ALPM] ACTION PKG (VERSION)` for `installed`, `removed`, `reinstalled`,
  and `[TIME] [ALPM] ACTION PKG (OLD -> NEW)` for `upgraded` and `downgraded`. `downgraded`
  counts too: it rewrites files the same way. Old logs
  without the `[ALPM] ` tag and with `[YYYY-MM-DD HH:MM]` times are read too.

Every other line is **never sent**, in whole or in part. A known shape that is not an action
(dpkg `startup`, `conffile`; pacman `[PACMAN]`, `[ALPM-SCRIPTLET]`, other `[ALPM]` lines) is
counted `package_log_other_lines`; anything else (over-long, control characters, a package
name with `/` or `..`, a wrong number of fields) `package_log_undecoded_lines`. Neither is
quarantined: such lines are normal in these logs. A line over 64 KiB is the tail reader's
`oversized_line_skipped` gap, as for any tailed file.

### What is sent: the record

One retain-only record per run of actions with the same log time in one file, at most 16
actions each. Every action is kept: a full record starts the next one. The envelope is the
usual sensor event: `source: "tail"`, `route: "retain_only"`, `observed_ms` = when the sensor
read it. The manager reads these members of `data`:

| Member | Meaning |
|---|---|
| `kind` | `"package_activity"` (how the manager tells it from other `tail` records) |
| `manager` | `"dpkg"` or `"pacman"` |
| `origin` | what the log's origin is worth: `"root"`, `"root_file"` or `"unverified"` (below) |
| `log_time` | the first action's time as the log wrote it: dpkg `YYYY-MM-DD HH:MM:SS` (local time, no zone), pacman `YYYY-MM-DDTHH:MM:SS±HHMM` (or the old `YYYY-MM-DD HH:MM`) |
| `log_ms` | that time in ms since the epoch when the line carries its zone (pacman's current format); `null` for dpkg |
| `actions` | the actions, in log order, each `{action, package, arch?, state?, old, new}`: `action` as in the log (`upgrade`, `status`, `installed`, ...); `state` only for dpkg `status`; `arch` only for dpkg; `old` / `new` the versions or `null` (for `status`, `new` is the version in that state; for pacman `removed`, `old` is the removed version) |
| `action_count` | how many actions the record holds |
| `collector_id`, `device`, `inode`, `epoch`, `offset`, `end_offset` | where in which file the run of lines is (the record's identity: a replay after a crash makes the same record) |
| `path` | the configured path |

All actions of one record share `log_time`. The time read is the envelope's `observed_ms`;
it is not in `data`, so that the same lines always make the same record id.

Example (dpkg, one record):

```json
{"kind":"package_activity","manager":"dpkg","origin":"root_file",
 "log_time":"2026-03-04 05:06:07","log_ms":null,"action_count":2,
 "actions":[{"action":"upgrade","package":"libexample-pam","arch":"amd64","old":"1.0-1","new":"1.0-2"},
            {"action":"status","state":"unpacked","package":"libexample-pam","arch":"amd64","old":null,"new":"1.0-2"}],
 "collector_id":"packages","device":2049,"inode":131,"epoch":0,"offset":1200,"end_offset":1330,
 "path":"/var/log/dpkg.log"}
```

### `origin`: what the record is worth

These logs can be read by anyone and, on a normal system, written only by root. The sensor
checks the file and its folder at every collection, without following links:

- `root`: the file is a regular file of one link, owned by root, writable by nobody else, in
  a folder owned by root that nobody else may write. Only root (the package manager runs as
  root) can have written it.
- `root_file`: the file is as above, but its folder may be written by a group or by others.
  On Debian `/var/log` is `root:syslog 0775`: a member of `syslog` could replace the file.
  The lines are root's only if nobody did. **Expect this value on Debian and Ubuntu.**
- `unverified`: anything else (another owner, a file a group may write, two links), or a
  line from a rotated file the check did not cover (the rest of the old file read after a
  rotation).

Root itself can write any line it likes into these logs. A record proves only that the
line is in the file; `origin` says who else could have put it there.

### What it proves and what it does not

- It shows that the package manager logged an action on these packages at that time. It
  does not show which files the action changed (see part 2), nor that the log is complete.
- dpkg's times are local time without a zone: compare them with the sensor's read time
  (`observed_ms`, within about a second of the write while the sensor runs) rather than
  with UTC.
- A run of actions read across two collections can be two records; after a crash between
  sending and saving the position, the last record of a read can be sent again, possibly
  shorter. Every action is in at least one record.
- An action written while the sensor was stopped is read at the next start (the position is
  kept), unless the log was rotated away twice meanwhile (then a gap says so).

### Health

Rich record, key `package_logs`, present when such a source has run: `sources` (up to 4
`[id, manager, state, origin]`, `state` `reading` or `absent`) and the counts since the
state was made: `actions`, `records`, `other_lines`, `undecoded_lines`, `absent_polls`. The
source's own entry in `sources` (kind `dpkg_log` / `pacman_log`) says `ok` while it works,
`absent` included.

## Part 2: which package owns a watched file (`owner_package`, `matches_package`)

### What is read

On a machine with dpkg's database (`/var/lib/dpkg/status`), the file watch keeps a small
index for its own roots only, from three world-readable places:

- `/var/lib/dpkg/status` and `/var/lib/dpkg/updates/*`: each installed package's
  `Conffiles:`, the configuration files it ships with their MD5. Almost every packaged file
  under `/etc` is a conffile, and dpkg's `*.md5sums` does not list conffiles, so this is
  where their checksum is (`*.conffiles` holds names only);
- `/var/lib/dpkg/info/*.list`: the paths each package installed (owners of other files);
- `/var/lib/dpkg/info/*.md5sums`: the MD5 of those other files, read only for a package that
  owns a watched file without a checksum yet.

Only paths inside a watched root, within its depth, are kept. The database is used only when
the status file, the updates folder and the info folder are root's and nobody else may write
them (files: regular, one link, opened without following links). Otherwise the index is
`refused` and the records say `index_refused`. No program is run (no `dpkg -S`, no
`dpkg --verify`).

The index is built at the first step of the file watch, and again when the status file or
the updates folder changed (looked at every 5 seconds: three `stat`s), at most once every
10 seconds. While a new one is built the last finished index answers, marked stale.

### What is sent: the fields

On a dpkg machine, every file-watch record of a **regular file** (there, or just deleted)
carries:

| Member | Meaning |
|---|---|
| `owner_package` | the package whose list or conffiles name the path; `null` when none does (or the index cannot say: see `package_check`). With several, the first by name |
| `owner_package_count` | only when more than one package lists the path: how many (at most 4 are kept) |
| `matches_package` | only for a file that is there: `true` (its content's MD5 equals what dpkg records for it), `false` (it differs, and the index is up to date), or the string `"unknown"` |
| `package_check` | why: `compared` (true or false above), `not_listed` (no package lists it: a file a maintainer script made, such as the `common-*` PAM files, or one an administrator made), `no_checksum` (listed, but dpkg records no checksum), `obsolete_conffile` (a conffile the package no longer ships), `not_hashed` (the sensor does not hash this file itself: named like a key, a metadata-only root, or read through the root reader; never compared), `too_large` (over 1 MiB), `budget` (this step's comparison budget was spent; the next record of the file says), `changed` (the file changed between the record's hash and the comparison), `index_stale` (it differs from an index built before the database last changed: may be a newer packaged version), `index_partial` (the index reached a bound and does not hold this path), `index_building`, `index_refused`, `removed` (a deleted file: only its owner is said) |

Folders and links carry none of these. On a machine without dpkg's database none of the
three members is present: the records are exactly as before.

### What it proves and what it does not

- **MD5 is weak evidence.** dpkg records MD5 and nothing stronger. MD5 is broken for
  collisions; `matches_package: true` means "the content's MD5 equals the one dpkg's
  database holds for this path", not proof that the file is the packaged one. Making a
  harmful file with the MD5 of a given packaged file is a second-preimage attack, not
  known to be practical, but anyone who is root can rewrite dpkg's database too.
- The comparison is bound to the record: the sensor reads the file once, computes SHA-256
  and MD5 of the same bytes, and compares only when that SHA-256 equals the record's. A
  file the sensor may not hash itself is never compared.
- `false` is said only against an index built from the database as it is now. During an
  update the database changes many times; until the index is rebuilt (10 seconds at least),
  a difference is `unknown` (`index_stale`), never `false`.
- `not_listed` on a dpkg machine is the honest answer for files made at install time by a
  maintainer script (`pam-auth-update` writes `/etc/pam.d/common-*`): dpkg does not record
  them. Such a file changing in the same second as a package action (part 1) is context, not
  an explanation the sensor can prove.
- dpkg diversions and alternatives are not read: a diverted file shows the package that
  lists the path.

### Health

Rich record, key `package_index`, present on a dpkg machine whose file watch ran: `state`
(`building`, `ready`, `refused` with `code`: `db_file_unsafe`, `db_dir_unsafe`,
`status_too_large`, `db_unreadable`, `db_path`), `entries`, `bytes`, `complete`, `fresh`,
`builds`, `partial_builds`. Counters: `package_index_builds`, `package_index_built`,
`package_index_partial`, `package_index_refused`, `package_index_read_bytes`,
`fim_package_compare_bytes`, `fim_package_compare_deferred`.

## Bounds (memory and time)

| Part | Memory | Time |
|---|---|---|
| package log source | no state between collections; one group of ≤ 16 actions (≤ about 8 KB) while a collection runs; the tail reader's own buffers | the tail reader's per-turn limits (records, bytes); each line decoded in one pass, ≤ 1,024 bytes looked at |
| package index | ≤ 4,096 paths and ≤ 1 MiB counted (paths, names and 96 bytes per entry; about 1.5 MiB of heap at most); during a rebuild the old index and the new one, so ≤ about 3 MiB at worst; the info folder's names while listing (≤ 32,768 names; only `.list` and `.md5sums` kept, about 2 per package); one 64 KiB and one 16 KiB read buffer | per step ≤ 2 MiB read, ≤ 256 files opened, ≤ 50 ms; a whole build ≤ 128 MiB read and ≤ 120 s (then it ends `partial`); at most one build every 10 s; a look at the database every 5 s |
| comparison | an 8 KiB buffer | ≤ 1 MiB a file, ≤ 1 MiB a step, inside the file watch's 64 MiB-a-minute hash budget |

Expected on a Debian server (a few hundred packages, about 100 packaged files in the
watched roots): an index of about 100 entries (tens of KB), a build reading 2 to 6 MB over
a few steps, a few milliseconds of CPU per step while it runs. These are estimates from the
bounds, not measurements on a real machine: measure before counting them in the sensor's
32,000,000-byte budget.

## What the manager reads

To show this beside a case (`spudd`'s `package_context`; context only, never a decision), the
manager reads:

- `tail` records with `data.kind == "package_activity"` (retain-only: evidence
  only, `retain_only_route`): `manager`, `origin`, `log_time`, `log_ms`,
  `actions[].{action, package, arch, state, old, new}`, and the envelope's `observed_ms`;
  the source kind in the health record's `sources` is `dpkg_log` or `pacman_log`;
- `fim` records (`fim_extended`) with `owner_package`, `owner_package_count`,
  `matches_package`, `package_check`;
- the rich health keys `package_logs` and `package_index`.

A change in the same few seconds as a package action, of a file whose `matches_package` is
`true`, is the strongest honest context the sensor gives. It is context: the manager decides.
