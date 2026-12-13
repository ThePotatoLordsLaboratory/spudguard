# The root reader (`spud-rootwatch`)

*Optional. New privileged code: it runs as root on every machine where it is installed.
Nothing in this repository installs it. Without it the sensor works as before.*

## Why it exists

The sensor runs as its own account with no capability. On the usual distributions that
account cannot open some of the places an intruder likes to use to stay on a machine:

| Place | Usual permissions | What the sensor sees without the reader |
|---|---|---|
| `/root/.ssh` (root's authorized keys) | `/root` is 0700 | nothing: hole `fim_watch_unresolvable` |
| `/var/spool/cron/crontabs` (users' crontabs) | 1730 root:crontab | the folder exists, nothing in it: hole `fim_watch_failed` |
| `/etc/sudoers` | 0440 root | its metadata, no content hash (`unreadable`) |
| `/etc/sudoers.d` | 0750 root | nothing: hole `fim_watch_failed` |
| an approved account's `~/.ssh` and `~/.config/systemd/user` | `~/.ssh` 0700, home often 0700 or 0750 | nothing: holes |
| folders of the product's settings folder `/etc/spudguard` the sensor may not enter: a sensor gateway's `gateway-registry/private`, an action executor's `.enrollment` | 0700 of the gateway's account, or of root | what is in them: nothing, hole `fim_watch_failed` (the rest of the folder the sensor lists and watches itself, metadata only) |

The sensor reports these holes (`fim_watch_holes` in its health record), but nothing
watches what is in them. The root reader closes them without giving the sensor itself
any privilege.

## What it is

A second, small program built from this crate: `spud-rootwatch`. It is built from two
files only (`src/rootwatch.rs`, `src/rootwatch_format.rs`, plus its `main`), and links
the Rust standard library, `sha2` (SHA-256) and `nix` (descriptor calls). It does not
contain the sensor's network, storage (SQLite), configuration (TOML) or uplink code.

It is not a service that stays running. systemd starts it as a short one-shot:

- `spud-rootwatch.path` starts it when one of the fixed folders changes (systemd watches
  them as root);
- `spud-rootwatch.timer` starts it 30 seconds after boot and 5 minutes after each run,
  whatever changed.

Each run reads, writes two files (its state file for the sensor, then its own side file) and
exits. It keeps nothing in memory between runs; on disk, only those two files.

## What it can read

Only a table compiled into the program. It takes no argument, reads no environment
variable, and accepts nothing from the sensor: the sensor cannot make it read anything.

| Place | Depth | Hashed (SHA-256) | Never opened |
|---|---|---|---|
| `/root/.ssh` | 1 | `authorized_keys`, `authorized_keys2`, `known_hosts`, `known_hosts2`, `config`, `*.pub` | everything else, and every name like a private key |
| `/var/spool/cron` | 2 | every regular file | names like a private key |
| `/etc/sudoers` | the file | yes | |
| `/etc/sudoers.d` | 1 | every regular file | names like a private key |
| each approved account's `~/.ssh` | 1 | as `/root/.ssh` | as `/root/.ssh` |
| each approved account's `~/.config/systemd/user` | 3 | every regular file | names like a private key |
| `/etc/spudguard` (the product's settings folder) | 3 | nothing | every file: listed with its metadata, never opened |

Every place also has the never-opened rule below. A file it names is never opened: only
its metadata (from `lstat`) is recorded, and the entry is listed like any other.

- "Names like a private key": `id_*` without `.pub`, `*.pem`, `*.key`, `*.p12`,
  `ssh_host_*_key`, `shadow*`, `gshadow*`, `*-`.
- Names of secrets: a name ending in `.secret`, `.hmac`, `.token`, `.seed`, `.password`
  or `.pw`, also when the word is followed by `.`, `-`, `_` or `~` (a pending or temporary
  copy: `totp.secret-pending`, `notify.hmac.tmp`, `x.token~`); an SSH identity
  (`identity`, `*-identity`, `*_identity`, `*.identity`). Letters in any case.
- Everything in a folder named `private` or `secrets`, at any depth below the place (the
  folder itself and the names in it are listed; nothing in it is opened).

The settings folder is listed one level deeper (3) than the sensor's own root for it
(`defender-config`, depth 2). The sensor watches every folder down to its root's depth and
so sees the names inside the deepest of them, such as `gateway-registry/private/<name>`;
the reader lists that level too, so such a folder is covered in full. In this place the
reader opens no file at all: settings may hold low-entropy secrets, and nothing needs
their hashes (the content policy of the sensor's own root, metadata only, holds for the
reader too). Its folders are opened only to list them, without following links. Its own
account list (`rootwatch.accounts`, below) lies in this folder and is read as before, by
its own checks; the settings place lists it like any other file and does not open it.

The approved accounts come only from `/etc/spudguard/rootwatch.accounts`: one account
name per line, `#` for comments, at most 8. The file, and its folder, must belong to
root and be writable by nobody else, and it must not be a link; the names are looked up
in `/etc/passwd` (same checks). Root itself, an unknown name, a home that is not a plain
absolute path, or any other doubt: no account is used at all (the state file says
`accounts refused`). No file: no accounts. Use the same account as the sensor's
`expected_uid`.

How it reads, so that a hostile account cannot steer it:

- every folder is opened by walking from `/` with `O_NOFOLLOW` descriptors: a symbolic
  link anywhere in a path is not followed (that place is reported `refused`);
- a file is hashed only when it is a regular file with exactly one link, opened with
  `O_NOFOLLOW|O_NONBLOCK` and checked again after opening (a link swapped in, a second
  link to some other file, a pipe or a device is not hashed);
- the one link it follows: `authorized_keys` or `authorized_keys2` in `/root/.ssh`, when
  the link and `/root/.ssh` belong to root and nobody else may write that folder; one
  level only, to a regular file of one link not named like a private key, without
  following any link on the way (on some hypervisors root's keys are a link into a
  cluster file system). The link's target is reported as text. An account's links are
  never followed;
- it does not descend into a folder on another file system (counted).

## What it writes

Two files, each written atomically: a new temporary file (`O_EXCL`, no-follow, mode 0640),
written, synced, renamed over the old one, the folder synced. Each file is atomic on its own;
the two are not written together as one.

1. `/run/spud-rootwatch/state.v1` (format in `src/rootwatch_format.rs`), for the sensor. Written
   first: telling changes is the reader's first duty.
2. `/run/spud-rootwatch/verified.v1`, for the reader alone: in which run each kept hash was last
   read in full (below). No name and no content is in it.

The folder is made by systemd, owned by root, group `spudguard-agent`, mode 0750: the sensor
can read it; no one but root can write it.

Per entry: the place, the relative name (bytes, escaped, at most 255), kind, size,
modification and change time, mode, owner and group, device and inode, the link target
(text, at most 255 bytes, and a digest of the whole target) for a link, and a SHA-256
only for the files listed above. **No file content leaves the reader**: not in the state
file, not in its log line (counts only), not in an error message (codes only).

Bounds, all counted in the file when reached (never dropped silently): 1,024 entries per
place, 4,096 in all, 1,024 names per folder listing, 1 MiB per hashed file (larger:
`oversize`), 16 MiB read per run for hashes, every attempt and probe counted (the rest:
`deferred`), 15 seconds per run (the rest:
the place is `partial`). A place that is `partial` proves nothing about what it does not list:
the sensor then reports no deletion there.

Hashes kept from the previous run (since 2026-11-28). A run reads its own
previous state file (as the sensor reads it: owner, mode, one link, size, strict format) and its
side file, and may use again the hash of a regular file of one link whose device, inode, size,
change time and modify time (to the nanosecond) are what they were. Equal fields are strong
evidence that the file was not written since (the kernel sets the change time at every write),
not proof: a clock set back, a restored file system, or a writer who can make the times repeat
could keep them equal over a change. So a hash is kept only with a valid age, and every kept hash
is verified again by a full read:

- **Ages count runs, not time**. The side file's first line is
  `run <N> <end digest>`: `N` is the number of the run that wrote it (one more than the previous
  run's; 1 when there was none), the digest is the `end` line of the state file written in that
  same run. Then `<key> <n>` per kept hash: the key a digest of the place path and the name (no
  name is written), `n` the run that last read that file in full. No wall clock is used, so a
  clock set back or forward, or two runs at the same time, change nothing.
- **Believed only whole**. The side file is believed only when its header names the
  `end` digest of the previous state file actually read, every line is well formed (64
  lowercase hex digits, a space, a number), no key is repeated, there are at most 4,096 lines,
  no number is below 0 or above the header's, and the header's run number is below
  `MAX_RUN` (2^40). A number at or above it could no longer be added to: the file is void,
  nothing is reused, and the count starts again at 1 (a run below it, believed, writes at most
  `MAX_RUN`, so the next run voids that). At 6 runs a minute 2^40 runs last over 300,000 years:
  only a damaged or planted file reaches it, and planting one needs root's own folder. Anything else makes the whole file void: no
  line of it is used.
- **No valid age, no reuse**. A file is reused only when its fields are unchanged and
  the side file gives it an age. A missing or void side file, a missing or unusable previous
  state, or a file with no line in the side file: nothing (or that file) is kept, and it is read
  again in full within the run's budget like a changed file; what does not fit is deferred and
  told (the state file's `deferred` count; the sensor's `reader_deferred`). A side file of an
  older format (no header) is void, so the first run after it reads everything once.
- **Verification**: a quarter of each run's budget (4 MiB of 16 MiB, `VERIFY_SHARE_DIVISOR`) reads
  kept hashes again in full, the lowest run number first, ties by key, as many as fit (a file
  costs its size plus one byte, the growth probe), stopping at the first that does not fit, so the
  oldest is never passed over. It is set aside only as far as that run needs it. A verified file
  takes this run's number. One whose verification read could not be finished within what is left
  of the share (it grew) keeps its kept hash and its old number, and so is first again next run;
  one that kept changing while read is told `unstable`, loses its age, and is read as changed at
  the next run; one that could not be read is told `unreadable`, as any other. A kept hash of a file larger than the share (size plus one above it) is
  never reused: it is read as changed, and it does not stop the selection of the files behind it
  (with the shipped bounds, 1 MiB a file against a 4 MiB share, no file is that large).
- **Every byte read is charged**: both attempts of a read and their growth probes, in
  the share they were read for (verification, or the rest of the run). A read never goes past what
  is left of that share: a file that cannot be finished within it is deferred, and no partial
  hash is kept.
- **A side file that cannot be saved**: the state file is still published; the run's
  log line says `side=not_saved` (with `kept=yes|no` and `reused=<n>`). The next run then finds a
  side file that does not name its previous state, keeps nothing, and reads everything again
  within its budget (deferring and telling the rest), until a side file is saved again. The reader
  keeps no count across runs (it keeps only its two files); the log line of each such run, and the
  deferred entries in the state file, are what tell it.
- **Bounds, with their assumptions.** With K the bytes of all kept hashes and B the bytes of files
  waiting to be read (changed, new, or without a valid age): every kept hash is read again in full
  within ceil(K / (3 MiB - 1 byte)) + 1 runs (a run verifies at least its 4 MiB share less one
  file's cost, 1 MiB + 1 byte, while any is due), and the waiting files within
  ceil(B / (11 MiB - 1 byte)) runs (the rest of the budget, at least 12 MiB, less one file's cost).
  Example: 35 waiting files of 950,000 bytes (33,250,000 bytes) need 3 runs at most. These hold
  only while the run number is below its maximum (above), and for runs that
  - finish their walk: a run cut short by its 15-second limit or an entry bound reads less, and a
    file it did not reach is not counted as read;
  - save both files: a run whose side file is not saved makes the next run keep nothing (above),
    so the verification bound starts again from there;
  - and, for B, where the files written between two runs do not themselves exceed the rest of the
    budget at every run: then a file far down a place can wait as long as that lasts.
  Before any hash is kept (the first run, or after a void side file) the whole 16 MiB serves the
  waiting files. The places of root's keys, the crontabs and sudoers are far below 3 MiB: every
  kept hash is read again at every run there.
- **Compatibility**: the state file's shape is unchanged, so an older sensor reads a newer
  reader's file and the reverse, and a newer reader uses an older reader's state file (with no
  side file of its own, it keeps nothing the first time). An older reader ignores the side file
  and leaves it as it was; its header then no longer names the state, so a newer reader finds it
  void. The previous state and the side file are held in memory only during the run (at most
  2 MiB and 1 MiB).

The sensor uses the metadata of a `deferred` entry (a change of it is reported, `hash_status:
"deferred"`, the content unverified) and counts every scan of that place as not whole
(docs/FILE-WATCH-READS.md).

## What the sensor trusts

The sensor reads the state file only if:

1. the folder belongs to root, is a folder, and nobody else may write it;
2. the file belongs to root, is a regular file of one link, nobody else may write it, it
   is at most 2 MiB, and it is opened without following links;
3. it parses in full: every line, name, number, count and digest bounded and checked, no
   name with `..`, `/` at the start, an empty part or a NUL; entries only below their
   place and within its depth; hashes only where the table allows them; a closing
   SHA-256 of the whole file that matches;
4. it was written less than 15 minutes ago and not more than 5 minutes in the future.

Then, and only for the places of the table above (matched by path, kind and depth; the
settings folder at its root's depth plus one, see below), the sensor uses the reader's
entries instead of its own reads: the same baseline, the same
change records (`created`, `modified`, `deleted`, ...), groups (`authorized_keys`,
`cron`, `sudoers`, `systemd`) and detection route as for every other watched root. Each
such record says `observed_by: "root_reader"` (and `link_target` for a link). The first
read of a place through the reader is a baseline, not a burst of creations: the
first scan of it that ends, whole or not (a place listed only in part counts), as for every
other root; what first appears after it is `created` (docs/FILE-WATCH-READS.md, section 6). A
scan that had no view of the place at all is not a read of it. The
sensor watches the folder (one inotify watch), looks at it at the next step after a new
file and every 5 seconds in any case, and reads the file only when it changed.

### The settings folder: only what the sensor could not enter

The settings folder stays the sensor's own on every machine: it lists and watches it
itself, in real time, with `replaces` and its normal settling, metadata only, as without
the reader. From the reader it takes only the entries below a folder its own account
failed to enter (no permission: on a gateway `gateway-registry/private`, on an executor
`.enrollment`), and only while

- the reader's state is usable (`ok`) and lists the whole place (`ok`, nothing omitted),
- that listing names the folder, and
- the state file was written at or after the last event the sensor saw on that folder
  (else it waits for a newer run: `fim_reader_cover_waits`).

That folder's hole is then listed `covered_by_reader`; the entries below it are recorded
like the sensor's own (metadata only, `observed_by: "root_reader"`), the first time as a
baseline. The two views never overlap, so nothing is reported twice. A partial listing,
a reader missing, stale or refused, or a folder the listing does not name: the folder is
a hole as before. On a machine with no such folder nothing changes, whether or not the
reader lists the place.

### Moving between the reader and the sensor's own reads

- **Never older than what the sensor saw.** A root (or, in the settings folder, a denied
  folder) moves to the reader only with a state file written at or after the last thing
  the sensor's own reads saw there. An older state could report that change backwards,
  then forwards again at the next run (`fim_reader_cover_waits`).
- **Knowing less is not a change.** A file the sensor cannot hash, with exactly the
  metadata it had when the reader hashed it, is not a change (`fim_hash_kept_unread`).
- What only the reader saw is kept while the reader is away (the sensor cannot see it,
  so it cannot say it is gone), and nothing is reported when the reader is back.

A hash in a state file for a name the never-opened rule names (written by an older reader,
whose rule was shorter) is not used: the sensor records that entry with metadata only.

If any check fails, the file is not used at all and the places are the sensor's own
again; their denied folders are listed as `reader_refused`, `reader_stale` or
`reader_missing` instead of `fim_watch_failed` / `fim_watch_unresolvable`. One gap row
says so; if a reader that was in use stays missing, stale or refused for 15 minutes, the
sensor latches `fim_reader`. Going back and forth costs no false alarm: a file the sensor
cannot hash, with exactly the metadata it had when the reader hashed it, is not a change.

## How soon a change shows

A place the reader covers is not watched by the sensor itself, so a change there shows
only after the reader's next run. The steps, with their worst cases:

1. The run starts. With a path-unit trigger (`/root/.ssh`, `/var/spool/cron`,
   `/var/spool/cron/crontabs`, `/etc/sudoers`, `/etc/sudoers.d`,
   `/etc/spudguard/gateway-registry/private`, `/etc/spudguard/.enrollment`, and the
   account folders named in a drop-in): at once. Without one (an account's folders with
   no drop-in, a deeper folder of `/var/spool/cron`, another folder of `/etc/spudguard` the
   sensor may not enter): by the timer, at most 5 minutes and 15 seconds after the last
   run ended. A path the unit names that does not exist starts nothing; systemd watches
   its nearest existing parent until it appears.
2. The run waits until 10 seconds have passed since the last state file, then reads.
   systemd stops a run after 45 seconds in all (`TimeoutStartSec`); the listing itself
   stops after 15 seconds. On a quiet machine a run takes a few milliseconds.
3. The sensor sees the new state file. Since 2026-11-27 it watches the reader's folder
   with one inotify watch of its own (beside the roots' watches) and reads the file in
   its next step: at most one turn, 1 second by default. Before, it looked every 5
   seconds. The 5-second look stays as the fallback (no realtime, a folder not there yet,
   a watch the kernel refused: counted `fim_reader_watch_failed`), and it is what finds a
   stale file.
4. The changed place is re-read from the state file and its records are sent in that
   step or the next few (16 entries a step; these places hold tens of entries).

| Case | Worst-case delay from the change to the sensor's record |
|---|---|
| place with a path-unit trigger | about 10 s of spacing + up to 45 s of run + 1 turn: under a minute; typically about a second, or up to 10 s when the last run was less than 10 s ago |
| change made while a run is under way, after that run listed the place | as without a trigger (the path unit started the run already; the timer catches it) |
| place without a trigger | 5 min 15 s (timer) + up to 45 s of run + 1 turn: about 6 minutes |

The watch saves at most 5 seconds of these; the timer and the run's spacing are the
reader's own and are not changed by the sensor.

In the settings folder this delay applies only to what is in a folder the sensor may
not enter; everything else there it sees itself, in about a second. Counters: `fim_reader_watched` (the watch
was made; again after the folder came back), `fim_reader_watch_wakes` (a new state file
woke the sensor), `fim_reader_watch_failed`.

## What the health record shows

- `fim_watch_holes`: `covered_by_reader` counts the places read through the reader (not
  a lack of coverage; in the settings folder, each covered folder is listed so); `reader_missing`, `reader_stale`, `reader_refused` count denied
  folders the reader would cover but cannot now; the old reasons are unchanged.
- `fim_watch_hole_list` and `fim_watch_hole_list_rest` (rich record): which places
  lack coverage, by root id (`root-ssh`, `cron-spool`, `sudoers-d`, `user0-ssh`, ...),
  folder and reason, up to 32, and how many more. `covered_by_reader` and `absent` places
  are counted in `fim_watch_holes` but not named here.
- `fim_reader` (rich record, only once the reader was found): `state` (`ok`, `missing`,
  `stale`, `refused`), `code` (why refused), `age_s` (age of the state file at the last
  check), `roots` (places covered now), `omitted` (entries left out or not hashed by the
  reader's bounds).
- Counters: `fim_reader_loads`, `fim_reader_covered`, `fim_reader_uncovered`,
  `fim_reader_missing`, `fim_reader_stale`, `fim_reader_refused`,
  `fim_reader_refused_<code>`, `fim_reader_latched`, `fim_hash_kept_unread`,
  `fim_reader_cover_waits`.
- Gap rows (no latch): `fim_reader_missing`, `fim_reader_stale`, `fim_reader_refused`.
  Latch: `fim_reader`.

A folder the sensor may not read (with or without the reader) no longer latches
`fim_loss` at every start: it is listed in `fim_watch_holes`, counted, and has one gap
row in all.

## How it runs, and what it costs

`units/spud-rootwatch.service` runs it as root narrowed to one capability:
`SecureBits=noroot-locked` (uid 0 gets no capability of its own),
`CapabilityBoundingSet=` and `AmbientCapabilities=CAP_DAC_READ_SEARCH` (read and search
any file; nothing else), `NoNewPrivileges`, the whole file system read-only except its
runtime folder (`ProtectSystem=strict`, `ProtectHome=read-only`), no network at all
(`PrivateNetwork`, `IPAddressDeny=any`, `RestrictAddressFamilies=none`), private
`/tmp`, devices and IPC, a system-call filter (no mount, ownership, identity, tracing,
signalling of other processes, module or clock calls), 16 MB memory ceiling, half a
core, 45 s start limit. The unit file explains why root with one capability was chosen
over a dedicated account with that capability: the sensor's trust rule stays "owned by
root, writable by nobody else", and no account is added to every machine.

Expected cost (estimated from the bounds, not measured on a real machine): about 2 to
3 MB resident while it runs (at most a few MB more with 4,096 entries), a few
milliseconds per run on a quiet machine (tens of files, a few KB hashed). It runs once
every 5 minutes plus once per change of a watched folder; runs are at least 10 seconds
apart (it waits for the rest), so a crontab folder that changes every minute causes
about one extra run a minute and a folder that changes constantly at most 6 a minute.
It runs outside the sensor's unit, after which nothing of it stays in memory.

**Its memory is not measured.** The figures above are estimates from the bounds, made before
the kept hashes: a run now also holds its previous state file (at most 2 MiB, read and parsed),
the hashes taken from it, its side file (at most 1 MiB) and the maps of ages, beside the new
state and its encoded bytes. Input caps do not establish the resident size, and the unit's
`MemoryMax=16M` is a ceiling for the reader alone, not evidence that a full run fits, nor of the
endpoint's combined budget (0.5 core and 32,000,000 bytes, collection helpers included). The
reader's peak resident size with a full previous state and side file, added to the sensor's, is
a pass mark of the test machine: measured there, not claimed here.

## Bounds and a large settings folder

The settings folder shares the run's bounds with the other places; none was raised. It
is read after the four system places and before the accounts' folders. It costs the
reader listings only (no file is read). A folder with more than 1,024 entries (to depth
3), or one the run cannot finish in 15 seconds, is `partial`: the sensor then takes
nothing from it (its denied folders stay holes) and the other places are still used.
The state file stays well under its 2 MiB bound (4,096 entries in all).

## Upgrading: sensor and reader in either order

The state file's format did not change (`spud-rootwatch-state 1`); the new reader only
adds one place to it. Either may be upgraded first, one machine at a time:

- **New reader, sensor of before:** the file is used as before; that sensor does not take
  the settings place from it, so its denied folders stay holes until the sensor is
  upgraded.
- **New sensor, reader of before:** the file is used as before; it has no settings place,
  so the denied folders stay holes until the reader is upgraded.
- With both upgraded, at the reader's next run (or within 5 minutes) those holes close.
  Copy the new path unit with the new reader (`systemctl daemon-reload`, then
  `systemctl restart spud-rootwatch.path`), or a change in those folders is read by the
  timer only.
- Machines whose settings folder has no folder the sensor may not enter see no change at
  all.

To check a machine after the upgrade:

1. `journalctl -u spud-rootwatch -n 1` shows `roots=` one more than before (5 with no
   approved account), and `partial=0`.
2. In the sensor's next rich health record: `fim_reader.state` is `ok`;
   `fim_watch_hole_list` no longer names `defender-config`; `fim_watch_holes` counts the
   covered folder under `covered_by_reader`; `fim_reader.roots` is one more than before.
   On a gateway (host A) the covered folder is `gateway-registry/private`; on an executor
   (host B) it is `.enrollment`.
3. If `defender-config` is still named: with `reader_*` the reader is not in use (see
   `fim_reader.state`); with `fim_watch_failed` or `fim_watch_unresolvable` the reader's
   listing of the place was partial (its log line says `partial=1`), or its state was
   older than an event the sensor saw on that folder (`fim_reader_cover_waits`; the next
   run clears it).

## Installing it (optional) and removing it

Install, on one machine, in this order:

1. Copy the program to `/usr/local/bin/spud-rootwatch` (root:root 0755).
2. Optionally write `/etc/spudguard/rootwatch.accounts` (root:root 0644) with the
   approved account name (the sensor's `expected_uid` account).
3. Copy `spud-rootwatch.service`, `.path` and `.timer` to `/etc/systemd/system/`.
   Optionally add the account's folders to the path unit in a drop-in
   (`PathChanged=/home/name/.ssh`, `PathChanged=/home/name/.config/systemd/user`).
4. `systemctl daemon-reload`, then `systemctl start spud-rootwatch.service` once and
   check `journalctl -u spud-rootwatch` shows one `spud-rootwatch: wrote ...` line.
5. `systemctl enable --now spud-rootwatch.path spud-rootwatch.timer`.

The sensor needs no change and no restart: within 5 seconds it finds the state file and
moves the covered places to it (the next health record shows `fim_reader` and
`covered_by_reader`). It needs a sensor build that has this code.

Remove: `systemctl disable --now spud-rootwatch.path spud-rootwatch.timer`, delete the
three unit files, `/usr/local/bin/spud-rootwatch`, `/etc/spudguard/rootwatch.accounts`
and `/run/spud-rootwatch`, then `systemctl daemon-reload`. The sensor then reports the
reader `missing` (one gap row, the `fim_reader` latch after 15 minutes) and lists the
holes as before; a sensor restart afterwards still knows the reader was used and keeps
saying `missing`. That is deliberate: a reader that disappears is worth one look.

## What it does not do

- It reads only the table above. Other root-only places stay holes.
- It does not open secrets, nor any file in the settings folder, so a change of one is
  seen by its metadata only: size, times, owner, mode, inode.
- It does not see a change made and undone between two runs (at most about 10 seconds
  apart while a watched folder changes, 5 minutes otherwise), nor which process made a
  change.
- It does not read the content of private keys, and nobody can make it.
- It is not qualified on a real machine yet: the unit's sandbox settings and the path
  unit's triggers were written from the systemd documentation, not run.
