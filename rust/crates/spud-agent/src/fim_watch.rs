//! Hash-only persistence pack. inotify realtime FIM plus scheduled,
//! batched reconciliation for the extended roots (SSH trust and authorized
//! keys, sudoers, PAM, cron, systemd units/timers/drop-ins/user units, loader
//! preload, account metadata).
//!
//! Safety and bounds
//! - Every path is resolved with no-follow `O_PATH` descriptor walks
//!   ([`crate::fsutil`]); watches are added through `/proc/self/fd/N` of a
//!   directory descriptor we already verified, never through a re-resolved
//!   pathname. A symlink or non-directory anywhere in a root is "unresolvable",
//!   never followed.
//! - ≤ 256 watches (and one more on the root reader's folder), ≤ 4,096 baseline entries, ≤ 256 MiB per hashed file, one
//!   shared 64 KiB read buffer, ≤ 2 MiB hashed per step (one collection turn)
//!   and ≤ 64 MiB in any 60-second window. A file larger than a step's share is
//!   hashed over several steps ([`crate::fim_hash`], at most four at a time);
//!   its record is sent when the hash is complete. Work beyond a bound is
//!   *reported* (gap rows, counters, latches), never treated as clean.
//! - The 4,096 inventory entries are shared by two kinds of root. An *account
//!   root* ([`RootSpec::account`]) is one an approved ordinary account can write:
//!   it lies inside that account's home (or the home lies inside it). All
//!   account roots together hold at most 1,024 entries and each at most 256
//!   ([`ACCOUNT_ENTRIES`], [`ACCOUNT_ROOT_ENTRIES`]); the rest is for system
//!   roots only. A new file in an account root over its share is not recorded:
//!   the root gets one `fim_inventory_full` gap per scan, whatever the number of
//!   files. A new file in a system root is always recorded with its path,
//!   metadata and hash. When the inventory has no room for it, an account entry
//!   beyond its share (left by a state saved under the older shared ceiling)
//!   gives way, newest first, with a `fim_inventory_evicted` gap; when none is
//!   left, the record is still sent and a `fim_baseline_not_stored` gap says its
//!   baseline entry was not kept. Both of those are given only to a file whose
//!   own directory belongs to the system account and can be written by no one
//!   else: a directory an ordinary account can write is held to the account
//!   rule (refused, one gap per scan) whatever root it lies in, so no account
//!   can make the sensor send a record for every file it creates.
//! - Realtime events coalesce per path for one second of quiet (with a 5-second
//!   cap against constant attribute changes) before the final restat and hash.
//!   A path that was written (`IN_MODIFY`) or created (`IN_CREATE`) is not
//!   hashed until its writer closes it (`IN_CLOSE_WRITE`) or a file is renamed
//!   onto it (`IN_MOVED_TO`); a new write or close while it is being hashed
//!   cancels the hash, which starts again when the path is quiet. A writer that
//!   never closes is waited for 30 s of quiet (or 5 minutes of writing); that
//!   record says `settled: "open"`. A file that keeps changing while it is read
//!   is started again up to four times in all and then recorded as `unstable`.
//! - A file seen again under another device number with everything else as stored
//!   (inode number, kind, links, mode, owner, size, both times, hash status and
//!   hashes) is no change when both device numbers are real block devices: after a
//!   restart a filesystem can come back under another device number (device-mapper
//!   volumes do this). The entry is stored with the new number and counted
//!   (`fim_device_renumbered`, in the rich health record since the sensor's start);
//!   no record is sent. The change time is what makes this safe on a local block
//!   filesystem: every write, mode change or rename into place gives a new one.
//!   When something else differs too, the record names what else (`mtime` and
//!   `ctime` are named only then), and `inode` only when the inode number itself
//!   differs. With an anonymous device on either side (major 0: FUSE, network
//!   filesystems, but also btrfs subvolumes, ZFS, overlay) a new device number is a
//!   replacement as before ([`real_block_device`]).
//! - Each record says how the path settled (`settled`: `closed`, `quiet`,
//!   `open` or `scan`) and, when the watch saw it, what replaced the file
//!   (`replaces`: a rename onto the path, or a removal followed within 60 s by
//!   a new file, with the old content hash).
//! - inotify is not a ledger: `IN_Q_OVERFLOW`, a dropped dirty entry or a lost
//!   watch (`IN_IGNORED`/`IN_UNMOUNT`) is an *event loss*: it is recorded as a
//!   gap at once and schedules a reconciliation scan (a re-read) of every
//!   folder it touched. The re-read lists each folder again, restats every
//!   entry, reads every regular file's content again (no saved hash is kept)
//!   and reports every baseline entry no longer there, so it finds creations,
//!   deletions, renames (as a deletion and a creation), content, owner and
//!   permission changes. What it cannot recover: a file created and removed
//!   again between the loss and the re-read, intermediate states of a file
//!   changed more than once, and anything beyond a folder's depth or entry
//!   limits (a truncated listing proves nothing, so that re-read does not
//!   count). The `fim_loss` latch keeps its meaning, a loss that was not
//!   followed by a completed re-read: it is set when the re-read of a loss
//!   episode ends truncated, when it has not finished within
//!   [`LOSS_RECOVERY_MS`], or at the next start if the sensor stopped first.
//!   A loss whose re-read finished is counted `fim_loss_recovered` and its
//!   times kept in `fim_loss_state` ("lost and recovered", in the rich health
//!   record). A full inventory and every other FIM gap latch at once, as before.
//!   A transient file created and removed between events remains a documented
//!   miss. This build never says a latched `fim_loss` recovered; it says
//!   not recovered when it knows the watch is not whole now ([`crate::recovery`]), from what
//!   it keeps across a restart: how the last re-read after lost events ended
//!   (`fim_loss_state.last_episode`), whether each root's newest finished scan read everything
//!   (`fim_roots.last_scan_whole`) and whether its watch was last made without a read failing
//!   (`fim_roots.watch_whole`), whether the real-time watch was made (`fim_watch_now`), and
//!   the holes. No read is passed over in silence: in the scan's listing
//!   ([`FimPack::enumerate`]), in a scan's look at each entry ([`FimPack::observe`]) and in
//!   making the watches ([`FimPack::watch_root`]), a read that fails because the thing is gone
//!   is nothing, one closed by permission is a hole, and any other (an I/O error, a full
//!   kernel table, no memory; an interrupted call is tried again first, three tries in all)
//!   is counted, a gap and a `fim_loss` latch once per scan (`fim_scan_unread`) or per
//!   establishment (`fim_watch_unread`) and root, and makes that scan or watch known not
//!   whole; such a scan proves no deletion. A batch the spool refuses goes back to the scan.
//! - A folder of the root table that does not exist on the machine is not a
//!   loss (nothing is there to watch): it is listed in `fim_watch_holes` as
//!   `absent`, counted once per start (`fim_watch_absent`), looked for again
//!   every [`ABSENT_RETRY_MS`], and watched and re-read as soon as it appears.
//!   A folder this account may not enter or watch (no permission) is a standing
//!   lack of coverage, not a loss of events: it stays listed in
//!   `fim_watch_holes`, is counted once per start and folder
//!   (`fim_watch_unresolvable_denied_folders`, `fim_watch_failed_denied_folders`; the
//!   older `fim_watch_unresolvable_denied` and `fim_watch_failed_denied` count every
//!   attempt, the re-tries of each scan included), has one gap row (recorded once,
//!   not at every start; again only after it was watched in between) and does
//!   not latch `fim_loss` or `source_loss`. Its hole ends when it is watched, when the root
//!   reader covers it, or when the folder is gone (removed or no longer a folder, seen by its
//!   parent's watch or at the next scan of the root: `fim_watch_hole_gone`), and for no other
//!   reason; the same name made again and still closed is a hole again, with a new gap row
//!   ([`FimPack::end_gone_holes`]). A folder that cannot be watched for another reason (a
//!   symlink, the kernel's watch limit) is a gap and a `fim_loss` latch once per
//!   start and folder, and stays listed in `fim_watch_holes` while it lasts.
//! - Roots this account usually cannot open (`/root/.ssh`, `/var/spool/cron`,
//!   `/etc/sudoers`, `/etc/sudoers.d`, the approved accounts' `.ssh` and user units, and
//!   the product's settings folder `/etc/spudguard` with its root-only parts:
//!   [`reader_place`]) are read through the optional root reader (`spud-rootwatch`,
//!   [`crate::fim_reader`], `docs/ROOT-READER.md`) when its state file is there,
//!   trusted and fresh: such a root is not watched by the sensor, it is listed in
//!   `fim_watch_holes` as `covered_by_reader` (or `absent`), and it is scanned again
//!   whenever the reader's view of it changes (looked at in the next step after the
//!   sensor's one watch on the reader's folder sees a new state file, and every 5 s in any
//!   case: `docs/ROOT-READER.md`, "How soon a change shows"). Its records are the
//!   sensor's own records (same baseline, change labels, groups and route) with
//!   `observed_by: "root_reader"` and, for a link, `link_target`. The first full read
//!   of a root through the reader is a baseline, not a burst of creations. A reader
//!   that is missing, stale or refused hands the root back to the sensor's own reads;
//!   its denied folders are listed as `reader_missing`, `reader_stale` or
//!   `reader_refused`, one gap row says so, and `fim_reader` latches only after
//!   [`crate::fim_reader::GRACE_MS`]. Knowing less of a file than the baseline (no hash
//!   now, the same metadata) is not a change. A root is moved to the reader only when the
//!   reader's state is at least as new as the last thing the sensor itself saw in it, so a
//!   change is never reported backwards and then forwards again. A hash the reader gives
//!   for a name it should never have opened ([`crate::rootwatch_format::never_open`], an
//!   older reader) is not used. Without the reader nothing changes.
//! - The settings folder ([`reader_complete_only`]) stays the sensor's own: listed and
//!   watched by it as before. Only the entries below a folder this account failed to enter
//!   (no permission) are taken from the reader, while the reader's listing of the place is
//!   complete and fresh and at least as new as what the sensor last saw on that folder;
//!   that folder's hole is then listed `covered_by_reader`. The two views never overlap.
//!   On a machine with no such folder nothing changes, with or without the reader.
//! - Content and low-entropy secret hashes stay on the host: private keys,
//!   shadow files and key/cert files are metadata-only. Only hashes and
//!   metadata leave. No claim is made about who wrote a change.
//!
//! Default state: nothing runs unless a `fim_extended` source is configured and
//! a [`FimPack`] is registered with the supervisor; no fanotify, no hooks, no
//! extra capabilities.

use crate::{
    error::{AgentError, reject},
    event::{AgentEvent, BytesField, EventSink, Route, Source, int, uint},
    fsutil::{self, FileKind, OpenError, Stat},
};
use inotify::{EventMask, Inotify, WatchMask};
use nix::errno::Errno;
use serde::Deserialize;
use spud_proto::{Map, Value};
use spud_store::rusqlite::{Connection, OptionalExtension, params, params_from_iter};
use std::{
    collections::{BTreeMap, BTreeSet, VecDeque},
    ffi::{OsStr, OsString},
    os::{
        fd::{AsFd, OwnedFd},
        unix::ffi::OsStrExt,
    },
    path::PathBuf,
};

pub const MAX_WATCHES: usize = 256;
pub const MAX_BASELINE_ENTRIES: usize = 4096;
/// Inventory entries all account roots together may hold, of
/// [`MAX_BASELINE_ENTRIES`] (scaled with [`PackConfig::max_entries`]).
pub const ACCOUNT_ENTRIES: usize = 1024;
/// Inventory entries one account root may hold, of [`MAX_BASELINE_ENTRIES`]
/// (scaled with [`PackConfig::max_entries`]).
pub const ACCOUNT_ROOT_ENTRIES: usize = 256;
/// Largest file hashed; a larger one is reported `oversize`, without a hash.
pub const MAX_HASH_FILE_BYTES: u64 = 256 * 1024 * 1024;
/// Most bytes hashed in any 60-second window, for the whole pack.
pub const HASH_BYTES_PER_MINUTE: u64 = 64 * 1024 * 1024;
/// Most bytes hashed in one step (one collection turn), for the whole pack.
pub const HASH_BYTES_PER_STEP: u64 = 2 * 1024 * 1024;
pub const READ_BUFFER: usize = 64 * 1024;
pub const DEBOUNCE_MS: i64 = 1000;
/// Quiet time after a write with no close before the path is hashed anyway.
pub const CLOSE_WAIT_MS: i64 = 30_000;
/// Longest wait, from the first event, for a path that keeps being written.
pub const WRITE_CAP_MS: i64 = 300_000;
/// A removal followed this soon by a new file at the same path is a replacement.
pub const REPLACE_WINDOW_MS: i64 = 60_000;
/// Times one file is read before it is reported `unstable` (the first and three more).
pub const MAX_HASH_ATTEMPTS: u8 = 4;
/// Hashes in progress over several steps at once.
pub const MAX_HASH_JOBS: usize = 4;
/// Removals remembered for [`REPLACE_WINDOW_MS`].
const MAX_REMOVALS: usize = 256;
const MAX_REL: usize = 255;
const EVENT_BUF: usize = 8192;
/// How long the re-read after an event loss may take before the loss is latched
/// (`fim_loss`) as not recovered. A full re-read of 4,096 entries in batches of 16 a
/// step takes minutes; the hash budget (64 MiB a minute) can stretch it.
pub const LOSS_RECOVERY_MS: i64 = 60 * 60 * 1000;
/// How often a folder of the root table that is not there is looked for again.
pub const ABSENT_RETRY_MS: i64 = 60_000;
/// The hole reason of a folder that is not there.
const ABSENT: &str = "absent";
/// The hole reason of a root the sensor does not watch itself because the root reader
/// covers it ([`crate::fim_reader`]): listed so the health record shows how many roots
/// rely on the reader; not a gap.
pub const COVERED: &str = "covered_by_reader";

/// Roots of the fixed table the root reader (`spud-rootwatch`) reads when it is
/// installed: the places this account usually cannot open, wholly or in part. Only these
/// are ever taken from its state file, matched by path, kind and depth ([`reader_depth`]).
pub fn reader_place(spec: &RootSpec) -> bool {
    let id = spec.id.as_str();
    let account = |suffix: &str| {
        spec.account
            && id.strip_prefix("user").and_then(|r| r.strip_suffix(suffix)).is_some_and(|n| {
                !n.is_empty() && n.len() <= 2 && n.bytes().all(|b| b.is_ascii_digit())
            })
    };
    matches!(id, "root-ssh" | "cron-spool" | "sudoers" | "sudoers-d" | "defender-config")
        || account("-ssh")
        || account("-units")
}

/// The depth at which the reader's state must list a [`reader_place`] for the sensor to take
/// it: a file root 0, a folder root its own depth, and the settings folder
/// (`defender-config`) its depth plus one. The sensor watches every folder down to a root's
/// depth and so sees the names inside the deepest ones (`gateway-registry/private/<name>`
/// at depth 3 under a root of depth 2); the reader lists that level too, so a folder this
/// account may not enter is covered in full. `None`: not a reader place.
pub fn reader_depth(spec: &RootSpec) -> Option<u8> {
    if !reader_place(spec) {
        return None;
    }
    match spec.kind {
        RootKind::File => Some(0),
        RootKind::Dir { max_depth } if reader_complete_only(spec) => max_depth.checked_add(1),
        RootKind::Dir { max_depth } => Some(max_depth),
    }
}

/// A reader place this account can mostly read and watch itself (the settings folder). It
/// stays the sensor's own; only the entries below a folder this account may not enter come
/// from the reader, and only from a listing of the whole place (state `ok`, nothing
/// omitted). A partial listing, or none, leaves those folders holes as before.
pub fn reader_complete_only(spec: &RootSpec) -> bool {
    spec.id == "defender-config" && matches!(spec.kind, RootKind::Dir { .. }) && !spec.account
}
/// An event loss whose re-read has not finished: first and last loss, and whether a
/// re-read that covered it ended truncated.
#[derive(Clone, Copy, Debug)]
struct Episode {
    first_ms: i64,
    last_ms: i64,
    failed: bool,
    /// The root whose re-read was cut short (the last one), for `fim_loss_causes`.
    failed_root: Option<usize>,
}

/// Why `fim_loss` was latched: the reason codes kept in `fim_loss_causes` and sent in the
/// rich health record (`fim_loss_causes`, `fim_loss_roots`, `fim_loss_last`). Fixed codes of
/// this build; anything else is kept as `other`. See `units/spud-agent.service`, section 18.
pub const FIM_LOSS_REASONS: [&str; 17] = [
    "fim_dir_truncated",
    "fim_scan_truncated",
    "fim_scan_unread",
    "fim_watch_unread",
    "fim_event_unread",
    "fim_inventory_full",
    "fim_inventory_evicted",
    "fim_baseline_not_stored",
    "fim_path_too_long",
    "fim_watch_unresolvable",
    "fim_watch_failed",
    "fim_watch_capacity",
    "fim_realtime_unavailable",
    "fim_reread_cut_short",
    "fim_reread_late",
    "fim_reread_open_at_start",
    "other",
];

/// Latch `fim_loss` for `reason` (one of [`FIM_LOSS_REASONS`], else `other`) and count it in
/// `fim_loss_causes` with the time and, when there is one, the root's own id (a fixed id of
/// the root table, or an operator root's `x-` digest; never a folder's name). The counts go
/// when the latch retires ([`crate::state::retire_quiet_latches`]), so they are the causes
/// since then. Every `fim_loss` latch of this build goes through here, once per latch.
fn latch_loss(db: &Connection, reason: &str, root: Option<&str>, now: i64) -> Result<(), AgentError> {
    let reason = FIM_LOSS_REASONS.iter().copied().find(|r| *r == reason).unwrap_or("other");
    // The latch, its mark and its cause: one write, all or none.
    crate::state::latch_with(db, "fim_loss", now, |db| {
        db.prepare_cached(
            "INSERT INTO fim_loss_causes(reason,count,last_ms,root_id,seq)
                VALUES(?1,1,?2,?3,(SELECT coalesce(max(seq),0)+1 FROM fim_loss_causes))
             ON CONFLICT(reason) DO UPDATE SET count=min(count+1,9223372036854775807),last_ms=excluded.last_ms,
                root_id=excluded.root_id,seq=excluded.seq",
        )?
        .execute(params![reason, now, root])?;
        Ok(())
    })
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RootKind {
    /// One regular file inside its (watched) parent directory.
    File,
    /// A directory tree down to `max_depth` levels below the root.
    Dir { max_depth: u8 },
}

#[derive(Clone, Debug)]
pub struct RootSpec {
    /// Stable root identity (`fim_roots.root_id`), ≤ 24 ASCII chars.
    pub id: String,
    pub group: &'static str,
    pub path: PathBuf,
    pub kind: RootKind,
    /// Hash regular-file content (metadata-only names are always exempt).
    pub hash: bool,
    /// An approved ordinary account can write this root: it lies inside that
    /// account's home, or the home lies inside it. Such a root holds at most its
    /// share of the inventory ([`ACCOUNT_ROOT_ENTRIES`], [`ACCOUNT_ENTRIES`]);
    /// every other root is a system root.
    pub account: bool,
}

/// An approved login identity whose home-relative persistence paths are watched.
#[derive(Clone, Debug)]
pub struct Identity {
    pub name: String,
    pub home: PathBuf,
}

/// Names whose content is never hashed (secret or low-entropy-secret bearing): the root
/// reader's rule, one rule for both ([`crate::rootwatch_format::secret_name`]). A path is
/// also never hashed below a folder named `private` or `secrets`
/// ([`crate::rootwatch_format::never_open`]).
pub fn metadata_only(name: &[u8]) -> bool {
    crate::rootwatch_format::secret_name(name)
}

/// Resolve an approved identity from `passwd` bytes (bounded, strict): a valid
/// account name and an absolute, normalized home directory, or `None`.
pub fn identity_from_passwd(passwd: &[u8], uid: u32) -> Option<Identity> {
    let text = std::str::from_utf8(passwd).ok()?;
    text.lines().take(10_000).find_map(|line| {
        let f: Vec<&str> = line.split(':').collect();
        let (name, id, home) = (f.first()?, f.get(2)?.parse::<u32>().ok()?, f.get(5)?);
        let name_ok = !name.is_empty()
            && name.len() <= 32
            && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-' || b == b'.');
        let home = PathBuf::from(home);
        (id == uid
            && name_ok
            && fsutil::components(&home).is_ok_and(|c| !c.is_empty())
            && home.to_str().is_some_and(str::is_ascii))
        .then(|| Identity { name: (*name).to_owned(), home })
    })
}

fn file(id: &str, group: &'static str, path: &str, hash: bool) -> RootSpec {
    RootSpec { id: id.into(), group, path: PathBuf::from(path), kind: RootKind::File, hash, account: false }
}
fn dir(id: &str, group: &'static str, path: &str, depth: u8) -> RootSpec {
    RootSpec {
        id: id.into(),
        group,
        path: PathBuf::from(path),
        kind: RootKind::Dir { max_depth: depth },
        hash: true,
        account: false,
    }
}

/// The fixed, reviewed root table. Identities add per-user `.ssh` and user-unit
/// directories only for the explicitly approved accounts.
pub fn standard_roots(identities: &[Identity]) -> Vec<RootSpec> {
    let mut roots = vec![
        // Config may contain low-entropy secrets: metadata-only until a
        // separately reviewed content policy exists.
        RootSpec { hash: false, ..dir("defender-config", "defender", "/etc/spudguard", 2) },
        dir("ssh-etc", "ssh", "/etc/ssh", 2),
        file("sudoers", "sudoers", "/etc/sudoers", true),
        dir("sudoers-d", "sudoers", "/etc/sudoers.d", 1),
        dir("pam-d", "pam", "/etc/pam.d", 1),
        dir("pam-security", "pam", "/etc/security", 2),
        file("crontab", "cron", "/etc/crontab", true),
        file("anacrontab", "cron", "/etc/anacrontab", true),
        dir("cron-d", "cron", "/etc/cron.d", 1),
        dir("cron-hourly", "cron", "/etc/cron.hourly", 1),
        dir("cron-daily", "cron", "/etc/cron.daily", 1),
        dir("cron-weekly", "cron", "/etc/cron.weekly", 1),
        dir("cron-monthly", "cron", "/etc/cron.monthly", 1),
        dir("cron-spool", "cron", "/var/spool/cron", 2),
        dir("systemd-system", "systemd", "/etc/systemd/system", 3),
        dir("systemd-user", "systemd", "/etc/systemd/user", 3),
        file("ld-preload", "loader", "/etc/ld.so.preload", true),
        file("ld-conf", "loader", "/etc/ld.so.conf", true),
        dir("ld-conf-d", "loader", "/etc/ld.so.conf.d", 1),
        file("passwd", "account", "/etc/passwd", true),
        file("group", "account", "/etc/group", true),
        file("shadow", "account", "/etc/shadow", false),
        file("gshadow", "account", "/etc/gshadow", false),
        dir("root-ssh", "authorized_keys", "/root/.ssh", 1),
    ];
    for (n, who) in identities.iter().enumerate().take(8) {
        let home = who.home.to_string_lossy().into_owned();
        roots.push(RootSpec {
            id: format!("user{n}-ssh"),
            group: "authorized_keys",
            path: PathBuf::from(format!("{home}/.ssh")),
            kind: RootKind::Dir { max_depth: 1 },
            hash: true,
            account: true,
        });
        roots.push(RootSpec {
            id: format!("user{n}-units"),
            group: "systemd",
            path: PathBuf::from(format!("{home}/.config/systemd/user")),
            kind: RootKind::Dir { max_depth: 3 },
            hash: true,
            account: true,
        });
    }
    roots
}

/// Most extra roots one `fim_extended` source may add to the fixed table.
pub const MAX_EXTRA_ROOTS: usize = 8;
/// Group names an extra root may use: `custom` for anything of the operator's
/// own, and the reviewed names the manager already knows.
pub const EXTRA_GROUPS: [&str; 9] =
    ["custom", "ssh", "sudoers", "pam", "cron", "systemd", "loader", "account", "authorized_keys"];
/// Directories that are not real storage for the agent: pseudo file systems and
/// the unit's private temporary directories (`PrivateTmp`, `PrivateDevices`).
const EXTRA_REFUSED: [&str; 5] = ["/proc", "/sys", "/dev", "/tmp", "/var/tmp"];

/// What an extra root is.
#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ExtraKind {
    /// One regular file (watched through its parent directory).
    File,
    /// A directory tree down to `max_depth` levels.
    Tree,
}

/// One configured extra root of a `fim_extended` source (`[[sources.extra_roots]]`).
/// The per-root limits (entries, hashing, watches) are the fixed ones.
#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ExtraRoot {
    pub path: PathBuf,
    /// One of [`EXTRA_GROUPS`].
    pub group: String,
    pub kind: ExtraKind,
    /// `tree` only: levels below the root, 1 to 4 (default 1). A `file` takes none.
    #[serde(default)]
    pub max_depth: Option<u8>,
    /// Hash regular-file content (the default); `false` reports metadata only.
    #[serde(default = "yes")]
    pub hash: bool,
}
fn yes() -> bool {
    true
}

impl ExtraRoot {
    /// Pure checks, no file access. `state_dir` is the agent's own state directory.
    pub fn validate(&self, state_dir: &std::path::Path) -> Result<(), AgentError> {
        let bad = || reject("fim_extra_root");
        let parts = fsutil::components(&self.path).map_err(|_| bad())?;
        if parts.is_empty()
            || EXTRA_REFUSED.iter().any(|p| self.path.starts_with(p))
            || self.path.starts_with(state_dir)
            || state_dir.starts_with(&self.path)
            || !EXTRA_GROUPS.contains(&self.group.as_str())
            || self.path.to_str().is_none_or(|p| !p.is_ascii() || p.bytes().any(|b| b < 0x20 || b == 0x7f))
        {
            return Err(bad());
        }
        // The fixed table (without account roots, which need /etc/passwd) is known
        // here; `roots_with_extra` checks the account roots too.
        if standard_roots(&[]).iter().any(|r| r.path == self.path) {
            return Err(bad());
        }
        match (self.kind, self.max_depth) {
            (ExtraKind::File, None) => Ok(()),
            (ExtraKind::Tree, d) if (1..=4).contains(&d.unwrap_or(1)) => Ok(()),
            _ => Err(bad()),
        }
    }
    fn spec(&self) -> Option<RootSpec> {
        let group = EXTRA_GROUPS.iter().find(|g| **g == self.group)?;
        let digest = spud_proto::digest::sha256_hex(self.path.as_os_str().as_bytes()).to_string();
        // Identity follows the path, so reordering the list never moves a baseline.
        let id = format!("x-{}", digest.get(..16)?);
        let kind = match self.kind {
            ExtraKind::File => RootKind::File,
            ExtraKind::Tree => RootKind::Dir { max_depth: self.max_depth.unwrap_or(1) },
        };
        Some(RootSpec { id, group, path: self.path.clone(), kind, hash: self.hash, account: false })
    }
}

/// The fixed table plus the configured extra roots. With no extra roots this is
/// exactly [`standard_roots`].
pub fn roots_with_extra(identities: &[Identity], extra: &[ExtraRoot]) -> Result<Vec<RootSpec>, AgentError> {
    let mut roots = standard_roots(identities);
    if extra.len() > MAX_EXTRA_ROOTS {
        return Err(reject("fim_extra_root"));
    }
    for e in extra {
        // A path already watched (by the fixed table, an approved account's own
        // roots, or an earlier extra root) would start a pack twice over one path.
        if roots.iter().any(|r| r.path == e.path) {
            return Err(reject("fim_extra_root"));
        }
        let mut spec = e.spec().ok_or_else(|| reject("fim_extra_root"))?;
        // An extra root inside an approved account's home, or holding one, is
        // writable by that account.
        spec.account = identities.iter().any(|i| spec.path.starts_with(&i.home) || i.home.starts_with(&spec.path));
        roots.push(spec);
    }
    Ok(roots)
}

#[derive(Clone, Debug)]
pub struct PackConfig {
    pub policy_digest: String,
    pub debounce_ms: i64,
    pub scan_interval_ms: i64,
    pub max_watches: usize,
    pub max_entries: usize,
    pub max_file_bytes: u64,
    pub hash_bytes_per_minute: u64,
    /// Bytes hashed in one step, at most.
    pub hash_bytes_per_step: u64,
    /// See [`CLOSE_WAIT_MS`].
    pub close_wait_ms: i64,
    /// See [`WRITE_CAP_MS`].
    pub write_cap_ms: i64,
    /// See [`REPLACE_WINDOW_MS`].
    pub replace_window_ms: i64,
    /// Entries restat/hashed per step by the reconciliation scan.
    pub scan_batch: usize,
    /// Realtime entries processed per step.
    pub max_ready: usize,
    pub max_dirty: usize,
    pub max_dir_entries: usize,
    pub realtime: bool,
    /// The user id whose directories are the system's own: 0. With a full
    /// inventory, only a file in a directory this id owns, and no other group or
    /// account can write, is still recorded ([`FimPack::room_for`]). Tests, which
    /// cannot own files as root, name their own id.
    pub system_owner: u32,
    /// The root reader's state file (`spud-rootwatch`, [`crate::fim_reader`]): its
    /// folder, owner and freshness. `None`: never looked for. The default looks in
    /// `/run/spud-rootwatch`; when that folder does not exist and never did here, the
    /// pack works exactly as without a reader.
    pub reader: Option<crate::fim_reader::ReaderConfig>,
    /// dpkg's database, for which package owns a watched file and whether its content is
    /// what that package records ([`crate::package_owner`]). `None`: never looked at. The
    /// default looks in `/var/lib/dpkg`; a machine without it gets none of the fields.
    pub packages: Option<crate::package_owner::OwnerConfig>,
}
impl PackConfig {
    pub fn new(policy_digest: &str) -> Self {
        Self {
            policy_digest: policy_digest.to_owned(),
            debounce_ms: DEBOUNCE_MS,
            scan_interval_ms: 12 * 3600 * 1000,
            max_watches: MAX_WATCHES,
            max_entries: MAX_BASELINE_ENTRIES,
            max_file_bytes: MAX_HASH_FILE_BYTES,
            hash_bytes_per_minute: HASH_BYTES_PER_MINUTE,
            hash_bytes_per_step: HASH_BYTES_PER_STEP,
            close_wait_ms: CLOSE_WAIT_MS,
            write_cap_ms: WRITE_CAP_MS,
            replace_window_ms: REPLACE_WINDOW_MS,
            scan_batch: 16,
            max_ready: 16,
            max_dirty: 1024,
            max_dir_entries: 1024,
            realtime: true,
            system_owner: 0,
            reader: Some(crate::fim_reader::ReaderConfig::production()),
            packages: Some(crate::package_owner::OwnerConfig::production()),
        }
    }
    fn validate(&self) -> Result<(), AgentError> {
        spud_proto::Sha256Hex::parse(&self.policy_digest).map_err(|_| reject("fim_pack_config"))?;
        if !(100..=60_000).contains(&self.debounce_ms)
            || !(60_000..=7 * 86_400_000).contains(&self.scan_interval_ms)
            || !(1..=MAX_WATCHES).contains(&self.max_watches)
            || !(1..=MAX_BASELINE_ENTRIES).contains(&self.max_entries)
            || !(1..=MAX_HASH_FILE_BYTES).contains(&self.max_file_bytes)
            || !(1..=HASH_BYTES_PER_MINUTE).contains(&self.hash_bytes_per_minute)
            || !(1..=HASH_BYTES_PER_MINUTE).contains(&self.hash_bytes_per_step)
            || !(self.debounce_ms..=600_000).contains(&self.close_wait_ms)
            || !(self.close_wait_ms..=3_600_000).contains(&self.write_cap_ms)
            || !(0..=600_000).contains(&self.replace_window_ms)
            || !(1..=64).contains(&self.scan_batch)
            || !(1..=64).contains(&self.max_ready)
            || !(1..=4096).contains(&self.max_dirty)
            || !(1..=4096).contains(&self.max_dir_entries)
        {
            return Err(reject("fim_pack_config"));
        }
        Ok(())
    }
    /// Entries all account roots together may hold: [`ACCOUNT_ENTRIES`] of
    /// [`MAX_BASELINE_ENTRIES`], in proportion to `max_entries`.
    pub fn account_entries(&self) -> usize {
        self.max_entries.saturating_mul(ACCOUNT_ENTRIES) / MAX_BASELINE_ENTRIES
    }
    /// Entries one account root may hold: [`ACCOUNT_ROOT_ENTRIES`] of
    /// [`MAX_BASELINE_ENTRIES`], in proportion to `max_entries`.
    pub fn account_root_entries(&self) -> usize {
        self.max_entries.saturating_mul(ACCOUNT_ROOT_ENTRIES) / MAX_BASELINE_ENTRIES
    }
}

/// Sliding 60-second hashing budget (second granularity), kept by side: the bytes a scan read,
/// and the bytes read for events (and package comparisons), so each side's share is known as
/// the window moves ([`FimPack::allowance`]).
#[derive(Debug, Default)]
struct HashBudget {
    window: VecDeque<(i64, u64, u64)>,
}
impl HashBudget {
    fn used(&mut self, now_ms: i64) -> u64 {
        let (scan, events) = self.used_by(now_ms);
        scan.saturating_add(events)
    }
    /// Bytes in the window: (the scan's, the events').
    fn used_by(&mut self, now_ms: i64) -> (u64, u64) {
        let sec = now_ms.div_euclid(1000);
        while self.window.front().is_some_and(|(s, ..)| sec.saturating_sub(*s) >= 60) {
            self.window.pop_front();
        }
        self.window.iter().fold((0u64, 0u64), |(a, b), (_, s, e)| (a.saturating_add(*s), b.saturating_add(*e)))
    }
    #[cfg(test)]
    fn allows(&mut self, now_ms: i64, size: u64, cap: u64) -> bool {
        self.used(now_ms).saturating_add(size) <= cap
    }
    fn charge(&mut self, now_ms: i64, bytes: u64, scan: bool) {
        let sec = now_ms.div_euclid(1000);
        let (s_add, e_add) = if scan { (bytes, 0) } else { (0, bytes) };
        match self.window.back_mut() {
            Some((s, a, b)) if *s == sec => {
                *a = a.saturating_add(s_add);
                *b = b.saturating_add(e_add);
            }
            _ => self.window.push_back((sec, s_add, e_add)),
        }
    }
}

struct Root {
    spec: RootSpec,
    /// Directory descriptors are opened from here (the parent for a file root).
    dir: PathBuf,
    name: Option<OsString>,
    next_scan_ms: i64,
    reconcile: bool,
    baselined: bool,
    /// The first scan of this root since the watch started is still to come, and the root
    /// has a saved baseline: that scan keeps the saved hash of a file that is unchanged
    /// since it was hashed ([`FimPack::kept_hash`]).
    start_scan: bool,
    /// The back-off of its next scan after one ended not whole for a read it owned
    /// ([`SCAN_RETRY_MS`]); 0 after a whole scan.
    retry_backoff_ms: i64,
    /// An account root over its share has had its `fim_inventory_full` gap since
    /// its current scan started (one per scan, however many files it refused).
    full_reported: bool,
    /// An event loss touched this root after its current scan (if any) started: the
    /// next scan re-reads it for that loss.
    pending_loss: Option<i64>,
    /// Its content comes from the root reader's state file now, not from the sensor's
    /// own reads ([`FimPack::reader_root`]).
    via_reader: bool,
    /// The reader's state has been read for this root in full once (`fim_root_marks`):
    /// until then, a file the reader lists and the baseline lacks is a first baseline
    /// entry (retain-only), not a creation.
    reader_baselined: bool,
    /// [`crate::fim_reader::root_digest`] of the reader's view of this root last read.
    reader_digest: Option<String>,
    /// The last time (step clock) the sensor's own reads saw something in this root: an
    /// event, or a record of its own. The root moves to the reader only with a state file
    /// written at or after this ([`FimPack::refresh_reader`]).
    own_seen_ms: i64,
    /// Folders of this root the sensor's account may not enter (a `denied` hole).
    denied: BTreeSet<Vec<u8>>,
    /// Of [`Root::denied`], those whose entries come from the reader now
    /// ([`reader_complete_only`] roots only).
    covered: BTreeSet<Vec<u8>>,
    /// The last time (step clock) the sensor saw an event on a denied folder, by folder:
    /// that folder is covered only by a state file written at or after it.
    sub_seen: BTreeMap<Vec<u8>, i64>,
    /// [`crate::fim_reader::root_digest`] of the reader's entries below the covered folders.
    sub_digest: Option<String>,
    /// Its watches were last made with a read that failed: made again at this time (step
    /// clock), [`REWATCH_MS`] after the first failure and twice as long after each further
    /// one, at most [`REWATCH_MAX_MS`], until they are made without a failure.
    rewatch_ms: Option<i64>,
    /// Failed establishments in a row (for the wait above).
    rewatch_failures: u32,
    /// A lost event's path asked for this root to be read again, and no scan of it has started
    /// since: a request of its own, which a scan's end does not touch ([`FimPack::event_unread`]).
    reread_asked: bool,
    /// When (step clock) a scan last started to answer such a request: the next one runs no
    /// sooner than [`EVENT_UNREAD_RESCAN_MS`] after it.
    reread_ran_ms: Option<i64>,
}
struct Target {
    root: usize,
    rel_dir: Vec<u8>,
    only_name: Option<OsString>,
}
/// How a new file came to a path, as the watch saw it.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
enum Arrival {
    #[default]
    Unknown,
    /// `IN_CREATE`: created in place.
    Created,
    /// `IN_MOVED_TO`: renamed onto the path.
    Renamed,
}
#[derive(Clone, Copy, Default)]
struct Dirty {
    first: i64,
    last: i64,
    retry_after: i64,
    /// Reads of this path already started again (a change under the hash).
    attempts: u8,
    /// A write (or a creation) was seen and no close-after-write since.
    writing: bool,
    /// A write was seen.
    wrote: bool,
    /// A close-after-write or a rename onto the path was seen.
    closed: bool,
    /// A removal (or a rename away) was seen.
    removed: bool,
    arrival: Arrival,
    /// Reads of this path that failed (not gone, not closed) so far ([`EVENT_UNREAD_TRIES`]).
    unread_tries: u8,
}
/// What the watch knew about a path when it was observed.
#[derive(Clone, Copy, Debug)]
struct Ctx {
    /// `closed`, `quiet`, `open` or `scan` (the record's `settled`).
    settled: &'static str,
    arrival: Arrival,
    removed: bool,
    attempts: u8,
    /// The dirty entry's `last` when observed (realtime only).
    mark: Option<i64>,
    /// The first scan since start: a file unchanged since its saved hash is not read.
    keep_saved: bool,
}
impl Ctx {
    fn scan() -> Self {
        Ctx { settled: "scan", arrival: Arrival::Unknown, removed: false, attempts: 0, mark: None, keep_saved: false }
    }
    fn start_scan(keep_saved: bool) -> Self {
        Ctx { keep_saved, ..Self::scan() }
    }
    fn of(d: &Dirty) -> Self {
        let settled = if d.writing && d.wrote {
            "open"
        } else if d.closed {
            "closed"
        } else {
            "quiet"
        };
        Ctx { settled, arrival: d.arrival, removed: d.removed, attempts: d.attempts, mark: Some(d.last), keep_saved: false }
    }
}
/// A hash in progress over several steps.
struct Running {
    job: crate::fim_hash::HashJob,
    attempts: u8,
    ctx: Ctx,
    /// The identity of a file with more than one link that may still be hashed
    /// (the agent hashed this very file at this path before).
    permit: Option<(u64, u64)>,
    /// The scan whose entry this hash is ([`Scan::id`]); none for an event's path. A scan does
    /// not finish while one of its hashes runs (within [`SCAN_LIMIT_MS`]), so the outcome is
    /// applied to that scan.
    scan: Option<u64>,
    /// When it started, in the order hashes start ([`FimPack::job_seq`]): the oldest goes first.
    seq: u64,
}
/// The last record of a removed path, kept for [`REPLACE_WINDOW_MS`].
#[derive(Clone, Debug)]
struct Removal {
    sha256: Option<String>,
    inode: u64,
    at: i64,
}
enum Drive {
    Done(String, Stat),
    Pending(crate::fim_hash::HashJob, u8),
    Unstable,
    Unreadable,
    Vanished,
    /// More than one link, and not a file this path already had hashed.
    NotPermitted,
    Oversize,
}
/// What [`FimPack::enumerate`] found: the entries, whether a bound cut it short, how many
/// reads failed for a reason other than gone or permission, and the folders closed by
/// permission that are not listed as holes yet.
#[derive(Default)]
struct Listing {
    list: Vec<Vec<u8>>,
    truncated: bool,
    unread: u32,
    denied: BTreeSet<Vec<u8>>,
    /// Closed folders found beyond [`MAX_WATCHES`] (the hole list's own bound): counted only.
    denied_rest: u64,
}

/// Closed folders a walk found that are not holes yet: at most [`MAX_WATCHES`] (the bound of
/// the hole list they go to), each at most 255 bytes, so at most about 64 KiB and a lookup of
/// about 8 comparisons each; a folder met beyond the bound is counted each time it is met. A
/// set, so a folder met twice within the bound is one entry.
#[derive(Default)]
struct Denied {
    set: BTreeSet<Vec<u8>>,
    rest: u64,
}
impl Denied {
    fn add(&mut self, rel: &[u8]) {
        if self.set.contains(rel) {
            return;
        }
        if self.set.len() < MAX_WATCHES {
            self.set.insert(rel.to_vec());
        } else {
            self.rest = self.rest.saturating_add(1);
        }
    }
}

/// A read interrupted by a signal (EINTR) is tried again, at most 3 times in all, before
/// its error counts ([`read_failure`]).
fn retry<T>(mut f: impl FnMut() -> Result<T, OpenError>) -> Result<T, OpenError> {
    let mut last = f();
    for _ in 0..2 {
        if !matches!(last, Err(OpenError::Os(Errno::EINTR))) {
            break;
        }
        last = f();
    }
    last
}

/// How a failed read of a folder or an entry during a scan counts.
enum ReadFailure {
    /// Not there (or replaced under the walk: a link or a file now, another inode): nothing
    /// to read, not a failure.
    Gone,
    /// Closed by permission: a hole.
    Denied,
    /// Anything else (an I/O error, no memory, ...): the scan did not read it.
    Unread,
}
/// What [`FimPack::observe`] returns for an entry it could not read (after the plain "not
/// there" cases it maps to `Absent` itself): replaced or gone under the read is
/// `Unresolvable` (no outcome; its event follows); closed by permission is `Denied` with the
/// closed folder; anything else is `Unread`.
fn unreadable(e: &OpenError, closed: impl FnOnce() -> Vec<u8>) -> Observed {
    match read_failure(e) {
        ReadFailure::Unread => Observed::Unread,
        ReadFailure::Denied => Observed::Denied(closed()),
        // Replaced under the read (another inode, a link or a file now) or gone between two
        // reads: no outcome now (no deletion claimed from a race); its own event follows.
        ReadFailure::Gone => Observed::Unresolvable,
    }
}

fn read_failure(e: &OpenError) -> ReadFailure {
    match e {
        OpenError::Os(Errno::ENOENT | Errno::ENOTDIR | Errno::ELOOP) | OpenError::Changed | OpenError::WrongKind => {
            ReadFailure::Gone
        }
        OpenError::Os(Errno::EACCES | Errno::EPERM) => ReadFailure::Denied,
        _ => ReadFailure::Unread,
    }
}

#[derive(Clone)]
struct Scan {
    /// Its number in this run ([`Running::scan`]).
    id: u64,
    root: usize,
    /// The root's first scan since start ([`Root::start_scan`]), not a reconciliation.
    keep_saved: bool,
    queue: VecDeque<Vec<u8>>,
    seen: BTreeSet<Vec<u8>>,
    truncated: bool,
    deletions: Option<VecDeque<Vec<u8>>>,
    /// The event loss this scan re-reads the root for (its time), if any.
    covers: Option<i64>,
    /// Some of the root's folders were covered by the reader when the scan started.
    supplemented: bool,
    /// Its `fim_scan_unread` gap and latch were recorded (once per scan).
    unread_latched: bool,
    /// Where it began in the order of faults and evidence (`state::ORDER`), before anything
    /// it latches itself.
    started_ord: i64,
    /// An entry the root reader listed but did not read this run (its hash deferred by the
    /// reader's per-run budget, which defers the same files run after run when the place is
    /// larger than the budget): this scan is not whole. No latch of its own (it would latch
    /// on a healthy machine whose reader place outgrows the budget), and deletions are still
    /// reported (the listing was complete).
    reader_unread: bool,
    /// An entry whose content could not be read where a hash is expected (`unreadable`): this
    /// scan proves nothing about its content; not whole, counted, no latch of its own.
    content_unread: bool,
    /// Entries of it whose content could not be read, and entries the reader put off (each
    /// capped at [`MAX_BASELINE_ENTRIES`]), for `fim_coverage` in the rich health record.
    content_unread_files: u32,
    reader_deferred_files: u32,
    /// When it started on the pack's monotonic clock ([`FimPack::with_monotonic_clock`]): its
    /// limit ([`SCAN_LIMIT_MS`]) counts on that clock, which neither goes back nor stands still
    /// while the process runs; wall time is for records and scheduling only.
    mono_start: u64,
    /// A database error ended the step while the scan's entries of that step were taken: what
    /// they found was not kept. Ended at the next step, not whole and due again
    /// ([`FimPack::end_aborted_scan`]).
    aborted: bool,
    /// Entries were taken off it in this step and not given back yet.
    taken_now: bool,
    /// A hash it owns left `jobs` with a result in this step ([`FimPack::advance_jobs`]): that
    /// result is kept only when the step's baseline transaction commits, and it is not given
    /// back when the spool refuses the step (its path goes to the events), so any error in the
    /// step aborts the scan.
    result_now: bool,
    /// Its root is covered by the root reader and the reader's view of it was there when the
    /// scan started (whole or partial): the scan read the place ([`FimPack::finish_scan`]).
    reader_view: bool,
    /// "Whole" is a whitelist: every content read this scan started or took over as
    /// its own is counted in `reads_started` (its path kept in `owed`), and each of those whose
    /// outcome was judged under its ownership and then COMMITTED with the step's baseline
    /// transaction in `reads_committed`. The scan is whole only when the two are equal; a read
    /// that leaves it any other way never reaches the second count.
    reads_started: u64,
    reads_committed: u64,
    /// Paths it owned that ended not complete (with their cause), after the commit.
    reads_incomplete: u64,
    owed: BTreeSet<Vec<u8>>,
    /// It reached its limit ([`FimPack::scan_limit`]): the number of its own hashes still running
    /// then (dropped, and counted, by its ending once that succeeded).
    limit_dropped: Option<u32>,
    /// When its own work (listing, removals, own hashes) was first found done, on the monotonic
    /// clock: from then it waits for the event side at most [`SCAN_EVENT_WAIT_MS`].
    own_done_mono: Option<u64>,
    /// Hashes it owned still unfinished at [`SCAN_LIMIT_MS`]: dropped, the scan not whole.
    hash_unfinished: u32,
    /// It reached [`SCAN_LIMIT_MS`] before its listing and removals were gone through.
    walk_unfinished: bool,
    /// Something in it could not be read (a folder not opened or listed, an entry's
    /// metadata not read, for a reason other than being gone or closed by permission):
    /// not recovery evidence, and absence proves no deletion.
    unread: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Entry {
    kind: FileKind,
    stat: Stat,
    sha256: Option<String>,
    link_sha256: Option<String>,
    hash_status: &'static str,
}
enum Observed {
    Present(Entry),
    Absent,
    /// A symlink or non-directory in the path, or an unreadable parent.
    Unresolvable,
    /// The entry or its folder could not be read for a reason other than being gone or
    /// closed by permission (an I/O error, ...): the scan it belongs to did not read it.
    Unread,
    /// A folder on the way to the entry is closed by permission (no search permission): that
    /// folder (its path in the root) is a hole; nothing under it is read or reported gone.
    Denied(Vec<u8>),
    /// Hash budget exhausted; try again later.
    Deferred,
    /// Being hashed over several steps; the record follows when it is done.
    Pending,
}

/// What one `step` did (counts only).
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct StepReport {
    pub events: usize,
    pub processed: usize,
    pub deferred: usize,
    pub watches: usize,
    pub dirty: usize,
    pub scanning: bool,
    pub overflow: bool,
    pub realtime: bool,
    /// Hashes still in progress after this step.
    pub hashing: usize,
}

/// The extended-root FIM collector.
pub struct FimPack {
    cfg: PackConfig,
    roots: Vec<Root>,
    inotify: Option<Inotify>,
    started: bool,
    watches: BTreeMap<i32, Vec<Target>>,
    dirty: BTreeMap<(usize, Vec<u8>), Dirty>,
    scan: Option<Scan>,
    budget: HashBudget,
    generation: u64,
    overflow_pending: bool,
    dirty_dropped: bool,
    /// The event loss whose re-read has not finished, if any.
    episode: Option<Episode>,
    /// Folders without a watch, and why (at most [`MAX_WATCHES`]).
    holes: BTreeMap<(usize, Vec<u8>), &'static str>,
    /// When absent folders are next looked for.
    next_absent_ms: i64,
    buf: Vec<u8>,
    detect: bool,
    jobs: BTreeMap<(usize, Vec<u8>), Running>,
    removals: BTreeMap<(usize, Vec<u8>), Removal>,
    /// Bytes this step may still hash.
    step_left: u64,
    /// The read buffer every hash shares (allocated on first use).
    hash_buf: Vec<u8>,
    /// Reads started again in this step because the file changed under them.
    restarts: u64,
    /// The number given to the last scan started ([`Scan::id`]).
    scan_seq: u64,
    /// The number given to the last hash started ([`Running::seq`]).
    job_seq: u64,
    /// A scan is under way in this step (it may be taken out of `scan` while it works).
    scan_open: bool,
    /// The read under way is the scan's own ([`FimPack::allowance`], [`FimPack::slot_free`]).
    for_scan: bool,
    /// Hashing bytes read in this step, by side: the scan's, and the events' (with package
    /// comparisons) ([`FimPack::allowance`]).
    step_used_scan: u64,
    step_used_events: u64,
    /// Reads a scan owned that an event took over (its hash cancelled by a content event,
    /// [`FimPack::note`]): the path, and the scan that still owns the outcome. The event's own
    /// read of the path is then the scan's, for its count ([`Scan::reads_committed`]).
    handed_over: BTreeMap<PathKey, u64>,
    /// Tests only: the abort marks are not set ([`FimPack::without_abort_marks`]).
    marks_off: bool,
    /// A rollback of its own failed: the connection's state is not known; every step from
    /// now on fails with [`DB_STATE_UNCERTAIN`] ([`FimPack::db_uncertain`]).
    db_uncertain: bool,
    /// Tests only: the device number a file is seen under ([`FimPack::with_device_view`]).
    device_view: fn(u64) -> u64,
    /// The monotonic clock ([`MonoClock`]) and its reading at the top of this step.
    mono: MonoClock,
    mono_now: u64,
    /// Saved hashes kept by a start scan in this step ([`FimPack::kept_hash`]).
    kept_hashes: u64,
    /// Called with the byte count after every read of a hash ([`FimPack::with_hash_hook`]).
    hash_hook: Option<HashHook>,
    /// Tests only: a folder (by its path in the root) whose listing fails as an I/O error.
    read_fault: Option<ReadFault>,
    /// The root reader's state ([`PackConfig::reader`]).
    reader: Option<crate::fim_reader::Reader>,
    /// When the reader's folder is next looked at.
    next_reader_ms: i64,
    /// The reader's state was used on this machine (a missing folder is then `missing`).
    reader_used: bool,
    /// Since when the reader, once used, has been missing, stale or refused.
    reader_bad_since: Option<i64>,
    /// The status whose gap row was recorded (one per change of status).
    reader_reported: Option<&'static str>,
    /// `fim_reader` was latched for the current bad stretch.
    reader_latched: bool,
    /// The sensor's own watch on the reader's folder (one, beside the roots' watches): a new
    /// state file is looked at in the next step instead of at the next
    /// [`crate::fim_reader::CHECK_MS`] look. `None`: not watched (no realtime, no folder, or
    /// the watch was refused); the 5-second look goes on either way.
    reader_wd: Option<inotify::WatchDescriptor>,
    /// The watch saw the reader's folder change since the last look.
    reader_poke: bool,
    /// Which package owns a watched file ([`PackConfig::packages`]).
    packages: Option<crate::package_owner::PackageOwners>,
    /// Bytes the package comparisons of this step may still read, and have read
    /// ([`PACKAGE_COMPARE_STEP_BYTES`]; charged to the hash budget at the end of the step).
    compare_left: std::cell::Cell<u64>,
    compared: std::cell::Cell<u64>,
    /// What the index's row in `package_index_state` last said.
    packages_saved: Option<(&'static str, usize, usize, bool, bool)>,
}
/// Tests only: [`FimPack::ending_state`].
#[doc(hidden)]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EndingState {
    /// An episode of lost events is open in memory.
    pub episode_open: bool,
    /// The root of the scan held in memory, if one is.
    pub scan_root: Option<String>,
    pub scan_aborted: bool,
    /// Every handed-over path belongs to the scan held and is one of its obligations.
    pub handed_over_owed: bool,
    pub next_scan_ms: Vec<(String, i64)>,
}
/// A test's stand-in for slow hashing (see [`FimPack::with_hash_hook`]).
pub type HashHook = Box<dyn FnMut(u64) + Send>;
/// Tests only: see [`FimPack::with_read_fault`].
pub type ReadFault = Box<dyn Fn(FaultAt, &[u8]) -> bool + Send>;
/// Milliseconds on a clock that neither goes back nor stands still while the process runs
/// ([`FimPack::with_monotonic_clock`]).
pub type MonoClock = Box<dyn FnMut() -> u64 + Send>;

/// Tests only: which read a [`ReadFault`] makes fail as an I/O error would.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FaultAt {
    /// A scan's listing of a folder (its path in the root).
    ScanList,
    /// A scan's (or the watch's) look at one entry (its path in the root).
    Observe,
    /// The listing of a folder while its watches are made.
    WatchList,
    /// Reading a file's content for its hash (its path in the root).
    HashRead,
    /// The look at the path after its content was read in full (its path in the root).
    HashFinal,
    /// A symlink's target read finds the link gone (as if removed between the look at its
    /// metadata and the read of its target): the race that leaves the path unresolvable.
    LinkGone,
    /// A scan's ending (empty path): creating its savepoint fails.
    EndSavepoint,
    /// Inside the episode's settlement, after the episode was taken out of memory.
    EndSettle,
    /// After the episode's settlement, before the rest of the ending.
    EndAfterSettle,
    /// Releasing the ending's savepoint fails.
    EndRelease,
    /// The look at an entry finds it replaced under the read (another kind or identity): the
    /// race that makes the look `Unresolvable`.
    Replaced,
    /// An end not complete of this path (its path in the root) is counted without its cause:
    /// a scan not whole with every cause flag clear.
    CauseLost,
    /// The rollback of a failed ending fails too (empty path).
    EndRollback,
}

/// The error code with which the file watch stops for good once a rollback of its own failed:
/// the database connection's state is not known, so it is not used again; the supervisor ends
/// the service with it, and the service manager starts it afresh.
pub const DB_STATE_UNCERTAIN: &str = "fim_db_state_uncertain";

struct Outcome {
    root: usize,
    rel: Vec<u8>,
    new: Option<Entry>,
    event: Option<AgentEvent>,
    delete: bool,
    /// For a removal: what to remember for a replacement that follows.
    removal: Option<Removal>,
    /// The record marked a remembered removal as replaced.
    replaced_removal: bool,
    /// A name of a file with several links appeared or went: the file's other
    /// names are looked at again.
    links: Option<(u64, u64)>,
    /// The inventory keeps `new` (false only for a new file in a system root
    /// that found no room: its record is sent, its entry is not kept).
    store: bool,
}

/// A path: its root's index and its path below the root.
type PathKey = (usize, Vec<u8>);

/// What one step has decided so far.
#[derive(Default)]
struct Acc {
    outcomes: Vec<Outcome>,
    handled: Vec<(usize, Vec<u8>)>,
    /// Finished hashes: their key and the dirty entry's `last` when they began.
    finished: Vec<(PathKey, Option<i64>)>,
    /// Inventory entries now, by root id, counting what this step adds and
    /// gives way (all packs' roots: the inventory is one table).
    entries: BTreeMap<String, usize>,
    /// Account roots that refused a new file in this step.
    inventory_full: BTreeSet<usize>,
    /// New files refused by account roots over their share in this step.
    refused: u64,
    /// Account entries beyond their share that give way to system roots.
    evicted: Vec<PathKey>,
    /// System roots whose new file was recorded but not kept, one per file.
    not_stored: Vec<usize>,
    /// Paths whose content was found unreadable in this step (by any read).
    content_unread: BTreeSet<PathKey>,
    /// Ends of paths a scan owns, met in this step ([`Credit`]). Added
    /// to that scan's committed count only once the step's baseline transaction committed
    /// ([`Scan::reads_committed`]).
    credits: Vec<Credit>,
    /// Paths whose event read ended in this step (judged, refused by the inventory, or closed by
    /// permission): a scan that passes one of them later in the step counts it as done.
    judged: BTreeMap<PathKey, PathEnd>,
}

/// What a scan's ending may change in memory, kept before it and put back if it fails
/// ([`FimPack::finish_scan`]).
struct EndingKept {
    scan: Scan,
    handed_over: BTreeMap<PathKey, u64>,
    episode: Option<Episode>,
    root: Option<(bool, i64)>,
}

/// What a scan's ending changes in memory only once it succeeded ([`FimPack::finish_scan`]).
struct FinishApply {
    root: usize,
    backoff_ms: i64,
    reader_baselined: bool,
}

/// How a path a scan took left it: every path the scan takes, from its listing
/// or its removal list, leaves through [`FimPack::scan_path_end`] with one of these. There is
/// no fourth way.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum PathEnd {
    /// One of the three outcomes of [`path_end_of`] that earn a credit.
    Settled,
    /// Someone else holds its read now (a hash spread over steps, or the events): the scan
    /// waits for it (its own hashes within its limit, the events at most
    /// [`SCAN_EVENT_WAIT_MS`]).
    Owed,
    /// Not complete, with its cause (a `COVERAGE_*` bit): no credit, the scan is not whole.
    Incomplete(i64),
}

/// One end of a path a scan owns, applied to that scan once the step's baseline transaction
/// committed: a [`PathEnd::Settled`] adds to `reads_committed`, a [`PathEnd::Incomplete`] to
/// `reads_incomplete`, and its cause is ALWAYS applied to the scan (on every
/// route; applying a cause already there changes nothing). `counted`: the route's own code
/// already counted that path's file count (`content_unread_files`, `reader_deferred_files`) and
/// counter, so they are not counted twice.
struct Credit {
    owner: u64,
    rel: Vec<u8>,
    end: PathEnd,
    counted: bool,
}

/// THE ONE LIST of the outcomes that earn a scan's credit, for the scan's own
/// looks and for reads the events hold for it alike:
///
/// 1. the content was read in full and its hash goes into the baseline (`hashed`, and a link
///    target the root reader hashed, `target_hashed`), committed with the step;
/// 2. the path is gone and its row is taken out (`Absent`), committed with the step;
/// 3. complete without content BY POLICY, as the scan's own look takes them:
///    a folder (`dir`), a link (`link`), a file whose content is never read here
///    (`metadata_only`: a name never opened, a place kept without content, a file of more than
///    one link not hashed here, a node), a file over the size bound (`oversize`), a file that
///    kept changing while it was read (`unstable`: the record says so and the next change is
///    read again), a folder closed by permission (`Denied`: a hole, told in
///    `fim_watch_holes`), a new file an account root over its share refuses (told as
///    `fim_inventory_full`; [`FimPack::scan_turn`]), and a record whose baseline row is not
///    stored by policy (a system root full: told as `fim_baseline_not_stored`). Each is a
///    true whole inside a limit told elsewhere.
///
/// Not a fresh read, and so no item of its own: a hash KEPT from before under the identity,
/// size and time rule (the first scan after a start, [`FimPack::kept_hash`]) is `hashed` with
/// the content it had then; it is settled as item 1 says, by that rule, not by a read.
///
/// Everything else earns NO credit: content that could not be read (`unreadable`:
/// `content_unread`), an entry the root reader put off or could not resolve (`deferred`,
/// `Unresolvable` of the reader: `reader_deferred`), a read that failed (`Unread`: `unread`), a
/// path that could not be resolved between two of the sensor's own reads (`Unresolvable`: a
/// race; nothing settled its row and nothing tells it: `hash_unfinished`, the
/// read did not finish; no removal is claimed and a later scan settles it), any status not
/// named above (`hash_unfinished`). A hash spread over steps is owed to it.
fn path_end_of(obs: &Observed, by_reader: bool) -> PathEnd {
    match obs {
        Observed::Present(e) => match e.hash_status {
            "hashed" | "target_hashed" => PathEnd::Settled,
            "dir" | "link" | "metadata_only" | "oversize" | "unstable" => PathEnd::Settled,
            "unreadable" => PathEnd::Incomplete(COVERAGE_CONTENT_UNREAD),
            "deferred" => PathEnd::Incomplete(COVERAGE_READER_DEFERRED),
            _ => PathEnd::Incomplete(COVERAGE_HASH_UNFINISHED),
        },
        Observed::Absent => PathEnd::Settled,
        Observed::Denied(_) => PathEnd::Settled,
        Observed::Unread => PathEnd::Incomplete(COVERAGE_UNREAD),
        Observed::Unresolvable if by_reader => PathEnd::Incomplete(COVERAGE_READER_DEFERRED),
        Observed::Unresolvable => PathEnd::Incomplete(COVERAGE_HASH_UNFINISHED),
        Observed::Pending | Observed::Deferred => PathEnd::Owed,
    }
}
impl Acc {
    fn events(&self) -> usize {
        self.outcomes.iter().filter(|o| o.event.is_some()).count()
    }
    fn total(&self) -> usize {
        self.entries.values().sum()
    }
    fn of(&self, id: &str) -> usize {
        self.entries.get(id).copied().unwrap_or(0)
    }
    fn add(&mut self, id: &str, up: bool) {
        let n = self.entries.entry(id.to_owned()).or_insert(0);
        *n = if up { n.saturating_add(1) } else { n.saturating_sub(1) };
    }
}

/// What the inventory does for a file not in it yet.
enum Room {
    /// There is room.
    Free,
    /// An account root over its share: the file is not recorded.
    Refused,
    /// A system root: this account entry beyond its share gives way.
    Evict(PathKey),
    /// A system root and no room left: recorded, not kept.
    NotStored,
}
/// Records one step may build.
const STEP_EVENTS: usize = 32;
/// Of those, what events leave to a scan under way (the hashes in progress, at most
/// [`MAX_HASH_JOBS`], take their records first): the scan always gets a turn.
const SCAN_RESERVED_EVENTS: usize = 8;
/// While a scan is under way, each side (the scan's reads, the events') is owed a quarter of the
/// step's and of the minute's hashing bytes that the other side cannot take
/// ([`FimPack::allowance`]); no side holds more than three of the [`MAX_HASH_JOBS`] slots.
pub const SCAN_SHARE_DIVISOR: u64 = 4;
/// The one limit of a scan: it ends at most this long after it started (counted on the pack's
/// monotonic clock, [`FimPack::with_monotonic_clock`], not on wall time), whatever it is doing then: walking, waiting for
/// bytes for a queued file, waiting for hashes it owns, telling removals, or being refused by
/// the sink. It then ends NOT whole: `hash_unfinished` when its listing (and removals) had been
/// gone through, `walk_unfinished` when not; the hashes it owns are dropped (read again by the
/// root's next scan) and no removal is told for a path its walk did not reach.
pub const SCAN_LIMIT_MS: i64 = 1_800_000;
/// How long a scan waits for the EVENT SIDE once its own work is done (its listing, removals
/// and own hashes): reads the events owe it (handed over, or paths events owned when
/// the scan passed them) must be committed within this, on the monotonic clock, or the scan ends
/// not whole (`hash_unfinished`). One busy file must not hold a scan, and every root behind it,
/// for long.
pub const SCAN_EVENT_WAIT_MS: u64 = 60_000;
/// Entries seen again under another device number with nothing else changed (cumulative
/// counter); the rich health record says how many since the sensor's start.
pub const DEVICE_RENUMBERED: &str = "fim_device_renumbered";

/// Whether a device number names a real block device (major not 0), decoded as glibc's
/// `gnu_dev_major` does. Only between two such numbers is "the same inode number and the same
/// change time" taken for the same object under a renumbered device: a filesystem on an
/// anonymous device (major 0: FUSE, NFS and other network filesystems) chooses every member the
/// sensor compares, inode number and both times included, and could show the old content over
/// a watched folder (a user's FUSE mount over their own SSH folder). The cost, accepted: btrfs
/// subvolumes, ZFS and overlay also sit on anonymous devices, so a restart that renumbers one of
/// those still reports its files as replaced. The two majors need not be equal (device-mapper's
/// is given out at boot and can differ after a kernel change).
pub fn real_block_device(dev: u64) -> bool {
    (((dev >> 8) & 0xfff) | ((dev >> 32) & !0xfff)) != 0
}

/// Whether two device numbers may hold the same object (the same inode number aside): equal, or
/// both real block devices ([`real_block_device`]).
fn same_device_or_renumbered(old: u64, new: u64) -> bool {
    old == new || (real_block_device(old) && real_block_device(new))
}
/// The value of [`DEVICE_RENUMBERED`] at the sensor's last start (raised to it at each start:
/// counters only grow), so that the health record can say how many since then.
pub const DEVICE_RENUMBERED_AT_START: &str = "fim_device_renumbered_at_start";
/// After a scan ends not whole because a read it owned did not reach the baseline (a lost read,
/// the limit, an abort, the event wait), its root is due again after this back-off: the first
/// time this, doubled each time it ends so again, never beyond the root's normal interval; a
/// whole scan puts it back to normal. No rescan loop.
pub const SCAN_RETRY_MS: i64 = 600_000;
/// A scan open longer than this is told in the rich health record (`fim_scan_open`): sooner
/// than [`SCAN_LIMIT_MS`], so a scan that is slow or stuck is told before it ends.
pub const SCAN_OPEN_TELL_MS: i64 = 600_000;
/// Why a root's newest finished scan was not whole (`fim_roots.last_scan_causes`, bits), read
/// by the rich health record's `fim_coverage` ([`crate::health`]): a listing or scan cut short
/// by a bound; a read that failed; content that could not be read where a hash is expected;
/// entries the root reader put off.
pub const COVERAGE_CUT_SHORT: i64 = 1;
/// See [`COVERAGE_CUT_SHORT`].
pub const COVERAGE_UNREAD: i64 = 2;
/// See [`COVERAGE_CUT_SHORT`].
pub const COVERAGE_CONTENT_UNREAD: i64 = 4;
/// See [`COVERAGE_CUT_SHORT`].
pub const COVERAGE_READER_DEFERRED: i64 = 8;
/// See [`COVERAGE_CUT_SHORT`]: the scan reached [`SCAN_LIMIT_MS`] with its listing gone through
/// but hashes it owned not finished.
pub const COVERAGE_HASH_UNFINISHED: i64 = 16;
/// See [`COVERAGE_CUT_SHORT`]: the scan reached [`SCAN_LIMIT_MS`] before its listing (or its
/// removals) had been gone through.
pub const COVERAGE_WALK_UNFINISHED: i64 = 32;
/// How soon the watches of a root are made again after a read failed while making them.
pub const REWATCH_MS: i64 = 60_000;
/// The longest wait between two such tries (a failure that lasts costs one walk an hour).
pub const REWATCH_MAX_MS: i64 = 3_600_000;
/// The wait before the next try after `failures` failed establishments in a row: 60 s, then
/// twice as long each time, at most [`REWATCH_MAX_MS`].
fn rewatch_wait(failures: u32) -> i64 {
    let doublings = failures.saturating_sub(1).min(6);
    REWATCH_MS.saturating_mul(1 << doublings).min(REWATCH_MAX_MS)
}
/// A root is read again for lost events' paths at most once in this window, counted from the
/// start of the last such read: the first request is answered at once, every later one in the
/// window shares the read at its end. Further requests never move the window.
pub const EVENT_UNREAD_RESCAN_MS: i64 = 300_000;
/// A scheduled scan overdue by more than this goes before any re-read ([`FimPack::start_scan`]):
/// such a root starts at the next scan start after that, that is once the scan under way (one
/// root's) and the scans of roots overdue longer than it have finished.
pub const SCAN_OVERDUE_MS: i64 = 600_000;
/// Reads of a path seen by an event, failing for a reason other than gone or closed, before
/// its loss is recorded ([`FimPack::event_unread`]): 5 in all, waiting 1, 2, 4 and 8 s between
/// them (about 15 s from the first).
pub const EVENT_UNREAD_TRIES: u8 = 5;
/// The first wait after a failed read of a path seen by an event; doubled at each try.
const EVENT_UNREAD_WAIT_MS: i64 = 1000;
/// Largest file compared with its package's checksum ([`FimPack::compare`]).
pub const MAX_PACKAGE_COMPARE_BYTES: u64 = 1024 * 1024;
/// Bytes the package comparisons of one step may read (also within the minute's hash budget).
pub const PACKAGE_COMPARE_STEP_BYTES: u64 = 1024 * 1024;

/// An event loss not followed by a completed re-read: the latches it always had.
fn unrecovered(db: &Connection, reason: &str, root: Option<&str>, now: i64) -> Result<(), AgentError> {
    crate::state::bump(db, "fim_loss_unrecovered", 1)?;
    latch_loss(db, reason, root, now)?;
    let known: bool =
        db.query_row("SELECT EXISTS(SELECT 1 FROM latches WHERE name='source_loss')", [], |r| r.get(0))?;
    crate::state::latch(db, "source_loss", now)?;
    if !known {
        crate::state::bump(db, "fault_transitions", 1)?;
    }
    // How it ended, kept across a restart ([`crate::recovery::fim_known_broken`]).
    let ended = match reason {
        "fim_reread_cut_short" => "cut_short",
        "fim_reread_late" => "late",
        _ => "open_at_start",
    };
    // Its place in the order, after its own latch: only a scan that began later covers it.
    let ord = crate::state::order_now(db)?;
    db.execute("UPDATE fim_loss_state SET open_ms=NULL,last_episode=?1,episode_ord=?2 WHERE id=1", params![ended, ord])?;
    Ok(())
}

// Bound the entire pending frontier, not just the completed output.
fn queue_scan_child(queue: &mut VecDeque<Vec<u8>>, child: Vec<u8>, emitted: usize, limit: usize) -> bool {
    if queue.len().saturating_add(emitted) >= limit {
        return false;
    }
    queue.push_back(child);
    true
}

/// The events every folder watch asks for, the reader's folder's too: adding a watch on an
/// inode that has one replaces its mask, so one mask for all keeps any two from undoing
/// each other. MODIFY tells a write still in progress from a finished one (see `note`).
fn folder_mask() -> WatchMask {
    WatchMask::CLOSE_WRITE
        | WatchMask::MODIFY
        | WatchMask::CREATE
        | WatchMask::DELETE
        | WatchMask::MOVED_FROM
        | WatchMask::MOVED_TO
        | WatchMask::ATTRIB
        | WatchMask::DELETE_SELF
        | WatchMask::MOVE_SELF
        | WatchMask::ONLYDIR
}

fn rel_join(dir: &[u8], name: &[u8]) -> Vec<u8> {
    if dir.is_empty() {
        name.to_vec()
    } else {
        let mut v = dir.to_vec();
        v.push(b'/');
        v.extend_from_slice(name);
        v
    }
}
fn rel_split(rel: &[u8]) -> (&[u8], &[u8]) {
    match rel.iter().rposition(|b| *b == b'/') {
        Some(p) => (rel.get(..p).unwrap_or_default(), rel.get(p + 1..).unwrap_or_default()),
        None => (&[], rel),
    }
}
/// `rel` lies below the folder `dir` (not the folder itself); the root folder (empty `dir`)
/// is never a denied folder of its own root.
fn below(rel: &[u8], dir: &[u8]) -> bool {
    !dir.is_empty() && rel.starts_with(dir) && rel.get(dir.len()) == Some(&b'/')
}
fn depth_of(rel: &[u8]) -> usize {
    if rel.is_empty() { 0 } else { rel.iter().filter(|b| **b == b'/').count() + 1 }
}
fn components(rel: &[u8]) -> impl Iterator<Item = &OsStr> {
    rel.split(|b| *b == b'/').filter(|c| !c.is_empty()).map(OsStr::from_bytes)
}

impl FimPack {
    pub fn new(cfg: PackConfig, specs: Vec<RootSpec>) -> Result<Self, AgentError> {
        cfg.validate()?;
        let cfg_reader = cfg.reader.clone();
        let cfg_packages = cfg.packages.clone();
        if specs.is_empty() || specs.len() > 64 {
            return Err(reject("fim_pack_roots"));
        }
        let mut ids = BTreeSet::new();
        let mut paths = BTreeSet::new();
        let mut roots = Vec::new();
        for spec in specs {
            if spec.id.is_empty()
                || spec.id.len() > 24
                || !spec.id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
                || !ids.insert(spec.id.clone())
            {
                return Err(reject("fim_pack_roots"));
            }
            fsutil::components(&spec.path).map_err(|_| reject("fim_pack_roots"))?;
            if !paths.insert(spec.path.clone()) {
                return Err(reject("fim_pack_roots"));
            }
            let (dir, name) = match spec.kind {
                RootKind::File => {
                    let parent = spec.path.parent().ok_or_else(|| reject("fim_pack_roots"))?.to_path_buf();
                    (parent, Some(spec.path.file_name().ok_or_else(|| reject("fim_pack_roots"))?.to_owned()))
                }
                RootKind::Dir { max_depth } => {
                    if max_depth == 0 || max_depth > 4 {
                        return Err(reject("fim_pack_roots"));
                    }
                    (spec.path.clone(), None)
                }
            };
            roots.push(Root {
                spec,
                dir,
                name,
                next_scan_ms: 0,
                reconcile: false,
                baselined: false,
                start_scan: false,
                retry_backoff_ms: 0,
                full_reported: false,
                pending_loss: None,
                via_reader: false,
                reader_baselined: false,
                reader_digest: None,
                own_seen_ms: 0,
                denied: BTreeSet::new(),
                covered: BTreeSet::new(),
                sub_seen: BTreeMap::new(),
                sub_digest: None,
                rewatch_ms: None,
                rewatch_failures: 0,
                reread_asked: false,
                reread_ran_ms: None,
            });
        }
        Ok(Self {
            cfg,
            roots,
            inotify: None,
            started: false,
            watches: BTreeMap::new(),
            dirty: BTreeMap::new(),
            scan: None,
            budget: HashBudget::default(),
            generation: 0,
            overflow_pending: false,
            dirty_dropped: false,
            episode: None,
            holes: BTreeMap::new(),
            next_absent_ms: 0,
            buf: vec![0u8; EVENT_BUF],
            detect: false,
            jobs: BTreeMap::new(),
            removals: BTreeMap::new(),
            step_left: 0,
            hash_buf: Vec::new(),
            restarts: 0,
            scan_seq: 0,
            job_seq: 0,
            scan_open: false,
            for_scan: false,
            step_used_scan: 0,
            step_used_events: 0,
            handed_over: BTreeMap::new(),
            marks_off: false,
            db_uncertain: false,
            device_view: |d| d,
            mono: {
                let t0 = std::time::Instant::now();
                Box::new(move || u64::try_from(t0.elapsed().as_millis()).unwrap_or(u64::MAX))
            },
            mono_now: 0,
            kept_hashes: 0,
            hash_hook: None,
            read_fault: None,
            reader: cfg_reader.map(crate::fim_reader::Reader::new),
            next_reader_ms: 0,
            reader_used: false,
            reader_bad_since: None,
            reader_reported: None,
            reader_latched: false,
            reader_wd: None,
            reader_poke: false,
            packages: None,
            compare_left: std::cell::Cell::new(0),
            compared: std::cell::Cell::new(0),
            packages_saved: None,
        }
        .with_packages(cfg_packages))
    }

    /// Tests only: `hook` runs after every read of a file's content for its hash, with
    /// the bytes read, inside the step (a test makes hashing slow with it, by sleeping
    /// or by moving a clock it gave the supervisor). The agent never sets one.
    #[doc(hidden)]
    pub fn with_hash_hook(mut self, hook: HashHook) -> Self {
        self.hash_hook = Some(hook);
        self
    }

    /// Tests only: `clock` stands in for the process's monotonic clock (milliseconds), on which
    /// a scan's limit counts ([`SCAN_LIMIT_MS`]). Without it, `std::time::Instant` since the
    /// pack was made. The agent never sets one.
    #[doc(hidden)]
    pub fn with_monotonic_clock(mut self, clock: MonoClock) -> Self {
        self.mono = clock;
        self
    }

    /// Tests only: `view` gives the device number every observed entry is judged and stored
    /// under, so a test can show a filesystem coming back under another device number (a real
    /// block device, or an anonymous one) whatever the test machine's own filesystem is. The
    /// agent never sets one (the number is the file's own).
    #[doc(hidden)]
    pub fn with_device_view(mut self, view: fn(u64) -> u64) -> Self {
        self.device_view = view;
        self
    }

    /// Tests only: the marks that abort a scan early when a step fails with its work at stake
    /// (rounds 15 and 16) are not set, so a test can show the counts alone keep such a scan from
    /// ending whole ([`Scan::reads_committed`]). The agent never sets it.
    #[doc(hidden)]
    pub fn without_abort_marks(mut self) -> Self {
        self.marks_off = true;
        self
    }

    /// Tests only: while `fault` says so for a read ([`FaultAt`]) of a path in the root (empty
    /// for the root itself), that read fails as an I/O error would. The agent never sets one.
    #[doc(hidden)]
    pub fn with_read_fault(mut self, fault: ReadFault) -> Self {
        self.read_fault = Some(fault);
        self
    }

    /// Make changes after the first baseline alert-eligible (the source's
    /// `detect`). Baseline records stay retain-only; without this every record
    /// is retain-only, as before.
    pub fn with_detect(mut self, detect: bool) -> Self {
        self.detect = detect;
        self
    }

    /// The package index over this pack's roots (each root's path, and its depth).
    fn with_packages(mut self, cfg: Option<crate::package_owner::OwnerConfig>) -> Self {
        self.packages = cfg.map(|c| {
            let places = self
                .roots
                .iter()
                .map(|r| crate::package_owner::Place {
                    path: r.spec.path.as_os_str().as_bytes().to_vec(),
                    depth: match r.spec.kind {
                        RootKind::File => None,
                        RootKind::Dir { max_depth } => Some(max_depth),
                    },
                })
                .collect();
            crate::package_owner::PackageOwners::new(c, places)
        });
        self
    }

    pub fn watch_count(&self) -> usize {
        self.watches.len()
    }
    pub fn dirty_count(&self) -> usize {
        self.dirty.len()
    }
    pub fn generation(&self) -> u64 {
        self.generation
    }
    pub fn realtime_active(&self) -> bool {
        self.inotify.is_some()
    }
    /// Tests only: what the pack holds in memory about scans and episodes, to set beside what
    /// the database says ([`EndingState`]). The agent never calls it.
    #[doc(hidden)]
    pub fn ending_state(&self) -> EndingState {
        EndingState {
            episode_open: self.episode.is_some(),
            scan_root: self.scan.as_ref().and_then(|s| self.roots.get(s.root)).map(|r| r.spec.id.clone()),
            scan_aborted: self.scan.as_ref().is_some_and(|s| s.aborted),
            handed_over_owed: self.scan.as_ref().is_none_or(|s| {
                self.handed_over.iter().filter(|(_, o)| **o == s.id).all(|(k, _)| s.owed.contains(&k.1))
            }) && self.handed_over.values().all(|o| self.scan.as_ref().is_some_and(|s| s.id == *o)),
            next_scan_ms: self.roots.iter().map(|r| (r.spec.id.clone(), r.next_scan_ms)).collect(),
        }
    }

    /// Hashed bytes in the current 60 s window (tests/health).
    pub fn hashed_in_window(&mut self, now_ms: i64) -> u64 {
        self.budget.used(now_ms)
    }

    // ------------------------------------------------------------ plumbing

    fn gap(&self, db: &Connection, root_id: &str, reason: &str, now: i64) -> Result<(), AgentError> {
        crate::state::bump(db, reason, 1)?;
        // "fim-pack": the whole watch (the real-time watch unavailable), not a root.
        latch_loss(db, reason, Some(root_id).filter(|r| *r != "fim-pack"), now)?;
        let n: i64 = db.query_row(
            "SELECT count(*) FROM gaps WHERE source='fim' AND collector_id=?1 AND reason=?2",
            params![root_id, reason],
            |r| r.get(0),
        )?;
        if n < 50 {
            crate::state::record_gap(db, "fim", root_id, reason, (None, None, None), (None, None), (None, None), now)?;
        } else {
            crate::state::bump(db, "fim_gap_summary_full", 1)?;
        }
        Ok(())
    }

    /// An event loss that touched `only` (or every root): recorded as a gap now (row and
    /// counter, no latch), and each root it touched is re-read. Its latch waits on that
    /// re-read ([`FimPack::settle_episode`]).
    fn event_loss(
        &mut self,
        db: &Connection,
        only: Option<usize>,
        gap_id: &str,
        reason: &str,
        now: i64,
    ) -> Result<(), AgentError> {
        crate::state::bump(db, reason, 1)?;
        let n: i64 = db.query_row(
            "SELECT count(*) FROM gaps WHERE source='fim' AND collector_id=?1 AND reason=?2",
            params![gap_id, reason],
            |r| r.get(0),
        )?;
        if n < 50 {
            crate::state::record_gap_held(db, "fim", gap_id, reason, now)?;
        } else {
            crate::state::bump(db, "fim_gap_summary_full", 1)?;
        }
        for (i, r) in self.roots.iter_mut().enumerate() {
            if only.is_none_or(|o| o == i) {
                r.reconcile = true;
                r.pending_loss = Some(now);
            }
        }
        match &mut self.episode {
            Some(e) => e.last_ms = now,
            None => {
                self.episode = Some(Episode { first_ms: now, last_ms: now, failed: false, failed_root: None });
                db.execute("UPDATE fim_loss_state SET open_ms=?1 WHERE id=1", [now])?;
            }
        }
        Ok(())
    }

    /// Close the open loss episode when every root it touched has been re-read (or,
    /// with `deadline`, when it has been open for [`LOSS_RECOVERY_MS`]): recovered, or
    /// latched as a loss as before.
    fn settle_episode(&mut self, db: &Connection, now: i64) -> Result<(), AgentError> {
        let Some(e) = self.episode else { return Ok(()) };
        let reread = self.roots.iter().all(|r| r.pending_loss.is_none())
            && self.scan.as_ref().is_none_or(|s| s.covers.is_none());
        let late = now.saturating_sub(e.first_ms) >= LOSS_RECOVERY_MS;
        if !(reread || late) {
            return Ok(());
        }
        self.episode = None;
        if reread && !e.failed {
            crate::state::bump(db, "fim_loss_recovered", 1)?;
            if self.faulted(FaultAt::EndSettle, b"") {
                return Err(crate::error::reject("fault_injected"));
            }
            db.execute(
                "UPDATE fim_loss_state SET open_ms=NULL,recovered_last_ms=?1,reread_done_ms=?2,last_episode='recovered' WHERE id=1",
                params![e.last_ms, now],
            )?;
        } else {
            let (reason, root) = match e.failed_root {
                Some(ri) if e.failed => ("fim_reread_cut_short", self.roots.get(ri).map(|r| r.spec.id.clone())),
                _ if e.failed => ("fim_reread_cut_short", None),
                _ => ("fim_reread_late", None),
            };
            unrecovered(db, reason, root.as_deref(), now)?;
        }
        Ok(())
    }

    /// A folder without a watch, and why. Said once per start and folder: an absent
    /// folder is counted (`fim_watch_absent`); a folder this account may not read
    /// (`denied`) is a standing lack of coverage, not a loss of events
    /// ([`FimPack::standing_gap`]); any other reason is a gap and a latch.
    fn hole(
        &mut self,
        db: &Connection,
        ri: usize,
        rel_dir: &[u8],
        reason: &'static str,
        denied: bool,
        now: i64,
    ) -> Result<(), AgentError> {
        let key = (ri, rel_dir.to_vec());
        if denied
            && matches!(reason, "fim_watch_failed" | "fim_watch_unresolvable")
            && let Some(r) = self.roots.get_mut(ri)
        {
            r.denied.insert(rel_dir.to_vec());
        }
        if self.holes.get(&key) == Some(&reason) {
            return Ok(());
        }
        let id = self.roots.get(ri).map(|r| r.spec.id.clone()).unwrap_or_default();
        let listed = self.holes.contains_key(&key) || self.holes.len() < MAX_WATCHES;
        if listed {
            self.holes.insert(key, reason);
            db.execute(
                "INSERT INTO fim_watch_holes VALUES(?1,?2,?3,?4) ON CONFLICT(root_id,rel) DO UPDATE SET reason=excluded.reason,since_ms=excluded.since_ms",
                params![id, rel_dir, self.hole_label(ri, rel_dir, reason), now],
            )?;
        }
        if reason == ABSENT {
            crate::state::bump(db, "fim_watch_absent", 1)?;
            Ok(())
        } else if reason == COVERED {
            crate::state::bump(db, "fim_reader_covered", 1)?;
            Ok(())
        } else if denied {
            // Once per start and listed folder (`<reason>_denied_folders`), beside the
            // attempt counters `fim_watch_unresolvable_denied` / `fim_watch_failed_denied`,
            // which count every try, the re-tries of each scan included. A folder beyond
            // the full hole list (256) is not counted here: it is not listed either.
            if listed {
                crate::state::bump(db, &format!("{reason}_denied_folders"), 1)?;
            }
            self.standing_gap(db, &id, rel_dir, reason, now)
        } else {
            self.gap(db, &id, reason, now)
        }
    }

    /// A folder the sensor's account may not read (no permission to enter or to watch it):
    /// the same at every start until its permissions change, so it is not a loss of events
    /// and does not latch `fim_loss`. Its counter counts each start; its gap row is
    /// recorded once (`fim_root_marks` remembers it across starts, after the row itself
    /// has been reported and released) and again only after the folder was watched in
    /// between. It stays listed in `fim_watch_holes` while it lasts.
    fn standing_gap(&self, db: &Connection, root_id: &str, rel: &[u8], reason: &str, now: i64) -> Result<(), AgentError> {
        crate::state::bump(db, reason, 1)?;
        let mark = format!("denied:{reason}");
        let new = db.execute(
            "INSERT OR IGNORE INTO fim_root_marks(root_id,mark,rel,at_ms) VALUES(?1,?2,?3,?4)",
            params![root_id, mark, rel, now],
        )? == 1;
        if new {
            crate::state::bump(db, "fim_watch_denied_new", 1)?;
            let n: i64 = db.query_row(
                "SELECT count(*) FROM gaps WHERE source='fim' AND collector_id=?1 AND reason=?2",
                params![root_id, reason],
                |r| r.get(0),
            )?;
            // The row without a latch: neither `fim_loss` nor `source_loss`.
            if n < 50 {
                crate::state::record_gap_held(db, "fim", root_id, reason, now)?;
            } else {
                crate::state::bump(db, "fim_gap_summary_full", 1)?;
            }
        }
        Ok(())
    }

    /// A folder was watched: no longer a hole. One that was absent has appeared: re-read
    /// its root now (what was put in it before the watch is found by that re-read).
    fn watched(&mut self, db: &Connection, ri: usize, rel_dir: &[u8]) -> Result<(), AgentError> {
        // Watched now (in this start or after a restart): a later denial of this folder is
        // a new standing gap.
        if let Some(root) = self.roots.get(ri) {
            db.prepare_cached("DELETE FROM fim_root_marks WHERE root_id=?1 AND mark LIKE 'denied:%' AND rel=?2")?
                .execute(params![root.spec.id, rel_dir])?;
        }
        if let Some(root) = self.roots.get_mut(ri)
            && root.denied.remove(rel_dir)
        {
            root.sub_seen.remove(rel_dir);
            if root.covered.remove(rel_dir) {
                // Its own again: read by the sensor from now on.
                root.reconcile = true;
            }
        }
        let Some(was) = self.holes.remove(&(ri, rel_dir.to_vec())) else { return Ok(()) };
        let Some(root) = self.roots.get_mut(ri) else { return Ok(()) };
        db.execute("DELETE FROM fim_watch_holes WHERE root_id=?1 AND rel=?2", params![root.spec.id, rel_dir])?;
        if was == ABSENT {
            root.reconcile = true;
            crate::state::bump(db, "fim_watch_appeared", 1)?;
        }
        Ok(())
    }

    /// End the hole of every folder of root `ri` at `under` or below it (every folder of the
    /// root when `under` is empty) that is no longer there: its name is gone, or is no longer
    /// a folder. A folder this account cannot get to (a closed folder above it) may still be
    /// there and stays a hole; so does the root itself (it is `absent` when gone). A folder
    /// that is gone is not a place the sensor cannot see. Its denied mark goes too, so the
    /// same name made again and still closed is a hole again with a gap row of its own.
    /// Counted in `fim_watch_hole_gone`. Called on a folder's removal (or move away) seen by
    /// its parent's watch, and at every scan of the root (a removal whose event was lost).
    fn end_gone_holes(&mut self, db: &Connection, ri: usize, under: &[u8]) -> Result<(), AgentError> {
        let Some(root) = self.roots.get(ri) else { return Ok(()) };
        let inside = |rel: &[u8]| !rel.is_empty() && (under.is_empty() || rel == under || below(rel, under));
        let candidates: BTreeSet<Vec<u8>> = self
            .holes
            .keys()
            .filter(|(r, rel)| *r == ri && inside(rel))
            .map(|(_, rel)| rel.clone())
            .chain(root.denied.iter().filter(|rel| inside(rel)).cloned())
            .collect();
        let gone: Vec<Vec<u8>> = candidates
            .into_iter()
            .filter(|rel| {
                matches!(
                    self.open_dir_rel(root, rel),
                    Err(OpenError::Os(Errno::ENOENT | Errno::ENOTDIR) | OpenError::WrongKind)
                )
            })
            .collect();
        if gone.is_empty() {
            return Ok(());
        }
        let id = root.spec.id.clone();
        for rel in gone {
            if let Some(root) = self.roots.get_mut(ri) {
                root.denied.remove(&rel);
                root.sub_seen.remove(&rel);
                if root.covered.remove(&rel) {
                    // Its entries came from the reader: read the root again, so what was
                    // below it is reported gone.
                    root.reconcile = true;
                }
            }
            db.prepare_cached("DELETE FROM fim_root_marks WHERE root_id=?1 AND mark LIKE 'denied:%' AND rel=?2")?
                .execute(params![id, rel])?;
            if self.holes.remove(&(ri, rel.clone())).is_some() {
                db.execute("DELETE FROM fim_watch_holes WHERE root_id=?1 AND rel=?2", params![id, rel])?;
                crate::state::bump(db, "fim_watch_hole_gone", 1)?;
            }
        }
        Ok(())
    }

    /// The reason a hole is listed under: a folder of a root the reader would cover,
    /// denied to this account, is listed by why the reader does not cover it now
    /// (`reader_missing`, `reader_stale`, `reader_refused`); otherwise its own reason.
    fn hole_label(&self, ri: usize, rel: &[u8], raw: &'static str) -> &'static str {
        let denied_kind = matches!(raw, "fim_watch_failed" | "fim_watch_unresolvable");
        let place = self.roots.get(ri).is_some_and(|r| reader_place(&r.spec));
        if denied_kind && self.roots.get(ri).is_some_and(|r| r.covered.contains(rel)) {
            return COVERED;
        }
        match self.reader.as_ref().and_then(|r| r.status().hole_reason()) {
            Some(why) if denied_kind && place => why,
            _ => raw,
        }
    }

    /// The reader's view of root `ri`, when its state can be used and holds this root
    /// (same path, kind and depth) in a state the sensor can use: listed, partly listed,
    /// or not there.
    fn reader_root(&self, ri: usize) -> Option<&crate::rootwatch_format::Root> {
        use crate::rootwatch_format::{RootKind as RK, RootState};
        let root = self.roots.get(ri)?;
        let depth = reader_depth(&root.spec)?;
        let complete_only = reader_complete_only(&root.spec);
        let state = self.reader.as_ref()?.state()?;
        let path = root.spec.path.as_os_str().as_bytes();
        state.roots.iter().find(|r| {
            r.path == path
                && matches!((&root.spec.kind, r.kind), (RootKind::File, RK::File) | (RootKind::Dir { .. }, RK::Dir))
                && r.depth == depth
                && if complete_only {
                    r.state == RootState::Ok && r.omitted == 0
                } else {
                    matches!(r.state, RootState::Ok | RootState::Partial | RootState::Absent)
                }
        })
    }

    /// Look at the reader's folder (every [`crate::fim_reader::CHECK_MS`], or now with
    /// `force`) and move each root it can cover to it, or back to the sensor's own reads.
    fn refresh_reader(&mut self, db: &Connection, now: i64, force: bool) -> Result<(), AgentError> {
        if self.reader.is_none() || (!force && now < self.next_reader_ms) {
            return Ok(());
        }
        self.next_reader_ms = now.saturating_add(crate::fim_reader::CHECK_MS);
        // Where this check begins in the order of faults and evidence (`state::ORDER`): its
        // finding answers a `fim_reader` latched before it ([`crate::recovery`]).
        let checked_ord = crate::state::order_now(db)?;
        self.watch_reader_dir(db)?;
        let used = self.reader_used;
        let Some(reader) = self.reader.as_mut() else { return Ok(()) };
        let before = reader.status();
        let fresh = reader.refresh(now, used);
        let status = reader.status();
        let grace = reader.config().grace_ms;
        if fresh {
            crate::state::bump(db, "fim_reader_loads", 1)?;
        }
        if status == crate::fim_reader::Status::Ok {
            self.reader_used = true;
        }
        let written = self.reader.as_ref().and_then(|r| r.state()).map_or(i64::MIN, |s| s.written_ms);
        let mut covered_changed = false;
        for ri in 0..self.roots.len() {
            if self.roots.get(ri).is_some_and(|r| reader_complete_only(&r.spec)) {
                covered_changed |= self.refresh_supplement(db, ri, written, fresh)?;
                continue;
            }
            let view = self.reader_root(ri).map(|r| (crate::fim_reader::root_digest(r), r.state));
            let Some(root) = self.roots.get(ri) else { continue };
            match (root.via_reader, view) {
                // The reader's view is older than what the sensor itself saw last in this
                // root: taking it now could report that change backwards, and forwards again
                // at the next run. Wait for a run that started after it.
                (false, Some(_)) if written < root.own_seen_ms => {
                    if fresh {
                        crate::state::bump(db, "fim_reader_cover_waits", 1)?;
                    }
                }
                (false, Some((digest, state))) => self.cover_by_reader(db, ri, digest, state, now)?,
                (true, None) => self.uncover(db, ri, now)?,
                (true, Some((digest, state))) => {
                    if root.reader_digest.as_deref() != Some(digest.as_str()) {
                        let was_absent = self.holes.get(&(ri, Vec::new())) == Some(&ABSENT);
                        if let Some(r) = self.roots.get_mut(ri) {
                            r.reconcile = true;
                            r.reader_digest = Some(digest);
                        }
                        let absent = state == crate::rootwatch_format::RootState::Absent;
                        if absent != was_absent {
                            self.holes.remove(&(ri, Vec::new()));
                            self.hole(db, ri, b"", if absent { ABSENT } else { COVERED }, false, now)?;
                        }
                    }
                }
                (false, None) => {}
            }
        }
        if status != before {
            self.reader_status_changed(db, status, now)?;
        }
        // Missing, stale or refused after it was used: latched once it has lasted the grace.
        if status.hole_reason().is_some() && self.reader_used {
            let since = *self.reader_bad_since.get_or_insert(now);
            if now.saturating_sub(since) >= grace && !std::mem::replace(&mut self.reader_latched, true) {
                crate::state::latch(db, "fim_reader", now)?;
                crate::state::bump(db, "fim_reader_latched", 1)?;
            }
        } else {
            self.reader_bad_since = None;
            self.reader_latched = false;
        }
        if fresh || status != before || covered_changed {
            self.save_reader_state(db, now, checked_ord)?;
        }
        Ok(())
    }

    /// Whether `rel` lies below a folder of root `ri` that the reader covers.
    fn under_covered(&self, ri: usize, rel: &[u8]) -> bool {
        self.roots.get(ri).is_some_and(|r| r.covered.iter().any(|d| below(rel, d)))
    }

    /// For a [`reader_complete_only`] root: which of its denied folders the reader covers
    /// now (its listing of the place usable, complete, listing that folder, and written at
    /// or after the sensor last saw an event on it). A change of those, or of what the reader
    /// lists below them, relabels the folders' holes and re-reads the root. Returns whether
    /// the covered folders changed.
    fn refresh_supplement(&mut self, db: &Connection, ri: usize, written: i64, fresh: bool) -> Result<bool, AgentError> {
        let Some(root) = self.roots.get(ri) else { return Ok(false) };
        let mut cov = BTreeSet::new();
        let mut waits = 0u64;
        let mut digest = root.sub_digest.clone();
        if let Some(view) = self.reader_root(ri) {
            for d in &root.denied {
                if !view.entries.get(d).is_some_and(|e| e.kind == crate::rootwatch_format::Kind::Dir) {
                    continue;
                }
                if written >= root.sub_seen.get(d).copied().unwrap_or(i64::MIN) {
                    cov.insert(d.clone());
                } else {
                    waits += 1;
                }
            }
            if fresh || cov != root.covered {
                digest = (!cov.is_empty()).then(|| {
                    let mut part = view.clone();
                    part.entries.retain(|rel, _| cov.iter().any(|d| below(rel, d)));
                    crate::fim_reader::root_digest(&part)
                });
            }
        } else {
            digest = None;
        }
        if fresh && waits > 0 {
            crate::state::bump(db, "fim_reader_cover_waits", waits)?;
        }
        let changed: Vec<(Vec<u8>, bool)> = cov
            .symmetric_difference(&root.covered)
            .map(|d| (d.clone(), cov.contains(d)))
            .collect();
        if changed.is_empty() && digest == root.sub_digest {
            return Ok(false);
        }
        let id = root.spec.id.clone();
        if let Some(r) = self.roots.get_mut(ri) {
            r.covered = cov;
            r.sub_digest = digest;
            r.reconcile = true;
        }
        for (d, now_covered) in &changed {
            crate::state::bump(db, if *now_covered { "fim_reader_covered" } else { "fim_reader_uncovered" }, 1)?;
            if let Some(raw) = self.holes.get(&(ri, d.clone())).copied() {
                db.execute(
                    "UPDATE fim_watch_holes SET reason=?3 WHERE root_id=?1 AND rel=?2",
                    params![id, d, self.hole_label(ri, d, raw)],
                )?;
            }
        }
        Ok(!changed.is_empty())
    }

    /// Watch the reader's folder with the pack's own inotify instance, when realtime is on,
    /// the folder is there and it is not watched yet. One watch at most; it only makes the
    /// next step look at the folder (the look itself does every check). A folder that is
    /// not there, or a watch the kernel refuses, leaves the 5-second look alone (counted
    /// `fim_reader_watch_failed` for a refusal).
    fn watch_reader_dir(&mut self, db: &Connection) -> Result<(), AgentError> {
        if self.reader_wd.is_some() || self.inotify.is_none() {
            return Ok(());
        }
        let Some(dir) = self.reader.as_ref().map(|r| r.config().dir.clone()) else { return Ok(()) };
        let fd = match fsutil::open_dir_path(&dir) {
            Ok(fd) => fd,
            Err(_) => return Ok(()),
        };
        let path = fsutil::proc_fd_path(fd.as_fd());
        let Some(ino) = self.inotify.as_mut() else { return Ok(()) };
        // The roots' own mask: should an operator's extra root be this folder, the two
        // share one kernel watch and neither narrows the other's events.
        match ino.watches().add(&path, folder_mask()) {
            Ok(wd) => {
                self.reader_wd = Some(wd);
                crate::state::bump(db, "fim_reader_watched", 1)?;
            }
            Err(_) => crate::state::bump(db, "fim_reader_watch_failed", 1)?,
        }
        Ok(())
    }

    /// A change of the reader's status: counted, the denied holes of the places it would
    /// cover relabelled, and (missing, stale, refused) one gap row, with no latch: the
    /// latch waits on the grace ([`crate::fim_reader::GRACE_MS`]).
    fn reader_status_changed(&mut self, db: &Connection, status: crate::fim_reader::Status, now: i64) -> Result<(), AgentError> {
        use crate::fim_reader::Status;
        if let Status::Refused(code) = status {
            crate::state::bump(db, &format!("fim_reader_refused_{code}"), 1)?;
        }
        if let Some(why) = status.hole_reason() {
            crate::state::bump(db, &format!("fim_{why}"), 1)?;
            if self.reader_reported != Some(why) && (self.reader_used || status != Status::Missing) {
                self.reader_reported = Some(why);
                crate::state::record_gap_held(db, "fim", "fim-reader", &format!("fim_{why}"), now)?;
            }
        } else {
            self.reader_reported = None;
        }
        let relabel: Vec<((usize, Vec<u8>), &'static str)> = self
            .holes
            .iter()
            .filter(|((ri, _), raw)| {
                matches!(**raw, "fim_watch_failed" | "fim_watch_unresolvable")
                    && self.roots.get(*ri).is_some_and(|r| reader_place(&r.spec) && !r.via_reader)
            })
            .map(|(k, raw)| (k.clone(), *raw))
            .collect();
        for ((ri, rel), raw) in relabel {
            let id = self.roots.get(ri).map(|r| r.spec.id.clone()).unwrap_or_default();
            db.execute(
                "UPDATE fim_watch_holes SET reason=?3 WHERE root_id=?1 AND rel=?2",
                params![id, rel, self.hole_label(ri, &rel, raw)],
            )?;
        }
        Ok(())
    }

    /// The `fim_reader_state` row the health record reads.
    fn save_reader_state(&self, db: &Connection, now: i64, checked_ord: i64) -> Result<(), AgentError> {
        let Some(reader) = self.reader.as_ref() else { return Ok(()) };
        let status = reader.status();
        if status == crate::fim_reader::Status::NotInstalled && !self.reader_used {
            return Ok(());
        }
        let written = reader.state().map(|s| s.written_ms);
        let omitted = reader.state().map_or(0, |s| s.totals.omitted.saturating_add(s.totals.deferred));
        let covered = self.roots.iter().filter(|r| r.via_reader || !r.covered.is_empty()).count();
        let code = match status {
            crate::fim_reader::Status::Refused(c) => Some(c),
            _ => None,
        };
        db.execute(
            "INSERT INTO fim_reader_state(id,status,code,written_ms,checked_ms,roots,omitted,checked_ord) VALUES(1,?1,?2,?3,?4,?5,?6,?7)
             ON CONFLICT(id) DO UPDATE SET status=excluded.status,code=excluded.code,written_ms=excluded.written_ms,
             checked_ms=excluded.checked_ms,roots=excluded.roots,omitted=excluded.omitted,checked_ord=excluded.checked_ord",
            params![
                status.as_str(),
                code,
                written,
                now,
                covered as i64,
                i64::try_from(omitted).unwrap_or(i64::MAX),
                checked_ord
            ],
        )?;
        Ok(())
    }

    /// Root `ri` is covered by the reader from now on: no watch, no realtime path of its
    /// own, listed as `covered_by_reader` (or `absent`, when the reader says it is not
    /// there), and read again from the reader's state.
    fn cover_by_reader(
        &mut self,
        db: &Connection,
        ri: usize,
        digest: String,
        state: crate::rootwatch_format::RootState,
        now: i64,
    ) -> Result<(), AgentError> {
        let Some(root) = self.roots.get_mut(ri) else { return Ok(()) };
        root.via_reader = true;
        root.reconcile = true;
        root.reader_digest = Some(digest);
        let id = root.spec.id.clone();
        self.dirty.retain(|(r, _), _| *r != ri);
        self.jobs.retain(|(r, _), _| *r != ri);
        self.holes.retain(|(r, _), _| *r != ri);
        db.execute("DELETE FROM fim_watch_holes WHERE root_id=?1", [&id])?;
        // Not watched by the sensor now: what was known about its own watch no longer applies.
        db.execute("UPDATE fim_roots SET watch_whole=NULL WHERE root_id=?1", [&id])?;
        let why = if state == crate::rootwatch_format::RootState::Absent { ABSENT } else { COVERED };
        self.hole(db, ri, b"", why, false, now)
    }

    /// Root `ri` is the sensor's own again: watched (its holes found again, labelled by
    /// why the reader does not cover it) and re-read.
    fn uncover(&mut self, db: &Connection, ri: usize, now: i64) -> Result<(), AgentError> {
        let Some(root) = self.roots.get_mut(ri) else { return Ok(()) };
        root.via_reader = false;
        root.reconcile = true;
        root.reader_digest = None;
        let id = root.spec.id.clone();
        self.holes.retain(|(r, _), _| *r != ri);
        db.execute("DELETE FROM fim_watch_holes WHERE root_id=?1", [&id])?;
        crate::state::bump(db, "fim_reader_uncovered", 1)?;
        if self.inotify.is_some() {
            self.watch_root(db, ri, now)?;
        }
        Ok(())
    }

    /// [`FimPack::enumerate`] for a root the reader covers: its listing, truncated when
    /// the reader's was (a bound, the time limit, a folder it could not list).
    fn reader_enumerate(&self, ri: usize, limit: usize) -> (Vec<Vec<u8>>, bool) {
        use crate::rootwatch_format::RootState;
        let Some(r) = self.reader_root(ri) else { return (Vec::new(), true) };
        if r.state == RootState::Absent {
            return (Vec::new(), false);
        }
        let list: Vec<Vec<u8>> = r.entries.keys().take(limit).cloned().collect();
        let truncated = r.state == RootState::Partial || r.omitted > 0 || r.entries.len() > limit;
        (list, truncated)
    }

    /// [`FimPack::observe`] for a root the reader covers. A name it did not list is gone
    /// only when its listing was complete; a file it did not hash this run (its budget)
    /// is left as it was.
    fn reader_observe(&self, ri: usize, rel: &[u8]) -> Observed {
        use crate::rootwatch_format::{Kind, RootState, Status as S};
        let Some(r) = self.reader_root(ri) else { return Observed::Unresolvable };
        if r.state == RootState::Absent {
            return Observed::Absent;
        }
        let Some(e) = r.entries.get(rel) else {
            return if r.state == RootState::Ok && r.omitted == 0 { Observed::Absent } else { Observed::Unresolvable };
        };
        let hash_status = match e.status {
            // Listed, its hash left for a later run by the reader's per-run budget: its
            // metadata is used (a change of it is reported), its content is not known.
            S::Deferred => "deferred",
            S::Hashed => "hashed",
            S::MetadataOnly => "metadata_only",
            S::Dir => "dir",
            S::Link => "link",
            S::TargetHashed => "target_hashed",
            S::Oversize => "oversize",
            S::Unreadable => "unreadable",
            S::Unstable => "unstable",
        };
        let kind = match e.kind {
            Kind::File => FileKind::Regular,
            Kind::Dir => FileKind::Directory,
            Kind::Symlink => FileKind::Symlink,
            Kind::Other => FileKind::Other,
        };
        // A hash of a name that should never have been opened (an older reader's table):
        // not used, so no such hash leaves the machine.
        let (sha256, hash_status) = if e.sha256.is_some() && crate::rootwatch_format::never_open(rel) {
            (None, "metadata_only")
        } else {
            (e.sha256.clone(), hash_status)
        };
        Observed::Present(Entry {
            kind,
            stat: Stat {
                dev: e.dev,
                ino: e.ino,
                mode: e.mode,
                nlink: e.nlink,
                uid: e.uid,
                gid: e.gid,
                size: e.size,
                mtime_ns: e.mtime_ns,
                ctime_ns: e.ctime_ns,
            },
            sha256,
            link_sha256: e.link_sha256.clone(),
            hash_status,
        })
    }

    fn open_dir_rel(&self, root: &Root, rel_dir: &[u8]) -> Result<OwnedFd, OpenError> {
        let mut fd = fsutil::open_dir_path(&root.dir)?;
        for c in components(rel_dir) {
            fd = fsutil::open_dir_at(fd.as_fd(), c)?;
        }
        Ok(fd)
    }

    fn add_watch(&mut self, db: &Connection, ri: usize, rel_dir: &[u8], now: i64) -> Result<bool, AgentError> {
        if self.inotify.is_none() {
            return Ok(false);
        }
        let Some(root) = self.roots.get(ri) else { return Ok(false) };
        let only_name = if rel_dir.is_empty() { root.name.clone() } else { None };
        let fd = match retry(|| self.open_dir_rel(root, rel_dir)) {
            Ok(fd) => fd,
            // Not there: a folder of the table this machine does not have (or a folder
            // removed a moment ago, whose removal its parent's watch reports). No loss.
            Err(OpenError::Os(Errno::ENOENT)) => {
                if rel_dir.is_empty() {
                    self.hole(db, ri, rel_dir, ABSENT, false, now)?;
                }
                return Ok(false);
            }
            // A folder below the root replaced under the walk (a link or a file now, another
            // inode): gone; its parent's watch reports the change. (The root itself is a
            // hole below: a root that is a link is never followed.)
            Err(e) if !rel_dir.is_empty() && matches!(read_failure(&e), ReadFailure::Gone) => return Ok(false),
            Err(e) => {
                let denied = matches!(e, OpenError::Os(Errno::EACCES | Errno::EPERM));
                let why = if denied { "denied" } else { "other" };
                crate::state::bump(db, &format!("fim_watch_unresolvable_{why}"), 1)?;
                self.hole(db, ri, rel_dir, "fim_watch_unresolvable", denied, now)?;
                return Ok(false);
            }
        };
        if self.watches.len() >= self.cfg.max_watches {
            self.hole(db, ri, rel_dir, "fim_watch_capacity", false, now)?;
            return Ok(false);
        }
        let mask = folder_mask();
        // Resolving /proc/self/fd/N follows the magic link to the exact inode we
        // verified, not to whatever the pathname means now.
        let path = fsutil::proc_fd_path(fd.as_fd());
        let Some(ino) = self.inotify.as_mut() else { return Ok(false) };
        match ino.watches().add(&path, mask) {
            Ok(wd) => {
                let targets = self.watches.entry(wd.get_watch_descriptor_id()).or_default();
                if !targets.iter().any(|t| t.root == ri && t.rel_dir == rel_dir && t.only_name == only_name) {
                    targets.push(Target { root: ri, rel_dir: rel_dir.to_vec(), only_name });
                }
                self.watched(db, ri, rel_dir)?;
                Ok(true)
            }
            Err(e) => {
                // Why, as a counter: the per-user watch limit (shared by every container
                // whose root maps to the same host user), no read permission, other.
                let why = match e.raw_os_error() {
                    Some(c) if c == Errno::ENOSPC as i32 => "limit",
                    Some(c) if c == Errno::EACCES as i32 => "denied",
                    _ => "other",
                };
                crate::state::bump(db, &format!("fim_watch_failed_{why}"), 1)?;
                self.hole(db, ri, rel_dir, "fim_watch_failed", why == "denied", now)?;
                Ok(false)
            }
        }
    }
    fn open_dir_rel_inner(&self, ri: usize, rel_dir: &[u8]) -> Result<OwnedFd, OpenError> {
        match self.roots.get(ri) {
            Some(root) => self.open_dir_rel(root, rel_dir),
            None => Err(OpenError::InvalidPath),
        }
    }

    /// Watch the root directory and (for directory roots) every subdirectory
    /// down to the root's depth, within the watch budget.
    fn watch_root(&mut self, db: &Connection, ri: usize, now: i64) -> Result<(), AgentError> {
        self.add_watch(db, ri, b"", now)?;
        let Some(root) = self.roots.get(ri) else { return Ok(()) };
        let id = root.spec.id.clone();
        let RootKind::Dir { max_depth } = root.spec.kind else {
            // A file root: its one watch is its folder's (above); there is no walk, so earlier
            // watch evidence of this id (a folder root once) does not apply.
            db.execute("UPDATE fim_roots SET watch_whole=NULL WHERE root_id=?1", [&id])?;
            if let Some(r) = self.roots.get_mut(ri) {
                r.rewatch_ms = None;
            }
            return Ok(());
        };
        // Reads that failed for a reason other than gone (nothing to watch) or closed by
        // permission (a hole, below): a folder below may have no watch and no hole.
        let mut unread = 0u64;
        let mut denied = Denied::default();
        let mut stack: Vec<Vec<u8>> = vec![Vec::new()];
        while let Some(rel) = stack.pop() {
            if depth_of(&rel) >= usize::from(max_depth) {
                continue;
            }
            let mut failed = |e: &OpenError, rel: &[u8]| match read_failure(e) {
                ReadFailure::Gone => {}
                ReadFailure::Denied => denied.add(rel),
                ReadFailure::Unread => unread = unread.saturating_add(1),
            };
            let fd = match retry(|| self.open_dir_rel_inner(ri, &rel)) {
                Ok(fd) => fd,
                Err(e) => {
                    failed(&e, &rel);
                    continue;
                }
            };
            let listed = if self.faulted(FaultAt::WatchList, &rel) {
                Err(OpenError::Os(Errno::EIO))
            } else {
                retry(|| fsutil::list_dir(fd.as_fd(), self.cfg.max_dir_entries))
            };
            let (names, more) = match listed {
                Ok(l) => l,
                Err(e) => {
                    failed(&e, &rel);
                    continue;
                }
            };
            if more {
                self.gap(db, &id, "fim_dir_truncated", now)?;
            }
            for name in names {
                let st = match retry(|| fsutil::stat_at(fd.as_fd(), &name)) {
                    Ok(st) => st,
                    Err(e) => {
                        // No search permission on `rel`: `rel` is the closed folder.
                        match read_failure(&e) {
                            ReadFailure::Gone => {}
                            ReadFailure::Denied => denied.add(&rel),
                            ReadFailure::Unread => unread = unread.saturating_add(1),
                        }
                        continue;
                    }
                };
                if st.kind() == FileKind::Directory && name.as_bytes().len() < MAX_REL {
                    let child = rel_join(&rel, name.as_bytes());
                    if child.len() <= MAX_REL && self.add_watch(db, ri, &child, now)? {
                        stack.push(child);
                    }
                }
            }
        }
        // A folder closed by permission that its own watch did not find (it was opened, but
        // cannot be listed): a standing hole like any other.
        for rel in &denied.set {
            if !self.holes.contains_key(&(ri, rel.clone())) {
                crate::state::bump(db, "fim_watch_denied_unlisted", 1)?;
                self.hole(db, ri, rel, "fim_watch_unresolvable", true, now)?;
            }
        }
        crate::state::bump(db, "fim_watch_denied_unlisted_rest", denied.rest)?;
        // Whether this establishment read everything ([`crate::recovery::fim_known_broken`]):
        // known not whole until a later establishment of this root succeeds. A failure is
        // counted, a gap and a `fim_loss` latch (cause `fim_watch_unread`) once per
        // establishment and root.
        db.execute("UPDATE fim_roots SET watch_whole=?2 WHERE root_id=?1", params![id, unread == 0])?;
        if let Some(r) = self.roots.get_mut(ri) {
            r.rewatch_failures = if unread > 0 { r.rewatch_failures.saturating_add(1) } else { 0 };
            r.rewatch_ms = (unread > 0).then(|| now.saturating_add(rewatch_wait(r.rewatch_failures)));
        }
        if unread > 0 {
            crate::state::bump(db, "fim_watch_unread_reads", unread)?;
            self.gap(db, &id, "fim_watch_unread", now)?;
        }
        Ok(())
    }

    fn start(&mut self, db: &Connection, now: i64) -> Result<(), AgentError> {
        self.started = true;
        // This run's own number in the order (`state::ORDER`): coverage counts as current only
        // when written by this run's own scans (`fim_roots.coverage_run`). Taken anew at every
        // start, larger than any number already stored (also in a restored state file), so
        // nothing read from before this run counts until the root's next scan in it.
        // Read, added to and stored in one immediate transaction (a savepoint inside the
        // caller's): no other writer can take the same number between the read and the write.
        let own = db.is_autocommit();
        db.execute_batch(if own { "BEGIN IMMEDIATE" } else { "SAVEPOINT spud_run_ord" })?;
        let taken = (|| -> Result<(), AgentError> {
            let run_ord = crate::state::order_now(db)?
                .checked_add(1)
                .ok_or_else(|| crate::error::reject("sequence_overflow"))?;
            crate::state::set_sequence(db, crate::state::ORDER, u64::try_from(run_ord).unwrap_or(u64::MAX))?;
            db.execute("UPDATE fim_watch_now SET run_ord=?1, scan_root=NULL, scan_started_ms=NULL WHERE id=1", [run_ord])?;
            // Renumbered entries since this start: the mark moves up to the total.
            let total = crate::state::counter(db, DEVICE_RENUMBERED)?;
            let mark = crate::state::counter(db, DEVICE_RENUMBERED_AT_START)?;
            crate::state::bump(db, DEVICE_RENUMBERED_AT_START, total.saturating_sub(mark))?;
            Ok(())
        })();
        match taken {
            Ok(()) => db.execute_batch(if own { "COMMIT" } else { "RELEASE spud_run_ord" })?,
            Err(e) => {
                if let Err(r) =
                    db.execute_batch(if own { "ROLLBACK" } else { "ROLLBACK TO spud_run_ord; RELEASE spud_run_ord" })
                {
                    return Err(self.db_uncertain(&r.into(), "fim_run_ord_rollback_failed"));
                }
                return Err(e);
            }
        }
        // An event loss whose re-read had not finished when the sensor stopped is a loss
        // that was not followed by a completed re-read: latched now.
        let open: Option<i64> = db.query_row("SELECT open_ms FROM fim_loss_state WHERE id=1", [], |r| r.get(0))?;
        if open.is_some() {
            unrecovered(db, "fim_reread_open_at_start", None, now)?;
        }
        for r in &self.roots {
            db.execute("DELETE FROM fim_watch_holes WHERE root_id=?1", [&r.spec.id])?;
        }
        // A root this pack no longer watches: its holes and what was known about its scans
        // and watch say nothing about the watch now ([`crate::recovery::fim_known_broken`]).
        // Chosen by the roots NOT in the pack, so every such row is reached (a prefix of all
        // ids would read the same rows at every start); its history (counts, baseline) stays.
        {
            let ids: Vec<&str> = self.roots.iter().map(|r| r.spec.id.as_str()).collect();
            let not_in = if ids.is_empty() {
                "1=1".to_owned()
            } else {
                format!("root_id NOT IN ({})", (1..=ids.len()).map(|i| format!("?{i}")).collect::<Vec<_>>().join(","))
            };
            db.execute(&format!("DELETE FROM fim_watch_holes WHERE {not_in}"), params_from_iter(&ids))?;
            db.execute(
                &format!(
                    "UPDATE fim_roots SET last_scan_whole=NULL,watch_whole=NULL,last_scan_causes=NULL,
                        last_scan_content_unread=NULL,last_scan_reader_deferred=NULL WHERE {not_in}
                        AND (last_scan_whole IS NOT NULL OR watch_whole IS NOT NULL OR last_scan_causes IS NOT NULL)"
                ),
                params_from_iter(&ids),
            )?;
        }
        for r in &mut self.roots {
            db.execute(
                "INSERT OR IGNORE INTO fim_roots(root_id,path,established_ms) VALUES(?1,?2,?3)",
                params![r.spec.id, r.spec.path.to_string_lossy(), now],
            )?;
            let last: Option<i64> =
                db.query_row("SELECT last_scan_ms FROM fim_roots WHERE root_id=?1", [&r.spec.id], |row| row.get(0))?;
            r.baselined = last.is_some();
            r.start_scan = r.baselined;
            r.next_scan_ms = now;
            r.reader_baselined = db.query_row(
                "SELECT EXISTS(SELECT 1 FROM fim_root_marks WHERE root_id=?1 AND mark='reader_baselined')",
                [&r.spec.id],
                |row| row.get(0),
            )?;
        }
        // The root reader first: the roots it covers are not watched by the sensor.
        self.reader_used = self.roots.iter().any(|r| r.reader_baselined);
        self.refresh_reader(db, now, true)?;
        if !self.cfg.realtime {
            db.execute("UPDATE fim_watch_now SET realtime=NULL WHERE id=1", [])?;
            self.watches_do_not_apply(db)?;
            return Ok(());
        }
        match Inotify::init() {
            Ok(i) => {
                self.inotify = Some(i);
                db.execute("UPDATE fim_watch_now SET realtime=1 WHERE id=1", [])?;
            }
            Err(_) => {
                db.execute("UPDATE fim_watch_now SET realtime=0 WHERE id=1", [])?;
                // No watch is made in this run: what was known of the roots' watches no
                // longer applies (the unavailable watch is itself known not whole).
                self.watches_do_not_apply(db)?;
                self.gap(db, "fim-pack", "fim_realtime_unavailable", now)?;
                return Ok(());
            }
        }
        for ri in 0..self.roots.len() {
            if !self.roots.get(ri).is_some_and(|r| r.via_reader) {
                self.watch_root(db, ri, now)?;
            }
        }
        Ok(())
    }

    /// No watch is made in this run (real-time watching off, or the kernel gave none): each
    /// root's watch evidence becomes "does not apply" (null), so a failure from an earlier run
    /// cannot stand ([`crate::recovery::fim_known_broken`]).
    fn watches_do_not_apply(&self, db: &Connection) -> Result<(), AgentError> {
        for r in &self.roots {
            db.execute("UPDATE fim_roots SET watch_whole=NULL WHERE root_id=?1", [&r.spec.id])?;
        }
        Ok(())
    }

    fn mark_dirty(&mut self, db: &Connection, ri: usize, rel: Vec<u8>, now: i64) -> Result<(), AgentError> {
        // A root the reader covers is read from its state file, not from events.
        match self.roots.get_mut(ri) {
            Some(r) if r.via_reader => return Ok(()),
            Some(r) => {
                r.own_seen_ms = r.own_seen_ms.max(now);
                for d in &r.denied {
                    if rel == *d || below(&rel, d) {
                        let t = r.sub_seen.entry(d.clone()).or_insert(now);
                        *t = (*t).max(now);
                    }
                }
            }
            None => {}
        }
        if rel.len() > MAX_REL {
            let id = self.roots.get(ri).map(|r| r.spec.id.clone()).unwrap_or_default();
            return self.gap(db, &id, "fim_path_too_long", now);
        }
        let key = (ri, rel);
        if let Some(d) = self.dirty.get_mut(&key) {
            d.last = now;
            return Ok(());
        }
        if self.dirty.len() >= self.cfg.max_dirty {
            // Never drop silently: latch the loss and reconcile the root.
            if let Some(r) = self.roots.get_mut(ri) {
                r.reconcile = true;
            }
            if !self.dirty_dropped {
                self.dirty_dropped = true;
                let id = self.roots.get(ri).map(|r| r.spec.id.clone()).unwrap_or_default();
                self.event_loss(db, Some(ri), &id, "fim_dirty_overflow", now)?;
            } else if let Some(r) = self.roots.get_mut(ri) {
                // A later drop in the same step, in another root: re-read that one too.
                r.pending_loss = Some(now);
            }
            return Ok(());
        }
        self.dirty.insert(key, Dirty { first: now, last: now, ..Dirty::default() });
        Ok(())
    }

    /// Record what one event says about a path's writer, and cancel a hash in
    /// progress when the content may have changed under it.
    fn note(&mut self, key: (usize, Vec<u8>), mask: EventMask) {
        let content = mask.intersects(
            EventMask::MODIFY
                | EventMask::CLOSE_WRITE
                | EventMask::CREATE
                | EventMask::DELETE
                | EventMask::MOVED_FROM
                | EventMask::MOVED_TO,
        );
        let cancelled = if content { self.jobs.remove(&key) } else { None };
        // A hash a scan owned, cancelled: the scan still owns the outcome of that path. The
        // event's own read of it becomes the scan's; if the path is dropped before that read's
        // outcome is committed, the scan never counts it and does not end whole.
        if let Some(owner) = cancelled.as_ref().and_then(|r| r.scan) {
            self.handed_over.insert(key.clone(), owner);
        }
        let Some(d) = self.dirty.get_mut(&key) else { return };
        if let Some(run) = cancelled {
            d.attempts = d.attempts.max(run.attempts.saturating_add(1));
        }
        if mask.contains(EventMask::ISDIR) {
            return;
        }
        if mask.contains(EventMask::MODIFY) {
            (d.writing, d.wrote) = (true, true);
        }
        if mask.contains(EventMask::CREATE) {
            (d.writing, d.arrival) = (true, Arrival::Created);
        }
        if mask.contains(EventMask::CLOSE_WRITE) {
            (d.writing, d.closed) = (false, true);
        }
        if mask.contains(EventMask::MOVED_TO) {
            (d.writing, d.closed, d.arrival) = (false, true, Arrival::Renamed);
        }
        if mask.intersects(EventMask::DELETE | EventMask::MOVED_FROM) {
            (d.writing, d.removed) = (false, true);
        }
    }

    /// Whether a dirty path has settled: quiet for the debounce, or, after a
    /// write with no close, for [`PackConfig::close_wait_ms`].
    fn settled(&self, d: &Dirty, now: i64) -> bool {
        let (quiet, age) = (now.saturating_sub(d.last), now.saturating_sub(d.first));
        if d.retry_after > now {
            return false;
        }
        if d.writing {
            quiet >= self.cfg.close_wait_ms || age >= self.cfg.write_cap_ms
        } else {
            quiet >= self.cfg.debounce_ms || age >= self.cfg.debounce_ms.saturating_mul(5)
        }
    }

    /// A path created but not written: no writer is waited for when what is
    /// there now is not a regular file of one link (a hard link, a symlink, a
    /// node), since nothing writes those through the creating call.
    fn created_not_written(&self, ri: usize, rel: &[u8], d: &Dirty, now: i64) -> bool {
        if !(d.writing && !d.wrote && d.arrival == Arrival::Created && d.retry_after <= now)
            || now.saturating_sub(d.last) < self.cfg.debounce_ms
        {
            return false;
        }
        let Some(root) = self.roots.get(ri) else { return false };
        let (dir_rel, name) = rel_split(rel);
        match self.open_dir_rel(root, dir_rel) {
            Ok(fd) => match fsutil::stat_at(fd.as_fd(), OsStr::from_bytes(name)) {
                Ok(st) => st.kind() != FileKind::Regular || st.nlink != 1,
                Err(_) => true,
            },
            Err(_) => true,
        }
    }

    fn drain(&mut self, db: &Connection, now: i64) -> Result<(), AgentError> {
        let Some(mut ino) = self.inotify.take() else { return Ok(()) };
        let mut seen: Vec<(inotify::WatchDescriptor, EventMask, Option<Vec<u8>>)> = Vec::new();
        for _ in 0..16 {
            match ino.read_events(&mut self.buf) {
                Ok(events) => {
                    let mut any = false;
                    for e in events {
                        any = true;
                        if seen.len() < 4096 {
                            seen.push((e.wd.clone(), e.mask, e.name.map(|n| n.as_bytes().to_vec())));
                        } else {
                            self.overflow_pending = true;
                        }
                    }
                    if !any {
                        break;
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
                Err(_) => {
                    crate::state::bump(db, "fim_inotify_read_errors", 1)?;
                    break;
                }
            }
        }
        self.inotify = Some(ino);
        for (descriptor, mask, name) in seen {
            let wd = descriptor.get_watch_descriptor_id();
            if mask.contains(EventMask::Q_OVERFLOW) {
                self.overflow_pending = true;
                // The reader's folder may have changed too.
                self.reader_poke = self.reader_wd.is_some();
                continue;
            }
            if self.reader_wd.as_ref() == Some(&descriptor) {
                // The reader's folder: look at it in this step. Gone or moved (a reboot
                // empties /run): the watch is dropped and made again at a later look.
                if mask.intersects(EventMask::IGNORED | EventMask::UNMOUNT | EventMask::MOVE_SELF | EventMask::DELETE_SELF) {
                    if let Some(ino) = self.inotify.as_mut() {
                        let _ = ino.watches().remove(descriptor.clone());
                    }
                    self.reader_wd = None;
                    self.reader_poke = true;
                } else if name.as_deref() == Some(crate::rootwatch_format::FILE_NAME.as_bytes()) {
                    self.reader_poke = true;
                    crate::state::bump(db, "fim_reader_watch_wakes", 1)?;
                }
                // Shared with a root (an operator's extra root on this folder): that root's
                // handling below sees the same event.
                if !self.watches.contains_key(&wd) {
                    continue;
                }
            }
            if mask.intersects(EventMask::IGNORED | EventMask::UNMOUNT | EventMask::MOVE_SELF | EventMask::DELETE_SELF)
            {
                // MOVE_SELF does not remove the kernel watch. Release it too,
                // otherwise repeated renames leave untracked watches behind.
                if let Some(ino) = self.inotify.as_mut() {
                    let _ = ino.watches().remove(descriptor);
                }
                if let Some(targets) = self.watches.remove(&wd) {
                    self.generation = self.generation.saturating_add(1);
                    for t in targets {
                        if let Some(id) = self.roots.get(t.root).map(|r| r.spec.id.clone()) {
                            self.event_loss(db, Some(t.root), &id, "fim_watch_invalidated", now)?;
                        }
                    }
                }
                continue;
            }
            let targets: Vec<(usize, Vec<u8>, Option<OsString>)> = self
                .watches
                .get(&wd)
                .map(|ts| ts.iter().map(|t| (t.root, t.rel_dir.clone(), t.only_name.clone())).collect())
                .unwrap_or_default();
            for (ri, rel_dir, only) in targets {
                let rel = match &name {
                    Some(n) => {
                        if only.as_ref().is_some_and(|o| o.as_bytes() != n.as_slice()) {
                            continue;
                        }
                        if self.roots.get(ri).is_some_and(|r| r.name.is_some()) && only.is_none() {
                            continue;
                        }
                        rel_join(&rel_dir, n)
                    }
                    // An event on the watched directory itself.
                    None => {
                        if self.roots.get(ri).is_some_and(|r| r.name.is_some()) {
                            continue;
                        }
                        rel_dir.clone()
                    }
                };
                self.mark_dirty(db, ri, rel.clone(), now)?;
                self.note((ri, rel.clone()), mask);
                if mask.contains(EventMask::ISDIR) && mask.intersects(EventMask::DELETE | EventMask::MOVED_FROM) {
                    self.end_gone_holes(db, ri, &rel)?;
                }
                let new_dir = mask.contains(EventMask::ISDIR)
                    && mask.intersects(EventMask::CREATE | EventMask::MOVED_TO)
                    && self.roots.get(ri).is_some_and(|r| matches!(r.spec.kind, RootKind::Dir { .. }));
                if new_dir {
                    self.watch_new_subtree(db, ri, &rel, now)?;
                }
            }
        }
        if self.overflow_pending {
            self.overflow_pending = false;
            self.generation = self.generation.saturating_add(1);
            self.event_loss(db, None, "fim-pack", "fim_inotify_overflow", now)?;
        }
        Ok(())
    }

    /// A directory appeared: watch it (depth permitting) and queue what is
    /// already inside it, which may predate the watch.
    fn watch_new_subtree(&mut self, db: &Connection, ri: usize, rel: &[u8], now: i64) -> Result<(), AgentError> {
        let max_depth = match self.roots.get(ri).map(|r| r.spec.kind.clone()) {
            Some(RootKind::Dir { max_depth }) => usize::from(max_depth),
            _ => return Ok(()),
        };
        if depth_of(rel) > max_depth {
            return Ok(());
        }
        if depth_of(rel) < max_depth {
            self.add_watch(db, ri, rel, now)?;
        }
        // The root is read again soon (a reconciliation): it makes the watches of the folders
        // below and finds what the new folder already held; asked whatever happens below.
        if let Some(root) = self.roots.get_mut(ri) {
            root.reconcile = true;
        }
        let listed = retry(|| self.open_dir_rel_inner(ri, rel)).and_then(|fd| {
            if self.faulted(FaultAt::WatchList, rel) {
                Err(OpenError::Os(Errno::EIO))
            } else {
                retry(|| fsutil::list_dir(fd.as_fd(), self.cfg.max_dir_entries))
            }
        });
        match listed {
            Ok((names, more)) => {
                if more {
                    let id = self.roots.get(ri).map(|r| r.spec.id.clone()).unwrap_or_default();
                    self.gap(db, &id, "fim_dir_truncated", now)?;
                }
                for n in names.into_iter().take(self.cfg.max_dir_entries) {
                    let child = rel_join(rel, n.as_bytes());
                    self.mark_dirty(db, ri, child, now.saturating_sub(self.cfg.debounce_ms))?;
                }
            }
            Err(e) => match read_failure(&e) {
                // Gone again already: its removal event follows.
                ReadFailure::Gone => {}
                // Closed: a hole, as the walk would make it.
                ReadFailure::Denied => {
                    if !self.holes.contains_key(&(ri, rel.to_vec())) {
                        crate::state::bump(db, "fim_watch_denied_unlisted", 1)?;
                        self.hole(db, ri, rel, "fim_watch_unresolvable", true, now)?;
                    }
                }
                // Not read: the folders below may have no watch. Counted, the root's watch
                // known not whole until it is made again without a failure, a gap and a
                // `fim_loss` latch (cause `fim_watch_unread`); the reconciliation above makes
                // the watches again soon.
                ReadFailure::Unread => {
                    crate::state::bump(db, "fim_watch_unread_reads", 1)?;
                    let id = self.roots.get(ri).map(|r| r.spec.id.clone()).unwrap_or_default();
                    db.execute("UPDATE fim_roots SET watch_whole=0 WHERE root_id=?1", [&id])?;
                    if let Some(r) = self.roots.get_mut(ri) {
                        r.rewatch_failures = r.rewatch_failures.saturating_add(1);
                        r.rewatch_ms = Some(now.saturating_add(rewatch_wait(r.rewatch_failures)));
                    }
                    self.gap(db, &id, "fim_watch_unread", now)?;
                }
            },
        }
        Ok(())
    }

    // -------------------------------------------------------- observation

    /// Bytes a hash may read now: what is left of this step's share and of the
    /// 60-second window.
    ///
    /// Shares both ways, one formula for the step and for the minute: what a side (the scan's
    /// reads, or the events') may read now is the budget, less all bytes used in the window,
    /// less the OTHER side's guarantee that it has not used yet. While a scan is under way each
    /// side's guarantee is a quarter ([`SCAN_SHARE_DIVISOR`]); with no scan, events have
    /// everything. The minute's window moves on its own: a side's use leaves it as it expires.
    fn allowance(&mut self, now: i64) -> u64 {
        let (scan_min, events_min) = self.budget.used_by(now);
        let minute = self.cfg.hash_bytes_per_minute.saturating_sub(scan_min.saturating_add(events_min));
        if !self.scan_open {
            return self.step_left.min(minute);
        }
        let (other_step, other_min) =
            if self.for_scan { (self.step_used_events, events_min) } else { (self.step_used_scan, scan_min) };
        let step_owed = (self.cfg.hash_bytes_per_step / SCAN_SHARE_DIVISOR).saturating_sub(other_step);
        let minute_owed = (self.cfg.hash_bytes_per_minute / SCAN_SHARE_DIVISOR).saturating_sub(other_min);
        self.step_left.saturating_sub(step_owed).min(minute.saturating_sub(minute_owed))
    }

    /// What is left for either side together (no share held back).
    fn left_at_all(&mut self, now: i64) -> u64 {
        self.step_left.min(self.cfg.hash_bytes_per_minute.saturating_sub(self.budget.used(now)))
    }

    /// Whether the read now may start a hash spread over steps: no side ever holds more than
    /// three of the [`MAX_HASH_JOBS`] slots, scan under way or not, so a scan that starts always
    /// finds one free, and events always keep one.
    fn slot_free(&self) -> bool {
        let mine = self.jobs.values().filter(|j| j.scan.is_some() == self.for_scan).count();
        self.jobs.len() < MAX_HASH_JOBS && mine < MAX_HASH_JOBS - 1
    }

    /// Whether this root already has `identity` hashed under some path. A file
    /// with more than one link is hashed only then: its content hash was already
    /// sent, so another name for it discloses nothing, while a link to any other
    /// file (a key, a shadow file, something outside the root) is never hashed.
    fn known_hashed(&self, db: &Connection, root: &str, identity: (u64, u64)) -> Result<bool, AgentError> {
        let i = |v: u64| i64::try_from(v).unwrap_or(i64::MAX);
        Ok(db
            .query_row(
                "SELECT 1 FROM fim_baseline WHERE root_id=?1 AND device=?2 AND inode=?3 AND kind='file' AND hash_status='hashed' AND sha256 IS NOT NULL LIMIT 1",
                params![root, i(identity.0), i(identity.1)],
                |_| Ok(()),
            )
            .optional()?
            .is_some())
    }

    /// The first scan since start (`ctx.keep_saved`) does not read a file again whose device,
    /// inode, size, modification time and change time all equal what was saved with its
    /// hash: it keeps that hash (counted in `fim_start_hashes_kept`). Every later scan,
    /// a reconciliation, and every path the watch saw change, reads the content as before.
    ///
    /// The trade: content rewritten while the agent was stopped, with the size kept and the
    /// modification time set back, still changes the change time (which a program cannot set),
    /// so it is read; only a change that also keeps the change time (the clock set back, or a
    /// write to the raw device) is not seen at start, and is found by the next full scan, at
    /// most [`PackConfig::scan_interval_ms`] (12 hours) later.
    fn kept_hash(
        &self,
        db: &Connection,
        root: &str,
        rel: &[u8],
        stat: &Stat,
        ctx: Ctx,
    ) -> Result<Option<String>, AgentError> {
        if !ctx.keep_saved {
            return Ok(None);
        }
        let Some((old, _)) = self.baseline(db, root, rel)? else { return Ok(None) };
        let same = old.kind == FileKind::Regular
            && old.hash_status == "hashed"
            && old.stat.dev == stat.dev
            && old.stat.ino == stat.ino
            && old.stat.size == stat.size
            && old.stat.mtime_ns == stat.mtime_ns
            && old.stat.ctime_ns == stat.ctime_ns;
        Ok(old.sha256.filter(|_| same))
    }

    /// Other paths of this root whose baseline is the file `identity` (its other
    /// names). The kernel reports a new or removed link only on the name that
    /// changed, so these are looked at again for their link count.
    fn other_names(
        &self,
        db: &Connection,
        ri: usize,
        rel: &[u8],
        identity: (u64, u64),
    ) -> Result<Vec<Vec<u8>>, AgentError> {
        let Some(root) = self.roots.get(ri) else { return Ok(Vec::new()) };
        let i = |v: u64| i64::try_from(v).unwrap_or(i64::MAX);
        let mut st = db.prepare(
            "SELECT path FROM fim_baseline WHERE root_id=?1 AND device=?2 AND inode=?3 AND path<>?4 ORDER BY path LIMIT 8",
        )?;
        let rows = st.query_map(params![root.spec.id, i(identity.0), i(identity.1), rel], |r| r.get::<_, Vec<u8>>(0))?;
        Ok(rows.collect::<Result<Vec<_>, _>>()?)
    }

    fn observe(&mut self, db: &Connection, ri: usize, rel: &[u8], ctx: Ctx, now: i64) -> Result<Observed, AgentError> {
        let Some(root) = self.roots.get(ri) else { return Ok(Observed::Unresolvable) };
        if root.via_reader || self.under_covered(ri, rel) {
            return Ok(self.reader_observe(ri, rel));
        }
        let (dir_rel, name) = rel_split(rel);
        let hash_wanted = root.spec.hash && !crate::rootwatch_format::never_open(rel);
        let root_id = root.spec.id.clone();
        let parent = match retry(|| self.open_dir_rel(root, dir_rel)) {
            Ok(fd) => fd,
            // The directory chain no longer exists as directories (removed, or a
            // component became a symlink/file): the entry is gone from this root.
            Err(OpenError::Os(Errno::ENOENT | Errno::ENOTDIR | Errno::ELOOP)) => return Ok(Observed::Absent),
            Err(e) => return Ok(unreadable(&e, || self.closed_folder(root, dir_rel))),
        };
        let name_os = OsStr::from_bytes(name);
        let stat = if self.faulted(FaultAt::Observe, rel) {
            Err(OpenError::Os(Errno::EIO))
        } else if self.faulted(FaultAt::Replaced, rel) {
            Err(OpenError::Changed)
        } else if name.is_empty() {
            retry(|| fsutil::fstat_fd(parent.as_fd()))
        } else {
            retry(|| fsutil::stat_at(parent.as_fd(), name_os))
        };
        let stat = match stat {
            Ok(s) => s,
            Err(OpenError::Os(Errno::ENOENT | Errno::ENOTDIR)) => return Ok(Observed::Absent),
            // No search permission on the entry's own folder: that folder is closed.
            Err(e) => return Ok(unreadable(&e, || dir_rel.to_vec())),
        };
        let mut entry =
            Entry { kind: stat.kind(), stat, sha256: None, link_sha256: None, hash_status: "metadata_only" };
        match stat.kind() {
            FileKind::Directory => entry.hash_status = "dir",
            FileKind::Symlink => match if self.faulted(FaultAt::LinkGone, rel) {
                Err(OpenError::Os(Errno::ENOENT))
            } else {
                retry(|| fsutil::readlink_at(parent.as_fd(), name_os))
            } {
                Ok(target) => {
                    entry.link_sha256 = Some(spud_proto::digest::sha256_hex(target.as_bytes()).as_str().to_owned());
                    entry.hash_status = "link";
                }
                // Gone (or replaced) between the look and the read: gone; closed: its folder;
                // anything else: not read, never "metadata only" in silence.
                Err(e) => return Ok(unreadable(&e, || dir_rel.to_vec())),
            },
            FileKind::Regular if hash_wanted => {
                let key = (ri, rel.to_vec());
                if self.jobs.contains_key(&key) {
                    return Ok(Observed::Pending);
                }
                let permit = (stat.nlink != 1 && self.known_hashed(db, &root_id, stat.identity())?)
                    .then(|| stat.identity());
                if stat.nlink != 1 && permit != Some(stat.identity()) {
                    // More than one link to a file not hashed here before: metadata only.
                } else if stat.size > self.cfg.max_file_bytes {
                    entry.hash_status = "oversize";
                } else if let Some(sha) = self.kept_hash(db, &root_id, rel, &stat, ctx)? {
                    self.kept_hashes = self.kept_hashes.saturating_add(1);
                    entry.sha256 = Some(sha);
                    entry.hash_status = "hashed";
                } else {
                    let allowance = self.allowance(now);
                    if stat.size > allowance && (allowance == 0 || !self.slot_free()) {
                        return Ok(Observed::Deferred);
                    }
                    match self.drive(parent.as_fd(), rel, name_os, None, ctx.attempts, permit, u64::MAX, now) {
                        Drive::Done(sha, st) => {
                            entry.stat = st;
                            entry.sha256 = Some(sha);
                            entry.hash_status = "hashed";
                        }
                        Drive::Pending(job, attempts) => {
                            if !self.slot_free() {
                                return Ok(Observed::Deferred);
                            }
                            self.job_seq = self.job_seq.wrapping_add(1);
                            let seq = self.job_seq;
                            self.jobs.insert(key, Running { job, attempts, ctx, permit, scan: None, seq });
                            return Ok(Observed::Pending);
                        }
                        Drive::Unstable => entry.hash_status = "unstable",
                        Drive::Vanished => return Ok(Observed::Absent),
                        Drive::NotPermitted => {}
                        Drive::Oversize => entry.hash_status = "oversize",
                        Drive::Unreadable => entry.hash_status = "unreadable",
                    }
                }
            }
            _ => {}
        }
        Ok(Observed::Present(entry))
    }

    /// Hash `name` under `dir` (or go on with `job`) until it is done, the
    /// allowance or `cap` is spent, or it has been started
    /// [`MAX_HASH_ATTEMPTS`] times. Charges every byte read to the step and the
    /// 60-second window.
    #[allow(clippy::too_many_arguments)]
    #[allow(clippy::too_many_arguments)]
    fn drive(
        &mut self,
        dir: std::os::fd::BorrowedFd<'_>,
        rel: &[u8],
        name: &OsStr,
        mut job: Option<crate::fim_hash::HashJob>,
        mut attempts: u8,
        permit: Option<(u64, u64)>,
        cap: u64,
        now: i64,
    ) -> Drive {
        use crate::fim_hash::{HashJob, Progress};
        let mut spent = 0u64;
        loop {
            let mut j = match job.take() {
                Some(j) => j,
                None => {
                    if attempts >= MAX_HASH_ATTEMPTS {
                        return Drive::Unstable;
                    }
                    match HashJob::open(dir, name) {
                        Ok(j) => j,
                        Err(OpenError::Changed) => {
                            attempts = attempts.saturating_add(1);
                            self.restarts = self.restarts.saturating_add(1);
                            continue;
                        }
                        Err(OpenError::Os(Errno::ENOENT)) => return Drive::Vanished,
                        Err(_) => return Drive::Unreadable,
                    }
                }
            };
            if j.before().nlink != 1 && permit != Some(j.before().identity()) {
                return Drive::NotPermitted;
            }
            if j.before().size > self.cfg.max_file_bytes {
                return Drive::Oversize;
            }
            let allowance = self.allowance(now).min(cap.saturating_sub(spent));
            if allowance == 0 && j.left() > 0 {
                return Drive::Pending(j, attempts);
            }
            if self.hash_buf.is_empty() {
                self.hash_buf = vec![0u8; READ_BUFFER];
            }
            let (progress, n) = if self.faulted(FaultAt::HashRead, rel) {
                (Progress::Unreadable, 0)
            } else {
                j.feed(&mut self.hash_buf, allowance)
            };
            spent = spent.saturating_add(n);
            self.step_left = self.step_left.saturating_sub(n);
            self.budget.charge(now, n, self.for_scan);
            if self.for_scan {
                self.step_used_scan = self.step_used_scan.saturating_add(n);
            } else {
                self.step_used_events = self.step_used_events.saturating_add(n);
            }
            if let Some(hook) = self.hash_hook.as_mut() {
                hook(n);
            }
            match progress {
                Progress::More => return Drive::Pending(j, attempts),
                Progress::Unreadable => return Drive::Unreadable,
                Progress::Changed => {
                    attempts = attempts.saturating_add(1);
                    self.restarts = self.restarts.saturating_add(1);
                }
                // The name must still lead to exactly what was read (a rename onto
                // the path while it was read leaves the old file in our hands).
                Progress::Done(sha, st) => {
                    let check = if self.faulted(FaultAt::HashFinal, rel) {
                        Err(OpenError::Os(Errno::EIO))
                    } else {
                        retry(|| fsutil::stat_at(dir, name))
                    };
                    match check {
                        Ok(now_st) if now_st == st => return Drive::Done(sha, st),
                        // Something else at the name now: read again.
                        Ok(_) => {
                            attempts = attempts.saturating_add(1);
                            self.restarts = self.restarts.saturating_add(1);
                        }
                        Err(e) => match read_failure(&e) {
                            ReadFailure::Gone => return Drive::Vanished,
                            // The look failed: a read that failed, not a file that changed.
                            ReadFailure::Denied | ReadFailure::Unread => return Drive::Unreadable,
                        },
                    }
                }
            }
        }
    }

    /// Go on with the hashes in progress, reading at most `cap` bytes in all.
    /// A finished hash is judged like any observation.
    fn advance_jobs(&mut self, db: &Connection, now: i64, cap: u64, acc: &mut Acc) -> Result<(), AgentError> {
        // The oldest hash first, whoever owns it: a hash that started earlier is never kept
        // waiting by ones that started later (an event's paths keep coming; a scan's hash is
        // served in its turn).
        let mut keys: Vec<(u64, (usize, Vec<u8>))> = self.jobs.iter().map(|(k, j)| (j.seq, k.clone())).collect();
        keys.sort();
        let keys: Vec<(usize, Vec<u8>)> = keys.into_iter().map(|(_, k)| k).collect();
        let mut spent = 0u64;
        for key in keys {
            // Stop when nothing at all is left (either side's share included); a hash that finds
            // only the other side's share left waits (`drive` keeps it pending).
            let left = self.left_at_all(now);
            if acc.events() >= STEP_EVENTS || spent >= cap || left == 0 {
                break;
            }
            let Some(run) = self.jobs.remove(&key) else { continue };
            self.for_scan = run.scan.is_some();
            let (ri, rel) = (key.0, key.1.clone());
            let Some(root) = self.roots.get(ri) else { continue };
            let (dir_rel, name) = rel_split(&rel);
            let opened = self.open_dir_rel(root, dir_rel);
            let left_before = self.step_left;
            let driven = match &opened {
                Ok(fd) => {
                    self.drive(fd.as_fd(), &rel, OsStr::from_bytes(name), Some(run.job), run.attempts, run.permit, cap - spent, now)
                }
                Err(_) => Drive::Vanished,
            };
            spent = spent.saturating_add(left_before.saturating_sub(self.step_left));
            // A hash the scan owns that leaves `jobs` with a result: that result is the scan's
            // until this step's baseline transaction commits. Any error in this step from here
            // on (the look below, `conclude`, the transaction) aborts the scan like a taken
            // entry does ([`FimPack::step`]): it ends not whole and its root is due again.
            if !matches!(driven, Drive::Pending(..))
                && let Some(owner) = run.scan
                && let Some(sc) = self.scan.as_mut()
                && sc.id == owner
            {
                sc.result_now = true;
            }
            let ctx = run.ctx;
            // A content read that failed stays a read that failed: the look below has its
            // tries used up and would otherwise call the file one that kept changing.
            let failed_read = matches!(driven, Drive::Unreadable);
            let obs = match driven {
                Drive::Pending(job, attempts) => {
                    self.jobs.insert(key, Running { job, attempts, ctx, permit: run.permit, scan: run.scan, seq: run.seq });
                    continue;
                }
                Drive::Done(sha, st) => Observed::Present(Entry {
                    kind: FileKind::Regular,
                    stat: st,
                    sha256: Some(sha),
                    link_sha256: None,
                    hash_status: "hashed",
                }),
                // Anything else (kept changing, unreadable, gone, too large, a
                // new link): look again as any observation does, without reading
                // the content again.
                _ => {
                    let mut obs = self.observe(db, ri, &rel, Ctx { attempts: MAX_HASH_ATTEMPTS, ..ctx }, now)?;
                    if let Observed::Present(e) = &mut obs
                        && failed_read
                        && e.hash_status == "unstable"
                    {
                        e.hash_status = "unreadable";
                    }
                    obs
                }
            };
            // The look after the hash could not read the entry: not a settled path. One an
            // event owns stays pending and is tried again (or its loss recorded); one a scan
            // took makes that scan not whole (or, once it finished, its root's newest scan).
            match &obs {
                Observed::Unread => {
                    crate::state::bump(db, "fim_unread_paths", 1)?;
                    // The scan that owns this read learns of the failure first, whatever an
                    // event did to the path meanwhile; the event's retries come on top.
                    if run.scan.is_some() || !self.dirty.contains_key(&key) {
                        self.root_unread(db, ri, run.scan, now)?;
                    }
                    // Its own scan: not complete, `unread` (set on it just above).
                    if let Some(owner) = run.scan {
                        acc.credits.push(Credit {
                            owner,
                            rel: rel.clone(),
                            end: PathEnd::Incomplete(COVERAGE_UNREAD),
                            counted: true,
                        });
                    }
                    if self.dirty.contains_key(&key) {
                        self.event_read_failed(db, key, now)?;
                    }
                    continue;
                }
                Observed::Denied(closed) => {
                    crate::state::bump(db, "fim_denied_paths", 1)?;
                    let closed = closed.clone();
                    self.observed_closed(db, ri, &closed, now)?;
                }
                // A scan's entry whose content could not be read: that scan (or the root's
                // newest one) is not whole, as for an entry the scan read itself.
                Observed::Present(e)
                    if e.hash_status == "unreadable" && (run.scan.is_some() || !self.dirty.contains_key(&key)) =>
                {
                    self.root_content_unread(db, ri, run.scan)?;
                }
                _ => {}
            }
            acc.finished.push((key, ctx.mark));
            // Its end by the one list: for its own scan (whose causes the code
            // above set), or for a scan that owns its outcome through the events.
            let by_reader = self.roots.get(ri).is_some_and(|r| r.via_reader);
            let end = path_end_of(&obs, by_reader);
            self.conclude(db, ri, &rel, obs, ctx, now, acc)?;
            if let Some(owner) = run.scan {
                // Its own scan: `root_content_unread` above counted an unreadable content.
                acc.credits.push(Credit { owner, rel, end, counted: true });
            } else {
                self.event_ended(&(ri, rel), end, acc);
            }
        }
        self.for_scan = false;
        Ok(())
    }

    /// Judge one observation and keep its outcome. A new file takes inventory
    /// room by its root's kind ([`FimPack::room`]); `false` means an account root
    /// over its share refused it (nothing is recorded for it).
    #[allow(clippy::too_many_arguments)]
    fn conclude(
        &mut self,
        db: &Connection,
        ri: usize,
        rel: &[u8],
        obs: Observed,
        ctx: Ctx,
        now: i64,
        acc: &mut Acc,
    ) -> Result<bool, AgentError> {
        if matches!(obs, Observed::Unresolvable) {
            crate::state::bump(db, "fim_unresolvable_paths", 1)?;
        }
        if let Observed::Present(e) = &obs
            && e.hash_status == "unreadable"
        {
            acc.content_unread.insert((ri, rel.to_vec()));
        }
        if matches!(obs, Observed::Unread) {
            crate::state::bump(db, "fim_unread_paths", 1)?;
        }
        if matches!(obs, Observed::Denied(_)) {
            crate::state::bump(db, "fim_denied_paths", 1)?;
        }
        let adds = self.is_new(db, ri, rel, &obs)?;
        let mut store = true;
        if adds {
            match self.room_for(db, ri, rel, acc)? {
                Room::Free => {}
                Room::Refused => {
                    acc.inventory_full.insert(ri);
                    acc.refused = acc.refused.saturating_add(1);
                    return Ok(false);
                }
                Room::Evict(key) => {
                    if let Some(id) = self.roots.get(key.0).map(|r| r.spec.id.clone()) {
                        acc.add(&id, false);
                    }
                    acc.evicted.push(key);
                }
                Room::NotStored => store = false,
            }
        }
        if let Some(mut o) = self.judge(db, ri, rel, obs, ctx, now)? {
            if adds && o.new.is_some() {
                if store {
                    let id = self.roots.get(ri).map(|r| r.spec.id.clone()).unwrap_or_default();
                    acc.add(&id, true);
                } else {
                    acc.not_stored.push(ri);
                }
            }
            o.store = store;
            acc.outcomes.push(o);
        }
        Ok(true)
    }

    /// [`FimPack::room`] for the new path `rel`. A system root with no free room
    /// makes room, or records the file without keeping it, only when the
    /// directory holding the file is the system's own
    /// ([`FimPack::holder_is_the_systems`]); otherwise the file is refused like
    /// one in an account root over its share. A root is called a system root by
    /// its place in the table, and an operator's extra root can still hold a
    /// directory an ordinary account writes: without this, that account could
    /// have a record sent for every file it creates once the inventory is full.
    fn room_for(&self, db: &Connection, ri: usize, rel: &[u8], acc: &Acc) -> Result<Room, AgentError> {
        let room = self.room(db, ri, acc)?;
        if matches!(room, Room::Evict(_) | Room::NotStored) && !self.holder_is_the_systems(ri, rel) {
            return Ok(Room::Refused);
        }
        Ok(room)
    }

    /// The directory holding `rel` is owned by [`PackConfig::system_owner`], not
    /// writable by others, and writable by its group only when that group is
    /// root's. A directory that cannot be opened and read is not the system's.
    fn holder_is_the_systems(&self, ri: usize, rel: &[u8]) -> bool {
        let Some(root) = self.roots.get(ri) else { return false };
        let (dir_rel, _) = rel_split(rel);
        let st = if root.via_reader {
            // The reader's own record of that folder (a file root's folder is not listed).
            match self.reader_observe(ri, dir_rel) {
                Observed::Present(e) if e.kind == FileKind::Directory => e.stat,
                _ => return false,
            }
        } else {
            let Ok(fd) = self.open_dir_rel(root, dir_rel) else { return false };
            let Ok(st) = fsutil::fstat_fd(fd.as_fd()) else { return false };
            st
        };
        st.uid == self.cfg.system_owner && st.mode & 0o002 == 0 && (st.mode & 0o020 == 0 || st.gid == 0)
    }

    /// Room for one more inventory entry in root `ri`.
    ///
    /// An account root takes room only while it holds fewer than its own share,
    /// all account roots together fewer than theirs, and the inventory is not
    /// full. A system root takes any free room; when there is none, the newest
    /// account entry beyond its share gives way; when there is none of those
    /// either, its file is recorded and not kept.
    fn room(&self, db: &Connection, ri: usize, acc: &Acc) -> Result<Room, AgentError> {
        let Some(root) = self.roots.get(ri) else { return Ok(Room::Refused) };
        let free = acc.total() < self.cfg.max_entries;
        if root.spec.account {
            let accounts: usize = self.roots.iter().filter(|r| r.spec.account).map(|r| acc.of(&r.spec.id)).sum();
            let fits = acc.of(&root.spec.id) < self.cfg.account_root_entries() && accounts < self.cfg.account_entries();
            return Ok(if fits && free { Room::Free } else { Room::Refused });
        }
        if free {
            return Ok(Room::Free);
        }
        Ok(self.beyond_share(db, acc)?.map_or(Room::NotStored, Room::Evict))
    }

    /// The newest entry of the account root furthest beyond its share, or (all
    /// within their own share but together beyond theirs) of the largest
    /// account root; `None` when every account entry is within its share.
    fn beyond_share(&self, db: &Connection, acc: &Acc) -> Result<Option<PathKey>, AgentError> {
        let per_root = self.cfg.account_root_entries();
        let accounts: Vec<(usize, usize)> = self
            .roots
            .iter()
            .enumerate()
            .filter(|(_, r)| r.spec.account)
            .map(|(i, r)| (i, acc.of(&r.spec.id)))
            .collect();
        let together: usize = accounts.iter().map(|(_, n)| n).sum();
        let pick = accounts
            .iter()
            .filter(|(_, n)| *n > per_root)
            .max_by_key(|(i, n)| (*n, std::cmp::Reverse(*i)))
            .or_else(|| {
                (together > self.cfg.account_entries())
                    .then(|| accounts.iter().filter(|(_, n)| *n > 0).max_by_key(|(i, n)| (*n, std::cmp::Reverse(*i))))
                    .flatten()
            });
        let Some(&(ri, _)) = pick else { return Ok(None) };
        let id = self.roots.get(ri).map(|r| r.spec.id.clone()).unwrap_or_default();
        let mut st = db
            .prepare("SELECT path FROM fim_baseline WHERE root_id=?1 ORDER BY updated_ms DESC, path DESC LIMIT 4097")?;
        let rows = st.query_map([&id], |r| r.get::<_, Vec<u8>>(0))?;
        for row in rows {
            let key = (ri, row?);
            // Not one already giving way, nor one this step has a record for.
            if !acc.evicted.contains(&key) && !acc.outcomes.iter().any(|o| o.root == key.0 && o.rel == key.1) {
                return Ok(Some(key));
            }
        }
        Ok(None)
    }

    /// A path not in the inventory that will be refused for want of room (an
    /// account root over its share, or a full inventory and a directory that is
    /// not the system's own): it is refused before it is read or hashed.
    fn refused_early(&self, db: &Connection, ri: usize, rel: &[u8], acc: &Acc) -> Result<bool, AgentError> {
        let Some(root) = self.roots.get(ri) else { return Ok(false) };
        // A system root with free room refuses nothing: no lookup is needed.
        if !root.spec.account && acc.total() < self.cfg.max_entries {
            return Ok(false);
        }
        if self.baseline(db, &root.spec.id, rel)?.is_some() {
            return Ok(false);
        }
        Ok(matches!(self.room_for(db, ri, rel, acc)?, Room::Refused))
    }

    fn baseline(&self, db: &Connection, root: &str, rel: &[u8]) -> Result<Option<(Entry, i64)>, AgentError> {
        let row = db
            .query_row(
                "SELECT kind,device,inode,mode,uid,gid,nlink,size,mtime_ns,ctime_ns,sha256,hash_status,link_sha256,version FROM fim_baseline WHERE root_id=?1 AND path=?2",
                params![root, rel],
                |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, i64>(1)?,
                        r.get::<_, i64>(2)?,
                        r.get::<_, i64>(3)?,
                        r.get::<_, i64>(4)?,
                        r.get::<_, i64>(5)?,
                        r.get::<_, i64>(6)?,
                        r.get::<_, i64>(7)?,
                        r.get::<_, i64>(8)?,
                        r.get::<_, i64>(9)?,
                        r.get::<_, Option<String>>(10)?,
                        r.get::<_, String>(11)?,
                        r.get::<_, Option<String>>(12)?,
                        r.get::<_, i64>(13)?,
                    ))
                },
            )
            .optional()?;
        let Some((kind, dev, ino, mode, uid, gid, nlink, size, mtime, ctime, sha, status, link, version)) = row else {
            return Ok(None);
        };
        let u = |v: i64| u64::try_from(v).unwrap_or(0);
        let status: &'static str = match status.as_str() {
            "hashed" => "hashed",
            "dir" => "dir",
            "link" => "link",
            "oversize" => "oversize",
            "unstable" => "unstable",
            "deferred" => "deferred",
            "unreadable" => "unreadable",
            "target_hashed" => "target_hashed",
            _ => "metadata_only",
        };
        Ok(Some((
            Entry {
                kind: FileKind::parse(&kind).unwrap_or(FileKind::Other),
                stat: Stat {
                    dev: u(dev),
                    ino: u(ino),
                    mode: u32::try_from(mode).unwrap_or(0),
                    nlink: u(nlink),
                    uid: u32::try_from(uid).unwrap_or(0),
                    gid: u32::try_from(gid).unwrap_or(0),
                    size: u(size),
                    mtime_ns: mtime,
                    ctime_ns: ctime,
                },
                sha256: sha,
                link_sha256: link,
                hash_status: status,
            },
            version,
        )))
    }

    fn entry_value(e: &Entry) -> Value {
        let mut m = Map::new();
        m.insert("kind".into(), Value::from(e.kind.as_str()));
        m.insert("mode".into(), Value::from(e.stat.mode));
        m.insert("uid".into(), Value::from(e.stat.uid));
        m.insert("gid".into(), Value::from(e.stat.gid));
        m.insert("device".into(), uint(e.stat.dev));
        m.insert("inode".into(), uint(e.stat.ino));
        m.insert("nlink".into(), uint(e.stat.nlink));
        m.insert("size".into(), uint(e.stat.size));
        m.insert("mtime_ns".into(), int(e.stat.mtime_ns));
        m.insert("ctime_ns".into(), int(e.stat.ctime_ns));
        m.insert("sha256".into(), e.sha256.as_deref().map_or(Value::Null, Value::from));
        m.insert("link_sha256".into(), e.link_sha256.as_deref().map_or(Value::Null, Value::from));
        m.insert("hash_status".into(), Value::from(e.hash_status));
        m.insert("special_mode".into(), Value::Bool(e.stat.mode & 0o7000 != 0));
        Value::Object(m)
    }

    /// Compare an observation with the baseline and build the evidence.
    fn judge(
        &self,
        db: &Connection,
        ri: usize,
        rel: &[u8],
        obs: Observed,
        ctx: Ctx,
        now: i64,
    ) -> Result<Option<Outcome>, AgentError> {
        let Some(root) = self.roots.get(ri) else { return Ok(None) };
        let id = root.spec.id.as_str();
        // The first full read of a root through the reader: what the sensor could not see
        // before is a first baseline entry, not a creation.
        let by_reader = root.via_reader || self.under_covered(ri, rel);
        let first_by_reader = by_reader && !root.reader_baselined;
        let old = self.baseline(db, id, rel)?;
        let (new, state) = match obs {
            Observed::Present(mut e) => {
                e.stat.dev = (self.device_view)(e.stat.dev);
                (Some(e), "present")
            }
            Observed::Absent => (None, "absent"),
            Observed::Unresolvable
            | Observed::Unread
            | Observed::Denied(_)
            | Observed::Deferred
            | Observed::Pending => return Ok(None),
        };
        let unlinked_and_recreated = ctx.removed && matches!(ctx.arrival, Arrival::Created);
        let (change, changed): (&'static str, Vec<&'static str>) = match (&old, &new) {
            (None, None) => return Ok(None),
            (None, Some(n)) => {
                let label = if !root.baselined || first_by_reader {
                    "baseline"
                } else if n.hash_status == "unstable" {
                    "unstable"
                } else {
                    "created"
                };
                (label, Vec::new())
            }
            (Some(_), None) => ("deleted", Vec::new()),
            // Knowing less of a file than the baseline does is not a change: the same
            // metadata (identity, links, mode, owner, size, both times) with no hash now
            // (unreadable, not hashed, a link not followed) where the baseline has one.
            // This is what a root that moves between the reader and the sensor's own reads
            // looks like; the change time a program cannot set says the content is the same.
            (Some((o, _)), Some(n))
                if !unlinked_and_recreated
                    && n.sha256.is_none()
                    && o.sha256.is_some()
                    && o.kind == n.kind
                    && o.stat == n.stat
                    && o.link_sha256 == n.link_sha256
                    && matches!(n.hash_status, "unreadable" | "metadata_only" | "link" | "deferred") =>
            {
                crate::state::bump(db, "fim_hash_kept_unread", 1)?;
                return Ok(None);
            }
            (Some((o, _)), Some(n)) => {
                let mut c = Vec::new();
                if o.kind != n.kind {
                    c.push("kind");
                }
                // The inode number, and the device number only when either side is an anonymous
                // device: a block filesystem that comes back under another device number after
                // a restart has replaced nothing ([`real_block_device`]).
                // An unlink followed immediately by a create on ext4/tmpfs can reuse the exact
                // same inode number; inotify (`ctx.removed && Arrival::Created`) proves the path
                // was replaced even when `o.stat.ino == n.stat.ino`.
                let same_inode = o.stat.ino == n.stat.ino && same_device_or_renumbered(o.stat.dev, n.stat.dev);
                let same_object = !unlinked_and_recreated && same_inode;
                if !same_inode {
                    c.push("inode");
                }
                let renumbered = same_inode && o.stat.dev != n.stat.dev;
                if o.stat.nlink != n.stat.nlink {
                    c.push("nlink");
                }
                if o.stat.perm() != n.stat.perm() || (o.stat.mode & 0o170000) != (n.stat.mode & 0o170000) {
                    c.push("mode");
                }
                if (o.stat.uid, o.stat.gid) != (n.stat.uid, n.stat.gid) {
                    c.push("owner");
                }
                if o.stat.size != n.stat.size {
                    c.push("size");
                }
                // Under another device number the times are what tells the same object from
                // another one with the same inode number: named (on the same device number a
                // change of times alone stays the quiet `fim_time_only_changes` below).
                if renumbered && o.stat.mtime_ns != n.stat.mtime_ns {
                    c.push("mtime");
                }
                if renumbered && o.stat.ctime_ns != n.stat.ctime_ns {
                    c.push("ctime");
                }
                if o.link_sha256 != n.link_sha256 {
                    c.push("link");
                }
                // An unknown hash (unstable/unreadable/metadata-only) is not a content
                // change; nor is a first hash of a file whose metadata did not change
                // (a file too large for an older agent, or a hash that failed before).
                if let Some(nh) = &n.sha256 {
                    let differs = match &o.sha256 {
                        Some(oh) => oh != nh,
                        None => {
                            o.stat.mutation_triple() != n.stat.mutation_triple() || !same_object
                        }
                    };
                    if differs {
                        c.push("content");
                    }
                }
                if n.sha256.is_none()
                    && n.kind == FileKind::Regular
                    && o.stat.mutation_triple() != n.stat.mutation_triple()
                {
                    c.push("content_unverified");
                }
                if o.hash_status != n.hash_status && c.is_empty() {
                    c.push("hash_status");
                }
                if c.is_empty() && !unlinked_and_recreated {
                    if o.stat.mutation_triple() == n.stat.mutation_triple() && o == n {
                        return Ok(None);
                    }
                    // The device number alone moved (the same inode number, both times and
                    // everything else as stored): no change. Stored under the new number so
                    // the next scan compares against it, and counted.
                    let same_but_device = Stat { dev: n.stat.dev, ..o.stat } == n.stat;
                    if renumbered
                        && same_but_device
                        && o.kind == n.kind
                        && o.sha256 == n.sha256
                        && o.link_sha256 == n.link_sha256
                        && o.hash_status == n.hash_status
                    {
                        crate::state::bump(db, DEVICE_RENUMBERED, 1)?;
                        return Ok(Some(Outcome {
                            root: ri,
                            rel: rel.to_vec(),
                            new,
                            event: None,
                            delete: false,
                            removal: None,
                            replaced_removal: false,
                            links: None,
                            store: true,
                        }));
                    }
                    // Times only: rewrite with identical content and metadata.
                    crate::state::bump(db, "fim_time_only_changes", 1)?;
                    return Ok(Some(Outcome {
                        root: ri,
                        rel: rel.to_vec(),
                        new,
                        event: None,
                        delete: false,
                        removal: None,
                        replaced_removal: false,
                        links: None,
                        store: true,
                    }));
                }
                let label = if c.contains(&"kind") {
                    "type_changed"
                } else if c.contains(&"inode") || unlinked_and_recreated {
                    "replaced"
                } else if n.hash_status == "unstable" {
                    "unstable"
                } else if c.iter().any(|x| matches!(*x, "content" | "size" | "content_unverified" | "link")) {
                    "modified"
                } else {
                    "metadata"
                };
                (label, c)
            }
        };
        // What replaced the file, when the watch saw it happen.
        let removal = self.removals.get(&(ri, rel.to_vec())).filter(|r| now.saturating_sub(r.at) <= self.cfg.replace_window_ms);
        let replaces = match (&old, &new) {
            (Some((o, _)), Some(n))
                if o.stat.ino != n.stat.ino
                    || !same_device_or_renumbered(o.stat.dev, n.stat.dev)
                    || unlinked_and_recreated =>
            {
                let how = match (ctx.arrival, ctx.removed) {
                    (Arrival::Renamed, _) => Some("rename"),
                    (Arrival::Created, true) => Some("remove_then_add"),
                    _ => None,
                };
                how.map(|h| (h, o.sha256.clone(), o.stat.ino, None))
            }
            (None, Some(_)) => removal.map(|r| ("remove_then_add", r.sha256.clone(), r.inode, Some(r.at))),
            _ => None,
        };
        let replaced_removal = old.is_none() && replaces.is_some();
        let replaces_value = replaces.map_or(Value::Null, |(how, sha, inode, at)| {
            let mut m = Map::new();
            m.insert("how".into(), Value::from(how));
            m.insert("sha256".into(), sha.as_deref().map_or(Value::Null, Value::from));
            m.insert("inode".into(), uint(inode));
            m.insert("removed_ms".into(), at.map_or(Value::Null, int));
            Value::Object(m)
        });
        // A first hash of an unchanged file: kept as evidence, not an alert.
        let filled = changed == ["hash_status"]
            && old.as_ref().is_some_and(|(o, _)| o.sha256.is_none())
            && new.as_ref().is_some_and(|n| n.sha256.is_some());
        let version = old.as_ref().map_or(1, |(_, v)| v.saturating_add(1));
        let mut data = Map::new();
        data.insert("kind".into(), Value::from("fim_extended"));
        data.insert("root_id".into(), Value::from(id));
        data.insert("group".into(), Value::from(root.spec.group));
        data.insert("path".into(), BytesField::new(if rel.is_empty() { b"." } else { rel }, 240).to_value());
        // The absolute watched root the relative `path` is under (for a file
        // root, the file itself).
        data.insert(
            "root_path".into(),
            Value::from(crate::event::bounded_text(&root.spec.path.to_string_lossy(), 512).0),
        );
        data.insert("state".into(), Value::from(state));
        data.insert("change".into(), Value::from(change));
        data.insert("changed".into(), Value::Array(changed.iter().map(|c| Value::from(*c)).collect()));
        data.insert("old".into(), old.as_ref().map_or(Value::Null, |(o, _)| Self::entry_value(o)));
        data.insert("new".into(), new.as_ref().map_or(Value::Null, Self::entry_value));
        data.insert("version".into(), Value::from(version));
        let initial = (!root.baselined || first_by_reader) && old.is_none();
        data.insert("initial_baseline".into(), Value::Bool(initial));
        data.insert("policy_digest".into(), Value::from(self.cfg.policy_digest.as_str()));
        data.insert("attribution".into(), Value::from("none"));
        data.insert("content_collected".into(), Value::Bool(false));
        data.insert("settled".into(), Value::from(ctx.settled));
        data.insert("replaces".into(), replaces_value);
        if by_reader {
            // Read by the root reader (`spud-rootwatch`), not by the sensor itself.
            data.insert("observed_by".into(), Value::from("root_reader"));
            let text = self.reader_root(ri).and_then(|r| r.entries.get(rel)).and_then(|e| e.link_text.as_deref());
            if let Some(t) = text {
                data.insert("link_target".into(), BytesField::new(t, crate::rootwatch_format::MAX_LINK_TEXT).to_value());
            }
        }
        self.package_fields(db, ri, rel, old.as_ref().map(|(o, _)| o), new.as_ref(), &mut data)?;
        let route = if self.detect && !initial && !filled { Route::Alert } else { Route::RetainOnly };
        let event = AgentEvent::build(Source::Fim, route, now, data)?;
        let delete = state == "absent";
        let removal = if delete {
            old.as_ref().map(|(o, _)| Removal { sha256: o.sha256.clone(), inode: o.stat.ino, at: now })
        } else {
            None
        };
        let links = match (&old, &new) {
            (None, Some(n)) if n.kind == FileKind::Regular && n.stat.nlink > 1 => Some(n.stat.identity()),
            (Some((o, _)), None) if o.kind == FileKind::Regular && o.stat.nlink > 1 => Some(o.stat.identity()),
            _ => None,
        };
        Ok(Some(Outcome {
            root: ri,
            rel: rel.to_vec(),
            new,
            event: Some(event),
            delete,
            removal,
            replaced_removal,
            links,
            store: true,
        }))
    }

    /// One bounded step of the package index, its counters, and its row for the health
    /// record (written when it changes).
    fn step_packages(&mut self, db: &Connection, now: i64) -> Result<(), AgentError> {
        let Some(p) = self.packages.as_mut() else { return Ok(()) };
        let notes = p.step(now);
        for (name, n) in [
            ("package_index_builds", notes.builds_started),
            ("package_index_built", notes.builds_done),
            ("package_index_partial", notes.builds_partial),
            ("package_index_refused", notes.refused),
            ("package_index_read_bytes", notes.bytes_read),
        ] {
            if n > 0 {
                crate::state::bump(db, name, n)?;
            }
        }
        let (entries, bytes, complete, fresh) = p.summary();
        let state = p.state();
        let now_saved = (state.as_str(), entries, bytes, complete, fresh);
        if self.packages_saved != Some(now_saved) {
            let code = match state {
                crate::package_owner::IndexState::Refused(c) => Some(c),
                _ => None,
            };
            db.execute(
                "INSERT INTO package_index_state VALUES(1,?1,?2,?3,?4,?5,?6,?7) ON CONFLICT(id) DO UPDATE SET
                 state=excluded.state,code=excluded.code,entries=excluded.entries,bytes=excluded.bytes,
                 complete=excluded.complete,fresh=excluded.fresh,updated_ms=excluded.updated_ms",
                params![state.as_str(), code, entries as i64, bytes as i64, complete, fresh, now],
            )?;
            self.packages_saved = Some(now_saved);
        }
        Ok(())
    }

    /// The package fields of a record of a regular file, on a dpkg machine
    /// (`docs/PACKAGE-ACTIVITY.md`): `owner_package` (and `owner_package_count` when more
    /// than one package lists the path), `matches_package` (`true`, `false` or `"unknown"`,
    /// for a file that is there) and `package_check` (why). Nothing on another machine.
    fn package_fields(
        &self,
        db: &Connection,
        ri: usize,
        rel: &[u8],
        old: Option<&Entry>,
        new: Option<&Entry>,
        data: &mut Map,
    ) -> Result<(), AgentError> {
        use crate::package_owner::Lookup;
        let Some(packages) = self.packages.as_ref() else { return Ok(()) };
        let Some(root) = self.roots.get(ri) else { return Ok(()) };
        // Regular files only: a folder or a link has no checksum, and many packages list a folder.
        let regular = |e: Option<&Entry>| e.is_some_and(|e| e.kind == FileKind::Regular);
        if !(regular(new) || (new.is_none() && regular(old))) {
            return Ok(());
        }
        let mut abs = root.dir.as_os_str().as_bytes().to_vec();
        if !rel.is_empty() {
            abs.push(b'/');
            abs.extend_from_slice(rel);
        }
        let (owners, md5, obsolete, fresh, complete) = match packages.lookup(&abs) {
            Lookup::NotDpkg => return Ok(()),
            Lookup::Unknown(code) => {
                data.insert("owner_package".into(), Value::Null);
                if new.is_some() {
                    data.insert("matches_package".into(), Value::from("unknown"));
                }
                data.insert("package_check".into(), Value::from(code));
                return Ok(());
            }
            Lookup::Found { owners, md5, obsolete, fresh, complete, .. } => (owners, md5, obsolete, fresh, complete),
        };
        data.insert("owner_package".into(), owners.first().map_or(Value::Null, |o| Value::from(o.as_str())));
        if owners.len() > 1 {
            data.insert("owner_package_count".into(), Value::from(owners.len()));
        }
        let Some(n) = new else {
            data.insert("package_check".into(), Value::from(if owners.is_empty() { "not_listed" } else { "removed" }));
            return Ok(());
        };
        let (matches, check): (Value, &'static str) = if owners.is_empty() {
            (Value::from("unknown"), if complete { "not_listed" } else { "index_partial" })
        } else if obsolete {
            (Value::from("unknown"), "obsolete_conffile")
        } else if md5.is_none() {
            // Listed, but dpkg records no checksum (a file a maintainer script made, or one
            // left out of its package's checksums).
            (Value::from("unknown"), "no_checksum")
        } else if root.via_reader
            || !root.spec.hash
            || n.sha256.is_none()
            || crate::rootwatch_format::never_open(rel)
        {
            // Never compared for a file the sensor may not hash itself.
            (Value::from("unknown"), "not_hashed")
        } else if n.stat.size > MAX_PACKAGE_COMPARE_BYTES {
            (Value::from("unknown"), "too_large")
        } else if n.stat.size > self.compare_left.get() {
            crate::state::bump(db, "fim_package_compare_deferred", 1)?;
            (Value::from("unknown"), "budget")
        } else {
            match (self.compare(root, rel, n), md5) {
                (Some(sum), Some(want)) if sum == want => (Value::Bool(true), "compared"),
                // A difference against a stale index may be a newer packaged version.
                (Some(_), Some(_)) if fresh => (Value::Bool(false), "compared"),
                (Some(_), _) => (Value::from("unknown"), "index_stale"),
                (None, _) => (Value::from("unknown"), "changed"),
            }
        };
        data.insert("matches_package".into(), matches);
        data.insert("package_check".into(), Value::from(check));
        Ok(())
    }

    /// The MD5 of the file at `rel`, from one bounded read whose SHA-256 must equal the
    /// record's (so the MD5 is of the content the record describes); `None` when the file
    /// cannot be read, changed, or is not what the record says.
    fn compare(&self, root: &Root, rel: &[u8], n: &Entry) -> Option<[u8; 16]> {
        let (dir_rel, name) = rel_split(rel);
        let dir = self.open_dir_rel(root, dir_rel).ok()?;
        let name = if rel.is_empty() { root.name.clone()? } else { OsStr::from_bytes(name).to_os_string() };
        let (mut file, st) = fsutil::open_regular_at(dir.as_fd(), &name).ok()?;
        if st.identity() != n.stat.identity() || st.size != n.stat.size || st.size > MAX_PACKAGE_COMPARE_BYTES {
            return None;
        }
        let mut sha = spud_proto::digest::Sha256Hasher::new();
        let mut md5 = crate::md5sum::Md5::new();
        let mut buf = [0u8; 8192];
        let mut read = 0u64;
        loop {
            let got = std::io::Read::read(&mut file, &mut buf).ok()?;
            if got == 0 {
                break;
            }
            let chunk = buf.get(..got)?;
            read = read.saturating_add(got as u64);
            if read > st.size {
                return None;
            }
            sha.update(chunk);
            md5.update(chunk);
        }
        self.compared.set(self.compared.get().saturating_add(read));
        self.compare_left.set(self.compare_left.get().saturating_sub(read));
        (read == st.size && n.sha256.as_deref() == Some(sha.finish().as_str())).then(|| md5.finish())
    }

    fn is_new(&self, db: &Connection, ri: usize, rel: &[u8], obs: &Observed) -> Result<bool, AgentError> {
        if !matches!(obs, Observed::Present(_)) {
            return Ok(false);
        }
        let id = self.roots.get(ri).map(|r| r.spec.id.as_str()).unwrap_or_default();
        Ok(self.baseline(db, id, rel)?.is_none())
    }

    fn apply(&self, db: &Connection, out: &Outcome, now: i64) -> Result<(), AgentError> {
        let Some(root) = self.roots.get(out.root) else { return Ok(()) };
        let id = root.spec.id.as_str();
        if out.delete {
            db.execute("DELETE FROM fim_baseline WHERE root_id=?1 AND path=?2", params![id, out.rel])?;
            return Ok(());
        }
        let Some(e) = &out.new else { return Ok(()) };
        if !out.store {
            return Ok(());
        }
        let version: i64 = db
            .query_row("SELECT version FROM fim_baseline WHERE root_id=?1 AND path=?2", params![id, out.rel], |r| {
                r.get(0)
            })
            .optional()?
            .unwrap_or(0i64)
            .saturating_add(i64::from(out.event.is_some()));
        let i = |v: u64| i64::try_from(v).unwrap_or(i64::MAX);
        db.execute(
            "INSERT OR REPLACE INTO fim_baseline(root_id,path,kind,device,inode,mode,uid,gid,nlink,size,mtime_ns,ctime_ns,sha256,hash_status,link_sha256,version,policy_digest,updated_ms) VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,?16,?17,?18)",
            params![
                id,
                out.rel,
                e.kind.as_str(),
                i(e.stat.dev),
                i(e.stat.ino),
                e.stat.mode,
                e.stat.uid,
                e.stat.gid,
                i(e.stat.nlink),
                i(e.stat.size),
                e.stat.mtime_ns,
                e.stat.ctime_ns,
                e.sha256,
                e.hash_status,
                e.link_sha256,
                version.max(1),
                self.cfg.policy_digest,
                now
            ],
        )?;
        Ok(())
    }

    // --------------------------------------------------------------- scans

    /// Bounded no-follow enumeration of a root: entries (files, links, other
    /// and directories) in sorted order, never crossing excluded filesystems.
    ///
    /// Nothing it cannot read is passed over in silence ([`Listing`]): an entry that is gone
    /// when the walk reaches it (or was replaced under it: a link or a file now, another
    /// inode) is simply not there; a folder closed by permission is a hole, and one that is
    /// not listed as a hole yet is returned to be made one; any other failure to open or list
    /// a folder, or to read an entry's metadata, is counted in `unread`.
    fn enumerate(&self, ri: usize, limit: usize) -> Listing {
        let Some(root) = self.roots.get(ri) else { return Listing::default() };
        if root.via_reader {
            let (list, truncated) = self.reader_enumerate(ri, limit);
            return Listing { list, truncated, ..Listing::default() };
        }
        let mut out = Vec::new();
        let mut truncated = false;
        let mut unread = 0u32;
        let mut denied = Denied::default();
        let known = |rel: &[u8]| root.denied.contains(rel) || self.holes.contains_key(&(ri, rel.to_vec()));
        // What a failure to read `rel` (a folder, or an entry of the folder `rel`) means.
        let mut failed = |e: &OpenError, rel: &[u8], denied: &mut Denied| match read_failure(e) {
            ReadFailure::Gone => {}
            ReadFailure::Denied => {
                if !known(rel) {
                    denied.add(rel);
                }
            }
            ReadFailure::Unread => unread = unread.saturating_add(1),
        };
        match &root.spec.kind {
            RootKind::File => {
                match retry(|| self.open_dir_rel(root, b"")) {
                    Err(e) => failed(&e, b"", &mut denied),
                    Ok(parent) => {
                        if let Some(name) = &root.name {
                            match retry(|| fsutil::stat_at(parent.as_fd(), name)) {
                                Ok(_) => out.push(name.as_bytes().to_vec()),
                                Err(e) => failed(&e, b"", &mut denied),
                            }
                        }
                    }
                }
            }
            RootKind::Dir { max_depth } => {
                let mut queue: VecDeque<Vec<u8>> = VecDeque::from([Vec::new()]);
                while let Some(rel) = queue.pop_front() {
                    let fd = match retry(|| self.open_dir_rel(root, &rel)) {
                        Ok(fd) => fd,
                        Err(e) => {
                            failed(&e, &rel, &mut denied);
                            continue;
                        }
                    };
                    if fsutil::fs_type(fd.as_fd()).is_ok_and(fsutil::fs_excluded) {
                        continue;
                    }
                    if out.len() >= limit {
                        truncated = true;
                        break;
                    }
                    out.push(rel.clone());
                    if depth_of(&rel) >= usize::from(*max_depth) {
                        continue;
                    }
                    let listed = if self.faulted(FaultAt::ScanList, &rel) {
                        Err(OpenError::Os(Errno::EIO))
                    } else {
                        retry(|| fsutil::list_dir(fd.as_fd(), self.cfg.max_dir_entries))
                    };
                    let (names, more) = match listed {
                        Ok(l) => l,
                        Err(e) => {
                            failed(&e, &rel, &mut denied);
                            continue;
                        }
                    };
                    truncated |= more;
                    for name in names {
                        let child = rel_join(&rel, name.as_bytes());
                        if child.len() > MAX_REL {
                            truncated = true;
                            continue;
                        }
                        match retry(|| fsutil::stat_at(fd.as_fd(), &name)).map(|s| s.kind()) {
                            Ok(FileKind::Directory) => {
                                truncated |= !queue_scan_child(&mut queue, child, out.len(), limit);
                            }
                            Ok(_) => {
                                if out.len() >= limit {
                                    truncated = true;
                                    break;
                                }
                                out.push(child);
                            }
                            // No search permission on `rel`: `rel` is the closed folder.
                            Err(e) => failed(&e, &rel, &mut denied),
                        }
                    }
                }
            }
        }
        // The entries below the folders the reader covers: this account could not list them.
        if !root.covered.is_empty()
            && let Some(view) = self.reader_root(ri)
        {
            let have: BTreeSet<Vec<u8>> = out.iter().cloned().collect();
            for rel in view.entries.keys().filter(|rel| root.covered.iter().any(|d| below(rel, d))) {
                if have.contains(rel) {
                    continue;
                }
                if out.len() >= limit {
                    truncated = true;
                    break;
                }
                out.push(rel.clone());
            }
        }
        Listing { list: out, truncated, unread, denied: denied.set, denied_rest: denied.rest }
    }

    fn start_scan(&mut self, db: &Connection, now: i64) -> Result<(), AgentError> {
        let reread_due = |r: &Root| {
            r.reread_asked && r.reread_ran_ms.is_none_or(|t| now >= t.saturating_add(EVENT_UNREAD_RESCAN_MS))
        };
        // Which root is scanned next: a scheduled scan overdue by more than SCAN_OVERDUE_MS goes
        // first (the longest overdue first), so re-reads that keep being asked for one root
        // cannot hold another root's scan back for ever; then re-reads after lost events
        // (reconciliations, requested re-reads); then the scheduled scans, the oldest first.
        let class = |r: &Root| {
            if now >= r.next_scan_ms.saturating_add(SCAN_OVERDUE_MS) {
                0
            } else if r.reconcile || reread_due(r) {
                1
            } else {
                2
            }
        };
        let pick = self
            .roots
            .iter()
            .enumerate()
            .filter(|(_, r)| r.reconcile || reread_due(r) || now >= r.next_scan_ms)
            .min_by_key(|(_, r)| (class(r), r.next_scan_ms))
            .map(|(i, _)| i);
        let Some(ri) = pick else { return Ok(()) };
        // Any scan of the root that starts now answers a pending request (it reads the root
        // after the lost paths gave up); the window counts from here.
        if let Some(r) = self.roots.get_mut(ri)
            && r.reread_asked
        {
            r.reread_asked = false;
            r.reread_ran_ms = Some(now);
            crate::state::bump(db, "fim_event_rereads", 1)?;
        }
        let started_ord = crate::state::order_now(db)?;
        // Which root's scan is open and since when, for the rich record (`fim_scan_open`).
        if let Some(r) = self.roots.get(ri) {
            db.prepare_cached("UPDATE fim_watch_now SET scan_root=?1, scan_started_ms=?2 WHERE id=1")?
                .execute(params![r.spec.id, now])?;
        }
        // A closed folder removed while its event was lost is no longer a hole.
        self.end_gone_holes(db, ri, b"")?;
        // A reconciliation also re-establishes watches lost to replacement or overflow
        // (adding a watch for an inode that already has one is a no-op).
        if self.inotify.is_some() && !self.roots.get(ri).is_some_and(|r| r.via_reader) {
            self.watch_root(db, ri, now)?;
        }
        let Listing { list, truncated, unread, denied, denied_rest } = self.enumerate(ri, self.cfg.max_entries);
        crate::state::bump(db, "fim_scan_denied_unlisted_rest", denied_rest)?;
        let id = self.roots.get(ri).map(|r| r.spec.id.clone()).unwrap_or_default();
        if truncated {
            self.gap(db, &id, "fim_scan_truncated", now)?;
        }
        // A folder closed by permission that the watch did not list (it was watched before it
        // was closed, or the watch is off): a standing hole like any other, said once.
        for rel in denied {
            crate::state::bump(db, "fim_scan_denied_unlisted", 1)?;
            self.hole(db, ri, &rel, "fim_watch_unresolvable", true, now)?;
        }
        // Anything else it could not read: counted, a gap and a `fim_loss` latch once per scan
        // and root, and the scan proves neither a deletion nor recovery.
        if unread > 0 {
            crate::state::bump(db, "fim_scan_unread_reads", u64::from(unread))?;
            self.gap(db, &id, "fim_scan_unread", now)?;
        }
        // Only the first scan since start keeps saved hashes, and not when it is a
        // reconciliation (events were lost: everything is read).
        let mut keep_saved = false;
        let mut covers = None;
        let mut supplemented = false;
        if let Some(r) = self.roots.get_mut(ri) {
            supplemented = !r.covered.is_empty();
            keep_saved = r.start_scan && !r.reconcile;
            r.start_scan = false;
            r.reconcile = false;
            r.full_reported = false;
            covers = r.pending_loss.take();
        }
        // From now on in this step the shares of a scan under way apply ([`FimPack::allowance`]).
        self.scan_open = true;
        // The reader's view of its place was there at the start (whole or partial).
        let reader_view = self.roots.get(ri).is_some_and(|r| r.via_reader) && self.reader_root(ri).is_some();
        self.scan_seq = self.scan_seq.wrapping_add(1);
        self.scan = Some(Scan {
            id: self.scan_seq,
            root: ri,
            keep_saved,
            queue: list.into(),
            seen: BTreeSet::new(),
            truncated,
            deletions: None,
            covers,
            supplemented,
            unread: unread > 0,
            unread_latched: unread > 0,
            started_ord,
            reader_unread: false,
            content_unread: false,
            content_unread_files: 0,
            reader_deferred_files: 0,
            mono_start: self.mono_now,
            aborted: false,
            taken_now: false,
            result_now: false,
            reader_view,
            reads_started: 0,
            reads_committed: 0,
            reads_incomplete: 0,
            owed: BTreeSet::new(),
            own_done_mono: None,
            limit_dropped: None,
            walk_unfinished: false,
            hash_unfinished: 0,
        });
        Ok(())
    }

    /// The scan's one limit ([`SCAN_LIMIT_MS`]): add the time since the last step (never less
    /// than nothing), and end the scan not whole when it has been open that long: its hashes
    /// dropped, `hash_unfinished` when its listing and removals were gone through, otherwise
    /// `walk_unfinished` (and no removal told for what it did not reach).
    fn scan_limit(&mut self, db: &Connection, now: i64) -> Result<(), AgentError> {
        let mono = self.mono_now;
        let Some(sc) = self.scan.as_mut() else { return Ok(()) };
        if mono.saturating_sub(sc.mono_start) < SCAN_LIMIT_MS as u64 {
            return Ok(());
        }
        // Worked out once; its hashes are dropped and its counters move only when its ending
        // succeeds ([`FimPack::finish_scan`]).
        if sc.limit_dropped.is_none() {
            let id = sc.id;
            let walked = sc.queue.is_empty() && sc.deletions.as_ref().is_some_and(VecDeque::is_empty);
            let dropped = u32::try_from(self.jobs.values().filter(|j| j.scan == Some(id)).count()).unwrap_or(u32::MAX);
            if let Some(sc) = self.scan.as_mut() {
                sc.walk_unfinished = !walked;
                // At the limit with its listing done, only its hashes kept it open.
                sc.hash_unfinished = if walked { dropped.max(1) } else { dropped };
                sc.limit_dropped = Some(dropped);
            }
        }
        self.finish_scan(db, now)
    }

    /// One step's turn of the scan `scan` (taken out of `self.scan` meanwhile): its listed
    /// entries in a batch, then, its listing done, the removals to tell.
    #[allow(clippy::too_many_arguments)]
    fn scan_turn(
        &mut self,
        db: &Connection,
        scan: &mut Scan,
        now: i64,
        acc: &mut Acc,
        report: &mut StepReport,
        taken: &mut Vec<Vec<u8>>,
        taken_gone: &mut Vec<Vec<u8>>,
        scan_done: &mut bool,
    ) -> Result<(), AgentError> {
        let mut batch = 0usize;
        while batch < self.cfg.scan_batch && acc.events() < STEP_EVENTS {
            let Some(rel) = scan.queue.pop_front() else { break };
            taken.push(rel.clone());
            scan.taken_now = true;
            batch += 1;
            scan.seen.insert(rel.clone());
            // Every path the scan takes is counted as started here, and leaves through
            // `scan_path_end`.
            Self::owe(scan, &rel);
            let key = (scan.root, rel);
            // Realtime owns a path it is waiting on or hashing.
            if acc.handled.contains(&key)
                || self.dirty.contains_key(&key)
                || self.jobs.contains_key(&key)
                || acc.finished.iter().any(|(f, _)| *f == key)
            {
                // The event's read of it has already failed (it is being tried again): this scan
                // cannot vouch for it either, so it is not whole (`unread`), whatever happens to
                // the event after this scan ends.
                if self.dirty.get(&key).is_some_and(|d| d.unread_tries > 0) {
                    self.scan_unread(db, scan, now)?;
                }
                self.owed_to_events(scan, &key, acc);
                continue;
            }
            if self.refused_early(db, scan.root, &key.1, acc)? {
                acc.inventory_full.insert(scan.root);
                acc.refused = acc.refused.saturating_add(1);
                // Policy (the one list, item 3): an account root over its share; told.
                self.scan_path_end(scan, &key, PathEnd::Settled, acc);
                continue;
            }
            let ctx = Ctx::start_scan(scan.keep_saved);
            self.for_scan = true;
            let obs = self.observe(db, scan.root, &key.1, ctx, now);
            self.for_scan = false;
            let obs = obs?;
            if matches!(obs, Observed::Unread) {
                self.scan_unread(db, scan, now)?;
            }
            if let Observed::Denied(closed) = &obs {
                self.observed_closed(db, scan.root, closed, now)?;
            }
            let by_reader =
                self.roots.get(scan.root).is_some_and(|r| r.via_reader) || self.under_covered(scan.root, &key.1);
            match &obs {
                Observed::Present(e) if e.hash_status == "deferred" => {
                    crate::state::bump(db, "fim_reader_unread_entries", 1)?;
                    scan.reader_unread = true;
                    scan.reader_deferred_files = scan.reader_deferred_files.saturating_add(1);
                }
                Observed::Unresolvable if by_reader => {
                    crate::state::bump(db, "fim_reader_unread_entries", 1)?;
                    scan.reader_unread = true;
                    scan.reader_deferred_files = scan.reader_deferred_files.saturating_add(1);
                }
                // Content not read where a hash is expected: the scan proves nothing about
                // it, whatever its metadata says (no latch: a file the sensor's account may
                // not read would latch every scan on a healthy machine).
                Observed::Present(e) if e.hash_status == "unreadable" => {
                    crate::state::bump(db, "fim_scan_content_unread", 1)?;
                    scan.content_unread = true;
                    scan.content_unread_files = scan.content_unread_files.saturating_add(1);
                }
                _ => {}
            }
            match obs {
                Observed::Deferred => {
                    // Budget exhausted: keep the entry for a later step (still owed).
                    taken.pop();
                    scan.seen.remove(&key.1);
                    scan.queue.push_front(key.1);
                    report.deferred += 1;
                    crate::state::bump(db, "fim_hash_deferred", 1)?;
                    break;
                }
                Observed::Pending => {
                    // The hash continues over later steps; it is this scan's entry.
                    if let Some(j) = self.jobs.get_mut(&key) {
                        j.scan = Some(scan.id);
                    }
                    self.scan_path_end(scan, &key, PathEnd::Owed, acc);
                    continue;
                }
                _ => {}
            }
            let end = path_end_of(&obs, by_reader);
            // An account root over its share refuses a new file (reported once per
            // scan below). Every path was still listed, so absence still proves a
            // deletion: the scan is not marked truncated for it (policy, the one list).
            let kept = self.conclude(db, scan.root, &key.1, obs, ctx, now, acc)?;
            self.scan_path_end(scan, &key, if kept { end } else { PathEnd::Settled }, acc);
            if !kept {
                continue;
            }
            report.processed += 1;
        }
        if scan.queue.is_empty() {
            if scan.deletions.is_none() {
                // Entries in the baseline that were not seen: deleted, unless the
                // enumeration itself was truncated or could not read something (then
                // absence proves nothing).
                let mut gone = VecDeque::new();
                if !scan.truncated && !scan.unread {
                    let id = self.roots.get(scan.root).map(|r| r.spec.id.clone()).unwrap_or_default();
                    let mut st =
                        db.prepare("SELECT path FROM fim_baseline WHERE root_id=?1 ORDER BY path LIMIT 4097")?;
                    let rows = st.query_map([&id], |r| r.get::<_, Vec<u8>>(0))?;
                    for row in rows {
                        let p = row?;
                        if !scan.seen.contains(&p) {
                            gone.push_back(p);
                        }
                    }
                }
                scan.deletions = Some(gone);
            }
            let mut left = self.cfg.scan_batch;
            if let Some(mut gone) = scan.deletions.take() {
                while left > 0 && acc.events() < STEP_EVENTS {
                    let Some(rel) = gone.pop_front() else { break };
                    taken_gone.push(rel.clone());
                    scan.taken_now = true;
                    left -= 1;
                    Self::owe(scan, &rel);
                    let key = (scan.root, rel);
                    // An event holds this path now (owed to it, not skipped).
                    if acc.handled.contains(&key)
                        || self.dirty.contains_key(&key)
                        || self.jobs.contains_key(&key)
                        || acc.finished.iter().any(|(f, _)| *f == key)
                    {
                        self.owed_to_events(scan, &key, acc);
                        continue;
                    }
                    self.for_scan = true;
                    let obs = self.observe(db, scan.root, &key.1, Ctx::scan(), now);
                    self.for_scan = false;
                    let obs = obs?;
                    // A hash spread over steps for it is this scan's, like one of its listing.
                    if matches!(obs, Observed::Pending)
                        && let Some(j) = self.jobs.get_mut(&key)
                    {
                        j.scan = Some(scan.id);
                    }
                    if matches!(obs, Observed::Unread) {
                        // Not known gone: no deletion is reported for it.
                        self.scan_unread(db, scan, now)?;
                    }
                    if let Observed::Denied(closed) = &obs {
                        // Under a closed folder: not known gone, no deletion; a hole.
                        self.observed_closed(db, scan.root, closed, now)?;
                    }
                    let by_reader = self.roots.get(scan.root).is_some_and(|r| r.via_reader)
                        || self.under_covered(scan.root, &key.1);
                    let end = path_end_of(&obs, by_reader);
                    if let Observed::Present(e) = &obs
                        && e.hash_status == "unreadable"
                    {
                        crate::state::bump(db, "fim_scan_content_unread", 1)?;
                        scan.content_unread = true;
                        scan.content_unread_files = scan.content_unread_files.saturating_add(1);
                    }
                    if matches!(end, PathEnd::Incomplete(c) if c == COVERAGE_READER_DEFERRED) {
                        scan.reader_unread = true;
                        scan.reader_deferred_files = scan.reader_deferred_files.saturating_add(1);
                    }
                    if let Some(o) = self.judge(db, scan.root, &key.1, obs, Ctx::scan(), now)? {
                        acc.outcomes.push(o);
                    }
                    self.scan_path_end(scan, &key, end, acc);
                }
                *scan_done = gone.is_empty();
                scan.deletions = Some(gone);
            }
        }
        Ok(())
    }

    /// A path the scan owned ended not complete where the events read it: the scan learns the
    /// cause that outcome has, as if it had read the path itself.
    /// Every end not complete applies its cause, on every route. The flag is
    /// always set (setting it again changes nothing); the file counts and counters are added
    /// only when the route's own code has not (`counted`).
    fn set_cause(db: &Connection, sc: &mut Scan, cause: i64, counted: bool) -> Result<(), AgentError> {
        match cause {
            COVERAGE_CONTENT_UNREAD => {
                if !counted {
                    crate::state::bump(db, "fim_scan_content_unread", 1)?;
                    sc.content_unread_files = sc.content_unread_files.saturating_add(1);
                }
                sc.content_unread = true;
            }
            COVERAGE_READER_DEFERRED => {
                if !counted {
                    sc.reader_deferred_files = sc.reader_deferred_files.saturating_add(1);
                }
                sc.reader_unread = true;
            }
            COVERAGE_UNREAD => sc.unread = true,
            _ => {
                sc.hash_unfinished =
                    if counted { sc.hash_unfinished.max(1) } else { sc.hash_unfinished.saturating_add(1) };
            }
        }
        Ok(())
    }

    /// Count `rel` as a path the scan took (once per path: the `owed` set).
    fn owe(scan: &mut Scan, rel: &[u8]) {
        if scan.owed.insert(rel.to_vec()) {
            scan.reads_started = scan.reads_started.saturating_add(1);
        }
    }

    /// THE ONE WAY OUT for every path a scan took: settled (one of the three
    /// outcomes of [`path_end_of`]), owed (its read is held by someone else now: its own hash
    /// spread over steps, or the events), or not complete with a cause. Settled and not
    /// complete are applied to the scan once the step's baseline transaction committed.
    fn scan_path_end(&mut self, scan: &Scan, key: &PathKey, end: PathEnd, acc: &mut Acc) {
        match end {
            PathEnd::Owed => {
                // Its own hash holds it; should anything else hold it, the events do.
                let own_job = self.jobs.get(key).is_some_and(|j| j.scan == Some(scan.id));
                if !own_job {
                    self.handed_over.insert(key.clone(), scan.id);
                }
            }
            // The scan's own code set the cause of what it saw itself; only a status outside the
            // one list has none yet.
            end => acc.credits.push(Credit {
                owner: scan.id,
                rel: key.1.clone(),
                end,
                counted: true,
            }),
        }
    }

    /// A path the scan took that an event holds: its end is the event's. Already reached in
    /// this step: applied with the step (its cause set on the scan); otherwise owed to the
    /// events, waited for at most SCAN_EVENT_WAIT_MS after the scan's own work.
    fn owed_to_events(&mut self, scan: &Scan, key: &PathKey, acc: &mut Acc) {
        match acc.judged.get(key).copied() {
            Some(PathEnd::Owed) | None => {
                self.handed_over.insert(key.clone(), scan.id);
            }
            Some(end) => acc.credits.push(Credit { owner: scan.id, rel: key.1.clone(), end, counted: false }),
        }
    }

    /// An event's read of `key` reached `end` in this step: a scan that owns its outcome
    /// (handed over, or met on its way) is given that end once the step commits; an end that
    /// is owed again (the path replaced under the read) stays with the events.
    fn event_ended(&mut self, key: &PathKey, end: PathEnd, acc: &mut Acc) {
        acc.judged.insert(key.clone(), end);
        if end != PathEnd::Owed
            && let Some(owner) = self.handed_over.remove(key)
        {
            acc.credits.push(Credit { owner, rel: key.1.clone(), end, counted: false });
        }
    }

    /// End a scan whose step ended in a database error while it had taken entries
    /// ([`Scan::aborted`]): what those entries found was not kept, so it proves nothing. It
    /// ends not whole, cut short (`cut_short`: no removal is told, a re-read after lost events
    /// it stood for fails), its own hashes dropped, and its root is due again after the back-off
    /// ([`SCAN_RETRY_MS`]).
    fn end_aborted_scan(&mut self, db: &Connection, now: i64) -> Result<(), AgentError> {
        let Some(sc) = self.scan.as_mut() else { return Ok(()) };
        sc.truncated = true;
        // Its hashes are dropped, and it is counted (`fim_scan_aborted`), by the ending that
        // succeeds ([`FimPack::finish_scan`]).
        // Due again after the back-off ([`SCAN_RETRY_MS`], `finish_scan`), not at once.
        self.finish_scan(db, now)
    }

    /// A rollback of the file watch's own failed (`what`, after `cause`): the database
    /// connection's state is not known. Said in the log; from now on every step fails with
    /// [`DB_STATE_UNCERTAIN`], which the supervisor answers by ending the service (a restart
    /// reads its state fresh and scans every root).
    fn db_uncertain(&mut self, cause: &AgentError, what: &'static str) -> AgentError {
        self.db_uncertain = true;
        tracing::error!(code = cause.code(), what, "fim_db_state_uncertain");
        crate::error::reject(DB_STATE_UNCERTAIN)
    }

    /// Tests only: whether the injected fault ([`FimPack::with_read_fault`]) fails this read.
    fn faulted(&self, at: FaultAt, rel: &[u8]) -> bool {
        self.read_fault.as_ref().is_some_and(|f| f(at, rel))
    }

    /// An entry of `scan` could not be read (not gone, not closed by permission): the scan
    /// did not read everything (it proves no deletion and is not whole), counted, and its
    /// `fim_scan_unread` gap and latch recorded once per scan.
    fn scan_unread(&self, db: &Connection, scan: &mut Scan, now: i64) -> Result<(), AgentError> {
        scan.unread = true;
        crate::state::bump(db, "fim_scan_unread_reads", 1)?;
        if !std::mem::replace(&mut scan.unread_latched, true) {
            let id = self.roots.get(scan.root).map(|r| r.spec.id.clone()).unwrap_or_default();
            self.gap(db, &id, "fim_scan_unread", now)?;
        }
        Ok(())
    }

    /// A path an event owns could not be read: kept pending and tried again (see
    /// [`EVENT_UNREAD_TRIES`]); after the last try, no longer pending (and so not hidden from
    /// a scan of the root in this very step, which skips what the events own) and its loss
    /// recorded ([`FimPack::event_unread`]).
    fn event_read_failed(&mut self, db: &Connection, key: (usize, Vec<u8>), now: i64) -> Result<(), AgentError> {
        let tries = self.dirty.get(&key).map_or(0, |d| d.unread_tries).saturating_add(1);
        if tries < EVENT_UNREAD_TRIES {
            if let Some(d) = self.dirty.get_mut(&key) {
                d.unread_tries = tries;
                d.retry_after = now.saturating_add(EVENT_UNREAD_WAIT_MS << (tries - 1));
            }
            return Ok(());
        }
        self.dirty.remove(&key);
        self.event_unread(db, key.0, now)
    }

    /// An entry a scan took could not be read after its hash: that scan (`owner`; it cannot
    /// have finished while its hash ran) is not whole, with the count, gap and latch
    /// (`fim_scan_unread`). Should that scan be gone (not reached: a restart drops its hashes
    /// with it), the root's newest scan is marked instead.
    fn root_unread(&mut self, db: &Connection, ri: usize, owner: Option<u64>, now: i64) -> Result<(), AgentError> {
        if let Some(mut scan) = self.scan.take() {
            let mine = scan.root == ri && owner.is_none_or(|o| o == scan.id);
            let result = if mine { self.scan_unread(db, &mut scan, now).map(|()| true) } else { Ok(false) };
            self.scan = Some(scan);
            if result? {
                return Ok(());
            }
        }
        crate::state::bump(db, "fim_scan_unread_reads", 1)?;
        let id = self.roots.get(ri).map(|r| r.spec.id.clone()).unwrap_or_default();
        db.execute(
            "UPDATE fim_roots SET last_scan_whole=0, last_scan_causes=coalesce(last_scan_causes,0)|?2 WHERE root_id=?1",
            params![id, COVERAGE_UNREAD],
        )?;
        self.gap(db, &id, "fim_scan_unread", now)
    }

    /// The content of a scan's entry could not be read (found after its hash): that scan
    /// (`owner`, still open while its hash ran) is not whole; should it be gone (not reached),
    /// the root's newest scan is marked instead.
    fn root_content_unread(&mut self, db: &Connection, ri: usize, owner: Option<u64>) -> Result<(), AgentError> {
        crate::state::bump(db, "fim_scan_content_unread", 1)?;
        if let Some(scan) = self.scan.as_mut()
            && scan.root == ri
            && owner.is_none_or(|o| o == scan.id)
        {
            scan.content_unread = true;
            scan.content_unread_files = scan.content_unread_files.saturating_add(1);
            return Ok(());
        }
        let id = self.roots.get(ri).map(|r| r.spec.id.clone()).unwrap_or_default();
        db.execute(
            "UPDATE fim_roots SET last_scan_whole=0, last_scan_causes=coalesce(last_scan_causes,0)|?2,
                last_scan_content_unread=min(coalesce(last_scan_content_unread,0)+1,?3) WHERE root_id=?1",
            params![id, COVERAGE_CONTENT_UNREAD, MAX_BASELINE_ENTRIES as i64],
        )?;
        Ok(())
    }

    /// A path seen by an event could not be read on any of its tries: the change it carried
    /// may be lost. Durable and visible as a scan's unread is: a gap and a `fim_loss` latch
    /// (cause `fim_event_unread`), counted; the root is read again soon (a reconciliation),
    /// and a scan of that root under way is not whole (it skipped the path while the event
    /// owned it).
    fn event_unread(&mut self, db: &Connection, ri: usize, now: i64) -> Result<(), AgentError> {
        crate::state::bump(db, "fim_event_unread_paths", 1)?;
        let id = self.roots.get(ri).map(|r| r.spec.id.clone()).unwrap_or_default();
        self.gap(db, &id, "fim_event_unread", now)?;
        // The root is read again: a request of its own (a scan's end does not clear it), due at
        // once or at the end of the window since the last such read; requests that come while one
        // is pending share it.
        if let Some(r) = self.roots.get_mut(ri) {
            r.reread_asked = true;
        }
        if let Some(scan) = self.scan.as_mut()
            && scan.root == ri
        {
            scan.unread = true;
        }
        Ok(())
    }

    /// A read met a folder closed by permission (it lost its search permission after the walk
    /// listed it): that folder is a hole like any closed folder the walk finds, said once, and
    /// it ends as other holes end (watched again, gone, or covered by the reader).
    fn observed_closed(&mut self, db: &Connection, ri: usize, closed: &[u8], now: i64) -> Result<(), AgentError> {
        let known = self.holes.contains_key(&(ri, closed.to_vec()))
            || self.roots.get(ri).is_some_and(|r| r.denied.contains(closed));
        if !known {
            crate::state::bump(db, "fim_observed_denied_folders", 1)?;
            self.hole(db, ri, closed, "fim_watch_unresolvable", true, now)?;
        }
        Ok(())
    }

    /// The folder on the way to `rel_dir` that is closed by permission: the last one that can
    /// be opened before one that cannot for want of permission (its own search permission is
    /// missing). The whole path when none is found (it changed meanwhile).
    fn closed_folder(&self, root: &Root, rel_dir: &[u8]) -> Vec<u8> {
        let Ok(mut fd) = fsutil::open_dir_path(&root.dir) else { return rel_dir.to_vec() };
        let mut done: Vec<u8> = Vec::new();
        for c in components(rel_dir) {
            match retry(|| fsutil::open_dir_at(fd.as_fd(), c)) {
                Ok(next) => {
                    fd = next;
                    done = rel_join(&done, c.as_bytes());
                }
                Err(e) if matches!(read_failure(&e), ReadFailure::Denied) => return done,
                Err(_) => break,
            }
        }
        rel_dir.to_vec()
    }

    fn finish_scan(&mut self, db: &Connection, now: i64) -> Result<(), AgentError> {
        // THE ONE MECHANISM of a scan's ending: it changes nothing, in the
        // database or in memory, until it has succeeded. What it may change in memory is kept
        // first (the scan with its obligations, the handed-over paths, the episode and the
        // root's baseline flag and next scan time); its database work is one savepoint; what
        // it changes in memory only on success (the back-off, the reader's mark, the scan's own
        // hashes dropped) is applied after the release. A failure at ANY point, creating the
        // savepoint included, rolls the database back and puts every kept part back, the scan
        // present and marked (`aborted`): it is ended again at the next step.
        let Some(scan) = self.scan.take() else { return Ok(()) };
        let kept = EndingKept {
            scan: scan.clone(),
            handed_over: self.handed_over.clone(),
            episode: self.episode,
            root: self.roots.get(scan.root).map(|r| (r.baselined, r.next_scan_ms)),
        };
        let scan_id = scan.id;
        let result = if self.faulted(FaultAt::EndSavepoint, b"") {
            Err(crate::error::reject("fault_injected"))
        } else {
            db.execute_batch("SAVEPOINT spud_finish").map_err(AgentError::from)
        };
        let result = result.and_then(|()| {
            let done = self.finish_scan_with(db, scan, now).and_then(|apply| {
                if self.faulted(FaultAt::EndRelease, b"") {
                    return Err(crate::error::reject("fault_injected"));
                }
                db.execute_batch("RELEASE spud_finish").map_err(AgentError::from).map(|()| apply)
            });
            if done.is_err() {
                let rolled = if self.faulted(FaultAt::EndRollback, b"") {
                    Err(crate::error::reject("fault_injected"))
                } else {
                    db.execute_batch("ROLLBACK TO spud_finish; RELEASE spud_finish").map_err(AgentError::from)
                };
                if let Err(e) = rolled {
                    return Err(self.db_uncertain(&e, "fim_ending_rollback_failed"));
                }
            }
            done
        });
        match result {
            Ok(apply) => {
                // Only now, the ending having succeeded: the in-memory part of it.
                if let Some(root) = self.roots.get_mut(apply.root) {
                    root.retry_backoff_ms = apply.backoff_ms;
                    root.reader_baselined |= apply.reader_baselined;
                }
                self.jobs.retain(|_, j| j.scan != Some(scan_id));
                Ok(())
            }
            Err(e) => {
                let EndingKept { scan, handed_over, episode, root } = kept;
                self.handed_over = handed_over;
                self.episode = episode;
                if let (Some((baselined, next)), Some(r)) = (root, self.roots.get_mut(scan.root)) {
                    r.baselined = baselined;
                    r.next_scan_ms = next;
                }
                self.scan = Some(Scan { aborted: true, ..scan });
                Err(e)
            }
        }
    }

    /// [`FimPack::finish_scan`] for `scan`, taken out of `self.scan`, inside its savepoint. What
    /// must change only once the ending succeeded is returned ([`FinishApply`]).
    fn finish_scan_with(&mut self, db: &Connection, mut scan: Scan, now: i64) -> Result<FinishApply, AgentError> {
        if scan.aborted {
            crate::state::bump(db, "fim_scan_aborted", 1)?;
        }
        if let Some(dropped) = scan.limit_dropped {
            crate::state::bump(db, "fim_scan_limit_reached", 1)?;
            crate::state::bump(db, "fim_scan_hash_unfinished", u64::from(dropped))?;
        }
        // "Whole" is a whitelist: a content read the scan started or took over whose outcome was
        // not committed under its ownership (an event took it and dropped it, an error, the
        // limit, a root the reader took over, any other way) leaves the two counts apart. The
        // scan is then not whole, for `hash_unfinished` (a read it owned did not finish for it),
        // and its root is due again after the back-off ([`SCAN_RETRY_MS`]).
        let lost = scan.reads_started.saturating_sub(scan.reads_committed).saturating_sub(scan.reads_incomplete);
        if lost > 0 {
            scan.hash_unfinished = scan.hash_unfinished.max(u32::try_from(lost).unwrap_or(u32::MAX));
            crate::state::bump(db, "fim_scan_reads_lost", lost)?;
        }
        let scan_id = scan.id;
        self.handed_over.retain(|_, o| *o != scan_id);
        // ONE fact decides everything at the ending: was the scan whole? (the
        // count and every requirement). If it was not, whatever its cause flags say: an episode
        // it covers is NOT recovered, its root is due by the back-off, and its coverage carries
        // at least one cause (`hash_unfinished` when no other was set). No decision here reads
        // the cause flags to decide any of these.
        let whole_now = !scan.truncated
            && !scan.unread
            && !scan.reader_unread
            && !scan.content_unread
            && scan.hash_unfinished == 0
            && !scan.walk_unfinished
            && scan.reads_started == scan.reads_committed;
        if !whole_now
            && scan.covers.is_some()
            && let Some(e) = self.episode.as_mut()
        {
            e.failed = true;
            e.failed_root = Some(scan.root);
        }
        let mut apply = FinishApply { root: scan.root, backoff_ms: 0, reader_baselined: false };
        let Some(root) = self.roots.get_mut(scan.root) else { return Ok(apply) };
        apply.backoff_ms = root.retry_backoff_ms;
        // One first-scan rule for every root: the first scan that ENDS, whole or not,
        // is the baseline, also for a place the root reader covers, so what first appears after
        // it is `created` (noise once, never silence; that it was not read whole is told in
        // `fim_coverage`). Only a scan that had no view of the reader's place at all (none was
        // usable when it started: it listed nothing) is not a read of that place.
        if (scan.reader_view || scan.supplemented) && !root.reader_baselined {
            apply.reader_baselined = true;
            db.execute(
                "INSERT OR IGNORE INTO fim_root_marks(root_id,mark,rel,at_ms) VALUES(?1,'reader_baselined',x'',?2)",
                params![root.spec.id, now],
            )?;
        }
        // A first scan stopped at its limit before its walk was complete still counts as the
        // root's baseline, as a cut-short listing does: otherwise a root whose walk cannot finish
        // in the limit would never be baselined, and changes the events find in it would be
        // labelled baseline, not created, for ever. What that walk did not reach may be called
        // created when a later scan reaches it (noise, not silence; the scan is told not whole).
        root.baselined = true;
        let interval = self.cfg.scan_interval_ms;
        root.next_scan_ms = if whole_now {
            apply.backoff_ms = 0;
            now.saturating_add(interval)
        } else {
            let next = if root.retry_backoff_ms == 0 { SCAN_RETRY_MS } else { root.retry_backoff_ms.saturating_mul(2) };
            apply.backoff_ms = next.min(interval);
            crate::state::bump(db, "fim_scan_retry_backoff", 1)?;
            now.saturating_add(apply.backoff_ms)
        };
        let id = root.spec.id.clone();
        let n: i64 = db.query_row("SELECT count(*) FROM fim_baseline WHERE root_id=?1", [&id], |r| r.get(0))?;
        // Whether this scan read everything it listed ([`crate::recovery::fim_known_broken`]).
        db.prepare_cached("UPDATE fim_watch_now SET scan_root=NULL, scan_started_ms=NULL WHERE id=1")?.execute([])?;
        let whole = whole_now;
        // Why it was not whole, kept beside it for the rich record's `fim_coverage` (what is
        // true now; replaced by the root's next finished scan).
        let causes = [
            (scan.truncated, COVERAGE_CUT_SHORT),
            (scan.unread, COVERAGE_UNREAD),
            (scan.content_unread, COVERAGE_CONTENT_UNREAD),
            (scan.reader_unread, COVERAGE_READER_DEFERRED),
            (scan.hash_unfinished > 0, COVERAGE_HASH_UNFINISHED),
            (scan.walk_unfinished, COVERAGE_WALK_UNFINISHED),
        ]
        .iter()
        .filter(|(on, _)| *on)
        .fold(0i64, |acc, (_, bit)| acc | bit);
        // "Not whole" is never without a reason.
        let causes = if !whole && causes == 0 { COVERAGE_HASH_UNFINISHED } else { causes };
        let cap = |n: u32| i64::from(n).min(MAX_BASELINE_ENTRIES as i64);
        db.execute(
            "UPDATE fim_roots SET last_scan_ms=?2,entries=?3,last_scan_whole=?4,
                whole_scan_ord=CASE WHEN ?4 THEN ?5 ELSE whole_scan_ord END,
                last_scan_causes=?6,last_scan_content_unread=?7,last_scan_reader_deferred=?8,
                coverage_scan_ms=?2,coverage_run=(SELECT run_ord FROM fim_watch_now WHERE id=1) WHERE root_id=?1",
            params![
                id,
                now,
                n,
                whole,
                scan.started_ord,
                causes,
                cap(scan.content_unread_files),
                cap(scan.reader_deferred_files)
            ],
        )?;
        self.settle_episode(db, now)?;
        if self.faulted(FaultAt::EndAfterSettle, b"") {
            return Err(crate::error::reject("fault_injected"));
        }
        self.cover_failed_episode(db)?;
        Ok(apply)
    }

    /// A re-read after lost events that did not finish (cut short, late, or cut by a stop) left
    /// something unread. Once every root of the pack has had a scan that began after that
    /// episode ended and finished whole, a full scan has stood in for the re-read: the stored
    /// failure is marked `covered` and no longer makes `fim_loss` say not recovered
    /// ([`crate::recovery::fim_known_broken`]). That is not a claim of recovery: what came and
    /// went before the scan is still missed, and `fim_loss` is still never said recovered.
    fn cover_failed_episode(&self, db: &Connection) -> Result<(), AgentError> {
        let (episode, ord): (Option<String>, Option<i64>) =
            db.query_row("SELECT last_episode,episode_ord FROM fim_loss_state WHERE id=1", [], |r| {
                Ok((r.get(0)?, r.get(1)?))
            })?;
        if !matches!(episode.as_deref(), Some("cut_short" | "late" | "open_at_start")) {
            return Ok(());
        }
        // A failure stored without its place (a draft never released) is covered by any.
        let ord = ord.unwrap_or(i64::MIN);
        for r in &self.roots {
            let stamp: Option<i64> = db
                .prepare_cached("SELECT whole_scan_ord FROM fim_roots WHERE root_id=?1")?
                .query_row([&r.spec.id], |row| row.get(0))
                .optional()?
                .flatten();
            if !stamp.is_some_and(|s| s >= ord) {
                return Ok(());
            }
        }
        db.execute("UPDATE fim_loss_state SET last_episode='covered' WHERE id=1", [])?;
        crate::state::bump(db, "fim_loss_reread_covered_by_scan", 1)?;
        Ok(())
    }

    // ---------------------------------------------------------------- step

    /// One bounded unit of work: drain inotify, go on with hashes in progress,
    /// process ready realtime paths, then advance the reconciliation scan.
    /// Events are admitted all-or-nothing; the baseline only changes after a
    /// successful admission.
    ///
    /// Hashing shares [`PackConfig::hash_bytes_per_step`]: hashes already in
    /// progress may take half of it first, newly settled paths what is left,
    /// and hashes in progress the rest, so a large file advances every step
    /// without holding back small ones.
    ///
    /// A step that ends in an error while it had taken entries off the scan, or while a hash
    /// the scan owns had left `jobs` with a result (what they found was not kept), leaves the
    /// scan in place, marked: the next step ends it not whole
    /// (`cut_short`) and makes its root due again ([`FimPack::end_aborted_scan`]). The scan
    /// object is never dropped by an error.
    pub fn step(&mut self, db: &Connection, sink: &mut dyn EventSink, now: i64) -> Result<StepReport, AgentError> {
        let result = self.step_inner(db, sink, now);
        if let Some(sc) = self.scan.as_mut() {
            if result.is_err() && (sc.taken_now || sc.result_now) && !self.marks_off {
                sc.aborted = true;
            }
            sc.taken_now = false;
            sc.result_now = false;
        }
        result
    }

    fn step_inner(&mut self, db: &Connection, sink: &mut dyn EventSink, now: i64) -> Result<StepReport, AgentError> {
        // Never on with a connection whose state is not known.
        if self.db_uncertain {
            return Err(crate::error::reject(DB_STATE_UNCERTAIN));
        }
        if !self.started {
            self.start(db, now)?;
        }
        // A loss episode past its own deadline is judged first (`late`), as before the scan
        // limit existed: when a clock jump makes both fall due in one step, the re-read is told
        // late, and the scan below still ends at its limit, not whole.
        if self.episode.is_some_and(|e| now.saturating_sub(e.first_ms) >= LOSS_RECOVERY_MS) {
            self.settle_episode(db, now)?;
        }
        self.mono_now = (self.mono)();
        // A scan whose step ended in a database error with entries taken: ended now.
        if self.scan.as_ref().is_some_and(|s| s.aborted) {
            self.end_aborted_scan(db, now)?;
        }
        // The scan's one limit, before the rest of the step (only the database work above,
        // the start, a late re-read's ending and an aborted scan's ending, comes first).
        self.scan_limit(db, now)?;
        self.scan_open = self.scan.is_some();
        self.for_scan = false;
        self.dirty_dropped = false;
        self.drain(db, now)?;
        let poked = std::mem::take(&mut self.reader_poke);
        self.refresh_reader(db, now, poked)?;
        self.step_packages(db, now)?;
        // Roots whose watches were made with a read that failed: made again, one root a step
        // at most (one walk: at most the watch bound's folders, each listed within its entry
        // bound), the one due longest first.
        if self.inotify.is_some() {
            let due = (0..self.roots.len())
                .filter_map(|ri| {
                    let r = self.roots.get(ri)?;
                    let t = r.rewatch_ms.filter(|t| now >= *t && !r.via_reader)?;
                    Some((t, ri))
                })
                .min();
            if let Some((_, ri)) = due {
                crate::state::bump(db, "fim_rewatch", 1)?;
                self.watch_root(db, ri, now)?;
            }
        }
        // Folders of the table that were not there: looked for again.
        if self.inotify.is_some() && now >= self.next_absent_ms {
            self.next_absent_ms = now.saturating_add(ABSENT_RETRY_MS);
            let absent: Vec<usize> = self
                .holes
                .iter()
                .filter(|((ri, rel), why)| {
                    rel.is_empty() && **why == ABSENT && !self.roots.get(*ri).is_some_and(|r| r.via_reader)
                })
                .map(|((ri, _), _)| *ri)
                .collect();
            for ri in absent {
                self.watch_root(db, ri, now)?;
            }
        }
        self.settle_episode(db, now)?;
        self.step_left = self.cfg.hash_bytes_per_step;
        self.step_used_scan = 0;
        self.step_used_events = 0;
        let minute = self.cfg.hash_bytes_per_minute.saturating_sub(self.budget.used(now));
        self.compare_left.set(PACKAGE_COMPARE_STEP_BYTES.min(minute));
        self.compared.set(0);
        let window = self.cfg.replace_window_ms;
        self.removals.retain(|_, r| now.saturating_sub(r.at) <= window);
        let mut report = StepReport { realtime: self.inotify.is_some(), ..StepReport::default() };
        let mut acc = Acc::default();
        {
            let mut st = db.prepare("SELECT root_id,count(*) FROM fim_baseline GROUP BY root_id")?;
            let rows = st.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?)))?;
            for row in rows {
                let (id, n) = row?;
                acc.entries.insert(id, usize::try_from(n).unwrap_or(usize::MAX));
            }
        }

        // 0) Hashes in progress, with at most half of this step's bytes.
        self.advance_jobs(db, now, self.cfg.hash_bytes_per_step / 2, &mut acc)?;

        // 1) Realtime paths that have settled (not those being hashed).
        let ready: Vec<(usize, Vec<u8>)> = {
            let mut v: Vec<_> = self
                .dirty
                .iter()
                // A path whose hash finished in this step is settled with it below.
                .filter(|(k, d)| {
                    !self.jobs.contains_key(*k)
                        && !acc.finished.iter().any(|(f, _)| f == *k)
                        && (self.settled(d, now) || d.writing)
                })
                .map(|(k, d)| (d.first, k.clone()))
                .collect();
            v.sort();
            let mut out = Vec::new();
            for (_, k) in v {
                if out.len() >= self.cfg.max_ready {
                    break;
                }
                let Some(d) = self.dirty.get(&k) else { continue };
                if self.settled(d, now) || self.created_not_written(k.0, &k.1, d, now) {
                    out.push(k);
                }
            }
            out
        };
        for (ri, rel) in ready {
            let key = (ri, rel);
            let Some(ctx) = self.dirty.get(&key).map(Ctx::of) else { continue };
            if self.refused_early(db, ri, &key.1, &acc)? {
                acc.inventory_full.insert(ri);
                acc.refused = acc.refused.saturating_add(1);
                // Policy (the one list, item 3): refused by the inventory, told.
                self.event_ended(&key, PathEnd::Settled, &mut acc);
                acc.handled.push(key);
                continue;
            }
            let obs = self.observe(db, ri, &key.1, ctx, now)?;
            match obs {
                Observed::Deferred => {
                    report.deferred += 1;
                    crate::state::bump(db, "fim_hash_deferred", 1)?;
                    // The minute's budget is spent: wait; only this step's share: next step.
                    let wait = if self.cfg.hash_bytes_per_minute <= self.budget.used(now) { 5000 } else { 1 };
                    if let Some(d) = self.dirty.get_mut(&key) {
                        d.retry_after = now.saturating_add(wait);
                    }
                    continue;
                }
                // The record follows when the hash is done; the path stays dirty.
                Observed::Pending => continue,
                // Not read: kept pending and tried again (see `EVENT_UNREAD_TRIES`); after the
                // last try the loss is recorded and the root read again soon.
                Observed::Unread => {
                    crate::state::bump(db, "fim_unread_paths", 1)?;
                    self.event_read_failed(db, key, now)?;
                    continue;
                }
                Observed::Denied(closed) => {
                    crate::state::bump(db, "fim_denied_paths", 1)?;
                    self.observed_closed(db, ri, &closed, now)?;
                    self.event_ended(&key, PathEnd::Settled, &mut acc);
                    acc.handled.push(key);
                    continue;
                }
                _ => {}
            }
            let end = path_end_of(&obs, false);
            let kept = self.conclude(db, ri, &key.1, obs, ctx, now, &mut acc)?;
            // A path a scan owns the outcome of: this end is that scan's (refused: policy).
            self.event_ended(&key, if kept { end } else { PathEnd::Settled }, &mut acc);
            acc.handled.push(key);
            report.processed += 1;
            // While a scan is under way, events leave it room in the step's records, so a
            // stream of changes cannot keep its walk from moving on.
            let room = if self.scan.is_some() { STEP_EVENTS - SCAN_RESERVED_EVENTS } else { STEP_EVENTS };
            if acc.events() >= room {
                break;
            }
        }

        // 2) Reconciliation scan, in small batches, one root at a time.
        if self.scan.is_none() {
            self.start_scan(db, now)?;
        }
        let mut scan_done = false;
        // What this step took off the scan (listed entries, then deletions to report), given
        // back to it in order when the spool refuses the step's records (below), so the scan
        // sends them again and does not finish without them.
        let mut taken: Vec<Vec<u8>> = Vec::new();
        let mut taken_gone: Vec<Vec<u8>> = Vec::new();
        if let Some(mut scan) = self.scan.take() {
            // A database error here leaves the scan in place (never dropped): marked so that the
            // next step ends it, not whole and due again ([`FimPack::step`]).
            let turn = self.scan_turn(db, &mut scan, now, &mut acc, &mut report, &mut taken, &mut taken_gone, &mut scan_done);
            self.scan = Some(scan);
            turn?;
        }

        // 3) Hashes in progress, with what is left of this step's bytes.
        self.advance_jobs(db, now, u64::MAX, &mut acc)?;

        // 4) Admit, then update the baseline. A refusal leaves everything retryable
        // (a finished hash is lost with it and is read again: its path stays dirty
        // or is seen again by the scan).
        let events: Vec<AgentEvent> = acc.outcomes.iter().filter_map(|o| o.event.clone()).collect();
        if !events.is_empty()
            && let Err(e) = sink.admit(&events)
        {
            for (key, _) in &acc.finished {
                if !self.dirty.contains_key(key) && key.1.len() <= MAX_REL {
                    self.dirty.insert(key.clone(), Dirty { first: now, last: now, ..Dirty::default() });
                }
            }
            // The scan's entries of this step go back to it, in order: they are observed and
            // sent again (the baseline was not changed), so a scan never finishes without them.
            if let Some(scan) = self.scan.as_mut() {
                for rel in taken.into_iter().rev() {
                    scan.seen.remove(&rel);
                    scan.queue.push_front(rel);
                }
                if !taken_gone.is_empty() {
                    let gone = scan.deletions.get_or_insert_with(VecDeque::new);
                    for rel in taken_gone.into_iter().rev() {
                        gone.push_front(rel);
                    }
                }
                // Given back: nothing of this step is lost to the scan.
                scan.taken_now = false;
                crate::state::bump(db, "fim_scan_batches_given_back", 1)?;
            }
            return Err(e.into());
        }
        report.events = events.len();
        let tx =
            spud_store::rusqlite::Transaction::new_unchecked(db, spud_store::rusqlite::TransactionBehavior::Immediate)?;
        for (ri, rel) in &acc.evicted {
            let id = self.roots.get(*ri).map(|r| r.spec.id.as_str()).unwrap_or_default();
            tx.execute("DELETE FROM fim_baseline WHERE root_id=?1 AND path=?2", params![id, rel])?;
        }
        for o in &acc.outcomes {
            // An entry that gave way in this step is not written back.
            if !acc.evicted.iter().any(|(ri, rel)| *ri == o.root && *rel == o.rel) {
                self.apply(&tx, o, now)?;
            }
        }
        crate::state::bump(&tx, "fim_pack_events", events.len() as u64)?;
        let compared = self.compared.take();
        if compared > 0 {
            self.budget.charge(now, compared, false);
            crate::state::bump(&tx, "fim_package_compare_bytes", compared)?;
        }
        let hashed = self.cfg.hash_bytes_per_step.saturating_sub(self.step_left);
        if hashed > 0 {
            crate::state::bump(&tx, "fim_hashed_bytes", hashed)?;
        }
        if self.restarts > 0 {
            crate::state::bump(&tx, "fim_hash_restarts", std::mem::take(&mut self.restarts))?;
        }
        if self.kept_hashes > 0 {
            crate::state::bump(&tx, "fim_start_hashes_kept", std::mem::take(&mut self.kept_hashes))?;
        }
        tx.commit()?;
        // Committed: the reads a scan owned whose outcomes were judged in this step count now.
        if let Some(mut sc) = self.scan.take() {
            let applied = (|| -> Result<(), AgentError> {
                for c in std::mem::take(&mut acc.credits) {
                    if c.owner != sc.id || !sc.owed.remove(&c.rel) {
                        continue;
                    }
                    match c.end {
                        PathEnd::Settled => sc.reads_committed = sc.reads_committed.saturating_add(1),
                        PathEnd::Incomplete(cause) => {
                            sc.reads_incomplete = sc.reads_incomplete.saturating_add(1);
                            // Tests only: a route that loses the cause (`FaultAt::CauseLost`), to
                            // show the ending decides by the count alone.
                            if !self.faulted(FaultAt::CauseLost, &c.rel) {
                                Self::set_cause(db, &mut sc, cause, c.counted)?;
                            }
                        }
                        PathEnd::Owed => {}
                    }
                }
                Ok(())
            })();
            self.scan = Some(sc);
            applied?;
        }
        for o in &acc.outcomes {
            if (o.event.is_some() || o.delete)
                && let Some(r) = self.roots.get_mut(o.root)
                && !r.via_reader
            {
                r.own_seen_ms = r.own_seen_ms.max(now);
            }
            let key = (o.root, o.rel.clone());
            if let Some(r) = &o.removal {
                if self.removals.len() >= MAX_REMOVALS
                    && let Some(oldest) = self.removals.iter().min_by_key(|(_, r)| r.at).map(|(k, _)| k.clone())
                {
                    self.removals.remove(&oldest);
                }
                self.removals.insert(key, r.clone());
            } else if o.replaced_removal {
                self.removals.remove(&key);
            }
        }
        for k in acc.handled {
            self.dirty.remove(&k);
        }
        for o in &acc.outcomes {
            if let Some(identity) = o.links {
                for other in self.other_names(db, o.root, &o.rel, identity)? {
                    self.mark_dirty(db, o.root, other, now)?;
                }
            }
        }
        // A finished hash settles its path unless something happened to it since
        // the hash began (then it is looked at again).
        for (k, mark) in acc.finished {
            if self.dirty.get(&k).is_some_and(|d| Some(d.last) == mark) {
                self.dirty.remove(&k);
            }
        }
        // An account root over its share: one gap per scan of that root.
        for ri in acc.inventory_full {
            let Some(root) = self.roots.get_mut(ri) else { continue };
            if std::mem::replace(&mut root.full_reported, true) {
                continue;
            }
            let id = root.spec.id.clone();
            db.execute("UPDATE fim_roots SET inventory_full=1 WHERE root_id=?1", [&id])?;
            self.gap(db, &id, "fim_inventory_full", now)?;
        }
        if acc.refused > 0 {
            crate::state::bump(db, "fim_account_share_refused", acc.refused)?;
        }
        // Each account entry that gave way, and each system file recorded but not
        // kept, is counted and reported for its own root.
        for (ri, _) in &acc.evicted {
            let id = self.roots.get(*ri).map(|r| r.spec.id.clone()).unwrap_or_default();
            self.gap(db, &id, "fim_inventory_evicted", now)?;
        }
        for ri in &acc.not_stored {
            let id = self.roots.get(*ri).map(|r| r.spec.id.clone()).unwrap_or_default();
            db.execute("UPDATE fim_roots SET inventory_full=1 WHERE root_id=?1", [&id])?;
            self.gap(db, &id, "fim_baseline_not_stored", now)?;
        }
        // A scan finishes only when none of its own hashes still runs: their outcomes belong
        // to it (a content that cannot be read, a read that failed), never to a later scan.
        let own_running = self.scan.as_ref().is_some_and(|sc| self.jobs.values().any(|j| j.scan == Some(sc.id)));
        // Reads the event side still owes it (handed over, or met on its way), still waiting to
        // settle or being hashed.
        // A path the events dropped (overflow, reads that kept failing) owes nothing any more:
        // the scan ends at once, not whole for it.
        let events_owe = self.scan.as_ref().is_some_and(|sc| {
            self.handed_over
                .iter()
                .any(|(k, o)| *o == sc.id && (self.dirty.contains_key(k) || self.jobs.contains_key(k)))
        });
        // It waits for its own hashes within its one limit (`scan_limit`); once its own work is
        // done, for the event side at most SCAN_EVENT_WAIT_MS; a read still owed
        // then is never counted, so the scan ends not whole (`hash_unfinished`).
        if scan_done && !own_running {
            let mono = self.mono_now;
            let since = self.scan.as_mut().map_or(mono, |sc| *sc.own_done_mono.get_or_insert(mono));
            if !events_owe || mono.saturating_sub(since) >= SCAN_EVENT_WAIT_MS {
                self.finish_scan(db, now)?;
            }
        }
        report.watches = self.watches.len();
        report.dirty = self.dirty.len();
        report.scanning = self.scan.is_some();
        report.overflow = false;
        report.hashing = self.jobs.len();
        Ok(report)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The latch, its mark and its cause are one write: when the cause cannot be written,
    /// none of it is there, now or after reopening; when it can, all of it is.
    #[test]
    fn a_loss_latch_its_mark_and_its_cause_are_written_together() {
        let dir = crate::state::testutil::tmpdir();
        let count = |db: &Connection, sql: &str| -> i64 { db.query_row(sql, [], |r| r.get(0)).unwrap() };
        {
            let db = crate::state::open_state(dir.path(), 1).unwrap();
            db.execute_batch("DROP TABLE fim_loss_causes").unwrap();
            assert!(latch_loss(&db, "fim_dir_truncated", Some("root-a"), 1_000).is_err());
            assert_eq!(count(&db, "SELECT count(*) FROM latches"), 0);
            assert_eq!(count(&db, "SELECT count(*) FROM latch_marks"), 0);
            assert_eq!(crate::state::order_now(&db).unwrap(), 0, "no order number taken");
            // The same inside a caller's transaction: the transaction goes on, without it.
            db.execute_batch("BEGIN IMMEDIATE").unwrap();
            crate::state::bump(&db, "other_work", 1).unwrap();
            assert!(latch_loss(&db, "fim_dir_truncated", None, 2_000).is_err());
            db.execute_batch("COMMIT").unwrap();
            assert_eq!(crate::state::counter(&db, "other_work").unwrap(), 1);
            assert_eq!(count(&db, "SELECT count(*) FROM latches"), 0);
        }
        let db = crate::state::open_state(dir.path(), 2).unwrap();
        assert_eq!(count(&db, "SELECT count(*) FROM latches"), 0, "after reopening");
        assert_eq!(count(&db, "SELECT count(*) FROM latch_marks"), 0);
        assert_eq!(count(&db, "SELECT count(*) FROM fim_loss_causes"), 0);
        latch_loss(&db, "fim_dir_truncated", Some("root-a"), 3_000).unwrap();
        drop(db);
        let db = crate::state::open_state(dir.path(), 3).unwrap();
        assert_eq!(count(&db, "SELECT count FROM latches WHERE name='fim_loss'"), 1);
        assert_eq!(count(&db, "SELECT count FROM latch_marks WHERE name='fim_loss'"), 1);
        assert_eq!(count(&db, "SELECT count FROM fim_loss_causes WHERE reason='fim_dir_truncated'"), 1);
    }

    /// EINTR is tried again (three tries in all) and is a read failure only if it persists;
    /// ENFILE, EMFILE and ENOMEM stay "unread" (the sensor really did not read).
    #[test]
    fn an_interrupted_read_is_tried_again_and_a_shortage_is_unread() {
        let mut tries = 0;
        let r = retry(|| {
            tries += 1;
            if tries < 3 { Err(OpenError::Os(Errno::EINTR)) } else { Ok(7) }
        });
        assert_eq!((r.ok(), tries), (Some(7), 3));
        let mut tries = 0;
        let r: Result<(), OpenError> = retry(|| {
            tries += 1;
            Err(OpenError::Os(Errno::EINTR))
        });
        assert_eq!(tries, 3);
        assert!(matches!(read_failure(&r.unwrap_err()), ReadFailure::Unread));
        for e in [Errno::ENFILE, Errno::EMFILE, Errno::ENOMEM, Errno::EIO] {
            assert!(matches!(read_failure(&OpenError::Os(e)), ReadFailure::Unread), "{e:?}");
        }
        for e in [Errno::ENOENT, Errno::ENOTDIR, Errno::ELOOP] {
            assert!(matches!(read_failure(&OpenError::Os(e)), ReadFailure::Gone), "{e:?}");
        }
        assert!(matches!(read_failure(&OpenError::Os(Errno::EACCES)), ReadFailure::Denied));
    }

    /// The closed folders a walk collects are bounded like the hole list they go to; the rest
    /// is counted; a folder met twice is one entry.
    #[test]
    fn the_wait_before_watches_are_made_again_doubles_to_an_hour() {
        let waits: Vec<i64> = (1..=9).map(rewatch_wait).collect();
        assert_eq!(waits, [60_000, 120_000, 240_000, 480_000, 960_000, 1_920_000, 3_600_000, 3_600_000, 3_600_000]);
        assert_eq!(rewatch_wait(u32::MAX), REWATCH_MAX_MS);
    }

    #[test]
    fn the_closed_folders_a_walk_collects_are_bounded() {
        let mut d = Denied::default();
        for i in 0..(MAX_WATCHES + 44) {
            d.add(format!("{i:0>250}").as_bytes());
            d.add(format!("{i:0>250}").as_bytes());
        }
        assert_eq!((d.set.len(), d.rest), (MAX_WATCHES, 88));
    }

    #[test]
    fn scan_frontier_is_bounded_with_wide_attacker_directories() {
        let mut queue = VecDeque::new();
        for _ in 0..10_000 {
            queue_scan_child(&mut queue, b"child".to_vec(), 3, 16);
        }
        assert_eq!(queue.len(), 13);
        assert!(!queue_scan_child(&mut queue, b"extra".to_vec(), 3, 16));
    }

    #[test]
    fn hash_read_cannot_exceed_remaining_minute_budget() {
        let tmp = tempfile::tempdir().unwrap();
        std::fs::write(tmp.path().join("data"), vec![42; 4096]).unwrap();
        let mut pack =
            FimPack::new(PackConfig::new(&"ab".repeat(32)), vec![dir("test", "test", tmp.path().to_str().unwrap(), 1)])
                .unwrap();
        let fd = fsutil::open_dir_path(tmp.path()).unwrap();
        // 100 bytes left in this step: the hash stops there and waits.
        pack.step_left = 100;
        let Drive::Pending(job, 0) = pack.drive(fd.as_fd(), b"data", OsStr::new("data"), None, 0, None, u64::MAX, 0) else {
            panic!("not pending")
        };
        assert_eq!((job.read(), pack.step_left, pack.hashed_in_window(0)), (100, 0, 100));
        // Next step: the rest, and the same hash as reading it at once.
        pack.step_left = 1 << 20;
        let Drive::Done(sha, _) = pack.drive(fd.as_fd(), b"data", OsStr::new("data"), Some(job), 0, None, u64::MAX, 0) else {
            panic!("not done")
        };
        assert_eq!(sha, spud_proto::digest::sha256_hex(&[42; 4096]).to_string());
        assert_eq!(pack.hashed_in_window(0), 4096);
    }

    #[test]
    fn metadata_only_names_never_hash() {
        for n in [
            "shadow",
            "shadow-",
            "gshadow",
            "ssh_host_ed25519_key",
            "id_ed25519",
            "server.key",
            "x.pem",
            "x.p12",
            "job.token",
            "totp.secret-pending",
            "gate-identity",
        ] {
            assert!(metadata_only(n.as_bytes()), "{n}");
        }
        for n in ["authorized_keys", "id_ed25519.pub", "sshd_config", "ssh_host_ed25519_key.pub", "sudoers"] {
            assert!(!metadata_only(n.as_bytes()), "{n}");
        }
    }

    #[test]
    fn sliding_hash_budget_is_a_hard_per_minute_cap() {
        let mut b = HashBudget::default();
        let cap = 1000;
        assert!(b.allows(0, 600, cap));
        b.charge(0, 600, false);
        assert!(!b.allows(30_000, 500, cap));
        assert!(b.allows(30_000, 400, cap));
        b.charge(30_000, 400, false);
        assert!(!b.allows(59_999, 1, cap));
        // The first charge leaves the window after 60 s; only then is room freed.
        assert!(b.allows(60_000, 600, cap));
        assert_eq!(b.used(60_000), 400);
    }

    #[test]
    fn standard_roots_cover_the_spec_and_validate() {
        let ids = [Identity { name: "alice".into(), home: PathBuf::from("/home/alice") }];
        let roots = standard_roots(&ids);
        let groups: BTreeSet<&str> = roots.iter().map(|r| r.group).collect();
        for g in ["ssh", "sudoers", "pam", "cron", "systemd", "loader", "account", "authorized_keys"] {
            assert!(groups.contains(g), "{g}");
        }
        assert!(roots.iter().any(|r| r.path.as_path() == std::path::Path::new("/etc/ld.so.preload")));
        assert!(roots.iter().any(|r| r.path.as_path() == std::path::Path::new("/home/alice/.ssh")));
        assert!(roots.iter().any(|r| r.path.as_path() == std::path::Path::new("/home/alice/.config/systemd/user")));
        FimPack::new(PackConfig::new(&"ab".repeat(32)), roots).unwrap();
        // Shadow-class files are metadata-only roots.
        assert!(roots_hash("shadow") == Some(false) && roots_hash("passwd") == Some(true));
    }
    #[test]
    fn account_roots_are_exactly_those_an_approved_account_can_write() {
        let ids = [Identity { name: "alice".into(), home: PathBuf::from("/srv/accounts/alice") }];
        let extra = |path: &str| ExtraRoot {
            path: PathBuf::from(path),
            group: "custom".into(),
            kind: ExtraKind::Tree,
            max_depth: None,
            hash: true,
        };
        let roots = roots_with_extra(
            &ids,
            &[
                extra("/srv/accounts/alice/bin"),
                extra("/srv/accounts"),
                extra("/opt/app"),
                extra("/srv/accounts/alicex"),
            ],
        )
        .unwrap();
        let account: BTreeSet<String> =
            roots.iter().filter(|r| r.account).map(|r| r.path.to_string_lossy().into_owned()).collect();
        let want: BTreeSet<String> = [
            "/srv/accounts/alice/.ssh",
            "/srv/accounts/alice/.config/systemd/user",
            "/srv/accounts/alice/bin",
            "/srv/accounts",
        ]
        .into_iter()
        .map(String::from)
        .collect();
        // The fixed system table (root's own `.ssh` included), a root elsewhere, and a
        // look-alike path next to the home are system roots.
        assert_eq!(account, want);
        assert!(standard_roots(&[]).iter().all(|r| !r.account));
    }
    fn roots_hash(id: &str) -> Option<bool> {
        standard_roots(&[]).into_iter().find(|r| r.id == id).map(|r| r.hash)
    }

    #[test]
    fn identities_come_from_passwd_strictly() {
        let passwd = b"root:x:0:0:r:/root:/bin/bash\nalice:x:1000:1000:A:/home/alice:/bin/bash\nbad:x:1001:1:b:relative/home:/bin/sh\nevil:x:1002:1:e:/home/../etc:/bin/sh\n";
        let a = identity_from_passwd(passwd, 1000).unwrap();
        assert_eq!((a.name.as_str(), a.home.to_str()), ("alice", Some("/home/alice")));
        assert!(identity_from_passwd(passwd, 1001).is_none() && identity_from_passwd(passwd, 1002).is_none());
        assert!(identity_from_passwd(passwd, 4242).is_none() && identity_from_passwd(b"\xff\xfe", 0).is_none());
    }

    #[test]
    fn rel_helpers_split_and_join() {
        assert_eq!(rel_split(b"a/b/c"), (&b"a/b"[..], &b"c"[..]));
        assert_eq!(rel_split(b"c"), (&b""[..], &b"c"[..]));
        assert_eq!(rel_join(b"", b"x"), b"x");
        assert_eq!(rel_join(b"a", b"x"), b"a/x");
        assert_eq!((depth_of(b""), depth_of(b"a"), depth_of(b"a/b")), (0, 1, 2));
    }

    #[test]
    fn remove_then_add_with_reused_inode_is_still_a_replacement() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::Builder::new().permissions(std::fs::Permissions::from_mode(0o700)).tempdir().unwrap();
        let db = crate::state::open_state(dir.path(), 0).unwrap();
        let watched = dir.path().join("w");
        std::fs::create_dir(&watched).unwrap();
        let mut pack = FimPack::new(
            PackConfig::new(&"ab".repeat(32)),
            vec![RootSpec {
                id: "w".into(),
                group: "test",
                path: watched,
                kind: RootKind::Dir { max_depth: 1 },
                hash: true,
                account: false,
            }],
        )
        .unwrap();
        pack.roots[0].baselined = true;

        let old_sha = spud_proto::digest::sha256_hex(b"old c").to_string();
        let new_sha = spud_proto::digest::sha256_hex(b"new c").to_string();
        db.execute(
            "INSERT INTO fim_baseline (root_id, path, kind, device, inode, mode, uid, gid, nlink, size, mtime_ns, ctime_ns, sha256, hash_status, link_sha256, version, policy_digest, updated_ms)
             VALUES (?1, ?2, 'file', 2049, 77777, 33188, 1000, 1000, 1, 5, 1000, 1000, ?3, 'hashed', NULL, 1, ?4, 1000)",
            params!["w", &b"c"[..], &old_sha, "ab".repeat(32)],
        )
        .unwrap();

        let make_entry = |sha: &str, mtime: i64| Entry {
            kind: FileKind::Regular,
            stat: Stat {
                dev: 2049,
                ino: 77777,
                mode: 0o100644,
                nlink: 1,
                uid: 1000,
                gid: 1000,
                size: 5,
                mtime_ns: mtime,
                ctime_ns: mtime,
            },
            sha256: Some(sha.to_string()),
            link_sha256: None,
            hash_status: "hashed",
        };
        let replace_ctx = Ctx {
            settled: "closed",
            arrival: Arrival::Created,
            removed: true,
            attempts: 0,
            mark: None,
            keep_saved: false,
        };

        // 1. Delete + create reusing the exact same inode with new bytes.
        let out = pack
            .judge(&db, 0, b"c", Observed::Present(make_entry(&new_sha, 2000)), replace_ctx, 2000)
            .unwrap()
            .expect("replacement event emitted");
        let doc = out.event.expect("event payload").to_value().unwrap();
        let data = doc.get("data").unwrap();
        assert_eq!(data.get("change").and_then(Value::as_str), Some("replaced"));
        assert_eq!(
            data.get("replaces").and_then(|v| v.get("how")).and_then(Value::as_str),
            Some("remove_then_add")
        );
        assert_eq!(
            data.get("replaces").and_then(|v| v.get("sha256")).and_then(Value::as_str),
            Some(old_sha.as_str())
        );

        // 2. Delete + create reusing the exact same inode even with identical bytes.
        let out_same = pack
            .judge(&db, 0, b"c", Observed::Present(make_entry(&old_sha, 3000)), replace_ctx, 3000)
            .unwrap()
            .expect("same-content replacement event emitted");
        let doc_same = out_same.event.expect("same-content event payload").to_value().unwrap();
        let data_same = doc_same.get("data").unwrap();
        assert_eq!(data_same.get("change").and_then(Value::as_str), Some("replaced"));
        assert_eq!(
            data_same.get("replaces").and_then(|v| v.get("how")).and_then(Value::as_str),
            Some("remove_then_add")
        );

        // 3. Ordinary in-place modification on the same inode remains `modified` with null `replaces`.
        let modify_ctx = Ctx {
            settled: "closed",
            arrival: Arrival::Unknown,
            removed: false,
            attempts: 0,
            mark: None,
            keep_saved: false,
        };
        let out_mod = pack
            .judge(&db, 0, b"c", Observed::Present(make_entry(&new_sha, 4000)), modify_ctx, 4000)
            .unwrap()
            .expect("modify event emitted");
        let doc_mod = out_mod.event.expect("modify event payload").to_value().unwrap();
        let data_mod = doc_mod.get("data").unwrap();
        assert_eq!(data_mod.get("change").and_then(Value::as_str), Some("modified"));
        assert!(data_mod.get("replaces").unwrap().is_null());
    }
}
