//! Who held which address, and when: a small, bounded file of identity claims a report can join
//! by address and time.
//!
//! Made only from what the DNS fetcher already reads: each complete inventory of the network
//! controller ([`crate::controller`]) gives a [`Snapshot`] of client id, address, hardware address
//! and connection time, and the same answer gives each client's name and connection type
//! ([`crate::inventory::labels`]). Nothing here makes a request, names a path, reads a credential
//! or adds a field to the controller call; with the `device_claims` setting absent nothing of it
//! runs (not even the label projection) and every other output is as before.
//!
//! **What an entry says.** Every entry is about one address and is either `held` or `ambiguous`.
//!
//! - `held`: in every poll from `first_seen` to `last_seen` that this file retained, the controller
//!   gave this address to this client id, hardware address and connection time, and to no other
//!   client. The client id is part of identity: the same hardware address under another id is
//!   another holder.
//! - `ambiguous`: in those polls the controller gave the address to more than one client id
//!   (`multiple_client_ids`), or gave one client id two rows with different names or types
//!   (`conflicting_rows`). Nothing is said about who held it. A held entry is never kept for an
//!   address in a poll where it is ambiguous, and no row order changes the outcome.
//!
//! Negative endpoints require an adjacent complete poll with unambiguous evidence
//! for the address and without the same holder. Sequence or clock gaps, incomplete
//! observations, ambiguous holders and missing retained evidence leave the endpoint
//! unknown. All entries describe controller observations, not authenticated identity.
//!
//! The file is bounded and published whole inside a dedicated owner-only directory.

use crate::inventory::{self, Label, Link, Snapshot};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::os::fd::AsRawFd;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Component, Path, PathBuf};

pub const SCHEMA: &str = "spudguard.device-address-claims";
pub const VERSION: u32 = 3;
pub const DIRECTORY: &str = "device-claims";
pub const DEFAULT_FILE: &str = "device-claims.json";
pub const DEFAULT_MAX_ENTRIES: usize = 2048;
pub const MIN_MAX_ENTRIES: usize = 64;
pub const MAX_MAX_ENTRIES: usize = 8192;
/// Largest file read or written.
pub const MAX_FILE_BYTES: u64 = 4 * 1024 * 1024;
/// Most seconds between two polls that are still one continuous interval (the inventory's own
/// bracket width).
pub const MAX_POLL_GAP_SECS: f64 = inventory::MAX_SPAN_SECS;

/// What the file says about itself, so a reader does not have to know this module.
pub const LIMITATIONS: [&str; 8] = [
    "These are the network controller's claims, not authenticated device identity.",
    "The controller's client id is part of identity; the same hardware address under another id is another holder.",
    "An ambiguous entry means the controller named more than one holder, or gave conflicting rows; nothing is said about who held the address.",
    "A randomised hardware address differs per network and can look like a new device each time.",
    "A visit shorter than the gap between two polls is never seen.",
    "An entry stays open until a retained poll shows it gone; continuity is claimed only between consecutive retained polls, and a coverage gap is written wherever it is not.",
    "first_seen and last_seen are poll times; the claim lies between not_seen_before and not_seen_after only where those are present.",
    "Names are the controller's untrusted text, bounded and cleaned, never interpreted, and are the latest seen at name_at.",
];

/// Refusal and status codes of this module.
pub const CODES: &[&str] = &[
    "config_device_claims_file_invalid",
    "config_device_claims_entries_out_of_range",
    "config_device_claims_path_conflict",
    "device_claims_path_conflict",
    "device_claims_file_unsafe",
    "device_claims_save_failed",
    "device_claims_directory_unsafe",
    "device_claims_checkpoint_failed",
    "device_claims_witness_unsafe",
    "device_claims_pending",
    "device_claims_poll_ignored",
    "device_claims_durability_unconfirmed",
    "device_claims_too_large",
];

fn default_file() -> String {
    DEFAULT_FILE.into()
}
fn default_max_entries() -> usize {
    DEFAULT_MAX_ENTRIES
}

/// The `device_claims` setting of the controller block.
#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct DeviceClaimsConfig {
    /// File name in the dedicated claims subdirectory.
    #[serde(default = "default_file")]
    pub file: String,
    #[serde(default = "default_max_entries")]
    pub max_entries: usize,
}

impl DeviceClaimsConfig {
    pub fn validate(&self) -> Result<(), &'static str> {
        let reserved = [
            inventory::FILE,
            crate::dns_fetch::STORE_FILE,
            crate::dns_fetch::STATUS_FILE,
            crate::dns_fetch::LOCK_FILE,
            crate::dns_fetch::COUNTERS_STATE_FILE,
            crate::gateway_settings::STATE_FILE,
        ];
        let f = &self.file;
        if f.is_empty()
            || f.len() > 64
            || f.starts_with('.')
            || !f.ends_with(".json")
            || !f.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
            || reserved.contains(&f.as_str())
        {
            return Err("config_device_claims_file_invalid");
        }
        if !(MIN_MAX_ENTRIES..=MAX_MAX_ENTRIES).contains(&self.max_entries) {
            return Err("config_device_claims_entries_out_of_range");
        }
        Ok(())
    }
}

// ---------------------------------------------------------------------------------------------
// Path identity
// ---------------------------------------------------------------------------------------------

fn lexical(p: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for c in p.components() {
        match c {
            Component::ParentDir => {
                out.pop();
            }
            Component::CurDir => {}
            other => out.push(other.as_os_str()),
        }
    }
    out
}

/// Resolve the longest existing ancestor and dangling symlink targets too.
/// Configured outputs need not exist yet.
pub(crate) fn resolve(p: &Path) -> PathBuf {
    let mut path = p.to_owned();
    let mut suffix = Vec::new();
    let mut links = 0;
    loop {
        if let Ok(mut directory) = fs::canonicalize(&path) {
            directory.extend(suffix.iter().rev());
            return lexical(&directory);
        }
        if let Ok(target) = fs::read_link(&path) {
            links += 1;
            if links > 40 {
                break;
            }
            path = path.parent().unwrap_or_else(|| Path::new("")).join(target);
            continue;
        }
        let (Some(parent), Some(name)) = (path.parent(), path.file_name()) else { break };
        suffix.push(name.to_owned());
        path = parent.to_owned();
    }
    lexical(p)
}

/// Whether two spellings are the same file: equal once resolved, or (when both exist) the same
/// device and inode, which also catches a hard link.
pub fn same_file(a: &Path, b: &Path) -> bool {
    if resolve(a) == resolve(b) {
        return true;
    }
    match (std::fs::metadata(a), std::fs::metadata(b)) {
        (Ok(x), Ok(y)) => x.dev() == y.dev() && x.ino() == y.ino(),
        _ => false,
    }
}

/// Whether `path` is the same file as any of `others`.
pub fn path_conflicts(path: &Path, others: &[PathBuf]) -> bool {
    others.iter().any(|o| same_file(path, o))
}

/// Check configured paths by spelling, resolved name and containing directory identity.
pub(crate) fn directory_contains(directory: &Path, path: &Path) -> bool {
    let location = resolve(directory);
    let identity = fs::metadata(directory).ok().map(|m| DirIdentity::of(&m));
    inside_directory(&location, identity, path)
}

fn inside_directory(location: &Path, identity: Option<DirIdentity>, path: &Path) -> bool {
    let overlaps = |p: &Path| {
        p.starts_with(location) || identity.is_some_and(|id| {
            p.ancestors().any(|a| fs::metadata(a).is_ok_and(|m| DirIdentity::of(&m) == id))
        })
    };
    overlaps(path) || overlaps(&resolve(path))
}

/// Identity captured during config validation and checked again before opening the file.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct DirIdentity(u64, u64);

impl DirIdentity {
    pub(crate) fn of(meta: &fs::Metadata) -> Self {
        Self(meta.dev(), meta.ino())
    }
}

pub(crate) struct ClaimsDirectory(File);

impl ClaimsDirectory {
    pub(crate) fn open(state_dir: &Path, others: &[PathBuf], expected: Option<DirIdentity>) -> Result<Self, &'static str> {
        let directory = state_dir.join(DIRECTORY);
        let dir = Self::open_private(&directory)?;
        let identity = dir.identity()?;
        if expected.is_some_and(|e| e != identity) {
            return Err("device_claims_path_conflict");
        }
        let location = fs::canonicalize(&directory).map_err(|_| "device_claims_directory_unsafe")?;
        if others.iter().any(|path| inside_directory(&location, Some(identity), path)) {
            return Err("device_claims_path_conflict");
        }
        if !fs::metadata(&directory).is_ok_and(|m| DirIdentity::of(&m) == identity) {
            return Err("device_claims_path_conflict");
        }
        Ok(dir)
    }

    fn open_private(directory: &Path) -> Result<Self, &'static str> {
        let dir = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(directory)
            .map_err(|_| "device_claims_directory_unsafe")?;
        let meta = dir.metadata().map_err(|_| "device_claims_directory_unsafe")?;
        if meta.uid() != spud_store::fs::current_uid() || meta.mode() & 0o7777 != 0o700 {
            return Err("device_claims_directory_unsafe");
        }
        Ok(Self(dir))
    }

    pub(crate) fn identity(&self) -> Result<DirIdentity, &'static str> {
        self.0.metadata().map(|m| DirIdentity::of(&m)).map_err(|_| "device_claims_directory_unsafe")
    }

    fn path(&self, name: &str) -> PathBuf {
        // A live descriptor pins the directory. Resolve no component of its configured
        // path again, even if an ancestor is renamed while an inventory read is running.
        PathBuf::from(format!("/proc/self/fd/{}", self.0.as_raw_fd())).join(name)
    }

    fn publish(&self, name: &str, data: &[u8]) -> Result<Publication, &'static str> {
        self.publish_with(name, data, |d| d.sync_all())
    }

    fn publish_with(
        &self,
        name: &str,
        data: &[u8],
        sync: impl FnOnce(&File) -> std::io::Result<()>,
    ) -> Result<Publication, &'static str> {
        use spud_store::{error::StoreError, fs::ModeRule};
        let path = self.path(name);
        match spud_store::fs::check_private_file(&path, ModeRule::OwnerOnly) {
            Ok(_) | Err(StoreError::Missing) => {}
            Err(_) => return Err("device_claims_save_failed"),
        }
        let serial = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap_or_default().as_nanos();
        let temp = self.path(&format!(".claims-{}-{serial}.tmp", std::process::id()));
        let mut file = OpenOptions::new().write(true).create_new(true).mode(0o600).open(&temp)
            .map_err(|_| "device_claims_save_failed")?;
        let replaced = (|| -> std::io::Result<()> {
            file.set_permissions(fs::Permissions::from_mode(0o600))?;
            file.write_all(data)?;
            file.sync_all()?;
            fs::rename(&temp, &path)
        })();
        if replaced.is_err() {
            let _ = fs::remove_file(&temp);
            return Err("device_claims_save_failed");
        }
        Ok(if sync(&self.0).is_ok() { Publication::Published } else { Publication::DurabilityUnconfirmed })
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Publication {
    #[default]
    NotPublished,
    DurabilityUnconfirmed,
    Published,
}

// ---------------------------------------------------------------------------------------------
// The file
// ---------------------------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Outcome {
    Held,
    Ambiguous,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Reason {
    MultipleClientIds,
    ConflictingRows,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OpenedAfter {
    FirstRetainedPoll,
    Bracketed,
    CoverageGap,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ClosedBy {
    NotHeld,
    Ambiguous,
    CoverageGap,
}

/// One entry. See the module comment for what each member means.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Entry {
    pub ip: String,
    pub outcome: Outcome,
    // held only
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mac: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub connected_at: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub link: Option<Link>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label_at: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name_at: Option<f64>,
    // ambiguous only
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<Reason>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub holders: Option<u32>,
    pub first_seen: f64,
    pub last_seen: f64,
    pub opened_after: OpenedAfter,
    pub not_seen_before: Option<f64>,
    pub gap_before: Option<f64>,
    pub closed_by: Option<ClosedBy>,
    pub not_seen_after: Option<f64>,
    pub gap_after: Option<f64>,
}

impl Entry {
    fn open(&self) -> bool {
        self.closed_by.is_none()
    }

    /// When it was closed (or last seen, when open): the order in which entries are dropped.
    fn closed_time(&self) -> f64 {
        self.not_seen_after.or(self.gap_after).unwrap_or(self.last_seen)
    }

    fn valid(&self) -> bool {
        let t = |x: f64| epoch_ok(x);
        let times = t(self.first_seen) && t(self.last_seen) && self.first_seen <= self.last_seen;
        let start = match self.opened_after {
            OpenedAfter::FirstRetainedPoll => self.not_seen_before.is_none() && self.gap_before.is_none(),
            OpenedAfter::Bracketed => self.not_seen_before.is_some_and(|b| t(b) && b < self.first_seen) && self.gap_before.is_none(),
            OpenedAfter::CoverageGap => self.not_seen_before.is_none() && self.gap_before.is_some_and(|b| t(b) && b < self.first_seen),
        };
        let end = match self.closed_by {
            None => self.not_seen_after.is_none() && self.gap_after.is_none(),
            Some(ClosedBy::NotHeld) => {
                self.not_seen_after.is_some_and(|a| t(a) && a > self.last_seen) && self.gap_after.is_none()
            }
            Some(ClosedBy::CoverageGap | ClosedBy::Ambiguous) => self.not_seen_after.is_none() && self.gap_after.is_some_and(|a| t(a) && a > self.last_seen),
        };
        let who = inventory::ip(&self.ip).as_deref() == Some(self.ip.as_str())
            && match self.outcome {
                Outcome::Held => {
                    self.client_id.as_deref().is_some_and(|c| inventory::uuid(c).as_deref() == Some(c))
                        && self.mac.as_deref().is_some_and(|m| inventory::mac(m).as_deref() == Some(m))
                        && self.connected_at.is_some_and(t)
                        && self.link.is_some()
                        && self.label_at.is_some_and(t)
                        && self.name.is_some() == self.name_at.is_some()
                        && self.name_at.is_none_or(|a| t(a) && a >= self.first_seen && a <= self.last_seen)
                        && self.name.as_deref().is_none_or(|n| !n.is_empty() && crate::device_text::is_clean(n, inventory::MAX_NAME_CHARS))
                        && self.reason.is_none()
                        && self.holders.is_none()
                }
                Outcome::Ambiguous => {
                    self.reason.is_some()
                        && self.not_seen_before.is_none()
                        && self.not_seen_after.is_none()
                        && self.holders.is_some_and(|h| h >= 1)
                        && self.client_id.is_none()
                        && self.mac.is_none()
                        && self.connected_at.is_none()
                        && self.name.is_none()
                        && self.link.is_none()
                        && self.label_at.is_none()
                        && self.name_at.is_none()
                }
            };
        times && start && end && who
    }
}

/// Running totals over the file's life.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Counts {
    pub snapshots_merged: u64,
    /// Merges at which continuity with the earlier retained poll could not be claimed.
    pub coverage_gaps: u64,
    /// Closed entries dropped to make room (or to fit the file's size or a lowered cap).
    pub evicted_closed: u64,
    /// Open entries dropped because the file was over its cap or size with nothing closed to drop.
    pub evicted_open: u64,
    /// New claims not kept because every entry was open and the file was full.
    pub refused_full: u64,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Disk {
    schema: String,
    version: u32,
    site_id: String,
    written_at: f64,
    /// The newest poll folded in, whether it was completely retained, and the inventory's failure
    /// count at that time.
    last_snapshot_at: Option<f64>,
    last_snapshot_complete: bool,
    last_sequence: Option<u64>,
    unresolved: BTreeSet<String>,
    inventory_failures_seen: u64,
    max_entries: u64,
    max_poll_gap_secs: f64,
    limitations: Vec<String>,
    counts: Counts,
    claims: Vec<Entry>,
}

/// How the file was opened.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Opened {
    New,
    Loaded,
    Replaced,
}

impl Opened {
    pub fn label(self) -> &'static str {
        match self {
            Opened::New => "new",
            Opened::Loaded => "loaded",
            Opened::Replaced => "replaced_unreadable",
        }
    }
}

/// What the inventory knows independently of this file, to tell whether the poll before this one
/// is the one this file recorded.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct Support {
    /// The inventory's last successful poll before this one (`Inventory::last_success`).
    pub prev_success: Option<f64>,
    /// The inventory's count of failed reads so far (`Inventory::failures`).
    pub failures_total: u64,
    /// Sequence reserved durably before this poll, and whether its predecessor was confirmed.
    pub sequence: Option<u64>,
    pub prior_confirmed: bool,
}

/// The claims of one site, as kept in the file.
#[derive(Clone, Debug, PartialEq)]
pub struct DeviceClaims {
    disk: Disk,
}

fn epoch_ok(x: f64) -> bool {
    x.is_finite() && (0.0..=4_102_444_800.0).contains(&x)
}

enum State<'a> {
    Held { claim: &'a inventory::Claim, label: Option<&'a Label> },
    Ambiguous { reason: Reason, holders: u32 },
}

impl DeviceClaims {
    pub fn new(site_id: &str, max_entries: usize) -> Self {
        DeviceClaims {
            disk: Disk {
                schema: SCHEMA.into(),
                version: VERSION,
                site_id: site_id.into(),
                written_at: 0.0,
                last_snapshot_at: None,
                last_snapshot_complete: true,
                last_sequence: None,
                unresolved: BTreeSet::new(),
                inventory_failures_seen: 0,
                max_entries: max_entries as u64,
                max_poll_gap_secs: MAX_POLL_GAP_SECS,
                limitations: LIMITATIONS.iter().map(|s| (*s).to_owned()).collect(),
                counts: Counts::default(),
                claims: Vec::new(),
            },
        }
    }

    fn sound(d: &Disk, site_id: &str) -> bool {
        d.schema == SCHEMA
            && d.version == VERSION
            && d.site_id == site_id
            && d.max_poll_gap_secs.to_bits() == MAX_POLL_GAP_SECS.to_bits()
            && d.limitations.iter().map(String::as_str).eq(LIMITATIONS.iter().copied())
            && d.last_snapshot_at.is_none_or(epoch_ok)
            && epoch_ok(d.written_at)
            && d.claims.len() <= MAX_MAX_ENTRIES
            && d.claims.iter().all(Entry::valid)
            && d.claims.iter().all(|e| d.last_snapshot_at.is_some_and(|l| e.last_seen <= l))
            && d.unresolved.len() <= inventory::MAX_CLIENTS
            && d.unresolved.iter().all(|ip| inventory::ip(ip).as_ref() == Some(ip))
            && Self::nonoverlapping(&d.claims)
    }

    fn nonoverlapping(claims: &[Entry]) -> bool {
        let mut ordered: Vec<_> = claims.iter().collect();
        ordered.sort_unstable_by(|a, b| a.ip.cmp(&b.ip).then(a.first_seen.total_cmp(&b.first_seen)));
        ordered.iter().zip(ordered.iter().skip(1)).all(|(a, b)| {
            a.ip != b.ip || (!a.open() && a.last_seen < b.first_seen)
        })
    }

    /// Open the file for `site_id`; a missing one is new, a damaged or foreign one replaced, an
    /// unsafe one refused. `max_entries` is the configured cap (the file's own copy is rewritten).
    fn open(path: &Path, site_id: &str, max_entries: usize) -> Result<(Self, Opened), &'static str> {
        use spud_store::error::StoreError;
        let fresh = || Self::new(site_id, max_entries);
        match spud_store::fs::read_private_file_bounded(path, MAX_FILE_BYTES, spud_store::fs::ModeRule::OwnerOnly) {
            Ok(bytes) => match serde_json::from_slice::<Disk>(&bytes) {
                Ok(mut disk) if Self::sound(&disk, site_id) => {
                    disk.max_entries = max_entries as u64;
                    Ok((DeviceClaims { disk }, Opened::Loaded))
                }
                _ => Ok((fresh(), Opened::Replaced)),
            },
            Err(StoreError::Missing) => Ok((fresh(), Opened::New)),
            Err(StoreError::TooLarge) => Ok((fresh(), Opened::Replaced)),
            Err(_) => Err("device_claims_file_unsafe"),
        }
    }

    fn cap(&self) -> usize {
        usize::try_from(self.disk.max_entries).unwrap_or(MAX_MAX_ENTRIES)
    }

    /// Drop the oldest closed entry; false when none is closed.
    fn evict_closed(&mut self) -> bool {
        let oldest = self
            .disk
            .claims
            .iter()
            .enumerate()
            .filter(|(_, c)| !c.open())
            .min_by(|(_, a), (_, b)| a.closed_time().total_cmp(&b.closed_time()).then(a.first_seen.total_cmp(&b.first_seen)))
            .map(|(i, _)| i);
        match oldest {
            Some(i) => {
                self.disk.claims.remove(i);
                self.disk.counts.evicted_closed = self.disk.counts.evicted_closed.saturating_add(1);
                true
            }
            None => false,
        }
    }

    /// Drop the open entry last seen longest ago.
    fn evict_open(&mut self) {
        let oldest = self
            .disk
            .claims
            .iter()
            .enumerate()
            .filter(|(_, c)| c.open())
            .min_by(|(_, a), (_, b)| a.last_seen.total_cmp(&b.last_seen).then(a.first_seen.total_cmp(&b.first_seen)))
            .map(|(i, _)| i);
        if let Some(i) = oldest {
            self.disk.claims.remove(i);
            self.disk.last_snapshot_complete = false;
            self.disk.counts.evicted_open = self.disk.counts.evicted_open.saturating_add(1);
        }
    }

    /// The state of each address in a snapshot: held by one client, or ambiguous. Independent of the
    /// order of the rows.
    fn states<'a>(snap: &'a Snapshot, labels: &'a BTreeMap<String, Label>) -> BTreeMap<&'a str, State<'a>> {
        let mut by_ip: BTreeMap<&str, Vec<&inventory::Claim>> = BTreeMap::new();
        for c in &snap.claims {
            by_ip.entry(c.ip.as_str()).or_default().push(c);
        }
        let mut out = BTreeMap::new();
        for (ip, mut rows) in by_ip {
            rows.sort_by(|a, b| a.client_id.cmp(&b.client_id).then(a.mac.cmp(&b.mac)));
            let mut ids: Vec<&str> = rows.iter().map(|c| c.client_id.as_str()).collect();
            ids.dedup();
            let state = if ids.len() > 1 {
                State::Ambiguous { reason: Reason::MultipleClientIds, holders: u32::try_from(ids.len()).unwrap_or(u32::MAX) }
            } else {
                let Some(&claim) = rows.first() else { continue };
                let label = labels.get(&claim.client_id);
                if label.is_some_and(|l| l.conflict) {
                    State::Ambiguous { reason: Reason::ConflictingRows, holders: 1 }
                } else {
                    State::Held { claim, label }
                }
            };
            out.insert(ip, state);
        }
        out
    }

    #[cfg(test)]
    fn merge(&mut self, snap: &Snapshot, labels: &BTreeMap<String, Label>, mut support: Support) -> bool {
        support.sequence = Some(self.disk.last_sequence.unwrap_or(0) + 1);
        support.prior_confirmed = self.disk.last_sequence.is_some();
        self.merge_poll(snap, labels, &BTreeSet::new(), support)
    }

    /// Fold one complete snapshot in. A snapshot of another site, or one not newer than the last
    /// folded in, changes nothing (returns false).
    fn merge_poll(&mut self, snap: &Snapshot, labels: &BTreeMap<String, Label>, unresolved: &BTreeSet<String>, support: Support) -> bool {
        let at = snap.observed_at;
        if !snap.complete || snap.site_id != self.disk.site_id || !epoch_ok(at) || self.disk.last_snapshot_at.is_some_and(|last| at <= last) {
            return false;
        }
        let previous = self.disk.last_snapshot_at;
        let consecutive = support.prior_confirmed
            && self.disk.last_sequence.and_then(|n| n.checked_add(1)).zip(support.sequence).is_some_and(|(a, b)| a == b);
        let continuous = consecutive && previous.is_some_and(|p| at - p <= MAX_POLL_GAP_SECS)
            && support.prev_success.zip(previous).is_some_and(|(a, b)| a.to_bits() == b.to_bits())
            && support.failures_total == self.disk.inventory_failures_seen;
        let gap = previous.is_some() && !continuous;
        let prior_complete = self.disk.last_snapshot_complete;
        let mut current = Self::states(snap, labels);
        current.retain(|ip, _| !unresolved.contains(*ip));
        let prior_unresolved: BTreeSet<_> = self.disk.unresolved.iter().cloned().chain(
            self.disk.claims.iter().filter(|e| e.open() && e.outcome == Outcome::Ambiguous).map(|e| e.ip.clone())
        ).collect();

        for e in &mut self.disk.claims {
            if !e.open() {
                continue;
            }
            if gap || unresolved.contains(&e.ip) {
                e.closed_by = Some(ClosedBy::CoverageGap);
                e.gap_after = Some(at);
                continue;
            }
            let still = match (current.get(e.ip.as_str()), e.outcome) {
                (Some(State::Held { claim, label }), Outcome::Held) => {
                    let same = e.client_id.as_deref() == Some(claim.client_id.as_str())
                        && e.mac.as_deref() == Some(claim.mac.as_str())
                        && e.connected_at.is_some_and(|c| c.to_bits() == claim.connected_at.to_bits());
                    if same && let Some(l) = label {
                        if l.name.is_some() {
                            e.name.clone_from(&l.name);
                            e.name_at = Some(at);
                        }
                        e.link = Some(l.link);
                        e.label_at = Some(at);
                    }
                    same
                }
                (Some(State::Ambiguous { reason, holders }), Outcome::Ambiguous) => {
                    let same = e.reason == Some(*reason);
                    if same {
                        e.holders = Some(*holders);
                    }
                    same
                }
                _ => false,
            };
            if still {
                e.last_seen = at;
                current.remove(e.ip.as_str());
            } else {
                let ambiguous = matches!(current.get(e.ip.as_str()), Some(State::Ambiguous { .. }));
                if ambiguous || e.outcome == Outcome::Ambiguous {
                    e.closed_by = Some(ClosedBy::Ambiguous);
                    e.gap_after = Some(at);
                } else {
                    e.closed_by = Some(ClosedBy::NotHeld);
                    e.not_seen_after = Some(at);
                }
            }
        }

        let mut complete = true;
        for (ip, state) in current {
            while self.disk.claims.len() >= self.cap() && self.evict_closed() {}
            if self.disk.claims.len() >= self.cap() {
                self.disk.counts.refused_full = self.disk.counts.refused_full.saturating_add(1);
                complete = false;
                continue;
            }
            let (opened_after, not_seen_before, gap_before) = match previous {
                None => (OpenedAfter::FirstRetainedPoll, None, None),
                Some(p) if gap || !prior_complete || prior_unresolved.contains(ip) || matches!(state, State::Ambiguous { .. }) => (OpenedAfter::CoverageGap, None, Some(p)),
                Some(p) => (OpenedAfter::Bracketed, Some(p), None),
            };
            let mut e = Entry {
                ip: ip.to_owned(),
                outcome: Outcome::Held,
                client_id: None,
                mac: None,
                connected_at: None,
                name: None,
                link: None,
                label_at: None,
                name_at: None,
                reason: None,
                holders: None,
                first_seen: at,
                last_seen: at,
                opened_after,
                not_seen_before,
                gap_before,
                closed_by: None,
                not_seen_after: None,
                gap_after: None,
            };
            match state {
                State::Held { claim, label } => {
                    e.client_id = Some(claim.client_id.clone());
                    e.mac = Some(claim.mac.clone());
                    e.connected_at = Some(claim.connected_at);
                    e.name = label.and_then(|l| l.name.clone());
                    e.name_at = e.name.as_ref().map(|_| at);
                    e.link = Some(label.map_or(Link::Other, |l| l.link));
                    e.label_at = Some(at);
                }
                State::Ambiguous { reason, holders } => {
                    e.outcome = Outcome::Ambiguous;
                    e.reason = Some(reason);
                    e.holders = Some(holders);
                }
            }
            self.disk.claims.push(e);
        }
        self.disk.last_snapshot_complete = complete;
        // A lowered cap: closed entries first, then the stalest open ones.
        while self.disk.claims.len() > self.cap() {
            if !self.evict_closed() {
                self.evict_open();
            }
        }
        self.disk.last_snapshot_at = Some(at);
        self.disk.last_sequence = support.sequence;
        self.disk.unresolved.clone_from(unresolved);
        self.disk.inventory_failures_seen = support.failures_total;
        self.disk.counts.snapshots_merged = self.disk.counts.snapshots_merged.saturating_add(1);
        self.disk.counts.coverage_gaps = self.disk.counts.coverage_gaps.saturating_add(u64::from(gap));
        true
    }

    /// Write the file whole and atomically (`0600`), within [`MAX_FILE_BYTES`]. Returns the size.
    #[cfg(test)]
    fn save(&mut self, path: &Path, now: f64) -> Result<u64, &'static str> {
        self.save_within(path, now, MAX_FILE_BYTES)
    }

    /// [`DeviceClaims::save`] with a smaller byte limit (for tests). When the file is too large,
    /// the entries that go are chosen once (oldest closed first, then the stalest open), counted
    /// exactly, and the file serialised again once.
    #[cfg(test)]
    fn save_within(&mut self, path: &Path, now: f64, max_bytes: u64) -> Result<u64, &'static str> {
        let dir = ClaimsDirectory::open_private(path.parent().unwrap())?;
        let bytes = self.encode_within(now, max_bytes)?;
        if dir.publish(path.file_name().unwrap().to_str().unwrap(), &bytes)? != Publication::Published {
            return Err("device_claims_durability_unconfirmed");
        }
        Ok(bytes.len() as u64)
    }

    fn encode_within(&mut self, now: f64, max_bytes: u64) -> Result<Vec<u8>, &'static str> {
        self.disk.written_at = if epoch_ok(now) { now } else { self.disk.last_snapshot_at.unwrap_or(0.0) };
        self.disk.claims.sort_by(|a, b| {
            a.first_seen
                .total_cmp(&b.first_seen)
                .then_with(|| a.ip.cmp(&b.ip))
                .then_with(|| a.client_id.cmp(&b.client_id))
                .then_with(|| a.mac.cmp(&b.mac))
        });
        let mut bytes = serde_json::to_vec(&self.disk).map_err(|_| "device_claims_save_failed")?;
        if bytes.len() as u64 > max_bytes {
            let need = bytes.len() as u64 - max_bytes + 64;
            let mut order: Vec<(usize, &Entry)> = self.disk.claims.iter().enumerate().collect();
            order.sort_by(|(_, x), (_, y)| {
                x.open().cmp(&y.open()).then(x.closed_time().total_cmp(&y.closed_time())).then(x.first_seen.total_cmp(&y.first_seen))
            });
            let mut drop_idx = Vec::new();
            let mut freed = 0u64;
            for (i, e) in order {
                if freed >= need {
                    break;
                }
                freed += serde_json::to_vec(e).map_err(|_| "device_claims_save_failed")?.len() as u64 + 1;
                drop_idx.push(i);
            }
            drop_idx.sort_unstable_by(|a, b| b.cmp(a));
            for i in drop_idx {
                let e = self.disk.claims.remove(i);
                if e.open() {
                    self.disk.last_snapshot_complete = false;
                    self.disk.counts.evicted_open = self.disk.counts.evicted_open.saturating_add(1);
                } else {
                    self.disk.counts.evicted_closed = self.disk.counts.evicted_closed.saturating_add(1);
                }
            }
            bytes = serde_json::to_vec(&self.disk).map_err(|_| "device_claims_save_failed")?;
            if bytes.len() as u64 > max_bytes {
                return Err("device_claims_too_large");
            }
        }
        Ok(bytes)
    }

    pub fn entries(&self) -> &[Entry] {
        &self.disk.claims
    }
    pub fn open_entries(&self) -> usize {
        self.disk.claims.iter().filter(|e| e.open()).count()
    }
    pub fn counts(&self) -> Counts {
        self.disk.counts
    }
    pub fn last_snapshot_at(&self) -> Option<f64> {
        self.disk.last_snapshot_at
    }
}

/// The claims part of a fetcher run's status (`controller.device_claims`): shown only when the
/// setting is present.
#[derive(Clone, Debug, Default, Serialize)]
pub struct DeviceClaimsStatus {
    /// "published" for a confirmed snapshot, "off" with the reason otherwise.
    pub state: &'static str,
    /// `new`, `loaded`, `replaced_unreadable`, `unsafe` or `refused` (a path conflict).
    pub file: &'static str,
    pub publication: Publication,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub entries: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub open: Option<usize>,
    pub max_entries: usize,
    /// The totals over the file's life (see [`Counts`]); an overflow is counted here.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub counts: Option<Counts>,
    pub last_error: Option<&'static str>,
}

/// Fold the poll into the pinned claims directory. Only a confirmed publication
/// exports snapshot counts or allows continuity on the next run.
pub(crate) fn run_part(
    cfg: &DeviceClaimsConfig,
    directory: Result<ClaimsDirectory, &'static str>,
    snap: &Snapshot,
    labels: &BTreeMap<String, Label>,
    unresolved: &BTreeSet<String>,
    support: Support,
    now: f64,
) -> DeviceClaimsStatus {
    let mut status = DeviceClaimsStatus { state: "off", max_entries: cfg.max_entries, ..Default::default() };
    if let Err(code) = cfg.validate() {
        status.file = "refused";
        status.last_error = Some(code);
        return status;
    }
    let dir = match directory {
        Ok(dir) => dir,
        Err(code) => {
            status.file = "refused";
            status.last_error = Some(code);
            return status;
        }
    };
    let (mut claims, opened) = match DeviceClaims::open(&dir.path(&cfg.file), &snap.site_id, cfg.max_entries) {
        Ok(x) => x,
        Err(code) => {
            status.file = "unsafe";
            status.last_error = Some(code);
            return status;
        }
    };
    status.file = opened.label();
    if support.sequence.is_none() {
        status.last_error = Some("device_claims_checkpoint_failed");
        return status;
    }
    if !claims.merge_poll(snap, labels, unresolved, support) {
        status.last_error = Some("device_claims_poll_ignored");
        return status;
    }
    let result = claims.encode_within(now, MAX_FILE_BYTES).and_then(|bytes| dir.publish(&cfg.file, &bytes));
    status.record_publication(&claims, result);
    status
}

impl DeviceClaimsStatus {
    pub(crate) fn off(max_entries: usize, code: &'static str) -> Self {
        Self { state: "off", file: "refused", max_entries, last_error: Some(code), ..Default::default() }
    }

    fn record_publication(&mut self, claims: &DeviceClaims, result: Result<Publication, &'static str>) {
        match result {
            Ok(Publication::Published) => {
                self.state = "published";
                self.publication = Publication::Published;
                self.entries = Some(claims.entries().len());
                self.open = Some(claims.open_entries());
                self.counts = Some(claims.counts());
            }
            Ok(outcome) => {
                self.publication = outcome;
                self.last_error = Some("device_claims_durability_unconfirmed");
            }
            Err(code) => self.last_error = Some(code),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use inventory::Claim;

    const SITE: &str = "00000000-0000-4000-8000-000000000001";
    const C1: &str = "00000000-0000-4000-8000-0000000000c1";
    const C2: &str = "00000000-0000-4000-8000-0000000000c2";
    const IP: &str = "192.0.2.21";
    const MAC1: &str = "02:00:00:00:00:01";
    const MAC2: &str = "02:00:00:00:00:02";

    fn claim(id: &str, ip: &str, mac: &str, connected_at: f64) -> Claim {
        Claim { client_id: id.into(), ip: ip.into(), mac: mac.into(), connected_at }
    }

    fn snap(claims: Vec<Claim>, at: f64) -> Snapshot {
        let mut s = Snapshot {
            schema_version: 1,
            site_id: SITE.into(),
            observed_at: at,
            complete: true,
            claims,
            omitted_count: 0,
            snapshot_id: String::new(),
        };
        s.snapshot_id = format!("inv-{at}");
        s
    }

    fn label(name: Option<&str>, link: Link) -> Label {
        Label { name: name.map(str::to_owned), link, conflict: false }
    }

    fn labels(items: &[(&str, Label)]) -> BTreeMap<String, Label> {
        items.iter().map(|(id, l)| ((*id).to_owned(), l.clone())).collect()
    }

    /// The inventory's view for a run that follows `prev` with no failure in between.
    fn after(prev: f64) -> Support {
        Support { prev_success: Some(prev), failures_total: 0, ..Default::default() }
    }

    fn first() -> Support {
        Support { prev_success: None, failures_total: 0, ..Default::default() }
    }

    fn private_dir() -> tempfile::TempDir {
        let dir = tempfile::tempdir().unwrap();
        std::fs::set_permissions(dir.path(), std::os::unix::fs::PermissionsExt::from_mode(0o700)).unwrap();
        dir
    }

    fn held(c: &mut DeviceClaims, id: &str, mac: &str, at: f64, sup: Support) -> bool {
        c.merge(&snap(vec![claim(id, IP, mac, 10.0)], at), &BTreeMap::new(), sup)
    }

    #[test]
    fn a_claim_is_bracketed_by_consecutive_retained_polls_and_closed() {
        let mut c = DeviceClaims::new(SITE, 64);
        let l = labels(&[(C1, label(Some("host A"), Link::Wireless))]);
        let one = snap(vec![claim(C1, IP, MAC1, 10.0)], 1000.0);
        assert!(c.merge(&one, &l, first()));
        let e = &c.entries()[0];
        assert_eq!((e.outcome, e.opened_after, e.not_seen_before, e.closed_by), (Outcome::Held, OpenedAfter::FirstRetainedPoll, None, None));
        assert_eq!((e.name.as_deref(), e.link, e.client_id.as_deref()), (Some("host A"), Some(Link::Wireless), Some(C1)));
        assert!(c.merge(&snap(vec![claim(C1, IP, MAC1, 10.0)], 1060.0), &l, after(1000.0)));
        assert_eq!((c.entries()[0].first_seen, c.entries()[0].last_seen), (1000.0, 1060.0));
        assert!(c.merge(&snap(vec![], 1120.0), &l, after(1060.0)));
        let e = &c.entries()[0];
        assert_eq!((e.last_seen, e.closed_by, e.not_seen_after, e.gap_after), (1060.0, Some(ClosedBy::NotHeld), Some(1120.0), None));
        // Back again: a new entry, bracketed by the retained poll that did not hold it.
        assert!(c.merge(&snap(vec![claim(C1, IP, MAC1, 10.0)], 1180.0), &l, after(1120.0)));
        let e = &c.entries()[1];
        assert_eq!((e.first_seen, e.opened_after, e.not_seen_before, e.gap_before), (1180.0, OpenedAfter::Bracketed, Some(1120.0), None));
        assert_eq!((c.open_entries(), c.counts().snapshots_merged, c.counts().coverage_gaps), (1, 4, 0));
    }

    #[test]
    fn the_client_id_is_part_of_identity() {
        // The same address, hardware address and connection time under another client id is not one
        // continuous holder.
        let mut c = DeviceClaims::new(SITE, 64);
        assert!(held(&mut c, C1, MAC1, 1000.0, first()));
        assert!(held(&mut c, C2, MAC1, 1060.0, after(1000.0)));
        let e = c.entries();
        assert_eq!(e.len(), 2);
        assert_eq!((e[0].client_id.as_deref(), e[0].closed_by, e[0].last_seen, e[0].not_seen_after), (Some(C1), Some(ClosedBy::NotHeld), 1000.0, Some(1060.0)));
        assert_eq!((e[1].client_id.as_deref(), e[1].opened_after, e[1].not_seen_before, e[1].closed_by), (Some(C2), OpenedAfter::Bracketed, Some(1000.0), None));
        // A new hardware address or a new connection time is a new holder too.
        assert!(held(&mut c, C2, MAC2, 1120.0, after(1060.0)));
        assert!(c.merge(&snap(vec![claim(C2, IP, MAC2, 1100.0)], 1180.0), &BTreeMap::new(), after(1120.0)));
        assert_eq!(c.entries().len(), 4);
        assert_eq!(c.open_entries(), 1);
    }

    #[test]
    fn two_holders_of_one_address_are_ambiguous_in_either_row_order() {
        let rows = |flip: bool| {
            let mut r = vec![claim(C1, IP, MAC1, 10.0), claim(C2, IP, MAC1, 10.0)];
            if flip {
                r.reverse();
            }
            r
        };
        let run = |flip: bool| {
            let mut c = DeviceClaims::new(SITE, 64);
            let l = labels(&[(C1, label(Some("host A"), Link::Wired)), (C2, label(Some("host B"), Link::Wired))]);
            c.merge(&snap(vec![claim(C1, IP, MAC1, 10.0)], 1000.0), &l, first());
            c.merge(&snap(rows(flip), 1060.0), &l, after(1000.0));
            c.merge(&snap(rows(flip), 1120.0), &l, after(1060.0));
            // One of them leaves: the address is held again, by the other, as a new holder.
            c.merge(&snap(vec![claim(C2, IP, MAC1, 10.0)], 1180.0), &l, after(1120.0));
            c
        };
        let (a, b) = (run(false), run(true));
        assert_eq!(a.entries(), b.entries());
        let e = a.entries();
        assert_eq!(e.len(), 3);
        // The first holder is closed by the ambiguity; nothing says it kept the address.
        assert_eq!((e[0].outcome, e[0].closed_by, e[0].last_seen, e[0].not_seen_after), (Outcome::Held, Some(ClosedBy::Ambiguous), 1000.0, None));
        // The ambiguous span carries no holder, no name, no hardware address.
        assert_eq!((e[1].outcome, e[1].reason, e[1].holders, e[1].first_seen, e[1].last_seen), (Outcome::Ambiguous, Some(Reason::MultipleClientIds), Some(2), 1060.0, 1120.0));
        assert!(e[1].mac.is_none() && e[1].client_id.is_none() && e[1].name.is_none() && e[1].link.is_none());
        assert_eq!((e[1].closed_by, e[1].not_seen_after), (Some(ClosedBy::Ambiguous), None));
        assert_eq!((e[2].client_id.as_deref(), e[2].opened_after, e[2].not_seen_before), (Some(C2), OpenedAfter::CoverageGap, None));
        // No poll ever has two held entries, or a held and an ambiguous one, for the address.
        for t in [1000.0, 1060.0, 1120.0, 1180.0] {
            let live = e.iter().filter(|x| x.first_seen <= t && t <= x.last_seen).count();
            assert_eq!(live, 1, "{t}");
        }
    }

    #[test]
    fn duplicate_rows_that_disagree_are_ambiguous_in_either_order() {
        let mk = |rows: &[&str]| {
            let clients: Vec<spud_proto::Value> = rows
                .iter()
                .map(|t| spud_proto::strict::parse(t.as_bytes(), &spud_proto::strict::Limits::with_max_bytes(4096)).unwrap())
                .collect();
            inventory::labels(&clients)
        };
        let a = format!(r#"{{"id":"{C1}","name":"host A","type":"WIRED"}}"#);
        let b = format!(r#"{{"id":"{C1}","name":"host B","type":"WIRED"}}"#);
        let same = mk(&[&a, &a]);
        assert!(!same[C1].conflict && same[C1].name.as_deref() == Some("host A"));
        let (ab, ba) = (mk(&[&a, &b]), mk(&[&b, &a]));
        assert_eq!(ab, ba);
        assert!(ab[C1].conflict && ab[C1].name.is_none() && ab[C1].link == Link::Other);
        // A different type is a conflict too, and a third agreeing row does not undo it.
        let c = format!(r#"{{"id":"{C1}","name":"host A","type":"WIRELESS"}}"#);
        assert!(mk(&[&a, &c])[C1].conflict && mk(&[&c, &a, &a])[C1].conflict);
        let rows = vec![claim(C1, IP, MAC1, 10.0), claim(C1, IP, MAC1, 10.0)];
        let mut x = DeviceClaims::new(SITE, 64);
        x.merge(&snap(rows.clone(), 1000.0), &ab, first());
        assert_eq!((x.entries()[0].outcome, x.entries()[0].reason, x.entries()[0].holders), (Outcome::Ambiguous, Some(Reason::ConflictingRows), Some(1)));
        let mut y = DeviceClaims::new(SITE, 64);
        y.merge(&snap(rows, 1000.0), &same, first());
        assert_eq!((y.entries()[0].outcome, y.entries()[0].name.as_deref()), (Outcome::Held, Some("host A")));
    }

    #[test]
    fn continuity_is_claimed_only_across_consecutive_retained_polls() {
        // (a) A poll the claims write lost: T1 saved, T2 merged but not saved, T3 with the inventory
        // having kept T2. The interval is not extended through T2.
        let dir = private_dir();
        let path = dir.path().join(DEFAULT_FILE);
        let (mut c, _) = DeviceClaims::open(&path, SITE, 64).unwrap();
        held(&mut c, C1, MAC1, 1000.0, first());
        c.save(&path, 1001.0).unwrap();
        let (mut lost, opened) = DeviceClaims::open(&path, SITE, 64).unwrap();
        assert_eq!(opened, Opened::Loaded);
        held(&mut lost, C1, MAC1, 1060.0, after(1000.0));
        // not saved: the write failed
        let (mut c, _) = DeviceClaims::open(&path, SITE, 64).unwrap();
        assert!(held(&mut c, C1, MAC1, 1120.0, after(1060.0)));
        let e = c.entries();
        assert_eq!(e.len(), 2);
        assert_eq!((e[0].last_seen, e[0].closed_by, e[0].gap_after, e[0].not_seen_after), (1000.0, Some(ClosedBy::CoverageGap), Some(1120.0), None));
        assert_eq!((e[1].first_seen, e[1].opened_after, e[1].gap_before, e[1].not_seen_before), (1120.0, OpenedAfter::CoverageGap, Some(1000.0), None));
        assert_eq!(c.counts().coverage_gaps, 1);

        // (b) A failed controller read in between: the inventory's failure count moved.
        let mut c = DeviceClaims::new(SITE, 64);
        held(&mut c, C1, MAC1, 1000.0, first());
        held(&mut c, C1, MAC1, 1060.0, Support { prev_success: Some(1000.0), failures_total: 1, ..Default::default() });
        assert_eq!((c.entries()[0].closed_by, c.entries()[1].opened_after), (Some(ClosedBy::CoverageGap), OpenedAfter::CoverageGap));
        // The count is then taken as the new baseline: the next consecutive poll is continuous.
        held(&mut c, C1, MAC1, 1120.0, Support { prev_success: Some(1060.0), failures_total: 1, ..Default::default() });
        assert_eq!((c.entries().len(), c.entries()[1].last_seen), (2, 1120.0));

        // (c) A period with the setting off: the inventory kept polls this file never saw.
        let mut c = DeviceClaims::new(SITE, 64);
        held(&mut c, C1, MAC1, 1000.0, first());
        held(&mut c, C1, MAC1, 1180.0, after(1120.0));
        assert_eq!((c.entries()[0].closed_by, c.entries()[1].gap_before), (Some(ClosedBy::CoverageGap), Some(1000.0)));

        // (d) A gap longer than the stated maximum between two retained polls, even with nothing else amiss.
        let mut c = DeviceClaims::new(SITE, 64);
        held(&mut c, C1, MAC1, 1000.0, first());
        held(&mut c, C1, MAC1, 1000.0 + MAX_POLL_GAP_SECS + 1.0, after(1000.0));
        assert_eq!(c.entries().len(), 2);
        let mut c = DeviceClaims::new(SITE, 64);
        held(&mut c, C1, MAC1, 1000.0, first());
        held(&mut c, C1, MAC1, 1000.0 + MAX_POLL_GAP_SECS, after(1000.0));
        assert_eq!(c.entries().len(), 1);

        // (e) An absent holder after a gap is not said to have left within it.
        let mut c = DeviceClaims::new(SITE, 64);
        held(&mut c, C1, MAC1, 1000.0, first());
        c.merge(&snap(vec![], 1060.0), &BTreeMap::new(), Support { prev_success: Some(1000.0), failures_total: 1, ..Default::default() });
        assert_eq!((c.entries()[0].closed_by, c.entries()[0].not_seen_after, c.entries()[0].gap_after), (Some(ClosedBy::CoverageGap), None, Some(1060.0)));
    }

    #[test]
    fn a_claim_refused_for_room_is_never_given_a_not_seen_before() {
        let mut c = DeviceClaims::new(SITE, MIN_MAX_ENTRIES);
        let many = |n: usize, at: f64| {
            snap((0..n).map(|i| claim(&format!("00000000-0000-4000-8000-{i:012x}"), &format!("192.0.2.{}", i + 1), &format!("02:00:00:00:{i:02x}:01"), 10.0)).collect(), at)
        };
        c.merge(&many(66, 1000.0), &BTreeMap::new(), first());
        assert_eq!((c.entries().len(), c.counts().refused_full), (64, 2));
        // Next poll: two held ones left, so the two refused claims now fit. They were present at the
        // previous poll, which the file did not retain for them.
        c.merge(&many(66, 1060.0), &BTreeMap::new(), after(1000.0));
        assert_eq!(c.counts().refused_full, 4);
        let mut c = DeviceClaims::new(SITE, MIN_MAX_ENTRIES);
        c.merge(&many(66, 1000.0), &BTreeMap::new(), first());
        // At 1060 the first two addresses are gone and the last two (refused before) are present.
        let rest = snap((2..66).map(|i| claim(&format!("00000000-0000-4000-8000-{i:012x}"), &format!("192.0.2.{}", i + 1), &format!("02:00:00:00:{i:02x}:01"), 10.0)).collect(), 1060.0);
        c.merge(&rest, &BTreeMap::new(), after(1000.0));
        for e in c.entries().iter().filter(|e| e.first_seen == 1060.0) {
            assert_eq!((e.opened_after, e.not_seen_before, e.gap_before), (OpenedAfter::CoverageGap, None, Some(1000.0)));
        }
        let admitted: BTreeSet<_> = c.entries().iter().filter(|e| e.first_seen == 1060.0).map(|e| e.ip.as_str()).collect();
        assert_eq!(admitted, BTreeSet::from(["192.0.2.8", "192.0.2.9"]));
        // Entries that were retained continue as before.
        assert!(c.entries().iter().filter(|e| e.first_seen == 1000.0 && e.open()).all(|e| e.last_seen == 1060.0));
    }

    #[test]
    fn old_or_foreign_snapshots_change_nothing() {
        let mut c = DeviceClaims::new(SITE, 64);
        assert!(held(&mut c, C1, MAC1, 1000.0, first()));
        let before = c.clone();
        assert!(!held(&mut c, C1, MAC1, 1000.0, after(1000.0)));
        assert!(!held(&mut c, C1, MAC1, 900.0, after(1000.0)));
        let mut other = snap(vec![], 1100.0);
        other.site_id = "00000000-0000-4000-8000-000000000002".into();
        assert!(!c.merge(&other, &BTreeMap::new(), after(1000.0)));
        assert_eq!(c, before);
    }

    fn many_held(n: usize, at: f64) -> Snapshot {
        assert!(n <= 254);
        snap(
            (0..n)
                .map(|i| claim(
                    &format!("00000000-0000-4000-8000-{i:012x}"),
                    &format!("192.0.2.{}", i + 1),
                    &format!("02:00:00:00:{i:02x}:01"),
                    10.0,
                ))
                .collect(),
            at,
        )
    }

    #[test]
    fn the_entry_cap_evicts_closed_first_then_stalest_open_and_counts_every_one() {
        let mut c = DeviceClaims::new(SITE, MIN_MAX_ENTRIES);
        c.merge(&many_held(64, 1000.0), &BTreeMap::new(), first());
        c.merge(&snap(vec![], 1060.0), &BTreeMap::new(), after(1000.0));
        assert_eq!((c.open_entries(), c.entries().len()), (0, 64));
        c.merge(&many_held(3, 1120.0), &BTreeMap::new(), after(1060.0));
        assert_eq!((c.entries().len(), c.open_entries(), c.counts().evicted_closed, c.counts().refused_full), (64, 3, 3, 0));
        // A lowered cap drops closed entries, then the stalest open ones: counted exactly.
        let mut small = DeviceClaims::new(SITE, 64);
        small.merge(&many_held(10, 1000.0), &BTreeMap::new(), first());
        small.disk.max_entries = 4;
        small.merge(&many_held(10, 1060.0), &BTreeMap::new(), after(1000.0));
        assert_eq!((small.entries().len(), small.counts().evicted_open, small.counts().evicted_closed), (4, 6, 0));
    }

    #[test]
    fn the_byte_cap_drops_by_the_same_rule_with_one_extra_serialisation_and_counts_exactly() {
        let dir = private_dir();
        let path = dir.path().join(DEFAULT_FILE);
        let mut c = DeviceClaims::new(SITE, 2048);
        c.merge(&many_held(100, 1000.0), &BTreeMap::new(), first());
        c.merge(&many_held(40, 1060.0), &BTreeMap::new(), after(1000.0));
        let full = serde_json::to_vec(&c.disk).unwrap().len() as u64;
        let before = (c.entries().len(), c.counts());
        assert_eq!((before.0, c.open_entries()), (100, 40));
        // A limit that needs about a third of the file gone: closed ones go first, none of the open.
        let limit = full * 2 / 3;
        let size = c.save_within(&path, 1061.0, limit).unwrap();
        assert!(size <= limit && size == std::fs::metadata(&path).unwrap().len());
        let dropped = before.0 - c.entries().len();
        assert!(dropped > 0 && c.open_entries() == 40);
        assert_eq!((c.counts().evicted_closed, c.counts().evicted_open), (dropped as u64, 0));
        // A limit that can only be met by dropping open entries counts them as open.
        let mut c2 = DeviceClaims::new(SITE, 2048);
        c2.merge(&many_held(100, 1000.0), &BTreeMap::new(), first());
        let full2 = serde_json::to_vec(&c2.disk).unwrap().len() as u64;
        c2.save_within(&path, 1001.0, full2 / 2).unwrap();
        assert_eq!(c2.counts().evicted_open, 100 - c2.entries().len() as u64);
        assert!(c2.counts().evicted_open > 0 && c2.counts().evicted_closed == 0);
        // A limit below the file's own fixed part is an error, not a silent loss, and the old file stays.
        let kept = std::fs::read(&path).unwrap();
        assert_eq!(c2.save_within(&path, 1002.0, 100).unwrap_err(), "device_claims_too_large");
        assert_eq!(std::fs::read(&path).unwrap(), kept);
    }

    #[test]
    fn the_worst_permitted_input_is_cut_to_the_real_four_mebibyte_limit_and_counted() {
        // 8,192 entries, each with the longest name made of the widest character, a long label.
        let dir = private_dir();
        let path = dir.path().join(DEFAULT_FILE);
        let mut c = DeviceClaims::new(SITE, MAX_MAX_ENTRIES);
        let long = "\u{FFFD}".repeat(inventory::MAX_NAME_CHARS);
        let ids: Vec<String> = (0..MAX_MAX_ENTRIES).map(|i| format!("00000000-0000-4000-8000-{i:012x}")).collect();
        let snapshot = snap(
            ids.iter().enumerate().map(|(i, id)| claim(id, &format!("2001:db8::{i:x}"), &format!("02:00:{:02x}:00:{:02x}:01", i / 256, i % 256), 10.0)).collect(),
            1000.0,
        );
        let l: BTreeMap<String, Label> = ids.iter().map(|id| (id.clone(), label(Some(&long), Link::Wireless))).collect();
        assert!(snapshot.claims.len() <= inventory::MAX_CLIENTS * 5);
        c.merge(&snapshot, &l, first());
        assert_eq!(c.entries().len(), MAX_MAX_ENTRIES);
        let size = c.save(&path, 1001.0).unwrap();
        // 8,192 of the longest entries do not fit 4 MiB: the file is cut to the limit, by the same
        // rule, and every entry that went is counted (all of them open, none closed).
        assert!(size <= MAX_FILE_BYTES && size == std::fs::metadata(&path).unwrap().len(), "{size}");
        let gone = (MAX_MAX_ENTRIES - c.entries().len()) as u64;
        assert!(gone > 0);
        assert_eq!((c.counts().evicted_open, c.counts().evicted_closed), (gone, 0));
        assert_eq!(DeviceClaims::open(&path, SITE, MAX_MAX_ENTRIES).unwrap().1, Opened::Loaded);
    }

    #[test]
    fn a_full_controller_poll_of_two_thousand_rows_is_retained() {
        let clients: Vec<_> = (0..inventory::MAX_CLIENTS).map(|i| {
            let row = format!(r#"{{"id":"00000000-0000-4000-8000-{i:012x}","ipAddress":"2001:db8::{i:x}","macAddress":"02:00:{:02x}:00:{:02x}:01","connectedAt":"2026-01-01T00:00:00Z"}}"#, i / 256, i % 256);
            spud_proto::strict::parse(row.as_bytes(), &spud_proto::strict::Limits::with_max_bytes(4096)).unwrap()
        }).collect();
        let at = 1_767_225_600.0;
        let snapshot = inventory::snapshot(&clients, SITE, at).unwrap();
        assert_eq!((snapshot.claims.len(), snapshot.omitted_count), (2_000, 0));
        let root = private_dir();
        let path = root.path().join(DEFAULT_FILE);
        let mut c = DeviceClaims::new(SITE, DEFAULT_MAX_ENTRIES);
        assert!(c.merge(&snapshot, &inventory::labels(&clients), first()));
        assert!(c.save(&path, at + 1.0).unwrap() < MAX_FILE_BYTES);
        let (back, loaded) = DeviceClaims::open(&path, SITE, DEFAULT_MAX_ENTRIES).unwrap();
        assert_eq!((loaded, back.open_entries()), (Opened::Loaded, 2_000));
    }

    #[test]
    fn the_file_is_owner_only_atomic_and_read_back() {
        let dir = private_dir();
        let path = dir.path().join(DEFAULT_FILE);
        let (mut c, opened) = DeviceClaims::open(&path, SITE, 64).unwrap();
        assert_eq!(opened, Opened::New);
        let l = labels(&[(C1, label(Some("host A"), Link::Wired))]);
        c.merge(&snap(vec![claim(C1, "2001:db8::1", MAC1, 10.0)], 1000.0), &l, first());
        let size = c.save(&path, 1001.0).unwrap();
        assert_eq!(size, std::fs::metadata(&path).unwrap().len());
        assert_eq!(std::os::unix::fs::PermissionsExt::mode(&std::fs::metadata(&path).unwrap().permissions()) & 0o777, 0o600);
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 1);
        let (back, opened) = DeviceClaims::open(&path, SITE, 64).unwrap();
        assert_eq!(opened, Opened::Loaded);
        assert_eq!(back.entries(), c.entries());
        assert_eq!(back.last_snapshot_at(), Some(1000.0));
        let text = std::fs::read_to_string(&path).unwrap();
        assert!(text.contains("randomised hardware address") && text.contains("shorter than the gap between two polls"));
        assert!(text.contains("\"name\":\"host A\"") && text.contains("\"link\":\"wired\"") && text.contains("\"outcome\":\"held\""));
        // Another site's file, a damaged one and a tampered one are replaced, not trusted.
        assert_eq!(DeviceClaims::open(&path, "00000000-0000-4000-8000-000000000002", 64).unwrap().1, Opened::Replaced);
        std::fs::write(&path, b"{").unwrap();
        assert_eq!(DeviceClaims::open(&path, SITE, 64).unwrap().1, Opened::Replaced);
        c.save(&path, 1002.0).unwrap();
        let tampered = std::fs::read_to_string(&path).unwrap().replace(MAC1, "ff:ff:ff:ff:ff:ff");
        std::fs::write(&path, tampered).unwrap();
        assert_eq!(DeviceClaims::open(&path, SITE, 64).unwrap().1, Opened::Replaced);
        // An unsafe file is refused.
        std::fs::set_permissions(&path, std::os::unix::fs::PermissionsExt::from_mode(0o644)).unwrap();
        assert_eq!(DeviceClaims::open(&path, SITE, 64).unwrap_err(), "device_claims_file_unsafe");
    }

    #[test]
    fn a_dedicated_directory_refuses_configured_paths_and_pins_its_inode() {
        let root = private_dir();
        let state = root.path();
        let path = state.join(DIRECTORY);
        fs::DirBuilder::new().create(&path).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();
        let dir = ClaimsDirectory::open(state, &[], None).unwrap();
        let identity = dir.identity().unwrap();
        let alias = state.join("alias");
        std::os::unix::fs::symlink(&path, &alias).unwrap();
        let dangling = state.join("dangling");
        std::os::unix::fs::symlink(path.join("not-created/yet.json"), &dangling).unwrap();
        for other in [path.join("missing.json"), alias.join("missing.json"), dangling] {
            assert!(matches!(ClaimsDirectory::open(state, &[other], Some(identity)), Err("device_claims_path_conflict")));
        }
        let moved = state.join("moved");
        fs::rename(&path, &moved).unwrap();
        fs::create_dir(&path).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();
        assert!(matches!(ClaimsDirectory::open(state, &[], Some(identity)), Err("device_claims_path_conflict")));
        assert_eq!(dir.publish(DEFAULT_FILE, b"marker").unwrap(), Publication::Published);
        assert_eq!(fs::read(moved.join(DEFAULT_FILE)).unwrap(), b"marker");
        assert!(!path.join(DEFAULT_FILE).exists());
        fs::set_permissions(&path, fs::Permissions::from_mode(0o750)).unwrap();
        assert!(matches!(ClaimsDirectory::open(state, &[], None), Err("device_claims_directory_unsafe")));
    }

    #[test]
    fn publication_distinguishes_pre_rename_failure_from_visible_unconfirmed_bytes() {
        let root = private_dir();
        let dir = ClaimsDirectory::open_private(root.path()).unwrap();
        let target = root.path().join(DEFAULT_FILE);
        fs::create_dir(&target).unwrap();
        assert_eq!(dir.publish(DEFAULT_FILE, b"new"), Err("device_claims_save_failed"));
        assert!(target.is_dir());
        fs::remove_dir(&target).unwrap();
        assert_eq!(dir.publish_with(DEFAULT_FILE, b"new", |_| Err(std::io::Error::other("synthetic directory sync failure"))),
            Ok(Publication::DurabilityUnconfirmed));
        assert_eq!(fs::read(&target).unwrap(), b"new");
        assert_eq!(fs::read_dir(root.path()).unwrap().count(), 1);
        assert_eq!(dir.publish(DEFAULT_FILE, b"confirmed"), Ok(Publication::Published));
        assert_eq!(fs::read(&target).unwrap(), b"confirmed");
    }

    #[test]
    fn an_interrupted_checkpoint_cannot_bridge_a_visible_unconfirmed_snapshot() {
        let root = private_dir();
        let path = root.path().join(DEFAULT_FILE);
        let inventory_path = root.path().join(inventory::FILE);
        let dir = ClaimsDirectory::open_private(root.path()).unwrap();
        let mut inv = inventory::Inventory::new();
        let mut c = DeviceClaims::new(SITE, 64);
        let a = snap(vec![claim(C1, IP, MAC1, 10.0)], 1000.0);
        let first = inv.begin_claims_poll(false).unwrap();
        inv.save(&inventory_path).unwrap();
        assert_eq!(first.sequence, Some(1));
        assert!(c.merge_poll(&a, &BTreeMap::new(), &BTreeSet::new(), first));
        let bytes = c.encode_within(1001.0, MAX_FILE_BYTES).unwrap();
        let unconfirmed = dir.publish_with(DEFAULT_FILE, &bytes, |_| Err(std::io::Error::other("synthetic directory sync failure")));
        let mut status = DeviceClaimsStatus::default();
        status.record_publication(&c, unconfirmed);
        assert_eq!((status.publication, status.entries, status.open, status.counts), (Publication::DurabilityUnconfirmed, None, None, None));
        assert_eq!(fs::read(&path).unwrap(), bytes);

        // Simulate a stopped fetcher with only the earlier in-progress checkpoint saved.
        let (mut inv, loaded) = inventory::Inventory::open(&inventory_path).unwrap();
        assert_eq!(loaded, inventory::Opened::Loaded);
        let mut second = inv.begin_claims_poll(false).unwrap();
        assert_eq!((second.sequence, second.prior_confirmed), (Some(2), false));
        // Matching time is insufficient even if another checkpoint carried it.
        second.prev_success = Some(1000.0);
        let (mut c, opened) = DeviceClaims::open(&path, SITE, 64).unwrap();
        assert_eq!(opened, Opened::Loaded);
        let b = snap(vec![claim(C1, IP, MAC1, 10.0)], 1060.0);
        assert!(c.merge_poll(&b, &BTreeMap::new(), &BTreeSet::new(), second));
        assert_eq!(c.entries().len(), 2);
        assert_eq!((c.entries()[0].closed_by, c.entries()[1].opened_after), (Some(ClosedBy::CoverageGap), OpenedAfter::CoverageGap));
    }

    #[test]
    fn round4_ambiguous_record_rejects_a_negative_endpoint_on_reload() {
        let root = private_dir();
        let path = root.path().join(DEFAULT_FILE);
        let mut claims = DeviceClaims::new(SITE, 64);
        let poll = snap(vec![claim(C1, IP, MAC1, 10.0), claim(C2, IP, MAC2, 10.0)], 1000.0);
        assert!(claims.merge_poll(&poll, &BTreeMap::new(), &BTreeSet::new(), first()));
        let bytes = claims.encode_within(1001.0, MAX_FILE_BYTES).unwrap();
        spud_store::fs::write_private_file_atomic(&path, &bytes).unwrap();
        assert_eq!(DeviceClaims::open(&path, SITE, 64).unwrap().1, Opened::Loaded);

        let mut file: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        file["claims"][0]["opened_after"] = "bracketed".into();
        file["claims"][0]["not_seen_before"] = 900.0.into();
        spud_store::fs::write_private_file_atomic(&path, &serde_json::to_vec(&file).unwrap()).unwrap();
        assert_eq!(DeviceClaims::open(&path, SITE, 64).unwrap().1, Opened::Replaced);
    }

    #[test]
    fn a_run_reports_and_a_failure_does_not_stop_it() {
        let dir = private_dir();
        let cfg = DeviceClaimsConfig { file: DEFAULT_FILE.into(), max_entries: 64 };
        let s = snap(vec![claim(C1, IP, MAC1, 10.0)], 1000.0);
        let support = Support { sequence: Some(1), ..first() };
        let run = || run_part(&cfg, ClaimsDirectory::open_private(dir.path()), &s, &BTreeMap::new(), &BTreeSet::new(), support, 1001.0);
        let st = run();
        assert_eq!((st.file, st.entries, st.open, st.last_error, st.publication), ("new", Some(1), Some(1), None, Publication::Published));
        let st = run();
        assert_eq!((st.file, st.last_error, st.entries, st.publication), ("loaded", Some("device_claims_poll_ignored"), None, Publication::NotPublished));
        fs::set_permissions(dir.path().join(DEFAULT_FILE), fs::Permissions::from_mode(0o666)).unwrap();
        let st = run();
        assert_eq!((st.file, st.last_error), ("unsafe", Some("device_claims_file_unsafe")));
    }

    #[test]
    fn open_eviction_leaves_a_gap_after_save_reload_and_readmission() {
        for byte_cap in [false, true] {
            let dir = private_dir();
            let path = dir.path().join(DEFAULT_FILE);
            let mut c = DeviceClaims::new(SITE, 128);
            c.merge(&many_held(100, 1000.0), &BTreeMap::new(), first());
            if byte_cap {
                let cap = serde_json::to_vec(&c.disk).unwrap().len() as u64 / 2;
                c.save_within(&path, 1001.0, cap).unwrap();
            } else {
                c.disk.max_entries = 64;
                c.merge(&many_held(100, 1060.0), &BTreeMap::new(), after(1000.0));
                c.save(&path, 1061.0).unwrap();
            }
            let (mut retained, loaded) = DeviceClaims::open(&path, SITE, 128).unwrap();
            assert_eq!(loaded, Opened::Loaded);
            assert!(!retained.disk.last_snapshot_complete);
            let previous = retained.last_snapshot_at().unwrap();
            let next = previous + 60.0;
            let all = many_held(100, next);
            let evicted = all.claims.iter().find(|c| !retained.entries().iter().any(|e| e.ip == c.ip)).unwrap().ip.clone();
            retained.merge(&all, &BTreeMap::new(), after(previous));
            let entry = retained.entries().iter().find(|e| e.ip == evicted).unwrap();
            assert_eq!((entry.first_seen, entry.not_seen_before, entry.gap_before), (next, None, Some(previous)));
        }
    }

    #[test]
    fn names_keep_their_own_date_counters_saturate_and_overlaps_fail_validation() {
        let dir = private_dir();
        let path = dir.path().join(DEFAULT_FILE);
        let mut c = DeviceClaims::new(SITE, 64);
        let rows = || vec![claim(C1, IP, MAC1, 10.0)];
        c.merge(&snap(rows(), 1000.0), &labels(&[(C1, label(Some("host A"), Link::Wired))]), first());
        c.disk.counts.snapshots_merged = u64::MAX;
        c.save(&path, 1001.0).unwrap();
        let (mut c, loaded) = DeviceClaims::open(&path, SITE, 64).unwrap();
        assert_eq!(loaded, Opened::Loaded);
        c.merge(&snap(rows(), 1060.0), &labels(&[(C1, label(None, Link::Wireless))]), after(1000.0));
        let e = &c.entries()[0];
        assert_eq!((e.name.as_deref(), e.name_at, e.link, e.label_at), (Some("host A"), Some(1000.0), Some(Link::Wireless), Some(1060.0)));
        assert_eq!(c.counts().snapshots_merged, u64::MAX);
        c.disk.claims.push(e.clone());
        c.save(&path, 1061.0).unwrap();
        assert_eq!(DeviceClaims::open(&path, SITE, 64).unwrap().1, Opened::Replaced);
    }

    #[test]
    fn names_are_cleaned_and_the_setting_is_checked() {
        let clients: Vec<spud_proto::Value> = [
            format!("{{\"id\":\"{C1}\",\"name\":\"ro\\u202eot{}\",\"type\":\"wireless\"}}", "x".repeat(100)),
            format!(r#"{{"id":"{C2}","name":"   ","type":"vpn"}}"#),
        ]
        .iter()
        .map(|t| spud_proto::strict::parse(t.as_bytes(), &spud_proto::strict::Limits::with_max_bytes(4096)).unwrap())
        .collect();
        let l = inventory::labels(&clients);
        let first_label = l.get(C1).unwrap();
        assert_eq!(first_label.link, Link::Wireless);
        let name = first_label.name.as_deref().unwrap();
        assert!(name.starts_with("ro\u{FFFD}ot") && name.chars().count() == inventory::MAX_NAME_CHARS && name.ends_with('\u{FFFD}'));
        assert_eq!((l.get(C2).unwrap().name.clone(), l.get(C2).unwrap().link), (None, Link::Other));
        let ok = |f: &str, n: usize| DeviceClaimsConfig { file: f.into(), max_entries: n }.validate();
        assert_eq!(ok("device-claims.json", 64), Ok(()));
        for bad in ["", "x", ".x.json", "a/b.json", "../x.json", "inventory.json", "status.json", "store.json", &"a".repeat(70)] {
            assert_eq!(ok(bad, 64), Err("config_device_claims_file_invalid"), "{bad}");
        }
        for n in [0, 63, 8193] {
            assert_eq!(ok("device-claims.json", n), Err("config_device_claims_entries_out_of_range"));
        }
        let cfg: DeviceClaimsConfig = serde_json::from_str("{}").unwrap();
        assert_eq!((cfg.file.as_str(), cfg.max_entries), (DEFAULT_FILE, DEFAULT_MAX_ENTRIES));
        assert!(serde_json::from_str::<DeviceClaimsConfig>(r#"{"path":"/x"}"#).is_err());
    }
}
