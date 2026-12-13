//! Offline country, region, city and ASN enrichment from local MaxMind DB files.
//!
//! - **Off unless set.** With no database configured, [`Geo::lookup`] still classifies scope and
//!   every public address has no country or ASN; the status says `not_configured`.
//! - **Offline.** Nothing here opens a socket or looks a name up. The databases are local files
//!   the operator placed (GeoLite2 or DB-IP Country, City or ASN in MaxMind DB format 2);
//!   nothing is ever fetched.
//! - **Custody, fail closed.** [`load`] walks every directory above the file (no symbolic link, no
//!   group/other write, root-owned), opens the file once with `O_NOFOLLOW|O_NONBLOCK` and checks
//!   that descriptor's own metadata (regular, single link, no group/other write, no set-id bit,
//!   root-owned, at most [`mmdb::MAX_DB_BYTES`]) before reading a byte; it then hashes exactly the
//!   bytes read and re-checks the name and parent. [`OwnerRule::RootOrSelf`] (this account as owner)
//!   is a test seam only: no command-line flag reaches it. When a pin is given, the SHA-256 of the
//!   bytes read must be the pin. Anything else leaves that source
//!   [`GeoState::Unavailable`] with a fixed reason; the caller carries on without it.
//! - **Local stays local.** [`ScopeRules::classify`] tags private, loopback, link-local, shared
//!   (CGNAT and Tailscale), multicast, unique-local, documentation, benchmarking, reserved and the
//!   site's own inside networks as [`Scope::Local`] before any database is asked, so such an
//!   address is never given a country.
//! - **Sanitised output.** A country is exactly two ASCII letters, upper-cased; an organisation
//!   is printable ASCII from a small set, at most [`MAX_ORG_BYTES`]. Place names keep up to 80
//!   characters, including non-ASCII letters, with whitespace folded to single spaces.
#![forbid(unsafe_code)]

pub mod mmdb;
#[doc(hidden)]
pub mod testing;

use crate::model::normalize_ip;
use ipnet::IpNet;
use serde::Serialize;
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::os::unix::fs::MetadataExt;
use std::path::Path;

/// Longest organisation name kept, bytes.
pub const MAX_ORG_BYTES: usize = 64;
/// Most site inside networks a rule set holds.
pub const MAX_INSIDE_NETWORKS: usize = 256;
/// Most remembered answers (the table is emptied when full).
pub const MAX_CACHE: usize = 65_536;

/// Why an address is local.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum LocalKind {
    /// `0.0.0.0/8`, `::`.
    Unspecified,
    /// `10/8`, `172.16/12`, `192.168/16`.
    Rfc1918,
    /// `127/8`, `::1`.
    Loopback,
    /// `169.254/16`, `fe80::/10`.
    LinkLocal,
    /// `100.64/10` (carrier-grade NAT, also used by Tailscale).
    SharedCgnat,
    /// `224/4`, `ff00::/8`.
    Multicast,
    /// `255.255.255.255`.
    Broadcast,
    /// `fc00::/7` (and the retired `fec0::/10`).
    UniqueLocal,
    /// `192.0.2/24`, `198.51.100/24`, `203.0.113/24`, `2001:db8::/32`, `3fff::/20`.
    Documentation,
    /// `198.18/15`.
    Benchmarking,
    /// Other special-purpose space: `192.0.0/24`, `192.88.99/24`, `240/4`, NAT64, discard,
    /// `2001::/23`, and IPv6 outside `2000::/3`.
    Reserved,
    /// One of the site's own inside networks.
    SiteInside,
}

impl LocalKind {
    /// Stable label.
    pub fn label(self) -> &'static str {
        match self {
            LocalKind::Unspecified => "unspecified",
            LocalKind::Rfc1918 => "rfc1918",
            LocalKind::Loopback => "loopback",
            LocalKind::LinkLocal => "link_local",
            LocalKind::SharedCgnat => "shared_cgnat",
            LocalKind::Multicast => "multicast",
            LocalKind::Broadcast => "broadcast",
            LocalKind::UniqueLocal => "unique_local",
            LocalKind::Documentation => "documentation",
            LocalKind::Benchmarking => "benchmarking",
            LocalKind::Reserved => "reserved",
            LocalKind::SiteInside => "site_inside",
        }
    }
}

/// Where an address belongs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Scope {
    /// Globally routed: a database may be asked.
    Public,
    /// Never given a country or ASN.
    Local(LocalKind),
}

fn in4(ip: u32, net: u32, len: u32) -> bool {
    len == 0 || (ip ^ net) >> (32 - len) == 0
}

fn in6(ip: u128, net: u128, len: u32) -> bool {
    len == 0 || (ip ^ net) >> (128 - len) == 0
}

fn builtin4(ip: Ipv4Addr) -> Option<LocalKind> {
    let v = u32::from(ip);
    let o = |a: u8, b: u8, c: u8, d: u8| u32::from(Ipv4Addr::new(a, b, c, d));
    if v == u32::MAX {
        return Some(LocalKind::Broadcast);
    }
    let table: [(u32, u32, LocalKind); 15] = [
        (o(0, 0, 0, 0), 8, LocalKind::Unspecified),
        (o(10, 0, 0, 0), 8, LocalKind::Rfc1918),
        (o(100, 64, 0, 0), 10, LocalKind::SharedCgnat),
        (o(127, 0, 0, 0), 8, LocalKind::Loopback),
        (o(169, 254, 0, 0), 16, LocalKind::LinkLocal),
        (o(172, 16, 0, 0), 12, LocalKind::Rfc1918),
        (o(192, 0, 0, 0), 24, LocalKind::Reserved),
        (o(192, 0, 2, 0), 24, LocalKind::Documentation),
        (o(192, 88, 99, 0), 24, LocalKind::Reserved),
        (o(192, 168, 0, 0), 16, LocalKind::Rfc1918),
        (o(198, 18, 0, 0), 15, LocalKind::Benchmarking),
        (o(198, 51, 100, 0), 24, LocalKind::Documentation),
        (o(203, 0, 113, 0), 24, LocalKind::Documentation),
        (o(224, 0, 0, 0), 4, LocalKind::Multicast),
        (o(240, 0, 0, 0), 4, LocalKind::Reserved),
    ];
    table.iter().find(|(net, len, _)| in4(v, *net, *len)).map(|(_, _, k)| *k)
}

fn builtin6(ip: Ipv6Addr) -> Option<LocalKind> {
    let v = u128::from(ip);
    if v == 0 {
        return Some(LocalKind::Unspecified);
    }
    if v == 1 {
        return Some(LocalKind::Loopback);
    }
    let w = |segs: [u16; 8]| u128::from(Ipv6Addr::from(segs));
    let table: [(u128, u32, LocalKind); 10] = [
        (w([0xfe80, 0, 0, 0, 0, 0, 0, 0]), 10, LocalKind::LinkLocal),
        (w([0xfec0, 0, 0, 0, 0, 0, 0, 0]), 10, LocalKind::UniqueLocal),
        (w([0xfc00, 0, 0, 0, 0, 0, 0, 0]), 7, LocalKind::UniqueLocal),
        (w([0xff00, 0, 0, 0, 0, 0, 0, 0]), 8, LocalKind::Multicast),
        (w([0x2001, 0x0db8, 0, 0, 0, 0, 0, 0]), 32, LocalKind::Documentation),
        (w([0x3fff, 0, 0, 0, 0, 0, 0, 0]), 20, LocalKind::Documentation),
        (w([0x0064, 0xff9b, 0, 0, 0, 0, 0, 0]), 96, LocalKind::Reserved),
        (w([0x0064, 0xff9b, 0x0001, 0, 0, 0, 0, 0]), 48, LocalKind::Reserved),
        (w([0x0100, 0, 0, 0, 0, 0, 0, 0]), 64, LocalKind::Reserved),
        (w([0x2001, 0, 0, 0, 0, 0, 0, 0]), 23, LocalKind::Reserved),
    ];
    for (net, len, kind) in &table {
        if in6(v, *net, *len) {
            return Some(*kind);
        }
    }
    // Everything outside global unicast 2000::/3.
    if !in6(v, w([0x2000, 0, 0, 0, 0, 0, 0, 0]), 3) {
        return Some(LocalKind::Reserved);
    }
    None
}

/// The rules for [`Scope`]: the built-in special-purpose ranges, then the site's inside networks.
#[derive(Clone, Debug)]
pub struct ScopeRules {
    inside: Vec<IpNet>,
    documentation_is_local: bool,
}

impl Default for ScopeRules {
    fn default() -> Self {
        ScopeRules { inside: Vec::new(), documentation_is_local: true }
    }
}

impl ScopeRules {
    /// Rules with the site's inside networks (at most [`MAX_INSIDE_NETWORKS`]; more are refused).
    pub fn new(inside: Vec<IpNet>) -> Result<ScopeRules, &'static str> {
        if inside.len() > MAX_INSIDE_NETWORKS {
            return Err("geo_too_many_inside_networks");
        }
        Ok(ScopeRules { inside, documentation_is_local: true })
    }

    /// For tests only: documentation ranges count as public so that tests can use them as
    /// stand-ins for internet addresses. Production code never calls this.
    #[doc(hidden)]
    pub fn testing_documentation_is_public(mut self) -> Self {
        self.documentation_is_local = false;
        self
    }

    /// Where `ip` belongs. IPv4-mapped IPv6 addresses are classified as IPv4.
    pub fn classify(&self, ip: IpAddr) -> Scope {
        let ip = normalize_ip(ip);
        let builtin = match ip {
            IpAddr::V4(v4) => builtin4(v4),
            IpAddr::V6(v6) => builtin6(v6),
        };
        match builtin {
            Some(LocalKind::Documentation) if !self.documentation_is_local => {}
            Some(k) => return Scope::Local(k),
            None => {}
        }
        if self.inside.iter().any(|n| n.contains(&ip)) {
            return Scope::Local(LocalKind::SiteInside);
        }
        Scope::Public
    }
}

/// A two-letter country code: ASCII `A`–`Z` only.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct CountryCode([u8; 2]);

impl CountryCode {
    /// Two ASCII letters (either case; stored upper-case). Anything else is refused.
    pub fn parse(s: &str) -> Option<CountryCode> {
        match s.as_bytes() {
            [a, b] if a.is_ascii_alphabetic() && b.is_ascii_alphabetic() => {
                Some(CountryCode([a.to_ascii_uppercase(), b.to_ascii_uppercase()]))
            }
            _ => None,
        }
    }

    /// The code as text.
    pub fn as_str(&self) -> &str {
        std::str::from_utf8(&self.0).unwrap_or("??")
    }

    /// Index `0..676` (for bitsets).
    pub fn index(&self) -> usize {
        usize::from(self.0[0] - b'A') * 26 + usize::from(self.0[1] - b'A')
    }

    /// The code at `index` (inverse of [`CountryCode::index`]).
    pub fn from_index(index: usize) -> Option<CountryCode> {
        if index >= 676 {
            return None;
        }
        let a = u8::try_from(index / 26).ok()?;
        let b = u8::try_from(index % 26).ok()?;
        Some(CountryCode([b'A' + a, b'A' + b]))
    }
}

impl Serialize for CountryCode {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(self.as_str())
    }
}

/// Printable ASCII from a small set (letters, digits, space and `.,-_&'()/+:`), whitespace runs
/// folded, trimmed, at most `max` bytes; `None` when nothing is left. Anything else (control
/// characters, markup, quotes, non-ASCII) is dropped.
pub fn scrub_label(raw: &str, max: usize) -> Option<String> {
    let mut out = String::with_capacity(raw.len().min(max));
    let mut space = false;
    for c in raw.chars() {
        if out.len() >= max {
            break;
        }
        if c.is_whitespace() {
            space = !out.is_empty();
            continue;
        }
        if c.is_ascii_alphanumeric() || ".,-_&'()/+:".contains(c) {
            if space && out.len() + 1 < max {
                out.push(' ');
            }
            space = false;
            out.push(c);
        }
    }
    let trimmed = out.trim_end().to_owned();
    (!trimmed.is_empty()).then_some(trimmed)
}

/// Keep letters, numbers and common place-name punctuation. Folding whitespace and excluding
/// other characters also removes line separators, terminal controls and bidi overrides.
fn place_name(value: &mmdb::Value) -> Option<String> {
    let mut out = String::new();
    let mut remaining = 80;
    let mut space = false;
    for c in value.as_str()?.chars() {
        if c.is_whitespace() {
            space = !out.is_empty();
        } else if c.is_alphanumeric() || ".,'’()-/".contains(c) {
            if remaining <= usize::from(space) {
                break;
            }
            if space {
                out.push(' ');
                remaining -= 1;
                space = false;
            }
            out.push(c);
            remaining -= 1;
        }
    }
    (!out.is_empty()).then_some(out)
}

fn english_name(place: &mmdb::Value) -> Option<String> {
    place.get("names")?.get("en").and_then(place_name)
}

/// What the databases say about one public address.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct GeoInfo {
    /// Country (two letters), when the country database knows it.
    pub country_iso: Option<CountryCode>,
    /// English country name, falling back to the registered country.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub country_name: Option<String>,
    /// First subdivision's English name or ISO code.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub region: Option<String>,
    /// English city name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub city: Option<String>,
    /// Autonomous system number, when the ASN database knows it.
    pub asn: Option<u32>,
    /// Its organisation, scrubbed.
    pub as_org: Option<String>,
}

/// The answer for one address.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Lookup {
    /// Local: never looked up.
    Local(LocalKind),
    /// Public: what the databases said (fields absent when unknown or not configured).
    Public(GeoInfo),
}

/// Which database a file is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GeoKind {
    /// Countries (`database_type` names `Country` or `City`).
    Country,
    /// Autonomous systems (`database_type` names `ASN`).
    Asn,
}

/// Who may own a database file.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OwnerRule {
    /// Root only (production).
    Root,
    /// Root or the account running this program. Tests only: no command-line flag or setting
    /// selects it (the network summary's `geo_owner_self` seam is never set from its arguments).
    RootOrSelf,
}

/// How a database file is accepted.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Custody {
    /// Who may own the file.
    pub owner: OwnerRule,
    /// Lower-case hex SHA-256 the file must have, when pinned.
    pub pinned_sha256: Option<String>,
}

impl Default for Custody {
    fn default() -> Self {
        Custody { owner: OwnerRule::Root, pinned_sha256: None }
    }
}

/// Whether `s` is a SHA-256 pin: 64 lower-case hex characters.
pub fn pin_ok(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// One opened database.
#[derive(Debug)]
pub struct GeoDb {
    reader: mmdb::Reader,
    kind: GeoKind,
    sha256: String,
}

impl GeoDb {
    /// A database from bytes already read (custody is the caller's).
    pub fn from_bytes(bytes: Vec<u8>, kind: GeoKind) -> Result<GeoDb, &'static str> {
        let sha256 = spud_proto::digest::sha256_hex(&bytes).as_str().to_owned();
        GeoDb::from_hashed(bytes, sha256, kind)
    }

    /// A database from bytes already read and hashed by [`load`] (hashed once, not twice).
    fn from_hashed(bytes: Vec<u8>, sha256: String, kind: GeoKind) -> Result<GeoDb, &'static str> {
        let reader = mmdb::Reader::from_bytes(bytes).map_err(mmdb::MmdbError::code)?;
        let t = reader.metadata().database_type.to_ascii_lowercase();
        let fits = match kind {
            GeoKind::Country => t.contains("country") || t.contains("city"),
            GeoKind::Asn => t.contains("asn"),
        };
        if !fits {
            return Err("geo_database_type_mismatch");
        }
        Ok(GeoDb { reader, kind, sha256 })
    }

    /// The reader.
    pub fn reader(&self) -> &mmdb::Reader {
        &self.reader
    }

    fn status(&self) -> GeoSourceStatus {
        let m = self.reader.metadata();
        GeoSourceStatus {
            state: GeoState::Loaded,
            reason: None,
            database_type: scrub_label(&m.database_type, MAX_ORG_BYTES),
            build_epoch: Some(m.build_epoch),
            sha256: Some(self.sha256.clone()),
            bytes: Some(self.reader.len_bytes() as u64),
            lookups: 0,
            answered: 0,
            record_errors: 0,
        }
    }
}

/// The directories above a database file, nearest first, under `owner`: real directories (no
/// symbolic link anywhere on the path), owned by root (or, under the test-only
/// [`OwnerRule::RootOrSelf`], by this account), not writable by group or others. Under
/// `RootOrSelf` only, an ancestor above the immediate parent may be a root-owned sticky directory
/// (the shared temporary directory tests run in). Returns the parent's `(dev, ino)`.
fn check_ancestors(path: &Path, owner: OwnerRule) -> Result<(u64, u64), &'static str> {
    if !path.is_absolute() {
        return Err("geo_path_not_absolute");
    }
    let parent = path.parent().filter(|p| !p.as_os_str().is_empty()).ok_or("geo_parent_directory")?;
    let me = spud_store::fs::current_uid();
    let mut identity = None;
    for (depth, dir) in parent.ancestors().enumerate() {
        let m = std::fs::symlink_metadata(dir).map_err(|_| "geo_parent_directory")?;
        if m.file_type().is_symlink() {
            return Err("geo_parent_symlink");
        }
        let owner_ok = m.uid() == 0 || (owner == OwnerRule::RootOrSelf && m.uid() == me);
        let writable = m.mode() & 0o022 != 0;
        let sticky_root = owner == OwnerRule::RootOrSelf && depth > 0 && m.uid() == 0 && m.mode() & 0o1000 != 0;
        if !m.is_dir() || !owner_ok || (writable && !sticky_root) {
            return Err("geo_parent_directory");
        }
        identity.get_or_insert((m.dev(), m.ino()));
    }
    identity.ok_or("geo_parent_directory")
}

/// Read and open a database file under `custody`. Every refusal is a fixed code.
///
/// Order: the pin's form; every ancestor directory ([`check_ancestors`]); an `lstat` of the name
/// (for the refusal code only); then one descriptor opened relative to the pinned parent with
/// `O_RDONLY|O_NOFOLLOW|O_NONBLOCK|O_CLOEXEC` ([`spud_store::fs::open_regular_reader`]), whose own
/// `fstat` must show a regular single-link file with no group/other write and no set-id or sticky
/// bit, owned as the rule says, at most [`mmdb::MAX_DB_BYTES`] — all **before any byte is read**.
/// Then at most `MAX_DB_BYTES + 1` bytes are read from that descriptor and hashed; the name and the
/// parent must still be the file and directory read (`dev`, `ino`, `uid`); the pin is compared with
/// the hash of exactly those bytes; only then are they parsed.
pub fn load(path: &Path, kind: GeoKind, custody: &Custody) -> Result<GeoDb, &'static str> {
    use std::io::Read;
    if let Some(pin) = &custody.pinned_sha256
        && !pin_ok(pin)
    {
        return Err("geo_pin_invalid");
    }
    let parent_id = check_ancestors(path, custody.owner)?;
    let me = spud_store::fs::current_uid();
    let owner_ok = |uid: u32| uid == 0 || (custody.owner == OwnerRule::RootOrSelf && uid == me);
    let named = std::fs::symlink_metadata(path).map_err(|_| "geo_file_missing")?;
    if named.file_type().is_symlink() {
        return Err("geo_file_symlink");
    }
    if !named.is_file() {
        return Err("geo_file_not_regular");
    }
    let file = spud_store::fs::open_regular_reader(path).map_err(|e| match e {
        spud_store::StoreError::Missing => "geo_file_missing",
        spud_store::StoreError::Symlink => "geo_file_symlink",
        spud_store::StoreError::NotRegular => "geo_file_not_regular",
        spud_store::StoreError::PathChanged => "geo_file_changed",
        _ => "geo_file_read_failed",
    })?;
    let opened = file.metadata().map_err(|_| "geo_file_read_failed")?;
    if !opened.is_file() {
        return Err("geo_file_not_regular");
    }
    if opened.nlink() != 1 {
        return Err("geo_file_hard_linked");
    }
    if opened.mode() & 0o7022 != 0 {
        return Err("geo_file_mode");
    }
    if !owner_ok(opened.uid()) {
        return Err("geo_file_owner");
    }
    if opened.len() > mmdb::MAX_DB_BYTES as u64 {
        return Err("geo_file_too_large");
    }
    let mut bytes = Vec::with_capacity(usize::try_from(opened.len()).unwrap_or(0));
    (&file).take(mmdb::MAX_DB_BYTES as u64 + 1).read_to_end(&mut bytes).map_err(|_| "geo_file_read_failed")?;
    drop(file);
    if bytes.len() > mmdb::MAX_DB_BYTES {
        return Err("geo_file_too_large");
    }
    let sha = spud_proto::digest::sha256_hex(&bytes).as_str().to_owned();
    let after = std::fs::symlink_metadata(path).map_err(|_| "geo_file_changed")?;
    if (after.dev(), after.ino(), after.uid()) != (opened.dev(), opened.ino(), opened.uid()) {
        return Err("geo_file_changed");
    }
    let parent_after = path.parent().and_then(|p| std::fs::symlink_metadata(p).ok()).map(|m| (m.dev(), m.ino()));
    if parent_after != Some(parent_id) {
        return Err("geo_file_changed");
    }
    if let Some(pin) = &custody.pinned_sha256
        && sha != *pin
    {
        return Err("geo_pin_mismatch");
    }
    GeoDb::from_hashed(bytes, sha, kind)
}

/// What a source's state is.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum GeoState {
    /// No file was configured.
    NotConfigured,
    /// The file was accepted.
    Loaded,
    /// The file was refused; nothing of it is used.
    Unavailable,
}

/// The state of one database, for reports.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct GeoSourceStatus {
    /// State.
    pub state: GeoState,
    /// Fixed refusal code when unavailable.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<&'static str>,
    /// `database_type`, scrubbed.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub database_type: Option<String>,
    /// `build_epoch`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub build_epoch: Option<u64>,
    /// SHA-256 of the file read.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
    /// Bytes held in memory.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub bytes: Option<u64>,
    /// Public addresses asked.
    pub lookups: u64,
    /// Of those, answered.
    pub answered: u64,
    /// Records refused as damaged (the address is then unknown).
    pub record_errors: u64,
}

impl GeoSourceStatus {
    /// Not configured.
    pub fn not_configured() -> Self {
        GeoSourceStatus {
            state: GeoState::NotConfigured,
            reason: None,
            database_type: None,
            build_epoch: None,
            sha256: None,
            bytes: None,
            lookups: 0,
            answered: 0,
            record_errors: 0,
        }
    }

    /// Refused with `reason`.
    pub fn unavailable(reason: &'static str) -> Self {
        GeoSourceStatus { state: GeoState::Unavailable, reason: Some(reason), ..Self::not_configured() }
    }
}

/// Both databases' states.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct GeoStatus {
    /// Country database.
    pub country: GeoSourceStatus,
    /// ASN database.
    pub asn: GeoSourceStatus,
}

/// Scope rules, the two optional databases and a bounded answer table.
#[derive(Debug)]
pub struct Geo {
    rules: ScopeRules,
    country: Option<GeoDb>,
    asn: Option<GeoDb>,
    status: GeoStatus,
    cache: HashMap<IpAddr, GeoInfo>,
}

impl Geo {
    /// Scope rules only; no database.
    pub fn new(rules: ScopeRules) -> Geo {
        Geo {
            rules,
            country: None,
            asn: None,
            status: GeoStatus { country: GeoSourceStatus::not_configured(), asn: GeoSourceStatus::not_configured() },
            cache: HashMap::new(),
        }
    }

    /// Use the result of [`load`] (or of [`GeoDb::from_bytes`]) as the database of `kind`. A
    /// refusal is kept as that source's state; a database of the other kind is refused.
    pub fn set(&mut self, kind: GeoKind, opened: Result<GeoDb, &'static str>) {
        let opened = opened.and_then(|db| if db.kind == kind { Ok(db) } else { Err("geo_database_type_mismatch") });
        let (slot, status) = match kind {
            GeoKind::Country => (&mut self.country, &mut self.status.country),
            GeoKind::Asn => (&mut self.asn, &mut self.status.asn),
        };
        match opened {
            Ok(db) => {
                *status = db.status();
                *slot = Some(db);
            }
            Err(reason) => {
                *status = GeoSourceStatus::unavailable(reason);
                *slot = None;
            }
        }
        self.cache.clear();
    }

    /// Whether any database is loaded.
    pub fn any_loaded(&self) -> bool {
        self.country.is_some() || self.asn.is_some()
    }

    /// The states, with lookup counts so far.
    pub fn status(&self) -> &GeoStatus {
        &self.status
    }

    /// The scope rules.
    pub fn rules(&self) -> &ScopeRules {
        &self.rules
    }

    /// Classify `ip` and, when public, ask the loaded databases. Never fails: a damaged record is
    /// counted and the address stays unknown.
    pub fn lookup(&mut self, ip: IpAddr) -> Lookup {
        let ip = normalize_ip(ip);
        if let Scope::Local(k) = self.rules.classify(ip) {
            return Lookup::Local(k);
        }
        if let Some(hit) = self.cache.get(&ip) {
            return Lookup::Public(hit.clone());
        }
        let mut info = GeoInfo::default();
        if let Some(db) = &self.country {
            let st = &mut self.status.country;
            st.lookups = st.lookups.saturating_add(1);
            match db.reader.lookup(ip) {
                Ok(Some((_, v))) => {
                    let code = v
                        .get("country")
                        .and_then(|c| c.get("iso_code"))
                        .or_else(|| v.get("registered_country").and_then(|c| c.get("iso_code")))
                        .and_then(mmdb::Value::as_str)
                        .and_then(CountryCode::parse);
                    if code.is_some() {
                        st.answered = st.answered.saturating_add(1);
                    }
                    info.country_iso = code;
                    info.country_name = v.get("country").and_then(english_name)
                        .or_else(|| v.get("registered_country").and_then(english_name));
                    if let Some(mmdb::Value::Array(regions)) = v.get("subdivisions")
                        && let Some(first) = regions.first()
                    {
                        info.region = english_name(first).or_else(|| first.get("iso_code").and_then(place_name));
                    }
                    info.city = v.get("city").and_then(english_name);
                }
                Ok(None) => {}
                Err(_) => st.record_errors = st.record_errors.saturating_add(1),
            }
        }
        if let Some(db) = &self.asn {
            let st = &mut self.status.asn;
            st.lookups = st.lookups.saturating_add(1);
            match db.reader.lookup(ip) {
                Ok(Some((_, v))) => {
                    info.asn = v
                        .get("autonomous_system_number")
                        .and_then(mmdb::Value::as_u64)
                        .and_then(|n| u32::try_from(n).ok())
                        .filter(|n| *n != 0);
                    if info.asn.is_some() {
                        st.answered = st.answered.saturating_add(1);
                        info.as_org = v
                            .get("autonomous_system_organization")
                            .and_then(mmdb::Value::as_str)
                            .and_then(|o| scrub_label(o, MAX_ORG_BYTES));
                    }
                }
                Ok(None) => {}
                Err(_) => st.record_errors = st.record_errors.saturating_add(1),
            }
        }
        if self.cache.len() >= MAX_CACHE {
            self.cache.clear();
        }
        self.cache.insert(ip, info.clone());
        Lookup::Public(info)
    }
}

#[cfg(test)]
mod tests;
