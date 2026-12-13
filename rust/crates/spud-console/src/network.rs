//! Private daily network summaries. The writer is a separate, file-only tool.

use std::{
    collections::BTreeMap,
    fs::{self, File, Metadata},
    io::Read,
    net::IpAddr,
    os::{
        fd::{AsFd, AsRawFd},
        unix::fs::MetadataExt,
    },
    path::{Component, Path, PathBuf},
    time::{Duration, Instant},
};

use serde::Deserialize;
use spud_proto::strict::{self, Limits};
use spud_store::{StoreError, fs as private_fs};
use time::{Date, OffsetDateTime, macros::format_description};

use crate::{
    error::{ConsoleError, Result},
    sources::{Reading, Why},
};

const SCHEMA: &str = "spudguard.network_summary/v1";
const DAY_SECONDS: u64 = 86_400;
pub(crate) const MAX_DOCUMENT_BYTES: u64 = 8 * 1024 * 1024;
pub(crate) const MAX_DIRECTORY_ENTRIES: usize = 4096;
pub(crate) const DEADLINE: Duration = Duration::from_secs(2);
pub(crate) const MAX_HTML_BYTES: usize = 4 * 1024 * 1024;
const INVALID_DOCUMENT: &str = "The summary file is invalid.";
const TIMED_OUT: &str = "Reading the network summary took too long.";
/// Strict-parse limits for one summary document. They must accept every document the writer
/// (`spud-network-summary`) can produce at its caps; `network_a_saturated_document_parses_and_
/// renders_inside_the_console_budgets` builds that document (every list full, every text at its
/// longest) and checks it against these limits and [`MAX_HTML_BYTES`]. Measured 2026-12-09 at the
/// writer's caps: about 7.5 MB and 242,000 values; the value budget (300,000) keeps a quarter in
/// reserve. The reader checks these limits with `strict::validate`, which builds no parse tree.
pub(crate) const JSON_LIMITS: Limits = Limits {
    max_bytes: MAX_DOCUMENT_BYTES as usize,
    max_depth: 16,
    max_string_bytes: 4096,
    max_container_items: 4096,
    max_total_values: 300_000,
    allow_floats: true,
};

pub(crate) fn date(s: &str) -> Option<Date> {
    let b = s.as_bytes();
    if !matches!(b, [_, _, _, _, b'-', _, _, b'-', _, _])
        || b.iter().enumerate().any(|(i, b)| i != 4 && i != 7 && !b.is_ascii_digit())
    {
        return None;
    }
    Date::parse(s, format_description!("[year]-[month]-[day]")).ok()
}

pub(crate) fn query(raw: Option<&str>) -> Result<Option<Date>> {
    match raw {
        None | Some("") => Ok(None),
        Some(q) => q.strip_prefix("day=").and_then(date).map(Some).ok_or_else(ConsoleError::invalid_query),
    }
}

#[derive(Debug, PartialEq)]
pub(crate) struct Report {
    pub day: Date,
    pub older_than_yesterday: bool,
    pub previous: Option<Date>,
    pub next: Option<Date>,
    pub summary: Reading<Summary>,
}

pub(crate) fn read(directory: &Path, selected: Option<Date>, now: f64, deadline: Instant) -> Reading<Report> {
    reading(read_directory(directory, selected, now, deadline))
}

pub(crate) fn reading<T>(result: std::result::Result<T, &'static str>) -> Reading<T> {
    match result {
        Ok(value) => Reading::Available(value),
        Err(reason) => Reading::Unavailable(Why::NetworkSummary(reason)),
    }
}

fn remaining(deadline: Instant) -> std::result::Result<(), &'static str> {
    if Instant::now() < deadline { Ok(()) } else { Err(TIMED_OUT) }
}

const DIRECTORY_ERROR: &str = "The summaries folder could not be read as a private folder.";

fn file_error(error: StoreError) -> &'static str {
    match error {
        StoreError::TooLarge => "The summary file is too large.",
        StoreError::Symlink => "The summary file is a symbolic link.",
        StoreError::NotRegular => "The summary is not a regular file.",
        StoreError::Missing => "The summary file is missing.",
        _ => "The summary file could not be read as a private file.",
    }
}

fn read_directory(
    dir: &Path,
    selected: Option<Date>,
    now: f64,
    deadline: Instant,
) -> std::result::Result<Report, &'static str> {
    if !dir.is_absolute() || dir.components().any(|c| c == Component::ParentDir) {
        return Err(DIRECTORY_ERROR);
    }
    // Strip trailing separators before the no-follow metadata checks.
    let dir: PathBuf = dir.components().collect();
    remaining(deadline)?;
    let before = private_fs::check_private_dir(&dir).map_err(|_| DIRECTORY_ERROR)?;
    // O_DIRECTORY prevents opening a regular file here, including a SQLite database.
    // O_NOFOLLOW applies to the directory itself, even across a final-component swap.
    use nix::fcntl::{OFlag, open};
    let flags = OFlag::O_RDONLY | OFlag::O_DIRECTORY | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC;
    let opened = File::from(open(&dir, flags, nix::sys::stat::Mode::empty()).map_err(|_| DIRECTORY_ERROR)?);
    let meta = opened.metadata().map_err(|_| DIRECTORY_ERROR)?;
    if private_fs::inode_of(&meta) != private_fs::inode_of(&before)
        || !meta.is_dir()
        || meta.uid() != private_fs::current_uid()
        || meta.mode() & 0o077 != 0
        || private_fs::inode_of(&private_fs::check_private_dir(&dir).map_err(|_| DIRECTORY_ERROR)?)
            != private_fs::inode_of(&meta)
    {
        return Err(DIRECTORY_ERROR);
    }
    let today = Some(now)
        .filter(|n| n.is_finite() && *n >= 0.0)
        .and_then(|n| OffsetDateTime::from_unix_timestamp(n.floor() as i64).ok())
        .map(|t| t.date())
        .ok_or("The current day could not be determined.")?;

    let mut days = BTreeMap::new();
    // Both listing and opening now use the pinned directory. Procfs supplies
    // the directory path to std::fs::read_dir, which takes only a pathname.
    let pinned = PathBuf::from(format!("/proc/self/fd/{}", opened.as_raw_fd()));
    for (i, entry) in fs::read_dir(&pinned).map_err(|_| DIRECTORY_ERROR)?.enumerate() {
        remaining(deadline)?;
        if i == MAX_DIRECTORY_ENTRIES {
            return Err("The summaries folder has too many entries.");
        }
        let entry = entry.map_err(|_| DIRECTORY_ERROR)?;
        let name = entry.file_name();
        if let Some(day) = name.to_str().and_then(|n| n.strip_suffix(".json")).and_then(date)
            && day < today
        {
            days.insert(day, entry.file_type().map_err(|_| DIRECTORY_ERROR)?.is_file());
        }
    }
    let day = match selected {
        Some(day) => day,
        None => *days.last_key_value().ok_or("There are no daily summaries yet.")?.0,
    };
    let summary = if days.contains_key(&day) {
        reading(read_document(&opened, &pinned, day, deadline))
    } else {
        reading(Err("There is no summary for that day."))
    };
    let older_than_yesterday = selected.is_none() && today.previous_day().is_some_and(|yesterday| day < yesterday);
    let previous = days.range(..day).rev().find_map(|(&d, &regular)| regular.then_some(d));
    let next = days
        .range((std::ops::Bound::Excluded(day), std::ops::Bound::Unbounded))
        .find_map(|(&d, &regular)| regular.then_some(d));
    Ok(Report { day, older_than_yesterday, previous, next, summary })
}

fn read_document(
    dir: &File,
    pinned: &Path,
    day: Date,
    deadline: Instant,
) -> std::result::Result<Summary, &'static str> {
    remaining(deadline)?;
    let name = format!("{day}.json");
    let path = pinned.join(&name);
    let rule = private_fs::ModeRule::OwnerOnly;
    let listed = private_fs::check_private_file(&path, rule).map_err(file_error)?;
    if listed.len() > MAX_DOCUMENT_BYTES {
        return Err(file_error(StoreError::TooLarge));
    }
    remaining(deadline)?;
    // The store gate protects the open and registration. The returned handle
    // retains a name/inode lease, with no lifecycle mutex held across reads.
    let file = private_fs::open_regular_reader_at(dir.as_fd(), name.as_ref()).map_err(file_error)?;
    let before = file.metadata().map_err(|e| file_error(e.into()))?;
    verify_file(&before, private_fs::current_uid())?;
    if private_fs::inode_of(&listed) != private_fs::inode_of(&before) {
        return Err(file_error(StoreError::PathChanged));
    }
    let mut bytes = Vec::new();
    let mut source = (&file).take(MAX_DOCUMENT_BYTES + 1);
    let mut block = [0; 16 * 1024];
    loop {
        remaining(deadline)?;
        let n = source.read(&mut block).map_err(|e| file_error(e.into()))?;
        if n == 0 {
            break;
        }
        bytes.extend_from_slice(block.get(..n).ok_or(INVALID_DOCUMENT)?);
    }
    let after = file.metadata().map_err(|e| file_error(e.into()))?;
    verify_file(&after, private_fs::current_uid())?;
    if file_changed(&before, &after, bytes.len() as u64) {
        return Err("The summary file changed while it was being read.");
    }
    drop(file);
    remaining(deadline)?;
    parse_summary(&bytes, day)
}

fn verify_file(meta: &Metadata, uid: u32) -> std::result::Result<(), &'static str> {
    if meta.uid() != uid {
        return Err(file_error(StoreError::WrongOwner));
    }
    private_fs::check_private_meta(meta, private_fs::ModeRule::OwnerOnly).map_err(file_error)?;
    if meta.len() > MAX_DOCUMENT_BYTES {
        return Err(file_error(StoreError::TooLarge));
    }
    Ok(())
}

fn file_changed(before: &Metadata, after: &Metadata, bytes_read: u64) -> bool {
    before.len() != bytes_read
        || before.len() != after.len()
        || (before.mtime(), before.mtime_nsec()) != (after.mtime(), after.mtime_nsec())
        || (before.ctime(), before.ctime_nsec()) != (after.ctime(), after.ctime_nsec())
}

fn parse_summary(bytes: &[u8], day: Date) -> std::result::Result<Summary, &'static str> {
    // Check skipped members too, then deserialize the typed projection. `validate` accepts
    // exactly what `parse` does but builds no tree, so the check adds no transient copy of
    // the document (about 17 MB for a saturated summary) to the reader's peak memory.
    strict::validate(bytes, &JSON_LIMITS).map_err(|_| INVALID_DOCUMENT)?;
    let summary: Summary = serde_json::from_slice(bytes).map_err(|_| INVALID_DOCUMENT)?;
    if summary.schema != SCHEMA {
        return Err("The summary format is not supported.");
    }
    let start = day.midnight().assume_utc().unix_timestamp();
    if u64::try_from(start).ok() != Some(summary.period.from_unix)
        || summary.period.to_unix.checked_sub(summary.period.from_unix) != Some(DAY_SECONDS)
    {
        return Err("The summary does not cover the full UTC day in its filename.");
    }
    if summary.lateral_sweeps.as_ref().is_some_and(|sweeps| !sweeps.possible(&summary.period)) {
        return Err(INVALID_DOCUMENT);
    }
    Ok(summary)
}

// The console intentionally decodes this file format without linking the collector.
// Fields added to v1 can be ignored. Options also cover the two v1 writer layouts.
#[derive(Debug, PartialEq, Deserialize)]
pub(crate) struct Summary {
    pub schema: String,
    pub generated_at_unix: u64,
    pub period: Period,
    pub coverage: Coverage,
    pub inputs: Inputs,
    pub networks: Vec<Network>,
    pub outside_to_outside: Traffic,
    pub devices_top: Vec<Device>,
    pub devices_seen: u64,
    pub doors: Doors,
    pub upload_destinations_top: Vec<Upload>,
    pub protocols: Vec<Protocol>,
    pub alerts: Option<Alerts>,
    pub gateway_events: Option<Gateway>,
    pub caps_hit: Vec<Cap>,
    pub limits: Vec<String>,
    /// Written only when the summary was run with offline GeoIP/ASN databases.
    pub geo_summary: Option<GeoSummary>,
    /// Written only when the summary was run with a device profile state.
    pub device_profiles: Option<Profiles>,
    /// Written only with `device_profiles`.
    pub device_deviations: Option<Vec<Deviation>>,
    /// Written only when an established device swept the inside that day.
    pub lateral_sweeps: Option<LateralSweeps>,
}

#[derive(Debug, PartialEq, Deserialize)]
pub(crate) struct Period {
    pub from_unix: u64,
    pub to_unix: u64,
}

#[derive(Debug, PartialEq, Deserialize)]
pub(crate) struct Coverage {
    pub slot_secs: u64,
    pub slot_secs_source: Option<String>,
    pub slots_expected: u64,
    pub slots_complete: u64,
    pub slots_partial: u64,
    #[serde(alias = "slots_without_verified_coverage")]
    pub slots_missing: u64,
    pub slots_without_trailer: Option<u64>,
    pub slots_with_blocks_not_counted: Option<u64>,
    pub slots_with_restart_segments: Option<u64>,
    pub partial_reasons: Option<Counts>,
    pub slots_with_overflow: u64,
    pub keyed: Option<Traffic>,
    pub folded: Traffic,
    pub trailer_flows: Option<u64>,
    pub trailer_flows_saturated: Option<bool>,
    #[serde(alias = "no_verified_coverage_ranges")]
    pub missing_ranges: Vec<MissingRange>,
    #[serde(alias = "no_verified_coverage_means")]
    pub missing_means: String,
    pub gateway_topology_configured: bool,
    pub flows_by_vantage: Counts,
    pub flows_by_vantage_saturated: Option<bool>,
    pub inside_to_inside: Inside,
}

pub(crate) type Counts = BTreeMap<String, u64>;

#[derive(Debug, PartialEq, Deserialize)]
pub(crate) struct Inputs {
    pub summary_lines: u64,
    pub summary_lines_refused: Counts,
    pub summary_lines_other_slot_length: Option<u64>,
    pub blocks_checked: Option<u64>,
    pub blocks_not_counted: Option<Counts>,
    pub blocks_other_slot_length: Option<u64>,
    pub writer_starts: Option<u64>,
    pub writer_starts_found: Option<Counts>,
    pub rotated_file_read: bool,
    #[serde(alias = "earliest_checked_slot")]
    pub earliest_slot_in_files: Option<u64>,
    #[serde(alias = "latest_checked_slot")]
    pub latest_slot_in_files: Option<u64>,
}

#[derive(Debug, PartialEq, Deserialize)]
pub(crate) struct MissingRange {
    pub from_unix: u64,
    pub to_unix: u64,
    pub slots: u64,
    pub place: String,
}

#[derive(Debug, PartialEq, Deserialize)]
pub(crate) struct Inside {
    pub seen: bool,
    pub statement: String,
    pub slots_checked: Option<u64>,
    pub never_seen_means: Option<String>,
    pub traffic: Traffic,
    pub pairs_seen: Vec<PairSeen>,
    pub pairs_not_seen: Vec<PairNotSeen>,
}

#[derive(Debug, PartialEq, Deserialize)]
pub(crate) struct PairSeen {
    pub src_network: String,
    pub dst_network: String,
    pub traffic: Traffic,
}

#[derive(Debug, PartialEq, Deserialize)]
pub(crate) struct PairNotSeen {
    pub src_network: String,
    pub dst_network: String,
    pub word: String,
    pub vantage: String,
}

#[derive(Debug, PartialEq, Deserialize)]
pub(crate) struct Traffic {
    pub flows: u64,
    pub bytes_no_sampling_stated: Option<u64>,
    pub bytes_sampled: Option<u64>,
    pub bytes_sampling_mixed: Option<u64>,
    pub bytes_sampling_unknown: Option<u64>,
    pub flows_without_bytes: u64,
    pub saturated: bool,
}

#[derive(Debug, PartialEq, Deserialize)]
pub(crate) struct Network {
    pub name: String,
    pub cidr: ipnet::IpNet,
    pub to_internet: Traffic,
    pub from_internet: Traffic,
    pub to_inside: Traffic,
    pub from_inside: Traffic,
    pub devices_seen: u64,
    pub devices_seen_at_least: bool,
}

#[derive(Debug, PartialEq, Deserialize)]
pub(crate) struct Device {
    pub address: IpAddr,
    pub network: String,
    pub sent: Traffic,
    pub received: Traffic,
}

#[derive(Debug, PartialEq, Deserialize)]
pub(crate) struct Doors {
    pub rule: String,
    pub min_outside_addresses: u64,
    pub window_secs: u64,
    pub found: u64,
    pub items: Vec<Door>,
    pub door_table_read: bool,
    pub table_inventory: Option<TableInventory>,
}

#[derive(Debug, PartialEq, Deserialize)]
pub(crate) struct Door {
    pub inside: IpAddr,
    pub network: String,
    pub proto: u8,
    pub proto_name: Option<String>,
    pub port: u16,
    pub outside_count: u64,
    pub outside_count_at_least: bool,
    pub outside_addresses: Vec<IpAddr>,
    pub first_slot_unix: Option<u64>,
    pub last_slot_unix: Option<u64>,
    pub met_rule_slot_unix: Option<u64>,
    pub from_outside: Traffic,
    pub to_outside_listed_peers: Option<Traffic>,
    pub inside_to_listed_addresses_any_port: Option<Traffic>,
    pub seen_before_period_in_files: bool,
    pub new_in_period: Option<bool>,
    pub door_table: Option<DoorTable>,
}

#[derive(Debug, PartialEq, Deserialize)]
pub(crate) struct DoorTable {
    pub first_seen: f64,
    pub last_seen: f64,
    pub learned: bool,
    pub outside_count: u64,
    pub outside_count_at_least: bool,
    pub bytes_from_outside: Option<u64>,
    pub bytes_to_outside: Option<u64>,
}

#[derive(Debug, PartialEq, Deserialize)]
pub(crate) struct TableInventory {
    pub means: String,
    pub doors: u64,
    pub learned: u64,
    pub items: Vec<TableDoor>,
}

#[derive(Debug, PartialEq, Deserialize)]
pub(crate) struct TableDoor {
    pub inside: IpAddr,
    pub network: String,
    pub proto: u8,
    pub proto_name: Option<String>,
    pub port: u16,
    pub learned: bool,
    pub door_table: DoorTable,
    pub met_rule_in_period: bool,
}

#[derive(Debug, PartialEq, Deserialize)]
pub(crate) struct Upload {
    pub inside: IpAddr,
    pub inside_network: String,
    pub outside: IpAddr,
    pub traffic: Traffic,
    pub geo: Option<UploadGeo>,
}

#[derive(Debug, PartialEq, Deserialize)]
pub(crate) struct UploadGeo {
    pub country_iso: Option<String>,
    pub asn: Option<u32>,
    pub as_org: Option<String>,
}

// GeoIP/ASN and device profile members. Each is optional in the document; within one,
// only the figures the page shows are decoded.
#[derive(Debug, PartialEq, Deserialize)]
pub(crate) struct GeoSummary {
    pub geo_status: GeoStatus,
    pub lines_with_outside_peer: u64,
    pub countries_seen: u64,
    pub top_countries: Vec<GeoCountry>,
    pub asns_seen: u64,
    pub asns_seen_at_least: bool,
    pub top_asns: Vec<GeoAsn>,
    pub no_country: GeoTraffic,
    pub local_space_flows: Counts,
    pub new_countries_seen: Vec<NewCountry>,
    pub new_countries_known: bool,
    pub means: String,
}

#[derive(Debug, PartialEq, Deserialize)]
pub(crate) struct GeoStatus {
    pub country: GeoSource,
    pub asn: GeoSource,
}

#[derive(Debug, PartialEq, Deserialize)]
pub(crate) struct GeoSource {
    pub state: String,
    pub reason: Option<String>,
    pub database_type: Option<String>,
    pub build_epoch: Option<u64>,
    pub sha256: Option<String>,
    pub lookups: u64,
    pub answered: u64,
    pub record_errors: u64,
}

#[derive(Debug, PartialEq, Deserialize)]
pub(crate) struct GeoTraffic {
    pub flows: u64,
    pub bytes_to: u64,
    pub bytes_from: u64,
    pub saturated: bool,
}

#[derive(Debug, PartialEq, Deserialize)]
pub(crate) struct GeoCountry {
    pub country: String,
    pub traffic: GeoTraffic,
}

#[derive(Debug, PartialEq, Deserialize)]
pub(crate) struct GeoAsn {
    pub asn: u32,
    pub org: Option<String>,
    pub traffic: GeoTraffic,
}

#[derive(Debug, PartialEq, Deserialize)]
pub(crate) struct NewCountry {
    pub country: String,
    pub first_device: IpAddr,
    pub hour_start_unix: u64,
}

#[derive(Debug, PartialEq, Deserialize)]
pub(crate) struct Profiles {
    pub state_loaded: String,
    pub state_reject_reason: Option<String>,
    pub devices_tracked: u64,
    pub devices_cap: u64,
    pub established: u64,
    pub learning: u64,
    pub active_in_period: u64,
    pub by_character: Counts,
    pub cards: Vec<Card>,
    pub cards_omitted: u64,
    pub lines_considered: u64,
    pub lines_already_learned: u64,
    pub lines_late: u64,
    pub evicted_learning: u64,
    pub evicted_stale: u64,
    pub refused_full_lines: u64,
    pub suppressed_learning: Counts,
    pub information_only: Counts,
    pub folded_repeats: u64,
    pub deviations_omitted: u64,
    pub dns: Option<ProfileDns>,
    pub settings: ProfileSettings,
    pub means: String,
}

#[derive(Debug, PartialEq, Deserialize)]
pub(crate) struct ProfileDns {
    pub rows_read: u64,
    pub rows_refused: Counts,
    pub rows_used: u64,
    pub rows_already_learned: u64,
    #[serde(default)]
    pub partial: bool,
}

#[derive(Debug, PartialEq, Deserialize)]
pub(crate) struct ProfileSettings {
    pub min_active_days: u32,
    pub min_active_slots: u64,
    pub cooldown_secs: u64,
    pub utc_offset_secs: i32,
}

#[derive(Debug, PartialEq, Deserialize)]
pub(crate) struct Card {
    pub address: IpAddr,
    pub network: Option<String>,
    pub label: Option<String>,
    pub asset_id: Option<String>,
    pub maturity: String,
    pub character: String,
    pub active_days: u32,
    pub active_slots: u64,
    pub learning_days_needed: u32,
    pub learning_slots_needed: u64,
    pub first_seen_unix: u64,
    pub last_seen_unix: u64,
    pub active_in_period: bool,
    pub active_hours_weekday: Vec<u8>,
    pub active_hours_weekend: Vec<u8>,
    pub top_countries: Vec<CountedKey>,
    pub countries_learned: u64,
    pub top_asns: Vec<CardAsn>,
    pub asns_learned: u64,
    pub top_ports: Vec<CardPort>,
    pub inside_peers_learned: u64,
    pub inside_networks_reached: Vec<String>,
    pub typical_hour: TypicalHour,
    pub period_flows: u64,
    pub period_bytes_out: u64,
    pub period_bytes_in: u64,
    pub dns: Option<CardDns>,
    pub recent_deviations: Vec<RecentDeviation>,
}

#[derive(Debug, PartialEq, Deserialize)]
pub(crate) struct CountedKey {
    pub key: String,
    pub count: u64,
}

#[derive(Debug, PartialEq, Deserialize)]
pub(crate) struct CardAsn {
    pub asn: u32,
    pub org: Option<String>,
    pub count: u64,
}

#[derive(Debug, PartialEq, Deserialize)]
pub(crate) struct CardPort {
    pub proto: u8,
    pub port: u16,
    pub sensitive: Option<String>,
    pub count: u64,
}

#[derive(Debug, PartialEq, Deserialize)]
pub(crate) struct TypicalHour {
    pub hours_sampled: u64,
    pub flows_p50: u64,
    pub bytes_out_p50: u64,
    pub bytes_out_p95: u64,
    pub bytes_in_p50: u64,
    pub upload_ratio_milli_p50: u64,
}

#[derive(Debug, PartialEq, Deserialize)]
pub(crate) struct CardDns {
    pub maturity: String,
    pub hours: u64,
    pub queries_p50: u64,
    pub nxdomain_milli_p50: u64,
    pub doh_seen: bool,
    pub first_seen_recent: Vec<String>,
}

#[derive(Debug, PartialEq, Deserialize)]
pub(crate) struct RecentDeviation {
    pub hour_start_unix: u64,
    pub severity: String,
    pub reasons: Vec<String>,
}

#[derive(Debug, PartialEq, Deserialize)]
pub(crate) struct Deviation {
    pub device: IpAddr,
    pub network: Option<String>,
    pub label: Option<String>,
    pub character: String,
    pub hour_start_unix: u64,
    pub last_hour_start_unix: u64,
    pub repeat_count: u64,
    pub severity: String,
    pub score: u32,
    pub reasons: Vec<String>,
    pub correlation: Option<String>,
    pub evidence: Vec<DeviationEvidence>,
    #[serde(default)]
    pub evidence_omitted: u64,
}

#[derive(Debug, PartialEq, Deserialize)]
pub(crate) struct DeviationEvidence {
    pub reason: String,
    pub observed: String,
    pub baseline: Option<String>,
}

// The inside sweeps (`spud-flow`'s `device_profile::sweeps`). Every code is an enum, so one this
// build does not know makes the file invalid, and the writer's sentences are checked for being
// text and dropped: the page has its own words. The caps below are the writer's.
/// Entries the writer lists (`MAX_LISTED_SWEEPS`).
pub(crate) const MAX_LISTED_SWEEPS: usize = 32;
/// New inside peers it counts in one hour (`MAX_HOUR_NEW_PEERS`); more is "or more".
const MAX_HOUR_NEW_PEERS: u64 = 64;
/// Targets of management ports it counts in one hour (`MAX_HOUR_TARGETS`).
const MAX_HOUR_TARGETS: u64 = 16;
/// Its `MANAGEMENT_PORTS`, with names for the page.
const MANAGEMENT_PORTS: &[(u16, &str)] = &[
    (22, "SSH"),
    (23, "Telnet"),
    (135, "Windows"),
    (139, "Windows"),
    (445, "Windows file sharing"),
    (1433, "SQL Server"),
    (2375, "Docker"),
    (2376, "Docker"),
    (3306, "MySQL"),
    (3389, "Remote Desktop"),
    (5432, "PostgreSQL"),
    (5900, "VNC"),
    (5985, "Windows remote management"),
    (5986, "Windows remote management"),
    (6379, "Redis"),
    (6443, "Kubernetes"),
    (8006, "Proxmox"),
    (8443, "admin page"),
    (8787, "admin page"),
    (9090, "admin page"),
    (9200, "Elasticsearch"),
    (10250, "Kubernetes node"),
    (27017, "MongoDB"),
];

/// What a management port is for.
pub(crate) fn management_port(port: u16) -> Option<&'static str> {
    MANAGEMENT_PORTS.iter().find_map(|(p, name)| (*p == port).then_some(*name))
}

/// Text that is in the file and never on the page.
#[derive(Debug, PartialEq, Deserialize)]
#[serde(from = "String")]
pub(crate) struct Unshown;

impl From<String> for Unshown {
    fn from(_: String) -> Self {
        Unshown
    }
}

#[derive(Debug, PartialEq, Deserialize)]
pub(crate) enum SweepAuthority {
    #[serde(rename = "none")]
    None,
}

#[derive(Debug, PartialEq, Deserialize)]
pub(crate) enum SweepBasis {
    #[serde(rename = "unauthenticated_network_flow")]
    UnauthenticatedNetworkFlow,
}

#[derive(Clone, Copy, Debug, PartialEq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum SweepSeverity {
    Low,
    Medium,
}

#[derive(Clone, Copy, Debug, PartialEq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum SweepDeviceKind {
    SensorHost,
    UnmanagedLan,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum SweepPattern {
    /// The next two in one hour.
    InternalSweepOnManagementPorts,
    InternalPeerFanout,
    ManagementPortSweep,
}

#[derive(Debug, PartialEq, Deserialize)]
pub(crate) struct LateralSweeps {
    pub statement: Unshown,
    pub devices: u64,
    pub by_pattern: BTreeMap<SweepPattern, u64>,
    pub items: Vec<LateralSweep>,
    pub items_omitted: u64,
    pub hours_not_kept: u64,
    pub basis: SweepBasis,
    pub authority: SweepAuthority,
    pub means: Unshown,
}

#[derive(Debug, PartialEq, Deserialize)]
pub(crate) struct LateralSweep {
    pub device: IpAddr,
    pub network: Option<String>,
    pub device_kind: SweepDeviceKind,
    pub asset_id: Option<String>,
    pub label: Option<String>,
    pub character: String,
    pub pattern: SweepPattern,
    pub severity: SweepSeverity,
    pub first_hour_start_unix: u64,
    pub last_hour_start_unix: u64,
    pub hours: u64,
    pub hours_folded: u64,
    pub new_inside_peers: Option<SweepPeers>,
    pub management: Option<SweepManagement>,
    pub summary: Unshown,
    pub authority: SweepAuthority,
}

#[derive(Debug, PartialEq, Deserialize)]
pub(crate) struct SweepPeers {
    pub count: u64,
    pub at_least: bool,
}

#[derive(Debug, PartialEq, Deserialize)]
pub(crate) struct SweepManagement {
    pub services: u64,
    pub ports: Vec<u16>,
    pub targets: u64,
    pub targets_at_least: bool,
}

impl LateralSweeps {
    /// Whether the writer could have made this: the caps hold and the totals agree.
    fn possible(&self, period: &Period) -> bool {
        let listed = self.items.len();
        let mut seen = std::collections::BTreeSet::new();
        let mut by_pattern = BTreeMap::new();
        for item in &self.items {
            if !item.possible(period) || !seen.insert((item.device, item.pattern)) {
                return false;
            }
            *by_pattern.entry(item.pattern).or_insert(0u64) += 1;
        }
        let most = self.by_pattern.values().copied().max().unwrap_or(0);
        let total = self.by_pattern.values().try_fold(0u64, |sum, n| sum.checked_add(*n));
        listed <= MAX_LISTED_SWEEPS
            && (self.items_omitted == 0 || listed == MAX_LISTED_SWEEPS)
            && total.is_some_and(|n| Some(n) == self.items_omitted.checked_add(listed as u64) && self.devices <= n)
            && self.devices >= most
            && by_pattern.iter().all(|(pattern, n)| self.by_pattern.get(pattern).is_some_and(|all| n <= all))
    }
}

impl LateralSweep {
    fn possible(&self, period: &Period) -> bool {
        const HOUR: u64 = 3_600;
        let (first, last) = (self.first_hour_start_unix, self.last_hour_start_unix);
        let name = |s: &String| {
            (1..=48).contains(&s.len()) && s.bytes().all(|b| (0x20..0x7f).contains(&b)) && s.trim() == s
        };
        let asset =
            |s: &String| (1..=64).contains(&s.len()) && s.bytes().all(|b| b.is_ascii_alphanumeric() || b"._:-".contains(&b));
        let fans_out = self.pattern != SweepPattern::ManagementPortSweep;
        let sweeps_ports = self.pattern != SweepPattern::InternalPeerFanout;
        [first, last].iter().all(|t| t.is_multiple_of(HOUR) && (period.from_unix..period.to_unix).contains(t))
            && first <= last
            && (1..=(last - first) / HOUR + 1).contains(&self.hours)
            && self.hours_folded <= self.hours
            && self.network.as_ref().is_none_or(name)
            && self.label.as_ref().is_none_or(name)
            && self.asset_id.as_ref().is_none_or(asset)
            && self.new_inside_peers.is_some() == fans_out
            && self.management.is_some() == sweeps_ports
            && self.new_inside_peers.as_ref().is_none_or(SweepPeers::possible)
            && self.management.as_ref().is_none_or(SweepManagement::possible)
    }
}

impl SweepPeers {
    fn possible(&self) -> bool {
        (1..=MAX_HOUR_NEW_PEERS).contains(&self.count) && self.at_least == (self.count == MAX_HOUR_NEW_PEERS)
    }
}

impl SweepManagement {
    fn possible(&self) -> bool {
        (1..=MAX_HOUR_TARGETS).contains(&self.targets)
            && self.targets_at_least == (self.targets == MAX_HOUR_TARGETS)
            && (1..=self.ports.len() as u64).contains(&self.services)
            && self.ports.is_sorted_by(|a, b| a < b)
            && self.ports.iter().all(|p| management_port(*p).is_some())
    }
}

#[derive(Debug, PartialEq, Deserialize)]
pub(crate) struct Protocol {
    pub number: u8,
    pub name: Option<String>,
    pub traffic: Traffic,
}

#[derive(Debug, PartialEq, Deserialize)]
pub(crate) struct Alerts {
    pub lines: u64,
    pub lines_refused: u64,
    pub in_period: u64,
    pub by_kind_and_network: Vec<(String, String, u64)>,
}

#[derive(Debug, PartialEq, Deserialize)]
pub(crate) struct Gateway {
    /// The retained gateway snapshot ended before all pinned bytes could be read.
    #[serde(default)]
    pub partial: bool,
    pub lines: u64,
    pub lines_refused: u64,
    pub without_time: u64,
    pub in_period: u64,
    pub by_category: Vec<(String, u64)>,
    pub signatures: Vec<Signature>,
    pub blocks: Vec<Block>,
    pub block_groups: u64,
    pub admin_signins: Vec<Signin>,
    pub admin_signins_without_address: Option<u64>,
}

#[derive(Debug, PartialEq, Deserialize)]
pub(crate) struct Signature {
    pub signature: String,
    pub signature_id: String,
    pub count: u64,
    pub first: f64,
    pub last: f64,
    pub inside_addresses: Vec<IpAddr>,
    pub inside_addresses_at_least: bool,
}

#[derive(Debug, PartialEq, Deserialize)]
pub(crate) struct Block {
    pub src: Option<IpAddr>,
    pub dst: Option<IpAddr>,
    pub inside: Option<IpAddr>,
    pub other: Option<IpAddr>,
    pub dst_port: Option<u16>,
    pub transport: Option<String>,
    pub direction: Option<String>,
    pub count: u64,
    pub first: f64,
    pub last: f64,
}

#[derive(Debug, PartialEq, Deserialize)]
pub(crate) struct Signin {
    // Older files could pass through invalid source text; only render addresses.
    pub source: Option<String>,
    pub network: Option<String>,
    pub count: u64,
    pub first: f64,
    pub last: f64,
}

#[derive(Debug, PartialEq, Deserialize)]
pub(crate) struct Cap {
    pub list: String,
    pub cap: u64,
    pub omitted: u64,
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn network_checks_opened_owner_and_detects_size_and_mtime_changes() {
        let named = tempfile::NamedTempFile::new().unwrap();
        let file = named.as_file();
        file.set_permissions(fs::Permissions::from_mode(0o600)).unwrap();
        let before = file.metadata().unwrap();
        let uid = private_fs::current_uid();
        assert_eq!(verify_file(&before, uid), Ok(()));
        assert_eq!(verify_file(&before, uid.wrapping_add(1)), Err(file_error(StoreError::WrongOwner)));
        assert!(!file_changed(&before, &before, 0));
        let later = std::time::SystemTime::UNIX_EPOCH + Duration::from_secs(1);
        file.set_modified(later).unwrap();
        let changed_time = file.metadata().unwrap();
        assert_ne!(before.mtime(), changed_time.mtime());
        assert!(file_changed(&before, &changed_time, 0));
        file.set_len(1).unwrap();
        let changed_size = file.metadata().unwrap();
        assert!(file_changed(&changed_time, &changed_size, 1));
    }
}
