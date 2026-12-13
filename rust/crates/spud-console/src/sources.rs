//! Display-only data sources for the phone console.
//!
//! Every source answers with a [`Reading`]: either data, or an explicit
//! "unavailable". The console never turns unavailable data into a green
//! status, and never invents values. Each trait has a fixture-backed
//! implementation in [`crate::fixtures`] and an "unwired" default here that
//! reports [`Why::NotWired`].
//!
//! Nothing in this module grants authority. Reading a quarantine state or a
//! suggested fix does not approve, apply or release anything.

use std::sync::Arc;

use spud_proto::types::{EventId, LeaseMode, QuarantineLevel};

/// Why a source has no data.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Why {
    /// No backend is connected to this console yet.
    NotWired,
    /// A backend is connected, but this read failed or was refused.
    ReadFailed,
    /// A backend is connected and read fine, but it never records this kind
    /// of data (for example a replay has no sensor check-ins).
    NotRecorded,
    /// The daily network report could not be loaded. The reader supplies fixed plain text.
    NetworkSummary(&'static str),
}

impl Why {
    /// Plain-language reason.
    pub const fn plain(self) -> &'static str {
        match self {
            Why::NotWired => "Not connected to this console yet.",
            Why::ReadFailed => "The data could not be read just now.",
            Why::NetworkSummary(reason) => reason,
            Why::NotRecorded => "This source does not record that, so it is unknown.",
        }
    }
}

/// Data, or an explicit absence. There is no default-green variant.
#[derive(Clone, Debug, PartialEq)]
pub enum Reading<T> {
    /// The source answered.
    Available(T),
    /// The source did not answer. Show "unknown", never "fine".
    Unavailable(Why),
}

impl<T> Reading<T> {
    /// Shorthand for `Unavailable(Why::NotWired)`.
    pub const fn not_wired() -> Self {
        Reading::Unavailable(Why::NotWired)
    }

    /// The data, if any.
    pub fn available(&self) -> Option<&T> {
        match self {
            Reading::Available(v) => Some(v),
            Reading::Unavailable(_) => None,
        }
    }

    /// The reason, if unavailable.
    pub fn why(&self) -> Option<Why> {
        match self {
            Reading::Available(_) => None,
            Reading::Unavailable(w) => Some(*w),
        }
    }
}

// ---------------------------------------------------------------- sensors

/// What kind of watcher this is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SensorKind {
    /// Software on a computer, watching that computer.
    Endpoint,
    /// A watcher on the network.
    Network,
}

/// Packets or events counted by one sensor. Counts only go up.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SensorCounts {
    /// Accepted by the manager.
    pub accepted: u64,
    /// Rejected by the manager.
    pub rejected: u64,
    /// Known to be dropped.
    pub dropped: u64,
}

/// A run of sequence numbers the manager never received.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MissingRange {
    /// First missing sequence number.
    pub first: u64,
    /// Last missing sequence number.
    pub last: u64,
}

/// A time span with known or possible loss.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct LossInterval {
    /// Manager clock, Unix seconds.
    pub started: f64,
    /// `None` = still going.
    pub ended: Option<f64>,
    /// Events known lost, if the sensor could count them.
    pub events_lost: Option<u64>,
}

/// One sensor, as reported to the manager. Text fields come from the sensor
/// and are untrusted.
#[derive(Clone, Debug, PartialEq)]
pub struct Sensor {
    /// Short sensor label.
    pub label: String,
    /// Host the sensor runs on or watches.
    pub host: String,
    /// Kind.
    pub kind: SensorKind,
    /// Whether the manager bound this sensor to an authenticated connection.
    pub identity_authenticated: bool,
    /// Manager clock, Unix seconds, of the last message. `None` = never.
    pub last_seen: Option<f64>,
    /// Expected seconds between messages (BN-01 default 60).
    pub heartbeat_seconds: u32,
    /// Sensor answers but its log position has not moved during a known test.
    pub reported_stalled: bool,
    /// Lifetime counters, if the sensor has reported any.
    pub counts: Option<SensorCounts>,
    /// Missing sequence ranges (bounded).
    pub missing_ranges: Vec<MissingRange>,
    /// More missing ranges than can be listed.
    pub ranges_truncated: bool,
    /// Loss intervals (bounded).
    pub loss_intervals: Vec<LossInterval>,
    /// More loss intervals than can be listed.
    pub intervals_truncated: bool,
}

/// All sensors.
#[derive(Clone, Debug, PartialEq)]
pub struct SensorReport {
    /// Manager clock when this report was produced.
    pub generated_at: f64,
    /// Sensors (bounded by the view).
    pub sensors: Vec<Sensor>,
}

/// Source of per-host sensor state.
pub trait SensorSource: Send + Sync {
    /// Current report.
    fn sensors(&self, now: f64) -> Reading<SensorReport>;
}

// --------------------------------------------------------------- coverage

/// Detection-rule counts from the rule census.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CoverageCounts {
    /// Written and tested against local fixtures.
    pub implemented: u64,
    /// Covered by an adapter signature rather than a numbered rule.
    pub adapter: u64,
    /// Cannot be written yet; a reason is recorded.
    pub blocked: u64,
    /// Not written yet.
    pub not_yet: u64,
    /// Entries with a status this console does not know. Counted, not hidden.
    pub other: u64,
}

impl CoverageCounts {
    /// Sum of every bucket.
    pub fn total(&self) -> u64 {
        self.implemented + self.adapter + self.blocked + self.not_yet + self.other
    }
}

/// The rule census, reduced to what a person needs.
#[derive(Clone, Debug, PartialEq)]
pub struct CoverageReport {
    /// Counts taken from the rule list itself.
    pub counts: CoverageCounts,
    /// The file's own summary disagrees with its rule list.
    pub summary_mismatch: bool,
    /// Limits the census author recorded (bounded, untrusted text).
    pub limitations: Vec<String>,
    /// Digest of the source the census was built from.
    pub source_sha256: String,
}

/// Source of detection coverage.
pub trait CoverageSource: Send + Sync {
    /// Current census.
    fn coverage(&self) -> Reading<CoverageReport>;
}

// ----------------------------------------------------------------- models

/// How well a model setup has been checked.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EvalState {
    /// A saved test result matches this exact setup.
    Qualified,
    /// Ships with the product; allowed without a saved test result.
    BuiltIn,
    /// No saved test result matches this setup.
    NotTested,
    /// The last test failed.
    Failed,
    /// Not known.
    Unknown,
}

/// One model setup.
#[derive(Clone, Debug, PartialEq)]
pub struct ProfileView {
    /// Profile name (untrusted text).
    pub name: String,
    /// Runs outside the home network.
    pub external: bool,
    /// Evaluation state.
    pub eval: EvalState,
}

/// One job the AI does, with its setups.
#[derive(Clone, Debug, PartialEq)]
pub struct RoleStatus {
    /// Job (untrusted text), e.g. "case review".
    pub job: String,
    /// Setup in charge.
    pub active: ProfileView,
    /// Setup running alongside, its answers discarded.
    pub shadow: Option<ProfileView>,
    /// Backups, in order.
    pub fallbacks: Vec<ProfileView>,
    /// A backup is answering because the active one failed.
    pub fallback_in_use: bool,
}

/// AI model overview.
#[derive(Clone, Debug, PartialEq)]
pub struct ModelStatus {
    /// Manager clock when produced.
    pub generated_at: f64,
    /// Jobs.
    pub roles: Vec<RoleStatus>,
    /// `false` when the source lists setups but not which job each does or which is in
    /// charge (for example a replay that recorded profile digests only). The pages then
    /// show each setup as "role not recorded" rather than claiming it is in charge.
    pub roles_recorded: bool,
}

/// Source of AI model status.
pub trait ModelSource: Send + Sync {
    /// Current model status.
    fn models(&self) -> Reading<ModelStatus>;
    /// The newest result of checking the reviewing model, when this source has one
    /// ([`crate::model::CheckFile`]). Not wired unless a source says otherwise.
    fn check(&self) -> Reading<crate::model::CheckFile> {
        Reading::not_wired()
    }
}

// ------------------------------------------------------------------ cases

/// What a timeline line describes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TimelineKind {
    /// A sensor saw something.
    Detected,
    /// A rule matched.
    Finding,
    /// The AI reviewed it.
    AiReview,
    /// A phone alert.
    Notified,
    /// A person did something.
    Operator,
    /// Containment or a fix.
    Response,
    /// Anything else.
    Other,
}

/// One line of a case timeline. Text is untrusted.
#[derive(Clone, Debug, PartialEq)]
pub struct TimelineEntry {
    /// Order within its source, if given.
    pub source_seq: Option<u64>,
    /// When the manager received it (manager clock).
    pub received_at: Option<f64>,
    /// When the source says it happened (source clock, unverified).
    pub event_at: Option<f64>,
    /// Kind.
    pub kind: TimelineKind,
    /// Text.
    pub text: String,
}

/// One piece of evidence. Text is untrusted.
#[derive(Clone, Debug, PartialEq)]
pub struct EvidenceItem {
    /// Reference ID.
    pub id: String,
    /// Where it came from (untrusted label).
    pub source: String,
    /// What was seen.
    pub text: String,
    /// When it was seen.
    pub observed_at: Option<f64>,
}

/// What the AI concluded.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReviewVerdict {
    /// Looks harmless.
    Benign,
    /// Looks suspicious.
    Suspicious,
    /// Not enough to say.
    InsufficientEvidence,
    /// The review did not finish.
    Incomplete,
}

/// An AI review of one case. Text is untrusted. The review is advice.
#[derive(Clone, Debug, PartialEq)]
pub struct AiReview {
    /// Model setup used (untrusted text).
    pub model: String,
    /// Verdict.
    pub verdict: ReviewVerdict,
    /// Evidence IDs the review cited.
    pub cited: Vec<String>,
    /// Its explanation (untrusted).
    pub summary: String,
    /// A backup setup produced this because the active one failed.
    pub fallback_used: bool,
    /// How well this setup had been tested.
    pub eval: EvalState,
    /// When reviewed (manager clock).
    pub reviewed_at: Option<f64>,
}

/// Observed containment of a host.
#[derive(Clone, Debug, PartialEq)]
pub struct QuarantineState {
    /// Level.
    pub level: QuarantineLevel,
    /// Hold (stays until released) or lease (expires), if known.
    pub mode: Option<LeaseMode>,
    /// What is contained (untrusted label).
    pub target: String,
    /// Since when (manager clock).
    pub since: Option<f64>,
    /// When a lease ends (manager clock).
    pub expires_at: Option<f64>,
}

/// Everything the case screen shows beyond the stored case itself.
#[derive(Clone, Debug, PartialEq)]
pub struct CaseFile {
    /// Timeline.
    pub timeline: Reading<Vec<TimelineEntry>>,
    /// Evidence.
    pub evidence: Reading<Vec<EvidenceItem>>,
    /// `Available(None)` means the source says no review exists yet.
    pub ai_review: Reading<Option<AiReview>>,
    /// Observed containment.
    pub quarantine: Reading<QuarantineState>,
    /// Stored suggested-fix proposal bytes, `Available(None)` = none exists.
    pub proposal: Reading<Option<Vec<u8>>>,
}

impl CaseFile {
    /// Nothing is connected.
    pub fn unwired() -> Self {
        CaseFile {
            timeline: Reading::not_wired(),
            evidence: Reading::not_wired(),
            ai_review: Reading::not_wired(),
            quarantine: Reading::not_wired(),
            proposal: Reading::not_wired(),
        }
    }
}

/// A suggested fix waiting for a person.
#[derive(Clone, Debug, PartialEq)]
pub struct PendingDecision {
    /// Case.
    pub event: EventId,
    /// One-line description (untrusted).
    pub summary: String,
}

/// Source of per-case detail.
pub trait CaseDetailSource: Send + Sync {
    /// Everything known about one case beyond the stored record.
    fn case_file(&self, event: &EventId) -> CaseFile;
    /// Suggested fixes waiting for a decision.
    fn pending_decisions(&self) -> Reading<Vec<PendingDecision>>;
}

// ---------------------------------------------------------------- bundle

/// The set of display sources a console instance reads.
#[derive(Clone)]
pub struct Views {
    /// Sensors.
    pub sensors: Arc<dyn SensorSource>,
    /// Detection coverage.
    pub coverage: Arc<dyn CoverageSource>,
    /// AI models.
    pub models: Arc<dyn ModelSource>,
    /// Case detail.
    pub case_detail: Arc<dyn CaseDetailSource>,
    /// Package and listener inventory.
    pub inventory: Arc<dyn crate::inventory::InventorySource>,
    /// Bounded, display-only traffic metadata.
    pub traffic: Arc<dyn crate::traffic::TrafficSource>,
    /// Private folder containing daily network summaries.
    pub network_summary_dir: Option<std::path::PathBuf>,
    /// A live-shadow manager state. When set, the server serves the live pages
    /// ([`crate::live`]) in [`crate::server::CasePageMode::LiveShadow`].
    pub live: Option<Arc<dyn crate::live::LiveSource>>,
    /// For the offline console only: what its Brief and Machines pages read. Without it those two
    /// addresses are ordinary 404s there and no page links to them; the live console's read
    /// [`Views::live`].
    pub desk: Option<Arc<dyn crate::live::LiveSource>>,
    /// Shown at the top of every page when set (for example "Sample data").
    pub banner: Option<&'static str>,
    /// The settings the offline console shows (the live console asks its manager).
    pub settings: Arc<dyn crate::settings::SettingsSource>,
    /// What the manager offers the pages added after it (provider sign-in, the third line's
    /// connection, a test notification, a case export, a backup check). Each is optional and a
    /// page without one says so. [`Views::unwired`] has none.
    pub bridges: crate::bridges::UiBridges,
    /// Offline IP intelligence for the case, Needs you and Traffic pages: scope, RIR region and,
    /// with local MaxMind DB files ([`load_geoip_dir`]), country, city and AS. Nothing is ever
    /// looked up over the network. [`Views::unwired`] has the built-in tables only.
    pub ip_intel: Arc<spud_proto::ip_intel::IpIntelResolver>,
    /// The console's `geoip_dir`, when its settings name one.
    pub geoip_dir: Option<std::path::PathBuf>,
    /// What [`load_geoip_dir`] found there, in plain words. `None` when no folder is named.
    pub geoip_status: Option<String>,
}

/// Every source reports [`Why::NotWired`].
#[derive(Clone, Copy, Debug, Default)]
pub struct Unwired;

impl SensorSource for Unwired {
    fn sensors(&self, _: f64) -> Reading<SensorReport> {
        Reading::not_wired()
    }
}
impl CoverageSource for Unwired {
    fn coverage(&self) -> Reading<CoverageReport> {
        Reading::not_wired()
    }
}
impl ModelSource for Unwired {
    fn models(&self) -> Reading<ModelStatus> {
        Reading::not_wired()
    }
}
impl CaseDetailSource for Unwired {
    fn case_file(&self, _: &EventId) -> CaseFile {
        CaseFile::unwired()
    }
    fn pending_decisions(&self) -> Reading<Vec<PendingDecision>> {
        Reading::not_wired()
    }
}

impl Views {
    /// Nothing connected. The default for the standalone binary.
    pub fn unwired() -> Self {
        Views {
            sensors: Arc::new(Unwired),
            coverage: Arc::new(Unwired),
            models: Arc::new(Unwired),
            case_detail: Arc::new(Unwired),
            inventory: Arc::new(Unwired),
            traffic: Arc::new(Unwired),
            network_summary_dir: None,
            live: None,
            desk: None,
            banner: None,
            settings: Arc::new(Unwired),
            bridges: crate::bridges::UiBridges::default(),
            ip_intel: Arc::new(spud_proto::ip_intel::IpIntelResolver::builtin_only()),
            geoip_dir: None,
            geoip_status: None,
        }
    }

    /// The same views, with the offline databases of `dir` ([`load_geoip_dir`]) when one is
    /// named. `None` leaves the built-in tables only and no status.
    pub fn with_geoip_dir(mut self, dir: Option<&std::path::Path>) -> Self {
        if let Some(dir) = dir {
            let loaded = load_geoip_dir(dir);
            self.ip_intel = Arc::new(loaded.resolver);
            self.geoip_dir = Some(dir.to_owned());
            self.geoip_status = Some(loaded.status);
        }
        self
    }
}

// ------------------------------------------------------------------ offline IP databases

/// Largest `.mmdb` file read, bytes (the reader's own bound).
pub const MAX_GEOIP_BYTES: u64 = spud_proto::ip_intel::mmdb::MAX_DB_BYTES as u64;
/// Most `.mmdb` files read from the folder; more are left out and said so.
pub const MAX_GEOIP_FILES: usize = 8;
/// Most names listed in the folder before it is refused as too large.
pub const MAX_GEOIP_NAMES: usize = 256;

/// What [`load_geoip_dir`] built, and what it says about it.
#[derive(Clone, Debug)]
pub struct GeoIpLoad {
    /// Site-less resolver: the built-in tables, and each database that was read.
    pub resolver: spud_proto::ip_intel::IpIntelResolver,
    /// One or two plain sentences: what was loaded, what was refused and why.
    pub status: String,
}

/// The role of one database, by its `database_type`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum GeoRole {
    City,
    Country,
    Asn,
}

fn geo_role(database_type: &str) -> Option<GeoRole> {
    let t = database_type.to_ascii_lowercase();
    if t.contains("asn") {
        Some(GeoRole::Asn)
    } else if t.contains("city") {
        Some(GeoRole::City)
    } else if t.contains("country") {
        Some(GeoRole::Country)
    } else {
        None
    }
}

/// One `.mmdb` member of the pinned folder: a regular file (never a link), at most
/// [`MAX_GEOIP_BYTES`], opened `O_NOFOLLOW` through the folder's own descriptor and read once.
fn read_mmdb(dir: &spud_store::fs::ReaderDirectory, name: &std::ffi::OsStr) -> Result<spud_proto::ip_intel::MmdbReader, &'static str> {
    use std::io::Read;
    let meta = dir.member_lstat(name).map_err(|_| "unreadable")?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err("not a regular file");
    }
    if meta.len() > MAX_GEOIP_BYTES {
        return Err("too large");
    }
    let file = dir.member(std::path::Path::new(name)).map_err(|_| "unreadable")?;
    let mut bytes = Vec::with_capacity(usize::try_from(meta.len()).unwrap_or(0));
    file.take(MAX_GEOIP_BYTES + 1).read_to_end(&mut bytes).map_err(|_| "unreadable")?;
    if bytes.len() as u64 > MAX_GEOIP_BYTES {
        return Err("too large");
    }
    spud_proto::ip_intel::MmdbReader::from_bytes(bytes).map_err(|_| "not a MaxMind database")
}

fn built_day(epoch: u64) -> Option<String> {
    let at = time::OffsetDateTime::from_unix_timestamp(i64::try_from(epoch).ok()?).ok()?;
    (epoch > 0).then(|| format!("{:04}-{:02}-{:02}", at.year(), u8::from(at.month()), at.day()))
}

/// Read the offline IP databases of `dir`, read-only and bounded: the folder is pinned without
/// following a link in any component; at most [`MAX_GEOIP_FILES`] files named `*.mmdb`, each a
/// regular file of at most [`MAX_GEOIP_BYTES`]. A City (else Country) database gives places, a
/// Country database beside a City one fills a missing country, an ASN database gives the AS. A
/// folder that is missing or unreadable, or holds nothing usable, gives the built-in tables only
/// ([`spud_proto::ip_intel::IpIntelResolver::builtin_only`]) and says why. Nothing is fetched,
/// and no address is ever sent anywhere.
pub fn load_geoip_dir(dir: &std::path::Path) -> GeoIpLoad {
    use spud_proto::ip_intel::{IpIntelResolver, MmdbReader};
    let builtin = |why: &str| GeoIpLoad {
        resolver: IpIntelResolver::builtin_only(),
        status: format!("{why} Built-in tables only: scope and region, no country, city or AS. Nothing is looked up over the network."),
    };
    if !dir.is_absolute() || dir.components().any(|c| c == std::path::Component::ParentDir) {
        return builtin("The folder is not an absolute path.");
    }
    let pinned = match spud_store::fs::ReaderDirectory::open_without_links(dir) {
        Ok(d) => d,
        Err(spud_store::StoreError::Missing) => return builtin("The folder does not exist."),
        Err(_) => return builtin("The folder could not be opened (a link, or not a folder)."),
    };
    let mut names: Vec<std::ffi::OsString> = match pinned.names(MAX_GEOIP_NAMES) {
        Ok(n) => n,
        Err(_) => return builtin("The folder could not be listed."),
    };
    names.retain(|n| n.to_str().is_some_and(|s| s.len() <= 128 && s.ends_with(".mmdb") && !s.starts_with('.')));
    names.sort();
    let skipped_over = names.len().saturating_sub(MAX_GEOIP_FILES);
    names.truncate(MAX_GEOIP_FILES);
    let (mut city, mut country, mut asn): (Option<MmdbReader>, Option<MmdbReader>, Option<MmdbReader>) = (None, None, None);
    let mut loaded: Vec<String> = Vec::new();
    let mut refused: Vec<String> = Vec::new();
    for name in &names {
        let shown = crate::views::safe_text(&name.to_string_lossy(), 64);
        match read_mmdb(&pinned, name) {
            Ok(reader) => {
                let info = reader.metadata().clone();
                let kind = crate::views::safe_text(&info.database_type, 40);
                let slot = match geo_role(&info.database_type) {
                    Some(GeoRole::City) => &mut city,
                    Some(GeoRole::Country) => &mut country,
                    Some(GeoRole::Asn) => &mut asn,
                    None => {
                        refused.push(format!("{shown} (a {kind} database, not City, Country or ASN)"));
                        continue;
                    }
                };
                if slot.is_some() {
                    refused.push(format!("{shown} (a second {kind} database)"));
                    continue;
                }
                *slot = Some(reader);
                loaded.push(match built_day(info.build_epoch) {
                    Some(day) => format!("{kind} (built {day})"),
                    None => kind,
                });
            }
            Err(why) => refused.push(format!("{shown} ({why})")),
        }
    }
    let mut status = if loaded.is_empty() {
        if names.is_empty() { "No .mmdb file in the folder.".to_owned() } else { "No usable .mmdb file in the folder.".to_owned() }
    } else {
        format!("Offline databases read: {}.", loaded.join(", "))
    };
    if !refused.is_empty() {
        status.push_str(&format!(" Not used: {}.", refused.join("; ")));
    }
    if skipped_over > 0 {
        status.push_str(&format!(" {skipped_over} more .mmdb files were not read (at most {MAX_GEOIP_FILES})."));
    }
    if loaded.is_empty() {
        return builtin(&status);
    }
    status.push_str(" Read once when the console starts. Nothing is looked up over the network.");
    let (geo, fallback) = match (city, country) {
        (Some(c), country) => (Some(c), country),
        (None, country) => (country, None),
    };
    let mut resolver = IpIntelResolver::new(Vec::new(), geo, asn);
    if let Some(f) = fallback {
        resolver = resolver.with_fallback_country_mmdb(f);
    }
    GeoIpLoad { resolver, status }
}

impl Default for Views {
    fn default() -> Self {
        Self::unwired()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_reason_has_plain_words_and_not_recorded_is_not_a_failure() {
        for why in [Why::NotWired, Why::ReadFailed, Why::NotRecorded] {
            assert!(!why.plain().is_empty());
        }
        assert!(Why::NotRecorded.plain().contains("unknown"));
        assert_ne!(Why::NotRecorded.plain(), Why::ReadFailed.plain());
    }

    #[test]
    fn the_geoip_folder_falls_back_to_the_built_in_tables_and_says_why() {
        use std::net::{IpAddr, Ipv4Addr};
        // Unwired: built-in only, no status.
        let v = Views::unwired();
        assert!(v.geoip_status.is_none() && v.geoip_dir.is_none());
        assert_eq!(v.ip_intel.resolve(IpAddr::V4(Ipv4Addr::new(10, 1, 2, 3))).location_label(), "LAN (RFC 1918)");
        // A missing folder.
        let gone = load_geoip_dir(std::path::Path::new("/nonexistent-spudguard-geoip-test"));
        assert!(gone.status.contains("does not exist") && gone.status.contains("Built-in tables only"), "{}", gone.status);
        assert!(gone.resolver.geo_info().is_none() && gone.resolver.asn_info().is_none());
        // A relative path.
        assert!(load_geoip_dir(std::path::Path::new("geoip")).status.contains("not an absolute path"));
        // A folder with a file that is not a database, a link, and a non-mmdb name.
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("GeoLite2-City.mmdb"), b"not a database").unwrap();
        std::fs::write(dir.path().join("notes.txt"), b"ignored").unwrap();
        std::os::unix::fs::symlink(dir.path().join("GeoLite2-City.mmdb"), dir.path().join("GeoLite2-ASN.mmdb")).unwrap();
        let loaded = load_geoip_dir(dir.path());
        assert!(loaded.status.contains("No usable .mmdb file"), "{}", loaded.status);
        assert!(loaded.status.contains("GeoLite2-City.mmdb (not a MaxMind database)"), "{}", loaded.status);
        assert!(loaded.status.contains("GeoLite2-ASN.mmdb (not a regular file)"), "{}", loaded.status);
        assert!(!loaded.status.contains("notes.txt"));
        assert!(loaded.resolver.geo_info().is_none());
        // The views keep the folder and the status.
        let views = Views::unwired().with_geoip_dir(Some(dir.path()));
        assert_eq!(views.geoip_dir.as_deref(), Some(dir.path()));
        assert!(views.geoip_status.as_deref().is_some_and(|s| s.contains("Built-in tables only")));
        // An empty folder; a folder reached through a link.
        let empty = tempfile::tempdir().unwrap();
        assert!(load_geoip_dir(empty.path()).status.contains("No .mmdb file"));
        let link = dir.path().join("linked");
        std::os::unix::fs::symlink(empty.path(), &link).unwrap();
        assert!(load_geoip_dir(&link).status.contains("could not be opened"), "{}", load_geoip_dir(&link).status);
        assert_eq!(geo_role("GeoLite2-ASN"), Some(GeoRole::Asn));
        assert_eq!(geo_role("GeoIP2-City"), Some(GeoRole::City));
        assert_eq!(geo_role("DBIP-Country-Lite"), Some(GeoRole::Country));
        assert_eq!(geo_role("Something-Else"), None);
        assert_eq!(built_day(1_764_547_200).as_deref(), Some("2025-12-01"));
    }
}
