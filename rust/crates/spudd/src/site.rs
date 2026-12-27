//! The operator's private site configuration, loaded once at startup.
//!
//! Everything that names a real machine, account, address, key fingerprint or
//! install path lives in one TOML file outside the repository (conventionally
//! `private/site/spudguard-site.toml`, directory `0700`, file `0600`).
//! `rust/site.example.toml` documents the format with `example.test` names and
//! RFC 5737 addresses. Each section is parsed and validated by the crate that
//! consumes it, so a bad value is refused before any component starts.
//!
//! **Fail closed.** With no site file, [`SiteConfig::default`] binds nothing:
//! no routine retention bindings (events go to review), no host labels, no
//! networks or administrators for the flow detector, no response-desk target.
//! Site values label evidence and tune retention; they grant no authority and
//! authenticate no endpoint.

/// Validated program-host and fleet settings for live processes and operator tools.
pub mod resources;

use spud_proto::host_resources::HostResourcesConfig;
use serde::Deserialize;
use spud_ai::registry::SiteEnrollment;
use spud_console::site::ConsoleSite;
use spud_flow::site::FlowSite;
use spud_ingest::site::{RoutineRules, RoutineSite};
use spud_notify::hosts::HostLabels;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::Path;

#[cfg(any(target_arch = "x86_64", target_arch = "x86"))]
pub(crate) const O_NOFOLLOW: i32 = 0o400_000;
#[cfg(any(target_arch = "aarch64", target_arch = "arm"))]
pub(crate) const O_NOFOLLOW: i32 = 0o100_000;
// Elsewhere the identity check after the open still refuses a file swapped in by a link.
#[cfg(not(any(target_arch = "x86_64", target_arch = "x86", target_arch = "aarch64", target_arch = "arm")))]
pub(crate) const O_NOFOLLOW: i32 = 0;
pub(crate) const O_NONBLOCK: i32 = 0o4000;

/// Largest accepted site file (bytes).
pub const MAX_SITE_BYTES: u64 = 256 * 1024;
/// The only schema version this build understands.
pub const SCHEMA: u32 = 1;

/// A rejected site file: a fixed code plus an optional `field: reason` detail
/// (never a value).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SiteLoadError {
    /// Fixed error code.
    pub code: &'static str,
    /// `field: reason` for validation failures.
    pub detail: Option<String>,
}

impl SiteLoadError {
    fn code(code: &'static str) -> Self {
        Self { code, detail: None }
    }
    fn field(code: &'static str, detail: impl ToString) -> Self {
        Self { code, detail: Some(detail.to_string()) }
    }
}

impl std::fmt::Display for SiteLoadError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match &self.detail {
            Some(d) => write!(f, "{} ({d})", self.code),
            None => f.write_str(self.code),
        }
    }
}

impl std::error::Error for SiteLoadError {}

impl From<SiteLoadError> for crate::Error {
    fn from(e: SiteLoadError) -> Self {
        crate::Error::new(e.code)
    }
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct CollectorSection {
    id: String,
    manager: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct HostEntry {
    agent_id: String,
    name: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct SiteFile {
    #[serde(default)]
    feeds: crate::feeds::Config,
    #[serde(default)]
    host_resources: Option<HostResourcesConfig>,
    schema: u32,
    #[serde(default)]
    collector: Option<CollectorSection>,
    #[serde(default)]
    host: Vec<HostEntry>,
    /// Parsed twice: `spud-ingest` and `spud-detect` share no dependency, so each carries
    /// its own typed view of this one TOML schema.
    #[serde(default)]
    routine: toml::Table,
    #[serde(default)]
    flow: FlowSite,
    #[serde(default)]
    console: ConsoleSite,
    #[serde(default, rename = "response")]
    _response: toml::Table,
    /// What actions in shadow need to know: the site's own ranges, the addresses that may never
    /// be blocked and which machines each class may name ([`crate::actions::ActionsSection`]).
    #[serde(default)]
    actions: crate::actions::ActionsSection,
    /// The manager's share of the shared model host ([`crate::live_review::ReviewSection`]).
    /// Absent or `max_per_hour = 0`: no model call at all.
    #[serde(default)]
    review: crate::live_review::ReviewSection,
    /// Whose messages this manager sends ([`crate::publication::PublicationSection`]). Absent:
    /// a trial's, exactly as before.
    #[serde(default)]
    publication: crate::publication::PublicationSection,
    /// The console's answer inbox the manager reads ([`crate::owner_checks`]). Absent: none is read.
    #[serde(default)]
    owner_answers: crate::owner_checks::OwnerAnswersSection,
    /// The console's change inbox the manager reads ([`crate::console_changes`]). Absent: no
    /// setting is changed from the console.
    #[serde(default)]
    console_changes: crate::console_changes::ConsoleChangesSection,
    /// Playbooks per alert type, in shadow ([`crate::playbook::PlaybooksSection`]). Absent: the
    /// built-in entries, no declared schedules, no open services.
    #[serde(default)]
    playbooks: crate::playbook::PlaybooksSection,
    /// Status files and their maximum ages, dated items and declared jobs
    /// ([`crate::freshness::FreshnessSection`]). Absent: none watched.
    #[serde(default)]
    freshness: crate::freshness::FreshnessSection,
    /// The owner's fact sheet ([`crate::owner_facts::OwnerFactsSection`]). Absent: every
    /// question about it answers unknown.
    #[serde(default)]
    owner_facts: crate::owner_facts::OwnerFactsSection,
    /// Caps on closings, computed and shown in trial ([`crate::closing_caps::ClosingSection`]).
    /// Absent: the default caps.
    #[serde(default)]
    closing: crate::closing_caps::ClosingSection,
    /// Checks by a person and whether they count ([`crate::checks::ChecksSection`]). Absent: no
    /// coordinator's inbox, nothing counted.
    #[serde(default)]
    checks: crate::checks::ChecksSection,
    /// Detection the owner turns on ([`crate::opt_in::DetectionSection`]). Absent: none. An
    /// older build refuses a site file that has it.
    #[serde(default)]
    detection: crate::opt_in::DetectionSection,
    /// Offline threat briefs ([`crate::opt_in_intel::IntelSection`]) and the offline posture
    /// check's two files ([`crate::opt_in_posture`]). Absent: none is read. An
    /// older build refuses a site file that has it.
    #[serde(default)]
    intel: crate::opt_in_intel::IntelSection,
    /// The model lines' guards and shadow playbooks the owner turns on
    /// ([`crate::opt_in_line1_guard::AiLayersSection`]). Absent: none. An older build refuses a
    /// site file that has it.
    #[serde(default)]
    ai_layers: crate::opt_in_line1_guard::AiLayersSection,
    /// Offline IP location databases ([`GeoIpSection`], Wave 39D). Absent: the built-in scope,
    /// IANA RIR and port tables alone. An older build refuses a site file that has it.
    #[serde(default)]
    geoip: Option<GeoIpSection>,
    /// Opt-in UniFi Local API external blocklist adapter (`[unifi_block]`, disabled and
    /// dry-run by default).
    #[serde(default)]
    unifi_block: crate::unifi_block::UnifiBlockSection,
}

/// `[geoip]`: a local folder of MaxMind-format databases (`.mmdb`) read once, read-only, to
/// name the country, city and network owner of the addresses the defender lines are shown. No
/// lookup ever leaves the machine.
#[derive(Clone, Debug, Default, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct GeoIpSection {
    /// The folder (absolute, no `..`). Absent: none is read.
    #[serde(default)]
    pub dir: Option<std::path::PathBuf>,
}

impl GeoIpSection {
    fn validate(&self) -> Result<(), &'static str> {
        let Some(dir) = &self.dir else { return Ok(()) };
        let text = dir.as_os_str();
        if text.is_empty() || text.len() > 4096 || !dir.is_absolute() {
            return Err("geoip.dir: not_absolute");
        }
        if dir.components().any(|c| matches!(c, std::path::Component::ParentDir)) {
            return Err("geoip.dir: parent_component");
        }
        Ok(())
    }
}

/// Most entries of the `[geoip]` folder looked at.
pub const GEOIP_DIR_ENTRIES_MAX: usize = 64;

/// The offline IP knowledge of a site: the resolver, the folder it read and the database types
/// it loaded.
#[derive(Clone, Debug, Default)]
pub struct GeoIp {
    resolver: spud_proto::ip_intel::IpIntelResolver,
    dir: Option<std::path::PathBuf>,
    loaded: Vec<String>,
}

impl PartialEq for GeoIp {
    fn eq(&self, other: &Self) -> bool {
        self.dir == other.dir && self.loaded == other.loaded && self.resolver.site_nets() == other.resolver.site_nets()
    }
}
impl Eq for GeoIp {}

impl GeoIp {
    /// The resolver (built-in tables, plus whatever databases were loaded).
    pub fn resolver(&self) -> &spud_proto::ip_intel::IpIntelResolver {
        &self.resolver
    }
    /// What is known offline about `ip`.
    pub fn resolve(&self, ip: std::net::IpAddr) -> spud_proto::ip_intel::IpIntel {
        self.resolver.resolve(ip)
    }
    /// The configured folder.
    pub fn dir(&self) -> Option<&Path> {
        self.dir.as_deref()
    }
    /// The `database_type` of each database loaded (city or country first, then a fallback
    /// country, then ASN).
    pub fn loaded(&self) -> &[String] {
        &self.loaded
    }
    /// The settings page's words for `[geoip] dir`.
    pub fn describe(&self) -> String {
        match (&self.dir, self.loaded.is_empty()) {
            (None, _) => "Not configured (built-in IP scope, IANA RIR & port tables active; zero network lookups)".to_owned(),
            (Some(d), true) => format!(
                "{} — loaded: none (no readable .mmdb; built-in IP scope, IANA RIR & port tables active); read-only local files, offline",
                d.display()
            ),
            (Some(d), false) => format!("{} — loaded: {}; read-only local files, offline", d.display(), self.loaded.join(", ")),
        }
    }

    /// Read the databases in `dir` and build the resolver. Never fails: a folder or file that
    /// cannot be read safely is passed over, and with nothing loaded the built-in tables alone
    /// answer. The folder is pinned without following a link in ANY component of its path (each
    /// opened relative to the one before it, as the console's own loader pins it), so a linked
    /// folder or a link above it loads nothing; a folder with more than
    /// [`GEOIP_DIR_ENTRIES_MAX`] entries loads nothing either. Only regular files named `*.mmdb`,
    /// not links, at most [`spud_proto::ip_intel::mmdb::MAX_DB_BYTES`] each, opened without
    /// following a link through the pinned folder's own descriptor.
    /// By `database_type`: one naming "asn" is the network-owner database; "city" is preferred
    /// for places, with a "country" database as the fallback for what a city database lacks.
    pub fn load(dir: Option<&Path>, site_nets: Vec<spud_proto::ip_intel::IpCidr>) -> Self {
        use spud_proto::ip_intel::{IpIntelResolver, MmdbReader};
        let Some(dir) = dir else {
            return Self { resolver: IpIntelResolver::new(site_nets, None, None), dir: None, loaded: Vec::new() };
        };
        let pinned = spud_store::fs::ReaderDirectory::open_without_links(dir).ok();
        let mut names: Vec<std::ffi::OsString> = pinned
            .as_ref()
            .and_then(|d| d.names(GEOIP_DIR_ENTRIES_MAX).ok())
            .unwrap_or_default()
            .into_iter()
            .filter(|n| Path::new(n).extension().and_then(|x| x.to_str()).is_some_and(|x| x.eq_ignore_ascii_case("mmdb")))
            .collect();
        names.sort();
        let (mut city, mut country, mut asn): (Option<MmdbReader>, Option<MmdbReader>, Option<MmdbReader>) = (None, None, None);
        for name in names {
            let Some(bytes) = pinned.as_ref().and_then(|d| read_database(d, &name)) else { continue };
            let Ok(reader) = MmdbReader::from_bytes(bytes) else { continue };
            let kind = reader.metadata().database_type.to_ascii_lowercase();
            let slot = if kind.contains("asn") {
                &mut asn
            } else if kind.contains("city") {
                &mut city
            } else if kind.contains("country") {
                &mut country
            } else {
                continue;
            };
            if slot.is_none() {
                *slot = Some(reader);
            }
        }
        let mut loaded = Vec::new();
        let (geo, fallback) = match (city, country) {
            (Some(c), country) => (Some(c), country),
            (None, country) => (country, None),
        };
        for r in [&geo, &fallback, &asn].into_iter().flatten() {
            loaded.push(r.metadata().database_type.clone());
        }
        let mut resolver = IpIntelResolver::new(site_nets, geo, asn);
        if let Some(country) = fallback {
            resolver = resolver.with_fallback_country_mmdb(country);
        }
        Self { resolver, dir: Some(dir.to_path_buf()), loaded }
    }
}

/// One database file's bytes, or `None` when it is not a plain regular file within the size
/// limit (a link, a folder, a device, too large, or swapped between the look and the open). The
/// member is opened `O_NOFOLLOW` through the pinned folder's descriptor, never by its path.
fn read_database(dir: &spud_store::fs::ReaderDirectory, name: &std::ffi::OsStr) -> Option<Vec<u8>> {
    use std::io::Read;
    let max = u64::try_from(spud_proto::ip_intel::mmdb::MAX_DB_BYTES).unwrap_or(u64::MAX);
    let meta = dir.member_lstat(name).ok()?;
    if !meta.file_type().is_file() || meta.len() > max {
        return None;
    }
    let file = dir.member(Path::new(name)).ok()?;
    let opened = file.metadata().ok()?;
    if (opened.dev(), opened.ino()) != (meta.dev(), meta.ino()) || !opened.is_file() || opened.len() > max {
        return None;
    }
    let mut bytes = Vec::with_capacity(usize::try_from(opened.len()).unwrap_or(0));
    file.take(max + 1).read_to_end(&mut bytes).ok()?;
    (u64::try_from(bytes.len()).unwrap_or(u64::MAX) <= max).then_some(bytes)
}

/// The offline IP knowledge of this process, read once per folder and site networks: the
/// databases stay in memory (shared, read-only) and every later call is a clone of handles.
fn geoip_cached(dir: Option<&Path>, site_nets: Vec<spud_proto::ip_intel::IpCidr>) -> std::sync::Arc<GeoIp> {
    type Slot = Option<(Option<std::path::PathBuf>, Vec<String>, std::sync::Arc<GeoIp>)>;
    static CACHE: std::sync::OnceLock<std::sync::Mutex<Slot>> = std::sync::OnceLock::new();
    let key_nets: Vec<String> = site_nets.iter().map(ToString::to_string).collect();
    let cache = CACHE.get_or_init(|| std::sync::Mutex::new(None));
    let mut slot = cache.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    if let Some((d, n, g)) = slot.as_ref()
        && d.as_deref() == dir
        && *n == key_nets
    {
        return std::sync::Arc::clone(g);
    }
    let made = std::sync::Arc::new(GeoIp::load(dir, site_nets));
    *slot = Some((dir.map(Path::to_path_buf), key_nets, std::sync::Arc::clone(&made)));
    made
}

/// The validated site. `Default` is the unconfigured, fail-closed site.
#[derive(Clone, Debug, Default)]
pub struct SiteConfig {
    host_resources: Option<HostResourcesConfig>,
    feeds: crate::feeds::Config,
    collector_id: String,
    manager_name: String,
    enrollment: SiteEnrollment,
    host_labels: HostLabels,
    routine: RoutineSite,
    detect_routine: spud_detect::site::RoutineSite,
    flow: FlowSite,
    console: ConsoleSite,
    actions: crate::actions::ActionSite,
    review: crate::live_review::ReviewSection,
    publication: crate::publication::PublicationSection,
    owner_answers: crate::owner_checks::OwnerAnswersSection,
    console_changes: crate::console_changes::ConsoleChangesSection,
    /// The playbook catalogue: built-in entries with the site's `[playbooks]` applied.
    playbooks: crate::playbook::Catalogue,
    /// `[freshness]`, validated.
    freshness: crate::freshness::FreshnessSection,
    /// `[owner_facts]`, validated.
    owner_facts: crate::owner_facts::OwnerFacts,
    /// `[closing]`, validated.
    closing: crate::closing_caps::ClosingSection,
    /// `[checks]`, validated.
    checks: crate::checks::ChecksSection,
    /// `[detection]`.
    detection: crate::opt_in::DetectionSection,
    /// `[intel]`, validated.
    intel: crate::opt_in_intel::IntelSection,
    /// `[ai_layers]`.
    ai_layers: crate::opt_in_line1_guard::AiLayersSection,
    /// `[geoip]`, validated.
    geoip: GeoIpSection,
    /// `[unifi_block]`, validated when enabled.
    unifi_block: Option<(crate::unifi_block::UnifiBlockConfig, u32)>,
    /// The agent ids of the `[[host]]` entries.
    host_ids: Vec<String>,
    /// `[[host]]` entries given.
    host_count: usize,
    /// SHA-256 of the site file's text; `None` for the unconfigured site.
    source_sha256: Option<String>,
}

impl SiteConfig {
    /// The unconfigured site (binds nothing).
    pub fn unconfigured() -> Self {
        Self::default()
    }

    /// Parse and validate TOML text (no file-permission check; see [`SiteConfig::load`]).
    pub fn from_toml_str(text: &str) -> Result<Self, SiteLoadError> {
        let file: SiteFile = toml::from_str(text).map_err(|_| SiteLoadError::code("site_config_parse"))?;
        if file.schema != SCHEMA {
            return Err(SiteLoadError::field("site_config_invalid", "schema: unsupported_version"));
        }
        let bad = |e: &dyn std::fmt::Display| SiteLoadError::field("site_config_invalid", e);
        if let Some(plan) = &file.host_resources {
            plan.validate().map_err(|e| bad(&e.code()))?;
        }
        let collector = file.collector.unwrap_or_default();
        let hosts: Vec<(&str, &str)> = file.host.iter().map(|h| (h.agent_id.as_str(), h.name.as_str())).collect();
        let enrollment = SiteEnrollment::new(&collector.id, &collector.manager, &hosts).map_err(|e| bad(&e))?;
        let host_labels = HostLabels::new(&collector.id, &collector.manager, &hosts).map_err(|e| bad(&e))?;
        let section = toml::Value::Table(file.routine);
        let rules: RoutineRules = section.clone().try_into().map_err(|_| SiteLoadError::code("site_config_parse"))?;
        let routine = RoutineSite::new(&collector.id, &collector.manager, rules).map_err(|e| bad(&e))?;
        let detect_rules: spud_detect::site::RoutineRules =
            section.try_into().map_err(|_| SiteLoadError::code("site_config_parse"))?;
        let detect_routine = spud_detect::site::RoutineSite::new(&collector.id, &collector.manager, detect_rules)
            .map_err(|e| bad(&e))?;
        file.feeds.validate().map_err(|e| bad(&e))?;
        file.flow.validate().map_err(|e| bad(&e))?;
        file.console.validate().map_err(|e| bad(&e))?;
        let devices = file.feeds.agents.as_ref().map(|a| a.devices.values().collect::<Vec<_>>()).unwrap_or_default();
        let agent_ids = devices.iter().map(|d| d.agent_id.clone()).collect();
        let addresses: Vec<std::net::Ipv4Addr> =
            devices.iter().filter_map(|d| d.address.as_deref().and_then(|a| a.parse().ok())).collect();
        let actions = file.actions.validate(&agent_ids, &addresses).map_err(|e| bad(&e))?;
        file.review.validate().map_err(|e| bad(&e))?;
        file.owner_answers.validate().map_err(|e| bad(&e))?;
        file.console_changes.validate().map_err(|e| bad(&e))?;
        if file.console_changes.inbox.is_some() && file.console_changes.inbox == file.owner_answers.inbox {
            return Err(bad(&"console_changes.inbox: same_as_owner_answers"));
        }
        if let Some(keys) = &file.console_changes.model_keys_dir
            && [&file.console_changes.inbox, &file.owner_answers.inbox, &file.console_changes.watch_file]
                .into_iter()
                .flatten()
                .any(|p| p.starts_with(keys) || keys.starts_with(p))
        {
            return Err(bad(&"console_changes.model_keys_dir: same_as_another"));
        }
        let playbooks = crate::playbook::Catalogue::from_section(&file.playbooks).map_err(|e| bad(&e))?;
        file.freshness.validate().map_err(|e| bad(&e))?;
        let owner_facts = file.owner_facts.validate().map_err(|e| bad(&e))?;
        file.closing.validate().map_err(|e| bad(&e))?;
        file.checks.validate().map_err(|e| bad(&e))?;
        file.intel.validate().map_err(|e| bad(&e))?;
        let geoip = file.geoip.unwrap_or_default();
        geoip.validate().map_err(|e| bad(&e))?;
        let unifi_block = file.unifi_block.to_config().map_err(|e| bad(&e.code()))?;
        // The coordinator's inbox is never the owner's, nor the console's change inbox: a check
        // can never be read as the other kind of person's.
        if let Some(inbox) = &file.checks.coordinator_inbox
            && (file.owner_answers.inbox.as_ref() == Some(inbox) || file.console_changes.inbox.as_ref() == Some(inbox))
        {
            return Err(bad(&"checks.coordinator_inbox: same_as_another_inbox"));
        }
        if let Some(inbox) = &file.checks.coordinator_looks_inbox
            && (file.owner_answers.inbox.as_ref() == Some(inbox) || file.console_changes.inbox.as_ref() == Some(inbox))
        {
            return Err(bad(&"checks.coordinator_looks_inbox: same_as_another_inbox"));
        }
        Ok(Self {
            host_resources: file.host_resources,
            feeds: file.feeds,
            collector_id: collector.id,
            manager_name: collector.manager,
            enrollment,
            host_labels,
            routine,
            detect_routine,
            flow: file.flow,
            console: file.console,
            actions,
            review: file.review,
            publication: file.publication,
            owner_answers: file.owner_answers,
            console_changes: file.console_changes,
            playbooks,
            freshness: file.freshness,
            owner_facts,
            closing: file.closing,
            checks: file.checks,
            detection: file.detection,
            intel: file.intel,
            ai_layers: file.ai_layers,
            geoip,
            unifi_block,
            host_ids: file.host.iter().map(|h| h.agent_id.clone()).collect(),
            host_count: file.host.len(),
            source_sha256: Some(spud_proto::digest::sha256_hex(text.as_bytes()).as_str().to_owned()),
        })
    }

    /// Read a site file. The file must be a regular file owned by the current
    /// user with no group/other access (`0600`), inside a directory with no
    /// group/other access (`0700`), and at most [`MAX_SITE_BYTES`].
    ///
    /// The file is opened without following a symbolic link, every check is made on the opened
    /// file, and the text is read from that same handle, so a name swapped after the checks
    /// cannot substitute another file. The directory check is by path: every directory above
    /// the site file must be writable only by root or the owning account.
    pub fn load(path: &Path) -> Result<Self, SiteLoadError> {
        use std::io::Read;
        use std::os::unix::fs::OpenOptionsExt;
        let unreadable = || SiteLoadError::code("site_config_unreadable");
        let meta = std::fs::symlink_metadata(path).map_err(|_| unreadable())?;
        if !meta.is_file() || meta.len() > MAX_SITE_BYTES {
            return Err(unreadable());
        }
        let me = effective_uid();
        if meta.mode() & 0o077 != 0 || meta.uid() != me {
            return Err(SiteLoadError::code("site_config_permissions"));
        }
        if let Some(dir) = path.parent().filter(|d| !d.as_os_str().is_empty()) {
            let dir_meta = std::fs::metadata(dir).map_err(|_| unreadable())?;
            if dir_meta.permissions().mode() & 0o077 != 0 || dir_meta.uid() != me {
                return Err(SiteLoadError::code("site_config_permissions"));
            }
        }
        // Non-blocking, so a name replaced by a FIFO after the check cannot hang the open.
        let file = std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(O_NOFOLLOW | O_NONBLOCK)
            .open(path)
            .map_err(|_| unreadable())?;
        let opened = file.metadata().map_err(|_| unreadable())?;
        // The same file the path named at the check, and still within the same rules.
        if (opened.dev(), opened.ino()) != (meta.dev(), meta.ino()) || !opened.is_file() || opened.len() > MAX_SITE_BYTES
        {
            return Err(unreadable());
        }
        if opened.mode() & 0o077 != 0 || opened.uid() != me {
            return Err(SiteLoadError::code("site_config_permissions"));
        }
        let mut text = String::new();
        file.take(MAX_SITE_BYTES + 1).read_to_string(&mut text).map_err(|_| unreadable())?;
        if u64::try_from(text.len()).unwrap_or(u64::MAX) > MAX_SITE_BYTES {
            return Err(unreadable());
        }
        Self::from_toml_str(&text)
    }

    /// Configured read-only projected event files.
    pub fn feeds(&self) -> &crate::feeds::Config {
        &self.feeds
    }

    /// Same site facts with every projected feed omitted (paths are never opened).
    pub fn without_feeds(&self) -> Self {
        let mut copy = self.clone();
        copy.feeds = crate::feeds::Config::default();
        copy
    }

    /// True when a collector is configured.
    pub fn is_configured(&self) -> bool {
        !self.collector_id.is_empty()
    }

    /// The collector label (empty when unconfigured).
    pub fn collector_id(&self) -> &str {
        &self.collector_id
    }

    /// The manager name claim (empty when unconfigured).
    pub fn manager_name(&self) -> &str {
        &self.manager_name
    }

    /// Host-name lookups for AI evidence.
    pub fn enrollment(&self) -> &SiteEnrollment {
        &self.enrollment
    }

    /// Host-name labels for the daily brief.
    pub fn host_labels(&self) -> &HostLabels {
        &self.host_labels
    }

    /// Routine-retention bindings for ingest.
    pub fn routine(&self) -> &RoutineSite {
        &self.routine
    }

    /// Routine-retention bindings for the compatibility replay engine.
    pub fn detect_routine(&self) -> &spud_detect::site::RoutineSite {
        &self.detect_routine
    }

    /// Flow-detector site facts.
    pub fn flow(&self) -> &FlowSite {
        &self.flow
    }

    /// `[geoip] dir`, when given.
    pub fn geoip_dir(&self) -> Option<&Path> {
        self.geoip.dir.as_deref()
    }

    /// The site's own ranges, for the offline IP scope "site inside": `[flow]` networks and
    /// gateway subnets, and `[actions] own_networks`. A range that does not parse is passed over.
    pub fn site_nets(&self) -> Vec<spud_proto::ip_intel::IpCidr> {
        use spud_proto::ip_intel::IpCidr;
        let mut nets: Vec<IpCidr> = self
            .flow
            .network
            .iter()
            .map(|n| n.cidr.as_str())
            .chain(self.flow.gateway_subnets.iter().map(String::as_str))
            .filter_map(|c| IpCidr::parse(c).ok())
            .collect();
        for (net, len) in self.actions.own_networks().unwrap_or_default() {
            if let Ok(c) = IpCidr::parse(&format!("{net}/{len}")) {
                nets.push(c);
            }
        }
        nets.sort_by_key(ToString::to_string);
        nets.dedup_by_key(|c| c.to_string());
        nets
    }

    /// The offline IP knowledge (Wave 39D): read from `[geoip] dir` once per process and folder;
    /// the built-in tables alone without it. Never fails, never looks anything up on a network.
    pub fn geoip(&self) -> std::sync::Arc<GeoIp> {
        geoip_cached(self.geoip_dir(), self.site_nets())
    }

    /// Opt-in `[unifi_block]` config and default TTL, when enabled.
    pub fn unifi_block(&self) -> Option<(&crate::unifi_block::UnifiBlockConfig, u32)> {
        self.unifi_block.as_ref().map(|(cfg, ttl)| (cfg, *ttl))
    }

    /// What actions in shadow know about the site (`[actions]`).
    pub fn actions(&self) -> &crate::actions::ActionSite {
        &self.actions
    }

    /// The manager's share of the shared model host (`[review]`).
    pub fn review(&self) -> &crate::live_review::ReviewSection {
        &self.review
    }

    /// Whose messages this manager sends (`[publication] role`; absent: a trial's).
    pub fn publication_role(&self) -> crate::publication::Role {
        self.publication.role
    }

    /// Checks by a person and whether they count (`[checks]`).
    pub fn checks(&self) -> &crate::checks::ChecksSection {
        &self.checks
    }

    /// Detection the owner turned on (`[detection]`; absent: none).
    pub fn detection(&self) -> crate::opt_in::DetectionSection {
        self.detection
    }

    /// The offline threat briefs and posture files the owner named (`[intel]`; absent: none).
    pub fn intel(&self) -> &crate::opt_in_intel::IntelSection {
        &self.intel
    }

    /// The model lines' guards and shadow playbooks the owner turned on (`[ai_layers]`; absent:
    /// none).
    pub fn ai_layers(&self) -> crate::opt_in_line1_guard::AiLayersSection {
        self.ai_layers
    }

    /// Caps on closings, computed and shown in trial (`[closing]`).
    pub fn closing(&self) -> &crate::closing_caps::ClosingSection {
        &self.closing
    }

    /// The console's answer inbox the manager reads (`[owner_answers]`).
    pub fn owner_answers(&self) -> &crate::owner_checks::OwnerAnswersSection {
        &self.owner_answers
    }

    /// Site fallback when the private state directory has no saved resource plan.
    pub fn host_resources(&self) -> Option<&HostResourcesConfig> {
        self.host_resources.as_ref()
    }

    /// The console's change inbox the manager reads (`[console_changes]`).
    pub fn console_changes(&self) -> &crate::console_changes::ConsoleChangesSection {
        &self.console_changes
    }

    /// The playbook catalogue (`[playbooks]` applied to the built-in entries).
    pub(crate) fn playbooks(&self) -> &crate::playbook::Catalogue {
        &self.playbooks
    }

    /// Status files, dated items and declared jobs (`[freshness]`).
    pub fn freshness(&self) -> &crate::freshness::FreshnessSection {
        &self.freshness
    }

    /// The owner's fact sheet (`[owner_facts]`).
    pub fn owner_facts(&self) -> &crate::owner_facts::OwnerFacts {
        &self.owner_facts
    }

    /// The agent ids of the `[[host]]` entries.
    pub(crate) fn host_ids(&self) -> &[String] {
        &self.host_ids
    }

    /// How many `[[host]]` entries the site file gives.
    pub fn host_count(&self) -> usize {
        self.host_count
    }

    /// The SHA-256 of the site file's text (lowercase hex); `None` for the unconfigured site.
    pub fn source_sha256(&self) -> Option<&str> {
        self.source_sha256.as_deref()
    }

    /// Console site facts.
    pub fn console(&self) -> &ConsoleSite {
        &self.console
    }

    /// Console startup configuration carrying the site's descriptive facts and desk target.
    pub fn console_config(&self) -> spud_console::api::Config {
        spud_console::api::Config {
            facts: self.console.facts.clone(),
            desk_target: self.console.desk_target.clone(),
            ..Default::default()
        }
    }
}

/// The account this process runs as (the owner of the files it creates).
pub(crate) fn effective_uid() -> u32 {
    // The effective owner of a file this process just created.
    std::fs::metadata("/proc/self").map(|m| m.uid()).unwrap_or(u32::MAX)
}

/// The documentation site shipped as `rust/site.example.toml`, for tests.
#[doc(hidden)]
pub mod testing {
    use super::SiteConfig;

    /// The text of `rust/site.example.toml`.
    pub const EXAMPLE_TOML: &str = include_str!("../../../site.example.toml");

    /// The example site (an unconfigured site if the example is broken; tests assert it parses).
    pub fn site() -> SiteConfig {
        SiteConfig::from_toml_str(EXAMPLE_TOML).unwrap_or_default()
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing, clippy::panic)]
mod geoip_tests {
    //! Wave 39D: the `[geoip]` folder. Made-up databases written here, nothing else read.
    use super::{GeoIp, SiteConfig};
    use std::os::unix::fs::PermissionsExt;

    /// A control byte and its size for a value of `kind` shorter than 29 bytes or members.
    fn ctrl(out: &mut Vec<u8>, kind: u8, size: usize) {
        assert!(size < 29 && kind < 8);
        out.push((kind << 5) | size as u8);
    }
    fn text(out: &mut Vec<u8>, s: &str) {
        ctrl(out, 2, s.len());
        out.extend_from_slice(s.as_bytes());
    }
    fn uint(out: &mut Vec<u8>, key: &str, n: u16) {
        text(out, key);
        let b = n.to_be_bytes();
        let b: &[u8] = if n < 256 { &b[1..] } else { &b };
        ctrl(out, 5, b.len());
        out.extend_from_slice(b);
    }

    /// The smallest valid MaxMind DB: one IPv4 node whose two records lead nowhere, an empty data
    /// section, and the metadata naming `database_type`.
    fn database(database_type: &str) -> Vec<u8> {
        let mut out = vec![0, 0, 1, 0, 0, 1];
        out.extend_from_slice(&[0u8; 16]);
        out.extend_from_slice(b"\xAB\xCD\xEFMaxMind.com");
        ctrl(&mut out, 7, 5);
        uint(&mut out, "binary_format_major_version", 2);
        uint(&mut out, "node_count", 1);
        uint(&mut out, "record_size", 24);
        uint(&mut out, "ip_version", 4);
        text(&mut out, "database_type");
        text(&mut out, database_type);
        out
    }

    #[test]
    fn the_geoip_folder_loads_plain_mmdb_files_by_type_and_passes_over_links_and_junk() {
        let dir = tempfile::Builder::new().permissions(std::fs::Permissions::from_mode(0o700)).tempdir().unwrap();
        let outside = tempfile::Builder::new().permissions(std::fs::Permissions::from_mode(0o700)).tempdir().unwrap();
        let path = |name: &str| dir.path().join(name);
        std::fs::write(path("a-asn.mmdb"), database("GeoLite2-ASN")).unwrap();
        std::fs::write(path("b-city.mmdb"), database("GeoLite2-City")).unwrap();
        std::fs::write(path("c-junk.mmdb"), b"not a database").unwrap();
        std::fs::write(path("d-notes.txt"), database("GeoLite2-Country")).unwrap();
        std::fs::write(outside.path().join("country.mmdb"), database("GeoLite2-Country")).unwrap();
        std::os::unix::fs::symlink(outside.path().join("country.mmdb"), path("e-country.mmdb")).unwrap();
        let geoip = GeoIp::load(Some(dir.path()), Vec::new());
        // The city database for places, the ASN database for owners; the linked country database,
        // the junk and the file not named .mmdb are passed over.
        assert_eq!(geoip.loaded(), ["GeoLite2-City", "GeoLite2-ASN"]);
        assert_eq!(geoip.dir(), Some(dir.path()));
        assert_eq!(
            geoip.describe(),
            format!("{} — loaded: GeoLite2-City, GeoLite2-ASN; read-only local files, offline", dir.path().display())
        );
        // An address the databases do not hold is still named by the built-in tables.
        let ip = std::net::IpAddr::V4(std::net::Ipv4Addr::new(192, 0, 2, 1));
        assert_eq!(geoip.resolve(ip).scope.code(), "documentation");

        // A folder with nothing readable, and no folder at all.
        let empty = GeoIp::load(Some(outside.path().join("missing").as_path()), Vec::new());
        assert!(empty.loaded().is_empty());
        assert!(empty.describe().contains("loaded: none (no readable .mmdb; built-in IP scope, IANA RIR & port tables active)"), "{}", empty.describe());
        let none = GeoIp::load(None, Vec::new());
        assert_eq!(none.describe(), "Not configured (built-in IP scope, IANA RIR & port tables active; zero network lookups)");
        assert_eq!(none.resolve(ip).scope.code(), "documentation");
    }

    /// Astra R7 P2 #5: the folder is pinned without following a link in any component. A link
    /// as the folder itself, or a link above it, loads no database: the built-in tables answer.
    #[test]
    fn a_linked_geoip_folder_or_a_link_above_it_loads_nothing() {
        let root = tempfile::Builder::new().permissions(std::fs::Permissions::from_mode(0o700)).tempdir().unwrap();
        let real = root.path().join("real").join("geoip");
        std::fs::create_dir_all(&real).unwrap();
        std::fs::write(real.join("city.mmdb"), database("GeoLite2-City")).unwrap();
        // The real folder, reached without a link, loads its database.
        assert_eq!(GeoIp::load(Some(real.as_path()), Vec::new()).loaded(), ["GeoLite2-City"]);
        // The folder itself is a link to the real one.
        let linked = root.path().join("linked-geoip");
        std::os::unix::fs::symlink(&real, &linked).unwrap();
        // A link in a parent component: `via/geoip` where `via` links to `real`.
        let via = root.path().join("via");
        std::os::unix::fs::symlink(root.path().join("real"), &via).unwrap();
        let above = via.join("geoip");
        assert!(above.join("city.mmdb").is_file(), "the link resolves for an ordinary open");
        for dir in [linked, above] {
            let geoip = GeoIp::load(Some(dir.as_path()), Vec::new());
            assert!(geoip.loaded().is_empty(), "{} loaded {:?}", dir.display(), geoip.loaded());
            assert!(geoip.describe().contains("loaded: none"), "{}", geoip.describe());
            let ip = std::net::IpAddr::V4(std::net::Ipv4Addr::new(192, 0, 2, 1));
            assert_eq!(geoip.resolve(ip).scope.code(), "documentation");
        }
    }

    #[test]
    fn the_geoip_folder_must_be_an_absolute_path_without_parent_steps() {
        let with = |dir: &str| format!("{}\n[geoip]\ndir = \"{dir}\"\n", super::testing::EXAMPLE_TOML);
        for bad in ["relative/geoip", "/var/lib/../geoip"] {
            assert!(SiteConfig::from_toml_str(&with(bad)).is_err(), "{bad}");
        }
        let site = SiteConfig::from_toml_str(&with("/var/lib/spudguard/geoip")).unwrap();
        assert_eq!(site.geoip_dir(), Some(std::path::Path::new("/var/lib/spudguard/geoip")));
        assert_eq!(super::testing::site().geoip_dir(), None);
    }
}
