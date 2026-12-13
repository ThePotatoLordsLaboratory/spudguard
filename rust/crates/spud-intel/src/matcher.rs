//! Central inventory matcher (BN-08): installed packages against offline vendor
//! advisories, ranked with KEV and reachability.
//!
//! What it does **not** do: it never claims a host is "fully patched". A package with no
//! advisory record, an unparseable version, an unsupported ecosystem or a different
//! release is *unknown*, and the report counts those. So is a package whose record cannot decide
//! it: the bound is only an upstream number, or the package was built for another release or
//! archive than the one the vendor speaks about (see [`crate::distro`]). Such a pair is listed in
//! [`InventoryReport::unknowns`], as neither affected nor not affected. KEV is a prioritisation input, not
//! proof of vulnerability. Nothing here patches, blocks or changes anything.
//!
//! Ranking (documented rule): a finding exists only where the vendor data says the
//! installed version is affected. Then
//!
//! | KEV | reachable service | priority |
//! |---|---|---|
//! | yes | yes, and an exact version bound (`fixed` or `introduced`) | **Urgent** |
//! | yes | yes, but the vendor range is open-ended | High |
//! | yes | no / unknown | High |
//! | no | yes, vendor severity high+ | High |
//! | no | yes | Medium |
//! | no | no / unknown, vendor severity high+ | Medium |
//! | no | no / unknown | Low |

use crate::advisory::{AdvisoryRecord, AdvisorySet, AdvisoryStatus, RangeScheme, Severity};
use crate::context::{Authority, FeedRef, Freshness};
use crate::distro::{DistroRelease, Lineage};
use crate::engine::{IntelEngine, KevView};
use crate::inventory::{Inventory, ListenerSnapshot, PackageRow};
use crate::kev::RansomwareUse;
use crate::limits::{MAX_FINDINGS, MAX_FUTURE_SKEW_SECS, MAX_LISTENERS, MAX_UNKNOWNS};
use crate::version::{Ecosystem, Version};
use serde::Serialize;
use std::cmp::Ordering;
use std::collections::{HashMap, HashSet};

/// Remediation priority (advice only).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Priority {
    /// Affected, no other signal.
    Low,
    /// Affected with some aggravating signal.
    Medium,
    /// KEV-listed, or reachable with high vendor severity.
    High,
    /// KEV-listed, exact affected version, and a remote-reachable service.
    Urgent,
}

/// Whether a listener shows the package is network-reachable (by bind address alone).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Reachability {
    /// No listener data, or the data cannot rule anything in or out.
    Unknown,
    /// Listener data exists, and no attributed listener belongs to this package. This does
    /// **not** show unreachability (libraries are loaded into other services).
    NoAttributedListener,
    /// Only loopback listeners.
    LocalOnly,
    /// At least one non-loopback listener attributed to the package.
    Reachable,
}

/// How firmly the vendor data bounds the affected version.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum VersionBasis {
    /// Installed < `fixed` (and >= `introduced` when given), or `open` with an `introduced` bound.
    Bounded,
    /// Vendor says `open` with no lower bound: affected, but not an exact range.
    OpenEnded,
}

/// Why nothing can be said.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum UnknownReason {
    /// The bound does not map onto this package's versions: it is an upstream number, or the
    /// package comes from backports or extended maintenance and the vendor statement does not.
    DistroBackportUnmapped,
    /// Advisory data exists only for another package ecosystem.
    EcosystemMismatch,
    /// The package, the bound or the only advisory data belongs to another distro release.
    ReleaseMismatch,
    /// No live advisory data at all: disabled, never loaded or expired.
    NoAdvisoryData,
    /// The installed version does not parse.
    UnparseableVersion,
    /// The container image is known only by a tag, which can be moved.
    MutableImageTag,
    /// No package census of this image digest.
    ImageNotInventoried,
}

/// What one advisory record says about one installed version.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(tag = "verdict", rename_all = "snake_case")]
pub enum Verdict {
    /// Affected.
    Affected {
        /// How firmly the range is bounded.
        basis: VersionBasis,
    },
    /// Outside the affected range. Says nothing about any other record.
    NotAffected,
    /// Undecided. Never to be read as either of the others.
    Unknown {
        /// Why.
        reason: UnknownReason,
    },
}

/// A package and an advisory that could not be decided.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct PackageUnknown {
    /// Binary package name.
    pub package: String,
    /// Source package name.
    pub source_package: String,
    /// Installed version text.
    pub installed: String,
    /// Advisory identifier.
    pub advisory_id: String,
    /// CVE ids of the advisory.
    pub cves: Vec<String>,
    /// Vendor severity.
    pub severity: Option<Severity>,
    /// A CVE of the advisory is in the KEV catalogue.
    pub kev_listed: bool,
    /// Why it is undecided.
    pub reason: UnknownReason,
}

/// A KEV catalogue entry that applies to a finding's CVEs.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct KevHit {
    /// CVE id.
    pub cve: String,
    /// Catalogue feed.
    pub feed_id: String,
    /// Catalogue freshness.
    pub freshness: Freshness,
    /// Ransomware use flag.
    pub ransomware: RansomwareUse,
}

/// Why a finding ranks where it does.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Reason {
    /// Installed version is below the vendor's fixed version.
    BelowFixedVersion,
    /// Vendor lists the package as affected with no fix.
    OpenUnfixed,
    /// A CVE is in the KEV catalogue.
    KevListed,
    /// A non-loopback listener is attributed to the package.
    ReachableService,
    /// Listeners exist but only on loopback.
    LocalOnlyService,
    /// No usable listener data.
    ReachabilityUnknown,
    /// Vendor severity is high or critical.
    HighVendorSeverity,
    /// Advisory or KEV data used is past its maximum age.
    StaleData,
}

/// One affected package.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct PackageFinding {
    /// Binary package name.
    pub package: String,
    /// Source package name used for the advisory lookup.
    pub source_package: String,
    /// Installed version text compared.
    pub installed: String,
    /// Advisory identifier.
    pub advisory_id: String,
    /// CVE ids of the advisory.
    pub cves: Vec<String>,
    /// Vendor fixed version, if any.
    pub fixed: Option<String>,
    /// Vendor severity.
    pub severity: Option<Severity>,
    /// How firmly the version range is bounded.
    pub basis: VersionBasis,
    /// KEV hits.
    pub kev: Vec<KevHit>,
    /// Reachability.
    pub reachability: Reachability,
    /// Rank.
    pub priority: Priority,
    /// Reasons for the rank.
    pub reasons: Vec<Reason>,
    /// Worst freshness among the data used.
    pub data_freshness: Freshness,
}

/// Which advisory data the report used.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum AdvisoryData {
    /// A live snapshot for this ecosystem and release.
    Used,
    /// None: matching disabled, no snapshot for this ecosystem and release, or only expired data.
    NoneAvailable,
}

/// Listener data state.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ListenerData {
    /// None supplied.
    NotProvided,
    /// Supplied but marked incomplete.
    Incomplete,
    /// Supplied and complete.
    Complete,
}

/// How much of the inventory could actually be compared. There is deliberately no
/// "fully patched" field: unknown is a first-class state. Every row is counted in exactly one of
/// the five row classes, so they add up to `rows_total`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Coverage {
    /// Rows in the inventory.
    pub rows_total: u64,
    /// Rows with at least one advisory record, every one of which was decided.
    pub rows_compared: u64,
    /// Rows with no advisory record: unknown, not safe.
    pub rows_without_record: u64,
    /// Rows whose version text did not parse in the ecosystem.
    pub rows_unparseable_version: u64,
    /// Rows with at least one advisory record that could not be decided (see `unknowns`).
    pub rows_undetermined: u64,
    /// Rows not looked at because there was no advisory data for this ecosystem and release.
    pub rows_without_advisory_data: u64,
    /// Why there was none.
    pub advisory_gap: Option<UnknownReason>,
    /// Advisory data state.
    pub advisory_data: AdvisoryData,
    /// Listener data state.
    pub listener_data: ListenerData,
    /// KEV CVE ids in the catalogue that no advisory record mentions: nothing can be said about them.
    pub kev_cves_without_advisory: u64,
    /// Findings dropped past the report cap.
    pub findings_truncated: u64,
    /// Unknowns dropped past the report cap.
    pub unknowns_truncated: u64,
}

/// The report for one inventory.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct InventoryReport {
    /// Device.
    pub device_id: String,
    /// Census.
    pub census_id: String,
    /// Ecosystem.
    pub ecosystem: Ecosystem,
    /// Release label.
    pub release: String,
    /// Set when the inventory is a container image's and not the device's own.
    pub image_digest: Option<String>,
    /// Advisory snapshot used.
    pub advisory: Option<FeedRef>,
    /// Ranked findings, most urgent first.
    pub findings: Vec<PackageFinding>,
    /// Pairs of package and advisory that could not be decided, KEV-listed first.
    pub unknowns: Vec<PackageUnknown>,
    /// Coverage and unknowns.
    pub coverage: Coverage,
    /// Always [`Authority::None`].
    pub authority: Authority,
}

impl InventoryReport {
    /// Keep at most this many findings and unknowns, the first ones, and count what is dropped.
    pub(crate) fn truncate(&mut self, findings: usize, unknowns: usize) {
        self.coverage.findings_truncated += self.findings.len().saturating_sub(findings) as u64;
        self.findings.truncate(findings);
        self.coverage.unknowns_truncated += self.unknowns.len().saturating_sub(unknowns) as u64;
        self.unknowns.truncate(unknowns);
    }
}

fn rank(kev: bool, reach: Reachability, severity: Option<Severity>, basis: VersionBasis) -> Priority {
    let high_sev = severity.is_some_and(|s| s >= Severity::High);
    let reachable = reach == Reachability::Reachable;
    match (kev, reachable) {
        (true, true) if basis == VersionBasis::Bounded => Priority::Urgent,
        (true, _) => Priority::High,
        (false, true) if high_sev => Priority::High,
        (false, true) => Priority::Medium,
        (false, false) if high_sev => Priority::Medium,
        (false, false) => Priority::Low,
    }
}

/// Listener attribution indexed once per report (review IN1). Scanning every listener for
/// every affected advisory record made one report cost rows x records x listeners (up to
/// 32,768 x 512 x 4,096 comparisons from one device's census and listener snapshot).
struct ListenerIndex<'a> {
    complete: bool,
    /// Packages with at least one non-loopback listener.
    remote: HashSet<&'a str>,
    /// Packages with at least one loopback listener.
    local: HashSet<&'a str>,
}

impl<'a> ListenerIndex<'a> {
    fn new(l: &'a ListenerSnapshot) -> Self {
        let mut idx = ListenerIndex { complete: l.complete, remote: HashSet::new(), local: HashSet::new() };
        for x in &l.listeners {
            if let Some(p) = x.package.as_deref() {
                if x.bind.is_remote() {
                    idx.remote.insert(p);
                } else {
                    idx.local.insert(p);
                }
            }
        }
        idx
    }
}

fn reachability(row: &PackageRow, source: &str, listeners: Option<&ListenerIndex<'_>>) -> Reachability {
    let Some(l) = listeners else { return Reachability::Unknown };
    let owns = |set: &HashSet<&str>| set.contains(row.name.as_str()) || set.contains(source);
    if owns(&l.remote) {
        Reachability::Reachable
    } else if owns(&l.local) {
        Reachability::LocalOnly
    } else if l.complete {
        Reachability::NoAttributedListener
    } else {
        Reachability::Unknown
    }
}

/// Order an installed version against a vendor bound, if the bound is a version of the same lineage.
fn against_bound(installed: &Version, bound: &Version) -> Result<Ordering, UnknownReason> {
    let order = installed.compare(bound).ok_or(UnknownReason::EcosystemMismatch)?;
    // A distro bound carries the distro's revision, which starts with a digit; `9.8.0`, `9.8-p1`
    // and `1.0.0-rc.1` do not. A native package has no revision on either side.
    let bare = !bound.packaging().bytes().next().is_some_and(|b| b.is_ascii_digit());
    let upstream_bound = bare && !installed.packaging().is_empty();
    // An epoch decides before any number is read, so a bound without the package's epoch would
    // put every installed version past it.
    let epoch_missing = bound.epoch() == 0 && installed.epoch() > 0;
    if upstream_bound || epoch_missing { Err(UnknownReason::DistroBackportUnmapped) } else { Ok(order) }
}

/// The plain range test.
fn in_range(rec: &AdvisoryRecord, installed: &Version) -> Result<Verdict, UnknownReason> {
    // First: what the upstream project says decides nothing, "not affected" included.
    if rec.range == RangeScheme::Upstream {
        return Err(UnknownReason::DistroBackportUnmapped);
    }
    if rec.status == AdvisoryStatus::NotAffected {
        return Ok(Verdict::NotAffected);
    }
    if rec.status == AdvisoryStatus::Fixed {
        let fixed = rec.fixed.as_ref().ok_or(UnknownReason::DistroBackportUnmapped)?;
        if against_bound(installed, fixed)? != Ordering::Less {
            return Ok(Verdict::NotAffected);
        }
    }
    if let Some(i) = &rec.introduced
        && against_bound(installed, i)? == Ordering::Less
    {
        return Ok(Verdict::NotAffected);
    }
    let open_ended = rec.status == AdvisoryStatus::Open && rec.introduced.is_none();
    Ok(Verdict::Affected { basis: if open_ended { VersionBasis::OpenEnded } else { VersionBasis::Bounded } })
}

/// One installed version, with what its text shows about its origin.
struct Installed {
    version: Version,
    lineage: Lineage,
}

impl Installed {
    fn new(version: Version) -> Self {
        Installed { lineage: Lineage::of(&version), version }
    }

    fn assess(&self, set: &AdvisorySet, here: Option<DistroRelease>, rec: &AdvisoryRecord) -> Verdict {
        self.decide(set, here, rec).unwrap_or_else(|reason| Verdict::Unknown { reason })
    }

    fn decide(
        &self,
        set: &AdvisorySet,
        here: Option<DistroRelease>,
        rec: &AdvisoryRecord,
    ) -> Result<Verdict, UnknownReason> {
        if set.ecosystem != self.version.ecosystem() {
            return Err(UnknownReason::EcosystemMismatch);
        }
        let fixed = rec.fixed.as_ref().map(Lineage::of).unwrap_or_default();
        let introduced = rec.introduced.as_ref().map(Lineage::of).unwrap_or_default();
        if let Some(here) = here
            && (self.lineage.is_foreign_to(here) || fixed.is_later_than(here) || introduced.is_later_than(here))
        {
            return Err(UnknownReason::ReleaseMismatch);
        }
        let verdict = in_range(rec, &self.version)?;
        let affected = matches!(verdict, Verdict::Affected { .. });
        // A backport is newer code than the release the vendor speaks about. It is affected when it
        // sorts below the release's own fix; anything else the statement says does not reach it.
        let backport = self.lineage.backport && !fixed.backport;
        // An extended-maintenance build may carry a fix that the ordinary release never got.
        let esm = self.lineage.esm && !fixed.esm;
        if (backport && !(affected && rec.status == AdvisoryStatus::Fixed)) || (esm && affected) {
            return Err(UnknownReason::DistroBackportUnmapped);
        }
        Ok(verdict)
    }
}

/// What a record of `set` says about an installed version on a host of the set's own release. The
/// caller must have matched the release ([`crate::distro::same_release`]).
pub fn assess(set: &AdvisorySet, rec: &AdvisoryRecord, installed: &Version) -> Verdict {
    Installed::new(installed.clone()).assess(set, DistroRelease::from_label(&set.release), rec)
}

// Rank borrowed rows first. Copying CVEs, source labels and KEV evidence for every
// package/record pair would repeat all that work even for millions of discarded pairs.
struct Candidate<'a, T> {
    package: &'a str,
    source: &'a str,
    installed: &'a str,
    rec: &'a AdvisoryRecord,
    kev_count: usize,
    detail: T,
}

struct Affected {
    reach: Reachability,
    basis: VersionBasis,
    priority: Priority,
}

impl<T> Candidate<'_, T> {
    fn tie_break(&self, other: &Self) -> Ordering {
        other.rec.severity.cmp(&self.rec.severity)
            .then_with(|| self.package.cmp(other.package))
            .then_with(|| self.rec.id.cmp(&other.rec.id))
    }
}

impl Candidate<'_, UnknownReason> {
    fn finish(self) -> PackageUnknown {
        PackageUnknown {
            package: self.package.into(),
            source_package: self.source.into(),
            installed: self.installed.into(),
            advisory_id: self.rec.id.clone(),
            cves: self.rec.cves.clone(),
            severity: self.rec.severity,
            kev_listed: self.kev_count != 0,
            reason: self.detail,
        }
    }
}

impl Candidate<'_, Affected> {
    fn finish(self, kevs: &[KevView<'_>], mut freshness: Freshness) -> PackageFinding {
        let rec = self.rec;
        let Affected { reach, basis, priority } = self.detail;
        let mut kev_hits = Vec::with_capacity(self.kev_count);
        for cve in &rec.cves {
            for k in kevs {
                if let Some(entry) = k.catalog.get(cve) {
                    freshness = freshness.max(k.freshness);
                    kev_hits.push(KevHit {
                        cve: cve.clone(),
                        feed_id: k.feed.feed_id.clone(),
                        freshness: k.freshness,
                        ransomware: entry.ransomware,
                    });
                }
            }
        }
        let mut reasons = vec![if rec.status == AdvisoryStatus::Fixed {
            Reason::BelowFixedVersion
        } else {
            Reason::OpenUnfixed
        }];
        if !kev_hits.is_empty() {
            reasons.push(Reason::KevListed);
        }
        reasons.push(match reach {
            Reachability::Reachable => Reason::ReachableService,
            Reachability::LocalOnly => Reason::LocalOnlyService,
            _ => Reason::ReachabilityUnknown,
        });
        if rec.severity.is_some_and(|s| s >= Severity::High) {
            reasons.push(Reason::HighVendorSeverity);
        }
        if freshness == Freshness::Stale {
            reasons.push(Reason::StaleData);
        }
        PackageFinding {
            package: self.package.into(),
            source_package: self.source.into(),
            installed: self.installed.into(),
            advisory_id: rec.id.clone(),
            cves: rec.cves.clone(),
            fixed: rec.fixed_text.clone(),
            severity: rec.severity,
            basis,
            kev: kev_hits,
            reachability: reach,
            priority,
            reasons,
            data_freshness: freshness,
        }
    }
}

impl IntelEngine {
    /// Match one inventory against the live advisory and KEV snapshots.
    pub fn match_inventory(&self, inv: &Inventory, listeners: Option<&ListenerSnapshot>, now: i64) -> InventoryReport {
        // Listener attribution is meaningful only for the inventory device, and not for an image
        // on it: a host package of the same name is another package.
        // Typed callers can construct a snapshot without the wire parser. Inconsistent
        // attribution or a future observation cannot establish current reachability.
        let listeners = listeners.filter(|l| {
            l.device_id == inv.header.device_id
                && inv.header.image_digest.is_none()
                && (0..=now.saturating_add(MAX_FUTURE_SKEW_SECS)).contains(&l.collected_at)
                && l.listeners.len() <= MAX_LISTENERS
                && l.listeners.iter().all(|listener| listener.valid())
        });
        let listener_index = listeners.map(ListenerIndex::new);
        let eco = inv.header.ecosystem;
        let view = self.advisory_snapshot(eco, &inv.header.release, now);
        let kevs = self.kev_views(now);
        let listener_data = match listeners {
            None => ListenerData::NotProvided,
            Some(l) if l.complete => ListenerData::Complete,
            Some(_) => ListenerData::Incomplete,
        };
        let rows_total = inv.rows.len() as u64;
        let mut coverage = Coverage {
            rows_total,
            rows_compared: 0,
            rows_without_record: 0,
            rows_unparseable_version: 0,
            rows_undetermined: 0,
            rows_without_advisory_data: if view.is_some() { 0 } else { rows_total },
            advisory_gap: if view.is_some() { None } else { Some(self.advisory_gap(eco, now)) },
            advisory_data: if view.is_some() { AdvisoryData::Used } else { AdvisoryData::NoneAvailable },
            listener_data,
            kev_cves_without_advisory: 0,
            findings_truncated: 0,
            unknowns_truncated: 0,
        };
        let mut findings = Vec::new();
        let mut unknowns = Vec::new();
        let mut kev_counts: HashMap<(&str, &str), usize> = HashMap::new();
        if let Some(v) = &view {
            let here = DistroRelease::from_label(&v.set.release);
            for row in &inv.rows {
                let source = row.source.as_deref().unwrap_or(&row.name);
                let text = if row.source.is_some() { row.source_version.as_deref().unwrap_or(&row.version) } else { &row.version };
                // Reachability depends only on the row, never on the record: compute it once.
                let reach = reachability(row, source, listener_index.as_ref());
                let binary = (row.name != source).then_some((row.name.as_str(), row.version.as_str()));
                let names = std::iter::once((source, text)).chain(binary);
                let (mut any_record, mut any_unknown, mut any_unparseable) = (false, false, false);
                for (name, text) in names {
                    let installed = Version::parse(eco, text).ok().map(Installed::new);
                    any_unparseable |= installed.is_none();
                    for rec in v.set.for_package(name) {
                        any_record = true;
                        let verdict = match &installed {
                            Some(i) => i.assess(v.set, here, rec),
                            None => Verdict::Unknown { reason: UnknownReason::UnparseableVersion },
                        };
                        // The set enforces unique (package, advisory id) pairs. Cache only a
                        // count per record; retained findings still show every contributing feed.
                        let mut count_kev = || {
                            if kevs.is_empty() {
                                return 0;
                            }
                            *kev_counts.entry((&rec.package, &rec.id)).or_insert_with(|| {
                                rec.cves
                                    .iter()
                                    .map(|cve| kevs.iter().filter(|k| k.catalog.get(cve).is_some()).count())
                                    .sum::<usize>()
                            })
                        };
                        match verdict {
                            Verdict::NotAffected => continue,
                            Verdict::Unknown { reason } => {
                                any_unknown = true;
                                unknowns.push(Candidate {
                                    package: &row.name,
                                    source,
                                    installed: text,
                                    rec,
                                    kev_count: count_kev(),
                                    detail: reason,
                                });
                                if unknowns.len() >= MAX_UNKNOWNS.saturating_mul(2) {
                                    sort_unknowns(&mut unknowns);
                                    coverage.unknowns_truncated += (unknowns.len() - MAX_UNKNOWNS) as u64;
                                    unknowns.truncate(MAX_UNKNOWNS);
                                }
                            }
                            Verdict::Affected { basis } => {
                                let kev_count = count_kev();
                                let priority = rank(kev_count != 0, reach, rec.severity, basis);
                                findings.push(Candidate {
                                    package: &row.name,
                                    source,
                                    installed: text,
                                    rec,
                                    kev_count,
                                    detail: Affected { reach, priority, basis },
                                });
                                if findings.len() >= MAX_FINDINGS.saturating_mul(2) {
                                    sort_findings(&mut findings);
                                    coverage.findings_truncated += (findings.len() - MAX_FINDINGS) as u64;
                                    findings.truncate(MAX_FINDINGS);
                                }
                            }
                        }
                    }
                }
                if any_unparseable {
                    coverage.rows_unparseable_version += 1;
                } else if !any_record {
                    coverage.rows_without_record += 1;
                } else if any_unknown {
                    coverage.rows_undetermined += 1;
                } else {
                    coverage.rows_compared += 1;
                }
            }
            let mut unlisted = HashSet::new();
            for k in &kevs {
                unlisted.extend(k.catalog.cves().filter(|c| !v.set.knows_cve(c)));
            }
            coverage.kev_cves_without_advisory = unlisted.len() as u64;
        }
        sort_findings(&mut findings);
        sort_unknowns(&mut unknowns);
        coverage.findings_truncated += findings.len().saturating_sub(MAX_FINDINGS) as u64;
        coverage.unknowns_truncated += unknowns.len().saturating_sub(MAX_UNKNOWNS) as u64;
        let freshness = view.as_ref().map_or(Freshness::Stale, |v| v.freshness);
        InventoryReport {
            device_id: inv.header.device_id.clone(),
            census_id: inv.header.census_id.clone(),
            ecosystem: eco,
            release: inv.header.release.clone(),
            image_digest: inv.header.image_digest.clone(),
            advisory: view.map(|v| v.feed),
            findings: findings.into_iter().take(MAX_FINDINGS).map(|c| c.finish(&kevs, freshness)).collect(),
            unknowns: unknowns.into_iter().take(MAX_UNKNOWNS).map(|c| c.finish()).collect(),
            coverage,
            authority: Authority::None,
        }
    }
}

fn sort_findings(f: &mut [Candidate<'_, Affected>]) {
    f.sort_by(|a, b| {
        b.detail.priority
            .cmp(&a.detail.priority)
            .then(b.kev_count.cmp(&a.kev_count))
            .then(b.detail.reach.cmp(&a.detail.reach))
            .then_with(|| a.tie_break(b))
    });
}

fn sort_unknowns(u: &mut [Candidate<'_, UnknownReason>]) {
    u.sort_by(|a, b| (b.kev_count != 0).cmp(&(a.kev_count != 0)).then_with(|| a.tie_break(b)));
}
