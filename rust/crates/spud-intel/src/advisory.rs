//! Offline vendor advisory snapshot (`spudguard.advisory.v1`).
//!
//! A deliberately small, owner-curated shape: one distro release per snapshot, one
//! record per (advisory, package). Real Debian/Ubuntu/OSV adapters are a later,
//! REA-gated step that must *produce* this shape; they are not built here.
//!
//! ```json
//! {"schema":"spudguard.advisory.v1","ecosystem":"deb","release":"debian-12","records":[
//!  {"id":"ADV-1","cves":["CVE-2099-0001"],"package":"examplepkg","status":"fixed",
//!   "fixed":"1:2.3-4+deb12u1","introduced":"1:2.0-1","severity":"high"}]}
//! ```
//!
//! The comparison is only as good as the statement behind it. By default `fixed` and `introduced`
//! are **distro** versions, as the vendor publishes them for `release`. A record taken from an
//! upstream project says `"range":"upstream"`: distro packages carry backported fixes under old
//! upstream numbers, so such a range decides nothing about them and every match is unknown.
//!
//! Statuses: `fixed` (affected below `fixed`), `open` (affected, no fix yet), and
//! `not_affected` (the vendor says this release is not affected). Absence of a record
//! is *unknown*, never "safe".

use crate::error::{IntelError, Result, codes};
use crate::kev::normalize_cve;
use crate::limits::*;
use crate::text::is_token;
use crate::version::{Ecosystem, Version};
use serde::Deserialize;
use spud_proto::strict::Limits;
use std::collections::{BTreeSet, HashMap, HashSet};

/// Advisory schema string.
pub const ADVISORY_SCHEMA: &str = "spudguard.advisory.v1";

/// Vendor severity.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, serde::Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Severity {
    /// Low.
    Low,
    /// Medium.
    Medium,
    /// High.
    High,
    /// Critical.
    Critical,
}

/// What the vendor says about this release.
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AdvisoryStatus {
    /// Fixed in `fixed`.
    Fixed,
    /// Affected and unfixed.
    Open,
    /// Not affected.
    NotAffected,
}

/// Whose version numbers a record's bounds are.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, serde::Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RangeScheme {
    /// The distro's own package versions for the snapshot's release.
    #[default]
    Distro,
    /// The upstream project's release numbers: never comparable with a distro package.
    Upstream,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawSet {
    schema: String,
    ecosystem: Ecosystem,
    release: String,
    records: Vec<RawRecord>,
}

#[derive(Deserialize, PartialEq, Eq, Clone)]
#[serde(deny_unknown_fields)]
struct RawRecord {
    id: String,
    cves: Vec<String>,
    package: String,
    status: AdvisoryStatus,
    #[serde(default)]
    fixed: Option<String>,
    #[serde(default)]
    introduced: Option<String>,
    #[serde(default)]
    range: RangeScheme,
    #[serde(default)]
    severity: Option<Severity>,
}

/// One validated advisory record.
#[derive(Clone, Debug)]
pub struct AdvisoryRecord {
    /// Advisory id (token).
    pub id: String,
    /// CVE ids (normalised, sorted, unique).
    pub cves: Vec<String>,
    /// Source package name the record is keyed by.
    pub package: String,
    /// Vendor statement.
    pub status: AdvisoryStatus,
    /// Whose versions the bounds are. `fixed` and `introduced` are set only for
    /// [`RangeScheme::Distro`], so an upstream number cannot be compared by mistake.
    pub range: RangeScheme,
    /// Fixed version (status `fixed`).
    pub fixed: Option<Version>,
    /// Fixed version text.
    pub fixed_text: Option<String>,
    /// First affected version, if bounded below.
    pub introduced: Option<Version>,
    /// Vendor severity.
    pub severity: Option<Severity>,
}

/// A parsed advisory snapshot for one ecosystem and release.
#[derive(Clone, Debug)]
pub struct AdvisorySet {
    /// Ecosystem all versions belong to.
    pub ecosystem: Ecosystem,
    /// Release label (for example `debian-12`).
    pub release: String,
    by_package: HashMap<String, Vec<AdvisoryRecord>>,
    cves: HashSet<String>,
    /// Record objects in the body.
    pub records: u64,
    /// Identical repeated records dropped.
    pub duplicates: u64,
}

impl AdvisorySet {
    /// Parse an advisory body.
    pub fn parse(data: &[u8], max_bytes: u64, max_records: u64) -> Result<Self> {
        let cap = usize::try_from(max_records).unwrap_or(usize::MAX).clamp(64, MAX_RECORDS as usize);
        let limits = Limits {
            max_bytes: usize::try_from(max_bytes).unwrap_or(usize::MAX).min(MAX_BODY_BYTES as usize),
            max_depth: 6,
            max_string_bytes: 256,
            max_container_items: cap,
            max_total_values: cap.saturating_mul(12 + MAX_CVES_PER_RECORD).saturating_add(64),
            allow_floats: false,
        };
        let raw: RawSet = spud_proto::from_slice(data, &limits)?;
        if raw.schema != ADVISORY_SCHEMA {
            return Err(IntelError::rejected(codes::ADVISORY_SCHEMA));
        }
        if !is_token(&raw.release, MAX_TOKEN_BYTES) {
            return Err(IntelError::rejected(codes::BAD_ENTRY));
        }
        if raw.records.len() as u64 > max_records {
            return Err(IntelError::rejected(codes::TOO_MANY_RECORDS));
        }
        let mut by_package: HashMap<String, Vec<AdvisoryRecord>> = HashMap::new();
        let mut cves: HashSet<String> = HashSet::new();
        let mut seen: HashMap<(String, String), RawRecord> = HashMap::new();
        let mut duplicates = 0u64;
        for rec in &raw.records {
            let key = (rec.id.clone(), rec.package.clone());
            if let Some(prev) = seen.get(&key) {
                if prev == rec {
                    duplicates += 1;
                    continue;
                }
                return Err(IntelError::rejected(codes::CONFLICTING_DUPLICATE));
            }
            let valid = validate(rec, raw.ecosystem)?;
            cves.extend(valid.cves.iter().cloned());
            let list = by_package.entry(valid.package.clone()).or_default();
            if list.len() >= MAX_RECORDS_PER_PACKAGE {
                return Err(IntelError::rejected(codes::TOO_MANY_RECORDS));
            }
            list.push(valid);
            seen.insert(key, rec.clone());
        }
        Ok(AdvisorySet {
            ecosystem: raw.ecosystem,
            release: raw.release,
            by_package,
            cves,
            records: raw.records.len() as u64,
            duplicates,
        })
    }

    /// Records for a source or binary package name.
    pub fn for_package(&self, name: &str) -> &[AdvisoryRecord] {
        self.by_package.get(name).map_or(&[], Vec::as_slice)
    }

    /// Whether any record mentions this CVE.
    pub fn knows_cve(&self, cve: &str) -> bool {
        self.cves.contains(cve)
    }

    /// Every CVE id mentioned.
    pub fn cves(&self) -> impl Iterator<Item = &String> {
        self.cves.iter()
    }

    /// Number of packages with records.
    pub fn package_count(&self) -> usize {
        self.by_package.len()
    }

    /// Approximate resident size, for the central state budget.
    pub fn approx_bytes(&self) -> usize {
        let recs: usize = self
            .by_package
            .iter()
            .map(|(k, v)| {
                k.len()
                    + v.iter()
                        .map(|r| {
                            std::mem::size_of::<AdvisoryRecord>()
                                + r.id.len()
                                + r.package.len()
                                + r.cves.iter().map(|c| c.len() + 24).sum::<usize>()
                                + r.fixed.as_ref().map_or(0, Version::approx_bytes)
                                + r.introduced.as_ref().map_or(0, Version::approx_bytes)
                                + r.fixed_text.as_ref().map_or(0, String::len)
                        })
                        .sum::<usize>()
                    + 64
            })
            .sum();
        recs + self.cves.iter().map(|c| c.len() + 32).sum::<usize>() + 128
    }
}

fn validate(rec: &RawRecord, eco: Ecosystem) -> Result<AdvisoryRecord> {
    if !is_token(&rec.id, MAX_TOKEN_BYTES) || !is_token(&rec.package, MAX_TEXT_BYTES) {
        return Err(IntelError::rejected(codes::BAD_ENTRY));
    }
    if rec.cves.len() > MAX_CVES_PER_RECORD {
        return Err(IntelError::rejected(codes::BAD_ENTRY));
    }
    let mut cves = BTreeSet::new();
    for c in &rec.cves {
        cves.insert(normalize_cve(c).ok_or(IntelError::rejected(codes::BAD_CVE_ID))?);
    }
    let parse = |t: &str| match rec.range {
        RangeScheme::Distro => Version::parse(eco, t).map(Some).map_err(|_| IntelError::rejected(codes::BAD_VERSION)),
        RangeScheme::Upstream if is_token(t, MAX_VERSION_BYTES) => Ok(None),
        RangeScheme::Upstream => Err(IntelError::rejected(codes::BAD_VERSION)),
    };
    let (fixed, fixed_text) = match (rec.status, rec.fixed.as_deref()) {
        (AdvisoryStatus::Fixed, Some(t)) => (parse(t)?, Some(t.to_owned())),
        (AdvisoryStatus::Fixed, None) => return Err(IntelError::rejected(codes::BAD_ENTRY)),
        (_, Some(_)) => return Err(IntelError::rejected(codes::BAD_ENTRY)),
        (_, None) => (None, None),
    };
    let introduced = match rec.introduced.as_deref() {
        Some(_) if rec.status == AdvisoryStatus::NotAffected => return Err(IntelError::rejected(codes::BAD_ENTRY)),
        // OSV's "0" means every version: no lower bound, not an exact one.
        Some("0") | None => None,
        Some(t) => parse(t)?,
    };
    // An empty range would silently match nothing.
    if let (Some(f), Some(i)) = (&fixed, &introduced)
        && i.compare(f) != Some(std::cmp::Ordering::Less)
    {
        return Err(IntelError::rejected(codes::BAD_ENTRY));
    }
    Ok(AdvisoryRecord {
        id: rec.id.clone(),
        cves: cves.into_iter().collect(),
        package: rec.package.clone(),
        status: rec.status,
        range: rec.range,
        fixed,
        fixed_text,
        introduced,
        severity: rec.severity,
    })
}

#[cfg(test)]
pub(crate) mod fixtures {
    /// One advisory record as JSON text.
    pub fn record(id: &str, cves: &[&str], pkg: &str, status: &str, fixed: Option<&str>, sev: Option<&str>) -> String {
        let cves = cves.iter().map(|c| format!("\"{c}\"")).collect::<Vec<_>>().join(",");
        let fixed = fixed.map_or(String::new(), |f| format!(",\"fixed\":\"{f}\""));
        let sev = sev.map_or(String::new(), |s| format!(",\"severity\":\"{s}\""));
        format!("{{\"id\":\"{id}\",\"cves\":[{cves}],\"package\":\"{pkg}\",\"status\":\"{status}\"{fixed}{sev}}}")
    }

    /// A whole snapshot.
    pub fn set(eco: &str, release: &str, records: &[String]) -> String {
        format!(
            "{{\"schema\":\"spudguard.advisory.v1\",\"ecosystem\":\"{eco}\",\"release\":\"{release}\",\"records\":[{}]}}",
            records.join(",")
        )
    }
}

#[cfg(test)]
mod tests {
    use super::fixtures::*;
    use super::*;
    use proptest::prelude::*;

    const MAX: u64 = 4 * 1024 * 1024;

    fn parse(s: &str) -> Result<AdvisorySet> {
        AdvisorySet::parse(s.as_bytes(), MAX, 1_000)
    }

    #[test]
    fn test_parses_records_and_indexes_by_package() {
        let body = set(
            "deb",
            "debian-12",
            &[
                record("A1", &["CVE-2099-0001", "cve-2099-0001", "CVE-2099-0002"], "foo", "fixed", Some("1:2.3-4+deb12u1"), Some("high")),
                record("A2", &["CVE-2099-0003"], "bar", "open", None, None),
                record("A3", &["CVE-2099-0004"], "baz", "not_affected", None, None),
            ],
        );
        let s = parse(&body).unwrap();
        assert_eq!((s.records, s.package_count(), s.ecosystem), (3, 3, Ecosystem::Deb));
        let foo = s.for_package("foo");
        assert_eq!(foo.len(), 1);
        assert_eq!(foo[0].cves, vec!["CVE-2099-0001", "CVE-2099-0002"], "aliases deduplicated and normalised");
        assert_eq!(foo[0].severity, Some(Severity::High));
        assert!(s.knows_cve("CVE-2099-0004"));
        assert!(!s.knows_cve("CVE-2099-0005"));
        assert!(s.for_package("nothing").is_empty());
    }

    #[test]
    fn test_rejects_inconsistent_records() {
        let r = |status, fixed| record("A1", &["CVE-2099-0001"], "foo", status, fixed, None);
        for (rec, code) in [
            (r("fixed", None), "bad_entry"),
            (r("open", Some("1.0-1")), "bad_entry"),
            (r("fixed", Some("not a version")), "bad_version"),
            (r("fixed", Some("")), "bad_version"),
            (record("A1", &["CVE-1"], "foo", "open", None, None), "bad_cve_id"),
            (record("bad id", &["CVE-2099-0001"], "foo", "open", None, None), "bad_entry"),
            (record("A1", &["CVE-2099-0001"], "foo", "unknown", None, None), "invalid_schema"),
        ] {
            assert_eq!(parse(&set("deb", "d", std::slice::from_ref(&rec))).unwrap_err().code(), code, "{rec}");
        }
        assert_eq!(parse(&set("deb", "bad release!", &[])).unwrap_err().code(), "bad_entry");
        let wrong_schema = set("deb", "d", &[]).replace("advisory.v1", "advisory.v2");
        assert_eq!(parse(&wrong_schema).unwrap_err().code(), "advisory_schema");
        assert!(parse(&set("apk", "d", &[])).is_err(), "unsupported ecosystem is refused");
        let extra = set("deb", "d", &[]).replacen('{', "{\"token\":\"x\",", 1);
        assert!(parse(&extra).is_err(), "unknown fields are refused");
        let too_many = record("A", &(0..17).map(|_| "CVE-2099-0001").collect::<Vec<_>>(), "foo", "open", None, None);
        assert_eq!(parse(&set("deb", "d", &[too_many])).unwrap_err().code(), "bad_entry");
    }

    /// `introduced` at or past `fixed` is a range nothing falls in: it would read as "not affected".
    #[test]
    fn test_empty_range_is_refused() {
        let rec = |intro: &str| {
            format!(r#"{{"id":"A1","cves":[],"package":"foo","status":"fixed","fixed":"1:2.0-1","introduced":"{intro}"}}"#)
        };
        for intro in ["1:2.0-1", "1:2.0-2", "2:0.1-1"] {
            assert_eq!(parse(&set("deb", "d", &[rec(intro)])).unwrap_err().code(), "bad_entry", "{intro}");
        }
        assert!(parse(&set("deb", "d", &[rec("1:1.0-1")])).unwrap().for_package("foo")[0].introduced.is_some());
        assert!(parse(&set("deb", "d", &[rec("0")])).unwrap().for_package("foo")[0].introduced.is_none());
    }

    #[test]
    fn test_upstream_range_is_never_kept_comparable() {
        let rec = |bound: &str, range: &str| {
            format!(r#"{{"id":"A1","cves":[],"package":"foo","status":"fixed","fixed":"{bound}","introduced":"{bound}","range":"{range}"}}"#)
        };
        let s = parse(&set("deb", "d", &[rec("v9.8.0", "upstream")])).unwrap();
        let r = &s.for_package("foo")[0];
        assert_eq!((r.range, r.fixed_text.as_deref()), (RangeScheme::Upstream, Some("v9.8.0")));
        assert!(r.fixed.is_none() && r.introduced.is_none());
        for bad in ["< 9.8.0", "<9.8.0", "", "9.8\\u0000"] {
            for range in ["upstream", "distro"] {
                assert_eq!(parse(&set("deb", "d", &[rec(bad, range)])).unwrap_err().code(), "bad_version", "{bad:?} {range}");
            }
        }
        assert_eq!(parse(&set("deb", "d", &[rec("9.8.0", "semver")])).unwrap_err().code(), "invalid_schema");
        // The same record under two schemes is a conflict, not a duplicate.
        let (a, b) = (record("A", &[], "foo", "open", None, None), record("A", &[], "foo", "open", None, None));
        let b = b.replacen('{', "{\"range\":\"upstream\",", 1);
        assert_eq!(parse(&set("deb", "d", &[a, b])).unwrap_err().code(), "conflicting_duplicate");
    }

    #[test]
    fn test_version_text_validated_in_its_own_ecosystem() {
        // A deb-only epoch/revision shape is accepted for deb, an rpm-invalid string is refused for rpm.
        let rec = record("A1", &["CVE-2099-0001"], "foo", "fixed", Some("1:2.0-1"), None);
        assert!(parse(&set("deb", "d", std::slice::from_ref(&rec))).is_ok());
        assert!(parse(&set("rpm", "r", &[rec])).is_ok());
        let bad_rpm = record("A1", &["CVE-2099-0001"], "foo", "fixed", Some("2.0 -1"), None);
        assert_eq!(parse(&set("rpm", "r", &[bad_rpm])).unwrap_err().code(), "bad_version");
    }

    #[test]
    fn test_duplicates_counted_and_conflicts_refused() {
        let a = record("A1", &["CVE-2099-0001"], "foo", "open", None, None);
        let s = parse(&set("deb", "d", &[a.clone(), a.clone()])).unwrap();
        assert_eq!((s.records, s.duplicates, s.for_package("foo").len()), (2, 1, 1));
        let b = record("A1", &["CVE-2099-0001"], "foo", "open", None, Some("low"));
        assert_eq!(parse(&set("deb", "d", &[a, b])).unwrap_err().code(), "conflicting_duplicate");
    }

    #[test]
    fn test_record_bound_and_truncation() {
        let recs: Vec<String> = (0..70).map(|i| record(&format!("A{i}"), &["CVE-2099-0001"], "foo", "open", None, None)).collect();
        let body = set("deb", "d", &recs);
        assert_eq!(AdvisorySet::parse(body.as_bytes(), MAX, 64).unwrap_err().code(), "json_budget");
        let small = set("deb", "d", &recs[..20]);
        assert_eq!(AdvisorySet::parse(small.as_bytes(), MAX, 10).unwrap_err().code(), "too_many_records");
        for cut in [1, body.len() / 2, body.len() - 1] {
            assert!(parse(body.get(..cut).unwrap()).is_err());
        }
        assert_eq!(AdvisorySet::parse(body.as_bytes(), 50, 100).unwrap_err().code(), "json_too_large");
    }

    #[test]
    fn test_per_package_record_cap() {
        let recs: Vec<String> = (0..=MAX_RECORDS_PER_PACKAGE)
            .map(|i| record(&format!("A{i}"), &["CVE-2099-0001"], "foo", "open", None, None))
            .collect();
        let body = set("deb", "d", &recs);
        assert_eq!(AdvisorySet::parse(body.as_bytes(), MAX, 1_000).unwrap_err().code(), "too_many_records");
        let ok = set("deb", "d", &recs[..MAX_RECORDS_PER_PACKAGE]);
        assert_eq!(AdvisorySet::parse(ok.as_bytes(), MAX, 1_000).unwrap().for_package("foo").len(), MAX_RECORDS_PER_PACKAGE);
    }

    proptest! {
        #[test]
        fn prop_parse_never_panics(data in proptest::collection::vec(any::<u8>(), 0..2048)) {
            let _ = AdvisorySet::parse(&data, MAX, 100);
        }

        #[test]
        fn prop_valid_generated_sets_parse(n in 0usize..30, fixed in "[0-9]{1,2}\\.[0-9]{1,2}-[0-9]{1,2}") {
            let recs: Vec<String> = (0..n)
                .map(|i| record(&format!("A{i}"), &["CVE-2099-0001"], &format!("pkg{i}"), "fixed", Some(&fixed), None))
                .collect();
            let s = parse(&set("deb", "d", &recs)).unwrap();
            prop_assert_eq!(s.package_count(), n);
        }
    }
}
