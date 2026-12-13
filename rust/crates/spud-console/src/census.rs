//! Reads the detection-rule census (`spudguard.detect.census.v1`) written by
//! `spud-detect`. The console does not depend on that crate: it parses the
//! file's JSON with the strict parser and keeps only counts and a few bounded
//! limitation lines.
//!
//! "Implemented" means written and tested against local fixtures. It does not
//! mean switched on, seen firing, or proven on real traffic, and the page says so.

use std::io::Read;
use std::path::PathBuf;

use serde_json::Value as Json;

use crate::jsonview::strict_parse;
use crate::sources::{CoverageCounts, CoverageReport, CoverageSource, Reading, Why};
use crate::validate::clean_text;

/// Census schema string.
pub const CENSUS_SCHEMA: &str = "spudguard.detect.census.v1";
/// File size ceiling.
pub const MAX_CENSUS_BYTES: usize = 2 * 1024 * 1024;
/// Rule-list ceiling.
pub const MAX_CENSUS_ENTRIES: usize = 8192;
/// Limitation lines kept.
pub const MAX_LIMITATIONS: usize = 16;
/// Characters kept per limitation line.
pub const MAX_LIMITATION_CHARS: usize = 400;

/// Fixed refusal code. No input text is retained.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
#[error("{code}")]
pub struct CensusError {
    code: &'static str,
}

impl CensusError {
    /// Stable code.
    pub const fn code(&self) -> &'static str {
        self.code
    }
}

const BAD_FORMAT: CensusError = CensusError { code: "census_format" };
const BAD_SCHEMA: CensusError = CensusError { code: "census_schema" };
const TOO_BIG: CensusError = CensusError { code: "census_bound" };

/// Parse census JSON bytes (already size-bounded by the caller).
pub fn parse_census(raw: &[u8]) -> Result<CoverageReport, CensusError> {
    if raw.len() > MAX_CENSUS_BYTES {
        return Err(TOO_BIG);
    }
    let doc = strict_parse(raw, MAX_CENSUS_BYTES).ok_or(BAD_FORMAT)?;
    census_from_json(&doc)
}

/// Reduce a parsed census.
pub fn census_from_json(doc: &Json) -> Result<CoverageReport, CensusError> {
    let root = doc.as_object().ok_or(BAD_FORMAT)?;
    if root.get("schema").and_then(Json::as_str) != Some(CENSUS_SCHEMA) {
        return Err(BAD_SCHEMA);
    }
    let entries = root.get("entries").and_then(Json::as_array).ok_or(BAD_FORMAT)?;
    if entries.len() > MAX_CENSUS_ENTRIES {
        return Err(TOO_BIG);
    }
    let mut counts = CoverageCounts::default();
    for entry in entries {
        let status = entry.get("status").and_then(Json::as_str);
        match status {
            Some("implemented") => counts.implemented += 1,
            Some("adapter_signature" | "adapter") => counts.adapter += 1,
            Some("blocked") => counts.blocked += 1,
            Some("not-yet" | "not_yet") => counts.not_yet += 1,
            _ => counts.other += 1,
        }
    }
    let limitations = root
        .get("limitations")
        .and_then(Json::as_array)
        .map(|lines| {
            lines
                .iter()
                .filter_map(Json::as_str)
                .take(MAX_LIMITATIONS)
                .map(|line| clean_text(line, MAX_LIMITATION_CHARS))
                .collect()
        })
        .unwrap_or_default();
    // The file carries its own totals. If they disagree with the rule list the
    // page says so, and uses the list.
    let summary_mismatch = match root.get("totals").and_then(Json::as_object) {
        None => true,
        Some(t) => {
            let get = |k: &str| t.get(k).and_then(Json::as_u64);
            get("implemented") != Some(counts.implemented)
                || get("adapter_signature") != Some(counts.adapter)
                || get("blocked") != Some(counts.blocked)
                || get("not-yet") != Some(counts.not_yet)
        }
    };
    let source_sha256 = root
        .get("source_sha256")
        .and_then(Json::as_str)
        .filter(|s| crate::validate::is_sha256_hex(s))
        .unwrap_or("")
        .to_owned();
    Ok(CoverageReport { counts, summary_mismatch, limitations, source_sha256 })
}

/// Reads the census from a file path chosen by the operator at startup.
#[derive(Clone, Debug)]
pub struct CensusFile {
    path: PathBuf,
}

impl CensusFile {
    /// Census at `path`. Not read until asked.
    pub fn new(path: PathBuf) -> Self {
        CensusFile { path }
    }
}

impl CoverageSource for CensusFile {
    fn coverage(&self) -> Reading<CoverageReport> {
        // A plain bounded read of a regular, non-database file.
        let Ok(file) = spud_store::fs::open_regular_reader(&self.path) else { return Reading::Unavailable(Why::ReadFailed) };
        let mut raw = Vec::new();
        if file.take(MAX_CENSUS_BYTES as u64 + 1).read_to_end(&mut raw).is_err() {
            return Reading::Unavailable(Why::ReadFailed);
        }
        match parse_census(&raw) {
            Ok(report) => Reading::Available(report),
            Err(_) => Reading::Unavailable(Why::ReadFailed),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn doc(entries: Json, totals: Json) -> Json {
        json!({"schema": CENSUS_SCHEMA, "source_sha256": "a".repeat(64), "limitations": ["Not proof."],
               "entries": entries, "totals": totals})
    }

    #[test]
    fn counts_come_from_the_rule_list() {
        let entries = json!([
            {"id": "1", "status": "implemented"}, {"id": "2", "status": "implemented"},
            {"id": "3", "status": "not-yet"}, {"id": "4", "status": "adapter_signature"},
            {"id": "5", "status": "blocked"}, {"id": "6", "status": "surprise"},
        ]);
        let totals = json!({"implemented": 2, "not-yet": 1, "adapter_signature": 1, "blocked": 1});
        let r = census_from_json(&doc(entries, totals)).unwrap();
        assert_eq!(
            r.counts,
            CoverageCounts { implemented: 2, adapter: 1, blocked: 1, not_yet: 1, other: 1 }
        );
        assert_eq!(r.counts.total(), 6);
        assert!(!r.summary_mismatch);
        assert_eq!(r.limitations, vec!["Not proof.".to_owned()]);
    }

    #[test]
    fn summary_disagreement_is_flagged_not_trusted() {
        let entries = json!([{"id": "1", "status": "implemented"}]);
        let r = census_from_json(&doc(entries.clone(), json!({"implemented": 99}))).unwrap();
        assert_eq!(r.counts.implemented, 1);
        assert!(r.summary_mismatch);
        let mut no_totals = doc(entries, json!(null));
        no_totals.as_object_mut().unwrap().remove("totals");
        assert!(census_from_json(&no_totals).unwrap().summary_mismatch);
    }

    #[test]
    fn refuses_wrong_schema_shape_duplicates_and_size() {
        assert_eq!(parse_census(b"[]").unwrap_err().code(), "census_format");
        assert_eq!(parse_census(br#"{"schema":"x","entries":[]}"#).unwrap_err().code(), "census_schema");
        let dup = format!(r#"{{"schema":"{CENSUS_SCHEMA}","schema":"{CENSUS_SCHEMA}","entries":[]}}"#);
        assert_eq!(parse_census(dup.as_bytes()).unwrap_err().code(), "census_format");
        assert_eq!(parse_census(&vec![b' '; MAX_CENSUS_BYTES + 1]).unwrap_err().code(), "census_bound");
        let many = json!((0..=MAX_CENSUS_ENTRIES).map(|_| json!({"status": "implemented"})).collect::<Vec<_>>());
        assert_eq!(census_from_json(&doc(many, json!({}))).unwrap_err().code(), "census_bound");
    }

    #[test]
    fn limitations_are_bounded_and_cleaned() {
        let long = "x".repeat(MAX_LIMITATION_CHARS * 2);
        let lines: Vec<String> = (0..40).map(|i| format!("line {i}\u{1b}[31m {long}")).collect();
        let mut d = doc(json!([]), json!({}));
        d["limitations"] = json!(lines);
        let r = census_from_json(&d).unwrap();
        assert_eq!(r.limitations.len(), MAX_LIMITATIONS);
        assert!(r.limitations.iter().all(|l| l.chars().count() <= MAX_LIMITATION_CHARS && !l.contains('\u{1b}')));
    }

    #[test]
    fn missing_or_unreadable_file_is_unavailable_not_empty() {
        let missing = CensusFile::new(PathBuf::from("/nonexistent-dir-for-test/census.json"));
        assert_eq!(missing.coverage(), Reading::Unavailable(Why::ReadFailed));
    }

    /// Reads the real census next to this crate if it exists (skipped otherwise).
    #[test]
    fn real_census_parses_when_present() {
        let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../spud-detect/census.json");
        let Ok(raw) = std::fs::read(&path) else {
            eprintln!("real census not readable here; skipped");
            return;
        };
        let r = parse_census(&raw).unwrap();
        eprintln!("real census: {:?} mismatch={}", r.counts, r.summary_mismatch);
        assert!(r.counts.total() > 0);
        assert_eq!(r.counts.total(), r.counts.implemented + r.counts.adapter + r.counts.blocked + r.counts.not_yet);
    }
}
