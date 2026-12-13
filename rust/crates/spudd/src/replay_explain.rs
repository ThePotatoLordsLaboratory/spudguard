//! Opt-in offline derived explanations for an existing [`crate::shadow::Report`].
//! Reads inputs read-only via [`spud_store::fs::open_regular_reader`], writes a separate private
//! sidecar in a new exclusively created directory, and never alters originals or parity results.
use crate::{Error, Result};
use serde::{Deserialize, Serialize};
use spud_proto::{Value, strict::Limits};
use std::{
    collections::BTreeMap,
    fs,
    io::{Read, Write},
    os::unix::fs::{DirBuilderExt, MetadataExt},
    path::{Component, Path, PathBuf},
};
pub const SCHEMA: &str = "spudguard.replay-explanations.v1";
pub const REPORT_SCHEMA: &str = "spudguard.shadow.v1";
pub const ANNOTATIONS_SCHEMA: &str = "spudguard.replay-annotations.v1";
pub const SIDECAR_FILE: &str = "explanations.json";
pub const MARKER_FILE: &str = "REPLAY-EXPLAIN-ONLY";
const MARKER_BYTES: &[u8] = b"spudguard.replay-explain.v1\noffline-derived-sidecar-only\n";
pub const PROVENANCE_DERIVED: &str = "derived";
pub const RULE_UNKNOWN: &str = "unknown";
pub const RULE_OPERATOR_UNVERIFIED: &str = "operator_annotation_unverified";
pub const STATUS_UNRESOLVED: &str = "unresolved";
pub const STATUS_ANNOTATED_UNVERIFIED: &str = "annotated_unverified";
pub const MAX_REPORT_BYTES: usize = 4 * 1024 * 1024;
pub const MAX_ANNOTATIONS_BYTES: usize = 512 * 1024;
pub const MAX_DIFFERENCES: usize = 10_000;
pub const MAX_EXPLANATION_CHARS: usize = 512;
const ANNOTATION_LIMITS: Limits = Limits::with_max_bytes(MAX_ANNOTATIONS_BYTES).max_depth(16).no_floats();
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct ExplanationCounts {
    pub total_differences: usize,
    /// Always equals `total_differences`: operator annotations never resolve or waive parity diffs.
    pub unresolved_differences: usize,
    pub unknown_differences: usize,
    /// Additional context only; never validated causes or accepted parity.
    pub annotated_unverified_differences: usize,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct DifferenceExplanation {
    pub difference_index: usize,
    pub difference_sha256: String,
    pub source_digest: String,
    pub field: String,
    pub provenance: &'static str,
    pub rule_id: &'static str,
    pub status: &'static str,
    pub explanation: Option<String>,
    pub evidence_sha256: Option<String>,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct ExplanationSidecar {
    pub schema: &'static str,
    pub source_report_schema: &'static str,
    pub source_report_sha256: String,
    pub annotations_sha256: Option<String>,
    pub parity_checked: bool,
    pub comparison_status: &'static str,
    /// Status is a projection of supplied fields, not a fresh or authenticated comparison.
    pub comparison_status_provenance: &'static str,
    pub comparison_executed: bool,
    pub source_authenticated: bool,
    pub execution: &'static str,
    pub raw_differences_unchanged: bool,
    pub counts: ExplanationCounts,
    pub explanations: Vec<DifferenceExplanation>,
}
impl ExplanationSidecar {
    /// Static status and counts line safe for stdout; never echoes paths, values or explanations.
    pub fn status_line(&self) -> String {
        format!(
            "spudd: replay_explain_written comparison_executed=false source_authenticated=false comparison_status={} parity_checked={} differences={} unresolved={} annotated_unverified={} unknown={} annotations_loaded={}",
            self.comparison_status, self.parity_checked, self.counts.total_differences,
            self.counts.unresolved_differences, self.counts.annotated_unverified_differences,
            self.counts.unknown_differences, self.annotations_sha256.is_some(),
        )
    }
}
/// Canonical SHA-256 digest of one `shadow::Difference` value used to bind annotation selectors.
pub fn difference_digest(diff: &crate::shadow::Difference) -> Result<String> {
    Ok(spud_proto::digest::digest(diff).map_err(|_| Error::new("replay_explain_encode"))?.as_str().to_owned())
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct AnnotationDoc {
    schema: String,
    source_report_sha256: String,
    annotations: Vec<AnnotationEntry>,
}
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct AnnotationEntry {
    difference_index: usize,
    difference_sha256: String,
    explanation: String,
    #[serde(default)]
    evidence_sha256: Option<String>,
}
struct ParsedDiff {
    index: usize,
    difference_sha256: String,
    source_digest: String,
    field: String,
}
type ValidAnnotations = BTreeMap<usize, (String, Option<String>)>;

/// Build and write a separate derived explanation sidecar into the new private `output` directory.
pub fn run(report: &Path, annotations: Option<&Path>, output: &Path) -> Result<ExplanationSidecar> {
    let (parent, resolved_output) = prepare_output_path(output)?;
    let report_bytes = read_bounded_regular(report, MAX_REPORT_BYTES)?;
    let (source_report_sha256, parity_checked, differences) = parse_report(&report_bytes)?;
    let (annotations_sha256, mut by_index) = match annotations {
        Some(path) => {
            let ann_bytes = read_bounded_regular(path, MAX_ANNOTATIONS_BYTES)?;
            let (digest, map) = parse_annotations(&ann_bytes, &source_report_sha256, parity_checked, &differences)?;
            (Some(digest), map)
        }
        None => (None, BTreeMap::new()),
    };
    let mut explanations = Vec::with_capacity(differences.len());
    let mut annotated_unverified = 0usize;
    for diff in differences {
        let (rule_id, status, explanation, evidence_sha256) = match by_index.remove(&diff.index) {
            Some((text, ev)) => {
                annotated_unverified += 1;
                (RULE_OPERATOR_UNVERIFIED, STATUS_ANNOTATED_UNVERIFIED, Some(text), ev)
            }
            None => (RULE_UNKNOWN, STATUS_UNRESOLVED, None, None),
        };
        explanations.push(DifferenceExplanation {
            difference_index: diff.index,
            difference_sha256: diff.difference_sha256,
            source_digest: diff.source_digest,
            field: diff.field,
            provenance: PROVENANCE_DERIVED,
            rule_id,
            status,
            explanation,
            evidence_sha256,
        });
    }
    if !by_index.is_empty() { return Err(Error::new("replay_explain_orphan_selector")); }
    let total = explanations.len();
    let comparison_status = if !parity_checked { "not_checked" } else if total == 0 { "checked_no_differences" } else { "checked_with_differences" };
    let sidecar = ExplanationSidecar {
        schema: SCHEMA,
        source_report_schema: REPORT_SCHEMA,
        source_report_sha256,
        annotations_sha256,
        parity_checked,
        comparison_status,
        comparison_status_provenance: "source_report_assertion",
        comparison_executed: false,
        source_authenticated: false,
        execution: "none",
        raw_differences_unchanged: true,
        counts: ExplanationCounts {
            total_differences: total,
            unresolved_differences: total,
            unknown_differences: total.saturating_sub(annotated_unverified),
            annotated_unverified_differences: annotated_unverified,
        },
        explanations,
    };
    write_sidecar(&parent, &resolved_output, &sidecar)?;
    Ok(sidecar)
}

fn require_plain_absolute(path: &Path) -> Result<()> {
    if !path.is_absolute() || path.components().any(|c| matches!(c, Component::ParentDir | Component::CurDir)) {
        return Err(Error::new("offline_absolute_path_required"));
    }
    Ok(())
}
fn read_bounded_regular(path: &Path, max_bytes: usize) -> Result<Vec<u8>> {
    require_plain_absolute(path)?;
    let max = max_bytes as u64;
    let mut file = spud_store::fs::open_regular_reader(path)?;
    let meta = file.metadata()?;
    if !meta.is_file() || meta.nlink() != 1 { return Err(Error::new("replay_explain_input_refused")); }
    if meta.len() > max { return Err(Error::new("replay_explain_input_too_large")); }
    let mut bytes = Vec::new();
    Read::by_ref(&mut file).take(max.saturating_add(1)).read_to_end(&mut bytes)?;
    if bytes.len() > max_bytes { return Err(Error::new("replay_explain_input_too_large")); }
    if bytes.starts_with(b"SQLite format 3") { return Err(Error::new("replay_explain_input_refused")); }
    Ok(bytes)
}
fn parse_report(bytes: &[u8]) -> Result<(String, bool, Vec<ParsedDiff>)> {
    let value = spud_proto::strict::parse(bytes, &Limits::IMPORT).map_err(|e| Error::new(e.code()))?;
    let map = value.as_object().ok_or(Error::new("replay_explain_report_invalid"))?;
    if map.get("schema").and_then(Value::as_str) != Some(REPORT_SCHEMA) { return Err(Error::new("replay_explain_report_schema")); }
    let parity_checked = map.get("parity_checked").and_then(Value::as_bool).ok_or(Error::new("replay_explain_report_invalid"))?;
    let raw_diffs = map.get("differences").and_then(Value::as_array).ok_or(Error::new("replay_explain_report_invalid"))?;
    if raw_diffs.len() > MAX_DIFFERENCES { return Err(Error::new("replay_explain_difference_limit")); }
    if !parity_checked && !raw_diffs.is_empty() { return Err(Error::new("replay_explain_report_invalid")); }
    let mut differences = Vec::with_capacity(raw_diffs.len());
    for (index, item) in raw_diffs.iter().enumerate() {
        let obj = item.as_object().ok_or(Error::new("replay_explain_difference_invalid"))?;
        if obj.len() != 4 || !obj.contains_key("rust") || !obj.contains_key("python") {
            return Err(Error::new("replay_explain_difference_invalid"));
        }
        let source_digest = obj.get("source_digest").and_then(Value::as_str).ok_or(Error::new("replay_explain_difference_invalid"))?;
        crate::fixture::valid_hash(source_digest)?;
        let field = obj.get("field").and_then(Value::as_str).ok_or(Error::new("replay_explain_difference_invalid"))?;
        spud_proto::types::text::token(field, 64).map_err(|_| Error::new("replay_explain_difference_invalid"))?;
        differences.push(ParsedDiff {
            index,
            difference_sha256: spud_proto::digest::digest_value(item).as_str().to_owned(),
            source_digest: source_digest.to_owned(),
            field: field.to_owned(),
        });
    }
    Ok((spud_proto::digest::sha256_hex(bytes).as_str().to_owned(), parity_checked, differences))
}
fn parse_annotations(
    bytes: &[u8],
    report_sha256: &str,
    parity_checked: bool,
    differences: &[ParsedDiff],
) -> Result<(String, ValidAnnotations)> {
    let doc: AnnotationDoc = spud_proto::from_slice(bytes, &ANNOTATION_LIMITS).map_err(|e| Error::new(e.code()))?;
    if doc.schema != ANNOTATIONS_SCHEMA { return Err(Error::new("replay_explain_annotations_schema")); }
    crate::fixture::valid_hash(&doc.source_report_sha256)?;
    if doc.source_report_sha256 != report_sha256 { return Err(Error::new("replay_explain_report_digest_mismatch")); }
    if !parity_checked && !doc.annotations.is_empty() { return Err(Error::new("replay_explain_annotations_unchecked_report")); }
    let mut by_index = BTreeMap::new();
    for entry in doc.annotations {
        let Some(diff) = differences.get(entry.difference_index) else { return Err(Error::new("replay_explain_selector_out_of_range")); };
        if by_index.contains_key(&entry.difference_index) { return Err(Error::new("replay_explain_duplicate_selector")); }
        crate::fixture::valid_hash(&entry.difference_sha256)?;
        if entry.difference_sha256 != diff.difference_sha256 { return Err(Error::new("replay_explain_difference_digest_mismatch")); }
        if entry.explanation.trim().is_empty() { return Err(Error::new("replay_explain_explanation_empty")); }
        spud_proto::types::text::label(&entry.explanation, MAX_EXPLANATION_CHARS).map_err(|e| Error::new(e.code()))?;
        if let Some(ref ev) = entry.evidence_sha256 { crate::fixture::valid_hash(ev)?; }
        by_index.insert(entry.difference_index, (entry.explanation, entry.evidence_sha256));
    }
    Ok((spud_proto::digest::sha256_hex(bytes).as_str().to_owned(), by_index))
}
fn prepare_output_path(output: &Path) -> Result<(PathBuf, PathBuf)> {
    require_plain_absolute(output)?;
    let parent = output.parent().ok_or(Error::new("replay_explain_output_parent"))?;
    let name = output.file_name().ok_or(Error::new("replay_explain_output_parent"))?;
    let name_str = name.to_str().ok_or(Error::new("replay_explain_output_name"))?;
    if name_str.is_empty()
        || name_str.starts_with("offline-manager-")
        || name_str.starts_with("shadow-manager-")
        || name_str == "gateway-store"
        || crate::runtime::REPORT_STATE_MARKERS.contains(&name_str)
    {
        return Err(Error::new("replay_explain_output_name"));
    }
    let canonical_parent = crate::runtime::report_parent(parent, "replay_explain_state_dir_refused", "replay_explain_marker_lookup_failed")?;
    let resolved = canonical_parent.join(name);
    match fs::symlink_metadata(&resolved) {
        Ok(_) => return Err(Error::new("replay_explain_output_exists")),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(_) => return Err(Error::new("manager_io_failure")),
    }
    Ok((canonical_parent, resolved))
}
fn write_sidecar(parent: &Path, output: &Path, sidecar: &ExplanationSidecar) -> Result<()> {
    let bytes = spud_proto::canonical::to_vec_serialize(sidecar).map_err(|_| Error::new("replay_explain_encode"))?;
    fs::DirBuilder::new().mode(0o700).create(output).map_err(|e| {
        if e.kind() == std::io::ErrorKind::AlreadyExists { Error::new("replay_explain_output_exists") } else { Error::from(e) }
    })?;
    // Partial failures after creation are intentionally retained; output is never removed or reused.
    spud_store::fs::check_private_dir(output)?;
    for (file_name, data) in [(MARKER_FILE, MARKER_BYTES), (SIDECAR_FILE, bytes.as_slice())] {
        let mut file = spud_store::fs::create_new_leased(&output.join(file_name))?;
        file.write_all(data)?;
        file.sync_all()?;
    }
    spud_store::fs::sync_dir(output)?;
    spud_store::fs::sync_dir(parent)?;
    Ok(())
}
