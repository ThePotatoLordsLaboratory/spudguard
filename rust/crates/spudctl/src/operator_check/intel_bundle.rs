//! `intel-bundle`: validate a structured owner-only threat-brief JSON input (`metadata` +
//! `records`) and write canonical `<stem>.manifest` and `<stem>.data` (`0600`) into `--out-dir`
//! via [`spud_intel::bundle_writer::write_threat_brief_bundle`].

use super::{Answer, read_private, word};
use crate::error::{Result, ensure, rej};
use crate::ops_cli::{Opts, parse};
use serde::{Deserialize, Serialize};
use spud_backup::posture_writer::{owner_only_dir, owner_only_member};
use spud_intel::advisory::Severity;
use spud_intel::bundle_writer::{
    BundleMetadata, BundleRecord, DATA_EXTENSION, MANIFEST_EXTENSION, WrittenBundle, write_threat_brief_bundle,
};
use spud_intel::limits::MAX_TOKEN_BYTES;
use spud_intel::manifest::{FeedSchema, Provenance, Redistribution};
use spud_intel::threat_brief::{AdvisoryClass, PortClass};
use spud_proto::canonical;
use spud_proto::strict::Limits;
use spud_response::deadline::AuthorityClock;
use spud_store::fs::check_private_dir;
use std::io::ErrorKind;
use std::path::{Component, Path, PathBuf};

pub(super) const SCHEMA: &str = "spudguard.intel-bundle-input.v1";
const MAX_INPUT_BYTES: usize = 4 * 1024 * 1024;

const INPUT_LIMITS: Limits = Limits {
    max_bytes: MAX_INPUT_BYTES,
    max_depth: 8,
    max_string_bytes: 4096,
    max_container_items: 8192,
    max_total_values: 262_144,
    allow_floats: false,
};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct BundleInput {
    #[serde(default)]
    schema: Option<String>,
    metadata: RawMetadata,
    records: Vec<RawRecord>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawMetadata {
    feed_id: String,
    source: String,
    version: String,
    licence: String,
    terms_revision: String,
    #[serde(default)]
    attribution: Option<String>,
    redistribution: Redistribution,
    refresh_secs: u64,
    data_schema: FeedSchema,
    published_at: i64,
    max_age_secs: u64,
    provenance: Provenance,
}

impl From<RawMetadata> for BundleMetadata {
    fn from(r: RawMetadata) -> Self {
        Self {
            feed_id: r.feed_id,
            source: r.source,
            version: r.version,
            licence: r.licence,
            terms_revision: r.terms_revision,
            attribution: r.attribution,
            redistribution: r.redistribution,
            refresh_secs: r.refresh_secs,
            data_schema: r.data_schema,
            published_at: r.published_at,
            max_age_secs: r.max_age_secs,
            provenance: r.provenance,
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawRecord {
    id: String,
    class: AdvisoryClass,
    source: String,
    #[serde(default)]
    cves: Vec<String>,
    #[serde(default)]
    products: Vec<String>,
    #[serde(default)]
    services: Vec<String>,
    #[serde(default)]
    port_classes: Vec<PortClass>,
    #[serde(default)]
    severity: Option<Severity>,
    summary: String,
}

impl From<RawRecord> for BundleRecord {
    fn from(r: RawRecord) -> Self {
        Self {
            id: r.id,
            class: r.class,
            source: r.source,
            cves: r.cves,
            products: r.products,
            services: r.services,
            port_classes: r.port_classes,
            severity: r.severity,
            summary: r.summary,
        }
    }
}

/// What went wrong, for a person.
pub(super) fn explain(code: &str) -> Option<&'static str> {
    Some(match code {
        "bad_bundle_path" => {
            "--name must match [A-Za-z0-9][A-Za-z0-9_-]{0,63} (no /, no .., no dot), and paths must contain no .."
        }
        "bundle_directory" | "posture_directory" => {
            "--out-dir and input parents must be existing owner-only (0700) directories without symbolic links."
        }
        "bundle_input_is_output" => "--input must not collide with the output .manifest or .data files.",
        "unverified_claim" => {
            "An early_signal_v1 bundle cannot carry official records, and early signals cannot carry a severity."
        }
        "unsafe_summary" => "A record summary exceeded bounds or carried unsafe text (links, markup or shell syntax).",
        "stale_feed" => "The bundle's timestamps are already stale or expired against the current clock.",
        _ => return None,
    })
}

fn plain_abs(o: &Opts, key: &str) -> Result<PathBuf> {
    let raw = o.path(key)?;
    ensure(!raw.components().any(|c| c == Component::ParentDir), "bad_bundle_path")?;
    Ok(raw.components().collect())
}

fn valid_stem(s: &str) -> bool {
    (1..=MAX_TOKEN_BYTES).contains(&s.len())
        && s.starts_with(|c: char| c.is_ascii_alphanumeric())
        && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

fn check_out_dir(dir: &Path) -> Result<()> {
    let meta = std::fs::symlink_metadata(dir).map_err(|e| match e.kind() {
        ErrorKind::NotFound => rej("bundle_directory"),
        _ => rej("bundle_directory"),
    })?;
    ensure(!meta.file_type().is_symlink(), "symbolic_path_refused")?;
    check_private_dir(dir).map(drop)?;
    owner_only_dir(dir).map(drop).map_err(|_| rej("bundle_directory"))
}

fn check_input_path(path: &Path) -> Result<Vec<u8>> {
    let meta = std::fs::symlink_metadata(path).map_err(|e| match e.kind() {
        ErrorKind::NotFound => rej("input_missing"),
        _ => rej("input_unreadable"),
    })?;
    ensure(!meta.file_type().is_symlink(), "symbolic_path_refused")?;
    owner_only_member(path).map(drop).map_err(|e| rej(e.code()))?;
    read_private(path, MAX_INPUT_BYTES)
}

#[derive(Serialize)]
struct Summary {
    status: &'static str,
    execution: &'static str,
    authority: &'static str,
    name: String,
    feed_id: String,
    data_schema: FeedSchema,
    records: u64,
    manifest_path: String,
    data_path: String,
    manifest_sha256: String,
    data_sha256: String,
}

pub(super) fn check(args: &[String], clock: &dyn AuthorityClock) -> Result<Answer> {
    let o = parse(args, &["input", "out-dir", "name"], &["json"])?;
    let input_path = plain_abs(&o, "input")?;
    let out_dir = plain_abs(&o, "out-dir")?;
    let stem = o.opt("name").ok_or_else(|| rej("invalid_arguments"))?;
    ensure(valid_stem(stem), "bad_bundle_path")?;

    check_out_dir(&out_dir)?;
    let target_data = out_dir.join(format!("{stem}.{DATA_EXTENSION}"));
    let target_manifest = out_dir.join(format!("{stem}.{MANIFEST_EXTENSION}"));
    ensure(input_path != target_data && input_path != target_manifest, "bundle_input_is_output")?;

    let bytes = check_input_path(&input_path)?;
    let doc: BundleInput = spud_proto::from_slice(&bytes, &INPUT_LIMITS)?;
    if let Some(schema) = &doc.schema {
        ensure(schema == SCHEMA, "input_schema")?;
    }

    let metadata: BundleMetadata = doc.metadata.into();
    let records: Vec<BundleRecord> = doc.records.into_iter().map(Into::into).collect();
    let now = clock
        .read_trusted()
        .map(|t| t.wall_ms.div_euclid(1000))
        .unwrap_or_else(|_| crate::pki::now_unix());

    let written =
        write_threat_brief_bundle(&out_dir, stem, &metadata, &records, now).map_err(|e| rej(e.code()))?;

    let summary = summarize(stem, &metadata, &written)?;
    let json = canonical::to_string_serialize(&summary)?;
    let text = describe(&summary)?;
    Ok(Answer { code: 0, json, text })
}

fn summarize(stem: &str, meta: &BundleMetadata, w: &WrittenBundle) -> Result<Summary> {
    let manifest_path = w.manifest_path.to_str().ok_or_else(|| rej("bad_bundle_path"))?.to_owned();
    let data_path = w.data_path.to_str().ok_or_else(|| rej("bad_bundle_path"))?.to_owned();
    Ok(Summary {
        status: "written",
        execution: "none",
        authority: "none",
        name: stem.to_owned(),
        feed_id: meta.feed_id.clone(),
        data_schema: meta.data_schema,
        records: w.records,
        manifest_path,
        data_path,
        manifest_sha256: w.manifest_sha256.clone(),
        data_sha256: w.data_sha256.clone(),
    })
}

fn describe(s: &Summary) -> Result<String> {
    let mut out = format!("INTEL BUNDLE WRITTEN: {}\n", s.name);
    out.push_str(&format!(
        "feed_id: {} | data_schema: {} | records: {} | authority: {}\n",
        s.feed_id,
        word(s.data_schema)?,
        s.records,
        s.authority
    ));
    out.push_str(&format!("manifest: {} (sha256 {})\n", s.manifest_path, s.manifest_sha256));
    out.push_str(&format!("data:     {} (sha256 {})\n", s.data_path, s.data_sha256));
    out.push_str("Offline: bundle verified by IntelEngine and written (0600); nothing was fetched or executed.");
    Ok(out)
}
