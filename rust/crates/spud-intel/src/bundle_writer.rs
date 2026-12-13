//! Offline writer for threat-brief and early-signal bundles.
//!
//! [`write_threat_brief_bundle`] turns reviewed records into the two private files a reader
//! expects, side by side in one `0700` directory:
//!
//! ```text
//! <dir>/<stem>.data       canonical bundle body  (spudguard.threat_brief.v1)
//! <dir>/<stem>.manifest   canonical manifest     (spudguard.intel.manifest.v1)
//! ```
//!
//! * **Refused before disk.** The finished bytes are offered to a throwaway
//!   [`IntelEngine`], so a bundle is written only if the reader's own parser and checks accept
//!   it: one official record in an early-signal bundle, one unsafe summary or one stale date
//!   refuses the whole bundle and touches nothing.
//! * **Deterministic.** The same metadata and records give the same bytes, in whatever order
//!   and letter case the records were listed. `now` is only checked against, never written.
//! * **Body first.** Each file is replaced atomically, the body before its manifest, so a reader
//!   that sees a new manifest finds the new body. Between the two renames (or after a crash
//!   there) the old manifest lies beside the new body: its digest does not match, readers refuse
//!   the pair and keep what they hold, and writing the bundle again repairs it.
//!
//! One writer per stem is assumed. A reader takes a replacement only when its `published_at` is
//! newer than that of the bundle it holds.

use crate::advisory::Severity;
use crate::context::Authority;
use crate::engine::IntelEngine;
use crate::error::{IntelError, Result, codes};
use crate::kev::normalize_cve;
use crate::limits::*;
use crate::manifest::{
    FeedAdmission, FeedManifest, FeedSchema, IntelConfig, MANIFEST_SCHEMA, Provenance, Redistribution,
};
use crate::threat_brief::{AdvisoryClass, PortClass, THREAT_BRIEF_SCHEMA, normalize_family};
use serde::Serialize;
use sha2::{Digest, Sha256};
use spud_store::StoreError;
use spud_store::fs::{ModeRule, check_private_file, write_private_file_atomic};
use std::path::{Component, Path, PathBuf};

/// Extension of a bundle's body file.
pub const DATA_EXTENSION: &str = "data";
/// Extension of a bundle's manifest file.
pub const MANIFEST_EXTENSION: &str = "manifest";

/// What the owner states about a bundle. The digest, sizes and counts are computed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BundleMetadata {
    /// Feed identifier the reader's admission names.
    pub feed_id: String,
    /// Upstream source name.
    pub source: String,
    /// Upstream version or snapshot label.
    pub version: String,
    /// Licence identifier as reviewed.
    pub licence: String,
    /// Terms revision the owner reviewed.
    pub terms_revision: String,
    /// Required attribution text, if the terms demand it.
    pub attribution: Option<String>,
    /// Redistribution constraint.
    pub redistribution: Redistribution,
    /// Refresh interval the owner intends (seconds). Data only.
    pub refresh_secs: u64,
    /// [`FeedSchema::ThreatBriefV1`] or [`FeedSchema::EarlySignalV1`]; nothing else is written.
    pub data_schema: FeedSchema,
    /// Publication time (unix seconds).
    pub published_at: i64,
    /// How long the bundle stays current (seconds). The body's own expiry is the retrieval
    /// time plus this.
    pub max_age_secs: u64,
    /// Retrieval provenance.
    pub provenance: Provenance,
}

/// One advisory record of a bundle.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize)]
pub struct BundleRecord {
    /// Record id, unique in the bundle.
    pub id: String,
    /// Who stands behind the record.
    pub class: AdvisoryClass,
    /// Origin label.
    pub source: String,
    /// CVE ids.
    pub cves: Vec<String>,
    /// Generic product families.
    pub products: Vec<String>,
    /// Service names.
    pub services: Vec<String>,
    /// Port classes.
    pub port_classes: Vec<PortClass>,
    /// Severity the official source states. Must be `None` for an unverified signal.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub severity: Option<Severity>,
    /// Short inert prose.
    pub summary: String,
}

impl BundleRecord {
    /// Names in the reader's normal form, lists sorted and without repeats.
    fn canonical(&self) -> Result<Self> {
        // Enforce the parser's raw limits before sorting or deduplicating. Repeated keys
        // still cost memory and work, even when the canonical result contains only one.
        if self.id.len() > MAX_TOKEN_BYTES
            || self.cves.len() > MAX_CVES_PER_RECORD
            || self.products.len() > MAX_BRIEF_KEYS
            || self.services.len() > MAX_BRIEF_KEYS
            || self.port_classes.len() > MAX_BRIEF_KEYS
        {
            return Err(IntelError::rejected(codes::BAD_ENTRY));
        }
        if self.summary.len() > MAX_SUMMARY_BYTES {
            return Err(IntelError::rejected(codes::UNSAFE_SUMMARY));
        }
        let families = |list: &[String]| {
            list.iter()
                .map(|f| normalize_family(f).ok_or(IntelError::rejected(codes::BAD_ENTRY)))
                .collect::<Result<Vec<_>>>()
                .map(sorted)
        };
        let cves = self.cves.iter().map(|c| normalize_cve(c).ok_or(IntelError::rejected(codes::BAD_CVE_ID)));
        Ok(BundleRecord {
            id: self.id.clone(),
            class: self.class,
            source: normalize_family(&self.source).ok_or(IntelError::rejected(codes::BAD_ENTRY))?,
            cves: sorted(cves.collect::<Result<Vec<_>>>()?),
            products: families(&self.products)?,
            services: families(&self.services)?,
            port_classes: sorted(self.port_classes.clone()),
            severity: self.severity,
            summary: self.summary.clone(),
        })
    }
}

fn sorted<T: Ord>(mut list: Vec<T>) -> Vec<T> {
    list.sort();
    list.dedup();
    list
}

#[derive(Serialize)]
struct Body<'a> {
    schema: &'static str,
    retrieved_at: i64,
    expires_at: i64,
    records: &'a [BundleRecord],
}

/// A bundle's bytes, already accepted by the reader's checks. Nothing is on disk yet.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EncodedBundle {
    manifest: FeedManifest,
    manifest_bytes: Vec<u8>,
    data: Vec<u8>,
}

impl EncodedBundle {
    /// The manifest.
    pub fn manifest(&self) -> &FeedManifest {
        &self.manifest
    }
    /// Canonical manifest document.
    pub fn manifest_bytes(&self) -> &[u8] {
        &self.manifest_bytes
    }
    /// Canonical bundle body.
    pub fn data(&self) -> &[u8] {
        &self.data
    }
}

/// A bundle that is now on disk.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct WrittenBundle {
    /// Manifest file.
    pub manifest_path: PathBuf,
    /// Body file.
    pub data_path: PathBuf,
    /// sha256 of the manifest file.
    pub manifest_sha256: String,
    /// sha256 of the body file.
    pub data_sha256: String,
    /// Records in the body.
    pub records: u64,
    /// Always [`Authority::None`].
    pub authority: Authority,
}

fn canonical<T: Serialize>(value: &T) -> Result<Vec<u8>> {
    spud_proto::canonical(value).map(String::into_bytes).map_err(|e| IntelError::Json(e.code()))
}

/// Build and verify a bundle in memory. `now` is unix seconds; a bundle that is already out of
/// date at `now`, or dated after it, is refused.
pub fn encode_threat_brief_bundle(metadata: &BundleMetadata, records: &[BundleRecord], now: i64) -> Result<EncodedBundle> {
    let bad = |c: &'static str| Err(IntelError::rejected(c));
    if !matches!(metadata.data_schema, FeedSchema::ThreatBriefV1 | FeedSchema::EarlySignalV1) {
        return bad(codes::SCHEMA_MISMATCH);
    }
    if records.len() > MAX_BRIEF_RECORDS {
        return bad(codes::TOO_MANY_RECORDS);
    }
    // Bound all user-supplied metadata before cloning it into the manifest.
    if [
        &metadata.feed_id,
        &metadata.source,
        &metadata.version,
        &metadata.licence,
        &metadata.terms_revision,
        &metadata.provenance.retrieved_by,
    ]
    .iter()
    .any(|s| s.len() > MAX_TOKEN_BYTES)
        || metadata.provenance.origin.len() > 200
        || metadata.attribution.as_ref().is_some_and(|a| a.len() > 256)
    {
        return bad(codes::BAD_MANIFEST);
    }
    // Two different records under one id survive this and are refused by the parser.
    let records = sorted(records.iter().map(BundleRecord::canonical).collect::<Result<Vec<_>>>()?);
    let retrieved_at = metadata.provenance.retrieved_at;
    let expires_at = i64::try_from(metadata.max_age_secs)
        .ok()
        .and_then(|age| retrieved_at.checked_add(age))
        .ok_or(IntelError::rejected(codes::BAD_EXPIRY))?;
    let data = canonical(&Body { schema: THREAT_BRIEF_SCHEMA, retrieved_at, expires_at, records: &records })?;
    if data.len() > MAX_BRIEF_BYTES {
        return bad(codes::BODY_TOO_LARGE);
    }
    let (bytes, count) = (data.len() as u64, records.len() as u64);
    let manifest = FeedManifest {
        schema: MANIFEST_SCHEMA.to_owned(),
        feed_id: metadata.feed_id.clone(),
        source: metadata.source.clone(),
        version: metadata.version.clone(),
        licence: metadata.licence.clone(),
        terms_revision: metadata.terms_revision.clone(),
        attribution: metadata.attribution.clone(),
        redistribution: metadata.redistribution,
        refresh_secs: metadata.refresh_secs,
        data_schema: metadata.data_schema,
        published_at: metadata.published_at,
        max_age_secs: metadata.max_age_secs,
        max_bytes: bytes,
        max_records: count.max(1),
        bytes,
        records: count,
        sha256: hex::encode(Sha256::digest(&data)),
        provenance: metadata.provenance.clone(),
    };
    manifest.validate_shape()?;
    let manifest_bytes = canonical(&manifest)?;
    accept(&manifest, &manifest_bytes, &data, now)?;
    Ok(EncodedBundle { manifest, manifest_bytes, data })
}

/// Offer the finished bytes to an empty engine that admits exactly this feed.
fn accept(manifest: &FeedManifest, manifest_bytes: &[u8], data: &[u8], now: i64) -> Result<()> {
    let admission = FeedAdmission {
        feed_id: manifest.feed_id.clone(),
        source: manifest.source.clone(),
        licence: manifest.licence.clone(),
        terms_revision: manifest.terms_revision.clone(),
        data_schema: manifest.data_schema,
        max_age_secs: manifest.max_age_secs,
        max_bytes: manifest.max_bytes,
        max_records: manifest.max_records,
        base_confidence: 1,
        review_receipt: "bundle-writer-self-check".to_owned(),
    };
    let mut engine = IntelEngine::new(&IntelConfig { enabled: true, feeds: vec![admission] })?;
    engine.offer(&manifest.feed_id, manifest_bytes, data, now).map(|_| ())
}

/// Bound the raw path before allocating or normalizing it. An empty store root must
/// never turn into the process's current directory.
pub(crate) fn check_path_size(path: &Path) -> Result<()> {
    if !(1..=4096).contains(&path.as_os_str().len()) {
        return Err(IntelError::rejected(codes::BAD_BUNDLE_PATH));
    }
    Ok(())
}

/// The plain absolute form of `path`: no `..`, and no trailing `/`, which would make the
/// no-symlink check look through a link.
pub(crate) fn plain_absolute(path: &Path) -> Result<PathBuf> {
    check_path_size(path)?;
    let plain = path.is_absolute() && path.components().all(|c| matches!(c, Component::RootDir | Component::Normal(_)));
    if plain { Ok(path.components().collect()) } else { Err(IntelError::rejected(codes::BAD_BUNDLE_PATH)) }
}

/// Letters, digits, `-` and `_`: no dot, so the two extensions are the only ones.
fn is_stem(s: &str) -> bool {
    s.len() <= MAX_TOKEN_BYTES
        && s.starts_with(|c: char| c.is_ascii_alphanumeric())
        && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// Verify a bundle and write it as `<dir>/<stem>.data` and `<dir>/<stem>.manifest` (`0600`).
///
/// `dir` must be an existing absolute directory of this account that nobody else can enter
/// (`0700`), not a symbolic link. A file already at either path must itself be private and
/// regular; a link, or a file others can read, is refused and nothing is written.
pub fn write_threat_brief_bundle(
    dir: &Path,
    stem: &str,
    metadata: &BundleMetadata,
    records: &[BundleRecord],
    now: i64,
) -> Result<WrittenBundle> {
    let bundle = encode_threat_brief_bundle(metadata, records, now)?;
    let dir = plain_absolute(dir)?;
    if !is_stem(stem) {
        return Err(IntelError::rejected(codes::BAD_BUNDLE_PATH));
    }
    crate::store::pin_private_dir(&dir)?;
    let data_path = dir.join(format!("{stem}.{DATA_EXTENSION}"));
    let manifest_path = dir.join(format!("{stem}.{MANIFEST_EXTENSION}"));
    // Both targets before either write: a bad manifest target must not cost the old body.
    for path in [&data_path, &manifest_path] {
        match check_private_file(path, ModeRule::OwnerOnly) {
            Ok(_) | Err(StoreError::Missing) => {}
            Err(e) => return Err(e.into()),
        }
    }
    write_private_file_atomic(&data_path, &bundle.data)?;
    write_private_file_atomic(&manifest_path, &bundle.manifest_bytes)?;
    Ok(WrittenBundle {
        manifest_path,
        data_path,
        manifest_sha256: hex::encode(Sha256::digest(&bundle.manifest_bytes)),
        data_sha256: bundle.manifest.sha256,
        records: bundle.manifest.records,
        authority: Authority::None,
    })
}
