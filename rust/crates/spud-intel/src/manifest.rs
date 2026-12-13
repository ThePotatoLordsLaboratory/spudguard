//! Per-feed manifest (what a snapshot claims about itself) and admission (what the
//! owner has reviewed). The manifest travels with the data and is untrusted; the
//! admission is owner-authored local configuration and is the trust anchor.

use crate::error::{IntelError, Result, codes};
use crate::limits::*;
use crate::text::{is_label, is_safe_text, is_sha256_hex, is_token};
use serde::{Deserialize, Serialize};
use spud_proto::strict::Limits;

/// Manifest schema string.
pub const MANIFEST_SCHEMA: &str = "spudguard.intel.manifest.v1";

/// Which parser a feed body goes to.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FeedSchema {
    /// Line text: `NET [; REF [; EXPIRY [; FLAGS]]]`.
    IpListV1,
    /// CISA-KEV-style JSON catalogue.
    CisaKevV1,
    /// Owner-curated offline vendor advisory records (`spudguard.advisory.v1`).
    AdvisoryV1,
    /// Offline threat-brief bundle (`spudguard.threat_brief.v1`) the owner reviewed as able to
    /// carry official records.
    ThreatBriefV1,
    /// The same bundle format, admitted for unverified early signals only.
    EarlySignalV1,
}

/// Redistribution constraint recorded from the reviewed terms. Informational:
/// nothing in this crate publishes or exports feed data.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Redistribution {
    /// Terms allow redistribution.
    Allowed,
    /// Internal use only.
    InternalOnly,
    /// Redistribution prohibited.
    Prohibited,
}

/// How the snapshot reached this machine (retrieval itself is out of scope here).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RetrievalMethod {
    /// The owner copied a file by hand.
    OwnerManual,
    /// A future, separately approved fetcher produced it.
    ApprovedFetcher,
    /// A synthetic test fixture.
    Fixture,
}

/// Retrieval provenance.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Provenance {
    /// Unix seconds when the snapshot was retrieved.
    pub retrieved_at: i64,
    /// How it was retrieved.
    pub method: RetrievalMethod,
    /// Origin label. Characters `[A-Za-z0-9._:/-]` only: no query string, fragment or userinfo.
    pub origin: String,
    /// Who or what retrieved it (operator or tool label).
    pub retrieved_by: String,
}

/// The manifest that accompanies one snapshot file.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FeedManifest {
    /// Always [`MANIFEST_SCHEMA`].
    pub schema: String,
    /// Feed identifier (matches an admission).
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
    /// Refresh interval the owner intends (seconds). Data only: nothing here schedules anything.
    pub refresh_secs: u64,
    /// Body format.
    pub data_schema: FeedSchema,
    /// Source-claimed publication time (unix seconds).
    pub published_at: i64,
    /// Maximum age before the snapshot is stale (seconds).
    pub max_age_secs: u64,
    /// Declared body size cap.
    pub max_bytes: u64,
    /// Declared record cap.
    pub max_records: u64,
    /// Actual body size.
    pub bytes: u64,
    /// Actual record count.
    pub records: u64,
    /// Lower-case sha256 of the body.
    pub sha256: String,
    /// Retrieval provenance.
    pub provenance: Provenance,
}

impl FeedManifest {
    /// Parse a manifest document strictly (duplicate keys, floats, unknown fields refused).
    pub fn parse(bytes: &[u8]) -> Result<Self> {
        let limits = Limits {
            max_bytes: MAX_MANIFEST_BYTES,
            max_depth: 6,
            max_string_bytes: 512,
            max_container_items: 64,
            max_total_values: 256,
            allow_floats: false,
        };
        let m: FeedManifest = spud_proto::from_slice(bytes, &limits)?;
        m.validate_shape()?;
        Ok(m)
    }

    /// Shape checks that need no outside context.
    pub fn validate_shape(&self) -> Result<()> {
        let bad = |c| Err(IntelError::rejected(c));
        if self.schema != MANIFEST_SCHEMA {
            return bad(codes::MANIFEST_SCHEMA);
        }
        let tokens_ok = is_token(&self.feed_id, MAX_TOKEN_BYTES)
            && is_token(&self.source, MAX_TOKEN_BYTES)
            && is_token(&self.version, MAX_TOKEN_BYTES)
            && is_token(&self.licence, MAX_TOKEN_BYTES)
            && is_token(&self.terms_revision, MAX_TOKEN_BYTES)
            && is_token(&self.provenance.retrieved_by, MAX_TOKEN_BYTES)
            && is_label(&self.provenance.origin, 200);
        let attribution_ok = self.attribution.as_deref().is_none_or(|a| is_safe_text(a, 256));
        let numbers_ok = self.published_at >= 0
            && self.provenance.retrieved_at >= 0
            && (1..=MAX_AGE_CEILING_SECS).contains(&self.max_age_secs)
            && (1..=MAX_BODY_BYTES).contains(&self.max_bytes)
            && (1..=MAX_RECORDS).contains(&self.max_records)
            && self.bytes <= self.max_bytes
            && self.records <= self.max_records
            && self.refresh_secs <= MAX_AGE_CEILING_SECS;
        if !(tokens_ok && attribution_ok && numbers_ok && is_sha256_hex(&self.sha256)) {
            return bad(codes::BAD_MANIFEST);
        }
        // A list cannot be published after it was retrieved (review F10: freshness must not rest
        // on the publisher's claim alone).
        if self.published_at > self.provenance.retrieved_at.saturating_add(MAX_FUTURE_SKEW_SECS) {
            return bad(codes::TIMESTAMP_INCONSISTENT);
        }
        Ok(())
    }
}

/// Owner-reviewed admission for one feed: the only way a feed id becomes known.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FeedAdmission {
    /// Feed identifier.
    pub feed_id: String,
    /// Upstream source the owner reviewed.
    pub source: String,
    /// Licence the owner reviewed.
    pub licence: String,
    /// Terms revision the owner reviewed. A different revision is refused until re-reviewed.
    pub terms_revision: String,
    /// Body format.
    pub data_schema: FeedSchema,
    /// Ceiling on `max_age_secs`.
    pub max_age_secs: u64,
    /// Ceiling on body size.
    pub max_bytes: u64,
    /// Ceiling on records.
    pub max_records: u64,
    /// Base confidence (1..=100) for matches from this feed, before scope and freshness penalties.
    pub base_confidence: u8,
    /// Reference to the owner / REA review receipt that admitted these terms.
    pub review_receipt: String,
}

impl FeedAdmission {
    /// No on-disk reader should allocate beyond the schema's own cap or the owner's admission.
    pub(crate) fn body_limit(&self) -> u64 {
        match self.data_schema {
            FeedSchema::ThreatBriefV1 | FeedSchema::EarlySignalV1 => self.max_bytes.min(MAX_BRIEF_BYTES as u64),
            _ => self.max_bytes.min(MAX_BODY_BYTES),
        }
    }

    /// Shape checks.
    pub fn validate(&self) -> Result<()> {
        let ok = is_token(&self.feed_id, MAX_TOKEN_BYTES)
            && is_token(&self.source, MAX_TOKEN_BYTES)
            && is_token(&self.licence, MAX_TOKEN_BYTES)
            && is_token(&self.terms_revision, MAX_TOKEN_BYTES)
            && is_token(&self.review_receipt, MAX_TOKEN_BYTES)
            && (1..=MAX_AGE_CEILING_SECS).contains(&self.max_age_secs)
            && (1..=MAX_BODY_BYTES).contains(&self.max_bytes)
            && (1..=MAX_RECORDS).contains(&self.max_records)
            && (1..=100).contains(&self.base_confidence);
        if ok { Ok(()) } else { Err(IntelError::rejected(codes::BAD_CONFIG)) }
    }

    /// Check a manifest against this admission.
    pub fn check(&self, m: &FeedManifest) -> Result<()> {
        let bad = |c| Err(IntelError::rejected(c));
        if m.feed_id != self.feed_id {
            return bad(codes::FEED_ID_MISMATCH);
        }
        if m.source != self.source {
            return bad(codes::SOURCE_MISMATCH);
        }
        // New or unknown terms never replace a reviewed snapshot silently.
        if m.licence != self.licence || m.terms_revision != self.terms_revision {
            return bad(codes::TERMS_CHANGED);
        }
        if m.data_schema != self.data_schema {
            return bad(codes::SCHEMA_MISMATCH);
        }
        if m.max_age_secs > self.max_age_secs || m.max_bytes > self.max_bytes || m.max_records > self.max_records {
            return bad(codes::LIMITS_EXCEED_ADMISSION);
        }
        Ok(())
    }
}

/// Engine configuration. **Disabled by default.**
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct IntelConfig {
    /// Master switch. Defaults to `false`: nothing is admitted, nothing matches.
    #[serde(default)]
    pub enabled: bool,
    /// Reviewed feeds (at most [`MAX_FEEDS`]).
    #[serde(default)]
    pub feeds: Vec<FeedAdmission>,
}

impl IntelConfig {
    /// Parse the owner-authored config document strictly.
    pub fn parse(bytes: &[u8]) -> Result<Self> {
        let limits = Limits {
            max_bytes: MAX_CONFIG_BYTES,
            max_depth: 6,
            max_string_bytes: 512,
            max_container_items: 64,
            max_total_values: 2_048,
            allow_floats: false,
        };
        let c: IntelConfig = spud_proto::from_slice(bytes, &limits)?;
        c.validate()?;
        Ok(c)
    }

    /// Bounds and uniqueness.
    pub fn validate(&self) -> Result<()> {
        if self.feeds.len() > MAX_FEEDS {
            return Err(IntelError::rejected(codes::TOO_MANY_FEEDS));
        }
        let mut seen = std::collections::BTreeSet::new();
        for f in &self.feeds {
            f.validate()?;
            if !seen.insert(f.feed_id.as_str()) {
                return Err(IntelError::rejected(codes::DUPLICATE_FEED));
            }
        }
        Ok(())
    }
}

#[cfg(test)]
pub(crate) mod fixtures {
    use super::*;

    pub fn admission(feed_id: &str, schema: FeedSchema) -> FeedAdmission {
        FeedAdmission {
            feed_id: feed_id.into(),
            source: "synthetic-source".into(),
            licence: "CC0-1.0".into(),
            terms_revision: "rev1".into(),
            data_schema: schema,
            max_age_secs: 86_400,
            max_bytes: 1 << 20,
            max_records: 1_000,
            base_confidence: 80,
            review_receipt: "owner-review-0001".into(),
        }
    }

    pub fn manifest(feed_id: &str, schema: FeedSchema, body: &[u8], records: u64, published_at: i64) -> FeedManifest {
        use sha2::{Digest, Sha256};
        FeedManifest {
            schema: MANIFEST_SCHEMA.into(),
            feed_id: feed_id.into(),
            source: "synthetic-source".into(),
            version: format!("v{published_at}"),
            licence: "CC0-1.0".into(),
            terms_revision: "rev1".into(),
            attribution: None,
            redistribution: Redistribution::InternalOnly,
            refresh_secs: 86_400,
            data_schema: schema,
            published_at,
            max_age_secs: 86_400,
            max_bytes: 1 << 20,
            max_records: 1_000,
            bytes: body.len() as u64,
            records,
            sha256: hex::encode(Sha256::digest(body)),
            provenance: Provenance {
                retrieved_at: published_at,
                method: RetrievalMethod::Fixture,
                origin: "fixture/synthetic".into(),
                retrieved_by: "test-suite".into(),
            },
        }
    }

    pub fn manifest_bytes(m: &FeedManifest) -> Vec<u8> {
        spud_proto::canonical(m).unwrap().into_bytes()
    }
}

#[cfg(test)]
mod tests {
    use super::fixtures::*;
    use super::*;

    #[test]
    fn test_manifest_roundtrip_and_shape() {
        let m = manifest("f1", FeedSchema::IpListV1, b"1.2.3.4\n", 1, 1_000);
        let parsed = FeedManifest::parse(&manifest_bytes(&m)).unwrap();
        assert_eq!(parsed, m);
    }

    #[test]
    fn test_manifest_refuses_unknown_fields_duplicates_and_floats() {
        let m = manifest("f1", FeedSchema::IpListV1, b"x", 1, 1_000);
        let good = String::from_utf8(manifest_bytes(&m)).unwrap();
        let extra = good.replacen('{', "{\"api_key\":\"x\",", 1);
        assert!(FeedManifest::parse(extra.as_bytes()).is_err());
        let dup = good.replacen('{', "{\"feed_id\":\"a\",", 1);
        assert_eq!(FeedManifest::parse(dup.as_bytes()).unwrap_err().code(), "duplicate_json_key");
        let float = good.replace("\"max_bytes\":1048576", "\"max_bytes\":1048576.0");
        assert!(FeedManifest::parse(float.as_bytes()).is_err());
    }

    #[test]
    fn test_manifest_rejects_bad_fields() {
        let base = manifest("f1", FeedSchema::IpListV1, b"x", 1, 1_000);
        let mut m = base.clone();
        m.sha256 = "ABC".into();
        assert_eq!(m.validate_shape().unwrap_err().code(), "bad_manifest");
        let mut m = base.clone();
        m.provenance.origin = "https://user:pw@host/path?token=abc".into();
        assert_eq!(m.validate_shape().unwrap_err().code(), "bad_manifest");
        let mut m = base.clone();
        m.schema = "other".into();
        assert_eq!(m.validate_shape().unwrap_err().code(), "manifest_schema");
        let mut m = base.clone();
        m.max_bytes = MAX_BODY_BYTES + 1;
        assert!(m.validate_shape().is_err());
        let mut m = base.clone();
        m.bytes = m.max_bytes + 1;
        assert!(m.validate_shape().is_err());
        let mut m = base;
        m.attribution = Some("a\u{202e}b".into());
        assert!(m.validate_shape().is_err());
    }

    #[test]
    fn test_admission_check_flags_changed_terms() {
        let adm = admission("f1", FeedSchema::IpListV1);
        let mut m = manifest("f1", FeedSchema::IpListV1, b"x", 1, 1);
        assert!(adm.check(&m).is_ok());
        m.terms_revision = "rev2".into();
        assert_eq!(adm.check(&m).unwrap_err().code(), "terms_changed");
        m.terms_revision = "rev1".into();
        m.licence = "unknown".into();
        assert_eq!(adm.check(&m).unwrap_err().code(), "terms_changed");
        m.licence = "CC0-1.0".into();
        m.max_records = 1_001;
        assert_eq!(adm.check(&m).unwrap_err().code(), "limits_exceed_admission");
        m.max_records = 10;
        m.source = "other".into();
        assert_eq!(adm.check(&m).unwrap_err().code(), "source_mismatch");
        m.source = "synthetic-source".into();
        m.data_schema = FeedSchema::CisaKevV1;
        assert_eq!(adm.check(&m).unwrap_err().code(), "feed_schema_mismatch");
    }

    #[test]
    fn test_config_defaults_to_disabled_and_is_bounded() {
        assert!(!IntelConfig::default().enabled);
        let c = IntelConfig::parse(b"{}").unwrap();
        assert!(!c.enabled && c.feeds.is_empty());
        let cfg = IntelConfig {
            enabled: true,
            feeds: (0..5).map(|i| admission(&format!("f{i}"), FeedSchema::IpListV1)).collect(),
        };
        assert_eq!(cfg.validate().unwrap_err().code(), "too_many_feeds");
        let dup = IntelConfig {
            enabled: true,
            feeds: vec![admission("a", FeedSchema::IpListV1), admission("a", FeedSchema::CisaKevV1)],
        };
        assert_eq!(dup.validate().unwrap_err().code(), "duplicate_feed");
        assert!(IntelConfig::parse(br#"{"enabled":true,"surprise":1}"#).is_err());
    }
}
