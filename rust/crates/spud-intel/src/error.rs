//! Crate error type. Every failure has a stable, log-safe snake_case code.
//!
//! Codes never carry untrusted text. Feed content, inventory rows and file
//! contents are never echoed into an error.

use crate::posture_pack::SecretKind;
use spud_proto::Rejected;

macro_rules! codes {
    ($($name:ident = $val:literal),* $(,)?) => {
        /// Every rejection code this crate can produce (`[a-z0-9_]{1,64}`).
        pub mod codes {
            $(
                #[doc = concat!("Code `", $val, "`.")]
                pub const $name: &str = $val;
            )*
            /// All codes, for tests and documentation.
            pub const ALL: &[&str] = &[$($val),*];
        }
    };
}

codes! {
    DISABLED = "intel_disabled",
    UNKNOWN_FEED = "unknown_feed",
    TOO_MANY_FEEDS = "too_many_feeds",
    DUPLICATE_FEED = "duplicate_feed",
    BAD_CONFIG = "bad_config",
    BAD_MANIFEST = "bad_manifest",
    MANIFEST_SCHEMA = "manifest_schema",
    FEED_ID_MISMATCH = "feed_id_mismatch",
    SOURCE_MISMATCH = "source_mismatch",
    TERMS_CHANGED = "terms_changed",
    SCHEMA_MISMATCH = "feed_schema_mismatch",
    LIMITS_EXCEED_ADMISSION = "limits_exceed_admission",
    BODY_TOO_LARGE = "body_too_large",
    SIZE_MISMATCH = "size_mismatch",
    DIGEST_MISMATCH = "digest_mismatch",
    TIMESTAMP_FUTURE = "timestamp_future",
    TIMESTAMP_ROLLBACK = "timestamp_rollback",
    STALE_FEED = "stale_feed",
    STALE_PREPARATION = "stale_preparation",
    RECORD_COUNT_MISMATCH = "record_count_mismatch",
    TOO_MANY_RECORDS = "too_many_records",
    SNAPSHOT_BUDGET = "snapshot_file_budget_exceeded",
    STATE_BUDGET = "state_budget_exceeded",
    NOT_UTF8 = "feed_not_utf8",
    CONTROL_CHARACTER = "control_character",
    LINE_TOO_LONG = "line_too_long",
    TRUNCATED_FEED = "truncated_feed",
    BAD_ENTRY = "bad_entry",
    BAD_ADDRESS = "bad_address",
    HOST_BITS_SET = "cidr_host_bits_set",
    SPECIAL_USE_ADDRESS = "special_use_address",
    PREFIX_TOO_BROAD = "prefix_too_broad",
    TIMESTAMP_INCONSISTENT = "timestamp_inconsistent",
    BAD_EXPIRY = "bad_expiry",
    BAD_FLAGS = "bad_flags",
    KEV_SCHEMA = "kev_schema",
    KEV_COUNT_MISMATCH = "kev_count_mismatch",
    BAD_CVE_ID = "bad_cve_id",
    BAD_TEXT = "bad_text",
    BAD_DATE = "bad_date",
    CONFLICTING_DUPLICATE = "conflicting_duplicate",
    ADVISORY_SCHEMA = "advisory_schema",
    BAD_VERSION = "bad_version",
    BRIEF_SCHEMA = "threat_brief_schema",
    UNVERIFIED_CLAIM = "unverified_claim",
    UNSAFE_SUMMARY = "unsafe_summary",
    NOTHING_TO_SELECT = "no_previous_generation",
    BAD_EXCEPTION = "bad_exception",
    TOO_MANY_EXCEPTIONS = "too_many_exceptions",
    BAD_OBSERVATION = "bad_observation",
    INVENTORY_SCHEMA = "inventory_schema",
    INVENTORY_TOO_LARGE = "inventory_too_large",
    BATCH_TOO_LARGE = "batch_too_large",
    BATCH_SEQUENCE = "batch_sequence",
    BAD_ROW = "bad_inventory_row",
    ROW_TOO_LARGE = "inventory_row_too_large",
    TOO_MANY_ROWS = "too_many_inventory_rows",
    TRUNCATED_CENSUS = "truncated_census",
    CENSUS_CLOSED = "census_closed",
    LISTENER_SCHEMA = "listener_schema",
    TOO_MANY_LISTENERS = "too_many_listeners",
    BAD_LISTENER = "bad_listener",
    IMAGE_SCHEMA = "image_schema",
    BAD_IMAGE = "bad_image",
    TOO_MANY_IMAGES = "too_many_images",
    IMAGE_DIGEST_REQUIRED = "image_digest_required",
    BAD_POLICY = "bad_posture_policy",
    TOO_MANY_CHECKS = "too_many_posture_checks",
    BAD_FACTS = "bad_posture_facts",
    SECRET_BEARING = "secret_bearing_input",
    BAD_PACK = "bad_posture_pack",
    BAD_SNAPSHOT = "bad_posture_snapshot",
    BAD_PACK_REPORT = "bad_posture_pack_report",
    PACK_CAP = "posture_pack_cap_exceeded",
    PACK_HOST_MISMATCH = "posture_pack_host_mismatch",
    STORE_LAYOUT = "snapshot_layout",
    STORE_POINTER = "snapshot_pointer",
    NO_SNAPSHOT = "no_snapshot",
    BAD_BUNDLE_PATH = "bad_bundle_path",
}

/// Any failure from `spud-intel`.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum IntelError {
    /// A validation failure with a stable code.
    #[error("{0}")]
    Rejected(Rejected),
    /// Strict JSON parse or typed decode failure (code from `spud-proto`).
    #[error("json:{0}")]
    Json(&'static str),
    /// Snapshot file failure (code from `spud-store`).
    #[error("store:{0}")]
    Store(&'static str),
    /// The input carries material that must never be in it. Names the kind, never the text.
    #[error("secret_bearing_input:{0}")]
    SecretBearing(SecretKind),
}

impl IntelError {
    /// A rejection with one of [`codes`].
    pub const fn rejected(code: &'static str) -> Self {
        IntelError::Rejected(Rejected::new(code))
    }

    /// Stable, log-safe code.
    pub fn code(&self) -> &'static str {
        match self {
            IntelError::Rejected(r) => r.code(),
            IntelError::Json(c) | IntelError::Store(c) => c,
            IntelError::SecretBearing(_) => codes::SECRET_BEARING,
        }
    }
}

impl From<spud_proto::Error> for IntelError {
    fn from(e: spud_proto::Error) -> Self {
        IntelError::Json(e.code())
    }
}

impl From<spud_proto::strict::ParseError> for IntelError {
    fn from(e: spud_proto::strict::ParseError) -> Self {
        IntelError::Json(e.code())
    }
}

impl From<spud_proto::de::DeError> for IntelError {
    fn from(e: spud_proto::de::DeError) -> Self {
        IntelError::Json(e.code())
    }
}

impl From<spud_store::StoreError> for IntelError {
    fn from(e: spud_store::StoreError) -> Self {
        IntelError::Store(e.code())
    }
}

/// Crate result alias.
pub type Result<T> = std::result::Result<T, IntelError>;

#[cfg(test)]
mod tests {
    use super::*;

    /// Every defined code is well formed and unique.
    #[test]
    fn test_all_codes_are_valid_and_unique() {
        let mut seen = std::collections::BTreeSet::new();
        for c in codes::ALL {
            assert!(Rejected::is_valid_code(c), "bad code {c}");
            assert!(seen.insert(*c), "duplicate code {c}");
        }
    }

    #[test]
    fn test_error_code_is_static_and_does_not_quote_input() {
        let e = IntelError::rejected(codes::BAD_ENTRY);
        assert_eq!(e.code(), "bad_entry");
        assert_eq!(e.to_string(), "bad_entry");
    }
}
