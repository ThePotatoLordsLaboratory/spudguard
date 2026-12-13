//! Hard ceilings. These are proposed configurable ceilings from BN-08/BN-09, not
//! measured workload expectations; a deployment may lower them, never raise them
//! past these constants without a spec change.

/// BN-09: at most four feed sources initially.
pub const MAX_FEEDS: usize = 4;
/// BN-09: at most 4 MiB body per source.
pub const MAX_BODY_BYTES: u64 = 4 * 1024 * 1024;
/// BN-09: at most 50,000 records per source.
pub const MAX_RECORDS: u64 = 50_000;
/// BN-09: central parsed state across every retained generation, 32 MiB.
pub const MAX_PARSED_STATE_BYTES: usize = 32 * 1024 * 1024;
/// BN-09: snapshot files (current + previous generation) on disk, 16 MiB.
pub const MAX_SNAPSHOT_FILES_BYTES: u64 = 16 * 1024 * 1024;
/// A per-feed manifest is small structured text.
pub const MAX_MANIFEST_BYTES: usize = 16 * 1024;
/// The owner-authored engine config document.
pub const MAX_CONFIG_BYTES: usize = 64 * 1024;
/// Longest accepted line in a text feed.
pub const MAX_LINE_BYTES: usize = 256;
/// Longest free-text field retained from a feed (vendor, product, labels).
pub const MAX_TEXT_BYTES: usize = 128;
/// Longest identifier (token) accepted from any input.
pub const MAX_TOKEN_BYTES: usize = 64;
/// Longest version string (deb/rpm).
pub const MAX_VERSION_BYTES: usize = 128;
/// A feed whose `published_at` is further in the future than this is refused.
pub const MAX_FUTURE_SKEW_SECS: i64 = 300;
/// A feed older than `max_age * EXPIRY_FACTOR` is expired: kept, reported, never matched.
pub const EXPIRY_FACTOR: i64 = 2;
/// Largest `max_age_secs` an admission or manifest may declare (one year).
pub const MAX_AGE_CEILING_SECS: u64 = 366 * 24 * 3600;
/// Most CVE ids in one advisory record.
pub const MAX_CVES_PER_RECORD: usize = 16;
/// Scoped false-positive exceptions held at once.
pub const MAX_EXCEPTIONS: usize = 64;
/// A scoped exception may last at most this long (90 days).
pub const MAX_EXCEPTION_SECS: i64 = 90 * 24 * 3600;
/// Most matches returned for one observed address.
pub const MAX_MATCHES_PER_LOOKUP: usize = 16;

/// BN-08: rows per census.
pub const MAX_INVENTORY_ROWS: usize = 32_768;
/// BN-08: bytes per row (sum of field lengths plus a fixed overhead).
pub const MAX_ROW_BYTES: usize = 512;
/// BN-08: input bytes per census.
pub const MAX_CENSUS_BYTES: usize = 16 * 1024 * 1024;
/// BN-08: wire batch size.
pub const MAX_BATCH_BYTES: usize = 16 * 1024;
/// Header document that opens a census.
pub const MAX_HEADER_BYTES: usize = 4 * 1024;
/// BN-08: listener rows per snapshot.
pub const MAX_LISTENERS: usize = 4_096;
/// Listener snapshot document size.
pub const MAX_LISTENER_DOC_BYTES: usize = 512 * 1024;
/// Findings kept in one inventory report (the rest are counted).
pub const MAX_FINDINGS: usize = 4_096;
/// Undecided package/advisory pairs kept in one inventory report (the rest are counted).
pub const MAX_UNKNOWNS: usize = 1_024;
/// Images in one image snapshot.
pub const MAX_IMAGES: usize = 256;
/// Image package censuses held at once; together they hold at most [`MAX_INVENTORY_ROWS`] rows.
pub const MAX_IMAGE_CENSUSES: usize = 64;
/// Longest image name and tag.
pub const MAX_IMAGE_NAME_BYTES: usize = 256;
/// Image snapshot document size.
pub const MAX_IMAGE_DOC_BYTES: usize = 128 * 1024;
/// BN-08: owner-authored posture checks.
pub const MAX_POSTURE_CHECKS: usize = 8;
/// Posture policy document size.
pub const MAX_POLICY_BYTES: usize = 32 * 1024;
/// Posture facts document size.
pub const MAX_FACTS_BYTES: usize = 512 * 1024;
/// Containers in one posture facts document.
pub const MAX_CONTAINERS: usize = 256;
/// Mounts per container.
pub const MAX_MOUNTS_PER_CONTAINER: usize = 64;
/// Config hashes in one posture facts document.
pub const MAX_CONFIG_FACTS: usize = 64;
/// Items listed in one posture finding detail.
pub const MAX_DETAIL_ITEMS: usize = 16;
/// Most advisory records for one package in one snapshot (bounds matcher work per row).
pub const MAX_RECORDS_PER_PACKAGE: usize = 256;
/// Threat-brief bundle body size.
pub const MAX_BRIEF_BYTES: usize = 2 * 1024 * 1024;
/// Records in one threat-brief bundle.
pub const MAX_BRIEF_RECORDS: usize = 4_096;
/// Products, services or port classes one threat-brief record may each list.
pub const MAX_BRIEF_KEYS: usize = 8;
/// Longest threat-brief summary.
pub const MAX_SUMMARY_BYTES: usize = 240;
/// Most advisory hits returned for one alert.
pub const MAX_ADVISORY_HITS: usize = 8;

/// Owner-authored posture pack document size.
pub const MAX_PACK_BYTES: usize = 32 * 1024;
/// Host snapshot document size for a posture pack.
pub const MAX_PACK_SNAPSHOT_BYTES: usize = 128 * 1024;
/// Posture-pack report size.
pub const MAX_PACK_REPORT_BYTES: usize = 64 * 1024;
/// Listeners a posture pack may declare.
pub const MAX_PACK_LISTENERS: usize = 64;
/// Listener rows in one posture-pack snapshot.
pub const MAX_SNAPSHOT_LISTENERS: usize = 256;
/// Management paths in a pack, and published paths in a snapshot.
pub const MAX_PACK_PATHS: usize = 32;
/// Containers in a pack or snapshot.
pub const MAX_PACK_CONTAINERS: usize = 64;
/// Mounts per container in a posture-pack snapshot.
pub const MAX_PACK_MOUNTS: usize = 32;
/// Findings kept in one posture-pack report (the rest are counted).
pub const MAX_PACK_FINDINGS: usize = 128;
/// Longest subject of one posture-pack finding.
pub const MAX_PACK_SUBJECT_BYTES: usize = 96;
