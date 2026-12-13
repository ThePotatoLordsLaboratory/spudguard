//! Read-only console sources for one `spudd --shadow` output directory.
//!
//! A shadow run replays recorded alerts offline and writes a new private
//! directory: `report.json`, `evidence.json`, `notifications.json`,
//! `model-profiles.json` and `offline-manager-shadow/offline-queue.sqlite`.
//! [`ShadowDir`] reads those files and answers the console's display sources
//! from them. It never writes, creates, repairs or migrates anything, and it
//! grants no authority: a stored case, review or proposal is shown, not acted on.
//!
//! What a replay does not record stays unknown, never "fine":
//! sensor check-ins, containment, live health, phone delivery, and any model
//! name (`model-profiles.json` holds profile digests only).
//!
//! All text from the replay (rule names, summaries, context) is untrusted. It
//! reaches the page only through the views, which escape and bound it.

mod detail;
mod load;
mod store;

use std::path::{Path, PathBuf};
use std::sync::Arc;

use crate::api::{Api, Clock, Config};
use crate::sources::{CaseDetailSource, CoverageSource, ModelSource, SensorSource, Views};

pub use load::MAX_CASES;

/// Banner shown on every page in shadow mode.
pub const SHADOW_BANNER: &str =
    "Shadow replay snapshot. Recorded input processed offline; this is not live monitoring.";

/// A refusal with a fixed, log-safe code. Never carries paths, SQL or file text.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
#[error("{code}")]
pub struct ShadowError {
    code: &'static str,
}

impl ShadowError {
    pub(crate) const fn new(code: &'static str) -> Self {
        ShadowError { code }
    }

    /// Stable snake_case code.
    pub const fn code(&self) -> &'static str {
        self.code
    }
}

/// A run's replay verdict for one source alert (`report.json` `events[]`).
#[derive(Clone, Debug, PartialEq)]
pub(crate) struct ReplayEvent {
    pub source_digest: String,
    pub rule_ids: Vec<String>,
    pub rule_severity: Option<String>,
}

/// Facts from `report.json`.
#[derive(Clone, Debug, PartialEq)]
pub(crate) struct RunFacts {
    pub events: usize,
    pub reviewed: u64,
    pub incomplete: u64,
    pub coverage_gaps: u64,
    pub parity_checked: bool,
    pub differences: usize,
    pub rejected_lines: usize,
    /// `fake_only` is the only transport a shadow run constructs.
    pub model_transport_fake_only: bool,
    pub replay: Vec<ReplayEvent>,
}

/// One stored case, integrity-checked at load.
#[derive(Clone, Debug)]
pub(crate) struct CaseRecord {
    pub id: String,
    pub event: serde_json::Map<String, serde_json::Value>,
    pub body_digest: String,
    pub body_bytes_sha256: String,
    pub state: &'static str,
    pub attempts: u64,
    pub created: f64,
    pub updated: f64,
    pub severity: &'static str,
    pub result: Option<serde_json::Value>,
    pub result_bytes_sha256: Option<String>,
    pub result_canonical_digest: Option<String>,
    /// Notification state and creation time, if a record exists.
    pub notification: Option<(String, f64)>,
}

/// Everything loaded from the directory. Immutable after [`ShadowDir::open`].
#[derive(Debug)]
pub(crate) struct Snapshot {
    pub root: PathBuf,
    pub run: RunFacts,
    /// Sorted by event ID.
    pub cases: Vec<CaseRecord>,
    /// `evidence.json` items keyed by `source_digest`.
    pub evidence: std::collections::BTreeMap<String, serde_json::Value>,
    /// Notification counts in `NOTIFICATION_STATES` order.
    pub notification_counts: [u64; 5],
    /// Profile digests from `model-profiles.json`.
    pub profiles: Vec<String>,
}

/// A shadow output directory, opened read-only.
#[derive(Clone, Debug)]
pub struct ShadowDir {
    snap: Arc<Snapshot>,
    census: Option<PathBuf>,
}

impl ShadowDir {
    /// Open and validate `root`. `census` is the optional detection-rule
    /// census (`spudguard.detect.census.v1`) for coverage counts.
    ///
    /// Refuses a relative or symlinked path, a directory that is not private,
    /// a missing offline marker, a wrong schema, an oversized file, or any
    /// stored case whose digests do not match.
    pub fn open(root: &Path, census: Option<PathBuf>) -> Result<Self, ShadowError> {
        let snap = load::load(root)?;
        Ok(ShadowDir { snap: Arc::new(snap), census })
    }

    /// Number of stored cases.
    pub fn case_count(&self) -> usize {
        self.snap.cases.len()
    }

    /// The case-store side of the console `Api`, with default (empty) config:
    /// no health file, no operator store, no queue path.
    pub fn api(&self, clock: Clock) -> Api {
        Api {
            config: Arc::new(Config::default()),
            cases: Arc::new(store::ShadowCases::new(self.snap.clone())),
            telemetry: Arc::new(crate::telemetry::NoFeeds),
            clock,
        }
    }

    /// Display sources. Sensors stay unavailable: a replay has no check-ins.
    pub fn views(&self) -> Views {
        Views {
            sensors: Arc::new(NoSensors) as Arc<dyn SensorSource>,
            coverage: Arc::new(detail::ShadowCoverage::new(self.snap.clone(), self.census.clone()))
                as Arc<dyn CoverageSource>,
            models: Arc::new(detail::ShadowModels::new(self.snap.clone())) as Arc<dyn ModelSource>,
            case_detail: Arc::new(detail::ShadowCaseDetail::new(self.snap.clone())) as Arc<dyn CaseDetailSource>,
            // A replay records no inventory events, so there is nothing honest to show.
            inventory: Arc::new(crate::inventory::NoInventory),
            traffic: Arc::new(crate::sources::Unwired),
            network_summary_dir: None,
            live: None,
            desk: None,
            banner: Some(SHADOW_BANNER),
            // A replay keeps no manager settings.
            settings: Arc::new(crate::sources::Unwired),
            bridges: crate::bridges::UiBridges::default(),
            ip_intel: Arc::new(spud_proto::ip_intel::IpIntelResolver::builtin_only()),
            geoip_dir: None,
            geoip_status: None,
        }
    }
}

/// A replay has no sensor check-ins, so there is nothing honest to show.
#[derive(Clone, Copy, Debug)]
struct NoSensors;

impl SensorSource for NoSensors {
    fn sensors(&self, _: f64) -> crate::sources::Reading<crate::sources::SensorReport> {
        crate::sources::Reading::Unavailable(crate::sources::Why::NotRecorded)
    }
}
