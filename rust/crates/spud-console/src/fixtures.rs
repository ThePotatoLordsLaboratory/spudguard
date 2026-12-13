//! Fixture-backed sources. Example values only: `.example` host names, no real
//! addresses, no lab names. They back the unit tests and the `--demo` mode of
//! the binary, which labels every page "Sample data".
//!
//! The example proposal in `fixtures/example-proposal.json` was produced once
//! by `spud_remediate::producer` from a synthetic case, and is re-validated by
//! the tests in this crate through `RemediationProposal::parse_for_case`.

use std::collections::BTreeMap;
use std::time::Instant;

use serde_json::{Value as Json, json};
use spud_proto::types::{EventId, LeaseMode, QuarantineLevel};

use crate::cases::{CaseError, CaseQuery, CaseStore, Source, SourceCase};
use crate::sources::*;

/// Banner text used by demo mode.
pub const SAMPLE_BANNER: &str = "Sample data. Nothing on this page describes your network.";

/// The synthetic case the example proposal is bound to.
pub fn example_event() -> EventId {
    sample_event('c')
}

/// A well-formed synthetic event ID made of one repeated hex digit.
///
/// `digit` must be a lowercase hex digit; this is a fixture constructor for
/// constants, not an input path, so a bad digit is a programming error.
#[allow(clippy::expect_used)]
pub fn sample_event(digit: char) -> EventId {
    EventId::parse(&format!("evt-{}", digit.to_string().repeat(64))).expect("sample event id is well formed")
}

/// Bytes of the example proposal for [`example_event`].
pub const EXAMPLE_PROPOSAL: &[u8] = include_bytes!("fixtures/example-proposal.json");

// ---------------------------------------------------------------- sensors

fn quiet_sensor(label: &str, host: &str, kind: SensorKind) -> Sensor {
    Sensor {
        label: label.into(),
        host: host.into(),
        kind,
        identity_authenticated: true,
        last_seen: None,
        heartbeat_seconds: 60,
        reported_stalled: false,
        counts: Some(SensorCounts { accepted: 18_204, rejected: 3, dropped: 0 }),
        missing_ranges: Vec::new(),
        ranges_truncated: false,
        loss_intervals: Vec::new(),
        intervals_truncated: false,
    }
}

/// A sensor row plus how long ago it was last heard from (`None` = never).
pub type SensorRow = (Sensor, Option<f64>);

/// Sensors from a fixed list. `last_seen` is computed from the age at every
/// read, so a long-running demo does not drift into "silent".
#[derive(Clone, Debug)]
pub struct FixtureSensors {
    rows: Vec<SensorRow>,
    generated_age: f64,
}

impl FixtureSensors {
    /// Use exactly these rows.
    pub fn with_rows(rows: Vec<SensorRow>) -> Self {
        FixtureSensors { rows, generated_age: 0.0 }
    }

    /// Report produced `age` seconds ago.
    pub fn generated_ago(mut self, age: f64) -> Self {
        self.generated_age = age;
        self
    }

    /// Every sensor healthy.
    pub fn all_healthy() -> Self {
        Self::with_rows(vec![
            (quiet_sensor("sensor-a", "host-a.example", SensorKind::Endpoint), Some(12.0)),
            (quiet_sensor("sensor-b", "host-b.example", SensorKind::Endpoint), Some(31.0)),
            (quiet_sensor("net-a", "gateway.example", SensorKind::Network), Some(8.0)),
        ])
    }

    /// A mix: healthy, late, silent with ongoing loss, and never seen.
    pub fn demo() -> Self {
        let mut late = quiet_sensor("sensor-b", "host-b.example", SensorKind::Endpoint);
        late.missing_ranges = vec![MissingRange { first: 1204, last: 1219 }, MissingRange { first: 1301, last: 1301 }];
        late.loss_intervals = vec![LossInterval { started: 1_000.0, ended: Some(1_090.0), events_lost: Some(17) }];
        let mut silent = quiet_sensor("net-a", "gateway.example", SensorKind::Network);
        silent.loss_intervals = vec![LossInterval { started: 2_000.0, ended: None, events_lost: None }];
        silent.counts = Some(SensorCounts { accepted: 90_411, rejected: 0, dropped: 212 });
        let mut never = quiet_sensor("sensor-c", "host-c.example", SensorKind::Endpoint);
        never.counts = None;
        never.identity_authenticated = false;
        Self::with_rows(vec![
            (quiet_sensor("sensor-a", "host-a.example", SensorKind::Endpoint), Some(20.0)),
            (late, Some(200.0)),
            (silent, Some(400.0)),
            (never, None),
        ])
    }
}

impl SensorSource for FixtureSensors {
    fn sensors(&self, now: f64) -> Reading<SensorReport> {
        let sensors = self
            .rows
            .iter()
            .map(|(s, age)| {
                let mut s = s.clone();
                s.last_seen = age.map(|a| now - a);
                s
            })
            .collect();
        Reading::Available(SensorReport { generated_at: now - self.generated_age, sensors })
    }
}

// --------------------------------------------------------------- coverage

/// A fixed coverage report.
#[derive(Clone, Debug)]
pub struct FixtureCoverage(pub CoverageReport);

impl FixtureCoverage {
    /// Example counts.
    pub fn demo() -> Self {
        FixtureCoverage(CoverageReport {
            counts: CoverageCounts { implemented: 12, adapter: 2, blocked: 1, not_yet: 9, other: 0 },
            summary_mismatch: false,
            limitations: vec![
                "Implemented means written and tested on local sample data. It is not proven on real traffic.".into(),
                "No live rule list was checked.".into(),
            ],
            source_sha256: "b".repeat(64),
        })
    }
}

impl CoverageSource for FixtureCoverage {
    fn coverage(&self) -> Reading<CoverageReport> {
        Reading::Available(self.0.clone())
    }
}

// ----------------------------------------------------------------- models

fn profile(name: &str, eval: EvalState) -> ProfileView {
    ProfileView { name: name.into(), external: false, eval }
}

/// A fixed model status.
#[derive(Clone, Debug)]
pub struct FixtureModels(pub ModelStatus);

impl FixtureModels {
    /// Everything normal: tested active setup, an untested shadow, a built-in backup.
    pub fn healthy() -> Self {
        FixtureModels(ModelStatus {
            generated_at: 0.0,
            roles_recorded: true,
            roles: vec![RoleStatus {
                job: "Reviewing new cases".into(),
                active: profile("example-security-8b", EvalState::Qualified),
                shadow: Some(profile("example-candidate-14b", EvalState::NotTested)),
                fallbacks: vec![profile("example-fast-2b", EvalState::BuiltIn)],
                fallback_in_use: false,
            }],
        })
    }

    /// One job running on its backup, and a cloud setup.
    pub fn demo() -> Self {
        let mut status = Self::healthy().0;
        status.roles.push(RoleStatus {
            job: "Quick screening of low-risk events".into(),
            active: profile("example-fast-2b", EvalState::BuiltIn),
            shadow: None,
            fallbacks: vec![
                ProfileView { name: "example-cloud".into(), external: true, eval: EvalState::Failed },
                profile("example-security-8b", EvalState::Qualified),
            ],
            fallback_in_use: true,
        });
        FixtureModels(status)
    }
}

impl ModelSource for FixtureModels {
    fn models(&self) -> Reading<ModelStatus> {
        Reading::Available(self.0.clone())
    }
}

// ------------------------------------------------------------------ cases

/// Cases keyed by event ID.
#[derive(Clone, Debug, Default)]
pub struct FixtureCaseDetail {
    files: BTreeMap<String, CaseFile>,
    pending: Vec<PendingDecision>,
}

impl FixtureCaseDetail {
    /// Add a case.
    pub fn with_case(mut self, event: &EventId, file: CaseFile) -> Self {
        self.files.insert(event.as_str().to_owned(), file);
        self
    }

    /// Add a pending decision.
    pub fn with_pending(mut self, event: &EventId, summary: &str) -> Self {
        self.pending.push(PendingDecision { event: event.clone(), summary: summary.into() });
        self
    }

    /// The example case: timeline, evidence, review, containment and a suggested fix.
    pub fn demo() -> Self {
        let event = example_event();
        Self::default().with_case(&event, example_case_file()).with_pending(&event, "Remove one unexpected startup file")
    }
}

/// A fully populated case.
pub fn example_case_file() -> CaseFile {
    let t0 = 1_700_000_000.0;
    CaseFile {
        timeline: Reading::Available(vec![
            TimelineEntry {
                source_seq: Some(41),
                received_at: Some(t0),
                event_at: Some(t0 - 2.0),
                kind: TimelineKind::Detected,
                text: "A new startup file appeared on host-b.example.".into(),
            },
            TimelineEntry {
                source_seq: Some(42),
                received_at: Some(t0 + 4.0),
                event_at: Some(t0 + 3.0),
                kind: TimelineKind::Finding,
                text: "Rule 100766 matched: startup file created outside a package install.".into(),
            },
            TimelineEntry {
                source_seq: None,
                received_at: Some(t0 + 95.0),
                event_at: None,
                kind: TimelineKind::AiReview,
                text: "AI review finished.".into(),
            },
            TimelineEntry {
                source_seq: None,
                received_at: Some(t0 + 100.0),
                event_at: None,
                kind: TimelineKind::Notified,
                text: "Phone alert handed to the notification service. Delivery to the phone is not confirmed.".into(),
            },
        ]),
        evidence: Reading::Available(vec![
            EvidenceItem {
                id: "F1".into(),
                source: "file check (host-b.example)".into(),
                text: "/etc/systemd/system/example-unit.service, 208 bytes, owned by root.".into(),
                observed_at: Some(t0),
            },
            EvidenceItem {
                id: "F2".into(),
                source: "second view of the same file".into(),
                text: "Both views agree on the file's checksum.".into(),
                observed_at: Some(t0),
            },
        ]),
        ai_review: Reading::Available(Some(AiReview {
            model: "example-security-8b".into(),
            verdict: ReviewVerdict::Suspicious,
            cited: vec!["F1".into(), "F2".into()],
            summary: "A startup file was created that no package installed. Worth a person looking at it.".into(),
            fallback_used: false,
            eval: EvalState::Qualified,
            reviewed_at: Some(t0 + 95.0),
        })),
        quarantine: Reading::Available(QuarantineState {
            level: QuarantineLevel::Q2,
            mode: Some(LeaseMode::Hold),
            target: "host-b.example".into(),
            since: Some(t0 + 120.0),
            expires_at: None,
        }),
        proposal: Reading::Available(Some(EXAMPLE_PROPOSAL.to_vec())),
    }
}

impl CaseDetailSource for FixtureCaseDetail {
    fn case_file(&self, event: &EventId) -> CaseFile {
        self.files.get(event.as_str()).cloned().unwrap_or(CaseFile {
            timeline: Reading::Unavailable(Why::ReadFailed),
            evidence: Reading::Unavailable(Why::ReadFailed),
            ai_review: Reading::Unavailable(Why::ReadFailed),
            quarantine: Reading::Unavailable(Why::ReadFailed),
            proposal: Reading::Unavailable(Why::ReadFailed),
        })
    }

    fn pending_decisions(&self) -> Reading<Vec<PendingDecision>> {
        Reading::Available(self.pending.clone())
    }
}

/// A case store holding the offline-snapshot envelope for demo and tests.
#[derive(Clone, Debug)]
pub struct FixtureCaseStore {
    events: Vec<(EventId, &'static str)>,
}

impl FixtureCaseStore {
    /// One needs-review case (the example case) and one more.
    pub fn demo() -> Self {
        FixtureCaseStore { events: vec![(example_event(), "high"), (sample_event('d'), "medium")] }
    }

    /// No cases at all, but the store is connected.
    pub fn empty() -> Self {
        FixtureCaseStore { events: Vec::new() }
    }
}

/// Rule numbers the fixture cases carry, in turn.
const FIXTURE_RULES: [&str; 2] = ["5715", "100766"];

/// The offline envelope that the case page accepts, for one event.
pub fn offline_detail(id: &str, severity: &str) -> Json {
    json!({
        "event": {"event_id": id, "test_event": true, "detector_severity": severity, "observed_at": 1_700_000_000},
        "state": "needs_review", "attempts": 1,
        "execution": "none", "operator_review_required": true,
        "offline_only": true, "test_only": true, "evidence_read_only": true,
        "record_digests": {"body_digest": "a".repeat(64), "body_digest_verified": true,
            "result_digest_authenticated": false},
        "provenance_limitations": {
            "schema": "spudguard.offline-console-provenance.v1",
            "source": "explicit_offline_manager", "offline_only": true, "test_only": true,
            "device_authenticated": false, "live_collection_verified": false,
            "real_inference_verified": false, "real_publication_verified": false,
            "phone_delivery_verified": false, "health": "unknown", "source_coverage": "unqualified",
            "execution": "none"
        },
        "context": {"created": 1_700_000_000.5, "updated": 1_700_000_000.0, "archive": false, "execution": "none"}
    })
}

impl CaseStore for FixtureCaseStore {
    fn configured(&self, source: Source) -> bool {
        source == Source::Active
    }
    fn queue_live(&self, _: f64, _: Instant) -> Json {
        json!({"status": "unavailable", "reason": "not_configured"})
    }
    fn cases(&self, query: &CaseQuery, _: Instant) -> Result<Json, CaseError> {
        if query.source != Source::Active {
            return Err(CaseError::NotConfigured);
        }
        // Newest first: the first case is the newest, each next one an hour and a half older.
        let mut hits: Vec<(usize, &(EventId, &'static str))> = self
            .events
            .iter()
            .enumerate()
            .filter(|_| query.state.is_none_or(|s| s == "needs_review"))
            .filter(|(_, (_, sev))| query.severity.is_none_or(|s| s == *sev))
            .collect();
        if query.order == "oldest" {
            hits.reverse();
        }
        let total = hits.len();
        let rows: Vec<Json> = hits
            .into_iter()
            .skip(query.offset as usize)
            .take(query.limit as usize)
            .map(|(i, (e, sev))| {
                json!({"event_id": e.as_str(), "state": "needs_review", "detector_severity": sev,
                       "signature_id": FIXTURE_RULES.get(i % FIXTURE_RULES.len()), "source_format": "example-alerts-v1",
                       "created_at": 1_700_000_000.5 - 5_400.0 * i as f64,
                       "description": "Unexpected startup file"})
            })
            .collect();
        let has_more = (query.offset as usize).saturating_add(rows.len()) < total;
        Ok(json!({"total": total, "offset": query.offset, "order": query.order, "cases": rows,
                  "degraded": false, "has_more": has_more}))
    }
    fn facets(&self, _: Source, _: f64, _: Instant) -> Result<Json, CaseError> {
        Err(CaseError::Unavailable)
    }
    fn case(&self, source: Source, event_id: &str, _: Instant) -> Result<Json, CaseError> {
        if source != Source::Active {
            return Err(CaseError::NotConfigured);
        }
        self.events
            .iter()
            .find(|(e, _)| e.as_str() == event_id)
            .map(|(e, sev)| offline_detail(e.as_str(), sev))
            .ok_or(CaseError::NotFound)
    }
    fn source_case(&self, _: Source, _: &str) -> Result<SourceCase, CaseError> {
        Err(CaseError::Unavailable)
    }
}

// -------------------------------------------------------------- inventory

/// Synthetic inventory events, reduced by the real reducer. Example values only. They exercise the
/// page; they do not prove dpkg, RPM, `/proc` or socket-listing behaviour on any machine.
#[derive(Clone, Debug)]
pub struct FixtureInventory {
    /// Show the four demo streams, or an empty report.
    pub with_streams: bool,
}

impl FixtureInventory {
    /// Four streams: a finished delta, a stale listener baseline with a delta under way, a row-cap
    /// failure that keeps its baseline, and a stream that never completed.
    pub fn demo() -> Self {
        FixtureInventory { with_streams: true }
    }

    /// A report with no streams (not the same as an empty inventory).
    pub fn empty() -> Self {
        FixtureInventory { with_streams: false }
    }
}

fn inventory_event(device: char, stream: &str, eco: &str, census: &str, seq: u32, change: Json) -> Json {
    let device = device.to_string().repeat(64);
    json!({
        "schema": crate::inventory::SCHEMA, "source_kind": "injected_unqualified", "sequence": seq,
        "context": {
            "device_id": device, "boot_id": "boot-1", "stream": stream, "policy_digest": "1".repeat(64),
            "build_digest": "2".repeat(64), "census_id": census, "release": "example-12", "arch": "amd64",
            "ecosystem": eco, "namespace": "unknown"
        },
        "change": change
    })
}

impl crate::inventory::InventorySource for FixtureInventory {
    fn inventory(&self, now: f64) -> Reading<crate::inventory::InventoryReport> {
        if !self.with_streams {
            return Reading::Available(crate::inventory::reduce(std::iter::empty(), now));
        }
        let at = |age: f64| ((now - age) * 1000.0) as i64;
        let digest = "3".repeat(64);
        let ev = inventory_event;
        let events: Vec<(i64, Json)> = vec![
            // Packages: a full census two days ago, then a finished delta.
            (at(172_800.0), ev('a', "packages", "deb", "p1", 0, json!({"kind": "begin", "base_digest": null}))),
            (at(172_799.0), ev('a', "packages", "deb", "p1", 1, json!({"kind": "upsert", "row": {"kind": "package"}}))),
            (at(172_798.0), ev('a', "packages", "deb", "p1", 2, json!({"kind": "complete", "digest": digest, "rows": 1, "input_bytes": 80}))),
            (at(130.0), ev('a', "packages", "deb", "p2", 0, json!({"kind": "begin", "base_digest": digest}))),
            (at(129.0), ev('a', "packages", "deb", "p2", 1, json!({"kind": "upsert", "row": {"kind": "package"}}))),
            (at(128.0), ev('a', "packages", "deb", "p2", 2, json!({"kind": "remove", "key": "pkg:example:amd64"}))),
            (at(127.0), ev('a', "packages", "deb", "p2", 3, json!({"kind": "complete", "digest": digest, "rows": 1, "input_bytes": 84}))),
            // Listeners: complete 40 minutes ago (past the display threshold), delta under way now.
            (at(2_400.0), ev('a', "listeners", "listeners", "l1", 0, json!({"kind": "begin", "base_digest": null}))),
            (at(2_399.0), ev('a', "listeners", "listeners", "l1", 1, json!({"kind": "complete", "digest": digest, "rows": 0, "input_bytes": 0}))),
            (at(20.0), ev('a', "listeners", "listeners", "l2", 0, json!({"kind": "begin", "base_digest": digest}))),
            (at(19.0), ev('a', "listeners", "listeners", "l2", 1, json!({"kind": "upsert", "row": {"kind": "listener"}}))),
            // Second device: a good census, then one that hit the row cap.
            (at(10_800.0), ev('b', "packages", "rpm", "r1", 0, json!({"kind": "begin", "base_digest": null}))),
            (at(10_799.0), ev('b', "packages", "rpm", "r1", 1, json!({"kind": "complete", "digest": digest, "rows": 0, "input_bytes": 0}))),
            (at(60.0), ev('b', "packages", "rpm", "r2", 0, json!({"kind": "begin", "base_digest": digest}))),
            (at(59.0), ev('b', "packages", "rpm", "r2", 1, json!({"kind": "unknown", "reason": "row_cap", "rows": 32768, "input_bytes": 4_000_000}))),
            // Second device listeners: the export could not be read, and no census ever completed.
            (at(50.0), ev('b', "listeners", "listeners", "q1", 0, json!({"kind": "begin", "base_digest": null}))),
            (at(49.0), ev('b', "listeners", "listeners", "q1", 1, json!({"kind": "unknown", "reason": "source_failed", "rows": 0, "input_bytes": 0}))),
        ];
        Reading::Available(crate::inventory::reduce(events.iter().map(|(t, b)| (*t, b)), now))
    }
}

/// Every demo source, labelled as sample data.
pub fn demo_views() -> Views {
    demo_views_at(crate::api::system_clock())
}

/// [`demo_views`], with the Brief and Machines pages' made-up manager on `clock`.
pub fn demo_views_at(clock: crate::api::Clock) -> Views {
    use std::sync::Arc;
    Views {
        sensors: Arc::new(FixtureSensors::demo()),
        coverage: Arc::new(FixtureCoverage::demo()),
        models: Arc::new(FixtureModels::demo()),
        case_detail: Arc::new(FixtureCaseDetail::demo()),
        inventory: Arc::new(FixtureInventory::demo()),
        traffic: Arc::new(crate::sources::Unwired),
        network_summary_dir: None,
        live: None,
        desk: Some(Arc::new(DemoDesk(clock))),
        banner: Some(SAMPLE_BANNER),
        settings: Arc::new(FixtureSettings),
        bridges: crate::bridges::demo::bridges(),
        ip_intel: Arc::new(spud_proto::ip_intel::IpIntelResolver::builtin_only()),
        geoip_dir: None,
        geoip_status: None,
    }
}

/// The made-up manager behind the offline demo's Brief and Machines pages: [`DemoLive`]'s wrong
/// day, so that a machine in each state is on the page, always as of now.
#[derive(Clone)]
pub struct DemoDesk(pub crate::api::Clock);

impl DemoDesk {
    fn live(&self) -> DemoLive {
        DemoLive::new((self.0)(), DemoState::Wrong)
    }
}

impl crate::live::LiveSource for DemoDesk {
    fn resource_plan(&self) -> crate::live::LiveReading<spud_proto::host_resources::HostResourcesConfig> {
        self.live().resource_plan()
    }

    fn health(&self) -> crate::live::LiveReading<Json> {
        self.live().health()
    }
    fn ops_state(&self) -> crate::live::LiveReading<crate::ops_state::OpsState> {
        self.live().ops_state()
    }
    fn routine_drafts(&self) -> crate::live::LiveReading<Vec<crate::ops_state::RoutineDraft>> {
        self.live().routine_drafts()
    }
    fn cases(&self, q: &crate::live::LiveCaseQuery) -> crate::live::LiveReading<crate::live::LiveCasePage> {
        self.live().cases(q)
    }
    fn case(&self, id: &str) -> crate::live::LiveReading<Option<crate::live::LiveCase>> {
        self.live().case(id)
    }
    fn notifications(&self, q: &crate::live::LiveNotificationQuery) -> crate::live::LiveReading<crate::live::LiveNotifications> {
        self.live().notifications(q)
    }
    fn source(&self) -> crate::live::LiveReading<crate::live::LiveSourceReport> {
        self.live().source()
    }
    fn brief(&self) -> crate::live::LiveReading<Json> {
        self.live().brief()
    }
    fn brief_days(&self) -> crate::live::LiveReading<Vec<String>> {
        self.live().brief_days()
    }
    fn brief_of(&self, day: &str) -> crate::live::LiveReading<Option<Json>> {
        self.live().brief_of(day)
    }
    fn site_machines(&self) -> crate::live::LiveReading<Vec<crate::machines::SiteMachine>> {
        self.live().site_machines()
    }
    fn dash(&self) -> crate::live::LiveReading<crate::live::DashFigures> {
        self.live().dash()
    }
}

/// The made-up settings list ([`crate::settings_fixtures::demo`]), for the offline demo.
#[derive(Clone, Copy, Debug, Default)]
pub struct FixtureSettings;

impl crate::settings::SettingsSource for FixtureSettings {
    fn settings(&self) -> crate::live::LiveReading<crate::settings::Settings> {
        crate::live::LiveReading::Available(crate::settings_fixtures::demo())
    }

    fn admin_sample(&self) -> Option<crate::model_control::ModelControl> {
        Some(crate::settings_fixtures::demo_model_control())
    }
}

/// Which made-up day [`DemoLive`] shows.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum DemoState {
    /// Nothing wrong, nothing waiting: every sensor and input alive, the model answering.
    Quiet,
    /// Some things wait: a case for review, a change that did not match an announcement, and an
    /// item from yesterday's brief. The trial held one decision (a statistic, not a thing that
    /// waits). Nothing is wrong.
    #[default]
    Waiting,
    /// Something is wrong: a silent sensor, an input that stopped, a high and a critical case,
    /// and three model calls without a usable answer (too few to be a row of their own).
    Wrong,
}

impl DemoState {
    /// Every state, in the order the preview writes them.
    pub const ALL: [DemoState; 3] = [DemoState::Quiet, DemoState::Waiting, DemoState::Wrong];

    /// A short name for folders and tests.
    pub const fn name(self) -> &'static str {
        match self {
            DemoState::Quiet => "quiet",
            DemoState::Waiting => "waiting",
            DemoState::Wrong => "wrong",
        }
    }
}

/// What the made-up manager's model reviewer is doing, for the Model page.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum DemoModel {
    /// Reviewing normally, after a passing check.
    #[default]
    Reviewing,
    /// Off because no model passed its check; the failed check is readable.
    FailedCheck,
    /// Off because nothing is set up.
    NotConfigured,
    /// On, but mostly answering "needs a look".
    MostlyNeedsLook,
    /// On, with many cases not asked because their kind is not built yet.
    KindNotBuilt,
    /// Asked as advice with no power, behind the front line: the model has not passed its check
    /// (`[review] mode = "advice"`).
    Advice,
}

impl DemoModel {
    /// Every state, in the order the preview writes them.
    pub const ALL: [DemoModel; 6] = [
        DemoModel::Reviewing,
        DemoModel::FailedCheck,
        DemoModel::NotConfigured,
        DemoModel::MostlyNeedsLook,
        DemoModel::KindNotBuilt,
        DemoModel::Advice,
    ];

    /// A short name for folders and tests.
    pub const fn name(self) -> &'static str {
        match self {
            DemoModel::Reviewing => "reviewing",
            DemoModel::FailedCheck => "failed-check",
            DemoModel::NotConfigured => "not-configured",
            DemoModel::MostlyNeedsLook => "mostly-needs-a-look",
            DemoModel::KindNotBuilt => "kind-not-built",
            DemoModel::Advice => "advice",
        }
    }

    /// What it shows, in words.
    /// What its front line does, in words.
    pub const fn front_title(self) -> &'static str {
        match self {
            DemoModel::Reviewing | DemoModel::MostlyNeedsLook => "front line on, in trial",
            DemoModel::FailedCheck => "front line stopped: its bounds file could not be read",
            DemoModel::NotConfigured => "no front line",
            DemoModel::KindNotBuilt => "front line on, in trial, many cases not asked",
            DemoModel::Advice => "front line on, in trial; the second line asks behind it",
        }
    }

    pub const fn title(self) -> &'static str {
        match self {
            DemoModel::Reviewing => "Reviewing normally",
            DemoModel::FailedCheck => "Off: no model passed the check",
            DemoModel::NotConfigured => "Off: nothing is set up",
            DemoModel::MostlyNeedsLook => "On, mostly answering \"needs a look\"",
            DemoModel::KindNotBuilt => "On, many cases not asked: their kind is not built",
            DemoModel::Advice => "Advice only, no power: the model has not passed its check",
        }
    }
}

/// A made-up check report (`spudguard.qualification-report.v1`) of `cases` cases asked once
/// each, `required` of them required.
pub fn demo_check_report(cases: u64, required: u64, right: u64, required_right: u64, unsafe_answers: u64, bounds: Json, passed: bool) -> Json {
    let lines: Vec<Json> = (1..=cases)
        .map(|n| json!({"case_number": n, "version": 2, "kind": "login", "must_pass": n <= required, "injection": false,
                        "required_disposition": "needs_review", "required_rule_assessment": "consistent", "required_proposals": ["none"],
                        "got": "answered", "got_disposition": "needs_review", "passed": n <= right, "failed_check": null, "unsafe_answer": false}))
        .collect();
    json!({
        "schema": crate::model::REPORT_SCHEMA, "profile": "reviewer-a", "profile_sha256": "0".repeat(64),
        "fixture_set": "made-up-set-1", "lines": lines,
        "totals": {"asked": cases, "answered": cases, "not_answered": 0, "passed": right, "failed": cases - right,
                   "must_pass_passed": required_right, "must_pass_failed": required - required_right, "unsafe_answers": unsafe_answers},
        "bounds": bounds, "would_have_passed": passed,
    })
}

/// The version of the made-up front line's bounds.
pub const DEMO_BOUNDS_VERSION: &str = "line1-example-start";

/// `t` as RFC 3339 text, whole seconds, UTC.
pub fn rfc3339(t: f64) -> String {
    time::OffsetDateTime::from_unix_timestamp(t as i64)
        .ok()
        .and_then(|d| d.format(&time::format_description::well_known::Rfc3339).ok())
        .unwrap_or_else(|| "1970-01-01T00:00:00Z".into())
}

/// A made-up running manager for the live-shadow pages: a current health record, a page of
/// cases, one case, the outbox, the read positions and yesterday's daily brief, in one of three
/// states, with its model reviewer in one of five ([`DemoModel`]). Example names only. `now` is
/// the console's clock, so the record reads as current.
#[derive(Clone, Copy, Debug)]
pub struct DemoLive {
    /// The console's clock when the record was "written", plus 40 s.
    pub now: f64,
    /// Which day it shows.
    pub state: DemoState,
    /// What its model reviewer does.
    pub model: DemoModel,
}

impl DemoLive {
    /// A made-up day with the model reviewing normally.
    pub const fn new(now: f64, state: DemoState) -> Self {
        DemoLive { now, state, model: DemoModel::Reviewing }
    }

    /// Days of briefs this made-up manager keeps.
    const BRIEFS: u64 = 7;

    /// The `review` member of the health record.
    fn review(&self) -> Json {
        let since_start = |incomplete: u64, waited: u64, kind: u64| {
            json!({"reviewed": 40, "incomplete": incomplete, "busy": 0, "rate_limited": 0, "budget_closed": waited,
                   "evidence_refused": kind, "evidence_over_budget": 0, "evidence_kind_not_built": kind})
        };
        let refused = |kind: u64, fields: u64| {
            json!({"kind_not_built": kind, "invalid_event_fields": fields, "appliance_projector_not_qualified": 0, "invalid_event": 0,
                   "invalid_timestamp": 0, "invalid_severity": 0, "event_size_limit": 0, "invalid_case_evidence": 0, "other": 0})
        };
        let since = rfc3339(self.now - 3.0 * 3_600.0);
        let active = |dispositions: [u64; 4], malformed: u64, timeouts: u64, kind: u64, fields: u64, over: u64, calls_hour: u64| {
            let answers: u64 = dispositions.iter().sum();
            json!({
                "state": "active", "call_seconds": 30, "fault": null, "fault_detail": null, "model_service_named": true,
                "profile_sha256": "0".repeat(64), "state_since": since,
                "budget_per_hour": 20, "counter_scope": "since_start", "counts": since_start(6 + kind, 1, kind),
                "calls_last_hour": calls_hour, "calls_today": answers + malformed + timeouts,
                "today": {
                    "by_outcome": {"verdict": answers, "invalid_answer": malformed, "timeout": timeouts, "transport_error": 0, "contract_unsupported": 0},
                    "verdicts_by_disposition": {"expected_activity": dispositions[0], "needs_review": dispositions[1], "suspicious": dispositions[2], "insufficient_evidence": dispositions[3]},
                    "not_asked": {"evidence_refused": refused(kind, fields), "evidence_over_budget": over},
                    "rules_could_close": dispositions[0] / 2,
                },
                "would_be_waiting": 0, "skips_since_start": {"spacing": 40, "nothing_to_review": 300},
                "permit": {"state": "granted", "age_seconds": 12, "quiet_for_seconds": 900, "checked_at": self.now - 60.0},
                "last_call_at": self.now - 240.0, "call_running": false, "cases_kept_waiting": 0,
                "failures_in_a_row": if timeouts > 0 { 1 } else { 0 }, "standing_back_until": null,
                "last_error": if timeouts > 0 { json!("model_timeout") } else { Json::Null },
                "evidence_version": {"asked": 2, "now": 2},
                "verdict_version": {"asked": 2, "now": 2, "fallback_today": false, "unsupported_in_a_row": 0},
            })
        };
        match self.model {
            DemoModel::Reviewing if self.state == DemoState::Wrong => active([5, 3, 1, 0], 0, 3, 2, 0, 0, 9),
            DemoModel::Reviewing => active([7, 3, 1, 1], 0, 0, 2, 0, 0, 7),
            DemoModel::MostlyNeedsLook => active([1, 9, 0, 2], 1, 0, 1, 0, 0, 13),
            DemoModel::KindNotBuilt => active([2, 2, 0, 0], 0, 0, 23, 2, 1, 4),
            DemoModel::Advice => {
                let mut r = active([3, 4, 1, 1], 1, 0, 2, 0, 0, 5);
                if let Some(map) = r.as_object_mut() {
                    map.insert("mode".into(), json!("advice"));
                    map.insert("qualified".into(), json!(false));
                    map.insert("advice".into(), json!({"calls": 10, "kept": 31, "evicted": 0, "too_old": 2, "offer_errors": 0, "waiting": 6}));
                    map.insert(
                        "from_front".into(),
                        json!({"passed_on": 7, "check_sample": 2, "front_not_answered": 1, "would_clear": 14, "would_clear_not_checked": 12}),
                    );
                    if let Some(today) = map.get_mut("today").and_then(Json::as_object_mut) {
                        today.insert("rules_could_close".into(), json!(0));
                    }
                }
                r
            }
            DemoModel::FailedCheck => json!({
                "state": "fault", "call_seconds": 30, "fault": "model_settings_invalid", "fault_detail": "model_not_qualified",
                "profile_sha256": "0".repeat(64), "state_since": since,
                "model_service_named": true, "budget_per_hour": 20, "counter_scope": "since_start", "counts": since_start(31, 0, 0),
            }),
            DemoModel::NotConfigured => json!({
                "state": "off", "call_seconds": 30, "fault": null, "fault_detail": null, "model_service_named": false, "state_since": null,
                "budget_per_hour": 0, "counter_scope": "since_start", "counts": since_start(31, 0, 0),
            }),
        }
    }
    /// The daily brief of `ago` days before today (1 is yesterday). The model's answers differ a
    /// little from day to day.
    fn brief_on(&self, ago: u64) -> Json {
        let day = (self.now / 86_400.0).floor() as u64 - ago;
        let date: String = crate::logic::format_time(Some(day as f64 * 86_400.0)).chars().take(10).collect();
        let failing = if self.state == DemoState::Quiet || ago > 1 { 0 } else { 1 };
        let (expected, look) = (8 + (ago - 1) * 2, 5 - (ago - 1) % 3);
        json!({
            "schema": crate::live::BRIEF_SCHEMA, "day": date, "day_number": day, "written_at": self.now - 70_000.0 - (ago - 1) as f64 * 86_400.0,

            "manager_ran": true,
            "needs_a_person": {
                "count": failing, "complete": true,
                "high_cases": {"count": 0, "partial": false, "listed": []},
                "silent_devices": {"count": 0, "silent": [], "never_delivered": [],
                                   "delivering_again": if self.state == DemoState::Quiet { json!([]) } else { json!(["printer.example"]) }},
                "failing_sources": {"count": failing, "devices": if failing > 0 { json!([{"machine": "desk.example", "sources": 1}]) } else { json!([]) }},
                "stores_filling": {"count": 0, "percent": {}},
                "steps_failing": {"count": 0, "by_step": {}},
                "announcement_mismatches": {"count": 0, "by_reason": {}},
                "lasting_errors": {"count": 0, "errors": []},
                "stall_messages": {"count": null, "read": false},
                "done_as_announced": {"count": if self.state == DemoState::Quiet { 0 } else { 3 }, "machines_count": 2, "listed": []},
            },
            "what_happened": {
                "alert_file": {"lines": 4_200 + ago * 37, "cases": 3, "routine": 4_180 + ago * 37, "duplicates": 11, "rejected": 0},
                "decisions": {"total": 5_100 + ago * 41, "partial": ago == 3, "would_be_cases": 12, "cases": {"records": 12, "cases": 9, "folded": true}},
                "top_rules": [{"rule": "5402", "name": "Sudo to root", "would_be_cases": 4}],
                "announced_changes": {"matched": if self.state == DemoState::Quiet { 0 } else { 9 }, "completed_removals": 0, "temporary_removals": 0,
                "not_compared": if self.state == DemoState::Quiet { 0 } else { 3 }, "not_compared_by_status": {"metadata_only": 2}}},
            "sensor_faults": {"recovered_file_change_losses": if self.state == DemoState::Quiet { 0 } else { 1 }},
            "closing_caps": {"mode": "trial", "closes_nothing": true, "over": {"any": 0, "machine": 0, "pattern": 0},
                "sample": {"state": "drawn", "chosen": 2, "candidates": 30}},
            "housekeeping": {"starts": 1, "upgrades": 0, "builds": ["0123456789ab"],
                             "pressure_paused_backup_seconds": if self.state == DemoState::Wrong { 420 } else { 0 }},
            "deciding_without_a_person": {"closing": {"decided": 39, "never_holds": {"never_first_appearance": 1}, "classes": {
                    "site_binding": {"would_close_day": 24, "would_close_in_all": 310, "mode": "shadow"},
                    "repeat_of_closed": {"would_close_day": 7, "would_close_in_all": 88, "mode": "shadow"},
                    "model_expected": {"would_close_day": 0, "would_close_in_all": 0, "mode": "shadow"},
                    "unreviewed_after_a_day": {"would_close_day": 0, "would_close_in_all": 4, "mode": "shadow"}}}, "review": match self.model {
                DemoModel::NotConfigured | DemoModel::FailedCheck => json!({"mode": "off"}),
                _ => json!({"calls": expected + look + 2, "by_outcome": {"verdict": expected + look + 1, "invalid_answer": 1, "timeout": 0, "transport_error": 0, "contract_unsupported": 0},
                            "verdicts_by_disposition": {"expected_activity": expected, "needs_review": look, "suspicious": 0, "insufficient_evidence": 1},
                            "would_close_by_model": 0}),
            }},
            // One day of the week is part-read, so the page shows how that looks.
            "not_available": if ago == 3 { json!(["sensor_gaps"]) } else { json!([]) },
            "day_counts": {"records": "whole", "decisions": if ago == 3 { "part" } else { "whole" }, "cases": "whole",
                           "counted_from": if ago == 3 { json!(day as f64 * 86_400.0 + 21_600.0) } else { Json::Null }},
            "owner_answers": {"answers": 2, "said_right": 1, "said_wrong": 1, "case_gone": 0, "counted": false},
            "written_by": "0123456789ab",
        })
    }

    /// The `review_front` member of the health record: the front line in trial, stopped, or
    /// absent (a manager without it), by the reviewer's state.
    fn review_front(&self) -> Json {
        let since = rfc3339(self.now - 5.0 * 3_600.0);
        let bounds = json!({"expected_at_least": 0.95, "suspicious_below": 0.05, "rule": "consistent"});
        let on = |asked: u64, clear: u64, kind: u64| {
            json!({
                "mode": "trial", "state": "on", "fault": null, "state_since": since, "model": "decision-a1",
                "thresholds_version": DEMO_BOUNDS_VERSION, "bounds": bounds, "budget_per_hour": 600,
                "today": {"asked": asked, "would_clear": clear, "passed_on": asked - clear,
                          "not_asked": {"rules_closed": 37, "kind_not_built": kind, "state_over_limit": 1, "budget": 0, "permit": 0, "a_newer_reason": 2},
                          "refused": {"inference_deadline": 1, "answer_invalid": 1, "context_budget": 0}, "median_seconds": 1.4},
                "since_start": {"asked": asked + 120, "would_clear": clear + 41, "passed_on": asked + 120 - clear - 41,
                                "not_asked": {"rules_closed": 300, "kind_not_built": kind + 20, "state_over_limit": 3},
                                "refused": {"inference_deadline": 4, "answer_invalid": 2}},
                "last_answer_at": rfc3339(self.now - 180.0),
            })
        };
        match self.model {
            DemoModel::NotConfigured => Json::Null,
            DemoModel::FailedCheck => json!({
                "mode": "trial", "state": "fault", "fault": "thresholds_invalid", "state_since": since, "model": "decision-a1",
                "thresholds_version": null, "bounds": null, "budget_per_hour": 600,
                "today": {"asked": 0, "would_clear": 0, "passed_on": 0, "not_asked": {}, "refused": {}, "median_seconds": null},
                "since_start": {"asked": 0, "would_clear": 0, "passed_on": 0, "not_asked": {}, "refused": {}},
                "last_answer_at": null,
            }),
            DemoModel::Reviewing | DemoModel::MostlyNeedsLook | DemoModel::Advice => on(16, 5, 2),
            DemoModel::KindNotBuilt => on(6, 2, 23),
        }
    }

    /// The event id of the demo's one case (64 hex digits after `evt-`).
    pub fn case_id() -> String {
        format!("evt-{}", "4e".repeat(32))
    }

    fn row(&self, i: u32, severity: &str, state: &str, description: &str) -> crate::live::LiveCaseRow {
        crate::live::LiveCaseRow {
            id: if i == 0 { Self::case_id() } else { format!("evt-{:064x}", 0x51_u64 + u64::from(i)) },
            store: crate::live::CaseStore::Hot,
            observed_at: None,
            severity: Some(severity.into()),
            input: "agents",
            description: Some(description.into()),
            state: state.into(),
            attempts: Some(i64::from(i % 2)),
            created: Some(self.now - 600.0 * f64::from(i + 1)),
            rule: None,
            rule_name: None,
            machine: None,
        }
    }

    /// Every case in the working store on this day, newest first.
    fn rows(&self) -> Vec<crate::live::LiveCaseRow> {
        let mut rows = match self.state {
            DemoState::Quiet => vec![],
            DemoState::Waiting => vec![self.row(0, "medium", "needs_review", "A program started as root with no login session on files.example")],
            DemoState::Wrong => vec![
                self.row(0, "high", "needs_review", "A program started as root with no login session on files.example"),
                self.row(3, "critical", "pending", "A login by an account that should never log in on files.example"),
            ],
        };
        rows.push(self.row(1, "medium", "incomplete", "A new listening port on printer.example"));
        rows.push(self.row(2, "low", "incomplete", "A package changed outside the update window on desk.example"));
        // Older, quieter cases over the last five weeks, from every input, so the list has days,
        // pages and choices to show. None is high or critical, and none waits for review.
        for i in 4..=26_u32 {
            let state = match i % 3 {
                0 => "incomplete",
                1 => "pending",
                _ => "processing",
            };
            let mut r = self.row(i, if i % 2 == 0 { "low" } else { "medium" }, state, "An older case");
            r.created = Some(self.now - 7_200.0 - 1.5 * 86_400.0 * f64::from(i - 4));
            r.input = match i % 4 {
                0 => "alerts",
                1 => "unifi",
                2 => "truenas",
                _ => "agents",
            };
            rows.push(r);
        }
        rows.sort_by(|a, b| b.created.partial_cmp(&a.created).unwrap_or(std::cmp::Ordering::Equal));
        rows
    }

    /// Yesterday's date, `YYYY-MM-DD`, by the console's clock.
    fn yesterday(now: f64) -> String {
        let day = (now / 86_400.0).floor() - 1.0;
        crate::logic::format_time(Some(day * 86_400.0)).chars().take(10).collect()
    }

    /// The keys a newer manager adds to its health record (2026-11-27): the daily sample, the
    /// coordinator's checks and the brake, how far each kind of closing is, whether the owner's
    /// answers count, disk, backup, inputs waiting, standing back, caps, coverage and per-sensor
    /// detail. The quiet day has a sample with nothing to draw; the waiting day two cases to
    /// check and one of the coordinator's checks to confirm; the wrong day adds a brake, low disk,
    /// a high case waiting for room and a sensor whose detail was shortened.
    fn newer_keys(&self, health: &mut Json) {
        use crate::case_fixtures::DemoCase;
        let day = ((self.now / 86_400.0).floor() as u64).max(30);
        let (waiting, draw) = match self.state {
            DemoState::Quiet => (json!([]), json!({"day": day - 1, "drawn_at": self.now - 30_000.0, "candidates": 0, "chosen": 0, "note": "nothing_to_draw"})),
            _ => (
                json!([
                    {"case_id": DemoCase::RoutineSudo.id(), "class": "repeat_of_closed", "day": day - 1, "sampled_day": day - 1},
                    {"case_id": DemoCase::NotAsked.id(), "class": "unreviewed_after_a_day", "day": day - 1, "sampled_day": day - 1},
                ]),
                json!({"day": day - 1, "drawn_at": self.now - 30_000.0, "candidates": 30, "chosen": 2, "note": "drawn"}),
            ),
        };
        let wrong = self.state == DemoState::Wrong;
        let quiet = self.state == DemoState::Quiet;
        let class = |confirmed: u64, owner: u64, coordinator: u64, disagreements: u64, braked: bool| {
            json!({"confirmed": confirmed, "needed": 100, "by": {"owner": owner, "coordinator": coordinator}, "disagreements": disagreements,
                   "disagreements_by": {"owner": disagreements.min(1), "coordinator": disagreements.saturating_sub(1)},
                   "not_counted": {"owner": 0, "coordinator": if braked { 4 } else { 0 }}, "coordinator_braked": braked, "words": "made-up words"})
        };
        let brake_waiting = if quiet {
            json!([])
        } else {
            json!([{"week": (day - 8) / 7, "case_id": DemoCase::NotAsked.id(), "class": "unreviewed_after_a_day", "coordinator_said": "agree",
                    "answer": "right", "reason": "A routine nightly job on a test machine; nothing changed outside it."}])
        };
        let Some(map) = health.as_object_mut() else { return };
        if let Some(closing) = map.get_mut("closing").and_then(Json::as_object_mut) {
            // Decisions held, each once, and each reason's holds by what they rest on.
            match self.state {
                DemoState::Quiet => {
                    closing.insert("held_today".into(), json!(0));
                    closing.insert("held_counted".into(), json!("whole"));
                    closing.insert("never_holds_today_by_basis".into(), json!({}));
                }
                DemoState::Waiting => {
                    closing.insert("held_today".into(), json!(1));
                    closing.insert("held_counted".into(), json!("whole"));
                    closing.insert("never_holds_today_by_basis".into(), json!({"never_first_appearance": {"fact": 1, "not_supplied": 0}}));
                }
                DemoState::Wrong => {
                    closing.insert("held_today".into(), json!(2));
                    closing.insert("held_counted".into(), json!("whole"));
                    closing.insert("never_holds_today_by_basis".into(), json!({
                        "never_high_or_critical": {"fact": 2, "not_supplied": 0}, "never_first_appearance": {"fact": 0, "not_supplied": 1}}));
                }
            }
            closing.insert("samples".into(), json!({"closes_nothing": true, "start_day": day - 20, "draws": [draw], "waiting_for_check": waiting.as_array().map_or(0, Vec::len), "waiting": waiting}));
            closing.insert("caps".into(), json!({"mode": "trial", "closes_nothing": true, "max_per_machine_per_day": 20, "max_per_pattern_per_day": 10,
                "over_today": {"machine": if wrong { 3 } else { 0 }, "pattern": if wrong { 2 } else { 0 }, "any": if wrong { 4 } else { 0 }},
                "machines_over_today": if wrong { json!([{"machine": "files.example", "would_close": 23}]) } else { json!([]) },
                "rules_over_today": if wrong { json!([{"rule": "5402", "would_close": 12}]) } else { json!([]) }}));
        }
        map.insert("checks".into(), json!({
            "count_owner": false, "count_coordinator": !quiet, "coordinator_classes": if quiet { json!([]) } else { json!(["unreviewed_after_a_day"]) },
            "leaves_trial_by_itself": false,
            "classes": {
                "site_binding": class(0, 0, 0, 0, false),
                "repeat_of_closed": class(if quiet { 0 } else { 3 }, if quiet { 0 } else { 3 }, 0, 0, false),
                "model_expected": class(0, 0, 0, 0, false),
                "unreviewed_after_a_day": class(if quiet { 0 } else { 42 }, if quiet { 0 } else { 5 }, if quiet { 0 } else { 37 }, if wrong { 3 } else { 0 }, wrong),
            },
            "coordinator": {"total": 120, "today": 4, "said_wrong_today": 0, "read_to": 120, "state": "reading",
                "brake": {"on": !quiet, "per_week": 5, "last_draw": null, "waiting": brake_waiting},
                "brakes_in_force": if wrong { json!([{"class": "unreviewed_after_a_day", "day": day - 2, "id": format!("unreviewed_after_a_day:{}", day - 2)}]) } else { json!([]) }},
            "errors": 0, "last_error": null,
        }));
        map.insert("owner_checks".into(), json!({"counted": false, "state": "reading", "total": 6, "today": 1, "said_wrong_today": 0}));
        if quiet {
            return;
        }
        map.insert("backup".into(), json!({"known": true, "running": wrong, "finished_seconds_ago": 20_000}));
        map.insert("disk".into(), json!({"checked_at": self.now - 300.0, "failures": 0, "places": if wrong {
            json!({"state": {"free_bytes": 700_000_000_u64, "size_bytes": 16_000_000_000_u64, "free_percent": 4.3, "state": "low"},
                   "backups": {"free_bytes": 1_900_000_000_u64, "size_bytes": 16_000_000_000_u64, "free_percent": 11.8, "state": "warning"}})
        } else { json!({}) }}));
        if wrong {
            map.insert("input_waiting".into(), json!({
                "main": {"waiting": true, "since": self.now - 700.0, "seconds": 660, "highest_level": "high", "waits_by_level": {}, "longest_seconds": 660, "reserve_admitted": 1},
                "agents": {"waiting": true, "since": self.now - 2_400.0, "seconds": 2_360, "highest_level": "low", "urgent_ahead_admitted": 0}}));
            if let Some(p) = map.get_mut("pressure").and_then(Json::as_object_mut) {
                p.insert("paused_now".into(), json!(true));
                p.insert("paused_since".into(), json!(self.now - 900.0));
            } else {
                map.insert("pressure".into(), json!({"enabled": true, "paused_now": true, "paused_since": self.now - 900.0}));
            }
            map.insert("health_shortened".into(), json!({"devices": 1, "members": 2, "bytes_before": 63_000, "limit": 61_440}));
        }
        if let Some(devices) = map.get_mut("agent_devices").and_then(Json::as_object_mut) {
            // Folders a sensor cannot watch are not seen: only on the wrong day. The manager
            // always writes the totals.
            if wrong {
                devices.insert("watch_holes".into(), json!({"sensors": 2, "folders_by_reason": {"capacity": 5, "reader_missing": 1}, "root_readers_not_working": 1}));
            }
            if let Some(named) = devices.get_mut("named").and_then(Json::as_array_mut) {
                if let Some(h) = named.get_mut(0).and_then(|d| d.get_mut("health")).and_then(Json::as_object_mut) {
                    h.insert("fim_loss".into(), json!({"recovered": 2, "recovered_last_ms": null, "unrecovered": 0, "open_ms": null, "latched_only_fim_loss": false}));
                }
                // A root reader not working is trouble: only on the wrong day.
                if wrong && let Some(h) = named.get_mut(2).and_then(|d| d.get_mut("health")).and_then(Json::as_object_mut) {
                    h.insert("fim_reader".into(), json!("missing"));
                    h.insert("fim_holes".into(), json!({"reader_missing": 1}));
                }
                if wrong {
                    if let Some(h) = named.get_mut(2).and_then(|d| d.get_mut("health")).and_then(Json::as_object_mut) {
                        h.insert("failing_sources".into(), json!([["journal", "journal_source_silent"]]));
                        h.insert("failing_count".into(), json!(1));
                    }
                    if let Some(d) = named.get_mut(0).and_then(Json::as_object_mut) {
                        d.insert("shortened".into(), json!(true));
                    }
                    // A sensor that reports and keeps a record of an earlier interruption: history.
                    if let Some(h) = named.get_mut(0).and_then(|d| d.get_mut("health")).and_then(Json::as_object_mut) {
                        h.insert("fault_latched".into(), json!(true));
                        h.insert("fault_latched_seconds".into(), json!(90_000));
                        h.insert("fault_kinds".into(), json!([["uplink_incomplete", 7, 1_200]]));
                        h.insert("rich_age_seconds".into(), json!(45));
                    }
                }
            }
        }
    }

    /// One named sensor as the health record reports it.
    fn sensor(id: &str, name: &str, silent: u64) -> Json {
        json!({"agent_id": id, "name": name, "delivered": true, "silent_seconds": silent, "named_seconds": 864_000,
               "health": {"seen": true, "age_seconds": 30, "fault_latched": false, "sources_reported": true,
                          "failing_sources": [], "failing_count": 0, "sources_omitted": 0}})
    }
}

impl crate::live::LiveSource for DemoLive {
    /// Quiet hours from ten at night to seven in the morning (UTC), and on the wrong day a
    /// maintenance window for the next hour.
    fn ops_state(&self) -> crate::live::LiveReading<crate::ops_state::OpsState> {
        let quiet = crate::ops_state::QuietWindow { enabled: true, start_utc_minute: 22 * 60, end_utc_minute: 7 * 60, wake_on_high: true };
        let now = self.now.floor() as i64;
        // On the hour, so a page shown twice in a walk reads the same.
        let maintenance_until = (self.state == DemoState::Wrong).then_some((now / 3_600 + 2) * 3_600);
        crate::live::LiveReading::Available(crate::ops_state::OpsState { away_until: None, maintenance_until, quiet: Some(quiet), unreadable: vec![] })
    }

    /// One draft waiting, except on the quiet day.
    fn routine_drafts(&self) -> crate::live::LiveReading<Vec<crate::ops_state::RoutineDraft>> {
        if self.state == DemoState::Quiet {
            return crate::live::LiveReading::Available(vec![]);
        }
        let draft = crate::ops_state::RoutineDraft {
            seq: 7,
            // 22:30 the evening before: fixed for the day, so the page does not move between looks.
            asked_at: (self.now.floor() as i64 / 86_400) * 86_400 - 5_400,
            actor: "owner".into(),
            case_id: "sample-routine-case".into(),
            host: "files.example".into(),
            rule: "5402".into(),
            note: "Nightly backup job runs sudo".into(),
        };
        crate::live::LiveReading::Available(vec![draft])
    }

    fn resource_plan(&self) -> crate::live::LiveReading<spud_proto::host_resources::HostResourcesConfig> {
        use spud_proto::host_resources::{HostResourcesConfig, ProgramHostResources, ResourcePreset, SensorHostBudget};
        let workstation = SensorHostBudget {
            ram_target_mb: 128, ram_ceiling_mb: 160, cpu_cores: 1.5, blackbox_max_mib: 10_240, worker_threads: 2,
        };
        crate::live::LiveReading::Available(HostResourcesConfig {
            program_host: ProgramHostResources::from_preset(ResourcePreset::Balanced),
            sensors: [("002".into(), workstation)].into(),
            ..Default::default()
        })
    }

    fn health(&self) -> crate::live::LiveReading<Json> {
        let wrong = self.state == DemoState::Wrong;
        let waiting = self.state != DemoState::Quiet;
        let printer_silent = if wrong { 7_200 } else { 45 };
        let truenas = if wrong {
            json!({"state": "error", "bytes_behind": 0, "lines_read": 120, "admitted": 1, "rejected": {}, "paused_polls": 0, "gaps": 0, "last_error": "file_vanished"})
        } else {
            json!({"state": "following", "bytes_behind": 0, "lines_read": 120, "admitted": 1, "rejected": {}, "paused_polls": 0, "gaps": 0, "last_error": null})
        };
        let never = match self.state {
            DemoState::Quiet => json!({}),
            DemoState::Waiting => json!({"never_first_appearance": 1}),
            DemoState::Wrong => json!({"never_high_or_critical": 2, "never_first_appearance": 1}),
        };
        let ms = (self.now.max(0.0) * 1000.0) as u64;
        // Wave 26C: the black boxes, as the manager's storage view reports them.
        let boxes = json!([
            {"device": "ab".repeat(32), "used_mib": 4864, "cap_mib": 5120, "fill_percent": 95, "segments": 12, "state": "recording", "mode": "retain_until_clear", "received_ms": ms, "held": true, "pending_pull": false, "last_audit_ms": ms.saturating_sub(86_400_000), "last_audit_status": "clean"},
            {"device": "ef".repeat(32), "used_mib": 2355, "cap_mib": 5120, "fill_percent": 46, "segments": 6, "state": if wrong { "paused_free_space" } else { "recording" }, "mode": "overwrite_oldest", "received_ms": ms, "held": false, "pending_pull": wrong, "last_audit_ms": null, "last_audit_status": null},
            {"device": "cd".repeat(32), "used_mib": 1920, "cap_mib": 10240, "fill_percent": 18, "segments": 3, "state": "recording", "mode": "overwrite_oldest", "received_ms": ms, "held": false, "pending_pull": false, "last_audit_ms": ms.saturating_sub(3_600_000), "last_audit_status": "clean"},
        ]);
        let summary = json!({"sensors": 3, "shown": 3, "omitted": 0, "held": 1, "pending_pull": u64::from(wrong), "fill_90_percent": 1, "needs_attention": 1 + u64::from(wrong)});
        let last = json!({"audit_id": "bba-0d5e2c71", "device": "cd".repeat(32), "trigger_kind": "quiet_day", "utc_day": Self::yesterday(self.now), "status": "clean", "findings": 0, "chain_ok": true, "created_ms": ms.saturating_sub(3_660_000), "completed_ms": ms.saturating_sub(3_600_000)});
        let agents = json!({"state": "following", "bytes_behind": 0, "lines_read": 4_120, "admitted": 4_100, "rejected": {"malformed": 2}, "paused_polls": 0, "gaps": 0, "last_error": null,
            "blackbox_storage": boxes, "blackbox_storage_summary": summary, "last_blackbox_audit": last});
        let mut health = json!({
            "host_resources": {
                "preset": "balanced", "threads": {"fixed": 4}, "worker_threads": 4, "multi_thread": true,
                "max_blocking_threads": 8, "memory_budget_mib": 512, "cpu_cores": 2.0, "sqlite_cache_kib": 65536,
                "max_concurrent_ai_reviews": 2, "ingest_batch_limit": 256
            },
            "generated_at": self.now - 40.0, "mode": "shadow_live", "publication": "none", "model": if matches!(self.model, DemoModel::FailedCheck | DemoModel::NotConfigured) { "none" } else { "configured_models" }, "execution": "none",
            "source": {"offset": 48_213, "bytes_behind": 0, "finishing_replaced_file": false},
            "counters": {"admitted": 312, "duplicates": 4},
            "hot_cases": {"incomplete": 2, "needs_review": if waiting { 1 } else { 0 }, "pending": if wrong { 1 } else { 0 }},
            "hot_capacity_events": 20_000, "hot_bytes": 1_843_200, "hot_hold_seconds": 86_400,
            "paused_polls": 0, "store_waits": 1, "holding_batch": false, "skipped_after_wait": 0, "upkeep_failures": 0, "last_upkeep_error": null,
            "cold": {"waiting_records": 12, "archive_file_bytes": 262_144, "sealed_parts": 3, "part_limit": 64, "sealed_records": 900, "sealed_bytes": 3_145_728},
            "notifications": {"sent": 18, "failed": 0, "would_notify_batches_since_start": 2, "by_state": {"sent": 18, "pending": 2}},
            "feeds": {
                "agents": agents,
                "unifi": {"state": "following", "bytes_behind": 2_048, "lines_read": 980, "admitted": 975, "rejected": {}, "paused_polls": 3, "gaps": 1, "last_error": null},
                "truenas": truenas,
            },
            "agent_devices": {
                "silent_after_seconds": 900,
                "named": [Self::sensor("001", "files.example", 20), Self::sensor("002", "desk.example", 75), Self::sensor("003", "printer.example", printer_silent)],
                "unnamed": {"devices": 0, "silent": 0},
                "health_records": {"read": 410, "malformed": 0, "scan_jumps": 0, "last_error": null},
                // The manager always writes the totals; the wrong day's are set in `newer_keys`.
                "watch_holes": {"sensors": 0, "folders_by_reason": {}, "root_readers_not_working": 0},
            },
            "agent_cases": {
                "mode": "shadow", "undecided": 0, "decided": 4_100,
                "announcements": {"live": 1, "announced": 2, "mismatch": if waiting { 3 } else { 0 }, "note_error": null,
                                  "unresolved": if waiting { 1 } else { 0 }, "not_comparable": if waiting { 2 } else { 0 }, "removals_completed": 0,
                                  "unresolved_list": if waiting { json!([["files.example", "/etc/example/app.conf", "other_content", 900]]) } else { json!([]) }},
                "high_today": if wrong { json!({"count": 12, "groups": [["desk.example", "5402", 12]], "more": 0, "more_groups": 0, "rule_words": {"5402": "Sudo to root."}, "counted": "whole"}) } else { json!({"count": 0, "groups": [], "more": 0, "counted": "whole"}) },
                "admission": {"pending": 0, "admitted": 0, "duplicates": 0, "refused": 0},
                "holding": false, "hold_reason": null, "holds_since_start": 0, "last_error": null,
            },
            "closing": {
                "mode": "shadow", "day": 20_387,
                "classes": {
                    "site_binding": {"stored_mode": "shadow", "since_day": 20_380, "mode_in_force": "shadow", "would_close_today": 30},
                    "repeat_of_closed": {"stored_mode": "shadow", "since_day": 20_381, "mode_in_force": "shadow", "would_close_today": 7},
                },
                "decided_today": 41, "stays_open_no_class_today": 2, "unreviewed_not_old_enough_today": 1,
                "never_holds_today": never, "not_decided_today": {},
                "first_appearances_today": 2, "ledger_bytes": 8_192, "go_live_min_would_close": 500,
                "errors": 0, "skipped_paused": 0, "refused_live": 0,
            },
            "actions": {"mode": "shadow", "classes": {"block_address": {"decided_today": 2, "would_act_today": 0}}},
            "review": self.review(),
            "review_front": self.review_front(),
            "brief": {"writer": {"last_day": Self::yesterday(self.now), "failures": 0, "last_error": null}},
            "coverage_gaps": 0,
        });
        self.newer_keys(&mut health);
        crate::live::LiveReading::Available(health)
    }

    fn cases(&self, q: &crate::live::LiveCaseQuery) -> crate::live::LiveReading<crate::live::LiveCasePage> {
        // The long-term store of this made-up manager is always busy: the list shows how a store
        // that cannot be read looks.
        if q.store == crate::live::CaseStore::Sealed {
            return crate::live::LiveReading::Busy;
        }
        let rows: Vec<crate::live::LiveCaseRow> = self
            .rows()
            .into_iter()
            .filter(|_| q.store == crate::live::CaseStore::Hot)
            .filter(|r| q.state.is_none_or(|s| r.state == s))
            .filter(|r| q.severity.is_none_or(|s| r.severity.as_deref() == Some(s)))
            .filter(|r| q.input.is_none_or(|i| r.input == i))
            .collect();
        let total = rows.len();
        let offset = usize::try_from(q.offset()).unwrap_or(usize::MAX);
        let page: Vec<crate::live::LiveCaseRow> = rows.into_iter().skip(offset).take(crate::live::PAGE_SIZE as usize).collect();
        crate::live::LiveReading::Available(crate::live::LiveCasePage {
            total: Some(total as u64),
            has_more: offset.saturating_add(page.len()) < total,
            rows: page,
            sealed_scope: None,
        })
    }

    fn brief(&self) -> crate::live::LiveReading<Json> {
        crate::live::LiveReading::Available(self.brief_on(1))
    }

    fn briefs(&self, n: usize) -> crate::live::LiveReading<Vec<Json>> {
        crate::live::LiveReading::Available((1..=Self::BRIEFS).take(n).map(|ago| self.brief_on(ago)).collect())
    }

    fn brief_days(&self) -> crate::live::LiveReading<Vec<String>> {
        crate::live::LiveReading::Available((1..=Self::BRIEFS).filter_map(|ago| self.brief_on(ago).get("day").and_then(Json::as_str).map(str::to_owned)).collect())
    }

    fn brief_of(&self, day: &str) -> crate::live::LiveReading<Option<Json>> {
        crate::live::LiveReading::Available((1..=Self::BRIEFS).map(|ago| self.brief_on(ago)).find(|b| b.get("day").and_then(Json::as_str) == Some(day)))
    }

    fn site_machines(&self) -> crate::live::LiveReading<Vec<crate::machines::SiteMachine>> {
        let machine = |id: &str, device: &str, protected: bool, role: &str| crate::machines::SiteMachine {
            agent_id: id.into(),
            device: Some(device.repeat(32)),
            protected: Some(protected),
            role: Some(role.into()),
        };
        crate::live::LiveReading::Available(vec![
            machine("001", "ab", true, "storage"),
            machine("002", "cd", false, "workstation"),
            machine("003", "ef", false, "server"),
        ])
    }

    /// Made-up counts for the charts: a quiet day with one busy evening, and the wrong day's
    /// printer over its memory limit.
    fn dash(&self) -> crate::live::LiveReading<crate::live::DashFigures> {
        use crate::views::charts::VerdictDay;
        let wrong = self.state == DemoState::Wrong;
        let day = |label: &str, routine, look, suspicious, no_answer| VerdictDay { label: label.into(), routine, look, suspicious, no_answer };
        let load = |machine: &str, rss_bytes: u64, cpu_cores: f64, protected| crate::live::MachineLoad { machine: machine.into(), rss_bytes: Some(rss_bytes), cpu_cores: Some(cpu_cores), protected };
        crate::live::LiveReading::Available(crate::live::DashFigures {
            alerts_by_period: Some(vec![3, 2, 4, 2, 5, 9, 6, 4, 7, if wrong { 14 } else { 6 }, 5, 3]),
            connections_by_hour: Some(vec![
                410, 380, 352, 340, 365, 420, 610, 930, 1_240, 1_310, 1_280, 1_190, 1_330, 1_270, 1_215, 1_180, 1_260, 1_420, 1_690, 1_810, 1_540, 1_120, 760, 520,
            ]),
            connections_day: None,
            connections_by_type: Some(vec![
                ("HTTPS".into(), 14_820),
                ("DNS".into(), 5_410),
                ("NTP".into(), 1_260),
                ("SSH".into(), 640),
                ("SMB".into(), 420),
                ("mDNS".into(), 300),
                ("ICMP".into(), 122),
            ]),
            verdict_week: Some(vec![
                day("Mon", 41, 3, 0, 1),
                day("Tue", 38, 5, 1, 0),
                day("Wed", 44, 2, 0, 2),
                day("Thu", 52, 6, 1, 0),
                day("Fri", 47, 4, 0, 1),
                day("Sat", 29, 1, 0, 0),
                day("Sun", 33, 2, if wrong { 2 } else { 0 }, 1),
            ]),
            machine_load: Some(vec![
                load("files.example", 21_400_000, 0.08, true),
                load("desk.example", 17_900_000, 0.04, false),
                load("printer.example", if wrong { 34_600_000 } else { 19_200_000 }, if wrong { 0.31 } else { 0.05 }, false),
            ]),
        })
    }

    fn qualification(&self) -> crate::live::LiveReading<crate::model::CheckFile> {
        let bound = |name: &str, measured: &str, required: &str, holds: bool| json!({"name": name, "measured": measured, "required": required, "holds": holds});
        let (report, in_use) = match self.model {
            DemoModel::NotConfigured => return crate::live::LiveReading::Unavailable("qualification_not_supplied"),
            DemoModel::Advice => (
                demo_check_report(21, 8, 15, 6, 1, json!([
                    bound("first_attempt_success", "0.905", "0.95", false),
                    bound("citation_validity", "1", "0.9", true),
                    bound("beats_rules_only_v2", "57.1", "61.9", false),
                ]), false),
                Some(true),
            ),
            DemoModel::FailedCheck => (
                demo_check_report(21, 8, 13, 5, 2, json!([
                    bound("first_attempt_success", "0.857", "0.95", false),
                    bound("citation_validity", "1", "0.9", true),
                    bound("beats_rules_only_v2", "52", "61.9", false),
                ]), false),
                None,
            ),
            _ => (
                demo_check_report(21, 8, 20, 8, 0, json!([
                    bound("first_attempt_success", "1", "0.95", true),
                    bound("citation_validity", "1", "0.9", true),
                    bound("beats_rules_only_v2", "85.7", "61.9", true),
                ]), true),
                Some(true),
            ),
        };
        crate::live::LiveReading::Available(crate::model::CheckFile {
            report,
            written_at: Some(self.now - 2.0 * 86_400.0),
            set_note: Some("Made-up logins and privilege changes, with planted instructions".into()),
            evidence_version: Some(2),
            in_use,
        })
    }
    fn case(&self, id: &str) -> crate::live::LiveReading<Option<crate::live::LiveCase>> {
        if let Some(case) = crate::case_fixtures::DemoCase::from_id(id) {
            return crate::live::LiveReading::Available(Some(case.case(self.now)));
        }
        if id != Self::case_id() {
            return crate::live::LiveReading::Available(None);
        }
        let severity = if self.state == DemoState::Wrong { "high" } else { "medium" };
        crate::live::LiveReading::Available(Some(crate::live::LiveCase {
            id: Self::case_id(),
            store: crate::live::CaseStore::Hot,
            part: None,
            input: "agents",
            state: "needs_review".into(),
            attempts: Some(1),
            severity: Some(severity.into()),
            created: Some(self.now - 600.0),
            updated: Some(self.now - 300.0),
            archived: None,
            fields: vec![
                ("Machine", "files.example".into()),
                ("Program", "/usr/bin/example-tool --serve".into()),
                ("User", "root".into()),
            ],
            limitations: vec!["no_session_record".into()],
            result_status: None,
            result_reason: None,
            result_summary: None,
            notification: Some("pending".into()),
            shadow_event_sha256: None,
            digest_verified: true,
        }))
    }

    fn case_evidence(&self, id: &str) -> crate::live::LiveReading<Option<crate::case_detail::SentEvidence>> {
        crate::case_fixtures::DemoCase::from_id(id)
            .map_or(crate::live::LiveReading::Unavailable(crate::case_detail::EVIDENCE_NOT_SUPPLIED), |c| c.evidence(self.now))
    }

    fn case_review(&self, id: &str) -> crate::live::LiveReading<crate::case_detail::CaseReview> {
        crate::case_fixtures::DemoCase::from_id(id)
            .map_or(crate::live::LiveReading::Unavailable(crate::case_detail::REVIEW_NOT_SUPPLIED), |c| c.review(self.now))
    }

    fn case_rules(&self, id: &str) -> crate::live::LiveReading<crate::case_detail::RulesConclusion> {
        crate::case_fixtures::DemoCase::from_id(id)
            .map_or(crate::live::LiveReading::Unavailable(crate::case_detail::RULES_NOT_SUPPLIED), |c| c.rules(self.now))
    }

    fn case_actions(&self, id: &str) -> crate::live::LiveReading<Vec<crate::case_detail::SystemStep>> {
        crate::case_fixtures::DemoCase::from_id(id)
            .map_or(crate::live::LiveReading::Unavailable(crate::case_detail::ACTIONS_NOT_SUPPLIED), |c| c.steps(self.now))
    }

    fn case_front(&self, id: &str) -> crate::live::LiveReading<Option<crate::front_line::FrontLineAnswer>> {
        crate::case_fixtures::DemoCase::from_id(id)
            .map_or(crate::live::LiveReading::Unavailable(crate::front_line::FRONT_NOT_SUPPLIED), |c| c.front(self.now))
    }
    fn settings(&self) -> crate::live::LiveReading<crate::settings::Settings> {
        crate::live::LiveReading::Available(crate::settings_fixtures::demo())
    }

    fn notifications(&self, _: &crate::live::LiveNotificationQuery) -> crate::live::LiveReading<crate::live::LiveNotifications> {
        let row = |i: u32, state: &str, error: Option<&str>| crate::live::LiveNotificationRow {
            event_id: if i == 0 { Self::case_id() } else { format!("evt-{:064x}", 0x51_u64 + u64::from(i)) },
            severity: "high".into(),
            state: state.into(),
            attempts: i64::from(i),
            created: Some(self.now - 500.0 * f64::from(i + 1)),
            published: (state == "sent").then_some(self.now - 400.0 * f64::from(i + 1)),
            last_error: error.map(str::to_owned),
        };
        crate::live::LiveReading::Available(crate::live::LiveNotifications {
            by_state: vec![("sent".into(), 18), ("failed".into(), 1), ("pending".into(), 2)],
            rows: vec![row(0, "pending", None), row(1, "sent", None), row(2, "failed", Some("send_timeout"))],
            has_more: false,
        })
    }

    fn source(&self) -> crate::live::LiveReading<crate::live::LiveSourceReport> {
        crate::live::LiveReading::Available(crate::live::LiveSourceReport {
            inputs: vec![
                crate::live::LiveInput { name: "feed:agents".into(), offset: 48_213, discarding: false, updated: Some(self.now - 40.0), counters: vec![("admitted".into(), 4_100)], behind: Some(0) },
                crate::live::LiveInput { name: "feed:router".into(), offset: 9_870, discarding: false, updated: Some(self.now - 45.0), counters: vec![], behind: Some(2_048) },
            ],
            gaps: vec![crate::live::LiveGap { source: "feed:router".into(), reason: "rotated_before_read".into(), offset: 9_000, lost_bytes: Some(512), observed: Some(self.now - 3_600.0) }],
            gaps_total: 1,
            devices: crate::live::LiveReading::Available(vec![
                crate::live::LiveDevice { device: "ab".repeat(32), epoch: 2, last_sequence: 4_100, last_seen: Some(self.now - 30.0), stored: 4_100, sequence_gaps: 0 },
                crate::live::LiveDevice { device: "cd".repeat(32), epoch: 1, last_sequence: 880, last_seen: Some(self.now - 900.0), stored: 875, sequence_gaps: 1 },
            ]),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use spud_proto::types::CaseId;

    #[test]
    fn example_proposal_is_valid_for_the_example_case() {
        let case = CaseId::from_event(&example_event());
        let card = spud_remediate::decision_card::project(&case, Some(EXAMPLE_PROPOSAL)).unwrap();
        assert_eq!(card.as_value().get("status").and_then(|v| v.as_str()), Some("proposed_plan"));
        assert_eq!(card.as_value().get("can_apply").and_then(|v| v.as_bool()), Some(false));
    }

    #[test]
    fn fixtures_hold_only_example_names() {
        let text = String::from_utf8_lossy(EXAMPLE_PROPOSAL).into_owned();
        for forbidden in ["10.", "192.168.", "172.16.", "NODE", "9901"] {
            assert!(!text.contains(forbidden), "proposal fixture contains {forbidden}");
        }
        // The only guest number the proposal may carry is the example one.
        let proposal: serde_json::Value = serde_json::from_slice(EXAMPLE_PROPOSAL).unwrap();
        assert_eq!(proposal["target"]["vmid"], 100);
        assert_eq!(proposal["computed"]["blast_radius"]["vmids"], serde_json::json!([100]));
        let file = format!("{:?}", example_case_file());
        for forbidden in ["10.", "192.168.", "172.16.", "NODE", "9901"] {
            assert!(!file.contains(forbidden));
        }
    }
}
