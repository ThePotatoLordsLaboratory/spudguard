//! Release change-impact and onboarding summaries: a pure, opt-in projection.
//!
//! Off by default. Only the opt-in page [`crate::opt_in::OptInPage::ReleaseImpact`]
//! calls this module, and only when its document is configured
//! ([`crate::api::Config::release_onboarding_input`]); no overview or other page
//! reads it. A caller that wants a summary hands [`summarize`] the bytes of one
//! already obtained JSON document; with no document the answer is `Ok(None)`
//! and nothing is shown.
//!
//! The summary is derived only from the structured, bounded fields of that
//! document, checked against closed vocabularies and fixed identifier
//! grammars. It holds no free prose, reads no file, clock, network or store,
//! and never grants execution, cutover or approval. Every status it can show
//! is a reading of the receipts supplied: it never says that something is
//! deployed, running or safe, and never infers live coverage from
//! configuration.
//!
//! Fail-closed: a document over its bounds, with an unknown field, a float,
//! a duplicate, an identifier outside its grammar or two claims that
//! contradict each other is refused as a whole with one fixed code. No input
//! text is kept in the refusal.

#![forbid(unsafe_code)]

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use spud_proto::strict::{self, Limits, ParseErrorKind};

use crate::validate::is_sha256_hex;

/// Schema of the input document.
pub const INPUT_SCHEMA: &str = "spudguard.release_onboarding_input/v1";
/// Schema of the projected summary.
pub const SUMMARY_SCHEMA: &str = "spudguard.release_onboarding_summary/v1";
/// Largest accepted input document.
pub const MAX_INPUT_BYTES: usize = 64 * 1024;
/// Most onboarding targets in one document.
pub const MAX_TARGETS: usize = 32;
/// Most gates on one target.
pub const MAX_GATES: usize = 16;
/// Most services named in one change.
pub const MAX_SERVICES: usize = 32;
/// Most rollback or recovery dependency checks in one change.
pub const MAX_DEPENDENCIES: usize = 32;
/// Longest name or label (bytes, ASCII only).
pub const MAX_NAME_BYTES: usize = 48;
/// Longest receipt identifier (bytes, ASCII only).
pub const MAX_RECEIPT_ID_BYTES: usize = 64;

/// The fixed limits sentence carried by every summary.
pub const LIMITS_TEXT: &str = "Derived only from the receipts in the supplied document. \
    This is not a live check: it does not show what is running on any machine, \
    and it grants no permission to change, switch or approve anything.";

const LIMITS: Limits = Limits {
    max_bytes: MAX_INPUT_BYTES,
    max_depth: 8,
    max_string_bytes: 128,
    max_container_items: 64,
    max_total_values: 8192,
    allow_floats: false,
};

/// Fixed, input-free refusal.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
#[error("{code}")]
pub struct ReleaseOnboardingError {
    code: &'static str,
}

impl ReleaseOnboardingError {
    /// Stable, log-safe code.
    pub fn code(&self) -> &'static str {
        self.code
    }
}

type Result<T> = std::result::Result<T, ReleaseOnboardingError>;

const FORMAT: ReleaseOnboardingError = ReleaseOnboardingError { code: "release_onboarding_input_format" };
const BOUND: ReleaseOnboardingError = ReleaseOnboardingError { code: "release_onboarding_input_bound" };
const UNSUPPORTED: ReleaseOnboardingError = ReleaseOnboardingError { code: "release_onboarding_unsupported" };
const IDENTIFIER: ReleaseOnboardingError = ReleaseOnboardingError { code: "release_onboarding_identifier" };
const CONTRADICTION: ReleaseOnboardingError = ReleaseOnboardingError { code: "release_onboarding_contradiction" };
const EMPTY: ReleaseOnboardingError = ReleaseOnboardingError { code: "release_onboarding_empty" };
const OUTPUT: ReleaseOnboardingError = ReleaseOnboardingError { code: "release_onboarding_output" };

// ---------------------------------------------------------------------------
// Input (private; every struct refuses unknown fields)
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Input {
    schema: String,
    #[serde(default)]
    change_impact: Option<ChangeInput>,
    #[serde(default)]
    onboarding: Option<OnboardingInput>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ReceiptInput {
    id: String,
    sha256: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ReleaseInput {
    commit: String,
    artifact_sha256: String,
    schema_version: u32,
    rule_version: u32,
    checkpoint_version: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
enum CompatClaim {
    Unchanged,
    TwoWay,
    OneWay,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CompatInput {
    schema: CompatClaim,
    rules: CompatClaim,
    checkpoint: CompatClaim,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct BackupInput {
    receipt: ReceiptInput,
    verified: bool,
    covers_commit: String,
    covers_artifact_sha256: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ServiceInput {
    name: String,
    effect: ServiceEffect,
}

#[derive(Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
enum CheckInput {
    Passed,
    Failed,
    NotRun,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct DependencyInput {
    name: String,
    check: CheckInput,
    #[serde(default)]
    receipt: Option<ReceiptInput>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RollbackInput {
    target_commit: String,
    #[serde(default)]
    rehearsal_receipt: Option<ReceiptInput>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct EvidenceInput {
    #[serde(default)]
    implemented: Option<ReceiptInput>,
    #[serde(default)]
    reviewed: Option<ReceiptInput>,
    #[serde(default)]
    qualified: Option<ReceiptInput>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ChangeInput {
    role: Role,
    current: ReleaseInput,
    candidate: ReleaseInput,
    compat: CompatInput,
    #[serde(default)]
    backup: Option<BackupInput>,
    services: Vec<ServiceInput>,
    dependencies: Vec<DependencyInput>,
    rollback: RollbackInput,
    evidence: EvidenceInput,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ItemInput {
    state: ItemState,
    #[serde(default)]
    receipt: Option<ReceiptInput>,
}

#[derive(Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
enum GateInputState {
    Open,
    Cleared,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct GateInput {
    name: String,
    state: GateInputState,
    #[serde(default)]
    receipt: Option<ReceiptInput>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct TargetInput {
    label: String,
    role: Role,
    custody: ItemInput,
    qualification: ItemInput,
    telemetry: ItemInput,
    black_box: ItemInput,
    gates: Vec<GateInput>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct OnboardingInput {
    targets: Vec<TargetInput>,
}

// ---------------------------------------------------------------------------
// Output (the projection; fields are crate-visible, built only by `summarize`)
// ---------------------------------------------------------------------------

/// A SpudGuard role, from a closed list.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Role {
    /// The manager.
    Manager,
    /// The gateway.
    Gateway,
    /// The console.
    Console,
    /// An endpoint sensor.
    Sensor,
    /// The separate network traffic sensor.
    NetworkSensor,
}

impl Role {
    /// Plain words for the page.
    pub fn words(self) -> &'static str {
        match self {
            Role::Manager => "Manager",
            Role::Gateway => "Gateway",
            Role::Console => "Console",
            Role::Sensor => "Sensor",
            Role::NetworkSensor => "Network sensor",
        }
    }
}

/// A bounded reference to a receipt: an identifier and the receipt's SHA-256.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize)]
pub struct ReceiptRef {
    pub(crate) id: String,
    pub(crate) sha256: String,
}

/// One side of the change, as its descriptor says.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Release {
    pub(crate) commit: String,
    pub(crate) artifact_sha256: String,
    pub(crate) schema_version: u32,
    pub(crate) rule_version: u32,
    pub(crate) checkpoint_version: u32,
}

/// Which versioned state a transition is about.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum StateKind {
    /// Stored schema.
    Schema,
    /// Rule set.
    Rules,
    /// Checkpoint format.
    Checkpoint,
}

impl StateKind {
    /// Plain words for the page.
    pub fn words(self) -> &'static str {
        match self {
            StateKind::Schema => "Schema",
            StateKind::Rules => "Rules",
            StateKind::Checkpoint => "Checkpoint",
        }
    }
}

/// How a version moves, derived from the two descriptors and the compatibility report.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Direction {
    /// Upgrade the report calls two-way.
    UpgradeTwoWay,
    /// Upgrade the report calls one-way: the old build cannot read the new state.
    UpgradeOneWay,
    /// Candidate is older than current.
    Downgrade,
}

/// One changed version.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Transition {
    pub(crate) kind: StateKind,
    pub(crate) from: u32,
    pub(crate) to: u32,
    pub(crate) direction: Direction,
}

/// What the supplied backup receipt shows.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum BackupState {
    /// A verified backup receipt bound to the current commit and artifact.
    Verified,
    /// A backup receipt is supplied but is not verified or not bound to the current release.
    Unqualified,
    /// No backup receipt.
    Missing,
}

/// The backup, as its receipt shows.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Backup {
    pub(crate) state: BackupState,
    pub(crate) receipt: Option<ReceiptRef>,
}

/// What a change does to one service.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ServiceEffect {
    /// Restarted by the change.
    Restarted,
    /// Reloaded without a restart.
    Reloaded,
    /// Not touched.
    Untouched,
}

/// One named service.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Service {
    pub(crate) name: String,
    pub(crate) effect: ServiceEffect,
}

/// The state of a rollback or recovery dependency check.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CheckState {
    /// Passed, with a receipt.
    Passed,
    /// Failed.
    Failed,
    /// Not run.
    NotRun,
}

/// One rollback or recovery dependency check.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Dependency {
    pub(crate) name: String,
    pub(crate) check: CheckState,
    pub(crate) receipt: Option<ReceiptRef>,
}

/// A hazard derived from the supplied fields.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(tag = "hazard", rename_all = "snake_case")]
pub enum Hazard {
    /// One-way upgrade with no verified backup receipt for the current release. Blocking.
    OneWayWithoutVerifiedBackup {
        /// The state.
        kind: StateKind,
    },
    /// Candidate is older than current for this state. Blocking.
    Downgrade {
        /// The state.
        kind: StateKind,
    },
    /// A dependency check failed. Blocking.
    DependencyFailed {
        /// The check.
        name: String,
    },
    /// A dependency check was not run. Blocking.
    DependencyNotRun {
        /// The check.
        name: String,
    },
    /// The rollback target is not the current commit. Blocking.
    RollbackTargetNotCurrent,
    /// One-way upgrade; going back needs the backup restore. Not blocking.
    OneWayNeedsRestore {
        /// The state.
        kind: StateKind,
    },
    /// No rollback rehearsal receipt. Not blocking.
    RollbackNotRehearsed,
}

impl Hazard {
    /// Whether this hazard holds the change at `unqualified`.
    pub fn blocking(&self) -> bool {
        !matches!(self, Hazard::OneWayNeedsRestore { .. } | Hazard::RollbackNotRehearsed)
    }
}

/// The qualification reading of a change.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Qualification {
    /// No implementation receipt.
    Missing,
    /// A blocking hazard is present, whatever receipts exist.
    Unqualified,
    /// An implementation receipt only.
    Implemented,
    /// Implementation and review receipts.
    Reviewed,
    /// Implementation, review and qualification receipts, and no blocking hazard.
    Qualified,
}

impl Qualification {
    /// Plain words for the page.
    pub fn words(self) -> &'static str {
        match self {
            Qualification::Missing => "Missing: no implementation receipt",
            Qualification::Unqualified => "Unqualified: a blocking hazard is present",
            Qualification::Implemented => "Implemented (receipt); not reviewed",
            Qualification::Reviewed => "Reviewed (receipt); not qualified",
            Qualification::Qualified => "Qualified (receipt); no blocking hazard in this document",
        }
    }
}

/// The receipts behind the qualification reading.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Evidence {
    pub(crate) implemented: Option<ReceiptRef>,
    pub(crate) reviewed: Option<ReceiptRef>,
    pub(crate) qualified: Option<ReceiptRef>,
}

/// The change-impact summary.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct ChangeImpact {
    pub(crate) role: Role,
    pub(crate) current: Release,
    pub(crate) candidate: Release,
    pub(crate) transitions: Vec<Transition>,
    pub(crate) backup: Backup,
    pub(crate) services: Vec<Service>,
    pub(crate) dependencies: Vec<Dependency>,
    pub(crate) rollback_target_commit: String,
    pub(crate) rollback_rehearsal: Option<ReceiptRef>,
    pub(crate) hazards: Vec<Hazard>,
    pub(crate) evidence: Evidence,
    pub(crate) qualification: Qualification,
}

impl ChangeImpact {
    /// The qualification reading.
    pub fn qualification(&self) -> Qualification {
        self.qualification
    }

    /// The derived hazards, in canonical order.
    pub fn hazards(&self) -> &[Hazard] {
        &self.hazards
    }

    /// The backup reading.
    pub fn backup_state(&self) -> BackupState {
        self.backup.state
    }
}

/// The evidence state of one onboarding item.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ItemState {
    /// Observed, with a receipt.
    Observed,
    /// Supplied but not qualified.
    Unqualified,
    /// No evidence.
    Missing,
    /// Does not apply to this role (the black box on a role that is not a sensor).
    NotApplicable,
}

impl ItemState {
    /// Plain words for the page.
    pub fn words(self) -> &'static str {
        match self {
            ItemState::Observed => "Observed (receipt)",
            ItemState::Unqualified => "Unqualified",
            ItemState::Missing => "Missing",
            ItemState::NotApplicable => "Not applicable to this role",
        }
    }
}

/// One onboarding checklist item.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Item {
    pub(crate) state: ItemState,
    pub(crate) receipt: Option<ReceiptRef>,
}

/// One gate on a target.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Gate {
    pub(crate) name: String,
    pub(crate) open: bool,
    pub(crate) receipt: Option<ReceiptRef>,
}

/// One target's reading.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum TargetState {
    /// Every item observed with a receipt and no open gate.
    Observed,
    /// Some item unqualified, or a gate open.
    Unqualified,
    /// Some item missing.
    Missing,
}

impl TargetState {
    /// Plain words for the page.
    pub fn words(self) -> &'static str {
        match self {
            TargetState::Observed => "Every item observed in a receipt; no open gate in this document",
            TargetState::Unqualified => "Unqualified: an item is unqualified or a gate is open",
            TargetState::Missing => "Missing: an item has no evidence",
        }
    }
}

/// One onboarding target.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Target {
    pub(crate) label: String,
    pub(crate) role: Role,
    pub(crate) state: TargetState,
    pub(crate) custody: Item,
    pub(crate) qualification: Item,
    pub(crate) telemetry: Item,
    pub(crate) black_box: Item,
    pub(crate) gates: Vec<Gate>,
}

impl Target {
    /// The target's reading.
    pub fn state(&self) -> TargetState {
        self.state
    }
}

/// The onboarding summary.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Onboarding {
    pub(crate) targets: Vec<Target>,
}

impl Onboarding {
    /// Targets in canonical (label) order.
    pub fn targets(&self) -> &[Target] {
        &self.targets
    }
}

#[derive(Serialize)]
struct Body<'a> {
    schema: &'static str,
    limits: &'static str,
    change_impact: Option<&'a ChangeImpact>,
    onboarding: Option<&'a Onboarding>,
}

/// The whole projection.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Summary {
    pub(crate) change_impact: Option<ChangeImpact>,
    pub(crate) onboarding: Option<Onboarding>,
    pub(crate) digest: String,
}

impl Summary {
    /// The change-impact part, when supplied.
    pub fn change_impact(&self) -> Option<&ChangeImpact> {
        self.change_impact.as_ref()
    }

    /// The onboarding part, when supplied.
    pub fn onboarding(&self) -> Option<&Onboarding> {
        self.onboarding.as_ref()
    }

    /// SHA-256 (lowercase hex) of the canonical summary body.
    pub fn digest(&self) -> &str {
        &self.digest
    }

    /// The canonical JSON form: schema, limits, both parts and the digest.
    pub fn to_json(&self) -> Result<String> {
        #[derive(Serialize)]
        struct Out<'a> {
            #[serde(flatten)]
            body: Body<'a>,
            sha256: &'a str,
        }
        let out = Out { body: body(self.change_impact.as_ref(), self.onboarding.as_ref()), sha256: &self.digest };
        serde_json::to_string(&out).map_err(|_| OUTPUT)
    }
}

fn body<'a>(change_impact: Option<&'a ChangeImpact>, onboarding: Option<&'a Onboarding>) -> Body<'a> {
    Body { schema: SUMMARY_SCHEMA, limits: LIMITS_TEXT, change_impact, onboarding }
}

// ---------------------------------------------------------------------------
// Grammar checks
// ---------------------------------------------------------------------------

/// A name or label: `[a-z0-9][a-z0-9_-]{0,47}`, not all digits. No dots,
/// colons or slashes, so an address, a dotted host name or a path cannot pass.
pub(crate) fn is_name(s: &str) -> bool {
    let b = s.as_bytes();
    (1..=MAX_NAME_BYTES).contains(&b.len())
        && b.first().is_some_and(|c| c.is_ascii_lowercase() || c.is_ascii_digit())
        && b.iter().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, b'_' | b'-'))
        && !b.iter().all(u8::is_ascii_digit)
}

/// A receipt identifier: `[A-Za-z0-9][A-Za-z0-9_-]{0,63}`, not all digits.
pub(crate) fn is_receipt_id(s: &str) -> bool {
    let b = s.as_bytes();
    (1..=MAX_RECEIPT_ID_BYTES).contains(&b.len())
        && b.first().is_some_and(u8::is_ascii_alphanumeric)
        && b.iter().all(|c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'-'))
        && !b.iter().all(u8::is_ascii_digit)
}

/// A git commit: 7 to 40 lowercase hex digits.
pub(crate) fn is_commit(s: &str) -> bool {
    (7..=40).contains(&s.len()) && s.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn name(s: String) -> Result<String> {
    if is_name(&s) { Ok(s) } else { Err(IDENTIFIER) }
}

fn commit(s: String) -> Result<String> {
    if is_commit(&s) { Ok(s) } else { Err(IDENTIFIER) }
}

fn sha(s: String) -> Result<String> {
    if is_sha256_hex(&s) { Ok(s) } else { Err(IDENTIFIER) }
}

fn receipt(r: ReceiptInput) -> Result<ReceiptRef> {
    if !is_receipt_id(&r.id) {
        return Err(IDENTIFIER);
    }
    Ok(ReceiptRef { id: r.id, sha256: sha(r.sha256)? })
}

fn opt_receipt(r: Option<ReceiptInput>) -> Result<Option<ReceiptRef>> {
    r.map(receipt).transpose()
}

fn release(r: ReleaseInput) -> Result<Release> {
    Ok(Release {
        commit: commit(r.commit)?,
        artifact_sha256: sha(r.artifact_sha256)?,
        schema_version: r.schema_version,
        rule_version: r.rule_version,
        checkpoint_version: r.checkpoint_version,
    })
}

fn unique<'a>(names: impl Iterator<Item = &'a str>) -> Result<()> {
    let mut seen = BTreeSet::new();
    for n in names {
        if !seen.insert(n) {
            return Err(CONTRADICTION);
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Projection
// ---------------------------------------------------------------------------

/// The opt-in entry point. `None` (no document supplied) is `Ok(None)`: the
/// default, which shows nothing. A supplied document is projected or refused.
pub fn summarize(input: Option<&[u8]>) -> Result<Option<Summary>> {
    input.map(project).transpose()
}

/// Project one document.
pub fn project(bytes: &[u8]) -> Result<Summary> {
    if bytes.len() > MAX_INPUT_BYTES {
        return Err(BOUND);
    }
    let value = strict::parse(bytes, &LIMITS).map_err(|e| match e.kind {
        ParseErrorKind::TooLarge | ParseErrorKind::TooDeep | ParseErrorKind::Budget => BOUND,
        _ => FORMAT,
    })?;
    let input: Input = spud_proto::de::from_value(value).map_err(|_| FORMAT)?;
    if input.schema != INPUT_SCHEMA {
        return Err(UNSUPPORTED);
    }
    if input.change_impact.is_none() && input.onboarding.is_none() {
        return Err(EMPTY);
    }
    let change_impact = input.change_impact.map(change).transpose()?;
    let onboarding = input.onboarding.map(onboarding).transpose()?;
    let canonical = serde_json::to_vec(&body(change_impact.as_ref(), onboarding.as_ref())).map_err(|_| OUTPUT)?;
    let digest = hex::encode(Sha256::digest(&canonical));
    Ok(Summary { change_impact, onboarding, digest })
}

fn transition(kind: StateKind, from: u32, to: u32, claim: CompatClaim) -> Result<Option<Transition>> {
    let direction = match (from.cmp(&to), claim) {
        (std::cmp::Ordering::Equal, CompatClaim::Unchanged) => return Ok(None),
        (std::cmp::Ordering::Equal, _) | (_, CompatClaim::Unchanged) => return Err(CONTRADICTION),
        (std::cmp::Ordering::Less, CompatClaim::TwoWay) => Direction::UpgradeTwoWay,
        (std::cmp::Ordering::Less, CompatClaim::OneWay) => Direction::UpgradeOneWay,
        // A one-way downgrade is not a meaningful claim.
        (std::cmp::Ordering::Greater, CompatClaim::OneWay) => return Err(CONTRADICTION),
        (std::cmp::Ordering::Greater, CompatClaim::TwoWay) => Direction::Downgrade,
    };
    Ok(Some(Transition { kind, from, to, direction }))
}

fn change(c: ChangeInput) -> Result<ChangeImpact> {
    if c.services.len() > MAX_SERVICES || c.dependencies.len() > MAX_DEPENDENCIES {
        return Err(BOUND);
    }
    let current = release(c.current)?;
    let candidate = release(c.candidate)?;
    if current.commit == candidate.commit || current.artifact_sha256 == candidate.artifact_sha256 {
        // Either the same release twice, or one artifact claimed by two commits.
        return Err(CONTRADICTION);
    }

    let mut transitions = Vec::new();
    for (kind, from, to, claim) in [
        (StateKind::Schema, current.schema_version, candidate.schema_version, c.compat.schema),
        (StateKind::Rules, current.rule_version, candidate.rule_version, c.compat.rules),
        (StateKind::Checkpoint, current.checkpoint_version, candidate.checkpoint_version, c.compat.checkpoint),
    ] {
        transitions.extend(transition(kind, from, to, claim)?);
    }

    let backup = match c.backup {
        None => Backup { state: BackupState::Missing, receipt: None },
        Some(b) => {
            let covers_commit = commit(b.covers_commit)?;
            let covers_artifact = sha(b.covers_artifact_sha256)?;
            // Bound to the current release by equality of identity, never by order or count.
            let bound = covers_commit == current.commit && covers_artifact == current.artifact_sha256;
            let state = if b.verified && bound { BackupState::Verified } else { BackupState::Unqualified };
            Backup { state, receipt: Some(receipt(b.receipt)?) }
        }
    };

    let mut services = c
        .services
        .into_iter()
        .map(|s| Ok(Service { name: name(s.name)?, effect: s.effect }))
        .collect::<Result<Vec<_>>>()?;
    services.sort_by(|a, b| a.name.cmp(&b.name));
    unique(services.iter().map(|s| s.name.as_str()))?;

    let mut dependencies = c
        .dependencies
        .into_iter()
        .map(|d| {
            let receipt = opt_receipt(d.receipt)?;
            let check = match d.check {
                CheckInput::Passed if receipt.is_none() => return Err(CONTRADICTION),
                CheckInput::Passed => CheckState::Passed,
                CheckInput::Failed => CheckState::Failed,
                CheckInput::NotRun if receipt.is_some() => return Err(CONTRADICTION),
                CheckInput::NotRun => CheckState::NotRun,
            };
            Ok(Dependency { name: name(d.name)?, check, receipt })
        })
        .collect::<Result<Vec<_>>>()?;
    dependencies.sort_by(|a, b| a.name.cmp(&b.name));
    unique(dependencies.iter().map(|d| d.name.as_str()))?;

    let rollback_target_commit = commit(c.rollback.target_commit)?;
    let rollback_rehearsal = opt_receipt(c.rollback.rehearsal_receipt)?;

    let evidence = Evidence {
        implemented: opt_receipt(c.evidence.implemented)?,
        reviewed: opt_receipt(c.evidence.reviewed)?,
        qualified: opt_receipt(c.evidence.qualified)?,
    };
    // Levels are cumulative: a review receipt without an implementation
    // receipt (or a qualification without a review) is a contradiction.
    if (evidence.reviewed.is_some() && evidence.implemented.is_none())
        || (evidence.qualified.is_some() && evidence.reviewed.is_none())
    {
        return Err(CONTRADICTION);
    }

    let mut hazards = Vec::new();
    for t in &transitions {
        match t.direction {
            Direction::UpgradeOneWay if backup.state == BackupState::Verified => {
                hazards.push(Hazard::OneWayNeedsRestore { kind: t.kind });
            }
            Direction::UpgradeOneWay => hazards.push(Hazard::OneWayWithoutVerifiedBackup { kind: t.kind }),
            Direction::Downgrade => hazards.push(Hazard::Downgrade { kind: t.kind }),
            Direction::UpgradeTwoWay => {}
        }
    }
    for d in &dependencies {
        match d.check {
            CheckState::Failed => hazards.push(Hazard::DependencyFailed { name: d.name.clone() }),
            CheckState::NotRun => hazards.push(Hazard::DependencyNotRun { name: d.name.clone() }),
            CheckState::Passed => {}
        }
    }
    if rollback_target_commit != current.commit {
        hazards.push(Hazard::RollbackTargetNotCurrent);
    }
    if rollback_rehearsal.is_none() {
        hazards.push(Hazard::RollbackNotRehearsed);
    }
    hazards.sort();

    let qualification = if evidence.implemented.is_none() {
        Qualification::Missing
    } else if hazards.iter().any(Hazard::blocking) {
        Qualification::Unqualified
    } else if evidence.qualified.is_some() {
        Qualification::Qualified
    } else if evidence.reviewed.is_some() {
        Qualification::Reviewed
    } else {
        Qualification::Implemented
    };

    Ok(ChangeImpact {
        role: c.role,
        current,
        candidate,
        transitions,
        backup,
        services,
        dependencies,
        rollback_target_commit,
        rollback_rehearsal,
        hazards,
        evidence,
        qualification,
    })
}

fn item(i: ItemInput, not_applicable_allowed: bool) -> Result<Item> {
    let receipt = opt_receipt(i.receipt)?;
    match i.state {
        ItemState::Observed if receipt.is_none() => Err(CONTRADICTION),
        ItemState::Missing | ItemState::NotApplicable if receipt.is_some() => Err(CONTRADICTION),
        ItemState::NotApplicable if !not_applicable_allowed => Err(CONTRADICTION),
        state => Ok(Item { state, receipt }),
    }
}

fn onboarding(o: OnboardingInput) -> Result<Onboarding> {
    if o.targets.is_empty() {
        return Err(EMPTY);
    }
    if o.targets.len() > MAX_TARGETS {
        return Err(BOUND);
    }
    let mut targets = o.targets.into_iter().map(target).collect::<Result<Vec<_>>>()?;
    targets.sort_by(|a, b| a.label.cmp(&b.label));
    unique(targets.iter().map(|t| t.label.as_str()))?;
    Ok(Onboarding { targets })
}

fn target(t: TargetInput) -> Result<Target> {
    if t.gates.len() > MAX_GATES {
        return Err(BOUND);
    }
    let label = name(t.label)?;
    // The black box belongs to endpoint sensors; every other item applies to every role.
    let custody = item(t.custody, false)?;
    let qualification = item(t.qualification, false)?;
    let telemetry = item(t.telemetry, false)?;
    let black_box = item(t.black_box, t.role != Role::Sensor)?;
    let mut gates = t
        .gates
        .into_iter()
        .map(|g| {
            let receipt = opt_receipt(g.receipt)?;
            let open = match g.state {
                GateInputState::Cleared if receipt.is_none() => return Err(CONTRADICTION),
                GateInputState::Cleared => false,
                GateInputState::Open => true,
            };
            Ok(Gate { name: name(g.name)?, open, receipt })
        })
        .collect::<Result<Vec<_>>>()?;
    gates.sort_by(|a, b| a.name.cmp(&b.name));
    unique(gates.iter().map(|g| g.name.as_str()))?;

    let items = [custody.state, qualification.state, telemetry.state, black_box.state];
    let state = if items.contains(&ItemState::Missing) {
        TargetState::Missing
    } else if items.contains(&ItemState::Unqualified) || gates.iter().any(|g| g.open) {
        TargetState::Unqualified
    } else {
        TargetState::Observed
    };
    Ok(Target { label, role: t.role, state, custody, qualification, telemetry, black_box, gates })
}

#[cfg(test)]
#[path = "release_onboarding_tests.rs"]
mod tests;
