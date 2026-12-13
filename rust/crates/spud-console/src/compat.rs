//! The release and recovery compatibility report: one role's current and target release, the
//! rollback pin, the state objects recovery needs, the detection checkpoint's rule counts and
//! the coupling to the peer roles that run the same `spudd` build, checked by a pure function
//! ([`check`]) for the hazards that make an upgrade one-way or a rollback impossible.
//!
//! The manager, the gateway and the live console are subcommands of one `spudd` binary, so a
//! coupled peer runs the same build: its version and, when stated, its binary digest must equal
//! the target's, and a binary path the roles share is a hazard of its own
//! ([`Hazard::SharedBinaryCoupling`]).
//!
//! A manifest is evidence about compatibility, not proof of a successful restore. The report
//! says so every time it is drawn. It never installs, switches, restores or rolls back anything.
//!
//! The report is strictly optional. The offline overview carries a `release_compat` member only
//! when its manifest file is configured ([`crate::api::Config::release_compat_manifest`]); without
//! the member the report is not drawn at all and every page is as before.
//!
//! Rules as in [`crate::ai_budget`]: pure; the JSON held to [`COMPAT_JSON_LIMITS`] on disk and in
//! memory; complete markup held to [`MAX_COMPAT_HTML_BYTES`]; a malformed or self-contradicting
//! manifest refused whole; every input string a narrow code, redacted and made safe ([`shown`]) and
//! escaped by Maud.
//! The verdict is computed here; a manifest cannot state its own.

use std::collections::BTreeSet;

use maud::{Markup, html};
use serde::Deserialize;
use serde_json::{Value, json};
use spud_proto::strict::Limits;

use crate::ai_budget::{Envelope, Unavailable, envelope, is_code};
use crate::bounded_json;
use crate::logic::{Tone, format_time};
use crate::redact::shown;
use crate::views::{badge, card, notice, safe_text};

/// The schema the manifest names.
pub const COMPAT_SCHEMA: &str = "spudguard.release_compat/v1";
/// Largest manifest read, in bytes.
pub const MAX_COMPAT_JSON_BYTES: usize = 32 * 1024;
/// Strict JSON limits for the manifest, on disk and in memory.
pub const COMPAT_JSON_LIMITS: Limits = Limits {
    max_bytes: MAX_COMPAT_JSON_BYTES,
    max_depth: 6,
    max_string_bytes: 256,
    max_container_items: 32,
    max_total_values: 1024,
    allow_floats: false,
};
/// Complete markup ceiling, checked after rendering; an over-long report is refused, never cut.
pub const MAX_COMPAT_HTML_BYTES: usize = 48 * 1024;
/// Most state objects listed.
pub const MAX_STATE_OBJECTS: usize = 16;
/// The highest rule count a detection checkpoint may name.
pub const MAX_CHECKPOINT_RULES: u8 = 64;

/// The fixed statement the report always carries.
pub const NOT_A_RESTORE: &str = "A manifest is evidence about compatibility, not proof of a successful restore.";

/// Fixed safe refusal; no input text or nested error is retained.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
#[error("{code}")]
pub struct CompatError {
    code: &'static str,
}

impl CompatError {
    /// Stable safe code only.
    pub fn code(&self) -> &'static str {
        self.code
    }
}

const FORMAT: CompatError = CompatError { code: "release_compat_input_format" };
const BOUND: CompatError = CompatError { code: "release_compat_input_bound" };
const UNSUPPORTED: CompatError = CompatError { code: "release_compat_unsupported" };
const HTML_BOUND: CompatError = CompatError { code: "release_compat_html_bound" };

type Result<T> = std::result::Result<T, CompatError>;

// ------------------------------------------------------------------ schema

/// A role a release is for.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Role {
    /// The manager (`spudd`).
    Manager,
    /// The gateway.
    Gateway,
    /// The console.
    Console,
    /// The flow collector.
    Flowd,
    /// An endpoint sensor.
    Sensor,
}

impl Role {
    const fn words(self) -> &'static str {
        match self {
            Role::Manager => "Manager",
            Role::Gateway => "Gateway",
            Role::Console => "Console",
            Role::Flowd => "Flow collector",
            Role::Sensor => "Sensor",
        }
    }
}

/// The manifest, as the producer wrote it. Unknown members are refused.
#[derive(Clone, Debug, PartialEq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Manifest {
    /// [`COMPAT_SCHEMA`].
    pub schema: String,
    /// When the producer made it (Unix seconds).
    pub generated_at_unix: u64,
    /// The role this manifest is for.
    pub role: Role,
    /// The release running now.
    pub current: Release,
    /// The release to install.
    pub target: Release,
    /// What a rollback would run.
    #[serde(default)]
    pub rollback: Option<Rollback>,
    /// State objects recovery needs.
    #[serde(default)]
    pub state: Vec<StateObject>,
    /// The detection checkpoint's rule counts (the manager's one-way policy upgrade).
    #[serde(default)]
    pub checkpoint: Option<Checkpoint>,
    /// The peer the role must match (manager, gateway and live console run the same `spudd` build).
    #[serde(default)]
    pub coupling: Option<Coupling>,
}

/// One release of the role.
#[derive(Clone, Debug, PartialEq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Release {
    /// A version code (a commit or release name).
    pub version: String,
    /// SHA-256 of the binary, 64 lowercase hex.
    pub binary_sha256: String,
    /// SHA-256 of the configuration in use, 64 lowercase hex.
    #[serde(default)]
    pub config_sha256: Option<String>,
    /// The state schema version it reads and writes.
    pub schema_version: u32,
}

/// What a rollback would run.
#[derive(Clone, Debug, PartialEq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Rollback {
    /// SHA-256 of the pinned rollback binary.
    #[serde(default)]
    pub binary_sha256: Option<String>,
    /// A pinned rollback image or release code.
    #[serde(default)]
    pub image_pin: Option<String>,
    /// The checkpoint rule count the rollback binary reads.
    #[serde(default)]
    pub checkpoint_rules: Option<u8>,
    /// The state schema version the rollback binary reads.
    #[serde(default)]
    pub schema_version: Option<u32>,
}

/// One state object recovery needs.
#[derive(Clone, Debug, PartialEq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StateObject {
    /// Its name (for example `shadow-queue.sqlite` or `models.toml`).
    pub name: String,
    /// Whether recovery needs it.
    pub required: bool,
    /// Whether it was found.
    pub present: bool,
    /// SHA-256 of the object now.
    #[serde(default)]
    pub sha256: Option<String>,
    /// SHA-256 of a protected copy taken before the upgrade.
    #[serde(default)]
    pub backup_sha256: Option<String>,
}

/// The detection checkpoint's rule counts.
#[derive(Clone, Debug, PartialEq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Checkpoint {
    /// Rules in the checkpoint the state holds now.
    pub state_rules: u8,
    /// Rules the target release reads (and writes after adopting the state).
    pub target_reader_rules: u8,
    /// SHA-256 of the protected state copy taken before the upgrade.
    #[serde(default)]
    pub pre_upgrade_backup_sha256: Option<String>,
}

/// The peer this role must match. Allowed pairs: manager and gateway either way, and the live
/// console to the manager (all three are subcommands of the one `spudd` binary).
#[derive(Clone, Debug, PartialEq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Coupling {
    /// The peer's role.
    pub peer_role: Role,
    /// The version the peer runs.
    pub peer_version: String,
    /// Whether both must run the same version.
    pub same_version_required: bool,
    /// SHA-256 of the binary the peer runs. With `same_version_required` it must equal the
    /// target's `binary_sha256`: the peer runs the same `spudd` build, so the same version with a
    /// different digest is a mismatch, not a match.
    #[serde(default)]
    pub peer_binary_sha256: Option<String>,
    /// Whether this role and the peer run the binary from one shared path. `Some(true)` is
    /// [`Hazard::SharedBinaryCoupling`]; absent means not stated.
    #[serde(default)]
    pub shared_binary_path: Option<bool>,
}

// ------------------------------------------------------------------ verdict and hazards

/// The report's verdict, least to most severe.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Verdict {
    /// No hazard found in this manifest.
    Compatible,
    /// The upgrade is one-way; a protected pre-upgrade copy is named and needed for any way back.
    OneWayUpgradeBackupRequired,
    /// The manifest does not state enough to judge.
    Unqualified,
    /// Something recovery needs is missing.
    MissingRecoveryDependency,
    /// The target cannot read what is there, or its peer does not match.
    IncompatibleReader,
}

impl Verdict {
    /// The stable code.
    pub const fn code(self) -> &'static str {
        match self {
            Verdict::Compatible => "compatible",
            Verdict::OneWayUpgradeBackupRequired => "one_way_upgrade_backup_required",
            Verdict::Unqualified => "unqualified",
            Verdict::MissingRecoveryDependency => "missing_recovery_dependency",
            Verdict::IncompatibleReader => "incompatible_reader",
        }
    }

    const fn words(self) -> (&'static str, Tone, &'static str) {
        match self {
            Verdict::Compatible => ("No hazard found", Tone::Info, "This manifest shows no compatibility hazard. That is not a tested upgrade or restore."),
            Verdict::OneWayUpgradeBackupRequired => ("One-way upgrade", Tone::Warn, "The way back needs the protected pre-upgrade copy restored, not only the old binary."),
            Verdict::Unqualified => ("Unqualified", Tone::Unknown, "The manifest does not state enough to judge compatibility."),
            Verdict::MissingRecoveryDependency => ("Missing recovery dependency", Tone::Bad, "Something recovery needs is missing; there is no safe way back as stated."),
            Verdict::IncompatibleReader => ("Incompatible reader", Tone::Bad, "The target cannot read what is there, or its coupled peer does not match."),
        }
    }
}

/// A hazard the check found.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Hazard {
    /// The target reads an older state schema than the current release wrote.
    SchemaDowngrade,
    /// The target reads fewer checkpoint rules than the state holds (for example 8 to 7).
    CheckpointReaderTooOld,
    /// The target adopts the checkpoint and rewrites it with more rules (for example 7 to 8); the
    /// pre-upgrade copy is named.
    CheckpointOneWayBacked,
    /// As above, with no pre-upgrade copy named.
    CheckpointOneWayUnbacked,
    /// The rollback binary reads fewer checkpoint rules than the target writes; the pre-upgrade
    /// copy is named.
    RollbackCheckpointBacked,
    /// The rollback binary reads fewer checkpoint rules than the target writes (or than the state
    /// holds), and no pre-upgrade copy it can read is named.
    RollbackCheckpointUnbacked,
    /// The rollback binary's checkpoint rule count is not stated while a checkpoint is.
    RollbackCheckpointNotStated,
    /// A rollback binary is pinned but the state schema it reads is not stated.
    RollbackSchemaNotStated,
    /// The target raises the state schema; every required state object has a protected copy.
    SchemaUpgradeBacked,
    /// The target raises the state schema; a required state object has no protected copy.
    SchemaUpgradeUnbacked,
    /// The rollback binary reads an older schema than the target writes, with no copy it can read.
    RollbackSchemaTooOld,
    /// No rollback binary is pinned.
    RollbackPinMissing,
    /// The rollback pin is the target binary itself, so there is no way back.
    RollbackPinIsTarget,
    /// A required state object is missing.
    RequiredStateMissing,
    /// The manager's manifest does not state its checkpoint.
    CheckpointNotStated,
    /// The coupled peer must run the same build and its version or binary digest differs.
    CouplingMismatch,
    /// The gateway or manager manifest does not state its coupled peer.
    CouplingNotStated,
    /// This role and its peer run one binary from a shared path: installing the target replaces
    /// the running peer's executable, and the peer's next start runs the target (and a rollback
    /// of this role rolls the peer back too). Neither role has a way back of its own.
    SharedBinaryCoupling,
}

impl Hazard {
    /// The verdict this hazard alone gives.
    pub const fn verdict(self) -> Verdict {
        use Hazard::*;
        match self {
            SchemaDowngrade | CheckpointReaderTooOld | CouplingMismatch => Verdict::IncompatibleReader,
            CheckpointOneWayUnbacked | RollbackCheckpointUnbacked | SchemaUpgradeUnbacked | RollbackSchemaTooOld
            | RollbackPinMissing | RollbackPinIsTarget | RequiredStateMissing => Verdict::MissingRecoveryDependency,
            // The peer's recovery depends on the same file this upgrade overwrites: a dependency
            // missing from the stated, per-role way back, until the paths are separated.
            SharedBinaryCoupling => Verdict::MissingRecoveryDependency,
            RollbackCheckpointNotStated | RollbackSchemaNotStated | CheckpointNotStated | CouplingNotStated => Verdict::Unqualified,
            CheckpointOneWayBacked | RollbackCheckpointBacked | SchemaUpgradeBacked => Verdict::OneWayUpgradeBackupRequired,
        }
    }

    /// The stable code.
    pub const fn code(self) -> &'static str {
        use Hazard::*;
        match self {
            SchemaDowngrade => "schema_downgrade",
            CheckpointReaderTooOld => "checkpoint_reader_too_old",
            CheckpointOneWayBacked => "checkpoint_one_way_backed",
            CheckpointOneWayUnbacked => "checkpoint_one_way_unbacked",
            RollbackCheckpointBacked => "rollback_checkpoint_backed",
            RollbackCheckpointUnbacked => "rollback_checkpoint_unbacked",
            RollbackCheckpointNotStated => "rollback_checkpoint_not_stated",
            RollbackSchemaNotStated => "rollback_schema_not_stated",
            SchemaUpgradeBacked => "schema_upgrade_backed",
            SchemaUpgradeUnbacked => "schema_upgrade_unbacked",
            RollbackSchemaTooOld => "rollback_schema_too_old",
            RollbackPinMissing => "rollback_pin_missing",
            RollbackPinIsTarget => "rollback_pin_is_target",
            RequiredStateMissing => "required_state_missing",
            CheckpointNotStated => "checkpoint_not_stated",
            CouplingMismatch => "coupling_mismatch",
            CouplingNotStated => "coupling_not_stated",
            SharedBinaryCoupling => "shared_binary_coupling",
        }
    }

    /// Its plain words.
    pub const fn words(self) -> &'static str {
        use Hazard::*;
        match self {
            SchemaDowngrade => "The target reads an older state schema than the current release wrote; it would refuse or misread the state.",
            CheckpointReaderTooOld => "The target reads fewer detection rules than the stored checkpoint holds; an older reader refuses a newer checkpoint.",
            CheckpointOneWayBacked => "The target adopts the detection checkpoint and rewrites it with more rules. After that an older release refuses it; the named pre-upgrade copy is the way back.",
            CheckpointOneWayUnbacked => "The target adopts the detection checkpoint and rewrites it with more rules, and no pre-upgrade copy is named. After the upgrade there is no way back.",
            RollbackCheckpointBacked => "The pinned rollback binary reads fewer detection rules than the target writes; rolling back needs the named pre-upgrade copy restored first.",
            RollbackCheckpointUnbacked => "The pinned rollback binary reads fewer detection rules than the target writes, and no pre-upgrade copy it can read is named.",
            RollbackCheckpointNotStated => "The rollback binary's detection rule count is not stated, so a rollback's reading of the checkpoint cannot be judged.",
            RollbackSchemaNotStated => "The state schema the pinned rollback binary reads is not stated, so a rollback's reading of the state cannot be judged.",
            SchemaUpgradeBacked => "The target raises the state schema. Every required state object names a protected copy; the way back restores those copies.",
            SchemaUpgradeUnbacked => "The target raises the state schema and a required state object names no protected copy.",
            RollbackSchemaTooOld => "The pinned rollback binary reads an older state schema than the target writes, and no protected copy at a schema it reads is named for every required object.",
            RollbackPinMissing => "No rollback binary is pinned.",
            RollbackPinIsTarget => "The rollback pin is the target binary itself, so it is no way back.",
            RequiredStateMissing => "A state object recovery needs was not found.",
            CheckpointNotStated => "The manager's manifest does not state its detection checkpoint's rule counts.",
            CouplingMismatch => "This role and its coupled peer must run the same build and the manifest shows a different version or binary digest.",
            CouplingNotStated => "The manifest does not state the coupled gateway or manager version.",
            SharedBinaryCoupling => "This role and its coupled peer run one binary from a shared path: installing the target replaces the running peer's program, and the peer's next start runs it. Neither role can be upgraded or rolled back on its own.",
        }
    }
}

/// The check's result.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Report {
    /// The most severe verdict of any hazard, or compatible.
    pub verdict: Verdict,
    /// Each hazard found, once, with the state object it names when it names one.
    pub hazards: Vec<(Hazard, Option<String>)>,
}

fn is_sha256(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn opt_sha(s: &Option<String>) -> Result<()> {
    if s.as_deref().is_some_and(|s| !is_sha256(s)) { Err(FORMAT) } else { Ok(()) }
}

fn check_release(r: &Release) -> Result<()> {
    if !is_code(&r.version) || !is_sha256(&r.binary_sha256) {
        return Err(FORMAT);
    }
    opt_sha(&r.config_sha256)
}

impl Manifest {
    /// Shape rules (not hazards): schema, codes, hashes, bounds, unique names, valid pairings.
    pub fn validate(&self) -> Result<()> {
        if self.schema != COMPAT_SCHEMA {
            return Err(UNSUPPORTED);
        }
        check_release(&self.current)?;
        check_release(&self.target)?;
        if let Some(r) = &self.rollback {
            opt_sha(&r.binary_sha256)?;
            if r.image_pin.as_deref().is_some_and(|p| !is_code(p)) || r.checkpoint_rules.is_some_and(|n| n == 0 || n > MAX_CHECKPOINT_RULES) {
                return Err(FORMAT);
            }
        }
        if self.state.len() > MAX_STATE_OBJECTS {
            return Err(BOUND);
        }
        let mut names = BTreeSet::new();
        for s in &self.state {
            if !is_code(&s.name) || !names.insert(s.name.as_str()) {
                return Err(FORMAT);
            }
            opt_sha(&s.sha256)?;
            opt_sha(&s.backup_sha256)?;
            if !s.present && s.sha256.is_some() {
                return Err(FORMAT);
            }
        }
        if let Some(c) = &self.checkpoint {
            if self.role != Role::Manager {
                return Err(UNSUPPORTED);
            }
            if [c.state_rules, c.target_reader_rules].iter().any(|n| *n == 0 || *n > MAX_CHECKPOINT_RULES) {
                return Err(FORMAT);
            }
            opt_sha(&c.pre_upgrade_backup_sha256)?;
        }
        if let Some(c) = &self.coupling {
            let pair = matches!(
                (self.role, c.peer_role),
                (Role::Manager, Role::Gateway) | (Role::Gateway, Role::Manager) | (Role::Console, Role::Manager)
            );
            if !pair {
                return Err(UNSUPPORTED);
            }
            if !is_code(&c.peer_version) {
                return Err(FORMAT);
            }
            opt_sha(&c.peer_binary_sha256)?;
        }
        Ok(())
    }
}

/// The pure compatibility check: every hazard the manifest shows, and the verdict.
pub fn check(m: &Manifest) -> Report {
    let mut hazards: Vec<(Hazard, Option<String>)> = Vec::new();
    let mut add = |h: Hazard, subject: Option<&str>| {
        let entry = (h, subject.map(str::to_owned));
        if !hazards.contains(&entry) {
            hazards.push(entry);
        }
    };

    // Schema. "Backed" is never vacuous: at least one required object, and every one names a
    // protected copy. The schema-upgrade and rollback-schema checks share this one predicate.
    let required_backed = m.state.iter().any(|s| s.required) && m.state.iter().filter(|s| s.required).all(|s| s.backup_sha256.is_some());
    if m.target.schema_version < m.current.schema_version {
        add(Hazard::SchemaDowngrade, None);
    } else if m.target.schema_version > m.current.schema_version {
        add(if required_backed { Hazard::SchemaUpgradeBacked } else { Hazard::SchemaUpgradeUnbacked }, None);
    }

    // Required state.
    for s in m.state.iter().filter(|s| s.required && !s.present) {
        add(Hazard::RequiredStateMissing, Some(&s.name));
    }

    // Rollback pin.
    let rollback_binary = m.rollback.as_ref().and_then(|r| r.binary_sha256.as_deref());
    match rollback_binary {
        None => add(Hazard::RollbackPinMissing, None),
        Some(pin) if pin == m.target.binary_sha256 => add(Hazard::RollbackPinIsTarget, None),
        Some(_) => {}
    }
    // A rollback older than the target is safe only by restoring protected copies taken at a
    // schema it reads: the target raised the schema, the rollback reads the current one, and
    // every required object names a copy.
    // A pinned rollback that does not state its schema cannot be judged.
    match m.rollback.as_ref().and_then(|r| r.schema_version) {
        None if rollback_binary.is_some() => add(Hazard::RollbackSchemaNotStated, None),
        None => {}
        Some(rs)
            if rs < m.target.schema_version
                && !(m.target.schema_version > m.current.schema_version && rs >= m.current.schema_version && required_backed) =>
        {
            add(Hazard::RollbackSchemaTooOld, None)
        }
        Some(_) => {}
    }

    // The detection checkpoint (the manager's one-way policy upgrade, for example 7 to 8 rules).
    match &m.checkpoint {
        None if m.role == Role::Manager => add(Hazard::CheckpointNotStated, None),
        None => {}
        Some(c) => {
            let backed = c.pre_upgrade_backup_sha256.is_some();
            if c.target_reader_rules < c.state_rules {
                add(Hazard::CheckpointReaderTooOld, None);
            } else if c.target_reader_rules > c.state_rules {
                add(if backed { Hazard::CheckpointOneWayBacked } else { Hazard::CheckpointOneWayUnbacked }, None);
            }
            match m.rollback.as_ref().and_then(|r| r.checkpoint_rules) {
                None if rollback_binary.is_some() => add(Hazard::RollbackCheckpointNotStated, None),
                None => {}
                // The pre-upgrade copy helps only a rollback that reads the stored rule count.
                Some(n) if n < c.target_reader_rules => {
                    let usable = backed && n >= c.state_rules;
                    add(if usable { Hazard::RollbackCheckpointBacked } else { Hazard::RollbackCheckpointUnbacked }, None);
                }
                Some(n) if n < c.state_rules => add(Hazard::RollbackCheckpointUnbacked, None),
                Some(_) => {}
            }
        }
    }

    // Coupling to a peer of the same `spudd` build. The gateway and the manager must state it; the
    // console may (it is served by the manager's binary).
    match &m.coupling {
        None if matches!(m.role, Role::Manager | Role::Gateway) => add(Hazard::CouplingNotStated, None),
        None => {}
        Some(c) => {
            let digest_differs = c.peer_binary_sha256.as_deref().is_some_and(|d| d != m.target.binary_sha256);
            if c.same_version_required && (c.peer_version != m.target.version || digest_differs) {
                add(Hazard::CouplingMismatch, None);
            }
            if c.shared_binary_path == Some(true) {
                add(Hazard::SharedBinaryCoupling, None);
            }
        }
    }

    hazards.sort();
    let verdict = hazards.iter().map(|(h, _)| h.verdict()).max().unwrap_or(Verdict::Compatible);
    Report { verdict, hazards }
}

/// Strictly parse and validate manifest bytes (the file route).
pub fn manifest_from_bytes(bytes: &[u8]) -> Result<Value> {
    let value = bounded_json::parse(bytes, &COMPAT_JSON_LIMITS).ok_or(BOUND)?;
    manifest_from_value(&value)?;
    Ok(value)
}

/// Re-bound and validate a manifest value already in memory.
pub fn manifest_from_value(value: &Value) -> Result<Manifest> {
    let value = bounded_json::rebound(value, &COMPAT_JSON_LIMITS).ok_or(BOUND)?;
    let manifest = Manifest::deserialize(&value).map_err(|_| FORMAT)?;
    manifest.validate()?;
    Ok(manifest)
}

/// The overview's `release_compat` member: the validated manifest, or why it is not available.
pub fn member(read: std::result::Result<Vec<u8>, Unavailable>) -> Value {
    match read.and_then(|bytes| manifest_from_bytes(&bytes).map_err(|_| Unavailable::Invalid)) {
        Ok(manifest) => json!({"status": "available", "manifest": manifest}),
        Err(why) => json!({"status": "unavailable", "reason": why.code()}),
    }
}

// ------------------------------------------------------------------ render

fn hash(s: Option<&str>) -> Markup {
    match s {
        Some(h) => html! { code { (safe_text(h, 64)) } },
        None => html! { span.not-known { "not stated" } },
    }
}

fn row(label: &str, value: Markup) -> Markup {
    html! { div.kv-row { dt { (label) } dd { (value) } } }
}

fn release(label: &str, r: &Release) -> Markup {
    html! {
        h3 { (label) }
        dl.kv {
            (row("Version", html! { code { (shown(&r.version, 96)) } }))
            (row("Binary SHA-256", hash(Some(&r.binary_sha256))))
            (row("Configuration SHA-256", hash(r.config_sha256.as_deref())))
            (row("State schema", html! { data.num value=(r.schema_version) { (r.schema_version) } }))
        }
    }
}

fn yes_no(b: bool) -> &'static str {
    if b { "yes" } else { "no" }
}

/// The report, from a validated manifest.
pub fn render_manifest(m: &Manifest) -> Result<Markup> {
    m.validate()?;
    let report = check(m);
    let (verdict, tone, sentence) = report.verdict.words();
    let markup = html! {
        section.card aria-label="Release and recovery compatibility" id="release-compat" {
            header.card-head { h2 { "Release and recovery compatibility" } p.card-sub { "Owner-private; read-only report" } }
            (notice(Tone::Unknown, "Not a restore.", NOT_A_RESTORE))
            p { strong { "Verdict: " } (badge(tone, verdict)) ". " (sentence) " " span.fine { "(" code { (report.verdict.code()) } ")" } }
            p.fine { "Role: " (m.role.words()) ". Manifest made " (format_time(Some(m.generated_at_unix as f64))) ". The verdict is computed by this console from the manifest; the manifest's producer is not authenticated." }
            @if !report.hazards.is_empty() {
                h3 { "Hazards" }
                ul { @for (h, subject) in &report.hazards {
                    li {
                        (badge(h.verdict().words().1, h.verdict().words().0)) ": " (h.words())
                        @if let Some(s) = subject { " " code { (shown(s, 96)) } }
                    }
                } }
            }
            (release("Current release", &m.current))
            (release("Target release", &m.target))
            h3 { "Rollback" }
            @match &m.rollback {
                None => p { span.not-known { "No rollback is stated." } },
                Some(r) => dl.kv {
                    (row("Binary SHA-256", hash(r.binary_sha256.as_deref())))
                    (row("Image pin", match &r.image_pin { Some(p) => html! { code { (shown(p, 96)) } }, None => html! { span.not-known { "not stated" } } }))
                    (row("Checkpoint rules it reads", match r.checkpoint_rules { Some(n) => html! { data.num value=(n) { (n) } }, None => html! { span.not-known { "not stated" } } }))
                    (row("State schema it reads", match r.schema_version { Some(n) => html! { data.num value=(n) { (n) } }, None => html! { span.not-known { "not stated" } } }))
                },
            }
            @if let Some(c) = &m.checkpoint {
                h3 { "Detection checkpoint" }
                dl.kv {
                    (row("Rules in the stored checkpoint", html! { data.num value=(c.state_rules) { (c.state_rules) } }))
                    (row("Rules the target reads and writes", html! { data.num value=(c.target_reader_rules) { (c.target_reader_rules) } }))
                    (row("Pre-upgrade protected copy", hash(c.pre_upgrade_backup_sha256.as_deref())))
                }
            }
            @if let Some(c) = &m.coupling {
                h3 { "Coupled peer" }
                dl.kv {
                    (row("Peer", html! { (c.peer_role.words()) }))
                    (row("Peer version", html! { code { (shown(&c.peer_version, 96)) } }))
                    (row("Same version required", html! { (yes_no(c.same_version_required)) }))
                    (row("Peer binary SHA-256", hash(c.peer_binary_sha256.as_deref())))
                    (row("Shared binary path", match c.shared_binary_path { Some(b) => html! { (yes_no(b)) }, None => html! { span.not-known { "not stated" } } }))
                }
            }
            h3 { "State objects recovery needs" }
            @if m.state.is_empty() {
                p { span.not-known { "None listed." } }
            } @else {
                table.stack {
                    thead { tr { th scope="col" { "Object" } th scope="col" { "Required" } th scope="col" { "Found" } th scope="col" { "Protected copy" } } }
                    tbody { @for s in &m.state {
                        tr {
                            th scope="row" { code { (shown(&s.name, 96)) } }
                            td data-label="Required" { (yes_no(s.required)) }
                            td data-label="Found" { (yes_no(s.present)) }
                            td data-label="Protected copy" { (hash(s.backup_sha256.as_deref())) }
                        }
                    } }
                }
            }
            p.fine { "Nothing here installs, switches, restores or rolls back anything. A named protected copy is a claim about a copy, not a restore that was tried." }
        }
    };
    if markup.0.len() > MAX_COMPAT_HTML_BYTES {
        return Err(HTML_BOUND);
    }
    Ok(markup)
}

fn fallback(body: &str) -> Markup {
    card("Release and recovery compatibility", Some("Owner-private; read-only report"), html! {
        (notice(Tone::Unknown, "The compatibility report is not shown.", body))
        p.fine { (NOT_A_RESTORE) }
    })
}

/// The report for the overview's `release_compat` member: `None` when the member is absent (the
/// report is not drawn at all), else the report or a fixed fail-closed notice.
pub fn render_member(member: Option<&Value>) -> Option<Markup> {
    const NOT_VALIDATED: &str = "The manifest could not be validated. No compatibility is inferred from it.";
    Some(match envelope(member?, "manifest") {
        Envelope::Available(manifest) => match manifest_from_value(manifest).and_then(|m| render_manifest(&m)) {
            Ok(m) => m,
            Err(_) => fallback(NOT_VALIDATED),
        },
        Envelope::Unavailable(Unavailable::Missing) => fallback("The configured manifest file is missing."),
        Envelope::Unavailable(Unavailable::Unreadable) => fallback("The configured manifest file could not be read as a private file."),
        Envelope::Unavailable(Unavailable::Invalid) => fallback("The configured manifest was refused."),
        Envelope::Malformed => fallback(NOT_VALIDATED),
    })
}

#[cfg(test)]
#[path = "compat_tests.rs"]
mod tests;
