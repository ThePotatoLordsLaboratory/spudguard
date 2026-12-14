//! The console's further requests: a custom playbook pack, quiet hours, line 3's choice, an away
//! period, a maintenance window and a routine-binding draft. Each is **off** unless its own
//! switch in `[console_changes]` is on, read from the same change inbox, checked here again in
//! full, and recorded beside every other change (`manager_console_changes`).
//!
//! **One wire format.** Every value is read with the console's own reader,
//! [`OwnerRequest::parse`]: one small canonical JSON object per setting, exactly as the console
//! writes it ([`OwnerRequest::code`]), and nothing else. "Nothing asked before" is the console's
//! [`NOT_SET`].
//!
//! | Setting | Value ([`OwnerRequest`]) | Switch | Unlock | What it does |
//! |---|---|---|---|---|
//! | [`CUSTOM_PACK`] | a pack by sha256 and name (`playbook-<sha256>.toml` in `model_keys_dir`), or off | `allow_playbook_packs` | admin | the pack, checked again ([`validate_and_merge`]) and its name matched, in force in shadow only |
//! | [`QUIET_HOURS`] | a window in UTC minutes, or off | `allow_quiet_hours` | admin | in place of the notify file's, on the live path ([`crate::live::quiet`]); a critical alert always wakes |
//! | [`LINE3_AGENT`] | the site's second model, or an external agent whose secret is `line3-<sha256>.key` | `allow_line3_agent` | admin | kept for line 3, advisory only |
//! | [`AWAY_MODE`] | away for so many hours with a note, or back | `allow_ops_announcements` | admin | `announce-away` ([`crate::announce_away`]) |
//! | [`MAINTENANCE_WINDOW`] | so many minutes on the whole site or one machine, with a note, or over | `allow_ops_announcements` | admin | `announce-settings` (the site) or `announce-restart` (one machine) |
//! | [`ROUTINE_DRAFT`] | a case and a note | `allow_routine_drafts` | admin | one draft for an admin's review; **never applied** |
//!
//! **In force, and where.** The pack, the quiet hours and line 3's choice are kept in their own
//! file in the manager's state, [`FILE`] (owner-only, canonical JSON), not in the overlay: a
//! build that does not know them never reads it, and the overlay stays as it was. A request
//! that replaces one of them names the value in force as its old value
//! ([`Extensions::current_code`]: that value's canonical code, or [`NOT_SET`] with nothing in
//! force, when the value that turns it off is taken as well), or it is `stale`. A refused request
//! changes nothing, so the next one names the same old value and is taken. At start the file is read again and each item is taken only if its switch is
//! still on and it still passes its check (a pack's file still there, whole and as strict as the
//! compiled playbooks); the others are named in health and left out.
//!
//! **Nothing here can act.** A pack only narrows the compiled playbooks and runs in shadow; line
//! 3 is advice only (`execution_authority` is always `none`); an away period only raises; a
//! maintenance window only lists a change daily; a draft waits for an admin, who applies it out of
//! band, or not at all.
use super::ConsoleChangesSection;
use crate::announce::reason_ok;
use serde::{Deserialize, Serialize};
use serde_json::{Value as Json, json};
use spud_ai::escalation::{ExternalAgentAuth, ExternalAgentConfig, ExternalAgentKind, Line3TargetMode, MAX_ESCALATIONS_PER_HOUR};
use spud_console::changes::{ChainedChange, NOT_SET};
use spud_console::owner_requests::{AgentAuth, Connector, ExternalAgent, Line3Target, OwnerRequest, QuietHours};
use spud_notify::quiet_hours::QuietHoursConfig;
use spud_response::scenario_playbooks::custom::{EffectivePlaybookSet, MAX_CUSTOM_PLAYBOOK_BYTES, parse_custom_pack_toml, validate_and_merge};
use spud_store::StoreError;
use spud_store::fs::{ModeRule, check_private_dir, read_private_file_bounded};
use std::path::Path;

/// A custom playbook pack.
pub const CUSTOM_PACK: &str = "playbooks.custom_pack";
/// Quiet hours.
pub const QUIET_HOURS: &str = "notifications.quiet_hours";
/// Line 3's choice.
pub const LINE3_AGENT: &str = "models.line3_agent";
/// An away period.
pub const AWAY_MODE: &str = "ops.away_mode";
/// A maintenance window.
pub const MAINTENANCE_WINDOW: &str = "ops.maintenance_window";
/// A routine-binding draft.
pub const ROUTINE_DRAFT: &str = "routine.draft";
/// Every setting of this module.
pub const EXTENSION_SETTINGS: [&str; 6] = [CUSTOM_PACK, QUIET_HOURS, LINE3_AGENT, AWAY_MODE, MAINTENANCE_WINDOW, ROUTINE_DRAFT];

/// What is in force, in the manager's state.
pub const FILE: &str = "console-extensions.json";
/// Its schema.
pub const SCHEMA: &str = "spudguard.console-extensions.v1";
/// The drafts waiting for an admin, in the manager's state.
pub const DRAFTS_FILE: &str = "routine-drafts.json";
/// Their schema.
pub const DRAFTS_SCHEMA: &str = "spudguard.routine-drafts.v1";
/// A draft's only status: it waits.
pub const DRAFT_PENDING: &str = "pending_admin_review";
/// Most drafts kept.
pub const MAX_DRAFTS: usize = 64;
/// Longest value read: with the rest of its row, well within what the console writes to the
/// inbox at most (`spud_console::changes::MAX_BODY_BYTES`, 2048 bytes).
pub const MAX_VALUE_BYTES: usize = 1536;
/// Longest away period, in seconds (thirty days).
pub const MAX_AWAY_SECONDS: u64 = 30 * 86_400;
/// Longest maintenance window, in seconds (one day).
pub const MAX_MAINTENANCE_SECONDS: u64 = 86_400;
/// No authority, ever.
pub const EXECUTION_AUTHORITY: &str = "none";

const MAX_FILE_BYTES: u64 = 16 * 1024;
const MAX_DRAFTS_BYTES: u64 = 128 * 1024;
const MAX_SECRET_BYTES: u64 = 512;
/// The shortest secret line 3's agent may be given, once trimmed.
const MIN_SECRET_BYTES: usize = 16;

/// Whether a setting is one of this module's.
pub fn is_extension_setting(setting: &str) -> bool {
    EXTENSION_SETTINGS.contains(&setting)
}

/// A lowercase sha256.
fn is_sha256(text: &str) -> bool {
    text.len() == 64 && text.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn sha256_of(bytes: &[u8]) -> String {
    spud_proto::digest::sha256_hex(bytes).as_str().to_owned()
}

fn canonical<T: Serialize>(value: &T) -> Result<Vec<u8>, &'static str> {
    spud_proto::canonical::to_vec_serialize(value).map_err(|_| "invalid")
}

// ------------------------------------------------------------------ in force

/// The pack in force: only what names it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PackInForce {
    /// The sha256 of its file, which is also in the file's name.
    pub sha256: String,
    /// The operator's name for it.
    pub pack_name: String,
    /// The operator's version of it.
    pub pack_version: u32,
}

/// [`FILE`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExtensionState {
    /// [`SCHEMA`].
    pub schema: String,
    /// The request that last changed it.
    #[serde(default)]
    pub seq: u64,
    /// Always [`EXECUTION_AUTHORITY`].
    pub execution_authority: String,
    /// The custom playbook pack, in shadow.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub custom_pack: Option<PackInForce>,
    /// Quiet hours, in place of the notify file's.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub quiet_hours: Option<QuietHoursConfig>,
    /// Line 3's choice.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub line3_agent: Option<Line3TargetMode>,
}

impl Default for ExtensionState {
    fn default() -> Self {
        ExtensionState {
            schema: SCHEMA.into(),
            seq: 0,
            execution_authority: EXECUTION_AUTHORITY.into(),
            custom_pack: None,
            quiet_hours: None,
            line3_agent: None,
        }
    }
}

impl ExtensionState {
    fn decode(bytes: &[u8]) -> Option<Self> {
        let s: ExtensionState = spud_proto::from_slice(bytes, &spud_proto::strict::Limits::MANIFEST).ok()?;
        let whole = s.schema == SCHEMA
            && s.execution_authority == EXECUTION_AUTHORITY
            && s.custom_pack.as_ref().is_none_or(|p| is_sha256(&p.sha256))
            && s.quiet_hours.as_ref().is_none_or(|q| q.validate().is_ok());
        whole.then_some(s)
    }

    fn is_empty(&self) -> bool {
        self.custom_pack.is_none() && self.quiet_hours.is_none() && self.line3_agent.is_none()
    }
}

/// [`FILE`] in a state directory: `Ok(None)` when there is none.
pub fn read_state(state: &Path) -> crate::Result<Option<ExtensionState>> {
    match read_private_file_bounded(&state.join(FILE), MAX_FILE_BYTES, ModeRule::ExactlyOwnerRw) {
        Ok(bytes) => ExtensionState::decode(&bytes).map(Some).ok_or(crate::Error::new("console_extensions_invalid")),
        Err(StoreError::Missing) => Ok(None),
        Err(e) => Err(e.into()),
    }
}

fn write_state(state: &Path, value: &ExtensionState) -> Result<(), &'static str> {
    let bytes = canonical(value)?;
    if ExtensionState::decode(&bytes).as_ref() != Some(value) {
        return Err("invalid");
    }
    write_private(&state.join(FILE), &bytes)
}

fn write_private(path: &Path, bytes: &[u8]) -> Result<(), &'static str> {
    if !path.try_exists().map_err(|_| "write_failed")? {
        spud_store::fs::create_private_file_excl(path).map_err(|_| "write_failed")?;
    }
    spud_store::fs::write_private_file_atomic(path, bytes).map_err(|_| "write_failed")
}

/// Without `[console_changes]`: the file is set aside (renamed, never deleted), as the overlay is.
pub(crate) fn set_aside(state: &Path, now: f64) -> bool {
    let path = state.join(FILE);
    if std::fs::symlink_metadata(&path).is_err() {
        return false;
    }
    let aside = state.join(format!("{FILE}.off-{}-{}", crate::brief_days::date(now.div_euclid(86_400.0) as i64), now as i64));
    std::fs::rename(&path, aside).is_ok()
}

// ------------------------------------------------------------------ the pack

/// The pack `playbook-<sha256>.toml` in `dir`, read and checked: an owner-only directory, a
/// regular owner-only file (`0600`, no link, one name, never followed), at most 64 KiB, its
/// content's sha256 the one in its name, a pack, and as strict as the compiled playbooks.
pub fn load_pack(dir: &Path, sha256: &str) -> Result<(PackInForce, EffectivePlaybookSet), &'static str> {
    if !is_sha256(sha256) {
        return Err("invalid");
    }
    check_private_dir(dir).map_err(|_| "console_files_dir_not_private")?;
    let path = dir.join(format!("playbook-{sha256}.toml"));
    let bytes = match read_private_file_bounded(&path, MAX_CUSTOM_PLAYBOOK_BYTES as u64, ModeRule::ExactlyOwnerRw) {
        Ok(bytes) => bytes,
        Err(StoreError::Missing) => return Err("custom_pack_missing"),
        Err(StoreError::TooLarge) => return Err("custom_pack_too_large"),
        Err(_) => return Err("custom_pack_not_private"),
    };
    if sha256_of(&bytes) != sha256 {
        return Err("custom_pack_digest_mismatch");
    }
    let pack = parse_custom_pack_toml(&bytes).map_err(|e| e.code())?;
    // All or nothing, as strict as the compiled entries or refused.
    let set = validate_and_merge(&pack).map_err(|_| "custom_pack_unsafe")?;
    let named = PackInForce { sha256: sha256.to_owned(), pack_name: set.pack_name().to_owned(), pack_version: set.pack_version() };
    Ok((named, set))
}

// ------------------------------------------------------------------ line 3

/// Line 3's choice, checked: a model of another family than line 2's, or an external agent whose
/// address, timeout and hourly cap pass their checks and whose secret is a content-addressed
/// owner-only file `line3-<sha256>.key` in `dir`. Advisory only, whatever the value says.
pub fn check_line3(choice: &Line3TargetMode, line2_model: Option<&str>, dir: Option<&Path>) -> Result<(), &'static str> {
    match choice {
        Line3TargetMode::DistinctFamilyModel { .. } => {
            let line2 = line2_model.ok_or("line2_model_unknown")?;
            choice.validate(line2).map_err(|e| e.code())
        }
        Line3TargetMode::ExternalAgentWebhook(config) => {
            config.validate().map_err(|e| e.code())?;
            // A certificate file is any file the manager can read: not from the console.
            if config.ca_file.is_some() {
                return Err("invalid_ca_file");
            }
            if config.max_per_hour == 0 || config.max_per_hour > MAX_ESCALATIONS_PER_HOUR {
                return Err("invalid_escalation_rate");
            }
            let dir = dir.ok_or("console_files_off")?;
            let secret = match &config.auth {
                ExternalAgentAuth::BearerToken { secret_file } | ExternalAgentAuth::HmacSha256 { secret_file } => secret_file,
            };
            check_line3_secret(dir, secret)
        }
    }
}

fn check_line3_secret(dir: &Path, secret: &Path) -> Result<(), &'static str> {
    const BAD: &str = "line3_secret_not_content_addressed";
    let name = secret.file_name().and_then(|n| n.to_str()).ok_or(BAD)?;
    let digest = name.strip_prefix("line3-").and_then(|n| n.strip_suffix(".key")).filter(|d| is_sha256(d)).ok_or(BAD)?;
    if secret.parent() != Some(dir) {
        return Err(BAD);
    }
    check_private_dir(dir).map_err(|_| "console_files_dir_not_private")?;
    let bytes = read_private_file_bounded(secret, MAX_SECRET_BYTES, ModeRule::ExactlyOwnerRw).map_err(|_| "line3_secret_not_private")?;
    let bytes = zeroize::Zeroizing::new(bytes);
    if sha256_of(&bytes) != digest {
        return Err("line3_secret_digest_mismatch");
    }
    // As the agent is given it: trimmed, then 16 to 512 visible characters, no space inside.
    let trimmed = bytes.trim_ascii();
    if !(MIN_SECRET_BYTES..=MAX_SECRET_BYTES as usize).contains(&trimmed.len()) || !trimmed.iter().all(u8::is_ascii_graphic) {
        return Err("line3_secret_invalid");
    }
    Ok(())
}

// ------------------------------------------------------------------ the canonical codes

/// The value that turns a replacing setting off, as the console writes it: the compiled
/// playbooks alone, no quiet hours, line 3 on the site's own second model. `None` for the
/// settings that only add.
fn off_code(setting: &str) -> Option<String> {
    match setting {
        CUSTOM_PACK => OwnerRequest::PlaybookPack(None).code(),
        QUIET_HOURS => OwnerRequest::Quiet(None).code(),
        LINE3_AGENT => OwnerRequest::Line3(Line3Target::SecondModel).code(),
        _ => None,
    }
}

/// The pack in force as the console names it.
fn pack_code(pack: &PackInForce) -> Option<String> {
    OwnerRequest::PlaybookPack(Some((pack.sha256.clone(), pack.pack_name.clone()))).code()
}

/// Quiet hours as the console names them: only a window that is on and never silences a
/// critical alert has a name there.
fn quiet_code(cfg: &QuietHoursConfig) -> Option<String> {
    if !cfg.enabled || !cfg.wake_on_critical {
        return None;
    }
    OwnerRequest::Quiet(Some(QuietHours { start: cfg.start_utc_minute, end: cfg.end_utc_minute, wake_on_high: cfg.wake_on_high })).code()
}

/// The quiet hours a console window asks for: on, and a critical alert always wakes.
fn quiet_config(q: &QuietHours) -> QuietHoursConfig {
    QuietHoursConfig { enabled: true, start_utc_minute: q.start, end_utc_minute: q.end, wake_on_high: q.wake_on_high, wake_on_critical: true }
}

/// How long line 3's agent has to answer: the escalation's own default.
const AGENT_TIMEOUT_SECS: u64 = 20;

fn kind_of(connector: Connector) -> ExternalAgentKind {
    match connector {
        Connector::FxBot => ExternalAgentKind::Fxbot,
        Connector::OpenClaw => ExternalAgentKind::Openclaw,
        Connector::Webhook => ExternalAgentKind::Generic,
    }
}

fn connector_of(kind: &ExternalAgentKind) -> Connector {
    match kind {
        ExternalAgentKind::Fxbot => Connector::FxBot,
        ExternalAgentKind::Openclaw => Connector::OpenClaw,
        ExternalAgentKind::Generic => Connector::Webhook,
    }
}

/// The digest a secret file `line3-<sha256>.key` is named by.
fn secret_digest(secret_file: &Path) -> Option<String> {
    let name = secret_file.file_name()?.to_str()?;
    name.strip_prefix("line3-")?.strip_suffix(".key").filter(|d| is_sha256(d)).map(str::to_owned)
}

/// Line 3's choice for an external agent the console asked for: its secret the content-addressed
/// owner-only file in `dir`, no certificate file, the escalation's default time to answer. Only
/// checked by [`check_line3`] after this.
pub fn agent_config(agent: &ExternalAgent, dir: &Path) -> Result<ExternalAgentConfig, &'static str> {
    // A bearer token and an HMAC both need their secret: without one the agent could not be
    // asked at all.
    let sha = agent.secret_sha256.as_deref().ok_or("line3_secret_missing")?;
    if !is_sha256(sha) {
        return Err("invalid");
    }
    let secret_file = dir.join(format!("line3-{sha}.key"));
    Ok(ExternalAgentConfig {
        label: agent.connector.words().to_owned(),
        kind: kind_of(agent.connector),
        url: agent.url.clone(),
        auth: match agent.auth {
            AgentAuth::Bearer => ExternalAgentAuth::BearerToken { secret_file },
            AgentAuth::Hmac => ExternalAgentAuth::HmacSha256 { secret_file },
        },
        ca_file: None,
        timeout_secs: AGENT_TIMEOUT_SECS,
        max_per_hour: agent.per_hour,
    })
}

/// Line 3's choice as the console names it. A model of another family is the site's own second
/// model there; an agent is named by its connector, address, signing, secret's digest and hourly
/// cap. One with a certificate file, or a secret not named by its digest, has no name there.
pub fn line3_target(choice: &Line3TargetMode) -> Option<Line3Target> {
    match choice {
        Line3TargetMode::DistinctFamilyModel { .. } => Some(Line3Target::SecondModel),
        Line3TargetMode::ExternalAgentWebhook(c) => {
            if c.ca_file.is_some() {
                return None;
            }
            let (auth, secret) = match &c.auth {
                ExternalAgentAuth::BearerToken { secret_file } => (AgentAuth::Bearer, secret_file),
                ExternalAgentAuth::HmacSha256 { secret_file } => (AgentAuth::Hmac, secret_file),
            };
            Some(Line3Target::External(ExternalAgent {
                connector: connector_of(&c.kind),
                url: c.url.clone(),
                auth,
                secret_sha256: Some(secret_digest(secret)?),
                per_hour: c.max_per_hour,
            }))
        }
    }
}

fn line3_code(choice: &Line3TargetMode) -> Option<String> {
    OwnerRequest::Line3(line3_target(choice)?).code()
}

/// What is in force in a state as the console names it: each replacing setting with something
/// in force and its canonical code. What has no such code is left out (it is not taken at start
/// either, [`Extensions::open`]).
pub fn codes_in_force(state: &ExtensionState) -> Vec<(&'static str, String)> {
    let mut out = Vec::new();
    if let Some(code) = state.custom_pack.as_ref().and_then(pack_code) {
        out.push((CUSTOM_PACK, code));
    }
    if let Some(code) = state.quiet_hours.as_ref().and_then(quiet_code) {
        out.push((QUIET_HOURS, code));
    }
    if let Some(code) = state.line3_agent.as_ref().and_then(line3_code) {
        out.push((LINE3_AGENT, code));
    }
    out
}

// ------------------------------------------------------------------ announcements and drafts

/// What [`ROUTINE_DRAFT`] keeps, checked.
#[derive(Clone, Debug, PartialEq, Eq)]
struct DraftRequest {
    case_id: String,
    host: String,
    rule: String,
    note: String,
}

/// One draft as kept.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Draft {
    /// The request it came from.
    pub seq: u64,
    /// When it was asked (the console's clock).
    pub asked_at: i64,
    pub actor: String,
    pub case_id: String,
    pub host: String,
    pub rule: String,
    pub note: String,
    /// Always [`DRAFT_PENDING`].
    pub status: String,
}

/// [`DRAFTS_FILE`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Drafts {
    pub schema: String,
    pub drafts: Vec<Draft>,
}

/// A draft's machine before it is looked up: the case is not in the hot queue (archived, or
/// not yet read), or names none that reads.
pub const DRAFT_HOST_UNKNOWN: &str = "pending_lookup";
/// A draft's rule before it is looked up.
pub const DRAFT_RULE_UNKNOWN: &str = "pending_review";
/// A draft's note when the owner wrote none.
pub const DRAFT_NOTE: &str = "console_routine_draft";
/// An away period's reason when the owner wrote no note.
pub const AWAY_REASON: &str = "console_owner_away";
/// Back from an away period.
pub const BACK_REASON: &str = "console_owner_back";
/// A maintenance window's reason when the owner wrote no note.
pub const MAINTENANCE_REASON: &str = "console_maintenance";
/// The end of the site's maintenance windows.
pub const MAINTENANCE_OVER_REASON: &str = "console_maintenance_over";

impl DraftRequest {
    fn check(&self) -> Result<(), &'static str> {
        use spud_proto::types::text::{label, token};
        let ok = token(&self.case_id, 128).is_ok()
            && label(&self.host, 128).is_ok()
            && self.host.trim() == self.host
            && token(&self.rule, 64).is_ok()
            && reason_ok(&self.note);
        if ok { Ok(()) } else { Err("invalid") }
    }
}

/// The drafts in a state directory; none when there is no file.
pub fn read_drafts(state: &Path) -> crate::Result<Vec<Draft>> {
    match read_private_file_bounded(&state.join(DRAFTS_FILE), MAX_DRAFTS_BYTES, ModeRule::ExactlyOwnerRw) {
        Ok(bytes) => {
            // Read with the file's own bound, not a manifest's: a full file is read back whole.
            let limits = spud_proto::strict::Limits::with_max_bytes(MAX_DRAFTS_BYTES as usize).no_floats();
            let file: Drafts = spud_proto::from_slice(&bytes, &limits).map_err(|_| crate::Error::new("routine_drafts_invalid"))?;
            let whole = file.schema == DRAFTS_SCHEMA && file.drafts.len() <= MAX_DRAFTS && file.drafts.iter().all(|d| d.status == DRAFT_PENDING);
            if whole { Ok(file.drafts) } else { Err(crate::Error::new("routine_drafts_invalid")) }
        }
        Err(StoreError::Missing) => Ok(Vec::new()),
        Err(e) => Err(e.into()),
    }
}

/// Keep one draft, waiting for an admin. It is never applied here: nothing in the manager reads a
/// draft as a binding. The same request twice is kept once.
fn keep_draft(state: &Path, request: &ChainedChange, asked: &DraftRequest) -> Result<(), &'static str> {
    asked.check()?;
    let mut drafts = read_drafts(state).map_err(|e| e.code())?;
    if drafts.iter().any(|d| d.seq == request.seq) {
        return Ok(());
    }
    if drafts.len() >= MAX_DRAFTS {
        return Err("routine_drafts_full");
    }
    drafts.push(Draft {
        seq: request.seq,
        asked_at: request.at,
        actor: request.actor.clone(),
        case_id: asked.case_id.clone(),
        host: asked.host.clone(),
        rule: asked.rule.clone(),
        note: asked.note.clone(),
        status: DRAFT_PENDING.into(),
    });
    let bytes = canonical(&Drafts { schema: DRAFTS_SCHEMA.into(), drafts })?;
    // Never write a file that could not be read back.
    if bytes.len() > MAX_DRAFTS_BYTES as usize {
        return Err("routine_drafts_full");
    }
    write_private(&state.join(DRAFTS_FILE), &bytes)
}

/// The owner's note as a reason, or `default` for none. A note the console takes is always a
/// reason the announcements take (plain, trimmed, at most 120 characters against 200); one that
/// is not is refused, never cut.
fn reason_of<'a>(note: &'a str, default: &'a str) -> Result<&'a str, &'static str> {
    let reason = if note.is_empty() { default } else { note };
    if reason_ok(reason) { Ok(reason) } else { Err("invalid") }
}

fn away(state: &Path, asked: Option<&(u32, String)>, now: i64) -> Result<(), &'static str> {
    use crate::announce_away::{Request, announce};
    let request = match asked {
        Some((hours, note)) => {
            let seconds = u64::from(*hours).saturating_mul(3600);
            if seconds == 0 || seconds > MAX_AWAY_SECONDS {
                return Err("out_of_range");
            }
            let until = now.saturating_add(i64::try_from(seconds).map_err(|_| "out_of_range")?);
            Request::Until { until, reason: reason_of(note, AWAY_REASON)? }
        }
        None => Request::Back { reason: BACK_REASON },
    };
    announce(state, request, now).map(|_| ()).map_err(|e| e.code())
}

/// The agent id a maintenance window's machine is announced under: the machine as it is, when it
/// is an agent id already (3 to 8 digits), else the one the site names it by.
fn asset_of(machine: &str, ctx: &Context<'_>) -> Result<String, &'static str> {
    if crate::announce::asset_ok(machine) {
        return Ok(machine.to_owned());
    }
    (ctx.machine_asset)(machine).filter(|a| crate::announce::asset_ok(a)).ok_or("unknown_machine")
}

fn maintenance(ctx: &Context<'_>, asked: Option<&(u32, String, String)>, now: i64) -> Result<(), &'static str> {
    use crate::announce_settings::{KINDS, Request, announce};
    let Some((minutes, machine, note)) = asked else {
        // Over: every settings window still running ends now. None running is nothing to end.
        for kind in KINDS {
            announce(ctx.state, Request::Done { kind, reason: MAINTENANCE_OVER_REASON }, now).map_err(|e| e.code())?;
        }
        return Ok(());
    };
    let seconds = u64::from(*minutes).saturating_mul(60);
    if seconds == 0 || seconds > MAX_MAINTENANCE_SECONDS {
        return Err("out_of_range");
    }
    let reason = reason_of(note, MAINTENANCE_REASON)?;
    if machine.is_empty() {
        let until = now.saturating_add(i64::try_from(seconds).map_err(|_| "out_of_range")?);
        for kind in KINDS {
            announce(ctx.state, Request::Until { kind, until, reason }, now).map_err(|e| e.code())?;
        }
        return Ok(());
    }
    if seconds > crate::announce_restart::MAX_VALID_SECONDS {
        return Err("out_of_range");
    }
    let asset = asset_of(machine, ctx)?;
    let request = crate::announce_restart::Request { asset: &asset, valid_seconds: seconds, reason };
    crate::announce_restart::announce(ctx.state, &request, now).map(|_| ()).map_err(|e| e.code())
}

// ------------------------------------------------------------------ the intake

/// What a request is checked against besides the request.
pub struct Context<'a> {
    pub section: &'a ConsoleChangesSection,
    /// The manager's state directory.
    pub state: &'a Path,
    /// Line 2's model, by a name that tells its family, when it is known.
    pub line2_model: Option<String>,
    /// The manager's clock.
    pub now: f64,
    /// The change inbox names the request's unlock as revoked (read with the request).
    pub revoked: bool,
    /// A case's machine and rule, read from the hot queue: `None` when it is not there.
    pub case_facts: &'a dyn Fn(&str) -> Option<(String, String)>,
    /// The agent id of a machine the site names: `None` when it names none so.
    pub machine_asset: &'a dyn Fn(&str) -> Option<String>,
}

/// For a [`Context`] that looks nothing up.
pub fn no_case_facts(_: &str) -> Option<(String, String)> {
    None
}

/// For a [`Context`] whose site names no machine.
pub fn no_machine_asset(_: &str) -> Option<String> {
    None
}

/// What is in force, as the manager holds it.
#[derive(Debug, Default)]
pub struct Extensions {
    state: ExtensionState,
    pack: Option<EffectivePlaybookSet>,
    /// Items of the file not taken at start.
    ignored: Vec<&'static str>,
    last_error: Option<&'static str>,
    applied: u64,
    refused: u64,
}

impl Extensions {
    /// Read [`FILE`] and keep what the site still allows and what still passes its check. An item
    /// the console could not name ([`codes_in_force`]) is not taken either: every value in force
    /// can be named as a request's old value.
    pub fn open(section: &ConsoleChangesSection, state: &Path, line2_model: Option<&str>) -> Self {
        let mut out = Extensions::default();
        let found = match read_state(state) {
            Ok(found) => found.unwrap_or_default(),
            Err(e) => {
                out.last_error = Some(e.code());
                ExtensionState::default()
            }
        };
        out.state.seq = found.seq;
        if let Some(pack) = found.custom_pack {
            let dir = section.model_keys_dir.as_deref();
            match dir.filter(|_| section.allow_playbook_packs).map(|d| load_pack(d, &pack.sha256)) {
                Some(Ok((named, set))) if pack_code(&named).is_some() => {
                    out.state.custom_pack = Some(named);
                    out.pack = Some(set);
                }
                _ => out.ignored.push("custom_pack"),
            }
        }
        if let Some(quiet) = found.quiet_hours {
            if section.allow_quiet_hours && quiet.validate().is_ok() && quiet_code(&quiet).is_some() {
                out.state.quiet_hours = Some(quiet);
            } else {
                out.ignored.push("quiet_hours");
            }
        }
        if let Some(choice) = found.line3_agent {
            let named = line3_code(&choice).is_some();
            if named && section.allow_line3_agent && check_line3(&choice, line2_model, section.model_keys_dir.as_deref()).is_ok() {
                out.state.line3_agent = Some(choice);
            } else {
                out.ignored.push("line3_agent");
            }
        }
        out
    }

    /// Quiet hours from the console, in force.
    pub fn quiet_hours(&self) -> Option<&QuietHoursConfig> {
        self.state.quiet_hours.as_ref()
    }

    /// The playbooks with the console's pack, in force (shadow only).
    pub fn playbooks(&self) -> Option<&EffectivePlaybookSet> {
        self.pack.as_ref()
    }

    /// Line 3's choice from the console, in force (advisory only).
    pub fn line3_agent(&self) -> Option<&Line3TargetMode> {
        self.state.line3_agent.as_ref()
    }

    /// What is in force.
    pub fn state(&self) -> &ExtensionState {
        &self.state
    }

    /// The value in force of a replacing setting, as a request's old value names it: its
    /// canonical code ([`OwnerRequest::code`]), or [`NOT_SET`] when nothing is in force. `None`
    /// for the settings that only add.
    pub fn current_code(&self, setting: &str) -> Option<String> {
        let not_set = || NOT_SET.to_owned();
        match setting {
            CUSTOM_PACK => Some(self.state.custom_pack.as_ref().and_then(pack_code).unwrap_or_else(not_set)),
            QUIET_HOURS => Some(self.state.quiet_hours.as_ref().and_then(quiet_code).unwrap_or_else(not_set)),
            LINE3_AGENT => Some(self.state.line3_agent.as_ref().and_then(line3_code).unwrap_or_else(not_set)),
            _ => None,
        }
    }

    /// Whether `code` names what is in force of a replacing setting: its code, or, with nothing
    /// in force, [`NOT_SET`] or the value that turns it off (both say "nothing").
    fn names_in_force(&self, setting: &str, code: &str) -> bool {
        let Some(current) = self.current_code(setting) else { return false };
        code == current || (current == NOT_SET && (code == NOT_SET || off_code(setting).as_deref() == Some(code)))
    }

    /// Check one request and carry it out. `Ok` names what was done; `Err` why not. Nothing is
    /// changed when it is refused.
    pub fn take(&mut self, ctx: &Context<'_>, request: &ChainedChange) -> Result<&'static str, &'static str> {
        let done = self.take_inner(ctx, request);
        match done {
            Ok(_) => self.applied = self.applied.saturating_add(1),
            Err(_) => self.refused = self.refused.saturating_add(1),
        }
        done
    }

    fn take_inner(&mut self, ctx: &Context<'_>, request: &ChainedChange) -> Result<&'static str, &'static str> {
        let setting = request.setting.as_str();
        let gates = ctx.section;
        // Every one of them needs an admin unlock: an away period ended, or a draft kept, is as
        // much the owner's as a pack.
        let (allowed, off) = match setting {
            CUSTOM_PACK => (gates.allow_playbook_packs, "playbook_packs_off"),
            QUIET_HOURS => (gates.allow_quiet_hours, "quiet_hours_off"),
            LINE3_AGENT => (gates.allow_line3_agent, "line3_agent_off"),
            AWAY_MODE | MAINTENANCE_WINDOW => (gates.allow_ops_announcements, "ops_announcements_off"),
            ROUTINE_DRAFT => (gates.allow_routine_drafts, "routine_drafts_off"),
            _ => return Err("not_allowed"),
        };
        // Its switch first: one turned off since is not in force, even for the request that set it.
        if !allowed {
            return Err(off);
        }
        // Then the unlock, before anything else is said of the request: no request without it is
        // ever `Ok`, not even one that names what is in force already.
        if !request.admin_auth.as_ref().is_some_and(|a| a.held_at(request.at)) {
            return Err("admin_unlock_required");
        }
        // Still held, fresh and not revoked as it is taken: the shared check.
        super::admin_check(request, ctx.revoked, ctx.now)?;
        // The same request read again (its outcome could not be recorded): it is in force already,
        // only if what it asked for is what is in force.
        if request.seq != 0 && self.state.seq == request.seq && self.names_in_force(setting, &request.new_value) {
            return Ok("already_in_force");
        }
        let value = request.new_value.as_str();
        if value.is_empty() || value.len() > MAX_VALUE_BYTES {
            return Err("invalid");
        }
        // The console's own reader: exactly what it writes for this setting, or nothing.
        let asked = OwnerRequest::parse(setting, value).ok_or("invalid")?;
        if self.current_code(setting).is_some() && (!self.names_in_force(setting, &request.old_value) || self.names_in_force(setting, value)) {
            return Err("stale");
        }
        let now = ctx.now as i64;
        if ctx.now < 0.0 || !ctx.now.is_finite() {
            return Err("invalid_clock");
        }
        match asked {
            OwnerRequest::PlaybookPack(asked) => {
                let mut next = self.state.clone();
                let pack = match asked {
                    None => {
                        next.custom_pack = None;
                        None
                    }
                    Some((sha256, pack_name)) => {
                        let dir = gates.model_keys_dir.as_deref().ok_or("console_files_off")?;
                        let (named, set) = load_pack(dir, &sha256)?;
                        // The pack the console checked and named, and no other under its digest.
                        if set.pack_name() != pack_name {
                            return Err("custom_pack_name_mismatch");
                        }
                        next.custom_pack = Some(named);
                        Some(set)
                    }
                };
                self.commit(ctx, request, next)?;
                self.pack = pack;
                Ok("custom_pack")
            }
            OwnerRequest::Quiet(asked) => {
                let mut next = self.state.clone();
                next.quiet_hours = match asked {
                    None => None,
                    Some(q) => {
                        let cfg = quiet_config(&q);
                        cfg.validate().map_err(|e| e.code())?;
                        Some(cfg)
                    }
                };
                if next == self.state {
                    return Err("stale");
                }
                self.commit(ctx, request, next)?;
                Ok("quiet_hours")
            }
            OwnerRequest::Line3(asked) => {
                let mut next = self.state.clone();
                next.line3_agent = match asked {
                    // The site's own line 3 (a model of another family, or none): the console's
                    // agent is put away.
                    Line3Target::SecondModel => None,
                    Line3Target::External(agent) => {
                        let dir = gates.model_keys_dir.as_deref().ok_or("console_files_off")?;
                        let choice = Line3TargetMode::ExternalAgentWebhook(agent_config(&agent, dir)?);
                        check_line3(&choice, ctx.line2_model.as_deref(), Some(dir))?;
                        Some(choice)
                    }
                };
                if next == self.state {
                    return Err("stale");
                }
                self.commit(ctx, request, next)?;
                Ok("line3_agent")
            }
            OwnerRequest::Away(asked) => away(ctx.state, asked.as_ref(), now).map(|()| "away_mode"),
            OwnerRequest::Maintenance(asked) => maintenance(ctx, asked.as_ref(), now).map(|()| "maintenance_window"),
            OwnerRequest::RoutineDraft { case, note } => {
                let looked_up = (ctx.case_facts)(&case).filter(|(host, rule)| {
                    use spud_proto::types::text::{label, token};
                    label(host, 128).is_ok() && host.trim() == host && token(rule, 64).is_ok()
                });
                let (host, rule) = looked_up.unwrap_or_else(|| (DRAFT_HOST_UNKNOWN.to_owned(), DRAFT_RULE_UNKNOWN.to_owned()));
                let draft = DraftRequest { case_id: case, host, rule, note: reason_of(&note, DRAFT_NOTE)?.to_owned() };
                keep_draft(ctx.state, request, &draft).map(|()| "routine_draft")
            }
        }
    }

    /// Write the next state, then hold it. An item not taken at start that is in force now (the
    /// owner replaced it) is no longer said to be left out: the console takes what the health
    /// record lists as not in force, and would otherwise name it as "not set" against a manager
    /// that holds the new value, and every later request of that setting would be stale.
    fn commit(&mut self, ctx: &Context<'_>, request: &ChainedChange, mut next: ExtensionState) -> Result<(), &'static str> {
        next.seq = request.seq;
        next.execution_authority = EXECUTION_AUTHORITY.into();
        write_state(ctx.state, &next)?;
        self.ignored.retain(|item| !item_in_force(&next, item));
        self.state = next;
        Ok(())
    }

    /// For the health record: `None` when nothing was ever taken and nothing is in force, so a
    /// record of a site without them is exactly as before.
    pub fn health(&self) -> Option<Json> {
        if self.state.is_empty() && self.ignored.is_empty() && self.applied == 0 && self.refused == 0 && self.last_error.is_none() {
            return None;
        }
        Some(json!({
            "custom_pack": self.state.custom_pack.as_ref().map(|p| json!({"sha256": p.sha256, "pack_name": p.pack_name, "pack_version": p.pack_version, "shadow_only": true})),
            "quiet_hours": self.state.quiet_hours.is_some(),
            "line3_agent": self.state.line3_agent.as_ref().map(|c| match c {
                Line3TargetMode::DistinctFamilyModel { .. } => "distinct_family_model",
                Line3TargetMode::ExternalAgentWebhook(_) => "external_agent_webhook",
            }),
            "execution_authority": EXECUTION_AUTHORITY,
            "ignored_at_start": self.ignored,
            "applied": self.applied,
            "refused": self.refused,
            "last_error": self.last_error,
        }))
    }
}

/// Whether `item`, as the health record names a replacing setting's item (`custom_pack`,
/// `quiet_hours`, `line3_agent`), is in force in `state`.
fn item_in_force(state: &ExtensionState, item: &str) -> bool {
    match item {
        "custom_pack" => state.custom_pack.is_some(),
        "quiet_hours" => state.quiet_hours.is_some(),
        "line3_agent" => state.line3_agent.is_some(),
        _ => false,
    }
}

/// What the console takes as the old value of each replacing setting, read from a running
/// manager's state without changing it ([`FILE`], and the health record's list of items not taken
/// at start): the canonical code of each item in force, and [`NOT_SET`] for one with none. `Err`
/// when the file cannot be read.
pub fn in_force_for_console(state: &Path, ignored_at_start: &[String]) -> crate::Result<Vec<(&'static str, String)>> {
    let found = read_state(state)?.unwrap_or_default();
    let named = codes_in_force(&found);
    Ok([CUSTOM_PACK, QUIET_HOURS, LINE3_AGENT]
        .into_iter()
        .map(|setting| {
            let item = setting.rsplit('.').next().unwrap_or(setting);
            let ignored = ignored_at_start.iter().any(|i| i == item || (setting == LINE3_AGENT && i == "line3_agent"));
            let code = named.iter().find(|(s, _)| *s == setting).filter(|_| !ignored).map_or_else(|| NOT_SET.to_owned(), |(_, c)| c.clone());
            (setting, code)
        })
        .collect())
}

/// Line 2's model, by a name that tells its family, as `second` (the console's choice for the
/// second line, [`super::model_control::selection`]) makes it: a profile it names, by its id; a
/// model it names by its address, by the model's name; else, from the models file the manager was
/// started with, the first of the investigating fallback order, or the first profile that
/// investigates. `None` when that is not known.
pub fn line2_model(review: Option<&crate::live_review::ReviewConfig>, second: &spud_console::model_control::Selection) -> Option<String> {
    use spud_ai::profiles::Role;
    use spud_console::model_control::Selection;
    match second {
        Selection::Profile(id) => return Some(id.clone()),
        Selection::Custom(custom) => return Some(custom.model.clone()),
        Selection::OAuth(oauth) => return Some(oauth.model.clone()),
        Selection::Default => {}
    }
    let config = spud_ai::profiles::Config::load(&review?.models).ok()?;
    if let Some(first) = config.fallback.get(&Role::Investigate).and_then(|order| order.first()) {
        return Some(first.clone());
    }
    config.profiles.iter().find(|p| p.roles.contains(&Role::Investigate)).map(|p| p.id.clone())
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing, clippy::panic)]
#[path = "extensions_tests.rs"]
mod tests;
