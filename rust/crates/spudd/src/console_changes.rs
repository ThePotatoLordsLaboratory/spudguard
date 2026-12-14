//! Settings changed from the console (`[console_changes]` of the site file).
//!
//! The console writes each request to change a setting into its change inbox
//! (`console-changes.sqlite`, [`spud_console::changes`]); the manager is its only consumer and the
//! only writer of what it takes. The console never writes the manager's files.
//!
//! **What can change.** The console's allow-list and this module's own, which must agree: the
//! daily message's hour (`daily_digest_hour`, 0 to 23), the second line's hourly budget
//! (`[review] max_per_hour`, 1 up to [`crate::live_review::MAX_PER_HOUR`], only while the site
//! file gives the second line a budget) and the front line's (`[review.front] max_per_hour`, 1 up
//! to [`crate::live_front::MAX_PER_HOUR`], only with a front line), and the big model's
//! (`models.big.max_per_hour`, 0 up to [`crate::live_review::MAX_PER_HOUR`], only with a big model
//! the manager asks itself). The site file's own number is where each starts, not a ceiling
//! (owner, Wave 34B: the hourly number is an optional guardrail against runaway bills or an
//! overloaded GPU, which the operator may raise or lower at any time). Only
//! where the site file allows it and only under an admin unlock ([`crate::console_changes::model_control`]): the
//! model of each line, whether the models are asked, and the two `[ai_layers]`; and, only with
//! `allow_mode_switches`, the two operating modes between trial and live ([`modes`]: sensor cases
//! `shadow`/`on`, alert notifications `trial`/`live`). Nothing else: no closing or action switch,
//! no other mode, input, list, path, secret, permit file or sign-in setting.
//!
//! **No restart, no file of the operator's.** The manager runs with its site file read once and
//! cannot restart itself (its unit gives it no privilege, and `/etc` is read-only to it). So a
//! change from the console never rewrites the site file or the stall checker's file: it is kept
//! in the manager's own state directory as a small **overlay**, `console-settings.json`, within
//! what the operator's files allow (an hourly number up to its line's `MAX_PER_HOUR`, on a line
//! the site file turns on). The manager applies a budget in
//! place, at once (each model line reads its budget on every call), and reads the overlay again at
//! start; the stall checker reads the hour from it on each run (it already reads the manager's
//! state directory). Deleting the overlay, or taking `[console_changes]` out of the site file and
//! restarting the manager (which then sets the overlay aside), puts the operator's values back.
//!
//! **Checked before it is taken, put back if it does not settle.** In upkeep, at most one request
//! at a time: read from where the manager stopped (the inbox's own chain rule, as for the owner's
//! answers); refused (`refused:<why>`) unless the setting is on the allow-list, switched on here,
//! the value in range and the old value the one in force, and the whole candidate valid as at
//! start (the review section's own check; the stall checker's own check of its whole file when
//! `watch_file` names it). A candidate is recorded as `checking` with the overlay it replaces
//! before it is written (a dated copy of the old overlay is kept beside it), then written and
//! applied; the manager then waits for its next [`HEALTHY_RECORDS`] health records to be healthy
//! (every input following, no new fault, no new failure). Any record that is not, or no two
//! healthy records within [`SETTLE_SECONDS`], or a restart while checking, puts the previous
//! overlay back and records `rolled_back:<why>`; else `applied`. Every outcome is kept in
//! `manager_console_changes`, shown in health (`console_changes`), the daily brief and, through
//! `settings.json`, next to the setting on the console's Settings page.
pub mod extensions;
pub(crate) mod model_control;
pub mod modes;

use crate::{Error, Result, runtime::Manager};
use serde::{Deserialize, Serialize};
use serde_json::{Value as Json, json};
use spud_console::changes::{
    BIG_PER_HOUR, DAILY_HOUR, FRONT_PER_HOUR, NOT_KNOWN, NOT_SET, SECOND_PER_HOUR, is_admin_setting, is_number_setting,
};
use spud_console::model_control::{Selection, Slot};
use spud_proto::digest::Sha256Hex;
use spud_store::{
    DbPath, OpenOptions, StoreError, open_ro,
    rusqlite::{OptionalExtension, params},
};
use std::path::{Path, PathBuf};

/// The overlay in the manager's state directory.
pub const OVERLAY_FILE: &str = "console-settings.json";
/// Its schema.
pub const OVERLAY_SCHEMA: &str = "spudguard.console-settings.v1";
/// Largest overlay read.
pub(crate) const MAX_OVERLAY_BYTES: u64 = 4096;
/// Healthy records a change must be followed by before it counts as applied.
pub const HEALTHY_RECORDS: u32 = 2;
/// How long those records may take before the change is put back.
pub const SETTLE_SECONDS: f64 = 600.0;
/// The fault of a chain that does not hold.
pub const FAULT_CHAIN: &str = "change_inbox_chain_broken";
/// How long a read waits for the console's write.
const WAIT: std::time::Duration = std::time::Duration::from_millis(200);

pub(crate) const SCHEMA: &str = "CREATE TABLE IF NOT EXISTS manager_console_changes(seq INTEGER PRIMARY KEY, asked_at INTEGER NOT NULL, \
     taken REAL NOT NULL, actor TEXT NOT NULL, setting TEXT NOT NULL, old_value TEXT NOT NULL, new_value TEXT NOT NULL, \
     outcome TEXT NOT NULL, detail TEXT, decided_at REAL, day INTEGER, previous TEXT, copy TEXT, inbox_hash TEXT NOT NULL);\
     CREATE INDEX IF NOT EXISTS manager_console_changes_day ON manager_console_changes(day);\
     CREATE TABLE IF NOT EXISTS manager_console_changes_inbox(id INTEGER PRIMARY KEY CHECK(id=1), seq INTEGER NOT NULL, \
     hash TEXT NOT NULL, at REAL NOT NULL);";

/// `[console_changes]` of the site file.
///
/// ```toml
/// [console_changes]
/// inbox = "/var/lib/spudguard-shadow/console/console-changes.sqlite"   # the console's change_inbox
/// watch_file = "/etc/spudguard-shadow/watch.json"   # optional: the stall checker's file, read only
/// # What a person with an admin unlock may change besides; each off unless set:
/// allow_model_changes = true       # the model of each line, and pausing them all
/// allow_ai_layer_toggles = true    # the two [ai_layers]
/// allow_external_models = true     # a model outside this network, over HTTPS
/// allow_mode_switches = true       # sensor cases shadow/on and alerts trial/live (Wave 30B)
/// model_keys_dir = "/var/lib/spudguard-shadow/model-keys"   # the console's model_keys_dir
/// ```
#[derive(Clone, Debug, Default, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConsoleChangesSection {
    /// The console's change inbox (absolute), the same file as the console's `change_inbox`.
    /// Absent: nothing is read, nothing is changed from the console, and an overlay left by an
    /// earlier run is set aside at start.
    #[serde(default)]
    pub inbox: Option<PathBuf>,
    /// The stall checker's settings file (absolute), read only: to know the daily message's hour
    /// in force and to check a changed hour with the checker's own rules. Absent: the hour in
    /// force is "not known here" until it is changed from the console.
    #[serde(default)]
    pub watch_file: Option<PathBuf>,
    /// Take a change of the model of a line, or of whether the models are asked at all, made
    /// under an admin unlock ([`crate::console_changes::model_control`]). Absent: refused (`model_changes_off`).
    #[serde(default)]
    pub allow_model_changes: bool,
    /// Take a change of the two layers of `[ai_layers]`, made under an admin unlock. Absent:
    /// refused (`layer_toggles_off`).
    #[serde(default)]
    pub allow_ai_layer_toggles: bool,
    /// Let a changed model be outside this network, over HTTPS: **case evidence then leaves
    /// it**. Absent: refused (`external_models_off`).
    #[serde(default)]
    pub allow_external_models: bool,
    /// The owner-only directory (absolute, outside the manager's state) the console keeps the
    /// keys of changed models in, the same as its `model_keys_dir`. Absent: a model with a key
    /// is refused (`model_keys_off`).
    #[serde(default)]
    pub model_keys_dir: Option<PathBuf>,
    /// Optional static OAuth provider config file (`oauth-providers.toml`, absolute), merged with
    /// console-saved apps in `model_keys_dir/oauth-apps.toml` so signed-in OAuth accounts can be
    /// assigned directly to model lines.
    #[serde(default)]
    pub oauth_providers_file: Option<PathBuf>,
    /// Take a custom playbook pack (`playbooks.custom_pack`) made under an admin unlock: a file
    /// `playbook-<sha256>.toml` in `model_keys_dir`, checked again here, shadow only
    /// ([`extensions`]). Absent: refused (`playbook_packs_off`).
    #[serde(default)]
    pub allow_playbook_packs: bool,
    /// Take quiet hours (`notifications.quiet_hours`) made under an admin unlock, in place of the
    /// notify file's; a critical or urgent system alert is never held. Absent: refused
    /// (`quiet_hours_off`).
    #[serde(default)]
    pub allow_quiet_hours: bool,
    /// Take line 3's choice (`models.line3_agent`): a model of another family, or an external
    /// agent's webhook, advisory only. Absent: refused (`line3_agent_off`).
    #[serde(default)]
    pub allow_line3_agent: bool,
    /// Take an away period (`ops.away_mode`) or a maintenance window (`ops.maintenance_window`)
    /// as the owner's announcements. Absent: refused (`ops_announcements_off`).
    #[serde(default)]
    pub allow_ops_announcements: bool,
    /// Keep a routine-binding draft (`routine.draft`) for an admin to review; it is never applied
    /// from the console. Absent: refused (`routine_drafts_off`).
    #[serde(default)]
    pub allow_routine_drafts: bool,
    /// Let the console ask for a sanitized case export, a backup check, a test notification and
    /// the sensor sheet's context ([`crate::live_console::bridges`]). Absent: refused
    /// (`console_exports_off`).
    #[serde(default)]
    pub allow_console_exports_and_verify: bool,
    /// Authorize a manual, bounded Black Box inspection from the unlocked console.
    #[serde(default)]
    pub allow_blackbox_spot_audit: bool,
    /// Authorize saving a resource plan. Never installs service limits.
    #[serde(default)]
    pub allow_resource_tuning: bool,
    /// Take a switch of sensor cases (`agents.cases`, `shadow` or `on`) or alert notifications
    /// (`publication.role`, `trial` or `live`) made under an admin unlock ([`modes`]), at once and
    /// without a waiting period. Closing rules and response actions are never switched so.
    /// Absent: refused (`mode_switches_off`), and the site file's modes hold.
    #[serde(default)]
    pub allow_mode_switches: bool,
}

fn plain_path(p: &Path) -> bool {
    p.is_absolute()
        && p.file_name().is_some()
        && !p.components().any(|c| matches!(c, std::path::Component::ParentDir | std::path::Component::CurDir))
        && p.to_str().is_some_and(|t| t.len() <= 512 && !t.chars().any(char::is_control))
}

impl ConsoleChangesSection {
    /// Absolute, plain paths; `watch_file` only with `inbox`.
    pub fn validate(&self) -> std::result::Result<(), String> {
        if self.inbox.as_deref().is_some_and(|p| !plain_path(p)) {
            return Err("console_changes.inbox: not_absolute".into());
        }
        if self.watch_file.as_deref().is_some_and(|p| !plain_path(p)) {
            return Err("console_changes.watch_file: not_absolute".into());
        }
        if self.watch_file.is_some() && self.inbox.is_none() {
            return Err("console_changes.watch_file: needs_inbox".into());
        }
        if self.model_keys_dir.as_deref().is_some_and(|p| !plain_path(p)) {
            return Err("console_changes.model_keys_dir: not_absolute".into());
        }
        if self.oauth_providers_file.as_deref().is_some_and(|p| !plain_path(p)) {
            return Err("console_changes.oauth_providers_file: not_absolute".into());
        }
        let more = self.allow_model_changes
            || self.allow_ai_layer_toggles
            || self.allow_external_models
            || self.model_keys_dir.is_some()
            || self.oauth_providers_file.is_some();
        // Each of these is a request read from the inbox; exports and checks are asked directly.
        let taken = self.allow_playbook_packs
            || self.allow_quiet_hours
            || self.allow_line3_agent
            || self.allow_ops_announcements
            || self.allow_routine_drafts
            || self.allow_mode_switches;
        if (more || taken) && self.inbox.is_none() {
            return Err("console_changes: needs_inbox".into());
        }
        Ok(())
    }

    /// The key directory is not in the manager's own state, and is the owner's alone when it
    /// is there. Both are compared as written and as they really are ([`real_path`]; a state
    /// given relative to the working directory is taken from there): a directory not made yet
    /// under a link that leads into the state is in the state. And no part of the key directory's
    /// path is a link at all (`model_keys_dir_through_link`): a link that leads nowhere yet could
    /// lead into the state once its target is made.
    pub(crate) fn check_keys_dir(&self, state: &Path) -> Result<()> {
        let Some(dir) = self.model_keys_dir.as_deref() else { return Ok(()) };
        let state = if state.is_absolute() {
            state.to_owned()
        } else {
            std::env::current_dir().map_err(|_| Error::new("model_keys_dir_in_state"))?.join(state)
        };
        let inside = |a: &Path, b: &Path| a.starts_with(b) || b.starts_with(a);
        if inside(dir, &state) || inside(&real_path(dir), &real_path(&state)) {
            return Err(Error::new("model_keys_dir_in_state"));
        }
        if dir.ancestors().any(|part| std::fs::symlink_metadata(part).is_ok_and(|m| m.file_type().is_symlink())) {
            return Err(Error::new("model_keys_dir_through_link"));
        }
        match spud_store::fs::check_private_dir(dir) {
            Ok(_) | Err(StoreError::Missing) => Ok(()),
            Err(_) => Err(Error::new("model_keys_dir_not_private")),
        }
    }
}

/// Where a path really is: its deepest part that exists, with every link in it followed, and the
/// rest of it as written. A path none of whose parts can be followed is taken as written.
pub(crate) fn real_path(path: &Path) -> PathBuf {
    path.ancestors()
        .find_map(|there| Some(there.canonicalize().ok()?.join(path.strip_prefix(there).ok()?)))
        .unwrap_or_else(|| path.to_owned())
}

// ------------------------------------------------------------------ the overlay

/// What the console changed, in force: each key only when changed from the console.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Overlay {
    /// [`OVERLAY_SCHEMA`].
    pub schema: String,
    /// The request that made it (0: none).
    #[serde(default)]
    pub seq: u64,
    /// The daily message's hour (UTC), in place of the stall checker's.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub daily_digest_hour: Option<u64>,
    /// The second line's calls an hour, at most the site file's.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub review_max_per_hour: Option<u32>,
    /// The front line's calls an hour, at most the site file's.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub front_max_per_hour: Option<u32>,
    /// The big model's calls an hour, at most the second line's.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub big_max_per_hour: Option<u32>,
    /// The models are not asked.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub models_paused: Option<bool>,
    /// `[ai_layers] enable_hybrid_line1_guard`, in place of the site file's.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub enable_hybrid_line1_guard: Option<bool>,
    /// `[ai_layers] enable_scenario_playbooks_shadow`, in place of the site file's.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub enable_scenario_playbooks_shadow: Option<bool>,
    /// The front line's model, as a selection's code ([`Selection`]); absent: the site's own.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub front_model: Option<String>,
    /// The second line's.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub second_model: Option<String>,
    /// The big model's.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub big_model: Option<String>,
}

impl Overlay {
    /// Nothing changed from the console.
    pub fn empty() -> Self {
        Overlay { schema: OVERLAY_SCHEMA.into(), ..Default::default() }
    }

    fn encode(&self) -> Result<Vec<u8>> {
        spud_proto::canonical::to_vec_serialize(self).map_err(|_| Error::new("console_overlay_encoding"))
    }

    fn decode(bytes: &[u8]) -> Option<Self> {
        let o: Overlay = spud_proto::from_slice(bytes, &spud_proto::strict::Limits::MANIFEST).ok()?;
        let selections = [&o.front_model, &o.second_model, &o.big_model];
        let whole = o.schema == OVERLAY_SCHEMA
            && o.daily_digest_hour.is_none_or(|h| h <= 23)
            && selections.into_iter().flatten().all(|code| Selection::parse(code).is_some());
        whole.then_some(o)
    }

    /// The value of a setting it holds, as a code.
    fn code(&self, setting: &str) -> Option<String> {
        match setting {
            DAILY_HOUR => self.daily_digest_hour.map(|h| h.to_string()),
            SECOND_PER_HOUR => self.review_max_per_hour.map(|n| n.to_string()),
            FRONT_PER_HOUR => self.front_max_per_hour.map(|n| n.to_string()),
            BIG_PER_HOUR => self.big_max_per_hour.map(|n| n.to_string()),
            _ => None,
        }
    }

    fn with(&self, setting: &str, value: u32) -> Self {
        let mut out = self.clone();
        match setting {
            DAILY_HOUR => out.daily_digest_hour = Some(u64::from(value)),
            SECOND_PER_HOUR => out.review_max_per_hour = Some(value),
            FRONT_PER_HOUR => out.front_max_per_hour = Some(value),
            BIG_PER_HOUR => out.big_max_per_hour = Some(value),
            _ => {}
        }
        out
    }
}

/// The overlay in a state directory: `Ok(None)` when there is none.
pub fn read_overlay(state: &Path) -> Result<Option<Overlay>> {
    use spud_store::fs::{ModeRule, read_private_file_bounded};
    match read_private_file_bounded(&state.join(OVERLAY_FILE), MAX_OVERLAY_BYTES, ModeRule::ExactlyOwnerRw) {
        Ok(bytes) => Overlay::decode(&bytes).map(Some).ok_or(Error::new("console_overlay_invalid")),
        Err(StoreError::Missing) => Ok(None),
        Err(e) => Err(e.into()),
    }
}

pub(crate) fn write_overlay(state: &Path, overlay: &Overlay) -> Result<()> {
    let path = state.join(OVERLAY_FILE);
    let bytes = overlay.encode()?;
    // Never write a file the checker could not read back.
    if Overlay::decode(&bytes).as_ref() != Some(overlay) {
        return Err(Error::new("console_overlay_encoding"));
    }
    if !path.try_exists()? {
        spud_store::fs::create_private_file_excl(&path)?;
    }
    spud_store::fs::write_private_file_atomic(&path, &bytes)?;
    Ok(())
}

/// The daily message's hour the console set, for the stall checker: from the overlay in the
/// manager's state directory, when there is one and it is whole. `None` otherwise, and the checker
/// keeps the hour of its own file.
pub fn daily_hour_override(manager_state: &Path) -> Option<u64> {
    read_overlay(manager_state).ok().flatten().and_then(|o| o.daily_digest_hour).filter(|h| *h <= 23)
}

/// Without `[console_changes]`: an overlay left by an earlier run is set aside (renamed, never
/// deleted), so the operator's files hold again for the manager and the stall checker. Returns
/// whether one was.
pub(crate) fn set_aside(state: &Path, now: f64) -> bool {
    let path = state.join(OVERLAY_FILE);
    if std::fs::symlink_metadata(&path).is_err() {
        return false;
    }
    let aside = state.join(format!("{OVERLAY_FILE}.off-{}-{}", crate::brief_days::date(now.div_euclid(86_400.0) as i64), now as i64));
    std::fs::rename(&path, aside).is_ok()
}

// ------------------------------------------------------------------ the intake

/// What the health records must keep while a change settles.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct Baseline {
    upkeep_failures: u64,
    poll_failures: u64,
    feed_trouble: u64,
    faults: Vec<String>,
}

fn model_faults(health: &Json) -> Vec<String> {
    ["review", "review_front", "review_action"]
        .into_iter()
        .filter_map(|k| health.get(k)?.get("fault")?.as_str().map(|f| format!("{k}:{f}")))
        .collect()
}

impl Baseline {
    fn of(health: &Json) -> Self {
        Baseline {
            upkeep_failures: health["upkeep_failures"].as_u64().unwrap_or(0),
            poll_failures: health["poll_failures"].as_u64().unwrap_or(0),
            feed_trouble: crate::watch_health::feed_trouble(&health["feeds"]),
            faults: model_faults(health),
        }
    }

    /// Why a record is not healthy against this baseline: a new error, failure, input in
    /// trouble or model fault. `None` when it is healthy.
    fn trouble(&self, health: &Json) -> Option<&'static str> {
        if !health["last_error"].is_null() {
            return Some("last_error");
        }
        if !health["last_upkeep_error"].is_null() || health["upkeep_failures"].as_u64().unwrap_or(0) > self.upkeep_failures {
            return Some("upkeep_failure");
        }
        if health["poll_failures"].as_u64().unwrap_or(0) > self.poll_failures || health["holding_batch"].as_bool() == Some(true) {
            return Some("poll_failure");
        }
        if crate::watch_health::feed_trouble(&health["feeds"]) > self.feed_trouble {
            return Some("input_not_following");
        }
        if model_faults(health).iter().any(|f| !self.faults.contains(f)) {
            return Some("model_fault");
        }
        None
    }
}

/// The change being checked.
#[derive(Clone, Debug)]
struct Pending {
    seq: u64,
    setting: String,
    previous: Overlay,
    applied_at: f64,
    baseline: Option<Baseline>,
    healthy: u32,
    /// Decided by the records seen: `Ok(())` settled, `Err(why)` to put back.
    verdict: Option<std::result::Result<(), &'static str>>,
}

/// What a pass did, for the live loop.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Event {
    /// Nothing new.
    Nothing,
    /// An outcome was recorded; nothing in force changed (the settings file follows).
    Recorded,
    /// What is in force changed: apply this overlay's budgets (the settings file follows).
    InForce(Overlay),
}

/// Takes the console's change requests in. One per live loop, only with `[console_changes] inbox`.
#[derive(Debug)]
pub struct Changes {
    inbox: PathBuf,
    watch_file: Option<PathBuf>,
    state: PathBuf,
    /// What is in force now.
    overlay: Overlay,
    /// Overlay keys found at start and not taken (above the site file's value, or for a line
    /// that is not on).
    ignored: Vec<&'static str>,
    pending: Option<Pending>,
    seen: Option<crate::owner_checks::Seen>,
    fault: Option<&'static str>,
    broken_at: Option<u64>,
    waiting: bool,
    read_failures: u64,
    last_error: Option<&'static str>,
    last_baseline: Option<Baseline>,
    /// The model service's files the manager was started with, for a change of model.
    review: Option<crate::live_review::ReviewConfig>,
    /// The directory of changed models' keys.
    keys_dir: Option<PathBuf>,
    /// It may hold a key that nothing names any more: looked at once nothing is asked or checked.
    keys_due: bool,
    /// The further requests' items in force ([`extensions`]).
    extensions: extensions::Extensions,
    /// The operating modes the console switched ([`modes`]).
    modes: modes::Modes,
}

/// Sensor cases as the site file sets them.
fn site_cases(site: &crate::site::SiteConfig) -> crate::agent_decide::CasesMode {
    site.feeds().agents.as_ref().map_or(crate::agent_decide::CasesMode::Off, |a| a.cases)
}

/// The value in force of a changeable setting as a code, and the range the manager takes; `None`
/// when it is not switched on here.
fn state_of(site: &crate::site::SiteConfig, overlay: &Overlay, watch_file: Option<&Path>, setting: &str) -> Option<(String, u32, u32)> {
    match setting {
        DAILY_HOUR => {
            let current = overlay.code(DAILY_HOUR).unwrap_or_else(|| match watch_file.map(crate::watch_health::load_config) {
                Some(Ok(c)) => c.daily_digest_hour.map_or_else(|| NOT_SET.to_owned(), |h| h.to_string()),
                _ => NOT_KNOWN.to_owned(),
            });
            Some((current, 0, 23))
        }
        // The site file's number is where each line starts; the ceiling is the line's own
        // `MAX_PER_HOUR`, not the site file's number (Wave 34B).
        SECOND_PER_HOUR => {
            let start = site.review().max_per_hour;
            (start > 0).then(|| {
                (overlay.code(SECOND_PER_HOUR).unwrap_or_else(|| start.to_string()), 1, crate::live_review::MAX_PER_HOUR)
            })
        }
        FRONT_PER_HOUR => {
            let start = site.review().front.as_ref()?.max_per_hour;
            Some((overlay.code(FRONT_PER_HOUR).unwrap_or_else(|| start.to_string()), 1, crate::live_front::MAX_PER_HOUR))
        }
        BIG_PER_HOUR => {
            let start = site.review().max_per_hour;
            model_control::has_slot(site, Slot::Big).then(|| {
                (overlay.code(BIG_PER_HOUR).unwrap_or_else(|| start.to_string()), 0, crate::live_review::MAX_PER_HOUR)
            })
        }
        _ => None,
    }
}

/// The overlay as far as the site allows it: each key in range, for a line that is on. The keys
/// left out are named.
fn within_site(site: &crate::site::SiteConfig, overlay: &Overlay) -> (Overlay, Vec<&'static str>) {
    let mut out = Overlay { schema: OVERLAY_SCHEMA.into(), seq: overlay.seq, ..Default::default() };
    let mut ignored = Vec::new();
    if let Some(h) = overlay.daily_digest_hour {
        if h <= 23 { out.daily_digest_hour = Some(h) } else { ignored.push("daily_digest_hour") }
    }
    if let Some(n) = overlay.review_max_per_hour {
        let on = site.review().max_per_hour > 0;
        if on && (1..=crate::live_review::MAX_PER_HOUR).contains(&n) {
            out.review_max_per_hour = Some(n)
        } else {
            ignored.push("review_max_per_hour")
        }
    }
    if let Some(n) = overlay.front_max_per_hour {
        match site.review().front.as_ref() {
            Some(_) if (1..=crate::live_front::MAX_PER_HOUR).contains(&n) => out.front_max_per_hour = Some(n),
            _ => ignored.push("front_max_per_hour"),
        }
    }
    if let Some(n) = overlay.big_max_per_hour {
        let kept = model_control::has_slot(site, Slot::Big) && n <= crate::live_review::MAX_PER_HOUR;
        if kept { out.big_max_per_hour = Some(n) } else { ignored.push("big_max_per_hour") }
    }
    model_control::within_site(site, overlay, &mut out, &mut ignored);
    (out, ignored)
}

/// A request checked against the site and what is in force: the candidate overlay, or why not.
fn decide(
    site: &crate::site::SiteConfig,
    overlay: &Overlay,
    watch_file: Option<&Path>,
    health_path: &Path,
    request: &spud_console::changes::ChainedChange,
) -> std::result::Result<Overlay, &'static str> {
    let setting = request.setting.as_str();
    // This module's own allow-list, which must agree with the console's.
    if !is_number_setting(setting) || !matches!(setting, DAILY_HOUR | SECOND_PER_HOUR | FRONT_PER_HOUR | BIG_PER_HOUR) {
        return Err("not_allowed");
    }
    let Some((current, lo, hi)) = state_of(site, overlay, watch_file, setting) else { return Err("not_on") };
    let value = match request.new_value.parse::<u32>() {
        Ok(n) if spud_console::changes::is_number_code(&request.new_value) && (lo..=hi).contains(&n) => n,
        _ => return Err("out_of_range"),
    };
    if request.old_value != current || request.new_value == current {
        return Err("stale");
    }
    let candidate = overlay.with(setting, value);
    // The whole candidate, checked as at start.
    if within_site(site, &candidate).1.len() > within_site(site, overlay).1.len() {
        return Err("invalid");
    }
    let valid = match setting {
        DAILY_HOUR => match watch_file {
            Some(path) => crate::watch_health::load_config(path)
                .and_then(|mut c| {
                    c.daily_digest_hour = Some(u64::from(value));
                    c.check(health_path, path)
                })
                .is_ok(),
            None => value <= 23,
        },
        SECOND_PER_HOUR => {
            let mut review = site.review().clone();
            review.max_per_hour = value;
            review.validate().is_ok()
        }
        FRONT_PER_HOUR => {
            let mut review = site.review().clone();
            if let Some(f) = review.front.as_mut() {
                f.max_per_hour = value;
            }
            review.validate().is_ok() && review.front.as_ref().is_some_and(|f| f.validate().is_ok())
        }
        BIG_PER_HOUR => value <= crate::live_review::MAX_PER_HOUR,
        _ => false,
    };
    if !valid {
        return Err("invalid");
    }
    Ok(candidate)
}

/// How far ahead of the manager's clock a request may be dated (the console's clock may run a
/// little fast), in seconds.
const ADMIN_REQUEST_AHEAD_SECONDS: i64 = 60;
/// How long a request made under an admin unlock may wait in the inbox before the manager takes
/// it, in seconds (15 minutes): an older one is refused, never applied late.
const ADMIN_REQUEST_FRESH_SECONDS: i64 = 900;

/// The one check of every request made under an admin unlock, as the manager takes it (Wave 30B
/// round 1), whatever it asks (a mode, a model, an extension), at `now` (the manager's clock),
/// with `revoked` read from the change inbox in the same read as the request:
///
/// 1. the unlock is a current one, never a legacy one ([`spud_console::admin::AdminAuth::is_legacy`]),
///    and held when it was asked and still holds now (`admin_unlock_required`,
///    `admin_unlock_expired`);
/// 2. its session signed in no later than the request, and less than [`spud_console::admin::ADMIN_SIGN_IN_SECONDS`] (14 days)
///    before the request and before now (`admin_sign_in_stale`);
/// 3. the console has not revoked it: locked, signed out, signed out everywhere, or the device
///    revoked (`admin_unlock_revoked`);
/// 4. the request is fresh: dated no more than a minute ahead of now, and no more than 15 minutes
///    before it (`admin_request_stale`).
pub(crate) fn admin_check(request: &spud_console::changes::ChainedChange, revoked: bool, now: f64) -> std::result::Result<(), &'static str> {
    if !now.is_finite() {
        return Err("admin_request_stale");
    }
    let now = now.floor() as i64;
    let Some(auth) = request.admin_auth.as_ref() else { return Err("admin_unlock_required") };
    // A legacy unlock (a request recorded before Wave 30B: no unlock id, no sign-in) is kept in
    // the chain only so that it verifies; it never authorizes anything.
    if auth.is_legacy() || !auth.held_at(request.at) {
        return Err("admin_unlock_required");
    }
    if !auth.held_at(now) {
        return Err("admin_unlock_expired");
    }
    if !(auth.signed_in_at <= request.at && auth.signed_in_fresh_at(request.at) && auth.signed_in_fresh_at(now)) {
        return Err("admin_sign_in_stale");
    }
    if revoked {
        return Err("admin_unlock_revoked");
    }
    let ahead = request.at.checked_sub(now).is_none_or(|d| d > ADMIN_REQUEST_AHEAD_SECONDS);
    let waited = now.checked_sub(request.at).is_none_or(|d| d > ADMIN_REQUEST_FRESH_SECONDS);
    if ahead || waited {
        return Err("admin_request_stale");
    }
    Ok(())
}

fn table(conn: &spud_store::rusqlite::Connection, name: &str) -> Result<bool> {
    Ok(conn.query_row("SELECT count(*)>0 FROM sqlite_master WHERE type='table' AND name=?1", [name], |r| r.get(0))?)
}

impl Changes {
    /// For the site's inbox, creating this module's tables in the hot queue; reads the overlay in
    /// force (keeping only what the site allows) and puts back a change a restart interrupted.
    /// `None` without an inbox (and then an overlay left by an earlier run is set aside).
    pub(crate) fn open(manager: &mut Manager, site: &crate::site::SiteConfig, state: &Path, now: f64) -> Result<Option<Self>> {
        let section = site.console_changes();
        let Some(inbox) = section.inbox.clone() else {
            set_aside(state, now);
            extensions::set_aside(state, now);
            modes::set_aside(state, now);
            return Ok(None);
        };
        section.check_keys_dir(state)?;
        {
            let db = manager.queue.0.db_mut();
            let tx = db.immediate()?;
            tx.execute_batch(SCHEMA)?;
            tx.commit()?;
        }
        let mut changes = Changes {
            inbox,
            watch_file: section.watch_file.clone(),
            state: state.to_owned(),
            overlay: Overlay::empty(),
            ignored: Vec::new(),
            pending: None,
            seen: None,
            fault: None,
            broken_at: None,
            waiting: false,
            read_failures: 0,
            last_error: None,
            last_baseline: None,
            review: None,
            keys_dir: section.model_keys_dir.clone(),
            keys_due: true,
            extensions: extensions::Extensions::open(section, state, None),
            // Without the phone service until the live loop says it has one ([`Self::set_publishing`]).
            modes: modes::Modes::open(section, site_cases(site), site.publication_role(), state, false),
        };
        // A change still being checked when the manager stopped: put back what it replaced.
        let interrupted: Option<(i64, Option<String>)> = manager
            .queue
            .0
            .db()
            .conn()
            .query_row("SELECT seq,previous FROM manager_console_changes WHERE outcome='checking' ORDER BY seq DESC LIMIT 1", [], |r| {
                Ok((r.get(0)?, r.get(1)?))
            })
            .optional()?;
        if let Some((seq, previous)) = interrupted {
            let previous = previous.and_then(|p| Overlay::decode(p.as_bytes())).unwrap_or_else(Overlay::empty);
            write_overlay(state, &previous)?;
            let db = manager.queue.0.db_mut();
            db.execute(
                "UPDATE manager_console_changes SET outcome='rolled_back:restarted',detail='restarted',decided_at=?2,day=?3 WHERE outcome='checking' AND seq<=?1",
                params![seq, now, now.div_euclid(86_400.0) as i64],
            )?;
        }
        let found = match read_overlay(state) {
            Ok(found) => found,
            Err(e) => {
                // Unreadable: nothing of it is taken; the operator's files hold.
                changes.last_error = Some(e.code());
                None
            }
        };
        let (overlay, ignored) = within_site(site, &found.unwrap_or_else(Overlay::empty));
        changes.overlay = overlay;
        changes.ignored = ignored;
        Ok(Some(changes))
    }

    /// What is in force now.
    pub(crate) fn overlay(&self) -> &Overlay {
        &self.overlay
    }

    /// The model service's files the manager was started with. What the console set for line 3
    /// is checked again against line 2's model, now known.
    pub(crate) fn set_review(&mut self, site: &crate::site::SiteConfig, review: Option<crate::live_review::ReviewConfig>) {
        let line2 = extensions::line2_model(review.as_ref(), &model_control::selection(&self.overlay, Slot::Second));
        self.extensions = extensions::Extensions::open(site.console_changes(), &self.state, line2.as_deref());
        self.review = review;
    }

    /// The further requests' items in force: quiet hours, the custom pack, line 3's choice.
    pub fn extensions(&self) -> &extensions::Extensions {
        &self.extensions
    }

    /// Whether the manager has the phone service: live alarms are taken only with it. What the
    /// console set is read again with it.
    pub(crate) fn set_publishing(&mut self, site: &crate::site::SiteConfig, publishing: bool) {
        self.modes = modes::Modes::open(site.console_changes(), site_cases(site), site.publication_role(), &self.state, publishing);
    }

    /// The operating modes in force ([`modes`]).
    pub fn modes(&self) -> &modes::Modes {
        &self.modes
    }

    /// The newest outcome for one setting.
    pub(crate) fn newest(&self, manager: &Manager, setting: &str) -> Option<spud_console::settings::LastChange> {
        last_change(manager.queue.0.db().conn(), setting).ok().flatten()
    }

    /// The change being checked is not in place yet (a line finishes the call it is in first):
    /// its time, and the records that count, start from now.
    pub(crate) fn not_in_place(&mut self, now: f64) {
        if let Some(p) = &mut self.pending
            && p.verdict.is_none()
        {
            p.applied_at = now;
            p.healthy = 0;
        }
    }

    /// Take in the health record just written: while a change settles, count it healthy or put
    /// the change back on the next pass. Remembers the record as the baseline for the next change.
    pub(crate) fn observe(&mut self, health: &Json, now: f64) {
        if let Some(p) = &mut self.pending
            && p.verdict.is_none()
        {
            let written = health["generated_at"].as_f64().unwrap_or(0.0);
            match &p.baseline {
                // A record written after the change took effect.
                Some(base) if written > p.applied_at => match base.trouble(health) {
                    Some(why) => p.verdict = Some(Err(why)),
                    None => {
                        p.healthy += 1;
                        if p.healthy >= HEALTHY_RECORDS {
                            p.verdict = Some(Ok(()));
                        }
                    }
                },
                Some(_) => {}
                None => p.baseline = Some(Baseline::of(health)),
            }
            if p.verdict.is_none() && now - p.applied_at > SETTLE_SECONDS {
                p.verdict = Some(Err("not_settled"));
            }
        }
        if self.pending.is_none() {
            self.last_baseline = Some(Baseline::of(health));
        }
    }

    /// One pass in upkeep: settle the change being checked, else take the next request in (not
    /// while the manager stands back). Never fails: a failure is counted and shown in health.
    pub(crate) fn pass(&mut self, manager: &mut Manager, site: &crate::site::SiteConfig, now: f64, standing_back: bool) -> Event {
        let event = self.pass_one(manager, site, now, standing_back);
        if event != Event::Nothing {
            self.keys_due = true;
        } else if self.keys_due && !standing_back && self.pending.is_none() && self.seen.is_some() && self.fault.is_none() {
            self.prune_keys();
        }
        event
    }

    /// Remove the key files of models that are no longer chosen. Only with nothing being checked
    /// and every request read: until then a model that was replaced may be put back, or asked for
    /// again. The manager's own directory is the only one it must be able to write, so a file that
    /// cannot be removed is left for the console, which removes it too.
    fn prune_keys(&mut self) {
        self.keys_due = false;
        let Some(dir) = &self.keys_dir else { return };
        // The overlay as it is kept, with what this site does not allow now.
        let Ok(kept) = read_overlay(&self.state) else { return };
        let kept = kept.unwrap_or_else(Overlay::empty);
        match model_control::prune_keys(dir, &[&self.overlay, &kept]) {
            // One too new to be removed: looked at again.
            Ok(pruned) => self.keys_due = pruned.young > 0,
            Err(e) => tracing::warn!(code = e.code(), "model_keys_not_pruned"),
        }
    }

    fn pass_one(&mut self, manager: &mut Manager, site: &crate::site::SiteConfig, now: f64, standing_back: bool) -> Event {
        match self.settle(manager, now) {
            Ok(Some(event)) => return event,
            Ok(None) => {}
            Err(e) => {
                self.read_failures = self.read_failures.saturating_add(1);
                self.last_error = Some(e.code());
                return Event::Nothing;
            }
        }
        if self.pending.is_some() || standing_back {
            return Event::Nothing;
        }
        let Some(file) = crate::owner_checks::seen(&self.inbox) else {
            self.waiting = true;
            self.seen = None;
            return Event::Nothing;
        };
        self.waiting = false;
        if self.seen == Some(file) {
            return Event::Nothing;
        }
        match self.take_one(manager, site, now) {
            Ok((event, complete)) => {
                self.last_error = None;
                self.seen = if complete { Some(file) } else { None };
                event
            }
            Err(e) => {
                self.read_failures = self.read_failures.saturating_add(1);
                self.last_error = Some(e.code());
                self.seen = None;
                Event::Nothing
            }
        }
    }

    /// The change being checked, once the records decided it (or its time ran out).
    fn settle(&mut self, manager: &mut Manager, now: f64) -> Result<Option<Event>> {
        let Some(p) = &mut self.pending else { return Ok(None) };
        if p.verdict.is_none() && now - p.applied_at > SETTLE_SECONDS {
            p.verdict = Some(Err("not_settled"));
        }
        let Some(verdict) = p.verdict else { return Ok(None) };
        let p = p.clone();
        let day = now.div_euclid(86_400.0) as i64;
        let event = match verdict {
            Ok(()) => {
                manager.queue.0.db_mut().execute(
                    "UPDATE manager_console_changes SET outcome='applied',decided_at=?2,day=?3 WHERE seq=?1",
                    params![i64::try_from(p.seq).map_err(|_| Error::new("console_changes_seq"))?, now, day],
                )?;
                Event::Recorded
            }
            Err(why) => {
                // Put the previous overlay back first; the record says so only once it is back.
                write_overlay(&self.state, &p.previous)?;
                let outcome = if why == "not_settled" { "rolled_back:not_settled" } else { "rolled_back:unhealthy" };
                manager.queue.0.db_mut().execute(
                    "UPDATE manager_console_changes SET outcome=?2,detail=?3,decided_at=?4,day=?5 WHERE seq=?1",
                    params![i64::try_from(p.seq).map_err(|_| Error::new("console_changes_seq"))?, outcome, why, now, day],
                )?;
                self.overlay = p.previous.clone();
                Event::InForce(self.overlay.clone())
            }
        };
        self.pending = None;
        Ok(Some(event))
    }

    /// Read the next request and decide it. Returns what happened and whether the inbox was read
    /// to its end.
    fn take_one(&mut self, manager: &mut Manager, site: &crate::site::SiteConfig, now: f64) -> Result<(Event, bool)> {
        let (after_seq, after_hash) = {
            let conn = manager.queue.0.db().conn();
            let anchor: Option<(i64, String)> =
                conn.query_row("SELECT seq,hash FROM manager_console_changes_inbox WHERE id=1", [], |r| Ok((r.get(0)?, r.get(1)?))).optional()?;
            match anchor {
                Some((seq, hash)) => (
                    u64::try_from(seq).map_err(|_| Error::new("change_inbox_anchor"))?,
                    Sha256Hex::parse(&hash).map_err(|_| Error::new("change_inbox_anchor"))?,
                ),
                None => (0, Sha256Hex::zero()),
            }
        };
        let found = {
            let path = DbPath::new(&self.inbox)?;
            let db = match open_ro(&path, &OpenOptions { busy_timeout: WAIT, cache_size_kib: Some(256), ..OpenOptions::read_only() }) {
                Ok(db) => db,
                Err(StoreError::Missing) => {
                    self.waiting = true;
                    return Ok((Event::Nothing, false));
                }
                Err(e) => return Err(e.into()),
            };
            db.execute_batch("BEGIN")?;
            // In the same read: whether the console has revoked the unlock the request names.
            let read = spud_console::changes::read_after(db.conn(), after_seq, &after_hash, 1).and_then(|found| {
                let revoked = match found.changes.first().and_then(|c| c.admin_auth.as_ref()) {
                    Some(auth) => spud_console::changes::is_admin_revoked(db.conn(), &auth.unlock_id)?,
                    None => false,
                };
                Ok((found, revoked))
            });
            let _ = db.execute_batch("ROLLBACK");
            read.map_err(|e| Error::new(e.code()))?
        };
        let (found, revoked) = found;
        let Some(request) = found.changes.into_iter().next() else {
            if let Some(at) = found.broken_at {
                self.fault = Some(FAULT_CHAIN);
                self.broken_at = Some(at);
            } else {
                self.fault = None;
                self.broken_at = None;
            }
            return Ok((Event::Nothing, true));
        };
        self.fault = None;
        self.broken_at = None;
        let seq = i64::try_from(request.seq).map_err(|_| Error::new("change_inbox_anchor"))?;
        if spud_console::changes::is_mode_setting(&request.setting) {
            let done = self.modes.take(&self.state, &request, now, revoked);
            self.record_taken(manager, &request, seq, now, done)?;
            return Ok((Event::Recorded, false));
        }
        if extensions::is_extension_setting(&request.setting) {
            return self.take_extension(manager, site, &request, seq, now, revoked);
        }
        let health_path = crate::live::health_path(&self.state);
        let decided = if is_admin_setting(&request.setting) {
            model_control::decide_admin(site, self.review.as_ref(), &self.overlay, &request, now, revoked)
                .and_then(|candidate| self.line3_holds_with(&candidate).map(|()| candidate))
        } else {
            decide(site, &self.overlay, self.watch_file.as_deref(), &health_path, &request)
        };
        let day = now.div_euclid(86_400.0) as i64;
        let previous = String::from_utf8(self.overlay.encode()?).map_err(|_| Error::new("console_overlay_encoding"))?;
        let (outcome, detail) = match &decided {
            Ok(_) => ("checking".to_owned(), None),
            Err(why) => (format!("refused:{why}"), Some(*why)),
        };
        let copy = match &decided {
            // A dated copy of the overlay it replaces, beside it, before anything is written.
            Ok(_) => self.copy_previous(request.seq, now)?,
            Err(_) => None,
        };
        {
            let db = manager.queue.0.db_mut();
            let tx = db.immediate()?;
            tx.execute(
                "INSERT OR IGNORE INTO manager_console_changes(seq,asked_at,taken,actor,setting,old_value,new_value,outcome,detail,\
                 decided_at,day,previous,copy,inbox_hash) VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14)",
                params![
                    seq,
                    request.at,
                    now,
                    request.actor,
                    request.setting,
                    request.old_value,
                    request.new_value,
                    outcome,
                    detail,
                    decided.is_err().then_some(now),
                    decided.is_err().then_some(day),
                    previous,
                    copy,
                    request.hash.as_str(),
                ],
            )?;
            tx.execute(
                "INSERT INTO manager_console_changes_inbox(id,seq,hash,at) VALUES(1,?1,?2,?3) \
                 ON CONFLICT(id) DO UPDATE SET seq=excluded.seq,hash=excluded.hash,at=excluded.at",
                params![seq, request.hash.as_str(), now],
            )?;
            tx.commit()?;
        }
        let Ok(mut candidate) = decided else { return Ok((Event::Recorded, false)) };
        candidate.seq = request.seq;
        if write_overlay(&self.state, &candidate).is_err() {
            // Nothing was taken: the old overlay is still the file (the write replaces it whole).
            manager.queue.0.db_mut().execute(
                "UPDATE manager_console_changes SET outcome='refused:write_failed',detail='write_failed',decided_at=?2,day=?3 WHERE seq=?1",
                params![seq, now, day],
            )?;
            return Ok((Event::Recorded, false));
        }
        self.pending = Some(Pending {
            seq: request.seq,
            setting: request.setting,
            previous: self.overlay.clone(),
            applied_at: now,
            baseline: self.last_baseline.clone(),
            healthy: 0,
            verdict: None,
        });
        self.overlay = candidate;
        Ok((Event::InForce(self.overlay.clone()), false))
    }

    /// Line 3's model stays of another family than line 2's: a change of line 2's model that
    /// would put line 3's choice in force in its family, or leave line 2's model unknown, is
    /// refused, and line 3's choice stays as it is.
    fn line3_holds_with(&self, candidate: &Overlay) -> std::result::Result<(), &'static str> {
        let second = model_control::selection(candidate, Slot::Second);
        if second == model_control::selection(&self.overlay, Slot::Second) {
            return Ok(());
        }
        match self.extensions.line3_agent() {
            Some(choice @ spud_ai::escalation::Line3TargetMode::DistinctFamilyModel { .. }) => {
                let line2 = extensions::line2_model(self.review.as_ref(), &second);
                extensions::check_line3(choice, line2.as_deref(), None)
            }
            _ => Ok(()),
        }
    }

    /// One of the further requests ([`extensions`]): checked and carried out at once (each only
    /// narrows, raises, lists daily or waits for an admin, so there is nothing to settle), then
    /// recorded with its outcome. The overlay is untouched; it is kept as `previous` all the same,
    /// so a record of this kind puts back exactly what is in force.
    fn take_extension(
        &mut self,
        manager: &mut Manager,
        site: &crate::site::SiteConfig,
        request: &spud_console::changes::ChainedChange,
        seq: i64,
        now: f64,
        revoked: bool,
    ) -> Result<(Event, bool)> {
        let labels = site.host_labels();
        let conn = manager.queue.0.db().conn();
        // A draft's machine and rule, from its case's event in the hot queue, named as the brief
        // names it. Bounded: an event body larger than an event may be is not read.
        let case_facts = |case: &str| -> Option<(String, String)> {
            let body: Vec<u8> = conn
                .query_row("SELECT CAST(body AS BLOB) FROM events WHERE id=?1 AND length(CAST(body AS BLOB))<=65536", [case], |r| r.get(0))
                .optional()
                .ok()
                .flatten()?;
            let event: spud_proto::Map = spud_proto::from_slice(&body, &spud_proto::strict::Limits::EVENT).ok()?;
            let rule = event.get("signature_id").and_then(spud_proto::Value::as_str)?.to_owned();
            Some((labels.host(&event), rule))
        };
        let machine_asset = |machine: &str| labels.agent_id_named(machine).map(str::to_owned);
        let context = extensions::Context {
            section: site.console_changes(),
            state: &self.state,
            line2_model: extensions::line2_model(self.review.as_ref(), &model_control::selection(&self.overlay, Slot::Second)),
            now,
            revoked,
            case_facts: &case_facts,
            machine_asset: &machine_asset,
        };
        let done = self.extensions.take(&context, request);
        self.record_taken(manager, request, seq, now, done)?;
        Ok((Event::Recorded, false))
    }

    /// Record a request carried out at once (or refused) with its outcome, and move the inbox's
    /// anchor past it, in one write. The overlay is kept as `previous` all the same.
    fn record_taken(
        &self,
        manager: &mut Manager,
        request: &spud_console::changes::ChainedChange,
        seq: i64,
        now: f64,
        done: std::result::Result<&'static str, &'static str>,
    ) -> Result<()> {
        let day = now.div_euclid(86_400.0) as i64;
        let previous = String::from_utf8(self.overlay.encode()?).map_err(|_| Error::new("console_overlay_encoding"))?;
        let (outcome, detail) = match done {
            Ok(_) => ("applied".to_owned(), None),
            Err(why) => (format!("refused:{why}"), Some(why)),
        };
        let db = manager.queue.0.db_mut();
        let tx = db.immediate()?;
        tx.execute(
            "INSERT OR IGNORE INTO manager_console_changes(seq,asked_at,taken,actor,setting,old_value,new_value,outcome,detail,\
             decided_at,day,previous,copy,inbox_hash) VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,NULL,?13)",
            params![
                seq,
                request.at,
                now,
                request.actor,
                request.setting,
                request.old_value,
                request.new_value,
                outcome,
                detail,
                now,
                day,
                previous,
                request.hash.as_str(),
            ],
        )?;
        tx.execute(
            "INSERT INTO manager_console_changes_inbox(id,seq,hash,at) VALUES(1,?1,?2,?3) \
             ON CONFLICT(id) DO UPDATE SET seq=excluded.seq,hash=excluded.hash,at=excluded.at",
            params![seq, request.hash.as_str(), now],
        )?;
        tx.commit()?;
        Ok(())
    }

    /// Keep a dated copy of the overlay in force before it is replaced. `None` when there is none.
    fn copy_previous(&self, seq: u64, now: f64) -> Result<Option<String>> {
        let path = self.state.join(OVERLAY_FILE);
        let bytes = match spud_store::fs::read_private_file_bounded(&path, MAX_OVERLAY_BYTES, spud_store::fs::ModeRule::ExactlyOwnerRw) {
            Ok(bytes) => bytes,
            Err(StoreError::Missing) => return Ok(None),
            Err(e) => return Err(e.into()),
        };
        let name = format!("{OVERLAY_FILE}.{}-{seq}", crate::brief_days::date(now.div_euclid(86_400.0) as i64));
        let copy = self.state.join(&name);
        if !copy.try_exists()? {
            spud_store::fs::create_private_file_excl(&copy)?;
        }
        spud_store::fs::write_private_file_atomic(&copy, &bytes)?;
        Ok(Some(name))
    }

    /// The numbers of the snapshot that can be changed as they are in force, changeable within
    /// the manager's range, with the newest outcome of each. The big model's budget is listed
    /// here, since without this it is the second line's. Every other setting is left as it is.
    pub(crate) fn annotate(&self, manager: &Manager, site: &crate::site::SiteConfig, settings: &mut spud_console::settings::Settings) {
        use spud_console::settings::{Changeable, Value};
        let conn = manager.queue.0.db().conn();
        for group in &mut settings.groups {
            if group.group == spud_console::settings::Group::Models
                && let Some(big) = crate::settings_snapshot::big_per_hour(site)
            {
                group.settings.push(big);
            }
            for s in &mut group.settings {
                if !is_number_setting(&s.id) {
                    continue;
                }
                let Some((current, min, max)) = state_of(site, &self.overlay, self.watch_file.as_deref(), &s.id) else { continue };
                let from_console = self.overlay.code(&s.id).is_some();
                let words = match current.as_str() {
                    NOT_KNOWN => s.value.clone(),
                    NOT_SET => Value::Words("none".to_owned()),
                    _ if s.id == DAILY_HOUR => Value::Words(format!(
                        "{}{}",
                        spud_console::changes::value_words(&s.id, &current),
                        if from_console { " (changed from the console)" } else { "" }
                    )),
                    _ => Value::Words(format!("{current}{}", if from_console { " (changed from the console)" } else { "" })),
                };
                s.differs = match current.as_str() {
                    NOT_KNOWN => s.differs,
                    NOT_SET => false,
                    _ if s.id == DAILY_HOUR => true,
                    _ => s.differs || from_console,
                };
                s.value = words;
                s.restart = false;
                s.change = Some(Changeable { current, min, max });
                s.last_change = last_change(conn, &s.id).ok().flatten();
            }
        }
        self.annotate_modes(conn, settings);
    }

    /// The two operating modes as they are in force ([`modes`]): changed from the console, the
    /// value and its newest outcome; else as the site file says. A mode is switched from its own
    /// card on the Settings page, never from a setting's form.
    fn annotate_modes(&self, conn: &spud_store::rusqlite::Connection, settings: &mut spud_console::settings::Settings) {
        use spud_console::changes::{AGENT_CASES_MODE, PUBLICATION_ROLE};
        use spud_console::settings::Value;
        for s in settings.groups.iter_mut().flat_map(|g| g.settings.iter_mut()) {
            let (setting, words) = match s.id.as_str() {
                "cases.from_sensors" => (AGENT_CASES_MODE, crate::settings_snapshot::cases_mode_words(self.modes.cases())),
                "messages.role" => (PUBLICATION_ROLE, self.modes.role().code()),
                _ => continue,
            };
            if self.modes.from_console(setting) {
                s.value = Value::Words(format!("{words} (changed from the console)"));
                s.differs = true;
            }
            if self.modes.allowed() {
                s.restart = false;
            }
            if let Some(last) = last_change(conn, setting).ok().flatten() {
                s.last_change = Some(last);
            }
        }
    }

    /// For the health record.
    pub(crate) fn health(&self, manager: &Manager, now: f64) -> Json {
        let conn = manager.queue.0.db().conn();
        let today = now.div_euclid(86_400.0) as i64;
        let counts = brief_counts(conn, today).ok().flatten();
        let last: Option<(i64, String, String, f64)> = conn
            .query_row("SELECT seq,setting,outcome,coalesce(decided_at,taken) FROM manager_console_changes ORDER BY seq DESC LIMIT 1", [], |r| {
                Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?))
            })
            .optional()
            .ok()
            .flatten();
        let mut in_force = json!({
            "daily_digest_hour": self.overlay.daily_digest_hour,
            "review_max_per_hour": self.overlay.review_max_per_hour,
            "front_max_per_hour": self.overlay.front_max_per_hour,
        });
        if let Some(map) = in_force.as_object_mut() {
            map.extend(self.more_in_force());
        }
        let mut out = json!({
            "state": if self.fault.is_some() { "fault" } else if self.pending.is_some() { "checking" } else if self.waiting { "waiting_for_inbox" } else { "reading" },
            "fault": self.fault,
            "broken_at": self.broken_at,
            "in_force": in_force,
            "ignored_at_start": self.ignored,
            "checking": self.pending.as_ref().map(|p| json!({"seq": p.seq, "setting": p.setting, "healthy_records": p.healthy, "since": p.applied_at})),
            "last": last.map(|(seq, setting, outcome, at)| json!({"seq": seq, "setting": setting, "outcome": outcome, "at": at})),
            "today": counts,
            "read_failures": self.read_failures,
            "last_error": self.last_error,
        });
        // Only once one of the further requests was taken or is in force.
        if let (Some(extensions), Some(map)) = (self.extensions.health(), out.as_object_mut()) {
            map.insert("extensions".into(), extensions);
        }
        // Always: the console reads from it whether it may offer the switches at all.
        if let Some(map) = out.as_object_mut() {
            map.insert("mode_switches".into(), self.modes.health());
        }
        out
    }
}

impl Changes {
    /// The rest of what is in force, for the health record: only what was changed, and of a
    /// model named by its address only that there is one.
    fn more_in_force(&self) -> serde_json::Map<String, Json> {
        let o = &self.overlay;
        let chosen = |code: &Option<String>| {
            code.as_deref().and_then(Selection::parse).map(|s| match s {
                Selection::Custom(_) => "custom".to_owned(),
                Selection::OAuth(_) => "oauth".to_owned(),
                other => other.code(),
            })
        };
        [
            ("big_max_per_hour", o.big_max_per_hour.map(Json::from)),
            ("models_paused", o.models_paused.map(Json::from)),
            ("enable_hybrid_line1_guard", o.enable_hybrid_line1_guard.map(Json::from)),
            ("enable_scenario_playbooks_shadow", o.enable_scenario_playbooks_shadow.map(Json::from)),
            ("front_model", chosen(&o.front_model).map(Json::from)),
            ("second_model", chosen(&o.second_model).map(Json::from)),
            ("big_model", chosen(&o.big_model).map(Json::from)),
        ]
        .into_iter()
        .filter_map(|(k, v)| Some((k.to_owned(), v?)))
        .collect()
    }
}

/// The budgets an overlay puts in force, for the live loop: each line's own site value where the
/// overlay holds none. `(second line, front line)`; `None` for a line the site does not give one.
pub(crate) fn budgets(site: &crate::site::SiteConfig, overlay: &Overlay) -> (Option<u32>, Option<u32>) {
    let review = site.review();
    let second = (review.max_per_hour > 0).then(|| overlay.review_max_per_hour.unwrap_or(review.max_per_hour));
    let front = review.front.as_ref().map(|f| overlay.front_max_per_hour.unwrap_or(f.max_per_hour));
    (second, front)
}

/// The newest outcome for one setting.
fn last_change(conn: &spud_store::rusqlite::Connection, setting: &str) -> Result<Option<spud_console::settings::LastChange>> {
    let row: Option<(i64, i64, Option<f64>, String, String, String)> = conn
        .query_row(
            "SELECT seq,asked_at,decided_at,old_value,new_value,outcome FROM manager_console_changes WHERE setting=?1 ORDER BY seq DESC LIMIT 1",
            [setting],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?)),
        )
        .optional()?;
    Ok(row.map(|(seq, asked_at, decided_at, from, to, outcome)| spud_console::settings::LastChange {
        seq: u64::try_from(seq).unwrap_or(0),
        asked_at,
        decided_at: decided_at.map(|t| t as i64),
        from,
        to,
        outcome,
    }))
}

/// The daily brief's counts for one UTC day (by when each was decided): `None` when the manager
/// never took a change in, so a brief of a site without them is exactly as before.
pub(crate) fn brief_counts(conn: &spud_store::rusqlite::Connection, day: i64) -> Result<Option<Json>> {
    if !table(conn, "manager_console_changes")? {
        return Ok(None);
    }
    let (applied, refused, rolled_back): (i64, i64, i64) = conn.query_row(
        "SELECT coalesce(sum(outcome='applied'),0),coalesce(sum(outcome LIKE 'refused:%'),0),\
         coalesce(sum(outcome LIKE 'rolled_back:%'),0) FROM manager_console_changes WHERE day=?1",
        [day],
        |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
    )?;
    Ok(Some(json!({"applied": applied, "refused": refused, "rolled_back": rolled_back})))
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing, clippy::panic)]
#[path = "console_changes_tests.rs"]
mod tests;
