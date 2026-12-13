//! The two operating modes an admin may switch from the console (Wave 30B): sensor cases
//! ([`AGENT_CASES_MODE`], `shadow` or `on`) and alert notifications ([`PUBLICATION_ROLE`],
//! `trial` or `live`). Nothing forces a waiting period between trial and live: the owner decides.
//!
//! **Off unless switched on.** Each request is refused (`mode_switches_off`) unless
//! `[console_changes] allow_mode_switches = true`; it needs the admin unlock it carries, names the
//! value in force as its old value (else `stale`), and is checked here again in full:
//!
//! - sensor cases move only between `shadow` and `on`, and only where the site file has the
//!   deciding step at all (`[feeds.agents] cases` not `off`, else `agent_cases_off`);
//! - live alarms need the phone service the manager was started with (else
//!   `publication_live_without_config`, the start's own rule, [`crate::publication::check_role`]).
//!
//! Closing rules (`cases.closing.*`) and response actions (`actions.*`) are never among them: they
//! stay watch-only in v1.0.0 whatever is switched here.
//!
//! **In force, and where.** What the console set is kept in its own small owner-only file in the
//! manager's state, [`FILE`] (canonical JSON), not in the overlay or the extensions' file: a
//! build that does not know it never reads it, so going back to one puts the site file's modes
//! back and leaves every other console change as it was. A value equal to the site file's is
//! kept as nothing (the site file holds again). At start the file is read again and each value is
//! taken only if the switch is still on and it still passes its check; the others are named in
//! health (`ignored_at_start`) and left out. Without `[console_changes]` the file is set aside
//! (renamed, never deleted), as the overlay is.
//!
//! **Applied at once.** A switch has nothing to settle: the live loop puts it in force on the
//! same pass ([`crate::live`]): the deciding step's mode, whether its cases queue a notification,
//! whether messages are the live system's, and the title of the next message. Health
//! (`agent_cases.mode`, `publication_role`, `console_changes.mode_switches`) and the settings file
//! say what is in force.
use super::ConsoleChangesSection;
use crate::agent_decide::CasesMode;
use crate::publication::Role;
use serde::{Deserialize, Serialize};
use serde_json::{Value as Json, json};
use spud_console::changes::{AGENT_CASES_MODE, ChainedChange, PUBLICATION_ROLE, is_mode_code, is_mode_setting};
use spud_store::StoreError;
use spud_store::fs::{ModeRule, read_private_file_bounded};
use std::path::Path;

/// What is in force, in the manager's state.
pub const FILE: &str = "console-modes.json";
/// Its schema.
pub const SCHEMA: &str = "spudguard.console-modes.v1";
const MAX_FILE_BYTES: u64 = 1024;

/// [`FILE`]: each mode only when the console set it apart from the site file.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModeState {
    /// [`SCHEMA`].
    pub schema: String,
    /// The request that last changed it.
    #[serde(default)]
    pub seq: u64,
    /// Sensor cases, `shadow` or `on`, in place of the site file's.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent_cases: Option<String>,
    /// Alert notifications, `trial` or `live`, in place of the site file's.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub publication_role: Option<String>,
}

impl Default for ModeState {
    fn default() -> Self {
        ModeState { schema: SCHEMA.into(), seq: 0, agent_cases: None, publication_role: None }
    }
}

impl ModeState {
    fn decode(bytes: &[u8]) -> Option<Self> {
        let s: ModeState = spud_proto::from_slice(bytes, &spud_proto::strict::Limits::MANIFEST).ok()?;
        let whole = s.schema == SCHEMA
            && s.agent_cases.as_deref().is_none_or(|c| is_mode_code(AGENT_CASES_MODE, c))
            && s.publication_role.as_deref().is_none_or(|r| is_mode_code(PUBLICATION_ROLE, r));
        whole.then_some(s)
    }
}

/// [`FILE`] in a state directory: `Ok(None)` when there is none. The directory is checked as
/// the write checks it (private, owned, no link), and the file is read without following a link.
pub fn read_state(state: &Path) -> crate::Result<Option<ModeState>> {
    spud_store::fs::check_private_dir(state)?;
    match read_private_file_bounded(&state.join(FILE), MAX_FILE_BYTES, ModeRule::ExactlyOwnerRw) {
        Ok(bytes) => ModeState::decode(&bytes).map(Some).ok_or(crate::Error::new("console_modes_invalid")),
        Err(StoreError::Missing) => Ok(None),
        Err(e) => Err(e.into()),
    }
}

fn write_state(state: &Path, value: &ModeState) -> Result<(), &'static str> {
    let bytes = spud_proto::canonical::to_vec_serialize(value).map_err(|_| "invalid")?;
    // Never write a file that could not be read back.
    if ModeState::decode(&bytes).as_ref() != Some(value) || bytes.len() as u64 > MAX_FILE_BYTES {
        return Err("invalid");
    }
    // Written whole, in one rename, or not at all: never an empty file first.
    spud_store::fs::write_private_file_atomic(&state.join(FILE), &bytes).map_err(|_| "write_failed")
}

/// Without `[console_changes]`: the file is set aside (renamed, never deleted).
pub(crate) fn set_aside(state: &Path, now: f64) -> bool {
    let path = state.join(FILE);
    if std::fs::symlink_metadata(&path).is_err() {
        return false;
    }
    let aside = state.join(format!("{FILE}.off-{}-{}", crate::brief_days::date(now.div_euclid(86_400.0) as i64), now as i64));
    std::fs::rename(&path, aside).is_ok()
}

fn cases_of(code: &str) -> CasesMode {
    if code == "on" { CasesMode::On } else { CasesMode::Shadow }
}

fn role_of(code: &str) -> Role {
    if code == "live" { Role::Live } else { Role::Trial }
}

/// The modes in force, as the manager holds them.
#[derive(Debug, Default)]
pub struct Modes {
    allowed: bool,
    site_cases: CasesMode,
    site_role: Role,
    publishing: bool,
    state: ModeState,
    ignored: Vec<&'static str>,
    last_error: Option<&'static str>,
    /// [`FILE`] was there at start and could not be read or was not valid: both modes are held
    /// on their safe side ([`Modes::cases`], [`Modes::role`]) until a valid switch is written.
    held_safe: bool,
    applied: u64,
    refused: u64,
}

impl Modes {
    /// Read [`FILE`] and keep what the site still allows: the switch on, sensor cases not off in
    /// the site file, and live alarms only with the phone service (`publishing`).
    pub fn open(section: &ConsoleChangesSection, site_cases: CasesMode, site_role: Role, state: &Path, publishing: bool) -> Self {
        let mut out = Modes { allowed: section.allow_mode_switches, site_cases, site_role, publishing, ..Modes::default() };
        let found = match read_state(state) {
            Ok(found) => found.unwrap_or_default(),
            Err(e) => {
                // What the console set cannot be known: never the site file's live values in its
                // place. Held on the safe side, and said in health, until a valid switch is written
                // (or the file is put right and the manager starts again). Held whether or not
                // the switches are allowed now: a file that is there was written by a console that
                // could switch, and what it held is not known (Round 2 Medium #5). Without
                // `[console_changes]` the file is set aside before this is reached.
                out.last_error = Some(if e.code() == "console_modes_invalid" { "console_modes_invalid" } else { "console_modes_unreadable" });
                out.held_safe = true;
                ModeState::default()
            }
        };
        out.state.seq = found.seq;
        if let Some(cases) = found.agent_cases {
            if out.allowed && site_cases != CasesMode::Off {
                out.state.agent_cases = Some(cases);
            } else {
                out.ignored.push("agent_cases");
            }
        }
        if let Some(role) = found.publication_role {
            if out.allowed && (role != "live" || publishing) {
                out.state.publication_role = Some(role);
            } else {
                out.ignored.push("publication_role");
            }
        }
        out
    }

    /// Sensor cases in force: the console's, else the site file's; held at shadow (off stays off)
    /// while [`FILE`] could not be read.
    pub fn cases(&self) -> CasesMode {
        let cases = self.state.agent_cases.as_deref().map_or(self.site_cases, cases_of);
        if self.held_safe && cases == CasesMode::On { CasesMode::Shadow } else { cases }
    }

    /// Alert notifications in force: the console's, else the site file's; held at trial while
    /// [`FILE`] could not be read.
    pub fn role(&self) -> Role {
        if self.held_safe { Role::Trial } else { self.state.publication_role.as_deref().map_or(self.site_role, role_of) }
    }

    /// Both modes are held on their safe side because [`FILE`] could not be read at start.
    pub fn held_safe(&self) -> bool {
        self.held_safe
    }

    /// The console switched `setting` apart from the site file.
    pub fn from_console(&self, setting: &str) -> bool {
        match setting {
            AGENT_CASES_MODE => self.state.agent_cases.is_some(),
            PUBLICATION_ROLE => self.state.publication_role.is_some(),
            _ => false,
        }
    }

    /// The manager takes these switches from the console.
    pub fn allowed(&self) -> bool {
        self.allowed
    }

    /// What is in force.
    pub fn state(&self) -> &ModeState {
        &self.state
    }

    /// The value in force of a mode setting, as a request's old value names it.
    fn current_code(&self, setting: &str) -> &'static str {
        if setting == AGENT_CASES_MODE { self.cases().code() } else { self.role().code() }
    }

    /// Check one request and carry it out at `now` (the manager's clock), `revoked` saying whether
    /// the change inbox names its unlock as revoked. `Ok` names what was done; `Err` why not.
    /// Nothing is changed when it is refused.
    pub fn take(&mut self, state: &Path, request: &ChainedChange, now: f64, revoked: bool) -> Result<&'static str, &'static str> {
        let done = self.take_inner(state, request, now, revoked);
        match done {
            Ok(_) => self.applied = self.applied.saturating_add(1),
            Err(_) => self.refused = self.refused.saturating_add(1),
        }
        done
    }

    fn take_inner(&mut self, state: &Path, request: &ChainedChange, now: f64, revoked: bool) -> Result<&'static str, &'static str> {
        let setting = request.setting.as_str();
        if !is_mode_setting(setting) {
            return Err("not_allowed");
        }
        // The switch first: one turned off since is not in force, even for the request that set it.
        if !self.allowed {
            return Err("mode_switches_off");
        }
        // Then the unlock, before anything else is said of the request: held when asked, and
        // still held, fresh and not revoked now (the shared check of every admin request).
        if !request.admin_auth.as_ref().is_some_and(|a| a.held_at(request.at)) {
            return Err("admin_unlock_required");
        }
        super::admin_check(request, revoked, now)?;
        let value = request.new_value.as_str();
        if !is_mode_code(setting, value) {
            return Err("invalid");
        }
        let current = self.current_code(setting);
        // The same request read again (its outcome could not be recorded): in force already.
        if request.seq != 0 && self.state.seq == request.seq && current == value {
            return Ok("already_in_force");
        }
        if request.old_value != current || value == current {
            return Err("stale");
        }
        // Held safe: what is in force (the safe side) is what the new file starts from, so a switch
        // of one mode never lets the other go back to a live value of the site file.
        let mut next = if self.held_safe { self.safe_state() } else { self.state.clone() };
        if setting == AGENT_CASES_MODE {
            if self.site_cases == CasesMode::Off {
                return Err("agent_cases_off");
            }
            next.agent_cases = (value != self.site_cases.code()).then(|| value.to_owned());
        } else {
            if value == "live" && !self.publishing {
                return Err(crate::publication::LIVE_WITHOUT_CONFIG);
            }
            next.publication_role = (value != self.site_role.code()).then(|| value.to_owned());
        }
        next.seq = request.seq;
        write_state(state, &next)?;
        self.ignored.retain(|item| *item != if setting == AGENT_CASES_MODE { "agent_cases" } else { "publication_role" });
        self.state = next;
        self.held_safe = false;
        Ok(if setting == AGENT_CASES_MODE { "agent_cases" } else { "publication_role" })
    }

    /// The state that names what is in force while held safe: each mode apart from the site
    /// file's kept, as a written state keeps it.
    fn safe_state(&self) -> ModeState {
        let cases = self.cases().code();
        let role = self.role().code();
        ModeState {
            schema: SCHEMA.into(),
            seq: self.state.seq,
            agent_cases: (cases != self.site_cases.code()).then(|| cases.to_owned()),
            publication_role: (role != self.site_role.code()).then(|| role.to_owned()),
        }
    }

    /// For the health record (`console_changes.mode_switches`): whether the console may switch
    /// them, what is in force and whether the console set it.
    pub fn health(&self) -> Json {
        json!({
            "allowed": self.allowed,
            "agent_cases": self.cases().code(),
            "publication_role": self.role().code(),
            "publishing": self.publishing,
            "from_console": {
                "agent_cases": self.state.agent_cases.is_some(),
                "publication_role": self.state.publication_role.is_some(),
            },
            "ignored_at_start": self.ignored,
            "applied": self.applied,
            "refused": self.refused,
            "last_error": self.last_error,
            "held_safe": self.held_safe,
        })
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing, clippy::panic)]
mod tests {
    use super::*;
    use spud_console::admin::{AdminAuth, MAX_ADMIN_UNLOCK_SECONDS, Method};
    use std::os::unix::fs::PermissionsExt;

    const AT: i64 = 1_700_000_000;

    fn dir() -> tempfile::TempDir {
        tempfile::Builder::new().permissions(std::fs::Permissions::from_mode(0o700)).tempdir().unwrap()
    }

    fn on() -> ConsoleChangesSection {
        ConsoleChangesSection { inbox: Some("/srv/example/console-changes.sqlite".into()), allow_mode_switches: true, ..Default::default() }
    }

    fn ask(seq: u64, setting: &str, old: &str, new: &str, auth: Option<AdminAuth>) -> ChainedChange {
        ChainedChange {
            seq,
            at: AT,
            actor: "operator".into(),
            setting: setting.into(),
            old_value: old.into(),
            new_value: new.into(),
            admin_auth: auth,
            hash: spud_proto::digest::Sha256Hex::zero(),
        }
    }

    fn unlock() -> Option<AdminAuth> {
        Some(AdminAuth { method: Method::Totp, unlocked_at: AT - 7_200, expires: AT + 3_600, unlock_id: spud_console::admin::SAMPLE_UNLOCK_ID.into(), signed_in_at: AT - 7_200 })
    }

    #[test]
    fn off_unless_switched_on_and_never_without_a_live_unlock() {
        let d = dir();
        let mut off = Modes::open(&ConsoleChangesSection::default(), CasesMode::Shadow, Role::Trial, d.path(), true);
        assert_eq!(off.take(d.path(), &ask(1, AGENT_CASES_MODE, "shadow", "on", unlock()), AT as f64, false), Err("mode_switches_off"));
        let mut m = Modes::open(&on(), CasesMode::Shadow, Role::Trial, d.path(), true);
        // No unlock, one that lapsed, one written for longer than any session, one not begun yet.
        for auth in [
            None,
            Some(AdminAuth { method: Method::Totp, unlocked_at: AT - 100, expires: AT, unlock_id: spud_console::admin::SAMPLE_UNLOCK_ID.into(), signed_in_at: AT - 100 }),
            Some(AdminAuth { method: Method::Totp, unlocked_at: AT - 100, expires: AT - 100 + MAX_ADMIN_UNLOCK_SECONDS + 1, unlock_id: spud_console::admin::SAMPLE_UNLOCK_ID.into(), signed_in_at: AT - 100 }),
            Some(AdminAuth { method: Method::Totp, unlocked_at: AT + 1, expires: AT + 100, unlock_id: spud_console::admin::SAMPLE_UNLOCK_ID.into(), signed_in_at: AT + 1 }),
        ] {
            assert_eq!(m.take(d.path(), &ask(1, AGENT_CASES_MODE, "shadow", "on", auth.clone()), AT as f64, false), Err("admin_unlock_required"), "{auth:?}");
        }
        // Closing rules and actions are never modes; nor is "off".
        for setting in ["cases.closing.routine_admin", "actions.block_address", "cases.mode"] {
            assert_eq!(m.take(d.path(), &ask(1, setting, "shadow", "on", unlock()), AT as f64, false), Err("not_allowed"), "{setting}");
        }
        assert_eq!(m.take(d.path(), &ask(1, AGENT_CASES_MODE, "shadow", "off", unlock()), AT as f64, false), Err("invalid"));
        assert_eq!(m.take(d.path(), &ask(1, PUBLICATION_ROLE, "trial", "on", unlock()), AT as f64, false), Err("invalid"));
        assert!(!d.path().join(FILE).exists(), "nothing refused writes anything");
        assert_eq!((m.cases(), m.role()), (CasesMode::Shadow, Role::Trial));
    }

    #[test]
    fn a_switch_is_taken_at_once_kept_across_a_restart_and_put_back_to_the_site_file() {
        let d = dir();
        let mut m = Modes::open(&on(), CasesMode::Shadow, Role::Trial, d.path(), true);
        assert_eq!(m.take(d.path(), &ask(1, AGENT_CASES_MODE, "shadow", "on", unlock()), AT as f64, false), Ok("agent_cases"));
        assert_eq!(m.take(d.path(), &ask(2, PUBLICATION_ROLE, "trial", "live", unlock()), AT as f64, false), Ok("publication_role"));
        assert_eq!((m.cases(), m.role()), (CasesMode::On, Role::Live));
        assert_eq!(std::fs::metadata(d.path().join(FILE)).unwrap().permissions().mode() & 0o777, 0o600);
        // The old value must be the one in force.
        assert_eq!(m.take(d.path(), &ask(3, AGENT_CASES_MODE, "shadow", "on", unlock()), AT as f64, false), Err("stale"));
        // The same request read again is in force already.
        assert_eq!(m.take(d.path(), &ask(2, PUBLICATION_ROLE, "trial", "live", unlock()), AT as f64, false), Ok("already_in_force"));
        // After a restart, as it was.
        let again = Modes::open(&on(), CasesMode::Shadow, Role::Trial, d.path(), true);
        assert_eq!((again.cases(), again.role()), (CasesMode::On, Role::Live));
        assert_eq!(again.health()["from_console"], json!({"agent_cases": true, "publication_role": true}));
        // Back to the site file's value: kept as nothing.
        let mut m = again;
        assert_eq!(m.take(d.path(), &ask(4, AGENT_CASES_MODE, "on", "shadow", unlock()), AT as f64, false), Ok("agent_cases"));
        assert_eq!(read_state(d.path()).unwrap().unwrap().agent_cases, None);
        assert_eq!(m.health()["agent_cases"], "shadow");
        // Switched off in the site file: nothing of it is taken at start, and it says so.
        let off = Modes::open(&ConsoleChangesSection { allow_mode_switches: false, ..on() }, CasesMode::Shadow, Role::Trial, d.path(), true);
        assert_eq!((off.cases(), off.role()), (CasesMode::Shadow, Role::Trial));
        assert_eq!(off.health()["ignored_at_start"], json!(["publication_role"]));
    }

    #[test]
    fn live_alarms_need_the_phone_service_and_cases_need_the_deciding_step() {
        let d = dir();
        let mut quiet = Modes::open(&on(), CasesMode::Off, Role::Trial, d.path(), false);
        assert_eq!(quiet.take(d.path(), &ask(1, PUBLICATION_ROLE, "trial", "live", unlock()), AT as f64, false), Err("publication_live_without_config"));
        assert_eq!(quiet.take(d.path(), &ask(1, AGENT_CASES_MODE, "off", "on", unlock()), AT as f64, false), Err("agent_cases_off"));
        // Live set when the phone service was there is not taken at a start without it.
        let mut m = Modes::open(&on(), CasesMode::Shadow, Role::Trial, d.path(), true);
        m.take(d.path(), &ask(1, PUBLICATION_ROLE, "trial", "live", unlock()), AT as f64, false).unwrap();
        let without = Modes::open(&on(), CasesMode::Shadow, Role::Trial, d.path(), false);
        assert_eq!(without.role(), Role::Trial);
        assert_eq!(without.health()["ignored_at_start"], json!(["publication_role"]));
        // Sensor cases off in the site file stay off.
        let off = Modes::open(&on(), CasesMode::Off, Role::Trial, d.path(), true);
        assert_eq!(off.cases(), CasesMode::Off);
        let mut off = off;
        assert_eq!(off.take(d.path(), &ask(2, AGENT_CASES_MODE, "shadow", "on", unlock()), AT as f64, false), Err("stale"));
    }

    #[test]
    fn a_tampered_file_is_not_taken() {
        let d = dir();
        let path = d.path().join(FILE);
        spud_store::fs::create_private_file_excl(&path).unwrap();
        spud_store::fs::write_private_file_atomic(&path, br#"{"agent_cases":"off","schema":"spudguard.console-modes.v1","seq":1}"#).unwrap();
        let m = Modes::open(&on(), CasesMode::Shadow, Role::Trial, d.path(), true);
        assert_eq!((m.cases(), m.health()["last_error"].as_str()), (CasesMode::Shadow, Some("console_modes_invalid")));
    }

    /// A file that is there but cannot be taken: what the console set cannot be known, so neither
    /// the site file's live values nor the file's are in force. Cases are held at shadow (off
    /// stays off) and alarms at trial, said in health, until a valid switch is written; that
    /// switch never lets the other mode go back to the site file's live value.
    #[test]
    fn a_corrupt_or_unreadable_file_holds_both_modes_on_their_safe_side() {
        let d = dir();
        let path = d.path().join(FILE);
        std::fs::write(&path, b"{\"schema\":\"spudguard.console-modes.v1\",\"seq\":").unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        let m = Modes::open(&on(), CasesMode::On, Role::Live, d.path(), true);
        assert_eq!((m.cases(), m.role(), m.held_safe()), (CasesMode::Shadow, Role::Trial, true));
        let h = m.health();
        assert_eq!((h["last_error"].as_str(), h["held_safe"].as_bool()), (Some("console_modes_invalid"), Some(true)), "{h}");
        assert_eq!((h["agent_cases"].as_str(), h["publication_role"].as_str()), (Some("shadow"), Some("trial")), "{h}");
        // Off in the site file stays off.
        let off = Modes::open(&on(), CasesMode::Off, Role::Live, d.path(), true);
        assert_eq!((off.cases(), off.role()), (CasesMode::Off, Role::Trial));
        // Not allowed to switch: what the console's file held is still not known, so both modes are
        // held on their safe side all the same, never the site file's live values (Round 2
        // Medium #5); off in the site file stays off.
        let not = Modes::open(&ConsoleChangesSection { allow_mode_switches: false, ..on() }, CasesMode::On, Role::Live, d.path(), true);
        assert_eq!((not.cases(), not.role(), not.held_safe()), (CasesMode::Shadow, Role::Trial, true));
        assert_eq!(not.health()["last_error"], "console_modes_invalid");
        let not_off = Modes::open(&ConsoleChangesSection { allow_mode_switches: false, ..on() }, CasesMode::Off, Role::Live, d.path(), true);
        assert_eq!((not_off.cases(), not_off.role(), not_off.held_safe()), (CasesMode::Off, Role::Trial, true));

        // A valid switch of the cases writes what is in force for the alarms too: still trial.
        let mut m = m;
        assert_eq!(m.take(d.path(), &ask(1, AGENT_CASES_MODE, "shadow", "on", unlock()), AT as f64, false), Ok("agent_cases"));
        assert_eq!((m.cases(), m.role(), m.held_safe()), (CasesMode::On, Role::Trial, false));
        let kept = read_state(d.path()).unwrap().unwrap();
        assert_eq!((kept.agent_cases, kept.publication_role.as_deref()), (None, Some("trial")));
        let again = Modes::open(&on(), CasesMode::On, Role::Live, d.path(), true);
        assert_eq!((again.cases(), again.role(), again.held_safe()), (CasesMode::On, Role::Trial, false));

        // Unreadable (not the owner's alone): held the same way, and said as unreadable.
        let d = dir();
        let path = d.path().join(FILE);
        std::fs::write(&path, br#"{"schema":"spudguard.console-modes.v1","seq":1}"#).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        let m = Modes::open(&on(), CasesMode::On, Role::Live, d.path(), true);
        assert_eq!((m.cases(), m.role(), m.held_safe()), (CasesMode::Shadow, Role::Trial, true));
        assert_eq!(m.health()["last_error"], "console_modes_unreadable");
        // A state directory others may write to is not read from either.
        let d = dir();
        std::fs::set_permissions(d.path(), std::fs::Permissions::from_mode(0o777)).unwrap();
        let m = Modes::open(&on(), CasesMode::On, Role::Live, d.path(), true);
        assert_eq!((m.cases(), m.role(), m.health()["last_error"].as_str()), (CasesMode::Shadow, Role::Trial, Some("console_modes_unreadable")));
    }
}
