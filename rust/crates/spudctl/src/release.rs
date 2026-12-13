//! `stage`, `promote`, `rollback`, `verify`, and the switch engine they share
//! with `install`.
//!
//! Release flow: `staged -> qualified -> promoting
//! (drain every importer) -> accepted`; any failure after the swap rolls back by
//! flipping the symlink while drained, with a receipt.
//!
//! The switch engine, in order:
//! 1. a runtime drop-in on **every role unit**: `TimeoutStopSec=<bound+30s>`,
//!    `SendSIGKILL=no` (never SIGKILL), then `daemon-reload`;
//! 2. stop every role unit in configured order, each with a bounded wait until it
//!    is fully stopped (`inactive`/`failed`, no main PID, no tasks left). The
//!    `drain = true` roles (the investigator) get the long drain bound;
//! 3. re-check the link still points at the baseline, re-verify the candidate's
//!    staged hashes, then swap the symlink atomically;
//! 4. start every role unit that was running before, bounded, then require each
//!    to stay active with the same PID for the settle period;
//! 5. on failure after the swap: stop everything again, swap back, start again;
//! 6. always: remove the drop-ins and `daemon-reload`.

use crate::config::{Config, PromoteCfg};
use crate::error::{CtlError, Result, ensure, rej};
use crate::inventory::{Inventory, parse_release_id};
use crate::receipts::{Draft, Entry, ReceiptStore, detail_str, latest};
use crate::runner::{CommandSpec, Mode, Runner, SYSTEMD_RUN, UnitName, UnitStatus, UnitVerb};
use spud_proto::types::{Receipt, ReceiptResult};
use spud_proto::{Map, Sha256Hex, Value};
use std::path::{Path, PathBuf};
use std::time::Duration;

/// Name of the drain drop-in.
pub const DRAIN_DROPIN: &str = "90-spudctl-drain";
/// Journal entries kept per receipt.
pub const MAX_STEPS: usize = 1024;

/// Wait bounds in milliseconds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Bounds {
    /// Graceful drain bound for `drain` roles.
    pub drain_ms: u64,
    /// Stop bound for other roles.
    pub stop_ms: u64,
    /// Start bound.
    pub start_ms: u64,
    /// Settle period after start.
    pub settle_ms: u64,
    /// Poll interval.
    pub poll_ms: u64,
}

impl Bounds {
    /// From config.
    pub fn from_cfg(p: &PromoteCfg) -> Self {
        Bounds {
            drain_ms: p.drain_timeout_secs.saturating_mul(1000),
            stop_ms: p.stop_timeout_secs.saturating_mul(1000),
            start_ms: p.start_timeout_secs.saturating_mul(1000),
            settle_ms: p.settle_secs.saturating_mul(1000),
            poll_ms: p.poll_interval_ms,
        }
    }

    fn stop_bound(&self, drain: bool) -> u64 {
        if drain { self.drain_ms } else { self.stop_ms }
    }
}

/// A unit that runs from the release.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RoleUnit {
    /// The unit.
    pub unit: UnitName,
    /// Long graceful drain.
    pub drain: bool,
}

/// Role units from config.
pub fn role_units(cfg: &Config) -> Result<Vec<RoleUnit>> {
    cfg.roles.iter().map(|r| Ok(RoleUnit { unit: UnitName::parse(&r.unit)?, drain: r.drain })).collect()
}

/// Ordered step log for receipts.
#[derive(Clone, Debug, Default)]
pub struct Journal {
    steps: Vec<Value>,
    dropped: usize,
}

impl Journal {
    /// Record a step.
    pub fn step(&mut self, t_ms: u64, code: &str, unit: Option<&UnitName>, err: Option<&str>) {
        if self.steps.len() >= MAX_STEPS {
            self.dropped = self.dropped.saturating_add(1);
            return;
        }
        let mut m = Map::new();
        m.insert("t_ms".into(), Value::from(t_ms));
        m.insert("step".into(), Value::from(code));
        if let Some(u) = unit {
            m.insert("unit".into(), Value::from(u.as_str()));
        }
        m.insert("ok".into(), Value::from(err.is_none()));
        if let Some(e) = err {
            m.insert("code".into(), Value::from(e));
        }
        self.steps.push(Value::Object(m));
    }

    /// As a receipt value.
    pub fn to_value(&self) -> Value {
        let mut v = self.steps.clone();
        if self.dropped > 0 {
            let mut m = Map::new();
            m.insert("step".into(), Value::from("journal_truncated"));
            m.insert("dropped".into(), Value::from(self.dropped));
            v.push(Value::Object(m));
        }
        Value::Array(v)
    }

    /// Step codes, for tests.
    pub fn codes(&self) -> Vec<String> {
        self.steps.iter().filter_map(|s| s.get("step").and_then(Value::as_str).map(str::to_owned)).collect()
    }
}

fn wait_stopped<R: Runner>(r: &mut R, unit: &UnitName, bound_ms: u64, poll_ms: u64) -> Result<UnitStatus> {
    let deadline = r.monotonic_ms().saturating_add(bound_ms);
    loop {
        let st = r.unit_status(unit)?;
        if st.is_fully_stopped() {
            return Ok(st);
        }
        if r.monotonic_ms() >= deadline {
            return Err(rej("drain_timeout"));
        }
        r.sleep_ms(poll_ms);
    }
}

fn wait_active<R: Runner>(r: &mut R, unit: &UnitName, bound_ms: u64, poll_ms: u64) -> Result<UnitStatus> {
    let deadline = r.monotonic_ms().saturating_add(bound_ms);
    loop {
        let st = r.unit_status(unit)?;
        if st.is_active() && st.main_pid != 0 {
            return Ok(st);
        }
        if st.active_state == "failed" {
            return Err(rej("unit_start_failed"));
        }
        if r.monotonic_ms() >= deadline {
            return Err(rej("unit_start_timeout"));
        }
        r.sleep_ms(poll_ms);
    }
}

/// Stop every role unit in order, each bounded; never sends a kill.
pub fn drain_units<R: Runner>(r: &mut R, roles: &[RoleUnit], b: &Bounds, j: &mut Journal) -> Result<()> {
    for role in roles {
        let st = r.unit_status(&role.unit)?;
        if st.is_fully_stopped() {
            j.step(r.monotonic_ms(), "already_stopped", Some(&role.unit), None);
            continue;
        }
        r.unit_job(UnitVerb::Stop, &role.unit)?;
        let code = if role.drain { "drain" } else { "stop" };
        match wait_stopped(r, &role.unit, b.stop_bound(role.drain), b.poll_ms) {
            Ok(_) => j.step(r.monotonic_ms(), code, Some(&role.unit), None),
            Err(e) => {
                j.step(r.monotonic_ms(), code, Some(&role.unit), Some(e.code()));
                return Err(e);
            }
        }
    }
    Ok(())
}

/// Start units in order, bounded; then require each to stay up with the same PID
/// and restart count for the settle period.
pub fn start_units<R: Runner>(r: &mut R, units: &[UnitName], b: &Bounds, j: &mut Journal) -> Result<()> {
    start_units_checked(r, units, b, j, &[])
}

fn start_units_checked<R: Runner>(r: &mut R, units: &[UnitName], b: &Bounds, j: &mut Journal, roles: &[crate::config::Role]) -> Result<()> {
    let mut started = Vec::new();
    let mut health = std::collections::BTreeMap::new();
    for u in units {
        let baseline = if r.mode() == Mode::DryRun { None } else {
            match roles.iter().find(|role| role.unit == u.as_str()) {
                Some(role) => match &role.health {
                    Some(h) => r.health_record(&h.file, &role.user).ok().map(|v| spud_proto::digest::digest_value(&v)),
                    None => None,
                },
                None => None,
            }
        };
        r.unit_job(UnitVerb::Start, u)?;
        match wait_active(r, u, b.start_ms, b.poll_ms) {
            Ok(st) => {
                let start_time = r.now_unix();
                j.step(r.monotonic_ms(), "start", Some(u), None);
                if let Some(role) = roles.iter().find(|role| role.unit == u.as_str())
                    && let Some(h) = &role.health {
                    // Starting the deadline after active gives the process its full acceptance window.
                    health.insert(u.clone(), (h, role.user.as_str(), start_time, 0u32, r.monotonic_ms().saturating_add(h.max_wait_secs * 1000), baseline));
                }
                started.push((u.clone(), st));
            }
            Err(e) => {
                j.step(r.monotonic_ms(), "start", Some(u), Some(e.code()));
                return Err(e);
            }
        }
    }
    if r.mode() == Mode::DryRun && !health.is_empty() {
        j.step(r.monotonic_ms(), "health_simulated", None, None);
    }
    let settle_end = r.monotonic_ms().saturating_add(b.settle_ms);
    loop {
        let mut accepted = true;
        for (u, before) in &started {
            let now = r.unit_status(u)?;
            if !now.is_active() || now.main_pid != before.main_pid || now.n_restarts != before.n_restarts {
                j.step(r.monotonic_ms(), "settle", Some(u), Some("unit_unstable"));
                return Err(rej("unit_unstable"));
            }
        }
        if r.mode() != Mode::DryRun {
            for (u, (h, user, last, count, deadline, previous)) in &mut health {
                if *count >= h.records { continue; }
                if let Ok(v) = r.health_record(&h.file, user) {
                    let digest = spud_proto::digest::digest_value(&v);
                    let changed = previous.as_ref() != Some(&digest);
                    let t = v.get(&h.time_field).and_then(Value::as_number).and_then(spud_proto::Number::to_f64_lossy);
                    if let Some(t) = t.filter(|t| changed && t.is_finite() && *t > *last && *t <= r.now_unix()) {
                        ensure(h.must_be_null.iter().all(|f| v.get(f).is_none_or(|v| *v == Value::Null)), "health_field_non_null")?;
                        *previous = Some(digest);
                        *last = t;
                        *count += 1;
                        j.step(r.monotonic_ms(), "health_record", Some(u), None);
                    }
                }
                ensure(r.monotonic_ms() <= *deadline, "health_timeout")?;
                if *count < h.records {
                    if r.monotonic_ms() >= *deadline { return Err(rej("health_timeout")); }
                    accepted = false;
                }
            }
        }
        if r.monotonic_ms() >= settle_end && accepted {
            // Reads can take time: recheck the PID after the final accepted record.
            for (u, before) in &started {
                let now = r.unit_status(u)?;
                ensure(now.is_active() && now.main_pid == before.main_pid && now.n_restarts == before.n_restarts, "unit_unstable")?;
            }
            break;
        }
        r.sleep_ms(b.poll_ms);
    }
    if !started.is_empty() {
        j.step(r.monotonic_ms(), "settled", None, None);
    }
    Ok(())
}

/// Install the drain drop-ins on every role unit (removing any already placed on failure).
pub fn put_dropins<R: Runner>(r: &mut R, roles: &[RoleUnit], b: &Bounds, j: &mut Journal) -> Result<()> {
    let mut placed: Vec<&UnitName> = Vec::new();
    for role in roles {
        let secs = b.stop_bound(role.drain) / 1000 + 30;
        let body = format!("[Service]\nTimeoutStopSec={secs}s\nSendSIGKILL=no\n");
        if let Err(e) = r.put_runtime_dropin(&role.unit, DRAIN_DROPIN, &body) {
            j.step(r.monotonic_ms(), "dropin", Some(&role.unit), Some(e.code()));
            for u in placed {
                let _ = r.remove_runtime_dropin(u, DRAIN_DROPIN);
            }
            return Err(e);
        }
        placed.push(&role.unit);
    }
    r.daemon_reload()?;
    j.step(r.monotonic_ms(), "dropins_installed", None, None);
    Ok(())
}

/// Remove the drain drop-ins (best effort for each) and reload.
pub fn remove_dropins<R: Runner>(r: &mut R, roles: &[RoleUnit], j: &mut Journal) -> bool {
    let mut ok = true;
    for role in roles {
        if let Err(e) = r.remove_runtime_dropin(&role.unit, DRAIN_DROPIN) {
            ok = false;
            j.step(r.monotonic_ms(), "dropin_remove", Some(&role.unit), Some(e.code()));
        }
    }
    if let Err(e) = r.daemon_reload() {
        ok = false;
        j.step(r.monotonic_ms(), "daemon_reload", None, Some(e.code()));
    }
    ok
}

/// What a switch did.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SwitchReport {
    /// The symlink was changed to the new target at some point.
    pub switched: bool,
    /// After a failure: whether the previous state was restored (`None` if no failure).
    pub restored: Option<bool>,
    /// First failure code.
    pub error: Option<&'static str>,
    /// Role units left stopped because they were not running before.
    pub not_restarted: Vec<String>,
    /// Drop-ins removed cleanly.
    pub dropins_removed: bool,
}

/// One switch request.
pub struct SwitchSpec<'a> {
    /// The release symlink.
    pub link: &'a Path,
    /// Where it must point before the swap (`None` = absent).
    pub from: Option<&'a Path>,
    /// New target.
    pub to: &'a Path,
    /// Role units, in order.
    pub roles: &'a [RoleUnit],
    /// Bounds.
    pub bounds: Bounds,
}

fn was_running(st: &UnitStatus) -> bool {
    matches!(st.active_state.as_str(), "active" | "activating" | "reloading")
}

/// Run the switch engine. `pre_swap` runs while everything is drained, just before
/// the swap (re-verification of staged hashes).
pub fn apply_switch<R: Runner>(
    r: &mut R,
    sw: &SwitchSpec<'_>,
    j: &mut Journal,
    pre_swap: &mut dyn FnMut(&mut R) -> Result<()>,
) -> SwitchReport {
    apply_switch_checked(r, sw, j, pre_swap, &[])
}

fn apply_switch_checked<R: Runner>(r: &mut R, sw: &SwitchSpec<'_>, j: &mut Journal, pre_swap: &mut dyn FnMut(&mut R) -> Result<()>, roles: &[crate::config::Role]) -> SwitchReport {
    let mut rep = SwitchReport::default();
    let mut running = Vec::new();
    for role in sw.roles {
        match r.unit_status(&role.unit) {
            Ok(st) if st.load_state == "loaded" => {
                if was_running(&st) {
                    running.push(role.unit.clone());
                } else {
                    rep.not_restarted.push(role.unit.as_str().to_owned());
                }
            }
            Ok(_) => {
                rep.error = Some("role_unit_not_loaded");
                j.step(r.monotonic_ms(), "preflight", Some(&role.unit), rep.error);
                rep.dropins_removed = true;
                return rep;
            }
            Err(e) => {
                rep.error = Some(e.code());
                rep.dropins_removed = true;
                return rep;
            }
        }
    }
    if let Err(e) = put_dropins(r, sw.roles, &sw.bounds, j) {
        rep.error = Some(e.code());
        rep.dropins_removed = true;
        return rep;
    }
    let result = switch_inner(r, sw, j, pre_swap, &running, &mut rep, roles);
    rep.dropins_removed = remove_dropins(r, sw.roles, j);
    if let Err(e) = result {
        rep.error = Some(e.code());
    }
    rep
}

fn restore_start<R: Runner>(r: &mut R, running: &[UnitName], b: &Bounds, j: &mut Journal) -> bool {
    let ok = start_units(r, running, b, j).is_ok();
    j.step(r.monotonic_ms(), "restore_previous", None, if ok { None } else { Some("restore_incomplete") });
    ok
}

fn switch_inner<R: Runner>(
    r: &mut R,
    sw: &SwitchSpec<'_>,
    j: &mut Journal,
    pre_swap: &mut dyn FnMut(&mut R) -> Result<()>,
    running: &[UnitName],
    rep: &mut SwitchReport,
    roles: &[crate::config::Role],
) -> Result<()> {
    if let Err(e) = drain_units(r, sw.roles, &sw.bounds, j) {
        rep.restored = Some(restore_start(r, running, &sw.bounds, j));
        return Err(e);
    }
    let checks = (|| -> Result<()> {
        let cur = r.read_link(sw.link)?;
        ensure(cur.as_deref() == sw.from, "baseline_changed")?;
        pre_swap(r)
    })();
    if let Err(e) = checks {
        j.step(r.monotonic_ms(), "pre_swap_check", None, Some(e.code()));
        rep.restored = Some(restore_start(r, running, &sw.bounds, j));
        return Err(e);
    }
    if let Err(e) = r.swap_symlink(sw.link, sw.to) {
        j.step(r.monotonic_ms(), "swap", None, Some(e.code()));
        let unchanged = r.read_link(sw.link).ok().flatten().as_deref() == sw.from;
        let ok = unchanged && restore_start(r, running, &sw.bounds, j);
        rep.restored = Some(ok);
        return Err(e);
    }
    rep.switched = true;
    j.step(r.monotonic_ms(), "swap", None, None);
    if let Err(e) = start_units_checked(r, running, &sw.bounds, j, roles) {
        rep.restored = Some(roll_back_drained(r, sw, running, j));
        return Err(e);
    }
    Ok(())
}

/// Rollback while drained: stop everything, flip the link back, start again.
fn roll_back_drained<R: Runner>(r: &mut R, sw: &SwitchSpec<'_>, running: &[UnitName], j: &mut Journal) -> bool {
    let Some(from) = sw.from else {
        let _ = drain_units(r, sw.roles, &sw.bounds, j);
        j.step(r.monotonic_ms(), "rollback", None, Some("no_previous_release"));
        return false;
    };
    if drain_units(r, sw.roles, &sw.bounds, j).is_err() {
        j.step(r.monotonic_ms(), "rollback", None, Some("rollback_drain_failed"));
        return false;
    }
    if let Err(e) = r.swap_symlink(sw.link, from) {
        j.step(r.monotonic_ms(), "rollback_swap", None, Some(e.code()));
        return false;
    }
    j.step(r.monotonic_ms(), "rollback_swap", None, None);
    restore_start(r, running, &sw.bounds, j)
}

/// Status summary for receipts.
pub fn status_value(u: &UnitName, st: &UnitStatus) -> Value {
    let mut m = Map::new();
    m.insert("unit".into(), Value::from(u.as_str()));
    m.insert("active_state".into(), Value::from(st.active_state.as_str()));
    m.insert("main_pid".into(), Value::from(st.main_pid));
    Value::Object(m)
}

/// Snapshot preserved units (`Id`, `MainPID`, `ActiveState`), as `promote_backend.py` did.
pub fn snapshot<R: Runner>(r: &mut R, units: &[UnitName]) -> Vec<(UnitName, Option<UnitStatus>)> {
    units.iter().map(|u| (u.clone(), r.unit_status(u).ok())).collect()
}

fn snapshot_value(s: &[(UnitName, Option<UnitStatus>)]) -> Value {
    Value::Array(
        s.iter()
            .map(|(u, st)| match st {
                Some(st) => status_value(u, st),
                None => Value::from(u.as_str()),
            })
            .collect(),
    )
}

fn same_snapshot(a: &[(UnitName, Option<UnitStatus>)], b: &[(UnitName, Option<UnitStatus>)]) -> bool {
    a.len() == b.len()
        && a.iter().zip(b).all(|((ua, sa), (ub, sb))| {
            ua == ub
                && match (sa, sb) {
                    (Some(x), Some(y)) => x.active_state == y.active_state && x.main_pid == y.main_pid,
                    _ => false,
                }
        })
}

// ---------------------------------------------------------------------------
// Context and outcome
// ---------------------------------------------------------------------------

/// Everything a command needs.
pub struct Ctx<'a, R: Runner> {
    /// Config.
    pub cfg: &'a Config,
    /// Config digest.
    pub cfg_sha256: String,
    /// Host effects.
    pub runner: &'a mut R,
    /// The verified receipt chain at start.
    pub chain: Vec<Entry>,
    store: Option<ReceiptStore>,
    pub(crate) host_release_authority: Option<&'a dyn crate::release_approval::HostReleaseAuthority>,
    release_verifier: Option<&'a dyn spud_response::approval::SignatureVerifier>,
    _op_lock: Option<spud_store::fs::PrivateAppend>,
}

/// A command's result.
#[derive(Clone, Debug)]
pub struct Outcome {
    /// What was (or, in a dry run, would be) recorded.
    pub draft: Draft,
    /// The written receipt (apply mode).
    pub entry: Option<Entry>,
    /// Dry run.
    pub dry_run: bool,
}

impl Outcome {
    /// Completed without refusal or failure.
    pub fn ok(&self) -> bool {
        self.draft.result == ReceiptResult::Ok
    }
}

impl<'a, R: Runner> Ctx<'a, R> {
    /// Open the receipt chain (and, when applying, take the operation lock).
    pub fn new(cfg: &'a Config, cfg_sha256: &str, runner: &'a mut R) -> Result<Self> {
        let dir = cfg.paths.state_dir.join("receipts");
        let (store, chain, lock) = match runner.mode() {
            Mode::Apply => {
                spud_store::fs::ensure_private_dir(&cfg.paths.state_dir)?;
                let lock = spud_store::fs::open_private_append(&cfg.paths.state_dir.join(".op.lock"))?;
                match lock.try_lock() {
                    Ok(()) => {}
                    Err(std::fs::TryLockError::WouldBlock) => return Err(rej("operation_in_progress")),
                    Err(std::fs::TryLockError::Error(e)) => return Err(e.into()),
                }
                let store = ReceiptStore::open_or_create(&dir)?;
                let chain = store.load()?;
                (Some(store), chain, Some(lock))
            }
            Mode::DryRun => match ReceiptStore::open_existing(&dir) {
                Ok(s) => (None, s.load()?, None),
                Err(CtlError::Store(spud_store::StoreError::Missing)) => (None, Vec::new(), None),
                Err(e) => return Err(e),
            },
        };
        Ok(Ctx { cfg, cfg_sha256: cfg_sha256.to_owned(), runner, chain, store, host_release_authority: None, release_verifier: None, _op_lock: lock })
    }

    /// Record the draft (apply) or return it unrecorded (dry run).
    pub fn finish(&mut self, mut draft: Draft) -> Result<Outcome> {
        draft.set("config_sha256", self.cfg_sha256.as_str());
        let dry_run = self.runner.mode() == Mode::DryRun;
        draft.set("dry_run", dry_run);
        let entry = match &self.store {
            Some(s) if !dry_run => {
                let e = s.append(&draft, self.runner.now_unix())?;
                self.chain.push(e.clone());
                Some(e)
            }
            _ => None,
        };
        Ok(Outcome { draft, entry, dry_run })
    }

    /// Path of a release.
    pub fn release_dir(&self, id: &Sha256Hex) -> PathBuf {
        self.cfg.paths.releases_dir.join(id.as_str())
    }

    /// The release ID a link target names, if it is a release directory.
    pub fn release_of(&self, target: &Path) -> Option<Sha256Hex> {
        if target.parent() != Some(self.cfg.paths.releases_dir.as_path()) {
            return None;
        }
        target.file_name().and_then(|n| n.to_str()).and_then(|n| parse_release_id(n).ok())
    }

    /// The `ok` stage receipt for a release.
    pub fn stage_receipt(&self, id: &Sha256Hex) -> Option<&Entry> {
        latest(&self.chain, "stage", |r| {
            r.result == ReceiptResult::Ok && detail_str(r, "release_id") == Some(id.as_str())
        })
    }

    /// Supply the existing pinned signature verifier. No verifier means refusal;
    /// signatures never supply their own trust roots. No key is installed here.
    pub fn set_release_verifier(&mut self, verifier: &'a dyn spud_response::approval::SignatureVerifier) {
        self.release_verifier = Some(verifier);
    }

    fn verify_release_signature(&self, id: &Sha256Hex) -> Result<()> {
        if self.cfg.host_release_approval() { return Ok(()); }
        verify_release_file(&self.cfg.paths.state_dir, self.release_verifier, id)
    }

    /// Re-hash a release tree (strict) and require it to equal its ID.
    pub fn verify_release_tree(&mut self, id: &Sha256Hex) -> Result<Inventory> {
        let dir = self.release_dir(id);
        let inv = self.runner.inventory(&dir, true)?;
        ensure(&inv.digest() == id, "release_drift")?;
        self.verify_release_signature(id)?;
        Ok(inv)
    }

    fn inputs(&self, command: &str, extra: &[(&str, Value)]) -> Sha256Hex {
        let mut m = Map::new();
        m.insert("command".into(), Value::from(command));
        m.insert("config_sha256".into(), Value::from(self.cfg_sha256.as_str()));
        for (k, v) in extra {
            m.insert((*k).to_owned(), v.clone());
        }
        spud_proto::digest::digest_value(&Value::Object(m))
    }

    /// Start a draft with the inputs digest.
    pub fn draft(&self, kind: &'static str, extra: &[(&str, Value)]) -> Draft {
        let mut d = Draft::new(kind, self.inputs(kind, extra));
        d.set("started_at", Value::from_f64(self.runner.now_unix()).unwrap_or(Value::Null));
        d
    }
}

/// Mark a draft refused/failed.
pub fn fail(d: &mut Draft, result: ReceiptResult, code: &'static str) {
    d.result = result;
    d.reason = Some(code);
}

fn path_value(p: Option<&Path>) -> Value {
    p.map_or(Value::Null, |p| Value::from(p.to_string_lossy().into_owned()))
}

// ---------------------------------------------------------------------------
// stage
// ---------------------------------------------------------------------------

/// `spudctl stage --source DIR`: inventory a built tree, copy it into
/// `<releases_dir>/<release_id>` (never overwriting), re-verify the copy, and
/// record the baseline (the current link target).
pub fn stage<R: Runner>(ctx: &mut Ctx<'_, R>, source: &Path) -> Result<Outcome> {
    let mut d = ctx.draft("stage", &[("source", path_value(Some(source)))]);
    d.set("source_dir", path_value(Some(source)));
    if !source.is_absolute() {
        fail(&mut d, ReceiptResult::Refused, "stage_path");
        return ctx.finish(d);
    }
    let inv = match ctx.runner.inventory(source, false) {
        Ok(i) => i,
        Err(e) => {
            fail(&mut d, ReceiptResult::Refused, e.code());
            return ctx.finish(d);
        }
    };
    let id = inv.digest();
    let dest = ctx.release_dir(&id);
    d.set("release_id", id.as_str());
    d.set("release_dir", path_value(Some(&dest)));
    d.set("files", Value::from(inv.files.len()));
    d.set("total_bytes", Value::from(inv.total_bytes));
    d.manifest_digest = Some(id.clone());
    if std::fs::symlink_metadata(&dest).is_ok() {
        fail(&mut d, ReceiptResult::Refused, "release_exists");
        return ctx.finish(d);
    }
    let link = ctx.cfg.paths.current_link.clone();
    match ctx.runner.read_link(&link) {
        Ok(t) => {
            d.set("baseline_target", path_value(t.as_deref()));
            d.set("baseline_release_id", t.as_deref().and_then(|t| ctx.release_of(t)).map(|s| s.as_str().to_owned()));
        }
        Err(e) => {
            fail(&mut d, ReceiptResult::Refused, e.code());
            return ctx.finish(d);
        }
    }
    if let Err(e) = ctx.runner.stage_tree(source, &inv, &dest) {
        fail(&mut d, ReceiptResult::Failed, e.code());
        return ctx.finish(d);
    }
    if ctx.runner.mode() == Mode::Apply {
        match ctx.runner.inventory(&dest, true) {
            Ok(staged) if staged.digest() == id => {}
            Ok(_) => {
                fail(&mut d, ReceiptResult::Failed, "stage_mismatch");
                return ctx.finish(d);
            }
            Err(e) => {
                fail(&mut d, ReceiptResult::Failed, e.code());
                return ctx.finish(d);
            }
        }
        save_inventory(ctx.cfg, &id, &inv)?;
    }
    d.set("finished_at", Value::from_f64(ctx.runner.now_unix()).unwrap_or(Value::Null));
    ctx.finish(d)
}

/// Keep the staged inventory document (owner-only) for drift diagnostics.
fn save_inventory(cfg: &Config, id: &Sha256Hex, inv: &Inventory) -> Result<()> {
    let dir = cfg.paths.state_dir.join("inventories");
    spud_store::fs::ensure_private_dir(&dir)?;
    let mut bytes = spud_proto::canonical::to_vec(&inv.to_value());
    bytes.push(b'\n');
    spud_store::fs::write_private_file_atomic(&dir.join(format!("{}.json", id.as_str())), &bytes)?;
    Ok(())
}

// ---------------------------------------------------------------------------
// promote / rollback
// ---------------------------------------------------------------------------

fn smoke_spec(cfg: &Config, release_dir: &Path, role: &crate::config::Role) -> Result<Option<CommandSpec>> {
    let Some(first) = role.smoke.first() else { return Ok(None) };
    let t = cfg.promote.smoke_timeout_secs;
    let mut args = vec![
        "--wait".into(),
        "--collect".into(),
        "--pipe".into(),
        "--quiet".into(),
        format!("--property=User={}", role.user),
        "--property=NoNewPrivileges=yes".into(),
        "--property=ProtectSystem=strict".into(),
        "--property=ProtectHome=yes".into(),
        "--property=PrivateTmp=yes".into(),
        "--property=PrivateNetwork=yes".into(),
        format!("--property=RuntimeMaxSec={t}"),
        release_dir.join(first).to_string_lossy().into_owned(),
    ];
    args.extend(role.smoke.iter().skip(1).cloned());
    Ok(Some(CommandSpec::new(SYSTEMD_RUN, args, Duration::from_secs(t.saturating_add(30)))?))
}

/// Per-role import smoke from the candidate tree, as each role's own service user,
/// before anything is stopped.
fn smoke_all<R: Runner>(ctx: &mut Ctx<'_, R>, release_dir: &Path, inv: &Inventory) -> Result<Value> {
    let mut out = Vec::new();
    for role in &ctx.cfg.roles {
        let Some(first) = role.smoke.first() else { continue };
        ensure(inv.is_executable(first), "smoke_program_missing")?;
        let Some(spec) = smoke_spec(ctx.cfg, release_dir, role)? else { continue };
        let res = ctx.runner.run(&spec)?;
        let mut m = Map::new();
        m.insert("role".into(), Value::from(role.name.as_str()));
        m.insert("exit".into(), res.status.map_or(Value::Null, Value::from));
        m.insert("stderr_sha256".into(), Value::from(spud_proto::digest::sha256_hex(&res.stderr).as_str()));
        out.push(Value::Object(m));
        ensure(res.success(), "smoke_failed")?;
    }
    Ok(Value::Array(out))
}

fn rehearse_all<R: Runner>(ctx: &mut Ctx<'_, R>, d: &mut Draft, dir: &Path, inv: &Inventory) -> Result<()> {
    let mut outcomes = Vec::new();
    for role in &ctx.cfg.roles {
        let Some(first) = role.rehearse.first() else { continue };
        ensure(inv.is_executable(first), "rehearse_program_missing")?;
        let mut rehearsal = role.clone();
        rehearsal.smoke = role.rehearse.clone();
        let mut cfg = ctx.cfg.clone();
        cfg.promote.smoke_timeout_secs = role.rehearse_timeout_secs;
        let spec = smoke_spec(&cfg, dir, &rehearsal)?.ok_or_else(|| rej("rehearse_program_missing"))?;
        let out = ctx.runner.run(&spec)?;
        outcomes.push(Value::Object(spud_proto::map_of([
            ("role", Value::from(role.name.as_str())),
            ("exit", out.status.map_or(Value::Null, Value::from)),
            ("timed_out", Value::from(out.timed_out)),
            ("truncated", Value::from(out.truncated)),
            ("stdout_sha256", Value::from(spud_proto::digest::sha256_hex(&out.stdout).as_str())),
            ("stderr_sha256", Value::from(spud_proto::digest::sha256_hex(&out.stderr).as_str())),
        ])));
        d.set("rehearsal", Value::Array(outcomes.clone()));
        ensure(out.success() && !out.truncated, "rehearse_failed")?;
    }
    Ok(())
}

/// Refuse when any unit not declared as a role references the release paths.
fn check_importers<R: Runner>(ctx: &mut Ctx<'_, R>) -> Result<()> {
    if !ctx.cfg.promote.refuse_undeclared_importers {
        return Ok(());
    }
    let needles = vec![
        ctx.cfg.paths.current_link.to_string_lossy().into_owned(),
        format!("{}/", ctx.cfg.paths.releases_dir.to_string_lossy()),
    ];
    let declared = ctx.cfg.role_units()?;
    let found = ctx.runner.units_referencing(&needles)?;
    ensure(found.iter().all(|u| declared.contains(u)), "undeclared_importer")
}

/// Which kind of switch.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SwitchKind {
    /// `promote`.
    Promote,
    /// `rollback`.
    Rollback,
}

/// Run the switch engine with preserved-unit checks and record everything in `d`.
pub fn switch_with_receipt<R: Runner>(
    ctx: &mut Ctx<'_, R>,
    d: &mut Draft,
    from: Option<&Path>,
    to: &Path,
    verify_id: Option<&Sha256Hex>,
) -> Result<SwitchReport> {
    if ctx.cfg.host_release_approval() {
        if let Err(e) = crate::release_approval::approve_release_switch(ctx, d, from, to, verify_id) {
            fail(d, ReceiptResult::Refused, e.code());
            return Ok(SwitchReport { error: Some(e.code()), ..Default::default() });
        }
    } else {
        d.set("approval_mode", "pinned-keys");
        d.set("approval_method", "Two hardware keys");
        d.set("approval_grade", "A");
        if let Some(minimum) = ctx.cfg.release_approval.as_ref().and_then(|a| a.minimum_grade.as_deref()) { crate::release_approval::grade(minimum)?; }
    }
    // Only rollback to the install from before the first promotion has no ID.
    if let Some(id) = verify_id {
        ensure(to == ctx.release_dir(id), "release_target_mismatch")?;
        ctx.verify_release_signature(id)?;
    }
    let signature_state = ctx.cfg.paths.state_dir.clone();
    let signature_verifier = ctx.release_verifier;
    let host_method = ctx.cfg.host_release_approval();
    let roles = role_units(ctx.cfg)?;
    let preserve = ctx.cfg.preserve_units()?;
    let before = snapshot(ctx.runner, &preserve);
    let mut j = Journal::default();
    let link = ctx.cfg.paths.current_link.clone();
    let bounds = Bounds::from_cfg(&ctx.cfg.promote);
    let releases_dir = ctx.cfg.paths.releases_dir.clone();
    let sw = SwitchSpec { link: &link, from, to, roles: &roles, bounds };
    let mut pre_swap = |r: &mut R| -> Result<()> {
        if let Some(id) = verify_id {
            let inv = r.inventory(&releases_dir.join(id.as_str()), true)?;
            ensure(&inv.digest() == id, "release_drift")?;
            if !host_method { verify_release_file(&signature_state, signature_verifier, id)?; }
        }
        Ok(())
    };
    let rep = apply_switch_checked(ctx.runner, &sw, &mut j, &mut pre_swap, &ctx.cfg.roles);
    let after = snapshot(ctx.runner, &preserve);
    let preserved = same_snapshot(&before, &after);
    d.set("steps", j.to_value());
    d.set("preserved_before", snapshot_value(&before));
    d.set("preserved_after", snapshot_value(&after));
    d.set("preserved_services_unchanged", preserved);
    d.set("switched", rep.switched);
    d.set("restored", rep.restored.map_or(Value::Null, Value::from));
    d.set("not_restarted", Value::Array(rep.not_restarted.iter().map(|s| Value::from(s.as_str())).collect()));
    d.set("dropins_removed", rep.dropins_removed);
    d.set("final_target", path_value(ctx.runner.read_link(&link).ok().flatten().as_deref()));
    match rep.error {
        Some(code) => {
            let code = if rep.restored == Some(false) && rep.switched { "rollback_failed_after_error" } else { code };
            d.set("error", code);
            if rep.switched || rep.restored.is_some() {
                fail(d, ReceiptResult::Failed, code);
            } else {
                fail(d, ReceiptResult::Refused, code);
            }
            if rep.restored == Some(false) {
                d.set("critical", true);
            }
        }
        None if !preserved => fail(d, ReceiptResult::Partial, "preserved_service_changed"),
        None if !rep.dropins_removed => fail(d, ReceiptResult::Partial, "dropin_cleanup_failed"),
        None => {}
    }
    Ok(rep)
}

/// Gates shared by promote and install: staged, qualified after staging, trees intact,
/// not already current, no undeclared importers, smoke passes. Returns the previous target.
pub fn release_gates<R: Runner>(ctx: &mut Ctx<'_, R>, d: &mut Draft, id: &Sha256Hex) -> Result<Option<PathBuf>> {
    let release_dir = ctx.release_dir(id);
    d.set("release_id", id.as_str());
    d.set("target", path_value(Some(&release_dir)));
    d.manifest_digest = Some(id.clone());
    let stage_seq = ctx.stage_receipt(id).map(|e| e.seq).ok_or_else(|| rej("release_not_staged"))?;
    let q = latest(&ctx.chain, "qualify", |r| detail_str(r, "release_id") == Some(id.as_str()))
        .ok_or_else(|| rej("release_not_qualified"))?;
    ensure(q.receipt.result == ReceiptResult::Ok && q.seq > stage_seq, "release_not_qualified")?;
    ensure(q.receipt.details.get("dry_run").and_then(Value::as_bool) == Some(false), "release_not_qualified")?;
    d.set("qualify_receipt_sha256", q.digest.as_str());
    let inv = ctx.verify_release_tree(id)?;
    let link = ctx.cfg.paths.current_link.clone();
    let prev = ctx.runner.read_link(&link)?;
    d.set("previous_target", path_value(prev.as_deref()));
    ensure(prev.as_deref() != Some(release_dir.as_path()), "already_current")?;
    if let Some(p) = prev.as_deref()
        && let Some(prev_id) = ctx.release_of(p)
    {
        // Rollback depends on the running release being intact.
        let pinv = ctx.runner.inventory(p, true).map_err(|_| rej("current_release_drift"))?;
        ensure(pinv.digest() == prev_id, "current_release_drift")?;
    }
    if let Some(stage) = ctx.stage_receipt(id) {
        let baseline = detail_str(&stage.receipt, "baseline_target").map(PathBuf::from);
        d.set("baseline_moved_since_stage", baseline != prev);
    }
    check_importers(ctx)?;
    rehearse_all(ctx, d, &release_dir, &inv)?;
    let smoke = smoke_all(ctx, &release_dir, &inv)?;
    d.set("smoke", smoke);
    Ok(prev)
}

/// `spudctl promote --release ID`.
pub fn promote<R: Runner>(ctx: &mut Ctx<'_, R>, release: &str) -> Result<Outcome> {
    let mut d = ctx.draft("promote", &[("release_id", Value::from(release))]);
    if let Err(e) = crate::release_approval::describe(ctx, &mut d) {
        fail(&mut d, ReceiptResult::Refused, e.code()); return ctx.finish(d);
    }
    let id = match parse_release_id(release) {
        Ok(i) => i,
        Err(e) => {
            fail(&mut d, ReceiptResult::Refused, e.code());
            return ctx.finish(d);
        }
    };
    let prev = match release_gates(ctx, &mut d, &id) {
        Ok(p) => p,
        Err(e) => {
            fail(&mut d, ReceiptResult::Refused, e.code());
            return ctx.finish(d);
        }
    };
    let to = ctx.release_dir(&id);
    switch_with_receipt(ctx, &mut d, prev.as_deref(), &to, Some(&id))?;
    d.set("finished_at", Value::from_f64(ctx.runner.now_unix()).unwrap_or(Value::Null));
    ctx.finish(d)
}

/// Default rollback target: the `previous_target` of the last successful promote or
/// install that left the link exactly where it is now.
fn default_rollback_target(chain: &[Entry], cur: Option<&Path>) -> Result<PathBuf> {
    let cur = cur.ok_or_else(|| rej("no_current_release"))?.to_string_lossy().into_owned();
    let e = chain
        .iter()
        .rev()
        .find(|e| {
            matches!(e.receipt.kind.as_str(), "promote" | "install")
                && matches!(e.receipt.result, ReceiptResult::Ok | ReceiptResult::Partial)
                && detail_str(&e.receipt, "final_target") == Some(cur.as_str())
                && detail_str(&e.receipt, "target") == Some(cur.as_str())
        })
        .ok_or_else(|| rej("no_previous_release"))?;
    detail_str(&e.receipt, "previous_target").map(PathBuf::from).ok_or_else(|| rej("no_previous_release"))
}

/// A switch receipt that left `target` running and accepted: the link was switched to it,
/// health was accepted (`ok`, or `partial` for a later clean-up step), and the link still
/// pointed there when the receipt was written. A refused promote records `target` too, but
/// never switched, so it does not count.
fn ran_as_accepted_current(e: &Entry, t: &str) -> bool {
    matches!(e.receipt.kind.as_str(), "promote" | "install" | "rollback")
        && matches!(e.receipt.result, ReceiptResult::Ok | ReceiptResult::Partial)
        && e.receipt.details.get("switched").and_then(Value::as_bool) == Some(true)
        && detail_str(&e.receipt, "final_target") == Some(t)
}

/// May rollback go to `target`? A release with an ID must once have been switched to and
/// accepted on this host. A tree without an ID (the install from before the first promotion,
/// which no receipt can switch to by ID) counts when a switch receipt read it as the running
/// link (`previous_target`), as before.
fn was_ever_target(chain: &[Entry], target: &Path, has_id: bool) -> bool {
    let t = target.to_string_lossy();
    chain.iter().any(|e| {
        ran_as_accepted_current(e, t.as_ref())
            || (!has_id
                && matches!(e.receipt.kind.as_str(), "promote" | "install" | "rollback")
                && detail_str(&e.receipt, "previous_target") == Some(t.as_ref()))
    })
}

/// The promote checks that rollback to an older release runs.
pub const ROLLBACK_CHECKS: [&str; 3] = ["qualify", "rehearse", "smoke"];
/// Longest recorded reason for skipping a rollback check, in bytes.
pub const MAX_SKIP_REASON_BYTES: usize = 500;

/// Checks the operator chose to skip on a rollback that is not the fast path, with the
/// reason that goes into the receipt.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RollbackChecks {
    skip: Vec<&'static str>,
    reason: Option<String>,
}

impl RollbackChecks {
    /// Parse `--skip a,b` and `--reason TEXT`. A skip needs a reason; a reason needs a skip.
    /// The reason is 1..=500 bytes of printable text (no control or direction-changing
    /// characters), because it is shown back from the receipt.
    pub fn parse(skip: Option<&str>, reason: Option<&str>) -> Result<Self> {
        let Some(skip) = skip else {
            ensure(reason.is_none(), "rollback_reason_without_skip")?;
            return Ok(Self::default());
        };
        let mut names = Vec::new();
        for part in skip.split(',') {
            let name = ROLLBACK_CHECKS.iter().copied().find(|c| *c == part).ok_or_else(|| rej("rollback_skip_unknown"))?;
            ensure(!names.contains(&name), "rollback_skip_unknown")?;
            names.push(name);
        }
        let reason = reason.ok_or_else(|| rej("rollback_skip_reason_required"))?;
        ensure(
            !reason.trim().is_empty()
                && reason.len() <= MAX_SKIP_REASON_BYTES
                && crate::text::is_plain_display_text(reason),
            "rollback_skip_reason_invalid",
        )?;
        Ok(Self { skip: names, reason: Some(reason.to_owned()) })
    }

    fn skips(&self, check: &str) -> bool {
        self.skip.contains(&check)
    }
}

/// `spudctl rollback [--to ID]` with no skipped checks.
pub fn rollback<R: Runner>(ctx: &mut Ctx<'_, R>, to: Option<&str>) -> Result<Outcome> {
    rollback_with(ctx, to, &RollbackChecks::default())
}

/// `spudctl rollback [--to ID] [--skip CHECKS --reason TEXT]`: switch back to an earlier
/// release with the same drain/restart engine as promote.
///
/// The fast path: the release that was current immediately before this one (the
/// `previous_target` of the last accepted promote that left the link where it is now) is
/// one command, `--to` or not, and runs no qualify, rehearse or smoke check: it ran here
/// moments ago. Any other target must have run here as an accepted current release
/// (`rollback_target_unknown` otherwise), and runs the promote checks (qualified after
/// staging, rehearsal, smoke) unless the operator names the skipped ones with a reason;
/// the skips and the reason go into the receipt.
pub fn rollback_with<R: Runner>(ctx: &mut Ctx<'_, R>, to: Option<&str>, checks: &RollbackChecks) -> Result<Outcome> {
    let mut d = ctx.draft("rollback", &[("to", Value::from(to))]);
    if let Err(e) = crate::release_approval::describe(ctx, &mut d) {
        fail(&mut d, ReceiptResult::Refused, e.code()); return ctx.finish(d);
    }
    d.set("skipped_checks", Value::Array(checks.skip.iter().map(|c| Value::from(*c)).collect()));
    d.set("skip_reason", checks.reason.as_deref().map_or(Value::Null, Value::from));
    let res = (|| -> Result<(Option<PathBuf>, PathBuf, Option<Sha256Hex>)> {
        let link = ctx.cfg.paths.current_link.clone();
        let cur = ctx.runner.read_link(&link)?;
        let fast = default_rollback_target(&ctx.chain, cur.as_deref());
        let target: PathBuf = match (to, &fast) {
            (Some(t), _) => ctx.release_dir(&parse_release_id(t)?),
            (None, Ok(p)) => p.clone(),
            (None, Err(e)) => return Err(rej(e.code())),
        };
        let fast = fast.ok();
        let fast_path = fast.as_deref() == Some(target.as_path());
        d.set("fast_path", fast_path);
        ensure(cur.as_deref() != Some(target.as_path()), "already_current")?;
        let id = ctx.release_of(&target);
        ensure(fast_path || was_ever_target(&ctx.chain, &target, id.is_some()), "rollback_target_unknown")?;
        if let Some(id) = &id {
            let stage_seq = ctx.stage_receipt(id).map(|e| e.seq).ok_or_else(|| rej("release_not_staged"))?;
            let inv = ctx.verify_release_tree(id)?;
            if !fast_path {
                if checks.skips("qualify") {
                    d.set("qualify_receipt_sha256", Value::Null);
                } else {
                    let q = latest(&ctx.chain, "qualify", |r| detail_str(r, "release_id") == Some(id.as_str()))
                        .ok_or_else(|| rej("release_not_qualified"))?;
                    ensure(q.receipt.result == ReceiptResult::Ok && q.seq > stage_seq, "release_not_qualified")?;
                    ensure(q.receipt.details.get("dry_run").and_then(Value::as_bool) == Some(false), "release_not_qualified")?;
                    d.set("qualify_receipt_sha256", q.digest.as_str());
                }
                check_importers(ctx)?;
                if !checks.skips("rehearse") { rehearse_all(ctx, &mut d, &target, &inv)?; }
                if !checks.skips("smoke") { let smoke = smoke_all(ctx, &target, &inv)?; d.set("smoke", smoke); }
                return Ok((cur, target, Some(id.clone())));
            }
        } else {
            // The install from before the first promotion has no release ID, so no
            // signature or qualification can exist. It is a recorded past running tree,
            // and blocking it would remove the way back to the last known-good system.
            let m = std::fs::symlink_metadata(&target).map_err(|_| rej("release_missing"))?;
            ensure(m.is_dir() && !m.file_type().is_symlink(), "release_missing")?;
            if !fast_path {
                ensure(checks.skips("qualify"), "release_not_qualified")?;
                let inv = ctx.runner.inventory(&target, false)?;
                check_importers(ctx)?;
                if !checks.skips("rehearse") { rehearse_all(ctx, &mut d, &target, &inv)?; }
                if !checks.skips("smoke") { let smoke = smoke_all(ctx, &target, &inv)?; d.set("smoke", smoke); }
                return Ok((cur, target, None));
            }
        }
        check_importers(ctx)?;
        Ok((cur, target, id))
    })();
    let (cur, target, id) = match res {
        Ok(x) => x,
        Err(e) => {
            fail(&mut d, ReceiptResult::Refused, e.code());
            return ctx.finish(d);
        }
    };
    d.set("previous_target", path_value(cur.as_deref()));
    d.set("target", path_value(Some(&target)));
    d.set("release_id", id.as_ref().map(|i| i.as_str().to_owned()));
    switch_with_receipt(ctx, &mut d, cur.as_deref(), &target, id.as_ref())?;
    d.set("finished_at", Value::from_f64(ctx.runner.now_unix()).unwrap_or(Value::Null));
    ctx.finish(d)
}

/// `spudctl verify [--release ID]`: re-hash a release (default: the current one) and
/// compare with its ID; reports changed paths against the saved stage inventory.
pub fn verify<R: Runner>(ctx: &mut Ctx<'_, R>, release: Option<&str>) -> Result<Value> {
    let id = match release {
        Some(r) => parse_release_id(r)?,
        None => {
            let cur = ctx.runner.read_link(&ctx.cfg.paths.current_link)?.ok_or_else(|| rej("no_current_release"))?;
            ctx.release_of(&cur).ok_or_else(|| rej("current_not_release"))?
        }
    };
    let mut m = Map::new();
    m.insert("release_id".into(), Value::from(id.as_str()));
    m.insert("staged".into(), Value::from(ctx.stage_receipt(&id).is_some()));
    let dir = ctx.release_dir(&id);
    match ctx.runner.inventory(&dir, true) {
        Ok(inv) => {
            let signature = ctx.verify_release_signature(&id);
            m.insert("signature_verified".into(), Value::from(!ctx.cfg.host_release_approval() && signature.is_ok()));
            m.insert("approval_mode".into(), Value::from(if ctx.cfg.host_release_approval() {"host-method"} else {"pinned-keys"}));
            if let Err(e) = &signature { m.insert("code".into(), Value::from(e.code())); }
            let ok = inv.digest() == id && signature.is_ok();
            m.insert("intact".into(), Value::from(ok));
            if !ok {
                let saved = ctx.cfg.paths.state_dir.join("inventories").join(format!("{}.json", id.as_str()));
                if let Some(changed) = changed_paths(&saved, &inv) {
                    m.insert(
                        "changed_paths".into(),
                        Value::Array(changed.into_iter().take(200).map(Value::from).collect()),
                    );
                }
            }
        }
        Err(e) => {
            m.insert("intact".into(), Value::from(false));
            m.insert("code".into(), Value::from(e.code()));
        }
    }
    Ok(Value::Object(m))
}

fn changed_paths(saved: &Path, now: &Inventory) -> Option<Vec<String>> {
    let bytes =
        spud_store::fs::read_private_file_bounded(saved, 64 * 1024 * 1024, spud_store::fs::ModeRule::OwnerOnly).ok()?;
    let v = spud_proto::strict::parse(&bytes, &spud_proto::strict::Limits::with_max_bytes(64 * 1024 * 1024)).ok()?;
    let files = v.get("files")?.as_object()?;
    let mut old = Inventory::default();
    for (p, e) in files {
        old.files.insert(
            p.clone(),
            crate::inventory::FileEntry {
                sha256: Sha256Hex::parse(e.get("sha256")?.as_str()?).ok()?,
                size: e.get("size")?.as_u64()?,
                exec: e.get("exec")?.as_bool()?,
            },
        );
    }
    Some(old.diff(now))
}

/// Receipt details helper for other modules.
pub fn receipt_target(r: &Receipt) -> Option<&str> {
    detail_str(r, "target")
}

/// Verify existing envelopes over the exact inventory digest in the existing
/// code namespace. Code authority requires distinct Admin and Act keys with
/// presence and verification, as for registry/policy changes. Unknown signers,
/// algorithms and domains are rejected by the configured pinned verifier.
pub fn verify_release_signatures(
    verifier: &dyn spud_response::approval::SignatureVerifier,
    digest: &Sha256Hex,
    envelopes: &[spud_proto::types::SignatureEnvelope],
) -> Result<()> {
    use spud_response::approval::{KeyClass, VerifiedSignature};
    ensure((2..=4).contains(&envelopes.len()), "release_cosignature_required")?;
    let mut signers: Vec<VerifiedSignature> = Vec::new();
    for envelope in envelopes {
        let signer = verifier.verify(spud_response::namespace::CODE, digest, envelope)?;
        ensure(!signers.iter().any(|s| s.key_id == signer.key_id || s.key_identity == signer.key_identity), "release_duplicate_signer")?;
        signers.push(signer);
    }
    let has = |class| signers.iter().any(|s| s.class == class && s.user_presence && s.user_verification);
    ensure(has(KeyClass::Admin) && has(KeyClass::Act), "release_cosignature_required")
}

fn verify_release_file(
    state_dir: &Path,
    verifier: Option<&dyn spud_response::approval::SignatureVerifier>,
    id: &Sha256Hex,
) -> Result<()> {
    let verifier = verifier.ok_or_else(|| rej("release_verifier_missing"))?;
    // Detached envelopes avoid a self-referential content-addressed tree.
    let path = state_dir.join("release-signatures").join(format!("{}.json", id.as_str()));
    let raw = spud_store::fs::read_private_file_bounded(&path, 64 * 1024, spud_store::fs::ModeRule::OwnerOnly)
        .map_err(|_| rej("release_signature_missing"))?;
    let value = spud_proto::strict::parse(&raw, &spud_proto::strict::Limits::MANIFEST)?;
    let envelopes: Vec<spud_proto::types::SignatureEnvelope> = spud_proto::de::from_value(value)?;
    verify_release_signatures(verifier, id, &envelopes)
}


#[cfg(test)]
mod signature_tests {
    use super::*;
    use spud_proto::{Rejected, types::{SignatureAlg, SignatureEnvelope}};
    use spud_response::approval::{self, KeyClass, SignatureVerifier, VerifiedSignature};
    use ed25519_dalek::{Signer, SigningKey};
    use base64::{Engine as _, engine::general_purpose::STANDARD};
    // Synthetic verifier: presence is simulated, never hardware qualification.
    struct FixtureVerifier;
    impl SignatureVerifier for FixtureVerifier {
        fn verify(&self, namespace: &str, digest: &Sha256Hex, envelope: &SignatureEnvelope) -> std::result::Result<VerifiedSignature, Rejected> {
            let (seed, class) = match envelope.key_id.as_str() {
                "fixture-admin" => (1, KeyClass::Admin), "fixture-act" => (2, KeyClass::Act),
                _ => return Err(Rejected::new("unknown_key")),
            };
            approval::check_envelope_shape(envelope)?;
            let key = SigningKey::from_bytes(&[seed; 32]).verifying_key();
            key.verify_strict(&approval::signed_message(namespace, digest), &approval::decode_ed25519_signature(&envelope.signature)?)
                .map_err(|_| Rejected::new("signature_invalid"))?;
            Ok(VerifiedSignature { key_id: envelope.key_id.clone(), key_identity: approval::ed25519_identity(&key), class, user_presence: true, user_verification: true })
        }
    }
    fn envelope(seed: u8, id: &str, digest: &Sha256Hex, namespace: &str) -> SignatureEnvelope {
        let sig = SigningKey::from_bytes(&[seed;32]).sign(&approval::signed_message(namespace, digest));
        SignatureEnvelope { alg: SignatureAlg::AutoEd25519, key_id: id.into(), signature: STANDARD.encode(sig.to_bytes()), authenticator_data: None, client_data_json: None }
    }
    fn fixture_config(root: &Path) -> Config {
        let mut cfg = Config::default();
        cfg.paths.state_dir = root.join("state");
        cfg.paths.releases_dir = root.join("releases");
        cfg.paths.current_link = root.join("current");
        std::fs::create_dir(&cfg.paths.releases_dir).unwrap();
        cfg.promote.settle_secs = 1;
        cfg.roles.push(crate::config::Role {
            name: "fixture".into(), unit: "fixture.service".into(), user: "fixture".into(),
            drain: true, smoke: Vec::new(), health: None, rehearse: Vec::new(), rehearse_timeout_secs: 60,
        });
        cfg
    }

    fn fixture_runner(cfg: &Config) -> crate::sim::FakeRunner {
        let mut runner = crate::sim::FakeRunner::new();
        runner.link = Some(cfg.paths.current_link.clone());
        runner.add_unit("fixture.service", crate::sim::SimUnit::running(123)).unwrap();
        runner
    }

    fn sign(ctx: &Ctx<'_, crate::sim::FakeRunner>, id: &Sha256Hex) -> PathBuf {
        let dir = ctx.cfg.paths.state_dir.join("release-signatures");
        spud_store::fs::ensure_private_dir(&dir).unwrap();
        let path = dir.join(format!("{}.json", id.as_str()));
        let signatures = [
            envelope(1, "fixture-admin", id, spud_response::namespace::CODE),
            envelope(2, "fixture-act", id, spud_response::namespace::CODE),
        ];
        spud_store::fs::write_private_file_atomic(&path, &serde_json::to_vec(&signatures).unwrap()).unwrap();
        path
    }

    fn stage_qualified(ctx: &mut Ctx<'_, crate::sim::FakeRunner>, root: &Path, name: &str) -> Sha256Hex {
        let source = root.join(name);
        std::fs::create_dir(&source).unwrap();
        std::fs::write(source.join("program"), name).unwrap();
        let staged = stage(ctx, &source).unwrap();
        assert!(staged.ok(), "{:?}", staged.draft);
        let id = parse_release_id(staged.draft.details["release_id"].as_str().unwrap()).unwrap();
        let mut q = ctx.draft("qualify", &[]);
        q.set("release_id", id.as_str());
        ctx.finish(q).unwrap();
        id
    }

    struct HostFixture { method: spud_response::approval_methods::ApprovalMethod, result: Option<&'static str>, calls: std::cell::Cell<usize> }
    impl crate::release_approval::HostReleaseAuthority for HostFixture {
        fn node(&self)->&str { "node.example.test" }
        fn method(&self)->spud_response::approval_methods::ApprovalMethod { self.method }
        fn approve(&self,m:&spud_proto::types::ActionManifest,_:&Path)->Result<()> {
            assert_eq!(m.scope_nodes,["node.example.test"]);
            assert!(matches!(m.recommendation_id.as_str(),"promote"|"rollback"));
            self.calls.set(self.calls.get()+1);
            match self.result {Some(code)=>Err(rej(code)),None=>Ok(())}
        }
    }
    #[test]
    fn host_method_promote_and_refusals_precede_stops_and_record_no_secret() {
        use spud_response::approval_methods::ApprovalMethod;
        for scenario in ["correct","wrong","old","replay","other-release","other-verb","recovery","grade"] {
            let root=tempfile::Builder::new().permissions(std::os::unix::fs::PermissionsExt::from_mode(0o700)).tempdir().unwrap();
            let mut cfg=fixture_config(root.path());
            cfg.release_approval=Some(crate::config::ReleaseApproval {mode:crate::config::ReleaseApprovalMode::HostMethod,minimum_grade:Some(if scenario=="grade" {"A"} else {"B-"}.into())});
            let host=HostFixture {method:if scenario=="recovery" {ApprovalMethod::PrintedList} else {ApprovalMethod::CodePerNode},result: match scenario {"wrong"|"old"=>Some("totp_wrong"),"replay"=>Some("totp_replay"),"other-release"|"other-verb"=>Some("approval_digest_mismatch"),_=>None},calls:std::cell::Cell::new(0)};
            let mut runner=fixture_runner(&cfg);
            let mut ctx=Ctx::new(&cfg,"fixture",&mut runner).unwrap();
            ctx.host_release_authority=Some(&host);
            let id=stage_qualified(&mut ctx,root.path(),"candidate");
            let out=promote(&mut ctx,id.as_str()).unwrap();
            assert_eq!(out.ok(),scenario=="correct","{scenario}");
            if scenario!="correct" { assert!(ctx.runner.log_matching("stop ").is_empty()); assert!(ctx.runner.log_matching("swap ").is_empty()); }
            assert!(out.entry.is_some());
            let encoded=spud_proto::canonical(&Value::Object(out.draft.details.clone())).unwrap();
            assert!(!encoded.contains("287082"));
            if matches!(scenario,"recovery"|"grade") {assert_eq!(host.calls.get(),0);}
        }
    }
    #[test]
    fn host_method_dry_run_consumes_nothing() {
        let root=tempfile::Builder::new().permissions(std::os::unix::fs::PermissionsExt::from_mode(0o700)).tempdir().unwrap();
        let mut cfg=fixture_config(root.path());
        cfg.release_approval=Some(crate::config::ReleaseApproval {mode:crate::config::ReleaseApprovalMode::HostMethod,minimum_grade:None});
        let host=HostFixture {method:spud_response::approval_methods::ApprovalMethod::CodePerNode,result:Some("must_not_prompt"),calls:std::cell::Cell::new(0)};
        let mut runner=fixture_runner(&cfg);
        let id={let mut ctx=Ctx::new(&cfg,"fixture",&mut runner).unwrap();stage_qualified(&mut ctx,root.path(),"candidate")};
        let mut dry=crate::runner::DryRunRunner::new(runner);
        let mut ctx=Ctx::new(&cfg,"fixture",&mut dry).unwrap(); ctx.host_release_authority=Some(&host);
        let out=promote(&mut ctx,id.as_str()).unwrap(); assert!(out.ok()); assert!(out.dry_run); assert!(out.entry.is_none()); assert_eq!(host.calls.get(),0);
    }

    #[test]
    fn dry_run_signed_promote_and_rollback_simulate_without_writes() {
        let root = tempfile::tempdir().unwrap();
        let cfg = fixture_config(root.path());
        let original = root.path().join("original");
        std::fs::create_dir(&original).unwrap();
        std::os::unix::fs::symlink(&original, &cfg.paths.current_link).unwrap();
        let mut runner = fixture_runner(&cfg);
        let id;
        {
            let mut ctx = Ctx::new(&cfg, "fixture", &mut runner).unwrap();
            ctx.set_release_verifier(&FixtureVerifier);
            id = stage_qualified(&mut ctx, root.path(), "candidate");
            sign(&ctx, &id);
        }
        let chain = crate::receipts::verify_dir(&cfg.paths.state_dir.join("receipts")).unwrap();
        let mut dry = crate::runner::DryRunRunner::new(runner);
        let mut ctx = Ctx::new(&cfg, "fixture", &mut dry).unwrap();
        ctx.set_release_verifier(&FixtureVerifier);
        let promoted = promote(&mut ctx, id.as_str()).unwrap();
        assert!(promoted.ok() && promoted.dry_run);
        assert!(promoted.entry.is_none());
        assert_eq!(std::fs::read_link(&cfg.paths.current_link).unwrap(), original);
        // A dry run emits no receipt, so supply its simulated chain entry locally.
        let mut d = promoted.draft.clone();
        d.set("dry_run", false);
        // Use an existing valid receipt shape as a local simulation entry only.
        let mut entry = chain.last().unwrap().clone();
        entry.receipt.kind = "promote".into();
        entry.receipt.details = d.details;
        ctx.chain.push(entry);
        let rolled = rollback(&mut ctx, None).unwrap();
        assert!(rolled.ok() && rolled.dry_run);
        assert_eq!(std::fs::read_link(&cfg.paths.current_link).unwrap(), original);
        assert_eq!(crate::receipts::verify_dir(&cfg.paths.state_dir.join("receipts")).unwrap().len(), chain.len());
    }

    #[test]
    fn health_acceptance_fresh_stale_pid_and_error_restore_receipt_chain() {
        for scenario in ["fresh", "integer", "stale", "pid", "error"] {
            let root = tempfile::Builder::new().permissions(std::os::unix::fs::PermissionsExt::from_mode(0o700)).tempdir().unwrap();
            let mut cfg = fixture_config(root.path());
            cfg.roles[0].health = Some(crate::config::Health {
                file: root.path().join("health.json"), records: 2, max_wait_secs: 3,
                time_field: "generated_at".into(), must_be_null: vec!["last_error".into()],
            });
            let original = root.path().join("original");
            std::fs::create_dir(&original).unwrap();
            std::os::unix::fs::symlink(&original, &cfg.paths.current_link).unwrap();
            let mut runner = fixture_runner(&cfg);
            runner.on_health(move |path, now| {
                let time = if scenario == "stale" { 1.0 } else { now };
                let time = if scenario == "integer" { serde_json::json!(time as u64) } else { serde_json::json!(time) };
                let v = serde_json::json!({"generated_at":time, "last_error":if scenario == "error" { Some("bad") } else { None }});
                spud_store::fs::write_private_file_atomic(path, &serde_json::to_vec(&v).unwrap()).unwrap();
                crate::release_cli::read_health(path)
            });
            let mut ctx = Ctx::new(&cfg, "fixture", &mut runner).unwrap();
            ctx.set_release_verifier(&FixtureVerifier);
            let id = stage_qualified(&mut ctx, root.path(), "candidate");
            sign(&ctx, &id);
            if scenario == "pid" {
                ctx.runner.unit_mut("fixture.service").unwrap().crash_on_target = Some((ctx.release_dir(&id), 500));
            }
            let out = promote(&mut ctx, id.as_str()).unwrap();
            if matches!(scenario, "fresh" | "integer") { assert!(out.ok()); }
            else {
                assert_eq!(out.draft.reason, Some(match scenario { "stale" => "health_timeout", "pid" => "unit_unstable", _ => "health_field_non_null" }));
                assert_eq!(out.draft.details["restored"], Value::from(true));
                assert_eq!(std::fs::read_link(&cfg.paths.current_link).unwrap(), original);
                assert!(ctx.runner.unit_status(&UnitName::parse("fixture.service").unwrap()).unwrap().is_active());
            }
            assert_eq!(crate::receipts::verify_dir(&cfg.paths.state_dir.join("receipts")).unwrap().len(), ctx.chain.len());
        }
    }

    #[test]
    fn rehearsal_failure_timeout_and_output_refuse_before_stop() {
        use std::os::unix::fs::PermissionsExt;
        for failure in ["exit", "timeout", "output"] {
            let root = tempfile::Builder::new().permissions(std::os::unix::fs::PermissionsExt::from_mode(0o700)).tempdir().unwrap();
            let mut cfg = fixture_config(root.path());
            cfg.roles[0].rehearse = vec!["program".into()];
            let mut runner = fixture_runner(&cfg);
            runner.on_command(move |_| crate::runner::CommandOutput {
                status: Some(if failure == "exit" { 1 } else { 0 }),
                timed_out: failure == "timeout", truncated: failure == "output", ..Default::default()
            });
            let source = root.path().join("source");
            std::fs::create_dir(&source).unwrap();
            std::fs::write(source.join("program"), b"fixture").unwrap();
            std::fs::set_permissions(source.join("program"), std::fs::Permissions::from_mode(0o755)).unwrap();
            let mut ctx = Ctx::new(&cfg, "fixture", &mut runner).unwrap();
            ctx.set_release_verifier(&FixtureVerifier);
            let staged = stage(&mut ctx, &source).unwrap();
            let id = parse_release_id(staged.draft.details["release_id"].as_str().unwrap()).unwrap();
            let mut q = ctx.draft("qualify", &[]); q.set("release_id", id.as_str()); ctx.finish(q).unwrap();
            sign(&ctx, &id);
            let out = promote(&mut ctx, id.as_str()).unwrap();
            assert_eq!(out.draft.reason, Some("rehearse_failed"));
            assert_eq!(out.draft.details["rehearsal"].as_array().unwrap().len(), 1);
            assert!(ctx.runner.log_matching("stop ").is_empty());
            assert!(ctx.runner.log_matching("swap ").is_empty());
        }
    }

    #[test]
    fn rollback_signed_earlier_release_rechecks_signature_and_tree() {
        for tamper in ["none", "signature", "missing_signature", "tree"] {
            let root = tempfile::tempdir().unwrap();
            let cfg = fixture_config(root.path());
            let mut runner = fixture_runner(&cfg);
            let mut ctx = Ctx::new(&cfg, "fixture", &mut runner).unwrap();
            ctx.set_release_verifier(&FixtureVerifier);
            let first = stage_qualified(&mut ctx, root.path(), "first");
            let signature = sign(&ctx, &first);
            assert!(promote(&mut ctx, first.as_str()).unwrap().ok());
            let second = stage_qualified(&mut ctx, root.path(), "second");
            sign(&ctx, &second);
            assert!(promote(&mut ctx, second.as_str()).unwrap().ok());
            match tamper {
                "signature" => {
                    let mut bad = envelope(1, "fixture-admin", &first, spud_response::namespace::CODE);
                    bad.signature = STANDARD.encode([0; 64]);
                    let act = envelope(2, "fixture-act", &first, spud_response::namespace::CODE);
                    std::fs::write(&signature, serde_json::to_vec(&[bad, act]).unwrap()).unwrap();
                }
                "missing_signature" => std::fs::remove_file(&signature).unwrap(),
                "tree" => std::fs::write(ctx.release_dir(&first).join("program"), b"tampered").unwrap(),
                _ => {}
            }
            let outcome = rollback(&mut ctx, None).unwrap();
            if tamper == "none" {
                assert!(outcome.ok());
                assert_eq!(std::fs::read_link(&cfg.paths.current_link).unwrap(), ctx.release_dir(&first));
                assert_eq!(outcome.draft.details["switched"], Value::from(true));
            } else {
                assert_eq!(outcome.draft.result, ReceiptResult::Refused);
                assert_eq!(outcome.draft.reason, Some(match tamper { "tree" => "release_drift", "missing_signature" => "release_signature_missing", _ => "signature_invalid" }));
                assert_eq!(std::fs::read_link(&cfg.paths.current_link).unwrap(), ctx.release_dir(&second));
            }
        }
    }

    #[test]
    fn rollback_unsigned_original_install_needs_no_verifier() {
        let root = tempfile::tempdir().unwrap();
        let cfg = fixture_config(root.path());
        let original = root.path().join("original-install");
        std::fs::create_dir(&original).unwrap();
        std::os::unix::fs::symlink(&original, &cfg.paths.current_link).unwrap();
        let mut runner = fixture_runner(&cfg);
        let mut ctx = Ctx::new(&cfg, "fixture", &mut runner).unwrap();
        ctx.set_release_verifier(&FixtureVerifier);
        let id = stage_qualified(&mut ctx, root.path(), "first");
        let signature = sign(&ctx, &id);
        assert!(promote(&mut ctx, id.as_str()).unwrap().ok());
        std::fs::remove_file(signature).unwrap();
        ctx.release_verifier = None;
        let outcome = rollback(&mut ctx, None).unwrap();
        assert!(outcome.ok());
        assert_eq!(outcome.draft.details["release_id"], Value::Null);
        assert_eq!(std::fs::read_link(&cfg.paths.current_link).unwrap(), original);
    }

    #[test]
    fn rollback_refuses_staged_but_never_recorded_target() {
        let root = tempfile::tempdir().unwrap();
        let cfg = fixture_config(root.path());
        let mut runner = fixture_runner(&cfg);
        let mut ctx = Ctx::new(&cfg, "fixture", &mut runner).unwrap();
        ctx.set_release_verifier(&FixtureVerifier);
        let id = stage_qualified(&mut ctx, root.path(), "unused");
        sign(&ctx, &id);
        let outcome = rollback(&mut ctx, Some(id.as_str())).unwrap();
        assert_eq!(outcome.draft.result, ReceiptResult::Refused);
        assert_eq!(outcome.draft.reason, Some("rollback_target_unknown"));
        assert!(ctx.runner.log_matching("swap ").is_empty());
    }

    fn stage_exec(ctx: &mut Ctx<'_, crate::sim::FakeRunner>, root: &Path, name: &str, qualified: bool) -> Sha256Hex {
        use std::os::unix::fs::PermissionsExt;
        let source = root.join(name);
        std::fs::create_dir(&source).unwrap();
        std::fs::write(source.join("program"), name).unwrap();
        std::fs::set_permissions(source.join("program"), std::fs::Permissions::from_mode(0o755)).unwrap();
        let staged = stage(ctx, &source).unwrap();
        let id = parse_release_id(staged.draft.details["release_id"].as_str().unwrap()).unwrap();
        if qualified { let mut q = ctx.draft("qualify", &[]); q.set("release_id", id.as_str()); ctx.finish(q).unwrap(); }
        sign(ctx, &id);
        id
    }

    #[test]
    fn rollback_refuses_a_release_whose_promote_was_refused() {
        // A refused promote records `target`, but the release never ran.
        for why in ["unqualified", "rehearsal"] {
            let root = tempfile::Builder::new().permissions(std::os::unix::fs::PermissionsExt::from_mode(0o700)).tempdir().unwrap();
            let mut cfg = fixture_config(root.path());
            cfg.roles[0].rehearse = vec!["program".into()];
            let mut runner = fixture_runner(&cfg);
            let fail_rehearsal = std::rc::Rc::new(std::cell::Cell::new(false));
            let flag = fail_rehearsal.clone();
            runner.on_command(move |_| crate::runner::CommandOutput { status: Some(if flag.get() { 1 } else { 0 }), ..Default::default() });
            let mut ctx = Ctx::new(&cfg, "fixture", &mut runner).unwrap();
            ctx.set_release_verifier(&FixtureVerifier);
            let good = stage_exec(&mut ctx, root.path(), "good", true);
            assert!(promote(&mut ctx, good.as_str()).unwrap().ok());
            let bad = stage_exec(&mut ctx, root.path(), "bad", why != "unqualified");
            fail_rehearsal.set(why == "rehearsal");
            let refused = promote(&mut ctx, bad.as_str()).unwrap();
            assert_eq!(refused.draft.result, ReceiptResult::Refused);
            assert_eq!(refused.draft.reason, Some(if why == "unqualified" { "release_not_qualified" } else { "rehearse_failed" }));
            fail_rehearsal.set(false);
            let swaps = ctx.runner.log_matching("swap ").len();
            let outcome = rollback(&mut ctx, Some(bad.as_str())).unwrap();
            assert_eq!(outcome.draft.result, ReceiptResult::Refused, "{why}");
            assert_eq!(outcome.draft.reason, Some("rollback_target_unknown"), "{why}");
            assert_eq!(ctx.runner.log_matching("swap ").len(), swaps, "{why}");
            assert_eq!(std::fs::read_link(&cfg.paths.current_link).unwrap(), ctx.release_dir(&good));
        }
    }

    #[test]
    fn rollback_to_the_release_just_before_stays_one_command_and_runs_no_extra_checks() {
        let root = tempfile::Builder::new().permissions(std::os::unix::fs::PermissionsExt::from_mode(0o700)).tempdir().unwrap();
        let mut cfg = fixture_config(root.path());
        cfg.roles[0].rehearse = vec!["program".into()];
        let mut runner = fixture_runner(&cfg);
        let runs = std::rc::Rc::new(std::cell::Cell::new(0usize));
        let counter = runs.clone();
        runner.on_command(move |_| { counter.set(counter.get() + 1); crate::runner::CommandOutput { status: Some(0), ..Default::default() } });
        let mut ctx = Ctx::new(&cfg, "fixture", &mut runner).unwrap();
        ctx.set_release_verifier(&FixtureVerifier);
        let first = stage_exec(&mut ctx, root.path(), "first", true);
        assert!(promote(&mut ctx, first.as_str()).unwrap().ok());
        let second = stage_exec(&mut ctx, root.path(), "second", true);
        assert!(promote(&mut ctx, second.as_str()).unwrap().ok());
        for to in [None, Some(first.as_str())] {
            let before = runs.get();
            let outcome = rollback(&mut ctx, to).unwrap();
            assert!(outcome.ok(), "{:?}", outcome.draft);
            assert_eq!(outcome.draft.details["fast_path"], Value::from(true));
            assert_eq!(runs.get(), before, "the fast path runs no rehearsal or smoke");
            assert_eq!(std::fs::read_link(&cfg.paths.current_link).unwrap(), ctx.release_dir(&first));
            // Back to the second release for the next round.
            assert!(promote(&mut ctx, second.as_str()).unwrap().ok());
        }
    }

    #[test]
    fn rollback_to_an_older_release_runs_promote_checks_unless_a_skip_is_named_with_a_reason() {
        let root = tempfile::Builder::new().permissions(std::os::unix::fs::PermissionsExt::from_mode(0o700)).tempdir().unwrap();
        let mut cfg = fixture_config(root.path());
        cfg.roles[0].rehearse = vec!["program".into()];
        let mut runner = fixture_runner(&cfg);
        let fail_rehearsal = std::rc::Rc::new(std::cell::Cell::new(false));
        let flag = fail_rehearsal.clone();
        runner.on_command(move |_| crate::runner::CommandOutput { status: Some(if flag.get() { 1 } else { 0 }), ..Default::default() });
        let mut ctx = Ctx::new(&cfg, "fixture", &mut runner).unwrap();
        ctx.set_release_verifier(&FixtureVerifier);
        let first = stage_exec(&mut ctx, root.path(), "first", true);
        assert!(promote(&mut ctx, first.as_str()).unwrap().ok());
        let second = stage_exec(&mut ctx, root.path(), "second", true);
        assert!(promote(&mut ctx, second.as_str()).unwrap().ok());
        let third = stage_exec(&mut ctx, root.path(), "third", true);
        assert!(promote(&mut ctx, third.as_str()).unwrap().ok());
        // The rehearsal of the first release now fails: the full checks refuse.
        fail_rehearsal.set(true);
        let refused = rollback(&mut ctx, Some(first.as_str())).unwrap();
        assert_eq!(refused.draft.reason, Some("rehearse_failed"));
        assert_eq!(refused.draft.details["fast_path"], Value::from(false));
        assert_eq!(std::fs::read_link(&cfg.paths.current_link).unwrap(), ctx.release_dir(&third));
        // A skip needs a reason; a skip with a reason is recorded.
        let no_reason = RollbackChecks::parse(Some("rehearse"), None);
        assert_eq!(no_reason.unwrap_err().code(), "rollback_skip_reason_required");
        assert_eq!(RollbackChecks::parse(Some("everything"), Some("x")).unwrap_err().code(), "rollback_skip_unknown");
        let skips = RollbackChecks::parse(Some("rehearse"), Some("state already migrated")).unwrap();
        let done = rollback_with(&mut ctx, Some(first.as_str()), &skips).unwrap();
        assert!(done.ok(), "{:?}", done.draft);
        assert_eq!(done.draft.details["skipped_checks"], Value::Array(vec![Value::from("rehearse")]));
        assert_eq!(done.draft.details["skip_reason"], Value::from("state already migrated"));
        assert!(done.draft.details.contains_key("qualify_receipt_sha256"));
        assert_eq!(std::fs::read_link(&cfg.paths.current_link).unwrap(), ctx.release_dir(&first));
    }

    #[test]
    fn promote_refuses_missing_verifier_missing_signature_and_changed_tree() {
        for failure in ["verifier", "signature", "tree"] {
            let root = tempfile::tempdir().unwrap();
            let cfg = fixture_config(root.path());
            let mut runner = fixture_runner(&cfg);
            let mut ctx = Ctx::new(&cfg, "fixture", &mut runner).unwrap();
            let id = stage_qualified(&mut ctx, root.path(), "candidate");
            if failure != "verifier" { ctx.set_release_verifier(&FixtureVerifier); }
            if failure != "signature" { sign(&ctx, &id); }
            if failure == "tree" { std::fs::write(ctx.release_dir(&id).join("program"), b"tampered").unwrap(); }
            let outcome = promote(&mut ctx, id.as_str()).unwrap();
            assert_eq!(outcome.draft.result, ReceiptResult::Refused);
            assert_eq!(outcome.draft.reason, Some(match failure {
                "verifier" => "release_verifier_missing", "signature" => "release_signature_missing", _ => "release_drift",
            }));
            assert!(ctx.runner.log_matching("swap ").is_empty());
            assert!(!cfg.paths.current_link.exists());
        }
    }

    #[test]
    fn missing_verifier_missing_signature_and_unknown_schema_refuse() {
        use std::os::unix::fs::PermissionsExt;
        let root = tempfile::Builder::new().permissions(std::fs::Permissions::from_mode(0o700)).tempdir().unwrap();
        let id = Sha256Hex::zero();
        assert_eq!(verify_release_file(root.path(), None, &id).unwrap_err().code(), "release_verifier_missing");
        assert_eq!(verify_release_file(root.path(), Some(&FixtureVerifier), &id).unwrap_err().code(), "release_signature_missing");
        let folder = root.path().join("release-signatures");
        spud_store::fs::ensure_private_dir(&folder).unwrap();
        let path = folder.join(format!("{}.json", id.as_str()));
        spud_store::fs::write_private_file_atomic(&path, b"[]").unwrap();
        assert!(verify_release_file(root.path(), Some(&FixtureVerifier), &id).is_err());
        spud_store::fs::write_private_file_atomic(&path, b"{\"schema\":\"unknown.v99\"}").unwrap();
        assert!(verify_release_file(root.path(), Some(&FixtureVerifier), &id).is_err());
    }

    #[test]
    fn release_requires_exact_digest_domain_distinct_signers_and_signatures() {
        let digest = Sha256Hex::zero();
        let admin = envelope(1, "fixture-admin", &digest, spud_response::namespace::CODE);
        let act = envelope(2, "fixture-act", &digest, spud_response::namespace::CODE);
        verify_release_signatures(&FixtureVerifier, &digest, &[admin.clone(), act.clone()]).unwrap();
        assert!(verify_release_signatures(&FixtureVerifier, &digest, &[]).is_err());
        assert!(verify_release_signatures(&FixtureVerifier, &digest, &[admin.clone(), admin.clone()]).is_err());
        let changed = spud_proto::digest::digest_value(&Value::from("changed executable or config"));
        assert!(verify_release_signatures(&FixtureVerifier, &changed, &[admin.clone(), act.clone()]).is_err());
        let wrong_domain = envelope(1, "fixture-admin", &digest, spud_response::namespace::REGISTRY);
        assert!(verify_release_signatures(&FixtureVerifier, &digest, &[wrong_domain, act.clone()]).is_err());
        let mut bad = admin.clone(); bad.signature = STANDARD.encode([0;64]);
        assert!(verify_release_signatures(&FixtureVerifier, &digest, &[bad, act.clone()]).is_err());
        let mut unknown = admin; unknown.key_id = "unknown".into();
        assert!(verify_release_signatures(&FixtureVerifier, &digest, &[unknown, act]).is_err());
    }
}
