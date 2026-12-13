//! Stage A3 pipeline drills: the manager's own shadow "would block" for one disposable drill
//! machine, turned into one drill-signed request line in an outbox. **Opt-in and absent by
//! default.**
//!
//! **What it is.** The action step ([`crate::actions`]) stays shadow only for every class: the
//! board it hands the decision is all shadow, an "act now" is counted in `refused_live` and
//! dropped, and its ledger, limits, protected machines and `NeverAutomatic` are the library's
//! own. This module adds one *separate* output beside that shadow record. When a decision about
//! a case is a shadow would-act of `BlockAddress`, and `[actions.block_drill]` names a drill
//! profile, the module asks the drill profile ([`DrillProfile::permit_pipeline`]: the profile's
//! machine, the drill source only, inside the profile's window, below its signature budget),
//! signs one request with the **drill-only** key ([`blockdrill::sign_pipeline`], valid
//! [`TTL_SECONDS`]), records the signature in its own ledger and only then writes the line to
//! `<outbox_dir>/<manifest id>.line` for the attended bridge to carry to the drill machine.
//!
//! **What bounds it.**
//! - Without `[actions.block_drill]` there is no [`Drill`]: nothing here runs and no file is
//!   opened. With it, nothing is opened until the first would-block.
//! - The action step only *stages* a would-block ([`StagedBlock`]) once the savepoint that
//!   recorded it is released; the drill runs on it only after the queue transaction holding the
//!   decision has committed ([`crate::actions::flush_drill`]), outside every savepoint and the
//!   database write lock. A transaction that rolls back discards what it staged
//!   ([`crate::actions::discard_drill`]): nothing is signed, written or counted for it.
//! - The profile, the never-file and the key are read for every signature, each opened without
//!   following a link, checked on the open file (a regular file with one link, not writable by
//!   anyone else) at a canonical absolute path. The profile and the never-file and their
//!   directory are root's only; the key is readable by nobody but this account, or by root and
//!   this account's group. The key file must be a drill key (`spudguard.drill-signing-key.v1`);
//!   any other key file is refused. Key bytes are held in a buffer wiped on every exit.
//! - The ledger is a separate file (never the action ledger, never the queue), private to this
//!   account, locked while the manager runs, appended and synced row by row. A signature is
//!   recorded **before** its line is written, so a crash, a failed write or a write that never
//!   happened still counts against `max_signatures`, and a case once signed is never signed
//!   again (also after a restart that decides the batch again).
//! - A line is written through a hidden temporary file, synced and linked into place without
//!   ever replacing an existing name.
//! - Every refusal is a ledger row with a stable code (at most [`MAX_REFUSAL_ROWS`] a ledger;
//!   past that, and when the ledger itself cannot be used, a counter and a log line). Nothing
//!   here returns an error to the action step or stops a case or a batch.
//!
//! **Not here:** any transport (the bridge reads the outbox), any change to the decision, its
//! board, policy, caps or ledger, and any production key.

use serde::{Deserialize, Serialize};
use spud_execd::blockdrill::{self, DrillKey, DrillProfile, SignRequest, Step};
use spud_execd::hostblock;
use spud_proto::{Sha256Hex, types::CaseId};
use spud_response::auto::{
    ActionClass,
    decide::{LiveAction, Plan, ShadowAction},
    policy::ClassMode,
};
use std::collections::BTreeSet;
use std::fs::{File, OpenOptions};
use std::io::{Read as _, Write as _};
use std::net::Ipv4Addr;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use zeroize::Zeroizing;

/// Schema of one drill ledger row.
pub const LEDGER_SCHEMA: &str = "spudguard.block-drill-ledger.v1";
/// Validity of one drill request (the bridge needs at least 5 s left when it delivers).
pub const TTL_SECONDS: i64 = 60;
/// Largest line written (the bridge reads at most this much of one outbox entry).
pub const MAX_LINE_BYTES: usize = 8192;
/// Largest drill ledger: far above `max_signatures` (at most 150) signatures with their write
/// rows, plus [`MAX_REFUSAL_ROWS`] refusals.
pub const MAX_LEDGER_BYTES: u64 = 1 << 20;
/// Refusal rows one ledger keeps; past this a refusal is only counted.
pub const MAX_REFUSAL_ROWS: u64 = 1024;
/// The only owner of the profile, the never-file and their directory: root (the "root-only
/// place" of the Stage A3 plan), so the manager's own account cannot widen its profile.
const CONFIG_OWNER: u32 = 0;
/// Longest path accepted in `[actions.block_drill]`.
pub const MAX_PATH_BYTES: usize = 1024;
/// The bridge's outbox name rule: `[A-Za-z0-9._-]{1,96}.line`.
const MAX_OUTBOX_STEM: usize = 96;

// ------------------------------------------------------------------------------------- site

/// `[actions.block_drill]`: the five paths of the drill path. Absent by default; when absent the
/// drill path does not exist. Every key is required and unknown keys are refused.
///
/// ```toml
/// [actions.block_drill]
/// profile_path = "/etc/spudguard-shadow/block-drill/profile"
/// never_path = "/etc/spudguard-shadow/block-drill/never"
/// key_path = "/run/credentials/spudguard-shadow.service/block-drill-key"
/// outbox_dir = "/var/lib/spudguard-shadow/block-drill-outbox"
/// ledger_path = "/var/lib/spudguard-shadow/block-drill-state/ledger.jsonl"
/// ```
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BlockDrillSection {
    pub profile_path: String,
    pub never_path: String,
    pub key_path: String,
    pub outbox_dir: String,
    pub ledger_path: String,
}

/// The validated paths.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DrillPaths {
    pub profile: PathBuf,
    pub never: PathBuf,
    pub key: PathBuf,
    pub outbox: PathBuf,
    pub ledger: PathBuf,
}

/// An absolute path written in its one canonical spelling: `/` then non-empty components of
/// `[A-Za-z0-9._@+-]`, none `.` or `..`, no doubled or trailing `/`.
fn canonical_absolute(text: &str) -> bool {
    let Some(rest) = text.strip_prefix('/') else { return false };
    text.len() <= MAX_PATH_BYTES
        && !rest.is_empty()
        && rest.split('/').all(|c| {
            !c.is_empty()
                && c != "."
                && c != ".."
                && c.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b'@' | b'+'))
        })
}

impl BlockDrillSection {
    /// Check the paths' spelling (nothing is opened here). Codes in `actions.block_drill.<key>:
    /// <reason>` form.
    pub(crate) fn validate(&self) -> Result<DrillPaths, String> {
        let path = |name: &str, text: &str| {
            if canonical_absolute(text) {
                Ok(PathBuf::from(text))
            } else {
                Err(format!("actions.block_drill.{name}: path_invalid"))
            }
        };
        let p = DrillPaths {
            profile: path("profile_path", &self.profile_path)?,
            never: path("never_path", &self.never_path)?,
            key: path("key_path", &self.key_path)?,
            outbox: path("outbox_dir", &self.outbox_dir)?,
            ledger: path("ledger_path", &self.ledger_path)?,
        };
        let all = [&p.profile, &p.never, &p.key, &p.outbox, &p.ledger];
        if all.iter().collect::<BTreeSet<_>>().len() != all.len() {
            return Err("actions.block_drill: paths_repeated".to_owned());
        }
        // Nothing the drill reads, and not its ledger, may sit in the outbox the bridge reads.
        for (name, f) in [("profile_path", &p.profile), ("never_path", &p.never), ("key_path", &p.key), ("ledger_path", &p.ledger)] {
            if f.starts_with(&p.outbox) || p.outbox.starts_with(f) {
                return Err(format!("actions.block_drill.{name}: inside_outbox"));
            }
        }
        if p.ledger.extension().is_some_and(|e| e == "line") {
            return Err("actions.block_drill.ledger_path: line_name".to_owned());
        }
        Ok(p)
    }
}

// --------------------------------------------------------------------------- the decision

/// One shadow would-block, as the action step decided it.
#[derive(Clone, Debug)]
pub(crate) struct WouldBlock<'a> {
    pub case_id: &'a str,
    pub machine: &'a str,
    pub address: Ipv4Addr,
    pub seconds: u32,
    pub evidence_digest: &'a Sha256Hex,
    pub now: i64,
}

impl<'a> WouldBlock<'a> {
    /// The would-block in a shadow would-act plan, or `None` for any other plan (another class,
    /// or a plan that is not shadow).
    pub(crate) fn of_plan(case_id: &'a str, plan: &'a Plan<ShadowAction>, evidence_digest: &'a Sha256Hex, now: i64) -> Option<Self> {
        if plan.class() != ActionClass::BlockAddress || plan.mode() != ClassMode::Shadow {
            return None;
        }
        let ShadowAction::Live(LiveAction::BlockAddress { machine, address, seconds }) = plan.action() else { return None };
        Some(WouldBlock { case_id, machine, address: *address, seconds: *seconds, evidence_digest, now })
    }
}

/// A would-block held, owned, between the savepoint that recorded it and the commit of its
/// transaction. Signed only after that commit; dropped if the transaction rolls back.
#[derive(Clone, Debug)]
pub(crate) struct StagedBlock {
    case_id: String,
    machine: String,
    address: Ipv4Addr,
    seconds: u32,
    evidence_digest: Sha256Hex,
    now: i64,
}

impl StagedBlock {
    pub(crate) fn of(w: &WouldBlock<'_>) -> Self {
        StagedBlock {
            case_id: w.case_id.to_owned(),
            machine: w.machine.to_owned(),
            address: w.address,
            seconds: w.seconds,
            evidence_digest: w.evidence_digest.clone(),
            now: w.now,
        }
    }

    pub(crate) fn as_would(&self) -> WouldBlock<'_> {
        WouldBlock {
            case_id: &self.case_id,
            machine: &self.machine,
            address: self.address,
            seconds: self.seconds,
            evidence_digest: &self.evidence_digest,
            now: self.now,
        }
    }
}

/// What the drill path did with one would-block.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Outcome {
    /// Signed, recorded, and the line is in the outbox under `name`.
    Written { manifest_id: String, name: String },
    /// Signed and recorded (counted against the budget), but the line was not written.
    WriteFailed(&'static str),
    /// Nothing signed.
    Refused(&'static str),
}

/// Counters kept in memory (the ledger is the record).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct Stats {
    pub signed: u64,
    pub written: u64,
    pub write_failed: u64,
    pub refused: u64,
    /// Refusals not in the ledger (the ledger unusable, or its refusal rows used up).
    pub refusals_not_written: u64,
    pub last_code: Option<&'static str>,
}

/// The account whose files the drill path reads and writes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Ids {
    pub uid: u32,
    pub gid: u32,
}

impl Ids {
    /// This process's effective account and group (the owner of `/proc/self`).
    fn of_process() -> Option<Ids> {
        std::fs::metadata("/proc/self").ok().map(|m| Ids { uid: m.uid(), gid: m.gid() })
    }
}

/// The drill path, present only with `[actions.block_drill]`.
pub(crate) struct Drill {
    paths: DrillPaths,
    ids: Option<Ids>,
    ledger: Option<Ledger>,
    /// Set once a ledger write failed or the ledger changed under it: every later would-block
    /// is refused until the manager restarts.
    poisoned: Option<&'static str>,
    stats: Stats,
    /// Tests: the outbox write fails after the signature is recorded (a crash or a full disk).
    #[cfg(test)]
    fail_write: bool,
    /// Tests: the owner required of the profile, the never-file and their directory
    /// ([`CONFIG_OWNER`], root, unless a test running unprivileged names its own account).
    #[cfg(test)]
    pub(crate) config_uid: u32,
}

impl Drill {
    /// The drill path for these paths. Opens nothing.
    pub(crate) fn new(paths: DrillPaths) -> Self {
        Self::with_ids(paths, Ids::of_process())
    }

    pub(crate) fn with_ids(paths: DrillPaths, ids: Option<Ids>) -> Self {
        Drill {
            paths,
            ids,
            ledger: None,
            poisoned: None,
            stats: Stats::default(),
            #[cfg(test)]
            fail_write: false,
            #[cfg(test)]
            config_uid: CONFIG_OWNER,
        }
    }

    #[cfg(test)]
    pub(crate) fn stats(&self) -> &Stats {
        &self.stats
    }

    /// The custody asked of the profile and the never-file: root's only in production.
    fn config_custody(&self) -> Custody {
        #[cfg(test)]
        let owner = self.config_uid;
        #[cfg(not(test))]
        let owner = CONFIG_OWNER;
        Custody::Config { owner }
    }

    /// The `block_drill` object of the action step's health record (only with
    /// `[actions.block_drill]`): counters and fixed codes only, never a path or key material.
    pub(crate) fn health(&self) -> serde_json::Value {
        serde_json::json!({
            "signed": self.stats.signed,
            "written": self.stats.written,
            "write_failed": self.stats.write_failed,
            "refused": self.stats.refused,
            "refusals_not_written": self.stats.refusals_not_written,
            "poisoned": self.poisoned,
            "last_code": self.stats.last_code,
        })
    }

    /// Handle one shadow would-block. Never fails: the outcome is recorded and returned.
    pub(crate) fn on_would_block(&mut self, w: &WouldBlock<'_>) -> Outcome {
        let out = self.attempt(w);
        match &out {
            Outcome::Written { .. } => {
                self.stats.signed = self.stats.signed.saturating_add(1);
                self.stats.written = self.stats.written.saturating_add(1);
            }
            Outcome::WriteFailed(code) => {
                self.stats.signed = self.stats.signed.saturating_add(1);
                self.stats.write_failed = self.stats.write_failed.saturating_add(1);
                self.stats.last_code = Some(code);
            }
            Outcome::Refused(code) => {
                self.stats.refused = self.stats.refused.saturating_add(1);
                self.stats.last_code = Some(code);
            }
        }
        out
    }

    fn attempt(&mut self, w: &WouldBlock<'_>) -> Outcome {
        let Some(ids) = self.ids else { return self.unrecorded("drill_identity_unknown") };
        if let Some(code) = self.poisoned {
            return self.unrecorded(code);
        }
        if let Err(code) = self.ledger_ready(ids) {
            return self.unrecorded(code);
        }
        match self.check_and_sign(ids, w) {
            Err(code) => {
                self.record_refusal(w, code);
                Outcome::Refused(code)
            }
            Ok(signed) => self.commit(ids, w, signed),
        }
    }

    /// A refusal the ledger cannot take.
    fn unrecorded(&mut self, code: &'static str) -> Outcome {
        self.stats.refusals_not_written = self.stats.refusals_not_written.saturating_add(1);
        tracing::warn!(code, "block drill: refused, not recorded in the drill ledger");
        Outcome::Refused(code)
    }

    fn ledger_ready(&mut self, ids: Ids) -> Result<(), &'static str> {
        if let Some(ledger) = &self.ledger {
            if let Err(code) = ledger.still_ours(&self.paths.ledger) {
                self.poisoned = Some(code);
                return Err(code);
            }
            return Ok(());
        }
        self.ledger = Some(Ledger::open(&self.paths.ledger, ids)?);
        Ok(())
    }

    /// Every check, then the signature. Nothing is written here.
    fn check_and_sign(&self, ids: Ids, w: &WouldBlock<'_>) -> Result<Signed, &'static str> {
        let ledger = self.ledger.as_ref().ok_or("drill_ledger_not_open")?;
        let text = read_small(&self.paths.profile, ids, self.config_custody(), blockdrill::MAX_FILE_BYTES).map_err(|e| e.code("profile"))?;
        let profile = std::str::from_utf8(&text)
            .map_err(|_| "drill_profile_invalid")
            .and_then(|t| DrillProfile::parse(t).map_err(|e| e.code()))?;
        let text = read_small(&self.paths.never, ids, self.config_custody(), hostblock::MAX_NEVER_BYTES).map_err(|e| e.code("never"))?;
        let never = std::str::from_utf8(&text)
            .map_err(|_| "never_file_invalid")
            .and_then(|t| hostblock::parse_never_file(t).map_err(|e| e.code()))?;
        profile.check_site(&never).map_err(|e| e.code())?;
        if ledger.cases.contains(w.case_id) {
            return Err("drill_case_already_signed");
        }
        let used = ledger.used();
        profile.permit_pipeline(w.machine, w.address, w.seconds, w.now, used).map_err(|e| e.code())?;
        check_dir(&self.paths.outbox, ids).map_err(|()| "drill_outbox_custody")?;
        let case_id = CaseId::parse(w.case_id).map_err(|_| "drill_case_id_invalid")?;
        let request_id = format!("drill-p:{}", w.case_id);
        let record_digest = spud_proto::digest::sha256_hex(
            serde_json::json!({"schema": LEDGER_SCHEMA, "case": w.case_id, "machine": w.machine,
                "address": w.address.to_string(), "seconds": w.seconds, "used": used, "at": w.now})
            .to_string()
            .as_bytes(),
        );
        let req = SignRequest {
            step: Step::S1,
            address: w.address,
            seconds: w.seconds,
            case_id,
            request_id: &request_id,
            evidence_digest: w.evidence_digest.clone(),
            record_digest,
            now: w.now,
            ttl: TTL_SECONDS,
            used,
        };
        // `raw` is wiped when it drops, on every return below as on success.
        let raw = read_small(&self.paths.key, ids, Custody::Key, blockdrill::MAX_FILE_BYTES).map_err(|e| e.code("key"))?;
        let key = std::str::from_utf8(&raw).map_err(|_| "drill_key_invalid").and_then(|t| DrillKey::parse_private(t).map_err(|e| e.code()))?;
        drop(raw);
        let signed = blockdrill::sign_pipeline(&profile, &key, w.machine, &req).map_err(|e| e.code())?;
        drop(key);
        let name = format!("{}.line", signed.facts.manifest_id);
        if !outbox_name(&name) {
            return Err("drill_outbox_name");
        }
        if signed.line.len() > MAX_LINE_BYTES || signed.facts.machine != w.machine || signed.facts.address != w.address {
            return Err("drill_line_readback");
        }
        Ok(Signed { line: signed.line, name, manifest_id: signed.facts.manifest_id.to_string(), auth: signed.facts.digest, not_after: signed.facts.not_after, used })
    }

    /// Record the signature, then write the line.
    fn commit(&mut self, ids: Ids, w: &WouldBlock<'_>, s: Signed) -> Outcome {
        let mut row = Row::new("signing", w);
        row.manifest_id = Some(s.manifest_id.clone());
        row.auth = Some(s.auth.as_str().to_owned());
        row.line_sha256 = Some(spud_proto::digest::sha256_hex(s.line.as_bytes()).as_str().to_owned());
        row.not_after = Some(s.not_after);
        row.used = Some(s.used.saturating_add(1));
        if let Err(code) = self.append(&row) {
            // The line never leaves: nothing was signed as far as any machine can tell. `append`
            // has already counted this refusal as not written and logged it (once).
            return Outcome::Refused(code);
        }
        if let Some(ledger) = self.ledger.as_mut() {
            ledger.note_signed(&s.manifest_id, w.case_id);
        }
        #[cfg(test)]
        let written = if self.fail_write { Err("drill_outbox_write_failed") } else { write_outbox(&self.paths.outbox, &s.name, s.line.as_bytes(), ids) };
        #[cfg(not(test))]
        let written = write_outbox(&self.paths.outbox, &s.name, s.line.as_bytes(), ids);
        match written {
            Ok(()) => {
                let mut row = Row::new("written", w);
                row.manifest_id = Some(s.manifest_id.clone());
                row.name = Some(s.name.clone());
                let _ = self.append(&row);
                Outcome::Written { manifest_id: s.manifest_id, name: s.name }
            }
            Err(code) => {
                let mut row = Row::new("write_failed", w);
                row.manifest_id = Some(s.manifest_id);
                row.code = Some(code.to_owned());
                let _ = self.append(&row);
                Outcome::WriteFailed(code)
            }
        }
    }

    fn record_refusal(&mut self, w: &WouldBlock<'_>, code: &'static str) {
        if self.ledger.as_ref().is_none_or(|l| l.refusals >= MAX_REFUSAL_ROWS) {
            self.stats.refusals_not_written = self.stats.refusals_not_written.saturating_add(1);
            return;
        }
        let mut row = Row::new("refused", w);
        row.code = Some(code.to_owned());
        if self.append(&row).is_ok()
            && let Some(ledger) = self.ledger.as_mut()
        {
            ledger.refusals = ledger.refusals.saturating_add(1);
        }
    }

    /// Append one row; any failure poisons the drill path (fail closed).
    fn append(&mut self, row: &Row) -> Result<(), &'static str> {
        let done = match self.ledger.as_mut() {
            Some(ledger) => ledger.append(row),
            None => Err("drill_ledger_not_open"),
        };
        if let Err(code) = done {
            self.poisoned = Some(code);
            self.stats.refusals_not_written = self.stats.refusals_not_written.saturating_add(1);
            tracing::warn!(code, "block drill: the drill ledger failed; the drill path is closed until restart");
        }
        done
    }
}

struct Signed {
    line: String,
    name: String,
    manifest_id: String,
    auth: Sha256Hex,
    not_after: i64,
    used: u32,
}

/// The bridge's rule for an outbox name.
fn outbox_name(name: &str) -> bool {
    name.strip_suffix(".line").is_some_and(|stem| {
        (1..=MAX_OUTBOX_STEM).contains(&stem.len()) && stem.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    }) && !name.starts_with('.')
}

// ------------------------------------------------------------------------------ the ledger

/// One ledger row (one JSON line).
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Row {
    schema: String,
    kind: String,
    at: i64,
    case: String,
    machine: String,
    address: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    code: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    manifest_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    auth: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    line_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    not_after: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    used: Option<u32>,
}

impl Row {
    fn new(kind: &str, w: &WouldBlock<'_>) -> Self {
        Row {
            schema: LEDGER_SCHEMA.to_owned(),
            kind: kind.to_owned(),
            at: w.now,
            case: w.case_id.to_owned(),
            machine: w.machine.to_owned(),
            address: w.address.to_string(),
            code: None,
            manifest_id: None,
            auth: None,
            line_sha256: None,
            name: None,
            not_after: None,
            used: None,
        }
    }
}

/// The drill ledger, open and locked for the manager's life.
struct Ledger {
    file: File,
    dev: u64,
    ino: u64,
    len: u64,
    /// Manifest ids of every signature made (each counts once, written or not).
    signed: BTreeSet<String>,
    /// Cases a signature was made for.
    cases: BTreeSet<String>,
    refusals: u64,
}

impl Ledger {
    fn open(path: &Path, ids: Ids) -> Result<Ledger, &'static str> {
        let dir = path.parent().ok_or("drill_ledger_dir_custody")?;
        check_dir(dir, ids).map_err(|()| "drill_ledger_dir_custody")?;
        let open = |create: bool| {
            let mut o = OpenOptions::new();
            o.read(true).append(true).custom_flags(crate::site::O_NOFOLLOW | crate::site::O_NONBLOCK);
            if create {
                o.create_new(true).mode(0o600);
            }
            o.open(path)
        };
        let (mut file, created) = match open(false) {
            Ok(f) => (f, false),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => (open(true).map_err(|_| "drill_ledger_unwritable")?, true),
            Err(_) => return Err("drill_ledger_unreadable"),
        };
        let m = file.metadata().map_err(|_| "drill_ledger_unreadable")?;
        if !m.is_file() || m.nlink() != 1 || m.uid() != ids.uid || m.mode() & 0o7777 != 0o600 {
            return Err("drill_ledger_custody");
        }
        file.try_lock().map_err(|_| "drill_ledger_locked")?;
        if created {
            File::open(dir).and_then(|d| d.sync_all()).map_err(|_| "drill_ledger_unwritable")?;
        }
        // The size is judged on what is read under the lock (at most one byte past the limit),
        // never on a length seen before it.
        let mut text = String::new();
        (&mut file).take(MAX_LEDGER_BYTES.saturating_add(1)).read_to_string(&mut text).map_err(|_| "drill_ledger_invalid")?;
        if u64::try_from(text.len()).unwrap_or(u64::MAX) > MAX_LEDGER_BYTES {
            return Err("drill_ledger_full");
        }
        let mut ledger = Ledger {
            dev: m.dev(),
            ino: m.ino(),
            len: u64::try_from(text.len()).unwrap_or(u64::MAX),
            file,
            signed: BTreeSet::new(),
            cases: BTreeSet::new(),
            refusals: 0,
        };
        ledger.load(&text)?;
        ledger.still_ours(path)?;
        Ok(ledger)
    }

    /// Read every row strictly; anything unexpected (a torn last row included) refuses.
    fn load(&mut self, text: &str) -> Result<(), &'static str> {
        let bad = "drill_ledger_invalid";
        if !text.is_empty() && !text.ends_with('\n') {
            return Err(bad);
        }
        for line in text.lines() {
            let row: Row = serde_json::from_str(line).map_err(|_| bad)?;
            if row.schema != LEDGER_SCHEMA {
                return Err(bad);
            }
            match (row.kind.as_str(), row.manifest_id) {
                ("signing", Some(id)) => {
                    if !self.signed.insert(id) {
                        return Err(bad);
                    }
                    self.cases.insert(row.case);
                }
                ("written" | "write_failed", Some(id)) if self.signed.contains(&id) => {}
                ("refused", None) => self.refusals = self.refusals.saturating_add(1),
                _ => return Err(bad),
            }
        }
        Ok(())
    }

    fn used(&self) -> u32 {
        u32::try_from(self.signed.len()).unwrap_or(u32::MAX)
    }

    fn note_signed(&mut self, manifest_id: &str, case_id: &str) {
        self.signed.insert(manifest_id.to_owned());
        self.cases.insert(case_id.to_owned());
    }

    /// The path still names this open file, unchanged by anyone else.
    fn still_ours(&self, path: &Path) -> Result<(), &'static str> {
        let changed = "drill_ledger_replaced";
        let l = std::fs::symlink_metadata(path).map_err(|_| changed)?;
        let f = self.file.metadata().map_err(|_| changed)?;
        if !l.is_file()
            || l.dev() != self.dev
            || l.ino() != self.ino
            || f.nlink() != 1
            || f.len() != self.len
            || f.mode() & 0o7777 != 0o600
        {
            return Err(changed);
        }
        Ok(())
    }

    fn append(&mut self, row: &Row) -> Result<(), &'static str> {
        let mut line = serde_json::to_string(row).map_err(|_| "drill_ledger_write_failed")?;
        line.push('\n');
        let grown = self.len.saturating_add(u64::try_from(line.len()).unwrap_or(u64::MAX));
        if grown > MAX_LEDGER_BYTES {
            return Err("drill_ledger_full");
        }
        self.file.write_all(line.as_bytes()).and_then(|()| self.file.sync_data()).map_err(|_| "drill_ledger_write_failed")?;
        self.len = grown;
        Ok(())
    }
}

// ----------------------------------------------------------------------------------- files

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Custody {
    /// A profile or never-file: owned by `owner` (root, [`CONFIG_OWNER`], outside tests), not
    /// writable by anyone else, in a directory owned by `owner`.
    Config { owner: u32 },
    /// The drill key: owned by this account and readable by it alone (0400 or 0600), or owned
    /// by root and readable by root and this account's group (0440 or 0640).
    Key,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum FileError {
    Unreadable,
    Custody,
    TooLarge,
}

impl FileError {
    fn code(self, which: &str) -> &'static str {
        match (which, self) {
            ("profile", FileError::Unreadable) => "drill_profile_unreadable",
            ("profile", FileError::Custody) => "drill_profile_custody",
            ("profile", FileError::TooLarge) => "drill_profile_too_large",
            ("never", FileError::Unreadable) => "drill_never_unreadable",
            ("never", FileError::Custody) => "drill_never_custody",
            ("never", FileError::TooLarge) => "drill_never_too_large",
            (_, FileError::Unreadable) => "drill_key_unreadable",
            (_, FileError::Custody) => "drill_key_custody",
            (_, FileError::TooLarge) => "drill_key_too_large",
        }
    }
}

fn custody_ok(m: &std::fs::Metadata, ids: Ids, custody: Custody) -> bool {
    let bits = m.mode() & 0o7777;
    let owner = m.uid();
    match custody {
        Custody::Config { owner: required } => bits & 0o7022 == 0 && owner == required,
        Custody::Key => {
            if bits & !0o640 != 0 {
                return false;
            }
            if owner == ids.uid {
                bits & 0o070 == 0
            } else if owner == 0 {
                bits & 0o040 == 0 || m.gid() == ids.gid
            } else {
                false
            }
        }
    }
}

/// The directory of a profile, never-file or key: a real directory not writable by group or
/// world, owned by root for a profile or never-file (the required owner), and by this account or
/// root for the key (a `LoadCredential=` directory is root's).
fn dir_ok(d: &std::fs::Metadata, ids: Ids, custody: Custody) -> bool {
    let owner_ok = match custody {
        Custody::Config { owner } => d.uid() == owner,
        Custody::Key => d.uid() == ids.uid || d.uid() == 0,
    };
    d.is_dir() && d.mode() & 0o022 == 0 && owner_ok
}

/// Read a small file at a canonical absolute path (no link anywhere in it), in a directory not
/// writable by others, opened without following a link and checked on the open file. The bytes
/// are wiped when the buffer drops, on every path (a failed or oversized read included).
fn read_small(path: &Path, ids: Ids, custody: Custody, max: usize) -> Result<Zeroizing<Vec<u8>>, FileError> {
    match std::fs::canonicalize(path) {
        Ok(real) if real == path => {}
        Ok(_) => return Err(FileError::Custody),
        Err(_) => return Err(FileError::Unreadable),
    }
    let dir = path.parent().ok_or(FileError::Custody)?;
    let d = std::fs::symlink_metadata(dir).map_err(|_| FileError::Unreadable)?;
    if !dir_ok(&d, ids, custody) {
        return Err(FileError::Custody);
    }
    let f = OpenOptions::new()
        .read(true)
        .custom_flags(crate::site::O_NOFOLLOW | crate::site::O_NONBLOCK)
        .open(path)
        .map_err(|_| FileError::Unreadable)?;
    let m = f.metadata().map_err(|_| FileError::Unreadable)?;
    if !m.is_file() || m.nlink() != 1 || !custody_ok(&m, ids, custody) {
        return Err(FileError::Custody);
    }
    // Sized up front so the buffer never grows (no copy of a key left behind by a reallocation),
    // and wiped (its whole capacity) when it drops, whichever way this returns.
    let mut out = Zeroizing::new(Vec::with_capacity(max.saturating_add(1)));
    f.take(u64::try_from(max).unwrap_or(u64::MAX).saturating_add(1)).read_to_end(&mut out).map_err(|_| FileError::Unreadable)?;
    if out.len() > max {
        return Err(FileError::TooLarge);
    }
    Ok(out)
}

/// A real directory (no link anywhere in its path) owned by this account, mode exactly `0700`
/// or `0750`. Returns the mode.
fn check_dir(dir: &Path, ids: Ids) -> Result<u32, ()> {
    if std::fs::canonicalize(dir).map_err(|_| ())? != dir {
        return Err(());
    }
    let m = std::fs::symlink_metadata(dir).map_err(|_| ())?;
    let bits = m.mode() & 0o7777;
    if !m.is_dir() || m.uid() != ids.uid || !matches!(bits, 0o700 | 0o750) {
        return Err(());
    }
    Ok(bits)
}

/// Write `<dir>/<name>` once: a hidden temporary file (mode `0600`, or `0640` in a `0750`
/// directory), synced, then linked into place (an existing name is never replaced) and the
/// directory synced.
fn write_outbox(dir: &Path, name: &str, data: &[u8], ids: Ids) -> Result<(), &'static str> {
    let mode = if check_dir(dir, ids).map_err(|()| "drill_outbox_custody")? == 0o750 { 0o640 } else { 0o600 };
    let target = dir.join(name);
    if std::fs::symlink_metadata(&target).is_ok() {
        return Err("drill_outbox_target_exists");
    }
    let tmp = dir.join(format!(".{name}.tmp"));
    let mut f = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(mode)
        .custom_flags(crate::site::O_NOFOLLOW)
        .open(&tmp)
        .map_err(|_| "drill_outbox_unwritable")?;
    let done = f
        .set_permissions(std::fs::Permissions::from_mode(mode))
        .and_then(|()| f.write_all(data))
        .and_then(|()| f.sync_all());
    drop(f);
    if done.is_err() {
        let _ = std::fs::remove_file(&tmp);
        return Err("drill_outbox_write_failed");
    }
    let linked = std::fs::hard_link(&tmp, &target);
    let _ = std::fs::remove_file(&tmp);
    match linked {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => return Err("drill_outbox_target_exists"),
        Err(_) => return Err("drill_outbox_write_failed"),
    }
    File::open(dir).and_then(|d| d.sync_all()).map_err(|_| "drill_outbox_sync_failed")
}

#[cfg(test)]
#[path = "block_drill_tests.rs"]
pub(crate) mod tests;
