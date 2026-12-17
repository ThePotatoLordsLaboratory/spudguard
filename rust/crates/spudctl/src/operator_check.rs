//! Offline operator checks: `readiness-check`, `recovery-check`, `canary-check`,
//! `backup-posture-check`, `backup-restore-drill` and `case-custody-audit`, and for a timer
//! `backup-posture-refresh` and `case-retrospective-refresh` (see `OPERATOR-CHECKS.md`).
//!
//! Each reads what it is pointed at, asks the crate that owns the rule, and reports. None of them
//! signs, approves, executes, releases or closes anything, opens a network connection, opens a
//! honeyfile, binds a decoy port or changes a backup or a case store. The only thing a check
//! leaves behind is the file `--output-snapshot` or `--output-evidence` names, and an existing
//! file is never replaced. A refresh exists to replace one: the snapshot `--output` names.
//! `backup-restore-drill` alone restores files, into a directory given to it for that, and keeps
//! them only if told to.
//!
//! Exit codes: 0 only for the good answer, 2 when nothing could be evaluated, 3 and 4 for an
//! evaluated answer that is not the good one ([`USAGE`]).

use crate::error::{CtlError, Result, ensure, rej};
use crate::ops_cli::{Opts, parse};
use serde::Serialize;
use serde::de::DeserializeOwned;
use spud_execd::clock::{LocalAuthorityClock, TimesyncMarker};
use spud_proto::strict::Limits;
use spud_proto::{Value, canonical, map_of};
use spud_response::deadline::AuthorityClock;
use spud_store::StoreError;
use spud_store::fs::{ModeRule, check_private_dir, create_new_leased, read_private_file_bounded, sync_dir};
use std::io::{ErrorKind, Write};
use std::path::{Path, PathBuf};

/// An input word list for an enum that has no parser of its own: the same names in snake case,
/// and nothing else.
macro_rules! words {
    ($name:ident => $to:ident { $($variant:ident),+ $(,)? }) => {
        #[derive(Clone, Copy, serde::Deserialize)]
        #[serde(rename_all = "snake_case")]
        enum $name { $($variant),+ }
        impl From<$name> for $to {
            fn from(w: $name) -> $to {
                match w { $($name::$variant => $to::$variant),+ }
            }
        }
    };
}

mod backup_evidence_record;
mod backup_posture;
mod backup_posture_refresh;
mod canary;
mod case_custody;
mod case_retrospective_refresh;
mod intel_bundle;
mod posture_eval;
mod readiness;
mod recovery;
mod restore_drill;
#[cfg(test)]
mod tests;

/// The commands.
pub const VERBS: [&str; 11] = [
    "readiness-check",
    "recovery-check",
    "canary-check",
    "backup-posture-check",
    "backup-restore-drill",
    "case-custody-audit",
    "backup-posture-refresh",
    "case-retrospective-refresh",
    "backup-evidence-record",
    "posture-eval",
    "intel-bundle",
];
/// Most arguments one of them takes, the command included.
pub fn max_args(verb: &str) -> usize {
    match verb {
        // Sixteen cases.
        "case-retrospective-refresh" => 40,
        "backup-evidence-record" => 22,
        "case-custody-audit" => 14,
        "backup-posture-refresh" => 13,
        "backup-posture-check" => 12,
        "backup-restore-drill" => 11,
        "posture-eval" => 9,
        "recovery-check" | "intel-bundle" => 8,
        _ => 6,
    }
}
/// Usage.
pub const USAGE: &str = "readiness-check --input FILE [--json] [--output-snapshot NEW_FILE] (exit 0 allow for approval, 3 hold, 4 refuse, 2 not evaluated)\nrecovery-check --input FILE [--scenario CODE|auto] [--json] [--output-snapshot NEW_FILE] (exit 0 fully recovered, 4 released but credentials pending, 3 otherwise not recovered, 2 not evaluated)\ncanary-check --config SENSOR_TOML [--json] (exit 0 valid, 2 refused)\nbackup-posture-check --input FILE --max-backup-age-secs N --max-verify-age-secs N --max-restore-age-secs N [--json] [--output-snapshot NEW_FILE] (exit 0 restore-proven, current and in independent custody, 4 good only in not_independent_trust_domain, 3 otherwise not proven, 2 not evaluated)\nbackup-restore-drill --source BUNDLE_OR_SNAPSHOT_DIR --target-dir EMPTY_0700_DIR --expected-digest SHA256 [--keep-restored] [--json] [--output-evidence NEW_FILE] (exit 0 drill passed, 3 drill failed, 2 no drill)\ncase-custody-audit --db FILE [--archive-dir DIR] [--segments-dir DIR] [--closing-db FILE] [--baseline EARLIER_SNAPSHOT] [--json] [--output-snapshot NEW_FILE] (exit 0 no anomaly, 3 anomalies or not everything read, 2 not evaluated)\nbackup-posture-refresh --evidence-dir DIR --max-backup-age-secs N --max-verify-age-secs N --max-restore-age-secs N --output FILE [--untrusted-clock] [--json] (exit 0 restore-proven, current and in independent custody, 4 stale or degraded, 3 failed, missing, unknown or not independent, 2 refused)\ncase-retrospective-refresh --cases-db FILE --case ID --case ID [--case ID ...] [--window-secs N] --output FILE [--json] (exit 0 complete, 3 incomplete, 2 refused)\nbackup-evidence-record --backup-dir DIR (--target-id ID|--target-digest SHA256) (--vault-id ID|--vault-digest SHA256) --writable-by-target yes|no|unknown --shares-root-key yes|no|unknown --distinct-custody yes|no|unknown [--verified yes|no|unknown] [--verified-independent yes|no|unknown] [--restore-evidence FILE] --output FILE [--json] (exit 0 recorded, 2 refused)\nposture-eval --pack FILE --snapshot FILE --output FILE [--untrusted-clock] [--json] (exit 0 pass, 3 findings, stale or degraded, 2 refused)\nintel-bundle --input FILE --out-dir DIR --name STEM [--json] (exit 0 written, 2 refused)\nThese eleven are offline: they sign, approve, execute and release nothing, and change no backup and no case store. The refresh and producer commands replace only the private files their --output or --out-dir names. Only backup-restore-drill restores anything, into its target directory.";

/// What a check answered, in both forms.
struct Answer {
    code: u8,
    /// Canonical JSON, the same bytes a snapshot holds. (A drill's evidence is one member of it,
    /// a refresh's is a summary, and a recovery's `--scenario` is in it and not in the snapshot.)
    json: String,
    text: String,
}

/// Run one of [`VERBS`]: the exit code, and what to print.
pub fn main_result(verb: &str, args: &[String]) -> (u8, String) {
    // The clock the executor itself trusts. A host without its time-sync marker has none, and
    // then nothing dated can be verified.
    let time_trust = TimesyncMarker::new(spud_execd::paths::TIMESYNC_MARKER, true);
    run(verb, args, &LocalAuthorityClock { time_trust })
}

fn run(verb: &str, args: &[String], clock: &dyn AuthorityClock) -> (u8, String) {
    let json = args.iter().any(|a| a == "--json");
    let answer = match verb {
        "readiness-check" => readiness::check(args, clock),
        "recovery-check" => recovery::check(args, clock),
        "canary-check" => canary::check(args),
        "backup-posture-check" => backup_posture::check(args, clock),
        "backup-restore-drill" => restore_drill::check(args, clock),
        "case-custody-audit" => case_custody::check(args),
        "backup-posture-refresh" => backup_posture_refresh::check(args, clock),
        "case-retrospective-refresh" => case_retrospective_refresh::check(args),
        "backup-evidence-record" => backup_evidence_record::check(args, clock),
        "posture-eval" => posture_eval::check(args, clock),
        "intel-bundle" => intel_bundle::check(args, clock),
        _ => Err(rej("unsupported_command")),
    };
    match answer {
        Ok(a) => (a.code, if json { a.json } else { a.text }),
        Err(e) => (2, refusal(verb, e.code(), json)),
    }
}

fn refusal(verb: &str, code: &'static str, json: bool) -> String {
    let detail = match verb {
        "canary-check" => canary::explain(code),
        "backup-restore-drill" => restore_drill::explain(code),
        "recovery-check" => recovery::explain(code),
        "case-custody-audit" => case_custody::explain(code),
        "backup-posture-refresh" => backup_posture_refresh::explain(code),
        "case-retrospective-refresh" => case_retrospective_refresh::explain(code),
        "backup-evidence-record" => backup_evidence_record::explain(code),
        "posture-eval" => posture_eval::explain(code),
        "intel-bundle" => intel_bundle::explain(code),
        _ => None,
    };
    if json {
        let mut m = map_of([("status", "refused"), ("reason", code), ("execution", "none")]);
        if let Some(d) = detail {
            m.insert("detail".into(), Value::from(d));
        }
        return canonical::to_string(&Value::Object(m));
    }
    let mut out = format!("{verb}: REFUSED: {code}\n");
    if let Some(d) = detail {
        out.push_str(&format!("{d}\n"));
    }
    out.push_str(match verb {
        "backup-restore-drill" => "No result. Nothing was signed or executed, and the archive was only read.",
        "backup-posture-refresh" | "case-retrospective-refresh" => {
            "Not refreshed: a snapshot from before, if there is one, gets older. Nothing was signed or executed."
        }
        _ => "Nothing was signed, executed or written.",
    });
    out
}

/// The options of `readiness-check`.
fn input_options(args: &[String]) -> Result<Opts> {
    parse(args, &["input", "output-snapshot"], &["json"])
}

/// Read one input ([`read_private`]), and parse it strictly.
fn read_input<T: DeserializeOwned>(path: &Path, limits: &Limits) -> Result<T> {
    Ok(spud_proto::from_slice(&read_private(path, limits.max_bytes)?, limits)?)
}

/// Read one owner-only file in an owner-only directory. A symbolic link, anything but a regular
/// file, and anything over the limit are refused.
fn read_private(path: &Path, max_bytes: usize) -> Result<Vec<u8>> {
    let read = || {
        check_private_dir(path.parent().ok_or(StoreError::InvalidPath)?)?;
        read_private_file_bounded(path, max_bytes as u64, ModeRule::OwnerOnly)
    };
    read().map_err(unreadable)
}

/// The store's codes for an absent or unreadable file are about databases.
fn unreadable(e: StoreError) -> CtlError {
    match e {
        StoreError::Missing => rej("input_missing"),
        StoreError::Io(_) => rej("input_unreadable"),
        e => CtlError::from(e),
    }
}

/// Write the snapshot `--output-snapshot` asks for, if it does.
fn write_snapshot(o: &Opts, bytes: &[u8]) -> Result<bool> {
    let path = new_file(o, "output-snapshot")?;
    path.as_deref().map_or(Ok(false), |path| create_private(path, bytes).map(|()| true))
}

/// The file an option names for this run to make, if it does: not there yet, in an existing
/// owner-only directory.
fn new_file(o: &Opts, option: &str) -> Result<Option<PathBuf>> {
    if o.opt(option).is_none() {
        return Ok(None);
    }
    let path = o.path(option)?;
    in_private_dir(&path)?;
    ensure(std::fs::symlink_metadata(&path).is_err_and(|e| e.kind() == ErrorKind::NotFound), "snapshot_exists")?;
    Ok(Some(path))
}

/// The file `--output` names, for a refresh to make or replace, in an existing owner-only
/// directory. Its writer judges the file that is there. Without a trailing slash, which would make
/// `lstat` follow a link.
fn replaced_file(o: &Opts) -> Result<PathBuf> {
    let path: PathBuf = o.path("output")?.components().collect();
    in_private_dir(&path)?;
    Ok(path)
}

fn in_private_dir(path: &Path) -> Result<()> {
    let (dir, _) = path.parent().zip(path.file_name()).ok_or_else(|| rej("invalid_path"))?;
    check_private_dir(dir).map(drop).map_err(|e| match e {
        StoreError::Missing | StoreError::Io(_) => rej("snapshot_directory"),
        e => CtlError::from(e),
    })
}

/// Make a file [`new_file`] allowed: whole or not at all, `0600`, and never over another.
fn create_private(path: &Path, bytes: &[u8]) -> Result<()> {
    let (dir, name) = path.parent().zip(path.file_name()).ok_or_else(|| rej("invalid_path"))?;
    let mut temporary = std::ffi::OsString::from(".");
    temporary.push(name);
    temporary.push(format!(".spudctl-{}", uuid::Uuid::new_v4().simple()));
    let temporary = dir.join(temporary);
    let mut file = create_new_leased(&temporary)?;
    let put = (|| {
        file.write_all(bytes)?;
        file.sync_all()?;
        publish(&temporary, path)
    })();
    if put.is_err() {
        // Ours: made with `O_EXCL` under a fresh name in an owner-only directory.
        let _ = std::fs::remove_file(&temporary);
    }
    put?;
    sync_dir(dir)?;
    Ok(())
}

/// Rename, refusing to replace anything.
fn publish(from: &Path, to: &Path) -> Result<()> {
    use nix::fcntl::{AT_FDCWD, RenameFlags, renameat2};
    renameat2(AT_FDCWD, from, AT_FDCWD, to, RenameFlags::RENAME_NOREPLACE).map_err(|e| match e {
        nix::errno::Errno::EEXIST => rej("snapshot_exists"),
        e => CtlError::Io(e.into()),
    })
}

const SNAPSHOT_NOTE: &str = "Snapshot written, readable by this account only (0600).\n";

const EVIDENCE_NOTE: &str = "Evidence written, readable by this account only (0600).\n";

/// The name a report itself uses for one of its codes.
fn word(of: impl Serialize) -> Result<String> {
    let v = spud_proto::to_value(&of)?;
    Ok(v.as_str().ok_or_else(|| rej("report_encoding"))?.to_owned())
}

/// A time, for a person.
fn when(secs: i64) -> String {
    format!("{} (unix {secs})", crate::pki::stamp(secs))
}
