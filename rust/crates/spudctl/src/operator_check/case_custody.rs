//! `case-custody-audit`: is the stored case evidence all there, and unaltered
//! ([`spud_cases::custody_audit`])?
//!
//! Every database is opened read-only, without following a link, and refused if it keeps a
//! write-ahead log: even a reader of one of those makes files beside it.
//!
//! An incomplete case is not an anomaly and never changes the exit code; a store that was not
//! named is not a pass, and is said first.

use super::{Answer, SNAPSHOT_NOTE, create_private, new_file, read_private, unreadable, word};
use crate::error::{CtlError, Result, ensure, rej};
use crate::ops_cli::{Opts, parse};
use rusqlite::Connection;
use spud_cases::custody_audit::{
    self, AuditOptions, AuditedStore, Companion, Counts, CustodyReport, Finding, MAX_REPORT_BYTES, Scope, Status,
};
use spud_cases::{CasesError, Deadline, deadline};
use spud_store::fs::{ModeRule, check_private_dir, check_private_file, open_regular_reader};
use spud_store::{Db, DbPath, OpenOptions, open_ro};
use std::ffi::OsString;
use std::io::{ErrorKind, Read};
use std::path::{Path, PathBuf};
use std::time::Duration;

/// The cold archive's name inside `--archive-dir`.
const ARCHIVE: &str = "archive.sqlite";
/// A read holds a live queue's writers back, so it ends. What was not read by then is said.
const TIME_LIMIT: Duration = Duration::from_secs(120);

/// What went wrong, for a person.
pub(super) fn explain(code: &str) -> Option<&'static str> {
    Some(match code {
        "store_write_ahead_log" => "That database keeps a write-ahead log, which none of the case stores does.",
        "custody_store_schema" => "--db is neither a work queue nor a cold archive.",
        "custody_archive_store" => "--archive-dir goes with a work queue, and holds its archive.sqlite.",
        "custody_baseline_store" => "The baseline is a report on the other kind of store.",
        "custody_report_malformed" | "custody_report_inconsistent" | "custody_report_not_canonical" => {
            "The baseline is not an unedited snapshot of this command."
        }
        "open_database_inode" => "The same file was named as two different stores.",
        "database_busy" => "The store is locked. Try again, or audit a copy.",
        "snapshot_in_store" => "The snapshot must not be written among the files of a store.",
        _ => return None,
    })
}

pub(super) fn failed(e: CasesError) -> CtlError {
    match e {
        CasesError::Rejected(r) => CtlError::Rejected(r),
        CasesError::Store(e) => unreadable(e),
        CasesError::Busy => rej("database_busy"),
    }
}

/// Refuse what is not a SQLite file with a rollback journal. This is read before SQLite opens it.
fn require_rollback_journal(path: &Path) -> Result<()> {
    let mut header = [0_u8; 20];
    open_regular_reader(path).map_err(unreadable)?.read_exact(&mut header).map_err(|e| match e.kind() {
        ErrorKind::UnexpectedEof => rej("store_not_sqlite"),
        _ => rej("input_unreadable"),
    })?;
    ensure(header.starts_with(b"SQLite format 3\0"), "store_not_sqlite")?;
    ensure(header.ends_with(&[1, 1]), "store_write_ahead_log")
}

pub(super) fn open(path: &Path, deadline: &Deadline) -> Result<Db> {
    let path = DbPath::new(path)?;
    check_private_dir(path.as_path().parent().ok_or_else(|| rej("invalid_path"))?).map_err(unreadable)?;
    check_private_file(path.as_path(), ModeRule::OwnerOnly).map_err(unreadable)?;
    require_rollback_journal(path.as_path())?;
    let mut db = open_ro(&path, &OpenOptions::read_only()).map_err(unreadable)?;
    deadline::install_progress(&mut db, deadline).map_err(failed)?;
    Ok(db)
}

/// Without a trailing slash, which would make `lstat` follow a link.
fn optional(o: &Opts, name: &str) -> Result<Option<PathBuf>> {
    o.opt(name).map(|_| Ok(o.path(name)?.components().collect())).transpose()
}

fn companion<T>(of: Option<T>) -> Companion<T> {
    of.map_or(Companion::NotChecked, Companion::Present)
}

/// The snapshot must not become part of a store: a journal SQLite would roll back, or a file
/// among the segments.
fn outside_stores(snapshot: &Path, databases: &[&Path], segments: Option<&Path>) -> Result<()> {
    let (dir, name) = snapshot.parent().zip(snapshot.file_name()).ok_or_else(|| rej("invalid_path"))?;
    let dir = std::fs::canonicalize(dir)?;
    for db in databases {
        let (db_dir, db_name) = db.parent().zip(db.file_name()).ok_or_else(|| rej("invalid_path"))?;
        let companion = ["-journal", "-wal", "-shm"].iter().any(|suffix| {
            let mut taken = OsString::from(db_name);
            taken.push(suffix);
            taken == name
        });
        ensure(!companion || std::fs::canonicalize(db_dir)? != dir, "snapshot_in_store")?;
    }
    // Segments that are not there are for the audit to report.
    let segments = segments.and_then(|s| std::fs::canonicalize(s).ok());
    ensure(!segments.is_some_and(|s| dir.starts_with(s)), "snapshot_in_store")
}

pub(super) fn check(args: &[String]) -> Result<Answer> {
    let values = ["db", "archive-dir", "segments-dir", "closing-db", "baseline", "output-snapshot"];
    let o = parse(args, &values, &["json"])?;
    let db = o.path("db")?;
    let archive = optional(&o, "archive-dir")?.map(|dir| dir.join(ARCHIVE));
    let segments = optional(&o, "segments-dir")?;
    let closing = optional(&o, "closing-db")?;
    let baseline = match optional(&o, "baseline")? {
        Some(path) => Some(custody_audit::parse(&read_private(&path, MAX_REPORT_BYTES)?).map_err(failed)?),
        None => None,
    };
    let snapshot = new_file(&o, "output-snapshot")?;
    if let Some(path) = &snapshot {
        let databases = [Some(&db), archive.as_ref(), closing.as_ref()];
        let databases: Vec<&Path> = databases.into_iter().flatten().map(PathBuf::as_path).collect();
        outside_stores(path, &databases, segments.as_deref())?;
    }

    let deadline = Deadline::after(TIME_LIMIT);
    let store = open(&db, &deadline)?;
    let archive = archive.map(|path| open(&path, &deadline)).transpose()?;
    let closing = closing.map(|path| open(&path, &deadline)).transpose()?;
    let options = AuditOptions {
        archive: companion(archive.as_ref().map(|db| -> &Connection { db })),
        segments: companion(segments.as_deref()),
        ledger: companion(closing.as_ref().map(|db| -> &Connection { db })),
        baseline: baseline.as_ref(),
        deadline: Some(deadline),
        ..AuditOptions::default()
    };
    let report = custody_audit::audit_case_custody(&store, &options).map_err(failed)?;
    for db in [Some(store), archive, closing].into_iter().flatten() {
        db.close().map_err(unreadable)?;
    }
    let json = report.to_canonical_json().map_err(failed)?;
    // What a reader of the snapshot will do: no answer it would refuse leaves here.
    custody_audit::parse(json.as_bytes()).map_err(failed)?;
    let mut text = describe(&report, baseline.is_some())?;
    if let Some(path) = &snapshot {
        create_private(path, json.as_bytes())?;
        text.push_str(SNAPSHOT_NOTE);
    }
    text.push_str("Offline check: every store was opened read-only; no case was changed, closed or repaired.");
    let code = if report.status == Status::NoAnomaliesFound { 0 } else { 3 };
    Ok(Answer { code, json, text })
}

/// What was not looked at, and how to have it looked at.
fn not_checked(scope: Scope) -> &'static str {
    match scope {
        Scope::Archive => "archive: the cold archive. Name its directory with --archive-dir.",
        Scope::Ledger => "ledger: the closing ledger. Name it with --closing-db.",
        Scope::Queue => "queue: the work queue. Audit it with --db, and this archive with --archive-dir.",
        Scope::Segments => "segments: the sealed segments. Name their directory with --segments-dir.",
    }
}

fn describe(r: &CustodyReport, baseline: bool) -> Result<String> {
    let Counts { total_cases, hot_cases, archived_cases, sealed_cases, .. } = r.counts;
    let c = &r.counts;
    let mut out = String::from(match r.status {
        Status::NoAnomaliesFound if r.unchecked.is_empty() => {
            "CASE CUSTODY: NO ANOMALY FOUND\nEvery store was read, and what they record is there and unaltered.\n"
        }
        Status::NoAnomaliesFound => {
            "CASE CUSTODY: NO ANOMALY FOUND IN WHAT WAS CHECKED\nNot every store was. See the warning.\n"
        }
        Status::ScanIncomplete => {
            "CASE CUSTODY: NOT FINISHED\nNo anomaly so far, but not everything could be read. That is not a clean result.\n"
        }
        Status::AnomaliesFound => {
            "CASE CUSTODY: ANOMALIES FOUND\nStored evidence is missing, altered or contradicts itself. Nothing was repaired.\n"
        }
    });
    if !r.unchecked.is_empty() {
        out.push_str("WARNING: NOT CHECKED, which is neither good nor bad:\n");
        for scope in &r.unchecked {
            out.push_str(&format!("  {}\n", not_checked(*scope)));
        }
    }
    if c.unverified_refs > 0 {
        out.push_str(&format!(
            "WARNING: {} references could not be followed. They may lead nowhere.\n",
            c.unverified_refs
        ));
    }
    for limit in &r.scan_limits {
        out.push_str(&format!("WARNING: the audit stopped early: {}\n", word(limit)?));
    }
    if r.store == AuditedStore::Queue && !baseline {
        out.push_str("WARNING: no --baseline, so a failure counter that was set back does not show.\n");
    }
    out.push_str(&format!(
        "Store: {} | cases: {total_cases} ({hot_cases} in the queue, {archived_cases} archived, {sealed_cases} sealed)\n",
        word(r.store)?
    ));

    out.push_str(&format!("Incomplete cases, preserved as they are. Not an anomaly: {}\n", c.incomplete_cases));
    for i in &r.incomplete {
        out.push_str(&format!("  {} {}\n", word(i.reason)?, i.subject));
    }
    if r.incomplete_truncated {
        out.push_str("  ... and more: only the first are listed.\n");
    }

    out.push_str(&format!("Anomalies: {}\n", c.total_anomalies));
    for (name, count) in [
        ("digest_mismatches", c.digest_mismatches),
        ("segment_gaps", c.segment_gaps),
        ("dangling_refs", c.dangling_refs),
        ("counter_regressions", c.counter_regressions),
        ("invalid_records", c.invalid_records),
    ] {
        out.push_str(&format!("  {} {name}: {count}\n", if count == 0 { "ok  " } else { "BAD " }));
    }
    for f in &r.findings {
        out.push_str(&finding(f)?);
    }
    if r.truncated {
        out.push_str("  ... and more: only the first are listed.\n");
    }
    out.push_str(
        "Nothing in these stores is keyed: whoever can rewrite one can rewrite its digests too. Keep snapshots\n\
         elsewhere, and give the last one as --baseline.\n",
    );
    Ok(out)
}

fn finding(f: &Finding) -> Result<String> {
    let numbers = match (f.expected, f.found) {
        (Some(expected), Some(found)) => format!(" (at least {expected} expected, {found} found)"),
        _ => String::new(),
    };
    Ok(format!("  {}: {} {}{numbers}\n", word(f.class)?, word(f.reason)?, f.subject))
}
