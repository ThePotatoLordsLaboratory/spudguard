//! `case-retrospective-refresh`: link the cases an operator selected again, and replace the
//! snapshot the console's related-cases card shows ([`spud_cases::snapshot`]). For a timer.
//!
//! The work queue is opened as `case-custody-audit` opens it: read-only, no link followed, and
//! refused if it keeps a write-ahead log.

use super::case_custody::{failed, open};
use super::{Answer, replaced_file, word};
use crate::error::{CtlError, Result, rej};
use crate::ops_cli::{Opts, parse};
use serde::Serialize;
use spud_cases::retrospective::{BoundReason, LinkKind, RetrospectiveReport, RetrospectiveRequest};
use spud_cases::snapshot::export_retrospective_from_store;
use spud_cases::{CasesError, Deadline};
use spud_proto::digest::sha256_hex;
use spud_proto::{Sha256Hex, Value, canonical};
use std::collections::BTreeMap;
use std::path::PathBuf;
use std::time::Duration;

/// A read holds a live queue's writers back, so it ends. It is of sixteen rows at most.
const TIME_LIMIT: Duration = Duration::from_secs(30);

/// Every kind of fact a queue's record can hold. The other two, a principal and a file digest, it
/// never can: asked for, they would make every report incomplete, and hide a real gap.
const LINK_KINDS: [LinkKind; 4] =
    [LinkKind::SharedSourceIp, LinkKind::SharedAsset, LinkKind::SharedRuleId, LinkKind::OverlappingTimeWindow];

/// What went wrong, for a person.
pub(super) fn explain(code: &str) -> Option<&'static str> {
    Some(match code {
        "store_write_ahead_log" => "That database keeps a write-ahead log, which no work queue does.",
        "snapshot_in_forbidden_directory" => "--output must lie outside the queue's directory.",
        "no_cases_selected" | "too_few_cases_selected" | "too_many_cases_selected" => {
            "Give --case from 2 to 16 times, with different cases."
        }
        "invalid_time_window" => "--window-secs is from 1 to 86400.",
        "sqlite_error" => "--cases-db is not a work queue, or is damaged.",
        "database_busy" => "The queue is locked. Try again.",
        _ => return None,
    })
}

/// The values of every `--case`, and the other words.
fn split_cases(args: &[String]) -> Result<(Vec<String>, Vec<String>)> {
    let (mut cases, mut rest) = (Vec::new(), Vec::new());
    let mut it = args.iter();
    while let Some(a) = it.next() {
        if a == "--case" {
            cases.push(it.next().ok_or_else(|| rej("invalid_arguments"))?.clone());
            continue;
        }
        rest.push(a.clone());
        // What follows another option is its value, whatever it looks like.
        if a != "--json" {
            rest.extend(it.next().cloned());
        }
    }
    Ok((cases, rest))
}

/// Whole seconds in plain digits. The range is the request's to judge.
fn window(o: &Opts) -> Result<Option<u32>> {
    let Some(text) = o.opt("window-secs") else { return Ok(None) };
    let digits = text.bytes().all(|b| b.is_ascii_digit());
    text.parse().ok().filter(|_| digits).map(Some).ok_or_else(|| rej("invalid_time_window"))
}

/// The `--json` answer. The report itself is the snapshot.
#[derive(Serialize)]
struct Summary {
    status: &'static str,
    execution: &'static str,
    result: &'static str,
    cases_selected: usize,
    cases_read: usize,
    links: usize,
    time_window_secs: u32,
    /// Why the report is incomplete, and how often.
    bounds_hit: BTreeMap<String, usize>,
    snapshot_sha256: Sha256Hex,
}

pub(super) fn check(args: &[String]) -> Result<Answer> {
    let (case_ids, rest) = split_cases(args)?;
    let o = parse(&rest, &["cases-db", "window-secs", "output"], &["json"])?;
    // Without a trailing slash, which would make `lstat` follow a link.
    let db: PathBuf = o.path("cases-db")?.components().collect();
    let output = replaced_file(&o)?;
    let request =
        RetrospectiveRequest { case_ids, time_window_secs: window(&o)?, link_kinds: Some(LINK_KINDS.to_vec()) };
    request.validate().map_err(failed)?;
    let store_dir = db.parent().ok_or_else(|| rej("invalid_path"))?;

    let store = open(&db, &Deadline::after(TIME_LIMIT))?;
    let report = export_retrospective_from_store(&store, &request, &output, &[store_dir]).map_err(|e| match e {
        // Of the output as well, so not in the words for an input.
        CasesError::Store(e) => CtlError::from(e),
        e => failed(e),
    })?;
    store.close()?;

    let summary = summarize(&report)?;
    let json = canonical::to_string_serialize(&summary)?;
    Ok(Answer { code: if report.incomplete { 3 } else { 0 }, json, text: describe(&report, &summary)? })
}

fn summarize(r: &RetrospectiveReport) -> Result<Summary> {
    let mut bounds_hit = BTreeMap::new();
    for bound in &r.bounds_hit {
        *bounds_hit.entry(reason(bound)?).or_insert(0) += 1;
    }
    Ok(Summary {
        status: "refreshed",
        execution: "none",
        result: if r.incomplete { "incomplete" } else { "complete" },
        cases_selected: r.selected_case_ids.len(),
        cases_read: r.cases.len(),
        links: r.links.len(),
        time_window_secs: r.time_window_secs,
        bounds_hit,
        snapshot_sha256: sha256_hex(&canonical::to_vec_serialize(r)?),
    })
}

/// The report's own name for it.
fn reason(bound: &BoundReason) -> Result<String> {
    let v = spud_proto::to_value(bound)?;
    Ok(v.get("reason").and_then(Value::as_str).ok_or_else(|| rej("report_encoding"))?.to_owned())
}

fn describe(r: &RetrospectiveReport, s: &Summary) -> Result<String> {
    let mut out = String::from(if r.incomplete {
        "CASE RETROSPECTIVE REFRESHED: INCOMPLETE\nA link that is not shown may still exist.\n"
    } else {
        "CASE RETROSPECTIVE REFRESHED: COMPLETE\n"
    });
    out.push_str(&format!(
        "Cases: {} selected, {} read | links: {} | time window: {} s\n",
        s.cases_selected, s.cases_read, s.links, s.time_window_secs
    ));
    for (reason, count) in &s.bounds_hit {
        out.push_str(&format!("  {reason}: {count}\n"));
    }
    let kinds: Vec<String> = r.link_kinds.iter().map(word).collect::<Result<_>>()?;
    out.push_str(&format!("Compared: {}. A queue holds no principal and no file digest.\n", kinds.join(", ")));
    out.push_str(&format!("Snapshot replaced, sha256 {}\n", s.snapshot_sha256));
    out.push_str("Offline: the queue was opened read-only; no case was changed, merged or closed.");
    Ok(out)
}
