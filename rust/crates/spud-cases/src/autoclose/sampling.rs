//! The daily sample: a few automatic outcomes a day shown for a check, weighted towards the
//! riskiest class, and the check's answer.
//!
//! The sample is drawn from both closings and would-close records: would-close records are
//! how a class in shadow earns the agreed samples it needs to go live. A case is never sampled
//! twice. The draw is deterministic for a given seed and ledger: the caller passes the seed
//! (for example derived from the day and a secret kept by the manager).

use super::ClosingClass;
use super::ledger::{self, LedgerRow, Loc, Reopened, Review, RowOutcome, day_of};
use super::policy::{ClassMode, Policy};
use crate::error::Result;
use crate::sql::reject;
use rusqlite::{Connection, OptionalExtension, params};
use sha2::{Digest, Sha256};
use spud_proto::types::Timestamp;

/// Most rows considered for one day's sample.
pub const MAX_CANDIDATES: usize = ledger::MAX_DAY_ROWS;

/// A number in (0, 1) from the seed and the row, the same on every run.
fn uniform(seed: u64, row: &LedgerRow) -> f64 {
    let mut h = Sha256::new();
    h.update(b"spudguard.sample.v1\0");
    h.update(seed.to_be_bytes());
    h.update(row.case_id.as_bytes());
    h.update([0]);
    h.update(row.outcome.as_str().as_bytes());
    let d = h.finalize();
    let mut b = [0_u8; 8];
    for (dst, src) in b.iter_mut().zip(d.iter()) {
        *dst = *src;
    }
    let bits = u64::from_be_bytes(b) >> 11; // 53 bits
    (bits as f64 + 0.5) / (1_u64 << 53) as f64
}

/// Choose and mark up to `policy.samples_per_day` outcomes of `day` for checking.
///
/// Weighted sampling without replacement (each row's key is `ln(u) / weight`, the largest keys
/// win), so a riskier class is picked more often but every class can be picked. Rows already
/// reopened or reviewed, and cases already sampled on any day, are skipped. Calling it again
/// for the same day returns the rows already chosen and chooses no more. Runs in the caller's
/// transaction.
pub fn sample_day(tx: &Connection, loc: Loc, day: i64, seed: u64, policy: &Policy) -> Result<Vec<LedgerRow>> {
    if tx.is_autocommit() {
        return Err(reject("ledger_needs_transaction"));
    }
    let limit = usize::try_from(policy.samples_per_day).unwrap_or(0);
    let p = match loc {
        Loc::Main => "main.",
        Loc::Attached => "closings.",
    };
    let chosen: Vec<i64> = {
        let mut stmt = tx.prepare(&format!("SELECT seq FROM {p}auto_outcomes WHERE sampled_day=?1 ORDER BY seq"))?;
        stmt.query_map([day], |r| r.get(0))?.collect::<std::result::Result<_, _>>()?
    };
    if !chosen.is_empty() {
        let mut out = Vec::new();
        for seq in chosen {
            if let Some(r) = ledger::row(tx, loc, seq)? {
                out.push(r);
            }
        }
        return Ok(out);
    }
    let rows = ledger::rows_for_day(tx, loc, day)?;
    if rows.len() > MAX_CANDIDATES {
        return Err(reject("sample_too_many_candidates"));
    }
    let sampled_before: std::collections::BTreeSet<String> = {
        let mut stmt = tx.prepare(&format!(
            "SELECT DISTINCT case_id FROM {p}auto_outcomes WHERE sampled_day IS NOT NULL AND case_id IN \
             (SELECT case_id FROM {p}auto_outcomes WHERE day=?1)"
        ))?;
        stmt.query_map([day], |r| r.get(0))?.collect::<std::result::Result<_, _>>()?
    };
    let mut keyed: Vec<(f64, LedgerRow)> = rows
        .into_iter()
        .filter(|r| r.reopened_at.is_none() && r.review.is_none() && !sampled_before.contains(&r.case_id))
        .map(|r| (uniform(seed, &r).ln() / f64::from(r.class.sampling_weight()), r))
        .collect();
    // Largest key first; ties by case id then seq, so the order is total.
    keyed.sort_by(|a, b| {
        b.0.total_cmp(&a.0).then_with(|| a.1.case_id.cmp(&b.1.case_id)).then_with(|| a.1.seq.cmp(&b.1.seq))
    });
    let mut out: Vec<LedgerRow> = Vec::new();
    for (_, r) in keyed {
        if out.len() >= limit {
            break;
        }
        if out.iter().any(|o| o.case_id == r.case_id) {
            continue;
        }
        out.push(r);
    }
    // Returned in ledger order, the same order a repeat call for the day returns.
    out.sort_by_key(|r| r.seq);
    for r in &mut out {
        tx.execute(&format!("UPDATE {p}auto_outcomes SET sampled_day=?1 WHERE seq=?2"), params![day, r.seq])?;
        r.sampled_day = Some(day);
    }
    Ok(out)
}

/// What the caller must do after a check's answer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AfterReview {
    /// Nothing: the check agreed.
    Nothing,
    /// The check disagreed with a would-close record: the class's shadow period starts again.
    /// No case changes (it was never closed).
    ShadowRestarted(ClosingClass),
    /// The check disagreed with a closing: the case was reopened and the class put back to
    /// shadow.
    Reopened(ClosingClass, Reopened),
}

/// Record a check's answer on one ledger row, in the caller's transaction on the work queue's
/// connection (ledger attached). A row can be answered once. A disagreement counts against the
/// class: a closing is reopened ([`ledger::reopen`]) and the class goes back to shadow; a
/// would-close restarts the class's shadow period. If the result is
/// `Reopened(_, NotInWorkingStore)`, the caller must open a new case pointing at the archived
/// one.
pub fn record_review(tx: &Connection, seq: i64, review: Review, now: Timestamp) -> Result<AfterReview> {
    if tx.is_autocommit() {
        return Err(reject("ledger_needs_transaction"));
    }
    let row = ledger::row(tx, Loc::Attached, seq)?.ok_or(reject("ledger_row_unknown"))?;
    if row.review.is_some() {
        return Err(reject("ledger_row_already_reviewed"));
    }
    let secs = now.as_secs_floor();
    let today = day_of(secs);
    let n = tx.execute(
        "UPDATE closings.auto_outcomes SET review=?1,reviewed_at=?2,review_day=?3 WHERE seq=?4 AND review IS NULL",
        params![review.as_str(), secs, today, seq],
    )?;
    if n != 1 {
        return Err(reject("ledger_row_already_reviewed"));
    }
    match (review, row.outcome) {
        (Review::Agree, _) => Ok(AfterReview::Nothing),
        (Review::Disagree, RowOutcome::WouldClose) => {
            ledger::set_mode(tx, Loc::Attached, row.class, ClassMode::Shadow, today, secs, "shadow_disagreement")?;
            Ok(AfterReview::ShadowRestarted(row.class))
        }
        (Review::Disagree, RowOutcome::Closed) => {
            let already: Option<i64> = tx
                .query_row("SELECT reopened_at FROM closings.auto_outcomes WHERE seq=?1", [seq], |r| r.get(0))
                .optional()?
                .flatten();
            if already.is_some() {
                ledger::set_mode(tx, Loc::Attached, row.class, ClassMode::Shadow, today, secs, "back_disagreement")?;
                return Ok(AfterReview::ShadowRestarted(row.class));
            }
            let r = ledger::reopen(tx, &row.case_id, now, "a check disagreed with the automatic closing")?;
            Ok(AfterReview::Reopened(row.class, r))
        }
    }
}
