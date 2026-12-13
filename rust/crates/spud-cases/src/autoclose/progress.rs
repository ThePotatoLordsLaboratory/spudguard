//! How far each class is from going live, for the health record and the console.
//!
//! Read only. The numbers come from the ledger (the class's stored mode and the day it began,
//! and its rows since then) and from the policy in force (the site's tightened go-live
//! conditions). The canary is not in this crate, so its failures are not counted here; the
//! caller adds them.

use super::ClosingClass;
use super::ledger::{self, Loc};
use super::policy::{ClassMode, Policy};
use crate::error::Result;
use rusqlite::Connection;
use spud_proto::{Map, Value};

/// One class's progress towards going live.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ClassProgress {
    /// The class.
    pub class: ClosingClass,
    /// The mode in force: off if the site switched it off, otherwise the stored mode (shadow
    /// if the class was never started).
    pub mode: ClassMode,
    /// The stored mode, if the class has been started.
    pub stored_mode: Option<ClassMode>,
    /// The day its current mode began (for a class in shadow, the day its shadow began), if
    /// started.
    pub since_day: Option<i64>,
    /// Whole days since then (0 if not started).
    pub days_in_mode: i64,
    /// Would-close rows since then.
    pub would_close: u64,
    /// Disputed rows since then: a check disagreed, or a closing was reopened.
    pub disputed: u64,
    /// Sampled rows a check agreed with since then.
    pub agreed: u64,
    /// Shadow days still needed (0 when enough, or when the class is live or off).
    pub days_needed: i64,
    /// Would-close rows still needed (0 when enough, or when the class is live or off).
    pub would_close_needed: u64,
    /// Agreed samples still needed (0 when enough, or when the class is live or off).
    pub agreed_needed: u64,
}

impl ClassProgress {
    /// True when the class is in shadow and its days, count and samples are all enough and
    /// nothing was disputed. It still needs [`super::policy::evaluate_mode`] (the canary, and
    /// for the model class its evaluation) before it goes live.
    pub fn counts_met(&self) -> bool {
        self.mode == ClassMode::Shadow
            && self.disputed == 0
            && self.days_needed == 0
            && self.would_close_needed == 0
            && self.agreed_needed == 0
    }

    /// As one JSON object (keys as the field names, the class and modes as their codes, a
    /// missing day as null).
    pub fn to_value(&self) -> Value {
        let mut m = Map::new();
        m.insert("class".into(), Value::from(self.class.code()));
        m.insert("mode".into(), Value::from(self.mode.as_str()));
        m.insert("stored_mode".into(), self.stored_mode.map_or(Value::Null, |s| Value::from(s.as_str())));
        m.insert("since_day".into(), self.since_day.map_or(Value::Null, Value::from));
        m.insert("days_in_mode".into(), Value::from(self.days_in_mode));
        m.insert("would_close".into(), Value::from(self.would_close));
        m.insert("disputed".into(), Value::from(self.disputed));
        m.insert("agreed".into(), Value::from(self.agreed));
        m.insert("days_needed".into(), Value::from(self.days_needed));
        m.insert("would_close_needed".into(), Value::from(self.would_close_needed));
        m.insert("agreed_needed".into(), Value::from(self.agreed_needed));
        m.insert("counts_met".into(), Value::Bool(self.counts_met()));
        Value::Object(m)
    }
}

/// Every class's progress on `today`, in [`ClosingClass::ALL`] order.
pub fn class_progress(conn: &Connection, loc: Loc, policy: &Policy, today: i64) -> Result<Vec<ClassProgress>> {
    let mut out = Vec::with_capacity(ClosingClass::ALL.len());
    for class in ClosingClass::ALL {
        let standing = ledger::class_standing(conn, loc, class)?;
        let stored_mode = standing.map(|(m, _)| m);
        let since_day = standing.map(|(_, d)| d);
        let mode = if policy.is_off(class) { ClassMode::Off } else { stored_mode.unwrap_or(ClassMode::Shadow) };
        let ev = match since_day {
            Some(d) => ledger::class_evidence(conn, loc, class, d)?,
            None => Default::default(),
        };
        let days_in_mode = since_day.map_or(0, |d| today.saturating_sub(d).max(0));
        let shadow = mode == ClassMode::Shadow;
        out.push(ClassProgress {
            class,
            mode,
            stored_mode,
            since_day,
            days_in_mode,
            would_close: ev.would_close,
            disputed: ev.disagreed,
            agreed: ev.agreed,
            days_needed: if shadow { policy.go_live_shadow_days.saturating_sub(days_in_mode).max(0) } else { 0 },
            would_close_needed: if shadow {
                policy.go_live_min_would_close.saturating_sub(ev.would_close)
            } else {
                0
            },
            agreed_needed: if shadow { policy.go_live_min_agreed_samples.saturating_sub(ev.agreed) } else { 0 },
        });
    }
    Ok(out)
}
