//! The front line's daily check cases ([`crate::model_checks`]), asked through line 1's own gate
//! with the state of a real case, inside every guard line 1 has.
//!
//! A check call is kept apart from real cases: it writes its place in line 1's hourly budget
//! (`manager_front_calls`) and the day count `check_calls`, and its own rows
//! ([`crate::model_checks`]); never a row of `manager_front_answers`, `manager_front_waiting` or
//! `manager_front_sent`, no other day count, and never line 1's failures in a row or standing
//! back.
use super::{FrontLine, Outcome};
use crate::{
    Error, Result,
    front_store,
    model_checks::{Asking, Checks},
    runtime::Manager,
};
use spud_ai::verdict_eval::ShownEvidence;
use spud_proto::types::Timestamp;

/// A check call under way.
pub(super) struct CheckJob {
    asking: Asking,
    handle: std::thread::JoinHandle<Outcome>,
}

impl CheckJob {
    pub(super) fn running(&self) -> bool {
        !self.handle.is_finished()
    }
}

impl FrontLine {
    /// Give line 1 its daily check cases (`[review.front.canary]`): their tables are made now.
    pub(crate) fn set_checks(&mut self, checks: Checks, manager: &mut Manager) -> Result<()> {
        Checks::prepare(manager.queue.0.db())?;
        self.checks = Some(checks);
        Ok(())
    }

    /// Take the check cases (to give them to a line 1 that replaces this one).
    pub(crate) fn take_checks(&mut self) -> Option<Checks> {
        self.checks.take()
    }

    /// A fault of the check cases never stops line 1: it is kept for their health and the pass
    /// goes on as without them.
    pub(super) fn keep_going<T: Default>(&mut self, result: Result<T>) -> T {
        match result {
            Ok(value) => value,
            Err(error) => {
                if let Some(checks) = &mut self.checks {
                    checks.failed(error.code());
                }
                T::default()
            }
        }
    }

    /// Keep why no check call could start now (nothing without `[review.front.canary]`).
    pub(super) fn checks_note(&mut self, manager: &mut Manager, t: f64, reason: &str) {
        let Some(checks) = &mut self.checks else { return };
        let noted = (|| -> Result<()> {
            let tx = manager.queue.0.db_mut().immediate()?;
            checks.note(&tx, t, reason)?;
            tx.commit()?;
            Ok(())
        })();
        self.keep_going(noted);
    }

    /// Collect a finished check call, if there is one.
    pub(super) fn collect_check_if_done(&mut self, manager: &mut Manager, t: f64) {
        if self.check_job.as_ref().is_some_and(|j| !j.running()) {
            let kept = self.collect_check(manager, t);
            self.keep_going(kept);
        }
    }

    /// Before the real cases: start a check call when one is due and goes ahead of them (from
    /// its hour on, taking turns). Returns whether a call started.
    pub(super) fn check_ahead(&mut self, manager: &mut Manager, now: Timestamp) -> bool {
        let t = now.as_f64();
        let Some(checks) = &mut self.checks else { return false };
        if !checks.first(t) {
            return false;
        }
        let due = checks.due(manager.queue.0.db(), t);
        if self.keep_going(due).is_none() {
            return false;
        }
        let started = self.start_check(manager, now);
        self.keep_going(started)
    }

    /// After the real cases: with no real call started, start a check call; after a real call
    /// started, the day keeps that real cases came first.
    pub(super) fn check_after(&mut self, manager: &mut Manager, now: Timestamp) {
        let t = now.as_f64();
        let Some(checks) = &mut self.checks else { return };
        if self.job.is_some() {
            checks.real_call_started();
            let due = checks.due(manager.queue.0.db(), t);
            if self.keep_going(due).is_some() {
                self.checks_note(manager, t, "real_cases_first");
            }
            return;
        }
        let started = self.start_check(manager, now);
        self.keep_going(started);
    }

    /// Start a check call when one is due and everything allows it: the permit read fresh (the
    /// owner's condition, whatever `quiet_only` says) and the hour's budget checked again where
    /// the call's place is written. The caller has checked every other guard of line 1 (no call
    /// running, no other line's call, no pressure, not standing back, the gate's files).
    fn start_check(&mut self, manager: &mut Manager, now: Timestamp) -> Result<bool> {
        let t = now.as_f64();
        let budget = self.budget_per_hour;
        let retry_at = t + self.time_limit_ms as f64 / 1000.0 + super::RETRY_SECONDS;
        let Some(checks) = self.checks.as_mut() else { return Ok(false) };
        let Some(position) = checks.due(manager.queue.0.db(), t)? else { return Ok(false) };
        let tx = manager.queue.0.db_mut().immediate()?;
        if checks.permit(&tx, t)?.is_some() {
            tx.commit()?;
            return Ok(false);
        }
        // Checked again where the call's place is written.
        if front_store::calls_last_hour(&tx, t)? >= budget {
            checks.note(&tx, t, "budget_used")?;
            tx.commit()?;
            return Ok(false);
        }
        let Some(ShownEvidence::V2(doc)) = checks.set().cases.get(position).map(|c| c.evidence.clone()) else {
            return Err(Error::new("check_case_unknown"));
        };
        let Some(gate) = self.gate.take() else { return Ok(false) };
        let asking = match checks.begin(&tx, position, t, retry_at, true) {
            Ok(asking) => asking,
            Err(error) => {
                self.gate = Some(gate);
                return Err(error);
            }
        };
        let counted = front_store::count_call(&tx, t).and_then(|()| front_store::bump(&tx, front_store::day_of(t), "check_calls", 1));
        if let Err(error) = counted.and_then(|()| Ok(tx.commit()?)) {
            self.gate = Some(gate);
            return Err(error);
        }
        let thresholds = self.thresholds.clone();
        let attested = self.attest_serving;
        let deadline_ms = self.time_limit_ms;
        let spawned = std::thread::Builder::new().name("spudd-front-check".into()).spawn(move || {
            super::screen_call(gate, &doc, &thresholds, attested, deadline_ms)
        });
        match spawned {
            Ok(handle) => {
                self.check_job = Some(CheckJob { asking, handle });
                Ok(true)
            }
            Err(_) => {
                self.fault = Some("front_worker_lost");
                crate::closing::set_front_candidates(manager.closing_slot(), false);
                Err(Error::new("front_worker_lost"))
            }
        }
    }

    /// Collect a check call: judge it with the library's clearing rule and keep it.
    pub(super) fn collect_check(&mut self, manager: &mut Manager, t: f64) -> Result<()> {
        let Some(job) = self.check_job.take() else { return Ok(()) };
        let (outcome, millis) = match job.handle.join() {
            Ok((gate, outcome, millis)) => {
                self.gate = Some(gate);
                (outcome, millis)
            }
            Err(_) => {
                self.fault = Some("front_worker_lost");
                crate::closing::set_front_candidates(manager.closing_slot(), false);
                return Ok(());
            }
        };
        let took_all = millis.saturating_add(100) >= self.time_limit_ms;
        let model = self.model_name.clone().unwrap_or_default();
        let Some(checks) = self.checks.as_mut() else { return Ok(()) };
        let case = checks.set().cases.get(job.asking.position).ok_or(Error::new("check_case_unknown"))?;
        let came = match &outcome {
            Ok((answer, clearing, _)) => crate::model_checks::judge_front(case, Some((answer, *clearing)), None, self.attest_serving),
            Err(error) => {
                let code = super::refused_code(error.code(), took_all);
                crate::model_checks::judge_front(case, None, Some(code), self.attest_serving)
            }
        };
        let shape = crate::model_checks::front_shape(checks.set(), &model, self.attest_serving);
        let tx = manager.queue.0.db_mut().immediate()?;
        checks.kept(&tx, &job.asking, &came, millis, &shape, t)?;
        tx.commit()?;
        Ok(())
    }

    /// The `check_cases` member of `review_front` in health (only with `[review.front.canary]`).
    pub(super) fn checks_health(&self, manager: &Manager, t: f64) -> Option<serde_json::Value> {
        let checks = self.checks.as_ref()?;
        Some(checks.health(manager.queue.0.db(), t, self.check_job.as_ref().is_some_and(CheckJob::running)))
    }
}
