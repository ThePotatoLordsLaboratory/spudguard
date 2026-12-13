//! The second line's daily check cases ([`crate::model_checks`]), asked through the reviewer's
//! own client with the request builder of a real case, inside every guard the reviewer has.
//!
//! A check call is kept apart from real reviews: it writes its place in the shared budget
//! (`live_review_calls`, with the spacing after it, as `spudd qualify-model` does) and the day
//! count `check_calls`, and its own rows ([`crate::model_checks`]); never a row of
//! `manager_reviews` or `manager_review_sent`, no case, no closing or action step, no other day
//! count, and never the reviewer's failures in a row, standing back or version 2 fallback.
use super::{Model, Reviewer};
use crate::{
    Error, Result,
    model_checks::{Asking, Came, Checks},
    review_store,
    runtime::Manager,
};
use spud_ai::{evidence_v2::EvidenceVersion, verdict_eval::ShownEvidence};
use spud_proto::{Map, Value, types::ContractVersion, types::Timestamp};
use spud_store::rusqlite::params;

/// A check call under way.
pub(super) struct CheckJob {
    asking: Asking,
    /// Its row in `live_review_calls`.
    row: i64,
    handle: std::thread::JoinHandle<(Model, Result<Map>, u64)>,
}

impl CheckJob {
    pub(super) fn running(&self) -> bool {
        !self.handle.is_finished()
    }
    pub(super) fn finished(&self) -> bool {
        self.handle.is_finished()
    }
}

impl Reviewer {
    /// Give the reviewer its daily check cases (`[review.canary]`): their tables are made now.
    pub(crate) fn set_checks(&mut self, checks: Checks, manager: &mut Manager) -> Result<()> {
        Checks::prepare(manager.queue.0.db())?;
        self.checks = Some(checks);
        Ok(())
    }

    /// Take the check cases (to give them to a reviewer that replaces this one).
    pub(crate) fn take_checks(&mut self) -> Option<Checks> {
        self.checks.take()
    }

    /// Keep why no check call could start now (nothing without `[review.canary]`).
    pub(super) fn checks_note(&mut self, manager: &mut Manager, t: f64, reason: &str) -> Result<()> {
        let Some(checks) = &mut self.checks else { return Ok(()) };
        let tx = manager.queue.0.db_mut().immediate()?;
        checks.note(&tx, t, reason)?;
        tx.commit()?;
        Ok(())
    }

    /// Whether a check case is due now and goes ahead of waiting real cases (from the hour on,
    /// taking turns).
    pub(super) fn check_first(&mut self, manager: &mut Manager, t: f64) -> Result<bool> {
        let Some(checks) = &mut self.checks else { return Ok(false) };
        if !checks.first(t) {
            return Ok(false);
        }
        Ok(checks.due(manager.queue.0.db(), t)?.is_some())
    }

    /// A real call started: the next call may be a check again. With a check case due, the day
    /// keeps that real cases came first.
    pub(super) fn checks_real_call(&mut self, manager: &mut Manager, t: f64) -> Result<()> {
        let Some(checks) = &mut self.checks else { return Ok(()) };
        checks.real_call_started();
        if checks.due(manager.queue.0.db(), t)?.is_some() {
            let tx = manager.queue.0.db_mut().immediate()?;
            checks.note(&tx, t, "real_cases_first")?;
            tx.commit()?;
        }
        Ok(())
    }

    /// Before the real cases: start a check call when one is due and goes ahead of them (from
    /// its hour on, taking turns). Returns whether a call started.
    pub(super) fn check_ahead(&mut self, manager: &mut Manager, now: Timestamp) -> bool {
        if self.checks.is_none() {
            return false;
        }
        let first = self.check_first(manager, now.as_f64());
        if !self.keep_going(first) {
            return false;
        }
        let started = self.start_check(manager, now);
        self.keep_going(started)
    }

    /// After the real cases: with no real case to ask (`nothing_to_review`), start a check call;
    /// after a real call started, the day keeps that real cases came first. Returns the pass's
    /// skip reason (none when a check call started). Without `[review.canary]`, `skip` as given.
    pub(super) fn check_after(
        &mut self,
        manager: &mut Manager,
        now: Timestamp,
        checked: bool,
        skip: Option<&'static str>,
    ) -> Option<&'static str> {
        if self.checks.is_none() || checked {
            return skip;
        }
        let t = now.as_f64();
        match skip {
            None => {
                let noted = self.checks_real_call(manager, t);
                self.keep_going(noted);
                None
            }
            Some("nothing_to_review") => {
                let started = self.start_check(manager, now);
                if self.keep_going(started) { None } else { skip }
            }
            Some(other) => {
                let noted = self.checks_note(manager, t, other);
                self.keep_going(noted);
                skip
            }
        }
    }

    /// Collect a finished check call, if there is one.
    pub(super) fn collect_check_if_done(&mut self, manager: &mut Manager, now: Timestamp) {
        if self.check_job.as_ref().is_some_and(CheckJob::finished) {
            let kept = self.collect_check(manager, now);
            self.keep_going(kept);
        }
    }

    /// A fault of the check cases never stops the reviewer: it is kept for their health
    /// (`check_cases.last_error`) and the pass goes on as without them.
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

    /// Start a check call when one is due and everything allows it: the permit read fresh (the
    /// owner's condition, whatever `quiet_only` says), verdict version 2 today, and the hour's
    /// budget and the spacing checked again where the call's place is written. The caller has
    /// checked every other guard of the line (no call running, no other line's call, no
    /// pressure, not standing back, the gate's files). Returns whether a call started.
    pub(super) fn start_check(&mut self, manager: &mut Manager, now: Timestamp) -> Result<bool> {
        let t = now.as_f64();
        let max_per_hour = self.budget.max_per_hour;
        let next_at = t + self.settings.call_seconds as f64 + f64::from(self.effective_spacing_seconds());
        let version_2 = self.version_now(t) == ContractVersion::V2 && self.evidence_now(t) == EvidenceVersion::V2;
        let Some(checks) = self.checks.as_mut() else { return Ok(false) };
        let Some(position) = checks.due(manager.queue.0.db(), t)? else { return Ok(false) };
        {
            let tx = manager.queue.0.db_mut().immediate()?;
            let refused = if version_2 {
                checks.permit(&tx, t)?
            } else {
                checks.note(&tx, t, "verdict_version_1_today")?;
                Some("verdict_version_1_today")
            };
            tx.commit()?;
            if refused.is_some() {
                return Ok(false);
            }
        }
        let Some(ShownEvidence::V2(doc)) = checks.set().cases.get(position).map(|c| &c.evidence) else {
            return Err(Error::new("check_case_unknown"));
        };
        // Exactly the request a real case's document becomes: fitted to the model's budget.
        // In the second line's instruction version (`[review] instruction_version`), as a real case.
        let fitted = spud_ai::evidence_v2::fit_version(doc, &self.guard, self.settings.instruction);
        let request = match fitted.map(crate::runtime::ReviewRequest::from_fitted) {
            Ok(request) if request.fits(&self.guard) => Ok(request),
            Ok(_) => Err("evidence_over_budget".to_owned()),
            Err(error) => Err(error.code().to_owned()),
        };
        let shape = checks.second_shape().to_owned();
        let tx = manager.queue.0.db_mut().immediate()?;
        // Checked again where the call's place is written: real reviews and
        // `spudd qualify-model` share these rows.
        let (calls, earliest) = review_store::calls(&tx, t)?;
        if calls >= max_per_hour {
            checks.note(&tx, t, "budget_used")?;
            tx.commit()?;
            return Ok(false);
        }
        if t < earliest {
            return Ok(false);
        }
        let request = match request {
            Ok(request) => request,
            // A request that cannot be built makes no call: that refusal is its answer.
            Err(code) => {
                let asking = checks.begin(&tx, position, t, next_at, false)?;
                let came = Came::Answer { code: format!("refused:{code}"), wrong: Some(format!("refused:{code}")) };
                checks.kept(&tx, &asking, &came, 0, &shape, t)?;
                tx.commit()?;
                return Ok(false);
            }
        };
        let Some(model) = self.model.take() else { return Ok(false) };
        let asking = checks.begin(&tx, position, t, next_at, true)?;
        tx.execute("INSERT INTO live_review_calls(at,next_at) VALUES(?1,?2)", params![t, next_at])?;
        let row = tx.last_insert_rowid();
        review_store::bump(&tx, review_store::day_of(t), "check_calls", 1)?;
        if let Err(error) = tx.commit() {
            self.model = Some(model);
            return Err(error.into());
        }
        // The detection annotation is never shown to the model; a check case has none.
        let detection = Value::Object(crate::object([("status", "unavailable".into()), ("reason", "check_case".into())]));
        let spawned = std::thread::Builder::new().name("spudd-check".into()).spawn(move || {
            let mut model = model;
            let mut provenance = Map::new();
            let began = std::time::Instant::now();
            let outcome = request.ask(model.as_mut(), detection, &mut provenance);
            let millis = u64::try_from(began.elapsed().as_millis()).unwrap_or(u64::MAX);
            (model, outcome, millis)
        });
        match spawned {
            Ok(handle) => {
                self.check_job = Some(CheckJob { asking, row, handle });
                Ok(true)
            }
            Err(_) => {
                // The model went with the closure that never ran: the reviewer cannot work.
                self.mode = super::Mode::Fault("review_thread");
                Err(Error::new("review_thread"))
            }
        }
    }

    /// Collect a check call: judge it and keep it, and set the spacing after it in the shared
    /// rows (at least a minute after a busy or rate-limited reply, as for a real review).
    pub(super) fn collect_check(&mut self, manager: &mut Manager, now: Timestamp) -> Result<()> {
        let Some(job) = self.check_job.take() else { return Ok(()) };
        let t = now.as_f64();
        let (outcome, millis) = match job.handle.join() {
            Ok((model, outcome, millis)) => {
                self.model = Some(model);
                (outcome, millis)
            }
            Err(_) => {
                self.mode = super::Mode::Fault("review_worker_lost");
                (Err(Error::new("live_review_worker")), 0)
            }
        };
        let Some(checks) = &mut self.checks else { return Ok(()) };
        let case = checks.set().cases.get(job.asking.position).ok_or(Error::new("check_case_unknown"))?;
        let took_all = self.time_limit_ms.is_some_and(|limit| millis.saturating_add(100) >= limit);
        let came = crate::model_checks::judge_second(case, &outcome, took_all);
        let busy = matches!(&came, Came::TurnedAway(code) if code == "inference_busy" || code == "inference_rate_limited");
        let spacing = if busy { self.budget.effective_spacing_seconds().max(60) } else { self.budget.effective_spacing_seconds() };
        let shape = checks.second_shape().to_owned();
        let tx = manager.queue.0.db_mut().immediate()?;
        tx.execute("UPDATE live_review_calls SET next_at=?1 WHERE rowid=?2", params![t + f64::from(spacing), job.row])?;
        checks.kept(&tx, &job.asking, &came, millis, &shape, t)?;
        tx.commit()?;
        Ok(())
    }

    /// The `check_cases` member of `review` in health (only with `[review.canary]`).
    pub(super) fn checks_health(&self, manager: &Manager, t: f64) -> Option<serde_json::Value> {
        let checks = self.checks.as_ref()?;
        Some(checks.health(manager.queue.0.db(), t, self.check_job.as_ref().is_some_and(CheckJob::running)))
    }
}
