//! One additional, budgeted advice call. Its only write is local stage state on the
//! exact front-answer row. Ordinary verdicts, proposals and action rounds never enter here.
use super::{Budget, ReviewConfig};
use crate::{Error, Result, runtime::Manager};
use serde_json::{Value, json};
use spud_ai::{
    case_review::{BOOK, Decision, Request},
    evidence_v2::EvidenceV2,
    inference::ssh_process::{GateConnection, ProcessSsh},
    profiles::{Config, Profile, Role, Transport},
};
use spud_store::rusqlite::{Connection, OptionalExtension, params};
use std::thread::JoinHandle;

// The forced command can refuse admission before a model produces a reply.
struct RefusalAware<T>(T);
impl<T: spud_ai::inference::transport::InferenceTransport> spud_ai::inference::transport::InferenceTransport
    for RefusalAware<T>
{
    fn exchange(&mut self, request: &[u8]) -> spud_ai::error::AiResult<Vec<u8>> {
        #[derive(serde::Deserialize)]
        struct Refusal {
            status: String,
            reason: String,
        }
        let bytes = self.0.exchange(request)?;
        if let Ok(r) = serde_json::from_slice::<Refusal>(&bytes)
            && r.status == "unavailable"
        {
            let code = match r.reason.as_str() {
                "busy" => "inference_busy",
                "rate_limit" | "admission_limit" => "inference_rate_limited",
                "backend_unavailable" => "inference_unavailable",
                "inference_deadline" => "inference_deadline",
                _ => "case_review_gate_refused",
            };
            return Err(spud_ai::error::AiError::rejected(code));
        }
        Ok(bytes)
    }
}

pub(super) struct Client {
    profile: Profile,
    hash: String,
    gate: GateConnection,
    seconds: u64,
    screen: Profile,
}

impl Client {
    pub(super) fn open(config: &ReviewConfig, expected: Option<&str>, seconds: u64) -> Result<Self> {
        let models = Config::load(&config.models)?;
        let ids = models.fallback.get(&Role::Investigate).map(Vec::as_slice).unwrap_or_default();
        let [id] = ids else { return Err(Error::new("case_review_needs_one_profile")) };
        let profile = models.profile(id).ok_or(Error::new("case_review_needs_one_profile"))?;
        let hash = profile.hash()?;
        if expected != Some(&hash)
            || profile.transport != Transport::SshGate
            || !profile.revision.as_ref().is_some_and(|r| !r.weights_catalog && !r.serving_catalog)
        {
            return Err(Error::new("case_review_needs_pinned_ssh_model"));
        }
        let screen = crate::live_front::screen_profile(&models)?;
        check_screen(&screen, profile)?;
        let gate = GateConnection::load(config.ssh_gate.as_deref().ok_or(Error::new("case_review_needs_ssh"))?)?;
        Ok(Self { profile: (*profile).clone(), hash, gate, screen, seconds: seconds.min(profile.timeout_seconds) })
    }

    pub(super) fn start(&self, manager: &mut Manager, now: f64, budget: Budget) -> Result<Option<Job>> {
        let tx = manager.queue.0.db_mut().immediate()?;
        let (calls, next) = crate::review_store::calls(&tx, now)?;
        if calls >= budget.max_per_hour || now < next {
            return Ok(None);
        }
        let next_case: Option<String> = tx
            .query_row(
                &format!(
                    "SELECT a.case_id FROM manager_playbook_inputs s
            JOIN manager_front_answers a ON a.case_id=s.case_id AND a.fingerprint=s.fingerprint
            WHERE (a.playbook_state IS NULL OR a.playbook_state='retry') AND {CURRENT}
            ORDER BY max(s.severity, CASE WHEN coalesce(a.d_suspicious,0.0)>=0.50 THEN 2 WHEN coalesce(a.d_suspicious,0.0)>=0.25 THEN 1 ELSE 0 END) DESC,
            coalesce(a.d_suspicious,0.0) DESC, s.rowid LIMIT 1"
                ),
                [],
                |r| r.get(0),
            )
            .optional()?;
        let Some(case) = next_case else { return Ok(None) };
        let reserved = reserve(&tx, &case, &self.profile, &self.screen);
        let (binding, request) = match reserved {
            Ok(Some(pair)) => pair,
            Err(e) if matches!(e.code(), "database_busy" | "store_disk_full" | "manager_store_failure") => {
                return Err(e);
            }
            other => {
                let reason = other.err().unwrap_or(Error::new("case_review_parent_invalid"));
                tx.execute(
                    "UPDATE manager_front_answers SET playbook_state=?2 WHERE case_id=?1 AND fingerprint=
                    (SELECT fingerprint FROM manager_playbook_inputs WHERE case_id=?1) AND (playbook_state IS NULL OR playbook_state='retry')",
                    params![case, reason.code()],
                )?;
                tx.execute("DELETE FROM manager_playbook_inputs WHERE case_id=?1", [case])?;
                tx.commit()?;
                return Err(reason);
            }
        };
        tx.execute(
            "INSERT INTO live_review_calls(at,next_at) VALUES(?1,?2)",
            params![now, now + self.seconds as f64 + f64::from(budget.effective_spacing_seconds())],
        )?;
        tx.commit()?;
        let gate = self.gate.clone();
        let profile = self.profile.clone();
        let seconds = self.seconds;
        let handle = std::thread::Builder::new().name("spudd-case-review".into()).spawn(move || -> Result<Decision> {
            crate::model_permit::GateFiles::of(&gate).check().map_err(Error::new)?;
            let mut limits = profile.clone();
            limits.timeout_seconds = seconds;
            limits.connect_timeout_seconds = limits.connect_timeout_seconds.min(seconds);
            let mut transport = RefusalAware(ProcessSsh::new(gate, &limits)?);
            Ok(request.ask(&mut transport, &profile)?)
        });
        let (handle, result) = match handle {
            Ok(h) => (Some(h), None),
            Err(_) => (None, Some(Err(Error::new("case_review_spawn_failed")))),
        };
        Ok(Some(Job {
            binding,
            profile: self.profile.clone(),
            hash: self.hash.clone(),
            asked_at: now,
            completed_at: None,
            handle,
            result,
        }))
    }
}

// Only a newly captured forward can enqueue a document. Exclude obsolete revisions,
// unresolved front work, and sample/fallback reviews of this screening result.
fn check_screen(screen: &Profile, second: &Profile) -> Result<()> {
    let Some(pin) = &screen.revision else {
        return Err(Error::new("case_review_screen_unpinned"));
    };
    if pin.weights_catalog || pin.serving_catalog || screen.transport != Transport::SshGate {
        return Err(Error::new("case_review_screen_unpinned"));
    }
    if screen.id == second.id || second.revision.as_ref().is_none_or(|r| pin.weights_sha256 == r.weights_sha256) {
        return Err(Error::new("case_review_needs_second_model"));
    }
    Ok(())
}

const CURRENT: &str = "NOT EXISTS(SELECT 1 FROM manager_front_answers newer WHERE newer.case_id=a.case_id
 AND newer.rowid>a.rowid AND newer.fingerprint<>'' AND newer.fingerprint<>a.fingerprint)
 AND NOT EXISTS(SELECT 1 FROM manager_front_waiting WHERE case_id=a.case_id)
 AND NOT EXISTS(SELECT 1 FROM manager_review_advice WHERE case_id=a.case_id AND via IN ('front_not_answered','check_sample'))
 AND NOT EXISTS(SELECT 1 FROM manager_reviews WHERE case_id=a.case_id AND asked_at>=a.decided_at
 AND via IN ('front_not_answered','check_sample'))";

pub(super) fn counts(db: &Connection) -> Result<std::collections::BTreeMap<String, i64>> {
    let mut statement=db.prepare("SELECT CASE
        WHEN playbook_state='answered' THEN json_extract(playbook_receipt,'$.outcome')
        WHEN playbook_state IS NOT NULL THEN playbook_state
        WHEN EXISTS(SELECT 1 FROM manager_playbook_inputs s WHERE s.case_id=a.case_id AND s.fingerprint=a.fingerprint) THEN 'queued'
        ELSE 'not_queued' END AS state,count(*) FROM manager_front_answers a WHERE a.outcome='passed_on' AND case_receipt IS NOT NULL GROUP BY state")?;
    let rows = statement.query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?;
    Ok(rows.collect::<spud_store::rusqlite::Result<_>>()?)
}

struct Binding {
    case: String,
    revision: String,
    forward: String,
    parent: String,
    opaque_case: String,
    request_sha256: String,
    attempt: i64,
}

fn reserve(db: &Connection, case: &str, profile: &Profile, screen: &Profile) -> Result<Option<(Binding, Request)>> {
    let sql = format!(
        "SELECT a.case_receipt,s.document FROM manager_front_answers a
        JOIN manager_playbook_inputs s ON s.case_id=a.case_id AND s.fingerprint=a.fingerprint
        WHERE a.case_id=?1 AND a.outcome='passed_on' AND a.case_receipt IS NOT NULL
        AND (a.playbook_state IS NULL OR a.playbook_state='retry') AND {CURRENT}"
    );
    let row: Option<(String, String)> = db.query_row(&sql, [case], |r| Ok((r.get(0)?, r.get(1)?))).optional()?;
    let Some((forward, document)) = row else { return Ok(None) };
    let doc = EvidenceV2::from_slice(document.as_bytes())?;
    let first: Value = serde_json::from_str(&forward).map_err(|_| Error::new("invalid_forward_receipt"))?;
    let Some(projected) = crate::live_front::receipt::projection(&doc, case) else { return Ok(None) };
    // `.get` on a missing key or a non-object receipt is `None`: such a receipt is passed over.
    let text = |key: &str| first.get(key).and_then(Value::as_str);
    if first.get("case") != Some(&projected)
        || first.get("schema").and_then(Value::as_i64) != Some(1)
        || text("line") != Some("line1")
        || text("outcome") != Some("forward")
        || text("source") != Some("pinned_ssh_gate")
        || text("model") != Some(screen.id.as_str())
        || text("profile_sha256") != Some(screen.hash()?.as_str())
    {
        return Ok(None);
    }
    let missing = || Error::new("invalid_forward_receipt");
    let opaque_case = projected.get("case_id").and_then(Value::as_str).ok_or_else(missing)?;
    let parent = text("id").ok_or_else(missing)?;
    let seed =
        projected.get("evidence").and_then(Value::as_object).and_then(|map| map.keys().next()).ok_or_else(missing)?;
    let request = Request::new(profile, &doc, opaque_case, parent, seed)?;
    let claimed = db.execute(
        "UPDATE manager_front_answers SET playbook_state='asked' WHERE case_id=?1 AND fingerprint=?2
        AND case_receipt=?3 AND (playbook_state IS NULL OR playbook_state='retry')",
        params![case, doc.fingerprint(), forward],
    )?;
    if claimed == 0 {
        return Ok(None);
    }
    let attempt = db.query_row(
        "UPDATE manager_playbook_inputs SET attempts=attempts+1 WHERE case_id=?1 AND fingerprint=?2
        RETURNING attempts",
        params![case, doc.fingerprint()],
        |r| r.get(0),
    )?;
    let binding = Binding {
        case: case.into(),
        revision: doc.fingerprint().into(),
        forward,
        parent: parent.into(),
        opaque_case: opaque_case.into(),
        request_sha256: request.digest(),
        attempt,
    };
    Ok(Some((binding, request)))
}

/// A line 2 receipt's id: the first 32 characters of its SHA-256 hex digest; `None` (never a
/// panic) for a digest that is shorter or not hex.
fn receipt_id(digest: &str) -> Option<&str> {
    digest.get(..32).filter(|id| id.bytes().all(|b| b.is_ascii_hexdigit()))
}

impl Binding {
    fn finish(
        &self,
        db: &Connection,
        profile: &Profile,
        hash: &str,
        decision: Result<&Decision>,
    ) -> Result<Option<&'static str>> {
        let (state, body, fault) = match decision {
            Ok(d) => {
                let mut receipt = json!({"schema":1,"case_id":self.opaque_case,"revision":self.revision,"parent":self.parent,
                    "line":"line2","playbook":BOOK,"outcome":d.outcome,"cites":d.cites,"reason_code":d.reason_code,
                    "model":profile.id,"profile_sha256":hash,"served_revision":profile.revision,
                    "source":"pinned_ssh_gate","request_sha256":self.request_sha256,"qualification":"pending"});
                let digest = spud_proto::digest::sha256_hex(receipt.to_string().as_bytes());
                match (receipt_id(digest.as_str()), receipt.as_object_mut()) {
                    (Some(id), Some(map)) => {
                        map.insert("id".into(), id.into());
                        let body = receipt.to_string();
                        if body.len() > crate::live_front::receipt::MAX_RECEIPT_BYTES {
                            ("receipt_over_limit", None, Some("receipt_over_limit"))
                        } else {
                            ("answered", Some(body), None)
                        }
                    }
                    // Unreachable with a SHA-256 hex digest and the object literal above; ends the
                    // attempt with a fault instead of a panic or a receipt without its id.
                    _ => ("receipt_id_invalid", None, Some("receipt_id_invalid")),
                }
            }
            Err(e) => {
                let transient = matches!(
                    e.code(),
                    "inference_busy"
                        | "inference_rate_limited"
                        | "inference_deadline"
                        | "inference_transport_failed"
                        | "inference_unavailable"
                        | "case_review_spawn_failed"
                        | "case_review_worker_lost"
                );
                let state = if transient && self.attempt < crate::live_front::receipt::MAX_ATTEMPTS {
                    "retry"
                } else if transient {
                    "exhausted"
                } else {
                    e.code()
                };
                (state, None, Some(e.code()))
            }
        };
        let sql = format!(
            "UPDATE manager_front_answers AS a SET playbook_state=?4,playbook_receipt=?5
            WHERE case_id=?1 AND fingerprint=?2 AND case_receipt=?3 AND playbook_state='asked'
            AND EXISTS(SELECT 1 FROM manager_playbook_inputs WHERE case_id=?1 AND fingerprint=?2 AND attempts=?6) AND {CURRENT}"
        );
        let count = db.execute(&sql, params![self.case, self.revision, self.forward, state, body, self.attempt])?;
        if count == 0 {
            db.execute(
                "UPDATE manager_front_answers SET playbook_state=CASE WHEN EXISTS(
                SELECT 1 FROM manager_front_waiting WHERE case_id=?1) THEN 'waiting_revision' ELSE 'superseded' END WHERE case_id=?1 AND fingerprint=?2
                AND case_receipt=?3 AND playbook_state='asked'
                AND EXISTS(SELECT 1 FROM manager_playbook_inputs WHERE case_id=?1 AND fingerprint=?2 AND attempts=?4)",
                params![self.case, self.revision, self.forward, self.attempt],
            )?;
        }
        if state != "retry" || count == 0 {
            db.execute("DELETE FROM manager_playbook_inputs WHERE case_id=?1 AND fingerprint=?2 AND attempts=?3 AND NOT EXISTS
                (SELECT 1 FROM manager_front_answers WHERE case_id=?1 AND fingerprint=?2 AND playbook_state IN ('asked','retry','waiting_revision'))",
                params![self.case,self.revision,self.attempt])?;
        }
        Ok(fault)
    }
}

pub(super) struct Job {
    binding: Binding,
    profile: Profile,
    hash: String,
    asked_at: f64,
    completed_at: Option<f64>,
    handle: Option<JoinHandle<Result<Decision>>>,
    result: Option<Result<Decision>>,
}

impl Job {
    pub(super) fn finished(&self) -> bool {
        self.handle.as_ref().is_none_or(|h| h.is_finished())
    }

    pub(super) fn collect(
        &mut self,
        db: &mut Connection,
        now: f64,
        spacing: u32,
        failures: u32,
        until: f64,
    ) -> Result<(Option<&'static str>, u32, f64)> {
        if let Some(handle) = self.handle.take() {
            self.result = Some(handle.join().unwrap_or_else(|_| Err(Error::new("case_review_worker_lost"))));
        }
        let now = *self.completed_at.get_or_insert(now);
        let decision = self
            .result
            .as_ref()
            .ok_or(Error::new("case_review_worker_lost"))?
            .as_ref()
            .map_err(|e| Error::new(e.code()));
        let tx = db.transaction_with_behavior(spud_store::rusqlite::TransactionBehavior::Immediate)?;
        let fault = self.binding.finish(&tx, &self.profile, &self.hash, decision)?;
        let consecutive = if fault.is_some() { failures.saturating_add(1) } else { 0 };
        let until =
            if consecutive >= super::FAILURES_BEFORE_STANDING_BACK { now + super::STAND_BACK_SECONDS } else { until };
        let spacing =
            if matches!(fault, Some("inference_busy" | "inference_rate_limited")) { spacing.max(60) } else { spacing };
        tx.execute(
            "UPDATE live_review_calls SET next_at=?1 WHERE at=?2",
            params![now + f64::from(spacing), self.asked_at],
        )?;
        crate::review_store::set_failures(&tx, consecutive, until)?;
        tx.commit()?;
        Ok((fault, consecutive, until))
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use crate::{front_store, review_store};
    use spud_ai::{error::AiResult, inference::transport::InferenceTransport, profiles::ModelRevision};

    /// A field of a JSON object the fixture has.
    fn field<'a>(value: &'a Value, key: &str) -> &'a Value {
        value.get(key).unwrap()
    }

    /// Sets a field of a JSON object.
    fn set(value: &mut Value, key: &str, to: impl Into<Value>) {
        value.as_object_mut().unwrap().insert(key.into(), to.into());
    }

    struct FakeGate<'a> {
        profile: &'a Profile,
        response: &'a str,
    }
    impl InferenceTransport for FakeGate<'_> {
        fn exchange(&mut self, bytes: &[u8]) -> AiResult<Vec<u8>> {
            let req: Value = serde_json::from_slice(bytes).unwrap();
            let doc = EvidenceV2::from_slice(field(&req, "evidence").to_string().as_bytes()).unwrap();
            assert_eq!(field(&req, "revision"), doc.fingerprint());
            assert_eq!(field(&req, "form"), BOOK);
            let pin = self.profile.revision.as_ref().unwrap();
            let mut reply = json!({
                "form":BOOK, "model":self.profile.id,"request_sha256":spud_proto::digest::sha256_hex(bytes),
                "weights_sha256":pin.weights_sha256,"serving_bundle_sha256":pin.serving_bundle_sha256,
                "decision":{"outcome":"escalate","cites":[field(&req, "seed_citation")],"reason_code":"corroborated_anomaly"}
            });
            match self.response {
                "retain" | "pending" => {
                    let reason = if self.response == "pending" { "missing_source" } else { "routine_explained" };
                    set(&mut reply, "decision", json!({"outcome":self.response,"cites":[],"reason_code":reason}));
                }
                "stale" => set(&mut reply, "request_sha256", "bad"),
                "wrong_bundle" => set(&mut reply, "serving_bundle_sha256", "wrong"),
                "wrong_service_model" => set(&mut reply, "model", "unbound"),
                "wrong_weights" => set(&mut reply, "weights_sha256", "bad"),
                "bad_cite" => set(reply.get_mut("decision").unwrap(), "cites", json!(["bad"])),
                "single_source" => set(reply.get_mut("decision").unwrap(), "reason_code", "unresolved_observation"),
                "busy" => reply = json!({"status":"unavailable","reason":"busy"}),
                "ordinary" => reply = json!({"disposition":"suspicious"}),
                "escalate" => {}
                _ => unreachable!(),
            }
            Ok(reply.to_string().into_bytes())
        }
    }

    #[test]
    fn receipt_id_is_the_digest_prefix_and_never_panics_on_a_short_or_odd_digest() {
        let digest = spud_proto::digest::sha256_hex(b"receipt");
        let id = receipt_id(digest.as_str()).unwrap();
        assert_eq!(id.len(), 32);
        assert!(digest.as_str().starts_with(id));
        let straddle = format!("{}\u{e9}{}", "a".repeat(31), "b".repeat(40));
        let odd: [&str; 6] = ["", "abc", &"a".repeat(31), &"g".repeat(64), &straddle, &"\u{e9}".repeat(32)];
        for odd in odd {
            assert_eq!(receipt_id(odd), None, "{odd}");
        }
        assert_eq!(receipt_id(&"A".repeat(32)), Some("A".repeat(32).as_str()));
    }

    #[test]
    fn case_playbook_requires_forward_and_pinned_reply_on_the_current_revision() {
        let mut db = Connection::open_in_memory().unwrap();
        front_store::prepare(&db).unwrap();
        crate::live_front::receipt::prepare(&db).unwrap();
        crate::live_front::receipt::prepare_playbook(&db).unwrap();
        review_store::prepare(&db).unwrap();
        review_store::prepare_advice(&db).unwrap();
        let mut profile = Config::parse(spud_ai::profiles::DEFAULTS).unwrap().profiles.remove(1);
        profile.revision = Some(ModelRevision {
            weights_sha256: spud_proto::digest::sha256_hex(b"model"),
            serving_bundle_sha256: spud_proto::digest::sha256_hex(b"server"),
            weights_catalog: false,
            serving_catalog: false,
        });
        let mut screen = Config::parse(spud_ai::profiles::DEFAULTS).unwrap().profiles.remove(0);
        screen.revision = profile.revision.clone();
        assert!(check_screen(&screen, &profile).is_err());
        screen.revision.as_mut().unwrap().weights_sha256 = spud_proto::digest::sha256_hex(b"screen");
        check_screen(&screen, &profile).unwrap();
        let fixtures: Value =
            serde_json::from_str(include_str!("../../../spud-ai/tests/fixtures/verdict-ev2-qualify.json")).unwrap();
        let text = fixtures.pointer("/cases/0/evidence").unwrap().to_string();
        let doc = EvidenceV2::from_slice(text.as_bytes()).unwrap();
        let case = doc.seed_id();
        db.execute(
            "INSERT INTO manager_review_advice(case_id,source,agent,level,at,observed,opened,offered,body,facts,via)
            VALUES(?1,'queue',0,1,0,0,0,0,'{}','{}','passed_on')",
            [case],
        )
        .unwrap();
        assert!(reserve(&db, case, &profile, &screen).unwrap().is_none());
        let row = front_store::Row {
            case_id: case,
            fingerprint: doc.fingerprint(),
            outcome: "passed_on",
            code: "passed_on:severity",
            ..Default::default()
        };
        front_store::record(&db, &row, 1.0).unwrap();

        let forward = json!({"schema":1,"id":"a".repeat(32),"line":"line1","outcome":"forward","model":screen.id,"profile_sha256":screen.hash().unwrap(),
            "case":crate::live_front::receipt::projection(&doc,case),"source":"pinned_ssh_gate"});
        db.execute("UPDATE manager_front_answers SET case_receipt=?1 WHERE case_id=?2", params![forward.to_string(), case]).unwrap();
        crate::live_front::receipt::offer_playbook(&db, &row, &text).unwrap();
        // Older managers attached some would-clears. Their claims survive and do not count as playbook work.
        let old_clear = front_store::Row {
            case_id: "historical-clear", outcome: "would_clear", code: "cleared", ..row.clone()
        };
        front_store::record(&db, &old_clear, 1.0).unwrap();
        db.execute(
            "UPDATE manager_front_answers SET case_receipt=?1 WHERE case_id='historical-clear'",
            [json!({"outcome":"would_clear"}).to_string()],
        ).unwrap();
        assert_eq!(counts(&db).unwrap(), [("queued".to_owned(), 1)].into());
        for via in ["check_sample", "front_not_answered"] {
            db.execute("UPDATE manager_review_advice SET via=?1", [via]).unwrap();
            assert!(reserve(&db, case, &profile, &screen).unwrap().is_none());
        }
        db.execute("UPDATE manager_review_advice SET via='passed_on'", []).unwrap();
        // Neither an absent pin nor the hash of another configured screen can bind this forward.
        let mut wrong = screen.clone();
        wrong.timeout_seconds += 1;
        assert!(reserve(&db, case, &profile, &wrong).unwrap().is_none());
        db.execute("UPDATE manager_front_answers SET case_receipt=json_remove(case_receipt,'$.profile_sha256') WHERE case_id=?1", [case])
            .unwrap();
        assert!(reserve(&db, case, &profile, &screen).unwrap().is_none());
        db.execute("UPDATE manager_front_answers SET case_receipt=?1 WHERE case_id=?2", params![forward.to_string(), case]).unwrap();
        // An unasked row without a known revision supplies no new fingerprint.
        front_store::record(&db, &front_store::Row { fingerprint: "", outcome: "not_asked", ..row.clone() }, 2.0)
            .unwrap();
        assert!(reserve(&db, case, &profile, &screen).unwrap().is_none());
        crate::live_front::receipt::observe_revision(&db, case, doc.fingerprint()).unwrap();
        let mut catalog = screen.clone();
        catalog.revision.as_mut().unwrap().weights_catalog = true;
        assert!(check_screen(&catalog, &profile).is_err());
        catalog.revision = None;
        assert!(check_screen(&catalog, &profile).is_err());

        // Negative controls: a stored forward receipt of another shape or type is passed over, or
        // refused as invalid when only its id is unusable, and never claimed or panicked on.
        let before = counts(&db).unwrap();
        let set_forward = |receipt: &str| {
            db.execute("UPDATE manager_front_answers SET case_receipt=?1 WHERE case_id=?2", params![receipt, case])
                .unwrap();
        };
        let mut wrong_types = Vec::new();
        for (key, value) in [("schema", json!("1")), ("line", json!(1)), ("case", Value::Null), ("model", json!([]))] {
            let mut bad = forward.clone();
            bad.as_object_mut().unwrap().insert(key.into(), value);
            wrong_types.push(bad.to_string());
        }
        for receipt in ["[]", "null", "\"forward\"", "7", "{}", "[{\"schema\":1}]"]
            .into_iter()
            .map(str::to_owned)
            .chain(wrong_types)
        {
            set_forward(&receipt);
            assert!(reserve(&db, case, &profile, &screen).unwrap().is_none(), "{receipt}");
        }
        for id in [None, Some(json!(7))] {
            let mut bad = forward.clone();
            let map = bad.as_object_mut().unwrap();
            match id {
                Some(value) => map.insert("id".into(), value),
                None => map.remove("id"),
            };
            set_forward(&bad.to_string());
            assert_eq!(reserve(&db, case, &profile, &screen).err().map(|e| e.code()), Some("invalid_forward_receipt"));
        }
        set_forward("not json");
        assert_eq!(reserve(&db, case, &profile, &screen).err().map(|e| e.code()), Some("invalid_forward_receipt"));
        assert_eq!(counts(&db).unwrap(), before);
        set_forward(&forward.to_string());

        let (retry, _) = reserve(&db, case, &profile, &screen).unwrap().unwrap();
        db.execute("INSERT INTO live_review_calls VALUES(10,350)", []).unwrap();
        let mut job = Job {
            binding: retry,
            profile: profile.clone(),
            hash: profile.hash().unwrap(),
            asked_at: 10.0,
            completed_at: None,
            handle: None,
            result: Some(Err(Error::new("inference_busy"))),
        };
        // A store error preserves the finished result until its whole transaction can commit.
        db.execute_batch(
            "CREATE TEMP TRIGGER fail_set BEFORE UPDATE ON live_review_calls BEGIN SELECT raise(abort,'fixture'); END",
        )
        .unwrap();
        assert!(job.collect(&mut db, 12.0, 30, 4, 0.0).is_err());
        assert_eq!(counts(&db).unwrap().get("asked"), Some(&1));
        db.execute_batch("DROP TRIGGER fail_set").unwrap();
        assert_eq!(job.collect(&mut db, 19.0, 30, 4, 0.0).unwrap(), (Some("inference_busy"), 5, 912.0));
        assert_eq!(review_store::calls(&db, 13.0).unwrap(), (1, 72.0));
        assert_eq!(counts(&db).unwrap().get("retry"), Some(&1));
        // Exhaustion is terminal; roll back the two further attempts for the success branch below.
        db.execute_batch("SAVEPOINT exhausted").unwrap();
        for _ in 0..2 {
            let (attempt, _) = reserve(&db, case, &profile, &screen).unwrap().unwrap();
            attempt.finish(&db, &profile, &profile.hash().unwrap(), Err(Error::new("inference_deadline"))).unwrap();
        }
        assert_eq!(counts(&db).unwrap().get("exhausted"), Some(&1));
        assert!(reserve(&db, case, &profile, &screen).unwrap().is_none());
        db.execute_batch("ROLLBACK TO exhausted; RELEASE exhausted").unwrap();
        let (binding, request) = reserve(&db, case, &profile, &screen).unwrap().unwrap();
        assert!(reserve(&db, case, &profile, &screen).unwrap().is_none());
        let ask = |response| request.ask(&mut RefusalAware(FakeGate { profile: &profile, response }), &profile);
        assert_eq!(ask("busy").unwrap_err().code(), "inference_busy");
        for bad in ["stale", "wrong_weights", "wrong_bundle", "wrong_service_model", "bad_cite", "ordinary"] {
            assert!(ask(bad).is_err());
        }
        for ok in ["retain", "pending", "single_source"] {
            assert!(ask(ok).is_ok());
        }
        let hash = profile.hash().unwrap();
        let read = || -> Option<String> {
            db.query_row(
                "SELECT playbook_receipt FROM manager_front_answers WHERE fingerprint=?1",
                [doc.fingerprint()],
                |r| r.get(0),
            )
            .unwrap()
        };
        // Roll back the simulated revision change to exercise both completion paths from the same claim.
        db.execute_batch("SAVEPOINT changed").unwrap();
        front_store::record(&db, &front_store::Row { fingerprint: "changed", ..row.clone() }, 2.0).unwrap();
        binding.finish(&db, &profile, &hash, Ok(&ask("escalate").unwrap())).unwrap();
        assert!(read().is_none());
        db.execute_batch("ROLLBACK TO changed; RELEASE changed").unwrap();
        binding.finish(&db, &profile, &hash, Ok(&ask("escalate").unwrap())).unwrap();
        let saved: Value = serde_json::from_str(&read().unwrap()).unwrap();
        assert_eq!(field(&saved, "parent"), field(&forward, "id"));
        assert_eq!(field(&saved, "revision"), doc.fingerprint());
        assert_eq!(field(&saved, "outcome"), "escalate");
        binding.finish(&db, &profile, &hash, Ok(&ask("retain").unwrap())).unwrap();
        assert_eq!(serde_json::from_str::<Value>(&read().unwrap()).unwrap(), saved);
        assert!(reserve(&db, case, &profile, &screen).unwrap().is_none());
        // A later forward gets its own attempt even though the ordinary advice offer has gone.
        db.execute("DELETE FROM manager_review_advice", []).unwrap();
        let mut revised_evidence: Value = serde_json::from_str(&text).unwrap();
        let new_level = if revised_evidence.pointer("/items/0/severity").unwrap() == "low" { "high" } else { "low" };
        for item in revised_evidence.get_mut("items").unwrap().as_array_mut().unwrap() {
            set(item, "severity", new_level);
        }
        let revised_text = revised_evidence.to_string();
        let revised = EvidenceV2::from_slice(revised_text.as_bytes()).unwrap();
        let next_row = front_store::Row { fingerprint: revised.fingerprint(), ..row.clone() };
        front_store::record(&db, &next_row, 3.0).unwrap();
        assert!(reserve(&db, case, &profile, &screen).unwrap().is_none());
        let mut next_forward = forward;
        set(&mut next_forward, "case", crate::live_front::receipt::projection(&revised, case).unwrap());
        set(&mut next_forward, "id", "b".repeat(32));
        db.execute(
            "UPDATE manager_front_answers SET case_receipt=?1 WHERE fingerprint=?2",
            params![next_forward.to_string(), revised.fingerprint()],
        )
        .unwrap();
        crate::live_front::receipt::offer_playbook(&db, &next_row, &revised_text).unwrap();
        let (second, request) = reserve(&db, case, &profile, &screen).unwrap().unwrap();
        assert_eq!(second.revision, revised.fingerprint());
        assert_eq!(second.parent, *field(&next_forward, "id"));
        assert_ne!(binding.request_sha256, second.request_sha256);
        let retained = request.ask(&mut FakeGate { profile: &profile, response: "retain" }, &profile).unwrap();
        db.execute("INSERT INTO live_review_calls VALUES(1000,1350)", []).unwrap();
        let mut success = Job {
            binding: second,
            profile,
            hash,
            asked_at: 1000.0,
            completed_at: None,
            handle: None,
            result: Some(Ok(retained)),
        };
        assert_eq!(success.collect(&mut db, 1002.0, 30, 2, 912.0).unwrap(), (None, 0, 912.0));
        assert_eq!(review_store::calls(&db, 1002.0).unwrap().1, 1032.0);
    }
}
