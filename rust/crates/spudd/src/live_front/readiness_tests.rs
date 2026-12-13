use super::*;
use serde_json::{Value, json};
use std::os::unix::fs::PermissionsExt;

struct RecoveringGate {
    attempts: usize,
    first_request: Vec<u8>,
}

impl InferenceTransport for RecoveringGate {
    fn exchange(&mut self, bytes: &[u8]) -> spud_ai::error::AiResult<Vec<u8>> {
        if self.attempts == 0 {
            self.first_request = bytes.to_vec();
        }
        assert_eq!(bytes, self.first_request, "all attempts must present the same evidence");
        self.attempts += 1;
        let request: Value = serde_json::from_slice(bytes).unwrap();
        let field = |name: &str| request.get(name).unwrap().clone();
        assert_eq!(field("form"), spud_ai::front_line::ATTESTED_FORM);
        let reply = match self.attempts {
            1 => json!({"status":"unavailable","reason":"request_schema"}),
            2 | 3 => json!({"status":"unavailable","reason":"loaded_identity_unavailable"}),
            4 => json!({
                "form":field("form"), "revision": field("revision"), "model":field("model"),
                "request_sha256":spud_proto::digest::sha256_hex(bytes),
                "weights_sha256":"a".repeat(64), "serving_bundle_sha256":"b".repeat(64),
                "answer":{"status":"ok","model":field("model"),"elapsed_seconds":0.1,"decision":{
                    "form":"evidence_v2","disposition":{"choice":"suspicious","confidence":1.0,
                        "probabilities":{"expected_activity":0.0,"suspicious":1.0,"needs_review":0.0,"insufficient_evidence":0.0}},
                    "rule_assessment":{"choice":"consistent","confidence":1.0,
                        "probabilities":{"consistent":1.0,"inconsistent":0.0,"not_assessed":0.0}}}}
            }),
            _ => unreachable!("asked again after a bound answer"),
        };
        Ok(reply.to_string().into_bytes())
    }
}

#[test]
fn attested_readiness_retries_the_same_offer_and_accepts_one_forward_after_reoffer() {
    use spud_ai::profiles::{Config, ModelRevision};
    let state = tempfile::Builder::new()
        .prefix("shadow-manager-front-")
        .permissions(std::fs::Permissions::from_mode(0o700))
        .tempdir()
        .unwrap();
    let mut manager = Manager::open_shadow_live(state.path(), Default::default()).unwrap();
    let section =
        toml::from_str("mode='trial'\nquiet_only=false\ncapture_case_receipts=true\nattest_serving=true").unwrap();
    let site = crate::site::testing::site();
    let mut profile = screen_profile(&Config::parse(spud_ai::profiles::DEFAULTS).unwrap()).unwrap();
    profile.revision = Some(ModelRevision {
        weights_sha256: "a".repeat(64).parse().unwrap(),
        serving_bundle_sha256: "b".repeat(64).parse().unwrap(),
        weights_catalog: false,
        serving_catalog: false,
    });
    let gate =
        || Gate::new(Dyn(Box::new(RecoveringGate { attempts: 0, first_request: vec![] })), profile.clone()).unwrap();
    let at = |t| Timestamp::from_secs(t).unwrap();
    let mut unpinned = FrontLine::with_settings(&site, &section);
    unpinned.activate(&mut manager, gate());
    let health = unpinned.health(&manager, at(1000));
    assert_eq!(health.get("fault_detail").unwrap(), "front_screen_needs_pinned_gate_and_revision");

    let mut front = FrontLine::with_settings(&site, &section);
    // Stand in for the pinned transport only inside this fixture.
    front.gate_files = Some(GateFiles { known_hosts: None, identity: None });
    front.activate(&mut manager, gate());
    let event: spud_proto::Value =
        serde_json::from_str(include_str!("../../tests/fixtures/feeds/truenas-audit-v1-ok.json")).unwrap();
    let offer = front_store::Offer {
        event: event.as_object().unwrap(),
        would_be: false,
        opened: 1000.0,
        facts: crate::closing::RecordFacts::NOT_SUPPLIED,
        named: None,
        rules_closed: false,
    };
    front_store::offer(manager.queue.0.db(), &offer, 1000.0).unwrap();
    for (i, reason) in
        ["request_schema", "loaded_identity_unavailable", "loaded_identity_unavailable"].into_iter().enumerate()
    {
        let t = 1000 + 61 * i as i64;
        front.pass(&mut manager, at(t), false, false).unwrap();
        front.finish(&mut manager, at(t + 1)).unwrap();
        let db = manager.queue.0.db();
        let (outcome, code, receipt): (String, String, Option<String>) = db
            .query_row("SELECT outcome,code,case_receipt FROM manager_front_answers", [], |r| {
                Ok((r.get(0)?, r.get(1)?, r.get(2)?))
            })
            .unwrap();
        assert_eq!((outcome.as_str(), code.as_str(), receipt), ("refused", reason, None));
        assert_eq!(front_store::state(db).unwrap().1, (t + 61) as f64);
        front.pass(&mut manager, at(t + 60), false, false).unwrap();
        assert_eq!(front_store::calls_last_hour(manager.queue.0.db(), (t + 60) as f64).unwrap(), i as u32 + 1);
    }
    assert!(front_store::waiting_ids(manager.queue.0.db(), 1).unwrap().is_empty());
    for t in [1183, 1185] {
        front_store::offer(manager.queue.0.db(), &offer, t as f64).unwrap();
        front.pass(&mut manager, at(t), false, false).unwrap();
        front.finish(&mut manager, at(t + 1)).unwrap();
    }
    let db = manager.queue.0.db();
    let receipts: i64 = db
        .query_row(
            "SELECT count(*) FROM manager_front_answers WHERE outcome='passed_on'
        AND json_extract(case_receipt,'$.model_provenance')='gate_attested'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(receipts, 1);
    let counts = front_store::day_counts(db, 0).unwrap();
    assert_eq!(
        ["refused.request_schema", "refused.loaded_identity_unavailable", "passed_on", "same_evidence"]
            .map(|key| counts.get(key).copied()),
        [Some(1), Some(2), Some(1), Some(1)]
    );
    assert_eq!(front_store::calls_last_hour(db, 1186.0).unwrap(), 4);
}

/// A stand-back stored by a clock since set back holds no call up.
#[test]
fn a_stand_back_far_ahead_of_now_is_over() {
    let state = tempfile::Builder::new()
        .prefix("shadow-manager-front-")
        .permissions(std::fs::Permissions::from_mode(0o700))
        .tempdir()
        .unwrap();
    let mut manager = Manager::open_shadow_live(state.path(), Default::default()).unwrap();
    let section = toml::from_str("mode='trial'").unwrap();
    let mut front = FrontLine::with_settings(&crate::site::testing::site(), &section);
    let tx = manager.queue.0.db_mut().immediate().unwrap();
    crate::review_store::prepare(&tx).unwrap();
    front_store::prepare(&tx).unwrap();
    tx.commit().unwrap();
    for (until, kept) in [(1_000.0 + STAND_BACK_SECONDS, 1_000.0 + STAND_BACK_SECONDS), (90_000.0, 1_000.0)] {
        front.standing_back_until = until;
        front.pass(&mut manager, Timestamp::from_secs(1_000).unwrap(), false, false).unwrap();
        assert_eq!(front.standing_back_until, kept);
    }
}

/// A case line 1 would clear, kept from it by the hybrid guard when the clock has been set back:
/// that it is line 2's is the newest of its rows all the same.
#[test]
fn a_clock_set_back_leaves_no_older_clear_to_decide_where_line_2_stands() {
    struct Calm;
    impl InferenceTransport for Calm {
        fn exchange(&mut self, _: &[u8]) -> spud_ai::error::AiResult<Vec<u8>> {
            Ok(json!({"status":"ok","model":"defense-d1","elapsed_seconds":0.1,"decision":{
                "form":"evidence_v2","disposition":{"choice":"expected_activity","confidence":0.97,
                    "probabilities":{"expected_activity":0.97,"suspicious":0.01,"needs_review":0.01,"insufficient_evidence":0.01}},
                "rule_assessment":{"choice":"consistent","confidence":0.98,
                    "probabilities":{"consistent":0.98,"inconsistent":0.01,"not_assessed":0.01}}}})
            .to_string()
            .into_bytes())
        }
    }
    let state = tempfile::Builder::new()
        .prefix("shadow-manager-front-")
        .permissions(std::fs::Permissions::from_mode(0o700))
        .tempdir()
        .unwrap();
    let mut manager = Manager::open_shadow_live(state.path(), Default::default()).unwrap();
    let section = toml::from_str("mode='trial'\nquiet_only=false").unwrap();
    let mut front = FrontLine::with_settings(&crate::site::testing::site(), &section);
    let profile = screen_profile(&spud_ai::profiles::Config::parse(spud_ai::profiles::DEFAULTS).unwrap()).unwrap();
    front.activate(&mut manager, Gate::new(Dyn(Box::new(Calm)), profile).unwrap());
    let at = |t| Timestamp::from_secs(t).unwrap();
    // Of the severity line 1 may clear.
    let event: spud_proto::Value =
        serde_json::from_str(include_str!("../../tests/fixtures/feeds/truenas-audit-v1-retention.json")).unwrap();
    let event = event.as_object().unwrap();
    let case_id = event.get("event_id").and_then(spud_proto::Value::as_str).unwrap().to_owned();
    let offer = front_store::Offer {
        event,
        would_be: false,
        opened: 1000.0,
        facts: crate::closing::RecordFacts::NOT_SUPPLIED,
        named: None,
        rules_closed: false,
    };
    // Where line 2 stands on the case, were it offered to it now.
    let line_2 = |manager: &Manager| -> Option<String> {
        let db = manager.queue.0.db();
        crate::review_store::prepare(db).unwrap();
        crate::review_store::prepare_advice(db).unwrap();
        db.execute(
            "INSERT OR REPLACE INTO manager_review_advice(case_id,source,agent,level,at,observed,opened,offered,body,facts) \
             VALUES(?1,'queue',0,3,0,0,0,0,'{}','')",
            [&case_id],
        )
        .unwrap();
        crate::review_store::classify(db, 1.0, true, 120, 10, 500).unwrap();
        db.query_row("SELECT via FROM manager_review_advice WHERE case_id=?1", [&case_id], |r| r.get(0)).unwrap()
    };
    front_store::offer(manager.queue.0.db(), &offer, 1000.0).unwrap();
    front.pass(&mut manager, at(1000), false, false).unwrap();
    front.finish(&mut manager, at(1001)).unwrap();
    assert_eq!(line_2(&manager).as_deref(), Some("check_sample"), "line 1 would clear it");

    let guard_dir = tempfile::Builder::new().permissions(std::fs::Permissions::from_mode(0o700)).tempdir().unwrap();
    front.guard = Some(Line1Guard::open(guard_dir.path()));
    front_store::offer(manager.queue.0.db(), &offer, 700.0).unwrap();
    front.pass(&mut manager, at(700), false, false).unwrap();
    assert!(front.job.is_none());
    let rows: Vec<(String, String, f64, i64)> = {
        let db = manager.queue.0.db();
        let mut s =
            db.prepare("SELECT outcome,fingerprint,decided_at,day FROM manager_front_answers ORDER BY rowid").unwrap();
        s.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)))
            .unwrap()
            .map(std::result::Result::unwrap)
            .collect()
    };
    let [(cleared, _, first, _), (kept_from, none, last, day)] = rows.as_slice() else { unreachable!("{rows:?}") };
    assert_eq!((cleared.as_str(), kept_from.as_str(), none.as_str()), ("would_clear", "not_asked", ""));
    assert!(last >= first && *day == 0, "{rows:?}");
    assert_eq!(line_2(&manager).as_deref(), Some("front_not_answered"), "{rows:?}");
}
