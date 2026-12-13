use super::*;
use crate::budget::{Message, PromptBuilder};
use crate::inference::ChatModel;
use crate::verdict::VerdictScope;
use spud_proto::Value;
fn defaults() -> Config {
    Config::parse(DEFAULTS).unwrap()
}
fn third() -> Profile {
    let mut p = defaults().profile(LEGACY_INVESTIGATOR).unwrap().clone();
    p.id = "third-local".into();
    p.mode = Mode::Shadow;
    p.transport = Transport::Http;
    p.endpoint = Some("http://127.0.0.1:8080".into());
    p.context_tokens = 32768;
    p
}
/// Two lines count as two models only when something tells them apart: pinned weights, or
/// different routes; a known equal served name is one model (review 2026-11-27, F6).
#[test]
fn two_lines_on_one_route_are_not_two_models() {
    let a = third();
    let mut b = third();
    b.id = "fourth-local".into();
    // Same server, no revisions: one model, whatever the names.
    assert!(!distinct_models((&a, None), (&b, None)));
    assert!(!distinct_models((&a, Some("x.gguf")), (&b, Some("y.gguf"))));
    // Another server: two models, unless both name the same served model.
    b.endpoint = Some("http://127.0.0.2:8080/v1".into());
    assert!(distinct_models((&a, None), (&b, None)));
    assert!(!distinct_models((&a, Some("Same.gguf")), (&b, Some("same.gguf"))));
    // The same profile is never two models.
    assert!(!distinct_models((&a, None), (&a.clone(), None)));
    // Two gate profiles share the gate's route.
    let gate = defaults().profile(LEGACY_INVESTIGATOR).unwrap().clone();
    let mut other_gate = gate.clone();
    other_gate.id = "defense-other".into();
    assert!(!distinct_models((&gate, None), (&other_gate, None)));
    // Pinned revisions decide by their weights, on any route.
    let revision = |byte: char| ModelRevision {
        weights_sha256: byte.to_string().repeat(64).parse().unwrap(),
        serving_bundle_sha256: "1".repeat(64).parse().unwrap(),
        weights_catalog: false,
        serving_catalog: false,
    };
    let (mut pa, mut pb) = (gate.clone(), other_gate.clone());
    pa.revision = Some(revision('a'));
    pb.revision = Some(revision('b'));
    assert!(distinct_models((&pa, None), (&pb, None)));
    pb.revision = Some(revision('a'));
    assert!(!distinct_models((&pa, None), (&pb, None)));
}

fn scope() -> VerdictScope {
    VerdictScope { seed_id: "seed".into(), observed: BTreeSet::from(["seed".into()]), ..Default::default() }
}
fn reply() -> Value {
    spud_proto::strict::parse(br#"{"type":"verdict","disposition":"needs_review","confidence":"low","abstain":false,"primary_evidence":["seed"],"context_evidence":[],"uncertainty":[],"summary":"Check the case","execution":"none"}"#, &spud_proto::strict::Limits::EVENT).unwrap()
}
struct Fake {
    id: String,
}
impl ChatModel for Fake {
    fn name(&self) -> &str {
        &self.id
    }
    fn timeout_secs(&self) -> f64 {
        1.0
    }
    fn complete(&mut self, _: &[Message]) -> AiResult<Value> {
        Ok(reply())
    }
}
fn fixtures() -> Vec<Fixture> {
    vec![Fixture {
        messages: vec![Message::user("untrusted evidence")],
        scope: scope(),
        expected: "needs_review".into(),
    }]
}
fn add(config: &mut Config, p: Profile) {
    for role in &p.roles {
        config.fallback.get_mut(role).unwrap().push(p.id.clone());
    }
    config.profiles.push(p);
}
#[test]
fn defaults_preserve_budgets_names_and_deadlines() {
    let c = defaults();
    let p = c.profile(LEGACY_INVESTIGATOR).unwrap();
    assert_eq!(p.budget(), TokenBudget::FOUNDATION_SEC_4K);
    assert_eq!(p.timeout_seconds, 250);
    assert_eq!(c.profiles.len(), 2);
    assert_eq!(c.profile(LEGACY_SCREEN).unwrap().timeout_seconds, 30);
    assert!(Registry::new(c, &Qualifications::default(), "legacy").is_ok());
}
#[test]
fn third_profile_grows_prompt_without_model_name_branches() {
    let small = defaults().profile(LEGACY_INVESTIGATOR).unwrap().guard();
    let large = third().guard();
    let build = |g| {
        PromptBuilder::new(g)
            .required(Message::system("Neutral instructions"))
            .optional("evidence", Message::user("x".repeat(18000)))
            .build()
            .unwrap()
    };
    let a = build(&small);
    let b = build(&large);
    assert_eq!(a.dropped.len(), 1);
    assert!(b.dropped.is_empty());
    assert!(b.size.tokens > a.size.tokens);
}
#[test]
fn fallback_order_and_shadow_isolation() {
    let mut c = defaults();
    add(&mut c, third());
    let r = Registry::new(c, &Qualifications::default(), "fixtures").unwrap();
    let mut calls = Vec::new();
    assert!(
        r.review(Role::Investigate, &scope(), |p| {
            calls.push(p.id.clone());
            if p.mode == Mode::Shadow { Ok(reply()) } else { Err(AiError::rejected("inference_unavailable")) }
        })
        .is_err()
    );
    assert_eq!(calls, ["third-local", LEGACY_INVESTIGATOR]);
    let mut c = defaults();
    let mut p = third();
    p.mode = Mode::Active;
    let mut q = Qualifications::default();
    let set = evaluate(&p, &fixtures(), &mut Fake { id: p.id.clone() }, &mut q).unwrap();
    add(&mut c, p);
    let r = Registry::new(c, &q, &set).unwrap();
    let mut calls = Vec::new();
    r.review(Role::Investigate, &scope(), |p| {
        calls.push(p.id.clone());
        if p.id == LEGACY_INVESTIGATOR { Err(AiError::rejected("inference_unavailable")) } else { Ok(reply()) }
    })
    .unwrap();
    assert_eq!(calls, [LEGACY_INVESTIGATOR, "third-local"]);
}
#[test]
fn promotion_requires_exact_hash_and_fixture_set() {
    let mut c = defaults();
    let mut p = third();
    p.mode = Mode::Active;
    add(&mut c, p.clone());
    let mut q = Qualifications::default();
    assert!(Registry::new(c.clone(), &q, "fixtures").is_err());
    let set = evaluate(&p, &fixtures(), &mut Fake { id: p.id.clone() }, &mut q).unwrap();
    assert!(Registry::new(c.clone(), &q, &set).is_ok());
    assert!(Registry::new(c.clone(), &q, "different").is_err());
    c.profiles.last_mut().unwrap().context_tokens += 1;
    assert!(Registry::new(c, &q, &set).is_err());
}
#[test]
fn receipt_roundtrip_and_failed_run_revokes() {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::Builder::new().permissions(std::fs::Permissions::from_mode(0o700)).tempdir().unwrap();
    let path = dir.path().join("qualification.json");
    let p = third();
    let mut q = Qualifications::default();
    let set = evaluate(&p, &fixtures(), &mut Fake { id: p.id.clone() }, &mut q).unwrap();
    q.save(&path).unwrap();
    let mut q = Qualifications::load(&path).unwrap();
    assert!(q.holds(&p, &set).unwrap());
    assert!(evaluate_with(&p, &fixtures(), |_| Err(AiError::rejected("inference_unavailable")), &mut q).is_err());
    assert!(!q.holds(&p, &set).unwrap());
}
#[test]
fn an_older_contract_cannot_qualify_the_same_profile_and_fixture_id() {
    let mut c = defaults();
    let mut profile = third();
    profile.mode = Mode::Active;
    add(&mut c, profile.clone());
    let mut receipts = Qualifications::default();
    let set = evaluate(&profile, &fixtures(), &mut Fake { id: profile.id.clone() }, &mut receipts).unwrap();
    let hash = profile.hash().unwrap();
    receipts.passed.clear();
    receipts.passed.insert(Receipt::Historical(hash.clone(), set.clone()));
    receipts.passed.insert(Receipt::Bound {
        profile_sha256: hash, fixture_set: set.clone(), contract_sha256: "old-contract".into(),
    });
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::Builder::new().permissions(std::fs::Permissions::from_mode(0o700)).tempdir().unwrap();
    let path = dir.path().join("receipts");
    receipts.save(&path).unwrap();
    let restored = Qualifications::load(&path).unwrap();
    assert_eq!(restored.passed, receipts.passed);
    assert!(!restored.holds(&profile, &set).unwrap());
    assert_eq!(Registry::new(c, &restored, &set).err().unwrap().code(), "model_not_qualified");
}

#[test]
fn malformed_and_external_profiles_refused() {
    for text in [
        "",
        "wat = true",
        &DEFAULTS.replace("context_tokens = 4096", "context_tokens = 1"),
        &DEFAULTS.replace("concurrency = 1", "concurrency = 0"),
        &DEFAULTS.replace(r#"mode = "active""#, r#"mode = "magic""#),
    ] {
        assert!(Config::parse(text).is_err());
    }
    let mut p = third();
    p.endpoint = Some("https://8.8.8.8".into());
    assert!(p.validate().is_err());
    p.allow_external = true;
    assert!(p.validate().is_ok());
    // Plain HTTP to a public address is refused even with allow_external (review F2).
    let mut plain = p.clone();
    plain.endpoint = Some("http://8.8.8.8".into());
    assert_eq!(plain.validate().unwrap_err().code(), "model_endpoint_plain_http");
    let mut c = defaults();
    add(&mut c, p);
    let r = Registry::new(c, &Qualifications::default(), "fixtures").unwrap();
    assert_eq!(r.health_warnings().len(), 1);
}
#[test]
fn citations_and_execution_always_validated() {
    let r = Registry::new(defaults(), &Qualifications::default(), "fixtures").unwrap();
    let mut bad = reply();
    if let Value::Object(ref mut o) = bad {
        o.insert("execution".into(), Value::from("run"));
    }
    assert!(r.review(Role::Investigate, &scope(), |_| Ok(bad.clone())).is_err());
    assert!(r.review(Role::Investigate, &VerdictScope::default(), |_| Ok(reply())).is_err());
}
proptest::proptest! {
    #[test]
    fn parser_never_panics(text in ".{0,4096}") { let _ = Config::parse(&text); }
}

#[test]
fn real_investigation_loop_discards_shadow_audit() {
    let mut c = defaults();
    add(&mut c, third());
    // Only shadow models are attempted, so no reply can become a verdict.
    for p in &mut c.profiles {
        p.mode = Mode::Shadow;
    }
    let r = Registry::new(c, &Qualifications::default(), "fixtures").unwrap();
    let evidence = crate::testkit::lab();
    let seed = evidence.events().first().unwrap().get("event_id").unwrap().as_str().unwrap();
    let mut audit = crate::audit::MemoryAudit::default();
    let result = r
        .investigate(&evidence, seed, &mut audit, spud_proto::types::Timestamp::from_secs(2000).unwrap(), |p| {
            Ok(Box::new(Fake { id: p.id.clone() }))
        })
        .unwrap();
    assert!(audit.entries.is_empty());
    assert_eq!(result.get("status").and_then(Value::as_str), Some("incomplete"));
    assert_eq!(result.get("source_alert_retained"), Some(&Value::Bool(true)));
}
#[test]
fn malformed_fallbacks_and_duplicate_ids_refused() {
    assert!(Config::parse(&DEFAULTS.replace("screen = [\"defense-d1\"]", "screen = [\"missing\"]")).is_err());
    assert!(Config::parse(&DEFAULTS.replace("id = \"defense-security\"", "id = \"defense-d1\"")).is_err());
}
#[test]
fn prompt_paths_have_no_model_name_literals() {
    for source in [
        include_str!("../budget.rs"),
        include_str!("../d1.rs"),
        include_str!("../inference/http.rs"),
        include_str!("../inference/ssh.rs"),
    ] {
        let production = source.split("#[cfg(test)]").next().unwrap();
        assert!(!production.contains("\"defense-d1\""));
        assert!(!production.contains("\"defense-security\""));
    }
}

#[test]
fn async_fallback_uses_same_validation_gate() {
    let mut c = defaults();
    add(&mut c, third());
    let r = Registry::new(c, &Qualifications::default(), "fixtures").unwrap();
    let value =
        futures::executor::block_on(r.review_async(Role::GroupedReview, &scope(), |_| async { Ok(reply()) })).unwrap();
    assert_eq!(value.summary_untrusted, "Check the case");
}

#[test]
fn pacing_stops_shadow_and_active_fallback_without_retry() {
    for shadow in [false, true] {
        for code in ["inference_busy", "inference_rate_limited"] {
            let mut c = defaults();
            let mut p = third();
            if !shadow { p.mode = Mode::Active; }
            let mut q = Qualifications::default();
            let set = evaluate(&p, &fixtures(), &mut Fake { id: p.id.clone() }, &mut q).unwrap();
            add(&mut c, p);
            let r = Registry::new(c, &q, &set).unwrap();
            let mut calls = 0;
            let error = r.review(Role::Investigate, &scope(), |_| {
                calls += 1;
                Err(AiError::rejected(code))
            }).unwrap_err();
            assert_eq!(error.code(), code);
            assert_eq!(calls, 1);
        }
    }
}

/// An HTTP profile counts tokens as the gate profile does: every case of the shipped set, in
/// both verdict versions, fits a 4,096-token HTTP profile with its conservative tokenizer. With
/// one token per byte (until 2026-11-13) none did.
#[test]
fn every_shipped_case_fits_a_4096_token_http_profile() {
    let set = crate::verdict_eval::load_set(include_bytes!("../../tests/fixtures/verdict-v2-eval.json")).unwrap();
    let mut http = third();
    http.context_tokens = 4096;
    assert_eq!((http.transport, http.tokenizer), (Transport::Http, TokenizerMode::Conservative));
    let guard = http.guard();
    assert_eq!(guard.tokenizer_id(), "chars/3.2");
    let mut largest = 0;
    for case in &set.cases {
        for version in [spud_proto::types::ContractVersion::V1, spud_proto::types::ContractVersion::V2] {
            let request = String::from_utf8(case.request(version).unwrap()).unwrap();
            let messages = crate::inference::gate_request::review_messages(version, &request, &case.seed);
            let size = guard.check(&messages).unwrap_or_else(|e| panic!("{} {version:?}: {}", case.id, e.code()));
            largest = largest.max(size.tokens);
            // Counted one token per byte, as before, no version 2 review would have fitted.
            let bytes: usize = messages.iter().map(|m| m.content.len() + 8).sum();
            if version == spud_proto::types::ContractVersion::V2 {
                assert!(bytes > guard.prompt_tokens_available(), "{}", case.id);
            }
        }
    }
    assert!(largest <= 3328, "{largest}");
    // The byte ceiling for the whole request stays.
    assert_eq!(guard.check(&[Message::user("x".repeat(48_001))]).unwrap_err().code(), "inference_context_overflow");
    // A remote profile keeps the server's count as the deciding one; locally the same estimate.
    let mut remote = http.clone();
    remote.tokenizer = TokenizerMode::Remote;
    assert_eq!(remote.guard().tokenizer_id(), "chars/3.2");
}

/// The shipped models file with line 3's profile added as an operator would write it.
fn with_line_3(extra: &str) -> String {
    format!(
        "{}\n{extra}",
        DEFAULTS.replace("remediation_ranking = [\"defense-security\"]", "remediation_ranking = [\"defense-security\"]\naction_review = [\"defense-big\"]")
    )
}

const BIG: &str = "[[profiles]]\nid = \"defense-big\"\nroles = [\"action_review\"]\ntransport = \"ssh_gate\"\n\
    context_tokens = 8192\noutput_tokens = 640\ntokenizer = \"conservative\"\nprompt_format = \"chat\"\n\
    constrained_json = true\nconcurrency = 1\ntimeout_seconds = 900\nconnect_timeout_seconds = 8\n";

#[test]
fn line_3_is_its_own_role_and_the_shipped_file_parses_as_before() {
    // The shipped file: unchanged, the same two profiles, the same hashes, no line 3.
    let shipped = defaults();
    assert_eq!(shipped.profiles.len(), 2);
    assert!(!shipped.fallback.contains_key(&Role::ActionReview));
    assert_eq!(shipped.action_review_profile().unwrap_err().code(), "action_review_not_configured");
    // With line 3: its one profile, a long time limit, a role of its own.
    let config = Config::parse(&with_line_3(BIG)).unwrap();
    let big = config.action_review_profile().unwrap();
    assert_eq!((big.id.as_str(), big.timeout_seconds, big.roles.as_slice()), ("defense-big", 900, &[Role::ActionReview][..]));
    assert_eq!(big.mode, Mode::Shadow, "a new profile defaults to shadow");
    for p in &shipped.profiles {
        assert_eq!(p.hash().unwrap(), config.profile(&p.id).unwrap().hash().unwrap(), "{}: unchanged", p.id);
    }
    assert!(Registry::new(config, &Qualifications::default(), "legacy").is_ok());
    // The role's wire name.
    assert_eq!(toml::to_string(&Config::parse(&with_line_3(BIG)).unwrap()).unwrap().matches("action_review").count(), 2);
    // A profile on the fallback list but without the role, or the role without the list: refused.
    assert!(Config::parse(&with_line_3(&BIG.replace("[\"action_review\"]", "[\"grouped_review\"]"))).is_err());
    assert!(Config::parse(&format!("{DEFAULTS}\n{BIG}")).is_err());
}

#[test]
fn line_3_must_be_one_chat_profile_that_is_not_line_2() {
    // Two profiles for line 3.
    let two = with_line_3(&format!("{BIG}\n{}", BIG.replace("defense-big", "defense-big-2")))
        .replace("action_review = [\"defense-big\"]", "action_review = [\"defense-big\", \"defense-big-2\"]");
    assert_eq!(Config::parse(&two).unwrap().action_review_profile().unwrap_err().code(), "action_review_needs_one_profile");
    // The same profile as line 2: one model cannot agree with itself.
    let same = with_line_3("").replace("roles = [\"investigate\", \"grouped_review\", \"remediation_ranking\"]",
        "roles = [\"investigate\", \"grouped_review\", \"remediation_ranking\", \"action_review\"]")
        .replace("action_review = [\"defense-big\"]", "action_review = [\"defense-security\"]");
    assert_eq!(Config::parse(&same).unwrap().action_review_profile().unwrap_err().code(), "action_review_profile_is_investigate");
}

#[test]
fn line_3_client_allows_a_longer_call_and_only_for_its_own_role() {
    use crate::inference::router::{MAX_ACTION_CALL_SECONDS, MAX_CALL_SECONDS, OneModel, action_call_seconds_allowed};
    assert_eq!((MAX_CALL_SECONDS, MAX_ACTION_CALL_SECONDS), (300, 900));
    assert!(action_call_seconds_allowed(5) && action_call_seconds_allowed(900));
    assert!(!action_call_seconds_allowed(4) && !action_call_seconds_allowed(901));
    let config = Config::parse(&with_line_3(BIG)).unwrap();
    let big = config.action_review_profile().unwrap().clone();
    // Every refusal comes before any connection is made (no gate is given).
    assert_eq!(OneModel::action_review_within(&big, None, 901).err().map(|e| e.code()), Some("live_model_call_seconds"));
    assert_eq!(OneModel::action_review_within(&big, None, 600).err().map(|e| e.code()), Some("live_model_single_call_budget"));
    assert_eq!(OneModel::action_review_within(&big, None, 900).err().map(|e| e.code()), Some("ssh_gate_not_configured"));
    // The reviewer's profile is not line 3's, and the reviewer's client refuses line 3's limit.
    let line_2 = config.profile(LEGACY_INVESTIGATOR).unwrap();
    assert_eq!(OneModel::action_review_within(line_2, None, 900).err().map(|e| e.code()), Some("invalid_model_role"));
    assert_eq!(OneModel::single_within(&big, None, 900).err().map(|e| e.code()), Some("live_model_call_seconds"));
}
