//! Unit tests for strict limits, serde integration and the domain types.

use serde::{Deserialize, Serialize};
use spud_proto::canonical::{self, v2};
use spud_proto::frame::{self, FrameDecoder, FrameError};
use spud_proto::strict::{self, Limits, ParseErrorKind};
use spud_proto::types::manifest::MANIFEST_SCHEMA_V1;
use spud_proto::types::receipt::RECEIPT_SCHEMA_V1;
use spud_proto::types::remediation::PROPOSAL_SCHEMA_V2;
use spud_proto::types::*;
use spud_proto::{Map, Number, Rejected, Sha256Hex, Value, map_of};
use std::collections::BTreeMap;

fn h(c: char) -> Sha256Hex {
    Sha256Hex::parse(&c.to_string().repeat(64)).unwrap()
}

#[test]
fn limits_are_enforced_before_and_during_parse() {
    let big = vec![b' '; 70_000];
    assert_eq!(strict::parse(&big, &Limits::EVENT).unwrap_err().kind, ParseErrorKind::TooLarge);
    let deep = "[".repeat(65) + &"]".repeat(65);
    assert_eq!(strict::parse(deep.as_bytes(), &Limits::default()).unwrap_err().kind, ParseErrorKind::TooDeep);
    let ok = "[".repeat(64) + &"]".repeat(64);
    assert!(strict::parse(ok.as_bytes(), &Limits::default()).is_ok());
    let wide = Limits { max_container_items: 3, ..Limits::default() };
    assert_eq!(strict::parse(b"[1,2,3,4]", &wide).unwrap_err().kind, ParseErrorKind::Budget);
    let short = Limits { max_string_bytes: 4, ..Limits::default() };
    assert_eq!(strict::parse(br#""abcde""#, &short).unwrap_err().kind, ParseErrorKind::Budget);
    assert_eq!(strict::parse(b"1.5", &Limits::MANIFEST).unwrap_err().kind, ParseErrorKind::FloatNotAllowed);
    assert_eq!(strict::parse(b"1e5", &Limits::default().no_floats()).unwrap_err().code(), "json_float_not_allowed");
    let hard = Limits { max_depth: 100_000, ..Limits::default() };
    let very_deep = "[".repeat(600) + &"]".repeat(600);
    assert_eq!(strict::parse(very_deep.as_bytes(), &hard).unwrap_err().kind, ParseErrorKind::TooDeep);
}

#[test]
fn int_and_float_forms_are_preserved() {
    let v = strict::parse(br#"[1, 1.0, -0, -0.0, 1e2, 18446744073709551616]"#, &Limits::default()).unwrap();
    assert_eq!(canonical::to_string(&v), "[1,1.0,0,-0.0,100.0,18446744073709551616]");
    let a = v.as_array().unwrap();
    assert!(a[0].as_number().unwrap().is_integer());
    assert!(a[1].as_number().unwrap().is_f64());
    assert!(a[5].as_number().unwrap().is_big());
    assert_ne!(a[0], a[1], "1 and 1.0 are different canonical values");
}

#[derive(Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Strict {
    port: u16,
    ratio: f64,
    name: Option<String>,
    sev: Severity,
}

#[test]
fn typed_decoding_is_strict() {
    let ok: Strict =
        spud_proto::from_slice(br#"{"port":22,"ratio":1,"name":null,"sev":"high"}"#, &Limits::default()).unwrap();
    assert_eq!(ok, Strict { port: 22, ratio: 1.0, name: None, sev: Severity::High });
    for bad in [
        r#"{"port":70000,"ratio":1,"name":null,"sev":"high"}"#,
        r#"{"port":22.0,"ratio":1,"name":null,"sev":"high"}"#,
        r#"{"port":true,"ratio":1,"name":null,"sev":"high"}"#,
        r#"{"port":22,"ratio":1,"name":null,"sev":"high","extra":1}"#,
        r#"{"port":22,"ratio":1,"name":null,"sev":"severe"}"#,
        r#"{"port":22,"ratio":"1","name":null,"sev":"high"}"#,
    ] {
        let err = spud_proto::from_slice::<Strict>(bad.as_bytes(), &Limits::default()).unwrap_err();
        assert_eq!(err.code(), "invalid_schema", "{bad}");
    }
    // Missing Option fields decode as None.
    let partial: Strict = spud_proto::from_slice(br#"{"port":1,"ratio":0.5,"sev":"low"}"#, &Limits::default()).unwrap();
    assert_eq!(partial.name, None);
}

#[test]
fn serializer_refuses_nonfinite_and_non_string_keys() {
    assert_eq!(spud_proto::to_value(&f64::NAN).unwrap_err().code(), "nonfinite_json");
    assert_eq!(spud_proto::to_value(&f64::INFINITY).unwrap_err().code(), "nonfinite_json");
    let mut m = BTreeMap::new();
    m.insert(1u32, "x");
    assert_eq!(spud_proto::to_value(&m).unwrap_err().code(), "non_string_key");
    // Python canonical() of a dict with sorted string keys.
    let v = spud_proto::canonical(&map_of([("b", Value::from(2)), ("a", Value::from(1.5f64 as i64))])).unwrap();
    assert_eq!(v, r#"{"a":1,"b":2}"#);
}

#[test]
fn big_integers_survive_typed_flatten_round_trips() {
    #[derive(Serialize, Deserialize)]
    struct Wrapper {
        a: u8,
        #[serde(flatten)]
        rest: Map,
    }
    let raw = br#"{"a":1,"big":123456789012345678901234567890,"f":2.0,"i":-5}"#;
    let w: Wrapper = spud_proto::from_slice(raw, &Limits::default()).unwrap();
    assert_eq!(spud_proto::canonical(&w).unwrap(), String::from_utf8(raw.to_vec()).unwrap());
    let n: i128 = spud_proto::from_value(Value::Number(
        Number::parse_integer("-170141183460469231731687303715884105728").unwrap(),
    ))
    .unwrap();
    assert_eq!(n, i128::MIN);
}

#[test]
fn timestamps_validate_and_keep_form() {
    assert!(Timestamp::from_secs(-1).is_err());
    assert!(Timestamp::from_secs(4_102_444_801).is_err());
    assert!(Timestamp::from_secs_f64(f64::NAN).is_err());
    let i = Timestamp::from_secs(1_700_000_000).unwrap();
    let f = Timestamp::from_secs_f64(1_700_000_000.0).unwrap();
    assert_eq!(i, f);
    assert_eq!(spud_proto::canonical(&i).unwrap(), "1700000000");
    assert_eq!(spud_proto::canonical(&f).unwrap(), "1700000000.0");
    let back: Timestamp = spud_proto::from_slice(b"1700000000.0", &Limits::default()).unwrap();
    assert!(!back.is_int_form());
    assert!(spud_proto::from_slice::<Timestamp>(b"true", &Limits::default()).is_err());
    assert!(spud_proto::from_slice::<Timestamp>(b"4102444800.5", &Limits::default()).is_err());
    assert!(Timestamp::now().is_ok());
}

/// Ported from `test_wazuh.py::test_levels_and_agent_identity_are_strict` (level mapping part).
#[test]
fn test_levels_and_agent_identity_are_strict() {
    for (level, expected) in [(3, Severity::Low), (5, Severity::Medium), (10, Severity::High), (13, Severity::Critical)]
    {
        assert_eq!(Severity::from_wazuh_level(level), Some(expected));
    }
    for level in [-1, 16] {
        assert_eq!(Severity::from_wazuh_level(level), None);
    }
    assert!(Severity::Critical > Severity::High && Severity::High.is_urgent() && !Severity::Medium.is_urgent());
}

#[test]
fn identifiers_have_one_canonical_spelling() {
    let lease = LeaseId::new_v4();
    assert_eq!(LeaseId::parse(&lease.to_string()).unwrap(), lease);
    assert!(LeaseId::parse(&lease.to_string().to_uppercase()).is_err());
    assert!(LeaseId::parse(&lease.uuid().simple().to_string()).is_err());
    let p = ProposalId::new_v4();
    assert!(p.to_string().starts_with("rp-"));
    assert_eq!(ProposalId::parse(&p.to_string()).unwrap(), p);
    assert!(ProposalId::parse(&p.uuid().to_string()).is_err());
    let e = EventId::from_digest(&h('a'));
    assert_eq!(EventId::parse(e.as_str()).unwrap(), e);
    assert!(EventId::parse("evt-001").is_err());
    assert_eq!(CaseId::parse(e.as_str()).unwrap(), CaseId::Event(e.clone()));
    let c = CaseId::new_v4();
    assert_eq!(CaseId::parse(&c.to_string()).unwrap(), c);
    let v = spud_proto::to_value(&c).unwrap();
    assert_eq!(spud_proto::from_value::<CaseId>(v).unwrap(), c);
}

fn manifest() -> ActionManifest {
    let mut m = ActionManifest {
        schema: MANIFEST_SCHEMA_V1.into(),
        containment_id: None,
        manifest_id: ManifestId::new_v4(),
        kind: ManifestKind::Activate,
        case_id: CaseId::Event(EventId::from_digest(&h('c'))),
        recommendation_id: "rec-1".into(),
        plan_digest: h('1'),
        evidence_digest: h('2'),
        target_id: "asset9.example.test".into(),
        registry_serial: 7,
        registry_digest: h('3'),
        policy_digest: h('4'),
        level: QuarantineLevel::Q2,
        mode: LeaseMode::Lease,
        seconds: Some(900),
        scope_nodes: vec!["hv1.example.test".into()],
        layers: vec![Layer::BridgeNft],
        allowances_digest: h('5'),
        preserve: BTreeMap::new(),
        remediation: None,
        signed_at: 1_761_886_988,
        not_after: 1_761_886_988 + 90,
        confirm_code: String::new(),
    };
    m.confirm_code = m.expected_confirm_code().unwrap();
    m
}

#[test]
fn manifest_shape_rules() {
    let m = manifest();
    m.validate_shape().unwrap();
    let bytes = canonical::to_vec_serialize(&m).unwrap();
    let parsed = ActionManifest::parse_admission(&bytes).unwrap();
    assert_eq!(parsed, m);
    assert_eq!(parsed.digest().unwrap(), m.digest().unwrap());
    assert_eq!(m.confirm_code.len(), 4);

    let reject = |f: &dyn Fn(&mut ActionManifest), code: &str| {
        let mut x = manifest();
        f(&mut x);
        if code != "manifest_confirm_code" {
            x.confirm_code = x.expected_confirm_code().unwrap();
        }
        assert_eq!(x.validate_shape().unwrap_err().code(), code);
    };
    reject(&|x| x.not_after = x.signed_at + 91, "manifest_window");
    reject(&|x| x.not_after = x.signed_at, "manifest_window");
    reject(&|x| x.level = QuarantineLevel::Q3, "q3_hold_only");
    reject(&|x| x.seconds = Some(3601), "manifest_seconds");
    reject(&|x| x.mode = LeaseMode::Hold, "manifest_seconds");
    reject(&|x| x.layers = vec![Layer::Unifi, Layer::Unifi], "manifest_layers");
    reject(&|x| x.scope_nodes.clear(), "manifest_scope_nodes");
    reject(
        &|x| {
            x.schema = spud_proto::types::manifest::MANIFEST_SCHEMA_V2.into();
            x.containment_id = Some(LeaseId::new_v4());
            x.kind = ManifestKind::RemediateApply;
        },
        "manifest_remediation",
    );
    reject(&|x| x.confirm_code = "0000".into(), "manifest_confirm_code");

    // Admission parse: floats, duplicates and unknown fields are refused.
    let text = String::from_utf8(bytes).unwrap();
    let floaty = text.replace("\"registry_serial\":7", "\"registry_serial\":7.0");
    assert_eq!(ActionManifest::parse_admission(floaty.as_bytes()).unwrap_err().code(), "json_float_not_allowed");
    let dup = text.replacen('{', r#"{"kind":"release","#, 1);
    assert_eq!(ActionManifest::parse_admission(dup.as_bytes()).unwrap_err().code(), "duplicate_json_key");
    let extra = text.replacen('{', r#"{"zzz":1,"#, 1);
    assert_eq!(ActionManifest::parse_admission(extra.as_bytes()).unwrap_err().code(), "invalid_schema");
    assert!(text.contains(r#""kind":"activate""#));
    let s1 = spud_proto::canonical(&ManifestKind::RevertS1).unwrap();
    assert_eq!(s1, r#""revert_S1""#);
}

#[test]
fn lease_rules() {
    let mut lease = Lease {
        lease_id: LeaseId::new_v4(),
        manifest_id: ManifestId::new_v4(),
        target_id: "asset8.example.test".into(),
        level: QuarantineLevel::Q2,
        mode: LeaseMode::Lease,
        layers: vec![Layer::BridgeNft],
        expires_at: Some(Timestamp::from_secs(1_761_890_000).unwrap()),
        reaffirm_by: None,
        per_layer_verified: BTreeMap::from([(Layer::BridgeNft, true)]),
        state: LeaseState::Active,
        release_reason: None,
    };
    lease.validate().unwrap();
    let v = spud_proto::to_value(&lease).unwrap();
    assert_eq!(v.get("level").and_then(Value::as_str), Some("Q2"));
    assert_eq!(spud_proto::from_value::<Lease>(v).unwrap(), lease);
    lease.mode = LeaseMode::Hold;
    assert_eq!(lease.validate().unwrap_err().code(), "hold_never_expires");
    lease.expires_at = None;
    lease.level = QuarantineLevel::Q3;
    lease.validate().unwrap();
    lease.mode = LeaseMode::Lease;
    assert_eq!(lease.validate().unwrap_err().code(), "level_mode_not_allowed");
}

#[test]
fn receipts_chain() {
    let mk = |prev: Sha256Hex| Receipt {
        schema: RECEIPT_SCHEMA_V1.into(),
        receipt_id: ReceiptId::new_v4(),
        kind: "activate".into(),
        created_at: Timestamp::from_secs_f64(1_761_886_988.5).unwrap(),
        inputs_sha256: h('a'),
        captured_output_sha256: None,
        stderr_tail: spud_proto::types::receipt::stderr_tail(b"ok\x1b[0m"),
        result: ReceiptResult::Ok,
        reason: None,
        manifest_digest: Some(h('b')),
        prev_receipt_sha256: prev,
        signer: None,
        details: BTreeMap::new(),
    };
    let first = mk(Sha256Hex::zero());
    first.validate().unwrap();
    first.follows(None).unwrap();
    let second = mk(first.digest().unwrap());
    second.follows(Some(&first)).unwrap();
    assert_eq!(mk(h('f')).follows(Some(&first)).unwrap_err().code(), "receipt_chain_break");
    let mut refused = mk(Sha256Hex::zero());
    refused.result = ReceiptResult::Refused;
    assert_eq!(refused.validate().unwrap_err().code(), "receipt_reason_required");
    assert!(!first.stderr_tail.contains('\x1b'));
}

#[test]
fn proposal_envelope_digest() {
    let env = RemediationProposalEnvelope::seal(
        PROPOSAL_SCHEMA_V2,
        ProposalId::new_v4(),
        vec![CaseId::Event(EventId::from_digest(&h('e')))],
        Some(ManifestId::new_v4()),
        "asset9.example.test",
        Timestamp::from_secs(1_761_886_988).unwrap(),
        Value::Object(map_of([("actions", Value::Array(vec![]))])),
    )
    .unwrap();
    env.validate().unwrap();
    assert_eq!(env.schema_version(), Some(2));
    let round: RemediationProposalEnvelope = spud_proto::from_value(spud_proto::to_value(&env).unwrap()).unwrap();
    round.validate().unwrap();
    let mut tampered = env.clone();
    tampered.target_id = "asset54.example.test".into();
    assert_eq!(tampered.validate().unwrap_err().code(), "proposal_digest");
}

#[test]
fn unknown_assets_are_protected() {
    let a: Asset = spud_proto::from_slice(br#"{"host_id":"mystery","class":"physical"}"#, &Limits::default()).unwrap();
    assert_eq!(a.protection, Protection::Protected);
    assert!(!a.protection.may_contain());
    a.validate().unwrap();
    let bad: Asset = spud_proto::from_slice(
        br#"{"host_id":"pve","class":"physical","protection":"protected","allowed_levels":["Q1"]}"#,
        &Limits::default(),
    )
    .unwrap();
    assert_eq!(bad.validate().unwrap_err().code(), "protected_asset_opt_in");
    let vm: Asset = spud_proto::from_slice(
        br#"{"host_id":"automation.example.test","class":"pve-qemu","node":"hv1.example.test","vmid":103,"protection":"daily_use",
            "nics":[{"mac":"02:00:00:00:00:02","bridge":"vmbr0"}],"ipv4":["192.0.2.76"],"allowed_levels":["Q1","Q2"]}"#,
        &Limits::default(),
    )
    .unwrap();
    vm.validate().unwrap();
    assert!(vm.matches_mac("02-00-00-00-00-02"));
}

#[test]
fn v2_rules() {
    let lim = v2::V2Limits::default();
    let no_schema = Value::Object(map_of([("a", Value::from(1))]));
    assert_eq!(v2::to_vec(&no_schema, &lim).unwrap_err().code(), "v2_schema_required");
    let floaty = Value::Object(map_of([("schema", Value::from("s")), ("a", Value::from_f64(1.5).unwrap())]));
    assert_eq!(v2::to_vec(&floaty, &lim).unwrap_err().code(), "v2_float_not_allowed");
    let big = Value::Object(map_of([("schema", Value::from("s")), ("a", Value::from(u64::MAX))]));
    assert_eq!(v2::to_vec(&big, &lim).unwrap_err().code(), "v2_integer_range");
    let mut deep = Value::from(1);
    for _ in 0..16 {
        deep = Value::Array(vec![deep]);
    }
    let too_deep = Value::Object(map_of([("schema", Value::from("s")), ("a", deep)]));
    assert_eq!(v2::to_vec(&too_deep, &lim).unwrap_err().code(), "v2_too_deep");
    assert_eq!(v2::parse(br#"{"schema":"s","t":1.0}"#, &lim).unwrap_err().code(), "json_float_not_allowed");
}

#[test]
fn frames_reject_oversize_and_empty_before_buffering() {
    assert_eq!(frame::encode(&[]).unwrap_err(), FrameError::Empty);
    assert_eq!(frame::encode(&vec![0u8; frame::MAX_FRAME_BYTES + 1]).unwrap_err(), FrameError::TooLarge);
    assert_eq!(
        frame::decode_header(0x0004_0001u32.to_be_bytes(), frame::MAX_FRAME_BYTES).unwrap_err(),
        FrameError::TooLarge
    );
    let mut dec = FrameDecoder::new(16);
    assert_eq!(dec.push(&100u32.to_be_bytes()).unwrap_err(), FrameError::TooLarge);
    assert_eq!(dec.next_frame().unwrap_err(), FrameError::TooLarge, "poisoned");
    let mut dec = FrameDecoder::new(16);
    assert_eq!(dec.push(&[0u8; 41]).unwrap_err(), FrameError::BufferFull);
}

#[test]
fn rejected_codes_are_static_and_well_formed() {
    let r = Rejected::new("unexpected_fields");
    assert_eq!(r.to_string(), "unexpected_fields");
    assert!(Rejected::is_valid_code(r.code()));
    assert!(!Rejected::is_valid_code("Bad Code"));
    assert!(spud_proto::reject::ensure(false, "x").is_err());
    assert_eq!(spud_proto::types::text::label("a\u{7f}", 10).unwrap_err().code(), "control_character");
    assert_eq!(spud_proto::types::text::label("", 10).unwrap_err().code(), "invalid_label");
    assert_eq!(spud_proto::types::text::normalize_mac("02-00-5E-00-53-AB").unwrap(), "02:00:5e:00:53:ab");
}

#[test]
fn case_state_legacy_mapping() {
    for s in ["pending", "processing", "needs_review", "incomplete"] {
        let st = CaseState::from_legacy_queue_state(s).unwrap();
        assert_eq!(st.to_legacy_queue_state(), Some(s));
    }
    assert_eq!(CaseState::from_legacy_queue_state("bogus"), None);
    assert_eq!(spud_proto::canonical(&CaseState::ArchivedAgingUnreviewed).unwrap(), r#""archived_aging_unreviewed""#);
}

#[cfg(feature = "serde-json")]
#[test]
fn serde_json_interop() {
    let sj: serde_json::Value = serde_json::json!({"a": 1, "b": 1.5, "c": [true, null, "x"], "d": u64::MAX});
    let v = Value::try_from(sj.clone()).unwrap();
    assert_eq!(canonical::to_string(&v), r#"{"a":1,"b":1.5,"c":[true,null,"x"],"d":18446744073709551615}"#);
    assert_eq!(serde_json::Value::try_from(v).unwrap(), sj);
}

#[test]
fn manifest_instance_versioning_and_canonical_digest_binding() {
    use spud_proto::types::manifest::MANIFEST_SCHEMA_V2;
    let old = manifest();
    let old_bytes = canonical::to_vec_serialize(&old).unwrap();
    assert!(!String::from_utf8(old_bytes.clone()).unwrap().contains("containment_id"));
    assert_eq!(ActionManifest::parse_admission(&old_bytes).unwrap(), old);
    let mut bound = old.clone();
    bound.schema = MANIFEST_SCHEMA_V2.into();
    bound.kind = ManifestKind::Release;
    bound.containment_id = Some(LeaseId::new_v4());
    bound.seconds = None;
    bound.confirm_code = bound.expected_confirm_code().unwrap();
    bound.validate_shape().unwrap();
    let bytes = canonical::to_vec_serialize(&bound).unwrap();
    assert_eq!(ActionManifest::parse_admission(&bytes).unwrap(), bound);
    let original = bound.digest().unwrap();
    bound.containment_id = Some(LeaseId::new_v4());
    assert_ne!(bound.digest().unwrap(), original);
    assert_eq!(bound.validate_shape().unwrap_err().code(), "manifest_confirm_code");
    for schema in [MANIFEST_SCHEMA_V1, MANIFEST_SCHEMA_V2] {
        bound.schema = schema.into();
        bound.containment_id = None;
        bound.confirm_code = bound.expected_confirm_code().unwrap();
        assert_eq!(
            ActionManifest::parse_admission(&canonical::to_vec_serialize(&bound).unwrap()).unwrap_err().code(),
            "manifest_instance_binding_required"
        );
    }
    let mut activation = old;
    activation.schema = MANIFEST_SCHEMA_V2.into();
    activation.containment_id = Some(LeaseId::new_v4());
    activation.confirm_code = activation.expected_confirm_code().unwrap();
    assert_eq!(activation.validate_shape().unwrap_err().code(), "manifest_instance_binding_required");
}
