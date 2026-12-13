use super::*;
use crate::clear::{
    BlackboxClearTicket, CLEAR_TICKET_SCHEMA, ClearTicketBody, clear_public_key_hex, sign_clear_ticket,
};
use spud_proto::Value;

fn key() -> SigningKey {
    SigningKey::from_bytes(&[3; 32])
}

fn body() -> ClearTicketV2Body {
    ClearTicketV2Body {
        schema: CLEAR_TICKET_V2_SCHEMA.into(),
        device: DeviceId::from_bytes([1; 32]),
        key_id: clear_key_id(&clear_public_key_hex(&key())),
        box_epoch: "0123456789abcdef".into(),
        proof_head: "ab".repeat(32),
        proof_seq: 9,
        state: ClearProofState::FullWaiting,
        cause: Some(ClearProofCause::Bytes),
        segment: 2,
        through_chain: "bc".repeat(32),
        file_sha256: "cd".repeat(32),
        file_bytes: 4096,
        protected_from_ms: -100,
        protected_to_ms: 800,
        clock_error_ms: 5,
        issued_ms: 1_000,
        expires_ms: 61_000,
        ticket_no: 7,
        request_id: "de".repeat(16),
    }
}

fn ticket() -> BlackboxClearTicketV2 {
    sign_clear_ticket_v2(body(), &key()).unwrap()
}

fn result(status: ClearResultStatus) -> BlackboxClearResultV2 {
    let body = body();
    let applied = status != ClearResultStatus::Refused;
    BlackboxClearResultV2 {
        schema: CLEAR_RESULT_V2_SCHEMA.into(),
        device: body.device,
        box_epoch: body.box_epoch,
        request_id: body.request_id,
        ticket_no: body.ticket_no,
        ticket_digest: "ef".repeat(32),
        segment: body.segment,
        file_sha256: body.file_sha256,
        status,
        refusal: (!applied).then_some(ClearRefusal::Paused),
        removed: i64::from(applied),
        pre_seq: Some(body.proof_seq),
        pre_head: Some(body.proof_head),
        post_seq: applied.then_some(10),
        post_head: applied.then(|| "fa".repeat(32)),
        accepted_ms: applied.then_some(1_200),
    }
}

#[test]
fn ticket_round_trips_and_verifies() {
    let signed = ticket();
    let decoded = BlackboxClearTicketV2::decode(&signed.encode().unwrap()).unwrap();
    assert_eq!(decoded, signed);
    let public_key = clear_public_key_hex(&key());
    let device = signed.body.device;
    for now in [signed.body.issued_ms, signed.body.expires_ms - 1] {
        decoded.verify(&public_key, &device, now).unwrap();
    }
    assert_eq!(decoded.verify(&public_key, &device, 999).unwrap_err().code(), "clear_not_yet_valid");
    assert_eq!(decoded.verify(&public_key, &device, 61_000).unwrap_err().code(), "clear_expired");
    assert_eq!(decoded.verify(&public_key, &DeviceId::from_bytes([2; 32]), 1_000).unwrap_err().code(), "clear_device");
    assert_eq!(decoded.verify("zz", &device, 1_000).unwrap_err().code(), "clear_key");
    assert_eq!(decoded.verify(&"00".repeat(32), &device, 1_000).unwrap_err().code(), "clear_key");

    let mut wrong_key_id = body();
    wrong_key_id.key_id = "cd".repeat(8);
    let wrong_key_id = sign_clear_ticket_v2(wrong_key_id, &key()).unwrap();
    assert_eq!(wrong_key_id.verify(&public_key, &device, 1_000).unwrap_err().code(), "clear_key_id");

    let signature = hex::decode(&decoded.signature).unwrap();
    let preimage = [decoded.body.signing_bytes().unwrap(), signature].concat();
    assert_eq!(decoded.digest().unwrap(), spud_proto::digest::sha256_hex(&preimage).as_str());
}

#[test]
fn canonical_body_and_result_golden_bytes() {
    let mut body = body();
    body.key_id = "0123456789abcdef".into();
    body.cause = None;
    let expected = concat!(
        "spudguard.blackbox.clear.sig.v2\0",
        r#"{"box_epoch":"0123456789abcdef","cause":null,"clock_error_ms":5,"#,
        r#""device":"0101010101010101010101010101010101010101010101010101010101010101","expires_ms":61000,"#,
        r#""file_bytes":4096,"file_sha256":"cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd","issued_ms":1000,"#,
        r#""key_id":"0123456789abcdef","proof_head":"abababababababababababababababababababababababababababababababab","#,
        r#""proof_seq":9,"protected_from_ms":-100,"protected_to_ms":800,"request_id":"dededededededededededededededede","#,
        r#""schema":"spudguard.blackbox.clear.v2","segment":2,"state":"full_waiting","#,
        r#""through_chain":"bcbcbcbcbcbcbcbcbcbcbcbcbcbcbcbcbcbcbcbcbcbcbcbcbcbcbcbcbcbcbcbc","ticket_no":7}"#,
    );
    assert_eq!(body.signing_bytes().unwrap(), expected.as_bytes());
    let nullable = sign_clear_ticket_v2(body, &key()).unwrap();
    assert_eq!(nullable.digest().unwrap(), "4e3d7599a67c3316ffc8ea34a516c18d875a71f8af0f8c84079082b19c5609fc");
    assert_eq!(BlackboxClearTicketV2::decode(&nullable.encode().unwrap()).unwrap(), nullable);

    let expected = concat!(
        r#"{"accepted_ms":1200,"box_epoch":"0123456789abcdef","device":"0101010101010101010101010101010101010101010101010101010101010101","#,
        r#""file_sha256":"cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd","post_head":"fafafafafafafafafafafafafafafafafafafafafafafafafafafafafafafafa","#,
        r#""post_seq":10,"pre_head":"abababababababababababababababababababababababababababababababab","pre_seq":9,"#,
        r#""removed":1,"request_id":"dededededededededededededededede","schema":"spudguard.blackbox.clear.result.v2","segment":2,"#,
        r#""status":"applied","ticket_digest":"efefefefefefefefefefefefefefefefefefefefefefefefefefefefefefefef","ticket_no":7}"#,
    );
    assert_eq!(result(ClearResultStatus::Applied).encode().unwrap(), expected.as_bytes());
}

#[test]
fn refused_results_golden_bytes() {
    let mut refused = result(ClearResultStatus::Refused);
    let expected = concat!(
        r#"{"box_epoch":"0123456789abcdef","device":"0101010101010101010101010101010101010101010101010101010101010101","#,
        r#""file_sha256":"cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd","#,
        r#""pre_head":"abababababababababababababababababababababababababababababababab","pre_seq":9,"#,
        r#""refusal":"clear_paused","removed":0,"request_id":"dededededededededededededededede","#,
        r#""schema":"spudguard.blackbox.clear.result.v2","segment":2,"status":"refused","#,
        r#""ticket_digest":"efefefefefefefefefefefefefefefefefefefefefefefefefefefefefefefef","ticket_no":7}"#,
    );
    assert_eq!(refused.encode().unwrap(), expected.as_bytes());
    assert_eq!(BlackboxClearResultV2::decode(expected.as_bytes()).unwrap(), refused);

    refused.refusal = Some(ClearRefusal::ProofUnready);
    refused.pre_seq = None;
    refused.pre_head = None;
    let expected = concat!(
        r#"{"box_epoch":"0123456789abcdef","device":"0101010101010101010101010101010101010101010101010101010101010101","#,
        r#""file_sha256":"cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd","#,
        r#""refusal":"clear_proof_unready","removed":0,"request_id":"dededededededededededededededede","#,
        r#""schema":"spudguard.blackbox.clear.result.v2","segment":2,"status":"refused","#,
        r#""ticket_digest":"efefefefefefefefefefefefefefefefefefefefefefefefefefefefefefefef","ticket_no":7}"#,
    );
    assert_eq!(refused.encode().unwrap(), expected.as_bytes());
    assert_eq!(BlackboxClearResultV2::decode(expected.as_bytes()).unwrap(), refused);
}

#[test]
fn every_ticket_field_is_bound_by_verification() {
    let ticket = ticket();
    let value = spud_proto::to_value(&ticket).unwrap();
    let alternate_fields = [
        ("schema", Value::from("spudguard.blackbox.clear.v3")),
        ("device", Value::from("02".repeat(32))),
        ("key_id", Value::from("ab".repeat(8))),
        ("box_epoch", Value::from("ab".repeat(8))),
        ("proof_head", Value::from("01".repeat(32))),
        ("proof_seq", Value::from(10_i64)),
        ("state", Value::from("recording")),
        ("cause", Value::Null),
        ("segment", Value::from(1_i64)),
        ("through_chain", Value::from("01".repeat(32))),
        ("file_sha256", Value::from("01".repeat(32))),
        ("file_bytes", Value::from(4097_i64)),
        ("protected_from_ms", Value::from(0_i64)),
        ("protected_to_ms", Value::from(801_i64)),
        ("clock_error_ms", Value::from(6_i64)),
        ("issued_ms", Value::from(1_001_i64)),
        ("expires_ms", Value::from(60_999_i64)),
        ("ticket_no", Value::from(8_i64)),
        ("request_id", Value::from("ab".repeat(16))),
    ];
    assert_eq!(value.get("body").unwrap().as_object().unwrap().len(), alternate_fields.len());
    let public_key = clear_public_key_hex(&key());
    for (field, replacement) in alternate_fields {
        let mut changed = value.clone();
        let fields = changed.as_object_mut().unwrap().get_mut("body").unwrap().as_object_mut().unwrap();
        assert_ne!(fields.insert(field.into(), replacement.clone()), Some(replacement), "{field}");
        let tampered: BlackboxClearTicketV2 = spud_proto::from_value(changed).unwrap();
        let code = if field == "schema" { "clear_schema" } else { "clear_signature" };
        assert_eq!(tampered.verify(&public_key, &ticket.body.device, 2_000).unwrap_err().code(), code, "{field}");
    }

    let mut bad_signature = ticket;
    bad_signature.signature = "00".repeat(64);
    assert_eq!(
        bad_signature.verify(&public_key, &bad_signature.body.device, 2_000).unwrap_err().code(),
        "clear_signature",
    );
}

#[test]
fn ticket_decode_rejects_shape_and_bounds() {
    let value = spud_proto::to_value(&ticket()).unwrap();
    let fields = value.get("body").unwrap().as_object().unwrap();
    for field in fields.keys() {
        let mut changed = value.clone();
        changed.as_object_mut().unwrap().get_mut("body").unwrap().as_object_mut().unwrap().remove(field);
        assert_eq!(
            BlackboxClearTicketV2::decode(&canonical::to_vec(&changed)).unwrap_err().code(),
            "clear_invalid",
            "{field}"
        );
    }

    let changes = [
        ("schema", Value::from("unrecognized"), "clear_schema"),
        ("state", Value::from("unrecognized"), "clear_invalid"),
        ("cause", Value::from("unrecognized"), "clear_invalid"),
        ("key_id", Value::from("a"), "clear_key_id"),
        ("box_epoch", Value::from("a"), "clear_epoch"),
        ("device", Value::from("a"), "clear_invalid"),
        ("proof_head", Value::from("a"), "clear_invalid"),
        ("through_chain", Value::from("a"), "clear_through_chain"),
        ("file_sha256", Value::from("a"), "clear_seal_digest"),
        ("request_id", Value::from("a"), "clear_request_id"),
        ("ticket_no", Value::from(0_i64), "clear_ticket_no"),
        ("segment", Value::from(0_i64), "clear_bounds"),
        ("file_bytes", Value::from(0_i64), "clear_bounds"),
        ("protected_from_ms", Value::from(801_i64), "clear_window_mismatch"),
        ("expires_ms", Value::from(61_001_i64), "clear_lifetime"),
        ("expires_ms", Value::from(1_000_i64), "clear_lifetime"),
        ("expires_ms", Value::from(999_i64), "clear_lifetime"),
        ("issued_ms", Value::from(i64::MIN), "clear_lifetime"),
        ("proof_seq", Value::from(i64::MAX as u64 + 1), "clear_integer_range"),
        ("proof_seq", Value::from(-1_i64), "clear_invalid"),
        ("clock_error_ms", Value::from(-1_i64), "clear_clock_unqualified"),
        ("extra", Value::Null, "clear_invalid"),
    ];
    for (field, replacement, code) in changes {
        let mut changed = value.clone();
        changed
            .as_object_mut()
            .unwrap()
            .get_mut("body")
            .unwrap()
            .as_object_mut()
            .unwrap()
            .insert(field.into(), replacement);
        assert_eq!(BlackboxClearTicketV2::decode(&canonical::to_vec(&changed)).unwrap_err().code(), code, "{field}");
    }

    for (field, code) in [
        ("key_id", "clear_key_id"),
        ("box_epoch", "clear_epoch"),
        ("device", "clear_invalid"),
        ("proof_head", "clear_invalid"),
        ("through_chain", "clear_through_chain"),
        ("file_sha256", "clear_seal_digest"),
        ("request_id", "clear_request_id"),
    ] {
        let mut changed = value.clone();
        let body = changed.as_object_mut().unwrap().get_mut("body").unwrap().as_object_mut().unwrap();
        let original = body.get(field).unwrap().as_str().unwrap();
        let uppercase = format!("A{}", &original[1..]);
        body.insert(field.into(), Value::from(uppercase));
        assert_eq!(BlackboxClearTicketV2::decode(&canonical::to_vec(&changed)).unwrap_err().code(), code, "{field}");
    }

    for replacement in ["0".repeat(127), "A".repeat(128)] {
        let mut changed = value.clone();
        changed.as_object_mut().unwrap().insert("signature".into(), Value::from(replacement));
        assert_eq!(BlackboxClearTicketV2::decode(&canonical::to_vec(&changed)).unwrap_err().code(), "clear_signature");
    }
    let mut extra_envelope = value.clone();
    extra_envelope.as_object_mut().unwrap().insert("extra".into(), Value::Null);
    let mut missing_signature = value;
    missing_signature.as_object_mut().unwrap().remove("signature");
    for invalid in [
        canonical::to_vec(&extra_envelope),
        canonical::to_vec(&missing_signature),
        br#"{"body":{},"body":{}}"#.to_vec(),
    ] {
        assert_eq!(BlackboxClearTicketV2::decode(&invalid).unwrap_err().code(), "clear_invalid");
    }

    let signed = ticket();
    let canonical = signed.encode().unwrap();
    let mut at_size_limit = canonical.clone();
    at_size_limit.resize(MAX_CLEAR_V2_BYTES, b' ');
    let padded = BlackboxClearTicketV2::decode(&at_size_limit).unwrap();
    assert_eq!(padded.digest().unwrap(), signed.digest().unwrap());
    assert_eq!(padded.encode().unwrap(), canonical);
    assert_ne!(at_size_limit, canonical);
    at_size_limit.push(b' ');
    assert_eq!(BlackboxClearTicketV2::decode(&at_size_limit).unwrap_err().code(), "clear_too_large");

    let mut shortest = body();
    shortest.protected_to_ms = shortest.protected_from_ms;
    shortest.expires_ms = shortest.issued_ms + 1;
    shortest.ticket_no = 1;
    shortest.segment = 1;
    shortest.file_bytes = 1;
    shortest.proof_seq = 0;
    shortest.clock_error_ms = 0;
    let shortest = sign_clear_ticket_v2(shortest, &key()).unwrap();
    BlackboxClearTicketV2::decode(&shortest.encode().unwrap()).unwrap();
}

#[test]
fn both_decoders_use_one_integer_range_code() {
    let ticket = String::from_utf8(ticket().encode().unwrap()).unwrap();
    let settlement = String::from_utf8(result(ClearResultStatus::Applied).encode().unwrap()).unwrap();
    for literal in ["9223372036854775808".to_owned(), "9".repeat(4_301)] {
        let ticket = ticket.replace(r#""proof_seq":9"#, &format!(r#""proof_seq":{literal}"#));
        let settlement = settlement.replace(r#""pre_seq":9"#, &format!(r#""pre_seq":{literal}"#));
        assert_eq!(BlackboxClearTicketV2::decode(ticket.as_bytes()).unwrap_err().code(), "clear_integer_range");
        assert_eq!(BlackboxClearResultV2::decode(settlement.as_bytes()).unwrap_err().code(), "clear_integer_range");
    }
}

#[test]
fn legacy_and_v2_have_distinct_schema_and_signature_domains() {
    let current = ticket();
    let legacy = sign_clear_ticket(
        ClearTicketBody {
            schema: CLEAR_TICKET_SCHEMA.into(),
            key_id: current.body.key_id.clone(),
            device: current.body.device,
            box_epoch: current.body.box_epoch.clone(),
            request_id: current.body.request_id.clone(),
            from_segment: current.body.segment,
            through_segment: current.body.segment,
            through_chain: current.body.through_chain.clone(),
            ticket_no: current.body.ticket_no,
            issued_ms: current.body.issued_ms,
            expires_ms: current.body.expires_ms,
        },
        &key(),
    )
    .unwrap();

    let legacy_bytes = canonical::to_vec_serialize(&legacy).unwrap();
    assert!(BlackboxClearTicketV2::decode(&legacy_bytes).is_err());
    let limits = Limits::with_max_bytes(MAX_CLEAR_V2_BYTES);
    assert!(spud_proto::from_slice::<BlackboxClearTicket>(&current.encode().unwrap(), &limits).is_err());

    let mut wrong_domain = current;
    let mut wrong_preimage = b"spudguard.blackbox.clear.sig.v1\0".to_vec();
    wrong_preimage.extend(v2::to_vec_serialize(&wrong_domain.body, &V2_LIMITS).unwrap());
    wrong_domain.signature = hex::encode(key().sign(&wrong_preimage).to_bytes());
    assert_eq!(
        wrong_domain.verify(&clear_public_key_hex(&key()), &wrong_domain.body.device, 2_000).unwrap_err().code(),
        "clear_signature"
    );
}

#[test]
fn result_round_trips_and_rejects_each_inconsistent_field() {
    for &status in ClearResultStatus::ALL {
        let result = result(status);
        assert_eq!(BlackboxClearResultV2::decode(&result.encode().unwrap()).unwrap(), result);
        let value = spud_proto::to_value(&result).unwrap();
        let applied = status != ClearResultStatus::Refused;
        let cases = [
            ("refusal", Some(Value::from("clear_paused")), !applied),
            ("pre_seq", Some(Value::from(9_i64)), true),
            ("pre_head", Some(Value::from("ab".repeat(32))), true),
            ("post_seq", Some(Value::from(10_i64)), applied),
            ("post_head", Some(Value::from("fa".repeat(32))), applied),
            ("accepted_ms", Some(Value::from(1_200_i64)), applied),
        ];
        for (field, replacement, present) in cases {
            let mut changed = value.clone();
            let fields = changed.as_object_mut().unwrap();
            assert_eq!(fields.contains_key(field), present);
            if present {
                fields.remove(field);
            } else {
                fields.insert(field.into(), replacement.unwrap());
            }
            assert_eq!(
                BlackboxClearResultV2::decode(&canonical::to_vec(&changed)).unwrap_err().code(),
                "clear_invalid",
                "{status:?} {field}"
            );
            changed.as_object_mut().unwrap().insert(field.into(), Value::Null);
            assert_eq!(
                BlackboxClearResultV2::decode(&canonical::to_vec(&changed)).unwrap_err().code(),
                "clear_invalid",
                "{status:?} {field} null"
            );
        }
        for removed in [-1, 1 - i64::from(applied), 2] {
            let mut changed = value.clone();
            changed.as_object_mut().unwrap().insert("removed".into(), Value::from(removed));
            assert_eq!(
                BlackboxClearResultV2::decode(&canonical::to_vec(&changed)).unwrap_err().code(),
                "clear_invalid"
            );
        }
    }
}

#[test]
fn result_pre_pair_is_optional_only_for_proof_unready_refusal() {
    for &status in ClearResultStatus::ALL {
        let mut result = result(status);
        result.pre_seq = None;
        result.pre_head = None;
        assert_eq!(result.encode().unwrap_err().code(), "clear_invalid");
        let bytes = canonical::to_vec_serialize(&result).unwrap();
        assert_eq!(BlackboxClearResultV2::decode(&bytes).unwrap_err().code(), "clear_invalid");
    }

    let mut refused = result(ClearResultStatus::Refused);
    refused.refusal = Some(ClearRefusal::ProofUnready);
    assert_eq!(BlackboxClearResultV2::decode(&refused.encode().unwrap()).unwrap(), refused);
    let value = spud_proto::to_value(&refused).unwrap();
    for (field, partner) in [("pre_seq", "pre_head"), ("pre_head", "pre_seq")] {
        let mut changed = value.clone();
        changed.as_object_mut().unwrap().remove(field);
        assert_eq!(BlackboxClearResultV2::decode(&canonical::to_vec(&changed)).unwrap_err().code(), "clear_invalid");
        changed.as_object_mut().unwrap().remove(partner);
        changed.as_object_mut().unwrap().insert(field.into(), Value::Null);
        assert_eq!(BlackboxClearResultV2::decode(&canonical::to_vec(&changed)).unwrap_err().code(), "clear_invalid");
    }
}

#[test]
fn result_decode_is_strict_and_refusals_are_closed() {
    let mut refused = result(ClearResultStatus::Refused);
    for &code in ClearRefusal::ALL {
        refused.refusal = Some(code);
        let encoded = refused.encode().unwrap();
        let value = v2::parse(&encoded, &V2_LIMITS).unwrap();
        assert_eq!(value.get("refusal").unwrap().as_str().unwrap(), code.code());
        assert_eq!(BlackboxClearResultV2::decode(&encoded).unwrap(), refused);
    }
    let value = spud_proto::to_value(&refused).unwrap();
    for field in value.as_object().unwrap().keys() {
        let mut missing = value.clone();
        missing.as_object_mut().unwrap().remove(field);
        assert!(BlackboxClearResultV2::decode(&canonical::to_vec(&missing)).is_err(), "{field}");
    }
    for (field, replacement) in [
        ("status", Value::from("unrecognized")),
        ("refusal", Value::from("clear_unrecognized")),
        ("refusal", spud_proto::to_value(&std::collections::BTreeMap::from([("clear_paused", Value::Null)])).unwrap()),
        ("ticket_digest", Value::from("AB".repeat(32))),
        ("pre_head", Value::from("ab")),
        ("extra", Value::Null),
    ] {
        let mut changed = value.clone();
        changed.as_object_mut().unwrap().insert(field.into(), replacement);
        assert_eq!(
            BlackboxClearResultV2::decode(&canonical::to_vec(&changed)).unwrap_err().code(),
            "clear_invalid",
            "{field}"
        );
    }
    let oversized = vec![b' '; MAX_CLEAR_V2_BYTES + 1];
    assert_eq!(BlackboxClearResultV2::decode(&oversized).unwrap_err().code(), "clear_too_large");
}

#[test]
fn proof_labels_round_trip_as_strings() {
    for &state in ClearProofState::ALL {
        let mut body = body();
        body.state = state;
        for &cause in ClearProofCause::ALL {
            body.cause = Some(cause);
            let ticket = sign_clear_ticket_v2(body.clone(), &key()).unwrap();
            let value = spud_proto::to_value(&ticket.body).unwrap();
            assert_eq!(value.get("state").unwrap().as_str(), Some(state.code()));
            assert_eq!(value.get("cause").unwrap().as_str(), Some(cause.code()));
            assert_eq!(BlackboxClearTicketV2::decode(&ticket.encode().unwrap()).unwrap(), ticket);
        }
    }
}

#[test]
fn closed_wire_labels_are_literal() {
    macro_rules! assert_codes {
        ($kind:ty, [$($code:literal),+ $(,)?]) => {{
            let expected = [$($code),+];
            assert_eq!(<$kind>::ALL.len(), expected.len());
            for (&value, code) in <$kind>::ALL.iter().zip(expected) {
                assert_eq!(value.code(), code);
                assert_eq!(<$kind>::parse(code), Some(value));
                assert_eq!(spud_proto::to_value(&value).unwrap().as_str(), Some(code));
            }
        }};
    }

    assert_codes!(ClearProofState, ["recording", "clear_wanted", "full_waiting", "paused_free_space"]);
    assert_codes!(ClearProofCause, ["bytes", "segments", "free_space"]);
    assert_codes!(ClearResultStatus, ["applied", "already_applied", "refused"]);
    assert_codes!(
        ClearRefusal,
        [
            "clear_invalid",
            "clear_too_large",
            "clear_integer_range",
            "clear_schema",
            "clear_no_key",
            "clear_key",
            "clear_key_id",
            "clear_signature",
            "clear_device",
            "clear_request_id",
            "clear_ticket_no",
            "clear_lifetime",
            "clear_not_yet_valid",
            "clear_epoch",
            "clear_replayed",
            "clear_pull_active",
            "clear_operator_hold",
            "clear_disabled",
            "clear_intent_pending",
            "clear_paused",
            "clear_floor_unknown",
            "clear_head_mismatch",
            "clear_seq_mismatch",
            "clear_state_mismatch",
            "clear_cause_mismatch",
            "clear_pressure_unproven",
            "clear_bounds",
            "clear_through_chain",
            "clear_chain_mismatch",
            "clear_seal_unreadable",
            "clear_seal_digest",
            "clear_window_mismatch",
            "clear_retention_window",
            "clear_clock_unqualified",
            "clear_rate_limit",
            "clear_expired",
            "clear_proof_unready",
            "clear_epoch_unclean",
        ]
    );
}
