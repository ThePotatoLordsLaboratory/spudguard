use super::*;

fn audit(over: &[(&str, Value)]) -> Vec<u8> {
    let event_id = format!("evt-{}", "a".repeat(64));
    let mut m = Map::new();
    m.insert("schema".into(), TRUENAS_AUDIT_CONTEXT_SCHEMA.into());
    m.insert("id".into(), audit_context_id("store-a", &event_id).into());
    m.insert("server".into(), "store-a".into());
    m.insert("service".into(), "SYSTEM".into());
    m.insert("event_id".into(), event_id.into());
    m.insert("audit_id".into(), "00000000-0000-4000-8000-0000000000a1".into());
    m.insert("time".into(), Value::from(1_767_225_600));
    m.insert("success".into(), Value::Bool(true));
    m.insert("state".into(), "ok".into());
    m.insert("select".into(), "detail".into());
    m.insert("username".into(), "root".into());
    m.insert("user_id".into(), Value::from(0));
    m.insert("action".into(), "/usr/bin/example-job".into());
    m.insert("action_note".into(), "arguments_dropped".into());
    m.insert("session".into(), "42".into());
    m.insert("address".into(), "192.0.2.10".into());
    for (k, v) in over {
        m.insert((*k).into(), v.clone());
    }
    spud_proto::canonical::to_vec(&Value::Object(m))
}

fn code(r: Result<impl std::fmt::Debug, Rejected>) -> &'static str {
    r.unwrap_err().code()
}

#[test]
fn an_audit_context_record_is_checked_exactly() {
    let r = check_audit_context(&audit(&[])).unwrap();
    assert_eq!(r.username.as_deref(), Some("root"));
    assert_eq!(r.action.as_deref(), Some("/usr/bin/example-job"));
    assert_eq!((r.user_id, r.success, r.state.as_str()), (Some(0), true, "ok"));
    // Every member present; nothing more.
    let mut extra = audit(&[]);
    extra.pop();
    extra.extend_from_slice(br#","zz":1}"#);
    assert_eq!(code(check_audit_context(&extra)), "record_shape");
    // The id is the producer's.
    assert_eq!(code(check_audit_context(&audit(&[("id", "0".repeat(64).into())]))), "record_id_mismatch");
    // Bounds and forms.
    for (k, v) in [
        ("username", Value::from("a".repeat(129))),
        ("username", Value::from("ro\u{7}ot")),
        ("username", Value::from("")),
        ("user_id", Value::from(4_294_967_295i64)),
        ("user_id", Value::from(-1)),
        ("action", Value::from("/bin/sh -c x")),
        ("action", Value::from("PASSWORD=x")),
        ("action", Value::from("--flag")),
        ("address", Value::from("192.0.2.010")),
        ("address", Value::from("192.0.2.10:22")),
        ("session", Value::from("s".repeat(129))),
        ("state", Value::from("guessed")),
        ("select", Value::from("everything")),
        ("service", Value::from("MIDDLEWARE")),
        ("time", Value::from_f64(1.5).unwrap()),
    ] {
        assert_eq!(code(check_audit_context(&audit(&[(k, v.clone())]))), "record_shape", "{k} {v:?}");
    }
    // Values only when read; a refused action has none.
    let none = [
        ("select", Value::Null),
        ("username", Value::Null),
        ("user_id", Value::Null),
        ("action", Value::Null),
        ("action_note", Value::Null),
        ("session", Value::Null),
        ("address", Value::Null),
    ];
    let mut skipped = none.to_vec();
    skipped.push(("state", "skipped".into()));
    assert_eq!(check_audit_context(&audit(&skipped)).unwrap().state, "skipped");
    let mut leaked = skipped.clone();
    leaked.push(("username", "root".into()));
    assert_eq!(code(check_audit_context(&audit(&leaked))), "record_shape");
    assert_eq!(code(check_audit_context(&audit(&[("action_note", "refused".into())]))), "record_shape");
    assert!(check_audit_context(&audit(&[("action_note", "refused".into()), ("action", Value::Null)])).is_ok());
    assert_eq!(code(check_audit_context(&audit(&[("select", Value::Null)]))), "record_shape");
    // Another version, another schema, too large, not JSON.
    assert_eq!(
        code(check_audit_context(&audit(&[("schema", "spudguard.truenas-audit-context.v2".into())]))),
        "schema_version_unknown"
    );
    assert_eq!(code(check_audit_context(&audit(&[("schema", "spudguard.other.v1".into())]))), "schema_unexpected");
    assert_eq!(code(check_audit_context(&vec![b' '; MAX_LINE + 1])), "record_too_large");
    assert_eq!(code(check_audit_context(b"{")), "record_json_invalid");
}

fn gateway(over: &[(&str, Value)]) -> Vec<u8> {
    let event_id = format!("evt-{}", "b".repeat(64));
    let mut m = Map::new();
    m.insert("schema".into(), GATEWAY_EVENT_CONTEXT_SCHEMA.into());
    m.insert("id".into(), gateway_context_id(&event_id).into());
    m.insert("event_id".into(), event_id.into());
    m.insert("class".into(), "203".into());
    m.insert("direction".into(), "reply_like".into());
    m.insert("direction_reason".into(), "well_known_service_port".into());
    m.insert("class_title".into(), Value::Null);
    m.insert("extension_keys".into(), Value::Null);
    for (k, v) in over {
        m.insert((*k).into(), v.clone());
    }
    spud_proto::canonical::to_vec(&Value::Object(m))
}

#[test]
fn a_gateway_context_record_is_checked_exactly() {
    let r = check_gateway_context(&gateway(&[])).unwrap();
    assert_eq!((r.direction.as_deref(), r.direction_reason.as_deref()), (Some("reply_like"), Some("well_known_service_port")));
    let unnamed = [
        ("class", Value::from("412")),
        ("direction", Value::Null),
        ("direction_reason", Value::Null),
        ("class_title", Value::from("Example Event Title")),
        ("extension_keys", Value::Array(vec!["UNIFIcategory".into(), "dst".into(), "src".into()])),
    ];
    let r = check_gateway_context(&gateway(&unnamed)).unwrap();
    assert_eq!(r.class_title.as_deref(), Some("Example Event Title"));
    assert_eq!(r.extension_keys.unwrap().len(), 3);
    for over in [
        vec![("direction_reason", Value::from("not_both_private"))],
        vec![("direction", Value::from("not_reply_like"))],
        vec![("direction_reason", Value::Null)],
        vec![("class", Value::from("412"))],
        vec![("class", Value::from("0203"))],
        vec![("class_title", Value::from(" padded"))],
        vec![("class_title", Value::from("caf\u{e9}"))],
        vec![("extension_keys", Value::Array(vec!["src".into(), "dst".into()]))],
        vec![("extension_keys", Value::Array(vec!["src".into(), "src".into()]))],
        vec![("extension_keys", Value::Array(vec!["has space".into()]))],
        vec![("extension_keys", Value::Array((0..33).map(|i| Value::from(format!("k{i:02}"))).collect()))],
        vec![("class", Value::from("412")), ("direction", Value::Null), ("direction_reason", Value::Null)],
    ] {
        assert_eq!(code(check_gateway_context(&gateway(&over))), "record_shape", "{over:?}");
    }
    assert!(
        check_gateway_context(&gateway(&[
            ("direction", "not_reply_like".into()),
            ("direction_reason", "destination_port_low".into())
        ]))
        .is_ok()
    );
    assert_eq!(code(check_gateway_context(&gateway(&[("id", "1".repeat(64).into())]))), "record_id_mismatch");
}

#[test]
fn a_late_reply_between_site_machines_is_reply_like() {
    // A server's reply from its service port to a client's ephemeral port, both private.
    assert_eq!(
        reply_shape(Some("10.0.0.0"), Some(22), Some("192.168.0.0"), Some(50514), "tcp", &[]),
        ("reply_like", "well_known_service_port")
    );
    assert_eq!(
        reply_shape(Some("172.16.0.0"), Some(445), Some("10.0.0.0"), Some(49152), "tcp", &[]),
        ("reply_like", "well_known_service_port")
    );
    // A site-declared service port above 1023.
    assert_eq!(
        reply_shape(Some("192.168.0.0"), Some(9443), Some("10.0.0.0"), Some(60000), "tcp", &[9443]),
        ("reply_like", "site_service_port")
    );
    assert_eq!(
        reply_shape(Some("fd00::1"), Some(2049), Some("fd00::2"), Some(40000), "udp", &[2049]),
        ("reply_like", "site_service_port")
    );
}

#[test]
fn an_attempt_is_not_reply_like_unless_it_chooses_a_low_source_port() {
    // An ordinary attempt: a high source port to a service port.
    assert_eq!(
        reply_shape(Some("10.0.0.0"), Some(51515), Some("192.168.0.0"), Some(22), "tcp", &[]),
        ("not_reply_like", "destination_port_low")
    );
    // From outside the site.
    assert_eq!(
        reply_shape(Some("198.51.100.7"), Some(22), Some("10.0.0.0"), Some(50000), "tcp", &[]),
        ("not_reply_like", "not_both_private")
    );
    assert_eq!(
        reply_shape(Some("10.0.0.0"), Some(22), Some("203.0.113.9"), Some(50000), "tcp", &[]),
        ("not_reply_like", "not_both_private")
    );
    // Shared, link-local and loopback addresses are not private here.
    assert_eq!(
        reply_shape(Some("100.64.0.1"), Some(22), Some("10.0.0.0"), Some(50000), "tcp", &[]).1,
        "not_both_private"
    );
    assert_eq!(reply_shape(Some("fe80::1"), Some(22), Some("fd00::2"), Some(50000), "tcp", &[]).1, "not_both_private");
    // High to high, not declared.
    assert_eq!(
        reply_shape(Some("10.0.0.0"), Some(40000), Some("192.168.0.0"), Some(50000), "udp", &[9443]),
        ("not_reply_like", "source_port_not_service")
    );
    // No ports, or a transport without ports.
    assert_eq!(reply_shape(Some("10.0.0.0"), None, Some("192.168.0.0"), Some(50000), "tcp", &[]).1, "ports_missing");
    assert_eq!(reply_shape(Some("10.0.0.0"), Some(22), Some("192.168.0.0"), Some(50000), "icmp", &[]).1, "ports_missing");
    // The limit of a shape rule: a packet sent on purpose from a chosen low source port to a
    // client's high port looks exactly like a late reply and is marked so. The mark is context;
    // the event is kept whole.
    assert_eq!(
        reply_shape(Some("10.0.0.0"), Some(53), Some("192.168.0.0"), Some(4444), "udp", &[]),
        ("reply_like", "well_known_service_port")
    );
}
