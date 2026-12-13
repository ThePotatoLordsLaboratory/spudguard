use spud_execd::nft::{decode, decode_meter};
const DHCP: &[u8] = include_bytes!("fixtures/live-nft-1.1.7/meter-dhcp.json");
const TEL: &[u8] = include_bytes!("fixtures/live-nft-1.1.7/meter-tel.json");
#[test]
fn captured_forms_and_complete_lease() {
    spud_response::denylist::enable_test_site();
    assert_eq!(decode_meter(DHCP).unwrap()[0].expires, 7199);
    assert_eq!(decode_meter(TEL).unwrap()[0].expires, 599);
    let raw = include_bytes!("fixtures/live-nft-1.1.7/lease-readback.json");
    let empty = decode(raw).unwrap();
    let mut full = spud_proto::strict::parse(raw, &spud_proto::strict::Limits::FIXTURE).unwrap();
    for capture in [DHCP, TEL] {
        let v = spud_proto::strict::parse(capture, &spud_proto::strict::Limits::FIXTURE).unwrap();
        let set = &v.get("nftables").unwrap().as_array().unwrap()[1];
        let name = set.get("set").unwrap().get("name").unwrap();
        if let spud_proto::Value::Object(root) = &mut full
            && let spud_proto::Value::Array(entries) = root.get_mut("nftables").unwrap()
        {
            let entry = entries.iter_mut().find(|e| e.get("set").and_then(|s| s.get("name")) == Some(name)).unwrap();
            *entry = set.clone();
        }
    }
    let populated = decode(spud_proto::canonical(&full).unwrap().as_bytes()).unwrap();
    assert_eq!(empty.static_digest, populated.static_digest);
    assert_eq!(populated.elements["dhcp_rate"].len(), 1);
}
#[test]
fn unknown_meter_forms_refuse() {
    spud_response::denylist::enable_test_site();
    for (from, to) in [
        ("\"rate\": 4", "\"rate\": 5"),
        ("\"expires\": 7199", "\"expires\": 7201"),
        ("\"burst\": 4", "\"over\": true, \"burst\": 4"),
        ("\"count\": 1", "\"count\": 2"),
        ("\"val\": \"tap9901i0\"", "\"val\": [\"tap9901i0\"]"),
    ] {
        let changed = std::str::from_utf8(DHCP).unwrap().replace(from, to);
        assert_ne!(changed.as_bytes(), DHCP);
        assert!(decode_meter(changed.as_bytes()).is_err());
    }
}

proptest::proptest! {
    #[test]
    fn bounded_unknown_input_never_panics(raw in proptest::collection::vec(proptest::prelude::any::<u8>(), 0..4096)) {
        let _ = decode_meter(&raw);
        let _ = decode(&raw);
    }
}

#[test]
fn libnftables_113_real_captures_and_unknown_count() {
    let lease = include_bytes!("fixtures/live-nft-1.1.3/lease-readback.json");
    let base = decode(lease).unwrap();
    assert_eq!(base.elements["q_out"][0].timeout, 6);
    let mut full = spud_proto::strict::parse(lease, &spud_proto::strict::Limits::FIXTURE).unwrap();
    for raw in [
        include_bytes!("fixtures/live-nft-1.1.3/meter-dhcp.json").as_slice(),
        include_bytes!("fixtures/live-nft-1.1.3/meter-tel.json").as_slice(),
    ] {
        let capture = spud_proto::strict::parse(raw, &spud_proto::strict::Limits::FIXTURE).unwrap();
        let set = &capture.get("nftables").unwrap().as_array().unwrap()[1];
        let name = set.get("set").unwrap().get("name").unwrap();
        if let spud_proto::Value::Object(root) = &mut full
            && let spud_proto::Value::Array(entries) = root.get_mut("nftables").unwrap()
        {
            *entries.iter_mut().find(|e| e.get("set").and_then(|s| s.get("name")) == Some(name)).unwrap() = set.clone();
        }
        let meter = decode_meter(raw).unwrap();
        assert_eq!(meter.len(), 1);
        assert_eq!(meter[0].port, "tap9901i0");
        let text = std::str::from_utf8(raw).unwrap();
        for count in ["2", "null", "-1"] {
            let changed = text.replace("\"size\": 65535", &format!("\"count\": {count}, \"size\": 65535"));
            assert!(decode_meter(changed.as_bytes()).is_err());
        }
    }
    let populated = decode(spud_proto::canonical(&full).unwrap().as_bytes()).unwrap();
    assert_eq!(base.static_digest, populated.static_digest);
    assert_eq!(populated.elements["dhcp_rate"].len(), 1);
    assert_eq!(populated.elements["tel_rate"].len(), 1);
}
