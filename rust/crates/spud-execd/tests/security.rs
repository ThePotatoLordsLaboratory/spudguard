#![forbid(unsafe_code)]
use spud_execd::{bridge, pve};
use spud_proto::{
    strict::Limits,
    types::{LeaseMode, QuarantineLevel},
};
use spud_response::{allowance, denylist::Denylist, registry::RegistryTarget};
fn target() -> RegistryTarget {
    spud_proto::from_slice(include_bytes!("fixtures/target.json"), &Limits::MANIFEST).unwrap()
}
fn config() -> String {
    "name: fixture-guest\nsmbios1: uuid=00000000-0000-4000-8000-000000000001\nnet0: virtio=02:00:00:00:01:02,bridge=vmbr0\n".into()
}
#[test]
fn current_section_ignores_snapshot_but_rejects_current_passthrough() {
    spud_response::denylist::enable_test_site();
    let t = target();
    pve::check(config().as_bytes(), &t, "hv2.example.test").unwrap();
    let mut text = config();
    text.push_str("[old]\nargs: -netdev user\n");
    pve::check(text.as_bytes(), &t, "hv2.example.test").unwrap();
    for extra in [
        "args: -netdev user\n",
        "hostpci0: fixture\n",
        "usb0: fixture\n",
        "virtiofs0: fixture\n",
        "hookscript: fixture\n",
        "net1: virtio=02:00:00:00:00:03,bridge=vmbr0\n",
    ] {
        let text = config() + extra;
        assert!(pve::check(text.as_bytes(), &t, "hv2.example.test").is_err());
    }
}
#[test]
fn live_identity_and_protected_guests_are_independently_checked() {
    spud_response::denylist::enable_test_site();
    let mut t = target();
    assert!(pve::check(config().replace("fixture-guest", "other").as_bytes(), &t, "hv2.example.test").is_err());
    assert!(
        pve::check(config().replace("02:00:00:00:01:02", "02:00:00:00:01:03").as_bytes(), &t, "hv2.example.test")
            .is_err()
    );
    assert!(pve::check(config().as_bytes(), &t, "hv3.example.test").is_err());
    t.vmid = 727;
    assert!(pve::check(config().as_bytes(), &t, "hv2.example.test").is_err());
    assert!(bridge::Port::for_target(&t, 0).is_err());
}
#[test]
fn batches_only_registered_ports_and_exact_compiled_allowances() {
    spud_response::denylist::enable_test_site();
    let t = target();
    let set = allowance::resolve(&t, QuarantineLevel::Q2, &[], &Denylist::compiled()).unwrap();
    let b = bridge::Batch::build(&t, set.clone(), LeaseMode::Lease, Some(120)).unwrap();
    assert_eq!(b.ports()[0].as_str(), "tap9901i0");
    assert_eq!(b.seconds(), Some(120));
    assert!(bridge::Port::for_target(&t, 1).is_err());
    let mut tampered = set;
    tampered.elements.clear();
    assert!(bridge::Batch::build(&t, tampered, LeaseMode::Lease, Some(120)).is_err());
    assert!(bridge::parse_readback(br#"{"nftables":[],"nftables":[]}"#).is_err());
    assert!(bridge::parse_readback(&vec![b' '; 1048577]).is_err());
}
proptest::proptest! {#[test]fn current_config_parser_never_panics(raw in proptest::collection::vec(proptest::num::u8::ANY,0..70000)){let _=pve::current(&raw);}#[test]fn fixed_record_parser_never_panics(raw in proptest::collection::vec(proptest::num::u8::ANY,0..100)){let _=spud_execd::record::AdmittedRecord::parse(&raw);}}
#[test]
fn independent_unsigned_preimage_vectors() {
    spud_response::denylist::enable_test_site();
    let v =
        spud_proto::strict::parse(include_bytes!("vectors/sshsig-unsigned-preimage-vectors.json"), &Limits::FIXTURE)
            .unwrap();
    let vectors = v.get("vectors").and_then(|v| v.as_array()).unwrap();
    assert_eq!(vectors.len(), 12);
    let mut payloads = 0;
    for v in vectors {
        let s = |name| v.get(name).and_then(|x| x.as_str()).unwrap();
        let msg = hex::decode(s("message_hex")).unwrap();
        let alg = match s("hash_algorithm") {
            "sha256" => spud_execd::sshsig::HashAlg::Sha256,
            "sha512" => spud_execd::sshsig::HashAlg::Sha512,
            _ => panic!("fixture hash"),
        };
        let h = alg.digest(&msg);
        assert_eq!(hex::encode(&h), s("message_digest_hex"));
        let data = spud_execd::sshsig::signed_data(s("namespace").as_bytes(), alg, &h);
        assert_eq!(hex::encode(&data), s("sshsig_signed_data_hex"));
        let vetted = ssh_key::SshSig::signed_data(
            s("namespace"),
            match alg {
                spud_execd::sshsig::HashAlg::Sha256 => ssh_key::HashAlg::Sha256,
                spud_execd::sshsig::HashAlg::Sha512 => ssh_key::HashAlg::Sha512,
            },
            &msg,
        )
        .unwrap();
        assert_eq!(vetted, data);
        for c in v.get("authenticator_cases").and_then(|v| v.as_array()).unwrap() {
            let flags = c.get("flags").and_then(|x| x.as_u64()).unwrap() as u8;
            let counter = c.get("counter").and_then(|x| x.as_u64()).unwrap() as u32;
            let a = spud_execd::sshsig::authenticator_payload(b"ssh:", flags, counter, &data);
            assert_eq!(hex::encode(a), c.get("signed_authenticator_payload_hex").and_then(|x| x.as_str()).unwrap());
            payloads += 1;
        }
    }
    assert_eq!(payloads, 84);
}
#[test]
fn p256_crypto_and_authenticated_flags_are_checked() {
    spud_response::denylist::enable_test_site();
    use p256::ecdsa::signature::Signer as _;
    use spud_execd::sshsig::*;
    let key = p256::ecdsa::SigningKey::from_slice(&[9; 32]).unwrap();
    let point = key.verifying_key().to_sec1_point(false);
    let public_key =
        SkPublicKey::EcdsaP256 { point: point.as_bytes().try_into().unwrap(), application: b"ssh:".to_vec() };
    let message = b"synthetic-fixture";
    let alg = HashAlg::Sha256;
    let t = signed_data(b"fixture", alg, &alg.digest(message));
    let a = authenticator_payload(b"ssh:", 5, 1, &t);
    let signature: p256::ecdsa::Signature = key.sign(&a);
    let (r, s) = signature.split_bytes();
    let mut e = Envelope {
        public_key_blob: public_key.to_blob(),
        public_key,
        namespace: "fixture".into(),
        hash_alg: alg,
        signature: SkSignature::EcdsaP256 { r: r.into(), s: s.into(), flags: 5, counter: 1 },
    };
    let decoded = Envelope::from_armored(armor(&e.to_bytes()).as_bytes()).unwrap();
    verify(&decoded, "fixture", message, FlagPolicy { require_up: true, require_uv: true }).unwrap();
    if let SkSignature::EcdsaP256 { flags, .. } = &mut e.signature {
        *flags = 1;
    }
    assert_eq!(
        verify(&e, "fixture", message, FlagPolicy { require_up: true, require_uv: true }).unwrap_err().code(),
        "invalid_signature"
    );
}
proptest::proptest! {#[test]fn sshsig_parser_never_panics(raw in proptest::collection::vec(proptest::num::u8::ANY,0..25000)){let _=spud_execd::sshsig::Envelope::from_armored(&raw);let _=spud_execd::sshsig::Envelope::parse(&raw);}}

#[test]
fn readiness_smbios_identity_cannot_be_omitted_or_duplicated() {
    spud_response::denylist::enable_test_site();
    let mut t = target();
    t.smbios_uuid = None;
    assert_eq!(pve::check(config().as_bytes(), &t, "hv2.example.test").unwrap_err().code(), "registry_smbios_uuid");
    let t = target();
    for fields in [
        "uuid=00000000-0000-4000-8000-000000000001,uuid=00000000-0000-4000-8000-000000000002",
        "uuid=00000000-0000-4000-8000-000000000002,uuid=00000000-0000-4000-8000-000000000001",
    ] {
        let raw = config().replace("uuid=00000000-0000-4000-8000-000000000001", fields);
        assert_eq!(pve::check(raw.as_bytes(), &t, "hv2.example.test").unwrap_err().code(), "identity_mismatch");
    }
}
