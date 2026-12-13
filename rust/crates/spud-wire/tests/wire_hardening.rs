//! Adversarial checks at the crate's public edges: frames, identity, sequences and clocks.
//! Offline: handshakes are pumped through memory, and nothing is read from disk.
#![forbid(unsafe_code)]
use bytes::{Bytes, BytesMut};
use ed25519_dalek::SigningKey;
use proptest::prelude::*;
use rcgen::{BasicConstraints, CertificateParams, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair, KeyUsagePurpose};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
use spud_proto::{Sha256Hex, Value, frame, map_of};
use spud_wire::{
    backoff::{Backoff, Jitter},
    clear::{self, ClearTicketBody, clear_key_id, clear_public_key_hex, sign_clear_ticket},
    clear_v2::{
        BlackboxClearResultV2, BlackboxClearTicketV2, CLEAR_RESULT_V2_SCHEMA, CLEAR_TICKET_V2_SCHEMA, ClearProofState,
        ClearResultStatus, ClearTicketV2Body, sign_clear_ticket_v2,
    },
    codec::WireCodec,
    commit::{CommitStore, accept},
    enroll::{
        DeviceKey, Ed25519GrantAuthority, GRANT_SCHEMA, Grant, SignedGrant, build_enroll, sign_grant, verify_enroll,
    },
    error::WireError,
    ids::{AssetId, DeviceId, DeviceStatus, StreamName},
    limits::{ALPN_ENROLL, ALPN_WIRE, MAX_FRAME_BYTES, MAX_SEQUENCE, SessionLimits},
    msg::{CommitAck, Data, EventRecord, Heartbeat, Message, WIRE_V2_LIMITS, WireEvent},
    tls::*,
};
use std::{io::Cursor, sync::Arc};
use tokio_util::codec::Decoder;

// ---- fixtures ----

fn policy() -> Sha256Hex {
    spud_proto::digest::sha256_hex(b"policy")
}

fn record(body: Value) -> EventRecord {
    EventRecord {
        source: "journal".into(),
        boot_id: None,
        cursor: None,
        observed_ms: 1,
        received_ms: 1,
        truncated: false,
        gap: false,
        body,
    }
}

fn batch(device: DeviceId, epoch: i64, first: i64, n: i64) -> Data {
    let events = (first..first + n).map(|s| WireEvent::new(s, record(Value::Object(map_of([("n", s)])))).unwrap());
    Data::new(device, epoch, StreamName::new("telemetry").unwrap(), policy(), events.collect()).unwrap()
}

fn one_event(body: Value) -> Result<Vec<u8>, WireError> {
    let event = WireEvent::new(1, record(body))?;
    let data = Data::new(DeviceId::from_bytes([1; 32]), 1, StreamName::new("telemetry")?, policy(), vec![event])?;
    Message::Data(data).encode()
}

/// A payload behind its own length, with no check on what it says.
fn framed(payload: &[u8]) -> BytesMut {
    BytesMut::from(frame::encode(payload).unwrap().as_slice())
}

fn decode_once(bytes: &[u8]) -> Result<Option<Message>, &'static str> {
    WireCodec::default().decode(&mut BytesMut::from(bytes)).map_err(|e| e.code())
}

// ---- frames ----

#[test]
fn a_refused_length_reserves_nothing_and_ends_the_stream() {
    let beyond = u32::try_from(MAX_FRAME_BYTES).unwrap() + 1;
    for (len, code) in [
        (0, "frame_empty"),
        (beyond, "frame_too_large"),
        (1 << 31, "frame_too_large"),
        (u32::MAX - 4, "frame_too_large"), // header + length must not wrap
        (u32::MAX, "frame_too_large"),
    ] {
        let mut codec = WireCodec::default();
        let mut buf = BytesMut::from(&len.to_be_bytes()[..]);
        assert_eq!(codec.decode(&mut buf).unwrap_err().code(), code, "{len}");
        assert!(buf.capacity() < 1024, "{len} reserved {}", buf.capacity());
        // Nothing after it is read, not even a good frame or a clean end.
        let mut good = framed(&Message::Heartbeat(Heartbeat { at_ms: 1 }).encode().unwrap());
        assert_eq!(codec.decode(&mut good).unwrap_err().code(), code);
        assert_eq!(codec.decode_eof(&mut BytesMut::new()).unwrap_err().code(), code);
    }
}

#[test]
fn the_largest_length_is_waited_for_within_one_frame_of_memory() {
    let mut codec = WireCodec::new(usize::MAX);
    let mut buf = BytesMut::from(&u32::try_from(MAX_FRAME_BYTES).unwrap().to_be_bytes()[..]);
    for _ in 0..1000 {
        assert!(codec.decode(&mut buf).unwrap().is_none());
        buf.extend_from_slice(b"x");
    }
    assert!(buf.capacity() <= 2 * (MAX_FRAME_BYTES + frame::HEADER_BYTES), "{}", buf.capacity());
    assert_eq!(codec.decode_eof(&mut buf).unwrap_err().code(), "frame_truncated");
}

#[test]
fn a_frame_delivered_one_byte_at_a_time_yields_one_message() {
    let want = Message::Data(batch(DeviceId::from_bytes([1; 32]), 1, 1, 3));
    let bytes = framed(&want.encode().unwrap());
    let mut codec = WireCodec::default();
    let mut buf = BytesMut::new();
    for (i, b) in bytes.iter().enumerate() {
        buf.extend_from_slice(&[*b]);
        let got = codec.decode(&mut buf).unwrap();
        assert_eq!(got.is_some(), i + 1 == bytes.len(), "byte {i}");
        if let Some(got) = got {
            assert_eq!(got, want);
        }
    }
    for end in 1..bytes.len() {
        let mut cut = BytesMut::from(&bytes[..end]);
        assert_eq!(WireCodec::default().decode_eof(&mut cut).unwrap_err().code(), "frame_truncated", "{end}");
    }
}

#[test]
fn payloads_with_trailing_data_or_deep_nesting_are_refused() {
    let good = String::from_utf8(Message::Heartbeat(Heartbeat { at_ms: 1 }).encode().unwrap()).unwrap();
    for tail in ["x", "{}", "\0", &good] {
        assert_eq!(decode_once(&framed(format!("{good}{tail}").as_bytes())), Err("invalid_json"), "{tail:?}");
    }
    // Far more nesting than the stack could take if it were followed.
    for open in ["[", "{\"a\":"] {
        let flood = open.repeat(MAX_FRAME_BYTES / open.len());
        assert_eq!(decode_once(&framed(flood.as_bytes())), Err("json_too_deep"));
    }
    // An unknown schema does not buy extra depth, and neither does an event's body.
    let nested = |n: usize| format!("{}{}", "[".repeat(n), "]".repeat(n));
    for (depth, code) in [(15, "unknown_message_schema"), (16, "json_too_deep")] {
        let payload = format!(r#"{{"schema":"spudguard.wire.none.v1","x":{}}}"#, nested(depth));
        assert_eq!(decode_once(&framed(payload.as_bytes())), Err(code), "{depth}");
    }
}

// ---- event bodies ----

/// What a sensor may queue, it must be able to send: one record that passes the record checks
/// but fits no frame would be retried for ever, with everything behind it.
#[test]
fn an_event_body_no_frame_can_carry_is_refused_before_it_is_queued() {
    let array = |n: usize| Value::Object(map_of([("a", Value::Array(vec![0.into(); n]))]));
    let object = |n: usize| Value::Object((0..n).map(|i| (format!("k{i}"), Value::from(0))).collect());
    let inside = |v: Value| Value::Object(map_of([("data", Value::Array(vec![v]))]));
    let (items, fields) = (WIRE_V2_LIMITS.max_array_len, WIRE_V2_LIMITS.max_object_fields);
    for body in [array(items), object(fields), inside(object(fields))] {
        let bytes = one_event(body).unwrap();
        assert!(matches!(Message::decode(&bytes), Ok(Message::Data(_))));
    }
    for body in [array(items + 1), object(fields + 1), inside(object(fields + 1))] {
        // Small enough for one event: only the count is over.
        assert!(spud_proto::canonical::to_vec(&body).len() < 10 * 1024);
        let refused = record(body.clone()).canonical_bytes(usize::MAX).unwrap_err();
        assert_eq!(refused.code(), "event_body_budget");
        assert_eq!(WireEvent::new(1, record(body)).unwrap_err().code(), "event_body_budget");
    }
}

fn arb_body() -> impl Strategy<Value = Value> {
    let leaf = prop_oneof![
        any::<i64>().prop_map(Value::from),
        any::<bool>().prop_map(Value::from),
        ".{0,20}".prop_map(Value::from),
    ];
    let value = leaf.prop_recursive(14, 64, 4, |inner| {
        prop_oneof![
            proptest::collection::vec(inner.clone(), 0..4).prop_map(Value::Array),
            proptest::collection::btree_map("[a-z]{1,4}", inner, 0..4)
                .prop_map(|m| Value::Object(m.into_iter().collect())),
        ]
    });
    // Widths around both container limits.
    (value, 250usize..262, 4090usize..4102).prop_map(|(v, fields, items)| {
        let mut map: spud_proto::Map = (0..fields - 2).map(|i| (format!("k{i}"), Value::from(0))).collect();
        map.insert("v".into(), v);
        map.insert("w".into(), Value::Array(vec![Value::from(0); items]));
        Value::Object(map)
    })
}

proptest! {
    #[test]
    fn every_accepted_event_can_be_framed_and_read_back(body in arb_body()) {
        if let Ok(event) = WireEvent::new(1, record(body)) {
            let data = Data::new(
                DeviceId::from_bytes([1; 32]), 1, StreamName::new("telemetry").unwrap(), policy(), vec![event],
            ).unwrap();
            let msg = Message::Data(data);
            prop_assert_eq!(Message::decode(&msg.encode().unwrap()).unwrap(), msg);
        }
    }

    /// Two valid offers always meet in a valid session, whichever side is smaller.
    #[test]
    fn intersected_session_limits_stay_valid(
        a in proptest::array::uniform8(1i64..600_000), b in proptest::array::uniform8(1i64..600_000),
    ) {
        // Fold arbitrary numbers into a valid offer.
        let offer = |v: [i64; 8]| {
            let max = SessionLimits::PROTOCOL_MAX;
            let inflight = 2 + v[0] % (max.max_inflight_bytes - 1);
            let batch = 2 + v[1] % (inflight.min(max.max_batch_bytes) - 1);
            let idle = 100 + v[2] % (max.idle_timeout_ms - 99);
            SessionLimits {
                max_inflight_bytes: inflight,
                max_batch_bytes: batch,
                max_event_bytes: 1 + v[3] % (batch - 1).min(max.max_event_bytes),
                max_batch_events: 1 + v[4] % max.max_batch_events,
                max_inflight_batches: 1 + v[5] % max.max_inflight_batches,
                idle_timeout_ms: idle,
                heartbeat_ms: 10 + v[6] % (idle / 2 - 9),
                ack_timeout_ms: 50 + v[7] % (max.ack_timeout_ms - 49),
            }
        };
        let (a, b) = (offer(a), offer(b));
        prop_assert_eq!(a.validate(), Ok(()));
        prop_assert_eq!(a.intersect(&b).validate(), Ok(()));
        prop_assert_eq!(a.intersect(&b), b.intersect(&a));
    }
}

// ---- sequences and acknowledgements ----

#[test]
fn sequences_stop_at_the_protocol_maximum() {
    let device = DeviceId::from_bytes([1; 32]);
    let last = batch(device, i64::MAX, MAX_SEQUENCE, 1);
    assert_eq!(last.last_seq(), MAX_SEQUENCE);
    for seq in [i64::MIN, -1, 0, MAX_SEQUENCE + 1, i64::MAX] {
        assert_eq!(
            WireEvent::new(seq, record(Value::Object(Default::default()))).unwrap_err().code(),
            "batch_sequence"
        );
    }
    // A batch that would run past the end, and one whose first sequence would wrap.
    let mut over = batch(device, 1, MAX_SEQUENCE - 1, 2);
    over.first_seq = MAX_SEQUENCE;
    for (event, seq) in over.events.iter_mut().zip([MAX_SEQUENCE, MAX_SEQUENCE + 1]) {
        event.seq = seq;
    }
    assert_eq!(over.validate(&SessionLimits::PROTOCOL_MAX).unwrap_err().code(), "batch_sequence");
    let mut wrapped = last.clone();
    wrapped.first_seq = i64::MAX;
    wrapped.events[0].seq = i64::MAX;
    assert_eq!(wrapped.validate(&SessionLimits::PROTOCOL_MAX).unwrap_err().code(), "batch_sequence");
    let ack = |through: &str| {
        let text = format!(
            r#"{{"accepted":0,"committed_through":{through},"duplicates":1,"epoch":1,"schema":"spudguard.wire.commit_ack.v1","stream":"telemetry"}}"#
        );
        Message::decode(text.as_bytes()).map(|_| ()).map_err(|e| e.code())
    };
    assert_eq!(ack("9007199254740991"), Ok(()));
    assert_eq!(ack("9007199254740992"), Err("ack_range"));
    assert_eq!(ack("9223372036854775807"), Err("ack_range"));
    assert_eq!(ack("-1"), Err("ack_range"));
    assert_eq!(ack("18446744073709551615"), Err("v2_integer_range"));
}

/// A store that answers whatever it is told to.
struct Says(CommitAck, usize);
impl CommitStore for Says {
    fn commit(&mut self, _: &Data) -> Result<CommitAck, WireError> {
        self.1 += 1;
        Ok(self.0.clone())
    }
}

#[test]
fn an_acknowledgement_that_does_not_account_for_the_batch_is_withheld() {
    let device = DeviceId::from_bytes([1; 32]);
    let data = batch(device, 1, 4, 3);
    let limits = SessionLimits::default();
    let ack = |committed_through, accepted, duplicates| CommitAck {
        stream: data.stream.clone(),
        epoch: 1,
        committed_through,
        accepted,
        duplicates,
    };
    for good in [ack(6, 3, 0), ack(6, 1, 2), ack(6, 0, 3), ack(9, 0, 3)] {
        assert_eq!(accept(&mut Says(good.clone(), 0), device, 1, &limits, &data), Ok(good));
    }
    for bad in [
        ack(5, 2, 0),        // a partial commit
        ack(6, 2, 0),        // an event neither stored nor a duplicate
        ack(6, 3, 1),        // more events than the batch had
        ack(6, i64::MAX, 4), // sums that wrap
        ack(6, -1, 4),       // a negative share
        ack(9, 1, 2),        // a new event cannot be behind the mark
        ack(i64::MAX, 0, 3), // a mark outside the protocol
        CommitAck { epoch: 2, ..ack(6, 3, 0) },
        CommitAck { stream: StreamName::control(), ..ack(6, 3, 0) },
    ] {
        assert!(accept(&mut Says(bad.clone(), 0), device, 1, &limits, &data).is_err(), "{bad:?}");
    }
    // An older or newer epoch, another device, and an altered batch never reach the store.
    let mut store = Says(ack(6, 3, 0), 0);
    let mut altered = data.clone();
    altered.events[0].record.gap = true;
    for (peer, epoch, data, code) in [
        (device, 2, &data, "epoch_mismatch"),
        (device, 0, &data, "epoch_mismatch"),
        (device, i64::MAX, &data, "epoch_mismatch"),
        (DeviceId::from_bytes([2; 32]), 1, &data, "device_identity_mismatch"),
        (device, 1, &altered, "batch_record_integrity"),
    ] {
        assert_eq!(accept(&mut store, peer, epoch, &limits, data).unwrap_err().code(), code);
    }
    assert_eq!(store.1, 0);
}

// ---- clocks ----

struct Draw(u64);
impl Jitter for Draw {
    fn next_u64(&mut self) -> u64 {
        self.0
    }
}

/// `SecureJitter` reports a failed RNG as `u64::MAX`. That must slow the sensor down, whatever
/// the remainder of `u64::MAX` by the attempt's span happens to be.
#[test]
fn a_failed_rng_waits_the_whole_ceiling() {
    let mut backoff = Backoff::default();
    for _ in 0..100 {
        let ceiling = backoff.ceiling_ms();
        assert_eq!(backoff.next_delay_ms(&mut Draw(u64::MAX)), ceiling);
    }
    for (min, max) in [(0, 0), (1, u64::MAX), (u64::MAX, u64::MAX), (u64::MAX, 1)] {
        let mut backoff = Backoff::new(min, max);
        for draw in [0, 1, u64::MAX - 1, u64::MAX] {
            let ceiling = backoff.ceiling_ms();
            let delay = backoff.next_delay_ms(&mut Draw(draw));
            assert!((1..=ceiling).contains(&delay) && delay >= min, "{min} {max} {draw}");
        }
    }
}

fn clear_v1(device: DeviceId, key: &SigningKey) -> ClearTicketBody {
    ClearTicketBody {
        schema: clear::CLEAR_TICKET_SCHEMA.into(),
        key_id: clear_key_id(&clear_public_key_hex(key)),
        device,
        box_epoch: "0123456789abcdef".into(),
        from_segment: 1,
        through_segment: i64::MAX,
        through_chain: "ab".repeat(32),
        ticket_no: i64::MAX,
        request_id: "cd".repeat(16),
        issued_ms: 1_000_000,
        expires_ms: 1_060_000,
    }
}

fn clear_v2(device: DeviceId, key: &SigningKey) -> ClearTicketV2Body {
    ClearTicketV2Body {
        schema: CLEAR_TICKET_V2_SCHEMA.into(),
        device,
        key_id: clear_key_id(&clear_public_key_hex(key)),
        box_epoch: "0123456789abcdef".into(),
        proof_head: "ab".repeat(32),
        proof_seq: i64::MAX,
        state: ClearProofState::ClearWanted,
        cause: None,
        segment: i64::MAX,
        through_chain: "bc".repeat(32),
        file_sha256: "cd".repeat(32),
        file_bytes: i64::MAX,
        protected_from_ms: i64::MIN,
        protected_to_ms: i64::MAX,
        clock_error_ms: i64::MAX,
        issued_ms: 1_000_000,
        expires_ms: 1_060_000,
        ticket_no: i64::MAX,
        request_id: "de".repeat(16),
    }
}

#[test]
fn clear_tickets_hold_under_clock_steps_and_never_cross_versions() {
    let device = DeviceId::from_bytes([1; 32]);
    let key = SigningKey::from_bytes(&[3; 32]);
    let public = clear_public_key_hex(&key);
    let v1 = sign_clear_ticket(clear_v1(device, &key), &key).unwrap();
    let v2 = sign_clear_ticket_v2(clear_v2(device, &key), &key).unwrap();
    for (now, want) in [
        (i64::MIN, Err("clear_not_yet_valid")),
        (0, Err("clear_not_yet_valid")),
        (1_000_000, Ok(())),
        (1_059_999, Ok(())),
        (1_060_000, Err("clear_expired")),
        (i64::MAX, Err("clear_expired")),
    ] {
        assert_eq!(v1.verify(&public, &device, now).map_err(|e| e.code()), want, "v1 at {now}");
        assert_eq!(v2.verify(&public, &device, now).map_err(|e| e.code()), want, "v2 at {now}");
    }
    // A signature over one version's ticket is not one over the other's.
    let mut crossed = v2.clone();
    crossed.signature = v1.signature.clone();
    assert_eq!(crossed.verify(&public, &device, 1_000_000).unwrap_err().code(), "clear_signature");
    let mut crossed = v1.clone();
    crossed.signature = v2.signature.clone();
    assert_eq!(crossed.verify(&public, &device, 1_000_000).unwrap_err().code(), "clear_signature");
    // Extreme lifetimes are refused without wrapping.
    for (issued, expires) in [(i64::MIN, i64::MAX), (i64::MAX, i64::MIN), (i64::MAX, i64::MAX), (0, i64::MAX)] {
        let body = ClearTicketV2Body { issued_ms: issued, expires_ms: expires, ..clear_v2(device, &key) };
        assert_eq!(sign_clear_ticket_v2(body, &key).unwrap_err().code(), "clear_lifetime");
        let body = ClearTicketBody { issued_ms: issued, expires_ms: expires, ..clear_v1(device, &key) };
        assert_eq!(sign_clear_ticket(body, &key).unwrap_err().code(), "clear_lifetime");
    }
    assert_eq!(BlackboxClearTicketV2::decode(&v2.encode().unwrap()).unwrap(), v2);
}

/// The proof chain only grows: a settlement below zero, or not after the sample it settles,
/// is refused, as a negative sample already was in the ticket.
#[test]
fn a_clear_settlement_that_runs_backwards_is_refused() {
    let result = |status, pre, post, accepted| BlackboxClearResultV2 {
        schema: CLEAR_RESULT_V2_SCHEMA.into(),
        device: DeviceId::from_bytes([1; 32]),
        box_epoch: "0123456789abcdef".into(),
        request_id: "de".repeat(16),
        ticket_no: 1,
        ticket_digest: "ef".repeat(32),
        segment: 1,
        file_sha256: "cd".repeat(32),
        status,
        refusal: (status == ClearResultStatus::Refused).then_some(spud_wire::clear_v2::ClearRefusal::Paused),
        removed: i64::from(status != ClearResultStatus::Refused),
        pre_seq: Some(pre),
        pre_head: Some("ab".repeat(32)),
        post_seq: (status != ClearResultStatus::Refused).then_some(post),
        post_head: (status != ClearResultStatus::Refused).then(|| "fa".repeat(32)),
        accepted_ms: (status != ClearResultStatus::Refused).then_some(accepted),
    };
    for status in [ClearResultStatus::Applied, ClearResultStatus::AlreadyApplied] {
        let good = result(status, 0, 1, 0);
        assert_eq!(BlackboxClearResultV2::decode(&good.encode().unwrap()).unwrap(), good);
        assert!(result(status, i64::MAX - 1, i64::MAX, i64::MAX).encode().is_ok());
        for (pre, post, accepted) in
            [(-1, 1, 0), (i64::MIN, i64::MAX, 0), (9, 9, 0), (9, 8, 0), (i64::MAX, i64::MIN, 0), (9, 10, -1)]
        {
            let bad = result(status, pre, post, accepted);
            assert_eq!(bad.encode().unwrap_err().code(), "clear_invalid", "{pre} {post} {accepted}");
            let bytes = spud_proto::canonical::to_vec_serialize(&bad).unwrap();
            assert_eq!(BlackboxClearResultV2::decode(&bytes).unwrap_err().code(), "clear_invalid");
        }
    }
    assert!(result(ClearResultStatus::Refused, 0, 0, 0).encode().is_ok());
    assert_eq!(result(ClearResultStatus::Refused, -1, 0, 0).encode().unwrap_err().code(), "clear_invalid");
}

// ---- mutual TLS identity ----

#[derive(Debug)]
struct Enrolled(DeviceId);
impl DevicePins for Enrolled {
    fn device_status(&self, id: &DeviceId) -> DeviceStatus {
        if *id == self.0 { DeviceStatus::Active } else { DeviceStatus::Unknown }
    }
}

struct PublicKey([u8; 32]);
impl rcgen::PublicKeyData for PublicKey {
    fn der_bytes(&self) -> &[u8] {
        &self.0
    }
    fn algorithm(&self) -> &'static rcgen::SignatureAlgorithm {
        &rcgen::PKCS_ED25519
    }
}

struct Ca {
    der: CertificateDer<'static>,
    issuer: Issuer<'static, KeyPair>,
}

impl Ca {
    fn new() -> Self {
        let mut params = CertificateParams::new(Vec::<String>::new()).unwrap();
        params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
        params.key_usages = vec![KeyUsagePurpose::KeyCertSign];
        let key = KeyPair::generate().unwrap();
        let der = params.self_signed(&key).unwrap().der().clone();
        Ca { der, issuer: Issuer::new(params, key) }
    }

    fn leaf(usage: ExtendedKeyUsagePurpose) -> CertificateParams {
        let mut params = CertificateParams::new(vec!["manager.test".to_owned()]).unwrap();
        params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        params.extended_key_usages = vec![usage];
        params
    }

    /// A certificate for a sensor's own key, as the offline CA issues it.
    fn device(&self, key: &DeviceKey, params: CertificateParams) -> CertificateDer<'static> {
        params.signed_by(&PublicKey(key.public_key()), &self.issuer).unwrap().der().clone()
    }
}

struct Manager {
    ca: Ca,
    cert: CertificateDer<'static>,
    key: Vec<u8>,
}

impl Manager {
    fn new() -> Self {
        let ca = Ca::new();
        let key = KeyPair::generate().unwrap();
        let cert = Ca::leaf(ExtendedKeyUsagePurpose::ServerAuth).signed_by(&key, &ca.issuer).unwrap().der().clone();
        Manager { ca, cert, key: key.serialize_der() }
    }

    fn pin(&self) -> SpkiPin {
        SpkiPin::from_cert(&self.cert).unwrap()
    }

    fn connect(
        &self,
        enrolled: DeviceId,
        mode: ClientAuthMode,
        key: &DeviceKey,
        cert: &CertificateDer<'static>,
        alpn: &'static [u8],
    ) -> Option<(rustls::ClientConnection, rustls::ServerConnection)> {
        let roots = std::slice::from_ref(&self.ca.der);
        let server_key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(self.key.clone()));
        let server =
            server_config(roots, vec![self.cert.clone()], server_key, Arc::new(Enrolled(enrolled)), mode).unwrap();
        let pins = ManagerPins::single(self.pin());
        let client = client_config(roots, pins, vec![cert.clone()], key.tls_private_key(), alpn).unwrap();
        let mut c = rustls::ClientConnection::new(client, ServerName::try_from("manager.test").unwrap()).unwrap();
        let mut s = rustls::ServerConnection::new(server).unwrap();
        for _ in 0..32 {
            let (mut up, mut down) = (Vec::new(), Vec::new());
            c.write_tls(&mut up).ok()?;
            if !up.is_empty() {
                s.read_tls(&mut Cursor::new(up)).ok()?;
                s.process_new_packets().ok()?;
            }
            s.write_tls(&mut down).ok()?;
            if !down.is_empty() {
                c.read_tls(&mut Cursor::new(down)).ok()?;
                c.process_new_packets().ok()?;
            }
            if !c.is_handshaking() && !s.is_handshaking() {
                check_session(&c, alpn).ok()?;
                check_session(&s, alpn).ok()?;
                return Some((c, s));
            }
        }
        None
    }
}

#[test]
fn a_session_speaks_only_for_the_key_that_opened_it() {
    let manager = Manager::new();
    let (ours, theirs) = (DeviceKey::from_seed(&[5; 32]), DeviceKey::from_seed(&[6; 32]));
    let cert = manager.ca.device(&ours, Ca::leaf(ExtendedKeyUsagePurpose::ClientAuth));
    let (_, server) =
        manager.connect(ours.device_id(), ClientAuthMode::Telemetry, &ours, &cert, ALPN_WIRE).expect("enrolled");
    // The TLS identity is the enrolled key's own, computed two ways.
    let peer = peer_pin(&server).unwrap().device_id();
    assert_eq!(peer, ours.device_id());

    let limits = SessionLimits::default();
    let data = batch(theirs.device_id(), 1, 1, 1);
    let ack = CommitAck { stream: data.stream.clone(), epoch: 1, committed_through: 1, accepted: 1, duplicates: 0 };
    let mut store = Says(ack, 0);
    let Message::Data(claimed) = Message::decode(&Message::Data(data).encode().unwrap()).unwrap() else {
        panic!("DATA")
    };
    // The claim is well formed; only the session's own identity refuses it.
    assert_eq!(accept(&mut store, peer, 1, &limits, &claimed).unwrap_err().code(), "device_identity_mismatch");
    assert_eq!(store.1, 0);
    accept(&mut store, peer, 1, &limits, &batch(ours.device_id(), 1, 1, 1)).unwrap();
    assert_eq!(store.1, 1);
}

#[test]
fn telemetry_refuses_every_certificate_but_a_valid_one_for_an_enrolled_key() {
    let manager = Manager::new();
    let key = DeviceKey::from_seed(&[5; 32]);
    let client = || Ca::leaf(ExtendedKeyUsagePurpose::ClientAuth);
    let connects = |key: &DeviceKey, cert: &CertificateDer<'static>| {
        let enrolled = DeviceKey::from_seed(&[5; 32]).device_id();
        manager.connect(enrolled, ClientAuthMode::Telemetry, key, cert, ALPN_WIRE).is_some()
    };
    assert!(connects(&key, &manager.ca.device(&key, client())));
    // Another CA cannot vouch for the enrolled key itself.
    assert!(!connects(&key, &Ca::new().device(&key, client())));
    // The right CA and the enrolled key, outside the certificate's life or for another use.
    let mut expired = client();
    expired.not_after = rcgen::date_time_ymd(2020, 1, 1);
    assert!(!connects(&key, &manager.ca.device(&key, expired)));
    let mut early = client();
    early.not_before = rcgen::date_time_ymd(3000, 1, 1);
    assert!(!connects(&key, &manager.ca.device(&key, early)));
    assert!(!connects(&key, &manager.ca.device(&key, Ca::leaf(ExtendedKeyUsagePurpose::ServerAuth))));
    // The right CA and a valid certificate, for a key that is not enrolled.
    let other = DeviceKey::from_seed(&[6; 32]);
    assert!(!connects(&other, &manager.ca.device(&other, client())));
}

#[test]
fn an_enrollment_request_is_good_for_its_own_session_only() {
    const NOW: i64 = 1_793_636_000_000;
    let manager = Manager::new();
    let key = DeviceKey::from_seed(&[5; 32]);
    let cert = manager.ca.device(&key, Ca::leaf(ExtendedKeyUsagePurpose::ClientAuth));
    let grant = Grant {
        schema: GRANT_SCHEMA.into(),
        grant_id: "123e4567-e89b-42d3-a456-426614174000".into(),
        asset_id: AssetId::new("vm9001").unwrap(),
        device_key: key.public_key_hex(),
        manager_pin: manager.pin().to_hex(),
        epoch: 1,
        pin_generation: 1,
        issued_at_ms: NOW,
        expires_at_ms: NOW + 60_000,
    };
    let signers = [("k-admin", SigningKey::from_bytes(&[7; 32])), ("k-act", SigningKey::from_bytes(&[9; 32]))];
    let authority =
        Ed25519GrantAuthority::new(signers.iter().map(|(id, k)| ((*id).to_owned(), k.verifying_key().to_bytes())), 2)
            .unwrap();
    let signatures = signers.iter().map(|(id, k)| sign_grant(&grant, id, k).unwrap()).collect();
    let grant = SignedGrant { grant, signatures };

    // Nobody is enrolled yet: the grant, not the directory, admits the device.
    let session = || {
        let nobody = DeviceId::from_bytes([0; 32]);
        manager.connect(nobody, ClientAuthMode::Enrollment, &key, &cert, ALPN_ENROLL).expect("CA-valid device")
    };
    let (client, first) = session();
    let request = build_enroll(grant, &key, &manager.pin(), &channel_binding(&client).unwrap()).unwrap();
    let verify = |server: &rustls::ServerConnection, now| {
        let peer = peer_pin(server).unwrap().device_id();
        verify_enroll(&request, &peer, &channel_binding(server).unwrap(), &authority, &manager.pin(), now)
            .map(|v| v.device)
            .map_err(|e| e.code())
    };
    assert_eq!(verify(&first, NOW), Ok(key.device_id()));
    // The same request, recorded and replayed by the same device over a new session.
    let (_, second) = session();
    assert_eq!(verify(&second, NOW), Err("enroll_proof"));
    for (now, code) in [(i64::MIN, "grant_not_yet_valid"), (NOW + 60_000, "grant_expired"), (i64::MAX, "grant_expired")]
    {
        assert_eq!(verify(&first, now), Err(code), "{now}");
    }
}

#[test]
fn raw_bytes_in_a_frame_never_outgrow_the_negotiated_cap() {
    let payload = Message::Data(batch(DeviceId::from_bytes([1; 32]), 1, 1, 2)).encode().unwrap();
    for (cap, fits) in [(payload.len() - 1, false), (payload.len(), true)] {
        let mut codec = WireCodec::new(cap);
        let mut buf = framed(&payload);
        let got = codec.decode_payload(&mut buf).map(|p| p.map(BytesMut::freeze)).map_err(|e| e.code());
        let want = if fits { Ok(Some(Bytes::from(payload.clone()))) } else { Err("frame_too_large") };
        assert_eq!(got, want);
    }
}
