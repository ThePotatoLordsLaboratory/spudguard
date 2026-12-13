//! End-to-end tests over hand-built packets: scope, flows, timers, application metadata,
//! privacy sentinels, loss visibility, faults, determinism and arbitrary-input properties.

use proptest::prelude::*;
use spud_netsensor::clock::ManualClock;
use spud_netsensor::decode::MacAddr;
use spud_netsensor::fixtures::{Eth, Pkt, Tcp, pcap_nanos};
use spud_netsensor::health::FaultCode;
use spud_netsensor::projected::parse_projected_record;
use spud_netsensor::record::{Body, ConnState, HttpMethod, Record, Transport};
use spud_netsensor::sensor::{Sensor, SensorConfig, Status, VecSink};
use spud_netsensor::source::{FrameMeta, MemorySource, PcapReader, SourceStats};
use spud_netsensor::uid::SequentialUidSource;
use spud_netsensor::SensorError;

const OWN: MacAddr = MacAddr([0x02, 0, 0, 0, 0, 0x01]);
const WALL: f64 = 1_700_000_500.0;
const T0: u64 = 1_700_000_000 * 1_000_000_000;
const MS: u64 = 1_000_000;
const SEC: u64 = 1_000_000_000;
const CLIENT: [u8; 4] = [192, 0, 2, 10];
const SERVER: [u8; 4] = [192, 0, 2, 1];

fn sensor_with(cfg: SensorConfig) -> Sensor {
    Sensor::new(cfg, Box::new(SequentialUidSource::new())).unwrap()
}

fn sensor() -> Sensor {
    sensor_with(SensorConfig::new(OWN))
}

fn meta(ts_ns: u64, frame: &[u8]) -> FrameMeta {
    FrameMeta { ts_ns, orig_len: frame.len() as u32, cap_len: frame.len() as u32 }
}

fn feed(sensor: &mut Sensor, sink: &mut VecSink, ts: u64, frame: &[u8]) {
    sensor.ingest(&meta(ts, frame), frame, WALL, sink).unwrap();
}

/// A TCP conversation between a peer client and the own host (server), tracking seq/ack.
struct Conv {
    cport: u16,
    sport: u16,
    cseq: u32,
    sseq: u32,
    t: u64,
    frames: Vec<(u64, Vec<u8>)>,
}

impl Conv {
    fn new(cport: u16, sport: u16, t: u64) -> Conv {
        Conv { cport, sport, cseq: 1000, sseq: 9000, t, frames: Vec::new() }
    }

    fn step(&mut self, from_client: bool, flags: &str, payload: &[u8]) {
        self.t += MS;
        let (seq, ack) = if from_client { (self.cseq, self.sseq) } else { (self.sseq, self.cseq) };
        let (sport, dport, eth, src, dst) = if from_client {
            (self.cport, self.sport, Eth::to(OWN), CLIENT, SERVER)
        } else {
            (self.sport, self.cport, Eth::from(OWN), SERVER, CLIENT)
        };
        let tcp = Tcp::new(sport, dport, seq, if flags.contains('A') { ack } else { 0 }, flags);
        self.frames.push((self.t, Pkt::tcp_v4(eth, src, dst, tcp).payload(payload).build()));
        let advance = payload.len() as u32 + u32::from(flags.contains('S')) + u32::from(flags.contains('F'));
        if from_client {
            self.cseq = self.cseq.wrapping_add(advance);
        } else {
            self.sseq = self.sseq.wrapping_add(advance);
        }
    }

    fn handshake(&mut self) {
        self.step(true, "S", b"");
        self.step(false, "SA", b"");
        self.step(true, "A", b"");
    }

    fn close(&mut self) {
        self.step(true, "FA", b"");
        self.step(false, "FA", b"");
        self.step(true, "A", b"");
    }
}

fn replay(sensor: &mut Sensor, sink: &mut VecSink, frames: &[(u64, Vec<u8>)]) {
    for (ts, frame) in frames {
        feed(sensor, sink, *ts, frame);
    }
}

fn conn_of(record: &Record) -> &spud_netsensor::record::ConnBody {
    match &record.body {
        Body::Conn(c) => c,
        other => panic!("not a conn record: {other:?}"),
    }
}

fn every_record_validates(sink: &VecSink) {
    for (record, bytes) in &sink.items {
        let value = parse_projected_record(bytes, None).unwrap_or_else(|e| panic!("{} rejected: {}", record.kind(), e.code()));
        assert!(value.get("history").is_none(), "history is internal and never exported");
        assert!(bytes.len() <= 4096);
    }
}

fn no_needle(haystack: &str, needles: &[&str]) {
    for needle in needles {
        assert!(!haystack.contains(needle), "{needle} leaked");
    }
}

fn dump(sink: &VecSink, sensor: &Sensor) -> String {
    let mut text = String::new();
    for (record, bytes) in &sink.items {
        text.push_str(&String::from_utf8_lossy(bytes));
        text.push_str(&format!("{record:?}"));
    }
    text.push_str(&format!("{:?} {:?} {:?}", sensor.health(), sensor, sensor.loss_report()));
    text
}

// ---- scope ------------------------------------------------------------------------------------

#[test]
fn only_frames_to_or_from_the_own_mac_are_in_scope() {
    let mut s = sensor();
    let mut sink = VecSink::new();
    let other = Eth::between([2, 2, 2, 2, 2, 2], [3, 3, 3, 3, 3, 3]);
    let frames = [
        Pkt::tcp_v4(Eth::to(OWN), CLIENT, SERVER, Tcp::syn(1, 2, 3)).build(),
        Pkt::tcp_v4(Eth::from(OWN), SERVER, CLIENT, Tcp::syn(1, 2, 3)).build(),
        Pkt::tcp_v4(other, CLIENT, SERVER, Tcp::syn(1, 2, 3)).build(),
        Pkt::tcp_v4(Eth::between([2, 2, 2, 2, 2, 2], [0xff; 6]), CLIENT, SERVER, Tcp::syn(1, 2, 3)).build(),
    ];
    for (i, f) in frames.iter().enumerate() {
        feed(&mut s, &mut sink, T0 + i as u64, f);
    }
    assert_eq!(s.health().frames_seen, 4);
    assert_eq!(s.health().frames_in_scope, 2);
    assert_eq!(s.health().out_of_scope_mac, 2);
    assert_eq!(s.flow_count(), 2);
}

// ---- tcp + http + privacy -----------------------------------------------------------------------

#[test]
fn http_session_projects_conn_and_http_rows_and_leaks_nothing() {
    let request = b"POST /secret-path-SENTINEL/login?token=TOKEN-SENTINEL HTTP/1.1\r\nHost: host-SENTINEL.example\r\n\
Cookie: session=COOKIE-SENTINEL\r\nAuthorization: Bearer AUTH-SENTINEL\r\nContent-Length: 11\r\n\r\nBODY-SECRET!";
    let body = b"{\"k\":\"RESP-SENTINEL\"}";
    let response = format!("HTTP/1.1 201 Created\r\nSet-Cookie: id=SETCOOKIE-SENTINEL\r\nContent-Length: {}\r\n\r\n", body.len());
    let mut conv = Conv::new(40000, 8080, T0);
    conv.handshake();
    conv.step(true, "A", request);
    let mut resp = response.into_bytes();
    resp.extend_from_slice(body);
    conv.step(false, "A", &resp);
    conv.close();

    let mut s = sensor();
    let mut sink = VecSink::new();
    replay(&mut s, &mut sink, &conv.frames);
    s.finish(WALL, &mut sink).unwrap();

    let http = sink.of_kind("http");
    assert_eq!(http.len(), 1);
    let Body::Http(h) = &http[0].body else { panic!() };
    assert_eq!((h.method, h.status_code), (Some(HttpMethod::Post), Some(201)));
    assert_eq!(h.request_body_len, 11);
    assert_eq!(h.response_body_len, body.len() as u64);
    assert_eq!(http[0].transport, Transport::Tcp);

    let conn = sink.of_kind("conn");
    assert_eq!(conn.len(), 1);
    let c = conn_of(conn[0]);
    assert_eq!(c.conn_state, Some(ConnState::SF));
    assert_eq!(c.service.render().as_deref(), Some("http"));
    assert_eq!(c.orig_bytes, Some(request.len() as u64));
    assert_eq!(c.resp_bytes, Some(resp.len() as u64));
    assert_eq!((c.orig_pkts, c.resp_pkts), (Some(5), Some(3)));
    assert_eq!(c.missed_bytes, Some(0));
    assert_eq!(http[0].uid, conn[0].uid, "application rows share the connection UID");
    // Application rows precede the final connection row.
    assert_eq!(sink.items.iter().map(|(r, _)| r.kind()).collect::<Vec<_>>(), vec!["http", "conn"]);

    every_record_validates(&sink);
    let haystack = dump(&sink, &s);
    assert!(haystack.contains("\"kind\":\"http\"") && haystack.contains("\"method\":\"POST\""), "the scanned text is the real output");
    no_needle(
        &haystack,
        &["SENTINEL", "secret-path", "COOKIE", "Bearer", "BODY-SECRET", "host-", "token", "/login", "Authorization"],
    );
}

#[test]
fn native_start_time_and_emission_time_are_separate_fields() {
    let mut conv = Conv::new(40001, 80, T0);
    conv.handshake();
    conv.step(true, "A", b"GET / HTTP/1.1\r\n\r\n");
    conv.step(false, "A", b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n");
    conv.close();
    let mut s = sensor();
    let mut sink = VecSink::new();
    replay(&mut s, &mut sink, &conv.frames);
    s.finish(WALL, &mut sink).unwrap();
    for (_, bytes) in &sink.items {
        let value = parse_projected_record(bytes, None).unwrap();
        let ts = value.get("ts").and_then(|v| v.as_f64()).unwrap();
        let recorded = value.get("recorded_at").and_then(|v| v.as_f64()).unwrap();
        assert_eq!(recorded, WALL, "emission time is the injected wall time");
        assert!((1_700_000_000.0..1_700_000_001.0).contains(&ts), "native time is packet time");
        assert!(recorded - ts > 400.0, "never conflated");
    }
    // A conn row's native ts is the first packet, not the (much later) emission.
    let conn = sink.of_kind("conn")[0];
    assert_eq!(conn.ts_ns, T0 + MS);
}

#[test]
fn syn_only_probe_is_s0_after_the_attempt_timer_and_has_no_sizes() {
    let mut conv = Conv::new(50000, 22, T0);
    conv.step(true, "S", b"");
    let mut s = sensor();
    let mut sink = VecSink::new();
    replay(&mut s, &mut sink, &conv.frames);
    s.tick(T0 + MS + 5 * SEC - 1, WALL, &mut sink).unwrap();
    assert!(sink.items.is_empty(), "not yet at the deadline");
    s.tick(T0 + MS + 5 * SEC, WALL, &mut sink).unwrap();
    let c = conn_of(sink.of_kind("conn")[0]);
    assert_eq!(c.conn_state, Some(ConnState::S0));
    assert_eq!((c.duration, c.orig_bytes, c.resp_bytes), (None, None, None));
    assert_eq!((c.orig_pkts, c.resp_pkts), (Some(1), Some(0)));
    assert_eq!(s.flow_count(), 0);
}

#[test]
fn closed_connection_flushes_five_seconds_after_the_last_packet() {
    let mut conv = Conv::new(50001, 9000, T0);
    conv.handshake();
    conv.step(true, "A", b"x");
    conv.close();
    let last = conv.t;
    let mut s = sensor();
    let mut sink = VecSink::new();
    replay(&mut s, &mut sink, &conv.frames);
    s.tick(last + 5 * SEC - 1, WALL, &mut sink).unwrap();
    assert!(sink.items.is_empty());
    s.tick(last + 5 * SEC, WALL, &mut sink).unwrap();
    assert_eq!(conn_of(sink.of_kind("conn")[0]).conn_state, Some(ConnState::SF));
}

#[test]
fn idle_tcp_flow_survives_until_300_seconds_and_dies_exactly_once() {
    let mut conv = Conv::new(50002, 9001, T0);
    conv.handshake();
    let last = conv.t;
    let mut s = sensor();
    let mut sink = VecSink::new();
    replay(&mut s, &mut sink, &conv.frames);
    s.tick(last + 300 * SEC - 1, WALL, &mut sink).unwrap();
    assert!(sink.items.is_empty());
    s.tick(last + 300 * SEC, WALL, &mut sink).unwrap();
    s.tick(last + 900 * SEC, WALL, &mut sink).unwrap();
    s.finish(WALL, &mut sink).unwrap();
    assert_eq!(sink.of_kind("conn").len(), 1);
    assert_eq!(conn_of(sink.of_kind("conn")[0]).conn_state, Some(ConnState::S1));
}

#[test]
fn tuple_reuse_finalizes_the_old_generation_and_mints_a_new_uid() {
    let mut first = Conv::new(50003, 7000, T0);
    first.handshake();
    first.step(true, "A", b"hello");
    first.step(true, "RA", b"");
    let mut second = Conv::new(50003, 7000, first.t + MS); // same tuple, fresh ISN
    second.cseq = 777_777;
    second.handshake();
    let mut s = sensor();
    let mut sink = VecSink::new();
    replay(&mut s, &mut sink, &first.frames);
    replay(&mut s, &mut sink, &second.frames);
    assert_eq!(s.health().tuple_reuse, 1);
    assert_eq!(sink.of_kind("conn").len(), 1, "the old generation was finalized immediately");
    s.finish(WALL, &mut sink).unwrap();
    let conns = sink.of_kind("conn");
    assert_eq!(conns.len(), 2);
    assert_ne!(conns[0].uid, conns[1].uid);
    assert_eq!(conn_of(conns[0]).conn_state, Some(ConnState::RSTO));
}

#[test]
fn syn_ack_first_flips_roles_and_a_late_syn_from_the_responder_flips_them_back() {
    let mut conv = Conv::new(50004, 6000, T0);
    conv.step(false, "SA", b""); // capture started after the SYN
    conv.step(true, "A", b"");
    let mut s = sensor();
    let mut sink = VecSink::new();
    replay(&mut s, &mut sink, &conv.frames);
    s.finish(WALL, &mut sink).unwrap();
    let rec = sink.of_kind("conn")[0];
    assert_eq!((rec.orig_h.to_string(), rec.orig_p), ("192.0.2.10".to_string(), 50004), "the SYN-ACK receiver is the originator");
    assert_eq!(rec.resp_p, 6000);
    assert_eq!(conn_of(rec).conn_state, Some(ConnState::S1));
}

// ---- tls --------------------------------------------------------------------------------------------

fn tls_handshake_wire(typ: u8, body: &[u8]) -> Vec<u8> {
    let mut v = vec![typ, 0, (body.len() >> 8) as u8, body.len() as u8];
    v.extend_from_slice(body);
    v
}

fn tls_record(typ: u8, body: &[u8]) -> Vec<u8> {
    let mut v = vec![typ, 3, 3, (body.len() >> 8) as u8, body.len() as u8];
    v.extend_from_slice(body);
    v
}

fn client_hello_with_sni(sni: &str) -> Vec<u8> {
    let mut body = vec![3, 3];
    body.extend_from_slice(&[7u8; 32]);
    body.push(0);
    body.extend_from_slice(&[0, 2, 0x13, 0x01, 1, 0]);
    let name = sni.as_bytes();
    let mut sni_ext = vec![0, 0];
    let list_len = 3 + name.len();
    sni_ext.extend_from_slice(&((list_len + 2) as u16).to_be_bytes());
    sni_ext.extend_from_slice(&(list_len as u16).to_be_bytes());
    sni_ext.push(0);
    sni_ext.extend_from_slice(&(name.len() as u16).to_be_bytes());
    sni_ext.extend_from_slice(name);
    body.extend_from_slice(&(sni_ext.len() as u16).to_be_bytes());
    body.extend_from_slice(&sni_ext);
    tls_record(22, &tls_handshake_wire(1, &body))
}

fn server_hello_tls13() -> Vec<u8> {
    let mut body = vec![3, 3];
    body.extend_from_slice(&[9u8; 32]);
    body.push(0);
    body.extend_from_slice(&[0x13, 0x02, 0]);
    let sv = [0u8, 43, 0, 2, 3, 4];
    body.extend_from_slice(&(sv.len() as u16).to_be_bytes());
    body.extend_from_slice(&sv);
    tls_record(22, &tls_handshake_wire(2, &body))
}

#[test]
fn tls13_handshake_projects_version_cipher_established_and_never_the_sni() {
    let sni = "sni-SENTINEL-4242.internal.example";
    let mut conv = Conv::new(50005, 8443, T0);
    conv.handshake();
    conv.step(true, "A", &client_hello_with_sni(sni));
    let mut server = server_hello_tls13();
    server.extend_from_slice(&tls_record(20, &[1]));
    server.extend_from_slice(&tls_record(23, b"CERT-SENTINEL-encrypted-extensions-and-certificate"));
    conv.step(false, "A", &server);
    conv.step(true, "A", &tls_record(20, &[1]));
    conv.step(true, "A", &tls_record(23, b"APPDATA-SENTINEL"));
    conv.close();
    let mut s = sensor();
    let mut sink = VecSink::new();
    replay(&mut s, &mut sink, &conv.frames);
    s.finish(WALL, &mut sink).unwrap();

    let tls = sink.of_kind("tls");
    assert_eq!(tls.len(), 1, "exactly one TLS row, none added by teardown");
    let Body::Tls(t) = &tls[0].body else { panic!() };
    assert_eq!((t.version, t.cipher, t.established, t.resumed), (Some(0x0304), Some(0x1302), true, false));
    assert_eq!(tls[0].transport, Transport::Tcp);
    let value: serde_json::Value = serde_json::from_slice(&sink.items.iter().find(|(r, _)| r.kind() == "tls").unwrap().1).unwrap();
    assert_eq!(value["version"], "TLSv13");
    assert_eq!(value["cipher"], "TLS_AES_256_GCM_SHA384");
    assert_eq!(conn_of(sink.of_kind("conn")[0]).service.render().as_deref(), Some("ssl"));
    every_record_validates(&sink);
    no_needle(&dump(&sink, &s), &["SENTINEL", "sni-", ".internal.example", "CERT", "APPDATA"]);
}

#[test]
fn tls_split_across_tiny_segments_gives_the_same_answer() {
    let mut whole = Conv::new(50006, 443, T0);
    whole.handshake();
    whole.step(true, "A", &client_hello_with_sni("a.test"));
    let mut server = server_hello_tls13();
    server.extend_from_slice(&tls_record(23, &[0; 40]));
    whole.step(false, "A", &server);
    whole.step(true, "A", &tls_record(20, &[1]));

    let mut split = Conv::new(50006, 443, T0);
    split.handshake();
    for chunk in client_hello_with_sni("a.test").chunks(7) {
        split.step(true, "A", chunk);
    }
    for chunk in server.chunks(5) {
        split.step(false, "A", chunk);
    }
    split.step(true, "A", &tls_record(20, &[1]));

    let run = |conv: &Conv| {
        let mut s = sensor();
        let mut sink = VecSink::new();
        replay(&mut s, &mut sink, &conv.frames);
        s.finish(WALL, &mut sink).unwrap();
        sink.of_kind("tls").iter().map(|r| r.body.clone()).collect::<Vec<_>>()
    };
    assert_eq!(run(&whole), run(&split));
    assert_eq!(run(&whole).len(), 1);
}

// ---- dns ----------------------------------------------------------------------------------------------

fn dns_message(id: u16, flags: u16, name: &str, qtype: u16, ancount: u16) -> Vec<u8> {
    let mut m = Vec::new();
    m.extend_from_slice(&id.to_be_bytes());
    m.extend_from_slice(&flags.to_be_bytes());
    m.extend_from_slice(&[0, 1]);
    m.extend_from_slice(&ancount.to_be_bytes());
    m.extend_from_slice(&[0, 0, 0, 0]);
    for label in name.split('.') {
        m.push(label.len() as u8);
        m.extend_from_slice(label.as_bytes());
    }
    m.push(0);
    m.extend_from_slice(&qtype.to_be_bytes());
    m.extend_from_slice(&[0, 1]);
    if ancount > 0 {
        m.extend_from_slice(&[0xc0, 0x0c, 0, qtype as u8, 0, 1, 0, 0, 0, 60, 0, 4, 203, 0, 113, 77]);
    }
    m
}

#[test]
fn dns_over_udp_projects_type_and_status_and_expires_on_the_ten_second_grid() {
    let name = "very-secret-SENTINEL.corp.example";
    let q = dns_message(0x1234, 0x0100, name, 28, 0);
    let r = dns_message(0x1234, 0x8180, name, 28, 1);
    let qf = Pkt::udp_v4(Eth::to(OWN), CLIENT, SERVER, 40000, 53).payload(&q).build();
    let rf = Pkt::udp_v4(Eth::from(OWN), SERVER, CLIENT, 53, 40000).payload(&r).build();
    let mut s = sensor();
    let mut sink = VecSink::new();
    feed(&mut s, &mut sink, T0, &qf);
    feed(&mut s, &mut sink, T0 + 20 * MS, &rf);
    let dns = sink.of_kind("dns");
    assert_eq!(dns.len(), 1, "paired before the conn row");
    let Body::Dns(d) = &dns[0].body else { panic!() };
    assert_eq!((d.qtype, d.rcode, d.rejected), (Some(28), Some(0), false));
    assert_eq!(dns[0].transport, Transport::Udp);
    assert_eq!(dns[0].ts_ns, T0, "dns ts is the first message");
    s.tick(T0 + 10 * SEC - 1, WALL, &mut sink).unwrap();
    assert_eq!(sink.of_kind("conn").len(), 0);
    s.tick(T0 + 10 * SEC, WALL, &mut sink).unwrap();
    let conn = sink.of_kind("conn");
    assert_eq!(conn.len(), 1);
    let c = conn_of(conn[0]);
    assert_eq!(c.conn_state, Some(ConnState::SF));
    assert_eq!(c.service.render().as_deref(), Some("dns"));
    assert_eq!((c.orig_bytes, c.resp_bytes), (Some(q.len() as u64), Some(r.len() as u64)));
    every_record_validates(&sink);
    no_needle(&dump(&sink, &s), &["SENTINEL", "very-secret", "corp.example", "203.0.113.77"]);
}

#[test]
fn unanswered_dns_query_is_logged_not_dropped_and_response_only_has_no_qtype() {
    let q = dns_message(1, 0x0100, "a.example", 1, 0);
    let r = dns_message(2, 0x8183, "b.example", 1, 0);
    let mut s = sensor();
    let mut sink = VecSink::new();
    feed(&mut s, &mut sink, T0, &Pkt::udp_v4(Eth::to(OWN), CLIENT, SERVER, 40001, 53).payload(&q).build());
    feed(&mut s, &mut sink, T0 + MS, &Pkt::udp_v4(Eth::from(OWN), SERVER, CLIENT, 53, 40001).payload(&r).build());
    assert!(sink.of_kind("dns").is_empty());
    s.finish(WALL, &mut sink).unwrap();
    let mut rows: Vec<_> = sink
        .of_kind("dns")
        .iter()
        .map(|r| match &r.body {
            Body::Dns(d) => (d.qtype, d.rcode, d.rejected),
            _ => unreachable!(),
        })
        .collect();
    rows.sort();
    assert_eq!(rows, vec![(None, Some(3), true), (Some(1), None, false)]);
}

#[test]
fn non_dns_udp_keeps_the_sixty_second_lifetime_and_zero_length_datagrams_count() {
    let f = Pkt::udp_v4(Eth::to(OWN), CLIENT, SERVER, 40002, 5000).build();
    let mut s = sensor();
    let mut sink = VecSink::new();
    feed(&mut s, &mut sink, T0, &f);
    s.tick(T0 + 60 * SEC - 1, WALL, &mut sink).unwrap();
    assert!(sink.items.is_empty());
    s.tick(T0 + 60 * SEC, WALL, &mut sink).unwrap();
    let c = conn_of(sink.of_kind("conn")[0]);
    assert_eq!(c.conn_state, Some(ConnState::S0));
    assert_eq!((c.orig_pkts, c.resp_pkts), (Some(1), Some(0)));
}

// ---- icmp --------------------------------------------------------------------------------------------------

#[test]
fn icmp_echo_uses_counterpart_pseudo_ports_and_keeps_families_apart() {
    let mut s = sensor();
    let mut sink = VecSink::new();
    let req4 = Pkt::icmp_v4(Eth::to(OWN), CLIENT, SERVER, 8, 0).payload(&[1; 56]).build();
    let rep4 = Pkt::icmp_v4(Eth::from(OWN), SERVER, CLIENT, 0, 0).payload(&[1; 56]).build();
    let req6 = Pkt::icmp_v6(Eth::to(OWN), [0x20, 1, 0xd, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2], [0x20, 1, 0xd, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1], 128, 0).payload(&[2; 16]).build();
    feed(&mut s, &mut sink, T0, &req4);
    feed(&mut s, &mut sink, T0 + MS, &rep4);
    feed(&mut s, &mut sink, T0 + 2 * MS, &req6);
    feed(&mut s, &mut sink, T0 + 3 * MS, &req4); // second ping, same pseudo-key
    assert_eq!(s.flow_count(), 2);
    s.finish(WALL, &mut sink).unwrap();
    let conns = sink.of_kind("conn");
    assert_eq!(conns.len(), 2);
    let v4 = conns.iter().find(|r| r.orig_h.is_ipv4()).unwrap();
    assert_eq!((v4.orig_p, v4.resp_p, v4.transport), (8, 0, Transport::Icmp));
    let c4 = conn_of(v4);
    assert_eq!((c4.orig_pkts, c4.resp_pkts, c4.conn_state), (Some(2), Some(1), Some(ConnState::OTH)));
    assert_eq!((c4.orig_bytes, c4.resp_bytes), (Some(112), Some(56)));
    let v6 = conns.iter().find(|r| r.orig_h.is_ipv6()).unwrap();
    assert_eq!((v6.orig_p, v6.resp_p, v6.transport), (128, 129, Transport::Icmp), "icmp6 is spelled icmp");
    every_record_validates(&sink);
}

#[test]
fn reply_seen_first_orients_the_record_by_the_first_packet() {
    let mut s = sensor();
    let mut sink = VecSink::new();
    let rep = Pkt::icmp_v4(Eth::from(OWN), SERVER, CLIENT, 0, 0).payload(&[0; 8]).build();
    feed(&mut s, &mut sink, T0, &rep);
    s.finish(WALL, &mut sink).unwrap();
    let rec = sink.of_kind("conn")[0];
    assert_eq!((rec.orig_h.to_string().as_str(), rec.orig_p, rec.resp_p), ("192.0.2.1", 0, 8));
}

#[test]
fn unpaired_icmp_error_is_one_way_and_does_not_join_a_reverse_packet() {
    let mut s = sensor();
    let mut sink = VecSink::new();
    let err_a = Pkt::icmp_v4(Eth::to(OWN), CLIENT, SERVER, 3, 3).payload(&[0; 28]).build();
    let err_b = Pkt::icmp_v4(Eth::from(OWN), SERVER, CLIENT, 3, 3).payload(&[0; 28]).build();
    feed(&mut s, &mut sink, T0, &err_a);
    feed(&mut s, &mut sink, T0 + MS, &err_b);
    assert_eq!(s.flow_count(), 2);
}

// ---- ipv6 and address forms ---------------------------------------------------------------------------------

#[test]
fn ipv6_flow_projects_canonical_addresses_including_ipv4_mapped() {
    let client = [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x10];
    let mapped = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 192, 0, 2, 7];
    let mut s = sensor();
    let mut sink = VecSink::new();
    for (i, (src, from_client)) in [(client, true), (mapped, true)].into_iter().enumerate() {
        let eth = if from_client { Eth::to(OWN) } else { Eth::from(OWN) };
        let syn = Pkt::tcp_v6(eth, src, [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1], Tcp::syn(45000, 443, 1)).build();
        feed(&mut s, &mut sink, T0 + i as u64, &syn);
    }
    let udp6 = Pkt::udp_v6(Eth::to(OWN), client, [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1], 5000, 6000).payload(b"v6").build();
    feed(&mut s, &mut sink, T0 + 5, &udp6);
    s.finish(WALL, &mut sink).unwrap();
    let hosts: std::collections::BTreeSet<String> = sink.of_kind("conn").iter().map(|r| r.orig_h.to_string()).collect();
    assert!(hosts.contains("2001:db8::10") && hosts.contains("::ffff:192.0.2.7"), "{hosts:?}");
    assert_eq!(sink.of_kind("conn").len(), 3, "v6 TCP, mapped-v6 TCP and v6 UDP are three flows; mapped is not folded into v4");
    every_record_validates(&sink);
}

#[test]
fn ipv4_and_ipv6_flows_with_equal_ports_never_merge() {
    let mut s = sensor();
    let mut sink = VecSink::new();
    let v4 = Pkt::udp_v4(Eth::to(OWN), CLIENT, SERVER, 7000, 7001).build();
    let v6 = Pkt::udp_v6(Eth::to(OWN), [1; 16], [2; 16], 7000, 7001).build();
    feed(&mut s, &mut sink, T0, &v4);
    feed(&mut s, &mut sink, T0 + 1, &v6);
    assert_eq!(s.flow_count(), 2);
}

#[test]
fn emission_time_before_native_time_is_rejected_and_counted_not_hidden() {
    let mut s = sensor();
    let mut sink = VecSink::new();
    let syn = Pkt::tcp_v4(Eth::to(OWN), CLIENT, SERVER, Tcp::syn(46000, 80, 1)).build();
    s.ingest(&meta(T0, &syn), &syn, 1_000.0, &mut sink).unwrap(); // wall far before the packet time
    s.finish(1_000.0, &mut sink).unwrap();
    assert!(sink.items.is_empty());
    assert_eq!(s.health().records_projection_rejected, 1);
    assert!(s.health().is_degraded());
}

#[test]
fn per_flow_state_is_small() {
    // A rough guard so the bounded-memory budget in the report stays true.
    assert!(std::mem::size_of::<spud_netsensor::flow::Flow>() <= 1024, "{}", std::mem::size_of::<spud_netsensor::flow::Flow>());
}

// ---- bounded memory, eviction and loss visibility -----------------------------------------------------------------

#[test]
fn eviction_is_counted_and_every_evicted_flow_still_gets_its_conn_row() {
    let mut cfg = SensorConfig::new(OWN);
    cfg.max_flows = 4;
    let mut s = sensor_with(cfg);
    let mut sink = VecSink::new();
    for i in 0..10u16 {
        let syn = Pkt::tcp_v4(Eth::to(OWN), CLIENT, SERVER, Tcp::syn(41000 + i, 80, 5)).build();
        feed(&mut s, &mut sink, T0 + u64::from(i) * MS, &syn);
        assert!(s.flow_count() <= 4);
    }
    assert_eq!(s.health().flows_evicted, 6);
    assert!(s.health().is_degraded(), "eviction is a loss indicator");
    assert!(s.loss_report().indicators.iter().any(|(n, v)| *n == "flows_evicted" && *v == 6));
    s.finish(WALL, &mut sink).unwrap();
    assert_eq!(sink.of_kind("conn").len(), 10, "no flow vanishes without a row");
    assert_eq!(s.health().flows_created, s.health().flows_finalized);
}

#[test]
fn sink_failure_is_a_distinct_sticky_fault_and_lost_records_are_counted() {
    let mut s = sensor();
    let mut sink = VecSink::with_capacity_limit(1);
    for i in 0..3u16 {
        let syn = Pkt::tcp_v4(Eth::to(OWN), CLIENT, SERVER, Tcp::syn(42000 + i, 80, 5)).build();
        feed(&mut s, &mut sink, T0 + u64::from(i), &syn);
    }
    let err = s.finish(WALL, &mut sink).unwrap_err();
    assert_eq!(err, SensorError::StoreFailure);
    assert_eq!(s.status(), Status::Fault(FaultCode::StoreFailure));
    let h = s.health();
    assert_eq!((h.records_conn, h.sink_failures, h.records_lost_sink), (1, 1, 2));
    assert!(h.is_degraded());
    let syn = Pkt::tcp_v4(Eth::to(OWN), CLIENT, SERVER, Tcp::syn(1, 80, 5)).build();
    assert_eq!(s.ingest(&meta(T0, &syn), &syn, WALL, &mut sink).unwrap_err(), SensorError::NotRunning);
}

/// Was `packet_loss_report_is_a_sticky_fail_stop_and_never_reads_as_clean`. The fail-stop is the
/// defect seen on a running host; loss is now counted, never reads as clean, and capture goes on.
#[test]
fn packet_loss_report_is_counted_never_reads_as_clean_and_capture_goes_on() {
    let mut s = sensor();
    let mut sink = VecSink::new();
    let syn = Pkt::tcp_v4(Eth::to(OWN), CLIENT, SERVER, Tcp::syn(43000, 80, 5)).build();
    feed(&mut s, &mut sink, T0, &syn);
    assert!(s.loss_report().degraded_or_unknown(), "no counters yet: loss is unobservable, not zero");
    assert!(s.capture_stats(WALL).is_none());
    s.observe_source_stats(SourceStats { received: 10, dropped: 0, link: 10 }, 1_000).unwrap();
    let report = s.loss_report();
    assert!(report.loss_observable && !report.degraded_or_unknown());
    let stats = s.capture_stats(WALL).unwrap();
    assert_eq!(stats.get("packets_dropped").and_then(|v| v.as_u64()), Some(0));
    s.observe_source_stats(SourceStats { received: 20, dropped: 3, link: 20 }, 2_000).unwrap();
    assert_eq!(s.status(), Status::Running);
    let report = s.loss_report();
    assert_eq!((report.capture_dropped_total, report.capture_loss_events, report.fault), (3, 1, None));
    assert!(report.degraded_or_unknown(), "known loss never reads as clean");
    assert_eq!(s.capture_monitor().unwrap().last_loss_ms(), Some(2_000));
    // Admission continues after the report.
    let later = Pkt::tcp_v4(Eth::to(OWN), CLIENT, SERVER, Tcp::syn(43001, 80, 5)).build();
    s.ingest(&meta(T0 + 1, &later), &later, WALL, &mut sink).unwrap();
    s.finish(WALL, &mut sink).unwrap();
    assert_eq!(sink.of_kind("conn").len(), 2);
    assert_eq!(s.status(), Status::Stopped);
}

#[test]
fn heartbeat_staleness_faults_independent_of_packets() {
    let mut s = sensor();
    s.enable_capture_monitor(0);
    assert!(s.check_liveness(40_000).is_ok());
    assert_eq!(s.check_liveness(40_001).unwrap_err(), SensorError::Faulted("capture_heartbeat_stale"));
}

#[test]
fn decode_and_coverage_gaps_are_individually_counted() {
    let mut s = sensor();
    let mut sink = VecSink::new();
    let mut frag = Pkt::udp_v4(Eth::to(OWN), CLIENT, SERVER, 1, 2).payload(b"zz").build();
    frag[20] = 0x20;
    let mut gre = Pkt::udp_v4(Eth::to(OWN), CLIENT, SERVER, 1, 2).build();
    gre[23] = 47;
    let short = Pkt::tcp_v4(Eth::to(OWN), CLIENT, SERVER, Tcp::syn(1, 2, 3)).build();
    let cut = short.get(..14 + 20 + 5).unwrap().to_vec();
    for (i, f) in [frag, gre, cut, vec![1, 2, 3]].iter().enumerate() {
        feed(&mut s, &mut sink, T0 + i as u64, f);
    }
    let h = s.health();
    assert_eq!(h.decode_fragments, 1);
    assert_eq!(h.decode_unsupported_protocol, 1);
    assert_eq!(h.decode_truncated_transport, 1);
    assert_eq!(h.decode_truncated_frame, 1);
    assert!(h.is_degraded());
    assert_eq!(s.flow_count(), 0);
}

#[test]
fn out_of_range_timestamps_and_time_regressions_are_counted() {
    let mut s = sensor();
    let mut sink = VecSink::new();
    let f = Pkt::tcp_v4(Eth::to(OWN), CLIENT, SERVER, Tcp::syn(44000, 80, 5)).build();
    feed(&mut s, &mut sink, u64::MAX, &f);
    assert_eq!(s.health().bad_timestamp, 1);
    feed(&mut s, &mut sink, T0 + SEC, &f);
    feed(&mut s, &mut sink, T0, &f);
    assert_eq!(s.health().time_regressions, 1);
    assert_eq!(s.flow_count(), 1);
}

/// The wall clock steps back an hour (it was ahead, then corrected). The sensor's time
/// follows it instead of freezing at the high value, and new flows expire on the new clock.
#[test]
fn a_clock_step_back_resyncs_and_flows_still_expire() {
    let mut s = sensor();
    let mut sink = VecSink::new();
    let ahead = Pkt::udp_v4(Eth::to(OWN), CLIENT, SERVER, 41_000, 5_000).build();
    feed(&mut s, &mut sink, T0 + 3_600 * SEC, &ahead);
    assert_eq!(s.flow_count(), 1);
    let after = Pkt::udp_v4(Eth::to(OWN), CLIENT, SERVER, 41_001, 5_001).build();
    feed(&mut s, &mut sink, T0, &after);
    assert_eq!(s.health().clock_steps_back, 1);
    assert_eq!(s.health().time_regressions, 0, "a step is not a small regression");
    // Flows from before the step are finalized at once: their times cannot be compared any more.
    // That flow's times lie after the corrected emission clock, so its record is refused by the
    // projection check and counted, never written with impossible times.
    assert_eq!(s.flow_count(), 1);
    assert_eq!((sink.of_kind("conn").len(), s.health().records_projection_rejected), (0, 1));
    // The new flow expires on the new clock (UDP inactivity is 60 s), not an hour later.
    s.tick(T0 + 61 * SEC, WALL, &mut sink).unwrap();
    assert_eq!(s.flow_count(), 0);
    assert_eq!(sink.of_kind("conn").len(), 1);
    // An idle tick that finds the clock stepped back resyncs too.
    feed(&mut s, &mut sink, T0 + 7_200 * SEC, &ahead);
    s.tick(T0 + 100 * SEC, WALL, &mut sink).unwrap();
    assert_eq!(s.health().clock_steps_back, 2);
    assert_eq!(s.flow_count(), 0);
    assert!(s.health().loss_indicators().contains(&("clock_steps_back", 2)));
}

/// When the table is full, a flood of new one-way flows (SYNs nobody answers) evicts
/// one-way flows first, not an established connection that happens to be nearest its deadline.
#[test]
fn a_flood_of_one_way_flows_does_not_evict_an_established_connection() {
    let mut cfg = SensorConfig::new(OWN);
    cfg.max_flows = 100;
    let mut s = sensor_with(cfg);
    let mut sink = VecSink::new();
    let mut conv = Conv::new(50_100, 9_200, T0);
    conv.handshake();
    replay(&mut s, &mut sink, &conv.frames);
    // The connection idles for 299 s: its deadline (300 s inactivity) is now the nearest one.
    let flood_at = conv.t + 299 * SEC;
    for i in 0..1_000u16 {
        let syn = Pkt::tcp_v4(Eth::to(OWN), [198, 51, 100, 7], SERVER, Tcp::syn(20_000 + i, 9_300, 1)).build();
        feed(&mut s, &mut sink, flood_at + u64::from(i) * MS, &syn);
    }
    assert!(s.health().flows_evicted >= 900);
    assert!(
        sink.of_kind("conn").iter().all(|r| conn_of(r).resp_pkts == Some(0)),
        "only unanswered flows were evicted"
    );
    assert_eq!(s.health().flows_evicted_answered, 0);
    s.finish(WALL, &mut sink).unwrap();
    let answered = sink.of_kind("conn").into_iter().filter(|r| conn_of(r).resp_pkts > Some(0)).count();
    assert_eq!(answered, 1, "the connection was kept whole and finalized once, at the end");
}

#[test]
fn truncated_snap_payload_is_a_counted_content_gap() {
    let mut conv = Conv::new(50010, 9100, T0);
    conv.handshake();
    // A 100-byte segment captured with only 40 payload bytes.
    let full = Pkt::tcp_v4(Eth::to(OWN), CLIENT, SERVER, Tcp::new(50010, 9100, conv.cseq, conv.sseq, "A")).payload(&[b'p'; 100]).build();
    let cut = full.get(..full.len() - 60).unwrap().to_vec();
    let mut s = sensor();
    let mut sink = VecSink::new();
    replay(&mut s, &mut sink, &conv.frames);
    feed(&mut s, &mut sink, conv.t + MS, &cut);
    s.finish(WALL, &mut sink).unwrap();
    let c = conn_of(sink.of_kind("conn")[0]);
    assert_eq!(c.orig_bytes, Some(100), "sequence span, not captured bytes");
    assert_eq!(c.missed_bytes, Some(60));
    assert_eq!(s.health().tcp_payload_truncated, 1);
}

// ---- pcap replay and determinism --------------------------------------------------------------------------------------

fn mixed_conversation() -> Vec<(u64, Vec<u8>)> {
    let mut conv = Conv::new(40000, 80, T0);
    conv.handshake();
    conv.step(true, "A", b"GET /x HTTP/1.1\r\nHost: h\r\n\r\n");
    conv.step(false, "A", b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nbody");
    conv.close();
    let mut frames = conv.frames;
    let q = dns_message(5, 0x0100, "q.example", 1, 0);
    frames.push((T0 + 50 * MS, Pkt::udp_v4(Eth::to(OWN), CLIENT, SERVER, 40009, 53).payload(&q).build()));
    frames.push((T0 + 60 * MS, Pkt::icmp_v4(Eth::to(OWN), CLIENT, SERVER, 8, 0).payload(&[0; 8]).build()));
    frames.sort_by_key(|(t, _)| *t);
    frames
}

#[test]
fn pcap_file_replay_matches_direct_ingestion_and_is_deterministic() {
    let frames = mixed_conversation();
    let image = pcap_nanos(&frames);
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("fixture.pcap");
    std::fs::write(&path, &image).unwrap();

    let run_file = || {
        let file = std::fs::File::open(&path).unwrap();
        let mut reader = PcapReader::new(std::io::BufReader::new(file)).unwrap();
        let mut s = sensor();
        let mut sink = VecSink::new();
        let clock = ManualClock::new(WALL);
        let summary = s.run(&mut reader, &clock, &mut sink).unwrap();
        (summary, sink, s)
    };
    let (summary, sink_a, s) = run_file();
    let (_, sink_b, _) = run_file();
    let mut direct = sensor();
    let mut sink_c = VecSink::new();
    replay(&mut direct, &mut sink_c, &frames);
    direct.finish(WALL, &mut sink_c).unwrap();

    let bytes = |sink: &VecSink| sink.items.iter().map(|(_, b)| b.clone()).collect::<Vec<_>>();
    assert_eq!(bytes(&sink_a), bytes(&sink_b), "same input, same output");
    assert_eq!(bytes(&sink_a), bytes(&sink_c), "file replay equals direct ingestion");
    assert_eq!(summary.frames, frames.len() as u64);
    assert_eq!(summary.status, Status::Stopped);
    assert_eq!(summary.records, sink_a.items.len() as u64);
    assert_eq!(sink_a.of_kind("conn").len(), 3);
    assert_eq!(sink_a.of_kind("http").len(), 1);
    assert_eq!(sink_a.of_kind("dns").len(), 1);
    every_record_validates(&sink_a);
    // A save file cannot observe loss, and the sensor says so.
    assert!(!s.loss_report().loss_observable);
    assert!(s.capture_stats(WALL).is_none());
}

/// Was `run_polls_source_counters_and_a_drop_report_stops_with_flows_finalized`: a drop report no
/// longer stops the run (see `packet_loss_report_is_counted_never_reads_as_clean_and_capture_goes_on`).
#[test]
fn run_polls_source_counters_and_a_drop_report_is_counted_without_stopping() {
    let frames = mixed_conversation();
    let mut source = MemorySource::new();
    for (ts, f) in &frames {
        source.push(*ts, f.clone());
    }
    source.set_stats(SourceStats { received: frames.len() as u64, dropped: 2, link: frames.len() as u64 });
    let mut s = sensor();
    let mut sink = VecSink::new();
    let summary = s.run(&mut source, &ManualClock::new(WALL), &mut sink).unwrap();
    assert_eq!(summary.status, Status::Stopped);
    assert_eq!(summary.frames, frames.len() as u64);
    assert_eq!(s.flow_count(), 0, "flows were finalized at the end");
    assert_eq!(sink.of_kind("conn").len(), 3);
    assert_eq!((s.loss_report().capture_dropped_total, s.loss_report().capture_loss_events), (2, 1));
}

#[test]
fn live_backend_rejects_invalid_name_without_a_socket() {
    let err = spud_netsensor::source::AfPacketSource::open("").unwrap_err();
    assert_eq!(err.code(), "live_capture_failure");
}

#[test]
fn config_validation_and_debug_hygiene() {
    let mut cfg = SensorConfig::new(OWN);
    cfg.max_flows = 0;
    assert_eq!(Sensor::new(cfg, Box::new(SequentialUidSource::new())).unwrap_err(), SensorError::ConfigInvalid);
}

// ---- properties -----------------------------------------------------------------------------------------------------------

#[derive(Clone, Debug)]
enum Gen {
    Tcp { from_client: bool, flags: u8, seq: u32, ack: u32, payload: Vec<u8>, port: u16, srv: u16 },
    Udp { from_client: bool, payload: Vec<u8>, srv: u16 },
    Icmp { ty: u8, v6: bool, from_client: bool },
    Raw(Vec<u8>),
    Cut { inner: Box<Gen>, keep: usize },
}

fn arb_payload() -> impl Strategy<Value = Vec<u8>> {
    prop_oneof![
        proptest::collection::vec(any::<u8>(), 0..64),
        Just(b"GET /a HTTP/1.1\r\nContent-Length: 3\r\n\r\nabc".to_vec()),
        Just(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n0\r\n\r\n".to_vec()),
        Just(client_hello_with_sni("p.test")),
        Just(server_hello_tls13()),
        Just(tls_record(20, &[1])),
        Just(dns_message(7, 0x0100, "p.test", 1, 0)),
        Just(dns_message(7, 0x8180, "p.test", 1, 1)),
    ]
}

fn arb_gen() -> impl Strategy<Value = Gen> {
    let ports = prop_oneof![Just(53u16), Just(80), Just(443), Just(22), Just(8080), 1024u16..1030];
    let leaf = prop_oneof![
        (any::<bool>(), 0u8..16, any::<u32>(), any::<u32>(), arb_payload(), 1024u16..1028, ports.clone())
            .prop_map(|(from_client, flags, seq, ack, payload, port, srv)| Gen::Tcp { from_client, flags, seq, ack, payload, port, srv }),
        (any::<bool>(), arb_payload(), ports).prop_map(|(from_client, payload, srv)| Gen::Udp { from_client, payload, srv }),
        (0u8..20, any::<bool>(), any::<bool>()).prop_map(|(ty, v6, from_client)| Gen::Icmp { ty: if v6 { 128 + ty } else { ty }, v6, from_client }),
        proptest::collection::vec(any::<u8>(), 0..200).prop_map(Gen::Raw),
    ];
    leaf.prop_recursive(1, 4, 1, |inner| (inner, 0usize..120).prop_map(|(i, keep)| Gen::Cut { inner: Box::new(i), keep }))
}

fn build(g: &Gen) -> Vec<u8> {
    let eth = |from_client: bool| if from_client { Eth::to(OWN) } else { Eth::from(OWN) };
    let ends = |from_client: bool| if from_client { (CLIENT, SERVER) } else { (SERVER, CLIENT) };
    match g {
        Gen::Tcp { from_client, flags, seq, ack, payload, port, srv } => {
            let (src, dst) = ends(*from_client);
            let (sport, dport) = if *from_client { (*port, *srv) } else { (*srv, *port) };
            let tcp = Tcp { sport, dport, seq: *seq, ack_no: *ack, window: 100, syn: flags & 1 != 0, ack: flags & 2 != 0, fin: flags & 4 != 0, rst: flags & 8 != 0 };
            Pkt::tcp_v4(eth(*from_client), src, dst, tcp).payload(payload).build()
        }
        Gen::Udp { from_client, payload, srv } => {
            let (src, dst) = ends(*from_client);
            let (sport, dport) = if *from_client { (3000, *srv) } else { (*srv, 3000) };
            Pkt::udp_v4(eth(*from_client), src, dst, sport, dport).payload(payload).build()
        }
        Gen::Icmp { ty, v6, from_client } => {
            if *v6 {
                let (a, b) = if *from_client { ([1u8; 16], [2u8; 16]) } else { ([2u8; 16], [1u8; 16]) };
                Pkt::icmp_v6(eth(*from_client), a, b, *ty, 0).payload(&[0; 8]).build()
            } else {
                let (src, dst) = ends(*from_client);
                Pkt::icmp_v4(eth(*from_client), src, dst, *ty, 0).payload(&[0; 8]).build()
            }
        }
        Gen::Raw(bytes) => {
            let mut frame = vec![0, 0, 0, 0, 0, 1, 2, 0, 0, 0, 0, 1, 0x08, 0x00];
            frame.extend_from_slice(bytes);
            frame
        }
        Gen::Cut { inner, keep } => {
            let mut frame = build(inner);
            frame.truncate(*keep);
            frame
        }
    }
}

/// Property-test case count: 96 by default, `PROPTEST_CASES` to stress.
fn cases() -> u32 {
    std::env::var("PROPTEST_CASES").ok().and_then(|v| v.parse().ok()).unwrap_or(96)
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(cases()))]

    #[test]
    fn arbitrary_traffic_never_panics_stays_bounded_and_every_flow_ends_once(
        packets in proptest::collection::vec((arb_gen(), 0u64..120_000), 0..120),
        max_flows in 1usize..6,
    ) {
        let mut cfg = SensorConfig::new(OWN);
        cfg.max_flows = max_flows;
        cfg.parser_budget_bytes = 4096;
        cfg.max_pending_app = 40;
        let mut s = sensor_with(cfg);
        let mut sink = VecSink::new();
        let mut ts = T0;
        for (g, delta_ms) in &packets {
            ts += delta_ms * MS;
            let frame = build(g);
            s.ingest(&meta(ts, &frame), &frame, WALL + 1_000_000.0, &mut sink).unwrap();
            prop_assert!(s.flow_count() <= max_flows);
            prop_assert!(s.parser_bytes_reserved() <= 4096);
        }
        s.finish(WALL + 1_000_000.0, &mut sink).unwrap();
        prop_assert_eq!(s.flow_count(), 0);
        prop_assert_eq!(s.parser_bytes_reserved(), 0);
        prop_assert_eq!(s.pending_app(), 0);
        let h = s.health();
        prop_assert_eq!(h.flows_created, h.flows_finalized);
        prop_assert_eq!(h.records_conn, h.flows_created, "exactly one final conn row per flow generation");
        prop_assert_eq!(h.records_projection_rejected, 0, "the producer never emits what its consumer rejects");
        let mut uids = std::collections::HashSet::new();
        for (record, bytes) in &sink.items {
            prop_assert!(parse_projected_record(bytes, None).is_ok());
            if record.kind() == "conn" {
                prop_assert!(uids.insert(record.uid.clone()), "one conn row per UID");
            }
        }
        // Application rows always refer to a UID that also has a conn row.
        for (record, _) in &sink.items {
            prop_assert!(uids.contains(&record.uid));
        }
    }

    #[test]
    fn arbitrary_bytes_never_panic_the_sensor(frames in proptest::collection::vec(proptest::collection::vec(any::<u8>(), 0..300), 0..60)) {
        let mut s = sensor();
        let mut sink = VecSink::new();
        for (i, f) in frames.iter().enumerate() {
            s.ingest(&meta(T0 + i as u64, f), f, WALL, &mut sink).unwrap();
        }
        s.finish(WALL, &mut sink).unwrap();
        prop_assert_eq!(s.health().frames_seen, frames.len() as u64);
    }

    #[test]
    fn identical_input_gives_identical_output(packets in proptest::collection::vec((arb_gen(), 0u64..5_000), 0..60)) {
        let run = || {
            let mut s = sensor();
            let mut sink = VecSink::new();
            let mut ts = T0;
            for (g, d) in &packets {
                ts += d * MS;
                let frame = build(g);
                s.ingest(&meta(ts, &frame), &frame, WALL + 1e6, &mut sink).unwrap();
            }
            s.finish(WALL + 1e6, &mut sink).unwrap();
            sink.items.into_iter().map(|(_, b)| b).collect::<Vec<_>>()
        };
        prop_assert_eq!(run(), run());
    }
}


#[test]
fn review_packet_and_source_debug_never_prints_payload_bytes() {
    use spud_netsensor::decode::decode;
    let secret = b"PRIVATE-DEBUG-CANARY";
    let pkt = Pkt::tcp_v4(Eth::to(OWN), CLIENT, SERVER, Tcp::syn(51001, 80, 1)).payload(secret);
    let frame = pkt.build();
    let decoded = decode(&frame, OWN).unwrap();
    assert!(!format!("{decoded:?}").contains(&format!("{secret:?}")));
    let udp = Pkt::udp_v4(Eth::to(OWN), CLIENT, SERVER, 51001, 80).payload(secret).build();
    assert!(!format!("{:?}", decode(&udp, OWN).unwrap()).contains(&format!("{secret:?}")));
    let mut source = MemorySource::new();
    source.push(T0, frame.clone());
    assert!(!format!("{source:?}").contains(&format!("{frame:?}")));
    let bytes = pcap_nanos(&[(T0, frame)]);
    let reader = PcapReader::new(std::io::Cursor::new(bytes.clone())).unwrap();
    assert!(!format!("{reader:?}").contains(&format!("{bytes:?}")));
}

#[test]
fn review_torn_source_is_a_sticky_fault_and_still_finalizes_flows() {
    let frame = Pkt::tcp_v4(Eth::to(OWN), CLIENT, SERVER, Tcp::syn(51002, 80, 1)).build();
    let mut bytes = pcap_nanos(&[(T0, frame)]);
    bytes.push(0); // Torn next record header after an accepted connection.
    let mut source = PcapReader::new(bytes.as_slice()).unwrap();
    let mut s = sensor();
    let mut sink = VecSink::new();
    assert_eq!(s.run(&mut source, &ManualClock::new(WALL), &mut sink), Err(SensorError::PcapTruncated));
    assert_eq!(s.status(), Status::Fault(FaultCode::SourceFailure));
    assert_eq!(s.flow_count(), 0);
    assert_eq!(sink.of_kind("conn").len(), 1);
    assert!(s.loss_report().degraded_or_unknown());
}

#[test]
fn review_dns_gap_without_ack_is_counted_when_parser_stops() {
    let mut s = sensor();
    let mut sink = VecSink::new();
    let syn = Pkt::tcp_v4(Eth::to(OWN), CLIENT, SERVER, Tcp::syn(51003, 53, 100)).build();
    feed(&mut s, &mut sink, T0, &syn);
    let jump = Pkt::tcp_v4(Eth::to(OWN), CLIENT, SERVER, Tcp::new(51003, 53, 110, 0, "A")).payload(b"xx").build();
    feed(&mut s, &mut sink, T0 + MS, &jump);
    assert_eq!(s.health().tcp_missed_bytes, 0, "no peer ACK confirmed the hole");
    assert_eq!(s.health().dns_gap_stops, 1);
    assert!(s.health().is_degraded());
}

#[test]
fn review_truncated_non_dns_udp_is_a_loss_indicator() {
    let full = Pkt::udp_v4(Eth::to(OWN), CLIENT, SERVER, 51004, 9000).payload(b"1234567890").build();
    let mut s = sensor();
    feed(&mut s, &mut VecSink::new(), T0, &full[..full.len() - 3]);
    assert_eq!(s.health().udp_payload_truncated, 1);
    assert!(s.health().is_degraded());
}

#[test]
fn review_encoded_http_length_difference_is_a_loss_indicator() {
    let mut conv = Conv::new(51005, 80, T0);
    conv.handshake();
    conv.step(true, "A", b"GET / HTTP/1.1\r\n\r\n");
    conv.step(false, "A", b"HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Length: 3\r\n\r\nabc");
    let mut s = sensor();
    replay(&mut s, &mut VecSink::new(), &conv.frames);
    assert_eq!(s.health().http_encoded_body_not_decoded, 1);
    assert!(s.health().is_degraded());
}

#[test]
fn live_idle_ticks_flush_timers_and_continue_to_next_read() {
    use spud_netsensor::source::PacketSource;
    struct IdleSource<'a> { clock: &'a ManualClock, reads: u32 }
    impl PacketSource for IdleSource<'_> {
        fn next_frame(&mut self, buf: &mut Vec<u8>) -> Result<Option<FrameMeta>, SensorError> {
            buf.clear();
            self.reads += 1;
            self.clock.set_wall(WALL + 120.0);
            Ok(None)
        }
        fn idle(&self) -> bool { self.reads == 1 }
        fn stats(&self) -> Option<SourceStats> { Some(SourceStats::default()) }
    }
    let mut s = sensor();
    let mut sink = VecSink::new();
    let frame = Pkt::tcp_v4(Eth::to(OWN), CLIENT, SERVER, Tcp::new(12345, 80, 10, 0, "S")).build();
    feed(&mut s, &mut sink, T0, &frame);
    let clock = ManualClock::new(WALL);
    let mut source = IdleSource { clock: &clock, reads: 0 };
    s.run(&mut source, &clock, &mut sink).unwrap();
    assert_eq!(source.reads, 2, "idle must not end admission");
    assert_eq!(sink.of_kind("conn").len(), 1);
    assert_eq!(s.status(), Status::Stopped);
    assert!(s.loss_report().loss_observable);
}

#[test]
fn live_read_failure_does_not_hide_its_final_drop_report() {
    use spud_netsensor::source::PacketSource;
    struct Failed;
    impl PacketSource for Failed {
        fn next_frame(&mut self, _: &mut Vec<u8>) -> Result<Option<FrameMeta>, SensorError> {
            Err(SensorError::LiveCapture)
        }
        fn stats(&self) -> Option<SourceStats> { Some(SourceStats { received: 20, dropped: 7, link: 20 }) }
    }
    let mut s = sensor();
    let mut sink = VecSink::new();
    assert_eq!(s.run(&mut Failed, &ManualClock::new(WALL), &mut sink).unwrap_err(), SensorError::LiveCapture);
    assert_eq!(s.loss_report().capture_dropped_total, 7);
    // The read failure is the fault now; the drops it reported are still counted.
    assert_eq!(s.status(), Status::Fault(FaultCode::SourceFailure));
}
