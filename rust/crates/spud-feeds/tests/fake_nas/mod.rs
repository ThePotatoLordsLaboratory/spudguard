//! A fake storage server for tests: TLS (certificates made by `rcgen` while the test runs; no key
//! is ever written to the repository), the WebSocket opening, JSON-RPC `auth.login_ex` and
//! `audit.query`, loopback only. Behaviour can be changed while it runs, to misbehave on purpose.
#![allow(dead_code)]

use rcgen::{BasicConstraints, CertificateParams, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair, KeyUsagePurpose, SanType};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use spud_proto::{Map, Value, canonical, strict};
use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

/// The only key the fake accepts. Obviously fake; tests check it is never written anywhere.
pub const FAKE_KEY: &str = "FAKE-TEST-KEY-not-a-real-credential-0001";
pub const USERNAME: &str = "audit-reader";

/// A test authority and a server certificate it signed.
pub struct Pki {
    pub ca_pem: String,
    pub ca_der: CertificateDer<'static>,
    pub leaf: CertificateDer<'static>,
    pub leaf_key: Vec<u8>,
}

fn leaf_params(names: &[&str]) -> CertificateParams {
    let mut p = CertificateParams::new(Vec::<String>::new()).unwrap();
    for n in names {
        match n.parse::<std::net::IpAddr>() {
            Ok(ip) => p.subject_alt_names.push(SanType::IpAddress(ip)),
            Err(_) => p.subject_alt_names.push(SanType::DnsName((*n).try_into().unwrap())),
        }
    }
    p.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    p.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    p
}

/// An authority and a leaf for `names` (addresses or DNS names).
pub fn pki(names: &[&str]) -> Pki {
    let mut ca = CertificateParams::new(Vec::<String>::new()).unwrap();
    ca.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::DigitalSignature];
    let ca_key = KeyPair::generate().unwrap();
    let ca_cert = ca.self_signed(&ca_key).unwrap();
    let issuer = Issuer::new(ca, ca_key);
    let key = KeyPair::generate().unwrap();
    let leaf = leaf_params(names).signed_by(&key, &issuer).unwrap();
    Pki { ca_pem: ca_cert.pem(), ca_der: ca_cert.der().clone(), leaf: leaf.der().clone(), leaf_key: key.serialize_der() }
}

/// A self-signed server certificate (no authority), as a home server often has.
pub fn self_signed(names: &[&str]) -> Pki {
    let key = KeyPair::generate().unwrap();
    let cert = leaf_params(names).self_signed(&key).unwrap();
    Pki { ca_pem: cert.pem(), ca_der: cert.der().clone(), leaf: cert.der().clone(), leaf_key: key.serialize_der() }
}

pub fn pin_of(cert: &CertificateDer<'_>) -> String {
    spud_proto::digest::sha256_hex(cert.as_ref()).as_str().to_owned()
}

/// What the fake does when asked for audit rows.
#[derive(Clone, Debug)]
pub enum Answer {
    Normal,
    /// Send these bytes (already framed) instead of the answer.
    Raw(Vec<u8>),
    /// Send this text as one frame instead of the answer.
    Text(String),
    /// Wait this long, then answer normally.
    Delay(Duration),
    /// Close the connection without answering.
    Close,
    /// Send this many notices (no id) before the answer.
    Notices(usize),
    /// Answer with one more row than the limit.
    TooMany,
    /// Answer with the id plus one.
    WrongId,
    /// Answer with an error member.
    Error,
}

#[derive(Clone, Debug)]
pub enum Login {
    Ok,
    /// `response_type` other than SUCCESS.
    Refused,
    /// An `error` answer.
    Error,
}

#[derive(Clone, Debug)]
pub struct Behaviour {
    pub login: Login,
    pub answer: Answer,
    /// Applies `answer` only from this query on (0-based); earlier ones are normal.
    pub misbehave_from: usize,
}

impl Default for Behaviour {
    fn default() -> Self {
        Behaviour { login: Login::Ok, answer: Answer::Normal, misbehave_from: 0 }
    }
}

#[derive(Clone)]
pub struct Fake {
    pub addr: SocketAddr,
    /// Rows by service, in the order they were added.
    pub rows: Arc<Mutex<BTreeMap<String, Vec<Value>>>>,
    pub behaviour: Arc<Mutex<Behaviour>>,
    pub connections: Arc<AtomicUsize>,
    pub queries: Arc<AtomicUsize>,
    /// Every method name received, in order.
    pub methods: Arc<Mutex<Vec<String>>>,
}

impl Fake {
    pub fn add(&self, rows: &[Value]) {
        let mut all = self.rows.lock().unwrap();
        for r in rows {
            let service = r.get("service").and_then(Value::as_str).unwrap().to_owned();
            all.entry(service).or_default().push(r.clone());
        }
    }

    pub fn set(&self, b: Behaviour) {
        *self.behaviour.lock().unwrap() = b;
    }
}

pub fn row(ts: i64, event: &str, success: bool, service: &str, audit_id: Option<&str>) -> Value {
    let mut m = Map::new();
    m.insert("audit_id".into(), audit_id.map_or(Value::Null, Value::from));
    m.insert("message_timestamp".into(), Value::from(ts));
    m.insert("event".into(), event.into());
    m.insert("success".into(), Value::Bool(success));
    m.insert("service".into(), service.into());
    Value::Object(m)
}

/// Start a fake server presenting `pki`'s leaf, on loopback.
pub fn start(pki: &Pki) -> Fake {
    // rustls 0.23.48 deprecated ring for PQ; ring stays pinned for offline reproducible builds without aws-lc-rs/CMake.
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let cfg = rustls::ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![pki.leaf.clone()], PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(pki.leaf_key.clone())))
        .unwrap();
    let cfg = Arc::new(cfg);
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let fake = Fake {
        addr: listener.local_addr().unwrap(),
        rows: Arc::default(),
        behaviour: Arc::default(),
        connections: Arc::default(),
        queries: Arc::default(),
        methods: Arc::default(),
    };
    let f = fake.clone();
    std::thread::spawn(move || {
        for tcp in listener.incoming() {
            let Ok(tcp) = tcp else { continue };
            f.connections.fetch_add(1, Ordering::SeqCst);
            let f = f.clone();
            let cfg = Arc::clone(&cfg);
            std::thread::spawn(move || {
                let _ = serve(&f, cfg, tcp);
            });
        }
    });
    fake
}

pub fn frame(b0: u8, payload: &[u8]) -> Vec<u8> {
    let mut f = vec![b0];
    let len = payload.len();
    if len < 126 {
        f.push(len as u8);
    } else if len <= 0xFFFF {
        f.push(126);
        f.extend_from_slice(&(len as u16).to_be_bytes());
    } else {
        f.push(127);
        f.extend_from_slice(&(len as u64).to_be_bytes());
    }
    f.extend_from_slice(payload);
    f
}

type Tls = rustls::StreamOwned<rustls::ServerConnection, TcpStream>;

fn read_client_frame(s: &mut Tls) -> std::io::Result<(u8, Vec<u8>)> {
    let mut h = [0u8; 2];
    s.read_exact(&mut h)?;
    assert_eq!(h[1] & 0x80, 0x80, "client frames are masked");
    let len = match h[1] & 0x7F {
        126 => {
            let mut e = [0u8; 2];
            s.read_exact(&mut e)?;
            u16::from_be_bytes(e) as usize
        }
        127 => {
            let mut e = [0u8; 8];
            s.read_exact(&mut e)?;
            u64::from_be_bytes(e) as usize
        }
        n => n as usize,
    };
    let mut mask = [0u8; 4];
    s.read_exact(&mut mask)?;
    let mut p = vec![0u8; len];
    s.read_exact(&mut p)?;
    for (i, b) in p.iter_mut().enumerate() {
        *b ^= mask[i % 4];
    }
    Ok((h[0] & 0x0F, p))
}

fn send_json(s: &mut Tls, v: &Value) -> std::io::Result<()> {
    s.write_all(&frame(0x81, &canonical::to_vec(v)))?;
    s.flush()
}

fn answer(id: &Value, result: Value) -> Value {
    let mut m = Map::new();
    m.insert("jsonrpc".into(), "2.0".into());
    m.insert("id".into(), id.clone());
    m.insert("result".into(), result);
    Value::Object(m)
}

fn query_rows(f: &Fake, params: &Value) -> (Vec<Value>, usize) {
    let p = &params.as_array().unwrap()[0];
    let service = p.get("services").unwrap().as_array().unwrap()[0].as_str().unwrap().to_owned();
    let filters = p.get("query-filters").unwrap().as_array().unwrap();
    let bound = |i: usize| filters[i].as_array().unwrap()[2].as_i64().unwrap();
    let (start, end) = (bound(0), bound(1));
    let options = p.get("query-options").unwrap();
    let limit = options.get("limit").unwrap().as_i64().unwrap() as usize;
    let select: Vec<&str> = options.get("select").unwrap().as_array().unwrap().iter().map(|v| v.as_str().unwrap()).collect();
    assert_eq!(select, ["audit_id", "message_timestamp", "event", "success", "service"]);
    let all = f.rows.lock().unwrap();
    let mut rows: Vec<Value> = all
        .get(&service)
        .map(|v| {
            v.iter()
                .filter(|r| {
                    let t = r.get("message_timestamp").unwrap().as_i64().unwrap();
                    start <= t && t < end
                })
                .cloned()
                .collect()
        })
        .unwrap_or_default();
    let key = |r: &Value| {
        (r.get("message_timestamp").unwrap().as_i64().unwrap(), r.get("audit_id").and_then(Value::as_str).unwrap_or("").to_owned())
    };
    rows.sort_by_key(key);
    (rows, limit)
}

fn serve(f: &Fake, cfg: Arc<rustls::ServerConfig>, tcp: TcpStream) -> std::io::Result<()> {
    tcp.set_read_timeout(Some(Duration::from_secs(20)))?;
    let conn = rustls::ServerConnection::new(cfg).map_err(std::io::Error::other)?;
    let mut s = rustls::StreamOwned::new(conn, tcp);
    let mut head = Vec::new();
    let mut b = [0u8; 1];
    while !head.ends_with(b"\r\n\r\n") {
        s.read_exact(&mut b)?;
        head.push(b[0]);
        assert!(head.len() < 8192);
    }
    let text = String::from_utf8(head).unwrap();
    assert!(text.starts_with("GET /api/current HTTP/1.1\r\n"), "{text}");
    let key = text
        .lines()
        .find_map(|l| l.strip_prefix("Sec-WebSocket-Key: "))
        .unwrap()
        .trim()
        .to_owned();
    let accept = spud_feeds::ws::accept_for(&key);
    write!(s, "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\n\r\n")?;
    s.flush()?;
    let mut query_number = 0usize;
    loop {
        let (op, payload) = read_client_frame(&mut s)?;
        if op == 0x8 {
            return Ok(());
        }
        assert_eq!(op, 0x1, "only text frames are sent");
        let req = strict::parse(&payload, &strict::Limits::default()).unwrap();
        assert_eq!(req.get("jsonrpc").and_then(Value::as_str), Some("2.0"));
        let id = req.get("id").unwrap().clone();
        assert!(id.as_i64().is_some());
        let method = req.get("method").and_then(Value::as_str).unwrap().to_owned();
        f.methods.lock().unwrap().push(method.clone());
        let behaviour = f.behaviour.lock().unwrap().clone();
        match method.as_str() {
            "auth.login_ex" => {
                let p = &req.get("params").unwrap().as_array().unwrap()[0];
                let good = p.get("mechanism").and_then(Value::as_str) == Some("API_KEY_PLAIN")
                    && p.get("username").and_then(Value::as_str) == Some(USERNAME)
                    && p.get("api_key").and_then(Value::as_str) == Some(FAKE_KEY)
                    && p.get("login_options").and_then(|o| o.get("user_info")) == Some(&Value::Bool(false));
                let mut r = Map::new();
                match (behaviour.login, good) {
                    (Login::Error, _) => {
                        let mut m = Map::new();
                        m.insert("jsonrpc".into(), "2.0".into());
                        m.insert("id".into(), id);
                        m.insert("error".into(), Value::Object(Map::new()));
                        send_json(&mut s, &Value::Object(m))?;
                        continue;
                    }
                    (Login::Ok, true) => {
                        r.insert("response_type".into(), "SUCCESS".into());
                        r.insert("user_info".into(), Value::Null);
                        r.insert("authenticator".into(), "LEVEL_1".into());
                    }
                    _ => {
                        r.insert("response_type".into(), "AUTH_ERR".into());
                    }
                }
                send_json(&mut s, &answer(&id, Value::Object(r)))?;
            }
            "audit.query" => {
                f.queries.fetch_add(1, Ordering::SeqCst);
                let (mut rows, limit) = query_rows(f, req.get("params").unwrap());
                let how = if query_number >= behaviour.misbehave_from { behaviour.answer } else { Answer::Normal };
                query_number += 1;
                match how {
                    Answer::Normal => {}
                    Answer::Raw(bytes) => {
                        s.write_all(&bytes)?;
                        s.flush()?;
                        continue;
                    }
                    Answer::Text(t) => {
                        s.write_all(&frame(0x81, t.as_bytes()))?;
                        s.flush()?;
                        continue;
                    }
                    Answer::Delay(d) => std::thread::sleep(d),
                    Answer::Close => {
                        s.conn.send_close_notify();
                        let _ = s.flush();
                        return Ok(());
                    }
                    Answer::Notices(n) => {
                        for _ in 0..n {
                            let mut m = Map::new();
                            m.insert("jsonrpc".into(), "2.0".into());
                            m.insert("method".into(), "collection_update".into());
                            send_json(&mut s, &Value::Object(m))?;
                        }
                    }
                    Answer::TooMany => {
                        let last = rows.last().cloned().unwrap_or_else(|| row(1, "X", true, "SYSTEM", None));
                        rows = vec![last; limit + 1];
                        send_json(&mut s, &answer(&id, Value::Array(rows)))?;
                        continue;
                    }
                    Answer::WrongId => {
                        let wrong = Value::from(id.as_i64().unwrap() + 1);
                        send_json(&mut s, &answer(&wrong, Value::Array(Vec::new())))?;
                        continue;
                    }
                    Answer::Error => {
                        let mut m = Map::new();
                        m.insert("jsonrpc".into(), "2.0".into());
                        m.insert("id".into(), id);
                        m.insert("error".into(), Value::Object(Map::new()));
                        send_json(&mut s, &Value::Object(m))?;
                        continue;
                    }
                }
                rows.truncate(limit);
                send_json(&mut s, &answer(&id, Value::Array(rows)))?;
            }
            other => panic!("unexpected method {other}"),
        }
    }
}
