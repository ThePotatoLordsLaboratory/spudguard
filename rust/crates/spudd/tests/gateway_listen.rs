//! Gateway listener, enrollment, and export. Loopback only. Throwaway certificates.
#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::indexing_slicing)]
#![allow(clippy::too_many_lines, clippy::cognitive_complexity)]
use rcgen::{BasicConstraints, CertificateParams, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair, KeyUsagePurpose};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
use spud_agent::{AgentEvent, EventSink, Route, Source, spool::SpoolSink, uplink::PinnedUplink};
use spud_proto::Value;
use spud_wire::{
    ids::DeviceId,
    limits::{ALPN_ENROLL, ALPN_WIRE},
    msg::Message,
    tls::{self, ManagerPins, SpkiPin},
};
use spudd::gateway_listen::{self, Health};
use std::{
    fs,
    net::SocketAddr,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    process::Command,
    time::Duration,
};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

struct Pki {
    ca_pem: String,
    ca: CertificateDer<'static>,
    server_pem: String,
    server: CertificateDer<'static>,
    server_key_pem: String,
    client_pem: String,
    client: CertificateDer<'static>,
    client_key: Vec<u8>,
    other_pem: String,
    other: CertificateDer<'static>,
    other_key: Vec<u8>,
}

struct Foreign {
    cert: CertificateDer<'static>,
    key: Vec<u8>,
}

struct Lab {
    root: tempfile::TempDir,
    state: PathBuf,
    config: PathBuf,
    pki: Pki,
}

struct Stored {
    device: String,
    epoch: i64,
    sequence: i64,
    source: String,
    body: Vec<u8>,
}

fn mode(path: &Path, bits: u32) {
    fs::set_permissions(path, fs::Permissions::from_mode(bits)).unwrap();
}

fn write_secret(path: &Path, bytes: &[u8]) {
    fs::write(path, bytes).unwrap();
    mode(path, 0o600);
}

fn privdir() -> tempfile::TempDir {
    tempfile::Builder::new().permissions(fs::Permissions::from_mode(0o700)).tempdir().unwrap()
}

fn subdir(root: &Path, name: &str) -> PathBuf {
    let path = root.join(name);
    fs::create_dir(&path).unwrap();
    mode(&path, 0o700);
    path
}

fn pki() -> Pki {
    let mut ca_params = CertificateParams::new(Vec::<String>::new()).unwrap();
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca_params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::DigitalSignature];
    let ca_key = KeyPair::generate().unwrap();
    let ca_cert = ca_params.self_signed(&ca_key).unwrap();
    let issuer = Issuer::new(ca_params, ca_key);
    let mut leaf = CertificateParams::new(vec!["manager.test".into()]).unwrap();
    leaf.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    leaf.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth, ExtendedKeyUsagePurpose::ClientAuth];
    let server_key = KeyPair::generate().unwrap();
    let server = leaf.signed_by(&server_key, &issuer).unwrap();
    let client_key = KeyPair::generate().unwrap();
    let client = leaf.signed_by(&client_key, &issuer).unwrap();
    let other_key = KeyPair::generate().unwrap();
    let other = leaf.signed_by(&other_key, &issuer).unwrap();
    Pki {
        ca_pem: ca_cert.pem(),
        ca: ca_cert.der().clone(),
        server_pem: server.pem(),
        server: server.der().clone(),
        server_key_pem: server_key.serialize_pem(),
        client_pem: client.pem(),
        client: client.der().clone(),
        client_key: client_key.serialize_der(),
        other_pem: other.pem(),
        other: other.der().clone(),
        other_key: other_key.serialize_der(),
    }
}

fn foreign() -> Foreign {
    let mut ca_params = CertificateParams::new(Vec::<String>::new()).unwrap();
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca_params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::DigitalSignature];
    let ca_key = KeyPair::generate().unwrap();
    let issuer = Issuer::new(ca_params, ca_key);
    let mut leaf = CertificateParams::new(vec!["other.test".into()]).unwrap();
    leaf.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    leaf.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
    let key = KeyPair::generate().unwrap();
    let cert = leaf.signed_by(&key, &issuer).unwrap();
    Foreign { cert: cert.der().clone(), key: key.serialize_der() }
}

fn device_of(cert: &CertificateDer<'_>) -> DeviceId {
    SpkiPin::from_cert(cert).unwrap().device_id()
}

fn policy() -> spud_proto::Sha256Hex {
    spud_proto::digest::sha256_hex(b"policy")
}

fn hex_id(byte: u8) -> String {
    format!("{byte:02x}").repeat(16)
}

fn sources() -> serde_json::Value {
    let mut map = serde_json::Map::new();
    for name in ["journal", "tail", "audit", "fim", "health", "canary", "gap", "quarantine", "policy"] {
        map.insert(name.to_owned(), serde_json::Value::String("high".into()));
    }
    serde_json::Value::Object(map)
}

fn pkcs8(bytes: &[u8]) -> PrivateKeyDer<'static> {
    PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(bytes.to_vec()))
}

fn config_text(state: &Path, certs: &Path, listen: &str, extra: &str) -> String {
    format!(
        "state_dir = \"{}\"\nlisten = \"{listen}\"\nca_file = \"{}\"\ncertificate_file = \"{}\"\nprivate_key_file = \"{}\"\n{extra}\n",
        state.display(),
        certs.join("ca.pem").display(),
        certs.join("server.pem").display(),
        certs.join("server.key").display(),
    )
}

impl Lab {
    fn open(extra: &str) -> Self {
        let root = privdir();
        let state = subdir(root.path(), "gateway-state");
        let certs = subdir(root.path(), "certs");
        let pki = pki();
        write_secret(&certs.join("ca.pem"), pki.ca_pem.as_bytes());
        write_secret(&certs.join("server.pem"), pki.server_pem.as_bytes());
        write_secret(&certs.join("server.key"), pki.server_key_pem.as_bytes());
        let config = root.path().join("gateway.toml");
        write_secret(&config, config_text(&state, &certs, "127.0.0.1:0", extra).as_bytes());
        Self { root, state, config, pki }
    }

    fn rewrite(&self, extra: &str) {
        let text = config_text(&self.state, &self.root.path().join("certs"), "127.0.0.1:0", extra);
        write_secret(&self.config, text.as_bytes());
    }
}

fn request_bytes(device: &str, pem: &str, asset: &str, marker: u8) -> Vec<u8> {
    serde_json::to_vec(&serde_json::json!({
        "schema": "spudguard.gateway.enroll-request.v1",
        "device": device,
        "certificate_pem": pem,
        "asset": asset,
        "epoch": 1,
        "generation": 1,
        "policy": policy().as_str(),
        "detector_device": hex_id(marker),
        "enrollment": hex_id(marker.wrapping_add(1)),
        "boot": hex_id(marker.wrapping_add(2)),
        "target": hex_id(marker.wrapping_add(3)),
        "vantage": hex_id(marker.wrapping_add(4)),
        "sources": sources(),
    }))
    .unwrap()
}

fn write_request(path: &Path, device: &str, pem: &str, asset: &str, marker: u8) {
    write_secret(path, &request_bytes(device, pem, asset, marker));
}

fn cli(args: &[&str]) -> std::process::Output {
    Command::new(env!("CARGO_BIN_EXE_spudd")).args(args).output().unwrap()
}

fn assert_code(output: &std::process::Output, code: &str) {
    let err = String::from_utf8_lossy(&output.stderr);
    assert_eq!(output.status.code(), Some(2), "{err}");
    assert!(err.contains(code), "{err}");
}

fn listing(dir: &Path) -> Vec<String> {
    let mut names = Vec::new();
    for entry in fs::read_dir(dir).unwrap() {
        names.push(entry.unwrap().file_name().to_string_lossy().into_owned());
    }
    names.sort();
    names
}

fn event(n: i64) -> AgentEvent {
    AgentEvent::build(Source::Tail, Route::RetainOnly, n, spud_proto::map_of([("sequence", Value::from(n))])).unwrap()
}

fn padded(n: i64) -> AgentEvent {
    let pad = "x".repeat(2000);
    AgentEvent::build(
        Source::Tail,
        Route::RetainOnly,
        n,
        spud_proto::map_of([("sequence", Value::from(n)), ("padding", Value::from(pad))]),
    )
    .unwrap()
}

fn uplink_for(pki: &Pki, cert: &CertificateDer<'static>, key: &[u8]) -> PinnedUplink {
    PinnedUplink::new(
        std::slice::from_ref(&pki.ca),
        ManagerPins::single(SpkiPin::from_cert(&pki.server).unwrap()),
        vec![cert.clone()],
        pkcs8(key),
        ServerName::try_from("manager.test").unwrap(),
    )
    .unwrap()
}

async fn send<S: AsyncWrite + Unpin>(io: &mut S, msg: Message) {
    let bytes = msg.encode().unwrap();
    io.write_all(&(u32::try_from(bytes.len()).unwrap()).to_be_bytes()).await.unwrap();
    io.write_all(&bytes).await.unwrap();
    io.flush().await.unwrap();
}

/// Like [`send`], but says whether the write went through. A peer that has already closed the
/// connection makes the write fail, which is an answer too.
async fn try_send<S: AsyncWrite + Unpin>(io: &mut S, msg: Message) -> bool {
    let bytes = msg.encode().unwrap();
    io.write_all(&(u32::try_from(bytes.len()).unwrap()).to_be_bytes()).await.is_ok()
        && io.write_all(&bytes).await.is_ok()
        && io.flush().await.is_ok()
}

async fn read_frame<S: AsyncRead + Unpin>(io: &mut S) -> Option<Message> {
    let mut header = [0u8; 4];
    io.read_exact(&mut header).await.ok()?;
    let n = u32::from_be_bytes(header) as usize;
    assert!(n <= 262_144);
    let mut body = vec![0; n];
    io.read_exact(&mut body).await.ok()?;
    Some(Message::decode(&body).unwrap())
}

async fn read_msg<S: AsyncRead + Unpin>(io: &mut S) -> Option<Message> {
    tokio::time::timeout(Duration::from_secs(3), read_frame(io)).await.unwrap_or_default()
}

async fn open_tls(
    pki: &Pki,
    cert: &CertificateDer<'static>,
    key: &[u8],
    alpn: &[u8],
    addr: SocketAddr,
) -> std::io::Result<tokio_rustls::client::TlsStream<tokio::net::TcpStream>> {
    let sock = tokio::net::TcpStream::connect(addr).await?;
    sock.set_nodelay(true)?;
    let cfg = tls::client_config(
        std::slice::from_ref(&pki.ca),
        ManagerPins::single(SpkiPin::from_cert(&pki.server).unwrap()),
        vec![cert.clone()],
        pkcs8(key),
        alpn,
    )
    .unwrap();
    tokio_rustls::TlsConnector::from(cfg).connect(ServerName::try_from("manager.test").unwrap(), sock).await
}

fn tls12_hello() -> Vec<u8> {
    let mut body = Vec::new();
    body.extend_from_slice(&[0x03, 0x03]);
    body.extend(std::iter::repeat_n(0u8, 32));
    body.push(0);
    body.extend_from_slice(&[0x00, 0x02, 0x13, 0x01]);
    body.extend_from_slice(&[0x01, 0x00]);
    body.extend_from_slice(&[0x00, 0x07, 0x00, 0x2b, 0x00, 0x03, 0x02, 0x03, 0x03]);
    let mut handshake = Vec::new();
    handshake.push(1);
    let n = body.len();
    handshake.push(u8::try_from((n >> 16) & 0xff).unwrap());
    handshake.push(u8::try_from((n >> 8) & 0xff).unwrap());
    handshake.push(u8::try_from(n & 0xff).unwrap());
    handshake.extend_from_slice(&body);
    let mut record = vec![0x16, 0x03, 0x01];
    record.extend_from_slice(&u16::try_from(handshake.len()).unwrap().to_be_bytes());
    record.extend_from_slice(&handshake);
    record
}

async fn deliver(
    addr: SocketAddr,
    pki: &Pki,
    cert: &CertificateDer<'static>,
    key: &[u8],
    spool: &SpoolSink<'_>,
) -> Result<usize, spud_wire::error::WireError> {
    let sock = tokio::net::TcpStream::connect(addr).await.unwrap();
    sock.set_nodelay(true).unwrap();
    uplink_for(pki, cert, key).deliver(sock, spool, spool.hello("boot", 1, Default::default()).unwrap(), 4).await
}

async fn rejected(pki: &Pki, cert: &CertificateDer<'static>, key: &[u8], alpn: &[u8], addr: SocketAddr) {
    match tokio::time::timeout(Duration::from_secs(3), open_tls(pki, cert, key, alpn, addr)).await {
        Ok(Err(_)) => {}
        Ok(Ok(mut io)) => {
            let mut buf = [0u8; 32];
            let _ = tokio::time::timeout(Duration::from_secs(2), io.read(&mut buf)).await;
        }
        Err(_) => panic!("handshake hung"),
    }
}

async fn started(lab: &Lab) -> gateway_listen::Running {
    gateway_listen::start(gateway_listen::Config::load(&lab.config).unwrap()).await.unwrap()
}

async fn health_where(running: &gateway_listen::Running, pred: impl FnMut(&Health) -> bool) -> Health {
    match running.wait_health(pred).await {
        Ok(health) => health,
        Err(error) => {
            let health = gateway_listen::load_health(running.state_dir()).ok();
            panic!("{error} health={health:?}");
        }
    }
}

fn open_db(state: &Path) -> spud_store::rusqlite::Connection {
    let path = state.join("gateway-store").join("gateway-queue.sqlite");
    spud_store::rusqlite::Connection::open_with_flags(&path, spud_store::rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)
        .unwrap()
}

fn stored(state: &Path) -> Vec<Stored> {
    let db = open_db(state);
    let mut stmt =
        db.prepare("SELECT device, epoch, seq, source, body FROM manager_wire_records ORDER BY rowid").unwrap();
    let rows = stmt
        .query_map([], |row| {
            Ok(Stored {
                device: row.get(0)?,
                epoch: row.get(1)?,
                sequence: row.get(2)?,
                source: row.get(3)?,
                body: row.get(4)?,
            })
        })
        .unwrap();
    rows.map(|row| row.unwrap()).collect()
}

fn cursor(state: &Path) -> i64 {
    open_db(state).query_row("SELECT coalesce(max(seq), 0) FROM manager_wire_cursors", [], |row| row.get(0)).unwrap()
}

fn export_bytes(state: &Path) -> Vec<u8> {
    let mut all = Vec::new();
    for index in (1..=8).rev() {
        let path = state.join(format!("export.jsonl.{index}"));
        if path.exists() {
            all.extend(fs::read(&path).unwrap());
        }
    }
    let current = state.join("export.jsonl");
    if current.exists() {
        all.extend(fs::read(&current).unwrap());
    }
    all
}

fn export_lines(state: &Path) -> Vec<gateway_listen::ExportLine> {
    let bytes = export_bytes(state);
    if !bytes.is_empty() {
        assert_eq!(bytes.last().copied(), Some(b'\n'));
    }
    bytes
        .split(|&byte| byte == b'\n')
        .filter(|line| !line.is_empty())
        .map(|line| {
            let parsed = gateway_listen::parse_export_line(line).unwrap();
            let again = gateway_listen::export_line(
                &parsed.device,
                parsed.epoch,
                parsed.sequence,
                &parsed.source,
                &parsed.record,
            )
            .unwrap();
            assert_eq!(again, line);
            parsed
        })
        .collect()
}

fn assert_same(state: &Path, device: &str) {
    let rows = stored(state);
    let lines = export_lines(state);
    assert_eq!(lines.len(), rows.len());
    for (line, row) in lines.iter().zip(&rows) {
        assert_eq!(line.device, row.device);
        assert_eq!(line.epoch, row.epoch);
        assert_eq!(line.sequence, row.sequence);
        assert_eq!(line.source, row.source);
        assert_eq!(line.record, row.body);
        assert_eq!(line.device, device);
    }
    let expected: Vec<i64> = (1..=i64::try_from(rows.len()).unwrap()).collect();
    assert_eq!(rows.iter().map(|row| row.sequence).collect::<Vec<_>>(), expected);
    if rows.is_empty() {
        assert_eq!(cursor(state), 0);
    } else {
        assert_eq!(cursor(state), rows.last().unwrap().sequence);
    }
}

fn assert_round_trip(state: &Path, device: &str) {
    let registry = fs::read(state.join("registry.json")).unwrap();
    assert_eq!(gateway_listen::load_registry(state).unwrap(), gateway_listen::parse_registry(&registry).unwrap());
    let health = fs::read(state.join("health.json")).unwrap();
    let parsed = gateway_listen::parse_health(&health).unwrap();
    assert_eq!(gateway_listen::load_health(state).unwrap(), parsed);
    assert!(!health.windows(device.len()).any(|window| window == device.as_bytes()));
    for reason in gateway_listen::REFUSAL_REASONS {
        assert!(parsed.refused.contains_key(*reason));
    }
    let position = fs::read(state.join("export-position.json")).unwrap();
    assert_eq!(
        gateway_listen::load_export_position(state).unwrap(),
        gateway_listen::parse_export_position(&position).unwrap()
    );
    let contacts = fs::read(state.join("contacts.json")).unwrap();
    assert_eq!(gateway_listen::load_contacts(state).unwrap(), gateway_listen::parse_contacts(&contacts).unwrap());
    let counters = fs::read(state.join("counters.json")).unwrap();
    assert_eq!(gateway_listen::load_counters(state).unwrap(), gateway_listen::parse_counters(&counters).unwrap());
    let audit = fs::read_to_string(state.join("audit.log")).unwrap();
    assert!(!audit.contains("BEGIN"));
    for line in audit.lines() {
        let parsed = gateway_listen::parse_audit_line(line).unwrap();
        assert_eq!(parsed.device, device);
    }
    assert_same(state, device);
}

async fn enroll_and_deliver(extra: &str, count: i64, make: fn(i64) -> AgentEvent) -> (Lab, String) {
    let lab = Lab::open(extra);
    let id = device_of(&lab.pki.client).to_string();
    let request = lab.root.path().join("request.json");
    write_request(&request, &id, &lab.pki.client_pem, "endpoint-a", 1);
    let enrolled = cli(&[
        "gateway-enroll",
        "--config",
        lab.config.to_str().unwrap(),
        "--request",
        request.to_str().unwrap(),
        "--confirm",
        &id,
    ]);
    assert!(enrolled.status.success(), "{}", String::from_utf8_lossy(&enrolled.stderr));
    let policy = policy();
    let agent = privdir();
    let db = spud_agent::state::open_state(agent.path(), 1).unwrap();
    let mut spool = SpoolSink::new(&db, device_of(&lab.pki.client), 1, policy, Default::default()).unwrap();
    for n in 1..=count {
        spool.admit(&[make(n)]).unwrap();
    }
    let running = started(&lab).await;
    let sent = deliver(running.local_addr, &lab.pki, &lab.pki.client, &lab.pki.client_key, &spool).await.unwrap();
    assert!(sent >= 1);
    assert!(spool.offer(Default::default()).unwrap().is_none());
    health_where(&running, |health| health.records_stored == u64::try_from(count).unwrap() && health.export_lag == 0)
        .await;
    running.finished().await.unwrap();
    assert_same(&lab.state, &id);
    (lab, id)
}

#[tokio::test]
async fn enrolled_agent_delivers_once_in_order_to_store_and_export() {
    let (lab, id) = enroll_and_deliver("", 3, event).await;
    assert_round_trip(&lab.state, &id);
    assert!(!lab.state.join("export.jsonl.1").exists());
    let health = gateway_listen::load_health(&lab.state).unwrap();
    assert_eq!(health.stopping, 1);
    assert_eq!(health.records_stored, 3);
    assert_eq!(health.duplicate_batches, 0);
    assert!(health.accepted >= 1);
    assert!(health.listen.starts_with("127.0.0.1:"));
}

#[tokio::test]
async fn state_files_round_trip_through_their_parsers() {
    let (lab, id) = enroll_and_deliver("", 1, event).await;
    assert_round_trip(&lab.state, &id);
    let listed = cli(&["gateway-devices", "--config", lab.config.to_str().unwrap()]);
    assert!(listed.status.success(), "{}", String::from_utf8_lossy(&listed.stderr));
    let text = String::from_utf8(listed.stdout).unwrap();
    assert!(text.contains(&format!("status=active device={id}")));
    assert!(text.contains("records=1"));
}

#[tokio::test]
async fn lost_ack_redelivery_does_not_store_or_export_twice() {
    let lab = Lab::open("");
    let id = device_of(&lab.pki.client).to_string();
    let request = lab.root.path().join("request.json");
    write_request(&request, &id, &lab.pki.client_pem, "endpoint-a", 1);
    assert!(
        cli(&[
            "gateway-enroll",
            "--config",
            lab.config.to_str().unwrap(),
            "--request",
            request.to_str().unwrap(),
            "--confirm",
            &id
        ])
        .status
        .success()
    );
    let db_dir = privdir();
    let db = spud_agent::state::open_state(db_dir.path(), 1).unwrap();
    let mut spool = SpoolSink::new(&db, device_of(&lab.pki.client), 1, policy(), Default::default()).unwrap();
    spool.admit(&[event(1)]).unwrap();
    let data = spool.offer(Default::default()).unwrap().unwrap();
    let running = started(&lab).await;
    let mut io = open_tls(&lab.pki, &lab.pki.client, &lab.pki.client_key, ALPN_WIRE, running.local_addr).await.unwrap();
    send(&mut io, Message::Hello(spool.hello("boot", 1, Default::default()).unwrap())).await;
    assert!(matches!(read_msg(&mut io).await, Some(Message::HelloAck(_))));
    send(&mut io, Message::Data(data.clone())).await;
    assert!(matches!(read_msg(&mut io).await, Some(Message::CommitAck(_))));
    drop(io);
    let mut again =
        open_tls(&lab.pki, &lab.pki.client, &lab.pki.client_key, ALPN_WIRE, running.local_addr).await.unwrap();
    send(&mut again, Message::Hello(spool.hello("boot", 1, Default::default()).unwrap())).await;
    assert!(matches!(read_msg(&mut again).await, Some(Message::HelloAck(_))));
    send(&mut again, Message::Data(data)).await;
    let Some(Message::CommitAck(ack)) = read_msg(&mut again).await else { panic!("duplicate ack") };
    assert_eq!(ack.accepted, 0);
    assert_eq!(ack.duplicates, 1);
    drop(again);
    health_where(&running, |health| health.records_stored == 1 && health.duplicate_batches >= 1).await;
    let repaired = deliver(running.local_addr, &lab.pki, &lab.pki.client, &lab.pki.client_key, &spool).await.unwrap();
    assert_eq!(repaired, 0);
    assert!(spool.offer(Default::default()).unwrap().is_none());
    health_where(&running, |health| health.records_stored == 1 && health.export_lag == 0).await;
    running.finished().await.unwrap();
    assert_same(&lab.state, &id);
    assert_eq!(stored(&lab.state).len(), 1);
    assert_eq!(export_lines(&lab.state).len(), 1);
}

#[tokio::test]
async fn unknown_wrong_cert_plaintext_tls12_and_alpn_are_refused_and_counted() {
    let lab = Lab::open("");
    let id = device_of(&lab.pki.client).to_string();
    let request = lab.root.path().join("request.json");
    write_request(&request, &id, &lab.pki.client_pem, "endpoint-a", 1);
    assert!(
        cli(&[
            "gateway-enroll",
            "--config",
            lab.config.to_str().unwrap(),
            "--request",
            request.to_str().unwrap(),
            "--confirm",
            &id
        ])
        .status
        .success()
    );
    let running = started(&lab).await;
    let registry_before = fs::read(lab.state.join("registry.json")).unwrap();
    let audit_before = fs::read(lab.state.join("audit.log")).unwrap();
    let addr = running.local_addr;
    // TLS 1.3 finishes on the client before the server has judged the client certificate.
    rejected(&lab.pki, &lab.pki.other, &lab.pki.other_key, ALPN_WIRE, addr).await;
    let outsider = foreign();
    rejected(&lab.pki, &outsider.cert, &outsider.key, ALPN_WIRE, addr).await;
    let mut plain = tokio::net::TcpStream::connect(addr).await.unwrap();
    plain.write_all(br#"{"schema":"spudguard.gateway.enroll-request.v1"}"#).await.unwrap();
    let _ = plain.read(&mut [0u8; 32]).await;
    drop(plain);
    let mut old = tokio::net::TcpStream::connect(addr).await.unwrap();
    old.write_all(&tls12_hello()).await.unwrap();
    let _ = old.read(&mut [0u8; 64]).await;
    drop(old);
    assert!(open_tls(&lab.pki, &lab.pki.client, &lab.pki.client_key, ALPN_ENROLL, addr).await.is_err());
    health_where(&running, |health| {
        health.refused["unknown_device"] >= 1
            && health.refused["wrong_certificate"] >= 1
            && health.refused["plaintext"] >= 1
            && health.refused["tls_version"] >= 1
            && health.refused["alpn_mismatch"] >= 1
    })
    .await;
    assert_eq!(fs::read(lab.state.join("registry.json")).unwrap(), registry_before);
    assert_eq!(fs::read(lab.state.join("audit.log")).unwrap(), audit_before);
    assert_eq!(gateway_listen::load_registry(&lab.state).unwrap().devices.len(), 1);
    running.finished().await.unwrap();
}

#[tokio::test]
async fn revoke_ends_session_and_refuses_reconnect_enroll_is_live() {
    let lab = Lab::open("");
    let id = device_of(&lab.pki.client).to_string();
    let request = lab.root.path().join("a.json");
    write_request(&request, &id, &lab.pki.client_pem, "endpoint-a", 1);
    assert!(
        cli(&[
            "gateway-enroll",
            "--config",
            lab.config.to_str().unwrap(),
            "--request",
            request.to_str().unwrap(),
            "--confirm",
            &id
        ])
        .status
        .success()
    );
    let db_dir = privdir();
    let db = spud_agent::state::open_state(db_dir.path(), 1).unwrap();
    let mut spool = SpoolSink::new(&db, device_of(&lab.pki.client), 1, policy(), Default::default()).unwrap();
    spool.admit(&[event(1)]).unwrap();
    let hello = spool.hello("boot", 1, Default::default()).unwrap();
    let data = spool.offer(Default::default()).unwrap().unwrap();
    let running = started(&lab).await;
    let (ready_tx, ready_rx) = tokio::sync::oneshot::channel();
    let (go_tx, go_rx) = tokio::sync::oneshot::channel::<()>();
    let (done_tx, done_rx) = tokio::sync::oneshot::channel();
    let addr = running.local_addr;
    let pki = &lab.pki;
    let ca = pki.ca.clone();
    let server = pki.server.clone();
    let client = pki.client.clone();
    let client_key = pki.client_key.clone();
    tokio::spawn(async move {
        let sock = tokio::net::TcpStream::connect(addr).await.unwrap();
        sock.set_nodelay(true).unwrap();
        let cfg = tls::client_config(
            std::slice::from_ref(&ca),
            ManagerPins::single(SpkiPin::from_cert(&server).unwrap()),
            vec![client.clone()],
            pkcs8(&client_key),
            ALPN_WIRE,
        )
        .unwrap();
        let mut io = tokio_rustls::TlsConnector::from(cfg)
            .connect(ServerName::try_from("manager.test").unwrap(), sock)
            .await
            .unwrap();
        send(&mut io, Message::Hello(hello)).await;
        assert!(matches!(read_msg(&mut io).await, Some(Message::HelloAck(_))));
        let _ = ready_tx.send(());
        go_rx.await.unwrap();
        // The gateway may close a revoked device's session before this write or after it. Both
        // end the session without a commit; a failed write is the same answer as no reply.
        let reply = if try_send(&mut io, Message::Data(data)).await { read_msg(&mut io).await } else { None };
        let _ = done_tx.send(reply);
    });
    ready_rx.await.unwrap();
    let other_id = device_of(&lab.pki.other).to_string();
    let other_request = lab.root.path().join("b.json");
    write_request(&other_request, &other_id, &lab.pki.other_pem, "endpoint-b", 9);
    assert!(
        cli(&[
            "gateway-enroll",
            "--config",
            lab.config.to_str().unwrap(),
            "--request",
            other_request.to_str().unwrap(),
            "--confirm",
            &other_id
        ])
        .status
        .success()
    );
    running.reload().await.unwrap();
    let other_dir = privdir();
    let other_db = spud_agent::state::open_state(other_dir.path(), 1).unwrap();
    let mut other_spool =
        SpoolSink::new(&other_db, device_of(&lab.pki.other), 1, policy(), Default::default()).unwrap();
    other_spool.admit(&[event(1)]).unwrap();
    assert_eq!(deliver(addr, &lab.pki, &lab.pki.other, &lab.pki.other_key, &other_spool).await.unwrap(), 1);
    assert!(cli(&["gateway-revoke", "--config", lab.config.to_str().unwrap(), "--device", &id]).status.success());
    running.reload().await.unwrap();
    go_tx.send(()).unwrap();
    let reply = tokio::time::timeout(Duration::from_secs(3), done_rx).await.unwrap().unwrap();
    assert!(!matches!(reply, Some(Message::CommitAck(_))));
    health_where(&running, |health| health.refused["revoked"] >= 1).await;
    rejected(&lab.pki, &lab.pki.client, &lab.pki.client_key, ALPN_WIRE, addr).await;
    health_where(&running, |health| {
        health.refused["unknown_device"] >= 1 && health.devices_enrolled == 1 && health.devices_revoked == 1
    })
    .await;
    assert!(spool.offer(Default::default()).unwrap().is_some());
    running.finished().await.unwrap();
    let rows = stored(&lab.state);
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].device, other_id);
    assert_eq!(export_lines(&lab.state).len(), 1);
}

#[test]
fn enroll_requires_confirm_rejects_mismatch_and_key_change_and_audits() {
    let lab = Lab::open("");
    let id = device_of(&lab.pki.client).to_string();
    let request = lab.root.path().join("request.json");
    write_request(&request, &id, &lab.pki.client_pem, "endpoint-a", 1);
    let cfg = lab.config.to_str().unwrap();
    let req = request.to_str().unwrap();
    let request_bytes = fs::read(&request).unwrap();
    assert!(listing(&lab.state).is_empty());
    let missing = cli(&["gateway-enroll", "--config", cfg, "--request", req]);
    assert_code(&missing, "confirm_required");
    let fingerprint = spud_proto::digest::sha256_hex(lab.pki.client.as_ref());
    let request_sha256 = spud_proto::digest::sha256_hex(&request_bytes);
    assert_eq!(
        String::from_utf8(missing.stdout).unwrap(),
        format!(
            "device={id} asset=endpoint-a epoch=1 generation=1 policy={} fingerprint={fingerprint}\n\
             detector_device={}\ntarget={}\nvantage={}\n\
             sources=journal:high,tail:high,audit:high,fim:high,health:high,canary:high,gap:high,quarantine:high,policy:high\n\
             boot={}\nenrollment={}\nrequest_sha256={request_sha256}\n",
            policy(),
            hex_id(1),
            hex_id(4),
            hex_id(5),
            hex_id(3),
            hex_id(2),
        )
    );
    assert!(listing(&lab.state).is_empty());
    let wrong = if id.starts_with('a') { "b".repeat(64) } else { "a".repeat(64) };
    let mismatch = cli(&["gateway-enroll", "--config", cfg, "--request", req, "--confirm", &wrong]);
    assert_code(&mismatch, "confirm_mismatch");
    assert!(listing(&lab.state).is_empty());
    assert_eq!(fs::read(&request).unwrap(), request_bytes);
    let ok = cli(&["gateway-enroll", "--config", cfg, "--request", req, "--confirm", &id]);
    assert!(ok.status.success(), "{}", String::from_utf8_lossy(&ok.stderr));
    let again = cli(&["gateway-enroll", "--config", cfg, "--request", req, "--confirm", &id]);
    assert_code(&again, "already_enrolled");
    let clash = lab.root.path().join("clash.json");
    write_request(&clash, &id, &lab.pki.other_pem, "endpoint-a", 1);
    let conflict = cli(&["gateway-enroll", "--config", cfg, "--request", clash.to_str().unwrap(), "--confirm", &id]);
    assert_code(&conflict, "enrollment_key_conflict");
    let listed = cli(&["gateway-devices", "--config", cfg]);
    assert!(listed.status.success(), "{}", String::from_utf8_lossy(&listed.stderr));
    assert_eq!(
        String::from_utf8(listed.stdout).unwrap().trim(),
        format!("status=active device={id} last_contact=0 records=0")
    );
    assert!(cli(&["gateway-revoke", "--config", cfg, "--device", &id]).status.success());
    let twice = cli(&["gateway-revoke", "--config", cfg, "--device", &id]);
    assert_code(&twice, "already_revoked");
    let unknown = if id.starts_with('a') { "b".repeat(64) } else { "a".repeat(64) };
    assert_code(&cli(&["gateway-revoke", "--config", cfg, "--device", &unknown]), "device_unknown");
    let audit = fs::read_to_string(lab.state.join("audit.log")).unwrap();
    let parsed: Vec<_> = audit.lines().map(gateway_listen::parse_audit_line).collect::<Result<_, _>>().unwrap();
    assert_eq!(parsed.len(), 2);
    assert_eq!(parsed[0].action, "enroll");
    assert_eq!(parsed[1].action, "revoke");
    assert_eq!(parsed[0].device, id);
    assert_eq!(parsed[0].uid, u64::from(spud_store::fs::current_uid()));
    assert_eq!(parsed[0].fingerprint, spud_proto::digest::sha256_hex(lab.pki.client.as_ref()).to_string());
    assert!(!audit.contains("BEGIN"));
    assert!(!lab.state.join("GATEWAY").exists());
    let absent = lab.root.path().join("absent-state");
    let absent_cfg = lab.root.path().join("absent.toml");
    write_secret(&absent_cfg, config_text(&absent, &lab.root.path().join("certs"), "127.0.0.1:9", "").as_bytes());
    assert_code(
        &cli(&["gateway-enroll", "--config", absent_cfg.to_str().unwrap(), "--request", req, "--confirm", &id]),
        "db_missing",
    );
    assert!(!absent.exists());
}

#[test]
fn enroll_refuses_when_the_reviewed_request_bytes_change() {
    let lab = Lab::open("");
    let id = device_of(&lab.pki.client).to_string();
    let request = lab.root.path().join("request.json");
    let mut bytes = request_bytes(&id, &lab.pki.client_pem, "endpoint-a", 1);
    write_secret(&request, &bytes);
    let args = ["gateway-enroll", "--config", lab.config.to_str().unwrap(), "--request", request.to_str().unwrap()];
    let preview = cli(&args);
    assert_code(&preview, "confirm_required");
    let output = String::from_utf8(preview.stdout).unwrap();
    let digest = output.lines().last().unwrap().strip_prefix("request_sha256=").unwrap();

    // Same parsed binding and device, but a different file. A JSON-level digest would miss this.
    bytes.push(b'\n');
    write_secret(&request, &bytes);
    let confirm = ["--confirm", id.as_str(), "--request-sha256", digest];
    assert_code(&cli(&[args.as_slice(), &confirm].concat()), "request_sha256_mismatch");
    assert!(!lab.state.join("registry.json").exists());
    assert!(!lab.state.join("audit.log").exists());
}

#[test]
fn enroll_refuses_unknown_source_with_existing_code() {
    let lab = Lab::open("");
    let id = device_of(&lab.pki.client).to_string();
    let request = lab.root.path().join("request.json");
    let mut value: serde_json::Value =
        serde_json::from_slice(&request_bytes(&id, &lab.pki.client_pem, "endpoint-a", 1)).unwrap();
    value["sources"]["unknown"] = serde_json::json!("low");
    write_secret(&request, &serde_json::to_vec(&value).unwrap());
    let output =
        cli(&["gateway-enroll", "--config", lab.config.to_str().unwrap(), "--request", request.to_str().unwrap()]);
    assert_code(&output, "enrollment_request");
    assert!(output.stdout.is_empty());
    assert!(!lab.state.join("registry.json").exists());
}

#[tokio::test]
async fn excess_connections_handshake_idle_and_oversize_frame_are_bounded() {
    let lab = Lab::open("max_connections = 1\nhandshake_ms = 2000\nidle_ms = 2000\nsession_ms = 10000\n");
    enroll(&lab, &lab.pki.other_pem, &lab.pki.other, "endpoint-b", 2);
    let id = device_of(&lab.pki.client).to_string();
    let request = lab.root.path().join("request.json");
    write_request(&request, &id, &lab.pki.client_pem, "endpoint-a", 1);
    assert!(
        cli(&[
            "gateway-enroll",
            "--config",
            lab.config.to_str().unwrap(),
            "--request",
            request.to_str().unwrap(),
            "--confirm",
            &id
        ])
        .status
        .success()
    );
    let running = started(&lab).await;
    let addr = running.local_addr;
    let mut held = open_tls(&lab.pki, &lab.pki.client, &lab.pki.client_key, ALPN_WIRE, addr).await.unwrap();
    send(&mut held, Message::Hello(hello_for(&lab))).await;
    assert!(matches!(read_msg(&mut held).await, Some(Message::HelloAck(_))));
    // A second enrolled device that authenticates while the one slot is held waits for it, then
    // is refused for capacity. A connection that has not authenticated holds no slot at all.
    let extra = open_tls(&lab.pki, &lab.pki.other, &lab.pki.other_key, ALPN_WIRE, addr).await.unwrap();
    health_where(&running, |health| health.refused["session_capacity"] >= 1).await;
    drop(extra);
    drop(held);
    health_where(&running, |health| health.sessions_open == 0 && health.refused["session_capacity"] >= 1).await;
    tokio::time::sleep(Duration::from_millis(100)).await;
    let stalled = tokio::net::TcpStream::connect(addr).await.unwrap();
    health_where(&running, |health| health.refused["handshake_deadline"] >= 1).await;
    drop(stalled);
    let db_dir = privdir();
    let db = spud_agent::state::open_state(db_dir.path(), 1).unwrap();
    let spool = SpoolSink::new(&db, device_of(&lab.pki.client), 1, policy(), Default::default()).unwrap();
    // A version-1 session (an older agent) that goes quiet after HELLO is refused at the idle
    // deadline, as before.
    let mut idle = open_tls(&lab.pki, &lab.pki.client, &lab.pki.client_key, ALPN_WIRE, addr).await.unwrap();
    let mut old = spool.hello("boot", 1, Default::default()).unwrap();
    old.versions = vec![1];
    send(&mut idle, Message::Hello(old)).await;
    assert!(matches!(read_msg(&mut idle).await, Some(Message::HelloAck(a)) if a.version == 1));
    health_where(&running, |health| health.sessions_open == 0 && health.refused["idle_deadline"] >= 1).await;
    drop(idle);
    // A version-2 session that goes quiet is ended by the gateway with GOAWAY `idle` within the
    // same deadline: a clean end, not a refusal, and the slot is free again.
    let accepted = gateway_listen::load_health(&lab.state).unwrap().accepted;
    let mut quiet = open_tls(&lab.pki, &lab.pki.client, &lab.pki.client_key, ALPN_WIRE, addr).await.unwrap();
    send(&mut quiet, Message::Hello(spool.hello("boot", 1, Default::default()).unwrap())).await;
    assert!(matches!(read_msg(&mut quiet).await, Some(Message::HelloAck(a)) if a.version == 2 && a.limits.idle_timeout_ms == 2000));
    let ended = tokio::time::timeout(Duration::from_secs(4), read_msg(&mut quiet)).await.unwrap();
    assert!(matches!(&ended, Some(Message::GoAway(g)) if g.code == "idle"), "{ended:?}");
    health_where(&running, |health| health.sessions_open == 0 && health.accepted == accepted + 1).await;
    drop(quiet);
    tokio::time::sleep(Duration::from_millis(100)).await;
    let mut big = open_tls(&lab.pki, &lab.pki.client, &lab.pki.client_key, ALPN_WIRE, addr).await.unwrap();
    send(&mut big, Message::Hello(spool.hello("boot", 1, Default::default()).unwrap())).await;
    assert!(matches!(read_msg(&mut big).await, Some(Message::HelloAck(_))));
    big.write_all(&200_000u32.to_be_bytes()).await.unwrap();
    health_where(&running, |health| health.refused["frame_too_large"] >= 1).await;
    running.finished().await.unwrap();
}

fn hello_for(lab: &Lab) -> spud_wire::msg::Hello {
    let db_dir = privdir();
    let db = spud_agent::state::open_state(db_dir.path(), 1).unwrap();
    let spool = SpoolSink::new(&db, device_of(&lab.pki.client), 1, policy(), Default::default()).unwrap();
    spool.hello("boot", 1, Default::default()).unwrap()
}

#[tokio::test]
async fn restart_keeps_devices_cursors_and_export_position() {
    let lab = Lab::open("");
    let id = device_of(&lab.pki.client).to_string();
    let request = lab.root.path().join("request.json");
    write_request(&request, &id, &lab.pki.client_pem, "endpoint-a", 1);
    assert!(
        cli(&[
            "gateway-enroll",
            "--config",
            lab.config.to_str().unwrap(),
            "--request",
            request.to_str().unwrap(),
            "--confirm",
            &id
        ])
        .status
        .success()
    );
    let db_dir = privdir();
    let db = spud_agent::state::open_state(db_dir.path(), 1).unwrap();
    let mut spool = SpoolSink::new(&db, device_of(&lab.pki.client), 1, policy(), Default::default()).unwrap();
    spool.admit(&[event(1)]).unwrap();
    let running = started(&lab).await;
    assert_eq!(deliver(running.local_addr, &lab.pki, &lab.pki.client, &lab.pki.client_key, &spool).await.unwrap(), 1);
    let health = health_where(&running, |health| health.records_stored == 1 && health.export_lag == 0).await;
    let position = health.export_position;
    let batches = health.batches_stored;
    running.finished().await.unwrap();
    let running = started(&lab).await;
    assert_eq!(deliver(running.local_addr, &lab.pki, &lab.pki.client, &lab.pki.client_key, &spool).await.unwrap(), 0);
    let health =
        health_where(&running, |health| health.records_stored == 1 && health.export_position == position).await;
    assert_eq!(health.batches_stored, batches);
    assert!(spool.offer(Default::default()).unwrap().is_none());
    running.finished().await.unwrap();
    assert_same(&lab.state, &id);
    assert_eq!(gateway_listen::load_export_position(&lab.state).unwrap().rowid, position);
    assert_eq!(gateway_listen::load_registry(&lab.state).unwrap().devices.len(), 1);
}

/// The two halves of enrollment were written separately. This is the only place where the
/// request the agent really writes meets the command the gateway really runs.
#[test]
fn the_agents_own_enrollment_request_is_accepted_by_the_gateway() {
    let lab = Lab::open("");
    // An agent's device key is the Ed25519 key its own enrollment code makes, stored in that
    // code's form; the agent refuses to write a request for any other. So this device gets
    // such a key and a certificate over it, rather than the lab's.
    let wire_key = spud_wire::enroll::DeviceKey::from_seed(&[5; 32]);
    let device_key = KeyPair::from_pkcs8_der_and_sign_algo(
        &rustls::pki_types::PrivatePkcs8KeyDer::from(wire_key.to_pkcs8_der().to_vec()),
        &rcgen::PKCS_ED25519,
    )
    .unwrap();
    let device_cert = CertificateParams::new(vec!["agent.example.test".into()]).unwrap().self_signed(&device_key).unwrap();
    let id = device_of(device_cert.der()).to_string();
    // The agent host: its certificate, its key and its configuration.
    let agent = privdir();
    let put = |name: &str, bytes: &[u8], mode: u32| -> std::path::PathBuf {
        let path = agent.path().join(name);
        std::fs::write(&path, bytes).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).unwrap();
        path
    };
    let cert = put("device.pem", device_cert.pem().as_bytes(), 0o644);
    let key = put("device.key", device_key.serialize_pem().as_bytes(), 0o600);
    let ca = put("ca.pem", lab.pki.ca_pem.as_bytes(), 0o644);
    let log = put("fixture.log", b"line\n", 0o600);
    let state = agent.path().join("state");
    std::fs::create_dir(&state).unwrap();
    std::fs::set_permissions(&state, std::fs::Permissions::from_mode(0o700)).unwrap();
    let pin = spud_wire::tls::SpkiPin::from_cert(&lab.pki.server).unwrap().to_hex();
    let config = put(
        "agent.toml",
        format!(
            "state_dir = {state:?}\nsource = {log:?}\ncollector_id = 'fixture'\nexpected_uid = {}\ndevice = '{id}'\nepoch = 1\npolicy_digest = '{}'\n[uplink]\naddress = '192.0.2.1:8443'\nserver_name = 'manager.test'\nca_file = {ca:?}\ncertificate_file = {cert:?}\nprivate_key_file = {key:?}\nmanager_spki_pin = '{pin}'\npin_generation = 1\nboot_id = 'boot-1'\n",
            spud_store::fs::current_uid(),
            policy().as_str(),
        )
        .as_bytes(),
        0o600,
    );
    let request = agent.path().join("request.json");
    let printed_by_agent = spud_agent::enroll_request::write_request(&spud_agent::enroll_request::Options {
        config,
        out: request.clone(),
        asset: "endpoint-a".into(),
        detector_device: hex_id(1),
        enrollment: hex_id(2),
        boot: hex_id(3),
        target: hex_id(4),
        vantage: hex_id(5),
        sources: ["journal=medium", "fim=high", "inventory=medium", "net=low", "pull=high", "blackbox=critical"]
            .map(str::to_owned)
            .to_vec(),
    })
    .unwrap();

    // The gateway host: without confirmation it prints the same line and enrolls nothing.
    let look = cli(&["gateway-enroll", "--config", lab.config.to_str().unwrap(), "--request", request.to_str().unwrap()]);
    assert_code(&look, "confirm_required");
    let printed_by_gateway = String::from_utf8(look.stdout).unwrap();
    assert_eq!(printed_by_gateway.lines().next(), Some(printed_by_agent.trim_end()));
    // Then every field the first line leaves out, one per line, floors in a fixed order.
    let digest = spud_proto::digest::sha256_hex(&fs::read(&request).unwrap());
    assert_eq!(
        printed_by_gateway.lines().skip(1).collect::<Vec<_>>(),
        vec![
            format!("detector_device={}", hex_id(1)),
            format!("target={}", hex_id(4)),
            format!("vantage={}", hex_id(5)),
            "sources=journal:medium,fim:high,inventory:medium,net:low,pull:high,blackbox:critical".to_owned(),
            format!("boot={}", hex_id(3)),
            format!("enrollment={}", hex_id(2)),
            format!("request_sha256={digest}"),
        ]
    );
    assert!(gateway_listen::load_registry(&lab.state).map(|r| r.devices.is_empty()).unwrap_or(true));

    // With the device id and reviewed digest confirmed, the device is enrolled.
    let done = cli(&[
        "gateway-enroll",
        "--config",
        lab.config.to_str().unwrap(),
        "--request",
        request.to_str().unwrap(),
        "--confirm",
        &id,
        "--request-sha256",
        digest.as_str(),
    ]);
    assert!(done.status.success(), "{}", String::from_utf8_lossy(&done.stderr));
    let registry = gateway_listen::load_registry(&lab.state).unwrap();
    assert_eq!(registry.devices.len(), 1);
    assert_eq!(registry.devices[0].device, id);
    assert_eq!(registry.devices[0].sources["pull"], "high");
    assert_eq!(registry.devices[0].sources["blackbox"], "critical");
}

#[tokio::test]
async fn an_upgraded_gateway_keeps_its_store_and_carries_on() {
    let lab = Lab::open("");
    let id = device_of(&lab.pki.client).to_string();
    let request = lab.root.path().join("request.json");
    write_request(&request, &id, &lab.pki.client_pem, "endpoint-a", 1);
    assert!(
        cli(&[
            "gateway-enroll",
            "--config",
            lab.config.to_str().unwrap(),
            "--request",
            request.to_str().unwrap(),
            "--confirm",
            &id
        ])
        .status
        .success()
    );
    let db_dir = privdir();
    let db = spud_agent::state::open_state(db_dir.path(), 1).unwrap();
    let mut spool = SpoolSink::new(&db, device_of(&lab.pki.client), 1, policy(), Default::default()).unwrap();
    spool.admit(&[event(1)]).unwrap();
    let running = started(&lab).await;
    assert_eq!(deliver(running.local_addr, &lab.pki, &lab.pki.client, &lab.pki.client_key, &spool).await.unwrap(), 1);
    health_where(&running, |health| health.records_stored == 1 && health.export_lag == 0).await;
    running.finished().await.unwrap();

    // The store now looks as if another build of the program had written it.
    let queue = lab.state.join("gateway-store").join("gateway-queue.sqlite");
    let conn = spud_store::rusqlite::Connection::open(&queue).unwrap();
    let body: Vec<u8> = conn.query_row("SELECT body FROM detection_checkpoint WHERE id=1", [], |r| r.get(0)).unwrap();
    let mut value: serde_json::Value = serde_json::from_slice(&body).unwrap();
    value["build"] = serde_json::Value::String("0".repeat(64));
    let bytes = spud_proto::canonical::to_vec(&spud_proto::Value::try_from(value).unwrap());
    let digest = spud_proto::digest::sha256_hex(&bytes).as_str().to_owned();
    assert_eq!(conn.execute("UPDATE detection_checkpoint SET body=?1,digest=?2 WHERE id=1", (bytes, digest)).unwrap(), 1);
    drop(conn);

    // The new build starts on it, still knows what was delivered, and takes the next record.
    let running = started(&lab).await;
    assert_eq!(deliver(running.local_addr, &lab.pki, &lab.pki.client, &lab.pki.client_key, &spool).await.unwrap(), 0);
    spool.admit(&[event(2)]).unwrap();
    assert_eq!(deliver(running.local_addr, &lab.pki, &lab.pki.client, &lab.pki.client_key, &spool).await.unwrap(), 1);
    health_where(&running, |health| health.records_stored == 2 && health.export_lag == 0).await;
    running.finished().await.unwrap();
}

#[tokio::test]
async fn full_store_stops_ack_until_limit_raised() {
    let lab = Lab::open("max_records = 1\n");
    let id = device_of(&lab.pki.client).to_string();
    let request = lab.root.path().join("request.json");
    write_request(&request, &id, &lab.pki.client_pem, "endpoint-a", 1);
    assert!(
        cli(&[
            "gateway-enroll",
            "--config",
            lab.config.to_str().unwrap(),
            "--request",
            request.to_str().unwrap(),
            "--confirm",
            &id
        ])
        .status
        .success()
    );
    let db_dir = privdir();
    let db = spud_agent::state::open_state(db_dir.path(), 1).unwrap();
    let mut spool = SpoolSink::new(&db, device_of(&lab.pki.client), 1, policy(), Default::default()).unwrap();
    spool.admit(&[event(1)]).unwrap();
    let running = started(&lab).await;
    assert_eq!(deliver(running.local_addr, &lab.pki, &lab.pki.client, &lab.pki.client_key, &spool).await.unwrap(), 1);
    spool.admit(&[event(2)]).unwrap();
    assert!(deliver(running.local_addr, &lab.pki, &lab.pki.client, &lab.pki.client_key, &spool).await.is_err());
    assert!(spool.offer(Default::default()).unwrap().is_some());
    health_where(&running, |health| {
        health.records_stored == 1 && health.refused["store_full"] >= 1 && health.store_record_limit == 1
    })
    .await;
    running.finished().await.unwrap();
    lab.rewrite("max_records = 2\n");
    let running = started(&lab).await;
    assert_eq!(deliver(running.local_addr, &lab.pki, &lab.pki.client, &lab.pki.client_key, &spool).await.unwrap(), 1);
    health_where(&running, |health| health.records_stored == 2 && health.export_lag == 0).await;
    assert!(spool.offer(Default::default()).unwrap().is_none());
    running.finished().await.unwrap();
    assert_same(&lab.state, &id);
    assert_eq!(stored(&lab.state).len(), 2);
}

/// Replaces `export_rotates_without_splitting_or_losing_a_line`, which never reached the
/// point where rotation deletes the oldest file. With two kept files and no consumer
/// acknowledgement the exporter stops instead of deleting; after the consumer acknowledges,
/// the oldest file goes and export carries on; every record is taken exactly once.
#[tokio::test]
async fn export_rotation_deletes_only_acknowledged_files_and_stops_otherwise() {
    let lab = Lab::open("export_max_bytes = 32768\nexport_keep = 2\nhealth_ms = 1000\n");
    let id = enroll(&lab, &lab.pki.client_pem, &lab.pki.client, "endpoint-a", 1);
    let agent = privdir();
    let db = spud_agent::state::open_state(agent.path(), 1).unwrap();
    let mut spool = SpoolSink::new(&db, device_of(&lab.pki.client), 1, policy(), Default::default()).unwrap();
    // About fifteen padded lines fill a file: 60 records need four files, two more than kept.
    for n in 1..=60 {
        spool.admit(&[padded(n)]).unwrap();
    }
    let running = started(&lab).await;
    while deliver(running.local_addr, &lab.pki, &lab.pki.client, &lab.pki.client_key, &spool).await.unwrap_or(0) > 0 {}
    assert!(spool.offer(Default::default()).unwrap().is_none());
    running.maintain().await.unwrap();
    let blocked = gateway_listen::load_health(&lab.state).unwrap();
    assert_eq!(blocked.export_error, "export_unacknowledged");
    assert_eq!(blocked.maintenance_error, "export_unacknowledged");
    assert!(blocked.export_lag > 0, "{blocked:?}");
    assert_eq!(blocked.records_stored, 60);
    assert!(lab.state.join("export.jsonl.2").exists());
    for name in ["export.jsonl", "export.jsonl.1", "export.jsonl.2"] {
        let bytes = fs::read(lab.state.join(name)).unwrap();
        assert!(u64::try_from(bytes.len()).unwrap() <= 32_768, "{name}");
        assert_eq!(bytes.last().copied(), Some(b'\n'), "{name}");
    }
    // Nothing was deleted: the files hold every exported line, in order, once.
    let mut consumer = Consumer::default();
    consumer.take(&lab.state);
    let first = consumer.through(&id);
    assert_eq!(u64::try_from(first).unwrap(), blocked.export_position);
    // Acknowledge, and the exporter rotates past the oldest file and finishes.
    for _ in 0..8 {
        running.maintain().await.unwrap();
        consumer.take(&lab.state);
        if consumer.through(&id) == 60 {
            break;
        }
    }
    assert_eq!(consumer.through(&id), 60);
    let health = gateway_listen::load_health(&lab.state).unwrap();
    assert_eq!(health.export_error, "");
    assert_eq!(health.export_lag, 0);
    assert!(!lab.state.join("export.jsonl.3").exists());
    running.finished().await.unwrap();
}

/// Replaces `stop_leaves_batch_atomic_and_writes_health`, which accepted either outcome.
/// A session stopped before its batch is sent stores nothing; a batch acknowledged before
/// the stop is stored and exported exactly once; health is written at the stop both times.
#[tokio::test]
async fn stop_stores_nothing_unsent_and_exactly_what_was_acknowledged() {
    let lab = Lab::open("stop_grace_ms = 3000\n");
    let id = enroll(&lab, &lab.pki.client_pem, &lab.pki.client, "endpoint-a", 1);
    let db_dir = privdir();
    let db = spud_agent::state::open_state(db_dir.path(), 1).unwrap();
    let mut spool = SpoolSink::new(&db, device_of(&lab.pki.client), 1, policy(), Default::default()).unwrap();
    spool.admit(&[event(1)]).unwrap();
    let data = spool.offer(Default::default()).unwrap().unwrap();
    let running = started(&lab).await;
    let io = hello_session(&lab, &spool, running.local_addr).await;
    running.stop();
    running.finished().await.unwrap();
    let health = gateway_listen::load_health(&lab.state).unwrap();
    assert_eq!(health.stopping, 1);
    assert_eq!(gateway_listen::parse_health(&fs::read(lab.state.join("health.json")).unwrap()).unwrap(), health);
    assert!(stored(&lab.state).is_empty());
    assert!(export_lines(&lab.state).is_empty());
    assert_eq!(cursor(&lab.state), 0);
    drop(io);
    let running = started(&lab).await;
    let mut io = hello_session(&lab, &spool, running.local_addr).await;
    send(&mut io, Message::Data(data)).await;
    let Some(Message::CommitAck(ack)) = read_msg(&mut io).await else { panic!("ack") };
    assert_eq!((ack.accepted, ack.duplicates, ack.committed_through), (1, 0, 1));
    running.stop();
    running.finished().await.unwrap();
    let health = gateway_listen::load_health(&lab.state).unwrap();
    assert_eq!(health.stopping, 1);
    assert_eq!(health.records_stored, 1);
    assert_eq!(health.export_lag, 0);
    let rows = stored(&lab.state);
    assert_eq!(rows.len(), 1);
    assert_eq!(cursor(&lab.state), 1);
    let lines = export_lines(&lab.state);
    assert_eq!(lines.len(), 1);
    assert_eq!(lines[0].record, rows[0].body);
    assert_eq!(lines[0].device, id);
}

#[test]
fn gateway_refuses_offline_and_shadow_state() {
    let root = privdir();
    let certs = subdir(root.path(), "certs");
    let made = pki();
    write_secret(&certs.join("ca.pem"), made.ca_pem.as_bytes());
    write_secret(&certs.join("server.pem"), made.server_pem.as_bytes());
    write_secret(&certs.join("server.key"), made.server_key_pem.as_bytes());
    for name in ["offline-manager-1", "shadow-manager-1"] {
        let dir = subdir(root.path(), name);
        let cfg = root.path().join(format!("{name}.toml"));
        write_secret(&cfg, config_text(&dir, &certs, "127.0.0.1:0", "").as_bytes());
        let err = gateway_listen::Config::load(&cfg).unwrap_err();
        assert_eq!(err.code(), "gateway_state_refused");
        assert!(listing(&dir).is_empty());
    }
    for marker in ["OFFLINE-ONLY", "SHADOW-LIVE"] {
        let dir = subdir(root.path(), &format!("state-{marker}"));
        write_secret(&dir.join(marker), b"marker\n");
        let cfg = root.path().join(format!("{marker}.toml"));
        write_secret(&cfg, config_text(&dir, &certs, "127.0.0.1:0", "").as_bytes());
        assert_eq!(gateway_listen::Config::load(&cfg).unwrap_err().code(), "gateway_state_refused");
        assert!(dir.join(marker).exists());
        assert!(!dir.join("GATEWAY").exists());
    }
    let state = subdir(root.path(), "gateway-state");
    let cfg = root.path().join("bind.toml");
    write_secret(&cfg, config_text(&state, &certs, "0.0.0.0:9", "").as_bytes());
    assert_eq!(gateway_listen::Config::load(&cfg).unwrap_err().code(), "gateway_unspecified_bind");
    write_secret(&cfg, config_text(&state, &certs, "0.0.0.0:9", "allow_unspecified_bind = true\n").as_bytes());
    assert!(gateway_listen::Config::load(&cfg).is_ok());
    write_secret(&cfg, config_text(&state, &certs, "192.0.2.10:9", "max_connections = 8\n").as_bytes());
    assert_eq!(gateway_listen::Config::load(&cfg).unwrap_err().code(), "gateway_config");
    write_secret(
        &cfg,
        b"state_dir = \"gateway-state\"\nlisten = \"127.0.0.1:9\"\nca_file = \"ca.pem\"\ncertificate_file = \"server.pem\"\nprivate_key_file = \"server.key\"\n",
    );
    assert_eq!(gateway_listen::Config::load(&cfg).unwrap_err().code(), "gateway_config");
}

// ---------------------------------------------------------------------------------------
// Failure handling (review findings 1-14) and draining.
// ---------------------------------------------------------------------------------------

fn enroll(lab: &Lab, pem: &str, cert: &CertificateDer<'static>, asset: &str, marker: u8) -> String {
    let id = device_of(cert).to_string();
    let request = lab.root.path().join(format!("request-{marker}.json"));
    write_request(&request, &id, pem, asset, marker);
    let out = cli(&[
        "gateway-enroll",
        "--config",
        lab.config.to_str().unwrap(),
        "--request",
        request.to_str().unwrap(),
        "--confirm",
        &id,
    ]);
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    id
}

async fn started_with(lab: &Lab, hooks: gateway_listen::Hooks) -> gateway_listen::Running {
    gateway_listen::start_with(gateway_listen::Config::load(&lab.config).unwrap(), hooks).await.unwrap()
}

fn fault_hooks() -> (gateway_listen::Hooks, std::sync::Arc<gateway_listen::Faults>) {
    let hooks = gateway_listen::Hooks::default();
    let faults = std::sync::Arc::clone(&hooks.faults);
    (hooks, faults)
}

fn limits(events: i64) -> spud_wire::limits::SessionLimits {
    spud_wire::limits::SessionLimits { max_batch_events: events, ..Default::default() }
}

async fn deliver_with(
    addr: SocketAddr,
    pki: &Pki,
    cert: &CertificateDer<'static>,
    key: &[u8],
    spool: &SpoolSink<'_>,
    events: i64,
) -> Result<usize, spud_wire::error::WireError> {
    let sock = tokio::net::TcpStream::connect(addr).await.unwrap();
    sock.set_nodelay(true).unwrap();
    let hello = spool.hello("boot", 1, limits(events)).unwrap();
    uplink_for(pki, cert, key).deliver(sock, spool, hello, 4).await
}

/// TLS session after a HelloAck, for the client certificate.
async fn hello_session(
    lab: &Lab,
    spool: &SpoolSink<'_>,
    addr: SocketAddr,
) -> tokio_rustls::client::TlsStream<tokio::net::TcpStream> {
    let mut io = open_tls(&lab.pki, &lab.pki.client, &lab.pki.client_key, ALPN_WIRE, addr).await.unwrap();
    send(&mut io, Message::Hello(spool.hello("boot", 1, Default::default()).unwrap())).await;
    assert!(matches!(read_msg(&mut io).await, Some(Message::HelloAck(_))));
    io
}

async fn commit(
    lab: &Lab,
    spool: &SpoolSink<'_>,
    addr: SocketAddr,
    data: &spud_wire::msg::Data,
) -> Option<spud_wire::msg::CommitAck> {
    let mut io = hello_session(lab, spool, addr).await;
    send(&mut io, Message::Data(data.clone())).await;
    match read_msg(&mut io).await {
        Some(Message::CommitAck(ack)) => Some(ack),
        _ => None,
    }
}

/// A TCP connection from a chosen loopback address.
async fn connect_from(source: &str, addr: SocketAddr) -> std::io::Result<tokio::net::TcpStream> {
    let sock = tokio::net::TcpSocket::new_v4()?;
    sock.bind(format!("{source}:0").parse().unwrap())?;
    sock.connect(addr).await
}

/// Follows the export like the later consumer will: takes each new line once, in order,
/// and acknowledges what it has taken through the consumer file.
#[derive(Default)]
struct Consumer {
    taken: std::collections::BTreeMap<(String, i64), i64>,
    lines: usize,
}

impl Consumer {
    fn take(&mut self, state: &Path) {
        for line in export_lines(state) {
            let last = self.taken.entry((line.device.clone(), line.epoch)).or_insert(0);
            if line.sequence <= *last {
                continue;
            }
            assert_eq!(line.sequence, *last + 1, "skipped a record");
            *last = line.sequence;
            self.lines += 1;
        }
        self.acknowledge(state);
    }
    fn acknowledge(&self, state: &Path) {
        let ack = gateway_listen::ConsumerAck {
            schema: gateway_listen::CONSUMER_ACK_SCHEMA.into(),
            devices: self
                .taken
                .iter()
                .map(|((device, epoch), through)| gateway_listen::ConsumerDevice {
                    device: device.clone(),
                    epoch: *epoch,
                    through: *through,
                })
                .collect(),
        };
        let bytes = gateway_listen::consumer_ack_bytes(&ack).unwrap();
        spud_store::fs::write_private_file_atomic(&state.join(gateway_listen::CONSUMER_ACK_NAME), &bytes).unwrap();
        assert_eq!(gateway_listen::load_consumer_ack(state).unwrap(), Some(ack));
    }
    fn through(&self, device: &str) -> i64 {
        self.taken.get(&(device.to_owned(), 1)).copied().unwrap_or(0)
    }
}

/// Run passes until export has caught up without error.
async fn settle(running: &gateway_listen::Running, lab: &Lab) {
    for _ in 0..6 {
        running.maintain().await.unwrap();
        let health = gateway_listen::load_health(&lab.state).unwrap();
        if health.export_error.is_empty() && health.export_lag == 0 {
            return;
        }
    }
    panic!("export did not settle: {:?}", gateway_listen::load_health(&lab.state).unwrap());
}

fn drained_rows(state: &Path) -> i64 {
    open_db(state).query_row("SELECT count(*) FROM manager_wire_drained", [], |row| row.get(0)).unwrap()
}

/// Finding 1: an unauthenticated peer holds one slot, for the pre-auth deadline only, and
/// further connections from its address are refused without TLS work.
#[tokio::test]
async fn a_stalled_peer_holds_one_slot_for_the_preauth_deadline_only() {
    let lab = Lab::open("preauth_ms = 600\n");
    enroll(&lab, &lab.pki.client_pem, &lab.pki.client, "endpoint-a", 1);
    let running = started(&lab).await;
    let addr = running.local_addr;
    let began = std::time::Instant::now();
    let mut first = connect_from("127.0.0.2", addr).await.unwrap();
    first.write_all(&[0x16]).await.unwrap();
    tokio::time::sleep(Duration::from_millis(50)).await;
    let mut more = Vec::new();
    for _ in 0..3 {
        more.push(connect_from("127.0.0.2", addr).await.unwrap());
    }
    // The first is closed at the pre-auth deadline, not the 10 s handshake deadline.
    let mut buf = [0u8; 16];
    let closed = tokio::time::timeout(Duration::from_secs(3), first.read(&mut buf)).await;
    assert!(matches!(closed, Ok(Ok(0)) | Ok(Err(_))), "{closed:?}");
    assert!(began.elapsed() < Duration::from_millis(2_000), "{:?}", began.elapsed());
    let health = health_where(&running, |h| h.refused["handshake_deadline"] >= 1 && h.refused["source_limit"] >= 2).await;
    // The others never got a session slot or a handshake.
    assert_eq!(health.refused["plaintext"], 0);
    // An enrolled device from another address is unaffected meanwhile.
    let db_dir = privdir();
    let db = spud_agent::state::open_state(db_dir.path(), 1).unwrap();
    let mut spool = SpoolSink::new(&db, device_of(&lab.pki.client), 1, policy(), Default::default()).unwrap();
    spool.admit(&[event(1)]).unwrap();
    assert_eq!(deliver(addr, &lab.pki, &lab.pki.client, &lab.pki.client_key, &spool).await.unwrap(), 1);
    drop(more);
    running.finished().await.unwrap();
}

/// Findings 1 and 2: a flood of unauthenticated connections from several addresses, with
/// four session slots, never makes an enrolled device's batch fail and never runs store work.
#[tokio::test]
async fn an_unauthenticated_flood_neither_blocks_an_enrolled_device_nor_runs_store_work() {
    let lab = Lab::open("preauth_ms = 300\nmax_preauth_failures = 1000\n");
    let id = enroll(&lab, &lab.pki.client_pem, &lab.pki.client, "endpoint-a", 1);
    let running = started(&lab).await;
    let addr = running.local_addr;
    let before = gateway_listen::load_health(&lab.state).unwrap().maintenance_passes;
    let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let attempts = std::sync::Arc::new(std::sync::atomic::AtomicU64::new(0));
    let mut flooders = Vec::new();
    for source in ["127.0.0.2", "127.0.0.3", "127.0.0.4"] {
        let stop = std::sync::Arc::clone(&stop);
        let attempts = std::sync::Arc::clone(&attempts);
        flooders.push(tokio::spawn(async move {
            let mut held = Vec::new();
            while !stop.load(std::sync::atomic::Ordering::Relaxed) {
                if let Ok(mut sock) = connect_from(source, addr).await {
                    attempts.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    let _ = sock.write_all(&[0x16, 0x03]).await;
                    held.push(sock);
                    if held.len() > 8 {
                        held.remove(0);
                    }
                }
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        }));
    }
    let db_dir = privdir();
    let db = spud_agent::state::open_state(db_dir.path(), 1).unwrap();
    let mut spool = SpoolSink::new(&db, device_of(&lab.pki.client), 1, policy(), Default::default()).unwrap();
    for n in 1..=8 {
        spool.admit(&[event(n)]).unwrap();
        assert_eq!(deliver(addr, &lab.pki, &lab.pki.client, &lab.pki.client_key, &spool).await.unwrap(), 1, "batch {n}");
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    stop.store(true, std::sync::atomic::Ordering::Relaxed);
    for flooder in flooders {
        flooder.await.unwrap();
    }
    let attempts = attempts.load(std::sync::atomic::Ordering::Relaxed);
    assert!(attempts >= 100, "{attempts}");
    let health = health_where(&running, |h| h.records_stored == 8 && h.export_lag == 0).await;
    assert!(health.refused["source_limit"] >= 50, "{health:?}");
    // Store work follows commits (eight here, at most one pass per half second), not connections.
    let passes = health.maintenance_passes - before;
    assert!(passes <= 12, "{passes} passes for {attempts} connections");
    running.finished().await.unwrap();
    assert_same(&lab.state, &id);
}

/// The spool's next batches, delivered from a chosen loopback address.
async fn deliver_from(
    source: &str,
    addr: SocketAddr,
    pki: &Pki,
    spool: &SpoolSink<'_>,
) -> Result<usize, spud_wire::error::WireError> {
    let sock = connect_from(source, addr).await.unwrap();
    sock.set_nodelay(true).unwrap();
    let hello = spool.hello("boot", 1, Default::default()).unwrap();
    uplink_for(pki, &pki.client, &pki.client_key).deliver(sock, spool, hello, 4).await
}

/// From each address: a connection that sends `0x16` and then nothing, renewed whenever the
/// gateway cuts it off, until `stop`. Counts the connections made.
fn silent_handshakes(
    addr: SocketAddr,
    sources: &[String],
    stop: &std::sync::Arc<std::sync::atomic::AtomicBool>,
    made: &std::sync::Arc<std::sync::atomic::AtomicU64>,
) -> Vec<tokio::task::JoinHandle<()>> {
    use std::sync::atomic::Ordering::Relaxed;
    sources
        .iter()
        .cloned()
        .map(|source| {
            let (stop, made) = (std::sync::Arc::clone(stop), std::sync::Arc::clone(made));
            tokio::spawn(async move {
                while !stop.load(Relaxed) {
                    let Ok(mut sock) = connect_from(&source, addr).await else {
                        tokio::time::sleep(Duration::from_millis(5)).await;
                        continue;
                    };
                    made.fetch_add(1, Relaxed);
                    let _ = sock.write_all(&[0x16]).await;
                    let mut buf = [0u8; 64];
                    while !stop.load(Relaxed) {
                        match tokio::time::timeout(Duration::from_millis(20), sock.read(&mut buf)).await {
                            Err(_) => {}
                            Ok(Ok(n)) if n > 0 => {}
                            Ok(_) => break,
                        }
                    }
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
            })
        })
        .collect()
}

fn spool_for<'a>(lab: &Lab, db: &'a spud_store::Db) -> SpoolSink<'a> {
    SpoolSink::new(db, device_of(&lab.pki.client), 1, policy(), Default::default()).unwrap()
}

/// Silent `0x16` connections from ten addresses, renewed each time they are cut off at the
/// pre-authentication deadline, hold every place in the open handshake pool. With a single
/// session slot, an enrolled device (a known source after its first session) still delivers
/// every batch: the silent connections never took the slot, and none waited for one.
#[tokio::test]
async fn silent_handshakes_from_many_addresses_never_take_a_session_slot() {
    let lab = Lab::open("max_connections = 1\npreauth_ms = 300\nmax_preauth_failures = 1000\n");
    let id = enroll(&lab, &lab.pki.client_pem, &lab.pki.client, "endpoint-a", 1);
    let running = started(&lab).await;
    let addr = running.local_addr;
    let db_dir = privdir();
    let db = spud_agent::state::open_state(db_dir.path(), 1).unwrap();
    let mut spool = spool_for(&lab, &db);
    spool.admit(&[event(1)]).unwrap();
    assert_eq!(deliver_from("127.0.0.1", addr, &lab.pki, &spool).await.unwrap(), 1);
    let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let made = std::sync::Arc::new(std::sync::atomic::AtomicU64::new(0));
    let sources: Vec<String> = (2..12).map(|n| format!("127.0.0.{n}")).collect();
    let flood = silent_handshakes(addr, &sources, &stop, &made);
    tokio::time::sleep(Duration::from_millis(400)).await;
    for n in 2..=9 {
        spool.admit(&[event(n)]).unwrap();
        assert_eq!(deliver_from("127.0.0.1", addr, &lab.pki, &spool).await.unwrap(), 1, "batch {n}");
        tokio::time::sleep(Duration::from_millis(150)).await;
    }
    stop.store(true, std::sync::atomic::Ordering::Relaxed);
    for task in flood {
        task.await.unwrap();
    }
    let made = made.load(std::sync::atomic::Ordering::Relaxed);
    assert!(made >= 20, "{made} silent connections");
    let health = health_where(&running, |h| h.records_stored == 9 && h.refused["handshake_deadline"] >= 10).await;
    assert_eq!(health.refused["session_capacity"], 0, "{health:?}");
    assert!(running.preauth_refusals().handshake_capacity >= 1, "the open pool was full: {:?}", running.preauth_refusals());
    running.finished().await.unwrap();
    assert_same(&lab.state, &id);
}

/// With the open handshake pool entirely held by silent connections, a known source still
/// completes a session through its own pool; an unknown address is refused at once with
/// `handshake_capacity`, which is not counted as a failure against it (one failure would block
/// it here), so the same address is served once the pool has room again.
#[tokio::test]
async fn a_full_open_handshake_pool_refuses_unknown_sources_but_not_known_ones() {
    let lab = Lab::open("preauth_ms = 5000\nmax_preauth_failures = 1\n");
    enroll(&lab, &lab.pki.client_pem, &lab.pki.client, "endpoint-a", 1);
    let running = started(&lab).await;
    let addr = running.local_addr;
    let db_dir = privdir();
    let db = spud_agent::state::open_state(db_dir.path(), 1).unwrap();
    let mut spool = spool_for(&lab, &db);
    spool.admit(&[event(1)]).unwrap();
    assert_eq!(deliver_from("127.0.0.1", addr, &lab.pki, &spool).await.unwrap(), 1);
    let mut silent = Vec::new();
    for n in 2..2 + gateway_listen::OPEN_HANDSHAKES {
        let mut sock = connect_from(&format!("127.0.0.{n}"), addr).await.unwrap();
        sock.write_all(&[0x16]).await.unwrap();
        silent.push(sock);
    }
    tokio::time::sleep(Duration::from_millis(300)).await;
    spool.admit(&[event(2)]).unwrap();
    assert_eq!(deliver_from("127.0.0.1", addr, &lab.pki, &spool).await.unwrap(), 1, "the known source is served");
    let mut unknown = connect_from("127.0.0.40", addr).await.unwrap();
    let _ = unknown.write_all(&[0x16]).await;
    let closed = tokio::time::timeout(Duration::from_secs(2), unknown.read(&mut [0u8; 8])).await;
    assert!(matches!(closed, Ok(Ok(0)) | Ok(Err(_))), "{closed:?}");
    assert_eq!(running.preauth_refusals().handshake_capacity, 1);
    drop(silent);
    tokio::time::sleep(Duration::from_millis(300)).await;
    spool.admit(&[event(3)]).unwrap();
    assert_eq!(deliver_from("127.0.0.40", addr, &lab.pki, &spool).await.unwrap(), 1, "no failure was counted");
    let health = health_where(&running, |h| h.records_stored == 3).await;
    assert_eq!(health.refused["session_capacity"], 0);
    assert_eq!(health.refused["source_limit"], 0, "{health:?}");
    running.finished().await.unwrap();
}

/// A source table full of blocked addresses refuses neither a known source nor a new address:
/// the oldest idle entry is forgotten. A known source that is itself blocked is counted as
/// `known_source_blocked`.
#[tokio::test]
async fn a_table_full_of_blocked_addresses_still_admits_known_and_new_sources() {
    let lab = Lab::open("max_preauth_failures = 1\n");
    enroll(&lab, &lab.pki.client_pem, &lab.pki.client, "endpoint-a", 1);
    let running = started(&lab).await;
    let addr = running.local_addr;
    let db_dir = privdir();
    let db = spud_agent::state::open_state(db_dir.path(), 1).unwrap();
    let mut spool = spool_for(&lab, &db);
    spool.admit(&[event(1)]).unwrap();
    assert_eq!(deliver_from("127.0.0.1", addr, &lab.pki, &spool).await.unwrap(), 1);
    let plaintext = |source: String| async move {
        let mut sock = connect_from(&source, addr).await.unwrap();
        let _ = sock.write_all(b"GET / HTTP/1.0\r\n\r\n").await;
        let _ = tokio::time::timeout(Duration::from_secs(2), sock.read(&mut [0u8; 8])).await;
    };
    // 300 addresses, each blocked after its one failure: more than the table holds.
    for n in 0..300u32 {
        plaintext(format!("127.0.{}.{}", 1 + n / 200, 1 + n % 200)).await;
    }
    health_where(&running, |h| h.refused["plaintext"] >= 300).await;
    spool.admit(&[event(2)]).unwrap();
    assert_eq!(deliver_from("127.0.0.1", addr, &lab.pki, &spool).await.unwrap(), 1, "the known source");
    spool.admit(&[event(3)]).unwrap();
    assert_eq!(deliver_from("127.0.5.1", addr, &lab.pki, &spool).await.unwrap(), 1, "a new address");
    assert_eq!(running.preauth_refusals().known_source_blocked, 0);
    // The known source fails once, is blocked like any address, and that is counted.
    plaintext("127.0.0.1".to_owned()).await;
    let mut again = connect_from("127.0.0.1", addr).await.unwrap();
    let closed = tokio::time::timeout(Duration::from_secs(2), again.read(&mut [0u8; 8])).await;
    assert!(matches!(closed, Ok(Ok(0)) | Ok(Err(_))), "{closed:?}");
    let deadline = std::time::Instant::now() + Duration::from_secs(2);
    while running.preauth_refusals().known_source_blocked == 0 && std::time::Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(running.preauth_refusals().known_source_blocked, 1);
    health_where(&running, |h| h.records_stored == 3 && h.last_error == "known_source_blocked").await;
    running.finished().await.unwrap();
}

/// Finding 1: an address that keeps failing is refused for a while; another address is not.
#[tokio::test]
async fn an_address_that_keeps_failing_is_refused_for_a_while() {
    let lab = Lab::open("max_preauth_failures = 4\n");
    enroll(&lab, &lab.pki.client_pem, &lab.pki.client, "endpoint-a", 1);
    let running = started(&lab).await;
    let addr = running.local_addr;
    for _ in 0..10 {
        let mut sock = connect_from("127.0.0.5", addr).await.unwrap();
        let _ = sock.write_all(b"GET / HTTP/1.0\r\n\r\n").await;
        let _ = tokio::time::timeout(Duration::from_secs(1), sock.read(&mut [0u8; 8])).await;
    }
    let health = health_where(&running, |h| h.refused["plaintext"] >= 4 && h.refused["source_limit"] >= 5).await;
    assert!(health.refused["plaintext"] <= 5, "{health:?}");
    let db_dir = privdir();
    let db = spud_agent::state::open_state(db_dir.path(), 1).unwrap();
    let mut spool = SpoolSink::new(&db, device_of(&lab.pki.client), 1, policy(), Default::default()).unwrap();
    spool.admit(&[event(1)]).unwrap();
    assert_eq!(deliver(addr, &lab.pki, &lab.pki.client, &lab.pki.client_key, &spool).await.unwrap(), 1);
    running.finished().await.unwrap();
}

/// Finding 3: accept errors are counted and the listener carries on.
#[tokio::test]
async fn accept_errors_are_counted_and_the_listener_carries_on() {
    let lab = Lab::open("");
    enroll(&lab, &lab.pki.client_pem, &lab.pki.client, "endpoint-a", 1);
    let (hooks, faults) = fault_hooks();
    faults.fail(gateway_listen::FaultOp::Accept, 0, 5);
    let running = started_with(&lab, hooks).await;
    let health = health_where(&running, |h| h.accept_errors >= 5).await;
    assert_eq!(health.last_error, "gateway_accept");
    let db_dir = privdir();
    let db = spud_agent::state::open_state(db_dir.path(), 1).unwrap();
    let mut spool = SpoolSink::new(&db, device_of(&lab.pki.client), 1, policy(), Default::default()).unwrap();
    spool.admit(&[event(1)]).unwrap();
    assert_eq!(deliver(running.local_addr, &lab.pki, &lab.pki.client, &lab.pki.client_key, &spool).await.unwrap(), 1);
    running.finished().await.unwrap();
}

/// Finding 3: a listener that cannot accept at all ends, and `Running::ended` (which the
/// process entry waits on) reports it, so the process exits instead of staying up deaf.
#[tokio::test]
async fn a_listener_that_cannot_accept_ends_the_process() {
    let lab = Lab::open("");
    let (mut hooks, faults) = fault_hooks();
    hooks.accept_failure_limit = 3;
    faults.fail(gateway_listen::FaultOp::Accept, 0, 100);
    let mut running = started_with(&lab, hooks).await;
    let ended = tokio::time::timeout(Duration::from_secs(5), running.ended()).await.unwrap();
    assert_eq!(ended.unwrap_err().code(), "gateway_accept");
    let health = gateway_listen::load_health(&lab.state).unwrap();
    assert!(health.accept_errors >= 3);
    assert!(running.finished().await.is_err());
}

/// Finding 4 (and the reopen tail it depends on): a failed position write after a durable
/// append neither duplicates nor skips the line, in the same process or after a restart.
#[tokio::test]
async fn a_failed_position_write_neither_duplicates_nor_skips_a_line() {
    let lab = Lab::open("health_ms = 1000\n");
    let id = enroll(&lab, &lab.pki.client_pem, &lab.pki.client, "endpoint-a", 1);
    let db_dir = privdir();
    let db = spud_agent::state::open_state(db_dir.path(), 1).unwrap();
    let mut spool = SpoolSink::new(&db, device_of(&lab.pki.client), 1, policy(), Default::default()).unwrap();
    spool.admit(&[event(1)]).unwrap();
    let (hooks, faults) = fault_hooks();
    let running = started_with(&lab, hooks).await;
    // Two failures: the pass a commit starts by itself may take the first.
    faults.fail(gateway_listen::FaultOp::Position, 0, 2);
    assert_eq!(deliver(running.local_addr, &lab.pki, &lab.pki.client, &lab.pki.client_key, &spool).await.unwrap(), 1);
    running.maintain().await.unwrap();
    let health = gateway_listen::load_health(&lab.state).unwrap();
    assert_eq!(health.export_error, "export_position");
    assert_eq!(export_lines(&lab.state).len(), 1);
    settle(&running, &lab).await;
    assert!(faults.spent());
    running.finished().await.unwrap();
    assert_same(&lab.state, &id);
    // Again, but the process stops before any pass repairs it: the last line is ahead of
    // the saved position when the next process starts.
    spool.admit(&[event(2)]).unwrap();
    let (hooks, faults) = fault_hooks();
    let running = started_with(&lab, hooks).await;
    faults.fail(gateway_listen::FaultOp::Position, 0, 50);
    assert_eq!(deliver(running.local_addr, &lab.pki, &lab.pki.client, &lab.pki.client_key, &spool).await.unwrap(), 1);
    running.maintain().await.unwrap();
    running.finished().await.unwrap();
    assert_eq!(gateway_listen::load_export_position(&lab.state).unwrap().rowid, 1);
    assert_eq!(export_lines(&lab.state).len(), 2);
    let running = started(&lab).await;
    running.maintain().await.unwrap();
    running.finished().await.unwrap();
    assert_eq!(gateway_listen::load_export_position(&lab.state).unwrap().rowid, 2);
    assert_same(&lab.state, &id);
}

/// Finding 5: a write that stops part-way (full disk) or an fsync failure leaves only complete
/// lines, and the retried line appears once. Also when cutting the fragment fails too.
#[tokio::test]
async fn a_partial_write_or_failed_sync_leaves_only_complete_lines() {
    let lab = Lab::open("");
    let id = enroll(&lab, &lab.pki.client_pem, &lab.pki.client, "endpoint-a", 1);
    let db_dir = privdir();
    let db = spud_agent::state::open_state(db_dir.path(), 1).unwrap();
    let mut spool = SpoolSink::new(&db, device_of(&lab.pki.client), 1, policy(), Default::default()).unwrap();
    let (hooks, faults) = fault_hooks();
    let running = started_with(&lab, hooks).await;
    let addr = running.local_addr;
    // Each fault fires twice: the pass a commit starts by itself may take the first.
    let cases: [(&str, &dyn Fn()); 3] = [
        ("export_write", &|| {
            faults.fail_write_after(17);
            faults.fail_write_after(40);
        }),
        ("export_sync", &|| faults.fail(gateway_listen::FaultOp::Sync, 0, 2)),
        ("export_write", &|| {
            faults.fail_write_after(23);
            faults.fail_write_after(5);
            faults.fail(gateway_listen::FaultOp::Truncate, 0, 2);
        }),
    ];
    for (n, (code, arm)) in (1i64..).zip(cases) {
        spool.admit(&[event(n)]).unwrap();
        arm();
        assert_eq!(deliver(addr, &lab.pki, &lab.pki.client, &lab.pki.client_key, &spool).await.unwrap(), 1);
        running.maintain().await.unwrap();
        let health = gateway_listen::load_health(&lab.state).unwrap();
        assert_eq!(health.export_error, code, "case {n}");
        // When the cut succeeds the file ends in a complete line at once.
        let bytes = fs::read(lab.state.join("export.jsonl")).unwrap();
        assert!(bytes.is_empty() || bytes.last() == Some(&b'\n') || n == 3, "case {n}");
        settle(&running, &lab).await;
        assert!(faults.spent(), "case {n} fired {}", faults.fired());
        assert_eq!(export_lines(&lab.state).len(), usize::try_from(n).unwrap());
    }
    running.finished().await.unwrap();
    assert_same(&lab.state, &id);
}

/// Finding 6: a rotation that fails at any step is finished by the next pass without
/// shifting or deleting history, and no line is lost or repeated.
#[tokio::test]
async fn a_failed_rotation_is_finished_later_without_losing_history() {
    let lab = Lab::open("export_max_bytes = 32768\nexport_keep = 3\n");
    let id = enroll(&lab, &lab.pki.client_pem, &lab.pki.client, "endpoint-a", 1);
    let db_dir = privdir();
    let db = spud_agent::state::open_state(db_dir.path(), 1).unwrap();
    let mut spool = SpoolSink::new(&db, device_of(&lab.pki.client), 1, policy(), Default::default()).unwrap();
    let (hooks, faults) = fault_hooks();
    let running = started_with(&lab, hooks).await;
    let addr = running.local_addr;
    let mut next = 1;
    // Rotation 1: the rename of the live file fails. Rotation 2: the first shift fails,
    // after the live file... Rotation 3: reopening the new live file fails.
    let arms: [(gateway_listen::FaultOp, u32); 3] = [
        (gateway_listen::FaultOp::Rename, 0),
        (gateway_listen::FaultOp::Rename, 0),
        (gateway_listen::FaultOp::Open, 0),
    ];
    for (op, skip) in arms {
        faults.fail(op, skip, 3);
        let mut code = String::new();
        for _ in 0..30 {
            spool.admit(&[padded(next)]).unwrap();
            next += 1;
            assert_eq!(deliver(addr, &lab.pki, &lab.pki.client, &lab.pki.client_key, &spool).await.unwrap(), 1);
            running.maintain().await.unwrap();
            code = gateway_listen::load_health(&lab.state).unwrap().export_error;
            if !code.is_empty() {
                break;
            }
        }
        assert!(code == "export_rotate" || code == "export_open", "{code}");
        // Every retry while the fault lasts must not move files towards deletion.
        for _ in 0..3 {
            running.maintain().await.unwrap();
        }
        assert!(faults.spent());
        running.maintain().await.unwrap();
        let health = gateway_listen::load_health(&lab.state).unwrap();
        assert_eq!((health.export_error.as_str(), health.export_lag), ("", 0), "{op:?}");
        assert_same(&lab.state, &id);
    }
    assert!(lab.state.join("export.jsonl.3").exists());
    running.finished().await.unwrap();
    assert_same(&lab.state, &id);
}

/// Finding 8: a failing step is recorded with a fixed code, the other steps still run, and
/// health is still written.
#[tokio::test]
async fn health_is_written_and_says_which_step_failed() {
    let lab = Lab::open("");
    let id = enroll(&lab, &lab.pki.client_pem, &lab.pki.client, "endpoint-a", 1);
    let running = started(&lab).await;
    let before = gateway_listen::load_health(&lab.state).unwrap();
    fs::remove_file(lab.state.join("contacts.json")).unwrap();
    fs::create_dir(lab.state.join("contacts.json")).unwrap();
    let db_dir = privdir();
    let db = spud_agent::state::open_state(db_dir.path(), 1).unwrap();
    let mut spool = SpoolSink::new(&db, device_of(&lab.pki.client), 1, policy(), Default::default()).unwrap();
    spool.admit(&[event(1)]).unwrap();
    assert_eq!(deliver(running.local_addr, &lab.pki, &lab.pki.client, &lab.pki.client_key, &spool).await.unwrap(), 1);
    running.maintain().await.unwrap();
    let health = gateway_listen::load_health(&lab.state).unwrap();
    assert_eq!(health.maintenance_error, "contacts_write");
    assert_eq!(health.last_error, "contacts_write");
    assert!(health.maintenance_failures > before.maintenance_failures);
    assert!(health.maintenance_passes > before.maintenance_passes);
    // Later steps ran: the record is exported, counters written, health current.
    assert_eq!((health.records_stored, health.export_lag), (1, 0));
    assert_eq!(gateway_listen::load_counters(&lab.state).unwrap().batches_stored, 1);
    fs::remove_dir(lab.state.join("contacts.json")).unwrap();
    running.maintain().await.unwrap();
    assert_eq!(gateway_listen::load_health(&lab.state).unwrap().maintenance_error, "");
    running.finished().await.unwrap();
    assert_same(&lab.state, &id);
}

/// The contacts and the counters are advisory and written again as the gateway runs: damaged
/// ones do not keep it from starting, which would keep every sensor's records out.
#[tokio::test]
async fn a_damaged_advisory_file_does_not_stop_the_gateway() {
    let lab = Lab::open("");
    let id = enroll(&lab, &lab.pki.client_pem, &lab.pki.client, "endpoint-a", 1);
    started(&lab).await.finished().await.unwrap();
    let files = ["contacts.json", "counters.json"].map(|name| lab.state.join(name));
    let db_dir = privdir();
    let db = spud_agent::state::open_state(db_dir.path(), 1).unwrap();
    let mut spool = SpoolSink::new(&db, device_of(&lab.pki.client), 1, policy(), Default::default()).unwrap();
    for (n, damage) in (1..).zip([&b"{\"schema\":"[..], b"", b"not json"]) {
        for path in &files {
            fs::write(path, damage).unwrap();
        }
        let running = started(&lab).await;
        spool.admit(&[event(n)]).unwrap();
        assert_eq!(deliver(running.local_addr, &lab.pki, &lab.pki.client, &lab.pki.client_key, &spool).await.unwrap(), 1);
        running.maintain().await.unwrap();
        assert_eq!(gateway_listen::load_contacts(&lab.state).unwrap().devices[0].device, id);
        let counters = gateway_listen::load_counters(&lab.state).unwrap();
        assert_eq!((counters.batches_stored, counters.duplicate_batches), (1, 0));
        running.finished().await.unwrap();
    }
}

/// The note of the registry in force (`registry-applied.json`, what the operator's commands
/// wait for): one that could not be written is written by a later reload.
#[tokio::test]
async fn a_registry_note_that_could_not_be_written_is_written_by_a_later_reload() {
    let lab = Lab::open("");
    enroll(&lab, &lab.pki.client_pem, &lab.pki.client, "endpoint-a", 1);
    let running = started(&lab).await;
    let note = lab.state.join("registry-applied.json");
    let before = fs::read(&note).unwrap();
    fs::remove_file(&note).unwrap();
    fs::create_dir(&note).unwrap();
    enroll(&lab, &lab.pki.other_pem, &lab.pki.other, "endpoint-b", 9);
    assert!(running.reload().await.is_err());
    fs::remove_dir(&note).unwrap();
    running.reload().await.unwrap();
    let after = fs::read(&note).unwrap();
    assert!(!after.is_empty() && after != before);
    // And only then: an unchanged registry is not written again.
    running.reload().await.unwrap();
    assert_eq!(fs::read(&note).unwrap(), after);
    running.finished().await.unwrap();
}

/// Finding 9: with two devices the store is shared; one cannot take the part the other is
/// guaranteed (its reserve), only what the other's reserve leaves free.
#[tokio::test]
async fn one_device_cannot_fill_the_shared_store() {
    let lab = Lab::open("max_records = 4\n");
    let a = enroll(&lab, &lab.pki.client_pem, &lab.pki.client, "endpoint-a", 1);
    let b = enroll(&lab, &lab.pki.other_pem, &lab.pki.other, "endpoint-b", 9);
    let running = started(&lab).await;
    let addr = running.local_addr;
    let a_dir = privdir();
    let a_db = spud_agent::state::open_state(a_dir.path(), 1).unwrap();
    let mut a_spool = SpoolSink::new(&a_db, device_of(&lab.pki.client), 1, policy(), Default::default()).unwrap();
    for n in 1..=3 {
        a_spool.admit(&[event(n)]).unwrap();
    }
    assert!(deliver_with(addr, &lab.pki, &lab.pki.client, &lab.pki.client_key, &a_spool, 1).await.is_err());
    let health = health_where(&running, |h| h.records_stored == 2 && h.refused["store_full"] >= 1).await;
    assert_eq!((health.device_record_reserve, health.device_record_limit), (2, 4));
    let b_dir = privdir();
    let b_db = spud_agent::state::open_state(b_dir.path(), 1).unwrap();
    let mut b_spool = SpoolSink::new(&b_db, device_of(&lab.pki.other), 1, policy(), Default::default()).unwrap();
    for n in 1..=2 {
        b_spool.admit(&[event(n)]).unwrap();
    }
    assert_eq!(deliver_with(addr, &lab.pki, &lab.pki.other, &lab.pki.other_key, &b_spool, 1).await.unwrap(), 2);
    health_where(&running, |h| h.records_stored == 4 && h.export_lag == 0).await;
    running.finished().await.unwrap();
    let rows = stored(&lab.state);
    assert_eq!(rows.iter().filter(|r| r.device == a).count(), 2);
    assert_eq!(rows.iter().filter(|r| r.device == b).count(), 2);
}

/// A retry after an admission refusal (2026-12-01): the device's next session is offered the
/// smaller frame the listener computes from its reserve; a prefix is acknowledged; the later frame
/// the store cannot admit ends the session with GOAWAY(BUDGET), so the sensor counts its prefix as
/// progress and does not back off; nothing unacknowledged is stored or acknowledged; the refusal is
/// still counted; the other device keeps delivering. Also when the sensor itself asks for frames
/// smaller than the listener's: what makes it a retry is the listener's reduction, not the size.
#[tokio::test]
async fn a_retry_session_after_a_refusal_delivers_its_prefix_and_ends_cleanly() {
    let lab = Lab::open("max_records = 8\n");
    let a = enroll(&lab, &lab.pki.client_pem, &lab.pki.client, "endpoint-a", 1);
    let b = enroll(&lab, &lab.pki.other_pem, &lab.pki.other, "endpoint-b", 9);
    let running = started(&lab).await;
    let addr = running.local_addr;
    let a_dir = privdir();
    let a_db = spud_agent::state::open_state(a_dir.path(), 1).unwrap();
    let mut a_spool = SpoolSink::new(&a_db, device_of(&lab.pki.client), 1, policy(), Default::default()).unwrap();
    for n in 1..=6 {
        a_spool.admit(&[event(n)]).unwrap();
    }
    let acked = |spool: &SpoolSink<'_>| spool.hello("boot", 1, Default::default()).unwrap().streams[0].acked_through;
    // A first session: one frame of six, more than the device may hold beside the other's reserve.
    // Refused whole, an error: the sensor backs off once.
    assert!(deliver(addr, &lab.pki, &lab.pki.client, &lab.pki.client_key, &a_spool).await.is_err());
    let health = health_where(&running, |h| h.refused.get("store_full").copied().unwrap_or(0) >= 1).await;
    assert_eq!((health.device_record_reserve, health.device_record_limit, health.records_stored), (4, 8, 0));
    assert_eq!(acked(&a_spool), 0);
    // The retry: offered frames of three (the reserve less the row the drain keeps); the first is
    // admitted and acknowledged, the second refused: a clean end, the prefix counted as progress.
    assert_eq!(deliver(addr, &lab.pki, &lab.pki.client, &lab.pki.client_key, &a_spool).await.unwrap(), 1);
    assert_eq!(acked(&a_spool), 3, "the acknowledged prefix");
    let health = health_where(&running, |h| h.refused.get("store_full").copied().unwrap_or(0) >= 2).await;
    assert_eq!(health.records_stored, 3);
    let rest = a_spool.offer(Default::default()).unwrap().unwrap();
    assert_eq!(rest.events.len(), 3, "the refused frame is still the sensor's to send");
    // The other device keeps delivering.
    let b_dir = privdir();
    let b_db = spud_agent::state::open_state(b_dir.path(), 1).unwrap();
    let mut b_spool = SpoolSink::new(&b_db, device_of(&lab.pki.other), 1, policy(), Default::default()).unwrap();
    for n in 1..=2 {
        b_spool.admit(&[event(n)]).unwrap();
    }
    assert_eq!(deliver(addr, &lab.pki, &lab.pki.other, &lab.pki.other_key, &b_spool).await.unwrap(), 1);
    assert_eq!(acked(&b_spool), 2);
    health_where(&running, |h| h.records_stored == 5).await;
    // A sensor that itself asks for one-record frames, still retrying after the refusal: the frame
    // is the smaller of the two; one record is admitted, the next refused: GOAWAY(BUDGET).
    let mut io = open_tls(&lab.pki, &lab.pki.client, &lab.pki.client_key, ALPN_WIRE, addr).await.unwrap();
    send(&mut io, Message::Hello(a_spool.hello("boot", 1, limits(1)).unwrap())).await;
    let Some(Message::HelloAck(ack)) = read_msg(&mut io).await else { panic!("hello ack") };
    assert_eq!(ack.limits.max_batch_events, 1);
    let data = a_spool.offer(limits(1)).unwrap().unwrap();
    send(&mut io, Message::Data(data)).await;
    let Some(Message::CommitAck(commit)) = read_msg(&mut io).await else { panic!("commit ack") };
    a_spool.acknowledge(&commit).unwrap();
    let data = a_spool.offer(limits(1)).unwrap().unwrap();
    send(&mut io, Message::Data(data)).await;
    match read_msg(&mut io).await {
        Some(Message::GoAway(g)) => assert_eq!(g.code, spud_wire::msg::goaway::BUDGET),
        other => panic!("expected GOAWAY(BUDGET), got {other:?}"),
    }
    drop(io);
    assert_eq!(acked(&a_spool), 4);
    let health = health_where(&running, |h| h.refused.get("store_full").copied().unwrap_or(0) >= 3).await;
    assert_eq!(health.records_stored, 6);
    running.finished().await.unwrap();
    // Exactly the acknowledged records are stored: the device's first four, the other's two.
    let rows = stored(&lab.state);
    let seqs = |d: &str| rows.iter().filter(|r| r.device == d).map(|r| r.sequence).collect::<Vec<_>>();
    assert_eq!(seqs(&a), vec![1, 2, 3, 4]);
    assert_eq!(seqs(&b), vec![1, 2]);
}

/// Finding 10: enrollment refuses what the live registry would refuse, and writes nothing.
#[test]
fn enroll_refuses_a_duplicate_asset_or_detector_and_writes_nothing() {
    let lab = Lab::open("");
    enroll(&lab, &lab.pki.client_pem, &lab.pki.client, "endpoint-a", 1);
    let registry = fs::read(lab.state.join("registry.json")).unwrap();
    let audit = fs::read(lab.state.join("audit.log")).unwrap();
    let other = device_of(&lab.pki.other).to_string();
    let cfg = lab.config.to_str().unwrap();
    for (name, asset, marker) in [("same-asset.json", "endpoint-a", 9u8), ("same-detector.json", "endpoint-b", 1u8)] {
        let request = lab.root.path().join(name);
        write_request(&request, &other, &lab.pki.other_pem, asset, marker);
        let req = request.to_str().unwrap();
        assert_code(&cli(&["gateway-enroll", "--config", cfg, "--request", req]), "enrollment_conflict");
        assert_code(&cli(&["gateway-enroll", "--config", cfg, "--request", req, "--confirm", &other]), "enrollment_conflict");
        assert_eq!(fs::read(lab.state.join("registry.json")).unwrap(), registry);
        assert_eq!(fs::read(lab.state.join("audit.log")).unwrap(), audit);
    }
    // A hand-made registry with such a pair is refused by the loader the gateway uses.
    let mut file = gateway_listen::load_registry(&lab.state).unwrap();
    let mut twin = file.devices[0].clone();
    twin.device = other.clone();
    file.devices.push(twin);
    let bytes = serde_json::to_vec(&file).unwrap();
    assert_eq!(gateway_listen::parse_registry(&bytes).unwrap_err().code(), "registry_conflict");
}

/// Two active devices may not claim the same view (target and vantage) of one machine. The
/// same target from another vantage is a different sensor and is enrolled. A registry that
/// already holds such a pair still loads.
#[test]
fn enroll_refuses_a_second_device_with_the_same_target_and_vantage() {
    let lab = Lab::open("");
    enroll(&lab, &lab.pki.client_pem, &lab.pki.client, "endpoint-a", 1);
    let registry = fs::read(lab.state.join("registry.json")).unwrap();
    let audit = fs::read(lab.state.join("audit.log")).unwrap();
    let other = device_of(&lab.pki.other).to_string();
    let cfg = lab.config.to_str().unwrap();
    // Another asset and detector, but marker 1's target and vantage.
    let request = lab.root.path().join("same-view.json");
    let mut body: serde_json::Value = serde_json::from_slice(&request_bytes(&other, &lab.pki.other_pem, "endpoint-b", 9)).unwrap();
    body["target"] = hex_id(4).into();
    body["vantage"] = hex_id(5).into();
    write_secret(&request, &serde_json::to_vec(&body).unwrap());
    let req = request.to_str().unwrap();
    assert_code(&cli(&["gateway-enroll", "--config", cfg, "--request", req]), "enrollment_target_conflict");
    assert_code(&cli(&["gateway-enroll", "--config", cfg, "--request", req, "--confirm", &other]), "enrollment_target_conflict");
    assert_eq!(fs::read(lab.state.join("registry.json")).unwrap(), registry);
    assert_eq!(fs::read(lab.state.join("audit.log")).unwrap(), audit);
    // A registry written before this check, holding such a pair, still loads.
    let mut file = gateway_listen::load_registry(&lab.state).unwrap();
    let mut twin = file.devices[0].clone();
    twin.device = other.clone();
    twin.asset = "endpoint-b".into();
    twin.detector_device = hex_id(9);
    file.devices.push(twin);
    gateway_listen::parse_registry(&serde_json::to_vec(&file).unwrap()).unwrap();
    // The same target seen from another vantage is enrolled.
    body["vantage"] = hex_id(6).into();
    write_secret(&request, &serde_json::to_vec(&body).unwrap());
    let out = cli(&["gateway-enroll", "--config", cfg, "--request", req, "--confirm", &other]);
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    assert_eq!(gateway_listen::load_registry(&lab.state).unwrap().devices.len(), 2);
}

/// Finding 11: a registry that cannot be read ends open sessions and refuses new ones,
/// says so in health, and recovers when the file is readable again.
#[tokio::test]
async fn an_unreadable_registry_fails_closed_and_recovers() {
    let lab = Lab::open("");
    enroll(&lab, &lab.pki.client_pem, &lab.pki.client, "endpoint-a", 1);
    let good = fs::read(lab.state.join("registry.json")).unwrap();
    let db_dir = privdir();
    let db = spud_agent::state::open_state(db_dir.path(), 1).unwrap();
    let mut spool = SpoolSink::new(&db, device_of(&lab.pki.client), 1, policy(), Default::default()).unwrap();
    spool.admit(&[event(1)]).unwrap();
    let data = spool.offer(Default::default()).unwrap().unwrap();
    let running = started(&lab).await;
    let addr = running.local_addr;
    let mut io = hello_session(&lab, &spool, addr).await;
    write_secret(&lab.state.join("registry.json"), b"{not json");
    assert_eq!(running.reload().await.unwrap_err().code(), "registry_unreadable");
    send(&mut io, Message::Data(data)).await;
    assert!(!matches!(read_msg(&mut io).await, Some(Message::CommitAck(_))));
    rejected(&lab.pki, &lab.pki.client, &lab.pki.client_key, ALPN_WIRE, addr).await;
    health_where(&running, |h| {
        h.registry_error == "registry_unreadable"
            && h.devices_enrolled == 0
            && h.refused["revoked"] + h.refused["unknown_device"] >= 2
    })
    .await;
    assert!(stored(&lab.state).is_empty());
    write_secret(&lab.state.join("registry.json"), &good);
    running.reload().await.unwrap();
    health_where(&running, |h| h.registry_error.is_empty() && h.devices_enrolled == 1).await;
    assert_eq!(deliver(addr, &lab.pki, &lab.pki.client, &lab.pki.client_key, &spool).await.unwrap(), 1);
    running.finished().await.unwrap();
}

/// Finding 11: the revoke command waits for the running gateway and says whether it applied.
#[tokio::test]
async fn revoke_takes_effect_at_once_and_says_whether_it_did() {
    let lab = Lab::open("reload_ms = 100\n");
    let id = enroll(&lab, &lab.pki.client_pem, &lab.pki.client, "endpoint-a", 1);
    let other = enroll(&lab, &lab.pki.other_pem, &lab.pki.other, "endpoint-b", 9);
    let running = started(&lab).await;
    let cfg = lab.config.to_str().unwrap().to_owned();
    let device = id.clone();
    let out = tokio::task::spawn_blocking(move || cli(&["gateway-revoke", "--config", &cfg, "--device", &device]))
        .await
        .unwrap();
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    assert_eq!(String::from_utf8_lossy(&out.stdout).trim(), format!("revoked device={id} applied=yes"));
    rejected(&lab.pki, &lab.pki.client, &lab.pki.client_key, ALPN_WIRE, running.local_addr).await;
    health_where(&running, |h| h.devices_revoked == 1 && h.refused["unknown_device"] >= 1).await;
    running.finished().await.unwrap();
    let out = cli(&["gateway-revoke", "--config", lab.config.to_str().unwrap(), "--device", &other]);
    assert!(out.status.success());
    assert_eq!(String::from_utf8_lossy(&out.stdout).trim(), format!("revoked device={other} applied=no"));
}

/// Finding 12: commands hold the registry lock; a second command waits for the first.
#[test]
fn registry_commands_wait_for_the_lock() {
    let lab = Lab::open("");
    let id = enroll(&lab, &lab.pki.client_pem, &lab.pki.client, "endpoint-a", 1);
    let before = fs::read(lab.state.join("registry.json")).unwrap();
    let held = fs::OpenOptions::new().read(true).append(true).open(lab.state.join("registry.lock")).unwrap();
    held.lock().unwrap();
    let mut child = Command::new(env!("CARGO_BIN_EXE_spudd"))
        .args(["gateway-revoke", "--config", lab.config.to_str().unwrap(), "--device", &id])
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    std::thread::sleep(Duration::from_millis(500));
    assert!(child.try_wait().unwrap().is_none());
    assert_eq!(fs::read(lab.state.join("registry.json")).unwrap(), before);
    held.unlock().unwrap();
    let out = child.wait_with_output().unwrap();
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    assert_eq!(gateway_listen::load_registry(&lab.state).unwrap().devices[0].status, "revoked");
}

/// Finding 12: an enroll and a revoke at the same time both land, each with its audit line.
#[test]
fn concurrent_enroll_and_revoke_lose_nothing() {
    for _ in 0..3 {
        let lab = Lab::open("");
        let id = enroll(&lab, &lab.pki.client_pem, &lab.pki.client, "endpoint-a", 1);
        let other = device_of(&lab.pki.other).to_string();
        let request = lab.root.path().join("b.json");
        write_request(&request, &other, &lab.pki.other_pem, "endpoint-b", 9);
        let cfg = lab.config.to_str().unwrap();
        let spawn = |args: &[&str]| {
            Command::new(env!("CARGO_BIN_EXE_spudd"))
                .args(args)
                .stdout(std::process::Stdio::piped())
                .stderr(std::process::Stdio::piped())
                .spawn()
                .unwrap()
        };
        let revoke = spawn(&["gateway-revoke", "--config", cfg, "--device", &id]);
        let enroll =
            spawn(&["gateway-enroll", "--config", cfg, "--request", request.to_str().unwrap(), "--confirm", &other]);
        assert!(revoke.wait_with_output().unwrap().status.success());
        assert!(enroll.wait_with_output().unwrap().status.success());
        let file = gateway_listen::load_registry(&lab.state).unwrap();
        let status = |d: &str| file.devices.iter().find(|x| x.device == d).unwrap().status.clone();
        assert_eq!((status(&id), status(&other)), ("revoked".to_owned(), "active".to_owned()));
        let audit = fs::read_to_string(lab.state.join("audit.log")).unwrap();
        let lines: Vec<_> = audit.lines().map(|l| gateway_listen::parse_audit_line(l).unwrap()).collect();
        assert_eq!(lines.len(), 3);
    }
}

/// Finding 12: a revoke whose audit line cannot be written leaves the registry as it was.
#[test]
fn a_failed_audit_write_leaves_the_registry_unchanged() {
    let lab = Lab::open("");
    let id = enroll(&lab, &lab.pki.client_pem, &lab.pki.client, "endpoint-a", 1);
    let before = fs::read(lab.state.join("registry.json")).unwrap();
    mode(&lab.state.join("audit.log"), 0o400);
    let out = cli(&["gateway-revoke", "--config", lab.config.to_str().unwrap(), "--device", &id]);
    assert_eq!(out.status.code(), Some(2), "{}", String::from_utf8_lossy(&out.stderr));
    assert_eq!(fs::read(lab.state.join("registry.json")).unwrap(), before);
    mode(&lab.state.join("audit.log"), 0o600);
    assert_eq!(fs::read_to_string(lab.state.join("audit.log")).unwrap().lines().count(), 1);
}

/// Finding 12: the audit line names the invoking operator, not only the process account.
#[test]
fn the_audit_line_names_the_invoking_operator() {
    let lab = Lab::open("");
    let id = device_of(&lab.pki.client).to_string();
    let request = lab.root.path().join("request.json");
    write_request(&request, &id, &lab.pki.client_pem, "endpoint-a", 1);
    let out = Command::new(env!("CARGO_BIN_EXE_spudd"))
        .args(["gateway-enroll", "--config", lab.config.to_str().unwrap(), "--request", request.to_str().unwrap()])
        .args(["--confirm", &id])
        .env("SUDO_UID", "4242")
        .output()
        .unwrap();
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    let audit = fs::read_to_string(lab.state.join("audit.log")).unwrap();
    let line = gateway_listen::parse_audit_line(audit.lines().next().unwrap()).unwrap();
    assert_eq!(line.sudo_uid, Some(4242));
    assert_eq!(line.uid, u64::from(spud_store::fs::current_uid()));
    let login = fs::read_to_string("/proc/self/loginuid")
        .ok()
        .and_then(|t| t.trim().parse::<u64>().ok())
        .filter(|v| *v != u64::from(u32::MAX));
    assert_eq!(line.login_uid, login);
}

/// Finding 12: with `registry_dir` the registry and audit trail are outside the gateway's
/// own state directory, the registry is readable but owned by the operator, and the
/// commands and the running gateway use it.
#[tokio::test]
async fn a_separate_registry_directory_keeps_enrollment_out_of_the_gateway_state() {
    let lab = Lab::open("");
    let registry = lab.root.path().join("registry");
    fs::create_dir(&registry).unwrap();
    mode(&registry, 0o755);
    subdir(&registry, "private");
    let extra = format!("registry_dir = \"{}\"\nreload_ms = 100\n", registry.display());
    lab.rewrite(&extra);
    let id = enroll(&lab, &lab.pki.client_pem, &lab.pki.client, "endpoint-a", 1);
    {
        use std::os::unix::fs::MetadataExt;
        assert_eq!(fs::metadata(registry.join("registry.json")).unwrap().mode() & 0o777, 0o644);
        assert_eq!(fs::metadata(registry.join("private").join("audit.log")).unwrap().mode() & 0o777, 0o600);
    }
    assert!(listing(&lab.state).is_empty());
    let running = started(&lab).await;
    assert!(!lab.state.join("registry.json").exists() && !lab.state.join("audit.log").exists());
    assert_eq!(gateway_listen::load_health(&lab.state).unwrap().registry_location, "registry_dir");
    let db_dir = privdir();
    let db = spud_agent::state::open_state(db_dir.path(), 1).unwrap();
    let mut spool = SpoolSink::new(&db, device_of(&lab.pki.client), 1, policy(), Default::default()).unwrap();
    spool.admit(&[event(1)]).unwrap();
    assert_eq!(deliver(running.local_addr, &lab.pki, &lab.pki.client, &lab.pki.client_key, &spool).await.unwrap(), 1);
    let cfg = lab.config.to_str().unwrap().to_owned();
    let device = id.clone();
    let out = tokio::task::spawn_blocking(move || cli(&["gateway-revoke", "--config", &cfg, "--device", &device]))
        .await
        .unwrap();
    assert!(String::from_utf8_lossy(&out.stdout).contains("applied=yes"));
    let audit = fs::read_to_string(registry.join("private").join("audit.log")).unwrap();
    assert_eq!(audit.lines().map(|l| gateway_listen::parse_audit_line(l).unwrap().action).collect::<Vec<_>>(), [
        "enroll", "revoke"
    ]);
    running.finished().await.unwrap();
    let listed = cli(&["gateway-devices", "--config", lab.config.to_str().unwrap()]);
    assert!(String::from_utf8_lossy(&listed.stdout).contains(&format!("status=revoked device={id}")));
    // A registry directory inside the state directory is refused.
    lab.rewrite(&format!("registry_dir = \"{}\"\n", lab.state.join("registry").display()));
    assert_eq!(gateway_listen::Config::load(&lab.config).unwrap_err().code(), "gateway_config");
}

/// Finding 13: a reset or a corrupt stream is counted under its own reason, not as accepted;
/// a clean close still is.
#[tokio::test]
async fn reset_and_corrupt_streams_are_counted_under_their_own_reasons() {
    let lab = Lab::open("");
    enroll(&lab, &lab.pki.client_pem, &lab.pki.client, "endpoint-a", 1);
    let db_dir = privdir();
    let db = spud_agent::state::open_state(db_dir.path(), 1).unwrap();
    let spool = SpoolSink::new(&db, device_of(&lab.pki.client), 1, policy(), Default::default()).unwrap();
    let running = started(&lab).await;
    let addr = running.local_addr;
    // Clean close after the hello: accepted.
    let mut io = hello_session(&lab, &spool, addr).await;
    io.shutdown().await.unwrap();
    drop(io);
    let health = health_where(&running, |h| h.accepted == 1).await;
    assert_eq!(health.refused["peer_reset"], 0);
    // Half a frame header, then a close: a truncated frame.
    let mut io = hello_session(&lab, &spool, addr).await;
    io.write_all(&[0, 0]).await.unwrap();
    io.flush().await.unwrap();
    io.shutdown().await.unwrap();
    drop(io);
    health_where(&running, |h| h.refused["peer_reset"] == 1).await;
    // A reset between frames.
    let io = hello_session(&lab, &spool, addr).await;
    socket_ref(&io).set_zero_linger().unwrap();
    drop(io);
    health_where(&running, |h| h.refused["peer_reset"] == 2).await;
    // Bytes that are not TLS records in the middle of the session.
    let mut io = hello_session(&lab, &spool, addr).await;
    io.get_mut().0.write_all(&[0x17, 0x03, 0x03, 0x00, 0x20]).await.unwrap();
    io.get_mut().0.write_all(&[0xab; 32]).await.unwrap();
    let _ = read_msg(&mut io).await;
    let health = health_where(&running, |h| h.refused["stream_corrupt"] == 1).await;
    assert_eq!(health.accepted, 1);
    running.finished().await.unwrap();
}

fn socket_ref(io: &tokio_rustls::client::TlsStream<tokio::net::TcpStream>) -> &tokio::net::TcpStream {
    io.get_ref().0
}

/// Part B: with a consumer acknowledging through its file, the store drains and delivery
/// carries on well past the 1,000 records the store can hold at once.
#[tokio::test]
async fn acknowledged_records_drain_and_delivery_runs_past_a_thousand() {
    let lab = Lab::open("max_records = 100\n");
    let id = enroll(&lab, &lab.pki.client_pem, &lab.pki.client, "endpoint-a", 1);
    let db_dir = privdir();
    let db = spud_agent::state::open_state(db_dir.path(), 1).unwrap();
    let mut spool = SpoolSink::new(&db, device_of(&lab.pki.client), 1, policy(), Default::default()).unwrap();
    let running = started(&lab).await;
    let addr = running.local_addr;
    let mut consumer = Consumer::default();
    let total = 1_200;
    let mut admitted = 0;
    let mut peak = 0;
    let mut rounds = 0;
    while consumer.through(&id) < total {
        rounds += 1;
        assert!(rounds < 100, "no progress: {:?}", gateway_listen::load_health(&lab.state).unwrap());
        while admitted < total && admitted - consumer.through(&id) < 90 {
            admitted += 1;
            spool.admit(&[event(admitted)]).unwrap();
        }
        let _ = deliver_with(addr, &lab.pki, &lab.pki.client, &lab.pki.client_key, &spool, 50).await;
        running.maintain().await.unwrap();
        consumer.take(&lab.state);
        running.maintain().await.unwrap();
        let health = gateway_listen::load_health(&lab.state).unwrap();
        assert!(health.waiting_records <= 100, "{health:?}");
        peak = peak.max(health.waiting_records);
        assert_eq!(health.drained_records + health.waiting_records, u64::try_from(cursor(&lab.state)).unwrap());
    }
    assert!(spool.offer(Default::default()).unwrap().is_none());
    let health = gateway_listen::load_health(&lab.state).unwrap();
    // The newest record stays until a newer one arrives (rowids must never be reused).
    assert_eq!(health.drained_records, 1_199);
    assert_eq!(health.waiting_records, 1);
    assert_eq!(health.consumer_ack, "ok");
    assert_eq!(consumer.lines, 1_200);
    assert!(peak > 0);
    // Tombstones of the newest 1,024 drained sequences only (276..=1,199 here).
    assert_eq!(drained_rows(&lab.state), 1_024);
    assert_eq!(stored(&lab.state).len(), 1);
    assert_eq!(cursor(&lab.state), 1_200);
    // The first batch again: its tombstones are gone, so it cannot be judged. It is refused,
    // never acknowledged, and the enrolled device shows as failing (as `other` in health,
    // whose readers in earlier builds know a fixed list of codes; the code is `last_error`).
    let twin_dir = privdir();
    let twin_db = spud_agent::state::open_state(twin_dir.path(), 1).unwrap();
    let mut twin = SpoolSink::new(&twin_db, device_of(&lab.pki.client), 1, policy(), Default::default()).unwrap();
    for n in 1..=5 {
        twin.admit(&[event(n)]).unwrap();
    }
    let first = twin.offer(Default::default()).unwrap().unwrap();
    assert_eq!((first.first_seq, first.count), (1, 5));
    assert!(commit(&lab, &spool, addr, &first).await.is_none());
    running.maintain().await.unwrap();
    let health = health_where(&running, |h| h.last_error == "wire_replay_beyond_window").await;
    assert_eq!((health.devices_failing, health.failing_code.as_str()), (1, "other"));
    assert_eq!(health.enrolled_refused["other"], 1);
    assert_eq!(stored(&lab.state).len(), 1);
    assert_eq!(cursor(&lab.state), 1_200);
    running.finished().await.unwrap();
}

/// Part B: a record that has left the store, sent again, is still a duplicate with the same
/// acknowledgement as before, and stores nothing; a changed body, a gap and a batch that
/// starts too late are still refused.
#[tokio::test]
async fn a_drained_batch_sent_again_is_a_duplicate_and_gaps_are_still_refused() {
    let lab = Lab::open("");
    let id = enroll(&lab, &lab.pki.client_pem, &lab.pki.client, "endpoint-a", 1);
    let db_dir = privdir();
    let db = spud_agent::state::open_state(db_dir.path(), 1).unwrap();
    let mut spool = SpoolSink::new(&db, device_of(&lab.pki.client), 1, policy(), Default::default()).unwrap();
    for n in 1..=5 {
        spool.admit(&[event(n)]).unwrap();
    }
    let data = spool.offer(Default::default()).unwrap().unwrap();
    let running = started(&lab).await;
    let addr = running.local_addr;
    let first = commit(&lab, &spool, addr, &data).await.unwrap();
    assert_eq!((first.accepted, first.duplicates, first.committed_through), (5, 0, 5));
    let before = commit(&lab, &spool, addr, &data).await.unwrap();
    assert_eq!((before.accepted, before.duplicates), (0, 5));
    running.maintain().await.unwrap();
    let mut consumer = Consumer::default();
    consumer.take(&lab.state);
    running.maintain().await.unwrap();
    assert_eq!(stored(&lab.state).len(), 1);
    assert_eq!(drained_rows(&lab.state), 4);
    let after = commit(&lab, &spool, addr, &data).await.unwrap();
    assert_eq!(after, before);
    assert_eq!(stored(&lab.state).len(), 1);
    // Same sequence numbers, different bodies.
    let other_dir = privdir();
    let other_db = spud_agent::state::open_state(other_dir.path(), 1).unwrap();
    let mut other = SpoolSink::new(&other_db, device_of(&lab.pki.client), 1, policy(), Default::default()).unwrap();
    for n in 1..=8 {
        other.admit(&[padded(n)]).unwrap();
    }
    let changed = other.offer(Default::default()).unwrap().unwrap();
    let conflict = spud_wire::msg::Data::new(
        changed.device,
        changed.epoch,
        changed.stream.clone(),
        changed.policy_digest.clone(),
        changed.events[..3].to_vec(),
    )
    .unwrap();
    assert!(commit(&lab, &spool, addr, &conflict).await.is_none());
    // Starts after a gap.
    let gap = spud_wire::msg::Data::new(
        changed.device,
        changed.epoch,
        changed.stream.clone(),
        changed.policy_digest.clone(),
        changed.events[6..].to_vec(),
    )
    .unwrap();
    assert_eq!(gap.first_seq, 7);
    assert!(commit(&lab, &spool, addr, &gap).await.is_none());
    // A batch that is not in order never leaves the agent's encoder, so it cannot reach the store.
    let mut mixed_events = data.events[3..].to_vec();
    mixed_events.extend(changed.events[6..7].iter().cloned());
    let reordered = spud_wire::msg::Data {
        device: data.device,
        epoch: data.epoch,
        stream: data.stream.clone(),
        first_seq: 4,
        count: 3,
        policy_digest: data.policy_digest.clone(),
        events: mixed_events,
    };
    assert!(Message::Data(reordered).encode().is_err());
    assert_eq!(stored(&lab.state).len(), 1);
    assert_eq!(cursor(&lab.state), 5);
    // The next record in order is still accepted.
    spool.admit(&[event(6)]).unwrap();
    assert_eq!(deliver(addr, &lab.pki, &lab.pki.client, &lab.pki.client_key, &spool).await.unwrap(), 1);
    running.maintain().await.unwrap();
    consumer.take(&lab.state);
    assert_eq!(consumer.through(&id), 6, "{:?}", gateway_listen::load_health(&lab.state).unwrap());
    running.finished().await.unwrap();
}

/// Part B: a restart after export, after the consumer's acknowledgement, and after a drain
/// that failed part-way loses nothing and stores nothing twice.
#[tokio::test]
async fn restarts_around_the_drain_lose_nothing_and_store_nothing_twice() {
    let lab = Lab::open("");
    let id = enroll(&lab, &lab.pki.client_pem, &lab.pki.client, "endpoint-a", 1);
    let db_dir = privdir();
    let db = spud_agent::state::open_state(db_dir.path(), 1).unwrap();
    let mut spool = SpoolSink::new(&db, device_of(&lab.pki.client), 1, policy(), Default::default()).unwrap();
    for n in 1..=30 {
        spool.admit(&[event(n)]).unwrap();
    }
    let data = spool.offer(limits(30)).unwrap().unwrap();
    // 1. Stored and exported, then stopped.
    let running = started(&lab).await;
    assert!(commit(&lab, &spool, running.local_addr, &data).await.is_some());
    running.finished().await.unwrap();
    assert_eq!(export_lines(&lab.state).len(), 30);
    // 2. The consumer acknowledges 20 while the gateway is down; the restart drains them.
    let mut consumer = Consumer::default();
    consumer.take(&lab.state);
    let partial = gateway_listen::ConsumerAck {
        schema: gateway_listen::CONSUMER_ACK_SCHEMA.into(),
        devices: vec![gateway_listen::ConsumerDevice { device: id.clone(), epoch: 1, through: 20 }],
    };
    spud_store::fs::write_private_file_atomic(
        &lab.state.join(gateway_listen::CONSUMER_ACK_NAME),
        &gateway_listen::consumer_ack_bytes(&partial).unwrap(),
    )
    .unwrap();
    let running = started(&lab).await;
    let health = gateway_listen::load_health(&lab.state).unwrap();
    assert_eq!((health.drained_records, health.waiting_records), (20, 10));
    let dup = commit(&lab, &spool, running.local_addr, &data).await.unwrap();
    assert_eq!((dup.accepted, dup.duplicates, dup.committed_through), (0, 30, 30));
    running.finished().await.unwrap();
    assert_eq!(stored(&lab.state).len(), 10);
    // 3. The drain fails part-way (rolled back), then the process stops.
    consumer.acknowledge(&lab.state);
    let (hooks, faults) = fault_hooks();
    faults.fail(gateway_listen::FaultOp::Drain, 0, 100);
    let running = started_with(&lab, hooks).await;
    let health = gateway_listen::load_health(&lab.state).unwrap();
    assert_eq!(health.maintenance_error, "drain_failed");
    assert_eq!((health.drained_records, health.waiting_records), (20, 10));
    running.finished().await.unwrap();
    assert_eq!(stored(&lab.state).len(), 10);
    assert_eq!(drained_rows(&lab.state), 20);
    // 4. Restart without the fault: the rest drains, once.
    let running = started(&lab).await;
    let health = gateway_listen::load_health(&lab.state).unwrap();
    assert_eq!((health.drained_records, health.waiting_records), (29, 1));
    let dup = commit(&lab, &spool, running.local_addr, &data).await.unwrap();
    assert_eq!((dup.accepted, dup.duplicates, dup.committed_through), (0, 30, 30));
    running.finished().await.unwrap();
    assert_eq!(stored(&lab.state).len(), 1);
    assert_eq!(drained_rows(&lab.state), 29);
    assert_eq!(cursor(&lab.state), 30);
    let lines = export_lines(&lab.state);
    assert_eq!(lines.iter().map(|l| l.sequence).collect::<Vec<_>>(), (1..=30).collect::<Vec<_>>());
}

/// Part B: without the consumer's acknowledgement nothing leaves the store, and a full store
/// stops acknowledging, visibly; the agent keeps its spool. An acknowledgement frees it.
#[tokio::test]
async fn without_consumer_acknowledgement_nothing_drains_and_a_full_store_says_so() {
    let lab = Lab::open("max_records = 20\n");
    let id = enroll(&lab, &lab.pki.client_pem, &lab.pki.client, "endpoint-a", 1);
    let db_dir = privdir();
    let db = spud_agent::state::open_state(db_dir.path(), 1).unwrap();
    let mut spool = SpoolSink::new(&db, device_of(&lab.pki.client), 1, policy(), Default::default()).unwrap();
    for n in 1..=25 {
        spool.admit(&[event(n)]).unwrap();
    }
    let running = started(&lab).await;
    let addr = running.local_addr;
    let _ = deliver_with(addr, &lab.pki, &lab.pki.client, &lab.pki.client_key, &spool, 5).await;
    let _ = deliver_with(addr, &lab.pki, &lab.pki.client, &lab.pki.client_key, &spool, 5).await;
    running.maintain().await.unwrap();
    let health = gateway_listen::load_health(&lab.state).unwrap();
    assert_eq!((health.waiting_records, health.drained_records), (20, 0));
    assert_eq!(health.consumer_ack, "absent");
    assert!(health.refused["store_full"] >= 1);
    assert!(health.oldest_waiting_age.is_some());
    assert!(spool.offer(Default::default()).unwrap().is_some());
    for _ in 0..3 {
        running.maintain().await.unwrap();
    }
    assert_eq!(gateway_listen::load_health(&lab.state).unwrap().drained_records, 0);
    let mut consumer = Consumer::default();
    consumer.take(&lab.state);
    running.maintain().await.unwrap();
    assert_eq!(gateway_listen::load_health(&lab.state).unwrap().drained_records, 19);
    assert_eq!(deliver_with(addr, &lab.pki, &lab.pki.client, &lab.pki.client_key, &spool, 5).await.unwrap(), 1);
    running.maintain().await.unwrap();
    consumer.take(&lab.state);
    assert_eq!(consumer.through(&id), 25);
    running.finished().await.unwrap();
}

/// Part B: a consumer file that goes backwards is refused and drains nothing more.
#[tokio::test]
async fn a_consumer_acknowledgement_that_goes_backwards_is_refused() {
    let lab = Lab::open("");
    let id = enroll(&lab, &lab.pki.client_pem, &lab.pki.client, "endpoint-a", 1);
    let db_dir = privdir();
    let db = spud_agent::state::open_state(db_dir.path(), 1).unwrap();
    let mut spool = SpoolSink::new(&db, device_of(&lab.pki.client), 1, policy(), Default::default()).unwrap();
    for n in 1..=4 {
        spool.admit(&[event(n)]).unwrap();
    }
    let running = started(&lab).await;
    deliver(running.local_addr, &lab.pki, &lab.pki.client, &lab.pki.client_key, &spool).await.unwrap();
    running.maintain().await.unwrap();
    let write = |through: i64| {
        let ack = gateway_listen::ConsumerAck {
            schema: gateway_listen::CONSUMER_ACK_SCHEMA.into(),
            devices: vec![gateway_listen::ConsumerDevice { device: id.clone(), epoch: 1, through }],
        };
        spud_store::fs::write_private_file_atomic(
            &lab.state.join(gateway_listen::CONSUMER_ACK_NAME),
            &gateway_listen::consumer_ack_bytes(&ack).unwrap(),
        )
        .unwrap();
    };
    write(2);
    running.maintain().await.unwrap();
    assert_eq!(gateway_listen::load_health(&lab.state).unwrap().drained_records, 2);
    write(1);
    running.maintain().await.unwrap();
    let health = gateway_listen::load_health(&lab.state).unwrap();
    assert_eq!(health.consumer_ack, "consumer_ack_regressed");
    assert_eq!(health.maintenance_error, "consumer_ack_regressed");
    write(4);
    running.maintain().await.unwrap();
    let health = gateway_listen::load_health(&lab.state).unwrap();
    // The newest record stays until a newer one arrives.
    assert_eq!((health.consumer_ack.as_str(), health.drained_records), ("ok", 3));
    fs::write(lab.state.join(gateway_listen::CONSUMER_ACK_NAME), b"{\"schema\":1}").unwrap();
    running.maintain().await.unwrap();
    assert_eq!(gateway_listen::load_health(&lab.state).unwrap().consumer_ack, "consumer_ack_unreadable");
    running.finished().await.unwrap();
}


/// The production layout: a separate registry directory and a consumer in another account
/// (one account here, with `uid` set to it). Returns the lab and the acknowledgement file.
fn consumer_lab() -> (Lab, PathBuf) {
    let lab = Lab::open("");
    let registry = lab.root.path().join("registry");
    fs::create_dir(&registry).unwrap();
    mode(&registry, 0o755);
    subdir(&registry, "private");
    let export_dir = lab.root.path().join("export");
    fs::create_dir(&export_dir).unwrap();
    mode(&export_dir, 0o750);
    let ack_dir = lab.root.path().join("ack");
    fs::create_dir(&ack_dir).unwrap();
    mode(&ack_dir, 0o750);
    let ack = ack_dir.join("consumer-ack.json");
    lab.rewrite(&format!(
        "registry_dir = \"{}\"\nreload_ms = 100\n[consumer]\nexport_dir = {export_dir:?}\nack_file = {ack:?}\nuid = {}\n",
        registry.display(),
        spud_store::fs::current_uid()
    ));
    (lab, ack)
}

/// `gateway-enroll --confirm` while the gateway runs; it must report `applied=yes`.
async fn enroll_while_running(lab: &Lab) -> String {
    let cfg = lab.config.to_str().unwrap().to_owned();
    let pem = lab.pki.client_pem.clone();
    let id = device_of(&lab.pki.client).to_string();
    let request = lab.root.path().join("request-live.json");
    let device = id.clone();
    let out = tokio::task::spawn_blocking(move || {
        write_request(&request, &device, &pem, "endpoint-a", 1);
        cli(&["gateway-enroll", "--config", &cfg, "--request", request.to_str().unwrap(), "--confirm", &device])
    })
    .await
    .unwrap();
    assert!(String::from_utf8_lossy(&out.stdout).contains("applied=yes"), "{}", String::from_utf8_lossy(&out.stderr));
    id
}

/// What the consumer writes: everything through `through` for the device, epoch 1.
fn acknowledge_shared(ack: &Path, device: &str, through: i64) {
    let file = gateway_listen::ConsumerAck {
        schema: gateway_listen::CONSUMER_ACK_SCHEMA.into(),
        devices: vec![gateway_listen::ConsumerDevice { device: device.to_owned(), epoch: 1, through }],
    };
    let tmp = ack.with_extension("tmp");
    fs::write(&tmp, gateway_listen::consumer_ack_bytes(&file).unwrap()).unwrap();
    mode(&tmp, 0o640);
    fs::rename(&tmp, ack).unwrap();
}

/// Rewrite the store's checkpoint. `outer` replaces the build that wrote the store; `inner`
/// replaces the detector snapshot (or its build) the way another build would have left it.
fn rewrite_checkpoint(state: &Path, edit: impl FnOnce(&mut serde_json::Value)) {
    let queue = state.join("gateway-store").join("gateway-queue.sqlite");
    let conn = spud_store::rusqlite::Connection::open(&queue).unwrap();
    let body: Vec<u8> = conn.query_row("SELECT body FROM detection_checkpoint WHERE id=1", [], |r| r.get(0)).unwrap();
    let mut value: serde_json::Value = serde_json::from_slice(&body).unwrap();
    edit(&mut value);
    let bytes = spud_proto::canonical::to_vec(&spud_proto::Value::try_from(value).unwrap());
    let digest = spud_proto::digest::sha256_hex(&bytes).as_str().to_owned();
    assert_eq!(conn.execute("UPDATE detection_checkpoint SET body=?1,digest=?2 WHERE id=1", (bytes, digest)).unwrap(), 1);
}

/// An upgrade whose detector code changed: the new build cannot read the old detector
/// snapshot and starts its detector blank (this is what happened on the real machine: the
/// first build had a different `spud-detect`).
fn as_if_detector_code_changed(state: &Path) {
    rewrite_checkpoint(state, |value| {
        value["build"] = serde_json::Value::String("0".repeat(64));
        value["detector"]["build"] = serde_json::Value::String("0".repeat(64));
    });
}

/// The state the faulty build left behind once it had started on such an upgrade: the
/// enrolled binding is in the store, the detector it saved knows no peer.
fn as_left_by_the_faulty_build(state: &Path) {
    let blank = spud_detect::Detector::new(spud_detect::Config::default()).unwrap().checkpoint().unwrap();
    rewrite_checkpoint(state, |value| {
        value["build"] = serde_json::Value::String("f".repeat(64));
        value["detector"] = serde_json::from_slice(&blank).unwrap();
    });
}

fn detector_peers(state: &Path) -> usize {
    let body: Vec<u8> =
        open_db(state).query_row("SELECT body FROM detection_checkpoint WHERE id=1", [], |r| r.get(0)).unwrap();
    let value: serde_json::Value = serde_json::from_slice(&body).unwrap();
    value["detector"]["detector"]["liveness"]["streams"].as_array().unwrap().len()
}

/// The real sequence: enrolled while running, records delivered, exported, acknowledged by the
/// consumer and (when `drain`) drained, then restarts; the same agent must carry on, its
/// sequence continuing, and what was acknowledged before stays a duplicate.
async fn restart_under_a_delivering_agent(drain: bool) {
    let (lab, ack) = consumer_lab();
    let running = started(&lab).await;
    let id = enroll_while_running(&lab).await;
    let db_dir = privdir();
    let db = spud_agent::state::open_state(db_dir.path(), 1).unwrap();
    let mut spool = SpoolSink::new(&db, device_of(&lab.pki.client), 1, policy(), Default::default()).unwrap();
    for n in 1..=3 {
        spool.admit(&[event(n)]).unwrap();
    }
    let first = spool.offer(Default::default()).unwrap().unwrap();
    assert_eq!(commit(&lab, &spool, running.local_addr, &first).await.unwrap().committed_through, 3);
    spool.admit(&[event(4)]).unwrap();
    spool.admit(&[event(5)]).unwrap();
    assert!(deliver(running.local_addr, &lab.pki, &lab.pki.client, &lab.pki.client_key, &spool).await.unwrap() >= 1);
    running.maintain().await.unwrap();
    if drain {
        acknowledge_shared(&ack, &id, 5);
        running.maintain().await.unwrap();
        assert_eq!(gateway_listen::load_health(&lab.state).unwrap().drained_records, 4);
    }
    running.finished().await.unwrap();
    assert_eq!(detector_peers(&lab.state), 1);

    // A plain restart on the same build.
    let running = started(&lab).await;
    spool.admit(&[event(6)]).unwrap();
    assert_eq!(deliver(running.local_addr, &lab.pki, &lab.pki.client, &lab.pki.client_key, &spool).await.unwrap(), 1);
    running.finished().await.unwrap();

    // A restart onto a build whose detector cannot read the old snapshot.
    as_if_detector_code_changed(&lab.state);
    let running = started(&lab).await;
    let health = gateway_listen::load_health(&lab.state).unwrap();
    assert_eq!((health.detector_resets, health.peers_restored, health.devices_enrolled), (1, 0, 1));
    assert_eq!(detector_peers(&lab.state), 0);
    // What was acknowledged before the restart is still a duplicate, never stored again.
    let again = commit(&lab, &spool, running.local_addr, &first).await.unwrap();
    assert_eq!((again.accepted, again.duplicates, again.committed_through), (0, 3, 6));
    spool.admit(&[event(7)]).unwrap();
    spool.admit(&[event(8)]).unwrap();
    let sent = deliver(running.local_addr, &lab.pki, &lab.pki.client, &lab.pki.client_key, &spool).await;
    assert!(sent.is_ok(), "{sent:?} {:?}", gateway_listen::load_health(&lab.state).unwrap());
    assert!(spool.offer(Default::default()).unwrap().is_none());
    running.maintain().await.unwrap();
    let health = gateway_listen::load_health(&lab.state).unwrap();
    assert_eq!((health.peers_restored, health.devices_failing), (1, 0));
    assert_eq!(health.enrolled_refused.values().sum::<u64>(), 0);
    assert_eq!(cursor(&lab.state), 8);
    running.finished().await.unwrap();
    assert_eq!(detector_peers(&lab.state), 1);
    let lines = export_lines(&lab.export_dir());
    assert_eq!(lines.iter().map(|l| l.sequence).collect::<Vec<_>>(), (1..=8).collect::<Vec<_>>());
    // And once more on the fixed build: nothing to restore any more.
    let running = started(&lab).await;
    spool.admit(&[event(9)]).unwrap();
    assert_eq!(deliver(running.local_addr, &lab.pki, &lab.pki.client, &lab.pki.client_key, &spool).await.unwrap(), 1);
    running.maintain().await.unwrap();
    assert_eq!(gateway_listen::load_health(&lab.state).unwrap().peers_restored, 1);
    running.finished().await.unwrap();
    assert_eq!(cursor(&lab.state), 9);
}

impl Lab {
    fn export_dir(&self) -> PathBuf {
        self.root.path().join("export")
    }
}

/// Restart with nothing drained.
#[tokio::test]
async fn a_restart_with_nothing_drained_keeps_an_enrolled_agent_delivering() {
    restart_under_a_delivering_agent(false).await;
}

/// Restart after the consumer acknowledged and the store drained.
#[tokio::test]
async fn a_restart_after_draining_keeps_an_enrolled_agent_delivering() {
    restart_under_a_delivering_agent(true).await;
}

/// The real machine's state: the faulty build started on the upgrade and saved a detector
/// without the peer. The fixed build recovers it by itself at the agent's next hello; a
/// binding that differs, another certificate and a revoked device are still refused.
#[tokio::test]
async fn state_left_by_the_faulty_build_recovers_by_itself() {
    let (lab, ack) = consumer_lab();
    let running = started(&lab).await;
    let id = enroll_while_running(&lab).await;
    let db_dir = privdir();
    let db = spud_agent::state::open_state(db_dir.path(), 1).unwrap();
    let mut spool = SpoolSink::new(&db, device_of(&lab.pki.client), 1, policy(), Default::default()).unwrap();
    for n in 1..=4 {
        spool.admit(&[event(n)]).unwrap();
    }
    let first = spool.offer(Default::default()).unwrap().unwrap();
    assert!(deliver(running.local_addr, &lab.pki, &lab.pki.client, &lab.pki.client_key, &spool).await.unwrap() >= 1);
    running.maintain().await.unwrap();
    acknowledge_shared(&ack, &id, 4);
    running.maintain().await.unwrap();
    running.finished().await.unwrap();
    as_left_by_the_faulty_build(&lab.state);
    assert_eq!(detector_peers(&lab.state), 0);
    // The agent kept spooling while it was refused.
    for n in 5..=7 {
        spool.admit(&[event(n)]).unwrap();
    }

    // A changed binding (here the target) is refused exactly as before, and restores nothing.
    let registry = lab.root.path().join("registry").join("registry.json");
    let original = fs::read(&registry).unwrap();
    let mut changed = gateway_listen::parse_registry(&original).unwrap();
    changed.devices[0].target = hex_id(9);
    fs::write(&registry, serde_json::to_vec(&changed).unwrap()).unwrap();
    let running = started(&lab).await;
    assert!(deliver(running.local_addr, &lab.pki, &lab.pki.client, &lab.pki.client_key, &spool).await.is_err());
    let health = health_where(&running, |h| h.devices_failing == 1).await;
    assert_eq!(health.enrolled_refused["enrollment_binding_conflict"], 1);
    assert_eq!((health.failing_code.as_str(), health.peers_restored), ("enrollment_binding_conflict", 0));
    running.finished().await.unwrap();
    assert_eq!(detector_peers(&lab.state), 0);
    fs::write(&registry, &original).unwrap();

    // The real registry: delivery resumes where it stopped.
    let running = started(&lab).await;
    rejected(&lab.pki, &lab.pki.other, &lab.pki.other_key, ALPN_WIRE, running.local_addr).await;
    let again = commit(&lab, &spool, running.local_addr, &first).await.unwrap();
    assert_eq!((again.accepted, again.duplicates, again.committed_through), (0, 4, 4));
    assert_eq!(deliver(running.local_addr, &lab.pki, &lab.pki.client, &lab.pki.client_key, &spool).await.unwrap(), 1);
    assert!(spool.offer(Default::default()).unwrap().is_none());
    running.maintain().await.unwrap();
    let health = gateway_listen::load_health(&lab.state).unwrap();
    assert_eq!((health.peers_restored, health.detector_resets, health.devices_failing), (1, 0, 0));
    assert_eq!(health.refused["unknown_device"], 1);
    assert_eq!(health.enrolled_refused.values().sum::<u64>(), 0);
    assert_eq!(cursor(&lab.state), 7);
    // Revoked: refused as before, even with its peer back in the detector.
    let cfg = lab.config.to_str().unwrap().to_owned();
    let device = id.clone();
    let out = tokio::task::spawn_blocking(move || cli(&["gateway-revoke", "--config", &cfg, "--device", &device]))
        .await
        .unwrap();
    assert!(String::from_utf8_lossy(&out.stdout).contains("applied=yes"));
    spool.admit(&[event(8)]).unwrap();
    rejected(&lab.pki, &lab.pki.client, &lab.pki.client_key, ALPN_WIRE, running.local_addr).await;
    running.finished().await.unwrap();
    assert_eq!(cursor(&lab.state), 7);
    let lines = export_lines(&lab.export_dir());
    assert_eq!(lines.iter().map(|l| l.sequence).collect::<Vec<_>>(), (1..=7).collect::<Vec<_>>());
}

/// An enrolled, active device that is refused is counted under its own code and named as
/// failing until it next succeeds; a stranger is not.
#[tokio::test]
async fn refusals_of_an_enrolled_device_are_counted_by_code_until_it_succeeds() {
    let lab = Lab::open("");
    let _id = enroll(&lab, &lab.pki.client_pem, &lab.pki.client, "endpoint-a", 1);
    let db_dir = privdir();
    let db = spud_agent::state::open_state(db_dir.path(), 1).unwrap();
    let mut spool = SpoolSink::new(&db, device_of(&lab.pki.client), 1, policy(), Default::default()).unwrap();
    for n in 1..=3 {
        spool.admit(&[event(n)]).unwrap();
    }
    let data = spool.offer(Default::default()).unwrap().unwrap();
    let gap = spud_wire::msg::Data::new(
        data.device,
        data.epoch,
        data.stream.clone(),
        data.policy_digest.clone(),
        data.events[1..].to_vec(),
    )
    .unwrap();
    let running = started(&lab).await;
    let addr = running.local_addr;
    rejected(&lab.pki, &lab.pki.other, &lab.pki.other_key, ALPN_WIRE, addr).await;
    assert!(commit(&lab, &spool, addr, &gap).await.is_none());
    assert!(commit(&lab, &spool, addr, &gap).await.is_none());
    let health = health_where(&running, |h| h.enrolled_refused["wire_sequence_gap"] == 2).await;
    assert_eq!(health.refused["unknown_device"], 1);
    assert_eq!(health.refused["protocol"], 2);
    assert_eq!(health.enrolled_refused.values().sum::<u64>(), 2);
    assert_eq!((health.devices_failing, health.failing_code.as_str()), (1, "wire_sequence_gap"));
    assert!(health.failing_since_age.is_some());
    assert_eq!(deliver(addr, &lab.pki, &lab.pki.client, &lab.pki.client_key, &spool).await.unwrap(), 1);
    let health = health_where(&running, |h| h.devices_failing == 0).await;
    assert_eq!((health.failing_code.as_str(), health.failing_since_age), ("", None));
    assert_eq!(health.enrolled_refused["wire_sequence_gap"], 2);
    running.finished().await.unwrap();
    let bytes = fs::read(lab.state.join("health.json")).unwrap();
    assert_eq!(gateway_listen::parse_health(&bytes).unwrap(), gateway_listen::load_health(&lab.state).unwrap());
}

/// The process owns its runtime. The in-process listener borrows its caller's,
/// so an embedded start alone cannot verify scheduler or state-file selection.
#[test]
fn gateway_process_applies_its_saved_plan_and_reports_actual_workers() {
    use spud_proto::host_resources::{HostResourcesConfig, ProgramHostResources, ResourcePreset};
    let lab = Lab::open("health_ms = 1000");
    let path = lab.state.join(spud_store::HOST_RESOURCES_FILENAME);
    let plan = HostResourcesConfig {
        program_host: ProgramHostResources::from_preset(ResourcePreset::Balanced),
        ..Default::default()
    };
    spud_store::save_host_resources(&path, &plan).unwrap();
    let mut child = Command::new(env!("CARGO_BIN_EXE_spudd"))
        .arg("gateway")
        .arg("--config")
        .arg(&lab.config)
        .env("SPUDD_WORKER_THREADS", "3")
        .env_remove("SPUDD_MEMORY_BUDGET_MIB")
        .spawn()
        .unwrap();
    let report = lab.state.join("health.json");
    let deadline = std::time::Instant::now() + Duration::from_secs(8);
    while !report.exists() && std::time::Instant::now() < deadline && matches!(child.try_wait(), Ok(None)) {
        std::thread::sleep(Duration::from_millis(10));
    }
    let _ = child.kill();
    child.wait().unwrap();
    let host = gateway_listen::load_health(&lab.state).unwrap().host_resources.unwrap();
    assert_eq!((host.worker_threads, host.multi_thread), (3, true));
    assert_eq!((host.memory_budget_mib, host.max_blocking_threads), (512, 8));
    assert_eq!(host.cpu_cores.as_f64(), Some(2.0));
    assert_eq!(host.sqlite_cache_kib, 65_536);
    assert_eq!(spud_store::load_host_resources(&path).unwrap(), Some(plan));

    let mut value: serde_json::Value = serde_json::from_slice(&fs::read(report).unwrap()).unwrap();
    for (field, invalid) in [
        ("multi_thread", serde_json::json!(false)),
        ("worker_threads", 65.into()),
        ("memory_budget_mib", 127.into()),
        ("cpu_cores", 0.into()),
        ("max_blocking_threads", 129.into()),
        ("sqlite_cache_kib", 1024.into()),
    ] {
        let good = std::mem::replace(&mut value["host_resources"][field], invalid);
        assert!(gateway_listen::parse_health(&serde_json::to_vec(&value).unwrap()).is_err(), "{field}");
        value["host_resources"][field] = good;
    }
}

/// The new health members are bounded and checked by the same parser the gateway uses.
#[tokio::test]
async fn the_new_health_members_are_bounded_by_their_parser() {
    let (lab, _id) = enroll_and_deliver("", 1, event).await;
    let bytes = fs::read(lab.state.join("health.json")).unwrap();
    let good: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    assert!(gateway_listen::parse_health(&bytes).is_ok());
    // GATEWAY-INSTALL.md names this number.
    assert_eq!(gateway_listen::ENROLLED_REFUSAL_CODES.len(), 29);
    for code in gateway_listen::ENROLLED_REFUSAL_CODES {
        assert_eq!(good["enrolled_refused"][*code], 0);
    }
    let bad = |edit: &dyn Fn(&mut serde_json::Value)| {
        let mut value = good.clone();
        edit(&mut value);
        gateway_listen::parse_health(&serde_json::to_vec(&value).unwrap()).is_err()
    };
    assert!(bad(&|v| {
        v["enrolled_refused"].as_object_mut().unwrap().remove("unknown_peer");
    }));
    assert!(bad(&|v| v["enrolled_refused"]["something_else"] = 1.into()));
    assert!(bad(&|v| v["devices_failing"] = 1.into()));
    assert!(bad(&|v| v["devices_failing"] = 65.into()));
    assert!(bad(&|v| v["failing_code"] = "unknown_peer".into()));
    assert!(bad(&|v| {
        v["devices_failing"] = 1.into();
        v["failing_since_age"] = 5.into();
        v["failing_code"] = "Not A Code".into();
    }));
    assert!(bad(&|v| {
        v["devices_failing"] = 1.into();
        v["failing_since_age"] = 5.into();
        v["failing_code"] = "not_listed".into();
    }));
    assert!(bad(&|v| {
        v.as_object_mut().unwrap().remove("peers_restored");
    }));
    let mut ok = good.clone();
    ok["devices_failing"] = 1.into();
    ok["failing_since_age"] = 5.into();
    ok["failing_code"] = "unknown_peer".into();
    assert!(gateway_listen::parse_health(&serde_json::to_vec(&ok).unwrap()).is_ok());
}

/// One pass writes all its lines, syncs once and saves the position once. A process that stops
/// after the lines but before the position finds them at the next start and keeps them when
/// they are exactly the stored rows that follow the position; a damaged one stops the export
/// (`export_conflict`) with nothing skipped, repeated or drained.
#[tokio::test]
async fn lines_past_the_saved_position_are_kept_only_when_they_match_the_store() {
    for damage in [false, true] {
        let lab = Lab::open("health_ms = 1000\n");
        let id = enroll(&lab, &lab.pki.client_pem, &lab.pki.client, "endpoint-a", 1);
        let db_dir = privdir();
        let db = spud_agent::state::open_state(db_dir.path(), 1).unwrap();
        let mut spool = SpoolSink::new(&db, device_of(&lab.pki.client), 1, policy(), Default::default()).unwrap();
        spool.admit(&[event(1), event(2), event(3)]).unwrap();
        let (hooks, faults) = fault_hooks();
        let running = started_with(&lab, hooks).await;
        faults.fail(gateway_listen::FaultOp::Position, 0, 50);
        assert_eq!(deliver(running.local_addr, &lab.pki, &lab.pki.client, &lab.pki.client_key, &spool).await.unwrap(), 1);
        running.maintain().await.unwrap();
        running.finished().await.unwrap();
        assert_eq!(gateway_listen::load_export_position(&lab.state).unwrap().rowid, 0);
        assert_eq!(export_lines(&lab.state).len(), 3);
        let path = lab.state.join("export.jsonl");
        if damage {
            // Same length, so only the content of the middle line is wrong.
            let bytes = fs::read(&path).unwrap();
            let first = bytes.iter().position(|b| *b == b'\n').unwrap() + 1;
            let mut changed = bytes.clone();
            changed[first + 10] = if changed[first + 10] == b'0' { b'1' } else { b'0' };
            fs::write(&path, &changed).unwrap();
        }
        let before = fs::read(&path).unwrap();
        let running = started(&lab).await;
        running.maintain().await.unwrap();
        let health = gateway_listen::load_health(&lab.state).unwrap();
        running.finished().await.unwrap();
        if damage {
            assert_eq!(health.export_error, "export_conflict");
            assert_eq!(gateway_listen::load_export_position(&lab.state).unwrap().rowid, 0);
            assert_eq!(fs::read(&path).unwrap(), before, "a refused file is left as it was");
            assert_eq!(stored(&lab.state).len(), 3, "nothing leaves the store");
        } else {
            assert_eq!(health.export_error, "");
            assert_eq!(gateway_listen::load_export_position(&lab.state).unwrap().rowid, 3);
            assert_eq!(fs::read(&path).unwrap(), before);
            assert_same(&lab.state, &id);
        }
    }
}

/// A new acknowledgement from the consumer is drained by the next pass (within a few
/// seconds), not left for the full-pass timer, even when no batch arrives after it.
#[tokio::test]
async fn a_new_acknowledgement_is_drained_without_waiting_for_a_commit() {
    let (lab, ack) = consumer_lab();
    let text = fs::read_to_string(&lab.config).unwrap().replace("reload_ms = 100\n", "reload_ms = 100\nhealth_ms = 60000\n");
    write_secret(&lab.config, text.as_bytes());
    let running = started(&lab).await;
    let id = enroll_while_running(&lab).await;
    let db_dir = privdir();
    let db = spud_agent::state::open_state(db_dir.path(), 1).unwrap();
    let mut spool = SpoolSink::new(&db, device_of(&lab.pki.client), 1, policy(), Default::default()).unwrap();
    spool.admit(&[event(1), event(2), event(3)]).unwrap();
    assert!(deliver(running.local_addr, &lab.pki, &lab.pki.client, &lab.pki.client_key, &spool).await.unwrap() >= 1);
    health_where(&running, |h| h.records_stored == 3 && h.export_lag == 0).await;
    acknowledge_shared(&ack, &id, 3);
    let health = health_where(&running, |h| h.drained_records == 2).await;
    assert_eq!(health.records_stored, 1, "the newest record always stays");
    running.finished().await.unwrap();
}

/// With every slot taken, a new connection waits briefly for one instead of being dropped: here
/// the only slot is held by a quiet session the gateway ends after half a second.
#[tokio::test]
async fn a_connection_waits_briefly_for_a_free_slot() {
    let lab = Lab::open("max_connections = 1\nidle_ms = 500\n");
    enroll(&lab, &lab.pki.client_pem, &lab.pki.client, "endpoint-a", 1);
    let running = started(&lab).await;
    let addr = running.local_addr;
    let db_dir = privdir();
    let db = spud_agent::state::open_state(db_dir.path(), 1).unwrap();
    let mut spool = SpoolSink::new(&db, device_of(&lab.pki.client), 1, policy(), Default::default()).unwrap();
    let mut quiet = open_tls(&lab.pki, &lab.pki.client, &lab.pki.client_key, ALPN_WIRE, addr).await.unwrap();
    send(&mut quiet, Message::Hello(spool.hello("boot", 1, Default::default()).unwrap())).await;
    assert!(matches!(read_msg(&mut quiet).await, Some(Message::HelloAck(_))));
    spool.admit(&[event(1)]).unwrap();
    // The quiet session holds the slot; this delivery waits for it, then is served.
    let sent = deliver(addr, &lab.pki, &lab.pki.client, &lab.pki.client_key, &spool).await;
    assert_eq!(sent.unwrap(), 1);
    assert!(matches!(read_msg(&mut quiet).await, Some(Message::GoAway(g)) if g.code == "idle"));
    let health = health_where(&running, |h| h.batches_stored == 1).await;
    assert_eq!(health.refused["session_capacity"], 0);
    running.finished().await.unwrap();
}

/// The gateway registry accepts exactly the names of the list it shares with the sensor's
/// request helper. A name added to, removed from or changed in that list changes what an
/// enrollment may carry, so it must be a deliberate edit here too.
#[test]
fn the_shared_source_list_is_exactly_the_thirteen_names_the_registry_accepts() {
    assert_eq!(
        spud_agent::enroll_request::SOURCES,
        &[
            "journal",
            "tail",
            "audit",
            "fim",
            "health",
            "canary",
            "gap",
            "quarantine",
            "policy",
            "inventory",
            "net",
            "pull",
            "blackbox"
        ]
    );
}

#[path = "fixtures/gateway_floors.rs"]
mod floor_command;
