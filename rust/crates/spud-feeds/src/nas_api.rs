//! The storage server's management interface: TLS that is always verified, the WebSocket
//! ([`crate::ws`]), JSON-RPC 2.0, and the two calls the collector makes.
//!
//! **TLS.** TLS 1.3 only, no resumption, no client certificate. Two ways to trust the server, and
//! when both are configured both must hold:
//! - a certificate file used as the only trust anchor for that server, checked by `webpki` with
//!   the configured name or address and the certificate's validity dates;
//! - a SHA-256 of the server's whole certificate (DER), compared in constant time. A pin alone
//!   accepts a self-signed certificate; its validity dates are not checked (the pin names that
//!   exact certificate), but the handshake signature is still verified with its key.
//!
//! There is no way to accept an unverified server.
//!
//! **Time.** Every read and write goes through [`DeadlineStream`], which refuses to wait past the
//! current step's deadline (each step's own limit, and never past the whole poll's deadline).
//!
//! **JSON-RPC.** One request at a time, each with a fresh integer id. An answer must be an object
//! with `jsonrpc` `"2.0"`, that id, and exactly one of `result` and `error`. Messages without an id
//! (the server's notices) are counted and skipped, at most [`MAX_UNSOLICITED`] per request.
//! A well-formed error answer to the request is returned as a code
//! ([`error_code`]: the server's errno name or the JSON-RPC code, never its text) and leaves the
//! connection open; anything else ends the connection with a fixed code. Only `auth.login_ex`, `audit.query` and
//! the read-only calls of [`ReadCall`] (the hourly inventory, [`crate::nas_extra`]) can be sent:
//! the method is a closed set, not a string.

use crate::credential::Credential;
use crate::ws;
use rustls::client::WebPkiServerVerifier;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{CryptoProvider, WebPkiSupportedAlgorithms};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::server::ParsedCertificate;
use rustls::{CertificateError, ClientConfig, ClientConnection, DigitallySignedStruct, RootCertStore, SignatureScheme};
use spud_proto::{Value, canonical, strict};
use std::io::{ErrorKind, Read, Write};
use std::net::{IpAddr, SocketAddr, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

/// The interface's path on the server.
pub const PATH: &str = "/api/current";
/// The fields asked for and accepted in each audit row: nothing else is kept.
pub const FIELDS: [&str; 5] = ["audit_id", "message_timestamp", "event", "success", "service"];
/// Most server notices skipped while waiting for one answer.
pub const MAX_UNSOLICITED: u64 = 10;
/// Largest certificate file.
pub const MAX_CA_FILE_BYTES: u64 = 64 * 1024;
/// Most certificates in a certificate file.
pub const MAX_CA_CERTS: usize = 4;

/// Every refusal code this module returns (with [`ws::CODES`] and the credential's codes).
pub const CODES: &[&str] = &[
    "ca_file_unreadable",
    "ca_file_invalid",
    "tls_setup_failed",
    "tls_pin_mismatch",
    "tls_name_mismatch",
    "tls_certificate_expired",
    "tls_certificate_untrusted",
    "tls_handshake_failed",
    "tls_timeout",
    "tls_connection_closed",
    "connect_timeout",
    "connect_failed",
    "bind_failed",
    "rpc_invalid_json",
    "rpc_invalid_answer",
    "rpc_id_mismatch",
    "rpc_error_answer",
    "rpc_error_eperm",
    "rpc_error_enoent",
    "rpc_error_eacces",
    "rpc_error_einval",
    "rpc_error_eexist",
    "rpc_error_efault",
    "rpc_error_ebusy",
    "rpc_error_eagain",
    "rpc_error_enomem",
    "rpc_error_enosys",
    "rpc_error_enotsup",
    "rpc_error_etimedout",
    "rpc_error_parse_error",
    "rpc_error_invalid_request",
    "rpc_error_method_not_found",
    "rpc_error_invalid_params",
    "rpc_error_internal",
    "rpc_unsolicited_limit",
    "rpc_id_exhausted",
    "auth_failed",
    "query_answer_invalid",
];

#[allow(deprecated)] // rustls 0.23.48 deprecated ring for PQ; ring stays pinned for offline reproducible builds without aws-lc-rs/CMake.
pub fn provider() -> Arc<CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

/// The system's random source (through the TLS library's provider), for WebSocket keys and masks.
pub struct SystemRandom(Arc<CryptoProvider>);

impl SystemRandom {
    pub fn new() -> Self {
        SystemRandom(provider())
    }
}

impl Default for SystemRandom {
    fn default() -> Self {
        Self::new()
    }
}

impl ws::Random for SystemRandom {
    fn fill(&mut self, out: &mut [u8]) -> Result<(), &'static str> {
        self.0.secure_random.fill(out).map_err(|_| "ws_random_failed")
    }
}

/// Read a certificate file: PEM, 1 to [`MAX_CA_CERTS`] certificates, a trusted file (owned by root
/// or this account, not writable by others).
pub fn load_ca_file(path: &Path) -> Result<Vec<CertificateDer<'static>>, &'static str> {
    let (bytes, _) = spud_store::fs::read_trusted_config(path, MAX_CA_FILE_BYTES).map_err(|_| "ca_file_unreadable")?;
    let mut certs = Vec::new();
    for item in CertificateDer::pem_slice_iter(&bytes) {
        let cert = item.map_err(|_| "ca_file_invalid")?;
        ParsedCertificate::try_from(&cert).map_err(|_| "ca_file_invalid")?;
        certs.push(cert);
        if certs.len() > MAX_CA_CERTS {
            return Err("ca_file_invalid");
        }
    }
    if certs.is_empty() {
        return Err("ca_file_invalid");
    }
    Ok(certs)
}

/// Constant-time equality of two pins.
fn same_pin(a: &[u8; 32], b: &[u8; 32]) -> bool {
    a.iter().zip(b.iter()).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

/// Parse a pin: 64 lowercase hex digits.
pub fn parse_pin(s: &str) -> Option<[u8; 32]> {
    if s.len() != 64 || !s.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)) {
        return None;
    }
    let mut out = [0u8; 32];
    for (i, o) in out.iter_mut().enumerate() {
        *o = u8::from_str_radix(s.get(2 * i..2 * i + 2)?, 16).ok()?;
    }
    Some(out)
}

/// The SHA-256 of a certificate, as the pin is written.
pub fn certificate_pin(cert: &[u8]) -> String {
    spud_proto::digest::sha256_hex(cert).as_str().to_owned()
}

#[derive(Debug)]
struct Verifier {
    anchors: Option<Arc<WebPkiServerVerifier>>,
    pin: Option<[u8; 32]>,
    /// Also require the certificate to carry the server name (for a pin without an anchor; with
    /// an anchor the name is always checked).
    check_name: bool,
    algorithms: WebPkiSupportedAlgorithms,
}

impl ServerCertVerifier for Verifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        if self.anchors.is_none() && self.pin.is_none() {
            return Err(rustls::Error::InvalidCertificate(CertificateError::ApplicationVerificationFailure));
        }
        // The anchor first (chain, dates, name), then the pin: both must hold when both are set.
        if let Some(anchors) = &self.anchors {
            anchors.verify_server_cert(end_entity, intermediates, server_name, ocsp_response, now)?;
        } else {
            ParsedCertificate::try_from(end_entity)?;
        }
        if let Some(pin) = &self.pin {
            let got = spud_proto::digest::sha256_hex(end_entity.as_ref()).to_bytes();
            if !same_pin(&got, pin) {
                return Err(rustls::Error::InvalidCertificate(CertificateError::ApplicationVerificationFailure));
            }
        }
        if self.check_name && self.anchors.is_none() {
            rustls::client::verify_server_name(&ParsedCertificate::try_from(end_entity)?, server_name)?;
        }
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        // TLS 1.2 is not offered; kept correct anyway.
        rustls::crypto::verify_tls12_signature(message, cert, dss, &self.algorithms)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        // The server proves it holds the key of the certificate it presented.
        rustls::crypto::verify_tls13_signature(message, cert, dss, &self.algorithms)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.algorithms.supported_schemes()
    }
}

/// A client configuration for one server. At least one of `anchors` and `pin` is required.
pub fn client_config(
    anchors: Option<&[CertificateDer<'static>]>,
    pin: Option<[u8; 32]>,
) -> Result<Arc<ClientConfig>, &'static str> {
    let provider = provider();
    if anchors.is_none() && pin.is_none() {
        return Err("tls_setup_failed");
    }
    let anchors = match anchors {
        None => None,
        Some(certs) => {
            let mut roots = RootCertStore::empty();
            for c in certs {
                roots.add(c.clone()).map_err(|_| "ca_file_invalid")?;
            }
            Some(
                WebPkiServerVerifier::builder_with_provider(Arc::new(roots), Arc::clone(&provider))
                    .build()
                    .map_err(|_| "tls_setup_failed")?,
            )
        }
    };
    let algorithms = provider.signature_verification_algorithms;
    finish_config(provider, Verifier { anchors, pin, check_name: false, algorithms })
}

/// A client configuration that trusts exactly one certificate, named by its SHA-256 `pin`, and
/// only when that certificate also carries `server_name` (checked against the name given to the
/// connection). Its validity dates are not checked: the pin names that exact certificate. Used for
/// the network controller ([`crate::controller`]), whose certificate is self-signed.
pub fn pinned_name_config(pin: [u8; 32]) -> Result<Arc<ClientConfig>, &'static str> {
    let provider = provider();
    let algorithms = provider.signature_verification_algorithms;
    finish_config(provider, Verifier { anchors: None, pin: Some(pin), check_name: true, algorithms })
}

fn finish_config(provider: Arc<CryptoProvider>, verifier: Verifier) -> Result<Arc<ClientConfig>, &'static str> {
    let mut cfg = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|_| "tls_setup_failed")?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(verifier))
        .with_no_client_auth();
    cfg.resumption = rustls::client::Resumption::disabled();
    cfg.enable_early_data = false;
    Ok(Arc::new(cfg))
}

/// A TCP stream that never waits past its deadline.
pub struct DeadlineStream {
    tcp: TcpStream,
    deadline: Instant,
}

impl DeadlineStream {
    pub fn new(tcp: TcpStream, deadline: Instant) -> Self {
        DeadlineStream { tcp, deadline }
    }

    pub fn set_deadline(&mut self, deadline: Instant) {
        self.deadline = deadline;
    }

    fn left(&self) -> std::io::Result<Duration> {
        let left = self.deadline.saturating_duration_since(Instant::now());
        if left < Duration::from_millis(1) {
            return Err(std::io::Error::from(ErrorKind::TimedOut));
        }
        Ok(left)
    }
}

fn timed_out(e: std::io::Error) -> std::io::Error {
    if e.kind() == ErrorKind::WouldBlock { std::io::Error::from(ErrorKind::TimedOut) } else { e }
}

impl Read for DeadlineStream {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let left = self.left()?;
        self.tcp.set_read_timeout(Some(left))?;
        self.tcp.read(buf).map_err(timed_out)
    }
}

impl Write for DeadlineStream {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        let left = self.left()?;
        self.tcp.set_write_timeout(Some(left))?;
        self.tcp.write(buf).map_err(timed_out)
    }
    fn flush(&mut self) -> std::io::Result<()> {
        self.tcp.flush()
    }
}

type Tls = rustls::StreamOwned<ClientConnection, DeadlineStream>;

/// Connect, optionally from a chosen local address, within `timeout`.
pub fn connect_tcp(addr: SocketAddr, bind: Option<IpAddr>, timeout: Duration) -> Result<TcpStream, &'static str> {
    let rt = tokio::runtime::Builder::new_current_thread().enable_io().enable_time().build().map_err(|_| "connect_failed")?;
    let tcp = rt.block_on(async move {
        let socket = if addr.is_ipv4() { tokio::net::TcpSocket::new_v4() } else { tokio::net::TcpSocket::new_v6() }
            .map_err(|_| "connect_failed")?;
        if let Some(local) = bind {
            socket.bind(SocketAddr::new(local, 0)).map_err(|_| "bind_failed")?;
        }
        let stream = match tokio::time::timeout(timeout, socket.connect(addr)).await {
            Err(_) => return Err("connect_timeout"),
            Ok(Err(_)) => return Err("connect_failed"),
            Ok(Ok(s)) => s,
        };
        stream.into_std().map_err(|_| "connect_failed")
    })?;
    tcp.set_nonblocking(false).map_err(|_| "connect_failed")?;
    tcp.set_nodelay(true).map_err(|_| "connect_failed")?;
    Ok(tcp)
}

pub(crate) fn tls_code(e: &std::io::Error) -> &'static str {
    if let Some(err) = e.get_ref().and_then(|inner| inner.downcast_ref::<rustls::Error>()) {
        return match err {
            rustls::Error::InvalidCertificate(c) => match c {
                CertificateError::ApplicationVerificationFailure => "tls_pin_mismatch",
                CertificateError::NotValidForName | CertificateError::NotValidForNameContext { .. } => "tls_name_mismatch",
                CertificateError::Expired
                | CertificateError::ExpiredContext { .. }
                | CertificateError::NotValidYet
                | CertificateError::NotValidYetContext { .. } => "tls_certificate_expired",
                _ => "tls_certificate_untrusted",
            },
            _ => "tls_handshake_failed",
        };
    }
    match e.kind() {
        ErrorKind::TimedOut | ErrorKind::WouldBlock => "tls_timeout",
        ErrorKind::UnexpectedEof | ErrorKind::ConnectionReset | ErrorKind::ConnectionAborted | ErrorKind::BrokenPipe => {
            "tls_connection_closed"
        }
        _ => "tls_handshake_failed",
    }
}

/// Where and how to reach one server.
#[derive(Clone)]
pub struct Target {
    pub name: String,
    pub addr: SocketAddr,
    pub bind: Option<IpAddr>,
    pub server_name: ServerName<'static>,
    /// The `Host` header value.
    pub host: String,
    pub tls: Arc<ClientConfig>,
    pub credential: PathBuf,
}

/// The methods that can be sent. Nothing else can be.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Method {
    LoginEx,
    AuditQuery,
    Read(ReadCall),
}

impl Method {
    fn name(self) -> &'static str {
        match self {
            Method::LoginEx => "auth.login_ex",
            Method::AuditQuery => "audit.query",
            Method::Read(r) => r.method(),
        }
    }
}

/// The read-only calls of the hourly inventory ([`crate::nas_extra`]). Each is a query or a
/// status read; none changes anything on the server. Nothing else can be named.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum ReadCall {
    /// `pool.query`: name, state, health, size and free space of each pool.
    Pools,
    /// `alert.list`: the current alerts (class, level, dismissed; no text is kept).
    Alerts,
    /// `pool.snapshot.query`, one page: snapshot names, holds and creation times.
    Snapshots { offset: usize },
    /// `pool.snapshottask.query`: the periodic snapshot tasks.
    SnapshotTasks,
    /// `iscsi.global.sessions`: the connected iSCSI initiators.
    IscsiSessions,
    /// `smb.status` with `SESSIONS`: the connected SMB clients.
    SmbSessions,
}

/// Snapshots asked for per page (the WebSocket message limit is 64 KiB).
pub const SNAPSHOT_PAGE: usize = 64;
/// Most rows asked for by any other inventory call.
pub const READ_LIMIT: usize = 256;

impl ReadCall {
    pub fn method(self) -> &'static str {
        match self {
            ReadCall::Pools => "pool.query",
            ReadCall::Alerts => "alert.list",
            ReadCall::Snapshots { .. } => "pool.snapshot.query",
            ReadCall::SnapshotTasks => "pool.snapshottask.query",
            ReadCall::IscsiSessions => "iscsi.global.sessions",
            ReadCall::SmbSessions => "smb.status",
        }
    }

    /// The call's parameters: fixed filters (none) and options (fields asked for, a limit).
    pub fn params(self) -> Value {
        let strs = |v: &[&str]| Value::Array(v.iter().map(|s| Value::from(*s)).collect());
        let options = |select: &[&str], offset: usize, limit: usize| {
            let mut o = spud_proto::Map::new();
            o.insert("select".into(), strs(select));
            if offset > 0 {
                o.insert("offset".into(), Value::from(offset as i64));
            }
            o.insert("limit".into(), Value::from(limit as i64));
            Value::Object(o)
        };
        let empty = Value::Array(Vec::new());
        match self {
            ReadCall::Pools => {
                Value::Array(vec![empty, options(&["name", "status", "healthy", "size", "free"], 0, READ_LIMIT)])
            }
            ReadCall::Alerts => Value::Array(Vec::new()),
            ReadCall::Snapshots { offset } => {
                // `select` keeps whole top-level keys only (a dotted name matches nothing), so
                // `properties` is selected and `extra.properties` fetches only `creation` into it.
                let mut o = match options(&["name", "holds", "properties"], offset, SNAPSHOT_PAGE) {
                    Value::Object(o) => o,
                    _ => spud_proto::Map::new(),
                };
                o.insert("order_by".into(), strs(&["name"]));
                let mut extra = spud_proto::Map::new();
                extra.insert("holds".into(), Value::Bool(true));
                extra.insert("properties".into(), strs(&["creation"]));
                o.insert("extra".into(), Value::Object(extra));
                Value::Array(vec![empty, Value::Object(o)])
            }
            ReadCall::SnapshotTasks => Value::Array(vec![
                empty,
                options(
                    &["id", "dataset", "recursive", "enabled", "lifetime_value", "lifetime_unit", "schedule"],
                    0,
                    READ_LIMIT,
                ),
            ]),
            ReadCall::IscsiSessions => {
                Value::Array(vec![empty, options(&["initiator", "initiator_addr", "target"], 0, READ_LIMIT)])
            }
            ReadCall::SmbSessions => Value::Array(vec![
                "SESSIONS".into(),
                empty,
                options(&["username", "remote_machine", "session_dialect"], 0, READ_LIMIT),
            ]),
        }
    }
}

/// The fields asked for in each `MIDDLEWARE` audit row ([`crate::nas_extra`]): no call
/// parameters and no description, only the method's name and whether it was authorised. Values
/// inside `event_data` must be asked for with a label (TrueNAS 25.10 refuses a bare JSON path in
/// `select`), and only paths named in the server's audit schema pass its check: the credential
/// type (stored as `event_data.credentials.credentials`) is not one, and asking for
/// `event_data.credentials` would bring the credential's data (account, login id, key name) with
/// it, so it is not asked for.
pub const MIDDLEWARE_SELECT: [(&str, Option<&str>); 9] = [
    ("audit_id", None),
    ("message_timestamp", None),
    ("event", None),
    ("success", None),
    ("service", None),
    ("address", None),
    ("username", None),
    ("event_data.method", Some("method")),
    ("event_data.authorized", Some("authorized")),
];

/// The `select` value of [`MIDDLEWARE_SELECT`]: a name, or `[path, label]`.
pub fn middleware_select() -> Value {
    Value::Array(
        MIDDLEWARE_SELECT
            .iter()
            .map(|(f, label)| match label {
                None => Value::from(*f),
                Some(l) => Value::Array(vec![Value::from(*f), Value::from(*l)]),
            })
            .collect(),
    )
}
/// The `MIDDLEWARE` events asked for.
pub const MIDDLEWARE_EVENTS: [&str; 2] = ["AUTHENTICATION", "METHOD_CALL"];

/// The server's errno names kept as codes, and their codes.
const ERRNAMES: [(&str, &str); 13] = [
    ("EPERM", "rpc_error_eperm"),
    ("ENOENT", "rpc_error_enoent"),
    ("EACCES", "rpc_error_eacces"),
    ("EINVAL", "rpc_error_einval"),
    ("EEXIST", "rpc_error_eexist"),
    ("EFAULT", "rpc_error_efault"),
    ("EBUSY", "rpc_error_ebusy"),
    ("EAGAIN", "rpc_error_eagain"),
    ("ENOMEM", "rpc_error_enomem"),
    ("ENOSYS", "rpc_error_enosys"),
    ("ENOTSUP", "rpc_error_enotsup"),
    ("EOPNOTSUPP", "rpc_error_enotsup"),
    ("ETIMEDOUT", "rpc_error_etimedout"),
];

/// The code of a JSON-RPC error answer: the server's errno name (`error.data.errname`, as
/// TrueNAS sends it) when it is one of [`ERRNAMES`], else the JSON-RPC 2.0 code's meaning, else
/// `rpc_error_answer`. The message, reason and trace are never read.
pub fn error_code(error: &Value) -> &'static str {
    let name = error.get("data").and_then(|d| d.get("errname")).and_then(Value::as_str);
    if let Some((_, code)) = name.and_then(|n| ERRNAMES.iter().find(|(e, _)| *e == n)) {
        return code;
    }
    match error.get("code").and_then(Value::as_i64) {
        Some(-32700) => "rpc_error_parse_error",
        Some(-32600) => "rpc_error_invalid_request",
        Some(-32601) => "rpc_error_method_not_found",
        Some(-32602) => "rpc_error_invalid_params",
        Some(-32603) => "rpc_error_internal",
        _ => "rpc_error_answer",
    }
}

/// The parameters of `audit.query` for the `MIDDLEWARE` service and `[start, end)`.
pub fn middleware_params(start: i64, end: i64, limit: usize) -> Value {
    let filter = |field: &str, op: &str, v: Value| Value::Array(vec![field.into(), op.into(), v]);
    let mut options = spud_proto::Map::new();
    options.insert("select".into(), middleware_select());
    options.insert("limit".into(), Value::from(limit as i64));
    options.insert("order_by".into(), Value::Array(vec!["message_timestamp".into(), "audit_id".into()]));
    let mut p = spud_proto::Map::new();
    p.insert("services".into(), Value::Array(vec!["MIDDLEWARE".into()]));
    p.insert(
        "query-filters".into(),
        Value::Array(vec![
            filter("message_timestamp", ">=", Value::from(start)),
            filter("message_timestamp", "<", Value::from(end)),
            filter("event", "in", Value::Array(MIDDLEWARE_EVENTS.iter().map(|e| Value::from(*e)).collect())),
        ]),
    );
    p.insert("query-options".into(), Value::Object(options));
    Value::Array(vec![Value::Object(p)])
}

/// One authenticated connection.
pub struct Session {
    ws: ws::Conn<Tls>,
    next_id: i64,
    step: Duration,
    poll_deadline: Instant,
    /// Server notices skipped over the connection's life.
    pub unsolicited: u64,
    /// The server's clock minus ours, in seconds, from the `Date` of the WebSocket opening
    /// answer (`None` when the answer had none). Seconds only; a second either way is noise.
    pub server_skew: Option<i64>,
}

impl Session {
    fn arm(&mut self) {
        let deadline = (Instant::now() + self.step).min(self.poll_deadline);
        self.ws.get_mut().sock.set_deadline(deadline);
    }

    /// Send one request (its bytes are overwritten afterwards) and wait for its answer.
    fn call_raw(&mut self, mut request: Vec<u8>, id: i64) -> Result<Value, &'static str> {
        self.arm();
        let sent = self.ws.send_text(&request);
        request.fill(0);
        std::hint::black_box(&request);
        sent?;
        let mut unsolicited = 0u64;
        loop {
            let text = self.ws.recv_text()?;
            let reply = match strict::parse(text.as_bytes(), &strict::Limits::with_max_bytes(ws::MAX_MESSAGE_BYTES)) {
                Ok(v) => v,
                Err(_) => return Err(self.fail("rpc_invalid_json")),
            };
            let Some(m) = reply.as_object() else { return Err(self.fail("rpc_invalid_answer")) };
            if m.get("jsonrpc").and_then(Value::as_str) != Some("2.0") {
                return Err(self.fail("rpc_invalid_answer"));
            }
            let Some(got) = m.get("id") else {
                unsolicited += 1;
                self.unsolicited += 1;
                if unsolicited > MAX_UNSOLICITED {
                    return Err(self.fail("rpc_unsolicited_limit"));
                }
                continue;
            };
            if spud_ingest::py::int_in(Some(got), id, id).is_none() {
                return Err(self.fail("rpc_id_mismatch"));
            }
            match (m.get("result"), m.get("error")) {
                (Some(r), None) => return Ok(r.clone()),
                // A well-formed error answer to this request: the connection is still in step,
                // so it stays open for the next call. Only a code is kept, never the text.
                (None, Some(e)) => return Err(error_code(e)),
                _ => return Err(self.fail("rpc_invalid_answer")),
            }
        }
    }

    fn fail(&mut self, code: &'static str) -> &'static str {
        self.ws.close();
        code
    }

    fn take_id(&mut self) -> Result<i64, &'static str> {
        let id = self.next_id;
        if id > i64::from(i32::MAX) {
            return Err(self.fail("rpc_id_exhausted"));
        }
        self.next_id += 1;
        Ok(id)
    }

    fn call(&mut self, method: Method, params: Value) -> Result<Value, &'static str> {
        let id = self.take_id()?;
        let mut m = spud_proto::Map::new();
        m.insert("jsonrpc".into(), "2.0".into());
        m.insert("id".into(), Value::from(id));
        m.insert("method".into(), method.name().into());
        m.insert("params".into(), params);
        self.call_raw(canonical::to_vec(&Value::Object(m)), id)
    }

    /// `auth.login_ex` with the key (the older collector's exact request and success test).
    pub fn login(&mut self, credential: &Credential) -> Result<(), &'static str> {
        let id = self.take_id()?;
        let mut request = Vec::with_capacity(256 + credential.api_key.expose().len());
        request.extend_from_slice(b"{\"id\":");
        request.extend_from_slice(id.to_string().as_bytes());
        request.extend_from_slice(b",\"jsonrpc\":\"2.0\",\"method\":\"");
        request.extend_from_slice(Method::LoginEx.name().as_bytes());
        request.extend_from_slice(b"\",\"params\":[{\"api_key\":\"");
        // The key is printable ASCII (checked when read): only `"` and `\` need escaping.
        for b in credential.api_key.expose() {
            if *b == b'"' || *b == b'\\' {
                request.push(b'\\');
            }
            request.push(*b);
        }
        request.extend_from_slice(b"\",\"login_options\":{\"user_info\":false},\"mechanism\":\"API_KEY_PLAIN\",\"username\":");
        canonical::write_string(&credential.username, &mut request);
        request.extend_from_slice(b"}]}");
        let result = match self.call_raw(request, id) {
            Ok(r) => r,
            Err(code) if code.starts_with("rpc_error_") => return Err(self.fail("auth_failed")),
            Err(code) => return Err(code),
        };
        let ok = result.as_object().is_some_and(|r| {
            r.get("response_type").and_then(Value::as_str) == Some("SUCCESS")
                && matches!(r.get("user_info"), Some(Value::Null))
                && matches!(r.get("authenticator").and_then(Value::as_str), Some("LEVEL_1" | "LEVEL_2"))
        });
        if !ok {
            return Err(self.fail("auth_failed"));
        }
        Ok(())
    }

    /// `audit.query` for one service and window `[start, end)`, at most `limit` rows, in time order.
    /// Rows are returned unchecked except for the count; the collector checks each one.
    pub fn query(&mut self, service: &str, start: i64, end: i64, limit: usize) -> Result<Vec<Value>, &'static str> {
        let filter = |op: &str, t: i64| Value::Array(vec!["message_timestamp".into(), op.into(), Value::from(t)]);
        let mut options = spud_proto::Map::new();
        options.insert("select".into(), Value::Array(FIELDS.iter().map(|f| Value::from(*f)).collect()));
        options.insert("limit".into(), Value::from(limit as i64));
        options.insert("order_by".into(), Value::Array(vec!["message_timestamp".into(), "audit_id".into()]));
        let mut p = spud_proto::Map::new();
        p.insert("services".into(), Value::Array(vec![service.into()]));
        p.insert("query-filters".into(), Value::Array(vec![filter(">=", start), filter("<", end)]));
        p.insert("query-options".into(), Value::Object(options));
        let result = self.call(Method::AuditQuery, Value::Array(vec![Value::Object(p)]))?;
        match result {
            Value::Array(rows) if rows.len() <= limit => Ok(rows),
            _ => Err(self.fail("query_answer_invalid")),
        }
    }

    /// One read-only inventory call. The answer is returned unchecked; [`crate::nas_extra`]
    /// checks it.
    pub fn read(&mut self, call: ReadCall) -> Result<Value, &'static str> {
        self.call(Method::Read(call), call.params())
    }

    /// `audit.query` of the `MIDDLEWARE` service for `[start, end)`: only the two events of
    /// [`MIDDLEWARE_EVENTS`] and the fields of [`MIDDLEWARE_SELECT`], at most `limit` rows, in
    /// time order. Rows are returned unchecked except for the count.
    pub fn query_middleware(&mut self, start: i64, end: i64, limit: usize) -> Result<Vec<Value>, &'static str> {
        let result = self.call(Method::AuditQuery, middleware_params(start, end, limit))?;
        match result {
            Value::Array(rows) if rows.len() <= limit => Ok(rows),
            _ => Err(self.fail("query_answer_invalid")),
        }
    }

    /// A context `audit.query` ([`crate::audit_context::params`]), at most `limit` rows,
    /// returned unchecked except for the count. A refused field set is a well-formed error
    /// answer (`rpc_error_*`) and keeps the connection open.
    pub fn query_context(&mut self, params: Value, limit: usize) -> Result<Vec<Value>, &'static str> {
        let result = self.call(Method::AuditQuery, params)?;
        match result {
            Value::Array(rows) if rows.len() <= limit => Ok(rows),
            _ => Err(self.fail("query_answer_invalid")),
        }
    }

    pub fn close(&mut self) {
        self.ws.close();
    }

    /// Whether the connection has ended: nothing more can be asked on it.
    pub fn is_closed(&self) -> bool {
        self.ws.is_closed()
    }
}

/// Read the credential, connect, verify, open the WebSocket and log in. Returns the session and
/// the credential's whole days left. The credential is dropped (and overwritten) before returning.
pub fn open(target: &Target, now: i64, step: Duration, poll_deadline: Instant) -> Result<(Session, i64), &'static str> {
    let began = Instant::now();
    let credential = crate::credential::load(&target.credential, &target.name, now)?;
    let days = credential.days_left(now);
    let first = (Instant::now() + step).min(poll_deadline);
    let tcp = connect_tcp(target.addr, target.bind, first.saturating_duration_since(Instant::now()))?;
    let conn = ClientConnection::new(Arc::clone(&target.tls), target.server_name.clone()).map_err(|_| "tls_setup_failed")?;
    let mut tls = rustls::StreamOwned::new(conn, DeadlineStream::new(tcp, first));
    while tls.conn.is_handshaking() {
        tls.conn.complete_io(&mut tls.sock).map_err(|e| tls_code(&e))?;
    }
    let mut random = SystemRandom::new();
    let key = ws::new_key(&mut random)?;
    tls.sock.set_deadline((Instant::now() + step).min(poll_deadline));
    let date = ws::handshake_dated(&mut tls, &target.host, PATH, &key)?;
    let local = now.saturating_add(i64::try_from(began.elapsed().as_secs()).unwrap_or(0));
    let server_skew = date.map(|d| d.saturating_sub(local));
    let mut session = Session {
        ws: ws::Conn::new(tls, Box::new(random)),
        next_id: 1,
        step,
        poll_deadline,
        unsolicited: 0,
        server_skew,
    };
    session.login(&credential)?;
    drop(credential);
    Ok((session, days))
}

/// The `Host` header for an address or name and port.
pub fn host_header(name: &str, port: u16) -> String {
    let host = match name.parse::<IpAddr>() {
        Ok(IpAddr::V6(v6)) => format!("[{v6}]"),
        _ => name.to_owned(),
    };
    if port == 443 { host } else { format!("{host}:{port}") }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pins_parse_and_compare() {
        let p = "ab".repeat(32);
        assert_eq!(parse_pin(&p), Some([0xab; 32]));
        assert_eq!(parse_pin(&"AB".repeat(32)), None);
        assert_eq!(parse_pin(&"ab".repeat(31)), None);
        assert!(same_pin(&[1; 32], &[1; 32]) && !same_pin(&[1; 32], &[2; 32]));
        assert_eq!(certificate_pin(b"abc"), "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
    }

    #[test]
    fn host_headers() {
        assert_eq!(host_header("192.0.2.20", 443), "192.0.2.20");
        assert_eq!(host_header("2001:db8::20", 443), "[2001:db8::20]");
        assert_eq!(host_header("store-a.example.test", 8443), "store-a.example.test:8443");
    }

    fn text(v: &Value) -> String {
        String::from_utf8(canonical::to_vec(v)).unwrap()
    }

    #[test]
    fn the_two_corrected_requests_have_the_shapes_truenas_25_10_accepts() {
        assert_eq!(
            text(&middleware_params(1000, 1060, 200)),
            r#"[{"query-filters":[["message_timestamp",">=",1000],["message_timestamp","<",1060],["event","in",["AUTHENTICATION","METHOD_CALL"]]],"query-options":{"limit":200,"order_by":["message_timestamp","audit_id"],"select":["audit_id","message_timestamp","event","success","service","address","username",["event_data.method","method"],["event_data.authorized","authorized"]]},"services":["MIDDLEWARE"]}]"#
        );
        assert_eq!(
            text(&ReadCall::Snapshots { offset: 64 }.params()),
            r#"[[],{"extra":{"holds":true,"properties":["creation"]},"limit":64,"offset":64,"order_by":["name"],"select":["name","holds","properties"]}]"#
        );
    }

    #[test]
    fn error_answers_keep_a_code_and_never_the_text() {
        let e = |s: &str| strict::parse(s.as_bytes(), &strict::Limits::with_max_bytes(4096)).unwrap();
        let validation = e(r#"{"code":-32602,"message":"Invalid params","data":{"error":22,"errname":"EINVAL","reason":"[EINVAL] audit.query.query-options.select.9: column does not exist","trace":null,"extra":[]}}"#);
        assert_eq!(error_code(&validation), "rpc_error_einval");
        let denied = e(r#"{"code":-32001,"message":"Method call error","data":{"error":1,"errname":"EPERM","reason":"Not authorized"}}"#);
        assert_eq!(error_code(&denied), "rpc_error_eperm");
        assert_eq!(error_code(&e(r#"{"code":-32601,"message":"Method not found"}"#)), "rpc_error_method_not_found");
        assert_eq!(error_code(&e(r#"{"code":-32001,"data":{"errname":"ESOMETHINGNEW"}}"#)), "rpc_error_answer");
        assert_eq!(error_code(&e("{}")), "rpc_error_answer");
        for (_, code) in ERRNAMES {
            assert!(CODES.contains(&code));
        }
    }

    #[test]
    fn no_trust_means_no_configuration() {
        assert_eq!(client_config(None, None).err(), Some("tls_setup_failed"));
    }
}
