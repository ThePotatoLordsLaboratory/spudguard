//! Thin, bounded HTTP(S) transport for network-host quarantine drivers (Wave 35F).
//!
//! The planners in `spud-execd::quarantine_host` describe one request per action; the manager's
//! quarantine engine hands each one here. This module adds no policy of its own beyond the
//! transport rules every network host gets:
//!
//! - **where**: `https://…`, or plain `http://` only to `127.0.0.1` / `[::1]`; never a URL with
//!   embedded credentials; the request path is joined to the base without `..`, `//`, `\`, `%`
//!   or controls, and the joined URL must keep the base's scheme, host, port and path prefix;
//! - **who**: a certificate is checked against the system's roots, or, when a pin is given, the
//!   server's leaf certificate must hash (SHA-256 over its DER) to exactly that pin. A pin lets a
//!   self-signed local controller (UniFi, Proxmox VE, OPNsense…) be reached *without* turning
//!   verification off: the server still proves it holds the pinned certificate's key;
//! - **how long and how much**: a total timeout of `timeout_secs.clamp(2, 30)`, no redirect, no
//!   proxy, and an answer read only up to [`MAX_NETWORK_HOST_REPLY_BYTES`];
//! - **secrets**: authentication material lives in [`Zeroizing`] buffers, is marked sensitive
//!   in headers, and never appears in an error or in `Debug` output.
//!
//! A webhook request is signed exactly like `spud_execd::quarantine_host::sign_webhook_body`:
//! `HMAC-SHA256(secret, "<timestamp>.<body>")`, sent as `x-spudguard-timestamp` and
//! `x-spudguard-signature-256: sha256=<hex>`.

use base64::Engine;
use base64::prelude::BASE64_STANDARD;
use hmac::{Hmac, Mac};
use reqwest::header::{HeaderName, HeaderValue};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::WebPkiSupportedAlgorithms;
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::server::ParsedCertificate;
use rustls::{CertificateError, DigitallySignedStruct, SignatureScheme};
use sha2::{Digest, Sha256};
use std::fmt;
use std::sync::Arc;
use std::time::Duration;
use zeroize::Zeroizing;

/// Most bytes of a network host's answer that are read.
pub const MAX_NETWORK_HOST_REPLY_BYTES: usize = 64 * 1024;
/// Default total timeout of one request, in seconds.
pub const DEFAULT_NETWORK_HOST_TIMEOUT_SECS: u64 = 15;
/// Shortest and longest total timeout, in seconds.
const MIN_TIMEOUT_SECS: u64 = 2;
const MAX_TIMEOUT_SECS: u64 = 30;
/// Longest base URL and path accepted.
const MAX_URL_LEN: usize = 512;
/// Largest request body sent.
const MAX_REQUEST_BODY_BYTES: usize = 64 * 1024;
/// Header name of the webhook timestamp.
pub const HMAC_TIMESTAMP_HEADER: &str = "x-spudguard-timestamp";
/// Header name of the webhook signature.
pub const HMAC_SIGNATURE_HEADER: &str = "x-spudguard-signature-256";
/// Where the system's certificate authorities are looked for, in order.
const SYSTEM_ROOTS: [&str; 3] =
    ["/etc/ssl/certs/ca-certificates.crt", "/etc/pki/tls/certs/ca-bundle.crt", "/etc/ssl/cert.pem"];
const MAX_ROOTS_BYTES: u64 = 4 * 1024 * 1024;
/// Header names an API-key header may never take.
const RESERVED_HEADERS: [&str; 9] = [
    "host",
    "content-length",
    "content-type",
    "transfer-encoding",
    "connection",
    "upgrade",
    "te",
    HMAC_TIMESTAMP_HEADER,
    HMAC_SIGNATURE_HEADER,
];

/// How one request authenticates. Every secret is wiped when dropped and never printed.
#[derive(Clone)]
pub enum NetworkHttpAuth {
    /// No authentication (a loopback test host, or an endpoint that needs none).
    None,
    /// `Authorization: Bearer <token>`.
    Bearer(Zeroizing<String>),
    /// An API key in a named header (UniFi `X-API-KEY`, pfSense `X-API-Key`).
    ApiKeyHeader {
        /// The header's name.
        header: String,
        /// The key.
        value: Zeroizing<String>,
    },
    /// `Authorization: Basic base64(user:pass)` (OPNsense key/secret, MikroTik, OpenWrt login).
    Basic {
        /// `user:pass`, exactly one `:` separating a non-empty user from the password.
        user_and_pass: Zeroizing<String>,
    },
    /// `Authorization: PVEAPIToken=<user@realm!tokenid=uuid>`.
    ProxmoxToken(Zeroizing<String>),
    /// The body signed with HMAC-SHA256 over `"<timestamp>.<body>"`.
    HmacSha256 {
        /// The shared secret.
        secret: Zeroizing<Vec<u8>>,
        /// Unix seconds sent in `x-spudguard-timestamp` and signed.
        timestamp: i64,
    },
}

impl fmt::Debug for NetworkHttpAuth {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            NetworkHttpAuth::None => f.write_str("None"),
            NetworkHttpAuth::Bearer(_) => f.write_str("Bearer([redacted])"),
            NetworkHttpAuth::ApiKeyHeader { header, .. } => write!(f, "ApiKeyHeader {{ header: {header:?}, value: [redacted] }}"),
            NetworkHttpAuth::Basic { .. } => f.write_str("Basic([redacted])"),
            NetworkHttpAuth::ProxmoxToken(_) => f.write_str("ProxmoxToken([redacted])"),
            NetworkHttpAuth::HmacSha256 { timestamp, .. } => {
                write!(f, "HmacSha256 {{ secret: [redacted], timestamp: {timestamp} }}")
            }
        }
    }
}

/// One request to a network host. Its `Debug` shows neither the body nor the authentication.
#[derive(Clone)]
pub struct NetworkHttpRequest {
    /// `GET`, `POST`, `PUT`, `PATCH` or `DELETE`.
    pub method: String,
    /// `https://host[:port][/prefix]` or loopback `http://127.0.0.1[:port][/prefix]`.
    pub base_url: String,
    /// The path (and optional query) below the base, starting with `/`.
    pub path: String,
    /// `Content-Type` of the body.
    pub content_type: Option<String>,
    /// The body.
    pub body: Option<String>,
    /// How to authenticate.
    pub auth: NetworkHttpAuth,
    /// Total timeout, clamped to `2..=30` seconds.
    pub timeout_secs: u64,
    /// Lowercase hex SHA-256 of the server's leaf certificate (DER), for a self-signed host.
    pub tls_pin_sha256: Option<String>,
}

/// A network host's answer. Its `Debug` shows the status and only the body's length.
#[derive(Clone, PartialEq, Eq)]
pub struct NetworkHttpResponse {
    /// HTTP status.
    pub status: u16,
    /// The body, at most [`MAX_NETWORK_HOST_REPLY_BYTES`], invalid UTF-8 replaced.
    pub body: String,
}

/// How a body is shown in `Debug`: its length only, never a byte of it.
struct RedactedBody(Option<usize>);

impl fmt::Debug for RedactedBody {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.0 {
            Some(n) => write!(f, "<redacted {n} bytes>"),
            None => f.write_str("None"),
        }
    }
}

impl fmt::Debug for NetworkHttpRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NetworkHttpRequest")
            .field("method", &self.method)
            .field("base_url", &self.base_url)
            .field("path", &self.path)
            .field("content_type", &self.content_type)
            .field("body", &RedactedBody(self.body.as_ref().map(String::len)))
            .field("auth", &self.auth)
            .field("timeout_secs", &self.timeout_secs)
            .field("tls_pin_sha256", &self.tls_pin_sha256)
            .finish()
    }
}

impl fmt::Debug for NetworkHttpResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NetworkHttpResponse")
            .field("status", &self.status)
            .field("body", &RedactedBody(Some(self.body.len())))
            .finish()
    }
}

impl NetworkHttpResponse {
    /// Whether the status is 2xx.
    pub fn is_success(&self) -> bool {
        (200..300).contains(&self.status)
    }
}

/// HMAC-SHA256 webhook signature, `sha256=<hex>`, over `"<timestamp>.<body>"`. Identical to
/// `spud_execd::quarantine_host::sign_webhook_body`.
pub fn sign_network_host_body(secret: &[u8], timestamp: i64, body: &[u8]) -> String {
    let Ok(mut mac) = <Hmac<Sha256> as Mac>::new_from_slice(secret) else {
        return String::new();
    };
    mac.update(timestamp.to_string().as_bytes());
    mac.update(b".");
    mac.update(body);
    format!("sha256={}", hex::encode(mac.finalize().into_bytes()))
}

/// Whether `s` is 64 lowercase hex digits.
pub fn is_sha256_pin(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn parse_pin(s: &str) -> Option<[u8; 32]> {
    if !is_sha256_pin(s) {
        return None;
    }
    let bytes = hex::decode(s).ok()?;
    <[u8; 32]>::try_from(bytes.as_slice()).ok()
}

/// Check a base URL: HTTPS, or plain HTTP to loopback only; no credentials, query or fragment.
pub fn check_network_host_base_url(base_url: &str) -> Result<reqwest::Url, String> {
    if base_url.is_empty() || base_url.len() > MAX_URL_LEN {
        return Err("base_url_invalid".to_owned());
    }
    if base_url.chars().any(|c| c.is_control() || c.is_whitespace() || c == '\\') {
        return Err("base_url_invalid".to_owned());
    }
    let url = reqwest::Url::parse(base_url).map_err(|_| "base_url_invalid".to_owned())?;
    if !url.username().is_empty() || url.password().is_some() {
        return Err("base_url_embedded_credentials".to_owned());
    }
    if url.query().is_some() || url.fragment().is_some() {
        return Err("base_url_invalid".to_owned());
    }
    let host = url.host_str().ok_or_else(|| "base_url_invalid".to_owned())?;
    match url.scheme() {
        "https" => Ok(url),
        "http" if host == "127.0.0.1" || host == "[::1]" => Ok(url),
        "http" => Err("plaintext_http_not_loopback".to_owned()),
        _ => Err("base_url_scheme_invalid".to_owned()),
    }
}

/// Join `path` below `base` with no traversal; the result keeps the base's origin and prefix.
fn join_url(base: &reqwest::Url, path: &str) -> Result<reqwest::Url, String> {
    let bad = || "request_path_invalid".to_owned();
    if !path.starts_with('/') || path.len() > MAX_URL_LEN {
        return Err(bad());
    }
    if path.chars().any(|c| c.is_control() || c.is_whitespace() || matches!(c, '\\' | '%' | '#')) {
        return Err(bad());
    }
    let (only_path, query) = match path.split_once('?') {
        Some((p, q)) => (p, Some(q)),
        None => (path, None),
    };
    if only_path.contains("//") {
        return Err(bad());
    }
    if only_path.split('/').any(|seg| seg == ".." || seg == ".") {
        return Err(bad());
    }
    if query.is_some_and(|q| q.contains('?')) {
        return Err(bad());
    }
    let prefix = base.path().trim_end_matches('/');
    let joined_path = if only_path == "/" && !prefix.is_empty() { prefix.to_owned() } else { format!("{prefix}{only_path}") };
    let mut url = base.clone();
    url.set_path(&joined_path);
    url.set_query(query);
    let same_origin = url.scheme() == base.scheme()
        && url.host_str() == base.host_str()
        && url.port_or_known_default() == base.port_or_known_default();
    if !same_origin || !url.path().starts_with(prefix) {
        return Err(bad());
    }
    Ok(url)
}

/// Accepts exactly one leaf certificate: the one whose DER hashes to the pin. The handshake
/// signature is still checked against that certificate's key, so the server must hold it.
#[derive(Debug)]
struct PinnedLeafVerifier {
    pin: [u8; 32],
    algorithms: WebPkiSupportedAlgorithms,
}

fn same_pin(a: &[u8; 32], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b.iter()).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

impl ServerCertVerifier for PinnedLeafVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        ParsedCertificate::try_from(end_entity)?;
        let got = Sha256::digest(end_entity.as_ref());
        if !same_pin(&self.pin, got.as_slice()) {
            return Err(rustls::Error::InvalidCertificate(CertificateError::ApplicationVerificationFailure));
        }
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(message, cert, dss, &self.algorithms)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(message, cert, dss, &self.algorithms)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.algorithms.supported_schemes()
    }
}

fn system_roots() -> rustls::RootCertStore {
    use rustls::pki_types::pem::PemObject;
    for path in SYSTEM_ROOTS {
        let Ok(real) = std::fs::canonicalize(path) else { continue };
        let Ok((bytes, _)) = spud_store::fs::read_trusted_config(&real, MAX_ROOTS_BYTES) else { continue };
        let mut roots = rustls::RootCertStore::empty();
        for cert in CertificateDer::pem_slice_iter(&bytes).flatten() {
            let _ = roots.add(cert);
        }
        if !roots.is_empty() {
            return roots;
        }
    }
    rustls::RootCertStore::empty()
}

fn tls_config(pin: Option<[u8; 32]>, https: bool) -> Result<rustls::ClientConfig, String> {
    let failed = || "tls_setup_failed".to_owned();
    // rustls 0.23.48 deprecated ring for PQ; ring stays pinned for offline reproducible builds without aws-lc-rs/CMake.
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let algorithms = provider.signature_verification_algorithms;
    let builder = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|_| failed())?;
    let mut cfg = match pin {
        Some(pin) => builder
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(PinnedLeafVerifier { pin, algorithms }))
            .with_no_client_auth(),
        None => {
            let roots = if https { system_roots() } else { rustls::RootCertStore::empty() };
            if https && roots.is_empty() {
                return Err("tls_roots_unavailable".to_owned());
            }
            builder.with_root_certificates(roots).with_no_client_auth()
        }
    };
    cfg.resumption = rustls::client::Resumption::disabled();
    cfg.enable_early_data = false;
    Ok(cfg)
}

fn sensitive(value: &str) -> Result<HeaderValue, String> {
    let mut v = HeaderValue::from_str(value).map_err(|_| "auth_value_invalid".to_owned())?;
    v.set_sensitive(true);
    Ok(v)
}

/// The headers `auth` adds for this body.
fn auth_headers(auth: &NetworkHttpAuth, body: &[u8]) -> Result<Vec<(HeaderName, HeaderValue)>, String> {
    let authorization = reqwest::header::AUTHORIZATION;
    Ok(match auth {
        NetworkHttpAuth::None => Vec::new(),
        NetworkHttpAuth::Bearer(token) => {
            if token.is_empty() {
                return Err("auth_value_invalid".to_owned());
            }
            let value = Zeroizing::new(format!("Bearer {}", token.as_str()));
            vec![(authorization, sensitive(&value)?)]
        }
        NetworkHttpAuth::ApiKeyHeader { header, value } => {
            let lower = header.to_ascii_lowercase();
            if RESERVED_HEADERS.contains(&lower.as_str()) {
                return Err("auth_header_invalid".to_owned());
            }
            let name = HeaderName::from_bytes(lower.as_bytes()).map_err(|_| "auth_header_invalid".to_owned())?;
            if value.is_empty() {
                return Err("auth_value_invalid".to_owned());
            }
            vec![(name, sensitive(value)?)]
        }
        NetworkHttpAuth::Basic { user_and_pass } => {
            let ok = user_and_pass.split_once(':').is_some_and(|(user, _)| !user.is_empty());
            if !ok {
                return Err("auth_value_invalid".to_owned());
            }
            let value = Zeroizing::new(format!("Basic {}", BASE64_STANDARD.encode(user_and_pass.as_bytes())));
            vec![(authorization, sensitive(&value)?)]
        }
        NetworkHttpAuth::ProxmoxToken(token) => {
            if token.is_empty() {
                return Err("auth_value_invalid".to_owned());
            }
            let value = Zeroizing::new(format!("PVEAPIToken={}", token.as_str()));
            vec![(authorization, sensitive(&value)?)]
        }
        NetworkHttpAuth::HmacSha256 { secret, timestamp } => {
            if secret.is_empty() {
                return Err("auth_value_invalid".to_owned());
            }
            let signature = sign_network_host_body(secret, *timestamp, body);
            let ts = HeaderValue::from_str(&timestamp.to_string()).map_err(|_| "auth_value_invalid".to_owned())?;
            vec![
                (HeaderName::from_static(HMAC_TIMESTAMP_HEADER), ts),
                (HeaderName::from_static(HMAC_SIGNATURE_HEADER), sensitive(&signature)?),
            ]
        }
    })
}

fn method_of(method: &str) -> Result<reqwest::Method, String> {
    match method {
        "GET" => Ok(reqwest::Method::GET),
        "POST" => Ok(reqwest::Method::POST),
        "PUT" => Ok(reqwest::Method::PUT),
        "PATCH" => Ok(reqwest::Method::PATCH),
        "DELETE" => Ok(reqwest::Method::DELETE),
        _ => Err("method_not_allowed".to_owned()),
    }
}

fn transport_error(e: &reqwest::Error) -> String {
    if e.is_timeout() {
        "network_host_timeout".to_owned()
    } else if e.is_connect() {
        "network_host_connect_failed".to_owned()
    } else {
        "network_host_request_failed".to_owned()
    }
}

/// Send one request to a network host, under every rule in the module documentation.
pub async fn send_network_host_http(req: &NetworkHttpRequest) -> Result<NetworkHttpResponse, String> {
    let method = method_of(&req.method)?;
    let base = check_network_host_base_url(&req.base_url)?;
    let url = join_url(&base, &req.path)?;
    let https = base.scheme() == "https";
    let pin = match req.tls_pin_sha256.as_deref() {
        None => None,
        Some(p) => {
            let pin = parse_pin(p).ok_or_else(|| "tls_pin_invalid".to_owned())?;
            if !https {
                return Err("tls_pin_requires_https".to_owned());
            }
            Some(pin)
        }
    };
    let body = req.body.clone().unwrap_or_default();
    if body.len() > MAX_REQUEST_BODY_BYTES {
        return Err("request_body_too_large".to_owned());
    }
    let headers = auth_headers(&req.auth, body.as_bytes())?;
    let total = Duration::from_secs(req.timeout_secs.clamp(MIN_TIMEOUT_SECS, MAX_TIMEOUT_SECS));
    let client = reqwest::Client::builder()
        .tls_backend_preconfigured(tls_config(pin, https)?)
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .user_agent("spudguard-quarantine")
        .connect_timeout(total)
        .timeout(total)
        .build()
        .map_err(|_| "network_host_client_failed".to_owned())?;
    let mut builder = client.request(method, url).header(reqwest::header::ACCEPT, "application/json");
    if let Some(ct) = &req.content_type {
        let value = HeaderValue::from_str(ct).map_err(|_| "content_type_invalid".to_owned())?;
        builder = builder.header(reqwest::header::CONTENT_TYPE, value);
    }
    for (name, value) in headers {
        builder = builder.header(name, value);
    }
    if req.body.is_some() {
        builder = builder.body(body);
    }
    let mut response = builder.send().await.map_err(|e| transport_error(&e))?;
    let status = response.status().as_u16();
    if response.content_length().is_some_and(|n| n > MAX_NETWORK_HOST_REPLY_BYTES as u64) {
        return Err("network_host_reply_too_large".to_owned());
    }
    let mut bytes: Vec<u8> = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(|e| transport_error(&e))? {
        if bytes.len().saturating_add(chunk.len()) > MAX_NETWORK_HOST_REPLY_BYTES {
            return Err("network_host_reply_too_large".to_owned());
        }
        bytes.extend_from_slice(&chunk);
    }
    Ok(NetworkHttpResponse { status, body: String::from_utf8_lossy(&bytes).into_owned() })
}

/// Reach a network host's base URL with `GET` and return the HTTP status, for a connection test.
/// Any status means the host answered (with a valid certificate when HTTPS).
pub async fn probe_network_host_http(
    base_url: &str,
    auth: &NetworkHttpAuth,
    tls_pin_sha256: Option<&str>,
    timeout_secs: u64,
) -> Result<u16, String> {
    let req = NetworkHttpRequest {
        method: "GET".to_owned(),
        base_url: base_url.to_owned(),
        path: "/".to_owned(),
        content_type: None,
        body: None,
        auth: auth.clone(),
        timeout_secs,
        tls_pin_sha256: tls_pin_sha256.map(str::to_owned),
    };
    send_network_host_http(&req).await.map(|r| r.status)
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::Router;
    use axum::body::Bytes;
    use axum::extract::State;
    use axum::http::{HeaderMap, Method, StatusCode, Uri};
    use axum::response::IntoResponse;
    use std::sync::Mutex;

    #[derive(Clone, Debug)]
    struct Seen {
        method: String,
        uri: String,
        headers: HeaderMap,
        body: Vec<u8>,
    }

    type Log = Arc<Mutex<Vec<Seen>>>;

    async fn record(State(log): State<Log>, method: Method, uri: Uri, headers: HeaderMap, body: Bytes) -> impl IntoResponse {
        let path = uri.path().to_owned();
        log.lock().unwrap().push(Seen { method: method.to_string(), uri: uri.to_string(), headers, body: body.to_vec() });
        match path.as_str() {
            "/big" => (StatusCode::OK, "x".repeat(MAX_NETWORK_HOST_REPLY_BYTES + 10)).into_response(),
            "/redirect" => (StatusCode::FOUND, [("location", "http://192.0.2.9/elsewhere")], "").into_response(),
            "/missing" => (StatusCode::NOT_FOUND, "{}").into_response(),
            _ => (StatusCode::OK, r#"{"ok":true}"#).into_response(),
        }
    }

    async fn server() -> (String, Log) {
        let log: Log = Arc::new(Mutex::new(Vec::new()));
        let app = Router::new().fallback(record).with_state(log.clone());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        (format!("http://{addr}"), log)
    }

    fn request(base: &str, path: &str, auth: NetworkHttpAuth) -> NetworkHttpRequest {
        NetworkHttpRequest {
            method: "POST".to_owned(),
            base_url: base.to_owned(),
            path: path.to_owned(),
            content_type: Some("application/json".to_owned()),
            body: Some(r#"{"action":"quarantine","target_ip":"192.0.2.50"}"#.to_owned()),
            auth,
            timeout_secs: DEFAULT_NETWORK_HOST_TIMEOUT_SECS,
            tls_pin_sha256: None,
        }
    }

    fn header(seen: &Seen, name: &str) -> Option<String> {
        seen.headers.get(name).map(|v| v.to_str().unwrap().to_owned())
    }

    #[tokio::test]
    async fn hmac_signature_verifies_over_timestamp_and_body() {
        let (base, log) = server().await;
        let secret = b"synthetic-webhook-secret".to_vec();
        let auth = NetworkHttpAuth::HmacSha256 { secret: Zeroizing::new(secret.clone()), timestamp: 1_800_000_000 };
        let out = send_network_host_http(&request(&base, "/hook", auth)).await.unwrap();
        assert_eq!(out.status, 200);
        assert!(out.is_success());
        assert_eq!(out.body, r#"{"ok":true}"#);
        let seen = log.lock().unwrap()[0].clone();
        assert_eq!(seen.method, "POST");
        assert_eq!(seen.uri, "/hook");
        assert_eq!(header(&seen, HMAC_TIMESTAMP_HEADER).as_deref(), Some("1800000000"));
        let signature = header(&seen, HMAC_SIGNATURE_HEADER).unwrap();
        // Independent check with the HMAC primitive.
        let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(&secret).unwrap();
        mac.update(b"1800000000.");
        mac.update(&seen.body);
        let expected = format!("sha256={}", hex::encode(mac.finalize().into_bytes()));
        assert_eq!(signature, expected);
        assert_eq!(header(&seen, "content-type").as_deref(), Some("application/json"));
        assert!(header(&seen, "authorization").is_none());
        // A different body would not verify.
        assert_ne!(sign_network_host_body(&secret, 1_800_000_000, b"{}"), signature);
    }

    #[tokio::test]
    async fn every_header_auth_is_sent_as_specified() {
        let (base, log) = server().await;
        let cases: Vec<(NetworkHttpAuth, &str, String)> = vec![
            (NetworkHttpAuth::Bearer(Zeroizing::new("tok-123".to_owned())), "authorization", "Bearer tok-123".to_owned()),
            (
                NetworkHttpAuth::Basic { user_and_pass: Zeroizing::new("spud:pa:ss".to_owned()) },
                "authorization",
                format!("Basic {}", BASE64_STANDARD.encode("spud:pa:ss")),
            ),
            (
                NetworkHttpAuth::ApiKeyHeader { header: "X-API-KEY".to_owned(), value: Zeroizing::new("key-456".to_owned()) },
                "x-api-key",
                "key-456".to_owned(),
            ),
            (
                NetworkHttpAuth::ProxmoxToken(Zeroizing::new("spud@pve!q=00000000-0000-0000-0000-000000000001".to_owned())),
                "authorization",
                "PVEAPIToken=spud@pve!q=00000000-0000-0000-0000-000000000001".to_owned(),
            ),
        ];
        for (i, (auth, name, want)) in cases.into_iter().enumerate() {
            let out = send_network_host_http(&request(&base, "/api/x", auth)).await.unwrap();
            assert_eq!(out.status, 200);
            let seen = log.lock().unwrap()[i].clone();
            assert_eq!(header(&seen, name).as_deref(), Some(want.as_str()), "case {i}");
        }
        let none = send_network_host_http(&request(&base, "/api/y", NetworkHttpAuth::None)).await.unwrap();
        assert_eq!(none.status, 200);
        assert!(header(&log.lock().unwrap()[4], "authorization").is_none());
    }

    #[tokio::test]
    async fn bad_auth_values_are_refused_before_sending() {
        let (base, log) = server().await;
        let bad = [
            NetworkHttpAuth::Basic { user_and_pass: Zeroizing::new("nocolon".to_owned()) },
            NetworkHttpAuth::Basic { user_and_pass: Zeroizing::new(":pass".to_owned()) },
            NetworkHttpAuth::Bearer(Zeroizing::new("a\r\nX-Evil: 1".to_owned())),
            NetworkHttpAuth::Bearer(Zeroizing::new(String::new())),
            NetworkHttpAuth::ApiKeyHeader { header: "Host".to_owned(), value: Zeroizing::new("k".to_owned()) },
            NetworkHttpAuth::ApiKeyHeader { header: "bad header".to_owned(), value: Zeroizing::new("k".to_owned()) },
            NetworkHttpAuth::HmacSha256 { secret: Zeroizing::new(Vec::new()), timestamp: 1 },
        ];
        for auth in bad {
            assert!(send_network_host_http(&request(&base, "/x", auth)).await.is_err());
        }
        assert!(log.lock().unwrap().is_empty());
    }

    #[test]
    fn auth_debug_never_shows_secrets() {
        let all = [
            NetworkHttpAuth::Bearer(Zeroizing::new("s3cr3t-bearer".to_owned())),
            NetworkHttpAuth::ApiKeyHeader { header: "X-API-KEY".to_owned(), value: Zeroizing::new("s3cr3t-key".to_owned()) },
            NetworkHttpAuth::Basic { user_and_pass: Zeroizing::new("u:s3cr3t-pass".to_owned()) },
            NetworkHttpAuth::ProxmoxToken(Zeroizing::new("s3cr3t-pve".to_owned())),
            NetworkHttpAuth::HmacSha256 { secret: Zeroizing::new(b"s3cr3t-hmac".to_vec()), timestamp: 5 },
        ];
        for auth in all {
            let shown = format!("{auth:?}");
            assert!(!shown.contains("s3cr3t"), "{shown}");
        }
    }

    #[tokio::test]
    async fn plaintext_http_is_loopback_only_and_credentials_are_refused() {
        let cred_url = ["https://admin", ":pw@fw.example.test"].concat();
        for (url, code) in [
            ("http://192.0.2.5:9911", "plaintext_http_not_loopback"),
            ("http://localhost:9911", "plaintext_http_not_loopback"),
            ("http://router.example.test", "plaintext_http_not_loopback"),
            ("http://127.0.0.2:80", "plaintext_http_not_loopback"),
            (cred_url.as_str(), "base_url_embedded_credentials"),
            ("https://token@fw.example.test", "base_url_embedded_credentials"),
            ("ftp://fw.example.test", "base_url_scheme_invalid"),
            ("https://fw.example.test/?q=1", "base_url_invalid"),
            ("https://fw.example.test /x", "base_url_invalid"),
            ("", "base_url_invalid"),
        ] {
            let err = send_network_host_http(&request(url, "/x", NetworkHttpAuth::None)).await.unwrap_err();
            assert_eq!(err, code, "{url}");
        }
        assert!(check_network_host_base_url("http://127.0.0.1:8080").is_ok());
        assert!(check_network_host_base_url("http://[::1]:8080/hook").is_ok());
        assert!(check_network_host_base_url("https://198.51.100.1:8443/api2/json").is_ok());
    }

    #[test]
    fn paths_join_without_traversal() {
        let base = check_network_host_base_url("https://pve.example.test:8006/api2/json").unwrap();
        let ok = join_url(&base, "/nodes/node-a/qemu/120/firewall/options").unwrap();
        assert_eq!(ok.as_str(), "https://pve.example.test:8006/api2/json/nodes/node-a/qemu/120/firewall/options");
        let q = join_url(&base, "/aliases?name=SpudQ").unwrap();
        assert_eq!(q.as_str(), "https://pve.example.test:8006/api2/json/aliases?name=SpudQ");
        let root = check_network_host_base_url("http://127.0.0.1:9911/hook/").unwrap();
        assert_eq!(join_url(&root, "/").unwrap().as_str(), "http://127.0.0.1:9911/hook");
        let bare = check_network_host_base_url("http://127.0.0.1:9911").unwrap();
        assert_eq!(join_url(&bare, "/").unwrap().as_str(), "http://127.0.0.1:9911/");
        assert_eq!(
            join_url(&bare, "/rest/ip/firewall/address-list/*1A").unwrap().as_str(),
            "http://127.0.0.1:9911/rest/ip/firewall/address-list/*1A"
        );
        for bad in ["x", "/../etc", "/a/../b", "/a//b", "//evil.example.test/x", "/%2e%2e/x", "/a\\b", "/a b", "/a#f", "/./a", "/a?b?c"] {
            assert!(join_url(&base, bad).is_err(), "{bad}");
        }
    }

    #[tokio::test]
    async fn pins_must_be_hex_and_need_https() {
        let (base, log) = server().await;
        let mut req = request(&base, "/x", NetworkHttpAuth::None);
        req.tls_pin_sha256 = Some("ABC".to_owned());
        assert_eq!(send_network_host_http(&req).await.unwrap_err(), "tls_pin_invalid");
        req.tls_pin_sha256 = Some("A".repeat(64));
        assert_eq!(send_network_host_http(&req).await.unwrap_err(), "tls_pin_invalid");
        req.tls_pin_sha256 = Some("a".repeat(64));
        assert_eq!(send_network_host_http(&req).await.unwrap_err(), "tls_pin_requires_https");
        assert!(log.lock().unwrap().is_empty());
        assert!(is_sha256_pin(&"0".repeat(64)));
        assert!(!is_sha256_pin(&"0".repeat(63)));
    }

    #[tokio::test]
    async fn reply_is_capped_and_redirects_are_not_followed() {
        let (base, log) = server().await;
        let mut req = request(&base, "/big", NetworkHttpAuth::None);
        req.method = "GET".to_owned();
        req.body = None;
        assert_eq!(send_network_host_http(&req).await.unwrap_err(), "network_host_reply_too_large");
        req.path = "/redirect".to_owned();
        let out = send_network_host_http(&req).await.unwrap();
        assert_eq!(out.status, 302);
        assert!(!out.is_success());
        req.path = "/missing".to_owned();
        assert_eq!(send_network_host_http(&req).await.unwrap().status, 404);
        // Only the three requests reached the server: the redirect was not followed.
        assert_eq!(log.lock().unwrap().len(), 3);
        req.method = "TRACE".to_owned();
        assert_eq!(send_network_host_http(&req).await.unwrap_err(), "method_not_allowed");
        for m in ["GET", "POST", "PUT", "PATCH", "DELETE"] {
            req.method = m.to_owned();
            req.path = "/ok".to_owned();
            assert_eq!(send_network_host_http(&req).await.unwrap().status, 200, "{m}");
        }
        assert_eq!(log.lock().unwrap().last().unwrap().method, "DELETE");
    }

    #[tokio::test]
    async fn probe_reports_the_status_and_connect_failures() {
        let (base, log) = server().await;
        let status = probe_network_host_http(&base, &NetworkHttpAuth::Bearer(Zeroizing::new("t".to_owned())), None, 5)
            .await
            .unwrap();
        assert_eq!(status, 200);
        let seen = log.lock().unwrap()[0].clone();
        assert_eq!(seen.method, "GET");
        assert_eq!(seen.uri, "/");
        assert_eq!(header(&seen, "authorization").as_deref(), Some("Bearer t"));
        // A closed port on loopback.
        let closed = {
            let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            l.local_addr().unwrap().port()
        };
        let err = probe_network_host_http(&format!("http://127.0.0.1:{closed}"), &NetworkHttpAuth::None, None, 2)
            .await
            .unwrap_err();
        assert_eq!(err, "network_host_connect_failed");
        assert_eq!(
            probe_network_host_http("http://192.0.2.7", &NetworkHttpAuth::None, None, 2).await.unwrap_err(),
            "plaintext_http_not_loopback"
        );
    }

    #[test]
    fn debug_never_prints_a_body_or_a_secret() {
        let token = ["synthetic", "-bearer-", "0123456789"].concat();
        let body_secret = ["\"password\":\"", "synthetic-body-secret", "\""].concat();
        let mut req = request("https://controller.example.test", "/hook", NetworkHttpAuth::Bearer(Zeroizing::new(token.clone())));
        req.body = Some(format!("{{{body_secret}}}"));
        let shown = format!("{req:?}");
        assert!(!shown.contains(&token) && !shown.contains("synthetic-body-secret"), "{shown}");
        assert!(shown.contains(&format!("<redacted {} bytes>", body_secret.len() + 2)), "{shown}");
        assert!(shown.contains("Bearer([redacted])") && shown.contains("/hook"), "{shown}");
        let basic = NetworkHttpAuth::Basic { user_and_pass: Zeroizing::new(["spud", ":", "synthetic-pass"].concat()) };
        let shown = format!("{:?}", request("https://controller.example.test", "/x", basic));
        assert!(!shown.contains("synthetic-pass"), "{shown}");
        let resp = NetworkHttpResponse { status: 200, body: format!("{{{body_secret}}}") };
        let shown = format!("{resp:?}");
        assert!(!shown.contains("synthetic-body-secret") && shown.contains("status: 200"), "{shown}");
        assert!(shown.contains("<redacted"), "{shown}");
    }
}
