//! Typed output records in the projected protocol-v1 shape.
//!
//! The types here are *closed*: there is no field that can hold a name, answer, SNI,
//! certificate, URL, header, cookie or payload byte. Free text cannot be represented, so
//! it cannot leak. Optional values are `Option`s so missing and zero stay distinct, and
//! the JSON projection omits (never nulls) a missing field.
//!
//! Native start time (`ts_ns`) and emission time (`recorded_at`, passed to
//! [`Record::to_value`]) are kept separate on purpose: the consumer's context query uses
//! emission time, so one must never be substituted for the other.

use crate::error::SensorError;
use spud_proto::{Map, Value, canonical};
use std::net::IpAddr;

/// Largest counter the v1 consumer accepts (2^53 - 1).
pub const MAX_COUNTER: u64 = 9_007_199_254_740_991;

/// Transport spelling in a record. ICMP and ICMPv6 are both `icmp` (see the spec).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Transport {
    /// `tcp`
    Tcp,
    /// `udp`
    Udp,
    /// `icmp` (IPv4 or IPv6 ICMP)
    Icmp,
}

impl Transport {
    /// The v1 string.
    pub fn as_str(self) -> &'static str {
        match self {
            Transport::Tcp => "tcp",
            Transport::Udp => "udp",
            Transport::Icmp => "icmp",
        }
    }
}

/// The 13 final connection-state labels.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[allow(missing_docs)]
pub enum ConnState {
    S0,
    S1,
    SF,
    REJ,
    S2,
    S3,
    RSTO,
    RSTR,
    RSTOS0,
    RSTRH,
    SH,
    SHR,
    OTH,
}

impl ConnState {
    /// The v1 string.
    pub fn as_str(self) -> &'static str {
        match self {
            ConnState::S0 => "S0",
            ConnState::S1 => "S1",
            ConnState::SF => "SF",
            ConnState::REJ => "REJ",
            ConnState::S2 => "S2",
            ConnState::S3 => "S3",
            ConnState::RSTO => "RSTO",
            ConnState::RSTR => "RSTR",
            ConnState::RSTOS0 => "RSTOS0",
            ConnState::RSTRH => "RSTRH",
            ConnState::SH => "SH",
            ConnState::SHR => "SHR",
            ConnState::OTH => "OTH",
        }
    }
}

/// HTTP method after the projection's folding: exactly nine allow-listed spellings, or `OTHER`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[allow(missing_docs)]
pub enum HttpMethod {
    Get,
    Head,
    Post,
    Put,
    Delete,
    Options,
    Patch,
    Connect,
    Trace,
    Other,
}

impl HttpMethod {
    /// Case-sensitive classification of a method token. Anything else present is `Other`.
    pub fn classify(token: &[u8]) -> HttpMethod {
        match token {
            b"GET" => HttpMethod::Get,
            b"HEAD" => HttpMethod::Head,
            b"POST" => HttpMethod::Post,
            b"PUT" => HttpMethod::Put,
            b"DELETE" => HttpMethod::Delete,
            b"OPTIONS" => HttpMethod::Options,
            b"PATCH" => HttpMethod::Patch,
            b"CONNECT" => HttpMethod::Connect,
            b"TRACE" => HttpMethod::Trace,
            _ => HttpMethod::Other,
        }
    }

    /// The v1 string.
    pub fn as_str(self) -> &'static str {
        match self {
            HttpMethod::Get => "GET",
            HttpMethod::Head => "HEAD",
            HttpMethod::Post => "POST",
            HttpMethod::Put => "PUT",
            HttpMethod::Delete => "DELETE",
            HttpMethod::Options => "OPTIONS",
            HttpMethod::Patch => "PATCH",
            HttpMethod::Connect => "CONNECT",
            HttpMethod::Trace => "TRACE",
            HttpMethod::Other => "OTHER",
        }
    }
}

/// Confirmed application services (a bit set; rendered lowercase, comma-joined, alphabetical).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ServiceSet(u8);

impl ServiceSet {
    /// DNS analyzer confirmed.
    pub const DNS: ServiceSet = ServiceSet(1);
    /// HTTP request or response line confirmed.
    pub const HTTP: ServiceSet = ServiceSet(2);
    /// TLS handshake record confirmed (rendered `ssl`, the pilot's service name).
    pub const SSL: ServiceSet = ServiceSet(4);

    /// Add a service.
    pub fn insert(&mut self, other: ServiceSet) {
        self.0 |= other.0;
    }

    /// True when no service is confirmed.
    pub fn is_empty(self) -> bool {
        self.0 == 0
    }

    /// Whether `other` is present.
    pub fn contains(self, other: ServiceSet) -> bool {
        self.0 & other.0 == other.0
    }

    /// Comma-joined lowercase names, or `None` when empty. Order is alphabetical
    /// (`dns,http,ssl`): the upstream ordering is unspecified and needs a parity fixture.
    pub fn render(self) -> Option<String> {
        let mut names: Vec<&str> = Vec::new();
        if self.contains(Self::DNS) {
            names.push("dns");
        }
        if self.contains(Self::HTTP) {
            names.push("http");
        }
        if self.contains(Self::SSL) {
            names.push("ssl");
        }
        if names.is_empty() { None } else { Some(names.join(",")) }
    }
}

/// `conn` record fields beyond the common ones.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct ConnBody {
    /// Seconds of productive activity; present only when strictly positive.
    pub duration: Option<f64>,
    /// Originator payload bytes; present only when `duration` is.
    pub orig_bytes: Option<u64>,
    /// Responder payload bytes; present only when `duration` is.
    pub resp_bytes: Option<u64>,
    /// Originator packets.
    pub orig_pkts: Option<u64>,
    /// Responder packets.
    pub resp_pkts: Option<u64>,
    /// Final state label.
    pub conn_state: Option<ConnState>,
    /// Confirmed services.
    pub service: ServiceSet,
    /// Sum of delivered content-gap lengths (zero is a real value, not "unknown").
    pub missed_bytes: Option<u64>,
}

/// What a `conn` byte size means. This sensor never has an exporter-measured total: sizes are
/// payload bytes it parsed itself (TCP sequence space, UDP payload lengths). A size that was not
/// emitted is [`ByteCount::Unavailable`], which is **not** zero.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ByteCount {
    /// Payload bytes counted from parsed packets; zero is a real parsed zero.
    Parsed(u64),
    /// No size was produced for this connection.
    Unavailable,
}

impl ByteCount {
    /// The number when one exists.
    pub fn value(self) -> Option<u64> {
        match self {
            ByteCount::Parsed(n) => Some(n),
            ByteCount::Unavailable => None,
        }
    }
}

impl ConnBody {
    /// Originator size with its basis.
    pub fn orig_byte_count(&self) -> ByteCount {
        self.orig_bytes.map_or(ByteCount::Unavailable, ByteCount::Parsed)
    }

    /// Responder size with its basis.
    pub fn resp_byte_count(&self) -> ByteCount {
        self.resp_bytes.map_or(ByteCount::Unavailable, ByteCount::Parsed)
    }
}

/// `dns` record fields: type and status flags only.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DnsBody {
    /// Query type from a tracked query-side message.
    pub qtype: Option<u16>,
    /// Header RCODE (low four bits) from the reply.
    pub rcode: Option<u16>,
    /// The rejection flag.
    pub rejected: bool,
}

/// `tls` record fields: negotiated version, suite and handshake status only.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TlsBody {
    /// Server-selected protocol version code.
    pub version: Option<u16>,
    /// Server-selected cipher suite code.
    pub cipher: Option<u16>,
    /// Resumption heuristic.
    pub resumed: bool,
    /// Both directions went encrypted.
    pub established: bool,
}

/// `http` record fields: method, status and body lengths only.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct HttpBody {
    /// Folded method.
    pub method: Option<HttpMethod>,
    /// Response status (0 or 100-599).
    pub status_code: Option<u16>,
    /// Request body length (zero until the request completes).
    pub request_body_len: u64,
    /// Response body length (zero until the response completes).
    pub response_body_len: u64,
}

/// Kind-specific fields.
#[derive(Clone, Debug, PartialEq)]
pub enum Body {
    /// Connection summary.
    Conn(ConnBody),
    /// DNS transaction status.
    Dns(DnsBody),
    /// TLS handshake status.
    Tls(TlsBody),
    /// HTTP transaction summary.
    Http(HttpBody),
}

/// One projected record before serialization.
#[derive(Clone, Debug, PartialEq)]
pub struct Record {
    /// Native start time (nanoseconds since the epoch): first packet / first message.
    pub ts_ns: u64,
    /// Opaque connection correlation label.
    pub uid: String,
    /// Originator address (current role).
    pub orig_h: IpAddr,
    /// Originator port or ICMP pseudo-port (see [`Record::transport_ports`]).
    pub orig_p: u16,
    /// Responder address (current role).
    pub resp_h: IpAddr,
    /// Responder port or ICMP pseudo-port (see [`Record::transport_ports`]).
    pub resp_p: u16,
    /// Transport spelling.
    pub transport: Transport,
    /// Kind-specific fields.
    pub body: Body,
}

/// Nanoseconds since the epoch as float seconds.
pub fn ns_to_secs(ns: u64) -> f64 {
    let secs = ns / 1_000_000_000;
    let sub = ns % 1_000_000_000;
    secs as f64 + (sub as f64) / 1e9
}

impl Record {
    /// The `kind` string.
    pub fn kind(&self) -> &'static str {
        match self.body {
            Body::Conn(_) => "conn",
            Body::Dns(_) => "dns",
            Body::Tls(_) => "tls",
            Body::Http(_) => "http",
        }
    }

    /// The transport's real `(originator, responder)` ports, or `None` when it has none. ICMP and
    /// ICMPv6 have no ports: `orig_p`/`resp_p` then hold type and counterpart or code, which the v1
    /// shape requires as numbers and which must not be read as ports.
    pub fn transport_ports(&self) -> Option<(u16, u16)> {
        match self.transport {
            Transport::Tcp | Transport::Udp => Some((self.orig_p, self.resp_p)),
            Transport::Icmp => None,
        }
    }

    /// Project into a v1 [`Value`], stamping `recorded_at` (emission wall time, seconds).
    ///
    /// Fails (never panics, never invents a value) when a time is not finite.
    pub fn to_value(&self, recorded_at: f64) -> Result<Value, SensorError> {
        let mut map = Map::new();
        let float = |v: f64| Value::from_f64(v).ok_or(SensorError::ProjectionInvalid);
        let count = |v: u64| Value::from(v.min(MAX_COUNTER));
        map.insert("schema_version".into(), Value::from(1u64));
        map.insert("kind".into(), Value::from(self.kind()));
        map.insert("ts".into(), float(ns_to_secs(self.ts_ns))?);
        map.insert("recorded_at".into(), float(recorded_at)?);
        map.insert("uid".into(), Value::from(self.uid.as_str()));
        map.insert("orig_h".into(), Value::from(self.orig_h.to_string()));
        map.insert("orig_p".into(), Value::from(u64::from(self.orig_p)));
        map.insert("resp_h".into(), Value::from(self.resp_h.to_string()));
        map.insert("resp_p".into(), Value::from(u64::from(self.resp_p)));
        map.insert("transport".into(), Value::from(self.transport.as_str()));
        match &self.body {
            Body::Conn(conn) => {
                if let Some(duration) = conn.duration {
                    map.insert("duration".into(), float(duration)?);
                }
                for (name, value) in [
                    ("orig_bytes", conn.orig_bytes),
                    ("resp_bytes", conn.resp_bytes),
                    ("orig_pkts", conn.orig_pkts),
                    ("resp_pkts", conn.resp_pkts),
                    ("missed_bytes", conn.missed_bytes),
                ] {
                    if let Some(value) = value {
                        map.insert(name.into(), count(value));
                    }
                }
                if let Some(state) = conn.conn_state {
                    map.insert("conn_state".into(), Value::from(state.as_str()));
                }
                if let Some(service) = conn.service.render() {
                    map.insert("service".into(), Value::from(service));
                }
            }
            Body::Dns(dns) => {
                if let Some(qtype) = dns.qtype {
                    map.insert("qtype".into(), Value::from(u64::from(qtype)));
                }
                if let Some(rcode) = dns.rcode {
                    map.insert("rcode".into(), Value::from(u64::from(rcode)));
                }
                map.insert("rejected".into(), Value::from(dns.rejected));
            }
            Body::Tls(tls) => {
                if let Some(version) = tls.version {
                    map.insert("version".into(), Value::from(tls_version_label(version)));
                }
                if let Some(cipher) = tls.cipher {
                    map.insert("cipher".into(), Value::from(tls_cipher_label(cipher)));
                }
                map.insert("resumed".into(), Value::from(tls.resumed));
                map.insert("established".into(), Value::from(tls.established));
            }
            Body::Http(http) => {
                if let Some(method) = http.method {
                    map.insert("method".into(), Value::from(method.as_str()));
                }
                if let Some(status) = http.status_code {
                    map.insert("status_code".into(), Value::from(u64::from(status)));
                }
                map.insert("request_body_len".into(), count(http.request_body_len));
                map.insert("response_body_len".into(), count(http.response_body_len));
            }
        }
        Ok(Value::Object(map))
    }

    /// Canonical JSON bytes of [`Record::to_value`] (what the consumer hashes and stores).
    pub fn to_canonical(&self, recorded_at: f64) -> Result<Vec<u8>, SensorError> {
        Ok(canonical::to_vec(&self.to_value(recorded_at)?))
    }
}

/// Label for a TLS/DTLS version code. Unknown values become `unknown-<decimal>`.
pub fn tls_version_label(code: u16) -> String {
    match code {
        0x0300 => "SSLv3".to_string(),
        0x0301 => "TLSv10".to_string(),
        0x0302 => "TLSv11".to_string(),
        0x0303 => "TLSv12".to_string(),
        0x0304 => "TLSv13".to_string(),
        0xfeff => "DTLSv10".to_string(),
        0xfefd => "DTLSv12".to_string(),
        other => format!("unknown-{other}"),
    }
}

/// Label for a cipher-suite code from a small table of registry names; unknown codes
/// become `unknown-<decimal>`. The table is original (IANA registry names), not a copy of
/// any upstream label table, and is intentionally incomplete.
pub fn tls_cipher_label(code: u16) -> String {
    let name = match code {
        0x1301 => "TLS_AES_128_GCM_SHA256",
        0x1302 => "TLS_AES_256_GCM_SHA384",
        0x1303 => "TLS_CHACHA20_POLY1305_SHA256",
        0x1304 => "TLS_AES_128_CCM_SHA256",
        0x1305 => "TLS_AES_128_CCM_8_SHA256",
        0xc02b => "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256",
        0xc02c => "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384",
        0xc02f => "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
        0xc030 => "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384",
        0xcca8 => "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256",
        0xcca9 => "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256",
        0xc013 => "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA",
        0xc014 => "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA",
        0xc009 => "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA",
        0xc00a => "TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA",
        0xc027 => "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256",
        0xc028 => "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA384",
        0xc023 => "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256",
        0xc024 => "TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA384",
        0x009c => "TLS_RSA_WITH_AES_128_GCM_SHA256",
        0x009d => "TLS_RSA_WITH_AES_256_GCM_SHA384",
        0x009e => "TLS_DHE_RSA_WITH_AES_128_GCM_SHA256",
        0x009f => "TLS_DHE_RSA_WITH_AES_256_GCM_SHA384",
        0x002f => "TLS_RSA_WITH_AES_128_CBC_SHA",
        0x0035 => "TLS_RSA_WITH_AES_256_CBC_SHA",
        0x003c => "TLS_RSA_WITH_AES_128_CBC_SHA256",
        0x003d => "TLS_RSA_WITH_AES_256_CBC_SHA256",
        0x0033 => "TLS_DHE_RSA_WITH_AES_128_CBC_SHA",
        0x0039 => "TLS_DHE_RSA_WITH_AES_256_CBC_SHA",
        0x000a => "TLS_RSA_WITH_3DES_EDE_CBC_SHA",
        0x0005 => "TLS_RSA_WITH_RC4_128_SHA",
        0x0004 => "TLS_RSA_WITH_RC4_128_MD5",
        _ => return format!("unknown-{code}"),
    };
    name.to_string()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::projected::parse_projected_record;
    use std::net::{Ipv4Addr, Ipv6Addr};

    fn base(body: Body) -> Record {
        Record {
            ts_ns: 1_700_000_000_250_000_000,
            uid: "Cabc123".into(),
            orig_h: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)),
            orig_p: 40000,
            resp_h: IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1)),
            resp_p: 443,
            transport: Transport::Tcp,
            body,
        }
    }

    fn validated(record: &Record, recorded_at: f64) -> Value {
        let bytes = record.to_canonical(recorded_at).unwrap();
        parse_projected_record(&bytes, None).unwrap()
    }

    #[test]
    fn conn_record_validates_and_omits_missing() {
        let rec = base(Body::Conn(ConnBody {
            duration: None,
            orig_bytes: None,
            resp_bytes: None,
            orig_pkts: Some(3),
            resp_pkts: Some(0),
            conn_state: Some(ConnState::S0),
            service: ServiceSet::default(),
            missed_bytes: Some(0),
        }));
        let value = validated(&rec, 1_700_000_001.0);
        let map = value.as_object().unwrap();
        for absent in ["duration", "orig_bytes", "resp_bytes", "service", "history"] {
            assert!(!map.contains_key(absent), "{absent} must be omitted, not null");
        }
        assert_eq!(map.get("resp_pkts").and_then(Value::as_u64), Some(0));
        assert_eq!(map.get("missed_bytes").and_then(Value::as_u64), Some(0));
        assert_eq!(map.get("kind").and_then(Value::as_str), Some("conn"));
    }

    #[test]
    fn native_and_emission_time_stay_separate() {
        let rec = base(Body::Dns(DnsBody { qtype: Some(1), rcode: None, rejected: false }));
        let value = validated(&rec, 1_700_000_100.5);
        let map = value.as_object().unwrap();
        assert_eq!(map.get("ts").and_then(Value::as_f64), Some(1_700_000_000.25));
        assert_eq!(map.get("recorded_at").and_then(Value::as_f64), Some(1_700_000_100.5));
    }

    #[test]
    fn every_kind_passes_the_projected_validator() {
        let kinds = [
            Body::Conn(ConnBody {
                duration: Some(1.5),
                orig_bytes: Some(10),
                resp_bytes: Some(20),
                orig_pkts: Some(2),
                resp_pkts: Some(2),
                conn_state: Some(ConnState::SF),
                service: {
                    let mut s = ServiceSet::default();
                    s.insert(ServiceSet::SSL);
                    s.insert(ServiceSet::DNS);
                    s
                },
                missed_bytes: Some(0),
            }),
            Body::Dns(DnsBody { qtype: Some(28), rcode: Some(3), rejected: true }),
            Body::Tls(TlsBody { version: Some(0x0304), cipher: Some(0x1301), resumed: false, established: true }),
            Body::Tls(TlsBody { version: Some(0x7f1c), cipher: Some(0xdead), resumed: true, established: false }),
            Body::Http(HttpBody {
                method: Some(HttpMethod::Other),
                status_code: Some(0),
                request_body_len: 0,
                response_body_len: MAX_COUNTER + 99,
            }),
        ];
        for body in kinds {
            validated(&base(body), 1_700_000_001.0);
        }
    }

    #[test]
    fn service_rendering_is_lowercase_comma_joined() {
        let mut set = ServiceSet::default();
        assert_eq!(set.render(), None);
        set.insert(ServiceSet::SSL);
        set.insert(ServiceSet::DNS);
        set.insert(ServiceSet::HTTP);
        assert_eq!(set.render().as_deref(), Some("dns,http,ssl"));
    }

    #[test]
    fn method_folding_is_case_sensitive() {
        assert_eq!(HttpMethod::classify(b"GET"), HttpMethod::Get);
        assert_eq!(HttpMethod::classify(b"get"), HttpMethod::Other);
        assert_eq!(HttpMethod::classify(b"PROPFIND"), HttpMethod::Other);
        assert_eq!(HttpMethod::classify(b""), HttpMethod::Other);
    }

    #[test]
    fn labels_fit_the_consumer_charset() {
        for code in [0u16, 1, 0x0303, 0x7fff, 0xffff, 0x1301, 0xc02f] {
            for label in [tls_version_label(code), tls_cipher_label(code)] {
                assert!((1..=128).contains(&label.len()));
                assert!(label.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-')));
            }
        }
        assert_eq!(tls_version_label(0x0301), "TLSv10");
        assert_eq!(tls_version_label(0x1234), "unknown-4660");
    }

    #[test]
    fn nonfinite_times_are_refused() {
        let rec = base(Body::Dns(DnsBody::default()));
        assert_eq!(rec.to_value(f64::NAN).unwrap_err(), SensorError::ProjectionInvalid);
        assert_eq!(rec.to_value(f64::INFINITY).unwrap_err(), SensorError::ProjectionInvalid);
    }

    #[test]
    fn ipv4_mapped_ipv6_keeps_family_and_validates() {
        let mut rec = base(Body::Dns(DnsBody::default()));
        rec.orig_h = IpAddr::V6(Ipv4Addr::new(192, 0, 2, 7).to_ipv6_mapped());
        let value = validated(&rec, 1_700_000_001.0);
        assert_eq!(value.get("orig_h").and_then(Value::as_str), Some("::ffff:192.0.2.7"));
    }
}
