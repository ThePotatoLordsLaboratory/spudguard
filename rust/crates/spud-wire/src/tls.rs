//! TLS 1.3 mutual authentication with explicit SPKI pins (RUST-AND-REA-PROGRAM.md §3.6.5).
//!
//! - rustls with the **ring** provider, **TLS 1.3 only**, no 0-RTT, no session
//!   resumption (every connection re-runs both certificate verifiers), ALPN
//!   required and separate for telemetry and enrollment.
//! - **No WebPKI roots**: trust anchors are only the owner's private CA.
//! - The custom verifiers **wrap** rustls' `WebPkiServerVerifier` /
//!   `WebPkiClientVerifier`, so chain, validity, name and handshake-signature
//!   checks stay rustls'; the wrapper adds the SPKI pin check:
//!   - agent → manager: the manager leaf SPKI must match the locally installed
//!     pin set (at most two pins, overlapping only during a staged rotation
//!     with an expiry). Right pin with the wrong CA fails the CA check; right
//!     CA with the wrong pin fails the pin check; no TOFU, no unverified manager.
//!   - manager → agent: the device leaf SPKI digest is the [`DeviceId`]; in
//!     telemetry mode it must be an **enrolled, active** device; in enrollment
//!     mode it must chain to the CA and must not be fenced.

use crate::error::WireError;
use crate::ids::{DeviceId, DeviceStatus, parse_hex_exact};
use crate::limits::{ALPN_ENROLL, ALPN_WIRE};
use rustls::client::WebPkiServerVerifier;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::CryptoProvider;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime};
use rustls::server::danger::{ClientCertVerified, ClientCertVerifier};
use rustls::server::{NoServerSessionStorage, ParsedCertificate, WebPkiClientVerifier};
use rustls::{
    CertificateError, ClientConfig, DigitallySignedStruct, DistinguishedName, Error as TlsError, HandshakeKind,
    ProtocolVersion, RootCertStore, ServerConfig, SignatureScheme,
};
use std::fmt;
use std::sync::Arc;
use subtle::ConstantTimeEq;

/// Maximum PEM input accepted by the loaders.
pub const MAX_PEM_BYTES: usize = 64 * 1024;
/// Maximum certificates in a chain or CA bundle.
pub const MAX_CHAIN_CERTS: usize = 8;
/// Maximum CA certificates in the trust store.
pub const MAX_CA_CERTS: usize = 4;
/// Maximum pins in a manager pin set (two only during a staged rotation).
pub const MAX_MANAGER_PINS: usize = 2;
/// RFC 5705 exporter label for the enrollment channel binding.
pub const ENROLL_EXPORTER_LABEL: &[u8] = b"EXPORTER-spudguard-enroll-v1";
const CLEAR_DELIVERY_EXPORTER_LABEL: &[u8] = b"EXPORTER-spudguard-clear-delivery-v1";

/// sha256 of a certificate's SubjectPublicKeyInfo DER.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct SpkiPin([u8; 32]);

impl SpkiPin {
    /// Pin of an SPKI DER.
    pub fn from_spki_der(spki: &[u8]) -> Self {
        SpkiPin(spud_proto::digest::sha256_hex(spki).to_bytes())
    }

    /// Pin of a certificate's SPKI (the certificate is parsed by webpki).
    pub fn from_cert(cert: &CertificateDer<'_>) -> Result<Self, WireError> {
        let parsed = ParsedCertificate::try_from(cert).map_err(|_| WireError::Tls("certificate_encoding"))?;
        Ok(SpkiPin::from_spki_der(parsed.subject_public_key_info().as_ref()))
    }

    /// Parse lowercase hex.
    pub fn parse(s: &str) -> Result<Self, WireError> {
        parse_hex_exact::<32>(s).map(SpkiPin).ok_or(WireError::Rejected("invalid_pin"))
    }

    /// From raw bytes.
    pub const fn from_bytes(b: [u8; 32]) -> Self {
        SpkiPin(b)
    }

    /// Lowercase hex.
    pub fn to_hex(&self) -> String {
        hex::encode(self.0)
    }

    /// Raw bytes.
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// Constant-time equality.
    pub fn ct_eq(&self, other: &SpkiPin) -> bool {
        self.0.ct_eq(&other.0).into()
    }

    /// The device identity this pin names (device certificates only).
    pub const fn device_id(&self) -> DeviceId {
        DeviceId::from_bytes(self.0)
    }
}

impl fmt::Debug for SpkiPin {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "SpkiPin({})", self.to_hex())
    }
}

/// One manager pin, optionally expiring (Unix seconds).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PinEntry {
    /// The pin.
    pub pin: SpkiPin,
    /// Last second at which the pin is accepted.
    pub not_after_unix: Option<u64>,
}

/// The agent's locally installed manager pin set.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ManagerPins {
    generation: u64,
    entries: Vec<PinEntry>,
}

impl ManagerPins {
    /// Build a pin set: generation ≥ 1, one or two distinct pins; with two
    /// pins (staged rotation) at least one must expire.
    pub fn new(generation: u64, entries: Vec<PinEntry>) -> Result<Self, WireError> {
        if generation == 0 || entries.is_empty() || entries.len() > MAX_MANAGER_PINS {
            return Err(WireError::Rejected("pin_set"));
        }
        if let [a, b] = entries.as_slice() {
            if a.pin.ct_eq(&b.pin) {
                return Err(WireError::Rejected("pin_set"));
            }
            if a.not_after_unix.is_none() && b.not_after_unix.is_none() {
                return Err(WireError::Rejected("pin_rotation_expiry"));
            }
        }
        Ok(ManagerPins { generation, entries })
    }

    /// A single permanent pin at generation 1.
    pub fn single(pin: SpkiPin) -> Self {
        ManagerPins { generation: 1, entries: vec![PinEntry { pin, not_after_unix: None }] }
    }

    /// Generation.
    pub fn generation(&self) -> u64 {
        self.generation
    }

    /// Entries.
    pub fn entries(&self) -> &[PinEntry] {
        &self.entries
    }

    /// Whether `pin` matches an unexpired entry (every entry is compared).
    pub fn matches(&self, pin: &SpkiPin, now_unix: u64) -> bool {
        let mut ok = subtle::Choice::from(0u8);
        for e in &self.entries {
            let live = e.not_after_unix.is_none_or(|t| now_unix <= t);
            ok |= e.pin.0.ct_eq(&pin.0) & subtle::Choice::from(u8::from(live));
        }
        ok.into()
    }

    /// Whether `pin` is in the set (ignoring expiry).
    pub fn contains(&self, pin: &SpkiPin) -> bool {
        self.entries.iter().any(|e| e.pin.ct_eq(pin))
    }

    /// A replacement pin set must have a strictly greater generation, or the
    /// same generation with identical content (rollback and same-generation
    /// conflicts are rejected).
    pub fn check_successor(&self, next: &ManagerPins) -> Result<(), WireError> {
        if next.generation > self.generation || (next.generation == self.generation && next == self) {
            Ok(())
        } else if next.generation == self.generation {
            Err(WireError::Rejected("pin_generation_conflict"))
        } else {
            Err(WireError::Rejected("pin_generation_rollback"))
        }
    }
}

/// The ring crypto provider (the only provider SpudGuard uses).
#[allow(deprecated)] // rustls 0.23.48 deprecated ring for PQ; ring stays pinned for offline reproducible builds without aws-lc-rs/CMake.
pub fn provider() -> Arc<CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

/// A trust store holding only the given private CA certificates.
pub fn root_store(ca_roots: &[CertificateDer<'static>]) -> Result<Arc<RootCertStore>, WireError> {
    if ca_roots.is_empty() || ca_roots.len() > MAX_CA_CERTS {
        return Err(WireError::Tls("ca_roots"));
    }
    let mut store = RootCertStore::empty();
    for c in ca_roots {
        store.add(c.clone()).map_err(|_| WireError::Tls("ca_roots"))?;
    }
    Ok(Arc::new(store))
}

/// Manager-side verifier on the agent: CA chain + name + validity (rustls) plus the pin set.
#[derive(Debug)]
pub struct PinnedServerVerifier {
    inner: Arc<WebPkiServerVerifier>,
    pins: ManagerPins,
}

impl PinnedServerVerifier {
    /// Build from the private CA and the pin set.
    pub fn new(ca_roots: &[CertificateDer<'static>], pins: ManagerPins) -> Result<Arc<Self>, WireError> {
        let inner = WebPkiServerVerifier::builder_with_provider(root_store(ca_roots)?, provider())
            .build()
            .map_err(|_| WireError::Tls("verifier_build"))?;
        Ok(Arc::new(PinnedServerVerifier { inner, pins }))
    }
}

impl ServerCertVerifier for PinnedServerVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, TlsError> {
        // CA, validity period, key usage and name first: a right pin under the wrong CA fails here.
        self.inner.verify_server_cert(end_entity, intermediates, server_name, ocsp_response, now)?;
        let pin =
            SpkiPin::from_cert(end_entity).map_err(|_| TlsError::InvalidCertificate(CertificateError::BadEncoding))?;
        if !self.pins.matches(&pin, now.as_secs()) {
            tracing::warn!(code = "manager_pin_mismatch", generation = self.pins.generation, "tls");
            return Err(TlsError::InvalidCertificate(CertificateError::ApplicationVerificationFailure));
        }
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        // Unreachable: TLS 1.2 is not offered (and not compiled into rustls here).
        self.inner.verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        self.inner.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.inner.supported_verify_schemes()
    }
}

/// Source of device enrollment status for the client verifier. Must be fast
/// and non-blocking (it runs inside the TLS handshake).
pub trait DevicePins: Send + Sync + fmt::Debug {
    /// Current status of a device identity.
    fn device_status(&self, device: &DeviceId) -> DeviceStatus;
}

/// Which listener a server config is for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ClientAuthMode {
    /// Telemetry: CA-valid **and** enrolled, active device pin.
    Telemetry,
    /// Enrollment: CA-valid and not fenced (the grant authorizes the rest).
    Enrollment,
}

impl ClientAuthMode {
    /// ALPN identifier for this mode.
    pub fn alpn(self) -> &'static [u8] {
        match self {
            ClientAuthMode::Telemetry => ALPN_WIRE,
            ClientAuthMode::Enrollment => ALPN_ENROLL,
        }
    }
}

/// Device verifier on the manager: CA chain + validity (rustls) plus the device pin directory.
#[derive(Debug)]
pub struct PinnedClientVerifier {
    inner: Arc<dyn ClientCertVerifier>,
    devices: Arc<dyn DevicePins>,
    mode: ClientAuthMode,
}

impl PinnedClientVerifier {
    /// Build from the private CA and the device directory.
    pub fn new(
        ca_roots: &[CertificateDer<'static>],
        devices: Arc<dyn DevicePins>,
        mode: ClientAuthMode,
    ) -> Result<Arc<Self>, WireError> {
        let inner = WebPkiClientVerifier::builder_with_provider(root_store(ca_roots)?, provider())
            .build()
            .map_err(|_| WireError::Tls("verifier_build"))?;
        Ok(Arc::new(PinnedClientVerifier { inner, devices, mode }))
    }
}

impl ClientCertVerifier for PinnedClientVerifier {
    fn offer_client_auth(&self) -> bool {
        true
    }

    fn client_auth_mandatory(&self) -> bool {
        true
    }

    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        self.inner.root_hint_subjects()
    }

    fn verify_client_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        now: UnixTime,
    ) -> Result<ClientCertVerified, TlsError> {
        self.inner.verify_client_cert(end_entity, intermediates, now)?;
        let device = SpkiPin::from_cert(end_entity)
            .map_err(|_| TlsError::InvalidCertificate(CertificateError::BadEncoding))?
            .device_id();
        let status = self.devices.device_status(&device);
        let allowed = match self.mode {
            ClientAuthMode::Telemetry => status == DeviceStatus::Active,
            ClientAuthMode::Enrollment => status != DeviceStatus::Fenced,
        };
        if !allowed {
            tracing::warn!(code = "device_pin_refused", status = status.code(), "tls");
            return Err(TlsError::InvalidCertificate(CertificateError::ApplicationVerificationFailure));
        }
        Ok(ClientCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        self.inner.verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        self.inner.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.inner.supported_verify_schemes()
    }
}

/// Agent client config: TLS 1.3 only, pinned manager, mandatory client
/// certificate, no resumption, no early data, one ALPN.
pub fn client_config(
    ca_roots: &[CertificateDer<'static>],
    pins: ManagerPins,
    chain: Vec<CertificateDer<'static>>,
    key: PrivateKeyDer<'static>,
    alpn: &[u8],
) -> Result<Arc<ClientConfig>, WireError> {
    if chain.is_empty() || chain.len() > MAX_CHAIN_CERTS {
        return Err(WireError::Tls("client_chain"));
    }
    let verifier = PinnedServerVerifier::new(ca_roots, pins)?;
    let mut cfg = ClientConfig::builder_with_provider(provider())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|_| WireError::Tls("tls_versions"))?
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_client_auth_cert(chain, key)
        .map_err(|_| WireError::Tls("client_key"))?;
    cfg.alpn_protocols = vec![alpn.to_vec()];
    cfg.resumption = rustls::client::Resumption::disabled();
    cfg.enable_early_data = false;
    Ok(Arc::new(cfg))
}

/// Manager server config for one listener mode: TLS 1.3 only, mandatory
/// pinned client certificates, no tickets, no session cache, no early data.
pub fn server_config(
    ca_roots: &[CertificateDer<'static>],
    chain: Vec<CertificateDer<'static>>,
    key: PrivateKeyDer<'static>,
    devices: Arc<dyn DevicePins>,
    mode: ClientAuthMode,
) -> Result<Arc<ServerConfig>, WireError> {
    if chain.is_empty() || chain.len() > MAX_CHAIN_CERTS {
        return Err(WireError::Tls("server_chain"));
    }
    let verifier = PinnedClientVerifier::new(ca_roots, devices, mode)?;
    let mut cfg = ServerConfig::builder_with_provider(provider())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|_| WireError::Tls("tls_versions"))?
        .with_client_cert_verifier(verifier)
        .with_single_cert(chain, key)
        .map_err(|_| WireError::Tls("server_key"))?;
    cfg.alpn_protocols = vec![mode.alpn().to_vec()];
    cfg.max_early_data_size = 0;
    cfg.send_tls13_tickets = 0;
    cfg.session_storage = Arc::new(NoServerSessionStorage {});
    Ok(Arc::new(cfg))
}

/// Parse a bounded PEM certificate bundle (1..=8 certificates).
pub fn certs_from_pem(pem: &[u8]) -> Result<Vec<CertificateDer<'static>>, WireError> {
    if pem.len() > MAX_PEM_BYTES {
        return Err(WireError::Tls("pem_too_large"));
    }
    let mut out = Vec::new();
    for c in CertificateDer::pem_slice_iter(pem) {
        let c = c.map_err(|_| WireError::Tls("pem_certificates"))?;
        out.push(c);
        if out.len() > MAX_CHAIN_CERTS {
            return Err(WireError::Tls("pem_certificates"));
        }
    }
    if out.is_empty() {
        return Err(WireError::Tls("pem_certificates"));
    }
    Ok(out)
}

/// Parse one bounded PEM private key.
pub fn private_key_from_pem(pem: &[u8]) -> Result<PrivateKeyDer<'static>, WireError> {
    if pem.len() > MAX_PEM_BYTES {
        return Err(WireError::Tls("pem_too_large"));
    }
    PrivateKeyDer::from_pem_slice(pem).map_err(|_| WireError::Tls("pem_private_key"))
}

/// Post-handshake checks both sides run: TLS 1.3, a full (non-resumed)
/// handshake, and the expected ALPN.
pub fn check_session(state: &rustls::CommonState, alpn: &[u8]) -> Result<(), WireError> {
    if state.protocol_version() != Some(ProtocolVersion::TLSv1_3) {
        return Err(WireError::Tls("tls_version"));
    }
    if !matches!(state.handshake_kind(), Some(HandshakeKind::Full | HandshakeKind::FullWithHelloRetryRequest)) {
        return Err(WireError::Tls("tls_resumed"));
    }
    if state.alpn_protocol() != Some(alpn) {
        return Err(WireError::Tls("alpn_mismatch"));
    }
    Ok(())
}

/// Pin of the peer's leaf certificate (after a completed handshake).
pub fn peer_pin(state: &rustls::CommonState) -> Result<SpkiPin, WireError> {
    let leaf = state
        .peer_certificates()
        .and_then(<[CertificateDer<'static>]>::first)
        .ok_or(WireError::Tls("no_peer_certificate"))?;
    SpkiPin::from_cert(leaf)
}

/// 32-byte RFC 5705/8446 exporter value binding a proof to this TLS session.
pub fn channel_binding<D>(conn: &rustls::ConnectionCommon<D>) -> Result<[u8; 32], WireError> {
    conn.export_keying_material([0u8; 32], ENROLL_EXPORTER_LABEL, None).map_err(|_| WireError::Tls("channel_binding"))
}

/// The clear v2 session ID, from the current pinned telemetry connection.
/// The caller checks the enrolled peer identity and the negotiated HELLO version.
pub fn clear_delivery_session_id<D>(conn: &rustls::ConnectionCommon<D>) -> Result<[u8; 16], WireError> {
    check_session(conn, ALPN_WIRE)?;
    conn.export_keying_material([0u8; 16], CLEAR_DELIVERY_EXPORTER_LABEL, None)
        .map_err(|_| WireError::Tls("clear_delivery_session_id"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pin(b: u8) -> SpkiPin {
        SpkiPin::from_bytes([b; 32])
    }

    #[test]
    fn pin_set_rules() {
        assert!(ManagerPins::new(0, vec![PinEntry { pin: pin(1), not_after_unix: None }]).is_err());
        assert!(ManagerPins::new(1, vec![]).is_err());
        let both_permanent = ManagerPins::new(
            2,
            vec![PinEntry { pin: pin(1), not_after_unix: None }, PinEntry { pin: pin(2), not_after_unix: None }],
        );
        assert_eq!(both_permanent.unwrap_err().code(), "pin_rotation_expiry");
        let dup = ManagerPins::new(
            2,
            vec![PinEntry { pin: pin(1), not_after_unix: Some(5) }, PinEntry { pin: pin(1), not_after_unix: None }],
        );
        assert_eq!(dup.unwrap_err().code(), "pin_set");
        let three = ManagerPins::new(
            2,
            vec![
                PinEntry { pin: pin(1), not_after_unix: Some(5) },
                PinEntry { pin: pin(2), not_after_unix: None },
                PinEntry { pin: pin(3), not_after_unix: None },
            ],
        );
        assert!(three.is_err());
    }

    #[test]
    fn staged_rotation_pin_expires() {
        let set = ManagerPins::new(
            2,
            vec![PinEntry { pin: pin(1), not_after_unix: Some(100) }, PinEntry { pin: pin(2), not_after_unix: None }],
        )
        .unwrap();
        assert!(set.matches(&pin(1), 100));
        assert!(!set.matches(&pin(1), 101));
        assert!(set.matches(&pin(2), u64::MAX));
        assert!(!set.matches(&pin(3), 0));
        assert!(set.contains(&pin(1)));
    }

    #[test]
    fn pin_generation_rollback_and_conflict_rejected() {
        let g1 = ManagerPins::single(pin(1));
        let g2 = ManagerPins::new(2, vec![PinEntry { pin: pin(2), not_after_unix: None }]).unwrap();
        g1.check_successor(&g2).unwrap();
        g1.check_successor(&g1).unwrap();
        assert_eq!(g2.check_successor(&g1).unwrap_err().code(), "pin_generation_rollback");
        let g1b = ManagerPins::single(pin(3));
        assert_eq!(g1.check_successor(&g1b).unwrap_err().code(), "pin_generation_conflict");
    }

    #[test]
    fn pem_bounds() {
        assert_eq!(certs_from_pem(b"").unwrap_err().code(), "pem_certificates");
        assert_eq!(certs_from_pem(&vec![b'a'; MAX_PEM_BYTES + 1]).unwrap_err().code(), "pem_too_large");
        assert_eq!(
            private_key_from_pem(b"-----BEGIN PRIVATE KEY-----\n!!\n-----END PRIVATE KEY-----\n").unwrap_err().code(),
            "pem_private_key"
        );
        assert_eq!(root_store(&[]).unwrap_err().code(), "ca_roots");
    }

    #[test]
    fn pin_hex_roundtrip() {
        let p = SpkiPin::from_spki_der(b"x");
        assert_eq!(SpkiPin::parse(&p.to_hex()).unwrap(), p);
        assert!(SpkiPin::parse("zz").is_err());
        assert_eq!(p.device_id(), DeviceId::from_spki_der(b"x"));
    }
}
