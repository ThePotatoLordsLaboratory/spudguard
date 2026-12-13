//! Real rustls handshakes pumped through in-memory buffers; no sockets or PKI files.
#![forbid(unsafe_code)]
use rcgen::{BasicConstraints, CertificateParams, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair, KeyUsagePurpose};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
use spud_wire::{
    ids::{DeviceId, DeviceStatus},
    limits::{ALPN_ENROLL, ALPN_WIRE},
    tls::*,
};
use std::{io::Cursor, sync::Arc};
#[derive(Debug)]
struct Devices {
    id: DeviceId,
    active: bool,
}
impl DevicePins for Devices {
    fn device_status(&self, id: &DeviceId) -> DeviceStatus {
        if self.active && *id == self.id { DeviceStatus::Active } else { DeviceStatus::Fenced }
    }
}
struct Pki {
    ca: CertificateDer<'static>,
    server: CertificateDer<'static>,
    server_key: Vec<u8>,
    client: CertificateDer<'static>,
    client_key: Vec<u8>,
}
fn pki() -> Pki {
    let mut ca = CertificateParams::new(Vec::<String>::new()).unwrap();
    ca.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::DigitalSignature];
    let key = KeyPair::generate().unwrap();
    let cert = ca.self_signed(&key).unwrap();
    let issuer = Issuer::new(ca, key);
    let mut leaf = CertificateParams::new(vec!["manager.test".into()]).unwrap();
    leaf.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    leaf.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth, ExtendedKeyUsagePurpose::ClientAuth];
    let sk = KeyPair::generate().unwrap();
    let server = leaf.signed_by(&sk, &issuer).unwrap();
    let ck = KeyPair::generate().unwrap();
    let client = leaf.signed_by(&ck, &issuer).unwrap();
    Pki {
        ca: cert.der().clone(),
        server: server.der().clone(),
        server_key: sk.serialize_der(),
        client: client.der().clone(),
        client_key: ck.serialize_der(),
    }
}
fn key(bytes: &[u8]) -> PrivateKeyDer<'static> {
    PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(bytes.to_vec()))
}
fn pump(client: Arc<rustls::ClientConfig>, server: Arc<rustls::ServerConfig>, name: &'static str) -> bool {
    handshake(client, server, name).is_some()
}

fn handshake(
    client: Arc<rustls::ClientConfig>,
    server: Arc<rustls::ServerConfig>,
    name: &'static str,
) -> Option<(rustls::ClientConnection, rustls::ServerConnection)> {
    let (c, s) = raw_handshake(client, server, name)?;
    check_session(&c, ALPN_WIRE).ok()?;
    check_session(&s, ALPN_WIRE).ok()?;
    Some((c, s))
}

/// The handshake alone, without the post-handshake session checks.
fn raw_handshake(
    client: Arc<rustls::ClientConfig>,
    server: Arc<rustls::ServerConfig>,
    name: &'static str,
) -> Option<(rustls::ClientConnection, rustls::ServerConnection)> {
    let mut c = rustls::ClientConnection::new(client, ServerName::try_from(name).unwrap()).unwrap();
    let mut s = rustls::ServerConnection::new(server).unwrap();
    for _ in 0..32 {
        let mut bytes = Vec::new();
        if c.write_tls(&mut bytes).is_err() {
            return None;
        }
        if !bytes.is_empty() && (s.read_tls(&mut Cursor::new(bytes)).is_err() || s.process_new_packets().is_err()) {
            return None;
        }
        let mut bytes = Vec::new();
        if s.write_tls(&mut bytes).is_err() {
            return None;
        }
        if !bytes.is_empty() && (c.read_tls(&mut Cursor::new(bytes)).is_err() || c.process_new_packets().is_err()) {
            return None;
        }
        if !c.is_handshaking() && !s.is_handshaking() {
            return Some((c, s));
        }
    }
    None
}
#[test]
fn mutual_tls_requires_ca_pin_name_active_device_and_alpn() {
    let p = pki();
    let pin = SpkiPin::from_cert(&p.server).unwrap();
    let id = SpkiPin::from_cert(&p.client).unwrap().device_id();
    let server = |active| {
        server_config(
            std::slice::from_ref(&p.ca),
            vec![p.server.clone()],
            key(&p.server_key),
            Arc::new(Devices { id, active }),
            ClientAuthMode::Telemetry,
        )
        .unwrap()
    };
    let client = |roots: Vec<CertificateDer<'static>>, pins, alpn| {
        client_config(&roots, ManagerPins::single(pins), vec![p.client.clone()], key(&p.client_key), alpn).unwrap()
    };
    assert!(pump(client(vec![p.ca.clone()], pin, ALPN_WIRE), server(true), "manager.test"));
    assert!(!pump(client(vec![p.ca.clone()], SpkiPin::from_bytes([0; 32]), ALPN_WIRE), server(true), "manager.test"));
    assert!(!pump(client(vec![pki().ca], pin, ALPN_WIRE), server(true), "manager.test"));
    assert!(!pump(client(vec![p.ca.clone()], pin, ALPN_WIRE), server(true), "wrong.test"));
    assert!(!pump(client(vec![p.ca.clone()], pin, ALPN_WIRE), server(false), "manager.test"));
    assert!(!pump(client(vec![p.ca.clone()], pin, b"wrong/1"), server(true), "manager.test"));
    let mut roots = rustls::RootCertStore::empty();
    roots.add(p.ca.clone()).unwrap();
    let mut no_cert = rustls::ClientConfig::builder_with_provider(provider())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    no_cert.alpn_protocols = vec![ALPN_WIRE.to_vec()];
    assert!(!pump(Arc::new(no_cert), server(true), "manager.test"));
}

#[test]
fn clear_delivery_exporter_agrees_on_both_ends_and_changes_on_reconnect() {
    let p = pki();
    let pin = SpkiPin::from_cert(&p.server).unwrap();
    let id = SpkiPin::from_cert(&p.client).unwrap().device_id();
    let roots = std::slice::from_ref(&p.ca);
    let client =
        client_config(roots, ManagerPins::single(pin), vec![p.client.clone()], key(&p.client_key), ALPN_WIRE).unwrap();
    let server = server_config(
        roots,
        vec![p.server.clone()],
        key(&p.server_key),
        Arc::new(Devices { id, active: true }),
        ClientAuthMode::Telemetry,
    )
    .unwrap();
    let current = || {
        let (c, s) = handshake(client.clone(), server.clone(), "manager.test").unwrap();
        let session_id = clear_delivery_session_id(&c).unwrap();
        assert_eq!(session_id, clear_delivery_session_id(&s).unwrap());
        assert_eq!(
            session_id,
            c.export_keying_material([0; 16], b"EXPORTER-spudguard-clear-delivery-v1", None).unwrap(),
        );
        session_id
    };
    assert_ne!(current(), current());
}

/// A directory that reports one status for one identity and `Unknown` for every other.
#[derive(Debug)]
struct Directory {
    id: DeviceId,
    status: DeviceStatus,
}
impl DevicePins for Directory {
    fn device_status(&self, id: &DeviceId) -> DeviceStatus {
        if *id == self.id { self.status } else { DeviceStatus::Unknown }
    }
}

#[test]
fn session_without_alpn_completes_the_handshake_but_fails_the_session_check() {
    let p = pki();
    let roots = std::slice::from_ref(&p.ca);
    let pin = SpkiPin::from_cert(&p.server).unwrap();
    let id = SpkiPin::from_cert(&p.client).unwrap().device_id();
    let server = server_config(
        roots,
        vec![p.server.clone()],
        key(&p.server_key),
        Arc::new(Directory { id, status: DeviceStatus::Active }),
        ClientAuthMode::Telemetry,
    )
    .unwrap();
    let client = client_config(roots, ManagerPins::single(pin), vec![p.client.clone()], key(&p.client_key), ALPN_WIRE);
    let mut no_alpn = (*client.unwrap()).clone();
    no_alpn.alpn_protocols.clear();
    let (c, s) = raw_handshake(Arc::new(no_alpn), server, "manager.test").expect("rustls completes without ALPN");
    assert_eq!(check_session(&s, ALPN_WIRE).unwrap_err().code(), "alpn_mismatch");
    assert_eq!(check_session(&c, ALPN_WIRE).unwrap_err().code(), "alpn_mismatch");
    assert_eq!(clear_delivery_session_id(&s).unwrap_err().code(), "alpn_mismatch");
}

#[test]
fn enrollment_and_telemetry_listeners_admit_only_their_own_alpn_and_device_status() {
    let p = pki();
    let roots = std::slice::from_ref(&p.ca);
    let pin = SpkiPin::from_cert(&p.server).unwrap();
    let id = SpkiPin::from_cert(&p.client).unwrap().device_id();
    let server = |mode, status| {
        server_config(roots, vec![p.server.clone()], key(&p.server_key), Arc::new(Directory { id, status }), mode)
            .unwrap()
    };
    let client = |alpn: &[u8]| {
        client_config(roots, ManagerPins::single(pin), vec![p.client.clone()], key(&p.client_key), alpn).unwrap()
    };
    let enroll = |status| {
        let (c, s) = raw_handshake(client(ALPN_ENROLL), server(ClientAuthMode::Enrollment, status), "manager.test")?;
        check_session(&c, ALPN_ENROLL).ok()?;
        check_session(&s, ALPN_ENROLL).ok()?;
        Some((channel_binding(&c).ok()?, channel_binding(&s).ok()?))
    };
    let (c, s) = enroll(DeviceStatus::Unknown).expect("a CA-valid unknown device may enroll");
    assert_eq!(c, s);
    assert!(enroll(DeviceStatus::Active).is_some());
    assert!(enroll(DeviceStatus::Fenced).is_none());
    // Each listener refuses the other's ALPN during the handshake.
    let enroll_listener = server(ClientAuthMode::Enrollment, DeviceStatus::Unknown);
    assert!(raw_handshake(client(ALPN_WIRE), enroll_listener, "manager.test").is_none());
    let telemetry_listener = server(ClientAuthMode::Telemetry, DeviceStatus::Active);
    assert!(raw_handshake(client(ALPN_ENROLL), telemetry_listener, "manager.test").is_none());
    // Telemetry admits only an enrolled, active device.
    assert!(pump(client(ALPN_WIRE), server(ClientAuthMode::Telemetry, DeviceStatus::Active), "manager.test"));
    assert!(!pump(client(ALPN_WIRE), server(ClientAuthMode::Telemetry, DeviceStatus::Unknown), "manager.test"));
}
