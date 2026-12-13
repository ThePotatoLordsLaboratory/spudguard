//! Client enrollment against an in-process test peer on loopback that plays
//! the manager's enrollment listener exactly as `spud_wire::enroll` specifies
//! (TLS 1.3 + enroll ALPN, exporter-bound proof, two-signature grant). No
//! real manager, PKI or host is involved; all names are `example.test`.
#![forbid(unsafe_code)]
use base64::Engine as _;
use futures::{SinkExt, StreamExt};
use rcgen::{BasicConstraints, CertificateParams, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use spud_agent::enroll::{Config, Enrollment, RECORD_NAME, enroll};
use spud_wire::{
    codec::WireCodec,
    enroll::{DeviceKey, Ed25519GrantAuthority, GRANT_SCHEMA, Grant, GrantSignature, SignedGrant, verify_enroll},
    ids::{AssetId, DeviceId, DeviceStatus},
    limits::ALPN_ENROLL,
    msg::{Enrolled, GoAway, Message},
    tls::{ClientAuthMode, DevicePins, SpkiPin},
};
use std::{
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    sync::Arc,
};
use tokio_util::codec::Framed;

fn private() -> tempfile::TempDir {
    tempfile::Builder::new().permissions(std::fs::Permissions::from_mode(0o700)).tempdir().unwrap()
}
fn file(p: &Path, b: &[u8]) {
    std::fs::write(p, b).unwrap();
    std::fs::set_permissions(p, std::fs::Permissions::from_mode(0o600)).unwrap();
}
fn now_ms() -> i64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_millis() as i64
}
fn pem(label: &str, der: &[u8]) -> String {
    let b64 = base64::engine::general_purpose::STANDARD.encode(der);
    let body: Vec<String> = b64.as_bytes().chunks(64).map(|c| String::from_utf8(c.to_vec()).unwrap()).collect();
    format!("-----BEGIN {label}-----\n{}\n-----END {label}-----\n", body.join("\n"))
}

#[derive(Debug)]
struct AnyDevice;
impl DevicePins for AnyDevice {
    fn device_status(&self, _: &DeviceId) -> DeviceStatus {
        DeviceStatus::Unknown
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Reply {
    Honest,
    OtherEpoch,
    OtherAsset,
    OtherDevice,
    OtherPinGeneration,
}

struct Lab {
    dir: tempfile::TempDir,
    ca: CertificateDer<'static>,
    manager_chain: Vec<CertificateDer<'static>>,
    manager_key: Vec<u8>,
    manager_pin: SpkiPin,
    issuer: Issuer<'static, KeyPair>,
    device: DeviceKey,
    authorities: [DeviceKey; 2],
}

impl Lab {
    fn new() -> Self {
        let mut ca = CertificateParams::new(Vec::<String>::new()).unwrap();
        ca.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        let ca_key = KeyPair::generate().unwrap();
        let ca_cert = ca.self_signed(&ca_key).unwrap();
        let issuer = Issuer::new(ca, ca_key);
        let mut m = CertificateParams::new(vec!["manager.example.test".into()]).unwrap();
        m.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        let mk = KeyPair::generate().unwrap();
        let mc = m.signed_by(&mk, &issuer).unwrap();
        let manager_pin = SpkiPin::from_cert(mc.der()).unwrap();
        Lab {
            dir: private(),
            ca: ca_cert.der().clone(),
            manager_chain: vec![mc.der().clone()],
            manager_key: mk.serialize_der(),
            manager_pin,
            issuer,
            device: DeviceKey::from_seed(&[3; 32]),
            authorities: [DeviceKey::from_seed(&[7; 32]), DeviceKey::from_seed(&[9; 32])],
        }
    }
    /// Device certificate issued by the test CA for `key`.
    fn device_cert(&self, key: &DeviceKey) -> CertificateDer<'static> {
        let der = key.to_pkcs8_der();
        let kp =
            KeyPair::from_pkcs8_der_and_sign_algo(&PrivatePkcs8KeyDer::from(der.to_vec()), &rcgen::PKCS_ED25519).unwrap();
        let mut p = CertificateParams::new(vec!["agent.example.test".into()]).unwrap();
        p.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
        p.signed_by(&kp, &self.issuer).unwrap().der().clone()
    }
    fn grant(&self, manager_pin: &SpkiPin, signers: usize) -> SignedGrant {
        let grant = Grant {
            schema: GRANT_SCHEMA.into(),
            grant_id: uuid::Uuid::new_v4().hyphenated().to_string(),
            asset_id: AssetId::new("asset-1").unwrap(),
            device_key: self.device.public_key_hex(),
            manager_pin: manager_pin.to_hex(),
            epoch: 3,
            pin_generation: 1,
            issued_at_ms: now_ms() - 1000,
            expires_at_ms: now_ms() + 3_600_000,
        };
        let bytes = grant.signing_bytes().unwrap();
        let signatures = ["k-admin", "k-act"]
            .iter()
            .zip(&self.authorities)
            .take(signers)
            .map(|(id, k)| GrantSignature { key_id: (*id).into(), signature: hex::encode(k.sign(&bytes)) })
            .collect();
        SignedGrant { grant, signatures }
    }
    /// Write the agent-side files and config for `port`.
    fn config(&self, port: u16, cert_key: &DeviceKey, trusted_pin: &SpkiPin, grant: &SignedGrant) -> (Config, PathBuf) {
        let d = self.dir.path();
        let state = d.join("state");
        if !state.exists() {
            std::fs::create_dir(&state).unwrap();
            std::fs::set_permissions(&state, std::fs::Permissions::from_mode(0o700)).unwrap();
        }
        file(&d.join("ca.pem"), pem("CERTIFICATE", &self.ca).as_bytes());
        file(&d.join("device.pem"), pem("CERTIFICATE", &self.device_cert(cert_key)).as_bytes());
        file(&d.join("device.key"), pem("PRIVATE KEY", &self.device.to_pkcs8_der()).as_bytes());
        file(&d.join("grant.json"), &spud_proto::canonical::to_vec_serialize(grant).unwrap());
        let text = format!(
            "state_dir={:?}\naddress='127.0.0.1:{port}'\nserver_name='manager.example.test'\nca_file={:?}\ncertificate_file={:?}\ndevice_key_file={:?}\ngrant_file={:?}\nmanager_spki_pin='{}'\npin_generation=1\n",
            state,
            d.join("ca.pem"),
            d.join("device.pem"),
            d.join("device.key"),
            d.join("grant.json"),
            trusted_pin.to_hex()
        );
        let path = d.join("enroll.toml");
        file(&path, text.as_bytes());
        (Config::load(&path).unwrap(), path)
    }
    fn state(&self) -> PathBuf {
        self.dir.path().join("state")
    }
    /// Start the one-connection test peer. Returns its port and a handle whose
    /// result says what the peer observed.
    fn peer(&self, reply: Reply) -> (u16, std::thread::JoinHandle<Result<(), String>>) {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = spud_wire::tls::server_config(
            std::slice::from_ref(&self.ca),
            self.manager_chain.clone(),
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(self.manager_key.clone())),
            Arc::new(AnyDevice),
            ClientAuthMode::Enrollment,
        )
        .unwrap();
        let authority = Ed25519GrantAuthority::new(
            [
                ("k-admin".to_owned(), self.authorities[0].public_key()),
                ("k-act".to_owned(), self.authorities[1].public_key()),
            ],
            2,
        )
        .unwrap();
        let pin = self.manager_pin;
        let handle = std::thread::spawn(move || {
            let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
            rt.block_on(async move {
                let listener = tokio::net::TcpListener::from_std(listener).unwrap();
                let (io, _) = tokio::time::timeout(std::time::Duration::from_secs(20), listener.accept())
                    .await
                    .map_err(|_| "no_connection".to_string())?
                    .map_err(|e| e.to_string())?;
                let tls = tokio_rustls::TlsAcceptor::from(server).accept(io).await.map_err(|_| "handshake".to_string())?;
                let (_, conn) = tls.get_ref();
                spud_wire::tls::check_session(conn, ALPN_ENROLL).map_err(|e| e.code().to_string())?;
                let binding = spud_wire::tls::channel_binding(conn).unwrap();
                let peer = spud_wire::tls::peer_pin(conn).unwrap().device_id();
                let mut framed = Framed::new(tls, WireCodec::default());
                let Some(Ok(Message::Enroll(req))) = framed.next().await else {
                    return Err("no_enroll".into());
                };
                let verified = match verify_enroll(&req, &peer, &binding, &authority, &pin, now_ms()) {
                    Ok(v) => v,
                    Err(e) => {
                        let _ = framed.send(Message::GoAway(GoAway { code: e.code().into() })).await;
                        return Err(e.code().to_string());
                    }
                };
                let mut out = Enrolled {
                    device: verified.device,
                    asset_id: verified.asset_id,
                    epoch: verified.epoch,
                    pin_generation: verified.pin_generation,
                };
                match reply {
                    Reply::Honest => {}
                    Reply::OtherEpoch => out.epoch += 1,
                    Reply::OtherAsset => out.asset_id = AssetId::new("asset-2").unwrap(),
                    Reply::OtherDevice => out.device = DeviceKey::from_seed(&[4; 32]).device_id(),
                    Reply::OtherPinGeneration => out.pin_generation += 1,
                }
                framed.send(Message::Enrolled(out)).await.map_err(|e| e.code().to_string())?;
                Ok(())
            })
        });
        (port, handle)
    }
}

fn closed_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port()
}

#[test]
fn operator_command_enrolls_and_stores_identity_privately_once() {
    let lab = Lab::new();
    let (port, peer) = lab.peer(Reply::Honest);
    let grant = lab.grant(&lab.manager_pin, 2);
    let (_, path) = lab.config(port, &lab.device, &lab.manager_pin, &grant);
    let run = || {
        std::process::Command::new(env!("CARGO_BIN_EXE_spud-agent"))
            .arg("--config")
            .arg(&path)
            .arg("--enroll")
            .output()
            .unwrap()
    };
    let out = run();
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    peer.join().unwrap().unwrap();
    let record_path = lab.state().join(RECORD_NAME);
    let mode = std::fs::metadata(&record_path).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o600);
    let record = Enrollment::load(&lab.state()).unwrap().unwrap();
    assert_eq!(record.device, lab.device.device_id().to_string());
    assert_eq!(record.asset_id, "asset-1");
    assert_eq!(record.epoch, 3);
    assert_eq!(record.pin_generation, 1);
    assert_eq!(record.manager_pin, lab.manager_pin.to_hex());
    assert_eq!(record.grant_sha256, grant.grant.digest().unwrap().to_string());
    // No key material or grant signature in the stored record.
    let text = std::fs::read_to_string(&record_path).unwrap();
    for s in &grant.signatures {
        assert!(!text.contains(&s.signature));
    }
    // Never re-enrolls over an existing record (and never connects to try).
    let out = run();
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("already_enrolled"));
    // The service refuses to run under a different identity than enrolled.
    assert!(spud_agent::service::check_enrollment(&lab.state(), &record.device, 3).is_ok());
    assert_eq!(
        spud_agent::service::check_enrollment(&lab.state(), &"01".repeat(32), 3).unwrap_err().code(),
        "enrollment_mismatch"
    );
    assert!(spud_agent::service::check_enrollment(&lab.state(), &record.device, 4).is_err());
}

#[test]
fn tampered_enrolled_reply_is_refused_and_nothing_is_stored() {
    for reply in [Reply::OtherEpoch, Reply::OtherAsset, Reply::OtherDevice, Reply::OtherPinGeneration] {
        let lab = Lab::new();
        let (port, peer) = lab.peer(reply);
        let grant = lab.grant(&lab.manager_pin, 2);
        let (cfg, _) = lab.config(port, &lab.device, &lab.manager_pin, &grant);
        let err = enroll(&cfg, now_ms()).unwrap_err();
        let _ = peer.join().unwrap();
        // Reply validation or our own check; either way it is a refusal.
        assert!(
            ["enrolled_reply_mismatch", "invalid_epoch"].contains(&err.code()),
            "{reply:?}: {}",
            err.code()
        );
        assert!(Enrollment::load(&lab.state()).unwrap().is_none(), "{reply:?}");
    }
}

#[test]
fn wrong_manager_pin_fails_the_handshake_and_stores_nothing() {
    let lab = Lab::new();
    let (port, peer) = lab.peer(Reply::Honest);
    // The agent trusts a different pin (and holds a grant naming it), so the
    // real manager certificate is refused during the TLS handshake.
    let other = SpkiPin::from_bytes([0xab; 32]);
    let grant = lab.grant(&other, 2);
    let (cfg, _) = lab.config(port, &lab.device, &other, &grant);
    assert_eq!(enroll(&cfg, now_ms()).unwrap_err().code(), "tls_handshake");
    assert!(peer.join().unwrap().is_err());
    assert!(Enrollment::load(&lab.state()).unwrap().is_none());
}

#[test]
fn local_refusals_happen_before_any_connection() {
    let lab = Lab::new();
    let port = closed_port();
    // Grant names a manager pin the agent does not trust.
    let grant = lab.grant(&SpkiPin::from_bytes([0xcd; 32]), 2);
    let (cfg, _) = lab.config(port, &lab.device, &lab.manager_pin, &grant);
    assert_eq!(enroll(&cfg, now_ms()).unwrap_err().code(), "grant_manager_pin");
    // Certificate issued for a different key than the device key file.
    let grant = lab.grant(&lab.manager_pin, 2);
    let (cfg, _) = lab.config(port, &DeviceKey::from_seed(&[5; 32]), &lab.manager_pin, &grant);
    assert_eq!(enroll(&cfg, now_ms()).unwrap_err().code(), "certificate_key_mismatch");
    // Expired by the local clock.
    let (cfg, _) = lab.config(port, &lab.device, &lab.manager_pin, &grant);
    assert_eq!(enroll(&cfg, grant.grant.expires_at_ms).unwrap_err().code(), "grant_expired");
    // Tampered grant file (content changed after signing) is refused by the
    // peer's authority check: shown below; here a malformed file is local.
    file(&lab.dir.path().join("grant.json"), b"{\"grant\":1}");
    assert_eq!(enroll(&cfg, now_ms()).unwrap_err().code(), "grant_encoding");
    assert!(Enrollment::load(&lab.state()).unwrap().is_none());
}

#[test]
fn under_signed_or_tampered_grant_is_refused_by_the_peer() {
    for tamper in [false, true] {
        let lab = Lab::new();
        let (port, peer) = lab.peer(Reply::Honest);
        let mut grant = lab.grant(&lab.manager_pin, if tamper { 2 } else { 1 });
        if tamper {
            grant.grant.epoch = 9; // signatures no longer cover the content
        }
        let (cfg, _) = lab.config(port, &lab.device, &lab.manager_pin, &grant);
        assert_eq!(enroll(&cfg, now_ms()).unwrap_err().code(), "enroll_refused");
        assert_eq!(peer.join().unwrap().unwrap_err(), "grant_signature");
        assert!(Enrollment::load(&lab.state()).unwrap().is_none());
    }
}
