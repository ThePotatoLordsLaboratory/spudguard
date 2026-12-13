//! Client side of enrollment (`spud-agent --config ENROLL.toml --enroll`).
//!
//! An explicit, operator-run, one-shot command; never automatic, never retried
//! in the background, no trust on first use. It follows `spud_wire::enroll`:
//!
//! 1. Load the owner-provisioned Ed25519 device key (PKCS#8 PEM, owner-only
//!    file) and the device certificate the owner's private CA issued for that
//!    key. The certificate's SPKI must be this key: the TLS identity and the
//!    enrolled identity are the same [`spud_wire::ids::DeviceId`].
//! 2. Load the owner-signed single-use grant and refuse locally, before any
//!    connection, if it names another key, another manager pin, another pin
//!    generation, or has expired by the local clock.
//! 3. Connect to the literal enrollment address with TLS 1.3, ALPN
//!    `spudguard-enroll/1`, the private CA as the only root and the configured
//!    manager SPKI pin (a wrong pin fails the handshake).
//! 4. Send ENROLL with a proof of possession over the RFC 5705 exporter of
//!    this session, then accept exactly one ENROLLED reply that repeats this
//!    device, the grant's asset, epoch and pin generation. Anything else
//!    (GOAWAY, another message, a tampered field, a timeout) is a refusal.
//! 5. Only then write `<state_dir>/enrollment.json` (0600 in a 0700 directory,
//!    atomic replace). An existing record is never overwritten.
//!
//! Nothing secret is logged or stored in the record: it holds identifiers,
//! digests and the pin, not keys or grant signatures.
use crate::error::{AgentError, reject};
use futures::{SinkExt, StreamExt};
use serde::{Deserialize, Serialize};
use spud_wire::{
    codec::WireCodec,
    enroll::{DeviceKey, SignedGrant},
    error::WireError,
    limits::ALPN_ENROLL,
    msg::{Enrolled, Message},
    tls::{ManagerPins, PinEntry, SpkiPin},
};
use std::{
    net::SocketAddr,
    path::{Path, PathBuf},
    time::Duration,
};
use tokio_util::codec::Framed;

/// Record schema.
pub const RECORD_SCHEMA: &str = "spudguard.agent.enrollment.v1";
/// Record file name inside the state directory.
pub const RECORD_NAME: &str = "enrollment.json";
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const ATTEMPT_TIMEOUT: Duration = Duration::from_secs(30);

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    pub state_dir: PathBuf,
    /// Literal enrollment listener address (never resolved from a name).
    pub address: SocketAddr,
    /// Name in the manager certificate.
    pub server_name: String,
    pub ca_file: PathBuf,
    pub certificate_file: PathBuf,
    /// Owner-only PKCS#8 PEM Ed25519 device key.
    pub device_key_file: PathBuf,
    /// Owner-signed grant (canonical JSON `SignedGrant`).
    pub grant_file: PathBuf,
    pub manager_spki_pin: String,
    pub pin_generation: i64,
}

impl Config {
    pub fn load(path: &Path) -> Result<Self, AgentError> {
        let (b, _) = spud_store::fs::read_trusted_config(path, 65536)?;
        let c: Self = toml::from_str(std::str::from_utf8(&b).map_err(|_| reject("enroll_config"))?)
            .map_err(|_| reject("enroll_config"))?;
        c.validate()?;
        Ok(c)
    }
    pub fn validate(&self) -> Result<(), AgentError> {
        if self.address.port() == 0
            || self.pin_generation < 1
            || [&self.state_dir, &self.ca_file, &self.certificate_file, &self.device_key_file, &self.grant_file]
                .iter()
                .any(|p| !p.is_absolute())
        {
            return Err(reject("enroll_config"));
        }
        SpkiPin::parse(&self.manager_spki_pin).map_err(|_| reject("enroll_config"))?;
        rustls::pki_types::ServerName::try_from(self.server_name.clone()).map_err(|_| reject("enroll_config"))?;
        Ok(())
    }
}

/// The stored identity record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Enrollment {
    pub schema: String,
    pub device: String,
    pub asset_id: String,
    pub epoch: i64,
    pub pin_generation: i64,
    pub manager_pin: String,
    pub grant_id: String,
    pub grant_sha256: String,
    pub enrolled_at_ms: i64,
}

impl Enrollment {
    /// Read the record if present. A present but unreadable, unsafe or
    /// malformed record is an error, never treated as absent.
    pub fn load(state_dir: &Path) -> Result<Option<Self>, AgentError> {
        let path = state_dir.join(RECORD_NAME);
        let bytes = match spud_store::fs::read_private_file_bounded(&path, 4096, spud_store::fs::ModeRule::OwnerOnly) {
            Ok(b) => b,
            Err(spud_store::StoreError::Missing) => return Ok(None),
            Err(e) => return Err(e.into()),
        };
        let record: Self = spud_proto::from_slice(&bytes, &spud_proto::strict::Limits::EVENT)
            .map_err(|_| reject("enrollment_record"))?;
        if record.schema != RECORD_SCHEMA {
            return Err(reject("enrollment_record"));
        }
        Ok(Some(record))
    }
}

struct Material {
    key: DeviceKey,
    chain: Vec<rustls::pki_types::CertificateDer<'static>>,
    roots: Vec<rustls::pki_types::CertificateDer<'static>>,
    pin: SpkiPin,
    grant: SignedGrant,
}

fn wire(e: WireError) -> AgentError {
    reject(e.code())
}

fn load_material(cfg: &Config, now_ms: i64) -> Result<Material, AgentError> {
    let (roots, _) = spud_store::fs::read_trusted_config(&cfg.ca_file, 64 * 1024)?;
    let (chain, _) = spud_store::fs::read_trusted_config(&cfg.certificate_file, 64 * 1024)?;
    let pem = zeroize::Zeroizing::new(spud_store::fs::read_private_file_bounded(
        &cfg.device_key_file,
        64 * 1024,
        spud_store::fs::ModeRule::OwnerOnly,
    )?);
    let key = match spud_wire::tls::private_key_from_pem(&pem).map_err(wire)? {
        rustls::pki_types::PrivateKeyDer::Pkcs8(der) => DeviceKey::from_pkcs8_der(der.secret_pkcs8_der()).map_err(wire)?,
        _ => return Err(reject("device_key_der")),
    };
    let chain = spud_wire::tls::certs_from_pem(&chain).map_err(wire)?;
    let roots = spud_wire::tls::certs_from_pem(&roots).map_err(wire)?;
    let leaf = chain.first().ok_or_else(|| reject("client_chain"))?;
    if SpkiPin::from_cert(leaf).map_err(wire)?.device_id() != key.device_id() {
        return Err(reject("certificate_key_mismatch"));
    }
    let pin = SpkiPin::parse(&cfg.manager_spki_pin).map_err(wire)?;
    let (grant_bytes, _) = spud_store::fs::read_trusted_config(&cfg.grant_file, 16 * 1024)?;
    let grant: SignedGrant = spud_proto::from_slice(&grant_bytes, &spud_proto::strict::Limits::EVENT)
        .map_err(|_| reject("grant_encoding"))?;
    grant.validate_shape().map_err(wire)?;
    // Local refusals before any connection (build_enroll repeats the first two).
    let g = &grant.grant;
    if g.device_key != key.public_key_hex() {
        return Err(reject("grant_device_key"));
    }
    if !SpkiPin::parse(&g.manager_pin).map_err(wire)?.ct_eq(&pin) {
        return Err(reject("grant_manager_pin"));
    }
    if g.pin_generation != cfg.pin_generation {
        return Err(reject("grant_pin_generation"));
    }
    if now_ms >= g.expires_at_ms {
        return Err(reject("grant_expired"));
    }
    Ok(Material { key, chain, roots, pin, grant })
}

/// Perform enrollment and store the record. Returns the stored record.
pub fn enroll(cfg: &Config, now_ms: i64) -> Result<Enrollment, AgentError> {
    cfg.validate()?;
    spud_store::fs::check_private_dir(&cfg.state_dir)?;
    crate::blackbox::require_ordinary_store(&cfg.state_dir)?;
    if Enrollment::load(&cfg.state_dir)?.is_some() {
        return Err(reject("already_enrolled"));
    }
    let m = load_material(cfg, now_ms)?;
    let pins = ManagerPins::new(
        u64::try_from(cfg.pin_generation).map_err(|_| reject("enroll_config"))?,
        vec![PinEntry { pin: m.pin, not_after_unix: None }],
    )
    .map_err(wire)?;
    let tls = spud_wire::tls::client_config(&m.roots, pins, m.chain.clone(), m.key.tls_private_key(), ALPN_ENROLL)
        .map_err(wire)?;
    let name =
        rustls::pki_types::ServerName::try_from(cfg.server_name.clone()).map_err(|_| reject("enroll_config"))?;
    let rt = tokio::runtime::Builder::new_current_thread().enable_all().build()?;
    let reply = rt.block_on(async {
        tokio::time::timeout(ATTEMPT_TIMEOUT, async {
            let io = tokio::time::timeout(CONNECT_TIMEOUT, tokio::net::TcpStream::connect(cfg.address))
                .await
                .map_err(|_| reject("connect_timeout"))??;
            let stream = tokio_rustls::TlsConnector::from(tls).connect(name, io).await.map_err(|_| reject("tls_handshake"))?;
            let (_, conn) = stream.get_ref();
            spud_wire::tls::check_session(conn, ALPN_ENROLL).map_err(wire)?;
            let binding = spud_wire::tls::channel_binding(conn).map_err(wire)?;
            let request = spud_wire::enroll::build_enroll(m.grant.clone(), &m.key, &m.pin, &binding).map_err(wire)?;
            let mut framed = Framed::new(stream, WireCodec::default());
            framed.send(Message::Enroll(request)).await.map_err(wire)?;
            let reply = framed.next().await.ok_or_else(|| reject("enroll_closed"))?.map_err(wire)?;
            reply.validate_shape().map_err(wire)?;
            match reply {
                Message::Enrolled(e) => Ok(e),
                Message::GoAway(_) => Err(reject("enroll_refused")),
                _ => Err(reject("unexpected_message")),
            }
        })
        .await
        .map_err(|_| reject("enroll_timeout"))?
    })?;
    let record = accept(&m, &reply, now_ms)?;
    let bytes = spud_proto::canonical::to_vec_serialize(&record).map_err(|_| reject("enrollment_record"))?;
    // Re-check immediately before writing: never replace an existing record.
    if Enrollment::load(&cfg.state_dir)?.is_some() {
        return Err(reject("already_enrolled"));
    }
    spud_store::fs::write_private_file_atomic(&cfg.state_dir.join(RECORD_NAME), &bytes)?;
    Ok(record)
}

/// The reply must repeat exactly what the grant authorized for this key.
fn accept(m: &Material, reply: &Enrolled, now_ms: i64) -> Result<Enrollment, AgentError> {
    let g = &m.grant.grant;
    if reply.device != m.key.device_id()
        || reply.asset_id != g.asset_id
        || reply.epoch != g.epoch
        || reply.pin_generation != g.pin_generation
    {
        return Err(reject("enrolled_reply_mismatch"));
    }
    Ok(Enrollment {
        schema: RECORD_SCHEMA.into(),
        device: reply.device.to_string(),
        asset_id: reply.asset_id.as_str().into(),
        epoch: reply.epoch,
        pin_generation: reply.pin_generation,
        manager_pin: m.pin.to_hex(),
        grant_id: g.grant_id.clone(),
        grant_sha256: g.digest().map_err(wire)?.to_string(),
        enrolled_at_ms: now_ms,
    })
}
