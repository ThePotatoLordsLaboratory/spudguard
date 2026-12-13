//! Offline enrollment request (`spud-agent enroll-request --config C --out R ...`).
//!
//! Writes the JSON file the gateway's `gateway-enroll` command reads (schema
//! `spudguard.gateway.enroll-request.v1`) from what this agent already has: the
//! configured device, epoch, policy digest, uplink pin generation and device
//! certificate. The device id and fingerprint are derived from the certificate
//! exactly as the gateway derives them. The command opens no connection and
//! changes no agent state. The private key is read only to confirm that it
//! belongs to the certificate; it is never copied, logged or written.
//!
//! Ids the agent cannot know (asset, detector, enrollment, boot, target and
//! vantage ids, source floors) are explicit options; nothing is defaulted.
use crate::error::{AgentError, reject};
use serde::Serialize;
use spud_wire::ids::{AssetId, DeviceId};
use std::{
    collections::BTreeMap,
    io::Write,
    os::unix::fs::OpenOptionsExt,
    path::{Path, PathBuf},
};

/// Request schema the gateway accepts.
pub const REQUEST_SCHEMA: &str = "spudguard.gateway.enroll-request.v1";
const MAX_FILE: u64 = 64 * 1024;
/// Source names accepted by the agent and the gateway registry, in gateway display order.
pub const SOURCES: &[&str] = &[
    "journal", "tail", "audit", "fim", "health", "canary", "gap", "quarantine", "policy", "inventory", "net", "pull",
    "blackbox",
];
const LEVELS: [&str; 4] = ["low", "medium", "high", "critical"];

/// Operator-supplied values and paths.
#[derive(Debug, Clone)]
pub struct Options {
    pub config: PathBuf,
    pub out: PathBuf,
    pub asset: String,
    pub detector_device: String,
    pub enrollment: String,
    pub boot: String,
    pub target: String,
    pub vantage: String,
    /// `NAME=LEVEL`, one per retained source kind.
    pub sources: Vec<String>,
}

#[derive(Serialize)]
struct Request {
    schema: &'static str,
    device: String,
    certificate_pem: String,
    asset: String,
    epoch: i64,
    generation: i64,
    policy: String,
    detector_device: String,
    enrollment: String,
    boot: String,
    target: String,
    vantage: String,
    sources: BTreeMap<String, String>,
}

/// Device, epoch, policy and uplink from either agent configuration schema.
struct Identity {
    device: String,
    epoch: i64,
    policy_digest: String,
    uplink: Option<crate::runtime::UplinkConfig>,
}

fn load_identity(path: &Path) -> Result<Identity, AgentError> {
    let (bytes, _) = spud_store::fs::read_trusted_config(path, 65536).map_err(|_| reject("agent_config"))?;
    let text = std::str::from_utf8(&bytes).map_err(|_| reject("agent_config"))?;
    let table: toml::Table = toml::from_str(text).map_err(|_| reject("agent_config"))?;
    if table.contains_key("sources") {
        let c = crate::supervisor::Config::load(path)?;
        Ok(Identity { device: c.device, epoch: c.epoch, policy_digest: c.policy_digest, uplink: c.uplink })
    } else {
        let c = crate::runtime::Config::load(path)?;
        Ok(Identity { device: c.device, epoch: c.epoch, policy_digest: c.policy_digest, uplink: c.uplink })
    }
}

fn id16(text: &str) -> Result<String, AgentError> {
    spud_wire::ids::parse_hex_exact::<16>(text).ok_or_else(|| reject("request_id"))?;
    Ok(text.to_owned())
}

fn parse_sources(items: &[String]) -> Result<BTreeMap<String, String>, AgentError> {
    let mut out = BTreeMap::new();
    for item in items {
        let (name, level) = item.split_once('=').ok_or_else(|| reject("request_source"))?;
        if !SOURCES.contains(&name) || !LEVELS.contains(&level) || out.insert(name.to_owned(), level.to_owned()).is_some()
        {
            return Err(reject("request_source"));
        }
    }
    if out.is_empty() {
        return Err(reject("request_source"));
    }
    Ok(out)
}

fn pem_certificate(der: &[u8]) -> String {
    use base64::Engine as _;
    let b64 = base64::engine::general_purpose::STANDARD.encode(der);
    let mut out = String::from("-----BEGIN CERTIFICATE-----\n");
    for chunk in b64.as_bytes().chunks(64) {
        out.push_str(&String::from_utf8_lossy(chunk));
        out.push('\n');
    }
    out.push_str("-----END CERTIFICATE-----\n");
    out
}

/// Create `out` with mode 0600 only if nothing is there: a hard link is atomic and never replaces.
fn write_new_private(out: &Path, data: &[u8]) -> Result<(), AgentError> {
    let parent = out.parent().ok_or_else(|| reject("request_path"))?;
    let name = out.file_name().ok_or_else(|| reject("request_path"))?;
    if !std::fs::metadata(parent).map_err(|_| reject("request_path"))?.is_dir() {
        return Err(reject("request_path"));
    }
    let mut tmp_name = std::ffi::OsString::from(".");
    tmp_name.push(name);
    tmp_name.push(format!(".tmp-{}", std::process::id()));
    let tmp = parent.join(tmp_name);
    let result = (|| -> Result<(), AgentError> {
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&tmp)
            .map_err(|_| reject("request_write"))?;
        file.write_all(data).map_err(|_| reject("request_write"))?;
        file.sync_all().map_err(|_| reject("request_write"))?;
        drop(file);
        std::fs::hard_link(&tmp, out).map_err(|e| {
            if e.kind() == std::io::ErrorKind::AlreadyExists { reject("request_exists") } else { reject("request_write") }
        })?;
        if let Ok(dir) = std::fs::File::open(parent) {
            let _ = dir.sync_all();
        }
        Ok(())
    })();
    let _ = std::fs::remove_file(&tmp);
    result
}

/// Build and write the request. Returns the line for the operator to compare with the
/// gateway's first output line (same fields, same form). Nothing is written on error.
pub fn write_request(opts: &Options) -> Result<String, AgentError> {
    if !opts.config.is_absolute() || !opts.out.is_absolute() {
        return Err(reject("request_path_relative"));
    }
    if std::fs::symlink_metadata(&opts.out).is_ok() {
        return Err(reject("request_exists"));
    }
    let asset = AssetId::new(&opts.asset).map_err(|_| reject("request_asset"))?;
    let (detector_device, enrollment) = (id16(&opts.detector_device)?, id16(&opts.enrollment)?);
    let (boot, target, vantage) = (id16(&opts.boot)?, id16(&opts.target)?, id16(&opts.vantage)?);
    let sources = parse_sources(&opts.sources)?;
    let identity = load_identity(&opts.config)?;
    let configured = DeviceId::parse(&identity.device).map_err(|_| reject("agent_config"))?;
    let uplink = identity.uplink.ok_or_else(|| reject("uplink_not_configured"))?;
    if !uplink.certificate_file.is_absolute() || !uplink.private_key_file.is_absolute() {
        return Err(reject("uplink_config"));
    }
    let (chain, _) = spud_store::fs::read_trusted_config(&uplink.certificate_file, MAX_FILE)
        .map_err(|_| reject("certificate_unreadable"))?;
    let certs = spud_wire::tls::certs_from_pem(&chain).map_err(|_| reject("certificate_unreadable"))?;
    let leaf = certs.first().ok_or_else(|| reject("certificate_unreadable"))?;
    let derived = spud_wire::tls::SpkiPin::from_cert(leaf).map_err(|_| reject("certificate_unreadable"))?.device_id();
    if derived != configured {
        return Err(reject("device_cert_mismatch"));
    }
    // The key is read only to confirm it belongs to the certificate.
    let pem = zeroize::Zeroizing::new(
        spud_store::fs::read_private_file_bounded(&uplink.private_key_file, MAX_FILE, spud_store::fs::ModeRule::OwnerOnly)
            .map_err(|_| reject("private_key_unreadable"))?,
    );
    let key = match spud_wire::tls::private_key_from_pem(&pem).map_err(|_| reject("private_key_unreadable"))? {
        rustls::pki_types::PrivateKeyDer::Pkcs8(der) => spud_wire::enroll::DeviceKey::from_pkcs8_der(der.secret_pkcs8_der())
            .map_err(|_| reject("private_key_unreadable"))?,
        _ => return Err(reject("private_key_unreadable")),
    };
    if key.device_id() != derived {
        return Err(reject("certificate_key_mismatch"));
    }
    let fingerprint = spud_proto::digest::sha256_hex(leaf.as_ref()).to_string();
    let request = Request {
        schema: REQUEST_SCHEMA,
        device: derived.to_string(),
        certificate_pem: pem_certificate(leaf.as_ref()),
        asset: asset.as_str().to_owned(),
        epoch: identity.epoch,
        generation: uplink.pin_generation,
        policy: identity.policy_digest.clone(),
        detector_device,
        enrollment,
        boot,
        target,
        vantage,
        sources,
    };
    let mut bytes = serde_json::to_vec_pretty(&request).map_err(|_| reject("request_encoding"))?;
    bytes.push(b'\n');
    write_new_private(&opts.out, &bytes)?;
    Ok(format!(
        "device={} asset={} epoch={} generation={} policy={} fingerprint={}",
        request.device, request.asset, request.epoch, request.generation, request.policy, fingerprint
    ))
}

