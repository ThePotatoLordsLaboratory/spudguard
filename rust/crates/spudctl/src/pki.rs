//! `spudctl pki`: the private certificate authority for the gateway and the agents.
//!
//! One directory holds the authority: `ca.key` (Ed25519, PKCS#8, never printed,
//! never copied out), `ca.pem`, `authority.json`, `issued/` (each issued
//! certificate and a small record of it) and `receipts/`. Every command refuses
//! to run unless the directory is a real directory owned by the calling account
//! with no group or other permission, and `ca.key` is a single-link `0600` file
//! owned by that account.
//!
//! Certificates are signed by `rcgen` (already in the workspace, ring backed).
//! Requests and issued certificates are read back with [`crate::der`]. Before any
//! certificate is written it is checked three ways: its signature against the
//! authority key, a parse of its fields, and the product's own TLS verifiers in
//! `spud_wire::tls` (the same ones the gateway and the agent run), so a
//! certificate that would not chain, or has the wrong purpose or name, is never
//! issued.
//!
//! Renewal keeps the key, so the device id (sha256 of the public key) and the
//! gateway pin do not change; it says what must be reloaded and where.
use crate::der;
use crate::error::{Result, ensure, rej};
use crate::receipts::{Draft, ReceiptStore};
use spud_proto::{Map, Value};
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use zeroize::Zeroizing;

/// The authority certificate is valid for ten years.
pub const CA_VALIDITY_DAYS: i64 = 3650;
/// Gateway and device certificates are valid for one year.
pub const LEAF_VALIDITY_DAYS: i64 = 365;
/// Every certificate starts one hour before signing, for clocks a little behind.
pub const BACKDATE_SECONDS: i64 = 3600;
/// `status` reports a certificate as due for renewal this many days before it expires.
pub const RENEW_BEFORE_DAYS: i64 = 30;
/// Schema of the status document (`pki status --out`).
pub const STATUS_SCHEMA: &str = "spudguard.pki-status.v1";
/// Schema of `authority.json` and of each issued record.
pub const AUTHORITY_SCHEMA: &str = "spudguard.pki-authority.v1";
pub const ISSUED_SCHEMA: &str = "spudguard.pki-issued.v1";
/// Subject of every device certificate (the device is named by its key, not this).
pub const DEVICE_SUBJECT: &str = "spudguard-device";

const DAY: i64 = 86_400;
const MAX_FILE: u64 = 64 * 1024;

/// What a leaf certificate is for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    /// The gateway: server use, the agents' `server_name` in it.
    Gateway,
    /// An agent: client use.
    Device,
}

impl Kind {
    pub fn code(self) -> &'static str {
        match self {
            Kind::Gateway => "gateway",
            Kind::Device => "device",
        }
    }
    pub fn parse(s: &str) -> Result<Self> {
        match s {
            "gateway" => Ok(Kind::Gateway),
            "device" => Ok(Kind::Device),
            _ => Err(rej("pki_kind")),
        }
    }
}

/// Names of issued certificates: a fleet machine name or `gateway`.
pub fn valid_name(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 64
        && s.bytes().next().is_some_and(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
        && s.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'_' | b'-'))
}

/// A DNS name for the gateway certificate (lowercase labels, no wildcard).
pub fn valid_server_name(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 253
        && s.split('.').all(|l| {
            !l.is_empty()
                && l.len() <= 63
                && !l.starts_with('-')
                && !l.ends_with('-')
                && l.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        })
}

pub fn now_unix() -> i64 {
    time::OffsetDateTime::now_utc().unix_timestamp()
}

/// `YYYYmmddTHHMMSSZ`, used in the names of dated copies.
pub fn stamp(t: i64) -> String {
    let d = time::OffsetDateTime::from_unix_timestamp(t).unwrap_or(time::OffsetDateTime::UNIX_EPOCH);
    format!(
        "{:04}{:02}{:02}T{:02}{:02}{:02}Z",
        d.year(),
        u8::from(d.month()),
        d.day(),
        d.hour(),
        d.minute(),
        d.second()
    )
}

fn iso(t: i64) -> String {
    time::OffsetDateTime::from_unix_timestamp(t)
        .ok()
        .and_then(|d| d.format(&time::format_description::well_known::Rfc3339).ok())
        .unwrap_or_default()
}

/// The checks every command makes on the authority directory before reading anything.
pub fn check_dir(dir: &Path) -> Result<()> {
    ensure(dir.is_absolute(), "absolute_path_required")?;
    let m = std::fs::symlink_metadata(dir).map_err(|_| rej("pki_dir_missing"))?;
    ensure(m.is_dir() && !m.file_type().is_symlink(), "pki_dir_not_directory")?;
    ensure(m.uid() == spud_store::fs::current_uid(), "pki_dir_owner")?;
    ensure(m.permissions().mode() & 0o077 == 0, "pki_dir_readable_by_others")?;
    Ok(())
}

fn check_key_file(path: &Path) -> Result<()> {
    let m = std::fs::symlink_metadata(path).map_err(|_| rej("pki_key_missing"))?;
    ensure(m.is_file() && !m.file_type().is_symlink() && m.nlink() == 1, "pki_key_not_regular")?;
    ensure(m.uid() == spud_store::fs::current_uid(), "pki_key_owner")?;
    ensure(m.permissions().mode() & 0o7777 == 0o600, "pki_key_readable_by_others")?;
    Ok(())
}

fn read_text(path: &Path) -> Result<String> {
    let b = spud_store::fs::read_private_file_bounded(path, MAX_FILE, spud_store::fs::ModeRule::OwnerOnly)?;
    String::from_utf8(b).map_err(|_| rej("pki_file_encoding"))
}

fn write(path: &Path, data: &[u8]) -> Result<()> {
    spud_store::fs::write_private_file_atomic(path, data)?;
    Ok(())
}

fn random_serial() -> Result<rcgen::SerialNumber> {
    let mut b = [0u8; 16];
    getrandom::getrandom(&mut b).map_err(|_| rej("pki_random"))?;
    if let Some(first) = b.first_mut() {
        *first &= 0x7f;
        *first |= 0x01;
    }
    Ok(rcgen::SerialNumber::from_slice(&b))
}

fn offset(t: i64) -> Result<time::OffsetDateTime> {
    time::OffsetDateTime::from_unix_timestamp(t).map_err(|_| rej("pki_time"))
}

fn ca_params(name: &str, now: i64) -> Result<rcgen::CertificateParams> {
    let mut p = rcgen::CertificateParams::default();
    p.distinguished_name = rcgen::DistinguishedName::new();
    p.distinguished_name.push(rcgen::DnType::CommonName, format!("SpudGuard private CA {name}"));
    p.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Constrained(0));
    p.key_usages = vec![rcgen::KeyUsagePurpose::KeyCertSign, rcgen::KeyUsagePurpose::CrlSign];
    p.not_before = offset(now - BACKDATE_SECONDS)?;
    p.not_after = offset(now + CA_VALIDITY_DAYS * DAY)?;
    p.serial_number = Some(random_serial()?);
    Ok(p)
}

/// An Ed25519 public key, as rcgen needs it to sign a certificate for a key it does not hold.
struct Ed25519Public([u8; 32]);

impl rcgen::PublicKeyData for Ed25519Public {
    fn der_bytes(&self) -> &[u8] {
        &self.0
    }
    fn algorithm(&self) -> &'static rcgen::SignatureAlgorithm {
        &rcgen::PKCS_ED25519
    }
}

/// `authority.json`.
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuthorityRecord {
    pub schema: String,
    pub name: String,
    pub created_at: i64,
}

/// `issued/<name>.json`.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IssuedRecord {
    pub schema: String,
    pub name: String,
    pub kind: String,
    #[serde(default)]
    pub server_name: Option<String>,
    /// sha256 of the public key: the device id, or the gateway pin.
    pub key_sha256: String,
    /// sha256 of the certificate DER (what the gateway registry records at enrolment).
    pub fingerprint: String,
    pub serial: String,
    pub not_before: i64,
    pub not_after: i64,
}

/// A newly issued (or reused) certificate.
#[derive(Clone, Debug)]
pub struct Issued {
    pub record: IssuedRecord,
    pub pem: String,
    /// `issued`, `reused` (same key, already issued) or `renewed`.
    pub action: &'static str,
}

/// An opened authority.
pub struct Authority {
    dir: PathBuf,
    pub record: AuthorityRecord,
    pub ca_pem: String,
    pub ca: der::Certificate,
}

/// The device id or pin of a certificate's key.
pub fn key_sha256(spki_der: &[u8]) -> String {
    spud_wire::tls::SpkiPin::from_spki_der(spki_der).to_hex()
}

/// What `pki init` would do (and the checks it makes first). Writes nothing.
pub fn init_plan(dir: &Path, name: &str) -> Result<Value> {
    ensure(valid_name(name), "pki_name")?;
    check_dir(dir)?;
    for f in ["ca.key", "ca.pem", "authority.json"] {
        ensure(std::fs::symlink_metadata(dir.join(f)).is_err(), "pki_authority_exists")?;
    }
    Ok(obj([
        ("status", Value::from("plan")),
        ("execution", Value::from("none")),
        ("would_create", Value::from(vec![
            Value::from(dir.join("ca.key").to_string_lossy().into_owned()),
            Value::from(dir.join("ca.pem").to_string_lossy().into_owned()),
            Value::from(dir.join("authority.json").to_string_lossy().into_owned()),
        ])),
        ("subject", Value::from(format!("CN=SpudGuard private CA {name}"))),
        ("validity_days", Value::from(CA_VALIDITY_DAYS)),
        ("key", Value::from("Ed25519, made here, never leaves this directory")),
    ]))
}

/// Create the authority. Refuses if any authority file is already there.
pub fn init(dir: &Path, name: &str, now: i64) -> Result<Value> {
    let _ = init_plan(dir, name)?;
    let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ED25519).map_err(|_| rej("pki_keygen"))?;
    let params = ca_params(name, now)?;
    let cert = params.self_signed(&key).map_err(|_| rej("pki_sign"))?;
    let pem = cert.pem();
    let parsed = der::parse_certificate(cert.der())?;
    let pubkey: [u8; 32] = key.public_key_raw().try_into().map_err(|_| rej("pki_keygen"))?;
    parsed.verify_signed_by(&pubkey)?;
    ensure(parsed.is_ca, "pki_sign")?;
    let key_pem = Zeroizing::new(key.serialize_pem());
    // The key first, created exclusively: a concurrent init loses here, before any certificate exists.
    spud_store::fs::create_private_file_excl(&dir.join("ca.key")).map_err(|_| rej("pki_authority_exists"))?;
    write(&dir.join("ca.key"), key_pem.as_bytes())?;
    write(&dir.join("ca.pem"), pem.as_bytes())?;
    let rec = AuthorityRecord { schema: AUTHORITY_SCHEMA.into(), name: name.into(), created_at: now };
    write(&dir.join("authority.json"), &serde_json::to_vec(&rec).map_err(|_| rej("pki_encoding"))?)?;
    spud_store::fs::ensure_private_dir(&dir.join("issued"))?;
    let a = Authority::open(dir)?;
    a.receipt("pki_init", &[("name", Value::from(name)), ("ca_sha256", Value::from(a.ca_fingerprint()))], now)?;
    Ok(obj([
        ("status", Value::from("created")),
        ("ca_certificate", Value::from(dir.join("ca.pem").to_string_lossy().into_owned())),
        ("ca_sha256", Value::from(a.ca_fingerprint())),
        ("not_after", Value::from(iso(a.ca.not_after))),
    ]))
}

impl Authority {
    /// Open and check an existing authority. The key is not read here.
    pub fn open(dir: &Path) -> Result<Self> {
        check_dir(dir)?;
        check_key_file(&dir.join("ca.key"))?;
        let record: AuthorityRecord =
            serde_json::from_str(&read_text(&dir.join("authority.json"))?).map_err(|_| rej("pki_authority_record"))?;
        ensure(record.schema == AUTHORITY_SCHEMA && valid_name(&record.name), "pki_authority_record")?;
        let ca_pem = read_text(&dir.join("ca.pem"))?;
        let ca = der::parse_certificate(&der::pem_block(&ca_pem, "CERTIFICATE")?)?;
        ensure(ca.is_ca && ca.key.is_some(), "pki_ca_shape")?;
        Ok(Authority { dir: dir.to_path_buf(), record, ca_pem, ca })
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }

    pub fn ca_fingerprint(&self) -> String {
        der::pem_block(&self.ca_pem, "CERTIFICATE").map(|d| spud_proto::digest::sha256_hex(&d).to_string()).unwrap_or_default()
    }

    /// The signing key, checked against the authority certificate. Never leaves this process.
    fn signing_key(&self) -> Result<rcgen::KeyPair> {
        let path = self.dir.join("ca.key");
        check_key_file(&path)?;
        let bytes = Zeroizing::new(spud_store::fs::read_private_file_bounded(
            &path,
            8 * 1024,
            spud_store::fs::ModeRule::ExactlyOwnerRw,
        )?);
        let text = std::str::from_utf8(&bytes).map_err(|_| rej("pki_key_encoding"))?;
        let key = rcgen::KeyPair::from_pem(text).map_err(|_| rej("pki_key_encoding"))?;
        ensure(Some(key.public_key_raw()) == self.ca.key.as_ref().map(|k| &k[..]), "pki_key_does_not_match_ca")?;
        Ok(key)
    }

    fn issued_dir(&self) -> Result<PathBuf> {
        let d = self.dir.join("issued");
        spud_store::fs::ensure_private_dir(&d)?;
        Ok(d)
    }

    fn receipt(&self, kind: &'static str, details: &[(&str, Value)], now: i64) -> Result<()> {
        let store = ReceiptStore::open_or_create(&self.dir.join("receipts"))?;
        let mut d = Draft::new(kind, spud_proto::digest::sha256_hex(self.ca_pem.as_bytes()));
        for (k, v) in details {
            d.set(k, v.clone());
        }
        #[allow(clippy::cast_precision_loss)]
        store.append(&d, now as f64)?;
        Ok(())
    }

    /// The record of an issued certificate, if there is one.
    pub fn issued(&self, name: &str) -> Result<Option<(IssuedRecord, String)>> {
        ensure(valid_name(name), "pki_name")?;
        let d = self.dir.join("issued");
        let rec_path = d.join(format!("{name}.json"));
        if std::fs::symlink_metadata(&rec_path).is_err() {
            return Ok(None);
        }
        let rec: IssuedRecord = serde_json::from_str(&read_text(&rec_path)?).map_err(|_| rej("pki_issued_record"))?;
        ensure(rec.schema == ISSUED_SCHEMA && rec.name == name, "pki_issued_record")?;
        let pem = read_text(&d.join(format!("{name}.pem")))?;
        Ok(Some((rec, pem)))
    }

    /// Every issued record, by name.
    pub fn list(&self) -> Result<Vec<IssuedRecord>> {
        let d = self.dir.join("issued");
        let mut out = Vec::new();
        let Ok(rd) = std::fs::read_dir(&d) else { return Ok(out) };
        for e in rd.take(4096) {
            let e = e?;
            let n = e.file_name().to_string_lossy().into_owned();
            if let Some(stem) = n.strip_suffix(".json")
                && valid_name(stem)
                && let Some((rec, _)) = self.issued(stem)?
            {
                out.push(rec);
            }
        }
        out.sort_by(|a, b| a.name.cmp(&b.name));
        Ok(out)
    }

    /// Sign a leaf for `key` and check it before returning it. Writes nothing.
    fn sign_leaf(&self, kind: Kind, server_name: Option<&str>, key: &[u8; 32], now: i64) -> Result<(String, der::Certificate)> {
        let mut p = rcgen::CertificateParams::default();
        p.distinguished_name = rcgen::DistinguishedName::new();
        match kind {
            Kind::Gateway => {
                let sn = server_name.ok_or(rej("pki_server_name_required"))?;
                ensure(valid_server_name(sn), "pki_server_name")?;
                p.distinguished_name.push(rcgen::DnType::CommonName, sn);
                p.subject_alt_names = vec![rcgen::SanType::DnsName(sn.try_into().map_err(|_| rej("pki_server_name"))?)];
                p.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::ServerAuth];
            }
            Kind::Device => {
                ensure(server_name.is_none(), "pki_server_name_not_for_device")?;
                p.distinguished_name.push(rcgen::DnType::CommonName, DEVICE_SUBJECT);
                p.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::ClientAuth];
            }
        }
        p.is_ca = rcgen::IsCa::ExplicitNoCa;
        p.key_usages = vec![rcgen::KeyUsagePurpose::DigitalSignature];
        p.use_authority_key_identifier_extension = true;
        p.not_before = offset(now - BACKDATE_SECONDS)?;
        p.not_after = offset(now + LEAF_VALIDITY_DAYS * DAY)?;
        p.serial_number = Some(random_serial()?);
        let signing = self.signing_key()?;
        let issuer = rcgen::Issuer::new(ca_params(&self.record.name, now)?, signing);
        let cert = p.signed_by(&Ed25519Public(*key), &issuer).map_err(|_| rej("pki_sign"))?;
        let pem = cert.pem();
        let parsed = der::parse_certificate(cert.der())?;
        self.check_leaf(&parsed, cert.der(), kind, server_name, now)?;
        Ok((pem, parsed))
    }

    /// The checks every issued certificate passes: signed by this authority, the
    /// right purpose and name, and accepted by the product's own verifier.
    pub fn check_leaf(&self, c: &der::Certificate, der_bytes: &[u8], kind: Kind, server_name: Option<&str>, now: i64) -> Result<()> {
        let ca_key = self.ca.key.ok_or(rej("pki_ca_shape"))?;
        c.verify_signed_by(&ca_key)?;
        ensure(c.issuer_der == self.ca.subject_der, "pki_issuer_mismatch")?;
        ensure(!c.is_ca && c.key.is_some(), "pki_leaf_shape")?;
        match kind {
            Kind::Gateway => ensure(
                c.server_auth && !c.client_auth && server_name.is_some_and(|s| c.dns_names == [s.to_owned()]),
                "pki_leaf_purpose",
            )?,
            Kind::Device => ensure(c.client_auth && !c.server_auth && c.dns_names.is_empty(), "pki_leaf_purpose")?,
        }
        product_verify(&self.ca_pem, der_bytes, kind, server_name, now)
    }

    /// Issue a certificate for the key in `request_pem` (a PKCS#10 request whose
    /// signature proves the requester holds the key). `apply = false` writes nothing.
    pub fn issue(&self, name: &str, kind: Kind, server_name: Option<&str>, request_pem: &str, now: i64, apply: bool) -> Result<Issued> {
        ensure(valid_name(name), "pki_name")?;
        let req = der::parse_request(&der::pem_block(request_pem, "CERTIFICATE REQUEST")?)?;
        let pin = key_sha256(&req.spki_der);
        if let Some((rec, pem)) = self.issued(name)? {
            ensure(rec.key_sha256 == pin, "pki_name_in_use_by_another_key")?;
            ensure(rec.kind == kind.code() && rec.server_name.as_deref() == server_name, "pki_name_in_use_for_other_purpose")?;
            return Ok(Issued { record: rec, pem, action: "reused" });
        }
        let (pem, parsed) = self.sign_leaf(kind, server_name, &req.key, now)?;
        let record = self.record_of(name, kind, server_name, &pem, &parsed)?;
        if apply {
            self.store(&record, &pem, now)?;
            self.receipt("pki_issue", &[("name", Value::from(name)), ("kind", Value::from(kind.code())), ("key_sha256", Value::from(pin))], now)?;
        }
        Ok(Issued { record, pem, action: "issued" })
    }

    fn record_of(&self, name: &str, kind: Kind, server_name: Option<&str>, pem: &str, c: &der::Certificate) -> Result<IssuedRecord> {
        let der_bytes = der::pem_block(pem, "CERTIFICATE")?;
        Ok(IssuedRecord {
            schema: ISSUED_SCHEMA.into(),
            name: name.into(),
            kind: kind.code().into(),
            server_name: server_name.map(str::to_owned),
            key_sha256: key_sha256(&c.spki_der),
            fingerprint: spud_proto::digest::sha256_hex(&der_bytes).to_string(),
            serial: c.serial_hex.clone(),
            not_before: c.not_before,
            not_after: c.not_after,
        })
    }

    fn store(&self, rec: &IssuedRecord, pem: &str, now: i64) -> Result<()> {
        let d = self.issued_dir()?;
        let cert = d.join(format!("{}.pem", rec.name));
        let meta = d.join(format!("{}.json", rec.name));
        for p in [&cert, &meta] {
            if let Ok(old) = std::fs::read(p) {
                let copy = d.join(format!(
                    ".{}.before-{}",
                    p.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default(),
                    stamp(now)
                ));
                write(&copy, &old)?;
            }
        }
        write(&cert, pem.as_bytes())?;
        write(&meta, &serde_json::to_vec(rec).map_err(|_| rej("pki_encoding"))?)?;
        Ok(())
    }

    /// Renew `name` with the same key (same device id or pin), new serial and validity.
    pub fn renew(&self, name: &str, now: i64, apply: bool) -> Result<(Issued, Vec<String>)> {
        let (rec, pem) = self.issued(name)?.ok_or(rej("pki_not_issued"))?;
        let old = der::parse_certificate(&der::pem_block(&pem, "CERTIFICATE")?)?;
        let key = old.key.ok_or(rej("pki_leaf_shape"))?;
        let kind = Kind::parse(&rec.kind)?;
        let (new_pem, parsed) = self.sign_leaf(kind, rec.server_name.as_deref(), &key, now)?;
        let record = self.record_of(name, kind, rec.server_name.as_deref(), &new_pem, &parsed)?;
        ensure(record.key_sha256 == rec.key_sha256, "pki_renew_changed_key")?;
        if apply {
            self.store(&record, &new_pem, now)?;
            self.receipt(
                "pki_renew",
                &[("name", Value::from(name)), ("key_sha256", Value::from(record.key_sha256.as_str())), ("not_after", Value::from(record.not_after))],
                now,
            )?;
        }
        Ok((Issued { record, pem: new_pem, action: "renewed" }, reload_steps(kind)))
    }

    /// Re-sign the authority certificate with the same key and name. Certificates
    /// already issued keep chaining to it (same subject, same key).
    pub fn renew_authority(&self, now: i64, apply: bool) -> Result<(String, Vec<String>)> {
        let key = self.signing_key()?;
        let cert = ca_params(&self.record.name, now)?.self_signed(&key).map_err(|_| rej("pki_sign"))?;
        let parsed = der::parse_certificate(cert.der())?;
        ensure(parsed.subject_der == self.ca.subject_der && parsed.key == self.ca.key && parsed.is_ca, "pki_renew_changed_key")?;
        let pem = cert.pem();
        // Every issued certificate must still chain to the new one.
        for rec in self.list()? {
            if let Some((_, leaf)) = self.issued(&rec.name)? {
                product_verify(&pem, &der::pem_block(&leaf, "CERTIFICATE")?, Kind::parse(&rec.kind)?, rec.server_name.as_deref(), now)?;
            }
        }
        if apply {
            let path = self.dir.join("ca.pem");
            write(&self.dir.join(format!(".ca.pem.before-{}", stamp(now))), self.ca_pem.as_bytes())?;
            write(&path, pem.as_bytes())?;
            self.receipt("pki_renew", &[("name", Value::from("authority")), ("not_after", Value::from(parsed.not_after))], now)?;
        }
        Ok((pem, vec![
            "copy ca.pem to the gateway's ca_file and to every agent's ca_file".to_owned(),
            "restart spudguard-gateway.service and each spud-agent.service: both read the authority only when they start".to_owned(),
            "issued certificates stay valid: the authority keeps its name and key".to_owned(),
        ]))
    }

    /// Every certificate with its expiry, in the form the manager's health checker reads.
    pub fn status(&self, now: i64) -> Result<Value> {
        let mut rows = Vec::new();
        let (mut due, mut expired) = (0u64, 0u64);
        let mut push = |name: &str, kind: &str, key: &str, not_after: i64| {
            let left = not_after - now;
            let state = if left <= 0 {
                expired += 1;
                "expired"
            } else if left < RENEW_BEFORE_DAYS * DAY {
                due += 1;
                "renew_due"
            } else {
                "ok"
            };
            rows.push(Value::Object(spud_proto::map_of([
                ("name", Value::from(name)),
                ("kind", Value::from(kind)),
                ("key_sha256", Value::from(key)),
                ("not_after", Value::from(not_after)),
                ("not_after_utc", Value::from(iso(not_after))),
                ("seconds_left", Value::from(left)),
                ("state", Value::from(state)),
            ])));
        };
        push("authority", "authority", &key_sha256(&self.ca.spki_der), self.ca.not_after);
        for r in self.list()? {
            push(&r.name, &r.kind, &r.key_sha256, r.not_after);
        }
        let last_error = if expired > 0 {
            Value::from("certificate_expired")
        } else if due > 0 {
            Value::from("certificate_renewal_due")
        } else {
            Value::Null
        };
        Ok(obj([
            ("schema", Value::from(STATUS_SCHEMA)),
            ("generated_at", Value::from(now)),
            ("renew_before_days", Value::from(RENEW_BEFORE_DAYS)),
            ("certificates", Value::from(rows)),
            ("renew_due", Value::from(due)),
            ("expired", Value::from(expired)),
            ("last_error", last_error),
        ]))
    }

    /// Move an issued certificate aside (fleet remove --purge: its key is gone).
    pub fn retire(&self, name: &str, now: i64) -> Result<bool> {
        let d = self.dir.join("issued");
        let mut moved = false;
        for ext in ["pem", "json"] {
            let p = d.join(format!("{name}.{ext}"));
            if std::fs::symlink_metadata(&p).is_ok() {
                std::fs::rename(&p, d.join(format!(".{name}.{ext}.retired-{}", stamp(now))))?;
                moved = true;
            }
        }
        if moved {
            self.receipt("pki_retire", &[("name", Value::from(name))], now)?;
        }
        Ok(moved)
    }
}

/// What to reload after a renewal.
pub fn reload_steps(kind: Kind) -> Vec<String> {
    match kind {
        Kind::Gateway => vec![
            "install the new certificate as the gateway's certificate_file (gateway.toml), root 0644".to_owned(),
            "systemctl restart spudguard-gateway.service on the gateway host: it reads its certificate only when it starts".to_owned(),
            "agents: nothing; the gateway pin (sha256 of the key) is unchanged".to_owned(),
        ],
        Kind::Device => vec![
            "install the new certificate as the agent's certificate_file (agent.toml uplink) on that machine, root 0644".to_owned(),
            "systemctl restart spud-agent.service on that machine: the agent reads its certificate only when it starts".to_owned(),
            "gateway: nothing; it admits the device by its id (sha256 of the key), which is unchanged; the fingerprint in its registry stays the enrolment-time value".to_owned(),
            "`spudctl fleet renew` does both steps for a fleet machine".to_owned(),
        ],
    }
}

#[derive(Debug)]
struct OneDevice(spud_wire::ids::DeviceId);

impl spud_wire::tls::DevicePins for OneDevice {
    fn device_status(&self, device: &spud_wire::ids::DeviceId) -> spud_wire::ids::DeviceStatus {
        if device.ct_eq(&self.0) { spud_wire::ids::DeviceStatus::Active } else { spud_wire::ids::DeviceStatus::Unknown }
    }
}

/// Run a certificate through the verifier the gateway (device) or the agent (gateway) uses.
pub fn product_verify(ca_pem: &str, leaf_der: &[u8], kind: Kind, server_name: Option<&str>, now: i64) -> Result<()> {
    use rustls::client::danger::ServerCertVerifier;
    use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
    use rustls::server::danger::ClientCertVerifier;
    let roots = spud_wire::tls::certs_from_pem(ca_pem.as_bytes()).map_err(|_| rej("pki_ca_shape"))?;
    let leaf = CertificateDer::from(leaf_der.to_vec());
    let pin = spud_wire::tls::SpkiPin::from_cert(&leaf).map_err(|_| rej("pki_leaf_shape"))?;
    let at = UnixTime::since_unix_epoch(std::time::Duration::from_secs(u64::try_from(now).map_err(|_| rej("pki_time"))?));
    match kind {
        Kind::Gateway => {
            let name = ServerName::try_from(server_name.ok_or(rej("pki_server_name_required"))?.to_owned())
                .map_err(|_| rej("pki_server_name"))?;
            let v = spud_wire::tls::PinnedServerVerifier::new(&roots, spud_wire::tls::ManagerPins::single(pin))
                .map_err(|_| rej("pki_verifier"))?;
            v.verify_server_cert(&leaf, &[], &name, &[], at).map_err(|_| rej("pki_product_verifier_refused"))?;
        }
        Kind::Device => {
            let devices = std::sync::Arc::new(OneDevice(pin.device_id()));
            let v = spud_wire::tls::PinnedClientVerifier::new(&roots, devices, spud_wire::tls::ClientAuthMode::Telemetry)
                .map_err(|_| rej("pki_verifier"))?;
            v.verify_client_cert(&leaf, &[], at).map_err(|_| rej("pki_product_verifier_refused"))?;
        }
    }
    Ok(())
}

/// Describe an issued certificate for output (never the key).
pub fn describe(i: &Issued) -> Value {
    obj([
        ("action", Value::from(i.action)),
        ("name", Value::from(i.record.name.as_str())),
        ("kind", Value::from(i.record.kind.as_str())),
        ("key_sha256", Value::from(i.record.key_sha256.as_str())),
        ("fingerprint", Value::from(i.record.fingerprint.as_str())),
        ("serial", Value::from(i.record.serial.as_str())),
        ("not_before_utc", Value::from(iso(i.record.not_before))),
        ("not_after_utc", Value::from(iso(i.record.not_after))),
        ("server_name", i.record.server_name.as_deref().map_or(Value::Null, Value::from)),
    ])
}

pub(crate) fn obj<const N: usize>(pairs: [(&str, Value); N]) -> Value {
    let mut m = Map::new();
    for (k, v) in pairs {
        m.insert(k.to_owned(), v);
    }
    Value::Object(m)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    pub fn private_tmp() -> tempfile::TempDir {
        tempfile::Builder::new().permissions(std::fs::Permissions::from_mode(0o700)).tempdir().unwrap()
    }

    /// A request for a fresh key, made the way rcgen (or openssl on the far side) makes one.
    pub fn request() -> (rcgen::KeyPair, String) {
        let k = rcgen::KeyPair::generate_for(&rcgen::PKCS_ED25519).unwrap();
        let p = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
        let csr = p.serialize_request(&k).unwrap();
        (k, csr.pem().unwrap())
    }

    pub fn authority() -> (tempfile::TempDir, Authority) {
        let t = private_tmp();
        let d = t.path().join("ca");
        std::fs::create_dir(&d).unwrap();
        std::fs::set_permissions(&d, std::fs::Permissions::from_mode(0o700)).unwrap();
        init(&d, "test", now_unix()).unwrap();
        let a = Authority::open(&d).unwrap();
        (t, a)
    }

    #[test]
    fn issued_certificates_pass_the_product_verifiers_and_the_key_stays_private() {
        let (_t, a) = authority();
        let now = now_unix();
        let (gk, greq) = request();
        let g = a.issue("gateway", Kind::Gateway, Some("gateway.example.test"), &greq, now, true).unwrap();
        assert_eq!(g.record.key_sha256, key_sha256(&rcgen::PublicKeyData::subject_public_key_info(&gk)));
        let (dk, dreq) = request();
        let d = a.issue("host1", Kind::Device, None, &dreq, now, true).unwrap();
        assert_eq!(d.record.key_sha256, spud_wire::enroll::device_id_for_key(dk.public_key_raw().try_into().unwrap()).to_string());
        assert_eq!(d.record.not_after - now, LEAF_VALIDITY_DAYS * DAY);
        // A device certificate is not a server certificate, and the wrong name fails.
        let dder = der::pem_block(&d.pem, "CERTIFICATE").unwrap();
        assert!(product_verify(&a.ca_pem, &dder, Kind::Gateway, Some("gateway.example.test"), now).is_err());
        let gder = der::pem_block(&g.pem, "CERTIFICATE").unwrap();
        assert!(product_verify(&a.ca_pem, &gder, Kind::Gateway, Some("other.example.test"), now).is_err());
        assert!(product_verify(&a.ca_pem, &gder, Kind::Device, None, now).is_err());
        // Another authority does not vouch for them.
        let (_t2, b) = authority();
        assert!(product_verify(&b.ca_pem, &dder, Kind::Device, None, now).is_err());
        // Repeat: same key gets the same certificate back; a different key under the name is refused.
        assert_eq!(a.issue("host1", Kind::Device, None, &dreq, now, true).unwrap().action, "reused");
        let (_, other) = request();
        assert_eq!(a.issue("host1", Kind::Device, None, &other, now, true).unwrap_err().code(), "pki_name_in_use_by_another_key");
        // Nothing printed ever holds the key.
        let key_text = std::fs::read_to_string(a.dir().join("ca.key")).unwrap();
        let body: String = key_text.lines().filter(|l| !l.starts_with("-----")).collect();
        for v in [describe(&g), describe(&d), a.status(now).unwrap()] {
            assert!(!spud_proto::canonical::to_string(&v).contains(&body));
        }
    }

    #[test]
    fn renewal_keeps_the_key_and_reports_due_certificates() {
        let (_t, a) = authority();
        let now = now_unix();
        let (_, dreq) = request();
        let d = a.issue("host1", Kind::Device, None, &dreq, now, true).unwrap();
        let later = now + (LEAF_VALIDITY_DAYS - RENEW_BEFORE_DAYS + 1) * DAY;
        let s = a.status(later).unwrap();
        assert_eq!(s.get("renew_due").and_then(Value::as_u64), Some(1));
        assert_eq!(s.get("last_error").and_then(Value::as_str), Some("certificate_renewal_due"));
        let (r, reload) = a.renew("host1", now + 10, true).unwrap();
        assert_eq!(r.record.key_sha256, d.record.key_sha256);
        assert_ne!(r.record.serial, d.record.serial);
        assert!(r.record.not_after > d.record.not_after);
        assert!(reload.iter().any(|l| l.contains("restart spud-agent.service")));
        // The old certificate would have expired by now; the renewed one has not.
        assert_eq!(a.status(d.record.not_after + 1).unwrap().get("expired").and_then(Value::as_u64), Some(0));
        assert_eq!(a.status(now + 400 * DAY).unwrap().get("last_error").and_then(Value::as_str), Some("certificate_expired"));
        // The authority itself renews with the same key; the leaf still chains.
        let (ca2, _) = a.renew_authority(now, true).unwrap();
        let leaf = der::pem_block(&a.issued("host1").unwrap().unwrap().1, "CERTIFICATE").unwrap();
        product_verify(&ca2, &leaf, Kind::Device, None, now).unwrap();
    }

    #[test]
    fn refusals_touch_nothing() {
        let (_t, a) = authority();
        // An authority is never overwritten.
        assert_eq!(init(a.dir(), "test", now_unix()).unwrap_err().code(), "pki_authority_exists");
        // A directory or key readable by others is refused before anything is read.
        std::fs::set_permissions(a.dir(), std::fs::Permissions::from_mode(0o750)).unwrap();
        assert_eq!(Authority::open(a.dir()).err().map(|e| e.code()), Some("pki_dir_readable_by_others"));
        std::fs::set_permissions(a.dir(), std::fs::Permissions::from_mode(0o700)).unwrap();
        std::fs::set_permissions(a.dir().join("ca.key"), std::fs::Permissions::from_mode(0o640)).unwrap();
        assert_eq!(Authority::open(a.dir()).err().map(|e| e.code()), Some("pki_key_readable_by_others"));
        std::fs::set_permissions(a.dir().join("ca.key"), std::fs::Permissions::from_mode(0o600)).unwrap();
        // A request whose signature does not verify is refused.
        let (_, req) = request();
        let der_bytes = der::pem_block(&req, "CERTIFICATE REQUEST").unwrap();
        let mut bad = der_bytes.clone();
        let n = bad.len();
        if let Some(b) = bad.get_mut(n - 3) {
            *b ^= 1;
        }
        let bad_pem = der::to_pem("CERTIFICATE REQUEST", &bad);
        assert_eq!(a.issue("host2", Kind::Device, None, &bad_pem, now_unix(), true).unwrap_err().code(), "signature_invalid");
        // Plan (apply = false) writes nothing.
        let i = a.issue("host3", Kind::Device, None, &req, now_unix(), false).unwrap();
        assert_eq!(i.action, "issued");
        assert!(a.issued("host3").unwrap().is_none());
        assert_eq!(a.issue("Bad Name", Kind::Device, None, &req, now_unix(), true).unwrap_err().code(), "pki_name");
        assert_eq!(a.issue("gw", Kind::Gateway, Some("Not_A_Name"), &req, now_unix(), true).unwrap_err().code(), "pki_server_name");
    }

    #[test]
    fn openssl_accepts_what_is_issued_when_it_is_present() {
        let Ok(out) = std::process::Command::new("/usr/bin/openssl").arg("version").output() else {
            eprintln!("openssl not present: the standard-tool check is skipped");
            return;
        };
        assert!(out.status.success());
        let (t, a) = authority();
        let (_, req) = request();
        let (_, greq) = request();
        let d = a.issue("host1", Kind::Device, None, &req, now_unix(), true).unwrap();
        let g = a.issue("gateway", Kind::Gateway, Some("gateway.example.test"), &greq, now_unix(), true).unwrap();
        let ca = t.path().join("ca.pem");
        std::fs::write(&ca, &a.ca_pem).unwrap();
        for (pem, purpose) in [(&d.pem, "sslclient"), (&g.pem, "sslserver")] {
            let f = t.path().join(format!("{purpose}.pem"));
            std::fs::write(&f, pem).unwrap();
            let r = std::process::Command::new("/usr/bin/openssl")
                .args(["verify", "-CAfile"])
                .arg(&ca)
                .args(["-purpose", purpose])
                .arg(&f)
                .output()
                .unwrap();
            assert!(r.status.success(), "{}", String::from_utf8_lossy(&r.stderr));
        }
        // And a request made by openssl itself (as on a fleet machine) is read and verified here.
        let key = t.path().join("k.pem");
        let ok = std::process::Command::new("/usr/bin/openssl")
            .args(["genpkey", "-algorithm", "ed25519", "-out"])
            .arg(&key)
            .status()
            .unwrap();
        assert!(ok.success());
        let csr = std::process::Command::new("/usr/bin/openssl")
            .args(["req", "-new", "-key"])
            .arg(&key)
            .args(["-subj", "/CN=spudguard-device"])
            .output()
            .unwrap();
        let i = a.issue("host9", Kind::Device, None, std::str::from_utf8(&csr.stdout).unwrap(), now_unix(), true).unwrap();
        assert_eq!(i.action, "issued");
    }
}
