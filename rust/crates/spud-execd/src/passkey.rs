//! Node-side WebAuthn core. Production selection remains unavailable.
//! No attestation trust claim is made. All text encodings are unpadded base64url.
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD as B64};
use p256::ecdsa::{Signature, VerifyingKey, signature::Verifier as _};
use sha2::{Digest, Sha256};
use spud_proto::{Rejected, Sha256Hex, Value, types::{SignatureAlg, SignatureEnvelope}};
use spud_response::approval::{KeyClass, SignatureVerifier, VerifiedSignature};
use std::path::Path;

pub const DOCUMENTS: &str = "documents-passkey@spudguard";
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mode { Device, Synced }
pub struct Credential {
    id: String,
    public: VerifyingKey,
    credential_id: Vec<u8>,
}
pub struct Config {
    mode: Mode,
    rp_id: String,
    origin: String,
    keys: Vec<Credential>,
}
fn refuse() -> Rejected { Rejected::new("passkey_invalid") }
fn text<'a>(v: &'a Value, key: &str) -> Result<&'a str, Rejected> {
    v.get(key).and_then(Value::as_str).ok_or_else(refuse)
}
fn exact(v: &Value, keys: &[&str]) -> Result<(), Rejected> {
    let o = v.as_object().ok_or_else(refuse)?;
    if o.len() != keys.len() || keys.iter().any(|k| !o.contains_key(*k)) { return Err(refuse()); }
    Ok(())
}
fn json(raw: &[u8]) -> Result<Value, Rejected> {
    spud_proto::strict::parse(raw, &spud_proto::strict::Limits {
        max_bytes: 8192, max_depth: 4, max_string_bytes: 4096,
        max_container_items: 16, max_total_values: 64, allow_floats: false,
    }).map_err(|_| refuse())
}
fn decode(s: &str, max: usize) -> Result<Vec<u8>, Rejected> {
    if s.is_empty() || s.len() > max.div_ceil(3) * 4 { return Err(refuse()); }
    let raw = B64.decode(s).map_err(|_| refuse())?;
    if raw.len() > max || B64.encode(&raw) != s { return Err(refuse()); }
    Ok(raw)
}
impl Config {
    pub fn method(&self) -> spud_response::approval_methods::ApprovalMethod {
        match self.mode { Mode::Device => spud_response::approval_methods::ApprovalMethod::DevicePasskey, Mode::Synced => spud_response::approval_methods::ApprovalMethod::SyncedPasskey }
    }
    /// Root-owned, no-follow reader; never writes configuration.
    pub fn load(path: &Path) -> Result<Self, Rejected> {
        let (raw, _) = crate::config::trusted(path, 8192)?;
        Self::parse(&raw)
    }
    /// Strict normalized public-pin configuration parser.
    /// Use registration() to validate an attestationObject before proposing pins.
    pub fn parse(raw: &[u8]) -> Result<Self, Rejected> {
        let v = json(raw)?;
        exact(&v, &["mode", "rp_id", "origin", "credentials"])?;
        let mode = match text(&v, "mode")? { "device" => Mode::Device, "synced" => Mode::Synced, _ => return Err(refuse()) };
        let rp_id = text(&v, "rp_id")?.to_owned();
        // Deliberately conservative DNS-only deployment profile; no paths or ports.
        if rp_id.len() > 253 || !rp_id.contains('.') || rp_id.split('.').any(|label| {
            label.is_empty() || label.len() > 63 || label.starts_with('-') || label.ends_with('-')
                || !label.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        }) { return Err(refuse()); }
        let origin = text(&v, "origin")?.to_owned();
        let host = origin.strip_prefix("https://").ok_or_else(refuse)?;
        if host != rp_id && !host.ends_with(&format!(".{rp_id}")) { return Err(refuse()); }
        if host.len() > 253 || host.split('.').any(|l| l.is_empty() || l.len() > 63 || l.starts_with('-') || l.ends_with('-') || !l.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')) { return Err(refuse()); }
        let rows = v.get("credentials").and_then(Value::as_array).ok_or_else(refuse)?;
        if rows.is_empty() || rows.len() > 2 { return Err(refuse()); }
        let mut keys: Vec<Credential> = Vec::new();
        for row in rows {
            exact(row, &["id", "credential_id", "public_key"])?;
            let id = text(row, "id")?.to_owned();
            spud_proto::types::text::token(&id, 64)?;
            let credential_id = decode(text(row, "credential_id")?, 1023)?;
            let point = decode(text(row, "public_key")?, 65)?;
            if point.len() != 65 || point.first() != Some(&4) { return Err(refuse()); }
            let public = VerifyingKey::from_sec1_bytes(&point).map_err(|_| refuse())?;
            if keys.iter().any(|k| k.id == id || k.public == public || k.credential_id == credential_id) { return Err(refuse()); }
            keys.push(Credential { id, public, credential_id });
        }
        Ok(Self { mode, rp_id, origin, keys })
    }
}
/// Public display hand-off only. Shape validation is not admission. The executor
/// recomputes this digest on admission; neither the file nor browser is authority.
pub fn request(raw: &[u8], config: &Config) -> Result<String, Rejected> {
    let manifest = spud_proto::types::ActionManifest::parse_admission(raw).map_err(|_| refuse())?;
    let digest = manifest.digest().map_err(|_| refuse())?;
    let value = Value::Object(spud_proto::map_of([
        ("manifest", spud_proto::to_value(&manifest).map_err(|_| refuse())?),
        ("digest", Value::from(digest.as_str())),
        ("challenge", Value::from(challenge(spud_response::namespace::MANIFEST, &digest)?)),
        ("rp_id", Value::from(config.rp_id.as_str())),
        ("origin", Value::from(config.origin.as_str())),
        ("credentials", Value::Array(config.keys.iter().map(|k| Value::Object(spud_proto::map_of([
            ("id", Value::from(k.id.as_str())), ("credential_id", Value::from(B64.encode(&k.credential_id))),
        ]))).collect())),
    ]));
    spud_proto::canonical(&value).map_err(|_| refuse())
}
/// Actions use the raw 32-byte manifest digest. Documents hash a distinct domain
/// and the exact canonical registry/policy pair digest. clientData uses base64url.
pub fn challenge(namespace: &str, digest: &Sha256Hex) -> Result<String, Rejected> {
    let raw = hex::decode(digest.as_str()).map_err(|_| refuse())?;
    match namespace {
        spud_response::namespace::MANIFEST => Ok(B64.encode(raw)),
        DOCUMENTS => {
            let mut h = Sha256::new();
            h.update(b"SPUDGUARD-PASSKEY-DOCUMENTS-V1\0"); h.update(raw);
            Ok(B64.encode(h.finalize()))
        }
        _ => Err(Rejected::new("namespace_not_allowed")),
    }
}
/// Construct only while holding the shared writer lock, including applier rechecks.
pub struct Passkey<'a> {
    pub config: &'a Config,
    pub root: &'a Path,
    pub lock: &'a crate::recovery::WriterLock,
}
impl SignatureVerifier for Passkey<'_> {
    fn verify(&self, namespace: &str, digest: &Sha256Hex, e: &SignatureEnvelope) -> Result<VerifiedSignature, Rejected> {
        let expected = challenge(namespace, digest)?;
        spud_response::approval::check_envelope_shape(e)?;
        if e.alg != SignatureAlg::WebauthnEs256 { return Err(Rejected::new("signature_alg_unsupported")); }
        let pin = self.config.keys.iter().find(|k| k.id == e.key_id).ok_or(Rejected::new("unknown_key"))?;
        let auth = decode(e.authenticator_data.as_deref().ok_or_else(refuse)?, 37)?;
        // No AT, ED, reserved bits or trailing CBOR accepted in this profile.
        if auth.len() != 37 || auth.get(..32) != Some(Sha256::digest(self.config.rp_id.as_bytes()).as_slice()) { return Err(refuse()); }
        let flags = *auth.get(32).ok_or_else(refuse)?;
        if flags & !0x1d != 0 || flags & 5 != 5 { return Err(refuse()); }
        let be = flags & 8 != 0;
        let bs = flags & 16 != 0;
        if bs && !be || be != (self.config.mode == Mode::Synced) { return Err(refuse()); }
        let client = decode(e.client_data_json.as_deref().ok_or_else(refuse)?, 4096)?;
        let v = json(&client)?;
        let o = v.as_object().ok_or_else(refuse)?;
        // The spec requires tolerating unknown keys, and Chrome adds one at random to
        // catch template matching. The signature covers them. topOrigin means embedded.
        if o.contains_key("topOrigin") { return Err(refuse()); }
        if text(&v, "type")? != "webauthn.get" || text(&v, "challenge")? != expected || text(&v, "origin")? != self.config.origin { return Err(refuse()); }
        if v.get("crossOrigin").is_some_and(|cross| cross != &Value::Bool(false)) { return Err(refuse()); }
        let sig = Signature::from_der(&decode(&e.signature, 72)?).map_err(|_| refuse())?;
        let mut message = auth.clone(); message.extend_from_slice(&Sha256::digest(&client));
        pin.public.verify(&message, &sig).map_err(|_| Rejected::new("signature_invalid"))?;
        let counter = u32::from_be_bytes(auth.get(33..37).ok_or_else(refuse)?.try_into().map_err(|_| refuse())?);
        let identity: [u8;32] = Sha256::digest(pin.public.to_encoded_point(false).as_bytes()).into();
        let encoded = spud_proto::canonical(&spud_proto::to_value(e).map_err(|_| refuse())?).map_err(|_| refuse())?;
        counter_record(self.root, &identity, counter, encoded.as_bytes(), self.lock)?;
        Ok(VerifiedSignature { key_id: pin.id.clone(), key_identity: identity, class: KeyClass::Act, user_presence: true, user_verification: true })
    }
}
fn counter_record(root: &Path, key: &[u8;32], counter: u32, envelope: &[u8], _lock: &crate::recovery::WriterLock) -> Result<(), Rejected> {
    use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
    let dir = root.join("passkey-counters");
    match std::fs::DirBuilder::new().mode(0o700).create(&dir) {
        Ok(()) => {
            let file = std::fs::OpenOptions::new().read(true).custom_flags(nix::libc::O_DIRECTORY | nix::libc::O_NOFOLLOW | nix::libc::O_CLOEXEC).open(&dir).map_err(|_| refuse())?;
            crate::service_identity::inherit(&file, root).map_err(|_| refuse())?;
            crate::privfile::sync_parent(&dir).map_err(|_| refuse())?;
        }
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {},
        Err(_) => return Err(refuse()),
    }
    crate::journal::NonceJournal::open(&dir)?;
    let identity = hex::encode(key);
    let digest = spud_proto::digest::sha256_hex(envelope);
    let name = format!("{identity}-{counter}-{digest}");
    let mut max = 0;
    let mut count = 0;
    let mut exact = false;
    for (n, entry) in std::fs::read_dir(&dir).map_err(|_| refuse())?.enumerate() {
        if n >= 16384 { return Err(Rejected::new("counter_capacity")); }
        count = n + 1;
        let entry = entry.map_err(|_| refuse())?;
        let file = entry.file_name().to_str().ok_or_else(refuse)?.to_owned();
        let fields: Vec<_> = file.split('-').collect();
        let [identity_field, number_field, digest_field] = fields.as_slice() else { return Err(refuse()); };
        Sha256Hex::parse(identity_field).map_err(|_| refuse())?;
        Sha256Hex::parse(digest_field).map_err(|_| refuse())?;
        let number = number_field.parse::<u32>().map_err(|_| refuse())?;
        if *number_field != number.to_string() { return Err(refuse()); }
        let raw = crate::privfile::read_private_file_bounded(&entry.path(), 64).map_err(|_| refuse())?;
        // Short of its digest: a crash while it was written. Its name still burns the counter,
        // and that assertion is refused from then on.
        if !digest_field.as_bytes().starts_with(&raw) { return Err(refuse()); }
        let whole = raw.len() == digest_field.len();
        if *identity_field == identity { max = max.max(number); exact |= whole && file == name; }
    }
    // Exact old assertions remain recheckable, but nonces/tickets prevent new action admission.
    if exact { return Ok(()); }
    if count >= 16384 { return Err(Rejected::new("counter_capacity")); }
    if max > 0 && counter <= max { return Err(Rejected::new("counter_replay")); }
    crate::privfile::create_private_file_excl(&dir.join(name), digest.as_str().as_bytes()).map_err(|_| refuse())
}

/// Small definite-length CBOR profile for fmt=none and COSE EC2/ES256 keys.
/// Rejects indefinite lengths, nonminimal encodings, duplicate/extra map keys,
/// tags, floats, nested structures and trailing bytes rather than interpreting them.
struct Cbor<'a> { raw: &'a [u8], at: usize }
impl<'a> Cbor<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], Rejected> {
        let end = self.at.checked_add(n).ok_or_else(refuse)?;
        let out = self.raw.get(self.at..end).ok_or_else(refuse)?; self.at = end; Ok(out)
    }
    fn head(&mut self, major: u8) -> Result<u64, Rejected> {
        let b = *self.take(1)?.first().ok_or_else(refuse)?;
        if b >> 5 != major { return Err(refuse()); }
        let n = match b & 31 {
            n @ 0..=23 => u64::from(n),
            24 => { let n = u64::from(*self.take(1)?.first().ok_or_else(refuse)?); if n < 24 { return Err(refuse()); } n },
            25 => { let b = self.take(2)?; let n = u64::from(u16::from_be_bytes(b.try_into().map_err(|_| refuse())?)); if n < 256 { return Err(refuse()); } n },
            _ => return Err(refuse()),
        };
        Ok(n)
    }
    fn bytes(&mut self, major: u8) -> Result<&'a [u8], Rejected> {
        let n = usize::try_from(self.head(major)?).map_err(|_| refuse())?; self.take(n)
    }
    fn int(&mut self) -> Result<i64, Rejected> {
        let major = *self.raw.get(self.at).ok_or_else(refuse)? >> 5;
        if major > 1 { return Err(refuse()); }
        let n = i64::try_from(self.head(major)?).map_err(|_| refuse())?;
        Ok(if major == 0 { n } else { -1-n })
    }
}
/// Read-only fmt=none registration validator. The owner must obtain the expected
/// random ceremony challenge independently; this command is not enrollment.
/// Prints a normalized public pin, never writes config or authorizes rotation.
pub fn registration(raw: &[u8], rp: &str, origin: &str, expected_challenge: &str, mode: Mode) -> Result<String, Rejected> {
    let expected = decode(expected_challenge, 64)?;
    if expected.len() < 32 { return Err(refuse()); }
    let v = json(raw)?;
    exact(&v, &["credential_id", "client_data_json", "attestation_object"])?;
    let client = decode(text(&v, "client_data_json")?, 4096)?;
    let cd = json(&client)?;
    let o = cd.as_object().ok_or_else(refuse)?;
    if o.contains_key("topOrigin")
        || text(&cd,"type")? != "webauthn.create" || text(&cd,"origin")? != origin
        || text(&cd,"challenge")? != expected_challenge
        || cd.get("crossOrigin").is_some_and(|v| v != &Value::Bool(false)) { return Err(refuse()); }
    let att = decode(text(&v,"attestation_object")?, 2048)?;
    let mut c = Cbor { raw: &att, at: 0 };
    if c.head(5)? != 3 { return Err(refuse()); }
    let (mut fmt, mut stmt, mut auth) = (false, false, None);
    for _ in 0..3 {
        match c.bytes(3)? {
            b"fmt" if !fmt => { if c.bytes(3)? != b"none" { return Err(refuse()); } fmt = true; },
            b"attStmt" if !stmt => { if c.head(5)? != 0 { return Err(refuse()); } stmt = true; },
            b"authData" if auth.is_none() => auth = Some(c.bytes(2)?),
            _ => return Err(refuse()),
        }
    }
    if !fmt || !stmt || c.at != att.len() { return Err(refuse()); }
    let auth = auth.ok_or_else(refuse)?;
    if auth.len() < 55 || auth.get(..32) != Some(Sha256::digest(rp.as_bytes()).as_slice()) { return Err(refuse()); }
    let flags = *auth.get(32).ok_or_else(refuse)?;
    if flags & !0x5d != 0 || flags & 0x45 != 0x45 || flags & 16 != 0 && flags & 8 == 0
        || (flags & 8 != 0) != (mode == Mode::Synced) { return Err(refuse()); }
    let n = usize::from(u16::from_be_bytes(auth.get(53..55).ok_or_else(refuse)?.try_into().map_err(|_| refuse())?));
    let credential = decode(text(&v,"credential_id")?,1023)?;
    if n != credential.len() || auth.get(55..55+n) != Some(credential.as_slice()) { return Err(refuse()); }
    let key = auth.get(55+n..).ok_or_else(refuse)?;
    let mut c = Cbor { raw: key, at: 0 };
    if c.head(5)? != 5 { return Err(refuse()); }
    let mut seen = Vec::new(); let (mut x, mut y) = (None, None);
    for _ in 0..5 {
        let k = c.int()?;
        if seen.contains(&k) { return Err(refuse()); } seen.push(k);
        match k {
            1 => if c.int()? != 2 { return Err(refuse()); },
            3 => if c.int()? != -7 { return Err(refuse()); },
            -1 => if c.int()? != 1 { return Err(refuse()); },
            -2 => x = Some(c.bytes(2)?),
            -3 => y = Some(c.bytes(2)?),
            _ => return Err(refuse()),
        }
    }
    if c.at != key.len() { return Err(refuse()); }
    let (x,y) = (x.ok_or_else(refuse)?, y.ok_or_else(refuse)?);
    if x.len() != 32 || y.len() != 32 { return Err(refuse()); }
    let mut point = vec![4]; point.extend_from_slice(x); point.extend_from_slice(y);
    let output = Value::Object(spud_proto::map_of([
        ("mode",Value::from(if mode == Mode::Device {"device"} else {"synced"})),
        ("rp_id",Value::from(rp)), ("origin",Value::from(origin)),
        ("credentials",Value::Array(vec![Value::Object(spud_proto::map_of([
            ("id",Value::from("primary")), ("credential_id",Value::from(B64.encode(credential))),
            ("public_key",Value::from(B64.encode(point))),
        ]))])),
    ]));
    let encoded = spud_proto::canonical(&output).map_err(|_| refuse())?;
    Config::parse(encoded.as_bytes())?;
    Ok(encoded)
}

/// Future Shell document confirmation seam. No console or production selection
/// calls this today. Validation/denylist precede cryptography and counter writes.
pub fn confirm_documents(
    verifier: &Passkey<'_>, registry: &Value, policy: &Value,
    envelope: &SignatureEnvelope, local: &crate::config::LocalConfig,
) -> Result<(), Rejected> {
    crate::local::operator_session()?;
    if local.state_root != verifier.root { return Err(refuse()); }
    let binding = crate::one_key::documents(registry, policy)?;
    verifier.verify(DOCUMENTS, &binding, envelope)?;
    crate::local::audit(local, &format!("passkey-documents-requested:{binding}"))?;
    let now = crate::clock::Clock::wall_ms(&crate::clock::SystemClock) / 1000;
    let path = crate::state_custody::confirmation_for_write(verifier.root, "passkey-documents-", &binding).map_err(|_| refuse())?;
    crate::privfile::create_private_file_excl(&path, now.to_string().as_bytes()).map_err(|_| refuse())
}
/// Must be checked for both documents on every future admission, including setup.
pub fn documents_ready(root: &Path, registry: &Value, policy: &Value, now: i64, wait: i64) -> Result<Sha256Hex, Rejected> {
    let binding = crate::one_key::documents(registry, policy)?;
    let path = crate::state_custody::confirmation_path(root, "passkey-documents-", &binding).map_err(|_| refuse())?;
    let raw = crate::privfile::read_private_file_bounded(&path, 32).map_err(|_| refuse())?;
    let at = std::str::from_utf8(&raw).map_err(|_| refuse())?.parse::<i64>().map_err(|_| refuse())?;
    crate::one_key::pending(at, now, wait)?;
    Ok(binding)
}

#[cfg(test)]
mod tests {
    use super::*;
    use p256::ecdsa::{SigningKey, signature::Signer as _};
    use std::os::unix::fs::PermissionsExt;
    fn config(key: &SigningKey, mode: &str) -> Config {
        Config::parse(format!(r#"{{"mode":"{mode}","rp_id":"example.test","origin":"https://example.test","credentials":[{{"id":"primary","credential_id":"AQ","public_key":"{}"}}]}}"#,B64.encode(key.verifying_key().to_encoded_point(false).as_bytes())).as_bytes()).unwrap()
    }
    fn assertion(key: &SigningKey, ns: &str, flags: u8, counter: u32, client: Option<String>) -> SignatureEnvelope {
        let mut auth = Sha256::digest(b"example.test").to_vec(); auth.push(flags); auth.extend_from_slice(&counter.to_be_bytes());
        let client = client.unwrap_or_else(||format!(r#"{{"type":"webauthn.get","challenge":"{}","origin":"https://example.test","crossOrigin":false}}"#,challenge(ns,&Sha256Hex::zero()).unwrap()));
        let mut message = auth.clone(); message.extend_from_slice(&Sha256::digest(client.as_bytes()));
        let sig: Signature = key.sign(&message);
        SignatureEnvelope { alg: SignatureAlg::WebauthnEs256,key_id:"primary".into(),signature:B64.encode(sig.to_der().as_bytes()),authenticator_data:Some(B64.encode(auth)),client_data_json:Some(B64.encode(client)) }
    }
    #[test]
    fn browser_extra_client_data_keys_are_tolerated_but_embedding_refuses() {
        let key = SigningKey::random(&mut p256::elliptic_curve::rand_core::OsRng);
        let root = tempfile::tempdir().unwrap(); std::fs::set_permissions(root.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        let lock = crate::recovery::WriterLock::acquire(&root.path().join("writer.lock")).unwrap();
        let config = config(&key,"device");
        let verifier = Passkey { config:&config, root:root.path(), lock:&lock };
        let ns = spud_response::namespace::MANIFEST;
        let base = format!(r#""type":"webauthn.get","challenge":"{}","origin":"https://example.test","crossOrigin":false"#, challenge(ns,&Sha256Hex::zero()).unwrap());
        let chrome = format!(r#"{{{base},"other_keys_can_be_added_here":"do not compare clientDataJSON against a template"}}"#);
        verifier.verify(ns,&Sha256Hex::zero(),&assertion(&key,ns,5,0,Some(chrome))).unwrap();
        let embedded = format!(r#"{{{base},"topOrigin":"https://attacker.test"}}"#);
        assert!(verifier.verify(ns,&Sha256Hex::zero(),&assertion(&key,ns,5,0,Some(embedded))).is_err());
        let repeated = format!(r#"{{{base},"origin":"https://attacker.test"}}"#);
        assert!(verifier.verify(ns,&Sha256Hex::zero(),&assertion(&key,ns,5,0,Some(repeated))).is_err());
    }
    #[test]
    fn software_authenticator_refusals_and_domains() {
        let key = SigningKey::random(&mut p256::elliptic_curve::rand_core::OsRng);
        let root = tempfile::tempdir().unwrap(); std::fs::set_permissions(root.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        let lock = crate::recovery::WriterLock::acquire(&root.path().join("writer.lock")).unwrap();
        let config = config(&key,"device");
        let verifier = Passkey { config:&config, root:root.path(), lock:&lock };
        let ns = spud_response::namespace::MANIFEST;
        let verify = |e: &SignatureEnvelope| verifier.verify(ns,&Sha256Hex::zero(),e);
        let good = assertion(&key,ns,5,0,None);
        verify(&good).unwrap(); verify(&good).unwrap();
        for flags in [0,1,4,13,21,29,37,69,133] { assert!(verify(&assertion(&key,ns,flags,0,None)).is_err(),"flags {flags}"); }
        let client = String::from_utf8(B64.decode(good.client_data_json.as_ref().unwrap()).unwrap()).unwrap();
        for bad in [client.replace("https://example.test","http://example.test"), client.replace("webauthn.get","webauthn.create"),client.replace("false","true"),client.replace("\"type\":", "\"type\":\"webauthn.get\",\"type\":"),client.replace(&challenge(ns,&Sha256Hex::zero()).unwrap(),"wrong"),"{".into(),"x".repeat(4097)] {
            assert!(verify(&assertion(&key,ns,5,0,Some(bad))).is_err());
        }
        for field in 0..5 {
            let mut bad = good.clone();
            match field {
                0 => bad.key_id = "unknown".into(),
                1 => bad.signature = "%%%".into(),
                2 => bad.authenticator_data = Some(B64.encode([0;37])),
                3 => bad.client_data_json = Some("=".into()),
                _ => { let wrong = SigningKey::random(&mut p256::elliptic_curve::rand_core::OsRng); bad = assertion(&wrong,ns,5,0,None); }
            }
            assert!(verify(&bad).is_err());
        }
        for field in 0..4 {
            let mut bad = good.clone();
            match field {
                0 => bad.key_id = "x".repeat(65),
                1 => bad.signature = "A".repeat(100),
                2 => bad.authenticator_data = Some("A".repeat(100)),
                _ => bad.client_data_json = Some("A".repeat(8192)),
            }
            assert!(verify(&bad).is_err());
        }
        let doc = assertion(&key,DOCUMENTS,5,0,None);
        assert!(verify(&doc).is_err());
        assert!(verifier.verify(DOCUMENTS,&Sha256Hex::zero(),&good).is_err());
        verify(&assertion(&key,ns,5,1,None)).unwrap();
        assert!(verify(&assertion(&key,ns,5,0,Some(client.replace("false", " false")))).is_err());
        assert!(verify(&assertion(&key,ns,5,1,Some(client.replace("false", " false")))).is_err());
        verify(&assertion(&key,ns,5,2,None)).unwrap();
        // Applier recheck remains permitted even after a later counter.
        verify(&good).unwrap();
    }
    #[test]
    fn synced_is_explicit_and_never_falls_back() {
        let key = SigningKey::random(&mut p256::elliptic_curve::rand_core::OsRng);
        let root = tempfile::tempdir().unwrap(); std::fs::set_permissions(root.path(),std::fs::Permissions::from_mode(0o700)).unwrap();
        let lock = crate::recovery::WriterLock::acquire(&root.path().join("writer.lock")).unwrap();
        let config = config(&key,"synced"); let v = Passkey { config:&config,root:root.path(),lock:&lock };
        for flags in [5,13,21,29] { assert_eq!(v.verify(spud_response::namespace::MANIFEST,&Sha256Hex::zero(),&assertion(&key,spud_response::namespace::MANIFEST,flags,0,None)).is_ok(), flags == 13 || flags == 29); }
        let selected = spud_response::approval_methods::SelectedVerifier { method:spud_response::approval_methods::ApprovalMethod::SyncedPasskey,verifier:&v };
        assert_eq!(selected.verify(spud_response::namespace::MANIFEST,&Sha256Hex::zero(),&assertion(&key,spud_response::namespace::MANIFEST,29,0,None)).unwrap_err().code(),"approval_method_unavailable");
        for value in ["passkey-device","passkey-synced","passkey"] { assert!(spud_response::approval_methods::ApprovalMethod::from_config(Some(value)).is_err()); }
    }
    fn cbor_bytes(out: &mut Vec<u8>, bytes: &[u8]) {
        if bytes.len() < 24 { out.push(0x40 + bytes.len() as u8); }
        else if bytes.len() < 256 { out.extend_from_slice(&[0x58, bytes.len() as u8]); }
        else { out.push(0x59); out.extend_from_slice(&(bytes.len() as u16).to_be_bytes()); }
        out.extend_from_slice(bytes);
    }
    #[test]
    fn none_registration_and_malformed_cbor() {
        let key = SigningKey::random(&mut p256::elliptic_curve::rand_core::OsRng);
        let point = key.verifying_key().to_encoded_point(false);
        let point = point.as_bytes();
        let challenge = B64.encode([7;32]);
        let client = format!(r#"{{"type":"webauthn.create","challenge":"{challenge}","origin":"https://example.test"}}"#);
        let mut auth = Sha256::digest(b"example.test").to_vec();
        auth.push(0x45); auth.extend_from_slice(&[0;20]); auth.extend_from_slice(&[0,1,1]);
        auth.extend_from_slice(&[0xa5,1,2,3,0x26,0x20,1,0x21]); cbor_bytes(&mut auth,&point[1..33]);
        auth.push(0x22); cbor_bytes(&mut auth,&point[33..65]);
        let mut att = vec![0xa3,0x63,b'f',b'm',b't',0x64,b'n',b'o',b'n',b'e',0x67];
        att.extend_from_slice(b"attStmt"); att.push(0xa0); att.push(0x68); att.extend_from_slice(b"authData"); cbor_bytes(&mut att,&auth);
        let blob = |att: &[u8]| format!(r#"{{"credential_id":"AQ","client_data_json":"{}","attestation_object":"{}"}}"#,B64.encode(&client),B64.encode(att));
        let pin = registration(blob(&att).as_bytes(),"example.test","https://example.test",&challenge,Mode::Device).unwrap();
        let config = Config::parse(pin.as_bytes()).unwrap(); assert_eq!(config.keys.len(),1);
        for n in 0..att.len() { assert!(registration(blob(&att[..n]).as_bytes(),"example.test","https://example.test",&challenge,Mode::Device).is_err()); }
        let mut trailing = att.clone(); trailing.push(0); assert!(registration(blob(&trailing).as_bytes(),"example.test","https://example.test",&challenge,Mode::Device).is_err());
        for b in [0xbf,0xff,0x83,0xa2,0xa4] { let mut bad = att.clone(); bad[0] = b; assert!(registration(blob(&bad).as_bytes(),"example.test","https://example.test",&challenge,Mode::Device).is_err()); }
        assert!(registration(blob(&att).as_bytes(),"example.test","https://example.test",&challenge,Mode::Synced).is_err());
        assert!(registration(blob(&att).as_bytes(),"other.test","https://example.test",&challenge,Mode::Device).is_err());
    }
    /// A crash while a counter was written refused every later approval.
    #[test]
    fn a_counter_torn_by_a_crash_is_burned_and_stops_no_later_one() {
        let root=tempfile::Builder::new().permissions(std::fs::Permissions::from_mode(0o700)).tempdir().unwrap();
        let lock = crate::recovery::WriterLock::acquire(&root.path().join("writer.lock")).unwrap();
        counter_record(root.path(),&[1;32],1,b"first",&lock).unwrap();
        for (counter, torn) in [(0, 0), (2, 0), (3, 20)] {
            let digest = spud_proto::digest::sha256_hex(b"lost");
            let name = format!("{}-{counter}-{digest}", hex::encode([1u8;32]));
            let path = root.path().join("passkey-counters").join(name);
            crate::privfile::create_private_file_excl(&path, &digest.as_str().as_bytes()[..torn]).unwrap();
            assert!(counter_record(root.path(),&[1;32],counter,b"lost",&lock).is_err(), "{counter}");
        }
        counter_record(root.path(),&[1;32],4,b"next",&lock).unwrap();
        // What no crash leaves is still a fault.
        let odd = format!("{}-9-{}", hex::encode([1u8;32]), spud_proto::digest::sha256_hex(b"odd"));
        crate::privfile::create_private_file_excl(&root.path().join("passkey-counters").join(odd), b"!").unwrap();
        assert!(counter_record(root.path(),&[1;32],10,b"later",&lock).is_err());
    }
    #[test]
    fn custody_reopen_counterless_and_two_credentials() {
        let root = tempfile::tempdir().unwrap(); std::fs::set_permissions(root.path(),std::fs::Permissions::from_mode(0o700)).unwrap();
        {
            let lock = crate::recovery::WriterLock::acquire(&root.path().join("writer.lock")).unwrap();
            counter_record(root.path(),&[1;32],0,b"first",&lock).unwrap();
            counter_record(root.path(),&[1;32],0,b"second",&lock).unwrap();
            counter_record(root.path(),&[2;32],9,b"backup",&lock).unwrap();
            counter_record(root.path(),&[1;32],4,b"nonzero",&lock).unwrap();
        }
        let lock = crate::recovery::WriterLock::acquire(&root.path().join("writer.lock")).unwrap();
        assert!(counter_record(root.path(),&[1;32],0,b"new-zero",&lock).is_err());
        assert!(counter_record(root.path(),&[1;32],3,b"regressed",&lock).is_err());
        counter_record(root.path(),&[1;32],0,b"first",&lock).unwrap();
        counter_record(root.path(),&[1;32],5,b"next",&lock).unwrap();
    }
    #[test]
    fn nist_p256_sha256_known_answer() {
        // NIST FIPS 186-4 SigGen P-256/SHA-256 first vector, public values only.
        // Offline source: RustCrypto p256 0.13.2 src/test_vectors/ecdsa.rs
        // (MIT OR Apache-2.0), citing NIST 186-4ecdsatestvectors.zip/SigGen.txt.
        use p256::ecdsa::signature::hazmat::PrehashVerifier as _;
        let point = hex::decode(concat!("04",
            "1ccbe91c075fc7f4f033bfa248db8fccd3565de94bbfb12f3c59ff46c271bf83",
            "ce4014c68811f9a21a1fdb2c0e6113e06db7ca93b7404e78dc7ccd5ca89a4ca9")).unwrap();
        let signature = hex::decode(concat!(
            "f3ac8061b514795b8843e3d6629527ed2afd6b1f6a555a7acabb5e6f79c8c2ac",
            "8bf77819ca05a6b2786c76262bf7371cef97b218e96f175a3ccdda2acc058903")).unwrap();
        let mut hash = hex::decode("44acf6b7e36c1342c2c5897204fe09504e1e2efb1a900377dbc4e7a6a133ec56").unwrap();
        let key = VerifyingKey::from_sec1_bytes(&point).unwrap();
        let sig = Signature::from_slice(&signature).unwrap();
        let der = sig.to_der(); let sig = Signature::from_der(der.as_bytes()).unwrap();
        key.verify_prehash(&hash, &sig).unwrap(); hash[0] ^= 1;
        assert!(key.verify_prehash(&hash, &sig).is_err());
    }
    proptest::proptest! {
        #[test]
        fn bounded_parsers_never_panic(raw in proptest::collection::vec(proptest::prelude::any::<u8>(), 0..9000)) {
            let _ = Config::parse(&raw);
            let _ = registration(&raw,"example.test","https://example.test",&B64.encode([1;32]),Mode::Device);
        }
    }
    #[test]
    fn strict_config_and_cbor_fuzz_refusals() {
        for raw in [b"{}".as_slice(),br#"{"mode":1,"mode":2}"#, &[0xff], &[0;8193]] { assert!(Config::parse(raw).is_err()); }
        for b in 0..=255 { let bytes = [b;32]; let mut c = Cbor {raw:&bytes,at:0}; let _ = c.head(5); let _ = c.bytes(2); }
    }
}
