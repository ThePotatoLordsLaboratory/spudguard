//! OpenSSH SSHSIG detached signatures from FIDO security keys
//! (`sk-ssh-ed25519@openssh.com`, `sk-ecdsa-sha2-nistp256@openssh.com`).
//!
//! Implemented from the private REA behaviour spec
//! (kept unpublished; no upstream code).
//! Product policy is deliberately stricter than OpenSSH (REA "intentional
//! differences"), and each stricter rejection has its own code:
//!
//! - exactly one armour block, header at byte 0, LF or CRLF, only base64 and
//!   blank space in the body, at most one final line ending, nothing after the
//!   footer (`malformed_armor`); canonical padding, standard alphabet;
//! - version exactly 1 (`unsupported_version`, OpenSSH also accepts 0);
//! - reserved field must be empty (`unsupported_reserved`; OpenSSH ignores it);
//! - only the two raw SK algorithms (`unsupported_algorithm`: plain keys,
//!   certificates, WebAuthn and RSA are refused by name);
//! - complete consumption at every nesting level (`trailing_bytes`);
//! - minimal, positive SSH mpints for ECDSA r/s (`invalid_signature`);
//! - application exactly `ssh:` (`application_mismatch`);
//! - flags authenticated **before** they are interpreted; UP and UV required by
//!   the owner profile; any bit outside `0x05` refused (`unsupported_flags`).
//!
//! Bounds (REA "proposed product limits"): armour 24 KiB, decoded envelope
//! 16 KiB, key blob 1 KiB, signature 256 B, identifiers 255 B, message 1 MiB.

use crate::wire::{Reader, put_string};
use base64::Engine as _;
use sha2::{Digest, Sha256, Sha512};
use spud_proto::Rejected;

/// Six raw magic bytes; no length prefix.
pub const MAGIC: &[u8; 6] = b"SSHSIG";
/// The only accepted envelope version.
pub const VERSION: u32 = 1;
/// Armour header.
pub const ARMOR_BEGIN: &str = "-----BEGIN SSH SIGNATURE-----";
/// Armour footer.
pub const ARMOR_END: &str = "-----END SSH SIGNATURE-----";
/// Armoured text budget.
pub const MAX_ARMOR_BYTES: usize = 24 * 1024;
/// Decoded envelope budget.
pub const MAX_ENVELOPE_BYTES: usize = 16 * 1024;
/// Public key blob budget.
pub const MAX_PUBLIC_KEY_BYTES: usize = 1024;
/// Signature object budget.
pub const MAX_SIGNATURE_BYTES: usize = 256;
/// Namespace / application / principal budget.
pub const MAX_IDENT_BYTES: usize = 255;
/// Message budget.
pub const MAX_MESSAGE_BYTES: usize = 1024 * 1024;
/// Algorithm name budget.
const MAX_ALG_NAME: usize = 64;
/// Two minimal mpints of at most 33 bytes each, with their length prefixes.
const MAX_ECDSA_INNER: usize = 2 * (4 + 33);

/// SK Ed25519 algorithm name.
pub const ALG_SK_ED25519: &str = "sk-ssh-ed25519@openssh.com";
/// SK ECDSA P-256 algorithm name.
pub const ALG_SK_ECDSA_P256: &str = "sk-ecdsa-sha2-nistp256@openssh.com";
/// The only accepted FIDO application.
pub const SK_APPLICATION: &[u8] = b"ssh:";
/// User presence flag.
pub const FLAG_UP: u8 = 0x01;
/// User verification flag.
pub const FLAG_UV: u8 = 0x04;
/// Flags the raw-SK profile understands.
pub const FLAGS_KNOWN: u8 = FLAG_UP | FLAG_UV;

/// Message hash named in the envelope.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HashAlg {
    /// `sha256`
    Sha256,
    /// `sha512`
    Sha512,
}

impl HashAlg {
    /// The exact lowercase wire name.
    pub fn name(self) -> &'static str {
        match self {
            HashAlg::Sha256 => "sha256",
            HashAlg::Sha512 => "sha512",
        }
    }

    pub(crate) fn parse(b: &[u8]) -> Result<Self, Rejected> {
        match b {
            b"sha256" => Ok(HashAlg::Sha256),
            b"sha512" => Ok(HashAlg::Sha512),
            _ => Err(Rejected::new("unsupported_hash")),
        }
    }

    /// `H(message)` as raw bytes.
    pub fn digest(self, message: &[u8]) -> Vec<u8> {
        match self {
            HashAlg::Sha256 => Sha256::digest(message).to_vec(),
            HashAlg::Sha512 => Sha512::digest(message).to_vec(),
        }
    }
}

/// A raw security-key public key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SkPublicKey {
    /// `sk-ssh-ed25519@openssh.com`
    Ed25519 {
        /// 32-byte Ed25519 point.
        key: [u8; 32],
        /// FIDO application (part of the key identity).
        application: Vec<u8>,
    },
    /// `sk-ecdsa-sha2-nistp256@openssh.com`
    EcdsaP256 {
        /// SEC1 uncompressed point.
        point: [u8; 65],
        /// FIDO application.
        application: Vec<u8>,
    },
}

fn application(b: &[u8]) -> Result<Vec<u8>, Rejected> {
    if b.is_empty() || b.contains(&0) {
        return Err(Rejected::new("invalid_key"));
    }
    Ok(b.to_vec())
}

impl SkPublicKey {
    /// Strictly parse a public key blob (complete consumption, validated point).
    pub fn parse(blob: &[u8]) -> Result<Self, Rejected> {
        if blob.len() > MAX_PUBLIC_KEY_BYTES {
            return Err(Rejected::new("input_too_large"));
        }
        let mut r = Reader::new(blob);
        let alg = r.string(MAX_ALG_NAME)?;
        let key = if alg == ALG_SK_ED25519.as_bytes() {
            let key: [u8; 32] = r.string(32)?.try_into().map_err(|_| Rejected::new("invalid_key"))?;
            let application = application(r.string(MAX_IDENT_BYTES)?)?;
            let vk = ed25519_dalek::VerifyingKey::from_bytes(&key).map_err(|_| Rejected::new("invalid_key"))?;
            if vk.is_weak() {
                return Err(Rejected::new("invalid_key"));
            }
            SkPublicKey::Ed25519 { key, application }
        } else if alg == ALG_SK_ECDSA_P256.as_bytes() {
            if r.string(16)? != b"nistp256" {
                return Err(Rejected::new("invalid_key"));
            }
            let point: [u8; 65] = r.string(65)?.try_into().map_err(|_| Rejected::new("invalid_key"))?;
            if point.first() != Some(&0x04) {
                return Err(Rejected::new("invalid_key"));
            }
            p256::ecdsa::VerifyingKey::from_sec1_bytes(&point).map_err(|_| Rejected::new("invalid_key"))?;
            let application = application(r.string(MAX_IDENT_BYTES)?)?;
            SkPublicKey::EcdsaP256 { point, application }
        } else {
            return Err(Rejected::new("unsupported_algorithm"));
        };
        r.finish()?;
        Ok(key)
    }

    /// The canonical blob.
    pub fn to_blob(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(128);
        match self {
            SkPublicKey::Ed25519 { key, application } => {
                put_string(&mut out, ALG_SK_ED25519.as_bytes());
                put_string(&mut out, key);
                put_string(&mut out, application);
            }
            SkPublicKey::EcdsaP256 { point, application } => {
                put_string(&mut out, ALG_SK_ECDSA_P256.as_bytes());
                put_string(&mut out, b"nistp256");
                put_string(&mut out, point);
                put_string(&mut out, application);
            }
        }
        out
    }

    /// Algorithm name.
    pub fn algorithm(&self) -> &'static str {
        match self {
            SkPublicKey::Ed25519 { .. } => ALG_SK_ED25519,
            SkPublicKey::EcdsaP256 { .. } => ALG_SK_ECDSA_P256,
        }
    }

    /// FIDO application.
    pub fn application(&self) -> &[u8] {
        match self {
            SkPublicKey::Ed25519 { application, .. } | SkPublicKey::EcdsaP256 { application, .. } => application,
        }
    }

    /// Full-key identity: SHA-256 of the canonical blob (algorithm, key and application).
    pub fn digest(&self) -> [u8; 32] {
        Sha256::digest(self.to_blob()).into()
    }
}

/// A raw SK signature object with its signed flags and counter.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SkSignature {
    /// Ed25519 (64-byte signature).
    Ed25519 {
        /// Raw signature.
        signature: [u8; 64],
        /// Signed authenticator flags.
        flags: u8,
        /// Signed counter.
        counter: u32,
    },
    /// ECDSA P-256 (r, s as 32-byte big-endian scalars).
    EcdsaP256 {
        /// r
        r: [u8; 32],
        /// s
        s: [u8; 32],
        /// Signed authenticator flags.
        flags: u8,
        /// Signed counter.
        counter: u32,
    },
}

/// Parse a minimal positive SSH mpint of at most 32 value bytes, left-padded.
fn mpint32(r: &mut Reader<'_>) -> Result<[u8; 32], Rejected> {
    let raw = r.string(33)?;
    let value = match raw {
        [] => return Err(Rejected::new("invalid_signature")),
        [first, ..] if first & 0x80 != 0 => return Err(Rejected::new("invalid_signature")),
        [0, rest @ ..] => match rest.first() {
            Some(b) if b & 0x80 != 0 => rest,
            _ => return Err(Rejected::new("invalid_signature")),
        },
        _ => raw,
    };
    if value.len() > 32 {
        return Err(Rejected::new("invalid_signature"));
    }
    let mut out = [0u8; 32];
    let start = 32usize.checked_sub(value.len()).ok_or(Rejected::new("invalid_signature"))?;
    out.get_mut(start..).ok_or(Rejected::new("invalid_signature"))?.copy_from_slice(value);
    Ok(out)
}

impl SkSignature {
    /// Parse the signature object for `key` (the algorithm must match exactly).
    pub fn parse(blob: &[u8], key: &SkPublicKey) -> Result<Self, Rejected> {
        if blob.len() > MAX_SIGNATURE_BYTES {
            return Err(Rejected::new("input_too_large"));
        }
        let mut r = Reader::new(blob);
        let alg = r.string(MAX_ALG_NAME)?;
        if alg != key.algorithm().as_bytes() {
            return Err(Rejected::new("signature_algorithm_mismatch"));
        }
        let sig = match key {
            SkPublicKey::Ed25519 { .. } => {
                let raw = r.string(64)?;
                let signature: [u8; 64] = raw.try_into().map_err(|_| Rejected::new("invalid_signature"))?;
                let flags = r.u8()?;
                let counter = r.u32()?;
                SkSignature::Ed25519 { signature, flags, counter }
            }
            SkPublicKey::EcdsaP256 { .. } => {
                let inner = r.string(MAX_ECDSA_INNER)?;
                let flags = r.u8()?;
                let counter = r.u32()?;
                let mut ir = Reader::new(inner);
                let rr = mpint32(&mut ir)?;
                let ss = mpint32(&mut ir)?;
                ir.finish()?;
                SkSignature::EcdsaP256 { r: rr, s: ss, flags, counter }
            }
        };
        r.finish()?;
        Ok(sig)
    }

    /// `(flags, counter)` as carried (authenticated only after [`verify`] succeeds).
    pub fn flags_counter(&self) -> (u8, u32) {
        match self {
            SkSignature::Ed25519 { flags, counter, .. } | SkSignature::EcdsaP256 { flags, counter, .. } => {
                (*flags, *counter)
            }
        }
    }
}

/// A parsed SSHSIG envelope.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Envelope {
    /// Embedded signer key (unverified until [`verify`]).
    pub public_key: SkPublicKey,
    /// The exact embedded key blob.
    pub public_key_blob: Vec<u8>,
    /// Namespace from the envelope.
    pub namespace: String,
    /// Message hash.
    pub hash_alg: HashAlg,
    /// Signature object.
    pub signature: SkSignature,
}

fn is_b64_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'=')
}

/// Decode exactly one armour block (product policy; see the module docs).
pub fn dearmor(text: &[u8]) -> Result<Vec<u8>, Rejected> {
    if text.len() > MAX_ARMOR_BYTES {
        return Err(Rejected::new("input_too_large"));
    }
    let rest = text.strip_prefix(ARMOR_BEGIN.as_bytes()).ok_or(Rejected::new("malformed_armor"))?;
    let rest =
        rest.strip_prefix(b"\r\n").or_else(|| rest.strip_prefix(b"\n")).ok_or(Rejected::new("malformed_armor"))?;
    // The footer must be preceded by LF and must be the last line.
    let mut footer = Vec::with_capacity(ARMOR_END.len().saturating_add(1));
    footer.push(b'\n');
    footer.extend_from_slice(ARMOR_END.as_bytes());
    let pos =
        rest.windows(footer.len()).position(|w| w == footer.as_slice()).ok_or(Rejected::new("malformed_armor"))?;
    let (body, tail) = rest.split_at_checked(pos).ok_or(Rejected::new("malformed_armor"))?;
    let after = tail.get(footer.len()..).ok_or(Rejected::new("malformed_armor"))?;
    if !matches!(after, b"" | b"\n" | b"\r\n") {
        return Err(Rejected::new("malformed_armor"));
    }
    let body = body.strip_suffix(b"\r").unwrap_or(body);
    let mut compact = Vec::with_capacity(body.len());
    let mut iter = body.iter().copied().peekable();
    while let Some(b) = iter.next() {
        match b {
            b' ' | b'\t' | b'\n' => {}
            b'\r' => {
                if iter.peek() != Some(&b'\n') {
                    return Err(Rejected::new("malformed_armor"));
                }
            }
            b if is_b64_char(b) => compact.push(b),
            _ => return Err(Rejected::new("malformed_armor")),
        }
    }
    if compact.is_empty() {
        return Err(Rejected::new("malformed_armor"));
    }
    let decoded =
        base64::engine::general_purpose::STANDARD.decode(&compact).map_err(|_| Rejected::new("malformed_armor"))?;
    if decoded.len() > MAX_ENVELOPE_BYTES {
        return Err(Rejected::new("input_too_large"));
    }
    Ok(decoded)
}

/// Armour a binary envelope the way `ssh-keygen -Y sign` does (70-column body, LF).
pub fn armor(envelope: &[u8]) -> String {
    let b64 = base64::engine::general_purpose::STANDARD.encode(envelope);
    let mut out = String::with_capacity(b64.len().saturating_add(80));
    out.push_str(ARMOR_BEGIN);
    out.push('\n');
    for chunk in b64.as_bytes().chunks(70) {
        out.push_str(std::str::from_utf8(chunk).unwrap_or(""));
        out.push('\n');
    }
    out.push_str(ARMOR_END);
    out.push('\n');
    out
}

pub(crate) fn text_ident(b: &[u8], code: &'static str) -> Result<String, Rejected> {
    if b.is_empty() || b.len() > MAX_IDENT_BYTES || b.iter().any(|&c| !(0x21..=0x7e).contains(&c)) {
        return Err(Rejected::new(code));
    }
    String::from_utf8(b.to_vec()).map_err(|_| Rejected::new(code))
}

/// Resource/profile guard only. No parsed outer authority escapes this function.
/// All nested allocating lengths are bounded before ssh-key sees any bytes.
fn preflight(bin: &[u8]) -> Result<(), Rejected> {
    if bin.len() > MAX_ENVELOPE_BYTES {
        return Err(Rejected::new("input_too_large"));
    }
    let mut r = Reader::new(bin);
    if r.take(MAGIC.len())? != MAGIC {
        return Err(Rejected::new("malformed_wire"));
    }
    if r.u32()? != VERSION {
        return Err(Rejected::new("unsupported_version"));
    }
    let key = SkPublicKey::parse(r.string(MAX_PUBLIC_KEY_BYTES)?)?;
    text_ident(r.string(MAX_IDENT_BYTES)?, "namespace_invalid")?;
    if !r.string(MAX_ENVELOPE_BYTES)?.is_empty() {
        return Err(Rejected::new("unsupported_reserved"));
    }
    HashAlg::parse(r.string(16)?)?;
    SkSignature::parse(r.string(MAX_SIGNATURE_BYTES)?, &key)?;
    r.finish()
}

impl Envelope {
    /// Parse via the vetted SSHSIG framing implementation, after allocation prechecks.
    pub fn parse(bin: &[u8]) -> Result<Self, Rejected> {
        preflight(bin)?;
        Self::from_vetted(&armor(bin).into_bytes(), bin)
    }

    /// Strict armour policy and bounded preflight precede the library. A library
    /// rejection is final: there is no independent outer-parser fallback.
    pub fn from_armored(text: &[u8]) -> Result<Self, Rejected> {
        let bin = dearmor(text)?;
        preflight(&bin)?;
        Self::from_vetted(text, &bin)
    }

    fn from_vetted(text: &[u8], bin: &[u8]) -> Result<Self, Rejected> {
        let vetted = ssh_key::SshSig::from_pem(text).map_err(|_| Rejected::new("sshsig_framing_rejected"))?;
        let public_key_blob = ssh_key::PublicKey::new(vetted.public_key().clone(), "")
            .to_bytes()
            .map_err(|_| Rejected::new("invalid_key"))?;
        // Extract identity through public SK APIs, never through an independent
        // outer authority parser. Preflight already checked strict key points.
        let public_key = match vetted.public_key() {
            ssh_key::public::KeyData::SkEd25519(sk) => {
                SkPublicKey::Ed25519 { key: sk.public_key().0, application: application(sk.application().as_bytes())? }
            }
            ssh_key::public::KeyData::SkEcdsaSha2NistP256(sk) => SkPublicKey::EcdsaP256 {
                point: sk.ec_point().as_bytes().try_into().map_err(|_| Rejected::new("invalid_key"))?,
                application: application(sk.application().as_bytes())?,
            },
            _ => return Err(Rejected::new("unsupported_algorithm")),
        };
        if public_key.to_blob() != public_key_blob {
            return Err(Rejected::new("noncanonical_envelope"));
        }
        let namespace = text_ident(vetted.namespace().as_bytes(), "namespace_invalid")?;
        let hash_alg = match vetted.hash_alg() {
            ssh_key::HashAlg::Sha256 => HashAlg::Sha256,
            ssh_key::HashAlg::Sha512 => HashAlg::Sha512,
            _ => return Err(Rejected::new("unsupported_hash")),
        };
        if vetted.algorithm().as_str() != public_key.algorithm() {
            return Err(Rejected::new("signature_algorithm_mismatch"));
        }
        // ssh-key exposes SK signature data as raw signature bytes followed by
        // the five signed flags/counter bytes (P256 data includes two mpints).
        let data = vetted.signature_bytes();
        let cut = data.len().checked_sub(5).ok_or(Rejected::new("invalid_signature"))?;
        let mut blob = Vec::with_capacity(MAX_SIGNATURE_BYTES);
        put_string(&mut blob, vetted.signature().algorithm().as_str().as_bytes());
        put_string(&mut blob, data.get(..cut).ok_or(Rejected::new("invalid_signature"))?);
        blob.extend_from_slice(data.get(cut..).ok_or(Rejected::new("invalid_signature"))?);
        let signature = SkSignature::parse(&blob, &public_key)?;
        let envelope = Self { public_key, public_key_blob, namespace, hash_alg, signature };
        // Exact canonical identity and complete consumption, including nested
        // fields: library normalization can never enlarge accepted authority.
        if envelope.to_bytes() != bin {
            return Err(Rejected::new("noncanonical_envelope"));
        }
        Ok(envelope)
    }

    /// Serialize (used by tests and the owner tooling; mirrors [`Envelope::parse`]).
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(256);
        out.extend_from_slice(MAGIC);
        out.extend_from_slice(&VERSION.to_be_bytes());
        put_string(&mut out, &self.public_key_blob);
        put_string(&mut out, self.namespace.as_bytes());
        put_string(&mut out, b"");
        put_string(&mut out, self.hash_alg.name().as_bytes());
        put_string(&mut out, &signature_blob(&self.public_key, &self.signature));
        out
    }
}

fn mpint_bytes(v: &[u8; 32]) -> Vec<u8> {
    let trimmed: &[u8] = match v.iter().position(|&b| b != 0) {
        Some(i) => v.get(i..).unwrap_or(&[]),
        None => &[],
    };
    let mut out = Vec::with_capacity(33);
    if trimmed.first().is_some_and(|b| b & 0x80 != 0) {
        out.push(0);
    }
    out.extend_from_slice(trimmed);
    out
}

/// Serialize a signature object (mirror of [`SkSignature::parse`]).
pub fn signature_blob(key: &SkPublicKey, sig: &SkSignature) -> Vec<u8> {
    let mut out = Vec::with_capacity(128);
    put_string(&mut out, key.algorithm().as_bytes());
    match sig {
        SkSignature::Ed25519 { signature, flags, counter } => {
            put_string(&mut out, signature);
            out.push(*flags);
            out.extend_from_slice(&counter.to_be_bytes());
        }
        SkSignature::EcdsaP256 { r, s, flags, counter } => {
            let mut inner = Vec::with_capacity(74);
            put_string(&mut inner, &mpint_bytes(r));
            put_string(&mut inner, &mpint_bytes(s));
            put_string(&mut out, &inner);
            out.push(*flags);
            out.extend_from_slice(&counter.to_be_bytes());
        }
    }
    out
}

/// `T = "SSHSIG" || S(namespace) || S("") || S(hash_alg) || S(H(M))`.
pub fn signed_data(namespace: &[u8], hash_alg: HashAlg, message_hash: &[u8]) -> Vec<u8> {
    let mut t = Vec::with_capacity(160);
    t.extend_from_slice(MAGIC);
    put_string(&mut t, namespace);
    put_string(&mut t, b"");
    put_string(&mut t, hash_alg.name().as_bytes());
    put_string(&mut t, message_hash);
    t
}

/// `A = SHA256(application) || F || U32(C) || SHA256(T)` (69 bytes; always SHA-256).
pub fn authenticator_payload(application: &[u8], flags: u8, counter: u32, signed_data: &[u8]) -> [u8; 69] {
    let mut a = [0u8; 69];
    let app = Sha256::digest(application);
    let t = Sha256::digest(signed_data);
    let mut v = Vec::with_capacity(69);
    v.extend_from_slice(&app);
    v.push(flags);
    v.extend_from_slice(&counter.to_be_bytes());
    v.extend_from_slice(&t);
    a.copy_from_slice(&v);
    a
}

/// Which authenticator flags a key class must present.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FlagPolicy {
    /// Require UP (`0x01`).
    pub require_up: bool,
    /// Require UV (`0x04`).
    pub require_uv: bool,
}

impl FlagPolicy {
    /// Owner action profile: touch **and** PIN.
    pub const OWNER: FlagPolicy = FlagPolicy { require_up: true, require_uv: true };
}

/// A cryptographically verified signature (flags and counter now authenticated).
/// This is **not** authorization: see [`crate::allowed_signers::SignerPolicy::authorize`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedSignature {
    /// Algorithm name.
    pub algorithm: &'static str,
    /// The verified signer key.
    pub public_key: SkPublicKey,
    /// SHA-256 of the full key blob.
    pub key_digest: [u8; 32],
    /// Namespace (equal to the expected one).
    pub namespace: String,
    /// Hash used for the message.
    pub hash_alg: HashAlg,
    /// `H(message)`.
    pub message_digest: Vec<u8>,
    /// Authenticated flags.
    pub flags: u8,
    /// Authenticated counter (audit metadata only, never a freshness proof).
    pub counter: u32,
}

/// Verify `envelope` over the exact `message` bytes in `expected_namespace`.
///
/// Order (REA state machine steps 2–6): namespace equality, application, hash,
/// signed data, authenticator payload, crypto (`verify_strict` / P-256 ECDSA
/// over `A`), then flags, which are trusted only after the crypto check.
pub fn verify(
    envelope: &Envelope,
    expected_namespace: &str,
    message: &[u8],
    flags_policy: FlagPolicy,
) -> Result<VerifiedSignature, Rejected> {
    if expected_namespace.is_empty() {
        return Err(Rejected::new("namespace_invalid"));
    }
    if envelope.namespace != expected_namespace {
        return Err(Rejected::new("namespace_mismatch"));
    }
    if message.len() > MAX_MESSAGE_BYTES {
        return Err(Rejected::new("input_too_large"));
    }
    if envelope.public_key.application() != SK_APPLICATION {
        return Err(Rejected::new("application_mismatch"));
    }
    if envelope.public_key.to_blob() != envelope.public_key_blob {
        return Err(Rejected::new("invalid_key"));
    }
    let message_digest = envelope.hash_alg.digest(message);
    let library_hash = match envelope.hash_alg {
        HashAlg::Sha256 => ssh_key::HashAlg::Sha256,
        HashAlg::Sha512 => ssh_key::HashAlg::Sha512,
    };
    let t = ssh_key::SshSig::signed_data(expected_namespace, library_hash, message)
        .map_err(|_| Rejected::new("sshsig_framing_rejected"))?;
    let (flags, counter) = envelope.signature.flags_counter();
    let a = authenticator_payload(envelope.public_key.application(), flags, counter, &t);
    match (&envelope.public_key, &envelope.signature) {
        (SkPublicKey::Ed25519 { key, .. }, SkSignature::Ed25519 { signature, .. }) => {
            let vk = ed25519_dalek::VerifyingKey::from_bytes(key).map_err(|_| Rejected::new("invalid_key"))?;
            let sig = ed25519_dalek::Signature::from_bytes(signature);
            vk.verify_strict(&a, &sig).map_err(|_| Rejected::new("invalid_signature"))?;
        }
        (SkPublicKey::EcdsaP256 { point, .. }, SkSignature::EcdsaP256 { r, s, .. }) => {
            use p256::ecdsa::signature::Verifier as _;
            let vk = p256::ecdsa::VerifyingKey::from_sec1_bytes(point).map_err(|_| Rejected::new("invalid_key"))?;
            let sig = p256::ecdsa::Signature::from_scalars(*r, *s).map_err(|_| Rejected::new("invalid_signature"))?;
            // The message API hashes A with SHA-256 exactly once.
            vk.verify(&a, &sig).map_err(|_| Rejected::new("invalid_signature"))?;
        }
        _ => return Err(Rejected::new("signature_algorithm_mismatch")),
    }
    // Flags are authenticated only from here on.
    if flags & !FLAGS_KNOWN != 0 {
        return Err(Rejected::new("unsupported_flags"));
    }
    if flags_policy.require_up && flags & FLAG_UP == 0 {
        return Err(Rejected::new("missing_up"));
    }
    if flags_policy.require_uv && flags & FLAG_UV == 0 {
        return Err(Rejected::new("missing_uv"));
    }
    Ok(VerifiedSignature {
        algorithm: envelope.public_key.algorithm(),
        public_key: envelope.public_key.clone(),
        key_digest: envelope.public_key.digest(),
        namespace: envelope.namespace.clone(),
        hash_alg: envelope.hash_alg,
        message_digest,
        flags,
        counter,
    })
}

/// `sha256:<hex>` spelling of a full-key digest (used as a log-safe key label).
pub fn key_label(digest: &[u8; 32]) -> String {
    format!("sha256:{}", hex::encode(digest))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mpint_rules() {
        spud_response::denylist::enable_test_site();
        let parse = |bytes: &[u8]| {
            let mut buf = Vec::new();
            put_string(&mut buf, bytes);
            let mut r = Reader::new(&buf);
            mpint32(&mut r).map(|v| v.to_vec()).map_err(|e| e.code())
        };
        assert_eq!(parse(&[]).unwrap_err(), "invalid_signature"); // zero
        assert_eq!(parse(&[0x80]).unwrap_err(), "invalid_signature"); // negative
        assert_eq!(parse(&[0x00, 0x01]).unwrap_err(), "invalid_signature"); // nonminimal
        assert_eq!(parse(&[0x00]).unwrap_err(), "invalid_signature"); // padded zero
        let mut v = vec![0u8; 32];
        v[31] = 1;
        assert_eq!(parse(&[0x01]).unwrap(), v);
        let mut big = vec![0x00];
        big.extend_from_slice(&[0xff; 32]);
        assert_eq!(parse(&big).unwrap(), vec![0xff; 32]);
        assert_eq!(parse(&[0x01; 33]).unwrap_err(), "invalid_signature");
        assert_eq!(parse(&[0x01; 34]).unwrap_err(), "field_too_large");
        // Round trip of the encoder.
        for value in [[0u8; 32], [0xffu8; 32], [0x7fu8; 32]] {
            let enc = mpint_bytes(&value);
            if value == [0u8; 32] {
                assert!(enc.is_empty());
            } else {
                assert_eq!(parse(&enc).unwrap(), value.to_vec());
            }
        }
    }

    #[test]
    fn authenticator_payload_layout() {
        spud_response::denylist::enable_test_site();
        let a = authenticator_payload(b"ssh:", 0x05, 0x0102_0304, b"T");
        assert_eq!(&a[..32], Sha256::digest(b"ssh:").as_slice());
        assert_eq!(a[32], 0x05);
        assert_eq!(&a[33..37], &[1, 2, 3, 4]);
        assert_eq!(&a[37..], Sha256::digest(b"T").as_slice());
    }
}
