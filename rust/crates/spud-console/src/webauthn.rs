//! Pure-Rust WebAuthn Level 2 (ES256 / P-256) verification and credential registry for
//! hardware security keys (YubiKey, FIDO2 USB/NFC) and synced passkeys (FaceID / TouchID)
//! unlocking Console Admin Mode.
//!
//! Security boundaries:
//! - Off by default (`admin_passkeys_file` is `None`).
//! - The browser can NEVER pin, modify, or replace credentials. Keys are pinned only from
//!   the host CLI (`spudd console-admin-init --passkey-register-file ...`).
//! - Every assertion verifies exact `rpIdHash`, exact `origin`, exact single-use `challenge`,
//!   `type == "webauthn.get"`, `crossOrigin != true`, absence of `topOrigin`, `UP + UV` flags,
//!   hardware-bound `BE == 0` enforcement for `hardware_key` credentials, ECDSA P-256 DER
//!   signature over `authData || SHA256(clientDataJSON)`, and monotonic `signCount` rollback
//!   detection stored in `operator.sqlite`.

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD as B64};
use p256::ecdsa::{Signature, VerifyingKey, signature::Verifier as _};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use spud_proto::{Value, strict};
use spud_store::fs::{ModeRule, read_private_file_bounded, write_private_file_atomic};
use std::collections::BTreeSet;
use std::path::Path;

/// Schema identifier of `admin_passkeys_file`.
pub const PASSKEYS_SCHEMA: &str = "spudguard.admin-passkeys.v1";
/// Maximum size of `admin_passkeys_file` (16 KiB).
pub const MAX_PASSKEYS_FILE_BYTES: u64 = 16 * 1024;
/// Maximum registered passkeys / hardware keys per console.
pub const MAX_CREDENTIALS: usize = 16;
/// Prefix used in `admin_challenges` so WebAuthn challenges are domain-separated from SSH challenges.
pub const WEBAUTHN_CHALLENGE_PREFIX: &str = "spudguard-webauthn-v1:";
/// Dedicated CSP applied ONLY to the isolated `/settings/passkey` ceremony page.
/// Every other Console page keeps strict `script-src 'none'; connect-src 'none'`.
pub const PASSKEY_CSP: &str = "default-src 'none'; script-src 'self'; object-src 'none'; style-src 'self'; img-src 'self'; manifest-src 'self'; connect-src 'none'; frame-src 'none'; worker-src 'none'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'";
/// Dedicated Permissions-Policy applied ONLY to `/settings/passkey` so the browser allows
/// same-origin WebAuthn calls (`publickey-credentials-get=(self)` and `-create=(self)`).
pub const PASSKEY_PERMISSIONS_POLICY: &str = "accelerometer=(), camera=(), display-capture=(), geolocation=(), gyroscope=(), magnetometer=(), microphone=(), midi=(), payment=(), publickey-credentials-get=(self), publickey-credentials-create=(self), usb=()";

const FLAG_UP: u8 = 0x01;
const FLAG_UV: u8 = 0x04;
const FLAG_BE: u8 = 0x08;
const FLAG_BS: u8 = 0x10;
const FLAG_AT: u8 = 0x40;

/// Whether a registered credential is a device/hardware-bound security key or a synced passkey.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CredentialKind {
    /// Hardware-bound FIDO2 / YubiKey security key (backup-eligible flag `BE` must be `0`).
    HardwareKey,
    /// Platform or cloud-synced passkey (FaceID / TouchID / Password Manager; `UP + UV` required).
    SyncedPasskey,
}

impl CredentialKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            CredentialKind::HardwareKey => "hardware_key",
            CredentialKind::SyncedPasskey => "synced_passkey",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "hardware_key" => Some(CredentialKind::HardwareKey),
            "synced_passkey" => Some(CredentialKind::SyncedPasskey),
            _ => None,
        }
    }
}

/// One pinned WebAuthn ES256 credential loaded from `admin_passkeys_file`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PasskeyCredential {
    pub id: String,
    pub label: String,
    pub credential_id: Vec<u8>,
    pub public_key: VerifyingKey,
    pub kind: CredentialKind,
}

/// Complete validated passkey configuration loaded from `admin_passkeys_file`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PasskeyConfig {
    pub rp_id: String,
    pub origin: String,
    pub credentials: Vec<PasskeyCredential>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawPasskeyFile {
    schema: String,
    rp_id: String,
    origin: String,
    credentials: Vec<RawCredential>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawCredential {
    id: String,
    label: String,
    credential_id: String,
    public_key: String,
    kind: CredentialKind,
}

/// Raw browser `navigator.credentials.get()` assertion fields submitted via form POST.
pub struct AssertionInput<'a> {
    pub credential_id_b64: &'a str,
    pub authenticator_data_b64: &'a str,
    pub client_data_json_b64: &'a str,
    pub signature_b64: &'a str,
}

/// Verified WebAuthn assertion metadata returned by [`verify_assertion`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedAssertion {
    pub key_id: String,
    pub label: String,
    pub kind: CredentialKind,
    pub sign_count: u32,
}

fn decode_b64url(raw: &str, max_bytes: usize) -> std::result::Result<Vec<u8>, &'static str> {
    if raw.is_empty() || raw.len() > max_bytes.div_ceil(3) * 4 {
        return Err("webauthn_encoding");
    }
    let bytes = B64.decode(raw).map_err(|_| "webauthn_encoding")?;
    if bytes.is_empty() || bytes.len() > max_bytes || B64.encode(&bytes) != raw {
        return Err("webauthn_encoding");
    }
    Ok(bytes)
}

fn valid_id(raw: &str) -> bool {
    !raw.is_empty()
        && raw.len() <= 64
        && raw.bytes().next().is_some_and(|b| b.is_ascii_alphanumeric())
        && raw.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}

fn valid_label(raw: &str) -> bool {
    !raw.is_empty() && raw.chars().count() <= 64 && raw.chars().all(|c| !c.is_control() && !matches!(c, '<' | '>'))
}

/// Validate a WebAuthn RP ID (lowercase DNS name, `"localhost"`, or `"127.0.0.1"`).
pub fn valid_rp_id(rp_id: &str) -> bool {
    if rp_id == "localhost" || rp_id == "127.0.0.1" {
        return true;
    }
    !rp_id.is_empty()
        && rp_id.len() <= 253
        && rp_id.contains('.')
        && rp_id.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        })
}

/// Validate that `origin` is either `https://<host>[:port]` matching `rp_id` or a loopback
/// `http://127.0.0.1[:port]` / `http://localhost[:port]` origin matching `rp_id`.
pub fn valid_origin_for_rp(origin: &str, rp_id: &str) -> bool {
    if !valid_rp_id(rp_id) || origin.len() > 300 || origin.contains('/') && origin.matches('/').count() != 2 {
        return false;
    }
    let (is_https, authority) = if let Some(rest) = origin.strip_prefix("https://") {
        (true, rest)
    } else if let Some(rest) = origin.strip_prefix("http://") {
        (false, rest)
    } else {
        return false;
    };
    let (host, port_opt) = match authority.split_once(':') {
        Some((h, p)) => (h, Some(p)),
        None => (authority, None),
    };
    if let Some(p) = port_opt
        && p.parse::<u16>().ok().filter(|n| *n > 0).is_none()
    {
        return false;
    }
    if !is_https {
        return matches!(host, "127.0.0.1" | "localhost") && host == rp_id;
    }
    if host == rp_id {
        return true;
    }
    valid_rp_id(host) && host.ends_with(&format!(".{rp_id}"))
}

/// Derive the canonical WebAuthn `(rp_id, origin)` pair from Console `bind` + optional `public_host`.
pub fn default_rp_and_origin(bind: std::net::SocketAddr, public_host: Option<&str>) -> (String, String) {
    if let Some(pub_host) = public_host {
        let rp_id = pub_host.split(':').next().unwrap_or(pub_host).to_ascii_lowercase();
        (rp_id, format!("https://{pub_host}"))
    } else {
        let host = bind.ip().to_string();
        (host.clone(), format!("http://{host}:{}", bind.port()))
    }
}

/// Convert a stored `admin_challenges` value (`spudguard-webauthn-v1:<64-hex>`) to its base64url
/// WebAuthn challenge string (`clientDataJSON.challenge`).
pub fn challenge_b64url(stored: &str) -> Option<String> {
    let hex_part = stored.strip_prefix(WEBAUTHN_CHALLENGE_PREFIX)?;
    if hex_part.len() != 64 {
        return None;
    }
    let raw = hex::decode(hex_part).ok()?;
    if raw.len() != 32 {
        return None;
    }
    Some(B64.encode(raw))
}

/// Mint a fresh 32-byte random base64url registration challenge for CLI-driven enrollment.
pub fn mint_registration_challenge() -> std::result::Result<String, &'static str> {
    let mut raw = [0u8; 32];
    getrandom::getrandom(&mut raw).map_err(|_| "webauthn_random_failed")?;
    Ok(B64.encode(raw))
}

impl PasskeyConfig {
    /// Load and validate `admin_passkeys_file` (owner-private `0600`/`0400`, bounded `<= 16 KiB`).
    pub fn load(path: &Path) -> std::result::Result<Self, &'static str> {
        let bytes = read_private_file_bounded(path, MAX_PASSKEYS_FILE_BYTES, ModeRule::OwnerOnly)
            .map_err(|_| "admin_file_unreadable")?;
        Self::parse(&bytes).map_err(|_| "admin_file_invalid")
    }

    /// Strictly parse `spudguard.admin-passkeys.v1` JSON bytes.
    pub fn parse(bytes: &[u8]) -> std::result::Result<Self, &'static str> {
        let limits = strict::Limits {
            max_bytes: usize::try_from(MAX_PASSKEYS_FILE_BYTES).unwrap_or(16_384),
            max_depth: 5,
            max_string_bytes: 2048,
            max_container_items: 64,
            max_total_values: 256,
            allow_floats: false,
        };
        let _ = strict::parse(bytes, &limits).map_err(|_| "webauthn_config_invalid")?;
        let raw: RawPasskeyFile = serde_json::from_slice(bytes).map_err(|_| "webauthn_config_invalid")?;
        if raw.schema != PASSKEYS_SCHEMA || !valid_origin_for_rp(&raw.origin, &raw.rp_id) {
            return Err("webauthn_config_invalid");
        }
        if raw.credentials.is_empty() || raw.credentials.len() > MAX_CREDENTIALS {
            return Err("webauthn_config_invalid");
        }
        let mut seen_ids = BTreeSet::new();
        let mut seen_cred_ids = BTreeSet::new();
        let mut seen_keys = BTreeSet::new();
        let mut credentials = Vec::with_capacity(raw.credentials.len());
        for c in raw.credentials {
            if !valid_id(&c.id) || !valid_label(&c.label) {
                return Err("webauthn_config_invalid");
            }
            let credential_id = decode_b64url(&c.credential_id, 1023)?;
            let sec1 = decode_b64url(&c.public_key, 65)?;
            if sec1.len() != 65 || sec1.first() != Some(&0x04) {
                return Err("webauthn_config_invalid");
            }
            let public_key = VerifyingKey::from_sec1_bytes(&sec1).map_err(|_| "webauthn_config_invalid")?;
            if !seen_ids.insert(c.id.clone()) || !seen_cred_ids.insert(credential_id.clone()) || !seen_keys.insert(sec1)
            {
                return Err("webauthn_config_duplicate");
            }
            credentials.push(PasskeyCredential { id: c.id, label: c.label, credential_id, public_key, kind: c.kind });
        }
        Ok(Self { rp_id: raw.rp_id, origin: raw.origin, credentials })
    }

    /// Serialize this configuration as canonical JSON and write it atomically (`0600`).
    pub fn save_atomic(&self, path: &Path) -> std::result::Result<(), &'static str> {
        let raw = RawPasskeyFile {
            schema: PASSKEYS_SCHEMA.to_owned(),
            rp_id: self.rp_id.clone(),
            origin: self.origin.clone(),
            credentials: self
                .credentials
                .iter()
                .map(|c| RawCredential {
                    id: c.id.clone(),
                    label: c.label.clone(),
                    credential_id: B64.encode(&c.credential_id),
                    public_key: B64.encode(c.public_key.to_encoded_point(false).as_bytes()),
                    kind: c.kind,
                })
                .collect(),
        };
        let val = spud_proto::to_value(&raw).map_err(|_| "webauthn_config_invalid")?;
        let bytes = spud_proto::canonical::to_vec(&val);
        write_private_file_atomic(path, &bytes).map_err(|_| "admin_file_unreadable")?;
        Ok(())
    }

    /// Comma-separated base64url credential IDs for the browser `allowCredentials` list.
    pub fn credential_ids_csv(&self) -> String {
        self.credentials.iter().map(|c| B64.encode(&c.credential_id)).collect::<Vec<_>>().join(",")
    }
}

/// W3C WebAuthn monotonic `signCount` rollback/clone detection rule.
/// Accepts `(None, _)` (first use) and `(Some(0), 0)` (authenticators that omit counters);
/// rejects any non-increasing non-zero counter (`incoming <= prev`).
pub const fn sign_count_ok(stored: Option<u32>, incoming: u32) -> bool {
    match stored {
        None => true,
        Some(0) if incoming == 0 => true,
        Some(prev) => incoming > prev,
    }
}

/// Verify a WebAuthn `navigator.credentials.get()` ES256 assertion against `cfg` and the
/// session's single-use `expected_challenge_b64url`.
pub fn verify_assertion(
    cfg: &PasskeyConfig,
    expected_challenge_b64url: &str,
    input: &AssertionInput<'_>,
) -> std::result::Result<VerifiedAssertion, &'static str> {
    let cred_id = decode_b64url(input.credential_id_b64, 1023)?;
    let cred = cfg.credentials.iter().find(|c| c.credential_id == cred_id).ok_or("webauthn_unknown_credential")?;

    let auth_data = decode_b64url(input.authenticator_data_b64, 256)?;
    if auth_data.len() < 37 {
        return Err("webauthn_auth_data_short");
    }
    let expected_rp_hash = Sha256::digest(cfg.rp_id.as_bytes());
    if auth_data.get(..32) != Some(expected_rp_hash.as_slice()) {
        return Err("webauthn_rp_mismatch");
    }
    let flags = *auth_data.get(32).ok_or("webauthn_auth_data_short")?;
    if flags & FLAG_AT != 0 {
        return Err("webauthn_flags_invalid");
    }
    if flags & (FLAG_UP | FLAG_UV) != (FLAG_UP | FLAG_UV) {
        return Err("webauthn_uv_required");
    }
    let be = flags & FLAG_BE != 0;
    let bs = flags & FLAG_BS != 0;
    if bs && !be {
        return Err("webauthn_flags_invalid");
    }
    if cred.kind == CredentialKind::HardwareKey && be {
        return Err("webauthn_hardware_key_required");
    }

    let client_bytes = decode_b64url(input.client_data_json_b64, 4096)?;
    check_client_data(&client_bytes, "webauthn.get", expected_challenge_b64url, &cfg.origin)?;

    let sig_der = decode_b64url(input.signature_b64, 96)?;
    let sig = Signature::from_der(&sig_der).map_err(|_| "webauthn_signature_invalid")?;
    let mut signed = Vec::with_capacity(auth_data.len().saturating_add(32));
    signed.extend_from_slice(&auth_data);
    signed.extend_from_slice(&Sha256::digest(&client_bytes));
    cred.public_key.verify(&signed, &sig).map_err(|_| "webauthn_signature_invalid")?;

    let counter_bytes: [u8; 4] =
        auth_data.get(33..37).and_then(|s| s.try_into().ok()).ok_or("webauthn_auth_data_short")?;
    let sign_count = u32::from_be_bytes(counter_bytes);

    Ok(VerifiedAssertion { key_id: cred.id.clone(), label: cred.label.clone(), kind: cred.kind, sign_count })
}

fn check_client_data(
    client_bytes: &[u8],
    expected_type: &str,
    expected_challenge_b64url: &str,
    expected_origin: &str,
) -> std::result::Result<(), &'static str> {
    let limits = strict::Limits {
        max_bytes: 4096,
        max_depth: 4,
        max_string_bytes: 1024,
        max_container_items: 32,
        max_total_values: 64,
        allow_floats: false,
    };
    let doc = strict::parse(client_bytes, &limits).map_err(|_| "webauthn_client_data_invalid")?;
    let obj = doc.as_object().ok_or("webauthn_client_data_invalid")?;
    // Refuse cross-origin iframe / embedded topOrigin assertions.
    if obj.contains_key("topOrigin") {
        return Err("webauthn_origin_mismatch");
    }
    if obj.get("type").and_then(Value::as_str) != Some(expected_type) {
        return Err("webauthn_type_mismatch");
    }
    if obj.get("challenge").and_then(Value::as_str) != Some(expected_challenge_b64url) {
        return Err("webauthn_challenge_mismatch");
    }
    if obj.get("origin").and_then(Value::as_str) != Some(expected_origin) {
        return Err("webauthn_origin_mismatch");
    }
    if obj.get("crossOrigin").is_some_and(|v| v != &Value::Bool(false)) {
        return Err("webauthn_origin_mismatch");
    }
    Ok(())
}

/// Validate a browser `navigator.credentials.create()` registration payload JSON
/// (`{"clientDataJSON":"<b64url>","attestationObject":"<b64url>"}`) against the CLI-minted
/// `expected_challenge_b64url`, `rp_id`, and `origin`, returning a pinned [`PasskeyCredential`].
pub fn validate_registration(
    raw_json: &[u8],
    rp_id: &str,
    origin: &str,
    expected_challenge_b64url: &str,
    id: &str,
    label: &str,
    kind: CredentialKind,
) -> std::result::Result<PasskeyCredential, &'static str> {
    if !valid_id(id) || !valid_label(label) || !valid_origin_for_rp(origin, rp_id) {
        return Err("webauthn_registration_invalid");
    }
    let limits = strict::Limits {
        max_bytes: 16 * 1024,
        max_depth: 4,
        max_string_bytes: 12 * 1024,
        max_container_items: 16,
        max_total_values: 32,
        allow_floats: false,
    };
    let doc = strict::parse(raw_json, &limits).map_err(|_| "webauthn_registration_invalid")?;
    let obj = doc.as_object().ok_or("webauthn_registration_invalid")?;
    let client_b64 = obj.get("clientDataJSON").and_then(Value::as_str).ok_or("webauthn_registration_invalid")?;
    let att_b64 = obj.get("attestationObject").and_then(Value::as_str).ok_or("webauthn_registration_invalid")?;

    let client_bytes = decode_b64url(client_b64, 4096)?;
    check_client_data(&client_bytes, "webauthn.create", expected_challenge_b64url, origin)?;

    let att_bytes = decode_b64url(att_b64, 8192)?;
    let att_cbor: ciborium::Value = ciborium::from_reader(att_bytes.as_slice()).map_err(|_| "webauthn_cbor_invalid")?;
    let auth_data = cbor_map_bytes(&att_cbor, "authData").ok_or("webauthn_cbor_invalid")?;
    if auth_data.len() < 55 {
        return Err("webauthn_auth_data_short");
    }
    if auth_data.get(..32) != Some(Sha256::digest(rp_id.as_bytes()).as_slice()) {
        return Err("webauthn_rp_mismatch");
    }
    let flags = *auth_data.get(32).ok_or("webauthn_auth_data_short")?;
    if flags & (FLAG_UP | FLAG_UV | FLAG_AT) != (FLAG_UP | FLAG_UV | FLAG_AT) {
        return Err("webauthn_uv_required");
    }
    let be = flags & FLAG_BE != 0;
    let bs = flags & FLAG_BS != 0;
    if bs && !be {
        return Err("webauthn_flags_invalid");
    }
    if kind == CredentialKind::HardwareKey && be {
        return Err("webauthn_hardware_key_required");
    }

    let len_bytes: [u8; 2] = auth_data.get(53..55).and_then(|s| s.try_into().ok()).ok_or("webauthn_auth_data_short")?;
    let cred_len = usize::from(u16::from_be_bytes(len_bytes));
    if cred_len == 0 || cred_len > 1023 {
        return Err("webauthn_registration_invalid");
    }
    let cred_end = 55usize.checked_add(cred_len).ok_or("webauthn_registration_invalid")?;
    let credential_id = auth_data.get(55..cred_end).ok_or("webauthn_auth_data_short")?.to_vec();
    let cose_slice = auth_data.get(cred_end..).ok_or("webauthn_auth_data_short")?;
    let public_key = parse_cose_p256(cose_slice)?;

    Ok(PasskeyCredential { id: id.to_owned(), label: label.to_owned(), credential_id, public_key, kind })
}

fn cbor_map_bytes<'a>(val: &'a ciborium::Value, key: &str) -> Option<&'a [u8]> {
    let entries = val.as_map()?;
    for (k, v) in entries {
        if k.as_text() == Some(key) {
            return v.as_bytes().map(Vec::as_slice);
        }
    }
    None
}

fn parse_cose_p256(cose_bytes: &[u8]) -> std::result::Result<VerifyingKey, &'static str> {
    let mut cursor = std::io::Cursor::new(cose_bytes);
    let val: ciborium::Value = ciborium::from_reader(&mut cursor).map_err(|_| "webauthn_cose_invalid")?;
    let map = val.as_map().ok_or("webauthn_cose_invalid")?;
    let mut kty: Option<i128> = None;
    let mut alg: Option<i128> = None;
    let mut crv: Option<i128> = None;
    let mut x: Option<&[u8]> = None;
    let mut y: Option<&[u8]> = None;
    for (k, v) in map {
        let Some(key_int) = k.as_integer().map(i128::from) else { continue };
        match key_int {
            1 => kty = v.as_integer().map(i128::from),
            3 => alg = v.as_integer().map(i128::from),
            -1 => crv = v.as_integer().map(i128::from),
            -2 => x = v.as_bytes().map(Vec::as_slice),
            -3 => y = v.as_bytes().map(Vec::as_slice),
            _ => {}
        }
    }
    // COSE EC2 (kty=2), ES256 (alg=-7), P-256 (crv=1)
    if kty != Some(2) || alg != Some(-7) || crv != Some(1) {
        return Err("webauthn_cose_unsupported");
    }
    let (Some(xb), Some(yb)) = (x, y) else {
        return Err("webauthn_cose_invalid");
    };
    if xb.len() != 32 || yb.len() != 32 {
        return Err("webauthn_cose_invalid");
    }
    let mut sec1 = Vec::with_capacity(65);
    sec1.push(0x04);
    sec1.extend_from_slice(xb);
    sec1.extend_from_slice(yb);
    VerifyingKey::from_sec1_bytes(&sec1).map_err(|_| "webauthn_cose_invalid")
}

/// Pure-ES static browser helper served ONLY at `/static/passkey.js` when `admin_passkeys_file`
/// is configured, and referenced ONLY from the isolated `/settings/passkey` ceremony page.
pub const PASSKEY_JS: &str = r#"'use strict';
(function () {
  function b64ToBytes(str) {
    if (!/^[A-Za-z0-9+/_-]+=*$/.test(str)) {
      throw new Error('bad_base64');
    }
    var pad = str.replace(/-/g, '+').replace(/_/g, '/');
    while (pad.length % 4) pad += '=';
    var bin = atob(pad);
    var out = new Uint8Array(bin.length);
    for (var i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out;
  }
  function decodeChallenge32(str) {
    if (!/^[A-Za-z0-9_-]{43}$/.test(str)) {
      throw new Error('bad_challenge');
    }
    var bytes = b64ToBytes(str);
    if (bytes.length !== 32 || bytesToB64(bytes) !== str) {
      throw new Error('bad_challenge');
    }
    return bytes;
  }
  function bytesToB64(buf) {
    var bytes = new Uint8Array(buf);
    var bin = '';
    for (var i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
    return btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
  }
  function setStatus(id, msg) {
    var el = document.getElementById(id);
    if (el) el.textContent = msg;
  }
  function friendlyErr(err) {
    var name = err && err.name ? err.name : '';
    if (name === 'NotAllowedError' || name === 'AbortError') {
      return 'Cancelled or timed out before the key was tapped. Try again when ready.';
    }
    if (name === 'InvalidStateError') {
      return 'This key is already registered on this device.';
    }
    if (name === 'SecurityError') {
      return 'Browser security check failed. Confirm you opened this console over HTTPS using its configured hostname.';
    }
    return 'Could not complete the security key prompt (' + (name || 'error') + ').';
  }

  var root = document.getElementById('passkey-ceremony');
  if (!root) return;
  var rpId = root.getAttribute('data-rp-id') || '';
  var challenge = root.getAttribute('data-challenge') || '';
  var credCsv = root.getAttribute('data-cred-ids') || '';
  var busy = false;

  var unlockBtn = document.getElementById('passkey-unlock-btn');
  if (unlockBtn) {
    unlockBtn.addEventListener('click', function () {
      if (busy) return;
      if (!window.PublicKeyCredential || !navigator.credentials) {
        setStatus('passkey-status', 'This browser does not support WebAuthn passkeys.');
        return;
      }
      var challengeBytes, allow;
      try {
        challengeBytes = b64ToBytes(challenge);
        allow = credCsv ? credCsv.split(',').filter(Boolean).map(function (c) {
          return { type: 'public-key', id: b64ToBytes(c) };
        }) : [];
      } catch (_e) {
        setStatus('passkey-status', 'The unlock challenge could not be read. Reload this page to get a fresh one.');
        return;
      }
      busy = true;
      unlockBtn.disabled = true;
      setStatus('passkey-status', 'Touch your security key or approve the passkey prompt...');
      navigator.credentials.get({
        publicKey: {
          challenge: challengeBytes,
          rpId: rpId,
          allowCredentials: allow,
          userVerification: 'required',
          timeout: 60000
        }
      }).then(function (cred) {
        if (!cred || !cred.response) {
          busy = false;
          unlockBtn.disabled = false;
          setStatus('passkey-status', 'No signature returned by the security key.');
          return;
        }
        document.getElementById('wa-credential-id').value = bytesToB64(cred.rawId);
        document.getElementById('wa-auth-data').value = bytesToB64(cred.response.authenticatorData);
        document.getElementById('wa-client-data').value = bytesToB64(cred.response.clientDataJSON);
        document.getElementById('wa-signature').value = bytesToB64(cred.response.signature);
        setStatus('passkey-status', 'Signed. Verifying on the console...');
        document.getElementById('webauthn-unlock-form').submit();
      }).catch(function (err) {
        busy = false;
        unlockBtn.disabled = false;
        setStatus('passkey-status', friendlyErr(err));
      });
    });
  }

  var regBtn = document.getElementById('passkey-reg-btn');
  if (regBtn) {
    regBtn.addEventListener('click', function () {
      if (busy) return;
      if (!window.PublicKeyCredential || !navigator.credentials) {
        setStatus('reg-status', 'This browser does not support WebAuthn passkeys.');
        return;
      }
      var chInput = document.getElementById('reg-challenge');
      var regCh = chInput ? chInput.value.trim() : '';
      if (!regCh) {
        setStatus('reg-status', 'Paste the challenge from spudd console-admin-init --passkey-challenge first.');
        return;
      }
      var regBytes;
      try {
        regBytes = decodeChallenge32(regCh);
      } catch (_e) {
        setStatus('reg-status', 'That challenge is not a valid 32-byte base64url challenge. Copy the exact 43-character value printed by --passkey-challenge.');
        return;
      }
      busy = true;
      regBtn.disabled = true;
      var userId = new Uint8Array(16);
      crypto.getRandomValues(userId);
      setStatus('reg-status', 'Touch your security key or create the passkey...');
      navigator.credentials.create({
        publicKey: {
          rp: { id: rpId, name: 'SpudGuard Console' },
          user: { id: userId, name: 'spudguard-operator', displayName: 'SpudGuard Operator' },
          challenge: regBytes,
          pubKeyCredParams: [{ type: 'public-key', alg: -7 }],
          authenticatorSelection: { userVerification: 'required', residentKey: 'preferred' },
          attestation: 'none',
          timeout: 60000
        }
      }).then(function (cred) {
        busy = false;
        regBtn.disabled = false;
        if (!cred || !cred.response) {
          setStatus('reg-status', 'No registration returned by the security key.');
          return;
        }
        var payload = JSON.stringify({
          clientDataJSON: bytesToB64(cred.response.clientDataJSON),
          attestationObject: bytesToB64(cred.response.attestationObject)
        });
        var out = document.getElementById('reg-output');
        if (out) out.value = payload;
        setStatus('reg-status', 'Ready. Save this JSON on the manager and run spudd console-admin-init --passkey-register-file to pin it.');
      }).catch(function (err) {
        busy = false;
        regBtn.disabled = false;
        setStatus('reg-status', friendlyErr(err));
      });
    });
  }
})();
"#;

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use p256::ecdsa::{SigningKey, signature::Signer as _};

    pub(crate) fn test_signing_key(seed: u8) -> SigningKey {
        SigningKey::from_bytes((&[seed; 32]).into()).unwrap()
    }

    pub(crate) fn build_assertion(
        sk: &SigningKey,
        cred_id: &[u8],
        rp_id: &str,
        origin: &str,
        challenge_b64url: &str,
        flags: u8,
        sign_count: u32,
    ) -> (String, String, String, String) {
        let mut auth_data = Vec::with_capacity(37);
        auth_data.extend_from_slice(&Sha256::digest(rp_id.as_bytes()));
        auth_data.push(flags);
        auth_data.extend_from_slice(&sign_count.to_be_bytes());

        let client_json = serde_json::json!({
            "type": "webauthn.get",
            "challenge": challenge_b64url,
            "origin": origin,
            "crossOrigin": false
        })
        .to_string();
        let mut signed = auth_data.clone();
        signed.extend_from_slice(&Sha256::digest(client_json.as_bytes()));
        let sig: Signature = sk.sign(&signed);

        (
            B64.encode(cred_id),
            B64.encode(&auth_data),
            B64.encode(client_json.as_bytes()),
            B64.encode(sig.to_der().as_bytes()),
        )
    }

    pub(crate) fn build_registration_payload(
        sk: &SigningKey,
        cred_id: &[u8],
        rp_id: &str,
        origin: &str,
        challenge_b64url: &str,
        flags: u8,
    ) -> Vec<u8> {
        let vk = sk.verifying_key();
        let point = vk.to_encoded_point(false);
        let x = point.x().unwrap().as_slice().to_vec();
        let y = point.y().unwrap().as_slice().to_vec();

        let cose_map = ciborium::Value::Map(vec![
            (ciborium::Value::Integer(1.into()), ciborium::Value::Integer(2.into())),
            (ciborium::Value::Integer(3.into()), ciborium::Value::Integer((-7).into())),
            (ciborium::Value::Integer((-1).into()), ciborium::Value::Integer(1.into())),
            (ciborium::Value::Integer((-2).into()), ciborium::Value::Bytes(x)),
            (ciborium::Value::Integer((-3).into()), ciborium::Value::Bytes(y)),
        ]);
        let mut cose_bytes = Vec::new();
        ciborium::into_writer(&cose_map, &mut cose_bytes).unwrap();

        let mut auth_data = Vec::new();
        auth_data.extend_from_slice(&Sha256::digest(rp_id.as_bytes()));
        auth_data.push(flags);
        auth_data.extend_from_slice(&1u32.to_be_bytes());
        auth_data.extend_from_slice(&[0u8; 16]); // aaguid
        auth_data.extend_from_slice(&(cred_id.len() as u16).to_be_bytes());
        auth_data.extend_from_slice(cred_id);
        auth_data.extend_from_slice(&cose_bytes);

        let att_obj = ciborium::Value::Map(vec![
            (ciborium::Value::Text("fmt".into()), ciborium::Value::Text("none".into())),
            (ciborium::Value::Text("attStmt".into()), ciborium::Value::Map(vec![])),
            (ciborium::Value::Text("authData".into()), ciborium::Value::Bytes(auth_data)),
        ]);
        let mut att_bytes = Vec::new();
        ciborium::into_writer(&att_obj, &mut att_bytes).unwrap();

        let client_json = serde_json::json!({
            "type": "webauthn.create",
            "challenge": challenge_b64url,
            "origin": origin,
            "crossOrigin": false
        })
        .to_string();

        serde_json::json!({
            "clientDataJSON": B64.encode(client_json.as_bytes()),
            "attestationObject": B64.encode(&att_bytes)
        })
        .to_string()
        .into_bytes()
    }

    #[test]
    fn registration_roundtrip_and_assertion_verification_enforce_every_guard() {
        let sk = test_signing_key(11);
        let cred_id = b"yubikey-cred-001";
        let rp_id = "console.example.test";
        let origin = "https://console.example.test";
        let reg_ch = mint_registration_challenge().unwrap();

        let payload = build_registration_payload(&sk, cred_id, rp_id, origin, &reg_ch, FLAG_UP | FLAG_UV | FLAG_AT);
        let cred = validate_registration(
            &payload,
            rp_id,
            origin,
            &reg_ch,
            "yubikey-1",
            "YubiKey 5C NFC",
            CredentialKind::HardwareKey,
        )
        .unwrap();
        assert_eq!(cred.credential_id, cred_id);
        assert_eq!(cred.public_key, *sk.verifying_key());

        // Hardware key registration refuses backup-eligible (BE=1) keys.
        let synced_payload =
            build_registration_payload(&sk, cred_id, rp_id, origin, &reg_ch, FLAG_UP | FLAG_UV | FLAG_BE | FLAG_AT);
        assert_eq!(
            validate_registration(
                &synced_payload,
                rp_id,
                origin,
                &reg_ch,
                "yubikey-1",
                "YubiKey",
                CredentialKind::HardwareKey,
            )
            .unwrap_err(),
            "webauthn_hardware_key_required"
        );
        // Same payload succeeds when explicitly registered as synced_passkey.
        assert!(
            validate_registration(
                &synced_payload,
                rp_id,
                origin,
                &reg_ch,
                "phone-1",
                "Phone Passkey",
                CredentialKind::SyncedPasskey,
            )
            .is_ok()
        );

        let cfg = PasskeyConfig { rp_id: rp_id.into(), origin: origin.into(), credentials: vec![cred] };
        let stored_ch = format!("{WEBAUTHN_CHALLENGE_PREFIX}{}", "ab".repeat(32));
        let ch_b64 = challenge_b64url(&stored_ch).unwrap();

        // Valid assertion passes.
        let (cid, ad, cd, sig) = build_assertion(&sk, cred_id, rp_id, origin, &ch_b64, FLAG_UP | FLAG_UV, 5);
        let verified = verify_assertion(
            &cfg,
            &ch_b64,
            &AssertionInput {
                credential_id_b64: &cid,
                authenticator_data_b64: &ad,
                client_data_json_b64: &cd,
                signature_b64: &sig,
            },
        )
        .unwrap();
        assert_eq!(verified.key_id, "yubikey-1");
        assert_eq!(verified.sign_count, 5);

        // Missing UV refused.
        let (cid2, ad2, cd2, sig2) = build_assertion(&sk, cred_id, rp_id, origin, &ch_b64, FLAG_UP, 6);
        assert_eq!(
            verify_assertion(
                &cfg,
                &ch_b64,
                &AssertionInput {
                    credential_id_b64: &cid2,
                    authenticator_data_b64: &ad2,
                    client_data_json_b64: &cd2,
                    signature_b64: &sig2,
                },
            )
            .unwrap_err(),
            "webauthn_uv_required"
        );

        // Wrong origin refused.
        let (cid3, ad3, cd3, sig3) =
            build_assertion(&sk, cred_id, rp_id, "https://evil.example.test", &ch_b64, FLAG_UP | FLAG_UV, 7);
        assert_eq!(
            verify_assertion(
                &cfg,
                &ch_b64,
                &AssertionInput {
                    credential_id_b64: &cid3,
                    authenticator_data_b64: &ad3,
                    client_data_json_b64: &cd3,
                    signature_b64: &sig3,
                },
            )
            .unwrap_err(),
            "webauthn_origin_mismatch"
        );

        // Wrong signing key refused.
        let other = test_signing_key(22);
        let (cid4, ad4, cd4, sig4) = build_assertion(&other, cred_id, rp_id, origin, &ch_b64, FLAG_UP | FLAG_UV, 8);
        assert_eq!(
            verify_assertion(
                &cfg,
                &ch_b64,
                &AssertionInput {
                    credential_id_b64: &cid4,
                    authenticator_data_b64: &ad4,
                    client_data_json_b64: &cd4,
                    signature_b64: &sig4,
                },
            )
            .unwrap_err(),
            "webauthn_signature_invalid"
        );

        // Monotonic signCount check.
        assert!(sign_count_ok(None, 0));
        assert!(sign_count_ok(None, 5));
        assert!(sign_count_ok(Some(0), 0));
        assert!(sign_count_ok(Some(5), 6));
        assert!(!sign_count_ok(Some(5), 5));
        assert!(!sign_count_ok(Some(5), 4));
    }
}
