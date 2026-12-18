//! Admin unlock: a second, short proof on top of a sign-in, for the few settings that choose a
//! model or a layer of the AI review (`UI-DESIGN.md` section 3, "Admin settings").
//!
//! Switched on only by [`AdminSettings`] (`admin_key_file`, `admin_totp_file`,
//! `admin_ssh_keys_file` in the console's settings file); without them the console is exactly as
//! before. It changes what may be *asked* of the manager here and nothing else: it grants no
//! containment, no closing and no execution.
//!
//! - **Three ways**, any of which may be set up: an admin key (kept only as a salted
//!   PBKDF2-HMAC-SHA256 hash), a six-digit code (RFC 6238, the node agent's secret format), or a
//!   signature by an SSH key, a hardware one too, over a challenge made for this sign-in.
//! - **For the session, and narrow**: an unlock lasts as long as the one session that proved it
//!   (Wave 30B; at most [`MAX_ADMIN_UNLOCK_SECONDS`]), until it is locked again. Locking, every
//!   way of signing out, revoking the device and the session's own end finish it in the same
//!   write (or, for the session's end, at the same second). An admin change needs a sign-in of the
//!   last 14 days ([`ADMIN_SIGN_IN_SECONDS`], the whole session; 12 hours until 2026-12-12).
//! - **Used once**: a code and a challenge are used up in the write that takes them, and a code
//!   older than the newest one taken is never taken again (RFC 6238, section 5.2).
//! - **Counted**: [`MAX_FAILURES`] wrong answers lock every way for [`LOCKOUT_SECONDS`], which the
//!   audit says. A try is counted before it is checked, so several at once cannot pass the limit.
//!
//! - **Named, and ended at the manager too** (Wave 30B round 1): each unlock has an opaque random
//!   id ([`AdminAuth::unlock_id`], never derived from the session's cookie) that every request
//!   made under it carries, with the time the session signed in. Whatever ends an unlock queues
//!   its id ([`forget`]) and the console copies it into the change inbox's `admin_revocations`
//!   ([`relay_revocations`]), where the manager looks before it takes a request.
//!
//! The tables ([`ADMIN_SCHEMA`]) are added to `operator.sqlite` when first used. A custom model's
//! API key is kept apart from all of it, in an owner-only file the manager reads, named by the
//! model's place and the key's digest ([`save_model_key`]): a new key never takes the place of the
//! one in use, which the manager may have to go back to. A key is never in a store, a page or a
//! log.

use std::collections::VecDeque;
use std::os::fd::{AsFd, BorrowedFd};
use std::path::{Component, Path, PathBuf};
use std::sync::Mutex;
use std::time::{Duration, SystemTime};

use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use spud_proto::{Map, Value};
use spud_store::fs::{ModeRule, check_private_dir, ensure_private_dir, read_private_file_bounded, write_private_file_atomic};
use spud_store::rusqlite::{Connection, OptionalExtension, params};
use spud_store::{DbPath, OpenOptions, StoreError, open_ro};
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, Zeroizing};

use crate::error::{ConsoleError, Result};
use crate::model_control::Slot;
use crate::operator::{OperatorStore, token_hash};
use crate::phone::{SignInSettings, SignedIn};

/// How long an unlock lasted until Wave 30B (15 minutes): it ended by itself while the owner was
/// still at work. Kept for the record; an unlock now ends with its session, or when it is locked
/// ([`MAX_ADMIN_UNLOCK_SECONDS`]).
pub const ADMIN_UNLOCK_SECONDS: i64 = 900;
/// The longest an unlock may hold: the longest session ([`crate::phone::VIEW_SECONDS`], 14 days)
/// and a minute of clock slack. An unlock written or carried for longer is no unlock.
pub const MAX_ADMIN_UNLOCK_SECONDS: i64 = 14 * 86_400 + 60;
/// Wrong answers that lock the unlock.
pub const MAX_FAILURES: i64 = 5;
/// How long it then stays locked (15 minutes).
pub const LOCKOUT_SECONDS: i64 = 900;
/// How long a challenge may be signed (5 minutes).
pub const CHALLENGE_SECONDS: i64 = 300;
/// How long the result of a connection test is shown (10 minutes).
pub const RECEIPT_SECONDS: i64 = 600;
/// The namespace a challenge is signed under.
pub const SSH_NAMESPACE: &str = "spudguard-admin-unlock";
/// The shortest admin key taken, in characters.
pub const MIN_KEY_CHARS: usize = 12;
/// The longest, in bytes.
pub const MAX_KEY_BYTES: usize = 256;
/// The PBKDF2 rounds a new hash is made with.
pub const KEY_ROUNDS: u32 = 600_000;
/// The fewest a stored hash may have: what they were made with before.
const MIN_KEY_ROUNDS: u32 = 100_000;
/// The most rounds a stored hash may ask for: more would hold the console too long.
const MAX_KEY_ROUNDS: u32 = 2_000_000;
/// A TOTP secret's length, the same as the node agent's.
const TOTP_SECRET_BYTES: usize = 20;
/// A TOTP step, in seconds.
const TOTP_PERIOD: u64 = 30;
const KEY_FORMAT: &str = "spudguard-admin-key-v1";
const CHALLENGE_PREFIX: &str = "spudguard-admin-unlock-v1:";
const MAX_SSH_FILE_BYTES: u64 = 16 * 1024;
const MAX_SSH_KEYS: usize = 16;
/// The longest signature taken, in bytes.
pub const MAX_SIGNATURE_BYTES: usize = 4096;
/// The one bucket failures are counted in: guesses are counted together, whoever makes them.
const BUCKET: &str = "admin_unlock";

/// The tables this module adds to `operator.sqlite`. `CREATE ... IF NOT EXISTS` only.
pub const ADMIN_SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS admin_unlocks(session_hash TEXT PRIMARY KEY,method TEXT NOT NULL,unlocked_at INTEGER NOT NULL,expires INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS admin_totp_used(step INTEGER PRIMARY KEY,used_at INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS admin_challenges(session_hash TEXT PRIMARY KEY,challenge TEXT NOT NULL,expires INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS admin_failures(bucket TEXT PRIMARY KEY,fails INTEGER NOT NULL,locked_until INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS model_test_receipts(session_hash TEXT NOT NULL,slot TEXT NOT NULL,endpoint TEXT NOT NULL,model TEXT NOT NULL,
  plain_http INTEGER NOT NULL,allow_external INTEGER NOT NULL,ok INTEGER NOT NULL,latency_ms INTEGER NOT NULL,served_model TEXT,
  error_code TEXT,at INTEGER NOT NULL,expires INTEGER NOT NULL,PRIMARY KEY(session_hash,slot));
CREATE TABLE IF NOT EXISTS admin_unlock_ids(session_hash TEXT PRIMARY KEY,unlock_id TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS admin_revoked_ids(unlock_id TEXT PRIMARY KEY);
CREATE TABLE IF NOT EXISTS admin_passkey_counters(key_id TEXT PRIMARY KEY,sign_count INTEGER NOT NULL,updated_at INTEGER NOT NULL);
";

/// The tables with rows of one session, which end with it.
const SESSION_TABLES: [&str; 4] = ["admin_unlocks", "admin_unlock_ids", "admin_challenges", "model_test_receipts"];

/// The fewest and most characters of an unlock's id: lower-case hex digits only.
pub const UNLOCK_ID_CHARS: std::ops::RangeInclusive<usize> = 16..=64;
/// The longest a sign-in may be old for an admin request, in seconds: asked, and taken. The whole
/// session (14 days, [`crate::phone::ANSWER_SECONDS`]; owner direction 2026-12-12, 12 hours before).
pub const ADMIN_SIGN_IN_SECONDS: i64 = 14 * 86_400;
const _: () = assert!(ADMIN_SIGN_IN_SECONDS as f64 == crate::phone::ANSWER_SECONDS);

/// An unlock id of the demo's sample page and of tests: of the shape, and never made by an unlock.
pub const SAMPLE_UNLOCK_ID: &str = "0123456789abcdef0123456789abcdef";

/// Whether `id` is an unlock's id as this console makes one: 16 to 64 lower-case hex digits.
pub fn is_unlock_id(id: &str) -> bool {
    UNLOCK_ID_CHARS.contains(&id.len()) && id.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// A new unlock's id: 128 random bits as 32 lower-case hex digits. Not derived from anything.
fn new_unlock_id() -> Result<String> {
    let mut raw = [0u8; 16];
    getrandom::getrandom(&mut raw).map_err(|_| ConsoleError::operator_unavailable())?;
    Ok(hex::encode(raw))
}

/// The optional settings that switch admin unlock on.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AdminSettings {
    /// The admin key's hash.
    pub key_file: Option<PathBuf>,
    /// The six-digit codes' secret.
    pub totp_file: Option<PathBuf>,
    /// The SSH public keys that may sign.
    pub ssh_keys_file: Option<PathBuf>,
    /// The pinned WebAuthn passkeys and FIDO2 hardware security keys (`spudguard.admin-passkeys.v1`).
    pub passkeys_file: Option<PathBuf>,
    /// The folder of the custom models' API keys.
    pub model_keys_dir: Option<PathBuf>,
    /// Require a hardware-backed unlock (`Method::WebAuthn` or `Method::SshHardware`) before
    /// switching Quarantine to Live mode, editing the quarantine allowlist, or releasing a lease.
    pub require_hardware_key_for_live_quarantine: bool,
}

/// Whether `path` is absolute and goes nowhere by `..`.
fn plain_path(path: &Path) -> bool {
    path.is_absolute() && path.components().all(|c| matches!(c, Component::RootDir | Component::Normal(_)))
}

/// Where a path leads: the links in as much of it as is there are followed.
fn real_path(path: &Path) -> PathBuf {
    path.ancestors()
        .find_map(|there| Some(there.canonicalize().ok()?.join(path.strip_prefix(there).ok()?)))
        .unwrap_or_else(|| path.to_owned())
}

/// None of `paths` is the same as `state`, inside it or around it, by any name of either.
pub(crate) fn paths_outside<'p>(mut paths: impl Iterator<Item = &'p PathBuf>, state: &Path) -> Result<()> {
    let states = [state.to_owned(), real_path(state)];
    let meets = |p: &Path| states.iter().any(|s| p.starts_with(s) || s.starts_with(p));
    if paths.any(|p| meets(p) || meets(&real_path(p))) {
        return Err(ConsoleError::new(400, "console_config"));
    }
    Ok(())
}

impl AdminSettings {
    /// Whether anything is set.
    pub fn any(&self) -> bool {
        self.paths().next().is_some() || self.require_hardware_key_for_live_quarantine
    }

    /// The paths set.
    pub fn paths(&self) -> impl Iterator<Item = &PathBuf> {
        [&self.key_file, &self.totp_file, &self.ssh_keys_file, &self.passkeys_file, &self.model_keys_dir]
            .into_iter()
            .flatten()
    }

    /// Absolute paths, none the same as or inside another, beside a full sign-in: the operator
    /// store and the change inbox both.
    pub fn validate(&self, sign_in: Option<&SignInSettings>) -> Result<()> {
        if !self.any() {
            return Ok(());
        }
        let bad = || ConsoleError::new(400, "console_config");
        let sign_in = sign_in.ok_or_else(bad)?;
        let inbox = sign_in.change_inbox.as_ref().ok_or_else(bad)?;
        let mine: Vec<&PathBuf> = self.paths().collect();
        let others = [Some(&sign_in.operator_store), Some(inbox), sign_in.answer_inbox.as_ref()];
        let all: Vec<&PathBuf> = mine.iter().copied().chain(others.into_iter().flatten()).collect();
        if !mine.iter().all(|p| plain_path(p)) {
            return Err(bad());
        }
        for (i, a) in all.iter().enumerate() {
            if all.iter().skip(i + 1).any(|b| a == b) {
                return Err(bad());
            }
        }
        if let Some(dir) = &self.model_keys_dir
            && all.iter().any(|p| *p != dir && (p.starts_with(dir) || dir.starts_with(p)))
        {
            return Err(bad());
        }
        if self.require_hardware_key_for_live_quarantine
            && self.passkeys_file.is_none()
            && self.ssh_keys_file.is_none()
        {
            return Err(bad());
        }
        Ok(())
    }

    /// Refuse a path inside the manager's state, or around it: by its name, or by where that
    /// name leads.
    pub fn outside(&self, state: &Path) -> Result<()> {
        paths_outside(self.paths(), state)
    }

    /// Whether any way of unlocking is set up.
    pub fn can_unlock(&self) -> bool {
        self.key_file.is_some() || self.totp_file.is_some() || self.ssh_keys_file.is_some() || self.passkeys_file.is_some()
    }
}

/// How an unlock was proved.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Method {
    /// The admin key.
    AdminKey,
    /// A six-digit code.
    Totp,
    /// A signature by a software SSH key.
    Ssh,
    /// A touched FIDO hardware SSH key (`sk-ssh-ed25519` or `sk-ecdsa-sha2-nistp256`).
    SshHardware,
    /// A browser WebAuthn passkey or FIDO2 security key (`UP + UV`).
    WebAuthn,
}

impl Method {
    /// Its code, as the stores keep it.
    pub const fn code(self) -> &'static str {
        match self {
            Method::AdminKey => "admin_key",
            Method::Totp => "totp",
            Method::Ssh => "ssh",
            Method::SshHardware => "ssh_sk",
            Method::WebAuthn => "webauthn",
        }
    }

    /// The method with this code.
    pub fn from_code(code: &str) -> Option<Self> {
        [Method::AdminKey, Method::Totp, Method::Ssh, Method::SshHardware, Method::WebAuthn]
            .into_iter()
            .find(|m| m.code() == code)
    }

    /// True when the unlock was proven with a physical security key touch or WebAuthn passkey.
    pub const fn is_hardware_backed(self) -> bool {
        matches!(self, Method::SshHardware | Method::WebAuthn)
    }
}

/// A live unlock: what a request for an admin setting carries to the manager.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AdminAuth {
    /// How it was proved.
    pub method: Method,
    /// When.
    pub unlocked_at: i64,
    /// Until when it holds.
    pub expires: i64,
    /// The unlock's own opaque id ([`is_unlock_id`]): random, made at the unlock, never the
    /// session's cookie or its hash. The manager refuses a request whose id was revoked. Empty
    /// only in a legacy record ([`Self::is_legacy`]).
    pub unlock_id: String,
    /// When the session it was made in signed in (whole seconds): never after the unlock.
    /// [`i64::MIN`] in a legacy record, which never reads as a fresh sign-in.
    pub signed_in_at: i64,
}

/// The fields of a legacy unlock, as requests recorded before Wave 30B wrote it.
const LEGACY_AUTH_FIELDS: [&str; 3] = ["method", "unlocked_at", "expires"];

impl AdminAuth {
    /// True when this unlock was proven with a physical security key touch or WebAuthn passkey.
    pub const fn is_hardware_backed(&self) -> bool {
        self.method.is_hardware_backed()
    }

    /// Whether it held at `at`: begun by then, not over, and no longer than an unlock may last
    /// ([`MAX_ADMIN_UNLOCK_SECONDS`]).
    pub fn held_at(&self, at: i64) -> bool {
        self.unlocked_at <= at
            && at < self.expires
            && self.expires.checked_sub(self.unlocked_at).is_some_and(|n| (1..=MAX_ADMIN_UNLOCK_SECONDS).contains(&n))
    }

    /// Whether its sign-in was fresh at `at`: signed in by then, and less than
    /// [`ADMIN_SIGN_IN_SECONDS`] before (the same strict bound as [`crate::phone::recent`]: a
    /// sign-in exactly 14 days old is stale). Never for a legacy unlock ([`Self::is_legacy`]).
    pub fn signed_in_fresh_at(&self, at: i64) -> bool {
        !self.is_legacy() && self.signed_in_at <= at && at.checked_sub(self.signed_in_at).is_some_and(|age| age < ADMIN_SIGN_IN_SECONDS)
    }

    /// A legacy unlock, as a request recorded before Wave 30B carries it: only how and when,
    /// with no unlock id and no sign-in. Read so that the chain of those requests still verifies
    /// byte for byte; it never authorizes anything (the inbox refuses to record one, and the
    /// manager refuses every request that carries one).
    pub fn legacy(method: Method, unlocked_at: i64, expires: i64) -> Self {
        AdminAuth { method, unlocked_at, expires, unlock_id: String::new(), signed_in_at: i64::MIN }
    }

    /// Whether it is a legacy unlock ([`Self::legacy`]): one without an unlock id.
    pub fn is_legacy(&self) -> bool {
        self.unlock_id.is_empty()
    }

    /// As it is written in a request: the three fields of a legacy unlock, else all five.
    pub fn value(&self) -> Value {
        let mut pairs = vec![
            ("method".to_owned(), Value::from(self.method.code())),
            ("unlocked_at".to_owned(), Value::from(self.unlocked_at)),
            ("expires".to_owned(), Value::from(self.expires)),
        ];
        if !self.is_legacy() {
            pairs.push(("unlock_id".to_owned(), Value::from(self.unlock_id.as_str())));
            pairs.push(("signed_in_at".to_owned(), Value::from(self.signed_in_at)));
        }
        Value::Object(pairs.into_iter().collect::<Map>())
    }

    /// Read from a request; `None` for anything but exactly what [`Self::value`] writes: the
    /// five fields, with an id of [`is_unlock_id`] and a sign-in no later than the unlock, or
    /// exactly the three of a legacy unlock ([`Self::legacy`]) and nothing more.
    pub fn from_value(v: &Value) -> Option<Self> {
        let o = v.as_object()?;
        let method = Method::from_code(o.get("method")?.as_str()?)?;
        let unlocked_at = o.get("unlocked_at")?.as_i64()?;
        let expires = o.get("expires")?.as_i64()?;
        if o.len() == LEGACY_AUTH_FIELDS.len() && LEGACY_AUTH_FIELDS.iter().all(|k| o.contains_key(*k)) {
            let auth = AdminAuth::legacy(method, unlocked_at, expires);
            return (auth.value() == *v).then_some(auth);
        }
        let auth = AdminAuth {
            method,
            unlocked_at,
            expires,
            unlock_id: o.get("unlock_id")?.as_str()?.to_owned(),
            signed_in_at: o.get("signed_in_at")?.as_i64()?,
        };
        let shaped = is_unlock_id(&auth.unlock_id) && auth.signed_in_at <= auth.unlocked_at;
        (shaped && auth.value() == *v).then_some(auth)
    }
}

// ------------------------------------------------------------------------------ the admin key

/// PBKDF2-HMAC-SHA256 with one block of output (RFC 8018, 32 bytes).
fn pbkdf2(secret: &[u8], salt: &[u8], rounds: u32) -> Result<Zeroizing<[u8; 32]>> {
    let keyed = Hmac::<Sha256>::new_from_slice(secret).map_err(|_| ConsoleError::operator_unavailable())?;
    let mut mac = keyed.clone();
    mac.update(salt);
    mac.update(&1u32.to_be_bytes());
    let mut last = mac.finalize().into_bytes();
    let mut out = Zeroizing::new([0u8; 32]);
    out.copy_from_slice(&last);
    for _ in 1..rounds {
        let mut mac = keyed.clone();
        mac.update(&last);
        last = mac.finalize().into_bytes();
        for (o, b) in out.iter_mut().zip(last.iter()) {
            *o ^= b;
        }
    }
    last.as_mut_slice().zeroize();
    Ok(out)
}

/// A stored admin key hash.
struct KeyHash {
    rounds: u32,
    salt: Vec<u8>,
    hash: Zeroizing<Vec<u8>>,
}

impl KeyHash {
    fn parse(text: &str) -> Option<Self> {
        let mut parts = text.trim_ascii_end().split(':');
        let (format, rounds, salt, hash) = (parts.next()?, parts.next()?, parts.next()?, parts.next()?);
        if format != KEY_FORMAT || parts.next().is_some() || !rounds.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        let rounds: u32 = rounds.parse().ok()?;
        let salt = hex::decode(salt).ok()?;
        let hash = Zeroizing::new(hex::decode(hash).ok()?);
        ((MIN_KEY_ROUNDS..=MAX_KEY_ROUNDS).contains(&rounds) && (16..=64).contains(&salt.len()) && hash.len() == 32).then_some(KeyHash { rounds, salt, hash })
    }

    fn matches(&self, given: &str) -> Result<bool> {
        let made = pbkdf2(given.as_bytes(), &self.salt, self.rounds)?;
        Ok(bool::from(made.as_slice().ct_eq(&self.hash)))
    }
}

/// The line kept for `secret`, with a fresh salt.
fn hash_key(secret: &str, rounds: u32) -> Result<Zeroizing<String>> {
    let mut salt = [0u8; 16];
    getrandom::getrandom(&mut salt).map_err(|_| ConsoleError::operator_unavailable())?;
    let hash = pbkdf2(secret.as_bytes(), &salt, rounds)?;
    Ok(Zeroizing::new(format!("{KEY_FORMAT}:{rounds}:{}:{}\n", hex::encode(salt), hex::encode(hash.as_slice()))))
}

/// Whether a key or passphrase may be the admin key.
pub fn admin_key_ok(key: &str) -> bool {
    key.len() <= MAX_KEY_BYTES && key.chars().count() >= MIN_KEY_CHARS && !key.chars().any(char::is_control)
}

/// An owner-only file in an owner-only folder.
fn read_secret(path: &Path, max: u64) -> Result<Zeroizing<Vec<u8>>> {
    let unreadable = || ConsoleError::new(503, "admin_file_unreadable");
    check_private_dir(path.parent().ok_or_else(unreadable)?).map_err(|_| unreadable())?;
    Ok(Zeroizing::new(read_private_file_bounded(path, max, ModeRule::ExactlyOwnerRw).map_err(|_| unreadable())?))
}

fn check_key(path: &Path, given: &str) -> Result<bool> {
    let bytes = read_secret(path, 512)?;
    let stored = std::str::from_utf8(&bytes).ok().and_then(KeyHash::parse).ok_or(ConsoleError::new(503, "admin_file_invalid"))?;
    if given.is_empty() || given.len() > MAX_KEY_BYTES {
        return Ok(false);
    }
    stored.matches(given)
}

// ---------------------------------------------------------------------------- the six digits

/// The code of one step (RFC 6238 with HMAC-SHA1, six digits).
fn totp_code(secret: &[u8], step: u64) -> Result<Zeroizing<String>> {
    let mut mac = Hmac::<sha1::Sha1>::new_from_slice(secret).map_err(|_| ConsoleError::operator_unavailable())?;
    mac.update(&step.to_be_bytes());
    let digest = mac.finalize().into_bytes();
    let at = usize::from(digest.last().copied().unwrap_or(0) & 0x0f);
    let word = digest
        .get(at..at + 4)
        .and_then(|b| <[u8; 4]>::try_from(b).ok())
        .map(|b| u32::from_be_bytes(b) & 0x7fff_ffff)
        .ok_or(ConsoleError::operator_unavailable())?;
    Ok(Zeroizing::new(format!("{:06}", word % 1_000_000)))
}

/// The step whose code `given` is, at `now` or one step either side. Every step is compared.
fn totp_step(secret: &[u8], given: &str, now: f64) -> Result<Option<i64>> {
    let digits: Zeroizing<String> = Zeroizing::new(given.chars().filter(|c| *c != ' ').collect());
    if digits.len() != 6 || !digits.bytes().all(|b| b.is_ascii_digit()) || !now.is_finite() || now < 0.0 {
        return Ok(None);
    }
    let here = now as u64 / TOTP_PERIOD;
    let mut found = None;
    for step in here.saturating_sub(1)..=here.saturating_add(1) {
        let same = bool::from(totp_code(secret, step)?.as_bytes().ct_eq(digits.as_bytes()));
        if same {
            found = i64::try_from(step).ok();
        }
    }
    Ok(found)
}

fn check_totp(path: &Path, given: &str, now: f64) -> Result<Option<i64>> {
    let secret = read_secret(path, TOTP_SECRET_BYTES as u64)?;
    if secret.len() != TOTP_SECRET_BYTES {
        return Err(ConsoleError::new(503, "admin_file_invalid"));
    }
    totp_step(&secret, given, now)
}

/// RFC 3548 Base32, unpadded.
fn base32(bytes: &[u8]) -> Zeroizing<String> {
    const LETTERS: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    let mut out = Zeroizing::new(String::new());
    let (mut held, mut bits) = (0u32, 0u32);
    let mut push = |v: u32| out.push(char::from(LETTERS.get((v & 31) as usize).copied().unwrap_or(b'A')));
    for b in bytes {
        held = ((held << 8) | u32::from(*b)) & 0xfff;
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            push(held >> bits);
        }
    }
    if bits > 0 {
        push(held << (5 - bits));
    }
    out
}

// --------------------------------------------------------------------------- the SSH signature

/// The keys of an SSH keys file: one a line, `#` and blank lines left out. A line that is not
/// one of the four kinds, or too many, and the file is not used at all.
fn ssh_keys(text: &str) -> Option<Vec<ssh_key::PublicKey>> {
    use ssh_key::public::KeyData;
    let lines: Vec<&str> = text.lines().map(str::trim).filter(|l| !l.is_empty() && !l.starts_with('#')).collect();
    if lines.is_empty() || lines.len() > MAX_SSH_KEYS {
        return None;
    }
    lines
        .into_iter()
        .map(|l| {
            let key = ssh_key::PublicKey::from_openssh(l).ok()?;
            let taken = match key.key_data() {
                KeyData::Ed25519(_) | KeyData::SkEd25519(_) | KeyData::SkEcdsaSha2NistP256(_) => true,
                KeyData::Ecdsa(k) => matches!(k, ssh_key::public::EcdsaPublicKey::NistP256(_)),
                _ => false,
            };
            taken.then_some(key)
        })
        .collect()
}

/// Whether one of the keys signed exactly `challenge`, returning `Some(true)` for a touched
/// FIDO `sk-` hardware key, `Some(false)` for a plain software SSH key, or `None` if refused.
fn signed_by_kind(keys: &[ssh_key::PublicKey], challenge: &str, signature: &str) -> Option<bool> {
    use ssh_key::public::KeyData;
    if signature.len() > MAX_SIGNATURE_BYTES {
        return None;
    }
    let pem = format!("{}\n", signature.replace('\r', "").trim());
    let Ok(sig) = ssh_key::SshSig::from_pem(&pem) else { return None };
    for key in keys {
        let is_sk = matches!(key.key_data(), KeyData::SkEd25519(_) | KeyData::SkEcdsaSha2NistP256(_));
        let touched = if is_sk {
            let bytes = sig.signature_bytes();
            bytes.len().checked_sub(5).and_then(|at| bytes.get(at)).is_some_and(|flags| flags & 1 == 1)
        } else {
            true
        };
        if touched && key.verify(SSH_NAMESPACE, challenge.as_bytes(), &sig).is_ok() {
            return Some(is_sk);
        }
    }
    None
}

/// Whether one of the keys signed exactly `challenge`. A hardware key must say it was touched.
#[cfg_attr(not(test), allow(dead_code))]
fn signed_by(keys: &[ssh_key::PublicKey], challenge: &str, signature: &str) -> bool {
    signed_by_kind(keys, challenge, signature).is_some()
}

fn check_ssh_kind(path: &Path, challenge: &str, signature: &str) -> Result<Option<bool>> {
    let bytes = read_secret(path, MAX_SSH_FILE_BYTES)?;
    let keys = std::str::from_utf8(&bytes).ok().and_then(ssh_keys).ok_or(ConsoleError::new(503, "admin_file_invalid"))?;
    Ok(signed_by_kind(&keys, challenge, signature))
}

// ------------------------------------------------------------------------------------ the store

fn has_table(conn: &Connection, name: &str) -> Result<bool> {
    Ok(conn.query_row("SELECT count(*) FROM sqlite_master WHERE type='table' AND name=?", [name], |r| r.get::<_, i64>(0))? == 1)
}

/// End the admin unlock, challenge and test results of one session, or of every one, in the
/// caller's write. The ids of the unlocks it ends are queued in the same write
/// (`admin_revoked_ids`), for [`relay_revocations`] to hand to the manager. A store that never
/// had them is left as it is.
pub(crate) fn forget(conn: &Connection, session: Option<&str>) -> Result<()> {
    if has_table(conn, "admin_unlock_ids")? {
        conn.execute_batch("CREATE TABLE IF NOT EXISTS admin_revoked_ids(unlock_id TEXT PRIMARY KEY);")?;
        match session {
            Some(hash) => conn.execute("INSERT OR IGNORE INTO admin_revoked_ids(unlock_id) SELECT unlock_id FROM admin_unlock_ids WHERE session_hash=?", [hash])?,
            None => conn.execute("INSERT OR IGNORE INTO admin_revoked_ids(unlock_id) SELECT unlock_id FROM admin_unlock_ids", [])?,
        };
    }
    for table in SESSION_TABLES {
        if has_table(conn, table)? {
            match session {
                Some(hash) => conn.execute(&format!("DELETE FROM {table} WHERE session_hash=?"), [hash])?,
                None => conn.execute(&format!("DELETE FROM {table}"), [])?,
            };
        }
    }
    Ok(())
}

/// The session's unlock, held at `now`, with its id and its session's start. An unlock without an
/// id (made by a build before ids) or without a known start is none: unlock again.
fn unlock_of(conn: &Connection, session: &str, now: i64) -> Result<Option<AdminAuth>> {
    if !has_table(conn, "admin_unlock_ids")? || !has_table(conn, "session_starts")? {
        return Ok(None);
    }
    let row: Option<(String, i64, i64, String, f64)> = conn
        .query_row(
            "SELECT u.method,u.unlocked_at,u.expires,i.unlock_id,s.started FROM admin_unlocks u \
             JOIN admin_unlock_ids i ON i.session_hash=u.session_hash JOIN session_starts s ON s.hash=u.session_hash WHERE u.session_hash=?",
            [session],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
        )
        .optional()?;
    Ok(row
        .and_then(|(method, unlocked_at, expires, unlock_id, started)| {
            let signed_in_at = Some(started.floor()).filter(|s| s.is_finite() && *s >= 0.0 && *s <= i64::MAX as f64)? as i64;
            Some(AdminAuth { method: Method::from_code(&method)?, unlocked_at, expires, unlock_id, signed_in_at })
        })
        .filter(|a| a.held_at(now) && is_unlock_id(&a.unlock_id) && a.signed_in_at <= a.unlocked_at))
}

/// The session behind a form: its CSRF token is right, it still lives, and it began within the
/// answer window. Its hash.
fn recent_session(conn: &Connection, s: &SignedIn, now: f64) -> Result<String> {
    crate::operator::read_session(conn, &s.token, Some(&s.csrf), now)?;
    let hash = token_hash(&s.token)?;
    let started: Option<f64> = conn.query_row("SELECT started FROM session_starts WHERE hash=?", [&hash], |r| r.get(0)).optional()?;
    if !started.is_some_and(|at| crate::phone::recent(at, now)) {
        return Err(ConsoleError::new(403, "recent_sign_in_required"));
    }
    Ok(hash)
}

/// What an unlock form gave.
pub enum Attempt<'a> {
    /// An admin key.
    Key(&'a str),
    /// A six-digit code.
    Code(&'a str),
    /// A signature over the session's challenge.
    Signature(&'a str),
    /// A WebAuthn passkey or FIDO2 hardware key assertion over the session's challenge.
    WebAuthn {
        credential_id: &'a str,
        authenticator_data: &'a str,
        client_data_json: &'a str,
        signature: &'a str,
    },
}

impl Attempt<'_> {
    const fn method(&self) -> Method {
        match self {
            Attempt::Key(_) => Method::AdminKey,
            Attempt::Code(_) => Method::Totp,
            Attempt::Signature(_) => Method::Ssh,
            Attempt::WebAuthn { .. } => Method::WebAuthn,
        }
    }
}

fn refused() -> ConsoleError {
    ConsoleError::new(403, "admin_unlock_refused")
}

fn data(pairs: Vec<(&str, Value)>) -> Value {
    Value::Object(pairs.into_iter().map(|(k, v)| (k.to_owned(), v)).collect::<Map>())
}

/// Try to unlock the admin settings for the session `s`.
///
/// Errors: `admin_locked_out` (429), `admin_unlock_refused` (403: wrong, used, expired or not set
/// up), the session's own, and `admin_file_unreadable` or `admin_file_invalid` (503).
pub fn unlock(store: &mut OperatorStore, admin: &AdminSettings, s: &SignedIn, attempt: &Attempt<'_>) -> Result<AdminAuth> {
    let mut method = attempt.method();
    let file = match method {
        Method::AdminKey => &admin.key_file,
        Method::Totp => &admin.totp_file,
        Method::Ssh | Method::SshHardware => &admin.ssh_keys_file,
        Method::WebAuthn => &admin.passkeys_file,
    };
    let file = file.as_deref().ok_or_else(refused)?;
    store.db.execute_batch(ADMIN_SCHEMA)?;
    // The try is counted, and the challenge used up, before anything is checked.
    let now = store.now();
    let at = now.floor() as i64;
    let tx = store.db.immediate()?;
    let hash = recent_session(&tx, s, now)?;
    let row: Option<(i64, i64)> = tx
        .query_row("SELECT fails,locked_until FROM admin_failures WHERE bucket=?", [BUCKET], |r| Ok((r.get(0)?, r.get(1)?)))
        .optional()?;
    let (fails, locked_until) = row.unwrap_or((0, 0));
    if locked_until > at {
        return Err(ConsoleError::new(429, "admin_locked_out"));
    }
    // A lockout that is over starts the count again.
    let fails = if locked_until > 0 { 1 } else { fails.saturating_add(1) };
    let locked = fails >= MAX_FAILURES;
    tx.execute(
        "INSERT INTO admin_failures VALUES(?,?,?) ON CONFLICT(bucket) DO UPDATE SET fails=excluded.fails,locked_until=excluded.locked_until",
        params![BUCKET, fails, if locked { at + LOCKOUT_SECONDS } else { 0 }],
    )?;
    let challenge: Option<String> = match method {
        Method::Ssh | Method::SshHardware | Method::WebAuthn => tx
            .query_row("DELETE FROM admin_challenges WHERE session_hash=? RETURNING challenge,expires", [&hash], |r| {
                Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?))
            })
            .optional()?
            .filter(|(_, expires)| at < *expires)
            .map(|(challenge, _)| challenge),
        _ => None,
    };
    tx.commit()?;

    let mut step = None;
    let mut webauthn_verified: Option<crate::webauthn::VerifiedAssertion> = None;
    let checked = match attempt {
        Attempt::Key(key) => check_key(file, key),
        Attempt::Code(code) => check_totp(file, code, now).map(|found| {
            step = found;
            found.is_some()
        }),
        Attempt::Signature(sig) => match &challenge {
            Some(text) if text.starts_with(CHALLENGE_PREFIX) => check_ssh_kind(file, text, sig).map(|res| {
                if let Some(is_sk) = res {
                    if is_sk {
                        method = Method::SshHardware;
                    }
                    true
                } else {
                    false
                }
            }),
            _ => Ok(false),
        },
        Attempt::WebAuthn { credential_id, authenticator_data, client_data_json, signature } => {
            let cfg = crate::webauthn::PasskeyConfig::load(file).map_err(|code| ConsoleError::new(503, code))?;
            match challenge.as_deref().and_then(crate::webauthn::challenge_b64url) {
                Some(ch_b64) => match crate::webauthn::verify_assertion(
                    &cfg,
                    &ch_b64,
                    &crate::webauthn::AssertionInput {
                        credential_id_b64: credential_id,
                        authenticator_data_b64: authenticator_data,
                        client_data_json_b64: client_data_json,
                        signature_b64: signature,
                    },
                ) {
                    Ok(v) => {
                        webauthn_verified = Some(v);
                        Ok(true)
                    }
                    Err(_) => Ok(false),
                },
                None => Ok(false),
            }
        }
    };
    let right = match checked {
        Ok(right) => right,
        // The console's own files are at fault, not the one who tried: the try is not counted.
        Err(e) => {
            store.db.execute("UPDATE admin_failures SET fails=max(fails-1,0),locked_until=0 WHERE bucket=?", [BUCKET])?;
            return Err(e);
        }
    };
    let unlock_id = new_unlock_id()?;
    let clock = store.clock();
    let tx = store.db.immediate()?;
    // The clock read again inside the write that keeps the unlock: the checks above may have
    // taken a while (600,000 rounds of a key), and the unlock must not outlast its session.
    let now = clock();
    let at = now.floor() as i64;
    let hash = recent_session(&tx, s, now)?;
    // Only a step after the newest one taken is taken: no code a second time, and none from
    // before it (RFC 6238, section 5.2). That newest one is kept for good.
    let right = right
        && match step {
            Some(step) => {
                let newest: Option<i64> = tx.query_row("SELECT max(step) FROM admin_totp_used", [], |r| r.get(0))?;
                let later = newest.is_none_or(|n| step > n);
                if later {
                    tx.execute("DELETE FROM admin_totp_used", [])?;
                    tx.execute("INSERT INTO admin_totp_used VALUES(?,?)", params![step, at])?;
                }
                later
            }
            None => method != Method::Totp,
        }
        && match &webauthn_verified {
            Some(v) => {
                let stored: Option<u32> = tx
                    .query_row("SELECT sign_count FROM admin_passkey_counters WHERE key_id=?", [&v.key_id], |r| {
                        r.get::<_, i64>(0)
                    })
                    .optional()?
                    .and_then(|n| u32::try_from(n).ok());
                if crate::webauthn::sign_count_ok(stored, v.sign_count) {
                    tx.execute(
                        "INSERT OR REPLACE INTO admin_passkey_counters VALUES(?,?,?)",
                        params![v.key_id, i64::from(v.sign_count), at],
                    )?;
                    true
                } else {
                    crate::operator::audit_conn(
                        &tx,
                        now,
                        &s.actor,
                        "admin_passkey_counter_rollback",
                        data(vec![
                            ("key_id", Value::from(v.key_id.as_str())),
                            ("stored", Value::from(u64::from(stored.unwrap_or(0)))),
                            ("incoming", Value::from(u64::from(v.sign_count))),
                        ]),
                    )?;
                    false
                }
            }
            None => method != Method::WebAuthn,
        };
    if !right {
        if locked {
            crate::operator::audit_conn(&tx, now, &s.actor, "admin_locked_out", data(vec![("method", Value::from(method.code())), ("fails", Value::from(fails))]))?;
            tx.commit()?;
            return Err(ConsoleError::new(429, "admin_locked_out"));
        }
        tx.commit()?;
        return Err(refused());
    }
    // It lasts as long as the session that proved it, and never longer than the longest one: the
    // whole seconds left of the session, counted down from now, at least one.
    let session_ends: Option<f64> = tx.query_row("SELECT expires FROM sessions WHERE hash=? AND expires>?", params![hash, now], |r| r.get(0)).optional()?;
    let started: Option<f64> = tx.query_row("SELECT started FROM session_starts WHERE hash=?", [&hash], |r| r.get(0)).optional()?;
    let left = session_ends.filter(|e| e.is_finite()).map(|e| (e - now).floor()).filter(|l| l.is_finite() && *l >= 1.0);
    let signed_in_at = started.map(f64::floor).filter(|s| s.is_finite() && *s >= 0.0 && *s <= at as f64).map(|s| s as i64);
    let (Some(left), Some(signed_in_at)) = (left, signed_in_at) else {
        tx.commit()?;
        return Err(refused());
    };
    let left = (left.min(MAX_ADMIN_UNLOCK_SECONDS as f64)) as i64;
    let Some(expires) = at.checked_add(left).filter(|e| e.checked_sub(at).is_some_and(|n| (1..=MAX_ADMIN_UNLOCK_SECONDS).contains(&n))) else {
        tx.commit()?;
        return Err(refused());
    };
    let auth = AdminAuth { method, unlocked_at: at, expires, unlock_id, signed_in_at };
    tx.execute("DELETE FROM admin_failures WHERE bucket=?", [BUCKET])?;
    tx.execute("DELETE FROM admin_unlocks WHERE expires<=? OR session_hash NOT IN (SELECT hash FROM sessions)", [at])?;
    tx.execute("DELETE FROM admin_unlock_ids WHERE session_hash NOT IN (SELECT session_hash FROM admin_unlocks)", [])?;
    tx.execute("INSERT OR REPLACE INTO admin_unlocks VALUES(?,?,?,?)", params![hash, method.code(), auth.unlocked_at, auth.expires])?;
    tx.execute("INSERT OR REPLACE INTO admin_unlock_ids VALUES(?,?)", params![hash, auth.unlock_id])?;
    crate::operator::audit_conn(&tx, now, &s.actor, "admin_unlocked", data(vec![("method", Value::from(method.code())), ("seconds", Value::from(expires - at))]))?;
    tx.commit()?;
    Ok(auth)
}

/// Make the challenge an SSH key signs for the session `s`; a new one replaces the old.
pub fn new_challenge(store: &mut OperatorStore, admin: &AdminSettings, s: &SignedIn) -> Result<String> {
    if admin.ssh_keys_file.is_none() {
        return Err(refused());
    }
    let mut raw = [0u8; 32];
    getrandom::getrandom(&mut raw).map_err(|_| ConsoleError::operator_unavailable())?;
    let challenge = format!("{CHALLENGE_PREFIX}{}", hex::encode(raw));
    store.db.execute_batch(ADMIN_SCHEMA)?;
    let now = store.now();
    let at = now.floor() as i64;
    let tx = store.db.immediate()?;
    let hash = recent_session(&tx, s, now)?;
    tx.execute("DELETE FROM admin_challenges WHERE expires<=?", [at])?;
    tx.execute("INSERT OR REPLACE INTO admin_challenges VALUES(?,?,?)", params![hash, challenge, at + CHALLENGE_SECONDS])?;
    tx.commit()?;
    Ok(challenge)
}

/// Make a fresh single-use WebAuthn challenge for the session `s`, replacing any prior challenge,
/// and return the base64url challenge string for `navigator.credentials.get()`.
pub fn new_webauthn_challenge(store: &mut OperatorStore, admin: &AdminSettings, s: &SignedIn) -> Result<String> {
    if admin.passkeys_file.is_none() {
        return Err(refused());
    }
    let mut raw = [0u8; 32];
    getrandom::getrandom(&mut raw).map_err(|_| ConsoleError::operator_unavailable())?;
    let stored = format!("{}{}", crate::webauthn::WEBAUTHN_CHALLENGE_PREFIX, hex::encode(raw));
    let b64 = crate::webauthn::challenge_b64url(&stored).ok_or_else(ConsoleError::operator_unavailable)?;
    store.db.execute_batch(ADMIN_SCHEMA)?;
    let now = store.now();
    let at = now.floor() as i64;
    let tx = store.db.immediate()?;
    let hash = recent_session(&tx, s, now)?;
    tx.execute("DELETE FROM admin_challenges WHERE expires<=?", [at])?;
    tx.execute("INSERT OR REPLACE INTO admin_challenges VALUES(?,?,?)", params![hash, stored, at + CHALLENGE_SECONDS])?;
    tx.commit()?;
    Ok(b64)
}

/// Validate a CLI-collected WebAuthn registration JSON payload and pin the credential into
/// `admin_passkeys_file` atomically (`0600`). Never called from HTTP handlers.
#[allow(clippy::too_many_arguments)]
pub fn add_passkey_from_registration(
    file: Option<&Path>,
    raw_registration_json: &[u8],
    rp_id: &str,
    origin: &str,
    expected_challenge_b64url: &str,
    id: &str,
    label: &str,
    kind: crate::webauthn::CredentialKind,
) -> Result<String> {
    let file = file.ok_or(ConsoleError::new(400, "admin_passkeys_file_not_set"))?;
    let cred = crate::webauthn::validate_registration(
        raw_registration_json,
        rp_id,
        origin,
        expected_challenge_b64url,
        id,
        label,
        kind,
    )
    .map_err(|code| ConsoleError::new(400, code))?;

    let mut cfg = match crate::webauthn::PasskeyConfig::load(file) {
        Ok(existing) => {
            if existing.rp_id != rp_id || existing.origin != origin {
                return Err(ConsoleError::new(400, "webauthn_rp_mismatch"));
            }
            existing
        }
        Err(_) if !file.exists() => crate::webauthn::PasskeyConfig {
            rp_id: rp_id.to_owned(),
            origin: origin.to_owned(),
            credentials: Vec::new(),
        },
        Err(code) => return Err(ConsoleError::new(503, code)),
    };
    if cfg.credentials.len() >= crate::webauthn::MAX_CREDENTIALS {
        return Err(ConsoleError::new(400, "webauthn_too_many_credentials"));
    }
    if cfg.credentials.iter().any(|c| c.id == cred.id || c.credential_id == cred.credential_id || c.public_key == cred.public_key) {
        return Err(ConsoleError::new(400, "webauthn_config_duplicate"));
    }
    cfg.credentials.push(cred);
    if let Some(parent) = file.parent() {
        ensure_private_dir(parent)?;
    }
    cfg.save_atomic(file).map_err(|code| ConsoleError::new(503, code))?;
    Ok(format!(
        "Pinned WebAuthn {} '{}' ({}) for {} in {}.\nTotal registered keys: {}.\n",
        kind.as_str(),
        id,
        label,
        origin,
        file.display(),
        cfg.credentials.len()
    ))
}

/// The most ids of ended unlocks one [`relay_revocations`] hands over.
pub const RELAY_BATCH: usize = 4096;

/// Whether the operator store at `store` holds any ended unlock's id still to be handed to the
/// manager ([`relay_revocations`]). Read only; a store not made yet holds none.
pub fn revocations_queued(store: &Path) -> Result<bool> {
    let db = match open_ro(&DbPath::new(store)?, &OpenOptions::read_only()) {
        Ok(db) => db,
        Err(StoreError::Missing) => return Ok(false),
        Err(e) => return Err(e.into()),
    };
    if !has_table(&db, "admin_revoked_ids")? {
        return Ok(false);
    }
    Ok(db.query_row("SELECT EXISTS(SELECT 1 FROM admin_revoked_ids)", [], |r| r.get(0))?)
}

/// The ids of ended unlocks still to be handed to the manager, read and taken off the queue once
/// they are in the change inbox at `changes`: each one is kept there ([`crate::changes::ChangeInbox::revoke_unlocks`])
/// before it leaves the queue, so a failure keeps it for the next try. Returns how many were
/// handed over.
pub fn relay_revocations(store: &mut OperatorStore, changes: &Path) -> Result<usize> {
    if !has_table(&store.db, "admin_revoked_ids")? {
        return Ok(0);
    }
    let ids: Vec<String> = {
        let mut st = store.db.prepare("SELECT unlock_id FROM admin_revoked_ids ORDER BY unlock_id LIMIT ?")?;
        let rows = st.query_map([RELAY_BATCH as i64], |r| r.get::<_, String>(0))?;
        rows.collect::<spud_store::rusqlite::Result<Vec<_>>>()?
    };
    if ids.is_empty() {
        return Ok(0);
    }
    let now = store.now().floor() as i64;
    let mut inbox = crate::changes::ChangeInbox::open(changes)?;
    inbox.revoke_unlocks(&ids, now)?;
    let tx = store.db.immediate()?;
    for id in &ids {
        tx.execute("DELETE FROM admin_revoked_ids WHERE unlock_id=?", [id])?;
    }
    tx.commit()?;
    Ok(ids.len())
}

/// Lock the session's admin settings again, at once. Like a sign-out, it never waits on the audit.
pub fn lock(store: &mut OperatorStore, s: &SignedIn) -> Result<()> {
    let now = store.now();
    let tx = store.db.immediate()?;
    let actor = crate::operator::read_session(&tx, &s.token, Some(&s.csrf), now)?.actor;
    let hash = token_hash(&s.token)?;
    let was = has_table(&tx, "admin_unlocks")? && unlock_of(&tx, &hash, now.floor() as i64)?.is_some();
    forget(&tx, Some(&hash))?;
    tx.commit()?;
    if was {
        let tx = store.db.immediate()?;
        match crate::operator::audit_conn(&tx, now, &actor, "admin_locked", data(vec![])) {
            Ok(()) => tx.commit()?,
            Err(e) => tracing::warn!(code = e.code(), "admin_locked_without_audit"),
        }
    }
    Ok(())
}

/// Check that the session `s` is unlocked now, and write in the audit what it is about to ask.
/// `admin_unlock_required` (403) when it is not.
pub fn authorize(store: &mut OperatorStore, s: &SignedIn, kind: &str, what: Vec<(&str, Value)>) -> Result<AdminAuth> {
    let now = store.now();
    let tx = store.db.immediate()?;
    let hash = recent_session(&tx, s, now)?;
    let locked = ConsoleError::new(403, "admin_unlock_required");
    if !has_table(&tx, "admin_unlocks")? {
        return Err(locked);
    }
    let auth = unlock_of(&tx, &hash, now.floor() as i64)?.ok_or(locked)?;
    crate::operator::audit_conn(&tx, now, &s.actor, kind, data(what))?;
    tx.commit()?;
    Ok(auth)
}

/// The result of one connection test, as the page shows it. It holds no key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Receipt {
    /// Which model.
    pub slot: Slot,
    /// The address tried.
    pub endpoint: String,
    /// The model's name.
    pub model: String,
    /// Plain HTTP to a private address was allowed.
    pub plain_http: bool,
    /// An address outside was allowed.
    pub allow_external: bool,
    /// It answered.
    pub ok: bool,
    /// How long that took.
    pub latency_ms: i64,
    /// The model it says answered.
    pub served_model: Option<String>,
    /// Why not, when it did not.
    pub error_code: Option<String>,
    /// When.
    pub at: i64,
}

/// Keep a test's result for the session.
pub fn keep_receipt(store: &mut OperatorStore, s: &SignedIn, r: &Receipt) -> Result<()> {
    let now = store.now();
    let at = now.floor() as i64;
    let tx = store.db.immediate()?;
    let hash = recent_session(&tx, s, now)?;
    if unlock_of(&tx, &hash, at)?.is_none() {
        return Err(ConsoleError::new(403, "admin_unlock_required"));
    }
    tx.execute("DELETE FROM model_test_receipts WHERE expires<=?", [at])?;
    tx.execute(
        "INSERT OR REPLACE INTO model_test_receipts VALUES(?,?,?,?,?,?,?,?,?,?,?,?)",
        params![hash, r.slot.id(), r.endpoint, r.model, r.plain_http, r.allow_external, r.ok, r.latency_ms, r.served_model, r.error_code, r.at, at + RECEIPT_SECONDS],
    )?;
    tx.commit()?;
    Ok(())
}

/// What the Settings page shows of one session's admin access.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AdminState {
    /// Its unlock, if it has one now.
    pub unlocked: Option<AdminAuth>,
    /// Its challenge, if one waits to be signed, and until when.
    pub challenge: Option<(String, i64)>,
    /// Until when every way is locked, after too many wrong answers.
    pub locked_until: Option<i64>,
    /// Its newest tests, one a model.
    pub receipts: Vec<Receipt>,
}

/// Read [`AdminState`], read-only: it makes nothing, and a store without the tables has none of
/// it.
pub fn state(store: &Path, token: &str, now: f64) -> Result<AdminState> {
    let hash = token_hash(token)?;
    let at = now.floor() as i64;
    let mut out = AdminState::default();
    let db = match open_ro(&DbPath::new(store)?, &OpenOptions::read_only()) {
        Ok(db) => db,
        Err(StoreError::Missing) => return Ok(out),
        Err(e) => return Err(e.into()),
    };
    if !has_table(&db, "admin_unlocks")? || !has_table(&db, "model_test_receipts")? {
        return Ok(out);
    }
    let live: i64 = db.query_row("SELECT count(*) FROM sessions WHERE hash=? AND expires>?", params![hash, now], |r| r.get(0))?;
    if live == 0 {
        return Ok(out);
    }
    out.unlocked = unlock_of(&db, &hash, at)?;
    out.challenge = db
        .query_row("SELECT challenge,expires FROM admin_challenges WHERE session_hash=? AND expires>?", params![hash, at], |r| {
            Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?))
        })
        .optional()?
        .filter(|(c, _)| c.starts_with(CHALLENGE_PREFIX));
    out.locked_until = db
        .query_row("SELECT locked_until FROM admin_failures WHERE bucket=? AND locked_until>?", params![BUCKET, at], |r| r.get(0))
        .optional()?;
    if out.unlocked.is_some() {
        let mut stmt = db.prepare(
            "SELECT slot,endpoint,model,plain_http,allow_external,ok,latency_ms,served_model,error_code,at FROM model_test_receipts WHERE session_hash=? AND expires>?",
        )?;
        let rows = stmt.query_map(params![hash, at], |r| {
            let slot: String = r.get(0)?;
            Ok(Slot::from_id(&slot).map(|slot| Receipt {
                slot,
                endpoint: r.get(1).unwrap_or_default(),
                model: r.get(2).unwrap_or_default(),
                plain_http: r.get(3).unwrap_or_default(),
                allow_external: r.get(4).unwrap_or_default(),
                ok: r.get(5).unwrap_or_default(),
                latency_ms: r.get(6).unwrap_or_default(),
                served_model: r.get(7).unwrap_or_default(),
                error_code: r.get(8).unwrap_or_default(),
                at: r.get(9).unwrap_or_default(),
            }))
        })?;
        out.receipts = rows.collect::<spud_store::rusqlite::Result<Vec<_>>>()?.into_iter().flatten().collect();
    }
    Ok(out)
}

// ------------------------------------------------------------------------- a custom model's key

/// How long a key file is left alone after it was written: longer than its request takes to reach
/// the change inbox.
pub const KEY_GRACE_SECONDS: u64 = 300;
/// Most names looked at in the folder of keys.
const MAX_KEY_NAMES: usize = 4096;

/// Where a model's key with this digest is kept in the folder. `None` for what is no digest: 64
/// lower-case hex digits and nothing else.
pub fn model_key_path(dir: &Path, slot: Slot, sha256: &str) -> Option<PathBuf> {
    crate::validate::is_sha256_hex(sha256).then(|| dir.join(format!("{}-{sha256}.key", slot.id())))
}

/// The model and the digest a key file is named by.
fn model_key_name(name: &str) -> Option<(Slot, &str)> {
    let (slot, sha256) = name.strip_suffix(".key")?.split_once('-')?;
    Some((Slot::from_id(slot)?, Some(sha256).filter(|s| crate::validate::is_sha256_hex(s))?))
}

/// Whether the folder has a file for the key with this digest. Nothing is opened.
pub fn has_model_key(dir: &Path, slot: Slot, sha256: &str) -> bool {
    model_key_path(dir, slot, sha256).is_some_and(|p| std::fs::symlink_metadata(p).is_ok_and(|m| m.is_file()))
}

/// Whether `key` may be one: printable, no spaces, at most 4,096 characters.
pub fn is_model_key(key: &str) -> bool {
    (1..=4096).contains(&key.len()) && key.bytes().all(|b| b.is_ascii_graphic())
}

/// The digest a key is named by everywhere else.
pub fn key_sha256(key: &str) -> String {
    hex::encode(Sha256::digest(key.as_bytes()))
}

/// A key as [`save_model_key`] kept it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SavedKey {
    /// Its digest.
    pub sha256: String,
    /// There was no file for it before.
    pub new: bool,
}

/// The folder of keys, opened once and held: its own descriptor, looked at after it was opened,
/// and the one lock that everything which writes or removes a key takes first.
///
/// What is checked is the folder that was opened, not the name it was opened by: a folder put in
/// its place afterwards, or a link, is never the one a file is looked at or removed in.
struct KeyFolder {
    /// The lock on the folder, and the descriptor every look and removal goes through.
    held: nix::fcntl::Flock<std::os::fd::OwnedFd>,
}

/// How often the lock on the folder of keys is tried, and how long between.
const KEY_LOCK_TRIES: u32 = 100;
const KEY_LOCK_PAUSE: Duration = Duration::from_millis(20);

impl KeyFolder {
    /// Open `dir` itself (never through a link), check that what was opened is a folder of this
    /// user's alone, and take its lock. `Ok(None)`: there is no such folder. Waits two seconds at
    /// most for whoever holds the lock, then gives up without having touched anything.
    fn pin(dir: &Path) -> std::result::Result<Option<Self>, ()> {
        use nix::fcntl::{Flock, FlockArg, OFlag, open};
        use nix::sys::stat::{Mode, SFlag, fstat};
        let flags = OFlag::O_RDONLY | OFlag::O_DIRECTORY | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC;
        let fd = match open(dir, flags, Mode::empty()) {
            Ok(fd) => fd,
            Err(nix::errno::Errno::ENOENT) => return Ok(None),
            Err(_) => return Err(()),
        };
        let st = fstat(&fd).map_err(|_| ())?;
        let folder = SFlag::from_bits_truncate(st.st_mode) & SFlag::S_IFMT == SFlag::S_IFDIR;
        if !folder || st.st_uid != nix::unistd::geteuid().as_raw() || st.st_mode & 0o077 != 0 {
            return Err(());
        }
        let mut fd = fd;
        for _ in 0..KEY_LOCK_TRIES {
            match Flock::lock(fd, FlockArg::LockExclusiveNonblock) {
                Ok(held) => return Ok(Some(KeyFolder { held })),
                Err((back, nix::errno::Errno::EWOULDBLOCK | nix::errno::Errno::EINTR)) => fd = back,
                Err(_) => return Err(()),
            }
            std::thread::sleep(KEY_LOCK_PAUSE);
        }
        Err(())
    }

    /// The entry `name` of this folder, by its own metadata (of a link, the link's), when it is a
    /// regular file: when it was last written.
    fn regular_file(&self, name: &std::ffi::OsStr) -> Option<SystemTime> {
        use nix::sys::stat::{SFlag, fstatat};
        let st = fstatat(&*self.held, name, nix::fcntl::AtFlags::AT_SYMLINK_NOFOLLOW).ok()?;
        if SFlag::from_bits_truncate(st.st_mode) & SFlag::S_IFMT != SFlag::S_IFREG {
            return None;
        }
        let (seconds, nanos) = (u64::try_from(st.st_mtime).ok()?, u32::try_from(st.st_mtime_nsec).ok()?);
        SystemTime::UNIX_EPOCH.checked_add(Duration::new(seconds, nanos))
    }

    /// Remove the entry `name` of this folder (never a folder). Whether there was one.
    fn remove(&self, name: &std::ffi::OsStr) -> std::result::Result<bool, ()> {
        match nix::unistd::unlinkat(&*self.held, name, nix::unistd::UnlinkatFlags::NoRemoveDir) {
            Ok(()) => Ok(true),
            Err(nix::errno::Errno::ENOENT) => Ok(false),
            Err(_) => Err(()),
        }
    }

    /// The names in this folder, at most [`MAX_KEY_NAMES`], read through its own descriptor.
    fn names(&self) -> std::result::Result<Vec<std::ffi::OsString>, ()> {
        use std::os::unix::ffi::OsStrExt as _;
        let listing = self.held.try_clone().map_err(|_| ())?;
        let mut listing = nix::dir::Dir::from_fd(listing).map_err(|_| ())?;
        let mut names = Vec::new();
        for entry in listing.iter().take(MAX_KEY_NAMES) {
            let entry = entry.map_err(|_| ())?;
            names.push(std::ffi::OsStr::from_bytes(entry.file_name().to_bytes()).to_owned());
        }
        Ok(names)
    }

    /// Have the folder's own changes written.
    fn sync(&self) -> std::result::Result<(), ()> {
        nix::unistd::fsync(&*self.held).map_err(|_| ())
    }
}

/// Keep a custom model's key: an owner-only file of its own, put in place whole, beside the
/// model's other keys. A link, or anything there that is not such a file, is refused. Nothing
/// here reads it back to a person. The folder's lock is held meanwhile, so that
/// [`prune_model_keys`] never removes a key between its being judged and its being kept again.
pub fn save_model_key(dir: &Path, slot: Slot, key: &str) -> Result<SavedKey> {
    if !is_model_key(key) {
        return Err(ConsoleError::new(400, "invalid_model_key"));
    }
    let failed = || ConsoleError::new(503, "model_key_not_saved");
    let sha256 = key_sha256(key);
    let path = model_key_path(dir, slot, &sha256).ok_or_else(failed)?;
    ensure_private_dir(dir).map_err(|_| failed())?;
    let _held = KeyFolder::pin(dir).map_err(|()| failed())?.ok_or_else(failed)?;
    let new = std::fs::symlink_metadata(&path).is_err();
    write_private_file_atomic(&path, key.as_bytes()).map_err(|_| failed())?;
    Ok(SavedKey { sha256, new })
}

/// Read a model's kept key with this digest: `model_key_mismatch` when the file holds another.
pub fn read_model_key(dir: &Path, slot: Slot, sha256: &str) -> Result<Zeroizing<String>> {
    let unreadable = || ConsoleError::new(503, "model_key_unreadable");
    let path = model_key_path(dir, slot, sha256).ok_or_else(unreadable)?;
    let bytes = read_secret(&path, 4096).map_err(|_| unreadable())?;
    let text = std::str::from_utf8(&bytes).map_err(|_| unreadable())?;
    if key_sha256(text) != sha256 {
        return Err(ConsoleError::new(503, "model_key_mismatch"));
    }
    if !is_model_key(text) {
        return Err(unreadable());
    }
    Ok(Zeroizing::new(text.to_owned()))
}

/// Remove a model's kept key with this digest. Whether there was one.
pub fn remove_model_key(dir: &Path, slot: Slot, sha256: &str) -> Result<bool> {
    let failed = || ConsoleError::new(503, "model_key_not_removed");
    let path = model_key_path(dir, slot, sha256).ok_or_else(failed)?;
    let name = path.file_name().ok_or_else(failed)?;
    match check_private_dir(dir) {
        Ok(_) => {}
        Err(StoreError::Missing) => return Ok(false),
        Err(_) => return Err(failed()),
    }
    let Some(folder) = KeyFolder::pin(dir).map_err(|()| failed())? else { return Ok(false) };
    if !folder.remove(name).map_err(|()| failed())? {
        return Ok(false);
    }
    folder.sync().map(|()| true).map_err(|()| failed())
}

/// What [`prune_model_keys`] did.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Pruned {
    /// Files removed.
    pub removed: usize,
    /// Files nothing names, too new to be removed yet.
    pub young: usize,
    /// Files that could not be removed.
    pub failed: usize,
}

/// Remove the key files nothing names any more: of each model in `named`, every one whose digest
/// is not among those given with it and that is older than [`KEY_GRACE_SECONDS`]. A model that is
/// not in `named` keeps all of its own. Only a regular file with a key file's exact name is
/// touched: a link is neither followed nor removed.
///
/// The folder is opened once, itself and never through a link, and checked as opened; every name
/// is then read, judged and removed through that descriptor, under the folder's lock, which
/// [`save_model_key`] takes too. So a folder swapped after the check is not the one acted on, and
/// a key kept again while this runs is not removed as the old file it replaced.
pub fn prune_model_keys(dir: &Path, named: &[(Slot, Vec<String>)], now: SystemTime) -> Result<Pruned> {
    let failed = || ConsoleError::new(503, "model_key_not_removed");
    match check_private_dir(dir) {
        Ok(_) => {}
        Err(StoreError::Missing) => return Ok(Pruned::default()),
        Err(_) => return Err(failed()),
    }
    let Some(folder) = KeyFolder::pin(dir).map_err(|()| failed())? else { return Ok(Pruned::default()) };
    let mut out = Pruned::default();
    for name in folder.names().map_err(|()| failed())? {
        let Some((slot, sha256)) = name.to_str().and_then(model_key_name) else { continue };
        let Some((_, keep)) = named.iter().find(|(s, _)| *s == slot) else { continue };
        if keep.iter().any(|k| k == sha256) {
            continue;
        }
        // The entry's own metadata: of a link, the link's.
        let Some(written) = folder.regular_file(&name) else { continue };
        // A file from the future is taken for a new one.
        let old = now.duration_since(written).is_ok_and(|age| age >= Duration::from_secs(KEY_GRACE_SECONDS));
        if !old {
            out.young += 1;
            continue;
        }
        match folder.remove(&name) {
            Ok(true) => out.removed += 1,
            Ok(false) => {}
            Err(()) => out.failed += 1,
        }
    }
    if out.removed > 0 {
        folder.sync().map_err(|()| failed())?;
    }
    Ok(out)
}

// ----------------------------------------------------------------------- setting a secret up

/// Put an admin file in place: its folder owner-only (made if missing), never over another
/// without `force`.
fn put_file(path: &Path, bytes: &[u8], force: bool) -> Result<()> {
    if std::fs::symlink_metadata(path).is_ok() && !force {
        return Err(ConsoleError::new(409, "admin_file_exists"));
    }
    let failed = || ConsoleError::new(503, "admin_file_not_written");
    ensure_private_dir(path.parent().ok_or_else(failed)?).map_err(|_| failed())?;
    write_private_file_atomic(path, bytes).map_err(|_| failed())
}

/// The address an authenticator app reads.
fn otpauth(secret: &str) -> Zeroizing<String> {
    Zeroizing::new(format!("otpauth://totp/SpudGuard:Admin?secret={secret}&issuer=SpudGuard&algorithm=SHA1&digits=6&period=30"))
}

/// Make a new six-digit-code secret, put it in `file`, and say it once, for the terminal of the
/// person who sets it up: its Base32, its address and, with `qr`, that address as a code.
pub fn init_totp(file: Option<&Path>, force: bool, qr: bool, colour: bool) -> Result<Zeroizing<String>> {
    let file = file.ok_or(ConsoleError::new(400, "admin_totp_file_not_set"))?;
    let mut secret = Zeroizing::new([0u8; TOTP_SECRET_BYTES]);
    getrandom::getrandom(secret.as_mut_slice()).map_err(|_| ConsoleError::operator_unavailable())?;
    put_file(file, secret.as_slice(), force)?;
    let text = base32(secret.as_slice());
    let uri = otpauth(&text);
    let code = if qr { crate::qr::terminal(&uri, colour) } else { None }.map(Zeroizing::new);
    let code = code.as_ref().map_or("", |c| c.as_str());
    Ok(Zeroizing::new(format!(
        "{code}Add this to your authenticator app. It is shown once; keep it private.\n\nSecret:  {}\nAddress: {}\n",
        text.as_str(),
        uri.as_str()
    )))
}

/// Where [`init_key`] takes the new admin key from.
pub enum KeySource<'a> {
    /// Make one.
    Generate,
    /// The first line of this, typed or piped.
    Read(&'a mut dyn std::io::BufRead),
}

/// The file a new admin key's hash goes to: one must be named, and nothing may be there unless
/// `force` says to replace it.
fn may_put_key(file: Option<&Path>, force: bool) -> Result<&Path> {
    let file = file.ok_or(ConsoleError::new(400, "admin_key_file_not_set"))?;
    if std::fs::symlink_metadata(file).is_ok() && !force {
        return Err(ConsoleError::new(409, "admin_file_exists"));
    }
    Ok(file)
}

/// Make or read a new admin key and put its hash in `file`. What to say: a made key, once.
pub fn init_key(file: Option<&Path>, force: bool, source: KeySource<'_>) -> Result<Zeroizing<String>> {
    use std::io::{BufRead as _, Read as _};
    let file = may_put_key(file, force)?;
    let invalid = || ConsoleError::new(400, "invalid_admin_key");
    let (key, said) = match source {
        KeySource::Generate => {
            let key = generated_key()?;
            let said = Zeroizing::new(format!("Your admin key is below. It is shown once; keep it in a password manager.\n\n{}\n", key.as_str()));
            (key, said)
        }
        KeySource::Read(from) => {
            // Room for the longest line at once, so that no shorter copy of it is left behind.
            let mut line = Zeroizing::new(String::with_capacity(MAX_KEY_BYTES + 3));
            from.take(MAX_KEY_BYTES as u64 + 2).read_line(&mut line).map_err(|_| invalid())?;
            let key = Zeroizing::new(line.trim_end_matches(['\r', '\n']).to_owned());
            (key, Zeroizing::new("The admin key is set.\n".to_owned()))
        }
    };
    if !admin_key_ok(&key) {
        return Err(invalid());
    }
    put_file(file, hash_key(&key, KEY_ROUNDS)?.as_bytes(), force)?;
    Ok(said)
}

/// [`init_key`], read from the standard input. Typed at a terminal, it is asked for and not shown.
pub fn init_key_typed(file: Option<&Path>, force: bool) -> Result<Zeroizing<String>> {
    use std::io::Write as _;
    // Before anything is asked for: a key is never typed for a file that is not named, or that is
    // there already and is not to be replaced.
    may_put_key(file, force)?;
    let stdin = std::io::stdin();
    let quiet = QuietTerminal::of(stdin.as_fd())?;
    if let Some(quiet) = &quiet {
        let _ = write!(std::io::stderr(), "Type the admin key, then Enter. It is not shown: ");
        quiet.wait()?;
    }
    init_key(file, force, KeySource::Read(&mut stdin.lock()))
}

/// A terminal that does not show what is typed, until this is dropped. A signal that would end
/// the program waits until then too, so that it never leaves the terminal so.
struct QuietTerminal<'a> {
    terminal: BorrowedFd<'a>,
    was: nix::sys::termios::Termios,
    mask: nix::sys::signal::SigSet,
    stopped: nix::sys::signalfd::SignalFd,
}

impl<'a> QuietTerminal<'a> {
    /// `None` when it is no terminal.
    fn of(terminal: BorrowedFd<'a>) -> Result<Option<Self>> {
        use nix::sys::signal::{SigSet, SigmaskHow, Signal};
        use nix::sys::signalfd::{SfdFlags, SignalFd};
        use nix::sys::termios::{LocalFlags, SetArg, tcgetattr, tcsetattr};
        if !std::io::IsTerminal::is_terminal(&terminal) {
            return Ok(None);
        }
        let failed = |_| ConsoleError::new(503, "terminal_unavailable");
        let was = tcgetattr(terminal).map_err(failed)?;
        let mut stops = SigSet::empty();
        for signal in [Signal::SIGHUP, Signal::SIGINT, Signal::SIGQUIT, Signal::SIGTERM] {
            stops.add(signal);
        }
        let stopped = SignalFd::with_flags(&stops, SfdFlags::SFD_CLOEXEC).map_err(failed)?;
        let mask = stops.thread_swap_mask(SigmaskHow::SIG_BLOCK).map_err(failed)?;
        let quiet = QuietTerminal { terminal, was, mask, stopped };
        let mut silent = quiet.was.clone();
        silent.local_flags.remove(LocalFlags::ECHO);
        // The end of the line alone is shown.
        silent.local_flags.insert(LocalFlags::ECHONL);
        tcsetattr(terminal, SetArg::TCSAFLUSH, &silent).map_err(failed)?;
        Ok(Some(quiet))
    }

    /// Wait until a line is typed; an error when a signal comes first.
    fn wait(&self) -> Result<()> {
        use nix::poll::{PollFd, PollFlags, PollTimeout, poll};
        loop {
            let mut fds = [PollFd::new(self.terminal, PollFlags::POLLIN), PollFd::new(self.stopped.as_fd(), PollFlags::POLLIN)];
            match poll(&mut fds, PollTimeout::NONE) {
                Ok(_) => {}
                Err(nix::errno::Errno::EINTR) => continue,
                Err(_) => return Err(ConsoleError::new(503, "terminal_unavailable")),
            }
            let [typed, stopped] = &fds;
            if stopped.any().unwrap_or(true) {
                return Err(ConsoleError::new(400, "interrupted"));
            }
            if typed.any().unwrap_or(true) {
                return Ok(());
            }
        }
    }
}

impl Drop for QuietTerminal<'_> {
    fn drop(&mut self) {
        let _ = nix::sys::termios::tcsetattr(self.terminal, nix::sys::termios::SetArg::TCSAFLUSH, &self.was);
        let _ = self.mask.thread_set_mask();
    }
}

/// Keep `key`'s hash in `file` with the fewest rounds one may have, for the tests that use it many
/// times.
#[cfg(test)]
pub(crate) fn keep_test_key(file: &Path, key: &str) -> Result<()> {
    put_file(file, hash_key(key, MIN_KEY_ROUNDS)?.as_bytes(), true)
}

/// 32 random characters that are hard to mistake for each other.
fn generated_key() -> Result<Zeroizing<String>> {
    const LETTERS: &[u8; 32] = b"abcdefghijkmnpqrstuvwxyz23456789";
    let mut raw = Zeroizing::new([0u8; 32]);
    getrandom::getrandom(raw.as_mut_slice()).map_err(|_| ConsoleError::operator_unavailable())?;
    Ok(Zeroizing::new(raw.iter().filter_map(|b| LETTERS.get(usize::from(b & 31))).map(|b| char::from(*b)).collect()))
}

// --------------------------------------------------------------------------- testing a model

/// A model to try before it is switched to.
pub struct ModelTest {
    /// Its address.
    pub endpoint: String,
    /// Its name.
    pub model: String,
    /// Its key, if it needs one.
    pub key: Option<Zeroizing<String>>,
    /// Plain HTTP to a private address is allowed.
    pub plain_http: bool,
    /// An address outside is allowed.
    pub allow_external: bool,
}

/// What a test found.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ModelTestResult {
    /// It answered.
    pub ok: bool,
    /// How long that took.
    pub latency_ms: u64,
    /// The model it says answered.
    pub served_model: Option<String>,
    /// Why not, when it did not.
    pub error_code: Option<String>,
}

/// The shortest time from one test to the next, in seconds.
const TEST_SPACING: f64 = 5.0;
/// The time the tests are counted over, in seconds, and the most in it.
const TEST_WINDOW: f64 = 60.0;
const TESTS_IN_WINDOW: usize = 10;

/// A budget on the tests of models, of all sessions together: one every five seconds, ten a
/// minute. Kept in memory, at most ten times.
#[derive(Debug, Default)]
pub struct TestLimit(Mutex<VecDeque<f64>>);

impl TestLimit {
    /// Take one test at `now`, or say how many seconds until there may be one.
    pub fn take(&self, now: f64) -> std::result::Result<(), u64> {
        let Ok(mut taken) = self.0.lock() else { return Err(TEST_WINDOW as u64) };
        if !now.is_finite() {
            return Err(TEST_WINDOW as u64);
        }
        // After a clock set back, one that is still to come counts as one just now.
        taken.iter_mut().for_each(|at| *at = at.min(now));
        taken.retain(|at| now - at < TEST_WINDOW);
        let spacing = taken.back().map_or(0.0, |at| TEST_SPACING - (now - at));
        let window = taken.front().filter(|_| taken.len() >= TESTS_IN_WINDOW).map_or(0.0, |at| TEST_WINDOW - (now - at));
        let wait = spacing.max(window);
        if wait > 0.0 {
            return Err(wait.ceil() as u64);
        }
        taken.push_back(now);
        Ok(())
    }
}

/// Tries a model. Supplied by the program that serves the pages: this crate calls no model.
pub type ModelTester = std::sync::Arc<dyn Fn(&ModelTest) -> ModelTestResult + Send + Sync>;

/// Admin settings as the router takes them.
#[derive(Clone)]
pub struct AdminDesk {
    /// What is set up.
    pub settings: AdminSettings,
    /// The connection test, if there is one.
    pub tester: Option<ModelTester>,
}

#[cfg(test)]
#[path = "admin_tests.rs"]
mod tests;
