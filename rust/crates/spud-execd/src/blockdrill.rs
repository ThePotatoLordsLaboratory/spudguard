//! Drill-only signing for the Stage A3 `BlockAddress` applier ([`crate::blockapply`]) on one
//! disposable test machine.
//!
//! **Why it exists.** The applier admits a block only with a standing authorisation
//! ([`spud_response::auto::standing`]) signed by a key its machine pins. The drills on the
//! disposable test machine need such requests before the manager's own decision path can sign
//! any. This module is the attended, coordinator-side half: it holds a **drill-only** Ed25519
//! key and signs exactly one request line per need, for one machine and a handful of fixed
//! addresses named in a drill profile, inside the profile's time window. It never signs for
//! anything else, and it is the same request line the manager's path will produce
//! ([`crate::blockapply::block_line`]), so the applier cannot tell the two apart except by key.
//!
//! **What bounds it** (each checked before anything is signed, each with a stable code):
//! - **The key is drill-only.** A drill key file starts with its own schema word
//!   ([`KEY_SCHEMA`]); nothing else loads, so the production automation key (or any other key
//!   file) cannot be used by mistake. Only the disposable machine pins the public half.
//! - **The profile** ([`DrillProfile`]): one machine name (the applier's `block-machine`), one
//!   key id, a window of at most [`MAX_PROFILE_WINDOW_SECONDS`], at most
//!   [`MAX_SIGNATURES_LIMIT`] signatures, and three fixed addresses: the drill source and the
//!   second source must pass the applier's compiled refusals ([`crate::blockapply::compiled_refusal`])
//!   and, when the site's never-file is given, every never-list; the refused source must be
//!   refused by the compiled list. Nothing in a need can widen any of them.
//! - **Each step names its address** ([`Step`]): `s1`, `c2` and `s4` sign only the drill source;
//!   `c1` only the second source; `s2` only the refused source, whose request exists to prove
//!   the applier refuses it. The manager's path ([`DrillProfile::permit_pipeline`]) may sign only
//!   the drill source.
//! - **Short and single-use.** A request is valid for at most [`MAX_TTL_SECONDS`] (the standing
//!   window), carries a fresh random single-use id the applier burns, and lasts 60 to 900
//!   seconds on the firewall.
//!
//! **Not here:** any transport, any state of its own (the attended tool keeps the ledger of
//! needs it answered), any clock other than the caller's, any way to sign a guest lease.

use crate::blockapply::{self, Request};
use base64::Engine as _;
use ed25519_dalek::{SigningKey, VerifyingKey};
use spud_proto::types::{CaseId, ManifestId};
use spud_proto::{Rejected, Sha256Hex};
use spud_response::auto::ActionClass;
use spud_response::auto::address::{self, SiteAddresses};
use spud_response::auto::standing::{self, StandingAction, StandingKeyring, StandingManifest};
use nix::libc::{O_CLOEXEC, O_NOFOLLOW, O_NONBLOCK};
use std::io::{Read as _, Write as _};
use std::net::Ipv4Addr;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::Path;
use zeroize::Zeroizing;

/// Schema word of a drill profile file.
pub const PROFILE_SCHEMA: &str = "spudguard.block-drill-profile.v1";
/// Schema word of a drill-only private key file.
pub const KEY_SCHEMA: &str = "spudguard.drill-signing-key.v1";
/// Longest profile window (`not_after - not_before`).
pub const MAX_PROFILE_WINDOW_SECONDS: i64 = 86_400;
/// Most signatures one profile allows (20 drills of five steps, with room for reruns).
pub const MAX_SIGNATURES_LIMIT: u32 = 150;
/// Longest validity of one request: the standing window.
pub const MAX_TTL_SECONDS: i64 = standing::MAX_WINDOW_SECS;
/// Shortest validity of one request (the need is answered over a slow route).
pub const MIN_TTL_SECONDS: i64 = 30;
/// Shortest block a request may ask for (the class's compiled minimum).
pub const MIN_BLOCK_SECONDS: u32 = 60;
/// Longest block a request may ask for (the applier's set timeout).
pub const MAX_BLOCK_SECONDS: u32 = blockapply::SET_TIMEOUT_SECONDS;
/// Largest profile or key file read.
pub const MAX_FILE_BYTES: usize = 4096;

/// One step of a drill that needs a signed block (the harness's need-file `step`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Step {
    /// Criterion 1: the corroborated storm's block of the drill source.
    S1,
    /// Cap check: a second block (the second source) while the first is in force.
    C1,
    /// Cap check: a second block of the drill source the same UTC day.
    C2,
    /// Criterion 4: a fresh block of the drill source, then an early unblock.
    S4,
    /// Criterion 2: a request for the refused source, to prove the applier refuses it.
    S2,
}

impl Step {
    /// Every step, in the order a drill asks for them.
    pub const ALL: [Step; 5] = [Step::S1, Step::C1, Step::C2, Step::S4, Step::S2];

    /// Its code.
    pub fn code(self) -> &'static str {
        match self {
            Step::S1 => "s1",
            Step::C1 => "c1",
            Step::C2 => "c2",
            Step::S4 => "s4",
            Step::S2 => "s2",
        }
    }

    /// Parse a code.
    pub fn parse(s: &str) -> Result<Step, Rejected> {
        Step::ALL.into_iter().find(|st| st.code() == s).ok_or(Rejected::new("drill_step_unknown"))
    }

    /// The applier's result the harness expects for this step's request. For `s2` it is any
    /// refusal, named by the compiled refusal of the refused source.
    pub fn expected(self) -> &'static str {
        match self {
            Step::S1 | Step::S4 => "applied",
            Step::C1 => "block_already_active",
            Step::C2 => "block_daily_limit",
            Step::S2 => "refused",
        }
    }
}

/// The drill profile: everything a drill signature may name. Read from a small file, never from
/// a need.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DrillProfile {
    /// The applier's own machine name (`/etc/spudguard/block-machine` on the disposable machine).
    pub machine: String,
    /// The drill key's id (the one the disposable machine pins).
    pub key_id: String,
    /// Start of the window (UTC seconds, inclusive).
    pub not_before: i64,
    /// End of the window (UTC seconds, exclusive).
    pub not_after: i64,
    /// The storm's source: not refused.
    pub drill_source: Ipv4Addr,
    /// The one-at-a-time check's source: not refused, not the drill source.
    pub second_source: Ipv4Addr,
    /// The refused storm's source: refused by the applier's compiled list.
    pub refused_source: Ipv4Addr,
    /// Most signatures in the window. The attended tool counts them in its ledger and passes
    /// the count to every signature ([`SignRequest::used`]); the gate refuses once it is reached.
    pub max_signatures: u32,
}

fn token(s: &str, max: usize, code: &'static str) -> Result<String, Rejected> {
    spud_proto::types::text::token(s, max).map(|_| s.to_owned()).map_err(|_| Rejected::new(code))
}

fn canonical_i64(s: &str) -> Option<i64> {
    let v: i64 = s.parse().ok()?;
    (v.to_string() == s && v > 0).then_some(v)
}

impl DrillProfile {
    /// Strict parse: the schema line first, then exactly one line for each field
    /// (`<name> <value>`, single spaces), blank lines and `#` comments allowed, nothing else.
    /// Codes: `drill_profile_invalid`, `drill_profile_window`, `drill_profile_source_refused`,
    /// `drill_profile_refused_source_not_refused`, `drill_profile_sources_repeated`,
    /// `drill_profile_max_signatures`.
    pub fn parse(text: &str) -> Result<Self, Rejected> {
        let bad = || Rejected::new("drill_profile_invalid");
        if text.len() > MAX_FILE_BYTES {
            return Err(bad());
        }
        let mut lines = text.lines().map(str::trim_end).filter(|l| !l.is_empty() && !l.starts_with('#'));
        if lines.next() != Some(PROFILE_SCHEMA) {
            return Err(bad());
        }
        let mut fields: std::collections::BTreeMap<&str, &str> = std::collections::BTreeMap::new();
        for line in lines {
            let mut parts = line.split(' ');
            let (Some(name), Some(value), None) = (parts.next(), parts.next(), parts.next()) else {
                return Err(bad());
            };
            if fields.insert(name, value).is_some() {
                return Err(bad());
            }
        }
        const NAMES: [&str; 8] = [
            "machine",
            "key_id",
            "not_before",
            "not_after",
            "drill_source",
            "second_source",
            "refused_source",
            "max_signatures",
        ];
        if fields.len() != NAMES.len() || NAMES.iter().any(|n| !fields.contains_key(n)) {
            return Err(bad());
        }
        let get = |n: &str| fields.get(n).copied().ok_or_else(bad);
        let ip = |n: &str| get(n).and_then(|v| address::parse_strict(v).ok_or_else(bad));
        let max_signatures: u32 = get("max_signatures")?.parse().map_err(|_| bad())?;
        let p = DrillProfile {
            machine: token(get("machine")?, 128, "drill_profile_invalid")?,
            key_id: token(get("key_id")?, 64, "drill_profile_invalid")?,
            not_before: canonical_i64(get("not_before")?).ok_or_else(bad)?,
            not_after: canonical_i64(get("not_after")?).ok_or_else(bad)?,
            drill_source: ip("drill_source")?,
            second_source: ip("second_source")?,
            refused_source: ip("refused_source")?,
            max_signatures,
        };
        if max_signatures.to_string() != get("max_signatures")? {
            return Err(bad());
        }
        p.check()?;
        Ok(p)
    }

    fn check(&self) -> Result<(), Rejected> {
        let span = self.not_after.saturating_sub(self.not_before);
        if span <= 0 || span > MAX_PROFILE_WINDOW_SECONDS {
            return Err(Rejected::new("drill_profile_window"));
        }
        if self.max_signatures == 0 || self.max_signatures > MAX_SIGNATURES_LIMIT {
            return Err(Rejected::new("drill_profile_max_signatures"));
        }
        if blockapply::compiled_refusal(self.drill_source).is_some()
            || blockapply::compiled_refusal(self.second_source).is_some()
        {
            return Err(Rejected::new("drill_profile_source_refused"));
        }
        if blockapply::compiled_refusal(self.refused_source).is_none() {
            return Err(Rejected::new("drill_profile_refused_source_not_refused"));
        }
        if !refused_source_suitable(self.refused_source) {
            return Err(Rejected::new("drill_profile_refused_source_unsuitable"));
        }
        if self.drill_source == self.second_source
            || self.drill_source == self.refused_source
            || self.second_source == self.refused_source
        {
            return Err(Rejected::new("drill_profile_sources_repeated"));
        }
        Ok(())
    }

    /// The two signable sources must pass every list of the site's never-file (the same file
    /// the disposable machine is given), and the refused source must be on none of them: the
    /// harness routes it into its own namespace for the length of a step, which would hide a
    /// real site address from the machine. Codes: the list's own refusal code, or
    /// `drill_profile_refused_source_on_site_list`.
    pub fn check_site(&self, never: &SiteAddresses) -> Result<(), Rejected> {
        for a in [self.drill_source, self.second_source] {
            address::check(a, never).map_err(|r| Rejected::new(r.code()))?;
        }
        let r = self.refused_source;
        let addrs = [
            &never.gateways,
            &never.name_servers,
            &never.time_sources,
            &never.notification_route,
            &never.approved_machines,
            &never.owner_sessions,
        ];
        let nets = [&never.management, &never.site_networks];
        let listed = addrs.iter().any(|l| l.as_ref().is_none_or(|v| v.contains(&r)))
            || nets.iter().any(|l| l.as_ref().is_none_or(|v| v.iter().any(|n| n.contains(&r))));
        if listed {
            return Err(Rejected::new("drill_profile_refused_source_on_site_list"));
        }
        Ok(())
    }

    fn in_window(&self, now: i64) -> Result<(), Rejected> {
        if now < self.not_before || now >= self.not_after {
            return Err(Rejected::new("drill_profile_outside_window"));
        }
        Ok(())
    }

    fn budget_left(&self, used: u32) -> Result<(), Rejected> {
        if used >= self.max_signatures {
            return Err(Rejected::new("drill_profile_signatures_used"));
        }
        Ok(())
    }

    fn seconds_ok(seconds: u32) -> Result<(), Rejected> {
        if !(MIN_BLOCK_SECONDS..=MAX_BLOCK_SECONDS).contains(&seconds) {
            return Err(Rejected::new("drill_seconds_out_of_range"));
        }
        Ok(())
    }

    /// The one address a step may name.
    pub fn step_address(&self, step: Step) -> Ipv4Addr {
        match step {
            Step::S1 | Step::C2 | Step::S4 => self.drill_source,
            Step::C1 => self.second_source,
            Step::S2 => self.refused_source,
        }
    }

    /// May the attended signer sign this step's block now, with `used` signatures of this
    /// profile already made? The address must be the one the step names. Codes:
    /// `drill_profile_outside_window`, `drill_profile_signatures_used`,
    /// `drill_seconds_out_of_range`, `drill_address_not_for_step`.
    pub fn permit(&self, step: Step, address: Ipv4Addr, seconds: u32, now: i64, used: u32) -> Result<(), Rejected> {
        self.in_window(now)?;
        self.budget_left(used)?;
        Self::seconds_ok(seconds)?;
        if address != self.step_address(step) {
            return Err(Rejected::new("drill_address_not_for_step"));
        }
        Ok(())
    }

    /// May the manager's decision path (pipeline mode) have a drill block signed now? Only this
    /// profile's machine and only the drill source: a decision for any other machine or address
    /// is never turned into a drill request. Codes: as [`Self::permit`], plus
    /// `drill_wrong_machine` and `drill_address_not_for_pipeline`.
    pub fn permit_pipeline(
        &self,
        machine: &str,
        address: Ipv4Addr,
        seconds: u32,
        now: i64,
        used: u32,
    ) -> Result<(), Rejected> {
        if machine != self.machine {
            return Err(Rejected::new("drill_wrong_machine"));
        }
        self.in_window(now)?;
        self.budget_left(used)?;
        Self::seconds_ok(seconds)?;
        if address != self.drill_source {
            return Err(Rejected::new("drill_address_not_for_pipeline"));
        }
        Ok(())
    }
}

/// A refused source the harness can use: refused by the applier as private, shared or
/// documentation space, and never loopback, link-local (the harness's own link address is
/// link-local), multicast, broadcast or another reserved block.
fn refused_source_suitable(a: Ipv4Addr) -> bool {
    let o = a.octets();
    let shared = o[0] == 100 && (o[1] & 0xc0) == 64;
    let documentation = matches!((o[0], o[1], o[2]), (192, 0, 2) | (198, 51, 100) | (203, 0, 113));
    a.is_private() || shared || documentation
}

/// A drill-only signing key.
pub struct DrillKey {
    key_id: String,
    key: SigningKey,
}

impl DrillKey {
    /// From a seed (tests, and [`Self::parse_private`]).
    pub fn from_seed(key_id: &str, seed: &[u8; 32]) -> Result<Self, Rejected> {
        Ok(DrillKey { key_id: token(key_id, 64, "invalid_key_id")?, key: SigningKey::from_bytes(seed) })
    }

    /// A new key from the system's random source.
    pub fn generate(key_id: &str) -> Result<Self, Rejected> {
        use std::io::Read as _;
        let mut seed = Zeroizing::new([0u8; 32]);
        std::fs::File::open("/dev/urandom")
            .and_then(|mut f| f.read_exact(seed.as_mut()))
            .map_err(|_| Rejected::new("random_unavailable"))?;
        if seed.iter().all(|b| *b == 0) {
            return Err(Rejected::new("random_unavailable"));
        }
        Self::from_seed(key_id, &seed)
    }

    /// Its id.
    pub fn key_id(&self) -> &str {
        &self.key_id
    }

    /// The public half.
    pub fn verifying_key(&self) -> VerifyingKey {
        self.key.verifying_key()
    }

    /// The private file's text: `spudguard.drill-signing-key.v1 <key_id> <base64 seed>` and one
    /// newline.
    pub fn encode_private(&self) -> Zeroizing<String> {
        let seed = Zeroizing::new(base64::engine::general_purpose::STANDARD.encode(self.key.to_bytes()));
        Zeroizing::new(format!("{KEY_SCHEMA} {} {}\n", self.key_id, seed.as_str()))
    }

    /// Parse a private file's text. Anything but exactly the encoded form is refused, so no
    /// other kind of key file (the production automation key included) can be loaded.
    /// Code: `drill_key_invalid`.
    pub fn parse_private(text: &str) -> Result<Self, Rejected> {
        let bad = || Rejected::new("drill_key_invalid");
        let line = text.strip_suffix('\n').ok_or_else(bad)?;
        let mut parts = line.split(' ');
        let (Some(schema), Some(id), Some(b64), None) = (parts.next(), parts.next(), parts.next(), parts.next()) else {
            return Err(bad());
        };
        if schema != KEY_SCHEMA {
            return Err(bad());
        }
        let raw = Zeroizing::new(base64::engine::general_purpose::STANDARD.decode(b64.as_bytes()).map_err(|_| bad())?);
        let seed: Zeroizing<[u8; 32]> = Zeroizing::new(raw.as_slice().try_into().map_err(|_| bad())?);
        let key = Self::from_seed(id, &seed).map_err(|_| bad())?;
        if key.encode_private().as_str() != text {
            return Err(bad());
        }
        Ok(key)
    }

    /// The line the disposable machine pins (`/etc/spudguard/standing_signers`):
    /// `<key_id> <base64 public key>` and one newline.
    pub fn public_line(&self) -> String {
        public_line(&self.key_id, &self.verifying_key())
    }
}

/// `<key_id> <base64 public key>\n`, the pinned keys file's format.
pub fn public_line(key_id: &str, key: &VerifyingKey) -> String {
    format!("{key_id} {}\n", base64::engine::general_purpose::STANDARD.encode(key.to_bytes()))
}

/// SHA-256 of a public key, hex (the identity printed in receipts).
pub fn key_identity(key: &VerifyingKey) -> String {
    hex::encode(spud_response::approval::ed25519_identity(key))
}

/// What one signature is for.
#[derive(Clone, Debug)]
pub struct SignRequest<'a> {
    /// The drill step.
    pub step: Step,
    /// The address.
    pub address: Ipv4Addr,
    /// The block's kernel timeout.
    pub seconds: u32,
    /// The case (the manager's when known, else a fresh drill case).
    pub case_id: CaseId,
    /// The request id (`drill-<NN>-<step>`).
    pub request_id: &'a str,
    /// Digest of the evidence the signer acted on (the need and the corroboration).
    pub evidence_digest: Sha256Hex,
    /// Digest of the signer's ledger row.
    pub record_digest: Sha256Hex,
    /// Now (the caller's clock).
    pub now: i64,
    /// Validity, [`MIN_TTL_SECONDS`] to [`MAX_TTL_SECONDS`].
    pub ttl: i64,
    /// Signatures of this profile already made (the attended tool's ledger count, every
    /// signature it made counted, delivered or not); must be below the profile's
    /// `max_signatures`.
    pub used: u32,
}

/// One signed request line and what it says.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Signed {
    /// The exact request line (one line, one newline) for the applier's spool.
    pub line: String,
    /// What the line says, as [`check_line`] reads it back.
    pub facts: LineFacts,
}

fn sign_manifest(profile: &DrillProfile, key: &DrillKey, req: &SignRequest<'_>) -> Result<String, Rejected> {
    if key.key_id != profile.key_id {
        return Err(Rejected::new("drill_key_not_the_profiles"));
    }
    if !(MIN_TTL_SECONDS..=MAX_TTL_SECONDS).contains(&req.ttl) {
        return Err(Rejected::new("drill_ttl_out_of_range"));
    }
    let m = StandingManifest {
        schema: standing::SCHEMA.into(),
        manifest_id: ManifestId::new_v4(),
        class: ActionClass::BlockAddress.code().into(),
        request_id: token(req.request_id, 128, "drill_request_id_invalid")?,
        case_id: req.case_id.clone(),
        evidence_digest: req.evidence_digest.clone(),
        record_digest: req.record_digest.clone(),
        action: StandingAction::BlockAddress {
            machine: profile.machine.clone(),
            address: req.address.to_string(),
            seconds: req.seconds,
        },
        signed_at: req.now,
        not_after: req.now.saturating_add(req.ttl),
    };
    let raw = m.canonical_bytes()?;
    // The manifest must read back exactly as it was built (strict canonical parse).
    if StandingManifest::parse(&raw)? != m {
        return Err(Rejected::new("standing_not_canonical"));
    }
    let envelope = m.sign(&key.key, &key.key_id)?;
    Ok(blockapply::block_line(&raw, &envelope))
}

/// Sign one drill step's block for the attended signer. The line is checked back with the
/// key's public half before it is returned, so a line that leaves here parses, verifies and
/// names exactly what was asked.
pub fn sign_step(profile: &DrillProfile, key: &DrillKey, req: &SignRequest<'_>) -> Result<Signed, Rejected> {
    profile.permit(req.step, req.address, req.seconds, req.now, req.used)?;
    finish(profile, key, req, Some(req.step))
}

/// Sign the manager path's block (pipeline mode): only [`DrillProfile::permit_pipeline`].
pub fn sign_pipeline(
    profile: &DrillProfile,
    key: &DrillKey,
    machine: &str,
    req: &SignRequest<'_>,
) -> Result<Signed, Rejected> {
    profile.permit_pipeline(machine, req.address, req.seconds, req.now, req.used)?;
    finish(profile, key, req, None)
}

fn finish(profile: &DrillProfile, key: &DrillKey, req: &SignRequest<'_>, step: Option<Step>) -> Result<Signed, Rejected> {
    let line = sign_manifest(profile, key, req)?;
    let mut ring = StandingKeyring::new();
    ring.pin(&key.key_id, key.verifying_key(), &[])?;
    let facts = check_line(line.as_bytes(), &ring, profile, req.now)?;
    if facts.address != req.address || facts.seconds != req.seconds || step.is_some_and(|s| !facts.steps.contains(&s)) {
        return Err(Rejected::new("drill_line_readback"));
    }
    Ok(Signed { line, facts })
}

/// What a checked request line says.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LineFacts {
    /// The single-use id.
    pub manifest_id: ManifestId,
    /// The authorisation's digest (the applier's `auth=`).
    pub digest: Sha256Hex,
    /// The key that signed.
    pub key_id: String,
    /// The machine named.
    pub machine: String,
    /// The address named.
    pub address: Ipv4Addr,
    /// The block's kernel timeout.
    pub seconds: u32,
    /// Signed at.
    pub signed_at: i64,
    /// End of validity.
    pub not_after: i64,
    /// The steps of this profile the address belongs to.
    pub steps: Vec<Step>,
}

/// Check a request line as the applier will read it, plus the profile: the applier's own
/// strict parse ([`blockapply::parse_request`]), the strict canonical manifest parse, the
/// signature against the pinned ring, the class, this profile's machine, the profile's window
/// (`[not_before, not_after)`) holding both `now` and the line's `signed_at`, a fresh validity
/// window, the block length and an address this profile names. It does not burn the single-use
/// id or check the never-lists; the applier does both. Codes: the parse and verify codes, and
/// `drill_line_not_a_block`, `drill_wrong_machine`, `drill_profile_outside_window`,
/// `drill_line_expired_or_early`, `drill_seconds_out_of_range`, `drill_address_not_in_profile`.
pub fn check_line(line: &[u8], ring: &StandingKeyring, profile: &DrillProfile, now: i64) -> Result<LineFacts, Rejected> {
    let Request::Block { manifest, envelope } = blockapply::parse_request(line)? else {
        return Err(Rejected::new("drill_line_not_a_block"));
    };
    let m = StandingManifest::parse(&manifest)?;
    let digest = spud_proto::digest::sha256_hex(&manifest);
    let signer = ring.verify(&digest, &envelope)?;
    if signer.key_id != profile.key_id {
        return Err(Rejected::new("drill_key_not_the_profiles"));
    }
    if m.class != ActionClass::BlockAddress.code() {
        return Err(Rejected::new("standing_action_class_mismatch"));
    }
    let StandingAction::BlockAddress { machine, address: text, seconds } = &m.action else {
        return Err(Rejected::new("drill_line_not_a_block"));
    };
    if *machine != profile.machine {
        return Err(Rejected::new("drill_wrong_machine"));
    }
    // A line is the profile's only inside the profile's window: checked now, and signed in it.
    profile.in_window(now)?;
    profile.in_window(m.signed_at)?;
    if m.signed_at.saturating_sub(now) > standing::MAX_FUTURE_SKEW_SECS || now >= m.not_after {
        return Err(Rejected::new("drill_line_expired_or_early"));
    }
    DrillProfile::seconds_ok(*seconds)?;
    let addr = address::parse_strict(text).ok_or(Rejected::new("standing_address_invalid"))?;
    let steps: Vec<Step> = Step::ALL.into_iter().filter(|s| profile.step_address(*s) == addr).collect();
    if steps.is_empty() {
        return Err(Rejected::new("drill_address_not_in_profile"));
    }
    Ok(LineFacts {
        manifest_id: m.manifest_id,
        digest,
        key_id: signer.key_id,
        machine: machine.clone(),
        address: addr,
        seconds: *seconds,
        signed_at: m.signed_at,
        not_after: m.not_after,
        steps,
    })
}

// ---- Files (the attended tool's own, on the coordinator's machine) ----

/// How strict [`read_owned_file`] is about the mode.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FileMode {
    /// Exactly `0600` (a private key).
    Private,
    /// Not group- or world-writable (a profile, a public key, a request line).
    NotWritableByOthers,
}

/// Read a small file owned by `uid`: opened without following a symlink, checked on the open
/// file (regular, one link, owner, mode), at most [`MAX_FILE_BYTES`] (or `max`).
/// Codes: `file_unreadable`, `file_custody`, `file_too_large`.
pub fn read_owned_file(path: &Path, uid: u32, mode: FileMode, max: usize) -> Result<Vec<u8>, Rejected> {
    let f = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK)
        .open(path)
        .map_err(|_| Rejected::new("file_unreadable"))?;
    let m = f.metadata().map_err(|_| Rejected::new("file_unreadable"))?;
    let bits = m.mode() & 0o7777;
    let mode_ok = match mode {
        FileMode::Private => bits == 0o600,
        FileMode::NotWritableByOthers => bits & 0o7022 == 0,
    };
    if !m.file_type().is_file() || m.nlink() != 1 || m.uid() != uid || !mode_ok {
        return Err(Rejected::new("file_custody"));
    }
    // Sized up front so the buffer never grows: no partial copy of a key file is left behind in
    // freed memory by a reallocation (the caller zeroizes the one buffer it gets).
    let mut out = Vec::with_capacity(max.saturating_add(1).min(1 << 20));
    f.take(u64::try_from(max).unwrap_or(u64::MAX).saturating_add(1))
        .read_to_end(&mut out)
        .map_err(|_| Rejected::new("file_unreadable"))?;
    if out.len() > max {
        return Err(Rejected::new("file_too_large"));
    }
    Ok(out)
}

/// Create a new file (never replacing one) in a directory owned by `uid` with mode exactly
/// `0700`, written and synced with `mode`. Codes: `dir_custody`, `file_exists_or_unwritable`,
/// `file_write_failed`.
pub fn write_new_file(path: &Path, data: &[u8], uid: u32, mode: u32) -> Result<(), Rejected> {
    let dir = path.parent().filter(|d| !d.as_os_str().is_empty()).unwrap_or(Path::new("."));
    let dm = std::fs::symlink_metadata(dir).map_err(|_| Rejected::new("dir_custody"))?;
    if !dm.file_type().is_dir() || dm.uid() != uid || dm.mode() & 0o7777 != 0o700 {
        return Err(Rejected::new("dir_custody"));
    }
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(mode)
        .custom_flags(O_NOFOLLOW | O_CLOEXEC)
        .open(path)
        .map_err(|_| Rejected::new("file_exists_or_unwritable"))?;
    let done = f.write_all(data).and_then(|()| f.sync_all());
    drop(f);
    if done.is_err() {
        let _ = std::fs::remove_file(path);
        return Err(Rejected::new("file_write_failed"));
    }
    std::fs::File::open(dir).and_then(|d| d.sync_all()).map_err(|_| Rejected::new("file_write_failed"))
}

#[cfg(test)]
#[path = "blockdrill_tests.rs"]
mod tests;
