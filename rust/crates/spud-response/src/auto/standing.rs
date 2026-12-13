//! The standing authorisation: how an automatic action reaches an executor without the
//! owner's signature.
//!
//! It is a separate kind of signed request, built from the same parts as the owner's
//! manifests (canonical JSON, a digest over the exact bytes, a single-use id, a 90-second
//! validity window) but different in every place that matters:
//!
//! - **Its own key.** It is signed by an Ed25519 key that belongs to the manager's automation
//!   alone ([`StandingKeyring`]). That key is pinned in its own file on the executor, may not
//!   be the same as any owner key, and signs in its own namespace ([`NAMESPACE`]), so a
//!   signature made for it can never be taken for an owner's approval of a manifest, and an
//!   owner manifest signature can never be taken for one of these.
//! - **Only the compiled classes.** The executor accepts it only for
//!   [`ActionClass::STANDING`] (block one address, restrict one guest, isolate one guest), and
//!   only within those classes' compiled limits: the address must pass the compiled refusal
//!   list, the block may last at most fifteen minutes, a lease at most thirty. The request has
//!   no way to say hold, sever, release, renew, remediate, freeze or unfreeze.
//! - **Every existing check still applies.** For a guest lease the executor runs its normal
//!   admission ([`crate::admission::admit`]) on the lease manifest with this authorisation
//!   standing in for the signature, as the existing automatic key class (`KeyClass::Auto`): the
//!   registry, the protected list, the allowances, the live identity, the caps, the freeze, the
//!   guardian and the policy's own "automatic enabled" switch all apply unchanged, and the
//!   existing rule that the automatic key may only place restrict-level leases still holds.
//! - **One switch turns it all off.** The executor refuses every standing authorisation when
//!   its switch file does not say "on" ([`Switch`]); a missing or unreadable file means off.
//! - **Release is not here.** Release stays as it is today: never blocked, and for an address
//!   block, removing the entry early needs no signature at all.
//!
//! **What someone who steals the automation key can do**, compared with stealing the owner's
//! approval method:
//! - With the automation key (and a way to deliver requests, and the switch on): block outside
//!   addresses that pass every refusal list, for at most fifteen minutes each, at most one at a
//!   time and one a day on each machine that runs the block adapter; and place restrict-level
//!   leases of at most thirty minutes on unprotected guests the owner's signed registry already
//!   lists, inside every existing executor cap (one guest per node, two lab-wide, three
//!   incidents and four hours a day per guest). Every one ends by itself. The owner sees each in
//!   a message and can undo it with one tap. Turning the switch off stops all of it.
//! - It cannot: touch a protected machine or any address on the refusal lists; place a hold;
//!   sever; extend or renew; release anything (or stop a release); run a fix; change the
//!   registry, policy, protected list, keys or classes; replay a request; act outside a
//!   90-second window; or act at all while the switch is off.
//! - With the owner's approval method an attacker could do all of what the owner can: holds,
//!   severing, fixes, renewals, unfreezing with the second key. The automation key is therefore
//!   strictly weaker, and every effect it can cause is short, bounded and self-ending.

use super::address;
use super::decide::{LeaseLevel, LiveAction, Plan};
use super::ActionClass;
use crate::admission::NonceLedger;
use crate::approval::{KeyClass, SignatureVerifier, VerifiedSignature};
use base64::Engine as _;
use ed25519_dalek::{Signer, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use spud_proto::types::{
    ActionManifest, CaseId, LeaseMode, ManifestId, ManifestKind, QuarantineLevel, SignatureAlg, SignatureEnvelope,
};
use spud_proto::{Rejected, Sha256Hex};
use std::net::Ipv4Addr;

/// Signing namespace of standing authorisations. Distinct from every owner namespace.
pub const NAMESPACE: &str = "standing@spudguard";
/// Schema name.
pub const SCHEMA: &str = "spudguard.standing.v1";
/// Largest encoded request.
pub const MAX_STANDING_BYTES: usize = 4096;
/// Longest validity window (`not_after - signed_at`).
pub const MAX_WINDOW_SECS: i64 = 90;
/// How far ahead of the executor's clock a request may be stamped.
pub const MAX_FUTURE_SKEW_SECS: i64 = 30;
/// Most automation keys an executor pins (one in use, one being replaced).
pub const MAX_STANDING_KEYS: usize = 2;
/// Fixed path of the executor's switch file.
pub const SWITCH_PATH: &str = "/etc/spudguard/automation";
/// Fixed path of the executor's pinned automation keys.
pub const KEYS_PATH: &str = "/etc/spudguard/standing_signers";

/// The action a standing authorisation carries. Only these two shapes exist.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum StandingAction {
    /// Block one outside address at this machine's own firewall.
    BlockAddress {
        /// The machine (must be the executor's own).
        machine: String,
        /// Dotted-quad IPv4 address.
        address: String,
        /// Kernel timeout.
        seconds: u32,
    },
    /// Place one lease on one guest, as described by the bound lease manifest.
    GuestLease {
        /// The registry target.
        target_id: String,
        /// `restrict` or `isolate`.
        level: String,
        /// Lease seconds.
        seconds: u32,
        /// Digest of the lease manifest it authorises.
        manifest_digest: Sha256Hex,
    },
}

/// A standing authorisation.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StandingManifest {
    /// [`SCHEMA`].
    pub schema: String,
    /// Single-use id; burned by the executor on first use.
    pub manifest_id: ManifestId,
    /// The class's stable code.
    pub class: String,
    /// The manager's request id.
    pub request_id: String,
    /// The case.
    pub case_id: CaseId,
    /// The evidence the decision was made on.
    pub evidence_digest: Sha256Hex,
    /// Digest of the decision record (the ledger row's body).
    pub record_digest: Sha256Hex,
    /// The action.
    pub action: StandingAction,
    /// When it was built.
    pub signed_at: i64,
    /// End of validity.
    pub not_after: i64,
}

fn level_code(l: LeaseLevel) -> &'static str {
    match l {
        LeaseLevel::Restrict => "restrict",
        LeaseLevel::Isolate => "isolate",
    }
}

fn parse_level(s: &str) -> Result<LeaseLevel, Rejected> {
    match s {
        "restrict" => Ok(LeaseLevel::Restrict),
        "isolate" => Ok(LeaseLevel::Isolate),
        _ => Err(Rejected::new("standing_level_invalid")),
    }
}

/// The quarantine level a lease level is placed at.
pub fn quarantine_level(l: LeaseLevel) -> QuarantineLevel {
    match l {
        LeaseLevel::Restrict => QuarantineLevel::Q1,
        LeaseLevel::Isolate => QuarantineLevel::Q2,
    }
}

impl StandingManifest {
    /// Build one from an "act now" plan. Only a plan from [`super::decide::decide`] can be
    /// passed, so only a live class's action within its limits can be carried. For a guest
    /// lease, `lease_manifest` is the digest of the lease manifest it authorises.
    #[allow(clippy::too_many_arguments)]
    pub fn for_plan(
        plan: &Plan<LiveAction>,
        manifest_id: ManifestId,
        request_id: &str,
        case_id: CaseId,
        record_digest: Sha256Hex,
        lease_manifest: Option<Sha256Hex>,
        now: i64,
    ) -> Result<Self, Rejected> {
        let action = match (plan.action(), lease_manifest) {
            (LiveAction::BlockAddress { machine, address, seconds }, None) => StandingAction::BlockAddress {
                machine: machine.clone(),
                address: address.to_string(),
                seconds: *seconds,
            },
            (LiveAction::GuestLease { target, level, seconds }, Some(d)) => StandingAction::GuestLease {
                target_id: target.clone(),
                level: level_code(*level).into(),
                seconds: *seconds,
                manifest_digest: d,
            },
            (LiveAction::CollectEvidence { .. }, _) => return Err(Rejected::new("standing_class_not_automatic")),
            _ => return Err(Rejected::new("standing_lease_manifest_binding")),
        };
        let m = StandingManifest {
            schema: SCHEMA.into(),
            manifest_id,
            class: plan.class().code().into(),
            request_id: request_id.into(),
            case_id,
            evidence_digest: plan.record().evidence_digest.clone(),
            record_digest,
            action,
            signed_at: now,
            not_after: now.saturating_add(MAX_WINDOW_SECS),
        };
        m.check_shape()?;
        Ok(m)
    }

    /// Canonical bytes (what is signed and sent).
    pub fn canonical_bytes(&self) -> Result<Vec<u8>, Rejected> {
        let bytes = spud_proto::canonical::to_vec_serialize(self).map_err(|_| Rejected::new("standing_encoding"))?;
        if bytes.len() > MAX_STANDING_BYTES {
            return Err(Rejected::new("standing_too_large"));
        }
        Ok(bytes)
    }

    /// Digest of the canonical bytes.
    pub fn digest(&self) -> Result<Sha256Hex, Rejected> {
        Ok(spud_proto::digest::sha256_hex(&self.canonical_bytes()?))
    }

    /// Strict parse. Only canonical bytes are accepted, so the digest is over exactly what
    /// was signed.
    pub fn parse(raw: &[u8]) -> Result<Self, Rejected> {
        if raw.len() > MAX_STANDING_BYTES {
            return Err(Rejected::new("standing_too_large"));
        }
        let m: StandingManifest = spud_proto::from_slice(raw, &spud_proto::strict::Limits::MANIFEST)
            .map_err(|_| Rejected::new("standing_encoding"))?;
        if m.canonical_bytes()? != raw {
            return Err(Rejected::new("standing_not_canonical"));
        }
        m.check_shape()?;
        Ok(m)
    }

    fn check_shape(&self) -> Result<(), Rejected> {
        let token = |s: &str| {
            spud_proto::types::text::token(s, 128).map(|_| ()).map_err(|_| Rejected::new("standing_field_invalid"))
        };
        if self.schema != SCHEMA {
            return Err(Rejected::new("standing_schema"));
        }
        token(&self.request_id)?;
        if self.not_after <= self.signed_at || self.not_after.saturating_sub(self.signed_at) > MAX_WINDOW_SECS {
            return Err(Rejected::new("standing_window"));
        }
        match &self.action {
            StandingAction::BlockAddress { machine, .. } => token(machine),
            StandingAction::GuestLease { target_id, .. } => token(target_id),
        }
    }

    /// Sign with the automation key. Manager side only.
    pub fn sign(&self, key: &SigningKey, key_id: &str) -> Result<SignatureEnvelope, Rejected> {
        let digest = self.digest()?;
        let sig = key.sign(&crate::approval::signed_message(NAMESPACE, &digest));
        Ok(SignatureEnvelope {
            alg: SignatureAlg::AutoEd25519,
            key_id: key_id.into(),
            signature: base64::engine::general_purpose::STANDARD.encode(sig.to_bytes()),
            authenticator_data: None,
            client_data_json: None,
        })
    }
}

/// The executor's pinned automation keys.
#[derive(Clone, Debug, Default)]
pub struct StandingKeyring {
    keys: Vec<(String, VerifyingKey)>,
}

/// The automation key that signed a request.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StandingSigner {
    /// Key id.
    pub key_id: String,
    /// SHA-256 of the public key.
    pub key_identity: [u8; 32],
}

impl StandingKeyring {
    /// Empty.
    pub fn new() -> Self {
        Self::default()
    }

    /// Pin a key. `owner_keys` are the identities (SHA-256 of the public key) of every key the
    /// executor pins for any other role: the automation key may not be one of them.
    /// Codes: `invalid_key_id`, `duplicate_key_id`, `too_many_standing_keys`,
    /// `cross_role_key_overlap`.
    pub fn pin(&mut self, key_id: &str, key: VerifyingKey, owner_keys: &[[u8; 32]]) -> Result<(), Rejected> {
        spud_proto::types::text::token(key_id, 64).map_err(|_| Rejected::new("invalid_key_id"))?;
        if self.keys.len() >= MAX_STANDING_KEYS {
            return Err(Rejected::new("too_many_standing_keys"));
        }
        if self.keys.iter().any(|(id, k)| id == key_id || *k == key) {
            return Err(Rejected::new("duplicate_key_id"));
        }
        if owner_keys.contains(&crate::approval::ed25519_identity(&key)) {
            return Err(Rejected::new("cross_role_key_overlap"));
        }
        self.keys.push((key_id.into(), key));
        Ok(())
    }

    /// Parse the keys file: one line per key, `<key_id> <base64 32-byte Ed25519 public key>`.
    /// Blank lines and `#` comments are ignored. Anything else refuses the whole file.
    pub fn parse(text: &str, owner_keys: &[[u8; 32]]) -> Result<Self, Rejected> {
        let mut ring = StandingKeyring::new();
        for line in text.lines() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let mut parts = line.split(' ');
            let (Some(id), Some(b64), None) = (parts.next(), parts.next(), parts.next()) else {
                return Err(Rejected::new("standing_keys_invalid"));
            };
            let raw = base64::engine::general_purpose::STANDARD
                .decode(b64.as_bytes())
                .map_err(|_| Rejected::new("standing_keys_invalid"))?;
            let bytes: [u8; 32] = raw.as_slice().try_into().map_err(|_| Rejected::new("standing_keys_invalid"))?;
            let key = VerifyingKey::from_bytes(&bytes).map_err(|_| Rejected::new("standing_keys_invalid"))?;
            ring.pin(id, key, owner_keys)?;
        }
        if ring.keys.is_empty() {
            return Err(Rejected::new("standing_keys_empty"));
        }
        Ok(ring)
    }

    /// Verify a request's signature. Codes: `signature_alg_unsupported`, `unknown_key`,
    /// `signature_invalid`, plus the envelope shape codes.
    pub fn verify(&self, digest: &Sha256Hex, envelope: &SignatureEnvelope) -> Result<StandingSigner, Rejected> {
        crate::approval::check_envelope_shape(envelope)?;
        if envelope.alg != SignatureAlg::AutoEd25519 {
            return Err(Rejected::new("signature_alg_unsupported"));
        }
        let (id, key) =
            self.keys.iter().find(|(id, _)| *id == envelope.key_id).ok_or(Rejected::new("unknown_key"))?;
        let sig = crate::approval::decode_ed25519_signature(&envelope.signature)?;
        key.verify_strict(&crate::approval::signed_message(NAMESPACE, digest), &sig)
            .map_err(|_| Rejected::new("signature_invalid"))?;
        Ok(StandingSigner { key_id: id.clone(), key_identity: crate::approval::ed25519_identity(key) })
    }
}

/// The executor's automation switch.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Switch {
    /// Standing authorisations may be accepted.
    On,
    /// Every standing authorisation is refused.
    Off,
}

/// Read the switch file's bytes: exactly `on` (with or without one final newline) is on.
/// Anything else, including an empty file, is off. A missing or unreadable file is also off;
/// the caller passes [`Switch::Off`] then.
pub fn parse_switch(raw: &[u8]) -> Switch {
    if raw == b"on" || raw == b"on\n" { Switch::On } else { Switch::Off }
}

/// Which executor is admitting.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ExecutorRole<'a> {
    /// The address-block adapter on one machine: only [`StandingAction::BlockAddress`] for
    /// that machine.
    HostFirewall {
        /// This machine's identity, from its own configuration (never from the request).
        machine: &'a str,
    },
    /// The bridge executor on a hypervisor node: only [`StandingAction::GuestLease`].
    Bridge,
}

/// What the executor needs to admit a standing authorisation.
pub struct Context<'a> {
    /// The switch.
    pub switch: Switch,
    /// Pinned automation keys.
    pub keys: &'a StandingKeyring,
    /// Which executor.
    pub role: ExecutorRole<'a>,
    /// Now, from the executor's clock.
    pub now: i64,
    /// The executor's time is trustworthy (synced recently).
    pub time_trusted: bool,
    /// Single-use ids (the executor's own durable ledger).
    pub nonces: &'a mut dyn NonceLedger,
    /// The longest block this executor allows (compiled fifteen minutes, may be tightened).
    pub max_block_seconds: u32,
}

/// The admitted action.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AdmittedAction {
    /// Block this address on this machine for this long.
    Block {
        /// Address.
        address: Ipv4Addr,
        /// Seconds.
        seconds: u32,
    },
    /// A guest lease, still to pass the normal lease admission ([`admit_guest_lease`]).
    GuestLease {
        /// Target.
        target_id: String,
        /// Level.
        level: LeaseLevel,
        /// Seconds.
        seconds: u32,
        /// The bound lease manifest.
        manifest_digest: Sha256Hex,
    },
}

/// Proof that a standing authorisation passed admission. Only [`admit`] makes one; it cannot
/// be copied, as the executor's own `Admitted` cannot.
#[derive(Debug)]
pub struct AdmittedStanding {
    manifest: StandingManifest,
    digest: Sha256Hex,
    signer: StandingSigner,
    class: ActionClass,
    action: AdmittedAction,
}

impl AdmittedStanding {
    /// The request.
    pub fn manifest(&self) -> &StandingManifest {
        &self.manifest
    }
    /// Its digest.
    pub fn digest(&self) -> &Sha256Hex {
        &self.digest
    }
    /// Who signed.
    pub fn signer(&self) -> &StandingSigner {
        &self.signer
    }
    /// Class.
    pub fn class(&self) -> ActionClass {
        self.class
    }
    /// The action.
    pub fn action(&self) -> &AdmittedAction {
        &self.action
    }
}

/// Admit a standing authorisation. Order: switch, size and strict canonical parse, signature,
/// time, single-use id (burned even if a later check refuses), class, executor role, limits,
/// address. Any failure refuses with a stable code.
pub fn admit(raw: &[u8], envelope: &SignatureEnvelope, ctx: &mut Context<'_>) -> Result<AdmittedStanding, Rejected> {
    if ctx.switch != Switch::On {
        return Err(Rejected::new("automation_switched_off"));
    }
    let m = StandingManifest::parse(raw)?;
    let digest = spud_proto::digest::sha256_hex(raw);
    let signer = ctx.keys.verify(&digest, envelope)?;
    if !ctx.time_trusted {
        return Err(Rejected::new("time_untrusted"));
    }
    if m.signed_at.saturating_sub(ctx.now) > MAX_FUTURE_SKEW_SECS || ctx.now >= m.not_after {
        return Err(Rejected::new("standing_expired_or_early"));
    }
    ctx.nonces.consume(m.manifest_id, &digest)?;
    let class = ActionClass::parse(&m.class).map_err(|_| Rejected::new("standing_class_not_automatic"))?;
    if !ActionClass::STANDING.contains(&class) {
        return Err(Rejected::new("standing_class_not_automatic"));
    }
    let rules = class.rules();
    let action = match (&m.action, ctx.role) {
        (StandingAction::BlockAddress { machine, address, seconds }, ExecutorRole::HostFirewall { machine: own }) => {
            if class != ActionClass::BlockAddress {
                return Err(Rejected::new("standing_action_class_mismatch"));
            }
            if machine != own {
                return Err(Rejected::new("standing_wrong_machine"));
            }
            let max = ctx.max_block_seconds.min(rules.max_seconds);
            if *seconds < rules.min_seconds || *seconds > max {
                return Err(Rejected::new("standing_seconds_out_of_range"));
            }
            let addr = address::parse_strict(address).ok_or(Rejected::new("standing_address_invalid"))?;
            if address::compiled_refusal(addr).is_some() {
                return Err(Rejected::new("standing_address_refused"));
            }
            AdmittedAction::Block { address: addr, seconds: *seconds }
        }
        (StandingAction::GuestLease { target_id, level, seconds, manifest_digest }, ExecutorRole::Bridge) => {
            let level = parse_level(level)?;
            let expected = match level {
                LeaseLevel::Restrict => ActionClass::RestrictGuest,
                LeaseLevel::Isolate => ActionClass::IsolateGuest,
            };
            if class != expected {
                return Err(Rejected::new("standing_action_class_mismatch"));
            }
            if *seconds < rules.min_seconds || *seconds > rules.max_seconds {
                return Err(Rejected::new("standing_seconds_out_of_range"));
            }
            AdmittedAction::GuestLease {
                target_id: target_id.clone(),
                level,
                seconds: *seconds,
                manifest_digest: manifest_digest.clone(),
            }
        }
        _ => return Err(Rejected::new("standing_wrong_executor")),
    };
    Ok(AdmittedStanding { manifest: m, digest, signer, class, action })
}

/// Stands in for the signature on exactly one lease manifest: the one an admitted standing
/// authorisation is bound to. It reports the existing automatic key class, without presence,
/// so every rule the executor already has for that class applies.
pub struct BoundVerifier<'a> {
    standing: &'a AdmittedStanding,
    envelope: &'a SignatureEnvelope,
}

impl SignatureVerifier for BoundVerifier<'_> {
    fn verify(
        &self,
        namespace: &str,
        digest: &Sha256Hex,
        envelope: &SignatureEnvelope,
    ) -> Result<VerifiedSignature, Rejected> {
        let AdmittedAction::GuestLease { manifest_digest, .. } = &self.standing.action else {
            return Err(Rejected::new("standing_not_a_lease"));
        };
        if namespace != crate::namespace::MANIFEST {
            return Err(Rejected::new("namespace_not_allowed"));
        }
        if digest != manifest_digest || envelope != self.envelope {
            return Err(Rejected::new("signature_invalid"));
        }
        Ok(VerifiedSignature {
            key_id: self.standing.signer.key_id.clone(),
            key_identity: self.standing.signer.key_identity,
            class: KeyClass::Auto,
            user_presence: false,
            user_verification: false,
        })
    }
}

/// Admit the lease manifest bound to an admitted standing authorisation. First the lease
/// manifest must say exactly what the authorisation says (activate, lease, the same guest,
/// case, level and length, at most the class limit); then the executor's normal admission runs
/// on it unchanged, with [`BoundVerifier`] in place of the owner's signature.
pub fn admit_guest_lease(
    standing: &AdmittedStanding,
    envelope: &SignatureEnvelope,
    lease_raw: &[u8],
    ctx: &mut crate::admission::Context<'_>,
) -> Result<crate::admission::Admitted, Rejected> {
    let AdmittedAction::GuestLease { target_id, level, seconds, manifest_digest } = &standing.action else {
        return Err(Rejected::new("standing_not_a_lease"));
    };
    let m = ActionManifest::parse_admission(lease_raw).map_err(|e| Rejected::new(e.code()))?;
    let digest = m.digest().map_err(|_| Rejected::new("manifest_encoding"))?;
    if digest != *manifest_digest {
        return Err(Rejected::new("standing_lease_manifest_binding"));
    }
    if m.kind != ManifestKind::Activate
        || m.mode != LeaseMode::Lease
        || m.level != quarantine_level(*level)
        || m.seconds != Some(*seconds)
        || m.target_id != *target_id
        || m.case_id != standing.manifest.case_id
        || m.containment_id.is_some()
    {
        return Err(Rejected::new("standing_lease_manifest_mismatch"));
    }
    let approval = crate::approval::Approval { manifest_digest: digest, envelope: envelope.clone(), received_at: ctx.now };
    let verifier = BoundVerifier { standing, envelope };
    // The caller's own verifier is not used: only the bound one can stand in here.
    let mut inner = crate::admission::Context {
        registry: ctx.registry,
        policy: ctx.policy,
        denylist: ctx.denylist,
        node: ctx.node,
        now: ctx.now,
        time_trusted: ctx.time_trusted,
        clock: ctx.clock,
        frozen: ctx.frozen,
        guardian_ready: ctx.guardian_ready,
        armed_nodes: ctx.armed_nodes,
        verifier: &verifier,
        identity: ctx.identity,
        caps: &mut *ctx.caps,
        nonces: &mut *ctx.nonces,
        current: ctx.current,
        registry_activation: ctx.registry_activation,
        policy_activation: ctx.policy_activation,
    };
    crate::admission::admit(lease_raw, &approval, &mut inner)
}
