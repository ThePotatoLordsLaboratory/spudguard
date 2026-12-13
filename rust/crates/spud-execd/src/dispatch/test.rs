//! Debug-only software authenticator and disposable namespace fixtures.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]
use super::*;
use crate::sshsig::*;
use base64::Engine as _;
use ed25519_dalek::{Signer, SigningKey};
use spud_response::caps::CapsConfig;
use std::os::unix::fs::DirBuilderExt;
pub(super) fn target() -> RegistryTarget {
    spud_proto::from_slice(include_bytes!("../../tests/fixtures/target.json"), &Limits::MANIFEST).unwrap()
}
pub(super) fn config() -> &'static [u8] {
    b"name: fixture-guest\nsmbios1: uuid=00000000-0000-4000-8000-000000000001\nnet0: virtio=02:00:00:00:01:02,bridge=vmbr0\n"
}
pub(super) struct Second;
impl SecondVerifier for Second {
    fn verify(&self, _: &[u8], _: &[u8], _: &VerifiedSigner) -> Result<(), Rejected> {
        Ok(())
    }
}
pub(super) fn key(seed: u8) -> SigningKey {
    let root = std::env::args().nth(2).unwrap();
    let raw = read(&Path::new(&root).join(format!("key-{seed}"))).unwrap();
    SigningKey::from_bytes(&raw.try_into().unwrap())
}
pub(super) fn public(seed: u8) -> SkPublicKey {
    SkPublicKey::Ed25519 { key: key(seed).verifying_key().to_bytes(), application: b"ssh:".to_vec() }
}
pub(super) fn row(pattern: &str, seed: u8) -> String {
    let pk = public(seed);
    format!(
        "{pattern} namespaces=\"{},{}\" {} {}\n",
        spud_response::namespace::MANIFEST,
        spud_response::namespace::REGISTRY,
        pk.algorithm(),
        base64::engine::general_purpose::STANDARD.encode(pk.to_blob())
    )
}
pub(super) fn pin(id: &str, principal: &str, class: KeyClass, seed: u8) -> PinnedSigner {
    PinnedSigner { id: id.into(), principal: principal.into(), class, key_digest: public(seed).digest() }
}
pub(super) fn signature(ns: &str, digest: &Sha256Hex, id: &str, seed: u8, counter: u32) -> SignatureEnvelope {
    let hash = HashAlg::Sha512;
    let payload = signed_data(ns.as_bytes(), hash, &hash.digest(digest.as_str().as_bytes()));
    let auth = authenticator_payload(b"ssh:", 5, counter, &payload);
    let pk = public(seed);
    let env = Envelope {
        public_key_blob: pk.to_blob(),
        public_key: pk,
        namespace: ns.into(),
        hash_alg: hash,
        signature: SkSignature::Ed25519 { signature: key(seed).sign(&auth).to_bytes(), flags: 5, counter },
    };
    SignatureEnvelope {
        alg: SignatureAlg::SshsigSkEd25519,
        key_id: id.into(),
        signature: armor(&env.to_bytes()),
        authenticator_data: None,
        client_data_json: None,
    }
}
pub(super) fn docs() -> (Verified<Registry>, Verified<Policy>) {
    let r = Registry { schema: REGISTRY_SCHEMA_V1.into(), serial: 1, signed_at: 0, targets: vec![target()] };
    let p = Policy {
        schema: POLICY_SCHEMA_V1.into(),
        serial: 1,
        signed_at: 0,
        caps: CapsConfig::default(),
        holds_enabled: true,
        auto_enabled: false,
        unifi_enabled: false,
        link_down_enabled: false,
    };
    (
        Verified { digest: spud_proto::digest(&r).unwrap(), serial: 1, body: r, signers: vec![] },
        Verified { digest: spud_proto::digest(&p).unwrap(), serial: 1, body: p, signers: vec![] },
    )
}
pub(super) fn manifest(
    kind: ManifestKind,
    mode: LeaseMode,
    at: i64,
    case: CaseId,
    instance: Option<LeaseId>,
) -> ActionManifest {
    let (r, p) = docs();
    spud_response::manifest::seal(ActionManifest {
        schema: spud_proto::types::manifest::MANIFEST_SCHEMA_V2.into(),
        manifest_id: ManifestId::new_v4(),
        kind,
        containment_id: instance,
        case_id: case,
        recommendation_id: "synthetic".into(),
        plan_digest: Sha256Hex::zero(),
        evidence_digest: Sha256Hex::zero(),
        target_id: target().target_id,
        registry_serial: 1,
        registry_digest: r.digest,
        policy_digest: p.digest,
        level: QuarantineLevel::Q2,
        mode,
        seconds: if mode == LeaseMode::Lease && !kind.is_release() { Some(20) } else { None },
        scope_nodes: vec!["hv2.example.test".into()],
        layers: vec![Layer::BridgeNft],
        allowances_digest: spud_response::allowance::resolve(
            &target(),
            QuarantineLevel::Q2,
            &[],
            &spud_response::denylist::Denylist::compiled(),
        )
        .unwrap()
        .digest(),
        preserve: Default::default(),
        remediation: None,
        signed_at: at,
        not_after: at + 90,
        confirm_code: String::new(),
    })
    .unwrap()
}

pub(super) fn read(path: &Path) -> Result<Vec<u8>, Rejected> {
    crate::privfile::read_private_file_bounded(path, 131072).map_err(|_| Rejected::new("test_file"))
}
pub(super) fn write(path: &Path, raw: &[u8]) -> Result<(), Rejected> {
    crate::privfile::create_private_file_excl(path, raw).map_err(|_| Rejected::new("test_write"))
}
pub(super) fn encode(v: &Value) -> Result<Vec<u8>, Rejected> {
    spud_proto::canonical(v).map(String::into_bytes).map_err(|_| Rejected::new("test_encoding"))
}
pub(super) struct Clock;
impl AuthorityClock for Clock {
    fn read_trusted(&self) -> Result<TimePoint, Rejected> {
        use crate::clock::Clock as _;
        Ok(TimePoint {
            wall_ms: crate::clock::SystemClock.wall_ms(),
            boot_ms: crate::clock::SystemClock.monotonic_ms(),
            boot_id: std::fs::read_to_string(crate::paths::BOOT_ID)
                .map_err(|_| Rejected::new("boot_id"))?
                .trim()
                .into(),
        })
    }
}
pub(super) struct Identity;
impl LiveIdentity for Identity {
    fn check(&self, t: &RegistryTarget, n: &str) -> Result<(), Rejected> {
        pve::check(config(), t, n)
    }
}
pub(super) fn init(root: &Path) -> Result<(), Rejected> {
    for name in ["nonces", "authority", "caps", "plans", "intents", "documents", "claims"] {
        std::fs::DirBuilder::new().mode(0o700).create(root.join(name)).map_err(|_| Rejected::new("test_directory"))?;
    }
    for seed in [71, 72] {
        let mut bytes = [0; 32];
        std::fs::File::open("/dev/urandom")
            .and_then(|mut f| f.read_exact(&mut bytes))
            .map_err(|_| Rejected::new("test_random"))?;
        write(&root.join(format!("key-{seed}")), &bytes)?;
    }
    let (r, p) = docs();
    for (name, body) in
        [("registry", spud_proto::to_value(&r.body).unwrap()), ("policy", spud_proto::to_value(&p.body).unwrap())]
    {
        let digest = spud_proto::digest::digest_value(&body);
        let doc = SignedDocument {
            body,
            signatures: vec![
                signature(spud_response::namespace::REGISTRY, &digest, "act-id", 71, 1),
                signature(spud_response::namespace::REGISTRY, &digest, "admin-id", 72, 1),
            ],
        };
        write(&root.join(name), &spud_proto::canonical::to_vec_serialize(&doc).unwrap())?;
    }
    write(&root.join("case"), CaseId::new_v4().to_string().as_bytes())?;
    // Only this disposable profile obtains its static pin from the namespace fixture.
    let dump = std::process::Command::new(crate::paths::NFT)
        .args(["-j", "list", "table", "bridge", "spudguard_contain"])
        .output()
        .map_err(|_| Rejected::new("test_nft"))?;
    if !dump.status.success() {
        return Err(Rejected::new("test_nft"));
    }
    write(&root.join("pin"), crate::nft::decode(&dump.stdout)?.static_digest.as_str().as_bytes())?;
    println!("test keys generated; signed registry/policy initialized");
    Ok(())
}

pub(super) fn sign(
    role: &str,
    verb: &str,
    root: &Path,
    now: i64,
    current: &Option<(Containment, AuthorityDeadline, Sha256Hex)>,
) -> Result<bool, Rejected> {
    if role == "sg-verify" && verb == "sign" {
        let kind = match std::env::args().nth(4).as_deref() {
            Some("activate" | "protected") => ManifestKind::Activate,
            Some("renew") => ManifestKind::Renew,
            Some("release") => ManifestKind::Release,
            _ => return Err(Rejected::new("bridge_profile_unsupported")),
        };
        let case = CaseId::parse(std::str::from_utf8(&read(&root.join("case"))?).unwrap())
            .map_err(|_| Rejected::new("dispatch_encoding"))?;
        let mut m = manifest(
            kind,
            LeaseMode::Lease,
            now,
            case,
            if kind == ManifestKind::Activate { None } else { current.as_ref().map(|(c, _, _)| c.lease_id) },
        );
        if std::env::args().nth(4).as_deref() == Some("protected") {
            m.target_id = "workstation".into();
            m = spud_response::manifest::seal(m)?;
        }
        let approval = Approval {
            manifest_digest: m.digest().unwrap(),
            received_at: now,
            envelope: signature(spud_response::namespace::MANIFEST, &m.digest().unwrap(), "act-id", 71, 1),
        };
        let v = Value::Object(spud_proto::map_of([
            ("manifest", spud_proto::to_value(&m).unwrap()),
            ("approval", spud_proto::to_value(&approval).unwrap()),
        ]));
        std::io::stdout().write_all(&encode(&v)?).map_err(|_| Rejected::new("test_output"))?;
        return Ok(true);
    }

    Ok(false)
}
