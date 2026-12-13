//! Recovery custody core, not a selectable approval method or a runtime command.
//! Callers must hold writer.lock, validate the exact local action, and authenticate
//! generation/regeneration with the current method. No fallback is provided.
//! Random 160-bit bearer secrets resist guessing by entropy, not hash slowness.
use crate::{privfile, recovery::WriterLock};
use hmac::{Hmac, Mac};
use sha2::Sha256;
use spud_proto::{Rejected, Sha256Hex, Value, types::LeaseId};
use spud_response::approval_methods::ApprovalMethod;
use std::{io::Read, path::Path};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

const CAPACITY: usize = 16384;
const COUNT: usize = 10;
fn uncertain() -> Rejected { Rejected::new("recovery_state_uncertain") }
fn text<'a>(v: &'a Value, name: &str) -> Result<&'a str, Rejected> {
    v.get(name).and_then(Value::as_str).ok_or_else(uncertain)
}
fn integer(v: &Value, name: &str) -> Result<i64, Rejected> {
    v.get(name).and_then(Value::as_i64).ok_or_else(uncertain)
}
fn hash(v: &Value, name: &str) -> Result<Sha256Hex, Rejected> {
    Sha256Hex::parse(text(v, name)?).map_err(|_| uncertain())
}
fn random<const N: usize>() -> Result<Zeroizing<[u8; N]>, Rejected> {
    let mut bytes = Zeroizing::new([0; N]);
    std::fs::File::open("/dev/urandom").and_then(|mut f| f.read_exact(bytes.as_mut())).map_err(|_| uncertain())?;
    Ok(bytes)
}
fn tag(salt: &[u8], code: &str) -> Result<String, Rejected> {
    let mut mac = Hmac::<Sha256>::new_from_slice(salt).map_err(|_| uncertain())?;
    mac.update(b"SPUDGUARD-PRINTED-RECOVERY-V1\0");
    mac.update(code.as_bytes());
    Ok(hex::encode(mac.finalize().into_bytes()))
}
/// Only these two operations have a recovery binding. There is no ManifestKind
/// conversion, signing class, document namespace, or arbitrary action string.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Action {
    Release { node: String, lease: LeaseId },
    Replace { node: String, method: ApprovalMethod, credential: Sha256Hex },
}
impl Action {
    pub fn binding(&self) -> Result<Sha256Hex, Rejected> {
        let (node, operation, target) = match self {
            Self::Release { node, lease } => (node, "release", lease.to_string()),
            Self::Replace { node, method, credential } => {
                let name = crate::replacement::method_name(*method).map_err(|_| Rejected::new("recovery_same_method_required"))?;
                (node, "replace", format!("{name}:{credential}"))
            }
        };
        spud_proto::types::text::token(node, 255)?;
        Ok(spud_proto::digest::digest_value(&Value::Array(vec![
            Value::from("spudguard.printed-recovery-action.v1"), Value::from(node.as_str()),
            Value::from(operation), Value::from(target),
        ])))
    }
}
fn event(kind: &str, at: i64, fields: Vec<(&str, Value)>) -> Value {
    let mut map = spud_proto::map_of([
        ("schema", Value::from("spudguard.printed-recovery.v1")),
        ("event", Value::from(kind)), ("at", Value::from(at)),
    ]);
    for (k, v) in fields { map.insert(k.into(), v); }
    Value::Object(map)
}
struct State {
    entries: Vec<Value>,
    generation: Option<usize>,
    used: std::collections::BTreeSet<usize>,
    failures: Vec<i64>,
}
fn load(root: &Path) -> Result<State, Rejected> {
    crate::journal::NonceJournal::open(root)?;
    let mut paths = std::collections::BTreeMap::new();
    for (n, entry) in std::fs::read_dir(root).map_err(|_| uncertain())?.enumerate() {
        if n >= CAPACITY { return Err(Rejected::new("recovery_capacity")); }
        let entry = entry.map_err(|_| uncertain())?;
        let name = entry.file_name().to_str().ok_or_else(uncertain)?.to_owned();
        let seq = name.strip_suffix(".recovery").and_then(|s| s.parse::<usize>().ok()).ok_or_else(uncertain)?;
        if name != format!("{seq}.recovery") || paths.insert(seq, entry.path()).is_some() { return Err(uncertain()); }
    }
    let mut state = State { entries: vec![], generation: None, used: Default::default(), failures: vec![] };
    for (seq, path) in paths {
        if seq != state.entries.len() + 1 { return Err(uncertain()); }
        let raw = privfile::read_private_file_bounded(&path, 16384).map_err(|_| uncertain())?;
        let v = spud_response::intent::decode_state(&raw)?;
        if text(&v, "schema")? != "spudguard.printed-recovery.v1" { return Err(uncertain()); }
        let at = integer(&v, "at")?;
        match text(&v, "event")? {
            "list" => {
                let codes = v.get("codes").and_then(Value::as_array).ok_or_else(uncertain)?;
                if codes.len() != COUNT { return Err(uncertain()); }
                for code in codes {
                    let salt = hex::decode(text(code, "salt")?).map_err(|_| uncertain())?;
                    if salt.len() != 32 { return Err(uncertain()); }
                    hash(code, "tag")?;
                }
                state.generation = Some(state.entries.len());
                state.used.clear();
            }
            "wrong" => { hash(&v, "binding")?; state.failures.push(at); }
            "use" => {
                hash(&v, "binding")?;
                let generation = usize::try_from(integer(&v, "generation")?).map_err(|_| uncertain())?;
                let index = usize::try_from(integer(&v, "index")?).map_err(|_| uncertain())?;
                if Some(generation) != state.generation || index >= COUNT || !state.used.insert(index) { return Err(uncertain()); }
            }
            _ => return Err(uncertain()),
        }
        state.entries.push(v);
    }
    Ok(state)
}
fn append(root: &Path, state: &State, v: &Value) -> Result<usize, Rejected> {
    if state.entries.len() >= CAPACITY { return Err(Rejected::new("recovery_capacity")); }
    let seq = state.entries.len() + 1;
    privfile::create_private_file_excl(&root.join(format!("{seq}.recovery")), &spud_response::intent::encode_state(v)?)
        .map_err(|_| uncertain())?;
    Ok(seq)
}
/// Create the private custody directory. Never repairs, clears or deletes state.
pub fn initialize(root: &Path, _lock: &WriterLock) -> Result<(), Rejected> {
    use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
    match std::fs::DirBuilder::new().mode(0o700).create(root) {
        Ok(()) => {
            let f = std::fs::OpenOptions::new().read(true)
                .custom_flags(nix::libc::O_DIRECTORY | nix::libc::O_NOFOLLOW | nix::libc::O_CLOEXEC)
                .open(root).map_err(|_| uncertain())?;
            crate::service_identity::inherit(&f, root.parent().ok_or_else(uncertain)?).map_err(|_| uncertain())?;
            privfile::sync_parent(root).map_err(|_| uncertain())?;
        }
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
        Err(_) => return Err(uncertain()),
    }
    load(root)?;
    Ok(())
}
/// Authenticated root-terminal caller only. Returns plaintext once; the journal
/// contains only independent salts and HMACs. A successful append revokes all
/// prior lists. The notification callback must durably queue before publication.
pub fn generate(
    root: &Path, now: i64, _lock: &WriterLock,
    notify: impl FnOnce() -> Result<(), Rejected>,
) -> Result<Zeroizing<Vec<String>>, Rejected> {
    let state = load(root)?;
    let mut shown = Zeroizing::new(vec![]);
    let mut codes = vec![];
    for _ in 0..COUNT {
        let raw = random::<20>()?;
        let code = Zeroizing::new(crate::totp::base32(raw.as_ref()));
        let salt = random::<32>()?;
        codes.push(Value::Object(spud_proto::map_of([
            ("salt", Value::from(hex::encode(salt.as_ref()))), ("tag", Value::from(tag(salt.as_ref(), &code)?)),
        ])));
        let groups: Vec<&str> = code.as_bytes().chunks(4).filter_map(|c| std::str::from_utf8(c).ok()).collect();
        shown.push(groups.join(" "));
    }
    notify()?;
    append(root, &state, &event("list", now, vec![("codes", Value::Array(codes))]))?;
    Ok(shown)
}
/// Opaque durable use reference. No credential class or signature is granted.
#[derive(Debug)]
pub struct Receipt { seq: usize, binding: Sha256Hex }
impl Receipt {
    pub fn verify(&self, root: &Path, action: &Action, _lock: &WriterLock) -> Result<(), Rejected> {
        let state = load(root)?;
        let v = state.entries.get(self.seq.checked_sub(1).ok_or_else(uncertain)?).ok_or_else(uncertain)?;
        if text(v, "event")? != "use" || hash(v, "binding")? != self.binding || action.binding()? != self.binding {
            return Err(Rejected::new("recovery_binding_mismatch"));
        }
        Ok(())
    }
}
/// Consumption and wrong-attempt evidence fsync before returning. A torn write
/// fences the whole custody directory; a complete write permanently burns the
/// code even if the effect or caller crashes. No retry performs an effect.
pub fn consume(
    root: &Path, code: &str, action: &Action, now: i64, _lock: &WriterLock,
    notify: impl FnOnce(&Sha256Hex, bool) -> Result<(), Rejected>,
) -> Result<Receipt, Rejected> {
    let state = load(root)?;
    let binding = action.binding()?;
    if state.failures.iter().filter(|at| now.saturating_sub(**at) < 600).count() >= 5 {
        return Err(Rejected::new("recovery_locked"));
    }
    let generation = state.generation.ok_or(Rejected::new("recovery_list_required"))?;
    let codes = state.entries.get(generation).and_then(|v| v.get("codes")).and_then(Value::as_array).ok_or_else(uncertain)?;
    let normalized = Zeroizing::new(code.chars().filter(|c| *c != ' ').collect::<String>());
    let shape = normalized.len() == 32 && normalized.bytes().all(|b| b.is_ascii_uppercase() || (b'2'..=b'7').contains(&b));
    let mut matched = None;
    for (index, entry) in codes.iter().enumerate() {
        let salt = hex::decode(text(entry, "salt")?).map_err(|_| uncertain())?;
        let candidate = tag(&salt, &normalized)?;
        if bool::from(candidate.as_bytes().ct_eq(text(entry, "tag")?.as_bytes())) && shape { matched = Some(index); }
    }
    let Some(index) = matched else {
        // Wrong attempts must remain durable even when notification queueing fails.
        append(root, &state, &event("wrong", now, vec![("binding", Value::from(binding.as_str()))]))?;
        notify(&binding, false)?;
        return Err(Rejected::new("recovery_wrong"));
    };
    if state.used.contains(&index) { return Err(Rejected::new("recovery_replay")); }
    // Queue failure grants no effect and consumes no valid code.
    notify(&binding, true)?;
    let seq = append(root, &state, &event("use", now, vec![
        ("binding", Value::from(binding.as_str())), ("generation", Value::from(generation as i64)),
        ("index", Value::from(index as i64)),
    ]))?;
    Ok(Receipt { seq, binding })
}

/// Whether an authenticated generation would supersede an existing list.
pub(crate) fn has_list(root: &Path) -> Result<bool,Rejected> { Ok(load(root)?.generation.is_some()) }
pub(crate) fn command_nonce() -> Result<Sha256Hex,Rejected> { Ok(spud_proto::digest::sha256_hex(random::<32>()?.as_ref())) }
pub(crate) fn new_totp_secret() -> Result<Zeroizing<Vec<u8>>,Rejected> { Ok(Zeroizing::new(random::<20>()?.to_vec())) }

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;
    fn fixture() -> (tempfile::TempDir, WriterLock) {
        let d = tempfile::Builder::new().permissions(std::fs::Permissions::from_mode(0o700)).tempdir().unwrap();
        let lock = WriterLock::acquire(&d.path().join("writer.lock")).unwrap();
        initialize(&d.path().join("recovery"), &lock).unwrap();
        (d, lock)
    }
    fn action() -> Action { Action::Release { node: "node.example.test".into(), lease: LeaseId::new_v4() } }
    #[test]
    fn ten_160_bit_codes_only_salted_hmacs_are_saved_and_replay_survives_restart() {
        let (d, lock) = fixture(); let root = d.path().join("recovery");
        let codes = generate(&root, 100, &lock, || Ok(())).unwrap();
        assert_eq!(codes.len(), 10);
        let a = action();
        for code in codes.iter() {
            assert_eq!(code.split(' ').count(), 8);
            assert_eq!(code.replace(' ', "").len(), 32);
        }
        let receipt = consume(&root, &codes[0], &a, 100, &lock, |_,_| Ok(())).unwrap();
        receipt.verify(&root, &a, &lock).unwrap();
        assert!(receipt.verify(&root, &action(), &lock).is_err());
        drop(lock);
        let lock = WriterLock::acquire(&d.path().join("writer.lock")).unwrap();
        assert_eq!(consume(&root, &codes[0], &a, 101, &lock, |_,_| Ok(())).unwrap_err().code(), "recovery_replay");
        for v in load(&root).unwrap().entries {
            let raw = spud_response::intent::encode_state(&v).unwrap();
            for code in codes.iter() {
                assert!(!String::from_utf8_lossy(&raw).contains(&code.replace(' ', "")));
            }
        }
    }
    #[test]
    fn wrong_attempt_lockout_survives_restart_regeneration_and_backward_time() {
        let (d, lock) = fixture(); let root = d.path().join("recovery");
        generate(&root, 100, &lock, || Ok(())).unwrap(); let a = action();
        for _ in 0..5 { assert!(consume(&root, "wrong", &a, 100, &lock, |_,_| Ok(())).is_err()); }
        drop(lock); let lock = WriterLock::acquire(&d.path().join("writer.lock")).unwrap();
        let codes = generate(&root, 101, &lock, || Ok(())).unwrap();
        for now in [99, 100, 699] {
            assert_eq!(consume(&root, &codes[0], &a, now, &lock, |_,_| panic!("locked")).unwrap_err().code(), "recovery_locked");
        }
        consume(&root, &codes[0], &a, 700, &lock, |_,_| Ok(())).unwrap();
    }
    #[test]
    fn notification_failure_torn_records_and_list_revocation_fail_closed() {
        let (d, lock) = fixture(); let root = d.path().join("recovery");
        let old = generate(&root, 100, &lock, || Ok(())).unwrap();
        let new = generate(&root, 100, &lock, || Ok(())).unwrap(); let a = action();
        assert!(consume(&root, &old[0], &a, 100, &lock, |_,_| Ok(())).is_err());
        assert!(consume(&root, &new[0], &a, 100, &lock, |_,_| Err(uncertain())).is_err());
        consume(&root, &new[0], &a, 100, &lock, |_,_| Ok(())).unwrap();
        assert!(generate(&root, 100, &lock, || Err(uncertain())).is_err());
        privfile::create_private_file_excl(&root.join("5.recovery"), b"torn").unwrap();
        assert!(consume(&root, &new[1], &a, 100, &lock, |_,_| Ok(())).is_err());
    }
    #[test]
    fn replacement_binding_distinguishes_node_method_and_public_credential() {
        let digest = Sha256Hex::zero();
        let a = Action::Replace { node: "a.example.test".into(), method: ApprovalMethod::CodePerNode, credential: digest.clone() };
        for other in [
            Action::Replace { node: "b.example.test".into(), method: ApprovalMethod::CodePerNode, credential: digest.clone() },
            Action::Replace { node: "a.example.test".into(), method: ApprovalMethod::SshKey, credential: digest.clone() },
            Action::Replace { node: "a.example.test".into(), method: ApprovalMethod::CodePerNode, credential: spud_proto::digest::sha256_hex(b"new") },
        ] { assert_ne!(a.binding().unwrap(), other.binding().unwrap()); }
        for method in [ApprovalMethod::PrintedList, ApprovalMethod::DevicePasskey, ApprovalMethod::SyncedPasskey] {
            assert!(Action::Replace { node: "a.example.test".into(), method, credential: digest.clone() }.binding().is_err());
        }
    }
}
