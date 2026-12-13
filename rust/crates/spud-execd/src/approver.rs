//! Offline, terminal-only two-code signer. No node authority or network endpoint.
use std::{io::Read, os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt}, path::Path};
use spud_proto::{Rejected, Sha256Hex, Value, types::{SignatureAlg, SignatureEnvelope}};
use ed25519_dalek::{Signer, SigningKey};
use zeroize::Zeroizing;
use crate::{privfile, recovery::WriterLock};
const CUSTODY: &str = "/etc/sg-approver";
const STATE: &str = "/var/lib/sg-approver";
fn bad() -> Rejected { Rejected::new("approver_custody") }
fn now() -> i64 { crate::clock::Clock::wall_ms(&crate::clock::SystemClock) / 1000 }
fn random<const N: usize>() -> Result<Zeroizing<[u8; N]>, Rejected> {
    let mut bytes = Zeroizing::new([0; N]);
    std::fs::File::open("/dev/urandom").and_then(|mut f| f.read_exact(bytes.as_mut())).map_err(|_| bad())?;
    Ok(bytes)
}
fn code(prompt: &str) -> Result<Zeroizing<String>, Rejected> {
    use nix::sys::termios::{self, LocalFlags, SetArg};
    let tty = std::io::stdin();
    let original = termios::tcgetattr(&tty).map_err(|_| bad())?;
    let mut hidden = original.clone(); hidden.local_flags.remove(LocalFlags::ECHO);
    termios::tcsetattr(&tty, SetArg::TCSANOW, &hidden).map_err(|_| bad())?;
    let result = crate::totp::terminal_line(prompt, 6);
    let restored = termios::tcsetattr(&tty, SetArg::TCSANOW, &original).map_err(|_| bad());
    println!(); restored?; result
}
fn directory(path: &Path, uid: u32, gid: u32, mode: u32) -> Result<(), Rejected> {
    std::fs::DirBuilder::new().mode(mode).create(path).map_err(|_| bad())?;
    nix::unistd::chown(path, Some(uid.into()), Some(gid.into())).map_err(|_| bad())?;
    privfile::sync_parent(path).map_err(|_| bad())
}
fn publish(path: &Path, raw: &[u8], gid: u32) -> Result<(), Rejected> {
    use std::io::Write;
    let mut f = std::fs::OpenOptions::new().write(true).create_new(true).mode(0o600)
        .custom_flags(nix::libc::O_NOFOLLOW | nix::libc::O_CLOEXEC).open(path).map_err(|_| bad())?;
    f.write_all(raw).map_err(|_| bad())?;
    nix::unistd::fchown(&f, Some(0.into()), Some(gid.into())).map_err(|_| bad())?;
    f.set_permissions(std::fs::Permissions::from_mode(0o640)).map_err(|_| bad())?;
    f.sync_all().map_err(|_| bad())?;
    privfile::sync_parent(path).map_err(|_| bad())
}
fn drop_identity(uid: u32, gid: u32) -> Result<(), Rejected> {
    nix::unistd::setgroups(&[]).map_err(|_| bad())?;
    nix::unistd::setgid(gid.into()).map_err(|_| bad())?;
    nix::unistd::setuid(uid.into()).map_err(|_| bad())?;
    nix::sys::prctl::set_no_new_privs().map_err(|_| bad())
}
fn enroll(uid: u32, gid: u32) -> Result<(), Rejected> {
    crate::local::operator_session()?;
    // Refuse replacement and interrupted enrollment. Never clear journals implicitly.
    if Path::new(CUSTODY).symlink_metadata().is_ok() || Path::new(STATE).symlink_metadata().is_ok() { return Err(Rejected::new("approver_already_enrolled")); }
    let approve = random::<20>()?; let admin = random::<20>()?;
    let approve_key = random::<32>()?; let admin_key = random::<32>()?;
    let mut codes = Vec::new();
    for (role, secret) in [("approve", &approve), ("admin", &admin)] {
        crate::totp::show_new_account(role, secret.as_ref());
        codes.push(crate::totp::confirm_with_retries(secret.as_ref(), &format!("Enter {role} code to activate enrollment:"), 6, &mut |prompt, _| code(prompt))?);
    }
    // Private staging remains root-only even after interruption.
    let staging = Path::new("/etc/.sg-approver-pending");
    directory(staging, 0, 0, 0o700)?;
    for (role, secret, key) in [("approve", &approve, &approve_key), ("admin", &admin, &admin_key)] {
        publish(&staging.join(format!("{role}.secret")), secret.as_ref(), gid)?;
        publish(&staging.join(format!("{role}.key")), key.as_ref(), gid)?;
    }
    directory(Path::new(STATE), uid, gid, 0o700)?;
    for role in ["approve", "admin"] {
        let root = Path::new(STATE).join(role);
        directory(&root, uid, gid, 0o700)?;
        directory(&root.join("totp"), uid, gid, 0o700)?;
    }
    // Make code checks and immutable consumption under the actual signer UID.
    // Publish only after both confirmation counters have been durably consumed.
    let child = std::process::Command::new(std::env::current_exe().map_err(|_| bad())?)
        .arg("--record-enrollment").stdin(std::process::Stdio::piped()).stdout(std::process::Stdio::null())
        .spawn().map_err(|_| bad())?;
    // This internal entrypoint is root-only, not a secret-in-argv override.
    use std::io::Write;
    let mut child = child;
    let mut pipe = child.stdin.take().ok_or_else(bad)?;
    for (secret, (input, confirmed_at)) in [(&approve, codes.first().ok_or_else(bad)?), (&admin, codes.get(1).ok_or_else(bad)?)] {
        pipe.write_all(secret.as_ref()).map_err(|_| bad())?;
        pipe.write_all(input.as_bytes()).map_err(|_| bad())?;
        pipe.write_all(&confirmed_at.to_be_bytes()).map_err(|_| bad())?;
    }
    drop(pipe);
    if !child.wait().map_err(|_| bad())?.success() { return Err(bad()); }
    nix::unistd::chown(staging, Some(0.into()), Some(gid.into())).map_err(|_| bad())?;
    std::fs::set_permissions(staging, std::fs::Permissions::from_mode(0o750)).map_err(|_| bad())?;
    std::fs::rename(staging, CUSTODY).map_err(|_| bad())?;
    privfile::sync_parent(Path::new(CUSTODY)).map_err(|_| bad())?;
    export()
}
fn record_enrollment(uid: u32, gid: u32) -> Result<(), Rejected> {
    if nix::unistd::geteuid().as_raw() != 0 { return Err(bad()); }
    let mut input = Zeroizing::new([0u8;68]);
    std::io::stdin().read_exact(input.as_mut()).map_err(|_| bad())?;
    drop_identity(uid, gid)?;
    for (role, bytes) in ["approve", "admin"].into_iter().zip(input.as_chunks::<34>().0.iter()) {
        let root = Path::new(STATE).join(role);
        let lock = WriterLock::acquire(&root.join("writer.lock"))?;
        let secret = Zeroizing::new(bytes.get(..20).ok_or_else(bad)?.to_vec());
        let code = std::str::from_utf8(bytes.get(20..26).ok_or_else(bad)?).map_err(|_| bad())?;
        let confirmed_at = i64::from_be_bytes(bytes.get(26..34).ok_or_else(bad)?.try_into().map_err(|_| bad())?);
        if confirmed_at < 0 || now().checked_sub(confirmed_at).is_none_or(|age| !(0..=3600).contains(&age)) { return Err(bad()); }
        crate::totp::consume_loaded(&root, code, &Sha256Hex::zero(), confirmed_at+90, confirmed_at, &lock, || Ok(secret))?;
    }
    Ok(())
}
fn material(role: &str, suffix: &str, size: usize) -> Result<Zeroizing<Vec<u8>>, Rejected> {
    let path = Path::new(CUSTODY).join(format!("{role}.{suffix}"));
    let (_, gid) = crate::service_identity::resolve_name("sg-approver")?;
    let m = std::fs::symlink_metadata(&path).map_err(|_| bad())?;
    if m.uid() != 0 || m.gid() != gid || m.mode() & 0o777 != 0o640 { return Err(bad()); }
    let raw = Zeroizing::new(crate::config::trusted(&path, size)?.0);
    if raw.len() != size { return Err(bad()); } Ok(raw)
}
fn key(role: &str) -> Result<SigningKey, Rejected> {
    Ok(SigningKey::from_bytes(material(role,"key",32)?.as_slice().try_into().map_err(|_| bad())?))
}
fn export() -> Result<(), Rejected> {
    let v = Value::Object(spud_proto::map_of([
        ("approve", Value::from(hex::encode(key("approve")?.verifying_key().as_bytes()))),
        ("admin", Value::from(hex::encode(key("admin")?.verifying_key().as_bytes()))),
    ]));
    println!("{}", spud_proto::canonical(&v).map_err(|_| bad())?); Ok(())
}
fn sign(role: &str, path: &Path) -> Result<(), Rejected> {
    let raw = crate::config::trusted(path, 131072)?.0;
    let now = now();
    let (namespace, digest, expires) = if role == "approve" {
        let (m,d) = spud_response::two_codes::action_request(&raw,now)?;
        if m.target_id == "local-release" && matches!(m.recommendation_id.as_str(),"promote"|"rollback"|"apply-remediation-proposal") {
            println!("Approve {} release/proposal {} previous {} host {}; expires: {}", m.recommendation_id,m.plan_digest,m.evidence_digest,m.scope_nodes.join(","),m.not_after);
        }
        println!("Target: {} on {}; action: {:?}; duration: {:?} seconds; digest: {d}; expires: {}", m.target_id, m.scope_nodes.join(","), m.kind, m.seconds, m.not_after);
        (spud_response::namespace::MANIFEST,d,m.not_after)
    } else if spud_proto::strict::parse(&raw, &spud_proto::strict::Limits::MANIFEST).ok().is_some_and(|v| v.get("recovery").is_some()) {
        let (d,expires) = spud_response::two_codes::recovery_request(&raw,now)?;
        println!("Admin recovery command on the node. Sign only if you started it, and this digest matches the node's: {d}; expires: {expires}");
        (spud_response::two_codes::RECOVERY,d,expires)
    } else if spud_proto::strict::parse(&raw, &spud_proto::strict::Limits::MANIFEST).ok().is_some_and(|v| v.get("kind").is_some()) {
        let (m,d) = spud_response::two_codes::unfreeze_request(&raw,now)?;
        println!("Admin return to service: Unfreeze {}; nodes: {}; digest: {d}; expires: {}. No services are unmasked.", m.target_id, m.scope_nodes.join(","), m.not_after);
        (spud_response::two_codes::UNFREEZE,d,m.not_after)
    } else {
        let (r,p,expires) = crate::two_codes::document_request(&raw,now)?;
        let d = crate::one_key::documents(&r,&p)?;
        let registry: spud_response::registry::Registry = spud_proto::from_value(r.clone()).map_err(|_| bad())?;
        for target in &registry.targets {
            println!("Rule target: {}; name: {}; VMID: {}; allowed nodes: {}",target.target_id,target.name,target.vmid,target.allowed_nodes.join(","));
        }
        println!("Admin rule change; registry serial: {:?}; policy serial: {:?}; duration: full 24-hour node wait; digest: {d}; expires: {expires}", r.get("serial"),p.get("serial"));
        (spud_response::two_codes::DOCUMENTS,d,expires)
    };
    let root = Path::new(STATE).join(role);
    let lock = WriterLock::acquire(&root.join("writer.lock"))?;
    let signing = key(role)?;
    let input = code(&format!("Enter {role} code:"))?;
    let checked_at = self::now();
    if checked_at >= expires || checked_at < now { return Err(Rejected::new("manifest_expired")); }
    crate::totp::consume_loaded(&root,input.trim(),&digest,expires,checked_at,&lock,|| material(role,"secret",20))?;
    use base64::Engine as _;
    let envelope = SignatureEnvelope { alg: SignatureAlg::ApproverEd25519V1, key_id: role.into(),
        signature: base64::engine::general_purpose::STANDARD.encode(signing.sign(&spud_response::two_codes::message(namespace,&digest)?).to_bytes()), authenticator_data: None, client_data_json: None };
    println!("{}", spud_proto::canonical(&spud_proto::to_value(&envelope).map_err(|_| bad())?).map_err(|_| bad())?);
    Ok(())
}
/// Root terminal entrypoint, or systemd's dedicated-UID console invocation.
pub fn run() -> Result<(), Rejected> {
    let args: Vec<_> = std::env::args().skip(1).collect();
    let (uid,gid) = crate::service_identity::resolve_name("sg-approver")?;
    match args.as_slice() {
        [mode] if mode == "--record-enrollment" => return record_enrollment(uid,gid),
        [mode] if mode == "--enroll" => return enroll(uid,gid),
        _ => {}
    }
    if !nix::unistd::isatty(std::io::stdin()).unwrap_or(false) || !nix::unistd::isatty(std::io::stdout()).unwrap_or(false) { return Err(Rejected::new("operator_session_required")); }
    if nix::unistd::geteuid().as_raw() == 0 { crate::local::operator_session()?; drop_identity(uid,gid)?; }
    if nix::unistd::geteuid().as_raw() != uid || nix::unistd::getegid().as_raw() != gid { return Err(bad()); }
    match args.as_slice() {
        [mode] if mode == "--export-public" => export(),
        [mode,role,path] if mode == "--sign" && matches!(role.as_str(),"approve"|"admin") => sign(role,Path::new(path)),
        _ => Err(Rejected::new("approver_arguments")),
    }
}
