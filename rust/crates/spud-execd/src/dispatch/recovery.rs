//! Explicit root-terminal recovery. Never selected after failed authentication.
use super::*;
use crate::replacement::{self, Pending};
use spud_response::approval_methods::ApprovalMethod as Method;
use zeroize::Zeroizing;
fn bad() -> Rejected { Rejected::new("recovery_publication_uncertain") }
const ACTIVE: &str = "/etc/spudguard/recovery-active.json";
const APPROVER_PINS: &str = "/etc/spudguard/approver-public.json";
fn destination(method: Method) -> &'static Path {
    Path::new(match method {
        Method::CodePerNode => "/etc/spudguard/totp.secret",
        Method::TwoCodes => APPROVER_PINS,
        _ => ACTIVE,
    })
}
/// The credential is one small file, replaced whole.
fn single_file(method: Method) -> bool { matches!(method, Method::CodePerNode | Method::TwoCodes) }
pub(super) fn key_material(root: &Path, method: Method, name: &str) -> Result<Vec<u8>, Rejected> {
    let path=Path::new(ACTIVE);
    if path.try_exists().map_err(|_| bad())? {
        let v=value(&trusted(path,262144)?)?;
        return match name {
            "signers.json" => encode(v.get("signers").ok_or_else(bad)?),
            "allowed_signers" | "revoked_keys" => Ok(text(&v,name)?.as_bytes().to_vec()),
            _ => Err(bad()),
        };
    }
    if replacement::credential_required(root,method)? {
        return Err(Rejected::new("recovery_active_credential_missing_owner_review_required"));
    }
    trusted(&Path::new("/etc/spudguard").join(name),262144)
}
fn current(root: &Path, method: Method) -> Result<Sha256Hex,Rejected> {
    if single_file(method) { return Ok(spud_proto::digest::sha256_hex(&trusted(destination(method),1024)?)); }
    Ok(spud_proto::digest::digest_value(&Value::Array(vec![
        value(&key_material(root,method,"signers.json")?)?,Value::from(String::from_utf8(key_material(root,method,"allowed_signers")?).map_err(|_| bad())?),
        Value::from(String::from_utf8(key_material(root,method,"revoked_keys")?).map_err(|_| bad())?),
    ])))
}
fn candidate_hash(method: Method, bytes: &[u8]) -> Result<Sha256Hex,Rejected> {
    if single_file(method) { return Ok(spud_proto::digest::sha256_hex(bytes)); }
    let v=value(bytes)?;
    Ok(spud_proto::digest::digest_value(&Value::Array(vec![v.get("signers").cloned().ok_or_else(bad)?,
        Value::from(text(&v,"allowed_signers")?),Value::from(text(&v,"revoked_keys")?),
    ])))
}
fn stage(p: &Pending) -> PathBuf { Path::new("/etc/spudguard/.enrollment").join(format!("recovery-{}",p.id)) }
fn stage_material(p: &Pending, bytes: &[u8]) -> Result<(),Rejected> {
    use std::os::unix::fs::{DirBuilderExt,MetadataExt};
    let dir=Path::new("/etc/spudguard/.enrollment");
    match std::fs::DirBuilder::new().mode(0o700).create(dir) {
        Ok(())=>crate::privfile::sync_parent(dir).map_err(|_| bad())?,
        Err(e) if e.kind()==std::io::ErrorKind::AlreadyExists=>{}, Err(_)=>return Err(bad()),
    }
    let m=std::fs::symlink_metadata(dir).map_err(|_| bad())?;
    if !m.is_dir() || m.file_type().is_symlink() || m.uid()!=0 || m.mode()&0o777!=0o700 {return Err(bad());}
    crate::privfile::create_private_file_excl(&stage(p),bytes).map_err(|_| bad())
}
/// Staged material is a copy, not custody. Journals keep its digest. A crash may
/// leave it behind in the root-only directory, which changes nothing.
fn discard_stage(p: &Pending) { let _ = std::fs::remove_file(stage(p)); }
fn signature_auth(profile: &Profile, digest: &Sha256Hex) -> Result<(),Rejected> {
    use spud_response::approval::SignatureVerifier;
    let config=profile.config.as_ref().ok_or_else(bad)?;
    if config.approver==Method::TwoCodes { return two_codes_auth(digest); }
    let pins=profile.pins()?;
    let namespace=match config.approver {Method::SshKey=>crate::ssh_key::DOCUMENTS,Method::OneHardwareKey=>crate::one_key::DOCUMENTS,_=>spud_response::namespace::REGISTRY};
    println!("Sign this exact recovery command digest: {digest}\nnamespace={namespace}");
    let line=crate::totp::terminal_line("Paste SignatureEnvelope JSON (an array of action and admin envelopes for sk), then press Enter:",65536)?;
    let now=crate::clock::Clock::wall_ms(&crate::clock::SystemClock)/1000;
    let v=value(line.as_bytes())?;
    let envelopes: Vec<SignatureEnvelope>=if config.approver==Method::HardwareKey {
        spud_proto::from_value(v).map_err(|_| bad())?
    } else {vec![spud_proto::from_value(v).map_err(|_| bad())?]};
    if config.approver==Method::SshKey {
        let policy=crate::plain_signers::SignerPolicy::parse(&key_material(&profile.root,config.approver,"allowed_signers")?)?.with_revoked(&key_material(&profile.root,config.approver,"revoked_keys")?)?;
        let second=PlainSecond {policy:&policy,now,config:profile.signer_config()};
        let verifier=crate::ssh_key::Verifier {policy:&policy,keys:&pins,second:&second,now};
        let [envelope]=envelopes.as_slice() else {return Err(bad());};
        verifier.verify(namespace,digest,envelope)?;
    } else {
        let policy=profile.signers()?;
        let second=profile.second(&policy,now);
        let verifier=Verifier {policy:&policy,keys:&pins,second:second.as_ref(),now};
        if config.approver==Method::OneHardwareKey {
            verifier.validate_one_key()?;
            let one=crate::one_key::OneKey {inner:&verifier,root:&profile.root};
            let [envelope]=envelopes.as_slice() else {return Err(bad());};
            one.verify(namespace,digest,envelope)?;
        } else {
            let mut classes=std::collections::BTreeSet::new();
            let mut identities=std::collections::BTreeSet::new();
            for e in &envelopes {
                let s=verifier.verify(namespace,digest,e)?;
                classes.insert(format!("{:?}",s.class)); identities.insert(s.key_identity);
            }
            if envelopes.len()!=2 || identities.len()!=2 || !classes.contains("Act") || !classes.contains("Admin") {return Err(Rejected::new("current_method_approval_required"));}
        }
    }
    Ok(())
}
/// The approver holds the secrets, so Admin signs the exact command digest there.
fn two_codes_auth(digest: &Sha256Hex) -> Result<(),Rejected> {
    use spud_response::approval::SignatureVerifier;
    let pins=crate::two_codes::load(Path::new(APPROVER_PINS))?;
    let now=crate::clock::Clock::wall_ms(&crate::clock::SystemClock)/1000;
    let request=spud_proto::canonical(&Value::Object(spud_proto::map_of([
        ("recovery",Value::from(digest.as_str())),("signed_at",Value::from(now)),("not_after",Value::from(now+90)),
    ]))).map_err(|_| bad())?;
    println!("Sign this exact recovery command digest: {digest}\nOn the approver, save this line to a root-owned file, then run sg-approver --sign admin FILE:\n{request}");
    let line=crate::totp::terminal_line("Within 90 seconds, paste its one-line envelope, then press Enter:",16384)?;
    let envelope: SignatureEnvelope=spud_proto::from_value(value(line.as_bytes())?).map_err(|_| bad())?;
    pins.verify(spud_response::two_codes::RECOVERY,digest,&envelope).map(|_| ())
}
fn auth(profile: &Profile, digest: &Sha256Hex, lock: &WriterLock) -> Result<(),Rejected> {
    // Callers hold writer.lock. TOTP shares that same lock, never reacquire it.
    if profile.config.as_ref().is_some_and(|c| c.approver==Method::CodePerNode) {
        let code=crate::totp::terminal_line("Enter the CURRENT authenticator code:",64)?;
        let now=crate::clock::Clock::wall_ms(&crate::clock::SystemClock)/1000;
        crate::totp::consume(&profile.root,Path::new("/etc/spudguard/totp.secret"),code.trim(),digest,now+90,now,lock)?;
        Ok(())
    } else {signature_auth(profile,digest)}
}
pub(super) fn command(profile: &Profile, verb: &str, now: i64, lock: &WriterLock) -> Result<(),Rejected> {
    crate::local::operator_session()?;
    let config=profile.config.as_ref().ok_or_else(bad)?;
    let method=config.approver;
    replacement::method_name(method)?;
    let pending=replacement::pending(&profile.root)?;
    if verb=="recovery-status" {
        println!("{}",pending.as_ref().map_or("no pending replacement".into(),|p| format!("{} pending since {}; activates after {}",p.id,p.at,p.at.saturating_add(86400))));
        return Ok(());
    }
    let nonce=crate::printed_recovery::command_nonce()?;
    let binding=spud_proto::digest::digest_value(&Value::Array(vec![Value::from("spudguard.recovery-command.v1"),Value::from(config.node.as_str()),Value::from(verb),Value::from(nonce.as_str()),pending.as_ref().map_or(Value::Null,|p|Value::from(p.id.as_str()))]));
    if matches!(verb,"recovery-cancel"|"recovery-activate") {
        let p=pending.ok_or(Rejected::new("recovery_not_pending"))?;
        if p.method!=method {return Err(Rejected::new("recovery_same_method_required"));}
        let actual=current(&profile.root,method)?;
        if verb=="recovery-cancel" {
            if actual!=p.old {return Err(Rejected::new("replacement_activation_started"));}
            auth(profile,&binding,lock)?;
            crate::local::audit(config,&format!("recovery-cancel:{}",p.id))?;
            replacement::finish(&profile.root,&p,false,now,lock)?;
            discard_stage(&p);
            println!("Replacement cancelled; old credential retained.");
        } else {
            spud_response::approval_methods::check_recovery_replacement(method,p.method,p.at,now)?;
            if actual!=p.old && actual!=p.new {return Err(bad());}
            crate::local::audit(config,&format!("recovery-activation:{}",p.id))?;
            if actual==p.old {
                let bytes=Zeroizing::new(crate::privfile::read_private_file_bounded(&stage(&p),262144).map_err(|_| bad())?);
                if candidate_hash(method,&bytes)?!=p.new {return Err(bad());}
                install(&p,&bytes)?;
            }
            replacement::finish(&profile.root,&p,true,now,lock)?;
            discard_stage(&p);
            println!("Replacement activated. All journals retained.");
        }
        return Ok(());
    }
    if pending.is_some() && verb!="recovery-release" {return Err(Rejected::new("recovery_pending_cancel_only"));}
    let dir=profile.root.join("printed-recovery");
    crate::printed_recovery::initialize(&dir,lock)?;
    match verb {
        "recovery-generate"|"recovery-regenerate"=>{
            let exists=crate::printed_recovery::has_list(&dir)?;
            if exists!=(verb=="recovery-regenerate") {return Err(Rejected::new(if exists {"recovery_regenerate_required"} else {"recovery_list_required"}));}
            auth(profile,&binding,lock)?;
            let now=crate::clock::Clock::wall_ms(&crate::clock::SystemClock)/1000;
            let codes=crate::printed_recovery::generate(&dir,now,lock,||crate::local::audit(config,"recovery-list-notification-queued"))?;
            println!("SpudGuard printed recovery list — {}\nKeep offline. One use per code. Release or same-method replacement only.",config.node);
            for (n,code) in codes.iter().enumerate() {println!("{:2}. {code}",n+1);}
        }
        "recovery-release"=>{
            let line=crate::totp::terminal_line("Exact current lease UUID:",64)?;
            let now=crate::clock::Clock::wall_ms(&crate::clock::SystemClock)/1000;
            let id=LeaseId::parse(line.trim()).map_err(|_|Rejected::new("cleanup_selector"))?;
            let plans=crate::recovery::scan_plans(&profile.root.join("plans"),lock)?;
            let journal=IntentJournal::open(&profile.root.join("intents"))?;
            crate::reconcile::startup_at(&profile.root,&journal.entries()?,&plans)?;
            let (c,_,digest)=restore(&profile.root,&journal)?.ok_or(Rejected::new("unknown_lease"))?;
            if c.lease_id!=id || c.mode!=LeaseMode::Lease || c.scope_nodes!=[config.node.clone()] || c.expires_at.is_none_or(|at|at<=now) {return Err(Rejected::new("recovery_exact_local_expiring_lease_required"));}
            if !plans.iter().any(|p| p.manifest_digest==digest) {return Err(Rejected::new("recovery_plan_required"));}
            let action=crate::printed_recovery::Action::Release {node:config.node.clone(),lease:id};
            let code=crate::totp::terminal_line("Printed recovery code:",64)?;
            let now=crate::clock::Clock::wall_ms(&crate::clock::SystemClock)/1000;
            if c.expires_at.is_none_or(|at|at<=now) {return Err(Rejected::new("recovery_exact_local_expiring_lease_required"));}
            crate::printed_recovery::consume(&dir,code.trim(),&action,now,lock,|d,ok|crate::local::audit(config,&format!("recovery-use:{d}:{ok}")))?.verify(&dir,&action,lock)?;
            crate::local::console_cleanup_locked(config,Some(line.trim()),lock)?;
        }
        "recovery-replace"=>{
            let next=crate::totp::terminal_line("Replacement method (totp, ssh-key, sk, sk-one, two-codes):",32)?;
            if matches!(next.trim(),"passkey-device"|"passkey-synced"|"passkey"|"printed") {return Err(Rejected::new("recovery_method_unsupported"));}
            if next.trim()!=replacement::method_name(method)? {return Err(Rejected::new("recovery_same_method_required"));}
            let bytes=material(profile,method)?;
            let p=Pending {id:binding,method,at:now,old:current(&profile.root,method)?,new:candidate_hash(method,&bytes)?};
            if p.new==p.old {return Err(Rejected::new("recovery_credential_unchanged"));}
            stage_material(&p,&bytes)?;
            let action=crate::printed_recovery::Action::Replace {node:config.node.clone(),method,credential:p.new.clone()};
            let code=crate::totp::terminal_line("Printed recovery code:",64)?;
            let now=crate::clock::Clock::wall_ms(&crate::clock::SystemClock)/1000;
            let used=crate::printed_recovery::consume(&dir,code.trim(),&action,now,lock,|d,ok|crate::local::audit(config,&format!("recovery-use:{d}:{ok}")))
                .and_then(|receipt| receipt.verify(&dir,&action,lock));
            if let Err(e)=used { discard_stage(&p); return Err(e); }
            replacement::publish(&profile.root,p,lock,||{crate::local::audit(config,"recovery-replacement-notification-queued")?;Ok(crate::clock::Clock::wall_ms(&crate::clock::SystemClock)/1000)})?;
            println!("Replacement pending for 24 hours. Old credential is cancel-only; new credential approves nothing.");
        }
        _=>return Err(Rejected::new("recovery_action_forbidden")),
    }
    Ok(())
}
fn material(profile: &Profile,method: Method) -> Result<Zeroizing<Vec<u8>>,Rejected> {
    if method==Method::CodePerNode {
        let secret=crate::printed_recovery::new_totp_secret()?;
        crate::totp::show_new_account(&profile.node,&secret);
        crate::totp::confirm_with_retries(&secret,"Enter the NEW app code to confirm pending replacement:",64,&mut crate::totp::terminal_line)?;
        return Ok(secret);
    }
    if method==Method::TwoCodes {
        // Public pins only. The replacement approver keeps its own secrets.
        let line=crate::totp::terminal_line("Paste the new approver's public pins from sg-approver --export-public:",1024)?;
        crate::two_codes::parse(line.trim().as_bytes())?;
        return Ok(Zeroizing::new(line.trim().as_bytes().to_vec()));
    }
    let line=crate::totp::terminal_line("Paste replacement public credential bundle JSON: {signers,allowed_signers,revoked_keys}:",131072)?;
    let v=value(line.as_bytes())?;
    exact(&v,&["signers","allowed_signers","revoked_keys"])?;
    let signers=v.get("signers").ok_or_else(bad)?;
    exact(signers,&["keys","ssh_keygen_sha256","gateway_mac"])?;
    let old=profile.signer_config()?;
    if text(signers,"ssh_keygen_sha256")?!=old.ssh_keygen_sha256.as_str() || text(signers,"gateway_mac")?!=old.gateway_mac {return Err(Rejected::new("recovery_binding_mismatch"));}
    // Validate the candidate with the same production verifier configuration checks.
    let pins=parse_pins(signers)?;
    if method==Method::SshKey {
        let policy=crate::plain_signers::SignerPolicy::parse(text(&v,"allowed_signers")?.as_bytes())?.with_revoked(text(&v,"revoked_keys")?.as_bytes())?;
        let second=PlainSecond {policy:&policy,now:0,config:profile.signer_config()};
        crate::ssh_key::Verifier {policy:&policy,keys:&pins,second:&second,now:0}.validate_config()?;
    } else {
        let policy=SignerPolicy::parse(text(&v,"allowed_signers")?.as_bytes())?.with_revoked(text(&v,"revoked_keys")?.as_bytes())?;
        let second=profile.second(&policy,0);
        let verifier=Verifier {policy:&policy,keys:&pins,second:second.as_ref(),now:0};
        verifier.validate_config()?;
        if method==Method::OneHardwareKey {verifier.validate_one_key()?;}
        else if !pins.iter().any(|p|p.class==KeyClass::Act) || !pins.iter().any(|p|p.class==KeyClass::Admin) || pins.iter().any(|p| !matches!(p.class,KeyClass::Act|KeyClass::Admin|KeyClass::Rel)) {return Err(Rejected::new("recovery_binding_mismatch"));}
    }
    Ok(Zeroizing::new(encode(&v)?))
}
fn parse_pins(v: &Value) -> Result<Vec<PinnedSigner>,Rejected> {
    let mut pins=vec![];
    for p in v.get("keys").and_then(Value::as_array).ok_or_else(bad)? {
        exact(p,&["id","principal","class","key_digest"])?;
        pins.push(PinnedSigner {id:text(p,"id")?.into(),principal:text(p,"principal")?.into(),
            class:spud_proto::from_value(p.get("class").cloned().ok_or_else(bad)?).map_err(|_|bad())?,
            key_digest:hex::decode(text(p,"key_digest")?).map_err(|_|bad())?.try_into().map_err(|_|bad())?});
    }
    Ok(pins)
}
fn install(p: &Pending,bytes: &[u8]) -> Result<(),Rejected> {
    atomic_install(destination(p.method),bytes)
}
pub(crate) fn atomic_install(target: &Path,bytes: &[u8]) -> Result<(),Rejected> {
    use std::os::unix::fs::{OpenOptionsExt,PermissionsExt};
    use std::io::Write;
    use std::os::unix::fs::{DirBuilderExt,MetadataExt};
    let staging=target.parent().ok_or_else(bad)?.join(".enrollment");
    match std::fs::DirBuilder::new().mode(0o700).create(&staging) {
        Ok(())=>crate::privfile::sync_parent(&staging).map_err(|_|bad())?,
        Err(e) if e.kind()==std::io::ErrorKind::AlreadyExists=>{},Err(_)=>return Err(bad()),
    }
    let m=std::fs::symlink_metadata(&staging).map_err(|_|bad())?;
    if !m.is_dir() || m.file_type().is_symlink() || m.uid()!=0 || m.mode()&0o777!=0o700 {return Err(bad());}
    let tmp=staging.join(format!("install-{}",crate::printed_recovery::command_nonce()?));
    // Interrupted publication reuses the verified staged material. A surviving
    // temporary inode is evidence, not an excuse to delete custody.
    let mut f=std::fs::OpenOptions::new().write(true).create_new(true).mode(0o600).custom_flags(nix::libc::O_NOFOLLOW).open(&tmp).map_err(|_|bad())?;
    #[cfg(debug_assertions)] crate::failure::point("replacement-inode-created");
    f.write_all(bytes).map_err(|_|bad())?;
    #[cfg(debug_assertions)] crate::failure::point("replacement-inode-written");
    let gid=match std::fs::symlink_metadata(target) {Ok(m) if m.uid()==0 && m.is_file() && !m.file_type().is_symlink()=>m.gid(),Ok(_)=>return Err(bad()),Err(e) if e.kind()==std::io::ErrorKind::NotFound=>crate::service_identity::resolve()?.1,Err(_)=>return Err(bad())};
    nix::unistd::fchown(&f,Some(nix::unistd::Uid::from_raw(0)),Some(nix::unistd::Gid::from_raw(gid))).map_err(|_|bad())?;
    f.set_permissions(std::fs::Permissions::from_mode(0o640)).map_err(|_|bad())?;
    f.sync_all().map_err(|_|bad())?;
    #[cfg(debug_assertions)] crate::failure::point("replacement-inode-fsynced");
    std::fs::rename(&tmp,target).map_err(|_|bad())?;
    #[cfg(debug_assertions)] crate::failure::point("replacement-renamed");
    crate::privfile::sync_parent(&tmp).map_err(|_|bad())?;
    crate::privfile::sync_parent(target).map_err(|_|bad())?;
    #[cfg(debug_assertions)] crate::failure::point("replacement-directory-fsynced");
    Ok(())
}

pub(crate) fn totp_pending(config: &crate::config::LocalConfig, bytes: &[u8], now: i64, lock: &WriterLock) -> Result<(),Rejected> {
    replacement::fence(&config.state_root)?;
    let p=Pending {id:crate::printed_recovery::command_nonce()?,method:Method::CodePerNode,at:now,
        old:current(&config.state_root,Method::CodePerNode)?,new:candidate_hash(Method::CodePerNode,bytes)?};
    stage_material(&p,bytes)?;
    replacement::publish(&config.state_root,p,lock,||{crate::local::audit(config,"totp-replacement-notification-queued")?;Ok(crate::clock::Clock::wall_ms(&crate::clock::SystemClock)/1000)})?;
    println!("Replacement pending for 24 hours. Old credential is cancel-only; use sg-verify --lease recovery-cancel or recovery-activate.");
    Ok(())
}
