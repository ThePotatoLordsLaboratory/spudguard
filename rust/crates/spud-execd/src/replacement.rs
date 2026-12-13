//! Append-only replacement custody. No credential approval or signature authority.
use crate::{privfile, recovery::WriterLock};
use spud_proto::{Rejected, Sha256Hex, Value};
use spud_response::approval_methods::{ApprovalMethod, check_recovery_replacement};
use std::path::Path;
fn bad() -> Rejected { Rejected::new("replacement_state_uncertain") }
fn text<'a>(v: &'a Value, key: &str) -> Result<&'a str, Rejected> {
    v.get(key).and_then(Value::as_str).ok_or_else(bad)
}
pub(crate) fn method_name(method: ApprovalMethod) -> Result<&'static str, Rejected> {
    match method {
        ApprovalMethod::CodePerNode => Ok("totp"),
        ApprovalMethod::SshKey => Ok("ssh-key"),
        ApprovalMethod::HardwareKey => Ok("sk"),
        ApprovalMethod::OneHardwareKey => Ok("sk-one"),
        ApprovalMethod::TwoCodes => Ok("two-codes"),
        _ => Err(Rejected::new("recovery_method_unsupported")),
    }
}
#[derive(Clone, Debug)]
pub(crate) struct Pending {
    pub id: Sha256Hex,
    pub method: ApprovalMethod,
    pub at: i64,
    pub old: Sha256Hex,
    pub new: Sha256Hex,
}
struct State { events: Vec<Value>, pending: Option<Pending>, activated: std::collections::BTreeSet<&'static str> }
fn load(root: &Path) -> Result<State, Rejected> {
    let dir = root.join("replacements");
    match std::fs::symlink_metadata(&dir) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(State { events: vec![], pending: None, activated: Default::default() }),
        Err(_) => return Err(bad()),
        Ok(_) => { crate::journal::NonceJournal::open(&dir)?; }
    }
    let mut paths = std::collections::BTreeMap::new();
    for (n,e) in std::fs::read_dir(&dir).map_err(|_| bad())?.enumerate() {
        if n >= 4096 { return Err(bad()); }
        let e=e.map_err(|_| bad())?;
        let name=e.file_name().to_str().ok_or_else(bad)?.to_owned();
        let seq=name.parse::<usize>().map_err(|_| bad())?;
        if name != seq.to_string() || paths.insert(seq,e.path()).is_some() { return Err(bad()); }
    }
    let mut state=State {events:vec![],pending:None,activated:Default::default()};
    for (seq,path) in paths {
        if seq != state.events.len()+1 { return Err(bad()); }
        let raw=privfile::read_private_file_bounded(&path,4096).map_err(|_| bad())?;
        let v=spud_response::intent::decode_state(&raw)?;
        let id=Sha256Hex::parse(text(&v,"id")?).map_err(|_| bad())?;
        match text(&v,"event")? {
            "pending" => {
                if state.pending.is_some() { return Err(bad()); }
                let method=ApprovalMethod::from_config(Some(text(&v,"method")?))?;
                method_name(method)?;
                state.pending=Some(Pending {id,method,at:v.get("at").and_then(Value::as_i64).ok_or_else(bad)?,
                    old:Sha256Hex::parse(text(&v,"old")?).map_err(|_| bad())?,new:Sha256Hex::parse(text(&v,"new")?).map_err(|_| bad())?});
            }
            "cancel" | "activate" => {
                if state.pending.as_ref().is_none_or(|p| p.id != id) { return Err(bad()); }
                if text(&v,"event")?=="activate" {
                    let p=state.pending.as_ref().ok_or_else(bad)?;
                    state.activated.insert(method_name(p.method)?);
                }
                state.pending=None;
            }
            _ => return Err(bad()),
        }
        state.events.push(v);
    }
    Ok(state)
}
fn append(root: &Path, state: &State, v: Value, lock: &WriterLock) -> Result<(),Rejected> {
    if state.events.len()>=4096 {return Err(Rejected::new("replacement_capacity"));}
    let dir=root.join("replacements");
    let _ = lock;
    use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
    match std::fs::DirBuilder::new().mode(0o700).create(&dir) {
        Ok(()) => {
            let f=std::fs::OpenOptions::new().read(true).custom_flags(nix::libc::O_DIRECTORY|nix::libc::O_NOFOLLOW).open(&dir).map_err(|_| bad())?;
            crate::service_identity::inherit(&f,root).map_err(|_| bad())?;
            privfile::sync_parent(&dir).map_err(|_| bad())?;
        }
        Err(e) if e.kind()==std::io::ErrorKind::AlreadyExists=>{},
        Err(_)=>return Err(bad()),
    }
    crate::journal::NonceJournal::open(&dir)?;
    privfile::create_private_file_excl(&dir.join((state.events.len()+1).to_string()),&spud_response::intent::encode_state(&v)?)
        .map_err(|_| bad())
}
/// Activation history prevents missing published material reviving retired pins.
pub(crate) fn credential_required(root: &Path, method: ApprovalMethod) -> Result<bool,Rejected> {
    Ok(load(root)?.activated.contains(method_name(method)?))
}
pub(crate) fn pending(root: &Path) -> Result<Option<Pending>,Rejected> { Ok(load(root)?.pending) }
pub(crate) fn fence(root: &Path) -> Result<(),Rejected> {
    if pending(root)?.is_some() { Err(Rejected::new("recovery_pending_cancel_only")) } else { Ok(()) }
}
pub(crate) fn publish(root: &Path, mut p: Pending, lock: &WriterLock, notify: impl FnOnce()->Result<i64,Rejected>) -> Result<(),Rejected> {
    let state=load(root)?;
    if state.pending.is_some() { return Err(Rejected::new("recovery_already_pending")); }
    if state.events.len()>=4095 {return Err(Rejected::new("replacement_capacity"));}
    method_name(p.method)?;
    p.at = notify()?;
    append(root,&state,Value::Object(spud_proto::map_of([
        ("event",Value::from("pending")),("id",Value::from(p.id.as_str())),("method",Value::from(method_name(p.method)?)),
        ("at",Value::from(p.at)),("old",Value::from(p.old.as_str())),("new",Value::from(p.new.as_str())),
    ])),lock)
}
pub(crate) fn finish(root: &Path, p: &Pending, activate: bool, now: i64, lock: &WriterLock) -> Result<(),Rejected> {
    let state=load(root)?;
    if state.pending.as_ref().is_none_or(|s| s.id != p.id) { return Err(bad()); }
    if activate { check_recovery_replacement(p.method,p.method,p.at,now)?; }
    append(root,&state,Value::Object(spud_proto::map_of([
        ("event",Value::from(if activate {"activate"} else {"cancel"})),("id",Value::from(p.id.as_str())),
    ])),lock)
}

#[cfg(debug_assertions)]
pub(crate) fn crash_fixture(root: &Path,verb: &str,lock: &WriterLock) -> Result<(),Rejected> {
    let config=crate::config::LocalConfig {
        approver:ApprovalMethod::CodePerNode,gateway_mac:String::new(),digest:Sha256Hex::zero(),static_pin:Sha256Hex::zero(),
        node:"hv2.example.test".into(),state_root:root.to_path_buf(),qualification_digest:Sha256Hex::zero(),document_wait_seconds:0, circuit_breaker: crate::config::BreakerSetting::Off,
    };
    let prepare=verb.strip_prefix("recovery-prepare-");
    let operation=prepare.or_else(||verb.strip_prefix("recovery-")).ok_or_else(bad)?;
    let dir=root.join("printed-recovery");
    let p=Pending {id:Sha256Hex::zero(),method:ApprovalMethod::CodePerNode,at:0,
        old:spud_proto::digest::sha256_hex(b"old"),new:spud_proto::digest::sha256_hex(b"new")};
    if prepare.is_some() {
        if operation=="consume" {
            crate::printed_recovery::initialize(&dir,lock)?;
            let codes=crate::printed_recovery::generate(&dir,0,lock,||crate::local::audit(&config,"recovery-list-notification-queued"))?;
            privfile::create_private_file_excl(&root.join("fixture-code"),codes.first().ok_or_else(bad)?.as_bytes()).map_err(|_|bad())?;
        }
        if matches!(operation,"cancel"|"activate") {publish(root,p,lock,||{crate::local::audit(&config,"recovery-replacement-notification-queued")?;Ok(0)})?;}
        if operation=="activate" {privfile::create_private_file_excl(&root.join("active.credential"),b"old").map_err(|_|bad())?;}
        return Ok(());
    }
    match operation {
        "consume"=>{
            let code=zeroize::Zeroizing::new(privfile::read_private_file_bounded(&root.join("fixture-code"),128).map_err(|_|bad())?);
            let action=crate::printed_recovery::Action::Replace {node:"hv2.example.test".into(),method:p.method,credential:p.new};
            crate::printed_recovery::consume(&dir,std::str::from_utf8(&code).map_err(|_|bad())?,&action,100,lock,|d,ok|crate::local::audit(&config,&format!("recovery-use:{d}:{ok}")))?;
        }
        "pending"=>publish(root,p,lock,||{crate::local::audit(&config,"recovery-replacement-notification-queued")?;Ok(0)})?,
        "cancel"=>{crate::local::audit(&config,&format!("recovery-cancel:{}",p.id))?;finish(root,&p,false,100,lock)?;},
        "activate"=>{
            crate::local::audit(&config,&format!("recovery-activation:{}",p.id))?;
            crate::dispatch::flow::recovery::atomic_install(&root.join("active.credential"),b"new")?;
            finish(root,&p,true,86400,lock)?;
        }
        _=>return Err(bad()),
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;
    fn fixture()->(tempfile::TempDir,WriterLock) {
        let d=tempfile::Builder::new().permissions(std::fs::Permissions::from_mode(0o700)).tempdir().unwrap();
        let l=WriterLock::acquire(&d.path().join("writer.lock")).unwrap(); (d,l)
    }
    fn request(method: ApprovalMethod)->Pending {
        Pending {id:Sha256Hex::zero(),method,at:100,old:spud_proto::digest::sha256_hex(b"old"),new:spud_proto::digest::sha256_hex(b"new")}
    }
    #[test]
    fn pending_notification_before_publication_restart_full_wait_and_cancellation() {
        for method in [ApprovalMethod::CodePerNode,ApprovalMethod::SshKey,ApprovalMethod::HardwareKey,ApprovalMethod::OneHardwareKey] {
            let(d,l)=fixture(); let p=request(method);
            assert!(publish(d.path(),p.clone(),&l,||Err(bad())).is_err());
            assert!(pending(d.path()).unwrap().is_none());
            publish(d.path(),p.clone(),&l,||Ok(100)).unwrap();
            assert!(fence(d.path()).is_err());
            assert!(publish(d.path(),p.clone(),&l,||Ok(100)).is_err());
            drop(l);let l=WriterLock::acquire(&d.path().join("writer.lock")).unwrap();
            assert_eq!(pending(d.path()).unwrap().unwrap().at,100);
            for now in [99,100,86499] {assert!(finish(d.path(),&p,true,now,&l).is_err());}
            finish(d.path(),&p,false,101,&l).unwrap();
            assert!(pending(d.path()).unwrap().is_none());
            assert!(!credential_required(d.path(),method).unwrap());
            assert!(finish(d.path(),&p,true,86500,&l).is_err());
            publish(d.path(),p.clone(),&l,||Ok(100)).unwrap();
            finish(d.path(),&p,true,86500,&l).unwrap();
            assert!(fence(d.path()).is_ok());
            assert!(credential_required(d.path(),method).unwrap());
            assert_eq!(std::fs::read_dir(d.path().join("replacements")).unwrap().count(),4);
        }
    }
    #[test]
    fn unsupported_and_torn_state_fail_closed() {
        let(d,l)=fixture();
        for method in [ApprovalMethod::DevicePasskey,ApprovalMethod::SyncedPasskey,ApprovalMethod::PrintedList] {
            assert!(publish(d.path(),request(method),&l,||Ok(100)).is_err());
        }
        publish(d.path(),request(ApprovalMethod::CodePerNode),&l,||Ok(100)).unwrap();
        privfile::create_private_file_excl(&d.path().join("replacements/2"),b"torn").unwrap();
        assert!(pending(d.path()).is_err());assert!(fence(d.path()).is_err());
    }
}
