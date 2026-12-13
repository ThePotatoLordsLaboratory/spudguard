//! Local release ceremony using the executor's enrolled method and custody.
use crate::{error::{Result, ensure, rej}, release::Ctx, receipts::Draft, runner::{Runner, Mode}};
use spud_proto::{Sha256Hex, types::*};
use spud_response::approval_methods::Grade;
use std::{path::Path, io::{Read, Write, IsTerminal}};
use zeroize::Zeroizing;

/// Credential boundary, analogous to the pinned release SignatureVerifier.
/// Production uses only HostApproval; fixture implementations supply no host effects.
pub trait HostReleaseAuthority {
    fn node(&self) -> &str;
    fn method(&self) -> spud_response::approval_methods::ApprovalMethod;
    fn approve(&self, m: &ActionManifest, state: &Path) -> Result<()>;
}
impl HostReleaseAuthority for spud_execd::dispatch::release_approval::HostApproval {
    fn node(&self) -> &str { self.node() }
    fn method(&self) -> spud_response::approval_methods::ApprovalMethod { self.method() }
    fn approve(&self, m: &ActionManifest, state: &Path) -> Result<()> { ceremony(self,m,state) }
}

pub fn grade(s: &str) -> Result<Grade> {
    match s { "C"=>Ok(Grade::C), "B-"=>Ok(Grade::BMinus), "B"=>Ok(Grade::B), "B+"=>Ok(Grade::BPlus), "A-"=>Ok(Grade::AMinus), "A"=>Ok(Grade::A), _=>Err(rej("release_grade_invalid")) }
}
/// Existing manifest digest construction carries all release bindings. This is
/// never submitted as quarantine admission; target and recommendation are distinct.
fn manifest(verb: &str, id: &Sha256Hex, previous: &Sha256Hex, host: &str, now: i64) -> Result<ActionManifest> {
    spud_proto::types::text::token(host,255)?;
    ensure(matches!(verb,"promote"|"rollback"|"apply-remediation-proposal"), "release_action_invalid")?;
    Ok(spud_response::manifest::seal(ActionManifest {
        schema: spud_proto::types::manifest::MANIFEST_SCHEMA_V2.into(), manifest_id: ManifestId::new_v4(),
        kind: ManifestKind::Activate, containment_id: None, case_id: CaseId::new_v4(),
        recommendation_id: verb.into(), plan_digest: id.clone(), evidence_digest: previous.clone(),
        target_id: "local-release".into(), registry_serial: 0, registry_digest: Sha256Hex::zero(), policy_digest: Sha256Hex::zero(),
        level: QuarantineLevel::Q2, mode: LeaseMode::Lease, seconds: Some(90), scope_nodes: vec![host.into()],
        layers: vec![Layer::BridgeNft], allowances_digest: Sha256Hex::zero(), preserve: Default::default(), remediation: None,
        signed_at: now, not_after: now.checked_add(90).ok_or_else(|| rej("manifest_time"))?, confirm_code: String::new(),
    })?)
}
/// Future remediation package calls this same ceremony with its exact proposal digest.
/// This function approves only; it performs no remediation or release effects.
pub fn approve_remediation_proposal(host: &spud_execd::dispatch::release_approval::HostApproval, proposal: &Sha256Hex, state: &Path, now: i64) -> Result<()> {
    let m = manifest("apply-remediation-proposal", proposal, &Sha256Hex::zero(), host.node(), now)?;
    ceremony(host, &m, state)
}
fn read_line<R: Read>(mut input: R, max: usize) -> Result<Zeroizing<String>> {
    let mut out = Zeroizing::new(String::new());
    for _ in 0..=max {
        let mut b = [0];
        if input.read(&mut b).map_err(|e| rej(if e.kind()==std::io::ErrorKind::TimedOut {"manifest_expired"} else {"approval_input"}))? == 0 { break; }
        let b = b.first().copied().ok_or_else(|| rej("approval_input"))?;
        if b == b'\n' { return Ok(out); }
        ensure(b.is_ascii() && out.len() < max, "approval_input")?;
        out.push(char::from(b));
    }
    ensure(!out.is_empty(), "approval_input")?;
    Ok(out)
}
struct TimedInput<T> { source: T, deadline: std::time::Instant }
impl<T: Read + std::os::fd::AsFd> Read for TimedInput<T> {
    fn read(&mut self, bytes: &mut [u8]) -> std::io::Result<usize> {
        use nix::poll::{PollFd, PollFlags, PollTimeout};
        let remaining = self.deadline.saturating_duration_since(std::time::Instant::now());
        if remaining.is_zero() { return Err(std::io::ErrorKind::TimedOut.into()); }
        let timeout = PollTimeout::try_from(remaining.as_millis().min(90_000) as u32).map_err(std::io::Error::other)?;
        let mut fds = [PollFd::new(self.source.as_fd(),PollFlags::POLLIN)];
        if nix::poll::poll(&mut fds,timeout).map_err(std::io::Error::other)? == 0 { return Err(std::io::ErrorKind::TimedOut.into()); }
        self.source.read(bytes)
    }
}
fn input(secret: bool, deadline: std::time::Instant) -> Result<Zeroizing<String>> {
    // Terminal input uses the controlling terminal; pipes use stdin. Restore echo
    // before propagating any input error. The buffer is zeroized on every exit.
    if std::io::stdin().is_terminal() {
        let tty = std::fs::OpenOptions::new().read(true).write(true).open("/dev/tty").map_err(|_| rej("approval_input"))?;
        use nix::sys::termios::{self, LocalFlags, SetArg};
        let original = termios::tcgetattr(&tty).map_err(|_| rej("approval_input"))?;
        let mut hidden = original.clone();
        hidden.local_flags.remove(LocalFlags::ECHO);
        termios::tcsetattr(&tty, SetArg::TCSANOW, &hidden).map_err(|_| rej("approval_input"))?;
        let result = read_line(TimedInput { source: &tty, deadline }, if secret {6} else {1});
        let restored = termios::tcsetattr(&tty, SetArg::TCSANOW, &original).map_err(|_| rej("approval_input"));
        restored?;
        result
    } else { read_line(TimedInput { source: std::io::stdin(), deadline }, if secret {6} else {1}) }
}
fn ceremony(host: &spud_execd::dispatch::release_approval::HostApproval, m: &ActionManifest, state: &Path) -> Result<()> {
    eprintln!("Approve {} release {} previous {} host {}", m.recommendation_id, m.plan_digest, m.evidence_digest, host.node());
    let path = state.join("release-signatures").join(format!("{}.json", m.plan_digest));
    if host.method() != spud_response::approval_methods::ApprovalMethod::CodePerNode {
        eprintln!("Manifest: {}", String::from_utf8_lossy(&spud_response::manifest::canonical_bytes(m)?));
        eprintln!("Sign digest {} in namespace {}; write envelope array to {}; press Enter.", m.digest()?, spud_response::namespace::MANIFEST, path.display());
    } else { eprintln!("Enter current authenticator code:"); }
    std::io::stderr().flush().map_err(|_| rej("approval_input"))?;
    // Avoid holding a writer lock forever on an abandoned terminal.
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(90);
    let result = host.approve(m, |secret| input(secret, deadline).map_err(|e| spud_proto::Rejected::new(e.code())), || {
        let raw = spud_store::fs::read_private_file_bounded(&path,65536,spud_store::fs::ModeRule::OwnerOnly).map_err(|_| spud_proto::Rejected::new("release_signature_missing"))?;
        spud_proto::from_slice(&raw,&spud_proto::strict::Limits::MANIFEST).map_err(|_| spud_proto::Rejected::new("approval_input"))
    });
    Ok(result?)
}
pub(crate) fn describe<R: Runner>(ctx: &Ctx<'_,R>, d: &mut Draft) -> Result<()> {
    if !ctx.cfg.host_release_approval() {
        d.set("approval_mode", "pinned-keys"); d.set("approval_method", "Two hardware keys"); d.set("approval_grade", "A");
        d.set("approval_enrolled", !ctx.cfg.trusted_release_signers.is_empty());
        return Ok(());
    }
    d.set("approval_mode", "host-method");
    let loaded;
    let host: &dyn HostReleaseAuthority = if let Some(h) = ctx.host_release_authority { h } else {
        loaded = match spud_execd::dispatch::release_approval::HostApproval::load() {
            Ok(h) => h, Err(e) => { d.set("approval_enrolled",false); return Err(e.into()); }
        };
        &loaded
    };
    d.set("approval_enrolled",true); d.set("approval_method",host.method().info().name);
    d.set("approval_grade",spud_proto::to_value(&host.method().info().grade)?);
    d.set("approval_host",host.node());
    Ok(())
}
pub(crate) fn approve_release_switch<R: Runner>(ctx: &mut Ctx<'_,R>, d: &mut Draft, from: Option<&Path>, to: &Path, id: Option<&Sha256Hex>) -> Result<()> {
    d.set("approval_mode", "host-method");
    let loaded;
    let host: &dyn HostReleaseAuthority = if let Some(host) = ctx.host_release_authority { host } else {
    loaded = match spud_execd::dispatch::release_approval::HostApproval::load() {
        Ok(h)=>h, Err(e)=>{ d.set("approval_enrolled",false); return Err(e.into()); }
    };
    &loaded
    };
    let method = host.method();
    d.set("approval_method", method.info().name);
    d.set("approval_grade", spud_proto::to_value(&method.info().grade)?);
    d.set("approval_enrolled",true);
    ensure(method.info().scope.permits(spud_response::approval_methods::ApprovalAction::ReleasePromotion),"recovery_only_method")?;
    ensure(method.info().available,"approval_method_unavailable")?;
    if let Some(min) = ctx.cfg.release_approval.as_ref().and_then(|a| a.minimum_grade.as_deref()) { ensure(method.info().grade >= grade(min)?,"release_grade_too_low")?; }
    if ctx.runner.mode() == Mode::DryRun { return Ok(()); }
    // An original pre-release tree is also bound by its inventory digest.
    let id = match id { Some(id)=>id.clone(), None=>ctx.runner.inventory(to,true)?.digest() };
    let previous = match from { Some(p)=>ctx.runner.inventory(p,true)?.digest(), None=>Sha256Hex::zero() };
    let m = manifest(d.kind, &id, &previous, host.node(), ctx.runner.now_unix() as i64)?;
    d.set("approval_digest",m.digest()?.as_str());
    d.set("approval_manifest",spud_proto::to_value(&m)?);
    d.set("approval_host",host.node());
    host.approve(&m,&ctx.cfg.paths.state_dir)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn release_manifest_binds_verb_inventory_previous_host_nonce_and_freshness() {
        let id = spud_proto::digest::sha256_hex(b"release");
        let prev = spud_proto::digest::sha256_hex(b"previous");
        let m = manifest("promote",&id,&prev,"node.example.test",3000).unwrap();
        let digest = m.digest().unwrap();
        for field in 0..6 {
            let mut changed = m.clone();
            match field {
                0=>changed.recommendation_id="rollback".into(),
                1=>changed.plan_digest=Sha256Hex::zero(),
                2=>changed.evidence_digest=Sha256Hex::zero(),
                3=>changed.scope_nodes=vec!["other.example.test".into()],
                4=>changed.not_after-=1,
                _=>changed.manifest_id=ManifestId::new_v4(),
            }
            assert_ne!(changed.digest().unwrap(),digest);
        }
        let raw = spud_response::manifest::canonical_bytes(&m).unwrap();
        assert!(spud_response::two_codes::action_request(&raw,3000).is_ok());
        assert!(spud_response::two_codes::action_request(&raw,3090).is_err());
    }
    #[test]
    fn abandoned_input_refuses_expired_without_waiting_or_echoing() {
        let (read, _write)=nix::unistd::pipe().unwrap();
        let input=TimedInput {source:std::fs::File::from(read),deadline:std::time::Instant::now()};
        assert_eq!(read_line(input,6).unwrap_err().code(),"manifest_expired");
    }
    #[test]
    fn grades_scope_config_and_secret_input_are_bounded() {
        use spud_response::approval_methods::{ApprovalAction, ApprovalMethod};
        assert!(!ApprovalMethod::PrintedList.info().scope.permits(ApprovalAction::ReleasePromotion));
        assert!(grade("A").unwrap()>ApprovalMethod::CodePerNode.info().grade);
        assert!(grade("B-").unwrap()<ApprovalMethod::CodePerNode.info().grade);
        for mode in ["none","skip","unknown"] {
            assert!(crate::config::Config::from_toml(&format!("[release_approval]\nmode = \"{mode}\"\n")).is_err());
        }
        assert!(crate::config::Config::from_toml("[release_approval]\nmode = \"host-method\"\nminimum_grade = \"B-\"\n").unwrap().host_release_approval());
        assert_eq!(&**read_line(&b"123456\n"[..],6).unwrap(),"123456");
        let e = read_line(&b"1234567\n"[..],6).unwrap_err();
        assert_eq!(e.code(),"approval_input");
        assert!(!e.to_string().contains("123456"));
    }
}
