//! Reuse enrolled executor credentials without granting quarantine admission.
use super::*;
use spud_response::approval::{SignatureVerifier, verify_approval};
use spud_response::approval_methods::{ApprovalMethod as Method, ApprovalAction};

pub struct HostApproval { profile: Profile }
impl HostApproval {
    /// No credentials consumed, no enrollment or publication.
    pub fn load() -> Result<Self, Rejected> {
        let config = crate::config::LocalConfig::load(Path::new(crate::config::DEFAULT_CONFIG))?;
        let host = Self { profile: Profile { root: config.state_root.clone(), node: config.node.clone(), config: Some(config),
            #[cfg(debug_assertions)] fixture: false } };
        if host.method() == Method::CodePerNode {
            use std::os::unix::fs::MetadataExt;
            let m = std::fs::symlink_metadata("/etc/spudguard/totp.secret").map_err(|_| Rejected::new("totp_secret_custody"))?;
            if !m.is_file() || m.file_type().is_symlink() || m.uid()!=0 || m.mode()&0o027!=0 || m.len()!=20 { return Err(Rejected::new("totp_secret_custody")); }
            NonceJournal::open(&host.profile.root.join("totp"))?;
        } else if host.method() == Method::TwoCodes {
            crate::two_codes::load(Path::new("/etc/spudguard/approver-public.json"))?;
        } else if matches!(host.method(),Method::HardwareKey|Method::OneHardwareKey|Method::SshKey) {
            host.profile.pins()?;
            recovery::key_material(&host.profile.root,host.method(),"allowed_signers")?;
        }
        Ok(host)
    }
    pub fn node(&self) -> &str { &self.profile.node }
    pub fn method(&self) -> Method { self.profile.approval_method() }
    /// Input callback executes under the existing writer lock and replacement fence.
    /// Codes never cross an argv, environment variable, or file boundary here.
    pub fn approve(&self, manifest: &ActionManifest,
        input: impl FnOnce(bool) -> Result<zeroize::Zeroizing<String>, Rejected>,
        signatures: impl FnOnce() -> Result<Vec<SignatureEnvelope>, Rejected>,
    ) -> Result<(), Rejected> {
        let p = &self.profile;
        let method = self.method();
        if !method.info().scope.permits(ApprovalAction::ReleasePromotion) { return Err(Rejected::new("recovery_only_method")); }
        if !method.info().available { return Err(Rejected::new("approval_method_unavailable")); }
        if manifest.scope_nodes != [self.node()] { return Err(Rejected::new("approval_host_mismatch")); }
        let lock = WriterLock::acquire_waiting(&p.root.join("writer.lock"))?;
        crate::replacement::fence(&p.root)?;
        let digest = manifest.digest().map_err(|_| Rejected::new("manifest_encoding"))?;
        let code = input(method == Method::CodePerNode)?;
        let now = crate::clock::Clock::wall_ms(&crate::clock::SystemClock) / 1000;
        check_time(manifest, now)?;
        if method == Method::CodePerNode {
            let a = crate::totp::consume(&p.root, Path::new("/etc/spudguard/totp.secret"), code.trim(), &digest, manifest.not_after, now, &lock)?;
            verify_approval(manifest, &a, &crate::totp::CustodyVerifier(&p.root))?;
        } else {
            let envelopes = signatures()?;
            let verify = |v: &dyn SignatureVerifier| -> Result<(), Rejected> {
                let selected = spud_response::approval_methods::SelectedVerifier { method, verifier: v };
                let expected = if method == Method::HardwareKey { 2 } else { 1 };
                if envelopes.len() != expected { return Err(Rejected::new("release_signature_count")); }
                if method == Method::HardwareKey {
                    let a = v.verify(spud_response::namespace::MANIFEST, &digest, envelopes.first().ok_or(Rejected::new("approval_input"))?)?;
                    let b = v.verify(spud_response::namespace::MANIFEST, &digest, envelopes.get(1).ok_or(Rejected::new("approval_input"))?)?;
                    if a.key_identity == b.key_identity || !((a.class == KeyClass::Act && b.class == KeyClass::Admin) || (b.class == KeyClass::Act && a.class == KeyClass::Admin)) { return Err(Rejected::new("release_signature_roles")); }
                } else {
                    let a = Approval { manifest_digest: digest.clone(), received_at: now, envelope: envelopes.first().ok_or(Rejected::new("approval_input"))?.clone() };
                    verify_approval(manifest, &a, &selected)?;
                }
                Ok(())
            };
            if method == Method::TwoCodes {
                verify(&crate::two_codes::load(Path::new("/etc/spudguard/approver-public.json"))?)?;
            } else {
                let pins = p.pins()?;
                if method == Method::SshKey {
                    let policy = crate::plain_signers::SignerPolicy::parse(&recovery::key_material(&p.root,method,"allowed_signers")?)?.with_revoked(&recovery::key_material(&p.root,method,"revoked_keys")?)?;
                    let second = PlainSecond { policy: &policy, now, config: p.signer_config() };
                    verify(&crate::ssh_key::Verifier {policy:&policy,keys:&pins,second:&second,now})?;
                } else {
                    let policy = p.signers()?;
                    let second = p.second(&policy, now);
                    let v = Verifier {policy:&policy,keys:&pins,second:second.as_ref(),now};
                    if method == Method::OneHardwareKey { verify(&crate::one_key::OneKey {inner:&v,root:&p.root})?; }
                    else { verify(&v)?; }
                }
            }
        }
        check_time(manifest, crate::clock::Clock::wall_ms(&crate::clock::SystemClock)/1000)?;
        // Existing exclusive nonce ledger: an uncertain write burns this request.
        use spud_response::admission::NonceLedger;
        let dir = p.root.join("release-nonces");
        use std::os::unix::fs::DirBuilderExt;
        match std::fs::DirBuilder::new().mode(0o700).create(&dir) {
            Ok(()) => crate::privfile::sync_parent(&dir).map_err(|_| Rejected::new("nonce_write_failed"))?,
            Err(e) if e.kind()==std::io::ErrorKind::AlreadyExists => {},
            Err(_) => return Err(Rejected::new("nonce_directory")),
        }
        NonceJournal::open(&dir)?.consume(manifest.manifest_id, &digest)
    }
}
fn check_time(m: &ActionManifest, now: i64) -> Result<(), Rejected> {
    if now < m.signed_at || now >= m.not_after || m.not_after.checked_sub(m.signed_at).is_none_or(|s| !(1..=90).contains(&s)) { return Err(Rejected::new("manifest_expired")); }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn release_codes_reuse_durable_executor_custody_binding_and_rate_limit() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::Builder::new().permissions(std::fs::Permissions::from_mode(0o700)).tempdir().unwrap();
        std::fs::create_dir(dir.path().join("totp")).unwrap();
        std::fs::set_permissions(dir.path().join("totp"),std::fs::Permissions::from_mode(0o700)).unwrap();
        let lock = WriterLock::acquire(&dir.path().join("writer.lock")).unwrap();
        // RFC6238 fixture enrollment, counter 1 at t=59; no host credential.
        let secret = b"12345678901234567890";
        let digest = spud_proto::digest::sha256_hex(b"promote release inventory on node.example.test");
        let consume = |code: &str, d: &Sha256Hex, now| crate::totp::consume_loaded(dir.path(),code,d,now+90,now,&lock,||Ok(zeroize::Zeroizing::new(secret.to_vec())));
        let a = consume("287082",&digest,59).unwrap();
        let verifier = crate::totp::CustodyVerifier(dir.path());
        verifier.verify(spud_response::namespace::MANIFEST,&digest,&a.envelope).unwrap();
        for binding in [b"other release".as_slice(),b"rollback",b"other host"] {
            assert_eq!(verifier.verify(spud_response::namespace::MANIFEST,&spud_proto::digest::sha256_hex(binding),&a.envelope).unwrap_err().code(),"approval_digest_mismatch");
            assert_eq!(consume("287082",&spud_proto::digest::sha256_hex(binding),59).unwrap_err().code(),"totp_replay");
        }
        assert_eq!(consume("287082",&digest,159).unwrap_err().code(),"totp_wrong");
        for n in 0..4 { assert_eq!(consume("wrong",&digest,159).unwrap_err().code(),if n==3 {"totp_locked"} else {"totp_wrong"}); }
        for e in std::fs::read_dir(dir.path().join("totp")).unwrap() {
            assert!(!String::from_utf8(std::fs::read(e.unwrap().path()).unwrap()).unwrap().contains("287082"));
        }
    }
}
