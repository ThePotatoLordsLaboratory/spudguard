//! Synthetic signed authenticator flags do NOT demonstrate hardware gestures.
use super::*;

include!("sshsig_review_regressions.rs");
use base64::Engine as _;
use sshsig::*;
use std::os::unix::fs::{PermissionsExt, symlink};
const NOW: i64 = 1_793_664_000; // 2026-11-03T00:00:00Z, trusted synthetic time.
/// The digest of this host's own `ssh-keygen`: every host has its own build of it. The adapter still
/// compares it with what it is about to run, and the negative tests still give it a wrong one.
fn host_ssh_keygen_pin() -> [u8; 32] {
    Sha256::digest(fs::read(crate::paths::SSH_KEYGEN).unwrap()).into()
}
/// The custody to expect where these tests run. In the nested sandbox (only this uid is mapped) it is
/// the fixture's; outside any user namespace, as in hosted CI, it is the real one, root's. Anywhere
/// else is refused.
fn host_custody() -> Custody {
    let uid = nix::unistd::geteuid().to_string();
    let map = fs::read_to_string("/proc/self/uid_map").unwrap();
    match map.split_whitespace().collect::<Vec<_>>().as_slice() {
        [inside, "0", "1"] if *inside == uid => Custody::SandboxFixture,
        ["0", "0", "4294967295"] => Custody::Root,
        other => panic!("these tests know no custody for the uid map {other:?}"),
    }
}
fn temp() -> tempfile::TempDir {
    tempfile::Builder::new().permissions(fs::Permissions::from_mode(0o700)).tempdir().unwrap()
}
fn fixture(p256: bool, namespace: &str, hash_alg: HashAlg, flags: u8, counter: u32) -> (Envelope, Vec<u8>) {
    fixture_message(p256, namespace, hash_alg, flags, counter, b"private synthetic adapter fixture\0\n".to_vec())
}
fn fixture_message(
    p256: bool,
    namespace: &str,
    hash_alg: HashAlg,
    flags: u8,
    counter: u32,
    message: Vec<u8>,
) -> (Envelope, Vec<u8>) {
    let t = signed_data(namespace.as_bytes(), hash_alg, &hash_alg.digest(&message));
    let a = authenticator_payload(SK_APPLICATION, flags, counter, &t);
    let (public_key, signature) = if p256 {
        use p256::ecdsa::signature::Signer as _;
        let sk = p256::ecdsa::SigningKey::from_slice(&[17; 32]).unwrap();
        let sig: p256::ecdsa::Signature = sk.sign(&a);
        let (r, s) = sig.split_bytes();
        (
            SkPublicKey::EcdsaP256 {
                point: sk.verifying_key().to_sec1_point(false).as_bytes().try_into().unwrap(),
                application: SK_APPLICATION.into(),
            },
            SkSignature::EcdsaP256 { r: r.into(), s: s.into(), flags, counter },
        )
    } else {
        use signature::Signer as _;
        let sk = ed25519_dalek::SigningKey::from_bytes(&[13; 32]);
        (
            SkPublicKey::Ed25519 { key: sk.verifying_key().to_bytes(), application: SK_APPLICATION.into() },
            SkSignature::Ed25519 { signature: sk.sign(&a).to_bytes(), flags, counter },
        )
    };
    (
        Envelope {
            public_key_blob: public_key.to_blob(),
            public_key,
            namespace: namespace.into(),
            hash_alg,
            signature,
        },
        message,
    )
}
fn row(env: &Envelope, principals: &str, options: &str) -> String {
    format!(
        "{principals} {options} {} {} ignored-comment\n",
        env.public_key.algorithm(),
        base64::engine::general_purpose::STANDARD.encode(&env.public_key_blob)
    )
}
fn policy(env: &Envelope) -> SignerPolicy {
    SignerPolicy::parse(
        row(env, "fixture@spudguard", "namespaces=\"manifest@spudguard,registry@spudguard\"").as_bytes(),
    )
    .unwrap()
}
fn signer(e: &Envelope, m: &[u8], p: &SignerPolicy) -> VerifiedSigner {
    p.authorize(&sshsig::verify(e, &e.namespace, m, FlagPolicy::OWNER).unwrap(), "fixture@spudguard", &e.namespace, NOW)
        .unwrap()
}
fn expected(s: &VerifiedSigner) -> ExpectedContext {
    ExpectedContext {
        principal: s.principal.clone(),
        namespace: s.namespace.clone(),
        key_digest: s.key_digest,
        policy_generation: s.policy_generation,
        hash_alg: s.hash_alg,
        message_digest: s.message_digest.clone(),
    }
}
fn local<'a>(s: &VerifiedSigner, p: &'a SignerPolicy, work: &Path, cancelled: &'a AtomicBool) -> LocalVerifier<'a> {
    let mut v = LocalVerifier::new(
        expected(s),
        p,
        NOW,
        work,
        host_ssh_keygen_pin(),
        Duration::from_secs(2),
        cancelled,
    )
    .unwrap();
    v.custody = host_custody();
    v
}
#[test]
fn real_openssh_both_sk_algorithms_hashes_and_namespaces() {
    spud_response::denylist::enable_test_site();
    for p256 in [false, true] {
        for ns in ["manifest@spudguard", "registry@spudguard"] {
            for hash in [HashAlg::Sha256, HashAlg::Sha512] {
                let (env, m) = fixture(p256, ns, hash, 5, 42);
                let sig = armor(&env.to_bytes());
                assert_eq!(Envelope::from_armored(sig.as_bytes()).unwrap(), env);
                let p = policy(&env);
                let s = signer(&env, &m, &p);
                let work = temp();
                let cancel = AtomicBool::new(false);
                let verifier = local(&s, &p, work.path(), &cancel);
                verifier.verify(sig.as_bytes(), &m, &s).unwrap();
                assert_eq!(fs::read_dir(work.path()).unwrap().count(), 0);
            }
        }
    }
}
#[test]
fn original_bytes_and_all_trusted_context_fields_are_bound() {
    spud_response::denylist::enable_test_site();
    let (env, m) = fixture(false, "manifest@spudguard", HashAlg::Sha512, 5, 3);
    let p = policy(&env);
    let s = signer(&env, &m, &p);
    let work = temp();
    let cancel = AtomicBool::new(false);
    let v = local(&s, &p, work.path(), &cancel);
    let sig = armor(&env.to_bytes());
    for field in ["principal", "namespace", "key", "generation", "hash", "message", "algorithm", "flags", "counter"] {
        let mut bad = s.clone();
        match field {
            "principal" => bad.principal = "other".into(),
            "namespace" => bad.namespace = "registry@spudguard".into(),
            "key" => bad.key_digest[0] ^= 1,
            "generation" => bad.policy_generation[0] ^= 1,
            "hash" => bad.hash_alg = HashAlg::Sha256,
            "message" => bad.message_digest[0] ^= 1,
            "algorithm" => bad.algorithm = ALG_SK_ECDSA_P256,
            "flags" => bad.flags = 1,
            _ => bad.counter += 1,
        }
        assert!(v.verify(sig.as_bytes(), &m, &bad).is_err(), "{field}");
    }
    assert!(v.verify(sig.as_bytes(), b"changed", &s).is_err());
    assert!(v.verify(format!("{sig}\n").as_bytes(), &m, &s).is_err());
    let mut e = env.clone();
    if let SkSignature::Ed25519 { signature, .. } = &mut e.signature {
        signature[0] ^= 1;
    }
    assert!(v.verify(armor(&e.to_bytes()).as_bytes(), &m, &s).is_err());
    let mut wrong = expected(&s);
    wrong.namespace = "registry@spudguard".into();
    let v = LocalVerifier::new(
        wrong,
        &p,
        NOW,
        work.path(),
        host_ssh_keygen_pin(),
        Duration::from_secs(2),
        &cancel,
    )
    .unwrap();
    assert!(v.verify(sig.as_bytes(), &m, &s).is_err());
    assert_eq!(fs::read_dir(work.path()).unwrap().count(), 0);
}
#[test]
fn independent_real_openssh_rejects_mutations_even_bypassing_in_process_checks() {
    spud_response::denylist::enable_test_site();
    for p256 in [false, true] {
        let (env, m) = fixture(p256, "manifest@spudguard", HashAlg::Sha512, 5, 3);
        let p = policy(&env);
        let s = signer(&env, &m, &p);
        let work = temp();
        let cancel = AtomicBool::new(false);
        let v = local(&s, &p, work.path(), &cancel);
        for fault in ["signature", "message", "key", "namespace", "counter", "up"] {
            let mut bad = env.clone();
            let mut msg = m.clone();
            match fault {
                "signature" => match &mut bad.signature {
                    SkSignature::Ed25519 { signature, .. } => signature[0] ^= 1,
                    SkSignature::EcdsaP256 { r, .. } => r[0] ^= 1,
                },
                "message" => msg[0] ^= 1,
                "key" => {
                    bad.public_key = fixture(!p256, "manifest@spudguard", HashAlg::Sha512, 5, 3).0.public_key;
                    bad.public_key_blob = bad.public_key.to_blob();
                }
                "namespace" => bad.namespace = "registry@spudguard".into(),
                "counter" => match &mut bad.signature {
                    SkSignature::Ed25519 { counter, .. } | SkSignature::EcdsaP256 { counter, .. } => *counter += 1,
                },
                _ => match &mut bad.signature {
                    SkSignature::Ed25519 { flags, .. } | SkSignature::EcdsaP256 { flags, .. } => *flags ^= 1,
                },
            }
            assert!(sshsig::verify(&bad, "manifest@spudguard", &msg, FlagPolicy::OWNER).is_err(), "{fault}");
            assert!(v.execute(armor(&bad.to_bytes()).as_bytes(), &msg, &s, &env, Instant::now()).is_err(), "{fault}");
        }
        // Installed OpenSSH detached verification does not enforce our UP/UV
        // profile. Signed missing/unknown flags are an intentional disagreement.
        for flags in [0, 1, 4, 0x85] {
            let bad = fixture(p256, "manifest@spudguard", HashAlg::Sha512, flags, 3).0;
            assert!(sshsig::verify(&bad, "manifest@spudguard", &m, FlagPolicy::OWNER).is_err());
            v.execute(armor(&bad.to_bytes()).as_bytes(), &m, &s, &env, Instant::now()).unwrap();
        }
    }
}
#[test]
fn real_openssh_selected_policy_retains_patterns_namespaces_and_windows() {
    spud_response::denylist::enable_test_site();
    let (env, m) = fixture(false, "manifest@spudguard", HashAlg::Sha256, 5, 3);
    for options in [
        "namespaces=\"manifest@spudguard,!registry*\"",
        "valid-after=\"20261102000000Z\",valid-before=\"20261104000000Z\"",
        "NaMeSpAcEs=\"manifest*\"",
    ] {
        let p = SignerPolicy::parse(row(&env, "*@spudguard,!evil@spudguard", options).as_bytes()).unwrap();
        let s = signer(&env, &m, &p);
        let work = temp();
        let cancel = AtomicBool::new(false);
        local(&s, &p, work.path(), &cancel).verify(armor(&env.to_bytes()).as_bytes(), &m, &s).unwrap();
        for principal in ["evil@spudguard", "fixture@other"] {
            assert!(
                p.authorize(
                    &sshsig::verify(&env, &env.namespace, &m, FlagPolicy::OWNER).unwrap(),
                    principal,
                    &env.namespace,
                    NOW
                )
                .is_err()
            );
        }
    }
    for options in ["namespaces=\"registry*\"", "valid-before=\"20261102000000Z\"", "valid-after=\"20261104000000Z\""] {
        let p = SignerPolicy::parse(row(&env, "fixture@spudguard", options).as_bytes()).unwrap();
        let good = policy(&env);
        let s = signer(&env, &m, &good);
        let work = temp();
        let cancel = AtomicBool::new(false);
        let mut s2 = s.clone();
        s2.policy_generation = p.generation();
        let v = local(&s2, &p, work.path(), &cancel);
        assert!(v.verify(armor(&env.to_bytes()).as_bytes(), &m, &s2).is_err());
        assert!(v.execute(armor(&env.to_bytes()).as_bytes(), &m, &s2, &env, Instant::now()).is_err());
    }
    for options in ["cert-authority", "unknown=\"x\"", "namespaces=\"manifest*\",namespaces=\"*\""] {
        assert!(SignerPolicy::parse(row(&env, "fixture@spudguard", options).as_bytes()).is_err());
    }
    let p = policy(&env).with_revoked(format!("{}\n", key_label(&env.public_key.digest())).as_bytes()).unwrap();
    let mut s = signer(&env, &m, &policy(&env));
    s.policy_generation = p.generation();
    let work = temp();
    let cancel = AtomicBool::new(false);
    assert_eq!(
        local(&s, &p, work.path(), &cancel).verify(armor(&env.to_bytes()).as_bytes(), &m, &s).unwrap_err().code(),
        "signer_revoked"
    );
}
#[test]
fn fixed_path_modes_symlinks_digest_timeout_cancel_and_cleanup() {
    spud_response::denylist::enable_test_site();
    let (env, m) = fixture(false, "manifest@spudguard", HashAlg::Sha512, 5, 3);
    let p = policy(&env);
    let s = signer(&env, &m, &p);
    let work = temp();
    let cancel = AtomicBool::new(false);
    let sig = armor(&env.to_bytes());
    let mut v = local(&s, &p, work.path(), &cancel);
    v.executable_digest[0] ^= 1;
    assert_eq!(v.verify(sig.as_bytes(), &m, &s).unwrap_err().code(), "second_verifier_executable");
    // The right digest under an owner this host's directories do not have.
    let mut v = local(&s, &p, work.path(), &cancel);
    v.custody = match v.custody {
        Custody::Root => Custody::SandboxFixture,
        Custody::SandboxFixture => Custody::Root,
    };
    assert_eq!(v.verify(sig.as_bytes(), &m, &s).unwrap_err().code(), "second_verifier_executable");
    let v = local(&s, &p, work.path(), &cancel);
    cancel.store(true, Ordering::Release);
    assert_eq!(v.verify(sig.as_bytes(), &m, &s).unwrap_err().code(), "second_verifier_cancelled");
    cancel.store(false, Ordering::Release);
    assert_eq!(
        v.execute(sig.as_bytes(), &m, &s, &env, Instant::now() - Duration::from_secs(3)).unwrap_err().code(),
        "second_verifier_timeout"
    );
    assert_eq!(fs::read_dir(work.path()).unwrap().count(), 0);
    fs::set_permissions(work.path(), fs::Permissions::from_mode(0o755)).unwrap();
    assert!(LocalVerifier::new(expected(&s), &p, NOW, work.path(), [0; 32], Duration::from_secs(1), &cancel).is_err());
    fs::set_permissions(work.path(), fs::Permissions::from_mode(0o700)).unwrap();
    let link = work.path().join("link");
    symlink(work.path(), &link).unwrap();
    assert!(LocalVerifier::new(expected(&s), &p, NOW, &link, [0; 32], Duration::from_secs(1), &cancel).is_err());
    for value in ["-x", "a,b", "a*", "a\nb", "a\"b"] {
        let mut e = expected(&s);
        e.principal = value.into();
        assert!(LocalVerifier::new(e, &p, NOW, work.path(), [0; 32], Duration::from_secs(1), &cancel).is_err());
    }
}
#[test]
fn strict_output_and_io_caps_are_fail_closed() {
    spud_response::denylist::enable_test_site();
    use std::os::unix::process::ExitStatusExt;
    let expected = b"expected\n";
    for (status, stdout, stderr) in [
        (0, b"expected\n".to_vec(), vec![]),
        (256, expected.to_vec(), vec![]),
        (0, b"expected\nextra\n".to_vec(), vec![]),
        (0, vec![], vec![]),
        (0, expected.to_vec(), b"warning".to_vec()),
    ] {
        let out = Output { status: ExitStatus::from_raw(status), stdout, stderr };
        assert_eq!(
            accept_output(&out, expected).is_ok(),
            status == 0 && out.stdout == expected && out.stderr.is_empty()
        );
    }
    let mut out = vec![];
    let mut input = std::io::Cursor::new(vec![b'x'; IO_CAP + 1]);
    assert_eq!(drain(&mut input, &mut out).unwrap_err().code(), "second_verifier_output_limit");
    assert!(out.is_empty());
    assert_eq!(utc_time(NOW).unwrap(), "20261103000000Z");
}
#[test]
fn sandbox_custody_diagnostic() {
    spud_response::denylist::enable_test_site();
    for path in ["/", "/usr", "/usr/bin", crate::paths::SSH_KEYGEN] {
        let m = fs::symlink_metadata(path).unwrap();
        println!(
            "{path} uid={} mode={:o} nlink={} size={} symlink={}",
            m.uid(),
            m.mode(),
            m.nlink(),
            m.len(),
            m.file_type().is_symlink()
        );
    }
    println!("uid map {}", fs::read_to_string("/proc/self/uid_map").unwrap());
    println!("digest {}", hex::encode(Sha256::digest(fs::read(crate::paths::SSH_KEYGEN).unwrap())));
}
#[test]
fn software_keys_and_changed_applications_never_acquire_sk_authority() {
    spud_response::denylist::enable_test_site();
    use ed25519_dalek::Signer;
    let key = ed25519_dalek::SigningKey::from_bytes(&[13; 32]);
    let public = ssh_key::public::KeyData::Ed25519(ssh_key::public::Ed25519PublicKey(key.verifying_key().to_bytes()));
    let data = ssh_key::SshSig::signed_data("manifest@spudguard", ssh_key::HashAlg::Sha512, b"synthetic").unwrap();
    let sig = ssh_key::Signature::new(ssh_key::Algorithm::Ed25519, key.sign(&data).to_bytes().to_vec()).unwrap();
    let sig = ssh_key::SshSig::new(public, "manifest@spudguard", ssh_key::HashAlg::Sha512, sig).unwrap();
    let pem = sig.to_pem(ssh_key::LineEnding::LF).unwrap();
    // Vetted SSHSIG accepts valid software framing, product authority refuses it.
    ssh_key::SshSig::from_pem(pem.as_bytes()).unwrap();
    assert_eq!(Envelope::from_armored(pem.as_bytes()).unwrap_err().code(), "unsupported_algorithm");
    let (sk_env, sk_m) = fixture(false, "manifest@spudguard", HashAlg::Sha512, 5, 1);
    let p = policy(&sk_env);
    let s = signer(&sk_env, &sk_m, &p);
    let work = temp();
    let cancel = AtomicBool::new(false);
    assert!(
        local(&s, &p, work.path(), &cancel).execute(pem.as_bytes(), b"synthetic", &s, &sk_env, Instant::now()).is_err()
    );
    for p256 in [false, true] {
        let (mut env, m) = fixture(p256, "manifest@spudguard", HashAlg::Sha512, 5, 1);
        match &mut env.public_key {
            SkPublicKey::Ed25519 { application, .. } | SkPublicKey::EcdsaP256 { application, .. } => {
                *application = b"ssh:other".to_vec()
            }
        }
        env.public_key_blob = env.public_key.to_blob();
        assert!(SignerPolicy::parse(row(&env, "fixture@spudguard", "").as_bytes()).is_err());
        assert_eq!(
            sshsig::verify(&env, &env.namespace, &m, FlagPolicy::OWNER).unwrap_err().code(),
            "application_mismatch"
        );
    }
}
#[test]
fn vetted_library_rejects_malformed_framing_independently() {
    spud_response::denylist::enable_test_site();
    let (env, _) = fixture(false, "manifest@spudguard", HashAlg::Sha512, 5, 3);
    let original = env.to_bytes();
    let mut trailing = original.clone();
    trailing.push(0);
    let mut version = original.clone();
    version[9] = 2;
    let mut truncated = original.clone();
    truncated.pop();
    for raw in [trailing, version, truncated] {
        let sig = armor(&raw);
        assert!(ssh_key::SshSig::from_pem(sig.as_bytes()).is_err());
        assert!(Envelope::from_armored(sig.as_bytes()).is_err());
    }
}
#[test]
fn declared_length_prechecks_in_resource_bounded_child() {
    spud_response::denylist::enable_test_site();
    const CHILD: &str = "SG_SSHSIG_BOUNDED_CHILD";
    if std::env::var_os(CHILD).is_some() {
        for p256 in [false, true] {
            let (env, _) = fixture(p256, "manifest@spudguard", HashAlg::Sha512, 5, 3);
            let raw = env.to_bytes();
            let length = |at: usize| u32::from_be_bytes(raw[at..at + 4].try_into().unwrap()) as usize;
            let mut offsets = vec![];
            let mut at = 10;
            for _ in 0..5 {
                offsets.push(at);
                at += 4 + length(at);
            }
            let mut at = 14;
            for _ in 0..if p256 { 4 } else { 3 } {
                offsets.push(at);
                at += 4 + length(at);
            }
            let sig_start = offsets[4] + 4;
            offsets.push(sig_start);
            let data_length = sig_start + 4 + length(sig_start);
            offsets.push(data_length);
            if p256 {
                let inner = data_length + 4;
                offsets.extend([inner, inner + 4 + length(inner)]);
            }
            for offset in offsets {
                let mut bad = raw.clone();
                bad[offset..offset + 4].copy_from_slice(&u32::MAX.to_be_bytes());
                assert!(Envelope::parse(&bad).is_err());
            }
        }
        return;
    }
    let exe = std::env::current_exe().unwrap();
    let mut child=Reaped(Command::new("/usr/bin/python3").env_clear().env(CHILD,"1")
        .arg("-c").arg("import os,resource,sys; resource.setrlimit(resource.RLIMIT_AS,(268435456,268435456)); resource.setrlimit(resource.RLIMIT_CPU,(3,3)); resource.setrlimit(resource.RLIMIT_NOFILE,(64,64)); os.execv(sys.argv[1],[sys.argv[1],'declared_length_prechecks_in_resource_bounded_child'])")
        .arg(exe).stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn().unwrap());
    // Use a positional suffix filter; no ignored tests and no huge allocations.
    let result = pump(&mut child.0, b"", Instant::now(), Duration::from_secs(5), &AtomicBool::new(false)).unwrap();
    assert!(result.status.success(), "bounded child failed");
    assert!(String::from_utf8_lossy(&result.stdout).contains("1 passed"));
}
#[test]
fn cancellation_and_timeout_after_real_child_spawn_always_reap() {
    spud_response::denylist::enable_test_site();
    use nix::{
        errno::Errno,
        sys::wait::{WaitPidFlag, waitpid},
        unistd::Pid,
    };
    let (env, _) = fixture(false, "manifest@spudguard", HashAlg::Sha512, 5, 3);
    let p = policy(&env);
    let work = temp();
    let signature = work.path().join("signature");
    let allowed = work.path().join("allowed_signers");
    crate::privfile::create_private_file_excl(&signature, armor(&env.to_bytes()).as_bytes()).unwrap();
    crate::privfile::create_private_file_excl(&allowed, p.raw()).unwrap();
    for cancelled in [false, true] {
        let mut child = Reaped(
            Command::new(crate::paths::SSH_KEYGEN)
                .env_clear()
                .env("LC_ALL", "C")
                .env("HOME", work.path())
                .current_dir(work.path())
                .args(["-Y", "verify", "-f"])
                .arg(&allowed)
                .args(["-I", "fixture@spudguard", "-n", "manifest@spudguard", "-s"])
                .arg(&signature)
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .unwrap(),
        );
        let pid = Pid::from_raw(child.0.id() as i32);
        let err = pump(
            &mut child.0,
            b"synthetic",
            Instant::now() - Duration::from_secs(2),
            Duration::from_secs(1),
            &AtomicBool::new(cancelled),
        )
        .err()
        .unwrap();
        assert_eq!(err.code(), if cancelled { "second_verifier_cancelled" } else { "second_verifier_timeout" });
        drop(child);
        assert_eq!(waitpid(pid, Some(WaitPidFlag::WNOHANG)).unwrap_err(), Errno::ECHILD);
    }
}
#[test]
fn exclusive_scratch_files_refuse_collisions_and_symlinks() {
    spud_response::denylist::enable_test_site();
    let root = temp();
    let scratch = Scratch::create(root.path()).unwrap();
    assert_eq!(fs::metadata(&scratch.0).unwrap().mode() & 0o777, 0o700);
    let path = scratch.0.join("signature");
    crate::privfile::create_private_file_excl(&path, b"synthetic").unwrap();
    assert_eq!(fs::metadata(&path).unwrap().mode() & 0o777, 0o600);
    assert!(crate::privfile::create_private_file_excl(&path, b"replacement").is_err());
    fs::remove_file(&path).unwrap();
    let target = root.path().join("target");
    crate::privfile::create_private_file_excl(&target, b"preserved").unwrap();
    symlink(&target, &path).unwrap();
    assert!(crate::privfile::create_private_file_excl(&path, b"replacement").is_err());
    assert_eq!(fs::read(&target).unwrap(), b"preserved");
    let saved = scratch.0.clone();
    drop(scratch);
    assert!(!saved.exists());
    assert_eq!(fs::read(&target).unwrap(), b"preserved");
}
#[test]
fn real_adapter_admission_preserves_key_pins_and_alias_quorum_refusal() {
    spud_response::denylist::enable_test_site();
    use crate::admission::{PinnedSigner, Verifier};
    use spud_proto::types::{SignatureAlg, SignatureEnvelope};
    use spud_response::approval::{KeyClass, SignatureVerifier};
    let digest = spud_proto::digest::sha256_hex(b"synthetic-manifest");
    let (env, m) =
        fixture_message(false, "manifest@spudguard", HashAlg::Sha512, 5, 1, digest.as_str().as_bytes().to_vec());
    let p = SignerPolicy::parse(row(&env, "fixture", "namespaces=\"manifest@spudguard\"").as_bytes()).unwrap();
    let s = p
        .authorize(
            &sshsig::verify(&env, &env.namespace, &m, FlagPolicy::OWNER).unwrap(),
            "fixture",
            &env.namespace,
            NOW,
        )
        .unwrap();
    let work = temp();
    let cancel = AtomicBool::new(false);
    let second = local(&s, &p, work.path(), &cancel);
    let pins = [PinnedSigner {
        id: "fixture".into(),
        principal: s.principal.clone(),
        class: KeyClass::Act,
        key_digest: s.key_digest,
    }];
    let signature = SignatureEnvelope {
        alg: SignatureAlg::SshsigSkEd25519,
        key_id: "fixture".into(),
        signature: armor(&env.to_bytes()),
        authenticator_data: None,
        client_data_json: None,
    };
    let v = Verifier { policy: &p, keys: &pins, second: &second, now: NOW };
    let verified = v.verify("manifest@spudguard", &digest, &signature).unwrap();
    assert_eq!(verified.key_identity, s.key_digest);
    let aliases = [
        PinnedSigner {
            id: "act".into(),
            principal: s.principal.clone(),
            class: KeyClass::Act,
            key_digest: s.key_digest,
        },
        PinnedSigner {
            id: "admin".into(),
            principal: s.principal.clone(),
            class: KeyClass::Admin,
            key_digest: s.key_digest,
        },
    ];
    let v = Verifier { keys: &aliases, ..v };
    for id in ["act", "admin"] {
        let copied = SignatureEnvelope { key_id: id.into(), ..signature.clone() };
        assert_eq!(v.verify("manifest@spudguard", &digest, &copied).unwrap_err().code(), "cross_role_key_overlap");
    }
}
#[test]
fn real_openssh_principal_namespace_mismatch_and_inclusive_window_boundaries() {
    spud_response::denylist::enable_test_site();
    let (env, m) = fixture(false, "manifest@spudguard", HashAlg::Sha512, 5, 3);
    let p = policy(&env);
    let s = signer(&env, &m, &p);
    let work = temp();
    let cancel = AtomicBool::new(false);
    for field in ["principal", "namespace"] {
        let mut v = local(&s, &p, work.path(), &cancel);
        if field == "principal" {
            v.expected.principal = "other".into();
        } else {
            v.expected.namespace = "registry@spudguard".into();
        }
        assert!(v.execute(armor(&env.to_bytes()).as_bytes(), &m, &s, &env, Instant::now()).is_err());
    }
    for options in ["valid-after=\"20261103000000Z\"", "valid-before=\"20261103000000Z\""] {
        let p = SignerPolicy::parse(row(&env, "fixture@spudguard", options).as_bytes()).unwrap();
        let s = signer(&env, &m, &p);
        local(&s, &p, work.path(), &cancel).verify(armor(&env.to_bytes()).as_bytes(), &m, &s).unwrap();
    }
}
#[test]
fn strict_outer_profile_and_input_caps_have_no_authority() {
    spud_response::denylist::enable_test_site();
    let (env, m) = fixture(false, "manifest@spudguard", HashAlg::Sha512, 5, 3);
    let original = env.to_bytes();
    for pos in 0..original.len() {
        assert!(Envelope::parse(&original[..pos]).is_err());
    }
    let mut reserved = original.clone();
    let ns_end = 14 + env.public_key_blob.len() + 4 + env.namespace.len();
    reserved[ns_end..ns_end + 4].copy_from_slice(&1u32.to_be_bytes());
    reserved.insert(ns_end + 4, 1);
    assert_eq!(Envelope::parse(&reserved).unwrap_err().code(), "unsupported_reserved");
    assert!(Envelope::from_armored(&vec![b'x'; MAX_ARMOR_BYTES + 1]).is_err());
    assert!(Envelope::parse(&vec![0; MAX_ENVELOPE_BYTES + 1]).is_err());
    let p = policy(&env);
    let s = signer(&env, &m, &p);
    let work = temp();
    let cancel = AtomicBool::new(false);
    let v = local(&s, &p, work.path(), &cancel);
    assert_eq!(
        v.verify(armor(&original).as_bytes(), &vec![0; MAX_MESSAGE_BYTES + 1], &s).unwrap_err().code(),
        "input_too_large"
    );
    assert_eq!(fs::read_dir(work.path()).unwrap().count(), 0);
}
