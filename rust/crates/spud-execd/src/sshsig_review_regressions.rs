// Retained independent review probes. SAR-02 row assertions track complete-row selection.
// Original failure source and evidence remain unchanged in the private review record.

#[test]
fn repaired_high_level_profile_tracks_embedded_key_across_hashes_and_namespaces() {
    spud_response::denylist::enable_test_site();
    use crate::admission::{PinnedSigner, Verifier};
    use spud_proto::types::{SignatureAlg, SignatureEnvelope};
    use spud_response::approval::{KeyClass, SignatureVerifier};
    for p256 in [false, true] {
        for hash in [HashAlg::Sha256, HashAlg::Sha512] {
            for ns in ["manifest@spudguard", "registry@spudguard"] {
                let digest = spud_proto::digest::sha256_hex(b"synthetic admission profile");
                let (env, message) = fixture_message(p256, ns, hash, 5, 99, digest.as_str().as_bytes().to_vec());
                let p = SignerPolicy::parse(row(&env, "fixture", &format!("namespaces=\"{ns}\"")).as_bytes()).unwrap();
                let s = p
                    .authorize(&sshsig::verify(&env, ns, &message, FlagPolicy::OWNER).unwrap(), "fixture", ns, NOW)
                    .unwrap();
                let work = temp();
                let cancel = AtomicBool::new(false);
                let second = local(&s, &p, work.path(), &cancel);
                second.verify(armor(&env.to_bytes()).as_bytes(), &message, &s).unwrap();
                let pins = [PinnedSigner {
                    id: "fixture".into(),
                    principal: s.principal.clone(),
                    class: KeyClass::Act,
                    key_digest: s.key_digest,
                }];
                let envelope = SignatureEnvelope {
                    alg: SignatureAlg::SshsigSkEd25519,
                    key_id: "fixture".into(),
                    signature: armor(&env.to_bytes()),
                    authenticator_data: None,
                    client_data_json: None,
                };
                let v = Verifier { policy: &p, keys: &pins, second: &second, now: NOW };
                let result = v.verify(ns, &digest, &envelope);
                if p256 {
                    assert_eq!(result.unwrap_err().code(), "signature_alg_unsupported");
                } else {
                    let admitted = result.unwrap();
                    assert_eq!(admitted.key_identity, s.key_digest);
                    assert!(admitted.user_presence && admitted.user_verification);
                }
                assert_eq!(fs::read_dir(work.path()).unwrap().count(), 0);
            }
        }
    }
}

#[test]
fn repaired_original_row_alternatives_and_inclusive_windows_agree_with_openssh() {
    spud_response::denylist::enable_test_site();
    for p256 in [false, true] {
        for hash in [HashAlg::Sha256, HashAlg::Sha512] {
            for ns in ["manifest@spudguard", "registry@spudguard"] {
                let (env, message) = fixture(p256, ns, hash, 5, 7);
                let allow = row(
                    &env,
                    "*@spudguard,!evil@spudguard",
                    &format!("namespaces=\"{ns}\",valid-after=\"20261103000000Z\",valid-before=\"20261103000001Z\""),
                );
                for options in [
                    "namespaces=\"never@spudguard\"",
                    "valid-after=\"20261103000001Z\"",
                    "valid-before=\"20261102235959Z\"",
                ] {
                    let disallow = row(&env, "fixture@spudguard", options);
                    for denied_first in [false, true] {
                        let raw = if denied_first {
                            format!("{}\t{}", disallow.replace('\n', "\r\n"), allow)
                        } else {
                            format!("{}\t{}", allow.replace('\n', "\r\n"), disallow)
                        };
                        let p = SignerPolicy::parse(raw.as_bytes()).unwrap();
                        let s = signer(&env, &message, &p);
                        let selected = p.selected_rows(&s.key_digest, &s.principal, ns, NOW).unwrap();
                        let exact_allow = format!("{}\n", allow.split(" ignored-comment").next().unwrap());
                        assert_eq!(selected, exact_allow.as_bytes());
                        let parsed = SignerPolicy::parse(&selected).unwrap();
                        let expected = &p.rows()[usize::from(denied_first)];
                        assert_eq!(parsed.rows(), std::slice::from_ref(expected));
                        let work = temp();
                        let cancel = AtomicBool::new(false);
                        local(&s, &p, work.path(), &cancel)
                            .verify(armor(&env.to_bytes()).as_bytes(), &message, &s)
                            .unwrap();
                        assert_eq!(fs::read_dir(work.path()).unwrap().count(), 0);
                    }
                }
                let second_allow = row(&env, "fixture@spudguard", "namespaces=\"*spudguard\"");
                let p = SignerPolicy::parse(format!("{allow}{second_allow}").as_bytes()).unwrap();
                let s = signer(&env, &message, &p);
                let selected = p.selected_rows(&s.key_digest, &s.principal, ns, NOW).unwrap();
                assert_eq!(SignerPolicy::parse(&selected).unwrap().rows(), p.rows());
                let work = temp();
                let cancel = AtomicBool::new(false);
                local(&s, &p, work.path(), &cancel).verify(armor(&env.to_bytes()).as_bytes(), &message, &s).unwrap();
                assert_eq!(fs::read_dir(work.path()).unwrap().count(), 0);
            }
        }
    }
}

#[test]
fn repaired_selection_refuses_incomplete_alternatives_and_revocation() {
    spud_response::denylist::enable_test_site();
    for p256 in [false, true] {
        let (env, message) = fixture(p256, "manifest@spudguard", HashAlg::Sha512, 5, 3);
        let valid = policy(&env);
        let verified = sshsig::verify(&env, &env.namespace, &message, FlagPolicy::OWNER).unwrap();
        for raw in [
            row(&env, "fixture@spudguard", "namespaces=\"registry*\""),
            row(&env, "fixture@spudguard", "valid-before=\"20261102235959Z\""),
            row(&env, "fixture@spudguard", "valid-after=\"20261103000001Z\""),
            row(&env, "*@spudguard,!fixture@spudguard", ""),
            format!(
                "{}{}",
                row(&env, "fixture@spudguard", "namespaces=\"manifest*\",valid-before=\"20261102235959Z\""),
                row(&env, "fixture@spudguard", "namespaces=\"registry*\",valid-after=\"20261103000000Z\""),
            ),
        ] {
            let p = SignerPolicy::parse(raw.as_bytes()).unwrap();
            assert!(p.selected_rows(&env.public_key.digest(), "fixture@spudguard", &env.namespace, NOW).is_err());
            assert_eq!(
                p.authorize(&verified, "fixture@spudguard", &env.namespace, NOW).unwrap_err().code(),
                "signer_not_authorized",
            );
            let mut old = signer(&env, &message, &valid);
            old.policy_generation = p.generation();
            let work = temp();
            let cancel = AtomicBool::new(false);
            assert_eq!(
                local(&old, &p, work.path(), &cancel)
                    .verify(armor(&env.to_bytes()).as_bytes(), &message, &old)
                    .unwrap_err()
                    .code(),
                "signer_not_authorized",
            );
            assert_eq!(fs::read_dir(work.path()).unwrap().count(), 0);
        }
        let p = valid.with_revoked(format!("{}\n", key_label(&env.public_key.digest())).as_bytes()).unwrap();
        assert_eq!(
            p.selected_rows(&env.public_key.digest(), "fixture@spudguard", &env.namespace, NOW).unwrap_err().code(),
            "signer_revoked",
        );
        assert_eq!(
            p.authorize(&verified, "fixture@spudguard", &env.namespace, NOW).unwrap_err().code(),
            "signer_revoked",
        );
    }
}

#[test]
fn review_gap_p256_must_not_enter_ed25519_high_level_profile() {
    spud_response::denylist::enable_test_site();
    use crate::admission::{PinnedSigner, Verifier};
    use spud_proto::types::{SignatureAlg, SignatureEnvelope};
    use spud_response::approval::{KeyClass, SignatureVerifier};
    let digest = spud_proto::digest::sha256_hex(b"review profile boundary");
    let (env, m) =
        fixture_message(true, "manifest@spudguard", HashAlg::Sha512, 5, 99, digest.as_str().as_bytes().to_vec());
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
    // Low-level P256 is deliberately supported and genuinely agrees with OpenSSH.
    second.verify(armor(&env.to_bytes()).as_bytes(), &m, &s).unwrap();
    let pins = [PinnedSigner {
        id: "fixture".into(),
        principal: "fixture".into(),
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
    let result = Verifier { policy: &p, keys: &pins, second: &second, now: NOW }.verify(
        "manifest@spudguard",
        &digest,
        &signature,
    );
    assert!(result.is_err(), "P256 accepted under SshsigSkEd25519 profile: {result:?}");
}

#[test]
fn review_gap_selected_original_rows_preserve_alternatives_and_no_other_key() {
    spud_response::denylist::enable_test_site();
    for p256 in [false, true] {
        let (env, m) = fixture(p256, "manifest@spudguard", HashAlg::Sha512, 5, 0);
        let (other, _) = fixture(!p256, "manifest@spudguard", HashAlg::Sha512, 5, u32::MAX);
        let selected1 = row(&env, "fixture@spudguard", "namespaces=\"registry*\"");
        let selected2 =
            row(&env, "*@spudguard,!evil@spudguard", "namespaces=\"manifest*\",valid-after=\"20261103000000Z\"");
        let wrong_principal = row(&env, "elsewhere", "");
        let unrelated = row(&other, "fixture@spudguard", "");
        let text = format!(
            "# comment\r\n\t{}  {}{}{}",
            selected1.replace('\n', "\r\n"),
            selected2,
            wrong_principal,
            unrelated
        );
        let p = SignerPolicy::parse(text.as_bytes()).unwrap();
        let s = signer(&env, &m, &p);
        let selected = p.selected_rows(&s.key_digest, &s.principal, &s.namespace, NOW).unwrap();
        let retained = String::from_utf8(selected.clone()).unwrap();
        assert!(!retained.contains("ignored-comment"));
        assert!(!retained.contains("elsewhere"));
        assert!(!retained.contains(&base64::engine::general_purpose::STANDARD.encode(other.public_key_blob)));
        assert!(!retained.contains("namespaces=\"registry*\""));
        assert!(retained.contains("valid-after=\"20261103000000Z\""));
        let parsed = SignerPolicy::parse(&selected).unwrap();
        assert_eq!(parsed.rows().len(), 1);
        assert_eq!(parsed.rows(), &p.rows()[1..2]);
        let work = temp();
        let cancel = AtomicBool::new(false);
        local(&s, &p, work.path(), &cancel).verify(armor(&env.to_bytes()).as_bytes(), &m, &s).unwrap();
        assert_eq!(fs::read_dir(work.path()).unwrap().count(), 0);
    }
}

#[test]
fn review_gap_library_rejection_after_preflight_has_no_fallback() {
    spud_response::denylist::enable_test_site();
    let (env, _) = fixture(false, "manifest@spudguard", HashAlg::Sha512, 5, 7);
    let sig = armor(&env.to_bytes());
    let bad = sig.replacen('\n', "\n\t", 1);
    // Product's handwritten outer resource check can consume these bytes.
    assert_eq!(sshsig::dearmor(bad.as_bytes()).unwrap(), env.to_bytes());
    assert!(ssh_key::SshSig::from_pem(bad.as_bytes()).is_err());
    assert_eq!(Envelope::from_armored(bad.as_bytes()).unwrap_err().code(), "sshsig_framing_rejected");
}

#[test]
fn review_gap_fresh_authenticated_counter_flags_and_generation_are_rechecked() {
    spud_response::denylist::enable_test_site();
    for p256 in [false, true] {
        for hash in [HashAlg::Sha256, HashAlg::Sha512] {
            let (env, m) = fixture(p256, "manifest@spudguard", hash, 5, 0);
            let p = policy(&env);
            let s = signer(&env, &m, &p);
            let work = temp();
            let cancel = AtomicBool::new(false);
            let v = local(&s, &p, work.path(), &cancel);
            // Cryptographically valid second signature differs only in authenticated counter.
            let (counter, _) = fixture(p256, "manifest@spudguard", hash, 5, u32::MAX);
            assert!(sshsig::verify(&counter, &counter.namespace, &m, FlagPolicy::OWNER).is_ok());
            assert_eq!(
                v.verify(armor(&counter.to_bytes()).as_bytes(), &m, &s).unwrap_err().code(),
                "second_verifier_context"
            );
            for flags in [0u8, 1, 4, 0x85] {
                let (bad, _) = fixture(p256, "manifest@spudguard", hash, flags, 0);
                assert!(v.verify(armor(&bad.to_bytes()).as_bytes(), &m, &s).is_err());
            }
            let changed = SignerPolicy::parse(
                format!("# same meaning, new generation\n{}", String::from_utf8_lossy(p.raw())).as_bytes(),
            )
            .unwrap();
            assert_ne!(p.generation(), changed.generation());
            assert!(
                LocalVerifier::new(expected(&s), &changed, NOW, work.path(), [0; 32], Duration::from_secs(1), &cancel)
                    .is_err()
            );
            let rev = p.clone().with_revoked(format!("{}\n", key_label(&s.key_digest)).as_bytes()).unwrap();
            let mut forged = s.clone();
            forged.policy_generation = rev.generation();
            assert_eq!(
                local(&forged, &rev, work.path(), &cancel)
                    .verify(armor(&env.to_bytes()).as_bytes(), &m, &forged)
                    .unwrap_err()
                    .code(),
                "signer_revoked"
            );
            assert_eq!(fs::read_dir(work.path()).unwrap().count(), 0);
        }
    }
}

#[test]
fn review_gap_incremental_reads_hup_interrupt_and_caps() {
    spud_response::denylist::enable_test_site();
    use std::collections::VecDeque;
    use std::io::{self, ErrorKind};
    enum Event {
        Bytes(Vec<u8>),
        Error(ErrorKind),
        Eof,
    }
    struct Mock(VecDeque<Event>);
    impl Read for Mock {
        fn read(&mut self, b: &mut [u8]) -> io::Result<usize> {
            match self.0.pop_front().unwrap_or(Event::Eof) {
                Event::Bytes(x) => {
                    assert!(x.len() <= b.len());
                    b[..x.len()].copy_from_slice(&x);
                    Ok(x.len())
                }
                Event::Error(k) => Err(io::Error::from(k)),
                Event::Eof => Ok(0),
            }
        }
    }
    let mut m = Mock(VecDeque::from([
        Event::Error(ErrorKind::Interrupted),
        Event::Bytes(b"ex".to_vec()),
        Event::Error(ErrorKind::WouldBlock),
        Event::Bytes(b"pected\n".to_vec()),
        Event::Eof,
    ]));
    let mut out = Vec::new();
    for _ in 0..4 {
        assert!(!drain(&mut m, &mut out).unwrap());
    }
    assert!(drain(&mut m, &mut out).unwrap());
    assert_eq!(out, b"expected\n");
    let mut m =
        Mock(VecDeque::from([Event::Bytes(vec![0; IO_CAP - 1]), Event::Bytes(vec![0; 1]), Event::Bytes(vec![0; 1])]));
    let mut out = Vec::new();
    assert!(!drain(&mut m, &mut out).unwrap());
    assert!(!drain(&mut m, &mut out).unwrap());
    assert_eq!(out.len(), IO_CAP);
    assert_eq!(drain(&mut m, &mut out).unwrap_err().code(), "second_verifier_output_limit");
    assert_eq!(out.len(), IO_CAP);
    let mut m = Mock(VecDeque::from([Event::Error(ErrorKind::BrokenPipe)]));
    assert_eq!(drain(&mut m, &mut Vec::new()).unwrap_err().code(), "second_verifier_failed");
}

#[test]
fn review_gap_large_exact_message_and_early_exit_reap() {
    spud_response::denylist::enable_test_site();
    use nix::{
        errno::Errno,
        sys::wait::{WaitPidFlag, waitpid},
        unistd::Pid,
    };
    let m = (0..MAX_MESSAGE_BYTES).map(|n| (n % 251) as u8).collect::<Vec<_>>();
    let (env, m) = fixture_message(false, "manifest@spudguard", HashAlg::Sha512, 5, 19, m);
    let p = policy(&env);
    let s = signer(&env, &m, &p);
    let work = temp();
    let cancel = AtomicBool::new(false);
    let v = local(&s, &p, work.path(), &cancel);
    v.verify(armor(&env.to_bytes()).as_bytes(), &m, &s).unwrap();
    assert_eq!(fs::read_dir(work.path()).unwrap().count(), 0);
    // Same fixed local program; a malformed signature causes genuine early refusal.
    let signature = work.path().join("bad-signature");
    let allowed = work.path().join("policy");
    crate::privfile::create_private_file_excl(&signature, b"invalid synthetic signature\n").unwrap();
    crate::privfile::create_private_file_excl(&allowed, p.raw()).unwrap();
    let mut child = Reaped(
        Command::new(crate::paths::SSH_KEYGEN)
            .env_clear()
            .env("LC_ALL", "C")
            .env("TZ", "UTC")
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
    let result = pump(&mut child.0, &m, Instant::now(), Duration::from_secs(2), &cancel);
    match result {
        Ok(out) => assert!(!out.status.success()),
        Err(e) => assert_eq!(e.code(), "second_verifier_failed"),
    }
    drop(child);
    assert_eq!(waitpid(pid, Some(WaitPidFlag::WNOHANG)).unwrap_err(), Errno::ECHILD);
}

#[test]
fn review_gap_fixed_success_output_rejects_all_ambiguity() {
    spud_response::denylist::enable_test_site();
    use std::os::unix::process::ExitStatusExt;
    let expected = b"Good \"manifest@spudguard\" signature for fixture with ED25519-SK key SHA256:fixture\n";
    for stdout in [
        expected[..expected.len() - 1].to_vec(),
        [expected.as_slice(), b"\n"].concat(),
        [expected.as_slice(), expected.as_slice()].concat(),
        [b"warning\n", expected.as_slice()].concat(),
        [expected.as_slice(), b"\0"].concat(),
    ] {
        let out = Output { status: ExitStatus::from_raw(0), stdout, stderr: Vec::new() };
        assert_eq!(accept_output(&out, expected).unwrap_err().code(), "second_verifier_disagreement");
    }
}
