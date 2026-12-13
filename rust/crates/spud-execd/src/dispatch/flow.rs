#[path = "stage_a4/mod.rs"]
pub mod stage_a4;
#[path = "trial_facts.rs"]
mod trial_facts;
#[path = "request.rs"]
pub(super) mod request;
#[path = "recovery.rs"]
pub(crate) mod recovery;
use crate::{
    admission::{PinnedSigner, Verifier},
    allowed_signers::{SignerPolicy, VerifiedSigner},
    breaker_gate::{BreakerGate, Reading},
    bridge::{self, NftRunner},
    circuit_breaker::ContainmentClass,
    pve,
    sshkeygen::SecondVerifier,
};
use crate::{
    custody::AuthorityStore,
    durable::CapsJournal,
    journal::{IntentJournal, NonceJournal},
    operation,
    record::AdmittedRecord,
    recovery::{SavedPlan, WriterLock},
};
use spud_proto::{Rejected, Sha256Hex, Value, strict::Limits, types::*};
use spud_response::{
    admission::*,
    approval::{Approval, KeyClass},
    caps::CapsState,
    containment::{Containment, ContainmentState},
    deadline::{AuthorityClock, AuthorityDeadline, TimePoint},
    registry::*,
};
use std::{
    io::{Read, Write},
    path::{Path, PathBuf},
};
// Rebuild only effects with durable completion evidence. An apply intent alone is
// never an ACTIVE claim. No nft submission or new deadline occurs during replay.
fn restore(
    root: &Path,
    journal: &IntentJournal,
) -> Result<Option<(Containment, AuthorityDeadline, Sha256Hex)>, Rejected> {
    use spud_response::intent::IntentAction;
    let mut current = None;
    let entries = journal.entries()?;
    if crate::completion::first_uncertain(root, &entries).is_some() {
        return Err(Rejected::new("effect_completion_uncertain"));
    }
    for i in entries {
        let digest = i.manifest_digest.as_ref().ok_or(Rejected::new("restore_binding"))?;
        match i.action {
            IntentAction::Apply => {
                let v = spud_response::intent::decode_state(&read(
                    &root.join("authority").join(format!("{digest}.authority")),
                )?)?;
                let m: ActionManifest =
                    spud_proto::from_value(v.get("manifest").cloned().ok_or(Rejected::new("restore_binding"))?)
                        .map_err(|_| Rejected::new("dispatch_encoding"))?;
                let mut c = Containment::from_admission(
                    &m,
                    digest,
                    v.get("admitted_at").and_then(Value::as_i64).ok_or(Rejected::new("restore_binding"))?,
                )?;
                c.state = ContainmentState::ActiveUnverified;
                c.activated_at = Some(i.created_at);
                current =
                    Some((c, i.authority_deadline.clone().ok_or(Rejected::new("restore_deadline"))?, digest.clone()));
            }
            IntentAction::Change => {
                let (c, d, plan) = current.as_mut().ok_or(Rejected::new("restore_binding"))?;
                c.expires_at = i.expires_at;
                c.manifests.push(digest.clone());
                *d = i.authority_deadline.clone().ok_or(Rejected::new("restore_deadline"))?;
                *plan = digest.clone();
            }
            IntentAction::Release | IntentAction::Rollback => current = None,
            _ => return Err(Rejected::new("bridge_profile_unsupported")),
        }
    }
    if let Some((_, _, digest)) = &current
        && crate::reconcile::retired_at(root, digest)?
    {
        current = None;
    }
    Ok(current)
}
// A missing/torn completion is an admission fence, but never a cleanup fence.
// Inspect through the same bounded no-follow reader; unreadable evidence is
// uncertain too. Intent and plan integrity are checked separately before use.
fn uncertain_completion(root: &Path, entries: &[spud_response::intent::Intent]) -> Option<crate::completion::Uncertain> {
    crate::completion::first_uncertain(root, entries)
}
fn lifecycle(role: &str, profile: &Profile, verb: &str) -> Result<(), Rejected> {
    let done = role_work(role, profile, verb);
    // Last, and whatever became of the work: no removal waits for it.
    if role == "sg-guardian" && verb == "cycle" {
        settle_breaker(profile);
    }
    done
}
/// Let entries the breaker made under a doubtful clock age, now that it is trusted again. The
/// guardian does it: sg-verify, which asks first, may not write the applier's state, so it would
/// refuse at a full ceiling for good and sg-apply would never be asked.
fn settle_breaker(profile: &Profile) {
    if let Some(gate) = &mut profile.breaker() {
        gate.settle_clock(Reading::wall(profile.clock().read_trusted().is_ok()));
    }
}
fn role_work(role: &str, profile: &Profile, verb: &str) -> Result<(), Rejected> {
    let root = &profile.root;
    #[cfg(debug_assertions)]
    if profile.fixture && role == "sg-verify" && verb == "init" {
        return test::init(root);
    }
    let now = crate::clock::Clock::wall_ms(&crate::clock::SystemClock) / 1000;
    #[cfg(debug_assertions)]
    if profile.fixture && verb.starts_with("recovery-") {
        let lock=WriterLock::acquire(&root.join("writer.lock"))?;
        return crate::replacement::crash_fixture(root,verb,&lock);
    }
    if verb.starts_with("recovery-") {
        crate::local::operator_session()?;
        let lock=WriterLock::acquire_waiting(&root.join("writer.lock"))?;
        return recovery::command(profile,verb,now,&lock);
    }
    let free = profile.config.as_ref().is_some_and(|c| c.approver == spud_response::approval_methods::ApprovalMethod::CodePerNode);
    let one = profile.config.as_ref().is_some_and(|c| c.approver == spud_response::approval_methods::ApprovalMethod::OneHardwareKey);
    let ssh = profile.config.as_ref().is_some_and(|c| c.approver == spud_response::approval_methods::ApprovalMethod::SshKey);
    let two = profile.config.as_ref().is_some_and(|c| c.approver == spud_response::approval_methods::ApprovalMethod::TwoCodes);
    let passkey_method = profile.config.as_ref().map(|c| c.approver).filter(|m| matches!(m,
        spud_response::approval_methods::ApprovalMethod::DevicePasskey | spud_response::approval_methods::ApprovalMethod::SyncedPasskey));
    let passkey = passkey_method.is_some();
    // Plain keys have no hardware gate: reject invalid/denylisted documents
    // before reading any carrier, signature or terminal confirmation input.
    if ssh && role == "sg-verify" {
        let rd = parse_signed(&profile.document("registry")?).map_err(|_| Rejected::new("registry_schema"))?;
        let pd = parse_signed(&profile.document("policy")?).map_err(|_| Rejected::new("policy_schema"))?;
        crate::one_key::documents(&rd.body, &pd.body)?;
    }
    if verb == "document-signing" {
        if !one && !passkey && !two && !ssh { return Err(Rejected::new("approver_mismatch")); }
        let rd = parse_signed(&profile.document("registry")?).map_err(|_| Rejected::new("registry_schema"))?;
        let pd = parse_signed(&profile.document("policy")?).map_err(|_| Rejected::new("policy_schema"))?;
        let binding = crate::one_key::documents(&rd.body, &pd.body)?;
        if two {
            let request = Value::Object(spud_proto::map_of([
                ("registry",rd.body), ("policy",pd.body),
                ("signed_at",Value::from(now)), ("not_after",Value::from(now+90)),
            ]));
            println!("{}",spud_proto::canonical(&request).map_err(|_| Rejected::new("dispatch_encoding"))?);
            return Ok(());
        }
        if passkey {
            println!("digest={binding}\nchallenge={}\nPaste one SignatureEnvelope JSON line at confirm-documents.", crate::passkey::challenge(crate::passkey::DOCUMENTS, &binding)?);
            return Ok(());
        }
        println!("digest={binding}\nOn the computer holding your key, replace KEY_FILE with its local path:\nprintf %s '{binding}' | ssh-keygen -Y sign -f KEY_FILE -n {} | base64 | tr -d '\\n'; printf '\\n'\nPaste the resulting base64 line at confirm-documents, then press Enter.", if ssh { crate::ssh_key::DOCUMENTS } else { crate::one_key::DOCUMENTS });
        return Ok(());
    }
    if (one || passkey || two || ssh) && verb == "confirm-documents" { crate::local::operator_session()?; }
    if verb == "unfreeze" { crate::local::operator_session()?; }
    let mut input = zeroize::Zeroizing::new(Vec::new());
    if role == "sg-verify" && matches!(verb, "admit" | "unfreeze") {
        if verb == "unfreeze" {
            // One JSON line, so an interactive terminal does not need EOF.
            let line = crate::totp::terminal_line("Enter unfreeze manifest and selected approval as one JSON line:", 131072)?;
            input.extend_from_slice(line.as_bytes());
        } else {
            std::io::stdin().take(131073).read_to_end(&mut input).map_err(|_| Rejected::new("approval_input"))?;
        }
        if !free && !input.is_empty() && value(&input)?.get("approval").and_then(|a| a.get("type")).is_some() {
            return Err(Rejected::new("approver_mismatch"));
        }
    }
    // Recovery has its own cleanup-only path before any verifier documents or
    // TOTP custody are opened. Never reinterpret an incomplete effect as ACTIVE.
    // The guardian skips a busy cycle and retries; a person's request waits its turn.
    let writer = root.join("writer.lock");
    let lock = if role == "sg-guardian" { WriterLock::acquire(&writer)? } else { WriterLock::acquire_waiting(&writer)? };
    #[cfg(debug_assertions)]
    if profile.fixture && matches!(verb, "totp-good" | "totp-bad") {
        return crate::totp::crash_fixture(root, verb == "totp-good", &lock);
    }
    if (role=="sg-verify" && matches!(verb,"admit"|"confirm-documents"|"unfreeze")) || (role=="sg-apply" && verb=="apply") {
        crate::replacement::fence(root)?;
    }
    let mut journal = IntentJournal::open(&root.join("intents"))?;
    let plans = crate::recovery::scan_plans(&root.join("plans"), &lock)?;
    let entries = journal.entries()?;
    crate::reconcile::startup_at(root, &entries, &plans)?;
    if let Some(uncertain) = uncertain_completion(root, &entries).filter(|_| role == "sg-guardian" && verb == "cycle") {
        let clock = spud_response::deadline::UnqualifiedClock;
        let mut runner = crate::nft::Runner::new(crate::process::NftProcess, profile.static_pin()?, &clock);
        // Uncertain lineage cannot safely select a current generation. Retire
        // all validated original plans, including renewals and orphan plans.
        // This only destroys saved keys; it cannot refresh a kernel timeout.
        let removed = crate::recovery::cleanup_all(&mut runner, &plans);
        // Noted only after the removal was tried, whatever the breaker says.
        // One lease at a time: the last entry is the only one that can still be in force.
        if let (Some(gate), Some(last)) = (&mut profile.breaker(), entries.last()) {
            let at = Reading::wall(profile.clock().read_trusted().is_ok());
            gate.removal(ContainmentClass::HostIsolation, &last.target_id, removed.is_ok(), at);
        }
        removed?;
        for plan in &plans {
            crate::reconcile::retire(root, &plan.manifest_digest)?;
        }
        println!("guardian uncertain completion; original members verified absent; evidence retained; {}", uncertain.describe());
        return Ok(());
    }
    // Pending credentials cannot publish new document serials through background
    // actors either. Startup/uncertain cleanup above remains independent; kernel
    // timeouts need no credential, document or surviving userspace process.
    if ((role=="sg-guardian" && verb=="cycle") || (role=="sg-apply" && verb=="reconcile"))
        && crate::replacement::pending(root)?.is_some()
    {
        println!("recovery replacement pending; documents fenced; kernel expiry remains in force");
        return Ok(());
    }
    // Guardian and reconcile work only from what was saved at activation (the
    // plan's frozen target and the original deadline). They read no current
    // registry, policy, confirmation or approval material, so a staged, waiting or
    // edited document cannot stop expiry, drift release or cleanup (review F2).
    if role == "sg-guardian" && verb != "cycle" {
        return Err(Rejected::new("bridge_profile_unsupported"));
    }
    if role == "sg-guardian" || (role == "sg-apply" && verb == "reconcile") {
        let mut current = restore(root, &journal)?;
        let Some((c, d, digest)) = current.as_mut() else {
            if role == "sg-guardian" {
                println!("guardian idle; durable state reconciled");
                return Ok(());
            }
            return Err(Rejected::new("no_active_lease"));
        };
        let clock = profile.clock();
        let mut runner = crate::nft::Runner::new(crate::process::NftProcess, profile.static_pin()?, clock.as_ref());
        let plan = match SavedPlan::load(&root.join("plans").join(format!("{digest}.bridge")), digest) {
            Ok(plan) => plan,
            // Rebuilding the plan takes the site's facts, and those may have changed since. A
            // lease that is over is cleared all the same, from the members saved with it.
            Err(e) if role == "sg-guardian" => {
                let ended = operation::clear_ended(root, &plans, digest, d, &wall_point()?, &mut runner, e);
                if let Some(gate) = &mut profile.breaker() {
                    gate.lease_after_clearing(&c.target_id, &ended, Reading::wall(clock.read_trusted().is_ok()));
                }
                ended.into_result()?;
                println!("guardian ended lease; saved members verified absent");
                return Ok(());
            }
            Err(e) => return Err(e),
        };
        runner.restore_readback(d)?;
        let caps_journal = CapsJournal::open(&root.join("caps"), &lock);
        if role == "sg-apply" {
            let caps_journal = caps_journal?;
            if !crate::bridge::NftRunner::readback(&mut runner, plan.batch())? {
                return Err(Rejected::new("reconcile_readback_failed"));
            }
            println!("active reconciled; deadline retained; caps records={}", caps_journal.state().records().len());
        } else {
            let seq = journal.entries()?.len() as u64 + 1;
            let identity = profile.identity();
            // A torn caps snapshot fences new work, never this lease's release. The
            // cycle still fails by the journal's name once its work is done.
            let (mut caps_journal, damaged) = match caps_journal {
                Ok(journal) => (Some(journal), None),
                Err(e) => (None, Some(e)),
            };
            let outcome = operation::guardian_from_saved(
                root, &profile.node, c, d, &plan, &wall_point()?, identity.as_ref(), seq, &mut journal,
                caps_journal.as_mut(), &mut runner, &lock,
            );
            if let Some(gate) = &mut profile.breaker() {
                gate.lease_after_cycle(c, Reading::wall(clock.read_trusted().is_ok()));
            }
            let outcome = outcome?;
            if let Some(e) = damaged {
                return Err(e);
            }
            println!("guardian {:?}; effects verified", outcome.decision);
        }
        return Ok(());
    }
    let signer_policy = if free || passkey || two || ssh { None } else { Some(profile.signers()?) };
    let pins = if free || passkey || two || ssh { vec![] } else { profile.pins()? };
    let second = signer_policy.as_ref().map(|p| profile.second(p, now));
    let sk = signer_policy.as_ref().zip(second.as_ref()).map(|(policy, second)| Verifier {
        policy,
        keys: &pins,
        second: second.as_ref(),
        now,
    });
    if let Some(v) = &sk {
        v.validate_config()?;
        if one { v.validate_one_key()?; }
    }
    let single = sk.as_ref().filter(|_| one).map(|inner| crate::one_key::OneKey { inner, root });
    let phone = crate::totp::CustodyVerifier(root);
    let verifier: &dyn spud_response::approval::SignatureVerifier = match &sk {
        Some(v) => v,
        None => &phone,
    };
    let verifier: &dyn spud_response::approval::SignatureVerifier = single.as_ref().map_or(verifier, |v| v);
    let passkey_config = if let Some(method) = passkey_method {
        let config = crate::passkey::Config::load(Path::new("/etc/spudguard/passkeys.json"))?;
        if config.method() != method { return Err(Rejected::new("approver_mismatch")); }
        Some(config)
    } else { None };
    let passkey_verifier = passkey_config.as_ref().map(|config| crate::passkey::Passkey { config, root, lock: &lock });
    let verifier: &dyn spud_response::approval::SignatureVerifier = passkey_verifier.as_ref().map_or(verifier, |v| v);
    let two_pins = if two { Some(crate::two_codes::load(Path::new("/etc/spudguard/approver-public.json"))?) } else { None };
    let verifier: &dyn spud_response::approval::SignatureVerifier = two_pins.as_ref().map_or(verifier, |v| v);
    let plain_policy = if ssh {
        Some(crate::plain_signers::SignerPolicy::parse(&recovery::key_material(root,profile.approval_method(),"allowed_signers")?)?
            .with_revoked(&recovery::key_material(root,profile.approval_method(),"revoked_keys")?)?)
    } else { None };
    let plain_pins = if ssh { profile.pins()? } else { vec![] };
    let plain_second = plain_policy.as_ref().map(|policy| PlainSecond {policy, now, config:profile.signer_config()});
    let plain = plain_policy.as_ref().zip(plain_second.as_ref()).map(|(policy,second)| crate::ssh_key::Verifier { policy, keys:&plain_pins, second, now });
    if let Some(v) = &plain { v.validate_config()?; }
    let verifier: &dyn spud_response::approval::SignatureVerifier = plain.as_ref().map_or(verifier, |v| v);
    let selected = spud_response::approval_methods::SelectedVerifier {
        method: profile.config.as_ref().map_or(spud_response::approval_methods::ApprovalMethod::HardwareKey, |c| c.approver),
        verifier,
    };
    let verifier: &dyn spud_response::approval::SignatureVerifier = &selected;
    let clock = profile.clock();
    let identity = profile.identity();
    let mut current = restore(root, &journal)?;
    let mut caps_journal = CapsJournal::open(&root.join("caps"), &lock)?;
    let prior_r = serial_prior(root, "registry")?;
    let prior_p = serial_prior(root, "policy")?;
    let rd = parse_signed(&profile.document("registry")?).map_err(|_| Rejected::new("registry_schema"))?;
    let pd = parse_signed(&profile.document("policy")?).map_err(|_| Rejected::new("policy_schema"))?;
    // Without a config there is no owner choice to honour, so keep the full wait.
    let document_wait = profile.config.as_ref().map_or(spud_response::registry::PENDING_SECS, |c| c.document_wait_seconds);
    let (registry, ra, policy, pa) = if passkey {
        if role == "sg-verify" && verb == "confirm-documents" {
            // Validate before reading or consuming any assertion.
            crate::one_key::documents(&rd.body, &pd.body)?;
            let r: Registry = spud_proto::from_value(rd.body.clone()).map_err(|_| Rejected::new("registry_schema"))?;
            leased_target_kept(leased_target(root, &current)?.as_ref(), &r)?;
            let line = crate::totp::terminal_line("Paste one SignatureEnvelope JSON line, then press Enter:", 16384)?;
            let envelope: SignatureEnvelope = spud_proto::from_value(value(line.as_bytes())?).map_err(|_| Rejected::new("approval_input"))?;
            // Availability stays enforced even in an accidentally constructed profile.
            if !selected.method.info().available { return Err(Rejected::new("approval_method_unavailable")); }
            crate::passkey::confirm_documents(passkey_verifier.as_ref().ok_or(Rejected::new("approver_mismatch"))?, &rd.body, &pd.body, &envelope,
                profile.config.as_ref().ok_or(Rejected::new("production_config_required"))?)?;
            println!("{}", confirmed_text(document_wait));
            return Ok(());
        }
        crate::passkey::documents_ready(root, &rd.body, &pd.body, now, document_wait)?;
        let r: Registry = spud_proto::from_value(rd.body.clone()).map_err(|_| Rejected::new("registry_schema"))?;
        let p: Policy = spud_proto::from_value(pd.body.clone()).map_err(|_| Rejected::new("policy_schema"))?;
        (local_document(r, &rd.body, prior_r.as_ref())?, Activation::Active,
            local_document(p, &pd.body, prior_p.as_ref())?, Activation::Active)
    } else if free || one || two || ssh {
        let binding = spud_proto::digest::digest_value(&Value::Array(vec![rd.body.clone(), pd.body.clone()]));
        // Stage A4: confirmations live in the verifier's read-only-to-applier `confirmations/`.
        let prefix = if ssh { "ssh-key-documents-" } else if two { "two-code-documents-" } else if one { "one-key-documents-" } else { "documents-" };
        let confirmation = crate::state_custody::confirmation_path(root, prefix, &binding)?;
        if role == "sg-verify" && verb == "confirm-documents" {
            // Refuse a bad document now, with the code unspent, not after the 24-hour wait.
            let r: Registry = spud_proto::from_value(rd.body.clone()).map_err(|_| Rejected::new("registry_schema"))?;
            let p: Policy = spud_proto::from_value(pd.body.clone()).map_err(|_| Rejected::new("policy_schema"))?;
            r.validate()?;
            p.validate()?;
            let denylist = spud_response::denylist::Denylist::compiled();
            for t in &r.targets {
                denylist.check(&t.subject(&t.macs()))?;
            }
            leased_target_kept(leased_target(root, &current)?.as_ref(), &r)?;
            if two {
                crate::one_key::documents(&rd.body, &pd.body)?;
                let line = crate::totp::terminal_line("Paste one SignatureEnvelope JSON line, then press Enter:", 16384)?;
                let envelope: SignatureEnvelope = spud_proto::from_value(value(line.as_bytes())?).map_err(|_| Rejected::new("approval_input"))?;
                verifier.verify(spud_response::two_codes::DOCUMENTS, &binding, &envelope)?;
                crate::local::audit(profile.config.as_ref().ok_or(Rejected::new("production_config_required"))?, &format!("two-code-documents-requested:{binding}"))?;
            } else if one || ssh {
                crate::one_key::documents(&rd.body, &pd.body)?;
                use base64::Engine as _;
                let line = crate::totp::terminal_line("Paste one base64 signature line, then press Enter:", 32768)?;
                let raw = base64::engine::general_purpose::STANDARD.decode(line.trim()).map_err(|_| Rejected::new("approval_input"))?;
                let [pin] = (if ssh { &plain_pins } else { &pins }).as_slice() else { return Err(Rejected::new("one_key_config_invalid")); };
                let envelope = SignatureEnvelope {
                    alg: if ssh { SignatureAlg::SshsigEd25519 } else { SignatureAlg::SshsigSkEd25519 },
                    key_id: pin.id.clone(),
                    signature: String::from_utf8(raw).map_err(|_| Rejected::new("approval_input"))?,
                    authenticator_data: None,
                    client_data_json: None,
                };
                verifier.verify(if ssh { crate::ssh_key::DOCUMENTS } else { crate::one_key::DOCUMENTS }, &binding, &envelope)?;
                if ssh { crate::ssh_key::consume_confirmation(root, &binding)?; }
                crate::local::audit(profile.config.as_ref().ok_or(Rejected::new("production_config_required"))?, &format!("{}-documents-requested:{binding}", if ssh { "ssh-key" } else { "one-key" }))?;
            } else {
            let mut raw = zeroize::Zeroizing::new(String::new());
            std::io::stdin().take(64).read_to_string(&mut raw).map_err(|_| Rejected::new("approval_input"))?;
            crate::totp::consume(
                root,
                Path::new("/etc/spudguard/totp.secret"),
                raw.trim(),
                &binding,
                now + 90,
                now,
                &lock,
            )?;
            }
            let confirmed_at = if one || two || ssh { crate::clock::Clock::wall_ms(&crate::clock::SystemClock) / 1000 } else { now };
            let confirmation = crate::state_custody::confirmation_for_write(root, prefix, &binding)?;
            if ssh {
                crate::privfile::create_private_file_excl(&confirmation, confirmed_at.to_string().as_bytes())
                    .map_err(|_| Rejected::new("document_confirmation_required"))?;
            } else { write(&confirmation, confirmed_at.to_string().as_bytes())?; }
            println!("{}; digest={binding}", confirmed_text(document_wait));
            return Ok(());
        }
        let at = String::from_utf8(read(&confirmation)?)
            .map_err(|_| Rejected::new("document_confirmation_required"))?
            .parse::<i64>()
            .map_err(|_| Rejected::new("document_confirmation_required"))?;
        crate::one_key::pending(at, now, document_wait)?;
        let r: Registry = spud_proto::from_value(rd.body.clone()).map_err(|_| Rejected::new("registry_schema"))?;
        let p: Policy = spud_proto::from_value(pd.body.clone()).map_err(|_| Rejected::new("policy_schema"))?;
        r.validate()?;
        p.validate()?;
        let r = local_document(r, &rd.body, prior_r.as_ref())?;
        let p = local_document(p, &pd.body, prior_p.as_ref())?;
        (r, Activation::Active, p, Activation::Active)
    } else {
        if verb == "confirm-documents" {
            return Err(Rejected::new("approver_mismatch"));
        }
        let check = DocCheck { verifier, prior: prior_r.as_ref(), now, console_presence: false };
        let (r, ra) = verify_registry(&rd, &check)?;
        let (p, pa) = verify_policy(&pd, &DocCheck { prior: prior_p.as_ref(), ..check })?;
        (r, ra, p, pa)
    };
    serial_accept(root, "registry", registry.serial, &registry.digest, ra)?;
    serial_accept(root, "policy", policy.serial, &policy.digest, pa)?;
    #[cfg(debug_assertions)]
    if profile.fixture && test::sign(role, verb, root, now, &current)? {
        return Ok(());
    }
    let pin = profile.static_pin()?;
    let mut runner = crate::nft::Runner::new(crate::process::NftProcess, pin, clock.as_ref());
    let seq = journal.entries()?.len() as u64 + 1;
    if role != "sg-verify" {
        std::io::stdin().take(131073).read_to_end(&mut input).map_err(|_| Rejected::new("test_input"))?;
    }
    let mut caps = caps_journal.state().clone();
    let mut nonces = NonceJournal::open(&root.join("nonces"))?;
    let denylist = spud_response::denylist::Denylist::compiled();
    // Admission's integer second and deadline anchor are one sample. Effects
    // still use the live authority clock below, never this captured point.
    let admission_clock = AdmissionClock(clock.read_trusted().ok());
    let now = admission_clock
        .0
        .as_ref()
        .map(|p| p.wall_ms / 1000)
        .unwrap_or_else(|| crate::clock::Clock::wall_ms(&crate::clock::SystemClock) / 1000);
    let mut ctx = Context {
        registry: &registry,
        policy: &policy,
        denylist: &denylist,
        node: &profile.node,
        now,
        time_trusted: admission_clock.0.is_some(),
        clock: &admission_clock,
        frozen: profile.frozen()?,
        guardian_ready: profile.guardian_ready(now)?,
        armed_nodes: std::slice::from_ref(&profile.node),
        verifier,
        identity: identity.as_ref(),
        caps: &mut caps,
        nonces: &mut nonces,
        current: current.as_ref().map(|(c, _, _)| c),
        registry_activation: ra,
        policy_activation: pa,
    };
    let store = AuthorityStore::open(&root.join("authority"), &root.join("nonces"))?;
    if role == "sg-verify" && matches!(verb, "admit" | "unfreeze") {
        let v = value(&input)?;
        let hardware_unfreeze = verb == "unfreeze" && selected.method == spud_response::approval_methods::ApprovalMethod::HardwareKey;
        if hardware_unfreeze { exact(&v, &["manifest", "approval", "admin_approval"])?; }
        else { exact(&v, &["manifest", "approval"])?; }
        let raw = encode(v.get("manifest").ok_or(Rejected::new("test_input"))?)?;
        let m = ActionManifest::parse_admission(&raw).map_err(|_| Rejected::new("invalid_manifest"))?;
        bridge_manifest(&m)?;
        if (verb == "unfreeze") != (m.kind == ManifestKind::Unfreeze) {
            return Err(Rejected::new("unfreeze_verb_required"));
        }
        if verb == "unfreeze" {
            crate::local::operator_session()?;
        }
        // The applier asks again and charges. Asked here too, a refusal costs no approval code
        // and no quota.
        if matches!(m.kind, ManifestKind::Activate | ManifestKind::Renew) && let Some(gate) = &mut profile.breaker() {
            gate.check(ContainmentClass::HostIsolation, &m.target_id, Reading { now, trusted: ctx.time_trusted })?;
        }
        // So with a renewal that would not be of the lease in force.
        profile.check_renewal(&registry.body, &m, current.as_ref().map(|(c, _, _)| c))?;
        // So with a listed service client that could never be let in.
        if m.level == QuarantineLevel::Q1
            && !m.kind.is_release()
            && let Some(t) = registry.body.target(&m.target_id)
        {
            bridge::check_renderable(t, &spud_response::allowance::resolve(t, m.level, &[], &denylist)?)?;
        }
        let approval_value = v.get("approval").ok_or(Rejected::new("approval_input"))?;
        let approval: Approval = if free {
            exact(approval_value, &["type", "code"])?;
            if text(approval_value, "type")? != "totp" {
                return Err(Rejected::new("approver_mismatch"));
            }
            crate::totp::consume(
                root,
                Path::new("/etc/spudguard/totp.secret"),
                text(approval_value, "code")?,
                &m.digest().map_err(|_| Rejected::new("manifest_encoding"))?,
                m.not_after,
                now,
                &lock,
            )?
        } else {
            if approval_value.get("type").is_some() {
                return Err(Rejected::new("approver_mismatch"));
            }
            spud_proto::from_value(approval_value.clone()).map_err(|_| Rejected::new("dispatch_encoding"))?
        };
        if hardware_unfreeze {
            let admin = spud_proto::from_value(v.get("admin_approval").ok_or(Rejected::new("unfreeze_cosignature_required"))?.clone())
                .map_err(|_| Rejected::new("dispatch_encoding"))?;
            spud_response::approval::verify_unfreeze_cosignature(&m, &approval, &admin, verifier)?;
        }
        let a = crate::durable::admit(&raw, &approval, &mut ctx, &mut caps_journal, &lock)?;
        if verb == "unfreeze" {
            let config = profile.config.as_ref().ok_or(Rejected::new("production_config_required"))?;
            store.record_control(&a, &raw, &approval, &lock)?;
            crate::local::unfreeze(config, &lock)?;
            println!("unfreeze verified; owner must unmask actors explicitly");
            return Ok(());
        }
        if current.is_some() && a.manifest().kind == ManifestKind::Activate {
            return Err(Rejected::new("bridge_single_lease_busy"));
        }
        let target = registry.body.target(&a.manifest().target_id).ok_or(Rejected::new("unknown_target"))?;
        // A release removes what its lease's plan saved, which was read above.
        if !a.manifest().kind.is_release() {
            profile.batch(target, a.manifest().level, a.manifest().seconds, false)?;
        }
        // Save the pre-reservation view solely to recognize this ticket's charge at claim.
        let before = caps_journal.state().clone();
        caps_journal.reserve(&a, &lock)?;
        if passkey || two {
            // Executor-derived exact target/action, never a browser description.
            // Queue before issuing a ticket. Queue failure refuses admission output.
            let event = Value::Object(spud_proto::map_of([
                ("event", Value::from(if two { "two-code-action-admitted" } else { "passkey-action-admitted" })),
                ("manifest", spud_proto::to_value(a.manifest()).map_err(|_| Rejected::new("manifest_encoding"))?),
                ("manifest_digest", Value::from(a.digest().as_str())),
            ]));
            crate::local::audit(profile.config.as_ref().ok_or(Rejected::new("production_config_required"))?,
                &spud_proto::canonical(&event).map_err(|_| Rejected::new("manifest_encoding"))?)?;
        }
        let rec = store.issue(&a, &raw, &approval, &lock)?;
        write(
            &root.join("authority").join(format!("{}.caps-before", a.digest())),
            &spud_proto::canonical::to_vec_serialize(&before).map_err(|_| Rejected::new("dispatch_encoding"))?,
        )?;
        #[cfg(debug_assertions)]
        crate::failure::point("admit-ticket-before-response");
        std::io::stdout().write_all(&rec.encode()).map_err(|_| Rejected::new("test_output"))?;
        return Ok(());
    }
    if role != "sg-apply" || !matches!(verb, "apply" | "serve") {
        return Err(Rejected::new("bridge_profile_unsupported"));
    }
    let rec = AdmittedRecord::parse(&input)?;
    let digest = hex::encode(rec.digest());
    // Retain all current charges except this exact reservation; no shared journal refund.
    let before: CapsState = spud_proto::from_slice(
        &read(&root.join("authority").join(format!("{digest}.caps-before")))?,
        &Limits::MANIFEST,
    )
    .map_err(|_| Rejected::new("dispatch_encoding"))?;
    let ticket =
        spud_response::intent::decode_state(&read(&root.join("authority").join(format!("{digest}.authority")))?)?;
    let m: ActionManifest =
        spud_proto::from_value(ticket.get("manifest").cloned().ok_or(Rejected::new("custody_binding"))?)
            .map_err(|_| Rejected::new("custody_binding"))?;
    bridge_manifest(&m)?;
    let lease = m.containment_id.unwrap_or_else(|| LeaseId::from_uuid(m.manifest_id.uuid()));
    let claim_caps = caps_journal.state().reservation_view(&before, &lease)?;
    *ctx.caps = claim_caps;
    let time_trusted = ctx.time_trusted;
    let mut gate = profile.breaker();
    // Before the claim: a refusal here costs no single-use ticket. A release never asks.
    profile.check_renewal(&registry.body, &m, current.as_ref().map(|(c, _, _)| c))?;
    if m.kind != ManifestKind::Release && let Some(gate) = &mut gate {
        gate.check(ContainmentClass::HostIsolation, &m.target_id, Reading { now, trusted: time_trusted })?;
    }
    let a = store.claim(&rec, &mut ctx, &lock)?;
    let kind = a.manifest().kind;
    let target = registry.body.target(&a.manifest().target_id).ok_or(Rejected::new("unknown_target"))?;
    // What a release removes is the saved plan's to say, not the site's or the registry's of now.
    let batch = if kind.is_release() {
        None
    } else {
        Some(profile.batch(target, a.manifest().level, a.manifest().seconds, false)?)
    };
    let change = operation::ClaimedChange {
        root, record: &rec, target, batch: batch.as_ref(), clock: clock.as_ref(), seq, now, time_trusted, lock: &lock,
    };
    let lease = current.take().map(|(c, _, _)| c);
    let c = operation::apply_claimed(a, lease, &change, &mut journal, &mut caps_journal, &mut runner, gate.as_mut())?;
    caps_journal.commit(&lock)?;
    write(&root.join(format!("{seq}.done")), b"effect verified\n")?;
    println!("{:?}: {}; readback verified", kind, c.state.as_str());
    drop(lock);
    if verb == "serve" {
        loop {
            std::thread::park();
        }
    }
    Ok(())
}

#[cfg(debug_assertions)]
#[path = "test.rs"]
mod test;

fn read(path: &Path) -> Result<Vec<u8>, Rejected> {
    crate::privfile::read_private_file_bounded(path, spud_response::intent::MAX_STATE_BYTES)
        .map_err(|_| Rejected::new("dispatch_file"))
}
fn write(path: &Path, raw: &[u8]) -> Result<(), Rejected> {
    crate::privfile::create_private_file_excl(path, raw).map_err(|_| Rejected::new("dispatch_write_uncertain"))
}
fn value(raw: &[u8]) -> Result<Value, Rejected> {
    spud_proto::strict::parse(raw, &Limits::MANIFEST).map_err(|_| Rejected::new("dispatch_encoding"))
}
fn encode(v: &Value) -> Result<Vec<u8>, Rejected> {
    spud_proto::canonical(v).map(String::into_bytes).map_err(|_| Rejected::new("dispatch_encoding"))
}
fn wall_point() -> Result<TimePoint, Rejected> {
    use crate::clock::Clock;
    Ok(TimePoint {
        wall_ms: crate::clock::SystemClock.wall_ms(),
        boot_ms: crate::clock::SystemClock.monotonic_ms(),
        boot_id: crate::clock::read_boot_id(Path::new(crate::paths::BOOT_ID))?,
    })
}
fn confirmed_text(wait: i64) -> String {
    match wait {
        0 => "documents confirmed; active now".into(),
        w if w % 3600 == 0 => format!("documents confirmed; pending {} hours", w / 3600),
        w => format!("documents confirmed; pending {w} seconds"),
    }
}
/// The target of the current lease as frozen in its saved plan, if a lease is current.
fn leased_target(
    root: &Path,
    current: &Option<(Containment, AuthorityDeadline, Sha256Hex)>,
) -> Result<Option<RegistryTarget>, Rejected> {
    let Some((_, _, digest)) = current else { return Ok(None) };
    Ok(Some(SavedPlan::load(&root.join("plans").join(format!("{digest}.bridge")), digest)?.target().clone()))
}
/// A document confirmation may not drop or change the machine leased right now;
/// the guardian and a signed release must keep meaning that same machine.
/// Refused before any code, key or assertion is read or spent.
fn leased_target_kept(leased: Option<&RegistryTarget>, r: &Registry) -> Result<(), Rejected> {
    let Some(leased) = leased else { return Ok(()) };
    let digest = |t: &RegistryTarget| spud_proto::digest(t).map_err(|_| Rejected::new("target_encoding"));
    match r.target(&leased.target_id) {
        None => Err(Rejected::new("document_drops_leased_target")),
        Some(t) if digest(t)? != digest(leased)? => Err(Rejected::new("document_changes_leased_target")),
        Some(_) => Ok(()),
    }
}
fn bridge_manifest(m: &ActionManifest) -> Result<(), Rejected> {
    bridge::check_profile(m)?;
    // The 40-byte ticket carries at most 1800 seconds. Refuse a longer lease here,
    // before the code, nonce or caps reservation is spent (review F4).
    if m.seconds.is_some_and(|s| s > u32::from(crate::record::MAX_TICKET_SECONDS)) {
        return Err(Rejected::new("lease_duration"));
    }
    Ok(())
}
struct Profile {
    root: PathBuf,
    node: String,
    config: Option<crate::config::LocalConfig>,
    #[cfg(debug_assertions)]
    fixture: bool,
}
struct SignerConfig {
    keys: Vec<Pin>,
    ssh_keygen_sha256: Sha256Hex,
    gateway_mac: String,
}
struct Pin {
    id: String,
    principal: String,
    class: KeyClass,
    key_digest: Sha256Hex,
}
fn trusted(path: &Path, max: usize) -> Result<Vec<u8>, Rejected> {
    crate::config::trusted(path, max).map(|(raw, _)| raw)
}
impl Profile {
    fn approval_method(&self) -> spud_response::approval_methods::ApprovalMethod {
        self.config.as_ref().map_or(spud_response::approval_methods::ApprovalMethod::HardwareKey,|c|c.approver)
    }
    fn signer_config(&self) -> Result<SignerConfig, Rejected> {
        let v = value(&recovery::key_material(&self.root,self.approval_method(),"signers.json")?)?;
        exact(&v, &["keys", "ssh_keygen_sha256", "gateway_mac"])?;
        let entries = v.get("keys").and_then(Value::as_array).ok_or(Rejected::new("signer_config_invalid"))?;
        let mut keys = Vec::new();
        for v in entries {
            exact(v, &["id", "principal", "class", "key_digest"])?;
            keys.push(Pin {
                id: text(v, "id")?.into(),
                principal: text(v, "principal")?.into(),
                class: spud_proto::from_value(v.get("class").cloned().ok_or(Rejected::new("signer_config_invalid"))?)
                    .map_err(|_| Rejected::new("signer_config_invalid"))?,
                key_digest: parse_hash(text(v, "key_digest")?)?,
            });
        }
        Ok(SignerConfig {
            keys,
            ssh_keygen_sha256: parse_hash(text(&v, "ssh_keygen_sha256")?)?,
            gateway_mac: text(&v, "gateway_mac")?.into(),
        })
    }
    fn signers(&self) -> Result<SignerPolicy, Rejected> {
        #[cfg(debug_assertions)]
        if self.fixture {
            return SignerPolicy::parse(format!("{}{}", test::row("act", 71), test::row("admin", 72)).as_bytes());
        }
        SignerPolicy::parse(&recovery::key_material(&self.root,self.approval_method(),"allowed_signers")?)?
            .with_revoked(&recovery::key_material(&self.root,self.approval_method(),"revoked_keys")?)
    }
    fn pins(&self) -> Result<Vec<PinnedSigner>, Rejected> {
        #[cfg(debug_assertions)]
        if self.fixture {
            return Ok(vec![
                test::pin("act-id", "act", KeyClass::Act, 71),
                test::pin("admin-id", "admin", KeyClass::Admin, 72),
            ]);
        }
        self.signer_config()?
            .keys
            .into_iter()
            .map(|p| {
                Ok(PinnedSigner {
                    id: p.id,
                    principal: p.principal,
                    class: p.class,
                    key_digest: hex::decode(p.key_digest.as_str())
                        .map_err(|_| Rejected::new("signer_config_invalid"))?
                        .try_into()
                        .map_err(|_| Rejected::new("signer_config_invalid"))?,
                })
            })
            .collect()
    }
    fn second<'a>(&self, policy: &'a SignerPolicy, now: i64) -> Box<dyn SecondVerifier + 'a> {
        #[cfg(debug_assertions)]
        if self.fixture {
            return Box::new(test::Second);
        }
        Box::new(Second { policy, now, config: self.signer_config() })
    }
    fn clock(&self) -> Box<dyn AuthorityClock> {
        #[cfg(debug_assertions)]
        if self.fixture {
            return Box::new(test::Clock);
        }
        Box::new(crate::clock::LocalAuthorityClock {
            time_trust: crate::clock::TimesyncMarker::new(crate::paths::TIMESYNC_MARKER, true),
        })
    }
    fn identity(&self) -> Box<dyn LiveIdentity> {
        #[cfg(debug_assertions)]
        if self.fixture {
            return Box::new(test::Identity);
        }
        Box::new(pve::Identity(pve::LocalPve))
    }
    fn document(&self, name: &str) -> Result<Vec<u8>, Rejected> {
        #[cfg(debug_assertions)]
        if self.fixture {
            return read(&self.root.join(name));
        }
        trusted(&Path::new("/etc/spudguard").join(format!("{name}.json")), MAX_SIGNED_DOC_BYTES)
    }
    fn static_pin(&self) -> Result<Sha256Hex, Rejected> {
        #[cfg(debug_assertions)]
        if self.fixture {
            return parse_hash(
                std::str::from_utf8(&read(&self.root.join("pin"))?).map_err(|_| Rejected::new("fixture_pin"))?,
            );
        }
        Ok(self.config.as_ref().ok_or(Rejected::new("local_config_missing"))?.static_pin.clone())
    }
    fn batch(
        &self,
        target: &RegistryTarget,
        level: QuarantineLevel,
        seconds: Option<u32>,
        cleanup_only: bool,
    ) -> Result<bridge::Batch, Rejected> {
        let gateway = self.gateway_mac()?;
        let build = if cleanup_only { bridge::Batch::cleanup } else { bridge::Batch::build };
        build(
            target,
            spud_response::allowance::resolve(
                target,
                level,
                &[],
                &spud_response::denylist::Denylist::compiled(),
            )?,
            LeaseMode::Lease,
            seconds,
        )?
        .with_gateway_mac(&gateway)
    }
    /// Refuse a renewal that would not keep the members its lease is in force with, as when the
    /// site or the registry has changed since. Any other change passes; so does one that
    /// admission will refuse by its own name.
    fn check_renewal(&self, r: &Registry, m: &ActionManifest, current: Option<&Containment>) -> Result<(), Rejected> {
        let (ManifestKind::Renew, Some(c), Some(t)) = (m.kind, current, r.target(&m.target_id)) else { return Ok(()) };
        crate::recovery::check_renewal(&self.root, c, &self.batch(t, m.level, m.seconds, false)?)
    }
    /// The circuit breaker, where this machine's owner switched it on.
    fn breaker(&self) -> Option<BreakerGate> {
        #[cfg(debug_assertions)]
        if self.fixture {
            let dir = self.root.join(crate::breaker_gate::STATE_DIR);
            return dir.exists().then(|| BreakerGate::open(&dir, Default::default()));
        }
        self.config.as_ref().and_then(|c| c.breaker())
    }
    fn gateway_mac(&self) -> Result<String, Rejected> {
        #[cfg(debug_assertions)]
        if self.fixture {
            return Ok("02:00:00:00:00:01".into());
        }
        if let Some(c) = &self.config
            && matches!(c.approver, spud_response::approval_methods::ApprovalMethod::TwoCodes | spud_response::approval_methods::ApprovalMethod::CodePerNode | spud_response::approval_methods::ApprovalMethod::DevicePasskey | spud_response::approval_methods::ApprovalMethod::SyncedPasskey)
        {
            return Ok(c.gateway_mac.clone());
        }
        Ok(self.signer_config()?.gateway_mac)
    }
    fn frozen(&self) -> Result<bool, Rejected> {
        for path in [self.root.join("freeze"), PathBuf::from(crate::paths::FREEZE_MARKER)] {
            match std::fs::symlink_metadata(path) {
                Ok(_) => return Ok(true),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(_) => return Err(Rejected::new("freeze_uncertain")),
            }
        }
        Ok(false)
    }
    fn guardian_ready(&self, now: i64) -> Result<bool, Rejected> {
        #[cfg(debug_assertions)]
        if self.fixture {
            return Ok(true);
        }
        // Installed root attestation: service supervision must refresh it only while
        // the qualified guardian timer/service is healthy. No CLI emits readiness.
        let raw = match trusted(Path::new("/run/spudguard/guardian-ready.json"), 4096) {
            Ok(raw) => raw,
            Err(_) => return Ok(false),
        };
        let v = value(&raw)?;
        Ok(v.as_object().is_some_and(|o| o.len() == 2)
            && v.get("qualification_sha256").and_then(Value::as_str)
                == self.config.as_ref().map(|c| c.qualification_digest.as_str())
            && v.get("checked_at")
                .and_then(Value::as_i64)
                .and_then(|at| now.checked_sub(at))
                .is_some_and(|age| (0..=5).contains(&age)))
    }
}
struct Second<'a> {
    policy: &'a SignerPolicy,
    now: i64,
    config: Result<SignerConfig, Rejected>,
}
impl SecondVerifier for Second<'_> {
    fn verify(&self, signature: &[u8], message: &[u8], signer: &VerifiedSigner) -> Result<(), Rejected> {
        let config = self.config.as_ref().map_err(|_| Rejected::new("signer_config_invalid"))?;
        let digest: [u8; 32] = hex::decode(config.ssh_keygen_sha256.as_str())
            .map_err(|_| Rejected::new("signer_config_invalid"))?
            .try_into()
            .map_err(|_| Rejected::new("signer_config_invalid"))?;
        let expected = crate::sshkeygen::ExpectedContext {
            principal: signer.principal.clone(),
            namespace: signer.namespace.clone(),
            key_digest: signer.key_digest,
            policy_generation: signer.policy_generation,
            hash_alg: signer.hash_alg,
            message_digest: signer.message_digest.clone(),
        };
        let cancelled = std::sync::atomic::AtomicBool::new(false);
        crate::sshkeygen::LocalVerifier::new(
            expected,
            self.policy,
            self.now,
            Path::new(crate::paths::VERIFY_WORK),
            digest,
            std::time::Duration::from_secs(2),
            &cancelled,
        )?
        .verify(signature, message, signer)
    }
}
struct PlainSecond<'a> {
    policy: &'a crate::plain_signers::SignerPolicy,
    now: i64,
    config: Result<SignerConfig, Rejected>,
}
impl crate::plain_sshkeygen::SecondVerifier for PlainSecond<'_> {
    fn verify(&self, signature: &[u8], message: &[u8], signer: &crate::plain_signers::VerifiedSigner) -> Result<(), Rejected> {
        let config = self.config.as_ref().map_err(|_| Rejected::new("signer_config_invalid"))?;
        let digest: [u8; 32] = hex::decode(config.ssh_keygen_sha256.as_str())
            .map_err(|_| Rejected::new("signer_config_invalid"))?
            .try_into()
            .map_err(|_| Rejected::new("signer_config_invalid"))?;
        let expected = crate::plain_sshkeygen::ExpectedContext {
            principal: signer.principal.clone(),
            namespace: signer.namespace.clone(),
            key_digest: signer.key_digest,
            policy_generation: signer.policy_generation,
            hash_alg: signer.hash_alg,
            message_digest: signer.message_digest.clone(),
        };
        let cancelled = std::sync::atomic::AtomicBool::new(false);
        crate::plain_sshkeygen::LocalVerifier::new(
            expected,
            self.policy,
            self.now,
            Path::new(crate::paths::VERIFY_WORK),
            digest,
            std::time::Duration::from_secs(2),
            &cancelled,
        )?
        .verify(signature, message, signer)
    }
}
// Append-only serial custody under the shared writer lock. Unknown/torn records
// refuse; pending documents are never recorded as accepted (cannot skip the wait).
fn serial_prior(root: &Path, name: &str) -> Result<Option<Accepted>, Rejected> {
    let dir = root.join("documents");
    crate::journal::NonceJournal::open(&dir)?;
    let mut prior: Option<Accepted> = None;
    for (n, e) in std::fs::read_dir(&dir).map_err(|_| Rejected::new("serial_custody"))?.enumerate() {
        if n >= crate::capacity::DOCUMENT_SERIALS {
            return Err(Rejected::new("serial_capacity"));
        }
        let e = e.map_err(|_| Rejected::new("serial_custody"))?;
        let file = e.file_name();
        let file = file.to_str().ok_or(Rejected::new("serial_custody"))?;
        let (kind, serial) = file.split_once('-').ok_or(Rejected::new("serial_custody"))?;
        if !matches!(kind, "registry" | "policy") {
            return Err(Rejected::new("serial_custody"));
        }
        let serial = serial.parse::<u64>().map_err(|_| Rejected::new("serial_custody"))?;
        if serial == 0 || file != format!("{kind}-{serial}") {
            return Err(Rejected::new("serial_custody"));
        }
        let raw = read(&e.path())?;
        let digest = parse_hash(std::str::from_utf8(&raw).map_err(|_| Rejected::new("serial_custody"))?)?;
        if kind == name && prior.as_ref().is_none_or(|p| p.serial < serial) {
            prior = Some(Accepted { serial, digest });
        }
    }
    Ok(prior)
}
fn serial_accept(
    root: &Path,
    name: &str,
    serial: u64,
    digest: &Sha256Hex,
    activation: Activation,
) -> Result<(), Rejected> {
    if activation != Activation::Active {
        return Err(Rejected::new("document_pending"));
    }
    let path = root.join("documents").join(format!("{name}-{serial}"));
    match std::fs::symlink_metadata(&path) {
        Ok(_) => {
            if read(&path)? == digest.as_str().as_bytes() {
                Ok(())
            } else {
                Err(Rejected::new("registry_serial_conflict"))
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => write(&path, digest.as_str().as_bytes()),
        Err(_) => Err(Rejected::new("serial_custody")),
    }
}
pub(super) fn run(role: &str, mode: &str) -> Result<(), Rejected> {
    if mode == "--netns-test" {
        if !super::test_namespace() {
            return Err(Rejected::new("test_profile_refused"));
        }
        #[cfg(debug_assertions)]
        {
            spud_response::denylist::enable_test_site();
            let root = PathBuf::from(std::env::args().nth(2).ok_or(Rejected::new("dispatch_arguments"))?);
            let verb = std::env::args().nth(3).ok_or(Rejected::new("dispatch_arguments"))?;
            return lifecycle(
                role,
                &Profile { root, node: "hv2.example.test".into(), config: None, fixture: true },
                &verb,
            );
        }
        #[cfg(not(debug_assertions))]
        return Err(Rejected::new("test_profile_refused"));
    }
    let verb = std::env::args().nth(2).ok_or(Rejected::new("dispatch_arguments"))?;
    if role == "sg-verify" && verb == "trial-facts" {
        crate::local::operator_session()?;
        let target = std::env::args().nth(3).filter(|_| std::env::args().len() == 4)
            .ok_or(Rejected::new("request_arguments"))?;
        let config = crate::config::LocalConfig::load(Path::new(crate::config::DEFAULT_CONFIG))?;
        let profile = Profile { root: config.state_root.clone(), node: config.node.clone(), config: Some(config),
            #[cfg(debug_assertions)] fixture: false };
        let report = trial_facts::capture(&profile, &target)?;
        println!("{}", spud_proto::canonical(&report).map_err(|_| Rejected::new("trial_facts_encoding"))?);
        return Ok(());
    }
    if role == "sg-verify" && (verb.starts_with("request-") || verb == "lease-status") {
        let result = (|| {
            crate::local::operator_session()?;
            let config = crate::config::LocalConfig::load(Path::new(crate::config::DEFAULT_CONFIG))?;
            let profile = Profile { root: config.state_root.clone(), node: config.node.clone(), config: Some(config),
                #[cfg(debug_assertions)] fixture: false };
            request::run(&profile, &std::env::args().skip(2).collect::<Vec<_>>())
        })();
        return result;
    }
    if role == "sg-verify" && verb == "relay" && std::env::args().len() == 3 {
        return request::relay();
    }
    if std::env::args().len() != 3
        || !matches!(
            (role, verb.as_str()),
            ("sg-verify", "admit" | "confirm-documents" | "document-signing" | "unfreeze" | "recovery-generate" | "recovery-regenerate" | "recovery-release" | "recovery-replace" | "recovery-cancel" | "recovery-activate" | "recovery-status")
                | ("sg-apply", "apply" | "reconcile")
                | ("sg-guardian", "cycle")
        )
    {
        return Err(Rejected::new("bridge_profile_unsupported"));
    }
    if verb == "unfreeze" { crate::local::operator_session()?; }
    // Stage A4 version binding: enforced up front for admission, apply and
    // unfreeze; deferred until after the guardian's expiry/cleanup work; only
    // reported for recovery-release. Every other qualification check still runs.
    let gate = crate::config::version_gate(role, &verb);
    let (config, versions) = crate::config::LocalConfig::load_gated(Path::new(crate::config::DEFAULT_CONFIG), gate)?;
    let root = config.state_root.clone();
    // Stage A4: tree custody, and the other role's write domain is read-only here.
    crate::state_custody::enforce(&root, role, &verb)?;
    let profile = Profile {
        root: config.state_root.clone(),
        node: config.node.clone(),
        config: Some(config),
        #[cfg(debug_assertions)]
        fixture: false,
    };
    crate::config::after_cleanup(
        || {
            lifecycle(role, &profile, &verb)?;
            if role == "sg-guardian" {
                // After the cycle's work: a nearly full journal is logged every cycle, and a
                // full one fails the cycle by name, so guardian health turns red visibly.
                let usage = crate::capacity::usage(&root);
                for u in usage.iter().filter(|u| u.warning()) {
                    println!("{}", u.line());
                }
                crate::capacity::check(&usage)?;
            }
            Ok(())
        },
        // Then PVE/systemd drift fails the cycle by name (guardian health turns
        // red and the ready marker is revoked) without trapping an active lease.
        versions.as_ref(),
    )
}

fn text<'a>(v: &'a Value, key: &str) -> Result<&'a str, Rejected> {
    v.get(key).and_then(Value::as_str).ok_or(Rejected::new("signer_config_invalid"))
}
fn parse_hash(s: &str) -> Result<Sha256Hex, Rejected> {
    Sha256Hex::parse(s).map_err(|_| Rejected::new("config_digest_invalid"))
}
fn exact(v: &Value, keys: &[&str]) -> Result<(), Rejected> {
    if v.as_object().is_some_and(|o| o.len() == keys.len() && keys.iter().all(|k| o.contains_key(*k))) {
        Ok(())
    } else {
        Err(Rejected::new("signer_config_invalid"))
    }
}

struct AdmissionClock(Option<TimePoint>);
impl AuthorityClock for AdmissionClock {
    fn read_trusted(&self) -> Result<TimePoint, Rejected> {
        self.0.clone().ok_or(Rejected::new("time_untrusted"))
    }
}

fn local_document<T>(body: T, value: &Value, prior: Option<&Accepted>) -> Result<Verified<T>, Rejected> {
    let digest = spud_proto::digest::digest_value(value);
    let serial = value.get("serial").and_then(Value::as_u64).ok_or(Rejected::new("registry_serial"))?;
    if let Some(p) = prior {
        if serial < p.serial {
            return Err(Rejected::new("registry_rollback"));
        }
        if serial == p.serial && digest != p.digest {
            return Err(Rejected::new("registry_serial_conflict"));
        }
    }
    Ok(Verified { body, digest, serial, signers: vec![] })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;
    #[test]
    fn serial_custody_survives_reload_and_rejects_conflict_and_torn_entry() {
        spud_response::denylist::enable_test_site();
        let d = tempfile::Builder::new().permissions(std::fs::Permissions::from_mode(0o700)).tempdir().unwrap();
        std::fs::create_dir(d.path().join("documents")).unwrap();
        std::fs::set_permissions(d.path().join("documents"), std::fs::Permissions::from_mode(0o700)).unwrap();
        let _lock = WriterLock::acquire(&d.path().join("writer.lock")).unwrap();
        let digest = spud_proto::digest::sha256_hex(b"generation");
        assert!(serial_prior(d.path(), "registry").unwrap().is_none());
        assert!(
            serial_accept(d.path(), "registry", 1, &digest, Activation::Pending { activates_at: i64::MAX }).is_err()
        );
        assert!(serial_prior(d.path(), "registry").unwrap().is_none());
        serial_accept(d.path(), "registry", 2, &digest, Activation::Active).unwrap();
        assert_eq!(serial_prior(d.path(), "registry").unwrap(), Some(Accepted { serial: 2, digest: digest.clone() }));
        assert!(serial_accept(d.path(), "registry", 2, &Sha256Hex::zero(), Activation::Active).is_err());
        write(&d.path().join("documents/registry-3"), b"torn").unwrap();
        assert!(serial_prior(d.path(), "registry").is_err());
    }
    #[test]
    fn one_key_confirmation_wait_survives_custody_reopen() {
        let root = tempfile::Builder::new().permissions(std::fs::Permissions::from_mode(0o700)).tempdir().unwrap();
        let binding = spud_proto::digest::sha256_hex(b"fixture");
        let confirmation = crate::state_custody::confirmation_for_write(root.path(), "one-key-documents-", &binding).unwrap();
        assert_eq!(confirmation.parent(), Some(root.path().join("confirmations").as_path()));
        {
            let _lock = WriterLock::acquire(&root.path().join("writer.lock")).unwrap();
            write(&confirmation, b"100").unwrap();
        }
        let _lock = WriterLock::acquire(&root.path().join("writer.lock")).unwrap();
        let at = String::from_utf8(read(&confirmation).unwrap()).unwrap().parse::<i64>().unwrap();
        assert_eq!(at, 100);
        assert_eq!(crate::one_key::pending(at, 86499, 86400).unwrap_err().code(), "document_pending");
        crate::one_key::pending(at, 86500, 86400).unwrap();
        assert!(write(&confirmation, b"0").is_err());
    }
    #[test]
    fn confirmation_cannot_drop_or_change_the_leased_target() {
        spud_response::denylist::enable_test_site();
        let (r, _) = test::docs();
        let leased = test::target();
        leased_target_kept(None, &r.body).unwrap();
        leased_target_kept(Some(&leased), &r.body).unwrap();
        let mut changed = r.body.clone();
        changed.targets.first_mut().unwrap().max_lease_s -= 1;
        assert_eq!(leased_target_kept(Some(&leased), &changed).unwrap_err().code(), "document_changes_leased_target");
        let mut dropped = r.body.clone();
        dropped.targets.clear();
        assert_eq!(leased_target_kept(Some(&leased), &dropped).unwrap_err().code(), "document_drops_leased_target");
    }
    #[test]
    fn a_lease_longer_than_the_ticket_limit_refuses_before_anything_is_spent() {
        spud_response::denylist::enable_test_site();
        let mut m = test::manifest(ManifestKind::Activate, LeaseMode::Lease, 1000, CaseId::new_v4(), None);
        for (seconds, ok) in [(120, true), (1800, true), (1801, false), (2400, false), (3600, false)] {
            m.seconds = Some(seconds);
            assert_eq!(bridge_manifest(&m).is_ok(), ok, "{seconds}");
        }
        m.seconds = Some(2400);
        assert_eq!(bridge_manifest(&m).unwrap_err().code(), "lease_duration");
        // A restriction has a least duration too.
        m.level = QuarantineLevel::Q1;
        for (seconds, ok) in [(59, false), (60, true), (1800, true), (1801, false)] {
            m.seconds = Some(seconds);
            let got = bridge_manifest(&m).map_err(|e| e.code());
            assert_eq!(got, if ok { Ok(()) } else { Err("lease_duration") }, "{seconds}");
        }
        m.seconds = Some(120);
        for kind in
            [ManifestKind::AmendAllowance, ManifestKind::RemediateApply, ManifestKind::Hold, ManifestKind::Unfreeze]
        {
            m.kind = kind;
            assert_eq!(bridge_manifest(&m).unwrap_err().code(), "bridge_profile_unsupported", "{kind:?}");
        }
        (m.kind, m.level) = (ManifestKind::Activate, QuarantineLevel::Q3);
        assert_eq!(bridge_manifest(&m).unwrap_err().code(), "bridge_profile_unsupported");
    }
    /// sg-verify cannot write the breaker's state. Entries made while the clock was in doubt
    /// filled a ceiling for good there, and it refused before sg-apply was ever asked.
    #[test]
    fn the_guardian_dates_the_breakers_entries_once_the_clock_is_trusted() {
        use crate::circuit_breaker::{BreakerLimits, CircuitBreakerStore, ContainmentOutcome};
        spud_response::denylist::enable_test_site();
        let private = || std::fs::Permissions::from_mode(0o700);
        let d = tempfile::Builder::new().permissions(private()).tempdir().unwrap();
        let root = d.path().to_path_buf();
        for dir in ["intents", "plans", "breaker"] {
            std::fs::create_dir(root.join(dir)).unwrap();
            std::fs::set_permissions(root.join(dir), private()).unwrap();
        }
        let dir = root.join("breaker");
        let file = dir.join(crate::circuit_breaker::STATE_FILE);
        let now = Reading::wall(true);
        let doubtful = Reading { trusted: false, ..now };
        CircuitBreakerStore::initialize(&dir, BreakerLimits::default()).unwrap();
        let mut gate = BreakerGate::open(&dir, BreakerLimits::default());
        let place = gate.reserve(ContainmentClass::HostIsolation, "guest", doubtful).unwrap();
        gate.settle(place, ContainmentOutcome::Applied, doubtful);
        let undated = || std::fs::read_to_string(&file).unwrap().matches("\"dated\":false").count();
        assert_eq!(undated(), 1);
        let profile = Profile { root: root.clone(), node: "node-a".into(), config: None, fixture: true };
        // Only the guardian: no other role or verb touches it.
        lifecycle("sg-guardian", &profile, "other").unwrap_err();
        lifecycle("sg-apply", &profile, "reconcile").unwrap_err();
        assert_eq!(undated(), 1);
        // A cycle that has nothing to release, and one that fails.
        lifecycle("sg-guardian", &profile, "cycle").unwrap();
        assert_eq!(undated(), 0);
        let hour_on = Reading { now: now.now + 3700, trusted: true };
        let verifier = |at| BreakerGate::open(&dir, BreakerLimits::default()).check(ContainmentClass::HostIsolation, "guest", at);
        assert_eq!(verifier(now).unwrap_err().code(), "breaker_hourly_isolation_cap", "nothing is refunded");
        verifier(hour_on).unwrap();
        gate.removal(ContainmentClass::AddressBlock, "elsewhere", false, doubtful);
        assert_eq!(undated(), 1);
        std::fs::write(root.join("intents/odd"), b"").unwrap();
        lifecycle("sg-guardian", &profile, "cycle").unwrap_err();
        assert_eq!(undated(), 0);
        // Nothing to write, and a breaker that is not there or is damaged: the cycle goes on.
        std::fs::remove_file(root.join("intents/odd")).unwrap();
        let before = std::fs::read(&file).unwrap();
        lifecycle("sg-guardian", &profile, "cycle").unwrap();
        assert_eq!(std::fs::read(&file).unwrap(), before);
        std::fs::write(&file, b"damaged").unwrap();
        lifecycle("sg-guardian", &profile, "cycle").unwrap();
        std::fs::remove_dir_all(&dir).unwrap();
        lifecycle("sg-guardian", &profile, "cycle").unwrap();
        assert!(!dir.exists(), "switched off, nothing is made");
    }
    #[test]
    fn signer_config_rejects_unknown_fields_and_invalid_hashes() {
        spud_response::denylist::enable_test_site();
        assert!(exact(&value(br#"{"keys":[],"extra":1}"#).unwrap(), &["keys"]).is_err());
        assert!(parse_hash("software-key").is_err());
    }
}

#[path = "release_approval.rs"]
pub mod release_approval;
