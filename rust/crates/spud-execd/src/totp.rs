//! RFC 6238 phone approval and immutable executor-local consumption records.
//! The internal envelope is a custody reference, never a software signature.
use crate::{privfile, recovery::WriterLock};
use hmac::{Hmac, Mac};
use sha1::Sha1;
use spud_proto::{
    Rejected, Sha256Hex, Value,
    types::{SignatureAlg, SignatureEnvelope},
};
use spud_response::approval::{Approval, KeyClass, SignatureVerifier, VerifiedSignature};
use std::{io::Read, path::Path};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

fn err() -> Rejected {
    Rejected::new("totp_state_uncertain")
}
fn read(p: &Path) -> Result<Vec<u8>, Rejected> {
    privfile::read_private_file_bounded(p, 131072).map_err(|_| err())
}
fn write(p: &Path, v: &Value) -> Result<(), Rejected> {
    let raw = spud_response::intent::encode_state(v)?;
    privfile::create_private_file_excl(p, &raw).map_err(|_| err())
}
fn load(p: &Path) -> Result<Value, Rejected> {
    spud_response::intent::decode_state(&read(p)?)
}
/// The raw bytes' digest and the decoded record.
fn load_raw(p: &Path) -> Result<(Sha256Hex, Value), Rejected> {
    let raw = read(p)?;
    Ok((spud_proto::digest::sha256_hex(&raw), spud_response::intent::decode_state(&raw)?))
}
/// Failures counted towards lockout are those less than this many seconds old.
const WINDOW: i64 = 600;
/// Fold aged failure records once this many are on disk.
const FOLD_AT: usize = 64;
/// Folded-failure summary files are named by the highest failure number they hold.
const FOLDED: &str = "failures-folded-";
/// Cumulative summary of folded failure records: how many, the highest number and
/// time among them, and a digest chain over each record's number and raw digest.
#[derive(Clone)]
struct Folded {
    max_seq: u64,
    count: u64,
    max_at: i64,
    chain: Sha256Hex,
}
impl Folded {
    fn value(&self) -> Value {
        Value::Object(spud_proto::map_of([
            ("schema", Value::from("spudguard.totp-failures-folded.v1")),
            ("count", Value::from(self.count)),
            ("max_seq", Value::from(self.max_seq)),
            ("max_at", Value::from(self.max_at)),
            ("chain", Value::from(self.chain.as_str())),
        ]))
    }
    fn parse(v: &Value, number: u64) -> Result<Self, Rejected> {
        let folded = Self {
            max_seq: v.get("max_seq").and_then(Value::as_u64).ok_or_else(err)?,
            count: v.get("count").and_then(Value::as_u64).ok_or_else(err)?,
            max_at: v.get("max_at").and_then(Value::as_i64).ok_or_else(err)?,
            chain: v.get("chain").and_then(Value::as_str).and_then(|s| Sha256Hex::parse(s).ok()).ok_or_else(err)?,
        };
        if v.as_object().is_none_or(|o| o.len() != 5) || folded.value() != *v || folded.max_seq != number || folded.count == 0 {
            return Err(err());
        }
        Ok(folded)
    }
}
fn otp(secret: &[u8], counter: u64, digits: u32) -> Result<String, Rejected> {
    let mut mac = Hmac::<Sha1>::new_from_slice(secret).map_err(|_| err())?;
    mac.update(&counter.to_be_bytes());
    let hash = mac.finalize().into_bytes();
    let offset = usize::from(*hash.get(19).ok_or_else(err)? & 15);
    let n =
        u32::from_be_bytes(hash.get(offset..offset + 4).ok_or_else(err)?.try_into().map_err(|_| err())?) & 0x7fff_ffff;
    Ok(format!("{:0width$}", n % 10u32.pow(digits), width = digits as usize))
}
fn record(digest: &Sha256Hex, not_after: i64, at: i64, event: &str) -> Value {
    Value::Object(spud_proto::map_of([
        ("schema", Value::from("spudguard.approval-notification.v1")),
        ("event", Value::from(event)),
        ("manifest_digest", Value::from(digest.as_str())),
        ("not_after", Value::from(not_after)),
        ("at", Value::from(at)),
    ]))
}
/// Caller holds the shared writer lock. Successful use is fsynced before admission.
/// Failed attempts and the lockout notification are also immutable and durable.
pub fn consume(
    root: &Path,
    secret_path: &Path,
    code: &str,
    digest: &Sha256Hex,
    not_after: i64,
    now: i64,
    _lock: &WriterLock,
) -> Result<Approval, Rejected> {
    consume_loaded(root, code, digest, not_after, now, _lock, || {
        let metadata = std::fs::symlink_metadata(secret_path).map_err(|_| Rejected::new("totp_secret_custody"))?;
        use std::os::unix::fs::MetadataExt;
        if metadata.uid() != 0 || metadata.mode() & 0o027 != 0 {
            return Err(Rejected::new("totp_secret_custody"));
        }
        // 0640 permits only the dedicated verifier group; no other identity gets this mount.
        let secret = Zeroizing::new(crate::config::trusted(secret_path, 64)?.0);
        if secret.len() != 20 {
            return Err(Rejected::new("totp_secret_custody"));
        }
        Ok(secret)
    })
}
// One journal implementation for code checks; the loader runs after lockout checks.
// Production still uses only the root-owned trusted secret reader above.
pub(crate) fn consume_loaded(
    root: &Path, code: &str, digest: &Sha256Hex, not_after: i64, now: i64,
    _lock: &WriterLock,
    load_secret: impl FnOnce() -> Result<Zeroizing<Vec<u8>>, Rejected>,
) -> Result<Approval, Rejected> {
    let dir = root.join("totp");
    crate::journal::NonceJournal::open(&dir)?;
    // Failure records: (number, time, path, raw digest). Aged ones are folded into
    // one cumulative summary so a caller inside the rate limit cannot fill this
    // directory; the count and a digest chain of every folded record are kept.
    let mut live = Vec::new();
    let mut summaries = Vec::new();
    for (n, entry) in std::fs::read_dir(&dir).map_err(|_| err())?.enumerate() {
        if n >= crate::capacity::TOTP {
            return Err(Rejected::new("totp_capacity"));
        }
        let entry = entry.map_err(|_| err())?;
        let name = entry.file_name().to_string_lossy().into_owned();
        if let Some(number) = name.strip_prefix(FOLDED) {
            let number = number.parse::<u64>().map_err(|_| err())?;
            if name != format!("{FOLDED}{number}") {
                return Err(err());
            }
            summaries.push((Folded::parse(&load(&entry.path())?, number)?, entry.path()));
        } else if let Some(number) = name.strip_prefix("failure-") {
            let number = number.parse::<u64>().map_err(|_| err())?;
            let (digest, v) = load_raw(&entry.path())?;
            let at = v.get("at").and_then(Value::as_i64).ok_or_else(err)?;
            live.push((number, at, entry.path(), digest));
        } else if !name.starts_with("use-") {
            return Err(err());
        }
    }
    // The highest summary is cumulative; lower ones and failures it already holds
    // are leftovers of an interrupted fold. They are not counted twice.
    summaries.sort_by_key(|(f, _)| f.max_seq);
    let folded = summaries.last().map(|(f, _)| f.clone());
    let folded_max = folded.as_ref().map_or(0, |f| f.max_seq);
    let (leftovers, mut live): (Vec<_>, Vec<_>) = live.into_iter().partition(|f| f.0 <= folded_max);
    live.sort_by_key(|f| f.0);
    // Backward clocks never erase failures. A folded failure could fall inside the
    // window only if the clock went back past it; then refuse, as if it counted.
    if folded.as_ref().is_some_and(|f| now.saturating_sub(f.max_at) < WINDOW) {
        return Err(Rejected::new("totp_locked"));
    }
    let failures = live.iter().filter(|f| now.saturating_sub(f.1) < WINDOW).count();
    let seq = live.last().map_or(folded_max, |f| f.0.max(folded_max));
    if live.len() >= FOLD_AT {
        // Fold only a prefix by number, each record already outside the window, so
        // every failure numbered up to the summary is in it and none still counts.
        let aged = live.iter().take_while(|f| now.saturating_sub(f.1) >= WINDOW).count();
        if aged > 0 {
            let old = live.get(..aged).ok_or_else(err)?;
            let mut next = folded.clone().unwrap_or(Folded { max_seq: 0, count: 0, max_at: i64::MIN, chain: Sha256Hex::zero() });
            for (number, at, _, digest) in old {
                next.count = next.count.checked_add(1).ok_or_else(err)?;
                next.max_seq = *number;
                next.max_at = next.max_at.max(*at);
                next.chain = spud_proto::digest::sha256_hex(format!("{}:{number}:{digest}", next.chain).as_bytes());
            }
            write(&dir.join(format!("{FOLDED}{}", next.max_seq)), &next.value())?;
            // Only after the new summary is durable: remove what it now holds.
            for path in old.iter().map(|f| &f.2).chain(leftovers.iter().map(|f| &f.2)).chain(summaries.iter().map(|s| &s.1)) {
                std::fs::remove_file(path).map_err(|_| err())?;
            }
            privfile::sync_parent(&dir.join(format!("{FOLDED}{}", next.max_seq))).map_err(|_| err())?;
        }
    }
    if failures >= 5 {
        return Err(Rejected::new("totp_locked"));
    }
    let secret = load_secret()?;
    let step = u64::try_from(now).map_err(|_| err())? / 30;
    let mut matched = None;
    for counter in [step.saturating_sub(1), step, step.saturating_add(1)] {
        let candidate = Zeroizing::new(otp(&secret, counter, 6)?);
        if candidate.as_bytes().ct_eq(code.as_bytes()).into() {
            matched = Some(counter);
        }
    }
    let Some(counter) = matched else {
        let event = if failures == 4 { "totp_lockout" } else { "totp_wrong" };
        write(&dir.join(format!("failure-{}", seq + 1)), &record(digest, not_after, now, event))?;
        if failures == 4 {
            eprintln!("totp_lockout_notification_queued");
        }
        return Err(Rejected::new(if failures == 4 { "totp_locked" } else { "totp_wrong" }));
    };
    let path = dir.join(format!("use-{counter}"));
    if path.try_exists().map_err(|_| err())? {
        return Err(Rejected::new("totp_replay"));
    }
    write(&path, &record(digest, not_after, now, "totp_approval"))?;
    Ok(Approval {
        manifest_digest: digest.clone(),
        received_at: now,
        envelope: SignatureEnvelope {
            alg: SignatureAlg::AutoEd25519,
            key_id: "totp-custody".into(),
            signature: counter.to_string(),
            authenticator_data: None,
            client_data_json: None,
        },
    })
}
/// Verifies only executor-private, durable custody; never accepts a submitted code.
pub struct CustodyVerifier<'a>(pub &'a Path);
impl SignatureVerifier for CustodyVerifier<'_> {
    fn verify(
        &self,
        namespace: &str,
        digest: &Sha256Hex,
        env: &SignatureEnvelope,
    ) -> Result<VerifiedSignature, Rejected> {
        if namespace != spud_response::namespace::MANIFEST
            || env.key_id != "totp-custody"
            || env.alg != SignatureAlg::AutoEd25519
            || env.authenticator_data.is_some()
            || env.client_data_json.is_some()
        {
            return Err(Rejected::new("approver_mismatch"));
        }
        let counter = env.signature.parse::<u64>().map_err(|_| err())?;
        let v = load(&self.0.join("totp").join(format!("use-{counter}")))?;
        if v.get("manifest_digest").and_then(Value::as_str) != Some(digest.as_str())
            || v.get("event").and_then(Value::as_str) != Some("totp_approval")
        {
            return Err(Rejected::new("approval_digest_mismatch"));
        }
        Ok(VerifiedSignature {
            key_id: "totp".into(),
            key_identity: [0; 32],
            class: KeyClass::Totp,
            user_presence: false,
            user_verification: false,
        })
    }
}
/// Read bounded terminal input; never accept codes as command-line arguments.
pub(crate) fn terminal_line(prompt: &str, max: usize) -> Result<Zeroizing<String>, Rejected> {
    // A frozen browser terminal may never hang up, and callers often hold the
    // writer lock here. The default alarm action ends this process, so an
    // abandoned prompt cannot block the node. Effects run only after it is cancelled.
    nix::unistd::alarm::set(PROMPT_SECONDS);
    let line = read_terminal_line(prompt, max);
    nix::unistd::alarm::cancel();
    line
}
const PROMPT_SECONDS: u32 = 300;
fn read_terminal_line(prompt: &str, max: usize) -> Result<Zeroizing<String>, Rejected> {
    use std::io::Write;
    println!("{prompt}");
    std::io::stdout().flush().map_err(|_| err())?;
    let mut line = Zeroizing::new(String::new());
    // Byte-at-a-time avoids buffering later interactive responses or waiting for EOF.
    for _ in 0..=max {
        let mut byte = [0u8; 1];
        if std::io::stdin().read(&mut byte).map_err(|_| err())? == 0 { break; }
        let byte = byte.first().copied().ok_or_else(err)?;
        if byte == b'\n' { return Ok(line); }
        if !byte.is_ascii() || line.len() == max { return Err(Rejected::new("enrollment_input")); }
        line.push(char::from(byte));
    }
    Err(Rejected::new("enrollment_confirmation_required"))
}
const ENROLL_TRIES: u8 = 5;
/// Owner-run enrollment. New secrets stay in memory until app confirmation.
pub fn enroll(reset: bool) -> Result<(), Rejected> {
    crate::local::operator_session()?;
    let config = crate::config::LocalConfig::load(Path::new(crate::config::DEFAULT_CONFIG))?;
    enroll_at(&config, Path::new("/etc/spudguard/totp.secret"), reset, terminal_line)
}
fn enroll_at(
    config: &crate::config::LocalConfig,
    path: &Path,
    reset: bool,
    mut input: impl FnMut(&str, usize) -> Result<Zeroizing<String>, Rejected>,
) -> Result<(), Rejected> {
    if config.approver != spud_response::approval_methods::ApprovalMethod::CodePerNode { return Err(Rejected::new("approver_mismatch")); }
    let lock = WriterLock::acquire_waiting(&config.state_root.join("writer.lock"))?;
    crate::replacement::fence(&config.state_root)?;
    let exists = match std::fs::symlink_metadata(path) {
        Ok(_) => true,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => false,
        Err(_) => return Err(err()),
    };
    if !exists {
        let dir=config.state_root.join("totp");
        match std::fs::symlink_metadata(&dir) {
            Ok(_) => {
                crate::journal::NonceJournal::open(&dir)?;
                if std::fs::read_dir(&dir).map_err(|_|err())?.next().transpose().map_err(|_|err())?.is_some() {
                    return Err(Rejected::new("enrollment_missing_active_secret_owner_review_required"));
                }
            }
            Err(e) if e.kind()==std::io::ErrorKind::NotFound=>{},
            Err(_)=>return Err(err()),
        }
    }
    if exists {
        if reset {
            let phrase = input("Type RESET SPUDGUARD TOTP to replace the secret without a current code:", 64)?;
            if phrase.trim() != "RESET SPUDGUARD TOTP" { return Err(Rejected::new("enrollment_reset_refused")); }
            // The audit directory is also the existing notification consumer's outbox.
            crate::local::audit(config, "totp-reset-authorized-notification-queued")?;
        } else {
            let code = input("Enter a valid CURRENT authenticator code to replace enrollment:", 64)?;
            let now = crate::clock::Clock::wall_ms(&crate::clock::SystemClock) / 1000;
            consume(&config.state_root, path, code.trim(), &Sha256Hex::zero(), now + 90, now, &lock)?;
        }
    } else if reset {
        return Err(Rejected::new("enrollment_reset_without_secret"));
    }
    let mut secret = Zeroizing::new([0u8; 20]);
    std::fs::File::open("/dev/urandom").and_then(|mut f| f.read_exact(secret.as_mut())).map_err(|_| err())?;
    show_new_account(&config.node, secret.as_ref());
    confirm_with_retries(&secret[..], "Add the account in your app, then enter its code to activate enrollment:", 64, &mut input)?;
    crate::local::audit(config, "totp-enrollment-confirmed-notification-queued")?;
    if exists { crate::config::trusted(path, 64)?; }
    // A valid current code proved this replacement. Only --reset, which has no
    // current credential, waits.
    if exists && reset {
        let now=crate::clock::Clock::wall_ms(&crate::clock::SystemClock)/1000;
        return crate::dispatch::flow::recovery::totp_pending(config,secret.as_ref(),now,&lock);
    }
    publish_secret(path, secret.as_ref(), exists)?;
    println!("Enrollment activated. Preserve private journals; wait for a new code before approval.");
    Ok(())
}
/// Build an unpublished 0600 inode, assign the dedicated group, then publish 0640.
fn publish_secret(path: &Path, secret: &[u8], replace: bool) -> Result<(), Rejected> {
    use std::{io::Write, os::unix::fs::{OpenOptionsExt, PermissionsExt}};
    let (_, gid) = crate::service_identity::resolve()?;
    use std::os::unix::fs::{DirBuilderExt, MetadataExt};
    let staging = path.parent().ok_or_else(err)?.join(".enrollment");
    match std::fs::DirBuilder::new().mode(0o700).create(&staging) {
        Ok(()) => privfile::sync_parent(&staging).map_err(|_| err())?,
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {},
        Err(_) => return Err(err()),
    }
    let metadata = std::fs::symlink_metadata(&staging).map_err(|_| err())?;
    if !metadata.is_dir() || metadata.file_type().is_symlink() || metadata.uid() != 0 || metadata.mode() & 0o777 != 0o700 {
        return Err(Rejected::new("enrollment_staging_custody"));
    }
    // A shared service UID must not read an unpublished or interrupted secret
    // through a second path outside the unit's hidden active-secret mount.
    let pending = staging.join("totp.secret-pending");
    // Check all ancestors with the same production custody reader.
    crate::config::trusted(path.parent().ok_or_else(err)?.join("quarantine.json").as_path(), 131072)?;
    let mut file = std::fs::OpenOptions::new().write(true).create_new(true).mode(0o600)
        .custom_flags(nix::libc::O_NOFOLLOW | nix::libc::O_CLOEXEC).open(&pending).map_err(|_| err())?;
    file.write_all(secret).map_err(|_| err())?;
    nix::unistd::fchown(&file, Some(nix::unistd::Uid::from_raw(0)), Some(nix::unistd::Gid::from_raw(gid))).map_err(|_| err())?;
    file.set_permissions(std::fs::Permissions::from_mode(0o640)).map_err(|_| err())?;
    file.sync_all().map_err(|_| err())?;
    if replace { std::fs::rename(&pending, path).map_err(|_| err())?; }
    else {
        std::fs::hard_link(&pending, path).map_err(|_| err())?;
        std::fs::remove_file(&pending).map_err(|_| err())?;
    }
    privfile::sync_parent(&pending).map_err(|_| err())?;
    privfile::sync_parent(path).map_err(|_| err())
}
/// Displays a new secret once, on the operator terminal only.
pub(crate) fn show_new_account(label: &str, secret: &[u8]) {
    let encoded = Zeroizing::new(base32(secret));
    let uri = Zeroizing::new(format!("otpauth://totp/SpudGuard:{label}?secret={}&issuer=SpudGuard&algorithm=SHA1&digits=6&period=30", encoded.as_str()));
    match crate::qr::terminal(uri.as_str()) {
        Ok(code) => {
            println!("Scan this QR code with your authenticator app. It must be on a different screen from your phone.");
            print!("{}", code.as_str());
        }
        Err(_) => println!("This account name is too long for a QR code. Use the secret below."),
    }
    let groups: Vec<&str> = encoded.as_bytes().chunks(4).filter_map(|c| std::str::from_utf8(c).ok()).collect();
    let spaced = Zeroizing::new(groups.join(" "));
    println!("Can't scan it? Add SpudGuard / {label} by hand: time-based, SHA1, 6 digits, 30 seconds.");
    println!("Secret: {}", spaced.as_str());
}
/// A new secret stays in memory, so a mistyped code need not start the setup again.
pub(crate) fn confirm_with_retries(
    secret: &[u8],
    prompt: &str,
    max: usize,
    input: &mut impl FnMut(&str, usize) -> Result<Zeroizing<String>, Rejected>,
) -> Result<(Zeroizing<String>, i64), Rejected> {
    for left in (0..ENROLL_TRIES).rev() {
        let code = input(prompt, max)?;
        let now = crate::clock::Clock::wall_ms(&crate::clock::SystemClock) / 1000;
        match confirm_new(secret, code.trim(), now) {
            Ok(()) => return Ok((code, now)),
            Err(rejected) if left == 0 => return Err(rejected),
            Err(_) => println!("That code did not match. {left} more tries. Wait for the next code, and check your phone's time is automatic."),
        }
    }
    Err(Rejected::new("enrollment_confirmation_required"))
}
pub(crate) fn confirm_new(secret: &[u8], code: &str, now: i64) -> Result<(), Rejected> {
    let step = u64::try_from(now).map_err(|_| err())? / 30;
    for counter in [step.saturating_sub(1), step, step.saturating_add(1)] {
        let candidate = Zeroizing::new(otp(secret, counter, 6)?);
        if bool::from(candidate.as_bytes().ct_eq(code.as_bytes())) { return Ok(()); }
    }
    Err(Rejected::new("enrollment_confirmation_required"))
}
pub(crate) fn base32(raw: &[u8]) -> String {
    let alphabet = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    let mut out = String::new();
    let mut bits = 0u32;
    let mut count = 0;
    for b in raw {
        bits = (bits << 8) | u32::from(*b);
        count += 8;
        while count >= 5 {
            count -= 5;
            out.push(*alphabet.get(((bits >> count) & 31) as usize).unwrap_or(&b'A') as char);
        }
    }
    if count > 0 {
        out.push(*alphabet.get(((bits << (5 - count)) & 31) as usize).unwrap_or(&b'A') as char);
    }
    out
}

#[cfg(debug_assertions)]
pub(crate) fn crash_fixture(root: &Path, good: bool, lock: &WriterLock) -> Result<(), Rejected> {
    let now = crate::clock::Clock::wall_ms(&crate::clock::SystemClock) / 1000;
    let secret = [7; 20];
    let counter = std::fs::read_to_string(root.join("totp-counter"))
        .ok()
        .and_then(|s| s.parse::<u64>().ok())
        .ok_or(Rejected::new("test_totp_counter"))?;
    let code = if good { otp(&secret, counter, 6)? } else { "invalid".into() };
    consume(root, &root.join("totp.secret"), &code, &Sha256Hex::zero(), now + 90, now, lock)?;
    Ok(())
}

/// Repair only a proven unpublished temporary inode or its proven published alias.
/// No journal or credential is removed; uncertain lineage needs owner review.
pub fn repair_enrollment() -> Result<(),Rejected> {
    crate::local::operator_session()?;
    let config=crate::config::LocalConfig::load(Path::new(crate::config::DEFAULT_CONFIG))?;
    let _lock=WriterLock::acquire_waiting(&config.state_root.join("writer.lock"))?;
    use std::os::unix::fs::MetadataExt;
    let pending=Path::new("/etc/spudguard/.enrollment/totp.secret-pending");
    let active=Path::new("/etc/spudguard/totp.secret");
    let m=match std::fs::symlink_metadata(pending) {
        Ok(m)=>m,Err(e) if e.kind()==std::io::ErrorKind::NotFound=>{println!("No interrupted enrollment material.");return Ok(());},Err(_)=>return Err(err()),
    };
    if !m.is_file() || m.uid()!=0 || m.mode()&0o027!=0 || m.len()>20 {return Err(Rejected::new("enrollment_repair_uncertain_owner_review_required"));}
    let a=std::fs::symlink_metadata(active);
    let published=a.as_ref().is_ok_and(|a| a.dev()==m.dev() && a.ino()==m.ino());
    if published && (m.nlink()!=2 || m.len()!=20) || !published && m.nlink()!=1 {return Err(Rejected::new("enrollment_repair_uncertain_owner_review_required"));}
    // Publication always chmods and fsyncs 0640 before exposing the active name.
    // A ready inode without a matching active alias may have approved actions.
    if !published && m.mode()&0o777!=0o600 {return Err(Rejected::new("enrollment_repair_may_have_activated_owner_review_required"));}
    if let Err(e)=a && e.kind()!=std::io::ErrorKind::NotFound {return Err(err());}
    crate::local::audit(&config,if published {"enrollment-repair-published-alias"} else {"enrollment-repair-unpublished-material"})?;
    // Retain the unpublished secret privately as evidence; move only its name.
    if published {std::fs::remove_file(pending).map_err(|_|err())?;} else {
        let retained=pending.with_extension(format!("retained-{}",crate::printed_recovery::command_nonce()?));
        std::fs::rename(pending,retained).map_err(|_|err())?;
    }
    privfile::sync_parent(pending).map_err(|_|err())?;
    println!("{}",if published {"Published account retained; interrupted alias repaired. Existing account may already have approved actions."} else {"Unpublished material retained privately. Restart enrollment; no active credential was changed."});
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn custody_reference_binds_digest_and_rejects_other_namespaces_and_torn_state() {
        spud_response::denylist::enable_test_site();
        use std::os::unix::fs::PermissionsExt;
        let d = tempfile::Builder::new().permissions(std::fs::Permissions::from_mode(0o700)).tempdir().unwrap();
        std::fs::create_dir(d.path().join("totp")).unwrap();
        std::fs::set_permissions(d.path().join("totp"), std::fs::Permissions::from_mode(0o700)).unwrap();
        let digest = spud_proto::digest::sha256_hex(b"canonical manifest including not_after");
        let path = d.path().join("totp/use-100");
        write(&path, &record(&digest, 3090, 3000, "totp_approval")).unwrap();
        let env = SignatureEnvelope {
            alg: SignatureAlg::AutoEd25519,
            key_id: "totp-custody".into(),
            signature: "100".into(),
            authenticator_data: None,
            client_data_json: None,
        };
        let v = CustodyVerifier(d.path());
        assert_eq!(v.verify(spud_response::namespace::MANIFEST, &digest, &env).unwrap().class, KeyClass::Totp);
        assert!(v.verify(spud_response::namespace::REGISTRY, &digest, &env).is_err());
        assert!(v.verify(spud_response::namespace::MANIFEST, &Sha256Hex::zero(), &env).is_err());
        std::fs::write(path, b"torn").unwrap();
        assert!(v.verify(spud_response::namespace::MANIFEST, &digest, &env).is_err());
    }
    #[test]
    fn rfc6238_sha1_vectors() {
        spud_response::denylist::enable_test_site();
        for (t, expected) in [
            (59, "94287082"),
            (1111111109, "07081804"),
            (1111111111, "14050471"),
            (1234567890, "89005924"),
            (2000000000, "69279037"),
            (20000000000, "65353130"),
        ] {
            assert_eq!(otp(b"12345678901234567890", t / 30, 8).unwrap(), expected);
            assert_eq!(otp(b"12345678901234567890", t / 30, 6).unwrap(), &expected[2..]);
        }
        assert_eq!(base32(b"12345678901234567890"), "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ");
    }
}

#[cfg(test)]
mod durable_code_tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;
    #[test]
    fn wrong_replay_and_lockout_survive_writer_reopen_without_saving_codes() {
        let d = tempfile::Builder::new().permissions(std::fs::Permissions::from_mode(0o700)).tempdir().unwrap();
        std::fs::create_dir(d.path().join("totp")).unwrap();
        std::fs::set_permissions(d.path().join("totp"), std::fs::Permissions::from_mode(0o700)).unwrap();
        let digest = Sha256Hex::zero();
        let secret = [7;20];
        let code = otp(&secret, 100, 6).unwrap();
        {
            let lock = WriterLock::acquire(&d.path().join("writer.lock")).unwrap();
            consume_loaded(d.path(), &code, &digest, 3090, 3000, &lock, || Ok(Zeroizing::new(secret.to_vec()))).unwrap();
        }
        {
            let lock = WriterLock::acquire(&d.path().join("writer.lock")).unwrap();
            assert_eq!(consume_loaded(d.path(), &code, &digest, 3090, 3000, &lock, || Ok(Zeroizing::new(secret.to_vec()))).unwrap_err().code(), "totp_replay");
            for attempt in 0..5 {
                let expected = if attempt == 4 { "totp_locked" } else { "totp_wrong" };
                assert_eq!(consume_loaded(d.path(), "invalid", &digest, 3090, 3000, &lock, || Ok(Zeroizing::new(secret.to_vec()))).unwrap_err().code(), expected);
            }
        }
        let lock = WriterLock::acquire(&d.path().join("writer.lock")).unwrap();
        for now in [2999,3000,3599] {
            assert_eq!(consume_loaded(d.path(), &code, &digest, 3690, now, &lock, || panic!("locked state must refuse before reading secret")).unwrap_err().code(), "totp_locked");
        }
        let next = otp(&secret, 120, 6).unwrap();
        consume_loaded(d.path(), &next, &digest, 3690, 3600, &lock, || Ok(Zeroizing::new(secret.to_vec()))).unwrap();
        for entry in std::fs::read_dir(d.path().join("totp")).unwrap() {
            let raw = read(&entry.unwrap().path()).unwrap();
            assert!(!String::from_utf8(raw).unwrap().contains(&code));
        }
    }
}

#[cfg(test)]
mod failure_bound_tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;
    fn files(d: &Path) -> Vec<String> {
        std::fs::read_dir(d.join("totp")).unwrap().map(|e| e.unwrap().file_name().into_string().unwrap()).collect()
    }
    /// Review 2026-11-27 F3: spaced wrong codes (inside the rate limit) must not fill
    /// the phone-code journal for good, and folding must not reset the guess limit.
    #[test]
    fn spaced_wrong_codes_fold_and_cannot_reset_the_guess_limit() {
        let d = tempfile::Builder::new().permissions(std::fs::Permissions::from_mode(0o700)).tempdir().unwrap();
        std::fs::create_dir(d.path().join("totp")).unwrap();
        std::fs::set_permissions(d.path().join("totp"), std::fs::Permissions::from_mode(0o700)).unwrap();
        let lock = WriterLock::acquire(&d.path().join("writer.lock")).unwrap();
        let digest = Sha256Hex::zero();
        let secret = [7; 20];
        let load = || Ok(Zeroizing::new(secret.to_vec()));
        let try_at = |code: &str, now: i64| consume_loaded(d.path(), code, &digest, now + 90, now, &lock, load);
        let mut wrong = 0u64;
        for i in 0..200 {
            assert_eq!(try_at("invalid", 10_000 + i * 200).unwrap_err().code(), "totp_wrong", "{i}");
            wrong += 1;
        }
        let names = files(d.path());
        assert!(names.len() <= FOLD_AT + 1, "{} files", names.len());
        let summary: Vec<_> = names.iter().filter(|n| n.starts_with(FOLDED)).collect();
        assert_eq!(summary.len(), 1);
        let v = load_raw(&d.path().join("totp").join(summary[0])).unwrap().1;
        let live = names.iter().filter(|n| n.starts_with("failure-")).count() as u64;
        assert_eq!(v.get("count").and_then(Value::as_u64).unwrap() + live, wrong, "every failure is still counted");
        // The guess limit is intact: five fresh wrong codes lock, as on a new node.
        let later = 10_000 + 200 * 200 + 1000;
        for attempt in 0..5 {
            let expected = if attempt == 4 { "totp_locked" } else { "totp_wrong" };
            assert_eq!(try_at("invalid", later).unwrap_err().code(), expected);
        }
        let good = otp(&secret, u64::try_from(later).unwrap() / 30, 6).unwrap();
        assert_eq!(try_at(&good, later).unwrap_err().code(), "totp_locked");
        // A clock set back into the folded period refuses rather than forgetting.
        let early = otp(&secret, 10_050 / 30, 6).unwrap();
        assert_eq!(try_at(&early, 10_050).unwrap_err().code(), "totp_locked");
    }
    /// A crash after a summary is written but before the folded records are removed:
    /// they are not counted twice, numbering continues, and the next fold clears them.
    #[test]
    fn interrupted_fold_leftovers_are_not_counted_twice() {
        let d = tempfile::Builder::new().permissions(std::fs::Permissions::from_mode(0o700)).tempdir().unwrap();
        let dir = d.path().join("totp");
        std::fs::create_dir(&dir).unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        let lock = WriterLock::acquire(&d.path().join("writer.lock")).unwrap();
        let digest = Sha256Hex::zero();
        let now = 100_000;
        // Five failures inside the window, all already folded into summary 5.
        for n in 1..=5 {
            write(&dir.join(format!("failure-{n}")), &record(&digest, now, now - 10, "totp_wrong")).unwrap();
        }
        let folded = Folded { max_seq: 5, count: 5, max_at: now - 10, chain: Sha256Hex::zero() };
        write(&dir.join(format!("{FOLDED}5")), &folded.value()).unwrap();
        let try_at = |at: i64| consume_loaded(d.path(), "invalid", &digest, at + 90, at, &lock, || Ok(Zeroizing::new(vec![7; 20])));
        // Their summary says they may be in the window: refuse, never forget.
        assert_eq!(try_at(now).unwrap_err().code(), "totp_locked");
        // Once out of the window they count once, not twice, and numbering continues.
        assert_eq!(try_at(now + 700).unwrap_err().code(), "totp_wrong");
        assert!(dir.join("failure-6").exists());
        // A torn summary is never read as room to spare.
        std::fs::write(dir.join(format!("{FOLDED}9")), b"torn").unwrap();
        assert!(try_at(now + 800).is_err());
        assert!(!dir.join("failure-7").exists());
    }
}
