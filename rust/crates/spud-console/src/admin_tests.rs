//! Admin unlock against a real operator store in a private temporary folder: the three proofs,
//! what they count and use up, how an unlock ends, and the files behind it.
use super::*;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

const START: u64 = 1_700_000_200;
const KEY: &str = "correct horse battery";

fn private_dir() -> tempfile::TempDir {
    tempfile::Builder::new().permissions(std::fs::Permissions::from_mode(0o700)).tempdir().unwrap()
}

fn mode(path: &Path) -> u32 {
    std::fs::metadata(path).unwrap().permissions().mode() & 0o777
}

fn code(r: Result<AdminAuth>) -> &'static str {
    r.unwrap_err().code()
}

/// An operator store, a clock the test moves, and the files of all three ways of unlocking.
struct Lab {
    dir: tempfile::TempDir,
    time: Arc<AtomicU64>,
    store: OperatorStore,
    admin: AdminSettings,
}

impl Lab {
    fn new() -> Self {
        let dir = private_dir();
        let time = Arc::new(AtomicU64::new(START));
        let t = time.clone();
        let clock: crate::api::Clock = Arc::new(move || t.load(Ordering::SeqCst) as f64);
        let store = OperatorStore::open(&dir.path().join("operator.sqlite"), Arc::new(crate::cases::Unconfigured), None, clock).unwrap();
        let at = |name: &str| Some(dir.path().join("admin").join(name));
        let admin = AdminSettings {
            key_file: at("admin.key"),
            totp_file: at("totp.secret"),
            ssh_keys_file: at("admin_keys"),
            passkeys_file: at("passkeys.json"),
            model_keys_dir: at("models"),
            require_hardware_key_for_live_quarantine: false,
        };
        keep_test_key(admin.key_file.as_deref().unwrap(), KEY).unwrap();
        put_file(admin.totp_file.as_deref().unwrap(), RFC_SECRET, false).unwrap();
        put_file(admin.ssh_keys_file.as_deref().unwrap(), ed25519().public_key().to_openssh().unwrap().as_bytes(), false).unwrap();
        Lab { dir, time, store, admin }
    }

    fn sign_in(&mut self) -> SignedIn {
        let ticket = self.store.mint().unwrap();
        let (token, session, _) = self.store.login_on_route(&ticket, 24.0 * 3600.0, Some("loopback")).unwrap();
        SignedIn {
            actor: session.actor,
            csrf: Zeroizing::new(session.csrf),
            started: Some(self.now() as f64),
            expires: session.expires_at,
            token: Zeroizing::new(token),
        }
    }

    fn now(&self) -> u64 {
        self.time.load(Ordering::SeqCst)
    }

    fn pass(&self, seconds: u64) {
        self.time.fetch_add(seconds, Ordering::SeqCst);
    }

    fn unlock(&mut self, s: &SignedIn, attempt: &Attempt<'_>) -> Result<AdminAuth> {
        unlock(&mut self.store, &self.admin, s, attempt)
    }

    fn state(&self, s: &SignedIn) -> AdminState {
        state(&self.dir.path().join("operator.sqlite"), &s.token, self.now() as f64).unwrap()
    }

    fn unlocked(&self, s: &SignedIn) -> bool {
        self.state(s).unlocked.is_some()
    }

    fn count(&self, sql: &str) -> i64 {
        self.store.conn().query_row(sql, [], |r| r.get(0)).unwrap()
    }

    fn audit(&self, kind: &str) -> i64 {
        self.store.verify_audit(None).unwrap();
        self.store.conn().query_row("SELECT count(*) FROM audit WHERE instr(body,?)>0", [format!("\"kind\":\"{kind}\"")], |r| r.get(0)).unwrap()
    }

    /// The code the secret gives now, `steps` steps away.
    fn digits(&self, steps: i64) -> String {
        let step = (self.now() / TOTP_PERIOD).checked_add_signed(steps).unwrap();
        totp_code(RFC_SECRET, step).unwrap().to_string()
    }
}

// ------------------------------------------------------------------------------ the admin key

#[test]
fn the_key_hash_is_pbkdf2_hmac_sha256() {
    for (rounds, want) in [
        (1, "120fb6cffcf8b32c43e7225256c4f837a86548c92ccc35480805987cb70be17b"),
        (4096, "c5e478d59288c841aa530db6845c4c8d962893a001ce4e11a4963873aa98134a"),
    ] {
        assert_eq!(hex::encode(pbkdf2(b"password", b"salt", rounds).unwrap().as_slice()), want);
    }
}

#[test]
fn a_stored_key_hash_is_read_strictly() {
    let (salt, hash) = ("ab".repeat(16), "cd".repeat(32));
    let parses = |text: &str| KeyHash::parse(text).is_some();
    assert!(parses(&format!("{KEY_FORMAT}:100000:{salt}:{hash}\n")));
    for bad in [
        String::new(),
        KEY.to_owned(),
        format!("spudguard-admin-key-v2:100000:{salt}:{hash}"),
        format!("{KEY_FORMAT}:99999:{salt}:{hash}"),
        format!("{KEY_FORMAT}:+100000:{salt}:{hash}"),
        format!("{KEY_FORMAT}:2000001:{salt}:{hash}"),
        format!("{KEY_FORMAT}:100000:{}:{hash}", "ab".repeat(15)),
        format!("{KEY_FORMAT}:100000:{salt}:{}", "cd".repeat(31)),
        format!("{KEY_FORMAT}:100000:{salt}:{hash}:x"),
    ] {
        assert!(!parses(&bad), "{bad}");
    }
}

#[test]
fn the_admin_key_unlocks_one_session_for_as_long_as_it_lasts() {
    let mut lab = Lab::new();
    let (s, other) = (lab.sign_in(), lab.sign_in());
    let auth = lab.unlock(&s, &Attempt::Key(KEY)).unwrap();
    // Wave 30B: until the session ends (a day here), not 15 minutes.
    assert_eq!((auth.method, auth.unlocked_at, auth.expires), (Method::AdminKey, START as i64, s.expires.floor() as i64));
    assert_eq!(auth.expires - auth.unlocked_at, 24 * 3600);
    assert!(auth.expires - auth.unlocked_at <= MAX_ADMIN_UNLOCK_SECONDS);
    assert!(lab.unlocked(&s));
    // The other session, signed in as well, is not unlocked by it.
    assert!(!lab.unlocked(&other));
    assert_eq!(code(authorize(&mut lab.store, &other, "admin_switch", vec![])), "admin_unlock_required");
    assert!(authorize(&mut lab.store, &s, "admin_switch", vec![]).is_ok());
    // Well past the 15 minutes it used to last: still on, while the owner works.
    lab.pass(900);
    assert!(lab.unlocked(&s) && authorize(&mut lab.store, &s, "admin_switch", vec![]).is_ok());
    lab.pass(2 * 3600);
    assert!(lab.unlocked(&s) && authorize(&mut lab.store, &s, "admin_switch", vec![]).is_ok());
    // The audit says how long it holds.
    let seconds: i64 = lab.count("SELECT count(*) FROM audit WHERE instr(body,'\"kind\":\"admin_unlocked\"')>0 AND instr(body,'\"seconds\":86400')>0");
    assert_eq!(seconds, 1);
    assert_eq!((lab.audit("admin_unlocked"), lab.audit("admin_switch")), (1, 3));
}

#[test]
fn the_session_ending_ends_the_unlock_at_the_same_second() {
    let mut lab = Lab::new();
    let s = lab.sign_in();
    lab.unlock(&s, &Attempt::Key(KEY)).unwrap();
    let ends = s.expires.floor() as u64;
    lab.pass(ends - 1 - lab.now());
    assert!(lab.unlocked(&s), "a second before the session ends");
    lab.pass(1);
    assert!(!lab.unlocked(&s), "the session is over, and the unlock with it");
    assert!(authorize(&mut lab.store, &s, "admin_switch", vec![]).is_err());
}

#[test]
fn locking_signing_out_and_revoking_the_device_each_end_the_unlock_at_once() {
    let store_path = |lab: &Lab| lab.dir.path().join("operator.sqlite");
    // Locked by hand, two hours in.
    let mut lab = Lab::new();
    let s = lab.sign_in();
    lab.unlock(&s, &Attempt::Key(KEY)).unwrap();
    lab.pass(2 * 3600);
    lock(&mut lab.store, &s).unwrap();
    assert!(!lab.unlocked(&s));
    assert_eq!(code(authorize(&mut lab.store, &s, "admin_switch", vec![])), "admin_unlock_required");
    // Signed out, and signed out everywhere.
    for everywhere in [false, true] {
        let mut lab = Lab::new();
        let s = lab.sign_in();
        lab.unlock(&s, &Attempt::Key(KEY)).unwrap();
        lab.pass(2 * 3600);
        if everywhere {
            lab.store.logout_everywhere(&s.token, Some(s.csrf.as_str())).unwrap();
        } else {
            lab.store.logout(&s.token, Some(s.csrf.as_str())).unwrap();
        }
        assert!(!lab.unlocked(&s), "everywhere: {everywhere}");
        assert_eq!(lab.count("SELECT count(*) FROM admin_unlocks"), 0, "everywhere: {everywhere}");
        assert!(authorize(&mut lab.store, &s, "admin_switch", vec![]).is_err());
    }
    // This device revoked from another one.
    let mut lab = Lab::new();
    let (s, other) = (lab.sign_in(), lab.sign_in());
    lab.unlock(&s, &Attempt::Key(KEY)).unwrap();
    lab.pass(2 * 3600);
    let listed = crate::phone::devices(&store_path(&lab), &other.token, lab.now() as f64).unwrap();
    let id = listed.iter().find(|d| !d.this).and_then(|d| d.id.clone()).unwrap();
    assert!(!lab.store.logout_device(&other.token, Some(other.csrf.as_str()), &id).unwrap());
    assert!(!lab.unlocked(&s));
    assert_eq!(lab.count("SELECT count(*) FROM admin_unlocks"), 0);
    // Every session revoked from the machine.
    let mut lab = Lab::new();
    let s = lab.sign_in();
    lab.unlock(&s, &Attempt::Key(KEY)).unwrap();
    lab.store.revoke_all("operator").unwrap();
    assert!(!lab.unlocked(&s));
    assert_eq!(lab.count("SELECT count(*) FROM admin_unlocks"), 0);
}

#[test]
fn five_wrong_answers_lock_every_way_for_fifteen_minutes() {
    let mut lab = Lab::new();
    let (s, other) = (lab.sign_in(), lab.sign_in());
    for wrong in ["wrong horse battery", "", "Correct horse battery", "correct horse battery "] {
        assert_eq!(code(lab.unlock(&s, &Attempt::Key(wrong))), "admin_unlock_refused", "{wrong:?}");
    }
    assert_eq!(lab.audit("admin_locked_out"), 0);
    // Guesses are counted together, whichever way and whichever session.
    assert_eq!(code(lab.unlock(&other, &Attempt::Code("12345x"))), "admin_locked_out");
    assert_eq!(lab.audit("admin_locked_out"), 1);
    assert_eq!(code(lab.unlock(&s, &Attempt::Key(KEY))), "admin_locked_out");
    let digits = lab.digits(0);
    assert_eq!(code(lab.unlock(&other, &Attempt::Code(&digits))), "admin_locked_out");
    assert_eq!(lab.state(&s).locked_until, Some(START as i64 + 900));
    assert!(!lab.unlocked(&s) && !lab.unlocked(&other));
    lab.pass(900);
    // Over: the count starts again, and the right key is taken.
    assert_eq!(code(lab.unlock(&s, &Attempt::Key("wrong again, though"))), "admin_unlock_refused");
    lab.unlock(&s, &Attempt::Key(KEY)).unwrap();
    assert_eq!(lab.count("SELECT count(*) FROM admin_failures"), 0);
    assert_eq!(lab.audit("admin_locked_out"), 1);
}

#[test]
fn a_right_answer_clears_the_count_and_a_file_at_fault_is_not_counted() {
    let mut lab = Lab::new();
    let s = lab.sign_in();
    for _ in 0..4 {
        assert_eq!(code(lab.unlock(&s, &Attempt::Key("not the admin key"))), "admin_unlock_refused");
    }
    lab.unlock(&s, &Attempt::Key(KEY)).unwrap();
    assert_eq!(lab.count("SELECT count(*) FROM admin_failures"), 0);
    // A file others may read is not used, and that is no guess.
    let file = lab.admin.key_file.clone().unwrap();
    for (change, want) in [(0o644, "admin_file_unreadable"), (0o400, "admin_file_unreadable")] {
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(change)).unwrap();
        for _ in 0..7 {
            assert_eq!(code(lab.unlock(&s, &Attempt::Key(KEY))), want);
        }
    }
    std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o600)).unwrap();
    std::fs::write(&file, KEY).unwrap();
    assert_eq!(code(lab.unlock(&s, &Attempt::Key(KEY))), "admin_file_invalid", "a key kept as it is, is no hash");
    // Nor is a link followed.
    let moved = file.with_file_name("elsewhere");
    std::fs::rename(&file, &moved).unwrap();
    symlink(&moved, &file).unwrap();
    assert_eq!(code(lab.unlock(&s, &Attempt::Key(KEY))), "admin_file_unreadable");
    assert_eq!(lab.count("SELECT fails FROM admin_failures"), 0);
}

#[test]
fn an_unlock_needs_a_live_recent_session_and_a_way_set_up() {
    let mut lab = Lab::new();
    let mut s = lab.sign_in();
    let right = std::mem::replace(&mut s.csrf, Zeroizing::new("x".repeat(43)));
    assert_eq!(code(lab.unlock(&s, &Attempt::Key(KEY))), "csrf_required");
    s.csrf = right;
    let bare = AdminSettings { totp_file: lab.admin.totp_file.clone(), ..AdminSettings::default() };
    assert_eq!(code(unlock(&mut lab.store, &bare, &s, &Attempt::Key(KEY))), "admin_unlock_refused");
    // Thirteen hours on (past the old 12): still recent.
    lab.pass(13 * 3600);
    assert!(new_challenge(&mut lab.store, &lab.admin, &s).is_ok());
    // A sign-in older than 14 days, its session still living (made to last a day here): refused.
    let db = spud_store::open_rw(&spud_store::DbPath::new(lab.dir.path().join("operator.sqlite")).unwrap(), &spud_store::OpenOptions::python_shared()).unwrap();
    assert_eq!(db.execute("UPDATE session_starts SET started = started - ?1", [crate::phone::ANSWER_SECONDS]).unwrap(), 1);
    assert_eq!(code(lab.unlock(&s, &Attempt::Key(KEY))), "recent_sign_in_required");
    assert_eq!(new_challenge(&mut lab.store, &lab.admin, &s).unwrap_err().code(), "recent_sign_in_required");
}

// ------------------------------------------------------------------------------ the six digits

/// The secret of the vectors in RFC 6238, appendix B.
const RFC_SECRET: &[u8; 20] = b"12345678901234567890";

#[test]
fn the_codes_are_those_of_rfc_6238() {
    for (time, want) in [(59u64, "287082"), (1_111_111_109, "081804"), (1_111_111_111, "050471"), (1_234_567_890, "005924"), (2_000_000_000, "279037"), (20_000_000_000, "353130")] {
        assert_eq!(totp_code(RFC_SECRET, time / 30).unwrap().as_str(), want);
        assert_eq!(totp_step(RFC_SECRET, want, time as f64).unwrap(), Some((time / 30) as i64));
    }
    // With the space an app shows it with; never anything but six digits.
    assert!(totp_step(RFC_SECRET, "287 082", 59.0).unwrap().is_some());
    for bad in ["", "28708", "2870822", "94287082", "28708a", "287082\n", "２87082"] {
        assert!(totp_step(RFC_SECRET, bad, 59.0).unwrap().is_none(), "{bad:?}");
    }
    assert!(totp_step(RFC_SECRET, "287082", f64::NAN).unwrap().is_none());
}

#[test]
fn a_code_is_taken_one_step_either_side_and_never_one_before_the_newest_taken() {
    let mut lab = Lab::new();
    let (s, other) = (lab.sign_in(), lab.sign_in());
    for away in [-2, 2] {
        let digits = lab.digits(away);
        assert_eq!(code(lab.unlock(&s, &Attempt::Code(&digits))), "admin_unlock_refused", "{away}");
    }
    for away in [-1, 0, 1] {
        let digits = lab.digits(away);
        assert_eq!(lab.unlock(&s, &Attempt::Code(&digits)).unwrap().method, Method::Totp, "{away}");
        // Again, from this session or another one: used. So is every one before it, though its
        // own time is not over and nobody used it.
        for earlier in -1..=away {
            let digits = lab.digits(earlier);
            assert_eq!(code(lab.unlock(&s, &Attempt::Code(&digits))), "admin_unlock_refused", "{earlier} after {away}");
            assert_eq!(code(lab.unlock(&other, &Attempt::Code(&digits))), "admin_unlock_refused", "{earlier} after {away}");
            lab.unlock(&s, &Attempt::Key(KEY)).unwrap();
        }
    }
    assert!(!lab.unlocked(&other));
    // The newest is kept for good, and it alone: a clock set back takes no code again.
    assert_eq!(lab.count("SELECT count(*) FROM admin_totp_used"), 1);
    let taken = lab.digits(1);
    lab.pass(30);
    assert_eq!(lab.digits(0), taken);
    assert_eq!(code(lab.unlock(&s, &Attempt::Code(&taken))), "admin_unlock_refused");
    lab.pass(600);
    let digits = lab.digits(0);
    lab.unlock(&s, &Attempt::Code(&digits)).unwrap();
    let newest = lab.count("SELECT max(step) FROM admin_totp_used");
    assert_eq!(newest, (lab.now() / TOTP_PERIOD) as i64);
    lab.time.fetch_sub(300, Ordering::SeqCst);
    let back = lab.digits(0);
    assert_eq!(code(lab.unlock(&s, &Attempt::Code(&back))), "admin_unlock_refused");
    assert_eq!((lab.count("SELECT max(step) FROM admin_totp_used"), lab.count("SELECT count(*) FROM admin_totp_used")), (newest, 1));
}

#[test]
fn a_skipped_code_is_not_taken_after_a_later_one() {
    let mut lab = Lab::new();
    let s = lab.sign_in();
    let (before, now, next) = (lab.digits(-1), lab.digits(0), lab.digits(1));
    lab.unlock(&s, &Attempt::Code(&now)).unwrap();
    lock(&mut lab.store, &s).unwrap();
    // Seen over a shoulder, never used, and still within its time.
    assert_eq!(code(lab.unlock(&s, &Attempt::Code(&before))), "admin_unlock_refused");
    assert!(!lab.unlocked(&s));
    lab.unlock(&s, &Attempt::Code(&next)).unwrap();
    assert!(lab.unlocked(&s));
}

#[test]
fn a_totp_file_that_is_not_twenty_bytes_is_not_used() {
    let mut lab = Lab::new();
    let s = lab.sign_in();
    let digits = lab.digits(0);
    let file = lab.admin.totp_file.clone().unwrap();
    for (len, want) in [(19, "admin_file_invalid"), (21, "admin_file_unreadable")] {
        std::fs::write(&file, vec![b'1'; len]).unwrap();
        assert_eq!(code(lab.unlock(&s, &Attempt::Code(&digits))), want);
    }
}

// --------------------------------------------------------------------------- the SSH signature

/// A key made from a fixed seed, for these tests only.
fn ed25519() -> ssh_key::PrivateKey {
    ssh_key::private::Ed25519Keypair::from_seed(&[7; 32]).into()
}

/// The P-256 key of RFC 6979's test vectors, as OpenSSH writes a private key.
fn p256() -> ssh_key::PrivateKey {
    let field = |out: &mut Vec<u8>, bytes: &[u8]| {
        out.extend((bytes.len() as u32).to_be_bytes());
        out.extend(bytes);
    };
    let point = hex::decode(concat!(
        "0460fed4ba255a9d31c961eb74c6356d68c049b8923b61fa6ce669622e60f29fb6",
        "7903fe1008b8bc99a41ae9e95628bc64f2f1b20c2d7e9f5177a3c294d4462299"
    ))
    .unwrap();
    let scalar = hex::decode("00c9afa9d845ba75166b5c215767b1d6934e50c3db36e89b127b8a622b120f6721").unwrap();
    let mut public = Vec::new();
    for part in [b"ecdsa-sha2-nistp256".as_slice(), b"nistp256", &point] {
        field(&mut public, part);
    }
    let mut private = [1u32.to_be_bytes(), 1u32.to_be_bytes()].concat();
    private.extend(&public);
    field(&mut private, &scalar);
    field(&mut private, b"");
    for n in 1u8.. {
        if private.len().is_multiple_of(8) {
            break;
        }
        private.push(n);
    }
    let mut out = b"openssh-key-v1\0".to_vec();
    for part in [b"none".as_slice(), b"none", b""] {
        field(&mut out, part);
    }
    out.extend(1u32.to_be_bytes());
    field(&mut out, &public);
    field(&mut out, &private);
    ssh_key::PrivateKey::from_bytes(&out).unwrap()
}

fn sign_as(key: &ssh_key::PrivateKey, namespace: &str, text: &str) -> String {
    key.sign(namespace, ssh_key::HashAlg::Sha512, text.as_bytes()).unwrap().to_pem(ssh_key::LineEnding::LF).unwrap()
}

fn sign(key: &ssh_key::PrivateKey, text: &str) -> String {
    sign_as(key, SSH_NAMESPACE, text)
}

/// A hardware key's public half, and its signature with these flags.
fn hardware(flags: u8, text: &str) -> (ssh_key::PublicKey, String) {
    fn raw<K: ssh_key::SigningKey>(key: &K, bytes: &[u8]) -> Vec<u8> {
        key.try_sign(bytes).unwrap().as_bytes().to_vec()
    }
    let keypair = ssh_key::private::Ed25519Keypair::from_seed(&[9; 32]);
    let public: ssh_key::public::KeyData = ssh_key::public::SkEd25519::new(keypair.public, "ssh:").into();
    let hash = ssh_key::HashAlg::Sha512;
    let message = ssh_key::SshSig::signed_data(SSH_NAMESPACE, hash, text.as_bytes()).unwrap();
    let trailer = [flags, 0, 0, 0, 4];
    let signed = [Sha256::digest(b"ssh:").as_slice(), &trailer, Sha256::digest(&message).as_slice()].concat();
    let bytes = [raw(&ssh_key::PrivateKey::from(keypair), &signed), trailer.to_vec()].concat();
    let signature = ssh_key::Signature::new(ssh_key::Algorithm::SkEd25519, bytes).unwrap();
    let sig = ssh_key::SshSig::new(public.clone(), SSH_NAMESPACE, hash, signature).unwrap();
    (public.into(), sig.to_pem(ssh_key::LineEnding::LF).unwrap())
}

#[test]
fn a_signature_counts_only_by_a_listed_key_over_this_text_in_this_namespace() {
    for key in [ed25519(), p256()] {
        let listed = [key.public_key().clone()];
        assert!(signed_by(&listed, "this text", &sign(&key, "this text")));
        // As a browser's form sends it.
        assert!(signed_by(&listed, "this text", &format!("\r\n{}\r\n", sign(&key, "this text").replace('\n', "\r\n"))));
        assert!(!signed_by(&listed, "this text", &sign(&key, "that text")));
        assert!(!signed_by(&listed, "this text", &sign_as(&key, "file", "this text")));
        assert!(!signed_by(&[], "this text", &sign(&key, "this text")));
        assert!(!signed_by(&listed, "this text", &"x".repeat(MAX_SIGNATURE_BYTES + 1)));
        assert!(!signed_by(&listed, "this text", ""));
    }
    assert!(!signed_by(&[ed25519().public_key().clone()], "this text", &sign(&p256(), "this text")));
}

#[test]
fn a_hardware_key_must_have_been_touched() {
    for (flags, want) in [(1u8, true), (5, true), (0, false), (4, false)] {
        let (public, sig) = hardware(flags, "this text");
        assert_eq!(public.key_data().algorithm().as_str(), "sk-ssh-ed25519@openssh.com");
        assert_eq!(signed_by(&[public], "this text", &sig), want, "{flags}");
    }
}

#[test]
fn a_keys_file_holds_the_four_kinds_and_nothing_else() {
    let line = |key: &ssh_key::PublicKey| key.to_openssh().unwrap();
    let ed = line(ed25519().public_key());
    let ec = line(p256().public_key());
    let sk = line(&hardware(1, "x").0);
    let text = format!("# mine\n\n{ed} laptop\n  {ec}\n{sk} a hardware key\n");
    assert_eq!(ssh_keys(&text).map(|k| k.len()), Some(3));
    for bad in [String::new(), "# none\n".into(), format!("{ed}\nnot a key\n"), format!("restrict {ed}\n"), format!("{ed}\n").repeat(17)] {
        assert!(ssh_keys(&bad).is_none(), "{bad}");
    }
    // An RSA key is not one of them.
    assert!(ssh_keys("ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAAAgQ==").is_none());
}

#[test]
fn a_challenge_is_signed_once_by_its_own_session_within_five_minutes() {
    let mut lab = Lab::new();
    put_file(
        lab.admin.ssh_keys_file.as_deref().unwrap(),
        format!("{}\n{}\n", ed25519().public_key().to_openssh().unwrap(), p256().public_key().to_openssh().unwrap()).as_bytes(),
        true,
    )
    .unwrap();
    let (s, other) = (lab.sign_in(), lab.sign_in());
    for key in [ed25519(), p256()] {
        let text = new_challenge(&mut lab.store, &lab.admin, &s).unwrap();
        assert_eq!(lab.state(&s).challenge, Some((text.clone(), lab.now() as i64 + 300)));
        let sig = sign(&key, &text);
        // Another session has its own challenge, or none.
        assert_eq!(code(lab.unlock(&other, &Attempt::Signature(&sig))), "admin_unlock_refused");
        new_challenge(&mut lab.store, &lab.admin, &other).unwrap();
        assert_eq!(code(lab.unlock(&other, &Attempt::Signature(&sig))), "admin_unlock_refused");
        assert_eq!(lab.unlock(&s, &Attempt::Signature(&sig)).unwrap().method, Method::Ssh);
        // Used up.
        assert_eq!(lab.state(&s).challenge, None);
        assert_eq!(code(lab.unlock(&s, &Attempt::Signature(&sig))), "admin_unlock_refused");
        lab.unlock(&s, &Attempt::Key(KEY)).unwrap();
        lock(&mut lab.store, &s).unwrap();
    }
    assert!(!lab.unlocked(&s) && !lab.unlocked(&other));
    // A wrong signature uses the challenge up too, and an old one is not taken.
    let text = new_challenge(&mut lab.store, &lab.admin, &s).unwrap();
    assert_eq!(code(lab.unlock(&s, &Attempt::Signature("-----BEGIN SSH SIGNATURE-----"))), "admin_unlock_refused");
    assert_eq!(code(lab.unlock(&s, &Attempt::Signature(&sign(&ed25519(), &text)))), "admin_unlock_refused");
    let text = new_challenge(&mut lab.store, &lab.admin, &s).unwrap();
    lab.pass(300);
    assert_eq!(lab.state(&s).challenge, None);
    assert_eq!(code(lab.unlock(&s, &Attempt::Signature(&sign(&ed25519(), &text)))), "admin_unlock_refused");
    // A new one replaces the old.
    let old = new_challenge(&mut lab.store, &lab.admin, &s).unwrap();
    let new = new_challenge(&mut lab.store, &lab.admin, &s).unwrap();
    assert_ne!(old, new);
    assert!(new.starts_with(CHALLENGE_PREFIX) && new.len() == CHALLENGE_PREFIX.len() + 64);
    lab.unlock(&s, &Attempt::Signature(&sign(&ed25519(), &new))).unwrap();
}

// --------------------------------------------------------------------------- how an unlock ends

#[test]
fn every_way_of_signing_out_ends_the_unlock() {
    let left = "SELECT (SELECT count(*) FROM admin_unlocks)+(SELECT count(*) FROM admin_challenges)+(SELECT count(*) FROM model_test_receipts)";
    let full = |lab: &mut Lab, s: &SignedIn| {
        lab.unlock(s, &Attempt::Key(KEY)).unwrap();
        new_challenge(&mut lab.store, &lab.admin, s).unwrap();
        let r = receipt(lab.now() as i64);
        keep_receipt(&mut lab.store, s, &r).unwrap();
    };
    let mut lab = Lab::new();
    // Signing out.
    let (a, b) = (lab.sign_in(), lab.sign_in());
    full(&mut lab, &a);
    full(&mut lab, &b);
    assert_eq!(lab.count(left), 6);
    lab.store.logout(&a.token, Some(a.csrf.as_str())).unwrap();
    assert_eq!(lab.count(left), 3);
    assert!(!lab.unlocked(&a) && lab.unlocked(&b));
    // Signing another device out.
    let c = lab.sign_in();
    full(&mut lab, &c);
    let id: String = lab.store.conn().query_row("SELECT id FROM session_labels WHERE hash=?", [token_hash(&b.token).unwrap()], |r| r.get(0)).unwrap();
    assert!(!lab.store.logout_device(&c.token, Some(c.csrf.as_str()), &id).unwrap(), "not its own");
    assert_eq!(lab.count(left), 3);
    assert!(!lab.unlocked(&b) && lab.unlocked(&c));
    // Signing out everywhere, from a device and from the machine's own command.
    let d = lab.sign_in();
    full(&mut lab, &d);
    lab.store.logout_everywhere(&d.token, Some(d.csrf.as_str())).unwrap();
    assert_eq!(lab.count(left), 0);
    let e = lab.sign_in();
    full(&mut lab, &e);
    lab.store.revoke_all("operator").unwrap();
    assert_eq!(lab.count(left), 0);
    assert!(!lab.unlocked(&e));
}

#[test]
fn locking_ends_it_at_once_and_a_store_that_never_had_any_is_left_alone() {
    let mut lab = Lab::new();
    let (s, other) = (lab.sign_in(), lab.sign_in());
    let before: i64 = lab.count("SELECT count(*) FROM sqlite_master");
    lock(&mut lab.store, &s).unwrap();
    assert_eq!(lab.state(&s), AdminState::default());
    assert_eq!(code(authorize(&mut lab.store, &s, "admin_switch", vec![])), "admin_unlock_required");
    let third = lab.sign_in();
    lab.store.logout(&third.token, Some(third.csrf.as_str())).unwrap();
    assert_eq!(lab.count("SELECT count(*) FROM sqlite_master"), before, "nothing was made");
    lab.unlock(&s, &Attempt::Key(KEY)).unwrap();
    lab.unlock(&other, &Attempt::Key(KEY)).unwrap();
    lock(&mut lab.store, &s).unwrap();
    assert!(!lab.unlocked(&s) && lab.unlocked(&other));
    assert_eq!(lab.audit("admin_locked"), 1);
    lock(&mut lab.store, &s).unwrap();
    assert_eq!(lab.audit("admin_locked"), 1, "it was locked already");
}

#[test]
fn an_unlock_is_written_as_one_spelling_and_holds_no_longer_than_it_lasts() {
    let auth = AdminAuth { method: Method::Totp, unlocked_at: 1000, expires: 1900, unlock_id: crate::admin::SAMPLE_UNLOCK_ID.into(), signed_in_at: 1000 };
    assert_eq!(AdminAuth::from_value(&auth.value()), Some(auth.clone()));
    assert!(!auth.held_at(999) && auth.held_at(1000) && auth.held_at(1899) && !auth.held_at(1900));
    // A session's length now, up to the longest session and its minute of slack.
    let session = AdminAuth { expires: 1000 + 14 * 86_400, ..auth.clone() };
    assert!(session.held_at(1000 + 2 * 3600) && session.held_at(1000 + 14 * 86_400 - 1) && !session.held_at(1000 + 14 * 86_400));
    assert!(AdminAuth { expires: 1000 + MAX_ADMIN_UNLOCK_SECONDS, ..auth.clone() }.held_at(1500));
    assert!(!AdminAuth { expires: 1000 + MAX_ADMIN_UNLOCK_SECONDS + 1, ..auth.clone() }.held_at(1500), "longer than an unlock may last");
    assert!(!AdminAuth { unlocked_at: i64::MIN, expires: i64::MAX, ..auth.clone() }.held_at(0));
    assert!(!AdminAuth { expires: 1000, ..auth.clone() }.held_at(1000), "no length at all");
    assert!(!AdminAuth { expires: 999, ..auth.clone() }.held_at(998), "over before it began");
    let mut more = auth.value().as_object().unwrap().clone();
    more.insert("key".into(), Value::from("x"));
    assert_eq!(AdminAuth::from_value(&Value::Object(more)), None);
    assert_eq!(AdminAuth::from_value(&Value::from("totp")), None);
    // 30B High #1: the unlock's id is 16 to 64 lower-case hex digits, and its sign-in is no later
    // than the unlock; anything else, or a field left out, is no unlock.
    // Each forged id is put into the five fields as written ([`AdminAuth::value`] writes an empty
    // id as a legacy unlock's three fields, below).
    for id in ["", "0123456789abcde", "0123456789ABCDEF", "0123456789abcdeg", "0123456789abcdef ", &"a".repeat(65)] {
        let mut forged = auth.value().as_object().unwrap().clone();
        forged.insert("unlock_id".into(), Value::from(id));
        assert_eq!(forged.len(), 5, "{id:?}");
        assert_eq!(AdminAuth::from_value(&Value::Object(forged)), None, "{id:?}");
    }
    for id in ["0123456789abcdef", &"f".repeat(64)] {
        let good = AdminAuth { unlock_id: id.to_owned(), ..auth.clone() };
        assert_eq!(AdminAuth::from_value(&good.value()), Some(good));
    }
    assert_eq!(AdminAuth::from_value(&AdminAuth { signed_in_at: 1001, ..auth.clone() }.value()), None, "signed in after the unlock");
    for field in ["unlock_id", "signed_in_at"] {
        let mut less = auth.value().as_object().unwrap().clone();
        less.remove(field);
        assert_eq!(AdminAuth::from_value(&Value::Object(less)), None, "{field}");
    }
    // A sign-in is fresh for 14 days, to the second (owner direction, 2026-12-12; 12 hours
    // before), and never before it was made. The bound is strict, as `phone::recent`'s is
    // (Astra R1 of Wave 33, P3 #1): 1_209_600 - 1 seconds old is fresh, 1_209_600 is not.
    assert_eq!(ADMIN_SIGN_IN_SECONDS, 14 * 86_400);
    assert!(auth.signed_in_fresh_at(1000) && auth.signed_in_fresh_at(1000 + 43_201) && auth.signed_in_fresh_at(1000 + 1_209_600 - 1));
    assert!(!auth.signed_in_fresh_at(999) && !auth.signed_in_fresh_at(1000 + 1_209_600) && !auth.signed_in_fresh_at(1000 + 14 * 86_400 + 1));
    // The same boundary as the phone's sign-in rule, second for second.
    for age in [0_i64, 1, 1_209_600 - 1, 1_209_600, 1_209_600 + 1] {
        assert_eq!(auth.signed_in_fresh_at(1000 + age), crate::phone::recent(1000.0, (1000 + age) as f64), "{age}");
    }
    assert!(!AdminAuth { signed_in_at: i64::MIN, ..auth.clone() }.signed_in_fresh_at(i64::MAX));
}

/// Round 2 High #1: a request recorded before Wave 30B carries the three fields of a legacy
/// unlock. It reads back as exactly those three fields, so the old chain verifies byte for byte;
/// anything more or less than exactly them is no unlock; and it never reads as a fresh sign-in.
#[test]
fn a_legacy_three_field_unlock_reads_back_exactly_and_is_never_fresh() {
    let written = r#"{"expires":1900,"method":"totp","unlocked_at":1000}"#;
    let v = spud_proto::strict::parse(written.as_bytes(), &spud_proto::strict::Limits::with_max_bytes(1024)).unwrap();
    let legacy = AdminAuth::from_value(&v).expect("a legacy unlock reads");
    assert!(legacy.is_legacy());
    assert_eq!(legacy, AdminAuth::legacy(Method::Totp, 1000, 1900));
    assert_eq!(legacy.value(), v);
    assert_eq!(spud_proto::canonical::to_string(&legacy.value()), written, "the same bytes as recorded");
    assert!(!legacy.signed_in_fresh_at(1000) && !legacy.signed_in_fresh_at(i64::MAX) && !legacy.signed_in_fresh_at(i64::MIN));
    for method in ["admin_key", "totp", "ssh"] {
        let mut o = v.as_object().unwrap().clone();
        o.insert("method".into(), Value::from(method));
        assert!(AdminAuth::from_value(&Value::Object(o)).is_some_and(|a| a.is_legacy()), "{method}");
    }
    // Not a legacy unlock: another method, a field of another type, a fourth field, a field left out.
    let mut o = v.as_object().unwrap().clone();
    o.insert("method".into(), Value::from("password"));
    assert_eq!(AdminAuth::from_value(&Value::Object(o)), None);
    let mut o = v.as_object().unwrap().clone();
    o.insert("expires".into(), Value::from("1900"));
    assert_eq!(AdminAuth::from_value(&Value::Object(o)), None);
    for (extra, value) in [("key", Value::from("x")), ("unlock_id", Value::from(crate::admin::SAMPLE_UNLOCK_ID)), ("signed_in_at", Value::from(1000))] {
        let mut o = v.as_object().unwrap().clone();
        o.insert(extra.into(), value);
        assert_eq!(AdminAuth::from_value(&Value::Object(o)), None, "{extra}");
    }
    for field in ["method", "unlocked_at", "expires"] {
        let mut o = v.as_object().unwrap().clone();
        o.remove(field);
        assert_eq!(AdminAuth::from_value(&Value::Object(o)), None, "{field}");
    }
    // A current unlock is never written as a legacy one.
    let current = AdminAuth { method: Method::Totp, unlocked_at: 1000, expires: 1900, unlock_id: crate::admin::SAMPLE_UNLOCK_ID.into(), signed_in_at: 1000 };
    assert!(!current.is_legacy() && current.value().as_object().unwrap().len() == 5);
}

fn receipt(at: i64) -> Receipt {
    Receipt {
        slot: Slot::Second,
        endpoint: "http://127.0.0.1:8000/v1".into(),
        model: "a-model".into(),
        plain_http: false,
        allow_external: false,
        ok: true,
        latency_ms: 412,
        served_model: Some("a-model".into()),
        error_code: None,
        at,
    }
}

#[test]
fn a_test_result_is_kept_ten_minutes_for_an_unlocked_session_only() {
    let mut lab = Lab::new();
    let s = lab.sign_in();
    let r = receipt(lab.now() as i64);
    lab.unlock(&s, &Attempt::Key(KEY)).unwrap();
    keep_receipt(&mut lab.store, &s, &r).unwrap();
    assert_eq!(lab.state(&s).receipts, std::slice::from_ref(&r));
    lab.pass(600);
    assert_eq!(lab.state(&s).receipts, []);
    lock(&mut lab.store, &s).unwrap();
    assert_eq!(keep_receipt(&mut lab.store, &s, &r).unwrap_err().code(), "admin_unlock_required");
}

// -------------------------------------------------------------------------- the files themselves

#[test]
fn a_models_key_is_an_owner_only_file_of_its_own_and_a_link_is_never_followed() {
    let dir = private_dir();
    let keys = dir.path().join("keys");
    let saved = save_model_key(&keys, Slot::Front, "sk-example").unwrap();
    let sha = hex::encode(Sha256::digest(b"sk-example"));
    assert_eq!(saved, SavedKey { sha256: sha.clone(), new: true });
    let file = model_key_path(&keys, Slot::Front, &sha).unwrap();
    assert_eq!(file, keys.join(format!("front-{sha}.key")));
    assert_eq!((mode(&keys), mode(&file)), (0o700, 0o600));
    assert_eq!(read_model_key(&keys, Slot::Front, &sha).unwrap().as_str(), "sk-example");
    // Another one, and the same for another model: each beside it.
    let other = save_model_key(&keys, Slot::Front, "sk-other").unwrap();
    assert!(other.new && save_model_key(&keys, Slot::Big, "sk-example").unwrap().new);
    assert!(!save_model_key(&keys, Slot::Front, "sk-example").unwrap().new, "it was there");
    assert_eq!(std::fs::read(&file).unwrap(), b"sk-example");
    assert_eq!(read_model_key(&keys, Slot::Front, &other.sha256).unwrap().as_str(), "sk-other");
    assert!(has_model_key(&keys, Slot::Big, &sha) && !has_model_key(&keys, Slot::Second, &sha));
    // A name that is no digest is no file.
    for bad in ["", "../front", "ab", &sha[..63], &format!("{sha}0"), &sha.to_uppercase(), &format!("{}/", &sha[..63]), &format!("../{}", &sha[..61])] {
        assert_eq!(model_key_path(&keys, Slot::Front, bad), None, "{bad}");
        assert_eq!(read_model_key(&keys, Slot::Front, bad).unwrap_err().code(), "model_key_unreadable", "{bad}");
        assert!(remove_model_key(&keys, Slot::Front, bad).is_err() && !has_model_key(&keys, Slot::Front, bad), "{bad}");
    }
    // A file that does not hold the key it is named by.
    std::fs::write(&file, "sk-other").unwrap();
    assert_eq!(read_model_key(&keys, Slot::Front, &sha).unwrap_err().code(), "model_key_mismatch");
    // A link in its place: what it points at is neither read nor written.
    let outside = dir.path().join("outside");
    std::fs::write(&outside, "sk-example").unwrap();
    std::fs::set_permissions(&outside, std::fs::Permissions::from_mode(0o600)).unwrap();
    std::fs::remove_file(&file).unwrap();
    symlink(&outside, &file).unwrap();
    assert_eq!(read_model_key(&keys, Slot::Front, &sha).unwrap_err().code(), "model_key_unreadable");
    assert!(!has_model_key(&keys, Slot::Front, &sha));
    let _ = save_model_key(&keys, Slot::Front, "sk-example");
    assert_eq!(std::fs::read(&outside).unwrap(), b"sk-example");
    assert!(remove_model_key(&keys, Slot::Front, &sha).unwrap());
    assert_eq!(std::fs::read(&outside).unwrap(), b"sk-example");
    assert!(!remove_model_key(&keys, Slot::Front, &sha).unwrap());
    // A folder others may open is not used.
    std::fs::set_permissions(&keys, std::fs::Permissions::from_mode(0o755)).unwrap();
    assert_eq!(save_model_key(&keys, Slot::Second, "sk-example").unwrap_err().code(), "model_key_not_saved");
    assert_eq!(remove_model_key(&keys, Slot::Second, &sha).unwrap_err().code(), "model_key_not_removed");
    assert_eq!(prune_model_keys(&keys, &[], SystemTime::now()).unwrap_err().code(), "model_key_not_removed");
    assert!(!has_model_key(&keys, Slot::Second, &sha));
    for bad in ["", "two words", "line\nline", "é", &"k".repeat(4097)] {
        assert_eq!(save_model_key(&keys, Slot::Big, bad).unwrap_err().code(), "invalid_model_key");
    }
}

#[test]
fn only_key_files_nothing_names_are_removed_and_none_that_is_new() {
    let dir = private_dir();
    let keys = dir.path().join("keys");
    let later = SystemTime::now() + Duration::from_secs(KEY_GRACE_SECONDS + 5);
    assert_eq!(prune_model_keys(&keys, &[(Slot::Front, vec![])], later).unwrap(), Pruned::default(), "no folder");
    let save = |slot, key: &str| save_model_key(&keys, slot, key).unwrap().sha256;
    let (used, before, gone) = (save(Slot::Front, "sk-used"), save(Slot::Front, "sk-before"), save(Slot::Front, "sk-gone"));
    let others = [save(Slot::Second, "sk-gone"), save(Slot::Big, "sk-gone")];
    // What is no key file of theirs, by its name or by what it is.
    let precious = dir.path().join("precious");
    std::fs::write(&precious, "x").unwrap();
    let link = model_key_path(&keys, Slot::Front, &"a".repeat(64)).unwrap();
    symlink(&precious, &link).unwrap();
    std::fs::create_dir(model_key_path(&keys, Slot::Front, &"b".repeat(64)).unwrap()).unwrap();
    let kept = ["front.key", "front-abc.key", "note", &format!("fourth-{gone}.key"), &format!("front-{gone}.key.old"), &format!("front-{}.key", gone.to_uppercase())];
    for name in kept {
        std::fs::write(keys.join(name), "x").unwrap();
    }
    let named = [(Slot::Front, vec![used.clone(), before.clone()]), (Slot::Second, vec![])];
    let none = Pruned { removed: 0, young: 2, failed: 0 };
    // New ones stay, and so do those of a clock that runs ahead.
    for now in [SystemTime::now(), SystemTime::now() - Duration::from_secs(86_400)] {
        assert_eq!(prune_model_keys(&keys, &named, now).unwrap(), none);
    }
    assert_eq!(prune_model_keys(&keys, &named, later).unwrap(), Pruned { removed: 2, ..Pruned::default() });
    assert!(has_model_key(&keys, Slot::Front, &used) && has_model_key(&keys, Slot::Front, &before));
    assert!(!has_model_key(&keys, Slot::Front, &gone) && !has_model_key(&keys, Slot::Second, &others[0]));
    // One of a model that was not spoken of.
    assert!(has_model_key(&keys, Slot::Big, &others[1]));
    assert!(kept.iter().all(|name| keys.join(name).exists()) && link.exists() && precious.exists());
}

/// The folder that was opened is the one acted on: a link is never opened as it, and a folder
/// put in its place afterwards is neither read nor emptied.
#[test]
fn the_folder_of_keys_is_the_one_that_was_opened_and_never_one_put_in_its_place() {
    use std::ffi::OsStr;
    let dir = private_dir();
    let keys = dir.path().join("keys");
    assert!(KeyFolder::pin(&keys).unwrap().is_none(), "no folder");
    let later = SystemTime::now() + Duration::from_secs(KEY_GRACE_SECONDS + 5);
    let gone = save_model_key(&keys, Slot::Front, "sk-gone").unwrap().sha256;
    let name = format!("front-{gone}.key");
    // A link to the folder is not the folder: nothing is opened, listed or removed through it.
    let link = dir.path().join("link");
    symlink(&keys, &link).unwrap();
    assert!(KeyFolder::pin(&link).is_err());
    assert_eq!(prune_model_keys(&link, &[(Slot::Front, vec![])], later).unwrap_err().code(), "model_key_not_removed");
    assert_eq!(remove_model_key(&link, Slot::Front, &gone).unwrap_err().code(), "model_key_not_removed");
    assert_eq!(save_model_key(&link, Slot::Front, "sk-gone").unwrap_err().code(), "model_key_not_saved");
    assert!(keys.join(&name).exists());
    // Nor is a file, nor a folder that others may open.
    let file = dir.path().join("file");
    std::fs::write(&file, "x").unwrap();
    assert!(KeyFolder::pin(&file).is_err());
    let open = dir.path().join("open");
    std::fs::create_dir(&open).unwrap();
    std::fs::set_permissions(&open, std::fs::Permissions::from_mode(0o750)).unwrap();
    assert!(KeyFolder::pin(&open).is_err());
    // What is in it is judged by its own entry: a link and a folder are no key files.
    let precious = dir.path().join("precious");
    std::fs::write(&precious, "x").unwrap();
    symlink(&precious, keys.join("a-link")).unwrap();
    std::fs::create_dir(keys.join("a-folder")).unwrap();
    {
        let folder = KeyFolder::pin(&keys).unwrap().unwrap();
        assert!(folder.regular_file(OsStr::new(&name)).is_some());
        for other in ["a-link", "a-folder", "nothing"] {
            assert!(folder.regular_file(OsStr::new(other)).is_none(), "{other}");
        }
        assert!(folder.remove(OsStr::new("a-folder")).is_err(), "a folder is never removed");
        let names = folder.names().unwrap();
        assert!(names.iter().any(|n| n == OsStr::new(&name)) && names.iter().any(|n| n == "a-link"));
    }
    // The folder is moved away and another put where it was, after it was opened: the one that
    // was opened is still the one read and removed in, and the other is left as it is.
    let folder = KeyFolder::pin(&keys).unwrap().unwrap();
    let moved = dir.path().join("moved");
    std::fs::rename(&keys, &moved).unwrap();
    std::fs::create_dir(&keys).unwrap();
    std::fs::set_permissions(&keys, std::fs::Permissions::from_mode(0o700)).unwrap();
    std::fs::write(keys.join(&name), "not the key").unwrap();
    assert!(folder.names().unwrap().iter().any(|n| n == "a-link"), "the opened folder's names");
    assert!(folder.remove(OsStr::new(&name)).unwrap() && !folder.remove(OsStr::new(&name)).unwrap());
    folder.sync().unwrap();
    assert!(!moved.join(&name).exists());
    assert_eq!(std::fs::read(keys.join(&name)).unwrap(), b"not the key");
    assert_eq!(std::fs::read(&precious).unwrap(), b"x");
}

/// Keeping a key and removing old ones take the same lock on the folder, so neither runs in the
/// middle of the other; one that cannot have it within two seconds gives up and touches nothing.
#[test]
fn keeping_and_removing_keys_wait_for_each_other_and_give_up_without_touching_anything() {
    let dir = private_dir();
    let keys = dir.path().join("keys");
    let later = SystemTime::now() + Duration::from_secs(KEY_GRACE_SECONDS + 5);
    let gone = save_model_key(&keys, Slot::Front, "sk-gone").unwrap().sha256;
    let held = KeyFolder::pin(&keys).unwrap().unwrap();
    // While the folder is held, a key that is being kept waits, and is kept once it is let go.
    let waiting = {
        let keys = keys.clone();
        std::thread::spawn(move || save_model_key(&keys, Slot::Big, "sk-kept"))
    };
    // And a removal that started meanwhile has removed nothing when it gives up.
    let giving_up = {
        let keys = keys.clone();
        std::thread::spawn(move || prune_model_keys(&keys, &[(Slot::Front, vec![])], later))
    };
    std::thread::sleep(Duration::from_millis(150));
    assert!(!waiting.is_finished() && !giving_up.is_finished(), "both wait for the folder");
    assert_eq!(giving_up.join().unwrap().unwrap_err().code(), "model_key_not_removed");
    assert!(has_model_key(&keys, Slot::Front, &gone), "nothing was removed");
    assert_eq!(waiting.join().unwrap().unwrap_err().code(), "model_key_not_saved");
    assert_eq!(std::fs::read_dir(&keys).unwrap().count(), 1, "nothing was kept either");
    // Let go: a key is kept behind another keeper, and the old one is removed.
    let waiting = {
        let keys = keys.clone();
        std::thread::spawn(move || save_model_key(&keys, Slot::Big, "sk-kept"))
    };
    std::thread::sleep(Duration::from_millis(100));
    assert!(!waiting.is_finished());
    drop(held);
    let kept = waiting.join().unwrap().unwrap();
    assert!(kept.new && has_model_key(&keys, Slot::Big, &kept.sha256));
    assert_eq!(prune_model_keys(&keys, &[(Slot::Front, vec![])], later).unwrap(), Pruned { removed: 1, ..Pruned::default() });
    assert!(!has_model_key(&keys, Slot::Front, &gone) && has_model_key(&keys, Slot::Big, &kept.sha256));
}

/// A key is asked for only when there is somewhere to put its hash: with no file named, or one
/// there already that is not to be replaced, nothing is asked and nothing is read.
#[test]
fn a_key_is_not_asked_for_when_it_could_not_be_kept() {
    let dir = private_dir();
    let file = dir.path().join("admin").join("admin.key");
    assert_eq!(may_put_key(None, false).unwrap_err().code(), "admin_key_file_not_set");
    assert_eq!(may_put_key(None, true).unwrap_err().code(), "admin_key_file_not_set");
    assert_eq!(may_put_key(Some(&file), false).unwrap(), file.as_path());
    // Neither of these reads the standard input: each answers before a key is asked for.
    assert_eq!(init_key_typed(None, false).unwrap_err().code(), "admin_key_file_not_set");
    assert_eq!(init_key_typed(None, true).unwrap_err().code(), "admin_key_file_not_set");
    init_key(Some(&file), false, KeySource::Read(&mut format!("{KEY}\n").as_bytes())).unwrap();
    let kept = std::fs::read(&file).unwrap();
    assert_eq!(may_put_key(Some(&file), false).unwrap_err().code(), "admin_file_exists");
    assert_eq!(init_key_typed(Some(&file), false).unwrap_err().code(), "admin_file_exists");
    assert_eq!(std::fs::read(&file).unwrap(), kept);
    assert_eq!(may_put_key(Some(&file), true).unwrap(), file.as_path());
    // A link there counts as something there, whatever it points at.
    let link = dir.path().join("admin").join("link.key");
    symlink(dir.path().join("nothing"), &link).unwrap();
    assert_eq!(may_put_key(Some(&link), false).unwrap_err().code(), "admin_file_exists");
    assert_eq!(init_key_typed(Some(&link), false).unwrap_err().code(), "admin_file_exists");
}

#[test]
fn setting_up_a_code_says_it_once_and_never_writes_over_one() {
    assert_eq!(base32(b"foobar").as_str(), "MZXW6YTBOI");
    assert_eq!(base32(RFC_SECRET).as_str(), "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ");
    let dir = private_dir();
    let file = dir.path().join("admin").join("totp.secret");
    assert_eq!(init_totp(None, false, false, false).unwrap_err().code(), "admin_totp_file_not_set");
    let said = init_totp(Some(&file), false, false, false).unwrap();
    let secret = std::fs::read(&file).unwrap();
    assert_eq!((secret.len(), mode(&file), mode(file.parent().unwrap())), (20, 0o600, 0o700));
    let text = base32(&secret);
    assert!(said.contains(&format!("otpauth://totp/SpudGuard:Admin?secret={}&issuer=SpudGuard&algorithm=SHA1&digits=6&period=30", text.as_str())));
    assert!(said.contains(&format!("Secret:  {}", text.as_str())));
    assert_eq!(init_totp(Some(&file), false, false, false).unwrap_err().code(), "admin_file_exists");
    assert_eq!(std::fs::read(&file).unwrap(), secret);
    let with_code = init_totp(Some(&file), true, true, false).unwrap();
    assert!(with_code.lines().count() > said.lines().count() + 10, "a code is drawn");
    assert_ne!(std::fs::read(&file).unwrap(), secret);
}

#[test]
fn setting_up_a_key_keeps_only_its_hash() {
    let dir = private_dir();
    let file = dir.path().join("admin").join("admin.key");
    assert_eq!(init_key(None, false, KeySource::Generate).unwrap_err().code(), "admin_key_file_not_set");
    for short in ["", "\n", "elevenchars\n", "a key with\ttab\n"] {
        assert_eq!(init_key(Some(&file), false, KeySource::Read(&mut short.as_bytes())).unwrap_err().code(), "invalid_admin_key");
    }
    let long = "k".repeat(MAX_KEY_BYTES + 1);
    assert_eq!(init_key(Some(&file), false, KeySource::Read(&mut long.as_bytes())).unwrap_err().code(), "invalid_admin_key");
    assert!(!file.exists());
    let said = init_key(Some(&file), false, KeySource::Read(&mut format!("{KEY}\r\nmore\n").as_bytes())).unwrap();
    let kept = std::fs::read_to_string(&file).unwrap();
    assert!(kept.starts_with("spudguard-admin-key-v1:600000:") && !kept.contains(KEY) && !said.contains(KEY));
    assert_eq!(mode(&file), 0o600);
    assert!(check_key(&file, KEY).unwrap());
    assert_eq!(init_key(Some(&file), false, KeySource::Generate).unwrap_err().code(), "admin_file_exists");
    let said = init_key(Some(&file), true, KeySource::Generate).unwrap();
    let made = said.lines().rfind(|l| !l.is_empty()).unwrap();
    assert!(made.len() == 32 && !check_key(&file, KEY).unwrap());
    assert!(!std::fs::read_to_string(&file).unwrap().contains(made));
    // One made with fewer rounds, as they were before, is still read.
    keep_test_key(&file, KEY).unwrap();
    assert!(std::fs::read_to_string(&file).unwrap().starts_with("spudguard-admin-key-v1:100000:"));
    assert!(check_key(&file, KEY).unwrap() && !check_key(&file, "correct horse batterx").unwrap());
}

#[test]
fn admin_paths_are_checked_before_anything_starts() {
    let sign_in = SignInSettings {
        operator_store: "/srv/console/operator.sqlite".into(),
        answer_inbox: Some("/srv/console/answers.sqlite".into()),
        public_host: None,
        change_inbox: Some("/srv/console/changes.sqlite".into()),
    };
    let with = |key: &str, keys: &str| AdminSettings { key_file: Some(key.into()), model_keys_dir: Some(keys.into()), ..AdminSettings::default() };
    let ok = with("/srv/console/admin/admin.key", "/srv/console/model-keys");
    ok.validate(Some(&sign_in)).unwrap();
    AdminSettings::default().validate(None).unwrap();
    // Not without the operator store and the change inbox both.
    assert_eq!(ok.validate(None).unwrap_err().code(), "console_config");
    assert!(ok.validate(Some(&SignInSettings { change_inbox: None, ..sign_in.clone() })).is_err());
    for (key, keys) in [
        ("admin.key", "/srv/model-keys"),
        ("/srv/../admin.key", "/srv/model-keys"),
        ("/srv/admin.key", "model-keys"),
        ("/srv/admin.key", "/srv/a/../model-keys"),
        ("/srv/same", "/srv/same"),
        ("/srv/model-keys/admin.key", "/srv/model-keys"),
        ("/srv/console/operator.sqlite", "/srv/model-keys"),
        ("/srv/admin.key", "/srv/console/changes.sqlite"),
        ("/srv/admin.key", "/srv/console/answers.sqlite"),
        ("/srv/admin.key", "/srv/console"),
    ] {
        assert!(with(key, keys).validate(Some(&sign_in)).is_err(), "{key} {keys}");
    }
    ok.outside(Path::new("/srv/manager")).unwrap();
    assert!(ok.outside(Path::new("/srv/console")).is_err());
    assert!(ok.outside(Path::new("/srv/console/admin/admin.key/x")).is_err());
}

#[test]
fn an_admin_path_that_leads_into_the_managers_state_is_refused_whatever_it_is_called() {
    let dir = private_dir();
    let at = |name: &str| dir.path().join(name);
    for made in ["state/inner", "console"] {
        std::fs::create_dir_all(at(made)).unwrap();
    }
    for (to, name) in [("state", "elsewhere"), ("state/inner", "console/keys"), ("console", "state/out")] {
        symlink(at(to), at(name)).unwrap();
    }
    std::fs::write(at("state/inner/a.key"), "x").unwrap();
    symlink(at("state/inner/a.key"), at("console/linked.key")).unwrap();
    let refused = |key: &str, state: &str| AdminSettings { key_file: Some(at(key)), ..AdminSettings::default() }.outside(&at(state)).is_err();
    // A file that is there, one that is not yet, and a folder of it that is not either.
    for key in ["console/linked.key", "elsewhere/a.key", "console/keys/new.key", "console/keys/new/deep/a.key", "elsewhere", "state/new.key"] {
        assert!(refused(key, "state"), "{key}");
        // The state by its other name.
        assert!(refused(key, "elsewhere"), "{key}");
    }
    // In the state by name, though it leads out of it.
    assert!(refused("state/out/a.key", "state"));
    for key in ["console/a.key", "console/new/a.key", "nowhere/at/all"] {
        assert!(!refused(key, "state") && !refused(key, "elsewhere"), "{key}");
    }
}

#[test]
fn what_is_typed_at_a_terminal_is_not_shown_and_the_terminal_is_put_back() {
    use nix::sys::termios::{LocalFlags, tcgetattr};
    let pty = nix::pty::openpty(None, None).unwrap();
    let shown = || tcgetattr(&pty.slave).unwrap().local_flags;
    let before = shown();
    assert!(before.contains(LocalFlags::ECHO));
    let masked = || nix::sys::signal::SigSet::thread_get_mask().unwrap().contains(nix::sys::signal::Signal::SIGINT);
    {
        let quiet = QuietTerminal::of(pty.slave.as_fd()).unwrap().unwrap();
        assert!(!shown().contains(LocalFlags::ECHO) && shown().contains(LocalFlags::ECHONL | LocalFlags::ICANON));
        assert!(masked());
        nix::unistd::write(&pty.master, b"correct horse battery\n").unwrap();
        quiet.wait().unwrap();
        let mut line = [0u8; 64];
        let n = nix::unistd::read(&pty.slave, &mut line).unwrap();
        assert_eq!(&line[..n], b"correct horse battery\n");
        // What the person at it saw: the end of the line.
        let n = nix::unistd::read(&pty.master, &mut line).unwrap();
        assert_eq!(&line[..n], b"\r\n");
    }
    assert_eq!(shown(), before);
    assert!(!masked());
    // Also after an error on the way.
    let failed: Result<()> = (|| {
        let _quiet = QuietTerminal::of(pty.slave.as_fd())?;
        Err(refused())
    })();
    assert!(failed.is_err());
    assert_eq!(shown(), before);
    // A pipe or a file is no terminal.
    let file = std::fs::File::open("/dev/null").unwrap();
    assert!(QuietTerminal::of(file.as_fd()).unwrap().is_none());
}

#[test]
fn a_model_is_tried_every_five_seconds_and_ten_times_a_minute_at_most() {
    let limit = TestLimit::default();
    assert_eq!(limit.take(1000.0), Ok(()));
    for (now, wait) in [(1000.0, 5), (1000.5, 5), (1004.9, 1)] {
        assert_eq!(limit.take(now), Err(wait), "{now}");
    }
    for n in 1..10 {
        assert_eq!(limit.take(1000.0 + f64::from(n) * 5.0), Ok(()), "{n}");
    }
    // Ten of them: the next one when the first is a minute ago.
    assert_eq!(limit.take(1050.0), Err(10));
    assert_eq!(limit.take(1059.5), Err(1));
    assert_eq!(limit.take(1060.0), Ok(()));
    assert_eq!(limit.take(1065.0), Ok(()));
    // A clock set back gives none away, and takes none for longer than a minute.
    assert_eq!(limit.take(10.0), Err(60));
    assert_eq!(limit.take(69.0), Err(1));
    assert_eq!(limit.take(70.0), Ok(()));
    for never in [f64::NAN, f64::INFINITY] {
        assert_eq!(limit.take(never), Err(60));
    }
    assert!(limit.0.lock().unwrap().len() <= TESTS_IN_WINDOW);
}

// ------------------------------------------------------------------------------ revoked unlocks

/// The admin tables as a build before unlock ids (Wave 30B) left them.
const ADMIN_SCHEMA_BEFORE_IDS: &str = "
CREATE TABLE IF NOT EXISTS admin_unlocks(session_hash TEXT PRIMARY KEY,method TEXT NOT NULL,unlocked_at INTEGER NOT NULL,expires INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS admin_totp_used(step INTEGER PRIMARY KEY,used_at INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS admin_challenges(session_hash TEXT PRIMARY KEY,challenge TEXT NOT NULL,expires INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS admin_failures(bucket TEXT PRIMARY KEY,fails INTEGER NOT NULL,locked_until INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS model_test_receipts(session_hash TEXT NOT NULL,slot TEXT NOT NULL,endpoint TEXT NOT NULL,model TEXT NOT NULL,
  plain_http INTEGER NOT NULL,allow_external INTEGER NOT NULL,ok INTEGER NOT NULL,latency_ms INTEGER NOT NULL,served_model TEXT,
  error_code TEXT,at INTEGER NOT NULL,expires INTEGER NOT NULL,PRIMARY KEY(session_hash,slot));
";

#[test]
fn an_operator_store_from_before_unlock_ids_opens_and_its_old_unlock_counts_as_none() {
    let mut lab = Lab::new();
    let s = lab.sign_in();
    // The store as a pre-30B console left it: its tables, and an unlock with no id.
    lab.store.conn().execute_batch(ADMIN_SCHEMA_BEFORE_IDS).unwrap();
    let hash = token_hash(&s.token).unwrap();
    let at = lab.now() as i64;
    lab.store
        .conn()
        .execute("INSERT INTO admin_unlocks(session_hash,method,unlocked_at,expires) VALUES(?,'admin_key',?,?)", spud_store::rusqlite::params![hash, at, at + 900])
        .unwrap();
    // Opened again by this build: nothing fails, and the old unlock is not taken as one.
    let path = lab.dir.path().join("operator.sqlite");
    let t = lab.time.clone();
    let clock: crate::api::Clock = Arc::new(move || t.load(Ordering::SeqCst) as f64);
    lab.store = OperatorStore::open(&path, Arc::new(crate::cases::Unconfigured), None, clock).unwrap();
    assert!(!lab.unlocked(&s), "an unlock without an id is unlocked again");
    assert_eq!(code(authorize(&mut lab.store, &s, "admin_switch", vec![])), "admin_unlock_required");
    // Locking it and signing in again work as before; a new unlock has its id and sign-in time.
    lock(&mut lab.store, &s).unwrap();
    let auth = lab.unlock(&s, &Attempt::Key(KEY)).unwrap();
    assert!(is_unlock_id(&auth.unlock_id) && auth.signed_in_at <= auth.unlocked_at, "{auth:?}");
    assert_eq!(lab.state(&s).unlocked.as_ref().map(|a| a.unlock_id.clone()), Some(auth.unlock_id.clone()));
    assert_eq!(lab.count("SELECT count(*) FROM admin_unlock_ids"), 1);
    assert!(authorize(&mut lab.store, &s, "admin_switch", vec![]).is_ok());
}

#[test]
fn locking_signing_out_and_revoking_a_device_each_tell_the_manager_the_unlock_is_revoked() {
    use crate::changes::{ChangeInbox, NewChange, is_admin_revoked};
    let inbox_of = |lab: &Lab| lab.dir.path().join("console-changes.sqlite");
    let revoked = |inbox: &Path, id: &str| is_admin_revoked(ChangeInbox::open(inbox).unwrap().conn(), id).unwrap();
    for way in ["lock", "sign_out", "everywhere", "device", "machine"] {
        let mut lab = Lab::new();
        let (s, other) = (lab.sign_in(), lab.sign_in());
        let auth = lab.unlock(&s, &Attempt::Key(KEY)).unwrap();
        let kept = lab.unlock(&other, &Attempt::Key(KEY)).unwrap();
        assert_ne!(auth.unlock_id, kept.unlock_id, "each unlock its own id");
        // An inbox from before revocations: the table is made as it is opened.
        ChangeInbox::open(&inbox_of(&lab)).unwrap().conn().execute_batch("DROP TABLE admin_revocations").unwrap();
        let inbox = inbox_of(&lab);
        assert_eq!(relay_revocations(&mut lab.store, &inbox).unwrap(), 0, "{way}: nothing revoked yet");
        assert!(!revoked(&inbox, &auth.unlock_id), "{way}");
        match way {
            "lock" => lock(&mut lab.store, &s).unwrap(),
            "sign_out" => drop(lab.store.logout(&s.token, Some(s.csrf.as_str())).unwrap()),
            "everywhere" => drop(lab.store.logout_everywhere(&s.token, Some(s.csrf.as_str())).unwrap()),
            "device" => {
                let id: String =
                    lab.store.conn().query_row("SELECT id FROM session_labels WHERE hash=?", [token_hash(&s.token).unwrap()], |r| r.get(0)).unwrap();
                assert!(!lab.store.logout_device(&other.token, Some(other.csrf.as_str()), &id).unwrap());
            }
            _ => drop(lab.store.revoke_all("operator").unwrap()),
        }
        // Kept in the operator store until it is relayed, then relayed once.
        assert!(lab.count("SELECT count(*) FROM admin_revoked_ids") > 0, "{way}");
        assert!(relay_revocations(&mut lab.store, &inbox).unwrap() >= 1, "{way}");
        assert_eq!(lab.count("SELECT count(*) FROM admin_revoked_ids"), 0, "{way}");
        assert!(revoked(&inbox, &auth.unlock_id), "{way}");
        let everyone = matches!(way, "everywhere" | "machine");
        assert_eq!(revoked(&inbox, &kept.unlock_id), everyone, "{way}: the other session's unlock");
        // Nothing more is written under the revoked unlock, even with its record in hand.
        let c = NewChange {
            setting: crate::changes::MODELS_PAUSED.into(),
            old_value: "off".into(),
            new_value: "on".into(),
            request_id: "00000000-0000-4000-8000-000000000001".into(),
        };
        let refused = ChangeInbox::open(&inbox).unwrap().record_unlocked(&c, "operator", lab.now() as f64, &auth).unwrap_err();
        assert_eq!(refused.code(), "admin_unlock_required", "{way}");
    }
}

#[test]
fn webauthn_passkey_unlock_enforces_single_use_challenge_and_monotonic_counter() {
    use crate::webauthn::{CredentialKind, tests::{build_assertion, build_registration_payload, test_signing_key}};
    let mut lab = Lab::new();
    let sk = test_signing_key(33);
    let cred_id = b"yk-5c-nfc-01";
    let rp_id = "console.example.test";
    let origin = "https://console.example.test";
    let reg_ch = crate::webauthn::mint_registration_challenge().unwrap();
    let reg_json = build_registration_payload(&sk, cred_id, rp_id, origin, &reg_ch, 0x45);
    let summary = add_passkey_from_registration(
        lab.admin.passkeys_file.as_deref(),
        &reg_json,
        rp_id,
        origin,
        &reg_ch,
        "yk-1",
        "YubiKey 5C NFC",
        CredentialKind::HardwareKey,
    )
    .unwrap();
    assert!(summary.contains("Pinned WebAuthn hardware_key 'yk-1'"));

    let s = lab.sign_in();
    let ch1 = new_webauthn_challenge(&mut lab.store, &lab.admin, &s).unwrap();
    // WebAuthn challenges do not leak into the SSH textarea challenge view.
    assert_eq!(lab.state(&s).challenge, None);

    let (cid, ad, cd, sig) = build_assertion(&sk, cred_id, rp_id, origin, &ch1, 0x05, 10);
    let auth = lab
        .unlock(&s, &Attempt::WebAuthn { credential_id: &cid, authenticator_data: &ad, client_data_json: &cd, signature: &sig })
        .unwrap();
    assert_eq!(auth.method, Method::WebAuthn);
    assert!(auth.is_hardware_backed());

    // Replay of the exact same challenge/assertion is refused.
    assert_eq!(
        code(lab.unlock(&s, &Attempt::WebAuthn { credential_id: &cid, authenticator_data: &ad, client_data_json: &cd, signature: &sig })),
        "admin_unlock_refused"
    );

    // Monotonic signCount rollback (counter <= 10) is refused even with a fresh challenge!
    let ch2 = new_webauthn_challenge(&mut lab.store, &lab.admin, &s).unwrap();
    let (cid2, ad2, cd2, sig2) = build_assertion(&sk, cred_id, rp_id, origin, &ch2, 0x05, 10);
    assert_eq!(
        code(lab.unlock(&s, &Attempt::WebAuthn { credential_id: &cid2, authenticator_data: &ad2, client_data_json: &cd2, signature: &sig2 })),
        "admin_unlock_refused"
    );

    // Higher counter (11 > 10) succeeds cleanly.
    let ch3 = new_webauthn_challenge(&mut lab.store, &lab.admin, &s).unwrap();
    let (cid3, ad3, cd3, sig3) = build_assertion(&sk, cred_id, rp_id, origin, &ch3, 0x05, 11);
    let auth3 = lab
        .unlock(&s, &Attempt::WebAuthn { credential_id: &cid3, authenticator_data: &ad3, client_data_json: &cd3, signature: &sig3 })
        .unwrap();
    assert_eq!(auth3.method, Method::WebAuthn);
}
