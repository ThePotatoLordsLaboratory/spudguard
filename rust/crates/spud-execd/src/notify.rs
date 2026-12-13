//! Independent, bounded evidence publisher. Acceptance is never phone receipt.
//! HMAC authenticates possession of a separate node secret, not owner intent or
//! hardware presence; a compromised node holding that secret can forge records.
use crate::{privfile, recovery::WriterLock};
use hmac::{Hmac, Mac};
use sha2::Sha256;
use spud_proto::{Rejected, Value};
use std::path::Path;
use zeroize::Zeroizing;
fn err() -> Rejected {
    Rejected::new("notification_uncertain")
}
fn read(p: &Path) -> Result<Vec<u8>, Rejected> {
    privfile::read_private_file_bounded(p, 131072).map_err(|_| err())
}
fn secret(p: &Path, max: usize) -> Result<Vec<u8>, Rejected> {
    use std::os::unix::fs::MetadataExt;
    let m = std::fs::symlink_metadata(p).map_err(|_| err())?;
    if m.mode() & 0o027 != 0 {
        return Err(err());
    }
    privfile::read_trusted_config(p, max).map(|(raw, _)| raw).map_err(|_| err())
}
fn write(p: &Path, v: &Value) -> Result<(), Rejected> {
    privfile::create_private_file_excl(p, &spud_response::intent::encode_state(v)?).map_err(|_| err())
}
/// One POST, no automatic retries or redirects; transport must bound total time
/// to ten seconds and response bytes to 64 KiB. Secrets must never be logged.
pub trait HttpsPost {
    /// No token means an anonymous publish to an unguessable topic, such as free public ntfy.
    fn post(&mut self, url: &str, token: Option<&str>, body: &[u8]) -> Result<(u16, Vec<u8>), Rejected>;
}
/// Fixed curl adapter uses stdin config so neither token nor topic enters argv.
pub struct Curl;
impl HttpsPost for Curl {
    fn post(&mut self, url: &str, token: Option<&str>, body: &[u8]) -> Result<(u16, Vec<u8>), Rejected> {
        let text = std::str::from_utf8(body).map_err(|_| err())?;
        let quote = |s: &str| s.replace('\\', "\\\\").replace('"', "\\\"").replace('\n', "\\n");
        let input = Zeroizing::new(format!(
            "url = \"{}\"\n{}header = \"Content-Type: text/plain\"\nheader = \"Title: SpudGuard\"\nheader = \"Cache: yes\"\ndata = \"{}\"\n",
            quote(url),
            token.map_or(String::new(), |t| format!("header = \"Authorization: Bearer {}\"\n", quote(t))),
            quote(text)
        ));
        let out = crate::process::curl(input.as_bytes())?;
        let split = out.iter().rposition(|b| *b == b'\n').ok_or_else(err)?;
        let status = std::str::from_utf8(out.get(split + 1..).ok_or_else(err)?)
            .map_err(|_| err())?
            .parse()
            .map_err(|_| err())?;
        Ok((status, out.get(..split).ok_or_else(err)?.to_vec()))
    }
}
/// Plain words for the phone. Fixed text only: public ntfy never gets a host,
/// target or address from here, and the evidence hash stays for later checking.
fn friendly(event: &str) -> &'static str {
    let head = event.split(':').next().unwrap_or(event);
    match head {
        "totp-enrollment-confirmed-notification-queued" => "Phone code set up.",
        "totp-replacement-notification-queued" | "totp-reset-authorized-notification-queued" =>
            "Phone code replacement requested. It starts in 24 hours. If this was not you, cancel it now.",
        "totp_approval" => "Phone code used to approve an action.",
        "totp_wrong" => "Wrong phone code entered.",
        "totp_lockout" | "totp_lockout_notification_queued" => "Phone codes locked after too many wrong tries.",
        "recovery-list-notification-queued" => "New printed recovery list created. Any older list no longer works.",
        "recovery-replacement-notification-queued" =>
            "Lost credential replacement started. It starts in 24 hours. If this was not you, cancel it now.",
        "recovery-use" if event.ends_with(":false") => "Wrong printed recovery code entered.",
        "recovery-use" => "Printed recovery code used.",
        "recovery-cancel" => "Credential replacement cancelled.",
        "recovery-activation" => "Credential replacement activated.",
        "breakglass-started" => "Emergency release started. All quarantines are being removed.",
        "console-release-started" => "Quarantine release started from the console.",
        "console-cleanup-verified" => "Console cleanup finished and verified.",
        "console-cleanup-recovery-pending" => "Console cleanup needs attention. Check the node.",
        "approval-admitted" => "Approval accepted.",
        "Apply-completed" => "Quarantine started.",
        "Change-completed" => "Quarantine changed.",
        "Release-completed" => "Quarantine ended.",
        "Rollback-completed" => "Failed quarantine rolled back.",
        "BreakGlass-completed" => "Emergency release finished.",
        "record-unreadable" => "A security record cannot be read. Check the node.",
        _ if head.ends_with("-intent-uncertain") => "Quarantine result unknown. Check the node.",
        _ if head.ends_with("-documents-requested") => "Target list confirmed. It starts in 24 hours. If this was not you, act now.",
        _ if head.starts_with("unfreeze-") => "Node returned to service after an emergency stop.",
        _ => "SpudGuard event.",
    }
}
/// Strict single route component; narrower local secret-topic policy.
pub fn topic_valid(s: &str) -> bool {
    (16..=64).contains(&s.len()) && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}
fn accepted(status: u16, raw: &[u8], topic: &str, message: &str) -> bool {
    if status != 200 || raw.len() > 65536 {
        return false;
    }
    let Ok(v) = spud_proto::strict::parse(
        raw,
        &spud_proto::strict::Limits { max_bytes: 65536, ..spud_proto::strict::Limits::MANIFEST },
    ) else {
        return false;
    };
    v.get("event").and_then(Value::as_str) == Some("message")
        && v.get("topic").and_then(Value::as_str) == Some(topic)
        && v.get("message").and_then(Value::as_str) == Some(message)
        && v.get("time").and_then(Value::as_i64).is_some_and(|t| t >= 0)
        && v.get("id")
            .and_then(Value::as_str)
            .is_some_and(|id| id.len() == 12 && id.bytes().all(|b| b.is_ascii_alphanumeric()))
}
/// The event of one source record, and the evidence its notice names.
fn source_event(root: &Path, sub: &str, path: &Path) -> Result<(String, Vec<u8>), Rejected> {
    let mut evidence = read(path)?;
    let v = spud_response::intent::decode_state(&evidence)?;
    let event = match sub {
        "intents" => {
            let intent = spud_response::intent::Intent::decode(&evidence)?;
            match read(&root.join(format!("{}.done", intent.seq))) {
                Ok(done) if done == b"effect verified\n" || done == b"verified absent\n" => {
                    evidence.extend_from_slice(&done);
                    format!("{:?}-completed", intent.action)
                }
                // Missing, torn or odd: none of them proves how it ended.
                _ => format!("{:?}-intent-uncertain", intent.action),
            }
        }
        "authority" => "approval-admitted".to_owned(),
        _ => v.get("event").and_then(Value::as_str).ok_or_else(err)?.to_owned(),
    };
    Ok((event, evidence))
}
/// Whether the file was last written a minute or more before `now`.
fn settled(path: &Path, now: i64) -> bool {
    use std::os::unix::fs::MetadataExt;
    std::fs::symlink_metadata(path).is_ok_and(|m| now.saturating_sub(m.mtime()) >= 60)
}
/// When an attempt was made. One that a crash left short was still made: when its file was.
/// A file that fails custody (a link, another owner, loose modes, too large) is not torn. It
/// is refused: a planted one could give any time, and so hold every notice back.
fn attempt_at(path: &Path) -> Result<i64, Rejected> {
    use std::os::unix::fs::MetadataExt;
    let raw = read(path)?;
    match spud_response::intent::decode_state(&raw).ok().and_then(|v| v.get("at").and_then(Value::as_i64)) {
        Some(at) => Ok(at),
        None => std::fs::symlink_metadata(path).map(|m| m.mtime()).map_err(|_| err()),
    }
}
/// Source records are immutable executor evidence, replayed independently of the
/// console. Attempts are fsynced BEFORE network admission; uncertain sends can
/// duplicate, never reset attempts. Exhausted evidence remains for operator repair.
#[allow(clippy::too_many_arguments)]
pub fn cycle(
    root: &Path,
    base: &str,
    topic: &str,
    token_path: Option<&Path>,
    mac_path: &Path,
    signing_key: Option<&Path>,
    now: i64,
    http: &mut impl HttpsPost,
) -> Result<usize, Rejected> {
    if !base.starts_with("https://")
        || base.len() > 512
        || base.bytes().any(|b| b.is_ascii_control() || b == b'"' || b == b'@' || b == b'?' || b == b'#')
        || !topic_valid(topic)
    {
        return Err(err());
    }
    let token = token_path
        .map(|path| secret(path, 1024).and_then(|raw| String::from_utf8(raw).map_err(|_| err())).map(Zeroizing::new))
        .transpose()?;
    let token = token.as_ref().map(|t| t.trim());
    if token.is_some_and(|t| {
        t.is_empty() || t.len() > 512 || !t.bytes().all(|b| b.is_ascii_graphic() && b != b'"' && b != b'\\')
    }) {
        return Err(err());
    }
    let key = Zeroizing::new(secret(mac_path, 32)?);
    if key.len() != 32 {
        return Err(err());
    }
    let dir = root.join("notifications");
    crate::journal::NonceJournal::open(&dir)?;
    let _lock = WriterLock::acquire(&dir.join("writer.lock"))?;
    let mut sources = Vec::new();
    for sub in ["totp", "intents", "audit", "authority"] {
        let path = root.join(sub);
        if !path.exists() {
            continue;
        }
        for (n, entry) in std::fs::read_dir(path).map_err(|_| err())?.enumerate() {
            if n >= 16384 {
                return Err(err());
            }
            let entry = entry.map_err(|_| err())?;
            if sub != "authority" || entry.path().extension().is_some_and(|x| x == "authority") {
                sources.push((sub, entry.path()));
            }
        }
    }
    sources.sort();
    let mut attempts = Vec::new();
    for (n, entry) in std::fs::read_dir(&dir).map_err(|_| err())?.enumerate() {
        if n >= 65536 {
            return Err(err());
        }
        let entry = entry.map_err(|_| err())?;
        if entry.file_name().to_string_lossy().contains(".attempt-") {
            attempts.push(attempt_at(&entry.path())?);
        }
    }
    // Persisted rollback refusal; five requests/5min and >=30s global spacing.
    if attempts.iter().any(|t| now < *t || now.saturating_sub(*t) < 30)
        || attempts.iter().filter(|t| now.saturating_sub(**t) < 300).count() >= 5
    {
        return Ok(0);
    }
    for (sub, path) in sources {
        let (event, evidence) = match source_event(root, sub, &path) {
            Ok(known) => known,
            // One record that cannot be read must not silence every other. It may be in the
            // middle of being written; if it stays so, that is an event too.
            Err(_) if settled(&path, now) => {
                let name = path.file_name().unwrap_or_default().to_string_lossy();
                ("record-unreadable".to_owned(), format!("{sub}/{name}").into_bytes())
            }
            Err(_) => continue,
        };
        let id = spud_proto::digest::sha256_hex(&evidence);
        let name = id.as_str();
        if dir.join(format!("{name}.accepted")).exists() {
            continue;
        }
        let mut count = 0;
        let mut last = 0;
        for i in 1..=3 {
            let p = dir.join(format!("{name}.attempt-{i}"));
            if p.exists() {
                last = attempt_at(&p)?;
                count = i;
            }
        }
        if count == 3 || count > 0 && now.saturating_sub(last) < 60 * count {
            continue;
        }
        let record = dir.join(format!("{name}.record"));
        let plain = format!("{} SG {event} evidence={name}", friendly(&event));
        let mut mac = Hmac::<Sha256>::new_from_slice(&key).map_err(|_| err())?;
        mac.update(plain.as_bytes());
        let tag = hex::encode(mac.finalize().into_bytes());
        let signature = if let Some(path) = signing_key {
            use ed25519_dalek::Signer;
            let seed = Zeroizing::new(secret(path, 32)?);
            let seed: &[u8; 32] = seed.as_slice().try_into().map_err(|_| err())?;
            let key = ed25519_dalek::SigningKey::from_bytes(seed);
            format!(
                " ed25519={} public={}",
                hex::encode(key.sign(plain.as_bytes()).to_bytes()),
                hex::encode(key.verifying_key().to_bytes())
            )
        } else {
            String::new()
        };
        let message = format!("{plain} hmac-sha256={tag}{signature}");
        if !record.exists() {
            write(
                &record,
                &Value::Object(spud_proto::map_of([
                    ("message", Value::from(message.as_str())),
                    ("hmac_sha256", Value::from(tag)),
                    ("proof", Value::from("local-secret-possession; not owner approval or hardware attestation")),
                ])),
            )?;
        }
        write(
            &dir.join(format!("{name}.attempt-{}", count + 1)),
            &Value::Object(spud_proto::map_of([("at", Value::from(now))])),
        )?;
        let result = http.post(&format!("{}/{topic}", base.trim_end_matches('/')), token, message.as_bytes());
        if let Ok((status, body)) = result
            && accepted(status, &body, topic, &message)
        {
            write(
                &dir.join(format!("{name}.accepted")),
                &Value::Object(spud_proto::map_of([
                    ("at", Value::from(now)),
                    ("phone_delivery_verified", Value::from(false)),
                ])),
            )?;
        }
        return Ok(1); // bounded one request per invocation, independent timer
    }
    Ok(0)
}
#[cfg(test)]
mod tests {
    use super::*;
    fn setup() -> tempfile::TempDir {
        use std::os::unix::fs::PermissionsExt;
        let d = tempfile::Builder::new().permissions(std::fs::Permissions::from_mode(0o700)).tempdir().unwrap();
        for sub in ["notifications", "audit"] {
            std::fs::create_dir(d.path().join(sub)).unwrap();
            std::fs::set_permissions(d.path().join(sub), std::fs::Permissions::from_mode(0o700)).unwrap();
        }
        privfile::create_private_file_excl(&d.path().join("token"), b"synthetic-token").unwrap();
        privfile::create_private_file_excl(&d.path().join("key"), &[42; 32]).unwrap();
        write(&d.path().join("audit/1"), &Value::Object(spud_proto::map_of([("event", Value::from("breakglass"))])))
            .unwrap();
        d
    }
    struct Failed;
    impl HttpsPost for Failed {
        fn post(&mut self, _: &str, _: Option<&str>, _: &[u8]) -> Result<(u16, Vec<u8>), Rejected> {
            Err(err())
        }
    }
    fn tick(root: &Path, now: i64, http: &mut impl HttpsPost) -> usize {
        cycle(
            root,
            "https://example.invalid",
            "synthetic-topic-123",
            Some(&root.join("token")),
            &root.join("key"),
            None,
            now,
            http,
        )
        .unwrap()
    }
    #[test]
    fn uncertain_restart_burns_attempt_and_bounds_retry_and_clock_rollback() {
        spud_response::denylist::enable_test_site();
        let d = setup();
        assert_eq!(tick(d.path(), 1000, &mut Failed), 1);
        assert_eq!(tick(d.path(), 999, &mut Failed), 0);
        assert_eq!(tick(d.path(), 1059, &mut Failed), 0);
        assert_eq!(tick(d.path(), 1060, &mut Failed), 1);
        assert_eq!(tick(d.path(), 1179, &mut Failed), 0);
        assert_eq!(tick(d.path(), 1180, &mut Failed), 1);
        assert_eq!(tick(d.path(), 10000, &mut Failed), 0);
        assert_eq!(
            std::fs::read_dir(d.path().join("notifications"))
                .unwrap()
                .filter(|e| e.as_ref().unwrap().file_name().to_string_lossy().contains(".attempt-"))
                .count(),
            3
        );
    }
    #[test]
    fn local_loopback_standin_acceptance_survives_restart_without_resend() {
        spud_response::denylist::enable_test_site();
        use std::io::{Read, Write};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let server = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            stream.set_read_timeout(Some(std::time::Duration::from_secs(2))).unwrap();
            let mut data = vec![0; 4096];
            let n = stream.read(&mut data).unwrap();
            let request = String::from_utf8(data[..n].to_vec()).unwrap();
            assert!(request.starts_with("POST /synthetic-topic-123 HTTP/1.1\r\n"));
            assert!(request.contains("Authorization: Bearer synthetic-token\r\n"));
            let message = request.split("\r\n\r\n").nth(1).unwrap();
            assert!(message.contains("hmac-sha256="));
            let body = format!(
                "{{\"event\":\"message\",\"id\":\"Ab1234567890\",\"time\":1000,\"topic\":\"synthetic-topic-123\",\"message\":\"{message}\"}}"
            );
            stream.write_all(body.as_bytes()).unwrap();
        });
        struct Loopback(std::net::SocketAddr);
        impl HttpsPost for Loopback {
            fn post(&mut self, _: &str, token: Option<&str>, body: &[u8]) -> Result<(u16, Vec<u8>), Rejected> {
                let token = token.unwrap_or("none");
                let mut stream = std::net::TcpStream::connect(self.0).unwrap();
                stream.set_read_timeout(Some(std::time::Duration::from_secs(2))).unwrap();
                let mut request = format!(
                    "POST /synthetic-topic-123 HTTP/1.1\r\nAuthorization: Bearer {token}\r\nContent-Length: {}\r\n\r\n",
                    body.len()
                )
                .into_bytes();
                request.extend_from_slice(body);
                stream.write_all(&request).unwrap();
                let mut out = Vec::new();
                stream.read_to_end(&mut out).unwrap();
                Ok((200, out))
            }
        }
        let d = setup();
        assert_eq!(tick(d.path(), 1000, &mut Loopback(addr)), 1);
        server.join().unwrap();
        assert_eq!(tick(d.path(), 1100, &mut Failed), 0);
    }
    /// What was posted, oldest first; never accepted.
    struct Said(Vec<String>);
    impl HttpsPost for Said {
        fn post(&mut self, _: &str, _: Option<&str>, body: &[u8]) -> Result<(u16, Vec<u8>), Rejected> {
            self.0.push(String::from_utf8(body.to_vec()).unwrap());
            Err(err())
        }
    }
    fn wall() -> i64 {
        use crate::clock::Clock;
        crate::clock::SystemClock.wall_ms() / 1000
    }
    /// One record torn by a crash silenced every notice from then on.
    #[test]
    fn a_torn_record_is_a_notice_of_its_own_and_silences_nothing() {
        spud_response::denylist::enable_test_site();
        let d = setup();
        let torn = d.path().join("audit/0.audit");
        privfile::create_private_file_excl(&torn, b"{\"to").unwrap();
        let mut http = Said(vec![]);
        // Just written: it may still be in the middle of that.
        assert_eq!(tick(d.path(), wall(), &mut http), 1);
        assert!(http.0[0].contains(" SG breakglass "), "{:?}", http.0);
        assert_eq!(tick(d.path(), wall() + 100, &mut http), 1);
        assert!(http.0[1].starts_with("A security record cannot be read. Check the node. SG record-unreadable "));
        assert!(!http.0[1].contains("audit"), "names nothing");
    }
    /// So did a torn record of an attempt. It still counts as one.
    #[test]
    fn a_torn_attempt_counts_and_silences_nothing() {
        spud_response::denylist::enable_test_site();
        let d = setup();
        let mut http = Said(vec![]);
        let now = wall();
        assert_eq!(tick(d.path(), now, &mut http), 1);
        let dir = d.path().join("notifications");
        let attempt = std::fs::read_dir(&dir).unwrap().map(|e| e.unwrap().path())
            .find(|p| p.to_string_lossy().contains(".attempt-1")).unwrap();
        std::fs::write(&attempt, b"").unwrap();
        assert_eq!(tick(d.path(), now + 20, &mut http), 0);
        assert_eq!(tick(d.path(), now + 120, &mut http), 1);
        assert!(std::path::Path::new(&attempt.to_string_lossy().replace(".attempt-1", ".attempt-2")).exists());
    }
    /// Only a short one, though: anything that is not a private file of ours stops the cycle.
    #[test]
    fn an_attempt_out_of_custody_is_refused_and_not_taken_for_a_torn_one() {
        use std::os::unix::fs::PermissionsExt;
        type Spoil = fn(&Path);
        let spoiled: [(&str, Spoil); 6] = [
            ("a symlink to a sound attempt", |p| {
                let kept = p.with_extension("kept");
                std::fs::rename(p, &kept).unwrap();
                std::os::unix::fs::symlink(&kept, p).unwrap();
            }),
            ("a symlink to nothing", |p| {
                std::fs::remove_file(p).unwrap();
                std::os::unix::fs::symlink("/nonexistent/attempt", p).unwrap();
            }),
            ("a second name", |p| std::fs::hard_link(p, p.with_extension("kept")).unwrap()),
            ("a mode others can read", |p| {
                std::fs::set_permissions(p, std::fs::Permissions::from_mode(0o644)).unwrap();
            }),
            ("too large", |p| std::fs::write(p, vec![b' '; 131_073]).unwrap()),
            ("a directory", |p| {
                std::fs::remove_file(p).unwrap();
                std::fs::create_dir(p).unwrap();
            }),
        ];
        spud_response::denylist::enable_test_site();
        for (name, spoil) in spoiled {
            let d = setup();
            let now = wall();
            assert_eq!(tick(d.path(), now, &mut Failed), 1);
            let dir = d.path().join("notifications");
            let attempt = std::fs::read_dir(&dir).unwrap().map(|e| e.unwrap().path())
                .find(|p| p.to_string_lossy().contains(".attempt-1")).unwrap();
            assert_eq!(attempt_at(&attempt).unwrap(), now);
            spoil(&attempt);
            assert_eq!(attempt_at(&attempt).unwrap_err().code(), "notification_uncertain", "{name}");
            let mut http = Said(vec![]);
            let (token, key) = (d.path().join("token"), d.path().join("key"));
            let r = cycle(d.path(), "https://example.invalid", "synthetic-topic-123", Some(&token), &key, None, now + 120, &mut http);
            assert_eq!((r.unwrap_err().code(), http.0.len()), ("notification_uncertain", 0), "{name}");
        }
    }
    /// And so did a completion that proves nothing.
    #[test]
    fn an_odd_completion_leaves_its_change_uncertain_and_silences_nothing() {
        spud_response::denylist::enable_test_site();
        use spud_response::intent::{INTENT_SCHEMA_V1, Intent, IntentAction};
        for done in [&b""[..], b"effect ver", b"something else\n"] {
            let d = setup();
            let intents = d.path().join("intents");
            std::fs::create_dir(&intents).unwrap();
            let intent = Intent {
                schema: INTENT_SCHEMA_V1.into(), seq: 1, action: IntentAction::Release,
                lease_id: spud_proto::types::LeaseId::new_v4(), manifest_digest: None, target_id: "host-a".into(),
                level: spud_proto::types::QuarantineLevel::Q2, mode: spud_proto::types::LeaseMode::Lease,
                desired_digest: spud_proto::Sha256Hex::zero(), expires_at: None, authority_deadline: None, created_at: 1,
            };
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&intents, std::fs::Permissions::from_mode(0o700)).unwrap();
            privfile::create_private_file_excl(&intents.join("1.intent"), &intent.encode().unwrap()).unwrap();
            privfile::create_private_file_excl(&d.path().join("1.done"), done).unwrap();
            let mut http = Said(vec![]);
            // The first record has three attempts, and then it is the next one's turn.
            for now in [1000, 1200, 1400, 1600] {
                assert_eq!(tick(d.path(), now, &mut http), 1);
            }
            let said = http.0.join("\n");
            assert!(said.contains(" SG Release-intent-uncertain ") , "{said}");
            assert!(said.contains(" SG breakglass "), "{said}");
        }
    }
    #[test]
    fn phone_text_is_fixed_and_carries_no_event_data() {
        assert_eq!(friendly("Apply-completed"), "Quarantine started.");
        assert_eq!(friendly("Apply-intent-uncertain"), "Quarantine result unknown. Check the node.");
        assert_eq!(friendly("recovery-use:abc:false"), "Wrong printed recovery code entered.");
        assert_eq!(friendly("recovery-use:abc:true"), "Printed recovery code used.");
        assert_eq!(friendly("one-key-documents-requested:abc"), friendly("ssh-key-documents-requested:def"));
        assert_eq!(friendly("anything-else"), "SpudGuard event.");
    }
    #[test]
    fn free_public_topic_publishes_without_a_token() {
        struct Anonymous(Vec<Option<String>>);
        impl HttpsPost for Anonymous {
            fn post(&mut self, _: &str, token: Option<&str>, _: &[u8]) -> Result<(u16, Vec<u8>), Rejected> {
                self.0.push(token.map(str::to_owned));
                Err(err())
            }
        }
        let d = setup();
        let mut http = Anonymous(vec![]);
        let no_token = None::<&Path>;
        assert_eq!(cycle(d.path(), "https://ntfy.invalid", "synthetic-topic-123", no_token, &d.path().join("key"), None, 1000, &mut http).unwrap(), 1);
        assert_eq!(http.0, [None]);
    }
    #[test]
    fn wire_receipt_and_topic_are_strict() {
        spud_response::denylist::enable_test_site();
        assert!(!topic_valid("../secret-secret-secret"));
        assert!(!topic_valid("short"));
        assert!(topic_valid("synthetic-topic-123"));
        let r =
            br#"{"event":"message","id":"Ab1234567890","time":1,"topic":"synthetic-topic-123","message":"SG test"}"#;
        assert!(accepted(200, r, "synthetic-topic-123", "SG test"));
        assert!(!accepted(200, r, "other", "SG test"));
        assert!(!accepted(429, r, "synthetic-topic-123", "SG test"));
    }
}
