//! Offline tests: temporary inboxes and made-up codes; nothing is sent.

use super::*;
use crate::config::NotifyConfig;
use crate::message::OutgoingMessage;
use crate::outbox::PublishOutcome;
use crate::probe::{
    MAX_PROBE_POLL_FRAMES, PollCounts, ProbeOutcome, ProbeRequest, new_probe_event_id, run_handset_probe,
};
use rusqlite::Connection;
use std::cell::{Cell, RefCell};
use std::fs::{self, symlink_metadata};
use std::os::unix::fs::{DirBuilderExt, PermissionsExt, symlink};

const CODE: &str = "fixture-code-0001";
const OTHER: &str = "fixture-code-0002";

fn private_dir() -> tempfile::TempDir {
    tempfile::Builder::new().permissions(fs::Permissions::from_mode(0o700)).tempdir().unwrap()
}

fn mode(path: &Path, bits: u32) {
    fs::set_permissions(path, fs::Permissions::from_mode(bits)).unwrap();
}

fn file(path: &Path, text: impl AsRef<[u8]>) {
    fs::write(path, text).unwrap();
    mode(path, 0o600);
}

fn receipt(code: &str, received_at: f64) -> String {
    format!(r#"{{"schema":"{RECEIPT_SCHEMA}","code":"{code}","received_at":{received_at}}}"#)
}

/// Every name in the inbox and what it holds (or that it is no regular file).
fn contents(dir: &Path) -> Vec<(OsString, Option<Vec<u8>>)> {
    let read = |path: &Path| symlink_metadata(path).unwrap().is_file().then(|| fs::read(path).unwrap());
    let mut out: Vec<_> =
        fs::read_dir(dir).unwrap().map(|e| e.unwrap()).map(|e| (e.file_name(), read(&e.path()))).collect();
    out.sort();
    out
}

/// A channel opened at 1000 that does not wait.
fn channel(inbox: &Path) -> FileAckChannel<fn() -> f64> {
    let mut channel = FileAckChannel::new(inbox, MIN_POLL_WAIT, (|| 1000.0) as fn() -> f64).unwrap();
    channel.wait = Duration::ZERO;
    channel
}

fn codes(frames: &[AckFrame]) -> Vec<&str> {
    assert!(frames.iter().all(|f| f.source == ReceiptSource::Handset));
    frames.iter().map(|f| f.code.as_ref().unwrap().expose()).collect()
}

fn refusals<C: FnMut() -> f64>(channel: &FileAckChannel<C>) -> Vec<(&'static str, u64)> {
    channel.refusals().iter().map(|(k, n)| (*k, *n)).collect()
}

// ---------------------------------------------------------- whole probes

struct Rig {
    dir: tempfile::TempDir,
    inbox: PathBuf,
    config: NotifyConfig,
    conn: Connection,
    now: Cell<f64>,
    /// The code last sent.
    sent: RefCell<String>,
}

fn rig() -> Rig {
    let dir = private_dir();
    let (topic, ack, inbox) = (dir.path().join("topic"), dir.path().join("ack-topic"), dir.path().join("inbox"));
    file(&topic, "fixture-publish-topic-0001");
    file(&ack, "fixture-ack-topic-0002");
    fs::DirBuilder::new().mode(0o700).create(&inbox).unwrap();
    let mut config = NotifyConfig::with_topic_file(topic);
    config.ack_topic_file = Some(ack);
    let conn = Connection::open(dir.path().join("ack.sqlite")).unwrap();
    Rig { dir, inbox, config, conn, now: Cell::new(1000.0), sent: RefCell::default() }
}

impl Rig {
    /// A probe of at most three polls, ten seconds each. `phone` acts before each poll, given its
    /// number, the code that was sent and the inbox.
    fn run(&mut self, ttl: u32, phone: impl Fn(u32, &str, &Path)) -> (ProbeOutcome, Vec<(&'static str, u64)>) {
        let (now, sent, inbox) = (&self.now, &self.sent, &self.inbox);
        let transport = |m: &OutgoingMessage| {
            *sent.borrow_mut() = std::str::from_utf8(&m.body).unwrap().lines().last().unwrap().to_owned();
            PublishOutcome::Accepted { message_id: None }
        };
        let polls = Cell::new(0);
        let mut channel = FileAckChannel::new(inbox, MIN_POLL_WAIT, || {
            // The first reading is the opening.
            if polls.get() > 0 {
                now.set(now.get() + 10.0);
                phone(polls.get(), &sent.borrow(), inbox);
            }
            polls.set(polls.get() + 1);
            now.get()
        })
        .unwrap();
        channel.wait = Duration::ZERO;
        let request = ProbeRequest { event_id: new_probe_event_id(), ttl_seconds: ttl, max_polls: 3 };
        let clock = &mut || now.get();
        let outcome =
            run_handset_probe(&self.config, &mut self.conn, &request, &transport, &mut channel, clock).unwrap();
        (outcome, refusals(&channel))
    }
}

fn unverified(outcome: ProbeOutcome) -> PollCounts {
    assert!(!outcome.handset_verified());
    match outcome {
        ProbeOutcome::TimedOut { seen, .. } => seen,
        other => panic!("{other:?}"),
    }
}

#[test]
fn a_receipt_in_the_inbox_verifies_the_probe_and_stays_there() {
    let mut rig = rig();
    let (outcome, refused) = rig.run(60, |poll, code, inbox| {
        if poll == 2 {
            file(&inbox.join("a.json"), receipt(code, 1020.0));
        }
    });
    match outcome {
        ProbeOutcome::Verified { received_at, latency_seconds, .. } => {
            assert_eq!((received_at, latency_seconds), (1020.0, 20))
        }
        other => panic!("{other:?}"),
    }
    assert!(refused.is_empty());
    let kept = receipt(&rig.sent.borrow(), 1020.0).into_bytes();
    assert_eq!(contents(&rig.inbox), [("a.json".into(), Some(kept))]);
}

#[test]
fn a_wrong_code_is_refused_once_and_hides_nothing() {
    let mut rig = rig();
    let (outcome, refused) = rig.run(60, |poll, _, inbox| {
        if poll == 1 {
            file(&inbox.join("a.json"), receipt(CODE, 1010.0));
        }
    });
    let seen = unverified(outcome);
    assert_eq!((seen.polls, seen.refused.into_iter().collect::<Vec<_>>()), (3, vec![("wrong_code", 1)]));
    assert!(refused.is_empty());
    // Its replacement under the same name is another answer.
    let (outcome, _) = rig.run(60, |poll, code, inbox| {
        file(&inbox.join("a.json"), receipt(if poll == 1 { OTHER } else { code }, 1030.0 + f64::from(poll) * 10.0));
    });
    assert!(outcome.handset_verified());
}

#[test]
fn an_expired_code_is_refused_whatever_time_its_receipt_gives() {
    let mut rig = rig();
    // The code lives until 1030, when the third poll ends.
    let (outcome, _) = rig.run(30, |poll, code, inbox| {
        if poll == 3 {
            file(&inbox.join("a.json"), receipt(code, 1005.0));
        }
    });
    assert_eq!(unverified(outcome).refused.into_iter().collect::<Vec<_>>(), [("expired", 1)]);
}

#[test]
fn a_receipt_answers_one_probe_only() {
    let mut rig = rig();
    let answer = |poll: u32, code: &str, inbox: &Path| {
        if poll == 1 {
            file(&inbox.join("a.json"), receipt(code, 1010.0));
        }
    };
    assert!(rig.run(60, answer).0.handset_verified());
    let old = rig.sent.borrow().clone();
    // Left behind, it is too old for the next probe. With a new time on it, the ledger knows it.
    rig.now.set(1100.0);
    let (outcome, refused) = rig.run(60, |_, _, _| {});
    assert!(unverified(outcome).refused.is_empty());
    assert_eq!(refused, [(STALE, 1)]);
    let (outcome, refused) = rig.run(60, |poll, _, inbox| {
        if poll == 1 {
            file(&inbox.join("b.json"), receipt(&old, 1140.0));
        }
    });
    assert_eq!(unverified(outcome).refused.into_iter().collect::<Vec<_>>(), [("wrong_event", 1)]);
    assert_eq!(refused, [(STALE, 1)]);
    // Two files with the one code in one poll: the first is the answer.
    let (outcome, _) = rig.run(60, |poll, code, inbox| {
        if poll == 1 {
            file(&inbox.join("c.json"), receipt(code, 1170.0));
            file(&inbox.join("d.json"), receipt(code, 1170.0));
        }
    });
    assert!(outcome.handset_verified());
    let counts = crate::handset_ack::counts(&rig.conn).unwrap();
    assert_eq!((counts.issued, counts.acknowledged), (4, 2));
}

#[test]
fn an_inbox_that_is_not_there_fails_the_polls_and_verifies_nothing() {
    let mut rig = rig();
    fs::remove_dir(&rig.inbox).unwrap();
    let seen = unverified(rig.run(60, |_, _, _| {}).0);
    assert_eq!((seen.polls, seen.failed_polls, seen.poll_error), (0, 3, Some("handset_ack_inbox_missing")));
    assert!(!rig.inbox.exists(), "not created");
    assert!(rig.dir.path().join("ack.sqlite").exists());
}

// ------------------------------------------------------------------ clock

#[test]
fn a_receipt_out_of_its_time_is_refused() {
    for (received_at, now, expected) in [
        (994.0, 1010.0, Some(STALE)),
        (0.0, 1010.0, Some(STALE)),
        (995.0, 1010.0, None),
        (1010.0, 1010.0, None),
        (1015.0, 1010.0, None),
        (1016.0, 1010.0, Some(FUTURE)),
        (4e18, 1010.0, Some(FUTURE)),
        // The clock went back behind the opening.
        (1000.0, 900.0, Some(FUTURE)),
    ] {
        let dir = private_dir();
        file(&dir.path().join("a.json"), receipt(CODE, received_at));
        let mut channel = channel(dir.path());
        let frames = channel.look(now, 32).unwrap();
        assert_eq!(codes(&frames), if expected.is_none() { vec![CODE] } else { vec![] }, "{received_at} {now}");
        assert_eq!(
            refusals(&channel),
            expected.map(|why| (why, 1)).into_iter().collect::<Vec<_>>(),
            "{received_at} {now}"
        );
    }
}

/// A time that was wrong does not come right by waiting; one that is written anew does.
#[test]
fn a_receipt_from_the_future_stays_refused_until_it_is_written_again() {
    let dir = private_dir();
    let path = dir.path().join("a.json");
    file(&path, receipt(CODE, 1060.0));
    let mut channel = channel(dir.path());
    for now in [1000.0, 1060.0, 1100.0] {
        assert!(channel.look(now, 32).unwrap().is_empty());
        assert_eq!(refusals(&channel), [(FUTURE, 1)]);
    }
    spud_store::fs::write_private_file_atomic(&path, receipt(CODE, 1060.0).as_bytes()).unwrap();
    assert_eq!(codes(&channel.look(1100.0, 32).unwrap()), [CODE]);
}

#[test]
fn a_clock_that_gives_no_time_fails_the_poll_and_loses_nothing() {
    let dir = private_dir();
    file(&dir.path().join("a.json"), receipt(CODE, 1000.0));
    let mut channel = channel(dir.path());
    for now in [f64::NAN, f64::INFINITY, f64::NEG_INFINITY, -1.0] {
        assert_eq!(channel.look(now, 32).unwrap_err().code, "handset_ack_clock_invalid");
    }
    assert_eq!(codes(&channel.look(1000.0, 32).unwrap()), [CODE]);
}

// ---------------------------------------------------------------- custody

/// `spoil` makes `bad.json` beside a good receipt, given its path and a good file elsewhere.
fn refused_file(spoil: impl Fn(&Path, &Path), code: &'static str) {
    let (dir, elsewhere) = (private_dir(), private_dir());
    let outside = elsewhere.path().join("receipt");
    file(&outside, receipt(OTHER, 1000.0));
    spoil(&dir.path().join("bad.json"), &outside);
    file(&dir.path().join("good.json"), receipt(CODE, 1000.0));
    let before = contents(dir.path());
    let mut channel = channel(dir.path());
    assert_eq!(codes(&channel.look(1000.0, 32).unwrap()), [CODE], "{code}");
    assert_eq!(refusals(&channel), [(code, 1)]);
    // Looked at once, and left alone.
    assert!(channel.look(1000.0, 32).unwrap().is_empty());
    assert_eq!(refusals(&channel), [(code, 1)]);
    assert_eq!(contents(dir.path()), before);
    assert_eq!(fs::read(&outside).unwrap(), receipt(OTHER, 1000.0).into_bytes());
}

#[test]
fn a_symbolic_link_is_not_followed() {
    refused_file(|bad, outside| symlink(outside, bad).unwrap(), "symbolic_path_refused");
    refused_file(|bad, _| symlink("nothing", bad).unwrap(), "symbolic_path_refused");
    // Not even to a good receipt in the inbox.
    refused_file(|bad, _| symlink("good.json", bad).unwrap(), "symbolic_path_refused");
}

#[test]
fn a_file_others_can_reach_is_refused() {
    for bits in [0o640, 0o644, 0o660, 0o604, 0o602, 0o666, 0o700, 0o400, 0o4600] {
        let loose = |bad: &Path, _: &Path| {
            file(bad, receipt(OTHER, 1000.0));
            mode(bad, bits);
        };
        refused_file(loose, "file_permissions");
    }
    refused_file(|bad, outside| fs::hard_link(outside, bad).unwrap(), "file_hard_linked");
}

#[test]
fn what_is_not_a_file_is_refused() {
    refused_file(|bad, _| fs::create_dir(bad).unwrap(), "not_regular_file");
    refused_file(|bad, _| drop(std::os::unix::net::UnixListener::bind(bad).unwrap()), "not_regular_file");
}

#[test]
fn the_inbox_must_be_this_users_alone() {
    let dir = private_dir();
    let inbox = dir.path().join("inbox");
    let failure = |path: &Path| channel(path).look(1000.0, 32).unwrap_err().code;
    assert_eq!(failure(&inbox), "handset_ack_inbox_missing");
    assert_eq!(failure(&inbox.join("deeper")), "handset_ack_inbox_missing");
    file(&inbox, "");
    assert_eq!(failure(&inbox), "handset_ack_inbox_custody");
    fs::remove_file(&inbox).unwrap();
    fs::create_dir(&inbox).unwrap();
    file(&inbox.join("a.json"), receipt(CODE, 1000.0));
    // Nor less than 0700, nor any bit beside it.
    for bits in
        [0o755, 0o750, 0o710, 0o701, 0o770, 0o777, 0o1700, 0o2700, 0o4700, 0o7700, 0o500, 0o600, 0o300, 0o100, 0]
    {
        mode(&inbox, bits);
        assert_eq!(failure(&inbox), "handset_ack_inbox_custody", "{bits:o}");
    }
    mode(&inbox, 0o700);
    assert_eq!(codes(&channel(&inbox).look(1000.0, 32).unwrap()), [CODE]);
    // Nor may it, or a directory on the way, be a link.
    let link = dir.path().join("link");
    symlink(&inbox, &link).unwrap();
    assert_eq!(failure(&link), "handset_ack_inbox_custody");
    assert_eq!(failure(&dir.path().join("link/")), "handset_ack_inbox_custody");
    fs::remove_file(&link).unwrap();
    symlink(dir.path(), &link).unwrap();
    assert_eq!(failure(&link.join("inbox")), "handset_ack_inbox_custody");
}

/// A poll reads the inbox it opened, whatever takes its name meanwhile.
#[test]
fn another_directory_under_the_name_is_not_read_in_its_place() {
    let dir = private_dir();
    let (inbox, real, other) = (dir.path().join("inbox"), dir.path().join("real"), dir.path().join("other"));
    for (path, code) in [(&inbox, CODE), (&other, OTHER)] {
        fs::DirBuilder::new().mode(0o700).create(path).unwrap();
        file(&path.join("a.json"), receipt(code, 1000.0));
        file(&path.join("b.json"), receipt(code, 1.0));
    }
    let mut by_link = channel(&inbox);
    let mut by_name = channel(&inbox);
    let (first, second) = (by_link.pin().unwrap(), by_name.pin().unwrap());
    fs::rename(&inbox, &real).unwrap();

    symlink(&other, &inbox).unwrap();
    assert_eq!(codes(&by_link.take(&first, 1000.0, 32).unwrap()), [CODE]);
    assert_eq!(by_link.look(1000.0, 32).unwrap_err().code, "handset_ack_inbox_custody");
    fs::remove_file(&inbox).unwrap();

    fs::rename(&other, &inbox).unwrap();
    assert_eq!(codes(&by_name.take(&second, 1000.0, 32).unwrap()), [CODE]);
    assert_eq!(codes(&by_name.look(1000.0, 32).unwrap()), [OTHER]);
    assert_eq!(refusals(&by_name), [(STALE, 2)]);
}

#[test]
fn an_inbox_opened_to_others_during_a_poll_fails_it() {
    let dir = private_dir();
    file(&dir.path().join("a.json"), receipt(CODE, 1000.0));
    let mut channel = channel(dir.path());
    let inbox = channel.pin().unwrap();
    mode(dir.path(), 0o750);
    assert_eq!(channel.take(&inbox, 1000.0, 32).unwrap_err().code, "handset_ack_inbox_custody");
    mode(dir.path(), 0o700);
    assert_eq!(codes(&channel.look(1000.0, 32).unwrap()), [CODE], "nothing was lost");
}

/// What a file is remembered by is taken from the file that was read, so that a replacement in the
/// middle of a poll is neither read unseen nor hidden from the next.
#[test]
fn a_file_replaced_after_it_was_opened_is_read_and_remembered_as_it_was() {
    // How it is replaced, the codes the next poll then gives, and what it refuses.
    type Case = (fn(&Path, &Path), &'static [&'static str], &'static [(&'static str, u64)]);
    let cases: [Case; 3] = [
        (|path, new| fs::rename(new, path).unwrap(), &[OTHER], &[]),
        (
            |path, new| {
                fs::remove_file(path).unwrap();
                symlink(new, path).unwrap();
            },
            &[],
            &[("symbolic_path_refused", 1)],
        ),
        (
            |path, new| {
                fs::remove_file(path).unwrap();
                fs::hard_link(new, path).unwrap();
            },
            &[],
            &[("file_hard_linked", 1)],
        ),
    ];
    for (replace, frames, refused) in cases {
        let dir = private_dir();
        let (path, new) = (dir.path().join("a.json"), dir.path().join("new"));
        file(&path, receipt(CODE, 1000.0));
        file(&new, receipt(OTHER, 1000.0));
        let inode = inode_of(&symlink_metadata(&path).unwrap());
        let mut channel = channel(dir.path());
        let found = find(&channel.pin().unwrap(), OsStr::new("a.json")).unwrap();
        replace(&path, &new);
        assert!(found.state.inode == inode, "of the file that was opened");
        assert_eq!(codes(&[channel.read(found.file.unwrap(), 1000.0).unwrap()]), [CODE]);
        channel.judged.insert(found.state);
        assert_eq!(codes(&channel.look(1000.0, 32).unwrap()), frames);
        assert_eq!(refusals(&channel), refused);
    }
}

// ---------------------------------------------------------------- content

#[test]
fn an_oversized_file_is_refused() {
    let padded = |bytes: u64| format!("{:<1$}", receipt(CODE, 1000.0), bytes as usize);
    let dir = private_dir();
    file(&dir.path().join("a.json"), padded(MAX_RECEIPT_BYTES));
    assert_eq!(codes(&channel(dir.path()).look(1000.0, 32).unwrap()), [CODE]);
    refused_file(|bad, _| file(bad, padded(MAX_RECEIPT_BYTES + 1)), "file_too_large");
    refused_file(|bad, _| file(bad, vec![b'a'; 1 << 20]), "file_too_large");
}

#[test]
fn only_the_one_form_is_a_receipt() {
    let good = receipt(OTHER, 1000.0);
    let long = "a".repeat(65);
    let swap = |from: &str, to: &str| {
        assert!(good.contains(from), "{from}");
        good.replace(from, to)
    };
    let mut bad: Vec<Vec<u8>> = ["", "{}", "null", "[]", "not json", OTHER].map(|s| s.as_bytes().to_vec()).into();
    bad.push(good.as_bytes()[..good.len() - 1].to_vec());
    bad.push([b"\xff".as_slice(), good.as_bytes()].concat());
    bad.push(format!("[{good}]").into());
    bad.push(format!("{good}{good}").into());
    for (from, to) in [
        // Another version, a member too many, too few or twice.
        (".v1", ".v2"),
        ("}", r#","source":"handset"}"#),
        ("}", r#","verified":true}"#),
        (r#","received_at":1000"#, ""),
        (r#"{"schema""#, r#"{"code":"fixture-code-0002","schema""#),
        // A time that is none.
        (":1000", ":1000.5"),
        (":1000", ":-1000"),
        (":1000", ":1e3"),
        (":1000", ":\"1000\""),
        (":1000", ":null"),
        (":1000", ":18446744073709551616"),
        // A code that is none.
        (OTHER, "short77"),
        (OTHER, "has a space in it"),
        (OTHER, " fixture-code-0002"),
        (OTHER, "fixture-code-0002\\u0000"),
        (OTHER, &long),
        ("\"fixture-code-0002\"", "null"),
        ("\"fixture-code-0002\"", "[\"fixture-code-0002\"]"),
    ] {
        bad.push(swap(from, to).into());
    }
    for text in bad {
        refused_file(|path, _| file(path, &text), FORMAT);
    }
}

// ----------------------------------------------------------------- bounds

#[test]
fn more_than_one_poll_takes_is_left_for_the_next() {
    let dir = private_dir();
    for n in 0..MAX_PROBE_POLL_FRAMES + 3 {
        file(&dir.path().join(format!("{n:03}.json")), receipt(&format!("fixture-code-{n:04}"), 1000.0));
    }
    let mut channel = channel(dir.path());
    let topic = Topic::new("fixture-ack-topic-0002").unwrap();
    let polls: Vec<_> = (0..3).map(|_| channel.poll(&topic, MAX_PROBE_POLL_FRAMES).unwrap()).collect();
    assert_eq!(polls.iter().map(Vec::len).collect::<Vec<_>>(), [MAX_PROBE_POLL_FRAMES, 3, 0]);
    assert_eq!(codes(&polls[1]), ["fixture-code-0032", "fixture-code-0033", "fixture-code-0034"]);
}

#[test]
fn refused_files_do_not_hold_up_an_answer() {
    let dir = private_dir();
    for n in 0..MAX_INBOX_FILES - 1 {
        file(&dir.path().join(format!("{n:03}.json")), receipt(OTHER, 1.0));
    }
    file(&dir.path().join("z.json"), receipt(CODE, 1000.0));
    let mut channel = channel(dir.path());
    assert_eq!(codes(&channel.look(1000.0, 1).unwrap()), [CODE]);
    assert_eq!(refusals(&channel), [(STALE, MAX_INBOX_FILES as u64 - 1)]);
    // One more, of any name, is too many.
    file(&dir.path().join("note.txt"), "");
    assert_eq!(channel.look(1000.0, 32).unwrap_err().code, "handset_ack_inbox_crowded");
}

#[test]
fn other_names_are_passed_over() {
    let dir = private_dir();
    for name in [".a.json", ".a.json.tmp-1-2", "a.json.part", "a.txt", "json", ".json", "a.JSON"] {
        file(&dir.path().join(name), receipt(OTHER, 1000.0));
    }
    let mut channel = channel(dir.path());
    assert!(channel.look(1000.0, 32).unwrap().is_empty() && channel.refusals().is_empty());
    // What a writer of whole files leaves there.
    spud_store::fs::write_private_file_atomic(&dir.path().join("b.json"), receipt(CODE, 1000.0).as_bytes()).unwrap();
    assert_eq!(codes(&channel.look(1000.0, 32).unwrap()), [CODE]);
}

#[test]
fn a_file_that_was_not_whole_yet_is_read_again() {
    let dir = private_dir();
    let path = dir.path().join("a.json");
    let whole = receipt(CODE, 1000.0);
    file(&path, &whole[..20]);
    let mut channel = channel(dir.path());
    assert!(channel.look(1000.0, 32).unwrap().is_empty());
    file(&path, &whole);
    assert_eq!(codes(&channel.look(1000.0, 32).unwrap()), [CODE]);
    assert!(channel.look(1000.0, 32).unwrap().is_empty());
    assert_eq!(refusals(&channel), [(FORMAT, 1)]);
}

#[test]
fn a_channel_out_of_bounds_is_not_made() {
    let open = |path: &str, wait: Duration, now: f64| {
        FileAckChannel::new(Path::new(path), wait, || now).err().map(|e| e.code())
    };
    let second = Duration::from_secs(1);
    assert_eq!(open("/inbox", second, 1000.0), None);
    for path in ["", "inbox", "./inbox", "/var/../inbox"] {
        assert_eq!(open(path, second, 1000.0), Some("handset_ack_inbox_path"), "{path}");
    }
    assert_eq!(open(&"/x".repeat(2049), second, 1000.0), Some("handset_ack_inbox_path"));
    for wait in [Duration::ZERO, Duration::from_millis(999), Duration::from_secs(61)] {
        assert_eq!(open("/inbox", wait, 1000.0), Some("handset_probe_policy"), "{wait:?}");
    }
    for now in [f64::NAN, f64::INFINITY, -1.0] {
        assert_eq!(open("/inbox", second, now), Some("invalid_notification_time"));
    }
}
