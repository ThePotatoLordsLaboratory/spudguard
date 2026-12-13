//! Offline tests: a made-up provider and phone in this process; nothing is sent.

use super::*;
use crate::handset_ack::{self, ReceiptRefusal, verified_receipts};
use crate::outbox::NotificationHealth;
use std::cell::{Cell, RefCell};
use std::collections::VecDeque;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;

const PUBLISH_TOPIC: &str = "fixture-publish-topic-0001";
const ACK_TOPIC: &str = "fixture-ack-topic-0002";
const WRONG: &str = "fixture-code-0001";

const _: () = assert!(!NotificationHealth::PHONE_DELIVERY_VERIFIED);

fn write(path: &Path, text: &str, mode: u32) {
    std::fs::write(path, text).unwrap();
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
}

/// One manager with its two topics and its ledger.
struct Rig {
    dir: tempfile::TempDir,
    config: NotifyConfig,
    conn: Connection,
    /// The bodies the provider was given.
    sent: RefCell<Vec<String>>,
    now: Cell<f64>,
}

fn rig() -> Rig {
    let dir = tempfile::Builder::new().permissions(std::fs::Permissions::from_mode(0o700)).tempdir().unwrap();
    let (publish, ack) = (dir.path().join("topic"), dir.path().join("ack-topic"));
    write(&publish, PUBLISH_TOPIC, 0o600);
    write(&ack, ACK_TOPIC, 0o600);
    let mut config = NotifyConfig::with_topic_file(publish);
    config.ack_topic_file = Some(ack);
    let conn = Connection::open(dir.path().join("ack.sqlite")).unwrap();
    Rig { dir, config, conn, sent: RefCell::default(), now: Cell::new(1000.0) }
}

/// What the phone's owner would copy out of the message.
fn code_in(body: &str) -> String {
    body.lines().last().unwrap().to_owned()
}

fn handset(text: &str) -> AckFrame {
    AckFrame::new(ReceiptSource::Handset, text.as_bytes())
}

/// What one poll finds, given the code that was sent.
type Poll = Box<dyn FnOnce(&str) -> Result<Vec<AckFrame>, AckChannelError>>;

fn finds(frames: impl FnOnce(&str) -> Vec<AckFrame> + 'static) -> Poll {
    Box::new(move |code| Ok(frames(code)))
}

impl Rig {
    fn request(&self, max_polls: u32) -> ProbeRequest {
        ProbeRequest { event_id: new_probe_event_id(), ttl_seconds: 60, max_polls }
    }

    /// Each poll takes ten seconds; polls after the last one given find nothing.
    fn run(&mut self, request: &ProbeRequest, answer: PublishOutcome, polls: Vec<Poll>) -> Result<ProbeOutcome> {
        let (sent, now) = (&self.sent, &self.now);
        let transport = |m: &OutgoingMessage| {
            sent.borrow_mut().push(String::from_utf8(m.body.clone()).unwrap());
            answer.clone()
        };
        let mut polls = VecDeque::from(polls);
        let mut channel = |topic: &Topic, max: usize| {
            assert_eq!((topic.expose(), max), (ACK_TOPIC, MAX_PROBE_POLL_FRAMES));
            now.set(now.get() + 10.0);
            let code = code_in(sent.borrow().last().unwrap());
            polls.pop_front().map_or(Ok(Vec::new()), |poll| poll(&code))
        };
        run_handset_probe(&self.config, &mut self.conn, request, &transport, &mut channel, &mut || now.get())
    }

    fn accepted(&mut self, polls: Vec<Poll>) -> ProbeOutcome {
        let request = self.request(3);
        self.run(&request, accept(), polls).unwrap()
    }

    /// Nothing was sent and no ledger was made.
    fn untouched(&self) -> bool {
        let tables: i64 = self.conn.query_row("SELECT count(*) FROM sqlite_schema", [], |r| r.get(0)).unwrap();
        self.sent.borrow().is_empty() && tables == 0
    }
}

fn accept() -> PublishOutcome {
    PublishOutcome::Accepted { message_id: Some("provider-message-id".into()) }
}

/// What came of a probe that was not verified.
fn unverified(outcome: ProbeOutcome) -> PollCounts {
    assert_eq!(outcome.code(), "provider_accepted_handset_unverified");
    assert!(outcome.provider_accepted() && !outcome.handset_verified());
    match outcome {
        ProbeOutcome::TimedOut { seen, authority: Authority::None, .. } => seen,
        other => panic!("{other:?}"),
    }
}

fn refused(seen: &PollCounts) -> Vec<(&'static str, u64)> {
    seen.refused.iter().map(|(k, n)| (*k, *n)).collect()
}

// -------------------------------------------------------------- the answer

#[test]
fn the_phone_sending_the_code_back_verifies_the_probe() {
    let mut rig = rig();
    let request = rig.request(3);
    let late = finds(|code| vec![handset(&format!(" {code}\n"))]);
    let outcome = rig.run(&request, accept(), vec![finds(|_| Vec::new()), late]).unwrap();
    assert_eq!(
        outcome,
        ProbeOutcome::Verified {
            event_id: request.event_id,
            issued_at: 1000.0,
            received_at: 1020.0,
            latency_seconds: 20,
            authority: Authority::None,
        }
    );
    assert_eq!(outcome.code(), "handset_verified");
    assert!(outcome.provider_accepted() && outcome.handset_verified());
    assert_eq!(rig.sent.borrow().len(), 1, "one request");
    let counts = handset_ack::counts(&rig.conn).unwrap();
    assert_eq!((counts.issued, counts.acknowledged, counts.authority), (1, 1, Authority::None));
    assert_eq!(verified_receipts(&rig.conn).unwrap().len(), 1);
}

#[test]
fn a_code_is_found_among_other_frames() {
    let mut rig = rig();
    let poll = finds(|code| vec![handset("hello"), handset(WRONG), handset(code), handset(code)]);
    assert!(rig.accepted(vec![poll]).handset_verified());
    let counts = handset_ack::counts(&rig.conn).unwrap();
    assert_eq!((counts.acknowledged, counts.refused["wrong_code"], counts.refused["replayed"]), (1, 1, 0));
}

#[test]
fn the_provider_accepting_it_verifies_nothing() {
    let mut rig = rig();
    let seen = unverified(rig.accepted(Vec::new()));
    assert_eq!(seen, PollCounts { polls: 3, ..PollCounts::default() });
    let counts = handset_ack::counts(&rig.conn).unwrap();
    assert_eq!((counts.issued, counts.acknowledged), (1, 0));
    assert!(verified_receipts(&rig.conn).unwrap().is_empty());
}

#[test]
fn a_frame_from_the_provider_is_not_an_answer() {
    let mut rig = rig();
    let poll = finds(|code| vec![AckFrame::new(ReceiptSource::Provider, code.as_bytes())]);
    let seen = unverified(rig.accepted(vec![poll]));
    assert_eq!(refused(&seen), [("provider_sourced", 1)]);
    assert!(verified_receipts(&rig.conn).unwrap().is_empty());
}

#[test]
fn a_provider_that_refuses_is_not_polled_for() {
    let failed = PublishOutcome::Failed { code: "notification_http_status" };
    let limited = PublishOutcome::RateLimited { retry_after_secs: 60 };
    for (answer, code) in [(failed, "notification_http_status"), (limited, "notification_rate_limited")] {
        let mut rig = rig();
        let request = rig.request(3);
        let poll = finds(|_| panic!("polled"));
        let outcome = rig.run(&request, answer, vec![poll]).unwrap();
        assert_eq!(outcome, ProbeOutcome::ProviderRejected { event_id: request.event_id, code });
        assert_eq!(outcome.code(), "provider_rejected");
        assert!(!outcome.provider_accepted() && !outcome.handset_verified());
        assert!(verified_receipts(&rig.conn).unwrap().is_empty());
    }
}

// ---------------------------------------------------------------- refusals

#[test]
fn a_wrong_code_is_refused() {
    let mut rig = rig();
    let guess = || {
        finds(|code| {
            let other = if code.ends_with('0') { '1' } else { '0' };
            vec![handset(WRONG), handset(&code[..31]), handset(&format!("{}{other}", &code[..31]))]
        })
    };
    let seen = unverified(rig.accepted(vec![guess(), guess()]));
    assert_eq!(refused(&seen), [("wrong_code", 6)]);
}

#[test]
fn a_code_counts_once() {
    let mut rig = rig();
    // Another poller is first with the same answer.
    let request = rig.request(3);
    let (path, event_id) = (rig.dir.path().join("ack.sqlite"), request.event_id.clone());
    let poll = finds(move |code| {
        let receipt = HandsetReceipt {
            source: ReceiptSource::Handset,
            event_id: event_id.as_str().to_owned(),
            code: AckCode::new(code).unwrap(),
            received_at: 1010.0,
        };
        let verdict = record_handset_receipt(&mut Connection::open(path).unwrap(), &receipt, 1010.0).unwrap();
        assert!(matches!(verdict, ReceiptVerdict::Acknowledged { .. }));
        vec![handset(code)]
    });
    let seen = unverified(rig.run(&request, accept(), vec![poll]).unwrap());
    assert_eq!(refused(&seen), [(ReceiptRefusal::Replayed.code(), 1)]);
    // The same probe again.
    let error = rig.run(&request, accept(), Vec::new()).unwrap_err();
    assert_eq!(error.code(), "handset_ack_already_acknowledged");
    assert_eq!(rig.sent.borrow().len(), 1, "not sent again");
}

#[test]
fn the_code_of_an_earlier_probe_does_not_answer_a_later_one() {
    let mut rig = rig();
    assert!(rig.accepted(vec![finds(|code| vec![handset(code)])]).handset_verified());
    let old = code_in(&rig.sent.borrow()[0]);
    let seen = unverified(rig.accepted(vec![finds(move |_| vec![handset(&old)])]));
    assert_eq!(refused(&seen), [("wrong_event", 1)]);
    assert_eq!(verified_receipts(&rig.conn).unwrap().len(), 1);
}

#[test]
fn an_expired_code_is_refused_and_ends_the_probe() {
    let mut rig = rig();
    // Polls end at 1010..=1050; the sixth at 1060, when the code has expired.
    let request = rig.request(100);
    let mut polls: Vec<Poll> = (0..5).map(|_| finds(|_| Vec::new())).collect();
    polls.push(finds(|code| vec![handset(code)]));
    polls.push(finds(|_| panic!("polled after the expiry")));
    let seen = unverified(rig.run(&request, accept(), polls).unwrap());
    assert_eq!((seen.polls, refused(&seen)), (6, vec![("expired", 1)]));
}

#[test]
fn a_clock_that_fails_verifies_nothing() {
    for wrong in [f64::NAN, f64::INFINITY, -1.0, 900.0] {
        let mut rig = rig();
        let request = rig.request(1);
        let (times, code) = (Cell::new(0), RefCell::new(String::new()));
        let transport = |m: &OutgoingMessage| {
            *code.borrow_mut() = code_in(std::str::from_utf8(&m.body).unwrap());
            accept()
        };
        let mut channel = |_: &Topic, _: usize| Ok(vec![handset(&code.borrow())]);
        let mut clock = || if times.replace(1) == 0 { 1000.0 } else { wrong };
        let outcome =
            run_handset_probe(&rig.config, &mut rig.conn, &request, &transport, &mut channel, &mut clock).unwrap();
        assert_eq!(refused(&unverified(outcome)), [("invalid_clock", 1)], "{wrong}");
    }
    let mut rig = rig();
    rig.now.set(f64::NAN);
    let request = rig.request(1);
    assert_eq!(rig.run(&request, accept(), Vec::new()).unwrap_err().code(), "invalid_notification_time");
    assert!(rig.sent.borrow().is_empty());
}

// ------------------------------------------------------------------ bounds

#[test]
fn a_flooded_channel_is_bounded_and_hides_the_answer_rather_than_forging_one() {
    let mut rig = rig();
    let flood = finds(|code| {
        let mut frames = vec![handset(WRONG); MAX_PROBE_POLL_FRAMES];
        frames.push(handset(code));
        frames
    });
    let seen = unverified(rig.accepted(vec![flood]));
    assert_eq!((seen.unexamined, refused(&seen)), (1, vec![("wrong_code", MAX_PROBE_POLL_FRAMES as u64)]));
}

#[test]
fn a_frame_that_is_not_a_code_is_only_counted() {
    let mut rig = rig();
    let odd = finds(|code| {
        let long = format!("{code}{}", " ".repeat(MAX_PROBE_FRAME_BYTES));
        let mut frames: Vec<_> = ["", "short", "two words", &format!("my code is {code}"), &long].map(handset).into();
        frames.push(AckFrame::new(ReceiptSource::Handset, &[0xff; 32]));
        frames.push(AckFrame::new(ReceiptSource::Handset, &vec![b'a'; 1 << 20]));
        frames
    });
    let seen = unverified(rig.accepted(vec![odd]));
    assert_eq!((seen.malformed, refused(&seen)), (7, vec![]));
}

#[test]
fn a_poll_that_fails_is_counted_and_the_next_may_still_find_the_answer() {
    let down = || -> Poll { Box::new(|_| Err(AckChannelError { code: "ack_poll_failed" })) };
    let mut first = rig();
    let seen = unverified(first.accepted(vec![down(), down(), down()]));
    assert_eq!((seen.polls, seen.failed_polls, seen.poll_error), (0, 3, Some("ack_poll_failed")));
    let mut second = rig();
    assert!(second.accepted(vec![down(), finds(|code| vec![handset(code)])]).handset_verified());
}

#[test]
fn a_request_out_of_bounds_sends_nothing() {
    let mut rig = rig();
    let good = rig.request(1);
    for (request, code) in [
        (ProbeRequest { max_polls: 0, ..good.clone() }, "handset_probe_policy"),
        (ProbeRequest { max_polls: MAX_PROBE_POLLS + 1, ..good.clone() }, "handset_probe_policy"),
        (ProbeRequest { ttl_seconds: handset_ack::MIN_TTL_SECONDS - 1, ..good.clone() }, "handset_ack_policy"),
        (ProbeRequest { ttl_seconds: handset_ack::MAX_TTL_SECONDS + 1, ..good }, "handset_ack_policy"),
    ] {
        assert_eq!(rig.run(&request, accept(), Vec::new()).unwrap_err().code(), code);
        assert!(rig.untouched());
    }
}

// ----------------------------------------------------------- configuration

#[test]
fn without_an_acknowledgement_topic_nothing_happens() {
    let mut rig = rig();
    rig.config.ack_topic_file = None;
    let request = rig.request(3);
    let outcome = rig.run(&request, accept(), vec![finds(|_| panic!("polled"))]).unwrap();
    assert_eq!((&outcome, outcome.code()), (&ProbeOutcome::NotConfigured, "not_configured"));
    assert!(!outcome.provider_accepted() && !outcome.handset_verified());
    assert!(rig.untouched());
}

#[test]
fn the_two_topics_must_differ() {
    let rig_with = |text: &str| {
        let rig = rig();
        write(rig.config.ack_topic_file.as_ref().unwrap(), text, 0o600);
        rig
    };
    // Equal, equal but for white space, equal but for case, and the very same file.
    let upper = PUBLISH_TOPIC.to_ascii_uppercase();
    let mut rigs = vec![rig_with(PUBLISH_TOPIC), rig_with(&format!(" {PUBLISH_TOPIC}\n")), rig_with(&upper)];
    let mut one_file = rig();
    one_file.config.ack_topic_file = Some(one_file.config.topic_file.clone());
    rigs.push(one_file);
    for rig in &mut rigs {
        let request = rig.request(3);
        let error = rig.run(&request, accept(), vec![finds(|_| panic!("polled"))]).unwrap_err();
        assert_eq!(error.code(), "handset_probe_topic_not_independent");
        assert!(rig.untouched());
        assert!(!format!("{error} {error:?}").to_ascii_lowercase().contains(PUBLISH_TOPIC));
    }
}

#[test]
fn both_topic_files_are_held_to_the_same_rules() {
    let long = "x".repeat(163);
    for (text, mode, code) in [
        (ACK_TOPIC, 0o640, "notification_credential_permissions"),
        (ACK_TOPIC, 0o604, "notification_credential_permissions"),
        (ACK_TOPIC, 0o666, "notification_credential_permissions"),
        ("short", 0o600, "notification_credential_format"),
        ("fixture-ack-topic/0002", 0o600, "notification_credential_format"),
        (long.as_str(), 0o600, "notification_credential_format"),
    ] {
        for ack in [true, false] {
            let mut rig = rig();
            let file = if ack { rig.config.ack_topic_file.clone().unwrap() } else { rig.config.topic_file.clone() };
            write(&file, text, mode);
            let request = rig.request(3);
            let error = rig.run(&request, accept(), Vec::new()).unwrap_err();
            assert_eq!(error.code(), code, "{mode:o} {ack}");
            assert!(rig.untouched());
            assert!(!format!("{error} {error:?}").contains(text));
        }
    }
    let mut rig = rig();
    let real = rig.config.ack_topic_file.clone().unwrap();
    let link = rig.dir.path().join("link");
    std::os::unix::fs::symlink(&real, &link).unwrap();
    for (file, code) in [
        (link, "notification_credential_permissions"),
        (rig.dir.path().join("absent"), "notification_credential_missing"),
        ("relative".into(), "notify_config_path"),
    ] {
        rig.config.ack_topic_file = Some(file);
        let request = rig.request(3);
        assert_eq!(rig.run(&request, accept(), Vec::new()).unwrap_err().code(), code);
        assert!(rig.untouched());
    }
}

// ----------------------------------------------------------------- secrecy

#[test]
fn the_message_is_the_label_and_the_code() {
    let mut rig = rig();
    let request = rig.request(1);
    rig.run(&request, accept(), Vec::new()).unwrap();
    let body = rig.sent.borrow()[0].clone();
    let code = code_in(&body);
    assert_eq!(body, format!("{LABEL}{code}"));
    assert!(body.is_ascii() && body.starts_with("[TEST]") && body.len() < 4096);
    assert!(AckCode::new(&code).is_ok());
    // No link, address, topic or reference.
    for hidden in ["://", "http", ".", "@", PUBLISH_TOPIC, ACK_TOPIC, "evt-", &request.event_id.as_str()[4..20]] {
        // The label's own full stops are not an address.
        assert!(!body.replace(". ", " ").replace(".\n", "\n").contains(hidden), "{hidden}");
    }
    assert!(TITLE.is_ascii());
}

#[test]
fn neither_the_code_nor_a_topic_is_ever_shown() {
    let mut rig = rig();
    let polls = || -> Vec<Poll> {
        vec![
            finds(|code| vec![handset(WRONG), AckFrame::new(ReceiptSource::Provider, code.as_bytes())]),
            Box::new(|_| Err(AckChannelError { code: "ack_poll_failed" })),
        ]
    };
    let mut shown = String::new();
    let mut show = |text: String| shown.push_str(&text);
    show(format!("{:?}", rig.accepted(polls())));
    let mut answered = polls();
    answered.push(finds(|code| vec![handset(code)]));
    let request = rig.request(3);
    show(format!("{:?} {request:?}", rig.run(&request, accept(), answered).unwrap()));
    let again = rig.run(&request, accept(), Vec::new()).unwrap_err();
    show(format!("{again} {again:?}"));
    show(format!("{:?}", handset_ack::counts(&rig.conn).unwrap()));
    show(format!("{:?}", AckChannelError { code: "ack_poll_failed" }));

    let sent = rig.sent.borrow();
    assert_eq!(sent.len(), 2);
    for body in sent.iter() {
        let code = code_in(body);
        show(format!("{:?}", handset(&code)));
        let message = message(&AckCode::new(&code).unwrap());
        show(format!("{message:?}"));
        // Nor as the list of numbers `Vec<u8>` would print.
        assert!(!format!("{message:?}").contains(&format!("{:?}", code.as_bytes())[1..20]));
    }
    for body in sent.iter() {
        assert!(!shown.contains(&code_in(body)));
    }
    for secret in [WRONG, PUBLISH_TOPIC, ACK_TOPIC] {
        assert!(!shown.contains(secret), "{secret}");
    }
    // Nor in the database.
    let file = std::fs::read(rig.dir.path().join("ack.sqlite")).unwrap();
    for body in sent.iter() {
        let code = code_in(body);
        assert!(!file.windows(code.len()).any(|w| w == code.as_bytes()));
    }
}

#[test]
fn every_probe_has_an_event_of_its_own() {
    let (a, b) = (new_probe_event_id(), new_probe_event_id());
    assert_ne!(a, b);
    assert!(crate::message::is_event_reference(a.as_str()));
}
