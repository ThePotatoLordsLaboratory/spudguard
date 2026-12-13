//! Offline tests: temporary databases and codes that exist only here; nothing is sent.

use super::*;
use crate::backlog::{Backlog, DeliveryState, Reason, project};
use crate::outbox::{Admission, NOTIFY_PROVENANCE, PublishOutcome, admit, claim_batch, finish_batch};
use crate::schema;
use spud_proto::types::Severity;

fn db() -> Connection {
    let conn = Connection::open_in_memory().unwrap();
    schema::initialize(&conn).unwrap();
    conn
}

fn id(n: usize) -> EventId {
    EventId::parse(&format!("evt-{n:016x}{:048x}", 7)).unwrap()
}

fn queue(conn: &Connection, n: usize, created: f64) {
    let event_id = id(n);
    let item = Admission {
        event_id: &event_id,
        provenance: NOTIFY_PROVENANCE,
        severity: Severity::High,
        observed_at: created,
        test_event: false,
    };
    admit(conn, &item, created).unwrap();
}

/// Sends what is due; the provider accepts it two seconds later.
fn send(conn: &mut Connection, now: f64) {
    let claim = claim_batch(conn, now).unwrap().expect("something is due");
    let accepted = PublishOutcome::Accepted { message_id: Some("provider-message-id".into()) };
    finish_batch(conn, &claim, &accepted, now + 2.0).unwrap();
}

fn issue(conn: &mut Connection, n: usize, now: f64) -> IssuedChallenge {
    ChallengeLedger::default().issue_challenge(conn, &id(n), now).unwrap()
}

/// The event of `n` with the code of `c`.
fn receipt(n: usize, c: &IssuedChallenge, received_at: f64) -> HandsetReceipt {
    HandsetReceipt {
        source: ReceiptSource::Handset,
        event_id: id(n).as_str().to_owned(),
        code: c.code.clone(),
        received_at,
    }
}

fn guess(n: usize, received_at: f64) -> HandsetReceipt {
    HandsetReceipt {
        source: ReceiptSource::Handset,
        event_id: id(n).as_str().to_owned(),
        code: AckCode::new("fixture-code-0001").unwrap(),
        received_at,
    }
}

fn refused(why: ReceiptRefusal) -> ReceiptVerdict {
    ReceiptVerdict::Refused(why)
}

/// The refusals that were counted at all.
fn counted(conn: &Connection) -> Vec<(&'static str, u64)> {
    counts(conn).unwrap().refused.into_iter().filter(|(_, n)| *n > 0).collect()
}

fn projected(conn: &Connection, now: f64) -> Backlog {
    let verified = verified_receipts(conn).unwrap();
    project(conn, &verified.to_ack_evidence(), now).unwrap()
}

fn only(b: &Backlog) -> (DeliveryState, Reason) {
    assert_eq!(b.recent.len(), 1);
    (b.recent[0].state, b.recent[0].reason)
}

fn rows(conn: &Connection, state: &str) -> i64 {
    conn.query_row("SELECT count(*) FROM handset_ack_challenges WHERE state=?1", [state], |r| r.get(0)).unwrap()
}

// -------------------------------------------------------------- end to end

#[test]
fn an_alert_is_acknowledged_only_by_the_phone_with_the_code_it_was_sent() {
    let mut conn = db();
    queue(&conn, 1, 1000.0);
    assert_eq!(only(&projected(&conn, 1000.0)), (DeliveryState::Queued, Reason::Waiting));
    let c = issue(&mut conn, 1, 1000.0);
    assert_eq!(only(&projected(&conn, 1000.0)), (DeliveryState::Queued, Reason::Waiting));

    send(&mut conn, 1000.0);
    let accepted = (DeliveryState::ProviderAccepted, Reason::HttpAccepted);
    assert_eq!(only(&projected(&conn, 1005.0)), accepted);

    // Everything but the real thing.
    let other = issue(&mut conn, 2, 1003.0);
    for (bad, why) in [
        (guess(1, 1010.0), ReceiptRefusal::WrongCode),
        (receipt(1, &other, 1010.0), ReceiptRefusal::WrongEvent),
        (receipt(2, &c, 1010.0), ReceiptRefusal::WrongEvent),
        (receipt(3, &c, 1010.0), ReceiptRefusal::WrongEvent),
        (guess(3, 1010.0), ReceiptRefusal::UnknownEvent),
        (HandsetReceipt { source: ReceiptSource::Provider, ..receipt(1, &c, 1010.0) }, ReceiptRefusal::ProviderSourced),
        (receipt(1, &c, 999.0), ReceiptRefusal::InvalidClock),
        (receipt(1, &c, 1026.0), ReceiptRefusal::InvalidClock),
    ] {
        assert_eq!(record_handset_receipt(&mut conn, &bad, 1020.0).unwrap(), refused(why), "{bad:?}");
        let b = projected(&conn, 1020.0);
        assert_eq!(only(&b), accepted, "{bad:?}");
        assert_eq!((b.counts.handset_acknowledged, b.acknowledgements.accepted), (0, 0));
    }

    let verdict = record_handset_receipt(&mut conn, &receipt(1, &c, 1012.5), 1020.0).unwrap();
    assert_eq!(verdict, ReceiptVerdict::Acknowledged { latency_seconds: 12 });
    let b = projected(&conn, 1020.0);
    assert_eq!(only(&b), (DeliveryState::HandsetAcknowledged, Reason::HandsetReceipt));
    assert_eq!((b.counts.handset_acknowledged, b.counts.provider_accepted), (1, 0));
    assert_eq!((b.acknowledgements.accepted, b.acknowledgements.refused.len()), (1, 0));

    let seen = counts(&conn).unwrap();
    assert_eq!((seen.issued, seen.acknowledged, seen.authority), (2, 1, Authority::None));
    assert_eq!(
        seen.refused.into_iter().collect::<Vec<_>>(),
        [
            ("expired", 0),
            ("invalid_clock", 2),
            ("provider_sourced", 1),
            ("replayed", 0),
            ("unknown_event", 1),
            ("wrong_code", 1),
            ("wrong_event", 3),
        ]
    );
}

#[test]
fn a_verified_receipt_does_not_outweigh_the_outbox() {
    // A code answered although its notification was never sent.
    let mut conn = db();
    queue(&conn, 1, 1000.0);
    let c = issue(&mut conn, 1, 1000.0);
    record_handset_receipt(&mut conn, &receipt(1, &c, 1010.0), 1010.0).unwrap();
    let b = projected(&conn, 1020.0);
    assert_eq!(only(&b), (DeliveryState::Queued, Reason::Waiting));
    assert_eq!(b.acknowledgements.refused.get("record_not_acknowledgeable"), Some(&1));
}

#[test]
fn several_events_are_acknowledged_one_by_one() {
    let mut conn = db();
    for n in 1..=3 {
        queue(&conn, n, 1000.0);
    }
    let codes: Vec<_> = (1..=3).map(|n| issue(&mut conn, n, 1000.0)).collect();
    send(&mut conn, 1000.0);
    for (done, n) in [2usize, 3, 1].into_iter().enumerate() {
        record_handset_receipt(&mut conn, &receipt(n, &codes[n - 1], 1010.0), 1010.0).unwrap();
        let b = projected(&conn, 1020.0);
        assert_eq!((b.counts.handset_acknowledged, b.counts.provider_accepted), (done as u64 + 1, 2 - done as u64));
        assert!(b.acknowledgements.refused.is_empty());
    }
}

#[test]
fn an_acknowledgement_survives_a_restart_and_is_read_from_a_read_only_connection() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("queue.sqlite");
    let mut conn = Connection::open(&path).unwrap();
    schema::initialize(&conn).unwrap();
    queue(&conn, 1, 1000.0);
    let c = issue(&mut conn, 1, 1000.0);
    send(&mut conn, 1000.0);
    drop(conn);
    let mut conn = Connection::open(&path).unwrap();
    record_handset_receipt(&mut conn, &receipt(1, &c, 1010.0), 1010.0).unwrap();
    drop(conn);
    let mut conn = Connection::open_with_flags(&path, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY).unwrap();
    assert_eq!(projected(&conn, 1020.0).counts.handset_acknowledged, 1);
    assert_eq!(counts(&conn).unwrap().acknowledged, 1);
    assert!(record_handset_receipt(&mut conn, &receipt(1, &c, 1010.0), 1010.0).is_err());
}

#[test]
fn a_database_without_a_ledger_acknowledges_nothing() {
    let conn = db();
    assert!(verified_receipts(&conn).unwrap().is_empty());
    assert_eq!(counts(&conn).unwrap().refused.len(), ReceiptRefusal::ALL.len());
    assert_eq!(rows_of_schema(&conn), 0, "reading creates nothing");
}

fn rows_of_schema(conn: &Connection) -> i64 {
    conn.query_row("SELECT count(*) FROM sqlite_schema WHERE name LIKE 'handset_ack%'", [], |r| r.get(0)).unwrap()
}

// -------------------------------------------------------------- single use

#[test]
fn a_code_counts_once() {
    let mut conn = db();
    let c = issue(&mut conn, 1, 1000.0);
    assert!(matches!(
        record_handset_receipt(&mut conn, &receipt(1, &c, 1010.0), 1010.0).unwrap(),
        ReceiptVerdict::Acknowledged { .. }
    ));
    // Again at once, later, and after it would have expired.
    for now in [1010.0, 1011.0, 9000.0] {
        let again = record_handset_receipt(&mut conn, &receipt(1, &c, now), now).unwrap();
        assert_eq!(again, refused(ReceiptRefusal::Replayed), "{now}");
    }
    assert_eq!(verified_receipts(&conn).unwrap().len(), 1);
    let error = ChallengeLedger::default().issue_challenge(&mut conn, &id(1), 1020.0).unwrap_err();
    assert_eq!(error.code(), "handset_ack_already_acknowledged");
}

#[test]
fn every_attempt_may_carry_a_code_and_the_first_answer_settles_the_event() {
    let mut conn = db();
    let codes: Vec<_> = [1000.0, 1060.0, 1180.0].map(|now| issue(&mut conn, 1, now)).into();
    let error = ChallengeLedger::default().issue_challenge(&mut conn, &id(1), 1181.0).unwrap_err();
    assert_eq!(error.code(), "handset_ack_event_budget");
    let first = record_handset_receipt(&mut conn, &receipt(1, &codes[0], 1200.0), 1200.0).unwrap();
    assert_eq!(first, ReceiptVerdict::Acknowledged { latency_seconds: 200 });
    for c in &codes {
        let late = record_handset_receipt(&mut conn, &receipt(1, c, 1201.0), 1201.0).unwrap();
        assert_eq!(late, refused(ReceiptRefusal::Replayed));
    }
    assert_eq!((rows(&conn, "active"), rows(&conn, "consumed"), rows(&conn, "retired")), (0, 1, 2));
}

#[test]
fn two_pollers_with_the_same_receipt_acknowledge_once() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("ledger.sqlite");
    let mut conn = Connection::open(&path).unwrap();
    let c = issue(&mut conn, 1, 1000.0);
    let barrier = std::sync::Barrier::new(4);
    let verdicts: Vec<_> = std::thread::scope(|s| {
        let pollers: Vec<_> = (0..4)
            .map(|_| {
                s.spawn(|| {
                    let mut conn = Connection::open(&path).unwrap();
                    conn.busy_timeout(std::time::Duration::from_secs(20)).unwrap();
                    barrier.wait();
                    record_handset_receipt(&mut conn, &receipt(1, &c, 1010.0), 1010.0).unwrap()
                })
            })
            .collect();
        pollers.into_iter().map(|p| p.join().unwrap()).collect()
    });
    assert_eq!(verdicts.iter().filter(|v| matches!(v, ReceiptVerdict::Acknowledged { .. })).count(), 1);
    assert_eq!(verdicts.iter().filter(|v| **v == refused(ReceiptRefusal::Replayed)).count(), 3);
    assert_eq!((counts(&conn).unwrap().acknowledged, counted(&conn)), (1, vec![("replayed", 3)]));
}

// ---------------------------------------------------------------- refusals

#[test]
fn a_code_swapped_between_events_is_refused_and_not_used_up() {
    let mut conn = db();
    let (a, b) = (issue(&mut conn, 1, 1000.0), issue(&mut conn, 2, 1000.0));
    for swapped in [receipt(1, &b, 1010.0), receipt(2, &a, 1010.0)] {
        let verdict = record_handset_receipt(&mut conn, &swapped, 1010.0).unwrap();
        assert_eq!(verdict, refused(ReceiptRefusal::WrongEvent));
    }
    assert!(verified_receipts(&conn).unwrap().is_empty());
    for (n, c) in [(1, &a), (2, &b)] {
        let verdict = record_handset_receipt(&mut conn, &receipt(n, c, 1011.0), 1011.0).unwrap();
        assert_eq!(verdict, ReceiptVerdict::Acknowledged { latency_seconds: 11 });
    }
}

#[test]
fn the_provider_cannot_speak_for_the_phone() {
    let mut conn = db();
    let c = issue(&mut conn, 1, 1000.0);
    let provider = |r| HandsetReceipt { source: ReceiptSource::Provider, ..r };
    for bad in [provider(receipt(1, &c, 1010.0)), provider(guess(1, 1010.0)), provider(guess(9, f64::NAN))] {
        let verdict = record_handset_receipt(&mut conn, &bad, 1010.0).unwrap();
        assert_eq!(verdict, refused(ReceiptRefusal::ProviderSourced));
    }
    assert_eq!((rows(&conn, "active"), counted(&conn)), (1, vec![("provider_sourced", 3)]));
}

#[test]
fn a_code_is_good_until_its_expiry_and_not_after() {
    let ledger = ChallengeLedger::new(60, 8).unwrap();
    for (received_at, now, ok) in [
        (1000.0, 1000.0, true),
        (1059.9, 1059.9, true),
        (1060.0, 1060.0, false),
        // In time by its own account, judged too late; and the other way round.
        (1010.0, 1060.0, false),
        (1060.0, 1059.0, false),
        (9000.0, 9000.0, false),
    ] {
        let mut conn = db();
        let c = ledger.issue_challenge(&mut conn, &id(1), 1000.0).unwrap();
        assert_eq!(c.expires_at, 1060.0);
        let verdict = record_handset_receipt(&mut conn, &receipt(1, &c, received_at), now).unwrap();
        match ok {
            true => assert!(matches!(verdict, ReceiptVerdict::Acknowledged { .. }), "{received_at} {now}"),
            false => assert_eq!(verdict, refused(ReceiptRefusal::Expired), "{received_at} {now}"),
        }
        assert_eq!(verified_receipts(&conn).unwrap().is_empty(), !ok);
    }
}

#[test]
fn a_clock_set_back_does_not_revive_an_expired_code() {
    let mut conn = db();
    let c = ChallengeLedger::new(60, 8).unwrap().issue_challenge(&mut conn, &id(1), 1000.0).unwrap();
    // Any receipt after the expiry records it.
    record_handset_receipt(&mut conn, &guess(1, 1100.0), 1100.0).unwrap();
    let verdict = record_handset_receipt(&mut conn, &receipt(1, &c, 1010.0), 1010.0).unwrap();
    assert_eq!(verdict, refused(ReceiptRefusal::Expired));
}

#[test]
fn times_that_make_no_sense_fail_closed() {
    let mut conn = db();
    let c = issue(&mut conn, 1, 1000.0);
    let bad = [f64::NAN, f64::INFINITY, f64::NEG_INFINITY, -1.0];
    let mut pairs = vec![
        // Before the code existed; after now; a clock that went back.
        (999.9, 1010.0),
        (1015.1, 1010.0),
        (1000.0, 994.9),
        (990.0, 990.0),
    ];
    pairs.extend(bad.map(|t| (t, 1010.0)));
    pairs.extend(bad.map(|t| (1010.0, t)));
    for (received_at, now) in &pairs {
        let verdict = record_handset_receipt(&mut conn, &receipt(1, &c, *received_at), *now).unwrap();
        assert_eq!(verdict, refused(ReceiptRefusal::InvalidClock), "{received_at} {now}");
    }
    assert_eq!(counted(&conn), [("invalid_clock", pairs.len() as u64)]);
    assert!(verified_receipts(&conn).unwrap().is_empty());
    for now in bad.into_iter().chain([f64::MAX]) {
        let error = ChallengeLedger::default().issue_challenge(&mut conn, &id(2), now).unwrap_err();
        assert_eq!(error.code(), "invalid_notification_time");
    }
    // None of this cost the code its use.
    let verdict = record_handset_receipt(&mut conn, &receipt(1, &c, 1014.0), 1010.0).unwrap();
    assert_eq!(verdict, ReceiptVerdict::Acknowledged { latency_seconds: 14 });
}

// ------------------------------------------------------------------ bounds

#[test]
fn the_policy_is_bounded() {
    for (ttl, active, ok) in [
        (MIN_TTL_SECONDS - 1, 1, false),
        (MIN_TTL_SECONDS, 1, true),
        (MAX_TTL_SECONDS, MAX_CHALLENGES, true),
        (MAX_TTL_SECONDS + 1, 1, false),
        (60, 0, false),
        (60, MAX_CHALLENGES + 1, false),
    ] {
        let policy = ChallengeLedger::new(ttl, active);
        assert_eq!(policy.is_ok(), ok, "{ttl} {active}");
        if let Err(e) = policy {
            assert_eq!(e.code(), "handset_ack_policy");
        }
    }
}

#[test]
fn a_full_ledger_refuses_new_codes_and_keeps_the_waiting_ones() {
    let ledger = ChallengeLedger::new(60, 3).unwrap();
    let mut conn = db();
    let codes: Vec<_> = (0..3).map(|n| ledger.issue_challenge(&mut conn, &id(n), 1000.0).unwrap()).collect();
    let full = |conn: &mut Connection, now| ledger.issue_challenge(conn, &id(9), now).map_err(|e| e.code().to_owned());
    assert_eq!(full(&mut conn, 1001.0).unwrap_err(), "handset_ack_active_budget");
    assert_eq!((rows(&conn, "active"), counts(&conn).unwrap().issued), (3, 3));
    // An answer makes room; so does an expiry.
    record_handset_receipt(&mut conn, &receipt(1, &codes[1], 1010.0), 1010.0).unwrap();
    full(&mut conn, 1011.0).unwrap();
    assert_eq!(full(&mut conn, 1012.0).unwrap_err(), "handset_ack_active_budget");
    full(&mut conn, 1060.0).unwrap();
    // So does finding out that a challenge was issued under a clock ahead of this one.
    assert!(full(&mut conn, 500.0).is_ok());
    assert_eq!(rows(&conn, "active"), 1);
}

#[test]
fn rows_are_bounded_and_what_is_dropped_stays_unusable() {
    let ledger = ChallengeLedger::new(60, MAX_CHALLENGES).unwrap();
    let mut conn = db();
    let first = ledger.issue_challenge(&mut conn, &id(0), 1000.0).unwrap();
    record_handset_receipt(&mut conn, &receipt(0, &first, 1000.0), 1000.0).unwrap();
    // Three rounds of answered codes, then two of codes nobody answers.
    let mut n = 1;
    for round in 0..5 {
        let now = 2000.0 + 100.0 * f64::from(round);
        for _ in 0..MAX_CHALLENGES {
            let c = ledger.issue_challenge(&mut conn, &id(n), now).unwrap();
            if round < 3 {
                record_handset_receipt(&mut conn, &receipt(n, &c, now), now).unwrap();
            }
            n += 1;
        }
        let total: i64 = conn.query_row("SELECT count(*) FROM handset_ack_challenges", [], |r| r.get(0)).unwrap();
        assert!(total as usize <= MAX_ROWS, "{total}");
    }
    // What a projection takes, and no more.
    let verified = verified_receipts(&conn).unwrap();
    assert_eq!(verified.len(), MAX_CHALLENGES);
    project(&conn, &verified.to_ack_evidence(), 3000.0).unwrap();
    // The first one's row is gone: its code still does not count, and the totals remember.
    let verdict = record_handset_receipt(&mut conn, &receipt(0, &first, 1001.0), 1001.0).unwrap();
    assert_eq!(verdict, refused(ReceiptRefusal::UnknownEvent));
    let seen = counts(&conn).unwrap();
    assert_eq!((seen.issued, seen.acknowledged), (n as u64, 3 * MAX_CHALLENGES as u64 + 1));
}

// ----------------------------------------------------------------- secrets

#[test]
fn codes_are_random_and_fit_the_message() {
    let mut conn = db();
    let codes: std::collections::BTreeSet<String> =
        (0..100).map(|n| issue(&mut conn, n, 1000.0).code.expose().to_owned()).collect();
    assert_eq!(codes.len(), 100);
    assert!(codes.iter().all(|c| c.len() == 32 && c.bytes().all(|b| b.is_ascii_hexdigit())));
}

#[test]
fn the_database_never_holds_a_code() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("ledger.sqlite");
    let mut conn = Connection::open(&path).unwrap();
    conn.pragma_update(None, "journal_mode", "wal").unwrap();
    conn.pragma_update(None, "wal_autocheckpoint", 0).unwrap();
    let (answered, waiting) = (issue(&mut conn, 1, 1000.0), issue(&mut conn, 2, 1000.0));
    for r in [receipt(1, &answered, 1010.0), receipt(1, &answered, 1011.0), receipt(1, &waiting, 1011.0)] {
        record_handset_receipt(&mut conn, &r, 1012.0).unwrap();
    }
    verified_receipts(&conn).unwrap();
    let mut stored = Vec::new();
    for entry in std::fs::read_dir(dir.path()).unwrap() {
        stored.extend(std::fs::read(entry.unwrap().path()).unwrap());
    }
    let holds = |needle: &[u8]| stored.windows(needle.len()).any(|w| w == needle);
    assert!(holds(id(1).as_str().as_bytes()), "the search finds what is there");
    for c in [&answered, &waiting] {
        let text = c.code.expose();
        assert!(!holds(text.as_bytes()));
        assert!(!holds(&hex::decode(text).unwrap()));
    }
    // Nor an unsalted digest, which would let equal codes be recognized.
    let bare: [u8; 32] = Sha256::digest(answered.code.expose().as_bytes()).into();
    assert!(!holds(&bare));
}

#[test]
fn nothing_prints_a_code() {
    let mut conn = db();
    let c = issue(&mut conn, 1, 1000.0);
    let r = receipt(1, &c, 1010.0);
    let verdict = record_handset_receipt(&mut conn, &r, 1010.0).unwrap();
    let verified = verified_receipts(&conn).unwrap();
    let error = ChallengeLedger::default().issue_challenge(&mut conn, &id(1), 1020.0).unwrap_err();
    let mut shown = vec![
        format!("{c:?}"),
        format!("{r:?}"),
        format!("{verdict:?}"),
        format!("{verified:?}"),
        format!("{:?}", verified.to_ack_evidence()),
        format!("{:?}", counts(&conn).unwrap()),
        format!("{error:?} {error}"),
        projected(&conn, 1100.0).canonical(),
    ];
    shown.extend(ReceiptRefusal::ALL.map(|w| format!("{w:?} {}", w.code())));
    let stand_in = verified.receipts[0].code.expose();
    for text in shown {
        assert!(!text.contains(c.code.expose()) && !text.contains(stand_in), "a code is printed");
    }
    // The projection gets a stand-in, not the code.
    assert_ne!(stand_in, c.code.expose());
}

#[test]
fn the_digest_comparison_sees_every_bit() {
    let a = [0x5a; 32];
    assert!(same_digest(&a, &a));
    for bit in 0..256 {
        let mut b = a;
        b[bit / 8] ^= 1 << (bit % 8);
        assert!(!same_digest(&a, &b) && !same_digest(&b, &a), "{bit}");
    }
    // Salt and event both enter the digest.
    let code = AckCode::new("fixture-code-0001").unwrap();
    let base = digest(&[1; 16], id(1).as_str(), &code);
    assert!(same_digest(&base, &digest(&[1; 16], id(1).as_str(), &code)));
    assert!(!same_digest(&base, &digest(&[2; 16], id(1).as_str(), &code)));
    assert!(!same_digest(&base, &digest(&[1; 16], id(2).as_str(), &code)));
}
