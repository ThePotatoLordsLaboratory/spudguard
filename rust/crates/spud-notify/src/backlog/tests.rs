//! Offline tests: in-memory outboxes and made-up codes; nothing is sent.

use super::*;
use crate::message::OutgoingMessage;
use crate::outbox::{Admission, NOTIFY_PROVENANCE, Notifier, PublishOutcome, admit, claim_batch, finish_batch};
use crate::schema;
use proptest::prelude::*;
use spud_proto::types::Severity;

const CODE: &str = "fixture-code-0001";
const OTHER: &str = "fixture-code-0002";

fn db() -> Connection {
    let conn = Connection::open_in_memory().unwrap();
    schema::initialize(&conn).unwrap();
    conn
}

fn id(n: usize) -> EventId {
    // Distinct in the first 16 hex digits, the part the projection shows.
    EventId::parse(&format!("evt-{n:016x}{:048x}", 7)).unwrap()
}

fn queue(conn: &Connection, n: usize, created: f64) -> EventId {
    let event_id = id(n);
    let item = Admission {
        event_id: &event_id,
        provenance: NOTIFY_PROVENANCE,
        severity: Severity::High,
        observed_at: created,
        test_event: false,
    };
    admit(conn, &item, created).unwrap();
    event_id
}

/// Claims whatever is due and records `outcome` two seconds later.
fn attempt(conn: &mut Connection, now: f64, outcome: &PublishOutcome) {
    let claim = claim_batch(conn, now).unwrap().expect("something is due");
    finish_batch(conn, &claim, outcome, now + 2.0).unwrap();
}

fn accept() -> PublishOutcome {
    PublishOutcome::Accepted { message_id: Some("provider-message-id".into()) }
}

fn refuse() -> PublishOutcome {
    PublishOutcome::Failed { code: "notification_transport_failed" }
}

fn set(conn: &Connection, n: usize, assignment: &str) {
    let changed =
        conn.execute(&format!("UPDATE notifications SET {assignment} WHERE event_id=?1"), [id(n).as_str()]).unwrap();
    assert_eq!(changed, 1);
}

fn plain(conn: &Connection, now: f64) -> Backlog {
    project(conn, &AckEvidence::default(), now).unwrap()
}

fn only(b: &Backlog) -> (DeliveryState, Reason) {
    assert_eq!((b.total, b.recent.len()), (1, 1));
    let r = &b.recent[0];
    assert_eq!(b.counts.get(r.state), 1);
    (r.state, r.reason)
}

fn code(text: &str) -> AckCode {
    AckCode::new(text).unwrap()
}

fn challenge(n: usize, text: &str, issued_at: f64) -> AckChallenge {
    AckChallenge::issue(&id(n), &code(text), issued_at).unwrap()
}

fn receipt(n: usize, text: &str, received_at: f64) -> HandsetReceipt {
    HandsetReceipt {
        source: ReceiptSource::Handset,
        event_id: id(n).as_str().to_owned(),
        code: code(text),
        received_at,
    }
}

fn with(conn: &Connection, challenges: &[AckChallenge], receipts: &[HandsetReceipt], now: f64) -> Backlog {
    project(conn, &AckEvidence { challenges, receipts }, now).unwrap()
}

fn refused(b: &Backlog) -> Vec<(&'static str, u64)> {
    b.acknowledgements.refused.iter().map(|(k, n)| (*k, *n)).collect()
}

/// One published notification, accepted by the provider at 1002.
fn published() -> Connection {
    let mut conn = db();
    queue(&conn, 1, 1000.0);
    attempt(&mut conn, 1000.0, &accept());
    conn
}

// ------------------------------------------------------------------ states

#[test]
fn the_states_stay_apart_in_one_outbox() {
    let mut conn = db();
    // 1: accepted; 2: accepted and acknowledged; 3: attempt lost in a restart; 4: waiting;
    // 5: too old when it came; 6: all attempts failed.
    queue(&conn, 1, 1000.0);
    queue(&conn, 2, 1000.0);
    attempt(&mut conn, 1000.0, &accept());
    queue(&conn, 3, 1100.0);
    claim_batch(&mut conn, 1100.0).unwrap().unwrap();
    queue(&conn, 6, 1140.0);
    set(&conn, 3, "next_attempt=99999");
    assert!(claim_batch(&mut conn, 1140.0).unwrap().is_some(), "recovers 3, claims 6");
    set(
        &conn,
        6,
        "state='failed',attempts=3,last_error='publication_failed',lease_token=NULL,lease_until=NULL,batch_id=NULL",
    );
    queue(&conn, 4, 1150.0);
    let stale = id(5);
    let item = Admission {
        event_id: &stale,
        provenance: NOTIFY_PROVENANCE,
        severity: Severity::Critical,
        observed_at: 100.0,
        test_event: true,
    };
    admit(&conn, &item, 1151.0).unwrap();

    let b = with(&conn, &[challenge(2, CODE, 1001.0)], &[receipt(2, CODE, 1010.0)], 1200.0);
    let by_ref = |n: usize| {
        let reference = case_ref(id(n).as_str()).unwrap().to_owned();
        let r = b.recent.iter().find(|r| r.case_ref.as_ref() == Some(&reference)).unwrap();
        (r.state, r.reason, r.awaiting_send)
    };
    assert_eq!(by_ref(1), (DeliveryState::ProviderAccepted, Reason::HttpAccepted, false));
    assert_eq!(by_ref(2), (DeliveryState::HandsetAcknowledged, Reason::HandsetReceipt, false));
    assert_eq!(by_ref(3), (DeliveryState::Uncertain, Reason::UncertainAfterRestart, true));
    assert_eq!(by_ref(4), (DeliveryState::Queued, Reason::Waiting, true));
    assert_eq!(by_ref(5), (DeliveryState::Failed, Reason::HeldStale, false));
    assert_eq!(by_ref(6), (DeliveryState::Failed, Reason::RetryExhausted, false));
    assert_eq!(
        b.counts,
        StateCounts {
            queued: 1,
            provider_accepted: 1,
            failed: 2,
            uncertain: 1,
            handset_acknowledged: 1,
            ..StateCounts::default()
        }
    );
    // Recovered attempts wait too: the oldest is 3, not 4.
    assert_eq!((b.awaiting_send, b.oldest_pending), (2, OldestPending::Known(100)));
    assert_eq!((b.total, b.unexamined, b.truncated), (6, 0, 0));
}

/// Wave 15K, catch 5: with publication off the manager records each batch as published and sends
/// nothing (`spudd`'s dry run: `finish_batch` with no message ID). It was shown as accepted.
#[test]
fn a_dry_run_is_never_shown_as_accepted_by_a_provider() {
    let mut conn = db();
    queue(&conn, 1, 1000.0);
    attempt(&mut conn, 1000.0, &PublishOutcome::Accepted { message_id: None });
    let b = plain(&conn, 1100.0);
    assert_eq!(only(&b), (DeliveryState::AcceptanceUnproven, Reason::NoAcceptanceRecord));
    assert_eq!((b.counts.provider_accepted, b.recent[0].outbox_state), (0, Some(OutboxState::Published)));
    assert!(b.canonical().contains(r#""acceptance_unproven":1"#));
    // No phone can have what was never sent, even with a right code.
    let b = with(&conn, &[challenge(1, CODE, 1001.0)], &[receipt(1, CODE, 1010.0)], 1100.0);
    assert_eq!((b.counts.handset_acknowledged, refused(&b)), (0, vec![("record_not_acknowledgeable", 1)]));

    // Beside it, one a provider took: by its message ID, and by the worker's own transport,
    // whose provider may answer 200 without one.
    queue(&conn, 2, 1100.0);
    attempt(&mut conn, 1100.0, &accept());
    queue(&conn, 3, 1200.0);
    let mut worker = Notifier::new(|_: &OutgoingMessage| PublishOutcome::Accepted { message_id: None });
    worker.publish_one(&mut conn, &mut || 1200.0).unwrap();
    let b = plain(&conn, 1300.0);
    assert_eq!((b.counts.provider_accepted, b.counts.acceptance_unproven, b.total), (2, 1, 3));
    let unproven = b.recent.iter().find(|r| r.state == DeliveryState::AcceptanceUnproven).unwrap();
    assert_eq!(unproven.case_ref.as_deref(), case_ref(id(1).as_str()));
}

/// Records from before acceptance was written down, and outboxes without batches.
#[test]
fn a_record_that_does_not_say_is_not_accepted_either() {
    let conn = published();
    conn.execute("UPDATE notification_batches SET state='published'", []).unwrap();
    assert_eq!(only(&plain(&conn, 1100.0)), (DeliveryState::AcceptanceUnproven, Reason::NoAcceptanceRecord));
    let conn = published();
    set(&conn, 1, "batch_id=NULL");
    assert_eq!(only(&plain(&conn, 1100.0)), (DeliveryState::AcceptanceUnproven, Reason::NoAcceptanceRecord));

    let conn = Connection::open_in_memory().unwrap();
    schema::initialize_notifications(&conn).unwrap();
    queue(&conn, 1, 1000.0);
    set(&conn, 1, "state='published',attempts=1,attempted=1000.0,published=1001.0");
    assert_eq!(only(&plain(&conn, 1100.0)), (DeliveryState::AcceptanceUnproven, Reason::NoAcceptanceRecord));
    // The single-record path writes no batch, so it proves nothing.
    let mut conn = Connection::open_in_memory().unwrap();
    schema::initialize_notifications(&conn).unwrap();
    queue(&conn, 1, 1000.0);
    let claim = crate::outbox::claim_single(&mut conn, 1000.0).unwrap().unwrap();
    crate::outbox::finish_single(&mut conn, &claim, &accept(), 1001.0).unwrap();
    assert_eq!(only(&plain(&conn, 1100.0)), (DeliveryState::AcceptanceUnproven, Reason::NoAcceptanceRecord));
}

#[test]
fn retries_stay_queued_until_they_are_spent() {
    let mut conn = db();
    queue(&conn, 1, 1000.0);
    assert_eq!(only(&plain(&conn, 1000.0)), (DeliveryState::Queued, Reason::Waiting));
    attempt(&mut conn, 1000.0, &refuse());
    assert_eq!(only(&plain(&conn, 1010.0)), (DeliveryState::Queued, Reason::RetryBackoff));
    attempt(&mut conn, 1100.0, &PublishOutcome::RateLimited { retry_after_secs: 60 });
    assert_eq!(only(&plain(&conn, 1110.0)), (DeliveryState::Queued, Reason::RetryBackoff));
    attempt(&mut conn, 1300.0, &refuse());
    let b = plain(&conn, 1310.0);
    assert_eq!(only(&b), (DeliveryState::Failed, Reason::RetryExhausted));
    assert_eq!((b.awaiting_send, b.oldest_pending), (0, OldestPending::None));
}

#[test]
fn an_attempt_without_an_outcome_is_uncertain() {
    let mut conn = db();
    queue(&conn, 1, 1000.0);
    claim_batch(&mut conn, 1000.0).unwrap().unwrap();
    let b = plain(&conn, 1029.0);
    assert_eq!(only(&b), (DeliveryState::Uncertain, Reason::AttemptInFlight));
    // The message is not out of the backlog until an outcome says so.
    assert_eq!((b.awaiting_send, b.oldest_pending), (1, OldestPending::Known(29)));
    assert_eq!(only(&plain(&conn, 1030.0)), (DeliveryState::Uncertain, Reason::LeaseExpired));
    // A clock that cannot judge the lease.
    assert_eq!(only(&plain(&conn, f64::NAN)), (DeliveryState::Uncertain, Reason::AttemptStateUnknown));
    assert_eq!(only(&plain(&conn, 900.0)), (DeliveryState::Uncertain, Reason::AttemptStateUnknown));
    // A lease no attempt could hold.
    set(&conn, 1, "lease_until=9000");
    assert_eq!(only(&plain(&conn, 1001.0)), (DeliveryState::Uncertain, Reason::AttemptStateUnknown));
}

#[test]
fn a_restart_on_the_last_attempt_is_uncertain_not_failed() {
    let mut conn = db();
    queue(&conn, 1, 1000.0);
    for now in [1000.0, 1100.0, 1200.0] {
        claim_batch(&mut conn, now).unwrap().unwrap();
    }
    assert!(claim_batch(&mut conn, 1300.0).unwrap().is_none());
    let b = plain(&conn, 1300.0);
    assert_eq!(b.recent[0].outbox_state, Some(OutboxState::Failed));
    assert_eq!(only(&b), (DeliveryState::Uncertain, Reason::UncertainAfterRestart));
}

#[test]
fn errors_that_leave_the_outcome_open_are_uncertain() {
    for (error, expected) in [
        ("publication_failed", (DeliveryState::Failed, Reason::RetryExhausted)),
        ("notification_http_status", (DeliveryState::Failed, Reason::RetryExhausted)),
        ("notification_transport_failed", (DeliveryState::Uncertain, Reason::TransportOutcomeUnknown)),
        ("notification_response_budget", (DeliveryState::Uncertain, Reason::TransportOutcomeUnknown)),
        ("something_new", (DeliveryState::Uncertain, Reason::ErrorDetailWithheld)),
    ] {
        let conn = db();
        queue(&conn, 1, 1000.0);
        set(&conn, 1, &format!("state='failed',attempts=3,attempted=1001,last_error='{error}'"));
        assert_eq!(only(&plain(&conn, 1010.0)), expected, "{error}");
        set(&conn, 1, "state='pending',attempts=1");
        let waiting = only(&plain(&conn, 1010.0));
        match expected.0 {
            DeliveryState::Failed => assert_eq!(waiting, (DeliveryState::Queued, Reason::RetryBackoff), "{error}"),
            _ => assert_eq!(waiting, expected, "{error}"),
        }
    }
}

#[test]
fn contradictory_or_unreadable_records_never_look_healthy() {
    let ack = [challenge(1, CODE, 1001.0)];
    for (tamper, why) in [
        ("published=NULL", Reason::RecordInconsistent),
        ("attempts=0", Reason::RecordInconsistent),
        ("attempts=4", Reason::RecordInconsistent),
        ("attempted=NULL", Reason::RecordInconsistent),
        ("last_error='publication_failed'", Reason::RecordInconsistent),
        ("lease_token='x'", Reason::RecordInconsistent),
        ("published=1030", Reason::RecordInconsistent),
        ("published=900", Reason::RecordInconsistent),
        ("state='pending'", Reason::RecordInconsistent),
        ("state='failed'", Reason::RecordInconsistent),
        ("state='held_stale'", Reason::RecordInconsistent),
        ("state='sent'", Reason::RecordUnreadable),
        ("state='publishedX'", Reason::RecordUnreadable),
        ("state=x'7075626c6973686564'", Reason::RecordUnreadable),
        ("severity='low'", Reason::RecordUnreadable),
        ("created='soon'", Reason::RecordUnreadable),
        ("published='soon'", Reason::RecordUnreadable),
        ("published=-1", Reason::RecordUnreadable),
        ("attempts='many'", Reason::RecordUnreadable),
        ("attempts=-1", Reason::RecordUnreadable),
        ("test_event=7", Reason::RecordUnreadable),
    ] {
        let conn = published();
        set(&conn, 1, tamper);
        // Not even a right code makes such a record acknowledged.
        let b = with(&conn, &ack, &[receipt(1, CODE, 1010.0)], 1100.0);
        assert_eq!(only(&b), (DeliveryState::Uncertain, why), "{tamper}");
        assert_eq!(refused(&b), [("record_not_acknowledgeable", 1)], "{tamper}");
    }
}

// --------------------------------------------------------- acknowledgements

#[test]
fn provider_acceptance_is_never_promoted_without_a_matching_receipt() {
    let conn = published();
    let accepted = (DeliveryState::ProviderAccepted, Reason::HttpAccepted);
    assert_eq!(only(&plain(&conn, 1100.0)), accepted);
    // A challenge alone, and a receipt alone, are nothing.
    assert_eq!(only(&with(&conn, &[challenge(1, CODE, 1001.0)], &[], 1100.0)), accepted);
    let b = with(&conn, &[], &[receipt(1, CODE, 1010.0)], 1100.0);
    assert_eq!((only(&b), refused(&b)), (accepted, vec![("no_challenge", 1)]));
    // Both together are.
    let b = with(&conn, &[challenge(1, CODE, 1001.0)], &[receipt(1, CODE, 1010.0)], 1100.0);
    assert_eq!(only(&b), (DeliveryState::HandsetAcknowledged, Reason::HandsetReceipt));
    assert_eq!(b.counts.provider_accepted, 0);
    assert_eq!((b.acknowledgements.accepted, refused(&b)), (1, vec![]));
    // What the outbox recorded stays visible beside it.
    assert_eq!(b.recent[0].outbox_state, Some(OutboxState::Published));
}

#[test]
fn mismatched_and_tampered_receipts_are_refused() {
    let conn = published();
    queue(&conn, 2, 1000.0);
    let challenges = [challenge(1, CODE, 1001.0), challenge(2, OTHER, 1001.0)];
    let provider = HandsetReceipt { source: ReceiptSource::Provider, ..receipt(1, CODE, 1010.0) };
    let reference_only =
        HandsetReceipt { event_id: case_ref(id(1).as_str()).unwrap().into(), ..receipt(1, CODE, 1010.0) };
    for (bad, why) in [
        (receipt(1, "fixture-code-0009", 1010.0), "code_mismatch"),
        // A right code, under the wrong event.
        (receipt(1, OTHER, 1010.0), "code_mismatch"),
        (receipt(2, CODE, 1010.0), "code_mismatch"),
        (receipt(3, CODE, 1010.0), "no_challenge"),
        (reference_only, "no_challenge"),
        // The publishing side cannot speak for the phone, even with the right code.
        (provider, "not_independent"),
        // Before the code existed, after now, not a time.
        (receipt(1, CODE, 1000.0), "time_invalid"),
        (receipt(1, CODE, 1106.0), "time_invalid"),
        (receipt(1, CODE, f64::NAN), "time_invalid"),
        (receipt(1, CODE, f64::INFINITY), "time_invalid"),
        (receipt(1, CODE, f64::NEG_INFINITY), "time_invalid"),
        // Never sent.
        (receipt(2, OTHER, 1010.0), "record_not_acknowledgeable"),
    ] {
        let b = with(&conn, &challenges, std::slice::from_ref(&bad), 1100.0);
        assert_eq!(refused(&b), [(why, 1)], "{bad:?}");
        assert_eq!((b.counts.handset_acknowledged, b.acknowledgements.accepted), (0, 0), "{bad:?}");
        assert_eq!((b.counts.provider_accepted, b.counts.queued), (1, 1), "{bad:?}");
        // A bad receipt does not spoil a good one.
        let b = with(&conn, &challenges, &[bad, receipt(1, CODE, 1010.0)], 1100.0);
        assert_eq!(b.counts.handset_acknowledged, 1);
    }
}

#[test]
fn a_code_is_bound_to_its_event() {
    // The same code sent with two notifications still acknowledges only the one it names.
    let mut conn = db();
    queue(&conn, 1, 1000.0);
    queue(&conn, 2, 1000.0);
    attempt(&mut conn, 1000.0, &accept());
    assert_ne!(code(CODE).commitment(id(1).as_str()), code(CODE).commitment(id(2).as_str()));
    let challenges = [challenge(1, CODE, 1001.0), challenge(2, CODE, 1001.0)];
    let b = with(&conn, &challenges, &[receipt(2, CODE, 1010.0)], 1100.0);
    assert_eq!((b.counts.handset_acknowledged, b.counts.provider_accepted), (1, 1));
    let acked = b.recent.iter().find(|r| r.state == DeliveryState::HandsetAcknowledged).unwrap();
    assert_eq!(acked.case_ref.as_deref(), case_ref(id(2).as_str()));
}

#[test]
fn repeated_and_unplaceable_receipts_are_counted_once_each() {
    let conn = published();
    let challenges = [challenge(1, CODE, 1001.0), challenge(9, CODE, 1001.0)];
    let receipts = [receipt(1, CODE, 1010.0), receipt(1, CODE, 1011.0), receipt(9, CODE, 1010.0)];
    let b = with(&conn, &challenges, &receipts, 1100.0);
    assert_eq!((b.counts.handset_acknowledged, b.acknowledgements.accepted), (1, 1));
    assert_eq!(refused(&b), [("duplicate", 1), ("unknown_notification", 1)]);
}

#[test]
fn a_receipt_settles_an_uncertain_attempt_but_the_outbox_still_sends_it() {
    let mut conn = db();
    queue(&conn, 1, 1000.0);
    claim_batch(&mut conn, 1000.0).unwrap().unwrap();
    queue(&conn, 2, 1035.0);
    claim_batch(&mut conn, 1035.0).unwrap().unwrap();
    set(&conn, 1, "state='pending',attempts=1,attempted=1000,lease_token=NULL,lease_until=NULL");
    let b = with(&conn, &[challenge(1, CODE, 1000.0)], &[receipt(1, CODE, 1010.0)], 1040.0);
    let r = b.recent.iter().find(|r| r.state == DeliveryState::HandsetAcknowledged).unwrap();
    assert!(r.awaiting_send);
    assert_eq!(b.oldest_pending, OldestPending::Known(40));
}

#[test]
fn a_receipt_cannot_be_older_than_the_attempt_it_answers() {
    let mut conn = db();
    queue(&conn, 1, 1000.0);
    attempt(&mut conn, 1200.0, &accept());
    let early = with(&conn, &[challenge(1, CODE, 1000.0)], &[receipt(1, CODE, 1100.0)], 1300.0);
    assert_eq!((early.counts.handset_acknowledged, refused(&early)), (0, vec![("time_invalid", 1)]));
    // Nor can the code be older than the record.
    let old = with(&conn, &[challenge(1, CODE, 900.0)], &[receipt(1, CODE, 1250.0)], 1300.0);
    assert_eq!((old.counts.handset_acknowledged, refused(&old)), (0, vec![("time_invalid", 1)]));
}

#[test]
fn a_flood_of_receipts_is_bounded_and_hides_nothing() {
    let conn = published();
    let good = receipt(1, CODE, 1010.0);
    let mut receipts = vec![receipt(1, "fixture-code-0009", 1010.0); MAX_RECEIPTS - 1];
    receipts.push(good.clone());
    receipts.extend(vec![good; 44]);
    let b = with(&conn, &[challenge(1, CODE, 1001.0)], &receipts, 1100.0);
    assert_eq!((b.acknowledgements.accepted, b.acknowledgements.unexamined), (1, 44));
    assert_eq!(refused(&b), [("code_mismatch", MAX_RECEIPTS as u64 - 1)]);
    let challenges = vec![challenge(1, CODE, 1001.0); MAX_CHALLENGES + 1];
    let error = project(&conn, &AckEvidence { challenges: &challenges, receipts: &[] }, 1100.0).unwrap_err();
    assert_eq!(error.code(), "notification_ack_budget");
}

#[test]
fn codes_are_checked_and_never_printed() {
    for bad in ["", "short77", "has space in it", "caf\u{e9}-code-0001", "nul\0code0001", &"a".repeat(65)] {
        assert_eq!(AckCode::new(bad).unwrap_err().code(), "notification_ack_code_format");
    }
    assert_eq!(format!("{:?}", code(CODE)), "AckCode(<redacted>)");
    let digest = code(CODE).commitment(id(1).as_str());
    for shown in [format!("{:?}", receipt(1, CODE, 1.0)), format!("{:?}", challenge(1, CODE, 1.0))] {
        assert!(!shown.contains(CODE) && !shown.contains(digest.as_str()), "{shown}");
    }
    for time in [f64::NAN, f64::INFINITY, -1.0] {
        assert!(AckChallenge::issue(&id(1), &code(CODE), time).is_err());
    }
}

// ------------------------------------------------------------------- clock

#[test]
fn a_clock_that_cannot_be_used_makes_ages_unknown_and_changes_no_fact() {
    let conn = published();
    queue(&conn, 2, 1003.0);
    let ack = ([challenge(1, CODE, 1001.0)], [receipt(1, CODE, 1010.0)]);
    for now in [f64::NAN, f64::INFINITY, f64::NEG_INFINITY, -1.0] {
        let b = with(&conn, &ack.0, &ack.1, now);
        assert_eq!(b.oldest_pending, OldestPending::Unknown(AgeUnknown::ClockInvalid));
        assert_eq!((b.observed_at, b.clock_fault), (None, Some(AgeUnknown::ClockInvalid)));
        assert!(b.recent.iter().all(|r| r.age_seconds.is_none()));
        assert_eq!((b.counts.provider_accepted, b.counts.queued), (1, 1));
        // A receipt that cannot be placed in time does not count.
        assert_eq!(refused(&b), [("clock_unusable", 1)]);
    }
    // Ten seconds behind what the outbox recorded: the acceptance itself is now in doubt.
    let b = with(&conn, &ack.0, &ack.1, 993.0);
    assert_eq!(b.oldest_pending, OldestPending::Unknown(AgeUnknown::ClockBehindRecords));
    assert_eq!(b.counts.uncertain, 1);
    assert_eq!(b.reasons.get("record_time_in_future"), Some(&1));
    assert_eq!(refused(&b), [("clock_unusable", 1)]);
    // A small difference between two readers of one clock is not a fault.
    let b = plain(&conn, 998.0);
    assert_eq!((b.clock_fault, b.oldest_pending), (None, OldestPending::Known(0)));
    assert_eq!(plain(&conn, 1100.9).oldest_pending, OldestPending::Known(97));
}

#[test]
fn one_recorded_time_in_the_future_is_enough_to_doubt_the_clock() {
    for column in ["created", "attempted", "published"] {
        let conn = published();
        queue(&conn, 2, 1003.0);
        set(&conn, 1, &format!("{column}=5000"));
        let b = plain(&conn, 1100.0);
        assert_eq!(b.oldest_pending, OldestPending::Unknown(AgeUnknown::ClockBehindRecords), "{column}");
    }
    // The attempt log counts when the records themselves are gone, as the outbox's own check does.
    let conn = db();
    conn.execute("INSERT INTO notification_attempts(event_id,attempted) VALUES('x',5000.0)", []).unwrap();
    assert_eq!(plain(&conn, 1100.0).clock_fault, Some(AgeUnknown::ClockBehindRecords));
    // An empty outbox waits for nothing, whatever the clock says.
    assert_eq!(plain(&conn, 1100.0).oldest_pending, OldestPending::None);
}

#[test]
fn an_age_nobody_can_believe_is_unknown() {
    let conn = db();
    queue(&conn, 1, 1000.0);
    assert_eq!(plain(&conn, 1000.0 + MAX_PLAUSIBLE_AGE_SECONDS).oldest_pending, OldestPending::Known(31_622_400));
    let b = plain(&conn, 1002.0 + MAX_PLAUSIBLE_AGE_SECONDS);
    assert_eq!(b.oldest_pending, OldestPending::Unknown(AgeUnknown::AgeImplausible));
    assert_eq!(b.recent[0].age_seconds, None);
    // One waiting record with no time hides how old the oldest is, whichever comes first.
    queue(&conn, 2, 1000.0);
    set(&conn, 2, "created='soon'");
    let b = plain(&conn, 1100.0);
    assert_eq!(b.oldest_pending, OldestPending::Unknown(AgeUnknown::RecordTimeUnreadable));
    assert_eq!(b.awaiting_send, 2);
}

// ------------------------------------------------------------------ bounds

#[test]
fn a_long_outbox_lists_the_newest_64_and_counts_the_rest() {
    for (n, shown, cut) in [(0, 0, 0), (63, 63, 0), (64, 64, 0), (65, 64, 1), (150, 64, 86)] {
        let conn = db();
        for i in 0..n {
            queue(&conn, i, 1000.0 + i as f64);
        }
        let b = plain(&conn, 2000.0);
        assert_eq!((b.recent.len(), b.truncated, b.total, b.unexamined), (shown, cut, n as u64, 0));
        // The counts and the oldest age cover what the list leaves out.
        assert_eq!(b.counts.queued, n as u64);
        if n > 0 {
            assert_eq!(b.recent[0].case_ref.as_deref(), case_ref(id(n - 1).as_str()));
            assert_eq!(b.oldest_pending, OldestPending::Known(1000));
        }
    }
}

#[test]
fn rows_over_the_scan_bound_are_counted_and_make_the_age_unknown() {
    let conn = db();
    for i in 0..100 {
        queue(&conn, i, 1000.0 + i as f64);
    }
    let b = project_rows(&conn, &AckEvidence::default(), 2000.0, 70).unwrap();
    assert_eq!((b.total, b.unexamined, b.truncated), (100, 30, 36));
    assert_eq!((b.counts.queued, b.awaiting_send), (70, 70));
    assert_eq!(b.oldest_pending, OldestPending::Unknown(AgeUnknown::RecordsNotExamined));
    assert_eq!(b.offline_panel_member(), None);
}

#[test]
fn the_projection_only_reads() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("queue.sqlite3");
    let mut conn = Connection::open(&path).unwrap();
    schema::initialize(&conn).unwrap();
    queue(&conn, 1, 1000.0);
    claim_batch(&mut conn, 1000.0).unwrap().unwrap();
    let before = (conn.total_changes(), plain(&conn, 5000.0));
    // An expired lease is reported, not recovered.
    assert_eq!(only(&before.1), (DeliveryState::Uncertain, Reason::LeaseExpired));
    assert_eq!((conn.total_changes(), conn.is_autocommit()), (before.0, true));
    let read_only = Connection::open_with_flags(&path, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY).unwrap();
    assert_eq!(plain(&read_only, 5000.0), before.1);
    // Inside a caller's transaction too.
    let tx = read_only.unchecked_transaction().unwrap();
    assert_eq!(plain(&tx, 5000.0), before.1);
    // Without an outbox there is an error, not an empty backlog.
    assert!(project(&Connection::open_in_memory().unwrap(), &AckEvidence::default(), 1.0).is_err());
}

// -------------------------------------------------------- privacy and JSON

#[test]
fn stored_text_never_reaches_the_summary() {
    let secrets = [
        "Authorization: Bearer tk_fixturefixturefixturefixture",
        "https://ntfy.example.invalid/fixture-topic-abcdefghijk",
        "connect 192.0.2.17:443 interrupted",
        "fe80::1%eth0 unreachable",
        "host.internal.example.invalid",
        "publication_failed tk_fixturefixturefixturefixture",
        "PUBLICATION_FAILED",
        "<script>alert(1)</script>",
    ];
    let columns = ["last_error", "state", "severity", "lease_token", "batch_id", "created", "published", "attempted"];
    for secret in secrets {
        for column in columns {
            let conn = published();
            conn.execute(&format!("UPDATE notifications SET {column}=?1"), [secret]).unwrap();
            let b = plain(&conn, 1100.0);
            let shown = format!("{}{b:?}", b.canonical());
            let needles = secret.split([' ', '/']).filter(|w| w.len() > 5 && *w != "publication_failed");
            for needle in needles.chain([secret]) {
                assert!(!shown.contains(needle), "{column}: {needle} in {shown}");
            }
        }
        let conn = published();
        conn.execute("UPDATE notifications SET event_id=?1", [secret]).unwrap();
        let b = plain(&conn, 1100.0);
        assert_eq!((b.recent[0].case_ref.clone(), only(&b).1), (None, Reason::RecordUnreadable));
        assert!(!b.canonical().contains(secret));
        // A failed record with such an error says that a detail was withheld.
        let conn = published();
        set(&conn, 1, "state='failed',attempts=3,published=NULL");
        conn.execute("UPDATE notifications SET last_error=?1", [secret]).unwrap();
        assert_eq!(only(&plain(&conn, 1100.0)), (DeliveryState::Uncertain, Reason::ErrorDetailWithheld));
    }
    // Neither do the live lease token, the batch ID or the full event ID.
    let mut conn = db();
    queue(&conn, 1, 1000.0);
    let claim = claim_batch(&mut conn, 1000.0).unwrap().unwrap();
    let shown = plain(&conn, 1001.0).canonical();
    assert!(!shown.contains(&claim.token) && !shown.contains("batch-") && !shown.contains("evt-"));
}

#[test]
fn the_summary_of_one_record_is_exactly_this() {
    let conn = published();
    let b = with(&conn, &[challenge(1, CODE, 1001.0)], &[receipt(1, CODE, 1010.0)], 1100.5);
    assert_eq!(
        b.canonical(),
        concat!(
            r#"{"acknowledgements":{"accepted":1,"refused":{},"unexamined":0},"authority":"none","awaiting_send":0,"#,
            r#""clock":{"reason":null,"status":"usable"},"#,
            r#""counts":{"acceptance_unproven":0,"failed":0,"handset_acknowledged":1,"provider_accepted":0,"queued":0,"uncertain":0},"#,
            r#""limitations":["provider_acceptance_is_not_handset_delivery","#,
            r#""handset_acknowledgement_is_telemetry_not_authority","#,
            r#""missing_acknowledgement_is_not_proof_of_non_delivery","failed_is_not_proof_of_non_delivery","#,
            r#""counts_do_not_authenticate_records","no_retry_eligibility_or_response_authority"],"#,
            r#""observed_at":1100,"oldest_pending":{"age_seconds":null,"reason":null,"status":"none"},"#,
            r#""outbox_states":{"failed":0,"held_stale":0,"pending":0,"published":1,"publishing":0},"#,
            r#""outbox_unrecognized":0,"phone_delivery_verified":false,"read_only":true,"#,
            r#""real_publication_verified":false,"reasons":{"handset_receipt":1},"#,
            r#""recent":[{"age_seconds":100,"attempts":1,"awaiting_send":false,"case_ref":"0000000000000001","#,
            r#""outbox_state":"published","reason":"handset_receipt","severity":"high","#,
            r#""state":"handset_acknowledged","test_event":false}],"#,
            r#""schema":"spudguard.notification-backlog.v1","total":1,"truncated":0,"unexamined":0}"#,
        )
    );
    let pending = db();
    queue(&pending, 1, 1000.0);
    let unknown = plain(&pending, f64::NAN).to_value();
    let expected = r#"{"age_seconds":null,"reason":"clock_invalid","status":"unknown"}"#;
    assert_eq!(unknown.get("oldest_pending").unwrap().to_canonical_string(), expected);
    assert_eq!(unknown.get("observed_at"), Some(&Value::Null));
}

#[test]
fn the_widest_summary_fits_its_bound_and_stays_strict_json() {
    use spud_proto::canonical::v2;
    let conn = db();
    for i in 0..200 {
        queue(&conn, i, 1000.0);
        // The longest codes, the widest numbers.
        set(&conn, i, "severity='critical',state='publishing',attempts=9223372036854775807");
    }
    let receipts = vec![receipt(1, CODE, 1.0); MAX_RECEIPTS + 1];
    let b = with(&conn, &[], &receipts, MAX_PLAUSIBLE_AGE_SECONDS);
    let text = b.canonical();
    assert!(text.len() <= MAX_SUMMARY_BYTES / 2, "{}", text.len());
    assert!(text.is_ascii());
    assert_eq!(v2::to_vec(&b.to_value(), &v2::V2Limits::default()).unwrap(), text.as_bytes());
}

/// The rules of `spud-console`'s `render_offline_notification_status` (OP04): exactly these five
/// counts, a total that is their sum, at most 1000, and both claims false.
#[test]
fn the_offline_panel_member_meets_the_console_rules() {
    let conn = published();
    queue(&conn, 2, 1003.0);
    let ack = (&[challenge(1, CODE, 1001.0)], &[receipt(1, CODE, 1010.0)]);
    let b = with(&conn, ack.0, ack.1, 1100.0);
    assert_eq!(b.counts.handset_acknowledged, 1);
    // An acknowledgement changes nothing there: that panel admits none.
    assert_eq!(
        b.offline_panel_member().unwrap().to_canonical_string(),
        r#"{"counts":{"failed":0,"held_stale":0,"pending":1,"published":1,"publishing":0},"phone_delivery_verified":false,"real_publication_verified":false,"status":"offline_snapshot","total":2}"#
    );
    assert!(plain(&db(), 1.0).offline_panel_member().is_some());
    let over = Backlog { total: MAX_OFFLINE_PANEL_RECORDS + 1, ..b.clone() };
    assert_eq!(over.offline_panel_member(), None);
    set(&conn, 2, "state='sent'");
    assert_eq!(plain(&conn, 1100.0).offline_panel_member(), None);
}

#[test]
fn every_code_is_a_stable_code() {
    let codes = DeliveryState::ALL.map(DeliveryState::code);
    assert_eq!(
        codes,
        ["queued", "provider_accepted", "acceptance_unproven", "failed", "uncertain", "handset_acknowledged"]
    );
    for code in codes.into_iter().chain(LIMITATIONS) {
        assert!(Rejected::is_valid_code(code), "{code}");
    }
}

proptest! {
    /// Whatever a record holds, without a receipt it is in exactly one of the five other states,
    /// only a plain published record with a provider's acceptance is accepted, and the counts add up.
    #[test]
    fn no_record_acknowledges_itself(
        state in prop::sample::select(vec!["pending", "held_stale", "publishing", "published", "failed", "handset_acknowledged", "x"]),
        attempts in -1i64..5,
        attempted in prop::option::of(990.0f64..1200.0),
        until in prop::option::of(990.0f64..1200.0),
        done in prop::option::of(990.0f64..1200.0),
        error in prop::option::of(prop::sample::select(vec!["publication_failed", "delivery_uncertain_after_restart", "acknowledged"])),
        proven in any::<bool>(),
        now in prop_oneof![Just(f64::NAN), 0.0f64..2000.0],
    ) {
        let conn = db();
        queue(&conn, 1, 1000.0);
        conn.execute(
            "UPDATE notifications SET state=?1,attempts=?2,attempted=?3,lease_until=?4,published=?5,last_error=?6,\
             lease_token=CASE WHEN ?4 IS NULL THEN NULL ELSE 'x' END",
            params![state, attempts, attempted, until, done, error],
        ).unwrap();
        if proven {
            set(&conn, 1, "batch_id='b'");
            conn.execute("INSERT INTO notification_batches VALUES('b',1000,1030,'provider_accepted','[]',1001)", []).unwrap();
        }
        let b = plain(&conn, now);
        prop_assert_eq!(b.counts.handset_acknowledged, 0);
        prop_assert_eq!(DeliveryState::ALL.map(|s| b.counts.get(s)).iter().sum::<u64>(), 1);
        if b.counts.provider_accepted == 1 {
            prop_assert!(proven && state == "published" && done.is_some() && error.is_none());
        }
        prop_assert!(!b.canonical().contains("\"phone_delivery_verified\":true"));
    }
}
