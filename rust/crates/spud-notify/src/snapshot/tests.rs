//! Offline tests: temporary databases and files; nothing is sent.

use super::*;
use crate::backlog::{DeliveryState, HandsetReceipt, MAX_RECENT, ReceiptSource};
use crate::handset_ack::{self, ChallengeLedger, ReceiptVerdict, record_handset_receipt};
use crate::outbox::{Admission, NOTIFY_PROVENANCE, PublishOutcome, admit, claim_batch, finish_batch};
use crate::schema;
use rusqlite::{OpenFlags, params};
use spud_proto::strict::{Limits, parse};
use spud_proto::types::{EventId, Severity};
use std::fs;
use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};

fn private_dir() -> tempfile::TempDir {
    tempfile::Builder::new().permissions(fs::Permissions::from_mode(0o700)).tempdir().unwrap()
}

fn mode(path: &Path, bits: u32) {
    fs::set_permissions(path, fs::Permissions::from_mode(bits)).unwrap();
}

fn id(n: usize) -> EventId {
    EventId::parse(&format!("evt-{n:016x}{:048x}", 7)).unwrap()
}

/// Events 1 and 2 accepted by the provider at 1002, event 3 waiting since 1010.
fn outbox(path: &Path) -> Connection {
    let mut conn = Connection::open(path).unwrap();
    schema::initialize(&conn).unwrap();
    let queue = |conn: &Connection, n: usize, at: f64| {
        let event_id = id(n);
        let item = Admission {
            event_id: &event_id,
            provenance: NOTIFY_PROVENANCE,
            severity: Severity::High,
            observed_at: at,
            test_event: false,
        };
        admit(conn, &item, at).unwrap();
    };
    queue(&conn, 1, 1000.0);
    queue(&conn, 2, 1000.0);
    let claim = claim_batch(&mut conn, 1000.0).unwrap().unwrap();
    let accepted = PublishOutcome::Accepted { message_id: Some("provider-message-id".into()) };
    finish_batch(&mut conn, &claim, &accepted, 1002.0).unwrap();
    queue(&conn, 3, 1010.0);
    conn
}

/// Issues a code for event `n` at 1000 and has the phone return it at 1020.
fn acknowledge(conn: &mut Connection, n: usize) {
    let c = ChallengeLedger::default().issue_challenge(conn, &id(n), 1000.0).unwrap();
    let receipt = HandsetReceipt {
        source: ReceiptSource::Handset,
        event_id: id(n).as_str().to_owned(),
        code: c.code,
        received_at: 1020.0,
    };
    let verdict = record_handset_receipt(conn, &receipt, 1020.0).unwrap();
    assert!(matches!(verdict, ReceiptVerdict::Acknowledged { .. }));
}

fn read_only(path: &Path) -> Connection {
    Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_ONLY).unwrap()
}

fn names(dir: &Path) -> Vec<String> {
    let mut out: Vec<String> =
        fs::read_dir(dir).unwrap().map(|e| e.unwrap().file_name().into_string().unwrap()).collect();
    out.sort();
    out
}

fn sample() -> Backlog {
    let conn = outbox(Path::new(":memory:"));
    project_from_databases(&conn, None, 1100.0).unwrap()
}

fn refusal(path: &Path) -> &'static str {
    write_backlog_snapshot_atomic(path, &sample()).unwrap_err().code()
}

// -------------------------------------------------------------- end to end

#[test]
fn the_outbox_and_the_ledger_become_one_owner_only_file() {
    let dir = private_dir();
    let (queue, ledger) = (dir.path().join("queue.sqlite"), dir.path().join("ack.sqlite"));
    drop(outbox(&queue));
    acknowledge(&mut Connection::open(&ledger).unwrap(), 2);
    let before = (fs::read(&queue).unwrap(), fs::read(&ledger).unwrap());

    let (queue_conn, ledger_conn) = (read_only(&queue), read_only(&ledger));
    let b = project_from_databases(&queue_conn, Some(&ledger_conn), 1100.0).unwrap();
    assert_eq!((b.total, b.counts.queued, b.counts.provider_accepted, b.counts.handset_acknowledged), (3, 1, 1, 1));
    assert_eq!(b.acknowledgements.accepted, 1);
    assert!(b.acknowledgements.refused.is_empty());

    let path = dir.path().join("backlog.json");
    write_backlog_snapshot_atomic(&path, &b).unwrap();
    let meta = fs::symlink_metadata(&path).unwrap();
    assert!(meta.is_file());
    assert_eq!(meta.mode() & 0o7777, 0o600);

    // What the console demands: these limits (`BACKLOG_JSON_LIMITS`) and canonical bytes.
    let limits = Limits {
        max_bytes: MAX_SUMMARY_BYTES,
        max_depth: 3,
        max_string_bytes: 64,
        max_container_items: MAX_RECENT,
        max_total_values: 1024,
        allow_floats: false,
    };
    let bytes = fs::read(&path).unwrap();
    let value = parse(&bytes, &limits).unwrap();
    assert_eq!(value, b.to_value());
    assert_eq!(value.to_canonical_string().into_bytes(), bytes);
    let text = String::from_utf8(bytes).unwrap();
    assert!(text.contains(r#""schema":"spudguard.notification-backlog.v1""#));
    assert!(text.contains(r#""phone_delivery_verified":false"#));
    assert!(text.contains(r#""handset_acknowledged":1"#));

    // Reading changed neither database, and no temporary or journal is left.
    drop((queue_conn, ledger_conn));
    assert_eq!((fs::read(&queue).unwrap(), fs::read(&ledger).unwrap()), before);
    assert_eq!(names(dir.path()), ["ack.sqlite", "backlog.json", "queue.sqlite"]);
}

#[test]
fn a_writable_connection_is_not_written_to_either() {
    let dir = private_dir();
    let queue = dir.path().join("queue.sqlite");
    let conn = outbox(&queue);
    let before = fs::read(&queue).unwrap();
    let changes = conn.total_changes();
    project_from_databases(&conn, Some(&conn), 1100.0).unwrap();
    assert_eq!((conn.total_changes(), conn.is_autocommit()), (changes, true));
    conn.execute_batch("PRAGMA query_only=ON").unwrap();
    project_from_databases(&conn, Some(&conn), 1100.0).unwrap();
    assert_eq!(fs::read(&queue).unwrap(), before);
}

#[test]
fn one_database_may_hold_both() {
    let dir = private_dir();
    let queue = dir.path().join("queue.sqlite");
    acknowledge(&mut outbox(&queue), 1);
    // The same connection, and a second one to the same file.
    let conn = read_only(&queue);
    let same = project_from_databases(&conn, Some(&conn), 1100.0).unwrap();
    assert_eq!(same.counts.handset_acknowledged, 1);
    assert_eq!(project_from_databases(&conn, Some(&read_only(&queue)), 1100.0).unwrap(), same);
    // Without the ledger the same outbox shows no acknowledgement.
    assert_eq!(project_from_databases(&conn, None, 1100.0).unwrap().counts.handset_acknowledged, 0);
}

#[test]
fn a_database_without_a_ledger_acknowledges_nothing_and_gets_no_table() {
    let conn = outbox(Path::new(":memory:"));
    let empty = Connection::open_in_memory().unwrap();
    let alone = project_from_databases(&conn, None, 1100.0).unwrap();
    for acks in [&empty, &conn] {
        assert_eq!(project_from_databases(&conn, Some(acks), 1100.0).unwrap(), alone);
        let tables: i64 = acks
            .query_row("SELECT count(*) FROM sqlite_schema WHERE name LIKE 'handset_ack%'", [], |r| r.get(0))
            .unwrap();
        assert_eq!(tables, 0);
    }
    // Initialized and still empty.
    handset_ack::initialize(&empty).unwrap();
    assert_eq!(project_from_databases(&conn, Some(&empty), 1100.0).unwrap(), alone);
}

#[test]
fn a_database_that_cannot_be_read_gives_no_summary() {
    let conn = outbox(Path::new(":memory:"));
    let empty = Connection::open_in_memory().unwrap();
    assert!(project_from_databases(&empty, None, 1100.0).is_err(), "no outbox");
    let broken = Connection::open_in_memory().unwrap();
    broken.execute_batch("CREATE TABLE handset_ack_challenges(x); CREATE TABLE handset_ack_counters(x)").unwrap();
    assert!(project_from_databases(&conn, Some(&broken), 1100.0).is_err(), "not shown as unacknowledged");
}

#[test]
fn the_ledger_never_acknowledges_what_the_outbox_contradicts() {
    let dir = private_dir();
    let mut acks = Connection::open(dir.path().join("ack.sqlite")).unwrap();
    // 3 was never sent; 9 (a probe, say) is not in the outbox.
    acknowledge(&mut acks, 3);
    acknowledge(&mut acks, 9);
    let b = project_from_databases(&outbox(Path::new(":memory:")), Some(&acks), 1100.0).unwrap();
    assert_eq!((b.counts.handset_acknowledged, b.acknowledgements.accepted), (0, 0));
    let refused: Vec<_> = b.acknowledgements.refused.into_iter().collect();
    assert_eq!(refused, [("record_not_acknowledgeable", 1), ("unknown_notification", 1)]);
    assert!(b.recent.iter().all(|r| r.state != DeliveryState::HandsetAcknowledged));
}

#[test]
fn more_of_everything_than_fits_stays_within_the_bounds() {
    let conn = Connection::open_in_memory().unwrap();
    schema::initialize(&conn).unwrap();
    handset_ack::initialize(&conn).unwrap();
    conn.execute("INSERT INTO notification_batches VALUES('b',1001.0,1031.0,'provider_accepted','[]',1002.0)", [])
        .unwrap();
    for n in 0..400 {
        conn.execute(
            "INSERT INTO notifications(event_id,severity,state,created,next_attempt,attempts,attempted,published,\
             batch_id) VALUES(?1,'critical','published',1000.0,1000.0,1,1001.0,1002.0,'b')",
            [id(n).as_str()],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO handset_ack_challenges(event_id,salt,digest,issued_at,expires_at,state,received_at) \
             VALUES(?1,?2,?3,1000.0,2000.0,'consumed',1020.0)",
            params![id(n).as_str(), [7u8; 16], [7u8; 32]],
        )
        .unwrap();
    }
    let b = project_from_databases(&conn, Some(&conn), 1100.0).unwrap();
    assert_eq!((b.total, b.recent.len(), b.truncated), (400, MAX_RECENT, 400 - MAX_RECENT as u64));
    assert_eq!(b.counts.handset_acknowledged, backlog::MAX_CHALLENGES as u64);
    let dir = private_dir();
    let path = dir.path().join("backlog.json");
    write_backlog_snapshot_atomic(&path, &b).unwrap();
    assert!(fs::metadata(&path).unwrap().len() <= MAX_SUMMARY_BYTES as u64);
}

// ----------------------------------------------------------------- writing

#[test]
fn a_new_summary_replaces_the_old_one_whole() {
    let dir = private_dir();
    let path = dir.path().join("backlog.json");
    let mut b = sample();
    write_backlog_snapshot_atomic(&path, &b).unwrap();
    let first = fs::metadata(&path).unwrap().ino();
    b.observed_at = Some(1200);
    write_backlog_snapshot_atomic(&path, &b).unwrap();
    assert_eq!(fs::read(&path).unwrap(), b.canonical().into_bytes());
    let meta = fs::metadata(&path).unwrap();
    assert_ne!(meta.ino(), first, "a rename, not a rewrite in place");
    assert_eq!(meta.mode() & 0o7777, 0o600);
    assert_eq!(names(dir.path()), ["backlog.json"]);
}

#[test]
fn a_summary_over_the_budget_is_not_written() {
    let dir = private_dir();
    let path = dir.path().join("backlog.json");
    let good = sample();
    write_backlog_snapshot_atomic(&path, &good).unwrap();
    let mut big = good.clone();
    let record = big.recent[0].clone();
    big.recent.resize(MAX_SUMMARY_BYTES / 64, record);
    assert!(big.canonical().len() > MAX_SUMMARY_BYTES);
    let error = write_backlog_snapshot_atomic(&path, &big).unwrap_err();
    assert_eq!(error.code(), "notification_snapshot_budget");
    assert_eq!(fs::read(&path).unwrap(), good.canonical().into_bytes(), "the old one stays");
}

#[test]
fn only_a_plain_absolute_path_is_accepted() {
    let dir = private_dir();
    for path in ["backlog.json", "./backlog.json", "", "/", "/.."] {
        assert_eq!(refusal(Path::new(path)), "notification_snapshot_path", "{path}");
    }
    fs::create_dir(dir.path().join("sub")).unwrap();
    mode(&dir.path().join("sub"), 0o700);
    assert_eq!(refusal(&dir.path().join("sub/../backlog.json")), "notification_snapshot_path");
    assert_eq!(refusal(&Path::new("/").join("x".repeat(5000))), "notification_snapshot_path");
    assert_eq!(names(dir.path()), ["sub"]);
}

#[test]
fn the_directory_must_exist_and_be_this_users_alone() {
    let dir = private_dir();
    assert_eq!(refusal(&dir.path().join("absent/backlog.json")), "db_missing");
    assert!(!dir.path().join("absent").exists(), "not created");
    let sub = dir.path().join("sub");
    fs::create_dir(&sub).unwrap();
    for bits in [0o755, 0o750, 0o701, 0o770, 0o777] {
        mode(&sub, bits);
        assert_eq!(refusal(&sub.join("backlog.json")), "directory_permissions", "{bits:o}");
    }
    assert!(names(&sub).is_empty());
    mode(&sub, 0o700);
    write_backlog_snapshot_atomic(&sub.join("backlog.json"), &sample()).unwrap();
    // A file where the directory should be.
    assert!(write_backlog_snapshot_atomic(&sub.join("backlog.json/x.json"), &sample()).is_err());
}

#[test]
fn no_directory_on_the_way_may_be_a_symbolic_link() {
    let dir = private_dir();
    let real = dir.path().join("real");
    fs::create_dir_all(real.join("inner")).unwrap();
    mode(&real, 0o700);
    mode(&real.join("inner"), 0o700);
    let link = dir.path().join("link");
    symlink(&real, &link).unwrap();
    assert_eq!(refusal(&link.join("backlog.json")), "symbolic_path_refused");
    assert_eq!(refusal(&link.join("inner/backlog.json")), "symbolic_path_refused");
    assert_eq!(names(&real), ["inner"]);
    assert!(names(&real.join("inner")).is_empty());
}

#[test]
fn the_file_must_be_absent_or_this_users_alone() {
    let dir = private_dir();
    let path = dir.path().join("backlog.json");
    let target = dir.path().join("target");
    fs::write(&target, b"precious").unwrap();
    mode(&target, 0o600);
    // A link to a file, a link to nothing, and a link written with a slash behind it.
    symlink(&target, &path).unwrap();
    assert_eq!(refusal(&path), "symbolic_path_refused");
    assert_eq!(refusal(&dir.path().join("backlog.json/")), "symbolic_path_refused");
    assert_eq!(fs::read(&target).unwrap(), b"precious");
    assert!(fs::symlink_metadata(&path).unwrap().file_type().is_symlink());
    fs::remove_file(&path).unwrap();
    symlink(dir.path().join("nothing"), &path).unwrap();
    assert_eq!(refusal(&path), "symbolic_path_refused");
    assert!(!dir.path().join("nothing").exists());
    fs::remove_file(&path).unwrap();

    fs::create_dir(&path).unwrap();
    assert_eq!(refusal(&path), "not_regular_file");
    fs::remove_dir(&path).unwrap();
    fs::hard_link(&target, &path).unwrap();
    assert_eq!(refusal(&path), "file_hard_linked");
    fs::remove_file(&path).unwrap();
    fs::write(&path, b"{}").unwrap();
    mode(&path, 0o644);
    assert_eq!(refusal(&path), "file_permissions");
    assert_eq!(names(dir.path()), ["backlog.json", "target"]);
}
