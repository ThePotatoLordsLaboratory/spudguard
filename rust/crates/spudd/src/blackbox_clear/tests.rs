use super::*;
use std::os::unix::fs::PermissionsExt;

const HOUR: i64 = 3_600_000;
const NOW: i64 = 100 * HOUR;

fn private_dir() -> tempfile::TempDir {
    tempfile::Builder::new().permissions(std::fs::Permissions::from_mode(0o700)).tempdir().unwrap()
}

fn dev() -> DeviceId {
    DeviceId::from_bytes([7; 32])
}

/// A store holding a device with a heartbeat every ten minutes over the last two days, the
/// seal of segment 4 two days ago, and every record decided.
fn store() -> Connection {
    let c = Connection::open_in_memory().unwrap();
    c.execute_batch(
        "CREATE TABLE agent_devices(device TEXT PRIMARY KEY);
         CREATE TABLE agent_records(id INTEGER PRIMARY KEY, device TEXT NOT NULL, stored REAL NOT NULL);
         CREATE TABLE agent_decisions(record INTEGER PRIMARY KEY, device TEXT NOT NULL, outcome TEXT NOT NULL, observed_ms INTEGER);
         CREATE TABLE agent_decide_state(id INTEGER PRIMARY KEY CHECK(id=1), position INTEGER NOT NULL);",
    )
    .unwrap();
    crate::blackbox_pull::ensure_side_tables(&c).unwrap();
    let d = dev().to_string();
    c.execute("INSERT INTO agent_devices(device) VALUES(?1)", [&d]).unwrap();
    c.execute("INSERT INTO agent_records(id, device, stored) VALUES(1, ?1, 1.0)", [&d]).unwrap();
    c.execute("INSERT INTO agent_decide_state(id, position) VALUES(1, 1)", []).unwrap();
    let mut seq = 10;
    let mut at = NOW - 52 * HOUR;
    while at <= NOW {
        c.execute(
            "INSERT INTO agent_blackbox_checkpoints(device, received_ms, record_id, box_epoch, seq, head, first_segment, \
             newest_ms, used_mib, cap_mib, segments, state, cause, mode) \
             VALUES(?1,?2,0,'0123456789abcdef',?3,?4,2,?2,10,5120,6,'recording',NULL,'keep')",
            params![d, at, seq, format!("{seq:032x}")],
        )
        .unwrap();
        seq += 1;
        at += 10 * 60_000;
    }
    c.execute(
        "INSERT INTO agent_blackbox_seals(device, box_epoch, segment, chain, chain_seq, newest_ms, received_ms) \
         VALUES(?1,'0123456789abcdef',4,?2,12,?3,?3)",
        params![d, "ab".repeat(32), NOW - 48 * HOUR],
    )
    .unwrap();
    c
}

fn req() -> ClearRequest {
    ClearRequest {
        device: dev(),
        through_segment: 4,
        lifetime_ms: 15 * 60_000,
        keep_newest_ms: DEFAULT_KEEP_NEWEST_MS,
        heartbeat_max_age_ms: DEFAULT_HEARTBEAT_MAX_AGE_MS,
        checkpoint_gap_ms: DEFAULT_CHECKPOINT_GAP_MS,
    }
}

fn failed(plan: &Plan) -> Vec<&'static str> {
    plan.checks.iter().filter(|c| !c.passed).map(|c| c.code).collect()
}

#[test]
fn a_ticket_is_issued_only_when_every_check_passes_and_its_row_comes_first() {
    // The issuing path, with the proof of B-2 stood in (tests only); see the test below for
    // the refusal every clear gets in this build.
    TEST_PROOF.with(|p| p.set(true));
    let state = private_dir();
    let inbox = private_dir();
    let (public, id) = make_key(state.path()).unwrap();
    assert_eq!(make_key(state.path()).unwrap(), (public.clone(), id.clone()), "the key is made once");
    let c = store();
    let dry = check(&c, &req(), &id, NOW).unwrap();
    assert!(dry.passed(), "{:?}", failed(&dry));
    assert!(std::fs::read_dir(inbox.path()).unwrap().next().is_none(), "a dry run issues nothing");
    let (plan, ticket) = issue(&c, state.path(), inbox.path(), &req(), NOW).unwrap();
    let ticket = ticket.unwrap();
    assert!(plan.passed());
    ticket.verify(&public, &dev(), NOW + 1).unwrap();
    assert_eq!((ticket.body.from_segment, ticket.body.through_segment, ticket.body.ticket_no), (2, 4, 1));
    assert_eq!(ticket.body.expires_ms - ticket.body.issued_ms, 15 * 60_000);
    let row: (String, i64) = c
        .query_row("SELECT state, ticket_no FROM agent_blackbox_clears WHERE request_id=?1", [&ticket.body.request_id], |r| {
            Ok((r.get(0)?, r.get(1)?))
        })
        .unwrap();
    assert_eq!(row, ("pending".into(), 1));
    assert!(inbox.path().join(format!("{}.clear.json", dev())).exists());
    // A second ticket while the first is pending is refused.
    assert_eq!(issue(&c, state.path(), inbox.path(), &req(), NOW).unwrap_err().code(), "clear_pending");
}

#[test]
fn each_failed_check_refuses_with_its_own_code() {
    TEST_PROOF.with(|p| p.set(true));
    let id = "0123456789abcdef";
    let d = dev().to_string();
    type Spoil = Box<dyn Fn(&Connection)>;
    let cases: Vec<(&str, Spoil, i64)> = vec![
        (
            "clear_case_names_device",
            Box::new(|c| {
                c.execute(
                    "INSERT INTO agent_decisions(record, device, outcome, observed_ms) VALUES(1, ?1, 'would_be_case', ?2)",
                    params![dev().to_string(), NOW - 2 * HOUR],
                )
                .unwrap();
            }),
            NOW,
        ),
        (
            "clear_undecided",
            Box::new(|c| {
                c.execute("INSERT INTO agent_records(id, device, stored) VALUES(2, ?1, 2.0)", [dev().to_string()]).unwrap();
            }),
            NOW,
        ),
        ("clear_heartbeat_stale", Box::new(|_| {}), NOW + HOUR),
        (
            "clear_held",
            Box::new(|c| set_hold(c, &dev(), Some("case review"), NOW).unwrap()),
            NOW,
        ),
        (
            "clear_pull_pending",
            Box::new(|c| {
                c.execute(
                    "INSERT INTO agent_blackbox_pulls(pull_id, device, case_id, from_ms, to_ms, sources, max_records, max_bytes, \
                     state, created_ms, updated_ms) VALUES('p1', ?1, 'c', 0, 1, 'net', 1, 16384, 'pending', 0, 0)",
                    [dev().to_string()],
                )
                .unwrap();
            }),
            NOW,
        ),
        (
            "clear_checkpoints",
            Box::new(|c| {
                // A replayed head: an older sequence after a newer one.
                c.execute(
                    "UPDATE agent_blackbox_checkpoints SET seq=5 WHERE id=(SELECT id FROM agent_blackbox_checkpoints \
                     ORDER BY received_ms LIMIT 1 OFFSET 20)",
                    [],
                )
                .unwrap();
            }),
            NOW,
        ),
        (
            "clear_too_recent",
            Box::new(|c| {
                c.execute("UPDATE agent_blackbox_seals SET newest_ms=?1", [NOW - HOUR]).unwrap();
            }),
            NOW,
        ),
    ];
    for (code, setup, now) in cases {
        let c = store();
        setup(&c);
        let plan = check(&c, &req(), id, now).unwrap();
        assert!(!plan.passed(), "{code}");
        assert!(plan.body.is_none());
        assert!(failed(&plan).contains(&code), "{code}: {:?}", failed(&plan));
    }
    let _ = d;
    // A segment the sensor never reported sealed cannot be named.
    let c = store();
    let mut r = req();
    r.through_segment = 9;
    assert!(failed(&check(&c, &r, id, NOW).unwrap()).contains(&"clear_seal_unknown"));
    TEST_PROOF.with(|p| p.set(false));
}

/// B-2: in this build every clear is refused, with a reason that says its proof is not built,
/// in a dry run and when issuing: no ticket, no file, no row, no mark. The hold check still
/// runs when the proof is simulated, and the key and the hold
/// work as before.
#[test]
fn a_heartbeat_dated_ahead_of_now_is_not_recent() {
    TEST_PROOF.with(|p| p.set(true));
    for (ahead, recent) in [(60_000, true), (60_001, false), (30 * 24 * HOUR, false)] {
        let c = store();
        c.execute("UPDATE agent_blackbox_checkpoints SET received_ms=?1 WHERE received_ms=?2", [NOW + ahead, NOW]).unwrap();
        let plan = check(&c, &req(), "key", NOW).unwrap();
        assert_eq!(!failed(&plan).contains(&"clear_heartbeat_stale"), recent, "{ahead}");
    }
}

#[test]
fn a_settled_ticket_is_removed_and_nothing_but_a_plain_bounded_file_is_read() {
    TEST_PROOF.with(|p| p.set(true));
    let state = private_dir();
    let inbox = private_dir();
    make_key(state.path()).unwrap();
    let c = store();
    let (_, ticket) = issue(&c, state.path(), inbox.path(), &req(), NOW).unwrap();
    let request = ticket.unwrap().body.request_id;
    let device = dev().to_string();
    let path = inbox.path().join(format!("{device}.clear.json"));
    remove_clear_ticket(inbox.path(), &device, "another");
    assert!(path.exists());
    // A link to the ticket is not followed, and a pipe in its place is not waited on.
    let kept = inbox.path().join("kept");
    std::fs::rename(&path, &kept).unwrap();
    std::os::unix::fs::symlink(&kept, &path).unwrap();
    remove_clear_ticket(inbox.path(), &device, &request);
    assert!(std::fs::symlink_metadata(&path).is_ok());
    std::fs::remove_file(&path).unwrap();
    std::fs::rename(&kept, &path).unwrap();
    remove_clear_ticket(inbox.path(), &device, &request);
    assert!(!path.exists());
    assert!(std::process::Command::new("mkfifo").arg(&path).status().unwrap().success());
    remove_clear_ticket(inbox.path(), &device, &request);
    assert!(std::fs::symlink_metadata(&path).is_ok());
}

#[test]
fn every_clear_is_refused_until_its_proof_is_built() {
    TEST_PROOF.with(|p| p.set(false));
    let state = private_dir();
    let inbox = private_dir();
    let (public, id) = make_key(state.path()).unwrap();
    assert_eq!(make_key(state.path()).unwrap(), (public, id.clone()));
    let c = store();
    let dry = check(&c, &req(), &id, NOW).unwrap();
    assert_eq!(failed(&dry), [CLEAR_UNPROVEN]);
    assert_eq!(CLEAR_UNPROVEN, "clear_unavailable_unproven");
    assert!(dry.body.is_none());
    let (plan, ticket) = issue(&c, state.path(), inbox.path(), &req(), NOW).unwrap();
    assert!(ticket.is_none());
    assert_eq!(failed(&plan), [CLEAR_UNPROVEN]);
    assert!(std::fs::read_dir(inbox.path()).unwrap().next().is_none());
    let rows: i64 = c.query_row("SELECT count(*) FROM agent_blackbox_clears", [], |r| r.get(0)).unwrap();
    let marks: i64 = c.query_row("SELECT count(*) FROM agent_blackbox_clear_mark", [], |r| r.get(0)).unwrap();
    assert_eq!((rows, marks), (0, 0));
    // The hold is set, shown and released as before.
    set_hold(&c, &dev(), Some("case review"), NOW).unwrap();
    TEST_PROOF.with(|p| p.set(true));
    assert!(failed(&check(&c, &req(), &id, NOW).unwrap()).contains(&"clear_held"));
    TEST_PROOF.with(|p| p.set(false));
    set_hold(&c, &dev(), None, NOW).unwrap();
    assert_eq!(failed(&check(&c, &req(), &id, NOW).unwrap()), [CLEAR_UNPROVEN]);
}
