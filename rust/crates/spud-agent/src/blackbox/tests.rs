use super::*;
use crate::spool::Limits as SpoolLimits;
use spud_wire::clear::{
    CLEAR_TICKET_SCHEMA, ClearTicketBody, SigningKey, clear_key_id, clear_public_key_hex, sign_clear_ticket,
};
use std::sync::{
    Arc,
    atomic::{AtomicU64, Ordering},
};

pub(super) const DEV: DeviceId = DeviceId::from_bytes([5; 32]);

pub(super) fn ev(src: Source, route: Route, ts: i64, n: i64) -> AgentEvent {
    let data = Map::from([("n".into(), Value::from(n)), ("collector_id".into(), Value::from("test"))]);
    AgentEvent::build_at(src, route, Some(ts), ts, data).unwrap()
}

fn req(id: &str, from: i64, to: i64, sources: &[&str], max_rec: i64, max_bytes: i64) -> BlackboxPullRequest {
    BlackboxPullRequest {
        pull_id: id.into(),
        case_id: "case-1".into(),
        from_ms: from,
        to_ms: to,
        sources: sources.iter().map(|s| (*s).to_owned()).collect(),
        max_records: max_rec,
        max_bytes,
        expires_ms: 0,
    }
}

/// A state database whose latest session's manager said it stores box records (B-4).
pub(super) fn state_db(dir: &Path) -> spud_store::Db {
    let db = crate::state::open_state(dir, 0).unwrap();
    set_peer_supported(&db, true).unwrap();
    db
}

pub(super) fn plenty() -> FreeSpaceFn {
    Box::new(|_| Ok(FreeSpace { avail: 1 << 40, total: 1 << 41 }))
}

pub(super) fn spool(db: &Connection) -> SpoolSink<'_> {
    SpoolSink::new(db, DEV, 1, spud_proto::digest::sha256_hex(b"p"), SpoolLimits::default()).unwrap()
}

/// (source, data) of every spooled record, in order.
pub(super) fn spooled(db: &Connection) -> Vec<(String, Map)> {
    let mut st = db.prepare("SELECT source,body FROM spool ORDER BY seq").unwrap();
    st.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, Vec<u8>>(1)?)))
        .unwrap()
        .map(|r| {
            let (src, body) = r.unwrap();
            let v = spud_proto::strict::parse(&body, &Limits::EVENT).unwrap();
            (src, v.get("body").unwrap().get("data").unwrap().as_object().unwrap().clone())
        })
        .collect()
}

fn event_ids(db: &Connection) -> Vec<String> {
    let mut st = db.prepare("SELECT event_id FROM spool ORDER BY seq").unwrap();
    st.query_map([], |r| r.get::<_, String>(0)).unwrap().map(Result::unwrap).collect()
}

fn s(m: &Map, k: &str) -> String {
    m.get(k).and_then(Value::as_str).unwrap_or_default().to_owned()
}

/// A box with small segments, filled with `n` journal records one millisecond apart from
/// `t0`, each flushed into its own member, sealed every `per_seg` records.
fn filled(dir: &Path, db: &Connection, cfg: BlackboxConfig, n: i64, t0: i64) -> Blackbox {
    let mut bb = proof_fixture_open(dir, cfg, db, t0);
    bb.set_free_space_probe(plenty());
    for i in 0..n {
        bb.append(&[ev(Source::Journal, Route::RetainOnly, t0 + i, i)], t0 + i).unwrap();
        bb.flush(t0 + i).unwrap();
    }
    bb
}

#[test]
fn config_validates_and_narrow_refuses_every_escalation() {
    let key = clear_public_key_hex(&SigningKey::from_bytes(&[3; 32]));
    let base = BlackboxConfig { clear_key: Some(key.clone()), ..Default::default() };
    base.validate().unwrap();
    assert_eq!(base.max_bytes, 5 * 1024 * 1024 * 1024, "D6: the 5 GiB cap stays");
    assert_eq!(base.on_full, OnFull::KeepOldest, "D6: keeping the oldest is the default");
    type Escalation = Box<dyn Fn(&mut BlackboxConfig)>;
    let escalations: Vec<Escalation> = vec![
        Box::new(|c| c.allow_pull = true),
        Box::new(|c| c.clear_key = None),
        Box::new(|c| c.clear_key = Some(clear_public_key_hex(&SigningKey::from_bytes(&[4; 32])))),
        Box::new(|c| c.on_full = OnFull::OverwriteOldest),
        Box::new(|c| c.report_percent = 70),
        Box::new(|c| c.max_bytes += 1),
        Box::new(|c| c.min_free_bytes -= 1),
        Box::new(|c| c.max_pull_window_seconds += 1),
    ];
    for (i, f) in escalations.iter().enumerate() {
        let mut cand = base.clone();
        f(&mut cand);
        assert_eq!(base.narrow(&cand).unwrap_err().code(), "policy_escalation", "escalation {i}");
    }
    let mut tighter = base.clone();
    tighter.max_pull_records = 100;
    tighter.allowed_pull_sources = vec!["net".into()];
    tighter.report_percent = 90;
    base.narrow(&tighter).unwrap();

    for bad in [
        BlackboxConfig { allowed_pull_sources: vec!["/etc/shadow".into()], ..Default::default() },
        BlackboxConfig { report_percent: 49, ..Default::default() },
        BlackboxConfig { report_percent: 96, ..Default::default() },
        BlackboxConfig { clear_key: Some("00".repeat(32)), ..Default::default() },
    ] {
        assert_eq!(bad.validate().unwrap_err().code(), "blackbox_config");
    }
    // D2's age setting is gone (D6): a file that still names it is refused, not half-read.
    let old: Result<BlackboxConfig, _> = toml::from_str("max_age_seconds = 600");
    assert!(old.is_err());
}

#[test]
fn effective_floor_is_the_smaller_of_configured_and_a_tenth_never_under_256_mib() {
    let gib = 1024 * 1024 * 1024;
    assert_eq!(effective_floor(2 * gib, 100 * gib), 2 * gib);
    assert_eq!(effective_floor(2 * gib, 8 * gib), 8 * gib / 100 * 10);
    assert_eq!(effective_floor(2 * gib, gib), FLOOR_MINIMUM_BYTES);
}

#[test]
fn at_the_cap_the_box_keeps_the_oldest_drops_the_newest_and_counts_them() {
    let dir = crate::state::testutil::tmpdir();
    let db = state_db(dir.path());
    let mut bb = Blackbox::open(dir.path(), BlackboxConfig::default(), &db).unwrap();
    bb.set_free_space_probe(plenty());
    bb.set_test_caps(Some(2_000), Some(600), Some(0));
    assert_eq!(bb.state(), STATE_RECORDING);
    let mut seen_wanted = false;
    for i in 0..60i64 {
        bb.append(&[ev(Source::Journal, Route::RetainOnly, 1_000 + i, i)], 1_000 + i).unwrap();
        bb.flush(1_000 + i).unwrap();
        seen_wanted |= bb.state() == STATE_CLEAR_WANTED;
    }
    assert!(seen_wanted, "clear_wanted comes before the cap");
    let s = bb.summary();
    assert_eq!(s.state, STATE_FULL_WAITING);
    assert!(s.bytes <= 2_000, "{}", s.bytes);
    assert!(s.stats.dropped_full > 0);
    assert_eq!(s.first_segment, Some(1), "nothing was deleted to make room");
    assert_eq!(s.oldest_ms, Some(1_000), "the earliest evidence is kept");
    assert_eq!(s.records + s.stats.dropped_full, 60, "every record is either kept or counted");
    assert_eq!(s.removed(), 0);
    // Upkeep never deletes either.
    bb.tick(100 * 86_400_000).unwrap();
    assert_eq!(bb.summary().first_segment, Some(1));
    assert_eq!(bb.summary().oldest_ms, Some(1_000));
}

#[test]
fn overwrite_oldest_is_a_local_opt_in_and_each_overwrite_is_a_chain_entry() {
    let dir = crate::state::testutil::tmpdir();
    let db = state_db(dir.path());
    let cfg = BlackboxConfig { on_full: OnFull::OverwriteOldest, ..Default::default() };
    let mut bb = Blackbox::open(dir.path(), cfg, &db).unwrap();
    bb.set_free_space_probe(plenty());
    bb.set_test_caps(Some(2_000), Some(600), Some(0));
    for i in 0..60i64 {
        bb.append(&[ev(Source::Journal, Route::RetainOnly, 1_000 + i, i)], 1_000 + i).unwrap();
        bb.flush(1_000 + i).unwrap();
    }
    let s = bb.summary();
    assert_eq!(s.stats.dropped_full, 0);
    assert!(s.stats.overwritten_segments > 0);
    assert!(s.first_segment > Some(1));
    assert_eq!(s.stats.last_removal.as_deref(), Some("overwrite"));
    assert!(s.chain.seq > s.sealed_segments, "seals and overwrites are both entries");
}

/// A segment may be as large as the whole box. Making room then removes the open segment
/// itself, and the member it was made for goes into a new one instead of being lost.
#[test]
fn overwriting_the_only_segment_keeps_the_records_it_made_room_for() {
    let dir = crate::state::testutil::tmpdir();
    let db = state_db(dir.path());
    let cfg = BlackboxConfig { on_full: OnFull::OverwriteOldest, ..Default::default() };
    let mut bb = Blackbox::open(dir.path(), cfg, &db).unwrap();
    bb.set_free_space_probe(plenty());
    bb.set_test_caps(Some(2_000), Some(2_000), Some(0));
    for i in 0..60i64 {
        bb.append(&[ev(Source::Journal, Route::RetainOnly, 1_000 + i, i)], 1_000 + i).unwrap();
        bb.flush(1_000 + i).unwrap_or_else(|e| panic!("record {i} lost: {}", e.code()));
        assert_eq!(bb.summary().newest_ms, Some(1_000 + i), "record {i} is in the box");
    }
    let s = bb.summary();
    assert!(s.stats.overwritten_segments > 0);
    assert_eq!((s.stats.dropped_full, s.stats.dropped_paused), (0, 0));
    assert!(s.bytes <= 2_000, "{}", s.bytes);
}

#[test]
fn under_the_floor_recording_pauses_and_nothing_is_deleted() {
    let dir = crate::state::testutil::tmpdir();
    let db = state_db(dir.path());
    let mut bb = filled(dir.path(), &db, BlackboxConfig::default(), 5, 1_000);
    bb.set_test_caps(None, Some(600), Some(10_000_000));
    let avail = Arc::new(AtomicU64::new(1_000));
    let a = Arc::clone(&avail);
    bb.set_free_space_probe(Box::new(move |_| Ok(FreeSpace { avail: a.load(Ordering::Relaxed), total: 1 << 40 })));
    let before = bb.summary();
    bb.append(&[ev(Source::Net, Route::RetainOnly, 2_000, 99)], 2_000).unwrap();
    bb.flush(2_000).unwrap();
    let s = bb.summary();
    assert_eq!(s.state, STATE_PAUSED_FREE_SPACE);
    assert_eq!(s.pause_reason.as_deref(), Some("free_space"));
    assert_eq!(s.stats.dropped_paused, 1);
    assert_eq!((s.records, s.first_segment), (before.records, before.first_segment));
    avail.store(1 << 40, Ordering::Relaxed);
    bb.append(&[ev(Source::Net, Route::RetainOnly, 3_000, 100)], 3_000).unwrap();
    bb.flush(3_000).unwrap();
    assert_eq!(bb.summary().state, STATE_RECORDING);
}

#[test]
fn heartbeat_stays_under_200_bytes_at_its_largest() {
    let s = BlackboxSummary {
        state: STATE_PAUSED_FREE_SPACE,
        first_segment: Some(9_999_999),
        last_segment: Some(9_999_999),
        bytes: MAX_MAX_BYTES,
        max_bytes: MAX_MAX_BYTES,
        oldest_ms: Some(9_999_999_999_999),
        newest_ms: Some(9_999_999_999_999),
        segments: MAX_SEGMENTS as u64 * 2,
        chain: ChainState { seq: 99_999_999, head: "f".repeat(64), prev: "e".repeat(64) },
        ..Default::default()
    };
    let mut s = s;
    s.state = STATE_FULL_WAITING;
    s.cause = Some("segments".into());
    s.epoch = "0123456789abcdef".into();
    s.on_full = OnFull::OverwriteOldest;
    s.segment_limit = MAX_SEGMENTS as u64;
    let bytes = spud_proto::canonical::to_vec(&heartbeat_value(&s));
    assert!(bytes.len() < 200, "{} bytes: {}", bytes.len(), String::from_utf8_lossy(&bytes));
}

// ---- D6: clears ----

struct Clearing {
    key: SigningKey,
    dir: tempfile::TempDir,
}

impl Clearing {
    fn new() -> Self {
        Self { key: SigningKey::from_bytes(&[3; 32]), dir: crate::state::testutil::tmpdir() }
    }
    fn cfg(&self) -> BlackboxConfig {
        BlackboxConfig { clear_key: Some(clear_public_key_hex(&self.key)), ..Default::default() }
    }
    /// A ticket from the box's oldest sealed segment through `through`.
    fn ticket(&self, bb: &Blackbox, through: u64, no: i64) -> BlackboxClearTicket {
        sign_clear_ticket(self.body(bb, through, no), &self.key).unwrap()
    }
    fn body(&self, bb: &Blackbox, through: u64, no: i64) -> ClearTicketBody {
        let from = bb.manifest.segments.iter().find(|s| s.closed).map_or(1, |s| s.id);
        ClearTicketBody {
            schema: CLEAR_TICKET_SCHEMA.into(),
            key_id: clear_key_id(&clear_public_key_hex(&self.key)),
            device: DEV,
            box_epoch: bb.manifest.epoch.clone(),
            from_segment: from as i64,
            through_segment: through as i64,
            through_chain: bb.segment_chain(through).unwrap_or(&"0".repeat(64)).to_owned(),
            ticket_no: no,
            request_id: format!("{no:032x}"),
            issued_ms: 10_000,
            expires_ms: 10_000 + 3_600_000,
        }
    }
}

fn last_clear_result(db: &Connection) -> Map {
    spooled(db).into_iter().rev().find(|(_, d)| s(d, "kind") == CLEAR_RESULT_KIND).unwrap().1
}

fn segment_ids(bb: &Blackbox) -> Vec<u64> {
    bb.manifest.segments.iter().map(|s| s.id).collect()
}

fn files(bb: &Blackbox) -> Vec<u64> {
    let mut ids: Vec<u64> =
        fs::read_dir(bb.dir()).unwrap().filter_map(|e| parse_segment_id(e.unwrap().file_name().to_str()?)).collect();
    ids.sort_unstable();
    ids
}

#[test]
fn a_valid_ticket_clears_exactly_its_range_and_the_chain_continues() {
    let c = Clearing::new();
    let db = state_db(c.dir.path());
    let mut bb = filled(c.dir.path(), &db, c.cfg(), 40, 1_000);
    bb.set_test_caps(None, Some(600), Some(0));
    for i in 40..80 {
        bb.append(&[ev(Source::Journal, Route::RetainOnly, 1_000 + i, i)], 1_000 + i).unwrap();
        bb.flush(1_000 + i).unwrap();
    }
    let ids = segment_ids(&bb);
    assert!(ids.len() >= 4, "{ids:?}");
    let through = *ids.get(1).unwrap();
    let before = bb.summary().chain;
    let sp = spool(&db);
    stage_clear_ticket(c.dir.path(), &c.ticket(&bb, through, 1)).unwrap();
    bb.accept_clear(&db, &sp, &DEV, 20_000).unwrap();
    let r = last_clear_result(&db);
    assert_eq!((s(&r, "status"), s(&r, "reason")), ("completed".into(), "ok".into()));
    assert_eq!(segment_ids(&bb), ids.iter().copied().filter(|i| *i > through).collect::<Vec<_>>());
    assert_eq!(files(&bb), segment_ids(&bb), "exactly the cleared files are gone");
    let after = bb.summary().chain;
    assert_eq!(after.seq, before.seq + 1, "the clear is one chain entry");
    assert_eq!(after.prev, before.head, "the chain continues from the head the manager saw");
    assert_eq!(bb.summary().stats.cleared_segments, 2);
    assert!(!dir_has(c.dir.path(), INBOX_CLEAR_FILE));
}

fn dir_has(state: &Path, name: &str) -> bool {
    state.join(BLACKBOX_DIR).join(name).exists()
}

#[test]
fn every_bad_ticket_is_refused_with_its_code_and_nothing_is_deleted() {
    let c = Clearing::new();
    let db = state_db(c.dir.path());
    let mut bb = filled(c.dir.path(), &db, c.cfg(), 30, 1_000);
    bb.set_test_caps(None, Some(600), Some(0));
    for i in 30..60 {
        bb.append(&[ev(Source::Journal, Route::RetainOnly, 1_000 + i, i)], 1_000 + i).unwrap();
        bb.flush(1_000 + i).unwrap();
    }
    let sp = spool(&db);
    let ids = segment_ids(&bb);
    let through = *ids.first().unwrap();
    // One valid clear first, so ticket number 5 is used.
    stage_clear_ticket(c.dir.path(), &c.ticket(&bb, through, 5)).unwrap();
    bb.accept_clear(&db, &sp, &DEV, 20_000).unwrap();
    assert_eq!(s(&last_clear_result(&db), "reason"), "ok");
    let ids = segment_ids(&bb);
    let next = *ids.first().unwrap();

    let other = SigningKey::from_bytes(&[4; 32]);
    let good = c.ticket(&bb, next, 6);
    let mut forged = good.clone();
    forged.signature = sign_clear_ticket(good.body.clone(), &other).unwrap().signature;
    let mut wrong_dev = good.body.clone();
    wrong_dev.device = DeviceId::from_bytes([6; 32]);
    let mut wrong_chain = good.body.clone();
    wrong_chain.through_chain = "a".repeat(64);
    let mut wrong_epoch = good.body.clone();
    wrong_epoch.box_epoch = "fedcba9876543210".into();
    let mut wrong_from = good.body.clone();
    wrong_from.from_segment += 1;
    wrong_from.through_segment = wrong_from.through_segment.max(wrong_from.from_segment);
    let mut wrong_key_id = good.body.clone();
    wrong_key_id.key_id = clear_key_id(&clear_public_key_hex(&other));
    let cases: Vec<(BlackboxClearTicket, i64, &str)> = vec![
        (forged, 20_000, "clear_signature"),
        (sign_clear_ticket(wrong_dev, &c.key).unwrap(), 20_000, "clear_device"),
        (good.clone(), 10_000 + 3_600_000, "clear_expired"),
        (c.ticket(&bb, next, 5), 20_000, "clear_replayed"),
        (c.ticket(&bb, next, 4), 20_000, "clear_replayed"),
        (sign_clear_ticket(wrong_chain, &c.key).unwrap(), 20_000, "clear_chain_mismatch"),
        (sign_clear_ticket(wrong_epoch, &c.key).unwrap(), 20_000, "clear_epoch"),
        (sign_clear_ticket(wrong_from, &c.key).unwrap(), 20_000, "clear_bounds"),
        (sign_clear_ticket(wrong_key_id, &c.key).unwrap(), 20_000, "clear_key_id"),
    ];
    for (ticket, now, code) in cases {
        stage_clear_ticket(c.dir.path(), &ticket).unwrap();
        bb.accept_clear(&db, &sp, &DEV, now).unwrap();
        let r = last_clear_result(&db);
        assert_eq!((s(&r, "status"), s(&r, "reason")), ("refused".into(), code.into()));
        assert_eq!(segment_ids(&bb), ids, "{code}: nothing deleted");
        assert_eq!(files(&bb), ids, "{code}: nothing deleted");
    }
    drop(bb);
    // A missing key refuses everything, even a ticket that is otherwise good.
    let mut no_key = Blackbox::open(c.dir.path(), BlackboxConfig::default(), &db).unwrap();
    stage_clear_ticket(c.dir.path(), &good).unwrap();
    no_key.accept_clear(&db, &sp, &DEV, 20_000).unwrap();
    assert_eq!(s(&last_clear_result(&db), "reason"), "clear_no_key");
    assert_eq!(segment_ids(&no_key), ids);
    assert_eq!(no_key.summary().stats.clears_refused, 10);
}

fn clearing_box(c: &Clearing, db: &Connection) -> Blackbox {
    clearing_box_with_config(c, db, c.cfg())
}

fn clearing_box_with_config(c: &Clearing, db: &Connection, config: BlackboxConfig) -> Blackbox {
    let mut bb = filled(c.dir.path(), db, config, 30, 1_000);
    bb.set_test_caps(None, Some(600), Some(0));
    for i in 30..60 {
        bb.append(&[ev(Source::Journal, Route::RetainOnly, 1_000 + i, i)], 1_000 + i).unwrap();
        bb.flush(1_000 + i).unwrap();
    }
    bb
}

#[test]
fn a_crash_at_each_step_of_a_clear_is_finished_by_the_same_intent() {
    for crash in [CrashAt::Intent, CrashAt::FirstUnlink, CrashAt::Unlinks] {
        let c = Clearing::new();
        let db = state_db(c.dir.path());
        let mut bb = clearing_box(&c, &db);
        let ids = segment_ids(&bb);
        let through = *ids.get(2).unwrap();
        let ticket = c.ticket(&bb, through, 1);
        let seq = bb.manifest.chain.seq;
        bb.crash_at = Some(crash);
        assert_eq!(bb.check_and_clear(&ticket, &DEV, 20_000).unwrap_err(), "test_crash");
        super::crash(bb); // no clean stop
        // The ticket expires before the sensor is back: the accepted intent still finishes.
        let mut bb = Blackbox::open(c.dir.path(), c.cfg(), &db).unwrap();
        bb.set_free_space_probe(plenty());
        let kept: Vec<u64> = ids.iter().copied().filter(|i| *i > through).collect();
        assert_eq!(segment_ids(&bb), kept, "{crash:?}");
        assert_eq!(files(&bb), kept, "{crash:?}");
        assert_eq!(bb.manifest.chain.seq, seq + 1, "{crash:?}: exactly one clear entry");
        assert_eq!(bb.summary().stats.lost_segments, 0, "{crash:?}: an intent explains the cut");
        assert!(!dir_has(c.dir.path(), CLEAR_INTENT_FILE));
        // The same ticket again, after its expiry, only reports the earlier result.
        let sp = spool(&db);
        stage_clear_ticket(c.dir.path(), &ticket).unwrap();
        bb.accept_clear(&db, &sp, &DEV, 10_000 + 3_600_000 + 1).unwrap();
        let r = last_clear_result(&db);
        assert_eq!((s(&r, "status"), s(&r, "reason")), ("completed".into(), "already_applied".into()));
        assert_eq!(bb.manifest.chain.seq, seq + 1, "{crash:?}: the rerun changes nothing");
        assert_eq!(segment_ids(&bb), kept);
    }
}

#[test]
fn a_segment_missing_without_an_intent_is_a_loss_entry_and_is_reported() {
    let c = Clearing::new();
    let db = state_db(c.dir.path());
    let bb = clearing_box(&c, &db);
    let ids = segment_ids(&bb);
    let victim = *ids.get(1).unwrap();
    let seq = bb.manifest.chain.seq;
    let dir = bb.dir().to_path_buf();
    drop(bb);
    fs::remove_file(dir.join(segment_file_name(victim))).unwrap();
    let mut bb = Blackbox::open(c.dir.path(), c.cfg(), &db).unwrap();
    assert_eq!(bb.manifest.chain.seq, seq + 1, "one loss entry");
    assert_eq!(bb.summary().stats.lost_segments, 1);
    let sp = spool(&db);
    bb.report(&sp, 30_000).unwrap();
    let loss = spooled(&db).into_iter().find(|(_, d)| s(d, "kind") == LOSS_KIND).unwrap().1;
    assert_eq!((s(&loss, "reason"), loss.get("from_segment").and_then(Value::as_i64)), ("missing".into(), Some(victim as i64)));
}

#[test]
fn a_clear_overlapping_a_running_pull_is_refused_and_changes_nothing() {
    let c = Clearing::new();
    let db = state_db(c.dir.path());
    let cfg = BlackboxConfig { allow_pull: true, stage_records_per_turn: 1, ..c.cfg() };
    let mut bb = filled(c.dir.path(), &db, cfg, 30, 1_000);
    bb.set_test_caps(None, Some(600), Some(0));
    for i in 30..60 {
        bb.append(&[ev(Source::Journal, Route::RetainOnly, 1_000 + i, i)], 1_000 + i).unwrap();
        bb.flush(1_000 + i).unwrap();
    }
    let sp = spool(&db);
    stage_inbox_request(c.dir.path(), &req("pull-x", 0, 9_000, &["journal"], 100, 1 << 20)).unwrap();
    bb.accept_inbox(&db, &sp, 9_500).unwrap();
    bb.step_pull(&db, &sp, 9_600).unwrap();
    assert!(bb.summary().pull_active);
    let ids = segment_ids(&bb);
    stage_clear_ticket(c.dir.path(), &c.ticket(&bb, *ids.get(1).unwrap(), 1)).unwrap();
    bb.accept_clear(&db, &sp, &DEV, 20_000).unwrap();
    assert_eq!(s(&last_clear_result(&db), "reason"), "clear_pull_active");
    assert_eq!(segment_ids(&bb), ids);
}

#[test]
fn a_local_clear_is_a_chain_entry_and_is_reported() {
    let c = Clearing::new();
    let db = state_db(c.dir.path());
    let mut bb = filled(c.dir.path(), &db, BlackboxConfig::default(), 30, 1_000);
    bb.set_test_caps(None, Some(600), Some(0));
    for i in 30..60 {
        bb.append(&[ev(Source::Journal, Route::RetainOnly, 1_000 + i, i)], 1_000 + i).unwrap();
        bb.flush(1_000 + i).unwrap();
    }
    let first = *segment_ids(&bb).first().unwrap();
    let seq = bb.manifest.chain.seq;
    stage_local_clear(c.dir.path(), first).unwrap();
    bb.accept_local_clear(20_000).unwrap();
    assert_eq!(bb.manifest.chain.seq, seq + 1);
    assert_eq!(bb.summary().stats.local_cleared_segments, 1);
    let sp = spool(&db);
    bb.report(&sp, 20_000).unwrap();
    let rows = spooled(&db);
    assert!(rows.iter().any(|(src, d)| src == "blackbox" && s(d, "kind") == LOCAL_CLEAR_KIND));
    assert!(rows.iter().any(|(src, d)| src == "blackbox" && s(d, "kind") == STATE_KIND));
    // Reported once.
    let n = rows.len();
    bb.report(&sp, 21_000).unwrap();
    assert_eq!(spooled(&db).len(), n);
}

#[test]
fn an_unsigned_local_clear_is_removed_counted_and_reported_without_changing_segments() {
    let c = Clearing::new();
    let db = state_db(c.dir.path());
    let mut bb = clearing_box(&c, &db);
    let ids = segment_ids(&bb);
    let first = ids[0];
    let checksum = |bb: &Blackbox| {
        files(bb)
            .into_iter()
            .map(|id| spud_proto::digest::sha256_hex(&fs::read(bb.dir().join(segment_file_name(id))).unwrap()))
            .collect::<Vec<_>>()
    };
    let before = checksum(&bb);
    let chain = bb.manifest.chain.clone();
    bb.set_peer(false);
    stage_local_clear(c.dir.path(), first).unwrap();
    bb.refuse_local_clear().unwrap();
    bb.refuse_local_clear().unwrap();
    assert!(!dir_has(c.dir.path(), LOCAL_CLEAR_FILE));
    assert_eq!(segment_ids(&bb), ids);
    assert_eq!(checksum(&bb), before);
    assert_eq!(bb.manifest.chain, chain);
    let stats = bb.summary().stats;
    assert_eq!(stats.local_cleared_segments, 0);
    assert_eq!(stats.clears_refused, 1);
    assert_eq!(stats.last_clear_refusal.as_deref(), Some("local_clear_refused"));

    let sp = spool(&db);
    bb.report(&sp, 20_000).unwrap();
    assert!(spooled(&db).is_empty());
    bb.set_peer(true);
    bb.report(&sp, 21_000).unwrap();
    bb.report(&sp, 22_000).unwrap();
    let reports: Vec<_> = spooled(&db).into_iter().filter(|(_, d)| s(d, "kind") == LOCAL_CLEAR_KIND).collect();
    assert_eq!(reports.len(), 1);
    let (source, data) = &reports[0];
    assert_eq!(source, "blackbox");
    assert_eq!(s(data, "status"), "refused");
    assert_eq!(s(data, "reason"), "local_clear_refused");
    assert_eq!(data.get("removed_segments").and_then(Value::as_u64), Some(0));
}

#[test]
fn a_thousand_unsigned_requests_share_one_report_and_manifest_write_per_window() {
    let c = Clearing::new();
    let db = state_db(c.dir.path());
    let mut bb = clearing_box(&c, &db);
    let original_seal = bb.manifest.unreported.iter().find(|r| r.kind == SEAL_KIND).unwrap().clone();
    let sp = spool(&db);
    let start = 20_000;
    bb.report(&sp, start - 1).unwrap();
    let before = bb.manifest_writes;
    let first = segment_ids(&bb)[0];
    stage_local_clear(c.dir.path(), first).unwrap();
    bb.refuse_local_clear().unwrap();
    bb.tick(start).unwrap();
    bb.report(&sp, start).unwrap();
    assert!(!dir_has(c.dir.path(), LOCAL_CLEAR_FILE));

    bb.push_report(original_seal);
    let seal = bb.manifest.unreported[0].clone();
    bb.set_peer(false);
    for turn in 1..1_000 {
        stage_local_clear(c.dir.path(), first).unwrap();
        bb.refuse_local_clear().unwrap();
        bb.tick(start + turn).unwrap();
        assert!(!dir_has(c.dir.path(), LOCAL_CLEAR_FILE));
    }
    assert_eq!(bb.summary().stats.clears_refused, 1_000);
    assert_eq!(bb.manifest_writes - before, 1);
    assert!(bb.manifest.unreported.contains(&seal));
    assert_eq!(bb.local_clear_pending, 999);
    assert!(bb.manifest.unreported.iter().all(|r| r.kind != LOCAL_CLEAR_KIND));

    bb.set_peer(true);
    bb.report(&sp, start + 1_000).unwrap();
    bb.last_local_clear_report = Some(Instant::now() - LOCAL_CLEAR_REPORT_INTERVAL);
    bb.report(&sp, start + 60_000).unwrap();
    let counts: Vec<_> = spooled(&db).iter()
        .filter(|(_, d)| s(d, "kind") == LOCAL_CLEAR_KIND)
        .map(|(_, d)| d.get("refusal_count").and_then(Value::as_u64).unwrap())
        .collect();
    assert_eq!(counts, [1, 999]);
}

#[test]
fn unsigned_refusal_reports_leave_queue_slots_and_spool_reserve_for_seals() {
    use crate::event::EventSink;
    let c = Clearing::new();
    let db = state_db(c.dir.path());
    let mut bb = clearing_box(&c, &db);
    let first = segment_ids(&bb)[0];
    let seal = bb.manifest.unreported.iter().find(|r| r.kind == SEAL_KIND).unwrap().clone();
    bb.manifest.unreported.clear();
    stage_local_clear(c.dir.path(), first).unwrap();
    bb.refuse_local_clear().unwrap();

    for _ in 0..MAX_UNREPORTED {
        bb.push_report(seal.clone());
    }
    assert_eq!(bb.manifest.unreported.len(), MAX_UNREPORTED);
    assert!(bb.manifest.unreported.iter().all(|r| r.kind == SEAL_KIND));
    assert_eq!(bb.local_clear_pending, 1);
    bb.refuse_local_clear().unwrap();
    assert!(bb.manifest.unreported.iter().all(|r| r.kind == SEAL_KIND));

    bb.manifest.unreported.clear();
    bb.refuse_local_clear().unwrap();
    bb.push_report(seal);
    let mut sp = SpoolSink::new(
        &db, DEV, 1, spud_proto::digest::sha256_hex(b"p"),
        SpoolLimits { records: 4, control_reserve_percent: 50, ..Default::default() },
    ).unwrap();
    sp.admit(&[ev(Source::Audit, Route::RetainOnly, 80_000, 1), ev(Source::Audit, Route::RetainOnly, 80_000, 2)]).unwrap();
    bb.report(&sp, 80_001).unwrap();
    let kinds: Vec<_> = spooled(&db).iter().map(|(_, d)| s(d, "kind")).collect();
    assert!(kinds.contains(&SEAL_KIND.to_owned()));
    assert!(!kinds.contains(&LOCAL_CLEAR_KIND.to_owned()));
    assert_eq!(bb.local_clear_pending, 1);
}

#[test]
fn restart_finishes_a_legacy_unsigned_cut_already_recorded_as_an_intent() {
    let c = Clearing::new();
    let db = state_db(c.dir.path());
    let mut bb = clearing_box(&c, &db);
    let ids = segment_ids(&bb);
    let seq = bb.manifest.chain.seq;
    stage_local_clear(c.dir.path(), ids[0]).unwrap();
    bb.crash_at = Some(CrashAt::FirstUnlink);
    assert_eq!(bb.accept_local_clear(20_000).unwrap_err().code(), "test_crash");
    assert!(dir_has(c.dir.path(), CLEAR_INTENT_FILE));
    super::crash(bb);

    let mut bb = Blackbox::open(c.dir.path(), c.cfg(), &db).unwrap();
    assert!(!dir_has(c.dir.path(), CLEAR_INTENT_FILE));
    assert_eq!(segment_ids(&bb), ids[1..]);
    assert_eq!(bb.manifest.chain.seq, seq + 1);
    assert_eq!(bb.summary().stats.local_cleared_segments, 1);
    assert_eq!(bb.summary().stats.lost_segments, 0);
    // The old inbox is still present after the crash. Refusing it cannot repeat the cut.
    bb.refuse_local_clear().unwrap();
    assert!(!dir_has(c.dir.path(), LOCAL_CLEAR_FILE));
    assert_eq!(bb.manifest.chain.seq, seq + 1);
    assert_eq!(bb.summary().stats.clears_refused, 1);
}

// ---- H1, D3: writes and crash recovery ----

#[test]
fn records_are_buffered_until_a_flush_limit_and_written_on_a_clean_stop() {
    let dir = crate::state::testutil::tmpdir();
    let db = state_db(dir.path());
    let mut bb = Blackbox::open(dir.path(), BlackboxConfig::default(), &db).unwrap();
    bb.set_free_space_probe(plenty());
    bb.append(&[ev(Source::Journal, Route::RetainOnly, 1_000, 1)], 1_000).unwrap();
    assert_eq!((bb.summary().records, bb.summary().buffered_records), (0, 1));
    bb.tick(1_000 + FLUSH_MS - 1).unwrap();
    assert_eq!(bb.summary().records, 0);
    bb.tick(1_000 + FLUSH_MS).unwrap();
    assert_eq!((bb.summary().records, bb.summary().buffered_records), (1, 0));
    let batch: Vec<AgentEvent> =
        (0..FLUSH_RECORDS as i64).map(|i| ev(Source::Journal, Route::RetainOnly, 2_000, 10 + i)).collect();
    bb.append(&batch, 2_000).unwrap();
    assert_eq!(bb.summary().records, 1 + FLUSH_RECORDS, "256 records make a member at once");
    bb.append(&[ev(Source::Journal, Route::RetainOnly, 3_000, 999)], 3_000).unwrap();
    drop(bb);
    let bb = Blackbox::open(dir.path(), BlackboxConfig::default(), &db).unwrap();
    assert_eq!(bb.summary().records, 2 + FLUSH_RECORDS, "a clean stop writes the buffer");
    assert_eq!(bb.summary().stats.unclean_starts, 0);
}

#[test]
fn a_torn_tail_with_the_manifest_intact_is_cut_and_later_records_are_pulled() {
    let dir = crate::state::testutil::tmpdir();
    let db = state_db(dir.path());
    let cfg = BlackboxConfig { allow_pull: true, ..Default::default() };
    let mut bb = filled(dir.path(), &db, cfg.clone(), 2, 1_000);
    bb.save_manifest().unwrap();
    let seg = bb.dir().join(segment_file_name(1));
    super::crash(bb);
    // Power lost in the middle of the third member: the manifest still says two members.
    let mut f = OpenOptions::new().append(true).open(&seg).unwrap();
    f.write_all(&[0x1f, 0x8b, 0x08, 0x00, 0xde, 0xad]).unwrap();
    drop(f);
    let mut bb = Blackbox::open(dir.path(), cfg, &db).unwrap();
    bb.set_free_space_probe(plenty());
    let s = bb.summary();
    assert_eq!(s.records, 2, "both earlier members survive");
    assert_eq!(s.stats.torn_tails, 1);
    assert_eq!(s.stats.unclean_starts, 1);
    assert_eq!(fs::metadata(&seg).unwrap().len(), bb.manifest.segments.first().unwrap().bytes);
    bb.append(&[ev(Source::Journal, Route::RetainOnly, 5_000, 7)], 5_000).unwrap();
    let sp = spool(&db);
    stage_inbox_request(dir.path(), &req("pull-after", 0, 10_000, &["journal"], 100, 1 << 20)).unwrap();
    bb.accept_inbox(&db, &sp, 6_000).unwrap();
    bb.step_pull(&db, &sp, 6_000).unwrap();
    let copies: Vec<Map> = spooled(&db).into_iter().filter(|(src, _)| src == "pull").map(|(_, d)| d).collect();
    assert_eq!(copies.len(), 3, "the record written after the restart is pulled too");
}

#[test]
fn an_orphan_segment_is_adopted_and_never_written_over() {
    let dir = crate::state::testutil::tmpdir();
    let db = state_db(dir.path());
    let mut bb = filled(dir.path(), &db, BlackboxConfig::default(), 3, 1_000);
    bb.set_test_caps(None, Some(200), Some(0));
    let old_manifest = fs::read(bb.dir().join(MANIFEST_FILE)).unwrap();
    for i in 3..12 {
        bb.append(&[ev(Source::Journal, Route::RetainOnly, 1_000 + i, i)], 1_000 + i).unwrap();
        bb.flush(1_000 + i).unwrap();
    }
    let ids = segment_ids(&bb);
    assert!(ids.len() >= 2);
    let path = bb.dir().join(MANIFEST_FILE);
    super::crash(bb);
    // Crash after new segments were created but before their manifest was written.
    write_private_file_atomic(&path, &old_manifest).unwrap();
    let bb = Blackbox::open(dir.path(), BlackboxConfig::default(), &db).unwrap();
    assert_eq!(segment_ids(&bb), ids);
    assert!(bb.summary().stats.orphans_adopted >= 1);
    assert_eq!(bb.summary().records, 12);
    assert!(bb.manifest.next_segment_id > *ids.last().unwrap());
}

// ---- B1, B2, H4, S10: pulls ----

fn pull_box(dir: &Path, db: &Connection, cfg: BlackboxConfig) -> Blackbox {
    let mut bb = Blackbox::open(dir, cfg, db).unwrap();
    bb.set_free_space_probe(plenty());
    let mut kinds = Map::new();
    kinds.insert("kind".into(), Value::from("proc_start_v9"));
    kinds.insert("comm".into(), Value::from("example"));
    let unknown = AgentEvent::build_at(Source::Journal, Route::RetainOnly, Some(2_200), 2_200, kinds).unwrap();
    let events = vec![
        ev(Source::Journal, Route::Alert, 1_000, 1),
        ev(Source::Journal, Route::Alert, 2_000, 2),
        ev(Source::Audit, Route::RetainOnly, 2_500, 3),
        ev(Source::Net, Route::RetainOnly, 3_000, 4),
        ev(Source::Net, Route::RetainOnly, 3_500, 5),
        unknown,
    ];
    bb.append(&events, 4_000).unwrap();
    bb
}

fn pull_cfg() -> BlackboxConfig {
    BlackboxConfig {
        allow_pull: true,
        max_pull_records: 100,
        max_pull_window_seconds: 10_000,
        stage_records_per_turn: 2,
        ..Default::default()
    }
}

/// A pull taken while the wall clock was ahead, then the clock stepped back: the stamp ahead
/// of the clock counts as a pull taken now, so the rate limit holds one hour more, not until the
/// clock reaches the old stamp (before, every pull was refused `pull_rate_limited` until then).
#[test]
fn a_backward_clock_step_holds_the_pull_rate_limit_one_hour_not_until_the_old_stamp() {
    let dir = crate::state::testutil::tmpdir();
    let db = state_db(dir.path());
    let mut bb = pull_box(dir.path(), &db, BlackboxConfig { max_pulls_per_hour: 1, ..pull_cfg() });
    let sp = spool(&db);
    let corrected: i64 = 1_800_000_000_000;
    bb.pull.recent_pull_timestamps_ms = vec![corrected + 30 * 86_400_000];
    stage_inbox_request(dir.path(), &req("pull-after-step", 2_000, 4_000, &["journal"], 50, 1 << 20)).unwrap();
    bb.accept_inbox(&db, &sp, corrected).unwrap();
    assert!(bb.pull.active.is_none(), "one pull counted within the hour: refused");
    assert_eq!(bb.pull.recent_pull_timestamps_ms, vec![corrected]);
    stage_inbox_request(dir.path(), &req("pull-hour-later", 2_000, 4_000, &["journal"], 50, 1 << 20)).unwrap();
    bb.accept_inbox(&db, &sp, corrected + 3_600_000).unwrap();
    assert!(bb.pull.active.is_some(), "an hour after the step the limit is free again");
}

#[test]
fn pulled_records_go_up_as_new_copies_with_the_original_inside() {
    let dir = crate::state::testutil::tmpdir();
    let db = state_db(dir.path());
    let mut bb = pull_box(dir.path(), &db, pull_cfg());
    let sp = spool(&db);
    // A refusal is recorded too (an unknown pull, over the local ceiling).
    stage_inbox_request(dir.path(), &req("pull-big", 0, 9_000, &["journal"], 101, 1 << 20)).unwrap();
    bb.accept_inbox(&db, &sp, 4_100).unwrap();
    for round in ["pull-a", "pull-b"] {
        stage_inbox_request(dir.path(), &req(round, 2_000, 4_000, &["journal", "net"], 50, 1 << 20)).unwrap();
        bb.accept_inbox(&db, &sp, 4_500).unwrap();
        for t in 0..10 {
            bb.step_pull(&db, &sp, 5_000 + t).unwrap();
        }
        assert!(!bb.summary().pull_active);
    }
    let rows = spooled(&db);
    let refusal = rows.iter().find(|(_, d)| s(d, "pull_id") == "pull-big").unwrap();
    assert_eq!((refusal.0.as_str(), s(&refusal.1, "reason")), ("blackbox", "pull_records_exceeded".into()));
    let copies: Vec<&Map> = rows.iter().filter(|(src, _)| src == "pull").map(|(_, d)| d).collect();
    assert_eq!(copies.len(), 8, "two overlapping pulls of four records each");
    let ids = event_ids(&db);
    let unique: BTreeSet<&String> = ids.iter().collect();
    assert_eq!(unique.len(), ids.len(), "overlapping pulls never reuse an event id");
    let journal_2 = ev(Source::Journal, Route::Alert, 2_000, 2);
    let of_2: Vec<&&Map> = copies.iter().filter(|d| s(d, "original_event_id") == journal_2.id().as_str()).collect();
    assert_eq!(of_2.len(), 2);
    for d in &of_2 {
        assert_eq!(s(d, "original_source"), "journal");
        assert_eq!(s(d, "original_route"), "alert");
        assert_eq!(d.get("original_verified"), Some(&Value::Bool(true)));
        assert_eq!(d.get("original_observed_ms").and_then(Value::as_i64), Some(2_000));
    }
    assert!(!ids.contains(&journal_2.id().as_str().to_owned()), "the original id is never reused");
    // A kind the box has never seen round-trips unchanged.
    let unknown = copies.iter().find(|d| d.get("original").and_then(|o| o.get("kind")).and_then(Value::as_str) == Some("proc_start_v9")).unwrap();
    assert_eq!(unknown.get("original").and_then(|o| o.get("comm")).and_then(Value::as_str), Some("example"));
    let results: Vec<&Map> =
        rows.iter().filter(|(src, d)| src == "blackbox" && s(d, "kind") == PULL_RESULT_KIND).map(|(_, d)| d).collect();
    assert_eq!(results.len(), 3);
    let done = results.iter().find(|d| s(d, "pull_id") == "pull-a").unwrap();
    assert_eq!(s(done, "status"), "completed");
    assert_eq!(done.get("shipped_records").and_then(Value::as_i64), Some(4));
    let cov = done.get("coverage").and_then(Value::as_object).unwrap();
    assert_eq!(cov.get("window_open"), Some(&Value::Bool(false)));
    assert_eq!(s(done, "reason"), "ok");
}

#[test]
fn a_crash_between_admission_and_progress_cannot_stage_a_copy_twice() {
    let dir = crate::state::testutil::tmpdir();
    let db = state_db(dir.path());
    let mut bb = pull_box(dir.path(), &db, pull_cfg());
    let sp = spool(&db);
    stage_inbox_request(dir.path(), &req("pull-c", 2_000, 4_000, &["journal", "net"], 50, 1 << 20)).unwrap();
    bb.accept_inbox(&db, &sp, 4_500).unwrap();
    bb.step_pull(&db, &sp, 5_000).unwrap();
    let staged = spooled(&db).iter().filter(|(src, _)| src == "pull").count();
    assert_eq!(staged, 2);
    // The progress committed with the copies; a restart resumes after them.
    super::crash(bb);
    let mut bb = Blackbox::open(dir.path(), pull_cfg(), &db).unwrap();
    bb.set_free_space_probe(plenty());
    for t in 0..10 {
        bb.step_pull(&db, &sp, 6_000 + t).unwrap();
    }
    let copies: Vec<String> =
        spooled(&db).into_iter().filter(|(src, _)| src == "pull").map(|(_, d)| s(&d, "original_event_id")).collect();
    let unique: BTreeSet<&String> = copies.iter().collect();
    assert_eq!((copies.len(), unique.len()), (4, 4));
}

#[test]
fn a_saved_pull_that_no_longer_fits_the_settings_ends_refused_and_stages_nothing() {
    let dir = crate::state::testutil::tmpdir();
    let db = state_db(dir.path());
    let mut bb = pull_box(dir.path(), &db, pull_cfg());
    let sp = spool(&db);
    stage_inbox_request(dir.path(), &req("pull-d", 2_000, 4_000, &["journal", "net"], 50, 1 << 20)).unwrap();
    bb.accept_inbox(&db, &sp, 4_500).unwrap();
    drop(bb);
    let off = BlackboxConfig { allow_pull: false, ..pull_cfg() };
    let mut bb = Blackbox::open(dir.path(), off, &db).unwrap();
    bb.step_pull(&db, &sp, 5_000).unwrap();
    let rows = spooled(&db);
    assert_eq!(rows.iter().filter(|(src, _)| src == "pull").count(), 0, "nothing staged");
    let r = rows.iter().find(|(_, d)| s(d, "pull_id") == "pull-d").unwrap();
    assert_eq!((s(&r.1, "status"), s(&r.1, "reason")), ("refused".into(), "policy_changed".into()));
    assert!(!bb.summary().pull_active);
}

#[test]
fn a_pull_says_when_its_window_is_still_open_or_was_cut_by_its_caps() {
    let dir = crate::state::testutil::tmpdir();
    let db = state_db(dir.path());
    let mut bb = pull_box(dir.path(), &db, pull_cfg());
    let sp = spool(&db);
    stage_inbox_request(dir.path(), &req("pull-e", 0, 9_000, &["journal", "net"], 2, 1 << 20)).unwrap();
    bb.accept_inbox(&db, &sp, 4_500).unwrap();
    for t in 0..10 {
        bb.step_pull(&db, &sp, 5_000 + t).unwrap();
    }
    let rows = spooled(&db);
    let r = &rows.iter().find(|(src, d)| src == "blackbox" && s(d, "pull_id") == "pull-e").unwrap().1;
    assert_eq!(s(r, "reason"), "truncated");
    assert_eq!(r.get("shipped_records").and_then(Value::as_i64), Some(2));
    let cov = r.get("coverage").and_then(Value::as_object).unwrap();
    assert_eq!(cov.get("window_open"), Some(&Value::Bool(true)));
}

#[test]
fn every_flushed_member_extends_the_chain_and_a_crash_does_not_roll_it_back() {
    let dir = crate::state::testutil::tmpdir();
    let db = state_db(dir.path());
    let mut bb = Blackbox::open(dir.path(), BlackboxConfig::default(), &db).unwrap();
    bb.set_free_space_probe(plenty());
    bb.append(&[ev(Source::Journal, Route::RetainOnly, 1_000, 1)], 1_000).unwrap();
    bb.flush(1_000).unwrap();
    bb.save_manifest().unwrap();
    let saved = bb.manifest.chain.clone();
    for i in 2..6 {
        bb.append(&[ev(Source::Journal, Route::RetainOnly, 1_000 + i, i)], 1_000 + i).unwrap();
        bb.flush(1_000 + i).unwrap();
    }
    let live = bb.manifest.chain.clone();
    assert_eq!(live.seq, saved.seq + 4, "one entry per member, in the open segment too");
    super::crash(bb); // the manifest on disk still holds `saved`
    let bb = Blackbox::open(dir.path(), BlackboxConfig::default(), &db).unwrap();
    assert_eq!(bb.manifest.chain, live, "the members on disk rebuild the same head");
}

// ---- B-3: a clear of the largest valid range stays recoverable ----

/// A box holding the most sealed segments it can (`MAX_SEGMENTS - 1`; the last slot is the
/// open one), each a one-byte file. Only the length is checked when a box opens, so the
/// segments need no real content for a cut.
fn full_count_box(c: &Clearing, db: &Connection) -> Blackbox {
    let mut bb = Blackbox::open(c.dir.path(), c.cfg(), db).unwrap();
    bb.set_free_space_probe(plenty());
    let first = bb.manifest.next_segment_id;
    for k in 0..(MAX_SEGMENTS as u64 - 1) {
        let id = first + k;
        write_private_file_atomic(&bb.dir.join(segment_file_name(id)), b"x").unwrap();
        bb.manifest.segments.push(SegmentMeta {
            id,
            file: segment_file_name(id),
            bytes: 1,
            records: 1,
            min_ms: 1_000,
            max_ms: 1_000,
            created_ms: 1_000,
            sources: vec!["journal".into()],
            closed: true,
            sha256: Some(format!("{id:064x}")),
            chain: Some(format!("{:064x}", id + 1)),
        });
    }
    bb.manifest.next_segment_id = first + MAX_SEGMENTS as u64 - 1;
    bb.save_manifest().unwrap();
    bb
}

/// B-3: the intent of a clear of every sealed segment, at the most segments a box holds, is
/// a constant size well inside its bound; a crash before the first unlink, after it, after
/// every unlink, and a manifest save that fails, are each finished by the same intent (after a
/// restart, or in the same process by the next turn), with one chain entry and one result.
#[test]
fn a_clear_of_the_largest_range_is_finished_after_each_interruption() {
    for crash in [CrashAt::Intent, CrashAt::FirstUnlink, CrashAt::Unlinks, CrashAt::ManifestSave] {
        for restart in [true, false] {
            let c = Clearing::new();
            let db = state_db(c.dir.path());
            let mut bb = full_count_box(&c, &db);
            let ids = segment_ids(&bb);
            assert_eq!(ids.len(), MAX_SEGMENTS - 1);
            let through = *ids.last().unwrap();
            let ticket = c.ticket(&bb, through, 1);
            let seq = bb.manifest.chain.seq;
            bb.crash_at = Some(crash);
            let code = bb.check_and_clear(&ticket, &DEV, 20_000).unwrap_err();
            assert_eq!(code, if crash == CrashAt::ManifestSave { "test_manifest_save" } else { "test_crash" });
            let intent = fs::read(bb.dir.join(CLEAR_INTENT_FILE)).unwrap();
            assert!((intent.len() as u64) < MAX_INTENT_BYTES / 4, "{}", intent.len());
            let bb = if restart {
                super::crash(bb); // no clean stop
                let mut bb = Blackbox::open(c.dir.path(), c.cfg(), &db).unwrap();
                bb.set_free_space_probe(plenty());
                bb
            } else {
                bb.crash_at = None;
                bb.tick(21_000).unwrap();
                bb
            };
            let label = format!("{crash:?} restart={restart}");
            assert!(segment_ids(&bb).is_empty(), "{label}");
            assert!(files(&bb).is_empty(), "{label}");
            assert!(!dir_has(c.dir.path(), CLEAR_INTENT_FILE), "{label}");
            assert_eq!(bb.manifest.chain.seq, seq + 1, "{label}: exactly one clear entry");
            assert_eq!(bb.summary().stats.cleared_segments, MAX_SEGMENTS as u64 - 1, "{label}");
            assert_eq!(bb.summary().stats.lost_segments, 0, "{label}");
            // The manifest on disk agrees: a second restart finds the same box.
            super::crash(bb);
            let mut bb = Blackbox::open(c.dir.path(), c.cfg(), &db).unwrap();
            assert!(segment_ids(&bb).is_empty(), "{label}");
            assert_eq!(bb.manifest.chain.seq, seq + 1, "{label}");
            let sp = spool(&db);
            bb.report(&sp, 22_000).unwrap();
            let results: Vec<Map> =
                spooled(&db).into_iter().filter(|(_, d)| s(d, "kind") == CLEAR_RESULT_KIND).map(|(_, d)| d).collect();
            assert_eq!(results.len(), 1, "{label}: one result: {results:?}");
            assert_eq!(results[0].get("removed_segments").and_then(Value::as_u64), Some(MAX_SEGMENTS as u64 - 1), "{label}");
        }
    }
}

/// B-3: a competing cut after a failed manifest save first finishes the outstanding one;
/// a cut of a range the first one removed then removes nothing, and no segment is lost.
#[test]
fn a_competing_cut_waits_for_the_outstanding_intent() {
    let c = Clearing::new();
    let db = state_db(c.dir.path());
    let mut bb = clearing_box(&c, &db);
    let ids = segment_ids(&bb);
    let through = *ids.get(1).unwrap();
    let seq = bb.manifest.chain.seq;
    bb.crash_at = Some(CrashAt::ManifestSave);
    assert_eq!(bb.check_and_clear(&c.ticket(&bb, through, 1), &DEV, 20_000).unwrap_err(), "test_manifest_save");
    assert!(dir_has(c.dir.path(), CLEAR_INTENT_FILE));
    bb.crash_at = None;
    // The competing cut: a local clear of the next segment.
    let next = *ids.get(2).unwrap();
    stage_local_clear(c.dir.path(), next).unwrap();
    bb.accept_local_clear(21_000).unwrap();
    assert!(!dir_has(c.dir.path(), CLEAR_INTENT_FILE));
    assert_eq!(bb.manifest.chain.seq, seq + 2, "the clear, then the local clear");
    assert_eq!(segment_ids(&bb), ids.iter().copied().filter(|i| *i > next).collect::<Vec<_>>());
    assert_eq!(files(&bb), segment_ids(&bb));
    assert_eq!(bb.summary().stats.lost_segments, 0);
}

/// B-3: an intent that cannot be read is kept, never deleted, and counted; no cut runs while
/// it is there (a refusal that names it), and the box goes on recording.
#[test]
fn an_unreadable_intent_is_kept_and_blocks_every_cut() {
    for body in [&b"{not an intent"[..], &[b'x'; 5_000][..]] {
        let c = Clearing::new();
        let db = state_db(c.dir.path());
        let bb = clearing_box(&c, &db);
        let ids = segment_ids(&bb);
        let seq = bb.manifest.chain.seq;
        let dir = bb.dir().to_path_buf();
        drop(bb);
        write_private_file_atomic(&dir.join(CLEAR_INTENT_FILE), body).unwrap();
        let mut bb = Blackbox::open(c.dir.path(), c.cfg(), &db).unwrap();
        bb.set_free_space_probe(plenty());
        bb.set_test_caps(None, Some(600), Some(0));
        assert_eq!(bb.summary().stats.intents_unreadable, 1);
        assert_eq!(fs::read(dir.join(CLEAR_INTENT_FILE)).unwrap(), body, "kept as it was");
        // A clear and a local clear are refused; nothing is removed.
        assert_eq!(bb.check_and_clear(&c.ticket(&bb, *ids.get(1).unwrap(), 1), &DEV, 20_000).unwrap_err(), "clear_intent_pending");
        stage_local_clear(c.dir.path(), *ids.first().unwrap()).unwrap();
        bb.accept_local_clear(20_500).unwrap();
        assert_eq!(segment_ids(&bb), ids);
        assert_eq!(bb.manifest.chain.seq, seq);
        // Turns go on and do not count it again; the box records.
        let before = bb.summary().records + bb.summary().buffered_records;
        for i in 0..3 {
            bb.append(&[ev(Source::Journal, Route::RetainOnly, 30_000 + i, 900 + i)], 30_000 + i).unwrap();
            bb.tick(30_000 + i + FLUSH_MS).unwrap();
        }
        assert_eq!(bb.summary().records + bb.summary().buffered_records, before + 3);
        assert_eq!(bb.summary().stats.intents_unreadable, 1);
        assert!(dir.join(CLEAR_INTENT_FILE).exists());
    }
}

/// B-1: a report's admission and its consumption are one commit. A crash after admission and
/// before the manifest is saved does not admit it again at the next start; a ticket delivered
/// again and again gets a result each time, each a record of its own (none dropped by the
/// spool as a duplicate, none refused by a manager as one).
#[test]
fn reports_are_admitted_once_across_a_crash_and_repeated_results_are_distinct() {
    let c = Clearing::new();
    let db = state_db(c.dir.path());
    let mut bb = clearing_box(&c, &db);
    let ids = segment_ids(&bb);
    let ticket = c.ticket(&bb, *ids.get(1).unwrap(), 1);
    let sp = spool(&db);
    stage_clear_ticket(c.dir.path(), &ticket).unwrap();
    bb.accept_clear(&db, &sp, &DEV, 20_000).unwrap();
    let results = |db: &Connection| -> Vec<Map> {
        spooled(db).into_iter().filter(|(_, d)| s(d, "kind") == CLEAR_RESULT_KIND).map(|(_, d)| d).collect()
    };
    assert_eq!(results(&db).len(), 1);
    let rows = spooled(&db).len();
    super::crash(bb); // admitted; the manifest that lists the report as pending is on disk
    let mut bb = Blackbox::open(c.dir.path(), c.cfg(), &db).unwrap();
    bb.set_free_space_probe(plenty());
    bb.report(&sp, 21_000).unwrap();
    assert_eq!(results(&db).len(), 1, "not admitted again");
    assert!(spooled(&db).len() >= rows);
    for (i, now) in [22_000, 23_000].into_iter().enumerate() {
        stage_clear_ticket(c.dir.path(), &ticket).unwrap();
        bb.accept_clear(&db, &sp, &DEV, now).unwrap();
        let all = results(&db);
        assert_eq!(all.len(), 2 + i, "{all:?}");
        assert_eq!(s(all.last().unwrap(), "reason"), "already_applied");
    }
    let seqs: Vec<u64> = results(&db).iter().map(|d| d.get("report_seq").and_then(Value::as_u64).unwrap()).collect();
    assert!(seqs.windows(2).all(|w| w[0] < w[1]), "{seqs:?}");
    let ids = event_ids(&db);
    let unique: std::collections::BTreeSet<&String> = ids.iter().collect();
    assert_eq!(unique.len(), ids.len());
}

// ---- Restored checks: the intent of three earlier assertions under the new shapes ----

/// A box whose manifest is gone is
/// rebuilt from its files, keeps every whole member before a torn tail, and counts the rebuild.
#[test]
fn a_missing_manifest_is_rebuilt_from_the_files_with_every_whole_member() {
    let dir = crate::state::testutil::tmpdir();
    let db = state_db(dir.path());
    let cfg = BlackboxConfig { allow_pull: true, ..Default::default() };
    let bb = filled(dir.path(), &db, cfg.clone(), 2, 1_000);
    let seg = bb.dir().join(segment_file_name(1));
    let manifest = bb.dir().join(MANIFEST_FILE);
    super::crash(bb);
    let mut f = OpenOptions::new().append(true).open(&seg).unwrap();
    f.write_all(&[0x1f, 0x8b, 0x08, 0x00, 0xde, 0xad]).unwrap();
    drop(f);
    fs::remove_file(&manifest).unwrap();
    let bb = Blackbox::open(dir.path(), cfg, &db).unwrap();
    let s = bb.summary();
    assert_eq!(s.records, 2, "both whole members survive the rebuild");
    assert_eq!(s.stats.manifest_rebuilt, 1);
    assert!(manifest.exists() || bb.manifest_dirty, "the rebuilt manifest is saved or due");
}

/// A box without `allow_pull` refuses a fresh pull at once, with its
/// reason: one result, refused, `pull_disabled`, admitted in the same call, and nothing else.
#[test]
fn a_fresh_pull_to_a_box_without_allow_pull_is_refused_at_once_with_its_reason() {
    let dir = crate::state::testutil::tmpdir();
    let db = state_db(dir.path());
    let mut bb = pull_box(dir.path(), &db, BlackboxConfig { allow_pull: false, ..Default::default() });
    let sp = spool(&db);
    stage_inbox_request(dir.path(), &req("pull-denied", 1_000, 2_000, &["net"], 10, 65_536)).unwrap();
    bb.accept_inbox(&db, &sp, 5_000).unwrap();
    let rows = spooled(&db);
    assert_eq!(rows.len(), 1, "{rows:?}");
    let results: Vec<&(String, Map)> = rows.iter().filter(|(_, d)| s(d, "kind") == PULL_RESULT_KIND).collect();
    assert_eq!(results.len(), 1, "{rows:?}");
    let (src, d) = results[0];
    assert_eq!(src, "blackbox");
    assert_eq!((s(d, "pull_id"), s(d, "status"), s(d, "reason")), ("pull-denied".into(), "refused".into(), "pull_disabled".into()));
    assert!(!rows.iter().any(|(src, _)| src == "pull"), "nothing is copied");
    assert!(!bb.summary().pull_active);
    assert!(!dir_has(dir.path(), INBOX_PULL_FILE), "the request is consumed");
}

/// The bounded pull: the exact spool shape. Two pulls, two records a turn: net over
/// 2,000..=4,000 (the two net records; not the audit record in the window, not the journal
/// ones) and journal over 2,000..=2,100 (only the alert at 2,000; not the one at 1,000, not
/// the unknown kind at 2,200). Each pull's copies, then its one result, completed, with the
/// count shipped; nothing else. Every copy goes up retain-only, the alert's included, and says
/// what the original's route was.
#[test]
fn a_bounded_pull_stages_exactly_its_records_as_retain_only_copies_then_one_result() {
    let dir = crate::state::testutil::tmpdir();
    let db = state_db(dir.path());
    let mut bb = pull_box(dir.path(), &db, pull_cfg());
    let sp = spool(&db);
    stage_inbox_request(dir.path(), &req("pull-ok", 2_000, 4_000, &["net"], 50, 1 << 20)).unwrap();
    bb.accept_inbox(&db, &sp, 4_500).unwrap();
    assert!(bb.summary().pull_active);
    stage_inbox_request(dir.path(), &req("pull-j", 2_000, 2_100, &["journal"], 50, 1 << 20)).unwrap();
    for t in 0..10 {
        bb.step_pull(&db, &sp, 5_000 + t).unwrap();
    }
    assert!(!bb.summary().pull_active);
    bb.accept_inbox(&db, &sp, 5_500).unwrap();
    assert!(bb.summary().pull_active);
    for t in 0..10 {
        bb.step_pull(&db, &sp, 6_000 + t).unwrap();
    }
    assert!(!bb.summary().pull_active);
    assert_eq!(bb.summary().pulls_completed, 2);
    // The exact shape, in order: two net copies, their result; one journal copy, its result.
    let shape: Vec<(String, String, String)> = spooled(&db)
        .into_iter()
        .map(|(src, d)| {
            let which = if s(&d, "kind") == PULL_COPY_KIND { s(&d, "original_source") } else { s(&d, "pull_id") };
            (src, s(&d, "kind"), which)
        })
        .collect();
    let want: Vec<(String, String, String)> = [
        ("pull", PULL_COPY_KIND, "net"),
        ("pull", PULL_COPY_KIND, "net"),
        ("blackbox", PULL_RESULT_KIND, "pull-ok"),
        ("pull", PULL_COPY_KIND, "journal"),
        ("blackbox", PULL_RESULT_KIND, "pull-j"),
    ]
    .iter()
    .map(|(a, b, c)| ((*a).to_owned(), (*b).to_owned(), (*c).to_owned()))
    .collect();
    assert_eq!(shape, want);
    let rows = spooled(&db);
    let expected = ev(Source::Journal, Route::Alert, 2_000, 2);
    let journal = &rows[3].1;
    assert_eq!(s(journal, "original_event_id"), expected.id().as_str());
    let done: Vec<&Map> = rows.iter().filter(|(_, d)| s(d, "kind") == PULL_RESULT_KIND).map(|(_, d)| d).collect();
    assert_eq!((s(done[0], "status"), done[0].get("shipped_records").and_then(Value::as_i64)), ("completed".into(), Some(2)));
    assert_eq!((s(done[1], "status"), done[1].get("shipped_records").and_then(Value::as_i64)), ("completed".into(), Some(1)));
    // Retain-only: every copy's own route, the alert's copy included.
    let mut st = db.prepare("SELECT body FROM spool WHERE source='pull' ORDER BY seq").unwrap();
    let routes: Vec<(String, String)> = st
        .query_map([], |r| r.get::<_, Vec<u8>>(0))
        .unwrap()
        .map(|b| {
            let v = spud_proto::strict::parse(&b.unwrap(), &Limits::EVENT).unwrap();
            let body = v.get("body").unwrap();
            let data = body.get("data").unwrap();
            (
                body.get("route").and_then(Value::as_str).unwrap().to_owned(),
                data.get("original_route").and_then(Value::as_str).unwrap().to_owned(),
            )
        })
        .collect();
    assert_eq!(
        routes,
        [("retain_only", "retain_only"), ("retain_only", "retain_only"), ("retain_only", "alert")]
            .map(|(a, b)| (a.to_owned(), b.to_owned()))
    );
}

/// H5: a request past the manager's expiry is refused at once (`pull_expired`); a pull the box
/// accepted ends at the expiry, with what it shipped, as a result the manager records.
#[test]
fn a_pull_past_its_expiry_is_refused_and_an_accepted_one_ends_there() {
    let dir = crate::state::testutil::tmpdir();
    let db = state_db(dir.path());
    let mut bb = pull_box(dir.path(), &db, BlackboxConfig { stage_records_per_turn: 1, ..pull_cfg() });
    let sp = spool(&db);
    let mut late = req("pull-late", 0, 9_000, &["journal", "net"], 50, 1 << 20);
    late.expires_ms = 4_500;
    stage_inbox_request(dir.path(), &late).unwrap();
    bb.accept_inbox(&db, &sp, 4_500).unwrap();
    let result = |db: &Connection, id: &str| {
        spooled(db).into_iter().find(|(_, d)| s(d, "kind") == PULL_RESULT_KIND && s(d, "pull_id") == id).map(|(_, d)| d)
    };
    let r = result(&db, "pull-late").unwrap();
    assert_eq!((s(&r, "status"), s(&r, "reason")), ("refused".into(), "pull_expired".into()));
    assert!(!bb.summary().pull_active);
    let mut timed = req("pull-timed", 0, 9_000, &["journal", "net"], 50, 1 << 20);
    timed.expires_ms = 6_000;
    stage_inbox_request(dir.path(), &timed).unwrap();
    bb.accept_inbox(&db, &sp, 5_000).unwrap();
    assert!(bb.summary().pull_active);
    bb.step_pull(&db, &sp, 5_100).unwrap();
    bb.step_pull(&db, &sp, 5_200).unwrap();
    assert!(bb.summary().pull_active, "one record a turn: still running");
    bb.step_pull(&db, &sp, 6_000).unwrap();
    assert!(!bb.summary().pull_active, "ended at the expiry");
    let r = result(&db, "pull-timed").unwrap();
    assert_eq!((s(&r, "status"), s(&r, "reason")), ("refused".into(), "pull_expired".into()));
    assert_eq!(r.get("shipped_records").and_then(Value::as_i64), Some(2));
    let copies = spooled(&db).into_iter().filter(|(src, d)| src == "pull" && s(d, "pull_id") == "pull-timed").count();
    assert_eq!(copies, 2, "what was shipped before the expiry stays");
}

#[test]
fn projection_drain_crosses_the_deadline_after_identical_clock_reads_and_audit_slices() {
    use crate::supervisor::{Cancellation, Config, Supervisor};
    use std::sync::Mutex;

    let mut baseline = None;
    for box_exec in [false, true] {
        let state = crate::state::testutil::tmpdir();
        let inputs = crate::state::testutil::tmpdir();
        let log = inputs.path().join("audit.log");
        let now = 1_700_000_010_000;
        let mut feed = String::new();
        for serial in 1..=12 {
            use std::fmt::Write;
            writeln!(feed, "type=SYSCALL msg=audit(1700000000.123:{serial}): arch=c000003e syscall=59 success=yes exit=0 items=0 ppid=1 pid=42 uid=0 exe=\"/usr/bin/tool\"").unwrap();
            writeln!(feed, "type=PROCTITLE msg=audit(1700000000.123:{serial}): proctitle=746f6f6c").unwrap();
        }
        write_private_file_atomic(&log, feed.as_bytes()).unwrap();
        let mut config: Config = toml::from_str(&format!(
            r#"
state_dir = {:?}
device = "{}"
epoch = 1
policy_digest = "{}"
max_records = 1
[turn]
wall_ms = 10
slice_records = 1
[blackbox]
allow_pull = true
[[sources]]
kind = "audit_exec"
id = "audit"
path = {:?}
expected_uid = {}
boot_id = "fixture"
box_exec = {box_exec}
"#,
            state.path(),
            "05".repeat(32),
            "02".repeat(32),
            log,
            spud_store::fs::current_uid(),
        )).unwrap();
        config.config_sha256 = "03".repeat(32);
        let mut sensor = Supervisor::open(config, now, Default::default()).unwrap();
        let bb = sensor.blackbox_mut().unwrap();
        bb.set_free_space_probe(plenty());
        bb.tick(now).unwrap();
        let pad = ev(Source::Journal, Route::RetainOnly, now, 0);
        for _ in 1..FLUSH_RECORDS {
            bb.append(std::slice::from_ref(&pad), now - FLUSH_MS).unwrap();
        }
        assert_eq!(bb.summary().buffered_records, FLUSH_RECORDS - 1);

        let work_ms = Arc::new(AtomicU64::new(0));
        let reads = Arc::new(Mutex::new(Vec::new()));
        let advance = work_ms.clone();
        let probes = AtomicU64::new(0);
        bb.set_free_space_probe(Box::new(move |_| {
            if probes.fetch_add(1, Ordering::Relaxed) == 1 {
                advance.store(11, Ordering::Relaxed);
            }
            Ok(FreeSpace { avail: 1 << 40, total: 1 << 41 })
        }));
        let observed = reads.clone();
        let clock = work_ms.clone();
        // Track the committed offset at each clock read to check their placement around slices.
        let observer = crate::state::open_state(state.path(), now).unwrap();
        sensor.set_work_clock(Box::new(move || {
            let time = clock.load(Ordering::Relaxed);
            let offset: i64 = observer.query_row("SELECT coalesce((SELECT offset FROM tail_cursors WHERE collector_id='audit'), 0)", [], |r| r.get(0)).unwrap();
            observed.lock().unwrap().push((time, offset));
            time
        }));

        let tick = sensor.tick(now, &Cancellation::default()).unwrap();
        assert!(tick.slices > 1);
        assert!(!tick.budget_exhausted);
        assert_eq!(work_ms.load(Ordering::Relaxed), if box_exec { 11 } else { 0 });
        let ordered_audit: Vec<(i64, Vec<u8>)> = sensor.db()
            .prepare("SELECT seq,body FROM spool WHERE source='audit' ORDER BY seq").unwrap()
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?))).unwrap().map(Result::unwrap).collect();
        assert_eq!(ordered_audit.len(), 12);
        assert!(ordered_audit.iter().all(|(_, row)| !String::from_utf8_lossy(row).contains("blackbox_exec_start")));
        let snapshot = (reads.lock().unwrap().clone(), tick.slices, ordered_audit);
        if !box_exec {
            baseline = Some(snapshot);
            continue;
        }
        assert_eq!(Some(snapshot), baseline);

        // A compatible peer and an authorized matching request can retrieve the retained starts.
        set_peer_supported(sensor.db(), true).unwrap();
        stage_inbox_request(state.path(), &req("pull-audit", now - 20_000, now, &["audit"], 100, 1 << 20)).unwrap();
        for step in 1..=3 {
            sensor.tick(now + 1_000 * step, &Cancellation::default()).unwrap();
        }
        let rows = spooled(sensor.db());
        let copies: Vec<_> = rows.iter().filter(|(src, d)| src == "pull" && s(d, "kind") == PULL_COPY_KIND).collect();
        assert_eq!(copies.len(), 12);
        for (_, copy) in copies {
            assert_eq!(s(copy, "original_source"), "audit");
            assert_eq!(s(copy, "original_route"), "retain_only");
            assert_eq!(copy.get("original_verified"), Some(&Value::Bool(true)));
            assert_eq!(copy.get("original").and_then(|d| d.get("kind")).and_then(Value::as_str), Some("blackbox_exec_start"));
        }
    }
}

#[test]
fn a_returning_peer_gets_one_refusal_per_minute_of_successful_admission() {
    let c = Clearing::new();
    let db = state_db(c.dir.path());
    let mut bb = clearing_box(&c, &db);
    let sp = spool(&db);
    bb.set_peer(false);
    for _ in 0..2 {
        stage_local_clear(c.dir.path(), segment_ids(&bb)[0]).unwrap();
        bb.refuse_local_clear().unwrap();
        bb.report(&sp, 20_000).unwrap();
    }
    assert!(spooled(&db).is_empty());
    bb.set_peer(true);
    let returned = 200_000;
    let before = Instant::now();
    bb.report(&sp, returned).unwrap();
    let admitted = bb.last_local_clear_report.unwrap();
    assert!(admitted >= before && admitted <= Instant::now());
    stage_local_clear(c.dir.path(), segment_ids(&bb)[0]).unwrap();
    bb.refuse_local_clear().unwrap();
    let counts = || {
        spooled(&db)
            .iter()
            .filter(|(_, d)| s(d, "kind") == LOCAL_CLEAR_KIND)
            .map(|(_, d)| d["refusal_count"].as_u64().unwrap())
            .collect::<Vec<_>>()
    };
    // A jump in the turn's timestamp does not expire the monotonic window.
    bb.report(&sp, returned + 120_000).unwrap();
    assert_eq!(counts(), [2]);
    assert_eq!(bb.local_clear_pending, 1);
    assert_eq!(bb.last_local_clear_report, Some(admitted));
    bb.last_local_clear_report = Some(Instant::now() - LOCAL_CLEAR_REPORT_INTERVAL);
    bb.report(&sp, returned + 121_000).unwrap();
    assert_eq!(counts(), [2, 1]);
}

#[test]
fn a_refusal_admission_error_never_blocks_critical_reports() {
    let c = Clearing::new();
    let db = state_db(c.dir.path());
    let mut bb = clearing_box(&c, &db);
    let sp = spool(&db);
    stage_local_clear(c.dir.path(), segment_ids(&bb)[0]).unwrap();
    bb.refuse_local_clear().unwrap();
    db.execute_batch(
        "CREATE TRIGGER reject_refusal BEFORE INSERT ON spool
         WHEN instr(CAST(NEW.body AS TEXT), 'local_clear_refused') > 0
         BEGIN SELECT RAISE(ABORT, 'fixture refusal failure'); END;",
    )
    .unwrap();
    let seal = bb.manifest.unreported.iter().find(|r| r.kind == SEAL_KIND).unwrap().clone();
    bb.report(&sp, 20_000).unwrap();
    assert_eq!(bb.local_clear_pending, 1);
    assert_eq!(bb.last_local_clear_report, None);
    assert!(bb.refusal_report_error.is_some());

    // The refusal is already pending and failing when this later seal arrives.
    bb.push_report(seal);
    let later = bb.manifest.unreported[0].rseq;
    bb.report(&sp, 21_000).unwrap();
    assert!(bb.manifest.unreported.is_empty());
    assert!(spooled(&db).iter().any(|(_, d)| s(d, "kind") == SEAL_KIND && d["report_seq"].as_u64() == Some(later)));
    assert_eq!(bb.local_clear_pending, 1);
    db.execute_batch("DROP TRIGGER reject_refusal").unwrap();
    let before = Instant::now();
    bb.report(&sp, 22_000).unwrap();
    let admitted = bb.last_local_clear_report.unwrap();
    assert!(admitted >= before && admitted <= Instant::now());
    assert_eq!(bb.local_clear_pending, 0);
}

fn projection_sensor(state: &Path, log: &Path, now: i64) -> crate::supervisor::Supervisor {
    sensor_with_box_options(state, log, now, true, false)
}

fn sensor_with_box_options(
    state: &Path, log: &Path, now: i64, projections: bool, proof_reports: bool,
) -> crate::supervisor::Supervisor {
    let config = box_sensor_config(state, log, projections, proof_reports);
    crate::supervisor::Supervisor::open(config, now, Default::default()).unwrap()
}

pub(super) fn box_sensor_config(state: &Path, log: &Path, projections: bool, proof_reports: bool) -> crate::supervisor::Config {
    let projection_key = if projections { "box_exec = true" } else { "" };
    let proof_key = if proof_reports { "proof_reports = true" } else { "" };
    write_private_file_atomic(log, b"").unwrap();
    let config = format!(
        r#"
state_dir = {state:?}
device = "{}"
epoch = 1
policy_digest = "{}"
[blackbox]
{proof_key}
[[sources]]
kind = "audit_exec"
id = "audit"
path = {log:?}
expected_uid = {}
{projection_key}
"#,
        "05".repeat(32),
        "02".repeat(32),
        spud_store::fs::current_uid(),
    );
    let mut config: crate::supervisor::Config = toml::from_str(&config).unwrap();
    config.config_sha256 = "03".repeat(32);
    config
}

#[test]
fn local_refusal_manifest_save_failure_allows_reports_health_and_retry() {
    use crate::supervisor::Cancellation;
    let state = crate::state::testutil::tmpdir();
    let inputs = crate::state::testutil::tmpdir();
    let now = 1_700_000_010_000;
    let mut sensor = sensor_with_box_options(state.path(), &inputs.path().join("audit.log"), now, false, false);
    let cancel = Cancellation::default();
    set_peer_supported(sensor.db(), true).unwrap();
    sensor.blackbox_mut().unwrap().set_free_space_probe(plenty());
    sensor.tick(now, &cancel).unwrap();
    let bb = sensor.blackbox_mut().unwrap();
    assert!(bb.projections.is_none());
    assert_eq!(bb.manifest.reported_state.as_deref(), Some(STATE_RECORDING));
    assert!(!bb.manifest_dirty);
    assert!(!bb.refusal_manifest_dirty);
    let writes = bb.manifest_writes;

    // Block only replacement of the manifest. The inbox and spool remain usable.
    let manifest = bb.dir.join(MANIFEST_FILE);
    let backup = bb.dir.join("fixture-manifest-backup");
    fs::rename(&manifest, &backup).unwrap();
    fs::create_dir(&manifest).unwrap();
    stage_local_clear(state.path(), 1).unwrap();
    let due = now + MANIFEST_SAVE_MS;
    let turn = sensor.tick(due, &cancel).unwrap();
    assert!(!turn.incomplete);
    assert!(!dir_has(state.path(), LOCAL_CLEAR_FILE));
    let heartbeat: i64 =
        sensor.db().query_row("SELECT heartbeat_ms FROM endpoint_meta WHERE id=1", [], |r| r.get(0)).unwrap();
    assert_eq!(heartbeat, due);
    assert!(spooled(sensor.db()).iter().any(|(src, d)| {
        src == "blackbox" && s(d, "kind") == LOCAL_CLEAR_KIND && d["refusal_count"].as_u64() == Some(1)
    }));
    let bb = sensor.blackbox_mut().unwrap();
    assert!(!bb.manifest_dirty);
    assert!(bb.refusal_manifest_dirty);
    assert_eq!(bb.last_manifest_save_ms, Some(due));
    assert_eq!(bb.manifest_writes, writes);
    assert_eq!(bb.manifest.stats.clears_refused, 1);
    assert_eq!(bb.local_clear_pending, 0);

    fs::remove_dir(&manifest).unwrap();
    fs::rename(backup, &manifest).unwrap();
    sensor.tick(due + sensor.tick_ms(), &cancel).unwrap();
    let bb = sensor.blackbox_mut().unwrap();
    assert_eq!(bb.manifest_writes, writes);
    assert!(bb.refusal_manifest_dirty);
    assert_eq!(load_manifest(&bb.dir).unwrap().unwrap().stats.clears_refused, 0);

    sensor.tick(due + MANIFEST_SAVE_MS, &cancel).unwrap();
    let bb = sensor.blackbox_mut().unwrap();
    assert_eq!(bb.manifest_writes, writes + 1);
    assert!(!bb.refusal_manifest_dirty);
    assert_eq!(load_manifest(&bb.dir).unwrap().unwrap().stats.clears_refused, 1);
}

#[test]
fn local_refusal_manifest_save_failure_still_propagates_when_ordinary_changes_are_pending() {
    let state = crate::state::testutil::tmpdir();
    let db = state_db(state.path());
    let mut bb = Blackbox::open(state.path(), BlackboxConfig::default(), &db).unwrap();
    bb.set_free_space_probe(plenty());
    bb.tick(0).unwrap();
    stage_local_clear(state.path(), 1).unwrap();
    bb.refuse_local_clear().unwrap();
    bb.set_pause(Some("free_space"));

    let manifest = bb.dir.join(MANIFEST_FILE);
    fs::remove_file(&manifest).unwrap();
    fs::create_dir(&manifest).unwrap();
    assert_eq!(bb.tick(1).unwrap_err().code(), "not_regular_file");
    assert!(bb.manifest_dirty);
    assert!(bb.refusal_manifest_dirty);
}

fn fail_second_space_probe() -> FreeSpaceFn {
    let probes = AtomicU64::new(0);
    Box::new(move |_| {
        if probes.fetch_add(1, Ordering::Relaxed) == 1 {
            Err(reject("fixture_projection_free_space"))
        } else {
            Ok(FreeSpace { avail: 1 << 40, total: 1 << 41 })
        }
    })
}

#[test]
fn projection_storage_failure_preserves_an_ordinary_buffer_one_below_threshold_and_the_next_turn() {
    use crate::supervisor::Cancellation;
    let state = crate::state::testutil::tmpdir();
    let inputs = crate::state::testutil::tmpdir();
    let now = 1_700_000_010_000;
    let mut sensor = projection_sensor(state.path(), &inputs.path().join("audit.log"), now);
    let bb = sensor.blackbox_mut().unwrap();
    let ordinary = ev(Source::Journal, Route::RetainOnly, now, 42);
    for _ in 1..FLUSH_RECORDS {
        bb.append(std::slice::from_ref(&ordinary), now).unwrap();
    }
    let expected = bb.pending.lines.clone();
    bb.set_free_space_probe(fail_second_space_probe());
    bb.buffer_projection(&ev(Source::Audit, Route::RetainOnly, now, 1));

    let turn = sensor.tick(now, &Cancellation::default()).unwrap();
    assert!(!turn.incomplete);
    assert_eq!(crate::state::counter(sensor.db(), crate::audit_exec::BOX_EXEC_DROPPED).unwrap(), 1);
    let bb = sensor.blackbox_mut().unwrap();
    assert_eq!(bb.pending.records, FLUSH_RECORDS - 1);
    assert_eq!(bb.pending.lines, expected);
    assert!(bb.manifest.segments.is_empty());
    let next = sensor.tick(now + FLUSH_MS, &Cancellation::default()).unwrap();
    assert!(!next.incomplete);
    let bb = sensor.blackbox_mut().unwrap();
    assert_eq!(bb.pending.records, 0);
    let path = bb.dir.join(&bb.manifest.segments[0].file);
    let mut actual = Vec::new();
    flate2::read::MultiGzDecoder::new(fs::File::open(path).unwrap()).read_to_end(&mut actual).unwrap();
    assert_eq!(actual, expected);
}

#[test]
fn a_projection_only_dirty_manifest_save_failure_allows_health_and_the_next_turn() {
    use crate::supervisor::Cancellation;
    let state = crate::state::testutil::tmpdir();
    let inputs = crate::state::testutil::tmpdir();
    let now = 1_700_000_010_000;
    let mut sensor = projection_sensor(state.path(), &inputs.path().join("audit.log"), now);
    let bb = sensor.blackbox_mut().unwrap();
    bb.set_free_space_probe(plenty());
    bb.buffer_projection(&ev(Source::Audit, Route::RetainOnly, now, 1));
    // An ordinary writer could save here, but only the projection makes it dirty.
    bb.flush(now).unwrap();
    assert!(!bb.manifest_dirty);
    assert!(bb.projections.as_ref().unwrap().dirty);
    let manifest = bb.dir.join(MANIFEST_FILE);
    let backup = bb.dir.join("fixture-manifest-backup");
    fs::rename(&manifest, &backup).unwrap();
    fs::create_dir(&manifest).unwrap();

    let turn = sensor.tick(now, &Cancellation::default()).unwrap();
    assert!(!turn.incomplete);
    assert!(
        spooled(sensor.db()).iter().any(|(_, d)| d.get("box_exec_storage_failures").and_then(Value::as_u64) == Some(1))
    );
    let bb = sensor.blackbox_mut().unwrap();
    assert!(bb.projections.as_ref().unwrap().dirty);
    fs::remove_dir(&manifest).unwrap();
    fs::rename(backup, &manifest).unwrap();
    sensor.tick(now + MANIFEST_SAVE_MS, &Cancellation::default()).unwrap();
    let bb = sensor.blackbox_mut().unwrap();
    assert!(!bb.projections.as_ref().unwrap().dirty);
    assert_eq!(bb.summary().records, 1);
}

#[test]
fn a_buffered_projection_timer_flush_failure_leaves_ordinary_disk_records_untouched() {
    use crate::supervisor::Cancellation;
    let state = crate::state::testutil::tmpdir();
    let inputs = crate::state::testutil::tmpdir();
    let now = 1_700_000_010_000;
    let mut sensor = projection_sensor(state.path(), &inputs.path().join("audit.log"), now);
    let bb = sensor.blackbox_mut().unwrap();
    bb.set_free_space_probe(plenty());
    bb.append(&[ev(Source::Journal, Route::RetainOnly, now, 42)], now).unwrap();
    bb.flush(now).unwrap();
    sensor.tick(now, &Cancellation::default()).unwrap();
    let bb = sensor.blackbox_mut().unwrap();
    let path = bb.dir.join(&bb.manifest.segments[0].file);
    let ordinary = fs::read(&path).unwrap();
    let chain = bb.manifest.chain.clone();
    bb.buffer_projection(&ev(Source::Audit, Route::RetainOnly, now, 1));
    bb.set_free_space_probe(fail_second_space_probe());
    let turn = sensor.tick(now + LIMITS_INTERVAL_MS, &Cancellation::default()).unwrap();
    assert!(!turn.incomplete);
    assert_eq!(crate::state::counter(sensor.db(), crate::audit_exec::BOX_EXEC_DROPPED).unwrap(), 1);
    let bb = sensor.blackbox_mut().unwrap();
    assert_eq!(bb.manifest.chain, chain);
    assert_eq!(fs::read(path).unwrap(), ordinary);
    assert_eq!(bb.projections.as_ref().unwrap().pending.records, 0);
}

#[test]
fn idle_upkeep_accounts_for_a_dropped_projection() {
    use crate::supervisor::Cancellation;
    let state = crate::state::testutil::tmpdir();
    let inputs = crate::state::testutil::tmpdir();
    let now = 1_700_000_010_000;
    let mut sensor = projection_sensor(state.path(), &inputs.path().join("audit.log"), now);
    sensor.blackbox_mut().unwrap().set_free_space_probe(plenty());
    sensor.tick(now, &Cancellation::default()).unwrap();
    let idle = now + 1_000;
    sensor.db().execute("UPDATE endpoint_sources SET next_ms=?1", [idle + 1_000]).unwrap();
    let bb = sensor.blackbox_mut().unwrap();
    bb.buffer_projection(&ev(Source::Audit, Route::RetainOnly, now, 1));
    bb.last_limits_ms = Some(idle - LIMITS_INTERVAL_MS);
    bb.set_free_space_probe(fail_second_space_probe());

    // Floor upkeep is due while collection and its clock checkpoint are idle.
    let turn = sensor.tick(idle, &Cancellation::default()).unwrap();
    assert_eq!(turn.attempted, 0);
    assert!(!turn.incomplete);
    assert_eq!(crate::state::counter(sensor.db(), crate::audit_exec::BOX_EXEC_DROPPED).unwrap(), 1);
    let saved: i64 = sensor.db().query_row("SELECT last_ms FROM endpoint_schedule", [], |r| r.get(0)).unwrap();
    assert_eq!(saved, now);
}

mod fleet_decoder {
    use serde::{Deserialize, Serialize};

    // Frozen copies of a99defbe's strict manifest and cut intent decoder.
    /// Counters and states kept in the manifest.
    #[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
    #[serde(deny_unknown_fields)]
    struct BlackboxStats {
        /// Sealed segments removed, by cause: a manager's ticket, a local clear, an overwrite.
        cleared_segments: u64,
        local_cleared_segments: u64,
        overwritten_segments: u64,
        /// What removed data last (`clear`, `local_clear`, `overwrite`) and when.
        last_removal: Option<String>,
        last_removal_ms: Option<i64>,
        /// Records not written because recording was paused under the floor.
        dropped_paused: u64,
        /// Records not written because the box was full and no clear had come (D6).
        dropped_full: u64,
        /// Set while the box is full and waiting for a clear (D6), with its cause (E5): `bytes`
        /// or `segments` (a box under the floor is `paused_free_space`, cause `free_space`).
        full_since_ms: Option<i64>,
        full_cause: Option<String>,
        /// Segments found cut (missing with no intent, or a sealed one changed) and written into
        /// the chain as `loss` entries (E3).
        lost_segments: u64,
        /// Reports dropped because too many were waiting.
        reports_dropped: u64,
        /// Clears refused, and the last refusal's code.
        clears_refused: u64,
        last_clear_refusal: Option<String>,
        /// Why recording is paused now (`free_space`, `write_error`), if it is.
        pause_reason: Option<String>,
        /// Buffered records lost to a failed write.
        unflushed_lost: u64,
        unclean_starts: u64,
        torn_tails: u64,
        orphans_adopted: u64,
        /// Segments the manifest listed that were gone at open.
        vanished_segments: u64,
        /// Segments shorter than the manifest said, or a sealed segment whose length changed.
        altered_segments: u64,
        manifest_rebuilt: u64,
        /// Cut intents found on disk that could not be read (B-3). Each is kept; no cut runs.
        #[serde(default)]
        intents_unreadable: u64,
    }

    /// The chain (D4, D6). `head` and `prev` are 64 hex characters, or empty before the first entry.
    #[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
    #[serde(deny_unknown_fields)]
    struct ChainState {
        seq: u64,
        head: String,
        prev: String,
    }

    #[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
    #[serde(deny_unknown_fields)]
    struct SegmentMeta {
        id: u64,
        file: String,
        /// The end of the last verified member: everything before it is whole gzip members.
        bytes: u64,
        records: u64,
        min_ms: i64,
        max_ms: i64,
        created_ms: i64,
        sources: Vec<String>,
        closed: bool,
        /// Set when sealed (D4).
        #[serde(default)]
        sha256: Option<String>,
        #[serde(default)]
        chain: Option<String>,
    }

    #[derive(Debug, Clone, Serialize, Deserialize)]
    #[serde(deny_unknown_fields)]
    pub(super) struct Manifest {
        schema: String,
        next_segment_id: u64,
        segments: Vec<SegmentMeta>,
        stats: BlackboxStats,
        #[serde(default)]
        chain: ChainState,
        /// The box's identity (16 hex), random when the box is made or its manifest rebuilt (E2).
        epoch: String,
        /// The last clear ticket applied: its number and digest, and the result it got.
        #[serde(default)]
        last_clear_ticket: u64,
        #[serde(default)]
        last_clear_digest: Option<String>,
        #[serde(default)]
        last_clear_result: Option<Report>,
        /// The id of the last cut whose chain entry is written (E3: an intent is finished once).
        #[serde(default)]
        last_cut_id: Option<String>,
        /// The state last reported on the control lane.
        #[serde(default)]
        reported_state: Option<String>,
        /// Reports not yet admitted to the spool (clears, refusals, local clears, losses).
        #[serde(default)]
        unreported: Vec<Report>,
        /// The number the next report gets (B-1). Never reused: at open it is raised above the
        /// mark the spool keeps of the last report admitted.
        #[serde(default)]
        next_report_seq: u64,
    }

    /// One report for the control lane (D6, E3).
    #[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
    #[serde(deny_unknown_fields)]
    struct Report {
        kind: String,
        status: String,
        reason: String,
        ticket_no: u64,
        request_id: String,
        from_segment: u64,
        through_segment: u64,
        removed: u64,
        chain_seq: u64,
        chain_head: String,
        /// The newest record time of a sealed segment (seal reports only).
        #[serde(default)]
        newest_ms: i64,
        /// This report's own number (B-1): two reports never encode alike, and the spool's mark
        /// of the last one admitted keeps each from being admitted twice.
        #[serde(default)]
        rseq: u64,
    }

    /// An accepted cut, written durably before the first unlink (E3).
    #[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
    #[serde(deny_unknown_fields)]
    pub(super) struct CutIntent {
        /// sha256 of this intent's other fields: names the cut.
        id: String,
        /// `clear`, `local_clear` or `overwrite`.
        kind: String,
        /// The chain payload: a ticket's digest, `local`, or the overwritten segment's sha256.
        payload: String,
        ticket_no: u64,
        request_id: String,
        from: u64,
        through: u64,
        through_chain: String,
        /// How many sealed segments the range held when the cut was accepted. The intent names
        /// the range, never a list, so its size does not grow with the box (B-3).
        count: u64,
    }
}

#[test]
fn downgrade_to_a99defb_decodes_refusals_projections_overflow_and_restart_with_an_outstanding_cut() {
    let c = Clearing::new();
    let db = state_db(c.dir.path());
    let config = BlackboxConfig { proof_reports: true, ..c.cfg() };
    let mut bb = clearing_box_with_config(&c, &db, config.clone());
    let sp = spool(&db);

    // The old decoder must see the same epoch, chain, ticket data, counters and queue.
    fn old_manifest(bb: &Blackbox) -> serde_json::Value {
        let bytes = fs::read(bb.dir.join(MANIFEST_FILE)).unwrap();
        let old: fleet_decoder::Manifest =
            spud_proto::from_slice(&bytes, &Limits::with_max_bytes(MAX_MANIFEST_BYTES as usize)).unwrap();
        let old = serde_json::to_value(old).unwrap();
        assert_eq!(old, serde_json::from_slice::<serde_json::Value>(&bytes).unwrap());
        old
    }

    bb.set_peer(false);
    let epoch = bb.manifest.epoch.clone();
    let first = segment_ids(&bb)[0];
    let first_chain = bb.segment_chain(first).unwrap().to_owned();
    for _ in 0..2 {
        stage_local_clear(c.dir.path(), first).unwrap();
        bb.refuse_local_clear().unwrap();
        bb.save_manifest().unwrap();
        let old = old_manifest(&bb);
        assert_eq!(old["epoch"].as_str(), Some(epoch.as_str()));
        assert_eq!(old["stats"]["clears_refused"].as_u64(), Some(bb.manifest.stats.clears_refused));
    }
    bb.set_peer(true);
    proof_turn(&mut bb, &sp, 100_000);
    assert!(bb.dir.join(proof::FILE).is_file());
    bb.save_manifest().unwrap();
    old_manifest(&bb);
    assert!(spooled(&db).iter().any(|(_, d)| d.get("refusal_count").and_then(Value::as_u64) == Some(2)));

    bb.set_test_caps(None, None, Some(0));
    bb.enable_projections();
    let records = bb.summary().records;
    bb.buffer_projection(&ev(Source::Audit, Route::RetainOnly, 101_000, 1));
    bb.flush(101_000).unwrap();
    bb.save_manifest().unwrap();
    old_manifest(&bb);
    assert_eq!(bb.summary().records, records + 1);
    assert_eq!(bb.segment_chain(first), Some(first_chain.as_str()));

    bb.set_peer(false);
    for _ in 0..=MAX_UNREPORTED {
        let report = bb.report_of(LOSS_KIND, "lost", "fixture");
        bb.push_report(report);
    }
    bb.save_manifest().unwrap();
    let overflow = old_manifest(&bb);
    assert_eq!(overflow["unreported"].as_array().unwrap().len(), MAX_UNREPORTED);
    assert_eq!(overflow["stats"]["reports_dropped"].as_u64(), Some(1));
    bb.manifest.unreported.pop();
    bb.save_manifest().unwrap();
    let before_cut = old_manifest(&bb);

    bb.crash_at = Some(CrashAt::Intent);
    // Leave the durable accepted intent as a crash after recording it would.
    let payload = spud_proto::digest::sha256_hex(b"fixture-cut").as_str().to_owned();
    let err = bb.cut("clear", payload, 1, "fixture-cut".into(), first, first, 102_000).unwrap_err();
    assert_eq!(err.code(), "test_crash");
    assert_eq!(old_manifest(&bb), before_cut);
    let bytes = fs::read(bb.dir.join(CLEAR_INTENT_FILE)).unwrap();
    let old_intent: fleet_decoder::CutIntent =
        spud_proto::from_slice(&bytes, &Limits::with_max_bytes(MAX_INTENT_BYTES as usize)).unwrap();
    assert_eq!(serde_json::to_value(old_intent).unwrap(), serde_json::from_slice::<serde_json::Value>(&bytes).unwrap());

    drop(bb);
    let bb = proof_fixture_open(c.dir.path(), config, &db, 103_000);
    let restarted = old_manifest(&bb);
    assert_eq!(restarted["epoch"].as_str(), Some(epoch.as_str()));
    assert_eq!(restarted["stats"]["clears_refused"].as_u64(), Some(2));
    assert_eq!(restarted["stats"]["reports_dropped"].as_u64(), Some(1));
    assert_eq!(restarted["last_clear_ticket"].as_u64(), Some(1));
    assert!(bb.manifest.unreported.iter().any(|r| r.kind == LOSS_KIND));
    assert!(bb.manifest.unreported.iter().any(|r| r.kind == CLEAR_RESULT_KIND));
    assert!(!dir_has(c.dir.path(), CLEAR_INTENT_FILE));
}

const PROOF_LINKS: &str = "blackbox_proof_links";
const PROOF_CHECKPOINT: &str = "blackbox_proof_checkpoint";
const PROOF_TIME: i64 = 1_700_000_000_000;

fn proof_config() -> BlackboxConfig {
    BlackboxConfig { proof_reports: true, ..BlackboxConfig::default() }
}

fn stable_proof_clock(now: i64) -> Option<(u128, i64, i64)> {
    Some((1, now, now))
}

pub(super) fn proof_fixture_open(dir: &Path, cfg: BlackboxConfig, db: &Connection, now: i64) -> Blackbox {
    proof_fixture_open_with_clock(dir, cfg, db, now, stable_proof_clock)
}

fn proof_fixture_start(db: &Connection) -> Option<u64> {
    crate::state::bump(db, crate::state::SUPERVISOR_STARTS, 1).unwrap();
    Some(crate::state::counter(db, crate::state::SUPERVISOR_STARTS).unwrap())
}

fn proof_fixture_open_with_clock(
    dir: &Path, cfg: BlackboxConfig, db: &Connection, now: i64,
    clock: fn(i64) -> Option<(u128, i64, i64)>,
) -> Blackbox {
    proof_fixture_open_mode(dir, cfg, db, now, clock, clear_v2::OpenMode::Ordinary).unwrap()
}

pub(super) fn proof_fixture_open_mode(
    dir: &Path,
    cfg: BlackboxConfig,
    db: &Connection,
    now: i64,
    clock: fn(i64) -> Option<(u128, i64, i64)>,
    mode: clear_v2::OpenMode<'_>,
) -> Result<Blackbox, AgentError> {
    Blackbox::open_with_mode(dir, cfg, db, proof_fixture_start(db), mode, |bb| {
        bb.set_free_space_probe(plenty());
        bb.proof.as_mut().unwrap().fixture_clock(clock);
        bb.start_proof(|| Ok(spool(db)), now);
        proof_spool(db, bb).establish_proof_transport(Default::default());
    })
}

fn proof_spool<'a>(db: &'a Connection, bb: &Blackbox) -> SpoolSink<'a> {
    let mut shared = crate::spool::BoxSpool::load(db, Some(true)).unwrap();
    shared.proof_transport = bb.proof_transport();
    SpoolSink::with_box_spool(db, DEV, 1, spud_proto::digest::sha256_hex(b"p"), SpoolLimits::default(), shared).unwrap()
}

pub(super) fn proof_turn(bb: &mut Blackbox, spool: &SpoolSink<'_>, now: i64) {
    let drained = bb.report_critical(spool, now).unwrap();
    bb.report_proof(spool, now, drained);
}

pub(super) fn proof_records(db: &Connection) -> Vec<Map> {
    proof_records_with_checkpoint_version(db, 1)
}

pub(super) fn proof_records_with_checkpoint_version(db: &Connection, checkpoint_version: i64) -> Vec<Map> {
    use spud_wire::msg::EventRecord;

    let mut query = db.prepare("SELECT body FROM spool WHERE source='blackbox' ORDER BY seq").unwrap();
    let mut rows = Vec::new();
    for body in query.query_map([], |r| r.get::<_, Vec<u8>>(0)).unwrap() {
        let body = body.unwrap();
        let record: EventRecord = spud_proto::from_slice(&body, &Limits::EVENT).unwrap();
        let data = record.body.get("data").unwrap().as_object().unwrap();
        if data.contains_key("proof") {
            assert_eq!(record.body.get("route").and_then(Value::as_str), Some("retain_only"));
            assert!(body.len() <= crate::spool::PROOF_RECORD_BYTES);
            assert_eq!(record.canonical_bytes(MAX_EVENT_BYTES).unwrap(), body);
            let version = if s(data, "kind") == PROOF_CHECKPOINT { checkpoint_version } else { 1 };
            assert_eq!(data["proof"].get("version").and_then(Value::as_i64), Some(version));
            rows.push(data.clone());
        }
    }
    rows
}

pub(super) fn proof_json(data: &Map) -> serde_json::Value {
    serde_json::Value::try_from(data["proof"].clone()).unwrap()
}

#[test]
fn proof_worked_vector_matches_live_chain_and_wire_links() {
    let dir = crate::state::testutil::tmpdir();
    let db = state_db(dir.path());
    let mut bb = proof_fixture_open(dir.path(), proof_config(), &db, PROOF_TIME);
    let sp = spool(&db);
    bb.set_free_space_probe(plenty());
    proof_turn(&mut bb, &sp, PROOF_TIME);

    let vector = [
        ("member", "11", "8b795005172f2ecc8a432087478e0943442b76e1e762c0fd25701a8fe51426d3"),
        ("member", "22", "e00c2b731f415d25789438ec56206de12e6c574516f85476e222d1c734ca329c"),
        ("member", "33", "e2c94247d1a68dc4d5b33d62d8e5b807a2ffcb10ad99dbb8947746303b2f4412"),
        ("seal", "44", "7875a1cd6fc26329902097e9ba1c0b58a2192543f4d13bbe76583a2e5446dbd6"),
    ];
    for (kind, pair, head) in vector {
        assert_eq!(bb.chain_append(kind, 1, &pair.repeat(32), PROOF_TIME + 1), head);
    }
    proof_turn(&mut bb, &sp, PROOF_TIME + 1);
    let rows = proof_records(&db);
    assert_eq!(rows.len(), 2);
    assert_eq!(s(&rows[1], "kind"), PROOF_LINKS);
    let chunk = proof_json(&rows[1]);
    assert_eq!(chunk.as_object().unwrap().len(), 2);
    let links = chunk["links"].as_array().unwrap();
    assert_eq!(links.len(), vector.len());
    for (i, ((kind, pair, head), link)) in vector.iter().zip(links).enumerate() {
        assert_eq!(*link, serde_json::json!({
            "seq": i + 1, "kind": kind, "segment": 1, "payload": pair.repeat(32), "head": head, "loss": false,
        }));
    }
}

#[test]
fn proof_root_links_seal_and_checkpoint_describe_real_ring() {
    let dir = crate::state::testutil::tmpdir();
    let db = state_db(dir.path());
    let mut bb = proof_fixture_open(dir.path(), proof_config(), &db, PROOF_TIME + 30);
    let sp = spool(&db);
    bb.set_free_space_probe(plenty());
    let times = [PROOF_TIME + 20, PROOF_TIME + 10, PROOF_TIME + 30];
    let mut members = Vec::new();
    for (i, at) in times.into_iter().enumerate() {
        let e = ev(Source::Journal, Route::RetainOnly, at, i as i64);
        let mut line = e.encoded().to_vec();
        line.push(b'\n');
        members.push(hex::encode(Sha256::digest(encode_member(&line).unwrap())));
        bb.append(&[e], PROOF_TIME + 30).unwrap();
        bb.flush(PROOF_TIME + 30).unwrap();
    }
    let seal_at = PROOF_TIME + 40;
    bb.seal(0, seal_at).unwrap();
    let at = PROOF_TIME + 600_000 + 30;
    proof_turn(&mut bb, &sp, at);

    let rows = proof_records(&db);
    assert_eq!(
        rows.iter().map(|d| s(d, "kind")).collect::<Vec<_>>(),
        [PROOF_CHECKPOINT, PROOF_LINKS, SEAL_KIND, PROOF_CHECKPOINT],
    );
    let side_len = fs::metadata(bb.dir.join(proof::FILE)).unwrap().len();
    eprintln!("proof side bytes for three members, their seal and a checkpoint: {side_len}");
    let root = proof_json(&rows[0]);
    assert_eq!(root, serde_json::json!({
        "version": 1, "observed_ms": PROOF_TIME + 30, "seq": 0, "head": "",
        "first_sealed": null, "last_sealed": null, "open": null, "sealed_count": 0, "newest_ms": null,
        "enabled": true, "pull_active": false, "clock_valid": true, "scope_valid": true,
        "on_full": "keep_oldest", "state": "recording", "cause": null, "used_bytes": 0,
        "cap_bytes": DEFAULT_MAX_BYTES, "report_percent": DEFAULT_REPORT_PERCENT, "segment_limit": MAX_SEGMENTS,
        "rejected_member_bytes": null, "proof_gaps": 0, "collection_loss": null,
    }));
    let seg = &bb.manifest.segments[0];
    let raw = fs::read(bb.dir.join(&seg.file)).unwrap();
    let file_hash = hex::encode(Sha256::digest(&raw));
    let chunk = proof_json(&rows[1]);
    let links = chunk["links"].as_array().unwrap();
    assert_eq!(links.len(), 4);
    let mut head = String::new();
    for (i, (link, payload)) in links.iter().zip(members.iter().chain([&file_hash])).enumerate() {
        let kind = if i == 3 { "seal" } else { "member" };
        head = chain_link(&head, i as u64 + 1, kind, seg.id, payload);
        assert_eq!(*link, serde_json::json!({
            "seq": i + 1, "kind": kind, "segment": seg.id, "payload": payload, "head": head, "loss": false,
        }));
    }
    let seal = &rows[2];
    assert_eq!(s(seal, "status"), "sealed");
    assert_eq!(s(seal, "reason"), "ok");
    assert_eq!(s(seal, "request_id"), "");
    for name in ["removed_segments", "ticket_no"] {
        assert_eq!(seal[name].as_u64(), Some(0));
    }
    for name in ["from_segment", "through_segment"] {
        assert_eq!(seal[name].as_u64(), Some(seg.id));
    }
    assert_eq!(seal["chain_seq"].as_u64(), Some(4));
    assert_eq!(seal["chain_head"].as_str(), Some(head.as_str()));
    assert_eq!(seal["newest_ms"].as_i64(), Some(PROOF_TIME + 30));
    assert_eq!(proof_json(seal), serde_json::json!({
        "version": 1, "oldest_ms": PROOF_TIME + 10, "newest_ms": PROOF_TIME + 30, "observed_ms": seal_at,
        "bytes": raw.len(), "records": 3, "file_sha256": file_hash, "clock_valid": true, "collection_valid": true,
    }));
    let emitted: i64 = db.query_row(
        "SELECT admitted_ms FROM spool WHERE instr(CAST(body AS TEXT), 'collection_valid') > 0",
        [], |r| r.get(0),
    ).unwrap();
    assert_eq!(emitted, at);
    let mut expected = root;
    for (key, value) in serde_json::json!({
        "observed_ms": at, "seq": 4, "head": head, "first_sealed": seg.id, "last_sealed": seg.id,
        "sealed_count": 1, "newest_ms": PROOF_TIME + 30, "used_bytes": raw.len(),
    }).as_object().unwrap() {
        expected[key] = value.clone();
    }
    assert_eq!(proof_json(&rows[3]), expected);

    let all = spooled(&db);
    assert_eq!(s(&all[0].1, "kind"), PROOF_CHECKPOINT);
    assert_eq!(s(&all[1].1, "kind"), SEAL_KIND);
    assert!(!all[1].1.contains_key("proof"));
    assert_eq!(s(&all[2].1, "kind"), STATE_KIND);
    assert!(all.windows(2).all(|w| w[0].1["report_seq"].as_u64() < w[1].1["report_seq"].as_u64()));

    bb.set_free_space_probe(Box::new(|_| Ok(FreeSpace { avail: 0, total: 1 << 41 })));
    bb.tick(at + 1).unwrap();
    proof_turn(&mut bb, &sp, at + 1);
    assert_eq!(proof_json(proof_records(&db).last().unwrap()), expected);
    bb.set_free_space_probe(plenty());
    proof_turn(&mut bb, &sp, at + 60_000);
    expected["observed_ms"] = (at + 60_000).into();
    expected["state"] = STATE_PAUSED_FREE_SPACE.into();
    expected["cause"] = "free_space".into();
    assert_eq!(proof_json(proof_records(&db).last().unwrap()), expected);
}

#[test]
fn proof_chunks_split_a_33_link_burst() {
    let dir = crate::state::testutil::tmpdir();
    let db = state_db(dir.path());
    let mut bb = filled(dir.path(), &db, proof_config(), 33, PROOF_TIME);
    let sp = spool(&db);
    proof_turn(&mut bb, &sp, PROOF_TIME + 33);
    proof_turn(&mut bb, &sp, PROOF_TIME + 34);
    let chunks: Vec<_> = proof_records(&db).iter().filter(|d| s(d, "kind") == PROOF_LINKS).map(proof_json).collect();
    let links: Vec<_> = chunks.iter().map(|c| c["links"].as_array().unwrap()).collect();
    assert_eq!(links.iter().map(|a| a.len()).collect::<Vec<_>>(), [7, 7, 7, 7, 5]);
    for (i, l) in links.into_iter().flatten().enumerate() {
        assert_eq!(l["seq"].as_u64(), Some(i as u64 + 1));
    }
}

#[test]
fn proof_overflow_persists_a_gap_without_losing_an_ordinary_member() {
    let dir = crate::state::testutil::tmpdir();
    let db = state_db(dir.path());
    let mut bb = filled(dir.path(), &db, proof_config(), 1, PROOF_TIME);
    let payload = "11".repeat(32);
    for _ in 1..64 * proof::MAX_LINKS {
        bb.chain_append("member", 1, &payload, PROOF_TIME);
    }
    bb.append(&[ev(Source::Journal, Route::RetainOnly, PROOF_TIME + 1, 2)], PROOF_TIME + 1).unwrap();
    bb.flush(PROOF_TIME + 1).unwrap();
    bb.set_peer(false);
    let sp = spool(&db);
    proof_turn(&mut bb, &sp, PROOF_TIME + 1);
    let raw = fs::read(bb.dir.join(proof::FILE)).unwrap();
    assert!(raw.len() <= 1_048_576);
    let side: serde_json::Value = serde_json::from_slice(&raw).unwrap();
    assert_eq!(side["pending"].as_array().unwrap().len(), 64);
    assert_eq!(side["gaps"], 1);
    assert_eq!(bb.summary().records, 2);
    let file = File::open(bb.dir.join(segment_file_name(1))).unwrap();
    let mut decoded = String::new();
    flate2::read::MultiGzDecoder::new(file).read_to_string(&mut decoded).unwrap();
    assert_eq!(decoded.lines().count(), 2);

    bb.set_peer(true);
    bb.save_manifest().unwrap();
    let mut rows = Vec::new();
    for turn in 0..=17 {
        proof_turn(&mut bb, &sp, PROOF_TIME + 60_000 + turn);
        rows.extend(proof_records(&db));
        if let Some(offered) = sp.offer(Default::default()).unwrap() {
            sp.acknowledge(&spud_wire::msg::CommitAck {
                stream: offered.stream.clone(), epoch: offered.epoch, committed_through: offered.last_seq(),
                accepted: offered.count, duplicates: 0,
            }).unwrap();
        }
    }
    let checkpoint = rows.last().unwrap();
    assert_eq!(s(checkpoint, "kind"), PROOF_CHECKPOINT);
    assert_eq!(proof_json(checkpoint)["proof_gaps"], 1);
    assert_eq!(proof_json(checkpoint)["collection_loss"], serde_json::Value::Null);
}

#[test]
fn proof_admission_failure_preserves_notes_and_commits_the_supervisor_health() {
    use crate::supervisor::Cancellation;

    let state = crate::state::testutil::tmpdir();
    let inputs = crate::state::testutil::tmpdir();
    let mut sensor = sensor_with_box_options(state.path(), &inputs.path().join("audit.log"), PROOF_TIME, false, true);
    set_peer_supported(sensor.db(), true).unwrap();
    sensor.blackbox_mut().unwrap().set_free_space_probe(plenty());
    establish_sensor_transport(&mut sensor);
    let root = proof_records(sensor.db()).into_iter().next().unwrap();
    let bb = sensor.blackbox_mut().unwrap();
    let image: serde_json::Value = serde_json::from_slice(&fs::read(bb.dir.join(proof::FILE)).unwrap()).unwrap();
    assert_eq!(proof_json(&root)["observed_ms"], image["last_checkpoint"]["observed_ms"]);
    bb.append(&[ev(Source::Journal, Route::RetainOnly, PROOF_TIME, 1)], PROOF_TIME).unwrap();
    bb.flush(PROOF_TIME).unwrap();
    sensor.db().execute_batch(
        "CREATE TRIGGER reject_proof BEFORE INSERT ON spool
         WHEN instr(CAST(NEW.body AS TEXT), 'blackbox_proof_links') > 0
         BEGIN SELECT RAISE(ABORT, 'fixture proof failure'); END;",
    ).unwrap();
    let cancel = Cancellation::default();
    assert!(!sensor.tick(PROOF_TIME, &cancel).unwrap().incomplete);
    assert_eq!(proof_records(sensor.db()).iter().map(|d| s(d, "kind")).collect::<Vec<_>>(), [PROOF_CHECKPOINT]);
    assert!(spooled(sensor.db()).iter().any(|(_, d)| s(d, "kind") == STATE_KIND));
    let heartbeat: i64 = sensor.db().query_row("SELECT heartbeat_ms FROM endpoint_meta WHERE id=1", [], |r| r.get(0)).unwrap();
    assert_eq!(heartbeat, PROOF_TIME);
    let bb = sensor.blackbox_mut().unwrap();
    let side: serde_json::Value = serde_json::from_slice(&fs::read(bb.dir.join(proof::FILE)).unwrap()).unwrap();
    assert_eq!(side["pending"].as_array().unwrap().len(), 1);

    sensor.db().execute_batch("DROP TRIGGER reject_proof").unwrap();
    let retry = PROOF_TIME + sensor.tick_ms();
    sensor.tick(retry, &cancel).unwrap();
    let rows = proof_records(sensor.db());
    assert_eq!(rows.len(), 2);
    assert_eq!(rows[0], root);
    assert_eq!(s(&rows[1], "kind"), PROOF_LINKS);
}

#[test]
fn proof_explicit_false_matches_absent_except_for_config_digest_and_its_ids() {
    use crate::supervisor::{Cancellation, Config, Supervisor};

    let input = crate::state::testutil::tmpdir();
    let log = input.path().join("audit.log");
    write_private_file_atomic(&log, b"").unwrap();
    // Reuse both path strings so the two trusted files differ only by the setting.
    let run = |setting: &str| {
        let state_dir = input.path().join("state");
        ensure_private_dir(&state_dir).unwrap();
        let path = input.path().join("settings.toml");
        write_private_file_atomic(&path, format!(
            r#"
state_dir = {state_dir:?}
device = "{}"
epoch = 1
policy_digest = "{}"
[blackbox]
{setting}
[[sources]]
kind = "audit_exec"
id = "audit"
path = {log:?}
expected_uid = {}
boot_id = "fixture"
"#,
            "05".repeat(32), "02".repeat(32), spud_store::fs::current_uid(),
        ).as_bytes()).unwrap();
        let config = Config::parse(&path).unwrap();
        let digest = config.config_sha256.clone();
        assert!(!toml::to_string(config.blackbox.as_ref().unwrap()).unwrap().contains("proof_reports"));
        let mut sensor = Supervisor::open(config, PROOF_TIME, Default::default()).unwrap();
        sensor.set_work_clock(Box::new(|| 0));
        // Pinned bytes: the sensor's own load (read from /proc) differs from run to run.
        sensor.set_self_load(None);
        set_peer_supported(sensor.db(), true).unwrap();
        let bb = sensor.blackbox_mut().unwrap();
        bb.manifest.epoch = "0102030405060708".to_owned();
        bb.set_free_space_probe(plenty());
        bb.append(&[ev(Source::Journal, Route::RetainOnly, PROOF_TIME, 1)], PROOF_TIME).unwrap();
        bb.flush(PROOF_TIME).unwrap();
        bb.seal(0, PROOF_TIME + 1).unwrap();
        // Also exercise the ordinary member written by Drop.
        bb.append(&[ev(Source::Journal, Route::RetainOnly, PROOF_TIME + 2, 2)], PROOF_TIME + 2).unwrap();
        let ring = bb.dir.clone();
        sensor.tick(PROOF_TIME + 2, &Cancellation::default()).unwrap();
        drop(sensor);
        let db = state_db(&state_dir);
        let manifest = fs::read(ring.join(MANIFEST_FILE)).unwrap();
        assert!(!ring.join(proof::FILE).exists());
        assert!(!ring.join(OPEN_MARKER_FILE).exists());
        assert!(proof_records(&db).is_empty());
        assert!(spooled(&db).iter().any(|(_, row)| s(row, "kind") == SEAL_KIND));
        let members = load_manifest(&ring).unwrap().unwrap().segments;
        assert_eq!(members.len(), 2);
        assert_eq!(members[1].records, 1);
        let member_bytes: Vec<_> = members.iter().map(|seg| fs::read(ring.join(&seg.file)).unwrap()).collect();
        let mut query = db.prepare("SELECT seq,event_id,source,lane,bytes,body,admitted_ms FROM spool ORDER BY seq").unwrap();
        let rows: Vec<_> = query.query_map([], |r| {
            Ok((r.get::<_, i64>(0)?, r.get::<_, String>(1)?, r.get::<_, String>(2)?, r.get::<_, String>(3)?,
                r.get::<_, i64>(4)?, r.get::<_, Vec<u8>>(5)?, r.get::<_, i64>(6)?))
        }).unwrap().map(|row| {
            let (seq, mut id, source, lane, bytes, mut body, admitted_ms) = row.unwrap();
            if source == "health" {
                let mut record: spud_wire::msg::EventRecord = spud_proto::from_slice(&body, &Limits::EVENT).unwrap();
                let mut data = record.body.get("data").unwrap().as_object().unwrap().clone();
                assert_eq!(data.get("config_sha256").and_then(Value::as_str), Some(digest.as_str()));
                let original = AgentEvent::build(Source::Health, Route::RetainOnly, record.observed_ms, data.clone()).unwrap();
                assert_eq!(id, original.id().as_str());
                assert_eq!(record.cursor.as_deref(), Some(id.as_str()));
                let envelope = record.body.as_object_mut().unwrap();
                assert_eq!(envelope.get("event_id").and_then(Value::as_str), Some(id.as_str()));
                data.insert("config_sha256".into(), Value::from("00".repeat(32)));
                let normalized = AgentEvent::build(Source::Health, Route::RetainOnly, record.observed_ms, data.clone()).unwrap();
                id = normalized.id().as_str().to_owned();
                envelope.insert("event_id".into(), Value::from(id.as_str()));
                envelope.insert("data".into(), Value::Object(data));
                record.cursor = Some(id.clone());
                body = record.canonical_bytes(MAX_EVENT_BYTES).unwrap();
            }
            (seq, id, source, lane, bytes, body, admitted_ms)
        }).collect();
        assert_eq!(rows.iter().filter(|row| row.2 == "health").count(), 2);
        drop(query);
        drop(db);
        fs::remove_dir_all(state_dir).unwrap();
        (digest, (manifest, rows, member_bytes))
    };
    let (absent_digest, absent) = run("");
    let (false_digest, disabled) = run("proof_reports = false");
    assert_ne!(absent_digest, false_digest);
    assert_eq!(absent, disabled);
}

#[test]
fn proof_restart_with_stale_side_file_reports_a_gap_from_the_current_head() {
    let dir = crate::state::testutil::tmpdir();
    let db = state_db(dir.path());
    let sp = spool(&db);
    let mut bb = filled(dir.path(), &db, proof_config(), 1, PROOF_TIME);
    proof_turn(&mut bb, &sp, PROOF_TIME + 1);
    let path = bb.dir.join(proof::FILE);
    drop(bb);
    let stale = fs::read(&path).unwrap();

    let old = filled(dir.path(), &db, BlackboxConfig::default(), 1, PROOF_TIME + 2);
    let current = old.manifest.chain.clone();
    drop(old);
    assert_eq!(fs::read(path).unwrap(), stale);

    let mut bb = proof_fixture_open(dir.path(), proof_config(), &db, PROOF_TIME + 3);
    bb.set_free_space_probe(plenty());
    proof_turn(&mut bb, &sp, PROOF_TIME + 3);
    let rows = proof_records(&db);
    assert_eq!(rows.len(), 3);
    let checkpoint = proof_json(rows.last().unwrap());
    assert_eq!(checkpoint["proof_gaps"], 1);
    assert_eq!(checkpoint["scope_valid"], false);
    assert_eq!(checkpoint["seq"], current.seq);
    assert_eq!(checkpoint["head"], current.head);
    assert_eq!(checkpoint["open"], 1);
    assert_eq!(checkpoint["newest_ms"], PROOF_TIME + 2);
}

#[test]
fn proof_restart_does_not_replay_a_durably_admitted_note() {
    let dir = crate::state::testutil::tmpdir();
    let db = state_db(dir.path());
    let sp = spool(&db);
    let mut bb = filled(dir.path(), &db, proof_config(), 1, PROOF_TIME);
    bb.tick(PROOF_TIME + 1).unwrap();
    proof_turn(&mut bb, &sp, PROOF_TIME + 1);
    let before = proof_records(&db);
    assert_eq!(before.len(), 2);
    // A crash after the spool transaction and before compaction of the side file.
    super::crash(bb);
    let mut bb = proof_fixture_open(dir.path(), proof_config(), &db, PROOF_TIME + 2);
    bb.set_free_space_probe(plenty());
    bb.append(&[ev(Source::Journal, Route::RetainOnly, PROOF_TIME + 2, 2)], PROOF_TIME + 2).unwrap();
    bb.flush(PROOF_TIME + 2).unwrap();
    proof_turn(&mut bb, &sp, PROOF_TIME + 2);
    let rows = proof_records(&db);
    assert_eq!(&rows[..2], &before);
    assert_eq!(rows.len(), 3);
    assert_eq!(proof_json(&rows[2])["links"][0]["seq"], 2);
    assert!(rows[1]["report_seq"].as_u64() < rows[2]["report_seq"].as_u64());
}

#[test]
fn proof_stays_behind_legacy_reports_when_a_clear_runs_before_upkeep() {
    let c = Clearing::new();
    let db = state_db(c.dir.path());
    let sp = spool(&db);
    let cfg = BlackboxConfig { proof_reports: true, ..c.cfg() };
    let mut bb = filled(c.dir.path(), &db, cfg, 1, 19_998);
    bb.seal(0, 19_999).unwrap();
    let ticket = c.ticket(&bb, 1, 1);
    stage_clear_ticket(c.dir.path(), &ticket).unwrap();
    bb.accept_clear(&db, &sp, &DEV, 20_000).unwrap();
    assert_eq!(s(&last_clear_result(&db), "status"), "completed");
    assert_eq!(proof_records(&db).iter().map(|d| s(d, "kind")).collect::<Vec<_>>(), [PROOF_CHECKPOINT]);

    bb.append(&[ev(Source::Journal, Route::RetainOnly, 20_001, 2)], 20_001).unwrap();
    bb.flush(20_001).unwrap();
    bb.seal(0, 20_002).unwrap();
    proof_turn(&mut bb, &sp, 20_002);
    proof_turn(&mut bb, &sp, 20_003);
    let rows = spooled(&db);
    assert_eq!(s(&rows[0].1, "kind"), PROOF_CHECKPOINT);
    assert_eq!(proof_json(&rows[0].1)["seq"], 0);
    let first_proof = rows.iter().enumerate().skip(1)
        .find(|(_, (_, data))| data.contains_key("proof")).unwrap().0;
    assert!(rows[..first_proof].iter().any(|(_, d)| s(d, "kind") == SEAL_KIND && d["through_segment"].as_u64() == Some(2)));
    let proof = proof_records(&db);
    let links: Vec<_> = proof
        .iter()
        .filter(|d| s(d, "kind") == PROOF_LINKS)
        .flat_map(|d| proof_json(d)["links"].as_array().unwrap().clone())
        .collect();
    let clear = &links[2];
    assert_eq!(clear["seq"], 3);
    assert_eq!(clear["kind"], "clear");
    assert_eq!(clear["segment"], 1);
    assert_eq!(clear["payload"], ticket.digest().unwrap());
    assert_eq!(clear["loss"], false);
}

fn establish_sensor_transport(sensor: &mut crate::supervisor::Supervisor) {
    let transport = sensor.blackbox_mut().unwrap().proof_transport();
    let mut shared = crate::spool::BoxSpool::load(sensor.db(), Some(true)).unwrap();
    shared.proof_transport = transport;
    let policy = spud_proto::Sha256Hex::parse(&"02".repeat(32)).unwrap();
    SpoolSink::with_box_spool(sensor.db(), DEV, 1, policy, SpoolLimits::default(), shared)
        .unwrap().establish_proof_transport(Default::default());
}

#[tokio::test]
async fn proof_waits_for_compatible_session_while_ordinary_rows_export() {
    use crate::event::EventSink;
    use futures::{SinkExt, StreamExt};
    use spud_wire::{
        codec::WireCodec,
        ids::AssetId,
        limits::{PULL_VERSION, SessionLimits},
        msg::{CommitAck, HelloAck, Message, StreamCommit},
    };
    use tokio_util::codec::Framed;

    async fn export(spool: &SpoolSink<'_>, dir: &Path, limits: SessionLimits) -> Vec<String> {
        let hello = spool.hello_with_versions("fixture", 1, SessionLimits::default(), true).unwrap();
        let (agent, manager) = tokio::io::duplex(32 * 1024);
        let serve = async move {
            let mut framed = Framed::new(manager, WireCodec::default());
            let Some(Ok(Message::Hello(h))) = framed.next().await else { panic!("hello") };
            let cursor = &h.streams[0];
            framed.send(Message::HelloAck(HelloAck {
                version: PULL_VERSION,
                device: h.device,
                asset_id: AssetId::new("fixture").unwrap(),
                epoch: h.epoch,
                limits,
                streams: vec![StreamCommit {
                    stream: cursor.stream.clone(),
                    committed_through: cursor.acked_through,
                }],
                pull: None,
                clear: None,
                blackbox: true,
            })).await.unwrap();
            let mut rows = Vec::new();
            loop {
                match framed.next().await {
                    Some(Ok(Message::Data(data))) => {
                        framed.send(Message::CommitAck(CommitAck {
                            stream: data.stream.clone(),
                            epoch: data.epoch,
                            committed_through: data.last_seq(),
                            accepted: data.count,
                            duplicates: 0,
                        })).await.unwrap();
                        rows.extend(data.events.into_iter().map(|event| {
                            event.record.body.get("data").and_then(|v| v.get("kind"))
                                .and_then(Value::as_str).unwrap_or(&event.record.source).to_owned()
                        }));
                    }
                    Some(Ok(Message::GoAway(_))) => return rows,
                    other => panic!("unexpected frame: {other:?}"),
                }
            }
        };
        let (sent, rows) = tokio::join!(
            crate::uplink::exchange_with_pull(agent, spool, hello, 4, Some(dir)), serve
        );
        sent.unwrap();
        rows
    }

    let dir = crate::state::testutil::tmpdir();
    let db = state_db(dir.path());
    let mut bb = Blackbox::open_configured(dir.path(), proof_config(), &db, proof_fixture_start(&db), |bb| {
        bb.set_free_space_probe(plenty());
        bb.proof.as_mut().unwrap().fixture_clock(stable_proof_clock);
        bb.start_proof(|| Ok(spool(&db)), PROOF_TIME);
    }).unwrap();
    let mut sp = proof_spool(&db, &bb);
    for _ in 0..proof::MAX_LINKS {
        bb.chain_append("local_clear", 1, &"\"".repeat(128), PROOF_TIME + 1);
    }
    proof_turn(&mut bb, &sp, PROOF_TIME + 1);
    assert_eq!(proof_records(&db).len(), 1);

    let small = SessionLimits { max_event_bytes: 2048, ..SessionLimits::default() };
    assert_eq!(export(&sp, dir.path(), small).await, [PROOF_CHECKPOINT, STATE_KIND]);
    sp.admit(&[ev(Source::Tail, Route::RetainOnly, PROOF_TIME + 2, 1)]).unwrap();
    proof_turn(&mut bb, &sp, PROOF_TIME + 2);
    assert!(proof_records(&db).is_empty());
    assert_eq!(export(&sp, dir.path(), small).await, ["tail"]);

    assert!(export(&sp, dir.path(), SessionLimits::default()).await.is_empty());
    sp.admit(&[ev(Source::Tail, Route::RetainOnly, PROOF_TIME + 3, 2)]).unwrap();
    proof_turn(&mut bb, &sp, PROOF_TIME + 3);
    assert_eq!(export(&sp, dir.path(), SessionLimits::default()).await, ["tail", PROOF_LINKS]);
}

#[test]
fn proof_half_spool_preserves_health_gap_and_ordinary_capacity() {
    use crate::{event::EventSink, supervisor::{Cancellation, Kind, Supervisor}};
    for projected in [49, 50, 51] {
        let state = crate::state::testutil::tmpdir();
        let inputs = crate::state::testutil::tmpdir();
        let log = inputs.path().join("fixture.log");
        let mut config = box_sensor_config(state.path(), &log, false, true);
        config.sources[0].kind = Kind::Tail;
        config.sources[0].id = "fixture".into();
        config.sources[0].from_start = true;
        config.sources[0].line_text = true;
        write_private_file_atomic(&log, b"ordinary fixture\n").unwrap();
        let limits = SpoolLimits { records: 100, ..SpoolLimits::default() };
        let mut sensor = Supervisor::open_with_limits(config, PROOF_TIME, Default::default(), limits).unwrap();
        set_peer_supported(sensor.db(), true).unwrap();
        establish_sensor_transport(&mut sensor);
        let bb = sensor.blackbox_mut().unwrap();
        bb.set_free_space_probe(plenty());
        bb.append(&[ev(Source::Journal, Route::RetainOnly, PROOF_TIME, 1)], PROOF_TIME).unwrap();
        bb.flush(PROOF_TIME).unwrap();

        let mut fill = SpoolSink::new(sensor.db(), DEV, 1, spud_proto::Sha256Hex::parse(&"02".repeat(32)).unwrap(), limits).unwrap();
        // Root, legacy state, two health records, a gap, two collection records, and proof.
        let events: Vec<_> = (0..projected - 8).map(|i| ev(Source::Tail, Route::RetainOnly, PROOF_TIME, i)).collect();
        fill.admit(&events).unwrap();
        crate::state::record_gap_held(sensor.db(), "audit", "fixture", "fixture_gap", PROOF_TIME).unwrap();
        drop(fill);

        assert!(!sensor.tick(PROOF_TIME, &Cancellation::default()).unwrap().incomplete);
        let rows = spooled(sensor.db());
        assert_eq!(rows.iter().filter(|(src, _)| src == "gap").count(), 1);
        assert_eq!(rows.iter().filter(|(src, d)| src == "tail"
            && d.get("content_collected").and_then(Value::as_bool) == Some(true)).count(), 1);
        let health: Vec<_> = rows.iter().filter_map(|(_, data)| data.get("rich").and_then(Value::as_bool)).collect();
        assert_eq!(health, [false, true]);
        let proofs = proof_records(sensor.db());
        assert_eq!(rows.len() - (proofs.len() - 1), projected as usize - 1,
            "turn rows: {:?}", rows.iter().filter(|(_, data)| !data.contains_key("n"))
                .map(|(source, data)| (source, s(data, "kind"))).collect::<Vec<_>>());
        if projected < 50 {
            assert_eq!(proofs.len(), 2);
            assert_eq!(s(&rows.last().unwrap().1, "kind"), PROOF_LINKS);
        } else {
            assert_eq!(proofs.len(), 1);
            assert_eq!(rows.len(), projected as usize - 1);
        }
    }
}

#[test]
fn proof_side_floor_and_writer_busy_leave_health_and_pending_notes_intact() {
    use crate::supervisor::Cancellation;
    for busy in [false, true] {
        let state = crate::state::testutil::tmpdir();
        let inputs = crate::state::testutil::tmpdir();
        let mut sensor = sensor_with_box_options(state.path(), &inputs.path().join("audit.log"), PROOF_TIME, false, true);
        set_peer_supported(sensor.db(), true).unwrap();
        establish_sensor_transport(&mut sensor);
        let contender = Arc::new(std::sync::Mutex::new(crate::state::open_state(state.path(), PROOF_TIME).unwrap()));
        let bb = sensor.blackbox_mut().unwrap();
        bb.set_free_space_probe(plenty());
        bb.append(&[ev(Source::Journal, Route::RetainOnly, PROOF_TIME, 1)], PROOF_TIME).unwrap();
        bb.flush(PROOF_TIME).unwrap();
        bb.tick(PROOF_TIME).unwrap();
        let prior = fs::read(bb.dir.join(proof::FILE)).unwrap();
        let writer = contender.clone();
        let probes = AtomicU64::new(0);
        bb.set_free_space_probe(Box::new(move |_| {
            if busy {
                // Legacy state and health each sample free space before the proof save.
                if probes.fetch_add(1, Ordering::Relaxed) == 2 {
                    writer.lock().unwrap().execute_batch("BEGIN IMMEDIATE")?;
                }
                Ok(FreeSpace { avail: 1 << 40, total: 1 << 41 })
            } else {
                // Enough for ordinary ring writes, below proof's margin.
                let total = 1 << 41;
                Ok(FreeSpace { avail: effective_floor(BlackboxConfig::default().min_free_bytes, total) + (1 << 21), total })
            }
        }));

        let turn = sensor.tick(PROOF_TIME, &Cancellation::default());
        if busy {
            let writer = contender.lock().unwrap();
            assert!(!writer.is_autocommit());
            writer.execute_batch("ROLLBACK").unwrap();
        }
        assert!(!turn.unwrap().incomplete);
        assert_eq!(proof_records(sensor.db()).len(), 1);
        let health: i64 = sensor.db().query_row("SELECT heartbeat_ms FROM endpoint_meta WHERE id=1", [], |r| r.get(0)).unwrap();
        assert_eq!(health, PROOF_TIME);
        let bb = sensor.blackbox_mut().unwrap();
        let bytes = fs::read(bb.dir.join(proof::FILE)).unwrap();
        if busy {
            let side: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
            assert_eq!(side["pending"][0]["links"]["links"][0]["seq"], 1);
        } else {
            assert_eq!(bytes, prior);
        }

        bb.set_free_space_probe(plenty());
        sensor.tick(PROOF_TIME + sensor.tick_ms(), &Cancellation::default()).unwrap();
        let rows = proof_records(sensor.db());
        assert_eq!(rows.len(), 2);
        assert_eq!(proof_json(&rows[1])["links"][0]["seq"], 1);
    }
}

#[test]
fn proof_retained_receipt_and_missing_side_keep_first_new_member_after_baseline() {
    for fresh_ring in [false, true] {
        let dir = crate::state::testutil::tmpdir();
        let db = state_db(dir.path());
        let sp = spool(&db);
        let mut bb = filled(dir.path(), &db, proof_config(), 1, PROOF_TIME);
        proof_turn(&mut bb, &sp, PROOF_TIME + 1);
        let ring_dir = bb.dir.clone();
        let head = bb.manifest.chain.clone();
        drop(bb);
        if fresh_ring {
            fs::remove_dir_all(&ring_dir).unwrap();
        } else {
            fs::remove_file(ring_dir.join(proof::FILE)).unwrap();
        }
        crate::state::set_sequence(&db, "blackbox_proof_gap_floor", 3).unwrap();
        let mut bb = filled(dir.path(), &db, proof_config(), 1, PROOF_TIME + 2);
        proof_turn(&mut bb, &sp, PROOF_TIME + 3);
        let rows = proof_records(&db);
        assert_eq!(rows.iter().map(|d| s(d, "kind")).collect::<Vec<_>>(),
            [PROOF_CHECKPOINT, PROOF_LINKS, PROOF_CHECKPOINT, PROOF_LINKS]);
        let baseline = proof_json(&rows[2]);
        let (base_seq, base_head) = if fresh_ring { (0, "") } else { (head.seq, head.head.as_str()) };
        assert_eq!(baseline["proof_gaps"], 4);
        assert_eq!(baseline["head"], base_head);
        assert_eq!(baseline["seq"], base_seq);
        assert_eq!(proof_json(&rows[3])["links"][0]["seq"], base_seq + 1);
    }
}

#[test]
fn proof_recovers_side_ahead_of_manifest_when_real_member_restores_chain() {
    let dir = crate::state::testutil::tmpdir();
    let db = state_db(dir.path());
    let sp = spool(&db);
    let mut bb = proof_fixture_open(dir.path(), proof_config(), &db, PROOF_TIME);
    proof_turn(&mut bb, &sp, PROOF_TIME);
    bb.set_peer(false);
    bb.append(&[ev(Source::Journal, Route::RetainOnly, PROOF_TIME + 1, 1)], PROOF_TIME + 1).unwrap();
    bb.flush(PROOF_TIME + 1).unwrap();
    proof_turn(&mut bb, &sp, PROOF_TIME + 1);
    assert_eq!(load_manifest(&bb.dir).unwrap().unwrap().chain.seq, 0);
    let head = bb.manifest.chain.head.clone();
    super::crash(bb);

    let mut bb = proof_fixture_open(dir.path(), proof_config(), &db, PROOF_TIME + 2);
    assert_eq!(bb.manifest.chain.head, head);
    proof_turn(&mut bb, &sp, PROOF_TIME + 2);
    let rows = proof_records(&db);
    assert_eq!(rows.len(), 2);
    assert_eq!(proof_json(&rows[1])["links"][0]["head"], head);
    let side: serde_json::Value = serde_json::from_slice(&fs::read(bb.dir.join(proof::FILE)).unwrap()).unwrap();
    assert_eq!(side["gaps"], 1); // The recovered link matches, but coverage ended without a final save.
}

#[test]
fn proof_transitions_coalesce_without_moving_the_periodic_deadline() {
    let dir = crate::state::testutil::tmpdir();
    let db = state_db(dir.path());
    let sp = spool(&db);
    let mut bb = proof_fixture_open(dir.path(), proof_config(), &db, PROOF_TIME);
    for turn in 1..=30 {
        let now = PROOF_TIME + turn * 10_000;
        bb.set_pause((turn % 2 == 0).then_some("free_space"));
        proof_turn(&mut bb, &sp, now);
    }
    let rows = proof_records(&db);
    let samples: Vec<_> = rows.iter().map(proof_json).collect();
    assert_eq!(samples.len(), 6);
    for (minute, sample) in samples.iter().enumerate().skip(1) {
        assert_eq!(sample["observed_ms"], PROOF_TIME + minute as i64 * 60_000);
        assert_eq!(sample["state"], STATE_PAUSED_FREE_SPACE);
    }
    bb.set_pause(None);
    proof_turn(&mut bb, &sp, PROOF_TIME + 360_000);
    proof_turn(&mut bb, &sp, PROOF_TIME + 599_999);
    assert_eq!(proof_records(&db).len(), 7);
    proof_turn(&mut bb, &sp, PROOF_TIME + 600_000);
    let last = proof_json(proof_records(&db).last().unwrap());
    assert_eq!(last["observed_ms"], PROOF_TIME + 600_000);
    assert_eq!(last["state"], STATE_RECORDING);
}

#[test]
fn proof_first_sample_for_used_ring_precedes_new_link() {
    let dir = crate::state::testutil::tmpdir();
    let db = state_db(dir.path());
    let old = filled(dir.path(), &db, BlackboxConfig::default(), 1, PROOF_TIME);
    let head = old.manifest.chain.head.clone();
    drop(old);

    let mut bb = filled(dir.path(), &db, proof_config(), 1, PROOF_TIME + 1);
    assert!(proof_records(&db).is_empty());
    proof_turn(&mut bb, &spool(&db), PROOF_TIME + 2);
    let rows = proof_records(&db);
    assert_eq!(rows.iter().map(|d| s(d, "kind")).collect::<Vec<_>>(), [PROOF_CHECKPOINT, PROOF_LINKS]);
    let baseline = proof_json(&rows[0]);
    assert_eq!(baseline["seq"], 1);
    assert_eq!(baseline["head"], head);
    assert_eq!(baseline["proof_gaps"], 1);
    assert_eq!(baseline["newest_ms"], PROOF_TIME);
    assert_eq!(proof_json(&rows[1])["links"][0]["seq"], 2);
}

#[test]
fn absent_proof_matches_31f1a8ee_flush_report_and_health() {
    use crate::supervisor::{Cancellation, Supervisor};
    let state = crate::state::testutil::tmpdir();
    let inputs = crate::state::testutil::tmpdir();
    let state_dir = state.path();
    let log = inputs.path().join("audit.log");
    write_private_file_atomic(&log, b"").unwrap();
    let now = 1_700_000_000_000;
    let mut config: crate::supervisor::Config = toml::from_str(&format!(
        r#"
state_dir = {state_dir:?}
device = "{}"
epoch = 1
policy_digest = "{}"
[blackbox]
[[sources]]
kind = "audit_exec"
id = "audit"
path = {log:?}
expected_uid = {}
boot_id = "fixture"
"#,
        "05".repeat(32),
        "02".repeat(32),
        spud_store::fs::current_uid(),
    )).unwrap();
    config.config_sha256 = "03".repeat(32);
    let mut sensor = Supervisor::open(config, now, Default::default()).unwrap();
    sensor.set_work_clock(Box::new(|| 0));
    // Pinned bytes: the sensor's own load (read from /proc) is not in the 31f1a8ee records.
    sensor.set_self_load(None);
    set_peer_supported(sensor.db(), true).unwrap();
    let bb = sensor.blackbox_mut().unwrap();
    bb.manifest.epoch = "0102030405060708".to_owned();
    bb.set_free_space_probe(plenty());
    bb.append(&[ev(Source::Journal, Route::RetainOnly, now, 1)], now).unwrap();
    bb.flush(now).unwrap();
    let manifest_path = bb.dir.join(MANIFEST_FILE);
    sensor.tick(now, &Cancellation::default()).unwrap();
    let manifest = fs::read(manifest_path).unwrap();
    let mut query = sensor.db().prepare("SELECT body FROM spool ORDER BY seq").unwrap();
    let rows: Vec<Vec<u8>> = query.query_map([], |r| r.get(0)).unwrap().map(Result::unwrap).collect();
    let health: Vec<_> = spooled(sensor.db()).into_iter().filter_map(|(_, d)| d.contains_key("rich").then_some(d)).collect();
    assert_eq!(rows.len(), 4);
    assert_eq!(health.len(), 2);
    let digests = [
        spud_proto::digest::sha256_hex(&manifest).to_string(),
        spud_proto::digest::sha256_hex(&rows.join(&b'\n')).to_string(),
        spud_proto::digest::sha256_hex(&spud_proto::canonical::to_vec_serialize(&health).unwrap()).to_string(),
    ];
    // Captured with these inputs on 31f1a8ee: manifest, ordered spool, and health.
    assert_eq!(digests, [
        "07e4c712075e91a92989b33d2f47f799211181441b5d66efeed29573fe6b45c1",
        "861028ec136e4bb3b8db99c0f5f7e1f2ec47d11160f302319373297ee562d38f",
        "c47663e067b6c3b28ece19b8279703bb71d8a39bf504e73b61e7db7c00f35a3d",
    ]);
}

#[test]
fn refused_root_is_retired_even_when_restart_sees_the_tentative_side_file() {
    let dir = crate::state::testutil::tmpdir();
    let db = state_db(dir.path());
    db.execute_batch(
        "CREATE TRIGGER reject_root BEFORE INSERT ON spool
         WHEN NEW.source='blackbox'
         BEGIN SELECT RAISE(ABORT, 'fixture root refusal'); END;",
    ).unwrap();
    let sp = spool(&db);
    let bb = proof_fixture_open(dir.path(), proof_config(), &db, PROOF_TIME);
    assert!(proof_records(&db).is_empty());
    let side: serde_json::Value = serde_json::from_slice(&fs::read(bb.dir.join(proof::FILE)).unwrap()).unwrap();
    assert_eq!(side["tentative_root"], true);
    super::crash(bb);
    db.execute_batch("DROP TRIGGER reject_root").unwrap();

    let mut bb = proof_fixture_open(dir.path(), proof_config(), &db, PROOF_TIME + 1);
    bb.append(&[ev(Source::Journal, Route::RetainOnly, PROOF_TIME + 1, 1)], PROOF_TIME + 1).unwrap();
    bb.flush(PROOF_TIME + 1).unwrap();
    proof_turn(&mut bb, &sp, PROOF_TIME + 1);
    assert_eq!(proof_records(&db).iter().map(|d| s(d, "kind")).collect::<Vec<_>>(), [PROOF_LINKS]);
    bb.save_manifest().unwrap();
    proof_turn(&mut bb, &sp, PROOF_TIME + 60_000);
    let last = proof_json(proof_records(&db).last().unwrap());
    assert_eq!(last["seq"], 1);
    assert_eq!(last["proof_gaps"], 1);
}

#[test]
fn proof_byte_cutoff_is_strict_and_failed_receipt_rolls_back_the_row() {
    use crate::event::EventSink;
    let dir = crate::state::testutil::tmpdir();
    let db = state_db(dir.path());
    let mut sp = spool(&db);
    sp.admit(&[ev(Source::Tail, Route::RetainOnly, PROOF_TIME, 1)]).unwrap();
    let batch = [ev(Source::Blackbox, Route::RetainOnly, PROOF_TIME, 1)];
    let mut total = 0;
    let err = sp.admit_proof(&batch, |tx| {
        total = tx.query_row("SELECT sum(bytes) FROM spool", [], |r| r.get::<_, i64>(0))? as u64;
        Err(reject("fixture_receipt"))
    }).unwrap_err();
    assert_eq!(err.code(), "fixture_receipt");
    assert_eq!(spooled(&db).len(), 1);
    assert_eq!(crate::state::sequence(&db, "uplink").unwrap(), 1);
    for bytes in [2 * total - 1, 2 * total, 2 * total + 1] {
        let limits = SpoolLimits { bytes, ..SpoolLimits::default() };
        let sp = SpoolSink::new(&db, DEV, 1, spud_proto::digest::sha256_hex(b"p"), limits).unwrap();
        let result = sp.admit_proof(&batch, |_| Ok(()));
        if bytes > 2 * total {
            result.unwrap();
            assert_eq!(spooled(&db).len(), 2);
        } else {
            assert_eq!(result.unwrap_err().code(), "queue_full");
            assert_eq!(spooled(&db).len(), 1);
        }
    }
}

#[test]
fn proof_marks_live_torn_tail_loss_even_when_the_next_member_commits() {
    let dir = crate::state::testutil::tmpdir();
    let db = state_db(dir.path());
    let sp = spool(&db);
    let mut bb = filled(dir.path(), &db, proof_config(), 1, PROOF_TIME);
    proof_turn(&mut bb, &sp, PROOF_TIME + 1);
    let file = bb.dir.join(&bb.manifest.segments[0].file);
    OpenOptions::new().append(true).open(file).unwrap().write_all(b"torn").unwrap();

    let at = PROOF_TIME + 60_000;
    bb.append(&[ev(Source::Journal, Route::RetainOnly, at, 2)], at).unwrap();
    bb.flush(at).unwrap();
    bb.save_manifest().unwrap();
    proof_turn(&mut bb, &sp, at);

    let summary = bb.summary();
    assert_eq!(summary.records, 2);
    assert_eq!(summary.stats.torn_tails, 1);
    let rows = proof_records(&db);
    let checkpoint = proof_json(rows.last().unwrap());
    assert_eq!(checkpoint["seq"], 2);
    assert_eq!(checkpoint["proof_gaps"], 0);
    assert_eq!(checkpoint["collection_loss"], serde_json::json!({"from_ms":null,"to_ms":null}));
}

#[test]
fn proof_compacted_receipt_rollback_retires_generation() {
    for keep_root in [true, false] {
        let dir = crate::state::testutil::tmpdir();
        let prior = crate::state::testutil::tmpdir();
        let db = state_db(dir.path());
        let sp = spool(&db);
        let backup = prior.path().join(crate::state::STATE_DB_NAME);
        let back_up = || {
            db.execute("VACUUM INTO ?1", [backup.to_str().unwrap()]).unwrap();
            fs::set_permissions(&backup, fs::Permissions::from_mode(0o600)).unwrap();
        };
        if !keep_root {
            back_up();
        }
        let mut bb = proof_fixture_open(dir.path(), proof_config(), &db, PROOF_TIME);
        if keep_root {
            back_up();
        }
        bb.append(&[ev(Source::Journal, Route::RetainOnly, PROOF_TIME + 1, 1)], PROOF_TIME + 1).unwrap();
        bb.flush(PROOF_TIME + 1).unwrap();
        proof_turn(&mut bb, &sp, PROOF_TIME + 1);
        let side_path = bb.dir.join(proof::FILE);
        drop(bb);
        let side = || serde_json::from_slice::<serde_json::Value>(&fs::read(&side_path).unwrap()).unwrap();
        let compacted = side();
        assert_eq!(compacted["compacted_receipt"], 2);
        assert_eq!(compacted["pending"], serde_json::json!([]));

        let rolled_back = state_db(prior.path());
        let sp = spool(&rolled_back);
        let mut bb = proof_fixture_open(dir.path(), proof_config(), &rolled_back, PROOF_TIME + 2);
        // Keep the new baseline unadmitted because the deliberately rolled-back DB
        // may already have reused an ordinary serial from the former generation.
        bb.report_proof(&sp, PROOF_TIME + 2, false);
        let fresh = side();
        assert_ne!(fresh["generation"], compacted["generation"]);
        assert_eq!(fresh["compacted_receipt"], 0);
        assert_eq!(fresh["gaps"], 1);
        assert_eq!(fresh["pending"][0]["checkpoint"]["head"], compacted["head"]);
        assert_eq!(fresh["pending"][0]["checkpoint"]["scope_valid"], false);
    }
}

#[test]
fn proof_cadence_rebases_after_turn_clock_regression() {
    let dir = crate::state::testutil::tmpdir();
    let db = state_db(dir.path());
    let mut bb = proof_fixture_open(dir.path(), proof_config(), &db, PROOF_TIME);
    let sp = spool(&db);
    let regressed = PROOF_TIME - 30_000;
    proof_turn(&mut bb, &sp, regressed);
    proof_turn(&mut bb, &sp, regressed + 59_999);
    assert_eq!(proof_records(&db).len(), 1);
    proof_turn(&mut bb, &sp, regressed + 60_000);
    assert_eq!(proof_records(&db).len(), 2);
    proof_turn(&mut bb, &sp, regressed + 599_999);
    assert_eq!(proof_records(&db).len(), 2);
    proof_turn(&mut bb, &sp, regressed + 600_000);
    let rows = proof_records(&db);
    assert_eq!(rows.len(), 3);
    assert_eq!(proof_json(&rows[2])["observed_ms"], regressed + 600_000);
}

#[test]
fn proof_cadence_waits_for_the_ordinary_manifest_head() {
    let dir = crate::state::testutil::tmpdir();
    let db = state_db(dir.path());
    let mut bb = proof_fixture_open(dir.path(), proof_config(), &db, PROOF_TIME);
    let sp = spool(&db);
    bb.set_peer(false);
    bb.append(&[ev(Source::Journal, Route::RetainOnly, PROOF_TIME + 1, 1)], PROOF_TIME + 1).unwrap();
    bb.flush(PROOF_TIME + 1).unwrap();
    let due = PROOF_TIME + 600_000;
    proof_turn(&mut bb, &sp, due);
    let read_side = || serde_json::from_slice::<serde_json::Value>(&fs::read(
        dir.path().join(BLACKBOX_DIR).join(proof::FILE),
    ).unwrap()).unwrap();
    let waiting = read_side();
    assert_eq!(waiting["periodic_due_ms"], due);
    assert_eq!(waiting["last_checkpoint"]["observed_ms"], PROOF_TIME);

    bb.save_manifest().unwrap();
    bb.set_peer(true);
    proof_turn(&mut bb, &sp, due + 1);
    let rows = proof_records(&db);
    assert_eq!(rows.len(), 3);
    let checkpoint = proof_json(rows.last().unwrap());
    assert_eq!(checkpoint["observed_ms"], due + 1);
    assert_eq!(checkpoint["seq"], bb.manifest.chain.seq);
    assert_eq!(checkpoint["head"], bb.manifest.chain.head);
    assert_eq!(checkpoint["scope_valid"], true);
}

#[test]
fn proof_clock_step_invalidates_the_open_segment_and_next_sample_recovers() {
    fn stepped(now: i64) -> Option<(u128, i64, i64)> {
        let delta = if now >= PROOF_TIME + 10 { 10_000 } else { 0 };
        Some((1, now + delta, now))
    }
    let dir = crate::state::testutil::tmpdir();
    let db = state_db(dir.path());
    let sp = spool(&db);
    let mut bb = proof_fixture_open_with_clock(dir.path(), proof_config(), &db, PROOF_TIME, stepped);
    bb.append(&[ev(Source::Journal, Route::RetainOnly, PROOF_TIME, 1)], PROOF_TIME).unwrap();
    bb.flush(PROOF_TIME).unwrap();
    bb.seal(0, PROOF_TIME + 10).unwrap();
    proof_turn(&mut bb, &sp, PROOF_TIME + 600_000);

    let rows = proof_records(&db);
    let seal = proof_json(rows.iter().find(|row| s(row, "kind") == SEAL_KIND).unwrap());
    assert_eq!(seal["clock_valid"], false);
    assert_eq!(seal["collection_valid"], true);
    let checkpoint = proof_json(rows.last().unwrap());
    assert_eq!(checkpoint["observed_ms"], PROOF_TIME + 610_000);
    assert_eq!(checkpoint["clock_valid"], true);
    assert_eq!(checkpoint["scope_valid"], true);
}

#[test]
fn proof_clock_restart_preserves_a_run_only_across_a_continuous_boundary() {
    fn later_boot(now: i64) -> Option<(u128, i64, i64)> {
        Some((2, now, 100))
    }
    fn earlier_boot(now: i64) -> Option<(u128, i64, i64)> {
        Some((2, now - 20_000, 100))
    }

    for (clock, valid) in [
        (stable_proof_clock as fn(i64) -> Option<(u128, i64, i64)>, true),
        (later_boot, true),
        (earlier_boot, false),
    ] {
        let dir = crate::state::testutil::tmpdir();
        let db = state_db(dir.path());
        let sp = spool(&db);
        let bb = filled(dir.path(), &db, proof_config(), 1, PROOF_TIME);
        drop(bb);
        let mut bb = proof_fixture_open_with_clock(dir.path(), proof_config(), &db, PROOF_TIME + 1, clock);
        bb.seal(0, PROOF_TIME + 2).unwrap();
        proof_turn(&mut bb, &sp, PROOF_TIME + 2);
        let rows = proof_records(&db);
        let seal = proof_json(rows.iter().find(|row| s(row, "kind") == SEAL_KIND).unwrap());
        assert_eq!(seal["clock_valid"], valid);
        assert_eq!(seal["collection_valid"], true);
    }
}

#[test]
fn proof_seal_does_not_qualify_a_segment_opened_before_opt_in() {
    let dir = crate::state::testutil::tmpdir();
    let db = state_db(dir.path());
    drop(filled(dir.path(), &db, BlackboxConfig::default(), 1, PROOF_TIME));
    let mut bb = proof_fixture_open(dir.path(), proof_config(), &db, PROOF_TIME + 1);
    bb.seal(0, PROOF_TIME + 2).unwrap();
    proof_turn(&mut bb, &spool(&db), PROOF_TIME + 2);
    let rows = proof_records(&db);
    let seal = proof_json(rows.iter().find(|row| s(row, "kind") == SEAL_KIND).unwrap());
    assert_eq!(seal["clock_valid"], false);
    assert_eq!(seal["collection_valid"], false);
}

#[test]
fn proof_seal_collection_uses_only_loss_during_that_segment() {
    for loss_in_segment in [false, true] {
        let dir = crate::state::testutil::tmpdir();
        let db = state_db(dir.path());
        let mut bb = proof_fixture_open(dir.path(), proof_config(), &db, PROOF_TIME);
        if !loss_in_segment {
            bb.proof.as_mut().unwrap().loss(0, 0);
        }
        bb.append(&[ev(Source::Journal, Route::RetainOnly, PROOF_TIME + 1, 1)], PROOF_TIME + 1).unwrap();
        bb.flush(PROOF_TIME + 1).unwrap();
        if loss_in_segment {
            // Simulate the torn suffix that the ordinary append truncates and counts.
            let path = bb.dir.join(&bb.manifest.segments[0].file);
            OpenOptions::new().append(true).open(path).unwrap().write_all(b"torn").unwrap();
            bb.append(&[ev(Source::Journal, Route::RetainOnly, PROOF_TIME + 2, 2)], PROOF_TIME + 2).unwrap();
            bb.flush(PROOF_TIME + 2).unwrap();
            assert_eq!(bb.manifest.stats.torn_tails, 1);
        }
        bb.seal(0, PROOF_TIME + 3).unwrap();
        proof_turn(&mut bb, &spool(&db), PROOF_TIME + 3);
        let rows = proof_records(&db);
        let seal = proof_json(rows.iter().find(|row| s(row, "kind") == SEAL_KIND).unwrap());
        assert_eq!(seal["collection_valid"], !loss_in_segment);
    }
}

#[test]
fn proof_seal_collection_rejects_same_length_changes_to_committed_bytes() {
    let dir = crate::state::testutil::tmpdir();
    let db = state_db(dir.path());
    let mut bb = filled(dir.path(), &db, proof_config(), 1, PROOF_TIME);
    let path = bb.dir.join(&bb.manifest.segments[0].file);
    OpenOptions::new().write(true).open(path).unwrap().write_all(b"corrupt").unwrap();
    bb.seal(0, PROOF_TIME + 1).unwrap();
    proof_turn(&mut bb, &spool(&db), PROOF_TIME + 1);
    let rows = proof_records(&db);
    let seal = proof_json(rows.iter().find(|row| s(row, "kind") == SEAL_KIND).unwrap());
    assert_eq!(seal["clock_valid"], true);
    assert_eq!(seal["collection_valid"], false);
}

#[test]
fn proof_checkpoint_scope_rejects_a_latched_gap_in_a_matching_image() {
    let dir = crate::state::testutil::tmpdir();
    let db = state_db(dir.path());
    let mut bb = proof_fixture_open(dir.path(), proof_config(), &db, PROOF_TIME);
    bb.chain_append("unknown", 1, "unknown", PROOF_TIME + 1);
    bb.save_manifest().unwrap();
    proof_turn(&mut bb, &spool(&db), PROOF_TIME + 60_000);
    let rows = proof_records(&db);
    assert_eq!(rows.len(), 2);
    let checkpoint = proof_json(rows.last().unwrap());
    assert_eq!(checkpoint["proof_gaps"], 1);
    assert_eq!(checkpoint["scope_valid"], false);
}

#[test]
fn proof_clock_step_in_an_idle_turn_survives_restart() {
    fn stepped(now: i64) -> Option<(u128, i64, i64)> {
        Some((1, now + if now >= PROOF_TIME + 10 { 10_000 } else { 0 }, now))
    }
    let dir = crate::state::testutil::tmpdir();
    let db = state_db(dir.path());
    let sp = spool(&db);
    let mut bb = proof_fixture_open_with_clock(dir.path(), proof_config(), &db, PROOF_TIME, stepped);
    bb.append(&[ev(Source::Journal, Route::RetainOnly, PROOF_TIME, 1)], PROOF_TIME).unwrap();
    bb.flush(PROOF_TIME).unwrap();
    proof_turn(&mut bb, &sp, PROOF_TIME + 1);
    proof_turn(&mut bb, &sp, PROOF_TIME + 2); // Persist compaction before the idle step.
    proof_turn(&mut bb, &sp, PROOF_TIME + 10);
    drop(bb);
    let mut bb = proof_fixture_open(dir.path(), proof_config(), &db, PROOF_TIME + 11);
    bb.seal(0, PROOF_TIME + 12).unwrap();
    proof_turn(&mut bb, &sp, PROOF_TIME + 12);
    let rows = proof_records(&db);
    let seal = proof_json(rows.iter().find(|row| s(row, "kind") == SEAL_KIND).unwrap());
    assert_eq!(seal["clock_valid"], false);
    assert_eq!(seal["collection_valid"], true);
}

fn proof_side(path: &Path) -> serde_json::Value {
    serde_json::from_slice(&fs::read(path).unwrap()).unwrap()
}

fn fail_proof_save() -> FreeSpaceFn {
    // Both saves must reach the free-space probe even if a previous write failed.
    Box::new(|_| Err(reject("fixture_space_probe")))
}

#[test]
fn proof_uncovered_idle_step_cannot_restore_seal_clock() {
    fn stepped(now: i64) -> Option<(u128, i64, i64)> {
        Some((1, now + if now >= PROOF_TIME + 10 { 10_000 } else { 0 }, now))
    }
    for crash in [true, false] {
        let dir = crate::state::testutil::tmpdir();
        let db = state_db(dir.path());
        let sp = spool(&db);
        let mut bb = proof_fixture_open_with_clock(dir.path(), proof_config(), &db, PROOF_TIME, stepped);
        bb.append(&[ev(Source::Journal, Route::RetainOnly, PROOF_TIME, 1)], PROOF_TIME).unwrap();
        bb.flush(PROOF_TIME).unwrap();
        bb.save_manifest().unwrap();
        proof_turn(&mut bb, &sp, PROOF_TIME + 1);
        proof_turn(&mut bb, &sp, PROOF_TIME + 2);
        let path = bb.dir.join(proof::FILE);
        let prior = proof_side(&path);
        assert_eq!(prior["clean_close"], false);
        assert_eq!(prior["segment"]["first_run"], prior["clock_run"]);

        bb.set_free_space_probe(fail_proof_save());
        bb.sample_proof_clock(PROOF_TIME + 10);
        bb.report_proof(&sp, PROOF_TIME + 10, false);
        if crash {
            super::crash(bb);
        } else {
            drop(bb);
        }
        assert_eq!(proof_side(&path), prior);

        let mut bb = proof_fixture_open(dir.path(), proof_config(), &db, PROOF_TIME + 11);
        let restarted = proof_side(&path);
        assert_eq!(restarted["head"], prior["head"]);
        assert_eq!(restarted["generation"], prior["generation"]);
        assert_eq!(restarted["gaps"], 1);
        bb.seal(0, PROOF_TIME + 12).unwrap();
        proof_turn(&mut bb, &sp, PROOF_TIME + 12);
        let rows = proof_records(&db);
        let seal = proof_json(rows.iter().find(|row| s(row, "kind") == SEAL_KIND).unwrap());
        assert_eq!(seal["clock_valid"], false);
        assert_eq!(seal["collection_valid"], false);
    }
}

#[test]
fn proof_failed_member_and_failed_final_save_cannot_restore_seal_collection() {
    let dir = crate::state::testutil::tmpdir();
    let db = state_db(dir.path());
    let sp = spool(&db);
    let mut bb = filled(dir.path(), &db, proof_config(), 1, PROOF_TIME);
    bb.save_manifest().unwrap();
    proof_turn(&mut bb, &sp, PROOF_TIME + 1);
    proof_turn(&mut bb, &sp, PROOF_TIME + 2);
    let path = bb.dir.join(proof::FILE);
    let prior = proof_side(&path);
    assert_eq!(prior["segment"]["collection_valid"], true);

    bb.append(&[ev(Source::Journal, Route::RetainOnly, PROOF_TIME + 3, 2)], PROOF_TIME + 3).unwrap();
    bb.set_free_space_probe(fail_proof_save());
    assert_eq!(bb.tick(PROOF_TIME + 3 + FLUSH_MS).unwrap_err().code(), "fixture_space_probe");
    assert_eq!(bb.pending.records, 0);
    bb.report_proof(&sp, PROOF_TIME + 3 + FLUSH_MS, false);
    drop(bb);
    assert_eq!(proof_side(&path), prior);

    let now = PROOF_TIME + 4 + FLUSH_MS;
    let mut bb = proof_fixture_open(dir.path(), proof_config(), &db, now);
    assert_eq!(bb.manifest.chain.head, prior["head"].as_str().unwrap());
    assert_eq!(bb.manifest.segments[0].records, 1);
    bb.seal(0, now).unwrap();
    proof_turn(&mut bb, &sp, now);
    let rows = proof_records(&db);
    let seal = proof_json(rows.iter().find(|row| s(row, "kind") == SEAL_KIND).unwrap());
    assert_eq!(seal["collection_valid"], false);
}

thread_local! {
    static AT_PROOF_CAPTURE: std::cell::RefCell<Option<Box<dyn FnOnce()>>> = const { std::cell::RefCell::new(None) };
}

fn proof_capture_clock(now: i64) -> Option<(u128, i64, i64)> {
    if let Some(action) = AT_PROOF_CAPTURE.take() {
        action();
    }
    stable_proof_clock(now)
}

#[test]
fn proof_seal_reads_withdrawal_committed_after_hashing() {
    let dir = crate::state::testutil::tmpdir();
    let db = state_db(dir.path());
    let mut bb = proof_fixture_open_with_clock(dir.path(), proof_config(), &db, PROOF_TIME, proof_capture_clock);
    bb.append(&[ev(Source::Journal, Route::RetainOnly, PROOF_TIME, 1)], PROOF_TIME).unwrap();
    bb.flush(PROOF_TIME).unwrap();
    bb.observe_proof_losses();
    let writer = state_db(dir.path());
    let side = proof_side(&bb.dir.join(proof::FILE));
    let receipt_key = format!("blackbox_proof_receipt:{}", side["generation"].as_str().unwrap());
    assert_eq!(crate::state::sequence(&db, &receipt_key).unwrap(), 1);
    AT_PROOF_CAPTURE.set(Some(Box::new(move || {
        // The seal link samples its clock after hash_prefix has returned.
        assert_eq!(spool(&writer).withdraw_box_rows().unwrap(), 1);
    })));
    bb.seal(0, PROOF_TIME + 1).unwrap();
    assert_eq!(crate::state::counter(&db, "box_rows_withdrawn").unwrap(), 1);
    assert_eq!(crate::state::sequence(&db, &receipt_key).unwrap(), 1);
    proof_turn(&mut bb, &spool(&db), PROOF_TIME + 1);
    let rows = proof_records(&db);
    let seal = proof_json(rows.iter().find(|row| s(row, "kind") == SEAL_KIND).unwrap());
    assert_eq!(seal["collection_valid"], false);
    assert_eq!(seal["clock_valid"], true);
}

#[test]
fn proof_checkpoint_scope_rejects_collector_mark_changed_at_capture() {
    let dir = crate::state::testutil::tmpdir();
    let db = state_db(dir.path());
    let mut bb = proof_fixture_open_with_clock(dir.path(), proof_config(), &db, PROOF_TIME, proof_capture_clock);
    bb.observe_proof_losses();
    let writer = state_db(dir.path());
    let due = PROOF_TIME + 600_000;
    AT_PROOF_CAPTURE.set(Some(Box::new(move || {
        crate::state::record_gap_held(&writer, "audit", "fixture", "fixture_gap", due).unwrap();
    })));
    bb.report_proof(&spool(&db), due, true);
    let rows = proof_records(&db);
    let checkpoint = proof_json(rows.last().unwrap());
    assert_eq!(checkpoint["observed_ms"], due);
    assert_eq!(checkpoint["proof_gaps"], 0);
    assert_eq!(checkpoint["scope_valid"], false);
}

#[test]
fn proof_same_head_gap_is_saved_or_fenced_on_restart() {
    for save_gap in [true, false] {
        let dir = crate::state::testutil::tmpdir();
        let db = state_db(dir.path());
        let sp = spool(&db);
        let mut bb = proof_fixture_open(dir.path(), proof_config(), &db, PROOF_TIME);
        bb.append(&[ev(Source::Journal, Route::RetainOnly, 0, 1)], PROOF_TIME).unwrap();
        bb.flush(PROOF_TIME).unwrap();
        bb.save_manifest().unwrap();
        proof_turn(&mut bb, &sp, PROOF_TIME + 1);
        proof_turn(&mut bb, &sp, PROOF_TIME + 2);
        let path = bb.dir.join(proof::FILE);
        let prior = proof_side(&path);
        assert_eq!(prior["gaps"], 0);
        assert_eq!(bb.manifest.segments[0].max_ms, 0);

        if !save_gap {
            bb.set_free_space_probe(fail_proof_save());
        }
        let due = PROOF_TIME + 600_000;
        bb.report_proof(&sp, due, false);
        let side = proof_side(&path);
        assert_eq!(side["head"], prior["head"]);
        assert_eq!(side["gaps"], u64::from(save_gap));
        super::crash(bb);

        let mut bb = proof_fixture_open(dir.path(), proof_config(), &db, due + 1);
        assert_eq!(proof_side(&path)["gaps"], 1 + u64::from(save_gap));
        bb.append(&[ev(Source::Journal, Route::RetainOnly, due + 2, 2)], due + 2).unwrap();
        bb.flush(due + 2).unwrap();
        bb.save_manifest().unwrap();
        proof_turn(&mut bb, &sp, due + 2);
        let rows = proof_records(&db);
        let checkpoint = proof_json(rows.last().unwrap());
        assert_eq!(checkpoint["newest_ms"], due + 2);
        assert_eq!(checkpoint["proof_gaps"], 1 + u64::from(save_gap));
        assert_eq!(checkpoint["scope_valid"], false);
    }
}

#[test]
fn proof_clean_close_preserves_all_flags_and_missing_mark_does_not() {
    for old_image in [false, true] {
        let dir = crate::state::testutil::tmpdir();
        let db = state_db(dir.path());
        let sp = spool(&db);
        let mut bb = filled(dir.path(), &db, proof_config(), 1, PROOF_TIME);
        bb.seal(0, PROOF_TIME + 1).unwrap();
        bb.append(&[ev(Source::Journal, Route::RetainOnly, PROOF_TIME + 2, 2)], PROOF_TIME + 2).unwrap();
        bb.flush(PROOF_TIME + 2).unwrap();
        bb.save_manifest().unwrap();
        proof_turn(&mut bb, &sp, PROOF_TIME + 600_000);
        let rows = proof_records(&db);
        let before_seal = proof_json(rows.iter().find(|row| s(row, "kind") == SEAL_KIND).unwrap());
        let before_checkpoint = proof_json(rows.last().unwrap());
        for (row, field) in [(&before_seal, "clock_valid"), (&before_seal, "collection_valid"),
            (&before_checkpoint, "clock_valid"), (&before_checkpoint, "scope_valid")]
        {
            assert_eq!(row[field], true);
        }
        let path = bb.dir.join(proof::FILE);
        let close = bb.dir.join(proof::CLOSE_FILE);
        drop(bb);
        assert!(close.is_file());
        assert_eq!(proof_side(&close)["supervisor_starts"], 1);
        let bb = proof_fixture_open(dir.path(), proof_config(), &db, PROOF_TIME + 600_001);
        assert!(!close.exists());
        drop(bb);
        assert_eq!(proof_side(&close)["supervisor_starts"], 2);
        let mut final_side = proof_side(&path);
        assert_eq!(final_side["clean_close"], true);
        assert!(!dir.path().join(BLACKBOX_DIR).join(OPEN_MARKER_FILE).exists());
        if old_image {
            assert_eq!(final_side.as_object_mut().unwrap().remove("clean_close"), Some(true.into()));
            let bytes = serde_json::to_vec(&final_side).unwrap();
            write_private_file_atomic(&path, &bytes).unwrap();
            let mut record = proof_side(&close);
            record["sha256"] = hex::encode(Sha256::digest(&bytes)).into();
            write_private_file_atomic(&close, &serde_json::to_vec(&record).unwrap()).unwrap();
        }

        let at = PROOF_TIME + 1_200_000;
        let mut bb = proof_fixture_open(dir.path(), proof_config(), &db, at - 1);
        let opened = proof_side(&path);
        assert_eq!(opened["clean_close"], false);
        assert_eq!(opened["gaps"], u64::from(old_image));
        bb.seal(1, at).unwrap();
        proof_turn(&mut bb, &sp, at);
        let rows = proof_records(&db);
        let seal = proof_json(rows.iter().rfind(|row| s(row, "kind") == SEAL_KIND).unwrap());
        let checkpoint = proof_json(rows.last().unwrap());
        assert_eq!(seal["clock_valid"], !old_image);
        assert_eq!(seal["collection_valid"], !old_image);
        assert_eq!(checkpoint["clock_valid"], before_checkpoint["clock_valid"]);
        assert_eq!(checkpoint["scope_valid"], !old_image);
    }
}

#[test]
fn proof_close_rejects_a_stale_or_unbound_side_image() {
    fn excursion(now: i64) -> Option<(u128, i64, i64)> {
        let offset = if now == PROOF_TIME + 11 { 10_000 } else { 0 };
        Some((1, now + offset, now))
    }
    for case in [
        "prior image", "rejected member", "same-head gap", "changed bytes", "missing record",
        "oversized record", "malformed record", "wrong run", "missing supervisor start",
    ] {
        let dir = crate::state::testutil::tmpdir();
        let db = state_db(dir.path());
        let sp = spool(&db);
        let mut bb = filled(dir.path(), &db, proof_config(), 1, PROOF_TIME);
        bb.save_manifest().unwrap();
        proof_turn(&mut bb, &sp, PROOF_TIME + 1);
        let path = bb.dir.join(proof::FILE);
        let close = bb.dir.join(proof::CLOSE_FILE);
        let marker = bb.dir.join(OPEN_MARKER_FILE);
        drop(bb);
        let prior_bytes = fs::read(&path).unwrap();
        let prior = proof_side(&path);
        assert_eq!(prior["clean_close"], true);
        let receipt_key = format!("blackbox_proof_receipt:{}", prior["generation"].as_str().unwrap());
        let receipt = crate::state::sequence(&db, &receipt_key).unwrap();

        let mut bb = proof_fixture_open_with_clock(dir.path(), proof_config(), &db, PROOF_TIME + 10, excursion);
        assert!(!close.exists());
        match case {
            "rejected member" => {
                bb.set_test_caps(Some(bb.used_bytes()), None, None);
                bb.append(&[ev(Source::Journal, Route::RetainOnly, PROOF_TIME + 12, 1)], PROOF_TIME + 12).unwrap();
                bb.flush(PROOF_TIME + 12).unwrap();
                assert_eq!(bb.manifest.stats.dropped_full, 1);
            }
            "same-head gap" => {
                // Expose zero newest time to the checkpoint only. A seal needs
                // positive timestamps to emit either validity flag.
                let segment = &mut bb.manifest.segments[0];
                let range = (segment.min_ms, segment.max_ms);
                (segment.min_ms, segment.max_ms) = (0, 0);
                bb.report_proof(&sp, PROOF_TIME + 600_000, false);
                let segment = &mut bb.manifest.segments[0];
                (segment.min_ms, segment.max_ms) = range;
            }
            _ => {
                bb.sample_proof_clock(PROOF_TIME + 11);
                bb.sample_proof_clock(PROOF_TIME + 12);
            }
        }
        drop(bb);
        let latest = proof_side(&path);
        assert_eq!(latest["clean_close"], true);
        assert_eq!(latest["gaps"], u64::from(case == "same-head gap"));
        match case {
            "rejected member" => {
                assert_eq!(latest["segment"]["collection_valid"], false);
                assert!(latest["rejected_member"].is_object());
            }
            "same-head gap" => assert_eq!(latest["clock_run"], prior["clock_run"]),
            _ => assert_eq!(latest["clock_run"], prior["clock_run"].as_u64().unwrap() + 2),
        }
        assert_eq!(latest["proof_run"], prior["proof_run"].as_u64().unwrap() + 1);
        for field in ["generation", "seq", "head"] {
            assert_eq!(latest[field], prior[field]);
        }
        assert_eq!(crate::state::sequence(&db, &receipt_key).unwrap(), receipt);
        assert!(!marker.exists());
        let record = proof_side(&close);
        assert_eq!(record["run"], latest["proof_run"]);
        assert_eq!(record["supervisor_starts"], 2);
        assert_eq!(record["sha256"], hex::encode(Sha256::digest(fs::read(&path).unwrap())));

        match case {
            "prior image" | "rejected member" | "same-head gap" => {
                write_private_file_atomic(&path, &prior_bytes).unwrap();
            }
            "changed bytes" => {
                let mut bytes = fs::read(&path).unwrap();
                bytes.push(b'\n');
                write_private_file_atomic(&path, &bytes).unwrap();
            }
            "missing record" => fs::remove_file(&close).unwrap(),
            "oversized record" => {
                let mut bytes = fs::read(&close).unwrap();
                bytes.resize(256, b' ');
                write_private_file_atomic(&close, &bytes).unwrap();
            }
            "malformed record" => write_private_file_atomic(&close, b"{").unwrap(),
            "wrong run" => {
                let mut record = record;
                record["run"] = prior["proof_run"].clone();
                write_private_file_atomic(&close, &serde_json::to_vec(&record).unwrap()).unwrap();
            }
            "missing supervisor start" => {
                let mut record = record;
                assert_eq!(record.as_object_mut().unwrap().remove("supervisor_starts"), Some(2.into()));
                write_private_file_atomic(&close, &serde_json::to_vec(&record).unwrap()).unwrap();
            }
            _ => unreachable!(),
        }

        let at = PROOF_TIME + 600_001;
        let mut bb = proof_fixture_open(dir.path(), proof_config(), &db, at - 1);
        assert_eq!(proof_side(&path)["gaps"], 1, "{case}");
        bb.seal(0, at).unwrap();
        proof_turn(&mut bb, &sp, at);
        let rows = proof_records(&db);
        let seal = proof_json(rows.iter().find(|row| s(row, "kind") == SEAL_KIND)
            .unwrap_or_else(|| panic!("{case}: missing proof seal")));
        let checkpoint = proof_json(rows.iter().rfind(|row| s(row, "kind") == PROOF_CHECKPOINT).unwrap());
        assert_eq!(seal["clock_valid"], false, "{case}");
        assert_eq!(seal["collection_valid"], false, "{case}");
        assert_eq!(checkpoint["proof_gaps"], 1, "{case}");
        assert_eq!(checkpoint["scope_valid"], false, "{case}");
    }
}

#[test]
fn proof_close_rejects_an_intervening_supervisor_start() {
    for run_disabled in [true, false] {
        let dir = crate::state::testutil::tmpdir();
        let db = state_db(dir.path());
        let sp = spool(&db);
        let mut bb = filled(dir.path(), &db, proof_config(), 1, PROOF_TIME);
        bb.save_manifest().unwrap();
        proof_turn(&mut bb, &sp, PROOF_TIME + 1);
        let path = bb.dir.join(proof::FILE);
        let close = bb.dir.join(proof::CLOSE_FILE);
        let marker = bb.dir.join(OPEN_MARKER_FILE);
        drop(bb);
        let side_bytes = fs::read(&path).unwrap();
        let close_bytes = fs::read(&close).unwrap();
        assert_eq!(proof_side(&close)["supervisor_starts"], 1);
        let prior = proof_side(&path);
        assert_eq!(prior["segment"]["first_run"], prior["clock_run"]);
        assert_eq!(prior["segment"]["collection_valid"], true);
        let receipt_key = format!("blackbox_proof_receipt:{}", prior["generation"].as_str().unwrap());
        let receipt = crate::state::sequence(&db, &receipt_key).unwrap();

        if run_disabled {
            let inputs = crate::state::testutil::tmpdir();
            let log = inputs.path().join("audit.log");
            let mut config = box_sensor_config(dir.path(), &log, false, false);
            config.policy_digest = spud_proto::digest::sha256_hex(b"p").as_str().to_owned();
            let mut sensor = crate::supervisor::Supervisor::open(config, PROOF_TIME + 10, Default::default()).unwrap();
            let ring = sensor.blackbox_mut().unwrap();
            assert!(ring.proof.is_none());
            assert_eq!(ring.manifest.chain.head, prior["head"].as_str().unwrap());
            assert!(marker.is_file());
            drop(sensor);
        } else {
            assert_eq!(proof_fixture_start(&db), Some(2));
        }
        assert_eq!(crate::state::counter(&db, crate::state::SUPERVISOR_STARTS).unwrap(), 2);
        assert!(!marker.exists());
        assert_eq!(fs::read(&path).unwrap(), side_bytes);
        assert_eq!(fs::read(&close).unwrap(), close_bytes);
        assert_eq!(crate::state::sequence(&db, &receipt_key).unwrap(), receipt);

        let at = PROOF_TIME + 600_001;
        let mut bb = proof_fixture_open(dir.path(), proof_config(), &db, at - 1);
        assert_eq!(crate::state::counter(&db, crate::state::SUPERVISOR_STARTS).unwrap(), 3);
        let opened = proof_side(&path);
        assert_eq!(opened["head"], prior["head"]);
        assert_eq!(opened["generation"], prior["generation"]);
        assert_eq!(opened["gaps"], 1);
        bb.seal(0, at).unwrap();
        proof_turn(&mut bb, &sp, at);
        let rows = proof_records(&db);
        let seal = proof_json(rows.iter().find(|row| s(row, "kind") == SEAL_KIND).unwrap());
        let checkpoint = proof_json(rows.iter().rfind(|row| s(row, "kind") == PROOF_CHECKPOINT).unwrap());
        assert_eq!(seal["clock_valid"], false);
        assert_eq!(seal["collection_valid"], false);
        assert_eq!(checkpoint["proof_gaps"], 1);
        assert_eq!(checkpoint["scope_valid"], false);
    }
}

#[test]
fn proof_close_rejects_a_saturated_supervisor_counter() {
    let dir = crate::state::testutil::tmpdir();
    let db = state_db(dir.path());
    let sp = spool(&db);
    crate::state::bump(&db, crate::state::SUPERVISOR_STARTS, (i64::MAX - 2) as u64).unwrap();
    let mut bb = filled(dir.path(), &db, proof_config(), 1, PROOF_TIME);
    bb.save_manifest().unwrap();
    proof_turn(&mut bb, &sp, PROOF_TIME + 1);
    let path = bb.dir.join(proof::FILE);
    let close = bb.dir.join(proof::CLOSE_FILE);
    let marker = bb.dir.join(OPEN_MARKER_FILE);
    drop(bb);
    assert_eq!(proof_side(&close)["supervisor_starts"], i64::MAX - 1);
    let prior = proof_side(&path);
    assert_eq!(prior["segment"]["collection_valid"], true);

    // A run in between takes the counter to its ceiling; the next start cannot advance it,
    // so the ceiling value would look like the exact successor of the recorded close.
    assert_eq!(proof_fixture_start(&db), Some(i64::MAX as u64));
    let at = PROOF_TIME + 600_001;
    let mut bb = proof_fixture_open(dir.path(), proof_config(), &db, at - 1);
    assert_eq!(crate::state::counter(&db, crate::state::SUPERVISOR_STARTS).unwrap(), i64::MAX as u64);
    let opened = proof_side(&path);
    assert_eq!(opened["head"], prior["head"]);
    assert_eq!(opened["gaps"], 1);
    bb.seal(0, at).unwrap();
    proof_turn(&mut bb, &sp, at);
    let rows = proof_records(&db);
    let seal = proof_json(rows.iter().find(|row| s(row, "kind") == SEAL_KIND).unwrap());
    let checkpoint = proof_json(rows.iter().rfind(|row| s(row, "kind") == PROOF_CHECKPOINT).unwrap());
    assert_eq!(seal["clock_valid"], false);
    assert_eq!(seal["collection_valid"], false);
    assert_eq!(checkpoint["proof_gaps"], 1);
    assert_eq!(checkpoint["scope_valid"], false);
    drop(bb);
    assert!(!close.exists(), "a start at the ceiling writes no clean close");
    assert!(marker.is_file());
}

#[test]
fn proof_close_requires_a_supervisor_lifecycle() {
    let dir = crate::state::testutil::tmpdir();
    let db = state_db(dir.path());
    let bb = filled(dir.path(), &db, proof_config(), 1, PROOF_TIME);
    let ring = bb.dir.clone();
    drop(bb);
    let close = ring.join(proof::CLOSE_FILE);
    assert!(close.is_file());
    assert_eq!(proof_fixture_start(&db), Some(2));

    let bb = Blackbox::open(dir.path(), proof_config(), &db).unwrap();
    assert_eq!(proof_side(&ring.join(proof::FILE))["gaps"], 1);
    drop(bb);
    assert!(!close.exists());
    assert!(ring.join(OPEN_MARKER_FILE).is_file());
}

#[derive(Clone, Default)]
struct StopLog(Arc<std::sync::Mutex<Vec<u8>>>);

impl Write for StopLog {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

#[test]
fn proof_service_stop_logs_final_refusal_and_fences_the_next_open() {
    for enabled in [false, true] {
        let state = crate::state::testutil::tmpdir();
        let inputs = crate::state::testutil::tmpdir();
        let now = PROOF_TIME;
        let open_sensor = |at| sensor_with_box_options(state.path(), &inputs.path().join("audit.log"), at, false, enabled);
        let mut sensor = open_sensor(now);
        let ring = sensor.blackbox_mut().unwrap();
        let marker = ring.dir.join(OPEN_MARKER_FILE);
        let side = ring.dir.join(proof::FILE);
        let close = ring.dir.join(proof::CLOSE_FILE);
        let before = enabled.then(|| fs::read(&side).unwrap());
        ring.set_free_space_probe(Box::new(|_| Ok(FreeSpace { avail: 0, total: 1 << 41 })));

        let log = StopLog::default();
        let writer = log.clone();
        let subscriber = tracing_subscriber::fmt().with_ansi(false).without_time()
            .with_level(false).with_target(false).with_writer(move || writer.clone()).finish();
        tracing::subscriber::with_default(subscriber, || {
            let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
            let report = rt.block_on(crate::service::run(&mut sensor, None, std::future::ready(Ok(())), None)).unwrap();
            assert_eq!(report.exit, crate::service::Exit::Stopped);
            assert!(!String::from_utf8_lossy(&log.0.lock().unwrap()).contains("blackbox_proof_close"));
            drop(sensor);
        });
        let bytes = log.0.lock().unwrap();
        let log = String::from_utf8_lossy(&bytes);
        let mut lines = log.lines().filter(|line| line.contains("blackbox_proof_close"));
        assert!(!close.exists());
        if let Some(before) = before {
            assert_eq!(lines.next(), Some(r#"blackbox_proof_close outcome="uncovered" reason="below the free-space floor""#));
            assert!(marker.exists());
            assert_eq!(fs::read(&side).unwrap(), before);
            let _sensor = open_sensor(now + 1);
            assert_eq!(proof_side(&side)["gaps"], 1);
        } else {
            assert!(!marker.exists());
            assert!(!side.exists());
        }
        assert_eq!(lines.next(), None);
    }
}

/// The manifest, encoded a segment at a time, is byte for byte the canonical encoding of the
/// whole, at every size, and the segments are left as they were.
#[test]
fn the_manifest_is_encoded_a_segment_at_a_time_to_the_same_bytes() {
    let segment = |id: u64| SegmentMeta {
        id,
        file: segment_file_name(id),
        bytes: id * 4096,
        records: id,
        min_ms: -(id as i64),
        max_ms: PROOF_TIME + id as i64,
        created_ms: PROOF_TIME,
        sources: if id.is_multiple_of(3) { Vec::new() } else { vec!["journal".into(), "a\"\\\n\u{e9}\u{1f954}".into()] },
        closed: id.is_multiple_of(2),
        sha256: id.is_multiple_of(2).then(|| "ab".repeat(32)),
        chain: id.is_multiple_of(5).then(|| "cd".repeat(32)),
    };
    for count in [0, 1, 2, 257] {
        let mut m = Manifest::empty();
        m.segments = (1..=count).map(segment).collect();
        m.next_segment_id = count + 1;
        m.chain = ChainState { seq: count, head: "ef".repeat(32), prev: String::new() };
        m.reported_state = Some(STATE_RECORDING.to_owned());
        m.unreported = vec![Report { kind: LOSS_KIND.into(), rseq: 7, ..Report::default() }];
        m.last_clear_result = Some(Report::default());
        let before = m.clone();
        let bytes = encode_manifest(&mut m).unwrap();
        assert_eq!(m, before);
        assert!(bytes == spud_proto::canonical::to_vec_serialize(&before).unwrap(), "{count} segments");
        assert_eq!(decode_manifest(&bytes).unwrap(), before);
    }
}
