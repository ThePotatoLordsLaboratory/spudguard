//! Shared per-turn collection budget: fairness, catch-up, bounds, backlog
//! reporting and configurable spool ceilings. Synthetic files only; the clock
//! is passed in (and the wall-time budget clock is injected).
#![forbid(unsafe_code)]
use spud_agent::{
    state,
    supervisor::{Cancellation, Config, Kind, SourceConfig, Supervisor, Tick},
};
use std::{
    collections::BTreeSet,
    io::Write,
    os::unix::fs::PermissionsExt,
    path::Path,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
};

fn private() -> tempfile::TempDir {
    tempfile::Builder::new().permissions(std::fs::Permissions::from_mode(0o700)).tempdir().unwrap()
}
fn file(p: &Path, b: &[u8]) {
    std::fs::write(p, b).unwrap();
    std::fs::set_permissions(p, std::fs::Permissions::from_mode(0o600)).unwrap();
}
fn append(p: &Path, b: &[u8]) {
    std::fs::OpenOptions::new().append(true).open(p).unwrap().write_all(b).unwrap();
}
/// `n` lines of exactly `width` bytes (newline included), numbered from `from`.
fn lines(from: usize, n: usize, width: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(n * width);
    for i in from..from + n {
        let mut l = format!("line {i:08} ").into_bytes();
        l.resize(width - 1, b'.');
        l.push(b'\n');
        out.extend(l);
    }
    out
}
fn source(p: &Path, id: &str) -> SourceConfig {
    SourceConfig {
        argv_mode: Default::default(),
        id: id.into(),
        kind: Kind::Tail,
        path: Some(p.into()),
        expected_uid: spud_store::fs::current_uid(),
        boot_id: String::new(),
        root: None,
        root_id: String::new(),
        interval_ms: 1000,
        message_text: Vec::new(),
        line_text: false,
        detect: false,
        extra_roots: Vec::new(),
        // These tests write lines before the first poll and expect them read.
        from_start: true,
        coalesce_seconds: 0,
        box_exec: false,
        secret_watch: None,
        product_logins: Vec::new(),
        journal_reader: Default::default(),
        hash_content: false,
        delivery: Default::default(),
        watch_ports: Vec::new(),
        idle_look_ms: None,
        fanout_hosts: 0,
        fanout_ports: 0,
        record_baseline_and_closing: false,
    }
}
fn config(state: &Path, sources: Vec<SourceConfig>) -> Config {
    Config {
        state_dir: state.into(),
        device: "01".repeat(32),
        epoch: 1,
        policy_digest: "02".repeat(32),
        sources,
        tick_ms: 1000,
        max_records: 16,
        max_bytes: 256 * 1024,
        turn: Default::default(),
        spool: Default::default(),
        blackbox: None,
        keep_local: Vec::new(),
        config_sha256: "03".repeat(32),
        uplink: None,
    }
}
/// Open with a frozen wall-budget clock: record/byte behaviour must not depend
/// on how fast this machine runs (the wall budget has its own test).
fn open(c: Config, now: i64) -> Supervisor {
    let mut s = Supervisor::open(c, now, Default::default()).unwrap();
    s.set_work_clock(Box::new(|| 0));
    s
}
fn tick(s: &mut Supervisor, now: i64) -> Tick {
    s.tick(now, &Cancellation::default()).unwrap()
}
fn offset(s: &Supervisor, id: &str) -> u64 {
    spud_agent::tail::health(s.db(), id).unwrap().offset
}
fn size(p: &Path) -> u64 {
    std::fs::metadata(p).unwrap().len()
}
/// Spooled tail offsets for one collector, in admission order.
fn offsets(s: &Supervisor, id: &str) -> Vec<u64> {
    let mut st = s.db().prepare("SELECT body FROM spool WHERE source='tail' ORDER BY seq").unwrap();
    st.query_map([], |r| r.get::<_, Vec<u8>>(0))
        .unwrap()
        .map(|b| spud_proto::strict::parse(&b.unwrap(), &spud_proto::strict::Limits::EVENT).unwrap())
        .map(|v| v.get("body").unwrap().get("data").unwrap().clone())
        .filter(|d| d.get("collector_id").unwrap().as_str() == Some(id))
        .map(|d| d.get("offset").unwrap().as_u64().unwrap())
        .collect()
}
fn backlog(s: &Supervisor, id: &str) -> (bool, Option<i64>, Option<i64>) {
    spud_agent::health::backlog_rows(s.db()).unwrap().get(id).copied().unwrap()
}
fn latest_health(s: &Supervisor) -> spud_proto::Value {
    let b: Vec<u8> = s
        .db()
        .query_row("SELECT body FROM spool WHERE source='health' ORDER BY seq DESC LIMIT 1", [], |r| r.get(0))
        .unwrap();
    let v = spud_proto::strict::parse(&b, &spud_proto::strict::Limits::EVENT).unwrap();
    v.get("body").unwrap().get("data").unwrap().clone()
}

#[test]
fn one_noisy_source_cannot_starve_quiet_sources() {
    let input = private();
    let dir = private();
    let noisy = input.path().join("noisy");
    file(&noisy, &lines(0, 20_000, 64));
    let quiet: Vec<_> = (0..4).map(|i| input.path().join(format!("q{i}"))).collect();
    for q in &quiet {
        file(q, b"");
    }
    let mut sources = vec![source(&noisy, "noisy")];
    sources.extend(quiet.iter().enumerate().map(|(i, q)| source(q, &format!("q{i}"))));
    let mut s = open(config(dir.path(), sources), 0);
    let budget = spud_agent::supervisor::TurnBudget::default().records;
    let mut written = 0usize;
    for n in 0..10i64 {
        for q in &quiet {
            append(q, &lines(written, 3, 64));
        }
        written += 3;
        let t = tick(&mut s, n * 1000);
        // Every quiet source gets every line in the turn it appeared.
        for (i, q) in quiet.iter().enumerate() {
            assert_eq!(offset(&s, &format!("q{i}")), size(q), "quiet q{i} starved at turn {n}");
        }
        // The noisy source takes the rest of the budget, never more.
        assert!(t.records <= budget, "turn {n}: {} records > {budget}", t.records);
        assert!(t.budget_exhausted, "noisy backlog uses the budget");
        assert_eq!(t.attempted, 5);
        assert_eq!(t.behind, 1);
        assert!(backlog(&s, "noisy").0);
    }
    // The noisy source still progressed by roughly a budget per turn.
    assert!(offset(&s, "noisy") >= 64 * 9 * (budget as u64 - 4 * 3));
    assert!(state::counter(s.db(), "turn_budget_exhausted").unwrap() >= 10);
}

#[test]
fn catch_up_after_backlog_delivers_every_line_exactly_once() {
    const N: usize = 5_000;
    let input = private();
    let dir = private();
    let p = input.path().join("log");
    file(&p, &lines(0, N, 48));
    let mut s = open(config(dir.path(), vec![source(&p, "log")]), 0);
    let budget = spud_agent::supervisor::TurnBudget::default().records;
    let mut turns = 0i64;
    while offset(&s, "log") < size(&p) {
        let t = tick(&mut s, turns * 1000);
        assert!(!t.incomplete);
        assert!(t.records <= budget);
        turns += 1;
        assert!(turns <= 20, "no catch-up");
    }
    // Ceil(5000 / 1024) = 5 turns: catch-up proceeds at the full budget.
    assert_eq!(turns, N.div_ceil(budget) as i64);
    // Live lines appended during catch-up are also collected once.
    append(&p, &lines(N, 10, 48));
    tick(&mut s, turns * 1000);
    tick(&mut s, (turns + 1) * 1000);
    let got = offsets(&s, "log");
    let unique: BTreeSet<u64> = got.iter().copied().collect();
    assert_eq!(got.len(), N + 10, "each line once");
    assert_eq!(unique, (0..(N + 10) as u64).map(|i| i * 48).collect());
    assert_eq!(backlog(&s, "log"), (false, Some(0), None));
    // A restart with the same state never re-admits.
    drop(s);
    let mut s = open(config(dir.path(), vec![source(&p, "log")]), 100_000);
    tick(&mut s, 100_000);
    assert_eq!(offsets(&s, "log").len(), N + 10);
}

#[test]
fn per_turn_record_byte_and_wall_budgets_hold() {
    let input = private();
    let dir = private();
    let a = input.path().join("a");
    let b = input.path().join("b");
    // 1 KiB lines: the byte budget binds before the record budget.
    file(&a, &lines(0, 4000, 1024));
    file(&b, &lines(0, 4000, 1024));
    let mut c = config(dir.path(), vec![source(&a, "a"), source(&b, "b")]);
    c.turn.bytes = 512 * 1024;
    let mut s = open(c, 0);
    let t = tick(&mut s, 0);
    assert!(t.bytes <= 512 * 1024, "{}", t.bytes);
    assert!(offset(&s, "a") + offset(&s, "b") <= 512 * 1024);
    assert!(t.budget_exhausted);
    // Shared fairly: neither source gets more than one slice ahead.
    let (oa, ob) = (offset(&s, "a"), offset(&s, "b"));
    assert!(oa.abs_diff(ob) <= 256 * 1024, "{oa} vs {ob}");
    assert!(oa > 0 && ob > 0);

    // Record budget at its floor: exactly one 16-record slice for one source.
    let dir2 = private();
    let mut c = config(dir2.path(), vec![source(&a, "a")]);
    c.turn.records = 16;
    let mut s = open(c, 0);
    let t = tick(&mut s, 0);
    assert_eq!((t.records, t.slices), (16, 1));
    assert_eq!(offset(&s, "a"), 16 * 1024);

    // Wall budget: an injected clock that advances 100 ms per reading ends
    // the turn after a few slices, and the work resumes next turn.
    let dir3 = private();
    let mut c = config(dir3.path(), vec![source(&a, "a")]);
    c.turn.wall_ms = 250;
    let mut s = open(c, 0);
    let clock = Arc::new(AtomicU64::new(0));
    let ticker = clock.clone();
    s.set_work_clock(Box::new(move || ticker.fetch_add(100, Ordering::SeqCst)));
    let t = tick(&mut s, 0);
    assert!(t.budget_exhausted);
    assert!((1..=3).contains(&t.slices), "{} slices", t.slices);
    let first = offset(&s, "a");
    tick(&mut s, 1000);
    assert!(offset(&s, "a") > first, "resumes next turn");
    assert_eq!(offsets(&s, "a").len() as u64 * 1024, offset(&s, "a"));
}

#[test]
fn backlog_bytes_and_oldest_unread_age_are_reported_in_health() {
    let input = private();
    let dir = private();
    let p = input.path().join("log");
    file(&p, &lines(0, 100, 50));
    let make = |records: usize| {
        let mut c = config(dir.path(), vec![source(&p, "log")]);
        c.turn.records = records;
        c
    };
    let mut s = open(make(16), 0);
    tick(&mut s, 0);
    assert_eq!(backlog(&s, "log"), (true, Some(84 * 50), Some(0)));
    tick(&mut s, 1000);
    // The unread bytes were present at turn 0: at least 1 s old.
    assert_eq!(backlog(&s, "log"), (true, Some(68 * 50), Some(1000)));
    append(&p, &lines(100, 10, 50));
    tick(&mut s, 2000);
    assert_eq!(backlog(&s, "log"), (true, Some(62 * 50), Some(2000)));
    // Heartbeat carries the aggregate; the rich report carries per source.
    tick(&mut s, 60_000);
    let h = latest_health(&s);
    assert_eq!(h.get("collect_sources_behind").unwrap().as_i64(), Some(1));
    assert_eq!(h.get("collect_backlog_max_bytes").unwrap().as_i64(), Some(46 * 50));
    assert_eq!(h.get("collect_oldest_unread_max_s").unwrap().as_i64(), Some(60));
    tick(&mut s, 900_000);
    let rich = latest_health(&s);
    assert_eq!(rich.get("rich").unwrap().as_bool(), Some(true));
    let row = rich.get("sources").unwrap().as_array().unwrap()[0].as_array().unwrap().clone();
    assert_eq!(row[0].as_str(), Some("log"));
    assert_eq!(row[6].as_i64(), Some(30 * 50));
    assert_eq!(row[7].as_i64(), Some(900));
    // A larger budget catches up; the backlog clears.
    drop(s);
    let mut s = open(make(1024), 900_000);
    tick(&mut s, 901_000);
    assert_eq!(backlog(&s, "log"), (false, Some(0), None));
    tick(&mut s, 961_000);
    let h = latest_health(&s);
    assert_eq!(h.get("collect_sources_behind").unwrap().as_i64(), Some(0));
    assert_eq!(h.get("collect_oldest_unread_max_s"), Some(&spud_proto::Value::Null));
}

#[test]
fn configurable_spool_limits_are_accepted_bounded_and_enforced() {
    let input = private();
    let dir = private();
    let p = input.path().join("log");
    file(&p, &lines(0, 1000, 32));
    let make = || config(dir.path(), vec![source(&p, "log")]);
    // Defaults are today's values.
    let d = make().spool;
    assert_eq!((d.max_bytes, d.max_records, d.control_reserve_percent), (64 * 1024 * 1024, 16_384, 10));
    // Out-of-range values are refused, including any increase over today.
    for (bytes, records, reserve) in [
        (64 * 1024 * 1024 + 1, 16_384, 10),
        (4 * 1024 * 1024 - 1, 16_384, 10),
        (64 * 1024 * 1024, 16_385, 10),
        (64 * 1024 * 1024, 255, 10),
        (64 * 1024 * 1024, 16_384, 4),
        (64 * 1024 * 1024, 16_384, 51),
    ] {
        let mut c = make();
        c.spool.max_bytes = bytes;
        c.spool.max_records = records;
        c.spool.control_reserve_percent = reserve;
        assert!(c.validate().is_err(), "{bytes} {records} {reserve}");
        assert!(Supervisor::open(c, 0, Default::default()).is_err());
    }
    // Turn budget bounds.
    let cases: [fn(&mut Config); 8] = [
        |c: &mut Config| c.turn.slice_records = 15,
        |c: &mut Config| c.turn.slice_records = 65,
        |c: &mut Config| c.turn.records = 15,
        |c: &mut Config| c.turn.records = 4097,
        |c: &mut Config| c.turn.bytes = 256 * 1024 - 1,
        |c: &mut Config| c.turn.bytes = 8 * 1024 * 1024 + 1,
        |c: &mut Config| c.turn.wall_ms = 9,
        |c: &mut Config| c.turn.wall_ms = 751,
    ];
    for f in cases {
        let mut c = make();
        f(&mut c);
        assert!(c.validate().is_err());
    }
    // A policy candidate may lower the ceilings, never raise them.
    let mut lower = make();
    lower.spool.max_records = 300;
    lower.turn.records = 64;
    assert!(make().narrow(&lower).is_ok());
    assert!(lower.narrow(&make()).is_err());
    // Loaded from TOML and enforced: 300 records, 10% control reserve.
    let cfg = input.path().join("agent.toml");
    file(
        &cfg,
        format!(
            "state_dir={:?}\ndevice='{}'\nepoch=1\npolicy_digest='{}'\n[spool]\nmax_records=300\nmax_bytes=4194304\n[turn]\nrecords=2048\n[[sources]]\nid='log'\nkind='tail'\npath={p:?}\nexpected_uid={}\nfrom_start=true\n",
            dir.path(),
            "01".repeat(32),
            "02".repeat(32),
            spud_store::fs::current_uid()
        )
        .as_bytes(),
    );
    let c = Config::load(&cfg).unwrap();
    assert_eq!((c.spool.max_records, c.spool.max_bytes, c.turn.records), (300, 4 * 1024 * 1024, 2048));
    let mut s = open(c, 0);
    let t = tick(&mut s, 0);
    assert!(t.incomplete);
    let spooled: i64 = s.db().query_row("SELECT count(*) FROM spool", [], |r| r.get(0)).unwrap();
    assert!(spooled <= 300, "{spooled}");
    assert_eq!(offsets(&s, "log").len() as u64 * 32, offset(&s, "log"), "full spool holds the cursor");
    assert!(offset(&s, "log") < size(&p));
    let status: String =
        s.db().query_row("SELECT status FROM endpoint_sources WHERE id='log'", [], |r| r.get(0)).unwrap();
    assert_eq!(status, "spool_full");
    // Unknown keys inside the new tables are refused.
    file(
        &cfg,
        format!(
            "state_dir={:?}\ndevice='{}'\nepoch=1\npolicy_digest='{}'\n[spool]\nmax_records=300\nunbounded=true\n[[sources]]\nid='log'\nkind='tail'\npath={p:?}\nexpected_uid={}\n",
            dir.path(),
            "01".repeat(32),
            "02".repeat(32),
            spud_store::fs::current_uid()
        )
        .as_bytes(),
    );
    assert!(Config::load(&cfg).is_err());
}

#[test]
fn health_with_backlog_fits_its_size_caps_at_worst_case() {
    // Layout 0: every source a native journal (the larger row: a 64-hex cursor
    // digest; no byte backlog). Layout 1: alternate file and journal sources
    // with saturated file offsets, gap counters and byte backlogs.
    for layout in 0..2 {
        let input = private();
        let dir = private();
        let mut sources = Vec::new();
        for n in 0..16 {
            let p = input.path().join(format!("f{n}"));
            file(&p, b"");
            sources.push(source(&p, &format!("s{n:02}{}", "a".repeat(45))));
        }
        let s = open(config(dir.path(), sources), 0);
        let db = s.db();
        let big = i64::MAX;
        // Longest status code in the agent's dependency set (34 bytes).
        let status = "manifest_instance_binding_required";
        for n in 0..16 {
            let id = format!("s{n:02}{}", "a".repeat(45));
            let file_source = layout == 1 && n % 2 == 0;
            if file_source {
                db.execute(
                    "INSERT INTO tail_cursors(collector_id,offset,gaps) VALUES(?1,?2,?2)",
                    spud_store::rusqlite::params![id, big],
                )
                .unwrap();
            } else {
                db.execute(
                    "INSERT INTO journal_state(stream,cursor,boot_id,realtime_us,updated_ms) VALUES(?1,?2,'b',0,0)",
                    spud_store::rusqlite::params![id, "c".repeat(512)],
                )
                .unwrap();
            }
            db.execute(
                "INSERT INTO endpoint_backlog VALUES(?1,1,?2,?3,0)",
                spud_store::rusqlite::params![id, file_source.then_some(big), big],
            )
            .unwrap();
            db.execute(
                "UPDATE endpoint_sources SET status=?2,progress=?3 WHERE id=?1",
                spud_store::rusqlite::params![id, status, big],
            )
            .unwrap();
        }
        for name in ["source_failures", "spool_full_refusals", "turn_budget_exhausted", "uplink_attempt_failures"] {
            state::bump(db, name, u64::MAX).unwrap();
        }
        let mut sink = spud_agent::event::MemorySink::with_capacity(4);
        spud_agent::health::runtime_report(db, &mut sink, big, false, &"03".repeat(32)).unwrap();
        spud_agent::health::runtime_report(db, &mut sink, big, true, &"03".repeat(32)).unwrap();
        assert_eq!(sink.events.len(), 2);
        assert!(sink.events[0].encoded().len() <= 1024);
        assert!(sink.events[1].encoded().len() <= 4096, "{}", sink.events[1].encoded().len());
        // Every source failing with a full-length cause: the record still fits. The free text
        // goes first, then entries (counted in `sources_omitted`), never past the limit.
        db.execute_batch(
            "CREATE TABLE IF NOT EXISTS endpoint_source_detail(source TEXT PRIMARY KEY,detail TEXT NOT NULL,updated_ms INTEGER NOT NULL) WITHOUT ROWID",
        )
        .unwrap();
        for n in 0..16 {
            db.execute(
                "INSERT INTO endpoint_source_detail VALUES(?1,?2,0)",
                spud_store::rusqlite::params![format!("s{n:02}{}", "a".repeat(45)), "e".repeat(240)],
            )
            .unwrap();
        }
        let mut sink = spud_agent::event::MemorySink::with_capacity(4);
        spud_agent::health::runtime_report(db, &mut sink, big, true, &"03".repeat(32)).unwrap();
        let len = sink.events[0].encoded().len();
        assert!(len <= 4096, "{len}");
        let rich = sink.events[0].to_value().unwrap();
        let data = rich.get("data").unwrap();
        let rows = data.get("sources").unwrap().as_array().unwrap();
        let omitted = data.get("sources_omitted").and_then(|v| v.as_i64()).unwrap_or(0) as usize;
        assert_eq!(rows.len() + omitted, 16);
        assert!(rows.iter().all(|r| r.as_array().unwrap()[8].as_str() == Some("tail") || r.as_array().unwrap()[8].as_str() == Some("native_journal")));
    }
}

#[test]
fn a_failing_source_with_a_cause_has_the_documented_entry_shape() {
    let input = private();
    let dir = private();
    let p = input.path().join("f");
    file(&p, b"");
    let s = open(config(dir.path(), vec![source(&p, "log")]), 0);
    let db = s.db();
    db.execute_batch(
        "CREATE TABLE IF NOT EXISTS endpoint_source_detail(source TEXT PRIMARY KEY,detail TEXT NOT NULL,updated_ms INTEGER NOT NULL) WITHOUT ROWID",
    )
    .unwrap();
    let rich = |db: &_| {
        let mut sink = spud_agent::event::MemorySink::with_capacity(4);
        spud_agent::health::runtime_report(db, &mut sink, 1, true, &"03".repeat(32)).unwrap();
        sink.events[0].to_value().unwrap().get("data").unwrap().clone()
    };
    // Healthy: nine members, no detail, no omitted count.
    let h = rich(db);
    let row = h.get("sources").unwrap().as_array().unwrap()[0].as_array().unwrap().clone();
    assert_eq!((row.len(), row[1].as_str(), row[8].as_str()), (9, Some("new"), Some("tail")));
    assert!(h.get("sources_omitted").is_none());
    // Failing with a cause: a tenth member, the text.
    db.execute("UPDATE endpoint_sources SET status='journal_helper_exited' WHERE id='log'", []).unwrap();
    db.execute("INSERT INTO endpoint_source_detail VALUES('log','Failed to get boot id',0)", []).unwrap();
    let row = rich(db).get("sources").unwrap().as_array().unwrap()[0].as_array().unwrap().clone();
    assert_eq!((row.len(), row[9].as_str()), (10, Some("Failed to get boot id")));
    // A leftover cause of a source that is no longer failing is not reported.
    db.execute("UPDATE endpoint_sources SET status='ok' WHERE id='log'", []).unwrap();
    assert_eq!(rich(db).get("sources").unwrap().as_array().unwrap()[0].as_array().unwrap().len(), 9);
}
