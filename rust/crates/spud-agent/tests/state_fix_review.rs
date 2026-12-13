#![forbid(unsafe_code)]
use spud_agent::{
    state,
    supervisor::{Cancellation, Config, Kind, SourceConfig, Supervisor},
};
use std::{io::Write, os::unix::fs::PermissionsExt, path::Path};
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
fn source(p: &Path, id: &str, kind: Kind) -> SourceConfig {
    SourceConfig {
        argv_mode: Default::default(),
        id: id.into(),
        kind,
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
        from_start: false,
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
fn audit(p: &Path, id: &str) -> SourceConfig {
    let mut s = source(p, id, Kind::Audit);
    s.boot_id = "fixture-boot".into();
    s
}
fn config(p: &Path, sources: Vec<SourceConfig>) -> Config {
    Config {
        state_dir: p.into(),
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
fn tick(s: &mut Supervisor, n: i64) {
    s.tick(n, &Cancellation::default()).unwrap();
}
fn rows(s: &Supervisor, kind: &str) -> Vec<spud_proto::Value> {
    let mut st = s.db().prepare("SELECT body FROM spool WHERE source=?1 ORDER BY seq").unwrap();
    st.query_map([kind], |r| r.get::<_, Vec<u8>>(0))
        .unwrap()
        .map(|r| {
            spud_proto::strict::parse(&r.unwrap(), &spud_proto::strict::Limits::EVENT)
                .unwrap()
                .get("body")
                .unwrap()
                .get("data")
                .unwrap()
                .clone()
        })
        .collect()
}
fn pending(s: &Supervisor) -> i64 {
    s.db().query_row("SELECT count(*) FROM endpoint_audit", [], |r| r.get(0)).unwrap()
}

#[test]
fn fix_review_zero_group_taint_persists_across_rotation_and_each_restart() {
    let input = private();
    let dir = private();
    let p = input.path().join("audit");
    file(&p, b"BAD_PREFIX\n");
    let make = || {
        let mut c = config(dir.path(), vec![audit(&p, "a")]);
        c.max_records = 1;
        c
    };
    let mut s = Supervisor::open(make(), 0, Default::default()).unwrap();
    tick(&mut s, 0);
    assert_eq!(pending(&s), 0);
    assert_eq!(spud_agent::tail::health(s.db(), "a").unwrap().quarantined_records, 1);
    drop(s);
    std::fs::rename(&p, input.path().join("old")).unwrap();
    file(&p, b"type=SYSCALL msg=audit(2.0:5): pid=1\ntype=EOE msg=audit(2.0:5):\n");
    for now in [2000, 3000] {
        let mut s = Supervisor::open(make(), now, Default::default()).unwrap();
        tick(&mut s, now);
    }
    let s = Supervisor::open(make(), 4000, Default::default()).unwrap();
    let events = rows(&s, "audit");
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].get("assembly_complete"), Some(&spud_proto::Value::Bool(false)));
    assert_eq!(events[0].get("native_origin_verified"), Some(&spud_proto::Value::Bool(false)));
    assert_eq!(state::counter(s.db(), "audit_incomplete_groups").unwrap(), 1);
}
#[test]
fn fix_review_partial_retirement_checkpoint_failure_preserves_sequence_and_retries_once() {
    let input = private();
    let dir = private();
    let p = input.path().join("audit");
    file(&p,b"type=SYSCALL msg=audit(1.0:1): pid=1\ntype=SYSCALL msg=audit(1.0:2): pid=1\ntype=SYSCALL msg=audit(1.0:3): pid=1\n");
    let mut s = Supervisor::open(config(dir.path(), vec![audit(&p, "a")]), 0, Default::default()).unwrap();
    tick(&mut s, 0);
    let high = state::sequence(s.db(), "uplink").unwrap();
    let cursor = spud_agent::tail::health(s.db(), "a").unwrap().offset;
    std::fs::rename(&p, input.path().join("old")).unwrap();
    s.db().execute_batch("CREATE TRIGGER reject_second BEFORE INSERT ON endpoint_audit_done WHEN new.serial='2' BEGIN SELECT RAISE(ABORT,'fixture'); END; CREATE TRIGGER reject_health BEFORE INSERT ON spool WHEN new.source='health' BEGIN SELECT RAISE(ABORT,'fixture'); END;").unwrap();
    tick(&mut s, 3000);
    assert_eq!(rows(&s, "audit").len(), 1);
    assert_eq!(pending(&s), 2);
    assert_eq!(state::sequence(s.db(), "uplink").unwrap(), high + 1);
    assert_eq!(state::counter(s.db(), "audit_incomplete_groups").unwrap(), 1);
    assert_eq!(
        s.db()
            .query_row("SELECT serial FROM endpoint_audit_done WHERE source='a'", [], |r| r.get::<_, String>(0))
            .unwrap(),
        "1"
    );
    s.db().execute_batch("DROP TRIGGER reject_second").unwrap();
    tick(&mut s, 4000);
    assert_eq!(pending(&s), 0);
    assert_eq!(rows(&s, "audit").len(), 3);
    assert_eq!(state::sequence(s.db(), "uplink").unwrap(), high + 3);
    assert_eq!(state::counter(s.db(), "audit_incomplete_groups").unwrap(), 3);
    assert_eq!(spud_agent::tail::health(s.db(), "a").unwrap().offset, cursor);
    tick(&mut s, 5000);
    assert_eq!(rows(&s, "audit").len(), 3);
}
#[test]
fn fix_review_unknown_boot_refuses_active_load_preserves_pending_then_drains_untrusted() {
    let input = private();
    let dir = private();
    let p = input.path().join("audit");
    let other = input.path().join("other");
    file(&other, b"x\n");
    file(&p, b"type=SYSCALL msg=audit(1.0:1): pid=1\n");
    let mut s = Supervisor::open(config(dir.path(), vec![audit(&p, "a")]), 3600000, Default::default()).unwrap();
    tick(&mut s, 3600000);
    s.db().execute("UPDATE endpoint_audit_state SET boot=NULL,taint_epoch=0 WHERE source='a'", []).unwrap();
    drop(s);
    let s = Supervisor::open(config(dir.path(), vec![audit(&p, "a")]), 0, Default::default()).unwrap();
    let e = spud_agent::audit_groups::AuditGroups::load(s.db(), "a", "fixture-boot").err().unwrap();
    assert_eq!(e.code(), "audit_boot_unresolved");
    drop(s);
    let db = state::open_state(dir.path(), 0).unwrap();
    assert_eq!(db.query_row("SELECT count(*) FROM endpoint_audit", [], |r| r.get::<_, i64>(0)).unwrap(), 1);
    drop(db);
    let mut s =
        Supervisor::open(config(dir.path(), vec![source(&other, "other", Kind::Tail)]), 0, Default::default()).unwrap();
    tick(&mut s, 0);
    let event = rows(&s, "audit").pop().unwrap();
    assert_eq!(pending(&s), 0);
    assert_eq!(event.get("boot_id_known"), Some(&spud_proto::Value::Bool(false)));
    assert_eq!(event.get("boot_id").and_then(spud_proto::Value::as_str), Some("unresolved"));
    assert_eq!(event.get("native_origin_verified"), Some(&spud_proto::Value::Bool(false)));
    assert_eq!(event.get("assembly_complete"), Some(&spud_proto::Value::Bool(false)));
    assert_eq!(event.get("first_observed_ms").and_then(spud_proto::Value::as_i64), Some(3600000));
    drop(s);
    let s = Supervisor::open(config(dir.path(), vec![audit(&p, "a")]), 1000, Default::default()).unwrap();
    assert!(spud_agent::audit_groups::AuditGroups::load(s.db(), "a", "different").is_err());
    assert_eq!(
        s.db()
            .query_row("SELECT taint_epoch FROM endpoint_audit_state WHERE source='a'", [], |r| r.get::<_, i64>(0))
            .unwrap(),
        0
    );
}
#[test]
fn fix_review_retired_source_plus_rotation_share_sixteen_summary_turn_bound() {
    let input = private();
    let dir = private();
    let a = input.path().join("a");
    let b = input.path().join("b");
    let data = (1..=16).map(|n| format!("type=SYSCALL msg=audit(1.0:{n}): pid=1\n")).collect::<String>();
    file(&a, data.as_bytes());
    file(&b, data.as_bytes());
    let mut s =
        Supervisor::open(config(dir.path(), vec![audit(&a, "a"), audit(&b, "b")]), 0, Default::default()).unwrap();
    tick(&mut s, 0);
    tick(&mut s, 1000);
    assert_eq!(pending(&s), 32);
    drop(s);
    std::fs::rename(&b, input.path().join("old-b")).unwrap();
    file(&b, data.as_bytes());
    let mut s = Supervisor::open(config(dir.path(), vec![audit(&b, "b")]), 2000, Default::default()).unwrap();
    tick(&mut s, 2000);
    let events = rows(&s, "audit");
    eprintln!(
        "turn summaries={}, incomplete_counter={}, pending={}",
        events.len(),
        state::counter(s.db(), "audit_incomplete_groups").unwrap(),
        pending(&s)
    );
    assert!(events.len() <= 16, "retirement and rotation must share the claimed per-turn sixteen-summary ceiling");
}
#[test]
fn fix_review_health_rollback_restarts_retain_success_and_refuse_reverse_time() {
    let input = private();
    let dir = private();
    let p = input.path().join("tail");
    file(&p, b"");
    let make = || config(dir.path(), vec![source(&p, "a", Kind::Tail)]);
    let mut s = Supervisor::open(make(), 3600000, Default::default()).unwrap();
    tick(&mut s, 3600000);
    let n = state::sequence(s.db(), "runtime_health").unwrap();
    drop(s);
    for now in [0, 1000, 59000] {
        let mut s = Supervisor::open(make(), now, Default::default()).unwrap();
        tick(&mut s, now);
        assert_eq!(state::counter(s.db(), "supervisor_clock_rebases").unwrap(), 1);
        assert_eq!(
            s.db().query_row("SELECT heartbeat_ms FROM endpoint_meta", [], |r| r.get::<_, i64>(0)).unwrap(),
            3600000
        );
        assert_eq!(s.tick(now - 1, &Cancellation::default()).err().unwrap().code(), "clock_reversed");
    }
    let mut s = Supervisor::open(make(), 60000, Default::default()).unwrap();
    tick(&mut s, 60000);
    assert!(state::sequence(s.db(), "runtime_health").unwrap() > n);
    assert_eq!(s.db().query_row("SELECT heartbeat_ms FROM endpoint_meta", [], |r| r.get::<_, i64>(0)).unwrap(), 60000);
    assert_eq!(s.db().query_row("SELECT rich_ms FROM endpoint_meta", [], |r| r.get::<_, i64>(0)).unwrap(), 0);
}
#[test]
fn fix_review_full_spool_rollback_unavailable_refused_removed_preserves_original_time_and_sequence() {
    for mode in ["missing", "refused", "removed"] {
        let input = private();
        let dir = private();
        let p = input.path().join("audit");
        let other = input.path().join("other");
        file(&other, b"");
        file(&p, b"type=SYSCALL msg=audit(1.0:7): pid=1\n");
        let limits = spud_agent::spool::Limits { records: 2, ..Default::default() };
        let mut s =
            Supervisor::open_with_limits(config(dir.path(), vec![audit(&p, "a")]), 3600000, Default::default(), limits)
                .unwrap();
        tick(&mut s, 3600000);
        let seq = state::sequence(s.db(), "uplink").unwrap();
        drop(s);
        let old = input.path().join("old");
        std::fs::rename(&p, &old).unwrap();
        if mode == "refused" {
            std::os::unix::fs::symlink(&old, &p).unwrap();
        }
        let sources = if mode == "removed" { vec![source(&other, "other", Kind::Tail)] } else { vec![audit(&p, "a")] };
        let mut s = Supervisor::open_with_limits(config(dir.path(), sources), 0, Default::default(), limits).unwrap();
        tick(&mut s, 0);
        assert_eq!(pending(&s), 1);
        assert_eq!(state::sequence(s.db(), "uplink").unwrap(), seq);
        assert_eq!(state::counter(s.db(), "audit_incomplete_groups").unwrap(), 0);
        let db = state::open_state(dir.path(), 0).unwrap();
        let sink = spud_agent::spool::SpoolSink::new(
            &db,
            spud_wire::ids::DeviceId::parse(&"01".repeat(32)).unwrap(),
            1,
            spud_proto::Sha256Hex::parse(&"02".repeat(32)).unwrap(),
            limits,
        )
        .unwrap();
        let batch = sink.offer(Default::default()).unwrap().unwrap();
        sink.acknowledge(&spud_wire::msg::CommitAck {
            stream: batch.stream.clone(),
            epoch: batch.epoch,
            committed_through: batch.last_seq(),
            accepted: batch.events.len() as i64,
            duplicates: 0,
        })
        .unwrap();
        drop(db);
        tick(&mut s, 1000);
        assert_eq!(pending(&s), 0);
        let events = rows(&s, "audit");
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].get("first_observed_ms").and_then(spud_proto::Value::as_i64), Some(3600000));
        assert_eq!(events[0].get("assembly_complete"), Some(&spud_proto::Value::Bool(false)));
        assert_eq!(state::counter(s.db(), "audit_incomplete_groups").unwrap(), 1);
    }
}
#[test]
fn fix_review_finite_fairness_has_bounded_progress_amid_reordering_and_retirement() {
    let input = private();
    let dir = private();
    let paths = [input.path().join("a"), input.path().join("b"), input.path().join("c"), input.path().join("d")];
    for p in &paths {
        file(p, b"x\n");
    }
    let src = paths.iter().zip(["a", "b", "c", "d"]).map(|(p, id)| source(p, id, Kind::Tail)).collect::<Vec<_>>();
    for now in 0..12i64 {
        for p in &paths {
            append(p, b"x\n");
        }
        let indices = if now < 4 { vec![3, 2, 1, 0] } else { vec![2, 1, 3] };
        let mut s = Supervisor::open(
            config(dir.path(), indices.iter().map(|i| src[*i].clone()).collect()),
            now * 1000,
            Default::default(),
        )
        .unwrap();
        // Frozen wall-budget clock: the assertion is about order, not speed.
        s.set_work_clock(Box::new(|| 0));
        // Every configured source is served every turn, whatever the order.
        assert_eq!(s.tick(now * 1000, &Cancellation::default()).unwrap().attempted, indices.len());
        for i in &indices {
            let h = spud_agent::tail::health(s.db(), ["a", "b", "c", "d"][*i]).unwrap();
            assert_eq!(h.backlog_bytes, Some(0), "source {i} caught up in this turn");
        }
        if [3, 7, 11].contains(&now) {
            for id in ["b", "c", "d"] {
                let turn = s
                    .db()
                    .query_row("SELECT f.turn FROM endpoint_source_fair f WHERE f.source=?1", [id], |r| {
                        r.get::<_, i64>(0)
                    })
                    .unwrap();
                assert!(turn >= now - 2, "{id}:turn={turn},now={now}");
            }
        }
    }
}
#[test]
fn fix_review_legacy_quarantine_taints_already_pending_group_before_eoe() {
    let input = private();
    let dir = private();
    let p = input.path().join("audit");
    file(&p, b"BAD_PREFIX\ntype=SYSCALL msg=audit(1.0:42): pid=1\ntype=EOE msg=audit(1.0:42):\n");
    let make = || {
        let mut c = config(dir.path(), vec![audit(&p, "a")]);
        c.max_records = 1;
        c
    };
    let mut s = Supervisor::open(make(), 0, Default::default()).unwrap();
    tick(&mut s, 0);
    tick(&mut s, 2000);
    assert_eq!(pending(&s), 1);
    // Model the documented pre-EPR-01 persisted state: no auxiliary source taint
    // row and an untainted pending group created on the poll AFTER quarantine.
    s.db().execute("DELETE FROM endpoint_audit_state WHERE source='a'", []).unwrap();
    s.db().execute("UPDATE endpoint_audit SET tainted=0 WHERE source='a'", []).unwrap();
    drop(s);
    let mut s = Supervisor::open(make(), 3000, Default::default()).unwrap();
    assert_eq!(
        s.db()
            .query_row("SELECT taint_epoch FROM endpoint_audit_state WHERE source='a'", [], |r| r.get::<_, i64>(0))
            .unwrap(),
        0
    );
    tick(&mut s, 3000);
    let events = rows(&s, "audit");
    assert_eq!(events.len(), 1);
    eprintln!(
        "legacy_backfill_complete={:?}, quarantined={}, incomplete_counter={}",
        events[0].get("assembly_complete"),
        spud_agent::tail::health(s.db(), "a").unwrap().quarantined_records,
        state::counter(s.db(), "audit_incomplete_groups").unwrap()
    );
    assert_eq!(
        events[0].get("assembly_complete"),
        Some(&spud_proto::Value::Bool(false)),
        "retained malformed-prefix uncertainty must also taint preexisting legacy pending groups"
    );
}

#[test]
fn maintenance_rotation_and_orphan_completion_share_one_budget_and_deferred_lines_retry() {
    for retired in [0, 1, 7, 15, 16] {
        let input = private();
        let dir = private();
        let a = input.path().join("a");
        let b = input.path().join("b");
        let components = |n| (1..=n).map(|s| format!("type=SYSCALL msg=audit(1.0:{s}): pid=1\n")).collect::<String>();
        file(&a, components(retired).as_bytes());
        file(&b, components(16).as_bytes());
        let mut s =
            Supervisor::open(config(dir.path(), vec![audit(&a, "a"), audit(&b, "b")]), 0, Default::default()).unwrap();
        tick(&mut s, 0);
        tick(&mut s, 1000);
        assert_eq!(pending(&s), retired + 16);
        let old_cursor = spud_agent::tail::health(s.db(), "b").unwrap();
        drop(s);
        std::fs::rename(&b, input.path().join("retained-b")).unwrap();
        let eoe = (1..=16).map(|n| format!("type=EOE msg=audit(1.0:{n}):\n")).collect::<String>();
        file(&b, eoe.as_bytes());
        let mut s = Supervisor::open(config(dir.path(), vec![audit(&b, "b")]), 2000, Default::default()).unwrap();
        let mut prior = rows(&s, "audit").len();
        let mut losses = state::counter(s.db(), "audit_incomplete_groups").unwrap();
        for turn in 2..=9 {
            tick(&mut s, turn * 1000);
            let next = rows(&s, "audit").len();
            let next_losses = state::counter(s.db(), "audit_incomplete_groups").unwrap();
            assert!(next - prior <= 16, "retired={retired} turn={turn}");
            assert!(next_losses - losses <= 16);
            assert_eq!(spud_agent::tail::health(s.db(), "b").unwrap().quarantined_records, 0);
            if turn == 2 {
                assert!(pending(&s) > 0, "deferred groups must remain durable");
                if retired == 16 {
                    let deferred = spud_agent::tail::health(s.db(), "b").unwrap();
                    assert_eq!(
                        (deferred.device, deferred.inode, deferred.offset),
                        (old_cursor.device, old_cursor.inode, old_cursor.offset)
                    );
                }
            }
            prior = next;
            losses = next_losses;
        }
        assert_eq!(pending(&s), 0);
        assert_eq!(spud_agent::tail::health(s.db(), "b").unwrap().offset, eoe.len() as u64);
        assert_eq!(state::counter(s.db(), "audit_incomplete_groups").unwrap() as usize, rows(&s, "audit").len());
    }
}
