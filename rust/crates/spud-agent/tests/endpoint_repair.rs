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
fn uncertainty_survives_same_split_poll_reopen_and_rotation_without_reset() {
    for split in [false, true] {
        for reopen in [false, true] {
            let input = private();
            let dir = private();
            let p = input.path().join("audit");
            file(&p,b"type=SYSCALL msg=audit(1.0:42 BROKEN\ntype=EXECVE msg=audit(1.0:42): a0=REPAIR_SECRET\ntype=EOE msg=audit(1.0:42):\ntype=EXECVE msg=audit(1.0:43): a0=REPAIR_SECRET\ntype=EOE msg=audit(1.0:43):\n");
            let make = || {
                let mut c = config(dir.path(), vec![audit(&p, "a")]);
                if split {
                    c.max_records = 1;
                }
                c
            };
            let mut s = Supervisor::open(make(), 0, Default::default()).unwrap();
            for now in [0, 2000, 3000, 4000, 5000] {
                if reopen {
                    drop(s);
                    s = Supervisor::open(make(), now, Default::default()).unwrap();
                }
                tick(&mut s, now);
            }
            let before = state::counter(s.db(), "audit_incomplete_groups").unwrap();
            assert_eq!(before, 2);
            assert_eq!(spud_agent::tail::health(s.db(), "a").unwrap().quarantined_records, 1);
            for row in rows(&s, "audit") {
                assert_eq!(row.get("assembly_complete"), Some(&spud_proto::Value::Bool(false)));
                assert!(!format!("{row:?}").contains("REPAIR_SECRET"));
            }
            std::fs::rename(&p, input.path().join("kept-first-epoch")).unwrap();
            file(&p, b"type=EXECVE msg=audit(2.0:44): a0=REPAIR_SECRET\ntype=EOE msg=audit(2.0:44):\n");
            for now in [9000, 10000, 11000] {
                tick(&mut s, now);
            }
            assert!(state::counter(s.db(), "audit_incomplete_groups").unwrap() > before);
            for row in rows(&s, "audit") {
                assert_eq!(row.get("assembly_complete"), Some(&spud_proto::Value::Bool(false)));
            }
        }
    }
}

#[test]
fn missing_refused_and_removed_sources_retire_without_opening_their_paths() {
    for mode in ["missing", "refused", "removed"] {
        let input = private();
        let dir = private();
        let p = input.path().join("audit");
        let other = input.path().join("tail");
        file(&other, b"tail\n");
        file(&p, b"type=SYSCALL msg=audit(1.0:7): pid=12\n");
        let mut s = Supervisor::open(config(dir.path(), vec![audit(&p, "a")]), 0, Default::default()).unwrap();
        tick(&mut s, 0);
        assert_eq!(pending(&s), 1);
        let before = spud_agent::tail::health(s.db(), "a").unwrap().last_poll_ms;
        std::fs::rename(&p, input.path().join("retained-audit")).unwrap();
        if mode == "refused" {
            std::os::unix::fs::symlink(input.path().join("retained-audit"), &p).unwrap();
        }
        if mode == "removed" {
            drop(s);
            s = Supervisor::open(
                config(dir.path(), vec![source(&other, "other", Kind::Tail)]),
                1000,
                Default::default(),
            )
            .unwrap();
        }
        tick(&mut s, 3000);
        assert_eq!(pending(&s), 0);
        let audit = rows(&s, "audit");
        assert_eq!(audit.len(), 1);
        assert_eq!(audit[0].get("assembly_complete"), Some(&spud_proto::Value::Bool(false)));
        assert_eq!(audit[0].get("boot_id_known"), Some(&spud_proto::Value::Bool(true)));
        assert_eq!(audit[0].get("first_observed_ms").and_then(spud_proto::Value::as_i64), Some(0));
        if mode == "removed" {
            assert_eq!(
                s.db()
                    .query_row("SELECT status FROM endpoint_sources WHERE id='a'", [], |r| r.get::<_, String>(0))
                    .unwrap(),
                "retired"
            );
            assert_eq!(spud_agent::tail::health(s.db(), "a").unwrap().last_poll_ms, before);
            assert_eq!(audit[0].get("completion").and_then(spud_proto::Value::as_str), Some("source_retired"));
        }
    }
}

fn acknowledge_fixture_spool(s: &Supervisor, limits: spud_agent::spool::Limits) {
    let db = state::open_state(s.state_dir(), 3000).unwrap();
    let sink = spud_agent::spool::SpoolSink::new(
        &db,
        spud_wire::ids::DeviceId::parse(&"01".repeat(32)).unwrap(),
        1,
        spud_proto::Sha256Hex::parse(&"02".repeat(32)).unwrap(),
        limits,
    )
    .unwrap();
    if let Some(batch) = sink.offer(Default::default()).unwrap() {
        sink.acknowledge(&spud_wire::msg::CommitAck {
            stream: batch.stream.clone(),
            epoch: batch.epoch,
            committed_through: batch.last_seq(),
            accepted: batch.events.len() as i64,
            duplicates: 0,
        })
        .unwrap();
    }
}
#[test]
fn full_spool_and_checkpoint_refusal_keep_expiry_retryable_and_atomic() {
    for checkpoint_failure in [false, true] {
        let input = private();
        let dir = private();
        let p = input.path().join("audit");
        file(&p, b"type=SYSCALL msg=audit(1.0:7): pid=12\n");
        let limits = if checkpoint_failure {
            Default::default()
        } else {
            spud_agent::spool::Limits { records: 2, ..Default::default() }
        };
        let mut s =
            Supervisor::open_with_limits(config(dir.path(), vec![audit(&p, "a")]), 0, Default::default(), limits)
                .unwrap();
        tick(&mut s, 0);
        let before = spud_agent::tail::health(s.db(), "a").unwrap().offset;
        std::fs::rename(&p, input.path().join("retained-audit")).unwrap();
        if checkpoint_failure {
            s.db().execute_batch("CREATE TRIGGER refuse_audit_retirement BEFORE DELETE ON endpoint_audit BEGIN SELECT RAISE(ABORT,'fixture'); END;").unwrap();
        }
        tick(&mut s, 3000);
        assert_eq!(pending(&s), 1);
        assert!(rows(&s, "audit").is_empty());
        assert_eq!(state::counter(s.db(), "audit_incomplete_groups").unwrap(), 0);
        assert_eq!(spud_agent::tail::health(s.db(), "a").unwrap().offset, before);
        if checkpoint_failure {
            s.db().execute_batch("DROP TRIGGER refuse_audit_retirement").unwrap();
        } else {
            acknowledge_fixture_spool(&s, limits);
        }
        tick(&mut s, 4000);
        assert_eq!(pending(&s), 0);
        assert_eq!(rows(&s, "audit").len(), 1);
        assert_eq!(state::counter(s.db(), "audit_incomplete_groups").unwrap(), 1);
        tick(&mut s, 5000);
        assert_eq!(state::counter(s.db(), "audit_incomplete_groups").unwrap(), 1);
    }
}

#[test]
fn global_expiry_is_bounded_to_sixteen_groups_per_turn() {
    let input = private();
    let dir = private();
    let p = input.path().join("audit");
    let data = (1..=32).map(|n| format!("type=SYSCALL msg=audit(1.0:{n}): pid=12\n")).collect::<String>();
    file(&p, data.as_bytes());
    let mut s = Supervisor::open(config(dir.path(), vec![audit(&p, "a")]), 0, Default::default()).unwrap();
    tick(&mut s, 0);
    tick(&mut s, 1000);
    assert_eq!(pending(&s), 32);
    std::fs::rename(&p, input.path().join("retained-audit")).unwrap();
    tick(&mut s, 3000);
    assert_eq!(pending(&s), 16);
    assert_eq!(rows(&s, "audit").len(), 16);
    tick(&mut s, 4000);
    assert_eq!(pending(&s), 0);
    assert_eq!(rows(&s, "audit").len(), 32);
}

#[test]
fn durable_fairness_survives_reordering_removal_and_one_tick_runs() {
    let input = private();
    let dir = private();
    let paths = [input.path().join("a"), input.path().join("b"), input.path().join("c")];
    for p in &paths {
        file(p, b"x\n");
    }
    let sources = paths.iter().zip(["a", "b", "c"]).map(|(p, id)| source(p, id, Kind::Tail)).collect::<Vec<_>>();
    for n in 0..9 {
        for p in &paths {
            append(p, b"x\n");
        }
        let indices = match n % 3 {
            0 => vec![2, 0, 1],
            1 => vec![0, 2],
            _ => vec![1, 2, 0],
        };
        let c = config(dir.path(), indices.into_iter().map(|i| sources[i].clone()).collect());
        let mut s = Supervisor::open(c, n * 1000, Default::default()).unwrap();
        tick(&mut s, n * 1000);
    }
    let s = Supervisor::open(config(dir.path(), sources), 10000, Default::default()).unwrap();
    for id in ["a", "b", "c"] {
        assert!(spud_agent::tail::health(s.db(), id).unwrap().offset > 2, "{id}");
    }
}

#[test]
fn rollback_rebase_is_once_per_domain_and_preserves_evidence_and_health_sequences() {
    let input = private();
    let dir = private();
    let p = input.path().join("tail");
    file(&p, b"one\n");
    let make = || config(dir.path(), vec![source(&p, "a", Kind::Tail)]);
    let mut s = Supervisor::open(make(), 3_600_000, Default::default()).unwrap();
    tick(&mut s, 3_600_000);
    let original: Vec<Vec<u8>> = {
        let mut st = s.db().prepare("SELECT body FROM spool WHERE source='health' ORDER BY seq").unwrap();
        st.query_map([], |r| r.get(0)).unwrap().map(Result::unwrap).collect()
    };
    let sequence = state::sequence(s.db(), "runtime_health").unwrap();
    drop(s);
    for now in [0, 1000, 2000, 60000, 120000] {
        let mut s = Supervisor::open(make(), now, Default::default()).unwrap();
        tick(&mut s, now);
        assert_eq!(state::counter(s.db(), "supervisor_clock_rebases").unwrap(), 1);
    }
    let s = Supervisor::open(make(), 121000, Default::default()).unwrap();
    let retained: Vec<Vec<u8>> = {
        let mut st = s.db().prepare("SELECT body FROM spool WHERE source='health' ORDER BY seq LIMIT 2").unwrap();
        st.query_map([], |r| r.get(0)).unwrap().map(Result::unwrap).collect()
    };
    assert_eq!(original, retained);
    assert!(state::sequence(s.db(), "runtime_health").unwrap() > sequence);
    assert!(rows(&s, "health").len() > 2);
}

#[test]
fn legacy_removed_source_has_unknown_boot_and_backfills_quarantine_uncertainty() {
    let input = private();
    let dir = private();
    let p = input.path().join("audit");
    let other = input.path().join("other");
    file(&other, b"tail\n");
    file(&p, b"BAD_PREFIX\ntype=SYSCALL msg=audit(1.0:7): pid=12\n");
    let mut s = Supervisor::open(config(dir.path(), vec![audit(&p, "a")]), 0, Default::default()).unwrap();
    tick(&mut s, 0);
    assert_eq!(pending(&s), 1);
    // Disposable legacy fixture: original runtime had no source uncertainty/boot table.
    s.db().execute("DELETE FROM endpoint_audit_state WHERE source='a'", []).unwrap();
    drop(s);
    let mut s =
        Supervisor::open(config(dir.path(), vec![source(&other, "other", Kind::Tail)]), 1000, Default::default())
            .unwrap();
    tick(&mut s, 1000);
    assert_eq!(pending(&s), 0);
    let projected = rows(&s, "audit");
    assert_eq!(projected[0].get("boot_id_known"), Some(&spud_proto::Value::Bool(false)));
    assert_eq!(projected[0].get("native_origin_verified"), Some(&spud_proto::Value::Bool(false)));
    drop(s);
    append(&p, b"type=SYSCALL msg=audit(2.0:8): pid=12\ntype=EOE msg=audit(2.0:8):\n");
    let mut s = Supervisor::open(config(dir.path(), vec![audit(&p, "a")]), 3000, Default::default()).unwrap();
    tick(&mut s, 3000);
    for projected in rows(&s, "audit") {
        assert_eq!(projected.get("assembly_complete"), Some(&spud_proto::Value::Bool(false)));
    }
    assert_eq!(spud_agent::tail::health(s.db(), "a").unwrap().quarantined_records, 1);
}

#[test]
fn rollback_unavailable_or_removed_audit_retires_without_rebasing_evidence_time() {
    for removed in [false, true] {
        let input = private();
        let dir = private();
        let p = input.path().join("audit");
        let other = input.path().join("other");
        file(&other, b"other\n");
        file(&p, b"type=SYSCALL msg=audit(1.0:42): pid=12\n");
        let mut s = Supervisor::open(config(dir.path(), vec![audit(&p, "a")]), 3_600_000, Default::default()).unwrap();
        tick(&mut s, 3_600_000);
        assert_eq!(pending(&s), 1);
        drop(s);
        std::fs::rename(&p, input.path().join("retained-old-source")).unwrap();
        let sources = if removed { vec![source(&other, "other", Kind::Tail)] } else { vec![audit(&p, "a")] };
        let mut s = Supervisor::open(config(dir.path(), sources), 0, Default::default()).unwrap();
        tick(&mut s, 0);
        assert_eq!(pending(&s), 0);
        let out = rows(&s, "audit");
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].get("first_observed_ms").and_then(spud_proto::Value::as_i64), Some(3_600_000));
        assert_eq!(out[0].get("assembly_complete"), Some(&spud_proto::Value::Bool(false)));
        assert_eq!(
            out[0].get("completion").and_then(spud_proto::Value::as_str),
            Some(if removed { "source_retired" } else { "timeout_or_restart_clock" })
        );
        assert_eq!(state::counter(s.db(), "supervisor_clock_rebases").unwrap(), 1);
        assert!(state::latches(s.db()).unwrap().iter().any(|n| n == "scheduling_clock_uncertain"));
        tick(&mut s, 1000);
        assert_eq!(state::counter(s.db(), "audit_incomplete_groups").unwrap(), 1);
    }
}

#[test]
fn rollback_health_deadlines_do_not_rewrite_last_success_during_full_spool() {
    let input = private();
    let dir = private();
    let p = input.path().join("empty");
    file(&p, b"");
    let make = || config(dir.path(), vec![source(&p, "a", Kind::Tail)]);
    let limits = spud_agent::spool::Limits { records: 2, ..Default::default() };
    let mut s = Supervisor::open_with_limits(make(), 3_600_000, Default::default(), limits).unwrap();
    tick(&mut s, 3_600_000);
    drop(s);
    let mut s = Supervisor::open_with_limits(make(), 0, Default::default(), limits).unwrap();
    tick(&mut s, 0);
    let last: (i64, i64) = s
        .db()
        .query_row("SELECT heartbeat_ms,rich_ms FROM endpoint_meta WHERE id=1", [], |r| Ok((r.get(0)?, r.get(1)?)))
        .unwrap();
    assert_eq!(last, (3_600_000, 3_600_000));
    assert_eq!(rows(&s, "health").len(), 2);
    acknowledge_fixture_spool(&s, limits);
    tick(&mut s, 60000);
    let emitted: (i64, i64) = s
        .db()
        .query_row("SELECT heartbeat_ms,rich_ms FROM endpoint_meta WHERE id=1", [], |r| Ok((r.get(0)?, r.get(1)?)))
        .unwrap();
    assert_eq!(emitted, (60000, 60000));
    assert_eq!(state::counter(s.db(), "supervisor_clock_rebases").unwrap(), 1);
}
