//! Starting sources: `--check` refuses exactly what start reports as failing
//! (one shared function, `collectors::prepare`), and a source that cannot start
//! is reported as failing while every other source runs. All inputs are
//! temporary files; nothing outside the test's own directories is touched
//! except a read of `/etc/passwd` for the account case.
#![forbid(unsafe_code)]
use spud_agent::{
    collectors::{self, Built, Prepared, SourceFailure},
    fim_watch::{ExtraKind, ExtraRoot, FimPack, PackConfig, RootKind, RootSpec},
    supervisor::{Cancellation, Config, Kind, SourceConfig, Supervisor},
};
use std::{
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
};

fn private() -> tempfile::TempDir {
    tempfile::Builder::new().permissions(std::fs::Permissions::from_mode(0o700)).tempdir().unwrap()
}
fn log_file(dir: &Path, name: &str) -> PathBuf {
    let p = dir.join(name);
    std::fs::write(&p, b"").unwrap();
    std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o600)).unwrap();
    p
}
fn source(id: &str, kind: Kind, path: Option<&Path>) -> SourceConfig {
    SourceConfig {
        argv_mode: Default::default(),
        id: id.into(),
        kind,
        path: path.map(Into::into),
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
fn extra(path: &str) -> ExtraRoot {
    ExtraRoot { path: path.into(), group: "custom".into(), kind: ExtraKind::Tree, max_depth: Some(1), hash: true }
}
fn status(s: &Supervisor, id: &str) -> String {
    s.db().query_row("SELECT status FROM endpoint_sources WHERE id=?1", [id], |r| r.get(0)).unwrap()
}
fn spooled(s: &Supervisor, source: &str) -> i64 {
    s.db().query_row("SELECT count(*) FROM spool WHERE source=?1", [source], |r| r.get(0)).unwrap()
}
fn counter(s: &Supervisor, name: &str) -> u64 {
    spud_agent::state::counter(s.db(), name).unwrap()
}

// ------------------------------------------------- part 2: check refuses what start refuses

/// One refusal case: `bad` is the source under test, built inside a fresh state and input
/// directory. Asserts that `--check` refuses it with `code`, and that start runs the
/// healthy companion source and reports `bad` failing with the same code.
fn refused_alike(code: &str, bad: impl FnOnce(&Path, &Path) -> SourceConfig) {
    let state = private();
    let input = private();
    let good = log_file(input.path(), "good.log");
    let bad = bad(state.path(), input.path());
    let id = bad.id.clone();
    let c = config(state.path(), vec![source("good", Kind::Tail, Some(&good)), bad]);
    let checked = collectors::check(&c).expect_err("check must refuse");
    assert_eq!(checked.code(), code, "check");
    let prepared = collectors::prepare(&c);
    let mut s = Supervisor::open_prepared(c, 1000, prepared).expect("start runs the healthy source");
    assert_eq!(s.failed_sources().get(&id).map(|f| f.code), Some(code), "start");
    assert!(s.failed_sources().get("good").is_none());
    s.tick(1000, &Cancellation::default()).unwrap();
    assert_eq!(status(&s, &id), code);
    assert_eq!(status(&s, "good"), "ok");
}

macro_rules! refusal {
    ($name:ident, $code:literal, |$state:ident, $input:ident| $body:expr) => {
        #[test]
        fn $name() {
            refused_alike($code, |$state: &Path, $input: &Path| $body);
        }
    };
}

refusal!(interval_out_of_range, "source_interval_ms", |_s, i| SourceConfig {
    interval_ms: 999,
    ..source("bad", Kind::Tail, Some(&log_file(i, "b")))
});
refusal!(argument_policy_on_a_tail, "source_argv_mode", |_s, i| SourceConfig {
    argv_mode: spud_agent::audit_exec::ArgvMode::Pattern,
    ..source("bad", Kind::Tail, Some(&log_file(i, "b")))
});
refusal!(content_hashing_outside_fim, "source_hash_content", |_s, i| SourceConfig {
    hash_content: true,
    ..source("bad", Kind::Tail, Some(&log_file(i, "b")))
});
refusal!(line_text_outside_tail, "source_line_text", |_s, i| SourceConfig {
    line_text: true,
    boot_id: "boot".into(),
    ..source("bad", Kind::AuditExec, Some(&log_file(i, "b")))
});
refusal!(detect_on_a_tail, "source_detect", |_s, i| SourceConfig {
    detect: true,
    ..source("bad", Kind::Tail, Some(&log_file(i, "b")))
});
refusal!(extra_roots_outside_fim_extended, "source_extra_roots", |_s, i| SourceConfig {
    extra_roots: vec![extra("/srv/example/app")],
    ..source("bad", Kind::Tail, Some(&log_file(i, "b")))
});
// The case that used to pass the check and then stop the agent at start.
refusal!(extra_root_already_in_the_fixed_table, "fim_extra_root", |_s, _i| SourceConfig {
    expected_uid: 0,
    extra_roots: vec![extra("/etc/ssh")],
    ..source("bad", Kind::FimExtended, None)
});
refusal!(extra_root_repeated, "fim_extra_root", |_s, _i| SourceConfig {
    expected_uid: 0,
    extra_roots: vec![extra("/srv/example/a"), extra("/srv/example/a")],
    ..source("bad", Kind::FimExtended, None)
});
refusal!(extra_root_in_a_pseudo_file_system, "fim_extra_root", |_s, _i| SourceConfig {
    expected_uid: 0,
    extra_roots: vec![extra("/proc/sys")],
    ..source("bad", Kind::FimExtended, None)
});
refusal!(extra_root_over_the_state_directory, "fim_extra_root", |s, _i| SourceConfig {
    expected_uid: 0,
    extra_roots: vec![extra(s.to_str().unwrap())],
    ..source("bad", Kind::FimExtended, None)
});
refusal!(unknown_message_text_profile, "source_message_text", |_s, _i| SourceConfig {
    message_text: vec!["no-such-profile".into()],
    ..source("bad", Kind::NativeJournal, None)
});
refusal!(path_on_a_native_journal, "source_path", |_s, i| source(
    "bad",
    Kind::NativeJournal,
    Some(&log_file(i, "b"))
));
refusal!(file_source_without_a_path, "source_path_required", |_s, _i| source("bad", Kind::Tail, None));
refusal!(relative_path, "invalid_source_path", |_s, _i| source("bad", Kind::Tail, Some(Path::new("var/log/x"))));
refusal!(path_inside_the_state_directory, "source_state_overlap", |s, _i| source(
    "bad",
    Kind::Tail,
    Some(&s.join("x.log"))
));
refusal!(inventory_interval_too_short, "inventory_config", |_s, i| source(
    "bad",
    Kind::InventoryDeb,
    Some(&log_file(i, "b"))
));
refusal!(fim_without_a_root, "fim_root_required", |_s, i| SourceConfig {
    interval_ms: 60_000,
    ..source("bad", Kind::Fim, Some(&log_file(i, "b")))
});
refusal!(fim_file_outside_its_root, "fim_root_bounds", |_s, i| SourceConfig {
    interval_ms: 60_000,
    root: Some("/srv/example".into()),
    root_id: "r".into(),
    ..source("bad", Kind::Fim, Some(&log_file(i, "b")))
});
refusal!(boot_id_on_a_tail, "source_boot_id", |_s, i| SourceConfig {
    boot_id: "boot".into(),
    ..source("bad", Kind::Tail, Some(&log_file(i, "b")))
});
refusal!(root_on_an_audit_source, "source_root", |_s, i| SourceConfig {
    boot_id: "boot".into(),
    root: Some("/srv".into()),
    ..source("bad", Kind::AuditExec, Some(&log_file(i, "b")))
});

// A fixed label that is not a usable label (here too long) names the member at fault.
refusal!(audit_source_with_an_unusable_boot_id, "source_boot_id", |_s, i| SourceConfig {
    boot_id: "b".repeat(65),
    ..source("bad", Kind::AuditExec, Some(&log_file(i, "b")))
});

#[test]
fn audit_source_without_a_boot_id_takes_the_kernels() {
    // No `boot_id`, or "auto": the kernel's boot id, read when the source starts.
    let state = private();
    let input = private();
    let p = log_file(input.path(), "b");
    let c = config(state.path(), vec![]);
    for boot in ["", "auto"] {
        for kind in [Kind::AuditExec, Kind::Audit] {
            let s = SourceConfig { boot_id: boot.into(), ..source("a", kind.clone(), Some(&p)) };
            assert!(s.boot_auto());
            c.validate_source(&s).unwrap();
        }
    }
    let fixed = SourceConfig { boot_id: "boot0".into(), ..source("a", Kind::AuditExec, Some(&p)) };
    assert!(!fixed.boot_auto());
}

#[test]
fn approved_account_that_does_not_exist() {
    // Built, not just checked: the account is looked up in /etc/passwd. This failure
    // can go away (the account may be created), so start keeps retrying it.
    let state = private();
    let bad = SourceConfig { expected_uid: 3_999_999_999, ..source("bad", Kind::FimExtended, None) };
    let c = config(state.path(), vec![bad.clone()]);
    let f = collectors::build_one(&c, &bad).err().expect("refused");
    assert!(f.retry, "{f:?}");
    refused_alike(f.code, |_s, _i| bad);
}

#[test]
fn agent_wide_problems_still_stop_both() {
    let state = private();
    let input = private();
    let good = source("good", Kind::Tail, Some(&log_file(input.path(), "good.log")));
    let cases: Vec<(&str, Config)> = vec![
        ("device", Config { device: "zz".into(), ..config(state.path(), vec![good.clone()]) }),
        ("epoch", Config { epoch: 0, ..config(state.path(), vec![good.clone()]) }),
        ("no sources", config(state.path(), vec![])),
        ("same id twice", config(state.path(), vec![good.clone(), good.clone()])),
        ("state directory", config(Path::new("relative/state"), vec![good.clone()])),
        ("turn budget", Config { tick_ms: 999, ..config(state.path(), vec![good.clone()]) }),
    ];
    for (why, c) in cases {
        let checked = collectors::check(&c).expect_err(why).code();
        let prepared = collectors::prepare(&c);
        let started = Supervisor::open_prepared(c, 1000, prepared).err().expect(why).code();
        assert_eq!(checked, started, "{why}");
    }
}

#[test]
fn a_good_configuration_passes_both() {
    let state = private();
    let input = private();
    let c = config(
        state.path(),
        vec![
            source("good", Kind::Tail, Some(&log_file(input.path(), "good.log"))),
            SourceConfig {
                expected_uid: 0,
                extra_roots: vec![extra("/srv/example/app")],
                ..source("fim", Kind::FimExtended, None)
            },
        ],
    );
    collectors::check(&c).unwrap();
    let s = collectors::open_supervisor(c, 1000).unwrap();
    assert!(s.failed_sources().is_empty());
}

// ------------------------------------------------- part 3: one bad source does not stop the others

#[test]
fn one_bad_source_is_reported_and_the_others_run() {
    let state = private();
    let input = private();
    let good = log_file(input.path(), "good.log");
    let make = || {
        config(
            state.path(),
            vec![
                source("good", Kind::Tail, Some(&good)),
                SourceConfig {
                    expected_uid: 0,
                    extra_roots: vec![extra("/etc/ssh")],
                    ..source("fim", Kind::FimExtended, None)
                },
            ],
        )
    };
    let mut s = collectors::open_supervisor(make(), 1000).unwrap();
    assert_eq!(status(&s, "fim"), "fim_extra_root", "failing from the start");
    assert_eq!(counter(&s, "source_start_failures"), 1);
    s.tick(1000, &Cancellation::default()).unwrap();
    std::fs::write(&good, b"one\ntwo\n").unwrap();
    s.tick(3000, &Cancellation::default()).unwrap();
    assert_eq!(status(&s, "good"), "ok");
    assert_eq!(spooled(&s, "tail"), 2, "the healthy source collects");
    assert_eq!(status(&s, "fim"), "fim_extra_root");
    // The rich health record carries the failing source with its code and kind.
    let rich: Vec<u8> = s
        .db()
        .query_row("SELECT body FROM spool WHERE source='health' ORDER BY rowid DESC LIMIT 1", [], |r| r.get(0))
        .unwrap();
    let text = String::from_utf8_lossy(&rich);
    assert!(text.contains(r#"["fim","fim_extra_root""#), "{text}");
    drop(s);
    // A restart with the same fault does not count (or log) it again.
    let s = collectors::open_supervisor(make(), 10_000).unwrap();
    assert_eq!(counter(&s, "source_start_failures"), 1);
}

#[test]
fn no_source_that_can_start_refuses_to_start() {
    let state = private();
    let c = config(
        state.path(),
        vec![SourceConfig {
            expected_uid: 0,
            extra_roots: vec![extra("/etc/ssh")],
            ..source("fim", Kind::FimExtended, None)
        }],
    );
    assert_eq!(collectors::open_supervisor(c, 1000).err().map(|e| e.code()), Some("no_source_started"));
}

#[test]
fn a_failure_that_can_go_away_is_retried_with_backoff_until_it_starts() {
    let state = private();
    let tree = private();
    std::fs::write(tree.path().join("f"), b"x").unwrap();
    let input = private();
    let good = log_file(input.path(), "good.log");
    let c = config(
        state.path(),
        vec![
            source("good", Kind::Tail, Some(&good)),
            SourceConfig { expected_uid: 0, ..source("fim", Kind::FimExtended, None) },
        ],
    );
    let mut prepared = Prepared::default();
    prepared.failures.insert("fim".into(), SourceFailure { code: "fim_identity_unknown", retry: true });
    let attempts = Arc::new(AtomicUsize::new(0));
    let seen = attempts.clone();
    let root = tree.path().to_path_buf();
    let mut s = Supervisor::open_prepared(c, 0, prepared).unwrap().with_rebuild(Box::new(move |_c, _s| {
        if seen.fetch_add(1, Ordering::SeqCst) < 2 {
            return Err(SourceFailure { code: "fim_identity_unknown", retry: true });
        }
        let spec = RootSpec {
            id: "t".into(),
            group: "test",
            path: root.clone(),
            kind: RootKind::Dir { max_depth: 1 },
            hash: true,
            account: false,
        };
        Ok(Built::Pack(Box::new(FimPack::new(PackConfig::new(&"02".repeat(32)), vec![spec]).unwrap())))
    }));
    let mut tried_at = Vec::new();
    for now in (0..20_000).step_by(1000) {
        let before = attempts.load(Ordering::SeqCst);
        s.tick(now, &Cancellation::default()).unwrap();
        if attempts.load(Ordering::SeqCst) != before {
            tried_at.push(now);
        }
    }
    // First try at once, then after the doubled delays (2 s, then 4 s); the third starts it.
    assert_eq!(tried_at, vec![0, 2000, 6000]);
    assert!(s.failed_sources().is_empty());
    assert_eq!(status(&s, "fim"), "ok");
    assert!(spooled(&s, "fim") >= 2, "the started pack baselines its root");
}

#[test]
fn a_configuration_error_is_not_rebuilt() {
    let state = private();
    let input = private();
    let good = log_file(input.path(), "good.log");
    let c = config(
        state.path(),
        vec![
            source("good", Kind::Tail, Some(&good)),
            SourceConfig {
                expected_uid: 0,
                extra_roots: vec![extra("/etc/ssh")],
                ..source("fim", Kind::FimExtended, None)
            },
        ],
    );
    let calls = Arc::new(AtomicUsize::new(0));
    let seen = calls.clone();
    let prepared = collectors::prepare(&c);
    let mut s = Supervisor::open_prepared(c, 0, prepared).unwrap().with_rebuild(Box::new(move |c, s| {
        seen.fetch_add(1, Ordering::SeqCst);
        collectors::build_one(c, s)
    }));
    for now in (0..130_000).step_by(1000) {
        s.tick(now, &Cancellation::default()).unwrap();
    }
    assert_eq!(calls.load(Ordering::SeqCst), 0);
    assert_eq!(status(&s, "fim"), "fim_extra_root");
}

#[test]
fn an_id_reused_for_another_file_fails_alone_and_keeps_its_binding() {
    let state = private();
    let input = private();
    let a = log_file(input.path(), "a.log");
    let b = log_file(input.path(), "b.log");
    let other = log_file(input.path(), "other.log");
    let s = collectors::open_supervisor(config(state.path(), vec![source("t", Kind::Tail, Some(&a))]), 1000).unwrap();
    let binding = |s: &Supervisor| -> String {
        s.db().query_row("SELECT binding FROM endpoint_sources WHERE id='t'", [], |r| r.get(0)).unwrap()
    };
    let before = binding(&s);
    drop(s);
    let c = config(state.path(), vec![source("t", Kind::Tail, Some(&b)), source("other", Kind::Tail, Some(&other))]);
    let mut s = collectors::open_supervisor(c, 2000).unwrap();
    assert_eq!(s.failed_sources().get("t").map(|f| (f.code, f.retry)), Some(("source_identity_conflict", false)));
    s.tick(2000, &Cancellation::default()).unwrap();
    assert_eq!(status(&s, "t"), "source_identity_conflict");
    assert_eq!(status(&s, "other"), "ok");
    assert_eq!(binding(&s), before);
    // Alone, it is the only source and nothing can start.
    drop(s);
    let alone = config(state.path(), vec![source("t", Kind::Tail, Some(&b))]);
    assert_eq!(collectors::open_supervisor(alone, 3000).err().map(|e| e.code()), Some("no_source_started"));
}

#[test]
fn a_refused_source_runs_once_its_configuration_is_corrected() {
    let state = private();
    let input = private();
    let good = log_file(input.path(), "good.log");
    let fixed = log_file(input.path(), "fixed.log");
    let wrong = SourceConfig { detect: true, ..source("t", Kind::Tail, Some(&fixed)) };
    let s =
        collectors::open_supervisor(config(state.path(), vec![source("good", Kind::Tail, Some(&good)), wrong]), 1000)
            .unwrap();
    assert_eq!(status(&s, "t"), "source_detect");
    drop(s);
    let mut s = collectors::open_supervisor(
        config(state.path(), vec![source("good", Kind::Tail, Some(&good)), source("t", Kind::Tail, Some(&fixed))]),
        2000,
    )
    .unwrap();
    assert!(s.failed_sources().is_empty(), "the placeholder binding gives way to the corrected one");
    s.tick(2000, &Cancellation::default()).unwrap();
    assert_eq!(status(&s, "t"), "ok");
}

/// `--check --state` sees what only the saved state shows: a source id reused for another
/// file and a registry that would be full. It reads the state of a running agent without
/// changing it (same bytes on disk, same data version for the agent's own connection).
#[test]
fn check_with_state_sees_an_id_reused_and_a_full_registry_without_writing() {
    let state = private();
    let input = private();
    let a = log_file(input.path(), "a.log");
    let b = log_file(input.path(), "b.log");
    // No state yet: nothing to compare, passes.
    let first = config(state.path(), vec![source("t", Kind::Tail, Some(&a))]);
    let found = collectors::check_state(&first).unwrap();
    assert_eq!((found.found, found.new, found.registered), (false, 1, 0));
    assert!(!state.path().join(spud_agent::state::STATE_DB_NAME).exists(), "the check creates nothing");
    // The agent runs.
    let mut s = collectors::open_supervisor(first, 1000).unwrap();
    s.tick(1000, &Cancellation::default()).unwrap();
    let version = |s: &Supervisor| -> i64 { s.db().query_row("PRAGMA data_version", [], |r| r.get(0)).unwrap() };
    let files = || -> Vec<(String, Vec<u8>)> {
        let mut v: Vec<_> = std::fs::read_dir(state.path())
            .unwrap()
            .map(|e| e.unwrap())
            // The shared-memory index is not data: a reader may note its read position there.
            .filter(|e| e.file_type().unwrap().is_file() && !e.file_name().to_string_lossy().ends_with("-shm"))
            .map(|e| (e.file_name().to_string_lossy().into_owned(), std::fs::read(e.path()).unwrap()))
            .collect();
        v.sort();
        v
    };
    let (v0, f0) = (version(&s), files());
    // The same configuration passes.
    let same = config(state.path(), vec![source("t", Kind::Tail, Some(&a))]);
    let found = collectors::check_state(&same).unwrap();
    assert_eq!((found.found, found.registered, found.new), (true, 1, 0));
    // The id reused for another file: refused, as start would report it.
    let reused = config(state.path(), vec![source("t", Kind::Tail, Some(&b))]);
    assert_eq!(collectors::check_state(&reused).unwrap_err().code(), "source_identity_conflict");
    assert_eq!(collectors::inspect_state(&reused).unwrap().conflicts, vec!["t".to_owned()]);
    // Plain --check cannot see it.
    collectors::check(&reused).unwrap();
    // Sixteen new ids beside the one registered: start would refuse to run at all.
    let many: Vec<SourceConfig> = (0..16)
        .map(|i| {
            let p = log_file(input.path(), &format!("m{i}.log"));
            source(&format!("m{i}"), Kind::Tail, Some(&p))
        })
        .collect();
    let full = config(state.path(), many);
    assert_eq!(collectors::check_state(&full).unwrap_err().code(), "source_registry_full");
    let found = collectors::inspect_state(&full).unwrap();
    assert_eq!((found.registered, found.new, found.registry_full), (1, 16, true));
    // Nothing was written: the running agent's connection sees no change, the files are as they were.
    assert_eq!(version(&s), v0);
    assert_eq!(files(), f0);
    s.tick(2000, &Cancellation::default()).unwrap();
}

#[test]
fn the_native_journal_reader_is_a_journal_source_option_and_off_by_default() {
    use spud_agent::supervisor::JournalReader;
    let state = private();
    let input = private();
    let p = log_file(input.path(), "t");
    let c = config(state.path(), vec![]);
    // The default is the journalctl helper.
    assert_eq!(source("j", Kind::NativeJournal, None).journal_reader, JournalReader::Journalctl);
    let parsed: SourceConfig = toml::from_str("id='j'\nkind='native_journal'\n").unwrap();
    assert_eq!(parsed.journal_reader, JournalReader::Journalctl);
    let native: SourceConfig = toml::from_str("id='j'\nkind='native_journal'\njournal_reader='native'\n").unwrap();
    assert_eq!(native.journal_reader, JournalReader::Native);
    assert!(toml::from_str::<SourceConfig>("id='j'\nkind='native_journal'\njournal_reader='other'\n").is_err());
    // Built without looking for journalctl (it is needed only if the reader falls back).
    c.validate_source(&native).unwrap();
    assert!(matches!(collectors::build_one(&c, &native), Ok(collectors::Built::Reader(_))));
    // Any other kind refuses the option.
    let tail = SourceConfig { journal_reader: JournalReader::Native, ..source("t", Kind::Tail, Some(&p)) };
    assert_eq!(c.validate_source(&tail).unwrap_err().code(), "source_journal_reader");
}
