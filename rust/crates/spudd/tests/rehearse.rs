#![forbid(unsafe_code)]
use spud_proto::types::Timestamp;
use spudd::{
    live::{DEFAULT_HEADROOM_EVENTS, Live, LiveOptions},
    live_backup::backup_live,
    rehearse::rehearse_upgrade,
};
use std::{
    collections::BTreeMap,
    fs,
    io::Write,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
};

static SITE: std::sync::LazyLock<spudd::site::SiteConfig> = std::sync::LazyLock::new(spudd::site::testing::site);
const T0: i64 = 1_800_000_400;

fn at(offset: i64) -> Timestamp {
    Timestamp::from_secs(T0 + offset).unwrap()
}
fn private_dir() -> tempfile::TempDir {
    tempfile::Builder::new().permissions(fs::Permissions::from_mode(0o700)).tempdir().unwrap()
}
fn alerts(from: u32, n: u32) -> Vec<String> {
    (from..from + n)
        .map(|i| {
            format!(
                r#"{{"timestamp": {}, "agent": {{"id": "999", "name": "lab-client-01"}}, "rule": {{"id": "900000", "level": 10, "description": "authentication_failures", "groups": []}}, "decoder": {{"name": "shadow-fixture"}}, "full_log": "Simulated authentication failure number {i}.", "location": "fixture"}}"#,
                1_800_001_000 + u64::from(i)
            )
        })
        .collect()
}
fn append(path: &Path, lines: &[String]) {
    let mut file = fs::OpenOptions::new().create(true).append(true).open(path).unwrap();
    for line in lines {
        file.write_all(line.as_bytes()).unwrap();
        file.write_all(b"\n").unwrap();
    }
    file.sync_all().unwrap();
}
fn setup() -> (tempfile::TempDir, PathBuf, PathBuf) {
    let dir = private_dir();
    let source = dir.path().join("alerts.json");
    let state = dir.path().join("shadow-manager-test");
    fs::create_dir(&state).unwrap();
    fs::set_permissions(&state, fs::Permissions::from_mode(0o700)).unwrap();
    append(&source, &alerts(0, 8));
    (dir, source, state)
}
fn open_live(source: &Path, state: &Path) -> Live<'static> {
    let options = LiveOptions {
        source: source.to_owned(),
        review: None,
        publication: Default::default(),
        state: state.to_owned(),
        start: spudd::follow::Start::Beginning,
        hot_seconds: 21_600,
        headroom_events: DEFAULT_HEADROOM_EVENTS,
        seal_batch_records: 3,
        pressure: None,
    };
    Live::open(options, &SITE, SITE.collector_id(), at(0)).unwrap()
}
fn tree_bytes(root: &Path) -> BTreeMap<String, Vec<u8>> {
    let mut out = BTreeMap::new();
    let mut stack = vec![root.to_path_buf()];
    while let Some(here) = stack.pop() {
        for entry in fs::read_dir(&here).unwrap() {
            let entry = entry.unwrap();
            let path = entry.path();
            if path.is_dir() {
                stack.push(path);
            } else {
                let key = path.strip_prefix(root).unwrap().to_string_lossy().into_owned();
                out.insert(key, fs::read(&path).unwrap());
            }
        }
    }
    out
}
/// Files a bounded backup read may touch in the live tree; everything else must stay byte-identical.
fn evidence_bytes(root: &Path) -> BTreeMap<String, Vec<u8>> {
    tree_bytes(root)
        .into_iter()
        .filter(|(name, _)| {
            name != "health.json" && !name.ends_with("-wal") && !name.ends_with("-shm") && !name.ends_with("-journal")
        })
        .collect()
}
fn scratch(dir: &Path) -> PathBuf {
    let scratch = dir.join("scratch");
    fs::create_dir(&scratch).unwrap();
    fs::set_permissions(&scratch, fs::Permissions::from_mode(0o700)).unwrap();
    scratch
}

#[test]
fn rehearsal_succeeds_and_leaves_live_state_and_scratch_unchanged() {
    let (dir, source, state) = setup();
    let mut live = open_live(&source, &state);
    for _ in 0..4 {
        live.poll(at(1)).unwrap();
    }
    live.upkeep(at(2)).unwrap();
    live.close(at(3)).unwrap();
    let before = evidence_bytes(&state);
    let scratch = scratch(dir.path());
    let site_path = dir.path().join("site.toml");
    fs::write(&site_path, spudd::site::testing::EXAMPLE_TOML).unwrap();
    fs::set_permissions(&site_path, fs::Permissions::from_mode(0o600)).unwrap();
    let report = rehearse_upgrade(&state, &SITE, &scratch, 3, T0);
    assert_eq!(report.status, "ok", "{report:?}");
    assert_eq!(report.cause, None);
    assert!(!serde_json::to_string(&report).unwrap().contains("\"cause\""));
    assert_eq!(evidence_bytes(&state), before);
    assert!(fs::read_dir(&scratch).unwrap().next().is_none());
    // The check prints the limit for one model call it read from the site file (30: absent).
    assert_eq!(report.review_call_seconds, Some(30));
    assert!(serde_json::to_string(&report).unwrap().contains("\"review_call_seconds\":30"));
    let raised = spudd::site::SiteConfig::from_toml_str(&format!(
        "{}\n[review]\ncall_seconds = 180\n",
        spudd::site::testing::EXAMPLE_TOML
    ))
    .unwrap();
    let report = rehearse_upgrade(&state, &raised, &scratch, 3, T0);
    assert_eq!((report.status, report.review_call_seconds), ("ok", Some(180)), "{report:?}");
    assert_eq!(spudd::rehearse::RehearseReport::refused("site_config_invalid", None).review_call_seconds, None);
}

#[test]
fn corrupted_queue_fails_with_reason_and_cleans_scratch() {
    let (dir, source, state) = setup();
    let live = open_live(&source, &state);
    live.close(at(1)).unwrap();
    let queue = state.join("shadow-queue.sqlite");
    let mut bytes = fs::read(&queue).unwrap();
    bytes[20] ^= 0xff;
    bytes[21] ^= 0xff;
    fs::write(&queue, &bytes).unwrap();
    let scratch = scratch(dir.path());
    let report = rehearse_upgrade(&state, &SITE, &scratch, 3, T0);
    assert_eq!(report.status, "failed");
    assert!(report.reason.is_some());
    assert!(fs::read_dir(&scratch).unwrap().next().is_none());
}

#[test]
fn nonempty_scratch_is_refused() {
    let (dir, source, state) = setup();
    let live = open_live(&source, &state);
    live.close(at(1)).unwrap();
    let scratch = scratch(dir.path());
    fs::write(scratch.join("marker"), b"x").unwrap();
    let report = rehearse_upgrade(&state, &SITE, &scratch, 3, T0);
    assert_eq!(report.status, "failed");
    assert_eq!(report.reason, Some("rehearse_scratch_not_empty"));
    // A refused directory may be a path given by mistake: nothing in it is touched.
    assert_eq!(fs::read(scratch.join("marker")).unwrap(), b"x");
}

#[test]
fn a_refused_scratch_directory_is_left_exactly_as_it_was() {
    let (dir, source, state) = setup();
    let mut live = open_live(&source, &state);
    live.poll(at(1)).unwrap();
    live.close(at(2)).unwrap();
    // The worst mistake: the live state's own parent, or the state itself, given as scratch.
    let before = tree_bytes(dir.path());
    for wrong in [state.clone(), dir.path().to_path_buf()] {
        let report = rehearse_upgrade(&state, &SITE, &wrong, 3, T0);
        assert_eq!(report.status, "failed", "{report:?}");
        assert_eq!(tree_bytes(dir.path()), before);
    }
    // An out-of-range request is refused before the scratch directory is looked at.
    let report = rehearse_upgrade(&state, &SITE, dir.path(), 0, T0);
    assert_eq!(report.reason, Some("rehearse_polls"));
    assert_eq!(tree_bytes(dir.path()), before);
}

#[test]
fn rehearsal_succeeds_when_upkeep_moves_finished_cases_to_the_archive() {
    let (dir, source, state) = setup();
    let mut live = open_live(&source, &state);
    for _ in 0..4 {
        live.poll(at(1)).unwrap();
    }
    live.upkeep(at(2)).unwrap();
    live.close(at(3)).unwrap();
    // Seven hours later every finished case is past the six-hour hold, so the rehearsal's own
    // upkeep archives them. The counts per store change; the total must not.
    let scratch = scratch(dir.path());
    let report = rehearse_upgrade(&state, &SITE, &scratch, 3, T0 + 7 * 3600);
    assert_eq!(report.status, "ok", "{report:?}");
    assert!(report.counts.archived_waiting + report.counts.sealed_cases > 0, "{report:?}");
    assert!(fs::read_dir(&scratch).unwrap().next().is_none());
}

#[test]
fn manager_keeps_admitting_while_rehearsal_runs() {
    let (dir, source, state) = setup();
    let mut live = open_live(&source, &state);
    live.poll(at(1)).unwrap();
    let scratch = scratch(dir.path());
    let site_path = dir.path().join("site.toml");
    fs::write(&site_path, spudd::site::testing::EXAMPLE_TOML).unwrap();
    fs::set_permissions(&site_path, fs::Permissions::from_mode(0o600)).unwrap();
    let rehearsal = std::thread::scope(|scope| {
        let state = state.clone();
        let scratch = scratch.clone();
        let handle = scope.spawn(move || rehearse_upgrade(&state, &SITE, &scratch, 3, T0 + 10));
        for i in 0..12 {
            append(&source, &alerts(50 + i, 1));
            assert_eq!(live.poll(at(5 + i64::from(i))).unwrap().admitted, 1);
        }
        handle.join().unwrap()
    });
    assert_eq!(rehearsal.status, "ok");
    live.close(at(20)).unwrap();
    let _ =
        backup_live(&state, &dir.path().join("sanity-backup"), &spudd::live_backup::BackupOptions::new(T0)).unwrap();
}
