//! Shadow warm-up, first-seen seeding and durable state across runs. Synthetic example data only.
use spud_proto::types::Timestamp;
use spudd::{
    detect_state::SavePolicy,
    shadow::{self, ShadowOptions},
};
use std::{fs, os::unix::fs::PermissionsExt, path::{Path, PathBuf}};

static SITE: std::sync::LazyLock<spudd::site::SiteConfig> = std::sync::LazyLock::new(spudd::site::testing::site);
const T0: i64 = 1_800_000_000;

fn dir() -> tempfile::TempDir {
    tempfile::Builder::new().permissions(fs::Permissions::from_mode(0o700)).tempdir().unwrap()
}
fn now() -> Timestamp {
    Timestamp::from_secs(T0).unwrap()
}
fn alert(at: i64, user: &str, host: &str) -> String {
    serde_json::json!({"timestamp": at, "agent": {"id": "999", "name": host},
        "rule": {"id": "5402", "level": 3, "description": "sudo", "groups": []},
        "decoder": {"name": "sudo"}, "location": "/example/auth.log",
        "data": {"srcuser": user, "dstuser": "root"},
        "full_log": "example ; USER=root ; COMMAND=/usr/bin/true"})
    .to_string()
}
/// An input directory with one alert per `(time, user)` and a matching processing timeline.
fn input(root: &Path, name: &str, alerts: &[(i64, &str)]) -> PathBuf {
    let dir = root.join(name);
    fs::create_dir(&dir).unwrap();
    let lines: String = alerts.iter().map(|(t, u)| alert(*t, u, "client.example.test") + "\n").collect();
    fs::write(dir.join("alerts.json"), lines).unwrap();
    let timeline: String =
        alerts.iter().map(|(t, _)| serde_json::json!({"processing_seconds": t}).to_string() + "\n").collect();
    fs::write(dir.join("timeline.jsonl"), timeline).unwrap();
    dir
}
fn go(root: &Path, input: &Path, out: &str, options: &ShadowOptions) -> spudd::Result<shadow::Report> {
    shadow::run_with_options(
        input,
        &root.join(out),
        None,
        SITE.collector_id(),
        &SITE,
        now(),
        &spud_intel::NoIntel,
        options,
    )
}
fn rules(report: &shadow::Report) -> Vec<Vec<String>> {
    report.events.iter().map(|e| e.rule_ids.clone()).collect()
}

/// Ported from the parity cold-start verdicts: an earlier sample warms a later one.
#[test]
fn warmup_removes_false_first_time_alerts_and_is_excluded_from_comparison() {
    let d = dir();
    let earlier = input(d.path(), "earlier", &[(T0, "alice"), (T0 + 1, "bob")]);
    let later = input(d.path(), "later", &[(T0 + 100, "alice"), (T0 + 101, "carol")]);

    let cold = go(d.path(), &later, "cold", &ShadowOptions::default()).unwrap();
    assert_eq!(rules(&cold), vec![vec!["5403"], vec!["5403"]], "a fresh engine calls every user a first sudo");
    assert_eq!(cold.warmup_events, 0);

    let warm = go(
        d.path(),
        &later,
        "warm",
        &ShadowOptions { warmups: vec![earlier.clone()], ..Default::default() },
    )
    .unwrap();
    assert_eq!(rules(&warm), vec![vec!["5402"], vec!["5403"]], "alice is known; carol really is new");
    assert_eq!(warm.events.len(), 2, "warm-up events never appear in the report");
    assert_eq!(warm.warmup_inputs, 1);
    assert_eq!(warm.warmup_events, 2);
    assert_eq!(warm.warmup_rejected_lines, 0);
    // None of the warm-up alerts' digests are in the compared events.
    let warm_digests: std::collections::BTreeSet<_> = warm.events.iter().map(|e| &e.source_digest).collect();
    let earlier_only = go(d.path(), &earlier, "earlier-run", &ShadowOptions::default()).unwrap();
    assert!(earlier_only.events.iter().all(|e| !warm_digests.contains(&e.source_digest)));
    assert_eq!(warm.coverage_gaps, 0);
}

#[test]
fn warmup_order_is_replayed_and_a_regressing_clock_is_refused() {
    let d = dir();
    let a = input(d.path(), "a", &[(T0, "alice")]);
    let b = input(d.path(), "b", &[(T0 + 50, "bob")]);
    let main = input(d.path(), "main", &[(T0 + 100, "alice"), (T0 + 101, "bob")]);
    let ok = go(d.path(), &main, "ok", &ShadowOptions { warmups: vec![a.clone(), b.clone()], ..Default::default() }).unwrap();
    assert_eq!(rules(&ok), vec![vec!["5402"], vec!["5402"]]);
    // Out of order warm-ups, and warm-ups later than the input, break the monotonic processing clock.
    let wrong = go(d.path(), &main, "wrong", &ShadowOptions { warmups: vec![b.clone(), a.clone()], ..Default::default() });
    assert_eq!(wrong.err().unwrap().code(), "shadow_timeline_regression");
    let late = input(d.path(), "late", &[(T0 + 5_000, "dave")]);
    let wrong = go(d.path(), &main, "wrong2", &ShadowOptions { warmups: vec![late], ..Default::default() });
    assert_eq!(wrong.err().unwrap().code(), "shadow_timeline_regression");
}

#[test]
fn warmup_inputs_are_validated_like_the_main_input() {
    let d = dir();
    let main = input(d.path(), "main", &[(T0, "alice")]);
    let bad = d.path().join("bad");
    fs::create_dir(&bad).unwrap();
    fs::write(bad.join("alerts.json"), "not json\n{}\n").unwrap();
    let r = go(d.path(), &main, "bad-run", &ShadowOptions { warmups: vec![bad], ..Default::default() }).unwrap();
    assert_eq!(r.warmup_rejected_lines, 2);
    assert_eq!(r.warmup_events, 0);
    assert!(go(d.path(), &main, "rel", &ShadowOptions { warmups: vec!["relative".into()], ..Default::default() }).is_err());
    assert!(go(d.path(), &main, "missing", &ShadowOptions { warmups: vec![d.path().join("none")], ..Default::default() }).is_err());
    // The output may not live inside a warm-up input.
    let warm = input(d.path(), "warm", &[(T0, "alice")]);
    assert!(
        shadow::run_with_options(
            &main,
            &warm.join("nested"),
            None,
            SITE.collector_id(),
            &SITE,
            now(),
            &spud_intel::NoIntel,
            &ShadowOptions { warmups: vec![warm.clone()], ..Default::default() },
        )
        .is_err()
    );
}

#[test]
fn seeded_first_seen_tuples_prevent_false_first_time_alerts() {
    let d = dir();
    let main = input(d.path(), "main", &[(T0, "alice"), (T0 + 1, "bob")]);
    let seed = d.path().join("known.jsonl");
    fs::write(
        &seed,
        concat!(
            "{\"decoder\":\"sudo\",\"srcuser\":\"alice\",\"location\":\"/example/auth.log\"}\n",
            "{\"decoder\":\"sudo\",\"srcuser\":\"alice\",\"location\":\"/example/auth.log\"}\n",
            "{\"decoder\":\"sshd\",\"srcuser\":\"alice\"}\n",
            "[1,2]\n",
        ),
    )
    .unwrap();
    let r = go(d.path(), &main, "seeded", &ShadowOptions { seed_first_seen: Some(seed), ..Default::default() }).unwrap();
    assert_eq!(rules(&r), vec![vec!["5402"], vec!["5403"]]);
    let s = r.seeded_first_seen.unwrap();
    assert_eq!((s.added, s.already_known, s.ineligible, s.rejected, s.evicted), (1, 1, 1, 1, 0));
    assert_eq!(r.coverage_gaps, 0);
}

#[test]
fn state_file_carries_first_seen_between_runs_and_reports_corruption() {
    let d = dir();
    let state = d.path().join("detect-state.sqlite");
    let run1 = input(d.path(), "run1", &[(T0, "alice")]);
    let run2 = input(d.path(), "run2", &[(T0 + 100, "alice"), (T0 + 101, "bob")]);
    let options = ShadowOptions { state: Some(state.clone()), save_policy: SavePolicy::default(), ..Default::default() };

    let first = go(d.path(), &run1, "r1", &options).unwrap();
    assert_eq!(rules(&first), vec![vec!["5403"]]);
    let report = first.state.as_ref().unwrap();
    assert_eq!(report.cold_start_code, Some("state_absent"));
    assert_eq!((report.cold_starts_total, report.corrupt_cold_starts_total), (1, 0));
    assert!(report.saves >= 1);
    assert_eq!(report.unsaved_events, 0, "the run flushes before it ends");

    let second = go(d.path(), &run2, "r2", &options).unwrap();
    assert_eq!(rules(&second), vec![vec!["5402"], vec!["5403"]], "the second process remembers alice");
    let report = second.state.as_ref().unwrap();
    assert!(report.restored);
    assert_eq!(report.cold_start_code, None);
    assert_eq!(report.cold_starts_total, 1);

    // Damage the file: the next run says so, counts it, and falls back to a cold engine.
    fs::write(&state, vec![0xFFu8; 8192]).unwrap();
    let third = go(d.path(), &run2, "r3", &options).unwrap();
    assert_eq!(rules(&third), vec![vec!["5403"], vec!["5403"]]);
    let report = third.state.as_ref().unwrap();
    assert_eq!(report.cold_start_code, Some("state_corrupt"));
    assert!(report.quarantined && !report.restored);
    assert_eq!(report.corrupt_cold_starts_total, 1);
    assert!(third.coverage_gaps >= 1, "lost state is reported as a coverage gap");
    assert!(d.path().join("detect-state.sqlite.corrupt").exists());
}

#[test]
fn state_path_must_be_absolute_and_in_an_approved_replay_location() {
    let d = dir();
    let main = input(d.path(), "main", &[(T0, "alice")]);
    for path in [PathBuf::from("relative.sqlite"), PathBuf::from("/var/lib/spudguard/detect-state.sqlite")] {
        let r = go(d.path(), &main, "o", &ShadowOptions { state: Some(path), ..Default::default() });
        assert!(r.is_err());
    }
}

#[test]
fn warmup_state_and_seed_compose() {
    let d = dir();
    let state = d.path().join("s.sqlite");
    let warm = input(d.path(), "warm", &[(T0, "alice")]);
    let main = input(d.path(), "main", &[(T0 + 10, "alice"), (T0 + 11, "bob"), (T0 + 12, "erin")]);
    let seed = d.path().join("seed.jsonl");
    fs::write(&seed, "{\"decoder\":\"sudo\",\"srcuser\":\"bob\",\"location\":\"/example/auth.log\"}\n").unwrap();
    let options = ShadowOptions { warmups: vec![warm], state: Some(state), seed_first_seen: Some(seed), ..Default::default() };
    let r = go(d.path(), &main, "all", &options).unwrap();
    assert_eq!(rules(&r), vec![vec!["5402"], vec!["5402"], vec!["5403"]]);
    assert!(r.state.unwrap().saves >= 1);
}
