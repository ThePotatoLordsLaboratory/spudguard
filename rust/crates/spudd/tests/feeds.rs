//! Synthetic projected-event file integration; no receiver or host access.
use spud_proto::types::Timestamp;
use spudd::{
    follow::Start,
    live::{Live, LiveOptions},
    site::SiteConfig,
};
use std::{fs, io::Write, os::unix::fs::PermissionsExt, path::Path};

const UNIFI: &str = include_str!("fixtures/feeds/unifi-cef-v1-ok.json");
const NAS: &str = include_str!("fixtures/feeds/truenas-audit-v1-ok.json");
const RETENTION: &str = include_str!("fixtures/feeds/unifi-cef-v1-retention.json");
fn at(n: i64) -> Timestamp {
    Timestamp::from_secs(1_800_000_300 + n).unwrap()
}
fn append(path: &Path, text: &str) {
    let mut f = fs::OpenOptions::new().create(true).append(true).open(path).unwrap();
    writeln!(f, "{}", text.trim_end()).unwrap();
    f.sync_all().unwrap();
}
fn unique(n: u64) -> String {
    let mut v = spud_proto::strict::parse(UNIFI.as_bytes(), &spud_proto::strict::Limits::EVENT).unwrap();
    let m = v.as_object_mut().unwrap();
    m.get_mut("source_occurrence").unwrap().as_object_mut().unwrap().insert("sequence".into(), n.into());
    m.remove("event_id");
    let id = spud_proto::digest::event_id_for(m);
    m.insert("event_id".into(), id.as_str().into());
    String::from_utf8(spud_proto::canonical::to_vec(&v)).unwrap()
}
struct Setup {
    dir: tempfile::TempDir,
    site: SiteConfig,
}
impl Setup {
    fn new() -> Self {
        let dir = tempfile::Builder::new().permissions(fs::Permissions::from_mode(0o700)).tempdir().unwrap();
        fs::create_dir(dir.path().join("shadow-manager-test")).unwrap();
        fs::set_permissions(dir.path().join("shadow-manager-test"), fs::Permissions::from_mode(0o700)).unwrap();
        fs::write(dir.path().join("alerts"), "").unwrap();
        let text = format!(
            "schema=1\n[feeds.unifi]\npath={:?}\n[feeds.truenas]\npath={:?}\nendpoints=['nas-a.example.test']",
            dir.path().join("unifi"),
            dir.path().join("nas")
        );
        Self { dir, site: SiteConfig::from_toml_str(&text).unwrap() }
    }
    fn open(&self, n: i64) -> Live<'_> {
        self.open_state(&self.dir.path().join("shadow-manager-test"), n)
    }
    fn open_state(&self, state: &Path, n: i64) -> Live<'_> {
        Live::open(
            LiveOptions {
                source: self.dir.path().join("alerts"),
                state: state.into(),
                start: Start::Beginning,
                review: None,
                publication: Default::default(),
                hot_seconds: 21600,
                headroom_events: 256,
                seal_batch_records: 3,
                pressure: None,
            },
            &self.site,
            "example-collector",
            at(n),
        )
        .unwrap()
    }
}
fn feed(live: &Live<'_>, n: i64) -> serde_json::Value {
    live.health(at(n)).unwrap()["feeds"]["unifi"].clone()
}
fn hot(live: &Live<'_>) -> i64 {
    live.manager().hot_usage().unwrap().0.values().sum()
}
#[test]
fn identities_bodies_rejections_duplicates_and_no_notifications() {
    let s = Setup::new();
    append(&s.dir.path().join("unifi"), UNIFI);
    append(&s.dir.path().join("unifi"), UNIFI);
    append(&s.dir.path().join("unifi"), "{");
    append(&s.dir.path().join("unifi"), &UNIFI.replace("evt-b9", "evt-a9"));
    append(&s.dir.path().join("unifi"), RETENTION);
    append(&s.dir.path().join("nas"), NAS);
    let mut l = s.open(0);
    l.poll(at(0)).unwrap();
    assert_eq!(hot(&l), 2);
    let h = feed(&l, 0);
    assert_eq!(h["admitted"], 1);
    assert_eq!(h["duplicates"], 1);
    assert_eq!(h["retention_only"], 1);
    assert_eq!(h["rejected"].as_object().unwrap().values().map(|v| v.as_u64().unwrap()).sum::<u64>(), 2);
    for raw in [UNIFI, NAS] {
        let event = spud_proto::strict::parse(raw.as_bytes(), &spud_proto::strict::Limits::EVENT).unwrap();
        let case = l.manager().case(event.get("event_id").unwrap().as_str().unwrap()).unwrap();
        assert_eq!(case.event, event);
    }
    assert!(l.manager().notification_states().unwrap().is_empty());
}
#[test]
fn rolling_window_survives_restart_and_upkeep_and_drops_nothing() {
    let s = Setup::new();
    for i in 1..=13 {
        append(&s.dir.path().join("unifi"), &unique(i));
    }
    let mut l = s.open(0);
    l.poll(at(0)).unwrap();
    assert_eq!(hot(&l), 5);
    l.poll(at(0)).unwrap();
    assert_eq!(hot(&l), 10);
    l.upkeep(at(1)).unwrap(); // closes as incomplete, but keeps the rolling budget
    l.poll(at(2)).unwrap();
    assert_eq!(feed(&l, 2)["pause_reason"], "feed_window_limit");
    let offset = feed(&l, 2)["offset"].clone();
    l.close(at(2)).unwrap();
    let mut l = s.open(3);
    l.poll(at(3)).unwrap();
    assert_eq!(feed(&l, 3)["offset"], offset);
    l.poll(at(301)).unwrap();
    assert_eq!(hot(&l), 13);
    assert_eq!(feed(&l, 301)["bytes_behind"], 0);
    assert_eq!(feed(&l, 301)["lines_read"], 13);
}
#[test]
fn missing_late_and_rotated_files_and_independent_errors() {
    let s = Setup::new();
    let mut l = s.open(0);
    l.poll(at(0)).unwrap();
    assert_eq!(feed(&l, 0)["state"], "waiting_for_file");
    append(&s.dir.path().join("unifi"), &unique(1));
    l.poll(at(1)).unwrap();
    for i in 2..=4 {
        append(&s.dir.path().join("unifi"), &unique(i));
    }
    fs::rename(s.dir.path().join("unifi"), s.dir.path().join("old")).unwrap();
    append(&s.dir.path().join("unifi"), &unique(5));
    l.poll(at(2)).unwrap();
    assert_eq!(hot(&l), 4);
    for _ in 0..3 {
        l.poll(at(2)).unwrap();
    }
    assert_eq!(hot(&l), 5);
    // A refused NAS directory is isolated from the alert input.
    fs::create_dir(s.dir.path().join("nas")).unwrap();
    append(
        &s.dir.path().join("alerts"),
        r#"{"timestamp":1800000300,"agent":{"id":"999","name":"client.example.test"},"rule":{"id":"900000","level":10,"description":"synthetic","groups":[]},"full_log":"synthetic","location":"fixture"}"#,
    );
    assert_eq!(l.poll(at(3)).unwrap().admitted, 1);
    assert_eq!(l.health(at(3)).unwrap()["feeds"]["truenas"]["state"], "error");
}
#[test]
fn backup_verify_restore_resumes_positions_and_budget_and_config_can_be_removed() {
    let s = Setup::new();
    for i in 1..=13 {
        append(&s.dir.path().join("unifi"), &unique(i));
    }
    append(&s.dir.path().join("nas"), NAS);
    let mut l = s.open(0);
    l.poll(at(0)).unwrap();
    l.poll(at(0)).unwrap();
    let b = spudd::live_backup::backup_live(
        &s.dir.path().join("shadow-manager-test"),
        &s.dir.path().join("backup"),
        &spudd::live_backup::BackupOptions::new(1_800_000_300),
    )
    .unwrap();
    spudd::live_backup::verify_snapshot(&b.snapshot, true).unwrap();
    let target = s.dir.path().join("shadow-manager-restored");
    let restored = spudd::live_backup::restore_snapshot(&b.snapshot, &target).unwrap();
    assert_eq!(restored.follow.len(), 3);
    let mut r = s.open_state(&target, 1);
    r.poll(at(1)).unwrap();
    assert_eq!(hot(&r), 11);
    assert_eq!(feed(&r, 1)["pause_reason"], "feed_window_limit");
    r.poll(at(301)).unwrap();
    assert_eq!(hot(&r), 14);
    assert_eq!(feed(&r, 301)["duplicates"], 0);
    assert_eq!(feed(&r, 301)["lines_read"], 13);
    r.close(at(302)).unwrap();
    let plain = SiteConfig::default();
    let opts = LiveOptions {
        source: s.dir.path().join("alerts"),
        state: target,
        start: Start::Beginning,
        review: None,
        publication: Default::default(),
        hot_seconds: 21600,
        headroom_events: 256,
        seal_batch_records: 3,
        pressure: None,
    };
    let plain = Live::open(opts, &plain, "example-collector", at(303)).unwrap();
    assert_eq!(plain.health(at(303)).unwrap()["feeds"], serde_json::json!({}));
}
#[test]
fn configuration_is_optional_strict_and_absolute() {
    assert!(SiteConfig::from_toml_str("schema=1").is_ok());
    for text in [
        "schema=1\n[feeds.unifi]\npath='relative'",
        "schema=1\n[feeds.unifi]\npath='/tmp/example'\nendpoints=[]",
        "schema=1\n[feeds]\nunknown=1",
    ] {
        assert!(SiteConfig::from_toml_str(text).is_err());
    }
}

#[test]
fn pending_limit_releases_on_close_and_duplicates_spend_no_budget() {
    let s = Setup::new();
    let path = s.dir.path().join("unifi");
    let mut l = s.open(0);
    for window in 0..10 {
        for i in 1..=10 {
            append(&path, &unique((window * 10 + i) as u64));
        }
        l.poll(at(window * 301)).unwrap();
        l.poll(at(window * 301)).unwrap();
    }
    assert_eq!(hot(&l), 100);
    append(&path, &unique(1));
    append(&path, &unique(101));
    l.poll(at(3010)).unwrap();
    assert_eq!(feed(&l, 3010)["duplicates"], 1);
    assert_eq!(feed(&l, 3010)["pause_reason"], "feed_pending_limit");
    assert_eq!(hot(&l), 100);
    l.upkeep(at(3011)).unwrap();
    l.poll(at(3012)).unwrap();
    assert_eq!(hot(&l), 101);
    assert_eq!(feed(&l, 3012)["bytes_behind"], 0);
}

#[test]
fn archived_and_sealed_native_events_remain_duplicates() {
    let s = Setup::new();
    let path = s.dir.path().join("unifi");
    for i in 1..=4 {
        append(&path, &unique(i));
    }
    let mut l = s.open(0);
    l.poll(at(0)).unwrap();
    l.upkeep(at(1)).unwrap();
    l.upkeep(at(21661)).unwrap();
    assert_eq!(hot(&l), 0);
    assert_eq!(l.manager().cold_usage().unwrap().sealed_records, 3);
    for i in 1..=4 {
        append(&path, &unique(i));
    }
    l.poll(at(21662)).unwrap();
    assert_eq!(feed(&l, 21662)["duplicates"], 4);
    assert_eq!(hot(&l), 0);
}

#[test]
fn strict_numbers_duplicate_keys_endpoint_allowlist_and_retention() {
    let s = Setup::new();
    let path = s.dir.path().join("unifi");
    append(&path, &UNIFI.replacen("{", "{\"schema_version\":1,", 1));
    append(&path, &UNIFI.replace("1767225600.0", "1767225600")); // hashes differ
    append(&s.dir.path().join("nas"), include_str!("fixtures/feeds/truenas-audit-v1-retention.json"));
    let mut l = s.open(0);
    l.poll(at(0)).unwrap();
    let h = feed(&l, 0);
    assert_eq!(h["rejected"]["duplicate_json_key"], 1);
    assert_eq!(h["rejected"]["invalid_event_hash"], 1);
    assert_eq!(l.health(at(0)).unwrap()["feeds"]["truenas"]["retention_only"], 1);
    assert_eq!(hot(&l), 0);
    drop(l);
    let denied =
        SiteConfig::from_toml_str(&format!("schema=1\n[feeds.truenas]\npath={:?}", s.dir.path().join("nas"))).unwrap();
    append(&s.dir.path().join("nas"), NAS);
    let opts = LiveOptions {
        source: s.dir.path().join("alerts"),
        state: s.dir.path().join("shadow-manager-test"),
        start: Start::Beginning,
        review: None,
        publication: Default::default(),
        hot_seconds: 21600,
        headroom_events: 256,
        seal_batch_records: 3,
        pressure: None,
    };
    let mut l = Live::open(opts, &denied, "example-collector", at(1)).unwrap();
    l.poll(at(1)).unwrap();
    assert_eq!(l.health(at(1)).unwrap()["feeds"]["truenas"]["rejected"]["nas_endpoint"], 1);
}

#[test]
fn hot_integrity_fault_is_counted_without_admission() {
    let s = Setup::new();
    let path = s.dir.path().join("unifi");
    append(&path, UNIFI);
    let mut l = s.open(0);
    l.poll(at(0)).unwrap();
    let db = spud_store::open_rw(
        &spud_store::DbPath::new(s.dir.path().join("shadow-manager-test/shadow-queue.sqlite")).unwrap(),
        &spud_store::OpenOptions::python_shared(),
    )
    .unwrap();
    db.execute("UPDATE events SET body_digest=?1", ["0".repeat(64)]).unwrap();
    drop(db);
    append(&path, UNIFI);
    l.poll(at(1)).unwrap();
    assert_eq!(feed(&l, 1)["rejected"]["queue_evidence_integrity"], 1);
    assert_eq!(feed(&l, 1)["admitted"], 1);
    assert_eq!(feed(&l, 1)["bytes_behind"], 0);
    assert_eq!(hot(&l), 1);
}
#[test]
fn feed_lag_alone_does_not_alert_the_stall_checker() {
    use spud_notify::{
        message::OutgoingMessage,
        outbox::{PublishOutcome, Transport},
    };
    struct Recorder(std::cell::Cell<usize>);
    impl Transport for Recorder {
        fn publish(&self, _: &OutgoingMessage) -> PublishOutcome {
            self.0.set(self.0.get() + 1);
            PublishOutcome::Accepted { message_id: None }
        }
    }
    let s = Setup::new();
    fs::create_dir(s.dir.path().join("nas")).unwrap();
    for i in 1..=13 {
        append(&s.dir.path().join("unifi"), &unique(i));
    }
    let mut l = s.open(0);
    l.poll(at(0)).unwrap();
    let mut health = l.health(at(0)).unwrap();
    assert!(feed(&l, 0)["bytes_behind"].as_u64().unwrap() > 1);
    if let Some(feeds) = health.get_mut("feeds").and_then(|v| v.as_object_mut()) {
        for feed in feeds.values_mut() {
            if let Some(obj) = feed.as_object_mut() {
                obj.insert("state".into(), serde_json::json!("following"));
            }
        }
    }
    let record = serde_json::to_vec(&health).unwrap();
    let cfg = spudd::watch_health::Config {
        notify: spud_notify::config::NotifyConfig::with_topic_file("/synthetic/topic"),
        state_file: "/synthetic/watch".into(),
        max_age_seconds: 180,
        repeat_seconds: 21600,
        max_bytes_behind: 1,
        daily_digest_hour: None,
    };
    let fake = Recorder(std::cell::Cell::new(0));
    let mut state = spudd::watch_health::State::default();
    for t in [0, 1] {
        spudd::watch_health::check(&cfg, &mut state, Some(&record), at(t).as_f64() as u64, &fake).unwrap();
    }
    assert_eq!(fake.0.get(), 0);
}
#[test]
fn a_full_store_pauses_feeds_even_for_rejected_lines() {
    let s = Setup::new();
    append(&s.dir.path().join("unifi"), "{");
    let opts = LiveOptions {
        source: s.dir.path().join("alerts"),
        state: s.dir.path().join("shadow-manager-test"),
        start: Start::Beginning,
        review: None,
        publication: Default::default(),
        hot_seconds: 21600,
        headroom_events: spudd::runtime::LIVE_MAX_EVENTS - 1,
        seal_batch_records: 3,
        pressure: None,
    };
    let mut l = Live::open(opts, &s.site, "example-collector", at(0)).unwrap();
    l.poll(at(0)).unwrap();
    assert_eq!(feed(&l, 0)["offset"], 0);
    assert_eq!(feed(&l, 0)["paused_polls"], 1);
    assert_eq!(feed(&l, 0)["lines_read"], 0);
}

// ------------------------------------------------------------------------- flow alerts

/// One alert line as the flow collector's own detector writes it.
fn flow_alert(kind: &'static str, src: &str, observed_at: f64, fill: impl FnOnce(&mut spud_flow::detector::Alert)) -> String {
    let mut a = spud_flow::detector::Alert {
        bytes_last_hour: None,
        defense_flow_type: kind,
        distinct_hosts: None,
        distinct_ports: None,
        dst_network: None,
        dstip: None,
        dstport: None,
        list: None,
        mac: None,
        observed_at,
        sampling_rate: None,
        src_network: "external".into(),
        srcip: src.into(),
        bytes: None,
        direction: None,
        in_if: None,
        out_if: None,
        packets: None,
        proto: None,
        proto_num: None,
        srcport: None,
        tcp_flags: None,
    };
    fill(&mut a);
    String::from_utf8(a.to_json_line().unwrap()).unwrap()
}
/// A medium flow alert (a new path to an administrative service).
fn admin_path(n: u32) -> String {
    flow_alert("new_admin_path", "203.0.113.8", 1_800_000_000.125 + f64::from(n), |a| {
        a.dstip = Some("192.0.2.21".into());
        a.dst_network = Some("MAIN LAN".into());
        a.dstport = Some(22);
    })
}
fn vertical(n: u32) -> String {
    flow_alert("vertical_scan", "203.0.113.7", 1_800_000_000.125 + f64::from(n), |a| {
        a.dstip = Some("192.0.2.20".into());
        a.dst_network = Some("MAIN LAN".into());
        a.distinct_ports = Some(20);
    })
}
struct FlowSetup {
    dir: tempfile::TempDir,
    site: SiteConfig,
}
impl FlowSetup {
    fn new(flow_site: &str) -> Self {
        let dir = tempfile::Builder::new().permissions(fs::Permissions::from_mode(0o700)).tempdir().unwrap();
        fs::create_dir(dir.path().join("shadow-manager-test")).unwrap();
        fs::set_permissions(dir.path().join("shadow-manager-test"), fs::Permissions::from_mode(0o700)).unwrap();
        fs::write(dir.path().join("alerts"), "").unwrap();
        let text = format!("schema=1\n{flow_site}\n[feeds.flow]\npath={:?}\n", dir.path().join("flow-alerts.jsonl"));
        Self { dir, site: SiteConfig::from_toml_str(&text).unwrap() }
    }
    fn path(&self) -> std::path::PathBuf {
        self.dir.path().join("flow-alerts.jsonl")
    }
    fn open(&self, n: i64) -> Live<'_> {
        Live::open(
            LiveOptions {
                source: self.dir.path().join("alerts"),
                state: self.dir.path().join("shadow-manager-test"),
                start: Start::Beginning,
                review: None,
                publication: Default::default(),
                hot_seconds: 21600,
                headroom_events: 256,
                seal_batch_records: 3,
                pressure: None,
            },
            &self.site,
            "example-collector",
            at(n),
        )
        .unwrap()
    }
}
const FLOW_SITE: &str = "[[flow.network]]\ncidr='192.0.2.0/25'\nname='MAIN LAN'\n[[flow.network]]\ncidr='198.51.100.0/25'\nname='IoT'\nuntrusted=true\n";
fn flow_feed(live: &Live<'_>, n: i64) -> serde_json::Value {
    live.health(at(n)).unwrap()["feeds"]["flow"].clone()
}
fn rejected(h: &serde_json::Value) -> std::collections::BTreeMap<String, u64> {
    h["rejected"].as_object().unwrap().iter().map(|(k, v)| (k.clone(), v.as_u64().unwrap())).collect()
}

#[test]
fn a_flow_alert_becomes_a_case_with_the_tables_severity_and_the_sites_network_names() {
    let s = FlowSetup::new(FLOW_SITE);
    let line = vertical(0);
    append(&s.path(), &line);
    // The same alert again (a duplicate) and one of each other severity.
    append(&s.path(), &line);
    append(&s.path(), &flow_alert("new_device", "198.51.100.9", 1_800_000_001.0, |a| a.mac = Some("02:00:5e:10:00:01".into())));
    append(&s.path(), &flow_alert("admin_sweep", "192.0.2.5", 1_800_000_002.5, |a| {
        a.dstport = Some(22);
        a.distinct_hosts = Some(12);
    }));
    let mut l = s.open(0);
    l.poll(at(0)).unwrap();
    let h = flow_feed(&l, 0);
    assert_eq!((h["admitted"].as_u64(), h["duplicates"].as_u64(), h["state"].as_str()), (Some(3), Some(1), Some("following")), "{h}");
    assert_eq!(hot(&l), 3);
    let event = spudd::flow_alerts::project(line.trim_end().as_bytes(), &spudd::flow_alerts::Networks::of(s.site.flow()), at(0).as_f64()).unwrap();
    let case = l.manager().case(event.get("event_id").unwrap().as_str().unwrap()).unwrap();
    let body = case.event.as_object().unwrap();
    assert_eq!(body, &event);
    let get = |k: &str| body.get(k).cloned().unwrap();
    assert_eq!(get("source_format"), spud_proto::Value::from("spud-flow-alert-v1"));
    assert_eq!(get("detector_severity"), spud_proto::Value::from("high"));
    assert_eq!(get("signature_id"), spud_proto::Value::from("vertical_scan"));
    assert_eq!(get("src_ip"), spud_proto::Value::from("203.0.113.7"));
    assert_eq!(get("identity_assurance"), spud_proto::Value::from("unresolved"));
    assert!(body.get("source_metadata").is_none(), "no machine is named");
    // The networks are the manager's own naming, from its site file.
    let site = get("flow_site");
    assert_eq!(site.get("src_network").and_then(|v| v.as_str()), Some("external"));
    assert_eq!(site.get("dst_network").and_then(|v| v.as_str()), Some("MAIN LAN"));
    // The alert itself is kept as written.
    let written = spud_proto::strict::parse(line.trim_end().as_bytes(), &spud_proto::strict::Limits::EVENT).unwrap();
    assert_eq!(get("source_occurrence"), written);
    // No notification, no review.
    assert!(l.manager().notification_states().unwrap().is_empty());
    let mut severities: Vec<String> = Vec::new();
    for kind in ["new_device", "admin_sweep"] {
        let sev = spudd::flow_alerts::TYPES.iter().find(|t| t.0 == kind).unwrap().2;
        severities.push(sev.into());
    }
    assert_eq!(severities, ["medium", "low"]);
    // The daily brief lists the high one under high cases, in fixed words, from the flow input.
    let day = (at(0).as_f64() / 86_400.0).floor() as i64;
    let brief = spudd::daily_brief::build(
        &s.dir.path().join("shadow-manager-test"),
        &spudd::daily_brief::SiteView::of(&s.site),
        day,
        at(10).as_f64(),
        None,
        None,
    );
    let high = &brief["needs_a_person"]["high_cases"];
    assert_eq!(high["count"], 1, "{high:#}");
    assert_eq!(high["listed"][0]["input"], "flow_alerts");
    assert_eq!(high["listed"][0]["name"], "Flow alert: Many ports of one host were tried.");
    assert_eq!(high["listed"][0]["rule"], serde_json::Value::Null);
}

#[test]
fn every_kind_of_bad_flow_line_is_refused_with_its_code_and_nothing_raises_the_severity() {
    let s = FlowSetup::new("");
    let good = vertical(0);
    let edit = |f: &dyn Fn(&mut serde_json::Map<String, serde_json::Value>)| {
        let mut v: serde_json::Value = serde_json::from_str(&good).unwrap();
        f(v.as_object_mut().unwrap());
        v.to_string()
    };
    let cases: Vec<(String, &str)> = vec![
        ("{".into(), "invalid_json"),
        (edit(&|m| { m.insert("defense_flow_type".into(), "critical_breach".into()); }), "flow_alert_type"),
        (edit(&|m| { m.insert("detector_severity".into(), "critical".into()); }), "flow_alert_schema"),
        (edit(&|m| { m.insert("severity".into(), "critical".into()); }), "flow_alert_schema"),
        (edit(&|m| { m.remove("distinct_ports"); }), "flow_alert_schema"),
        (edit(&|m| { m.insert("srcip".into(), "203.0.113.007".into()); }), "flow_alert_address"),
        (edit(&|m| { m.insert("srcip".into(), "::ffff:203.0.113.7".into()); }), "flow_alert_address"),
        (edit(&|m| { m.insert("dst_network".into(), " padded".into()); }), "flow_alert_network"),
        (edit(&|m| { m.insert("distinct_ports".into(), 0.into()); }), "flow_alert_count"),
        (edit(&|m| { m.insert("distinct_ports".into(), "20".into()); }), "flow_alert_count"),
        (edit(&|m| { m.insert("observed_at".into(), 1_800_000_400.0.into()); }), "flow_alert_future"),
        (edit(&|m| { m.insert("observed_at".into(), "now".into()); }), "flow_alert_time"),
        (format!("{} ", good.trim_end()).repeat(20), "rejected_"),
    ];
    let threat = flow_alert("threat_intel_contact", "192.0.2.8", 1_800_000_000.0, |a| {
        a.dstip = Some("203.0.113.66".into());
        a.dstport = Some(443);
        a.list = Some("c2_ip");
    });
    let more: Vec<(String, &str)> = vec![
        (threat.replace("c2_ip", "my_own_list"), "flow_alert_list"),
        (flow_alert("new_device", "192.0.2.8", 1_800_000_000.0, |a| a.mac = Some("02:00:5E:10:00:01".into())), "flow_alert_mac"),
        (flow_alert("new_device", "192.0.2.8", 1_800_000_000.0, |a| a.mac = Some("00:00:00:00:00:00".into())), "flow_alert_mac"),
        (format!("{{\"pad\":\"{}\"}}", "x".repeat(5000)), "flow_alert_too_large"),
    ];
    for (line, _) in cases.iter().chain(more.iter()) {
        append(&s.path(), line);
    }
    append(&s.path(), &good);
    let mut l = s.open(0);
    for _ in 0..10 {
        l.poll(at(0)).unwrap();
    }
    let h = flow_feed(&l, 0);
    assert_eq!(h["admitted"], 1, "only the good line: {h}");
    let r = rejected(&h);
    for (_, code) in cases.iter().chain(more.iter()) {
        // Health names each code without its counter prefix.
        if *code != "rejected_" {
            assert!(r.contains_key(*code), "{code}: {r:?}");
        }
    }
    assert_eq!(r.values().sum::<u64>(), (cases.len() + more.len()) as u64, "{r:?}");
    // The one case: the table's severity, and `flow_site` says no networks are configured.
    let line = good.trim_end().as_bytes();
    let event = spudd::flow_alerts::project(line, &spudd::flow_alerts::Networks::default(), at(0).as_f64()).unwrap();
    assert_eq!(event.get("detector_severity").and_then(|v| v.as_str()), Some("high"));
    assert_eq!(event.get("flow_site").and_then(|v| v.get("configured")).and_then(|v| v.as_bool()), Some(false));
    assert!(l.manager().case(event.get("event_id").unwrap().as_str().unwrap()).is_ok());
}

#[test]
fn flow_alerts_keep_the_inputs_bounds_and_survive_restart_truncation_and_replacement() {
    let s = FlowSetup::new(FLOW_SITE);
    // Lower alerts: high ones have their own allowance (see the next test).
    for i in 0..13 {
        append(&s.path(), &admin_path(i));
    }
    let mut l = s.open(0);
    l.poll(at(0)).unwrap();
    l.poll(at(0)).unwrap();
    l.poll(at(0)).unwrap();
    assert_eq!(hot(&l), 10, "ten new per 300 seconds");
    assert_eq!(flow_feed(&l, 0)["pause_reason"], "feed_window_limit");
    // A restart in the middle keeps the position and the budget.
    let offset = flow_feed(&l, 0)["offset"].clone();
    l.close(at(1)).unwrap();
    let mut l = s.open(2);
    l.poll(at(2)).unwrap();
    assert_eq!((hot(&l), flow_feed(&l, 2)["offset"].clone()), (10, offset));
    l.poll(at(301)).unwrap();
    assert_eq!(hot(&l), 13);
    assert_eq!(flow_feed(&l, 301)["bytes_behind"], 0);
    // Truncated (never done by the collector): a gap is recorded, the file is read again from its
    // start, and what was read before is a duplicate.
    fs::write(s.path(), "").unwrap();
    append(&s.path(), &admin_path(0));
    append(&s.path(), &admin_path(100));
    for n in 302..306 {
        l.poll(at(n)).unwrap();
    }
    let h = flow_feed(&l, 306);
    assert!(h["gaps"].as_u64().unwrap() >= 1, "{h}");
    assert_eq!((hot(&l), h["duplicates"].as_u64()), (14, Some(1)), "{h}");
    // Replaced: the old file is finished, then the new one is read from its start.
    fs::rename(s.path(), s.dir.path().join("flow-alerts.old")).unwrap();
    append(&s.dir.path().join("flow-alerts.old"), &admin_path(101));
    append(&s.path(), &admin_path(100));
    append(&s.path(), &admin_path(102));
    for n in 610..620 {
        l.poll(at(n)).unwrap();
    }
    let h = flow_feed(&l, 620);
    assert_eq!((hot(&l), h["duplicates"].as_u64()), (16, Some(2)), "{h}");
    // The state with flow cases backs up, verifies and restores.
    let b = spudd::live_backup::backup_live(
        &s.dir.path().join("shadow-manager-test"),
        &s.dir.path().join("backup"),
        &spudd::live_backup::BackupOptions::new(1_800_000_300),
    )
    .unwrap();
    spudd::live_backup::verify_snapshot(&b.snapshot, true).unwrap();
}

/// A high alert behind a flood of lower ones is admitted within the first window, from its own
/// allowance, by reading past the waiting lines; the in-order read reaches it later as a duplicate,
/// so it is stored once.
#[test]
fn a_high_flow_alert_behind_a_flood_of_lower_ones_is_admitted_within_one_window() {
    let s = FlowSetup::new(FLOW_SITE);
    for i in 0..50 {
        append(&s.path(), &admin_path(i));
    }
    append(&s.path(), &vertical(55));
    let mut l = s.open(0);
    for _ in 0..4 {
        l.poll(at(0)).unwrap();
    }
    assert_eq!(hot(&l), 11, "ten lower ones and the high one");
    let feed = flow_feed(&l, 0);
    assert_eq!(feed["pause_reason"], "feed_window_limit");
    assert_eq!(feed["admitted"], 10);
    let waiting = &l.health(at(30)).unwrap()["input_waiting"]["flow"];
    assert_eq!((waiting["waiting"].clone(), waiting["highest_level"].clone()), (true.into(), "medium".into()), "{waiting}");
    assert_eq!(waiting["urgent_ahead_admitted"], 1);
    // Window by window the rest is read in order; the high one again is a duplicate.
    for window in 1..=6 {
        for k in 0..4 {
            l.poll(at(window * 301 + k)).unwrap();
        }
    }
    assert_eq!(hot(&l), 51, "every line stored once");
    let feed = flow_feed(&l, 2000);
    assert_eq!((feed["admitted"].clone(), feed["duplicates"].clone(), feed["bytes_behind"].clone()), (50.into(), 1.into(), 0.into()), "{feed}");
    assert_eq!(l.health(at(2000)).unwrap()["input_waiting"]["flow"]["waiting"], false);
    // High ones have an allowance of their own, not without end.
    let flood = FlowSetup::new(FLOW_SITE);
    for i in 0..40 {
        append(&flood.path(), &vertical(i));
    }
    let mut l = flood.open(0);
    for _ in 0..10 {
        l.poll(at(0)).unwrap();
    }
    assert_eq!(hot(&l), spudd::feeds::MAX_URGENT_PER_WINDOW as i64);
    assert_eq!(flow_feed(&l, 0)["pause_reason"], "feed_urgent_window_limit");
}

#[test]
fn the_flow_section_is_strict_and_absolute() {
    for text in [
        "schema=1\n[feeds.flow]\npath='relative/alerts.jsonl'",
        "schema=1\n[feeds.flow]\npath='/var/lib/example/alerts.jsonl'\nendpoints=[]",
        "schema=1\n[feeds.flow]\npath='/var/lib/example/alerts.jsonl'\nseverity='high'",
        "schema=1\n[feeds.flow]",
    ] {
        assert!(SiteConfig::from_toml_str(text).is_err(), "{text}");
    }
    assert!(SiteConfig::from_toml_str("schema=1\n[feeds.flow]\npath='/var/lib/example/alerts.jsonl'").is_ok());
    // The example site file's section, taken out of its comment, is read as written.
    let example = spudd::site::testing::EXAMPLE_TOML.replace("# [feeds.flow]\n# path", "[feeds.flow]\npath");
    assert_ne!(example, spudd::site::testing::EXAMPLE_TOML);
    assert!(SiteConfig::from_toml_str(&example).unwrap().feeds().flow.is_some());
}

#[test]
fn stale_upstream_feed_file_is_visible_even_when_caught_up() {
    let dir = tempfile::Builder::new().permissions(fs::Permissions::from_mode(0o700)).tempdir().unwrap();
    let state = dir.path().join("shadow-manager-test");
    fs::create_dir(&state).unwrap();
    fs::set_permissions(&state, fs::Permissions::from_mode(0o700)).unwrap();
    fs::write(dir.path().join("alerts"), "").unwrap();
    let unifi = dir.path().join("unifi");
    append(&unifi, UNIFI);
    let mtime = fs::metadata(&unifi)
        .unwrap()
        .modified()
        .unwrap()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    let text = format!("schema=1\n[feeds.unifi]\npath={unifi:?}\nstale_after_seconds=3600\n");
    let site = SiteConfig::from_toml_str(&text).unwrap();
    let fresh_now = Timestamp::from_secs(mtime + 60).unwrap();
    let mut live = Live::open(
        LiveOptions {
            source: dir.path().join("alerts"),
            state,
            start: Start::Beginning,
            review: None,
            publication: Default::default(),
            hot_seconds: 21600,
            headroom_events: 256,
            seal_batch_records: 3,
            pressure: None,
        },
        &site,
        "example-collector",
        fresh_now,
    )
    .unwrap();
    live.poll(fresh_now).unwrap();
    let h_fresh = live.health(fresh_now).unwrap()["feeds"]["unifi"].clone();
    assert_eq!(h_fresh["state"], "following");
    assert_eq!(h_fresh["bytes_behind"], 0);
    assert_eq!(h_fresh["stale_after_seconds"], 3600);
    assert!(h_fresh["file_age_seconds"].as_f64().unwrap() < 3600.0);

    // Past stale_after_seconds while caught up at EOF: state flips to "stale".
    let stale_now = Timestamp::from_secs(mtime + 3605).unwrap();
    let h_stale = live.health(stale_now).unwrap()["feeds"]["unifi"].clone();
    assert_eq!(h_stale["state"], "stale");
    assert_eq!(h_stale["bytes_behind"], 0);
    assert!(h_stale["file_age_seconds"].as_f64().unwrap() > 3600.0);
    // One health line for the stale input, none while it is fresh.
    let lines = |now| live.health(now).unwrap()["freshness"]["lines"].clone();
    assert_eq!(lines(fresh_now), serde_json::json!([]));
    let stale_lines = lines(stale_now);
    assert_eq!(stale_lines.as_array().unwrap().len(), 1, "{stale_lines}");
    assert_eq!((stale_lines[0]["code"].as_str(), stale_lines[0]["name"].as_str()), (Some("input_stale"), Some("unifi")));

    // Bounds are enforced on stale_after_seconds.
    for bad in [59u64, 604_801u64] {
        let bad_toml = format!("schema=1\n[feeds.unifi]\npath={unifi:?}\nstale_after_seconds={bad}\n");
        assert!(SiteConfig::from_toml_str(&bad_toml).is_err(), "{bad}");
    }
}

/// Quiet is not stopped (2026-11-28): with `receiver_health`, an input past its limit whose
/// receiver's own record is fresh, says it is running and heard a datagram within the limit is
/// `quiet`, with how long ago it heard one; the stall checker and the freshness lines do not call
/// it a problem. When the receiver's file is absent, old, unreadable, not running or says no
/// datagram, or the datagram is older than the limit, the state is `stale` as before; an input
/// without the setting is exactly as before.
#[test]
fn a_quiet_input_whose_receiver_heard_something_is_not_stale() {
    let dir = tempfile::Builder::new().permissions(fs::Permissions::from_mode(0o700)).tempdir().unwrap();
    let state = dir.path().join("shadow-manager-test");
    fs::create_dir(&state).unwrap();
    fs::set_permissions(&state, fs::Permissions::from_mode(0o700)).unwrap();
    fs::write(dir.path().join("alerts"), "").unwrap();
    let unifi = dir.path().join("unifi");
    append(&unifi, UNIFI);
    let mtime = fs::metadata(&unifi).unwrap().modified().unwrap().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs() as i64;
    let receiver = dir.path().join("receiver-health.json");
    let open = |text: &str, now: i64| {
        let site = SiteConfig::from_toml_str(text).unwrap();
        let options = LiveOptions {
            source: dir.path().join("alerts"),
            state: state.clone(),
            start: Start::Beginning,
            review: None,
            publication: Default::default(),
            hot_seconds: 21600,
            headroom_events: 256,
            seal_batch_records: 3,
            pressure: None,
        };
        (site, options, Timestamp::from_secs(now).unwrap())
    };
    let text = format!("schema=1\n[feeds.unifi]\npath={unifi:?}\nstale_after_seconds=3600\nreceiver_health={receiver:?}\n");
    let (site, options, fresh_now) = open(&text, mtime + 60);
    let mut live = Live::open(options, &site, "example-collector", fresh_now).unwrap();
    live.poll(fresh_now).unwrap();
    let stale_now = mtime + 3605;
    let write = |body: serde_json::Value| {
        fs::write(&receiver, serde_json::to_vec(&body).unwrap()).unwrap();
        fs::set_permissions(&receiver, fs::Permissions::from_mode(0o600)).unwrap();
    };
    let record = |state: &str, written: i64, last: Option<i64>| {
        let mut udp = serde_json::json!({"bind": "192.0.2.1:5514", "accepted": 18});
        if let Some(last) = last {
            udp["last_datagram_at"] = last.into();
        }
        serde_json::json!({"schema": "spudguard.feeds-health", "version": 1, "pid": 1, "started_at_unix": written - 600,
                           "written_at_unix": written, "state": state, "udp": udp})
    };
    let look = |live: &Live<'_>, now: i64| {
        let h = live.health(Timestamp::from_secs(now).unwrap()).unwrap();
        (h["feeds"]["unifi"].clone(), h["freshness"].clone(), spudd::watch_health::feed_stale(&h["feeds"]))
    };
    // Inside its limit it is following, as before; the receiver's word is shown beside it.
    write(record("running", mtime + 50, Some(mtime + 40)));
    let (entry, _, _) = look(&live, mtime + 60);
    assert_eq!((entry["state"].as_str(), entry["receiver_health"].as_str()), (Some("following"), Some("ok")), "{entry}");
    // The receiver runs and heard a datagram 100 s ago: quiet, not a problem.
    write(record("running", stale_now - 30, Some(stale_now - 100)));
    let (entry, freshness, stale) = look(&live, stale_now);
    assert_eq!((entry["state"].as_str(), entry["receiver_heard_seconds"].as_u64(), entry["receiver_health"].as_str()), (Some("quiet"), Some(100), Some("ok")), "{entry}");
    assert_eq!((freshness["lines"].clone(), freshness["inputs"]["unifi"].clone()), (serde_json::json!([]), serde_json::json!("quiet")), "{freshness}");
    assert_eq!(stale, 0);
    // Each thing the receiver's record does not say leaves it stale.
    let cases: [(Option<serde_json::Value>, &str); 6] = [
        (Some(record("running", stale_now - 30, Some(stale_now - 4000))), "ok"),
        (Some(record("stopped", stale_now - 30, Some(stale_now - 100))), "receiver_not_running"),
        (Some(record("running", stale_now - 1300, Some(stale_now - 100))), "receiver_health_old"),
        (Some(record("running", stale_now - 30, None)), "receiver_no_datagram"),
        (Some(serde_json::json!({"schema": "something-else", "written_at_unix": stale_now, "state": "running"})), "receiver_health_invalid"),
        (None, "receiver_health_missing"),
    ];
    for (body, code) in cases {
        match body {
            Some(body) => write(body),
            None => fs::remove_file(&receiver).unwrap(),
        }
        let (entry, freshness, stale) = look(&live, stale_now);
        assert_eq!((entry["state"].as_str(), entry["receiver_health"].as_str()), (Some("stale"), Some(code)), "{entry}");
        assert_eq!(freshness["inputs"]["unifi"], "stale");
        assert_eq!(stale, 1);
    }
    // The file the receiver publishes for other accounts, exactly its shape, group- and
    // world-readable: read. (A file of another owner readable through the group cannot be made
    // without root here; the reader checks no owner and no mode: `read_receiver_file` in feeds.rs.)
    let published = |last: serde_json::Value, udp: bool| {
        serde_json::json!({"schema": "spudguard.feeds-receiver-health", "version": 1, "written_at_unix": stale_now - 30,
                           "started_at_unix": stale_now - 900, "state": "running",
                           "udp": if udp { serde_json::json!({"last_datagram_at": last, "last_event_written_at": null}) } else { serde_json::Value::Null }})
    };
    write(published((stale_now - 100).into(), true));
    fs::set_permissions(&receiver, fs::Permissions::from_mode(0o640)).unwrap();
    let (entry, _, _) = look(&live, stale_now);
    assert_eq!((entry["state"].as_str(), entry["receiver_heard_seconds"].as_u64()), (Some("quiet"), Some(100)), "{entry}");
    fs::set_permissions(&receiver, fs::Permissions::from_mode(0o644)).unwrap();
    assert_eq!(look(&live, stale_now).0["state"], "quiet");
    // No datagram yet, or no datagram input at all: not said.
    for body in [published(serde_json::Value::Null, true), published(serde_json::Value::Null, false)] {
        write(body);
        let (entry, _, _) = look(&live, stale_now);
        assert_eq!((entry["state"].as_str(), entry["receiver_health"].as_str()), (Some("stale"), Some("receiver_no_datagram")), "{entry}");
    }
    // A link is not followed; a file this account cannot open is unreadable.
    write(published((stale_now - 100).into(), true));
    let link = dir.path().join("receiver-link.json");
    std::os::unix::fs::symlink(&receiver, &link).unwrap();
    let linked = format!("schema=1\n[feeds.unifi]\npath={unifi:?}\nstale_after_seconds=3600\nreceiver_health={link:?}\n");
    fs::set_permissions(&receiver, fs::Permissions::from_mode(0o000)).unwrap();
    assert_eq!(look(&live, stale_now).0["receiver_health"], "receiver_health_unreadable");
    fs::set_permissions(&receiver, fs::Permissions::from_mode(0o600)).unwrap();
    drop(live);
    let (site, options, now) = open(&linked, stale_now);
    let mut live = Live::open(options, &site, "example-collector", now).unwrap();
    live.poll(now).unwrap();
    assert_eq!(look(&live, stale_now).0["receiver_health"], "receiver_health_unreadable", "a link is not followed");
    // Without the setting: no new member, stale as before.
    drop(live);
    let plain = format!("schema=1\n[feeds.unifi]\npath={unifi:?}\nstale_after_seconds=3600\n");
    let (site, options, now) = open(&plain, stale_now);
    let mut live = Live::open(options, &site, "example-collector", now).unwrap();
    live.poll(now).unwrap();
    let (entry, _, _) = look(&live, stale_now);
    assert_eq!(entry["state"], "stale");
    assert!(entry.get("receiver_health").is_none() && entry.get("receiver_heard_seconds").is_none(), "{entry}");
    // The setting is strict: absolute, and only beside a limit.
    for bad in [
        format!("schema=1\n[feeds.unifi]\npath={unifi:?}\nstale_after_seconds=3600\nreceiver_health=\"health.json\"\n"),
        format!("schema=1\n[feeds.unifi]\npath={unifi:?}\nreceiver_health={receiver:?}\n"),
    ] {
        assert!(SiteConfig::from_toml_str(&bad).is_err(), "{bad}");
    }
}

/// A site whose router input reads `path`, starting a never-read path at its end when `at_end`.
fn router_site(path: &Path, at_end: Option<&str>) -> SiteConfig {
    let start = at_end.map(|v| format!("new_path_start = {v:?}\n")).unwrap_or_default();
    SiteConfig::from_toml_str(&format!("schema=1\n[feeds.unifi]\npath={path:?}\n{start}")).unwrap()
}

fn open_with<'a>(site: &'a SiteConfig, dir: &Path, n: i64) -> Live<'a> {
    Live::open(
        LiveOptions {
            source: dir.join("alerts"),
            state: dir.join("shadow-manager-test"),
            start: Start::Beginning,
            review: None,
            publication: Default::default(),
            hot_seconds: 21600,
            headroom_events: 256,
            seal_batch_records: 3,
            pressure: None,
        },
        site,
        "example-collector",
        at(n),
    )
    .unwrap()
}

#[test]
fn a_never_read_path_can_start_at_its_end_and_a_known_path_never_does() {
    let s = Setup::new();
    let dir = s.dir.path();
    let (first, second, third) = (dir.join("router-a"), dir.join("router-b"), dir.join("router-c"));
    for n in 1..=3 {
        append(&first, &unique(n));
    }
    let size = fs::metadata(&first).unwrap().len();
    // A path never read, with `new_path_start = "end"`: what is in it is not admitted, and the
    // skip is counted with its bytes.
    let site = router_site(&first, Some("end"));
    let mut l = open_with(&site, dir, 0);
    for _ in 0..3 {
        l.poll(at(0)).unwrap();
    }
    assert_eq!(hot(&l), 0);
    let h = feed(&l, 0);
    assert_eq!((h["started_at_end"].as_u64(), h["skipped_bytes_at_start"].as_u64()), (Some(1), Some(size)));
    assert_eq!((h["new_path_start"].as_str(), h["offset"].as_u64()), (Some("end"), Some(size)));
    append(&first, &unique(4));
    l.poll(at(1)).unwrap();
    assert_eq!(hot(&l), 1);
    l.close(at(2)).unwrap();
    // The same path after a restart: it has a position, so it continues, skipping nothing.
    append(&first, &unique(5));
    let mut l = open_with(&site, dir, 3);
    l.poll(at(3)).unwrap();
    assert_eq!(hot(&l), 2);
    assert_eq!(feed(&l, 3)["started_at_end"], 1);
    l.close(at(4)).unwrap();
    // The same path replaced while stopped: read from its start, as always (a known path).
    fs::rename(&first, dir.join("router-a.old")).unwrap();
    append(&first, &unique(6));
    append(&first, &unique(7));
    let mut l = open_with(&site, dir, 5);
    for _ in 0..3 {
        l.poll(at(5)).unwrap();
    }
    assert_eq!(hot(&l), 4);
    assert_eq!(feed(&l, 5)["started_at_end"], 1);
    l.close(at(6)).unwrap();
    // Pointed at a new file: it begins at that file's end.
    for n in 8..=10 {
        append(&second, &unique(n));
    }
    let site = router_site(&second, Some("end"));
    let mut l = open_with(&site, dir, 7);
    l.poll(at(7)).unwrap();
    assert_eq!(hot(&l), 4);
    let h = feed(&l, 7);
    assert_eq!((h["started_at_end"].as_u64(), h["skipped_bytes_at_start"].as_u64()), (Some(2), Some(size + fs::metadata(&second).unwrap().len())));
    l.close(at(8)).unwrap();
    // Without the setting a new file is read from its start (the default), and remembered.
    for n in 11..=12 {
        append(&third, &unique(n));
    }
    let site = router_site(&third, None);
    let mut l = open_with(&site, dir, 9);
    for _ in 0..3 {
        l.poll(at(9)).unwrap();
    }
    assert_eq!(hot(&l), 6);
    assert!(feed(&l, 9).get("new_path_start").is_none());
    l.close(at(10)).unwrap();
    // Going back to a path read before, with the setting: never skipped. The input keeps one
    // position, which moved to the third file, so this one is read from its start, as without
    // the setting (the three lines skipped earlier and the new one).
    append(&second, &unique(13));
    let site = router_site(&second, Some("end"));
    let mut l = open_with(&site, dir, 11);
    for _ in 0..3 {
        l.poll(at(11)).unwrap();
    }
    assert_eq!(hot(&l), 10);
    assert_eq!(feed(&l, 11)["started_at_end"], 2);
    l.close(at(12)).unwrap();
    // A store an older build wrote (a position but no recorded path): never skipped, counted.
    {
        let conn = spud_store::rusqlite::Connection::open(dir.join("shadow-manager-test/follow.sqlite")).unwrap();
        conn.execute("DELETE FROM follow_paths", []).unwrap();
    }
    let fourth = dir.join("router-d");
    for n in 14..=15 {
        append(&fourth, &unique(n));
    }
    // (Read a day later, past the input's admission window of ten events.)
    let later = 86_400;
    let site = router_site(&fourth, Some("end"));
    let mut l = open_with(&site, dir, later);
    for _ in 0..3 {
        l.poll(at(later)).unwrap();
    }
    let h = feed(&l, later);
    assert_eq!((h["admitted"].as_u64(), h["lines_read"].as_u64()), (Some(12), Some(12)));
    assert_eq!((h["started_at_end"].as_u64(), h["start_at_end_not_applied"].as_u64()), (Some(2), Some(1)));
    l.close(at(later + 1)).unwrap();
    // Only the two words are taken.
    let bad = format!("schema=1\n[feeds.unifi]\npath={first:?}\nnew_path_start = \"middle\"\n");
    assert!(SiteConfig::from_toml_str(&bad).is_err());
    let flow = format!("schema=1\n[feeds.flow]\npath={first:?}\nnew_path_start = \"beginning\"\n");
    assert!(SiteConfig::from_toml_str(&flow).is_ok());
}

#[test]
fn the_agents_and_network_sensor_inputs_say_stale_beside_their_reading_state() {
    let dir = tempfile::Builder::new().permissions(fs::Permissions::from_mode(0o700)).tempdir().unwrap();
    let state = dir.path().join("shadow-manager-test");
    fs::create_dir(&state).unwrap();
    fs::set_permissions(&state, fs::Permissions::from_mode(0o700)).unwrap();
    fs::write(dir.path().join("alerts"), "").unwrap();
    let mkdir = |name: &str| {
        let d = dir.path().join(name);
        fs::create_dir(&d).unwrap();
        fs::set_permissions(&d, fs::Permissions::from_mode(0o750)).unwrap();
        d
    };
    let export = mkdir("gateway-export").join("export.jsonl");
    let ack = mkdir("manager-ack").join("consumer-ack.json");
    let records = mkdir("netsensor").join("records.jsonl");
    fs::write(&export, "").unwrap();
    fs::write(&records, "").unwrap();
    let mtime = fs::metadata(&export).unwrap().modified().unwrap().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs() as i64;
    let device = "1a2b3c4d5e6f7a8b9c0d1e2f3a4b5c6d7e8f9a0b1c2d3e4f5a6b7c8d9e0f1a2b";
    let text = format!(
        "schema=1\n[feeds.agents]\npath={export:?}\nack={ack:?}\nstale_after_seconds=900\n\
         [feeds.agents.devices.\"{device}\"]\nagent_id=\"002\"\nname=\"node-a\"\n\
         [feeds.netsensor]\npath={records:?}\nagent_id=\"002\"\nstale_after_seconds=900\n"
    );
    let site = SiteConfig::from_toml_str(&text).unwrap();
    let fresh_now = Timestamp::from_secs(mtime + 60).unwrap();
    // Opened at `fresh_now`, as a manager is at the time it runs (`open_with` counts from `at(0)`).
    let mut live = open_with(&site, dir.path(), mtime + 60 - at(0).as_f64() as i64);
    live.poll(fresh_now).unwrap();
    let fresh = live.health(fresh_now).unwrap();
    for input in ["agents", "netsensor"] {
        let h = &fresh["feeds"][input];
        assert_eq!((h["state"].as_str(), h["stale"].as_bool(), h["stale_after_seconds"].as_u64()), (Some("following"), Some(false), Some(900)), "{input}: {h}");
    }
    assert_eq!(fresh["freshness"]["lines"], serde_json::json!([]));
    let stale_now = Timestamp::from_secs(mtime + 1_000).unwrap();
    let stale = live.health(stale_now).unwrap();
    for input in ["agents", "netsensor"] {
        let h = &stale["feeds"][input];
        assert_eq!((h["state"].as_str(), h["stale"].as_bool()), (Some("following"), Some(true)), "{input}: {h}");
    }
    let codes: Vec<(&str, &str)> = stale["freshness"]["lines"]
        .as_array()
        .unwrap()
        .iter()
        .map(|l| (l["code"].as_str().unwrap(), l["name"].as_str().unwrap()))
        .collect();
    assert_eq!(codes, vec![("input_stale", "agents"), ("input_stale", "netsensor")]);
    assert_eq!(spudd::watch_health::feed_stale(&stale["feeds"]), 2);
    // Without a limit nothing is added to the entry.
    let plain = SiteConfig::from_toml_str(&text.replace("stale_after_seconds=900\n", "")).unwrap();
    assert!(plain.feeds().agents.as_ref().unwrap().stale_after_seconds.is_none());
    for bad in [59u64, 604_801u64] {
        assert!(SiteConfig::from_toml_str(&text.replacen("stale_after_seconds=900", &format!("stale_after_seconds={bad}"), 1)).is_err());
    }
}

// ------------------------------------------------------------- whose messages (2026-12-02)

#[derive(Clone, Default)]
struct Recorder(std::rc::Rc<std::cell::RefCell<Vec<spud_notify::message::OutgoingMessage>>>);
impl spud_notify::outbox::Transport for Recorder {
    fn publish(&self, message: &spud_notify::message::OutgoingMessage) -> spud_notify::outbox::PublishOutcome {
        self.0.borrow_mut().push(message.clone());
        spud_notify::outbox::PublishOutcome::Accepted { message_id: None }
    }
}

/// One line of the alert file: a case from another source than the native feeds, at `n` seconds
/// after the tests' clock starts, of rule level `level`.
fn alert_line(n: i64, level: i64) -> String {
    serde_json::json!({"timestamp": 1_800_000_300 + n, "agent": {"id": "002", "name": "host-a.example.org"},
        "rule": {"id": "100743", "level": level, "description": "Machine supplied description"}, "data": {}})
    .to_string()
}

/// The queue's notification rows: event id, severity, test flag.
fn notifications(s: &FlowSetup) -> Vec<(String, String, i64)> {
    let db = spud_store::rusqlite::Connection::open_with_flags(
        s.dir.path().join("shadow-manager-test").join("shadow-queue.sqlite"),
        spud_store::rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
    )
    .unwrap();
    let mut st = db.prepare("SELECT event_id,severity,test_event FROM notifications ORDER BY event_id").unwrap();
    st.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?))).unwrap().map(Result::unwrap).collect()
}

fn event_id_of(line: &str, s: &FlowSetup) -> String {
    let event = spudd::flow_alerts::project(line.trim_end().as_bytes(), &spudd::flow_alerts::Networks::of(s.site.flow()), at(0).as_f64()).unwrap();
    event.get("event_id").unwrap().as_str().unwrap().to_owned()
}

/// No `[publication]` key: exactly the messages before. The one request is the alert-file case's
/// test message, byte for byte, under the trial's title and the test priority; the high flow alert
/// queues nothing; health says the role.
#[test]
fn without_the_key_messages_are_a_trial_s_and_feed_cases_queue_none() {
    let s = FlowSetup::new(FLOW_SITE);
    let high_flow = vertical(0);
    append(&s.path(), &high_flow);
    append(&s.path(), &admin_path(1));
    append(&s.dir.path().join("alerts"), &alert_line(0, 12));
    let fake = Recorder::default();
    let mut l = s.open(0).with_publication_transport(Box::new(fake.clone()));
    l.poll(at(0)).unwrap();
    assert_eq!(hot(&l), 3);
    let rows = notifications(&s);
    assert_eq!(rows.len(), 1, "only the alert-file case: {rows:?}");
    assert!(!rows.iter().any(|r| r.0 == event_id_of(&high_flow, &s)), "the high flow case queues none");
    assert_eq!((rows[0].1.as_str(), rows[0].2), ("high", 1));
    l.upkeep(at(1)).unwrap();
    let sent = fake.0.borrow().clone();
    assert_eq!(sent.len(), 1);
    let reference = &rows[0].0[4..20];
    assert_eq!(
        sent[0],
        spud_notify::message::OutgoingMessage {
            title: "[shadow] SpudGuard review needed",
            priority: "default",
            tags: None,
            body: format!(
                "[TEST] Homelab defense pipeline check. Case {reference}. Controlled canary; not an attack. Phone receipt still needs confirmation."
            )
            .into_bytes(),
        }
    );
    let h = l.health(at(2)).unwrap();
    assert_eq!((h["publication"].as_str(), h["publication_role"].as_str()), (Some("shadow_notify"), Some("trial")));
}

/// `[publication] role = "live"`: the live system's messages. The high flow alert queues a
/// notification under the same rules as the alert-file case (the medium one queues none); the one
/// request batches both with the real text and priority and the live title, and carries nothing of
/// the line itself; health says the role.
#[test]
fn the_live_role_sends_real_messages_and_a_high_feed_case_queues_one() {
    let s = FlowSetup::new(&format!("[publication]\nrole = \"live\"\n{FLOW_SITE}"));
    let high_flow = vertical(0);
    append(&s.path(), &high_flow);
    append(&s.path(), &admin_path(1));
    append(&s.dir.path().join("alerts"), &alert_line(0, 12));
    let fake = Recorder::default();
    let mut l = s.open(0).with_publication_transport(Box::new(fake.clone()));
    l.poll(at(0)).unwrap();
    let rows = notifications(&s);
    assert_eq!(rows.len(), 2, "{rows:?}");
    assert!(rows.iter().all(|r| r.1 == "high" && r.2 == 0), "real, not test: {rows:?}");
    assert!(rows.iter().any(|r| r.0 == event_id_of(&high_flow, &s)));
    l.upkeep(at(1)).unwrap();
    let sent = fake.0.borrow().clone();
    assert_eq!(sent.len(), 1);
    assert_eq!((sent[0].title, sent[0].priority, sent[0].tags), ("SpudGuard: review needed", "high", None));
    let body = String::from_utf8(sent[0].body.clone()).unwrap();
    let refs: Vec<&str> = rows.iter().map(|r| &r.0[4..20]).collect();
    assert_eq!(
        body,
        format!(
            "Homelab defense: 0 critical and 2 high signals need review. These may include older queued signals. \
             AI review may still be pending; this does not confirm an attack. Case refs: {}. All individual records are retained in the console.",
            // In the order the batch takes them; both references, nothing else.
            if body.contains(&format!("Case refs: {}, ", refs[0])) { refs.join(", ") } else { format!("{}, {}", refs[1], refs[0]) }
        )
    );
    for words in ["203.0.113", "192.0.2", "MAIN LAN", "vertical", "host-a", "TEST"] {
        assert!(!body.contains(words), "{words} in {body}");
    }
    assert_eq!(l.health(at(2)).unwrap()["publication_role"], "live");
}

/// A burst cannot beat the outbox's limits: 200 high flow alerts and 200 high alert-file cases in
/// a minute each end as the same bounded number of requests in that minute, and within the
/// outbox's window budget over five minutes.
#[test]
fn a_burst_of_high_feed_cases_sends_no_more_requests_than_other_cases() {
    let requests = |flow: bool| {
        let s = FlowSetup::new(&format!("[publication]\nrole = \"live\"\n{FLOW_SITE}"));
        for i in 0..200 {
            if flow {
                append(&s.path(), &vertical(i));
            } else {
                append(&s.dir.path().join("alerts"), &alert_line(i64::from(i % 60), 12));
            }
        }
        let fake = Recorder::default();
        let mut l = s.open(0).with_publication_transport(Box::new(fake.clone()));
        let mut in_a_minute = 0;
        for t in 0..300 {
            l.poll(at(t)).unwrap();
            l.upkeep(at(t)).unwrap();
            if t == 59 {
                in_a_minute = fake.0.borrow().len();
            }
        }
        let rows = notifications(&s).len();
        (in_a_minute, fake.0.borrow().len(), rows)
    };
    let (flow_minute, flow_five, flow_rows) = requests(true);
    let (other_minute, other_five, other_rows) = requests(false);
    assert!(flow_rows > 24 && other_rows > 24, "more than one batch of each: {flow_rows} {other_rows}");
    assert_eq!(flow_minute, other_minute, "the same bounded number in a minute");
    assert_eq!(flow_minute, 2, "one request, then one more after the outbox's spacing");
    assert!(flow_five <= spud_notify::outbox::RATE_WINDOW_REQUESTS as usize && other_five <= spud_notify::outbox::RATE_WINDOW_REQUESTS as usize, "{flow_five} {other_five}");
}

/// The key is strict, and a live role with nothing to send with is not started.
#[test]
fn the_publication_role_is_strict_and_live_without_a_phone_service_is_refused() {
    use spudd::publication::{Publication, Role, check_role};
    let site = |text: &str| SiteConfig::from_toml_str(&format!("schema=1\n{text}"));
    assert_eq!(site("").unwrap().publication_role(), Role::Trial);
    assert_eq!(site("[publication]\nrole = \"trial\"\n").unwrap().publication_role(), Role::Trial);
    assert_eq!(site("[publication]\nrole = \"live\"\n").unwrap().publication_role(), Role::Live);
    for bad in ["[publication]\nrole = \"loud\"\n", "[publication]\nrole = 1\n", "[publication]\nother = true\n"] {
        assert!(site(bad).is_err(), "{bad}");
    }
    assert_eq!(check_role(Role::Live, &Publication::RecordOnly).unwrap_err().code(), "publication_live_without_config");
    assert!(check_role(Role::Trial, &Publication::RecordOnly).is_ok());
}

/// S13: with the ordinary queue full, a low flow alert waits at the input's position. The
/// look-ahead takes the medium alerts behind it from the reserve until the input's allowance
/// for lower alerts refuses one; it then goes on past the rest of them to a high alert, which
/// has an allowance of its own, instead of stopping at the refusal.
#[test]
fn after_a_feed_only_refusal_the_look_ahead_goes_on_to_the_next_eligible_record() {
    let s = FlowSetup::new(&format!("[feeds]\nnetwork_first = true\nlook_ahead_after_refusal = true\n{FLOW_SITE}"));
    append(
        &s.path(),
        &flow_alert("admin_sweep", "192.0.2.5", 1_800_000_000.0, |a| {
            a.distinct_ports = Some(30);
            a.dst_network = Some("MAIN LAN".into());
            a.dstip = Some("192.0.2.22".into());
        }),
    );
    for i in 0..30 {
        append(&s.path(), &admin_path(i));
    }
    append(&s.path(), &vertical(55));
    let mut l = Live::open(
        LiveOptions {
            source: s.dir.path().join("alerts"),
            state: s.dir.path().join("shadow-manager-test"),
            start: Start::Beginning,
            review: None,
            publication: Default::default(),
            hot_seconds: 21600,
            // Ordinary slots full from the start; the urgent reserve open.
            headroom_events: 9744,
            seal_batch_records: 3,
            pressure: None,
        },
        &s.site,
        "example-collector",
        at(0),
    )
    .unwrap();
    for _ in 0..4 {
        l.poll(at(0)).unwrap();
    }
    assert_eq!(hot(&l), 11, "ten medium ones from their allowance and the high one from its own");
    let h = l.health(at(30)).unwrap();
    assert_eq!(h["feeds"]["flow"]["pause_reason"], "queue_capacity_no_events_accepted");
    // All eleven by the look-ahead: the low alert at the position still waits.
    assert_eq!(h["input_waiting"]["flow"]["urgent_ahead_admitted"], 11);
    assert_eq!(h["feeds"]["flow"]["admitted"], 0);
}

#[test]
fn network_ips_and_flow_alerts_bypass_saturated_ordinary_queue() {
    let dir = tempfile::Builder::new().permissions(fs::Permissions::from_mode(0o700)).tempdir().unwrap();
    let state = dir.path().join("shadow-manager-test");
    fs::create_dir(&state).unwrap();
    fs::set_permissions(&state, fs::Permissions::from_mode(0o700)).unwrap();
    fs::write(dir.path().join("alerts"), "").unwrap();
    let unifi_path = dir.path().join("unifi");
    let flow_path = dir.path().join("flow-alerts.jsonl");
    let text = format!(
        "schema=1\n[feeds]\nnetwork_first = true\n{FLOW_SITE}\n[feeds.unifi]\npath={unifi_path:?}\n[feeds.flow]\npath={flow_path:?}\n"
    );
    let site = SiteConfig::from_toml_str(&text).unwrap();

    // Build a valid UniFi class-200 IPS line (detector_severity = "medium").
    let mut ips_v = spud_proto::strict::parse(UNIFI.as_bytes(), &spud_proto::strict::Limits::EVENT).unwrap();
    let ips_m = ips_v.as_object_mut().unwrap();
    ips_m.insert("signature_id".into(), "200".into());
    ips_m.insert("signature".into(), "Gateway IPS signature detected".into());
    ips_m.insert("category".into(), "ips_detection".into());
    ips_m.insert("action".into(), "detected".into());
    ips_m.insert(
        "ips".into(),
        spud_proto::Value::Object(spud_proto::map_of([
            ("signature_id", spud_proto::Value::from("2010935")),
            ("mapping", spud_proto::Value::from("unresolved")),
        ])),
    );
    ips_m.remove("event_id");
    let ips_id = spud_proto::digest::event_id_for(ips_m);
    ips_m.insert("event_id".into(), ips_id.as_str().into());
    let ips_line = String::from_utf8(spud_proto::canonical::to_vec(&ips_v)).unwrap();

    // Put an ordinary class-0 UniFi line first, then class-200 IPS behind it, plus a medium flow alert.
    append(&unifi_path, &unique(1));
    append(&unifi_path, &ips_line);
    append(&flow_path, &admin_path(0));

    // Set headroom_events so ordinary_full is immediately true while urgent reserve slots stay open.
    let opts = LiveOptions {
        source: dir.path().join("alerts"),
        state,
        start: Start::Beginning,
        review: None,
        publication: Default::default(),
        hot_seconds: 21600,
        headroom_events: 9744,
        seal_batch_records: 3,
        pressure: None,
    };
    let mut live = Live::open(opts, &site, "example-collector", at(0)).unwrap();
    live.poll(at(0)).unwrap();

    // Both the UniFi class-200 IPS (jumped ahead of unique(1)) and the medium flow alert were admitted!
    assert_eq!(hot(&live), 2, "expected IPS class-200 and medium flow alert in urgent reserve");
    let h = live.health(at(0)).unwrap();
    assert_eq!(h["feeds"]["unifi"]["pause_reason"], "queue_capacity_no_events_accepted");
    assert_eq!(h["input_waiting"]["unifi"]["urgent_ahead_admitted"], 1);
    assert_eq!(h["feeds"]["flow"]["admitted"], 1);
}

/// Fill real queue slots with inert, unrelated pending rows. The live poll only
/// admits records in this fixture, so the placeholder bodies never get processed.
fn fill_queue_to(s: &FlowSetup, total: i64) {
    let db = spud_store::rusqlite::Connection::open(s.dir.path().join("shadow-manager-test/shadow-queue.sqlite")).unwrap();
    let current: i64 = db.query_row("SELECT count(*) FROM events", [], |r| r.get(0)).unwrap();
    db.execute(
        "WITH RECURSIVE filler(n) AS (SELECT ?1 UNION ALL SELECT n+1 FROM filler WHERE n+1 < ?2)
         INSERT INTO events(id,body,body_digest,priority,created,updated,state)
         SELECT 'fixture-fill-' || n,'{}','fixture',0,1800000000,1800000000,'pending' FROM filler WHERE n < ?2",
        (current, total),
    ).unwrap();
}

#[test]
fn a_feed_window_refusal_at_the_head_can_spend_the_other_allowance_in_the_shared_reserve() {
    for (window, reason, refused, other) in [
        (30, "feed_urgent_window_limit", vertical as fn(u32) -> String, admin_path as fn(u32) -> String),
        (10, "feed_window_limit", admin_path as fn(u32) -> String, vertical as fn(u32) -> String),
    ] {
        let s = FlowSetup::new(&format!("[feeds]\nnetwork_first = true\nlook_ahead_after_refusal = true\n{FLOW_SITE}"));
        for i in 0..window {
            append(&s.path(), &refused(i));
        }
        let mut live = s.open(0);
        for _ in 0..window.div_ceil(5) {
            live.poll(at(0)).unwrap();
        }
        let before = flow_feed(&live, 0);
        assert_eq!(before["admitted"], window);
        let waiting = refused(window);
        let eligible = other(window + 2);
        append(&s.path(), &waiting);
        append(&s.path(), &refused(window + 1));
        append(&s.path(), &eligible);

        fill_queue_to(&s, 9_999);
        assert_eq!(hot(&live), 9_999);
        live.poll(at(0)).unwrap();
        let after = flow_feed(&live, 0);
        assert_eq!(after["offset"], before["offset"], "{reason}");
        assert_eq!(after["admitted"], window, "{reason}");
        assert_eq!(after["pause_reason"], reason);
        assert_eq!(live.health(at(0)).unwrap()["input_waiting"]["flow"]["urgent_ahead_admitted"], 1);
        assert_eq!(hot(&live), 10_000, "the other allowance took the final slot");
        assert!(live.manager().case(&event_id_of(&eligible, &s)).is_ok());
        assert!(live.manager().case(&event_id_of(&waiting, &s)).is_err());
    }
}

#[test]
fn opted_in_feed_can_admit_a_lower_alert_when_the_head_exhausts_the_urgent_window() {
    let s = FlowSetup::new(&format!("[feeds]\nlook_ahead_after_refusal = true\n{FLOW_SITE}"));
    for i in 0..30 {
        append(&s.path(), &vertical(i));
    }
    let mut live = s.open(0);
    for _ in 0..6 {
        live.poll(at(0)).unwrap();
    }
    let before = flow_feed(&live, 0);
    let lower = admin_path(32);
    append(&s.path(), &vertical(30));
    append(&s.path(), &lower);
    live.poll(at(0)).unwrap();

    let after = flow_feed(&live, 0);
    assert_eq!(after["pause_reason"], "feed_urgent_window_limit");
    assert_eq!(after["offset"], before["offset"]);
    assert_eq!(after["admitted"], 30);
    assert_eq!(live.health(at(0)).unwrap()["input_waiting"]["flow"]["urgent_ahead_admitted"], 1);
    assert!(live.manager().case(&event_id_of(&lower, &s)).is_ok());
}

#[test]
fn network_first_extends_look_ahead_through_line_one_thousand() {
    let s = FlowSetup::new(&format!("[feeds]\nnetwork_first = true\n{FLOW_SITE}"));
    let waiting = flow_alert("admin_sweep", "192.0.2.5", 1_800_000_000.0, |a| {
        a.distinct_ports = Some(30);
        a.dst_network = Some("MAIN LAN".into());
        a.dstip = Some("192.0.2.22".into());
    });
    append(&s.path(), &waiting);
    for _ in 0..998 {
        append(&s.path(), "{");
    }
    let near = vertical(1);
    let far = vertical(2);
    append(&s.path(), &near);
    append(&s.path(), &far);
    let mut live = s.open(0);
    fill_queue_to(&s, 9_744);
    live.poll(at(0)).unwrap();

    let h = flow_feed(&live, 0);
    assert_eq!(h["offset"], 0);
    assert_eq!(h["pause_reason"], "queue_capacity_no_events_accepted");
    assert_eq!(live.health(at(0)).unwrap()["input_waiting"]["flow"]["urgent_ahead_admitted"], 1);
    assert!(live.manager().case(&event_id_of(&near, &s)).is_ok());
    assert!(live.manager().case(&event_id_of(&far, &s)).is_err());
}
