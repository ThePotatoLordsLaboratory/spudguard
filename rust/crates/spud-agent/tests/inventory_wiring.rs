//! Inventory/listener collectors wired into the supervisor: off unless
//! configured, bounded per turn, isolated on failure, safe across restart.
#![forbid(unsafe_code)]
use spud_agent::{
    state,
    supervisor::{Cancellation, Config, Kind, SourceConfig, Supervisor},
};
use spud_proto::Value;
use std::{os::unix::fs::PermissionsExt, path::Path};

fn private() -> tempfile::TempDir {
    tempfile::Builder::new().permissions(std::fs::Permissions::from_mode(0o700)).tempdir().unwrap()
}
fn file(p: &Path, b: &[u8]) {
    std::fs::write(p, b).unwrap();
    std::fs::set_permissions(p, std::fs::Permissions::from_mode(0o600)).unwrap();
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
        interval_ms: 300_000,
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
fn tail(p: &Path) -> SourceConfig {
    SourceConfig { interval_ms: 1000, ..source(p, "tail", Kind::Tail) }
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
/// Inventory fragments in spool order.
fn fragments(s: &Supervisor) -> Vec<Value> {
    let mut st = s.db().prepare("SELECT body FROM spool WHERE source='inventory' ORDER BY seq").unwrap();
    st.query_map([], |r| r.get::<_, Vec<u8>>(0))
        .unwrap()
        .map(|r| {
            let v = spud_proto::strict::parse(&r.unwrap(), &spud_proto::strict::Limits::EVENT).unwrap();
            v.get("body").unwrap().get("data").unwrap().get("inventory").unwrap().clone()
        })
        .collect()
}
fn kind(v: &Value) -> String {
    v.get("change").unwrap().get("kind").unwrap().as_str().unwrap().to_owned()
}
fn ctx<'a>(v: &'a Value, k: &str) -> &'a str {
    v.get("context").unwrap().get(k).unwrap().as_str().unwrap()
}
fn status(s: &Supervisor, id: &str) -> String {
    s.db().query_row("SELECT status FROM endpoint_sources WHERE id=?1", [id], |r| r.get(0)).unwrap()
}
fn tick(s: &mut Supervisor, n: i64) {
    s.tick(n, &Cancellation::default()).unwrap();
}
fn packages(n: usize) -> Vec<u8> {
    (0..n).map(|i| format!("pkg{i}\t1.{i}-1\tamd64\t-\t-\n")).collect::<String>().into_bytes()
}

#[test]
fn inventory_is_off_unless_configured() {
    let input = private();
    let dir = private();
    let t = input.path().join("log");
    file(&t, b"line\n");
    // An export exists but no inventory source names it: nothing reads it.
    file(&input.path().join("packages.tsv"), &packages(3));
    let mut s = Supervisor::open(config(dir.path(), vec![tail(&t)]), 0, Default::default()).unwrap();
    for n in 0..3 {
        tick(&mut s, n * 1000);
    }
    assert!(fragments(&s).is_empty());
    assert_eq!(state::counter(s.db(), "inventory_census_complete").unwrap(), 0);
}

#[test]
fn package_census_full_then_delta_bounded_per_turn() {
    let input = private();
    let dir = private();
    let p = input.path().join("packages.tsv");
    file(&p, &packages(200));
    let make = || config(dir.path(), vec![source(&p, "pkgs", Kind::InventoryDeb)]);
    let mut s = Supervisor::open(make(), 0, Default::default()).unwrap();
    // 200 rows at <=128 rows per turn: the census spans turns, 1 s apart.
    tick(&mut s, 0);
    let first = fragments(&s).len();
    assert!(first <= 130, "one turn emitted {first}");
    assert_eq!(state::counter(s.db(), "inventory_census_complete").unwrap(), 0);
    for n in 1..4 {
        tick(&mut s, n * 1000);
    }
    let f = fragments(&s);
    assert_eq!(kind(&f[0]), "begin");
    assert!(f[0].get("change").unwrap().get("base_digest").unwrap().is_null());
    assert_eq!(f.iter().filter(|v| kind(v) == "upsert").count(), 200);
    assert_eq!(kind(f.last().unwrap()), "complete");
    assert_eq!(ctx(&f[0], "ecosystem"), "deb");
    assert_eq!(ctx(&f[0], "census_id"), "c1");
    assert_eq!(state::counter(s.db(), "inventory_census_complete").unwrap(), 1);
    // Not due again before the census period.
    let before = f.len();
    tick(&mut s, 10_000);
    assert_eq!(fragments(&s).len(), before);
    // One package changes: the next census is a delta against the base.
    let mut text = packages(200);
    text.extend_from_slice(b"newpkg\t2\tamd64\t-\t-\n");
    file(&p, &text);
    for n in 0..8 {
        tick(&mut s, 400_000 + n * 1000);
    }
    let f = fragments(&s);
    let second: Vec<_> = f[before..].to_vec();
    assert_eq!(kind(&second[0]), "begin");
    assert!(!second[0].get("change").unwrap().get("base_digest").unwrap().is_null());
    assert_eq!(second.iter().filter(|v| kind(v) == "upsert").count(), 1);
    assert_eq!(kind(second.last().unwrap()), "complete");
    assert_eq!(ctx(&second[0], "census_id"), "c2");
}

#[test]
fn listener_snapshot_carries_explicit_namespace_label() {
    let input = private();
    let dir = private();
    let p = input.path().join("listeners.tsv");
    file(&p, b"tcp\t443\twildcard\t-\nudp\t53\tloopback\tdns\n");
    let mut l = source(&p, "listen", Kind::Listeners);
    l.root_id = "ns-web".into();
    let mut s = Supervisor::open(config(dir.path(), vec![l]), 0, Default::default()).unwrap();
    tick(&mut s, 0);
    let f = fragments(&s);
    assert_eq!(f.iter().filter(|v| kind(v) == "upsert").count(), 2);
    assert_eq!(kind(f.last().unwrap()), "complete");
    assert_eq!(ctx(&f[0], "ecosystem"), "listeners");
    assert_eq!(ctx(&f[0], "namespace"), "ns-web");
    // Without a label the namespace stays unknown, never inferred.
    let dir2 = private();
    let mut s = Supervisor::open(
        config(dir2.path(), vec![source(&p, "listen", Kind::Listeners)]),
        0,
        Default::default(),
    )
    .unwrap();
    tick(&mut s, 0);
    assert_eq!(ctx(&fragments(&s)[0], "namespace"), "unknown");
}

#[test]
fn failing_inventory_source_is_recorded_and_isolated() {
    let input = private();
    let dir = private();
    let t = input.path().join("log");
    file(&t, b"a\nb\n");
    let bad = input.path().join("bad.tsv");
    file(&bad, b"not\ta\tpackage\n");
    let missing = input.path().join("absent.tsv");
    let good = input.path().join("listeners.tsv");
    file(&good, b"tcp\t22\tprivate\t-\n");
    let make = || {
        config(
            dir.path(),
            vec![
                tail(&t),
                source(&bad, "bad", Kind::InventoryDeb),
                source(&missing, "gone", Kind::InventoryRpm),
                source(&good, "listen", Kind::Listeners),
            ],
        )
    };
    let mut s = Supervisor::open(make(), 0, Default::default()).unwrap();
    for n in 0..6 {
        tick(&mut s, n * 1000);
    }
    // The tail and the healthy listener source carried on.
    assert_eq!(spud_agent::tail::health(s.db(), "tail").unwrap().offset, 4);
    assert_eq!(status(&s, "tail"), "ok");
    assert_eq!(status(&s, "listen"), "ok");
    // Each failure is recorded in health state and as an Unknown census.
    assert_eq!(status(&s, "bad"), "inventory_unknown");
    assert_eq!(status(&s, "gone"), "inventory_unknown");
    assert!(state::counter(s.db(), "source_failures").unwrap() >= 2);
    let reasons: Vec<String> = fragments(&s)
        .iter()
        .filter(|v| kind(v) == "unknown")
        .map(|v| v.get("change").unwrap().get("reason").unwrap().as_str().unwrap().to_owned())
        .collect();
    assert!(reasons.contains(&"malformed".to_owned()), "{reasons:?}");
    assert!(reasons.contains(&"absent".to_owned()), "{reasons:?}");
    assert!(state::latches(s.db()).unwrap().contains(&"source_incomplete".to_owned()));
}

#[test]
fn unsafe_export_owner_mode_is_a_failed_source() {
    let input = private();
    let dir = private();
    let p = input.path().join("packages.tsv");
    file(&p, &packages(2));
    std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o666)).unwrap();
    let mut s =
        Supervisor::open(config(dir.path(), vec![source(&p, "pkgs", Kind::InventoryDeb)]), 0, Default::default())
            .unwrap();
    tick(&mut s, 0);
    let f = fragments(&s);
    assert_eq!(f.iter().filter(|v| kind(v) == "upsert").count(), 0);
    assert_eq!(f.last().unwrap().get("change").unwrap().get("reason").unwrap().as_str(), Some("source_failed"));
}

#[test]
fn inventory_config_is_explicit_and_bounded() {
    let input = private();
    let dir = private();
    let p = input.path().join("x.tsv");
    let ok = config(dir.path(), vec![source(&p, "pkgs", Kind::InventoryDeb)]);
    assert!(ok.validate().is_ok());
    let mut fast = source(&p, "pkgs", Kind::InventoryDeb);
    fast.interval_ms = 60_000;
    assert!(config(dir.path(), vec![fast]).validate().is_err());
    let mut ns_on_packages = source(&p, "pkgs", Kind::InventoryDeb);
    ns_on_packages.root_id = "ns1".into();
    assert!(config(dir.path(), vec![ns_on_packages]).validate().is_err());
    let mut no_path = source(&p, "pkgs", Kind::Listeners);
    no_path.path = None;
    assert!(config(dir.path(), vec![no_path]).validate().is_err());
    let mut rooted = source(&p, "pkgs", Kind::Listeners);
    rooted.root = Some(input.path().into());
    assert!(config(dir.path(), vec![rooted]).validate().is_err());
}

#[test]
fn restart_mid_census_abandons_prefix_and_sends_one_full_census() {
    let input = private();
    let dir = private();
    let p = input.path().join("packages.tsv");
    file(&p, &packages(300));
    let make = || config(dir.path(), vec![source(&p, "pkgs", Kind::InventoryDeb)]);
    let mut s = Supervisor::open(make(), 0, Default::default()).unwrap();
    tick(&mut s, 0);
    let prefix = fragments(&s).len();
    assert!(prefix > 0 && prefix < 300);
    drop(s); // stop mid-census
    let mut s = Supervisor::open(make(), 1000, Default::default()).unwrap();
    for n in 1..10 {
        tick(&mut s, n * 1000);
    }
    let f = fragments(&s);
    // The abandoned prefix has no Complete; the new census is c2 and full.
    let c1: Vec<_> = f.iter().filter(|v| ctx(v, "census_id") == "c1").collect();
    let c2: Vec<_> = f.iter().filter(|v| ctx(v, "census_id") == "c2").collect();
    assert_eq!(c1.len(), prefix);
    assert!(c1.iter().all(|v| kind(v) != "complete"));
    assert!(c2[0].get("change").unwrap().get("base_digest").unwrap().is_null());
    assert_eq!(c2.iter().filter(|v| kind(v) == "upsert").count(), 300);
    assert_eq!(c2.iter().filter(|v| kind(v) == "complete").count(), 1);
    // Per-census sequences are contiguous from zero: no duplicate or hole.
    for (i, v) in c2.iter().enumerate() {
        assert_eq!(v.get("sequence").unwrap().as_u64(), Some(i as u64));
    }
}
