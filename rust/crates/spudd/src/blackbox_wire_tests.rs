//! The box's records through the real gateway (B-1, B-4): a real sensor supervisor, real pinned
//! mTLS sessions into a gateway store whose drain runs between sessions as the maintenance pass
//! does. No sockets, no network.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing, clippy::panic)]
use crate::{
    blackbox_pull::PullInbox,
    gateway::{Budgets, Enrollment, Gateway, Registry},
    runtime::Manager,
};
use rcgen::{BasicConstraints, CertificateParams, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair, KeyUsagePurpose};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
use spud_agent::{
    spool::SpoolSink,
    supervisor::{Cancellation, Config, DeliveryMode, Kind, SourceConfig, Supervisor},
    uplink::PinnedUplink,
};
use spud_detect::{Id, Level};
use spud_wire::{
    ids::AssetId,
    tls::{ManagerPins, SpkiPin},
};
use std::{
    net::Ipv4Addr,
    os::unix::fs::PermissionsExt,
    path::Path,
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, Ordering::Relaxed},
    },
    time::Duration,
};

struct Pki {
    ca: CertificateDer<'static>,
    server: CertificateDer<'static>,
    sk: Vec<u8>,
    client: CertificateDer<'static>,
    ck: Vec<u8>,
}

fn pki() -> Pki {
    let mut ca = CertificateParams::new(Vec::<String>::new()).unwrap();
    ca.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::DigitalSignature];
    let key = KeyPair::generate().unwrap();
    let cert = ca.self_signed(&key).unwrap();
    let issuer = Issuer::new(ca, key);
    let mut leaf = CertificateParams::new(vec!["manager.test".into()]).unwrap();
    leaf.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    leaf.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth, ExtendedKeyUsagePurpose::ClientAuth];
    let sk = KeyPair::generate().unwrap();
    let server = leaf.signed_by(&sk, &issuer).unwrap();
    let ck = KeyPair::generate().unwrap();
    let client = leaf.signed_by(&ck, &issuer).unwrap();
    Pki {
        ca: cert.der().clone(),
        server: server.der().clone(),
        sk: sk.serialize_der(),
        client: client.der().clone(),
        ck: ck.serialize_der(),
    }
}

fn key(b: &[u8]) -> PrivateKeyDer<'static> {
    PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(b.to_vec()))
}

fn private_dir() -> tempfile::TempDir {
    tempfile::Builder::new().permissions(std::fs::Permissions::from_mode(0o700)).tempdir().unwrap()
}

/// `with_box`: enrolled for the box's records and its copies (`blackbox`, `pull`), as a
/// manager of this build is once the box is set up; without, as an older manager enrols.
fn enrollment(p: &Pki, with_box: bool) -> Enrollment {
    let mut sources: Vec<&str> = vec!["health", "net"];
    if with_box {
        sources.extend(["blackbox", "pull"]);
    }
    Enrollment {
        device: SpkiPin::from_cert(&p.client).unwrap().device_id(),
        asset: AssetId::new("fixture-box").unwrap(),
        detector_device: Id([7; 16]),
        enrollment: Id([8; 16]),
        boot: Id([3; 16]),
        target: Id([4; 16]),
        vantage: Id([5; 16]),
        epoch: 1,
        policy: spud_proto::digest::sha256_hex(b"policy"),
        generation: 1,
        sources: sources.into_iter().map(|s| (s.to_owned(), Level::High)).collect(),
    }
}

/// One gateway store, opened once, behind gateways of either kind: `current` is a manager of
/// this build with the box set up (pull inbox configured, enrolled for the box); otherwise an
/// older manager's view (no pull inbox, not enrolled for the box).
struct Rig {
    p: Pki,
    _root: tempfile::TempDir,
    inbox: tempfile::TempDir,
    manager: Arc<Mutex<Manager>>,
}

impl Rig {
    fn new() -> Self {
        let p = pki();
        let root = private_dir();
        let store = root.path().join("gateway-store");
        std::fs::create_dir(&store).unwrap();
        std::fs::set_permissions(&store, std::fs::Permissions::from_mode(0o700)).unwrap();
        let manager = Arc::new(Mutex::new(Manager::open_gateway_store(&store).unwrap()));
        Self { p, _root: root, inbox: private_dir(), manager }
    }
    fn gateway(&self, current: bool) -> Gateway {
        self.gateway_as(enrollment(&self.p, current), current)
    }
    /// `pulls`: whether this manager has the pull inbox, and so states that it stores box records.
    fn gateway_as(&self, e: Enrollment, pulls: bool) -> Gateway {
        let registry = Arc::new(Registry::from_trusted_enrollments(vec![e]).unwrap());
        let g = Gateway::new(
            std::slice::from_ref(&self.p.ca),
            vec![self.p.server.clone()],
            key(&self.p.sk),
            registry,
            self.manager.clone(),
            Budgets::default(),
        )
        .unwrap();
        if pulls { g.with_pulls(Arc::new(PullInbox::new(self.inbox.path().to_path_buf()))) } else { g }
    }
    fn uplink(&self) -> PinnedUplink {
        PinnedUplink::new(
            std::slice::from_ref(&self.p.ca),
            ManagerPins::single(SpkiPin::from_cert(&self.p.server).unwrap()),
            vec![self.p.client.clone()],
            key(&self.p.ck),
            ServerName::try_from("manager.test").unwrap(),
        )
        .unwrap()
    }
    /// The (source, data) of every record the gateway stores now.
    fn stored(&self) -> Vec<(String, spud_proto::Value)> {
        let m = self.manager.lock().unwrap();
        let mut st = m.queue.0.db().prepare("SELECT source, body FROM manager_wire_records ORDER BY rowid").unwrap();
        st.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, Vec<u8>>(1)?)))
            .unwrap()
            .map(|r| {
                let (s, b) = r.unwrap();
                (s, data_of(&b))
            })
            .collect()
    }
    /// One maintenance pass: everything is exported; every record but the newest leaves.
    fn drain(&self) {
        self.manager.lock().unwrap().drain_wire(i64::MAX, 256, &|_, _, _| true, None).unwrap();
    }
}

fn data_of(body: &[u8]) -> spud_proto::Value {
    let v = spud_proto::strict::parse(body, &spud_proto::strict::Limits::EVENT).unwrap();
    v.get("body").and_then(|b| b.get("data")).or_else(|| v.get("data")).cloned().unwrap_or(v)
}

fn kind(d: &spud_proto::Value) -> &str {
    d.get("kind").and_then(spud_proto::Value::as_str).unwrap_or("")
}

const HDR: &str = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n";

fn tcp_line(l: Ipv4Addr, lp: u16, r: Ipv4Addr, rp: u16, st: u8) -> String {
    let hex = |ip: Ipv4Addr| format!("{:08X}", u32::from_ne_bytes(ip.octets()));
    format!(
        "   0: {}:{:04X} {}:{:04X} {:02X} 00000000:00000000 00:00000000 00000000  1000        0 12345\n",
        hex(l),
        lp,
        hex(r),
        rp,
        st
    )
}

/// A listening socket only: nothing changes, the box stays quiet.
fn quiet_tcp() -> String {
    let mut t = String::from(HDR);
    t.push_str(&tcp_line(Ipv4Addr::UNSPECIFIED, 22, Ipv4Addr::UNSPECIFIED, 0, 0x0A));
    t
}

/// The quiet table plus one connection to the watched port (an alert) and one routine.
fn alert_tcp() -> String {
    let mut t = quiet_tcp();
    t.push_str(&tcp_line(Ipv4Addr::new(192, 0, 2, 10), 41000, Ipv4Addr::new(198, 51, 100, 20), 443, 0x01));
    t.push_str(&tcp_line(Ipv4Addr::new(192, 0, 2, 10), 41001, Ipv4Addr::new(198, 51, 100, 21), 4444, 0x01));
    t
}

/// The fixture's `now` (milliseconds, never negative here) as the recording clock's reading.
fn clock_ms(now: i64) -> u64 {
    u64::try_from(now).expect("fixture time is not negative")
}

struct Sensor {
    state: tempfile::TempDir,
    proc_net: tempfile::TempDir,
    sup: Supervisor,
    box_on: bool,
    /// The recorder's clock, moved with the fixture's `now`: recorder pacing reads this clock,
    /// not the tick timestamp, so the fixture advances both (as `tests/manager_wire.rs` does).
    recording_ms: Arc<AtomicU64>,
}

impl Sensor {
    fn new(box_on: bool, now: i64, e: &Enrollment) -> Self {
        let state = private_dir();
        let proc_net = private_dir();
        std::fs::write(proc_net.path().join("tcp"), quiet_tcp()).unwrap();
        let cfg = Config {
            state_dir: state.path().into(),
            device: e.device.to_string(),
            epoch: e.epoch,
            policy_digest: e.policy.as_str().into(),
            sources: vec![SourceConfig {
                id: "net".into(),
                kind: Kind::NetConn,
                path: None,
                expected_uid: 0,
                boot_id: String::new(),
                root: None,
                root_id: String::new(),
                interval_ms: 1000, idle_look_ms: None,
                record_baseline_and_closing: false,
                hash_content: false,
                argv_mode: Default::default(),
                message_text: Vec::new(),
                line_text: false,
                detect: true,
                extra_roots: Vec::new(),
                from_start: false,
                coalesce_seconds: 0,
                box_exec: false,
                secret_watch: None,
                product_logins: Vec::new(),
                journal_reader: Default::default(),
                delivery: if box_on { DeliveryMode::Blackbox } else { DeliveryMode::default() },
                watch_ports: vec![4444],
                fanout_hosts: 0,
                fanout_ports: 0,
            }],
            uplink: None,
            tick_ms: 1000,
            max_records: 16,
            max_bytes: 256 * 1024,
            turn: Default::default(),
            spool: Default::default(),
            blackbox: box_on.then(|| spud_agent::blackbox::BlackboxConfig {
                min_free_bytes: spud_agent::blackbox::MIN_MIN_FREE_BYTES,
                ..Default::default()
            }),
            keep_local: Vec::new(),
            config_sha256: "03".repeat(32),
        };
        let mut sup = Supervisor::open(cfg, now, Default::default()).unwrap();
        sup.set_net_conn_proc_dir("net", proc_net.path().to_path_buf()).unwrap();
        let recording_ms = Arc::new(AtomicU64::new(clock_ms(now)));
        let reader = Arc::clone(&recording_ms);
        sup.set_recording_clock(Box::new(move || Duration::from_millis(reader.load(Relaxed))));
        Self { state, proc_net, sup, box_on, recording_ms }
    }
    fn tick(&mut self, now: i64) {
        self.recording_ms.store(clock_ms(now), Relaxed);
        self.sup.tick(now, &Cancellation::default()).unwrap();
    }
    fn set_tcp(&self, table: &str) {
        std::fs::write(self.proc_net.path().join("tcp"), table).unwrap();
    }
    /// (source, data) of every record waiting in the sensor's spool.
    fn queued(&self) -> Vec<(String, spud_proto::Value)> {
        let mut st = self.sup.db().prepare("SELECT source, body FROM spool ORDER BY seq").unwrap();
        st.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, Vec<u8>>(1)?)))
            .unwrap()
            .map(|r| {
                let (s, b) = r.unwrap();
                (s, data_of(&b))
            })
            .collect()
    }
    /// One session as the sensor's runtime makes it: version 3 offered, and the state folder
    /// passed, exactly when the box is on. `version2_only` stands for an older manager, which
    /// answers version 2: the session is not offered version 3 at all.
    async fn upload(&self, g: &Gateway, u: &PinnedUplink, e: &Enrollment, version2_only: bool) -> (bool, bool) {
        let db = spud_agent::state::open_state(self.state.path(), 1).unwrap();
        let spool = SpoolSink::new(&db, e.device, e.epoch, e.policy.clone(), Default::default()).unwrap();
        let offer = self.box_on && !version2_only;
        let hello = spool.hello_with_versions("boot-1", 1, Default::default(), offer).unwrap();
        let (a, b) = tokio::io::duplex(65536);
        let (srv, cli) =
            tokio::join!(g.serve(b), u.deliver_with_pull(a, &spool, hello, 8, self.box_on.then_some(self.state.path())));
        let drained = spool.offer(Default::default()).unwrap().is_none();
        if let Err(e) = &srv {
            eprintln!("gateway: {}", e.code());
        }
        if let Err(e) = &cli {
            eprintln!("sensor: {e:?}");
        }
        (srv.is_ok() && cli.is_ok(), drained)
    }
}

/// Every counter the short health record carries at its largest: with the box's value in it,
/// that record is over its 1,024 bytes, so the value goes up as its own control record.
fn crowd(db: &spud_store::rusqlite::Connection) {
    for name in ["latches_retired", "source_failures", "health_admission_failures", "uplink_attempt_failures"]
        .into_iter()
        .chain(spud_agent::health::TIME_COUNTERS)
        .chain(spud_agent::health::NATIVE_JOURNAL_COUNTERS.map(|c| c.0))
    {
        spud_agent::state::bump(db, name, u64::MAX).unwrap();
    }
}

fn tables(path: &Path) -> Vec<String> {
    let db = spud_agent::state::open_state(path, 1).unwrap();
    let mut st = db.prepare("SELECT name FROM sqlite_master WHERE type='table' ORDER BY name").unwrap();
    st.query_map([], |r| r.get(0)).unwrap().map(Result::unwrap).collect()
}

fn box_rows(rows: &[(String, spud_proto::Value)]) -> usize {
    rows.iter().filter(|(s, _)| s == "blackbox" || s == "pull").count()
}

/// B-1: a quiet box's heartbeat, sent as its own record because the short health record has no
/// room, passes the real gateway's admission in four separate uploads with the store drained
/// between them: the box's value is the same each time (nothing happened), the records are
/// not. Then a live alert is acknowledged and stored.
#[tokio::test]
async fn a_quiet_box_heartbeat_passes_gateway_admission_across_uploads_and_drains_then_an_alert_is_acknowledged() {
    let rig = Rig::new();
    let (g, u, e) = (rig.gateway(true), rig.uplink(), enrollment(&rig.p, true));
    let mut t = 1_000;
    let mut s = Sensor::new(true, t, &e);
    crowd(s.sup.db());
    s.tick(t);
    // The first session carries the manager's statement that it stores box records.
    assert_eq!(s.upload(&g, &u, &e, false).await, (true, true));
    assert!(spud_agent::blackbox::peer_supported(s.sup.db()).unwrap());
    let mut values = Vec::new();
    let mut numbers = Vec::new();
    for round in 0..4 {
        t += 61_000;
        s.tick(t);
        let queued = s.queued();
        let alone: Vec<&spud_proto::Value> = queued
            .iter()
            .filter(|(src, d)| src == "blackbox" && kind(d) == spud_agent::blackbox::HEARTBEAT_KIND)
            .map(|(_, d)| d)
            .collect();
        assert_eq!(alone.len(), 1, "round {round}: the fallback branch: {queued:?}");
        assert!(queued.iter().any(|(src, d)| src == "health" && d.get("bb").is_none()), "{queued:?}");
        values.push(alone[0].get("bb").cloned().unwrap());
        numbers.push(alone[0].get("n").and_then(spud_proto::Value::as_u64).unwrap());
        let before = rig.stored().len();
        assert_eq!(s.upload(&g, &u, &e, false).await, (true, true), "round {round}: admitted and acknowledged");
        let stored = rig.stored();
        assert!(
            stored[before..]
                .iter()
                .any(|(src, d)| src == "blackbox" && kind(d) == spud_agent::blackbox::HEARTBEAT_KIND),
            "round {round}: {stored:?}"
        );
        rig.drain();
    }
    // Nothing happened in the box: the same value each time, under its own number.
    assert!(values.windows(2).all(|w| w[0] == w[1]), "{values:?}");
    assert!(numbers.windows(2).all(|w| w[1] == w[0] + 1), "{numbers:?}");
    // A live alert after that is acknowledged and stored.
    s.set_tcp(&alert_tcp());
    t += 1_000;
    s.tick(t);
    assert_eq!(s.upload(&g, &u, &e, false).await, (true, true));
    let stored = rig.stored();
    assert!(stored.iter().any(|(src, d)| src == "net" && kind(d) == "net_watch_port"), "{stored:?}");
    assert!(!stored.iter().any(|(_, d)| kind(d) == "net_conn_new"), "routine stays in the box");
}

/// B-4: a box enabled on a sensor whose manager has not set the box up (no pull inbox, not
/// enrolled for the box), and one whose manager answers version 2: no box record, seal, loss
/// or heartbeat is ever queued or sent, and ordinary records are acknowledged.
#[tokio::test]
async fn a_box_enabled_against_an_older_manager_never_blocks_ordinary_upload() {
    for version2_only in [false, true] {
        let rig = Rig::new();
        let (g, u, e) = (rig.gateway(false), rig.uplink(), enrollment(&rig.p, false));
        let mut t = 1_000;
        let mut s = Sensor::new(true, t, &e);
        crowd(s.sup.db());
        for round in 0..3 {
            s.tick(t);
            assert_eq!(box_rows(&s.queued()), 0, "{version2_only} {round}");
            assert_eq!(s.upload(&g, &u, &e, version2_only).await, (true, true), "{version2_only} {round}");
            assert!(!spud_agent::blackbox::peer_supported(s.sup.db()).unwrap());
            t += 61_000;
        }
        s.set_tcp(&alert_tcp());
        s.tick(t);
        assert_eq!(s.upload(&g, &u, &e, version2_only).await, (true, true));
        let stored = rig.stored();
        assert!(stored.iter().any(|(src, d)| src == "net" && kind(d) == "net_watch_port"), "{stored:?}");
        assert!(stored.iter().any(|(src, _)| src == "health"), "{stored:?}");
        assert_eq!(box_rows(&stored), 0, "{stored:?}");
        // The box itself keeps recording: the routine record is in it.
        let b = s.sup.blackbox_mut().unwrap().summary();
        assert!(b.records + b.buffered_records >= 2, "{b:?}");
    }
}

/// B-4, rolling upgrade with the box off: a sensor of this build with the box off, against a
/// manager of either kind, offers only versions 1 and 2, delivers ordinary records, and makes
/// none of the box's tables.
#[tokio::test]
async fn a_rolling_upgrade_with_the_box_off_changes_nothing() {
    for current in [false, true] {
        let rig = Rig::new();
        let (g, u, e) = (rig.gateway(current), rig.uplink(), enrollment(&rig.p, current));
        let mut s = Sensor::new(false, 1_000, &e);
        s.tick(1_000);
        s.set_tcp(&alert_tcp());
        s.tick(2_000);
        assert_eq!(s.upload(&g, &u, &e, false).await, (true, true), "{current}");
        let stored = rig.stored();
        assert!(stored.iter().any(|(src, d)| src == "net" && kind(d) == "net_watch_port"), "{stored:?}");
        assert!(stored.iter().any(|(src, d)| src == "net" && kind(d) == "net_conn_new"), "the box off streams all");
        assert_eq!(box_rows(&stored), 0);
        let made = tables(s.state.path());
        assert!(!made.iter().any(|t| t.starts_with("blackbox")), "{current}: {made:?}");
        assert!(!s.state.path().join(spud_agent::blackbox::BLACKBOX_DIR).exists());
    }
}

/// B-4, rollback with the box on: box records queued for a manager that stores them; the
/// manager is rolled back before they leave (same store and enrollment, older answer). The next session withdraws them, renumbers what
/// follows so the stream stays contiguous, and delivers every ordinary record; no box record
/// reaches the older manager, and none is queued again while it serves.
#[tokio::test]
async fn a_manager_rollback_with_the_box_on_withdraws_box_records_and_delivers_the_rest() {
    let rig = Rig::new();
    let u = rig.uplink();
    let mut t = 1_000;
    let (new_g, new_e) = (rig.gateway(true), enrollment(&rig.p, true));
    let mut s = Sensor::new(true, t, &new_e);
    crowd(s.sup.db());
    s.tick(t);
    assert_eq!(s.upload(&new_g, &u, &new_e, false).await, (true, true));
    // Box records and an alert, interleaved, wait for the next session.
    t += 61_000;
    s.tick(t);
    s.set_tcp(&alert_tcp());
    t += 1_000;
    s.tick(t);
    let queued = s.queued();
    assert!(box_rows(&queued) >= 1, "{queued:?}");
    let ordinary = queued.len() - box_rows(&queued);
    assert!(queued.iter().any(|(src, d)| src == "net" && kind(d) == "net_watch_port"));
    // Rolled back: the same store and enrollment, served by a manager that has no pull inbox and
    // never says it stores box records (as an older build answers).
    let (old_g, old_e) = (rig.gateway_as(new_e.clone(), false), new_e.clone());
    let before = rig.stored().len();
    assert_eq!(s.upload(&old_g, &u, &old_e, false).await, (true, true));
    let stored = rig.stored();
    assert_eq!(stored.len() - before, ordinary, "every ordinary record, nothing else: {stored:?}");
    assert_eq!(box_rows(&stored[before..]), 0);
    assert!(stored.iter().any(|(src, d)| src == "net" && kind(d) == "net_watch_port"));
    assert!(!spud_agent::blackbox::peer_supported(s.sup.db()).unwrap());
    let withdrawn = spud_agent::state::counter(s.sup.db(), "box_rows_withdrawn").unwrap();
    assert!(withdrawn >= 1, "{withdrawn}");
    // While the older manager serves, nothing of the box is queued again.
    for _ in 0..2 {
        t += 61_000;
        s.tick(t);
        assert_eq!(box_rows(&s.queued()), 0);
        assert_eq!(s.upload(&old_g, &u, &old_e, false).await, (true, true));
    }
}
