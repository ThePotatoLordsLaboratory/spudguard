//! The gateway's waiting room under one bursting device: real pinned mTLS sessions from real
//! agent spools into the gateway store, with the store drained between rounds as the
//! gateway's maintenance pass does. No sockets.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing, clippy::panic)]
use crate::{
    gateway::{Budgets, Enrollment, Gateway, Registry},
    runtime::Manager,
};
use rcgen::{BasicConstraints, CertificateParams, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair, KeyUsagePurpose};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
use spud_agent::{
    event::{AgentEvent, EventSink, Route, Source},
    spool::SpoolSink,
    uplink::PinnedUplink,
};
use spud_detect::{Id, Level};
use spud_proto::Value;
use spud_wire::{
    ids::AssetId,
    tls::{ManagerPins, SpkiPin},
};
use std::{
    collections::BTreeSet,
    os::unix::fs::PermissionsExt,
    sync::{Arc, Mutex},
};

struct Pki {
    ca: CertificateDer<'static>,
    server: CertificateDer<'static>,
    sk: Vec<u8>,
    /// One client certificate and key per device, all from the one CA.
    clients: Vec<(CertificateDer<'static>, Vec<u8>)>,
}

fn pki(devices: usize) -> Pki {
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
    let clients = (0..devices)
        .map(|_| {
            let ck = KeyPair::generate().unwrap();
            (leaf.signed_by(&ck, &issuer).unwrap().der().clone(), ck.serialize_der())
        })
        .collect();
    Pki { ca: cert.der().clone(), server: server.der().clone(), sk: sk.serialize_der(), clients }
}

fn key(b: &[u8]) -> PrivateKeyDer<'static> {
    PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(b.to_vec()))
}

fn enrollment(client: &CertificateDer<'static>, n: u8) -> Enrollment {
    Enrollment {
        device: SpkiPin::from_cert(client).unwrap().device_id(),
        asset: AssetId::new(format!("fixture-{n}")).unwrap(),
        detector_device: Id([n; 16]),
        enrollment: Id([n.wrapping_add(100); 16]),
        boot: Id([3; 16]),
        target: Id([4; 16]),
        vantage: Id([5; 16]),
        epoch: 1,
        policy: spud_proto::digest::sha256_hex(b"policy"),
        generation: 1,
        sources: ["journal", "audit", "health"].into_iter().map(|s| (s.to_owned(), Level::High)).collect(),
    }
}

fn event(source: Source, n: i64) -> AgentEvent {
    AgentEvent::build(source, Route::RetainOnly, n, spud_proto::map_of([("sequence", Value::from(n))])).unwrap()
}

async fn deliver(g: &Gateway, u: &PinnedUplink, s: &SpoolSink<'_>) -> bool {
    let (a, b) = tokio::io::duplex(65536);
    let hello = s.hello("untrusted-boot", 1, Default::default()).unwrap();
    let (_, sent) = tokio::join!(g.serve(b), u.deliver(a, s, hello, 4));
    sent.is_ok()
}

/// One device delivers 5,000 records at once while four others deliver steadily, with the
/// room shared as for 25 active devices (twenty are enrolled and silent, and keep their
/// reserve). None of the four is ever refused; the bursting device is refused while its room
/// is full and its agent sends the rest again; nothing is lost and the burst arrives in full.
#[tokio::test]
async fn one_device_bursting_five_thousand_records_starves_none_of_four_steady_ones() {
    const BURST: i64 = 5000;
    const STEADY: i64 = 5;
    const ACTIVE: usize = 25;
    let pki = pki(5);
    let enrollments: Vec<Enrollment> = pki.clients.iter().zip(1u8..).map(|((c, _), n)| enrollment(c, n)).collect();
    let root = tempfile::Builder::new().permissions(std::fs::Permissions::from_mode(0o700)).tempdir().unwrap();
    let store = root.path().join("gateway-store");
    std::fs::create_dir(&store).unwrap();
    std::fs::set_permissions(&store, std::fs::Permissions::from_mode(0o700)).unwrap();
    let mut manager = Manager::open_gateway_store(&store).unwrap();
    manager.set_wire_budget(1000, 64 * 1024 * 1024).unwrap();
    manager.set_wire_device_budget(1000).unwrap();
    // The default share for 25 active devices: 16 each.
    let reserve = 16;
    let mut active: BTreeSet<String> = enrollments.iter().map(|e| e.device.to_string()).collect();
    active.extend((0..ACTIVE - 5).map(|n| format!("{n:064x}")));
    assert_eq!(active.len(), ACTIVE);
    manager.set_wire_shares(reserve, active).unwrap();
    let manager = Arc::new(Mutex::new(manager));
    let registry = Arc::new(Registry::from_trusted_enrollments(enrollments.clone()).unwrap());
    let roots = [pki.ca.clone()];
    let gateway =
        Gateway::new(&roots, vec![pki.server.clone()], key(&pki.sk), registry, manager.clone(), Budgets::default()).unwrap();
    let uplinks: Vec<PinnedUplink> = pki
        .clients
        .iter()
        .map(|(client, client_key)| {
            PinnedUplink::new(
                &roots,
                ManagerPins::single(SpkiPin::from_cert(&pki.server).unwrap()),
                vec![client.clone()],
                key(client_key),
                ServerName::try_from("manager.test").unwrap(),
            )
            .unwrap()
        })
        .collect();
    let dirs: Vec<tempfile::TempDir> = (0..5)
        .map(|_| tempfile::Builder::new().permissions(std::fs::Permissions::from_mode(0o700)).tempdir().unwrap())
        .collect();
    let dbs: Vec<spud_store::Db> = dirs.iter().map(|d| spud_agent::state::open_state(d.path(), 1).unwrap()).collect();
    let mut spools: Vec<SpoolSink<'_>> = dbs
        .iter()
        .zip(&enrollments)
        .map(|(db, e)| SpoolSink::new(db, e.device, e.epoch, e.policy.clone(), Default::default()).unwrap())
        .collect();
    // The burst, all at once in the agent's spool.
    for chunk in (1..=BURST).collect::<Vec<_>>().chunks(64) {
        let events: Vec<AgentEvent> = chunk.iter().map(|n| event(Source::Audit, *n)).collect();
        spools[0].admit(&events).unwrap();
    }
    let ids: Vec<String> = enrollments.iter().map(|e| e.device.to_string()).collect();
    let waiting = |m: &Manager, device: &str| -> i64 {
        m.queue.0.db().query_row("SELECT count(*) FROM manager_wire_records WHERE device=?1", [device], |r| r.get(0)).unwrap()
    };
    let (mut rounds, mut burst_refused, mut steady_refused, mut sent) = (0u32, 0u32, 0u32, [0i64; 5]);
    let (mut peak_total, mut peak_burst, mut peak_bytes) = (0i64, 0i64, 0u64);
    while spools[0].offer(Default::default()).unwrap().is_some() {
        rounds += 1;
        assert!(rounds < 400, "the burst must get through");
        // The bursting device first, so it has every chance to take the room.
        if !deliver(&gateway, &uplinks[0], &spools[0]).await {
            burst_refused += 1;
        }
        for i in 1..5 {
            let events: Vec<AgentEvent> = (1..=STEADY).map(|k| event(Source::Journal, sent[i] + k)).collect();
            spools[i].admit(&events).unwrap();
            sent[i] += STEADY;
            if !deliver(&gateway, &uplinks[i], &spools[i]).await {
                steady_refused += 1;
            }
            assert!(spools[i].offer(Default::default()).unwrap().is_none(), "steady device {i} is never held back");
        }
        let mut m = manager.lock().unwrap();
        let usage = m.wire_usage().unwrap();
        peak_total = peak_total.max(usage.records);
        peak_bytes = peak_bytes.max(usage.bytes);
        peak_burst = peak_burst.max(waiting(&m, &ids[0]));
        // One maintenance pass: the consumer has everything exported; at most 256 leave.
        m.drain_wire(i64::MAX, 256, &|_, _, _| true, None).unwrap();
    }
    eprintln!(
        "burst of {BURST} beside four steady devices, room shared as for {ACTIVE} devices (reserve {reserve}): \
         {rounds} rounds, burst refused {burst_refused} times, steady refused {steady_refused} times, \
         peak waiting {peak_total} (bursting device {peak_burst}), peak store {peak_bytes} bytes"
    );
    assert_eq!(steady_refused, 0, "none of the four is refused");
    assert!(burst_refused > 0, "the bursting device was held back (its one source holds only what its device may), not the others");
    assert!(peak_burst <= 1000 - 16 * 24, "the others' reserves were never taken");
    // Nothing lost: every device's cursor is at its last record, and every spool is empty.
    let m = manager.lock().unwrap();
    let cursor = |device: &str| -> i64 {
        m.queue.0.db().query_row("SELECT seq FROM manager_wire_cursors WHERE device=?1", [device], |r| r.get(0)).unwrap()
    };
    assert_eq!(cursor(&ids[0]), BURST, "the burst arrived in full");
    for i in 1..5 {
        assert_eq!(cursor(&ids[i]), sent[i]);
    }
}

/// A device whose one audit source delivers 500 records at once, beside three quiet sources of
/// its own and four steady devices, with the room shared as for five active devices. Its one
/// source may use what its device may use, so the burst is not refused: an audit source on a real
/// machine was refused at 128 waiting records with the device's share unused. The steady devices
/// are never refused and nothing is lost.
#[tokio::test]
async fn one_source_may_use_its_devices_whole_share() {
    const BURST: i64 = 500;
    let pki = pki(5);
    let mut enrollments: Vec<Enrollment> = pki.clients.iter().zip(1u8..).map(|((c, _), n)| enrollment(c, n)).collect();
    enrollments[0].sources =
        ["journal", "audit", "tail", "fim", "health"].into_iter().map(|s| (s.to_owned(), Level::High)).collect();
    let root = tempfile::Builder::new().permissions(std::fs::Permissions::from_mode(0o700)).tempdir().unwrap();
    let store = root.path().join("gateway-store");
    std::fs::create_dir(&store).unwrap();
    std::fs::set_permissions(&store, std::fs::Permissions::from_mode(0o700)).unwrap();
    let mut manager = Manager::open_gateway_store(&store).unwrap();
    manager.set_wire_budget(1000, 64 * 1024 * 1024).unwrap();
    manager.set_wire_device_budget(1000).unwrap();
    // The default share for five active devices: 45 each; the burster may have 900 - 4 * 45 = 720.
    let reserve = 45;
    let active: BTreeSet<String> = enrollments.iter().map(|e| e.device.to_string()).collect();
    manager.set_wire_shares(reserve, active).unwrap();
    let manager = Arc::new(Mutex::new(manager));
    let registry = Arc::new(Registry::from_trusted_enrollments(enrollments.clone()).unwrap());
    let roots = [pki.ca.clone()];
    let gateway =
        Gateway::new(&roots, vec![pki.server.clone()], key(&pki.sk), registry, manager.clone(), Budgets::default()).unwrap();
    let uplinks: Vec<PinnedUplink> = pki
        .clients
        .iter()
        .map(|(client, client_key)| {
            PinnedUplink::new(
                &roots,
                ManagerPins::single(SpkiPin::from_cert(&pki.server).unwrap()),
                vec![client.clone()],
                key(client_key),
                ServerName::try_from("manager.test").unwrap(),
            )
            .unwrap()
        })
        .collect();
    let dirs: Vec<tempfile::TempDir> = (0..5)
        .map(|_| tempfile::Builder::new().permissions(std::fs::Permissions::from_mode(0o700)).tempdir().unwrap())
        .collect();
    let dbs: Vec<spud_store::Db> = dirs.iter().map(|d| spud_agent::state::open_state(d.path(), 1).unwrap()).collect();
    let mut spools: Vec<SpoolSink<'_>> = dbs
        .iter()
        .zip(&enrollments)
        .map(|(db, e)| SpoolSink::new(db, e.device, e.epoch, e.policy.clone(), Default::default()).unwrap())
        .collect();
    let mut n = 0i64;
    for source in [Source::Tail, Source::Fim, Source::Journal] {
        let events: Vec<AgentEvent> = (0..3).map(|_| { n += 1; event(source, n) }).collect();
        spools[0].admit(&events).unwrap();
    }
    for chunk in (1..=BURST).collect::<Vec<_>>().chunks(64) {
        let events: Vec<AgentEvent> = chunk.iter().map(|k| event(Source::Audit, 1000 + *k)).collect();
        spools[0].admit(&events).unwrap();
    }
    let ids: Vec<String> = enrollments.iter().map(|e| e.device.to_string()).collect();
    let (mut rounds, mut refused, mut steady_refused, mut sent) = (0u32, 0u32, 0u32, [0i64; 5]);
    while spools[0].offer(Default::default()).unwrap().is_some() {
        rounds += 1;
        assert!(rounds < 20, "the burst must get through");
        if !deliver(&gateway, &uplinks[0], &spools[0]).await {
            refused += 1;
        }
        for i in 1..5 {
            let events: Vec<AgentEvent> = (1..=5).map(|k| event(Source::Journal, sent[i] + k)).collect();
            spools[i].admit(&events).unwrap();
            sent[i] += 5;
            if !deliver(&gateway, &uplinks[i], &spools[i]).await {
                steady_refused += 1;
            }
        }
    }
    eprintln!("burst of {BURST} and 9 quiet records of one device, five active devices: {rounds} rounds, refused {refused}, steady refused {steady_refused}");
    assert_eq!((refused, steady_refused), (0, 0), "no refusal while the device's allowance has room");
    let m = manager.lock().unwrap();
    let count = |device: &str, source: &str| -> i64 {
        m.queue
            .0
            .db()
            .query_row("SELECT count(*) FROM manager_wire_records WHERE device=?1 AND source=?2", [device, source], |r| r.get(0))
            .unwrap()
    };
    assert_eq!((count(&ids[0], "audit"), count(&ids[0], "tail"), count(&ids[0], "fim"), count(&ids[0], "journal")), (BURST, 3, 3, 3));
    for i in 1..5 {
        assert_eq!(count(&ids[i], "journal"), sent[i], "nothing lost on steady device {i}");
    }
}

#[test]
fn two_bursting_sources_of_one_device_split_its_allowance_and_quiet_ones_keep_a_floor() {
    use crate::durable::{SOURCE_FLOOR, source_share};
    use std::collections::BTreeMap;
    let counts = |list: &[(&str, i64)]| -> BTreeMap<String, i64> { list.iter().map(|(k, v)| ((*k).to_owned(), *v)).collect() };
    // Alone: the whole allowance (health records are not counted; a source with none waiting
    // holds no place).
    assert_eq!(source_share(720, "audit", &counts(&[("audit", 300), ("health", 2)])), 720);
    // Two quiet sources with 3 and 8 waiting are kept their floors; the burster gets the rest.
    assert_eq!(source_share(720, "audit", &counts(&[("audit", 300), ("tail", 3), ("fim", 7)])), 720 - (SOURCE_FLOOR - 3) - (SOURCE_FLOOR - 7));
    // Two bursting sources split what is left after a quiet source's floor.
    assert_eq!(source_share(720, "audit", &counts(&[("audit", 300), ("journal", 300), ("tail", 7)])), 359);
    assert_eq!(source_share(720, "journal", &counts(&[("audit", 300), ("journal", 300), ("tail", 2)])), (720 - 6) / 2);
    // A source below its floor is never held back, however small the allowance.
    assert_eq!(source_share(4, "tail", &counts(&[("audit", 4)])), 4.min(SOURCE_FLOOR));
    assert_eq!(source_share(1, "tail", &counts(&[])), 1);
}

/// Three active devices with the default share (75 each), the consumer stopped. Device A sends
/// as much as it can, health records then ordinary ones, or ordinary ones then health records.
/// Either way the other two can still store their whole reserve: B in ordinary records, C in
/// health records (a device within its reserve can always store health records).
async fn others_keep_their_reserve(health_first: bool) {
    const RESERVE: i64 = 75;
    let pki = pki(3);
    let enrollments: Vec<Enrollment> = pki.clients.iter().zip(1u8..).map(|((c, _), n)| enrollment(c, n)).collect();
    let root = tempfile::Builder::new().permissions(std::fs::Permissions::from_mode(0o700)).tempdir().unwrap();
    let store = root.path().join("gateway-store");
    std::fs::create_dir(&store).unwrap();
    std::fs::set_permissions(&store, std::fs::Permissions::from_mode(0o700)).unwrap();
    let mut manager = Manager::open_gateway_store(&store).unwrap();
    manager.set_wire_budget(1000, 64 * 1024 * 1024).unwrap();
    manager.set_wire_device_budget(1000).unwrap();
    manager.set_wire_shares(RESERVE, enrollments.iter().map(|e| e.device.to_string()).collect()).unwrap();
    let manager = Arc::new(Mutex::new(manager));
    let registry = Arc::new(Registry::from_trusted_enrollments(enrollments.clone()).unwrap());
    let roots = [pki.ca.clone()];
    let gateway =
        Gateway::new(&roots, vec![pki.server.clone()], key(&pki.sk), registry, manager.clone(), Budgets::default()).unwrap();
    let uplinks: Vec<PinnedUplink> = pki
        .clients
        .iter()
        .map(|(client, client_key)| {
            PinnedUplink::new(
                &roots,
                ManagerPins::single(SpkiPin::from_cert(&pki.server).unwrap()),
                vec![client.clone()],
                key(client_key),
                ServerName::try_from("manager.test").unwrap(),
            )
            .unwrap()
        })
        .collect();
    let dirs: Vec<tempfile::TempDir> = (0..3)
        .map(|_| tempfile::Builder::new().permissions(std::fs::Permissions::from_mode(0o700)).tempdir().unwrap())
        .collect();
    let dbs: Vec<spud_store::Db> = dirs.iter().map(|d| spud_agent::state::open_state(d.path(), 1).unwrap()).collect();
    let mut spools: Vec<SpoolSink<'_>> = dbs
        .iter()
        .zip(&enrollments)
        .map(|(db, e)| SpoolSink::new(db, e.device, e.epoch, e.policy.clone(), Default::default()).unwrap())
        .collect();
    let admit = |spool: &mut SpoolSink<'_>, source: Source, from: i64, n: i64| {
        for chunk in (from..from + n).collect::<Vec<_>>().chunks(64) {
            let events: Vec<AgentEvent> = chunk.iter().map(|k| event(source, *k)).collect();
            spool.admit(&events).unwrap();
        }
    };
    // Device A: with the old rules, 750 health records and then 250 ordinary ones filled the
    // store; or the 750 ordinary records its allowance holds and then 250 health records.
    if health_first {
        admit(&mut spools[0], Source::Health, 1, 750);
        admit(&mut spools[0], Source::Journal, 751, 250);
    } else {
        admit(&mut spools[0], Source::Journal, 1, 750);
        admit(&mut spools[0], Source::Health, 751, 250);
    }
    let mut refused = false;
    for _ in 0..100 {
        if spools[0].offer(Default::default()).unwrap().is_none() {
            break;
        }
        if !deliver(&gateway, &uplinks[0], &spools[0]).await {
            refused = true;
            break;
        }
    }
    assert!(refused, "device A is held back before it has sent everything");
    // B and C each send their reserve, of either kind.
    admit(&mut spools[1], Source::Journal, 1, RESERVE);
    admit(&mut spools[2], Source::Health, 1, RESERVE);
    for i in 1..3 {
        for _ in 0..10 {
            if spools[i].offer(Default::default()).unwrap().is_none() {
                break;
            }
            assert!(deliver(&gateway, &uplinks[i], &spools[i]).await, "device {i} is refused within its reserve");
        }
        assert!(spools[i].offer(Default::default()).unwrap().is_none(), "device {i} stored its whole reserve");
    }
    let m = manager.lock().unwrap();
    let count = |device: &Enrollment, source: &str| -> i64 {
        m.queue
            .0
            .db()
            .query_row(
                "SELECT count(*) FROM manager_wire_records WHERE device=?1 AND source=?2",
                [device.device.to_string(), source.to_owned()],
                |r| r.get(0),
            )
            .unwrap()
    };
    assert_eq!(count(&enrollments[1], "journal"), RESERVE);
    assert_eq!(count(&enrollments[2], "health"), RESERVE);
    // A's health records stop at their own cap (its reserve here), whatever came first.
    assert!(count(&enrollments[0], "health") <= RESERVE, "{}", count(&enrollments[0], "health"));
    if !health_first {
        assert_eq!(count(&enrollments[0], "journal"), 750, "A's own allowance is not reduced");
    }
}

#[tokio::test]
async fn health_records_first_cannot_take_the_other_devices_reserves() {
    others_keep_their_reserve(true).await;
}

#[tokio::test]
async fn ordinary_records_first_cannot_take_the_other_devices_reserves() {
    others_keep_their_reserve(false).await;
}

/// The gateway's store may grow to its configured byte budget: SQLite's own page limit is the
/// budget plus a margin, never the queue's 32 MiB, at which a store full of kept digests once
/// refused every write that needed a new page.
#[test]
fn the_stores_page_limit_follows_the_configured_budget() {
    let dir = tempfile::Builder::new().permissions(std::fs::Permissions::from_mode(0o700)).tempdir().unwrap();
    let store = dir.path().join("gateway-store");
    std::fs::create_dir(&store).unwrap();
    std::fs::set_permissions(&store, std::fs::Permissions::from_mode(0o700)).unwrap();
    let mut manager = Manager::open_gateway_store(&store).unwrap();
    let limit = |m: &Manager| -> (i64, i64) {
        let db = m.queue.0.db();
        (
            db.pragma_query_value(None, "max_page_count", |r| r.get(0)).unwrap(),
            db.pragma_query_value(None, "page_size", |r| r.get(0)).unwrap(),
        )
    };
    let (pages, page) = limit(&manager);
    assert_eq!(pages * page, 1028 * 1024 * 1024, "as opened: the largest budget a gateway may be given, and the margin");
    manager.set_wire_budget(1000, 64 * 1024 * 1024).unwrap();
    let (pages, page) = limit(&manager);
    assert_eq!(pages * page, 68 * 1024 * 1024, "the budget and the margin above it");
    // A budget below the queue's limit never puts the page limit below the queue's.
    manager.set_wire_budget(1000, 1024 * 1024).unwrap();
    let (pages, page) = limit(&manager);
    assert_eq!(pages * page, 32 * 1024 * 1024);

    // A store that has grown past the queue's 32 MiB, inside its budget, opens again. (Rows of
    // a table of the test's own stand for the digest rows that made the real store grow.)
    manager.set_wire_budget(1000, 64 * 1024 * 1024).unwrap();
    {
        let db = manager.queue.0.db();
        db.execute_batch("CREATE TABLE test_filler(n INTEGER PRIMARY KEY, body BLOB NOT NULL)").unwrap();
        let body = vec![7u8; 4000];
        db.execute_batch("BEGIN").unwrap();
        for n in 0..9_000 {
            db.execute("INSERT INTO test_filler VALUES(?1,?2)", spud_store::rusqlite::params![n, body]).unwrap();
        }
        db.execute_batch("COMMIT").unwrap();
    }
    let (_, page) = limit(&manager);
    let used: i64 = manager.queue.0.db().pragma_query_value(None, "page_count", |r| r.get(0)).unwrap();
    assert!(used * page > 33 * 1024 * 1024, "{used} pages");
    drop(manager);
    let mut again = Manager::open_gateway_store(&store).unwrap();
    again.set_wire_budget(1000, 64 * 1024 * 1024).unwrap();
    let (pages, page) = limit(&again);
    assert_eq!(pages * page, 68 * 1024 * 1024);
    // A budget the store has already outgrown leaves the limit at the store's size: nothing is
    // lost, and admission's own check refuses new records.
    again.set_wire_budget(1000, 1024 * 1024).unwrap();
    let (pages, _) = limit(&again);
    assert_eq!(pages, used);
}


/// A gateway store, its gateway and one agent uplink per device, without sockets.
struct Rig {
    _root: tempfile::TempDir,
    store: std::path::PathBuf,
    enrollments: Vec<Enrollment>,
    manager: Arc<Mutex<Manager>>,
    gateway: Gateway,
    uplinks: Vec<PinnedUplink>,
    _dirs: Vec<tempfile::TempDir>,
    dbs: Vec<spud_store::Db>,
}

fn private_dir() -> tempfile::TempDir {
    tempfile::Builder::new().permissions(std::fs::Permissions::from_mode(0o700)).tempdir().unwrap()
}

fn rig(devices: usize, epoch: i64) -> Rig {
    let pki = pki(devices);
    let enrollments: Vec<Enrollment> = pki
        .clients
        .iter()
        .zip(1u8..)
        .map(|((c, _), n)| Enrollment { epoch, ..enrollment(c, n) })
        .collect();
    let root = private_dir();
    let store = root.path().join("gateway-store");
    std::fs::create_dir(&store).unwrap();
    std::fs::set_permissions(&store, std::fs::Permissions::from_mode(0o700)).unwrap();
    let mut manager = Manager::open_gateway_store(&store).unwrap();
    manager.set_wire_budget(1000, 64 * 1024 * 1024).unwrap();
    manager.set_wire_device_budget(1000).unwrap();
    let manager = Arc::new(Mutex::new(manager));
    let registry = Arc::new(Registry::from_trusted_enrollments(enrollments.clone()).unwrap());
    let roots = [pki.ca.clone()];
    let gateway =
        Gateway::new(&roots, vec![pki.server.clone()], key(&pki.sk), registry, manager.clone(), Budgets::default()).unwrap();
    let uplinks = pki
        .clients
        .iter()
        .map(|(client, client_key)| {
            PinnedUplink::new(
                &roots,
                ManagerPins::single(SpkiPin::from_cert(&pki.server).unwrap()),
                vec![client.clone()],
                key(client_key),
                ServerName::try_from("manager.test").unwrap(),
            )
            .unwrap()
        })
        .collect();
    let dirs: Vec<tempfile::TempDir> = (0..devices).map(|_| private_dir()).collect();
    let dbs = dirs.iter().map(|d| spud_agent::state::open_state(d.path(), 1).unwrap()).collect();
    Rig { _root: root, store, enrollments, manager, gateway, uplinks, _dirs: dirs, dbs }
}

impl Rig {
    fn spools(&self) -> Vec<SpoolSink<'_>> {
        self.dbs
            .iter()
            .zip(&self.enrollments)
            .map(|(db, e)| SpoolSink::new(db, e.device, e.epoch, e.policy.clone(), Default::default()).unwrap())
            .collect()
    }
    fn id(&self, i: usize) -> String {
        self.enrollments[i].device.to_string()
    }
}

fn admit(spool: &mut SpoolSink<'_>, source: Source, numbers: std::ops::RangeInclusive<i64>) {
    for chunk in numbers.collect::<Vec<_>>().chunks(64) {
        let events: Vec<AgentEvent> = chunk.iter().map(|n| event(source, *n)).collect();
        spool.admit(&events).unwrap();
    }
}

/// Every event an agent spool would send, in sequence order, taken from a spool of its own
/// (a twin of the device's agent) by offering and acknowledging it to the end.
fn twin_events(e: &Enrollment, source: Source, numbers: std::ops::RangeInclusive<i64>) -> Vec<spud_wire::msg::WireEvent> {
    let dir = private_dir();
    let db = spud_agent::state::open_state(dir.path(), 1).unwrap();
    let mut spool = SpoolSink::new(&db, e.device, e.epoch, e.policy.clone(), Default::default()).unwrap();
    admit(&mut spool, source, numbers);
    let mut out = Vec::new();
    while let Some(batch) = spool.offer(Default::default()).unwrap() {
        let last = batch.last_seq();
        out.extend(batch.events);
        spool
            .acknowledge(&spud_wire::msg::CommitAck {
                stream: spud_wire::ids::StreamName::new("telemetry").unwrap(),
                epoch: e.epoch,
                committed_through: last,
                accepted: 0,
                duplicates: 0,
            })
            .unwrap();
    }
    out
}

/// A batch of the given events, renumbered from `first` on (the records are unchanged).
fn batch(e: &Enrollment, events: &[spud_wire::msg::WireEvent], first: i64) -> spud_wire::msg::Data {
    let events = events.iter().zip(first..).map(|(w, seq)| spud_wire::msg::WireEvent { seq, ..w.clone() }).collect();
    spud_wire::msg::Data::new(e.device, e.epoch, spud_wire::ids::StreamName::new("telemetry").unwrap(), e.policy.clone(), events)
        .unwrap()
}

/// Tombstones per device id, from the table itself.
fn tombstones(m: &Manager) -> std::collections::BTreeMap<String, i64> {
    let db = m.queue.0.db();
    let mut st = db
        .prepare("SELECT t.device,count(*) FROM manager_wire_drained d JOIN manager_wire_drained_through t ON t.peer=d.peer GROUP BY t.device")
        .unwrap();
    st.query_map([], |r| Ok((r.get(0)?, r.get(1)?))).unwrap().map(Result::unwrap).collect()
}

fn pages(m: &Manager) -> i64 {
    m.queue.0.db().pragma_query_value(None, "page_count", |r| r.get(0)).unwrap()
}

fn failed_requests(m: &Manager) -> i64 {
    m.queue
        .0
        .db()
        .query_row("SELECT coalesce((SELECT count FROM manager_wire_failures WHERE code='failed_requests'),0)", [], |r| r.get(0))
        .unwrap()
}

/// Drain everything the store lets go (the newest record stays), one pass of at most 256
/// records at a time as the gateway does, and check after each pass that no device holds
/// more tombstones than its window.
fn drain_all(m: &mut Manager) -> u32 {
    let mut passes = 0;
    loop {
        let done = m.drain_wire(i64::MAX, 256, &|_, _, _| true, None).unwrap();
        if done.records == 0 {
            return passes;
        }
        passes += 1;
        assert!(!done.capped);
        for (device, n) in tombstones(m) {
            assert!(n <= crate::durable::DRAINED_WINDOW, "{device}: {n} tombstones");
        }
    }
}

/// Three devices deliver 10,000 records each through real sessions, with the store drained
/// between rounds as the gateway's maintenance pass does. After every drain no device holds
/// more tombstones than its window, and once the windows are full the store's page count
/// stops growing: freed pages are used again.
#[tokio::test]
async fn tombstones_stay_within_their_window_over_a_long_run() {
    const PER_DEVICE: i64 = 10_000;
    const ROUND: i64 = 250;
    let rig = rig(3, 1);
    let mut spools = rig.spools();
    let mut sent = 0;
    let mut page_trace = Vec::new();
    while sent < PER_DEVICE {
        for (i, spool) in spools.iter_mut().enumerate() {
            admit(spool, Source::Journal, sent + 1..=sent + ROUND);
            for _ in 0..4 {
                if spool.offer(Default::default()).unwrap().is_none() {
                    break;
                }
                assert!(deliver(&rig.gateway, &rig.uplinks[i], spool).await, "device {i} refused");
            }
            assert!(spool.offer(Default::default()).unwrap().is_none(), "device {i} delivered its round");
        }
        sent += ROUND;
        let mut m = rig.manager.lock().unwrap();
        drain_all(&mut m);
        page_trace.push(pages(&m));
    }
    let m = rig.manager.lock().unwrap();
    let kept = tombstones(&m);
    eprintln!("tombstones kept {kept:?}; page count by round {page_trace:?}");
    assert_eq!(kept.len(), 3);
    assert!(kept.values().all(|n| *n == crate::durable::DRAINED_WINDOW), "{kept:?}");
    for i in 0..3 {
        let cursor: i64 = m
            .queue
            .0
            .db()
            .query_row("SELECT seq FROM manager_wire_cursors WHERE device=?1", [rig.id(i)], |r| r.get(0))
            .unwrap();
        assert_eq!(cursor, PER_DEVICE, "device {i} delivered everything");
    }
    // The windows are full after about 1,024 records a device (round 5); from round 10 on the
    // store keeps its size: 30,000 kept tombstones would have taken about 8 MiB more.
    let settled = page_trace[9];
    let last = *page_trace.last().unwrap();
    assert!(last <= settled + 8, "the store kept growing: {page_trace:?}");
}

/// One device's records 1..=1,300 have left the store but the newest; its window holds
/// 276..=1,299. Inside it a resend is judged exactly as before; further back it is refused,
/// whatever its body, and nothing is stored.
#[tokio::test]
async fn a_resend_inside_the_window_is_judged_as_before_and_one_beyond_it_is_refused() {
    let rig = rig(1, 1);
    let e = rig.enrollments[0].clone();
    let mut spools = rig.spools();
    let mut sent = 0;
    while sent < 1_300 {
        admit(&mut spools[0], Source::Audit, sent + 1..=sent + 260);
        sent += 260;
        while spools[0].offer(Default::default()).unwrap().is_some() {
            assert!(deliver(&rig.gateway, &rig.uplinks[0], &spools[0]).await);
        }
        drain_all(&mut rig.manager.lock().unwrap());
    }
    let same = twin_events(&e, Source::Audit, 1..=1_300);
    let other = twin_events(&e, Source::Journal, 1_000_001..=1_001_300);
    let mut m = rig.manager.lock().unwrap();
    assert_eq!(tombstones(&m).get(&rig.id(0)), Some(&crate::durable::DRAINED_WINDOW));
    assert_eq!(m.wire_usage().unwrap().records, 1, "the newest record stays");
    let usage = |m: &Manager| (m.wire_usage().unwrap().records, failed_requests(m));
    let before = usage(&m);

    // The last batch again, drained and stored: a duplicate, nothing stored.
    let ack = m.verified_commit(&e, &batch(&e, &same[1_280..], 1_281)).unwrap();
    assert_eq!((ack.accepted, ack.duplicates, ack.committed_through), (0, 20, 1_300));
    // The oldest sequences the window still holds: duplicates too.
    let ack = m.verified_commit(&e, &batch(&e, &same[275..339], 276)).unwrap();
    assert_eq!((ack.accepted, ack.duplicates), (0, 64));
    assert_eq!(usage(&m), before);
    // The same sequences with different bodies: a conflict, as before.
    let refused = m.verified_commit(&e, &batch(&e, &other[1_280..1_290], 1_281)).unwrap_err();
    assert_eq!(refused.code(), "wire_replay_conflict");
    // A new sequence reusing the event id of a drained record inside the window: refused as
    // before.
    let refused = m.verified_commit(&e, &batch(&e, &same[1_289..1_290], 1_301)).unwrap_err();
    assert_eq!(refused.code(), "verified_detector_refusal");
    assert_eq!(usage(&m), (before.0, before.1 + 2));

    // From one sequence before the window on: refused with its own code, whatever the body,
    // and nothing is stored or acknowledged.
    for (events, first) in [(&same[274..338], 275), (&same[..64], 1), (&other[..5], 1)] {
        let refused = m.verified_commit(&e, &batch(&e, events, first)).unwrap_err();
        assert_eq!(refused.code(), "wire_replay_beyond_window");
    }
    assert_eq!(usage(&m), (before.0, before.1 + 5));
    let cursor: i64 = m.queue.0.db().query_row("SELECT seq FROM manager_wire_cursors", [], |r| r.get(0)).unwrap();
    assert_eq!(cursor, 1_300);
    // The next record in order is still stored.
    let next = twin_events(&e, Source::Audit, 1_301..=1_301);
    let ack = m.verified_commit(&e, &batch(&e, &next, 1_301)).unwrap();
    assert_eq!((ack.accepted, ack.committed_through), (1, 1_301));
}

/// A store as the live gateway's was found: three devices, about 44,000 tombstones each
/// (1,000 of an older epoch), floors and counts matching, written in SQL. It opens and
/// validates, keeps storing and draining, and is brought down to its windows within seven
/// drains, at most 20,000 tombstones each.
#[test]
fn a_store_with_an_older_builds_tombstones_opens_and_is_pruned_within_seven_drains() {
    const HISTORY: i64 = 43_000;
    let rig = rig(3, 2);
    let mut spools = rig.spools();
    {
        let mut m = rig.manager.lock().unwrap();
        for (spool, e) in spools.iter().zip(&rig.enrollments) {
            let hello = spool.hello("untrusted-boot", 1, Default::default()).unwrap();
            m.verified_hello(e, &hello).unwrap();
        }
        let history: Vec<(String, i64, i64, i64)> = (0..3).map(|i| (rig.id(i), 2, 1_000, HISTORY)).collect();
        m.test_add_drained_history(&history).unwrap();
        assert_eq!(tombstones(&m).values().sum::<i64>(), 3 * (HISTORY + 1_000));
        assert_eq!(m.drain_usage().unwrap().drained, 3 * 44_000);
    }
    // It opens again: every check of an open passes.
    *rig.manager.lock().unwrap() = Manager::open_gateway_store(&rig.store).unwrap();
    let mut m = rig.manager.lock().unwrap();
    m.set_wire_budget(1000, 64 * 1024 * 1024).unwrap();
    m.set_wire_device_budget(1000).unwrap();
    let mut next = HISTORY;
    let mut drains = 0;
    let mut removed = 0;
    loop {
        // One batch a device after the history, then one drain.
        for (spool, e) in spools.iter_mut().zip(&rig.enrollments) {
            admit(spool, Source::Journal, next - HISTORY + 1..=next - HISTORY + 64);
            let events = spool.offer(Default::default()).unwrap().unwrap().events;
            let ack = m.verified_commit(e, &batch(e, &events, next + 1)).unwrap();
            assert_eq!((ack.accepted, ack.committed_through), (64, next + 64));
            spool
                .acknowledge(&spud_wire::msg::CommitAck { committed_through: next - HISTORY + 64, epoch: e.epoch, ..ack })
                .unwrap();
        }
        next += 64;
        let started = std::time::Instant::now();
        let done = m.drain_wire(i64::MAX, 256, &|_, _, _| true, None).unwrap();
        drains += 1;
        removed += done.pruned;
        eprintln!("drain {drains}: {} records left, {} tombstones deleted in {:?}", done.records, done.pruned, started.elapsed());
        assert!(done.records > 0);
        assert!(i64::from(done.pruned) <= crate::durable::PRUNE_PER_DRAIN);
        if !done.capped {
            break;
        }
        assert!(drains < 7, "pruned within seven drains");
    }
    assert_eq!(drains, 7);
    let kept = tombstones(&m);
    assert!(kept.values().all(|n| *n <= crate::durable::DRAINED_WINDOW), "{kept:?}");
    let older: i64 =
        m.queue.0.db().query_row("SELECT count(*) FROM manager_wire_drained WHERE epoch<2", [], |r| r.get(0)).unwrap();
    assert_eq!(older, 0, "every tombstone of the older epoch is gone");
    assert_eq!(i64::from(removed) + kept.values().sum::<i64>(), 3 * 44_000 + i64::from(drains) * 3 * 64 - 1);
    drop(m);
    // And it opens again after pruning.
    let again = Manager::open_gateway_store(&rig.store).unwrap();
    assert_eq!(tombstones(&again), kept);
}

/// Every row of every table, for comparing a store before and after a failed transaction.
fn fingerprint(m: &Manager) -> Vec<String> {
    let db = m.queue.0.db();
    let mut names: Vec<String> = db
        .prepare("SELECT name FROM sqlite_master WHERE type='table' ORDER BY name")
        .unwrap()
        .query_map([], |r| r.get(0))
        .unwrap()
        .map(Result::unwrap)
        .collect();
    names.retain(|n| !n.starts_with("sqlite_"));
    let mut out = Vec::new();
    for name in names {
        let mut st = db.prepare(&format!("SELECT * FROM \"{name}\"")).unwrap();
        let columns = st.column_count();
        let mut rows = st.query([]).unwrap();
        while let Some(row) = rows.next().unwrap() {
            let values: Vec<String> =
                (0..columns).map(|i| format!("{:?}", row.get_ref(i).unwrap())).collect();
            out.push(format!("{name}: {}", values.join("|")));
        }
    }
    out.sort();
    out
}

/// Pruning is part of the drain's one transaction: a failure after the old tombstones are
/// deleted and before the commit leaves the store exactly as it was, and the next drain
/// does it all.
#[test]
fn a_drain_that_fails_after_pruning_leaves_the_store_as_it_was() {
    let rig = rig(1, 1);
    let e = rig.enrollments[0].clone();
    let spools = rig.spools();
    let mut m = rig.manager.lock().unwrap();
    let hello = spools[0].hello("untrusted-boot", 1, Default::default()).unwrap();
    m.verified_hello(&e, &hello).unwrap();
    m.test_add_drained_history(&[(rig.id(0), 1, 0, 5_000)]).unwrap();
    let events = twin_events(&e, Source::Journal, 1..=64);
    m.verified_commit(&e, &batch(&e, &events, 5_001)).unwrap();
    let before = fingerprint(&m);
    let refused = m.drain_wire(i64::MAX, 256, &|_, _, _| true, Some(crate::durable::DrainFault::BeforeCommit)).unwrap_err();
    assert_eq!(refused.code(), "wire_drain_fault");
    assert_eq!(fingerprint(&m), before, "nothing of the failed drain is left");
    assert_eq!(tombstones(&m).get(&rig.id(0)), Some(&5_000));
    let done = m.drain_wire(i64::MAX, 256, &|_, _, _| true, None).unwrap();
    assert_eq!((done.records, done.pruned, done.capped), (63, 5_063 - 1_024, false));
    assert_eq!(tombstones(&m).get(&rig.id(0)), Some(&crate::durable::DRAINED_WINDOW));
}

/// A retained batch is retried from the same sequence after reconnect. A health-only
/// backlog must advance even when the advertised retry limit is below the original frame.
#[tokio::test]
async fn refused_health_backlog_drains_through_smaller_retry_frames() {
    let pki = pki(2);
    let peers: Vec<_> = pki.clients.iter().zip(1..).map(|((cert, _), n)| enrollment(cert, n)).collect();
    let dir = tempfile::Builder::new().permissions(std::fs::Permissions::from_mode(0o700)).tempdir().unwrap();
    let store = dir.path().join("gateway-store");
    std::fs::create_dir(&store).unwrap();
    std::fs::set_permissions(&store, std::fs::Permissions::from_mode(0o700)).unwrap();
    let mut manager = Manager::open_gateway_store(&store).unwrap();
    let mut active: BTreeSet<String> = peers.iter().map(|peer| peer.device.to_string()).collect();
    active.extend((0..15).map(|n| format!("{n:064x}")));
    manager.set_wire_shares(16, active).unwrap();
    let manager = Arc::new(Mutex::new(manager));
    let registry = Arc::new(Registry::from_trusted_enrollments(peers.clone()).unwrap());
    let roots = [pki.ca.clone()];
    let gateway =
        Gateway::new(&roots, vec![pki.server.clone()], key(&pki.sk), registry, manager.clone(), Budgets::default())
            .unwrap();
    let dirs: Vec<_> = (0..2)
        .map(|_| tempfile::Builder::new().permissions(std::fs::Permissions::from_mode(0o700)).tempdir().unwrap())
        .collect();
    let dbs: Vec<_> = dirs.iter().map(|d| spud_agent::state::open_state(d.path(), 1).unwrap()).collect();
    let mut spools: Vec<_> = dbs
        .iter()
        .zip(&peers)
        .map(|(db, e)| SpoolSink::new(db, e.device, 1, e.policy.clone(), Default::default()).unwrap())
        .collect();
    let uplinks: Vec<_> = pki
        .clients
        .iter()
        .map(|(cert, k)| {
            PinnedUplink::new(
                &roots,
                ManagerPins::single(SpkiPin::from_cert(&pki.server).unwrap()),
                vec![cert.clone()],
                key(k),
                ServerName::try_from("manager.test").unwrap(),
            )
            .unwrap()
        })
        .collect();
    spools[0].admit(&(1..=64).map(|n| event(Source::Health, n)).collect::<Vec<_>>()).unwrap();
    assert!(!deliver(&gateway, &uplinks[0], &spools[0]).await);
    assert_eq!(spools[0].offer(Default::default()).unwrap().unwrap().events.len(), 64);
    for round in 1..=5 {
        spools[1].admit(&[event(Source::Journal, round)]).unwrap();
        assert!(deliver(&gateway, &uplinks[1], &spools[1]).await);
        let (a, b) = tokio::io::duplex(65536);
        let hello = spools[0].hello("fixture", 1, Default::default()).unwrap();
        let server = async {
            let peer = gateway.handshake(b, std::time::Duration::from_secs(5)).await.unwrap();
            gateway.session_with_batch_limit(peer, crate::gateway_listen::retry_frame_records(16, 1000)).await
        };
        let (outcome, sent) = tokio::join!(server, uplinks[0].deliver(a, &spools[0], hello, 4));
        assert_eq!(sent.unwrap(), 1, "the sensor records the acknowledged frame as progress");
        if round < 5 {
            assert_eq!(outcome.unwrap_err().code(), "manager_admission_full");
        } else {
            outcome.unwrap();
        }
        assert_eq!(spools[0].hello("fixture", 1, Default::default()).unwrap().streams[0].acked_through, (round * 15).min(64));
        let mut m = manager.lock().unwrap();
        m.drain_wire(i64::MAX, 256, &|_, _, _| true, None).unwrap();
    }
    assert!(spools[0].offer(Default::default()).unwrap().is_none());
    assert_eq!(spools[0].hello("fixture", 1, Default::default()).unwrap().streams[0].acked_through, 64);
}
