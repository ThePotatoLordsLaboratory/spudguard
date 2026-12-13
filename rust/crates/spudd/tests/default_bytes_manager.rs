//! Nothing new by default, the manager's side: a manager configured without any of the box's
//! settings (no pull inbox, no clear key) and a sensor that offers versions 1 and 2 only
//! exchange the same bytes as the build before the box (HEAD 61be1c82): the same HELLO_ACK and
//! COMMIT_ACK, the same stored records, the same tables and files in the manager's state. The
//! digest was taken from that build by running this same file there (it uses only what both
//! builds have); `SPUD_DEFAULT_BYTES_OUT=<file>` writes the normalized dump.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing, clippy::panic)]
use rcgen::{BasicConstraints, CertificateParams, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair, KeyUsagePurpose};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
use spud_agent::{
    event::{AgentEvent, EventSink, Route, Source},
    spool::SpoolSink,
};
use spud_detect::{Id, Level};
use spud_proto::Value;
use spud_wire::{
    ids::AssetId,
    limits::ALPN_WIRE,
    msg::Message,
    tls::{self, ManagerPins, SpkiPin},
};
use spudd::{
    gateway::{Budgets, Enrollment, Gateway, Registry},
    runtime::Manager,
};
use std::{
    os::unix::fs::PermissionsExt,
    sync::{Arc, Mutex},
};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

/// The digest of the dump from HEAD 61be1c82, the build before the box.
const HEAD_DIGEST: &str = "7df80d59996472c6311a42eed2f829cae02fb7221795c8832ea5a3353343ce5b";

fn key(b: &[u8]) -> PrivateKeyDer<'static> {
    PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(b.to_vec()))
}

async fn send<S: AsyncWrite + Unpin>(io: &mut S, msg: &Message) -> Vec<u8> {
    let b = msg.encode().unwrap();
    io.write_all(&(b.len() as u32).to_be_bytes()).await.unwrap();
    io.write_all(&b).await.unwrap();
    io.flush().await.unwrap();
    b
}

async fn read<S: AsyncRead + Unpin>(io: &mut S) -> Vec<u8> {
    let mut h = [0; 4];
    io.read_exact(&mut h).await.unwrap();
    let mut b = vec![0; u32::from_be_bytes(h) as usize];
    io.read_exact(&mut b).await.unwrap();
    b
}

#[tokio::test]
async fn a_manager_without_the_new_settings_answers_and_stores_what_the_build_before_did() {
    // Certificates are made fresh each run: the device id they give is replaced in the dump.
    let mut ca = CertificateParams::new(Vec::<String>::new()).unwrap();
    ca.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::DigitalSignature];
    let ca_key = KeyPair::generate().unwrap();
    let ca_cert = ca.self_signed(&ca_key).unwrap();
    let issuer = Issuer::new(ca, ca_key);
    let mut leaf = CertificateParams::new(vec!["manager.test".into()]).unwrap();
    leaf.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    leaf.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth, ExtendedKeyUsagePurpose::ClientAuth];
    let sk = KeyPair::generate().unwrap();
    let server = leaf.signed_by(&sk, &issuer).unwrap();
    let ck = KeyPair::generate().unwrap();
    let client = leaf.signed_by(&ck, &issuer).unwrap();
    let roots = [ca_cert.der().clone()];
    let server_der: CertificateDer<'static> = server.der().clone();
    let client_der: CertificateDer<'static> = client.der().clone();

    let device = SpkiPin::from_cert(&client_der).unwrap().device_id();
    let e = Enrollment {
        device,
        asset: AssetId::new("fixture").unwrap(),
        detector_device: Id([1; 16]),
        enrollment: Id([2; 16]),
        boot: Id([3; 16]),
        target: Id([4; 16]),
        vantage: Id([5; 16]),
        epoch: 1,
        policy: spud_proto::digest::sha256_hex(b"policy"),
        generation: 1,
        sources: ["tail", "health"].into_iter().map(|s| (s.to_owned(), Level::High)).collect(),
    };
    let root = tempfile::Builder::new().permissions(std::fs::Permissions::from_mode(0o700)).tempdir().unwrap();
    let state = root.path().join("offline-manager-default-bytes");
    std::fs::create_dir(&state).unwrap();
    std::fs::set_permissions(&state, std::fs::Permissions::from_mode(0o700)).unwrap();
    let m = Arc::new(Mutex::new(Manager::open(&state).unwrap()));
    let registry = Arc::new(Registry::from_trusted_enrollments(vec![e.clone()]).unwrap());
    let g = Gateway::new(&roots, vec![server_der.clone()], key(&sk.serialize_der()), registry, m, Budgets::default())
        .unwrap();

    let adir = tempfile::Builder::new().permissions(std::fs::Permissions::from_mode(0o700)).tempdir().unwrap();
    let adb = spud_agent::state::open_state(adir.path(), 1).unwrap();
    let mut spool = SpoolSink::new(&adb, device, 1, e.policy.clone(), Default::default()).unwrap();
    let events: Vec<AgentEvent> = (1..=3)
        .map(|n| AgentEvent::build(Source::Tail, Route::RetainOnly, 1_700_000_000_000 + n, spud_proto::map_of([("sequence", Value::from(n))])).unwrap())
        .collect();
    spool.admit(&events).unwrap();
    let hello = spool.hello("boot-1", 1, Default::default()).unwrap();
    let data = spool.offer(Default::default()).unwrap().unwrap();

    let (a, b) = tokio::io::duplex(65536);
    let client_side = async {
        let cfg = tls::client_config(
            &roots,
            ManagerPins::single(SpkiPin::from_cert(&server_der).unwrap()),
            vec![client_der.clone()],
            key(&ck.serialize_der()),
            ALPN_WIRE,
        )
        .unwrap();
        let mut io = tokio_rustls::TlsConnector::from(cfg)
            .connect(ServerName::try_from("manager.test").unwrap(), a)
            .await
            .unwrap();
        let mut seen = Vec::new();
        send(&mut io, &Message::Hello(hello)).await;
        seen.push(read(&mut io).await);
        send(&mut io, &Message::Data(data)).await;
        seen.push(read(&mut io).await);
        send(&mut io, &Message::goaway("done")).await;
        seen
    };
    let (served, seen) = tokio::join!(g.serve(b), client_side);
    served.unwrap();

    let dev = device.to_string();
    let mut dump = String::new();
    for frame in &seen {
        dump.push_str(&format!("frame {}\n", String::from_utf8_lossy(frame).replace(&dev, "DEVICE")));
    }
    let mut names: Vec<String> =
        std::fs::read_dir(&state).unwrap().map(|e| e.unwrap().file_name().to_string_lossy().into_owned()).collect();
    names.sort();
    dump.push_str(&format!("files {names:?}\n"));
    for name in names.iter().filter(|n| n.ends_with(".sqlite")) {
        let db = spud_store::rusqlite::Connection::open_with_flags(
            state.join(name),
            spud_store::rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
        )
        .unwrap();
        let mut st = db.prepare("SELECT type, name, sql FROM sqlite_master ORDER BY type, name").unwrap();
        let rows =
            st.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?, r.get::<_, Option<String>>(2)?))).unwrap();
        for row in rows {
            let (ty, n, sql) = row.unwrap();
            dump.push_str(&format!("schema {name} {ty} {n} {}\n", sql.unwrap_or_default()));
        }
        let wire: bool = db
            .query_row("SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE name='manager_wire_records')", [], |r| r.get(0))
            .unwrap();
        if wire {
            let mut st = db.prepare("SELECT seq, event_id, source, body FROM manager_wire_records ORDER BY rowid").unwrap();
            let rows = st
                .query_map([], |r| Ok((r.get::<_, i64>(0)?, r.get::<_, String>(1)?, r.get::<_, String>(2)?, r.get::<_, Vec<u8>>(3)?)))
                .unwrap();
            for row in rows {
                let (seq, id, source, body) = row.unwrap();
                dump.push_str(&format!(
                    "record {seq} {id} {source} {}\n",
                    String::from_utf8_lossy(&body).replace(&dev, "DEVICE")
                ));
            }
        }
    }
    if let Some(out) = std::env::var_os("SPUD_DEFAULT_BYTES_OUT") {
        std::fs::write(out, &dump).unwrap();
    }
    let digest = spud_proto::digest::sha256_hex(dump.as_bytes());
    eprintln!("default bytes digest {digest}");
    assert_eq!(digest.as_str(), HEAD_DIGEST, "a manager without the new settings differs from the build before");
}

/// Live defaults are pinned separately from the gateway exchange. The fixture
/// makes the follower run its look-ahead from a refused in-order position and
/// then verifies the same position under hard queue saturation.
#[test]
fn default_live_feed_matches_head_at_a_refused_head_and_a_full_queue() {
    use spud_proto::types::Timestamp;
    use spudd::{follow::Start, live::{Live, LiveOptions}, site::SiteConfig};

    // Captured by this fixture on HEAD 61be1c82.
    const HEAD_FEED_DIGEST: &str = "8461964fb27365dee72b73ce11d7825705ba0c164640cd6d657fb80ba48fd915";
    let root = tempfile::Builder::new().permissions(std::fs::Permissions::from_mode(0o700)).tempdir().unwrap();
    let alerts = root.path().join("alerts");
    std::fs::write(&alerts, "").unwrap();
    let state = root.path().join("shadow-manager-feeds");
    std::fs::create_dir(&state).unwrap();
    std::fs::set_permissions(&state, std::fs::Permissions::from_mode(0o700)).unwrap();
    let path = root.path().join("flow.jsonl");
    let start = Timestamp::from_secs_f64(1_800_000_000.0).unwrap();
    let later = Timestamp::from_secs_f64(1_800_000_061.0).unwrap();
    let line = |n: u32, high: bool| {
        let (kind, src, dst, ports, port) = if high {
            ("vertical_scan", "203.0.113.7", "192.0.2.20", Some(20), None)
        } else {
            ("new_admin_path", "203.0.113.8", "192.0.2.21", None, Some(22))
        };
        spud_flow::detector::Alert {
            bytes_last_hour: None,
            defense_flow_type: kind,
            distinct_hosts: None,
            distinct_ports: ports,
            dst_network: Some("local".into()),
            dstip: Some(dst.into()),
            dstport: port,
            list: None,
            mac: None,
            observed_at: start.as_f64() + f64::from(n) / 100.0,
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
        }.to_json_line().unwrap()
    };
    let write_feed = |bytes: &[u8]| {
        use std::time::{Duration, UNIX_EPOCH};
        std::fs::write(&path, bytes).unwrap();
        let file = std::fs::File::options().write(true).open(&path).unwrap();
        file.set_times(std::fs::FileTimes::new().set_modified(UNIX_EPOCH + Duration::from_secs(1_800_000_000)))
            .unwrap();
    };
    let mut bytes: Vec<u8> = (0..10).flat_map(|n| line(n, false)).collect();
    write_feed(bytes.as_slice());
    let site = SiteConfig::from_toml_str(&format!(
        "schema=1\n[[flow.network]]\ncidr='192.0.2.0/25'\nname='local'\n[feeds.flow]\npath={path:?}\n"
    )).unwrap();
    let mut live = Live::open(
        LiveOptions {
            source: alerts, state: state.clone(), start: Start::Beginning, review: None,
            publication: Default::default(), hot_seconds: 21600, headroom_events: 256, seal_batch_records: 3,
            pressure: None,
        },
        &site, "fixture", start,
    ).unwrap();
    live.poll(start).unwrap();
    live.poll(start).unwrap();
    let head_offset = bytes.len() as u64;
    let head = line(10, false);
    let near = line(11, true);
    let far = line(12, true);
    bytes.extend(&head);
    bytes.extend(b"{\n".repeat(198));
    bytes.extend(&near); // line 200, inside the default horizon
    bytes.extend(&far); // line 201, outside the default horizon
    write_feed(bytes.as_slice());
    live.poll(start).unwrap();

    let record_id = |line: &[u8]| {
        let event = spudd::flow_alerts::project(line, &spudd::flow_alerts::Networks::of(site.flow()), start.as_f64()).unwrap();
        event["event_id"].as_str().unwrap().to_owned()
    };
    let refused = live.health(start).unwrap();
    assert_eq!(refused["feeds"]["flow"]["pause_reason"], "feed_window_limit");
    assert_eq!(refused["feeds"]["flow"]["offset"], head_offset);
    assert_eq!(refused["input_waiting"]["flow"]["urgent_ahead_admitted"], 1);
    assert!(live.manager().case(&record_id(&head)).is_err());
    assert!(live.manager().case(&record_id(&near)).is_ok());
    assert!(live.manager().case(&record_id(&far)).is_err());

    // Seed unrelated pending rows to occupy every slot. This fixture polls
    // intake only, and these inert rows do not cross the processing boundary.
    let db = spud_store::rusqlite::Connection::open(state.join("shadow-queue.sqlite")).unwrap();
    db.execute_batch(
        "WITH RECURSIVE filler(n) AS (SELECT 11 UNION ALL SELECT n+1 FROM filler WHERE n < 9999)
         INSERT INTO events(id,body,body_digest,priority,created,updated,state)
         SELECT 'fixture-fill-' || n,'{}','fixture',0,1800000000,1800000000,'pending' FROM filler",
    ).unwrap();
    live.poll(later).unwrap();
    let full = live.health(later).unwrap();
    // Compare the emitted default catalogue itself, with the feed digest unchanged.
    let catalogue = serde_json::json!({
        "built_in": 29,
        "fault": null,
        "open_services": 0,
        "schedules": 0,
        "sha256": "ac2a0ae151b88e1947f575d4842b4270a19d15c45a12048366331a255d9b107a",
        "site_added": 0,
        "site_stricter": 0,
    });
    assert_eq!(
        serde_json::to_vec(&full["playbooks"]["catalogue"]).unwrap(),
        serde_json::to_vec(&catalogue).unwrap()
    );
    eprintln!("default live playbook catalogue {}", full["playbooks"]["catalogue"]);
    let total: i64 = live.manager().hot_usage().unwrap().0.values().sum();
    assert_eq!(total, 10_000);
    assert_eq!(full["feeds"]["flow"]["pause_reason"], "queue_capacity_no_events_accepted");
    assert_eq!(full["feeds"]["flow"]["offset"], head_offset);
    assert_eq!(full["input_waiting"]["flow"]["urgent_ahead_admitted"], 1);

    let dump_health = |health: &serde_json::Value| {
        let mut feed = health["feeds"]["flow"].clone();
        feed["path"] = "FLOW".into();
        serde_json::json!({"feed": feed, "waiting": health["input_waiting"]["flow"]})
    };
    let mut dump = format!("{}\n{}\nqueue {total}\n", dump_health(&refused), dump_health(&full));
    let mut stmt = db.prepare(
        "SELECT body FROM events WHERE json_extract(body,'$.source_format')='spud-flow-alert-v1' ORDER BY id",
    ).unwrap();
    for row in stmt.query_map([], |r| r.get::<_, String>(0)).unwrap() {
        dump.push_str(&row.unwrap());
        dump.push('\n');
    }
    if let Some(out) = std::env::var_os("SPUD_DEFAULT_FEED_BYTES_OUT") {
        std::fs::write(out, &dump).unwrap();
    }
    let digest = spud_proto::digest::sha256_hex(dump.as_bytes());
    eprintln!("default live feed bytes digest {digest}");
    assert_eq!(digest.as_str(), HEAD_FEED_DIGEST);
}
