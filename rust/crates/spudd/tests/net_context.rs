//! The network sensor's records as context (`[feeds.netsensor]`): what is kept and refused, the
//! bounds, rotation and truncation of the sensor's file, a restart in the middle, ageing, health,
//! the console's summary for a case inside and outside the window and for another machine, and
//! backup, restore and the upgrade rehearsal with the store present.
//!
//! Everything is synthetic: documentation addresses only, files in a private temporary directory,
//! records made by the sensor's own record type.
#![forbid(unsafe_code)]
use spud_console::live::{LiveCaseQuery, LiveReading, LiveSource};
use spud_netsensor::record::{Body, ConnBody, DnsBody, HttpBody, HttpMethod, Record, ServiceSet, TlsBody, Transport};
use spud_proto::types::Timestamp;
use spudd::{
    follow::Start,
    live::{Live, LiveOptions},
    live_console::{Budget, LiveReader},
    site::SiteConfig,
};
use std::{
    fs,
    io::Write,
    net::IpAddr,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
};

const T0: i64 = 1_800_000_300;
const NAMED: &str = "1a2b3c4d5e6f7a8b9c0d1e2f3a4b5c6d7e8f9a0b1c2d3e4f5a6b7c8d9e0f1a2b";
const OTHER: &str = "2a2b3c4d5e6f7a8b9c0d1e2f3a4b5c6d7e8f9a0b1c2d3e4f5a6b7c8d9e0f1a2b";
const HOST: &str = "192.0.2.10";

fn at(offset: i64) -> Timestamp {
    Timestamp::from_secs(T0 + offset).unwrap()
}

/// One record of `kind` from `HOST` to `remote`, emitted at `emitted` (seconds), as the sensor
/// writes it (canonical JSON, no newline).
fn record(kind: &str, remote: &str, emitted: f64, n: u64) -> String {
    let body = match kind {
        "conn" => Body::Conn(ConnBody {
            duration: Some(1.5),
            orig_bytes: Some(100),
            resp_bytes: Some(2000),
            orig_pkts: Some(4),
            resp_pkts: Some(5),
            conn_state: None,
            service: ServiceSet::SSL,
            missed_bytes: Some(0),
        }),
        "dns" => Body::Dns(DnsBody { qtype: Some(1), rcode: Some(0), rejected: false }),
        "tls" => Body::Tls(TlsBody { version: Some(0x0304), cipher: Some(0x1301), resumed: false, established: true }),
        _ => Body::Http(HttpBody { method: Some(HttpMethod::Get), status_code: Some(200), request_body_len: 0, response_body_len: 512 }),
    };
    let record = Record {
        ts_ns: ((emitted - 2.0) * 1e9) as u64,
        uid: format!("C{n}abc"),
        orig_h: HOST.parse::<IpAddr>().unwrap(),
        orig_p: 40_000,
        resp_h: remote.parse::<IpAddr>().unwrap(),
        resp_p: if kind == "dns" { 53 } else { 443 },
        transport: if kind == "dns" { Transport::Udp } else { Transport::Tcp },
        body,
    };
    String::from_utf8(record.to_canonical(emitted).unwrap()).unwrap()
}

fn append(path: &Path, lines: &[String]) {
    let mut file = fs::OpenOptions::new().create(true).append(true).open(path).unwrap();
    for line in lines {
        file.write_all(line.as_bytes()).unwrap();
        file.write_all(b"\n").unwrap();
    }
    file.sync_all().unwrap();
}

/// The sensor's rotation: `.N-1` to `.N` ... and the live file to `.1`; a new live file follows.
fn rotate(path: &Path, keep: usize) {
    let sibling = |i: usize| PathBuf::from(format!("{}.{i}", path.display()));
    let _ = fs::remove_file(sibling(keep));
    for i in (1..keep).rev() {
        let _ = fs::rename(sibling(i), sibling(i + 1));
    }
    fs::rename(path, sibling(1)).unwrap();
}

struct World {
    dir: tempfile::TempDir,
    state: PathBuf,
    records: PathBuf,
    source: PathBuf,
}

impl World {
    fn new() -> Self {
        let dir = tempfile::Builder::new().permissions(fs::Permissions::from_mode(0o700)).tempdir().unwrap();
        let state = dir.path().join("shadow-manager-test");
        fs::create_dir(&state).unwrap();
        fs::set_permissions(&state, fs::Permissions::from_mode(0o700)).unwrap();
        fs::create_dir(dir.path().join("netsensor")).unwrap();
        let source = dir.path().join("alerts.json");
        fs::write(&source, "").unwrap();
        Self { records: dir.path().join("netsensor/records.jsonl"), dir, state, source }
    }
    fn site_text(&self, extra: &str) -> String {
        format!(
            "{}\n[feeds.agents]\npath={:?}\nack={:?}\n[feeds.agents.devices.\"{NAMED}\"]\nagent_id=\"002\"\nname=\"node-a.example.test\"\naddress=\"{HOST}\"\n\
             [feeds.agents.devices.\"{OTHER}\"]\nagent_id=\"003\"\nname=\"node-b.example.test\"\n[feeds.netsensor]\npath={:?}\nagent_id=\"002\"\n{extra}",
            spudd::site::testing::EXAMPLE_TOML,
            self.dir.path().join("export/export.jsonl"),
            self.dir.path().join("ack/consumer-ack.json"),
            self.records,
        )
    }
    fn site(&self, extra: &str) -> SiteConfig {
        SiteConfig::from_toml_str(&self.site_text(extra)).unwrap()
    }
    fn open<'a>(&self, site: &'a SiteConfig, n: i64) -> Live<'a> {
        let options = LiveOptions {
            source: self.source.clone(),
            state: self.state.clone(),
            start: Start::Beginning,
            review: None,
            publication: Default::default(),
            hot_seconds: 21_600,
            headroom_events: 256,
            seal_batch_records: 3,
            pressure: None,
        };
        Live::open(options, site, site.collector_id(), at(n)).unwrap()
    }
}

fn net(live: &Live<'_>, n: i64) -> serde_json::Value {
    let health = live.health(at(n)).unwrap();
    assert!(serde_json::to_vec(&health).unwrap().len() < 65_536, "the stall checker reads at most 64 KiB");
    health["feeds"]["netsensor"].clone()
}

fn poll(live: &mut Live<'_>, n: i64, times: usize) {
    for _ in 0..times {
        live.poll(at(n)).unwrap();
    }
}

#[test]
fn the_section_names_a_sensor_of_the_site_and_an_older_shape_is_refused() {
    let w = World::new();
    w.site("");
    for (bad, code) in [
        ("agent_id=\"002\"", "agent_id=\"004\""),
        ("agent_id=\"002\"", "agent_id=\"9000001\""),
    ] {
        let text = w.site_text("").replacen(&format!("[feeds.netsensor]\npath={:?}\n{bad}", w.records), &format!("[feeds.netsensor]\npath={:?}\n{code}", w.records), 1);
        assert!(SiteConfig::from_toml_str(&text).is_err(), "{code}");
    }
    for extra in ["max_records=0", "max_bytes=1024", "colour=\"blue\""] {
        assert!(SiteConfig::from_toml_str(&w.site_text(extra)).is_err(), "{extra}");
    }
    let relative = w.site_text("").replace(&format!("path={:?}\nagent_id=\"002\"\n", w.records), "path=\"records.jsonl\"\nagent_id=\"002\"\n");
    assert!(SiteConfig::from_toml_str(&relative).is_err());
    // Without the agents input there is no machine to name.
    let alone = format!("{}\n[feeds.netsensor]\npath={:?}\nagent_id=\"002\"\n", spudd::site::testing::EXAMPLE_TOML, w.records);
    assert!(SiteConfig::from_toml_str(&alone).is_err());
}

#[test]
fn good_lines_of_each_kind_are_kept_bad_ones_refused_by_reason_and_nothing_reaches_the_queue() {
    let w = World::new();
    let site = w.site("");
    let mut live = w.open(&site, 0);
    poll(&mut live, 1, 1);
    assert_eq!(net(&live, 1)["state"], "waiting_for_file");
    let t = T0 as f64;
    let mut lines: Vec<String> = ["conn", "dns", "tls", "http"].iter().enumerate().map(|(i, k)| record(k, "198.51.100.7", t, i as u64)).collect();
    let good = record("conn", "198.51.100.7", t, 9);
    lines.extend([
        // Not canonical (a space), an unknown member, a non-canonical address, a time far ahead,
        // another kind, not JSON at all, and an over-long line.
        good.replacen(',', ", ", 1),
        good.replacen("{", "{\"host\":\"node-a\",", 1),
        good.replace("198.51.100.7", "198.051.100.7"),
        record("conn", "198.51.100.7", t + 3600.0, 10),
        good.replace("\"kind\":\"conn\"", "\"kind\":\"icmp\""),
        "not json".to_owned(),
        format!("{{\"pad\":\"{}\"}}", "x".repeat(70_000)),
    ]);
    append(&w.records, &lines);
    poll(&mut live, 2, 2);
    let h = net(&live, 2);
    assert_eq!(h["state"], "following");
    assert_eq!((h["lines_read"].as_u64(), h["kept"].as_u64(), h["records"].as_u64()), (Some(11), Some(4), Some(4)), "{h}");
    let rejected = h["rejected"].as_object().unwrap();
    assert_eq!(rejected.values().map(|v| v.as_u64().unwrap()).sum::<u64>(), 7, "{h}");
    for code in ["record_not_canonical", "record_fields", "invalid_address", "record_future", "line_too_large"] {
        assert!(rejected.contains_key(code), "{code}: {h}");
    }
    assert_eq!(h["oldest_record_at"].as_f64(), Some(t));
    assert_eq!(h["bytes"].as_u64(), Some(lines[..4].iter().map(|l| l.len() as u64).sum()));
    // Context only: no case, no notification.
    assert_eq!(live.manager().hot_usage().unwrap().0.values().sum::<i64>(), 0);
    assert_eq!(live.health(at(2)).unwrap()["publication"], "none");
}

#[test]
fn the_bounds_drop_the_oldest_records_first_and_count_them() {
    let w = World::new();
    let site = w.site("max_records=3\n");
    let mut live = w.open(&site, 0);
    let t = T0 as f64;
    // Written out of time order: the oldest by record time goes first.
    let lines: Vec<String> = [40.0, 10.0, 30.0, 20.0, 50.0].iter().enumerate().map(|(i, d)| record("dns", "198.51.100.7", t + d, i as u64)).collect();
    append(&w.records, &lines);
    poll(&mut live, 60, 2);
    let h = net(&live, 60);
    assert_eq!((h["records"].as_u64(), h["kept"].as_u64(), h["dropped_by_bound"].as_u64()), (Some(3), Some(5), Some(2)), "{h}");
    assert_eq!((h["oldest_record_at"].as_f64(), h["newest_record_at"].as_f64()), (Some(t + 30.0), Some(t + 50.0)));
    drop(live);
    // The byte bound (1 MiB): about 4,000 records of some 250 bytes; the oldest go.
    let w = World::new();
    let site = w.site("max_bytes=1048576\n");
    let mut live = w.open(&site, 0);
    let lines: Vec<String> = (0..5000).map(|i| record("conn", "203.0.113.5", t - 5000.0 + i as f64, i)).collect();
    let total: u64 = lines.iter().map(|l| l.len() as u64).sum();
    assert!(total > 1_048_576);
    append(&w.records, &lines);
    poll(&mut live, 1, 8);
    let h = net(&live, 1);
    assert_eq!(h["kept"].as_u64(), Some(5000), "{h}");
    let bytes = h["bytes"].as_u64().unwrap();
    assert!(bytes <= 1_048_576 && bytes > 1_048_576 - 1024, "{h}");
    assert_eq!(h["dropped_bytes"].as_u64().unwrap() + bytes, total);
    assert_eq!(h["newest_record_at"].as_f64(), Some(t - 1.0));
    assert!(h["oldest_record_at"].as_f64().unwrap() > t - 5000.0);
}

#[test]
fn rotations_while_running_and_while_stopped_lose_and_double_nothing_and_a_truncation_is_a_gap() {
    let w = World::new();
    let site = w.site("");
    let t = T0 as f64;
    let batch = |from: u64, n: u64| -> Vec<String> { (from..from + n).map(|i| record("conn", "198.51.100.7", t - 1000.0 + i as f64, i)).collect() };
    let mut live = w.open(&site, 0);
    append(&w.records, &batch(0, 10));
    poll(&mut live, 1, 1);
    // Rotated while running: a line written just before the rename, then the new file.
    append(&w.records, &batch(10, 5));
    rotate(&w.records, 4);
    append(&w.records, &batch(15, 5));
    poll(&mut live, 2, 4);
    assert_eq!(net(&live, 2)["kept"].as_u64(), Some(20));
    // Stopped in the middle of a file, rotated twice while stopped.
    append(&w.records, &batch(20, 5));
    drop(live);
    append(&w.records, &batch(25, 5));
    rotate(&w.records, 4);
    append(&w.records, &batch(30, 5));
    rotate(&w.records, 4);
    append(&w.records, &batch(35, 5));
    let mut live = w.open(&site, 3);
    poll(&mut live, 3, 8);
    let h = net(&live, 3);
    assert_eq!((h["kept"].as_u64(), h["records"].as_u64(), h["files_lost"].as_u64()), (Some(40), Some(40), Some(0)), "{h}");
    assert_eq!((h["gaps"].as_u64(), h["files_finished"].as_u64(), h["bytes_behind"].as_u64()), (Some(0), Some(3), Some(0)), "{h}");
    // Truncated in place: a gap, and the file is read from its start.
    fs::write(&w.records, "").unwrap();
    append(&w.records, &batch(40, 2));
    poll(&mut live, 4, 2);
    let h = net(&live, 4);
    assert_eq!((h["kept"].as_u64(), h["gaps"].as_u64()), (Some(42), Some(1)), "{h}");
    assert_eq!(h["gaps_by_reason"]["truncated"].as_u64(), Some(1), "{h}");
    drop(live);
    // Stopped longer than the sensor keeps files: the file it was in is gone (here it had been
    // read to its end; the reader cannot know that, so it is counted), and every newer file
    // that is still there is read.
    for i in 0..5 {
        rotate(&w.records, 4);
        append(&w.records, &batch(100 + i, 1));
    }
    let mut live = w.open(&site, 5);
    poll(&mut live, 5, 8);
    let h = net(&live, 5);
    assert_eq!((h["files_lost"].as_u64(), h["kept"].as_u64()), (Some(1), Some(47)), "{h}");
}

#[test]
fn recycled_inode_after_rotation_recovers_unread_chain_while_in_place_truncation_stays_a_gap() {
    let w = World::new();
    let site = w.site("");
    let t = T0 as f64;
    let batch = |from: u64, n: u64| -> Vec<String> { (from..from + n).map(|i| record("conn", "198.51.100.7", t - 1000.0 + i as f64, i)).collect() };
    let mut live = w.open(&site, 0);
    append(&w.records, &batch(0, 5));
    poll(&mut live, 1, 2);
    assert_eq!(net(&live, 1)["kept"].as_u64(), Some(5));
    drop(live);
    // Simulate ext4 immediately recycling the deleted .4 inode for the new live file: rotated
    // files .1..=.4 hold unread records while `records.jsonl` keeps the saved inode with shorter
    // new content.
    for idx in 1..=4usize {
        let sibling = PathBuf::from(format!("{}.{idx}", w.records.display()));
        append(&sibling, &batch(100 + (4 - idx as u64), 1));
    }
    fs::write(&w.records, format!("{}\n", batch(104, 1)[0])).unwrap();
    let mut live = w.open(&site, 2);
    poll(&mut live, 2, 8);
    let h = net(&live, 2);
    assert_eq!((h["files_lost"].as_u64(), h["gaps"].as_u64(), h["kept"].as_u64()), (Some(1), Some(0), Some(10)), "{h}");
    append(&w.records, &batch(105, 1));
    poll(&mut live, 2, 2);
    assert_eq!(net(&live, 2)["kept"].as_u64(), Some(11));
    drop(live);
    // Negative control: every rotated file (.1..=.4) is already read, then the live file is
    // truncated in place while stopped — stays a genuine truncation gap, no files lost, no
    // duplicate re-reads of the rotated chain.
    fs::write(&w.records, format!("{}\n", batch(200, 1)[0])).unwrap();
    let mut live = w.open(&site, 3);
    poll(&mut live, 3, 4);
    let h = net(&live, 3);
    assert_eq!(
        (h["files_lost"].as_u64(), h["gaps"].as_u64(), h["gaps_by_reason"]["truncated"].as_u64(), h["kept"].as_u64()),
        (Some(1), Some(1), Some(1), Some(12)),
        "{h}"
    );
}

#[test]
fn a_restart_in_the_middle_of_a_long_file_keeps_every_record_once() {
    let w = World::new();
    let site = w.site("");
    let t = T0 as f64;
    let lines: Vec<String> = (0..3000).map(|i| record("dns", "198.51.100.7", t + (i as f64) / 10.0, i)).collect();
    append(&w.records, &lines);
    let mut live = w.open(&site, 0);
    poll(&mut live, 400, 1);
    let first = net(&live, 400)["kept"].as_u64().unwrap();
    assert!(first > 0 && first < 3000, "one poll reads a bounded part: {first}");
    drop(live);
    let mut live = w.open(&site, 401);
    poll(&mut live, 401, 4);
    let h = net(&live, 401);
    assert_eq!((h["kept"].as_u64(), h["records"].as_u64(), h["lines_read"].as_u64()), (Some(3000), Some(3000), Some(3000)), "{h}");
}

#[test]
fn records_older_than_the_ordinary_keep_are_aged_out_in_upkeep() {
    let w = World::new();
    let site = w.site("");
    let day = 86_400.0;
    let t = T0 as f64;
    let keep = spudd::agent_age::DEFAULT_KEEP_ORDINARY_DAYS as f64;
    let lines = vec![
        record("conn", "198.51.100.7", t - (keep + 2.0) * day, 0),
        record("conn", "198.51.100.7", t - (keep + 1.0) * day, 1),
        record("conn", "198.51.100.7", t - (keep - 1.0) * day, 2),
        record("conn", "198.51.100.7", t, 3),
    ];
    append(&w.records, &lines);
    let mut live = w.open(&site, 0);
    poll(&mut live, 1, 2);
    assert_eq!(net(&live, 1)["records"].as_u64(), Some(4));
    live.upkeep(at(2)).unwrap();
    let h = net(&live, 2);
    assert_eq!((h["records"].as_u64(), h["aged"].as_u64(), h["keep_days"].as_f64()), (Some(2), Some(2), Some(keep)), "{h}");
    assert_eq!(h["oldest_record_at"].as_f64(), Some(t - (keep - 1.0) * day));
}

/// A level-10 Wazuh alert of agent `agent` at `time`: a case of that machine.
fn alert(agent: &str, time: i64, n: u32) -> String {
    format!(
        r#"{{"timestamp": {time}, "agent": {{"id": "{agent}", "name": "node.example.test"}}, "rule": {{"id": "900000", "level": 10, "description": "authentication_failures", "groups": []}}, "decoder": {{"name": "shadow-fixture"}}, "full_log": "Simulated authentication failure number {n}.", "location": "fixture"}}"#
    )
}

fn case_rows(reader: &LiveReader) -> Vec<(String, Vec<(String, String)>)> {
    let LiveReading::Available(page) = reader.cases(&LiveCaseQuery::default()) else { panic!("cases") };
    let mut out = Vec::new();
    for row in page.rows {
        let LiveReading::Available(Some(case)) = reader.case(&row.id) else { panic!("case") };
        let observed = case.fields.iter().find(|(k, _)| *k == "Observed").map(|(_, v)| v.clone()).unwrap_or_default();
        let net: Vec<(String, String)> =
            case.fields.iter().filter(|(k, _)| k.starts_with("Network")).map(|(k, v)| ((*k).to_owned(), v.clone())).collect();
        out.push((observed, net));
    }
    out.sort();
    out
}

#[test]
fn the_console_shows_a_short_summary_for_a_case_of_the_machine_inside_the_window_only() {
    let w = World::new();
    let site = w.site("");
    let t = T0 as f64;
    let mut lines = vec![
        record("conn", "198.51.100.7", t - 600.0, 0),
        record("conn", "198.51.100.7", t - 500.0, 1),
        record("dns", "203.0.113.53", t - 400.0, 2),
        record("tls", "198.51.100.7", t + 100.0, 3),
        // Outside the window of the case at T0.
        record("http", "198.51.100.9", t - 2000.0, 4),
        record("http", "198.51.100.9", t + 400.0, 5),
    ];
    // Many endpoints: at most five are named.
    lines.extend((10u64..18).map(|i| record("conn", &format!("203.0.113.{i}"), t - 10.0, i)));
    append(&w.records, &lines);
    append(&w.source, &[alert("002", T0, 1), alert("002", T0 + 7200, 2), alert("003", T0, 3)]);
    let mut live = w.open(&site, 0);
    poll(&mut live, 7300, 4);
    let reader = LiveReader::open(&w.state, Budget::default()).unwrap();
    let rows = case_rows(&reader);
    assert_eq!(rows.len(), 3, "{rows:?}");
    let with: Vec<&(String, Vec<(String, String)>)> = rows.iter().filter(|(_, net)| !net.is_empty()).collect();
    // The case of machine 002 at T0, and its case two hours later (nothing in its window, but
    // the machine has records); machine 003 has none.
    assert_eq!(with.len(), 2, "{rows:?}");
    let inside = with.iter().find(|(observed, _)| observed == &T0.to_string()).unwrap();
    assert_eq!(
        inside.1,
        vec![
            ("Network records".to_owned(), "machine 002, 900 s before to 300 s after: 12 (conn 10, dns 1, tls 1, http 0)".to_owned()),
            (
                "Network endpoints".to_owned(),
                "198.51.100.7 3, 203.0.113.10 1, 203.0.113.11 1, 203.0.113.12 1, 203.0.113.13 1, 5 more".to_owned()
            ),
            (
                "Network peer".to_owned(),
                "198.51.100.7 (Documentation range), outbound, tcp, ports 443/tcp (https, common)×3, records 3 (conn 2, tls 1), bytes out 200 in 4000, packets out 8 in 10, longest 1500 ms, cipher:TLS_AES_128_GCM_SHA256 service:ssl tls:TLSv13".to_owned()
            ),
            (
                "Network peer".to_owned(),
                "203.0.113.10 (Documentation range), outbound, tcp, ports 443/tcp (https, common)×1, records 1 (conn 1), bytes out 100 in 2000, packets out 4 in 5, longest 1500 ms, service:ssl".to_owned()
            ),
            (
                "Network peer".to_owned(),
                "203.0.113.11 (Documentation range), outbound, tcp, ports 443/tcp (https, common)×1, records 1 (conn 1), bytes out 100 in 2000, packets out 4 in 5, longest 1500 ms, service:ssl".to_owned()
            ),
            (
                "Network peer".to_owned(),
                "203.0.113.12 (Documentation range), outbound, tcp, ports 443/tcp (https, common)×1, records 1 (conn 1), bytes out 100 in 2000, packets out 4 in 5, longest 1500 ms, service:ssl".to_owned()
            ),
            (
                "Network peer".to_owned(),
                "203.0.113.13 (Documentation range), outbound, tcp, ports 443/tcp (https, common)×1, records 1 (conn 1), bytes out 100 in 2000, packets out 4 in 5, longest 1500 ms, service:ssl".to_owned()
            ),
        ]
    );
    let later = with.iter().find(|(observed, _)| observed == &(T0 + 7200).to_string()).unwrap();
    assert_eq!(later.1, vec![("Network records".to_owned(), "machine 002, 900 s before to 300 s after: 0 (conn 0, dns 0, tls 0, http 0)".to_owned())]);
    // The case record itself is unchanged by any of this: its digest is checked when it is read.
    let LiveReading::Available(page) = reader.cases(&LiveCaseQuery::default()) else { panic!() };
    for row in page.rows {
        let LiveReading::Available(Some(case)) = reader.case(&row.id) else { panic!() };
        assert!(case.digest_verified);
    }
}

#[test]
fn backup_restore_and_the_rehearsal_carry_the_store() {
    let w = World::new();
    let site = w.site("");
    let t = T0 as f64;
    append(&w.records, &(0..20).map(|i| record("conn", "198.51.100.7", t + i as f64, i)).collect::<Vec<_>>());
    append(&w.source, &[alert("002", T0, 1)]);
    let mut live = w.open(&site, 30);
    poll(&mut live, 30, 4);
    assert_eq!(net(&live, 30)["records"].as_u64(), Some(20));
    let out = w.dir.path().join("backup");
    let report = spudd::live_backup::backup_live(&w.state, &out, &spudd::live_backup::BackupOptions::new(T0 + 40)).unwrap();
    let verified = spudd::live_backup::verify_snapshot(&report.snapshot, true).unwrap();
    // Restored elsewhere, the records are there and reading goes on from the copied position.
    let target = w.dir.path().join("restored").join("shadow-manager-test");
    fs::create_dir_all(target.parent().unwrap()).unwrap();
    fs::set_permissions(target.parent().unwrap(), fs::Permissions::from_mode(0o700)).unwrap();
    spudd::live_backup::restore_snapshot(&report.snapshot, &target).unwrap();
    let conn = spud_store::rusqlite::Connection::open(target.join(spudd::agent_feed::EVIDENCE_DB)).unwrap();
    let n: i64 = conn.query_row("SELECT count(*) FROM net_records", [], |r| r.get(0)).unwrap();
    assert_eq!(n, 20);
    drop(conn);
    // The copied store's own check (counts against rows) is in the unit tests of `net_context`;
    // here the full check of the snapshot passes with the side tables in it.
    assert!(verified.files_hashed > 0);
    live.close(at(60)).unwrap();
    // The rehearsal copies the running state, restores it and polls it with this build.
    let scratch = w.dir.path().join("scratch");
    fs::create_dir(&scratch).unwrap();
    fs::set_permissions(&scratch, fs::Permissions::from_mode(0o700)).unwrap();
    let rehearsal = spudd::rehearse::rehearse_upgrade(&w.state, &site, &scratch, 3, T0 + 70);
    assert_eq!(rehearsal.status, "ok", "{rehearsal:?}");
}
