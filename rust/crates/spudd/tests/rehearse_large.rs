//! The upgrade rehearsal over a state with a large store.
//!
//! `spudd rehearse-upgrade` copied the whole state before it opened the copy with this build. On
//! the running deployment one store (the agent evidence store) is hundreds of megabytes and grows
//! every day, and the copy took minutes. A store copied on its own that may be absent from a
//! snapshot and is larger than `COPY_THRESHOLD_BYTES` is now not copied whole: its layout is read
//! from the live file, checked with this build's own open on an empty copy, migrated on a sample
//! when this build would migrate it, and an empty copy of its layout stands in for it.
//!
//! The large stores here are made large without writing gigabytes: the store's file is extended
//! with a hole past its last page (`set_len`), which SQLite never reads (it keeps its own page
//! count in the file's header) and which costs no disk.
#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::indexing_slicing)]
use spud_proto::{Value, types::Timestamp};
use spudd::{
    agent_feed::EVIDENCE_DB,
    follow::Start,
    gateway_listen,
    live::{DEFAULT_HEADROOM_EVENTS, Live, LiveOptions},
    live_backup::BackupOptions,
    rehearse::{COPY_THRESHOLD_BYTES, COPIED, LAYOUT_CHECKED, RehearseReport, rehearse_upgrade, rehearse_upgrade_with_threshold},
    site::SiteConfig,
};
use std::{
    fs,
    io::{Read, Write},
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    time::{Duration, Instant},
};

const T0: i64 = 1_800_000_400;
const DEVICE: &str = "1a2b3c4d5e6f7a8b9c0d1e2f3a4b5c6d7e8f9a0b1c2d3e4f5a6b7c8d9e0f1a2b";
const GIB: u64 = 1024 * 1024 * 1024;

fn at(offset: i64) -> Timestamp {
    Timestamp::from_secs(T0 + offset).unwrap()
}

fn mkdir(path: &Path, bits: u32) -> PathBuf {
    fs::create_dir(path).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(bits)).unwrap();
    path.to_path_buf()
}

fn alerts(from: u32, n: u32) -> String {
    (from..from + n)
        .map(|i| {
            format!(
                "{{\"timestamp\": {}, \"agent\": {{\"id\": \"999\", \"name\": \"lab-client-01\"}}, \"rule\": {{\"id\": \"900000\", \"level\": 10, \"description\": \"authentication_failures\", \"groups\": []}}, \"decoder\": {{\"name\": \"shadow-fixture\"}}, \"full_log\": \"Simulated authentication failure number {i}.\", \"location\": \"fixture\"}}\n",
                T0 + 600 + i64::from(i)
            )
        })
        .collect()
}

/// One journal line of the made-up device, as the gateway exports it.
fn journal(seq: i64, at_ms: i64) -> Vec<u8> {
    let message = format!("Disconnected from 192.0.2.{} port 22", seq % 200);
    let text = format!(
        r#"{{"boot_id":"boot0","claimed_fields":{{"MESSAGE":{{"bytes":{},"encoding":"utf8","sha256":"{}","truncated":false,"value":"{message}"}},"SYSLOG_IDENTIFIER":"sshd"}},"content_collected":true,"cursor":"s=t;i={seq}","endpoint_authenticated":false,"imported_claims":{{}},"native_reader_origin":true,"realtime_us":{},"selector":{{"identity":"verified","profile":"sshd","reason":"profile_match"}},"stream":"journal1","trusted_journal_fields":{{"_COMM":"sshd","_EXE":"/usr/sbin/sshd","_HOSTNAME":"host1","_PID":"{seq}","_UID":"0"}}}}"#,
        message.len(),
        spud_proto::digest::sha256_hex(message.as_bytes()).as_str(),
        at_ms * 1000,
    );
    let data = spud_proto::strict::parse(text.as_bytes(), &spud_proto::strict::Limits::EVENT).unwrap();
    let event_id = format!("evt-{seq:064x}");
    let body = spud_proto::map_of([
        ("schema", Value::from("spudguard.agent.event.v1")),
        ("source", Value::from("journal")),
        ("route", Value::from("alert")),
        ("event_id", Value::from(event_id.as_str())),
        ("observed_ms", Value::from(at_ms)),
        ("data", data),
    ]);
    let record = spud_wire::msg::EventRecord {
        source: "journal".into(),
        boot_id: None,
        cursor: Some(event_id),
        observed_ms: at_ms,
        received_ms: at_ms,
        truncated: false,
        gap: false,
        body: Value::Object(body),
    }
    .canonical_bytes(16_384)
    .unwrap();
    gateway_listen::export_line(DEVICE, 1, seq, "journal", &record).unwrap()
}

struct Setup {
    dir: tempfile::TempDir,
    source: PathBuf,
    state: PathBuf,
    export: PathBuf,
    ack: PathBuf,
}

impl Setup {
    fn new() -> Self {
        let dir = tempfile::Builder::new().permissions(fs::Permissions::from_mode(0o700)).tempdir().unwrap();
        let source = dir.path().join("alerts.json");
        let state = mkdir(&dir.path().join("shadow-manager-test"), 0o700);
        fs::write(&source, alerts(0, 8)).unwrap();
        let export = mkdir(&dir.path().join("gateway-export"), 0o750).join("export.jsonl");
        let ack = mkdir(&dir.path().join("manager-ack"), 0o750).join("consumer-ack.json");
        let mut lines = Vec::new();
        for seq in 1..=30 {
            lines.extend(journal(seq, (T0 + seq) * 1000));
            lines.push(b'\n');
        }
        fs::write(&export, &lines).unwrap();
        fs::set_permissions(&export, fs::Permissions::from_mode(0o640)).unwrap();
        Self { dir, source, state, export, ack }
    }

    /// A site with the agents input, its cases `off`, `shadow` or `on`.
    fn site(&self, cases: &str) -> SiteConfig {
        SiteConfig::from_toml_str(&format!(
            "{}\n[feeds.agents]\npath={:?}\nack={:?}\ncases=\"{cases}\"\nhot_days=1\n[feeds.agents.devices.\"{DEVICE}\"]\nagent_id=\"002\"\nname=\"host1\"\n",
            spudd::site::testing::EXAMPLE_TOML,
            self.export,
            self.ack,
        ))
        .unwrap()
    }

    /// Run the manager over the alerts and the agent records, then stop it.
    fn run(&self, site: &SiteConfig) {
        let options = LiveOptions {
            source: self.source.clone(),
            review: None,
            publication: Default::default(),
            state: self.state.clone(),
            start: Start::Beginning,
            hot_seconds: 21_600,
            headroom_events: DEFAULT_HEADROOM_EVENTS,
            seal_batch_records: 3,
            pressure: None,
        };
        let mut live = Live::open(options, site, site.collector_id(), at(100)).unwrap();
        for n in 0..40 {
            live.poll(at(100 + n)).unwrap();
        }
        live.upkeep(at(200)).unwrap();
        live.close(at(200)).unwrap();
    }

    fn scratch(&self, name: &str) -> PathBuf {
        mkdir(&self.dir.path().join(name), 0o700)
    }

    fn evidence(&self) -> PathBuf {
        self.state.join(EVIDENCE_DB)
    }

    /// Bytes of the evidence store's main file and write-ahead log, as the rehearsal counts them.
    fn evidence_bytes(&self) -> u64 {
        let wal = fs::metadata(self.state.join(format!("{EVIDENCE_DB}-wal"))).map(|m| m.len()).unwrap_or(0);
        fs::metadata(self.evidence()).unwrap().len() + wal
    }

    /// Make the evidence store's main file and log `bytes` long in all, with a hole past its
    /// last page.
    fn grow_evidence_to(&self, bytes: u64) {
        let wal = self.evidence_bytes() - fs::metadata(self.evidence()).unwrap().len();
        fs::OpenOptions::new().write(true).open(self.evidence()).unwrap().set_len(bytes - wal).unwrap();
        assert_eq!(self.evidence_bytes(), bytes);
    }

    /// What identifies the evidence store's main file without reading a hole of gigabytes: its
    /// length, its change time and a digest of its first 4 MiB.
    fn evidence_mark(&self) -> (u64, std::time::SystemTime, String) {
        let meta = fs::metadata(self.evidence()).unwrap();
        let mut head = Vec::new();
        fs::File::open(self.evidence()).unwrap().take(4 * 1024 * 1024).read_to_end(&mut head).unwrap();
        (meta.len(), meta.modified().unwrap(), spud_proto::digest::sha256_hex(&head).as_str().to_owned())
    }
}

fn line(report: &RehearseReport) -> serde_json::Value {
    serde_json::to_value(report).unwrap()
}

fn empty(dir: &Path) -> bool {
    fs::read_dir(dir).unwrap().next().is_none()
}

#[test]
fn the_threshold_is_far_above_the_small_stores_and_far_below_the_evidence_store() {
    // Every small store on the running deployment is under 15 MB; the evidence store is
    // hundreds of megabytes. A store at the threshold copies in about half a minute at the
    // slowest rate the backup allows.
    assert_eq!(COPY_THRESHOLD_BYTES, 64 * 1024 * 1024);
    const { assert!(COPY_THRESHOLD_BYTES >= 4 * 15_000_000) };
    const { assert!(COPY_THRESHOLD_BYTES < 700_000_000) };
    let slowest = spudd::live_backup::SINGLE_MIN_BYTES_PER_SECOND;
    assert!(COPY_THRESHOLD_BYTES / slowest <= 32, "at most about half a minute");
}

#[test]
fn a_multi_gigabyte_evidence_store_is_layout_checked_and_the_rehearsal_takes_under_a_minute() {
    let s = Setup::new();
    let site = s.site("shadow");
    s.run(&site);
    let scratch = s.scratch("scratch");
    // The same rehearsal with the store copied whole, for the counts it compares.
    let copied = rehearse_upgrade(&s.state, &site, &scratch, 3, T0 + 300);
    assert_eq!(copied.status, "ok", "{}", line(&copied));
    assert_eq!(copied.stores[EVIDENCE_DB].way, COPIED);
    assert!(copied.not_compared.is_empty(), "{}", line(&copied));

    s.grow_evidence_to(4 * GIB);
    let before = s.evidence_mark();
    let started = Instant::now();
    let report = rehearse_upgrade(&s.state, &site, &scratch, 3, T0 + 300);
    let took = started.elapsed();
    eprintln!("rehearsal over a {} GiB evidence store: {} ms", 4, took.as_millis());
    let json = line(&report);
    assert_eq!(report.status, "ok", "{json}");
    assert!(took < Duration::from_secs(60), "{took:?}");
    // The store: its layout read and accepted as it is, an empty copy of it in the rehearsal's
    // state; never copied.
    let store = &json["stores"][EVIDENCE_DB];
    assert_eq!(store["way"], LAYOUT_CHECKED, "{json}");
    assert_eq!(store["bytes"], 4 * GIB, "{json}");
    assert_eq!(store["open_check"], "accepted", "{json}");
    assert_eq!(store["stand_in"], "empty_with_its_layout", "{json}");
    assert!(store["layout_version"].as_i64().unwrap() >= 2, "{json}");
    assert!(store["migrations_recorded"].as_u64().unwrap() >= 2, "{json}");
    assert!(store.get("migration_ms").is_none() && store.get("full_migration_timed").is_none(), "{json}");
    assert_eq!(json["copy_threshold_bytes"], COPY_THRESHOLD_BYTES);
    // Every other store was copied, with its size and time.
    for name in ["shadow-queue.sqlite", "follow.sqlite", "agent-detect.sqlite", "case-closings.sqlite"] {
        assert_eq!(json["stores"][name]["way"], COPIED, "{name}: {json}");
        assert!(json["stores"][name]["bytes"].as_u64().unwrap() > 0, "{name}: {json}");
    }
    // The counts compared are the same as with the store copied whole; what was not compared
    // is named, never reported as matching.
    assert_eq!(report.counts, copied.counts);
    for code in ["agent-evidence.sqlite:integrity_check", "agent-evidence.sqlite:records_agree", "counts.evidence_records"] {
        assert!(report.not_compared.iter().any(|c| c == code), "{code}: {json}");
    }
    // The members the private upgrade tool reads are all still there.
    for member in ["status", "attempts", "failed_attempts", "counts", "adopted_from_other_build", "hold_ms", "wait_ms", "build"] {
        assert!(json.get(member).is_some(), "{member}: {json}");
    }
    // Live state untouched, scratch left empty.
    assert_eq!(s.evidence_mark(), before);
    assert!(empty(&scratch));
}

#[test]
fn a_store_just_over_the_real_threshold_is_not_copied_and_one_at_it_is() {
    let s = Setup::new();
    let site = s.site("shadow");
    s.run(&site);
    let scratch = s.scratch("scratch");
    s.grow_evidence_to(COPY_THRESHOLD_BYTES + 1);
    let over = rehearse_upgrade(&s.state, &site, &scratch, 3, T0 + 300);
    assert_eq!(over.status, "ok", "{}", line(&over));
    assert_eq!(over.stores[EVIDENCE_DB].way, LAYOUT_CHECKED, "{}", line(&over));
    assert_eq!(over.stores[EVIDENCE_DB].bytes, COPY_THRESHOLD_BYTES + 1);
    s.grow_evidence_to(COPY_THRESHOLD_BYTES);
    let at_threshold = rehearse_upgrade(&s.state, &site, &scratch, 3, T0 + 300);
    assert_eq!(at_threshold.status, "ok", "{}", line(&at_threshold));
    assert_eq!(at_threshold.stores[EVIDENCE_DB].way, COPIED, "{}", line(&at_threshold));
    assert!(at_threshold.not_compared.is_empty());
    assert!(empty(&scratch));
}

#[test]
fn a_store_this_build_would_migrate_is_migrated_on_a_sample_and_the_full_migration_is_not_timed() {
    let s = Setup::new();
    // A manager whose agents input stored records without deciding: its evidence store has
    // only the first numbered migration. This build with cases on adds the decisions table and
    // the deciding step's tables when it opens the store.
    s.run(&s.site("off"));
    let version = spudd::agent_feed::schema_version(&s.state).unwrap();
    assert_eq!(version, 1);
    let site = s.site("shadow");
    let scratch = s.scratch("scratch");
    // The threshold given lower, so a store of this test's size counts as large.
    let report = rehearse_upgrade_with_threshold(&s.state, &site, &scratch, 3, &BackupOptions::new(T0 + 300), 0);
    let json = line(&report);
    assert_eq!(report.status, "ok", "{json}");
    let store = &json["stores"][EVIDENCE_DB];
    assert_eq!(store["way"], LAYOUT_CHECKED, "{json}");
    assert_eq!(store["open_check"], "accepted_with_migration", "{json}");
    assert_eq!(store["layout_version"], 1, "{json}");
    assert!(store["sample_rows"].as_u64().unwrap() >= 30, "the stored records were sampled: {json}");
    assert!(store["sample_bytes"].as_u64().unwrap() > 0, "{json}");
    assert!(store["migration_ms"].is_u64(), "{json}");
    assert_eq!(store["full_migration_timed"], false, "{json}");
    // The other stores that may be left out were checked too; this build has no open of its own
    // for them, so only their layout was read and copied.
    if let Some(detect) = json["stores"].get("agent-detect.sqlite") {
        assert_eq!(detect["way"], LAYOUT_CHECKED, "{json}");
        assert_eq!(detect["open_check"], "not_known_to_this_build", "{json}");
    }
    // The live store was not migrated: only the rehearsal's copies were.
    assert_eq!(spudd::agent_feed::schema_version(&s.state).unwrap(), 1);
    assert!(empty(&scratch));
}

#[test]
fn a_store_newer_than_this_build_is_refused_with_its_name() {
    let s = Setup::new();
    let site = s.site("shadow");
    s.run(&site);
    // A later build recorded one more numbered migration than this build knows.
    {
        let conn = spud_store::rusqlite::Connection::open(s.evidence()).unwrap();
        conn.execute(
            "INSERT INTO schema_version(version,name,sha256,applied_at) VALUES(99,'later','0000',0)",
            [],
        )
        .unwrap();
    }
    let scratch = s.scratch("scratch");
    let report = rehearse_upgrade_with_threshold(&s.state, &site, &scratch, 3, &BackupOptions::new(T0 + 300), 0);
    assert_eq!((report.status, report.code), ("failed", Some("rehearse_layout_refused")), "{}", line(&report));
    assert_eq!(report.file.as_deref(), Some(EVIDENCE_DB));
    assert!(empty(&scratch));
    let mut out = Vec::new();
    writeln!(out, "{}", line(&report)).unwrap();
    assert!(String::from_utf8(out).unwrap().contains("\"rehearse_layout_refused\""));
}
