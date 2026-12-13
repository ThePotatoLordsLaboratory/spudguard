//! The agents input: the gateway's export followed by the manager, kept as evidence and
//! acknowledged. Loopback only; throwaway certificates; synthetic records.
#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::indexing_slicing)]
#![allow(clippy::too_many_lines)]
use rcgen::{BasicConstraints, CertificateParams, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair, KeyUsagePurpose};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
use spud_agent::{AgentEvent, EventSink, Route, Source, spool::SpoolSink, uplink::PinnedUplink};
use spud_proto::{Value, types::Timestamp};
use spud_wire::tls::{ManagerPins, SpkiPin};
use spudd::{
    agent_feed::{self, CrashPoint},
    follow::Start,
    gateway_listen::{self, ConsumerAck},
    live::{Live, LiveOptions},
    live_backup::{BackupOptions, backup_live, read_manifest, restore_snapshot, verify_snapshot},
    site::SiteConfig,
};
use std::{
    fs,
    io::Write,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    process::Command,
};

fn at(n: i64) -> Timestamp {
    Timestamp::from_secs(1_800_000_000 + n).unwrap()
}

fn mode(path: &Path, bits: u32) {
    fs::set_permissions(path, fs::Permissions::from_mode(bits)).unwrap();
}

fn privdir() -> tempfile::TempDir {
    tempfile::Builder::new().permissions(fs::Permissions::from_mode(0o700)).tempdir().unwrap()
}

fn mkdir(path: &Path, bits: u32) -> PathBuf {
    fs::create_dir(path).unwrap();
    mode(path, bits);
    path.to_path_buf()
}

fn me() -> u32 {
    spud_store::fs::current_uid()
}

const DEVICE: &str = "1a2b3c4d5e6f7a8b9c0d1e2f3a4b5c6d7e8f9a0b1c2d3e4f5a6b7c8d9e0f1a2b";
const OTHER: &str = "2b3c4d5e6f7a8b9c0d1e2f3a4b5c6d7e8f9a0b1c2d3e4f5a6b7c8d9e0f1a2b3c";

fn record(seq: i64, pad: usize) -> Vec<u8> {
    let mut body = spud_proto::map_of([("n", Value::from(seq))]);
    if pad > 0 {
        body.insert("pad".into(), Value::from("x".repeat(pad)));
    }
    spud_wire::msg::EventRecord {
        source: "tail".into(),
        boot_id: None,
        cursor: None,
        observed_ms: seq,
        received_ms: seq,
        truncated: false,
        gap: false,
        body: Value::Object(body),
    }
    .canonical_bytes(16_384)
    .unwrap()
}

fn line_for(device: &str, seq: i64, pad: usize) -> Vec<u8> {
    gateway_listen::export_line(device, 1, seq, "tail", &record(seq, pad)).unwrap()
}

fn append(path: &Path, lines: &[Vec<u8>]) {
    let mut f = fs::OpenOptions::new().create(true).append(true).open(path).unwrap();
    mode(path, 0o640);
    for line in lines {
        f.write_all(line).unwrap();
        f.write_all(b"\n").unwrap();
    }
    f.sync_all().unwrap();
}

fn lines(device: &str, from: i64, to: i64) -> Vec<Vec<u8>> {
    (from..=to).map(|n| line_for(device, n, 0)).collect()
}

fn rotated(path: &Path, index: usize) -> PathBuf {
    PathBuf::from(format!("{}.{index}", path.display()))
}

/// Rotate as the gateway does: shift `.1..` into the first free slot; with every slot used,
/// delete the oldest only if the acknowledgement covers every line in it. False if refused.
fn rotate(export: &Path, keep: usize, ack: Option<&ConsumerAck>) -> bool {
    let free = (1..=keep).find(|i| !rotated(export, *i).exists());
    let free = match free {
        Some(i) => i,
        None => {
            let oldest = rotated(export, keep);
            let Some(ack) = ack else { return false };
            for line in fs::read(&oldest).unwrap().split(|b| *b == b'\n').filter(|l| !l.is_empty()) {
                let parsed = gateway_listen::parse_export_line(line).unwrap();
                if !ack.covers(&parsed.device, parsed.epoch, parsed.sequence) {
                    return false;
                }
            }
            fs::remove_file(&oldest).unwrap();
            keep
        }
    };
    for i in (2..=free).rev() {
        fs::rename(rotated(export, i - 1), rotated(export, i)).unwrap();
    }
    fs::rename(export, rotated(export, 1)).unwrap();
    append(export, &[]);
    true
}

/// A live-shadow state, an export directory as the gateway shares it, and an ack directory.
struct Setup {
    dir: tempfile::TempDir,
    export: PathBuf,
    ack: PathBuf,
    state: PathBuf,
}

impl Setup {
    /// `ack_mode` 0o750 is the two-account arrangement; 0o700 the single-account one.
    fn new(ack_mode: u32) -> Self {
        let dir = privdir();
        let state = mkdir(&dir.path().join("shadow-manager-test"), 0o700);
        fs::write(dir.path().join("alerts"), "").unwrap();
        let export = mkdir(&dir.path().join("gateway-export"), 0o750).join("export.jsonl");
        let ack = mkdir(&dir.path().join("manager-ack"), ack_mode).join("consumer-ack.json");
        Self { dir, export, ack, state }
    }
    fn site(&self, extra: &str) -> SiteConfig {
        let text = format!("schema=1\n[feeds.agents]\npath={:?}\nack={:?}\n{extra}", self.export, self.ack);
        SiteConfig::from_toml_str(&text).unwrap()
    }
    fn options(&self, state: &Path) -> LiveOptions {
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
        }
    }
    fn open<'a>(&self, site: &'a SiteConfig, n: i64) -> Live<'a> {
        self.open_state(site, &self.state, n)
    }
    fn open_state<'a>(&self, site: &'a SiteConfig, state: &Path, n: i64) -> Live<'a> {
        Live::open(self.options(state), site, "example-collector", at(n)).unwrap()
    }
    /// The acknowledgement as the gateway reads it.
    fn ack(&self) -> Option<ConsumerAck> {
        let dir = self.ack.parent().unwrap();
        if fs::metadata(dir).unwrap().permissions().mode() & 0o077 == 0 {
            gateway_listen::load_consumer_ack(dir).unwrap()
        } else {
            gateway_listen::load_shared_consumer_ack(&self.ack, me()).unwrap()
        }
    }
    fn through(&self, device: &str) -> i64 {
        self.ack().and_then(|a| a.devices.iter().find(|d| d.device == device).map(|d| d.through)).unwrap_or(0)
    }
}

fn agents(live: &Live<'_>, n: i64) -> serde_json::Value {
    let health = live.health(at(n)).unwrap();
    // The health record is written and read back through its own parser.
    let bytes = serde_json::to_vec(&health).unwrap();
    let again: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    again["feeds"]["agents"].clone()
}

fn seqs(state: &Path, device: &str) -> Vec<i64> {
    agent_feed::records_of(state, device).unwrap().into_iter().map(|(seq, _, _)| seq).collect()
}

fn nothing_reached_the_queue(live: &Live<'_>) {
    let (hot, _) = live.manager().hot_usage().unwrap();
    assert_eq!(hot.values().sum::<i64>(), 0, "{hot:?}");
    assert!(live.manager().notification_states().unwrap().is_empty());
}

fn poll_until_idle(live: &mut Live<'_>, n: i64) {
    for _ in 0..20 {
        live.poll(at(n)).unwrap();
    }
}

// ------------------------------------------------------------------ configuration

#[test]
fn configuration_is_optional_strict_and_absolute() {
    assert!(SiteConfig::from_toml_str("schema=1").unwrap().feeds().agents.is_none());
    let ok = "schema=1\n[feeds.agents]\npath='/x/export.jsonl'\nack='/y/consumer-ack.json'\n";
    assert!(SiteConfig::from_toml_str(ok).unwrap().feeds().agents.is_some());
    for bad in [
        "schema=1\n[feeds.agents]\npath='export.jsonl'\nack='/y/consumer-ack.json'\n",
        "schema=1\n[feeds.agents]\npath='/x/export.jsonl'\nack='consumer-ack.json'\n",
        "schema=1\n[feeds.agents]\npath='/x/export.jsonl'\n",
        "schema=1\n[feeds.agents]\npath='/x/export.jsonl'\nack='/y/consumer-ack.json'\nextra=1\n",
        "schema=1\n[feeds.agents]\npath='/x/export.jsonl'\nack='/y/consumer-ack.json'\nmax_records=0\n",
        "schema=1\n[feeds.agents]\npath='/x/export.jsonl'\nack='/y/consumer-ack.json'\nmax_bytes=10\n",
        "schema=1\n[feeds.agents]\npath='/x/export.jsonl'\nack='/x/export.jsonl'\n",
    ] {
        assert!(SiteConfig::from_toml_str(bad).is_err(), "{bad}");
    }
}

#[test]
fn an_ack_or_export_inside_the_state_is_refused_and_leaves_the_state_untouched() {
    let s = Setup::new(0o750);
    let text = format!(
        "schema=1\n[feeds.agents]\npath={:?}\nack={:?}\n",
        s.export,
        s.state.join("consumer-ack.json")
    );
    let site = SiteConfig::from_toml_str(&text).unwrap();
    let refused = Live::open(s.options(&s.state), &site, "example-collector", at(0));
    assert_eq!(refused.err().map(|e| e.code()), Some("feed_agents_in_state"));
    assert!(!s.state.join(agent_feed::EVIDENCE_DB).exists());
}

// ------------------------------------------------------------------ reading and storing

#[test]
fn duplicates_gaps_malformed_and_oversized_lines_are_counted_and_reading_carries_on() {
    let s = Setup::new(0o700);
    let mut conflicting = line_for(DEVICE, 3, 0);
    let text = String::from_utf8(conflicting.clone()).unwrap().replace("\"n\":3", "\"n\":4");
    conflicting = text.into_bytes();
    let extra_field =
        String::from_utf8(line_for(DEVICE, 8, 0)).unwrap().replace("\"truncated\":false", "\"truncated\":false,\"x\":1");
    let mut input = vec![
        line_for(DEVICE, 1, 0),
        line_for(DEVICE, 2, 0),
        line_for(DEVICE, 2, 0),
        line_for(DEVICE, 3, 0),
        conflicting,
        line_for(DEVICE, 6, 0),
        b"{".to_vec(),
        extra_field.into_bytes(),
        vec![b'x'; 70_000],
        vec![b'y'; 20_000],
        line_for(OTHER, 1, 0),
    ];
    input.push(line_for(DEVICE, 7, 0));
    append(&s.export, &input);
    let site = s.site("");
    let mut live = s.open(&site, 0);
    poll_until_idle(&mut live, 0);
    assert_eq!(seqs(&s.state, DEVICE), vec![1, 2, 3, 6, 7]);
    assert_eq!(seqs(&s.state, OTHER), vec![1]);
    let h = agents(&live, 0);
    assert_eq!(h["state"], "following", "{h}");
    assert_eq!(h["stored"], 6);
    assert_eq!(h["duplicates"], 1);
    assert_eq!(h["lines_read"], 12);
    assert_eq!(h["sequence_gaps"], 1);
    assert_eq!(h["devices"], 2);
    assert_eq!(
        h["rejected"],
        serde_json::json!({"line_shape": 1, "line_too_large": 2, "record_invalid": 1, "sequence_conflict": 1})
    );
    assert_eq!(agent_feed::sequence_gaps(&s.state).unwrap(), vec![(DEVICE.to_owned(), 1, 3, 6)]);
    assert_eq!(s.through(DEVICE), 7);
    assert_eq!(s.through(OTHER), 1);
    assert_eq!(h["acknowledgement"]["state"], "written");
    // The stored bytes are exactly the record the line carried.
    let (_, source, bytes) = agent_feed::records_of(&s.state, DEVICE).unwrap().remove(0);
    assert_eq!((source.as_str(), bytes), ("tail", record(1, 0)));
    nothing_reached_the_queue(&live);
}

#[test]
fn rotation_while_behind_and_stopped_loses_nothing_and_the_gateway_rule_holds() {
    let s = Setup::new(0o750);
    let site = s.site("");
    // More than one poll's worth (4 x 256), so the manager is part-way through the first file.
    append(&s.export, &lines(DEVICE, 1, 1100));
    let mut live = s.open(&site, 0);
    live.poll(at(0)).unwrap();
    let part = seqs(&s.state, DEVICE).len();
    assert!(part > 0 && part < 1100, "{part}");
    // Running and behind: the gateway rotates twice.
    assert!(rotate(&s.export, 2, s.ack().as_ref()));
    append(&s.export, &lines(DEVICE, 1101, 1110));
    assert!(rotate(&s.export, 2, s.ack().as_ref()));
    append(&s.export, &lines(DEVICE, 1111, 1120));
    // Stopped while behind, and the gateway rotates again. It may not delete `.2`: the manager
    // has not acknowledged all of it.
    drop(live);
    assert!(!rotate(&s.export, 2, s.ack().as_ref()), "an unacknowledged file must not be deleted");
    let mut live = s.open(&site, 1);
    poll_until_idle(&mut live, 1);
    assert_eq!(seqs(&s.state, DEVICE), (1..=1120).collect::<Vec<_>>());
    assert_eq!(s.through(DEVICE), 1120);
    // Now the gateway may delete the oldest and carry on; the manager follows across it.
    assert!(rotate(&s.export, 2, s.ack().as_ref()));
    append(&s.export, &lines(DEVICE, 1121, 1130));
    drop(live);
    assert!(rotate(&s.export, 2, s.ack().as_ref()));
    append(&s.export, &lines(DEVICE, 1131, 1140));
    let mut live = s.open(&site, 2);
    poll_until_idle(&mut live, 2);
    assert_eq!(seqs(&s.state, DEVICE), (1..=1140).collect::<Vec<_>>());
    let h = agents(&live, 2);
    assert_eq!(h["duplicates"], 0);
    assert_eq!(h["gaps"], 0);
    assert_eq!(h["sequence_gaps"], 0);
    assert_eq!(h["bytes_behind"], 0);
    assert_eq!(h["files_behind"], 0);
    assert!(h["files_finished"].as_u64().unwrap() >= 4, "{h}");
    nothing_reached_the_queue(&live);
}

#[test]
fn a_restart_at_each_crash_point_loses_nothing_and_stores_nothing_twice() {
    for point in [CrashPoint::BeforeCommit, CrashPoint::AfterCommit, CrashPoint::BeforeAckRename] {
        let s = Setup::new(0o750);
        let site = s.site("");
        append(&s.export, &lines(DEVICE, 1, 10));
        // The first batch reaches the crash point and the process dies there.
        let mut live = s.open(&site, 0);
        agent_feed::arm_crash(point);
        live.poll(at(0)).unwrap();
        assert_eq!(agents(&live, 0)["last_error"], "agent_test_crash", "{point:?}");
        drop(live);
        let stored = seqs(&s.state, DEVICE);
        match point {
            CrashPoint::BeforeCommit => assert!(stored.is_empty()),
            CrashPoint::AfterCommit | CrashPoint::BeforeAckRename => assert_eq!(stored, (1..=10).collect::<Vec<_>>()),
            other => panic!("not a transport crash point: {other:?}"),
        }
        assert_eq!(s.ack(), None, "{point:?}");
        // Restarted: the same lines are taken once, and the acknowledgement catches up.
        let mut live = s.open(&site, 1);
        poll_until_idle(&mut live, 1);
        assert_eq!(seqs(&s.state, DEVICE), (1..=10).collect::<Vec<_>>(), "{point:?}");
        assert_eq!(agents(&live, 1)["duplicates"], 0, "{point:?}");
        assert_eq!(s.through(DEVICE), 10, "{point:?}");
        // A second crash with an acknowledgement already on disk: it never goes back.
        append(&s.export, &lines(DEVICE, 11, 20));
        agent_feed::arm_crash(point);
        live.poll(at(2)).unwrap();
        drop(live);
        assert_eq!(s.through(DEVICE), 10, "{point:?}");
        let mut live = s.open(&site, 3);
        poll_until_idle(&mut live, 3);
        assert_eq!(seqs(&s.state, DEVICE), (1..=20).collect::<Vec<_>>(), "{point:?}");
        assert_eq!(s.through(DEVICE), 20, "{point:?}");
        assert_eq!(agents(&live, 3)["duplicates"], 0, "{point:?}");
    }
}

#[test]
fn a_full_evidence_store_pauses_and_resumes_with_nothing_lost() {
    let s = Setup::new(0o750);
    append(&s.export, &lines(DEVICE, 1, 12));
    let small = s.site("max_records=5\n");
    let mut live = s.open(&small, 0);
    poll_until_idle(&mut live, 0);
    assert_eq!(seqs(&s.state, DEVICE), vec![1, 2, 3, 4, 5]);
    let h = agents(&live, 0);
    assert_eq!(h["state"], "store_full");
    assert_eq!(h["pause_reason"], "agent_store_full");
    assert_eq!(h["store"]["fill"], 1.0);
    assert!(h["paused_polls"].as_u64().unwrap() > 0);
    // Nothing beyond what is stored is acknowledged, so the gateway keeps the rest.
    assert_eq!(s.through(DEVICE), 5);
    drop(live);
    let larger = s.site("max_records=50\n");
    let mut live = s.open(&larger, 1);
    poll_until_idle(&mut live, 1);
    assert_eq!(seqs(&s.state, DEVICE), (1..=12).collect::<Vec<_>>());
    assert_eq!(agents(&live, 1)["state"], "following");
    assert_eq!(s.through(DEVICE), 12);
    drop(live);
    // The byte limit pauses the same way: large records into a 1 MiB store.
    let big: Vec<Vec<u8>> = (13..=120).map(|n| line_for(DEVICE, n, 12_000)).collect();
    append(&s.export, &big);
    let tight = s.site("max_bytes=1048576\n");
    let mut live = s.open(&tight, 2);
    poll_until_idle(&mut live, 2);
    let h = agents(&live, 2);
    assert_eq!(h["state"], "store_full", "{h}");
    let held = seqs(&s.state, DEVICE).len();
    assert!(held < 120, "{held}");
    assert_eq!(s.through(DEVICE), i64::try_from(held).unwrap());
    drop(live);
    let roomy = s.site("max_bytes=16777216\n");
    let mut live = s.open(&roomy, 3);
    poll_until_idle(&mut live, 3);
    assert_eq!(seqs(&s.state, DEVICE), (1..=120).collect::<Vec<_>>());
    assert_eq!(s.through(DEVICE), 120);
    nothing_reached_the_queue(&live);
}

// ------------------------------------------------------------------ backup and configuration

#[test]
fn backup_verify_and_restore_with_this_input_resume_without_loss_or_duplicates() {
    let s = Setup::new(0o750);
    let site = s.site("");
    append(&s.export, &lines(DEVICE, 1, 10));
    let mut live = s.open(&site, 0);
    poll_until_idle(&mut live, 0);
    let out = s.dir.path().join("backup");
    let report = backup_live(&s.state, &out, &BackupOptions::new(1_800_000_000)).unwrap();
    let manifest = read_manifest(&report.snapshot).unwrap();
    assert_eq!(manifest.format_version, 1);
    assert!(manifest.files.contains_key(agent_feed::EVIDENCE_DB));
    verify_snapshot(&report.snapshot, true).unwrap();
    // The original carries on past the snapshot and acknowledges more.
    append(&s.export, &lines(DEVICE, 11, 15));
    poll_until_idle(&mut live, 1);
    assert_eq!(s.through(DEVICE), 15);
    drop(live);
    // Restored: reading resumes where the copy stopped, and the acknowledgement never goes back.
    let target = s.dir.path().join("shadow-manager-restored");
    restore_snapshot(&report.snapshot, &target).unwrap();
    assert_eq!(seqs(&target, DEVICE), (1..=10).collect::<Vec<_>>());
    let mut restored = s.open_state(&site, &target, 2);
    poll_until_idle(&mut restored, 2);
    assert_eq!(seqs(&target, DEVICE), (1..=15).collect::<Vec<_>>());
    let h = agents(&restored, 2);
    assert_eq!(h["duplicates"], 0);
    assert_eq!(h["sequence_gaps"], 0);
    assert_eq!(s.through(DEVICE), 15);
    // A damaged copy of the evidence store is caught by verify.
    let copy = report.snapshot.join(agent_feed::EVIDENCE_DB);
    let mut bytes = fs::read(&copy).unwrap();
    let last = bytes.len() - 1;
    bytes[last] ^= 0xff;
    fs::write(&copy, bytes).unwrap();
    assert_eq!(verify_snapshot(&report.snapshot, false).unwrap_err().code(), "backup_file_mismatch");
}

#[test]
fn no_agents_section_means_no_change_and_removing_it_leaves_the_state_usable() {
    let s = Setup::new(0o750);
    append(&s.export, &lines(DEVICE, 1, 3));
    let plain = SiteConfig::default();
    let mut live = s.open(&plain, 0);
    poll_until_idle(&mut live, 0);
    assert_eq!(live.health(at(0)).unwrap()["feeds"], serde_json::json!({}));
    live.close(at(0)).unwrap();
    assert!(!s.state.join(agent_feed::EVIDENCE_DB).exists());
    assert_eq!(s.ack(), None);
    let report = backup_live(&s.state, &s.dir.path().join("b1"), &BackupOptions::new(1_800_000_000)).unwrap();
    assert!(!read_manifest(&report.snapshot).unwrap().files.contains_key(agent_feed::EVIDENCE_DB));
    // Turned on, then off again: the state opens and the evidence store is left as it was.
    let site = s.site("");
    let mut live = s.open(&site, 1);
    poll_until_idle(&mut live, 1);
    live.close(at(1)).unwrap();
    assert_eq!(seqs(&s.state, DEVICE), vec![1, 2, 3]);
    let mut live = s.open(&plain, 2);
    append(&s.export, &lines(DEVICE, 4, 5));
    poll_until_idle(&mut live, 2);
    live.upkeep(at(2)).unwrap();
    assert_eq!(live.health(at(2)).unwrap()["feeds"], serde_json::json!({}));
    live.close(at(2)).unwrap();
    assert_eq!(seqs(&s.state, DEVICE), vec![1, 2, 3]);
    assert_eq!(s.through(DEVICE), 3);
    // And on again: it carries on from its own position.
    let mut live = s.open(&site, 3);
    poll_until_idle(&mut live, 3);
    assert_eq!(seqs(&s.state, DEVICE), vec![1, 2, 3, 4, 5]);
    verify_snapshot(&backup_live(&s.state, &s.dir.path().join("b2"), &BackupOptions::new(1_800_000_001)).unwrap().snapshot, true)
        .unwrap();
}

#[test]
fn agent_records_never_become_cases_or_notifications() {
    let s = Setup::new(0o750);
    append(&s.export, &(1..=50).map(|n| line_for(DEVICE, n, 100)).collect::<Vec<_>>());
    let site = s.site("");
    let mut live = s.open(&site, 0);
    poll_until_idle(&mut live, 0);
    live.upkeep(at(1)).unwrap();
    assert_eq!(agents(&live, 1)["stored"], 50);
    nothing_reached_the_queue(&live);
    let health = live.health(at(1)).unwrap();
    assert_eq!(health["counters"].as_object().map(|m| m.get("admitted").cloned()), Some(None));
    assert_eq!(health["notifications"]["would_notify_batches_since_start"], 0);
}

#[test]
fn a_full_store_is_seen_by_the_stall_checker() {
    let s = Setup::new(0o750);
    append(&s.export, &lines(DEVICE, 1, 3));
    let site = s.site("max_records=1\n");
    let mut live = s.open(&site, 0);
    poll_until_idle(&mut live, 0);
    let feeds = live.health(at(0)).unwrap()["feeds"].clone();
    assert_eq!(feeds["agents"]["state"], "store_full");
    // The rule the checker applies to every extra input counts this state as trouble.
    assert_eq!(spudd::watch_health::feed_trouble(&feeds), 1);
}

/// Every file in a directory: name, length, modification time and bytes.
fn snapshot(dir: &Path) -> std::collections::BTreeMap<String, (u64, i64, i64, Vec<u8>)> {
    use std::os::unix::fs::MetadataExt;
    fs::read_dir(dir)
        .unwrap()
        .map(|e| {
            let path = e.unwrap().path();
            let m = fs::metadata(&path).unwrap();
            (path.file_name().unwrap().to_string_lossy().into_owned(), (m.len(), m.mtime(), m.mtime_nsec(), fs::read(&path).unwrap()))
        })
        .collect()
}

#[test]
fn the_source_page_shows_a_device_table_and_changes_nothing() {
    use spud_console::live::{LiveReading, LiveSource};
    let s = Setup::new(0o750);
    // One device with a hole in its sequence (4 and 5 never arrived), one without.
    let mut first = lines(DEVICE, 1, 3);
    first.push(line_for(DEVICE, 6, 0));
    append(&s.export, &first);
    append(&s.export, &lines(OTHER, 1, 2));
    let site = s.site("");
    let mut live = s.open(&site, 0);
    poll_until_idle(&mut live, 0);
    live.close(at(0)).unwrap();
    let before = snapshot(&s.state);
    let reader = spudd::live_console::LiveReader::open(&s.state, spudd::live_console::Budget::default()).unwrap();
    let LiveReading::Available(report) = reader.source() else { panic!("source unreadable") };
    // The device lines are no longer pretend inputs; the input's own card remains.
    let names: Vec<&str> = report.inputs.iter().map(|i| i.name.as_str()).collect();
    assert!(names.contains(&"feed:agents") && names.iter().all(|n| !n.contains("device")), "{names:?}");
    let LiveReading::Available(devices) = &report.devices else { panic!("devices unreadable") };
    assert_eq!(devices.len(), 2);
    let device = devices.iter().find(|d| d.device == DEVICE).unwrap();
    assert_eq!((device.epoch, device.last_sequence, device.stored, device.sequence_gaps), (1, 6, 4, 1));
    assert!(device.last_seen.is_some());
    let other = devices.iter().find(|d| d.device == OTHER).unwrap();
    assert_eq!((other.last_sequence, other.stored, other.sequence_gaps), (2, 2, 0));
    // The input's card carries the real offset (the lines read) and lag (nothing left unread).
    let input = report.inputs.iter().find(|i| i.name == "feed:agents").unwrap();
    assert!(input.offset > 0, "{input:?}");
    assert_eq!(input.behind, Some(0));
    let page = spud_console::views::live::render_source(&LiveReading::Available(report.clone()), 1_800_000_060.0).into_string();
    assert!(page.contains(&format!("title=\"{DEVICE}\"")) && page.contains(&format!("<code>{}</code>", &DEVICE[..12])));
    assert!(page.contains("Sequence gaps") && page.contains("Last seen"));
    assert_eq!(before, snapshot(&s.state), "bytes, lengths and modification times are unchanged");
}

#[test]
fn a_busy_evidence_store_is_said_to_be_busy_not_empty_and_no_input_means_no_rows() {
    use spud_console::live::{LiveReading, LiveSource};
    let s = Setup::new(0o750);
    append(&s.export, &lines(DEVICE, 1, 2));
    let site = s.site("");
    let mut live = s.open(&site, 0);
    poll_until_idle(&mut live, 0);
    live.close(at(0)).unwrap();
    let reader = spudd::live_console::LiveReader::open(&s.state, spudd::live_console::Budget::default()).unwrap();
    // A write-ahead-log reader is never locked out by a writer, so make a lock the reader meets:
    // the store (a copy of this test's own state) goes back to a rollback journal and another
    // connection holds it exclusively. A stray side file makes the reader treat it as connected,
    // as it would be while the manager runs.
    let other = spud_store::rusqlite::Connection::open(s.state.join(agent_feed::EVIDENCE_DB)).unwrap();
    other.query_row("PRAGMA journal_mode=DELETE", [], |_| Ok(())).unwrap();
    let side = s.state.join(format!("{}-wal", agent_feed::EVIDENCE_DB));
    fs::write(&side, b"").unwrap();
    mode(&side, 0o600);
    other.execute_batch("BEGIN EXCLUSIVE").unwrap();
    let LiveReading::Available(report) = reader.source() else { panic!("the page must still load") };
    assert_eq!(report.devices, LiveReading::Busy);
    let page = spud_console::views::live::render_source(&LiveReading::Available(report), 0.0).into_string();
    assert!(page.contains("Store busy") && !page.contains("No device has stored records."));
    other.execute_batch("ROLLBACK").unwrap();
    drop(other);
    let LiveReading::Available(report) = reader.source() else { panic!("source unreadable") };
    assert!(matches!(&report.devices, LiveReading::Available(d) if d.len() == 1));

    // A state that never had the input has no evidence store: an empty table, not an error.
    let none = Setup::new(0o750);
    let plain = SiteConfig::from_toml_str("schema=1\n").unwrap();
    let mut live = none.open(&plain, 0);
    live.poll(at(0)).unwrap();
    live.close(at(0)).unwrap();
    let reader = spudd::live_console::LiveReader::open(&none.state, spudd::live_console::Budget::default()).unwrap();
    let LiveReading::Available(report) = reader.source() else { panic!("source unreadable") };
    assert_eq!(report.devices, LiveReading::Available(Vec::new()));
    assert!(report.inputs.iter().all(|i| !i.name.starts_with("feed:agents")));
}

// ------------------------------------------------------------------ the gateway's side

#[test]
fn the_gateway_reads_only_an_acknowledgement_the_consumer_account_wrote() {
    let dir = privdir();
    let ack_dir = mkdir(&dir.path().join("ack"), 0o750);
    let ack = ack_dir.join("consumer-ack.json");
    assert_eq!(gateway_listen::load_shared_consumer_ack(&ack, me()).unwrap(), None);
    let file = ConsumerAck {
        schema: gateway_listen::CONSUMER_ACK_SCHEMA.into(),
        devices: vec![gateway_listen::ConsumerDevice { device: DEVICE.into(), epoch: 1, through: 4 }],
    };
    fs::write(&ack, gateway_listen::consumer_ack_bytes(&file).unwrap()).unwrap();
    mode(&ack, 0o640);
    assert_eq!(gateway_listen::load_shared_consumer_ack(&ack, me()).unwrap(), Some(file));
    // Another owner, a group-writable file or directory: refused, never trusted.
    assert!(gateway_listen::load_shared_consumer_ack(&ack, me() + 1).is_err());
    mode(&ack, 0o660);
    assert!(gateway_listen::load_shared_consumer_ack(&ack, me()).is_err());
    mode(&ack, 0o640);
    mode(&ack_dir, 0o770);
    assert!(gateway_listen::load_shared_consumer_ack(&ack, me()).is_err());
    let link = dir.path().join("link.json");
    std::os::unix::fs::symlink(&ack, &link).unwrap();
    assert!(gateway_listen::load_shared_consumer_ack(&link, me()).is_err());
}

#[test]
fn the_consumer_section_is_strict_and_a_bad_export_directory_is_refused_untouched() {
    let dir = privdir();
    let state = mkdir(&dir.path().join("gateway-state"), 0o700);
    let export = mkdir(&dir.path().join("gateway-export"), 0o755);
    let ack = mkdir(&dir.path().join("manager-ack"), 0o750).join("consumer-ack.json");
    let base = |consumer: &str| {
        format!(
            "state_dir = {:?}\nlisten = \"127.0.0.1:0\"\nca_file = \"/c/ca.pem\"\ncertificate_file = \"/c/s.pem\"\nprivate_key_file = \"/c/s.key\"\n[consumer]\n{consumer}",
            state
        )
    };
    let good = format!("export_dir = {export:?}\nack_file = {ack:?}\nuid = {}\n", me());
    let config = gateway_listen::Config::parse(&base(&good)).unwrap();
    for bad in [
        format!("export_dir = {export:?}\nack_file = {ack:?}\nuid = 0\n"),
        format!("export_dir = {export:?}\nack_file = {ack:?}\nuid = 5\nextra = 1\n"),
        format!("export_dir = {:?}\nack_file = {ack:?}\nuid = 5\n", state.join("export")),
        format!("export_dir = {export:?}\nack_file = {:?}\nuid = 5\n", state.join("consumer-ack.json")),
        format!("export_dir = {export:?}\nack_file = {:?}\nuid = 5\n", export.join("consumer-ack.json")),
        format!("export_dir = \"relative\"\nack_file = {ack:?}\nuid = 5\n"),
        format!("export_dir = {export:?}\nuid = 5\n"),
    ] {
        assert!(gateway_listen::Config::parse(&base(&bad)).is_err(), "{bad}");
    }
    // A world-readable export directory is refused before anything is written anywhere.
    let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
    let refused = runtime.block_on(gateway_listen::start(config));
    assert_eq!(refused.err().map(|e| e.code()), Some("gateway_export_dir"));
    assert_eq!(fs::read_dir(&state).unwrap().count(), 0);
    assert_eq!(fs::read_dir(&export).unwrap().count(), 0);
}

// ------------------------------------------------------------------ end to end

struct Pki {
    ca_pem: String,
    ca: CertificateDer<'static>,
    server_pem: String,
    server: CertificateDer<'static>,
    server_key_pem: String,
    client_pem: String,
    client: CertificateDer<'static>,
    client_key: Vec<u8>,
}

fn pki() -> Pki {
    let mut ca_params = CertificateParams::new(Vec::<String>::new()).unwrap();
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca_params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::DigitalSignature];
    let ca_key = KeyPair::generate().unwrap();
    let ca_cert = ca_params.self_signed(&ca_key).unwrap();
    let issuer = Issuer::new(ca_params, ca_key);
    let mut leaf = CertificateParams::new(vec!["manager.test".into()]).unwrap();
    leaf.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    leaf.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth, ExtendedKeyUsagePurpose::ClientAuth];
    let server_key = KeyPair::generate().unwrap();
    let server = leaf.signed_by(&server_key, &issuer).unwrap();
    let client_key = KeyPair::generate().unwrap();
    let client = leaf.signed_by(&client_key, &issuer).unwrap();
    Pki {
        ca_pem: ca_cert.pem(),
        ca: ca_cert.der().clone(),
        server_pem: server.pem(),
        server: server.der().clone(),
        server_key_pem: server_key.serialize_pem(),
        client_pem: client.pem(),
        client: client.der().clone(),
        client_key: client_key.serialize_der(),
    }
}

fn write_secret(path: &Path, bytes: &[u8]) {
    fs::write(path, bytes).unwrap();
    mode(path, 0o600);
}

fn hex_id(byte: u8) -> String {
    format!("{byte:02x}").repeat(16)
}

fn padded(n: i64) -> AgentEvent {
    AgentEvent::build(
        Source::Tail,
        Route::RetainOnly,
        n,
        spud_proto::map_of([("sequence", Value::from(n)), ("padding", Value::from("x".repeat(2000)))]),
    )
    .unwrap()
}

async fn deliver(addr: std::net::SocketAddr, pki: &Pki, spool: &SpoolSink<'_>) -> Result<usize, spud_wire::error::WireError> {
    let sock = tokio::net::TcpStream::connect(addr).await.unwrap();
    sock.set_nodelay(true).unwrap();
    let uplink = PinnedUplink::new(
        std::slice::from_ref(&pki.ca),
        ManagerPins::single(SpkiPin::from_cert(&pki.server).unwrap()),
        vec![pki.client.clone()],
        PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(pki.client_key.clone())),
        ServerName::try_from("manager.test").unwrap(),
    )
    .unwrap();
    // Batches of ten: a batch larger than the gateway's whole store would never be taken.
    let limits = spud_wire::limits::SessionLimits { max_batch_events: 10, ..Default::default() };
    uplink.deliver(sock, spool, spool.hello("boot", 1, limits).unwrap(), 4).await
}

/// The real pieces: an agent spool and uplink, the gateway on loopback with its consumer in a
/// separate (here: the same) account arrangement, and the manager following the export. Far
/// more records than the gateway can hold pass through, once each and in order, because the
/// manager's acknowledgement lets the gateway drain; the manager is also stopped part-way, so
/// the gateway rotates past it while it is behind.
#[tokio::test]
async fn agent_to_gateway_to_manager_stores_once_in_order_and_lets_the_gateway_drain() {
    const TOTAL: i64 = 150;
    let root = privdir();
    let gw_state = mkdir(&root.path().join("gateway-state"), 0o700);
    let certs = mkdir(&root.path().join("certs"), 0o700);
    let export_dir = mkdir(&root.path().join("gateway-export"), 0o750);
    let ack_dir = mkdir(&root.path().join("manager-ack"), 0o750);
    let manager_state = mkdir(&root.path().join("shadow-manager-e2e"), 0o700);
    fs::write(root.path().join("alerts"), "").unwrap();
    let pki = pki();
    write_secret(&certs.join("ca.pem"), pki.ca_pem.as_bytes());
    write_secret(&certs.join("server.pem"), pki.server_pem.as_bytes());
    write_secret(&certs.join("server.key"), pki.server_key_pem.as_bytes());
    let config = root.path().join("gateway.toml");
    let ack = ack_dir.join("consumer-ack.json");
    write_secret(
        &config,
        format!(
            "state_dir = {gw_state:?}\nlisten = \"127.0.0.1:0\"\nca_file = {:?}\ncertificate_file = {:?}\nprivate_key_file = {:?}\n\
             max_records = 20\nexport_max_bytes = 32768\nexport_keep = 2\nhealth_ms = 1000\n\
             [consumer]\nexport_dir = {export_dir:?}\nack_file = {ack:?}\nuid = {}\n",
            certs.join("ca.pem"),
            certs.join("server.pem"),
            certs.join("server.key"),
            me()
        )
        .as_bytes(),
    );
    // Enroll the agent's device with the gateway's own command.
    let device = SpkiPin::from_cert(&pki.client).unwrap().device_id();
    let id = device.to_string();
    let sources: serde_json::Map<String, serde_json::Value> =
        ["journal", "tail", "audit", "fim", "health", "canary", "gap", "quarantine", "policy"]
            .iter()
            .map(|s| ((*s).to_owned(), serde_json::Value::String("high".into())))
            .collect();
    let policy = spud_proto::digest::sha256_hex(b"policy");
    let request = root.path().join("request.json");
    write_secret(
        &request,
        &serde_json::to_vec(&serde_json::json!({
            "schema": "spudguard.gateway.enroll-request.v1", "device": id, "certificate_pem": pki.client_pem,
            "asset": "endpoint-a", "epoch": 1, "generation": 1, "policy": policy.as_str(),
            "detector_device": hex_id(1), "enrollment": hex_id(2), "boot": hex_id(3), "target": hex_id(4),
            "vantage": hex_id(5), "sources": sources,
        }))
        .unwrap(),
    );
    let enrolled = Command::new(env!("CARGO_BIN_EXE_spudd"))
        .args(["gateway-enroll", "--config", config.to_str().unwrap(), "--request", request.to_str().unwrap(), "--confirm", &id])
        .output()
        .unwrap();
    assert!(enrolled.status.success(), "{}", String::from_utf8_lossy(&enrolled.stderr));
    let agent = privdir();
    let db = spud_agent::state::open_state(agent.path(), 1).unwrap();
    let mut spool = SpoolSink::new(&db, device, 1, policy, Default::default()).unwrap();
    for n in 1..=TOTAL {
        spool.admit(&[padded(n)]).unwrap();
    }
    let running = gateway_listen::start(gateway_listen::Config::load(&config).unwrap()).await.unwrap();
    let site = SiteConfig::from_toml_str(&format!(
        "schema=1\n[feeds.agents]\npath={:?}\nack={ack:?}\n",
        export_dir.join("export.jsonl")
    ))
    .unwrap();
    let options = LiveOptions {
        source: root.path().join("alerts"),
        state: manager_state.clone(),
        start: Start::Beginning,
        review: None,
        publication: Default::default(),
        hot_seconds: 21600,
        headroom_events: 256,
        seal_batch_records: 3,
        pressure: None,
    };
    let mut live = Some(Live::open(options.clone(), &site, "example-collector", at(0)).unwrap());
    let mut peak_waiting = 0u64;
    for round in 0..300i64 {
        let _ = deliver(running.local_addr, &pki, &spool).await;
        running.maintain().await.unwrap();
        // The manager is stopped for a while: the gateway fills, exports and rotates without it.
        if round == 3 {
            live = None;
        }
        if round == 12 {
            live = Some(Live::open(options.clone(), &site, "example-collector", at(round)).unwrap());
        }
        if let Some(live) = live.as_mut() {
            for _ in 0..4 {
                live.poll(at(round)).unwrap();
            }
        }
        running.maintain().await.unwrap();
        let health = gateway_listen::load_health(&gw_state).unwrap();
        peak_waiting = peak_waiting.max(health.waiting_records);
        let done = spool.offer(Default::default()).unwrap().is_none()
            && seqs(&manager_state, &id).len() == usize::try_from(TOTAL).unwrap();
        if done {
            break;
        }
    }
    let live = live.unwrap();
    assert_eq!(seqs(&manager_state, &id), (1..=TOTAL).collect::<Vec<_>>());
    for (seq, source, bytes) in agent_feed::records_of(&manager_state, &id).unwrap() {
        let parsed: spud_wire::msg::EventRecord =
            spud_proto::from_slice(&bytes, &spud_proto::strict::Limits::EVENT).unwrap();
        assert_eq!(source, "tail");
        assert_eq!(parsed.body.get("data").and_then(|d| d.get("sequence")).and_then(Value::as_i64), Some(seq));
    }
    let h = agents(&live, 400);
    assert_eq!(h["duplicates"], 0, "{h}");
    assert_eq!(h["sequence_gaps"], 0, "{h}");
    assert_eq!(h["gaps"], 0, "{h}");
    assert_eq!(h["rejected"], serde_json::json!({}));
    assert!(h["files_finished"].as_u64().unwrap() >= 4, "{h}");
    // The acknowledgement, read the way the gateway reads it, covers everything.
    let file = gateway_listen::load_shared_consumer_ack(&ack, me()).unwrap().unwrap();
    assert_eq!(file.devices.len(), 1);
    assert_eq!((file.devices[0].device.as_str(), file.devices[0].through), (id.as_str(), TOTAL));
    // The gateway drained because of it: never more than its limit waiting, nearly all released.
    running.maintain().await.unwrap();
    let health = gateway_listen::load_health(&gw_state).unwrap();
    assert_eq!(health.consumer_ack, "ok");
    assert_eq!(health.export_error, "");
    assert!(peak_waiting <= 20, "{peak_waiting}");
    assert!(health.drained_records >= u64::try_from(TOTAL).unwrap() - 2, "{health:?}");
    assert!(health.store_records <= 2, "{health:?}");
    // Two separate directories: nothing of the manager's in the gateway's, nor the reverse.
    assert!(!gw_state.join("consumer-ack.json").exists());
    assert!(!gw_state.join("export.jsonl").exists());
    for entry in fs::read_dir(&export_dir).unwrap() {
        let meta = entry.unwrap().metadata().unwrap();
        assert_eq!(meta.permissions().mode() & 0o7777, 0o640);
    }
    assert_eq!(fs::metadata(&ack).unwrap().permissions().mode() & 0o7777, 0o640);
    nothing_reached_the_queue(&live);
    running.finished().await.unwrap();
}
