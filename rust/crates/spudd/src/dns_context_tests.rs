//! `[feeds.dns]`: the site keys, the snapshot's states and checks, health, the evidence layer,
//! and that a DNS outage stays this input's own state. Synthetic summaries, documentation
//! addresses only.
use super::*;
use crate::site::SiteConfig;
use spud_proto::types::Timestamp;

const NOW: f64 = 1_800_000_000.0;

fn device(ip: &str, queries: u64, mac: Option<&str>) -> serde_json::Value {
    serde_json::json!({
        "ip": ip,
        "asset_id": mac.map(|_| format!("asset-{}", "a".repeat(64))),
        "mac_claim": mac,
        "identity_assurance": if mac.is_some() { "controller_time_bracketed_claim" } else { "unresolved" },
        "endpoint_authenticated": false,
        "containment_eligible": false,
        "queries": queries,
        "nxdomain": queries.min(2),
        "servfail": 0,
        "missing_question": 0,
        "first_at": NOW - 600.0,
        "last_at": NOW - 10.0,
    })
}

/// A summary as the receiver writes it, made at `generated_at`.
fn summary(generated_at: f64, devices: Vec<serde_json::Value>, truncated: bool) -> serde_json::Value {
    serde_json::json!({
        "schema_version": 1, "generated_at": generated_at, "status": "current", "last_success": generated_at,
        "inventory_status": "current", "inventory_last_success": generated_at, "source": "example-dns",
        "source_transport": "pinned_ssh", "timestamp_basis": "producer_utc_claim", "endpoint_authenticated": false,
        "response_enabled": false, "domains_collected": false, "answers_collected": false, "retained_records": 40,
        "database_bytes": 4096, "counters": {"received_events": 3}, "window_seconds": 900, "window_records": 40,
        "window_limit": 10000, "window_truncated": false, "devices": devices, "devices_truncated": truncated,
        "identity_meaning": "Controller time-bracketed association claims; not authenticated endpoint identity.",
    })
}

fn usual() -> serde_json::Value {
    summary(NOW, vec![device("192.0.2.10", 37, Some("02:00:5e:00:53:01")), device("192.0.2.11", 4, None), device("fe80::1%2", 1, None)], false)
}

struct Place {
    _dir: tempfile::TempDir,
    input: DnsInput,
}

fn place() -> Place {
    let dir = tempfile::tempdir().unwrap();
    let input = DnsInput { snapshot: dir.path().join("dns-context.json"), stale_after_seconds: DEFAULT_STALE_AFTER_SECONDS };
    Place { _dir: dir, input }
}

fn write(p: &Place, bytes: &[u8]) {
    // A new file each time, as the receiver replaces it: the change is seen even within one
    // second of the last write.
    let temp = p.input.snapshot.with_extension("tmp");
    std::fs::write(&temp, bytes).unwrap();
    std::fs::rename(&temp, &p.input.snapshot).unwrap();
}

fn state(source: &DnsSource, now: f64) -> (String, Option<String>) {
    let h = source.health(now);
    (h["state"].as_str().unwrap().to_owned(), h["last_error"].as_str().map(str::to_owned))
}

#[test]
fn the_site_keys_are_optional_strict_and_bounded() {
    let site = SiteConfig::from_toml_str("schema=1").unwrap();
    assert!(site.feeds().dns.is_none());
    let site = SiteConfig::from_toml_str("schema=1\n[feeds.dns]\nsnapshot=\"/srv/example/dns-context.json\"\n").unwrap();
    let dns = site.feeds().dns.clone().unwrap();
    assert_eq!(dns.snapshot, std::path::PathBuf::from("/srv/example/dns-context.json"));
    assert_eq!(dns.stale_after_seconds, DEFAULT_STALE_AFTER_SECONDS);
    let site = SiteConfig::from_toml_str("schema=1\n[feeds.dns]\nsnapshot=\"/srv/example/dns-context.json\"\nstale_after_seconds=600\n").unwrap();
    assert_eq!(site.feeds().dns.as_ref().unwrap().stale_after_seconds, 600);
    for bad in [
        "schema=1\n[feeds.dns]\n",
        "schema=1\n[feeds.dns]\nsnapshot=\"dns-context.json\"\n",
        "schema=1\n[feeds.dns]\nsnapshot=\"/srv/example/dns-context.json\"\nstale_after_seconds=59\n",
        "schema=1\n[feeds.dns]\nsnapshot=\"/srv/example/dns-context.json\"\nstale_after_seconds=86401\n",
        "schema=1\n[feeds.dns]\nsnapshot=\"/srv/example/dns-context.json\"\nsite_id=\"x\"\n",
    ] {
        assert!(SiteConfig::from_toml_str(bad).is_err(), "{bad}");
    }
}

#[test]
fn a_summary_is_read_as_the_receiver_wrote_it_and_anything_else_is_refused() {
    let s = parse(usual().to_string().as_bytes()).unwrap();
    assert_eq!((s.listed, s.rows.len(), s.status), (3, 2, "current"));
    let code = |v: serde_json::Value| parse(v.to_string().as_bytes()).unwrap_err().code();
    let mut extra = usual();
    extra["domains"] = serde_json::json!(["example.org"]);
    assert_eq!(code(extra), "dns_snapshot_schema");
    let mut names = usual();
    names["domains_collected"] = true.into();
    assert_eq!(code(names), "dns_snapshot_constants");
    let mut window = usual();
    window["window_seconds"] = 3600.into();
    assert_eq!(code(window), "dns_snapshot_constants");
    let mut status = usual();
    status["status"] = "fine".into();
    assert_eq!(code(status), "dns_snapshot_status");
    let mut time = usual();
    time["generated_at"] = "now".into();
    assert_eq!(code(time), "dns_snapshot_time");
    assert_eq!(code(summary(NOW, (0..65).map(|n| device(&format!("198.51.100.{n}"), 1, None)).collect(), true)), "dns_snapshot_devices");
    for d in [
        device("192.0.2.300", 1, None),
        device("2001:DB8::1", 1, None),
        device("192.0.2.10", 1, Some("02:00:5E:00:53:01")),
        device("192.0.2.10", 1, Some("ff:ff:ff:ff:ff:ff")),
        device("192.0.2.10", 10_001, None),
    ] {
        assert_eq!(code(summary(NOW, vec![d.clone()], false)), "dns_snapshot_device", "{d}");
    }
    let mut more = device("192.0.2.10", 1, None);
    more["nxdomain"] = 2.into();
    assert_eq!(code(summary(NOW, vec![more], false)), "dns_snapshot_device");
    assert_eq!(code(summary(NOW, vec![device("192.0.2.10", 1, None), device("192.0.2.10", 2, None)], false)), "dns_snapshot_device");
    assert_eq!(parse(b"{\"schema_version\":1").unwrap_err().code(), "dns_snapshot_json");
    assert_eq!(parse(&vec![b' '; MAX_SNAPSHOT_BYTES as usize + 1]).unwrap_err().code(), "dns_snapshot_oversize");
}

#[test]
fn the_snapshot_is_missing_following_stale_invalid_or_oversize_and_read_again_only_when_it_changes() {
    let p = place();
    let source = DnsSource::new(&p.input);
    source.refresh();
    assert_eq!(state(&source, NOW), ("missing".into(), None));
    write(&p, usual().to_string().as_bytes());
    source.refresh();
    assert_eq!(state(&source, NOW + 60.0), ("following".into(), None));
    let h = source.health(NOW + 60.0);
    assert_eq!((h["devices"].as_u64(), h["generated_at"].as_f64(), h["age_seconds"].as_f64()), (Some(3), Some(NOW), Some(60.0)));
    assert_eq!((h["reads"].as_u64(), h["refusals"].as_u64()), (Some(1), Some(0)));
    // Unchanged: not read again.
    source.refresh();
    assert_eq!(source.health(NOW)["reads"].as_u64(), Some(1));
    // Older than the limit: stale, still read.
    assert_eq!(state(&source, NOW + 1_201.0), ("stale".into(), None));
    // Dated ahead of this clock by more than five minutes: refused in health.
    assert_eq!(state(&source, NOW - 301.0), ("invalid".into(), Some("dns_snapshot_future".into())));
    // Not the summary's shape: invalid, and the earlier reading is not used.
    write(&p, b"{\"schema_version\":2}");
    source.refresh();
    assert_eq!(state(&source, NOW), ("invalid".into(), Some("dns_snapshot_schema".into())));
    assert_eq!(source.health(NOW)["devices"], serde_json::Value::Null);
    // Too large: refused before it is read.
    write(&p, &vec![b' '; MAX_SNAPSHOT_BYTES as usize + 1]);
    source.refresh();
    assert_eq!(state(&source, NOW), ("invalid".into(), Some("dns_snapshot_oversize".into())));
    // Not a regular file.
    std::fs::remove_file(&p.input.snapshot).unwrap();
    std::fs::create_dir(&p.input.snapshot).unwrap();
    source.refresh();
    assert_eq!(state(&source, NOW), ("invalid".into(), Some("dns_snapshot_not_file".into())));
    std::fs::remove_dir(&p.input.snapshot).unwrap();
    source.refresh();
    assert_eq!(state(&source, NOW), ("missing".into(), None));
    write(&p, usual().to_string().as_bytes());
    source.refresh();
    assert_eq!(state(&source, NOW), ("following".into(), None));
    assert_eq!(source.health(NOW)["refusals"].as_u64(), Some(3));
}

#[test]
fn the_layer_shows_the_address_s_counts_and_claim_as_context() {
    let p = place();
    write(&p, usual().to_string().as_bytes());
    let source = DnsSource::new(&p.input);
    let seed = NOW - 120.0;
    let ip = |s: &str| s.parse::<IpAddr>().unwrap();
    let d = source.context(ip("192.0.2.10"), seed, NOW + 30.0).unwrap();
    assert_eq!(d.window, (-780, 120));
    assert!(!d.stale && !d.devices_truncated);
    assert_eq!(d.holder, DnsHolder::Claimed("02:00:5e:00:53:01".into()));
    assert_eq!(d.counts, Some(DnsCounts { queries: 37, nxdomain: 2, servfail: 0 }));
    let d = source.context(ip("192.0.2.11"), seed, NOW).unwrap();
    assert_eq!((d.holder, d.counts.map(|c| c.queries)), (DnsHolder::Unresolved, Some(4)));
    let d = source.context(ip("192.0.2.12"), seed, NOW).unwrap();
    assert_eq!((d.holder, d.counts), (DnsHolder::NotListed, Some(DnsCounts::default())));
    // Made long after the summary: marked stale.
    assert!(source.context(ip("192.0.2.10"), seed, NOW + 1_300.0).unwrap().stale);
    // A case long before the summary's window: the summary says nothing of its time.
    assert_eq!(source.context(ip("192.0.2.10"), NOW - 900.0 - 1_201.0, NOW), Err(Why::NotAvailable));
    // A cut summary: an address not listed is unknown, not quiet.
    write(&p, summary(NOW, vec![device("192.0.2.10", 37, None)], true).to_string().as_bytes());
    let d = source.context(ip("192.0.2.12"), seed, NOW).unwrap();
    assert_eq!((d.holder, d.counts, d.devices_truncated), (DnsHolder::Unknown, None, true));
    // The producer could not read the DNS server: not available.
    let mut down = usual();
    down["status"] = "unavailable".into();
    write(&p, down.to_string().as_bytes());
    assert_eq!(source.context(ip("192.0.2.10"), seed, NOW), Err(Why::NotAvailable));
    // Missing or refused: not available.
    write(&p, b"[]");
    assert_eq!(source.context(ip("192.0.2.10"), seed, NOW), Err(Why::NotAvailable));
    std::fs::remove_file(&p.input.snapshot).unwrap();
    assert_eq!(source.context(ip("192.0.2.10"), seed, NOW), Err(Why::NotAvailable));
}

#[test]
fn a_dns_outage_is_only_its_own_state_and_never_another_input_s() {
    let dir = tempfile::tempdir().unwrap();
    let state_dir = dir.path().join("state");
    std::fs::create_dir(&state_dir).unwrap();
    std::fs::set_permissions(&state_dir, std::os::unix::fs::PermissionsExt::from_mode(0o700)).unwrap();
    let flow = dir.path().join("alerts.jsonl");
    std::fs::write(&flow, b"").unwrap();
    let snapshot = dir.path().join("dns-context.json");
    let now = Timestamp::from_secs_f64(NOW).unwrap();
    let with = |dns: bool| {
        let mut text = format!("schema=1\n[feeds.flow]\npath={:?}\n", flow.to_str().unwrap());
        if dns {
            text.push_str(&format!("[feeds.dns]\nsnapshot={:?}\n", snapshot.to_str().unwrap()));
        }
        SiteConfig::from_toml_str(&text).unwrap()
    };
    // Without `[feeds.dns]`: no `dns` member at all.
    let site = with(false);
    let feeds = crate::feeds::Feeds::open(site.feeds(), site.flow(), &state_dir, now).unwrap();
    let plain = feeds.health(now).unwrap();
    assert!(plain.get("dns").is_none());
    // With it and no snapshot: `dns` is missing, the flow input exactly as without it.
    let site = with(true);
    let feeds = crate::feeds::Feeds::open(site.feeds(), site.flow(), &state_dir, now).unwrap();
    let health = feeds.health(now).unwrap();
    assert_eq!(health["dns"]["state"], "missing");
    assert_eq!(health["flow"], plain["flow"]);
    // Refused and stale snapshots: still only its own state.
    std::fs::write(&snapshot, b"not json").unwrap();
    feeds.refresh_dns();
    let health = feeds.health(now).unwrap();
    assert_eq!((health["dns"]["state"].as_str(), health["dns"]["last_error"].as_str()), (Some("invalid"), Some("dns_snapshot_json")));
    assert_eq!(health["flow"], plain["flow"]);
    std::fs::remove_file(&snapshot).unwrap();
    std::fs::write(&snapshot, usual().to_string()).unwrap();
    feeds.refresh_dns();
    let health = feeds.health(Timestamp::from_secs_f64(NOW + 5_000.0).unwrap()).unwrap();
    assert_eq!(health["dns"]["state"], "stale");
    assert!(health["flow"]["last_error"].is_null());
}

#[test]
fn an_address_listed_under_several_holders_is_added_up_and_claimed_only_when_the_claims_agree() {
    let a = "02:00:5e:00:53:01";
    let b = "02:00:5e:00:53:02";
    let bytes = |devices: Vec<serde_json::Value>| serde_json::to_vec(&summary(NOW, devices, false)).unwrap();
    // Unresolved first, then claimed: one row, counts added, the one claim kept.
    let s = parse(&bytes(vec![device("192.0.2.10", 3, None), device("192.0.2.10", 5, Some(a)), device("192.0.2.11", 1, None)])).unwrap();
    let row = &s.rows[&"192.0.2.10".parse::<IpAddr>().unwrap()];
    assert_eq!((row.counts.queries, row.counts.nxdomain, row.mac.as_deref()), (8, 4, Some(a)));
    assert_eq!((s.rows.len(), s.listed), (2, 3));
    // Two different devices claimed the address within the window: no claim, counts still added.
    let s = parse(&bytes(vec![device("192.0.2.10", 3, Some(a)), device("192.0.2.10", 5, Some(b))])).unwrap();
    let row = &s.rows[&"192.0.2.10".parse::<IpAddr>().unwrap()];
    assert_eq!((row.counts.queries, row.mac.as_deref()), (8, None));
    // The same address and holder twice is still refused.
    assert_eq!(parse(&bytes(vec![device("192.0.2.10", 1, Some(a)), device("192.0.2.10", 2, Some(a))])).unwrap_err().code(), "dns_snapshot_device");
}

/// The snapshot is opened as the other external files are: a link is not followed, a FIFO does
/// not block the open, and only the file that was examined is read (intake review F5).
#[test]
fn a_link_or_a_fifo_at_the_snapshot_path_is_refused_at_once() {
    let p = place();
    let source = DnsSource::new(&p.input);
    write(&p, usual().to_string().as_bytes());
    source.refresh();
    assert_eq!(state(&source, NOW), ("following".into(), None));
    // A link to a good summary elsewhere is not followed.
    let elsewhere = p.input.snapshot.with_file_name("elsewhere.json");
    std::fs::write(&elsewhere, usual().to_string().as_bytes()).unwrap();
    std::fs::remove_file(&p.input.snapshot).unwrap();
    std::os::unix::fs::symlink(&elsewhere, &p.input.snapshot).unwrap();
    source.refresh();
    assert_eq!(state(&source, NOW), ("invalid".into(), Some("dns_snapshot_not_file".into())));
    // A FIFO with no writer: refused at once, the open does not wait for a writer.
    std::fs::remove_file(&p.input.snapshot).unwrap();
    let made = std::process::Command::new("mkfifo").arg(&p.input.snapshot).status();
    if made.is_ok_and(|s| s.success()) {
        let started = std::time::Instant::now();
        source.refresh();
        assert!(started.elapsed() < std::time::Duration::from_secs(5));
        assert_eq!(state(&source, NOW), ("invalid".into(), Some("dns_snapshot_not_file".into())));
        std::fs::remove_file(&p.input.snapshot).unwrap();
    }
    write(&p, usual().to_string().as_bytes());
    source.refresh();
    assert_eq!(state(&source, NOW), ("following".into(), None));
}

/// The open itself refuses what the examination did not see: a FIFO swapped in after the look
/// does not block, and another file is not read (the identity check after the open).
#[test]
fn the_open_reads_only_the_file_that_was_examined() {
    let p = place();
    write(&p, usual().to_string().as_bytes());
    let before = std::fs::symlink_metadata(&p.input.snapshot).unwrap();
    // The same file: read.
    assert!(super::read_examined(&p.input.snapshot, &before).is_ok());
    // Replaced after the look: refused, not read.
    write(&p, usual().to_string().as_bytes());
    assert_eq!(super::read_examined(&p.input.snapshot, &before).unwrap_err().code(), "dns_snapshot_changed");
    // A FIFO swapped in after the look: refused at once.
    std::fs::remove_file(&p.input.snapshot).unwrap();
    if std::process::Command::new("mkfifo").arg(&p.input.snapshot).status().is_ok_and(|s| s.success()) {
        let started = std::time::Instant::now();
        assert!(super::read_examined(&p.input.snapshot, &before).is_err());
        assert!(started.elapsed() < std::time::Duration::from_secs(5));
    }
}
