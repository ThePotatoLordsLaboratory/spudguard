//! Closing evidence that accumulates in shadow, with no model call: the pinned agent fixture
//! (`spud-agent/tests/fixtures/detect_events.jsonl`) delivered on two days through the real
//! path, then a third day's upkeep deciding the deferred rows.
//!
//! Day one: every would-be case is the first of its rule on the machine, so the never-list
//! keeps each open and nothing is deferred. Day two: the same records again (new event ids, a
//! day later); the ones the never-list does not hold stay open only because they are not a day
//! old, so each gets a deferred row (three of them). Day three: upkeep decides them, and "unreviewed after a
//! day" records a would-close for each. No other class can: no site binding is supplied for a
//! case (a routine match is no case), there is no model verdict, and so no earlier would-close
//! of the binding or model class for a repeat to follow.
#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::indexing_slicing)]
use spud_proto::{Value, strict::Limits, types::Timestamp};
use spudd::{
    follow::Start,
    gateway_listen,
    live::{Live, LiveOptions},
    site::SiteConfig,
};
use std::{fs, io::Write, os::unix::fs::PermissionsExt, path::Path};

const FIXTURE: &str = include_str!("../../spud-agent/tests/fixtures/detect_events.jsonl");
const DEVICE: &str = "1a2b3c4d5e6f7a8b9c0d1e2f3a4b5c6d7e8f9a0b1c2d3e4f5a6b7c8d9e0f1a2b";
const NOW: i64 = 1_700_001_000;
const DAY: i64 = 86_400;

fn at(n: i64) -> Timestamp {
    Timestamp::from_secs_f64((NOW + n) as f64).unwrap()
}

fn dir(path: &Path, bits: u32) -> std::path::PathBuf {
    fs::create_dir(path).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(bits)).unwrap();
    path.to_path_buf()
}

/// The fixture's records as export lines, observed `shift` seconds later, sequence from `first`.
fn day_lines(first: i64, shift: i64) -> Vec<Vec<u8>> {
    FIXTURE
        .lines()
        .filter(|l| !l.is_empty())
        .enumerate()
        .map(|(n, text)| {
            let mut event = spud_proto::strict::parse(text.as_bytes(), &Limits::EVENT).unwrap();
            let Value::Object(map) = &mut event else { panic!() };
            let observed = map.get("observed_ms").and_then(Value::as_i64).unwrap() + shift * 1000;
            map.insert("observed_ms".into(), Value::from(observed));
            if shift > 0 {
                let id = map.get("event_id").and_then(Value::as_str).unwrap().to_owned();
                map.insert("event_id".into(), Value::from(format!("{id}-{shift}")));
            }
            let source = map.get("source").and_then(Value::as_str).unwrap().to_owned();
            let record = spud_wire::msg::EventRecord {
                source: source.clone(),
                boot_id: None,
                cursor: None,
                observed_ms: observed,
                received_ms: observed,
                truncated: false,
                gap: false,
                body: event,
            }
            .canonical_bytes(16_384)
            .unwrap();
            gateway_listen::export_line(DEVICE, 1, first + i64::try_from(n).unwrap(), &source, &record).unwrap()
        })
        .collect()
}

fn run(cases: &str) -> serde_json::Value {
    let tmp = tempfile::tempdir().unwrap();
    fs::set_permissions(tmp.path(), fs::Permissions::from_mode(0o700)).unwrap();
    let state = dir(&tmp.path().join("shadow-manager-test"), 0o700);
    fs::write(tmp.path().join("alerts"), "").unwrap();
    let export = dir(&tmp.path().join("gateway-export"), 0o750).join("export.jsonl");
    let ack = dir(&tmp.path().join("manager-ack"), 0o750).join("consumer-ack.json");
    let append = |lines: Vec<Vec<u8>>| {
        let mut file = fs::OpenOptions::new().create(true).append(true).open(&export).unwrap();
        fs::set_permissions(&export, fs::Permissions::from_mode(0o640)).unwrap();
        for line in lines {
            file.write_all(&line).unwrap();
            file.write_all(b"\n").unwrap();
        }
        file.sync_all().unwrap();
    };
    let site = SiteConfig::from_toml_str(&format!(
        "{}\n[feeds.agents]\npath={export:?}\nack={ack:?}\ncases={cases:?}\nfold=false\n[feeds.agents.devices.\"{DEVICE}\"]\nagent_id=\"002\"\nname=\"host1\"\n",
        spudd::site::testing::EXAMPLE_TOML,
    ))
    .unwrap();
    let options = LiveOptions {
        source: tmp.path().join("alerts"),
        state: state.clone(),
        start: Start::Beginning,
        review: None,
        publication: Default::default(),
        hot_seconds: 21600,
        headroom_events: 256,
        seal_batch_records: 3,
        pressure: None,
    };
    let mut live = Live::open(options, &site, site.collector_id(), at(0)).unwrap();
    let settle = |live: &mut Live<'_>, n: i64| {
        for k in 0..30 {
            live.poll(at(n + k)).unwrap();
        }
        live.upkeep(at(n + 30)).unwrap();
    };
    append(day_lines(1, 0));
    settle(&mut live, 0);
    let day_one = live.health(at(30)).unwrap()["closing"].clone();
    assert_eq!(day_one["deferred"]["put_today"], 0, "day one: every case is a first appearance: {day_one}");
    append(day_lines(14, DAY));
    settle(&mut live, DAY);
    let day_two = live.health(at(DAY + 30)).unwrap()["closing"].clone();
    // Day three: upkeep decides the rows that are due.
    live.upkeep(at(2 * DAY + 60)).unwrap();
    let day_three = live.health(at(2 * DAY + 60)).unwrap()["closing"].clone();
    live.close(at(2 * DAY + 60)).unwrap();
    let mut out = Vec::new();
    spudd::agent_decide::export_decisions(&state, 0, 253_402_300_799, &mut out).unwrap();
    let rules: Vec<(i64, Option<u32>, String)> = out
        .split(|b| *b == b'\n')
        .filter(|l| !l.is_empty())
        .map(|l| spudd::agent_decide::parse_decision_line(l).unwrap())
        .map(|d| (d.record, d.rule_id, d.outcome))
        .collect();
    serde_json::json!({"day_two": day_two, "day_three": day_three, "rules": rules})
}

#[test]
fn the_pinned_fixture_over_two_days_earns_would_closes_for_the_unreviewed_class_only() {
    for cases in ["shadow", "on"] {
        let days = run(cases);
        let (two, three) = (&days["day_two"], &days["day_three"]);
        // Day two: the low and medium alerts the never-list does not hold are deferred: records
        // 1, 2 and 4 (an SSH login, a login for a user that does not exist, a session opened).
        // Record 3 was "this user's first sudo on this host" (5403) on day one; on day two it is
        // judged by another rule, whose first case on the machine is a first appearance. The
        // root shell, the high promiscuous-mode alerts and the watched file (audit records do not
        // say whether they change keys, tasks, services or accounts, so "not supplied"), and the
        // line that could not be read are held by the never-list.
        let rules = days["rules"].as_array().unwrap();
        assert_eq!(rules[2][1], 5403, "{cases}: day one, record 3");
        assert_ne!(rules[15][1], 5403, "{cases}: day two, record 3 again: {:?}", rules[15]);
        assert_eq!(two["deferred"]["put_today"], 3, "{cases}: {two}");
        assert_eq!(two["never_holds_today"]["never_first_appearance"], 1, "{cases}: {two}");
        let holds = &two["never_holds_today"];
        assert!(holds["never_root_shell_without_session"].as_u64().unwrap() >= 1, "{cases}: {holds}");
        assert!(holds["never_high_or_critical"].as_u64().unwrap() >= 2, "{cases}: {holds}");
        assert!(holds["never_keys_tasks_services_or_accounts"].as_u64().unwrap() >= 1, "{cases}: {holds}");
        assert!(holds["never_about_the_sensors"].as_u64().unwrap() >= 1, "{cases}: {holds}");
        assert!(two["not_decided_today"].as_object().unwrap().is_empty(), "{cases}: {two}");
        // Day three: each deferred row is decided once, as a would-close of the unreviewed class.
        assert_eq!(three["deferred"]["decided_today"], 3, "{cases}: {three}");
        assert_eq!(three["deferred"]["waiting"], 0, "{cases}: {three}");
        let classes = &three["classes"];
        assert_eq!(classes["unreviewed_after_a_day"]["would_close_today"], 3, "{cases}: {three}");
        assert_eq!(classes["unreviewed_after_a_day"]["progress"]["would_close"], 3, "{cases}: {three}");
        assert_eq!(classes["unreviewed_after_a_day"]["progress"]["would_close_needed"], 497, "{cases}: {three}");
        for other in ["site_binding", "repeat_of_closed", "model_expected"] {
            assert_eq!(classes[other]["progress"]["would_close"], 0, "{cases} {other}: {three}");
        }
        for class in ["site_binding", "repeat_of_closed", "model_expected", "unreviewed_after_a_day"] {
            assert_eq!(classes[class]["mode_in_force"], "shadow");
        }
        assert_eq!((three["errors"].as_u64(), three["refused_live"].as_u64()), (Some(0), Some(0)), "{cases}: {three}");
    }
}
