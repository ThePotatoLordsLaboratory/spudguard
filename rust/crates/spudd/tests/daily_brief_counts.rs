//! The daily brief's day counts ([`spudd::day_counts`]) against a store too large to count in a
//! read's hold: the counts kept while things happen give exact figures, the old way of counting
//! the day's rows gives "not available", and a day this manager did not count says so in plain
//! words. Its own test binary: it shortens the reads' hold for the whole process, so a store of
//! test size stands for one of millions of rows.
#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::indexing_slicing)]
use spud_proto::{Value, strict::Limits, types::Timestamp};
use spud_store::rusqlite::{Connection, OpenFlags, params};
use spudd::{
    brief_days, daily_brief,
    follow::Start,
    gateway_listen,
    live::{Live, LiveOptions},
    site::SiteConfig,
};
use std::{
    fs,
    io::Write,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
};

const FIXTURE: &str = include_str!("../../spud-agent/tests/fixtures/detect_events.jsonl");
const NODE_A: &str = "1a2b3c4d5e6f7a8b9c0d1e2f3a4b5c6d7e8f9a0b1c2d3e4f5a6b7c8d9e0f1a2b";
const NOW: i64 = 1_700_001_000;
const DAY: i64 = 86_400;
/// Rows added to the day so that counting them does not fit in the shortened hold.
const FILLER: i64 = 200_000;

fn at(n: i64) -> Timestamp {
    Timestamp::from_secs_f64((NOW + n) as f64).unwrap()
}

fn mkdir(path: &Path, bits: u32) -> PathBuf {
    fs::create_dir(path).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(bits)).unwrap();
    path.to_path_buf()
}

fn append(path: &Path, lines: &[Vec<u8>]) {
    let mut file = fs::OpenOptions::new().create(true).append(true).open(path).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o640)).unwrap();
    for line in lines {
        file.write_all(line).unwrap();
        file.write_all(b"\n").unwrap();
    }
    file.sync_all().unwrap();
}

/// The fixture's records as export lines of `NODE_A`, observed `shift` seconds later.
fn fixture_lines(first: i64, shift: i64) -> Vec<Vec<u8>> {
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
            gateway_listen::export_line(NODE_A, 1, first + i64::try_from(n).unwrap(), &source, &record).unwrap()
        })
        .collect()
}

fn alert(n: i64, rule: &str, level: i64) -> Vec<u8> {
    serde_json::json!({"timestamp": NOW + DAY + n, "agent": {"id": "002", "name": "host-a.example.org"},
        "rule": {"id": rule, "level": level, "description": "Machine supplied description"}, "data": {}})
    .to_string()
    .into_bytes()
}

fn count(conn: &Connection, sql: &str, args: impl spud_store::rusqlite::Params) -> u64 {
    u64::try_from(conn.query_row(sql, args, |r| r.get::<_, i64>(0)).unwrap()).unwrap()
}

fn brief_of(state: &Path, site: &SiteConfig, day: i64, form: daily_brief::Form) -> Vec<u8> {
    let mut out = Vec::new();
    daily_brief::run(state, site, Some(&brief_days::date(day)), form, None, (NOW + 3 * DAY) as f64, &mut out).unwrap();
    out
}

#[test]
fn a_store_too_large_to_count_in_the_hold_still_gives_exact_day_numbers() {
    let tmp = tempfile::tempdir().unwrap();
    fs::set_permissions(tmp.path(), fs::Permissions::from_mode(0o700)).unwrap();
    let state = mkdir(&tmp.path().join("shadow-manager-test"), 0o700);
    let alerts = tmp.path().join("alerts");
    fs::write(&alerts, "").unwrap();
    let export = mkdir(&tmp.path().join("gateway-export"), 0o750).join("export.jsonl");
    let ack = mkdir(&tmp.path().join("manager-ack"), 0o750).join("consumer-ack.json");
    let text = format!(
        "{}\n[feeds.agents]\npath={export:?}\nack={ack:?}\ncases=\"shadow\"\n[feeds.agents.devices.\"{NODE_A}\"]\n\
         agent_id=\"002\"\nname=\"node-a\"\n",
        spudd::site::testing::EXAMPLE_TOML
    );
    let site = SiteConfig::from_toml_str(&text).unwrap();
    let options = LiveOptions {
        source: alerts.clone(),
        state: state.clone(),
        start: Start::Beginning,
        review: None,
        publication: Default::default(),
        hot_seconds: 21_600,
        headroom_events: 256,
        seal_batch_records: 2000,
        pressure: None,
    };
    let mut live = Live::open(options, &site, site.collector_id(), at(0)).unwrap();
    // Day one: the fixture. Counting begins with its first record, inside the day.
    append(&export, &fixture_lines(1, 0));
    for k in 0..20 {
        live.poll(at(k)).unwrap();
    }
    live.upkeep(at(30)).unwrap();
    // Day two: the fixture again and one alert-file line at a high level, counted whole.
    live.upkeep(at(DAY)).unwrap();
    append(&export, &fixture_lines(14, DAY));
    fs::OpenOptions::new().append(true).open(&alerts).unwrap().write_all(&[alert(1, "100743", 12), b"\n".to_vec()].concat()).unwrap();
    for k in 0..20 {
        live.poll(at(DAY + 100 + k * 10)).unwrap();
    }
    live.upkeep(at(DAY + 400)).unwrap();
    live.upkeep(at(2 * DAY + 60)).unwrap();
    live.finish_brief(at(2 * DAY + 60));
    live.close(at(2 * DAY + 120)).unwrap();
    let day = (NOW + DAY).div_euclid(DAY);
    let (from, to) = ((day * DAY) as f64, ((day + 1) * DAY) as f64);

    // The day grows by many rows, stored and decided as the manager would: each row and its day
    // counts in one transaction (here in one, for speed).
    {
        let conn = Connection::open(state.join("agent-evidence.sqlite")).unwrap();
        conn.execute_batch("BEGIN").unwrap();
        let first: i64 = conn.query_row("SELECT max(seq) FROM agent_records", [], |r| r.get(0)).unwrap();
        conn.execute(
            "WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i+1 FROM n WHERE i<?1) \
             INSERT INTO agent_records(device,epoch,seq,source,record,digest,stored) \
             SELECT ?2,1,?3+i,'tail',x'7b7d','filler',?4+(i%80000) FROM n",
            params![FILLER, NODE_A, first, from + 500.0],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO agent_decisions(record,device,asset,mapped,observed_ms,decided,mode,outcome,routine,late) \
             SELECT id,device,'002',1,0,stored,'shadow','no_match',0,0 FROM agent_records WHERE digest='filler'",
            [],
        )
        .unwrap();
        for (sql, n) in [
            ("UPDATE agent_record_days SET count=count+?2 WHERE day=?1 AND device=?3 AND source='tail'", FILLER),
            ("UPDATE agent_decision_days SET count=count+?2 WHERE day=?1 AND device=?3 AND name='total'", FILLER),
        ] {
            conn.execute(sql, params![day, n, NODE_A]).unwrap();
        }
        conn.execute(
            "INSERT INTO agent_record_days(day,device,source,count) VALUES(?1,?2,'tail',?3) ON CONFLICT DO NOTHING",
            params![day, NODE_A, FILLER],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO agent_decision_days(day,device,name,count) VALUES(?1,?2,'outcome:no_match',?3) \
             ON CONFLICT(day,device,name) DO UPDATE SET count=count+excluded.count",
            params![day, NODE_A, FILLER],
        )
        .unwrap();
        for (counter, kind) in [("stored", "records"), ("decide_records", "decisions")] {
            conn.execute("UPDATE agent_counters SET value=value+?1 WHERE name=?2", params![FILLER, counter]).unwrap();
            conn.execute("UPDATE agent_day_counting SET counted=counted+?1 WHERE name=?2", params![FILLER, kind]).unwrap();
        }
        conn.execute_batch("COMMIT").unwrap();
    }
    let evidence = Connection::open_with_flags(state.join("agent-evidence.sqlite"), OpenFlags::SQLITE_OPEN_READ_ONLY).unwrap();
    let stored = count(&evidence, "SELECT count(*) FROM agent_records WHERE stored>=?1 AND stored<?2", params![from, to]);
    let decided = count(&evidence, "SELECT count(*) FROM agent_decisions WHERE decided>=?1 AND decided<?2", params![from, to]);
    let would_be = count(
        &evidence,
        "SELECT count(*) FROM agent_decisions WHERE decided>=?1 AND decided<?2 AND outcome IN ('would_be_case','case')",
        params![from, to],
    );
    let high = count(
        &evidence,
        "SELECT count(*) FROM agent_decisions WHERE decided>=?1 AND decided<?2 AND outcome IN ('would_be_case','case') \
         AND (CASE WHEN named_by='native' THEN native_level ELSE rule_level END)>=10",
        params![from, to],
    );
    assert!(stored > FILLER as u64 && would_be > 0);

    // The day the manager began counting (it started inside it) says from when, in plain words.
    let first: serde_json::Value = serde_json::from_slice(&brief_of(&state, &site, day - 1, daily_brief::Form::Json)).unwrap();
    assert_eq!(
        first["day_counts"],
        serde_json::json!({"records": "part", "decisions": "part", "cases": "part", "counted_from": NOW as f64}),
    );
    let text = String::from_utf8(brief_of(&state, &site, day - 1, daily_brief::Form::Text)).unwrap();
    assert!(text.contains("This manager counted this day itself only from 22:30 UTC"), "{text}");

    // Reads held a few milliseconds: counting this day's rows does not fit, the day counts do.
    daily_brief::testing_shorter_hold(3);
    let brief: serde_json::Value = serde_json::from_slice(&brief_of(&state, &site, day, daily_brief::Form::Json)).unwrap();
    assert_eq!(brief["not_available"], serde_json::json!([]), "{brief:#}");
    assert_eq!(brief["day_counts"], serde_json::json!({"records": "whole", "decisions": "whole", "cases": "whole", "counted_from": null}));
    let happened = &brief["what_happened"];
    assert_eq!(happened["agent_records"]["stored"], stored);
    assert_eq!(happened["agent_records"]["partial"], false);
    assert_eq!(happened["agent_records"]["by_device"]["node-a"], stored);
    assert_eq!(happened["decisions"]["total"], decided);
    assert!(happened["decisions"]["by_outcome"]["no_match"].as_u64().unwrap() >= FILLER as u64);
    assert_eq!(happened["decisions"]["would_be_cases"], would_be);
    let cases = &brief["needs_a_person"]["high_cases"];
    assert_eq!(cases["count"], high + 1, "the agent records' high ones and the alert-file line: {cases:#}");
    assert_eq!(cases["partial"], false, "exact, not at least");
    let on: u64 = cases["machines"].as_array().unwrap().iter().map(|m| m["count"].as_u64().unwrap()).sum();
    assert_eq!(on, high + 1);
    assert!(cases["machines"].as_array().unwrap().iter().any(|m| m["machine"] == "node-a"));
    let text = String::from_utf8(brief_of(&state, &site, day, daily_brief::Form::Text)).unwrap();
    assert!(!text.contains("at least"), "{text}");
    assert!(!text.contains("no counts of its own"), "{text}");

    // The same store as an older build leaves it, without the day counts: the old way counts the
    // day's rows and cannot within the hold.
    {
        let conn = Connection::open(state.join("agent-evidence.sqlite")).unwrap();
        conn.execute_batch("DROP TABLE agent_day_counting; DROP TABLE agent_day_counting_spans;").unwrap();
    }
    let brief: serde_json::Value = serde_json::from_slice(&brief_of(&state, &site, day, daily_brief::Form::Json)).unwrap();
    let missing = brief["not_available"].as_array().unwrap();
    assert!(missing.contains(&"agent_records".into()), "{missing:?}");
    assert_eq!(brief["what_happened"]["agent_records"]["stored"], serde_json::Value::Null);
    assert_eq!(brief["needs_a_person"]["high_cases"]["count"], serde_json::Value::Null);
    assert_eq!(brief["day_counts"]["records"], "none");
    let text = String::from_utf8(brief_of(&state, &site, day, daily_brief::Form::Text)).unwrap();
    assert!(text.contains("This manager has no counts of its own for all of this day"), "{text}");
}
