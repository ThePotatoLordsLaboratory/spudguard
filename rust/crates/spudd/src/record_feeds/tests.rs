//! The record feeds' findings and the new built-in entries, each with one case that gives its
//! outcome and one that looks like it and does not. Made-up values, documentation addresses.
#![allow(clippy::unwrap_used, clippy::indexing_slicing, clippy::panic)]
use super::*;
use crate::{
    playbook::{Details, Kept},
    playbook_shadow::{Ending, Step},
    site::SiteConfig,
};
use spud_store::rusqlite::Connection;
use std::os::unix::fs::PermissionsExt;

const T: i64 = 1_800_000_000;

fn ts(t: i64) -> Timestamp {
    Timestamp::from_secs_f64(t as f64).unwrap()
}

fn sha(parts: &[&str]) -> String {
    spud_proto::digest::sha256_hex(parts.join("\0").as_bytes()).as_str().to_owned()
}

fn line(kind: RecordKind, text: &str) -> Record {
    fr::check_line(kind, text.as_bytes()).unwrap()
}

fn gateway_change(at: i64, field: &str, old: &str, new: &str) -> fr::GatewaySettings {
    let id = sha(&[fr::GATEWAY_SETTINGS_SCHEMA, "change", "default", &at.to_string()]);
    let text = format!(
        r#"{{"changes":[{{"field":"{field}","new":{new},"old":{old}}}],"id":"{id}","kind":"change","observed_at":{at},"previous_observed_at":{},"schema":"spudguard.gateway-settings.v1","site_name":"default"}}"#,
        at - 86_400
    );
    let Record::GatewaySettings(r) = line(RecordKind::GatewaySettings, &text) else { panic!() };
    r
}

fn middleware(audit: &str, event: &str, success: bool, method: Option<&str>, address: &str, at: i64) -> fr::Middleware {
    let method = method.map_or("null".to_owned(), |m| format!("\"{m}\""));
    let text = format!(
        r#"{{"address":"{address}","audit_id":"{audit}","authorized":true,"credential_type":null,"event":"{event}","id":"{}","method":{method},"schema":"spudguard.truenas-middleware.v1","server":"store-a","success":{success},"time":{at},"username":"admin-a"}}"#,
        sha(&[fr::TRUENAS_MIDDLEWARE_SCHEMA, "store-a", audit])
    );
    let Record::TruenasMiddleware(r) = line(RecordKind::TruenasMiddleware, &text) else { panic!() };
    r
}

/// An inventory of `store-a`: one pool (size, free), one dataset's newest snapshot, and the tasks
/// given as `(id, hour)` daily tasks on `tank-a/share`.
fn inventory(at: i64, size: i64, free: i64, newest: i64, tasks: &[(i64, &str)]) -> fr::Inventory {
    let items: Vec<String> = tasks
        .iter()
        .map(|(id, hour)| {
            format!(
                r#"{{"dataset":"tank-a/share","enabled":true,"id":{id},"lifetime_unit":"WEEK","lifetime_value":2,"recursive":false,"schedule":{{"dom":"*","dow":"*","hour":"{hour}","minute":"0","month":"*"}}}}"#
            )
        })
        .collect();
    let text = format!(
        r#"{{"alerts":{{"count":0,"items":[],"not_dismissed":0,"truncated":false}},"id":"{}","iscsi_sessions":{{"count":0,"items":[],"truncated":false}},"observed_at":{at},"parts":{{"alerts":"ok","iscsi_sessions":"ok","pools":"ok","smb_sessions":"ok","snapshot_tasks":"ok","snapshots":"ok"}},"pools":{{"count":1,"items":[{{"free":{free},"healthy":true,"name":"tank-a","size":{size},"status":"ONLINE"}}],"truncated":false}},"schema":"spudguard.truenas-inventory.v1","server":"store-a","smb_sessions":{{"count":0,"items":[],"truncated":false}},"snapshot_tasks":{{"count":{},"items":[{}],"truncated":false}},"snapshots":{{"datasets":[{{"dataset":"tank-a/share","held":0,"holds_unknown":0,"newest":{newest},"snapshots":10}}],"datasets_truncated":0,"pages_truncated":false,"total":10}}}}"#,
        sha(&[fr::TRUENAS_INVENTORY_SCHEMA, "store-a", &at.to_string()]),
        tasks.len(),
        items.join(",")
    );
    let Record::TruenasInventory(r) = line(RecordKind::TruenasInventory, &text) else { panic!() };
    r
}

fn counters_text(hour: i64, queries: i64) -> String {
    format!(
        r#"{{"counters":{{"clients":[{{"client":"192.0.2.10","list_matches":{{}},"long_names":0,"parent_zones":3,"parent_zones_capped":false,"queries":{queries},"txt":0}}],"hour_start":{hour},"lists":[],"long_name_threshold":52,"rows":{queries},"rows_clients_dropped":0,"rows_outside_hour":0,"rows_refused":0,"schema":"spudguard.dns-counters.v1"}},"received_at":{}.5,"schema":"spudguard.dns-counters-record.v1","site_id":"site-a"}}"#,
        hour + 3_720
    )
}

fn counters(hour: i64, queries: i64) -> fr::Counters {
    let text = counters_text(hour, queries);
    let Record::DnsCounters(r) = line(RecordKind::DnsCounters, &text) else { panic!() };
    r
}

fn rules(found: &[Map]) -> Vec<&str> {
    found.iter().map(|f| f.get("signature_id").and_then(Value::as_str).unwrap()).collect()
}

// ------------------------------------------------------------------------- the findings

#[test]
fn gateway_changes_give_one_finding_per_kind_and_settings_records_none() {
    let notes = Notes::default();
    let r = gateway_change(T, "upnp", "false", "true");
    let found = gateway_findings(&r, &notes);
    assert_eq!(rules(&found), ["gw-upnp-change"]);
    assert_eq!(found[0].get("announcement").and_then(Value::as_str), Some("not_covered"));
    // Look-alike: a settings record (the baseline) is no change.
    let settings = fr::check_line(RecordKind::GatewaySettings, spud_ingest_settings_line().as_bytes()).unwrap();
    let Record::GatewaySettings(s) = settings else { panic!() };
    assert!(gateway_findings(&s, &notes).is_empty());
    // The same record again gives the same finding (its id is the record's).
    assert_eq!(gateway_findings(&r, &notes), found);
}

/// The settings record of `spud-feeds/FEEDSD-INSTALL.md`, with its id.
fn spud_ingest_settings_line() -> String {
    format!(
        r#"{{"forwards":[],"id":"{}","ips_mode":"ips","kind":"settings","observed_at":{T},"parts":{{"networkconf":"ok","portforward":"ok","setting":"ok"}},"remote_management":null,"schema":"spudguard.gateway-settings.v1","site_name":"default","upnp":false,"wan_ipv6":false,"wan_ipv6_modes":{{"wan-a":"disabled"}}}}"#,
        sha(&[fr::GATEWAY_SETTINGS_SCHEMA, "settings", "default", &T.to_string()])
    )
}

#[test]
fn storage_audit_records_are_named_by_what_they_did() {
    let notes = Notes::default();
    let id = |n: u8| format!("00000000-0000-4000-8000-0000000000{n:02x}");
    let cases = [
        (middleware(&id(1), "METHOD_CALL", true, Some("pool.snapshot.delete"), "198.51.100.20", T), "nas-delete"),
        (middleware(&id(2), "METHOD_CALL", true, Some("pool.dataset.delete"), "198.51.100.20", T), "nas-delete"),
        // Look-alike: an update of a snapshot task is not a delete.
        (
            middleware(&id(3), "METHOD_CALL", true, Some("pool.snapshottask.update"), "198.51.100.20", T),
            "nas-admin-change",
        ),
        (middleware(&id(4), "AUTHENTICATION", false, None, "198.51.100.20", T), "nas-signin-failure"),
        (middleware(&id(5), "AUTHENTICATION", true, None, "198.51.100.20", T), "nas-signin-success"),
    ];
    for (r, rule) in cases {
        let found = middleware_findings(&r, &notes);
        assert_eq!(rules(&found), [rule], "{:?}", r.method);
        assert_eq!(found[0].get("src_ip").and_then(Value::as_str), Some("198.51.100.20"));
    }
}

#[test]
fn schedules_give_their_longest_period() {
    let s = |f: [&str; 5]| schedule_period(&f.map(|x| Some(x.to_owned())));
    assert_eq!(s(["0", "0", "*", "*", "*"]), Some(86_400));
    assert_eq!(s(["0", "*", "*", "*", "*"]), Some(3_600));
    assert_eq!(s(["*/15", "*", "*", "*", "*"]), Some(900));
    assert_eq!(s(["0", "*/6", "*", "*", "*"]), Some(6 * 3_600));
    assert_eq!(s(["0", "0", "*", "*", "sun"]), Some(7 * 86_400));
    assert_eq!(s(["0", "0", "1", "*", "*"]), Some(31 * 86_400));
    assert_eq!(schedule_period(&[None, Some("0".into()), Some("*".into()), Some("*".into()), Some("*".into())]), None);
}

#[test]
fn a_task_gone_and_snapshots_past_their_schedule_give_a_daily_line_once() {
    let notes = Notes::default();
    let mut views = BTreeMap::new();
    let day = 86_400;
    // First sight: nothing to compare, nothing found.
    assert!(
        inventory_findings(&inventory(T, 1_000, 400, T - 600, &[(3, "0"), (4, "0")]), &mut views, &notes).is_empty()
    );
    // A day later, task 4 gone and the snapshots fresh: one line for the task.
    let found = inventory_findings(&inventory(T + day, 1_000, 400, T + day - 600, &[(3, "0")]), &mut views, &notes);
    assert_eq!(rules(&found), ["nas-snapshot-task-gone"]);
    // Look-alike: an inventory not newer than the last one changes and finds nothing.
    assert!(inventory_findings(&inventory(T + day, 1_000, 400, 0, &[]), &mut views, &notes).is_empty());
    // Two days on, the newest snapshot is older than a day and six hours: stale, once a day.
    let at = T + 3 * day;
    let stale = inventory_findings(&inventory(at, 1_000, 400, at - day - 7 * 3_600, &[(3, "0")]), &mut views, &notes);
    assert_eq!(rules(&stale), ["nas-snapshot-stale"]);
    let again =
        inventory_findings(&inventory(at + 3_600, 1_000, 400, at - day - 7 * 3_600, &[(3, "0")]), &mut views, &notes);
    assert_eq!(again[0].get("event_id"), stale[0].get("event_id"), "the same task and day: one case");
    // Look-alike: a snapshot inside the period and grace is not stale.
    let fresh = inventory(at + 2 * 3_600, 1_000, 400, at, &[(3, "0")]);
    assert!(inventory_findings(&fresh, &mut views, &notes).is_empty());
    // A task new to the manager is not judged until it has been known for its period and grace.
    let mut new_views = BTreeMap::new();
    assert!(inventory_findings(&inventory(T, 1_000, 400, 0, &[(9, "0")]), &mut new_views, &notes).is_empty());
}

#[test]
fn free_space_rising_by_more_than_a_fifth_of_used_within_two_hours_is_found() {
    let notes = Notes::default();
    let mut views = BTreeMap::new();
    inventory_findings(&inventory(T, 1_000, 400, T, &[]), &mut views, &notes);
    // Used 600; free up by 130 (over 120) within the hour.
    assert_eq!(
        rules(&inventory_findings(&inventory(T + 3_600, 1_000, 530, T, &[]), &mut views, &notes)),
        ["nas-free-space-jump"]
    );
    // Look-alike: up by 90 of 470 used, under a fifth.
    assert!(inventory_findings(&inventory(T + 7_200, 1_000, 620, T, &[]), &mut views, &notes).is_empty());
    // Look-alike: a large rise, but over more than two hours.
    assert!(inventory_findings(&inventory(T + 7_200 + 7_201, 1_000, 900, T, &[]), &mut views, &notes).is_empty());
}

#[test]
fn dns_outliers_need_a_learned_high_and_the_floor() {
    let mut clients = BTreeMap::new();
    let day = 86_400;
    let start = (T / day) * day;
    // Six days learned at a high of 300: not enough days yet, even for a large hour.
    for d in 0..6 {
        assert!(dns_findings(&counters(start + d * day, 300), &mut clients).is_empty());
    }
    let mut early = clients.clone();
    assert!(dns_findings(&counters(start + 6 * day + 3_600, 5_000), &mut early).is_empty(), "six days before it");
    dns_findings(&counters(start + 6 * day, 300), &mut clients);
    // With seven days: over three times the high and the floor.
    let found = dns_findings(&counters(start + 8 * day, 5_000), &mut clients);
    assert_eq!(rules(&found), ["dns-client-outlier"]);
    assert_eq!(found[0].get("src_ip").and_then(Value::as_str), Some("192.0.2.10"));
    // Look-alike: over three times a small high but under the floor of 1,000 queries.
    let mut quiet = BTreeMap::new();
    for d in 0..8 {
        dns_findings(&counters(start + d * day, 100), &mut quiet);
    }
    assert!(dns_findings(&counters(start + 9 * day, 900), &mut quiet).is_empty());
    // Bounded: at most fifteen days per client.
    assert!(clients.values().all(|c| c.days.len() <= DNS_LEARN_DAYS as usize + 1));
}

// --------------------------------------------------------------- the entries, end to end

fn queue() -> (tempfile::TempDir, Connection) {
    let dir = tempfile::tempdir().unwrap();
    let conn = Connection::open(dir.path().join("q.sqlite")).unwrap();
    conn.execute_batch(crate::closing::SCHEMA).unwrap();
    crate::closing::upgrade_case_facts(&conn).unwrap();
    crate::playbook_shadow::open(&conn, ts(T - 86_400)).unwrap();
    (dir, conn)
}

fn site() -> SiteConfig {
    SiteConfig::from_toml_str("schema=1\n[[flow.network]]\ncidr='192.0.2.0/24'\nname='MAIN LAN'\n").unwrap()
}

fn outcome(conn: &Connection, event: &Map) -> (String, String, Option<String>) {
    let id = event.get("event_id").and_then(Value::as_str).unwrap();
    let r = crate::playbook_shadow::outcome_of(conn, id).unwrap().unwrap_or_else(|| panic!("no outcome for {id}"));
    (r.playbook, r.outcome, r.never_excused)
}

fn end(conn: &Connection, step: &mut Step, event: &Map, details: Option<Details>, at: i64) {
    let kept = if crate::agent_decide::is_agent_case(event) {
        Kept::Facts(crate::closing::RecordFacts::NOT_SUPPLIED)
    } else {
        Kept::NotAgent
    };
    let ending = Ending { kept, details, would_be: true, real_end: "would_be".into() };
    crate::playbook_shadow::on_end(conn, step, event, ending, ts(at));
}

/// A case from sensor records named by one of the manager's own rules.
fn sensor(id: &str, rule: &str, src: Option<&str>, at: i64) -> Map {
    let mut m = Map::new();
    m.insert("event_id".into(), id.into());
    m.insert("source_format".into(), "wazuh-alert".into());
    m.insert("signature_id".into(), rule.into());
    m.insert("detector_severity".into(), "medium".into());
    m.insert("observed_at".into(), Value::from(at));
    m.insert("source_metadata".into(), Value::Object(crate::object([("agent_id_claim", Value::from("002"))])));
    m.insert("src_ip".into(), src.map_or(Value::Null, Value::from));
    m.insert(crate::agent_decide::INPUT_MEMBER.into(), crate::agent_decide::INPUT_NAME.into());
    m
}

fn product(name: &str) -> Option<Details> {
    Some(Details { product: Some(name.into()), ..Default::default() })
}

fn away_state() -> (tempfile::TempDir, PathBuf) {
    let dir = tempfile::tempdir().unwrap();
    let state = dir.path().join("shadow-manager-test");
    std::fs::create_dir(&state).unwrap();
    std::fs::set_permissions(&state, std::fs::Permissions::from_mode(0o700)).unwrap();
    std::fs::write(state.join("SHADOW-LIVE"), "").unwrap();
    (dir, state)
}

#[test]
fn secret_reads_are_never_excused_and_told_now_and_a_uid_switch_is_told_now() {
    let (_d, conn) = queue();
    let mut step = Step::for_site(&site());
    let at = T + 60;
    for (id, rule) in [("s1", pb::SECRET_DECOY_RULE), ("s2", pb::SECRET_TOUCH_RULE), ("s3", pb::SECRET_UNRESOLVED_RULE)]
    {
        let e = sensor(id, rule, None, at);
        end(&conn, &mut step, &e, None, at);
        assert_eq!(
            outcome(&conn, &e),
            ("secret_path_read".into(), "now".into(), Some("secret_path_read".into())),
            "{rule}"
        );
    }
    let uid = sensor("s4", pb::UID_CHANGE_RULE, None, at);
    end(&conn, &mut step, &uid, Some(Details { uid_change: Some(true), ..Default::default() }), at);
    assert_eq!(outcome(&conn, &uid), ("secret_read_uid_change".into(), "now".into(), None));
    // Look-alike: the same rule from the old system's alert file is no sensor record of ours.
    let mut old = sensor("s5", pb::SECRET_TOUCH_RULE, None, at);
    old.remove(crate::agent_decide::INPUT_MEMBER);
    end(&conn, &mut step, &old, None, at);
    assert!(crate::playbook_shadow::outcome_of(&conn, "s5").unwrap().is_none());
}

#[test]
fn product_sign_in_failures_are_counted_until_a_burst_or_an_outside_source() {
    let (_d, conn) = queue();
    let mut step = Step::for_site(&site());
    // Look-alike of the burst: one failure from inside, history kept: counted.
    let one = sensor("f0", pb::PRODUCT_LOGIN_FAILURE_RULE, Some("192.0.2.50"), T);
    end(&conn, &mut step, &one, product("proxmox_ve"), T + 1);
    assert_eq!(outcome(&conn, &one).1, "close_routine");
    // Five from one address within ten minutes: the fifth is told now.
    for n in 1..5 {
        let e = sensor(&format!("f{n}"), pb::PRODUCT_LOGIN_FAILURE_RULE, Some("192.0.2.50"), T + n * 60);
        end(&conn, &mut step, &e, product("proxmox_ve"), T + n * 60 + 1);
        let want = if n == 4 { "now" } else { "close_routine" };
        assert_eq!(outcome(&conn, &e).1, want, "failure {n}");
    }
    // From outside the site: told now at once.
    let outside = sensor("f9", pb::PRODUCT_LOGIN_FAILURE_RULE, Some("203.0.113.9"), T + 3_600);
    end(&conn, &mut step, &outside, product("proxmox_ve"), T + 3_601);
    assert_eq!(outcome(&conn, &outside).1, "now");
    // No address: cannot be counted per source, listed.
    let none = sensor("f10", pb::PRODUCT_LOGIN_FAILURE_RULE, None, T + 7_200);
    end(&conn, &mut step, &none, product("proxmox_ve"), T + 7_201);
    assert_eq!(outcome(&conn, &none).1, "daily");
}

#[test]
fn a_product_sign_in_from_a_new_address_is_listed_and_told_now_while_away() {
    let (_d, conn) = queue();
    let (_s, state) = away_state();
    let mut step = Step::for_site(&site());
    step.watch_away(&state);
    let first = sensor("ok1", pb::PRODUCT_LOGIN_SUCCESS_RULE, Some("192.0.2.60"), T);
    end(&conn, &mut step, &first, product("vaultwarden"), T + 1);
    assert_eq!(outcome(&conn, &first).1, "daily", "a new address");
    let seen = sensor("ok2", pb::PRODUCT_LOGIN_SUCCESS_RULE, Some("192.0.2.60"), T + 600);
    end(&conn, &mut step, &seen, product("vaultwarden"), T + 601);
    assert_eq!(outcome(&conn, &seen).1, "close_routine", "seen before");
    // Away: a new address is told now; a known one (the look-alike) is still counted.
    crate::announce_away::announce(
        &state,
        crate::announce_away::Request::Until { until: T + 30 * 86_400, reason: "travel" },
        T + 700,
    )
    .unwrap();
    let new_away = sensor("ok3", pb::PRODUCT_LOGIN_SUCCESS_RULE, Some("198.51.100.77"), T + 1_000);
    end(&conn, &mut step, &new_away, product("vaultwarden"), T + 1_001);
    assert_eq!(outcome(&conn, &new_away).1, "now");
    let known_away = sensor("ok4", pb::PRODUCT_LOGIN_SUCCESS_RULE, Some("192.0.2.60"), T + 1_200);
    end(&conn, &mut step, &known_away, product("vaultwarden"), T + 1_201);
    assert_eq!(outcome(&conn, &known_away).1, "close_routine");
    // Another product on the same machine from that address is new for it.
    let other = sensor("ok5", pb::PRODUCT_LOGIN_SUCCESS_RULE, Some("192.0.2.60"), T + 1_300);
    end(&conn, &mut step, &other, product("home_assistant"), T + 1_301);
    assert_eq!(outcome(&conn, &other).1, "now");
}

#[test]
fn a_gateway_settings_change_is_told_now_unless_announced() {
    let (_d, conn) = queue();
    let (_s, state) = away_state();
    let mut step = Step::for_site(&site());
    let r = gateway_change(T, "upnp", "false", "true");
    let mut notes = Notes::default();
    notes.refresh(&state);
    let found = gateway_findings(&r, &notes);
    end(&conn, &mut step, &found[0], None, T + 60);
    assert_eq!(outcome(&conn, &found[0]), ("gateway_settings_change".into(), "now".into(), None));
    // Look-alike: the same change, announced the evening before the read: listed daily.
    crate::announce_settings::announce(
        &state,
        crate::announce_settings::Request::Until {
            kind: "gateway_settings",
            until: T - 40_000,
            reason: "UPnP for a console",
        },
        T - 50_000,
    )
    .unwrap();
    notes.refresh(&state);
    let r2 = gateway_change(
        T + 1,
        "forward_added",
        "null",
        r#"{"enabled":true,"inside_address":"192.0.2.41","inside_port":"8080","interface":"wan","name":"web-b","outside_port":"80","protocol":"tcp","source":"any"}"#,
    );
    let found = gateway_findings(&r2, &notes);
    end(&conn, &mut step, &found[0], None, T + 60);
    assert_eq!(outcome(&conn, &found[0]), ("gateway_settings_change".into(), "daily".into(), None));
}

#[test]
fn storage_deletes_are_told_now_and_sign_ins_counted() {
    let (_d, conn) = queue();
    let mut step = Step::for_site(&site());
    let notes = Notes::default();
    let id = |n: u8| format!("00000000-0000-4000-8000-0000000001{n:02x}");
    let del = middleware_findings(
        &middleware(&id(1), "METHOD_CALL", true, Some("pool.snapshot.delete"), "192.0.2.5", T),
        &notes,
    );
    end(&conn, &mut step, &del[0], None, T + 10);
    assert_eq!(outcome(&conn, &del[0]), ("storage_delete".into(), "now".into(), None));
    // Look-alike: another watched call is listed.
    let other =
        middleware_findings(&middleware(&id(2), "METHOD_CALL", true, Some("user.create"), "192.0.2.5", T), &notes);
    end(&conn, &mut step, &other[0], None, T + 10);
    assert_eq!(outcome(&conn, &other[0]), ("storage_admin_change".into(), "daily".into(), None));
    // Sign-in failures: counted, then told now at five from one address in ten minutes.
    for n in 0..5u8 {
        let f = middleware_findings(
            &middleware(&id(10 + n), "AUTHENTICATION", false, None, "192.0.2.5", T + i64::from(n) * 30),
            &notes,
        );
        end(&conn, &mut step, &f[0], None, T + 200);
        assert_eq!(outcome(&conn, &f[0]).1, if n == 4 { "now" } else { "close_routine" }, "failure {n}");
    }
    // A success from a new address is listed; the same address again is counted.
    let s1 = middleware_findings(&middleware(&id(20), "AUTHENTICATION", true, None, "192.0.2.6", T), &notes);
    end(&conn, &mut step, &s1[0], None, T + 300);
    assert_eq!(outcome(&conn, &s1[0]), ("storage_signin_success".into(), "daily".into(), None));
    let s2 = middleware_findings(&middleware(&id(21), "AUTHENTICATION", true, None, "192.0.2.6", T + 60), &notes);
    end(&conn, &mut step, &s2[0], None, T + 300);
    assert_eq!(outcome(&conn, &s2[0]).1, "close_routine");
}

#[test]
fn inventory_and_dns_findings_are_listed_daily() {
    let (_d, conn) = queue();
    let mut step = Step::for_site(&site());
    let notes = Notes::default();
    let mut views = BTreeMap::new();
    inventory_findings(&inventory(T, 1_000, 400, T, &[(3, "0")]), &mut views, &notes);
    let gone = inventory_findings(&inventory(T + 3_600, 1_000, 400, T, &[]), &mut views, &notes);
    let jump = inventory_findings(&inventory(T + 7_200, 1_000, 700, T, &[]), &mut views, &notes);
    end(&conn, &mut step, &gone[0], None, T + 3_700);
    end(&conn, &mut step, &jump[0], None, T + 7_300);
    assert_eq!(outcome(&conn, &gone[0]), ("storage_snapshots_lapsing".into(), "daily".into(), None));
    assert_eq!(outcome(&conn, &jump[0]), ("storage_free_space_jump".into(), "daily".into(), None));
    let mut clients = BTreeMap::new();
    let day = 86_400;
    let start = (T / day) * day;
    for d in 0..8 {
        dns_findings(&counters(start + d * day, 200), &mut clients);
    }
    let found = dns_findings(&counters(start + 8 * day, 4_000), &mut clients);
    end(&conn, &mut step, &found[0], None, start + 8 * day + 4_000);
    assert_eq!(outcome(&conn, &found[0]), ("dns_client_outlier".into(), "daily".into(), None));
}

#[test]
fn learned_state_round_trips_and_a_broken_one_is_refused() {
    let (_dir, state) = away_state();
    let file = state.join(STATE_FILE);
    let mut learned = Learned::fresh();
    dns_findings(&counters(T - T % 3_600, 10), &mut learned.dns);
    inventory_findings(&inventory(T, 1_000, 400, T, &[(3, "0")]), &mut learned.inventory, &Notes::default());
    learned.save(&file).unwrap();
    assert_eq!(Learned::load(&file).unwrap(), learned);
    std::fs::write(&file, b"{\"format\":\"other\"}").unwrap();
    assert!(Learned::load(&file).is_err());
}

#[test]
fn a_record_dated_ahead_of_now_does_not_end_what_is_learned_from_true_ones() {
    let ahead = T + 400 * 86_400;
    assert!(dated_ahead(&Record::TruenasInventory(inventory(ahead, 1_000, 100, T, &[])), T));
    assert!(dated_ahead(&Record::DnsCounters(counters(ahead / 3_600 * 3_600, 5)), T));
    assert!(!dated_ahead(&Record::TruenasInventory(inventory(T + 60, 1_000, 100, T, &[])), T));
    assert!(!dated_ahead(&Record::GatewaySettings(gateway_change(ahead, "upnp", "false", "true")), T));

    // What one left in the state before is forgotten, and the true records are compared again.
    let notes = Notes::default();
    let mut learned = Learned::fresh();
    inventory_findings(&inventory(ahead, 1_000, 100, T, &[(1, "3")]), &mut learned.inventory, &notes);
    dns_findings(&counters(ahead / 3_600 * 3_600, 5), &mut learned.dns);
    learned.forget_ahead(T);
    assert!(learned.inventory.is_empty() && learned.dns.is_empty());
    inventory_findings(&inventory(T, 1_000, 100, T, &[(1, "3")]), &mut learned.inventory, &notes);
    learned.forget_ahead(T);
    let found = inventory_findings(&inventory(T + 60, 1_000, 100, T, &[]), &mut learned.inventory, &notes);
    assert_eq!(rules(&found), [pb::NAS_TASK_GONE_RULE]);
}

/// The same through the input itself.
#[test]
fn an_input_learns_nothing_from_a_record_dated_ahead_of_now() {
    use std::io::Write;
    let dir = tempfile::tempdir().unwrap();
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    let path = dir.path().join("counters.jsonl");
    let mut file = std::fs::File::create(&path).unwrap();
    for hour in [T / 3_600 * 3_600 - 3_600, (T + 400 * 86_400) / 3_600 * 3_600] {
        let body = counters_text(hour, 5);
        assert_eq!(body.lines().count(), 1);
        writeln!(file, "{body}").unwrap();
    }
    let state = dir.path().join("shadow-manager-fixture");
    std::fs::create_dir(&state).unwrap();
    std::fs::set_permissions(&state, std::fs::Permissions::from_mode(0o700)).unwrap();
    let mut manager = Manager::open_shadow_live(&state, spud_detect::Config::default()).unwrap();
    let mut input = Input {
        kind: RecordKind::DnsCounters,
        path,
        stale_after_seconds: None,
        new_path_at_end: false,
        promote_high_impact_to_cases: false,
        follower: None,
        store: FollowStore::open(&state.join("follow.sqlite"), "feed:dns_counters", T as f64).unwrap(),
        state: "waiting_for_file",
        error: None,
        methods_not_known: BTreeMap::new(),
    };
    let (mut learned, notes, mut recent) = (Learned::fresh(), Notes::default(), VecDeque::new());
    // One was learned from before, by an earlier build.
    dns_findings(&counters((T + 400 * 86_400) / 3_600 * 3_600, 5), &mut learned.dns);
    let file = dir.path().join(STATE_FILE);
    let mut cx = Cx { learned: &mut learned, notes: &notes, recent: &mut recent, file: &file, saved: Ok(()) };
    input.poll(&mut manager, &mut cx, ts(T)).unwrap();
    let counts = input.store.counters().unwrap();
    assert_eq!((counts.get("accepted"), counts.get("rejected_dated_ahead")), (Some(&1), Some(&1)), "{counts:?}");
    let days: Vec<i64> = learned.dns.values().flat_map(|c| c.days.iter().map(|(d, _)| *d)).collect();
    assert_eq!(days, [(T - 3_600).div_euclid(86_400)]);
}

#[test]
fn the_documented_example_parses_and_an_unknown_member_is_refused() {
    let block = crate::freshness::tests::example_block("# BEGIN record feeds example", "# END record feeds example");
    let site = SiteConfig::from_toml_str(&format!("schema = 1\n{block}\n")).unwrap();
    let named: Vec<&str> = inputs(site.feeds()).iter().map(|(k, _)| k.input()).collect();
    assert_eq!(named, ["gateway_settings", "truenas_inventory", "truenas_middleware", "dns_counters"]);
    // What an older manager does with a member it does not know, this one does too.
    for bad in [
        "[feeds.gateway_settings]\npath = \"/x\"\nextra = 1\n",
        "[feeds.dns_counters]\npath = \"relative\"\n",
        "[feeds.truenas_inventory]\npath = \"/x\"\nstale_after_seconds = 10\n",
        "[feeds.truenas_middleware]\npath = \"/x\"\nnew_path_start = \"middle\"\n",
        "[feeds.firewall_settings]\npath = \"/x\"\n",
    ] {
        assert!(SiteConfig::from_toml_str(&format!("schema = 1\n{bad}")).is_err(), "{bad}");
    }
}

/// Review finding F11: a call refused only because this build's list does not know its method is
/// told apart from any other shape fault; anything else wrong with the line is not.
#[test]
fn a_call_of_a_method_this_build_does_not_know_is_told_apart() {
    let text = |method: &str, audit: &str| {
        format!(
            r#"{{"address":"192.0.2.5","audit_id":"{audit}","authorized":true,"credential_type":null,"event":"METHOD_CALL","id":"{}","method":"{method}","schema":"spudguard.truenas-middleware.v1","server":"store-a","success":true,"time":{T},"username":"admin-a"}}"#,
            sha(&[fr::TRUENAS_MIDDLEWARE_SCHEMA, "store-a", audit])
        )
    };
    let audit = "00000000-0000-4000-8000-0000000000a1";
    let unknown = text("cronjob.create", audit);
    assert_eq!(fr::check_line(RecordKind::TruenasMiddleware, unknown.as_bytes()).unwrap_err().code(), "record_shape");
    assert_eq!(method_not_known(unknown.as_bytes()).as_deref(), Some("cronjob.create"));
    // A known method: not this case. A wrong id, a method of another form, a sign-in: not it either.
    assert_eq!(method_not_known(text("pool.snapshot.delete", audit).as_bytes()), None);
    assert_eq!(method_not_known(text("cronjob.create", audit).replace("store-a", "store-b").as_bytes()), None);
    assert_eq!(method_not_known(text("Cronjob Create", audit).as_bytes()), None);
    assert_eq!(
        method_not_known(text("cronjob.create", audit).replace("METHOD_CALL", "AUTHENTICATION").as_bytes()),
        None
    );
    assert_eq!(method_not_known(b"not json"), None);
}
