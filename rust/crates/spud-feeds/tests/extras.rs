//! The three read-only additions: the storage server's hourly inventory and its
//! `MIDDLEWARE` audit ([`spud_feeds::nas_extra`]), the gateway's daily settings
//! ([`spud_feeds::gateway_settings`]) and the DNS counters ([`spud_feeds::dns_counters`]).
//!
//! Answers are made from the vendors' documented response shapes with made-up values
//! (documentation address ranges, invented names). No device is called.
#![forbid(unsafe_code)]

use spud_feeds::collect::CollectConfig;
use spud_feeds::dns_counters::{self, Counter, CountersConfig, Lists};
use spud_feeds::dns_fetch::{self, CallError, Exporter, FetchConfig};
use spud_feeds::gateway_settings::{self as gw, Reading};
use spud_feeds::nas_api::{ReadCall, SNAPSHOT_PAGE};
use spud_feeds::nas_extra::{self, ExtraConnector, ExtraSource, Extras};
use spud_proto::{Value, canonical, strict};
use std::sync::atomic::AtomicBool;
use std::sync::{Arc, Mutex};
use std::time::Instant;

fn v(text: &str) -> Value {
    strict::parse(text.as_bytes(), &strict::Limits::with_max_bytes(1 << 20).max_depth(32)).unwrap()
}

fn lines(path: &std::path::Path) -> Vec<Value> {
    let data = std::fs::read(path).unwrap_or_default();
    data.split(|b| *b == b'\n').filter(|l| !l.is_empty()).map(|l| v(std::str::from_utf8(l).unwrap())).collect()
}

/// A temporary directory with the private mode the state files require.
fn private_dir() -> tempfile::TempDir {
    let d = tempfile::tempdir().unwrap();
    std::fs::set_permissions(d.path(), std::os::unix::fs::PermissionsExt::from_mode(0o700)).unwrap();
    d
}

fn get<'a>(v: &'a Value, k: &str) -> &'a Value {
    v.as_object().unwrap().get(k).unwrap()
}

// --- storage: inventory parts -----------------------------------------------------------------

#[test]
fn inventory_parts_keep_only_the_listed_fields() {
    let pools = nas_extra::pools(&v(
        r#"[{"id":1,"name":"tank-a","status":"ONLINE","healthy":true,"size":1000,"free":400},
            {"id":2,"name":"tank-b","status":"DEGRADED","healthy":false}]"#,
    ))
    .unwrap();
    assert_eq!(
        canonical::to_vec(&pools),
        canonical::to_vec(&v(r#"{"count":2,"truncated":false,"items":[
            {"name":"tank-a","status":"ONLINE","healthy":true,"size":1000,"free":400},
            {"name":"tank-b","status":"DEGRADED","healthy":false,"size":null,"free":null}]}"#))
    );
    let alerts = nas_extra::alerts(&v(
        r#"[{"uuid":"a","klass":"SnapshotFailed","level":"ERROR","dismissed":false,"formatted":"text never kept"},
            {"uuid":"b","klass":"ScrubPaused","level":"WARNING","dismissed":true,"formatted":"x"}]"#,
    ))
    .unwrap();
    assert!(!String::from_utf8(canonical::to_vec(&alerts)).unwrap().contains("never kept"));
    assert_eq!(get(&alerts, "not_dismissed"), &Value::from(1));
    let tasks = nas_extra::snapshot_tasks(&v(
        r#"[{"id":3,"dataset":"tank-a/share","recursive":true,"enabled":true,"lifetime_value":2,"lifetime_unit":"WEEK",
             "schedule":{"minute":"0","hour":"*","dom":"*","month":"*","dow":"*","begin":"00:00","end":"23:59"}}]"#,
    ))
    .unwrap();
    let task = get(&tasks, "items").as_array().unwrap().first().unwrap();
    assert_eq!(get(task, "lifetime_unit"), &Value::from("WEEK"));
    assert_eq!(get(get(task, "schedule"), "hour"), &Value::from("*"));
    let iscsi = nas_extra::iscsi_sessions(&v(
        r#"[{"initiator":"iqn.2005-03.test.example:host-a","initiator_addr":"192.0.2.31","target":"iqn.2005-10.test.example:vol-a"}]"#,
    ))
    .unwrap();
    assert_eq!(get(get(&iscsi, "items").as_array().unwrap().first().unwrap(), "initiator_addr"), &Value::from("192.0.2.31"));
    let smb = nas_extra::smb_sessions(&v(
        r#"[{"session_id":"1","username":"user-a","remote_machine":"[2001:db8::7]:445","session_dialect":"SMB3_11"}]"#,
    ))
    .unwrap();
    let s = get(&smb, "items").as_array().unwrap().first().unwrap().clone();
    assert_eq!(get(&s, "remote_machine"), &Value::from("2001:db8::7"));
    // A wrong shape is a refusal of that part, never a guess.
    for bad in [r#"{"x":1}"#, r#"[1]"#] {
        assert_eq!(nas_extra::pools(&v(bad)).unwrap_err(), "inventory_answer_invalid");
    }
    // Control characters are replaced and counted (review F7; before, they made the value unknown).
    let _ = spud_feeds::device_text::take_counts();
    let p = nas_extra::pools(&v(r#"[{"name":"bad\u0007name","status":"ONLINE"}]"#)).unwrap();
    assert_eq!(get(get(&p, "items").as_array().unwrap().first().unwrap(), "name"), &Value::from("bad\u{FFFD}name"));
    assert_eq!(spud_feeds::device_text::take_counts(), (1, 0));
}

#[test]
fn snapshots_are_counted_per_dataset_with_holds_and_newest() {
    let mut t = nas_extra::SnapshotTally::default();
    let page = v(r#"[
        {"name":"tank-a/share@auto-1","holds":{},"properties":{"creation":{"value":"Thu Jan  1  0:00 2026","rawvalue":"1767225600","parsed":{"$date":1767225600000},"source":"NONE"}}},
        {"name":"tank-a/share@auto-2","holds":{"protect":"1767225700"},"properties":{"creation":{"parsed":{"$date":1767229200000}}}},
        {"name":"tank-a/vol-a@manual","properties":{"creation":{"value":"no machine form"}}}
    ]"#);
    assert!(!t.add_page(&page).unwrap());
    let out = t.value();
    assert_eq!(get(&out, "total"), &Value::from(3));
    let ds = get(&out, "datasets").as_array().unwrap();
    let share = ds.first().unwrap();
    assert_eq!(get(share, "snapshots"), &Value::from(2));
    assert_eq!(get(share, "newest"), &Value::from(1_767_229_200));
    assert_eq!(get(share, "held"), &Value::from(1));
    let vol = ds.get(1).unwrap();
    assert_eq!(get(vol, "newest"), &Value::Null);
    assert_eq!(get(vol, "holds_unknown"), &Value::from(1));
    assert!(t.add_page(&v(r#"[{"name":"no-at-sign"}]"#)).is_err());
}

// --- storage: MIDDLEWARE rows ----------------------------------------------------------------

/// A row as TrueNAS 25.10 answers the labelled select: `method` and `authorized` at the top
/// level (null on a sign-in), no `event_data`.
fn mw(id: &str, ts: i64, event: &str, method: Option<&str>) -> Value {
    let data = match method {
        Some(m) => format!(r#""method":"{m}","authorized":true"#),
        None => r#""method":null,"authorized":null"#.to_owned(),
    };
    v(&format!(
        r#"{{"audit_id":"{id}","message_timestamp":{ts},"event":"{event}","success":true,"service":"MIDDLEWARE",
            "address":"198.51.100.20","username":"admin-a",{data}}}"#
    ))
}

#[test]
fn middleware_rows_are_checked_and_only_the_closed_list_is_kept() {
    let id = "00000000-0000-4000-8000-0000000000a1";
    let r = nas_extra::check_middleware_row(&mw(id, 1000, "METHOD_CALL", Some("pool.snapshot.delete")), 1000, 1001).unwrap();
    assert!(nas_extra::selected(&r));
    assert_eq!(r.address.as_deref(), Some("198.51.100.20"));
    let auth = nas_extra::check_middleware_row(&mw(id, 1000, "AUTHENTICATION", None), 1000, 1001).unwrap();
    assert!(nas_extra::selected(&auth));
    assert_eq!(auth.credential_type, None, "not asked for: unknown");
    // The old unlabelled shape (`event_data`) and a stray credential member are refused.
    let old_shape = v(&format!(
        r#"{{"audit_id":"{id}","message_timestamp":1000,"event":"AUTHENTICATION","success":true,"service":"MIDDLEWARE",
            "event_data":{{"credentials":{{"credentials":"API_KEY"}}}}}}"#
    ));
    assert!(nas_extra::check_middleware_row(&old_shape, 1000, 1001).is_err());
    let stray = v(&format!(
        r#"{{"audit_id":"{id}","message_timestamp":1000,"event":"AUTHENTICATION","success":true,"service":"MIDDLEWARE","credential_type":"API_KEY"}}"#
    ));
    assert!(nas_extra::check_middleware_row(&stray, 1000, 1001).is_err());
    let other = nas_extra::check_middleware_row(&mw(id, 1000, "METHOD_CALL", Some("pool.dataset.query")), 1000, 1001).unwrap();
    assert!(!nas_extra::selected(&other));
    // Outside the window, another service, call parameters carried: refused.
    assert!(nas_extra::check_middleware_row(&mw(id, 999, "METHOD_CALL", Some("user.delete")), 1000, 1001).is_err());
    let mut wrong = mw(id, 1000, "METHOD_CALL", Some("user.delete"));
    if let Value::Object(m) = &mut wrong {
        m.insert("service".into(), "SUDO".into());
    }
    assert!(nas_extra::check_middleware_row(&wrong, 1000, 1001).is_err());
    let with_params = v(&format!(
        r#"{{"audit_id":"{id}","message_timestamp":1000,"event":"METHOD_CALL","success":true,"service":"MIDDLEWARE",
            "event_data":{{"method":"user.delete","params":[1]}}}}"#
    ));
    assert!(nas_extra::check_middleware_row(&with_params, 1000, 1001).is_err());
    let rec = nas_extra::middleware_record("store-a", &r);
    let line = nas_extra::record_line(&rec).unwrap();
    assert!(line.ends_with(b"\n"));
    assert_eq!(get(&Value::Object(rec), "method"), &Value::from("pool.snapshot.delete"));
}

struct FakeNas {
    rows: Arc<Mutex<Vec<Value>>>,
    queries: Arc<Mutex<Vec<(i64, i64)>>>,
    /// The one read that fails, and its code. A transport code ends this connection.
    fail: Option<(ReadCall, &'static str)>,
    dead: bool,
    skew: Option<i64>,
}

impl ExtraSource for FakeNas {
    fn read(&mut self, call: ReadCall) -> Result<Value, &'static str> {
        if self.dead {
            return Err("ws_already_closed");
        }
        if let Some((c, code)) = self.fail
            && c == call
        {
            self.dead = !code.starts_with("rpc_error_");
            return Err(code);
        }
        Ok(match call {
            ReadCall::Pools => v(r#"[{"name":"tank-a","status":"ONLINE","healthy":true,"size":10,"free":5}]"#),
            ReadCall::Snapshots { offset: 0 } => {
                let items: Vec<String> = (0..SNAPSHOT_PAGE).map(|i| format!(r#"{{"name":"tank-a/share@s{i}","holds":{{}}}}"#)).collect();
                v(&format!("[{}]", items.join(",")))
            }
            ReadCall::Snapshots { .. } => v(r#"[{"name":"tank-a/share@last","holds":{}}]"#),
            _ => v("[]"),
        })
    }
    fn middleware(&mut self, start: i64, end: i64, limit: usize) -> Result<Vec<Value>, &'static str> {
        self.queries.lock().unwrap().push((start, end));
        let rows = self.rows.lock().unwrap();
        let ts = |r: &Value| get(r, "message_timestamp").as_i64().unwrap_or(-1);
        Ok(rows.iter().filter(|r| (start..end).contains(&ts(r))).take(limit).cloned().collect())
    }
    fn server_skew(&self) -> Option<i64> {
        self.skew
    }
}

/// Rows, queries seen, the first connection's failing read, connections opened.
/// The last member is the server's clock minus ours, as the connection reports it.
struct FakeConnector(
    Arc<Mutex<Vec<Value>>>,
    Arc<Mutex<Vec<(i64, i64)>>>,
    Option<(ReadCall, &'static str)>,
    Arc<Mutex<u32>>,
    Arc<Mutex<Option<i64>>>,
);

impl FakeConnector {
    fn new(rows: &Arc<Mutex<Vec<Value>>>, q: &Arc<Mutex<Vec<(i64, i64)>>>, fail: Option<(ReadCall, &'static str)>) -> Self {
        FakeConnector(Arc::clone(rows), Arc::clone(q), fail, Arc::new(Mutex::new(0)), Arc::new(Mutex::new(None)))
    }
}

impl ExtraConnector for FakeConnector {
    fn open(&mut self, _server: &str, _now: i64, _deadline: Instant) -> Result<Box<dyn ExtraSource>, &'static str> {
        let mut opened = self.3.lock().unwrap();
        *opened += 1;
        let fail = if *opened == 1 { self.2 } else { None };
        let skew = *self.4.lock().unwrap();
        Ok(Box::new(FakeNas { rows: Arc::clone(&self.0), queries: Arc::clone(&self.1), fail, dead: false, skew }))
    }
}

fn collect_config(extra: &str) -> CollectConfig {
    serde_json::from_str(&format!(
        r#"{{"servers":[{{"name":"store-a","address":"192.0.2.20","sha256":"{}","credential_file":"/run/credentials/x/store-a"}}]{extra}}}"#,
        "ab".repeat(32)
    ))
    .unwrap()
}

#[test]
fn middleware_poll_writes_once_splits_full_windows_and_survives_a_reread() {
    let state = private_dir();
    let out = tempfile::tempdir().unwrap();
    let rows = Arc::new(Mutex::new(Vec::new()));
    let queries = Arc::new(Mutex::new(Vec::new()));
    let now = 1_767_225_600;
    {
        let mut r = rows.lock().unwrap();
        // 250 rows in one second (more than one query's limit), a watched delete and a sign-in.
        for i in 0..250 {
            r.push(mw(&format!("00000000-0000-4000-8000-{i:012}"), now - 40, "METHOD_CALL", Some("pool.query")));
        }
        r.push(mw("00000000-0000-4000-8000-1000000000d1", now - 30, "METHOD_CALL", Some("pool.dataset.delete")));
        r.push(mw("00000000-0000-4000-8000-1000000000a1", now - 20, "AUTHENTICATION", None));
    }
    let cfg = collect_config(r#","middleware":{}"#);
    let open = |rows: &Arc<Mutex<Vec<Value>>>, q: &Arc<Mutex<Vec<(i64, i64)>>>| {
        Extras::open(&cfg, state.path(), out.path(), 1 << 20, 2, Box::new(FakeConnector::new(rows, q, None)))
            .unwrap()
            .unwrap()
    };
    let stop = AtomicBool::new(false);
    let mut ex = open(&rows, &queries);
    ex.middleware_poll("store-a", now, &stop).unwrap();
    let path = out.path().join("truenas-middleware.jsonl");
    let written = lines(&path);
    assert_eq!(written.len(), 2, "only the delete and the sign-in");
    assert_eq!(get(written.first().unwrap(), "method"), &Value::from("pool.dataset.delete"));
    assert_eq!(get(written.get(1).unwrap(), "event"), &Value::from("AUTHENTICATION"));
    let c = &ex.state.servers.get("store-a").unwrap().counters;
    assert_eq!(c.saturated_seconds, 1, "the full one-second window is counted as a gap");
    assert!(queries.lock().unwrap().iter().any(|(s, e)| e - s == 1), "windows were halved to one second");
    // A later poll re-reads the overlap: nothing is written twice. A restart keeps the place.
    drop(ex);
    let mut ex = open(&rows, &queries);
    rows.lock().unwrap().push(mw("00000000-0000-4000-8000-1000000000d2", now + 50, "METHOD_CALL", Some("user.delete")));
    ex.middleware_poll("store-a", now + 70, &stop).unwrap();
    let written = lines(&path);
    assert_eq!(written.len(), 3);
    assert_eq!(get(written.get(2).unwrap(), "method"), &Value::from("user.delete"));
    assert!(ex.state.servers.get("store-a").unwrap().counters.duplicates >= 2);
}

#[test]
fn an_inventory_pass_writes_one_record_with_failed_parts_unknown() {
    let state = private_dir();
    let out = tempfile::tempdir().unwrap();
    let cfg = collect_config(r#","inventory":{"max_snapshot_pages":2}"#);
    let empty = || (Arc::new(Mutex::new(Vec::new())), Arc::new(Mutex::new(Vec::new())));
    let (rows, q) = empty();
    let conn = FakeConnector::new(&rows, &q, Some((ReadCall::SmbSessions, "rpc_error_eperm")));
    let opened = Arc::clone(&conn.3);
    let mut ex = Extras::open(&cfg, state.path(), out.path(), 1 << 20, 2, Box::new(conn)).unwrap().unwrap();
    ex.inventory_pass("store-a", 1_767_225_600).unwrap();
    let recs = lines(&out.path().join("truenas-inventory.jsonl"));
    assert_eq!(recs.len(), 1);
    let r = recs.first().unwrap();
    assert_eq!(get(r, "schema"), &Value::from(nas_extra::INVENTORY_SCHEMA));
    assert_eq!(get(r, "smb_sessions"), &Value::Null);
    // The server's error answer names its errno, and the connection carries on: the snapshots
    // after it are read on the same connection.
    assert_eq!(get(get(r, "parts"), "smb_sessions"), &Value::from("rpc_error_eperm"));
    assert_eq!(get(get(r, "parts"), "pools"), &Value::from("ok"));
    assert_eq!(get(get(r, "parts"), "snapshots"), &Value::from("ok"));
    assert_eq!(get(get(r, "snapshots"), "total"), &Value::from(SNAPSHOT_PAGE as i64 + 1));
    assert_eq!(get(get(r, "snapshots"), "pages_truncated"), &Value::Bool(false));
    assert_eq!(*opened.lock().unwrap(), 1);
    assert_eq!(ex.state.servers.get("store-a").unwrap().counters.inventory_reopens, 0);
    ex.write_status(1_767_225_600).unwrap();
    assert!(out.path().join(nas_extra::STATUS_FILE).exists());
    // Off unless configured.
    let none =
        Extras::open(&collect_config(""), state.path(), out.path(), 1 << 20, 2, Box::new(FakeConnector::new(&rows, &q, None)))
            .unwrap();
    assert!(none.is_none());
    let bad: CollectConfig = collect_config(r#","inventory":{"interval_secs":60}"#);
    assert_eq!(bad.validate().unwrap_err(), "config_inventory_out_of_range");
}

#[test]
fn a_lost_connection_is_reopened_once_so_later_parts_are_still_read() {
    let state = private_dir();
    let out = tempfile::tempdir().unwrap();
    let cfg = collect_config(r#","inventory":{"max_snapshot_pages":2}"#);
    let (rows, q) = (Arc::new(Mutex::new(Vec::new())), Arc::new(Mutex::new(Vec::new())));
    let conn = FakeConnector::new(&rows, &q, Some((ReadCall::Alerts, "ws_connection_closed")));
    let opened = Arc::clone(&conn.3);
    let mut ex = Extras::open(&cfg, state.path(), out.path(), 1 << 20, 2, Box::new(conn)).unwrap().unwrap();
    ex.inventory_pass("store-a", 1_767_225_600).unwrap();
    let recs = lines(&out.path().join("truenas-inventory.jsonl"));
    let parts = get(recs.first().unwrap(), "parts");
    assert_eq!(get(parts, "alerts"), &Value::from("ws_connection_closed"));
    for p in ["pools", "snapshot_tasks", "iscsi_sessions", "smb_sessions", "snapshots"] {
        assert_eq!(get(parts, p), &Value::from("ok"), "{p}");
    }
    assert_eq!(*opened.lock().unwrap(), 2);
    assert_eq!(ex.state.servers.get("store-a").unwrap().counters.inventory_reopens, 1);
}

// --- gateway settings ------------------------------------------------------------------------

fn classic(data: &str) -> Result<Value, &'static str> {
    Ok(v(&format!(r#"{{"meta":{{"rc":"ok"}},"data":{data}}}"#)))
}

const FORWARDS: &str = r#"[{"_id":"a1","name":"game-a","enabled":true,"proto":"tcp_udp","dst_port":"27015","fwd":"192.0.2.40",
    "fwd_port":"27015","src":"any","pfwd_interface":"wan","log":false,"site_id":"x"}]"#;
const SETTINGS: &str = r#"[{"key":"usg","upnp_enabled":false,"site_id":"x"},{"key":"ips","ips_mode":"ips"},{"key":"mgmt","x_ssh_enabled":true}]"#;
const NETWORKS: &str = r#"[{"purpose":"corporate","name":"lan-a"},{"purpose":"wan","name":"wan-a","wan_type_v6":"disabled"}]"#;

#[test]
fn settings_are_read_and_unknown_is_never_guessed() {
    let r = Reading::from_answers(classic(FORWARDS), classic(SETTINGS), classic(NETWORKS));
    assert_eq!(r.values.get("upnp"), Some(&Value::Bool(false)));
    assert_eq!(r.values.get("ips_mode"), Some(&Value::from("ips")));
    assert_eq!(r.values.get("wan_ipv6"), Some(&Value::Bool(false)));
    assert_eq!(r.values.get("remote_management"), Some(&Value::Null), "not carried: unknown");
    let f = r.values.get("forwards").unwrap().as_array().unwrap().first().unwrap().clone();
    assert_eq!(get(&f, "inside_address"), &Value::from("192.0.2.40"));
    assert_eq!(get(&f, "outside_port"), &Value::from("27015"));
    assert!(!String::from_utf8(canonical::to_vec(&f)).unwrap().contains("site_id"));
    let failed = Reading::from_answers(Err("controller_http_unauthorized"), classic(SETTINGS), classic("[]"));
    assert_eq!(failed.values.get("forwards"), Some(&Value::Null));
    assert_eq!(failed.parts.get("portforward"), Some(&"controller_http_unauthorized"));
    assert_eq!(failed.values.get("wan_ipv6"), Some(&Value::Null), "no WAN listed: unknown");
    let mixed = gw::wan_ipv6(&classic(r#"[{"purpose":"wan","name":"a"},{"purpose":"wan","name":"b","wan_type_v6":"dhcpv6"}]"#).unwrap())
        .unwrap();
    assert_eq!(mixed.0, Value::Bool(true));
    let partly = gw::wan_ipv6(&classic(r#"[{"purpose":"wan","name":"a"},{"purpose":"wan","name":"b","wan_type_v6":"disabled"}]"#).unwrap())
        .unwrap();
    assert_eq!(partly.0, Value::Null);
}

#[test]
fn a_change_is_recorded_with_old_and_new_and_unknown_is_no_change() {
    let dir = private_dir();
    let state_path = dir.path().join(gw::STATE_FILE);
    let cfg: gw::GatewaySettingsConfig =
        serde_json::from_str(&format!(r#"{{"output":"{}/gateway.jsonl"}}"#, dir.path().display())).unwrap();
    cfg.validate().unwrap();
    let mut st = gw::SettingsState::fresh();
    let first = Reading::from_answers(classic(FORWARDS), classic(SETTINGS), classic(NETWORKS));
    assert_eq!(gw::record_reading(&cfg, &mut st, &state_path, &first, 1_767_225_600.0, 1 << 20, 2).unwrap(), 0);
    assert!(!st.due(1_767_225_600.0 + 3600.0, cfg.interval_secs));
    assert!(st.due(1_767_225_600.0 + 86_400.0, cfg.interval_secs));
    // A day later: UPnP on, the forward's inside port changed, the settings list unreadable.
    let forwards2 = FORWARDS.replace(r#""fwd_port":"27015""#, r#""fwd_port":"27016""#);
    let second = Reading::from_answers(classic(&forwards2), classic(&SETTINGS.replace("false", "true")), Err("controller_http_server_error"));
    let n = gw::record_reading(&cfg, &mut st, &state_path, &second, 1_767_312_000.0, 1 << 20, 2).unwrap();
    assert_eq!(n, 3, "UPnP, a forward removed, a forward added; networks unknown is no change");
    let recs = lines(&cfg.output);
    assert_eq!(recs.len(), 3);
    let ch = recs.get(2).unwrap();
    assert_eq!(get(ch, "kind"), &Value::from("change"));
    assert_eq!(get(ch, "previous_observed_at"), &Value::from(1_767_225_600));
    let changes = get(ch, "changes").as_array().unwrap();
    let fields: Vec<&str> = changes.iter().map(|c| get(c, "field").as_str().unwrap()).collect();
    assert_eq!(fields, ["forward_removed", "forward_added", "upnp"]);
    let upnp = changes.get(2).unwrap();
    assert_eq!((get(upnp, "old"), get(upnp, "new")), (&Value::Bool(false), &Value::Bool(true)));
    // The baseline keeps the last known WAN value; it came back unchanged: no change.
    let third = Reading::from_answers(classic(&forwards2), classic(&SETTINGS.replace("false", "true")), classic(NETWORKS));
    assert_eq!(gw::record_reading(&cfg, &mut st, &state_path, &third, 1_767_398_400.0, 1 << 20, 2).unwrap(), 0);
    let reloaded = gw::SettingsState::load(&state_path).unwrap();
    assert_eq!(reloaded.reads, 3);
}

#[test]
fn the_fetcher_refuses_gateway_settings_without_a_controller() {
    let base = r#"{"state_dir":"/var/lib/x","output":"/var/lib/y/dns.jsonl","site_id":"s","source_label":"l",
        "ssh":{"host":"192.0.2.53","user":"export","identity":"/run/k","known_hosts":"/etc/k"}"#;
    assert_eq!(
        FetchConfig::parse(format!(r#"{base},"gateway_settings":{{"output":"/var/lib/y/gw.jsonl"}}}}"#).as_bytes()).unwrap_err(),
        "config_gateway_needs_controller"
    );
    assert_eq!(
        FetchConfig::parse(format!(r#"{base},"counters":{{"output":"/var/lib/y/dns.jsonl"}}}}"#).as_bytes()).unwrap_err(),
        "config_output_repeated"
    );
    FetchConfig::parse(format!(r#"{base},"counters":{{"output":"/var/lib/y/counters.jsonl"}}}}"#).as_bytes()).unwrap();
}

// --- DNS counters ----------------------------------------------------------------------------

/// Names that must never appear in any output, and pieces of them.
const SECRET_NAMES: [&str; 4] = [
    "aGVsbG8tdHVubmVsLWNodW5rLTAwMDEtcGFkZGluZy0xMjM0NTY3ODkw.exfil-zone.example",
    "secret-host-zz9.internal.example.test",
    "listed-bad.example.net",
    "TXT-Probe.Example.Org.",
];
const PIECES: [&str; 8] =
    ["aGVsbG8", "exfil-zone", "secret", "zz9", "internal", "listed", "probe", "example"];

struct FakeExport(Vec<u8>);

impl Exporter for FakeExport {
    fn call(&mut self, request: &Value) -> Result<Value, CallError> {
        let hour = get(request, "hour_start").as_i64().unwrap();
        let cfg = CountersConfig::parse(br#"{"long_name_threshold":40,"lists":[{"id":"list-a","file":"/etc/x"}]}"#).unwrap();
        let lists = Lists::from_entries(&[("list-a", &["example.net"])]);
        let mut c = Counter::new(hour, &cfg, lists).map_err(CallError::Failed)?;
        c.read_lines(self.0.as_slice()).map_err(CallError::Failed)?;
        Ok(c.document())
    }
}

#[test]
fn no_query_name_leaves_the_dns_machine_or_reaches_an_output() {
    let hour = 1_767_225_600i64;
    let mut input = String::from("[");
    for (i, name) in SECRET_NAMES.iter().enumerate() {
        let qtype = if name.starts_with("TXT") { 16 } else { 1 };
        input.push_str(&format!(
            "{{\"timestamp\":\"2026-01-01 00:{:02}:00\",\"client_ip\":\"192.0.2.{}\",\"qname\":\"{name}\",\"qtype\":{qtype}}},\n",
            10 + i,
            10 + i % 2
        ));
    }
    input.push_str("{\"timestamp\":\"2026-01-01 00:59:59\",\"client_ip\":\"2001:db8::5\",\"qname\":null,\"qtype\":null}]\n");

    // The producer's document: counts are right and no name or piece of one is in it.
    let mut export = FakeExport(input.clone().into_bytes());
    let doc = export.call(&{
        let mut m = spud_proto::Map::new();
        m.insert("hour_start".into(), Value::from(hour));
        Value::Object(m)
    })
    .unwrap();
    assert_eq!(dns_counters::check_document(&doc).unwrap(), hour);
    let text = String::from_utf8(canonical::to_vec(&doc)).unwrap().to_ascii_lowercase();
    for piece in PIECES {
        assert!(!text.contains(&piece.to_ascii_lowercase()), "{piece} leaked into {text}");
    }
    let clients = get(&doc, "clients").as_array().unwrap();
    let a = clients.iter().find(|c| get(c, "client") == &Value::from("192.0.2.10")).unwrap();
    assert_eq!(get(a, "long_names"), &Value::from(1));
    assert_eq!(get(a, "list_matches"), &v(r#"{"list-a":1}"#));
    let b = clients.iter().find(|c| get(c, "client") == &Value::from("192.0.2.11")).unwrap();
    assert_eq!(get(b, "txt"), &Value::from(1));
    assert_eq!(get(b, "parent_zones"), &Value::from(2));

    // The fetcher's side: the record file and its state hold no name either.
    let state = private_dir();
    let out = tempfile::tempdir().unwrap();
    let cfg = FetchConfig::parse(
        format!(
            r#"{{"state_dir":"{}","output":"{}/dns.jsonl","site_id":"s","source_label":"l",
                "ssh":{{"host":"192.0.2.53","user":"export","identity":"/run/k","known_hosts":"/etc/k"}},
                "counters":{{"output":"{}/counters.jsonl"}}}}"#,
            state.path().display(),
            out.path().display(),
            out.path().display()
        )
        .as_bytes(),
    )
    .unwrap();
    let counters_cfg = cfg.counters.clone().unwrap();
    let status = dns_fetch::counters_part(&cfg, &counters_cfg, &mut export, (hour + 3600 + 300) as f64);
    assert_eq!((status.hours, status.last_hour, status.last_error), (1, Some(hour), None));
    for dir in [out.path(), state.path()] {
        for entry in std::fs::read_dir(dir).unwrap() {
            let bytes = std::fs::read(entry.unwrap().path()).unwrap();
            let text = String::from_utf8_lossy(&bytes).to_ascii_lowercase();
            for piece in PIECES {
                assert!(!text.contains(&piece.to_ascii_lowercase()), "{piece} written to disk");
            }
        }
    }
    let recs = lines(&out.path().join("counters.jsonl"));
    assert_eq!(get(recs.first().unwrap(), "schema"), &Value::from(dns_fetch::COUNTERS_RECORD_SCHEMA));
    // The same hour is not fetched twice.
    let again = dns_fetch::counters_part(&cfg, &counters_cfg, &mut export, (hour + 3600 + 400) as f64);
    assert_eq!(again.hours, 0);
}

#[test]
fn a_document_carrying_a_name_is_refused_by_the_fetcher() {
    let good = r#"{"schema":"spudguard.dns-counters.v1","hour_start":1767225600,"long_name_threshold":52,"lists":["list-a"],
        "rows":1,"rows_refused":0,"rows_outside_hour":0,"rows_clients_dropped":0,
        "clients":[{"client":"192.0.2.10","queries":1,"long_names":0,"parent_zones":1,"parent_zones_capped":false,"txt":0,"list_matches":{"list-a":1}}]}"#;
    dns_counters::check_document(&v(good)).unwrap();
    for bad in [
        good.replace(r#""txt":0,"#, r#""txt":0,"qname":"a.example.test","#),
        good.replace(r#""client":"192.0.2.10""#, r#""client":"host-a.example.test""#),
        good.replace(r#"["list-a"]"#, r#"["list-a","a.example.test"]"#),
        good.replace(r#"{"list-a":1}"#, r#"{"a.example.test":1}"#),
        good.replace(r#""rows":1,"#, r#""rows":1,"names":["a.example.test"],"#),
        good.replace("1767225600", "1767225601"),
    ] {
        assert_eq!(dns_counters::check_document(&v(&bad)).unwrap_err(), "counters_document_invalid", "{bad}");
    }
}

// --- storage: the collector's own sign-ins ---------------------------------------------------

fn auth(id: &str, ts: i64, success: bool, user: Option<&str>, addr: Option<&str>) -> Value {
    let q = |o: Option<&str>| o.map_or("null".to_owned(), |s| format!("\"{s}\""));
    v(&format!(
        r#"{{"audit_id":"{id}","message_timestamp":{ts},"event":"AUTHENTICATION","success":{success},"service":"MIDDLEWARE",
            "address":{},"username":{},"method":null,"authorized":null}}"#,
        q(addr),
        q(user)
    ))
}

#[test]
fn own_login_drops_only_the_collectors_own_successful_sign_ins() {
    let state = private_dir();
    let out = tempfile::tempdir().unwrap();
    let rows = Arc::new(Mutex::new(Vec::new()));
    let queries = Arc::new(Mutex::new(Vec::new()));
    let now = 1_767_225_600;
    let t = now - 30;
    {
        let mut r = rows.lock().unwrap();
        let id = |n: u32| format!("00000000-0000-4000-8000-2000000000{n:02}");
        r.push(auth(&id(1), t, true, Some("feeds-reader"), Some("2001:db8::10"))); // own: dropped
        r.push(auth(&id(2), t, true, Some("feeds-reader"), Some("[2001:0db8:0::10]:51234"))); // own, other spelling: dropped
        r.push(auth(&id(3), t, false, Some("feeds-reader"), Some("2001:db8::10"))); // own failure: kept
        r.push(auth(&id(4), t, true, Some("feeds-reader"), Some("192.0.2.99"))); // other address: kept
        r.push(auth(&id(5), t, true, Some("admin-a"), Some("2001:db8::10"))); // other user: kept
        r.push(auth(&id(6), t, true, None, Some("2001:db8::10"))); // no username: kept
        r.push(auth(&id(7), t, true, Some("feeds-reader"), None)); // no address: kept
        r.push(mw(&id(8), t, "METHOD_CALL", Some("pool.dataset.delete"))); // method call: kept
    }
    let cfg = collect_config(r#","middleware":{"own_login":{"username":"feeds-reader","address":"2001:DB8:0:0::10"}}"#);
    let stop = AtomicBool::new(false);
    let mut ex =
        Extras::open(&cfg, state.path(), out.path(), 1 << 20, 2, Box::new(FakeConnector::new(&rows, &queries, None))).unwrap().unwrap();
    ex.middleware_poll("store-a", now, &stop).unwrap();
    let ids: Vec<String> = lines(&out.path().join("truenas-middleware.jsonl"))
        .iter()
        .map(|r| get(r, "audit_id").as_str().unwrap().chars().rev().take(2).collect::<String>().chars().rev().collect())
        .collect();
    assert_eq!(ids, ["03", "04", "05", "06", "07", "08"]);
    let c = &ex.state.servers.get("store-a").unwrap().counters;
    assert_eq!((c.own_logins, c.not_selected, c.records_written), (2, 0, 6));
    // The status file carries the counter beside `not_selected`.
    ex.write_status(now).unwrap();
    let status = v(&std::fs::read_to_string(out.path().join(nas_extra::STATUS_FILE)).unwrap());
    assert_eq!(get(get(get(get(&status, "servers"), "store-a"), "counters"), "own_logins"), &Value::from(2));

    // Absent: every sign-in kept, as before. IPv4 with a port matches its bare form.
    let ipv4 = auth("00000000-0000-4000-8000-200000000009", t, true, Some("feeds-reader"), Some("192.0.2.10:6000"));
    let row = nas_extra::check_middleware_row(&ipv4, t, t + 1).unwrap();
    assert!(collect_config(r#","middleware":{}"#).middleware.unwrap().own().is_none());
    let own = collect_config(r#","middleware":{"own_login":{"username":"feeds-reader","address":"192.0.2.10"}}"#).middleware.unwrap().own().unwrap();
    assert!(nas_extra::own_login(&row, &own));
}

#[test]
fn a_bad_own_login_is_refused() {
    for block in [
        r#"{"username":"","address":"192.0.2.10"}"#,
        r#"{"username":"feeds\u0007reader","address":"192.0.2.10"}"#,
        r#"{"username":"feeds-reader","address":"not-an-address"}"#,
    ] {
        let c = collect_config(&format!(r#","middleware":{{"own_login":{block}}}"#));
        assert_eq!(c.validate(), Err("config_middleware_own_login_invalid"), "{block}");
    }
    let long = "u".repeat(129);
    let c = collect_config(&format!(r#","middleware":{{"own_login":{{"username":"{long}","address":"192.0.2.10"}}}}"#));
    assert_eq!(c.validate(), Err("config_middleware_own_login_invalid"));
    // Both members required, nothing else allowed.
    for block in [r#"{"username":"feeds-reader"}"#, r#"{"address":"192.0.2.10"}"#, r#"{"username":"a","address":"192.0.2.10","port":1}"#] {
        let text = format!(
            r#"{{"servers":[{{"name":"store-a","address":"192.0.2.20","sha256":"{}","credential_file":"/run/credentials/x/store-a"}}],"middleware":{{"own_login":{block}}}}}"#,
            "ab".repeat(32)
        );
        assert!(serde_json::from_str::<CollectConfig>(&text).is_err(), "{block}");
    }
}

/// Review F2: the middleware audit asks by the server's clock when it is behind ours.
#[test]
fn middleware_rows_from_a_server_whose_clock_is_behind_are_still_read() {
    let state = private_dir();
    let out = tempfile::tempdir().unwrap();
    let rows = Arc::new(Mutex::new(Vec::new()));
    let queries = Arc::new(Mutex::new(Vec::new()));
    let cfg = collect_config(r#","middleware":{}"#);
    let conn = FakeConnector::new(&rows, &queries, None);
    let skew = Arc::clone(&conn.4);
    let mut ex = Extras::open(&cfg, state.path(), out.path(), 1 << 20, 2, Box::new(conn)).unwrap().unwrap();
    let stop = AtomicBool::new(false);
    let t = 1_767_225_600;
    ex.middleware_poll("store-a", t - 600, &stop).unwrap();
    ex.middleware_poll("store-a", t, &stop).unwrap();
    // The server's clock is set back 300 s: a delete done at our t + 40 carries t - 260.
    *skew.lock().unwrap() = Some(-300);
    rows.lock().unwrap().push(mw("00000000-0000-4000-8000-1000000000d1", t - 260, "METHOD_CALL", Some("user.delete")));
    ex.middleware_poll("store-a", t + 60, &stop).unwrap();
    let path = out.path().join("truenas-middleware.jsonl");
    assert_eq!(lines(&path).len(), 1);
    let s = ex.state.servers.get("store-a").unwrap();
    assert_eq!((s.server_clock_skew_secs, s.counters.server_clock_behind_rereads), (Some(-300), 1));
    // Read again next time, written once.
    ex.middleware_poll("store-a", t + 120, &stop).unwrap();
    assert_eq!(lines(&path).len(), 1);
}

/// Review F6: a row that cannot be checked holds the place (an error, visible), and only after
/// the same window was refused on [`nas_extra::MAX_REFUSED_POLLS`] polls is it passed, counted.
#[test]
fn unreadable_middleware_rows_hold_the_place_until_the_bound_and_are_counted() {
    let state = private_dir();
    let out = tempfile::tempdir().unwrap();
    let rows = Arc::new(Mutex::new(Vec::new()));
    let queries = Arc::new(Mutex::new(Vec::new()));
    let cfg = collect_config(r#","middleware":{}"#);
    let mut ex = Extras::open(&cfg, state.path(), out.path(), 1 << 20, 2, Box::new(FakeConnector::new(&rows, &queries, None)))
        .unwrap()
        .unwrap();
    let stop = AtomicBool::new(false);
    let t = 1_767_225_600;
    ex.middleware_poll("store-a", t, &stop).unwrap();
    let place = |ex: &Extras| ex.state.servers.get("store-a").unwrap().middleware.as_ref().unwrap().place;
    let before = place(&ex);
    {
        let mut r = rows.lock().unwrap();
        // A server upgrade adds a member: every row of this shape is refused.
        for i in 0..5 {
            let mut row = mw(&format!("00000000-0000-4000-8000-{i:012}"), t + 20, "AUTHENTICATION", None);
            if let Value::Object(m) = &mut row {
                m.insert("new_member".into(), Value::from(1));
            }
            r.push(row);
        }
        r.push(mw("00000000-0000-4000-8000-1000000000d1", t + 30, "METHOD_CALL", Some("user.delete")));
    }
    let path = out.path().join("truenas-middleware.jsonl");
    for poll in 1..nas_extra::MAX_REFUSED_POLLS {
        assert_eq!(ex.middleware_poll("store-a", t + 60 * i64::from(poll), &stop), Err("middleware_row_invalid"));
        let s = ex.state.servers.get("store-a").unwrap();
        assert_eq!(place(&ex), before, "the place does not move past rows never written");
        assert_eq!(s.last_error.as_deref(), Some("middleware_row_invalid"));
        assert_eq!(s.counters.rows_refused, 5 * u64::from(poll));
        assert!(lines(&path).is_empty());
    }
    // The bound: the window is passed, its readable rows written, the refused ones counted.
    let at = t + 60 * i64::from(nas_extra::MAX_REFUSED_POLLS);
    ex.middleware_poll("store-a", at, &stop).unwrap();
    let s = ex.state.servers.get("store-a").unwrap();
    assert_eq!(lines(&path).len(), 1);
    assert!(place(&ex) > before);
    assert_eq!(s.counters.rows_skipped_unreadable, 5);
    assert_eq!(s.counters.windows_skipped_unreadable, 1);
}

/// Review F7: device-chosen names keep no direction, zero-width or control characters, are
/// bounded, and every replacement is counted. A sign-in name that cannot be shown safely no
/// longer refuses its row (which would hold the audit's place).
#[test]
fn device_chosen_names_are_cleaned_bounded_and_counted() {
    let state = private_dir();
    let out = tempfile::tempdir().unwrap();
    let rows = Arc::new(Mutex::new(Vec::new()));
    let queries = Arc::new(Mutex::new(Vec::new()));
    let cfg = collect_config(r#","middleware":{}"#);
    let mut ex = Extras::open(&cfg, state.path(), out.path(), 1 << 20, 2, Box::new(FakeConnector::new(&rows, &queries, None)))
        .unwrap()
        .unwrap();
    let stop = AtomicBool::new(false);
    let t = 1_767_225_600;
    let auth_named = |id: &str, name: &str| {
        let mut r = mw(id, t - 30, "AUTHENTICATION", None);
        if let Value::Object(m) = &mut r {
            m.insert("username".into(), Value::from(name));
        }
        r
    };
    {
        let mut r = rows.lock().unwrap();
        r.push(auth_named("00000000-0000-4000-8000-0000000000a1", "ro\u{202E}ot"));
        r.push(auth_named("00000000-0000-4000-8000-0000000000a2", "ad\u{200B}min\u{7}"));
        r.push(auth_named("00000000-0000-4000-8000-0000000000a3", &"n".repeat(300)));
    }
    ex.middleware_poll("store-a", t, &stop).unwrap();
    let written = lines(&out.path().join("truenas-middleware.jsonl"));
    let names: Vec<&str> = written.iter().map(|r| get(r, "username").as_str().unwrap()).collect();
    assert_eq!(names.len(), 3, "no row is refused for its name");
    assert!(names.contains(&"ro\u{FFFD}ot"));
    assert!(names.contains(&"ad\u{FFFD}min\u{FFFD}"));
    assert!(names.iter().all(|n| n.chars().count() <= 128 && !n.chars().any(nas_invisible)));
    let c = &ex.state.servers.get("store-a").unwrap().counters;
    assert_eq!((c.rows_refused, c.text_replaced, c.text_cut), (0, 3, 1));
    // The gateway's names: one rule.
    let forwards = r#"[{"name":"game\u202e-a","enabled":true,"proto":"tcp","dst_port":"80","fwd":"192.0.2.40","fwd_port":"80","src":"any\u200b","pfwd_interface":"wan"}]"#;
    let networks = r#"[{"purpose":"wan","name":"wan\u2066-a","wan_type_v6":"disabled"}]"#;
    let _ = spud_feeds::device_text::take_counts();
    let r = Reading::from_answers(classic(forwards), classic(SETTINGS), classic(networks));
    let f = r.values.get("forwards").unwrap().as_array().unwrap().first().unwrap().clone();
    assert_eq!(get(&f, "name"), &Value::from("game\u{FFFD}-a"));
    assert_eq!(get(&f, "source"), &Value::from("any\u{FFFD}"));
    assert!(get(r.values.get("wan_ipv6_modes").unwrap(), "wan\u{FFFD}-a").as_str().is_some());
    assert_eq!((r.text_replaced, r.text_cut), (3, 0));
}

fn nas_invisible(c: char) -> bool {
    spud_feeds::device_text::invisible(c)
}

const T: i64 = 1_767_225_600;

fn filler(from: i64, to: i64, per_second: i64) -> Vec<Value> {
    (from..to)
        .flat_map(|t| (0..per_second).map(move |i| mw(&format!("00000000-0000-4000-9000-{:012}", (t - T + 1000) * 1000 + i), t, "METHOD_CALL", Some("pool.query"))))
        .collect()
}

/// Wave 15E: a burst that fills the 120-second overlap takes every query of a poll; the next poll
/// starts at the place, instead of reading the same overlap again for ever.
#[test]
fn wave15e_a_burst_in_the_overlap_does_not_stop_the_audit() {
    let state = private_dir();
    let out = tempfile::tempdir().unwrap();
    let rows = Arc::new(Mutex::new(Vec::new()));
    let queries = Arc::new(Mutex::new(Vec::new()));
    let cfg = collect_config(r#","middleware":{}"#);
    let mut ex = Extras::open(&cfg, state.path(), out.path(), 1 << 20, 2, Box::new(FakeConnector::new(&rows, &queries, None)))
        .unwrap()
        .unwrap();
    let stop = AtomicBool::new(false);
    ex.middleware_poll("store-a", T - 200, &stop).unwrap();
    ex.middleware_poll("store-a", T, &stop).unwrap();
    rows.lock().unwrap().extend(filler(T - 130, T - 10, 60));
    rows.lock().unwrap().push(mw("00000000-0000-4000-8000-1000000000d1", T + 20, "METHOD_CALL", Some("user.delete")));
    let place = |ex: &Extras| ex.state.servers.get("store-a").unwrap().middleware.as_ref().unwrap().place;
    assert_eq!(place(&ex), T - 10);
    ex.middleware_poll("store-a", T + 60, &stop).unwrap();
    assert_eq!(place(&ex), T - 10, "every query went to the overlap");
    for i in 2..6 {
        ex.middleware_poll("store-a", T + 60 * i, &stop).unwrap();
    }
    assert!(place(&ex) >= T + 110, "place {}", place(&ex) - T);
    assert_eq!(lines(&out.path().join("truenas-middleware.jsonl")).len(), 1);
}

/// A server that answers only so many audit queries of each poll; the next one waits, then fails.
#[derive(Clone)]
struct SlowConnector {
    rows: Arc<Mutex<Vec<Value>>>,
    queries: Arc<Mutex<Vec<(i64, i64)>>>,
    answered: usize,
    wait: std::time::Duration,
    code: &'static str,
}

struct SlowNas(FakeNas, SlowConnector);

impl ExtraConnector for SlowConnector {
    fn open(&mut self, _server: &str, _now: i64, _deadline: Instant) -> Result<Box<dyn ExtraSource>, &'static str> {
        // Only this poll's queries are kept.
        self.queries.lock().unwrap().clear();
        let nas = FakeNas { rows: Arc::clone(&self.rows), queries: Arc::clone(&self.queries), fail: None, dead: false, skew: None };
        Ok(Box::new(SlowNas(nas, self.clone())))
    }
}

impl ExtraSource for SlowNas {
    fn read(&mut self, call: ReadCall) -> Result<Value, &'static str> {
        self.0.read(call)
    }
    fn middleware(&mut self, start: i64, end: i64, limit: usize) -> Result<Vec<Value>, &'static str> {
        let rows = self.0.middleware(start, end, limit)?;
        if self.1.queries.lock().unwrap().len() > self.1.answered {
            std::thread::sleep(self.1.wait);
            return Err(self.1.code);
        }
        Ok(rows)
    }
}

/// Wave 15E pass 2: a query still waiting at the poll's deadline (the connection's own timeout, or
/// `poll_deadline`) ends the poll as running out of queries does: the next one skips the overlap.
#[test]
fn wave15e_a_query_cut_off_by_the_deadline_in_the_overlap_does_not_stop_the_audit() {
    let short = r#","poll_interval_secs":30,"step_timeout_secs":2,"poll_deadline_secs":4"#;
    // The last one fails well before the deadline: an ordinary failure, the overlap is read again.
    for (code, wait, skips) in [("poll_deadline", 0, true), ("ws_timeout", 4100, true), ("ws_timeout", 0, false)] {
        let state = private_dir();
        let out = tempfile::tempdir().unwrap();
        let rows = Arc::new(Mutex::new(Vec::new()));
        let queries = Arc::new(Mutex::new(Vec::new()));
        let cfg = collect_config(&format!(r#","middleware":{{}}{short}"#));
        let conn = SlowConnector {
            rows: Arc::clone(&rows),
            queries: Arc::clone(&queries),
            answered: 3,
            wait: std::time::Duration::from_millis(wait),
            code,
        };
        let mut ex = Extras::open(&cfg, state.path(), out.path(), 1 << 20, 2, Box::new(conn)).unwrap().unwrap();
        let stop = AtomicBool::new(false);
        ex.middleware_poll("store-a", T - 200, &stop).unwrap();
        ex.middleware_poll("store-a", T, &stop).unwrap();
        rows.lock().unwrap().extend(filler(T - 130, T - 10, 60));
        rows.lock().unwrap().push(mw("00000000-0000-4000-8000-1000000000d1", T + 20, "METHOD_CALL", Some("user.delete")));
        let place = |ex: &Extras| ex.state.servers.get("store-a").unwrap().middleware.as_ref().unwrap().place;
        let first = |q: &Arc<Mutex<Vec<(i64, i64)>>>| q.lock().unwrap().first().unwrap().0;
        assert_eq!(place(&ex), T - 10);
        assert_eq!(ex.middleware_poll("store-a", T + 60, &stop), Err(code));
        assert_eq!((place(&ex), first(&queries)), (T - 10, T - 130), "cut off in the overlap");
        let written = || lines(&out.path().join("truenas-middleware.jsonl")).len();
        let next = ex.middleware_poll("store-a", T + 120, &stop);
        if skips {
            assert_eq!((next, first(&queries)), (Ok(()), T - 10), "{code}: starts at the place");
            assert_eq!((place(&ex), written()), (T + 110, 1), "{code}");
        } else {
            assert_eq!((next, first(&queries), place(&ex), written()), (Err(code), T - 130, T - 10, 0));
        }
    }
}

/// Wave 15E: times saved while our clock was ahead must not stop either part until real time
/// catches up.
#[test]
fn wave15e_a_clock_set_back_does_not_stop_the_extras() {
    for ahead in [1800, 30 * 86_400] {
        let state = private_dir();
        let out = tempfile::tempdir().unwrap();
        // The earlier row was missed while the clock was ahead: a large step reads it again.
        let rows = Arc::new(Mutex::new(vec![
            mw("00000000-0000-4000-8000-1000000000d1", T - 30, "METHOD_CALL", Some("user.delete")),
            mw("00000000-0000-4000-8000-1000000000d2", T - 600, "METHOD_CALL", Some("user.delete")),
        ]));
        let expected = if ahead > 3600 { 2 } else { 1 };
        let queries = Arc::new(Mutex::new(Vec::new()));
        let cfg = collect_config(r#","inventory":{},"middleware":{}"#);
        let conn = FakeConnector::new(&rows, &queries, None);
        let opened = Arc::clone(&conn.3);
        let mut ex = Extras::open(&cfg, state.path(), out.path(), 1 << 20, 2, Box::new(conn)).unwrap().unwrap();
        let stop = AtomicBool::new(false);
        ex.poll_due(T + ahead, &stop);
        assert_eq!((*opened.lock().unwrap(), lines(&out.path().join("truenas-middleware.jsonl")).len()), (2, 0));
        ex.poll_due(T, &stop);
        assert_eq!(*opened.lock().unwrap(), 4, "both parts ran ({ahead})");
        assert_eq!(lines(&out.path().join("truenas-middleware.jsonl")).len(), expected, "{ahead}");
        let st = ex.state.servers.get("store-a").unwrap();
        assert_eq!((st.last_inventory, st.last_middleware_poll), (Some(T), Some(T)));
        drop(ex);
        // The saved state is one that loads again.
        let conn = FakeConnector::new(&rows, &queries, None);
        Extras::open(&cfg, state.path(), out.path(), 1 << 20, 2, Box::new(conn)).unwrap().unwrap();
    }
}

/// Wave 15E: a first poll of a server whose clock is well behind ours reads by its clock at once.
#[test]
fn wave15e_a_first_poll_of_a_server_far_behind_reads_by_its_clock() {
    let state = private_dir();
    let out = tempfile::tempdir().unwrap();
    let rows = Arc::new(Mutex::new(vec![mw("00000000-0000-4000-8000-1000000000d1", T - 7230, "METHOD_CALL", Some("user.delete"))]));
    let queries = Arc::new(Mutex::new(Vec::new()));
    let cfg = collect_config(r#","middleware":{}"#);
    let conn = FakeConnector::new(&rows, &queries, None);
    *conn.4.lock().unwrap() = Some(-7200);
    let mut ex = Extras::open(&cfg, state.path(), out.path(), 1 << 20, 2, Box::new(conn)).unwrap().unwrap();
    ex.middleware_poll("store-a", T, &AtomicBool::new(false)).unwrap();
    assert_eq!(lines(&out.path().join("truenas-middleware.jsonl")).len(), 1);
}

/// Wave 15E: an inventory record that cannot be written is a failed pass, visible in the status.
#[test]
fn wave15e_an_inventory_record_that_cannot_be_written_is_counted() {
    let state = private_dir();
    let root = tempfile::tempdir().unwrap();
    let out = root.path().join("out");
    std::fs::create_dir(&out).unwrap();
    let rows = Arc::new(Mutex::new(Vec::new()));
    let queries = Arc::new(Mutex::new(Vec::new()));
    let cfg = collect_config(r#","inventory":{}"#);
    // A full file: the next record rotates it, which fails once its directory is gone.
    let file = out.join("truenas-inventory.jsonl");
    std::fs::write(&file, vec![b'\n'; 1 << 20]).unwrap();
    std::fs::set_permissions(&file, std::os::unix::fs::PermissionsExt::from_mode(0o640)).unwrap();
    let mut ex =
        Extras::open(&cfg, state.path(), &out, 1 << 20, 2, Box::new(FakeConnector::new(&rows, &queries, None))).unwrap().unwrap();
    std::fs::remove_dir_all(&out).unwrap();
    assert_eq!(ex.inventory_pass("store-a", T), Err("extras_output_failed"));
    let s = ex.state.servers.get("store-a").unwrap();
    assert_eq!((s.counters.inventory_failures, s.last_error.as_deref()), (1, Some("extras_output_failed")));
}
