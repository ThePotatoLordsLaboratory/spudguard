//! Lines in the producers' documented shapes (`spud-feeds/FEEDSD-INSTALL.md`), made-up values.
use super::*;

fn sha(parts: &[&str]) -> String {
    spud_proto::digest::sha256_hex(parts.join("\0").as_bytes()).as_str().to_owned()
}

fn gw_id(kind: &str, site: &str, at: i64) -> String {
    sha(&[GATEWAY_SETTINGS_SCHEMA, kind, site, &at.to_string()])
}

pub(crate) fn settings_line() -> String {
    format!(
        r#"{{"forwards":[{{"enabled":true,"inside_address":"192.0.2.40","inside_port":"27015","interface":"wan","name":"game-a","outside_port":"27015","protocol":"tcp_udp","source":"any"}}],"id":"{}","ips_mode":"ips","kind":"settings","observed_at":1767225600,"parts":{{"networkconf":"ok","portforward":"ok","setting":"ok"}},"remote_management":null,"schema":"spudguard.gateway-settings.v1","site_name":"default","upnp":false,"wan_ipv6":false,"wan_ipv6_modes":{{"wan-a":"disabled"}}}}"#,
        gw_id("settings", "default", 1_767_225_600)
    )
}

pub(crate) fn change_line() -> String {
    format!(
        r#"{{"changes":[{{"field":"upnp","new":true,"old":false}},{{"field":"forward_added","new":{{"enabled":true,"inside_address":"192.0.2.41","inside_port":"8080","interface":"wan","name":"web-b","outside_port":"80","protocol":"tcp","source":"any"}},"old":null}}],"id":"{}","kind":"change","observed_at":1767312000,"previous_observed_at":1767225600,"schema":"spudguard.gateway-settings.v1","site_name":"default"}}"#,
        gw_id("change", "default", 1_767_312_000)
    )
}

pub(crate) fn middleware_line(audit_id: &str, event: &str, success: bool, method: Option<&str>, address: &str) -> String {
    let method = method.map_or("null".to_owned(), |m| format!("\"{m}\""));
    format!(
        r#"{{"address":"{address}","audit_id":"{audit_id}","authorized":true,"credential_type":null,"event":"{event}","id":"{}","method":{method},"schema":"spudguard.truenas-middleware.v1","server":"store-a","success":{success},"time":1767225570,"username":"admin-a"}}"#,
        sha(&[TRUENAS_MIDDLEWARE_SCHEMA, "store-a", audit_id])
    )
}

pub(crate) fn inventory_line(observed_at: i64, newest: i64, tasks: &str) -> String {
    format!(
        r#"{{"alerts":{{"count":1,"items":[{{"dismissed":false,"klass":"ZpoolCapacityWarning","level":"WARNING"}}],"not_dismissed":1,"truncated":false}},"id":"{}","iscsi_sessions":{{"count":0,"items":[],"truncated":false}},"observed_at":{observed_at},"parts":{{"alerts":"ok","iscsi_sessions":"ok","pools":"ok","smb_sessions":"rpc_error_answer","snapshot_tasks":"ok","snapshots":"ok"}},"pools":{{"count":1,"items":[{{"free":400,"healthy":true,"name":"tank-a","size":1000,"status":"ONLINE"}}],"truncated":false}},"schema":"spudguard.truenas-inventory.v1","server":"store-a","smb_sessions":null,"snapshot_tasks":{tasks},"snapshots":{{"datasets":[{{"dataset":"tank-a/share","held":1,"holds_unknown":0,"newest":{newest},"snapshots":65}}],"datasets_truncated":0,"pages_truncated":false,"total":65}}}}"#,
        sha(&[TRUENAS_INVENTORY_SCHEMA, "store-a", &observed_at.to_string()])
    )
}

pub(crate) const TASKS: &str = r#"{"count":1,"items":[{"dataset":"tank-a/share","enabled":true,"id":3,"lifetime_unit":"WEEK","lifetime_value":2,"recursive":false,"schedule":{"dom":"*","dow":"*","hour":"0","minute":"0","month":"*"}}],"truncated":false}"#;

pub(crate) fn counters_line(hour: i64, queries: i64) -> String {
    format!(
        r#"{{"counters":{{"clients":[{{"client":"192.0.2.10","list_matches":{{"list-a":1}},"long_names":1,"parent_zones":2,"parent_zones_capped":false,"queries":{queries},"txt":0}}],"hour_start":{hour},"lists":["list-a"],"long_name_threshold":52,"rows":5,"rows_clients_dropped":0,"rows_outside_hour":0,"rows_refused":0,"schema":"spudguard.dns-counters.v1"}},"received_at":1767229500.0,"schema":"spudguard.dns-counters-record.v1","site_id":"site-a"}}"#
    )
}

fn code(kind: RecordKind, line: &str) -> &'static str {
    match check_line(kind, line.as_bytes()) {
        Ok(_) => "ok",
        Err(e) => e.code(),
    }
}

#[test]
fn the_documented_lines_are_accepted_with_their_producers_ids() {
    let Record::GatewaySettings(s) = check_line(RecordKind::GatewaySettings, settings_line().as_bytes()).unwrap() else { panic!() };
    assert_eq!(s.id, gw_id("settings", "default", 1_767_225_600));
    assert!(matches!(&s.body, GatewayBody::Settings { values, .. } if values.get("upnp") == Some(&Value::Bool(false))));
    let Record::GatewaySettings(c) = check_line(RecordKind::GatewaySettings, change_line().as_bytes()).unwrap() else { panic!() };
    let GatewayBody::Change { changes, previous_observed_at } = &c.body else { panic!() };
    assert_eq!((changes.len(), *previous_observed_at), (2, Some(1_767_225_600)));
    let m = middleware_line("00000000-0000-4000-8000-0000000000a1", "METHOD_CALL", true, Some("pool.snapshot.delete"), "198.51.100.20");
    let Record::TruenasMiddleware(r) = check_line(RecordKind::TruenasMiddleware, m.as_bytes()).unwrap() else { panic!() };
    assert_eq!(r.method.as_deref(), Some("pool.snapshot.delete"));
    let i = inventory_line(1_767_225_600, 1_767_225_000, TASKS);
    let Record::TruenasInventory(inv) = check_line(RecordKind::TruenasInventory, i.as_bytes()).unwrap() else { panic!() };
    assert_eq!(inv.parts.get("smb_sessions").map(String::as_str), Some("rpc_error_answer"));
    assert_eq!(inv.snapshot_tasks.unwrap().items.len(), 1);
    let Record::DnsCounters(d) = check_line(RecordKind::DnsCounters, counters_line(1_767_225_600, 2).as_bytes()).unwrap() else { panic!() };
    assert_eq!(d.id, counters_record_id("site-a", 1_767_225_600));
    assert_eq!(d.clients.first().map(|c| c.queries), Some(2));
}

#[test]
fn a_member_too_many_a_wrong_id_or_a_bound_passed_refuses_the_line() {
    // One member more than the producer writes.
    let extra = settings_line().replacen("{\"forwards\"", "{\"extra\":1,\"forwards\"", 1);
    assert_eq!(code(RecordKind::GatewaySettings, &extra), "record_shape");
    // The id of another record.
    let wrong = settings_line().replace("1767225600", "1767225601");
    assert_eq!(code(RecordKind::GatewaySettings, &wrong), "record_id_mismatch");
    // A method the collector never keeps.
    let m = middleware_line("00000000-0000-4000-8000-0000000000a2", "METHOD_CALL", true, Some("pool.query"), "198.51.100.20");
    assert_eq!(code(RecordKind::TruenasMiddleware, &m), "record_shape");
    // An address not in canonical form.
    let m = middleware_line("00000000-0000-4000-8000-0000000000a3", "AUTHENTICATION", false, None, "198.051.100.20");
    assert_eq!(code(RecordKind::TruenasMiddleware, &m), "record_shape");
    // A part read with a failure code yet a value.
    let i = inventory_line(1_767_225_600, 1, TASKS).replace("\"pools\":\"ok\"", "\"pools\":\"rpc_error_answer\"");
    assert_eq!(code(RecordKind::TruenasInventory, &i), "record_shape");
    // Snapshot counts that do not add up.
    let i = inventory_line(1_767_225_600, 1, TASKS).replace("\"total\":65", "\"total\":66");
    assert_eq!(code(RecordKind::TruenasInventory, &i), "record_shape");
    // An hour that does not start an hour, a list id not declared.
    assert_eq!(code(RecordKind::DnsCounters, &counters_line(1_767_225_601, 2)), "record_shape");
    let d = counters_line(1_767_225_600, 2).replace("{\"list-a\":1}", "{\"list-b\":1}");
    assert_eq!(code(RecordKind::DnsCounters, &d), "record_shape");
    // A float where a count goes.
    assert_eq!(code(RecordKind::DnsCounters, &counters_line(1_767_225_600, 2).replace("\"queries\":2", "\"queries\":2.0")), "record_shape");
    // Past the line's limit, before any parsing.
    let long = format!("{{\"schema\":\"{}\",\"pad\":\"{}\"}}", GATEWAY_SETTINGS_SCHEMA, "x".repeat(MAX_GATEWAY_LINE));
    assert_eq!(code(RecordKind::GatewaySettings, &long), "record_too_large");
    assert_eq!(code(RecordKind::GatewaySettings, "{not json"), "record_json_invalid");
}

#[test]
fn a_later_version_or_another_file_is_refused_by_name() {
    let v2 = settings_line().replace(GATEWAY_SETTINGS_SCHEMA, "spudguard.gateway-settings.v2");
    assert_eq!(code(RecordKind::GatewaySettings, &v2), "schema_version_unknown");
    assert_eq!(code(RecordKind::TruenasInventory, &settings_line()), "schema_unexpected");
    assert_eq!(code(RecordKind::DnsCounters, "{\"schema\":null}"), "schema_unexpected");
}

#[test]
fn the_watched_methods_are_the_collectors_closed_list() {
    let distinct: std::collections::BTreeSet<_> = WATCHED_METHODS.iter().collect();
    assert_eq!(distinct.len(), WATCHED_METHODS.len());
    assert!(WATCHED_METHODS.iter().all(|m| method_ok(m)));
}
