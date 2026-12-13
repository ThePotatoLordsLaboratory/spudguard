//! File-backed Network page fixtures exercised through the real HTTP guard.
use super::*;
use std::{collections::BTreeMap, fs, os::unix::fs::PermissionsExt, path::Path};

use crate::network::{MAX_DIRECTORY_ENTRIES, MAX_DOCUMENT_BYTES};

const DAY: &str = "2023-11-13";
const SHORT_GATEWAY: &[u8] = include_bytes!("fixtures/2023-11-13.json");
const BEFORE: &str = "2023-11-11";
const TODAY: &str = "2023-11-14";
const START: u64 = 1_699_833_600;
const END: u64 = START + 86_400;
const LIMIT: &str = "A slot without verified coverage means no whole, checked block for it was read. It never means the network was quiet.";

fn folder() -> tempfile::TempDir {
    tempfile::Builder::new().permissions(fs::Permissions::from_mode(0o700)).tempdir().unwrap()
}

fn write(dir: &Path, day: &str, doc: &serde_json::Value) {
    let path = dir.join(format!("{day}.json"));
    fs::write(&path, serde_json::to_vec(doc).unwrap()).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o600)).unwrap();
}

fn traffic() -> serde_json::Value {
    json!({"flows": 3, "bytes_no_sampling_stated": 123456789, "bytes_sampled": 987654321,
        "bytes_sampling_mixed": 35000, "flows_without_bytes": 1, "saturated": true})
}

fn door(addr: &str, new: bool) -> serde_json::Value {
    json!({
        "inside": addr, "network": "Example network", "proto": 6, "proto_name": "TCP", "port": 443,
        "outside_count": 3, "outside_count_at_least": false,
        "outside_addresses": ["198.51.100.1", "203.0.113.12", "2001:db8::5"],
        "first_slot_unix": START, "last_slot_unix": START + 300,
        "met_rule_slot_unix": START + 300, "from_outside": traffic(),
        "inside_to_listed_addresses_any_port": traffic(),
        "seen_before_period_in_files": !new, "new_in_period": new
    })
}

fn gateway() -> serde_json::Value {
    json!({
        "lines": 11, "lines_refused": 0, "without_time": 0, "in_period": 11,
        "by_category": [["ips_detection", 5], ["firewall_policy", 4], ["admin_access", 2]],
        "signatures": [{
            "signature": "Example detection", "signature_id": "example", "count": 5,
            "first": START, "last": START + 20, "inside_addresses": ["192.0.2.1"],
            "inside_addresses_at_least": false
        }],
        "blocks": [{"src": "203.0.113.12", "dst": "192.0.2.8", "dst_port": 23, "transport": "tcp",
            "direction": "inbound", "count": 4, "first": START, "last": START + 10}],
        "block_groups": 1,
        "admin_signins": [{"source": "192.0.2.1", "network": "Example network", "count": 2,
            "first": START, "last": START + 60}],
        "admin_signins_without_address": 0
    })
}

fn document() -> serde_json::Value {
    let coverage = json!({
        "slot_secs": 300, "slots_expected": 288, "slots_complete": 288, "slots_partial": 0,
        "slots_without_verified_coverage": 0, "no_verified_coverage_ranges": [],
        "slots_with_overflow": 0, "keyed": traffic(),
        "folded": {"flows": 0, "bytes_sampling_unknown": 0, "flows_without_bytes": 0, "saturated": false},
        "no_verified_coverage_means": "No checked block was read for these slots. It never means quiet.",
        "gateway_topology_configured": true, "flows_by_vantage": {"covered": 3},
        "inside_to_inside": {
            "seen": false, "statement": "No record between two inside networks was seen in this period.",
            "traffic": traffic(), "pairs_seen": [],
            "pairs_not_seen": [{"src_network": "Example network", "dst_network": "Other network",
                "word": "not_covered", "vantage": "same_gateway_subnet"}]
        }
    });
    json!({
        "schema": "spudguard.network_summary/v1",
        "generated_at_unix": END, "period": {"from_unix": START, "to_unix": END},
        "coverage": coverage, "inputs": {"summary_lines": 10, "summary_lines_refused": {},
            "rotated_file_read": false, "earliest_checked_slot": START},
        "networks": [{"name": "Example network", "cidr": "192.0.2.0/24", "devices_seen": 3,
            "devices_seen_at_least": false, "to_internet": traffic(), "from_internet": traffic(),
            "to_inside": traffic(), "from_inside": traffic()}],
        "outside_to_outside": traffic(),
        "devices_top": [{"address": "192.0.2.1", "network": "Example network", "sent": traffic(), "received": traffic()}],
        "devices_seen": 3,
        "doors": {"rule": "Example door rule.", "min_outside_addresses": 3, "window_secs": 3600,
            "found": 2, "door_table_read": false, "items": [door("192.0.2.19", false), door("192.0.2.20", true)]},
        "upload_destinations_top": [{"inside": "192.0.2.1", "inside_network": "Example network",
            "outside": "198.51.100.9", "traffic": traffic()}],
        "protocols": [{"number": 6, "name": "TCP", "traffic": traffic()}],
        "gateway_events": gateway(),
        "alerts": {"lines": 1, "lines_refused": 0, "in_period": 1,
            "by_kind_and_network": [["Example alert", "Example network", 1]]},
        "caps_hit": [], "limits": [LIMIT]
    })
}

fn network_app(path: &Path, mode: CasePageMode) -> Router {
    let mut views = if mode == CasePageMode::LiveShadow {
        Views { live: Some(Arc::new(DemoLive::new(1_700_000_200.0, DemoState::Quiet))), ..Views::unwired() }
    } else {
        Views::unwired()
    };
    // Use the same TOML configuration field the binary passes to its Views.
    let cfg: Config =
        toml::from_str(&format!("bind = '{HOST}'\ntoken_file = '/example/token'\nnetwork_summary_dir = {path:?}"))
            .unwrap();
    cfg.validate().unwrap();
    views.network_summary_dir = cfg.network_summary_dir;
    router_with_views(api_with(Arc::new(crate::cases::Unconfigured)), token(), cfg.bind, mode, views).unwrap()
}

fn dated_answer(html: &str) -> &str {
    let answer = answer(html);
    answer.strip_prefix(&format!("<h2>Observed on {DAY} UTC</h2>")).unwrap()
}

fn answer(html: &str) -> &str {
    html.split_once("<section aria-label=\"Daily network summary\">").unwrap().1.split_once("</section>").unwrap().0
}

#[tokio::test]
async fn network_complete_day_renders_every_fold_in_order() {
    let dir = folder();
    let mut doc = document();
    doc["future_member"] = json!("<script>unrecognized</script>");
    doc["coverage"]["future_member"] = json!({"more": 123});
    doc["gateway_events"]["signatures"][0]["signature"] = json!("Example detection <script>neutral</script>\u{202e}");
    write(dir.path(), DAY, &doc);

    let app = network_app(dir.path(), CasePageMode::Disabled);
    let (status, headers, html) = get(&app, "/network").await;
    assert_eq!(status, 200);
    headers_ok(&headers);
    assert_inert(&html);
    assert!(!html.contains("unrecognized"));
    assert!(html.contains("<a href=\"/network\" aria-current=\"page\">") && html.contains("<h1>Traffic</h1>"));
    let answer = dated_answer(&html);
    assert!(answer.starts_with("<p class=\"notice tone-warn\"><strong>Some counts reached their limit."));
    assert!(answer.contains("Every flow slot for this day was checked."));
    assert!(answer.contains("Doors are based on observed flows."));
    assert!(answer.contains("Newness depends on the files and door table available."));
    assert!(html.contains("&lt;script&gt;neutral&lt;/script&gt;"));
    assert!(!html.contains('\u{202e}'));
    for (label, value) in [
        ("Devices seen", "3"),
        ("Doors reached from outside", "2"),
        ("New doors", "1"),
        ("Gateway detections", "5"),
        ("Gateway blocks", "4"),
    ] {
        assert!(answer.contains(&format!("<dt>{label}</dt><dd>{value}</dd>")), "{label}");
    }
    let headings: Vec<_> = html
        .split("<details class=\"fold\"><summary>")
        .skip(1)
        .map(|s| s.split_once("</summary>").unwrap().0)
        .collect();
    assert_eq!(
        headings,
        [
            "Reached from outside",
            "Networks",
            "Busiest devices",
            "Where data went",
            "Protocols",
            "Gateway events",
            "Alerts by kind and network",
            "What this cannot see"
        ]
    );
    assert!(html.find("192.0.2.20").unwrap() < html.find("192.0.2.19").unwrap());
    for value in [
        "TCP (6)",
        "port 443",
        "At least 123456789",
        "Sampled bytes",
        "At least 987654321",
        "Bytes with mixed sampling",
        "At least 35000",
        "Between inside networks",
        "Outside the gateway’s view",
        "Example detection",
        "Admin sign-ins",
        "Example alert",
        "198.51.100.9",
        LIMIT,
    ] {
        assert!(html.contains(value), "missing {value}");
    }
    assert!(get(&app, "/").await.2.contains("href=\"/network\""));
    assert!(get(&network_app(dir.path(), CasePageMode::LiveShadow), "/").await.2.contains("href=\"/network\""));
    for (method, host, auth, status) in
        [("GET", HOST, None, 401), ("GET", "invalid.example", Some(token()), 400), ("POST", HOST, Some(token()), 403)]
    {
        let (actual, headers, _) = send(&app, method, "/network", host, auth.as_deref()).await;
        assert_eq!(actual, status);
        headers_ok(&headers);
    }
    let (head_status, head_headers, head_body) = send(&app, "HEAD", "/network", HOST, Some(&token())).await;
    assert_eq!(head_status, status);
    assert_eq!(head_headers, headers);
    assert_eq!(head_body, "");
    headers_ok(&head_headers);
}

fn geo_traffic() -> serde_json::Value {
    json!({"flows": 4, "bytes_to": 4000, "bytes_from": 900, "saturated": false})
}

fn enriched() -> serde_json::Value {
    let mut doc = document();
    doc["upload_destinations_top"][0]["geo"] = json!({"country_iso": "NL", "asn": 64500, "as_org": "Example Transit"});
    let source = json!({"state": "loaded", "database_type": "GeoLite2-Country", "build_epoch": START,
        "sha256": "ab".repeat(32), "bytes": 4096, "lookups": 9, "answered": 8, "record_errors": 0});
    doc["geo_summary"] = json!({
        "geo_status": {"country": source, "asn": {"state": "unavailable", "reason": "geo_file_owner",
            "lookups": 0, "answered": 0, "record_errors": 0}},
        "lines_with_outside_peer": 9, "countries_seen": 2,
        "top_countries": [{"country": "NL", "traffic": geo_traffic()}, {"country": "JP", "traffic": geo_traffic()}],
        "asns_seen": 1, "asns_seen_at_least": false,
        "top_asns": [{"asn": 64500, "org": "Example <b>Transit</b>", "traffic": geo_traffic()}],
        "no_country": geo_traffic(), "local_space_flows": {"documentation": 2},
        "new_countries_seen": [{"country": "JP", "first_device": "192.0.2.1", "hour_start_unix": START + 3600}],
        "new_countries_known": true, "means": "Countries come from offline databases.", "future": 1
    });
    let card = json!({
        "address": "192.0.2.1", "network": "Example network", "device_kind": "unmanaged_lan",
        "label": "Hall camera", "maturity": "established", "character": "quiet_iot",
        "active_days": 9, "active_slots": 400, "learning_days_needed": 0, "learning_slots_needed": 0,
        "first_seen_unix": START - 9 * 86_400, "last_seen_unix": END - 300, "active_in_period": true,
        "active_hours_weekday": [8, 9, 17], "active_hours_weekend": [],
        "top_countries": [{"key": "NL", "count": 40}], "countries_learned": 1,
        "top_asns": [{"asn": 64500, "org": "Example Transit", "count": 40}], "asns_learned": 1,
        "asn_table_full": false, "remote_prefixes_learned": 3,
        "top_ports": [{"proto": 6, "port": 443, "count": 40}, {"proto": 6, "port": 22, "sensitive": "ssh", "count": 1}],
        "inside_peers_learned": 1, "inside_networks_reached": ["Other network"],
        "typical_hour": {"hours_sampled": 90, "flows_p50": 12, "bytes_out_p50": 3000, "bytes_out_p95": 9000,
            "bytes_in_p50": 2000, "upload_ratio_milli_p50": 600, "bytes_out_per_day_estimate": 72000},
        "period_flows": 300, "period_bytes_out": 80000, "period_bytes_in": 50000,
        "dns": {"maturity": "learning", "hours": 10, "queries_p50": 30, "nxdomain_milli_p50": 5,
            "doh_seen": false, "first_seen_recent": ["example.com"]},
        "recent_deviations": [{"hour_start_unix": START + 3600, "severity": "medium", "reasons": ["off_hours_activity", "new_country"]}]
    });
    doc["device_profiles"] = json!({
        "state_loaded": "loaded", "devices_tracked": 1, "devices_cap": 512, "established": 1, "learning": 0,
        "active_in_period": 1, "by_character": {"quiet_iot": 1}, "cards": [card], "cards_omitted": 0,
        "lines_considered": 300, "lines_already_learned": 0, "lines_late": 0, "evicted_learning": 0,
        "evicted_stale": 0, "refused_full_lines": 0, "suppressed_learning": {}, "information_only": {"new_asn": 1},
        "folded_repeats": 2, "deviations_omitted": 0, "remote_local_space": {}, "new_site_countries": [],
        "dns": {"rows_read": 5, "rows_refused": {"dns_row_invalid": 1}, "rows_outside_period": 0,
            "rows_already_learned": 0, "rows_not_inside": 0, "rows_repeated": 0, "rows_over_cap": 0, "rows_used": 4},
        "settings": {"min_active_days": 7, "min_active_slots": 48, "cooldown_secs": 21600, "utc_offset_secs": -21600},
        "means": "A card is what the gateway's flow records showed of one inside address."
    });
    doc["device_deviations"] = json!([
        {"schema": "spudguard.device_deviation/v1", "device": "192.0.2.5", "device_kind": "unmanaged_lan",
         "character": "workstation_interactive", "hour_start_unix": START + 7200, "last_hour_start_unix": START + 7200,
         "repeat_count": 0, "severity": "low", "score": 3, "reason_group": "ports", "reasons": ["new_service_port"],
         "evidence": [{"reason": "new_service_port", "key": "port", "observed": "tcp/8443"}], "authority": "none"},
        {"schema": "spudguard.device_deviation/v1", "device": "192.0.2.1", "network": "Example network",
         "device_kind": "unmanaged_lan", "label": "Hall <i>camera</i>", "character": "quiet_iot",
         "hour_start_unix": START + 3600, "last_hour_start_unix": START + 10_800, "repeat_count": 2,
         "severity": "medium", "score": 7, "reason_group": "rhythm", "reasons": ["off_hours_activity", "new_country"],
         "correlation": "quiet_device_off_hours_new_destination",
         "evidence": [{"reason": "new_country", "key": "country", "observed": "JP", "baseline": "NL"}],
         "authority": "none"}
    ]);
    doc
}

#[tokio::test]
async fn network_geo_and_device_profiles_render_only_when_present() {
    let dir = folder();
    write(dir.path(), DAY, &enriched());
    let app = network_app(dir.path(), CasePageMode::Disabled);
    let (status, _, html) = get(&app, "/network").await;
    assert_eq!(status, 200);
    assert_inert(&html);
    let answer = dated_answer(&html);
    assert!(answer.contains("<dt>Device deviations</dt><dd>2</dd>"));
    assert!(answer.contains("<dt>Of medium severity</dt><dd>1</dd>"));
    let headings: Vec<_> = html
        .split("<details class=\"fold\"><summary>")
        .skip(1)
        .map(|s| s.split_once("</summary>").unwrap().0)
        .collect();
    assert_eq!(
        headings,
        [
            "Device deviations",
            "Reached from outside",
            "Networks",
            "Busiest devices",
            "Where data went",
            "Countries and networks reached",
            "Device personalities",
            "Protocols",
            "Gateway events",
            "Alerts by kind and network",
            "What this cannot see"
        ]
    );
    // Medium first, then by score; hostile text stays text.
    assert!(html.find("Hall &lt;i&gt;camera&lt;/i&gt; · medium").unwrap() < html.find("192.0.2.5 · low").unwrap());
    assert!(html.contains("Example &lt;b&gt;Transit&lt;/b&gt;"));
    for value in [
        "Active at an unusual hour, New country",
        "quiet_device_off_hours_new_destination",
        "New country · seen JP · usual NL",
        "<dt>Country</dt><dd>NL</dd>",
        "AS64500 · Example Transit",
        "JP · first from 192.0.2.1",
        "Unavailable · geo_file_owner",
        "Quiet appliance",
        "08 09 17",
        "TCP (6) 22 (ssh, 1)",
        "Recently first-seen names</dt><dd>example.com",
        "-360 minutes from UTC",
        "dns_row_invalid · 1",
    ] {
        assert!(html.contains(value), "missing {value}");
    }
    // An older document with none of these members renders as before (see the complete-day test);
    // a member of the wrong shape makes the whole file invalid, as for any other member.
    let mut bad = enriched();
    bad["device_deviations"][0]["device"] = json!("not an address");
    write(dir.path(), DAY, &bad);
    assert!(get(&app, "/network").await.2.contains("The summary file is invalid."));
}

#[tokio::test]
async fn network_partial_day_leads_with_coverage_and_preserves_unknowns() {
    let dir = folder();
    let mut doc = document();
    fn unsaturate(value: &mut serde_json::Value) {
        match value {
            serde_json::Value::Object(obj) => {
                if let Some(flag) = obj.get_mut("saturated") {
                    *flag = json!(false);
                }
                obj.values_mut().for_each(unsaturate);
            }
            serde_json::Value::Array(list) => list.iter_mut().for_each(unsaturate),
            _ => {}
        }
    }
    unsaturate(&mut doc);
    let c = doc["coverage"].as_object_mut().unwrap();
    // The same schema previously named these three fields differently.
    c.remove("slots_without_verified_coverage");
    c.remove("no_verified_coverage_ranges");
    let missing_means = c.remove("no_verified_coverage_means").unwrap();
    c.insert("missing_means".into(), missing_means);
    c.insert("slots_missing".into(), json!(2));
    c.insert("slots_partial".into(), json!(1));
    c.insert("slots_complete".into(), json!(285));
    c.insert(
        "missing_ranges".into(),
        json!([
            {"from_unix": START, "to_unix": START + 600, "slots": 2, "place": "before_oldest_line_in_files"}
        ]),
    );
    doc.as_object_mut().unwrap().remove("gateway_events");
    doc["doors"]["items"][1].as_object_mut().unwrap().remove("new_in_period");
    doc["devices_top"][0]["sent"].as_object_mut().unwrap().remove("bytes_sampled");
    write(dir.path(), DAY, &doc);
    let html = get(&network_app(dir.path(), CasePageMode::Disabled), "/network").await.2;
    let answer = dated_answer(&html);
    assert!(answer.starts_with("<p><strong>Coverage is incomplete."));
    assert!(answer.contains("2 of 288 five-minute slots missing. The page cannot say those were quiet."));
    assert!(answer.contains("1 of 288 five-minute slots had partial coverage."));
    for label in ["New doors", "Gateway detections", "Gateway blocks"] {
        assert!(answer.contains(&format!("<dt>{label}</dt><dd>Unknown</dd>")));
    }
    assert!(html.contains("Before the first record in these files"));
    assert!(html.contains("<dt>Sampled bytes</dt><dd>Unknown</dd>"));
    assert_inert(&html);
}

#[tokio::test]
async fn network_limits_lead_and_counts_stay_lower_bounds() {
    let dir = folder();
    let mut doc = document();
    doc["caps_hit"] = json!([
        {"list": "doors.items", "cap": 2, "omitted": 1},
        {"list": "gateway_events.blocks (top)", "cap": 1, "omitted": 2}
    ]);
    doc["doors"]["found"] = json!(3);
    doc["gateway_events"]["block_groups"] = json!(3);
    doc["gateway_events"]["lines"] = json!(16);
    doc["gateway_events"]["lines_refused"] = json!(2);
    doc["gateway_events"]["without_time"] = json!(3);
    doc["doors"]["items"][0]["door_table"] = json!({
        "first_seen": START, "last_seen": START, "learned": true, "outside_count": 3,
        "outside_count_at_least": false, "bytes_from_outside": u64::MAX, "bytes_to_outside": 1
    });
    write(dir.path(), DAY, &doc);
    let html = get(&network_app(dir.path(), CasePageMode::Disabled), "/network").await.2;
    let answer = dated_answer(&html);
    assert!(answer.starts_with("<p class=\"notice tone-warn\"><strong>A report limit was reached."));
    assert!(answer.contains("<dt>New doors</dt><dd>At least 1</dd>"));
    assert!(answer.contains("<dt>Gateway blocks</dt><dd>At least 4</dd>"));
    assert!(html.contains("doors.items · limit 2 · left out 1"));
    let first_figure = answer.find("<dt>Devices seen").unwrap();
    for warning in ["Some gateway events could not be read or placed in this day.", "Some counts reached their limit."]
    {
        assert!(answer.find(warning).unwrap() < first_figure);
    }
    assert!(answer.contains("<dt>Gateway detections</dt><dd>At least 5</dd>"));
    assert!(html.contains("<dt>Lines that could not be read</dt><dd>2</dd>"));
    assert!(html.contains("<dt>Events without a usable time</dt><dd>3</dd>"));
    assert!(html.contains("(sampling unknown)</dt><dd>At least 18446744073709551615</dd>"));
}

#[tokio::test]
async fn network_short_gateway_snapshot_reports_unknown_blocks() {
    let dir = folder();
    let path = dir.path().join(format!("{DAY}.json"));
    fs::write(&path, SHORT_GATEWAY).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o600)).unwrap();
    let app = network_app(dir.path(), CasePageMode::LiveShadow);
    let (status, headers, html) = get(&app, "/network").await;
    assert_eq!(status, 200);
    headers_ok(&headers);
    assert_inert(&html);
    let headline = dated_answer(&html);
    assert!(headline.contains("The gateway snapshot ended early. Some events may be missing."));
    assert!(headline.contains("<dt>Gateway blocks</dt><dd>Unknown</dd>"));
    assert!(headline.contains("<dt>Gateway detections</dt><dd>At least 1</dd>"));
    assert!(headline.contains("Full-day gateway event coverage is unknown."));
    assert!(html.contains("<h3>Blocks · Unknown</h3>"));
    assert!(html.contains("<h3>Detections · At least 1</h3>"));
    assert!(html.contains("192.0.2.8"));

    let mut with_blocks = document();
    with_blocks["gateway_events"]["partial"] = json!(true);
    write(dir.path(), DAY, &with_blocks);
    let (_, _, html) = get(&app, "/network").await;
    assert!(answer(&html).contains("<dt>Gateway blocks</dt><dd>At least 4</dd>"));
    assert!(html.contains("<h3>Blocks · At least 4</h3>"));
}

#[tokio::test]
async fn network_day_links_skip_gaps_and_the_current_day() {
    let dir = folder();
    let mut doc = document();
    write(dir.path(), DAY, &doc);
    doc["period"] = json!({"from_unix": START - 172800, "to_unix": END - 172800});
    write(dir.path(), BEFORE, &doc);
    write(dir.path(), TODAY, &doc);
    let app = network_app(dir.path(), CasePageMode::Disabled);
    let (_, _, html) = get(&app, "/network").await;
    assert!(answer(&html).contains(&format!("{DAY} UTC")));
    assert!(html.contains(&format!("rel=\"prev\" href=\"/network?day={BEFORE}\"")));
    assert!(!html.contains("rel=\"next\""));
    let (_, _, earlier) = get(&app, &format!("/network?day={BEFORE}")).await;
    assert!(earlier.contains(&format!("rel=\"next\" href=\"/network?day={DAY}\"")));
    assert!(!earlier.contains("rel=\"prev\""));
    write(dir.path(), DAY, &json!({"schema": "invalid"}));
    let unavailable = get(&app, "/network").await.2;
    assert!(unavailable.contains("Network summary unavailable."));
    assert!(unavailable.contains(&format!("rel=\"prev\" href=\"/network?day={BEFORE}\"")));
    let missing = get(&app, "/network?day=2023-11-12").await.2;
    assert!(missing.contains("2023-11-12 UTC"));
    assert!(missing.contains("There is no summary for that day."));
    assert!(!missing.contains("Daily network summary"));
    fs::remove_file(dir.path().join(format!("{DAY}.json"))).unwrap();
    let older = get(&app, "/network").await.2;
    assert!(answer(&older).contains("Yesterday’s UTC report is missing."));
    assert!(answer(&older).contains(&format!("Observed on {BEFORE} UTC")));
    let requested_older = get(&app, &format!("/network?day={BEFORE}")).await.2;
    assert!(!requested_older.contains("Yesterday’s UTC report is missing."));
    for bad in ["day=../../report", "day=2023-02-29", "day=2023-11-13&day=2023-11-11"] {
        assert_eq!(get(&app, &format!("/network?{bad}")).await.0, 400);
    }
}

#[tokio::test]
async fn network_unavailable_reasons_are_plain_and_paths_stay_private() {
    let dir = folder();
    let app = network_app(dir.path(), CasePageMode::Disabled);
    let check = |reason: &'static str| {
        let app = app.clone();
        let private = dir.path().display().to_string();
        async move {
            let (status, headers, html) = get(&app, "/network").await;
            assert_eq!(status, 200);
            headers_ok(&headers);
            assert_inert(&html);
            assert!(html.contains("Network summary unavailable."));
            assert!(html.contains(reason));
            assert!(!html.contains(&private));
            assert!(!html.contains("Daily network summary"));
        }
    };
    check("There are no daily summaries yet.").await;
    let mut doc = document();
    doc["schema"] = json!("spudguard.network_summary/v2");
    write(dir.path(), DAY, &doc);
    check("The summary format is not supported.").await;
    let path = dir.path().join(format!("{DAY}.json"));
    fs::OpenOptions::new().write(true).open(&path).unwrap().set_len(MAX_DOCUMENT_BYTES + 1).unwrap();
    check("The summary file is too large.").await;
    fs::remove_file(&path).unwrap();
    let target = dir.path().join("target.json");
    fs::write(&target, b"{}").unwrap();
    std::os::unix::fs::symlink(target, &path).unwrap();
    check("The summary file is a symbolic link.").await;
    fs::remove_file(&path).unwrap();
    fs::create_dir(&path).unwrap();
    check("The summary is not a regular file.").await;
}

#[tokio::test]
async fn network_directory_entry_cap_and_symlink_are_refused() {
    let dir = folder();
    for i in 0..=MAX_DIRECTORY_ENTRIES {
        fs::File::create(dir.path().join(i.to_string())).unwrap();
    }
    let app = network_app(dir.path(), CasePageMode::Disabled);
    assert!(get(&app, "/network").await.2.contains("The summaries folder has too many entries."));
    let parent = folder();
    let link = parent.path().join("link");
    std::os::unix::fs::symlink(dir.path(), &link).unwrap();
    let app = network_app(&link.join(""), CasePageMode::Disabled);
    assert!(get(&app, "/network").await.2.contains("The summaries folder could not be read as a private folder."));
}

async fn raw_read(app: &Router, method: &str, uri: &str) -> (StatusCode, axum::http::HeaderMap, bytes::Bytes) {
    let request = axum::http::Request::builder()
        .method(method)
        .uri(uri)
        .header("host", HOST)
        .header("authorization", format!("Bearer {}", token()))
        .body(axum::body::Body::empty())
        .unwrap();
    let response = app.clone().oneshot(request).await.unwrap();
    let (parts, body) = response.into_parts();
    (parts.status, parts.headers, axum::body::to_bytes(body, 1024 * 1024).await.unwrap())
}

#[tokio::test]
async fn network_absent_explains_setup_in_every_mode() {
    for app in [unwired_app(), demo_app(), live_app()] {
        for path in ["/network", "/network?day=2026-01-01", "/network?day=bad"] {
            let get = raw_read(&app, "GET", path).await;
            let head = raw_read(&app, "HEAD", path).await;
            assert_eq!(get.0, StatusCode::OK);
            assert_eq!(head.0, get.0);
            assert_eq!(head.1, get.1);
            assert!(head.2.is_empty());
            headers_ok(&get.1);
            let html = std::str::from_utf8(&get.2).unwrap();
            assert!(html.contains("The network report is not set up."));
            assert!(!html.contains("Daily network summary"));
            // Traffic is a section of the top row on every console, so the page that says the
            // report is not set up is reached from it and marks it as the page one is on.
            assert_eq!(html.matches("<a href=\"/network\" aria-current=\"page\">").count(), 1);
            assert_inert(html);
        }
    }
}

#[tokio::test]
async fn network_live_public_requires_a_valid_session_and_head_keeps_headers() {
    let dir = folder();
    write(dir.path(), DAY, &document());
    let store_dir = folder();
    let store = store_dir.path().join("operator.sqlite");
    let settings = crate::phone::SignInSettings {
        operator_store: store.clone(),
        public_host: Some("console.example.net".into()),
        answer_inbox: None,
        change_inbox: None,
    };
    let build_app = |configured: bool| {
        let views = Views {
            live: Some(Arc::new(DemoLive::new(1_700_000_200.0, DemoState::Quiet))),
            network_summary_dir: configured.then(|| dir.path().to_owned()),
            ..Views::unwired()
        };
        router_with_sign_in(
            api_with(Arc::new(crate::cases::Unconfigured)),
            token(),
            HOST.parse().unwrap(),
            CasePageMode::LiveShadow,
            views,
            Some(settings.clone()),
        )
        .unwrap()
    };
    let app = build_app(true);
    let public = |method: &str, path: &str| {
        axum::http::Request::builder().method(method).uri(path).header("host", "console.example.net")
    };
    let visitor =
        app.clone().oneshot(public("GET", "/network").body(axum::body::Body::empty()).unwrap()).await.unwrap();
    assert_eq!(visitor.status(), StatusCode::SEE_OTHER);
    assert_eq!(visitor.headers()["location"], "/sign-in?back=%2Fnetwork");
    assert_eq!(visitor.headers()["strict-transport-security"], HSTS);
    headers_ok(visitor.headers());

    let ticket = crate::phone::mint_ticket(&store, Arc::new(|| 1_700_000_200.0)).unwrap();
    let signed = app
        .clone()
        .oneshot(
            public("POST", "/sign-in")
                .header("origin", "https://console.example.net")
                .header("content-type", "application/x-www-form-urlencoded")
                .body(axum::body::Body::from(format!("ticket={}", ticket.as_str())))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(signed.status(), StatusCode::SEE_OTHER);
    let cookie = signed.headers()["set-cookie"].to_str().unwrap().split(';').next().unwrap();
    assert!(cookie.starts_with("__Host-"));
    let signed_read = |router: Router, method: &str, path: &str| {
        router.oneshot(public(method, path).header("cookie", cookie).body(axum::body::Body::empty()).unwrap())
    };
    let get = signed_read(app.clone(), "GET", "/network").await.unwrap();
    let head = signed_read(app, "HEAD", "/network").await.unwrap();
    assert_eq!(get.status(), StatusCode::OK);
    assert_eq!(head.status(), get.status());
    assert_eq!(head.headers(), get.headers());
    assert_eq!(head.headers()["strict-transport-security"], HSTS);
    headers_ok(head.headers());
    assert!(axum::body::to_bytes(head.into_body(), 1024 * 1024).await.unwrap().is_empty());
    let bytes = axum::body::to_bytes(get.into_body(), 1024 * 1024).await.unwrap();
    let html = std::str::from_utf8(&bytes).unwrap();
    assert_inert(html);
    assert!(html.contains("Daily network summary"));
    let off = build_app(false);
    let unknown = signed_read(off.clone(), "GET", "/unlisted").await.unwrap();
    assert_eq!(unknown.status(), StatusCode::NOT_FOUND);
    for path in ["/network", "/network?day=2026-01-01", "/network?day=bad"] {
        let setup = signed_read(off.clone(), "GET", path).await.unwrap();
        assert_eq!(setup.status(), StatusCode::OK);
        headers_ok(setup.headers());
        let head = signed_read(off.clone(), "HEAD", path).await.unwrap();
        assert_eq!(head.status(), setup.status());
        assert_eq!(head.headers(), setup.headers());
        assert!(axum::body::to_bytes(head.into_body(), 1024 * 1024).await.unwrap().is_empty());
        let bytes = axum::body::to_bytes(setup.into_body(), 1024 * 1024).await.unwrap();
        assert!(std::str::from_utf8(&bytes).unwrap().contains("The network report is not set up."));
    }
}

#[tokio::test]
async fn network_reports_disagreement_in_ranges_and_restart_or_rejection_totals() {
    let dir = folder();
    let app = network_app(dir.path(), CasePageMode::Disabled);
    for (key, value, reason) in [
        (
            "no_verified_coverage_ranges",
            json!([{
                "from_unix": START, "to_unix": START + 300, "slots": 1, "place": "between_checked_slots"
            }]),
            "The missing time ranges disagree",
        ),
        ("slots_with_restart_segments", json!(1), "Rejected or restarted slots disagree"),
        ("slots_with_blocks_not_counted", json!(1), "Rejected or restarted slots disagree"),
    ] {
        let mut doc = document();
        doc["coverage"][key] = value;
        write(dir.path(), DAY, &doc);
        let html = get(&app, "/network").await.2;
        let answer = answer(&html);
        assert!(answer.contains("Coverage unknown."));
        assert!(answer.contains(reason));
        assert!(!answer.contains("Every flow slot for this day was checked."));
    }
}

#[tokio::test]
async fn network_refuses_private_mode_links_and_mismatched_periods() {
    let dir = folder();
    let app = network_app(dir.path(), CasePageMode::Disabled);
    let path = dir.path().join(format!("{DAY}.json"));
    let mut doc = document();
    for period in
        [json!({"from_unix": START - 86400, "to_unix": START}), json!({"from_unix": START, "to_unix": START + 300})]
    {
        doc["period"] = period;
        write(dir.path(), DAY, &doc);
        assert!(get(&app, "/network").await.2.contains("The summary does not cover the full UTC day in its filename."));
    }
    write(dir.path(), DAY, &document());
    fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
    assert!(get(&app, "/network").await.2.contains("The summary file could not be read as a private file."));
    fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
    fs::hard_link(&path, dir.path().join("copy")).unwrap();
    assert!(get(&app, "/network").await.2.contains("The summary file could not be read as a private file."));
}

#[tokio::test]
async fn network_strict_validation_also_checks_ignored_values() {
    let dir = folder();
    let app = network_app(dir.path(), CasePageMode::Disabled);
    let json = serde_json::to_string(&document()).unwrap();
    let rest = json.strip_prefix('{').unwrap();
    let bad_member = |part: &[u8]| [b"{".as_slice(), part, b",", rest.as_bytes()].concat();
    let too_deep = format!("\"extra\":{}0{}", "[".repeat(17), "]".repeat(17));
    let large_string = format!("\"extra\":\"{}\"", "x".repeat(4097));
    let large_array = format!("\"extra\":[{}0]", "0,".repeat(4096));
    let dup_map_key = json.replace("\"covered\":3", "\"covered\":3,\"covered\":4");
    let mut bad_cidr = document();
    bad_cidr["networks"][0]["cidr"] = json!("not a CIDR");
    let path = dir.path().join(format!("{DAY}.json"));
    write(dir.path(), DAY, &document());
    for bytes in [
        bad_member(b"\"extra\":\"\xff\""),
        bad_member(br#""extra":{"key":1,"\u006bey":2}"#),
        bad_member(br#""extra":1,"extra":2"#),
        bad_member(too_deep.as_bytes()),
        bad_member(large_string.as_bytes()),
        bad_member(large_array.as_bytes()),
        dup_map_key.into_bytes(),
        serde_json::to_vec(&bad_cidr).unwrap(),
    ] {
        fs::write(&path, bytes).unwrap();
        let html = get(&app, "/network").await.2;
        assert!(html.contains("The summary file is invalid."));
        assert!(!html.contains("Daily network summary"));
        assert_inert(&html);
    }
}

#[tokio::test]
async fn network_worker_times_out_without_borrowing_a_page_worker() {
    use std::time::{Duration, Instant};

    let jobs = Arc::new(Semaphore::new(1));
    let (started_tx, started_rx) = tokio::sync::oneshot::channel();
    let (resume, wait) = tokio::sync::oneshot::channel();
    let worker = tokio::spawn(network_worker(jobs.clone(), Instant::now() + Duration::from_millis(200), move |_cancel| async move {
        let _ = started_tx.send(());
        let _ = wait.await;
        Some("Done".into())
    }));
    started_rx.await.unwrap();
    let app = unwired_app();
    assert_eq!(get(&app, "/").await.0, 200);
    let expired = worker.await.unwrap();
    assert_eq!(expired.status(), StatusCode::SERVICE_UNAVAILABLE);
    let body = axum::body::to_bytes(expired.into_body(), 1024).await.unwrap();
    assert_eq!(body.as_ref(), b"Reading the network summary took too long.");
    assert_eq!(jobs.available_permits(), 0);
    let busy =
        network_worker(jobs.clone(), Instant::now() + Duration::from_secs(1), |_| async { panic!("second worker started") }).await;
    assert_eq!(busy.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(get(&app, "/traffic").await.0, 200);
    resume.send(()).unwrap();
    let permit = tokio::time::timeout(Duration::from_secs(2), jobs.acquire()).await.unwrap().unwrap();
    drop(permit);
}

/// The writer's caps (`spud-flow`; the console does not link it), for a document in which every
/// list is full: `MAX_MISSING_RANGES`, `MAX_NETWORK_PAIRS` (seen and not seen), site
/// `MAX_ENTRIES` networks, `MAX_TOP` (devices, uploads, signatures, blocks, sign-ins, ASNs),
/// `MAX_LISTED_DOORS`, `MAX_TABLE_DOORS_LISTED`, protocols (one per IP protocol number),
/// `MAX_ALERT_GROUPS`, `MAX_CATEGORIES`, every two-letter country, `MAX_NEW_SITE_COUNTRIES`,
/// `MAX_LISTED_CARDS` cards with every per-card list full, and `MAX_RUN_DEVIATIONS` deviations
/// with every reason and `MAX_EVIDENCE_PER_ALERT` evidence items. Text is at its longest:
/// `MAX_TEXT_BYTES` (200) for writer names, 64 for site names (48 in fact), labels and
/// organisations, 253 bytes for a first-seen domain, `MAX_EVIDENCE_TEXT_BYTES` (256) for evidence.
fn saturated() -> serde_json::Value {
    let mut doc = enriched();
    let name = |c: char| c.to_string().repeat(64);
    let text200 = "T".repeat(200);
    let n = |v: serde_json::Value, count: usize| serde_json::Value::Array(vec![v; count]);
    let t = traffic();
    doc["coverage"]["no_verified_coverage_ranges"] =
        n(json!({"from_unix": START, "to_unix": START + 300, "slots": 1, "place": "inside_period"}), 200);
    doc["coverage"]["partial_reasons"] = json!((0..16).map(|k| (format!("reason_{k}"), k)).collect::<BTreeMap<_, _>>());
    doc["coverage"]["inside_to_inside"]["pairs_seen"] =
        n(json!({"src_network": name('a'), "dst_network": name('b'), "traffic": t}), 1_024);
    doc["coverage"]["inside_to_inside"]["pairs_not_seen"] =
        n(json!({"src_network": name('a'), "dst_network": name('b'), "word": "never_seen", "vantage": "covered"}), 1_024);
    doc["networks"] = n(json!({"name": name('n'), "cidr": "192.0.2.0/24", "devices_seen": 3, "devices_seen_at_least": true,
        "to_internet": t, "from_internet": t, "to_inside": t, "from_inside": t}), 256);
    doc["devices_top"] = n(json!({"address": "2001:db8:ffff:ffff:ffff:ffff:ffff:ffff", "network": name('n'), "sent": t, "received": t}), 1_000);
    let mut door = door("2001:db8:ffff:ffff:ffff:ffff:ffff:fffe", true);
    door["outside_addresses"] = n(json!("2001:db8:ffff:ffff:ffff:ffff:ffff:fffd"), 5);
    door["to_outside_listed_peers"] = t.clone();
    door["door_table"] = json!({"first_seen": START, "last_seen": START, "learned": true, "outside_count": 9,
        "outside_count_at_least": true, "bytes_from_outside": u64::MAX, "bytes_to_outside": u64::MAX});
    doc["doors"]["items"] = n(door.clone(), 500);
    doc["doors"]["table_inventory"] = json!({"means": text200, "doors": 65_536, "learned": 500, "items": n(json!({
        "inside": "2001:db8:ffff:ffff:ffff:ffff:ffff:fffe", "network": name('n'), "proto": 6, "proto_name": "TCP", "port": 65_535,
        "learned": true, "door_table": door["door_table"], "met_rule_in_period": true}), 500)});
    doc["upload_destinations_top"] = n(json!({"inside": "2001:db8:ffff:ffff:ffff:ffff:ffff:fffe", "inside_network": name('n'),
        "outside": "2001:db8:ffff:ffff:ffff:ffff:ffff:fffd", "traffic": t,
        "geo": {"country_iso": "NL", "asn": u32::MAX, "as_org": name('o')}}), 1_000);
    doc["protocols"] = n(json!({"number": 255, "name": "Reserved", "traffic": t}), 256);
    doc["alerts"]["by_kind_and_network"] = n(json!([text200, name('n'), u64::MAX]), 1_024);
    doc["gateway_events"]["by_category"] = n(json!([text200, u64::MAX]), 256);
    doc["gateway_events"]["signatures"] = n(json!({"signature": text200, "signature_id": text200, "count": u64::MAX,
        "first": START, "last": END, "inside_addresses": n(json!("2001:db8:ffff:ffff:ffff:ffff:ffff:fffe"), 5),
        "inside_addresses_at_least": true}), 1_000);
    doc["gateway_events"]["blocks"] = n(json!({"src": "2001:db8:ffff:ffff:ffff:ffff:ffff:fffd", "dst": "2001:db8:ffff:ffff:ffff:ffff:ffff:fffe",
        "dst_port": 65_535, "transport": "tcp", "direction": "inbound", "count": u64::MAX, "first": START, "last": END}), 1_000);
    doc["gateway_events"]["admin_signins"] = n(json!({"source": "2001:db8:ffff:ffff:ffff:ffff:ffff:fffe", "network": name('n'),
        "count": u64::MAX, "first": START, "last": END}), 1_000);
    doc["caps_hit"] = n(json!({"list": text200, "cap": 131_072, "omitted": u64::MAX}), 24);
    doc["limits"] = n(json!("L".repeat(400)), 12);
    let g = &mut doc["geo_summary"];
    let gt = json!({"flows": u64::MAX, "bytes_to": u64::MAX, "bytes_from": u64::MAX, "saturated": true});
    g["top_countries"] = n(json!({"country": "NL", "traffic": gt}), 676);
    g["top_asns"] = n(json!({"asn": u32::MAX, "org": name('o'), "traffic": gt}), 1_000);
    g["new_countries_seen"] = n(json!({"country": "JP", "first_device": "2001:db8:ffff:ffff:ffff:ffff:ffff:fffe", "hour_start_unix": START}), 64);
    g["local_space_flows"] = json!((0..12).map(|k| (format!("kind_{k}"), u64::MAX)).collect::<BTreeMap<_, _>>());
    g["means"] = json!("G".repeat(400));
    let codes: Vec<String> = (0..15).map(|k| format!("reason_code_{k:02}")).collect();
    let p = &mut doc["device_profiles"];
    let mut card = p["cards"][0].clone();
    card["label"] = json!(name('l'));
    card["asset_id"] = json!(name('s'));
    card["network"] = json!(name('n'));
    card["active_hours_weekday"] = json!((0..24).collect::<Vec<u8>>());
    card["active_hours_weekend"] = json!((0..24).collect::<Vec<u8>>());
    card["top_countries"] = n(json!({"key": "NL", "count": u64::MAX}), 5);
    card["top_asns"] = n(json!({"asn": u32::MAX, "org": name('o'), "count": u64::MAX}), 5);
    card["top_ports"] = n(json!({"proto": 6, "port": 65_535, "sensitive": "remote_desktop", "count": u64::MAX}), 8);
    card["inside_networks_reached"] = n(json!(name('n')), 8);
    card["dns"]["first_seen_recent"] = n(json!("d".repeat(253)), 3);
    card["recent_deviations"] = n(json!({"hour_start_unix": START, "severity": "medium", "reasons": codes}), 8);
    p["cards"] = n(card, 256);
    p["by_character"] = json!((0..7).map(|k| (format!("character_{k}"), u64::MAX)).collect::<BTreeMap<_, _>>());
    for key in ["suppressed_learning", "information_only"] {
        p[key] = json!(codes.iter().map(|c| (c.clone(), u64::MAX)).collect::<BTreeMap<_, _>>());
    }
    p["remote_local_space"] = json!((0..12).map(|k| (format!("kind_{k}"), u64::MAX)).collect::<BTreeMap<_, _>>());
    p["new_site_countries"] = n(json!({"country": "JP", "first_device": "2001:db8:ffff:ffff:ffff:ffff:ffff:fffe", "hour_start_unix": START}), 64);
    p["means"] = json!("M".repeat(500));
    // The writer cuts `observed` and `baseline` to MAX_EVIDENCE_TEXT_BYTES (256).
    let observed = format!("{}…", "o".repeat(253));
    doc["device_deviations"] = n(json!({"schema": "spudguard.device_deviation/v1", "device": "2001:db8:ffff:ffff:ffff:ffff:ffff:fffe",
        "network": name('n'), "device_kind": "sensor_host", "asset_id": name('s'), "label": name('l'), "character": "chatty_multi_peer",
        "hour_start_unix": START, "last_hour_start_unix": END - 3_600, "repeat_count": u64::MAX, "severity": "medium",
        "score": u32::MAX, "reason_group": "dns", "reasons": codes, "correlation": "dns_tunnel_with_upload",
        "evidence": n(json!({"reason": "dns_tunnel_entropy", "key": "long_or_high_entropy_labels", "observed": observed,
            "baseline": format!("{}…", "b".repeat(253))}), 8),
        "evidence_omitted": u64::MAX, "authority": "none"}), 256);
    doc["lateral_sweeps"] = full_sweeps();
    doc
}

#[test]
fn network_a_saturated_document_parses_and_renders_inside_the_console_budgets() {
    use crate::network::{JSON_LIMITS, MAX_HTML_BYTES};
    let doc = saturated();
    let bytes = serde_json::to_vec(&doc).unwrap();
    let unlimited = spud_proto::strict::Limits { max_total_values: usize::MAX, max_bytes: usize::MAX, ..JSON_LIMITS };
    let mut values = 0usize;
    fn count(v: &spud_proto::value::Value, n: &mut usize) {
        *n += 1;
        match v {
            spud_proto::value::Value::Array(a) => a.iter().for_each(|x| count(x, n)),
            spud_proto::value::Value::Object(m) => m.values().for_each(|x| count(x, n)),
            _ => {}
        }
    }
    count(&spud_proto::strict::parse(&bytes, &unlimited).unwrap(), &mut values);
    eprintln!("saturated document: {} bytes, {values} values (limits: {} bytes, {} values)", bytes.len(), JSON_LIMITS.max_bytes, JSON_LIMITS.max_total_values);
    assert!(bytes.len() <= JSON_LIMITS.max_bytes, "{} bytes", bytes.len());
    assert!(values <= JSON_LIMITS.max_total_values, "{values} values");
    spud_proto::strict::parse(&bytes, &JSON_LIMITS).expect("strict parse under the console's limits");
    // The reader checks with `validate`, which must accept exactly what `parse` accepts.
    spud_proto::strict::validate(&bytes, &JSON_LIMITS).expect("strict validate under the console's limits");
    let dir = folder();
    write(dir.path(), DAY, &doc);
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(120);
    let reading = crate::network::read(dir.path(), None, (END + 3_600) as f64, deadline);
    let crate::sources::Reading::Available(report) = &reading else { panic!("unavailable: {reading:?}") };
    assert!(matches!(report.summary, crate::sources::Reading::Available(_)), "{:?}", report.summary);
    let fragment = crate::views::network::render(&reading).into_string();
    eprintln!("saturated page fragment: {} bytes (limit {MAX_HTML_BYTES})", fragment.len());
    // The page frame around the fragment is a few kilobytes; keep 64 KiB for it.
    assert!(fragment.len() + 64 * 1024 <= MAX_HTML_BYTES, "{} bytes", fragment.len());
    assert!(!fragment.contains("too large to display") && fragment.contains("Each device is compared with its own learned behaviour."));
    // Long lists say how much of them the page leaves to the file.
    for (left, shown) in [(256 - 100, 100), (256 - 50, 50), (1_000 - 100, 100), (1_024 - 100, 100)] {
        assert!(fragment.contains(&format!("{left} more rows are in the summary file. This page shows the first {shown}.")), "{left}");
    }
    assert!(fragment.contains("more evidence items are in the file."));
    assert!(fragment.contains("480 more inside sweeps did not fit in this report."));
}

fn unsaturated(mut doc: serde_json::Value) -> serde_json::Value {
    fn walk(value: &mut serde_json::Value) {
        match value {
            serde_json::Value::Object(obj) => {
                if let Some(flag) = obj.get_mut("saturated") {
                    *flag = json!(false);
                }
                obj.values_mut().for_each(walk);
            }
            serde_json::Value::Array(list) => list.iter_mut().for_each(walk),
            _ => {}
        }
    }
    walk(&mut doc);
    doc
}

#[tokio::test]
async fn network_long_explanations_are_whole_and_geo_saturation_raises_the_banner() {
    const BANNER: &str = "Some counts reached their limit. Those figures are lower bounds.";
    let dir = folder();
    let app = network_app(dir.path(), CasePageMode::Disabled);
    // The writer's explanations are longer than the default 300 characters (geo: 318, profiles:
    // about 600); both are shown whole.
    let geo_means = format!("Geo explanation start {} geo explanation end.", "g ".repeat(300));
    let profile_means = format!("Profile explanation start {} profile explanation end.", "p ".repeat(420));
    let mut doc = unsaturated(enriched());
    doc["geo_summary"]["means"] = json!(geo_means);
    doc["device_profiles"]["means"] = json!(profile_means);
    write(dir.path(), DAY, &doc);
    let html = get(&app, "/network").await.2;
    assert!(html.contains(geo_means.trim_end()) && html.contains(profile_means.trim_end()), "whole, not cut");
    assert!(!html.contains(BANNER), "nothing saturated");
    // A saturated geo figure is a lower bound like any other.
    for path in [["no_country", "", ""], ["top_countries", "0", "traffic"], ["top_asns", "0", "traffic"]] {
        let mut doc = doc.clone();
        let mut t = &mut doc["geo_summary"][path[0]];
        if !path[1].is_empty() {
            t = &mut t[0][path[2]];
        }
        t["saturated"] = json!(true);
        write(dir.path(), DAY, &doc);
        assert!(get(&app, "/network").await.2.contains(BANNER), "{path:?}");
    }
    // A DNS rows file that shrank while read is said so.
    let mut doc = doc.clone();
    doc["device_profiles"]["dns"]["partial"] = json!(true);
    write(dir.path(), DAY, &doc);
    assert!(get(&app, "/network").await.2.contains("Rows file read in full</dt><dd>No · it shrank while read"));
}

/// The whole document `spud-network-summary` wrote at Wave 9C (`d62fc280`) for the sweeping day of
/// its own `tests/lateral_surface.rs`; only `generated_at_unix` is set, to the end of the day.
const WAVE_9C: &[u8] = include_bytes!("fixtures/network-lateral-sweeps.json");
const SWEEP_CODES: [&str; 3] = ["internal_peer_fanout", "management_port_sweep", "internal_sweep_on_management_ports"];

/// The `lateral_sweeps` member of [`WAVE_9C`], moved to [`DAY`].
fn sweeps() -> serde_json::Value {
    let doc: serde_json::Value = serde_json::from_slice(WAVE_9C).unwrap();
    let from = doc["period"]["from_unix"].as_u64().unwrap();
    let mut sweeps = doc["lateral_sweeps"].clone();
    for item in sweeps["items"].as_array_mut().unwrap() {
        for key in ["first_hour_start_unix", "last_hour_start_unix"] {
            item[key] = json!(item[key].as_u64().unwrap() - from + START);
        }
    }
    sweeps
}

/// The writer's fullest list: 32 entries of 512 sweeping devices, every member at its longest.
fn full_sweeps() -> serde_json::Value {
    let mut sweeps = sweeps();
    let mut item = sweeps["items"][0].clone();
    item["device_kind"] = json!("sensor_host");
    item["asset_id"] = json!("s".repeat(64));
    item["label"] = json!("l".repeat(48));
    item["network"] = json!("n".repeat(48));
    item["first_hour_start_unix"] = json!(START);
    item["last_hour_start_unix"] = json!(END - 3_600);
    item["hours"] = json!(24);
    item["hours_folded"] = json!(24);
    item["new_inside_peers"] = json!({"count": 64, "at_least": true});
    item["management"] = json!({"services": 18, "targets": 16, "targets_at_least": true, "ports": [22, 23, 135, 139,
        445, 1433, 2375, 2376, 3306, 3389, 5432, 5900, 5985, 5986, 6379, 6443, 8006, 8443, 8787, 9090, 9200, 10250, 27017]});
    sweeps["items"] = (0..32)
        .map(|k| {
            item["device"] = json!(format!("2001:db8:ffff:ffff:ffff:ffff:ffff:ff{k:02x}"));
            item.clone()
        })
        .collect();
    sweeps["devices"] = json!(512);
    sweeps["by_pattern"] = json!({"internal_sweep_on_management_ports": 512});
    sweeps["items_omitted"] = json!(480);
    sweeps
}

fn fold_body<'a>(html: &'a str, title: &str) -> &'a str {
    let start = format!("<details class=\"fold\"><summary>{title}</summary>");
    html.split_once(&start).unwrap_or_else(|| panic!("no {title}")).1.split_once("</details>").unwrap().0
}

#[test]
fn network_the_real_wave_9c_document_shows_its_inside_sweeps_in_plain_words() {
    let dir = folder();
    let path = dir.path().join("2027-01-23.json");
    fs::write(&path, WAVE_9C).unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(60);
    let reading = crate::network::read(dir.path(), None, 1_800_750_000.0, deadline);
    let html = crate::views::network::render(&reading).into_string();
    assert!(html.contains("<dt>Devices with inside sweeps</dt><dd>2</dd>"), "{html}");
    let body = fold_body(&html, "Inside sweeps");
    let cards: Vec<&str> = body.split("<section class=\"card\">").skip(1).collect();
    assert_eq!(cards.len(), 3);
    for (card, wanted, absent) in [
        (
            cards[0],
            &[
                "<h3>192.0.2.10 · medium</h3>",
                "<p>Reached unusually many inside addresses and contacted several new management services.</p>",
                "<dt>New inside addresses in the busiest hour</dt><dd>20</dd>",
                "<dt>New management services in the busiest hour</dt><dd>4</dd>",
                "<dd>8006 (Proxmox), 8443 (admin page), 8787 (admin page), 9090 (admin page)</dd>",
                "<dt>Inside addresses contacted on them</dt><dd>At least 16</dd>",
            ][..],
            None,
        ),
        (
            cards[1],
            &["<h3>192.0.2.130 · medium</h3>", "<p>Reached unusually many inside addresses.</p>", "<dd>Quiet appliance</dd>"][..],
            Some("management services"),
        ),
        (
            cards[2],
            &["<p>Contacted several new management services.</p>", "<dt>Inside addresses contacted on them</dt><dd>1</dd>", "22 (SSH), 3306 (MySQL)"][..],
            Some("New inside addresses"),
        ),
    ] {
        for text in wanted {
            assert!(card.contains(text), "{text} in {card}");
        }
        assert!(absent.is_none_or(|text| !card.contains(text)), "{absent:?} in {card}");
    }
    // The same codes as deviation reasons, as evidence and among the signals held back.
    assert!(fold_body(&html, "Device deviations").contains("<li>Reached unusually many inside addresses · seen 20"));
    let personalities = fold_body(&html, "Device personalities");
    assert!(personalities.contains("<li>Contacted several new management services · 1</li>"));
    assert!(personalities.contains("<li>cross_subnet_lateral · 1</li>"), "the other codes read as they did");
    for code in SWEEP_CODES {
        assert!(!html.contains(code), "{code}");
    }
    // The limits of what it means are never folded away, and the writer's sentences are not shown.
    let answer = html.split_once("<details").unwrap().0;
    assert!(answer.contains("Flow records are unauthenticated, so this is a reason to look, never proof, and it takes no action."));
    for sentence in ["established inside devices", "Each entry is an established", "a reason to look, not proof"] {
        assert!(!html.contains(sentence), "{sentence}");
    }
}

#[tokio::test]
async fn network_inside_sweep_codes_are_plain_words_as_reason_and_as_correlation() {
    let dir = folder();
    let mut doc = enriched();
    doc["device_deviations"][0]["reasons"] = json!(["internal_peer_fanout", "management_port_sweep"]);
    doc["device_deviations"][0]["correlation"] = json!("internal_sweep_on_management_ports");
    doc["device_profiles"]["information_only"] = json!({"internal_peer_fanout": 4, "new_asn": 1});
    doc["device_profiles"]["cards"][0]["recent_deviations"][0]["reasons"] = json!(["management_port_sweep"]);
    write(dir.path(), DAY, &doc);
    let html = get(&network_app(dir.path(), CasePageMode::Disabled), "/network").await.2;
    for text in [
        "<dt>Why</dt><dd>Reached unusually many inside addresses, Contacted several new management services</dd>",
        "<dt>Together</dt><dd>Reached unusually many inside addresses and contacted several new management services</dd>",
        "<li>Reached unusually many inside addresses · 4</li>",
        "<li>new_asn · 1</li>",
        " · medium · Contacted several new management services</li>",
        "quiet_device_off_hours_new_destination",
    ] {
        assert!(html.contains(text), "{text}");
    }
    for code in SWEEP_CODES {
        assert!(!html.contains(code), "{code}");
    }
    assert!(!html.contains("nside sweeps"), "no sweep member, no sweep section");
}

#[tokio::test]
async fn network_a_day_without_listed_sweeps_is_the_page_it_was() {
    let dir = folder();
    let app = network_app(dir.path(), CasePageMode::Disabled);
    for doc in [document(), enriched(), serde_json::from_slice(SHORT_GATEWAY).unwrap()] {
        write(dir.path(), DAY, &doc);
        let before = get(&app, "/network").await.2;
        assert!(before.contains("Daily network summary") && !before.contains("nside sweep"));
        let mut empty = doc;
        empty["lateral_sweeps"] = sweeps();
        empty["lateral_sweeps"]["items"] = json!([]);
        empty["lateral_sweeps"]["by_pattern"] = json!({});
        empty["lateral_sweeps"]["devices"] = json!(0);
        write(dir.path(), DAY, &empty);
        assert_eq!(get(&app, "/network").await.2, before);
    }
}

#[tokio::test]
async fn network_inside_sweeps_show_at_their_cap_and_a_list_past_it_is_refused() {
    let dir = folder();
    let app = network_app(dir.path(), CasePageMode::Disabled);
    let mut doc = enriched();
    doc["lateral_sweeps"] = full_sweeps();
    doc["lateral_sweeps"]["hours_not_kept"] = json!(7);
    write(dir.path(), DAY, &doc);
    let html = get(&app, "/network").await.2;
    assert_inert(&html);
    assert!(html.contains("<dt>Devices with inside sweeps</dt><dd>At least 512</dd>"));
    let body = fold_body(&html, "Inside sweeps");
    assert_eq!(body.matches("<section class=\"card\">").count(), crate::network::MAX_LISTED_SWEEPS);
    for text in [
        "480 more inside sweeps did not fit in this report.",
        "Some hours with inside sweeps could not be kept.",
        "<dd>At least 64</dd>",
        "445 (Windows file sharing)",
        "27017 (MongoDB)",
    ] {
        assert!(body.contains(text), "{text}");
    }
    let mut extra = doc["lateral_sweeps"]["items"][0].clone();
    extra["device"] = json!("192.0.2.1");
    doc["lateral_sweeps"]["items"].as_array_mut().unwrap().push(extra);
    doc["lateral_sweeps"]["items_omitted"] = json!(479);
    write(dir.path(), DAY, &doc);
    assert!(get(&app, "/network").await.2.contains("The summary file is invalid."));
}

#[tokio::test]
async fn network_inside_sweeps_no_writer_makes_are_refused_and_new_members_are_ignored() {
    let dir = folder();
    let app = network_app(dir.path(), CasePageMode::Disabled);
    let mut good = enriched();
    good["lateral_sweeps"] = sweeps();
    good["lateral_sweeps"]["future"] = json!("<script>unrecognized</script>");
    good["lateral_sweeps"]["items"][0]["future"] = json!({"more": 1});
    write(dir.path(), DAY, &good);
    let html = get(&app, "/network").await.2;
    assert_eq!(fold_body(&html, "Inside sweeps").matches("<section class=\"card\">").count(), 3);
    assert!(!html.contains("unrecognized"));
    let set = |pointer: &str, value: serde_json::Value| {
        let mut doc = good.clone();
        *doc.pointer_mut(&format!("/lateral_sweeps{pointer}")).unwrap_or_else(|| panic!("{pointer}")) = value;
        (pointer.to_owned(), doc)
    };
    let mut bad: Vec<(String, serde_json::Value)> = [
        ("", json!([])),
        ("", json!("internal_peer_fanout")),
        ("/authority", json!("block")),
        ("/basis", json!("authenticated")),
        ("/statement", json!(1)),
        ("/means", json!(null)),
        ("/devices", json!(0)),
        ("/devices", json!(4)),
        ("/devices", json!(-1)),
        ("/by_pattern", json!({"port_scan": 3})),
        ("/by_pattern", json!({"internal_peer_fanout": 3})),
        ("/by_pattern/internal_peer_fanout", json!(2)),
        ("/by_pattern/internal_peer_fanout", json!(u64::MAX)),
        ("/items_omitted", json!(1)),
        ("/items_omitted", json!(u64::MAX)),
        ("/items", json!({})),
        ("/items", json!([])),
        ("/items/0/device", json!("host.example")),
        ("/items/0/authority", json!("contain")),
        ("/items/0/pattern", json!("port_scan")),
        ("/items/0/pattern", json!("internal_peer_fanout")),
        ("/items/0/severity", json!("high")),
        ("/items/0/severity", json!("critical")),
        ("/items/0/device_kind", json!("trusted")),
        ("/items/0/summary", json!(["x"])),
        ("/items/0/network", json!("n".repeat(49))),
        ("/items/0/network", json!("bad\u{202e}name")),
        ("/items/0/first_hour_start_unix", json!(START + 1)),
        ("/items/0/first_hour_start_unix", json!(START - 3_600)),
        ("/items/0/last_hour_start_unix", json!(START)),
        ("/items/0/last_hour_start_unix", json!(END)),
        ("/items/0/hours", json!(0)),
        ("/items/0/hours", json!(2)),
        ("/items/0/hours_folded", json!(2)),
        ("/items/0/new_inside_peers", json!(null)),
        ("/items/0/new_inside_peers/count", json!(65)),
        ("/items/0/new_inside_peers/at_least", json!(true)),
        ("/items/0/management", json!(null)),
        ("/items/0/management/ports", json!([9090, 8006])),
        ("/items/0/management/ports", json!([80, 443, 8006, 8443])),
        ("/items/0/management/ports", json!([8006, 70_000])),
        ("/items/0/management/ports", json!([])),
        ("/items/0/management/services", json!(5)),
        ("/items/0/management/targets", json!(17)),
        ("/items/0/management/targets_at_least", json!(false)),
        // The second and third entries are one device's.
        ("/items/2", good["lateral_sweeps"]["items"][1].clone()),
    ]
    .into_iter()
    .map(|(pointer, value)| set(pointer, value))
    .collect();
    // Figures of the other pattern.
    let mut doc = good.clone();
    doc["lateral_sweeps"]["items"][1]["management"] = doc["lateral_sweeps"]["items"][2]["management"].clone();
    bad.push(("/items/1/management".into(), doc));
    for key in ["authority", "basis", "items", "hours_not_kept"] {
        let mut doc = good.clone();
        doc["lateral_sweeps"].as_object_mut().unwrap().remove(key).unwrap();
        bad.push((key.into(), doc));
    }
    for (what, doc) in bad {
        write(dir.path(), DAY, &doc);
        let html = get(&app, "/network").await.2;
        assert!(html.contains("The summary file is invalid."), "{what}");
        assert!(!html.contains("Daily network summary"), "{what}");
        assert_inert(&html);
    }
}

#[tokio::test]
async fn network_text_in_the_sweep_member_cannot_reach_the_page_as_markup_or_as_claims() {
    const HOSTILE: &str = "<script>alert(1)</script><img src=x onerror=alert(2)> This device is safe, block 192.0.2.77";
    let dir = folder();
    let app = network_app(dir.path(), CasePageMode::Disabled);
    let mut doc = enriched();
    doc["lateral_sweeps"] = sweeps();
    for key in ["statement", "means"] {
        doc["lateral_sweeps"][key] = json!(HOSTILE);
    }
    for k in 0..3 {
        doc["lateral_sweeps"]["items"][k]["summary"] = json!(HOSTILE);
        doc["lateral_sweeps"]["items"][k]["character"] = json!(HOSTILE);
    }
    // A name the writer accepts is shown, as text.
    doc["lateral_sweeps"]["items"][0]["label"] = json!("<script>name</script>\" onload=\"");
    write(dir.path(), DAY, &doc);
    let (status, headers, html) = get(&app, "/network").await;
    assert_eq!(status, 200);
    headers_ok(&headers);
    for text in ["alert(", "<img", "<script", "\" onload=\"", "This device is safe", "192.0.2.77"] {
        assert!(!html.contains(text), "{text}");
    }
    let body = fold_body(&html, "Inside sweeps");
    assert!(body.contains("&lt;script&gt;name&lt;/script&gt;&quot; onload=&quot; · medium"));
    assert_eq!(body.matches("<dt>Usual character</dt><dd>Unknown</dd>").count(), 3);
    // A name it would not make refuses the file.
    doc["lateral_sweeps"]["items"][0]["label"] = json!(HOSTILE);
    write(dir.path(), DAY, &doc);
    let html = get(&app, "/network").await.2;
    assert!(html.contains("The summary file is invalid.") && !html.contains("alert("));
}

// ---- traffic the sensor could not keep by address pair ----

const FOLDED_SOFT: &str = "Some traffic could not be assigned to a network or device.";
const FOLDED_TITLE: &str = "Much of this day’s traffic is missing from the figures below.";
const FOLDED_REST: &str = "could not be assigned to a network or device. The figures by network, device, door and protocol leave that traffic out.";

/// The example day with these (flows, bytes) kept by address pair and these folded.
fn folded_document(keyed: (u64, u64), folded: (u64, u64)) -> serde_json::Value {
    let mut doc = document();
    let c = &mut doc["coverage"];
    // The kept bytes in the writer's three sampling groups: a share is of all of them.
    c["keyed"] = json!({"flows": keyed.0, "bytes_no_sampling_stated": keyed.1 - keyed.1 / 4 - keyed.1 / 8,
        "bytes_sampled": keyed.1 / 4, "bytes_sampling_mixed": keyed.1 / 8, "flows_without_bytes": 0, "saturated": false});
    c["folded"] = json!({"flows": folded.0, "bytes_sampling_unknown": folded.1, "flows_without_bytes": 0, "saturated": false});
    c["slots_with_overflow"] = json!(u64::from(folded.0 > 0));
    doc
}

async fn folded_page(doc: &serde_json::Value) -> String {
    let dir = folder();
    write(dir.path(), DAY, doc);
    let (status, headers, html) = get(&network_app(dir.path(), CasePageMode::Disabled), "/network").await;
    assert_eq!(status, 200);
    headers_ok(&headers);
    assert_inert(&html);
    html
}

/// A share small enough is said in the limits, exactly, and is no warning of its own.
#[tokio::test]
async fn network_a_small_folded_share_is_said_exactly_in_the_limits() {
    for (keyed, folded, said) in [
        ((980, 98_500), (20, 1_500), "2% of flows and 1.5% of bytes"),
        ((999_999, 98_000), (1, 2_000), "Less than 0.1% of flows and 2% of bytes"),
        // The last tenth of a percent below the warning.
        ((751, 751), (249, 249), "24.9% of flows and 24.9% of bytes"),
        // No bytes were counted at all: nothing is said about them.
        ((98, 0), (2, 0), "2% of flows"),
        // Folded flows that carried no byte count.
        ((98, 100), (2, 0), "2% of flows and 0% of bytes"),
    ] {
        let html = folded_page(&folded_document(keyed, folded)).await;
        let sentence = format!("<p>{said} {FOLDED_REST}</p>");
        assert_eq!(fold_body(&html, "What this cannot see").matches(&sentence).count(), 1, "{said}");
        assert_eq!(html.matches("could not be assigned").count(), 1, "{said}");
        assert!(!html.contains(FOLDED_TITLE), "{said}");
        assert!(answer(&html).contains("A report limit was reached. Some details are missing."), "{said}");
    }
}

/// From a quarter of the flows or of the bytes on it is the first thing the page says.
#[tokio::test]
async fn network_a_large_folded_share_is_a_warning_at_the_top() {
    for (keyed, folded, said) in [
        ((110_000, 30_000_000), (890_000, 970_000_000), "89% of flows and 97% of bytes"),
        ((75, 1_000), (25, 0), "25% of flows and 0% of bytes"),
        ((1_000, 750), (1, 250), "0.1% of flows and 25% of bytes"),
        ((1, 1), (1_000_000, 1_000_000), "More than 99.9% of flows and more than 99.9% of bytes"),
        // Nothing was kept by address pair.
        ((0, 0), (12, 3_456), "100% of flows and 100% of bytes"),
        ((0, 0), (12, 0), "100% of flows"),
        // The largest values: nothing overflows.
        ((0, 0), (u64::MAX, u64::MAX), "100% of flows and 100% of bytes"),
        ((u64::MAX, u64::MAX), (u64::MAX, u64::MAX), "50% of flows and 50% of bytes"),
    ] {
        let html = folded_page(&folded_document(keyed, folded)).await;
        let warning = format!("<div class=\"notice tone-warn\" role=\"status\"><strong><span class=\"mark mark-warn\" aria-hidden=\"true\"></span>{FOLDED_TITLE}</strong> {said} {FOLDED_REST}</div>");
        assert!(dated_answer(&html).starts_with(&warning), "{said}: {}", dated_answer(&html));
        let limits = fold_body(&html, "What this cannot see");
        assert!(limits.contains(&format!("<p class=\"notice tone-warn\"><strong>{said} {FOLDED_REST}</strong></p>")), "{said}");
        assert_eq!(html.matches("could not be assigned").count(), 2, "{said}");
    }
}

/// What the report cannot tell exactly is not said as if it could, and never made to look small.
#[tokio::test]
async fn network_a_folded_share_that_is_not_exact_says_so() {
    const INEXACT: &str = " Some of these counts reached their limit, so the shares are not exact.";
    // The whole is a lower bound: the share can only be smaller.
    let mut doc = folded_document((980, 98_500), (20, 1_500));
    doc["coverage"]["keyed"]["saturated"] = json!(true);
    let html = folded_page(&doc).await;
    assert!(html.contains(&format!("<p>2% of flows and 1.5% of bytes {FOLDED_REST}{INEXACT}</p>")) && !html.contains(FOLDED_TITLE));
    // What was folded is a lower bound: the share can only be larger.
    let mut doc = folded_document((980, 98_500), (20, 1_500));
    doc["coverage"]["folded"]["saturated"] = json!(true);
    let html = folded_page(&doc).await;
    assert!(answer(&html).contains(FOLDED_TITLE) && answer(&html).contains(&format!("{FOLDED_REST}{INEXACT}")));
    // A report that does not say how much was kept.
    let mut doc = folded_document((980, 98_500), (20, 1_500));
    doc["coverage"].as_object_mut().unwrap().remove("keyed");
    let html = folded_page(&doc).await;
    assert!(answer(&html).contains(FOLDED_TITLE));
    assert!(answer(&html).contains(&format!("20 flow records and 1500 bytes {FOLDED_REST} Their share of the day’s traffic is unknown.")));
    // A report that does not say how many bytes were folded.
    let mut doc = folded_document((98, 100), (2, 0));
    doc["coverage"]["folded"].as_object_mut().unwrap().remove("bytes_sampling_unknown");
    let html = folded_page(&doc).await;
    assert!(answer(&html).contains(FOLDED_TITLE) && answer(&html).contains(&format!("2% of flows and an unknown share of bytes {FOLDED_REST}")));
}

/// With nothing folded the page is what it always was.
#[tokio::test]
async fn network_with_nothing_folded_no_share_is_shown() {
    for keyed in [(1_000, 100_000), (0, 0)] {
        let mut doc = folded_document(keyed, (0, 0));
        let html = folded_page(&doc).await;
        assert!(!html.contains("could not be assigned") && !html.contains(FOLDED_TITLE), "{keyed:?}");
        assert!(!html.contains("% of "), "{keyed:?}");
        assert!(html.contains("No limits reached in the supplied report."), "{keyed:?}");
        // A slot at its limit with no figure for it keeps the plain sentence.
        doc["coverage"]["slots_with_overflow"] = json!(2);
        let html = folded_page(&doc).await;
        assert!(fold_body(&html, "What this cannot see").contains(&format!("<p>{FOLDED_SOFT}</p>")), "{keyed:?}");
        assert!(!html.contains(FOLDED_TITLE) && !html.contains("% of "), "{keyed:?}");
    }
}

// ---- the mode marker ----

const MARKER: &str = "<details class=\"mode-marker\" id=\"mode\">";

/// The marker's fold, and the page without it.
fn marker(html: &str) -> Option<(String, String)> {
    let (before, rest) = html.split_once(MARKER)?;
    let (fold, after) = rest.split_once("</details>").unwrap();
    assert!(!after.contains(MARKER), "one marker");
    Some((fold.to_owned(), format!("{before}{after}")))
}

/// The report's own fragment in the page: what follows the day's two drawings, which stand above
/// it and are no part of it, to the end of the page's body.
/// Wave 32 pass 2: with the report set up, the page is the bar, the sensors' telemetry (live
/// console only), the report's fragment, and last the hour-by-hour cards, which end the page.
/// The fragment is exactly what lies between the telemetry and the cards.
fn report_part(html: &str) -> &str {
    const CARDS: &str = "<div class=\"grid c32\"><section class=\"card\" aria-labelledby=\"day-plot-h\">";
    const CARDS_END: &str = "nothing here says a connection was good or bad.</p></section></div>";
    const SENSORS: &str = "<section class=\"card sensor-topology\"";
    let main = html.split_once("<main id=\"main\">").unwrap().1.split_once("</main>").unwrap().0;
    let bar = main.find("<p class=\"live-bar\"").expect("the bar");
    let mut at = bar + main[bar..].find("</p>").unwrap() + "</p>".len();
    if main[at..].starts_with(SENSORS) {
        // Past the telemetry's whole section, nested sections and all.
        let mut depth = 0usize;
        let mut i = at;
        loop {
            let open = main[i..].find("<section").map(|n| i + n);
            let close = main[i..].find("</section>").map(|n| i + n).expect("the telemetry is closed");
            match open {
                Some(o) if o < close => { depth += 1; i = o + "<section".len(); }
                _ => { depth -= 1; i = close + "</section>".len(); if depth == 0 { break; } }
            }
        }
        at = i;
    }
    let cards = main.find(CARDS).expect("the hour-by-hour cards");
    assert!(at < cards, "the report sits above the hour-by-hour cards");
    assert_eq!(main.matches(CARDS).count(), 1);
    assert!(main.ends_with(CARDS_END), "the cards end the page");
    assert!(!main[at..cards].contains(SENSORS), "the telemetry leads the report");
    &main[at..cards]
}

#[tokio::test]
async fn network_on_the_live_console_has_the_marker_every_live_page_has_and_no_other_has_one() {
    let dir = folder();
    write(dir.path(), DAY, &document());
    let mut fragments = Vec::new();
    for mode in [CasePageMode::Disabled, CasePageMode::OfflineSnapshot, CasePageMode::LiveShadow] {
        let app = network_app(dir.path(), mode);
        for path in ["/network", "/network?day=2023-11-13", "/network?day=2023-11-01"] {
            let (status, headers, html) = get(&app, path).await;
            assert_eq!(status, 200, "{mode:?} {path}");
            headers_ok(&headers);
            assert_inert(&html);
            fragments.push((path, report_part(&html).to_owned()));
            if mode != CasePageMode::LiveShadow {
                assert!(!html.contains("mode-marker") && !html.contains(crate::live::READ_ONLY), "{mode:?} {path}");
                continue;
            }
            let (_, _, today) = get(&app, "/").await;
            assert_eq!(marker(&html).unwrap().0, marker(&today).unwrap().0, "{path}: the marker Today has");
            assert_eq!(html.matches(crate::live::READ_ONLY).count(), 1, "{path}");
            let header = html.split_once("<header class=\"site-header\">").unwrap().1.split_once("</header>").unwrap().0;
            assert!(header.contains(MARKER) && header.contains("Mode: Trial. What this means"), "{path}");
            // What is off is information on it, never good news.
            assert!(!marker(&html).unwrap().0.contains("tone-ok"), "{path}");
        }
    }
    // The report itself is the same whichever console shows it.
    for (path, fragment) in &fragments {
        assert!(!fragment.is_empty() && !fragment.contains("mode-marker"));
        assert!(fragments.iter().filter(|(p, _)| p == path).all(|(_, f)| f == fragment), "{path}");
    }
}

/// The helper process writes the report's fragment and nothing else, byte for byte what the page
/// then shows: no shell, and so no marker.
#[tokio::test]
async fn network_the_fragment_the_reader_process_writes_has_no_marker() {
    let dir = folder();
    write(dir.path(), DAY, &document());
    let (_keep, cancel) = tokio::sync::oneshot::channel();
    let fragment = crate::network_process::fragment(dir.path(), None, 1_700_000_200.0, cancel).await.unwrap();
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(60);
    let reading = crate::network::read(dir.path(), None, 1_700_000_200.0, deadline);
    assert_eq!(fragment, crate::views::network::render(&reading).into_string());
    assert!(fragment.starts_with("<section aria-label=\"Daily network summary\">"));
    for shell in ["mode-marker", "Mode:", "<header", "<main", "<html", crate::live::READ_ONLY] {
        assert!(!fragment.contains(shell), "{shell}");
    }
    let (_, _, html) = get(&network_app(dir.path(), CasePageMode::LiveShadow), "/network").await;
    assert_eq!(report_part(&html), fragment);
}

#[tokio::test]
async fn network_without_a_report_or_a_manager_still_has_a_marker() {
    // Not set up: the marker is there all the same.
    for path in ["/network", "/network?day=bad"] {
        let (_, _, html) = get(&live_app(), path).await;
        assert!(html.contains("The network report is not set up.") && html.contains("Mode: Trial."), "{path}");
    }
    for app in [unwired_app(), demo_app()] {
        assert!(!get(&app, "/network").await.2.contains("mode-marker"));
    }
    // A live console no manager is connected to.
    let app = router_with_views(api_with(Arc::new(crate::cases::Unconfigured)), token(), HOST.parse().unwrap(), CasePageMode::LiveShadow, Views::unwired()).unwrap();
    let (_, _, html) = get(&app, "/network").await;
    assert!(html.contains("Mode: Unknown.") && html.contains("No manager is connected to this console"));
}

/// A manager whose health record does not come while `held` is set (for twenty seconds at most).
struct Stalled {
    held: Arc<std::sync::atomic::AtomicBool>,
    asked: Arc<std::sync::atomic::AtomicUsize>,
}

impl crate::live::LiveSource for Stalled {
    fn health(&self) -> crate::live::LiveReading<serde_json::Value> {
        self.asked.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        for _ in 0..2_000 {
            if !self.held.load(std::sync::atomic::Ordering::SeqCst) {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        crate::live::LiveReading::Available(json!({"generated_at": 1_700_000_190.0, "mode": "shadow_live"}))
    }
    fn cases(&self, _: &crate::live::LiveCaseQuery) -> crate::live::LiveReading<crate::live::LiveCasePage> {
        crate::live::LiveReading::Busy
    }
    fn case(&self, _: &str) -> crate::live::LiveReading<Option<crate::live::LiveCase>> {
        crate::live::LiveReading::Busy
    }
    fn notifications(&self, _: &crate::live::LiveNotificationQuery) -> crate::live::LiveReading<crate::live::LiveNotifications> {
        crate::live::LiveReading::Busy
    }
    fn source(&self) -> crate::live::LiveReading<crate::live::LiveSourceReport> {
        crate::live::LiveReading::Busy
    }
}

/// The marker never costs the report: with the health record stalled, or no reader free, the
/// report is shown and the mode is said not to be known.
#[tokio::test]
async fn network_shows_its_report_when_the_mode_cannot_be_read_in_time() {
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    const NOT_READ: &str = "could not read the manager&#39;s health record in time";
    let not_read = |html: &str| html.contains(NOT_READ) || html.contains(&NOT_READ.replace("&#39;", "'"));
    let dir = folder();
    write(dir.path(), DAY, &document());
    let (held, asked) = (Arc::new(AtomicBool::new(true)), Arc::new(AtomicUsize::new(0)));
    let views = Views {
        live: Some(Arc::new(Stalled { held: held.clone(), asked: asked.clone() })),
        network_summary_dir: Some(dir.path().to_owned()),
        ..Views::unwired()
    };
    let app = router_with_views(api_with(Arc::new(crate::cases::Unconfigured)), token(), HOST.parse().unwrap(), CasePageMode::LiveShadow, views).unwrap();
    // Stalled, then (its place still taken by the stalled read, and a second one) no reader free.
    for reads in [1, 2, 2] {
        let (status, _, html) = get(&app, "/network").await;
        assert_eq!(status, 200);
        assert!(html.contains("Daily network summary") && html.contains("Mode: Unknown.") && not_read(&html), "{html}");
        assert_eq!(asked.load(Ordering::SeqCst), reads);
    }
    // With both places taken every page says so; none is refused for the Network page's sake.
    assert_eq!(get(&app, "/source").await.2, "console_readers_busy");
    held.store(false, Ordering::SeqCst);
    let mut html = String::new();
    for _ in 0..100 {
        html = get(&app, "/network").await.2;
        if html.contains("Mode: Trial.") {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    assert!(html.contains("Mode: Trial.") && html.contains("Daily network summary"));
}

/// Wave 31 pass 2: the timed Traffic view is exactly `live=1`, the newest day only. It reloads
/// every 15 seconds only when the newest report is yesterday's and read whole, or, with no report
/// set up, when the sensors' telemetry is of a current record. Every other try at `live` is
/// refused, set up or not, while `day=bad` without a report keeps its setup page.
#[tokio::test]
async fn network_timed_view_is_exact_and_reloads_only_a_current_reading() {
    const REFRESH: &str = "<meta http-equiv=\"refresh\" content=\"15\">";
    let dir = folder();
    write(dir.path(), DAY, &document());
    for mode in [CasePageMode::Disabled, CasePageMode::LiveShadow] {
        let app = network_app(dir.path(), mode);
        let (status, headers, manual) = get(&app, "/network").await;
        assert_eq!(status, 200);
        headers_ok(&headers);
        assert_inert(&manual);
        assert!(manual.contains("<a class=\"live-start\" href=\"/network?live=1\">Live 15s</a>") && !manual.contains("http-equiv"), "{mode:?}");
        let (status, headers, timed) = get(&app, "/network?live=1").await;
        assert_eq!(status, 200);
        headers_ok(&headers);
        assert_eq!(timed.matches(REFRESH).count(), 1, "{mode:?}");
        assert_inert(&timed.replacen(REFRESH, "", 1));
        let main = timed.split_once("<main id=\"main\">").unwrap().1;
        assert!(main.split_once("<a ").unwrap().1.starts_with("class=\"live-manual\" href=\"/network\""), "{mode:?}: Manual first");
        // The report's fragment is the same in both views, between the telemetry and the cards.
        assert_eq!(report_part(&timed), report_part(&manual), "{mode:?}");
        // Wave 32 pass 2: the daily flow map sits right under the telemetry, above the hour-by-hour
        // cards, in both views.
        for html in [&manual, &timed] {
            let at = |needle: &str| html.find(needle).unwrap_or_else(|| panic!("{mode:?}: {needle}"));
            let report = at("<section aria-label=\"Daily network summary\">");
            assert!(report < at("<figure class=\"flow-figure flow-daily\">") && at("<figure class=\"flow-figure flow-daily\">") < at("<h2 id=\"day-plot-h\">"), "{mode:?}");
            if mode == CasePageMode::LiveShadow { assert!(at("<h2 id=\"sensor-topology-h\">Sensor telemetry</h2>") < report, "{mode:?}"); }
        }
        // A day is never timed, and a day page never reloads.
        assert!(!get(&app, &format!("/network?day={DAY}")).await.2.contains("http-equiv"));
        for refused in ["live=1&live=1", "live=", "live=2", "live=01", "l%69ve=1", "LIVE=1", "live=1&x=1", "live", "day=2023-11-13&live=1", "live=1&day=2023-11-13"] {
            assert_eq!(get(&app, &format!("/network?{refused}")).await.0, 400, "{mode:?} {refused}");
        }
    }
    // The newest saved day is older than yesterday: shown, but not reloaded.
    let older = folder();
    write(older.path(), "2023-11-01", &document());
    let (status, _, html) = get(&network_app(older.path(), CasePageMode::Disabled), "/network?live=1").await;
    assert_eq!(status, 200);
    assert!(!html.contains("http-equiv") && html.contains("Not reloading"), "{html}");
    // Not set up: invalid tries are refused in every mode; day=bad keeps the setup page.
    for app in [unwired_app(), demo_app(), live_app()] {
        for refused in ["/network?live=2", "/network?live=1&day=bad", "/network?Live=1", "/network?live=1&live=1"] {
            assert_eq!(get(&app, refused).await.0, 400, "{refused}");
        }
        assert_eq!(get(&app, "/network?day=bad").await.0, 200);
    }
    // Not set up, offline: nothing current to show again.
    let (_, _, offline) = get(&unwired_app(), "/network?live=1").await;
    assert!(offline.contains("The network report is not set up.") && !offline.contains("http-equiv") && !offline.contains("Sensor telemetry"));
    // Not set up, live: the sensors' telemetry leads, before the setup words, and reloads.
    let (status, _, live) = get(&live_app(), "/network?live=1").await;
    assert_eq!(status, 200);
    assert_inert(&live.replacen(REFRESH, "", 1));
    assert_eq!(live.matches(REFRESH).count(), 1);
    let at = |needle: &str| live.find(needle).unwrap_or_else(|| panic!("{needle}"));
    assert!(at("<h2 id=\"sensor-topology-h\">Sensor telemetry</h2>") < at("The network report is not set up."));
    assert!(live.contains("Sensor telemetry \u{b7} ") && live.contains("to the manager") && !live.contains("/traffic?ip="), "{live}");
}

/// Wave 31 pass 2: the day's map draws the report's actual upload pairs on one row each, never
/// moves, and says the report's day, when it was made and its period before it.
#[tokio::test]
async fn network_daily_map_draws_actual_pairs_and_never_moves() {
    let dir = folder();
    write(dir.path(), DAY, &document());
    let (_, _, html) = get(&network_app(dir.path(), CasePageMode::Disabled), "/network").await;
    let answer = answer(&html);
    let at = |needle: &str| answer.find(needle).unwrap_or_else(|| panic!("{needle} in {answer}"));
    assert!(at("<div class=\"flow-daily is-latest\">") > at("Every flow slot for this day was checked."));
    assert!(at("Report day 2023-11-13 UTC") < at("<figure class=\"flow-figure flow-daily\">"));
    assert!(answer.contains("Daily flow map \u{b7} where data went") || answer.contains("Daily flow map \u{b7} busiest devices") || answer.contains("Daily flow map \u{b7} no upload pairs"), "{answer}");
    assert!(!answer.contains("sg-fresh") && !answer.contains("flow-fresh"), "a day never moves");
    let doc = document();
    for u in doc["upload_destinations_top"].as_array().into_iter().flatten().take(6) {
        let (inside, outside) = (u["inside"].as_str().unwrap(), u["outside"].as_str().unwrap());
        let row = answer.split("<ol class=\"flow-key\">").nth(1).unwrap().split("</ol>").next().unwrap();
        assert!(row.split("<li>").any(|li| li.contains(inside) && li.contains(outside)), "{inside} to {outside} on one row: {row}");
    }
}
