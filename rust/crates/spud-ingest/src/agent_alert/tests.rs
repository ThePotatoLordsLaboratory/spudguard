use super::*;
use crate::site::testing;

const ASSET: Asset<'static> = Asset { id: "001", name: "host1", manager: "manager1" };
/// 2026-11-01T02:03:04.250Z.
const OBSERVED_MS: i64 = 1_793_498_584_250;

fn parse(text: &str) -> Value {
    spud_proto::strict::parse(text.as_bytes(), &spud_proto::strict::Limits::EVENT).unwrap()
}

fn field(text: &str, truncated: bool) -> Value {
    Value::Object(Map::from([
        ("bytes".to_owned(), Value::from(text.len())),
        ("encoding".to_owned(), Value::from("utf8")),
        ("sha256".to_owned(), Value::from("0".repeat(64))),
        ("truncated".to_owned(), Value::Bool(truncated)),
        ("value".to_owned(), Value::from(text)),
    ]))
}

fn event(source: &str, route: &str, data: Map) -> Value {
    Value::Object(Map::from([
        ("schema".to_owned(), Value::from(EVENT_SCHEMA)),
        ("source".to_owned(), Value::from(source)),
        ("data".to_owned(), Value::Object(data)),
        ("event_id".to_owned(), Value::from("evt-1")),
        ("observed_ms".to_owned(), Value::from(OBSERVED_MS)),
        ("route".to_owned(), Value::from(route)),
    ]))
}

/// A verified native journal record as the agent writes it.
fn journal_data(host: &str, program: &str, pid: &str, message: Value) -> Map {
    let mut data = parse(&format!(
        r#"{{"stream":"j1","cursor":"c1","boot_id":"b1","realtime_us":1793498584000000,"native_reader_origin":true,
        "trusted_journal_fields":{{"_PID":"{pid}","_UID":"0","_HOSTNAME":"{host}"}},
        "claimed_fields":{{"SYSLOG_IDENTIFIER":"{program}"}},
        "selector":{{"identity":"verified","reason":"profile_match","profile":"sshd"}},
        "endpoint_authenticated":false,"content_collected":false}}"#
    ))
    .as_object()
    .unwrap()
    .clone();
    if let Some(Value::Object(c)) = data.get_mut("claimed_fields") {
        c.insert("MESSAGE".into(), message);
    }
    data
}

fn journal(program: &str, message: &str) -> Value {
    event("journal", "alert", journal_data("host1", program, "4242", field(message, false)))
}

fn candidate(p: Projection) -> Map {
    match p {
        Projection::Candidate(m) => m,
        Projection::EvidenceOnly(code) => panic!("evidence only: {code}"),
    }
}

fn evidence(p: Projection) -> &'static str {
    match p {
        Projection::EvidenceOnly(code) => code,
        Projection::Candidate(m) => panic!("candidate: {}", spud_proto::canonical::to_string(&Value::Object(m))),
    }
}

fn canonical(m: &Map) -> String {
    spud_proto::canonical::to_string(&Value::Object(m.clone()))
}

#[test]
fn a_non_object_is_refused() {
    assert_eq!(project(&ASSET, &Value::from("text")).unwrap_err().code(), "invalid_agent_event");
}

#[test]
fn malformed_events_are_refused() {
    let good = journal("sshd", "x");
    for (key, value) in [
        ("schema", Value::from("other")),
        ("observed_ms", Value::from_f64(1.5).unwrap()),
        ("observed_ms", Value::from(-1)),
        ("event_id", Value::from("")),
        // Wave 6 I2: the id becomes the record's `id`; space, control, direction and other
        // non-ASCII characters are refused like an overlong id.
        ("event_id", Value::from("evt-1 x")),
        ("event_id", Value::from("evt-1\nrule=5715")),
        ("event_id", Value::from("evt-\u{1b}[31m1")),
        ("event_id", Value::from("evt-\u{202e}1")),
        ("event_id", Value::from("evt-\u{9b}1")),
        ("event_id", Value::from("x".repeat(129))),
        ("route", Value::from("page")),
        ("data", Value::from("x")),
    ] {
        let mut bad = good.as_object().unwrap().clone();
        bad.insert(key.into(), value);
        assert_eq!(project(&ASSET, &Value::Object(bad)).unwrap_err().code(), "invalid_agent_event", "{key}");
    }
}

#[test]
fn an_accepted_login_becomes_a_journald_record() {
    let r = candidate(
        project(&ASSET, &journal("sshd", "Accepted publickey for user1 from 192.0.2.10 port 50022 ssh2: ED25519 SHA256:abc"))
            .unwrap(),
    );
    assert_eq!(
        canonical(&r),
        concat!(
            r#"{"agent":{"id":"001","name":"host1"},"data":{"dstuser":"user1","srcip":"192.0.2.10","srcport":"50022"},"#,
            r#""decoder":{"name":"sshd","parent":"sshd"},"#,
            r#""full_log":"Nov 01 02:03:04 host1 sshd[4242]: Accepted publickey for user1 from 192.0.2.10 port 50022 ssh2: ED25519 SHA256:abc","#,
            r#""id":"evt-1","location":"journald","manager":{"name":"manager1"},"#,
            r#""predecoder":{"hostname":"host1","program_name":"sshd","timestamp":"Nov 01 02:03:04"},"#,
            r#""timestamp":"2026-11-01T02:03:04.250+0000"}"#
        )
    );
    let ts = crate::intake::timestamp(r.get("timestamp")).unwrap();
    assert_eq!(ts.as_f64(), 1_793_498_584.25);
}

#[test]
fn the_record_is_accepted_by_intake_once_a_rule_is_added() {
    let mut r = candidate(project(&ASSET, &journal("sudo", "user1 : PWD=/ ; USER=root ; COMMAND=/usr/bin/id")).unwrap());
    assert_eq!(canonical(r.get("data").and_then(Value::as_object).unwrap()), r#"{"command":"/usr/bin/id","dstuser":"root","pwd":"/","srcuser":"user1"}"#);
    r.insert("rule".into(), parse(r#"{"id":"5402","level":3,"description":"d","groups":["syslog","sudo"]}"#));
    let n = crate::intake::normalize(&Value::Object(r), "wazuh-alert", "collector1").unwrap();
    assert_eq!(n.get("signature_id"), Some(&Value::from("5402")));
}

/// The projected admin login, session open and close are the routine an exact binding
/// already approves for recorded alerts; a different source address is not.
#[test]
fn routine_classification_reads_projected_records() {
    let site = testing::site();
    let asset = Asset { id: "021", name: "nas-a.example.test", manager: testing::MANAGER };
    let at = Value::from(1_793_498_584);
    let decide = |program: &str, message: &str, rule: &str, sessions: &mut crate::routine::Sessions| {
        let data = journal_data("nas-a.example.test", program, "77", field(message, false));
        let mut r = candidate(project(&asset, &event("journal", "alert", data)).unwrap());
        r.insert("rule".into(), parse(&format!(r#"{{"id":"{rule}","level":3}}"#)));
        crate::routine::classify_admin(&site, &r, testing::COLLECTOR, &at, Some(sessions)).unwrap()
    };
    let accepted = format!("Accepted publickey for {} from {} port 50000 ssh2: ED25519 {}", testing::ADMIN, testing::ADMIN_IP, testing::FINGERPRINT);
    let mut sessions = crate::routine::Sessions::new();
    assert!(decide("sshd", &accepted, "5715", &mut sessions));
    let opened = format!("pam_unix(sshd:session): session opened for user {0}(uid=1000) by {0}(uid=0)", testing::ADMIN);
    assert!(decide("sshd", &opened, "5501", &mut sessions));
    let closed = format!("pam_unix(sshd:session): session closed for user {}", testing::ADMIN);
    assert!(decide("sshd", &closed, "5502", &mut sessions));
    let other = accepted.replace(testing::ADMIN_IP, "192.0.2.99");
    assert!(!decide("sshd", &other, "5715", &mut crate::routine::Sessions::new()));
}

#[test]
fn journal_records_without_usable_text_are_evidence_only() {
    let base = || journal_data("host1", "sshd", "1", field("Accepted x", false));
    let with = |f: &dyn Fn(&mut Map)| {
        let mut d = base();
        f(&mut d);
        evidence(project(&ASSET, &event("journal", "alert", d)).unwrap())
    };
    assert_eq!(with(&|d| drop(d.get_mut("claimed_fields").and_then(Value::as_object_mut).map(|c| c.remove("MESSAGE")))), "journal_no_text");
    assert_eq!(with(&|d| drop(d.get_mut("trusted_journal_fields").and_then(Value::as_object_mut).map(|c| c.remove("_HOSTNAME")))), "journal_no_hostname");
    assert_eq!(with(&|d| drop(d.insert("selector".into(), parse(r#"{"identity":"unverified_claim"}"#)))), "journal_unverified");
    assert_eq!(with(&|d| drop(d.insert("native_reader_origin".into(), Value::Bool(false)))), "journal_imported");
    let mut b64 = field("AAAA", false);
    if let Value::Object(m) = &mut b64 {
        m.insert("encoding".into(), Value::from("base64"));
    }
    assert_eq!(evidence(project(&ASSET, &event("journal", "alert", journal_data("host1", "sshd", "1", b64))).unwrap()), "text_base64");
    assert_eq!(evidence(project(&ASSET, &journal("CRON", "(root) CMD (true)")).unwrap()), "journal_not_decoded");
    assert_eq!(evidence(project(&ASSET, &event("journal", "retain_only", base())).unwrap()), "retain_only_route");
}

#[test]
fn cut_text_keeps_the_record_and_drops_fields_that_reach_the_cut() {
    let cut = "Received disconnect from 192.0.2.10 port 22";
    let data = journal_data("host1", "sshd", "1", field(cut, true));
    let r = candidate(project(&ASSET, &event("journal", "alert", data)).unwrap());
    assert_eq!(canonical(r.get("data").and_then(Value::as_object).unwrap()), r#"{"srcip":"192.0.2.10"}"#);
    // Wave 19E: where the user name comes first, what is left of a cut line may be the name's own
    // imitation of the peer part (`user1 from 192.0.2.10 port 22` is a name a client may send), so
    // neither is given. The first used to give both.
    for cut in ["Invalid user user1 from 192.0.2.10 port 22", "Invalid user aaaaaaaa"] {
        let data = journal_data("host1", "sshd", "1", field(cut, true));
        let r = candidate(project(&ASSET, &event("journal", "alert", data)).unwrap());
        assert!(!r.contains_key("data"));
        assert_eq!(r.get("decoder").and_then(|d| d.get("name")), Some(&Value::from("sshd")));
    }
}

#[test]
fn control_sources_are_evidence_only() {
    for source in ["health", "canary", "gap", "quarantine", "policy", "inventory"] {
        assert_eq!(evidence(project(&ASSET, &event(source, "alert", Map::new())).unwrap()), source);
    }
    assert_eq!(evidence(project(&ASSET, &event("other", "alert", Map::new())).unwrap()), "unknown_source");
}

fn tail(line: &str, truncated: bool) -> Value {
    let mut data = Map::new();
    data.insert("path".into(), Value::from("/var/log/app/a.log"));
    data.insert("line".into(), field(line, truncated));
    event("tail", "alert", data)
}

#[test]
fn tailed_lines() {
    let r = candidate(project(&ASSET, &tail(r#"{"defense_canary":"c1","n":2,"o":{"k":"v"}}"#, false)).unwrap());
    assert_eq!(r.get("decoder"), Some(&parse(r#"{"name":"json"}"#)));
    assert_eq!(r.get("data"), Some(&parse(r#"{"defense_canary":"c1","n":2,"o":{"k":"v"}}"#)));
    assert_eq!(r.get("location"), Some(&Value::from("/var/log/app/a.log")));
    assert!(!r.contains_key("predecoder"));

    let line = r#"192.0.2.10 - - [01/Nov/2026:02:03:04 +0000] "GET /index.html HTTP/1.1" 200 10 "-" "agent1""#;
    let r = candidate(project(&ASSET, &tail(line, false)).unwrap());
    assert_eq!(r.get("decoder"), Some(&parse(r#"{"name":"web-accesslog"}"#)));
    assert_eq!(r.get("data"), Some(&parse(r#"{"id":"200","protocol":"GET","srcip":"192.0.2.10","url":"/index.html"}"#)));
    assert_eq!(r.get("full_log"), Some(&Value::from(line)));

    let line = "Nov  1 02:03:04 host1 kernel: [5.1] [UFW BLOCK] IN=eth0 OUT= SRC=192.0.2.10 DST=192.0.2.20 PROTO=TCP SPT=1 DPT=22";
    let r = candidate(project(&ASSET, &tail(line, false)).unwrap());
    assert_eq!(r.get("predecoder"), Some(&parse(r#"{"hostname":"host1","program_name":"kernel","timestamp":"Nov  1 02:03:04"}"#)));
    assert_eq!(r.get("decoder"), Some(&parse(r#"{"name":"kernel","parent":"kernel"}"#)));

    for (line, truncated, code) in [
        (r#"{"a":"#, true, "tail_json_invalid"),
        ("{not json}", false, "tail_json_invalid"),
        ("Nov  1 02:03:04 host1 nginx: started", false, "syslog_not_decoded"),
        ("plain words", false, "tail_unrecognised"),
        ("", false, "empty_text"),
    ] {
        assert_eq!(evidence(project(&ASSET, &tail(line, truncated)).unwrap()), code, "{line}");
    }
    let mut no_path = tail("x", false);
    if let Some(Value::Object(d)) = no_path.as_object_mut().and_then(|e| e.get_mut("data")) {
        d.remove("path");
    }
    assert_eq!(evidence(project(&ASSET, &no_path).unwrap()), "tail_no_path");
}

#[test]
fn an_audit_event_has_the_members_the_audit_routine_reads() {
    let data = parse(
        r#"{"serial":"9","completion":"eoe","record_types":["EOE","SYSCALL"],
        "process":{"arch":"c000003e","syscall":59,"success":true,"exit":0,"uid":0,"key":"k1","comm":"sh"},
        "executable":{"path":"/usr/bin/dash"},"args_complete":false}"#,
    );
    let r = candidate(project(&ASSET, &event("audit", "alert", data.as_object().unwrap().clone())).unwrap());
    let keys: Vec<&str> = r.keys().map(String::as_str).collect();
    // `classify_audit` requires exactly these members once the manager adds `rule`.
    assert_eq!(keys, ["agent", "data", "decoder", "id", "location", "manager", "timestamp"]);
    assert_eq!(r.get("decoder"), Some(&parse(r#"{"name":"auditd","parent":"auditd"}"#)));
    assert_eq!(r.get("location"), Some(&Value::from(AUDIT_LOCATION)));
}

fn projected(source: &str, data: &str) -> Map {
    let data = parse(data).as_object().unwrap().clone();
    candidate(project(&ASSET, &event(source, "alert", data)).unwrap())
}

fn normalized(mut record: Map) -> Map {
    record.insert("rule".into(), parse(r#"{"id":"90001","level":5,"description":"socket"}"#));
    crate::intake::normalize(&Value::Object(record), "wazuh-alert", "collector1").unwrap()
}

#[test]
fn outbound_watch_keeps_socket_and_process_and_indexes_the_tuple() {
    let record = projected("net", r#"{
        "kind":"net_watch_port","proto":"tcp6","direction":"outbound","uid":1000,
        "local_ip":"2001:0db8::1","remote_ip":"2001:db8::2","local_port":51000,"remote_port":443,
        "inode":18446744073709551615,"tx_queue":4294967296,"rx_queue":0,"state":"ESTABLISHED",
        "pid":4294967295,"comm":"client","exe":"/bin/client","first_seen":"open","ignored":true
    }"#);
    assert_eq!(record.get("data"), Some(&parse(r#"{
        "srcip":"2001:db8::1","srcport":"51000","dstip":"2001:db8::2","dstport":"443","transport":"tcp",
        "net":{"kind":"net_watch_port","proto":"tcp6","direction":"outbound","uid":1000,
        "local_ip":"2001:db8::1","remote_ip":"2001:db8::2","local_port":51000,"remote_port":443,
        "srcport":51000,"dstport":443,"inode":18446744073709551615,"tx_queue":4294967296,"rx_queue":0,
        "state":"ESTABLISHED","pid":4294967295,"comm":"client","exe":"/bin/client","first_seen":"open"}
    }"#)));
    let item = normalized(record);
    for (key, value) in [("src_ip", "2001:db8::1"), ("dst_ip", "2001:db8::2"), ("transport", "tcp")] {
        assert_eq!(item.get(key), Some(&Value::from(value)));
    }
    assert_eq!(item.get("src_port"), Some(&Value::from(51000)));
    assert_eq!(item.get("dst_port"), Some(&Value::from(443)));
}

#[test]
fn older_watches_have_no_synthetic_enrichment_and_default_to_remote_source() {
    for direction in ["", r#","direction":"inbound""#] {
        let record = projected("net", &format!(r#"{{
            "kind":"net_watch_port","proto":"udp","local_ip":"192.0.2.1","local_port":53,
            "remote_ip":"198.51.100.8","remote_port":65535{direction}
        }}"#));
        let expected = parse(&format!(r#"{{
            "srcip":"198.51.100.8","srcport":"65535","dstip":"192.0.2.1","dstport":"53","transport":"udp",
            "net":{{"kind":"net_watch_port","proto":"udp","local_ip":"192.0.2.1","local_port":53,
            "remote_ip":"198.51.100.8","remote_port":65535,"srcport":65535,"dstport":53{direction}}}
        }}"#));
        assert_eq!(record.get("data"), Some(&expected));
    }
    let burst = projected("net", r#"{"kind":"net_scan_burst","distinct_hosts":9}"#);
    assert_eq!(burst.get("data"), Some(&parse(r#"{"net":{"kind":"net_scan_burst","distinct_hosts":9}}"#)));
    let listener = projected("net", r#"{"kind":"net_listener_new","local_port":22,"state":"LISTEN"}"#);
    assert_eq!(listener.get("data"), Some(&parse(
        r#"{"dstport":"22","net":{"kind":"net_listener_new","local_port":22,"dstport":22,"state":"LISTEN"}}"#
    )));
    let arp = projected(
        "net",
        r#"{"kind":"arp_mac_flip","ip":"192.0.2.1","iface":"eth0.100","prev_mac":"00:00:5e:00:53:01","new_mac":"00:00:5e:00:53:02","is_gateway":true}"#,
    );
    assert_eq!(
        arp.get("data"),
        Some(&parse(
            r#"{"srcip":"192.0.2.1","net":{"kind":"arp_mac_flip","ip":"192.0.2.1","iface":"eth0.100","prev_mac":"00:00:5e:00:53:01","new_mac":"00:00:5e:00:53:02","is_gateway":true}}"#
        ))
    );
    for bad in [
        r#"{"kind":"arp_mac_flip","ip":"not-an-ip","iface":"eth0","prev_mac":"00:00:5e:00:53:01","new_mac":"00:00:5e:00:53:02","is_gateway":false}"#,
        r#"{"kind":"arp_mac_flip","ip":"192.0.2.1","iface":"eth0","prev_mac":"00:00:5e:00:53:01","new_mac":"00:00:5e:00:53:01","is_gateway":false}"#,
        r#"{"kind":"arp_mac_flip","ip":"192.0.2.1","iface":"eth0","prev_mac":"UPPER","new_mac":"00:00:5e:00:53:02","is_gateway":false}"#,
        r#"{"kind":"arp_mac_flip","ip":"192.0.2.1","iface":"bad/iface","prev_mac":"00:00:5e:00:53:01","new_mac":"00:00:5e:00:53:02","is_gateway":false}"#,
    ] {
        let e = event("net", "alert", parse(bad).as_object().unwrap().clone());
        assert_eq!(evidence(project(&ASSET, &e).unwrap()), "net_shape", "{bad}");
    }
}

#[test]
fn socket_text_is_bounded_and_untrusted_numbers_and_labels_are_refused() {
    let record = projected("net", &format!(r#"{{
        "kind":"net_watch_port","state":"TIME_WAIT","first_seen":"closing","comm":"\n{}","exe":"/\u202e{}"
    }}"#, "é".repeat(65), "a".repeat(260)));
    let net = record.get("data").unwrap().get("net").unwrap();
    assert_eq!(net.get("comm"), Some(&Value::from(format!("�{}", "é".repeat(63)))));
    assert_eq!(net.get("exe"), Some(&Value::from(format!("/�{}", "a".repeat(254)))));
    assert_eq!(net.get("first_seen").and_then(Value::as_str), Some("closing"));
    for bad in [
        r#""pid":4294967296"#, r#""tx_queue":-1"#, r#""rx_queue":1.0"#, r#""inode":18446744073709551616"#,
        r#""local_port":65536"#, r#""remote_port":"80""#, r#""first_seen":"closed""#, r#""state":"S\nT""#,
        r#""comm":{}"#, r#""exe":false"#,
    ] {
        let data = parse(&format!(r#"{{"kind":"net_watch_port",{bad}}}"#));
        let e = event("net", "alert", data.as_object().unwrap().clone());
        assert_eq!(evidence(project(&ASSET, &e).unwrap()), "net_shape", "{bad}");
    }
    let routine = parse(r#"{"kind":"net_conn_new","state":"TIME_WAIT","first_seen":"closing"}"#);
    for (route, reason) in [("retain_only", "retain_only_route"), ("alert", "net_shape")] {
        let e = event("net", route, routine.as_object().unwrap().clone());
        assert_eq!(evidence(project(&ASSET, &e).unwrap()), reason);
    }
}

fn audit_socket(extra: &str) -> Map {
    projected("audit", &format!(r#"{{"kind":"audit_exec","serial":"7","record_types":["SYSCALL","SOCKADDR"],
        "process":{{"syscall":42,"pid":12}}{extra}}}"#))
}

#[test]
fn audit_internet_sockets_reach_normalized_destination_fields() {
    for (family, ip) in [("ipv4", "203.0.113.4"), ("ipv6", "2001:db8::5")] {
        let sa = format!(r#"{{"addr_family":"{family}","remote_ip":"{ip}","remote_port":8443}}"#);
        let record = audit_socket(&format!(r#","sockaddr":{sa},"user_record":{{"addr":"192.0.2.8"}}"#));
        let data = record.get("data").unwrap();
        assert_eq!(data.get("sockaddr"), Some(&parse(&sa)));
        assert_eq!(data.get("srcip").and_then(Value::as_str), Some("192.0.2.8"));
        assert_eq!(data.get("dstip").and_then(Value::as_str), Some(ip));
        assert_eq!(data.get("dstport").and_then(Value::as_str), Some("8443"));
        let item = normalized(record);
        assert_eq!(item.get("dst_ip").and_then(Value::as_str), Some(ip));
        assert_eq!(item.get("dst_port"), Some(&Value::from(8443)));
        assert_eq!(item.get("src_port"), Some(&Value::Null));
    }
}

#[test]
fn audit_unix_other_and_absent_sockaddr_do_not_create_an_ip_tuple() {
    let old = audit_socket("");
    assert_eq!(canonical(&old), concat!(
        r#"{"agent":{"id":"001","name":"host1"},"data":{"audit":{"id":"7","pid":"12","syscall":"42","type":"SYSCALL"}},"#,
        r#""decoder":{"name":"auditd","parent":"auditd"},"id":"evt-1","location":"/var/log/audit/audit.log","#,
        r#""manager":{"name":"manager1"},"timestamp":"2026-11-01T02:03:04.250+0000"}"#
    ));
    for sa in [r#"{"addr_family":"unix","unix_path":"/run/example.sock"}"#, r#"{"addr_family":"other","family":17}"#] {
        let record = audit_socket(&format!(r#","sockaddr":{sa}"#));
        let data = record.get("data").unwrap();
        assert_eq!(data.get("sockaddr"), Some(&parse(sa)));
        assert_eq!(data.get("audit"), old.get("data").unwrap().get("audit"));
        assert!(data.get("dstip").is_none() && data.get("dstport").is_none());
    }
}

#[test]
fn audit_sockaddr_only_fills_valid_missing_destination_fields() {
    let sa = r#","sockaddr":{"addr_family":"ipv4","remote_ip":"192.0.2.5","remote_port":80}"#;
    let record = audit_socket(&format!(r#"{sa},"dstip":"198.51.100.4","dstport":443"#));
    let data = record.get("data").unwrap();
    assert_eq!(data.get("dstip").and_then(Value::as_str), Some("198.51.100.4"));
    assert_eq!(data.get("dstport").and_then(Value::as_str), Some("443"));
    assert_eq!(data.get("sockaddr").unwrap().get("remote_port"), Some(&Value::from(80)));
    let other = audit_socket(&format!(r#"{sa},"dstip":"198.51.100.4""#));
    assert!(other.get("data").unwrap().get("dstport").is_none());
    for ip in ["bad", "2001:db8::4"] {
        let record = audit_socket(&sa.replace("192.0.2.5", ip));
        let data = record.get("data").unwrap();
        assert!(data.get("dstip").is_none() && data.get("dstport").is_none());
        assert!(data.get("audit").is_some());
    }
    for port in ["0", "65536", "-1", "1.5"] {
        let record = audit_socket(&sa.replace(":80", &format!(":{port}")));
        let data = record.get("data").unwrap();
        assert_eq!(data.get("dstip").and_then(Value::as_str), Some("192.0.2.5"));
        assert!(data.get("dstport").is_none());
        assert_eq!(data.get("sockaddr").unwrap().get("remote_port").is_some(), port == "0");
    }
}

#[test]
fn file_changes() {
    let data = |baseline: bool| {
        parse(&format!(
            r#"{{"kind":"fim_extended","change":"created","old":null,"new":{{"mode":33188,"uid":0,"gid":0,"inode":1,"size":0,"mtime_ns":0,"sha256":null}},
            "initial_baseline":{baseline},"root_path":"/etc/app",
            "path":{{"bytes":5,"encoding":"utf8","sha256":"00","truncated":false,"value":"a.cfg"}}}}"#
        ))
        .as_object()
        .unwrap()
        .clone()
    };
    let r = candidate(project(&ASSET, &event("fim", "alert", data(false))).unwrap());
    assert_eq!(r.get("location"), Some(&Value::from("syscheck")));
    assert_eq!(r.get("decoder"), Some(&parse(r#"{"name":"syscheck_new_entry"}"#)));
    let s = r.get("syscheck").unwrap();
    assert_eq!((s.get("event"), s.get("path")), (Some(&Value::from("added")), Some(&Value::from("/etc/app/a.cfg"))));
    assert_eq!(evidence(project(&ASSET, &event("fim", "alert", data(true))).unwrap()), "fim_baseline");
}

#[test]
fn every_code_and_decoder_is_listed() {
    let mut codes = EVIDENCE_CODES.to_vec();
    codes.sort_unstable();
    codes.dedup();
    assert_eq!(codes.len(), EVIDENCE_CODES.len());
    assert_eq!(crate::routine::fixed_rule("100743").and_then(|r| r.get("id")), Some(&Value::from("100743")));
    assert!(crate::routine::fixed_rule("5715").is_none());
}

proptest::proptest! {
    #[test]
    fn arbitrary_text_never_panics(text in "\\PC{0,300}", program in "(sshd|sudo|su|CRON|unix_chkpwd|kernel)", cut in proptest::bool::ANY) {
        let p = project(&ASSET, &event("journal", "alert", journal_data("host1", &program, "1", field(&text, cut)))).unwrap();
        if let Projection::EvidenceOnly(code) = p {
            proptest::prop_assert!(EVIDENCE_CODES.contains(&code));
        }
        let p = project(&ASSET, &tail(&text, cut)).unwrap();
        if let Projection::EvidenceOnly(code) = p {
            proptest::prop_assert!(EVIDENCE_CODES.contains(&code));
        }
    }

    #[test]
    fn structured_text_never_panics(parts in proptest::collection::vec("(Accepted |Invalid user | from | port |192.0.2.10|2001:db8::1| by |\\(uid=|\\)|pam_unix\\(a:b\\): |session opened for user | : | ; |USER=|COMMAND=|\\[UFW BLOCK\\] |SRC=|\\[|\\]|\"| |[0-9]{1,6}|[a-z]{1,4})", 0..24)) {
        let text: String = parts.concat();
        for program in ["sshd", "sudo", "su"] {
            let _ = project(&ASSET, &event("journal", "alert", journal_data("host1", program, "1", field(&text, false)))).unwrap();
        }
        let _ = project(&ASSET, &tail(&format!("Nov  1 02:03:04 host1 kernel: {text}"), false)).unwrap();
        let _ = project(&ASSET, &tail(&format!("192.0.2.10 - - [01/Nov/2026:02:03:04 +0000] \"{text}"), true)).unwrap();
    }
}

/// A secret-path read as the sensor sends it (`docs/SECRET-WATCH.md`).
fn secret_touch(kind: &str, reason: &str, decoy: bool) -> Value {
    let watch = if reason == "unresolved_path" {
        "null".to_owned()
    } else {
        format!(r#"{{"label":"admin_key","path":"/home/example/.ssh/id_ed25519","folder":false,"decoy":{decoy}}}"#)
    };
    let data = parse(&format!(
        r#"{{"kind":"{kind}","reason":"{reason}","source_id":"audit","boot_id":"b1","serial":"12","audit_time":"1700000000.123",
        "audit_key":"spud_secret","watch":{watch},"matched_by":"name",
        "process":{{"exe":"/usr/bin/cat","comm":"cat","uid":1000,"euid":0,"auid":1000,"pid":501,"ppid":500,"ses":3,"tty":"pts0"}},
        "uid_change":true,"suppressed_before":0,"arch":"c000003e","syscall":257,"success":true,"exit":3}}"#
    ));
    event("audit", "alert", data.as_object().unwrap().clone())
}

#[test]
fn secret_path_reads_become_typed_records_and_inconsistent_ones_stay_evidence() {
    let record = candidate(project(&ASSET, &secret_touch("secret_path_touch", "decoy", true)).unwrap());
    assert_eq!(record.get("decoder").and_then(|d| d.get("name")).and_then(Value::as_str), Some("spud-secret-watch"));
    let watch = record.get("data").and_then(|d| d.get("secret_watch")).unwrap();
    for (k, v) in [("kind", "secret_path_touch"), ("reason", "decoy"), ("decoy", "true"), ("watch_label", "admin_key"), ("euid", "0")] {
        assert_eq!(watch.get(k).and_then(Value::as_str), Some(v), "{k}");
    }
    assert!(!record.contains_key("full_log"));
    let unresolved = candidate(project(&ASSET, &secret_touch("secret_path_touch", "unresolved_path", false)).unwrap());
    assert!(unresolved.get("data").and_then(|d| d.get("secret_watch")).and_then(|w| w.get("watch_label")).is_none());
    candidate(project(&ASSET, &secret_touch("uid_change", "declared_reader", false)).unwrap());
    // A decoy the record does not mark as one, or a uid change of an undeclared reader.
    assert_eq!(evidence(project(&ASSET, &secret_touch("secret_path_touch", "decoy", false)).unwrap()), "secret_watch_shape");
    assert_eq!(evidence(project(&ASSET, &secret_touch("uid_change", "undeclared_reader", false)).unwrap()), "secret_watch_shape");
    // Retain-only records and the cumulative summary stay evidence, as every retain-only record.
    let Value::Object(mut retained) = secret_touch("secret_path_touch", "decoy", true) else { panic!() };
    retained.insert("route".into(), Value::from("retain_only"));
    assert_eq!(evidence(project(&ASSET, &Value::Object(retained)).unwrap()), "retain_only_route");
    let summary = event("audit", "alert", parse(r#"{"kind":"secret_path_reads","cumulative":true,"watches":[]}"#).as_object().unwrap().clone());
    assert_eq!(evidence(project(&ASSET, &summary).unwrap()), "secret_path_reads");
}

/// Wave 15J: a process chooses its own name and program path, and the sensor sends them as they
/// are. Neither a control character nor an empty name may hide a decoy read.
#[test]
fn a_chosen_process_name_does_not_hide_a_decoy_read() {
    let with = |key: &str, sent: Value| {
        let mut e = secret_touch("secret_path_touch", "decoy", true);
        let data = e.as_object_mut().unwrap().get_mut("data").unwrap().as_object_mut().unwrap();
        data.get_mut("process").unwrap().as_object_mut().unwrap().insert(key.into(), sent);
        project(&ASSET, &e).unwrap()
    };
    for (key, member, sent, shown) in [
        ("comm", "command", "a\u{1}b", Some("a\u{fffd}b")),
        ("comm", "command", "", None),
        ("exe", "exe", "/tmp/a\nb", Some("/tmp/a\u{fffd}b")),
        ("exe", "exe", "", None),
    ] {
        let r = candidate(with(key, Value::from(sent)));
        let w = r.get("data").and_then(|d| d.get("secret_watch")).unwrap();
        assert_eq!(w.get("decoy").and_then(Value::as_str), Some("true"));
        assert_eq!(w.get(member).and_then(Value::as_str), shown, "{key} {sent:?}");
    }
    assert_eq!(evidence(with("comm", Value::from(7))), "secret_watch_shape");
    // Pass 2: the bound holds for the text as shown, and no length hides the read.
    for (key, member, max) in [("comm", "command", 128), ("exe", "exe", 1_024)] {
        for sent in ["\u{1}".repeat(max), "a".repeat(max * 3), format!("a{}", "\u{202e}".repeat(max)), "\u{1f954}".repeat(max)] {
            let r = candidate(with(key, Value::from(sent.as_str())));
            let w = r.get("data").and_then(|d| d.get("secret_watch")).unwrap();
            assert_eq!((w.get("reason"), w.get("decoy")), (Some(&Value::from("decoy")), Some(&Value::from("true"))));
            let shown = w.get(member).and_then(Value::as_str).unwrap();
            assert!((max - 3..=max).contains(&shown.len()), "{key} {}", shown.len());
            assert!(!shown.contains(['\u{1}', '\u{202e}']));
        }
    }
    let r = candidate(with("comm", Value::from("s\u{200b}s\u{202e}h\u{feff}d\u{2028}\u{ad}\u{e0041}é")));
    let shown = r.get("data").and_then(|d| d.get("secret_watch")).and_then(|w| w.get("command")).and_then(Value::as_str);
    assert_eq!(shown, Some("s\u{fffd}s\u{fffd}h\u{fffd}d\u{fffd}\u{fffd}\u{fffd}é"));
}

/// `raw` as the sensor carries bytes that are not UTF-8.
fn raw_field(raw: &[u8], truncated: bool) -> Value {
    let mut f = field(&base64::engine::general_purpose::STANDARD.encode(raw), truncated);
    f.as_object_mut().unwrap().insert("encoding".into(), Value::from("base64"));
    f
}

/// Wave 15J: one byte that is not UTF-8 in a command does not hide the line, in the journal or
/// in a tailed file, also when that byte is past the cut.
#[test]
fn a_byte_that_is_not_utf8_does_not_hide_the_line() {
    let line = b"user1 : user NOT in sudoers ; PWD=/ ; USER=root ; COMMAND=/bin/sh \xff";
    let r = candidate(project(&ASSET, &event("journal", "alert", journal_data("host1", "sudo", "1", raw_field(line, false)))).unwrap());
    assert_eq!(
        canonical(r.get("data").and_then(Value::as_object).unwrap()),
        r#"{"command":"/bin/sh \ufffd","dstuser":"root","pwd":"/","srcuser":"user1"}"#
    );
    assert!(r.get("full_log").and_then(Value::as_str).unwrap().contains("NOT in sudoers ; PWD=/ ; USER=root ; COMMAND=/bin/sh \u{fffd}"));
    let cut = raw_field(b"user1 : user NOT in sudoers ; PWD=/ ; USER=root ; COMMAND=/bin/sh a", true);
    candidate(project(&ASSET, &event("journal", "alert", journal_data("host1", "sudo", "1", cut))).unwrap());
    let tailed = [b"Nov  1 02:03:04 host1 sudo: ".as_slice(), line].concat();
    let mut e = tail("", false);
    e.as_object_mut().unwrap().get_mut("data").unwrap().as_object_mut().unwrap().insert("line".into(), raw_field(&tailed, false));
    let r = candidate(project(&ASSET, &e).unwrap());
    assert_eq!(r.get("data").and_then(|d| d.get("dstuser")).and_then(Value::as_str), Some("root"));
    // Not base64 at all.
    let mut bad = raw_field(b"\xff", false);
    bad.as_object_mut().unwrap().insert("value".into(), Value::from("*"));
    assert_eq!(evidence(project(&ASSET, &event("journal", "alert", journal_data("host1", "sudo", "1", bad))).unwrap()), "text_base64");
}

/// The bytes the rules count for a record, at least: the text members of `data`, the whole line
/// and the location. They refuse a record over 16 KiB (`spud-detect` `RULE_EVENT_BYTES`).
fn rule_bytes(r: &Map) -> usize {
    let members = r.get("data").and_then(Value::as_object).into_iter().flatten();
    let members: usize = members.filter_map(|(k, v)| v.as_str().map(|v| k.len() + v.len())).sum();
    members + ["full_log", "location"].iter().filter_map(|k| r.get(*k).and_then(Value::as_str)).map(str::len).sum::<usize>()
}

fn tail_raw(line: &[u8], truncated: bool) -> Value {
    let mut e = tail("", false);
    e.as_object_mut().unwrap().get_mut("data").unwrap().as_object_mut().unwrap().insert("line".into(), raw_field(line, truncated));
    e
}

/// Wave 15J pass 2: U+FFFD is three times as long as the byte it stands for. Bad bytes must not
/// push a record over what the rules take, where it would match nothing.
#[test]
fn bytes_that_are_not_utf8_do_not_outgrow_the_rules() {
    let data = |r: &Map, k: &str| r.get("data").and_then(|d| d.get(k)).and_then(Value::as_str).map(str::to_owned);
    let decoder = |r: &Map| r.get("decoder").and_then(|d| d.get("name")).and_then(Value::as_str).map(str::to_owned);
    let sudo = |tail: &[u8]| {
        let line = [b"user1 : user NOT in sudoers ; PWD=/ ; USER=root ; COMMAND=/bin/sh ".as_slice(), tail].concat();
        candidate(project(&ASSET, &event("journal", "alert", journal_data("host1", "sudo", "1", raw_field(&line, false)))).unwrap())
    };
    let web = |target: &[u8]| {
        let line = [b"192.0.2.10 - - [01/Nov/2026:02:03:04 +0000] \"GET /etc/passwd?".as_slice(), target, b" HTTP/1.1\" 200 10"].concat();
        candidate(project(&ASSET, &tail_raw(&line, false)).unwrap())
    };

    // A run of bad bytes is one mark, and the record keeps every field the rules read.
    let r = sudo(&[0xff; 3_000]);
    assert_eq!(decoder(&r).as_deref(), Some("sudo"));
    assert_eq!(
        canonical(r.get("data").and_then(Value::as_object).unwrap()),
        r#"{"command":"/bin/sh \ufffd","dstuser":"root","pwd":"/","srcuser":"user1"}"#
    );
    assert!(r.get("full_log").and_then(Value::as_str).unwrap().contains("user NOT in sudoers"));
    let r = web(&[0xff; 5_600]);
    assert_eq!(decoder(&r).as_deref(), Some("web-accesslog"));
    assert_eq!((data(&r, "url").as_deref(), data(&r, "id").as_deref()), (Some("/etc/passwd?\u{fffd}"), Some("200")));

    // Bad bytes that are not a run do not collapse: the text is cut, between characters, and
    // reads as cut.
    let r = sudo(&b"\xffa".repeat(1_500));
    assert_eq!(decoder(&r).as_deref(), Some("sudo"));
    assert_eq!((data(&r, "srcuser").as_deref(), data(&r, "dstuser"), data(&r, "command")), (Some("user1"), None, None));
    assert!(data(&r, "sudo_ambiguous").is_some());
    let r = web(&b"\xffa".repeat(2_800));
    assert_eq!(decoder(&r).as_deref(), Some("web-accesslog"));
    assert_eq!((data(&r, "srcip").as_deref(), data(&r, "protocol").as_deref()), (Some("192.0.2.10"), Some("GET")));

    // At every length up to the agent's own budgets, also where the mark meets the cut.
    for n in (2..3_000).step_by(7).chain(2_000..2_040) {
        assert!(rule_bytes(&sudo(&b"\xffa".repeat(n / 2))) <= 2 * MAX_LOSSY + 512, "{n}");
        assert!(rule_bytes(&web(&b"a\xff".repeat(n))) <= 2 * MAX_LOSSY + 512, "{n}");
    }
    let (text, whole) = lossy_base64(&base64::engine::general_purpose::STANDARD.encode(b"\xffa".repeat(4_000)), true).unwrap();
    assert!(!whole && (MAX_LOSSY - 3..=MAX_LOSSY).contains(&text.len()), "{}", text.len());
    // A mark the writer sent as text is not part of a run.
    let sent = base64::engine::general_purpose::STANDARD.encode(b"a\xff\xfe\xef\xbf\xbd\xff\xe2\x82b");
    assert_eq!(lossy_base64(&sent, true), Some(("a\u{fffd}\u{fffd}\u{fffd}b".to_owned(), true)));
}

/// Wave 15J pass 2: the client's name is padded until the agent cuts the line before the real
/// `rhost=`. The forged one is then the only one left, and must not become the address.
#[test]
fn a_cut_pam_line_gives_no_forged_address() {
    let line = |service: &str, forged: &str| {
        let full = format!(
            "pam_unix({service}:auth): authentication failure; logname= uid=0 euid=0 tty=x ruser={forged} {} rhost=192.0.2.10  user=user1",
            "y".repeat(4_096)
        );
        let data = journal_data("host1", service, "1", field(&full[..4_096], true));
        let r = candidate(project(&ASSET, &event("journal", "alert", data)).unwrap());
        assert_eq!(r.get("decoder").and_then(|d| d.get("name")).and_then(Value::as_str), Some("pam"));
        r.get("data").and_then(|d| d.get("srcip")).cloned()
    };
    for service in ["vsftpd", "proftpd", "login"] {
        assert_eq!(line(service, "x rhost=203.0.113.9"), None, "{service}");
        assert_eq!(line(service, "x rhost=203.0.113.9  user=root"), None, "{service}");
    }
    // The same when the bytes are not UTF-8 and the cut is made here, not by the agent.
    let full = [
        b"pam_unix(vsftpd:auth): authentication failure; logname= uid=0 euid=0 tty=x ruser=x rhost=203.0.113.9 ".as_slice(),
        &b"\xffa".repeat(1_400),
        b" rhost=192.0.2.10",
    ]
    .concat();
    let data = journal_data("host1", "vsftpd", "1", raw_field(&full, false));
    let r = candidate(project(&ASSET, &event("journal", "alert", data)).unwrap());
    assert!(r.get("data").and_then(|d| d.get("srcip")).is_none());
}

/// Wave 15J: a cut sudo line through the whole projection, with the marker at the cut.
#[test]
fn a_cut_sudo_line_names_no_account() {
    let text = "u : PWD=/a ; USER=nobody ; COMMAND=/x pwd,dstuser,command";
    let r = candidate(project(&ASSET, &event("journal", "alert", journal_data("host1", "sudo", "1", field(text, true)))).unwrap());
    assert_eq!(
        canonical(r.get("data").and_then(Value::as_object).unwrap()),
        r#"{"srcuser":"u","sudo_ambiguous":"pwd,dstuser,command"}"#
    );
}

/// Wave 15J: a file name that is too long to carry, or not UTF-8, does not hide the change, and
/// never reads as another file's path.
#[test]
fn an_odd_file_name_does_not_hide_the_change() {
    let with = |mut name: Value, hash: &str| {
        name.as_object_mut().unwrap().insert("sha256".into(), Value::from(hash));
        let mut data = parse(
            r#"{"kind":"fim_extended","change":"created","old":null,"new":{"mode":33188,"uid":0,"gid":0,"inode":1,"size":0,"mtime_ns":0,"sha256":null},
            "initial_baseline":false,"root_path":"/etc/sudoers.d"}"#,
        );
        data.as_object_mut().unwrap().insert("path".into(), name);
        project(&ASSET, &event("fim", "alert", data.as_object().unwrap().clone())).unwrap()
    };
    let path = |p: Projection| candidate(p).get("syscheck").and_then(|s| s.get("path")).and_then(Value::as_str).unwrap().to_owned();
    let hash = "0123456789abcdef".repeat(4);
    assert_eq!(path(with(field("a", false), &hash)), "/etc/sudoers.d/a");
    assert_eq!(path(with(field("a", true), &hash)), "/etc/sudoers.d/a [incomplete name, sha256 0123456789abcdef]");
    assert_eq!(path(with(raw_field(b"a\xff", false), &hash)), "/etc/sudoers.d/a\u{fffd} [incomplete name, sha256 0123456789abcdef]");
    assert_eq!(evidence(with(field("a", true), "zz")), "fim_path_truncated");
    assert_eq!(evidence(with(raw_field(b"a", false), &hash)), "fim_path_base64");

    // Pass 2: the members say it, for a name that is not whole only; a whole name may itself
    // end in the mark's text.
    let syscheck = |p: Projection| candidate(p).get("syscheck").and_then(Value::as_object).cloned().unwrap();
    for name in [field("a", true), raw_field(b"a\xff", false)] {
        let s = syscheck(with(name, &hash));
        assert_eq!((s.get("path_incomplete"), s.get("path_sha256")), (Some(&Value::Bool(true)), Some(&Value::from(hash.as_str()))));
    }
    let s = syscheck(with(field("a [incomplete name, sha256 0123456789abcdef]", false), &hash));
    assert!(!s.contains_key("path_incomplete") && !s.contains_key("path_sha256"));
    // The hash is all of one, or none.
    for bad in [&hash[..16], &hash[..63], &format!("{hash}0"), &format!("{}zz", &hash[..62]), ""] {
        assert_eq!(evidence(with(field("a", true), bad)), "fim_path_truncated", "{bad}");
    }
    // A name of any length is cut between characters, not refused.
    let mark = " [incomplete name, sha256 0123456789abcdef]";
    for name in [
        raw_field(&[0xff; 48 * 1024], false),
        raw_field(&b"\xffa".repeat(24 * 1024), false),
        raw_field(&b"\xffa".repeat(64 * 1024), false),
        raw_field(&b"a".repeat(64 * 1024), true),
        field(&"é".repeat(32 * 1024), true),
        field(&"é".repeat(32 * 1024), false),
        field(&"a".repeat(4_090), false),
    ] {
        let s = syscheck(with(name, &hash));
        let p = s.get("path").and_then(Value::as_str).unwrap();
        assert!(p.len() <= 4_096 && p.starts_with("/etc/sudoers.d/") && p.ends_with(mark), "{}", p.len());
        assert_eq!(s.get("path_incomplete"), Some(&Value::Bool(true)));
        let Value::Object(mut record) = parse(r#"{"rule":{"id":"554"}}"#) else { panic!() };
        record.insert("syscheck".into(), Value::Object(s.clone()));
        assert!(crate::intake::fim_area(&record).unwrap().is_some());
    }
    // The longest whole path is kept as it is.
    let longest = "a".repeat(4_096 - "/etc/sudoers.d/".len());
    assert_eq!(path(with(field(&longest, false), &hash)), format!("/etc/sudoers.d/{longest}"));
}

/// Wave 15J pass 2: the watched folder's own path is under the same bound.
#[test]
fn a_long_watched_folder_is_under_the_bound_too() {
    let hash = "0123456789abcdef".repeat(4);
    let root = format!("/{}", "r".repeat(5_000));
    for (rel, truncated) in [(".", false), ("a", false), ("a", true)] {
        let mut name = field(rel, truncated);
        name.as_object_mut().unwrap().insert("sha256".into(), Value::from(hash.as_str()));
        let mut data = parse(r#"{"kind":"fim_extended","change":"created","old":null,"new":{"mode":33188,"size":0},"initial_baseline":false}"#);
        let m = data.as_object_mut().unwrap();
        m.insert("root_path".into(), Value::from(root.as_str()));
        m.insert("path".into(), name);
        let r = candidate(project(&ASSET, &event("fim", "alert", m.clone())).unwrap());
        let s = r.get("syscheck").unwrap();
        assert_eq!(s.get("path").and_then(Value::as_str).map(str::len), Some(4_096), "{rel}");
        assert_eq!(s.get("path_incomplete"), Some(&Value::Bool(true)));
    }
}

fn product_login(fact: &str, identity: &str) -> Value {
    let data = parse(&format!(
        r#"{{"stream":"j1","cursor":"c1","boot_id":"b1","realtime_us":1793498584000000,"native_reader_origin":true,
        "trusted_journal_fields":{{"_PID":"7","_UID":"0"}},"claimed_fields":{{}},
        "selector":{{"identity":"{identity}","reason":"unit_match","profile":"product_login"}},
        "endpoint_authenticated":false,"content_collected":false,"kind":"product_login","product_login":{fact}}}"#
    ));
    event("journal", "alert", data.as_object().unwrap().clone())
}

#[test]
fn product_sign_ins_carry_product_outcome_account_and_address() {
    let fact = r#"{"product":"proxmox_ve","outcome":"failure","pattern":"pve_auth_failure","pattern_confirmed":true,"account":"root@pam","source_addr":"192.0.2.10"}"#;
    let record = candidate(project(&ASSET, &product_login(fact, "verified")).unwrap());
    let data = record.get("data").unwrap();
    for (k, v) in [("product", "proxmox_ve"), ("outcome", "failure"), ("dstuser", "root@pam"), ("srcip", "192.0.2.10")] {
        assert_eq!(data.get(k).and_then(Value::as_str), Some(v), "{k}");
    }
    assert_eq!(record.get("decoder").and_then(|d| d.get("name")).and_then(Value::as_str), Some("spud-product-login"));
    // An address not in canonical form, a member the sensor never writes, an unverified writer.
    let odd = fact.replace("192.0.2.10", "2001:DB8::5");
    assert_eq!(evidence(project(&ASSET, &product_login(&odd, "verified")).unwrap()), "product_login_shape");
    let extra = fact.replace("{\"product\"", "{\"message\":\"x\",\"product\"");
    assert_eq!(evidence(project(&ASSET, &product_login(&extra, "verified")).unwrap()), "product_login_shape");
    assert_eq!(evidence(project(&ASSET, &product_login(fact, "claimed")).unwrap()), "journal_unverified");
}

#[test]
fn arp_mac_flip_rejects_ipv6_unspecified_zero_and_multicast_mac() {
    for bad in [
        r#"{"kind":"arp_mac_flip","ip":"2001:db8::1","iface":"eth0","prev_mac":"02:00:00:00:00:01","new_mac":"02:00:00:00:00:02","is_gateway":true}"#,
        r#"{"kind":"arp_mac_flip","ip":"0.0.0.0","iface":"eth0","prev_mac":"02:00:00:00:00:01","new_mac":"02:00:00:00:00:02","is_gateway":false}"#,
        r#"{"kind":"arp_mac_flip","ip":"192.0.2.1","iface":"eth0","prev_mac":"00:00:00:00:00:00","new_mac":"02:00:00:00:00:02","is_gateway":false}"#,
        r#"{"kind":"arp_mac_flip","ip":"192.0.2.1","iface":"eth0","prev_mac":"02:00:00:00:00:01","new_mac":"01:00:5e:90:10:01","is_gateway":false}"#,
    ] {
        let data = parse(bad).as_object().unwrap().clone();
        assert_eq!(evidence(project(&ASSET, &event("net", "alert", data)).unwrap()), "net_shape", "{bad}");
    }
}
