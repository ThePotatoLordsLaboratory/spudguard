#![forbid(unsafe_code)]
//! Compare agent-record projection with recorded alerts, when a private sample is named.
//!
//! `SPUDGUARD_ALERT_SAMPLE` names a JSON-lines file of recorded alerts (private lab data,
//! never in this tree). Unset, the test does nothing. For each alert it rebuilds the agent
//! event that would have carried the same input, projects it, and compares `location`,
//! `full_log` (when the alert has one), `predecoder`, `decoder.name`, `data`,
//! `syscheck.event` and `syscheck.path`. It prints counts per rule id and decoder, and the
//! differing members by name only: no value from the file is ever printed.
use spud_ingest::agent_alert::{Asset, EVENT_SCHEMA, Projection, project};
use spud_proto::{Map, Number, Value, strict};
use std::collections::BTreeMap;

const MONTHS: [&str; 12] = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];

fn s(v: &str) -> Value {
    Value::from(v)
}

fn obj(pairs: Vec<(&str, Value)>) -> Value {
    Value::Object(pairs.into_iter().map(|(k, v)| (k.to_owned(), v)).collect())
}

fn text_field(text: &str) -> Value {
    obj(vec![
        ("bytes", Value::from(text.len())),
        ("encoding", s("utf8")),
        ("sha256", s(&"0".repeat(64))),
        ("truncated", Value::Bool(false)),
        ("value", s(text)),
    ])
}

fn event(source: &str, observed_ms: i64, data: Value) -> Value {
    obj(vec![
        ("schema", s(EVENT_SCHEMA)),
        ("source", s(source)),
        ("data", data),
        ("event_id", s("evt-sample")),
        ("observed_ms", Value::from(observed_ms)),
        ("route", s("alert")),
    ])
}

fn get<'a>(v: &'a Value, path: &[&str]) -> Option<&'a Value> {
    path.iter().try_fold(v, |v, k| v.get(k))
}

fn text<'a>(v: &'a Value, path: &[&str]) -> Option<&'a str> {
    get(v, path).and_then(Value::as_str)
}

/// `YYYY-MM-DDTHH:MM:SS.mmm+0000` as milliseconds.
fn alert_ms(stamp: &str) -> Option<i64> {
    let dt = spud_ingest::intake::timestamp_text(stamp).ok()?;
    Some((dt.as_f64() * 1000.0).round() as i64)
}

fn unix(year: i32, month: u8, day: u8, h: u8, m: u8, sec: u8) -> Option<i64> {
    let date = time::Date::from_calendar_date(year, time::Month::try_from(month).ok()?, day).ok()?;
    let t = time::Time::from_hms(h, m, sec).ok()?;
    Some(time::PrimitiveDateTime::new(date, t).assume_utc().unix_timestamp())
}

/// `Mon DD HH:MM:SS host program[pid]: message` → (unix seconds, host, program, pid, message).
fn split_syslog(full: &str, year: i32) -> Option<(i64, &str, &str, Option<&str>, &str)> {
    let stamp = full.get(..15)?;
    let month = MONTHS.iter().position(|m| stamp.starts_with(m))? as u8 + 1;
    let num = |a: usize, b: usize| stamp.get(a..b)?.trim().parse::<u8>().ok();
    let secs = unix(year, month, num(4, 6)?, num(7, 9)?, num(10, 12)?, num(13, 15)?)?;
    let rest = full.get(16..)?;
    let (host, rest) = rest.split_once(' ')?;
    let end = rest.find(['[', ':'])?;
    let program = rest.get(..end)?;
    let rest = rest.get(end..)?;
    let (pid, rest) = match rest.strip_prefix('[') {
        Some(r) => {
            let (pid, r) = r.split_once(']')?;
            (Some(pid), r)
        }
        None => (None, rest),
    };
    Some((secs, host, program, pid, rest.strip_prefix(": ")?))
}

fn journal_event(alert: &Value, ms: i64) -> Result<Value, &'static str> {
    let full = text(alert, &["full_log"]).ok_or("no_full_log")?;
    let year = text(alert, &["timestamp"]).and_then(|t| t.get(..4)).and_then(|y| y.parse().ok()).ok_or("bad_timestamp")?;
    let (secs, host, program, pid, message) = split_syslog(full, year).ok_or("header_not_syslog")?;
    let mut trusted = vec![("_HOSTNAME", s(host)), ("_UID", s("0"))];
    if let Some(pid) = pid {
        trusted.push(("_PID", s(pid)));
    }
    let data = obj(vec![
        ("stream", s("journal")),
        ("cursor", s("c")),
        ("boot_id", s("b")),
        ("realtime_us", Value::from(secs * 1_000_000)),
        ("native_reader_origin", Value::Bool(true)),
        ("trusted_journal_fields", obj(trusted)),
        ("claimed_fields", obj(vec![("SYSLOG_IDENTIFIER", s(program)), ("MESSAGE", text_field(message))])),
        ("selector", obj(vec![("identity", s("verified")), ("reason", s("profile_match"))])),
        ("endpoint_authenticated", Value::Bool(false)),
        ("content_collected", Value::Bool(false)),
    ]);
    Ok(event("journal", ms, data))
}

/// The agent's strict argument policy, approximately: after the program name, an argument
/// survives only when it is a flag or a path; anything else is redacted.
fn redacted(arg: &str) -> bool {
    let flag = arg.strip_prefix("--").is_some_and(|f| !f.is_empty() && f.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-'))
        || (arg.starts_with('-') && (2..=4).contains(&arg.len()) && arg.bytes().skip(1).all(|b| b.is_ascii_alphabetic()));
    let path = (arg.starts_with('/') || arg.starts_with("./") || arg.starts_with("../"))
        && !arg.contains(['?', '#', '=', ':'])
        && !arg.chars().any(char::is_whitespace);
    !(flag || path)
}

/// User-space record types the agent assembles on their own (`audit_exec::is_single`).
fn single_record(kind: &str) -> bool {
    ["USER_", "CRED_", "SERVICE_", "DAEMON_", "CRYPTO_", "ACCT_"].iter().any(|p| kind.starts_with(p))
        || ["LOGIN", "ADD_USER", "DEL_USER", "ADD_GROUP", "DEL_GROUP", "GRP_MGMT", "CHGRP_ID", "CHUSER_ID"].contains(&kind)
}

fn audit_event(alert: &Value, ms: i64) -> Result<Value, &'static str> {
    let a = get(alert, &["data", "audit"]).ok_or("no_audit")?;
    let kind = text(a, &["type"]).ok_or("no_type")?;
    let num = |key: &str| text(a, &[key]).and_then(|v| v.parse::<i64>().ok()).map(Value::from);
    let mut data: Vec<(&str, Value)> = vec![
        ("serial", s(text(a, &["id"]).ok_or("no_id")?)),
        ("completion", s("eoe")),
        ("epoch", Value::from(1)),
    ];
    let mut process = Vec::new();
    for (from, to) in [
        ("auid", "auid"),
        ("uid", "uid"),
        ("euid", "euid"),
        ("gid", "gid"),
        ("egid", "egid"),
        ("pid", "pid"),
        ("ppid", "ppid"),
        ("session", "ses"),
        ("suid", "suid"),
        ("fsuid", "fsuid"),
    ] {
        if let Some(v) = num(from) {
            process.push((to, v));
        }
    }
    if kind == "SYSCALL" {
        for (from, to) in [("syscall", "syscall"), ("exit", "exit")] {
            if let Some(v) = num(from) {
                process.push((to, v));
            }
        }
        for (from, to) in [("arch", "arch"), ("tty", "tty"), ("key", "key"), ("command", "comm")] {
            if let Some(v) = text(a, &[from]) {
                process.push((to, s(v)));
            }
        }
        if let Some(v) = text(a, &["success"]) {
            process.push(("success", Value::Bool(v == "yes")));
        }
        data.push(("process", obj(process)));
        let mut exe = Vec::new();
        if let Some(v) = text(a, &["exe"]) {
            exe.push(("path", s(v)));
        }
        if let Some(v) = text(a, &["file", "name"]) {
            exe.push(("file", s(v)));
        }
        if let Some(v) = text(a, &["file", "inode"]).and_then(|v| v.parse::<u64>().ok()) {
            exe.push(("inode", Value::from(Number::from_u64(v))));
        }
        if let Some(v) = text(a, &["file", "mode"]).and_then(|v| u32::from_str_radix(v, 8).ok()) {
            exe.push(("mode", Value::from(v)));
        }
        data.push(("executable", obj(exe)));
        if let Some(v) = text(a, &["cwd"]) {
            data.push(("cwd", s(v)));
        }
        let mut types = vec![s("EOE"), s("SYSCALL")];
        if let Some(execve) = get(a, &["execve"]) {
            types.push(s("EXECVE"));
            let argc = text(execve, &["argc"]).and_then(|c| c.parse::<usize>().ok()).ok_or("bad_argc")?;
            let args: Vec<&str> = (0..argc).filter_map(|i| text(execve, &[&format!("a{i}")])).collect();
            let gone = args.iter().skip(1).filter(|a| redacted(a)).count();
            let kept: Vec<Value> = args.iter().enumerate().map(|(i, a)| s(if i > 0 && redacted(a) { "[REDACTED]" } else { a })).collect();
            data.push(("argc", Value::from(argc)));
            data.push(("args_complete", Value::Bool(args.len() == argc)));
            data.push((
                "argv",
                obj(vec![
                    ("args", Value::Array(kept)),
                    ("count", Value::from(args.len())),
                    ("redacted", Value::from(gone)),
                    ("truncated_args", Value::from(0)),
                    ("inline_code", Value::Bool(false)),
                    ("shown", Value::from(args.len())),
                ]),
            ));
        }
        data.push(("record_types", Value::Array(types)));
    } else if single_record(kind) {
        let mut user = Vec::new();
        for key in ["acct", "exe", "res", "op", "terminal", "addr", "hostname"] {
            if let Some(v) = text(a, &[key]) {
                user.push((key, s(v)));
            }
        }
        data.push(("process", obj(process)));
        data.push(("user_record", obj(user)));
        data.push(("record_types", Value::Array(vec![s(kind)])));
    } else {
        return Err("audit_type_not_assembled_by_agent");
    }
    Ok(event("audit", ms, obj(data)))
}

fn fim_event(alert: &Value, ms: i64) -> Result<Value, &'static str> {
    let sc = get(alert, &["syscheck"]).ok_or("no_syscheck")?;
    let path = text(sc, &["path"]).ok_or("no_path")?;
    let (root, rel) = path.rsplit_once('/').ok_or("relative_path")?;
    let side = |name: &str| {
        let t = |k: &str| text(sc, &[&format!("{k}_{name}")]);
        let num = |k: &str| t(k).and_then(|v| v.parse::<u64>().ok());
        let inode = get(sc, &[&format!("inode_{name}")]).and_then(Value::as_u64);
        if inode.is_none() && t("size").is_none() {
            return Value::Null;
        }
        obj(vec![
            ("mode", Value::from(0o100644u32)),
            ("uid", Value::from(num("uid").unwrap_or(0))),
            ("gid", Value::from(num("gid").unwrap_or(0))),
            ("inode", Value::from(Number::from_u64(inode.unwrap_or(0)))),
            ("size", Value::from(Number::from_u64(num("size").unwrap_or(0)))),
            ("mtime_ns", Value::from(0)),
            ("sha256", t("sha256").map_or(Value::Null, s)),
        ])
    };
    let event_kind = text(sc, &["event"]).ok_or("no_event")?;
    let (old, new, change) = match event_kind {
        "added" => (Value::Null, side("after"), "created"),
        "deleted" => (side("after"), Value::Null, "deleted"),
        _ => (side("before"), side("after"), "modified"),
    };
    let old = if event_kind == "modified" && old.is_null() { side("after") } else { old };
    let data = obj(vec![
        ("kind", s("fim_extended")),
        ("root_path", s(if root.is_empty() { "/" } else { root })),
        ("path", text_field(rel)),
        ("change", s(change)),
        ("old", old),
        ("new", new),
        ("initial_baseline", Value::Bool(false)),
    ]);
    Ok(event("fim", ms, data))
}

fn tail_event(path: &str, line: &str, ms: i64) -> Value {
    event("tail", ms, obj(vec![("path", s(path)), ("line", text_field(line))]))
}

fn rebuild(alert: &Value) -> Result<Value, &'static str> {
    let ms = text(alert, &["timestamp"]).and_then(alert_ms).ok_or("bad_timestamp")?;
    let location = text(alert, &["location"]).ok_or("no_location")?;
    let decoder = text(alert, &["decoder", "name"]).unwrap_or("");
    if location == "journald" {
        return journal_event(alert, ms);
    }
    if location == "syscheck" {
        return fim_event(alert, ms);
    }
    if location.contains("audit") {
        return audit_event(alert, ms);
    }
    if !location.starts_with('/') {
        return Err("manager_or_agent_internal_location");
    }
    match decoder {
        "json" => {
            let line = spud_proto::canonical::to_string(get(alert, &["data"]).ok_or("no_data")?);
            Ok(tail_event(location, &line, ms))
        }
        "web-accesslog" => {
            let line = match text(alert, &["full_log"]) {
                Some(l) => l.to_owned(),
                None => {
                    let d = |k: &str| text(alert, &["data", k]).unwrap_or("-");
                    format!(
                        "{} - - [01/Jan/2026:00:00:00 +0000] \"{} {} HTTP/1.1\" {} 0 \"-\" \"-\"",
                        d("srcip"),
                        d("protocol"),
                        d("url"),
                        d("id")
                    )
                }
            };
            Ok(tail_event(location, &line, ms))
        }
        _ => match text(alert, &["full_log"]) {
            Some(line) => Ok(tail_event(location, line, ms)),
            None => Err("tail_without_full_log"),
        },
    }
}

/// Member names whose values differ between two `data` objects (one level into `audit`).
fn data_diff(want: Option<&Value>, got: Option<&Value>, prefix: &str, out: &mut Vec<String>) {
    let empty = Map::new();
    let w = want.and_then(Value::as_object).unwrap_or(&empty);
    let g = got.and_then(Value::as_object).unwrap_or(&empty);
    let keys: std::collections::BTreeSet<&String> = w.keys().chain(g.keys()).collect();
    for k in keys {
        let (a, b) = (w.get(k), g.get(k));
        if a == b {
            continue;
        }
        if prefix == "data" && k == "audit" {
            data_diff(a, b, "data.audit", out);
            continue;
        }
        let why = match (a, b) {
            (Some(_), None) => "missing",
            (None, Some(_)) => "extra",
            _ => "value",
        };
        out.push(format!("{prefix}.{k}:{why}"));
    }
}

fn compare(alert: &Value, got: &Map) -> Vec<String> {
    let got = Value::Object(got.clone());
    let mut diff = Vec::new();
    for path in [&["location"][..], &["predecoder"], &["decoder", "name"], &["syscheck", "event"], &["syscheck", "path"]] {
        if get(alert, path) != get(&got, path) {
            diff.push(path.join("."));
        }
    }
    if alert.get("full_log").is_some() && alert.get("full_log") != got.get("full_log") {
        diff.push("full_log".into());
    }
    data_diff(alert.get("data"), got.get("data"), "data", &mut diff);
    diff
}

#[test]
fn recorded_alerts_project_alike() {
    let Some(path) = std::env::var_os("SPUDGUARD_ALERT_SAMPLE") else { return };
    let body = std::fs::read(&path).expect("read SPUDGUARD_ALERT_SAMPLE");
    let limits = strict::Limits::with_max_bytes(1 << 20);
    // (rule id, recorded decoder) -> [equal, different, not reproduced]
    let mut table: BTreeMap<(String, String), [usize; 3]> = BTreeMap::new();
    let mut members: BTreeMap<(String, String), usize> = BTreeMap::new();
    let mut skipped: BTreeMap<(String, String), usize> = BTreeMap::new();
    for line in body.split(|b| *b == b'\n').filter(|l| !l.is_empty()) {
        let alert = strict::parse(line, &limits).expect("alert line");
        let rule = text(&alert, &["rule", "id"]).unwrap_or("?").to_owned();
        let decoder = text(&alert, &["decoder", "name"]).unwrap_or("?").to_owned();
        let key = (rule.clone(), decoder);
        let row = table.entry(key).or_default();
        let asset = Asset {
            id: text(&alert, &["agent", "id"]).unwrap_or(""),
            name: text(&alert, &["agent", "name"]).unwrap_or(""),
            manager: text(&alert, &["manager", "name"]).unwrap_or(""),
        };
        let reason = match rebuild(&alert) {
            Err(reason) => Some(reason.to_owned()),
            Ok(ev) => match project(&asset, &ev) {
                Err(e) => Some(format!("refused:{}", e.code())),
                Ok(Projection::EvidenceOnly(code)) => Some(format!("evidence_only:{code}")),
                Ok(Projection::Candidate(got)) => {
                    let diff = compare(&alert, &got);
                    if diff.is_empty() {
                        row[0] += 1;
                    } else {
                        row[1] += 1;
                        for d in diff {
                            *members.entry((rule.clone(), d)).or_default() += 1;
                        }
                    }
                    None
                }
            },
        };
        if let Some(reason) = reason {
            row[2] += 1;
            *skipped.entry((rule, reason)).or_default() += 1;
        }
    }
    println!("rule id | recorded decoder | equal | different | not reproduced");
    let mut total = [0usize; 3];
    for ((rule, decoder), [e, d, n]) in &table {
        println!("{rule} | {decoder} | {e} | {d} | {n}");
        total = [total[0] + e, total[1] + d, total[2] + n];
    }
    println!("total | | {} | {} | {}", total[0], total[1], total[2]);
    println!("\ndifferent members (rule id | member | count)");
    for ((rule, member), n) in &members {
        println!("{rule} | {member} | {n}");
    }
    println!("\nnot reproduced (rule id | reason | count)");
    for ((rule, reason), n) in &skipped {
        println!("{rule} | {reason} | {n}");
    }
}
