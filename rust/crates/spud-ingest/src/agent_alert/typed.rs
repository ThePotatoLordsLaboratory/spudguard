//! Typed facts the sensor builds itself: secret-path read watches on audit events
//! (`data.kind` `secret_path_touch` or `uid_change`, `spud-agent/docs/SECRET-WATCH.md`) and
//! product sign-ins on journal events (`data.kind = "product_login"`,
//! `spud-agent/docs/PRODUCT-LOGINS.md`). Each becomes a record with a decoder of its own and flat
//! text members in `data`; none carries a message or a raw audit record. A record of any other
//! kind never reaches this module, so every record an older sensor sends is projected exactly as
//! before.
//!
//! The members are checked as the sensor bounds them; a member missing, of the wrong kind or out
//! of bounds makes the record evidence only (`secret_watch_shape`, `product_login_shape`). Not
//! so the program's name and path in a secret-path read: the process chooses them, so they are
//! cut and shown safely instead.
use super::Body;
use spud_proto::{Map, Value};

/// The decoder of a secret-path read record.
pub const SECRET_WATCH_DECODER: &str = "spud-secret-watch";
/// The decoder of a product sign-in record.
pub const PRODUCT_LOGIN_DECODER: &str = "spud-product-login";
/// The audit kinds projected here; `secret_path_reads` (cumulative counts) stays evidence.
pub const SECRET_KINDS: [&str; 2] = ["secret_path_touch", "uid_change"];
/// `decoder.name` of a sensor network alert (H2).
pub const NET_WATCH_DECODER: &str = "spud-net-watch";
/// The network kinds a sensor may route as alerts.
pub const NET_ALERT_KINDS: [&str; 4] = ["net_listener_new", "net_watch_port", "net_scan_burst", "arp_mac_flip"];
/// `decoder.name` of a black-box alarm: a local clear or a loss (E6, E3).
pub const BLACKBOX_DECODER: &str = "spud-blackbox";
/// `decoder.name` of a sensor process/fileless/ld.so.preload/module watch alert.
pub const PROC_WATCH_DECODER: &str = "spud-proc-watch";
/// The audit kinds emitted by `[proc_watch]`.
pub const PROC_WATCH_KINDS: [&str; 5] =
    ["proc_memfd_exec", "proc_deleted_exe", "proc_tmp_exec", "proc_ld_preload", "proc_kernel_module_new"];
/// `decoder.name` of a sensor Linux persistence baseline/diff alert.
pub const PERSISTENCE_WATCH_DECODER: &str = "spud-persistence-watch";
/// The FIM kinds emitted by `[persistence_watch]`.
pub const PERSISTENCE_WATCH_KINDS: [&str; 1] = ["persistence_change"];
/// Closed categories accepted on `persistence_change` alerts.
pub const PERSISTENCE_CATEGORIES: [&str; 8] =
    ["systemd_generator", "systemd_unit", "cron", "sudoers", "pam", "ssh_config", "shell_profile", "authorized_keys"];
/// Why the sensor sent a read (`reason`).
pub const SECRET_REASONS: [&str; 4] = ["undeclared_reader", "decoy", "unresolved_path", "declared_reader"];

fn label_ok(s: &str, max: usize) -> bool {
    !s.is_empty() && s.len() <= max && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

fn iface_ok(s: &str) -> bool {
    !s.is_empty() && s.len() <= 32 && s.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
}

fn mac_unicast_ok(s: &str) -> bool {
    let b = s.as_bytes();
    if b.len() != 17
        || !b
            .iter()
            .enumerate()
            .all(|(i, &c)| if i % 3 == 2 { c == b':' } else { c.is_ascii_digit() || (b'a'..=b'f').contains(&c) })
    {
        return false;
    }
    if s == "00:00:00:00:00:00" {
        return false;
    }
    s.get(..2).and_then(|p| u8::from_str_radix(p, 16).ok()).is_some_and(|first| (first & 1) == 0)
}

fn arp_ipv4_ok(s: &str) -> Option<String> {
    let ip: std::net::Ipv4Addr = s.parse().ok()?;
    if ip.is_unspecified() || ip.is_multicast() || ip.is_broadcast() {
        return None;
    }
    let canon = ip.to_string();
    (canon == s).then_some(canon)
}

/// Text the sensor bounded (by escaped bytes); the manager's own bound is a little wider and
/// refuses control characters.
fn text_ok(s: &str, max: usize) -> bool {
    !s.is_empty() && s.len() <= max && !s.chars().any(char::is_control)
}

/// A program's path or name as the sensor read it from the kernel: a process chooses both, and
/// the sensor sends them as they are. A control or unseen character is shown as U+FFFD, text is
/// cut at `max` bytes (as shown), and empty text is `None`: none of these may hide the read it
/// stands beside. The outer `None` is a member that is not text.
fn process_text(v: &Value, max: usize) -> Option<Option<String>> {
    let shown = v.as_str()?.chars().map(visible);
    let mut out = String::new();
    for c in shown {
        if out.len() + c.len_utf8() > max {
            break;
        }
        out.push(c);
    }
    Some((!out.is_empty()).then_some(out))
}

fn visible(c: char) -> char {
    if c.is_control() || unseen(c) { char::REPLACEMENT_CHARACTER } else { c }
}

/// The socket collector's limits count characters, including a replacement for each control.
pub(super) fn socket_text(s: &str, max: usize) -> String {
    s.chars().take(max).map(visible).collect()
}

/// A character that shows nothing or changes the direction of the text after it: Unicode `Cf`
/// (format), the line and paragraph separators, and the tag characters.
fn unseen(c: char) -> bool {
    matches!(c,
        '\u{ad}' | '\u{600}'..='\u{605}' | '\u{61c}' | '\u{6dd}' | '\u{70f}' | '\u{890}'..='\u{891}' | '\u{8e2}'
        | '\u{180e}' | '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202e}' | '\u{2060}'..='\u{206f}' | '\u{feff}'
        | '\u{fff9}'..='\u{fffb}' | '\u{110bd}' | '\u{110cd}' | '\u{13430}'..='\u{1343f}' | '\u{1bca0}'..='\u{1bca3}'
        | '\u{1d173}'..='\u{1d17a}' | '\u{e0000}'..='\u{e007f}')
}

fn uint(v: Option<&Value>) -> Option<u64> {
    match v {
        Some(Value::Number(n)) if n.is_integer() => n.as_u64(),
        _ => None,
    }
}

fn flag(b: bool) -> Value {
    Value::from(if b { "true" } else { "false" })
}

/// A `secret_path_touch` or `uid_change` audit event.
pub(super) fn secret_watch(data: &Map) -> Result<Body, &'static str> {
    const BAD: &str = "secret_watch_shape";
    let s = |k: &str| data.get(k).and_then(Value::as_str);
    let kind = s("kind").filter(|k| SECRET_KINDS.contains(k)).ok_or(BAD)?;
    let reason = s("reason").filter(|r| SECRET_REASONS.contains(r)).ok_or(BAD)?;
    // A uid change is a declared reader that switched identity; the rest are touches.
    if (kind == "uid_change") != (reason == "declared_reader") {
        return Err(BAD);
    }
    let matched_by = s("matched_by").filter(|m| matches!(*m, "name" | "inode" | "none")).ok_or(BAD)?;
    let uid_change = data.get("uid_change").and_then(Value::as_bool).ok_or(BAD)?;
    let mut out = Map::new();
    out.insert("kind".into(), Value::from(kind));
    out.insert("reason".into(), Value::from(reason));
    out.insert("matched_by".into(), Value::from(matched_by));
    out.insert("uid_change".into(), flag(uid_change));
    match data.get("watch") {
        Some(Value::Null) if reason == "unresolved_path" => {}
        Some(Value::Object(w)) if reason != "unresolved_path" => {
            let label = w.get("label").and_then(Value::as_str).filter(|l| label_ok(l, 32)).ok_or(BAD)?;
            let path =
                w.get("path").and_then(Value::as_str).filter(|p| p.starts_with('/') && text_ok(p, 2_048)).ok_or(BAD)?;
            let decoy = w.get("decoy").and_then(Value::as_bool).ok_or(BAD)?;
            let folder = w.get("folder").and_then(Value::as_bool).ok_or(BAD)?;
            // A decoy read is always sent as a decoy; a decoy is never anyone's declared file.
            if decoy != (reason == "decoy") {
                return Err(BAD);
            }
            out.insert("watch_label".into(), Value::from(label));
            out.insert("watch_path".into(), Value::from(path));
            out.insert("decoy".into(), flag(decoy));
            out.insert("folder".into(), flag(folder));
        }
        _ => return Err(BAD),
    }
    let process = data.get("process").and_then(Value::as_object).ok_or(BAD)?;
    for (key, name, max) in [("exe", "exe", 1_024), ("comm", "command", 128)] {
        if let Some(v) = process.get(key)
            && let Some(text) = process_text(v, max).ok_or(BAD)?
        {
            out.insert(name.into(), Value::from(text));
        }
    }
    for key in ["uid", "euid", "auid"] {
        if let Some(v) = process.get(key) {
            out.insert(key.into(), Value::from(uint(Some(v)).ok_or(BAD)?.to_string()));
        }
    }
    if let Some(success) = data.get("success") {
        out.insert("success".into(), flag(success.as_bool().ok_or(BAD)?));
    }
    Ok(Body {
        location: SECRET_WATCH_DECODER.into(),
        full_log: None,
        predecoder: None,
        decoder: (SECRET_WATCH_DECODER, false),
        data: Map::from([("secret_watch".to_owned(), Value::Object(out))]),
        syscheck: None,
    })
}

/// The members a product sign-in fact may carry (`spud-agent` `product_login::revalidate`).
const LOGIN_MEMBERS: [&str; 8] = [
    "product",
    "outcome",
    "pattern",
    "pattern_confirmed",
    "account",
    "source_addr",
    "source_addr_unreadable",
    "source_host",
];

/// A `product_login` journal event: verified by the journal helper, with its typed fact.
pub(super) fn product_login(data: &Map) -> Result<Body, &'static str> {
    const BAD: &str = "product_login_shape";
    if data.get("native_reader_origin").and_then(Value::as_bool) != Some(true) {
        return Err("journal_imported");
    }
    if data.get("selector").and_then(|s| s.get("identity")).and_then(Value::as_str) != Some("verified") {
        return Err("journal_unverified");
    }
    let fact = data.get("product_login").and_then(Value::as_object).ok_or(BAD)?;
    if fact.keys().any(|k| !LOGIN_MEMBERS.contains(&k.as_str())) {
        return Err(BAD);
    }
    let s = |k: &str| fact.get(k).and_then(Value::as_str);
    let product = s("product").filter(|p| label_ok(p, 32)).ok_or(BAD)?;
    let outcome = s("outcome").filter(|o| matches!(*o, "success" | "failure")).ok_or(BAD)?;
    let pattern = s("pattern").filter(|p| label_ok(p, 32)).ok_or(BAD)?;
    let confirmed = fact.get("pattern_confirmed").and_then(Value::as_bool).ok_or(BAD)?;
    let mut out = Map::new();
    out.insert("product".into(), Value::from(product));
    out.insert("outcome".into(), Value::from(outcome));
    out.insert("pattern".into(), Value::from(pattern));
    out.insert("pattern_confirmed".into(), flag(confirmed));
    match fact.get("account") {
        Some(Value::Null) => {}
        Some(Value::String(a)) if text_ok(a, 512) => {
            out.insert("dstuser".into(), Value::from(a.as_str()));
        }
        _ => return Err(BAD),
    }
    match fact.get("source_addr") {
        Some(Value::Null) => {}
        // The address the rules and checks count, in canonical form only.
        Some(Value::String(a)) if crate::netaddr::normalize_ip(a).as_deref() == Some(a.as_str()) => {
            out.insert("srcip".into(), Value::from(a.as_str()));
        }
        _ => return Err(BAD),
    }
    if let Some(u) = fact.get("source_addr_unreadable") {
        out.insert("source_addr_unreadable".into(), flag(u.as_bool().ok_or(BAD)?));
    }
    if let Some(h) = fact.get("source_host") {
        let host = h
            .as_str()
            .filter(|h| {
                !h.is_empty() && h.len() <= 253 && h.bytes().all(|b| b.is_ascii_alphanumeric() || b"-._:".contains(&b))
            })
            .ok_or(BAD)?;
        out.insert("srchost".into(), Value::from(host));
    }
    Ok(Body {
        location: PRODUCT_LOGIN_DECODER.into(),
        full_log: None,
        predecoder: None,
        decoder: (PRODUCT_LOGIN_DECODER, false),
        data: out,
        syscheck: None,
    })
}

/// A network alert from the sensor's socket or ARP watch collector (H2): only its typed
/// members, with addresses in canonical form. Routine connections never reach here.
pub(super) fn net_watch(data: &Map) -> Result<Body, &'static str> {
    const BAD: &str = "net_shape";
    let kind = data.get("kind").and_then(Value::as_str).filter(|k| NET_ALERT_KINDS.contains(k)).ok_or(BAD)?;
    let mut fact = Map::from([("kind".to_owned(), Value::from(kind))]);
    if kind == "arp_mac_flip" {
        let ip = data.get("ip").and_then(Value::as_str).and_then(arp_ipv4_ok).ok_or(BAD)?;
        let iface = data.get("iface").and_then(Value::as_str).filter(|t| iface_ok(t)).ok_or(BAD)?;
        let prev_mac = data.get("prev_mac").and_then(Value::as_str).filter(|m| mac_unicast_ok(m)).ok_or(BAD)?;
        let new_mac = data.get("new_mac").and_then(Value::as_str).filter(|m| mac_unicast_ok(m)).ok_or(BAD)?;
        if prev_mac == new_mac {
            return Err(BAD);
        }
        let is_gateway = data.get("is_gateway").and_then(Value::as_bool).ok_or(BAD)?;
        fact.insert("ip".into(), Value::from(ip.as_str()));
        fact.insert("iface".into(), Value::from(iface));
        fact.insert("prev_mac".into(), Value::from(prev_mac));
        fact.insert("new_mac".into(), Value::from(new_mac));
        fact.insert("is_gateway".into(), Value::Bool(is_gateway));
        let mut out = Map::new();
        out.insert("srcip".into(), Value::from(ip));
        out.insert("net".into(), Value::Object(fact));
        return Ok(Body {
            location: NET_WATCH_DECODER.into(),
            full_log: None,
            predecoder: None,
            decoder: (NET_WATCH_DECODER, false),
            data: out,
            syscheck: None,
        });
    }
    for key in ["proto", "direction", "mode", "state"] {
        if let Some(v) = data.get(key) {
            fact.insert(key.into(), Value::from(v.as_str().filter(|t| label_ok(t, 32)).ok_or(BAD)?));
        }
    }
    if let Some(v) = data.get("first_seen") {
        let when = v.as_str().filter(|s| matches!(*s, "open" | "closing")).ok_or(BAD)?;
        fact.insert("first_seen".into(), Value::from(when));
    }
    for key in ["uid", "distinct_ports", "distinct_hosts", "pid", "inode", "tx_queue", "rx_queue"] {
        if let Some(v) = data.get(key) {
            let n = uint(Some(v)).ok_or(BAD)?;
            if !matches!(key, "inode" | "tx_queue" | "rx_queue") && n > u64::from(u32::MAX) {
                return Err(BAD);
            }
            fact.insert(key.into(), Value::from(n));
        }
    }
    for (key, max) in [("comm", 64), ("exe", 256)] {
        if let Some(v) = data.get(key) {
            let text = v.as_str().ok_or(BAD)?;
            if !text.is_empty() {
                fact.insert(key.into(), Value::from(socket_text(text, max)));
            }
        }
    }
    let mut out = Map::new();
    let transport = match fact.get("proto").and_then(Value::as_str) {
        Some("tcp" | "tcp6") => Some("tcp"),
        Some("udp" | "udp6") => Some("udp"),
        _ => None,
    };
    if let Some(t) = transport {
        out.insert("transport".into(), Value::from(t));
    }
    // Keep each port with its address. Listeners and directionless records retain the
    // original remote-as-source convention. Flat fields are text for the rule reader.
    let (local, remote) = if fact.get("direction").and_then(Value::as_str) == Some("outbound") {
        (("srcip", "srcport"), ("dstip", "dstport"))
    } else {
        (("dstip", "dstport"), ("srcip", "srcport"))
    };
    for (addr, port, (ip_key, port_key)) in [("local_ip", "local_port", local), ("remote_ip", "remote_port", remote)] {
        if let Some(v) = data.get(addr) {
            let ip = v.as_str().and_then(crate::netaddr::normalize_ip).ok_or(BAD)?;
            fact.insert(addr.into(), Value::from(ip.as_str()));
            out.insert(ip_key.into(), Value::from(ip));
        }
        if let Some(v) = data.get(port) {
            let n = v.as_u64().and_then(|n| u16::try_from(n).ok()).ok_or(BAD)?;
            fact.insert(port.into(), Value::from(n));
            fact.insert(port_key.into(), Value::from(n));
            out.insert(port_key.into(), Value::from(n.to_string()));
        }
    }
    out.insert("net".into(), Value::Object(fact));
    Ok(Body {
        location: NET_WATCH_DECODER.into(),
        full_log: None,
        predecoder: None,
        decoder: (NET_WATCH_DECODER, false),
        data: out,
        syscheck: None,
    })
}

/// A black-box alarm (E3, E6): a completed local clear or a loss entry. Anything else the box
/// reports is evidence only.
pub(super) fn blackbox(data: &Map) -> Result<Body, &'static str> {
    const BAD: &str = "blackbox_report";
    let kind = data.get("kind").and_then(Value::as_str).ok_or(BAD)?;
    let status = data.get("status").and_then(Value::as_str).ok_or(BAD)?;
    let alarm = match (kind, status) {
        ("blackbox_local_clear", "completed") => "local_clear",
        ("blackbox_loss", "loss") => "loss",
        _ => return Err(BAD),
    };
    let mut fact = Map::from([("alarm".to_owned(), Value::from(alarm))]);
    if let Some(r) = data.get("reason").and_then(Value::as_str).filter(|r| label_ok(r, 32)) {
        fact.insert("reason".into(), Value::from(r));
    }
    for key in ["from_segment", "through_segment", "removed_segments", "chain_seq"] {
        if let Some(v) = data.get(key).filter(|v| v.as_i64().is_some_and(|n| n >= 0)) {
            fact.insert(key.into(), v.clone());
        }
    }
    Ok(Body {
        location: BLACKBOX_DECODER.into(),
        full_log: None,
        predecoder: None,
        decoder: (BLACKBOX_DECODER, false),
        data: Map::from([("blackbox".to_owned(), Value::Object(fact))]),
        syscheck: None,
    })
}

fn sha256_hex_ok(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn octal_mode_ok(s: &str) -> bool {
    s.len() == 4 && s.bytes().all(|b| (b'0'..=b'7').contains(&b))
}

/// Typed validator for `[proc_watch]` alerts (`Source::Audit`, `Route::Alert`).
pub(super) fn proc_watch(data: &Map) -> Result<Body, &'static str> {
    const BAD: &str = "proc_watch_shape";
    let kind = data.get("kind").and_then(Value::as_str).filter(|k| PROC_WATCH_KINDS.contains(k)).ok_or(BAD)?;
    let mut fact = Map::from([("kind".to_owned(), Value::from(kind))]);
    match kind {
        "proc_memfd_exec" | "proc_deleted_exe" | "proc_tmp_exec" => {
            let pid = uint(data.get("pid")).filter(|&n| (1..=u64::from(u32::MAX)).contains(&n)).ok_or(BAD)?;
            let exe = data.get("exe").and_then(Value::as_str).filter(|s| !s.is_empty()).ok_or(BAD)?;
            fact.insert("pid".into(), Value::from(pid));
            fact.insert("exe".into(), Value::from(socket_text(exe, 256)));
            if let Some(v) = data.get("comm") {
                let comm = v.as_str().filter(|s| !s.is_empty()).ok_or(BAD)?;
                fact.insert("comm".into(), Value::from(socket_text(comm, 64)));
            }
            if let Some(v) = data.get("uid") {
                let uid = uint(Some(v)).filter(|&n| n <= u64::from(u32::MAX)).ok_or(BAD)?;
                fact.insert("uid".into(), Value::from(uid));
            }
        }
        "proc_ld_preload" => {
            let state = data
                .get("state")
                .and_then(Value::as_str)
                .filter(|s| matches!(*s, "present" | "symlink" | "oversize" | "unreadable"))
                .ok_or(BAD)?;
            fact.insert("state".into(), Value::from(state));
            if let Some(v) = data.get("sha256") {
                let h = v.as_str().filter(|s| sha256_hex_ok(s)).ok_or(BAD)?;
                fact.insert("sha256".into(), Value::from(h));
            } else if state == "present" {
                return Err(BAD);
            }
            if let Some(v) = data.get("size_bytes") {
                fact.insert("size_bytes".into(), Value::from(uint(Some(v)).ok_or(BAD)?));
            }
            if let Some(v) = data.get("entry_count") {
                let n = uint(Some(v)).filter(|&n| n <= 16_384).ok_or(BAD)?;
                fact.insert("entry_count".into(), Value::from(n));
            }
        }
        "proc_kernel_module_new" => {
            let module = data.get("module").and_then(Value::as_str).filter(|m| label_ok(m, 64)).ok_or(BAD)?;
            fact.insert("module".into(), Value::from(module));
        }
        _ => return Err(BAD),
    }
    Ok(Body {
        location: PROC_WATCH_DECODER.into(),
        full_log: None,
        predecoder: None,
        decoder: (PROC_WATCH_DECODER, false),
        data: Map::from([("proc_watch".to_owned(), Value::Object(fact))]),
        syscheck: None,
    })
}

/// Typed validator for `[persistence_watch]` alerts (`Source::Fim`, `Route::Alert`).
pub(super) fn persistence_watch(data: &Map) -> Result<Body, &'static str> {
    const BAD: &str = "persistence_watch_shape";
    let kind = data.get("kind").and_then(Value::as_str).filter(|k| PERSISTENCE_WATCH_KINDS.contains(k)).ok_or(BAD)?;
    let category =
        data.get("category").and_then(Value::as_str).filter(|c| PERSISTENCE_CATEGORIES.contains(c)).ok_or(BAD)?;
    let action = data
        .get("action")
        .and_then(Value::as_str)
        .filter(|a| matches!(*a, "added" | "modified" | "removed"))
        .ok_or(BAD)?;
    let path = data.get("path").and_then(Value::as_str).filter(|p| p.starts_with('/') && text_ok(p, 256)).ok_or(BAD)?;
    let entry_type = data
        .get("entry_type")
        .and_then(Value::as_str)
        .filter(|t| matches!(*t, "file" | "symlink" | "oversize_file"))
        .ok_or(BAD)?;
    let mut fact = Map::from([
        ("kind".to_owned(), Value::from(kind)),
        ("category".to_owned(), Value::from(category)),
        ("action".to_owned(), Value::from(action)),
        ("path".to_owned(), Value::from(path)),
        ("entry_type".to_owned(), Value::from(entry_type)),
    ]);
    for hash_key in ["prev_sha256", "new_sha256"] {
        if let Some(v) = data.get(hash_key) {
            let h = v.as_str().filter(|s| sha256_hex_ok(s)).ok_or(BAD)?;
            fact.insert(hash_key.into(), Value::from(h));
        }
    }
    if let Some(v) = data.get("mode") {
        let mode = v.as_str().filter(|m| octal_mode_ok(m)).ok_or(BAD)?;
        fact.insert("mode".into(), Value::from(mode));
    }
    if let Some(v) = data.get("uid") {
        let uid = uint(Some(v)).filter(|&n| n <= u64::from(u32::MAX)).ok_or(BAD)?;
        fact.insert("uid".into(), Value::from(uid));
    }
    Ok(Body {
        location: PERSISTENCE_WATCH_DECODER.into(),
        full_log: None,
        predecoder: None,
        decoder: (PERSISTENCE_WATCH_DECODER, false),
        data: Map::from([("persistence_watch".to_owned(), Value::Object(fact))]),
        syscheck: None,
    })
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod proc_persistence_tests {
    use super::*;

    #[test]
    fn validates_proc_watch_and_persistence_watch_shapes() {
        let memfd = Map::from([
            ("kind".into(), Value::from("proc_memfd_exec")),
            ("pid".into(), Value::from(4242u64)),
            ("exe".into(), Value::from("/memfd:stage (deleted)")),
            ("comm".into(), Value::from("python3")),
            ("uid".into(), Value::from(1000u64)),
        ]);
        let b = proc_watch(&memfd).expect("valid memfd");
        assert_eq!(b.decoder.0, PROC_WATCH_DECODER);

        let bad_ld =
            Map::from([("kind".into(), Value::from("proc_ld_preload")), ("state".into(), Value::from("present"))]);
        assert_eq!(proc_watch(&bad_ld).err(), Some("proc_watch_shape"));

        let good_ld = Map::from([
            ("kind".into(), Value::from("proc_ld_preload")),
            ("state".into(), Value::from("present")),
            ("sha256".into(), Value::from("a".repeat(64))),
            ("size_bytes".into(), Value::from(16u64)),
            ("entry_count".into(), Value::from(1u64)),
        ]);
        assert!(proc_watch(&good_ld).is_ok());

        let persist = Map::from([
            ("kind".into(), Value::from("persistence_change")),
            ("category".into(), Value::from("systemd_generator")),
            ("action".into(), Value::from("added")),
            ("path".into(), Value::from("/etc/systemd/system-generators/evil-gen")),
            ("entry_type".into(), Value::from("file")),
            ("new_sha256".into(), Value::from("b".repeat(64))),
            ("mode".into(), Value::from("0755")),
            ("uid".into(), Value::from(0u64)),
        ]);
        let pb = persistence_watch(&persist).expect("valid persistence_change");
        assert_eq!(pb.decoder.0, PERSISTENCE_WATCH_DECODER);

        let bad_persist = Map::from([
            ("kind".into(), Value::from("persistence_change")),
            ("category".into(), Value::from("unknown_cat")),
            ("action".into(), Value::from("added")),
            ("path".into(), Value::from("/etc/foo")),
            ("entry_type".into(), Value::from("file")),
        ]);
        assert_eq!(persistence_watch(&bad_persist).err(), Some("persistence_watch_shape"));
    }
}
