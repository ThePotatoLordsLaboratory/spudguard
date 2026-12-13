//! Canary facts the sensor builds itself (`spud-agent/docs/CANARY.md`): a honeyfile touched
//! (`canary_kind = "honeyfile_touch"`) or a decoy port connected to
//! (`canary_kind = "decoy_port_connect"`). A canary event without a `canary_kind` is the older
//! sequence canary and stays evidence only (`canary`).
//!
//! Each becomes a record with decoder [`DECODER`] and flat text members in `data.canary`; a
//! connection also gives `srcip` and `dstip`. Exactly the members the sensor writes are
//! accepted, each within the sensor's bounds and consistent with the others; anything else (a
//! member this build does not know included, so nothing like a path, a message or a payload can
//! ride along) makes the record evidence only, `canary_shape`.
//!
//! A benign touch (a declared backup, indexer, antivirus or known peer, or SpudGuard itself)
//! is always retain-only: it is evidence (`canary_benign_excluded`), never a candidate. A
//! record that claims to be both benign and an alert is refused as misshapen.
use super::Body;
use spud_proto::{Map, Value};
use std::net::IpAddr;

/// `decoder.name` and `location` of a canary record.
pub const DECODER: &str = "spud-canary";
/// The kinds accepted.
pub const KINDS: [&str; 2] = ["honeyfile_touch", "decoy_port_connect"];
/// What can have been done to a honeyfile.
pub const TOUCHES: [&str; 7] = ["open", "attrib", "other", "modify", "rename", "replaced", "unlink"];
/// Why a touch is benign.
pub const EXCLUSIONS: [&str; 7] =
    ["backup", "indexer", "antivirus", "monitoring", "maintenance", "spud_agent", "spud_rootwatch"];

const BAD: &str = "canary_shape";
const HONEYFILE_MEMBERS: [&str; 11] = [
    "canary_kind",
    "canary_id",
    "label",
    "touch",
    "observer",
    "actor",
    "success",
    "benign_excluded",
    "exclusion",
    "suppressed_before",
    "occurrence",
];
const DECOY_MEMBERS: [&str; 12] = [
    "canary_kind",
    "canary_id",
    "label",
    "srcip",
    "srcport",
    "dstip",
    "dstport",
    "connections",
    "benign_excluded",
    "exclusion",
    "suppressed_before",
    "occurrence",
];
const ACTOR_MEMBERS: [&str; 6] = ["exe", "comm", "pid", "uid", "euid", "auid"];

/// Exactly `keys`.
fn exact(m: &Map, keys: &[&str]) -> Result<(), &'static str> {
    if m.len() == keys.len() && keys.iter().all(|k| m.contains_key(*k)) { Ok(()) } else { Err(BAD) }
}

fn text<'a>(m: &'a Map, key: &str, ok: impl Fn(&str) -> bool) -> Result<&'a str, &'static str> {
    m.get(key).and_then(Value::as_str).filter(|s| ok(s)).ok_or(BAD)
}

/// `null`, or a string `ok` accepts.
fn opt_text<'a>(m: &'a Map, key: &str, ok: impl Fn(&str) -> bool) -> Result<Option<&'a str>, &'static str> {
    match m.get(key) {
        Some(Value::Null) => Ok(None),
        Some(Value::String(s)) if ok(s) => Ok(Some(s)),
        _ => Err(BAD),
    }
}

fn boolean(m: &Map, key: &str) -> Result<bool, &'static str> {
    m.get(key).and_then(Value::as_bool).ok_or(BAD)
}

fn integer(v: Option<&Value>, low: i64, high: i64) -> Result<i64, &'static str> {
    v.and_then(super::integer).filter(|n| (low..=high).contains(n)).ok_or(BAD)
}

fn label(max: usize) -> impl Fn(&str) -> bool {
    move |s| {
        (1..=max).contains(&s.len()) && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
    }
}

/// Printable ASCII (the sensor makes a program's own text that).
fn printable(max: usize) -> impl Fn(&str) -> bool {
    move |s| (1..=max).contains(&s.len()) && s.bytes().all(|b| (0x20..=0x7e).contains(&b))
}

/// An address in canonical form.
fn address(m: &Map, key: &str) -> Result<IpAddr, &'static str> {
    let s = m.get(key).and_then(Value::as_str).ok_or(BAD)?;
    let ip = crate::netaddr::parse_ip(s).ok_or(BAD)?;
    if ip.to_string() == s { Ok(ip) } else { Err(BAD) }
}

/// Where a decoy may listen (as the sensor's own guard): loopback, RFC 1918, RFC 6598 or IPv6
/// unique local.
fn internal(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(a) => {
            let [first, second, ..] = a.octets();
            a.is_loopback() || a.is_private() || (first == 100 && second & 0xc0 == 64)
        }
        IpAddr::V6(a) => {
            let [first, ..] = a.octets();
            a.is_loopback() || first & 0xfe == 0xfc
        }
    }
}

/// An address something can connect from. (A public one is possible, and worth a case: the
/// sensor reports it and closes the port.)
fn peer(ip: IpAddr) -> bool {
    let special = match ip {
        IpAddr::V4(a) => a.is_broadcast() || a.octets().first() == Some(&0),
        IpAddr::V6(a) => a.to_ipv4_mapped().is_some(),
    };
    !special && !ip.is_unspecified() && !ip.is_multicast()
}

fn flag(b: bool) -> Value {
    Value::from(if b { "true" } else { "false" })
}

/// A canary event, as routed.
pub(super) fn canary(data: &Map, route: &str) -> Result<Body, &'static str> {
    if !data.contains_key("canary_kind") {
        return Err("canary");
    }
    let kind = text(data, "canary_kind", |k| KINDS.contains(&k))?;
    let benign = boolean(data, "benign_excluded")?;
    let exclusion = opt_text(data, "exclusion", |e| EXCLUSIONS.contains(&e))?;
    let suppressed = integer(data.get("suppressed_before"), 0, i64::MAX)?;
    // Identity of the occurrence; checked, and not carried (the event id covers it).
    text(data, "occurrence", |s| (1..=160).contains(&s.len()) && s.bytes().all(|b| b.is_ascii_graphic()))?;
    if benign != exclusion.is_some() {
        return Err(BAD);
    }
    let mut fact = Map::from([
        ("kind".to_owned(), Value::from(kind)),
        ("canary_id".to_owned(), Value::from(text(data, "canary_id", label(48))?)),
        ("label".to_owned(), Value::from(text(data, "label", label(32))?)),
        ("benign_excluded".to_owned(), flag(benign)),
        ("suppressed_before".to_owned(), Value::from(suppressed.to_string())),
    ]);
    let mut out = Map::new();
    if kind == "honeyfile_touch" {
        honeyfile(data, benign, &mut fact)?;
    } else {
        decoy(data, &mut fact, &mut out)?;
    }
    match (benign, route) {
        (true, "retain_only") => return Err("canary_benign_excluded"),
        (true, _) => return Err(BAD),
        (false, "retain_only") => return Err("retain_only_route"),
        (false, _) => {}
    }
    out.insert("canary".into(), Value::Object(fact));
    Ok(Body {
        location: DECODER.into(),
        full_log: None,
        predecoder: None,
        decoder: (DECODER, false),
        data: out,
        syscheck: None,
    })
}

fn honeyfile(data: &Map, benign: bool, fact: &mut Map) -> Result<(), &'static str> {
    exact(data, &HONEYFILE_MEMBERS)?;
    let touch = text(data, "touch", |t| TOUCHES.contains(&t))?;
    let observer = text(data, "observer", |o| matches!(o, "audit" | "inotify"))?;
    let success = match data.get("success") {
        Some(Value::Null) => None,
        Some(Value::Bool(b)) => Some(*b),
        _ => return Err(BAD),
    };
    // inotify names nobody and is never asked about reads; only a read by a named program can
    // be benign.
    match (observer, data.get("actor")) {
        ("inotify", Some(Value::Null)) if !benign && success.is_none() && !matches!(touch, "open" | "other") => {}
        ("audit", Some(Value::Object(a))) if touch != "replaced" && (!benign || touch == "open") => {
            exact(a, &ACTOR_MEMBERS)?;
            let exe = opt_text(a, "exe", printable(256))?;
            if benign && exe.is_none() {
                return Err(BAD);
            }
            for (member, value) in [("exe", exe), ("command", opt_text(a, "comm", printable(32))?)] {
                if let Some(v) = value {
                    fact.insert(member.into(), Value::from(v));
                }
            }
            for key in ["pid", "uid", "euid", "auid"] {
                match a.get(key) {
                    Some(Value::Null) => {}
                    v => {
                        fact.insert(key.into(), Value::from(integer(v, 0, i64::from(u32::MAX))?.to_string()));
                    }
                }
            }
        }
        _ => return Err(BAD),
    }
    fact.insert("touch".into(), Value::from(touch));
    fact.insert("observer".into(), Value::from(observer));
    if let Some(s) = success {
        fact.insert("success".into(), flag(s));
    }
    Ok(())
}

fn decoy(data: &Map, fact: &mut Map, out: &mut Map) -> Result<(), &'static str> {
    exact(data, &DECOY_MEMBERS)?;
    let (src, dst) = (address(data, "srcip")?, address(data, "dstip")?);
    if !peer(src) || !internal(dst) || src.is_ipv4() != dst.is_ipv4() {
        return Err(BAD);
    }
    for key in ["srcport", "dstport"] {
        fact.insert(key.into(), Value::from(integer(data.get(key), 1, 65_535)?.to_string()));
    }
    let n = integer(data.get("connections"), 1, i64::from(u32::MAX))?;
    fact.insert("connections".into(), Value::from(n.to_string()));
    out.insert("srcip".into(), Value::from(src.to_string()));
    out.insert("dstip".into(), Value::from(dst.to_string()));
    Ok(())
}
