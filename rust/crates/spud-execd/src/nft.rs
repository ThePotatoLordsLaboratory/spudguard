//! Element-only nft CLI adapter. No process is launched here: transport is injected.
//! Static installation is separate. A qualified normalized dump hash is local trust.
use crate::{
    bridge::{Batch, NftRunner},
    cmd::{CommandBackend, CommandSpec, Program},
};
use spud_proto::{Rejected, Sha256Hex, Value};
use spud_response::{allowance::Element, deadline::EffectAuthority};
use std::collections::{BTreeMap, BTreeSet};
pub const STATIC_TEXT: &str = include_str!("bridge_assets/static.nft");
pub const STATIC_TEXT_SHA256: &str = "019a1e6b8b241eb436ba5384b2297666f02b1a859186ce8d33a20fd5e1b1d4b8";
const PREFIX: &str = "bridge spudguard_contain";
const NAMES: &[&str] = &[
    "q_out",
    "q_in",
    "id_mac",
    "id_ip4",
    "id_arp",
    "id_ip4_in",
    "id_arp_in",
    "routed_mac",
    "arp_out",
    "arp_in",
    "init_out4",
    "reply_out4",
    "init_in4",
    "reply_in4",
    "dhcp_out",
    "dhcp_gateway",
    "dhcp_in",
];
fn bad() -> Rejected {
    Rejected::new("nft_schema_unsupported")
}
fn obj(v: &Value) -> Result<&BTreeMap<String, Value>, Rejected> {
    v.as_object().ok_or_else(bad)
}
fn string<'a>(v: &'a Value, key: &str) -> Result<&'a str, Rejected> {
    v.get(key).and_then(Value::as_str).ok_or_else(bad)
}
fn array(v: &Value) -> Result<&Vec<Value>, Rejected> {
    v.as_array().ok_or_else(bad)
}
fn fields(v: &Value, allowed: &[&str]) -> Result<(), Rejected> {
    if obj(v)?.keys().any(|k| !allowed.contains(&k.as_str())) {
        return Err(bad());
    }
    Ok(())
}
fn value(s: &str) -> Value {
    Value::from(s)
}
fn concat(parts: &[String]) -> Value {
    if let [one] = parts {
        value(one)
    } else {
        Value::Object(spud_proto::map_of([("concat", Value::Array(parts.iter().map(|s| value(s)).collect()))]))
    }
}
#[derive(Clone, Debug, PartialEq)]
pub struct Member {
    pub container: &'static str,
    pub key: Value,
    pub verdict: Option<&'static str>,
}
impl Member {
    pub(crate) fn text_key(&self) -> Result<String, Rejected> {
        let values = if let Some(a) = self.key.get("concat") { array(a)?.clone() } else { vec![self.key.clone()] };
        let mut parts = Vec::new();
        for (i, v) in values.iter().enumerate() {
            let s = v.as_str().ok_or_else(bad)?;
            // All values originate in typed target/compiled allowances; still refuse metacharacters.
            if s.is_empty() || !s.bytes().all(|b| b.is_ascii_alphanumeric() || b".:".contains(&b)) {
                return Err(bad());
            }
            parts.push(if i == 0 { format!("\"{s}\"") } else { s.into() });
        }
        Ok(parts.join(" . "))
    }
}
pub fn members(batch: &Batch) -> Result<Vec<Member>, Rejected> {
    let gateway = batch.gateway_mac()?;
    let mut out = Vec::new();
    for (port, mac, ip) in batch.pins() {
        let p = port.as_str().to_owned();
        let mut add = |container, tail: Vec<String>, verdict| {
            let mut parts = vec![p.clone()];
            parts.extend(tail);
            out.push(Member { container, key: concat(&parts), verdict });
        };
        add("q_out", vec![], Some("restrict_out"));
        add("q_in", vec![], Some("restrict_in"));
        add("id_mac", vec![mac.clone()], None);
        for name in ["id_ip4", "id_ip4_in", "id_arp_in"] {
            add(name, vec![ip.to_string()], None);
        }
        add("id_arp", vec![mac.clone(), ip.to_string()], None);
        add("routed_mac", vec![gateway.into()], None);
        for e in &batch.allowances().elements {
            match *e {
                Element::ArpOut(a) => add("arp_out", vec![a.to_string()], None),
                Element::ArpIn(a) => add("arp_in", vec![a.to_string()], None),
                Element::InitOut4 { daddr, proto, dport } => {
                    add("init_out4", vec![daddr.to_string(), proto.as_str().into(), dport.to_string()], None)
                }
                Element::ReplyOut4 { daddr, proto, sport } => {
                    add("reply_out4", vec![daddr.to_string(), proto.as_str().into(), sport.to_string()], None)
                }
                Element::InitIn4 { saddr, proto, dport } => {
                    add("init_in4", vec![saddr.to_string(), proto.as_str().into(), dport.to_string()], None)
                }
                Element::ReplyIn4 { saddr, proto, sport } => {
                    add("reply_in4", vec![saddr.to_string(), proto.as_str().into(), sport.to_string()], None)
                }
                Element::Dhcp { gateway: ip } => {
                    add("dhcp_out", vec![], None);
                    add("dhcp_gateway", vec![ip.to_string()], None);
                    add("dhcp_in", vec![gateway.into(), ip.to_string()], None);
                }
            }
        }
    }
    Ok(out)
}
/// Every member, including helper pins, is destroyed then added in ONE transaction.
/// Removal takes the original complete plan and never depends on a live identity.
pub fn render(batch: &Batch, seconds: Option<u32>) -> Result<Vec<u8>, Rejected> {
    let mut out = String::new();
    if seconds == Some(0) {
        return Err(Rejected::new("lease_expired"));
    }
    for m in members(batch)? {
        let key = m.text_key()?;
        out.push_str(&format!("destroy element {PREFIX} {} {{ {key} }}\n", m.container));
        if let Some(s) = seconds {
            let verdict = m.verdict.map(|v| format!(" : jump {v}")).unwrap_or_default();
            out.push_str(&format!("add element {PREFIX} {} {{ {key} timeout {s}s{verdict} }}\n", m.container));
        }
    }
    Ok(out.into_bytes())
}
fn container_type(name: &str) -> Value {
    let fields: &[&str] = match name {
        "q_out" | "q_in" | "dhcp_out" | "dhcp_rate" | "tel_rate" => &["ifname"],
        "id_mac" | "routed_mac" => &["ifname", "ether_addr"],
        "id_arp" | "dhcp_in" => &["ifname", "ether_addr", "ipv4_addr"],
        "init_out4" | "reply_out4" | "init_in4" | "reply_in4" => &["ifname", "ipv4_addr", "inet_proto", "inet_service"],
        _ => &["ifname", "ipv4_addr"],
    };
    if let [one] = fields { value(one) } else { Value::Array(fields.iter().map(|s| value(s)).collect()) }
}
fn normalize_key(mut key: Value) -> Result<Value, Rejected> {
    if let Value::Object(ref mut o) = key
        && let Some(Value::Array(parts)) = o.get_mut("concat")
        && parts.len() == 4
    {
        if let Some(port) = parts.get_mut(3)
            && let Some(n) = port.as_u64()
        {
            *port = Value::from(n.to_string());
        }
        if let Some(proto) = parts.get_mut(2)
            && proto.as_u64() == Some(6)
        {
            *proto = Value::from("tcp");
        }
    }
    Ok(key)
}
fn validate_key(name: &str, key: &Value) -> Result<(), Rejected> {
    let parts = if let Some(c) = key.get("concat") {
        fields(key, &["concat"])?;
        array(c)?.clone()
    } else {
        vec![key.clone()]
    };
    let expected = match name {
        "q_out" | "q_in" | "dhcp_out" | "dhcp_rate" | "tel_rate" => 1,
        "id_arp" | "dhcp_in" => 3,
        "init_out4" | "reply_out4" | "init_in4" | "reply_in4" => 4,
        _ => 2,
    };
    if parts.len() != expected {
        return Err(bad());
    }
    let port = parts.first().and_then(Value::as_str).ok_or_else(bad)?;
    let suffix = port.strip_prefix("tap").or_else(|| port.strip_prefix("veth")).ok_or_else(bad)?;
    let (vmid, index) = suffix.split_once('i').ok_or_else(bad)?;
    if port.len() > 15
        || vmid.is_empty()
        || index.is_empty()
        || !vmid.bytes().chain(index.bytes()).all(|b| b.is_ascii_digit())
    {
        return Err(bad());
    }
    for (i, p) in parts.iter().enumerate().skip(1) {
        let s = p.as_str().ok_or_else(bad)?;
        if expected == 4 && i == 2 {
            if s != "tcp" {
                return Err(bad());
            }
        } else if expected == 4 && i == 3 {
            if s.parse::<u16>().ok().is_none_or(|n| n == 0) {
                return Err(bad());
            }
        } else if ["id_mac", "routed_mac", "id_arp", "dhcp_in"].contains(&name) && i == 1 {
            let bytes: Vec<_> = s.split(':').collect();
            if bytes.len() != 6 || bytes.iter().any(|b| b.len() != 2 || u8::from_str_radix(b, 16).is_err()) {
                return Err(bad());
            }
        } else if s.parse::<std::net::Ipv4Addr>().is_err() {
            return Err(bad());
        }
    }
    Ok(())
}
#[derive(Debug)]
pub struct Observed {
    pub key: Value,
    pub verdict: Option<String>,
    pub timeout: u32,
    pub expires: u32,
}
#[derive(Debug)]
pub struct Dump {
    pub static_digest: Sha256Hex,
    pub elements: BTreeMap<String, Vec<Observed>>,
}
/// Packet-created meter state captured with libnftables 1.1.3 and nft 1.1.7.
#[derive(Debug, PartialEq, Eq)]
pub struct MeterElement {
    pub port: String,
    pub expires: u32,
}
fn meter_element(name: &str, e: &Value) -> Result<MeterElement, Rejected> {
    fields(e, &["elem"])?;
    let timed = e.get("elem").ok_or_else(bad)?;
    fields(timed, &["val", "expires", "limit"])?;
    let key = timed.get("val").ok_or_else(bad)?;
    validate_key(name, key)?;
    let expires = timed.get("expires").and_then(Value::as_u64).ok_or_else(bad)?;
    let limit = timed.get("limit").ok_or_else(bad)?;
    let expected = match name {
        "dhcp_rate" => {
            spud_proto::strict::parse(br#"{"rate":4,"burst":4,"per":"hour"}"#, &spud_proto::strict::Limits::MANIFEST)
        }
        "tel_rate" => spud_proto::strict::parse(
            br#"{"rate":256,"burst":0,"per":"second","rate_unit":"kbytes","burst_unit":"bytes"}"#,
            &spud_proto::strict::Limits::MANIFEST,
        ),
        _ => return Err(bad()),
    }
    .map_err(|_| bad())?;
    if *limit != expected || expires > if name == "dhcp_rate" { 7200 } else { 600 } {
        return Err(bad());
    }
    Ok(MeterElement {
        port: key.as_str().ok_or_else(bad)?.to_owned(),
        expires: u32::try_from(expires).map_err(|_| bad())?,
    })
}
/// Decode the captured single-set query without treating it as a complete static dump.
pub fn decode_meter(raw: &[u8]) -> Result<Vec<MeterElement>, Rejected> {
    let root = crate::bridge::parse_readback(raw)?;
    fields(&root, &["nftables"])?;
    let es = array(root.get("nftables").ok_or_else(bad)?)?;
    if es.len() != 2 {
        return Err(bad());
    }
    let meta = es.first().and_then(|e| e.get("metainfo")).ok_or_else(bad)?;
    fields(es.first().ok_or_else(bad)?, &["metainfo"])?;
    fields(meta, &["version", "release_name", "json_schema_version"])?;
    if meta.get("json_schema_version").and_then(Value::as_u64) != Some(1) {
        return Err(bad());
    }
    let entry = es.get(1).ok_or_else(bad)?;
    fields(entry, &["set"])?;
    let v = entry.get("set").ok_or_else(bad)?;
    fields(v, &["family", "name", "table", "type", "handle", "size", "count", "flags", "timeout", "elem"])?;
    let name = string(v, "name")?;
    meter_declaration(v, name)?;
    let elements = array(v.get("elem").ok_or_else(bad)?)?;
    // 1.1.3 omits count; 1.1.7 emits it. When present it must agree.
    if v.get("count").is_some_and(|n| n.as_u64() != Some(elements.len() as u64)) {
        return Err(bad());
    }
    let mut seen = BTreeSet::new();
    elements
        .iter()
        .map(|e| {
            let m = meter_element(name, e)?;
            if !seen.insert(m.port.clone()) {
                return Err(bad());
            }
            Ok(m)
        })
        .collect()
}
fn meter_declaration(v: &Value, name: &str) -> Result<(), Rejected> {
    let timeout = match name {
        "dhcp_rate" => 7200,
        "tel_rate" => 600,
        _ => return Err(bad()),
    };
    if string(v, "family")? != "bridge"
        || string(v, "table")? != "spudguard_contain"
        || v.get("type") != Some(&value("ifname"))
        || v.get("size").and_then(Value::as_u64) != Some(65535)
        || v.get("timeout").and_then(Value::as_u64) != Some(timeout)
        || v.get("flags") != Some(&Value::Array(vec![value("timeout"), value("dynamic")]))
        || v.get("handle").and_then(Value::as_u64).is_none()
    {
        return Err(bad());
    }
    Ok(())
}
/// Strict schema subset. Unknown functional fields fail closed, never hash away.
pub fn decode(raw: &[u8]) -> Result<Dump, Rejected> {
    let root = crate::bridge::parse_readback(raw)?;
    fields(&root, &["nftables"])?;
    let entries = array(root.get("nftables").ok_or_else(bad)?)?;
    let mut statics = Vec::new();
    let mut elements = BTreeMap::new();
    let mut names = BTreeSet::new();
    let mut table = false;
    let mut meta = false;
    let mut hooks = BTreeSet::new();
    for entry in entries {
        let o = obj(entry)?;
        if o.len() != 1 {
            return Err(bad());
        }
        let (kind, v) = o.iter().next().ok_or_else(bad)?;
        if kind == "metainfo" {
            fields(v, &["version", "release_name", "json_schema_version"])?;
            if meta || v.get("json_schema_version").and_then(Value::as_u64) != Some(1) {
                return Err(bad());
            }
            meta = true;
            continue;
        }
        if string(v, "family")? != "bridge" {
            return Err(bad());
        }
        if kind == "table" {
            fields(v, &["family", "name", "handle"])?;
            if table || string(v, "name")? != "spudguard_contain" {
                return Err(bad());
            }
            table = true;
        } else {
            if string(v, "table")? != "spudguard_contain" {
                return Err(bad());
            }
            match kind.as_str() {
                "chain" => {
                    fields(v, &["family", "table", "name", "handle", "type", "hook", "prio", "policy"])?;
                    let name = string(v, "name")?;
                    if ["pre", "post"].contains(&name) {
                        let hook = if name == "pre" { "prerouting" } else { "postrouting" };
                        if string(v, "hook")? != hook
                            || string(v, "type")? != "filter"
                            || string(v, "policy")? != "accept"
                            || v.get("prio").and_then(Value::as_i64) != Some(-250)
                            || !hooks.insert(name.to_owned())
                        {
                            return Err(bad());
                        }
                    } else if v.get("hook").is_some() {
                        return Err(bad());
                    }
                }
                "rule" => {
                    fields(v, &["family", "table", "chain", "handle", "expr", "comment"])?;
                    array(v.get("expr").ok_or_else(bad)?)?;
                }
                "set" | "map" => {
                    fields(
                        v,
                        &[
                            "family",
                            "table",
                            "name",
                            "handle",
                            "type",
                            "map",
                            "flags",
                            "elem",
                            "timeout",
                            "size",
                            "policy",
                            "gc-interval",
                            "count",
                        ],
                    )?;
                    let name = string(v, "name")?;
                    if !NAMES.contains(&name) && !["dhcp_rate", "tel_rate"].contains(&name)
                        || !names.insert(name.to_owned())
                    {
                        return Err(bad());
                    }
                    if v.get("type") != Some(&container_type(name)) {
                        return Err(bad());
                    }
                    let is_map = ["q_out", "q_in"].contains(&name);
                    if (kind == "map") != is_map
                        || is_map && v.get("map") != Some(&value("verdict"))
                        || !is_map && v.get("map").is_some()
                    {
                        return Err(bad());
                    }
                    let meter = ["dhcp_rate", "tel_rate"].contains(&name);
                    if !meter && (v.get("timeout").is_some() || v.get("gc-interval").is_some()) {
                        return Err(bad());
                    }
                    let flags = array(v.get("flags").ok_or_else(bad)?)?;
                    if flags.len() != if meter { 2 } else { 1 }
                        || flags.iter().any(|f| f != &value("timeout") && !(meter && f == &value("dynamic")))
                    {
                        return Err(bad());
                    }
                    if !flags.contains(&value("timeout")) {
                        return Err(bad());
                    }
                    if meter {
                        meter_declaration(v, name)?;
                    } else if v.get("count").is_some() {
                        return Err(bad());
                    }
                    let mut observed = Vec::new();
                    if let Some(es) = v.get("elem") {
                        for e in array(es)? {
                            if meter {
                                let m = meter_element(name, e)?;
                                observed.push(Observed {
                                    key: value(&m.port),
                                    verdict: None,
                                    timeout: if name == "dhcp_rate" { 7200 } else { 600 },
                                    expires: m.expires,
                                });
                                continue;
                            }
                            let (key, verdict) = if kind == "map" {
                                let pair = array(e)?;
                                if pair.len() != 2 {
                                    return Err(bad());
                                }
                                let jump = pair.get(1).and_then(|v| v.get("jump")).ok_or_else(bad)?;
                                fields(jump, &["target"])?;
                                fields(pair.get(1).ok_or_else(bad)?, &["jump"])?;
                                (pair.first().ok_or_else(bad)?, Some(string(jump, "target")?.to_owned()))
                            } else {
                                (e, None)
                            };
                            fields(key, &["elem"])?;
                            let timed = key.get("elem").ok_or_else(bad)?;
                            fields(timed, &["val", "timeout", "expires"])?;
                            let key = normalize_key(timed.get("val").ok_or_else(bad)?.clone())?;
                            validate_key(name, &key)?;
                            let timer = |k| {
                                timed.get(k).and_then(Value::as_u64).and_then(|n| u32::try_from(n).ok()).ok_or_else(bad)
                            };
                            let timeout = timer("timeout")?;
                            let expires = timer("expires")?;
                            if timeout == 0 || timeout > 3600 || expires > timeout {
                                return Err(bad());
                            }
                            observed.push(Observed { key, verdict, timeout, expires });
                        }
                    }
                    if let Some(count) = v.get("count")
                        && count.as_u64() != Some(observed.len() as u64)
                    {
                        return Err(bad());
                    }
                    let mut keys = BTreeSet::new();
                    for e in &observed {
                        if !keys.insert(spud_proto::canonical(&e.key).map_err(|_| bad())?) {
                            return Err(bad());
                        }
                    }
                    elements.insert(name.to_owned(), observed);
                }
                _ => return Err(bad()),
            }
        }
        let mut normalized = obj(v)?.clone();
        normalized.remove("handle");
        normalized.remove("elem");
        normalized.remove("count");
        if let Some(h) = v.get("handle")
            && h.as_u64().is_none()
        {
            return Err(bad());
        }
        statics.push(Value::Object(spud_proto::map_of([(kind.as_str(), Value::Object(normalized))])));
    }
    if hooks.len() != 2 || !meta || !table || NAMES.iter().any(|n| !names.contains(*n)) {
        return Err(Rejected::new("static_table_missing"));
    }
    // Rules retain relative order; declarations retain dump order (the qualified pin uses this form).
    Ok(Dump { static_digest: spud_proto::digest::digest_value(&Value::Array(statics)), elements })
}
/// The port an element's key starts with.
fn port_of(key: &Value) -> Option<&str> {
    key.as_str().or_else(|| key.get("concat").and_then(Value::as_array).and_then(|a| a.first()).and_then(Value::as_str))
}
/// The removal of these members.
fn destroy(members: &[Member]) -> Result<Vec<u8>, Rejected> {
    let mut text = String::new();
    for m in members {
        text.push_str(&format!("destroy element {PREFIX} {} {{ {} }}\n", m.container, m.text_key()?));
    }
    Ok(text.into_bytes())
}
impl Dump {
    /// Whether nothing at all is left on the ports these members are for.
    fn clear_of(&self, members: &[Member]) -> Result<bool, Rejected> {
        let ports = members.iter().map(|m| port_of(&m.key).ok_or_else(bad)).collect::<Result<BTreeSet<_>, _>>()?;
        if ports.is_empty() {
            return Err(bad());
        }
        for name in NAMES {
            let actual = self.elements.get(*name).ok_or_else(bad)?;
            if actual.iter().any(|e| port_of(&e.key).is_some_and(|p| ports.contains(p))) {
                return Ok(false);
            }
        }
        Ok(true)
    }
    pub fn matches(&self, batch: &Batch, maximum: u32, absent: bool) -> Result<bool, Rejected> {
        let desired = members(batch)?;
        for name in NAMES {
            let actual = self.elements.get(*name).ok_or_else(bad)?;
            let relevant: Vec<_> = actual
                .iter()
                .filter(|e| {
                    let p = e.key.as_str().or_else(|| {
                        e.key.get("concat").and_then(Value::as_array).and_then(|a| a.first()).and_then(Value::as_str)
                    });
                    p.is_some_and(|p| batch.ports().iter().any(|b| b.as_str() == p))
                })
                .collect();
            let expected: Vec<_> = desired.iter().filter(|m| m.container == *name).collect();
            if absent {
                if !relevant.is_empty() {
                    return Ok(false);
                }
                continue;
            }
            if relevant.len() != expected.len() {
                return Ok(false);
            }
            let mut seen = BTreeSet::new();
            for a in relevant {
                if !seen.insert(spud_proto::digest::digest_value(&a.key))
                    || a.expires == 0
                    || a.timeout > maximum
                    || a.expires > maximum
                    || !expected.iter().any(|e| e.key == a.key && e.verdict == a.verdict.as_deref())
                {
                    return Ok(false);
                }
            }
        }
        Ok(true)
    }
}
pub struct Runner<'a, B> {
    backend: B,
    static_pin: Sha256Hex,
    last_max: Option<u32>,
    clock: &'a dyn spud_response::deadline::AuthorityClock,
    expiry: Option<(i64, i64, String)>,
}
impl<'a, B: CommandBackend> Runner<'a, B> {
    /// Pin must be obtained from owner-controlled qualification, never from submitted JSON.
    pub fn new(backend: B, static_pin: Sha256Hex, clock: &'a dyn spud_response::deadline::AuthorityClock) -> Self {
        Self { backend, static_pin, last_max: None, clock, expiry: None }
    }
    /// Restore read-only verification bounds from original durable authority.
    /// This does not submit elements or extend a timer.
    pub fn restore_readback(&mut self, deadline: &spud_response::deadline::AuthorityDeadline) -> Result<(), Rejected> {
        deadline.validate()?;
        let (wall, boot, id) = deadline.expiry().ok_or(Rejected::new("restore_deadline"))?;
        self.expiry = Some((wall, boot, id.into()));
        self.last_max = Some(1800);
        Ok(())
    }
    pub fn backend(&self) -> &B {
        &self.backend
    }
    fn dump(&mut self) -> Result<Dump, Rejected> {
        let raw = self.backend.execute(&CommandSpec {
            program: Program::Nft,
            argv: ["-j", "list", "table", "bridge", "spudguard_contain"].map(String::from).to_vec(),
            stdin: vec![],
            timeout_ms: 2000,
            max_output: 1_048_576,
        })?;
        let dump = decode(&raw)?;
        if dump.static_digest != self.static_pin {
            return Err(Rejected::new("static_table_drift"));
        }
        Ok(dump)
    }
    fn submit(&mut self, stdin: Vec<u8>) -> Result<(), Rejected> {
        self.backend
            .execute(&CommandSpec {
                program: Program::Nft,
                argv: vec!["-f".into(), "-".into()],
                stdin,
                timeout_ms: 2000,
                max_output: 1_048_576,
            })
            .map(|_| ())
    }
}
/// The kernel timer ends a lease this close to its deadline: three seconds set at apply,
/// plus rounding. Only here may a missing rule be the expected end of the lease.
pub(crate) const KERNEL_MARGIN_MS: i64 = 5000;
impl<B: CommandBackend> NftRunner for Runner<'_, B> {
    fn apply(&mut self, batch: &Batch, authority: &mut EffectAuthority<'_>) -> Result<(), Rejected> {
        batch.require_activation()?;
        self.dump()?;
        // 2s bounded submission plus 1s JSON/tick margin; not a real-node qualification claim.
        let seconds = authority
            .remaining_seconds()?
            .ok_or(Rejected::new("bridge_profile_unsupported"))?
            .min(batch.seconds().ok_or_else(bad)?)
            .checked_sub(3)
            .filter(|s| *s > 0)
            .ok_or(Rejected::new("lease_too_short"))?;
        let point = authority.check()?;
        self.last_max = Some(seconds);
        // Upper bound includes the bounded 2s submission window, still below the admitted expiry.
        let delta = i64::from(seconds).checked_mul(1000).and_then(|d| d.checked_add(2000)).ok_or_else(bad)?;
        self.expiry = Some((
            point.wall_ms.checked_add(delta).ok_or_else(bad)?,
            point.boot_ms.checked_add(delta).ok_or_else(bad)?,
            point.boot_id,
        ));
        let text = render(batch, Some(seconds))?;
        let _ack = self.submit(text); // Any ACK outcome requires independent fresh readback, never blind replay.
        #[cfg(debug_assertions)]
        crate::failure::point("nft-commit-before-readback");
        authority.check()?;
        if !self.readback(batch)? {
            return Err(Rejected::new("nft_commit_uncertain"));
        }
        Ok(())
    }
    fn readback(&mut self, batch: &Batch) -> Result<bool, Rejected> {
        let max = self.last_max.ok_or(Rejected::new("nft_no_submission"))?;
        let before = self.clock.read_trusted()?;
        let dump = self.dump()?;
        let after = self.clock.read_trusted()?;
        let (wall, boot, id) = self.expiry.as_ref().ok_or_else(bad)?;
        if before.boot_id != *id
            || after.boot_id != *id
            || after.wall_ms < before.wall_ms
            || after.boot_ms < before.boot_ms
        {
            return Err(Rejected::new("effect_clock_changed"));
        }
        let remaining = (wall - after.wall_ms).min(boot - after.boot_ms);
        // Whole-second expires is a lower bound: reserve another second for its truncation.
        let allowed = u32::try_from(remaining / 1000).ok().and_then(|s| s.checked_sub(1)).unwrap_or(0);
        if !dump.matches(batch, max, false)? {
            return Ok(false);
        }
        for es in dump.elements.values() {
            for e in es {
                let p = e.key.as_str().or_else(|| {
                    e.key.get("concat").and_then(Value::as_array).and_then(|a| a.first()).and_then(Value::as_str)
                });
                if p.is_some_and(|p| batch.ports().iter().any(|b| b.as_str() == p)) && e.expires > allowed {
                    return Ok(false);
                }
            }
        }
        #[cfg(debug_assertions)]
        crate::failure::point("nft-readback-before-journal");
        Ok(true)
    }
    fn remove(&mut self, batch: &Batch) -> Result<(), Rejected> {
        self.dump()?;
        let _ack = self.submit(render(batch, None)?);
        #[cfg(debug_assertions)]
        crate::failure::point("nft-remove-commit-before-readback");
        if !self.dump()?.matches(batch, 3600, true)? {
            return Err(Rejected::new("nft_remove_uncertain"));
        }
        #[cfg(debug_assertions)]
        crate::failure::point("nft-remove-readback-before-journal");
        Ok(())
    }
    fn absent(&mut self, batch: &Batch) -> Result<bool, Rejected> {
        self.dump()?.matches(batch, 3600, true)
    }
    fn remove_saved(&mut self, members: &[Member]) -> Result<(), Rejected> {
        self.dump()?;
        let _ack = self.submit(destroy(members)?);
        #[cfg(debug_assertions)]
        crate::failure::point("nft-remove-commit-before-readback");
        if !self.dump()?.clear_of(members)? {
            return Err(Rejected::new("nft_remove_uncertain"));
        }
        #[cfg(debug_assertions)]
        crate::failure::point("nft-remove-readback-before-journal");
        Ok(())
    }
    fn saved_absent(&mut self, members: &[Member]) -> Result<bool, Rejected> {
        self.dump()?.clear_of(members)
    }
}

/// Cleanup ABI freezes the original typed keys; no allowance resolution on removal.
pub fn cleanup_snapshot(batch: &Batch) -> Result<Value, Rejected> {
    Ok(Value::Array(
        members(batch)?
            .into_iter()
            .map(|m| Value::Object(spud_proto::map_of([("container", value(m.container)), ("key", m.key)])))
            .collect(),
    ))
}
pub fn decode_cleanup(v: &Value) -> Result<Vec<Member>, Rejected> {
    let a = array(v)?;
    if a.is_empty() || a.len() > 1024 {
        return Err(bad());
    }
    let mut seen = BTreeSet::new();
    let mut result = Vec::new();
    for e in a {
        fields(e, &["container", "key"])?;
        if obj(e)?.len() != 2 {
            return Err(bad());
        }
        let name = string(e, "container")?;
        let container = NAMES.iter().copied().find(|n| *n == name).ok_or_else(bad)?;
        let key = e.get("key").ok_or_else(bad)?.clone();
        validate_key(name, &key)?;
        let m = Member { container, key, verdict: None };
        let encoded = m.text_key()?;
        if !seen.insert((container, encoded)) {
            return Err(bad());
        }
        result.push(m);
    }
    Ok(result)
}
impl<B: CommandBackend> Runner<'_, B> {
    /// Read-only absence proof for return to service; never recreates or removes keys.
    pub fn original_absent(&mut self, original: &[Member]) -> Result<bool, Rejected> {
        let dump = self.dump()?;
        Ok(!original.iter().any(|m| dump.elements.get(m.container).is_some_and(|es| es.iter().any(|e| e.key == m.key))))
    }
    /// Cleanup-only operation: every statement is a typed destroy; it cannot add gates.
    pub fn cleanup_original(&mut self, original: &[Member]) -> Result<(), Rejected> {
        self.dump()?;
        let _ack = self.submit(destroy(original)?);
        #[cfg(debug_assertions)]
        crate::failure::point("nft-cleanup-commit-before-readback");
        let dump = self.dump()?;
        for m in original {
            if dump.elements.get(m.container).is_some_and(|es| es.iter().any(|e| e.key == m.key)) {
                return Err(Rejected::new("recovery_pending"));
            }
        }
        #[cfg(debug_assertions)]
        crate::failure::point("nft-cleanup-readback-before-journal");
        Ok(())
    }
}
