//! Bounded multi-vendor firewall log parsers normalizing into a single canonical event shape:
//!
//! * **OPNsense / pfSense `filterlog` CSV** (IPv4 and IPv6, TCP/UDP/ICMP)
//! * **MikroTik RouterOS firewall syslog** (`in:<if> out:<if>, ... proto TCP|UDP|ICMP, src->dst`)
//! * **Linux `nftables` / `iptables` kernel log** (`IN=... OUT=... SRC=... DST=... PROTO=...`)
//!
//! All input is treated as untrusted text under a strict 4 KiB line limit; no raw free-text
//! payloads or unvalidated strings are carried into normalized output.

use spud_proto::{Map, Rejected, Value};
use std::net::IpAddr;

/// Canonical schema tag for normalized firewall log events.
pub const FIREWALL_LOG_SCHEMA: &str = "spudguard.firewall-log.v1";
/// Maximum single firewall log line accepted (bytes).
pub const MAX_LINE_BYTES: usize = 4_096;
const MAX_IFACE_LEN: usize = 32;
const MAX_LABEL_LEN: usize = 64;

/// Supported firewall log dialects.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FirewallVendor {
    OpnsensePfsense,
    Mikrotik,
    LinuxNetfilter,
}

impl FirewallVendor {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::OpnsensePfsense => "opnsense_pfsense",
            Self::Mikrotik => "mikrotik",
            Self::LinuxNetfilter => "linux_netfilter",
        }
    }
}

/// Normalized firewall action.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FirewallAction {
    Block,
    Reject,
    Pass,
}

impl FirewallAction {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Block => "block",
            Self::Reject => "reject",
            Self::Pass => "pass",
        }
    }
}

/// Normalized traffic direction.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FirewallDirection {
    In,
    Out,
    Unknown,
}

impl FirewallDirection {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::In => "in",
            Self::Out => "out",
            Self::Unknown => "unknown",
        }
    }
}

/// One normalized, bounded firewall log event.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FirewallLogEvent {
    pub vendor: FirewallVendor,
    pub action: FirewallAction,
    pub direction: FirewallDirection,
    pub interface: String,
    pub proto: &'static str,
    pub src_ip: IpAddr,
    pub src_port: Option<u16>,
    pub dst_ip: IpAddr,
    pub dst_port: Option<u16>,
    pub rule_label: Option<String>,
}

impl FirewallLogEvent {
    /// Convert to canonical [`Value`] (`untrusted: true`).
    pub fn to_value(&self) -> Value {
        let mut m = Map::new();
        m.insert("schema".into(), Value::from(FIREWALL_LOG_SCHEMA));
        m.insert("untrusted".into(), Value::Bool(true));
        m.insert("vendor".into(), Value::from(self.vendor.as_str()));
        m.insert("action".into(), Value::from(self.action.as_str()));
        m.insert("direction".into(), Value::from(self.direction.as_str()));
        m.insert("interface".into(), Value::from(self.interface.as_str()));
        m.insert("proto".into(), Value::from(self.proto));
        m.insert("src_ip".into(), Value::from(self.src_ip.to_string()));
        if let Some(p) = self.src_port {
            m.insert("src_port".into(), Value::from(u64::from(p)));
        }
        m.insert("dst_ip".into(), Value::from(self.dst_ip.to_string()));
        if let Some(p) = self.dst_port {
            m.insert("dst_port".into(), Value::from(u64::from(p)));
        }
        if let Some(label) = &self.rule_label {
            m.insert("rule_label".into(), Value::from(label.as_str()));
        }
        Value::Object(m)
    }
}

fn check_line(line: &str) -> Result<&str, Rejected> {
    if line.is_empty() || line.len() > MAX_LINE_BYTES {
        return Err(Rejected::new("firewall_log_size"));
    }
    if line.bytes().any(|b| b < 0x20 && b != b'\t' || b == 0x7f) {
        return Err(Rejected::new("firewall_log_control_char"));
    }
    Ok(line.trim())
}

fn sanitize_token(raw: &str, max_len: usize) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let out: String = trimmed
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.' | ':'))
        .take(max_len)
        .collect();
    (!out.is_empty()).then_some(out)
}

fn normalize_proto(raw: &str) -> &'static str {
    match raw.trim().to_ascii_lowercase().as_str() {
        "tcp" | "6" => "tcp",
        "udp" | "17" => "udp",
        "icmp" | "1" => "icmp",
        "icmpv6" | "icmp6" | "ipv6-icmp" | "58" => "icmp6",
        _ => "other",
    }
}

/// Auto-detect and parse one OPNsense/pfSense `filterlog`, MikroTik RouterOS, or Linux
/// `nftables`/`iptables` kernel firewall log line.
pub fn parse_firewall_log_line(line: &str) -> Result<FirewallLogEvent, Rejected> {
    let clean = check_line(line)?;
    if clean.contains("filterlog") || looks_like_raw_filterlog(clean) {
        return parse_filterlog(clean);
    }
    if clean.contains("SRC=") && clean.contains("DST=") && clean.contains("PROTO=") {
        return parse_linux_netfilter(clean);
    }
    if clean.contains("in:") && clean.contains("out:") && clean.contains("->") {
        return parse_mikrotik_firewall(clean);
    }
    Err(Rejected::new("firewall_log_unknown_format"))
}

fn looks_like_raw_filterlog(line: &str) -> bool {
    let mut parts = line.split(',');
    let Some(rule) = parts.next() else { return false };
    if rule.is_empty() || !rule.bytes().all(|b| b.is_ascii_digit()) {
        return false;
    }
    parts.nth(5).is_some_and(|act| matches!(act, "block" | "pass" | "reject" | "rdr" | "match"))
}

/// Parse an OPNsense / pfSense `filterlog` CSV syslog line (IPv4 and IPv6, BSD or RFC 5424).
pub fn parse_filterlog(line: &str) -> Result<FirewallLogEvent, Rejected> {
    let clean = check_line(line)?;
    let csv = if let Some(idx) = clean.find("filterlog") {
        let after = clean.get(idx..).ok_or(Rejected::new("filterlog_malformed"))?;
        if let Some((_, rest)) = after.split_once(": ") {
            rest.trim()
        } else if let Some((_, rest)) = after.split_once(" - - ") {
            rest.trim()
        } else {
            after.split_whitespace().find(|tok| tok.contains(',')).ok_or(Rejected::new("filterlog_malformed"))?
        }
    } else {
        clean
    };
    let fields: Vec<&str> = csv.split(',').take(32).collect();
    if fields.len() < 17 {
        return Err(Rejected::new("filterlog_too_few_fields"));
    }
    let rule_num = fields.first().copied().unwrap_or_default();
    let tracker = fields.get(3).copied().unwrap_or_default();
    let iface =
        fields.get(4).and_then(|s| sanitize_token(s, MAX_IFACE_LEN)).ok_or(Rejected::new("filterlog_bad_iface"))?;
    let action = match fields.get(6).copied().unwrap_or_default() {
        "block" => FirewallAction::Block,
        "pass" => FirewallAction::Pass,
        "reject" => FirewallAction::Reject,
        _ => return Err(Rejected::new("filterlog_bad_action")),
    };
    let direction = match fields.get(7).copied().unwrap_or_default() {
        "in" => FirewallDirection::In,
        "out" => FirewallDirection::Out,
        _ => FirewallDirection::Unknown,
    };
    let ip_ver = fields.get(8).copied().unwrap_or_default();
    let (proto, src_ip, dst_ip, port_idx) = match ip_ver {
        "4" => {
            if fields.len() < 20 {
                return Err(Rejected::new("filterlog_v4_truncated"));
            }
            let proto = normalize_proto(fields.get(16).copied().unwrap_or_default());
            let src =
                fields.get(18).and_then(|s| s.parse::<IpAddr>().ok()).ok_or(Rejected::new("filterlog_bad_src_ip"))?;
            let dst =
                fields.get(19).and_then(|s| s.parse::<IpAddr>().ok()).ok_or(Rejected::new("filterlog_bad_dst_ip"))?;
            (proto, src, dst, 20usize)
        }
        "6" => {
            if fields.len() < 17 {
                return Err(Rejected::new("filterlog_v6_truncated"));
            }
            let proto = normalize_proto(fields.get(12).copied().unwrap_or_default());
            let src =
                fields.get(15).and_then(|s| s.parse::<IpAddr>().ok()).ok_or(Rejected::new("filterlog_bad_src_ip"))?;
            let dst =
                fields.get(16).and_then(|s| s.parse::<IpAddr>().ok()).ok_or(Rejected::new("filterlog_bad_dst_ip"))?;
            (proto, src, dst, 17usize)
        }
        _ => return Err(Rejected::new("filterlog_bad_ip_version")),
    };
    let (src_port, dst_port) = if matches!(proto, "tcp" | "udp") {
        let sp = fields.get(port_idx).and_then(|s| s.parse::<u16>().ok());
        let dp = fields.get(port_idx + 1).and_then(|s| s.parse::<u16>().ok());
        (sp, dp)
    } else {
        (None, None)
    };
    let rule_label = if !tracker.is_empty() {
        sanitize_token(&format!("tracker-{tracker}"), MAX_LABEL_LEN)
    } else {
        sanitize_token(&format!("rule-{rule_num}"), MAX_LABEL_LEN)
    };
    Ok(FirewallLogEvent {
        vendor: FirewallVendor::OpnsensePfsense,
        action,
        direction,
        interface: iface,
        proto,
        src_ip,
        src_port,
        dst_ip,
        dst_port,
        rule_label,
    })
}

type Endpoint = (IpAddr, Option<u16>);

/// Parse an endpoint token `<ip>:<port>`, `[<ipv6>]:<port>`, or bare `<ip>`.
fn parse_endpoint(token: &str) -> Option<Endpoint> {
    let t = token.trim().trim_end_matches([',', ';']);
    if let Some(rest) = t.strip_prefix('[') {
        let (ip_part, tail) = rest.split_once(']')?;
        let ip = ip_part.parse::<IpAddr>().ok()?;
        let port = tail.strip_prefix(':').and_then(|p| p.parse::<u16>().ok());
        return Some((ip, port));
    }
    if let Ok(ip) = t.parse::<IpAddr>() {
        return Some((ip, None));
    }
    let (ip_part, port_part) = t.rsplit_once(':')?;
    let ip = ip_part.parse::<IpAddr>().ok()?;
    let port = port_part.parse::<u16>().ok()?;
    Some((ip, Some(port)))
}

/// Parse a MikroTik RouterOS firewall log line.
pub fn parse_mikrotik_firewall(line: &str) -> Result<FirewallLogEvent, Rejected> {
    let clean = check_line(line)?;
    let lower = clean.to_ascii_lowercase();
    let action = if lower.contains("reject") {
        FirewallAction::Reject
    } else if lower.contains("accept") || lower.contains("pass") {
        FirewallAction::Pass
    } else {
        FirewallAction::Block
    };

    let mut in_if = String::new();
    let mut out_if = String::new();
    let mut proto = "other";
    let mut endpoints: Option<(Endpoint, Endpoint)> = None;

    let tokens: Vec<&str> = clean.split_whitespace().take(64).collect();
    for (idx, &tok) in tokens.iter().enumerate() {
        let stripped = tok.trim_end_matches([',', ';']);
        if let Some(v) = stripped.strip_prefix("in:") {
            in_if = sanitize_token(v, MAX_IFACE_LEN).unwrap_or_default();
        } else if let Some(v) = stripped.strip_prefix("out:") {
            out_if = sanitize_token(v, MAX_IFACE_LEN).unwrap_or_default();
        } else if stripped.eq_ignore_ascii_case("proto")
            && let Some(&next) = tokens.get(idx + 1)
        {
            let p = next.trim_end_matches([',', ';']).split('(').next().unwrap_or(next);
            proto = normalize_proto(p);
        } else if let Some((lhs, rhs)) = stripped.split_once("->")
            && let (Some(src), Some(dst)) = (parse_endpoint(lhs), parse_endpoint(rhs))
        {
            endpoints = Some((src, dst));
        }
    }

    let ((src_ip, src_port), (dst_ip, dst_port)) = endpoints.ok_or(Rejected::new("mikrotik_missing_endpoints"))?;
    let (direction, interface) = if !in_if.is_empty() && in_if != "unknown" && !in_if.starts_with('(') {
        (FirewallDirection::In, in_if)
    } else if !out_if.is_empty() && out_if != "unknown" && !out_if.starts_with('(') {
        (FirewallDirection::Out, out_if)
    } else {
        (FirewallDirection::Unknown, "unknown".to_owned())
    };
    let rule_label = clean
        .split("in:")
        .next()
        .and_then(|head| head.split_whitespace().last())
        .and_then(|w| sanitize_token(w.trim_end_matches(':'), MAX_LABEL_LEN));

    Ok(FirewallLogEvent {
        vendor: FirewallVendor::Mikrotik,
        action,
        direction,
        interface,
        proto,
        src_ip,
        src_port,
        dst_ip,
        dst_port,
        rule_label,
    })
}

/// Parse a Linux `nftables` / `iptables` kernel log line (`IN=... OUT=... SRC=... DST=... PROTO=...`).
pub fn parse_linux_netfilter(line: &str) -> Result<FirewallLogEvent, Rejected> {
    let clean = check_line(line)?;
    let mut in_if = String::new();
    let mut out_if = String::new();
    let mut src_ip: Option<IpAddr> = None;
    let mut dst_ip: Option<IpAddr> = None;
    let mut proto = "other";
    let mut src_port: Option<u16> = None;
    let mut dst_port: Option<u16> = None;

    for tok in clean.split_whitespace().take(64) {
        if let Some((k, v)) = tok.split_once('=') {
            match k {
                "IN" => in_if = sanitize_token(v, MAX_IFACE_LEN).unwrap_or_default(),
                "OUT" => out_if = sanitize_token(v, MAX_IFACE_LEN).unwrap_or_default(),
                "SRC" => src_ip = v.parse::<IpAddr>().ok(),
                "DST" => dst_ip = v.parse::<IpAddr>().ok(),
                "PROTO" => proto = normalize_proto(v),
                "SPT" => src_port = v.parse::<u16>().ok(),
                "DPT" => dst_port = v.parse::<u16>().ok(),
                _ => {}
            }
        }
    }

    let src_ip = src_ip.ok_or(Rejected::new("netfilter_missing_src"))?;
    let dst_ip = dst_ip.ok_or(Rejected::new("netfilter_missing_dst"))?;
    let prefix = clean.split("IN=").next().unwrap_or_default();
    let lower_prefix = prefix.to_ascii_lowercase();
    let action = if lower_prefix.contains("reject") {
        FirewallAction::Reject
    } else if lower_prefix.contains("accept") || lower_prefix.contains("allow") {
        FirewallAction::Pass
    } else {
        FirewallAction::Block
    };
    let (direction, interface) = if !in_if.is_empty() {
        (FirewallDirection::In, in_if)
    } else if !out_if.is_empty() {
        (FirewallDirection::Out, out_if)
    } else {
        (FirewallDirection::Unknown, "unknown".to_owned())
    };
    let rule_label =
        prefix.split_whitespace().last().and_then(|w| sanitize_token(w.trim_end_matches(':'), MAX_LABEL_LEN));

    Ok(FirewallLogEvent {
        vendor: FirewallVendor::LinuxNetfilter,
        action,
        direction,
        interface,
        proto,
        src_ip,
        src_port,
        dst_ip,
        dst_port,
        rule_label,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_opnsense_pfsense_filterlog_ipv4_and_ipv6() {
        let v4 = "<134>1 2026-12-17T10:00:00Z gw filterlog 123 - - 42,,,1000000103,igb0,match,block,in,4,0x0,,58,1234,0,DF,6,tcp,60,198.51.100.25,192.0.2.10,54321,22,0,S,1,0,65535,,";
        let ev = parse_firewall_log_line(v4).expect("filterlog v4");
        assert_eq!(ev.vendor, FirewallVendor::OpnsensePfsense);
        assert_eq!(ev.action, FirewallAction::Block);
        assert_eq!(ev.direction, FirewallDirection::In);
        assert_eq!(ev.interface, "igb0");
        assert_eq!(ev.proto, "tcp");
        assert_eq!(ev.src_ip, "198.51.100.25".parse::<IpAddr>().unwrap());
        assert_eq!(ev.dst_ip, "192.0.2.10".parse::<IpAddr>().unwrap());
        assert_eq!((ev.src_port, ev.dst_port), (Some(54321), Some(22)));
        assert_eq!(ev.rule_label.as_deref(), Some("tracker-1000000103"));
        assert_eq!(ev.to_value().get("schema").and_then(Value::as_str), Some(FIREWALL_LOG_SCHEMA));

        let v6 = "filterlog[99]: 9,,,20001,vtnet0,match,block,in,6,0x00,0x00000,64,UDP,17,32,2001:db8::5,2001:db8::1,5353,53,32";
        let ev6 = parse_firewall_log_line(v6).expect("filterlog v6");
        assert_eq!(ev6.proto, "udp");
        assert_eq!(ev6.src_ip, "2001:db8::5".parse::<IpAddr>().unwrap());
        assert_eq!((ev6.src_port, ev6.dst_port), (Some(5353), Some(53)));
    }

    #[test]
    fn parses_mikrotik_and_linux_netfilter_and_rejects_bad_lines() {
        let mt = "firewall,info drop-wan input: in:ether1 out:(unknown 0), src-mac 02:00:00:00:00:01, proto TCP (SYN), 198.51.100.44:49152->192.0.2.1:445, len 60";
        let ev_mt = parse_firewall_log_line(mt).expect("mikrotik");
        assert_eq!(ev_mt.vendor, FirewallVendor::Mikrotik);
        assert_eq!(ev_mt.action, FirewallAction::Block);
        assert_eq!(ev_mt.interface, "ether1");
        assert_eq!(ev_mt.proto, "tcp");
        assert_eq!((ev_mt.src_port, ev_mt.dst_port), (Some(49152), Some(445)));

        let nft = "kernel: [1234.56] spudguard-drop: IN=eth0 OUT= MAC=02:00 SRC=2001:db8::9 DST=2001:db8::1 LEN=80 TC=0 HOPLIMIT=64 PROTO=TCP SPT=40000 DPT=22 WINDOW=64240 SYN";
        let ev_nft = parse_firewall_log_line(nft).expect("netfilter");
        assert_eq!(ev_nft.vendor, FirewallVendor::LinuxNetfilter);
        assert_eq!(ev_nft.action, FirewallAction::Block);
        assert_eq!(ev_nft.direction, FirewallDirection::In);
        assert_eq!(ev_nft.interface, "eth0");
        assert_eq!(ev_nft.src_ip, "2001:db8::9".parse::<IpAddr>().unwrap());
        assert_eq!((ev_nft.src_port, ev_nft.dst_port), (Some(40000), Some(22)));

        assert!(parse_firewall_log_line("").is_err());
        assert!(parse_firewall_log_line(&"a".repeat(MAX_LINE_BYTES + 1)).is_err());
        assert!(parse_firewall_log_line("bad\x00line").is_err());
    }
}
