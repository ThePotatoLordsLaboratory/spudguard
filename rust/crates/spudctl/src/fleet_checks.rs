//! Decisions `spudctl fleet` makes from what a machine said, kept apart from the
//! steps so each can be tested on its own: what the agent program needs of the
//! machine (processor, C library), what the agent's own check said when it refused a
//! configuration, the one firewall rule a machine needs and whether a chain changed
//! by exactly that rule, and whether the agent's account can read the audit log.
use crate::fleet_list::{Firewall, FirewallKind};

/// The processor an ELF program is built for, by its machine field.
pub fn elf_arch(program: &[u8]) -> &'static str {
    if program.get(..4) != Some(b"\x7fELF") {
        return "not_elf";
    }
    match program.get(18..20) {
        Some([0x3e, 0x00]) => "x86_64",
        Some([0xb7, 0x00]) => "aarch64",
        Some([0x28, 0x00]) => "armv7l",
        _ => "unknown",
    }
}

/// The highest `GLIBC_2.N[.M]` symbol version the program asks for, if it asks for any
/// (a statically linked program asks for none).
pub fn glibc_needed(program: &[u8]) -> Option<(u32, u32)> {
    const TAG: &[u8] = b"GLIBC_2.";
    let mut best: Option<(u32, u32)> = None;
    let mut i = 0;
    while let Some(p) = program.get(i..).and_then(|rest| rest.windows(TAG.len()).position(|w| w == TAG)) {
        let start = i + p + TAG.len();
        let digits: Vec<u8> = program.get(start..).unwrap_or_default().iter().take(8).take_while(|b| b.is_ascii_digit() || **b == b'.').copied().collect();
        let text = String::from_utf8_lossy(&digits);
        let minor: Option<u32> = text.split('.').next().and_then(|m| m.parse().ok());
        if let Some(minor) = minor {
            let patch: u32 = text.split('.').nth(1).and_then(|m| m.parse().ok()).unwrap_or(0);
            best = best.max(Some((minor, patch)));
        }
        i = start;
    }
    best
}

/// The machine's glibc version from `getconf GNU_LIBC_VERSION` (`glibc 2.36`).
pub fn glibc_of(getconf: &str) -> Option<(u32, u32)> {
    let v = getconf.trim().strip_prefix("glibc ")?;
    let mut parts = v.split('.');
    let major: u32 = parts.next()?.parse().ok()?;
    if major != 2 {
        return None;
    }
    Some((parts.next()?.parse().ok()?, parts.next().and_then(|p| p.parse().ok()).unwrap_or(0)))
}

/// What the agent said on standard error when `--supervise --check` refused: its
/// final code (`agent_failed`), and each refused source with its code.
pub fn agent_refusal(stderr: &str) -> (Option<String>, Vec<(String, String)>) {
    let mut code = None;
    let mut sources = Vec::new();
    for line in stderr.lines().take(64) {
        let Ok(v) = serde_json::from_str::<serde_json::Value>(line) else { continue };
        let Some(f) = v.get("fields") else { continue };
        let token = |k: &str| f.get(k).and_then(serde_json::Value::as_str).filter(|s| s.len() <= 64 && s.bytes().all(|b| b.is_ascii_graphic())).map(str::to_owned);
        match f.get("message").and_then(serde_json::Value::as_str) {
            Some("agent_failed") => code = token("code"),
            Some("source_refused") => {
                if let (Some(s), Some(c)) = (token("source"), token("code")) {
                    sources.push((s, c));
                }
            }
            _ => {}
        }
    }
    (code, sources)
}

fn is_v6(addr: &str) -> bool {
    addr.contains(':')
}

/// The one rule a machine needs, as the command an operator would type.
pub fn fw_rule_command(fw: &Firewall, addr: &str, port: u16) -> String {
    match fw.kind {
        FirewallKind::Nftables => format!("nft add rule {} {} {} {} saddr {addr} tcp dport {port} accept", fw.family, fw.table, fw.chain, if is_v6(addr) { "ip6" } else { "ip" }),
        FirewallKind::Iptables => format!("{} -I {} -s {addr} -p tcp --dport {port} -j ACCEPT", if is_v6(addr) { "ip6tables" } else { "iptables" }, fw.chain),
    }
}

/// A chain listing without what changes by itself (nftables packet and byte counters).
pub fn fw_normalize(listing: &str) -> Vec<String> {
    listing
        .lines()
        .map(|l| {
            let words: Vec<&str> = l.split_whitespace().collect();
            let mut out = Vec::new();
            let mut i = 0;
            while let Some(w) = words.get(i) {
                if *w == "counter" && words.get(i + 1) == Some(&"packets") && words.get(i + 3) == Some(&"bytes") {
                    out.push("counter");
                    i += 5;
                    continue;
                }
                out.push(w);
                i += 1;
            }
            out.join(" ")
        })
        .filter(|l| !l.is_empty())
        .collect()
}

/// The machine's rule, as the chain lists it.
fn is_our_rule(fw: &Firewall, line: &str, addr: &str, port: u16) -> bool {
    match fw.kind {
        FirewallKind::Nftables => {
            let kw = if is_v6(addr) { "ip6" } else { "ip" };
            let body = line.split(" # handle ").next().unwrap_or_default().replace(" counter", "");
            body.trim() == format!("{kw} saddr {addr} tcp dport {port} accept")
        }
        FirewallKind::Iptables => {
            let len = if is_v6(addr) { 128 } else { 32 };
            line.trim() == format!("-A {} -s {addr}/{len} -p tcp -m tcp --dport {port} -j ACCEPT", fw.chain)
        }
    }
}

pub fn fw_rule_present(fw: &Firewall, listing: &str, addr: &str, port: u16) -> bool {
    fw_normalize(listing).iter().any(|l| is_our_rule(fw, l, addr, port))
}

/// The chain after adding must be the chain before plus exactly the machine's rule:
/// every earlier line unchanged and still there, one line more, and that line is the
/// rule. Returns the new rule's nftables handle (none for iptables), or what differs.
pub fn fw_diff(fw: &Firewall, before: &str, after: &str, addr: &str, port: u16) -> std::result::Result<Option<String>, String> {
    let (b, a) = (fw_normalize(before), fw_normalize(after));
    let missing: Vec<&String> = b.iter().filter(|l| !a.contains(l)).collect();
    let added: Vec<&String> = a.iter().filter(|l| !b.contains(l)).collect();
    if !missing.is_empty() {
        return Err(format!("lines changed or gone: {missing:?}"));
    }
    match added.as_slice() {
        [one] if is_our_rule(fw, one, addr, port) => Ok(one.split(" # handle ").nth(1).map(|h| h.trim().to_owned()).filter(|h| h.bytes().all(|c| c.is_ascii_digit()) && !h.is_empty())),
        _ => Err(format!("added lines: {added:?}")),
    }
}

/// Whether the agent's account can read the audit log, from `stat` of the log and its
/// folder (`owner:group mode`), the account's name and its unit groups.
pub fn audit_readable(file_meta: &str, dir_meta: &str, user: &str, groups: &[String]) -> bool {
    let can = |meta: &str, bit: u32| -> bool {
        let Some((owners, mode)) = meta.split_once(' ') else { return false };
        let Some((owner, group)) = owners.split_once(':') else { return false };
        let Ok(mode) = u32::from_str_radix(mode.trim(), 8) else { return false };
        (owner == user && mode & (bit << 6) != 0) || (groups.iter().any(|g| g == group) && mode & (bit << 3) != 0) || mode & bit != 0
    };
    can(dir_meta, 0o1) && can(file_meta, 0o4)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn nft() -> Firewall {
        Firewall { kind: FirewallKind::Nftables, family: "inet".into(), table: "filter".into(), chain: "input".into() }
    }
    fn ipt() -> Firewall {
        Firewall { kind: FirewallKind::Iptables, family: "inet".into(), table: "filter".into(), chain: "INPUT".into() }
    }

    #[test]
    fn the_program_says_what_it_needs() {
        let mut p = b"\x7fELF\x02\x01\x01\0\0\0\0\0\0\0\0\0\x02\0\x3e\0".to_vec();
        p.extend_from_slice(b"\0GLIBC_2.2.5\0GLIBC_2.34\0GLIBC_2.17\0GLIBC_PRIVATE\0");
        assert_eq!(elf_arch(&p), "x86_64");
        assert_eq!(glibc_needed(&p), Some((34, 0)));
        assert_eq!(glibc_needed(b"static program"), None);
        assert_eq!(elf_arch(b"#!/bin/sh\n"), "not_elf");
        assert_eq!(glibc_of("glibc 2.36"), Some((36, 0)));
        assert_eq!(glibc_of("glibc 2.31.1"), Some((31, 1)));
        assert_eq!(glibc_of(""), None);
        assert!(glibc_of("glibc 2.31") < Some((34, 0)));
    }

    #[test]
    fn the_agents_refusal_is_read_from_its_own_output() {
        let err = "{\"level\":\"ERROR\",\"fields\":{\"message\":\"source_refused\",\"source\":\"x\",\"code\":\"invalid_source_path\"}}\n\
{\"level\":\"ERROR\",\"fields\":{\"message\":\"agent_failed\",\"code\":\"invalid_source_path\"}}\nnot json\n";
        let (code, sources) = agent_refusal(err);
        assert_eq!(code.as_deref(), Some("invalid_source_path"));
        assert_eq!(sources, [("x".to_owned(), "invalid_source_path".to_owned())]);
    }

    #[test]
    fn one_rule_for_one_address_and_nothing_else() {
        assert_eq!(fw_rule_command(&nft(), "192.0.2.11", 8443), "nft add rule inet filter input ip saddr 192.0.2.11 tcp dport 8443 accept");
        assert_eq!(fw_rule_command(&ipt(), "2001:db8::5", 8443), "ip6tables -I INPUT -s 2001:db8::5 -p tcp --dport 8443 -j ACCEPT");
        let before = "table inet filter {\n\tchain input { # handle 1\n\t\ttype filter hook input priority filter; policy drop;\n\t\tct state established,related counter packets 5 bytes 300 accept # handle 4\n\t}\n}\n";
        let after = "table inet filter {\n\tchain input { # handle 1\n\t\ttype filter hook input priority filter; policy drop;\n\t\tct state established,related counter packets 9 bytes 640 accept # handle 4\n\t\tip saddr 192.0.2.11 tcp dport 8443 accept # handle 7\n\t}\n}\n";
        assert!(!fw_rule_present(&nft(), before, "192.0.2.11", 8443));
        assert!(fw_rule_present(&nft(), after, "192.0.2.11", 8443));
        assert_eq!(fw_diff(&nft(), before, after, "192.0.2.11", 8443), Ok(Some("7".into())));
        // Another rule changed at the same time: refused.
        let other = after.replace("established,related", "established");
        assert!(fw_diff(&nft(), before, &other, "192.0.2.11", 8443).is_err());
        // Two lines added, or the wrong address: refused.
        let two = after.replace("\t}\n}", "\t\tip saddr 192.0.2.0/24 accept # handle 8\n\t}\n}");
        assert!(fw_diff(&nft(), before, &two, "192.0.2.11", 8443).is_err());
        assert!(fw_diff(&nft(), before, after, "192.0.2.12", 8443).is_err());
        let ib = "-P INPUT DROP\n-A INPUT -i lo -j ACCEPT\n";
        let ia = "-P INPUT DROP\n-A INPUT -s 192.0.2.11/32 -p tcp -m tcp --dport 8443 -j ACCEPT\n-A INPUT -i lo -j ACCEPT\n";
        assert_eq!(fw_diff(&ipt(), ib, ia, "192.0.2.11", 8443), Ok(None));
        assert!(fw_diff(&ipt(), ib, &ia.replace("-i lo", "-i eth0"), "192.0.2.11", 8443).is_err());
    }

    #[test]
    fn audit_log_access_follows_owner_group_and_mode() {
        let groups = vec!["systemd-journal".to_owned(), "spudguard-audit".to_owned()];
        assert!(!audit_readable("root:root 600", "root:root 700", "spudguard-agent", &groups));
        assert!(audit_readable("root:spudguard-audit 640", "root:spudguard-audit 750", "spudguard-agent", &groups));
        assert!(!audit_readable("root:spudguard-audit 640", "root:root 700", "spudguard-agent", &groups));
        assert!(audit_readable("me:me 600", "me:me 700", "me", &[]));
        assert!(!audit_readable("absent", "root:root 755", "me", &[]));
    }
}
