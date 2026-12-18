//! Pure-Rust DNS Response Policy Zone (RPZ) and `dnsmasq` sinkhole generator.
//!
//! **Plans only — zero host side effects.** Renders deterministic, strictly validated zone files
//! (RFC 1035 / RPZ `CNAME .` NXDOMAIN sinkhole for BIND9 & Unbound, plus `dnsmasq` `address=`
//! directives) so every LAN and unmanaged IoT device behind the local DNS resolver is shielded
//! from known malicious/C2 domains.
//!
//! **Fail-closed safety guards:**
//! - Strict RFC 1035 lowercase domain validation (zero zone-file injection: no whitespace,
//!   newlines, quotes, semicolons, wildcards, or non-ASCII).
//! - Refuses single-label TLDs (e.g. `"com"`), `.local`, `.lan`, `.home.arpa`, `.arpa`,
//!   `.internal`, `.localhost`, and any caller-supplied `protected_domains` (or parent zones
//!   that would sinkhole a protected domain!).
//! - Bounded at [`MAX_RPZ_ENTRIES`], prunes expired entries at `now_unix`, deduplicates
//!   deterministically, and appends a SHA-256 content digest comment.

use sha2::{Digest, Sha256};
use std::collections::BTreeMap;

/// Maximum domains rendered in one RPZ zone.
pub const MAX_RPZ_ENTRIES: usize = 10_000;
/// Default RPZ zone name.
pub const DEFAULT_RPZ_ZONE: &str = "rpz.spudguard.internal";
/// Default zone SOA TTL (seconds).
pub const DEFAULT_RPZ_TTL: u32 = 300;
/// Maximum domain length per RFC 1035 (excluding trailing dot).
pub const MAX_DOMAIN_BYTES: usize = 253;

/// Reserved/local suffixes that must never be sinkholed.
const RESERVED_SUFFIXES: [&str; 6] = ["local", "lan", "arpa", "internal", "localhost", "localdomain"];

/// One timed domain sinkhole entry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RpzEntry {
    /// Canonical lowercase FQDN without trailing dot (e.g. `c2.bad.example`).
    pub domain: String,
    /// Optional Unix timestamp after which this entry expires (`None` = operator-pinned).
    pub expires_at_unix: Option<i64>,
    /// Also sinkhole `*.<domain>` subdomains.
    pub include_subdomains: bool,
    /// Stable reason slug (`[a-z0-9][a-z0-9_-]{2,63}`).
    pub reason_code: String,
}

/// Output format for the local DNS resolver.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SinkholeFormat {
    /// Standard RFC-compliant DNS RPZ zone (`CNAME .` = NXDOMAIN) for Unbound / BIND9.
    RpzZone,
    /// `dnsmasq` `address=/<domain>/` (returns NXDOMAIN for IPv4 & IPv6).
    Dnsmasq,
}

/// Rendered sinkhole artifact ready for atomic write by an operator/executor.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RenderedSinkhole {
    /// Rendered zone or config text.
    pub body: String,
    /// Active (non-expired, deduplicated) domain count.
    pub active_domains: usize,
    /// Entries skipped because `expires_at_unix <= now_unix`.
    pub expired_pruned: usize,
    /// Lowercase hex SHA-256 of `body`.
    pub sha256: String,
}

fn is_safe_reason(s: &str) -> bool {
    let b = s.as_bytes();
    (3..=64).contains(&b.len())
        && b.first().is_some_and(|c| c.is_ascii_lowercase() || c.is_ascii_digit())
        && b.iter().skip(1).all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, b'_' | b'-'))
}

/// Validate and normalize one domain name strictly per RFC 1035 (at least 2 labels, lowercase
/// ASCII `[a-z0-9-]`, no leading/trailing hyphens, no reserved local suffixes).
pub fn validate_sinkhole_domain(raw: &str) -> Result<String, &'static str> {
    let trimmed = raw.strip_suffix('.').unwrap_or(raw);
    if trimmed.is_empty() || trimmed.len() > MAX_DOMAIN_BYTES {
        return Err("rpz_domain_invalid");
    }
    if !trimmed.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'-' | b'.')) {
        return Err("rpz_domain_invalid");
    }
    let labels: Vec<&str> = trimmed.split('.').collect();
    if labels.len() < 2 {
        return Err("rpz_domain_single_label");
    }
    for label in &labels {
        let b = label.as_bytes();
        if !(1..=63).contains(&b.len()) || b.first() == Some(&b'-') || b.last() == Some(&b'-') {
            return Err("rpz_domain_invalid");
        }
    }
    if let Some(&tld) = labels.last()
        && RESERVED_SUFFIXES.contains(&tld)
    {
        return Err("rpz_domain_reserved_suffix");
    }
    Ok(trimmed.to_owned())
}

/// True if `candidate` equals `protected` or (`include_subdomains` and `protected` is a subdomain
/// of `candidate`), so sinkholing `candidate` would break `protected`.
fn collides_with_protected(candidate: &str, include_subdomains: bool, protected: &str) -> bool {
    let prot = protected.trim_end_matches('.').to_ascii_lowercase();
    if prot.is_empty() {
        return false;
    }
    if candidate == prot {
        return true;
    }
    include_subdomains && prot.ends_with(&format!(".{candidate}"))
}

/// Render a deterministic, validated DNS RPZ zone or `dnsmasq` config.
pub fn render_sinkhole(
    zone_name: &str,
    serial: u32,
    entries: &[RpzEntry],
    protected_domains: &[&str],
    now_unix: i64,
    format: SinkholeFormat,
) -> Result<RenderedSinkhole, &'static str> {
    let zone = zone_name.strip_suffix('.').unwrap_or(zone_name);
    if zone.is_empty()
        || zone.len() > MAX_DOMAIN_BYTES
        || !zone.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'-' | b'.'))
        || zone.split('.').any(|l| l.is_empty() || l.len() > 63 || l.starts_with('-') || l.ends_with('-'))
    {
        return Err("rpz_zone_invalid");
    }
    if entries.len() > MAX_RPZ_ENTRIES {
        return Err("rpz_too_many_entries");
    }

    let mut active: BTreeMap<String, (bool, String)> = BTreeMap::new();
    let mut expired_pruned = 0usize;
    for e in entries {
        if !is_safe_reason(&e.reason_code) {
            return Err("rpz_reason_invalid");
        }
        let domain = validate_sinkhole_domain(&e.domain)?;
        // `dnsmasq` `address=/domain/` always matches every subdomain regardless of `include_subdomains`.
        let effective_subdomains = e.include_subdomains || format == SinkholeFormat::Dnsmasq;
        for prot in protected_domains {
            if collides_with_protected(&domain, effective_subdomains, prot) {
                return Err("rpz_domain_protected");
            }
        }
        if e.expires_at_unix.is_some_and(|exp| exp <= now_unix) {
            expired_pruned = expired_pruned.saturating_add(1);
            continue;
        }
        active
            .entry(domain)
            .and_modify(|(sub, _)| *sub |= e.include_subdomains)
            .or_insert_with(|| (e.include_subdomains, e.reason_code.clone()));
    }

    let mut body = String::with_capacity(512 + active.len() * 64);
    match format {
        SinkholeFormat::RpzZone => {
            body.push_str(&format!(
                "; SpudGuard DNS RPZ sinkhole (generated_unix={now_unix}, active={})\n\
                 $TTL {DEFAULT_RPZ_TTL}\n\
                 @ IN SOA {zone}. hostmaster.{zone}. ({serial} 3600 600 86400 {DEFAULT_RPZ_TTL})\n\
                 @ IN NS localhost.\n",
                active.len()
            ));
            for (domain, (sub, reason)) in &active {
                body.push_str(&format!("{domain} CNAME . ; {reason}\n"));
                if *sub {
                    body.push_str(&format!("*.{domain} CNAME . ; {reason}\n"));
                }
            }
        }
        SinkholeFormat::Dnsmasq => {
            body.push_str(&format!(
                "# SpudGuard dnsmasq sinkhole (generated_unix={now_unix}, serial={serial}, active={})\n",
                active.len()
            ));
            for (domain, (_, reason)) in &active {
                body.push_str(&format!("# reason={reason}\naddress=/{domain}/\n"));
            }
        }
    }
    let sha256 = hex::encode(Sha256::digest(body.as_bytes()));
    Ok(RenderedSinkhole { body, active_domains: active.len(), expired_pruned, sha256 })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(domain: &str, expires: Option<i64>, sub: bool) -> RpzEntry {
        RpzEntry {
            domain: domain.into(),
            expires_at_unix: expires,
            include_subdomains: sub,
            reason_code: "c2_domain".into(),
        }
    }

    #[test]
    fn renders_rpz_zone_and_dnsmasq_and_prunes_expired() {
        let now = 1_700_000_500;
        let list = [
            entry("c2.bad.example", Some(now + 3600), true),
            entry("expired.bad.example", Some(now - 10), false),
            entry("drop.bad.example", None, false),
        ];
        let rpz = render_sinkhole(
            DEFAULT_RPZ_ZONE,
            2026121701,
            &list,
            &["console.example.test"],
            now,
            SinkholeFormat::RpzZone,
        )
        .unwrap();
        assert_eq!(rpz.active_domains, 2);
        assert_eq!(rpz.expired_pruned, 1);
        assert!(rpz.body.contains("c2.bad.example CNAME . ; c2_domain"));
        assert!(rpz.body.contains("*.c2.bad.example CNAME . ; c2_domain"));
        assert!(rpz.body.contains("drop.bad.example CNAME . ; c2_domain"));
        assert!(!rpz.body.contains("expired.bad.example"));
        assert_eq!(rpz.sha256.len(), 64);

        let dm = render_sinkhole(
            DEFAULT_RPZ_ZONE,
            2026121701,
            &list,
            &["console.example.test"],
            now,
            SinkholeFormat::Dnsmasq,
        )
        .unwrap();
        assert!(dm.body.contains("# reason=c2_domain\naddress=/c2.bad.example/\n"));
        assert!(!dm.body.contains("address=/c2.bad.example/ #"));
        assert!(!dm.body.contains("expired.bad.example"));
    }

    #[test]
    fn refuses_tlds_local_suffixes_injection_and_protected_parents() {
        assert_eq!(validate_sinkhole_domain("com"), Err("rpz_domain_single_label"));
        assert_eq!(validate_sinkhole_domain("printer.local"), Err("rpz_domain_reserved_suffix"));
        assert_eq!(validate_sinkhole_domain("router.lan"), Err("rpz_domain_reserved_suffix"));
        assert_eq!(validate_sinkhole_domain("host.home.arpa"), Err("rpz_domain_reserved_suffix"));
        assert_eq!(validate_sinkhole_domain("evil.example\n@ IN A 1.2.3.4"), Err("rpz_domain_invalid"));
        assert_eq!(validate_sinkhole_domain("*.evil.example"), Err("rpz_domain_invalid"));

        // Wildcard on parent of a protected domain is refused, and dnsmasq always refuses parents
        // even with include_subdomains = false because dnsmasq address= matches subdomains.
        let parent_block = [entry("example.test", None, true)];
        let parent_exact = [entry("example.test", None, false)];
        assert_eq!(
            render_sinkhole(
                DEFAULT_RPZ_ZONE,
                1,
                &parent_exact,
                &["console.example.test"],
                100,
                SinkholeFormat::Dnsmasq
            ),
            Err("rpz_domain_protected")
        );
        assert_eq!(
            render_sinkhole(
                DEFAULT_RPZ_ZONE,
                1,
                &parent_block,
                &["console.example.test"],
                100,
                SinkholeFormat::RpzZone
            ),
            Err("rpz_domain_protected")
        );
    }
}
