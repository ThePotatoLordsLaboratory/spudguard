//! Product sign-in lines from the journal as typed `product_login` records.
//!
//! A `native_journal` source may name selectors (`[[sources.product_logins]]`). Each
//! picks journal records by where they come from and turns the lines that match one of
//! its patterns into a typed fact: product, outcome (`success` / `failure`), account,
//! source address (and, for Home Assistant, the host name it resolved). The message text
//! itself never leaves the helper: only these bounded, re-validated members do. Records a
//! selector picks but no pattern matches are passed over (the cursor moves on), as is
//! every record no profile and no selector names.
//!
//! Where a record comes from:
//! * `units`: journald's own `_SYSTEMD_UNIT` (set from the sender's control group; the
//!   sender cannot choose it). Exact name, or a template prefix ending in `@`. Identity
//!   `verified`, reason `unit_match`.
//! * `containers`: `CONTAINER_NAME` of a record whose `_SYSTEMD_UNIT` is `docker.service`
//!   (Docker's `journald` log driver: the daemon writes the record and names the
//!   container). Identity `verified`, reason `container_match`.
//! * `identifiers`: `SYSLOG_IDENTIFIER`, the sender's own claim. Identity
//!   `unverified_claim`, reason `identifier_claim`; such a record is never alert-eligible.
//!
//! With none of the three given, a built-in product uses its default units.
//!
//! Built-in products and patterns (wording from the vendors' own documents where marked
//! `confirmed`; `confirmed = false` is carried on every record a pattern produced, so the
//! manager can tell the two apart):
//!
//! | product | pattern | outcome | wording source | confirmed |
//! |---|---|---|---|---|
//! | `proxmox_ve` | `pve_auth_failure` | failure | Proxmox VE wiki, Fail2ban (`pvedaemon`, `_SYSTEMD_UNIT=pvedaemon.service`) | yes |
//! | `proxmox_ve` | `pve_auth_success` | success | forum posts only (`successful auth for user '…'`; carries no address) | no |
//! | `proxmox_backup` | `pbs_auth_failure` | failure | PBS wiki, Fail2ban (its `auth.log`); the journal unit is not documented | yes (wording) |
//! | `proxmox_backup` | `pbs_auth_success` | success | forum posts only | no |
//! | `vaultwarden` | `vw_password_failure` | failure | Vaultwarden wiki, Fail2Ban Setup | yes |
//! | `vaultwarden` | `vw_totp_failure` | failure | Vaultwarden wiki, Fail2Ban Setup | yes |
//! | `vaultwarden` | `vw_admin_failure` | failure | Vaultwarden wiki filter (no sample line) | yes (filter only) |
//! | `home_assistant` | `ha_invalid_auth` | failure | Home Assistant `http/ban.py` and its fail2ban page | yes |
//! | `home_assistant` | `ha_invalid_auth_old` | failure | older form without the host name, from secondary sources | no |
//!
//! `tailscaled` has no built-in pattern: no stable sign-in or peer wording could be
//! confirmed. Any product (that one included) can be given `patterns` of its own.
//!
//! A custom pattern is a regular expression (at most [`MAX_PATTERN_LEN`] bytes, compiled
//! with a [`REGEX_SIZE_LIMIT`] size limit, linear-time matching) whose named groups may be
//! `account`, `addr` and `host`; any other group name is refused. Patterns given replace
//! the built-in ones of that product.

use crate::error::{AgentError, reject};
use crate::event::bounded_text;
use serde::Deserialize;
use spud_proto::{Map, Value};
use std::net::IpAddr;

/// Most selectors per source.
pub const MAX_SELECTORS: usize = 8;
/// Most units, containers or identifiers per selector, each.
pub const MAX_NAMES: usize = 8;
/// Most custom patterns per selector.
pub const MAX_PATTERNS: usize = 8;
/// Longest custom pattern.
pub const MAX_PATTERN_LEN: usize = 512;
/// Compiled size limit of each pattern.
pub const REGEX_SIZE_LIMIT: usize = 256 * 1024;
/// Most message bytes a pattern is run over (sign-in lines are short).
pub const MAX_MESSAGE: usize = 4096;
/// Escaped-length budget of the account and host members.
pub const ACCOUNT_BUDGET: usize = 128;
const HOST_BUDGET: usize = 253;

/// One `[[sources.product_logins]]` entry.
#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct LoginSelectorConfig {
    /// `proxmox_ve`, `proxmox_backup`, `vaultwarden`, `home_assistant`, or a label of
    /// one's own (which then needs `patterns`).
    pub product: String,
    #[serde(default)]
    pub units: Vec<String>,
    #[serde(default)]
    pub containers: Vec<String>,
    #[serde(default)]
    pub identifiers: Vec<String>,
    /// Patterns of one's own; replace the product's built-in ones.
    #[serde(default)]
    pub patterns: Vec<PatternConfig>,
}

/// A pattern of one's own.
#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct PatternConfig {
    /// Label carried on its records.
    pub name: String,
    /// `success` or `failure`.
    pub outcome: String,
    pub regex: String,
}

struct Builtin {
    product: &'static str,
    units: &'static [&'static str],
    patterns: &'static [(&'static str, &'static str, bool, &'static str)],
}

/// A bracketed prefix such as Vaultwarden's `[time][target][LEVEL] `.
///
/// The built-in patterns use unbounded repeats: a counted repeat of a Unicode class
/// compiles to one copy per count (tens of kilobytes each), the message is already cut to
/// [`MAX_MESSAGE`] bytes, matching is linear, and every captured value is bounded after.
macro_rules! vw_prefix {
    () => {
        r"^(?:\[[^\]\n]+\])* ?"
    };
}

const BUILTINS: [Builtin; 4] = [
    Builtin {
        product: "proxmox_ve",
        units: &["pvedaemon.service", "pveproxy.service"],
        patterns: &[
            (
                "pve_auth_failure",
                "failure",
                true,
                r"^authentication failure; rhost=(?P<addr>[0-9A-Fa-f:.\[\]]{2,64}|unknown) user=(?P<account>[^ ]+) msg=",
            ),
            ("pve_auth_success", "success", false, r"^(?:<[^ ]+> )?successful auth for user '(?P<account>[^'\n]+)'$"),
        ],
    },
    Builtin {
        product: "proxmox_backup",
        units: &["proxmox-backup.service", "proxmox-backup-proxy.service"],
        patterns: &[
            (
                "pbs_auth_failure",
                "failure",
                true,
                r"^(?:[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9:+\-.Z]{8,20}: )?authentication failure; rhost=(?P<addr>[0-9A-Fa-f:.\[\]]{2,64}|unknown) user=(?P<account>[^ ]+) msg=",
            ),
            (
                "pbs_auth_success",
                "success",
                false,
                r"^(?:[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9:+\-.Z]{8,20}: )?successful auth for user '(?P<account>[^'\n]+)'$",
            ),
        ],
    },
    Builtin {
        product: "vaultwarden",
        units: &["vaultwarden.service"],
        patterns: &[
            (
                "vw_password_failure",
                "failure",
                true,
                concat!(
                    vw_prefix!(),
                    r"Username or password is incorrect\. Try again\. IP: (?P<addr>[0-9A-Fa-f:.]{2,45})\. Username: (?P<account>[^\n]*)\.$"
                ),
            ),
            (
                "vw_totp_failure",
                "failure",
                true,
                concat!(vw_prefix!(), r"Invalid TOTP code! Server time: [^\n]+ UTC IP: (?P<addr>[0-9A-Fa-f:.]{2,45})$"),
            ),
            (
                "vw_admin_failure",
                "failure",
                true,
                concat!(vw_prefix!(), r"Invalid admin token\. IP: (?P<addr>[0-9A-Fa-f:.]{2,45})(?:\.|$| )"),
            ),
        ],
    },
    Builtin {
        product: "home_assistant",
        units: &["home-assistant.service", "home-assistant@"],
        patterns: &[
            (
                "ha_invalid_auth",
                "failure",
                true,
                r"^[^\n\[]*\[homeassistant\.components\.http\.ban\] Login attempt or request with invalid authentication from (?P<host>[^ ()]+) \((?P<addr>[0-9A-Fa-f:.]{2,45})\)\.",
            ),
            (
                "ha_invalid_auth_old",
                "failure",
                false,
                r"^[^\n\[]*\[homeassistant\.components\.http\.ban\] Login attempt or request with invalid authentication from (?P<addr>[0-9A-Fa-f:.]{2,45})(?:$|[ .])",
            ),
        ],
    },
];

/// Names of the built-in products.
pub fn builtin_products() -> impl Iterator<Item = &'static str> {
    BUILTINS.iter().map(|b| b.product)
}

fn label_ok(s: &str, max: usize) -> bool {
    !s.is_empty() && s.len() <= max && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}
fn name_ok(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 128
        && s.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.' | b'@' | b':' | b'\\'))
}

#[derive(Debug, Clone)]
struct Pattern {
    name: String,
    outcome: &'static str,
    confirmed: bool,
    regex: regex::Regex,
}

#[derive(Debug, Clone)]
struct Selector {
    product: String,
    units: Vec<String>,
    containers: Vec<String>,
    identifiers: Vec<String>,
    patterns: Vec<Pattern>,
}

/// The compiled selectors of one source.
#[derive(Debug, Clone)]
pub struct LoginMatcher {
    selectors: Vec<Selector>,
}

fn compile(text: &str) -> Result<regex::Regex, AgentError> {
    let re = regex::RegexBuilder::new(text)
        .size_limit(REGEX_SIZE_LIMIT)
        .dfa_size_limit(REGEX_SIZE_LIMIT)
        .build()
        .map_err(|_| reject("product_login_pattern"))?;
    if re.capture_names().flatten().any(|n| !matches!(n, "account" | "addr" | "host")) {
        return Err(reject("product_login_pattern"));
    }
    Ok(re)
}

fn build(c: &LoginSelectorConfig) -> Result<Selector, AgentError> {
    let bad = || reject("source_product_logins");
    let builtin = BUILTINS.iter().find(|b| b.product == c.product);
    if !label_ok(&c.product, 32) || (builtin.is_none() && c.patterns.is_empty()) {
        return Err(bad());
    }
    for list in [&c.units, &c.containers, &c.identifiers] {
        if list.len() > MAX_NAMES || list.iter().any(|n| !name_ok(n)) {
            return Err(bad());
        }
    }
    if c.patterns.len() > MAX_PATTERNS {
        return Err(bad());
    }
    let mut patterns = Vec::new();
    if c.patterns.is_empty() {
        for (name, outcome, confirmed, text) in builtin.map(|b| b.patterns).unwrap_or_default() {
            patterns.push(Pattern { name: (*name).into(), outcome, confirmed: *confirmed, regex: compile(text)? });
        }
    } else {
        for (i, p) in c.patterns.iter().enumerate() {
            let outcome = match p.outcome.as_str() {
                "success" => "success",
                "failure" => "failure",
                _ => return Err(bad()),
            };
            if !label_ok(&p.name, 32)
                || p.regex.is_empty()
                || p.regex.len() > MAX_PATTERN_LEN
                || c.patterns.iter().take(i).any(|o| o.name == p.name)
            {
                return Err(bad());
            }
            patterns.push(Pattern { name: p.name.clone(), outcome, confirmed: false, regex: compile(&p.regex)? });
        }
    }
    let defaults = c.units.is_empty() && c.containers.is_empty() && c.identifiers.is_empty();
    let units = if defaults {
        builtin.map(|b| b.units.iter().map(|u| (*u).to_owned()).collect()).unwrap_or_default()
    } else {
        c.units.clone()
    };
    if units.is_empty() && c.containers.is_empty() && c.identifiers.is_empty() {
        return Err(bad());
    }
    Ok(Selector {
        product: c.product.clone(),
        units,
        containers: c.containers.clone(),
        identifiers: c.identifiers.clone(),
        patterns,
    })
}

/// Pure checks of a source's selectors (compiles every pattern).
pub fn validate(list: &[LoginSelectorConfig]) -> Result<(), AgentError> {
    LoginMatcher::new(list).map(|_| ())
}

/// What a selector matched by.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Selected {
    index: usize,
    /// `unit_match`, `container_match` or `identifier_claim`.
    pub reason: &'static str,
    pub verified: bool,
}

/// The reasons a product sign-in record can carry.
pub const REASONS: [&str; 3] = ["unit_match", "container_match", "identifier_claim"];
/// The profile label of a product sign-in record.
pub const PROFILE: &str = "product_login";

impl LoginMatcher {
    /// Compile `list` (empty: `None`).
    pub fn new(list: &[LoginSelectorConfig]) -> Result<Option<Self>, AgentError> {
        if list.is_empty() {
            return Ok(None);
        }
        if list.len() > MAX_SELECTORS {
            return Err(reject("source_product_logins"));
        }
        let selectors = list.iter().map(build).collect::<Result<Vec<_>, _>>()?;
        Ok(Some(Self { selectors }))
    }

    /// Whether any selector names containers (journalctl is then asked for `CONTAINER_NAME`).
    pub fn wants_container(&self) -> bool {
        self.selectors.iter().any(|s| !s.containers.is_empty())
    }

    /// The selector that picks a record with these fields: trusted ones first.
    pub fn select(&self, unit: Option<&str>, container: Option<&str>, ident: Option<&str>) -> Option<Selected> {
        let unit_hit = |s: &Selector| {
            unit.is_some_and(|u| {
                s.units.iter().any(|w| if w.ends_with('@') { u.starts_with(w.as_str()) } else { u == w })
            })
        };
        if let Some(index) = self.selectors.iter().position(unit_hit) {
            return Some(Selected { index, reason: "unit_match", verified: true });
        }
        if unit == Some("docker.service")
            && let Some(c) = container
            && let Some(index) = self.selectors.iter().position(|s| s.containers.iter().any(|w| w == c))
        {
            return Some(Selected { index, reason: "container_match", verified: true });
        }
        let ident = ident?;
        let index = self.selectors.iter().position(|s| s.identifiers.iter().any(|w| w == ident))?;
        Some(Selected { index, reason: "identifier_claim", verified: false })
    }

    /// The typed sign-in fact of `message` for the selected selector, when a pattern matches.
    pub fn extract(&self, sel: Selected, message: &[u8]) -> Option<Map> {
        let s = self.selectors.get(sel.index)?;
        let text = String::from_utf8_lossy(message.get(..message.len().min(MAX_MESSAGE)).unwrap_or_default());
        let text = text.trim_end_matches(['\n', '\r']);
        let (p, caps) = s.patterns.iter().find_map(|p| p.regex.captures(text).map(|c| (p, c)))?;
        let mut m = Map::from([
            ("product".into(), Value::from(s.product.as_str())),
            ("outcome".into(), Value::from(p.outcome)),
            ("pattern".into(), Value::from(p.name.as_str())),
            ("pattern_confirmed".into(), Value::Bool(p.confirmed)),
        ]);
        let account = caps.name("account").map(|a| a.as_str());
        m.insert("account".into(), account.and_then(clean_account).map_or(Value::Null, Value::from));
        let raw_addr = caps.name("addr").map(|a| a.as_str());
        m.insert("source_addr".into(), raw_addr.and_then(parse_addr).map_or(Value::Null, |a| Value::from(a.to_string())));
        if raw_addr.is_some_and(|a| parse_addr(a).is_none()) {
            m.insert("source_addr_unreadable".into(), Value::Bool(true));
        }
        if let Some(h) = caps.name("host").map(|h| h.as_str()).filter(|h| host_ok(h)) {
            m.insert("source_host".into(), Value::from(h));
        }
        Some(m)
    }
}

fn clean_account(a: &str) -> Option<String> {
    if a.is_empty() || a.chars().any(char::is_control) {
        return None;
    }
    Some(bounded_text(a, ACCOUNT_BUDGET).0)
}

fn host_ok(h: &str) -> bool {
    !h.is_empty() && h.len() <= HOST_BUDGET && h.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b':'))
}

/// An address as products write it: plain, `[addr]:port`, `addr:port` (IPv4 only), or an
/// IPv4-mapped IPv6 address (`::ffff:192.0.2.1`, given back as the IPv4 address).
pub fn parse_addr(raw: &str) -> Option<IpAddr> {
    let s = raw.trim_end_matches('.');
    let s = match s.strip_prefix('[') {
        Some(rest) => {
            let (inner, after) = rest.split_once(']')?;
            if !(after.is_empty() || after.strip_prefix(':').is_some_and(|p| !p.is_empty() && p.len() <= 5 && p.bytes().all(|b| b.is_ascii_digit()))) {
                return None;
            }
            inner
        }
        None => s,
    };
    let ip: IpAddr = match s.parse() {
        Ok(ip) => ip,
        Err(_) => {
            let (host, port) = s.rsplit_once(':')?;
            if port.is_empty() || port.len() > 5 || !port.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            IpAddr::V4(host.parse().ok()?)
        }
    };
    Some(match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(IpAddr::V6(v6), IpAddr::V4),
        v4 => v4,
    })
}

/// Re-validate a helper's `SPUD_LOGIN` object and rebuild it: only known members with
/// bounded, well-formed values pass; anything else refuses the whole object.
pub fn revalidate(v: &Value) -> Option<Value> {
    let m = v.as_object()?;
    if m.keys().any(|k| {
        !matches!(
            k.as_str(),
            "product" | "outcome" | "pattern" | "pattern_confirmed" | "account" | "source_addr" | "source_addr_unreadable" | "source_host"
        )
    }) {
        return None;
    }
    let product = m.get("product")?.as_str().filter(|s| label_ok(s, 32))?;
    let outcome = m.get("outcome")?.as_str().filter(|s| matches!(*s, "success" | "failure"))?;
    let pattern = m.get("pattern")?.as_str().filter(|s| label_ok(s, 32))?;
    let confirmed = m.get("pattern_confirmed")?.as_bool()?;
    let account = match m.get("account")? {
        Value::Null => Value::Null,
        Value::String(a) if !bounded_text(a, ACCOUNT_BUDGET).1 && !a.chars().any(char::is_control) => Value::from(a.as_str()),
        _ => return None,
    };
    let addr = match m.get("source_addr")? {
        Value::Null => Value::Null,
        Value::String(a) => Value::from(a.parse::<IpAddr>().ok()?.to_string()),
        _ => return None,
    };
    let mut out = Map::from([
        ("product".into(), Value::from(product)),
        ("outcome".into(), Value::from(outcome)),
        ("pattern".into(), Value::from(pattern)),
        ("pattern_confirmed".into(), Value::Bool(confirmed)),
        ("account".into(), account),
        ("source_addr".into(), addr),
    ]);
    if let Some(u) = m.get("source_addr_unreadable") {
        out.insert("source_addr_unreadable".into(), Value::Bool(u.as_bool()?));
    }
    if let Some(h) = m.get("source_host") {
        out.insert("source_host".into(), Value::from(h.as_str().filter(|h| host_ok(h))?));
    }
    Some(Value::Object(out))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn matcher(product: &str) -> LoginMatcher {
        let c = LoginSelectorConfig {
            product: product.into(),
            units: vec![],
            containers: vec![],
            identifiers: vec![],
            patterns: vec![],
        };
        LoginMatcher::new(&[c]).unwrap().unwrap()
    }

    fn get<'a>(m: &'a Map, k: &str) -> Option<&'a str> {
        m.get(k).and_then(Value::as_str)
    }

    /// Run `line` through `product`'s default unit selector: `(pattern, outcome, account, addr)`.
    fn run(product: &str, line: &str) -> Option<(String, String, Option<String>, Option<String>)> {
        let m = matcher(product);
        let unit = BUILTINS.iter().find(|b| b.product == product).unwrap().units[0];
        let unit = if unit.ends_with('@') { format!("{unit}example.service") } else { unit.to_owned() };
        let sel = m.select(Some(&unit), None, None).unwrap();
        let f = m.extract(sel, line.as_bytes())?;
        Some((
            get(&f, "pattern").unwrap().into(),
            get(&f, "outcome").unwrap().into(),
            get(&f, "account").map(Into::into),
            get(&f, "source_addr").map(Into::into),
        ))
    }

    fn some(p: &str, o: &str, a: Option<&str>, ip: Option<&str>) -> Option<(String, String, Option<String>, Option<String>)> {
        Some((p.into(), o.into(), a.map(Into::into), ip.map(Into::into)))
    }

    #[test]
    fn proxmox_ve_lines_and_look_alikes() {
        assert_eq!(
            run("proxmox_ve", "authentication failure; rhost=::ffff:192.0.2.10 user=root@pam msg=Authentication failure"),
            some("pve_auth_failure", "failure", Some("root@pam"), Some("192.0.2.10"))
        );
        assert_eq!(
            run("proxmox_ve", "<root@pam> successful auth for user 'admin@pve'"),
            some("pve_auth_success", "success", Some("admin@pve"), None)
        );
        // Look-alikes: quoted inside another line, or a different verb.
        assert_eq!(run("proxmox_ve", "worker said: authentication failure; rhost=192.0.2.10 user=x msg=y"), None);
        assert_eq!(run("proxmox_ve", "<root@pam> successful auth for user 'a' extra"), None);
        assert_eq!(run("proxmox_ve", "authentication failed; rhost=192.0.2.10 user=x msg=y"), None);
    }

    #[test]
    fn proxmox_backup_lines_and_look_alikes() {
        assert_eq!(
            run("proxmox_backup", "authentication failure; rhost=[::ffff:198.51.100.7]:60267 user=fake@pam msg=user account disabled or expired."),
            some("pbs_auth_failure", "failure", Some("fake@pam"), Some("198.51.100.7"))
        );
        assert_eq!(
            run("proxmox_backup", "2026-01-02T03:04:05+00:00: successful auth for user 'backup@pbs'"),
            some("pbs_auth_success", "success", Some("backup@pbs"), None)
        );
        assert_eq!(
            run("proxmox_backup", "authentication failure; rhost=[2001:db8::5]:443 user=x@pbs msg=bad"),
            some("pbs_auth_failure", "failure", Some("x@pbs"), Some("2001:db8::5"))
        );
        // An unreadable address keeps the line, marked.
        let m = matcher("proxmox_backup");
        let sel = m.select(Some("proxmox-backup-proxy.service"), None, None).unwrap();
        let f = m.extract(sel, b"authentication failure; rhost=unknown user=root@pam msg=AUTH_ERR").unwrap();
        assert_eq!(f.get("source_addr"), Some(&Value::Null));
        assert_eq!(f.get("source_addr_unreadable"), Some(&Value::Bool(true)));
        assert_eq!(run("proxmox_backup", "GET /api2/json: authentication failure; rhost=[::1]:1 user=x msg=y"), None);
    }

    #[test]
    fn vaultwarden_lines_and_look_alikes() {
        assert_eq!(
            run(
                "vaultwarden",
                "[2026-01-02 03:04:05.678][vaultwarden::api::identity][ERROR] Username or password is incorrect. Try again. IP: 203.0.113.9. Username: person@example.com."
            ),
            some("vw_password_failure", "failure", Some("person@example.com"), Some("203.0.113.9"))
        );
        assert_eq!(
            run(
                "vaultwarden",
                "[2026-01-02 03:04:05][vaultwarden::api::core::two_factor::authenticator][ERROR] Invalid TOTP code! Server time: 2026-01-02 03:04:05 UTC IP: 2001:db8::9"
            ),
            some("vw_totp_failure", "failure", None, Some("2001:db8::9"))
        );
        assert_eq!(
            run("vaultwarden", "[2026-01-02 03:04:05][vaultwarden::api::admin][ERROR] Invalid admin token. IP: 192.0.2.44"),
            some("vw_admin_failure", "failure", None, Some("192.0.2.44"))
        );
        // A request path quoting the phrase is not the line.
        assert_eq!(
            run("vaultwarden", "[x][request] GET /?q=Username or password is incorrect. Try again. IP: 192.0.2.1. Username: a."),
            None
        );
        assert_eq!(run("vaultwarden", "Username or password is incorrect. IP: 192.0.2.1. Username: a."), None);
    }

    #[test]
    fn home_assistant_lines_and_look_alikes() {
        let line = "2026-01-02 03:04:05.678 WARNING (MainThread) [homeassistant.components.http.ban] Login attempt or request with invalid authentication from host.example.net (192.0.2.77). Requested URL: '/auth/login_flow/x'. (Mozilla/5.0)";
        assert_eq!(run("home_assistant", line), some("ha_invalid_auth", "failure", None, Some("192.0.2.77")));
        let m = matcher("home_assistant");
        let sel = m.select(Some("home-assistant@example.service"), None, None).unwrap();
        assert_eq!(get(&m.extract(sel, line.as_bytes()).unwrap(), "source_host"), Some("host.example.net"));
        assert_eq!(
            run("home_assistant", "WARNING (MainThread) [homeassistant.components.http.ban] Login attempt or request with invalid authentication from 192.0.2.78"),
            some("ha_invalid_auth_old", "failure", None, Some("192.0.2.78"))
        );
        // Another component's logger, and the ban line, do not match.
        assert_eq!(
            run("home_assistant", "WARNING (MainThread) [custom_components.x] Login attempt or request with invalid authentication from h (192.0.2.1)."),
            None
        );
        assert_eq!(run("home_assistant", "WARNING (MainThread) [homeassistant.components.http.ban] Banned IP 192.0.2.1 for too many login attempts"), None);
    }

    #[test]
    fn selection_trusts_units_and_containers_and_marks_identifier_claims() {
        let c = LoginSelectorConfig {
            product: "vaultwarden".into(),
            units: vec![],
            containers: vec!["vaultwarden".into()],
            identifiers: vec!["vaultwarden".into()],
            patterns: vec![],
        };
        let m = LoginMatcher::new(&[c]).unwrap().unwrap();
        assert!(m.wants_container());
        let s = m.select(Some("docker.service"), Some("vaultwarden"), None).unwrap();
        assert_eq!((s.reason, s.verified), ("container_match", true));
        // The container name from another unit is not the daemon's record.
        assert_eq!(m.select(Some("user@1000.service"), Some("vaultwarden"), None), None);
        let s = m.select(Some("user@1000.service"), None, Some("vaultwarden")).unwrap();
        assert_eq!((s.reason, s.verified), ("identifier_claim", false));
        // Containers given: the default unit is not used.
        assert_eq!(m.select(Some("vaultwarden.service"), None, None), None);
    }

    #[test]
    fn custom_patterns_are_bounded_and_named() {
        let mk = |regex: &str| LoginSelectorConfig {
            product: "tailscale".into(),
            units: vec!["tailscaled.service".into()],
            containers: vec![],
            identifiers: vec![],
            patterns: vec![PatternConfig { name: "ts_login".into(), outcome: "success".into(), regex: regex.into() }],
        };
        let m = LoginMatcher::new(&[mk(r"^example login by (?P<account>\S+) from (?P<addr>\S+)$")]).unwrap().unwrap();
        let sel = m.select(Some("tailscaled.service"), None, None).unwrap();
        let f = m.extract(sel, b"example login by someone from 192.0.2.5:41641").unwrap();
        assert_eq!(get(&f, "source_addr"), Some("192.0.2.5"));
        assert_eq!(f.get("pattern_confirmed"), Some(&Value::Bool(false)));
        assert!(revalidate(&Value::Object(f)).is_some());
        assert!(LoginMatcher::new(&[mk(r"(?P<secret>.*)")]).is_err(), "unknown group name");
        assert!(LoginMatcher::new(&[mk(&"a".repeat(MAX_PATTERN_LEN + 1))]).is_err());
        assert!(LoginMatcher::new(&[mk(r"(")]).is_err());
        let mut no_patterns = mk("x");
        no_patterns.patterns.clear();
        assert!(LoginMatcher::new(&[no_patterns]).is_err(), "a product of one's own needs patterns");
    }

    #[test]
    fn revalidate_refuses_unknown_or_malformed_members() {
        let ok = Map::from([
            ("product".into(), Value::from("proxmox_ve")),
            ("outcome".into(), Value::from("failure")),
            ("pattern".into(), Value::from("pve_auth_failure")),
            ("pattern_confirmed".into(), Value::Bool(true)),
            ("account".into(), Value::from("root@pam")),
            ("source_addr".into(), Value::from("192.0.2.1")),
        ]);
        assert!(revalidate(&Value::Object(ok.clone())).is_some());
        for (k, v) in [
            ("outcome", Value::from("maybe")),
            ("source_addr", Value::from("not an address")),
            ("extra", Value::from("x")),
            ("account", Value::from("a\nb")),
        ] {
            let mut bad = ok.clone();
            bad.insert(k.into(), v);
            assert!(revalidate(&Value::Object(bad)).is_none(), "{k}");
        }
    }

    #[test]
    fn addresses_in_product_forms() {
        for (raw, want) in [
            ("192.0.2.1", "192.0.2.1"),
            ("::ffff:192.0.2.1", "192.0.2.1"),
            ("[::ffff:192.0.2.1]:5000", "192.0.2.1"),
            ("[2001:db8::1]:443", "2001:db8::1"),
            ("192.0.2.1:22", "192.0.2.1"),
            ("2001:db8::1", "2001:db8::1"),
        ] {
            assert_eq!(parse_addr(raw).map(|a| a.to_string()).as_deref(), Some(want), "{raw}");
        }
        for raw in ["unknown", "[::1]x", "1.2.3", "[::1]:999999"] {
            assert_eq!(parse_addr(raw), None, "{raw}");
        }
    }
}
