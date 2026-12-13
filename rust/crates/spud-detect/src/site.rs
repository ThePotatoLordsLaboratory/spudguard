//! Site-specific routine-retention bindings (same TOML schema as `spud_ingest::site`;
//! the two crates share no dependency, so each carries the typed view it needs).
//!
//! Everything that names a real machine, account, address, key fingerprint or
//! install path lives in the operator's private site file, never in source.
//! An unconfigured install ([`RoutineSite::default`]) binds nothing: every
//! routine classifier answers "not routine", so events stay eligible for review
//! (fail closed). A binding only labels evidence for retention; it grants no
//! authority and authenticates no endpoint.

use serde::Deserialize;
use std::fmt;
use std::net::IpAddr;

/// Maximum entries per binding list (bounded configuration).
pub const MAX_ENTRIES: usize = 64;
const MAX_COMMAND: usize = 400;

/// Audit command families the classifier knows (`routine_sessions.AUDIT_FAMILIES`).
pub const KNOWN_AUDIT_FAMILIES: [&str; 4] =
    ["docker_healthcheck", "no_mptcp_containers", "sysstat_sa1", "dpkg_savelog"];

/// A rejected site value. Names the field and a fixed reason, never the value.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SiteError {
    /// Dotted configuration path.
    pub field: String,
    /// Fixed reason code.
    pub reason: &'static str,
}

impl SiteError {
    /// A new error for `field`.
    pub fn new(field: impl Into<String>, reason: &'static str) -> Self {
        Self { field: field.into(), reason }
    }
}

impl fmt::Display for SiteError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.field, self.reason)
    }
}

impl std::error::Error for SiteError {}

fn check(ok: bool, field: &str, reason: &'static str) -> Result<(), SiteError> {
    if ok { Ok(()) } else { Err(SiteError::new(field, reason)) }
}

/// Wazuh agent IDs are exactly three ASCII digits.
pub fn valid_agent_id(s: &str) -> bool {
    s.len() == 3 && s.bytes().all(|b| b.is_ascii_digit())
}

/// A host label: 1..=64 of `[A-Za-z0-9._-]`, not starting with `-` or `.`.
pub fn valid_host(s: &str) -> bool {
    (1..=64).contains(&s.len())
        && !s.starts_with(['-', '.'])
        && s.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

/// A service or user account name.
pub fn valid_account(s: &str) -> bool {
    let mut bytes = s.bytes();
    (1..=32).contains(&s.len())
        && bytes.next().is_some_and(|b| b.is_ascii_lowercase() || b == b'_')
        && bytes.all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'_' | b'.' | b'-'))
}

/// A canonical textual IP address (the alert's `srcip` is compared as text).
pub fn valid_ip(s: &str) -> bool {
    s.parse::<IpAddr>().is_ok_and(|ip| ip.to_string() == s)
}

/// An OpenSSH `SHA256:` fingerprint.
pub fn valid_fingerprint(s: &str) -> bool {
    s.strip_prefix("SHA256:")
        .is_some_and(|b| b.len() == 43 && b.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'+' || c == b'/'))
}

/// A single-line command or path: printable ASCII, absolute, bounded.
pub fn valid_command(s: &str) -> bool {
    !s.is_empty() && s.len() <= MAX_COMMAND && s.starts_with('/') && s.bytes().all(|b| (0x20..0x7f).contains(&b))
}

/// An absolute directory prefix ending in `/`.
pub fn valid_dir_prefix(s: &str) -> bool {
    valid_command(s) && s.ends_with('/')
}

/// An opaque collector label or manager name claim.
pub fn valid_label(s: &str) -> bool {
    valid_host(s)
}

/// Service-account session binding (`routine_sessions.binding`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SessionBinding {
    /// Wazuh agent ID of the host.
    pub agent_id: String,
    /// Agent name; must also match the predecoder hostname.
    pub host: String,
    /// Service account the session runs as.
    pub account: String,
    /// Expected source address of the account's SSH logins.
    pub source_ip: String,
    /// Exact sudo command of the account's routine job, if it uses sudo.
    #[serde(default)]
    pub command: Option<String>,
    /// Whether session keys are prefixed with the agent ID (`ID:pid`).
    #[serde(default)]
    pub scoped_keys: bool,
}

impl SessionBinding {
    /// The session-key prefix (`""` or `"ID:"`).
    pub fn key_prefix(&self) -> String {
        if self.scoped_keys { format!("{}:", self.agent_id) } else { String::new() }
    }
}

/// Approved administrator SSH session (`admin_sessions.approved`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AdminSsh {
    /// Wazuh agent ID.
    pub agent_id: String,
    /// Agent name.
    pub host: String,
    /// Administrator account.
    pub account: String,
    /// Administrator workstation address.
    pub source_ip: String,
    /// Pinned public-key fingerprint (`SHA256:...`).
    pub fingerprint: String,
}

/// Exact observed `root -> account` sudo form (`admin_sessions.runas_data`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RunAs {
    /// Working directory the sudo record shows.
    pub pwd: String,
    /// Command the sudo record shows.
    pub command: String,
}

/// Exact operator-tool subcommand family (`admin_sessions.stopgap_subcommand`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Stopgap {
    /// Executable prefix of the operator tool (command up to its subcommand).
    pub exec: String,
    /// Directory prefix the `prepare` subcommand may point into (ends in `/`).
    pub job_root: String,
}

/// Approved administrator sudo session (`admin_sessions.approved_sudo`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AdminSudo {
    /// Wazuh agent ID.
    pub agent_id: String,
    /// Agent name.
    pub host: String,
    /// Administrator account.
    pub account: String,
    /// Exact seeded status command.
    pub command: String,
    /// Optional exact observed run-as form.
    #[serde(default)]
    pub runas: Option<RunAs>,
    /// Optional operator-tool subcommands.
    #[serde(default)]
    pub stopgap: Option<Stopgap>,
}

/// Integration-account SSH sessions on the manager itself.
#[derive(Clone, Debug, Default, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Integration {
    /// Agent ID of the manager's own agent.
    pub agent_id: String,
    /// Address the integration accounts connect from.
    pub source_ip: String,
    /// Integration account names.
    pub accounts: Vec<String>,
}

/// Auditd routine-command binding for one host (`routine_sessions.AUDIT_AGENTS`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuditHost {
    /// Agent name (and host key).
    pub host: String,
    /// Wazuh agent ID.
    pub agent_id: String,
    /// Agent address, when the agent record carries one.
    #[serde(default)]
    pub ip: Option<String>,
    /// Routine command families allowed on this host ([`KNOWN_AUDIT_FAMILIES`]).
    #[serde(default)]
    pub families: Vec<String>,
    /// Log names `savelog` may rotate here (required for `dpkg_savelog`).
    #[serde(default)]
    pub savelog_names: Vec<String>,
}

/// Routine-retention site bindings. `Default` is the unconfigured, fail-closed state.
#[derive(Clone, Debug, Default, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RoutineRules {
    /// Service-account session bindings.
    #[serde(default)]
    pub session: Vec<SessionBinding>,
    /// Administrator SSH approvals.
    #[serde(default)]
    pub admin_ssh: Vec<AdminSsh>,
    /// Administrator sudo approvals.
    #[serde(default)]
    pub admin_sudo: Vec<AdminSudo>,
    /// Integration accounts on the manager.
    #[serde(default)]
    pub integration: Option<Integration>,
    /// Audit command bindings.
    #[serde(default)]
    pub audit_host: Vec<AuditHost>,
    /// Scheduled sudo by a service account. `spud-ingest` reads and checks this kind; it is
    /// named here only so that a site file holding it still loads. Nothing in this crate
    /// uses it, so such a run gets no retention label from this crate.
    #[serde(default)]
    pub service_sudo: Unread,
}

/// A part of the site file this crate accepts and does not read.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Unread;

impl<'de> Deserialize<'de> for Unread {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        serde::de::IgnoredAny::deserialize(deserializer).map(|_| Unread)
    }
}

/// Validated site facts for routine retention.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RoutineSite {
    collector_id: String,
    manager_name: String,
    rules: RoutineRules,
}

impl RoutineSite {
    /// Validate and build. An empty `collector_id` is the unconfigured state and
    /// requires empty rules.
    pub fn new(collector_id: &str, manager_name: &str, rules: RoutineRules) -> Result<Self, SiteError> {
        let site = Self { collector_id: collector_id.to_owned(), manager_name: manager_name.to_owned(), rules };
        site.validate()?;
        Ok(site)
    }

    /// The collector label every routine policy applies to (empty = unconfigured).
    pub fn collector_id(&self) -> &str {
        &self.collector_id
    }

    /// The manager name claim.
    pub fn manager_name(&self) -> &str {
        &self.manager_name
    }

    /// The bindings.
    pub fn rules(&self) -> &RoutineRules {
        &self.rules
    }

    /// True when `collector` is the configured collector. Never true when unconfigured.
    pub fn applies_to(&self, collector: &str) -> bool {
        !self.collector_id.is_empty() && self.collector_id == collector
    }

    /// Re-check every invariant.
    pub fn validate(&self) -> Result<(), SiteError> {
        let r = &self.rules;
        let empty = r.session.is_empty()
            && r.admin_ssh.is_empty()
            && r.admin_sudo.is_empty()
            && r.integration.is_none()
            && r.audit_host.is_empty();
        if self.collector_id.is_empty() && self.manager_name.is_empty() {
            return check(empty, "routine", "bindings_require_collector");
        }
        check(valid_label(&self.collector_id), "collector.id", "invalid_label")?;
        check(valid_label(&self.manager_name), "collector.manager", "invalid_label")?;
        for (list, len) in [
            ("routine.session", r.session.len()),
            ("routine.admin_ssh", r.admin_ssh.len()),
            ("routine.admin_sudo", r.admin_sudo.len()),
            ("routine.audit_host", r.audit_host.len()),
        ] {
            check(len <= MAX_ENTRIES, list, "too_many_entries")?;
        }
        for (i, b) in r.session.iter().enumerate() {
            let f = |n: &str| format!("routine.session[{i}].{n}");
            check(valid_agent_id(&b.agent_id), &f("agent_id"), "invalid_agent_id")?;
            check(valid_host(&b.host), &f("host"), "invalid_host")?;
            check(valid_account(&b.account), &f("account"), "invalid_account")?;
            check(valid_ip(&b.source_ip), &f("source_ip"), "invalid_ip")?;
            if let Some(c) = &b.command {
                check(valid_command(c), &f("command"), "invalid_command")?;
            }
            check(
                r.session.iter().take(i).all(|o| o.agent_id != b.agent_id),
                &f("agent_id"),
                "duplicate_agent_id",
            )?;
        }
        check(r.session.iter().filter(|b| !b.scoped_keys).count() <= 1, "routine.session", "ambiguous_unscoped_keys")?;
        for (i, b) in r.admin_ssh.iter().enumerate() {
            let f = |n: &str| format!("routine.admin_ssh[{i}].{n}");
            check(valid_agent_id(&b.agent_id), &f("agent_id"), "invalid_agent_id")?;
            check(valid_host(&b.host), &f("host"), "invalid_host")?;
            check(valid_account(&b.account), &f("account"), "invalid_account")?;
            check(valid_ip(&b.source_ip), &f("source_ip"), "invalid_ip")?;
            check(valid_fingerprint(&b.fingerprint), &f("fingerprint"), "invalid_fingerprint")?;
            check(r.admin_ssh.iter().take(i).all(|o| o.agent_id != b.agent_id), &f("agent_id"), "duplicate_agent_id")?;
        }
        for (i, b) in r.admin_sudo.iter().enumerate() {
            let f = |n: &str| format!("routine.admin_sudo[{i}].{n}");
            check(valid_agent_id(&b.agent_id), &f("agent_id"), "invalid_agent_id")?;
            check(valid_host(&b.host), &f("host"), "invalid_host")?;
            check(valid_account(&b.account), &f("account"), "invalid_account")?;
            check(valid_command(&b.command), &f("command"), "invalid_command")?;
            check(r.admin_sudo.iter().take(i).all(|o| o.agent_id != b.agent_id), &f("agent_id"), "duplicate_agent_id")?;
            if let Some(run) = &b.runas {
                check(valid_command(&run.pwd), &f("runas.pwd"), "invalid_path")?;
                check(valid_command(&run.command), &f("runas.command"), "invalid_command")?;
            }
            if let Some(s) = &b.stopgap {
                check(valid_command(&s.exec), &f("stopgap.exec"), "invalid_command")?;
                check(valid_dir_prefix(&s.job_root), &f("stopgap.job_root"), "invalid_path")?;
            }
        }
        if let Some(i) = &r.integration {
            check(valid_agent_id(&i.agent_id), "routine.integration.agent_id", "invalid_agent_id")?;
            check(valid_ip(&i.source_ip), "routine.integration.source_ip", "invalid_ip")?;
            check(
                !i.accounts.is_empty() && i.accounts.len() <= MAX_ENTRIES,
                "routine.integration.accounts",
                "invalid_length",
            )?;
            check(i.accounts.iter().all(|a| valid_account(a)), "routine.integration.accounts", "invalid_account")?;
        }
        for (i, h) in r.audit_host.iter().enumerate() {
            let f = |n: &str| format!("routine.audit_host[{i}].{n}");
            check(valid_host(&h.host), &f("host"), "invalid_host")?;
            check(valid_agent_id(&h.agent_id), &f("agent_id"), "invalid_agent_id")?;
            if let Some(ip) = &h.ip {
                check(valid_ip(ip), &f("ip"), "invalid_ip")?;
            }
            check(
                h.families.iter().all(|x| KNOWN_AUDIT_FAMILIES.contains(&x.as_str())),
                &f("families"),
                "unknown_family",
            )?;
            let needs_names = h.families.iter().any(|x| x == "dpkg_savelog");
            check(
                needs_names == !h.savelog_names.is_empty() && h.savelog_names.len() <= MAX_ENTRIES,
                &f("savelog_names"),
                "savelog_names_mismatch",
            )?;
            check(
                h.savelog_names.iter().all(|n| (1..=64).contains(&n.len()) && valid_host(n)),
                &f("savelog_names"),
                "invalid_name",
            )?;
            check(r.audit_host.iter().take(i).all(|o| o.host != h.host), &f("host"), "duplicate_host")?;
        }
        Ok(())
    }
}

/// A documentation-range site for tests and examples (`example.test`, `192.0.2.0/24`).
/// It names no real machine and is never used by production code paths.
#[doc(hidden)]
pub mod testing {
    use super::*;

    pub const COLLECTOR: &str = "collector.example.test";
    pub const MANAGER: &str = "manager.example.test";
    pub const SVC_ACCOUNT: &str = "svc-exec";
    pub const SVC_COMMAND: &str = "/usr/bin/python3 -I -B /opt/example/svc-exec.py";
    pub const DNS_ACCOUNT: &str = "svc-dns";
    pub const DNS_COMMAND: &str = "/usr/bin/python3 -I -B /opt/example/svc-dns.py";
    pub const ADMIN_IP: &str = "192.0.2.10";
    pub const ADMIN: &str = "exadmin";
    pub const RUNAS_PWD: &str = "/opt/example-supervisor";
    pub const RUNAS_COMMAND: &str = "/opt/example-supervisor/status.py status";
    pub const FINGERPRINT: &str = "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";

    pub fn rules() -> RoutineRules {
        let s = String::from;
        RoutineRules {
            session: vec![
                SessionBinding {
                    agent_id: s("002"),
                    host: s("node-a.example.test"),
                    account: s(SVC_ACCOUNT),
                    source_ip: s(ADMIN_IP),
                    command: Some(s(SVC_COMMAND)),
                    scoped_keys: false,
                },
                SessionBinding {
                    agent_id: s("019"),
                    host: s("infer.example.test"),
                    account: s("svc-query"),
                    source_ip: s("192.0.2.89"),
                    command: None,
                    scoped_keys: true,
                },
                SessionBinding {
                    agent_id: s("020"),
                    host: s("dns.example.test"),
                    account: s(DNS_ACCOUNT),
                    source_ip: s(ADMIN_IP),
                    command: Some(s(DNS_COMMAND)),
                    scoped_keys: true,
                },
            ],
            admin_ssh: vec![
                AdminSsh {
                    agent_id: s("021"),
                    host: s("nas-a.example.test"),
                    account: s(ADMIN),
                    source_ip: s(ADMIN_IP),
                    fingerprint: s(FINGERPRINT),
                },
                AdminSsh {
                    agent_id: s("008"),
                    host: s("nas-b.example.test"),
                    account: s("root"),
                    source_ip: s(ADMIN_IP),
                    fingerprint: s(FINGERPRINT),
                },
            ],
            admin_sudo: vec![AdminSudo {
                agent_id: s("021"),
                host: s("nas-a.example.test"),
                account: s(ADMIN),
                command: s("/usr/bin/python3 -ISB /opt/example/opctl status"),
                runas: Some(RunAs { pwd: s(RUNAS_PWD), command: s(RUNAS_COMMAND) }),
                stopgap: Some(Stopgap { exec: s("/usr/bin/python3 -ISB /opt/example/opctl"), job_root: s("/srv/example-jobs/") }),
            }],
            integration: Some(Integration {
                agent_id: s("000"),
                source_ip: s(ADMIN_IP),
                accounts: vec![s("svc-sync-a"), s("svc-sync-b"), s("svc-sync-c"), s("svc-sync-d")],
            }),
            audit_host: vec![
                AuditHost {
                    host: s("manager.example.test"),
                    agent_id: s("000"),
                    ip: None,
                    families: vec![s("sysstat_sa1"), s("dpkg_savelog")],
                    savelog_names: ["dpkg.arch", "dpkg.diversions", "dpkg.statoverride", "dpkg.status"].map(s).to_vec(),
                },
                AuditHost {
                    host: s("app-a.example.test"),
                    agent_id: s("015"),
                    ip: Some(s("192.0.2.76")),
                    families: ["no_mptcp_containers", "sysstat_sa1", "dpkg_savelog"].map(s).to_vec(),
                    savelog_names: ["apt.extended_states", "dpkg.arch", "dpkg.diversions", "dpkg.statoverride", "dpkg.status"]
                        .map(s)
                        .to_vec(),
                },
                AuditHost {
                    host: s("app-b.example.test"),
                    agent_id: s("017"),
                    ip: Some(s("192.0.2.75")),
                    families: ["docker_healthcheck", "no_mptcp_containers", "sysstat_sa1", "dpkg_savelog"].map(s).to_vec(),
                    savelog_names: ["dpkg.arch", "dpkg.diversions", "dpkg.statoverride"].map(s).to_vec(),
                },
            ],
            service_sudo: Unread,
        }
    }

    pub fn site() -> RoutineSite {
        RoutineSite::new(COLLECTOR, MANAGER, rules()).unwrap_or_default()
    }
}

#[cfg(test)]
mod tests {
    use super::testing;
    use super::*;

    #[test]
    fn unconfigured_binds_nothing() {
        let site = RoutineSite::default();
        assert!(site.validate().is_ok());
        assert!(!site.applies_to(""));
        assert!(!site.applies_to("anything"));
        assert!(RoutineSite::new("", "", testing::rules()).is_err());
    }

    #[test]
    fn example_site_validates_and_rejects_bad_values() {
        let site = testing::site();
        assert!(site.applies_to(testing::COLLECTOR));
        assert!(!site.applies_to("other"));
        let mut r = testing::rules();
        r.session[0].source_ip = "192.0.2.010".into();
        assert!(RoutineSite::new(testing::COLLECTOR, testing::MANAGER, r).is_err());
        let mut r = testing::rules();
        r.admin_ssh[0].fingerprint = "SHA256:short".into();
        assert!(RoutineSite::new(testing::COLLECTOR, testing::MANAGER, r).is_err());
        let mut r = testing::rules();
        r.session[1].scoped_keys = false;
        assert_eq!(
            RoutineSite::new(testing::COLLECTOR, testing::MANAGER, r).unwrap_err().reason,
            "ambiguous_unscoped_keys"
        );
        let mut r = testing::rules();
        r.audit_host[0].savelog_names.clear();
        assert!(RoutineSite::new(testing::COLLECTOR, testing::MANAGER, r).is_err());
        let mut r = testing::rules();
        r.session[0].command = Some("relative cmd".into());
        assert!(RoutineSite::new(testing::COLLECTOR, testing::MANAGER, r).is_err());
    }
}
