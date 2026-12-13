//! Owner-authored posture checks over declared metadata (BN-08).
//!
//! At most eight checks, all data: a check is a kind plus parameters, never a command
//! template, regex or script. Facts are declared metadata supplied by an approved
//! export; nothing here probes a host. A check whose facts are missing reports
//! `unknown`, never `pass`. Findings are advice and carry no authority; nothing is
//! hardened, patched or changed.

use crate::advisory::Severity;
use crate::context::Authority;
use crate::error::{IntelError, Result, codes};
use crate::inventory::{Bind, Listener, Proto};
use crate::limits::*;
use crate::text::{is_sha256_hex, is_token};
use serde::{Deserialize, Serialize};
use spud_proto::strict::Limits;
use std::collections::BTreeSet;

/// Policy document schema.
pub const POLICY_SCHEMA: &str = "spudguard.posture.policy.v1";
/// Facts document schema.
pub const FACTS_SCHEMA: &str = "spudguard.posture.facts.v1";

/// A permitted listener.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AllowedListener {
    /// Protocol.
    pub proto: Proto,
    /// Port.
    pub port: u16,
}

/// The six check kinds.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum CheckSpec {
    /// Any listener not in `allowed`.
    UnexpectedListener {
        /// Permitted proto/port pairs.
        allowed: Vec<AllowedListener>,
    },
    /// A wildcard or public bind not exempted by port.
    PublicBind {
        /// Ports allowed to bind widely.
        exempt_ports: Vec<u16>,
    },
    /// A container that is privileged or mounts a forbidden host path.
    RiskyContainer {
        /// Flag privileged containers.
        forbid_privileged: bool,
        /// Absolute host paths a container may not mount (or mount anything beneath). `/` forbids all host mounts.
        forbid_host_paths: Vec<String>,
    },
    /// Authentication or MFA status is unknown.
    AuthStatusUnknown {},
    /// A declared config hash differs from the owner-approved hash.
    ConfigDrift {
        /// Config identifier.
        config_id: String,
        /// Approved lower-case sha256.
        expected_sha256: String,
    },
    /// Backup verification is missing or too old.
    BackupVerificationMissing {
        /// Oldest acceptable verification age in seconds.
        max_age_secs: u64,
    },
}

/// One owner-authored check.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PostureCheck {
    /// Check identifier.
    pub id: String,
    /// Severity hint for findings from this check.
    pub severity: Severity,
    /// What to check.
    pub spec: CheckSpec,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawPolicy {
    schema: String,
    checks: Vec<PostureCheck>,
}

/// A validated policy of at most [`MAX_POSTURE_CHECKS`] checks.
#[derive(Clone, Debug)]
pub struct PosturePolicy {
    checks: Vec<PostureCheck>,
}

pub(crate) fn valid_host_path(p: &str) -> bool {
    p.starts_with('/')
        && p.len() <= MAX_TEXT_BYTES
        && p.bytes().all(|b| b.is_ascii_graphic())
        && !p.split('/').any(|c| c == "..")
}

/// Path components with empty (`//`) and `.` components dropped. `..` is refused by
/// [`valid_host_path`] before any comparison.
pub(crate) fn path_components(p: &str) -> impl Iterator<Item = &str> {
    p.split('/').filter(|c| !c.is_empty() && *c != ".")
}

/// `path` is `forbidden` or lies beneath it, compared per component after lexical
/// normalisation (review IN2): `//etc`, `/./etc` and `/var//run/x` are the same host paths
/// as `/etc` and `/var/run/x` and must not slip past a forbidden-path check.
pub(crate) fn path_under(path: &str, forbidden: &str) -> bool {
    let mut p = path_components(path);
    path_components(forbidden).all(|f| p.next() == Some(f))
}

impl PosturePolicy {
    /// Parse and validate a policy document.
    pub fn parse(bytes: &[u8]) -> Result<Self> {
        let limits = Limits {
            max_bytes: MAX_POLICY_BYTES,
            max_depth: 6,
            max_string_bytes: 256,
            max_container_items: 128,
            max_total_values: 2_048,
            allow_floats: false,
        };
        let raw: RawPolicy = spud_proto::from_slice(bytes, &limits)?;
        if raw.schema != POLICY_SCHEMA {
            return Err(IntelError::rejected(codes::BAD_POLICY));
        }
        Self::new(raw.checks)
    }

    /// Validate a list of checks.
    pub fn new(checks: Vec<PostureCheck>) -> Result<Self> {
        if checks.len() > MAX_POSTURE_CHECKS {
            return Err(IntelError::rejected(codes::TOO_MANY_CHECKS));
        }
        let mut ids = BTreeSet::new();
        for c in &checks {
            if !is_token(&c.id, MAX_TOKEN_BYTES) || !ids.insert(c.id.as_str()) {
                return Err(IntelError::rejected(codes::BAD_POLICY));
            }
            let ok = match &c.spec {
                CheckSpec::UnexpectedListener { allowed } => allowed.len() <= 64 && allowed.iter().all(|a| a.port != 0),
                CheckSpec::PublicBind { exempt_ports } => exempt_ports.len() <= 64,
                CheckSpec::RiskyContainer { forbid_host_paths, .. } => {
                    forbid_host_paths.len() <= 16 && forbid_host_paths.iter().all(|p| valid_host_path(p))
                }
                CheckSpec::AuthStatusUnknown {} => true,
                CheckSpec::ConfigDrift { config_id, expected_sha256 } => {
                    is_token(config_id, MAX_TOKEN_BYTES) && is_sha256_hex(expected_sha256)
                }
                CheckSpec::BackupVerificationMissing { max_age_secs } => {
                    (1..=MAX_AGE_CEILING_SECS).contains(max_age_secs)
                }
            };
            if !ok {
                return Err(IntelError::rejected(codes::BAD_POLICY));
            }
        }
        Ok(PosturePolicy { checks })
    }

    /// The checks.
    pub fn checks(&self) -> &[PostureCheck] {
        &self.checks
    }
}

/// A host mount.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MountFacts {
    /// Absolute host path.
    pub host_path: String,
    /// Mounted read-write.
    pub writable: bool,
}

/// Declared container metadata (from an approved safe export, never a Docker socket).
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ContainerFacts {
    /// Container identifier (token).
    pub id: String,
    /// Runs privileged.
    pub privileged: bool,
    /// Host mounts.
    pub mounts: Vec<MountFacts>,
}

/// MFA state.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Mfa {
    /// Enabled.
    Enabled,
    /// Disabled.
    Disabled,
    /// Not known.
    Unknown,
}

/// Declared authentication state.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuthFacts {
    /// MFA state.
    pub mfa: Mfa,
}

/// A declared config hash.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConfigFact {
    /// Config identifier.
    pub id: String,
    /// Observed lower-case sha256.
    pub sha256: String,
}

/// Declared backup state.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BackupFacts {
    /// When a restore/verification last succeeded (unix seconds), if ever.
    pub last_verified_at: Option<i64>,
}

/// Declared metadata for one device. Every section is optional: absent means unknown.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PostureFacts {
    /// Always [`FACTS_SCHEMA`].
    pub schema: String,
    /// Device identifier.
    pub device_id: String,
    /// Collection time (unix seconds).
    pub collected_at: i64,
    /// Listeners, if collected.
    #[serde(default)]
    pub listeners: Option<Vec<Listener>>,
    /// The listener list is complete.
    #[serde(default)]
    pub listeners_complete: bool,
    /// Containers, if collected.
    #[serde(default)]
    pub containers: Option<Vec<ContainerFacts>>,
    /// Authentication state, if known.
    #[serde(default)]
    pub auth: Option<AuthFacts>,
    /// Config hashes, if collected.
    #[serde(default)]
    pub configs: Option<Vec<ConfigFact>>,
    /// Backup state, if known.
    #[serde(default)]
    pub backup: Option<BackupFacts>,
}

impl PostureFacts {
    /// Parse and validate a facts document.
    pub fn parse(bytes: &[u8]) -> Result<Self> {
        let limits = Limits {
            max_bytes: MAX_FACTS_BYTES,
            max_depth: 6,
            max_string_bytes: 256,
            max_container_items: MAX_LISTENERS + 1,
            max_total_values: MAX_LISTENERS * 8 + 4_096,
            allow_floats: false,
        };
        let f: PostureFacts = spud_proto::from_slice(bytes, &limits)?;
        let bad = || Err(IntelError::rejected(codes::BAD_FACTS));
        if f.schema != FACTS_SCHEMA || !is_token(&f.device_id, MAX_TOKEN_BYTES) || f.collected_at < 0 {
            return bad();
        }
        if f.listeners.as_ref().is_some_and(|l| l.len() > MAX_LISTENERS) {
            return Err(IntelError::rejected(codes::TOO_MANY_LISTENERS));
        }
        if let Some(ls) = &f.listeners {
            let ok = ls.iter().all(|l| {
                l.port != 0
                    && match (l.attribution, l.package.as_deref()) {
                        (crate::inventory::Attribution::Attributed, Some(p)) => is_token(p, MAX_TEXT_BYTES),
                        (crate::inventory::Attribution::Unattributed, None) => true,
                        _ => false,
                    }
            });
            if !ok {
                return bad();
            }
        }
        if let Some(cs) = &f.containers {
            if cs.len() > MAX_CONTAINERS {
                return bad();
            }
            let ok = cs.iter().all(|c| {
                is_token(&c.id, MAX_TOKEN_BYTES)
                    && c.mounts.len() <= MAX_MOUNTS_PER_CONTAINER
                    && c.mounts.iter().all(|m| valid_host_path(&m.host_path))
            });
            if !ok {
                return bad();
            }
        }
        if let Some(cf) = &f.configs
            && (cf.len() > MAX_CONFIG_FACTS || !cf.iter().all(|c| is_token(&c.id, MAX_TOKEN_BYTES) && is_sha256_hex(&c.sha256)))
        {
            return bad();
        }
        if let Some(configs) = &f.configs {
            let mut ids = BTreeSet::new();
            if configs.iter().any(|c| !ids.insert(&c.id)) {
                return bad();
            }
        }
        Ok(f)
    }
}

/// Result of one check.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Outcome {
    /// The facts show the condition does not hold.
    Pass,
    /// The condition holds: worth attention.
    Violation,
    /// The needed facts are missing or incomplete: neither pass nor violation.
    Unknown,
}

/// One check result.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct PostureFinding {
    /// Check identifier.
    pub check_id: String,
    /// Owner-assigned severity hint.
    pub severity: Severity,
    /// Outcome.
    pub outcome: Outcome,
    /// Bounded, validated detail items (for example `tcp/8080`, `container:abc`).
    pub detail: Vec<String>,
    /// Detail items beyond the cap.
    pub omitted: u64,
    /// Always [`Authority::None`].
    pub authority: Authority,
}

fn finding(c: &PostureCheck, outcome: Outcome, mut detail: Vec<String>) -> PostureFinding {
    detail.sort();
    detail.dedup();
    let omitted = detail.len().saturating_sub(MAX_DETAIL_ITEMS) as u64;
    detail.truncate(MAX_DETAIL_ITEMS);
    PostureFinding { check_id: c.id.clone(), severity: c.severity, outcome, detail, omitted, authority: Authority::None }
}

fn proto_name(p: Proto) -> &'static str {
    match p {
        Proto::Tcp => "tcp",
        Proto::Udp => "udp",
    }
}

fn listener_check(
    c: &PostureCheck,
    facts: &PostureFacts,
    is_violation: impl Fn(&Listener) -> bool,
) -> PostureFinding {
    let Some(ls) = &facts.listeners else { return finding(c, Outcome::Unknown, Vec::new()) };
    let bad: Vec<String> =
        ls.iter().filter(|l| is_violation(l)).map(|l| format!("{}/{}", proto_name(l.proto), l.port)).collect();
    if !bad.is_empty() {
        finding(c, Outcome::Violation, bad)
    } else if facts.listeners_complete {
        finding(c, Outcome::Pass, Vec::new())
    } else {
        // An incomplete list cannot prove the absence of a violation.
        finding(c, Outcome::Unknown, Vec::new())
    }
}

impl PosturePolicy {
    /// Evaluate every check against one device's declared facts.
    pub fn evaluate(&self, facts: &PostureFacts, now: i64) -> Vec<PostureFinding> {
        self.checks.iter().map(|c| evaluate_one(c, facts, now)).collect()
    }
}

fn evaluate_one(c: &PostureCheck, facts: &PostureFacts, now: i64) -> PostureFinding {
    match &c.spec {
        CheckSpec::UnexpectedListener { allowed } => listener_check(c, facts, |l| {
            !allowed.iter().any(|a| a.proto == l.proto && a.port == l.port)
        }),
        CheckSpec::PublicBind { exempt_ports } => listener_check(c, facts, |l| {
            matches!(l.bind, Bind::Wildcard | Bind::Public) && !exempt_ports.contains(&l.port)
        }),
        CheckSpec::RiskyContainer { forbid_privileged, forbid_host_paths } => {
            let Some(cs) = &facts.containers else { return finding(c, Outcome::Unknown, Vec::new()) };
            let mut bad = Vec::new();
            for ct in cs {
                let risky_mount = ct.mounts.iter().any(|m| forbid_host_paths.iter().any(|f| path_under(&m.host_path, f)));
                if (*forbid_privileged && ct.privileged) || risky_mount {
                    bad.push(format!("container:{}", ct.id));
                }
            }
            finding(c, if bad.is_empty() { Outcome::Pass } else { Outcome::Violation }, bad)
        }
        CheckSpec::AuthStatusUnknown {} => match facts.auth {
            None => finding(c, Outcome::Violation, vec!["auth_missing".to_owned()]),
            Some(a) if a.mfa == Mfa::Unknown => finding(c, Outcome::Violation, vec!["mfa_unknown".to_owned()]),
            Some(_) => finding(c, Outcome::Pass, Vec::new()),
        },
        CheckSpec::ConfigDrift { config_id, expected_sha256 } => {
            let Some(cf) = &facts.configs else { return finding(c, Outcome::Unknown, Vec::new()) };
            match cf.iter().find(|x| &x.id == config_id) {
                None => finding(c, Outcome::Unknown, Vec::new()),
                Some(x) if &x.sha256 == expected_sha256 => finding(c, Outcome::Pass, Vec::new()),
                Some(_) => finding(c, Outcome::Violation, vec![format!("config:{config_id}")]),
            }
        }
        CheckSpec::BackupVerificationMissing { max_age_secs } => match facts.backup {
            None => finding(c, Outcome::Unknown, Vec::new()),
            Some(b) => match b.last_verified_at {
                None => finding(c, Outcome::Violation, vec!["never_verified".to_owned()]),
                Some(t) if t < 0 || t > now => finding(c, Outcome::Unknown, Vec::new()),
                Some(t) if now.saturating_sub(t) > i64::try_from(*max_age_secs).unwrap_or(i64::MAX) => {
                    finding(c, Outcome::Violation, vec!["verification_too_old".to_owned()])
                }
                Some(_) => finding(c, Outcome::Pass, Vec::new()),
            },
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::inventory::Attribution;
    use proptest::prelude::*;

    fn check(id: &str, spec: CheckSpec) -> PostureCheck {
        PostureCheck { id: id.into(), severity: Severity::Medium, spec }
    }

    fn l(proto: Proto, port: u16, bind: Bind) -> Listener {
        Listener { proto, port, bind, attribution: Attribution::Unattributed, package: None }
    }

    fn facts() -> PostureFacts {
        PostureFacts {
            schema: FACTS_SCHEMA.into(),
            device_id: "dev-1".into(),
            collected_at: 1_000,
            listeners: Some(vec![l(Proto::Tcp, 22, Bind::Wildcard), l(Proto::Tcp, 8080, Bind::Public), l(Proto::Udp, 53, Bind::Loopback)]),
            listeners_complete: true,
            containers: Some(vec![
                ContainerFacts { id: "web".into(), privileged: false, mounts: vec![MountFacts { host_path: "/srv/data".into(), writable: true }] },
                ContainerFacts { id: "agent".into(), privileged: true, mounts: vec![] },
                ContainerFacts { id: "sock".into(), privileged: false, mounts: vec![MountFacts { host_path: "/var/run/docker.sock".into(), writable: false }] },
            ]),
            auth: Some(AuthFacts { mfa: Mfa::Enabled }),
            configs: Some(vec![ConfigFact { id: "sshd".into(), sha256: "a".repeat(64) }]),
            backup: Some(BackupFacts { last_verified_at: Some(900) }),
        }
    }

    fn run(spec: CheckSpec, f: &PostureFacts) -> PostureFinding {
        PosturePolicy::new(vec![check("c1", spec)]).unwrap().evaluate(f, 1_000).remove(0)
    }

    #[test]
    fn test_unexpected_listener() {
        let spec = CheckSpec::UnexpectedListener { allowed: vec![AllowedListener { proto: Proto::Tcp, port: 22 }] };
        let r = run(spec.clone(), &facts());
        assert_eq!((r.outcome, r.detail.clone()), (Outcome::Violation, vec!["tcp/8080".to_owned(), "udp/53".to_owned()]));
        assert_eq!(r.authority, Authority::None);
        let mut f = facts();
        f.listeners = Some(vec![l(Proto::Tcp, 22, Bind::Wildcard)]);
        assert_eq!(run(spec.clone(), &f).outcome, Outcome::Pass);
        f.listeners_complete = false;
        assert_eq!(run(spec.clone(), &f).outcome, Outcome::Unknown, "an incomplete list cannot prove a pass");
        f.listeners = None;
        assert_eq!(run(spec, &f).outcome, Outcome::Unknown);
    }

    #[test]
    fn test_public_bind() {
        let r = run(CheckSpec::PublicBind { exempt_ports: vec![22] }, &facts());
        assert_eq!((r.outcome, r.detail), (Outcome::Violation, vec!["tcp/8080".to_owned()]));
        let r = run(CheckSpec::PublicBind { exempt_ports: vec![22, 8080] }, &facts());
        assert_eq!(r.outcome, Outcome::Pass);
    }

    #[test]
    fn test_risky_container() {
        let spec = CheckSpec::RiskyContainer { forbid_privileged: true, forbid_host_paths: vec!["/var/run".into()] };
        let r = run(spec, &facts());
        assert_eq!(r.outcome, Outcome::Violation);
        assert_eq!(r.detail, vec!["container:agent".to_owned(), "container:sock".to_owned()]);
        let spec = CheckSpec::RiskyContainer { forbid_privileged: false, forbid_host_paths: vec!["/".into()] };
        assert_eq!(run(spec, &facts()).detail.len(), 2, "'/' forbids every host mount");
        let spec = CheckSpec::RiskyContainer { forbid_privileged: false, forbid_host_paths: vec!["/srv/dat".into()] };
        assert_eq!(run(spec, &facts()).outcome, Outcome::Pass, "prefix matching is per path component");
        let mut f = facts();
        f.containers = None;
        let spec = CheckSpec::RiskyContainer { forbid_privileged: true, forbid_host_paths: vec![] };
        assert_eq!(run(spec, &f).outcome, Outcome::Unknown);
    }

    /// Review IN2: a non-normalised mount path (`//`, `.` components) named a forbidden host
    /// path without matching it, so the check passed.
    #[test]
    fn review_in2_unnormalised_mount_paths_still_match_forbidden_paths() {
        let mount = |p: &str| {
            let mut f = facts();
            f.containers = Some(vec![ContainerFacts {
                id: "sock".into(),
                privileged: false,
                mounts: vec![MountFacts { host_path: p.into(), writable: false }],
            }]);
            f
        };
        for forbidden in ["/var/run", "/var/run/", "/var/./run", "//var/run"] {
            for path in [
                "//var/run/docker.sock",
                "/var//run/docker.sock",
                "/./var/run/docker.sock",
                "/var/run/./docker.sock",
                "/var/run//",
                "/var/./run",
            ] {
                assert!(valid_host_path(path), "{path}");
                let spec = CheckSpec::RiskyContainer { forbid_privileged: false, forbid_host_paths: vec![forbidden.into()] };
                assert_eq!(run(spec, &mount(path)).outcome, Outcome::Violation, "{forbidden} vs {path}");
            }
            for path in ["/var/runner/x", "/var", "/srv/var/run", "/var/run.d"] {
                let spec = CheckSpec::RiskyContainer { forbid_privileged: false, forbid_host_paths: vec![forbidden.into()] };
                assert_eq!(run(spec, &mount(path)).outcome, Outcome::Pass, "{forbidden} vs {path}");
            }
        }
        let spec = CheckSpec::RiskyContainer { forbid_privileged: false, forbid_host_paths: vec!["//".into()] };
        assert_eq!(run(spec, &mount("/srv")).outcome, Outcome::Violation, "'//' is the root, as '/' is");
    }

    #[test]
    fn test_auth_status_unknown() {
        let mut f = facts();
        assert_eq!(run(CheckSpec::AuthStatusUnknown {}, &f).outcome, Outcome::Pass);
        f.auth = Some(AuthFacts { mfa: Mfa::Unknown });
        assert_eq!(run(CheckSpec::AuthStatusUnknown {}, &f).detail, vec!["mfa_unknown".to_owned()]);
        f.auth = None;
        assert_eq!(run(CheckSpec::AuthStatusUnknown {}, &f).outcome, Outcome::Violation);
        f.auth = Some(AuthFacts { mfa: Mfa::Disabled });
        assert_eq!(run(CheckSpec::AuthStatusUnknown {}, &f).outcome, Outcome::Pass, "known-disabled is not unknown");
    }

    #[test]
    fn test_config_drift() {
        let spec = |h: &str| CheckSpec::ConfigDrift { config_id: "sshd".into(), expected_sha256: h.into() };
        assert_eq!(run(spec(&"a".repeat(64)), &facts()).outcome, Outcome::Pass);
        assert_eq!(run(spec(&"b".repeat(64)), &facts()).outcome, Outcome::Violation);
        let other = CheckSpec::ConfigDrift { config_id: "other".into(), expected_sha256: "a".repeat(64) };
        assert_eq!(run(other, &facts()).outcome, Outcome::Unknown, "an unreported config is unknown, not clean");
    }

    #[test]
    fn test_backup_verification_missing() {
        let spec = CheckSpec::BackupVerificationMissing { max_age_secs: 200 };
        assert_eq!(run(spec.clone(), &facts()).outcome, Outcome::Pass);
        let spec_short = CheckSpec::BackupVerificationMissing { max_age_secs: 50 };
        assert_eq!(run(spec_short, &facts()).detail, vec!["verification_too_old".to_owned()]);
        let mut f = facts();
        f.backup = Some(BackupFacts { last_verified_at: None });
        assert_eq!(run(spec.clone(), &f).detail, vec!["never_verified".to_owned()]);
        f.backup = None;
        assert_eq!(run(spec, &f).outcome, Outcome::Unknown);
    }

    #[test]
    fn review_future_or_negative_backup_time_is_unknown() {
        let mut f = facts();
        for t in [-1, 1_001, i64::MAX] {
            f.backup = Some(BackupFacts { last_verified_at: Some(t) });
            assert_eq!(run(CheckSpec::BackupVerificationMissing { max_age_secs: 200 }, &f).outcome, Outcome::Unknown);
        }
    }

    #[test]
    fn review_duplicate_config_cannot_conceal_drift() {
        let doc = format!(r#"{{"schema":"{FACTS_SCHEMA}","device_id":"d","collected_at":1,"configs":[{{"id":"x","sha256":"{}"}},{{"id":"x","sha256":"{}"}}]}}"#, "a".repeat(64), "b".repeat(64));
        assert_eq!(PostureFacts::parse(doc.as_bytes()).unwrap_err().code(), "bad_posture_facts");
    }

    #[test]
    fn test_policy_limited_to_eight_owner_checks() {
        let checks: Vec<PostureCheck> = (0..9).map(|i| check(&format!("c{i}"), CheckSpec::AuthStatusUnknown {})).collect();
        assert_eq!(PosturePolicy::new(checks.clone()).unwrap_err().code(), "too_many_posture_checks");
        assert_eq!(PosturePolicy::new(checks[..8].to_vec()).unwrap().checks().len(), 8);
        let dup = vec![check("a", CheckSpec::AuthStatusUnknown {}), check("a", CheckSpec::AuthStatusUnknown {})];
        assert_eq!(PosturePolicy::new(dup).unwrap_err().code(), "bad_posture_policy");
        assert!(PosturePolicy::new(vec![check("bad id", CheckSpec::AuthStatusUnknown {})]).is_err());
    }

    #[test]
    fn test_policy_document_is_data_not_commands() {
        let doc = |checks: &str| format!("{{\"schema\":\"{POLICY_SCHEMA}\",\"checks\":[{checks}]}}");
        let ok = doc(r#"{"id":"c1","severity":"high","spec":{"kind":"public_bind","exempt_ports":[22]}}"#);
        assert_eq!(PosturePolicy::parse(ok.as_bytes()).unwrap().checks().len(), 1);
        for bad in [
            r#"{"id":"c1","severity":"high","spec":{"kind":"run_command","argv":["rm","-rf","/"]}}"#,
            r#"{"id":"c1","severity":"high","spec":{"kind":"public_bind","exempt_ports":[22],"command":"x"}}"#,
            r#"{"id":"c1","severity":"high","spec":{"kind":"risky_container","forbid_privileged":true,"forbid_host_paths":["../etc"]}}"#,
            r#"{"id":"c1","severity":"high","spec":{"kind":"config_drift","config_id":"x","expected_sha256":"short"}}"#,
            r#"{"id":"c1","severity":"high","spec":{"kind":"backup_verification_missing","max_age_secs":0}}"#,
            r#"{"id":"c1","severity":"urgent","spec":{"kind":"auth_status_unknown"}}"#,
            r#"{"id":"c1","severity":"high","hook":"x","spec":{"kind":"auth_status_unknown"}}"#,
        ] {
            assert!(PosturePolicy::parse(doc(bad).as_bytes()).is_err(), "{bad}");
        }
    }

    #[test]
    fn test_facts_document_validation() {
        let good = |extra: &str| {
            format!("{{\"schema\":\"{FACTS_SCHEMA}\",\"device_id\":\"d1\",\"collected_at\":5{extra}}}")
        };
        assert!(PostureFacts::parse(good("").as_bytes()).is_ok(), "all sections optional");
        for extra in [
            r#","secrets":{"k":"v"}"#,
            r#","containers":[{"id":"c","privileged":false,"mounts":[{"host_path":"relative","writable":true}]}]"#,
            r#","containers":[{"id":"c","privileged":false,"mounts":[{"host_path":"/a/../b","writable":true}]}]"#,
            r#","configs":[{"id":"x","sha256":"nothex"}]"#,
            r#","listeners":[{"proto":"tcp","port":22,"bind":"wildcard","attribution":"attributed"}]"#,
        ] {
            assert!(PostureFacts::parse(good(extra).as_bytes()).is_err(), "{extra}");
        }
        let mut f = String::from("[");
        f.push_str(&vec![r#"{"proto":"tcp","port":1,"bind":"loopback","attribution":"unattributed"}"#; MAX_LISTENERS + 1].join(","));
        f.push(']');
        assert!(PostureFacts::parse(good(&format!(",\"listeners\":{f}")).as_bytes()).is_err());
    }

    #[test]
    fn test_detail_is_capped() {
        let mut f = facts();
        f.listeners = Some((1..=40).map(|p| l(Proto::Tcp, p, Bind::Public)).collect());
        let r = run(CheckSpec::PublicBind { exempt_ports: vec![] }, &f);
        assert_eq!((r.detail.len(), r.omitted), (MAX_DETAIL_ITEMS, 24));
    }

    proptest! {
        #[test]
        fn prop_policy_and_facts_parsers_never_panic(data in proptest::collection::vec(any::<u8>(), 0..2048)) {
            let _ = PosturePolicy::parse(&data);
            let _ = PostureFacts::parse(&data);
        }
    }
}
