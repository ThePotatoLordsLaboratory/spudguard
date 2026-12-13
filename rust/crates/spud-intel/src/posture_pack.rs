//! Owner-authored exposure and posture pack (BN-08, `docs/DEFENSE-RESEARCH.md`).
//!
//! The owner writes down what one host should look like ([`PosturePack`]); an approved export
//! supplies what it did look like ([`HostSnapshot`]); [`PosturePack::evaluate`] compares the two
//! and returns a [`PostureReport`]. This is a short list of owner statements, not a CIS scanner.
//! [`crate::posture`] keeps the generic checks; this module adds bind addresses, per-host
//! declarations, container namespaces, expiry and a canonical report.
//!
//! ## Pack (`spudguard.posture-pack.declared.v1`)
//!
//! ```json
//! {"schema":"spudguard.posture-pack.declared.v1","pack_id":"pack-1","host_id":"host-a",
//!  "authored_at":1793000000,"expires_at":1800000000,"max_snapshot_age_secs":86400,
//!  "listeners":[{"proto":"tcp","port":22,"bind":"private","management":true}],
//!  "management_paths":[{"id":"admin-ui","port":443,"path":"/admin","bind":"loopback"}],
//!  "configs":[{"id":"sshd","class":"ssh","path":"/etc/ssh/sshd_config","sha256":"<64 hex>"}],
//!  "containers":[{"id":"dns","host_network":true}],
//!  "backup":{"protected":true,"max_age_secs":604800}}
//! ```
//!
//! ## Snapshot (`spudguard.posture-pack.snapshot.v1`)
//!
//! ```json
//! {"schema":"spudguard.posture-pack.snapshot.v1","host_id":"host-a",
//!  "retrieved_at":1793000500,"expires_at":1793086900,
//!  "listeners_complete":true,"listeners":[{"proto":"tcp","port":22,"address":"0.0.0.0"}],
//!  "published_paths_complete":true,"published_paths":[{"port":443,"address":"::1","path":"/admin"}],
//!  "configs":[{"path":"/etc/ssh/sshd_config","sha256":"<64 hex>","observed_at":1793000400}],
//!  "containers_complete":true,"containers":[{"id":"dns","privileged":false,"host_network":true,
//!   "host_pid":false,"host_ipc":false,"mounts":[{"host_path":"/srv/dns","writable":true}]}],
//!  "backup":{"state":"verified","verified_at":1792990000}}
//! ```
//!
//! ## Rules
//!
//! * **Advice only.** The report carries [`Authority::None`]. Nothing is probed or changed.
//! * **Never silently healthy.** A missing, partial, stale or expired observation is a finding
//!   and turns its section `unknown`. An expired pack or snapshot is not compared at all.
//! * **Secrets are refused, not redacted.** A document that looks as if it carries a key, an
//!   authorization header, a URL or query string, an environment dump or a workflow body is
//!   refused whole with [`IntelError::SecretBearing`], which names the kind and never the text.
//!   The detector is a tripwire for export mistakes; it cannot recognise every secret. The strict
//!   schema is the main bound: unknown fields are refused and no field takes free text.
//! * **No digest, address or raw path in a report.** Findings name owner identifiers, port
//!   numbers and bind scopes; container names are restricted identifiers from the snapshot.

use crate::advisory::Severity;
use crate::context::{Authority, Freshness};
use crate::engine::classify;
use crate::error::{IntelError, Result, codes};
use crate::inventory::{Bind, Proto};
use crate::limits::*;
use crate::posture::{MountFacts, Outcome, path_components, path_under, valid_host_path};
use crate::text::{is_label, is_sha256_hex, is_token};
use crate::threat_brief::PortClass;
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use spud_proto::Value;
use spud_proto::strict::{self, Limits};
use std::cmp::Reverse;
use std::collections::{BTreeSet, HashMap};
use std::fmt;
use std::net::IpAddr;

/// Owner-authored pack document schema.
pub const PACK_SCHEMA: &str = "spudguard.posture-pack.declared.v1";
/// Host snapshot document schema.
pub const SNAPSHOT_SCHEMA: &str = "spudguard.posture-pack.snapshot.v1";
/// Report document schema.
pub const REPORT_SCHEMA: &str = "spudguard.posture-pack.v1";

// ----- secret-bearing input -----

/// Why a document was refused as secret-bearing. Carries no part of the document.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SecretKind {
    /// A PEM block or another private-key format.
    PrivateKey,
    /// An `Authorization`, `Cookie` or bearer/basic credential.
    AuthorizationHeader,
    /// A URL or an HTTP query string.
    Url,
    /// An automation workflow body.
    WorkflowBody,
    /// A `KEY=VALUE` assignment or an environment field.
    Environment,
    /// A well-known credential token shape.
    CredentialToken,
    /// A field whose name says it holds a credential.
    CredentialField,
    /// The hash of a file whose content is itself a secret.
    SecretFile,
}

impl SecretKind {
    /// Stable, log-safe name.
    pub const fn code(self) -> &'static str {
        match self {
            SecretKind::PrivateKey => "private_key",
            SecretKind::AuthorizationHeader => "authorization_header",
            SecretKind::Url => "url",
            SecretKind::WorkflowBody => "workflow_body",
            SecretKind::Environment => "environment",
            SecretKind::CredentialToken => "credential_token",
            SecretKind::CredentialField => "credential_field",
            SecretKind::SecretFile => "secret_file",
        }
    }
}

impl fmt::Display for SecretKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.code())
    }
}

/// `Bearer <x>` or `Basic <x>` anywhere in lower-cased text.
fn has_auth_scheme(lower: &str) -> bool {
    let mut words = lower.split_whitespace().peekable();
    while let Some(w) = words.next() {
        let Some(next) = words.peek() else { break };
        match w.rsplit(|c: char| !c.is_ascii_alphanumeric()).next() {
            Some("bearer") => return true,
            Some("basic") if next.trim_end_matches(|c: char| !c.is_ascii_alphanumeric()).len() >= 8 => return true,
            _ => {}
        }
    }
    lower.contains("bearer%20") || lower.contains("bearer+")
}

/// `?name=` anywhere.
fn has_query_string(lower: &str) -> bool {
    lower.split('?').skip(1).any(|rest| {
        rest.split_once('=').is_some_and(|(name, _)| {
            !name.is_empty() && name.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'))
        })
    })
}

/// `NAME=`, allowing blanks before the sign. No field of either document may contain `=`.
fn has_assignment(text: &str) -> bool {
    let mut pieces = text.split('=').peekable();
    while let Some(before) = pieces.next() {
        let ident = before.trim_end().ends_with(|c: char| c.is_ascii_alphanumeric() || c == '_');
        if pieces.peek().is_some() && ident {
            return true;
        }
    }
    false
}

fn is_credential_token(word: &str) -> bool {
    const PREFIXES: [&str; 14] = [
        "ghp_",
        "gho_",
        "ghu_",
        "ghs_",
        "ghr_",
        "github_pat_",
        "glpat-",
        "xoxb-",
        "xoxp-",
        "xoxa-",
        "sk-ant-",
        "sk-proj-",
        "sk_live_",
        "tskey-",
    ];
    // A name may stand in front of a token (`web-ghp_...`), so look after every separator too.
    let token_from = |start: &str| {
        word.match_indices(start)
            .map(|(i, _)| word.split_at(i))
            .find(|(before, _)| !before.ends_with(|c: char| c.is_ascii_alphanumeric()))
            .map(|(_, token)| token)
    };
    PREFIXES.iter().any(|p| token_from(p).is_some())
        || token_from("eyJ").is_some_and(|t| t.len() >= 20 && t.matches('.').count() >= 2)
        || word.split(|c: char| !c.is_ascii_alphanumeric()).any(|w| {
            w.len() == 20
                && (w.starts_with("AKIA") || w.starts_with("ASIA"))
                && w.bytes().all(|b| b.is_ascii_uppercase() || b.is_ascii_digit())
        })
}

fn secret_in_text(text: &str) -> Option<SecretKind> {
    let lower = text.to_ascii_lowercase();
    let has = |needle: &str| lower.contains(needle);
    if has("-----begin") || has("private key-----") || has("putty-user-key-file") {
        Some(SecretKind::PrivateKey)
    } else if has("authorization:")
        || has("authorization :")
        || has("cookie:")
        || has("x-api-key:")
        || has_auth_scheme(&lower)
    {
        Some(SecretKind::AuthorizationHeader)
    } else if has("://") || has_query_string(&lower) {
        Some(SecretKind::Url)
    } else if has("runs-on:")
        || has("n8n-nodes-")
        || (has("jobs:") && has("steps:"))
        || (has("\"nodes\"") && has("\"connections\""))
    {
        Some(SecretKind::WorkflowBody)
    } else if text
        .split(|c: char| !(c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '-')))
        .any(is_credential_token)
    {
        Some(SecretKind::CredentialToken)
    } else if has_assignment(text) {
        Some(SecretKind::Environment)
    } else {
        None
    }
}

fn secret_in_key(key: &str) -> Option<SecretKind> {
    let name: String = key.chars().filter(char::is_ascii_alphanumeric).map(|c| c.to_ascii_lowercase()).collect();
    const CREDENTIAL: [&str; 9] =
        ["secret", "passw", "passphrase", "token", "apikey", "privatekey", "authorization", "cookie", "credential"];
    if CREDENTIAL.iter().any(|c| name.contains(c)) {
        return Some(SecretKind::CredentialField);
    }
    match name.as_str() {
        "env" | "environ" | "environment" | "envvars" | "envfile" | "dotenv" => Some(SecretKind::Environment),
        "workflow" | "workflows" | "workflowbody" | "nodes" | "connections" | "jobs" | "steps" | "runson" => {
            Some(SecretKind::WorkflowBody)
        }
        "url" | "uri" | "webhook" | "webhookurl" | "query" | "querystring" => Some(SecretKind::Url),
        _ => secret_in_text(key),
    }
}

fn secret_in_value(value: &Value) -> Option<SecretKind> {
    match value {
        Value::String(s) => secret_in_text(s),
        Value::Array(items) => items.iter().find_map(secret_in_value),
        Value::Object(m) => m.iter().find_map(|(k, v)| secret_in_key(k).or_else(|| secret_in_value(v))),
        Value::Null | Value::Bool(_) | Value::Number(_) => None,
    }
}

/// Files whose content is a secret, so that even a hash of it must not be exported.
fn is_secret_file(path: &str) -> bool {
    let parts: Vec<String> = path_components(path).map(str::to_ascii_lowercase).collect();
    let Some(base) = parts.last().map(String::as_str) else { return false };
    matches!(base, "shadow" | "shadow-" | "gshadow" | "gshadow-" | "environ" | ".env" | ".netrc" | ".pgpass")
        || matches!(base, "shadow.bak" | "gshadow.bak" | "opasswd")
        || base.starts_with(".env.")
        || [".pem", ".key", ".p12", ".pfx", ".ppk", ".kdbx"].iter().any(|e| base.ends_with(e))
        || (base.starts_with("ssh_host_") && base.ends_with("_key"))
        || (base.starts_with("id_") && !base.ends_with(".pub") && path_components(path).any(|c| c == ".ssh"))
}

/// Size, secret and strict-JSON gates shared by all three documents, in that order. The raw
/// text is scanned before parsing so that a malformed document is still named as
/// secret-bearing, and the decoded strings after it so that escapes hide nothing.
fn read_document<T: DeserializeOwned>(bytes: &[u8], max_bytes: usize) -> Result<T> {
    if bytes.len() > max_bytes {
        return Err(IntelError::rejected(codes::BODY_TOO_LARGE));
    }
    if let Some(kind) = secret_in_text(&String::from_utf8_lossy(bytes)) {
        return Err(IntelError::SecretBearing(kind));
    }
    let limits = Limits {
        max_bytes,
        max_depth: 6,
        max_string_bytes: max_bytes,
        max_container_items: 1_024,
        max_total_values: 16_384,
        allow_floats: false,
    };
    let value = strict::parse(bytes, &limits)?;
    if let Some(kind) = secret_in_value(&value) {
        return Err(IntelError::SecretBearing(kind));
    }
    Ok(spud_proto::from_value(value)?)
}

// ----- shared validation -----

/// Identifier safe both as a token and inside a finding subject.
fn is_id(s: &str) -> bool {
    is_token(s, MAX_TOKEN_BYTES) && is_label(s, MAX_TOKEN_BYTES)
}

/// An absolute path in a plain character set: no query, fragment, escape or assignment.
fn is_plain_path(p: &str) -> bool {
    valid_host_path(p)
        && p.bytes().all(|b| {
            b.is_ascii_alphanumeric() || matches!(b, b'/' | b'.' | b'_' | b'-' | b'+' | b':' | b',' | b'~' | b'@')
        })
}

/// One spelling per path, so `//etc/x` and `/etc/x` compare equal.
fn normal_path(p: &str) -> String {
    path_components(p).fold(String::new(), |mut out, c| {
        out.push('/');
        out.push_str(c);
        out
    })
}

fn valid_age(secs: u64) -> bool {
    (1..=MAX_AGE_CEILING_SECS).contains(&secs)
}

/// `from` is a real time and `until` is after it, by no more than the one-year ceiling.
fn valid_window(from: i64, until: i64) -> bool {
    from >= 0 && until > from && u64::try_from(until.saturating_sub(from)).is_ok_and(valid_age)
}

/// How many peers a bind reaches. [`Bind`]'s own order puts a public address above the
/// wildcard, but the wildcard includes every public address.
const fn reach(b: Bind) -> u8 {
    match b {
        Bind::Loopback => 0,
        Bind::Private => 1,
        Bind::Public => 2,
        Bind::Wildcard => 3,
    }
}

const fn bind_name(b: Bind) -> &'static str {
    match b {
        Bind::Loopback => "loopback",
        Bind::Private => "private",
        Bind::Public => "public",
        Bind::Wildcard => "wildcard",
    }
}

const fn proto_name(p: Proto) -> &'static str {
    match p {
        Proto::Tcp => "tcp",
        Proto::Udp => "udp",
    }
}

/// Scope of a literal bind address. Host names are refused. Anything not known to be local or
/// private counts as public.
fn bind_of(address: &str) -> Option<Bind> {
    if address == "*" {
        return Some(Bind::Wildcard);
    }
    let literal = match address.split_once('%') {
        Some((a, zone)) if is_id(zone) => a,
        Some(_) => return None,
        None => address,
    };
    let ip = literal.parse::<IpAddr>().ok()?.to_canonical();
    let private = match ip {
        IpAddr::V4(v4) => {
            let [a, b, _, _] = v4.octets();
            v4.is_private() || v4.is_link_local() || (a == 100 && (64..128).contains(&b))
        }
        IpAddr::V6(v6) => v6.is_unique_local() || v6.is_unicast_link_local(),
    };
    Some(if ip.is_unspecified() {
        Bind::Wildcard
    } else if ip.is_loopback() {
        Bind::Loopback
    } else if private {
        Bind::Private
    } else {
        Bind::Public
    })
}

/// Well-known remote-administration and container-control ports, plus common web consoles.
fn is_management_port(proto: Proto, port: u16) -> bool {
    proto == Proto::Tcp
        && (matches!(PortClass::from_port(port), Some(PortClass::RemoteAdmin | PortClass::ContainerControl))
            || matches!(port, 8006 | 8007 | 9090 | 10000))
}

// ----- the owner's pack -----

/// A listener the owner expects.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeclaredListener {
    /// Protocol.
    pub proto: Proto,
    /// Port.
    pub port: u16,
    /// Widest bind scope the owner accepts.
    pub bind: Bind,
    /// The owner calls this a management interface.
    #[serde(default)]
    pub management: bool,
}

/// An HTTP path that administers something.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ManagementPath {
    /// Owner identifier, used in findings.
    pub id: String,
    /// Port it is published on.
    pub port: u16,
    /// Absolute path prefix.
    pub path: String,
    /// Widest bind scope the owner accepts.
    pub bind: Bind,
}

/// What a watched config file is for.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConfigClass {
    /// SSH server or client configuration.
    Ssh,
    /// sudo policy.
    Sudoers,
    /// A service manager unit, timer or drop-in.
    Unit,
    /// Sensor configuration.
    Sensor,
    /// Manager configuration.
    Manager,
    /// Anything else the owner lists.
    Other,
}

impl ConfigClass {
    const fn name(self) -> &'static str {
        match self {
            ConfigClass::Ssh => "ssh",
            ConfigClass::Sudoers => "sudoers",
            ConfigClass::Unit => "unit",
            ConfigClass::Sensor => "sensor",
            ConfigClass::Manager => "manager",
            ConfigClass::Other => "other",
        }
    }
}

/// A config file with its approved hash.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeclaredConfig {
    /// Owner identifier, used in findings.
    pub id: String,
    /// What it is.
    pub class: ConfigClass,
    /// Absolute path.
    pub path: String,
    /// Approved lower-case sha256.
    pub sha256: String,
}

/// Host namespaces the owner accepts for one container. A privileged container, a daemon
/// socket and a writable system path are root-equivalent and are reported regardless.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeclaredContainer {
    /// Container name.
    pub id: String,
    /// May share the host network namespace.
    #[serde(default)]
    pub host_network: bool,
    /// May share the host PID namespace.
    #[serde(default)]
    pub host_pid: bool,
    /// May share the host IPC namespace.
    #[serde(default)]
    pub host_ipc: bool,
}

/// What the owner says about this host's backup.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeclaredBackup {
    /// The host is declared backup-protected.
    pub protected: bool,
    /// Oldest acceptable verification, in seconds.
    pub max_age_secs: u64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawPack {
    schema: String,
    pack_id: String,
    host_id: String,
    authored_at: i64,
    expires_at: i64,
    max_snapshot_age_secs: u64,
    listeners: Vec<DeclaredListener>,
    #[serde(default)]
    management_paths: Vec<ManagementPath>,
    configs: Vec<DeclaredConfig>,
    containers: Vec<DeclaredContainer>,
    #[serde(default)]
    backup: Option<DeclaredBackup>,
}

/// A validated owner-authored pack for one host.
#[derive(Clone, Debug)]
pub struct PosturePack {
    pack_id: String,
    host_id: String,
    authored_at: i64,
    expires_at: i64,
    max_snapshot_age_secs: u64,
    listeners: Vec<DeclaredListener>,
    management_paths: Vec<ManagementPath>,
    configs: Vec<DeclaredConfig>,
    containers: Vec<DeclaredContainer>,
    backup: Option<DeclaredBackup>,
}

fn cap(len: usize, max: usize) -> Result<()> {
    if len > max { Err(IntelError::rejected(codes::PACK_CAP)) } else { Ok(()) }
}

fn ensure(ok: bool, code: &'static str) -> Result<()> {
    if ok { Ok(()) } else { Err(IntelError::rejected(code)) }
}

impl PosturePack {
    /// Parse and validate a pack document.
    pub fn parse(bytes: &[u8]) -> Result<Self> {
        let r: RawPack = read_document(bytes, MAX_PACK_BYTES)?;
        cap(r.listeners.len(), MAX_PACK_LISTENERS)?;
        cap(r.management_paths.len(), MAX_PACK_PATHS)?;
        cap(r.configs.len(), MAX_CONFIG_FACTS)?;
        cap(r.containers.len(), MAX_PACK_CONTAINERS)?;
        ensure(valid_window(r.authored_at, r.expires_at), codes::BAD_EXPIRY)?;
        if r.configs.iter().any(|c| is_secret_file(&c.path)) {
            return Err(IntelError::SecretBearing(SecretKind::SecretFile));
        }
        let mut ports = BTreeSet::new();
        let mut path_ids = BTreeSet::new();
        let (mut config_ids, mut config_paths) = (BTreeSet::new(), BTreeSet::new());
        let mut container_ids = BTreeSet::new();
        let ok = r.schema == PACK_SCHEMA
            && is_id(&r.pack_id)
            && is_id(&r.host_id)
            && valid_age(r.max_snapshot_age_secs)
            && r.listeners.iter().all(|l| l.port != 0 && ports.insert((l.proto == Proto::Udp, l.port)))
            && r.management_paths
                .iter()
                .all(|p| is_id(&p.id) && p.port != 0 && is_plain_path(&p.path) && path_ids.insert(p.id.as_str()))
            && r.configs.iter().all(|c| {
                is_id(&c.id)
                    && is_plain_path(&c.path)
                    && is_sha256_hex(&c.sha256)
                    && config_ids.insert(c.id.as_str())
                    && config_paths.insert(normal_path(&c.path))
            })
            && r.containers.iter().all(|c| is_id(&c.id) && container_ids.insert(c.id.as_str()))
            && r.backup.is_none_or(|b| valid_age(b.max_age_secs));
        ensure(ok, codes::BAD_PACK)?;
        Ok(PosturePack {
            pack_id: r.pack_id,
            host_id: r.host_id,
            authored_at: r.authored_at,
            expires_at: r.expires_at,
            max_snapshot_age_secs: r.max_snapshot_age_secs,
            listeners: r.listeners,
            management_paths: r.management_paths,
            configs: r.configs,
            containers: r.containers,
            backup: r.backup,
        })
    }
}

// ----- the observed snapshot -----

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawObservedListener {
    proto: Proto,
    port: u16,
    address: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawPublishedPath {
    port: u16,
    address: String,
    path: String,
}

/// A config observation.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
struct ObservedConfig {
    path: String,
    /// Absent when the exporter could not hash the file.
    #[serde(default)]
    sha256: Option<String>,
    observed_at: i64,
}

/// An observed container. An absent mode is unknown, not `false`.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
struct ObservedContainer {
    id: String,
    #[serde(default)]
    privileged: Option<bool>,
    #[serde(default)]
    host_network: Option<bool>,
    #[serde(default)]
    host_pid: Option<bool>,
    #[serde(default)]
    host_ipc: Option<bool>,
    #[serde(default)]
    mounts: Option<Vec<MountFacts>>,
}

/// What the backup system says about this host.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
enum BackupState {
    Verified,
    Unverified,
    Missing,
    Unknown,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
struct ObservedBackup {
    state: BackupState,
    #[serde(default)]
    verified_at: Option<i64>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawSnapshot {
    schema: String,
    host_id: String,
    retrieved_at: i64,
    expires_at: i64,
    #[serde(default)]
    listeners: Option<Vec<RawObservedListener>>,
    #[serde(default)]
    listeners_complete: bool,
    #[serde(default)]
    published_paths: Option<Vec<RawPublishedPath>>,
    #[serde(default)]
    published_paths_complete: bool,
    #[serde(default)]
    configs: Option<Vec<ObservedConfig>>,
    #[serde(default)]
    containers: Option<Vec<ObservedContainer>>,
    #[serde(default)]
    containers_complete: bool,
    #[serde(default)]
    backup: Option<ObservedBackup>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct ObservedListener {
    proto: Proto,
    port: u16,
    bind: Bind,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct PublishedPath {
    port: u16,
    bind: Bind,
    path: String,
}

/// A validated snapshot of one host. Absent sections stay absent and evaluate to unknown.
#[derive(Clone, Debug)]
pub struct HostSnapshot {
    host_id: String,
    retrieved_at: i64,
    expires_at: i64,
    listeners: Option<Vec<ObservedListener>>,
    listeners_complete: bool,
    published_paths: Option<Vec<PublishedPath>>,
    published_paths_complete: bool,
    configs: Vec<ObservedConfig>,
    containers: Option<Vec<ObservedContainer>>,
    containers_complete: bool,
    backup: Option<ObservedBackup>,
}

impl HostSnapshot {
    /// Parse and validate a snapshot document.
    pub fn parse(bytes: &[u8]) -> Result<Self> {
        let r: RawSnapshot = read_document(bytes, MAX_PACK_SNAPSHOT_BYTES)?;
        let bad = || IntelError::rejected(codes::BAD_SNAPSHOT);
        let configs = r.configs.unwrap_or_default();
        let containers = r.containers;
        cap(r.listeners.as_ref().map_or(0, Vec::len), MAX_SNAPSHOT_LISTENERS)?;
        cap(r.published_paths.as_ref().map_or(0, Vec::len), MAX_PACK_PATHS)?;
        cap(configs.len(), MAX_CONFIG_FACTS)?;
        let cs = containers.as_deref().unwrap_or_default();
        cap(cs.len(), MAX_PACK_CONTAINERS)?;
        for c in cs {
            cap(c.mounts.as_ref().map_or(0, Vec::len), MAX_PACK_MOUNTS)?;
        }
        ensure(valid_window(r.retrieved_at, r.expires_at), codes::BAD_EXPIRY)?;
        if configs.iter().any(|c| is_secret_file(&c.path)) {
            return Err(IntelError::SecretBearing(SecretKind::SecretFile));
        }
        // Nothing in a snapshot can have happened after the snapshot was taken.
        let in_past = |t: i64| (0..=r.retrieved_at).contains(&t);
        ensure(
            configs.iter().all(|c| in_past(c.observed_at)) && r.backup.and_then(|b| b.verified_at).is_none_or(in_past),
            codes::TIMESTAMP_INCONSISTENT,
        )?;
        let mut config_paths = BTreeSet::new();
        let mut container_ids = BTreeSet::new();
        let ok = r.schema == SNAPSHOT_SCHEMA
            && is_id(&r.host_id)
            && configs.iter().all(|c| {
                is_plain_path(&c.path)
                    && c.sha256.as_deref().is_none_or(is_sha256_hex)
                    && config_paths.insert(normal_path(&c.path))
            })
            && cs.iter().all(|c| {
                is_id(&c.id)
                    && container_ids.insert(c.id.as_str())
                    && c.mounts.iter().flatten().all(|m| is_plain_path(&m.host_path))
            });
        ensure(ok, codes::BAD_SNAPSHOT)?;
        let listeners = r
            .listeners
            .map(|rows| {
                rows.into_iter()
                    .map(|l| {
                        let bind = bind_of(&l.address).filter(|_| l.port != 0).ok_or_else(bad)?;
                        Ok(ObservedListener { proto: l.proto, port: l.port, bind })
                    })
                    .collect::<Result<Vec<_>>>()
            })
            .transpose()?;
        let published_paths = r
            .published_paths
            .map(|rows| {
                rows.into_iter()
                    .map(|p| {
                        let bind = bind_of(&p.address).ok_or_else(bad)?;
                        ensure(p.port != 0 && is_plain_path(&p.path), codes::BAD_SNAPSHOT)?;
                        Ok(PublishedPath { port: p.port, bind, path: p.path })
                    })
                    .collect::<Result<Vec<_>>>()
            })
            .transpose()?;
        Ok(HostSnapshot {
            host_id: r.host_id,
            retrieved_at: r.retrieved_at,
            expires_at: r.expires_at,
            listeners,
            listeners_complete: r.listeners_complete,
            published_paths,
            published_paths_complete: r.published_paths_complete,
            configs,
            containers,
            containers_complete: r.containers_complete,
            backup: r.backup,
        })
    }
}

/// The mount reaches a container-daemon socket. A read-only mount does not help: a socket can
/// be connected to all the same. A directory that holds a socket counts too.
fn exposes_daemon_socket(path: &str) -> bool {
    const NAMES: [&str; 5] = ["docker.sock", "podman.sock", "containerd.sock", "crio.sock", "dockershim.sock"];
    const SOCKETS: [&str; 10] = [
        "/run/docker.sock",
        "/var/run/docker.sock",
        "/run/podman/podman.sock",
        "/var/run/podman/podman.sock",
        "/run/containerd/containerd.sock",
        "/var/run/containerd/containerd.sock",
        "/run/crio/crio.sock",
        "/var/run/crio/crio.sock",
        "/run/k3s/containerd/containerd.sock",
        "/var/run/k3s/containerd/containerd.sock",
    ];
    if path_components(path).last().is_some_and(|c| NAMES.contains(&c)) || SOCKETS.iter().any(|s| path_under(s, path)) {
        return true;
    }
    // Rootless daemons keep theirs under /run/user/<uid>.
    let mut p = path_components(path).skip_while(|c| *c == "var");
    p.next() == Some("run")
        && p.next() == Some("user")
        && matches!((p.next(), p.next(), p.next()), (_, None, _) | (Some(_), Some("podman"), None))
}

/// A writable mount of `/` or of a directory that decides what runs as root on the host.
fn is_system_path(path: &str) -> bool {
    const SYSTEM: [&str; 10] = ["/etc", "/root", "/boot", "/usr", "/bin", "/sbin", "/lib", "/lib64", "/proc", "/sys"];
    path_components(path).next().is_none() || SYSTEM.iter().any(|s| path_under(path, s))
}

// ----- report -----

/// What a finding says. The code fixes the section, the state and the severity.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FindingCode {
    /// The pack has expired; nothing was compared.
    PackExpired,
    /// The snapshot has expired; nothing was compared.
    SnapshotExpired,
    /// The snapshot is older than the owner allows; compared, but nothing can pass.
    SnapshotStale,
    /// A listener the owner did not declare.
    UndeclaredListener,
    /// A declared listener bound more widely than declared.
    UnexpectedBind,
    /// A management port reachable beyond what the owner declared.
    ExposedManagementPort,
    /// No listener data.
    ListenersUnobserved,
    /// The listener list is not complete.
    ListenersIncomplete,
    /// A management path published more widely than declared.
    ExposedManagementPath,
    /// A wider prefix is published; whether it serves the management path is not known.
    ManagementPathUncertain,
    /// No published-path data.
    ManagementPathsUnobserved,
    /// The published-path list is not complete.
    ManagementPathsIncomplete,
    /// A config hash differs from the approved one.
    ConfigDrift,
    /// No hash was observed for a declared config.
    ConfigHashMissing,
    /// The config hash is older than the owner allows.
    ConfigObservationStale,
    /// A privileged container.
    ContainerPrivileged,
    /// A container that reaches a container-daemon socket (root-equivalent).
    ContainerDaemonSocket,
    /// A container with a writable mount of the host root or a system directory.
    ContainerWritableSystemMount,
    /// Undeclared use of the host network namespace.
    ContainerHostNetwork,
    /// Undeclared use of the host PID namespace.
    ContainerHostPid,
    /// Undeclared use of the host IPC namespace.
    ContainerHostIpc,
    /// A container whose modes or mounts were not fully observed.
    ContainerModeUnknown,
    /// No container data.
    ContainersUnobserved,
    /// The container list is not complete.
    ContainersIncomplete,
    /// Declared protected, and the backup system has no backup.
    BackupMissing,
    /// Declared protected, and no backup has been verified.
    BackupUnverified,
    /// Declared protected, and the last verification is older than the owner allows.
    BackupVerificationStale,
    /// Declared protected, with no usable verification evidence.
    BackupVerificationUnknown,
}

/// What a finding means for its section.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FindingState {
    /// The host differs from what the owner declared.
    Violation,
    /// The evidence is missing or partial.
    Unknown,
    /// The evidence is too old.
    Stale,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Section {
    /// Pack or snapshot age: affects every section.
    Evidence,
    Listeners,
    ManagementPaths,
    Configs,
    Containers,
    Backup,
}

impl FindingCode {
    const fn section(self) -> Section {
        use FindingCode::*;
        match self {
            PackExpired | SnapshotExpired | SnapshotStale => Section::Evidence,
            UndeclaredListener | UnexpectedBind | ExposedManagementPort | ListenersUnobserved | ListenersIncomplete => {
                Section::Listeners
            }
            ExposedManagementPath | ManagementPathUncertain | ManagementPathsUnobserved | ManagementPathsIncomplete => {
                Section::ManagementPaths
            }
            ConfigDrift | ConfigHashMissing | ConfigObservationStale => Section::Configs,
            ContainerPrivileged
            | ContainerDaemonSocket
            | ContainerWritableSystemMount
            | ContainerHostNetwork
            | ContainerHostPid
            | ContainerHostIpc
            | ContainerModeUnknown
            | ContainersUnobserved
            | ContainersIncomplete => Section::Containers,
            BackupMissing | BackupUnverified | BackupVerificationStale | BackupVerificationUnknown => Section::Backup,
        }
    }

    /// What this code means for its section.
    pub const fn state(self) -> FindingState {
        use FindingCode::*;
        match self {
            PackExpired | SnapshotExpired | SnapshotStale | ConfigObservationStale | BackupVerificationStale => {
                FindingState::Stale
            }
            ListenersUnobserved
            | ListenersIncomplete
            | ManagementPathUncertain
            | ManagementPathsUnobserved
            | ManagementPathsIncomplete
            | ConfigHashMissing
            | ContainerModeUnknown
            | ContainersUnobserved
            | ContainersIncomplete
            | BackupVerificationUnknown => FindingState::Unknown,
            UndeclaredListener
            | UnexpectedBind
            | ExposedManagementPort
            | ExposedManagementPath
            | ConfigDrift
            | ContainerPrivileged
            | ContainerDaemonSocket
            | ContainerWritableSystemMount
            | ContainerHostNetwork
            | ContainerHostPid
            | ContainerHostIpc
            | BackupMissing
            | BackupUnverified => FindingState::Violation,
        }
    }

    /// Fixed severity hint.
    pub const fn severity(self) -> Severity {
        use FindingCode::*;
        match self {
            ContainerPrivileged | ContainerDaemonSocket | ContainerWritableSystemMount => Severity::Critical,
            UnexpectedBind
            | ExposedManagementPort
            | ExposedManagementPath
            | ConfigDrift
            | ContainerHostPid
            | BackupMissing => Severity::High,
            ListenersIncomplete | ManagementPathsIncomplete | ContainersIncomplete | ManagementPathUncertain => {
                Severity::Low
            }
            _ => Severity::Medium,
        }
    }
}

/// One finding.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct PackFinding {
    /// What was found.
    pub code: FindingCode,
    /// Fixed severity hint.
    pub severity: Severity,
    /// What it means for its section.
    pub state: FindingState,
    /// What it is about, for example `tcp/8080:wildcard` or `container:web`.
    pub subject: String,
}

impl PackFinding {
    fn new(code: FindingCode, subject: impl Into<String>) -> Self {
        PackFinding { code, severity: code.severity(), state: code.state(), subject: subject.into() }
    }

    fn order(&self) -> (Reverse<Severity>, FindingCode, &str) {
        (Reverse(self.severity), self.code, &self.subject)
    }
}

/// Result for one section.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SectionState {
    /// Complete, current evidence shows what the owner declared.
    Pass,
    /// At least one difference.
    Violation,
    /// The evidence is missing, partial or old.
    Unknown,
    /// The owner declared nothing here, so nothing was compared.
    NotDeclared,
}

/// Result per section.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Sections {
    /// Listeners and bind addresses.
    pub listeners: SectionState,
    /// Management paths.
    pub management_paths: SectionState,
    /// Config hashes.
    pub configs: SectionState,
    /// Container modes and mounts.
    pub containers: SectionState,
    /// Backup verification.
    pub backup: SectionState,
}

impl Sections {
    const fn all(&self) -> [SectionState; 5] {
        [self.listeners, self.management_paths, self.configs, self.containers, self.backup]
    }

    /// State of the section a finding belongs to; `None` for evidence age.
    const fn of(&self, section: Section) -> Option<SectionState> {
        Some(match section {
            Section::Evidence => return None,
            Section::Listeners => self.listeners,
            Section::ManagementPaths => self.management_paths,
            Section::Configs => self.configs,
            Section::Containers => self.containers,
            Section::Backup => self.backup,
        })
    }
}

/// Age of the pack and snapshot together.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EvidenceState {
    /// Both current.
    Fresh,
    /// The snapshot is older than the owner allows.
    Stale,
    /// The pack or the snapshot has expired.
    Expired,
}

fn overall(sections: &Sections, evidence: EvidenceState) -> Outcome {
    let all = sections.all();
    if all.contains(&SectionState::Violation) {
        Outcome::Violation
    } else if evidence != EvidenceState::Fresh || all.contains(&SectionState::Unknown) {
        Outcome::Unknown
    } else {
        Outcome::Pass
    }
}

/// The comparison of one pack with one snapshot.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct PostureReport {
    /// Always [`REPORT_SCHEMA`].
    pub schema: &'static str,
    /// Always [`Authority::None`].
    pub authority: Authority,
    /// Pack identifier.
    pub pack_id: String,
    /// Host identifier.
    pub host_id: String,
    /// When the comparison was made (unix seconds).
    pub evaluated_at: i64,
    /// When the snapshot was taken.
    pub snapshot_retrieved_at: i64,
    /// When the snapshot expires.
    pub snapshot_expires_at: i64,
    /// When the pack expires.
    pub pack_expires_at: i64,
    /// Age of the evidence.
    pub evidence: EvidenceState,
    /// Overall result. `pass` means only that the declared items matched current evidence.
    pub outcome: Outcome,
    /// Result per section.
    pub sections: Sections,
    /// Findings, most severe first.
    pub findings: Vec<PackFinding>,
    /// Findings beyond the cap.
    pub findings_omitted: u64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawFinding {
    code: FindingCode,
    severity: Severity,
    state: FindingState,
    subject: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawReport {
    schema: String,
    authority: String,
    pack_id: String,
    host_id: String,
    evaluated_at: i64,
    snapshot_retrieved_at: i64,
    snapshot_expires_at: i64,
    pack_expires_at: i64,
    evidence: EvidenceState,
    outcome: Outcome,
    sections: Sections,
    findings: Vec<RawFinding>,
    findings_omitted: u64,
}

impl PostureReport {
    /// Canonical JSON: the same report always gives the same bytes.
    pub fn to_canonical_json(&self) -> Result<Vec<u8>> {
        let bytes =
            spud_proto::canonical::to_vec_serialize(self).map_err(|_| IntelError::rejected(codes::BAD_PACK_REPORT))?;
        ensure(bytes.len() <= MAX_PACK_REPORT_BYTES, codes::BAD_PACK_REPORT)?;
        Ok(bytes)
    }

    /// Read a report back. Accepts exactly what [`Self::to_canonical_json`] writes: any other
    /// spelling, a claim of authority, or a result its own findings contradict is refused.
    pub fn parse(bytes: &[u8]) -> Result<Self> {
        let r: RawReport = read_document(bytes, MAX_PACK_REPORT_BYTES)?;
        let findings: Vec<PackFinding> =
            r.findings.iter().map(|f| PackFinding::new(f.code, f.subject.as_str())).collect();
        let sections_agree = |f: &PackFinding| match (r.sections.of(f.code.section()), f.state) {
            (None, _) => r.evidence != EvidenceState::Fresh,
            (Some(s), FindingState::Violation) => s == SectionState::Violation,
            (Some(s), _) => matches!(s, SectionState::Violation | SectionState::Unknown),
        };
        let ok = r.schema == REPORT_SCHEMA
            && r.authority == "none"
            && is_id(&r.pack_id)
            && is_id(&r.host_id)
            && r.outcome == overall(&r.sections, r.evidence)
            && (r.evidence == EvidenceState::Fresh || !r.sections.all().contains(&SectionState::Pass))
            && findings.len() <= MAX_PACK_FINDINGS
            && (r.findings_omitted == 0 || findings.len() == MAX_PACK_FINDINGS)
            && (r.outcome == Outcome::Pass) == findings.is_empty()
            && findings.iter().all(|f| is_label(&f.subject, MAX_PACK_SUBJECT_BYTES) && sections_agree(f))
            && findings.iter().zip(findings.iter().skip(1)).all(|(a, b)| a.order() < b.order())
            && findings.iter().zip(&r.findings).all(|(f, raw)| (f.severity, f.state) == (raw.severity, raw.state));
        ensure(ok, codes::BAD_PACK_REPORT)?;
        let report = PostureReport {
            schema: REPORT_SCHEMA,
            authority: Authority::None,
            pack_id: r.pack_id,
            host_id: r.host_id,
            evaluated_at: r.evaluated_at,
            snapshot_retrieved_at: r.snapshot_retrieved_at,
            snapshot_expires_at: r.snapshot_expires_at,
            pack_expires_at: r.pack_expires_at,
            evidence: r.evidence,
            outcome: r.outcome,
            sections: r.sections,
            findings,
            findings_omitted: r.findings_omitted,
        };
        ensure(report.to_canonical_json()? == bytes, codes::BAD_PACK_REPORT)?;
        Ok(report)
    }
}

// ----- evaluation -----

impl PosturePack {
    /// Compare the pack with a snapshot of the same host. `now` is unix seconds. A pack or
    /// snapshot dated in the future is refused; an old one is reported as old.
    pub fn evaluate(&self, snapshot: &HostSnapshot, now: i64) -> Result<PostureReport> {
        ensure(self.host_id == snapshot.host_id, codes::PACK_HOST_MISMATCH)?;
        let latest = now.saturating_add(MAX_FUTURE_SKEW_SECS);
        ensure(self.authored_at <= latest && snapshot.retrieved_at <= latest, codes::TIMESTAMP_FUTURE)?;

        let mut findings = Vec::new();
        let age = classify(snapshot.retrieved_at, self.max_snapshot_age_secs, now);
        let pack_expired = now >= self.expires_at;
        let snapshot_expired = now >= snapshot.expires_at || age.is_none();
        if pack_expired {
            findings.push(PackFinding::new(FindingCode::PackExpired, "pack"));
        }
        if snapshot_expired {
            findings.push(PackFinding::new(FindingCode::SnapshotExpired, "snapshot"));
        }
        let evidence = if pack_expired || snapshot_expired {
            EvidenceState::Expired
        } else if age == Some(Freshness::Fresh) {
            EvidenceState::Fresh
        } else {
            findings.push(PackFinding::new(FindingCode::SnapshotStale, "snapshot"));
            EvidenceState::Stale
        };
        if evidence != EvidenceState::Expired {
            self.listeners(snapshot, &mut findings);
            self.paths(snapshot, &mut findings);
            self.config_hashes(snapshot, now, &mut findings);
            self.container_modes(snapshot, &mut findings);
            self.backup_evidence(snapshot, now, &mut findings);
        }
        findings.sort_by(|a, b| a.order().cmp(&b.order()));
        findings.dedup();

        let state = |section: Section, declared: bool| {
            let mut mine = findings.iter().filter(|f| f.code.section() == section).map(|f| f.state).peekable();
            if !declared {
                SectionState::NotDeclared
            } else if mine.peek().is_none() && evidence == EvidenceState::Fresh {
                SectionState::Pass
            } else if mine.any(|s| s == FindingState::Violation) {
                SectionState::Violation
            } else {
                SectionState::Unknown
            }
        };
        let sections = Sections {
            listeners: state(Section::Listeners, true),
            management_paths: state(Section::ManagementPaths, !self.management_paths.is_empty()),
            configs: state(Section::Configs, !self.configs.is_empty()),
            containers: state(Section::Containers, true),
            backup: state(Section::Backup, self.backup.is_some_and(|b| b.protected)),
        };
        let findings_omitted = findings.len().saturating_sub(MAX_PACK_FINDINGS) as u64;
        findings.truncate(MAX_PACK_FINDINGS);
        Ok(PostureReport {
            schema: REPORT_SCHEMA,
            authority: Authority::None,
            pack_id: self.pack_id.clone(),
            host_id: self.host_id.clone(),
            evaluated_at: now,
            snapshot_retrieved_at: snapshot.retrieved_at,
            snapshot_expires_at: snapshot.expires_at,
            pack_expires_at: self.expires_at,
            evidence,
            outcome: overall(&sections, evidence),
            sections,
            findings,
            findings_omitted,
        })
    }

    fn listeners(&self, snapshot: &HostSnapshot, out: &mut Vec<PackFinding>) {
        let Some(rows) = &snapshot.listeners else {
            out.push(PackFinding::new(FindingCode::ListenersUnobserved, "listeners"));
            return;
        };
        if !snapshot.listeners_complete {
            out.push(PackFinding::new(FindingCode::ListenersIncomplete, "listeners"));
        }
        // One port is often bound at several addresses: judge it by the widest.
        let mut widest: HashMap<(Proto, u16), Bind> = HashMap::new();
        for l in rows {
            let bind = widest.entry((l.proto, l.port)).or_insert(l.bind);
            if reach(l.bind) > reach(*bind) {
                *bind = l.bind;
            }
        }
        for ((proto, port), bind) in widest {
            let subject = format!("{}/{port}:{}", proto_name(proto), bind_name(bind));
            let declared = self.listeners.iter().find(|d| d.proto == proto && d.port == port);
            let exposed = match declared {
                None => {
                    out.push(PackFinding::new(FindingCode::UndeclaredListener, subject.as_str()));
                    bind.is_remote()
                }
                Some(d) if reach(bind) > reach(d.bind) => {
                    out.push(PackFinding::new(FindingCode::UnexpectedBind, subject.as_str()));
                    true
                }
                Some(_) => false,
            };
            if exposed && (declared.is_some_and(|d| d.management) || is_management_port(proto, port)) {
                out.push(PackFinding::new(FindingCode::ExposedManagementPort, subject));
            }
        }
    }

    fn paths(&self, snapshot: &HostSnapshot, out: &mut Vec<PackFinding>) {
        if self.management_paths.is_empty() {
            return;
        }
        let Some(rows) = &snapshot.published_paths else {
            out.push(PackFinding::new(FindingCode::ManagementPathsUnobserved, "management_paths"));
            return;
        };
        if !snapshot.published_paths_complete {
            out.push(PackFinding::new(FindingCode::ManagementPathsIncomplete, "management_paths"));
        }
        for m in &self.management_paths {
            let path = m.path.to_ascii_lowercase();
            let too_wide: Vec<String> = rows
                .iter()
                .filter(|r| r.port == m.port && reach(r.bind) > reach(m.bind))
                .map(|r| r.path.to_ascii_lowercase())
                .collect();
            let subject = format!("path:{}", m.id);
            if too_wide.iter().any(|r| path_under(r, &path)) {
                out.push(PackFinding::new(FindingCode::ExposedManagementPath, subject));
            } else if too_wide.iter().any(|r| path_under(&path, r)) {
                out.push(PackFinding::new(FindingCode::ManagementPathUncertain, subject));
            }
        }
    }

    fn config_hashes(&self, snapshot: &HostSnapshot, now: i64, out: &mut Vec<PackFinding>) {
        for c in &self.configs {
            let subject = format!("config:{}:{}", c.class.name(), c.id);
            let path = normal_path(&c.path);
            let seen = snapshot.configs.iter().find(|o| normal_path(&o.path) == path);
            let Some((seen, hash)) = seen.and_then(|o| Some((o, o.sha256.as_deref()?))) else {
                out.push(PackFinding::new(FindingCode::ConfigHashMissing, subject));
                continue;
            };
            if classify(seen.observed_at, self.max_snapshot_age_secs, now) != Some(Freshness::Fresh) {
                out.push(PackFinding::new(FindingCode::ConfigObservationStale, subject.as_str()));
            }
            if hash != c.sha256 {
                out.push(PackFinding::new(FindingCode::ConfigDrift, subject));
            }
        }
    }

    fn container_modes(&self, snapshot: &HostSnapshot, out: &mut Vec<PackFinding>) {
        let Some(rows) = &snapshot.containers else {
            out.push(PackFinding::new(FindingCode::ContainersUnobserved, "containers"));
            return;
        };
        if !snapshot.containers_complete {
            out.push(PackFinding::new(FindingCode::ContainersIncomplete, "containers"));
        }
        for c in rows {
            let declared = self.containers.iter().find(|d| d.id == c.id);
            let mounts = c.mounts.as_deref().unwrap_or_default();
            let on = |mode: Option<bool>| mode == Some(true);
            let allowed = |pick: fn(&DeclaredContainer) -> bool| declared.is_some_and(pick);
            let modes = [c.privileged, c.host_network, c.host_pid, c.host_ipc];
            for (found, code) in [
                (on(c.privileged), FindingCode::ContainerPrivileged),
                (mounts.iter().any(|m| exposes_daemon_socket(&m.host_path)), FindingCode::ContainerDaemonSocket),
                (
                    mounts.iter().any(|m| m.writable && is_system_path(&m.host_path)),
                    FindingCode::ContainerWritableSystemMount,
                ),
                (on(c.host_network) && !allowed(|d| d.host_network), FindingCode::ContainerHostNetwork),
                (on(c.host_pid) && !allowed(|d| d.host_pid), FindingCode::ContainerHostPid),
                (on(c.host_ipc) && !allowed(|d| d.host_ipc), FindingCode::ContainerHostIpc),
                (c.mounts.is_none() || modes.contains(&None), FindingCode::ContainerModeUnknown),
            ] {
                if found {
                    out.push(PackFinding::new(code, format!("container:{}", c.id)));
                }
            }
        }
    }

    fn backup_evidence(&self, snapshot: &HostSnapshot, now: i64, out: &mut Vec<PackFinding>) {
        let Some(declared) = self.backup.filter(|b| b.protected) else { return };
        let code = match snapshot.backup {
            Some(ObservedBackup { state: BackupState::Missing, .. }) => FindingCode::BackupMissing,
            Some(ObservedBackup { state: BackupState::Unverified, .. }) => FindingCode::BackupUnverified,
            Some(ObservedBackup { state: BackupState::Verified, verified_at: Some(t) }) => {
                if classify(t, declared.max_age_secs, now) == Some(Freshness::Fresh) {
                    return;
                }
                FindingCode::BackupVerificationStale
            }
            _ => FindingCode::BackupVerificationUnknown,
        };
        out.push(PackFinding::new(code, "backup"));
    }
}
