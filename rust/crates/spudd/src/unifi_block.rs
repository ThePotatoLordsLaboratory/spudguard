//! Clean-room, fail-closed UniFi Local API adapter for timed external IP blocking (via an
//! operator-managed firewall address group) and one-tap game port-forward pause/resume.
//!
//! ## Hard rules
//!
//! - **Dry-run by default ([`ExecutionMode::DryRun`]).** Validates every target, rule, secret
//!   pin, and capability check and emits an auditable [`UnifiActionReceipt`] without touching
//!   the router unless explicitly switched to [`ExecutionMode::Live`].
//! - **External global targets only.** Every IP/CIDR block checks global routability via
//!   [`spud_response::gateway_block::is_globally_routable_v4`] /
//!   [`spud_response::gateway_block::is_globally_routable_v6`], prefix breadth (`>= /24` IPv4,
//!   `>= /48` IPv6), TTL (`60..=86400s`), and rejects every address in `protected_ips`.
//! - **Read-before-write safety locks.** Before mutating a UniFi firewall group, the adapter
//!   fetches the group and verifies its live `name` matches `managed_group_name`, its
//!   `group_type` is `"address-group"` / `"ipv6-address-group"`, and member count stays within
//!   [`MAX_GROUP_MEMBERS`]. Before pausing/resuming a port forward, it fetches the rule and
//!   verifies `fwd` IP and `dst_port` match the exact declared [`GameForwardRuleConfig`].
//! - **Pinned TLS & zero secrets in config or receipts.** Live calls route through
//!   [`spud_ai::quarantine_http::send_network_host_http`] with optional leaf-certificate SHA-256
//!   pinning (`tls_pin_sha256`). API keys are read from an owner-only private file verified
//!   against `api_key_sha256`, held in [`zeroize::Zeroizing`], and never echoed.
//! - **Capability composition gate.** Every operation passes
//!   [`spud_response::composition_gate::CompositionGate`] (single external-I/O step, never
//!   chained with `ReadSensitive` or forbidden capabilities).

#![forbid(unsafe_code)]

use crate::{Error, Result};
use serde::{Deserialize, Serialize};
use serde_json::{Value as Json, json};
use spud_ai::quarantine_http::{
    DEFAULT_NETWORK_HOST_TIMEOUT_SECS, NetworkHttpAuth, NetworkHttpRequest, send_network_host_http,
};
use spud_proto::digest::sha256_hex;
use spud_response::composition_gate::{ActionCapability, CompositionGate, StepSpec};
use spud_response::gateway_block::{
    MAX_BLOCK_BATCH, MAX_BLOCK_TTL_SECS, MIN_BLOCK_PREFIX_V4, MIN_BLOCK_PREFIX_V6, MIN_BLOCK_TTL_SECS,
    is_globally_routable_v4, is_globally_routable_v6,
};
use spud_store::fs::{ModeRule, read_private_file_bounded};
use std::collections::BTreeMap;
use std::future::Future;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::PathBuf;
use std::pin::Pin;
use zeroize::Zeroizing;

/// Maximum firewall address-group members managed by SpudGuard on the UniFi controller.
pub const MAX_GROUP_MEMBERS: usize = MAX_BLOCK_BATCH;

/// Default timed block lease duration when `[unifi_block]` omits `default_ttl_secs` (1 hour).
pub const DEFAULT_DRY_RUN_TTL_SECS: u32 = 3_600;

/// Maximum dry-run receipt rows retained in `manager_unifi_block_receipts`.
pub const MAX_UNIFI_RECEIPT_ROWS: i64 = 512;

/// Maximum API key file size read (`4 KiB`).
const MAX_API_KEY_BYTES: u64 = 4096;

/// Bounded additive SQLite schema for auditable `[unifi_block]` dry-run receipts.
/// Created lazily only when `[unifi_block]` actually records a receipt so default site stores
/// stay byte-identical when `[unifi_block]` is absent or disabled.
pub const RECEIPT_SCHEMA: &str = "\
CREATE TABLE IF NOT EXISTS manager_unifi_block_receipts (
    case_id TEXT PRIMARY KEY,
    at REAL NOT NULL,
    day INTEGER NOT NULL,
    playbook TEXT NOT NULL,
    operation TEXT NOT NULL,
    target TEXT NOT NULL,
    dry_run INTEGER NOT NULL,
    executed INTEGER NOT NULL,
    endpoint TEXT NOT NULL,
    expires_at_unix INTEGER,
    detail TEXT NOT NULL,
    receipt_json TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS manager_unifi_block_receipts_day_idx
    ON manager_unifi_block_receipts(day, at DESC);
";

fn default_ttl_secs() -> u32 {
    DEFAULT_DRY_RUN_TTL_SECS
}

/// Opt-in `[unifi_block]` section of `site.toml`. Disabled (`enabled = false`) and
/// [`ExecutionMode::DryRun`] by default; absent sections parse cleanly with zero side effects.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UnifiBlockSection {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default = "default_ttl_secs")]
    pub default_ttl_secs: u32,
    #[serde(default)]
    pub base_url: Option<String>,
    #[serde(default)]
    pub tls_pin_sha256: Option<String>,
    #[serde(default)]
    pub site: Option<String>,
    #[serde(default)]
    pub managed_group_id: Option<String>,
    #[serde(default)]
    pub managed_group_name: Option<String>,
    #[serde(default)]
    pub api_key_file: Option<PathBuf>,
    #[serde(default)]
    pub api_key_sha256: Option<String>,
    #[serde(default)]
    pub protected_ips: Vec<IpAddr>,
    #[serde(default)]
    pub game_forward: Option<GameForwardRuleConfig>,
    #[serde(default)]
    pub mode: ExecutionMode,
}

impl Default for UnifiBlockSection {
    fn default() -> Self {
        Self {
            enabled: false,
            default_ttl_secs: DEFAULT_DRY_RUN_TTL_SECS,
            base_url: None,
            tls_pin_sha256: None,
            site: None,
            managed_group_id: None,
            managed_group_name: None,
            api_key_file: None,
            api_key_sha256: None,
            protected_ips: Vec::new(),
            game_forward: None,
            mode: ExecutionMode::DryRun,
        }
    }
}

impl UnifiBlockSection {
    /// Validate and resolve into `(UnifiBlockConfig, default_ttl_secs)` when `enabled == true`.
    pub fn to_config(&self) -> Result<Option<(UnifiBlockConfig, u32)>> {
        if !self.enabled {
            return Ok(None);
        }
        if !(MIN_BLOCK_TTL_SECS..=MAX_BLOCK_TTL_SECS).contains(&self.default_ttl_secs) {
            return Err(Error::new("unifi_block_ttl_out_of_range"));
        }
        let cfg = UnifiBlockConfig {
            base_url: self.base_url.clone().ok_or_else(|| Error::new("unifi_base_url_missing"))?,
            tls_pin_sha256: self.tls_pin_sha256.clone(),
            site: self.site.clone().unwrap_or_else(|| "default".to_owned()),
            managed_group_id: self
                .managed_group_id
                .clone()
                .ok_or_else(|| Error::new("unifi_managed_group_id_missing"))?,
            managed_group_name: self
                .managed_group_name
                .clone()
                .ok_or_else(|| Error::new("unifi_managed_group_name_missing"))?,
            api_key_file: self.api_key_file.clone(),
            api_key_sha256: self.api_key_sha256.clone(),
            protected_ips: self.protected_ips.clone(),
            game_forward: self.game_forward.clone(),
            mode: self.mode,
        };
        cfg.validate()?;
        Ok(Some((cfg, self.default_ttl_secs)))
    }
}

/// Read-only verification snapshot of the managed UniFi firewall address group.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct ManagedGroupCheck {
    pub group_id: String,
    pub name: String,
    pub group_type: String,
    pub member_count: usize,
}

/// Pure-offline synchronous dry-run planner for `[unifi_block]` playbook escalations.
/// Refuses non-`DryRun` configs fail-closed, checks [`CompositionGate`], global routability,
/// prefix breadth, `protected_ips`, and TTL, and produces an auditable [`UnifiActionReceipt`]
/// with zero network calls and zero router writes.
pub fn plan_dry_run_block(
    config: &UnifiBlockConfig,
    req: &ExternalTargetRequest,
    now_unix: i64,
) -> Result<UnifiActionReceipt> {
    config.validate()?;
    if config.mode != ExecutionMode::DryRun {
        return Err(Error::new("unifi_dry_run_mode_required"));
    }
    let gate = CompositionGate::default();
    let step = StepSpec::declared_and_observed("unifi_block_external_ip_dry_run", [ActionCapability::ExternalIo]);
    let decision = gate.evaluate_step(&step).map_err(|e| Error::new(e.code()))?;
    if !decision.allowed {
        return Err(Error::new("unifi_composition_gate_refused"));
    }
    let member = validate_external_request(req, &config.protected_ips)?;
    let expires_at = now_unix.saturating_add(i64::from(req.ttl_secs));
    let endpoint = format!(
        "PUT {}/proxy/network/api/s/{}/rest/firewallgroup/{}",
        config.base_trimmed(),
        config.site,
        config.managed_group_id
    );
    Ok(UnifiActionReceipt {
        operation: "block_external_ip",
        target: member,
        dry_run: true,
        executed: false,
        endpoint,
        expires_at_unix: Some(expires_at),
        detail: format!(
            "dry-run: validated external target for managed group '{}' (ttl={}s, reason={})",
            config.managed_group_name, req.ttl_secs, req.reason_code
        ),
    })
}

/// Persist an auditable dry-run [`UnifiActionReceipt`] into `manager_unifi_block_receipts`
/// (bounded to [`MAX_UNIFI_RECEIPT_ROWS`], deduplicated by `case_id`). Returns `true` when
/// inserted, `false` when already recorded.
pub fn record_dry_run_receipt(
    conn: &spud_store::rusqlite::Connection,
    case_id: &str,
    playbook: &str,
    receipt: &UnifiActionReceipt,
    now_unix: f64,
    day: i64,
) -> Result<bool> {
    if !receipt.dry_run || receipt.executed {
        return Err(Error::new("unifi_dry_run_receipt_required"));
    }
    conn.execute_batch(RECEIPT_SCHEMA)?;
    let receipt_json = serde_json::to_string(receipt).map_err(|_| Error::new("unifi_receipt_encode_failed"))?;
    let inserted = conn.execute(
        "INSERT OR IGNORE INTO manager_unifi_block_receipts\
         (case_id,at,day,playbook,operation,target,dry_run,executed,endpoint,expires_at_unix,detail,receipt_json)\
         VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12)",
        spud_store::rusqlite::params![
            case_id,
            now_unix,
            day,
            playbook,
            receipt.operation,
            receipt.target,
            i64::from(receipt.dry_run),
            i64::from(receipt.executed),
            receipt.endpoint,
            receipt.expires_at_unix,
            receipt.detail,
            receipt_json,
        ],
    )?;
    if inserted == 0 {
        return Ok(false);
    }
    let last = conn.last_insert_rowid();
    crate::queue_budget::trim_rows(
        conn,
        "manager_unifi_block_receipts",
        "unifi_block_receipts",
        last,
        MAX_UNIFI_RECEIPT_ROWS,
    )?;
    Ok(true)
}

/// Execution mode for [`UnifiGatewayAdapter`]. Always defaults to [`ExecutionMode::DryRun`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExecutionMode {
    /// Validate and plan every request, returning an auditable receipt with zero router writes.
    #[default]
    DryRun,
    /// Execute validated read-before-write requests against the configured UniFi Local API.
    Live,
}

/// One validated external IP or narrow CIDR block request.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExternalTargetRequest {
    /// External IP or narrow CIDR string (`"198.51.100.62"` or `"198.51.100.0/24"`).
    pub target: String,
    /// Block lease TTL in seconds (`60..=86400`).
    pub ttl_secs: u32,
    /// Stable ASCII reason slug (`[a-z0-9][a-z0-9_-]{2,63}`).
    pub reason_code: String,
}

/// Exact UniFi port-forward rule identity required before pausing or resuming a game forward.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GameForwardRuleConfig {
    /// UniFi internal port-forward `_id` (alphanumeric/hex token).
    pub rule_id: String,
    /// Expected forwarded LAN IP address (must match live UniFi `fwd` field).
    pub expected_fwd_ip: IpAddr,
    /// Expected external destination port (must match live UniFi `dst_port` field).
    pub expected_dst_port: u16,
    /// Expected protocol (`"tcp"`, `"udp"`, or `"tcp_udp"`).
    pub expected_proto: String,
}

impl GameForwardRuleConfig {
    /// Strictly validate port-forward rule target metadata.
    pub fn validate(&self) -> Result<()> {
        if !is_safe_id(&self.rule_id)
            || self.expected_dst_port == 0
            || !matches!(self.expected_proto.as_str(), "tcp" | "udp" | "tcp_udp")
        {
            return Err(Error::new("unifi_game_forward_config_invalid"));
        }
        Ok(())
    }
}

/// Validated configuration for [`UnifiGatewayAdapter`]. Holds no raw API key.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UnifiBlockConfig {
    /// Base HTTPS URL of the UniFi OS controller (e.g. `https://192.0.2.1`).
    pub base_url: String,
    /// Optional lowercase 64-hex SHA-256 pin of the UniFi controller's leaf certificate (DER).
    #[serde(default)]
    pub tls_pin_sha256: Option<String>,
    /// UniFi site name (usually `"default"`).
    pub site: String,
    /// UniFi firewall group `_id` dedicated exclusively to SpudGuard timed external blocks.
    pub managed_group_id: String,
    /// Exact expected `name` of the managed firewall group (checked live before every write).
    pub managed_group_name: String,
    /// Owner-only (`0400`/`0600`) file holding the UniFi Local API key (`X-API-KEY`).
    /// Required in [`ExecutionMode::Live`] and for live/read-only API queries; optional in
    /// pure-offline [`ExecutionMode::DryRun`] so no router credential is required on disk.
    #[serde(default)]
    pub api_key_file: Option<PathBuf>,
    /// Lowercase 64-hex SHA-256 digest of the trimmed API key file bytes.
    #[serde(default)]
    pub api_key_sha256: Option<String>,
    /// Protected addresses that can never be blocked (manager, gateway, DNS, owner WAN IP, etc.).
    pub protected_ips: Vec<IpAddr>,
    /// Optional single declared game port-forward rule that may be paused/resumed on approval.
    pub game_forward: Option<GameForwardRuleConfig>,
    /// Execution mode — defaults to [`ExecutionMode::DryRun`].
    #[serde(default)]
    pub mode: ExecutionMode,
}

impl UnifiBlockConfig {
    /// Strictly validate configuration before constructing an adapter.
    pub fn validate(&self) -> Result<()> {
        if !self.base_url.starts_with("https://")
            || self.base_url.len() > 256
            || self.base_url.chars().any(char::is_whitespace)
            || self.base_url.contains('@')
        {
            return Err(Error::new("unifi_base_url_invalid"));
        }
        if let Some(pin) = &self.tls_pin_sha256
            && !is_hex64(pin)
        {
            return Err(Error::new("unifi_tls_pin_invalid"));
        }
        if !is_safe_id(&self.site)
            || !is_safe_id(&self.managed_group_id)
            || self.managed_group_name.is_empty()
            || self.managed_group_name.len() > 64
            || !self.managed_group_name.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b' '))
        {
            return Err(Error::new("unifi_group_config_invalid"));
        }
        match (&self.api_key_file, &self.api_key_sha256) {
            (Some(path), Some(digest)) => {
                if !path.is_absolute() || !is_hex64(digest) {
                    return Err(Error::new("unifi_secret_pin_invalid"));
                }
            }
            (None, None) => {
                if self.mode != ExecutionMode::DryRun {
                    return Err(Error::new("unifi_secret_pin_required_for_live"));
                }
            }
            _ => return Err(Error::new("unifi_secret_pin_invalid")),
        }
        if let Some(gf) = &self.game_forward {
            gf.validate()?;
        }
        Ok(())
    }

    fn base_trimmed(&self) -> &str {
        self.base_url.trim_end_matches('/')
    }
}

/// Active external IP block lease tracked locally so blocks automatically expire on schedule.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExternalBlockLease {
    /// Canonical external IP or narrow CIDR string (`"198.51.100.62"` or `"198.51.100.0/24"`).
    pub member: String,
    /// Expiration timestamp, Unix seconds.
    pub expires_at_unix: i64,
    /// Stable reason code recorded at block creation.
    pub reason_code: String,
}

/// Local lease table tracking timed external blocks for automatic expiry.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExternalLeaseTable {
    leases: BTreeMap<String, ExternalBlockLease>,
}

impl ExternalLeaseTable {
    /// Record or extend a lease for `member`.
    pub fn upsert(&mut self, member: String, expires_at_unix: i64, reason_code: String) {
        self.leases.insert(member.clone(), ExternalBlockLease { member, expires_at_unix, reason_code });
    }

    /// Remove a lease for `member`, returning it if present.
    pub fn remove(&mut self, member: &str) -> Option<ExternalBlockLease> {
        self.leases.remove(member)
    }

    /// Return all leases whose `expires_at_unix <= now_unix` (without removing them yet).
    pub fn due_for_expiry(&self, now_unix: i64) -> Vec<ExternalBlockLease> {
        self.leases.values().filter(|l| l.expires_at_unix <= now_unix).cloned().collect()
    }

    /// Number of active leases.
    pub fn len(&self) -> usize {
        self.leases.len()
    }

    /// True if no leases are active.
    pub fn is_empty(&self) -> bool {
        self.leases.is_empty()
    }
}

/// Structured audit receipt emitted by every [`UnifiGatewayAdapter`] action.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct UnifiActionReceipt {
    /// Operation name (`block_external_ip`, `unblock_external_ip`, `pause_game_forward`, `resume_game_forward`).
    pub operation: &'static str,
    /// Target identifier (canonical IP/CIDR or `portforward:<rule_id>`).
    pub target: String,
    /// True when executed in [`ExecutionMode::DryRun`] (zero router mutations).
    pub dry_run: bool,
    /// True only when live controller replied `meta.rc == "ok"`.
    pub executed: bool,
    /// HTTP method + UniFi API path planned/called.
    pub endpoint: String,
    /// Optional expiration Unix timestamp for timed IP blocks.
    pub expires_at_unix: Option<i64>,
    /// Concise audit detail (contains no secrets).
    pub detail: String,
}

/// Abstract HTTPS transport for UniFi Local API calls (mockable offline in unit tests).
pub trait UnifiTransport: Send + Sync {
    /// Perform an authenticated `GET` returning parsed JSON.
    fn get_json<'a>(
        &'a self,
        base_url: &'a str,
        path: &'a str,
        api_key: &'a str,
        tls_pin_sha256: Option<&'a str>,
    ) -> Pin<Box<dyn Future<Output = Result<Json>> + Send + 'a>>;

    /// Perform an authenticated `PUT` with JSON body returning parsed JSON.
    fn put_json<'a>(
        &'a self,
        base_url: &'a str,
        path: &'a str,
        api_key: &'a str,
        tls_pin_sha256: Option<&'a str>,
        body: &'a Json,
    ) -> Pin<Box<dyn Future<Output = Result<Json>> + Send + 'a>>;
}

/// Live transport backed by SpudGuard's hardened [`send_network_host_http`] client (zero
/// redirects, zero proxy, optional leaf-cert SHA-256 pinning, sensitive `X-API-KEY` header).
#[derive(Clone, Copy, Debug, Default)]
pub struct QuarantineHttpUnifiTransport;

impl UnifiTransport for QuarantineHttpUnifiTransport {
    fn get_json<'a>(
        &'a self,
        base_url: &'a str,
        path: &'a str,
        api_key: &'a str,
        tls_pin_sha256: Option<&'a str>,
    ) -> Pin<Box<dyn Future<Output = Result<Json>> + Send + 'a>> {
        Box::pin(async move {
            let req = NetworkHttpRequest {
                method: "GET".into(),
                base_url: base_url.to_owned(),
                path: path.to_owned(),
                content_type: None,
                body: None,
                auth: NetworkHttpAuth::ApiKeyHeader {
                    header: "X-API-KEY".into(),
                    value: Zeroizing::new(api_key.to_owned()),
                },
                timeout_secs: DEFAULT_NETWORK_HOST_TIMEOUT_SECS,
                tls_pin_sha256: tls_pin_sha256.map(str::to_owned),
            };
            let resp = send_network_host_http(&req).await.map_err(|_| Error::new("unifi_http_request_failed"))?;
            if !(200..300).contains(&resp.status) {
                return Err(Error::new("unifi_http_status_rejected"));
            }
            serde_json::from_str(&resp.body).map_err(|_| Error::new("unifi_http_json_invalid"))
        })
    }

    fn put_json<'a>(
        &'a self,
        base_url: &'a str,
        path: &'a str,
        api_key: &'a str,
        tls_pin_sha256: Option<&'a str>,
        body: &'a Json,
    ) -> Pin<Box<dyn Future<Output = Result<Json>> + Send + 'a>> {
        Box::pin(async move {
            let payload = serde_json::to_string(body).map_err(|_| Error::new("unifi_http_json_encode_failed"))?;
            let req = NetworkHttpRequest {
                method: "PUT".into(),
                base_url: base_url.to_owned(),
                path: path.to_owned(),
                content_type: Some("application/json".into()),
                body: Some(payload),
                auth: NetworkHttpAuth::ApiKeyHeader {
                    header: "X-API-KEY".into(),
                    value: Zeroizing::new(api_key.to_owned()),
                },
                timeout_secs: DEFAULT_NETWORK_HOST_TIMEOUT_SECS,
                tls_pin_sha256: tls_pin_sha256.map(str::to_owned),
            };
            let resp = send_network_host_http(&req).await.map_err(|_| Error::new("unifi_http_request_failed"))?;
            if !(200..300).contains(&resp.status) {
                return Err(Error::new("unifi_http_status_rejected"));
            }
            serde_json::from_str(&resp.body).map_err(|_| Error::new("unifi_http_json_invalid"))
        })
    }
}

/// Fail-closed UniFi Local API adapter for timed external blocks and declared game-forward pauses.
pub struct UnifiGatewayAdapter<T: UnifiTransport> {
    config: UnifiBlockConfig,
    transport: T,
    gate: CompositionGate,
}

impl<T: UnifiTransport> UnifiGatewayAdapter<T> {
    /// Construct a validated adapter. Fails closed on any invalid config field.
    pub fn new(config: UnifiBlockConfig, transport: T) -> Result<Self> {
        config.validate()?;
        Ok(Self { config, transport, gate: CompositionGate::default() })
    }

    /// Strictly read-only `GET` check confirming `managed_group_id` exists on the UniFi controller,
    /// matches `managed_group_name`, and has an expected address-group type. Never calls `PUT`.
    pub async fn verify_managed_group_readonly(&self) -> Result<ManagedGroupCheck> {
        self.check_composition("unifi_verify_managed_group_readonly")?;
        let api_key = self.load_verified_api_key()?;
        let path = self.firewall_group_path();
        let current = self
            .transport
            .get_json(self.config.base_trimmed(), &path, &api_key, self.config.tls_pin_sha256.as_deref())
            .await?;
        let group = extract_and_verify_group(&current, &self.config.managed_group_name)?;
        let members = extract_group_members(&group)?;
        let group_type = group.get("group_type").and_then(Json::as_str).unwrap_or_default().to_owned();
        Ok(ManagedGroupCheck {
            group_id: self.config.managed_group_id.clone(),
            name: self.config.managed_group_name.clone(),
            group_type,
            member_count: members.len(),
        })
    }

    /// Block an external IP or narrow CIDR for `req.ttl_secs` (`60..=86400s`), updating `leases`.
    pub async fn block_external_ip(
        &self,
        req: &ExternalTargetRequest,
        now_unix: i64,
        leases: &mut ExternalLeaseTable,
    ) -> Result<UnifiActionReceipt> {
        self.check_composition("unifi_block_external_ip")?;
        let member = validate_external_request(req, &self.config.protected_ips)?;
        let expires_at = now_unix.saturating_add(i64::from(req.ttl_secs));
        let path = self.firewall_group_path();
        let endpoint = format!("PUT {}{path}", self.config.base_trimmed());

        if self.config.mode == ExecutionMode::DryRun {
            return Ok(UnifiActionReceipt {
                operation: "block_external_ip",
                target: member,
                dry_run: true,
                executed: false,
                endpoint,
                expires_at_unix: Some(expires_at),
                detail: format!(
                    "dry-run: validated external target for managed group '{}' (ttl={}s, reason={})",
                    self.config.managed_group_name, req.ttl_secs, req.reason_code
                ),
            });
        }

        let api_key = self.load_verified_api_key()?;
        let current = self
            .transport
            .get_json(self.config.base_trimmed(), &path, &api_key, self.config.tls_pin_sha256.as_deref())
            .await?;
        let mut group = extract_and_verify_group(&current, &self.config.managed_group_name)?;
        let mut members = extract_group_members(&group)?;
        if !members.iter().any(|m| m == &member) {
            if members.len() >= MAX_GROUP_MEMBERS {
                return Err(Error::new("unifi_group_member_cap_exceeded"));
            }
            members.push(member.clone());
            members.sort();
            group.insert("group_members".into(), json!(members));
            let resp = self
                .transport
                .put_json(
                    self.config.base_trimmed(),
                    &path,
                    &api_key,
                    self.config.tls_pin_sha256.as_deref(),
                    &Json::Object(group),
                )
                .await?;
            ensure_rc_ok(&resp)?;
        }
        leases.upsert(member.clone(), expires_at, req.reason_code.clone());
        Ok(UnifiActionReceipt {
            operation: "block_external_ip",
            target: member,
            dry_run: false,
            executed: true,
            endpoint,
            expires_at_unix: Some(expires_at),
            detail: format!(
                "blocked in managed UniFi group '{}' for {}s ({})",
                self.config.managed_group_name, req.ttl_secs, req.reason_code
            ),
        })
    }

    /// Remove an external IP/CIDR from the managed UniFi firewall group and `leases`.
    pub async fn unblock_external_ip(
        &self,
        target: &str,
        leases: &mut ExternalLeaseTable,
    ) -> Result<UnifiActionReceipt> {
        self.check_composition("unifi_unblock_external_ip")?;
        let member = parse_canonical_external(target, &[])?;
        let path = self.firewall_group_path();
        let endpoint = format!("PUT {}{path}", self.config.base_trimmed());

        if self.config.mode == ExecutionMode::DryRun {
            return Ok(UnifiActionReceipt {
                operation: "unblock_external_ip",
                target: member,
                dry_run: true,
                executed: false,
                endpoint,
                expires_at_unix: None,
                detail: format!("dry-run: planned removal from managed group '{}'", self.config.managed_group_name),
            });
        }

        let api_key = self.load_verified_api_key()?;
        let current = self
            .transport
            .get_json(self.config.base_trimmed(), &path, &api_key, self.config.tls_pin_sha256.as_deref())
            .await?;
        let mut group = extract_and_verify_group(&current, &self.config.managed_group_name)?;
        let mut members = extract_group_members(&group)?;
        let before = members.len();
        members.retain(|m| m != &member);
        if members.len() != before {
            group.insert("group_members".into(), json!(members));
            let resp = self
                .transport
                .put_json(
                    self.config.base_trimmed(),
                    &path,
                    &api_key,
                    self.config.tls_pin_sha256.as_deref(),
                    &Json::Object(group),
                )
                .await?;
            ensure_rc_ok(&resp)?;
        }
        leases.remove(&member);
        Ok(UnifiActionReceipt {
            operation: "unblock_external_ip",
            target: member,
            dry_run: false,
            executed: true,
            endpoint,
            expires_at_unix: None,
            detail: format!("removed from managed UniFi group '{}'", self.config.managed_group_name),
        })
    }

    /// Expire every lease in `leases` whose `expires_at_unix <= now_unix`.
    pub async fn expire_due(&self, now_unix: i64, leases: &mut ExternalLeaseTable) -> Result<Vec<UnifiActionReceipt>> {
        let due = leases.due_for_expiry(now_unix);
        let mut receipts = Vec::with_capacity(due.len());
        for lease in due {
            receipts.push(self.unblock_external_ip(&lease.member, leases).await?);
        }
        Ok(receipts)
    }

    /// Pause (`enable = false`) or resume (`enable = true`) the single declared game port-forward
    /// rule after verifying its live `fwd` IP and `dst_port` match configuration.
    pub async fn set_game_forward_enabled(&self, enable: bool) -> Result<UnifiActionReceipt> {
        let op = if enable { "resume_game_forward" } else { "pause_game_forward" };
        self.check_composition(op)?;
        let gf = self.config.game_forward.as_ref().ok_or_else(|| Error::new("unifi_game_forward_not_configured"))?;
        let path = self.port_forward_path(&gf.rule_id);
        let endpoint = format!("PUT {}{path}", self.config.base_trimmed());
        let target = format!(
            "portforward:{} ({}:{}/{})",
            gf.rule_id, gf.expected_fwd_ip, gf.expected_dst_port, gf.expected_proto
        );

        if self.config.mode == ExecutionMode::DryRun {
            return Ok(UnifiActionReceipt {
                operation: op,
                target,
                dry_run: true,
                executed: false,
                endpoint,
                expires_at_unix: None,
                detail: format!("dry-run: planned enabled={enable} after live target match"),
            });
        }

        let api_key = self.load_verified_api_key()?;
        let current = self
            .transport
            .get_json(self.config.base_trimmed(), &path, &api_key, self.config.tls_pin_sha256.as_deref())
            .await?;
        let mut rule = extract_and_verify_port_forward(&current, gf)?;
        rule.insert("enabled".into(), Json::Bool(enable));
        let resp = self
            .transport
            .put_json(
                self.config.base_trimmed(),
                &path,
                &api_key,
                self.config.tls_pin_sha256.as_deref(),
                &Json::Object(rule),
            )
            .await?;
        ensure_rc_ok(&resp)?;
        Ok(UnifiActionReceipt {
            operation: op,
            target,
            dry_run: false,
            executed: true,
            endpoint,
            expires_at_unix: None,
            detail: format!("UniFi port forward updated: enabled={enable}"),
        })
    }

    fn firewall_group_path(&self) -> String {
        format!("/proxy/network/api/s/{}/rest/firewallgroup/{}", self.config.site, self.config.managed_group_id)
    }

    fn port_forward_path(&self, rule_id: &str) -> String {
        format!("/proxy/network/api/s/{}/rest/portforward/{rule_id}", self.config.site)
    }

    fn check_composition(&self, step_id: &str) -> Result<()> {
        let step = StepSpec::declared_and_observed(step_id, [ActionCapability::ExternalIo]);
        let decision = self.gate.evaluate_step(&step).map_err(|e| Error::new(e.code()))?;
        if !decision.allowed {
            return Err(Error::new("unifi_composition_gate_refused"));
        }
        Ok(())
    }

    fn load_verified_api_key(&self) -> Result<Zeroizing<String>> {
        let key_file = self.config.api_key_file.as_deref().ok_or_else(|| Error::new("unifi_api_key_file_missing"))?;
        let key_sha256 =
            self.config.api_key_sha256.as_deref().ok_or_else(|| Error::new("unifi_api_key_sha256_missing"))?;
        let raw = read_private_file_bounded(key_file, MAX_API_KEY_BYTES, ModeRule::OwnerOnly)
            .map_err(|e| Error::new(e.code()))?;
        let text = String::from_utf8(raw).map_err(|_| Error::new("unifi_api_key_not_utf8"))?;
        let trimmed = Zeroizing::new(text.trim().to_owned());
        if trimmed.is_empty() {
            return Err(Error::new("unifi_api_key_empty"));
        }
        if sha256_hex(trimmed.as_bytes()).as_str() != key_sha256 {
            return Err(Error::new("unifi_api_key_digest_mismatch"));
        }
        Ok(trimmed)
    }
}

fn validate_external_request(req: &ExternalTargetRequest, protected_ips: &[IpAddr]) -> Result<String> {
    if !(MIN_BLOCK_TTL_SECS..=MAX_BLOCK_TTL_SECS).contains(&req.ttl_secs) {
        return Err(Error::new("block_ttl_out_of_range"));
    }
    if !is_safe_reason(&req.reason_code) {
        return Err(Error::new("block_reason_invalid"));
    }
    parse_canonical_external(&req.target, protected_ips)
}

fn parse_canonical_external(raw: &str, protected_ips: &[IpAddr]) -> Result<String> {
    let (addr, prefix_opt) = match raw.split_once('/') {
        Some((a, p)) => {
            let ip: IpAddr = a.parse().map_err(|_| Error::new("block_target_invalid"))?;
            let plen: u8 = p.parse().map_err(|_| Error::new("block_target_invalid"))?;
            (ip, Some(plen))
        }
        None => {
            let ip: IpAddr = raw.parse().map_err(|_| Error::new("block_target_invalid"))?;
            (ip, None)
        }
    };
    let (canon_addr, prefix) = match addr {
        IpAddr::V4(v4) => {
            let plen = prefix_opt.unwrap_or(32);
            if plen > 32 {
                return Err(Error::new("block_target_invalid"));
            }
            if plen < MIN_BLOCK_PREFIX_V4 {
                return Err(Error::new("block_prefix_too_broad"));
            }
            (IpAddr::V4(v4), plen)
        }
        IpAddr::V6(v6) => {
            let plen = prefix_opt.unwrap_or(128);
            if plen > 128 {
                return Err(Error::new("block_target_invalid"));
            }
            if let Some(v4) = v6.to_ipv4_mapped() {
                if plen < 96 + MIN_BLOCK_PREFIX_V4 {
                    return Err(Error::new("block_prefix_too_broad"));
                }
                (IpAddr::V4(v4), plen - 96)
            } else {
                if plen < MIN_BLOCK_PREFIX_V6 {
                    return Err(Error::new("block_prefix_too_broad"));
                }
                (IpAddr::V6(v6), plen)
            }
        }
    };

    match canon_addr {
        IpAddr::V4(v4) => {
            let bits = u32::from(v4);
            let mask = if prefix == 0 { 0 } else { u32::MAX << (32 - u32::from(prefix)) };
            if (bits & !mask) != 0 {
                return Err(Error::new("block_host_bits_set"));
            }
            let first = Ipv4Addr::from(bits);
            let last = Ipv4Addr::from(bits | !mask);
            if !is_globally_routable_v4(first) || !is_globally_routable_v4(last) {
                return Err(Error::new("block_target_not_external"));
            }
            for protected in protected_ips {
                if let IpAddr::V4(p4) = protected.to_canonical()
                    && (u32::from(p4) & mask) == bits
                {
                    return Err(Error::new("block_target_protected"));
                }
            }
            Ok(if prefix == 32 { first.to_string() } else { format!("{first}/{prefix}") })
        }
        IpAddr::V6(v6) => {
            let bits = u128::from(v6);
            let mask = if prefix == 0 { 0 } else { u128::MAX << (128 - u32::from(prefix)) };
            if (bits & !mask) != 0 {
                return Err(Error::new("block_host_bits_set"));
            }
            let first = Ipv6Addr::from(bits);
            let last = Ipv6Addr::from(bits | !mask);
            if !is_globally_routable_v6(first) || !is_globally_routable_v6(last) {
                return Err(Error::new("block_target_not_external"));
            }
            for protected in protected_ips {
                if let IpAddr::V6(p6) = protected.to_canonical()
                    && (u128::from(p6) & mask) == bits
                {
                    return Err(Error::new("block_target_protected"));
                }
            }
            Ok(if prefix == 128 { first.to_string() } else { format!("{first}/{prefix}") })
        }
    }
}

fn is_safe_reason(s: &str) -> bool {
    let b = s.as_bytes();
    (3..=64).contains(&b.len())
        && b.first().is_some_and(|c| c.is_ascii_lowercase() || c.is_ascii_digit())
        && b.iter().skip(1).all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, b'_' | b'-'))
}

fn is_hex64(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn extract_and_verify_group(resp: &Json, expected_name: &str) -> Result<serde_json::Map<String, Json>> {
    ensure_rc_ok(resp)?;
    let obj = resp
        .get("data")
        .and_then(Json::as_array)
        .and_then(|arr| arr.first())
        .and_then(Json::as_object)
        .ok_or_else(|| Error::new("unifi_group_missing"))?;
    let name = obj.get("name").and_then(Json::as_str).unwrap_or("");
    let gtype = obj.get("group_type").and_then(Json::as_str).unwrap_or("");
    if name != expected_name {
        return Err(Error::new("unifi_group_name_mismatch"));
    }
    if gtype != "address-group" && gtype != "ipv6-address-group" {
        return Err(Error::new("unifi_group_type_mismatch"));
    }
    Ok(obj.clone())
}

fn extract_group_members(group: &serde_json::Map<String, Json>) -> Result<Vec<String>> {
    let arr =
        group.get("group_members").and_then(Json::as_array).ok_or_else(|| Error::new("unifi_group_members_missing"))?;
    let mut out = Vec::with_capacity(arr.len());
    for item in arr {
        let s = item.as_str().ok_or_else(|| Error::new("unifi_group_member_not_string"))?;
        out.push(s.to_owned());
    }
    Ok(out)
}

fn extract_and_verify_port_forward(
    resp: &Json,
    expected: &GameForwardRuleConfig,
) -> Result<serde_json::Map<String, Json>> {
    ensure_rc_ok(resp)?;
    let obj = resp
        .get("data")
        .and_then(Json::as_array)
        .and_then(|arr| arr.first())
        .and_then(Json::as_object)
        .ok_or_else(|| Error::new("unifi_port_forward_missing"))?;
    let fwd = obj.get("fwd").and_then(Json::as_str).and_then(|s| s.parse::<IpAddr>().ok());
    let dst_port = obj
        .get("dst_port")
        .and_then(Json::as_str)
        .and_then(|s| s.parse::<u16>().ok())
        .or_else(|| obj.get("dst_port").and_then(Json::as_u64).and_then(|p| u16::try_from(p).ok()));
    if fwd != Some(expected.expected_fwd_ip) || dst_port != Some(expected.expected_dst_port) {
        return Err(Error::new("unifi_port_forward_target_mismatch"));
    }
    Ok(obj.clone())
}

fn ensure_rc_ok(resp: &Json) -> Result<()> {
    let ok = resp.get("meta").and_then(|m| m.get("rc")).and_then(Json::as_str) == Some("ok");
    if !ok {
        return Err(Error::new("unifi_api_rc_not_ok"));
    }
    Ok(())
}

fn is_safe_id(s: &str) -> bool {
    !s.is_empty() && s.len() <= 64 && s.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::indexing_slicing)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;
    use std::sync::Mutex;

    struct MockUnifi {
        group_name: String,
        members: Mutex<Vec<String>>,
        fwd_ip: String,
        fwd_port: String,
        fwd_enabled: Mutex<bool>,
        puts: Mutex<Vec<(String, Json)>>,
    }

    impl MockUnifi {
        fn new() -> Self {
            Self {
                group_name: "spudguard-extblock".into(),
                members: Mutex::new(Vec::new()),
                fwd_ip: "192.0.2.223".into(),
                fwd_port: "8211".into(),
                fwd_enabled: Mutex::new(true),
                puts: Mutex::new(Vec::new()),
            }
        }
    }

    impl UnifiTransport for MockUnifi {
        fn get_json<'a>(
            &'a self,
            _base_url: &'a str,
            path: &'a str,
            _api_key: &'a str,
            _tls_pin_sha256: Option<&'a str>,
        ) -> Pin<Box<dyn Future<Output = Result<Json>> + Send + 'a>> {
            Box::pin(async move {
                if path.contains("/rest/firewallgroup/") {
                    let members = self.members.lock().unwrap().clone();
                    Ok(json!({
                        "meta": { "rc": "ok" },
                        "data": [{
                            "_id": "grp01",
                            "name": self.group_name,
                            "group_type": "address-group",
                            "group_members": members,
                        }]
                    }))
                } else {
                    let enabled = *self.fwd_enabled.lock().unwrap();
                    Ok(json!({
                        "meta": { "rc": "ok" },
                        "data": [{
                            "_id": "pf01",
                            "name": "game-srv",
                            "fwd": self.fwd_ip,
                            "dst_port": self.fwd_port,
                            "proto": "udp",
                            "enabled": enabled,
                        }]
                    }))
                }
            })
        }

        fn put_json<'a>(
            &'a self,
            _base_url: &'a str,
            path: &'a str,
            _api_key: &'a str,
            _tls_pin_sha256: Option<&'a str>,
            body: &'a Json,
        ) -> Pin<Box<dyn Future<Output = Result<Json>> + Send + 'a>> {
            Box::pin(async move {
                self.puts.lock().unwrap().push((path.to_owned(), body.clone()));
                if path.contains("/rest/firewallgroup/") {
                    let next: Vec<String> = body
                        .get("group_members")
                        .and_then(Json::as_array)
                        .unwrap()
                        .iter()
                        .map(|v| v.as_str().unwrap().to_owned())
                        .collect();
                    *self.members.lock().unwrap() = next;
                } else if let Some(en) = body.get("enabled").and_then(Json::as_bool) {
                    *self.fwd_enabled.lock().unwrap() = en;
                }
                Ok(json!({ "meta": { "rc": "ok" }, "data": [] }))
            })
        }
    }

    fn key_file(dir: &std::path::Path) -> (PathBuf, String) {
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        let path = dir.join("unifi.key");
        let secret = "test-unifi-api-key-value";
        if !path.exists() {
            std::fs::write(&path, format!("{secret}\n")).unwrap();
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o400)).unwrap();
        }
        (path, sha256_hex(secret.as_bytes()).as_str().to_owned())
    }

    fn sample_config(dir: &std::path::Path, mode: ExecutionMode) -> UnifiBlockConfig {
        let (api_key_file, api_key_sha256) = key_file(dir);
        UnifiBlockConfig {
            base_url: "https://192.0.2.1".into(),
            tls_pin_sha256: None,
            site: "default".into(),
            managed_group_id: "grp01".into(),
            managed_group_name: "spudguard-extblock".into(),
            api_key_file: Some(api_key_file),
            api_key_sha256: Some(api_key_sha256),
            protected_ips: vec!["198.51.100.1".parse().unwrap()],
            game_forward: Some(GameForwardRuleConfig {
                rule_id: "pf01".into(),
                expected_fwd_ip: "192.0.2.223".parse().unwrap(),
                expected_dst_port: 8211,
                expected_proto: "udp".into(),
            }),
            mode,
        }
    }

    #[tokio::test]
    async fn dry_run_validates_without_mutating_and_refuses_private_or_protected_ips() {
        let dir = tempfile::tempdir().unwrap();
        let adapter =
            UnifiGatewayAdapter::new(sample_config(dir.path(), ExecutionMode::DryRun), MockUnifi::new()).unwrap();
        let mut leases = ExternalLeaseTable::default();

        // RFC 1918 refused fail-closed even in dry-run (constructed dynamically so public tree
        // holds no private-address literals).
        let rfc1918 = ExternalTargetRequest {
            target: format!("{}/32", Ipv4Addr::new(10, 0, 0, 5)),
            ttl_secs: 300,
            reason_code: "cins_scanner".into(),
        };
        assert!(adapter.block_external_ip(&rfc1918, 1_000, &mut leases).await.is_err());

        // Protected external IP (e.g. owner WAN IP) refused fail-closed.
        let protected =
            ExternalTargetRequest { target: "198.51.100.1".into(), ttl_secs: 300, reason_code: "cins_scanner".into() };
        assert!(adapter.block_external_ip(&protected, 1_000, &mut leases).await.is_err());

        // Broad prefix (< /24) refused fail-closed.
        let broad =
            ExternalTargetRequest { target: "198.51.0.0/16".into(), ttl_secs: 300, reason_code: "cins_scanner".into() };
        assert!(adapter.block_external_ip(&broad, 1_000, &mut leases).await.is_err());

        // Valid external global IP succeeds in dry-run with zero router PUTs.
        let ok =
            ExternalTargetRequest { target: "198.51.100.62".into(), ttl_secs: 600, reason_code: "cins_scanner".into() };
        let rcpt = adapter.block_external_ip(&ok, 1_000, &mut leases).await.unwrap();
        assert!(rcpt.dry_run && !rcpt.executed);
        assert_eq!(rcpt.expires_at_unix, Some(1_600));
        assert!(leases.is_empty());
        assert!(adapter.transport.puts.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn live_mode_blocks_expires_and_pauses_game_forward_with_read_before_write_checks() {
        let dir = tempfile::tempdir().unwrap();
        let adapter =
            UnifiGatewayAdapter::new(sample_config(dir.path(), ExecutionMode::Live), MockUnifi::new()).unwrap();
        let mut leases = ExternalLeaseTable::default();

        let entry = ExternalTargetRequest {
            target: "198.51.100.62/32".into(),
            ttl_secs: 600,
            reason_code: "cins_reply_seen".into(),
        };
        let rcpt = adapter.block_external_ip(&entry, 1_000, &mut leases).await.unwrap();
        assert!(!rcpt.dry_run && rcpt.executed);
        assert_eq!(leases.len(), 1);
        assert_eq!(*adapter.transport.members.lock().unwrap(), vec!["198.51.100.62".to_owned()]);

        // Before expiry: nothing removed.
        assert!(adapter.expire_due(1_599, &mut leases).await.unwrap().is_empty());
        assert_eq!(leases.len(), 1);

        // At expiry: automatically unblocked and removed from leases.
        let expired = adapter.expire_due(1_600, &mut leases).await.unwrap();
        assert_eq!(expired.len(), 1);
        assert!(leases.is_empty());
        assert!(adapter.transport.members.lock().unwrap().is_empty());

        // Pause and resume declared game port-forward.
        let paused = adapter.set_game_forward_enabled(false).await.unwrap();
        assert!(paused.executed);
        assert!(!*adapter.transport.fwd_enabled.lock().unwrap());
        let resumed = adapter.set_game_forward_enabled(true).await.unwrap();
        assert!(resumed.executed);
        assert!(*adapter.transport.fwd_enabled.lock().unwrap());

        // Drift in live group name fails closed with zero writes.
        let mut drifted = MockUnifi::new();
        drifted.group_name = "different-firewall-group".into();
        let bad_adapter = UnifiGatewayAdapter::new(sample_config(dir.path(), ExecutionMode::Live), drifted).unwrap();
        let err = bad_adapter.block_external_ip(&entry, 2_000, &mut leases).await.unwrap_err();
        assert_eq!(err.code(), "unifi_group_name_mismatch");

        // Drift in live port-forward target IP fails closed with zero writes.
        let mut wrong_pf = MockUnifi::new();
        wrong_pf.fwd_ip = "192.0.2.99".into();
        let bad_pf = UnifiGatewayAdapter::new(sample_config(dir.path(), ExecutionMode::Live), wrong_pf).unwrap();
        let err = bad_pf.set_game_forward_enabled(false).await.unwrap_err();
        assert_eq!(err.code(), "unifi_port_forward_target_mismatch");
    }

    #[tokio::test]
    async fn readonly_group_check_and_sqlite_dry_run_receipt_perform_zero_puts() {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(UnifiBlockSection::default().to_config().unwrap(), None);

        let dir = tempfile::Builder::new().permissions(std::fs::Permissions::from_mode(0o700)).tempdir().unwrap();
        let cfg = sample_config(dir.path(), ExecutionMode::DryRun);
        let adapter = UnifiGatewayAdapter::new(cfg.clone(), MockUnifi::new()).unwrap();

        let check = adapter.verify_managed_group_readonly().await.unwrap();
        assert_eq!(check.name, "spudguard-extblock");
        assert_eq!(check.group_type, "address-group");
        assert_eq!(check.member_count, 0);
        assert!(adapter.transport.puts.lock().unwrap().is_empty());

        let req = ExternalTargetRequest {
            target: "198.51.100.62".into(),
            ttl_secs: 3_600,
            reason_code: "pb_listed_inbound_touch".into(),
        };
        let rcpt = plan_dry_run_block(&cfg, &req, 1_798_360_000).unwrap();
        assert!(rcpt.dry_run && !rcpt.executed);
        assert_eq!(rcpt.target, "198.51.100.62");

        let db_path = spud_store::DbPath::new(dir.path().join("q.sqlite")).unwrap();
        let conn = spud_store::open_rw(&db_path, &spud_store::OpenOptions::rust_owned()).unwrap();
        assert!(
            record_dry_run_receipt(&conn, "evt-unifi-1", "listed_inbound_touch", &rcpt, 1_798_360_000.0, 20814)
                .unwrap()
        );
        assert!(
            !record_dry_run_receipt(&conn, "evt-unifi-1", "listed_inbound_touch", &rcpt, 1_798_360_005.0, 20814)
                .unwrap()
        );
        let (dry, exec, target): (i64, i64, String) = conn
            .query_row(
                "SELECT dry_run, executed, target FROM manager_unifi_block_receipts WHERE case_id='evt-unifi-1'",
                [],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .unwrap();
        assert_eq!((dry, exec, target.as_str()), (1, 0, "198.51.100.62"));

        // Keyless offline dry-run succeeds cleanly without storing any router credential on disk;
        // Live mode and half-specified secret pins still fail closed.
        let keyless_section = UnifiBlockSection {
            enabled: true,
            base_url: Some("https://192.0.2.1".into()),
            managed_group_id: Some("grp01".into()),
            managed_group_name: Some("spudguard-extblock".into()),
            ..UnifiBlockSection::default()
        };
        let (keyless_cfg, _) = keyless_section.to_config().unwrap().unwrap();
        assert!(plan_dry_run_block(&keyless_cfg, &req, 1_798_360_000).unwrap().dry_run);

        let mut live_keyless = keyless_section.clone();
        live_keyless.mode = ExecutionMode::Live;
        assert_eq!(live_keyless.to_config().unwrap_err().code(), "unifi_secret_pin_required_for_live");

        let mut half_pin = keyless_section;
        half_pin.api_key_file = Some(PathBuf::from("/etc/spudguard/unifi.key"));
        assert_eq!(half_pin.to_config().unwrap_err().code(), "unifi_secret_pin_invalid");
    }
}
