//! Configuration and resource limits.
//!
//! Defaults follow the GoFlow2 REA spec's "fixed resource policy" table. **There is no default
//! listener**: [`FlowConfig::bind`] is `None` until the operator supplies one, and
//! [`FlowConfig::allowed_exporters`] is empty (which rejects every exporter).

use crate::error::FlowError;
use ipnet::IpNet;
use serde::{Deserialize, Serialize};
use std::net::{IpAddr, SocketAddr};

/// Hard upper bound for a UDP payload this profile will accept (IPv4 maximum).
pub const MAX_UDP_PAYLOAD: usize = 65_507;

/// Resource budgets. Every parser and cache consults these *before* allocating.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Limits {
    /// Largest accepted datagram payload.
    pub max_datagram: usize,
    /// Distinct exporter endpoints (ip, port) tracked at once.
    pub max_exporters: usize,
    /// Endpoints (source ports) tracked at once for one exporter address. A new port beyond this
    /// replaces that address's least recently seen port, so forged source ports from an allowed
    /// address can never fill the exporter table.
    pub max_ports_per_address: usize,
    /// Active observation domains per exporter.
    pub max_domains_per_exporter: usize,
    /// Active streams globally.
    pub max_streams: usize,
    /// Idle seconds after which a stream (templates, options, sequence) is evicted.
    pub stream_idle_secs: u64,
    /// Templates per stream.
    pub max_templates_per_stream: usize,
    /// Templates globally.
    pub max_templates_global: usize,
    /// Accounted template bytes globally.
    pub max_template_bytes: usize,
    /// Descriptors per template.
    pub max_template_fields: usize,
    /// Template definitions per datagram.
    pub max_template_defs_per_datagram: usize,
    /// Sets per datagram.
    pub max_sets: usize,
    /// Data and Options records per datagram.
    pub max_records: usize,
    /// Field visits per datagram.
    pub max_field_visits: usize,
    /// Bytes in one variable-length or opaque value.
    pub max_value_bytes: usize,
    /// Scoped sampling descriptors per stream.
    pub max_sampling_per_stream: usize,
    /// Scoped sampling descriptors globally.
    pub max_sampling_global: usize,
    /// Accounted sampling bytes globally.
    pub max_sampling_bytes: usize,
    /// Template lifetime (monotonic seconds); refreshed only by template definitions.
    pub template_lifetime_secs: u64,
    /// Sampling descriptor lifetime (monotonic seconds); refreshed by matching Options Data.
    pub sampling_ttl_secs: u64,
    /// Recent message fingerprints kept per stream.
    pub recent_messages: usize,
    /// Pending sequence gap intervals per stream.
    pub pending_gaps: usize,
    /// Reorder allowance before a gap is reported as suspected loss (milliseconds).
    pub reorder_allowance_ms: u64,
    /// Largest forward sequence jump treated as ordinary loss; larger jumps make the stream uncertain.
    pub max_forward_gap: u32,
    /// Mutually continuous countable messages needed to rebaseline an uncertain stream.
    pub rebaseline_streak: u32,
    /// Window within which an exactly identical datagram is a duplicate (milliseconds).
    pub dedup_window_ms: u64,
    /// Per-exporter sustained datagrams per second.
    pub exporter_rate: u32,
    /// Per-exporter burst.
    pub exporter_burst: u32,
    /// Global sustained datagrams per second.
    pub global_rate: u32,
    /// Global burst.
    pub global_burst: u32,
    /// Longest plausible flow age (seconds) used to validate exporter timestamps.
    pub max_flow_age_secs: u64,
    /// Output queue: records.
    pub output_queue_records: usize,
    /// Output queue: bytes.
    pub output_queue_bytes: usize,
    /// Longest output line, newline included.
    pub max_line_bytes: usize,
    /// Diagnostics: per-exporter log messages per second.
    pub log_rate: u32,
    /// Diagnostics: per-exporter log burst.
    pub log_burst: u32,
    /// Diagnostics: global log messages per second.
    pub log_global_rate: u32,
}

impl Default for Limits {
    fn default() -> Self {
        Limits {
            max_datagram: 9000,
            max_exporters: 32,
            max_ports_per_address: 4,
            max_domains_per_exporter: 16,
            max_streams: 256,
            stream_idle_secs: 3600,
            max_templates_per_stream: 128,
            max_templates_global: 2048,
            max_template_bytes: 8 * 1024 * 1024,
            max_template_fields: 128,
            max_template_defs_per_datagram: 128,
            max_sets: 256,
            max_records: 4096,
            max_field_visits: 262_144,
            max_value_bytes: 4096,
            max_sampling_per_stream: 128,
            max_sampling_global: 4096,
            max_sampling_bytes: 2 * 1024 * 1024,
            template_lifetime_secs: 1800,
            sampling_ttl_secs: 1800,
            recent_messages: 64,
            pending_gaps: 64,
            reorder_allowance_ms: 2000,
            max_forward_gap: 1_000_000,
            rebaseline_streak: 3,
            dedup_window_ms: 2000,
            exporter_rate: 1000,
            exporter_burst: 2000,
            global_rate: 5000,
            global_burst: 10_000,
            max_flow_age_secs: 86_400,
            output_queue_records: 1024,
            output_queue_bytes: 4 * 1024 * 1024,
            max_line_bytes: 16 * 1024,
            log_rate: 5,
            log_burst: 10,
            log_global_rate: 20,
        }
    }
}

impl Limits {
    /// Reject nonsensical budgets (zero caps, datagram cap above the UDP maximum).
    pub fn validate(&self) -> Result<(), FlowError> {
        if self.max_datagram == 0 || self.max_datagram > MAX_UDP_PAYLOAD {
            return Err(FlowError::Config("max_datagram_out_of_range"));
        }
        let nonzero = [
            self.max_exporters,
            self.max_ports_per_address,
            self.max_domains_per_exporter,
            self.max_streams,
            self.max_templates_per_stream,
            self.max_templates_global,
            self.max_template_fields,
            self.max_template_defs_per_datagram,
            self.max_sets,
            self.max_records,
            self.max_field_visits,
            self.max_value_bytes,
            self.recent_messages,
            self.pending_gaps,
            self.output_queue_records,
            self.output_queue_bytes,
            self.max_line_bytes,
        ];
        if nonzero.contains(&0) {
            return Err(FlowError::Config("zero_limit"));
        }
        if self.template_lifetime_secs == 0 || self.sampling_ttl_secs == 0 || self.stream_idle_secs == 0 {
            return Err(FlowError::Config("zero_lifetime"));
        }
        if self.exporter_rate == 0 || self.global_rate == 0 || self.exporter_burst == 0 || self.global_burst == 0 {
            return Err(FlowError::Config("zero_rate"));
        }
        if self.rebaseline_streak == 0 {
            return Err(FlowError::Config("zero_rebaseline_streak"));
        }
        Ok(())
    }
}

/// Collector and listener configuration. Deserialise it from TOML/JSON at the service edge.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct FlowConfig {
    /// UDP bind address. **No default**: `None` means "do not listen".
    pub bind: Option<SocketAddr>,
    /// Permit a wildcard (0.0.0.0 / ::) bind. Off by default; prefer a specific address.
    pub allow_unspecified_bind: bool,
    /// Exporter source networks that are accepted. Empty rejects everything (fail closed).
    pub allowed_exporters: Vec<IpNet>,
    /// Listener identity folded into template/stream keys.
    pub listener_id: u32,
    /// Resource budgets.
    pub limits: Limits,
}

impl FlowConfig {
    /// Validate limits and the bind address (never a multicast/broadcast address).
    pub fn validate(&self) -> Result<(), FlowError> {
        self.limits.validate()?;
        if self.allowed_exporters.len() > 256 {
            return Err(FlowError::Config("too_many_allowlist_entries"));
        }
        if let Some(bind) = self.bind {
            let ip = bind.ip();
            if ip.is_multicast() {
                return Err(FlowError::Config("multicast_bind_refused"));
            }
            if let IpAddr::V4(v4) = ip
                && v4.is_broadcast()
            {
                return Err(FlowError::Config("broadcast_bind_refused"));
            }
            if ip.is_unspecified() && !self.allow_unspecified_bind {
                return Err(FlowError::Config("wildcard_bind_refused"));
            }
            if bind.port() == 0 && !ip.is_loopback() {
                return Err(FlowError::Config("ephemeral_port_only_on_loopback"));
            }
        }
        Ok(())
    }

    /// True if `ip` (IPv4-mapped IPv6 normalised) is in the allowlist.
    pub fn is_allowed(&self, ip: IpAddr) -> bool {
        let ip = crate::model::normalize_ip(ip);
        self.allowed_exporters.iter().any(|n| n.contains(&ip))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_config_listens_nowhere_and_allows_nobody() {
        let c = FlowConfig::default();
        assert!(c.bind.is_none());
        assert!(c.allowed_exporters.is_empty());
        assert!(!c.is_allowed("192.0.2.1".parse().unwrap()));
        c.validate().unwrap();
    }

    #[test]
    fn bind_validation() {
        let mut c = FlowConfig { bind: Some("0.0.0.0:2055".parse().unwrap()), ..Default::default() };
        assert_eq!(c.validate().unwrap_err().code(), "wildcard_bind_refused");
        c.allow_unspecified_bind = true;
        c.validate().unwrap();
        c.bind = Some("224.0.0.1:2055".parse().unwrap());
        assert_eq!(c.validate().unwrap_err().code(), "multicast_bind_refused");
        c.bind = Some("255.255.255.255:2055".parse().unwrap());
        assert_eq!(c.validate().unwrap_err().code(), "broadcast_bind_refused");
        c.bind = Some("192.0.2.5:0".parse().unwrap());
        assert!(c.validate().is_err());
        c.bind = Some("127.0.0.1:0".parse().unwrap());
        c.validate().unwrap();
    }

    #[test]
    fn limits_validation() {
        let l = Limits { max_datagram: 70_000, ..Default::default() };
        assert!(l.validate().is_err());
        let l = Limits { max_sets: 0, ..Default::default() };
        assert!(l.validate().is_err());
        Limits::default().validate().unwrap();
    }

    #[test]
    fn unknown_config_keys_rejected() {
        let r: Result<FlowConfig, _> = serde_json::from_str(r#"{"bind":null,"bogus":1}"#);
        assert!(r.is_err());
    }

    #[test]
    fn allowlist_normalises_mapped_addresses() {
        let c = FlowConfig { allowed_exporters: vec!["192.0.2.0/24".parse().unwrap()], ..Default::default() };
        assert!(c.is_allowed("::ffff:192.0.2.9".parse().unwrap()));
        assert!(!c.is_allowed("192.0.3.9".parse().unwrap()));
    }
}
