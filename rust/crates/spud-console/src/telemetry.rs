//! Feed-snapshot boundary. The DNS summary validator (`network_context`),
//! the NAS view (`nas_health`) and the fleet reader (`fleet_health`) belong
//! to their feed crates; the console only displays what they return. The
//! default implementation reports every feed as not configured, exactly as
//! Python does when no path is given.

use serde_json::{Value as Json, json};

/// Display-only feed views. Each method returns the final Python view
/// (`read_dns_health`, `read_nas_health`, `fleet_health.read`), which must
/// already be allowlisted and must never fail open.
pub trait Telemetry: Send + Sync {
    /// Python `read_dns_health(path, now)` (use [`crate::health::dns_view`]
    /// over a validated summary).
    fn dns(&self, _now: f64) -> Json {
        json!({"status": "unavailable", "reason": "not_configured"})
    }

    /// Python `read_nas_health(path, now)`.
    fn nas(&self, _now: f64) -> Json {
        json!({"status": "unavailable", "reason": "not_configured"})
    }

    /// Python `fleet_health.read(path, now)`.
    fn fleet(&self, _now: f64) -> Json {
        json!({"status": "not_configured", "devices": [], "automatic_response": false})
    }
}

/// No feeds configured.
#[derive(Debug, Default, Clone, Copy)]
pub struct NoFeeds;

impl Telemetry for NoFeeds {}
