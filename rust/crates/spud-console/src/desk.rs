//! The response-desk boundary (HTTP/UI side only). The desk itself, its
//! database and the executor exchange live in `spud-response` (feature
//! `desk`); the console authenticates the operator (session + CSRF + Origin),
//! validates request shapes exactly as `response_store.py` did, and calls a
//! [`ResponseDesk`]. It holds no authority: plan, confirm and release are
//! requests, and request acceptance is never containment.
//!
//! Payloads the desk returns are validated again before display (port of
//! `response.js` `validStatus` and the plan checks), so a confused or
//! compromised desk cannot make the console show a different target.

use serde_json::{Value as Json, json};

use crate::error::{ConsoleError, Result};
pub use crate::site::DeskTarget;
use crate::validate::{is_code, is_request_id, is_sha256_hex};

/// Fixed lease length.
pub const LEASE_SECONDS: u64 = 120;
/// Lease states (`response_store.STATES`).
pub const LEASE_STATES: [&str; 8] =
    ["queued", "applying", "active", "release_requested", "releasing", "released", "failed", "recovery_pending"];

/// `{"target_id", "seconds", "request_id"}`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlanRequest {
    /// Client-chosen idempotency key (UUID).
    pub request_id: String,
}

/// `{"plan_id", "digest", "request_id"}`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApproveRequest {
    /// Plan identifier (UUID).
    pub plan_id: String,
    /// Plan digest shown to the operator.
    pub digest: String,
    /// Idempotency key.
    pub request_id: String,
}

/// `{"lease_id", "request_id"}`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReleaseRequest {
    /// Lease identifier (UUID).
    pub lease_id: String,
    /// Idempotency key.
    pub request_id: String,
}

/// The desk. The console has already verified the session (and, for
/// mutations, CSRF and Origin); `actor` comes from the session, never the
/// request. Implementations must keep `request_id` replay semantics (same
/// actor and body returns the stored result, otherwise `409
/// request_conflict`) and audit every mutation.
pub trait ResponseDesk: Send + Sync {
    /// Python `ResponseDesk.status`.
    fn status(&self, actor: &str) -> Result<Json>;
    /// Python `ResponseDesk.plan`.
    fn plan(&self, actor: &str, request: &PlanRequest) -> Result<Json>;
    /// Python `ResponseDesk.approve`.
    fn approve(&self, actor: &str, request: &ApproveRequest) -> Result<Json>;
    /// Python `ResponseDesk.release`.
    fn release(&self, actor: &str, request: &ReleaseRequest) -> Result<Json>;
}

/// No desk wired: every call is `404 response_unavailable`.
#[derive(Debug, Default, Clone, Copy)]
pub struct NoDesk;

impl ResponseDesk for NoDesk {
    fn status(&self, _: &str) -> Result<Json> {
        Err(ConsoleError::new(404, "response_unavailable"))
    }
    fn plan(&self, _: &str, _: &PlanRequest) -> Result<Json> {
        Err(ConsoleError::new(404, "response_unavailable"))
    }
    fn approve(&self, _: &str, _: &ApproveRequest) -> Result<Json> {
        Err(ConsoleError::new(404, "response_unavailable"))
    }
    fn release(&self, _: &str, _: &ReleaseRequest) -> Result<Json> {
        Err(ConsoleError::new(404, "response_unavailable"))
    }
}

fn exact_keys(body: &Json, keys: &[&str]) -> bool {
    body.as_object().is_some_and(|m| m.len() == keys.len() && keys.iter().all(|k| m.contains_key(*k)))
}

fn identifier(value: Option<&Json>) -> Result<String> {
    value
        .and_then(Json::as_str)
        .filter(|v| is_request_id(v))
        .map(str::to_owned)
        .ok_or(ConsoleError::new(400, "invalid_response_identifier"))
}

/// Python `ResponseDesk.plan` request check (`test_target_only`).
pub fn parse_plan(target: &DeskTarget, body: &Json) -> Result<PlanRequest> {
    let bad = ConsoleError::new(400, "test_target_only");
    if !exact_keys(body, &["target_id", "seconds", "request_id"])
        || body.get("target_id").and_then(Json::as_str) != Some(target.target_id.as_str())
        || body.get("seconds").filter(|s| s.is_u64()).and_then(Json::as_u64) != Some(LEASE_SECONDS)
    {
        return Err(bad);
    }
    Ok(PlanRequest { request_id: identifier(body.get("request_id"))? })
}

/// Python `ResponseDesk.approve` request check.
pub fn parse_approve(body: &Json) -> Result<ApproveRequest> {
    if !exact_keys(body, &["plan_id", "digest", "request_id"]) {
        return Err(ConsoleError::new(400, "invalid_response_approval"));
    }
    let plan_id = identifier(body.get("plan_id"))?;
    let digest = body
        .get("digest")
        .and_then(Json::as_str)
        .filter(|d| is_sha256_hex(d))
        .ok_or(ConsoleError::new(400, "invalid_response_digest"))?
        .to_owned();
    Ok(ApproveRequest { plan_id, digest, request_id: identifier(body.get("request_id"))? })
}

/// Python `ResponseDesk.release` request check.
pub fn parse_release(body: &Json) -> Result<ReleaseRequest> {
    if !exact_keys(body, &["lease_id", "request_id"]) {
        return Err(ConsoleError::new(400, "invalid_release"));
    }
    Ok(ReleaseRequest { lease_id: identifier(body.get("lease_id"))?, request_id: identifier(body.get("request_id"))? })
}

fn finite(value: Option<&Json>) -> Option<f64> {
    value.and_then(Json::as_f64).filter(|x| x.is_finite())
}

/// `response.js` `validLease`.
pub fn valid_lease(target: &DeskTarget, x: &Json) -> bool {
    let id_ok = x.get("lease_id").and_then(Json::as_str).is_some_and(|s| !s.is_empty() && s.len() <= 128);
    let state_ok = x.get("state").and_then(Json::as_str).is_some_and(|s| LEASE_STATES.contains(&s));
    let exp_ok = matches!(x.get("expires_at"), Some(Json::Null)) || finite(x.get("expires_at")).is_some();
    id_ok
        && state_ok
        && exp_ok
        && x.get("scope").and_then(Json::as_str) == Some(target.scope.as_str())
        && x.get("reason").is_some_and(Json::is_string)
}

/// `response.js` `validStatus`: the exact test target, test-only scope,
/// production automatic response off, a well-formed broker and bounded
/// lease history.
pub fn valid_status(target: &DeskTarget, x: &Json) -> bool {
    let reported = x.get("target");
    let target_ok = reported.is_some_and(|t| {
        t.get("target_id").and_then(Json::as_str) == Some(target.target_id.as_str())
            && t.get("label").and_then(Json::as_str) == Some(target.label.as_str())
            && t.get("vmid").and_then(Json::as_u64) == Some(target.vmid)
            && t.get("node").and_then(Json::as_str) == Some(target.node.as_str())
            && t.get("mac").and_then(Json::as_str) == Some(target.mac.as_str())
            && t.get("ip").and_then(Json::as_str) == Some(target.ip.as_str())
    });
    let broker = x.get("broker");
    let broker_ok = broker.is_some_and(|b| {
        matches!(b.get("status").and_then(Json::as_str), Some("ready" | "unavailable"))
            && b.get("eligible").is_some_and(Json::is_boolean)
            && b.get("reason").and_then(Json::as_str).is_some_and(is_code)
            && (matches!(b.get("generated_at"), Some(Json::Null)) || finite(b.get("generated_at")).is_some())
    });
    let active_ok = match x.get("active") {
        Some(Json::Null) => true,
        Some(a) => valid_lease(target, a),
        None => false,
    };
    let history_ok =
        x.get("history").and_then(Json::as_array).is_some_and(|h| h.len() <= 100 && h.iter().all(|l| valid_lease(target, l)));
    x.get("scope").and_then(Json::as_str) == Some("disposable_test_only")
        && x.get("production_automatic_response") == Some(&Json::Bool(false))
        && target_ok
        && broker_ok
        && active_ok
        && history_ok
}

/// `response.js` `fresh()`: broker ready and eligible, generated within
/// [-5, 30] seconds of `now`.
pub fn status_fresh(status: &Json, now: f64) -> bool {
    let b = status.get("broker");
    let generated = finite(b.and_then(|b| b.get("generated_at")));
    b.and_then(|b| b.get("status")).and_then(Json::as_str) == Some("ready")
        && b.and_then(|b| b.get("eligible")) == Some(&Json::Bool(true))
        && generated.is_some_and(|g| (-5.0..=30.0).contains(&(now - g)))
}

/// `response.js` plan-response check: returns the plan when the desk
/// answered `awaiting_confirmation` for the exact target, scope and length,
/// and the plan is still valid at `now`.
pub fn valid_plan(target: &DeskTarget, response: &Json, now: f64) -> Option<Json> {
    if response.get("state").and_then(Json::as_str) != Some("awaiting_confirmation") {
        return None;
    }
    let p = response.get("plan")?;
    let ok = p.get("plan_id").and_then(Json::as_str).is_some_and(is_request_id)
        && p.get("digest").and_then(Json::as_str).is_some_and(is_sha256_hex)
        && p.get("target_id").and_then(Json::as_str) == Some(target.target_id.as_str())
        && p.get("seconds").and_then(Json::as_u64) == Some(LEASE_SECONDS)
        && p.get("scope").and_then(Json::as_str) == Some(target.scope.as_str())
        && finite(p.get("valid_until")).is_some_and(|v| v > now);
    ok.then(|| p.clone())
}

/// The fixed target description shown on every desk view.
pub fn target_view(target: &DeskTarget) -> Json {
    json!({"target_id": target.target_id, "label": target.label, "vmid": target.vmid, "node": target.node,
           "mac": target.mac, "ip": target.ip})
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::site::testing::desk_target;

    const RID: &str = "123e4567-e89b-42d3-a456-426614174000";

    fn status(now: f64) -> Json {
        json!({"scope": "disposable_test_only", "production_automatic_response": false, "target": target_view(&desk_target()),
               "broker": {"status": "ready", "eligible": true, "reason": "ready", "generated_at": now},
               "active": null, "history": []})
    }

    #[test]
    fn request_shapes_match_python() {
        assert!(parse_plan(&desk_target(), &json!({"target_id": desk_target().target_id, "seconds": 120, "request_id": RID})).is_ok());
        assert_eq!(
            parse_plan(&desk_target(), &json!({"target_id": "other", "seconds": 120, "request_id": RID})).unwrap_err().reason,
            "test_target_only"
        );
        assert_eq!(
            parse_plan(&desk_target(), &json!({"target_id": desk_target().target_id, "seconds": 120.0, "request_id": RID})).unwrap_err().reason,
            "test_target_only"
        );
        assert_eq!(
            parse_plan(&desk_target(), &json!({"target_id": desk_target().target_id, "seconds": 600, "request_id": RID})).unwrap_err().reason,
            "test_target_only"
        );
        assert_eq!(
            parse_plan(&desk_target(), &json!({"target_id": desk_target().target_id, "seconds": 120, "request_id": "x"})).unwrap_err().reason,
            "invalid_response_identifier"
        );
        assert!(parse_approve(&json!({"plan_id": RID, "digest": "a".repeat(64), "request_id": RID})).is_ok());
        assert_eq!(
            parse_approve(&json!({"plan_id": RID, "digest": "A".repeat(64), "request_id": RID})).unwrap_err().reason,
            "invalid_response_digest"
        );
        assert_eq!(parse_approve(&json!({"plan_id": RID})).unwrap_err().reason, "invalid_response_approval");
        assert!(parse_release(&json!({"lease_id": RID, "request_id": RID})).is_ok());
        assert_eq!(
            parse_release(&json!({"lease_id": RID, "request_id": RID, "x": 1})).unwrap_err().reason,
            "invalid_release"
        );
    }

    #[test]
    fn status_validation_pins_the_target() {
        let now = 1000.0;
        assert!(valid_status(&desk_target(), &status(now)));
        assert!(status_fresh(&status(now), now + 30.0));
        assert!(!status_fresh(&status(now), now + 31.0));
        let mut other = status(now);
        other["target"]["ip"] = json!("192.0.2.1");
        assert!(!valid_status(&desk_target(), &other));
        let mut prod = status(now);
        prod["production_automatic_response"] = json!(true);
        assert!(!valid_status(&desk_target(), &prod));
        let mut lease = status(now);
        lease["active"] =
            json!({"lease_id": RID, "state": "active", "expires_at": now + 100.0, "scope": desk_target().scope, "reason": "active"});
        assert!(valid_status(&desk_target(), &lease));
        lease["active"]["scope"] = json!("everything");
        assert!(!valid_status(&desk_target(), &lease));
        let mut history = status(now);
        history["history"] = Json::Array(vec![
            json!({"lease_id": RID, "state": "released", "expires_at": null, "scope": desk_target().scope, "reason": "released"});
            101
        ]);
        assert!(!valid_status(&desk_target(), &history));
    }

    #[test]
    fn plan_validation() {
        let now = 1000.0;
        let plan = json!({"plan_id": RID, "digest": "b".repeat(64), "target_id": desk_target().target_id, "seconds": 120,
                          "valid_until": now + 90.0, "scope": desk_target().scope, "target_digest": "c".repeat(64)});
        let response = json!({"state": "awaiting_confirmation", "plan": plan});
        assert!(valid_plan(&desk_target(), &response, now).is_some());
        assert!(valid_plan(&desk_target(), &response, now + 90.0).is_none());
        let mut wrong = response.clone();
        wrong["plan"]["target_id"] = json!("prod");
        assert!(valid_plan(&desk_target(), &wrong, now).is_none());
    }
}
