//! Python `intake.priority(event, now)`: rule severity stays intact; context is
//! evidence, never an automatic verdict.

use crate::error::{CoreResult, reject};
use spud_proto::types::Timestamp;
use spud_proto::{Map, Value};

/// The priority record (Python dict keys and order of lists preserved).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Priority {
    /// Score (25/50/75/95).
    pub score: u8,
    /// Floor (equal to the score: context never lowers severity).
    pub floor: u8,
    /// Critical alerts bypass the small model.
    pub critical_bypass: bool,
    /// Factors.
    pub factors: Vec<String>,
    /// Uncertainties.
    pub uncertainties: Vec<String>,
    /// Always true.
    pub source_severity_preserved: bool,
}

impl Priority {
    /// As the Python dict (for canonical comparison).
    pub fn to_value(&self) -> Value {
        let strings = |v: &[String]| Value::Array(v.iter().map(|s| Value::from(s.as_str())).collect());
        Value::Object(spud_proto::map_of([
            ("score", Value::from(i64::from(self.score))),
            ("floor", Value::from(i64::from(self.floor))),
            ("critical_bypass", Value::Bool(self.critical_bypass)),
            ("factors", strings(&self.factors)),
            ("uncertainties", strings(&self.uncertainties)),
            ("source_severity_preserved", Value::Bool(self.source_severity_preserved)),
        ]))
    }
}

/// Python `==` between a JSON value and an integer (int or float equal).
fn eq_int(v: Option<&Value>, n: i64) -> bool {
    match v.and_then(Value::as_number) {
        Some(num) => num.as_i64() == Some(n) || num.as_f64() == Some(n as f64),
        None => false,
    }
}

/// The score for a severity label (`KeyError` in Python for anything else).
pub fn base_score(severity: &str) -> Option<u8> {
    spud_proto::types::Severity::parse(severity).map(spud_proto::types::Severity::priority_base)
}

/// Python `intake.priority`. Missing or mistyped required fields are
/// `invalid_queue_event` (Python raised `KeyError`/`TypeError`).
pub fn priority(event: &Map, now: Timestamp) -> CoreResult<Priority> {
    let Some(severity) = event.get("detector_severity").and_then(Value::as_str) else {
        return reject("invalid_queue_event");
    };
    let Some(base) = base_score(severity) else { return reject("invalid_queue_event") };
    let mut factors = vec![format!("detector_severity:{severity}")];
    let mut uncertainties: Vec<String> = Vec::new();
    let Some(transport) = event.get("transport") else { return reject("invalid_queue_event") };
    if transport.as_str() == Some("udp") {
        let Some(dst_ip) = event.get("dst_ip") else { return reject("invalid_queue_event") };
        if matches!(dst_ip.as_str(), Some("224.0.0.251" | "ff02::fb")) {
            let Some(dst_port) = event.get("dst_port") else { return reject("invalid_queue_event") };
            if eq_int(Some(dst_port), 5353) {
                factors.push("mdns_destination_context".into());
                uncertainties
                    .push("mDNS destination is consistent with discovery; payload is required to confirm.".into());
            }
        }
    }
    let Some(signature_id) = event.get("signature_id") else { return reject("invalid_queue_event") };
    if signature_id.as_str() == Some("2009967") {
        factors.push("p2p_policy_signature_2009967".into());
        uncertainties.push("A P2P signature match alone does not establish compromise or benign intent.".into());
    }
    let Some(observed) = event.get("observed_at").and_then(Value::as_number).and_then(spud_proto::Number::to_f64_lossy)
    else {
        return reject("invalid_queue_event");
    };
    let age = now.as_f64() - observed;
    if age < -300.0 {
        uncertainties.push("Event timestamp is over five minutes in the future; check collector clock.".into());
    }
    if age > 86400.0 {
        uncertainties.push("Historical event; freshness must be verified before any response.".into());
    }
    uncertainties.push("No authenticated event-time asset mapping; containment is ineligible.".into());
    Ok(Priority {
        score: base,
        floor: base,
        critical_bypass: severity == "critical",
        factors,
        uncertainties,
        source_severity_preserved: true,
    })
}
