//! Protected seed projection from the custom Python pipeline. Source IP/name
//! claims never create authenticated identity or containment eligibility.
use crate::{
    error::{AiError, AiResult, ensure},
    evidence::CaseEvidence,
    registry::AssetNames,
    util::{canonical, digest, get_str, obj},
};
use spud_proto::{Map, Value};

pub fn evidence_for(event: &Map, names: &dyn AssetNames) -> AiResult<CaseEvidence> {
    ensure(canonical(&Value::Object(event.clone())).len() <= 65536, "event_size_limit")?;
    let required = |key: &str| event.get(key).cloned().ok_or(AiError::rejected("invalid_event"));
    let identity = digest(&obj([("collector", required("collector_id")?), ("event", required("event_id")?)]));
    let device = format!("unresolved-{}", identity.get(..24).ok_or(AiError::rejected("invalid_event"))?);
    let mut summary = Map::new();
    for key in [
        "source_format",
        "provenance",
        "identity_assurance",
        "src_ip",
        "src_port",
        "dst_ip",
        "dst_port",
        "transport",
        "signature_id",
        "signature_revision",
        "signature",
        "category",
        "detector_severity_raw",
        "action",
        "limitations",
    ] {
        summary.insert(key.into(), required(key)?);
    }
    let format = get_str(event, "source_format").unwrap_or_default();
    // Appliance-audit provenance validation lives in its owning ingest adapter.
    ensure(format != "truenas-audit-v1", "appliance_projector_not_qualified")?;
    let mut name = "Unverified imported source".to_owned();
    if format == "wazuh-alert" {
        summary.insert(
            "source_metadata".into(),
            event.get("source_metadata").cloned().unwrap_or_else(|| Value::Object(Map::new())),
        );
    }
    if names.is_flow_observation(event) {
        summary.insert("observation_basis".into(),Value::from("Gateway NetFlow record summarized by the defense flow detector; the device of interest is src_ip, not the sensor host."));
        name = "Gateway flow observation (device of interest: src_ip)".into();
    }
    if let Some(enrolled) = names.enrolled_name(event) {
        let agent = event
            .get("source_metadata")
            .and_then(|v| v.get("agent_id_claim"))
            .and_then(Value::as_str)
            .ok_or(AiError::rejected("invalid_event"))?;
        name = format!("{enrolled} (Wazuh agent {agent}, operator-qualified enrollment)");
        summary.insert("enrolled_host".into(), Value::from(enrolled));
        summary.insert("enrolled_host_basis".into(),Value::from("Operator-qualified Wazuh enrollment for this agent ID; event-time identity is not independently authenticated."));
    }
    if event.get("test_event") == Some(&Value::Bool(true)) {
        summary
            .insert("controlled_test".into(), Value::from("Operator-generated local pipeline canary; not an attack."));
    }
    let at = required("observed_at")?
        .as_number()
        .and_then(|n| n.to_f64_lossy())
        .filter(|n| n.is_finite() && *n >= 0.0 && *n <= 4_102_444_800.0)
        .ok_or(AiError::rejected("invalid_timestamp"))? as i64;
    CaseEvidence::new(&obj([
        (
            "assets",
            Value::Array(vec![obj([
                ("device_id", Value::from(device.as_str())),
                ("name", Value::from(name)),
                ("protected", Value::Bool(true)),
                ("containment_eligible", Value::Bool(false)),
                ("allowed_ports", Value::Array(vec![])),
            ])]),
        ),
        (
            "events",
            Value::Array(vec![obj([
                ("event_id", required("event_id")?),
                ("device_id", Value::from(device)),
                ("time", Value::from(at)),
                ("severity", required("detector_severity")?),
                (
                    "kind",
                    Value::from(if format == "wazuh-alert" { "endpoint_alert" } else { "imported_network_alert" }),
                ),
                ("message", Value::from(canonical(&Value::Object(summary)))),
            ])]),
        ),
    ]))
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn protected_projection_matches_retained_python_vectors() {
        for case in crate::testkit::vectors().get("evidence_for").unwrap().as_array().unwrap() {
            let projected = evidence_for(case.get("event").unwrap().as_object().unwrap(), &crate::registry::testing::enrollment()).unwrap();
            assert_eq!(projected.data(), case.get("data").unwrap());
            assert_eq!(projected.fingerprint(), case.get("fingerprint").unwrap().as_str().unwrap());
        }
    }
}
