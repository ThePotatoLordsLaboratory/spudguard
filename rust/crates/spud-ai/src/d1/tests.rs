use super::*;
#[test]
fn high_and_unverified_events_cannot_enter_auto_clear_lane() {
    let mut event = Map::new();
    event.insert("detector_severity".into(), Value::from("high"));
    event.insert("provenance".into(), Value::from("verified_local_manager_file"));
    assert!(!eligible(&event));
    event.insert("detector_severity".into(), Value::from("low"));
    assert!(eligible(&event));
    event.insert("provenance".into(), Value::from("operator_import"));
    assert!(!eligible(&event));
}

#[test]
fn screening_patterns_and_privacy_projection_match_python_vectors() {
    for case in crate::testkit::vectors().get("d1").unwrap().as_array().unwrap() {
        let event = case.get("event").unwrap().as_object().unwrap();
        assert_eq!(eligible(event), case.get("eligible").unwrap().as_bool().unwrap());
        assert_eq!(pattern(event).unwrap(), case.get("pattern").unwrap().as_str().unwrap());
        assert_eq!(
            state_text(event, &crate::registry::testing::enrollment()),
            case.get("state_text").unwrap().as_str().unwrap()
        );
        assert_eq!(
            canonical(&decision_request(event, &crate::registry::testing::enrollment())),
            case.get("payload").unwrap().as_str().unwrap()
        );
    }
}
#[test]
fn auto_clear_requires_valid_probability_shapes_and_every_threshold() {
    let good=spud_proto::strict::parse(br#"{"status":"ok","model":"defense-d1","decision":{"disposition":"routine","probabilities":{"routine":0.9,"needs_review":0.05,"suspicious":0.05},"confidence":0.9}}"#,&Limits::EVENT).unwrap();
    let parsed = validate_decision(&good).unwrap();
    assert!(clears(&parsed));
    for replacement in [Value::Bool(true), Value::from(2), Value::Null] {
        let mut candidate = good.clone();
        candidate
            .as_object_mut()
            .unwrap()
            .get_mut("decision")
            .unwrap()
            .as_object_mut()
            .unwrap()
            .insert("confidence".into(), replacement);
        assert!(validate_decision(&candidate).is_err());
    }
    let mut d = parsed.clone();
    d.confidence = 0.84;
    assert!(!clears(&d));
    let mut d = parsed.clone();
    d.probabilities = [0.84, 0.11, 0.05];
    assert!(!clears(&d));
    let mut d = parsed.clone();
    d.probabilities = [0.9, 0.0, 0.1];
    assert!(!clears(&d));
    let mut d = parsed;
    d.disposition = "suspicious".into();
    assert!(!clears(&d));
}
