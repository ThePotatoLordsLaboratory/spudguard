#![forbid(unsafe_code)]
#[test]
fn actual_r2_python_classifier_parity_including_malformed_shapes() {
    use spud_ingest::routine::{Sessions, classify_admin, stopgap_counter};
    let site = spud_ingest::site::testing::site();
    use spud_proto::Value;
    let vectors =
        spud_proto::strict::parse(include_bytes!("r2_vectors.json"), &spud_proto::strict::Limits::FIXTURE).unwrap();
    for (i, case) in vectors.get("cases").unwrap().as_array().unwrap().iter().enumerate() {
        let record = case.get("record").unwrap().as_object().unwrap();
        let expected = case.get("result").unwrap();
        let mut state = Sessions::new();
        let outcome = classify_admin(
            &site,
            record,
            case.get("collector").unwrap().as_str().unwrap(),
            &Value::from(1000),
            Some(&mut state),
        );
        let counter = stopgap_counter(&site, record);
        if expected.get("error") == Some(&Value::Bool(true)) {
            assert!(outcome.is_err() || counter.is_err(), "vector {i}");
            continue;
        }
        assert_eq!(outcome.unwrap(), expected.get("routine").unwrap().as_bool().unwrap(), "vector {i}");
        assert_eq!(
            counter.unwrap().map(Value::from).unwrap_or(Value::Null),
            *expected.get("counter").unwrap(),
            "vector {i}"
        );
        assert_eq!(Value::Object(state), *expected.get("state").unwrap(), "vector {i}");
    }
}
