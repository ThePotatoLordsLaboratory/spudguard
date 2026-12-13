use spud_proto::{Map, Value, types::Timestamp};
pub fn dir() -> tempfile::TempDir {
    use std::os::unix::fs::PermissionsExt;
    tempfile::Builder::new().permissions(std::fs::Permissions::from_mode(0o700)).tempdir().unwrap()
}
pub fn now(t: f64) -> Timestamp {
    Timestamp::from_secs_f64(t).unwrap()
}
pub fn event(n: u32, severity: &str) -> Map {
    let mut e = spud_proto::map_of([
        ("observed_at", Value::from(1000)),
        ("detector_severity", severity.into()),
        ("transport", "unknown".into()),
        ("signature_id", n.to_string().into()),
        ("source_format", "wazuh-alert".into()),
        ("provenance", "operator_import_unverified".into()),
    ]);
    e.insert("event_id".into(), format!("evt-{}", spud_proto::digest::digest_map(&e)).into());
    e
}
