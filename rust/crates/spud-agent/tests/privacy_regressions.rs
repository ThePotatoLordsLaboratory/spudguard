//! These regressions use APIs present before endpoint-runtime. Their original
//! behavior failures are retained in the private endpoint-runtime receipts.
#![forbid(unsafe_code)]
use spud_agent::tail::LineConsumer;
use std::os::unix::fs::PermissionsExt;
#[test]
fn imported_root_uid_and_identifier_never_authenticate_native_credentials() {
    let ctx = spud_agent::tail::LineContext {
        collector_id: "fixture",
        device: 1,
        inode: 1,
        epoch: 1,
        start_offset: 0,
        line_sha256: "digest",
        now_ms: 0,
        path: std::path::Path::new("/var/log/fixture.log"),
        origin_verified: false,
    };
    let raw=br#"{"__CURSOR":"c","_BOOT_ID":"b","__REALTIME_TIMESTAMP":"1","_UID":"0","SYSLOG_IDENTIFIER":"sudo","MESSAGE":"TEST_SECRET"}"#;
    let event = spud_agent::journal::JournalConsumer.consume(&ctx, raw).unwrap().remove(0);
    let v = event.to_value().unwrap();
    assert!(v.get("data").unwrap().get("trusted_journal_fields").unwrap().as_object().unwrap().is_empty());
    assert!(!String::from_utf8_lossy(event.encoded()).contains("TEST_SECRET"));
}
#[test]
fn saturated_counter_remains_integer_and_cannot_disappear_from_health() {
    let dir = tempfile::Builder::new().permissions(std::fs::Permissions::from_mode(0o700)).tempdir().unwrap();
    let db = spud_agent::state::open_state(dir.path(), 0).unwrap();
    spud_agent::state::bump(&db, "saturate", u64::MAX).unwrap();
    spud_agent::state::bump(&db, "saturate", 1).unwrap();
    assert_eq!(spud_agent::state::counter(&db, "saturate").unwrap(), i64::MAX as u64);
}
