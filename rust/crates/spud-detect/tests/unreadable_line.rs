//! The finding for a log line that could not be read, and its once-a-minute limit.
use spud_detect::*;

fn value(v: serde_json::Value) -> spud_proto::Value {
    spud_proto::Value::try_from(v).unwrap()
}
fn omitted(program: &str) -> spud_proto::Value {
    value(serde_json::json!({"message_text_omitted": true, "claimed_fields": {"SYSLOG_IDENTIFIER": program}}))
}
fn rec<'a>(data: &'a spud_proto::Value, asset: &'a str, now: u64) -> UnreadableLineRecord<'a> {
    UnreadableLineRecord { source: "journal", data, asset, now_seconds: now, origin_verified: true, record_truncated: false }
}

#[test]
fn an_omitted_line_gives_one_finding_with_the_program_named() {
    let mut limiter = UnreadableLineLimiter::new();
    let data = omitted("sshd");
    let f = unreadable_line_finding(&rec(&data, "host.example.test", 1000), &mut limiter).unwrap().unwrap();
    assert_eq!(f.code, "sg-unreadable-line-v1");
    assert_eq!(f.level, Level::Medium);
    assert_eq!(f.description, "A log line from sshd was too long to read.");
    assert_eq!(f.program, "sshd");
}

#[test]
fn a_cut_text_or_a_cut_record_counts_too() {
    let mut limiter = UnreadableLineLimiter::new();
    let cut = value(serde_json::json!({"claimed_fields": {"SYSLOG_IDENTIFIER": "sudo", "MESSAGE": {"truncated": true}}}));
    assert!(unreadable_line_finding(&rec(&cut, "a", 0), &mut limiter).unwrap().is_some());
    let whole = value(serde_json::json!({"claimed_fields": {"SYSLOG_IDENTIFIER": "su"}}));
    let mut r = rec(&whole, "a", 0);
    assert!(unreadable_line_finding(&r, &mut limiter).unwrap().is_none());
    r.record_truncated = true;
    assert!(unreadable_line_finding(&r, &mut limiter).unwrap().is_some());
}

#[test]
fn nothing_for_whole_lines_unverified_origins_or_other_sources() {
    let mut limiter = UnreadableLineLimiter::new();
    let whole = value(serde_json::json!({"claimed_fields": {"SYSLOG_IDENTIFIER": "sshd", "MESSAGE": {"truncated": false}}}));
    assert!(unreadable_line_finding(&rec(&whole, "a", 0), &mut limiter).unwrap().is_none());
    let data = omitted("sshd");
    let mut r = rec(&data, "a", 0);
    r.origin_verified = false;
    assert!(unreadable_line_finding(&r, &mut limiter).unwrap().is_none());
    r.origin_verified = true;
    r.source = "tail";
    assert!(unreadable_line_finding(&r, &mut limiter).unwrap().is_none());
    // None of those used up the allowance.
    assert!(unreadable_line_finding(&rec(&data, "a", 0), &mut limiter).unwrap().is_some());
}

#[test]
fn at_most_one_a_minute_per_machine_and_program() {
    let mut limiter = UnreadableLineLimiter::new();
    let (ssh, sudo) = (omitted("sshd"), omitted("sudo"));
    let mut seen = |data, asset, now| unreadable_line_finding(&rec(data, asset, now), &mut limiter).unwrap().is_some();
    assert!(seen(&ssh, "a", 1000));
    assert!(!seen(&ssh, "a", 1000));
    assert!(!seen(&ssh, "a", 1059));
    assert!(seen(&sudo, "a", 1001), "another program");
    assert!(seen(&ssh, "b", 1001), "another machine");
    assert!(seen(&ssh, "a", 1060), "a minute later");
    assert!(!seen(&ssh, "a", 1061));
    // A clock that went back starts the window again.
    assert!(seen(&ssh, "a", 10));
    assert!(!seen(&ssh, "a", 11));
}

#[test]
fn the_limiter_state_can_be_saved_and_restored_and_stays_bounded() {
    let mut limiter = UnreadableLineLimiter::new();
    let data = omitted("sshd");
    assert!(unreadable_line_finding(&rec(&data, "a", 500), &mut limiter).unwrap().is_some());
    let mut restored = UnreadableLineLimiter::from_entries(limiter.entries());
    assert!(unreadable_line_finding(&rec(&data, "a", 510), &mut restored).unwrap().is_none());
    for n in 0..(UNREADABLE_LINE_TRACKED as u64 + 50) {
        let asset = format!("host{n}.example.test");
        assert!(unreadable_line_finding(&rec(&data, &asset, 2000 + n), &mut restored).unwrap().is_some());
    }
    assert_eq!(restored.entries().len(), UNREADABLE_LINE_TRACKED);
}

#[test]
fn a_missing_or_odd_program_name_is_still_reported_without_the_odd_text() {
    for program in [None, Some("a b\nc"), Some("")] {
        let data = match program {
            Some(p) => omitted(p),
            None => value(serde_json::json!({"message_text_omitted": true})),
        };
        let f = unreadable_line_finding(&rec(&data, "a", 0), &mut UnreadableLineLimiter::new()).unwrap().unwrap();
        assert_eq!(f.description, "A log line from a program was too long to read.");
        assert_eq!(f.program, "");
    }
}

#[test]
fn bounds_are_refused_and_native_finding_is_unchanged() {
    let data = omitted("sshd");
    let mut r = rec(&data, "", 0);
    assert_eq!(unreadable_line_finding(&r, &mut UnreadableLineLimiter::new()), Err(Error::Boundary));
    let long = "x".repeat(129);
    r.asset = &long;
    assert_eq!(unreadable_line_finding(&r, &mut UnreadableLineLimiter::new()), Err(Error::Boundary));
    // The existing function gives nothing for such a record.
    let n = NativeRecord { source: "journal", data: &data, asset: "a", event_seconds: 0, origin_verified: true };
    assert_eq!(native_finding(&n), Ok(None));
}
