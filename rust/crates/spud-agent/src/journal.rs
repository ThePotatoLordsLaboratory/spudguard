//! Privacy-minimal journal projection. Imported JSON never authenticates native
//! credentials. A native reader is a trusted integration boundary, not a JSON flag.
use crate::{
    event::{AgentEvent, Route, Source},
    tail::{LineConsumer, LineContext},
};
use spud_proto::{Map, Rejected, Value};

#[derive(Debug, Default)]
pub struct JournalConsumer;
impl LineConsumer for JournalConsumer {
    fn consume(&mut self, ctx: &LineContext<'_>, line: &[u8]) -> Result<Vec<AgentEvent>, Rejected> {
        Ok(vec![project(line, ctx.collector_id, ctx.now_ms, false)?])
    }
}

pub(crate) fn project(line: &[u8], stream: &str, now: i64, native: bool) -> Result<AgentEvent, Rejected> {
    project_routed(line, stream, now, native, false)
}

/// The record of a native journal reader, as the supervisor builds it. With
/// `detect` a verified record that carries its message text, or says the text
/// was omitted, is alert-eligible; every other record stays retain-only. The
/// route is not part of the event id.
pub fn project_native(line: &[u8], stream: &str, now: i64, detect: bool) -> Result<AgentEvent, Rejected> {
    project_routed(line, stream, now, true, detect)
}

fn project_routed(line: &[u8], stream: &str, now: i64, native: bool, detect: bool) -> Result<AgentEvent, Rejected> {
    let value =
        spud_proto::strict::parse(line, &spud_proto::strict::Limits::EVENT).map_err(|e| Rejected::new(e.code()))?;
    let doc = value.as_object().ok_or(Rejected::new("journal_shape"))?;
    let field = |key: &str, max: usize| {
        doc.get(key)
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty() && s.len() <= max && s.is_ascii() && !s.bytes().any(|b| b.is_ascii_control()))
    };
    let cursor = field("__CURSOR", 512).ok_or(Rejected::new("journal_cursor"))?;
    let boot = field("_BOOT_ID", 64).ok_or(Rejected::new("journal_boot"))?;
    let realtime = field("__REALTIME_TIMESTAMP", 20)
        .and_then(|s| s.parse::<i64>().ok())
        .filter(|n| *n >= 0)
        .ok_or(Rejected::new("journal_timestamp"))?;
    let mut credentials = Map::new();
    // Only numeric fields are retained. Process names, paths and MESSAGE can
    // carry arbitrary secret-bearing content and are excluded from this profile.
    for key in ["_UID", "_GID", "_PID"] {
        if let Some(s) = field(key, 20).filter(|s| s.parse::<u32>().is_ok()) {
            credentials.insert(key.into(), Value::from(s));
        }
    }
    let mut claims = Map::new();
    let mut selector = Map::new();
    if native {
        // Trusted-by-journald metadata (underscore fields cannot be set by the
        // logging process). Each is charset-bounded; none is free text.
        for (key, max, charset) in [
            ("_COMM", 15, Charset::Name),
            ("_EXE", 256, Charset::Path),
            ("_SYSTEMD_UNIT", 128, Charset::Unit),
            ("_TRANSPORT", 32, Charset::Name),
        ] {
            if let Some(s) = field(key, max).filter(|s| charset_ok(s, charset)) {
                credentials.insert(key.into(), Value::from(s));
            }
        }
        for key in ["_AUDIT_LOGINUID", "_AUDIT_SESSION"] {
            if let Some(s) = field(key, 20).filter(|s| s.parse::<u32>().is_ok()) {
                credentials.insert(key.into(), Value::from(s));
            }
        }
        // The identifier is the sender's *claim*; it never selects identity.
        if let Some(s) = field("SYSLOG_IDENTIFIER", 32).filter(|s| charset_ok(s, Charset::Name)) {
            claims.insert("SYSLOG_IDENTIFIER".into(), Value::from(s));
        }
        for (key, allowed) in [
            ("SPUD_IDENTITY", &["verified", "unverified_claim"][..]),
            (
                "SPUD_REASON",
                &[
                    "profile_match",
                    "comm",
                    "exe",
                    "uid",
                    "unit",
                    "missing_trusted",
                    "identifier_mismatch",
                    "unit_match",
                    "container_match",
                    "identifier_claim",
                ][..],
            ),
            ("SPUD_PROFILE", &PROFILES[..]),
            ("SPUD_MESSAGE_CLASS", &crate::journal_helper::MESSAGE_CLASSES[..]),
        ] {
            if let Some(s) = field(key, 32).filter(|s| allowed.contains(s)) {
                selector.insert(key.trim_start_matches("SPUD_").to_ascii_lowercase(), Value::from(s));
            }
        }
    }
    // Message text and host name exist only in a record the helper verified
    // for a profile the host's configuration named; anything else is dropped
    // here too, so an imported or unverified record can never carry them.
    let mut text_carried = false;
    let mut data_masked = None;
    if native
        && selector.get("identity").and_then(Value::as_str) == Some("verified")
        && let Some(text) = doc.get("MESSAGE").and_then(message_field)
    {
        claims.insert("MESSAGE".into(), text);
        text_carried = true;
        // How many spans of the text the sensor masked; absent when none.
        if let Some(n) = field("SPUD_TEXT_MASKED", 10).and_then(|s| s.parse::<u32>().ok()).filter(|n| *n > 0) {
            data_masked = Some(n);
        }
        if let Some(host) =
            field("_HOSTNAME", crate::journal_helper::HOSTNAME_MAX).filter(|s| charset_ok(s, Charset::Name))
        {
            credentials.insert("_HOSTNAME".into(), Value::from(host));
        }
    }
    let mut data = Map::from([
        ("stream".into(), Value::from(stream)),
        ("cursor".into(), Value::from(cursor)),
        ("boot_id".into(), Value::from(boot)),
        ("realtime_us".into(), Value::from(realtime)),
        ("native_reader_origin".into(), Value::Bool(native)),
        ("trusted_journal_fields".into(), Value::Object(if native { credentials.clone() } else { Map::new() })),
        ("imported_claims".into(), Value::Object(if native { Map::new() } else { credentials })),
        ("endpoint_authenticated".into(), Value::Bool(false)),
        ("content_collected".into(), Value::Bool(text_carried)),
    ]);
    if let Some(n) = data_masked {
        data.insert("text_masked".into(), Value::from(n));
    }
    // The helper verified the record and its profile was named in the host's
    // `message_text`, but the text itself could not be carried. Only a native,
    // verified record says so; the member is absent whenever text is carried.
    let mut omitted = false;
    if native
        && !text_carried
        && selector.get("identity").and_then(Value::as_str) == Some("verified")
        && field("SPUD_MESSAGE_OMITTED", 32) == Some(crate::journal_helper::MESSAGE_OMITTED)
    {
        data.insert("message_text_omitted".into(), Value::Bool(true));
        omitted = true;
    }
    // A product sign-in record ([`crate::product_login`]): its typed fact, re-validated.
    // Only a native record with the product profile carries one; the message never does.
    let mut login_verified = false;
    if native
        && selector.get("profile").and_then(Value::as_str) == Some(crate::product_login::PROFILE)
        && let Some(fact) = doc.get("SPUD_LOGIN").and_then(crate::product_login::revalidate)
    {
        data.insert("kind".into(), Value::from("product_login"));
        data.insert("product_login".into(), fact);
        login_verified = selector.get("identity").and_then(Value::as_str) == Some("verified");
    }
    if native {
        data.insert("claimed_fields".into(), Value::Object(claims));
        data.insert("selector".into(), Value::Object(selector));
    }
    // Only a native, verified record that carries its text (or says it could
    // not) is meant for the rules; text and the omitted marker exist only then.
    let route = if detect && native && (text_carried || omitted || login_verified) { Route::Alert } else { Route::RetainOnly };
    // The envelope time is the journal's own realtime of the entry (`__REALTIME_TIMESTAMP`,
    // set by journald, carried as `realtime_us`), never later than its collection. For an
    // imported record it is as trustworthy as the import file, which only its expected owner
    // may write; the same time already ordered a turn's records before it was the envelope's.
    AgentEvent::build_at(Source::Journal, route, Some(realtime.div_euclid(1000)), now, data).map_err(|_| Rejected::new("event_encoding"))
}

/// Re-validate the helper's `MESSAGE` object (a [`crate::event::BytesField`])
/// and rebuild it, so only a well-formed, in-budget value is ever carried.
fn message_field(v: &Value) -> Option<Value> {
    let m = v.as_object()?;
    if m.len() != 5 {
        return None;
    }
    let bytes = m.get("bytes")?.as_u64()?;
    let encoding = m.get("encoding")?.as_str()?;
    let sha = m.get("sha256")?.as_str()?;
    let truncated = m.get("truncated")?.as_bool()?;
    let value = m.get("value")?.as_str()?;
    let budget = crate::journal_helper::MESSAGE_TEXT_BUDGET;
    let fits = match encoding {
        "utf8" => !crate::event::bounded_text(value, budget).1,
        "base64" => {
            value.len() <= budget && value.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'='))
        }
        _ => false,
    };
    if !fits || sha.len() != 64 || !sha.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)) {
        return None;
    }
    Some(Value::Object(Map::from([
        ("bytes".into(), Value::from(bytes)),
        ("encoding".into(), Value::from(encoding)),
        ("sha256".into(), Value::from(sha)),
        ("truncated".into(), Value::Bool(truncated)),
        ("value".into(), Value::from(value)),
    ])))
}

/// The profile labels a native record may carry: the journal profiles and the product
/// sign-in profile. (Indexing here is checked when the constant is evaluated.)
#[allow(clippy::indexing_slicing)]
const PROFILES: [&str; crate::journal_helper::PROFILE_NAMES.len() + 1] = {
    let mut out = [crate::product_login::PROFILE; crate::journal_helper::PROFILE_NAMES.len() + 1];
    let mut i = 0;
    while i < crate::journal_helper::PROFILE_NAMES.len() {
        out[i] = crate::journal_helper::PROFILE_NAMES[i];
        i += 1;
    }
    out
};

#[derive(Clone, Copy)]
enum Charset {
    Name,
    Path,
    Unit,
}
fn charset_ok(s: &str, set: Charset) -> bool {
    s.bytes().all(|b| match set {
        Charset::Name => b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.' | b'(' | b')'),
        Charset::Path => b.is_ascii_alphanumeric() || matches!(b, b'/' | b'_' | b'-' | b'.' | b'+'),
        Charset::Unit => b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.' | b'@' | b':' | b'\\'),
    })
}

/// Validated `(cursor, boot_id, realtime_us)` of a normalized or raw record.
pub fn header(line: &[u8]) -> Result<(String, String, i64), Rejected> {
    let value =
        spud_proto::strict::parse(line, &spud_proto::strict::Limits::EVENT).map_err(|e| Rejected::new(e.code()))?;
    let doc = value.as_object().ok_or(Rejected::new("journal_shape"))?;
    let text = |key: &str, max: usize| {
        doc.get(key)
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty() && s.len() <= max && s.is_ascii() && !s.bytes().any(|b| b.is_ascii_control()))
    };
    let cursor = text("__CURSOR", 512).ok_or(Rejected::new("journal_cursor"))?;
    let boot = text("_BOOT_ID", 64).ok_or(Rejected::new("journal_boot"))?;
    let realtime = text("__REALTIME_TIMESTAMP", 20)
        .and_then(|s| s.parse::<i64>().ok())
        .filter(|n| *n >= 0)
        .ok_or(Rejected::new("journal_timestamp"))?;
    Ok((cursor.to_owned(), boot.to_owned(), realtime))
}

/// A bounded single-record native read. Only an integration-owned reader may
/// assert native provenance; never implement this by wrapping imported JSON.
/// Implementations must use fixed selectors/argv/env, bounded nonblocking I/O,
/// preserve the supplied cursor until accepted, and honor cancellation externally.
/// No production native adapter is installed by this crate.
pub trait NativeJournalReader: Send {
    /// Scrubbed, bounded tail of what the reader's helper program last wrote to
    /// its standard error, once, after a read that failed because the helper
    /// exited. Untrusted text for an operator to read; never interpreted. The
    /// default (and a reader with nothing to say) is `None`.
    fn last_words(&mut self) -> Option<String> {
        None
    }
    /// The id of the helper process this reader started and runs now, if any, so the
    /// sensor's own load can include it ([`crate::self_load`]). The default is `None`.
    fn helper_pid(&self) -> Option<u32> {
        None
    }
    fn read(&mut self, after: Option<&str>, max_bytes: usize) -> Result<NativeRead, crate::AgentError>;
    /// Bounded multi-record read. `after` is the durably committed cursor: a
    /// reader whose previous batch was not committed must re-deliver it.
    /// The default delegates to [`Self::read`] (one record per call).
    fn read_batch(
        &mut self,
        after: Option<&str>,
        max_bytes: usize,
        _max_records: usize,
    ) -> Result<NativeBatch, crate::AgentError> {
        Ok(match self.read(after, max_bytes)? {
            NativeRead::Idle => NativeBatch::default(),
            NativeRead::Record(b) => NativeBatch { items: vec![NativeItem::Event(b)], ..Default::default() },
            NativeRead::Discontinuity(g) => NativeBatch { gap: Some(g), ..Default::default() },
        })
    }
}
pub enum NativeRead {
    Idle,
    /// Fields obtained from a real trusted native reader, bounded by max_bytes.
    Record(Vec<u8>),
    /// Reader cannot resume; boundary is explicit, never an implicit seek to now.
    Discontinuity(JournalGap),
}
/// One normalized record of a batch. `Skip` advances the durable cursor over a
/// record that was filtered out without producing evidence.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum NativeItem {
    Event(Vec<u8>),
    Skip(Vec<u8>),
}
/// A bounded batch. Items are in journal order; the durable cursor moves to
/// the last item only after the events are admitted. `gap` is reported after
/// the items. `counters` are cumulative-loss/accounting increments by name.
#[derive(Debug, Default)]
pub struct NativeBatch {
    pub items: Vec<NativeItem>,
    pub gap: Option<JournalGap>,
    pub counters: Vec<(&'static str, u64)>,
    /// With `gap`: where the reader resumes after that gap. Without: how the
    /// reader's stream (re)started during this call. `None`: no start.
    pub resume: Option<Resume>,
    /// The reader delivers, but part of its input is lost to it (for the native reader,
    /// `journal_native_live_set_aside`: a live journal file set aside as damaged). The
    /// supervisor admits the items, then reports the source failing with this code.
    pub fault: Option<&'static str>,
}
/// How a journal reader's stream starts ([`Resume`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ResumeMode {
    /// Strictly after the durable cursor, which the continuity probe confirmed.
    Cursor,
    /// The cursor was lost: from the time of the last delivered record, less a
    /// short overlap (records inside the overlap can arrive a second time).
    SinceLastDelivered,
    /// The cursor was lost and the last delivered record is older than the
    /// maximum look-back: from that look-back before now. Records between the
    /// last delivered one and this point are not read.
    MaxLookback,
    /// From now (no earlier time known, or a first start configured so).
    Now,
    /// Everything the journal retains (a first start configured so; not production).
    Retained,
    /// A journalctl helper replaced at the end of its lifetime before any cursor was saved:
    /// from the time the replaced helper started, less the overlap (bounded by the maximum
    /// look-back), so a record written while one helper stops and the next starts is read.
    /// An older reader of `journal_resume` sees an unknown mode.
    SinceRecycle,
}
impl ResumeMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Cursor => "cursor",
            Self::SinceLastDelivered => "since_last_delivered",
            Self::MaxLookback => "max_lookback",
            Self::Now => "now",
            Self::Retained => "retained",
            Self::SinceRecycle => "since_recycle",
        }
    }
    pub fn parse(s: &str) -> Option<Self> {
        [Self::Cursor, Self::SinceLastDelivered, Self::MaxLookback, Self::Now, Self::Retained, Self::SinceRecycle]
            .into_iter()
            .find(|m| m.as_str() == s)
    }
}
/// Where a journal reader's stream starts: the mode and, for the two
/// time-bounded modes, the first second (Unix time) read again.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Resume {
    pub mode: ResumeMode,
    pub since_s: Option<i64>,
}
impl Resume {
    /// Compact text form kept with a gap row: `mode` or `mode@seconds`.
    pub fn to_ref(self) -> String {
        match self.since_s {
            Some(s) => format!("{}@{s}", self.mode.as_str()),
            None => self.mode.as_str().to_owned(),
        }
    }
    /// Inverse of [`Self::to_ref`]; `None` for anything else.
    pub fn from_ref(r: &str) -> Option<Self> {
        let (mode, since) = match r.split_once('@') {
            Some((m, s)) => (m, Some(s.parse::<i64>().ok().filter(|n| *n >= 0)?)),
            None => (r, None),
        };
        Some(Self { mode: ResumeMode::parse(mode)?, since_s: since })
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum JournalGap {
    Vacuum,
    MissingCursor,
    Truncated,
    Restarted,
}
impl JournalGap {
    pub fn code(self) -> &'static str {
        match self {
            Self::Vacuum => "journal_vacuum",
            Self::MissingCursor => "journal_cursor_missing",
            Self::Truncated => "journal_truncated",
            Self::Restarted => "journal_reader_restarted",
        }
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn resume_ref_round_trips_and_refuses_anything_else() {
        for r in [
            Resume { mode: ResumeMode::SinceLastDelivered, since_s: Some(1_800_000_000) },
            Resume { mode: ResumeMode::MaxLookback, since_s: Some(0) },
            Resume { mode: ResumeMode::Cursor, since_s: None },
            Resume { mode: ResumeMode::Now, since_s: None },
            Resume { mode: ResumeMode::Retained, since_s: None },
        ] {
            assert_eq!(Resume::from_ref(&r.to_ref()), Some(r));
        }
        assert_eq!(Resume::from_ref("since_last_delivered@1800000000").unwrap().since_s, Some(1_800_000_000));
        for bad in ["", "later", "now@", "now@-1", "cursor@x", "@5"] {
            assert_eq!(Resume::from_ref(bad), None, "{bad}");
        }
    }
    #[test]
    fn detect_makes_only_a_verified_record_with_its_text_or_its_omission_alert_eligible() {
        let route = |raw: &[u8], native: bool, detect: bool| project_routed(raw, "j", 1, native, detect).unwrap().route();
        let msg = br#"{"__CURSOR":"c","_BOOT_ID":"b","__REALTIME_TIMESTAMP":"1","SPUD_IDENTITY":"verified","SPUD_REASON":"profile_match","SPUD_PROFILE":"sudo","MESSAGE":{"encoding":"utf8","value":"x","bytes":1,"truncated":false,"sha256":"2d711642b726b04401627ca9fbac32f5c8530fb1903cc4db02258717921a4881"}}"#;
        let omitted = br#"{"__CURSOR":"c","_BOOT_ID":"b","__REALTIME_TIMESTAMP":"1","SPUD_IDENTITY":"verified","SPUD_REASON":"profile_match","SPUD_PROFILE":"sudo","SPUD_MESSAGE_OMITTED":"unavailable"}"#;
        let bare = br#"{"__CURSOR":"c","_BOOT_ID":"b","__REALTIME_TIMESTAMP":"1","SPUD_IDENTITY":"verified","SPUD_REASON":"profile_match","SPUD_PROFILE":"sudo"}"#;
        let claim = br#"{"__CURSOR":"c","_BOOT_ID":"b","__REALTIME_TIMESTAMP":"1","SPUD_IDENTITY":"unverified_claim","SPUD_REASON":"comm","SPUD_PROFILE":"sudo","SPUD_MESSAGE_OMITTED":"unavailable","MESSAGE":{"encoding":"utf8","value":"x","bytes":1,"truncated":false,"sha256":"2d711642b726b04401627ca9fbac32f5c8530fb1903cc4db02258717921a4881"}}"#;
        assert_eq!(route(msg, true, true), Route::Alert);
        assert_eq!(route(omitted, true, true), Route::Alert);
        // Metadata only, a claim, imported JSON and "detect off" all stay retain-only.
        assert_eq!(route(bare, true, true), Route::RetainOnly);
        assert_eq!(route(claim, true, true), Route::RetainOnly);
        assert_eq!(route(msg, false, true), Route::RetainOnly);
        assert_eq!(route(msg, true, false), Route::RetainOnly);
        assert_eq!(route(omitted, true, false), Route::RetainOnly);
        // The route is not part of the id.
        assert_eq!(
            project_routed(msg, "j", 1, true, true).unwrap().id(),
            project_routed(msg, "j", 1, true, false).unwrap().id()
        );
    }

    #[test]
    fn omitted_message_is_reported_only_for_a_native_verified_record() {
        let verified = br#"{"__CURSOR":"c","_BOOT_ID":"b","__REALTIME_TIMESTAMP":"1","SPUD_IDENTITY":"verified","SPUD_REASON":"profile_match","SPUD_PROFILE":"sudo","SPUD_MESSAGE_OMITTED":"unavailable"}"#;
        let event = project(verified, "j", 1, true).unwrap();
        let data = event.to_value().unwrap().get("data").and_then(Value::as_object).cloned().unwrap();
        assert_eq!(data.get("message_text_omitted"), Some(&Value::Bool(true)));
        assert_eq!(data.get("content_collected"), Some(&Value::Bool(false)));
        // A record that only claims the verified identity gets nothing, and an
        // imported (non-native) record never gets it either.
        let smuggled = br#"{"__CURSOR":"c","_BOOT_ID":"b","__REALTIME_TIMESTAMP":"1","SPUD_IDENTITY":"unverified_claim","SPUD_REASON":"comm","SPUD_PROFILE":"sudo","SPUD_MESSAGE_OMITTED":"unavailable"}"#;
        let event = project(smuggled, "j", 1, true).unwrap();
        let data = event.to_value().unwrap().get("data").and_then(Value::as_object).cloned().unwrap();
        assert!(!data.contains_key("message_text_omitted"));
        let event = project(verified, "j", 1, false).unwrap();
        let data = event.to_value().unwrap().get("data").and_then(Value::as_object).cloned().unwrap();
        assert!(!data.contains_key("message_text_omitted"));
        // Any other value is not the marker.
        let other = br#"{"__CURSOR":"c","_BOOT_ID":"b","__REALTIME_TIMESTAMP":"1","SPUD_IDENTITY":"verified","SPUD_REASON":"profile_match","SPUD_PROFILE":"sudo","SPUD_MESSAGE_OMITTED":"empty"}"#;
        let event = project(other, "j", 1, true).unwrap();
        let data = event.to_value().unwrap().get("data").and_then(Value::as_object).cloned().unwrap();
        assert!(!data.contains_key("message_text_omitted"));
    }

    #[test]
    fn claims_cannot_replace_journald_credentials_and_duplicates_fail() {
        let raw = br#"{"__CURSOR":"c1","_BOOT_ID":"boot","__REALTIME_TIMESTAMP":"1000","_UID":"0","SYSLOG_IDENTIFIER":"sudo","MESSAGE":"TEST_SECRET"}"#;
        let event = project(raw, "fixture", 1, false).unwrap();
        let value = event.to_value().unwrap();
        let data = value.get("data").unwrap();
        assert!(data.get("trusted_journal_fields").unwrap().as_object().unwrap().is_empty());
        assert_eq!(data.get("imported_claims").unwrap().get("_UID").unwrap().as_str(), Some("0"));
        assert!(!String::from_utf8_lossy(event.encoded()).contains("TEST_SECRET"));
        assert!(project(br#"{"__CURSOR":"a","__CURSOR":"b"}"#, "fixture", 1, false).is_err());
    }
}

#[cfg(test)]
mod arbitrary_tests {
    proptest::proptest! {
        #![proptest_config(proptest::prelude::ProptestConfig::with_cases(48))]
        #[test]
        fn journal_arbitrary_json_never_panics_or_promotes_imported_origin(bytes in proptest::collection::vec(proptest::prelude::any::<u8>(),0..70000)) {
            if let Ok(e)=super::project(&bytes,"fixture",0,false) {
                let v=e.to_value().unwrap();let d=v.get("data").unwrap();
                proptest::prop_assert_eq!(d.get("native_reader_origin"),Some(&spud_proto::Value::Bool(false)));
                proptest::prop_assert!(e.encoded().len()<=16*1024);
            }
        }
    }
}
