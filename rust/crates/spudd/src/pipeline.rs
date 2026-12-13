//! One alert through classification and detection, shared by finite replay and live follow.
//!
//! Both callers must reach the same decision for the same record, so the steps and their
//! order live here only: strict parse, normalisation, routine classification, then rule
//! evaluation. Admission as a case is separate ([`admit`]) and is for records that were not
//! classified as routine.
use crate::{Error, Result, detect_state::DetectState, fixture::PinnedFixture, runtime::Manager};
use spud_ingest::{
    binding_id::BindingMatch,
    routine::{self, RoutineSite, Sessions},
};
use spud_proto::{Map, Value, strict::Limits, types::Timestamp};
use std::collections::BTreeMap;

/// Rule engine plus the routine-session state that classification carries between records.
pub(crate) struct Classifier<'a> {
    pub rules: spud_detect::RuleEngine,
    site: &'a RoutineSite,
    collector: &'a str,
    sessions: Sessions,
    admin: Sessions,
}

/// A record that was classified and evaluated.
pub(crate) struct Decided {
    pub record: Value,
    pub event: Map,
    pub digest: String,
    pub routine: bool,
    pub matched: Option<spud_detect::RuleMatch>,
    pub rule_error: Option<&'static str>,
}

pub(crate) enum Step {
    /// Not a record this pipeline accepts. Nothing was classified or evaluated.
    Rejected { code: &'static str },
    /// Routine classification failed. Rules were not evaluated.
    Unclassified { record: Value, event: Map, code: &'static str },
    Decided(Box<Decided>),
}

impl<'a> Classifier<'a> {
    pub fn new(rules: spud_detect::RuleEngine, site: &'a RoutineSite, collector: &'a str) -> Self {
        Self { rules, site, collector, sessions: Default::default(), admin: Default::default() }
    }

    /// The routine-session state carried between records. A close is routine only while its
    /// open is remembered, so a process that restarts must get this back.
    pub fn session_state(&self) -> Value {
        Value::Object(crate::object([
            ("sessions", Value::Object(self.sessions.clone())),
            ("admin", Value::Object(self.admin.clone())),
        ]))
    }

    /// Take back what [`Classifier::session_state`] returned. Anything that is not exactly that
    /// shape and within the classifier's own bounds is refused and nothing changes.
    pub fn restore_session_state(&mut self, state: &Value) -> bool {
        let part = |name: &str| -> Option<Sessions> {
            let map = state.as_object()?.get(name)?.as_object()?;
            let fits = map.len() <= spud_ingest::routine::MAX_SESSIONS
                && map.iter().all(|(key, at)| key.len() <= 256 && matches!(at, Value::Number(_)));
            fits.then(|| map.clone())
        };
        if state.as_object().is_none_or(|map| map.len() != 2) {
            return false;
        }
        let (Some(sessions), Some(admin)) = (part("sessions"), part("admin")) else { return false };
        self.sessions = sessions;
        self.admin = admin;
        true
    }

    /// `processing` must not go backwards between calls. `durable`, when given, is told
    /// about every evaluated record so it can save detection state in batches.
    pub fn step(&mut self, bytes: &[u8], processing: Timestamp, durable: Option<&mut DetectState>) -> Result<Step> {
        let record = match spud_proto::strict::parse(bytes, &Limits::EVENT) {
            Ok(record) => record,
            Err(error) => return Ok(Step::Rejected { code: error.code() }),
        };
        let (record, event, digest, routine) = match self.classify(record, true)? {
            Classified::Rejected { code } => return Ok(Step::Rejected { code }),
            Classified::Unclassified { record, event, code } => return Ok(Step::Unclassified { record, event, code }),
            Classified::Done { record, event, digest, routine, .. } => (record, event, digest, routine),
        };
        let (matched, rule_error) = self.evaluate(&record, processing.as_f64() as u64, durable);
        Ok(Step::Decided(Box::new(Decided { record, event, digest, routine, matched, rule_error })))
    }

    /// Normalisation and routine classification of one record that already has its `rule`.
    /// Every input that makes cases goes through this one function, so the site's routine
    /// bindings apply the same way to all of them. With `routine_allowed` false nothing is
    /// classified as routine and no session state changes (a device the site does not name).
    pub fn classify(&mut self, record: Value, routine_allowed: bool) -> Result<Classified> {
        let event = match spud_ingest::intake::normalize(&record, "wazuh-alert", self.collector) {
            Ok(event) => event,
            Err(error) => return Ok(Classified::Rejected { code: error.code() }),
        };
        let binding = {
            let raw = record.as_object().ok_or(Error::new("invalid_record"))?;
            let at = event.get("observed_at").ok_or(Error::new("invalid_timestamp"))?;
            let (site, collector) = (self.site, self.collector);
            // Tried in this order, the first that matches decides; the binding says which site
            // binding matched (for counts only, never for the decision).
            (|| -> Result<Option<BindingMatch>> {
                if !routine_allowed {
                    return Ok(None);
                }
                let code = |e: spud_proto::Rejected| Error::new(e.code());
                if let Some(found) = routine::routine_integration_session_binding(site, raw, collector).map_err(code)? {
                    return Ok(Some(found));
                }
                if let Some(found) =
                    routine::classify_sessions_binding(site, raw, collector, at, &mut self.sessions).map_err(code)?
                {
                    return Ok(Some(found));
                }
                if let Some(found) =
                    routine::classify_admin_binding(site, raw, collector, at, Some(&mut self.admin)).map_err(code)?
                {
                    return Ok(Some(found));
                }
                if let Some(found) = routine::classify_package_binding(site, raw, collector) {
                    return Ok(Some(found));
                }
                Ok(routine::classify_audit_binding(site, &record, collector).map(|(_, found)| found))
            })()
        };
        let (routine, binding) = match binding {
            Ok(binding) => (binding.is_some(), binding),
            Err(error) => return Ok(Classified::Unclassified { record, event, code: error.code() }),
        };
        let digest = event.get("source_digest").and_then(Value::as_str).ok_or(Error::new("missing_digest"))?.to_owned();
        Ok(Classified::Done { record, event, digest, routine, binding })
    }

    /// Rule evaluation of one record at `seconds`, which must not go backwards between calls.
    /// Returns the match, if any, and the code of an evaluation error (counted as a coverage gap).
    pub fn evaluate(
        &mut self,
        record: &Value,
        seconds: u64,
        durable: Option<&mut DetectState>,
    ) -> (Option<spud_detect::RuleMatch>, Option<&'static str>) {
        let matched = self.rules.evaluate(
            &spud_detect::RuleEvent {
                asset: record.get("agent").and_then(|v| v.get("id")).and_then(Value::as_str).unwrap_or("unresolved"),
                fields: rule_fields(record),
            },
            seconds,
        );
        if let Some(state) = durable {
            state.note_event(&self.rules, seconds);
        }
        let rule_error = matched.as_ref().err().map(|e| e.code());
        let matched = matched.unwrap_or_else(|_| {
            self.rules.coverage_gaps = self.rules.coverage_gaps.saturating_add(1);
            None
        });
        (matched, rule_error)
    }
}

/// What [`Classifier::classify`] made of a record.
pub(crate) enum Classified {
    /// Normalisation refused it.
    Rejected { code: &'static str },
    /// Routine classification failed.
    Unclassified { record: Value, event: Map, code: &'static str },
    /// `binding` names the site binding that made it routine (its kind and identifier), if one did.
    Done { record: Value, event: Map, digest: String, routine: bool, binding: Option<BindingMatch> },
}

/// Admit one decided, non-routine record as a shadow case. Its receipt is the record's digest,
/// so the same record admitted again, in any batch, is a duplicate and not a second case.
pub(crate) fn admit(
    manager: &mut Manager,
    collector: &str,
    record: Value,
    processing: Timestamp,
) -> Result<crate::runtime::ReplayAck> {
    admit_from(manager, collector, None, record, processing)
}

/// [`admit`] for a case of a named extra input: the case carries `input` as its source name.
pub(crate) fn admit_from(
    manager: &mut Manager,
    collector: &str,
    input: Option<&'static str>,
    record: Value,
    processing: Timestamp,
) -> Result<crate::runtime::ReplayAck> {
    let fixture = PinnedFixture {
        collector: collector.into(),
        sha256: spud_proto::digest::digest_value(&record).as_str().into(),
        records: vec![record],
        shadow: true,
        input,
    };
    manager.replay(&fixture, processing)
}

/// Project recorded Wazuh evidence into the compatibility IR. These fields are
/// claims for offline detection, never authenticated identity or rule results.
pub(crate) fn rule_fields(record: &Value) -> BTreeMap<&str, &str> {
    let mut fields = BTreeMap::new();
    if let Some(data) = record.get("data").and_then(Value::as_object) {
        for (key, value) in data {
            if let Some(text) = value.as_str() {
                fields.insert(key.as_str(), text);
            }
        }
        // Only dynamic audit fields consumed by the typed corpus. execve/file
        // objects remain in original evidence; they cannot exhaust the IR map.
        if let Some(audit) = data.get("audit") {
            for (key, name) in [
                ("auid", "audit.auid"),
                ("euid", "audit.euid"),
                ("exe", "audit.exe"),
                ("key", "audit.key"),
                ("res", "audit.res"),
                ("success", "audit.success"),
                ("tty", "audit.tty"),
                ("type", "audit.type"),
            ] {
                if let Some(text) = audit.get(key).and_then(Value::as_str) {
                    fields.insert(name, text);
                }
            }
            for (object, name) in [("file", "audit.file.name"), ("directory", "audit.directory.name")] {
                if let Some(text) = audit.get(object).and_then(|v| v.get("name")).and_then(Value::as_str) {
                    fields.insert(name, text);
                }
            }
        }
    }
    if let Some(text) = record.get("location").and_then(Value::as_str) {
        fields.insert("location", text);
    }
    if let Some(decoder) = record.get("decoder").and_then(|v| v.get("name")).and_then(Value::as_str) {
        // Wazuh names FIM decoders by operation; the IR uses one family.
        let family = match decoder {
            "syscheck_new_entry" | "syscheck_integrity_changed" | "syscheck_deleted" => "fim",
            "web-accesslog" => "web-log",
            "kernel" if fields.get("action").is_some_and(|a| matches!(*a, "UFW BLOCK" | "UFW LIMIT BLOCK")) => "firewall",
            other => other,
        };
        fields.insert("decoder", family);
    }
    // The program that wrote the line, for the rules that tell a scheduled task's session
    // from a person's. It comes from the line's own header, like `message`.
    if let Some(program) = record.get("predecoder").and_then(|v| v.get("program_name")).and_then(Value::as_str) {
        fields.insert("program_name", program);
    }
    // A decoder family's category, for the rules that test it as a field. The same mapping
    // the category predicate uses when the record names none.
    if !fields.contains_key("category") {
        let category = match fields.get("decoder").copied() {
            Some("firewall") => Some("firewall"),
            Some("web-log") => Some("web-log"),
            Some("ossec") => Some("ossec"),
            Some("su" | "sudo" | "pam" | "sshd" | "auditd" | "unix_chkpwd") => Some("syslog"),
            _ => None,
        };
        if let Some(category) = category {
            fields.insert("category", category);
        }
    }
    // FTS eligibility belongs to decoder extraction, never the recorded rule ID.
    if matches!(fields.get("decoder").copied(), Some("sudo" | "su" | "ossec")) {
        fields.insert("fts.eligible", "true");
    }
    // Common access decoders name their decimal HTTP status `id`.
    if fields.get("decoder") == Some(&"web-log")
        && let Some(status) = fields.get("id").copied()
    {
        fields.insert("status", status);
    }
    for (key, name) in [("event", "fim.kind"), ("path", "file")] {
        if let Some(text) = record.get("syscheck").and_then(|v| v.get(key)).and_then(Value::as_str) {
            fields.insert(name, text);
        }
    }
    if let Some(raw) = record.get("full_log").and_then(Value::as_str) {
        fields.insert("message", predecoded_body(record, raw).unwrap_or(raw));
    }
    fields
}

/// Strip only a header consistent with all supplied predecoder components.
/// Bare bodies and unrecognized prefixes are preserved, as required by REA.
pub(crate) fn predecoded_body<'a>(record: &Value, raw: &'a str) -> Option<&'a str> {
    let pre = record.get("predecoder")?;
    let stamp = pre.get("timestamp")?.as_str()?;
    let host = pre.get("hostname")?.as_str()?;
    let program = pre.get("program_name")?.as_str()?;
    if stamp.is_empty() || host.is_empty() || program.is_empty() {
        return None;
    }
    let rest = raw.strip_prefix(stamp)?.strip_prefix(' ')?.strip_prefix(host)?.strip_prefix(' ')?;
    let rest = rest.strip_prefix(program)?;
    if let Some(rest) = rest.strip_prefix('[') {
        let n = rest.bytes().take_while(u8::is_ascii_digit).count();
        if n == 0 {
            return None;
        }
        rest.get(n..)?.strip_prefix("]: ")
    } else {
        rest.strip_prefix(": ")
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    fn classifier(site: &crate::site::SiteConfig) -> Classifier<'_> {
        let rules = spud_detect::RuleEngine::new(spud_detect::baseline_rules().unwrap()).unwrap();
        Classifier::new(rules, site.routine(), "collector-a")
    }

    fn parsed(text: &str) -> Value {
        spud_proto::strict::parse(text.as_bytes(), &Limits::EVENT).unwrap()
    }

    #[test]
    fn the_rules_get_the_program_the_category_and_the_audit_names() {
        let line = parsed(
            r#"{"decoder":{"name":"pam"},"full_log":"Jan 02 03:04:05 host1 CRON[77]: pam_unix(cron:session): session opened for user user1(uid=0) by (uid=0)","location":"journald","predecoder":{"hostname":"host1","program_name":"CRON","timestamp":"Jan 02 03:04:05"}}"#,
        );
        let fields = rule_fields(&line);
        assert_eq!(fields.get("program_name"), Some(&"CRON"));
        assert_eq!(fields.get("category"), Some(&"syslog"));
        assert_eq!(fields.get("message"), Some(&"pam_unix(cron:session): session opened for user user1(uid=0) by (uid=0)"));

        let audit = parsed(
            r#"{"data":{"audit":{"directory":{"name":"/srv/work"},"file":{"name":"/srv/work/a"},"res":"failed","type":"SYSCALL"}},"decoder":{"name":"auditd"}}"#,
        );
        let fields = rule_fields(&audit);
        assert_eq!(fields.get("audit.file.name"), Some(&"/srv/work/a"));
        assert_eq!(fields.get("audit.directory.name"), Some(&"/srv/work"));
        assert_eq!(fields.get("audit.res"), Some(&"failed"));

        // A category the record names itself is kept, and an unknown family gets none.
        let named = parsed(r#"{"data":{"category":"own"},"decoder":{"name":"sshd"}}"#);
        assert_eq!(rule_fields(&named).get("category"), Some(&"own"));
        assert_eq!(rule_fields(&parsed(r#"{"decoder":{"name":"json"}}"#)).get("category"), None);
    }

    /// A scheduled task's session must not be taken for a person's: with the program name the
    /// rules name it as the scheduled-task rule, which does not alert.
    #[test]
    fn a_scheduled_task_session_is_not_an_ordinary_session() {
        let mut rules = spud_detect::RuleEngine::new(spud_detect::baseline_rules().unwrap()).unwrap();
        let mut decide = |program: &str, unit: &str| {
            let record = parsed(&format!(
                r#"{{"decoder":{{"name":"pam"}},"full_log":"Jan 02 03:04:05 host1 {program}[77]: pam_unix({unit}:session): session opened for user user1(uid=0) by (uid=0)","location":"journald","predecoder":{{"hostname":"host1","program_name":"{program}","timestamp":"Jan 02 03:04:05"}}}}"#
            ));
            rules.evaluate(&spud_detect::RuleEvent { asset: "001", fields: rule_fields(&record) }, 1_800_000_000).unwrap()
        };
        let cron = decide("CRON", "cron").unwrap();
        assert_eq!((cron.id, cron.level), (5521, 0));
        let person = decide("sshd", "sshd").unwrap();
        assert_eq!((person.id, person.level), (5501, 3));
    }

    #[test]
    fn session_state_round_trips_and_refuses_anything_else() {
        let site = crate::site::testing::site();
        let mut c = classifier(&site);
        let state = spud_proto::strict::parse(
            br#"{"admin":{"k2":1800000001.5},"sessions":{"k1":1800000000}}"#,
            &Limits::EVENT,
        )
        .unwrap();
        assert!(c.restore_session_state(&state));
        assert_eq!(c.session_state(), state);
        // A second classifier fed the saved state remembers the same opens.
        let mut again = classifier(&site);
        assert!(again.restore_session_state(&c.session_state()));
        assert_eq!(again.session_state(), state);

        for bad in [
            &br#"[]"#[..],
            br#"{"sessions":{}}"#,
            br#"{"admin":{},"sessions":{},"extra":{}}"#,
            br#"{"admin":[],"sessions":{}}"#,
            br#"{"admin":{},"sessions":{"k":"text"}}"#,
        ] {
            let value = spud_proto::strict::parse(bad, &Limits::EVENT).unwrap();
            assert!(!c.restore_session_state(&value));
            assert_eq!(c.session_state(), state, "a refused state changes nothing");
        }
        let many: Map = (0..=spud_ingest::routine::MAX_SESSIONS).map(|n| (format!("k{n}"), Value::from(1))).collect();
        let too_many = Value::Object(crate::object([("admin", Value::Object(Map::new())), ("sessions", Value::Object(many))]));
        assert!(!c.restore_session_state(&too_many));
    }
}
