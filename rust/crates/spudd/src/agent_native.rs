//! The native rule pack's second opinion on one agent record (`spud_detect::native_finding`).
//!
//! **Trust.** `origin_verified` is never read from a free field. It is true only when the
//! transport and the decoder vouch for the record: the device is enrolled and named by the site
//! (the store's `device` column, resolved by the deciding step), the stored record passed the
//! strict decoder, and the record's own origin flags, which the agent sets from its native
//! readers, say verified:
//! - `journal`: `data.native_reader_origin` is true and `data.selector.identity` is
//!   `verified` (the journal helper checked the writer);
//! - `audit`: `data.native_origin_verified` is true (today's agent always writes false);
//! - `fim`: the record is a file-watch record (`data.kind` is `fim_extended`). Such a record is
//!   the sensor's own observation of a place in its fixed root table, or, with
//!   `observed_by: "root_reader"`, the root reader's root-owned state file read by the sensor. No
//!   local user writes it the way anyone can write a journal line: what it says is what the
//!   sensor saw on disk. A change to a user's own key file is still a real change of that file.
//!   Its `group` comes from the sensor's fixed table; an extra root the operator configured
//!   carries a group the operator chose from the sensor's fixed list in the sensor's own
//!   root-owned settings, which is a declaration that the place is that kind of file, so it is
//!   trusted the same way and needs no narrower rule (`custom` maps to no finding at all). The
//!   first read of a place (`initial_baseline` true, with or without the root reader) is never a
//!   change: the native pack and the projector both refuse it.
//! - any other source (`tail`, ...) carries no origin flag and is never verified.
//!
//! **Beside the typed rules.** Neither suppresses the other. A typed alert names the case and
//! the finding is recorded beside the decision; with no typed alert the finding names the case,
//! with its plain-words label, its categories from `spud_detect::native_label` and a level
//! mapped from its own scale ([`level`]).
//!
//! **The case's level is the higher of the two** (review of 2026-11-27). When the second opinion
//! beside a typed alert rates the record higher than the typed rule, the case keeps the typed
//! rule's id and categories, its level is the second opinion's, and its plain words start with
//! why ([`raise`], [`raised_why`]): "Trust file changed: root's SSH keys." The decision row keeps
//! both levels as before (`rule_level`, `native_level`); everything that reads a case's level from
//! the row uses [`level_sql`] or [`case_level`], so the brief, the reserved lane's ranking, the
//! day counts and the case itself agree. The folding step already used the higher of the two.
//!
//! **A line that could not be read** (`spud_detect::unreadable_line_finding`) is asked beside
//! the native finding for every record, with one limiter for the life of the process (at most
//! one finding a minute per machine and program). Its finding is written exactly as a native
//! finding is ([`write_rule`]), with its own plain words, which name the program. A record
//! that projects to evidence only because its text was left out has no record shape of its
//! own, so the finding gets the smallest one the case path reads ([`unreadable_record`]); the
//! record becomes a would-be case or a case at level 5. When a record has both a native finding
//! and this one, a record with a shape keeps the native finding as its second opinion (its facts
//! still say the line could not be read), and a record without a shape takes this one, since
//! only it makes a case.
use crate::{Error, Result};
use spud_detect::{
    Level, NativeFinding, NativeRecord, UnreadableLineFinding, UnreadableLineLimiter, UnreadableLineRecord,
};
use spud_proto::{Map, Value};

/// The second opinion beside the typed rules: a finding of the native pack, or a line that
/// could not be read.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Opinion {
    Native(NativeFinding),
    Unreadable(UnreadableLineFinding),
    /// The manager's own finding for a typed fact the sensor built ([`sensor_finding`]).
    Sensor(SensorFinding),
    /// A finding of the detection the owner turned on ([`crate::opt_in`]).
    OptIn(SensorFinding),
}

/// The manager's own finding for a typed fact the sensor built itself (2026-11-21): a
/// secret-path read and a product sign-in (`spud_ingest::agent_alert::typed`). Asked only when
/// neither the typed rules nor the native pack named the record, from the projected record
/// alone, so the same record always gets the same finding.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct SensorFinding {
    pub code: &'static str,
    /// On the typed rules' 0 to 15 scale.
    pub level: u8,
    pub description: &'static str,
    pub groups: &'static [&'static str],
}

/// Every sensor finding, by code.
pub(crate) const SENSOR_FINDINGS: [SensorFinding; 20] = [
    SensorFinding {
        code: crate::playbook::SECRET_DECOY_RULE,
        level: 13,
        description: "A decoy secret was read.",
        groups: &["secret_watch", "decoy"],
    },
    SensorFinding {
        code: crate::playbook::SECRET_TOUCH_RULE,
        level: 10,
        description: "A watched secret was read by a program not declared for it.",
        groups: &["secret_watch"],
    },
    SensorFinding {
        code: crate::playbook::SECRET_UNRESOLVED_RULE,
        level: 5,
        description: "A read under the secret watch could not be placed among the watched paths.",
        groups: &["secret_watch"],
    },
    SensorFinding {
        code: crate::playbook::UID_CHANGE_RULE,
        level: 10,
        description: "A declared reader of a watched secret switched identity while reading it.",
        groups: &["secret_watch", "privilege_change"],
    },
    SensorFinding {
        code: crate::playbook::PRODUCT_LOGIN_FAILURE_RULE,
        level: 5,
        description: "A sign-in to an admin product failed.",
        groups: &["authentication_failed", "product_login"],
    },
    SensorFinding {
        code: crate::playbook::PRODUCT_LOGIN_SUCCESS_RULE,
        level: 3,
        description: "A sign-in to an admin product succeeded.",
        groups: &["authentication_success", "product_login"],
    },
    SensorFinding {
        code: crate::playbook::NET_LISTENER_NEW_RULE,
        level: 5,
        description: "A new listening socket appeared on the machine.",
        groups: &["network", "listener"],
    },
    SensorFinding {
        code: crate::playbook::NET_WATCH_PORT_RULE,
        level: 10,
        description: "A connection used a watched port.",
        groups: &["network", "watched_port"],
    },
    SensorFinding {
        code: crate::playbook::NET_SCAN_BURST_RULE,
        level: 10,
        description: "One host reached many ports or hosts within a minute.",
        groups: &["network", "scan"],
    },
    SensorFinding {
        code: crate::playbook::NET_ARP_GATEWAY_FLIP_RULE,
        level: 10,
        description: "A gateway neighbor changed MAC address in the host ARP cache.",
        groups: &["network", "arp_spoof", "gateway"],
    },
    SensorFinding {
        code: crate::playbook::NET_ARP_FLIP_RULE,
        level: 7,
        description: "A neighbor changed MAC address in the host ARP cache.",
        groups: &["network", "arp_spoof"],
    },
    SensorFinding {
        code: crate::playbook::BLACKBOX_LOCAL_CLEAR_RULE,
        level: 10,
        description: "The black box was cleared on the machine itself.",
        groups: &["blackbox", "evidence_removed"],
    },
    SensorFinding {
        code: crate::playbook::BLACKBOX_LOSS_RULE,
        level: 10,
        description: "Black-box data went missing with no clear to explain it.",
        groups: &["blackbox", "evidence_removed"],
    },
    SensorFinding {
        code: crate::playbook::PROC_MEMFD_EXEC_RULE,
        level: 13,
        description: "A process is executing directly from an in-memory memfd file.",
        groups: &["process", "fileless"],
    },
    SensorFinding {
        code: crate::playbook::PROC_DELETED_EXE_RULE,
        level: 10,
        description: "A running process is backed by a deleted executable.",
        groups: &["process", "fileless"],
    },
    SensorFinding {
        code: crate::playbook::PROC_TMP_EXEC_RULE,
        level: 8,
        description: "A process is executing from a world-writable temporary directory.",
        groups: &["process", "tmp_exec"],
    },
    SensorFinding {
        code: crate::playbook::PROC_LD_PRELOAD_RULE,
        level: 13,
        description: "The dynamic linker preload file (/etc/ld.so.preload) is present or changed.",
        groups: &["process", "persistence", "ld_preload"],
    },
    SensorFinding {
        code: crate::playbook::PROC_KERNEL_MODULE_NEW_RULE,
        level: 10,
        description: "A new kernel module was loaded after the host baseline.",
        groups: &["kernel", "module"],
    },
    SensorFinding {
        code: crate::playbook::PERSISTENCE_HIGH_RULE,
        level: 10,
        description: "A high-impact Linux persistence target was added, modified, or removed.",
        groups: &["persistence", "file_change"],
    },
    SensorFinding {
        code: crate::playbook::PERSISTENCE_MEDIUM_RULE,
        level: 8,
        description: "A Linux scheduled task or shell startup file was added, modified, or removed.",
        groups: &["persistence", "file_change"],
    },
];

/// The finding for a projected record of the sensor's typed facts, or `None` for any other.
pub(crate) fn sensor_finding(record: &Map) -> Option<SensorFinding> {
    use spud_ingest::agent_alert::typed;
    let decoder = record.get("decoder").and_then(|d| d.get("name")).and_then(Value::as_str)?;
    let data = record.get("data")?;
    let code = match decoder {
        typed::SECRET_WATCH_DECODER => {
            let watch = data.get("secret_watch")?;
            match (watch.get("kind")?.as_str()?, watch.get("reason")?.as_str()?) {
                ("secret_path_touch", "decoy") => crate::playbook::SECRET_DECOY_RULE,
                ("secret_path_touch", "undeclared_reader") => crate::playbook::SECRET_TOUCH_RULE,
                ("secret_path_touch", "unresolved_path") => crate::playbook::SECRET_UNRESOLVED_RULE,
                ("uid_change", "declared_reader") => crate::playbook::UID_CHANGE_RULE,
                _ => return None,
            }
        }
        typed::PRODUCT_LOGIN_DECODER => match data.get("outcome")?.as_str()? {
            "failure" => crate::playbook::PRODUCT_LOGIN_FAILURE_RULE,
            "success" => crate::playbook::PRODUCT_LOGIN_SUCCESS_RULE,
            _ => return None,
        },
        typed::NET_WATCH_DECODER => match data.get("net")?.get("kind")?.as_str()? {
            "net_listener_new" => crate::playbook::NET_LISTENER_NEW_RULE,
            "net_watch_port" => crate::playbook::NET_WATCH_PORT_RULE,
            "net_scan_burst" => crate::playbook::NET_SCAN_BURST_RULE,
            "arp_mac_flip" => {
                if data.get("net")?.get("is_gateway").and_then(Value::as_bool) == Some(true) {
                    crate::playbook::NET_ARP_GATEWAY_FLIP_RULE
                } else {
                    crate::playbook::NET_ARP_FLIP_RULE
                }
            }
            _ => return None,
        },
        typed::BLACKBOX_DECODER => match data.get("blackbox")?.get("alarm")?.as_str()? {
            "local_clear" => crate::playbook::BLACKBOX_LOCAL_CLEAR_RULE,
            "loss" => crate::playbook::BLACKBOX_LOSS_RULE,
            _ => return None,
        },
        typed::PROC_WATCH_DECODER => match data.get("proc_watch")?.get("kind")?.as_str()? {
            "proc_memfd_exec" => crate::playbook::PROC_MEMFD_EXEC_RULE,
            "proc_deleted_exe" => crate::playbook::PROC_DELETED_EXE_RULE,
            "proc_tmp_exec" => crate::playbook::PROC_TMP_EXEC_RULE,
            "proc_ld_preload" => crate::playbook::PROC_LD_PRELOAD_RULE,
            "proc_kernel_module_new" => crate::playbook::PROC_KERNEL_MODULE_NEW_RULE,
            _ => return None,
        },
        typed::PERSISTENCE_WATCH_DECODER => match data.get("persistence_watch")?.get("category")?.as_str()? {
            "systemd_generator" | "systemd_unit" | "sudoers" | "pam" | "ssh_config" | "authorized_keys" => {
                crate::playbook::PERSISTENCE_HIGH_RULE
            }
            "cron" | "shell_profile" => crate::playbook::PERSISTENCE_MEDIUM_RULE,
            _ => return None,
        },
        _ => return None,
    };
    SENSOR_FINDINGS.iter().find(|f| f.code == code).copied()
}

impl Opinion {
    pub(crate) fn code(&self) -> &'static str {
        match self {
            Opinion::Native(f) => f.code,
            Opinion::Unreadable(f) => f.code,
            Opinion::Sensor(f) | Opinion::OptIn(f) => f.code,
        }
    }
    /// On the typed rules' 0 to 15 scale.
    pub(crate) fn level(&self) -> u8 {
        match self {
            Opinion::Native(f) => level(f.level),
            Opinion::Unreadable(f) => level(f.level),
            Opinion::Sensor(f) | Opinion::OptIn(f) => f.level,
        }
    }
    pub(crate) fn description(&self) -> &str {
        match self {
            Opinion::Native(f) => f.description,
            Opinion::Unreadable(f) => &f.description,
            Opinion::Sensor(f) | Opinion::OptIn(f) => f.description,
        }
    }
    fn groups(&self) -> &'static [&'static str] {
        match self {
            Opinion::Native(f) => f.groups,
            Opinion::Unreadable(f) => f.groups,
            Opinion::Sensor(f) | Opinion::OptIn(f) => f.groups,
        }
    }
}

/// The native scale on the typed rules' 0 to 15 scale: low 3, medium 5, high 10, critical 13.
pub fn level(level: Level) -> u8 {
    match level {
        Level::Low => 3,
        Level::Medium => 5,
        Level::High => 10,
        Level::Critical => 13,
    }
}

/// The record's own origin flags say verified (see the module comment).
pub fn origin_flags_verified(source: &str, data: &Value) -> bool {
    let flag = |key: &str| data.get(key).and_then(Value::as_bool) == Some(true);
    match source {
        "journal" => {
            flag("native_reader_origin")
                && data.get("selector").and_then(|s| s.get("identity")).and_then(Value::as_str) == Some("verified")
        }
        "audit" => flag("native_origin_verified"),
        "fim" => data.get("kind").and_then(Value::as_str) == Some("fim_extended"),
        _ => false,
    }
}

/// The level of a decided record's case on the 0 to 15 scale, from its decision row: the second
/// opinion's when it named the case, otherwise the typed rule's, raised to the second opinion's
/// when that is higher (see the module comment).
pub(crate) fn case_level(named_by: Option<&str>, rule_level: Option<u8>, native_level: Option<u8>) -> Option<u8> {
    match named_by {
        Some("native") => native_level,
        Some("typed") => match (rule_level, native_level) {
            (Some(rule), Some(native)) => Some(rule.max(native)),
            (rule, _) => rule,
        },
        _ => rule_level,
    }
}

/// [`case_level`] as an SQL expression over `agent_decisions`, its columns prefixed by `p`
/// (`""` or `"d."`).
pub(crate) fn level_sql(p: &str) -> String {
    format!(
        "CASE WHEN {p}named_by='native' THEN {p}native_level \
         WHEN {p}named_by='typed' AND {p}native_level>{p}rule_level THEN {p}native_level ELSE {p}rule_level END"
    )
}

/// Why a second opinion rated a record higher than its typed rule, in plain words. For a file
/// change the record's `group` and `root_id` (the sensor's fixed table) choose among fixed
/// phrases; neither is ever shown itself. Otherwise the second opinion's own label
/// (`description` when the caller has it, else the label known for `code`).
pub(crate) fn raised_why(code: &str, description: Option<&str>, source: &str, data: Option<&Value>) -> String {
    let text = |key: &str| data.and_then(|d| d.get(key)).and_then(Value::as_str);
    let file = source == "fim" && matches!(code, "sg-trust-change-v1" | "sg-account-change-v1");
    let group = text("group");
    let thing = match (group, text("root_id")) {
        _ if !file => None,
        (Some("authorized_keys"), Some("root-ssh")) => Some("root's SSH keys"),
        (Some("authorized_keys"), Some(id)) if id.starts_with("user") && id.ends_with("-ssh") => {
            Some("an approved account's SSH keys")
        }
        (Some("authorized_keys"), _) => Some("SSH keys in a place the operator added"),
        (Some("ssh"), _) => Some("the SSH server settings"),
        (Some("sudoers"), _) => Some("the sudo rules"),
        (Some("pam"), _) => Some("the sign-in rules (PAM)"),
        (Some("loader"), Some("ld-preload")) => Some("the loader's preload file"),
        (Some("loader"), _) => Some("the program loader's settings"),
        (Some("defender"), _) => Some("SpudGuard's own settings"),
        (Some("cron"), _) => Some("scheduled tasks"),
        (Some("systemd"), _) => Some("services"),
        (Some("account"), _) => Some("the account and password files"),
        _ => None,
    };
    if let Some(thing) = thing {
        let kind = match group {
            Some("cron" | "systemd") => "Startup file changed",
            Some("account") => "Account file changed",
            _ => "Trust file changed",
        };
        return format!("{kind}: {thing}.");
    }
    description
        .or_else(|| crate::closing::coded_rule_description(code))
        .or_else(|| SENSOR_FINDINGS.iter().find(|f| f.code == code).map(|f| f.description))
        .unwrap_or("A second rule rated it higher.")
        .to_owned()
}

/// Longest plain-words description a case carries (the normaliser's limit).
const MAX_DESCRIPTION_CHARS: usize = 240;

/// Raise a typed case's `rule` member to the second opinion's level when that is higher: the
/// level becomes `opinion_level` and the description starts with `why`, followed by the typed
/// rule's own words. The rule id and categories stay. Returns whether it was raised.
pub(crate) fn raise(record: &mut Value, typed_level: u8, opinion_level: u8, why: &str) -> Result<bool> {
    if opinion_level <= typed_level {
        return Ok(false);
    }
    let Some(Value::Object(rule)) = record.as_object_mut().and_then(|m| m.get_mut("rule")) else {
        return Err(Error::new("invalid_record"));
    };
    let typed = rule.get("description").and_then(Value::as_str).unwrap_or_default();
    let words = if typed.is_empty() { why.to_owned() } else { format!("{why} {typed}") };
    let words: String = words.chars().take(MAX_DESCRIPTION_CHARS).collect();
    rule.insert("level".into(), Value::from(i64::from(opinion_level)));
    rule.insert("description".into(), Value::from(words));
    Ok(true)
}

/// The finding for one stored record, or the code of the reason it could not be judged.
pub(crate) fn finding(
    record: &spud_wire::msg::EventRecord,
    asset: &str,
    named: bool,
) -> (Option<NativeFinding>, Option<&'static str>) {
    let empty = Value::Object(spud_proto::Map::new());
    let data = record.body.get("data").unwrap_or(&empty);
    let observed = u64::try_from(record.observed_ms.div_euclid(1000)).unwrap_or(0);
    let input = NativeRecord {
        source: &record.source,
        data,
        asset,
        event_seconds: observed,
        origin_verified: named && origin_flags_verified(&record.source, data),
    };
    match spud_detect::native_finding(&input) {
        Ok(found) => (found, None),
        Err(error) => (None, Some(error.code())),
    }
}

/// The finding for a line that could not be read, for one stored record, or the code of the
/// reason it could not be judged. `now` is the manager's clock (the limiter's only input).
pub(crate) fn unreadable(
    record: &spud_wire::msg::EventRecord,
    asset: &str,
    named: bool,
    now: u64,
    limiter: &mut UnreadableLineLimiter,
) -> (Option<UnreadableLineFinding>, Option<&'static str>) {
    let empty = Value::Object(Map::new());
    let data = record.body.get("data").unwrap_or(&empty);
    let input = UnreadableLineRecord {
        source: &record.source,
        data,
        asset,
        now_seconds: now,
        origin_verified: named && origin_flags_verified(&record.source, data),
        record_truncated: record.truncated,
    };
    match spud_detect::unreadable_line_finding(&input, limiter) {
        Ok(found) => (found, None),
        Err(error) => (None, Some(error.code())),
    }
}

/// The smallest record the case path reads, for a line whose text was left out: the machine
/// (as the projector writes it), the manager, the observation time, the agent's event id and
/// the journal as its place. No message: there is none to show.
pub(crate) fn unreadable_record(agent: Map, manager: &str, observed_ms: i64, event_id: &str) -> Value {
    Value::Object(crate::object([
        ("agent", Value::Object(agent)),
        ("manager", Value::Object(crate::object([("name", Value::from(manager))]))),
        ("timestamp", Value::from(spud_ingest::agent_alert::alert_timestamp(observed_ms))),
        ("id", Value::from(event_id)),
        ("location", Value::from("journald")),
        ("decoder", Value::Object(crate::object([("name", Value::from("journald"))]))),
        ("data", Value::Object(Map::new())),
    ]))
}

/// Write the `rule` member for a case the second opinion names: its code as the id, the
/// mapped level, its plain-words label and categories.
pub(crate) fn write_rule(record: &mut Value, found: &Opinion) -> Result<()> {
    let Value::Object(map) = record else { return Err(Error::new("invalid_record")) };
    map.insert(
        "rule".into(),
        Value::Object(crate::object([
            ("id", Value::from(found.code())),
            ("level", Value::from(i64::from(found.level()))),
            ("description", Value::from(found.description())),
            ("groups", Value::Array(found.groups().iter().map(|g| Value::from(*g)).collect())),
        ])),
    );
    Ok(())
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::panic)]
mod tests {
    use super::*;

    fn value(text: &str) -> Value {
        spud_proto::strict::parse(text.as_bytes(), &spud_proto::strict::Limits::EVENT).unwrap()
    }

    #[test]
    fn levels_map_to_the_typed_scale() {
        assert_eq!([Level::Low, Level::Medium, Level::High, Level::Critical].map(level), [3, 5, 10, 13]);
    }

    #[test]
    fn only_the_records_own_origin_flags_verify_it() {
        let journal = value(r#"{"native_reader_origin":true,"selector":{"identity":"verified"}}"#);
        assert!(origin_flags_verified("journal", &journal));
        for bad in [
            r#"{"native_reader_origin":false,"selector":{"identity":"verified"}}"#,
            r#"{"native_reader_origin":true,"selector":{"identity":"unverified_claim"}}"#,
            r#"{"native_reader_origin":"true","selector":{"identity":"verified"}}"#,
            r#"{"selector":{"identity":"verified"}}"#,
        ] {
            assert!(!origin_flags_verified("journal", &value(bad)), "{bad}");
        }
        assert!(origin_flags_verified("audit", &value(r#"{"native_origin_verified":true}"#)));
        assert!(!origin_flags_verified("audit", &value(r#"{"native_origin_verified":false}"#)));
        // A free field that says "verified" in a source without origin flags verifies nothing.
        assert!(!origin_flags_verified(
            "fim",
            &value(r#"{"native_reader_origin":true,"native_origin_verified":true}"#)
        ));
        assert!(!origin_flags_verified("tail", &value(r#"{"kind":"fim_extended","native_origin_verified":true}"#)));
    }

    /// Review of 2026-11-27: a file-watch record is the sensor's own observation (or the root
    /// reader's), so the native pack judges it; a change of root's keys is high, the first read
    /// of a place is not a change.
    #[test]
    fn a_file_watch_record_is_verified_and_a_trust_file_change_is_high() {
        let fim = |group: &str, root: &str, baseline: bool, reader: bool| {
            value(&format!(
                r#"{{"kind":"fim_extended","group":"{group}","root_id":"{root}","change":"modified","initial_baseline":{baseline}{}}}"#,
                if reader { r#","observed_by":"root_reader""# } else { "" }
            ))
        };
        let judge = |data: &Value| {
            spud_detect::native_finding(&spud_detect::NativeRecord {
                source: "fim",
                data,
                asset: "002",
                event_seconds: 1_800_000_000,
                origin_verified: origin_flags_verified("fim", data),
            })
            .unwrap()
            .map(|f| (f.code, level(f.level)))
        };
        for (group, root) in
            [("authorized_keys", "root-ssh"), ("sudoers", "sudoers"), ("pam", "pam-d"), ("loader", "ld-preload")]
        {
            for reader in [false, true] {
                assert_eq!(
                    judge(&fim(group, root, false, reader)),
                    Some(("sg-trust-change-v1", 10)),
                    "{group} {reader}"
                );
                assert_eq!(judge(&fim(group, root, true, reader)), None, "a first read: {group} {reader}");
            }
        }
        assert_eq!(judge(&fim("account", "passwd", false, false)), Some(("sg-account-change-v1", 5)));
        assert_eq!(judge(&fim("custom", "x-0123456789abcdef", false, false)), None);
        // An older kind of file record is not verified.
        assert!(!origin_flags_verified("fim", &value(r#"{"kind":"fim","group":"sudoers"}"#)));
        let why = |group: &str, root: &str| {
            raised_why("sg-trust-change-v1", None, "fim", Some(&fim(group, root, false, true)))
        };
        assert_eq!(why("authorized_keys", "root-ssh"), "Trust file changed: root's SSH keys.");
        assert_eq!(why("authorized_keys", "user0-ssh"), "Trust file changed: an approved account's SSH keys.");
        assert_eq!(why("pam", "pam-d"), "Trust file changed: the sign-in rules (PAM).");
        assert_eq!(why("loader", "ld-preload"), "Trust file changed: the loader's preload file.");
        assert_eq!(why("cron", "cron-d"), "Startup file changed: scheduled tasks.");
        // Text the record carries is never shown: an unknown group gets the rule's own label.
        assert_eq!(
            why("<b>evil</b>", "root-ssh"),
            spud_detect::native_label(spud_detect::Rule::TrustChange).description
        );
    }

    #[test]
    fn the_case_level_is_the_higher_of_the_two_and_the_case_says_why() {
        assert_eq!(case_level(Some("typed"), Some(7), Some(10)), Some(10));
        assert_eq!(case_level(Some("typed"), Some(12), Some(10)), Some(12));
        assert_eq!(case_level(Some("typed"), Some(7), None), Some(7));
        assert_eq!(case_level(Some("native"), Some(3), Some(5)), Some(5));
        assert_eq!(case_level(None, Some(7), Some(10)), Some(7));
        let mut record = value(
            r#"{"rule":{"id":"550","level":7,"description":"A watched file was changed on disk.","groups":["fim"]}}"#,
        );
        assert!(!raise(&mut record, 7, 7, "Trust file changed: root's SSH keys.").unwrap());
        assert!(raise(&mut record, 7, 10, "Trust file changed: root's SSH keys.").unwrap());
        assert_eq!(
            record,
            value(
                r#"{"rule":{"id":"550","level":10,"description":"Trust file changed: root's SSH keys. A watched file was changed on disk.","groups":["fim"]}}"#
            )
        );
        // The same expression in SQL.
        let conn = spud_store::rusqlite::Connection::open_in_memory().unwrap();
        conn.execute_batch(
            "CREATE TABLE agent_decisions(record INTEGER, named_by TEXT, rule_level INTEGER, native_level INTEGER);
             INSERT INTO agent_decisions VALUES(1,'typed',7,10),(2,'typed',12,10),(3,'typed',7,NULL),(4,'native',3,5),(5,NULL,7,10);",
        )
        .unwrap();
        let levels: Vec<Option<i64>> = conn
            .prepare(&format!("SELECT {} FROM agent_decisions d ORDER BY record", level_sql("d.")))
            .unwrap()
            .query_map([], |r| r.get(0))
            .unwrap()
            .map(|r| r.unwrap())
            .collect();
        assert_eq!(levels, [Some(10), Some(12), Some(7), Some(5), Some(7)]);
    }

    #[test]
    fn the_sensors_typed_facts_get_the_managers_own_finding_and_nothing_else_does() {
        let asset = spud_ingest::agent_alert::Asset { id: "002", name: "host1", manager: "m" };
        let event = |source: &str, data: &str| {
            value(&format!(
                r#"{{"schema":"spudguard.agent.event.v1","source":"{source}","route":"alert","event_id":"e1","observed_ms":1800000000000,"data":{data}}}"#
            ))
        };
        let project = |v: &Value| match spud_ingest::agent_alert::project(&asset, v).unwrap() {
            spud_ingest::agent_alert::Projection::Candidate(m) => m,
            other => panic!("{other:?}"),
        };
        let touch = |reason: &str, decoy: bool| {
            event(
                "audit",
                &format!(
                    r#"{{"kind":"secret_path_touch","reason":"{reason}","matched_by":"name","uid_change":false,
                    "watch":{{"label":"k","path":"/etc/example.key","folder":false,"decoy":{decoy}}},"process":{{"exe":"/usr/bin/cat","uid":0,"euid":0}}}}"#
                ),
            )
        };
        let code = |v: &Value| sensor_finding(&project(v)).map(|f| f.code);
        assert_eq!(code(&touch("decoy", true)), Some(crate::playbook::SECRET_DECOY_RULE));
        assert_eq!(code(&touch("undeclared_reader", false)), Some(crate::playbook::SECRET_TOUCH_RULE));
        let login = event(
            "journal",
            r#"{"native_reader_origin":true,"selector":{"identity":"verified"},"kind":"product_login",
            "product_login":{"product":"proxmox_ve","outcome":"failure","pattern":"p","pattern_confirmed":true,"account":null,"source_addr":null}}"#,
        );
        assert_eq!(code(&login), Some(crate::playbook::PRODUCT_LOGIN_FAILURE_RULE));
        // Look-alike: an ordinary audit record of the same program has no finding of ours.
        let plain = event(
            "audit",
            r#"{"record_types":["SYSCALL","EXECVE"],"serial":"7","syscall":"59","success":true,"exe":"/usr/bin/cat","ids":{"uid":0}}"#,
        );
        if let Ok(spud_ingest::agent_alert::Projection::Candidate(m)) =
            spud_ingest::agent_alert::project(&asset, &plain)
        {
            assert_eq!(sensor_finding(&m), None);
        }
        // H2: the socket watcher's alerts get the manager's own finding and level; a routine or
        // a pulled record stays evidence only.
        let watch = event(
            "net",
            r#"{"kind":"net_watch_port","proto":"tcp","direction":"outbound","local_ip":"192.0.2.10","local_port":41001,
            "remote_ip":"198.51.100.21","remote_port":4444,"uid":1000}"#,
        );
        let found = sensor_finding(&project(&watch)).unwrap();
        assert_eq!((found.code, found.level), (crate::playbook::NET_WATCH_PORT_RULE, 10));
        let listener =
            event("net", r#"{"kind":"net_listener_new","proto":"tcp","local_ip":"0.0.0.0","local_port":8080,"uid":0}"#);
        assert_eq!(code(&listener), Some(crate::playbook::NET_LISTENER_NEW_RULE));
        let burst = event(
            "net",
            r#"{"kind":"net_scan_burst","proto":"tcp","remote_ip":"192.0.2.10","distinct_ports":40,"distinct_hosts":3}"#,
        );
        assert_eq!(code(&burst), Some(crate::playbook::NET_SCAN_BURST_RULE));
        let arp_gw = event(
            "net",
            r#"{"kind":"arp_mac_flip","ip":"192.0.2.1","iface":"eth0","prev_mac":"00:00:5e:00:53:01","new_mac":"00:00:5e:00:53:02","is_gateway":true}"#,
        );
        let arp_gw_found = sensor_finding(&project(&arp_gw)).unwrap();
        assert_eq!((arp_gw_found.code, arp_gw_found.level), (crate::playbook::NET_ARP_GATEWAY_FLIP_RULE, 10));
        let arp_peer = event(
            "net",
            r#"{"kind":"arp_mac_flip","ip":"192.0.2.20","iface":"eth0","prev_mac":"00:00:5e:00:53:03","new_mac":"00:00:5e:00:53:04","is_gateway":false}"#,
        );
        let arp_peer_found = sensor_finding(&project(&arp_peer)).unwrap();
        assert_eq!((arp_peer_found.code, arp_peer_found.level), (crate::playbook::NET_ARP_FLIP_RULE, 7));
        let evidence = |v: &Value| match spud_ingest::agent_alert::project(&asset, v).unwrap() {
            spud_ingest::agent_alert::Projection::EvidenceOnly(code) => code,
            other => panic!("{other:?}"),
        };
        let routine = value(&format!(
            r#"{{"schema":"spudguard.agent.event.v1","source":"net","route":"retain_only","event_id":"e2","observed_ms":1800000000000,"data":{}}}"#,
            r#"{"kind":"net_conn_new","proto":"tcp","direction":"outbound","remote_ip":"198.51.100.20","remote_port":443}"#
        ));
        assert_eq!(evidence(&routine), "retain_only_route");
        let pulled = event(
            "pull",
            r#"{"kind":"blackbox_pull_copy","original_source":"net","original":{"kind":"net_watch_port"}}"#,
        );
        assert_eq!(evidence(&pulled), "pull_copy");
        assert_eq!(
            evidence(&event("net", r#"{"kind":"net_conn_new"}"#)),
            "net_shape",
            "an unknown alert kind is no case"
        );
        // E6: a local clear and a loss are alarms; any other box report is evidence only.
        let local = event(
            "blackbox",
            r#"{"kind":"blackbox_local_clear","status":"completed","from_segment":1,"through_segment":2}"#,
        );
        assert_eq!(code(&local), Some(crate::playbook::BLACKBOX_LOCAL_CLEAR_RULE));
        let loss =
            event("blackbox", r#"{"kind":"blackbox_loss","status":"loss","from_segment":3,"through_segment":3}"#);
        assert_eq!(code(&loss), Some(crate::playbook::BLACKBOX_LOSS_RULE));
        assert_eq!(evidence(&event("blackbox", r#"{"kind":"blackbox_heartbeat","status":"x"}"#)), "blackbox_report");

        // Wave 63: [proc_watch] (Source::Audit) and [persistence_watch] (Source::Fim) findings.
        let memfd = event(
            "audit",
            r#"{"kind":"proc_memfd_exec","pid":4242,"exe":"/memfd:stage (deleted)","comm":"python3","uid":1000}"#,
        );
        let memfd_found = sensor_finding(&project(&memfd)).unwrap();
        assert_eq!((memfd_found.code, memfd_found.level), (crate::playbook::PROC_MEMFD_EXEC_RULE, 13));

        let deleted = event("audit", r#"{"kind":"proc_deleted_exe","pid":500,"exe":"/tmp/bin (deleted)"}"#);
        assert_eq!(code(&deleted), Some(crate::playbook::PROC_DELETED_EXE_RULE));

        let tmp_exec = event("audit", r#"{"kind":"proc_tmp_exec","pid":501,"exe":"/dev/shm/drop"}"#);
        assert_eq!(code(&tmp_exec), Some(crate::playbook::PROC_TMP_EXEC_RULE));

        let ld_preload = event(
            "audit",
            &format!(
                r#"{{"kind":"proc_ld_preload","state":"present","sha256":"{}","size_bytes":16,"entry_count":1}}"#,
                "a".repeat(64)
            ),
        );
        let ld_found = sensor_finding(&project(&ld_preload)).unwrap();
        assert_eq!((ld_found.code, ld_found.level), (crate::playbook::PROC_LD_PRELOAD_RULE, 13));

        let lkm = event("audit", r#"{"kind":"proc_kernel_module_new","module":"evil_lkm"}"#);
        assert_eq!(code(&lkm), Some(crate::playbook::PROC_KERNEL_MODULE_NEW_RULE));
        assert_eq!(
            evidence(&event("audit", r#"{"kind":"proc_kernel_module_new","module":"../bad"}"#)),
            "proc_watch_shape"
        );

        let p_high = event(
            "fim",
            &format!(
                r#"{{"kind":"persistence_change","category":"systemd_generator","action":"added","path":"/etc/systemd/system-generators/evil","entry_type":"file","new_sha256":"{}","mode":"0755","uid":0}}"#,
                "b".repeat(64)
            ),
        );
        let ph_found = sensor_finding(&project(&p_high)).unwrap();
        assert_eq!((ph_found.code, ph_found.level), (crate::playbook::PERSISTENCE_HIGH_RULE, 10));

        let p_med = event(
            "fim",
            r#"{"kind":"persistence_change","category":"cron","action":"removed","path":"/etc/cron.d/job","entry_type":"file"}"#,
        );
        let pm_found = sensor_finding(&project(&p_med)).unwrap();
        assert_eq!((pm_found.code, pm_found.level), (crate::playbook::PERSISTENCE_MEDIUM_RULE, 8));
        assert_eq!(
            evidence(&event(
                "fim",
                r#"{"kind":"persistence_change","category":"bad","action":"added","path":"/etc/x","entry_type":"file"}"#
            )),
            "persistence_watch_shape"
        );
    }
}
