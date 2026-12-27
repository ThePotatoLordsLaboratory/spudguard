//! The playbook catalogue: validation (a site entry may only make a built-in one stricter), each
//! check's yes, no and unknown, the never-excused rule and the first-playbook table end to end on
//! representative case bodies. Synthetic values only (documentation addresses, made-up ids).
#![allow(clippy::unwrap_used, clippy::indexing_slicing, clippy::panic)]
use super::*;
use std::collections::BTreeMap;

const T: f64 = 1_800_000_000.0; // a Friday, 08:00 UTC
const SUNDAY_3AM: f64 = T + 2.0 * 86_400.0 - 5.0 * 3_600.0;
/// The manager's clock when the cases end: after every event's own time.
const NOW: f64 = T + 10.0 * 86_400.0;

fn section(toml_text: &str) -> PlaybooksSection {
    #[derive(Deserialize)]
    struct Wrap {
        playbooks: PlaybooksSection,
    }
    let w: Wrap = toml::from_str(toml_text).unwrap();
    w.playbooks
}

fn catalogue(toml_text: &str) -> Result<Catalogue, String> {
    Catalogue::from_section(&section(toml_text))
}

/// A store that answers from what a test gives it.
#[derive(Default)]
struct Fake {
    first: Option<Answer>,
    repeats: BTreeMap<(RepeatKey, String), (u64, bool)>,
    flow_obs: Option<crate::flow_reply::FlowPairObservation>,
}

impl Store for Fake {
    fn first_appearance(&mut self, _: &Case<'_>) -> crate::Result<Answer> {
        self.first.ok_or(crate::Error::new("fake_store"))
    }
    fn repeats(&mut self, _: &str, by: RepeatKey, key: &str, _: f64, _: u32) -> crate::Result<(u64, bool)> {
        Ok(self.repeats.get(&(by, key.to_owned())).copied().unwrap_or((1, true)))
    }
    fn flow_pair_window(
        &mut self,
        _: std::net::IpAddr,
        _: std::net::IpAddr,
        _: f64,
        _: u32,
    ) -> crate::Result<Option<crate::flow_reply::FlowPairObservation>> {
        Ok(self.flow_obs)
    }
}

fn time(t: f64) -> Value {
    Value::from(t as i64)
}

fn obj(pairs: &[(&str, Value)]) -> Map {
    let mut m = Map::new();
    for (k, v) in pairs {
        m.insert((*k).into(), v.clone());
    }
    m
}

/// A case from the old system's alert file.
fn alert(rule: &str, level_severity: &str, src: Option<&str>, machine: &str) -> Map {
    let mut m = obj(&[
        ("event_id", "evt-alert".into()),
        ("source_format", "wazuh-alert".into()),
        ("signature_id", rule.into()),
        ("detector_severity", level_severity.into()),
        ("observed_at", time(T)),
        ("source_metadata", Value::Object(obj(&[("agent_id_claim", machine.into())]))),
    ]);
    m.insert("src_ip".into(), src.map_or(Value::Null, Value::from));
    m.insert("dst_ip".into(), Value::Null);
    m
}

/// A case from our own sensors' records.
fn sensor(rule: &str, severity: &str, machine: &str) -> Map {
    let mut m = alert(rule, severity, None, machine);
    m.insert("event_id".into(), "evt-sensor".into());
    m.insert(crate::agent_decide::INPUT_MEMBER.into(), crate::agent_decide::INPUT_NAME.into());
    m
}

fn flow(kind: &str, src: &str, src_net: &str, dst: Option<&str>, dst_net: Option<&str>, port: Option<u64>) -> Map {
    obj(&[
        ("event_id", "evt-flow".into()),
        ("source_format", crate::flow_alerts::FORMAT.into()),
        ("signature_id", kind.into()),
        ("detector_severity", "high".into()),
        ("observed_at", time(T)),
        ("src_ip", src.into()),
        ("dst_ip", dst.map_or(Value::Null, Value::from)),
        ("dst_port", port.map_or(Value::Null, Value::from)),
        (
            "flow_site",
            Value::Object(obj(&[
                ("configured", true.into()),
                ("src_network", src_net.into()),
                ("dst_network", dst_net.map_or(Value::Null, Value::from)),
            ])),
        ),
    ])
}

fn gateway(ips: Option<&str>, src: &str, dst: &str, src_port: u64, dst_port: u64, at: f64) -> Map {
    let mut m = obj(&[
        ("event_id", "evt-gateway".into()),
        ("source_format", crate::review_native::GATEWAY_FORMAT.into()),
        ("signature_id", "200".into()),
        ("detector_severity", "medium".into()),
        ("observed_at", time(at)),
        ("src_ip", src.into()),
        ("dst_ip", dst.into()),
        ("src_port", src_port.into()),
        ("dst_port", dst_port.into()),
        ("transport", "tcp".into()),
    ]);
    match ips {
        Some(sid) => {
            m.insert("category".into(), "ips_detection".into());
            m.insert(
                "ips".into(),
                Value::Object(obj(&[("signature_id", sid.into()), ("mapping", "unresolved".into())])),
            );
        }
        None => {
            m.insert("category".into(), "unclassified".into());
        }
    }
    m
}

/// The site's own networks for these tests: 192.0.2.0/24 (`[flow]`).
fn inside() -> Inside {
    let site = crate::site::SiteConfig::from_toml_str(
        "schema=1\n[[flow.network]]\ncidr='192.0.2.0/24'\nname='MAIN LAN'\n",
    )
    .unwrap();
    Inside::of(&site)
}

fn facts(announced: bool) -> Kept {
    Kept::Facts(RecordFacts { announced, ..RecordFacts::NOT_SUPPLIED })
}

fn decide(c: &Catalogue, event: &Map, kept: Kept, details: Option<Details>, store: &mut Fake) -> Option<Verdict> {
    let machines: BTreeSet<String> = ["002".to_owned()].into();
    let owner = crate::owner_facts::OwnerFacts::default();
    let site = SiteFacts { machines: &machines, fresh: vec![(Source::Gateway, Answer::Yes, "input_fresh")], away: NOT_AWAY, owner: &owner };
    let case = Case::of(event, &inside(), kept, details, NOW)?;
    let entry = c.find(&case)?;
    Some(evaluate(entry, &case, c, &site, store))
}

fn answer_of(v: &Verdict, code: &str) -> (Answer, &'static str) {
    let a = v.answers.iter().find(|a| a.check.code() == code).unwrap();
    (a.answer, a.why)
}

const SITE: &str = r#"
[playbooks]
open_services = ["192.0.2.10:443/tcp", "[2001:db8::10]:443/tcp"]
[[playbooks.schedule]]
name = "backup-verify"
between = ["192.0.2.20", "192.0.2.30"]
ports = [2049, 8007]
days = ["sun"]
from = "02:00"
until = "06:30"
owner_signed = true
job_zone = "America/Adak"
[[playbooks.storage_pair]]
name = "nfs-backup"
server = "192.0.2.30"
client = "192.0.2.20"
ports = [2049]
max_per_day = 20
[[playbooks.schedule]]
name = "nightly-task"
machine = "002"
from = "07:30"
until = "08:30"
"#;

// ------------------------------------------------------------------------------ validation

#[test]
fn the_built_in_entries_validate_and_are_the_default() {
    let c = Catalogue::default();
    assert_eq!(c.fault, None);
    assert!(c.on);
    assert_eq!(c.count(Origin::BuiltIn), built_in().len());
    // Version 2: the first table's ten entries (two gateway ones renamed), and the gateway's
    // exploit, scan-or-policy and unknown families, trust changes and two defence-tool entries;
    // then the accepted login (decision 12, "I am away"); then the twelve entries of the record
    // feeds and the sensor's typed facts (2026-11-21).
    assert_eq!(c.entries.len(), 29);
    assert!(c.entries.iter().all(|e| e.version == BUILT_IN_VERSION && BUILT_IN_VERSION == 2));
    assert_eq!(c.sha256.len(), 64);
    assert_eq!(c.sha256, "ac2a0ae151b88e1947f575d4842b4270a19d15c45a12048366331a255d9b107a");
    let enabled = catalogue("[playbooks]\nblackbox = true\n").unwrap();
    assert_eq!(enabled.count(Origin::BuiltIn), 32);
    assert_eq!(enabled.sha256, "a7f7c8285669a093cd76148f350134280811ce2ba08a999b55099b04eb1c16e0");
    for id in ["net_watch", "net_listener_new", "blackbox_cut"] {
        assert!(!c.entries.iter().any(|e| e.id == id));
        assert!(enabled.entries.iter().any(|e| e.id == id));
    }
    // Every never-excused rule's entry never names `close_routine`.
    for e in &enabled.entries {
        if NEVER_EXCUSED_RULES.iter().any(|r| e.names_rule(r)) || e.never_excused {
            assert_ne!(e.pass, Outcome::CloseRoutine, "{}", e.id);
        }
        assert_ne!(e.otherwise, Outcome::CloseRoutine, "{}", e.id);
    }
    // The same text gives the same fingerprint; another schedule another.
    assert_eq!(catalogue(SITE).unwrap().sha256, catalogue(SITE).unwrap().sha256);
    assert_ne!(catalogue(SITE).unwrap().sha256, c.sha256);
}

#[test]
fn a_site_entry_can_never_loosen_a_built_in_one() {
    let refused = [
        // A lower outcome, either way.
        (r#"[[playbooks.entry]]
id = "new_device_sensitive"
stricter_than = 2
otherwise = "daily""#, "looser_than_built_in"),
        (r#"[[playbooks.entry]]
id = "root_shell_no_session"
stricter_than = 2
pass = "close_routine""#, "looser_than_built_in"),
        // Taking away never excused.
        (r#"[[playbooks.entry]]
id = "listed_contact"
stricter_than = 2
never_excused = false"#, "looser_than_built_in"),
        // Changing what it recognises (narrowing or widening alike).
        (r#"[[playbooks.entry]]
id = "service_unit_change"
stricter_than = 2
rules = ["100766"]"#, "recognition_fixed"),
        (r#"[[playbooks.entry]]
id = "gateway_storage_content"
stricter_than = 2
ports = [22]"#, "recognition_fixed"),
        // Another proposal, a title, a version, no or a stale version reference.
        (r#"[[playbooks.entry]]
id = "listed_contact"
stricter_than = 2
propose = "kill_process""#, "proposal_fixed"),
        (r#"[[playbooks.entry]]
id = "listed_contact"
stricter_than = 2
title = "something else""#, "built_in_fixed"),
        (r#"[[playbooks.entry]]
id = "listed_contact"
otherwise = "now""#, "stricter_than_missing"),
        (r#"[[playbooks.entry]]
id = "listed_contact"
stricter_than = 1
otherwise = "now""#, "built_in_version_changed"),
        // Adding a check group to a never-excused entry is fine, but raising `pass` of the
        // gateway entry to close... it already closes; lowering `otherwise` to closing is refused.
        (r#"[[playbooks.entry]]
id = "gateway_storage_content"
stricter_than = 2
otherwise = "close_routine""#, "looser_than_built_in"),
    ];
    for (text, code) in refused {
        let error = catalogue(&format!("[playbooks]\n{text}")).unwrap_err();
        assert!(error.ends_with(code), "{text}: {error}");
    }
    // Stricter is accepted and recorded as such.
    let c = catalogue(
        r#"[playbooks]
[[playbooks.entry]]
id = "service_unit_change"
stricter_than = 2
otherwise = "now"
require = [[{ check = "first_appearance" }]]
escalate = [{ check = "first_appearance", answer = "yes" }]
[[playbooks.entry]]
id = "vulnerability_same_cve"
stricter_than = 2
never_excused = true
"#,
    )
    .unwrap();
    let e = c.entries.iter().find(|e| e.id == "service_unit_change").unwrap();
    assert_eq!((e.origin, e.otherwise, e.require.len(), e.escalate.len()), (Origin::SiteStricter, Outcome::Now, 2, 1));
    assert_eq!(c.count(Origin::SiteStricter), 2);
    assert_eq!(c.count(Origin::BuiltIn), built_in().len() - 2);
    assert_eq!(c.count(Origin::BuiltIn), 27);
}

#[test]
fn new_site_entries_keep_every_rule_and_come_after_the_built_in_ones() {
    let base = r#"[[playbooks.entry]]
id = "storage_logins"
version = 1
title = "Storage appliance logins"
sources = ["storage"]
rules = ["storage_audit"]
"#;
    let refused = [
        ("pass = \"daily\"\notherwise = \"close_routine\"", "otherwise_closes"),
        ("pass = \"close_routine\"\notherwise = \"daily\"", "closes_without_checks"),
        ("pass = \"daily\"\notherwise = \"daily\"\npropose = \"rm_rf\"", "propose_not_in_catalogue"),
        ("pass = \"daily\"\notherwise = \"daily\"\nrequire = [[{ check = \"looks_fine\" }]]", "check_not_in_catalogue"),
        ("pass = \"daily\"\notherwise = \"daily\"\nescalate = [{ check = \"known_device\", answer = \"unknown\" }]", "answer_invalid"),
        (
            "pass = \"daily\"\notherwise = \"daily\"\nrequire = [[{ check = \"repeats_within\", count = 1, window_seconds = 60, by = \"rule\" }]]",
            "checks_invalid",
        ),
        ("pass = \"daily\"\notherwise = \"daily\"\nstricter_than = 2", "not_a_built_in"),
    ];
    for (more, code) in refused {
        let error = catalogue(&format!("[playbooks]\n{base}{more}\n")).unwrap_err();
        assert!(error.ends_with(code), "{more}: {error}");
    }
    // A root shell can not be made closable by a new entry either.
    let error = catalogue(
        r#"[playbooks]
[[playbooks.entry]]
id = "my_root_shell"
version = 1
title = "Mine"
sources = ["agent"]
rules = ["100743"]
require = [[{ check = "in_declared_window" }]]
pass = "close_routine"
otherwise = "daily"
"#,
    )
    .unwrap_err();
    assert!(error.ends_with("never_excused_closes"), "{error}");
    // A valid new entry is used only where no built-in entry matches.
    let c = catalogue(&format!(
        "[playbooks]\n{base}pass = \"daily\"\notherwise = \"daily\"\n[[playbooks.entry]]\nid = \"shadow_root\"\nversion = 1\ntitle = \"x\"\nsources = [\"agent\"]\nrules = [\"100743\"]\npass = \"daily\"\notherwise = \"daily\"\n"
    ))
    .unwrap();
    assert_eq!(c.count(Origin::SiteAdded), 2);
    let root = sensor("100743", "medium", "002");
    let v = decide(&c, &root, facts(false), None, &mut Fake::default()).unwrap();
    assert_eq!(v.playbook, "root_shell_no_session", "the built-in entry comes first");
    // Unknown keys, repeated ids, bad modes are refused.
    assert!(crate::site::SiteConfig::from_toml_str("schema=1\n[playbooks]\nmood = 1").is_err());
    assert!(crate::site::SiteConfig::from_toml_str("schema=1\n[[playbooks.entry]]\nid = \"listed_contact\"\nstricter_than = 2\notherwise = \"daily\"\nstrict = true").is_err());
    assert!(catalogue("[playbooks]\nmode = \"loud\"").unwrap_err().contains("mode"));
    assert!(catalogue(&format!("[playbooks]\n{base}pass=\"daily\"\notherwise=\"daily\"\n{base}pass=\"daily\"\notherwise=\"daily\"\n")).unwrap_err().ends_with("repeated"));
    assert!(!catalogue("[playbooks]\nmode = \"off\"").unwrap().on);
}

#[test]
fn schedules_and_open_services_are_strict() {
    let c = catalogue(SITE).unwrap();
    assert_eq!(c.schedules.len(), 2);
    assert_eq!(c.schedules[0].days, [false, false, false, false, false, false, true]);
    assert_eq!((c.schedules[0].from, c.schedules[0].until), (120, 390));
    assert_eq!(c.schedules[1].days, [true; 7]);
    assert_eq!(c.open_services.len(), 2);
    let refused = [
        ("between = [\"192.0.2.20\"]\nfrom = \"02:00\"\nuntil = \"03:00\"", "between_needs_two"),
        ("between = [\"192.0.2.20\", \"192.0.2.020\"]\nfrom = \"02:00\"\nuntil = \"03:00\"", "address_invalid"),
        ("machine = \"002\"\nbetween = [\"192.0.2.20\", \"192.0.2.21\"]\nfrom = \"02:00\"\nuntil = \"03:00\"", "between_or_machine"),
        ("machine = \"002\"\nports = [22]\nfrom = \"02:00\"\nuntil = \"03:00\"", "ports_need_between"),
        ("machine = \"002\"\nfrom = \"23:00\"\nuntil = \"01:00\"", "until_not_after_from"),
        ("machine = \"002\"\nfrom = \"2:00\"\nuntil = \"03:00\"", "time_invalid"),
        ("machine = \"002\"\ndays = [\"sun\", \"sun\"]\nfrom = \"02:00\"\nuntil = \"03:00\"", "day_repeated"),
        ("machine = \"002\"\ndays = [\"sunday\"]\nfrom = \"02:00\"\nuntil = \"03:00\"", "day_invalid"),
    ];
    for (body, code) in refused {
        let error = catalogue(&format!("[playbooks]\n[[playbooks.schedule]]\nname = \"s\"\n{body}\n")).unwrap_err();
        assert!(error.ends_with(code), "{body}: {error}");
    }
    for bad in ["192.0.2.10:443", "192.0.2.10:0/tcp", "192.0.2.10:0443/tcp", "2001:db8::10:443/tcp", "[192.0.2.10]:443/tcp", "host:443/tcp"] {
        assert!(catalogue(&format!("[playbooks]\nopen_services = [\"{bad}\"]")).is_err(), "{bad}");
    }
    assert!(catalogue("[playbooks]\nopen_services = [\"192.0.2.10:443/tcp\", \"192.0.2.10:443/tcp\"]").is_err());
    // Sunday 03:00 is inside the first, Friday 08:00 inside the second only.
    assert!(in_window(&c.schedules[0], SUNDAY_3AM));
    assert!(!in_window(&c.schedules[0], T));
    assert!(in_window(&c.schedules[1], T));
}

// ------------------------------------------------------------------------------ the checks

#[test]
fn each_check_answers_yes_no_and_unknown_from_the_facts_it_has() {
    let c = catalogue(SITE).unwrap();
    let machines: BTreeSet<String> = ["002".to_owned()].into();
    let owner = crate::owner_facts::OwnerFacts::default();
    let site = SiteFacts { machines: &machines, fresh: vec![(Source::Gateway, Answer::Yes, "input_fresh")], away: NOT_AWAY, owner: &owner };
    let entry = c.entries.iter().find(|e| e.id == "service_unit_change").unwrap();
    let ask = |check: Check, event: &Map, kept: Kept, details: Option<Details>, store: &mut Fake| {
        let case = Case::of(event, &inside(), kept, details, NOW).unwrap();
        let a = answer(check, entry, &case, &c, &site, store);
        (a.answer, a.why)
    };
    let mut store = Fake { first: Some(Answer::Yes), ..Default::default() };
    let unit = |name: &str| Some(Details { file_change: true, unit: Some(name.into()), cve: None, path_class: None, ..Default::default() });
    let agent = sensor("100766", "medium", "002");
    let old = alert("100766", "medium", None, "002");
    let gw = gateway(Some("2100498"), "192.0.2.30", "192.0.2.20", 2049, 50_000, SUNDAY_3AM);

    // normal_conversation: never known yet.
    assert_eq!(ask(Check::NormalConversation, &gw, Kept::NotAgent, None, &mut store), (Answer::Unknown, "map_not_built"));
    // in_declared_window: yes inside, no outside, unknown without endpoints or machine.
    assert_eq!(ask(Check::InDeclaredWindow, &gw, Kept::NotAgent, None, &mut store), (Answer::Yes, "inside_schedule"));
    let late = gateway(Some("2100498"), "192.0.2.30", "192.0.2.20", 2049, 50_000, SUNDAY_3AM + 4.0 * 3_600.0);
    assert_eq!(ask(Check::InDeclaredWindow, &late, Kept::NotAgent, None, &mut store), (Answer::No, "outside_schedules"));
    let mut storage = gateway(None, "192.0.2.30", "192.0.2.20", 1, 1, T);
    storage.remove("src_ip");
    storage.insert("source_format".into(), crate::review_native::STORAGE_FORMAT.into());
    storage.insert("signature_id".into(), "storage_audit".into());
    assert_eq!(ask(Check::InDeclaredWindow, &storage, Kept::NotAgent, None, &mut store), (Answer::Unknown, "no_endpoints"));
    assert_eq!(ask(Check::InDeclaredWindow, &agent, facts(false), None, &mut store), (Answer::Yes, "inside_schedule"));
    let none = Catalogue::default();
    let case = Case::of(&gw, &inside(), Kept::NotAgent, None, T).unwrap();
    assert_eq!(answer(Check::InDeclaredWindow, entry, &case, &none, &site, &mut store).why, "no_schedule_declared");
    // announced_change: yes, no, unknown (facts lost; the old system's alert).
    assert_eq!(ask(Check::AnnouncedChange, &agent, facts(true), unit("x.service"), &mut store), (Answer::Yes, "announced"));
    assert_eq!(ask(Check::AnnouncedChange, &agent, facts(false), unit("x.service"), &mut store), (Answer::No, "not_announced"));
    assert_eq!(ask(Check::AnnouncedChange, &agent, Kept::Lost, None, &mut store), (Answer::Unknown, "facts_not_kept"));
    assert_eq!(ask(Check::AnnouncedChange, &old, Kept::NotAgent, None, &mut store), (Answer::Unknown, "old_system_alert"));
    // first_appearance: from the store; no machine is unknown; an announced change is not one.
    assert_eq!(ask(Check::FirstAppearance, &old, Kept::NotAgent, None, &mut store), (Answer::Yes, "first_on_machine"));
    store.first = Some(Answer::No);
    assert_eq!(ask(Check::FirstAppearance, &old, Kept::NotAgent, None, &mut store), (Answer::No, "seen_before"));
    assert_eq!(ask(Check::FirstAppearance, &agent, facts(true), None, &mut store), (Answer::No, "announced"));
    assert_eq!(ask(Check::FirstAppearance, &gw, Kept::NotAgent, None, &mut store), (Answer::Unknown, "no_machine"));
    store.first = None;
    assert_eq!(ask(Check::FirstAppearance, &old, Kept::NotAgent, None, &mut store), (Answer::Unknown, "store_failed"));
    // repeats_within: yes at the count, no below it with full history, unknown with short history
    // or without the key.
    let by_source = Check::RepeatsWithin { count: 3, window_seconds: 3_600, by: RepeatKey::Source };
    let listed = alert("100709", "high", Some("203.0.113.5"), "002");
    store.repeats.insert((RepeatKey::Source, "203.0.113.5".into()), (3, true));
    assert_eq!(ask(by_source, &listed, Kept::NotAgent, None, &mut store), (Answer::Yes, "repeated"));
    store.repeats.insert((RepeatKey::Source, "203.0.113.5".into()), (2, true));
    assert_eq!(ask(by_source, &listed, Kept::NotAgent, None, &mut store), (Answer::No, "not_repeated"));
    store.repeats.insert((RepeatKey::Source, "203.0.113.5".into()), (2, false));
    assert_eq!(ask(by_source, &listed, Kept::NotAgent, None, &mut store), (Answer::Unknown, "history_short"));
    assert_eq!(ask(by_source, &old, Kept::NotAgent, None, &mut store), (Answer::Unknown, "key_missing"));
    // known_device: the site's machines; a new device's hardware address is never known here.
    assert_eq!(ask(Check::KnownDevice, &old, Kept::NotAgent, None, &mut store), (Answer::Yes, "site_machine"));
    assert_eq!(ask(Check::KnownDevice, &alert("5710", "low", None, "077"), Kept::NotAgent, None, &mut store), (Answer::No, "not_site_machine"));
    let device = flow("new_device_sensitive", "192.0.2.77", "MAIN LAN", None, None, None);
    assert_eq!(ask(Check::KnownDevice, &device, Kept::NotAgent, None, &mut store), (Answer::Unknown, "no_client_list"));
    // intel_listed: yes when the alert itself says so, otherwise unknown (no list is loaded).
    let contact = flow("threat_intel_contact", "192.0.2.50", "MAIN LAN", Some("198.51.100.9"), Some("external"), Some(443));
    assert_eq!(ask(Check::IntelListed, &contact, Kept::NotAgent, None, &mut store), (Answer::Yes, "collector_listed"));
    assert_eq!(ask(Check::IntelListed, &listed, Kept::NotAgent, None, &mut store), (Answer::Yes, "rule_listed"));
    assert_eq!(ask(Check::IntelListed, &old, Kept::NotAgent, None, &mut store), (Answer::Unknown, "no_threat_list"));
    // inbound_single_touch: no when not inbound or touched again; otherwise unknown.
    let mut inbound = alert("100709", "high", Some("203.0.113.5"), "002");
    inbound.insert("dst_ip".into(), "192.0.2.10".into());
    assert_eq!(ask(Check::InboundSingleTouch, &inbound, Kept::NotAgent, None, &mut store), (Answer::Unknown, "no_flow_summaries"));
    store.repeats.insert((RepeatKey::Pair, "203.0.113.5>192.0.2.10".into()), (2, true));
    assert_eq!(ask(Check::InboundSingleTouch, &inbound, Kept::NotAgent, None, &mut store), (Answer::No, "touched_again"));
    assert_eq!(ask(Check::InboundSingleTouch, &contact, Kept::NotAgent, None, &mut store), (Answer::No, "not_inbound"));
    assert_eq!(ask(Check::InboundSingleTouch, &storage, Kept::NotAgent, None, &mut store), (Answer::Unknown, "zone_unknown"));
    // own_deploy_unit: our prefixes alone are never yes (version 2: the unit's program would have
    // to be in a root-owned system folder, which the sensor record does not carry).
    assert_eq!(
        ask(Check::OwnDeployUnit, &agent, facts(false), unit("spudguard-shadow.service"), &mut store),
        (Answer::Unknown, "unit_program_not_kept")
    );
    assert_eq!(ask(Check::OwnDeployUnit, &agent, facts(false), unit("cryptominer.service"), &mut store), (Answer::No, "other_unit"));
    let plain = Some(Details { file_change: true, unit: None, cve: None, path_class: None, ..Default::default() });
    assert_eq!(ask(Check::OwnDeployUnit, &agent, facts(false), plain, &mut store), (Answer::No, "not_a_unit_file"));
    assert_eq!(ask(Check::OwnDeployUnit, &agent, Kept::Lost, None, &mut store), (Answer::Unknown, "facts_not_kept"));
    assert_eq!(ask(Check::OwnDeployUnit, &old, Kept::NotAgent, None, &mut store), (Answer::Unknown, "old_system_alert"));
    // open_service_port: the site's declared services, for inbound traffic.
    let mut open = inbound.clone();
    open.insert("dst_port".into(), 443.into());
    assert_eq!(ask(Check::OpenServicePort, &open, Kept::NotAgent, None, &mut store), (Answer::Yes, "declared_open"));
    open.insert("dst_port".into(), 22.into());
    assert_eq!(ask(Check::OpenServicePort, &open, Kept::NotAgent, None, &mut store), (Answer::No, "not_declared"));
    assert_eq!(ask(Check::OpenServicePort, &inbound, Kept::NotAgent, None, &mut store), (Answer::Unknown, "no_destination"));
    assert_eq!(ask(Check::OpenServicePort, &contact, Kept::NotAgent, None, &mut store), (Answer::No, "not_inbound"));
    // Every code has words.
    for (code, _) in WHY {
        assert_ne!(why_words(code), "no reason given");
    }
}

#[test]
fn details_come_from_the_record_and_read_back_strictly() {
    let rec = |path: &str| {
        let mut sys = Map::new();
        sys.insert("path".into(), path.into());
        Value::Object(obj(&[("syscheck", Value::Object(sys))]))
    };
    let unit = |p: &str| Details::from_record(&rec(p)).unit;
    assert_eq!(unit("/etc/systemd/system/spudguard-shadow.service").as_deref(), Some("spudguard-shadow.service"));
    assert_eq!(unit("/etc/systemd/system/multi-user.target.wants/spud-flowd.service").as_deref(), Some("spud-flowd.service"));
    assert_eq!(unit("/etc/systemd/system/sshd.service.d/override.conf").as_deref(), Some("sshd.service"));
    assert_eq!(unit("/etc/systemd/system/../../tmp/x.service"), None);
    // Version 2 reads users' own units too (a user unit is persistence as much as a system one).
    assert_eq!(unit("/home/user/.config/systemd/user/x.service").as_deref(), Some("x.service"));
    assert_eq!(unit("/root/.config/systemd/user/default.target.wants/y.timer").as_deref(), Some("y.timer"));
    assert_eq!(unit("/etc/systemd/user/z.service").as_deref(), Some("z.service"));
    assert_eq!(unit("/home//.config/systemd/user/x.service"), None);
    assert_eq!(unit("/home/user/elsewhere/.config/systemd/user/x.service"), None);
    assert_eq!(unit("/etc/passwd"), None);
    assert!(Details::from_record(&rec("/etc/passwd")).file_change);
    let cve = Value::Object(obj(&[(
        "data",
        Value::Object(obj(&[("vulnerability", Value::Object(obj(&[("cve", "CVE-2026-12345".into())])))])),
    )]));
    let d = Details::from_record(&cve);
    assert_eq!((d.file_change, d.cve.as_deref()), (false, Some("CVE-2026-12345")));
    assert_eq!(Details::from_text(&d.to_text()), Some(d.clone()));
    assert_eq!(Details::from_text("{\"cve\":null,\"file_change\":true}"), None);
    assert_eq!(Details::from_text("{\"cve\":\"CVE-1\",\"file_change\":true,\"unit\":null}"), None);
    assert_eq!(Details::from_text("garbage"), None);
}

// ----------------------------------------------------------------- the never-excused rule

#[test]
fn never_excused_types_never_get_close_routine() {
    // A site entry that would close every listed inbound touch on one check: still capped for a
    // high-severity sensor case.
    let c = catalogue(SITE).unwrap();
    let mut store = Fake::default();
    // A sensor case at high severity on a closable playbook (an announced own unit).
    let mut event = sensor("100766", "high", "002");
    event.insert("event_id".into(), "evt-high".into());
    let v = decide(&c, &event, facts(true), Some(Details { file_change: true, unit: Some("x.service".into()), cve: None, path_class: None, ..Default::default() }), &mut store).unwrap();
    assert!(v.passed);
    assert_eq!((v.outcome, v.never_excused, v.capped), (Outcome::Daily, Some("high_severity_sensor"), true));
    assert!(v.reason.contains("Never excused: high or critical severity from a sensor."), "{}", v.reason);
    // The same at medium severity closes as routine.
    let medium = sensor("100766", "medium", "002");
    let v = decide(&c, &medium, facts(true), Some(Details { file_change: true, unit: Some("x.service".into()), cve: None, path_class: None, ..Default::default() }), &mut store).unwrap();
    assert_eq!((v.outcome, v.never_excused, v.proposed.as_deref()), (Outcome::CloseRoutine, None, None));
    // Persistence by an unknown author.
    let v = decide(&c, &medium, facts(false), Some(Details { file_change: true, unit: Some("x.service".into()), cve: None, path_class: None, ..Default::default() }), &mut store).unwrap();
    assert_eq!((v.outcome, v.never_excused), (Outcome::Daily, Some("persistence_unknown_author")));
    assert_eq!(v.proposed.as_deref(), Some("collect_evidence"));
    // A root shell of a shape seen on the machine before, inside its declared window: daily,
    // never closed. (Version 2 also asks that the shape is known.)
    let root = sensor("100743", "medium", "002");
    store.first = Some(Answer::No);
    let v = decide(&c, &root, facts(false), None, &mut store).unwrap();
    assert_eq!((v.outcome, v.never_excused, v.passed), (Outcome::Daily, Some("root_shell"), true));
    // A first-seen shape, or one whose history the store can not tell: now.
    store.first = Some(Answer::Yes);
    assert_eq!(decide(&c, &root, facts(false), None, &mut store).unwrap().outcome, Outcome::Now);
    store.first = None;
    assert_eq!(decide(&c, &root, facts(false), None, &mut store).unwrap().outcome, Outcome::Now);
    // Every never-excused kind has words.
    for (kind, _) in NEVER_EXCUSED {
        assert_ne!(never_words(kind), "a type never excused");
    }
}

// -------------------------------------------------------------- the first table end to end

#[test]
fn the_first_playbook_table_on_representative_cases() {
    let c = catalogue(SITE).unwrap();
    let run = |event: &Map, kept: Kept, details: Option<Details>, store: &mut Fake| decide(&c, event, kept, details, store);
    let mut store = Fake { first: Some(Answer::Yes), ..Default::default() };

    // A listed internet address touching an open service, inbound: one alert only, so the single
    // touch is unknown and it stays in the daily message; touched again it is told now.
    let mut inbound = alert("100709", "medium", Some("203.0.113.5"), "002");
    inbound.insert("dst_ip".into(), "192.0.2.10".into());
    inbound.insert("dst_port".into(), 443.into());
    inbound.insert("transport".into(), "tcp".into());
    let v = run(&inbound, Kept::NotAgent, None, &mut store).unwrap();
    assert_eq!((v.playbook.as_str(), v.outcome), ("listed_inbound_touch", Outcome::Daily));
    assert_eq!(answer_of(&v, "intel_listed").0, Answer::Yes);
    assert_eq!(answer_of(&v, "open_service_port").0, Answer::Yes);
    assert_eq!(answer_of(&v, "inbound_single_touch"), (Answer::Unknown, "no_flow_summaries"));
    // Version 2 also asks no_reply_seen, unknown until the flow summaries are read.
    assert!(v.reason.contains("Unknown, which never closes: inbound_single_touch, no_reply_seen."), "{}", v.reason);
    assert!(v.reason.len() <= MAX_REASON_BYTES);
    // The answers are kept as codes and read back as words.
    let text = answers_text(&v.answers);
    assert!(text.contains("inbound_single_touch=unknown:no_flow_summaries"), "{text}");
    let words = explain_answers(&text);
    assert_eq!(words.len(), v.answers.len());
    assert!(words.iter().any(|w| w == "inbound single touch: unknown (flow summaries that would show a session back are not read yet)"), "{words:?}");
    assert!(explain_answers("nonsense;x=y:z").is_empty());
    store.repeats.insert((RepeatKey::Pair, "203.0.113.5>192.0.2.10".into()), (2, true));
    let v = run(&inbound, Kept::NotAgent, None, &mut store).unwrap();
    assert_eq!((v.outcome, v.escalated.map(|e| e.0.code())), (Outcome::Now, Some("inbound_single_touch")));
    store.repeats.clear();
    // Several ports tried from the same source: told now.
    store.repeats.insert((RepeatKey::Source, "203.0.113.5".into()), (3, true));
    assert_eq!(run(&inbound, Kept::NotAgent, None, &mut store).unwrap().outcome, Outcome::Now);
    store.repeats.clear();

    // Contact from inside with a listed address (outbound): told now, never excused, a proposal.
    let contact = flow("threat_intel_contact", "192.0.2.50", "MAIN LAN", Some("198.51.100.9"), Some("external"), Some(443));
    let v = run(&contact, Kept::NotAgent, None, &mut store).unwrap();
    assert_eq!((v.playbook.as_str(), v.outcome, v.never_excused), ("listed_contact", Outcome::Now, Some("outbound_listed_contact")));
    assert_eq!(v.proposed.as_deref(), Some("block_indicator"));
    assert!(v.reason.contains("Proposed only, never carried out: block_indicator."));

    // The gateway's id check on a storage service of a declared pair inside the declared backup
    // window, input fresh, within the pair's cap: routine. (Version 1 capped every gateway
    // detection as never excused and asked a map that can never know inside pairs; version 2
    // judges by family, and this family is not an exploit.) Outside the storage ports: now.
    let gw = gateway(Some("2100498"), "192.0.2.30", "192.0.2.20", 2049, 50_000, SUNDAY_3AM);
    let v = run(&gw, Kept::NotAgent, None, &mut store).unwrap();
    assert_eq!((v.playbook.as_str(), v.outcome), ("gateway_storage_content", Outcome::CloseRoutine));
    assert_eq!(answer_of(&v, "in_declared_window").0, Answer::Yes);
    assert_eq!(answer_of(&v, "declared_pair"), (Answer::Yes, "declared_pair"));
    assert_eq!(answer_of(&v, "input_fresh"), (Answer::Yes, "input_fresh"));
    assert_eq!(answer_of(&v, "within_pair_cap"), (Answer::Yes, "within_cap"));
    assert_eq!(v.never_excused, None);
    let ssh = gateway(Some("2100498"), "192.0.2.30", "192.0.2.20", 22, 50_000, SUNDAY_3AM);
    assert_eq!(run(&ssh, Kept::NotAgent, None, &mut store).unwrap().playbook, "gateway_content_other");
    assert_eq!(run(&ssh, Kept::NotAgent, None, &mut store).unwrap().outcome, Outcome::Now);
    // The old system's copy of a gateway event ("Unclassified UniFi event"): no playbook.
    let unclassified = gateway(None, "192.0.2.30", "192.0.2.20", 2049, 50_000, SUNDAY_3AM);
    assert!(run(&unclassified, Kept::NotAgent, None, &mut store).is_none());
    let mut old_copy = gateway(None, "192.0.2.30", "192.0.2.20", 2049, 50_000, SUNDAY_3AM);
    old_copy.insert("signature_id".into(), "400".into());
    assert!(run(&old_copy, Kept::NotAgent, None, &mut store).is_none());

    // A service unit: announced closes as routine; an own-prefix name alone no longer does
    // (version 2) and leaves the author unknown; otherwise daily; the old system's alert (no
    // path, no hash) daily with both unknown.
    let unit = |name: &str| Some(Details { file_change: true, unit: Some(name.into()), cve: None, path_class: None, ..Default::default() });
    let agent = sensor("100766", "medium", "002");
    assert_eq!(run(&agent, facts(true), unit("vendor.service"), &mut store).unwrap().outcome, Outcome::CloseRoutine);
    let v = run(&agent, facts(false), unit("spudd-tick.timer"), &mut store).unwrap();
    assert_eq!((v.outcome, v.never_excused), (Outcome::Daily, Some("persistence_unknown_author")));
    assert_eq!(run(&agent, facts(false), unit("vendor.service"), &mut store).unwrap().outcome, Outcome::Daily);
    let old = alert("100766", "medium", None, "002");
    let v = run(&old, Kept::NotAgent, None, &mut store).unwrap();
    assert_eq!(v.outcome, Outcome::Daily);
    assert_eq!(answer_of(&v, "announced_change").0, Answer::Unknown);
    assert_eq!(answer_of(&v, "own_deploy_unit").0, Answer::Unknown);

    // The same CVE on several machines: daily either way; the old system's alert keeps no CVE.
    let cve = alert("100721", "critical", None, "002");
    let v = run(&cve, Kept::NotAgent, None, &mut store).unwrap();
    assert_eq!((v.playbook.as_str(), v.outcome), ("vulnerability_same_cve", Outcome::Daily));
    assert_eq!(answer_of(&v, "repeats_within").1, "key_missing");

    // A new device on a sensitive network: the client list is not read, so told now.
    let device = flow("new_device_sensitive", "192.0.2.77", "MAIN LAN", None, None, None);
    let v = run(&device, Kept::NotAgent, None, &mut store).unwrap();
    assert_eq!((v.playbook.as_str(), v.outcome), ("new_device_sensitive", Outcome::Now));

    // SSH password guessing: from a client network daily (version 2: from outside now); a
    // success after failures: now and never excused.
    let inside_guess = alert("5760", "medium", Some("192.0.2.44"), "002");
    let v = run(&inside_guess, Kept::NotAgent, None, &mut store).unwrap();
    assert_eq!((v.playbook.as_str(), v.outcome), ("ssh_password_guessing", Outcome::Daily));
    let guessing = alert("5760", "medium", Some("203.0.113.9"), "002");
    let v = run(&guessing, Kept::NotAgent, None, &mut store).unwrap();
    assert_eq!((v.playbook.as_str(), v.outcome), ("ssh_password_guessing", Outcome::Now));
    assert_eq!(v.escalated.map(|e| e.0.code()), Some("source_outside"));
    let success = alert("40112", "high", Some("203.0.113.9"), "002");
    let v = run(&success, Kept::NotAgent, None, &mut store).unwrap();
    assert_eq!((v.playbook.as_str(), v.outcome), ("login_after_failures", Outcome::Now));

    // A root shell outside any declared window: now.
    let mut root = alert("100743", "medium", None, "019");
    root.insert("observed_at".into(), time(T + 3.0 * 3_600.0));
    let v = run(&root, Kept::NotAgent, None, &mut store).unwrap();
    assert_eq!((v.playbook.as_str(), v.outcome), ("root_shell_no_session", Outcome::Now));

    // A rule no playbook knows: unchanged. (5715, an accepted login, has its own entry since the
    // owner's "I am away" was added; 5402, a sudo that succeeded, still has none.)
    assert!(run(&alert("5402", "low", None, "002"), Kept::NotAgent, None, &mut store).is_none());
}

// ------------------------------------------------------------------- version 2 corrections

/// Networks for the role and replay tests: a client LAN, servers, an untrusted network and a
/// DMZ, one admin machine. Documentation addresses only.
fn lab_inside() -> Inside {
    let site = crate::site::SiteConfig::from_toml_str(
        "schema=1\n[flow]\nadmins=['192.0.2.5']\n\
         [[flow.network]]\ncidr='192.0.2.0/26'\nname='LAN'\n\
         [[flow.network]]\ncidr='192.0.2.64/27'\nname='SERVERS'\nserver=true\n\
         [[flow.network]]\ncidr='192.0.2.96/27'\nname='IOT'\nuntrusted=true\n\
         [[flow.network]]\ncidr='192.0.2.128/25'\nname='DMZ'\n",
    )
    .unwrap();
    Inside::of(&site)
}

fn decide_in(c: &Catalogue, inside: &Inside, event: &Map, kept: Kept, details: Option<Details>, fresh: Answer, store: &mut Fake) -> Verdict {
    let machines: BTreeSet<String> = ["002".to_owned()].into();
    let why = match fresh {
        Answer::Yes => "input_fresh",
        Answer::No => "input_stale",
        Answer::Unknown => "no_freshness_limit",
    };
    let owner = crate::owner_facts::OwnerFacts::default();
    let site = SiteFacts { machines: &machines, fresh: vec![(Source::Gateway, fresh, why)], away: NOT_AWAY, owner: &owner };
    let case = Case::of(event, inside, kept, details, NOW).unwrap();
    let entry = c.find(&case).unwrap();
    evaluate(entry, &case, c, &site, store)
}

#[test]
fn gateway_families_come_from_the_compiled_numbers_and_match_the_gateway_only() {
    assert_eq!(Family::of_gateway("2403368"), Family::GatewayReputation);
    assert_eq!(Family::of_gateway("2404302"), Family::GatewayMalwareList);
    assert_eq!(Family::of_gateway("2100498"), Family::GatewayResponse);
    assert_eq!(Family::of_gateway("2000005"), Family::GatewayExploit);
    assert_eq!(Family::of_gateway("2001219"), Family::GatewayScan);
    assert_eq!(Family::of_gateway("2014169"), Family::GatewayPolicy);
    for unknown in ["2999999", "200", "+2403368", "2403368x", "", "02403368"] {
        assert_eq!(Family::of_gateway(unknown), Family::GatewayUnknown, "{unknown}");
    }
    assert!(Family::GatewayReputation.holds(Source::Gateway, "2403368"));
    assert!(!Family::GatewayReputation.holds(Source::AlertFile, "2403368"));
    assert!(!Family::GatewayUnknown.holds(Source::Agent, "5715"));
    assert!(Family::SshPasswordFailure.holds(Source::Agent, "5760"));
    for f in Family::ALL {
        assert_eq!(Family::parse(f.as_str()), Some(f));
    }
}

#[test]
fn storage_pairs_long_windows_and_window_steps_are_strict() {
    let pair = |body: &str| catalogue(&format!("[playbooks]\n[[playbooks.storage_pair]]\nname = \"p\"\n{body}\n"));
    let ok = "server = \"192.0.2.30\"\nclient = \"192.0.2.40\"\nmax_per_day = 20";
    assert!(pair(&format!("{ok}\nports = [3260]")).is_ok());
    assert!(pair(&format!("{ok}\nports = [3260]\ndirection = \"either\"")).unwrap().storage_pairs[0].either_direction);
    for (body, code) in [
        (format!("{ok}\nports = [8007]"), "management_port"),
        (format!("{ok}\nports = [2049, 22]"), "management_port"),
        (format!("{ok}\nports = [8080]"), "not_a_storage_port"),
        (format!("{ok}\nports = []"), "ports_invalid"),
        (format!("{ok}\nports = [2049, 2049]"), "ports_invalid"),
        (format!("{ok}\nports = [2049]\ndirection = \"both\""), "direction_invalid"),
        ("server = \"192.0.2.30\"\nclient = \"192.0.2.30\"\nports = [2049]\nmax_per_day = 5".to_owned(), "server_is_client"),
        ("server = \"192.0.2.030\"\nclient = \"192.0.2.40\"\nports = [2049]\nmax_per_day = 5".to_owned(), "address_invalid"),
        ("server = \"192.0.2.30\"\nclient = \"192.0.2.40\"\nports = [2049]\nmax_per_day = 0".to_owned(), "max_per_day_invalid"),
    ] {
        let error = pair(&body).unwrap_err();
        assert!(error.ends_with(code), "{body}: {error}");
    }
    // The same two addresses declared twice, either way round.
    let twice = "[playbooks]\n[[playbooks.storage_pair]]\nname = \"a\"\nserver = \"192.0.2.30\"\nclient = \"192.0.2.40\"\nports = [2049]\nmax_per_day = 5\n\
                 [[playbooks.storage_pair]]\nname = \"b\"\nserver = \"192.0.2.40\"\nclient = \"192.0.2.30\"\nports = [3260]\nmax_per_day = 5\n";
    assert!(catalogue(twice).unwrap_err().ends_with("same_ends"));
    // A window over four hours needs the owner's signature; four hours exactly does not.
    let window = |from: &str, until: &str, signed: bool| {
        catalogue(&format!(
            "[playbooks]\n[[playbooks.schedule]]\nname = \"w\"\nmachine = \"002\"\nfrom = \"{from}\"\nuntil = \"{until}\"\nowner_signed = {signed}\n"
        ))
    };
    assert!(window("01:00", "05:00", false).is_ok());
    assert!(window("01:00", "05:01", false).unwrap_err().ends_with("window_over_four_hours_not_owner_signed"));
    assert!(window("01:00", "24:00", true).is_ok());
    assert!(catalogue("[playbooks]\n[[playbooks.schedule]]\nname = \"w\"\nmachine = \"002\"\nfrom = \"01:00\"\nuntil = \"02:00\"\njob_zone = \"Adak time\"\n")
        .unwrap_err()
        .ends_with("job_zone_invalid"));
    // An entry whose window would lower an outcome more than one step is refused.
    let error = catalogue(
        r#"[playbooks]
[[playbooks.entry]]
id = "nightly_copy"
version = 1
title = "Nightly copy"
sources = ["storage"]
rules = ["storage_audit"]
require = [[{ check = "in_declared_window" }]]
pass = "close_routine"
otherwise = "now"
"#,
    )
    .unwrap_err();
    assert!(error.ends_with("window_lowers_more_than_one_step"), "{error}");
    // Version 1 overrides are refused by name.
    let error = catalogue("[playbooks]\n[[playbooks.entry]]\nid = \"listed_contact\"\nstricter_than = 1\notherwise = \"now\"\n").unwrap_err();
    assert!(error.ends_with("built_in_version_changed"), "{error}");
}

#[test]
fn the_storage_checks_answer_from_the_declared_pair_its_direction_and_count() {
    let c = catalogue(
        r#"[playbooks]
[[playbooks.storage_pair]]
name = "iscsi"
server = "192.0.2.30"
client = "192.0.2.40"
ports = [3260]
max_per_day = 3
[[playbooks.storage_pair]]
name = "nfs"
server = "192.0.2.31"
client = "192.0.2.41"
ports = [2049]
direction = "either"
max_per_day = 3
[[playbooks.schedule]]
name = "always"
between = ["192.0.2.30", "192.0.2.40"]
from = "00:00"
until = "04:00"
"#,
    )
    .unwrap();
    let inside = lab_inside();
    let mut store = Fake::default();
    let at = T - 8.0 * 3_600.0; // Friday 00:00
    let run = |e: &Map, fresh: Answer, store: &mut Fake| decide_in(&c, &inside, e, Kept::NotAgent, None, fresh, store);
    // From the server's storage port to the client: yes.
    let answer = gateway(Some("2100498"), "192.0.2.30", "192.0.2.40", 3260, 51_694, at);
    let v = run(&answer, Answer::Yes, &mut store);
    assert_eq!((v.playbook.as_str(), v.outcome), ("gateway_storage_content", Outcome::CloseRoutine));
    // Towards the server's port, which this pair does not allow: no, told now.
    let towards = gateway(Some("2100498"), "192.0.2.40", "192.0.2.30", 51_694, 3260, at);
    let v = run(&towards, Answer::Yes, &mut store);
    assert_eq!((answer_of(&v, "declared_pair"), v.outcome), ((Answer::No, "towards_server"), Outcome::Now));
    // The pair that allows either direction: yes both ways.
    let write = gateway(Some("2100498"), "192.0.2.41", "192.0.2.31", 876, 2049, at);
    assert_eq!(answer_of(&run(&write, Answer::Yes, &mut store), "declared_pair"), (Answer::Yes, "declared_pair_to_server"));
    // The client holding the storage port (the roles reversed), an undeclared pair, a
    // management port on the other end: no, told now.
    let reversed = gateway(Some("2100498"), "192.0.2.40", "192.0.2.30", 3260, 51_694, at);
    assert_eq!(answer_of(&run(&reversed, Answer::Yes, &mut store), "declared_pair"), (Answer::No, "port_not_declared"));
    let stranger = gateway(Some("2100498"), "192.0.2.30", "192.0.2.50", 3260, 51_694, at);
    let v = run(&stranger, Answer::Yes, &mut store);
    assert_eq!((answer_of(&v, "declared_pair"), v.outcome), ((Answer::No, "pair_not_declared"), Outcome::Now));
    let managed = gateway(Some("2100498"), "192.0.2.30", "192.0.2.40", 3260, 8006, at);
    assert_eq!(answer_of(&run(&managed, Answer::Yes, &mut store), "declared_pair"), (Answer::No, "management_port"));
    // A stale or unlimited gateway input: daily.
    assert_eq!(run(&answer, Answer::No, &mut store).outcome, Outcome::Daily);
    let v = run(&answer, Answer::Unknown, &mut store);
    assert_eq!((answer_of(&v, "input_fresh"), v.outcome), ((Answer::Unknown, "no_freshness_limit"), Outcome::Daily));
    // Over the pair's daily cap: daily; history too short to tell: daily.
    store.repeats.insert((RepeatKey::Ends, "192.0.2.30<>192.0.2.40".into()), (4, true));
    let v = run(&answer, Answer::Yes, &mut store);
    assert_eq!((answer_of(&v, "within_pair_cap"), v.outcome), ((Answer::No, "over_cap"), Outcome::Daily));
    store.repeats.insert((RepeatKey::Ends, "192.0.2.30<>192.0.2.40".into()), (3, false));
    assert_eq!(answer_of(&run(&answer, Answer::Yes, &mut store), "within_pair_cap"), (Answer::Unknown, "history_short"));
    store.repeats.clear();
    // A source clock ahead of the manager's: the window is unknown, so daily.
    let ahead = gateway(Some("2100498"), "192.0.2.30", "192.0.2.40", 3260, 51_694, NOW + 120.0);
    let case = Case::of(&ahead, &inside, Kept::NotAgent, None, NOW).unwrap();
    assert!(case.clock_uncertain);
    let v = run(&ahead, Answer::Yes, &mut store);
    assert_eq!((answer_of(&v, "in_declared_window"), v.outcome), ((Answer::Unknown, "clock_uncertain"), Outcome::Daily));
}

#[test]
fn ssh_guessing_is_judged_by_where_the_source_is() {
    let c = Catalogue::default();
    let inside = lab_inside();
    let mut store = Fake::default();
    let run = |src: &str, store: &mut Fake| decide_in(&c, &inside, &alert("5760", "medium", Some(src), "002"), Kept::NotAgent, None, Answer::Yes, store);
    // A client network and an admin machine: daily.
    assert_eq!(run("192.0.2.10", &mut store).outcome, Outcome::Daily);
    let v = run("192.0.2.5", &mut store);
    assert_eq!((v.outcome, answer_of(&v, "source_is_admin").0), (Outcome::Daily, Answer::Yes));
    // From outside, a server network or an untrusted network: now.
    for src in ["203.0.113.9", "192.0.2.70", "192.0.2.100"] {
        assert_eq!(run(src, &mut store).outcome, Outcome::Now, "{src}");
    }
    // An admin machine at 5 failures in 10 minutes, a client at 20: now.
    store.repeats.insert((RepeatKey::AdminSource, "192.0.2.5".into()), (5, true));
    assert_eq!(run("192.0.2.5", &mut store).outcome, Outcome::Now);
    store.repeats.insert((RepeatKey::Source, "192.0.2.10".into()), (19, true));
    assert_eq!(run("192.0.2.10", &mut store).outcome, Outcome::Daily);
    store.repeats.insert((RepeatKey::Source, "192.0.2.10".into()), (20, true));
    assert_eq!(run("192.0.2.10", &mut store).outcome, Outcome::Now);
    // No source address: daily, the checks unknown.
    let v = decide_in(&c, &inside, &alert("5760", "medium", None, "002"), Kept::NotAgent, None, Answer::Yes, &mut Fake::default());
    assert_eq!((v.outcome, answer_of(&v, "source_outside")), (Outcome::Daily, (Answer::Unknown, "no_source")));
}

#[test]
fn the_never_excused_additions_hold() {
    let c = Catalogue::default();
    let inside = lab_inside();
    let mut store = Fake { first: Some(Answer::No), ..Default::default() };
    let at = T;
    // An exploit signature: now, never excused; an unknown family: daily, never excused.
    let exploit = gateway(Some("2000005"), "203.0.113.7", "192.0.2.130", 40_000, 23, at);
    let v = decide_in(&c, &inside, &exploit, Kept::NotAgent, None, Answer::Yes, &mut store);
    assert_eq!((v.playbook.as_str(), v.outcome, v.never_excused), ("gateway_exploit", Outcome::Now, Some("exploit_signature")));
    let unknown = gateway(Some("2999999"), "192.0.2.10", "192.0.2.70", 40_000, 80, at);
    let v = decide_in(&c, &inside, &unknown, Kept::NotAgent, None, Answer::Yes, &mut store);
    assert_eq!((v.playbook.as_str(), v.outcome, v.never_excused), ("gateway_unknown_family", Outcome::Daily, Some("unknown_gateway_family")));
    // The gateway's outbound reputation and control-server signatures: the listed-contact entry.
    for sid in ["2403368", "2404300"] {
        let out = gateway(Some(sid), "192.0.2.10", "198.51.100.9", 40_000, 443, at);
        let v = decide_in(&c, &inside, &out, Kept::NotAgent, None, Answer::Yes, &mut store);
        assert_eq!((v.playbook.as_str(), v.outcome, v.never_excused), ("listed_contact", Outcome::Now, Some("outbound_listed_contact")));
        assert_eq!(answer_of(&v, "intel_listed"), (Answer::Yes, "gateway_list_signature"));
    }
    // The audit service stopped unexpectedly: never excused, now unless announced; a plain stop
    // of a defence tool: daily.
    let stop = sensor("80704", "medium", "002");
    let v = decide_in(&c, &inside, &stop, facts(false), None, Answer::Yes, &mut store);
    assert_eq!((v.playbook.as_str(), v.outcome, v.never_excused), ("defence_tool_unexpected", Outcome::Now, Some("defence_tool_stopped")));
    let v = decide_in(&c, &inside, &stop, facts(true), None, Answer::Yes, &mut store);
    assert_eq!(v.outcome, Outcome::Daily);
    let agent_stop = alert("506", "medium", None, "002");
    assert_eq!(decide_in(&c, &inside, &agent_stop, Kept::NotAgent, None, Answer::Yes, &mut store).playbook, "defence_tool_stopped");
    // A trust change: never closed even when announced.
    let trust = sensor("sg-trust-change-v1", "medium", "002");
    let v = decide_in(&c, &inside, &trust, facts(true), None, Answer::Yes, &mut store);
    assert_eq!((v.playbook.as_str(), v.outcome, v.never_excused), ("trust_change", Outcome::Daily, Some("key_or_trust_change")));
    // A unit change that touched the login modules, the preload file or keys: an announcement
    // no longer closes it.
    let rec = |path: &str| {
        let mut sys = Map::new();
        sys.insert("path".into(), path.into());
        Details::from_record(&Value::Object(obj(&[("syscheck", Value::Object(sys))])))
    };
    let unit = sensor("100766", "medium", "002");
    for (path, kind) in [
        ("/etc/pam.d/sshd", "pam_change"),
        ("/usr/lib/x86_64-linux-gnu/security/pam_extra.so", "pam_change"),
        ("/etc/ld.so.preload", "loader_preload_change"),
        ("/root/.ssh/authorized_keys", "key_or_trust_change"),
        ("/etc/sudoers.d/extra", "key_or_trust_change"),
    ] {
        let d = rec(path);
        assert_eq!(Details::from_text(&d.to_text()), Some(d.clone()), "{path}");
        let v = decide_in(&c, &inside, &unit, facts(true), Some(d), Answer::Yes, &mut store);
        assert_eq!((v.outcome, v.never_excused), (Outcome::Daily, Some(kind)), "{path}");
    }
    assert_eq!(rec("/etc/hosts").path_class, None);
    assert_eq!(rec("/etc/pam.d/../hosts").path_class, None);
    // The stored form without a class is the form an older build wrote and reads.
    assert_eq!(rec("/etc/hosts").to_text(), r#"{"cve":null,"file_change":true,"unit":null}"#);
    assert_eq!(Details::from_text(r#"{"cve":null,"file_change":true,"path_class":"other","unit":null}"#), None);
    assert_eq!(Details::from_text(r#"{"cve":null,"file_change":true,"path_class":null,"unit":null}"#), None);
}

/// One gateway class-200 detection as a gateway sends them (documentation addresses).
struct Shaped {
    sid: &'static str,
    src: &'static str,
    dst: &'static str,
    sport: u64,
    dport: u64,
    at: f64,
}

#[test]
fn the_part_6_replay_of_the_gateways_detections_ends_as_the_research_expects() {
    // Made-up detections of known shapes: "id check returned root" bursts on two storage pairs
    // (iSCSI answers, NFS writes and answers) inside their declared windows, address-list touches
    // inbound to the DMZ, ".su" lookups to the inside resolver, and single user-agent, scan and
    // peer-to-peer signatures.
    let c = catalogue(
        r#"[playbooks]
[[playbooks.storage_pair]]
name = "iscsi-backup"
server = "192.0.2.70"
client = "192.0.2.71"
ports = [3260]
max_per_day = 20
[[playbooks.storage_pair]]
name = "nfs-backup"
server = "192.0.2.72"
client = "192.0.2.73"
ports = [2049]
direction = "either"
max_per_day = 40
[[playbooks.schedule]]
name = "iscsi-verify"
between = ["192.0.2.70", "192.0.2.71"]
ports = [3260]
days = ["sun"]
from = "19:30"
until = "24:00"
owner_signed = true
job_zone = "America/Adak"
[[playbooks.schedule]]
name = "nfs-backup-tue"
between = ["192.0.2.72", "192.0.2.73"]
ports = [2049]
days = ["tue"]
from = "15:00"
until = "24:00"
owner_signed = true
[[playbooks.schedule]]
name = "nfs-backup-wed"
between = ["192.0.2.72", "192.0.2.73"]
ports = [2049]
days = ["wed"]
from = "00:00"
until = "09:30"
owner_signed = true
"#,
    )
    .unwrap();
    let inside = lab_inside();
    // T is a Friday 08:00 UTC; days and minutes from it.
    let day = |weekday_from_friday: f64, hh: f64, mm: f64| T - 8.0 * 3_600.0 + weekday_from_friday * 86_400.0 + hh * 3_600.0 + mm * 60.0;
    let (sun, tue, wed) = (2.0, 4.0, 5.0);
    let mut storage = Vec::new();
    for (hh, mm) in [(19.0, 59.0), (20.0, 36.0), (20.0, 48.0), (21.0, 0.0), (21.0, 12.0), (21.0, 25.0)] {
        storage.push(Shaped { sid: "2100498", src: "192.0.2.70", dst: "192.0.2.71", sport: 3260, dport: 51_694, at: day(sun, hh, mm) });
    }
    for (hh, mm) in [(22.0, 4.0), (22.0, 47.0), (22.0, 59.0), (23.0, 10.0), (23.0, 27.0), (23.0, 39.0)] {
        storage.push(Shaped { sid: "2100498", src: "192.0.2.70", dst: "192.0.2.71", sport: 3260, dport: 37_788, at: day(sun + 7.0, hh, mm) });
    }
    for (d, hh, mm) in [(tue, 15.0, 24.0), (tue, 16.0, 21.0), (tue, 19.0, 40.0), (tue, 20.0, 13.0), (tue, 23.0, 50.0), (wed, 0.0, 52.0), (wed, 4.0, 52.0), (wed, 8.0, 2.0), (wed, 8.0, 23.0)] {
        storage.push(Shaped { sid: "2100498", src: "192.0.2.73", dst: "192.0.2.72", sport: 876, dport: 2049, at: day(d, hh, mm) });
    }
    for (hh, mm) in [(8.0, 49.0), (9.0, 0.0), (9.0, 11.0)] {
        storage.push(Shaped { sid: "2100498", src: "192.0.2.72", dst: "192.0.2.73", sport: 2049, dport: 876, at: day(wed, hh, mm) });
    }
    assert_eq!(storage.len(), 24);
    let reputation: Vec<Shaped> = [("2403504", "203.0.113.11"), ("2403482", "203.0.113.12"), ("2403499", "203.0.113.13"), ("2403368", "203.0.113.14")]
        .into_iter()
        .map(|(sid, src)| Shaped { sid, src, dst: "192.0.2.130", sport: 40_000, dport: 8211, at: day(sun, 7.0, 46.0) })
        .collect();
    let dns: Vec<Shaped> =
        (0..8).map(|n| Shaped { sid: "2014169", src: "192.0.2.20", dst: "192.0.2.1", sport: 50_000 + n, dport: 53, at: day(tue, 19.0, 17.0) }).collect();
    let others = [
        Shaped { sid: "2008276", src: "192.0.2.21", dst: "198.51.100.40", sport: 50_100, dport: 80, at: day(sun, 15.0, 23.0) },
        Shaped { sid: "2008276", src: "192.0.2.21", dst: "198.51.100.41", sport: 50_101, dport: 80, at: day(sun, 15.0, 47.0) },
        Shaped { sid: "2008276", src: "192.0.2.22", dst: "198.51.100.42", sport: 50_102, dport: 80, at: day(sun, 17.0, 24.0) },
    ];
    let mut store = Fake { first: Some(Answer::No), ..Default::default() };
    let mut run = |s: &Shaped, shift: f64, port: Option<(u64, u64)>| {
        let (sport, dport) = port.unwrap_or((s.sport, s.dport));
        let e = gateway(Some(s.sid), s.src, s.dst, sport, dport, s.at + shift);
        decide_in(&c, &inside, &e, Kept::NotAgent, None, Answer::Yes, &mut store)
    };
    // The 24 storage detections: routine inside their windows.
    for s in &storage {
        let v = run(s, 0.0, None);
        assert_eq!((v.playbook.as_str(), v.outcome, v.never_excused), ("gateway_storage_content", Outcome::CloseRoutine, None), "{}", s.at);
    }
    // Six hours later: daily, for every one that leaves its window (all iSCSI ones, and the NFS
    // ones of Wednesday morning).
    let mut shifted_daily = 0;
    for s in &storage {
        let v = run(s, 6.0 * 3_600.0, None);
        assert_eq!(v.playbook, "gateway_storage_content");
        assert_ne!(v.outcome, Outcome::Now);
        if answer_of(&v, "in_declared_window").0 == Answer::No {
            assert_eq!(v.outcome, Outcome::Daily);
            shifted_daily += 1;
        }
    }
    assert!(shifted_daily >= 12, "{shifted_daily}");
    for s in storage.iter().filter(|s| s.sport == 3260) {
        assert_eq!(run(s, 6.0 * 3_600.0, None).outcome, Outcome::Daily);
    }
    // On the backup server's management port: not the storage entry, told now.
    let v = run(&storage[0], 0.0, Some((8007, 51_694)));
    assert_eq!((v.playbook.as_str(), v.outcome), ("gateway_content_other", Outcome::Now));
    // The address-list touches: the inbound reputation entry, daily until the summaries are read.
    for s in &reputation {
        let v = run(s, 0.0, None);
        assert_eq!((v.playbook.as_str(), v.outcome, v.never_excused), ("listed_inbound_touch", Outcome::Daily, None), "{}", s.sid);
        assert_eq!(answer_of(&v, "no_reply_seen"), (Answer::Unknown, "no_flow_summaries"));
        assert_eq!(answer_of(&v, "intel_listed").0, Answer::Yes);
    }
    // The ".su" lookups and the three user-agent ones: daily.
    for s in dns.iter().chain(others.iter()) {
        let v = run(s, 0.0, None);
        assert_eq!((v.playbook.as_str(), v.outcome, v.never_excused), ("gateway_scan_or_policy", Outcome::Daily, None), "{}", s.sid);
    }
    // The scan and peer-to-peer ones of the same weeks: daily too.
    for (sid, src, dst, dport) in [("2001219", "192.0.2.110", "192.0.2.10", 22), ("2009972", "192.0.2.1", "198.51.100.50", 4672)] {
        let v = run(&Shaped { sid, src, dst, sport: 40_000, dport, at: day(tue, 1.0, 32.0) }, 0.0, None);
        assert_eq!((v.playbook.as_str(), v.outcome), ("gateway_scan_or_policy", Outcome::Daily), "{sid}");
    }
    // Recorded unit changes close only with a matching announcement.
    let unit = sensor("100766", "medium", "002");
    let own = Some(Details { file_change: true, unit: Some("spud-flowd.service".into()), cve: None, path_class: None, ..Default::default() });
    let v = decide_in(&c, &inside, &unit, facts(true), own.clone(), Answer::Yes, &mut store);
    assert_eq!(v.outcome, Outcome::CloseRoutine);
    let v = decide_in(&c, &inside, &unit, facts(false), own, Answer::Yes, &mut store);
    assert_eq!((v.outcome, v.never_excused), (Outcome::Daily, Some("persistence_unknown_author")));
    let old = alert("100766", "high", None, "002");
    assert_eq!(decide_in(&c, &inside, &old, Kept::NotAgent, None, Answer::Yes, &mut store).outcome, Outcome::Daily);
}

#[test]
fn a_mapping_version_2_gateway_record_is_recognised_as_before() {
    // The receiver's version 2 class-200 record: the same detection and signature id as version 1.
    let fixture = spud_proto::strict::parse(
        include_bytes!("../../spud-feeds/tests/fixtures/unifi-class-200.json"),
        &spud_proto::strict::Limits::FIXTURE,
    )
    .unwrap();
    let canonical = |key: &str| {
        let text = fixture.get(key).and_then(Value::as_str).unwrap();
        spud_proto::strict::parse(text.as_bytes(), &spud_proto::strict::Limits::EVENT).unwrap().as_object().unwrap().clone()
    };
    let (v1, v2) = (canonical("canonical"), canonical("canonical_v2"));
    assert_eq!(v2.get("mapping_version"), Some(&Value::from(2)));
    let (a, b) = (
        Case::of(&v1, &inside(), Kept::NotAgent, None, NOW).unwrap(),
        Case::of(&v2, &inside(), Kept::NotAgent, None, NOW).unwrap(),
    );
    assert_eq!((a.source, a.rule, a.ips_detection), (Source::Gateway, Some("2009967"), true));
    assert_eq!((b.source, b.rule, b.ips_detection), (a.source, a.rule, a.ips_detection));
    assert_eq!((b.src, b.dst, b.src_port, b.dst_port, b.zone), (a.src, a.dst, a.src_port, a.dst_port, a.zone));
    // A newly named class is not an IPS detection: no entry can match it, as before.
    let mut admin = v1.clone();
    admin.insert("signature_id".into(), "544".into());
    admin.insert("category".into(), "admin_access".into());
    admin.insert("mapping_version".into(), 2.into());
    let case = Case::of(&admin, &inside(), Kept::NotAgent, None, NOW).unwrap();
    assert_eq!((case.rule, case.ips_detection), (None, false));
}

// ------------------------------------------------------------------- "I am away" and owner facts

fn decide_with(event: &Map, away: (Answer, &'static str), owner: &crate::owner_facts::OwnerFacts) -> Verdict {
    let c = Catalogue::default();
    let machines: BTreeSet<String> = ["002".to_owned()].into();
    let site = SiteFacts { machines: &machines, fresh: Vec::new(), away, owner };
    let case = Case::of(event, &inside(), Kept::NotAgent, None, NOW).unwrap();
    let entry = c.find(&case).unwrap();
    evaluate(entry, &case, &c, &site, &mut Fake::default())
}

#[test]
fn an_accepted_login_is_daily_and_told_now_only_while_the_owner_is_away() {
    let owner = crate::owner_facts::OwnerFacts::default();
    let login = alert("5715", "low", Some("192.0.2.10"), "002");
    let here = decide_with(&login, NOT_AWAY, &owner);
    assert_eq!((here.playbook.as_str(), here.outcome, here.escalated), ("login_accepted", Outcome::Daily, None));
    assert_eq!(answer_of(&here, "owner_away"), (Answer::No, "owner_here"));
    let away = decide_with(&login, (Answer::Yes, "owner_away"), &owner);
    assert_eq!((away.outcome, away.escalated.map(|e| e.0.code())), (Outcome::Now, Some("owner_away")));
    // A note that can not be read raises nothing.
    let unreadable = decide_with(&login, (Answer::Unknown, "away_note_unreadable"), &owner);
    assert_eq!(unreadable.outcome, Outcome::Daily);
    // Away raises nothing it is not asked by: a guessing source from an admin machine stays daily.
    let guess = alert("5760", "medium", Some("192.0.2.10"), "002");
    assert_eq!(decide_with(&guess, (Answer::Yes, "owner_away"), &owner).outcome, decide_with(&guess, NOT_AWAY, &owner).outcome);
    // Without a fact sheet the owner's facts answer unknown; with one, yes or no.
    assert_eq!(answer_of(&here, "vpn_peer_known"), (Answer::Unknown, "no_peer_list"));
    assert_eq!(answer_of(&here, "key_only_machine"), (Answer::Unknown, "no_key_only_list"));
    let sheet: crate::owner_facts::OwnerFactsSection = toml::from_str(
        "[[key_only]]\nmachine = \"002\"\naccounts = [\"*\"]\n[[vpn_peer]]\nname = \"phone\"\naddress = \"198.51.100.140\"\n",
    )
    .unwrap();
    let sheet = sheet.validate().unwrap();
    let with = decide_with(&login, NOT_AWAY, &sheet);
    assert_eq!(answer_of(&with, "vpn_peer_known"), (Answer::No, "not_declared_peer"));
    assert_eq!(answer_of(&with, "key_only_machine"), (Answer::Yes, "key_only"));
    let peer = decide_with(&alert("5715", "low", Some("198.51.100.140"), "002"), NOT_AWAY, &sheet);
    assert_eq!(answer_of(&peer, "vpn_peer_known"), (Answer::Yes, "declared_peer"));
}

#[test]
fn away_may_only_raise_in_a_site_entry() {
    for (text, ok) in [
        ("escalate = [{ check = \"owner_away\", answer = \"yes\" }]", true),
        ("inform = [{ check = \"owner_away\" }]", true),
        ("escalate = [{ check = \"owner_away\", answer = \"no\" }]", false),
        ("require = [[{ check = \"owner_away\" }]]", false),
    ] {
        let site = format!("[playbooks]\n[[playbooks.entry]]\nid = \"defence_tool_stopped\"\nstricter_than = 2\n{text}\n");
        match catalogue(&site) {
            Ok(_) => assert!(ok, "{text}"),
            Err(e) => assert!(!ok && e.ends_with("owner_away_lowers"), "{text}: {e}"),
        }
    }
}

// ------------------------------------------------------------------------------- proposals

#[test]
fn an_edge_play_told_now_about_the_game_service_proposes_pausing_its_forward_and_nothing_else_does() {
    let c = catalogue(
        "[playbooks]\nopen_services = [\"192.0.2.10:25565/tcp\", \"192.0.2.10:443/tcp\"]\n\
         game_service = \"192.0.2.10:25565/tcp\"\none_tap = [\"pause_game_forward\"]\n",
    )
    .unwrap();
    let mut store = Fake::default();
    let verdict_and_proposal = |event: &Map, store: &mut Fake| {
        let v = decide(&c, event, Kept::NotAgent, None, store).unwrap();
        let case = Case::of(event, &inside(), Kept::NotAgent, None, NOW).unwrap();
        let entry = c.find(&case).unwrap();
        (v.outcome, edge_proposal(entry, &case, v.outcome, &c))
    };
    // An exploit signature from outside to the game port: told now, pause proposed, one tap.
    let exploit = gateway(Some("2000005"), "203.0.113.9", "192.0.2.10", 40_000, 25_565, T);
    let (outcome, proposal) = verdict_and_proposal(&exploit, &mut store);
    assert_eq!(outcome, Outcome::Now);
    let p = proposal.unwrap();
    assert_eq!((p.kind, p.target.as_str(), p.approval), ("pause_game_forward", "service:192.0.2.10:25565/tcp", "one_tap"));
    assert_eq!(proposal_words(p.kind), "pause the port forward of the declared game service");
    // The same signature to another open service, and a scan of the game port (daily): none.
    let other = gateway(Some("2000005"), "203.0.113.9", "192.0.2.10", 40_000, 443, T);
    assert_eq!(verdict_and_proposal(&other, &mut store).1, None);
    let scan = gateway(Some("2001219"), "203.0.113.9", "192.0.2.10", 40_000, 25_565, T);
    let (outcome, proposal) = verdict_and_proposal(&scan, &mut store);
    assert_eq!((outcome, proposal), (Outcome::Daily, None));
    // Without the one-tap key the owner is asked; without a game service nothing is proposed.
    let asks = catalogue("[playbooks]\nopen_services = [\"192.0.2.10:25565/tcp\"]\ngame_service = \"192.0.2.10:25565/tcp\"\n").unwrap();
    let case = Case::of(&exploit, &inside(), Kept::NotAgent, None, NOW).unwrap();
    assert_eq!(edge_proposal(asks.find(&case).unwrap(), &case, Outcome::Now, &asks).unwrap().approval, "owner_asks");
    let none = Catalogue::default();
    assert_eq!(edge_proposal(none.find(&case).unwrap(), &case, Outcome::Now, &none), None);
    // The game service must be declared open, and only a known kind may be one tap.
    assert!(catalogue("[playbooks]\ngame_service = \"192.0.2.10:25565/tcp\"\n").unwrap_err().ends_with("not_an_open_service"));
    assert!(catalogue("[playbooks]\none_tap = [\"protect_backups_before_evidence\"]\n").unwrap_err().ends_with("one_tap: invalid"));
    // The digest of a catalogue without the two keys is unchanged by them existing.
    assert_eq!(Catalogue::default().sha256, catalogue("[playbooks]\n").unwrap().sha256);
    assert_ne!(asks.sha256, catalogue("[playbooks]\nopen_services = [\"192.0.2.10:25565/tcp\"]\n").unwrap().sha256);
}

#[test]
fn a_case_on_a_protected_machine_proposes_protecting_the_backups_from_before_its_evidence() {
    let c = Catalogue::default();
    let protected: BTreeSet<String> = ["021".to_owned()].into();
    let on_protected = alert("5715", "low", Some("192.0.2.10"), "021");
    let case = Case::of(&on_protected, &inside(), Kept::NotAgent, None, NOW).unwrap();
    let p = start_proposal(&case, &protected, &c, NOW).unwrap();
    assert_eq!((p.kind, p.target.as_str(), p.before, p.approval), ("protect_backups_before_evidence", "machine:021", Some(T), "owner_asks"));
    // A machine not marked protected: nothing.
    let elsewhere = alert("5715", "low", Some("192.0.2.10"), "002");
    let case = Case::of(&elsewhere, &inside(), Kept::NotAgent, None, NOW).unwrap();
    assert_eq!(start_proposal(&case, &protected, &c, NOW), None);
}

#[test]
fn listed_inbound_touch_escalates_on_flow_reply_and_closes_only_on_complete_no_reply() {
    let c = catalogue(
        "[playbooks]\nopen_services = [\"192.0.2.10:8211/udp\"]\ngame_service = \"192.0.2.10:8211/udp\"\n\
         one_tap = [\"pause_game_forward\"]\n",
    )
    .unwrap();
    let mut touch = gateway(Some("2403496"), "198.51.100.62", "192.0.2.10", 53_643, 8_211, T);
    touch.insert("transport".into(), "udp".into());

    // 1. Flow summaries show the host actually replied (and 2 inbound touches) -> escalates to Now
    //    and proposes pausing the declared game port forward.
    let mut replied = Fake {
        first: Some(Answer::No),
        flow_obs: Some(crate::flow_reply::FlowPairObservation {
            inbound_flows: 2,
            reply_flows: 2,
            reply_packets: 2,
            reply_bytes: 100,
            covering_slots: 2,
            complete_coverage: true,
        }),
        ..Fake::default()
    };
    let v = decide(&c, &touch, Kept::NotAgent, None, &mut replied).unwrap();
    assert_eq!((v.playbook.as_str(), v.outcome), ("listed_inbound_touch", Outcome::Now));
    assert_eq!(answer_of(&v, "no_reply_seen"), (Answer::No, "flow_reply_seen"));
    assert_eq!(answer_of(&v, "inbound_single_touch"), (Answer::No, "flow_multiple_touches"));
    let case = Case::of(&touch, &inside(), Kept::NotAgent, None, NOW).unwrap();
    let p = edge_proposal(c.find(&case).unwrap(), &case, v.outcome, &c).unwrap();
    assert_eq!((p.kind, p.target.as_str(), p.approval), ("pause_game_forward", "service:192.0.2.10:8211/udp", "one_tap"));

    // 2. Complete, non-overflowed flow slot confirms single inbound touch and zero reply -> routine close.
    let mut clean = Fake {
        first: Some(Answer::No),
        flow_obs: Some(crate::flow_reply::FlowPairObservation {
            inbound_flows: 1,
            reply_flows: 0,
            reply_packets: 0,
            reply_bytes: 0,
            covering_slots: 1,
            complete_coverage: true,
        }),
        ..Fake::default()
    };
    let v = decide(&c, &touch, Kept::NotAgent, None, &mut clean).unwrap();
    assert_eq!((v.playbook.as_str(), v.outcome), ("listed_inbound_touch", Outcome::CloseRoutine));
    assert_eq!(answer_of(&v, "no_reply_seen"), (Answer::Yes, "flow_no_reply_verified"));
    assert_eq!(answer_of(&v, "inbound_single_touch"), (Answer::Yes, "flow_single_touch_verified"));

    // 3. Incomplete flow slot with zero reply stays fail-closed Daily (never falsely closes routine).
    let mut incomplete = Fake {
        first: Some(Answer::No),
        flow_obs: Some(crate::flow_reply::FlowPairObservation {
            inbound_flows: 1,
            reply_flows: 0,
            reply_packets: 0,
            reply_bytes: 0,
            covering_slots: 1,
            complete_coverage: false,
        }),
        ..Fake::default()
    };
    let v = decide(&c, &touch, Kept::NotAgent, None, &mut incomplete).unwrap();
    assert_eq!((v.playbook.as_str(), v.outcome), ("listed_inbound_touch", Outcome::Daily));
    assert_eq!(answer_of(&v, "no_reply_seen"), (Answer::Unknown, "flow_coverage_incomplete"));
    assert_eq!(answer_of(&v, "inbound_single_touch"), (Answer::Unknown, "flow_coverage_incomplete"));
}
