//! The console's further requests, each checked and carried out, or refused with nothing
//! changed: a custom pack (content-addressed, owner-only, as strict as the compiled playbooks),
//! quiet hours (never silencing a critical alert), line 3's choice (advisory only), an away period
//! and a maintenance window (bounded, through the owner's announcements), and a routine draft
//! (kept for an admin, never applied). Every value is in the console's one wire format
//! ([`OwnerRequest`]); nothing else is read. Everything is made up.
use super::*;
use spud_console::admin::{AdminAuth, Method};
use spud_proto::digest::Sha256Hex;
use std::fs;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::PathBuf;

const T0: i64 = 1_800_000_300;

const PACK: &str = r#"schema = "spudguard.custom-playbooks.v1"
pack_name = "Example site"
pack_version = 3

[[overrides]]
scenario_code = "external_brute_force_no_success"
severity_floor = "high"
line4_yolo_mode = "human_approval_required"
"#;

/// A pack that names a scenario no compiled playbook has: not as strict as the compiled ones.
const UNSAFE_PACK: &str = r#"schema = "spudguard.custom-playbooks.v1"
pack_name = "Example site"
pack_version = 4

[[overrides]]
scenario_code = "no_such_scenario"
enabled = true
"#;

/// Off, in the console's words: the compiled playbooks alone; no quiet hours; back; over.
const PACK_OFF: &str = r#"{"enabled":false}"#;
const ON_FALSE: &str = r#"{"on":false}"#;
/// Line 3 on the site's own second model.
const SECOND_MODEL: &str = r#"{"kind":"second_model"}"#;

const URL: &str = "https://agent.example.org/hook";

struct World {
    _dir: tempfile::TempDir,
    state: PathBuf,
    keys: PathBuf,
    seq: u64,
}

fn private_dir(path: &Path) {
    fs::create_dir(path).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o700)).unwrap();
}

fn private_file(path: &Path, bytes: &[u8]) {
    fs::write(path, bytes).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o600)).unwrap();
}

fn all_on(keys: &Path) -> ConsoleChangesSection {
    ConsoleChangesSection {
        inbox: Some("/example/console-changes.sqlite".into()),
        model_keys_dir: Some(keys.to_owned()),
        allow_playbook_packs: true,
        allow_quiet_hours: true,
        allow_line3_agent: true,
        allow_ops_announcements: true,
        allow_routine_drafts: true,
        ..Default::default()
    }
}

fn code(request: OwnerRequest) -> String {
    request.code().unwrap()
}

fn pack(sha: &str, name: &str) -> String {
    code(OwnerRequest::PlaybookPack(Some((sha.into(), name.into()))))
}

fn quiet(start: u16, end: u16, wake_on_high: bool) -> String {
    code(OwnerRequest::Quiet(Some(QuietHours { start, end, wake_on_high })))
}

/// 22:00 to 07:00 UTC, a high alert still wakes.
fn night() -> String {
    quiet(1320, 420, true)
}

fn away(hours: u32, note: &str) -> String {
    code(OwnerRequest::Away(Some((hours, note.into()))))
}

fn maintenance(minutes: u32, machine: &str, note: &str) -> String {
    code(OwnerRequest::Maintenance(Some((minutes, machine.into(), note.into()))))
}

fn case(n: u8) -> String {
    format!("evt-{}", format!("{n:02x}").repeat(32))
}

fn draft(case: &str, note: &str) -> String {
    code(OwnerRequest::RoutineDraft { case: case.into(), note: note.into() })
}

fn agent_of(connector: Connector, auth: AgentAuth, sha: Option<&str>, per_hour: u32) -> ExternalAgent {
    ExternalAgent { connector, url: URL.into(), auth, secret_sha256: sha.map(str::to_owned), per_hour }
}

fn agent(sha: &str, per_hour: u32) -> String {
    code(OwnerRequest::Line3(Line3Target::External(agent_of(Connector::OpenClaw, AgentAuth::Hmac, Some(sha), per_hour))))
}

fn digest_of(secret_file: &Path) -> String {
    secret_digest(secret_file).unwrap()
}

/// The site names one machine.
fn nas_a(machine: &str) -> Option<String> {
    (machine == "nas-a").then(|| "002".to_owned())
}

/// Looks nothing up.
fn nothing(_: &str) -> Option<(String, String)> {
    None
}

impl World {
    fn new() -> Self {
        let dir = tempfile::Builder::new().permissions(fs::Permissions::from_mode(0o700)).tempdir().unwrap();
        let state = dir.path().join("shadow-manager-test");
        private_dir(&state);
        fs::write(state.join("SHADOW-LIVE"), "").unwrap();
        let keys = dir.path().join("model-keys");
        private_dir(&keys);
        World { _dir: dir, state, keys, seq: 0 }
    }

    /// A pack file as the console would put it: named by its content's sha256.
    fn pack(&self, text: &str) -> String {
        let sha = sha256_of(text.as_bytes());
        private_file(&self.keys.join(format!("playbook-{sha}.toml")), text.as_bytes());
        sha
    }

    /// An agent's secret as the console would put it.
    fn secret(&self, secret: &str) -> PathBuf {
        let path = self.keys.join(format!("line3-{}.key", sha256_of(secret.as_bytes())));
        private_file(&path, secret.as_bytes());
        path
    }

    fn request(&mut self, setting: &str, old: &str, new: &str, unlocked: bool) -> ChainedChange {
        self.seq += 1;
        ChainedChange {
            seq: self.seq,
            at: T0,
            actor: "operator".into(),
            setting: setting.into(),
            old_value: old.into(),
            new_value: new.into(),
            admin_auth: unlocked.then_some(AdminAuth { method: Method::AdminKey, unlocked_at: T0 - 10, expires: T0 + 600, unlock_id: spud_console::admin::SAMPLE_UNLOCK_ID.into(), signed_in_at: T0 - 10 }),
            hash: Sha256Hex::zero(),
        }
    }

    fn context<'a>(&'a self, section: &'a ConsoleChangesSection, facts: &'a dyn Fn(&str) -> Option<(String, String)>) -> Context<'a> {
        Context {
            section,
            state: &self.state,
            line2_model: Some("qwen3-27b".into()),
            now: T0 as f64,
            revoked: false,
            case_facts: facts,
            machine_asset: &nas_a,
        }
    }

    fn take(&mut self, ext: &mut Extensions, section: &ConsoleChangesSection, setting: &str, old: &str, new: &str, unlocked: bool) -> Result<&'static str, &'static str> {
        self.take_with(ext, section, &nothing, setting, old, new, unlocked)
    }

    #[allow(clippy::too_many_arguments)]
    fn take_with(
        &mut self,
        ext: &mut Extensions,
        section: &ConsoleChangesSection,
        facts: &dyn Fn(&str) -> Option<(String, String)>,
        setting: &str,
        old: &str,
        new: &str,
        unlocked: bool,
    ) -> Result<&'static str, &'static str> {
        let request = self.request(setting, old, new, unlocked);
        ext.take(&self.context(section, facts), &request)
    }
}

#[test]
fn every_request_is_refused_while_its_switch_is_off() {
    let mut w = World::new();
    let off = ConsoleChangesSection { inbox: Some("/example/inbox".into()), model_keys_dir: Some(w.keys.clone()), ..Default::default() };
    let sha = w.pack(PACK);
    let secret = w.secret("an-example-secret-0123456789");
    let mut ext = Extensions::default();
    for (setting, new, why) in [
        (CUSTOM_PACK, pack(&sha, "Example site"), "playbook_packs_off"),
        (QUIET_HOURS, night(), "quiet_hours_off"),
        (LINE3_AGENT, agent(&digest_of(&secret), 10), "line3_agent_off"),
        (AWAY_MODE, away(1, "travel"), "ops_announcements_off"),
        (MAINTENANCE_WINDOW, maintenance(60, "", "disk swap"), "ops_announcements_off"),
        (ROUTINE_DRAFT, draft(&case(1), "nightly job"), "routine_drafts_off"),
    ] {
        assert_eq!(w.take(&mut ext, &off, setting, NOT_SET, &new, true), Err(why), "{setting}");
    }
    assert_eq!(w.take(&mut ext, &off, "ops.something_else", NOT_SET, "x", true), Err("not_allowed"));
    // Nothing was written.
    for file in [FILE, DRAFTS_FILE, crate::announce_away::FILE, crate::announce_settings::FILE] {
        assert!(!w.state.join(file).exists(), "{file}");
    }
    // A site file without the switches reads them as off.
    let site = crate::site::SiteConfig::from_toml_str("schema=1\n[console_changes]\ninbox=\"/example/inbox\"\n").unwrap();
    let section = site.console_changes();
    assert!(!(section.allow_playbook_packs
        || section.allow_quiet_hours
        || section.allow_line3_agent
        || section.allow_ops_announcements
        || section.allow_routine_drafts
        || section.allow_console_exports_and_verify));
    // And a switch needs the inbox.
    let text = "schema=1\n[console_changes]\nallow_quiet_hours=true\n";
    assert!(crate::site::SiteConfig::from_toml_str(text).is_err());
    let text = "schema=1\n[console_changes]\nallow_console_exports_and_verify=true\n";
    assert!(crate::site::SiteConfig::from_toml_str(text).is_ok());
}

#[test]
fn only_the_consoles_own_words_are_read_and_its_off_words_too() {
    let mut w = World::new();
    let section = all_on(&w.keys);
    let mut ext = Extensions::default();
    // The value written another way (reordered, spaced, an old shape, another setting's value):
    // not read, and nothing is changed.
    let reordered = r#"{"wake_on_high":true,"start":"22:00","on":true,"end":"07:00"}"#;
    let spaced = night().replace(',', ", ");
    let old_shape = r#"{"enabled":true,"start_utc_minute":1320,"end_utc_minute":420,"wake_on_high":true,"wake_on_critical":true}"#;
    for value in [reordered, spaced.as_str(), old_shape, PACK_OFF, SECOND_MODEL, "", "null", "[]"] {
        assert_eq!(w.take(&mut ext, &section, QUIET_HOURS, NOT_SET, value, true), Err("invalid"), "{value}");
    }
    assert!(!w.state.join(FILE).exists() && ext.state().is_empty());
    // Asking for "off" with nothing in force is no change, as it is in the console.
    for (setting, off) in [(CUSTOM_PACK, PACK_OFF), (QUIET_HOURS, ON_FALSE), (LINE3_AGENT, SECOND_MODEL)] {
        assert_eq!(ext.current_code(setting).as_deref(), Some(NOT_SET), "{setting}");
        assert_eq!(off_code(setting).as_deref(), Some(off), "{setting}");
        assert_eq!(w.take(&mut ext, &section, setting, NOT_SET, off, true), Err("stale"), "{setting}");
    }
    // The settings that only add have no value in force.
    for setting in [AWAY_MODE, MAINTENANCE_WINDOW, ROUTINE_DRAFT] {
        assert_eq!((ext.current_code(setting), off_code(setting)), (None, None), "{setting}");
    }
}

#[test]
fn a_custom_pack_is_taken_only_whole_content_addressed_and_as_strict_as_the_compiled_playbooks() {
    let mut w = World::new();
    let section = all_on(&w.keys);
    let mut ext = Extensions::default();
    let sha = w.pack(PACK);
    let asked = pack(&sha, "Example site");
    // An admin unlock is needed.
    assert_eq!(w.take(&mut ext, &section, CUSTOM_PACK, NOT_SET, &asked, false), Err("admin_unlock_required"));
    assert_eq!(w.take(&mut ext, &section, CUSTOM_PACK, NOT_SET, &asked, true), Ok("custom_pack"));
    let in_force = ext.state().custom_pack.clone().unwrap();
    assert_eq!((in_force.sha256.as_str(), in_force.pack_name.as_str(), in_force.pack_version), (sha.as_str(), "Example site", 3));
    assert_eq!(ext.playbooks().unwrap().pack_version(), 3);
    assert_eq!(read_state(&w.state).unwrap().unwrap().custom_pack, Some(in_force));
    assert_eq!(fs::metadata(w.state.join(FILE)).unwrap().permissions().mode() & 0o777, 0o600);
    // The value in force is named as the console named it.
    assert_eq!(ext.current_code(CUSTOM_PACK).as_deref(), Some(asked.as_str()));
    // The old value must be the pack in force.
    let other = w.pack(&PACK.replace("pack_version = 3", "pack_version = 5"));
    assert_eq!(w.take(&mut ext, &section, CUSTOM_PACK, NOT_SET, &pack(&other, "Example site"), true), Err("stale"));
    // The same pack again is no change.
    assert_eq!(w.take(&mut ext, &section, CUSTOM_PACK, &asked, &asked, true), Err("stale"));
    // A pack whose name is not the one the console checked and showed.
    assert_eq!(w.take(&mut ext, &section, CUSTOM_PACK, &asked, &pack(&other, "Another site"), true), Err("custom_pack_name_mismatch"));

    // A file whose content is not the one its name says.
    let forged = "f".repeat(64);
    private_file(&w.keys.join(format!("playbook-{forged}.toml")), PACK.as_bytes());
    assert_eq!(w.take(&mut ext, &section, CUSTOM_PACK, &asked, &pack(&forged, "Example site"), true), Err("custom_pack_digest_mismatch"));
    // A pack that is not as strict as the compiled playbooks: refused whole.
    let unsafe_sha = w.pack(UNSAFE_PACK);
    assert_eq!(w.take(&mut ext, &section, CUSTOM_PACK, &asked, &pack(&unsafe_sha, "Example site"), true), Err("custom_pack_unsafe"));
    // Not a pack, too large, missing, not a digest.
    let junk = w.pack("not = [a pack");
    assert_eq!(w.take(&mut ext, &section, CUSTOM_PACK, &asked, &pack(&junk, "Example site"), true), Err("pack_invalid"));
    let big = format!("{PACK}# {}\n", "x".repeat(MAX_CUSTOM_PLAYBOOK_BYTES));
    let big_sha = w.pack(&big);
    assert_eq!(w.take(&mut ext, &section, CUSTOM_PACK, &asked, &pack(&big_sha, "Example site"), true), Err("custom_pack_too_large"));
    assert_eq!(w.take(&mut ext, &section, CUSTOM_PACK, &asked, &pack(&"0".repeat(64), "Example site"), true), Err("custom_pack_missing"));
    let traversal = asked.replace(&sha, "../etc/passwd");
    assert_eq!(w.take(&mut ext, &section, CUSTOM_PACK, &asked, &traversal, true), Err("invalid"));
    // Others may read it, or it is a link: refused.
    let wide = PACK.replace("pack_version = 3", "pack_version = 6");
    let wide_sha = w.pack(&wide);
    fs::set_permissions(w.keys.join(format!("playbook-{wide_sha}.toml")), fs::Permissions::from_mode(0o644)).unwrap();
    assert_eq!(w.take(&mut ext, &section, CUSTOM_PACK, &asked, &pack(&wide_sha, "Example site"), true), Err("custom_pack_not_private"));
    let linked = PACK.replace("pack_version = 3", "pack_version = 7");
    let linked_sha = sha256_of(linked.as_bytes());
    let elsewhere = w.state.join("elsewhere.toml");
    private_file(&elsewhere, linked.as_bytes());
    symlink(&elsewhere, w.keys.join(format!("playbook-{linked_sha}.toml"))).unwrap();
    assert_eq!(w.take(&mut ext, &section, CUSTOM_PACK, &asked, &pack(&linked_sha, "Example site"), true), Err("custom_pack_not_private"));
    // Every refusal left the pack in force as it was.
    assert_eq!(ext.state().custom_pack.as_ref().unwrap().sha256, sha);
    assert_eq!(read_state(&w.state).unwrap().unwrap().custom_pack.unwrap().sha256, sha);
    // And "off" takes it out.
    assert_eq!(w.take(&mut ext, &section, CUSTOM_PACK, &asked, PACK_OFF, true), Ok("custom_pack"));
    assert!(ext.playbooks().is_none() && ext.state().custom_pack.is_none());
    assert_eq!(ext.current_code(CUSTOM_PACK).as_deref(), Some(NOT_SET));
}

#[test]
fn quiet_hours_never_silence_a_critical_alert() {
    let mut w = World::new();
    let section = all_on(&w.keys);
    let mut ext = Extensions::default();
    // The console cannot ask for quiet hours that silence a critical alert: there is no word for
    // it, a value that tries is not read, and what it asks for always wakes on one.
    let silent = night().replace(r#""wake_on_high":true"#, r#""wake_on_critical":false,"wake_on_high":true"#);
    assert_eq!(w.take(&mut ext, &section, QUIET_HOURS, NOT_SET, &silent, true), Err("invalid"));
    let asked = quiet_config(&QuietHours { start: 1320, end: 420, wake_on_high: false });
    assert!(asked.enabled && asked.wake_on_critical);
    let never = QuietHoursConfig { wake_on_critical: false, ..asked };
    assert_eq!(never.validate().unwrap_err().code(), "quiet_hours_cannot_silence_critical");
    assert_eq!(quiet_code(&never), None);
    // An empty window: not a value the console writes, and not a window.
    let empty = quiet(60, 120, true).replace("02:00", "01:00");
    assert_eq!(w.take(&mut ext, &section, QUIET_HOURS, NOT_SET, &empty, true), Err("invalid"));
    let empty = QuietHoursConfig { start_utc_minute: 60, end_utc_minute: 60, ..asked };
    assert_eq!(empty.validate().unwrap_err().code(), "quiet_hours_empty_window");
    assert_eq!(w.take(&mut ext, &section, QUIET_HOURS, NOT_SET, r#"{"enabled":true,"snooze":1}"#, true), Err("invalid"));
    assert!(ext.quiet_hours().is_none());
    assert_eq!(w.take(&mut ext, &section, QUIET_HOURS, NOT_SET, &night(), true), Ok("quiet_hours"));
    let cfg = *ext.quiet_hours().unwrap();
    assert!(cfg.wake_on_critical && cfg.enabled);
    assert_eq!((cfg.start_utc_minute, cfg.end_utc_minute, cfg.wake_on_high), (1320, 420, true));
    // In the live path, a critical alert inside the window still goes at once.
    let inside = 1_799_971_200 + 23 * 3600;
    let decide = |severity| crate::live::quiet::decide(Some(&cfg), inside, severity, crate::live::quiet::AlertClass::Case);
    assert_eq!(decide(spud_proto::types::Severity::Critical), spud_notify::quiet_hours::QuietDecision::DeliverNow);
    assert_ne!(decide(spud_proto::types::Severity::Medium), spud_notify::quiet_hours::QuietDecision::DeliverNow);
    // The old value of a replacement is the code of the one in force.
    let current = ext.current_code(QUIET_HOURS).unwrap();
    assert_eq!(current, night());
    assert_eq!(w.take(&mut ext, &section, QUIET_HOURS, NOT_SET, ON_FALSE, true), Err("stale"));
    assert_eq!(w.take(&mut ext, &section, QUIET_HOURS, &current, ON_FALSE, true), Ok("quiet_hours"));
    assert!(ext.quiet_hours().is_none());
}

#[test]
fn line3_is_an_agent_with_a_content_addressed_secret_or_the_sites_own_and_never_acts() {
    let mut w = World::new();
    let section = all_on(&w.keys);
    let mut ext = Extensions::default();
    // A model of line 2's family is never line 3 (the console only names the site's own).
    let same = Line3TargetMode::DistinctFamilyModel { model_id: "qwq-32b".into(), family: "qwen".into() };
    assert_eq!(check_line3(&same, Some("qwen3-27b"), None), Err("line3_same_model_family"));

    let secret = w.secret("an-example-secret-0123456789");
    let sha = digest_of(&secret);
    let config = |per_hour: u32| agent_config(&agent_of(Connector::OpenClaw, AgentAuth::Hmac, Some(&sha), per_hour), &w.keys).unwrap();
    let with = |change: &dyn Fn(&mut ExternalAgentConfig)| {
        let mut c = config(10);
        change(&mut c);
        check_line3(&Line3TargetMode::ExternalAgentWebhook(c), None, Some(&w.keys))
    };
    // A cloud's metadata server, plain HTTP across a network, too many an hour, a secret outside
    // the console's directory: the console writes none of them, and none passes here.
    assert_eq!(with(&|c| c.url = "https://169.254.169.254/hook".into()), Err("invalid_escalation_url"));
    assert_eq!(with(&|c| c.url = "http://192.0.2.10/hook".into()), Err("escalation_url_plain_http"));
    assert!(with(&|c| c.max_per_hour = 601).is_err());
    assert_eq!(
        with(&|c| c.auth = ExternalAgentAuth::HmacSha256 { secret_file: "/etc/agent.key".into() }),
        Err("line3_secret_not_content_addressed")
    );
    let good = agent(&sha, 10);
    for value in [
        good.replace(URL, "https://169.254.169.254/hook"),
        good.replace(URL, "http://192.0.2.10/hook"),
        good.replace(r#""per_hour":10"#, r#""per_hour":601"#),
        // Authority asked for is not read at all.
        good.replace(r#""execution_authority":"none""#, r#""execution_authority":"full""#),
        good.replace(r#""execution_authority":"none","#, ""),
    ] {
        assert_eq!(w.take(&mut ext, &section, LINE3_AGENT, NOT_SET, &value, true), Err("invalid"), "{value}");
    }
    // A secret that is not there, one whose content is not its name, and none at all.
    assert_eq!(w.take(&mut ext, &section, LINE3_AGENT, NOT_SET, &agent(&"a".repeat(64), 10), true), Err("line3_secret_not_private"));
    let forged = w.keys.join(format!("line3-{}.key", "b".repeat(64)));
    private_file(&forged, b"another-example-secret-0123456789");
    assert_eq!(w.take(&mut ext, &section, LINE3_AGENT, NOT_SET, &agent(&"b".repeat(64), 10), true), Err("line3_secret_digest_mismatch"));
    for auth in [AgentAuth::Bearer, AgentAuth::Hmac] {
        let none = code(OwnerRequest::Line3(Line3Target::External(agent_of(Connector::Webhook, auth, None, 10))));
        assert_eq!(w.take(&mut ext, &section, LINE3_AGENT, NOT_SET, &none, true), Err("line3_secret_missing"));
    }
    assert!(ext.line3_agent().is_none() && !w.state.join(FILE).exists());

    let asked = agent(&sha, 600);
    assert_eq!(w.take(&mut ext, &section, LINE3_AGENT, NOT_SET, &asked, true), Ok("line3_agent"));
    let Some(Line3TargetMode::ExternalAgentWebhook(c)) = ext.line3_agent() else { panic!("an agent") };
    assert_eq!(c.max_per_hour, 600);
    assert_eq!((c.kind, c.url.as_str(), c.ca_file.clone()), (ExternalAgentKind::Openclaw, URL, None));
    assert_eq!(c.auth, ExternalAgentAuth::HmacSha256 { secret_file: secret.clone() });
    assert_eq!(ext.current_code(LINE3_AGENT).as_deref(), Some(asked.as_str()));
    // Kept as advice only, and no secret is in what is kept or shown.
    let kept = fs::read_to_string(w.state.join(FILE)).unwrap();
    assert!(kept.contains("\"execution_authority\":\"none\"") && !kept.contains("an-example-secret"));
    let health = ext.health().unwrap().to_string();
    assert!(health.contains("external_agent_webhook") && !health.contains("an-example-secret") && !health.contains("line3-"));
    // Back to the site's own: the agent is put away.
    assert_eq!(w.take(&mut ext, &section, LINE3_AGENT, &asked, SECOND_MODEL, true), Ok("line3_agent"));
    assert!(ext.line3_agent().is_none());
    // A file that claims authority is not read.
    private_file(&w.state.join(FILE), kept.replace("\"execution_authority\":\"none\"", "\"execution_authority\":\"full\"").as_bytes());
    assert_eq!(read_state(&w.state).unwrap_err().code(), "console_extensions_invalid");
}

/// An agent reached over an SSH tunnel on the manager's own machine
/// (`http://127.0.0.1:<port>`, as the manager's escalation takes it): asked from the console,
/// taken, and in force again at the next start, never left out there. Plain HTTP to any other
/// host, or to 127.0.0.1 without a port, is still refused by the console's words and here.
#[test]
fn an_agent_over_a_loopback_tunnel_is_taken_and_kept_at_start() {
    const TUNNEL: &str = "http://127.0.0.1:18787/api/plugins/spudguard-line3/escalate";
    let mut w = World::new();
    let section = all_on(&w.keys);
    let mut ext = Extensions::default();
    let secret = w.secret("an-example-secret-0123456789");
    let sha = digest_of(&secret);
    let asked = agent(&sha, 10).replace(URL, TUNNEL);
    assert!(spud_console::owner_requests::is_agent_url(TUNNEL));
    assert!(matches!(OwnerRequest::parse(LINE3_AGENT, &asked), Some(OwnerRequest::Line3(Line3Target::External(a))) if a.url == TUNNEL));
    assert_eq!(w.take(&mut ext, &section, LINE3_AGENT, NOT_SET, &asked, true), Ok("line3_agent"));
    let Some(Line3TargetMode::ExternalAgentWebhook(c)) = ext.line3_agent() else { panic!("an agent") };
    assert_eq!((c.kind, c.url.as_str()), (ExternalAgentKind::Openclaw, TUNNEL));
    let reopened = Extensions::open(&section, &w.state, None);
    assert!(ignored_of(&reopened).is_empty(), "{:?}", ignored_of(&reopened));
    assert_eq!(reopened.line3_agent(), ext.line3_agent());
    assert_eq!(reopened.current_code(LINE3_AGENT).as_deref(), Some(asked.as_str()));
    let told = in_force_for_console(&w.state, &ignored_of(&reopened)).unwrap();
    assert!(told.contains(&(LINE3_AGENT, asked.clone())), "{told:?}");
    // Plain HTTP anywhere else: no word of the console's, so never taken.
    let mut ext = Extensions::default();
    for other in [
        "http://127.0.0.1/escalate",
        "http://127.0.0.2:8787/escalate",
        "http://localhost:8787/escalate",
        "http://192.0.2.10:8787/escalate",
        "http://169.254.169.254:80/latest",
        "http://example.com/escalate",
    ] {
        assert!(!spud_console::owner_requests::is_agent_url(other), "{other}");
        let value = agent(&sha, 10).replace(URL, other);
        assert_eq!(w.take(&mut ext, &section, LINE3_AGENT, NOT_SET, &value, true), Err("invalid"), "{other}");
    }
    assert!(ext.line3_agent().is_none());
}

#[test]
fn every_connector_and_signing_is_kept_as_the_console_names_it() {
    let w = World::new();
    let sha = "c".repeat(64);
    for connector in Connector::ALL {
        for auth in [AgentAuth::Bearer, AgentAuth::Hmac] {
            let asked = agent_of(connector, auth, Some(&sha), 7);
            let choice = Line3TargetMode::ExternalAgentWebhook(agent_config(&asked, &w.keys).unwrap());
            assert_eq!(line3_target(&choice), Some(Line3Target::External(asked.clone())));
        }
    }
    // One with a certificate file, or a secret not named by its digest, has no name there.
    let mut c = agent_config(&agent_of(Connector::FxBot, AgentAuth::Bearer, Some(&sha), 7), &w.keys).unwrap();
    c.ca_file = Some("/example/ca.pem".into());
    assert_eq!(line3_target(&Line3TargetMode::ExternalAgentWebhook(c.clone())), None);
    c.ca_file = None;
    c.auth = ExternalAgentAuth::BearerToken { secret_file: w.keys.join("agent.key") };
    assert_eq!(line3_target(&Line3TargetMode::ExternalAgentWebhook(c)), None);
    // A model of another family is the site's own second model there.
    let other = Line3TargetMode::DistinctFamilyModel { model_id: "gpt-oss-20b".into(), family: "gpt-oss".into() };
    assert_eq!(line3_code(&other).as_deref(), Some(SECOND_MODEL));
}

#[test]
fn away_and_maintenance_are_bounded_announcements() {
    let mut w = World::new();
    let section = all_on(&w.keys);
    let mut ext = Extensions::default();
    // Away needs an unlock, as every one of them does.
    assert_eq!(w.take(&mut ext, &section, AWAY_MODE, NOT_SET, &away(24, "travel"), true), Ok("away_mode"));
    let note = fs::read_to_string(w.state.join(crate::announce_away::FILE)).unwrap();
    assert!(note.contains(&format!("\"until\":{}", T0 + 86_400)) && note.contains("travel"));
    // Without a note, the reason says where it came from.
    assert_eq!(w.take(&mut ext, &section, AWAY_MODE, NOT_SET, &away(1, ""), true), Ok("away_mode"));
    assert!(fs::read_to_string(w.state.join(crate::announce_away::FILE)).unwrap().contains(AWAY_REASON));
    let good = away(1, "travel");
    for bad in [
        good.replace(r#""hours":1"#, r#""hours":337"#),
        good.replace(r#""hours":1"#, r#""hours":0"#),
        good.replace("travel", "line\\nbreak"),
        good.replace(r#""note":"travel","#, ""),
        r#"{"on":"forever"}"#.to_owned(),
    ] {
        assert_eq!(w.take(&mut ext, &section, AWAY_MODE, NOT_SET, &bad, true), Err("invalid"), "{bad}");
    }
    assert_eq!(w.take(&mut ext, &section, AWAY_MODE, NOT_SET, ON_FALSE, true), Ok("away_mode"));

    // A maintenance window lowers what a change is told as, so it needs an unlock.
    let storage = maintenance(120, "", "disk swap");
    assert_eq!(w.take(&mut ext, &section, MAINTENANCE_WINDOW, NOT_SET, &storage, false), Err("admin_unlock_required"));
    assert_eq!(w.take(&mut ext, &section, MAINTENANCE_WINDOW, NOT_SET, &storage, true), Ok("maintenance_window"));
    let settings = fs::read_to_string(w.state.join(crate::announce_settings::FILE)).unwrap();
    assert!(settings.contains("disk swap") && settings.contains("gateway_settings") && settings.contains("storage"));
    // One machine: by its agent id, or by the name the site gives it.
    assert_eq!(w.take(&mut ext, &section, MAINTENANCE_WINDOW, NOT_SET, &maintenance(10, "001", "sensor upgrade"), true), Ok("maintenance_window"));
    assert!(fs::read_to_string(w.state.join(crate::announce_restart::FILE)).unwrap().contains("sensor upgrade"));
    assert_eq!(w.take(&mut ext, &section, MAINTENANCE_WINDOW, NOT_SET, &maintenance(10, "nas-a", "disk check"), true), Ok("maintenance_window"));
    let restart = fs::read_to_string(w.state.join(crate::announce_restart::FILE)).unwrap();
    assert!(restart.contains("\"002\"") && restart.contains("disk check"), "{restart}");
    assert_eq!(w.take(&mut ext, &section, MAINTENANCE_WINDOW, NOT_SET, &maintenance(10, "web-01", "x"), true), Err("unknown_machine"));
    // A machine's window is at most a restart's fifteen minutes.
    assert_eq!(w.take(&mut ext, &section, MAINTENANCE_WINDOW, NOT_SET, &maintenance(16, "001", "too long for a restart"), true), Err("out_of_range"));
    let good = maintenance(60, "", "x");
    for bad in [
        good.replace(r#""minutes":60"#, r#""minutes":481"#),
        good.replace(r#""machine":"""#, r#""machine":"Web-01""#),
        good.replace(r#""machine":"","#, ""),
        good.replace(r#""minutes":60,"#, r#""kind":"storage","minutes":60,"#),
        r#"{"kind":"firewall","seconds":60,"reason":"unknown kind"}"#.to_owned(),
    ] {
        assert_eq!(w.take(&mut ext, &section, MAINTENANCE_WINDOW, NOT_SET, &bad, true), Err("invalid"), "{bad}");
    }
    // Over: every window of the site ends.
    assert_eq!(w.take(&mut ext, &section, MAINTENANCE_WINDOW, NOT_SET, ON_FALSE, true), Ok("maintenance_window"));
    let over = fs::read_to_string(w.state.join(crate::announce_settings::FILE)).unwrap();
    assert!(over.contains(&format!("\"until\":{T0}")) && !over.contains(&format!("\"until\":{}", T0 + 7_200)), "{over}");
}

#[test]
fn a_routine_draft_waits_for_an_admin_and_is_never_applied() {
    let mut w = World::new();
    let section = all_on(&w.keys);
    let mut ext = Extensions::default();
    let first_case = case(0x42);
    let facts = |c: &str| (c == case(0x42)).then(|| ("web-01".to_owned(), "5715".to_owned()));
    let asked = draft(&first_case, "the nightly backup job");
    assert_eq!(w.take_with(&mut ext, &section, &facts, ROUTINE_DRAFT, NOT_SET, &asked, true), Ok("routine_draft"));
    let kept = read_drafts(&w.state).unwrap();
    assert_eq!(kept.len(), 1);
    let first = kept.first().unwrap();
    assert_eq!((first.case_id.as_str(), first.host.as_str(), first.rule.as_str()), (first_case.as_str(), "web-01", "5715"));
    assert_eq!((first.note.as_str(), first.status.as_str()), ("the nightly backup job", DRAFT_PENDING));
    assert_eq!(fs::metadata(w.state.join(DRAFTS_FILE)).unwrap().permissions().mode() & 0o777, 0o600);
    // Nothing else was written: no binding, no state in force, no announcement.
    let mut names: Vec<String> = fs::read_dir(&w.state).unwrap().map(|e| e.unwrap().file_name().into_string().unwrap()).collect();
    names.sort();
    assert_eq!(names, ["SHADOW-LIVE", DRAFTS_FILE]);
    assert!(ext.state().is_empty());
    // A case not in the hot queue, and no note: kept, to be looked up.
    let unknown = draft(&case(7), "");
    assert_eq!(w.take_with(&mut ext, &section, &facts, ROUTINE_DRAFT, NOT_SET, &unknown, true), Ok("routine_draft"));
    let second = read_drafts(&w.state).unwrap().pop().unwrap();
    assert_eq!((second.host.as_str(), second.rule.as_str(), second.note.as_str()), (DRAFT_HOST_UNKNOWN, DRAFT_RULE_UNKNOWN, DRAFT_NOTE));
    // Facts that are not a host and a rule are not kept as one.
    let odd = |_: &str| Some(("web-01\n".to_owned(), "a rule".to_owned()));
    assert_eq!(w.take_with(&mut ext, &section, &odd, ROUTINE_DRAFT, NOT_SET, &asked, true), Ok("routine_draft"));
    let third = read_drafts(&w.state).unwrap().pop().unwrap();
    assert_eq!((third.host.as_str(), third.rule.as_str()), (DRAFT_HOST_UNKNOWN, DRAFT_RULE_UNKNOWN));
    // The same request read again is kept once.
    let request = w.request(ROUTINE_DRAFT, NOT_SET, &asked, true);
    let ctx = w.context(&section, &facts);
    assert!(ext.take(&ctx, &request).is_ok() && ext.take(&ctx, &request).is_ok());
    assert_eq!(read_drafts(&w.state).unwrap().len(), 4);
    // A ledger that says a draft was applied is not read.
    let text = fs::read_to_string(w.state.join(DRAFTS_FILE)).unwrap();
    private_file(&w.state.join(DRAFTS_FILE), text.replacen(DRAFT_PENDING, "applied", 1).as_bytes());
    assert_eq!(read_drafts(&w.state).unwrap_err().code(), "routine_drafts_invalid");
    private_file(&w.state.join(DRAFTS_FILE), text.as_bytes());
    for bad in [
        asked.replace(&first_case, "case 1"),
        asked.replace(&first_case, "case-1"),
        asked.replace("the nightly backup job", "line\\nbreak"),
        asked.replace(r#""state":"draft""#, r#""state":"applied""#),
        asked.replace(r#""state":"draft""#, r#""state":"draft","status":"applied""#),
        r#"{"case_id":"case-1","host":"web-01","rule":"5715","note":"x"}"#.to_owned(),
    ] {
        assert_eq!(w.take_with(&mut ext, &section, &facts, ROUTINE_DRAFT, NOT_SET, &bad, true), Err("invalid"), "{bad}");
    }
    // Bounded: once full, refused, and nothing is pushed out.
    for _ in 4..MAX_DRAFTS {
        assert_eq!(w.take_with(&mut ext, &section, &facts, ROUTINE_DRAFT, NOT_SET, &asked, true), Ok("routine_draft"));
    }
    assert_eq!(w.take_with(&mut ext, &section, &facts, ROUTINE_DRAFT, NOT_SET, &asked, true), Err("routine_drafts_full"));
    let all = read_drafts(&w.state).unwrap();
    assert_eq!(all.len(), MAX_DRAFTS);
    assert!(all.iter().all(|d| d.status == DRAFT_PENDING));
}

#[test]
fn at_start_only_what_is_still_allowed_still_passes_and_can_be_named_is_taken() {
    let mut w = World::new();
    let section = all_on(&w.keys);
    let mut ext = Extensions::default();
    let sha = w.pack(PACK);
    assert!(w.take(&mut ext, &section, CUSTOM_PACK, NOT_SET, &pack(&sha, "Example site"), true).is_ok());
    let current = ext.current_code(QUIET_HOURS).unwrap();
    assert_eq!(current, NOT_SET);
    assert!(w.take(&mut ext, &section, QUIET_HOURS, &current, &night(), true).is_ok());
    let reopened = Extensions::open(&section, &w.state, None);
    assert_eq!(reopened.state().custom_pack, ext.state().custom_pack);
    assert_eq!(reopened.quiet_hours(), ext.quiet_hours());
    assert!(reopened.health().unwrap()["ignored_at_start"].as_array().unwrap().is_empty());
    // What the console is told is in force is what is.
    let told = in_force_for_console(&w.state, &[]).unwrap();
    assert_eq!(told, [(CUSTOM_PACK, pack(&sha, "Example site")), (QUIET_HOURS, night()), (LINE3_AGENT, NOT_SET.to_owned())]);
    // A switch turned off in the site file, or a pack file that changed: left out, and said so.
    let fewer = ConsoleChangesSection { allow_quiet_hours: false, ..all_on(&w.keys) };
    let reopened = Extensions::open(&fewer, &w.state, None);
    assert!(reopened.quiet_hours().is_none());
    private_file(&w.keys.join(format!("playbook-{sha}.toml")), UNSAFE_PACK.as_bytes());
    let reopened = Extensions::open(&section, &w.state, None);
    assert!(reopened.playbooks().is_none());
    assert_eq!(reopened.health().unwrap()["ignored_at_start"], json!(["custom_pack"]));
    assert_eq!(reopened.current_code(CUSTOM_PACK).as_deref(), Some(NOT_SET));
    let ignored = vec!["custom_pack".to_owned()];
    assert_eq!(in_force_for_console(&w.state, &ignored).unwrap()[0], (CUSTOM_PACK, NOT_SET.to_owned()));
    // An item the console could not name as an old value (written by hand, or by an earlier
    // build): not taken, so a request is never stale for want of a word for what is in force.
    let mut state = read_state(&w.state).unwrap().unwrap();
    state.quiet_hours = Some(QuietHoursConfig { enabled: false, ..*ext.quiet_hours().unwrap() });
    let secret = w.secret("an-example-secret-0123456789");
    let mut c = agent_config(&agent_of(Connector::OpenClaw, AgentAuth::Bearer, Some(&digest_of(&secret)), 5), &w.keys).unwrap();
    c.ca_file = Some(w.keys.join("ca.pem"));
    state.line3_agent = Some(Line3TargetMode::ExternalAgentWebhook(c));
    write_state(&w.state, &state).unwrap();
    let reopened = Extensions::open(&section, &w.state, None);
    assert!(reopened.quiet_hours().is_none() && reopened.line3_agent().is_none());
    assert_eq!(reopened.health().unwrap()["ignored_at_start"], json!(["custom_pack", "quiet_hours", "line3_agent"]));
    assert!(in_force_for_console(&w.state, &[]).unwrap().iter().skip(1).all(|(_, c)| c == NOT_SET));
    // Without anything, nothing is shown.
    assert!(Extensions::open(&section, &World::new().state, None).health().is_none());
}

/// The items of the health record's list (`ignored_at_start`).
fn ignored_of(ext: &Extensions) -> Vec<String> {
    ext.health().unwrap()["ignored_at_start"].as_array().unwrap().iter().map(|v| v.as_str().unwrap().to_owned()).collect()
}

#[test]
fn an_item_not_taken_at_start_and_replaced_since_is_in_force_and_named_so() {
    let mut w = World::new();
    let section = all_on(&w.keys);
    let mut ext = Extensions::default();
    let sha = w.pack(PACK);
    assert!(w.take(&mut ext, &section, CUSTOM_PACK, NOT_SET, &pack(&sha, "Example site"), true).is_ok());
    assert!(w.take(&mut ext, &section, QUIET_HOURS, NOT_SET, &night(), true).is_ok());
    // Both left out at the next start: the pack's file changed, and quiet hours' switch is off.
    private_file(&w.keys.join(format!("playbook-{sha}.toml")), UNSAFE_PACK.as_bytes());
    let fewer = ConsoleChangesSection { allow_quiet_hours: false, ..all_on(&w.keys) };
    let mut reopened = Extensions::open(&fewer, &w.state, None);
    assert_eq!(ignored_of(&reopened), ["custom_pack", "quiet_hours"]);
    assert_eq!(in_force_for_console(&w.state, &ignored_of(&reopened)).unwrap()[0], (CUSTOM_PACK, NOT_SET.to_owned()));
    // The owner replaces the pack, its old value "not set": in force, and no longer said to be
    // left out. Quiet hours still are (and are no longer in the file either).
    let second = w.pack(&PACK.replace("pack_version = 3", "pack_version = 5"));
    assert_eq!(w.take(&mut reopened, &fewer, CUSTOM_PACK, NOT_SET, &pack(&second, "Example site"), true), Ok("custom_pack"));
    assert_eq!(ignored_of(&reopened), ["quiet_hours"]);
    let told = in_force_for_console(&w.state, &ignored_of(&reopened)).unwrap();
    assert_eq!(told, [(CUSTOM_PACK, pack(&second, "Example site")), (QUIET_HOURS, NOT_SET.to_owned()), (LINE3_AGENT, NOT_SET.to_owned())]);
    assert_eq!(reopened.current_code(CUSTOM_PACK).as_ref(), Some(&told[0].1));
    // So the console names it as the next request's old value, and that request is taken:
    // replaced again, then turned off.
    let third = w.pack(&PACK.replace("pack_version = 3", "pack_version = 6"));
    assert_eq!(w.take(&mut reopened, &fewer, CUSTOM_PACK, &told[0].1, &pack(&third, "Example site"), true), Ok("custom_pack"));
    let told = in_force_for_console(&w.state, &ignored_of(&reopened)).unwrap();
    assert_eq!(told[0], (CUSTOM_PACK, pack(&third, "Example site")));
    assert_eq!(w.take(&mut reopened, &fewer, CUSTOM_PACK, &told[0].1, PACK_OFF, true), Ok("custom_pack"));
    assert_eq!(in_force_for_console(&w.state, &ignored_of(&reopened)).unwrap()[0], (CUSTOM_PACK, NOT_SET.to_owned()));
    assert_eq!(ignored_of(&reopened), ["quiet_hours"]);
}

#[test]
fn an_away_period_and_a_draft_need_an_admin_unlock_too() {
    let mut w = World::new();
    let section = all_on(&w.keys);
    let mut ext = Extensions::default();
    let until = away(1, "travel");
    let asked = draft(&case(0x42), "the nightly backup job");
    for (setting, value) in [(AWAY_MODE, until.as_str()), (AWAY_MODE, ON_FALSE), (ROUTINE_DRAFT, asked.as_str())] {
        assert_eq!(w.take(&mut ext, &section, setting, NOT_SET, value, false), Err("admin_unlock_required"), "{value}");
    }
    // Nothing was written: no announcement, no draft.
    for file in [crate::announce_away::FILE, DRAFTS_FILE] {
        assert!(!w.state.join(file).exists(), "{file}");
    }
    for (setting, value, done) in [(AWAY_MODE, until.as_str(), "away_mode"), (AWAY_MODE, ON_FALSE, "away_mode"), (ROUTINE_DRAFT, asked.as_str(), "routine_draft")] {
        assert_eq!(w.take(&mut ext, &section, setting, NOT_SET, value, true), Ok(done), "{value}");
    }
    assert_eq!(read_drafts(&w.state).unwrap().len(), 1);
}

#[test]
fn a_request_read_again_without_its_unlock_is_refused_even_when_it_is_in_force() {
    let mut w = World::new();
    let section = all_on(&w.keys);
    let mut ext = Extensions::default();
    let request = w.request(QUIET_HOURS, NOT_SET, &night(), true);
    let ctx = w.context(&section, &nothing);
    assert_eq!(ext.take(&ctx, &request), Ok("quiet_hours"));
    assert_eq!(ext.take(&ctx, &request), Ok("already_in_force"));
    // The same row without its unlock, or with one that had run out: never `Ok`.
    let bare = ChainedChange { admin_auth: None, ..request.clone() };
    assert_eq!(ext.take(&ctx, &bare), Err("admin_unlock_required"));
    let lapsed = ChainedChange { admin_auth: Some(AdminAuth { method: Method::AdminKey, unlocked_at: T0 - 700, expires: T0 - 100, unlock_id: spud_console::admin::SAMPLE_UNLOCK_ID.into(), signed_in_at: T0 - 700 }), ..request };
    assert_eq!(ext.take(&ctx, &lapsed), Err("admin_unlock_required"));
    assert_eq!(ext.quiet_hours().map(|q| q.start_utc_minute), Some(1320));
}

#[test]
fn line3_takes_no_certificate_file_and_only_a_secret_of_visible_characters() {
    let mut w = World::new();
    let section = all_on(&w.keys);
    let mut ext = Extensions::default();
    let good = w.secret("an-example-secret-0123456789");
    let asked = |path: &Path| agent_of(Connector::OpenClaw, AgentAuth::Bearer, Some(&digest_of(path)), 10);
    let value = |path: &Path| code(OwnerRequest::Line3(Line3Target::External(asked(path))));
    // A certificate file is any file the manager can read: the console has no word for one, and
    // one is refused here.
    let mut ca = agent_config(&asked(&good), &w.keys).unwrap();
    assert_eq!(ca.ca_file, None);
    ca.ca_file = Some("/etc/spudguard/ntfy.topic".into());
    assert_eq!(check_line3(&Line3TargetMode::ExternalAgentWebhook(ca), None, Some(&w.keys)), Err("invalid_ca_file"));
    let with_ca = value(&good).replace(r#""kind""#, r#""ca_file":"/etc/spudguard/ntfy.topic","kind""#);
    assert_eq!(w.take(&mut ext, &section, LINE3_AGENT, NOT_SET, &with_ca, true), Err("invalid"));
    // Content-addressed and owner-only, and still not a secret: too short, a space or a tab
    // inside, nothing but newlines.
    for bad in ["short", "an example secret 0123456789", "an-example-secret\t0123456789", "\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n"] {
        let path = w.secret(bad);
        assert_eq!(w.take(&mut ext, &section, LINE3_AGENT, NOT_SET, &value(&path), true), Err("line3_secret_invalid"), "{bad:?}");
    }
    assert!(ext.line3_agent().is_none());
    // Trimmed as it is given: a secret file ending in a newline is fine.
    let trailing = w.secret("an-example-secret-0123456789\n");
    assert_eq!(w.take(&mut ext, &section, LINE3_AGENT, NOT_SET, &value(&trailing), true), Ok("line3_agent"));
    let choice = Line3TargetMode::ExternalAgentWebhook(agent_config(&asked(&good), &w.keys).unwrap());
    assert!(check_line3(&choice, None, Some(&w.keys)).is_ok());
}

#[test]
fn line2_is_the_model_the_console_chose_else_the_first_of_the_investigating_fallback() {
    use spud_console::model_control::{CustomModel, Selection};
    let w = World::new();
    let profile = |id: &str| {
        format!(
            "[[profiles]]\nid = \"{id}\"\nroles = [\"investigate\"]\ntransport = \"http\"\nendpoint = \"http://127.0.0.1:9/v1\"\n\
             context_tokens = 32768\noutput_tokens = 640\ntokenizer = \"conservative\"\nprompt_format = \"chat\"\n\
             constrained_json = true\nconcurrency = 1\ntimeout_seconds = 5\nconnect_timeout_seconds = 1\n"
        )
    };
    let review = |name: &str, text: String| {
        let models = w.state.join(name);
        fs::write(&models, text).unwrap();
        crate::live_review::ReviewConfig {
            models,
            ssh_gate: None,
            qualifications: None,
            fixture_set: String::new(),
            budget: crate::live_review::Budget::default(),
        }
    };
    let both = format!("{}{}", profile("gpt-oss-20b"), profile("qwen3-27b"));
    let ordered = review("ordered.toml", format!("[fallback]\ninvestigate = [\"qwen3-27b\", \"gpt-oss-20b\"]\n{both}"));
    // The fallback order decides, not the order of the profiles in the file.
    let reversed = review("reversed.toml", format!("[fallback]\ninvestigate = [\"gpt-oss-20b\", \"qwen3-27b\"]\n{both}"));
    let custom = |model: &str| {
        Selection::Custom(CustomModel {
            endpoint: "http://127.0.0.1:9/v1".into(),
            model: model.into(),
            key_sha256: None,
            plain_http: false,
            allow_external: false,
        })
    };
    assert_eq!(line2_model(Some(&ordered), &Selection::Default).as_deref(), Some("qwen3-27b"));
    assert_eq!(line2_model(Some(&reversed), &Selection::Default).as_deref(), Some("gpt-oss-20b"));
    assert_eq!(line2_model(Some(&ordered), &Selection::Profile("gpt-oss-20b".into())).as_deref(), Some("gpt-oss-20b"));
    assert_eq!(line2_model(None, &custom("qwen2.5-coder")).as_deref(), Some("qwen2.5-coder"));
    assert_eq!(line2_model(None, &Selection::Default), None);
    // And so line 3 is checked against it: the fallback's first, or the console's choice.
    let qwen = Line3TargetMode::DistinctFamilyModel { model_id: "qwq-32b".into(), family: "qwen".into() };
    let gpt = Line3TargetMode::DistinctFamilyModel { model_id: "gpt-oss-120b".into(), family: "gpt-oss".into() };
    assert_eq!(check_line3(&qwen, line2_model(Some(&ordered), &Selection::Default).as_deref(), None), Err("line3_same_model_family"));
    assert_eq!(check_line3(&gpt, line2_model(Some(&ordered), &Selection::Default).as_deref(), None), Ok(()));
    let chosen = Selection::Profile("gpt-oss-20b".into());
    assert_eq!(check_line3(&gpt, line2_model(Some(&ordered), &chosen).as_deref(), None), Err("line3_same_model_family"));
    assert_eq!(check_line3(&qwen, line2_model(Some(&ordered), &custom("qwen3-8b")).as_deref(), None), Err("line3_same_model_family"));
}

#[test]
fn sixty_four_drafts_as_large_as_a_value_allows_are_kept_and_read_back() {
    let mut w = World::new();
    let section = all_on(&w.keys);
    let mut ext = Extensions::default();
    // Each kept draft is well over a kilobyte once written: the file is past 64 KiB when full.
    let wide_note = widest_note("é");
    let long = |_: &str| Some(("é".repeat(128), "r".repeat(64)));
    for n in 0..MAX_DRAFTS {
        let value = draft(&case(n as u8), &wide_note);
        assert!(value.len() <= spud_console::owner_requests::MAX_VALUE_BYTES);
        assert_eq!(w.take_with(&mut ext, &section, &long, ROUTINE_DRAFT, NOT_SET, &value, true), Ok("routine_draft"), "{n}");
        assert_eq!(read_drafts(&w.state).unwrap().len(), n + 1);
    }
    let size = fs::metadata(w.state.join(DRAFTS_FILE)).unwrap().len();
    assert!(size > 64 * 1024 && size <= MAX_DRAFTS_BYTES, "{size}");
    assert_eq!(w.take_with(&mut ext, &section, &long, ROUTINE_DRAFT, NOT_SET, &draft(&case(99), "x"), true), Err("routine_drafts_full"));
    assert_eq!(read_drafts(&w.state).unwrap().len(), MAX_DRAFTS);

    // Drafts so large that the file would pass its bound: refused before it is written, and
    // what is kept still reads back.
    let mut w = World::new();
    let widest = |_: &str| Some(("😀".repeat(128), "r".repeat(64)));
    let note = widest_note("😀");
    let mut kept = 0;
    let refused = loop {
        let value = draft(&case(kept as u8), &note);
        assert!(value.len() <= spud_console::owner_requests::MAX_VALUE_BYTES);
        match w.take_with(&mut ext, &section, &widest, ROUTINE_DRAFT, NOT_SET, &value, true) {
            Ok(_) => kept += 1,
            Err(why) => break why,
        }
    };
    assert_eq!(refused, "routine_drafts_full");
    assert!(kept > 0 && kept < MAX_DRAFTS, "{kept}");
    assert_eq!(read_drafts(&w.state).unwrap().len(), kept);
    assert!(fs::metadata(w.state.join(DRAFTS_FILE)).unwrap().len() <= MAX_DRAFTS_BYTES);
}

/// The longest note of one character the console still writes in a draft.
fn widest_note(c: &str) -> String {
    let n = (1..=spud_console::owner_requests::MAX_NOTE_CHARS).rev().find(|n| OwnerRequest::RoutineDraft { case: case(1), note: c.repeat(*n) }.code().is_some()).unwrap();
    assert!(n >= 40, "{n}");
    c.repeat(n)
}

#[test]
fn a_value_fits_the_consoles_own_bound_on_a_request() {
    let mut w = World::new();
    let section = all_on(&w.keys);
    let mut ext = Extensions::default();
    // `spud_console::changes::MAX_BODY_BYTES`: a whole request row, value and all; and the
    // console's own bound on a value is within this one.
    const _: () = assert!(MAX_VALUE_BYTES + 512 <= 2048);
    const _: () = assert!(spud_console::owner_requests::MAX_VALUE_BYTES <= MAX_VALUE_BYTES);
    let note = |n: usize| draft(&case(1), &"x".repeat(n));
    // Past the bound: not read, whatever it says.
    let huge = format!("{}{}", note(10), " ".repeat(MAX_VALUE_BYTES));
    assert_eq!(w.take(&mut ext, &section, ROUTINE_DRAFT, NOT_SET, &huge, true), Err("invalid"));
    let over = asked_with_note(&"x".repeat(spud_console::owner_requests::MAX_NOTE_CHARS + 1));
    assert_eq!(w.take(&mut ext, &section, ROUTINE_DRAFT, NOT_SET, &over, true), Err("invalid"));
    // At the bound: read, and kept.
    assert_eq!(w.take(&mut ext, &section, ROUTINE_DRAFT, NOT_SET, &note(spud_console::owner_requests::MAX_NOTE_CHARS), true), Ok("routine_draft"));
}

/// A draft's value with any note, as the console would write it if the note were allowed.
fn asked_with_note(note: &str) -> String {
    draft(&case(1), "x").replace(r#""note":"x""#, &format!(r#""note":"{note}""#))
}

#[test]
fn a_request_read_again_is_in_force_only_while_its_switch_is_on_and_its_value_is_there() {
    let mut w = World::new();
    let section = all_on(&w.keys);
    let off = ConsoleChangesSection { allow_quiet_hours: false, ..all_on(&w.keys) };
    let mut ext = Extensions::default();
    let request = w.request(QUIET_HOURS, NOT_SET, &night(), true);
    let secret = w.secret("an-example-secret-0123456789");
    let line3 = w.request(LINE3_AGENT, NOT_SET, &agent(&digest_of(&secret), 10), true);
    assert_eq!(ext.take(&w.context(&section, &nothing), &request), Ok("quiet_hours"));
    assert_eq!(ext.take(&w.context(&section, &nothing), &request), Ok("already_in_force"));
    // The switch turned off since: refused, not in force.
    assert_eq!(ext.take(&w.context(&off, &nothing), &request), Err("quiet_hours_off"));

    // Line 3 set, then not taken at start (its secret is gone): the same request read again is
    // not in force, and is checked again.
    assert_eq!(ext.take(&w.context(&section, &nothing), &line3), Ok("line3_agent"));
    fs::remove_file(&secret).unwrap();
    let mut reopened = Extensions::open(&section, &w.state, Some("qwen3-27b"));
    assert!(reopened.line3_agent().is_none());
    assert_eq!(reopened.state().seq, line3.seq);
    assert_eq!(reopened.take(&w.context(&section, &nothing), &line3), Err("line3_secret_not_private"));
    // And "off" read again, once in force, is in force.
    let current = ext.current_code(LINE3_AGENT).unwrap();
    let out = w.request(LINE3_AGENT, &current, SECOND_MODEL, true);
    assert_eq!(ext.take(&w.context(&section, &nothing), &out), Ok("line3_agent"));
    assert_eq!(ext.take(&w.context(&section, &nothing), &out), Ok("already_in_force"));
}

#[test]
fn the_same_quiet_hours_or_line3_asked_again_or_written_differently_is_no_change() {
    let mut w = World::new();
    let section = all_on(&w.keys);
    let mut ext = Extensions::default();
    assert_eq!(w.take(&mut ext, &section, QUIET_HOURS, NOT_SET, &night(), true), Ok("quiet_hours"));
    let seq = ext.state().seq;
    let current = ext.current_code(QUIET_HOURS).unwrap();
    assert_eq!(w.take(&mut ext, &section, QUIET_HOURS, &current, &night(), true), Err("stale"));
    let reordered = r#"{"wake_on_high":true, "start":"22:00","on":true,"end":"07:00"}"#;
    assert_eq!(w.take(&mut ext, &section, QUIET_HOURS, &current, reordered, true), Err("invalid"));
    assert_eq!((ext.state().seq, ext.current_code(QUIET_HOURS).unwrap()), (seq, current));
    let secret = w.secret("an-example-secret-0123456789");
    let asked = agent(&digest_of(&secret), 10);
    assert_eq!(w.take(&mut ext, &section, LINE3_AGENT, NOT_SET, &asked, true), Ok("line3_agent"));
    let seq = ext.state().seq;
    let current = ext.current_code(LINE3_AGENT).unwrap();
    assert_eq!(w.take(&mut ext, &section, LINE3_AGENT, &current, &asked, true), Err("stale"));
    let spaced = asked.replace(',', ", ");
    assert_eq!(w.take(&mut ext, &section, LINE3_AGENT, &current, &spaced, true), Err("invalid"));
    assert_eq!(ext.state().seq, seq);
    assert_eq!(read_state(&w.state).unwrap().unwrap().seq, seq);
}

#[test]
fn a_refused_request_changes_nothing_so_the_next_one_with_the_same_old_value_is_taken() {
    let mut w = World::new();
    let section = all_on(&w.keys);
    let mut ext = Extensions::default();
    let off = ConsoleChangesSection { allow_quiet_hours: false, ..all_on(&w.keys) };
    // Refused while the switch was off: the old value is still "nothing".
    assert_eq!(w.take(&mut ext, &off, QUIET_HOURS, NOT_SET, &night(), true), Err("quiet_hours_off"));
    assert_eq!(ext.current_code(QUIET_HOURS).as_deref(), Some(NOT_SET));
    // The switch on, the same ask again under a new request: taken.
    assert_eq!(w.take(&mut ext, &section, QUIET_HOURS, NOT_SET, &night(), true), Ok("quiet_hours"));
    // A refused replacement leaves the value in force as the old value of the next.
    let current = ext.current_code(QUIET_HOURS).unwrap();
    assert_eq!(w.take(&mut ext, &section, QUIET_HOURS, &current, &quiet(60, 120, false), false), Err("admin_unlock_required"));
    assert_eq!(w.take(&mut ext, &section, QUIET_HOURS, &current, &quiet(60, 120, false), true), Ok("quiet_hours"));
}
