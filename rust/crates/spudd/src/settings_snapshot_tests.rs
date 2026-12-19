//! The settings the manager writes for the console: every group, secrets never written, defaults
//! and "differs" for a made-up site file, rewriting, and the console reader's two failures.

use super::*;
use std::os::unix::fs::PermissionsExt;

const DEVICE: &str = "1a2b3c4d5e6f7a8b9c0d1e2f3a4b5c6d7e8f9a0b1c2d3e4f5a6b7c8d9e0f1a2b";

/// The example site with a made-up sensor input, line 2, line 1 and one action off.
fn made_up_site() -> crate::site::SiteConfig {
    crate::site::SiteConfig::from_toml_str(&format!(
        "{}\n[feeds.agents]\npath=\"/srv/example/export.jsonl\"\nack=\"/srv/example-ack/consumer-ack.json\"\n\
         cases=\"shadow\"\nhot_days=14\n[feeds.agents.devices.\"{DEVICE}\"]\nagent_id=\"002\"\nname=\"host1\"\nprotected=true\n\
         [actions]\noff=[\"isolate_guest\"]\n[review]\nmax_per_hour=4\npermit_file=\"/srv/example/permit.json\"\n\
         [review.front]\nmode=\"trial\"\n",
        crate::site::testing::EXAMPLE_TOML
    ))
    .unwrap()
}

fn started() -> Started {
    Started {
        source: Some(PathBuf::from("/srv/example/alerts.json")),
        start: Some("end"),
        poll_ms: Some(2000),
        hot_seconds: Some(6 * 3600),
        pressure: [Some(80), None, None],
        review: None,
        phone: Some(StartedPhone {
            server: "https://notify.example.test".into(),
            topic_set: true,
            token_set: false,
            host_labels: false,
        }),
    }
}

fn find<'a>(s: &'a Settings, id: &str) -> &'a Setting {
    s.groups.iter().flat_map(|g| &g.settings).find(|x| x.id == id).unwrap_or_else(|| panic!("no setting {id}"))
}

fn private_dir() -> tempfile::TempDir {
    let dir = tempfile::tempdir().unwrap();
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    dir
}

#[test]
fn every_group_is_present_in_order_and_ids_are_unique() {
    let s = snapshot(&made_up_site(), &started());
    let groups: Vec<Group> = s.groups.iter().map(|g| g.group).collect();
    assert_eq!(groups, Group::ALL.to_vec());
    for g in [Group::Machines, Group::Inputs, Group::Cases, Group::Models, Group::Actions, Group::Messages, Group::Keeping, Group::Access, Group::About] {
        assert!(!s.of(g).is_empty(), "{g:?} has settings");
    }
    let mut ids: Vec<&str> = s.groups.iter().flat_map(|g| &g.settings).map(|x| x.id.as_str()).collect();
    let all = ids.len();
    ids.sort_unstable();
    ids.dedup();
    assert_eq!(ids.len(), all, "every id once");
    // At most four common outside the models; every closing class and action class is a switch.
    let common = s.groups.iter().filter(|g| g.group != Group::Models).flat_map(|g| &g.settings).filter(|x| x.common).count();
    assert!((1..=4).contains(&common), "{common} common");
    assert_eq!(s.of(Group::Cases).iter().filter(|x| x.acting == Some(Acting::Trial)).count(), 4);
    assert_eq!(s.of(Group::Actions).iter().filter(|x| x.acting.is_some()).count(), 5);
    assert!(s.of(Group::Models).iter().all(|x| x.line.is_some()), "every model setting names its line");
    // Every setting here takes effect at a restart, and has words.
    assert!(s.groups.iter().flat_map(|g| &g.settings).all(|x| x.restart && !x.name.is_empty() && !x.what.is_empty()));
}

#[test]
fn the_publication_role_is_listed_with_its_value() {
    let trial = find(&snapshot(&made_up_site(), &started()), "messages.role").clone();
    assert_eq!((trial.key.as_str(), trial.value, trial.default, trial.differs), ("[publication] role", Value::Words("trial".into()), Value::Words("trial".into()), false));
    let site = crate::site::SiteConfig::from_toml_str(&format!("{}\n[publication]\nrole = \"live\"\n", crate::site::testing::EXAMPLE_TOML)).unwrap();
    let live = find(&snapshot(&site, &started()), "messages.role").clone();
    assert_eq!((live.value, live.differs), (Value::Words("live".into()), true));
}

#[test]
fn defaults_and_differs_follow_the_site_file() {
    let s = snapshot(&made_up_site(), &started());
    let max = find(&s, "models.second.max_per_hour");
    assert_eq!((max.value.clone(), max.default.clone(), max.differs), (Value::Words("4".into()), Value::Words("0 (off)".into()), true));
    let quiet = find(&s, "models.second.quiet");
    assert!(!quiet.differs, "left at its default");
    assert_eq!(quiet.value, quiet.default);
    assert_eq!(find(&s, "models.front.mode").value, Value::Words("in trial".into()));
    assert!(find(&s, "models.front.max_per_hour").value == Value::Words(crate::live_front::DEFAULT_MAX_PER_HOUR.to_string()));
    let hot = find(&s, "keeping.sensor_hot_days");
    assert_eq!((hot.value.clone(), hot.differs), (Value::Words("14 days".into()), true));
    let keep = find(&s, "keeping.evidence_days");
    assert_eq!((keep.value.clone(), keep.differs), (Value::Words("90 days".into()), false));
    assert_eq!(find(&s, "cases.from_sensors").value, Value::Words("in trial: decided and recorded, no case made".into()));
    assert!(find(&s, "cases.from_sensors").differs);
    let isolate = find(&s, "actions.isolate_guest");
    assert_eq!((isolate.acting, isolate.differs), (Some(Acting::Off), true));
    let block = find(&s, "actions.block_address");
    assert_eq!((block.acting, block.differs), (Some(Acting::Trial), false));
    assert!(find(&s, "machines.sensors").value == Value::Words("1 machine: host1".into()));
    assert_eq!(find(&s, "machines.protected").value, Value::Words("1 machine".into()));
    assert!(find(&s, "machines.device.002").caution.is_none());
    assert!(find(&s, "machines.protected").caution.is_some());
    let start = find(&s, "inputs.start");
    assert_eq!((start.place, start.differs), (Place::CommandLine, true));
    assert_eq!(find(&s, "inputs.pause_cpu").value, Value::Words("80%".into()));
    assert_eq!(find(&s, "inputs.pause_memory").value, Value::NotSet);
    assert_eq!(find(&s, "messages.phone").value, Value::Words("sent to your phone".into()));
    // The stall checker's settings are named, never claimed as changed.
    let daily = find(&s, "messages.daily");
    assert_eq!((daily.place, daily.differs, daily.common), (Place::WatchFile, false, true));
    // About: the site file's digest is the digest of its text.
    let digest = find(&s, "about.site_file");
    assert!(matches!(&digest.value, Value::Words(w) if w.len() == 64 && w.bytes().all(|b| b.is_ascii_hexdigit())));
    assert_eq!(find(&s, "about.manager_version").value, Value::Words(env!("CARGO_PKG_VERSION").into()));
    // The unconfigured site: no digest, closing still in trial, actions off for want of sensor cases.
    let bare = snapshot(&crate::site::SiteConfig::unconfigured(), &Started::default());
    assert_eq!(find(&bare, "about.site_file").value, Value::NotSet);
    assert_eq!(find(&bare, "actions.block_address").acting, Some(Acting::Off));
    assert_eq!(find(&bare, "cases.closing.site_binding").acting, Some(Acting::Trial));
    assert!(bare.of(Group::Models).iter().all(|x| x.line != Some(ModelLine::Front) || x.id == "models.front.mode"));
}

#[test]
fn a_secret_is_never_written_and_never_read_back() {
    let dir = private_dir();
    let mut keeper = Keeper::new(dir.path(), snapshot(&made_up_site(), &started()));
    keeper.keep(100.0);
    let bytes = std::fs::read(dir.path().join(SETTINGS_FILE)).unwrap();
    let file: Json = serde_json::from_slice(&bytes).unwrap();
    let topic = file["groups"]
        .as_array()
        .unwrap()
        .iter()
        .flat_map(|g| g["settings"].as_array().unwrap())
        .find(|s| s["id"] == "messages.topic")
        .unwrap()
        .clone();
    assert_eq!((topic["value"].clone(), topic["secret"].clone()), (json!("set"), json!(true)));
    let token = find(keeper.settings(), "messages.token");
    assert!(token.secret && token.value == Value::NotSet);
    // A secret holding a real value is written as "set" only; the value never reaches the file.
    let mut settings = snapshot(&made_up_site(), &started());
    for g in &mut settings.groups {
        for s in &mut g.settings {
            if s.id == "messages.topic" {
                s.value = Value::Words("made-up-topic-value-0123456789".into());
            }
        }
    }
    keeper.set(settings);
    keeper.keep(101.0);
    let bytes = std::fs::read(dir.path().join(SETTINGS_FILE)).unwrap();
    assert!(!String::from_utf8_lossy(&bytes).contains("made-up-topic-value"));
    // A file that carries a secret's value anyway is read back as "set" only.
    let mut file: Json = serde_json::from_slice(&bytes).unwrap();
    for g in file["groups"].as_array_mut().unwrap() {
        for s in g["settings"].as_array_mut().unwrap() {
            if s["id"] == "messages.topic" {
                s["value"] = json!("leaked-value");
            }
        }
    }
    let read = parse(&file).unwrap();
    assert_eq!(find(&read, "messages.topic").value, Value::Words("set".into()));
    assert_eq!(find(&read, "messages.topic").shown(&find(&read, "messages.topic").value), "set");
}

#[test]
fn the_file_is_written_owner_only_read_back_whole_and_rewritten_when_settings_change() {
    let dir = private_dir();
    let path = dir.path().join(SETTINGS_FILE);
    let first = snapshot(&made_up_site(), &started());
    let mut keeper = Keeper::new(dir.path(), first.clone());
    keeper.keep(100.0);
    assert_eq!(std::fs::metadata(&path).unwrap().permissions().mode() & 0o777, 0o600);
    match read(dir.path()) {
        LiveReading::Available(read) => assert_eq!(read, first, "read back as written"),
        other => panic!("{other:?}"),
    }
    let written_at = |p: &Path| serde_json::from_slice::<Json>(&std::fs::read(p).unwrap()).unwrap()["written_at"].clone();
    assert_eq!(written_at(&path), json!(100.0));
    // Nothing changed: not written again.
    keeper.keep(200.0);
    assert_eq!(written_at(&path), json!(100.0));
    // A setting changed: written again.
    let mut changed = started();
    changed.poll_ms = Some(5000);
    keeper.set(snapshot(&made_up_site(), &changed));
    keeper.keep(300.0);
    assert_eq!(written_at(&path), json!(300.0));
    match read(dir.path()) {
        LiveReading::Available(read) => assert_eq!(find(&read, "inputs.poll").value, Value::Words("5 seconds".into())),
        other => panic!("{other:?}"),
    }
    // The file removed: written again at the next pass.
    std::fs::remove_file(&path).unwrap();
    keeper.keep(400.0);
    assert_eq!(written_at(&path), json!(400.0));
    assert_eq!(keeper.health()["write_failures"], json!(0));
}

#[test]
fn the_reader_says_not_supplied_or_unreadable() {
    let dir = private_dir();
    assert!(matches!(read(dir.path()), LiveReading::Unavailable(SETTINGS_NOT_SUPPLIED)));
    let path = dir.path().join(SETTINGS_FILE);
    let unreadable = |what: &str| match read(dir.path()) {
        LiveReading::Unavailable("settings_unreadable") => {}
        other => panic!("{what}: {other:?}"),
    };
    std::fs::write(&path, b"{ not json").unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
    unreadable("not json");
    std::fs::write(&path, br#"{"schema":"another.v1","groups":[]}"#).unwrap();
    unreadable("another schema");
    let mut keeper = Keeper::new(dir.path(), snapshot(&made_up_site(), &started()));
    std::fs::remove_file(&path).unwrap();
    keeper.keep(1.0);
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o640)).unwrap();
    unreadable("open to the group");
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
    assert!(matches!(read(dir.path()), LiveReading::Available(_)));
    // Too large.
    std::fs::write(&path, vec![b' '; usize::try_from(MAX_FILE_BYTES).unwrap() + 1]).unwrap();
    unreadable("too large");
    // Through a link.
    std::fs::remove_file(&path).unwrap();
    let elsewhere = dir.path().join("elsewhere.json");
    keeper.keep(2.0);
    std::fs::rename(&path, &elsewhere).unwrap();
    std::os::unix::fs::symlink(&elsewhere, &path).unwrap();
    unreadable("a link");
}

#[test]
fn a_setting_that_is_not_whole_is_left_out_and_unknown_groups_too() {
    let file = json!({"schema": SCHEMA, "groups": [
        {"group": "machines", "settings": [
            {"id": "a", "key": "k", "place": "site_file", "name": "A", "what": "Does a.", "value": "1", "default": null,
             "differs": true, "allowed": null, "restart": true, "common": false, "caution": null, "secret": false,
             "acting": null, "line": null},
            {"id": "b", "key": "k", "place": "site_file", "name": "B", "what": "Does b."},
            {"id": "c", "key": "k", "place": "browser", "name": "C", "what": "Does c.", "value": "1", "default": null,
             "differs": true, "restart": true, "common": false, "secret": false}
        ]},
        {"group": "nowhere", "settings": []}
    ]});
    let s = parse(&file).unwrap();
    assert_eq!(s.count(), 1);
    assert_eq!(s.groups.len(), 1);
    assert_eq!(find(&s, "a").value, Value::Words("1".into()));
}

#[test]
fn words_for_numbers() {
    assert_eq!(seconds_words(900), "15 minutes");
    assert_eq!(seconds_words(21_600), "6 hours");
    assert_eq!(seconds_words(86_400), "1 day");
    assert_eq!(seconds_words(45), "45 seconds");
    assert_eq!(seconds_words(0), "0 seconds");
    assert_eq!(bytes_words(8 << 30), "8 GiB");
    assert_eq!(bytes_words(1), "1 byte");
    assert_eq!(millis_words(100), "0.1 seconds");
}

/// "How long a signed-in device may look" is one time for both routes since the owner's direction
/// of 2026-12-12 (`spud_console::phone::LOCAL_VIEW_SECONDS` was 12 hours), and an answer, a setting
/// or Admin Mode needs no newer sign-in than that: 14 days, to the second.
#[test]
fn the_view_time_names_the_loopback_route_too() {
    let access = console_access(None);
    let view = access.iter().find(|x| x.id == "access.view_days").unwrap();
    assert_eq!(view.value, Value::Words("14 days".into()));
    let answer = access.iter().find(|x| x.id == "access.answer_hours").unwrap();
    assert_eq!(answer.value, Value::Words("14 days".into()));
    assert_eq!(spud_console::phone::VIEW_SECONDS, 14.0 * 86_400.0);
    assert_eq!(spud_console::phone::LOCAL_VIEW_SECONDS, 14.0 * 86_400.0);
    assert_eq!(spud_console::phone::ANSWER_SECONDS, 14.0 * 86_400.0);
    assert_eq!(spud_console::admin::ADMIN_SIGN_IN_SECONDS, 14 * 86_400);
}

#[test]
fn daily_check_cases_are_listed_only_when_set() {
    let without = snapshot(&made_up_site(), &started());
    assert!(without.groups.iter().flat_map(|g| &g.settings).all(|x| !x.id.contains(".canary.")), "a site without them lists what it did");
    let site = crate::site::SiteConfig::from_toml_str(&format!(
        "{}\n[review]\nmax_per_hour=4\npermit_file=\"/srv/example/permit.json\"\nverdict_version=2\nevidence_version=2\n\
         [review.canary]\nset_file=\"/srv/example/checks.json\"\n\
         [review.front]\nmode=\"trial\"\n[review.front.canary]\nset_file=\"/srv/example/front-checks.json\"\nafter_hour_utc=6\n",
        crate::site::testing::EXAMPLE_TOML
    ))
    .unwrap();
    let s = snapshot(&site, &started());
    assert_eq!(find(&s, "models.second.canary.set_file").line, Some(ModelLine::Second));
    let hour = find(&s, "models.second.canary.after_hour_utc");
    assert_eq!((hour.value.clone(), hour.differs), (Value::Words("18:00 UTC".into()), false));
    let front = find(&s, "models.front.canary.after_hour_utc");
    assert_eq!((front.value.clone(), front.differs, front.line), (Value::Words("06:00 UTC".into()), true, Some(ModelLine::Front)));
    assert_eq!(find(&s, "models.front.canary.set_file").key, "[review.front.canary] set_file");
}

#[test]
fn the_ai_layers_are_listed_only_when_on() {
    let listed = |site: &crate::site::SiteConfig| -> Vec<String> {
        let s = snapshot(site, &started());
        s.groups.iter().flat_map(|g| &g.settings).filter(|x| x.key.starts_with("[ai_layers]")).map(|x| x.id.clone()).collect()
    };
    let read = |layers: &str| {
        crate::site::SiteConfig::from_toml_str(&format!("{}\n[ai_layers]\n{layers}", crate::site::testing::EXAMPLE_TOML)).unwrap()
    };
    assert!(listed(&made_up_site()).is_empty(), "a site without them lists what it did");
    assert!(listed(&read("enable_hybrid_line1_guard = false\n")).is_empty());
    assert_eq!(listed(&read("enable_hybrid_line1_guard = true\n")), ["cases.ai_layers.line1_guard"]);
    let both = read("enable_hybrid_line1_guard = true\nenable_scenario_playbooks_shadow = true\n");
    assert_eq!(listed(&both), ["cases.ai_layers.line1_guard", "cases.ai_layers.scenario_playbooks"]);
    let s = snapshot(&both, &started());
    let guard = find(&s, "cases.ai_layers.line1_guard");
    assert_eq!((guard.value.clone(), guard.differs), (Value::Words("on".into()), true));
}

#[test]
fn the_opt_in_detection_is_listed_only_when_on() {
    let read = |detection: &str| {
        crate::site::SiteConfig::from_toml_str(&format!("{}\n[detection]\n{detection}", crate::site::testing::EXAMPLE_TOML)).unwrap()
    };
    let listed = |site: &crate::site::SiteConfig| -> Vec<(String, String)> {
        let s = snapshot(site, &started());
        let found = s.groups.iter().flat_map(|g| &g.settings).filter(|x| x.key.starts_with("[detection]"));
        found.map(|x| (x.key.clone(), x.id.clone())).collect()
    };
    const FLAGS: [(&str, &str); 5] = [
        ("enable_agentic_correlation", "cases.detection.agentic"),
        ("enable_internal_canary_alerts", "cases.detection.canary"),
        ("enable_cross_source_chains", "cases.detection.chains"),
        ("enable_ingest_burst_rollup", "cases.detection.rollup"),
        ("enable_shell_ast", "cases.detection.shell_ast"),
    ];
    let entry = |(flag, id): (&str, &str)| (format!("[detection] {flag}"), id.to_owned());
    // Off, by absence or by word: every setting is what it was, but the site file's own digest.
    let absent = crate::site::SiteConfig::from_toml_str(crate::site::testing::EXAMPLE_TOML).unwrap();
    let groups = |site: &crate::site::SiteConfig| {
        let mut groups = snapshot(site, &started()).groups;
        groups.iter_mut().for_each(|g| g.settings.retain(|x| x.id != "about.site_file"));
        groups
    };
    let all_off: String = FLAGS.iter().map(|(flag, _)| format!("{flag} = false\n")).collect();
    assert!(listed(&absent).is_empty() && listed(&read(&all_off)).is_empty());
    assert_eq!(groups(&read(&all_off)), groups(&absent));
    // Each one alone lists itself and no other.
    for flag in FLAGS {
        let site = read(&format!("{} = true\n", flag.0));
        assert_eq!(listed(&site), [entry(flag)]);
        let s = snapshot(&site, &started());
        let set = find(&s, flag.1);
        assert_eq!((set.value.clone(), set.default.clone(), set.differs), (Value::Words("on".into()), Value::Words("off".into()), true));
        assert!(s.of(Group::Cases).iter().any(|x| x.id == flag.1), "{}", flag.1);
    }
    let all_on: String = FLAGS.iter().map(|(flag, _)| format!("{flag} = true\n")).collect();
    assert_eq!(listed(&read(&all_on)), FLAGS.map(entry));
}

/// The console's Machines page reads each machine's facts out of these settings: what is written
/// here is what it takes apart.
#[test]
fn the_console_reads_each_machine_back_from_its_setting() {
    use spud_console::machines::{SiteMachine, from_settings};
    let other = DEVICE.replace('1', "0");
    let text = format!(
        "{}\n[feeds.agents]\npath=\"/srv/example/export.jsonl\"\nack=\"/srv/example-ack/consumer-ack.json\"\ncases=\"shadow\"\n\
         [feeds.agents.devices.\"{DEVICE}\"]\nagent_id=\"002\"\nname=\"host1\"\nprotected=true\nrole=\"server\"\nheld=\"being_rebuilt\"\n\
         [feeds.agents.devices.\"{other}\"]\nagent_id=\"003\"\nname=\"host2\"\n",
        crate::site::testing::EXAMPLE_TOML
    );
    let mut machines = from_settings(&snapshot(&crate::site::SiteConfig::from_toml_str(&text).unwrap(), &started()));
    machines.sort_by(|a, b| a.agent_id.cmp(&b.agent_id));
    let machine = |agent: &str, device: &str, protected, role: Option<&str>| SiteMachine {
        agent_id: agent.into(),
        device: Some(device.into()),
        protected: Some(protected),
        role: role.map(str::to_owned),
    };
    assert_eq!(machines, [machine("002", DEVICE, true, Some("server")), machine("003", &other, false, None)]);
}
