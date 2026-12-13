//! Settings changed from the console: a request the console writes is checked, taken, followed by
//! healthy records and kept (`applied`), refused with its reason, or put back (`rolled_back`) when
//! the manager is not healthy after it or restarts while checking; the overlay is what the stall
//! checker reads; the settings file and the console's Settings page show it; nothing changes
//! without `[console_changes]`.
//!
//! Everything is made up: the example names, a stall checker's file with a made-up topic file,
//! requests written with the console's own inbox code.

use super::*;
use crate::{
    follow::Start,
    live::{Live, LiveOptions},
    site::SiteConfig,
};
use spud_console::admin::{AdminAuth, Method};
use spud_console::changes::{ChainedChange, ChangeInbox, NewChange, SECOND_MODEL};
use spud_proto::types::Timestamp;
use std::{fs, os::unix::fs::PermissionsExt};

const T0: i64 = 1_800_000_300;

fn at(offset: i64) -> Timestamp {
    Timestamp::from_secs(T0 + offset).unwrap()
}

fn private(path: &Path) {
    fs::create_dir(path).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o700)).unwrap();
}

struct World {
    _dir: tempfile::TempDir,
    root: PathBuf,
    state: PathBuf,
    inbox: PathBuf,
    site: &'static SiteConfig,
    requests: u32,
}

impl World {
    /// A site with both model lines' budgets and the change inbox; `with` adds lines to the
    /// `[console_changes]` section, `None` leaves the section out.
    fn new(with: Option<&str>) -> Self {
        let dir = tempfile::Builder::new().permissions(fs::Permissions::from_mode(0o700)).tempdir().unwrap();
        let root = dir.path().to_owned();
        let state = root.join("shadow-manager-test");
        private(&state);
        private(&root.join("console"));
        private(&root.join("etc"));
        let inbox = root.join("console").join("console-changes.sqlite");
        fs::write(root.join("alerts"), "").unwrap();
        let watch = root.join("etc").join("watch.json");
        fs::write(
            &watch,
            r#"{"notify":{"server":"https://notify.example.test/","topic_file":"/synthetic/topic"},"state_file":"/synthetic/watch-state","daily_digest_hour":14}"#,
        )
        .unwrap();
        fs::set_permissions(&watch, fs::Permissions::from_mode(0o600)).unwrap();
        let mut text = "schema=1\n[review]\nmax_per_hour=20\npermit_file=\"/run/example/model-permit.json\"\n\
                        [review.front]\nmode=\"trial\"\nmax_per_hour=600\n"
            .to_owned();
        if let Some(extra) = with {
            text.push_str(&format!("[console_changes]\ninbox={inbox:?}\nwatch_file={watch:?}\n{extra}"));
        }
        let site: &'static SiteConfig = Box::leak(Box::new(SiteConfig::from_toml_str(&text).unwrap()));
        World { _dir: dir, root, state, inbox, site, requests: 0 }
    }

    fn open(&self, offset: i64) -> Live<'static> {
        Live::open(
            LiveOptions {
                source: self.root.join("alerts"),
                state: self.state.clone(),
                start: Start::Beginning,
                review: None,
                publication: Default::default(),
                hot_seconds: 21_600,
                headroom_events: 256,
                seal_batch_records: 3,
                pressure: None,
            },
            self.site,
            "example-collector",
            at(offset),
        )
        .unwrap()
    }

    /// The console writes one request, as its POST would.
    fn ask(&mut self, setting: &str, old: &str, new: &str) {
        self.requests += 1;
        let mut inbox = ChangeInbox::open(&self.inbox).unwrap();
        let c = NewChange {
            setting: setting.into(),
            old_value: old.into(),
            new_value: new.into(),
            request_id: format!("00000000-0000-4000-8000-{:012}", self.requests),
        };
        inbox.record(&c, "operator", T0 as f64).unwrap();
    }

    fn settings(&self) -> spud_console::settings::Settings {
        match crate::settings_snapshot::read(&self.state) {
            spud_console::live::LiveReading::Available(s) => s,
            other => panic!("settings not read: {other:?}"),
        }
    }

    fn setting(&self, id: &str) -> spud_console::settings::Setting {
        self.settings().groups.iter().flat_map(|g| g.settings.iter()).find(|s| s.id == id).unwrap().clone()
    }

    fn health(&self) -> Json {
        serde_json::from_slice(&fs::read(crate::live::health_path(&self.state)).unwrap()).unwrap()
    }
}

/// The outcomes recorded, in order: (seq, setting, outcome).
fn outcomes(live: &Live<'_>) -> Vec<(i64, String, String)> {
    let conn = live.manager().queue.0.db().conn();
    let mut statement = conn.prepare("SELECT seq,setting,outcome FROM manager_console_changes ORDER BY seq").unwrap();
    statement.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?))).unwrap().map(|r| r.unwrap()).collect()
}

/// Upkeep at each offset.
fn upkeep(live: &mut Live<'_>, offsets: &[i64]) {
    for o in offsets {
        live.upkeep(at(*o)).unwrap();
    }
}

/// The console's Settings page for these settings, as a signed-out visitor sees it.
fn page(settings: &spud_console::settings::Settings) -> String {
    let reading = spud_console::live::LiveReading::Available(settings.clone());
    let query = spud_console::settings::SettingsQuery::parse(Some("open=messages"));
    let view = spud_console::views::settings::SettingsView {
        reading: &reading,
        query: &query,
        display: Default::default(),
        change: spud_console::views::settings::ChangeAccess::SignedOut,
    };
    spud_console::views::settings::render(&view).into_string()
}

#[test]
fn the_daily_hour_changed_from_the_console_is_applied_end_to_end() {
    let mut w = World::new(Some(""));
    let mut live = w.open(0);
    upkeep(&mut live, &[1]);
    // Before: the hour of the stall checker's own file, changeable from 0 to 23.
    let before = w.setting(DAILY_HOUR);
    assert_eq!(before.change.as_ref().map(|c| (c.current.as_str(), c.min, c.max)), Some(("14", 0, 23)));
    assert_eq!(before.last_change, None);
    assert_eq!(daily_hour_override(&w.state), None, "no overlay yet");
    w.ask(DAILY_HOUR, "14", "7");
    // Taken and written at once, then two healthy records later than the change, then applied.
    upkeep(&mut live, &[2]);
    assert_eq!(outcomes(&live), [(1, DAILY_HOUR.to_owned(), "checking".to_owned())]);
    assert_eq!(daily_hour_override(&w.state), Some(7), "the stall checker reads the new hour");
    assert_eq!(w.health()["console_changes"]["state"], "checking");
    upkeep(&mut live, &[32, 62, 92]);
    assert_eq!(outcomes(&live), [(1, DAILY_HOUR.to_owned(), "applied".to_owned())]);
    let after = w.setting(DAILY_HOUR);
    assert_eq!(after.change.as_ref().map(|c| c.current.as_str()), Some("7"));
    assert_eq!(after.value, spud_console::settings::Value::Words("07:00 UTC (changed from the console)".into()));
    let last = after.last_change.clone().unwrap();
    assert_eq!((last.seq, last.from.as_str(), last.to.as_str(), last.outcome.as_str()), (1, "14", "7", "applied"));
    // The page next to the setting.
    let html = page(&w.settings());
    assert!(html.contains("Changed from the console on") && html.contains("from 14:00 UTC to 07:00 UTC · applied"), "{html}");
    // Health and the stall checker's file: the operator's file is never written.
    let h = w.health();
    assert_eq!(h["console_changes"]["in_force"]["daily_digest_hour"], 7);
    assert_eq!(h["console_changes"]["today"]["applied"], 1);
    assert!(fs::read_to_string(w.root.join("etc/watch.json")).unwrap().contains("\"daily_digest_hour\":14"));
    // The previous overlay (none) had no copy; a second change keeps a dated copy of the first.
    w.ask(DAILY_HOUR, "7", "9");
    upkeep(&mut live, &[120]);
    let copies: Vec<String> = fs::read_dir(&w.state)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .filter(|n| n.starts_with("console-settings.json."))
        .collect();
    assert_eq!(copies.len(), 1, "{copies:?}");
    assert_eq!(daily_hour_override(&w.state), Some(9));
}

#[test]
fn a_budget_is_lowered_in_place_and_never_above_the_line_ceiling() {
    let mut w = World::new(Some(""));
    let mut live = w.open(0);
    upkeep(&mut live, &[1]);
    // The site file's number is where each starts; the ceiling is the line's own (Wave 34B).
    assert_eq!(
        w.setting(SECOND_PER_HOUR).change.map(|c| (c.current, c.min, c.max)),
        Some(("20".into(), 1, crate::live_review::MAX_PER_HOUR))
    );
    assert_eq!(
        w.setting(FRONT_PER_HOUR).change.map(|c| (c.current, c.min, c.max)),
        Some(("600".into(), 1, crate::live_front::MAX_PER_HOUR))
    );
    // Above the ceiling: the console's own inbox takes no such request, so none reaches the
    // manager, whose own range is the same.
    for (setting, old) in [(SECOND_PER_HOUR, "20"), (FRONT_PER_HOUR, "600")] {
        let c = NewChange { setting: setting.into(), old_value: old.into(), new_value: "3601".into(), request_id: "00000000-0000-4000-8000-000000000900".into() };
        assert!(ChangeInbox::open(&w.inbox).unwrap().record(&c, "operator", T0 as f64).is_err(), "{setting}");
        let empty = Overlay { schema: OVERLAY_SCHEMA.into(), ..Default::default() };
        assert_eq!(super::state_of(w.site, &empty, None, setting).map(|(_, lo, hi)| (lo, hi)), Some((1, 3_600)), "{setting}");
    }
    w.ask(SECOND_PER_HOUR, "20", "10");
    upkeep(&mut live, &[2]);
    assert_eq!(outcomes(&live), [(1, SECOND_PER_HOUR.to_owned(), "checking".to_owned())]);
    assert_eq!(w.health()["review"]["budget_per_hour"], 10, "the second line's budget is in force at once");
    upkeep(&mut live, &[32, 62, 92]);
    assert_eq!(outcomes(&live)[0].2, "applied");
    // A restart keeps it: the overlay is read again at start.
    live.close(at(95)).unwrap();
    let mut live = w.open(96);
    upkeep(&mut live, &[97]);
    assert_eq!(w.health()["review"]["budget_per_hour"], 10);
    assert_eq!(w.health()["console_changes"]["ignored_at_start"], json!([]));
    assert_eq!(outcomes(&live).len(), 1, "nothing is taken twice after a restart");
}

/// The owner (Wave 34B): an operator may raise either line's hourly number above the site
/// file's starting value, up to 3,600.
#[test]
fn a_budget_is_raised_above_the_site_file_up_to_3600() {
    assert_eq!((crate::live_review::MAX_PER_HOUR, crate::live_front::MAX_PER_HOUR), (3_600, 3_600));
    let mut w = World::new(Some(""));
    let mut live = w.open(0);
    upkeep(&mut live, &[1]);
    w.ask(SECOND_PER_HOUR, "20", "3600");
    w.ask(FRONT_PER_HOUR, "600", "3600");
    upkeep(&mut live, &[2]);
    assert_eq!(outcomes(&live)[0], (1, SECOND_PER_HOUR.to_owned(), "checking".to_owned()));
    assert_eq!(w.health()["review"]["budget_per_hour"], 3_600, "above the site file's 20, in force at once");
    upkeep(&mut live, &[32, 62, 92]);
    assert_eq!(outcomes(&live)[0].2, "applied");
    upkeep(&mut live, &[93, 123, 153, 183]);
    assert_eq!(outcomes(&live)[1], (2, FRONT_PER_HOUR.to_owned(), "applied".to_owned()));
    assert_eq!(w.setting(SECOND_PER_HOUR).change.map(|c| (c.current, c.max)), Some(("3600".into(), 3_600)));
    assert_eq!(w.setting(FRONT_PER_HOUR).change.map(|c| (c.current, c.max)), Some(("3600".into(), 3_600)));
    // A restart keeps both: the overlay is within what the site allows.
    live.close(at(184)).unwrap();
    let mut live = w.open(185);
    upkeep(&mut live, &[186]);
    assert_eq!(w.health()["review"]["budget_per_hour"], 3_600);
    assert_eq!(w.health()["console_changes"]["ignored_at_start"], json!([]));
    assert_eq!(super::read_overlay(&w.state).unwrap().unwrap().front_max_per_hour, Some(3_600));
}

#[test]
fn a_stale_old_value_and_a_setting_off_the_allow_list_are_refused() {
    let mut w = World::new(Some(""));
    let mut live = w.open(0);
    upkeep(&mut live, &[1]);
    w.ask(DAILY_HOUR, "13", "7");
    upkeep(&mut live, &[2]);
    assert_eq!(outcomes(&live), [(1, DAILY_HOUR.to_owned(), "refused:stale".to_owned())]);
    assert_eq!(daily_hour_override(&w.state), None, "nothing written");
    let last = w.setting(DAILY_HOUR).last_change.unwrap();
    assert_eq!(last.outcome, "refused:stale");
    assert!(page(&w.settings()).contains("· refused: the value in force had changed since the page was drawn"));
    // The manager's own allow-list, whatever reaches it.
    let health = crate::live::health_path(&w.state);
    for setting in ["closing.site_binding", "models.second.mode", "access.sign_in", "models.second.permit_file", "cases.mode"] {
        let request = ChainedChange {
            seq: 9,
            at: T0,
            actor: "operator".into(),
            setting: setting.into(),
            old_value: "0".into(),
            new_value: "1".into(),
            admin_auth: None,
            hash: Sha256Hex::zero(),
        };
        assert_eq!(decide(w.site, &Overlay::empty(), None, &health, &request), Err("not_allowed"), "{setting}");
    }
    // A line that is not on takes no change.
    let off = SiteConfig::from_toml_str("schema=1\n").unwrap();
    let request = ChainedChange {
        seq: 9,
        at: T0,
        actor: "operator".into(),
        setting: FRONT_PER_HOUR.into(),
        old_value: "600".into(),
        new_value: "300".into(),
        admin_auth: None,
        hash: Sha256Hex::zero(),
    };
    assert_eq!(decide(&off, &Overlay::empty(), None, &health, &request), Err("not_on"));
    // A changed hour the stall checker's own check would refuse: the whole file is checked.
    let bad_watch = w.root.join("etc/bad-watch.json");
    fs::write(&bad_watch, r#"{"notify":{"server":"http://plain.example.test/","topic_file":"/synthetic/topic"},"state_file":"/synthetic/watch-state"}"#).unwrap();
    fs::set_permissions(&bad_watch, fs::Permissions::from_mode(0o600)).unwrap();
    let hour = ChainedChange { setting: DAILY_HOUR.into(), old_value: NOT_SET.into(), new_value: "7".into(), ..request };
    assert_eq!(decide(w.site, &Overlay::empty(), Some(&bad_watch), &health, &hour), Err("invalid"));
}

#[test]
fn a_change_the_manager_is_not_healthy_after_is_put_back() {
    let mut w = World::new(Some(""));
    let mut live = w.open(0);
    upkeep(&mut live, &[1]);
    w.ask(DAILY_HOUR, "14", "7");
    upkeep(&mut live, &[2]);
    assert_eq!(daily_hour_override(&w.state), Some(7));
    // A made-up record after the change, with a new error.
    let mut sick = w.health();
    sick["generated_at"] = json!(T0 + 30);
    sick["last_error"] = json!("follow_read_failed");
    live.changes_mut().unwrap().observe(&sick, (T0 + 30) as f64);
    upkeep(&mut live, &[31]);
    assert_eq!(outcomes(&live), [(1, DAILY_HOUR.to_owned(), "rolled_back:unhealthy".to_owned())]);
    assert_eq!(daily_hour_override(&w.state), None, "the previous overlay (nothing changed) is back");
    let s = w.setting(DAILY_HOUR);
    assert_eq!(s.change.map(|c| c.current), Some("14".into()));
    assert!(page(&w.settings()).contains("· put back: the manager was not healthy after it"));
    let detail: String = live
        .manager()
        .queue
        .0
        .db()
        .conn()
        .query_row("SELECT detail FROM manager_console_changes WHERE seq=1", [], |r| r.get(0))
        .unwrap();
    assert_eq!(detail, "last_error");
    // No two healthy records in time: put back too.
    w.ask(DAILY_HOUR, "14", "8");
    upkeep(&mut live, &[40]);
    assert_eq!(outcomes(&live)[1].2, "checking");
    upkeep(&mut live, &[40 + SETTLE_SECONDS as i64 + 1]);
    assert_eq!(outcomes(&live)[1].2, "rolled_back:not_settled");
    assert_eq!(daily_hour_override(&w.state), None);
}

#[test]
fn a_restart_while_checking_puts_the_change_back() {
    let mut w = World::new(Some(""));
    let mut live = w.open(0);
    upkeep(&mut live, &[1]);
    w.ask(SECOND_PER_HOUR, "20", "5");
    upkeep(&mut live, &[2]);
    assert_eq!(outcomes(&live)[0].2, "checking");
    drop(live);
    let mut live = w.open(10);
    assert_eq!(outcomes(&live)[0].2, "rolled_back:restarted");
    upkeep(&mut live, &[11]);
    assert_eq!(w.health()["review"]["budget_per_hour"], 20, "the site file's budget again");
    assert_eq!(read_overlay(&w.state).unwrap(), Some(Overlay::empty()));
}

#[test]
fn without_the_section_nothing_is_read_written_or_shown_and_an_old_overlay_is_set_aside() {
    let w = World::new(None);
    // A manager ran here before (a fresh state directory takes no foreign file).
    w.open(0).close(at(0)).unwrap();
    fs::write(w.state.join(OVERLAY_FILE), r#"{"daily_digest_hour":3,"schema":"spudguard.console-settings.v1","seq":1}"#).unwrap();
    fs::set_permissions(w.state.join(OVERLAY_FILE), fs::Permissions::from_mode(0o600)).unwrap();
    assert_eq!(daily_hour_override(&w.state), Some(3));
    let mut live = w.open(0);
    upkeep(&mut live, &[1, 2]);
    assert_eq!(daily_hour_override(&w.state), None, "the stall checker keeps its own hour");
    assert!(fs::read_dir(&w.state).unwrap().any(|e| e.unwrap().file_name().to_string_lossy().starts_with("console-settings.json.off-")));
    let h = w.health();
    assert!(h.get("console_changes").is_none());
    let daily = w.setting(DAILY_HOUR);
    assert_eq!((daily.change, daily.last_change), (None, None));
    assert!(!w.inbox.exists());
    let text = fs::read_to_string(w.state.join(crate::settings_snapshot::SETTINGS_FILE)).unwrap();
    assert!(!text.contains("\"change\"") && !text.contains("\"last_change\""));
    let html = page(&w.settings());
    assert!(!html.contains("Change it here"));
}

#[test]
fn the_section_and_the_overlay_are_read_strictly() {
    for bad in ["inbox=\"relative.sqlite\"\n", "watch_file=\"/etc/x.json\"\n", "inbox=\"/a/../b.sqlite\"\n", "other=1\n"] {
        assert!(SiteConfig::from_toml_str(&format!("schema=1\n[console_changes]\n{bad}")).is_err(), "{bad}");
    }
    assert!(
        SiteConfig::from_toml_str("schema=1\n[console_changes]\ninbox=\"/srv/a.sqlite\"\n[owner_answers]\ninbox=\"/srv/a.sqlite\"\n").is_err(),
        "the two inboxes are apart"
    );
    for bad in [
        r#"{"schema":"other","seq":0}"#,
        r#"{"schema":"spudguard.console-settings.v1","seq":0,"daily_digest_hour":24}"#,
        r#"{"schema":"spudguard.console-settings.v1","seq":0,"mode":"live"}"#,
    ] {
        assert_eq!(Overlay::decode(bad.as_bytes()), None, "{bad}");
    }
    // Above the site file's own value at start: kept (Wave 34B); above the line's ceiling: left
    // out, and named.
    for (n, kept, ignored) in [(50, 50, json!([])), (3_601, 20, json!(["review_max_per_hour"]))] {
        let w = World::new(Some(""));
        w.open(0).close(at(0)).unwrap();
        let text = format!(r#"{{"review_max_per_hour":{n},"schema":"spudguard.console-settings.v1","seq":1}}"#);
        fs::write(w.state.join(OVERLAY_FILE), text).unwrap();
        fs::set_permissions(w.state.join(OVERLAY_FILE), fs::Permissions::from_mode(0o600)).unwrap();
        let mut live = w.open(0);
        upkeep(&mut live, &[1]);
        assert_eq!(w.health()["review"]["budget_per_hour"], kept, "{n}");
        assert_eq!(w.health()["console_changes"]["ignored_at_start"], ignored, "{n}");
    }
}

/// In the settings and in the line it fills. The rest is in `tests/console_model_control.rs`.
#[test]
fn a_model_chosen_from_the_console_the_manager_is_not_healthy_after_is_put_back() {
    let dir = tempfile::Builder::new().permissions(fs::Permissions::from_mode(0o700)).tempdir().unwrap();
    let state = dir.path().join("shadow-manager-test");
    let console = dir.path().join("console");
    for d in [&state, &console] {
        fs::create_dir(d).unwrap();
        fs::set_permissions(d, fs::Permissions::from_mode(0o700)).unwrap();
    }
    let inbox = console.join("console-changes.sqlite");
    let source = dir.path().join("alerts");
    fs::write(&source, "").unwrap();
    let text = format!(
        "schema=1\n[review]\nmax_per_hour=20\nmode=\"advice\"\nquiet_only=false\n\
         [console_changes]\ninbox={inbox:?}\nallow_model_changes=true\n"
    );
    let site: &'static SiteConfig = Box::leak(Box::new(SiteConfig::from_toml_str(&text).unwrap()));
    let options = LiveOptions {
        source,
        state: state.clone(),
        start: Start::Beginning,
        review: None,
        publication: Default::default(),
        hot_seconds: 21_600,
        headroom_events: 256,
        seal_batch_records: 3,
        pressure: None,
    };
    let mut live = Live::open(options, site, "example-collector", at(0)).unwrap();
    live.upkeep(at(1)).unwrap();
    assert_eq!(live.health(at(1)).unwrap()["review"]["fault"], "no_model_service");
    let code = "custom:{\"allow_external\":false,\"endpoint\":\"http://127.0.0.1:9/v1\",\"model\":\"m\",\"plain_http\":false}";
    let change = NewChange {
        setting: SECOND_MODEL.into(),
        old_value: "default".into(),
        new_value: code.into(),
        request_id: "00000000-0000-4000-8000-000000000001".into(),
    };
    let auth = AdminAuth { method: Method::Ssh, unlocked_at: T0, expires: T0 + 900, unlock_id: spud_console::admin::SAMPLE_UNLOCK_ID.into(), signed_in_at: T0 };
    ChangeInbox::open(&inbox).unwrap().record_unlocked(&change, "operator", T0 as f64, &auth).unwrap();
    live.upkeep(at(2)).unwrap();
    // In place at once, and advice: there is no receipt for it.
    let review = live.health(at(2)).unwrap()["review"].clone();
    assert_eq!((review["state"].as_str(), review["mode"].as_str()), (Some("active"), Some("advice")), "{review}");
    let in_force = |live: &mut Live<'_>| live.changes_mut().unwrap().overlay().second_model.clone();
    assert_eq!(in_force(&mut live).as_deref(), Some(code));
    // A made-up record after it, with a fault the manager did not have.
    let mut bad = live.health(at(3)).unwrap();
    bad["generated_at"] = (T0 as f64 + 3.0).into();
    bad["review"]["fault"] = "review_thread".into();
    live.changes_mut().unwrap().observe(&bad, T0 as f64 + 3.0);
    live.upkeep(at(4)).unwrap();
    assert_eq!(in_force(&mut live), None);
    let health = live.health(at(4)).unwrap();
    assert_eq!(health["review"]["fault"], "no_model_service", "the site's own again");
    assert_eq!(health["console_changes"]["last"]["outcome"], "rolled_back:unhealthy");
    assert!(crate::console_changes::read_overlay(&state).unwrap().unwrap().second_model.is_none());
}

/// The one put back is in place with its own key, and its key's file is there until it is settled
/// that it will not be put back.
#[test]
fn a_keyed_model_the_manager_is_not_healthy_after_gives_way_to_the_one_before_with_its_key() {
    let dir = tempfile::Builder::new().permissions(fs::Permissions::from_mode(0o700)).tempdir().unwrap();
    let state = dir.path().join("shadow-manager-test");
    let console = dir.path().join("console");
    let keys = dir.path().join("model-keys");
    [&state, &console, &keys].into_iter().for_each(|d| private(d));
    let inbox = console.join("console-changes.sqlite");
    let source = dir.path().join("alerts");
    fs::write(&source, "").unwrap();
    let text = format!(
        "schema=1\n[review]\nmax_per_hour=20\nmode=\"advice\"\nquiet_only=false\n\
         [console_changes]\ninbox={inbox:?}\nallow_model_changes=true\nmodel_keys_dir={keys:?}\n"
    );
    let site: &'static SiteConfig = Box::leak(Box::new(SiteConfig::from_toml_str(&text).unwrap()));
    let options = LiveOptions {
        source,
        state: state.clone(),
        start: Start::Beginning,
        review: None,
        publication: Default::default(),
        hot_seconds: 21_600,
        headroom_events: 256,
        seal_batch_records: 3,
        pressure: None,
    };
    let slot = spud_console::model_control::Slot::Second;
    let choice = |port: u16, key: &str| {
        let digest = spud_console::admin::save_model_key(&keys, slot, key).unwrap().sha256;
        let code = format!(
            "custom:{{\"allow_external\":false,\"endpoint\":\"http://127.0.0.1:{port}/v1\",\"key_sha256\":\"{digest}\",\"model\":\"m\",\"plain_http\":false}}"
        );
        (code, digest)
    };
    let ask = |n: u32, old: &str, new: &str| {
        let change = NewChange {
            setting: SECOND_MODEL.into(),
            old_value: old.into(),
            new_value: new.into(),
            request_id: format!("00000000-0000-4000-8000-{n:012}"),
        };
        let auth = AdminAuth { method: Method::Ssh, unlocked_at: T0, expires: T0 + 900, unlock_id: spud_console::admin::SAMPLE_UNLOCK_ID.into(), signed_in_at: T0 };
        ChangeInbox::open(&inbox).unwrap().record_unlocked(&change, "operator", T0 as f64, &auth).unwrap();
    };
    // Every key file is an hour old; whether each of these is there.
    let kept = |digests: [&str; 2]| {
        for entry in fs::read_dir(&keys).unwrap() {
            let file = fs::OpenOptions::new().write(true).open(entry.unwrap().path()).unwrap();
            file.set_modified(std::time::SystemTime::now() - std::time::Duration::from_secs(3600)).unwrap();
        }
        digests.map(|digest| spud_console::admin::has_model_key(&keys, slot, digest))
    };
    let mut live = Live::open(options, site, "example-collector", at(0)).unwrap();
    live.upkeep(at(1)).unwrap();
    let (first, one) = choice(9, "sk-one");
    ask(1, "default", &first);
    upkeep(&mut live, &[2, 32, 62, 92]);
    assert_eq!(outcomes(&live), [(1, SECOND_MODEL.to_owned(), "applied".to_owned())]);
    let (second, two) = choice(10, "sk-two");
    ask(2, &first, &second);
    upkeep(&mut live, &[100]);
    assert_eq!(live.changes_mut().unwrap().overlay().second_model.as_deref(), Some(second.as_str()));
    // Looked at once more while it is checked, with the files old.
    assert_eq!(kept([&one, &two]), [true, true]);
    upkeep(&mut live, &[101]);
    assert_eq!((outcomes(&live)[1].2.as_str(), kept([&one, &two])), ("checking", [true, true]));
    // A made-up record after it, with a fault the manager did not have.
    let mut bad = live.health(at(102)).unwrap();
    bad["generated_at"] = (T0 as f64 + 102.0).into();
    bad["review"]["fault"] = "review_thread".into();
    live.changes_mut().unwrap().observe(&bad, T0 as f64 + 102.0);
    upkeep(&mut live, &[103]);
    assert_eq!(outcomes(&live)[1].2, "rolled_back:unhealthy");
    assert_eq!(live.changes_mut().unwrap().overlay().second_model.as_deref(), Some(first.as_str()));
    let review = live.health(at(104)).unwrap()["review"].clone();
    assert_eq!((review["state"].as_str(), review["mode"].as_str()), (Some("active"), Some("advice")), "{review}");
    assert!(review["fault"].is_null() && review["fault_detail"].is_null(), "{review}");
    // Nothing is left to settle: the other's key goes, and the one's stays.
    upkeep(&mut live, &[132, 162]);
    assert_eq!(kept([&one, &two]), [true, false]);
    // A model without a key: the key goes once that is settled, and not if it is put back.
    let third = "custom:{\"allow_external\":false,\"endpoint\":\"http://127.0.0.1:11/v1\",\"model\":\"m\",\"plain_http\":false}";
    for (n, offset, back) in [(3, 200, true), (4, 400, false)] {
        ask(n, &first, third);
        upkeep(&mut live, &[offset]);
        assert_eq!((outcomes(&live).last().unwrap().2.as_str(), kept([&one, &two])), ("checking", [true, false]));
        if back {
            let mut bad = live.health(at(offset + 1)).unwrap();
            bad["generated_at"] = ((T0 + offset + 1) as f64).into();
            bad["review"]["fault"] = "review_thread".into();
            live.changes_mut().unwrap().observe(&bad, (T0 + offset + 1) as f64);
        }
        upkeep(&mut live, &[offset + 2, offset + 32, offset + 62, offset + 92, offset + 122]);
        assert_eq!(outcomes(&live).last().unwrap().2, if back { "rolled_back:unhealthy" } else { "applied" });
        assert_eq!(kept([&one, &two]), [back, false]);
    }
}

#[test]
fn a_key_directory_not_made_yet_under_a_link_into_the_state_is_in_the_state() {
    let top = tempfile::Builder::new().permissions(fs::Permissions::from_mode(0o700)).tempdir().unwrap();
    let state = top.path().join("shadow-manager-test");
    fs::create_dir(&state).unwrap();
    fs::set_permissions(&state, fs::Permissions::from_mode(0o700)).unwrap();
    let section = |dir: std::path::PathBuf| ConsoleChangesSection { model_keys_dir: Some(dir), ..Default::default() };
    // `<top>/elsewhere` leads into the state; `keys/new` under it is not there yet.
    let link = top.path().join("elsewhere");
    std::os::unix::fs::symlink(&state, &link).unwrap();
    for dir in [link.join("keys"), link.join("keys").join("new"), link.clone()] {
        assert_eq!(section(dir.clone()).check_keys_dir(&state).unwrap_err().code(), "model_keys_dir_in_state", "{}", dir.display());
    }
    // A link to the state's parent, then down into it.
    let up = top.path().join("up");
    std::os::unix::fs::symlink(top.path(), &up).unwrap();
    let down = up.join("shadow-manager-test").join("model-keys");
    assert_eq!(section(down).check_keys_dir(&state).unwrap_err().code(), "model_keys_dir_in_state");
    // And the state reached through a link, with the keys beside it: still fine.
    let beside = top.path().join("model-keys");
    assert!(section(beside.clone()).check_keys_dir(&state).is_ok());
    assert!(section(beside).check_keys_dir(&link).is_ok());
    assert_eq!(real_path(&link.join("a").join("b")), fs::canonicalize(&state).unwrap().join("a").join("b"));
}

#[test]
fn a_key_directory_under_a_link_that_leads_nowhere_yet_is_refused() {
    let top = tempfile::Builder::new().permissions(fs::Permissions::from_mode(0o700)).tempdir().unwrap();
    let state = top.path().join("shadow-manager-test");
    fs::create_dir(&state).unwrap();
    fs::set_permissions(&state, fs::Permissions::from_mode(0o700)).unwrap();
    let section = |dir: std::path::PathBuf| ConsoleChangesSection { model_keys_dir: Some(dir), ..Default::default() };
    // `<top>/later` leads to `<state>/sub`, not made yet: it would be in the state once it is.
    let dangling = top.path().join("later");
    std::os::unix::fs::symlink(state.join("sub"), &dangling).unwrap();
    for dir in [dangling.clone(), dangling.join("keys")] {
        assert_eq!(section(dir.clone()).check_keys_dir(&state).unwrap_err().code(), "model_keys_dir_through_link", "{}", dir.display());
    }
    // A link anywhere on the way is refused as well, even one that leads elsewhere.
    let elsewhere = top.path().join("elsewhere");
    fs::create_dir(&elsewhere).unwrap();
    let link = top.path().join("to-elsewhere");
    std::os::unix::fs::symlink(&elsewhere, &link).unwrap();
    assert_eq!(section(link.join("keys")).check_keys_dir(&state).unwrap_err().code(), "model_keys_dir_through_link");
    assert!(section(elsewhere.join("keys")).check_keys_dir(&state).is_ok());
    // A state given relative to the working directory is the same state.
    let cwd = std::env::current_dir().unwrap();
    let relative = pathdiff(&state, &cwd);
    assert!(relative.is_relative());
    assert_eq!(section(state.join("keys")).check_keys_dir(&relative).unwrap_err().code(), "model_keys_dir_in_state");
    assert!(section(elsewhere.join("keys")).check_keys_dir(&relative).is_ok());
}

/// `path` relative to `base` (both absolute), by going up to the root.
fn pathdiff(path: &Path, base: &Path) -> std::path::PathBuf {
    let ups = base.components().count().saturating_sub(1);
    let mut out: std::path::PathBuf = std::iter::repeat_n("..", ups).collect();
    out.push(path.strip_prefix("/").unwrap());
    out
}

const DEVICE: &str = "1a2b3c4d5e6f7a8b9c0d1e2f3a4b5c6d7e8f9a0b1c2d3e4f5a6b7c8d9e0f1a2b";

/// `[console_changes]` with `more`, and sensor cases in shadow in the site file.
fn sensors(more: &str) -> String {
    format!(
        "{more}[feeds.agents]\npath=\"/srv/example/export.jsonl\"\nack=\"/srv/example/ack/consumer-ack.json\"\n\
         cases=\"shadow\"\n[feeds.agents.devices.\"{DEVICE}\"]\nagent_id=\"002\"\nname=\"host1\"\n"
    )
}

impl World {
    /// The console writes one request under an admin unlock, as its POST would.
    fn ask_admin(&mut self, setting: &str, old: &str, new: &str) {
        self.requests += 1;
        let c = NewChange {
            setting: setting.into(),
            old_value: old.into(),
            new_value: new.into(),
            request_id: format!("00000000-0000-4000-8000-{:012}", self.requests),
        };
        let auth = AdminAuth { method: Method::AdminKey, unlocked_at: T0, expires: T0 + 86_400, unlock_id: spud_console::admin::SAMPLE_UNLOCK_ID.into(), signed_in_at: T0 };
        ChangeInbox::open(&self.inbox).unwrap().record_unlocked(&c, "operator", T0 as f64, &auth).unwrap();
    }
}

/// A phone service that takes every message.
fn phone() -> Box<dyn spud_notify::outbox::Transport> {
    Box::new(|_: &spud_notify::message::OutgoingMessage| spud_notify::outbox::PublishOutcome::Accepted { message_id: None })
}

#[test]
fn trial_and_live_switched_from_the_console_are_in_force_at_once_and_after_a_restart() {
    use spud_console::changes::{AGENT_CASES_MODE, PUBLICATION_ROLE};
    let mut w = World::new(Some(&sensors("allow_mode_switches=true\n")));
    let mut live = w.open(0).with_publication_transport(phone());
    upkeep(&mut live, &[1]);
    let h = w.health();
    assert_eq!((h["agent_cases"]["mode"].as_str(), h["publication_role"].as_str()), (Some("shadow"), Some("trial")), "{h}");
    assert_eq!(h["console_changes"]["mode_switches"]["allowed"], true);
    assert_eq!(h["console_changes"]["mode_switches"]["publishing"], true);
    // What the console reads of it.
    let now = spud_console::changes::ModesNow::from_health(&h);
    assert_eq!((now.code(AGENT_CASES_MODE), now.code(PUBLICATION_ROLE), now.switches_allowed), (Some("shadow"), Some("trial"), true));

    w.ask_admin(AGENT_CASES_MODE, "shadow", "on");
    w.ask_admin(PUBLICATION_ROLE, "trial", "live");
    // One request a pass.
    upkeep(&mut live, &[2, 3]);
    let taken = [(1, AGENT_CASES_MODE.to_owned(), "applied".to_owned()), (2, PUBLICATION_ROLE.to_owned(), "applied".to_owned())];
    assert_eq!(outcomes(&live), taken);
    assert_eq!(live.publication_role(), crate::publication::Role::Live);
    let h = w.health();
    assert_eq!((h["agent_cases"]["mode"].as_str(), h["publication_role"].as_str()), (Some("on"), Some("live")), "{h}");
    assert_eq!(h["console_changes"]["mode_switches"]["from_console"], json!({"agent_cases": true, "publication_role": true}));
    // The settings file says so, and that no restart is needed.
    for id in ["cases.from_sensors", "messages.role"] {
        let s = w.setting(id);
        assert!(matches!(&s.value, spud_console::settings::Value::Words(w) if w.ends_with("(changed from the console)")), "{id} {:?}", s.value);
        assert!(s.differs && !s.restart, "{id}");
        assert_eq!(s.last_change.map(|l| l.outcome), Some("applied".to_owned()), "{id}");
    }
    let last = w.setting("cases.from_sensors").last_change.unwrap();
    assert_eq!((last.from.as_str(), last.to.as_str()), ("shadow", "on"));
    assert_eq!(spud_console::changes::value_words("cases.from_sensors", &last.to), "live cases on");
    drop(live);

    // A restart keeps both.
    let mut live = w.open(10).with_publication_transport(phone());
    upkeep(&mut live, &[11]);
    let h = w.health();
    assert_eq!((h["agent_cases"]["mode"].as_str(), h["publication_role"].as_str()), (Some("on"), Some("live")), "{h}");
    // And back to the trial, from the console too.
    w.ask_admin(PUBLICATION_ROLE, "live", "trial");
    upkeep(&mut live, &[12]);
    assert_eq!(live.publication_role(), crate::publication::Role::Trial);
    assert_eq!(w.health()["console_changes"]["mode_switches"]["from_console"]["publication_role"], false);
    w.ask_admin(PUBLICATION_ROLE, "trial", "live");
    upkeep(&mut live, &[13]);
    drop(live);

    // Started with no phone service: live alarms are not put in force, and are said to be left out.
    let mut live = w.open(20);
    upkeep(&mut live, &[21]);
    let h = w.health();
    assert_eq!((h["agent_cases"]["mode"].as_str(), h["publication_role"].as_str()), (Some("on"), Some("trial")), "{h}");
    assert_eq!(h["console_changes"]["mode_switches"]["ignored_at_start"], json!(["publication_role"]));
}

#[test]
fn without_allow_mode_switches_or_an_unlock_nothing_is_switched() {
    use spud_console::changes::AGENT_CASES_MODE;
    let mut w = World::new(Some(&sensors("")));
    let mut live = w.open(0).with_publication_transport(phone());
    upkeep(&mut live, &[1]);
    assert_eq!(w.health()["console_changes"]["mode_switches"]["allowed"], false);
    w.ask_admin(AGENT_CASES_MODE, "shadow", "on");
    upkeep(&mut live, &[2]);
    assert_eq!(outcomes(&live), [(1, AGENT_CASES_MODE.to_owned(), "refused:mode_switches_off".to_owned())]);
    assert_eq!(w.health()["agent_cases"]["mode"], "shadow");
    assert!(w.setting("cases.from_sensors").restart, "the site file is still where it is changed");
    drop(live);

    // Switched on, but asked without the admin unlock: the console's inbox does not even write
    // it (and the manager refuses one that lacks it, `modes` tests).
    let w = World::new(Some(&sensors("allow_mode_switches=true\n")));
    let mut live = w.open(0).with_publication_transport(phone());
    upkeep(&mut live, &[1]);
    let c = NewChange {
        setting: AGENT_CASES_MODE.into(),
        old_value: "shadow".into(),
        new_value: "on".into(),
        request_id: "00000000-0000-4000-8000-000000000009".into(),
    };
    let refused = ChangeInbox::open(&w.inbox).unwrap().record(&c, "operator", T0 as f64).unwrap_err();
    assert_eq!(refused.reason, "admin_unlock_required");
    upkeep(&mut live, &[2]);
    assert!(outcomes(&live).is_empty());
    assert_eq!(w.health()["agent_cases"]["mode"], "shadow");
    assert!(!crate::console_changes::modes::FILE.is_empty() && !w.state.join(crate::console_changes::modes::FILE).exists());
}

/// The one check every admin request passes as the manager takes it, whatever it asks for: the
/// unlock held when asked and now, a sign-in less than 14 days old at both, not revoked by the
/// console, and the request no more than a minute ahead of the manager's clock nor 15 minutes old.
#[test]
fn an_admin_request_is_taken_only_while_its_unlock_is_held_fresh_and_not_revoked() {
    use spud_console::admin::{ADMIN_SIGN_IN_SECONDS, SAMPLE_UNLOCK_ID};
    use spud_console::changes::AGENT_CASES_MODE;
    let auth = |unlocked_at: i64, expires: i64, signed_in_at: i64| AdminAuth {
        method: Method::AdminKey,
        unlocked_at,
        expires,
        unlock_id: SAMPLE_UNLOCK_ID.into(),
        signed_in_at,
    };
    let request = |at: i64, admin_auth: Option<AdminAuth>| ChainedChange {
        seq: 1,
        at,
        actor: "operator".into(),
        setting: AGENT_CASES_MODE.into(),
        old_value: "shadow".into(),
        new_value: "on".into(),
        admin_auth,
        hash: spud_proto::Sha256Hex::zero(),
    };
    let check = |at: i64, a: Option<AdminAuth>, revoked: bool, now: i64| admin_check(&request(at, a), revoked, now as f64);
    let held = auth(T0 - 10, T0 + 800, T0 - 10);
    assert_eq!(check(T0, Some(held.clone()), false, T0), Ok(()));
    assert_eq!(check(T0, Some(held.clone()), false, T0 + 799), Ok(()));
    assert_eq!(check(T0, None, false, T0), Err("admin_unlock_required"));
    // Not held when it was asked.
    assert_eq!(check(T0 - 11, Some(held.clone()), false, T0), Err("admin_unlock_required"));
    // Held when asked, ended by the time the manager reads it.
    assert_eq!(check(T0, Some(held.clone()), false, T0 + 800), Err("admin_unlock_expired"));
    // Locked, signed out, signed out everywhere or the device revoked before the manager read it.
    assert_eq!(check(T0, Some(held.clone()), true, T0), Err("admin_unlock_revoked"));
    // A sign-in more than 14 days old when asked; one fresh when asked but not by now.
    let old = auth(T0 - 10, T0 + 800, T0 - ADMIN_SIGN_IN_SECONDS - 1);
    assert_eq!(check(T0, Some(old), false, T0), Err("admin_sign_in_stale"));
    // Strictly less than 14 days, as the phone's rule (Astra R1 of Wave 33, P3 #1): a sign-in
    // 1_209_600 - 1 seconds old when read is taken, one 1_209_600 seconds old is not.
    let ageing = auth(T0 - 10, T0 + 800, T0 - ADMIN_SIGN_IN_SECONDS + 5);
    assert_eq!(check(T0, Some(ageing.clone()), false, T0 + 4), Ok(()));
    assert_eq!(check(T0, Some(ageing.clone()), false, T0 + 5), Err("admin_sign_in_stale"));
    assert_eq!(check(T0, Some(ageing), false, T0 + 6), Err("admin_sign_in_stale"));
    let edge = auth(T0 - 10, T0 + 800, T0 - (1_209_600 - 1));
    assert_eq!(check(T0, Some(edge.clone()), false, T0), Ok(()));
    assert_eq!(check(T0, Some(edge), false, T0 + 1), Err("admin_sign_in_stale"));
    let exact = auth(T0 - 10, T0 + 800, T0 - 1_209_600);
    assert_eq!(check(T0, Some(exact), false, T0), Err("admin_sign_in_stale"));
    // Signed in after the request was asked: not a sign-in it was asked under.
    assert_eq!(check(T0, Some(auth(T0 - 10, T0 + 800, T0 + 1)), false, T0 + 1), Err("admin_sign_in_stale"));
    // A long unlock: the request itself goes stale after 15 minutes, or a minute ahead.
    let long = auth(T0 - 10, T0 + 3_000, T0 - 10);
    assert_eq!(check(T0, Some(long.clone()), false, T0 + 900), Ok(()));
    assert_eq!(check(T0, Some(long.clone()), false, T0 + 901), Err("admin_request_stale"));
    assert_eq!(check(T0 + 60, Some(long.clone()), false, T0), Ok(()));
    assert_eq!(check(T0 + 61, Some(long.clone()), false, T0), Err("admin_request_stale"));
    assert_eq!(admin_check(&request(T0, Some(long)), false, f64::NAN), Err("admin_request_stale"));
}

/// A mode switch asked under an unlock the console revoked before the manager read it is
/// refused, and so is one the manager reads more than 15 minutes after it was asked.
#[test]
fn a_mode_switch_under_a_revoked_unlock_or_read_too_late_is_refused() {
    use spud_console::admin::SAMPLE_UNLOCK_ID;
    use spud_console::changes::{AGENT_CASES_MODE, PUBLICATION_ROLE};
    let mut w = World::new(Some(&sensors("allow_mode_switches=true\n")));
    let mut live = w.open(0).with_publication_transport(phone());
    upkeep(&mut live, &[1]);
    w.ask_admin(AGENT_CASES_MODE, "shadow", "on");
    // Locked, signed out or the device revoked: the console relays the unlock's id first.
    ChangeInbox::open(&w.inbox).unwrap().revoke_unlocks(&[SAMPLE_UNLOCK_ID.into()], T0 + 1).unwrap();
    upkeep(&mut live, &[2]);
    assert_eq!(outcomes(&live), [(1, AGENT_CASES_MODE.to_owned(), "refused:admin_unlock_revoked".to_owned())]);
    assert_eq!(w.health()["agent_cases"]["mode"], "shadow");
    drop(live);

    let mut w = World::new(Some(&sensors("allow_mode_switches=true\n")));
    let mut live = w.open(0).with_publication_transport(phone());
    upkeep(&mut live, &[1]);
    w.ask_admin(PUBLICATION_ROLE, "trial", "live");
    upkeep(&mut live, &[901]);
    assert_eq!(outcomes(&live), [(1, PUBLICATION_ROLE.to_owned(), "refused:admin_request_stale".to_owned())]);
    assert_eq!(live.publication_role(), crate::publication::Role::Trial);
}

/// Round 2 High #1: an inbox upgraded from before Wave 30B holds requests whose unlock has the
/// three fields of then (`method`, `unlocked_at`, `expires`). Its chain still verifies byte for
/// byte, the manager never takes such a request (it is no unlock of now), and new requests, with
/// all five fields, are appended after it and the chain holds.
#[test]
fn a_legacy_three_field_request_still_verifies_is_never_taken_and_new_ones_follow_it() {
    use spud_console::changes::AGENT_CASES_MODE;
    use spud_proto::digest::{digest_value, operator_audit_hash};
    use spud_proto::strict::{Limits, parse};
    let mut w = World::new(Some(&sensors("allow_mode_switches=true\n")));
    let mut live = w.open(0).with_publication_transport(phone());
    upkeep(&mut live, &[1]);

    // The row as the console of before Wave 30B wrote it: its body, canonical, with the legacy
    // unlock; held when asked and now, so only its being legacy refuses it.
    let request_id = "00000000-0000-4000-8000-000000000100";
    let body = format!(
        r#"{{"actor":"operator","admin_auth":{{"expires":{},"method":"admin_key","unlocked_at":{}}},"at":{T0},"new_value":"on","old_value":"shadow","request_id":"{request_id}","seq":1,"setting":"{AGENT_CASES_MODE}"}}"#,
        T0 + 600,
        T0 - 10,
    );
    let limits = Limits::with_max_bytes(4096);
    let value = parse(body.as_bytes(), &limits).unwrap();
    assert_eq!(spud_proto::canonical::to_string(&value), body, "the body is canonical as written");
    let hash = operator_audit_hash(&value, &spud_proto::Sha256Hex::zero());
    let request_sha = digest_value(&parse(format!(r#"{{"new_value":"on","old_value":"shadow","setting":"{AGENT_CASES_MODE}"}}"#).as_bytes(), &limits).unwrap());
    {
        let inbox = ChangeInbox::open(&w.inbox).unwrap();
        inbox
            .conn()
            .execute(
                "INSERT INTO changes VALUES(?,?,?,?,?,?,?,?,?,?,?)",
                spud_store::rusqlite::params![
                    1,
                    T0,
                    "operator",
                    AGENT_CASES_MODE,
                    "shadow",
                    "on",
                    request_id,
                    request_sha.as_str(),
                    body,
                    spud_proto::Sha256Hex::zero().as_str(),
                    hash.as_str()
                ],
            )
            .unwrap();
        // (a) The chain verifies unchanged, and reads back the legacy unlock as it was.
        assert_eq!(inbox.verify().unwrap(), (1, hash.clone()));
        let read = spud_console::changes::read_after(inbox.conn(), 0, &spud_proto::Sha256Hex::zero(), 5).unwrap();
        assert_eq!(read.broken_at, None);
        let legacy = read.changes[0].admin_auth.clone().unwrap();
        assert!(legacy.is_legacy());
        assert_eq!(legacy, AdminAuth::legacy(Method::AdminKey, T0 - 10, T0 + 600));
        // The console never records a request under a legacy unlock.
        let again = NewChange { setting: AGENT_CASES_MODE.into(), old_value: "shadow".into(), new_value: "on".into(), request_id: "00000000-0000-4000-8000-000000000101".into() };
        let mut inbox = inbox;
        assert_eq!(inbox.record_unlocked(&again, "operator", T0 as f64, &legacy).unwrap_err().reason, "admin_unlock_required");
        assert_eq!(inbox.verify().unwrap(), (1, hash.clone()), "nothing written");
    }
    // The shared check refuses it outright, revoked or not.
    for revoked in [false, true] {
        assert_eq!(admin_check(&read_first(&w), revoked, T0 as f64), Err("admin_unlock_required"));
    }

    // (b) The manager reads it and refuses it: no unlock of now.
    upkeep(&mut live, &[2]);
    assert_eq!(outcomes(&live), [(1, AGENT_CASES_MODE.to_owned(), "refused:admin_unlock_required".to_owned())]);
    assert_eq!(w.health()["agent_cases"]["mode"], "shadow");
    assert!(w.health()["console_changes"]["fault"].is_null(), "no chain fault");

    // (c) A new request, with all five fields, is appended after it; the chain holds and it is taken.
    w.ask_admin(AGENT_CASES_MODE, "shadow", "on");
    let (n, _) = ChangeInbox::open(&w.inbox).unwrap().verify().unwrap();
    assert_eq!(n, 2);
    let read = spud_console::changes::read_after(ChangeInbox::open(&w.inbox).unwrap().conn(), 1, &hash, 5).unwrap();
    assert_eq!(read.broken_at, None);
    assert!(read.changes[0].admin_auth.as_ref().is_some_and(|a| !a.is_legacy()));
    upkeep(&mut live, &[3]);
    assert_eq!(
        outcomes(&live),
        [(1, AGENT_CASES_MODE.to_owned(), "refused:admin_unlock_required".to_owned()), (2, AGENT_CASES_MODE.to_owned(), "applied".to_owned())]
    );
    assert_eq!(w.health()["agent_cases"]["mode"], "on");
}

/// The first request in the world's inbox, as the manager reads it.
fn read_first(w: &World) -> ChainedChange {
    let inbox = ChangeInbox::open(&w.inbox).unwrap();
    spud_console::changes::read_after(inbox.conn(), 0, &spud_proto::Sha256Hex::zero(), 1).unwrap().changes.remove(0)
}
