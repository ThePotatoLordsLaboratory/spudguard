//! The guided first-run setup (Wave 30B): five steps, each marked from what this console reads
//! anyway (the manager's health record and the console's own settings), on its own page
//! (`GET /setup`) and, while a step is left, as one calm card on the Overview that names the next
//! step. Once all five are complete the card is not drawn at all.
//!
//! A step this console cannot see is never "Complete". Nothing here writes, and nothing here is a
//! form: every step is a link to the page where it is done.

use maud::{Markup, html};

use super::badge;
use crate::logic::Tone;

/// Where the setup guide is.
pub const SETUP_PATH: &str = "/setup";
/// How many steps there are.
pub const STEPS: usize = 5;
/// A backup this recent counts as fresh, in seconds (two days).
pub const FRESH_BACKUP_SECONDS: u64 = 2 * 86_400;

/// Sensor cases as the manager reports them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Cases {
    /// Off in the site file.
    Off,
    /// Shadow: decided and recorded, no case made.
    Shadow,
    /// Live cases on.
    On,
}

/// Alert notifications as the manager reports them (`publication_role`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Role {
    /// Trial: messages are titled as a test.
    Trial,
    /// Live alarms.
    Live,
}

/// What the steps are marked from. `None` is "not known here".
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SetupFacts {
    /// Admin settings are set up on this console.
    pub admin_set_up: bool,
    /// They are unlocked on this device now; `None` when not looked at.
    pub admin_unlocked: Option<bool>,
    /// Sensors the site names.
    pub sensors_named: Option<u64>,
    /// Of those, the ones delivering records.
    pub sensors_delivering: Option<u64>,
    /// Black boxes reporting.
    pub blackboxes: Option<u64>,
    /// An AI review model is configured and asked.
    pub models: Option<bool>,
    /// Phone notifications are configured (the manager publishes).
    pub notifications: Option<bool>,
    /// Seconds since the last backup finished.
    pub backup_seconds_ago: Option<u64>,
    /// Sensor cases.
    pub cases: Option<Cases>,
    /// Alert notifications: trial or live.
    pub role: Option<Role>,
}

/// How far one step is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StepState {
    /// Done.
    Complete,
    /// The one to do now.
    Next,
    /// Still to do, after the next one.
    Todo,
    /// Recommended, not required: not done yet.
    Optional,
}

impl StepState {
    fn badge(self) -> Markup {
        match self {
            StepState::Complete => badge(Tone::Ok, "Complete"),
            StepState::Next => badge(Tone::Warn, "Next step"),
            StepState::Todo => badge(Tone::Unknown, "To do"),
            StepState::Optional => badge(Tone::Info, "Optional"),
        }
    }
}

/// One step, marked.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Step {
    /// Its anchor on the setup page.
    pub id: &'static str,
    /// Its title.
    pub title: &'static str,
    /// What it does.
    pub what: &'static str,
    /// When to do it.
    pub when: &'static str,
    /// Where it stands now, in words.
    pub status: String,
    /// How far it is.
    pub state: StepState,
    /// Where it is done: label and console path.
    pub links: Vec<(&'static str, &'static str)>,
}

fn plural(n: u64, one: &str, many: &str) -> String {
    format!("{n} {}", if n == 1 { one } else { many })
}

/// The five steps, marked from `f`: each complete or not, then the first one left that is
/// required (else the first optional one) marked as the next.
pub fn steps(f: &SetupFacts) -> Vec<Step> {
    let admin_status = match (f.admin_set_up, f.admin_unlocked) {
        (false, _) => "Admin settings are not set up on this console yet. An operator sets them up on the console's machine with spudd console-admin-init.".to_owned(),
        (true, Some(true)) => "Set up, and unlocked on this device now.".to_owned(),
        (true, Some(false)) => "Set up. Locked on this device now.".to_owned(),
        (true, None) => "Set up.".to_owned(),
    };
    let sensors_status = match (f.sensors_named, f.sensors_delivering) {
        (None, _) | (_, None) => "Not known: the manager's record does not list its sensors.".to_owned(),
        (Some(0), _) => "No sensor is named in the site file yet.".to_owned(),
        (Some(named), Some(d)) => format!("{} of {} delivering.", d, plural(named, "named sensor", "named sensors")),
    };
    let sensors_status = match f.blackboxes {
        Some(n) if n > 0 => format!("{sensors_status} {} reporting.", plural(n, "black box", "black boxes")),
        _ => sensors_status,
    };
    let models_status = match f.models {
        Some(true) => "A review model is configured and asked.",
        Some(false) => "No review model is asked yet.",
        None => "Not known.",
    };
    let backup_fresh = f.backup_seconds_ago.is_some_and(|s| s <= FRESH_BACKUP_SECONDS);
    let phone_ready = f.notifications == Some(true);
    // Both, each on its own: phone notifications set up and a fresh backup.
    let safety_done = phone_ready && backup_fresh;
    let safety_status = {
        let phone = match f.notifications {
            Some(true) => "Phone notifications are on.",
            Some(false) => "Phone notifications are not set up.",
            None => "Whether phone notifications are on is not known.",
        };
        let backup = match f.backup_seconds_ago {
            Some(s) if s <= FRESH_BACKUP_SECONDS => "The last backup is fresh.".to_owned(),
            Some(s) => format!("The last backup finished {} ago.", plural(s / 3600, "hour", "hours")),
            None => "No backup is reported.".to_owned(),
        };
        let left = match (phone_ready, backup_fresh) {
            (true, true) => "",
            (true, false) => " Still to do: a fresh backup.",
            (false, true) => " Still to do: phone notifications.",
            (false, false) => " Still to do: phone notifications and a fresh backup.",
        };
        format!("{phone} {backup}{left}")
    };
    let cases_words = match f.cases {
        Some(Cases::On) => "Sensor cases are live (on).",
        Some(Cases::Shadow) => "Sensor cases are in trial (shadow).",
        Some(Cases::Off) => "Sensor cases are off in the site file.",
        None => "Whether sensor cases are live is not known.",
    };
    let role_words = match f.role {
        Some(Role::Live) => "Alert notifications are live alarms.",
        Some(Role::Trial) => "Alert notifications are in trial (test messages).",
        None => "Whether alert notifications are live is not known.",
    };
    let cases_live = f.cases == Some(Cases::On);
    let role_live = f.role == Some(Role::Live);
    // Live only when both are: sensor cases on and alert notifications live.
    let live_done = cases_live && role_live;
    let live_left = match (cases_live, role_live) {
        (true, true) => "",
        (true, false) => " Not live yet: alert notifications.",
        (false, true) => " Not live yet: sensor cases.",
        (false, false) => " Not live yet: sensor cases and alert notifications.",
    };
    let cases_status = format!("{cases_words} {role_words}{live_left}");
    // Each step: done, and optional (recommended, not required).
    let flags: [(bool, bool); STEPS] = [
        (f.admin_set_up, false),
        (f.sensors_delivering.is_some_and(|d| d > 0), false),
        (f.models == Some(true), false),
        (safety_done, true),
        (live_done, false),
    ];
    let next = flags.iter().position(|&(done, optional)| !done && !optional).or_else(|| flags.iter().position(|&(done, _)| !done));
    let state = |i: usize| match (flags.get(i).copied().unwrap_or_default(), next == Some(i)) {
        ((true, _), _) => StepState::Complete,
        (_, true) => StepState::Next,
        ((false, true), false) => StepState::Optional,
        ((false, false), false) => StepState::Todo,
    };
    vec![
        Step {
            id: "step-admin",
            title: "Set up & unlock Admin Mode",
            what: "Admin Mode is one more proof on top of your sign-in (an admin key, an authenticator code or an SSH or hardware key) for the settings that change what SpudGuard does. Once unlocked it stays on, on this device, until you lock it or sign out.",
            when: "First: every other change from the console waits for it.",
            status: admin_status,
            state: state(0),
            // The Settings page has the Admin Access card only once admin settings are set up.
            links: if f.admin_set_up { vec![("Open Admin Access \u{2192}", "/settings#admin-access")] } else { vec![("Review Settings \u{2192}", "/settings")] },
        },
        Step {
            id: "step-sensors",
            title: "Connect your first sensor & black box",
            what: "A lightweight Linux sensor on each machine sends what it sees to the manager, and keeps a rolling black-box recording beside it. You can pull and search one machine's recording at a time.",
            when: "As soon as Admin Mode is set up: nothing is watched until a sensor delivers.",
            status: sensors_status,
            state: state(1),
            // The Machines page draws its black boxes only once one reports: no link to a card
            // that is not there.
            links: if f.blackboxes.is_some() {
                vec![("Add a sensor \u{2192}", "/machines#add-sensor"), ("Black boxes \u{2192}", "/machines#black-boxes")]
            } else {
                vec![("Add a sensor \u{2192}", "/machines#add-sensor")]
            },
        },
        Step {
            id: "step-models",
            title: "Add AI review models (local or cloud)",
            what: "Line 1 triages fast, line 2 investigates in depth, and line 3 reviews big actions, as a model of another family or an external agent such as FXBot or OpenClaw. Choose each from the catalog of 38 providers, on this network or in the cloud.",
            when: "Once a sensor delivers, so the models have cases to review.",
            status: models_status.to_owned(),
            state: state(2),
            links: vec![("Configure AI & Models \u{2192}", "/models")],
        },
        Step {
            id: "step-safety",
            title: "Verify backups & notifications",
            what: "Daily verified backups, a copy off this machine, and alerts to your phone (ntfy) for what needs you. Recommended before you rely on SpudGuard.",
            when: "Before you switch to live alarms.",
            status: safety_status,
            state: state(3),
            links: vec![("Review Settings \u{2192}", "/settings")],
        },
        Step {
            id: "step-live",
            title: "Choose Trial vs Live when ready",
            what: "In trial (shadow), SpudGuard decides and records every sensor record without making a case, and its messages say they are a test. Live makes cases and sends real alarms. There is no forced one-week wait. Auto-closing rules and automated response actions stay watch-only in v1.0.0.",
            when: "When the sensors deliver and the trial looks right to you.",
            status: cases_status,
            state: state(4),
            links: vec![("Operating Mode \u{2192}", "/settings#operating-mode")],
        },
    ]
}

/// How many steps are complete.
pub fn complete(steps: &[Step]) -> usize {
    steps.iter().filter(|s| s.state == StepState::Complete).count()
}

fn progress(done: usize) -> Markup {
    html! {
        div.setup-progress {
            p.meter-label { span { (done) " of " (STEPS) " setup steps complete" } }
            meter min="0" max=(STEPS) value=(done) aria-label="Setup steps complete" { (done) " of " (STEPS) }
        }
    }
}

/// The command that makes a browser admin key, the easiest way to unlock from a laptop.
pub const ADMIN_KEY_COMMAND: &str = "spudd console-admin-init --config /etc/spudguard-shadow/console.toml --admin-key --generate";
/// The command that makes an authenticator secret and shows it as a QR code.
pub const TOTP_COMMAND: &str = "spudd console-admin-init --config /etc/spudguard-shadow/console.toml --totp --qr";

/// The three built-in ways to unlock Admin Mode, the browser admin key first (Wave 30D). On the
/// setup page's first step only: the Overview's card stays as short as it was.
fn unlock_ways() -> Markup {
    html! {
        div.unlock-ways {
            p.small { strong { "Three built-in ways to unlock, set up by an operator on the console's machine:" } }
            ol.unlock-list {
                li {
                    strong { "Admin key" } " " (badge(Tone::Ok, "Easiest in a browser"))
                    " A long key you paste on a laptop or phone. Make it with:"
                    pre.cmd { code { (ADMIN_KEY_COMMAND) } }
                }
                li {
                    strong { "Authenticator app" }
                    " A 6-digit code from an app on your phone. Make its secret, shown as a QR code, with:"
                    pre.cmd { code { (TOTP_COMMAND) } }
                }
                li {
                    strong { "SSH or hardware key" }
                    " Sign a one-time text with a key listed in the console's " code { "admin_ssh_keys_file" } "."
                }
            }
            p.fine { "Use one or more. Once unlocked, Admin Mode stays on, on that device, until you lock it or sign out." }
        }
    }
}

fn links(step: &Step) -> Markup {
    html! {
        p.setup-links {
            @for (label, href) in &step.links { a.button href=(href) { (label) } " " }
        }
    }
}

/// The setup page's body (`GET /setup`), in the default display.
pub fn page(f: &SetupFacts) -> Markup {
    page_with_display(f, crate::display::Display::default())
}

/// The five steps as one ribbon (Wave 31), each station a link to its step: done with a check,
/// the next one ringed (the only one that moves, and only where motion is allowed), the rest to
/// do or recommended. It shows where the steps stand; it never changes one.
fn ribbon(list: &[Step]) -> Markup {
    html! {
        div.setup-ribbon role="group" aria-label="Setup progress, step by step" {
            ol {
                @for (i, s) in list.iter().enumerate() {
                    @let (class, word) = match s.state {
                        StepState::Complete => ("station is-done", "Done"),
                        StepState::Next => ("station is-next", "Up next"),
                        StepState::Todo => ("station is-todo", "To do"),
                        StepState::Optional => ("station is-optional", "Recommended"),
                    };
                    li class=(class) {
                        a href={ "#" (s.id) } {
                            span.station-mark aria-hidden="true" { @if s.state == StepState::Complete { (super::line_mark(Tone::Ok)) } @else { (i + 1) } }
                            span.station-title { (s.title) }
                            span.station-state { (word) }
                        }
                    }
                }
            }
        }
    }
}

/// The look, offered once on the setup page (Wave 31): outside every step, a choice of this
/// browser only, coming back here.
fn look_block(d: crate::display::Display) -> Markup {
    html! {
        div.setup-look {
            h3 { "Choose your look" }
            p.small {
                "Suggested: " strong { "Obsidian Rail + Ivory" } " with the " strong { "Cobalt" } " accent. "
                "It is kept in this browser only, changes nothing on the manager and is not a setup step. "
                a href="/settings?tab=theme" { "Every look is in Settings, Theme" } "."
            }
            (super::look_picker(d, SETUP_PATH, "setup"))
        }
    }
}

/// The setup page's body (`GET /setup`), with the look of this browser for its picker.
pub fn page_with_display(f: &SetupFacts, display: crate::display::Display) -> Markup {
    let list = steps(f);
    let done = complete(&list);
    html! {
        section.card.setup-guide id="setup-guide" aria-labelledby="setup-guide-h" {
            h2 id="setup-guide-h" { "Step-by-step setup" }
            p { "Five steps take SpudGuard from installed to watching for real. Each is marked from what this console can read now; a step it cannot see is never marked complete." }
            (progress(done))
            (ribbon(&list))
            (look_block(display))
            ol.steps {
                @for s in &list {
                    li.setup-step id=(s.id) {
                        h3 { (s.title) " " (s.state.badge()) }
                        p.small { strong { "Now: " } (s.status) }
                        dl.ev-facts {
                            div { dt { "What this does" } dd { (s.what) } }
                            div { dt { "When to do it" } dd { (s.when) } }
                        }
                        @if s.id == "step-admin" { (unlock_ways()) }
                        (links(s))
                    }
                }
            }
            @if done == STEPS { p { (badge(Tone::Ok, "All set")) " Every step is complete. The setup card no longer shows on the Overview." } }
        }
    }
}

/// The optional step after the five (Wave 35G): Trial, then Learning, then Live, and the network
/// host that can quarantine a machine. Not counted among the five: SpudGuard is complete and safe
/// in Trial. `actions`: whether this console offers Actions & Quarantine.
pub fn operating_mode_step(actions: bool) -> Markup {
    use crate::views::quarantine::{ACTIONS_PATH, SITE_MODE_ANCHOR, mode_explanation};
    use spud_response::allowlist::SiteOperatingMode;
    html! {
        section.card.setup-actions id="setup-operating-mode" aria-labelledby="setup-operating-mode-h" {
            h2 id="setup-operating-mode-h" { "Optional: Trial \u{2192} Learning \u{2192} Live" }
            p { "SpudGuard starts in " strong { "Trial" } ", and stays there until you choose otherwise. Move one stage at a time:" }
            ol.steps {
                li { strong { "Trial" } " (the default) \u{2014} " (mode_explanation(SiteOperatingMode::Trial)) }
                li { strong { "Learning" } " \u{2014} " (mode_explanation(SiteOperatingMode::Learning)) }
                li { strong { "Live" } " \u{2014} " (mode_explanation(SiteOperatingMode::Live)) }
            }
            p { "Before Live, add the network host you already have (a UniFi gateway, Proxmox VE, OPNsense, pfSense, MikroTik, OpenWrt, a Linux nftables box or a signed webhook) and allowlist only the machines you are happy to see quarantined. Your own gateways and controllers are protected and never quarantined." }
            @if actions {
                p { a href=(SITE_MODE_ANCHOR) { "Choose the operating mode" } " \u{b7} " a href=(ACTIONS_PATH) { "Set up network host quarantine" } }
            } @else {
                p.small { strong { "Operating mode is unavailable on this console" } ". It stays in Trial: an operator turns on allow_quarantine_actions in its settings to offer Actions & Quarantine." }
            }
        }
    }
}

/// The first-run card of the Overview: the next step and a link to the whole guide. `None` once
/// every step is complete.
pub fn first_run_card(f: &SetupFacts) -> Option<Markup> {
    let list = steps(f);
    let done = complete(&list);
    if done == STEPS {
        return None;
    }
    let next = list.iter().find(|s| s.state == StepState::Next)?;
    Some(html! {
        section.card.first-run id="first-run" aria-labelledby="first-run-h" {
            h2 id="first-run-h" { "Finish setting up SpudGuard (" (done) " of " (STEPS) " complete)" }
            (progress(done))
            h3 { "Next: " (next.title) }
            p { (next.what) }
            p.small { strong { "Now: " } (next.status) }
            (links(next))
            p { a href=(SETUP_PATH) { "Full step-by-step setup guide \u{2192}" } }
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn all_done() -> SetupFacts {
        SetupFacts {
            admin_set_up: true,
            admin_unlocked: Some(false),
            sensors_named: Some(2),
            sensors_delivering: Some(1),
            blackboxes: Some(1),
            models: Some(true),
            notifications: Some(true),
            backup_seconds_ago: Some(3_600),
            cases: Some(Cases::On),
            role: Some(Role::Live),
        }
    }

    #[test]
    fn nothing_known_is_nothing_complete_and_the_first_step_is_next() {
        let list = steps(&SetupFacts::default());
        assert_eq!(list.len(), STEPS);
        assert_eq!(complete(&list), 0);
        let states: Vec<_> = list.iter().map(|s| s.state).collect();
        assert_eq!(states, [StepState::Next, StepState::Todo, StepState::Todo, StepState::Optional, StepState::Todo]);
        let card = first_run_card(&SetupFacts::default()).unwrap().into_string();
        assert!(card.contains("Finish setting up SpudGuard (0 of 5 complete)") && card.contains("Next: Set up &amp; unlock Admin Mode"));
        // 30B Low #2: admin settings not set up, so no Admin Access card to link to.
        assert!(card.contains("href=\"/setup\"") && card.contains("href=\"/settings\"") && !card.contains("#admin-access"), "{card}");
        let set_up = first_run_card(&SetupFacts { admin_set_up: true, ..SetupFacts::default() }).unwrap().into_string();
        assert!(!set_up.contains("href=\"/settings#admin-access\""), "admin is done; the next step is the sensors: {set_up}");
        let page_set_up = page(&SetupFacts { admin_set_up: true, ..SetupFacts::default() }).into_string();
        assert!(page_set_up.contains("href=\"/settings#admin-access\""), "{page_set_up}");
    }

    #[test]
    fn each_step_is_marked_from_its_own_fact() {
        let f = all_done();
        assert_eq!(complete(&steps(&f)), 5);
        assert!(first_run_card(&f).is_none(), "the card hides once all five are complete");
        // Each fact taken away leaves exactly its own step.
        for (i, less) in [
            SetupFacts { admin_set_up: false, ..f },
            SetupFacts { sensors_delivering: Some(0), ..f },
            SetupFacts { models: Some(false), ..f },
            SetupFacts { notifications: Some(false), backup_seconds_ago: None, ..f },
            SetupFacts { cases: Some(Cases::Shadow), role: Some(Role::Trial), ..f },
        ]
        .iter()
        .enumerate()
        {
            let list = steps(less);
            assert_eq!(complete(&list), 4, "{i}");
            assert_eq!(list.iter().position(|s| s.state != StepState::Complete), Some(i), "{i}");
            assert_eq!(list[i].state, StepState::Next, "{i}: the only one left is next, optional or not");
            assert!(first_run_card(less).unwrap().into_string().contains("(4 of 5 complete)"), "{i}");
        }
        // 30B Medium #1: step four needs both, phone notifications and a fresh backup, and says
        // which one is left.
        let four = |n: Option<bool>, b: Option<u64>| steps(&SetupFacts { notifications: n, backup_seconds_ago: b, ..f }).swap_remove(3);
        assert_eq!(four(Some(true), Some(3_600)).state, StepState::Complete);
        let backup_only = four(Some(false), Some(3_600));
        assert_eq!(backup_only.state, StepState::Next);
        assert!(backup_only.status.ends_with("Still to do: phone notifications."), "{}", backup_only.status);
        let phone_only = four(Some(true), None);
        assert_eq!(phone_only.state, StepState::Next);
        assert!(phone_only.status.ends_with("Still to do: a fresh backup."), "{}", phone_only.status);
        let stale = four(Some(true), Some(FRESH_BACKUP_SECONDS + 1));
        assert!(stale.state == StepState::Next && stale.status.ends_with("Still to do: a fresh backup."), "{}", stale.status);
        assert_eq!(four(None, Some(FRESH_BACKUP_SECONDS + 1)).state, StepState::Next);
        // Step five needs both live: sensor cases on and alert notifications live; the card
        // stays on the Overview until then, and says which one is not live yet.
        for (cases, role, left) in [
            (Some(Cases::On), Some(Role::Trial), "Not live yet: alert notifications."),
            (Some(Cases::Shadow), Some(Role::Live), "Not live yet: sensor cases."),
            (Some(Cases::Shadow), Some(Role::Trial), "Not live yet: sensor cases and alert notifications."),
            (Some(Cases::On), None, "Not live yet: alert notifications."),
        ] {
            let less = SetupFacts { cases, role, ..f };
            let five = steps(&less).swap_remove(4);
            assert_eq!(five.state, StepState::Next, "{cases:?} {role:?}");
            assert!(five.status.ends_with(left), "{}", five.status);
            let card = first_run_card(&less).unwrap().into_string();
            assert!(card.contains("(4 of 5 complete)") && card.contains(left), "{card}");
        }
        // A required step is next before an optional one.
        let two = steps(&SetupFacts { notifications: Some(false), models: None, ..f });
        assert_eq!((two[2].state, two[3].state), (StepState::Next, StepState::Optional));
    }

    #[test]
    fn the_page_shows_every_step_its_badge_and_no_script_or_style() {
        let html = page(&SetupFacts { admin_set_up: true, sensors_named: Some(3), sensors_delivering: Some(2), ..SetupFacts::default() }).into_string();
        for step in ["step-admin", "step-sensors", "step-models", "step-safety", "step-live"] {
            assert!(html.contains(&format!("id=\"{step}\"")), "{step}");
        }
        assert!(html.contains("2 of 5 setup steps complete") && html.contains("2 of 3 named sensors delivering."));
        assert_eq!(html.matches(">Complete<").count(), 2);
        assert_eq!(html.matches(">Next step<").count(), 1);
        assert_eq!(html.matches(">Optional<").count(), 1);
        for href in ["/machines#add-sensor", "/models", "/settings#operating-mode", "/settings#admin-access", "/settings"] {
            assert!(html.contains(&format!("href=\"{href}\"")), "{href}");
        }
        // 30B Low #2: no link to the black boxes' card before one reports (the card is not drawn).
        assert!(!html.contains("/machines#black-boxes"), "{html}");
        let boxes = page(&SetupFacts { blackboxes: Some(1), ..SetupFacts::default() }).into_string();
        assert!(boxes.contains("href=\"/machines#black-boxes\""));
        assert!(!html.contains("<script") && !html.contains("style="));
    }

    /// Wave 31: the ribbon links each station to its step, marks each state once and in its own
    /// words, and the look is offered once, outside the steps, by links that come back here.
    #[test]
    fn the_ribbon_follows_the_steps_and_the_look_comes_back_to_setup() {
        let f = SetupFacts { admin_set_up: true, sensors_named: Some(3), sensors_delivering: Some(2), ..SetupFacts::default() };
        let html = page_with_display(&f, crate::display::Display::default()).into_string();
        assert_eq!(html, page(&f).into_string(), "page() is the default display");
        let ribbon = &html[html.find("<div class=\"setup-ribbon\"").unwrap()..html.find("<div class=\"setup-look\">").unwrap()];
        let mut at = 0;
        for step in ["step-admin", "step-sensors", "step-models", "step-safety", "step-live"] {
            let found = ribbon.find(&format!("href=\"#{step}\"")).unwrap_or_else(|| panic!("{step}: {ribbon}"));
            assert!(found > at, "{step}");
            at = found;
        }
        assert_eq!((ribbon.matches("station is-done").count(), ribbon.matches("station is-next").count()), (2, 1), "{ribbon}");
        assert_eq!((ribbon.matches("station is-todo").count(), ribbon.matches("station is-optional").count()), (1, 1), "{ribbon}");
        // The look: after the progress, before the steps, outside every form, back to /setup.
        // Wave 37B: Black & Ivory only. From a page in the dark finish with the gold accent and
        // paused, every other finish and accent and the other motion is a link back here.
        use crate::display::{Accent, Display, Finish, Motion};
        let other = page_with_display(&f, Display::new(Finish::Dark, Accent::Gold, Motion::Paused)).into_string();
        let look = &other[other.find("<div class=\"setup-look\">").unwrap()..other.find("<ol class=\"steps\">").unwrap()];
        assert!(html.find("class=\"setup-progress\"").unwrap() < html.find("<div class=\"setup-look\">").unwrap());
        for href in ["/display?finish=split&amp;back=%2Fsetup", "/display?finish=studio&amp;back=%2Fsetup",
                     "/display?accent=cobalt&amp;back=%2Fsetup", "/display?accent=ink&amp;back=%2Fsetup",
                     "/display?motion=on&amp;back=%2Fsetup", "/settings?tab=theme"] {
            assert!(look.contains(&format!("href=\"{href}\"")), "{href}: {look}");
        }
        for name in ["Obsidian Rail + Ivory", "Obsidian &amp; Ivory Dark", "Warm Ivory Studio", "Cobalt", "Harvest Gold", "Pure Ink", ">Live<", ">Paused<", "Suggested"] {
            assert!(look.contains(name), "{name}: {look}");
        }
        for never in ["<form", "<input", "<button", "<script", "style="] {
            assert!(!html.contains(never), "{never}");
        }
        // Nothing of the Classic palettes, on either page.
        for page in [&html, &other] {
            for never in ["Classic", "data-palette", "palette=", "?theme=", "swatch-sentinel", "swatch-harvest", "swatch-amethyst", "swatch-graphite", "follows this device"] {
                assert!(!page.contains(never), "{never}");
            }
        }
        // Chosen: the current finish and accent are marked and not links; nothing else changes.
        let ivory = page_with_display(&f, Display::new(Finish::Split, Accent::Cobalt, Motion::On)).into_string();
        assert!(ivory.contains("<span class=\"finish-card finish-split current\" aria-current=\"true\">") && !ivory.contains("finish=split&amp;"), "{ivory}");
        assert!(!ivory.contains("accent=cobalt&amp;") && !ivory.contains("motion=on&amp;") && ivory.contains("motion=paused&amp;back=%2Fsetup"));
        assert_eq!(ivory, html, "the default is Obsidian Rail + Ivory with Cobalt, moving");
        assert_eq!(ivory.matches(">Complete<").count(), 2);
    }

    /// Wave 30D: step one names all three built-in ways to unlock, the browser admin key first
    /// with its command, on the setup page only; the Overview's card is as it was.
    #[test]
    fn step_one_puts_the_browser_admin_key_first_of_three_ways() {
        for f in [SetupFacts::default(), SetupFacts { admin_set_up: true, ..SetupFacts::default() }] {
            let html = page(&f).into_string();
            let step = &html[html.find("id=\"step-admin\"").unwrap()..html.find("id=\"step-sensors\"").unwrap()];
            let key = step.find("console-admin-init --config /etc/spudguard-shadow/console.toml --admin-key --generate").expect("the admin key command");
            let totp = step.find("console-admin-init --config /etc/spudguard-shadow/console.toml --totp --qr").expect("the authenticator command");
            let ssh = step.find("admin_ssh_keys_file").expect("the SSH keys file");
            assert!(step.find("<strong>Admin key</strong>").unwrap() < key && key < totp && totp < ssh, "{step}");
            assert!(step.contains("Easiest in a browser") && step.contains("6-digit code") && step.contains("SSH or hardware key"), "{step}");
            assert!(step.contains("stays on, on that device, until you lock it or sign out"), "{step}");
            assert!(step.contains("id=\"step-admin\"") && !step.contains("style=") && !step.contains("<script"), "{step}");
            // The same badges and links as before.
            assert!(step.contains(if f.admin_set_up { ">Complete<" } else { ">Next step<" }), "{step}");
            let card = first_run_card(&f).unwrap().into_string();
            assert!(!card.contains("--admin-key --generate") && !card.contains("unlock-ways"), "{card}");
        }
    }
}
