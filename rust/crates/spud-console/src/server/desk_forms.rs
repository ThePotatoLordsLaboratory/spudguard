//! The pages and forms added with the AI and models page, the Playbooks page and the six small
//! things ([`crate::qol`]).
//!
//! Every form here needs what the admin forms need: a signed-in session of the last 14 days and
//! its CSRF token (the guard has checked `Host` and `Origin` already), and, for all but the sheet
//! for a sensor, which is text and reaches nowhere, a live admin unlock. Manager requests
//! go through the change inbox. A separate optional bridge saves only the private resource
//! plan, under both policies and a revision check. It never installs a service limit.
//! Packs and secrets stay in owner-only files named by their digests.
//!
//! What reaches outside the console (a provider, an agent, a notification, the backups) does so
//! through a bridge the program that runs the console supplied ([`crate::bridges`]), one at a
//! time and under a budget. A console without a bridge says that it is not offered.

use std::path::PathBuf;

use super::admin_forms::{self, Outcome, not_asked, record, refuse_error, session, settle, store, unlocked};
use super::*;
use crate::admin;
use crate::bridges::AgentLinkProbe;
use crate::changes::{Asked, ChangeInbox, LINE3_AGENT, NOT_SET, NewChange, PLAYBOOK_PACK, ROUTINE_DRAFT};
use crate::owner_requests::{AgentAuth, Connector, ExternalAgent, Line3Target, OwnerRequest};
use crate::phone::{SignedIn, field};
use crate::playbooks::{PackFormat, PackRefusal};
use crate::views::ai_models::{LINE3_ANCHOR, OAUTH_ANCHOR};
use crate::views::desk::{AdminLock, Desk, DeskRefusal, Looker};
use crate::views::phone::Refusal;
use crate::views::playbooks::PACK_ANCHOR;
use crate::views::qol::{AWAY_ANCHOR, BACKUPS_ANCHOR, QUIET_ANCHOR};

/// The budgets of what reaches outside the console, each of all sessions together: one every
/// five seconds, ten a minute.
#[derive(Default)]
pub(super) struct DeskLimits {
    oauth: admin::TestLimit,
    studio: admin::TestLimit,
    line3: admin::TestLimit,
    notify: admin::TestLimit,
    verify: admin::TestLimit,
    /// A network host's connection test and Line 3 asked to repair a quarantined machine
    /// (Wave 35G).
    pub(super) quarantine: admin::TestLimit,
}

/// Longest case document served, in bytes.
const MAX_CASE_EXPORT_BYTES: usize = 1024 * 1024;

// ------------------------------------------------------------------------------- who looks

/// Who looks at a page, and whether the admin settings are open to them.
pub(super) fn desk_of(app: &App, now: f64) -> Desk<'_> {
    let Some(si) = app.sign_in.as_ref() else {
        return if app.views.bridges.preview { Desk::PREVIEW } else { Desk::OFF };
    };
    let closed = if si.admin.is_some() { AdminLock::Locked } else { AdminLock::NotSetUp };
    match &app.access {
        Access::Session(s) if !s.may_answer(now) => Desk { who: Looker::Stale, lock: closed },
        Access::Session(s) => {
            let lock = match si.admin.as_ref().and_then(|d| {
                admin::state(&si.settings.operator_store, &s.token, now)
                    .ok()
                    .and_then(|st| st.unlocked)
                    .map(|u| (u, d.settings.require_hardware_key_for_live_quarantine))
            }) {
                Some((u, true)) if !u.is_hardware_backed() => AdminLock::UnlockedSoftware,
                Some(_) => AdminLock::Unlocked,
                None => closed,
            };
            Desk { who: Looker::Session(s.csrf.as_str()), lock }
        }
        _ => Desk { who: Looker::SignedOut, lock: closed },
    }
}

/// The newest requests in the change inbox, read-only: `None` when there is no inbox or it could
/// not be read.
pub(super) fn asked_of(app: &App) -> Option<Vec<Asked>> {
    let path = app.sign_in.as_ref()?.settings.change_inbox.as_ref()?;
    crate::changes::newest_asked(path).ok()
}

/// The owner-only folder a pack is kept in: only the one the program that runs the console gave
/// for packs, under both the console's and the site's permission. Never the folder of model keys
/// in its place: a console setting alone does not let a pack be written.
fn pack_dir(app: &App) -> Option<PathBuf> {
    app.views.bridges.playbooks_dir.clone()
}

/// The owner-only folder an agent's secret is kept in: only the one given for line 3's secrets,
/// under both the console's and the site's permission. Never the folder of model keys from the
/// console's settings alone, and never the folder of packs.
fn secret_dir(app: &App) -> Option<PathBuf> {
    app.views.bridges.line3_secrets_dir.clone()
}

/// What the pages of this console read of a manager: the live one, or the offline console's.
fn source_of(app: &App) -> Option<&dyn crate::live::LiveSource> {
    match app.pages {
        CasePageMode::LiveShadow => app.views.live.as_deref(),
        _ => app.views.desk.as_deref(),
    }
}

/// The counts for the charts, with every part of the wrong shape left out.
pub(super) fn dash_of(app: &App) -> crate::live::LiveReading<crate::live::DashFigures> {
    use crate::live::LiveReading;
    match source_of(app).map(|s| s.dash()) {
        Some(LiveReading::Available(d)) => LiveReading::Available(d.checked()),
        Some(other) => other,
        None => LiveReading::Unavailable(crate::live::DASH_NOT_SUPPLIED),
    }
}

/// AI calls started in the last hour, and the most an hour, as the health record gives them.
pub(super) fn ai_calls(health: &crate::live::LiveReading<crate::live::Overview>) -> (Option<u64>, Option<u64>) {
    match health {
        crate::live::LiveReading::Available(o) => match &o.review {
            crate::live::ReviewReading::Reported(r) => (r.calls_last_hour, r.budget_per_hour),
            _ => (None, None),
        },
        _ => (None, None),
    }
}

/// The health record of whatever this console reads, as an overview.
pub(super) fn overview_of(app: &App, now: f64) -> crate::live::LiveReading<crate::live::Overview> {
    use crate::live::{LiveReading, Overview};
    let Some(source) = source_of(app) else { return LiveReading::Unavailable("not_connected") };
    match source.health() {
        LiveReading::Available(h) => {
            let mut o = Overview::from_health(&h, now);
            // The site's names for the black boxes' machines, whether or not admin is unlocked.
            o.blackbox.apply_labels(&source.blackbox_labels());
            LiveReading::Available(o)
        }
        LiveReading::Busy => LiveReading::Busy,
        LiveReading::Unavailable(code) => LiveReading::Unavailable(code),
    }
}

// --------------------------------------------------------------------------------- the pages

/// What the Overview is drawn from besides this console's own readings (Wave 30E): the health
/// record the page read, the sensors' marks, what waits, Today's parts and the review counts,
/// each read once by the page. Separate from [`crate::views::overview::Figures`], which keeps its
/// fields for the other callers of the original strip.
pub(super) struct OverviewInput<'a> {
    pub(super) health: &'a crate::live::LiveReading<crate::live::Overview>,
    pub(super) marks: Option<crate::views::charts::FleetMarks>,
    pub(super) needs: &'a crate::views::needs_you::NeedList,
    /// Today's fifth line, on a console whose model line is a current reading.
    pub(super) model: Option<&'a crate::views::today::Line>,
    pub(super) record: crate::views::overview::RecordSignal,
    pub(super) review: crate::views::overview::ReviewToday,
    pub(super) today: crate::views::today::TodayParts,
}

/// What the Overview draws: the calm notes and the sensors' marks for the hero above it, and its
/// body under the answer.
pub(super) struct OverviewParts {
    pub(super) chips: Vec<String>,
    pub(super) marks: Option<crate::views::charts::FleetMarks>,
    pub(super) body: maud::Markup,
}

pub(super) fn overview_parts(app: &App, input: OverviewInput<'_>, now: f64) -> OverviewParts {
    use crate::views::overview::RecordSignal;
    use crate::views::setup::{Cases, Role};
    let OverviewInput { health, marks, needs, model, record, review, today } = input;
    let dash = dash_of(app);
    // Wave 30E round 1: a health record that was read but is not current gives no "last hour" of
    // AI calls and no recording now, as the Sensors and Recovery figures already treat it.
    let stale = matches!(health, crate::live::LiveReading::Available(o) if !o.is_live());
    let (ai_used, ai_budget) = if stale { (None, None) } else { ai_calls(health) };
    let live = app.pages == CasePageMode::LiveShadow;
    let figures = crate::views::overview::Figures {
        marks,
        dash: &dash,
        ai_used,
        ai_budget,
        sensors_href: if live || app.views.desk.is_some() { "/machines" } else { "/sensors" },
        traffic_href: "/network",
        models_href: "/models",
    };
    // Wave 26C: the black boxes' coverage, when some sensor keeps one, and the readiness
    // checklist.
    let reading = match health {
        crate::live::LiveReading::Available(o) => Some(o),
        _ => None,
    };
    let coverage = reading.map_or_else(
        || maud::html! {},
        |o| {
            if !o.is_live() {
                return crate::views::blackbox::stale_coverage_card(&o.blackbox);
            }
            let named = match &o.agent_devices {
                crate::live::AgentDevicesReading::Reported(d) => {
                    d.named.as_ref().map(|n| n.len() as u64 + d.named_not_shown)
                }
                _ => None,
            };
            crate::views::blackbox::coverage_card(&o.blackbox, named)
        },
    );
    let admin_set_up = app.sign_in.as_ref().is_some_and(|si| si.admin.is_some());
    let checklist = crate::views::checklist::checklist(&crate::views::checklist::ChecklistFacts {
        marks,
        blackbox: reading.map(|o| &o.blackbox),
        admin_set_up,
    });
    let facts = setup_facts(app, health, now, false);
    let setup = crate::views::setup::first_run_card(&facts).unwrap_or_default();
    // The two modes beside the record's age: only from a current live record, each "Unknown"
    // when not reported, and neither when both are not. A connection or a setup percentage never
    // makes one live.
    let current = matches!(record, RecordSignal::Current(_));
    let (cases_mode, alerts_mode) = if live && current {
        (
            facts.cases.map(|c| match c {
                Cases::Off => "Off",
                Cases::Shadow => "Trial",
                Cases::On => "Live",
            }),
            facts.role.map(|r| match r {
                Role::Trial => "Trial",
                Role::Live => "Live",
            }),
        )
    } else {
        (None, None)
    };
    let (backup, listed) = crate::views::overview::recovery_facts(health);
    let fleet = crate::views::today_live::fleet_inputs(health, model);
    let fleet_scope = match (&record, app.views.desk.is_some()) {
        (RecordSignal::Current(age), _) => format!("From the manager's health record, {age}."),
        (RecordSignal::NotCurrent(why), _) => format!("Not current: {why}. Nothing here is shown as now."),
        (RecordSignal::NotRead(why), _) => format!("Not read: {why}."),
        (RecordSignal::Snapshot, true) => {
            "From the manager's record this console was given: a snapshot, not a live reading.".to_owned()
        }
        (RecordSignal::Snapshot, false) => {
            "From the sensor report this console reads: a snapshot, not a live reading.".to_owned()
        }
    };
    // Wave 31: how long the record stays current, so a moving mark on the command deck stops
    // when it would no longer be true; only a record that is current now.
    let fresh_for = match (health, current) {
        (crate::live::LiveReading::Available(o), true) => match o.freshness {
            crate::live::Freshness::Fresh { age } if age.is_finite() && age >= 0.0 => {
                let left = crate::live::STALE_AFTER_SECONDS - age;
                (left.is_finite() && left >= 0.0).then(|| left.floor() as u64)
            }
            _ => None,
        },
        _ => None,
    };
    let setup_done = crate::views::setup::complete(&crate::views::setup::steps(&facts));
    let body = crate::views::overview::home(&crate::views::overview::Home {
        figures: &figures,
        needs,
        live,
        record,
        cases_mode,
        alerts_mode,
        review,
        backup,
        listed,
        stale,
        fleet_scope,
        fleet,
        today_primary: today.primary,
        today_details: today.details,
        coverage,
        setup,
        checklist,
        fresh_for,
        setup_done,
    });
    OverviewParts { chips: chips_of(app, now), marks, body }
}

/// What the setup steps are marked from (Wave 30B): the manager's health record the page has read
/// already, and this console's own settings. `look` also says whether this device is unlocked now
/// (the setup page; the Overview does not ask).
pub(super) fn setup_facts(
    app: &App,
    health: &crate::live::LiveReading<crate::live::Overview>,
    now: f64,
    look: bool,
) -> crate::views::setup::SetupFacts {
    use crate::live::{AgentCasesMode, AgentCasesReading, AgentDevicesReading, LiveReading};
    use crate::views::setup::{Cases, Role, SetupFacts};
    let preview = app.pages != CasePageMode::LiveShadow && app.views.bridges.preview;
    let admin_set_up = app.sign_in.as_ref().is_some_and(|si| si.admin.is_some()) || preview;
    let admin_unlocked =
        (look && app.sign_in.as_ref().is_some_and(|si| si.admin.is_some())).then(|| desk_of(app, now).is_unlocked());
    let mut f = SetupFacts { admin_set_up, admin_unlocked, ..SetupFacts::default() };
    let LiveReading::Available(o) = health else { return f };
    if let AgentDevicesReading::Reported(d) = &o.agent_devices
        && let Some(named) = &d.named
    {
        f.sensors_named = Some(named.len() as u64 + d.named_not_shown);
        f.sensors_delivering = Some(named.iter().filter(|n| n.delivered == Some(true)).count() as u64);
    }
    if o.blackbox.reported {
        f.blackboxes = Some(o.blackbox.rows.len() as u64);
    }
    f.models = o.model.as_deref().map(|m| m != "none");
    f.notifications = o.publication.as_deref().map(|p| p != "none");
    f.backup_seconds_ago = o.notes.backup.as_ref().and_then(|b| b.finished_seconds_ago);
    f.cases = match &o.agent_cases {
        AgentCasesReading::Reported(a) => Some(match a.mode {
            AgentCasesMode::Off => Cases::Off,
            AgentCasesMode::Shadow => Cases::Shadow,
            AgentCasesMode::On => Cases::On,
        }),
        // An older manager that does not say, or a report this console cannot read.
        AgentCasesReading::Absent | AgentCasesReading::Unreadable => None,
    };
    // Alert notifications: the health record's `publication_role`, as the operating-mode card
    // reads it. Step five is live only when both are.
    f.role = source_of(app).and_then(|s| match s.health() {
        LiveReading::Available(raw) => match crate::changes::ModesNow::from_health(&raw).role.as_deref() {
            Some("live") => Some(Role::Live),
            Some("trial") => Some(Role::Trial),
            _ => None,
        },
        _ => None,
    });
    f
}

/// The offline console's sensors as the charts count them: from the manager's record when this
/// console has one, else from its sensor report. `None` when neither can be read.
pub(super) fn offline_marks(
    app: &App,
    health: &crate::live::LiveReading<crate::live::Overview>,
    sensors: &Reading<crate::sources::SensorReport>,
    now: f64,
) -> Option<crate::views::charts::FleetMarks> {
    if app.views.desk.is_some() {
        return crate::views::machines::fleet_marks(health);
    }
    let Reading::Available(report) = sensors else { return None };
    let t = crate::views::sensors::tally(report, now);
    let count = |n: usize| u64::try_from(n).unwrap_or(u64::MAX);
    Some(crate::views::charts::FleetMarks {
        ok: count(t.reporting),
        look: count(t.late),
        bad: count(t.stalled.saturating_add(t.silent)),
        unknown: count(t.unknown),
    })
}

/// The day's connections, above the Network page's report.
pub(super) fn traffic_cards(app: &App) -> maud::Markup {
    crate::views::overview::traffic_cards(&dash_of(app))
}

/// The Machines page with its meters and the sheet for one more sensor. `sheet` is the
/// processor and the name asked for.
pub(super) fn machines_page(
    app: &App,
    source: &dyn crate::live::LiveSource,
    health: &crate::live::LiveReading<crate::live::Overview>,
    sheet: Option<&(String, String)>,
    now: f64,
) -> maud::Markup {
    let gateway = app.views.bridges.sensor_gateway.as_ref();
    let asked = sheet.map(|(arch, host)| crate::qol::sensor_sheet(arch, host, gateway));
    // The demo shows what a sheet looks like without being asked, and has no form to ask with.
    let sample = app.views.bridges.preview;
    let shown = asked.or_else(|| sample.then(|| crate::qol::sensor_sheet("x86_64", "new-sensor", gateway)));
    let dash = dash_of(app);
    let loads = match &dash {
        crate::live::LiveReading::Available(d) => d.machine_load.as_deref(),
        _ => None,
    };
    let add = crate::views::qol::add_sensor(&crate::views::qol::AddSensor { sheet: shown.as_ref(), sample });
    let blackbox = match health {
        crate::live::LiveReading::Available(o) => {
            let can_audit = app.views.bridges.blackbox_audit.is_some() || app.views.bridges.preview;
            let desk = desk_of(app, now);
            // The site's names for the sensors, read only for a session that is unlocked now.
            let machines = match (desk.admin(), app.views.bridges.blackbox_audit.as_ref()) {
                (Some(crate::views::desk::Draw::Form(_)), Some(bridge)) => bridge.list_boxes().unwrap_or_default(),
                _ => Vec::new(),
            };
            Some(crate::views::blackbox::storage_card_with(&o.blackbox, desk, can_audit, &machines))
        }
        _ => None,
    };
    let budgets =
        crate::views::resources::Budgets::read(source, desk_of(app, now), app.views.bridges.host_resources.is_some());
    let quarantined = super::quarantine_routes::quarantined_hosts(app, now);
    let extras = crate::views::machines::Extras {
        meters: true,
        loads,
        add: Some(add),
        blackbox,
        budgets,
        quarantined: Some(&quarantined),
    };
    // Wave 35G: each machine's quarantine and allowlist state, after the meters.
    let actions = super::quarantine_routes::machines_part(app, source, now);
    maud::html! { (crate::views::machines::render_with(health, &source.source(), &source.site_machines(), now, &extras)) @if let Some(a) = actions { (a) } }
}

/// `/machines`' query: nothing of ours, or both fields of the sheet's form.
pub(super) fn sheet_query(query: &str) -> Option<(String, String)> {
    let params = crate::api::parse_query(query).ok()?;
    let get = |k: &str| crate::api::param(&params, k).map(str::to_owned);
    Some((get("add_arch")?, get("add_host")?))
}

/// `/machines/blackbox`'s query: only `device`, `pull_id`, `source`, `q` and `offset`, each of
/// its own shape ([`crate::bridges::BlackboxSearchQuery::checked`]); an empty one is no filter.
/// Anything else is refused.
pub(super) fn blackbox_query(query: &str) -> Result<crate::bridges::BlackboxSearchQuery> {
    let params = crate::api::parse_query(query)?;
    crate::api::only(&params, &["device", "pull_id", "source", "q", "offset"])?;
    let get = |k: &str| crate::api::param(&params, k).filter(|v| !v.is_empty()).map(str::to_owned);
    let offset = match get("offset") {
        None => 0,
        Some(o) if (1..=4).contains(&o.len()) && o.bytes().all(|b| b.is_ascii_digit()) => {
            o.parse::<usize>().map_err(|_| ConsoleError::invalid_query())?
        }
        Some(_) => return Err(ConsoleError::invalid_query()),
    };
    if offset > crate::bridges::MAX_SEARCH_OFFSET {
        return Err(ConsoleError::invalid_query());
    }
    let asked = crate::bridges::BlackboxSearchQuery {
        device: get("device"),
        pull_id: get("pull_id"),
        source: get("source"),
        q: get("q"),
        limit: crate::bridges::MAX_SEARCH_PAGE,
        offset,
    };
    asked.checked().map_err(|_| ConsoleError::invalid_query())
}

/// The Black-box pulls page (Wave 30A): not offered without the bridge; for anyone but a
/// session unlocked now, the unlock prompt alone in a frame drawn from the health record only
/// ([`health_frame`]): nothing is read of the bridge, and no case, queue or other store of the
/// manager is opened.
pub(super) fn blackbox_page(app: &App, query: &crate::bridges::BlackboxSearchQuery) -> Response {
    use crate::views::blackbox::{SearchView, search_page};
    let Some(bridge) = app.views.bridges.blackbox_audit.as_ref() else { return StatusCode::NOT_FOUND.into_response() };
    let now = (app.api.clock)();
    let (title, sub) =
        ("Black-box pulls", "Pull one machine\u{2019}s black box, and search what the pulls brought back. Read only.");
    // Whether this session is unlocked is decided before anything else is read.
    let (f, body) = match desk_of(app, now) {
        Desk { who: Looker::Session(csrf), lock: AdminLock::Unlocked | AdminLock::UnlockedSoftware } => {
            let f = shared_frame(title, sub, "machines", app);
            let body = match bridge.search_pulled(query) {
                Ok(page) => search_page(&SearchView::Shown { csrf, page: &page, query }),
                Err(e) => search_page(&SearchView::Failed(&crate::bridges::code_or(Some(e.code()), "not_known"))),
            };
            (f, body)
        }
        _ => (health_frame(title, sub, "machines", app), search_page(&SearchView::Locked)),
    };
    Html(crate::views::layout(&f, body).into_string()).into_response()
}

/// What the manager holds in force now, when it says (Wave 26C).
fn ops_of(app: &App) -> Option<crate::ops_state::OpsState> {
    match source_of(app)?.ops_state() {
        crate::live::LiveReading::Available(s) => Some(s),
        _ => None,
    }
}

/// The chips under the answer: what is in force now, as the manager's own notes say, then what
/// was asked for and is not in force yet.
fn chips_of(app: &App, now: f64) -> Vec<String> {
    let mut chips = ops_of(app).map(|s| crate::ops_state::chips(&s, now)).unwrap_or_default();
    let has = |chips: &[String], prefix: &str| chips.iter().any(|c| c.starts_with(prefix));
    for asked in crate::views::qol::status_chips(asked_of(app).as_deref(), now) {
        let shown = (asked.starts_with("Away") && has(&chips, "Away until"))
            || (asked.starts_with("Maintenance") && has(&chips, "Maintenance until"));
        if !shown {
            chips.push(asked);
        }
    }
    chips
}

/// The cards the Settings page gains.
///
/// Wave 30D: each comes as a fold of the page (schedules, resources, drafts), with this
/// device's sign-in card beside them, so the page can put the everyday cards first.
pub(super) fn settings_parts(app: &App, now: f64, sign_in: Option<maud::Markup>) -> crate::views::settings::PageParts {
    let asked = asked_of(app);
    let ops = ops_of(app);
    let schedules = crate::views::qol::schedules_fold(&crate::views::qol::SettingsCards {
        desk: desk_of(app, now),
        asked: asked.as_deref(),
        notify: app.views.bridges.notify_test.is_some(),
        ops: ops.as_ref(),
        now,
    });
    let resources = source_of(app).map(|s| {
        crate::views::resources::settings_fold(s, desk_of(app, now), app.views.bridges.host_resources.is_some(), now)
    });
    let drafts = source_of(app).map(|s| crate::ops_state::drafts_fold(&s.routine_drafts()));
    crate::views::settings::PageParts {
        site_mode: super::quarantine_routes::site_mode_part(app, now),
        actions: super::quarantine_routes::actions_part(app, now),
        sign_in,
        folds: [Some(schedules), resources, drafts].into_iter().flatten().collect(),
        footer: Some(maud::html! {
            p.small { "Before you lean on SpudGuard, see the " a href=(crate::views::checklist::CHECKLIST_ANCHOR) { "readiness checklist" } " on the Overview, or the " a href=(crate::views::setup::SETUP_PATH) { "Setup guide" } "." }
        }),
    }
}

/// The backups card: on the Brief with a link, on the Backups page with the check.
pub(super) fn backup_card(app: &App, link: bool, now: f64) -> maud::Markup {
    let bridge = app.views.bridges.backup_verify.as_ref();
    let facts = bridge.and_then(|b| b.facts());
    let card = crate::views::qol::BackupCard {
        desk: desk_of(app, now),
        facts: facts.as_ref(),
        can_verify: bridge.is_some(),
        link,
    };
    if link { crate::views::qol::backup_card(&card) } else { crate::views::qol::backups_page(&card) }
}

/// What the Brief page gains under the brief: the week of verdicts and the backups card.
pub(super) fn brief_extras(app: &App, now: f64) -> maud::Markup {
    let receipt = match overview_of(app, now) {
        crate::live::LiveReading::Available(o) => crate::views::blackbox::receipt_card(&o.blackbox),
        _ => maud::html! {},
    };
    maud::html! {
        div.grid.c2 {
            (crate::views::overview::verdict_card(&dash_of(app)))
            (backup_card(app, true, now))
        }
        (receipt)
    }
}

/// The Backups page.
pub(super) fn backups_page(app: &App) -> String {
    let now = (app.api.clock)();
    let f = shared_frame("Backups", "How far the backups can be trusted, from what was measured.", "brief", app);
    crate::views::layout(&f, backup_card(app, false, now)).into_string()
}

/// What a case page gains: its export and a routine draft. Nothing on a console that offers
/// neither.
pub(super) fn case_part(app: &App, case: &str, now: f64) -> maud::Markup {
    let export = app.views.bridges.case_export.is_some();
    let desk = desk_of(app, now);
    // Wave 35G: the case's quarantine card and its community share come first.
    let actions = super::quarantine_routes::case_part(app, case, now);
    if !export && !app.views.bridges.preview && app.sign_in.as_ref().is_none_or(|si| si.admin.is_none()) {
        return actions;
    }
    maud::html! { (actions) (crate::views::qol::case_part(desk, case, asked_of(app).as_deref(), export)) }
}

/// The AI and models page.
pub(super) fn ai_models_page(app: &App, q: &crate::views::provider_studio::StudioQuery) -> String {
    let now = (app.api.clock)();
    let desk = desk_of(app, now);
    let asked = asked_of(app);
    let bridges = &app.views.bridges;
    let providers = bridges.oauth.as_ref().map(|o| o.providers());
    let current = bridges.agent_link.as_ref().and_then(|a| a.current());
    let (ai_used, ai_budget) = ai_calls(&overview_of(app, now));
    let studio = bridges.studio.as_ref().map(|b| {
        let tiles = b.tiles();
        let custom = b.custom_providers();
        let clamped = q
            .provider
            .as_deref()
            .filter(|p| tiles.iter().any(|t| t.id == *p))
            .map(|p| b.clamp_effort(p, q.effort.as_deref().unwrap_or("default")));
        crate::views::provider_studio::studio_card(&crate::views::provider_studio::StudioCard {
            desk,
            tiles: Some(&tiles),
            custom: &custom,
            query: q,
            clamped: clamped.as_deref(),
        })
    });
    let limits = hour_limits(app, now);
    let body = admin_forms::with_admin_page(app, crate::views::admin::Home::Models, asked.as_deref(), now, |admin| {
        crate::views::ai_models::render(&crate::views::ai_models::ModelsPage {
            admin,
            ai_used,
            ai_budget,
            oauth: crate::views::ai_models::OAuthCard { desk, providers: providers.as_deref() },
            line3: crate::views::ai_models::Line3Card {
                desk,
                current: current.as_ref(),
                asked: asked.as_deref(),
                can_test: bridges.agent_link.is_some(),
                can_keep_secret: bridges.preview || secret_dir(app).is_some(),
            },
            studio: studio.clone(),
            model_href: "/model",
            limits: &limits,
        })
    });
    let f = shared_frame(
        "AI & Models",
        "Which model each line asks, what the AI review may spend, and who else is asked for advice.",
        "models",
        app,
    );
    crate::views::layout(&f, body).into_string()
}

/// Each line's "Calls an hour" form on the AI and models page (Wave 34B): only for a fresh
/// sign-in on a console that takes changes, and only for a line whose hourly budget the manager
/// takes now, in the range it takes ([`crate::views::settings::offered_range`]). Nothing in the
/// demo or when the manager's settings cannot be read.
fn hour_limits(app: &App, now: f64) -> Vec<crate::views::admin::HourLimit> {
    use crate::model_control::Slot;
    let (Some(si), Some(live), Access::Session(s)) = (app.sign_in.as_ref(), app.views.live.as_ref(), &app.access)
    else {
        return Vec::new();
    };
    if super::may_not_change(app, si, now).is_some() {
        return Vec::new();
    }
    let crate::live::LiveReading::Available(all) = live.settings() else { return Vec::new() };
    Slot::ALL
        .into_iter()
        .filter_map(|slot| {
            let (_, setting, c) = crate::views::settings::changeable(&all, slot.per_hour())?;
            c.current.parse::<u32>().ok()?;
            let (lo, hi) = crate::views::settings::offered_range(slot.per_hour(), c)?;
            Some(crate::views::admin::HourLimit {
                slot,
                current: c.current.clone(),
                lo,
                hi,
                csrf: s.csrf.as_str().to_owned(),
                request_id: crate::phone::new_request_id().ok()?,
                last: setting.last_change.clone(),
            })
        })
        .collect()
}

/// The custom pack that was asked for, read again from its kept file.
enum Pack {
    None,
    NotKnown,
    Asked {
        name: String,
        sha256: String,
        at: i64,
        kept: std::result::Result<Box<(EffectiveSet, DiffReport)>, &'static str>,
    },
}

type EffectiveSet = spud_response::scenario_playbooks::custom::EffectivePlaybookSet;
type DiffReport = spud_response::scenario_playbooks::custom::PlaybookDiffReport;

/// What a merged set changes against the compiled playbooks.
fn diff_of(set: &EffectiveSet) -> DiffReport {
    use spud_response::scenario_playbooks::custom::{dry_run_diff, export_sanitized_pack};
    dry_run_diff(export_sanitized_pack(set, true).pack())
}

fn pack_now(app: &App, now: f64) -> Pack {
    if app.sign_in.is_none() && app.views.bridges.preview {
        // The demo: a made-up pack that tightens two scenarios, read from no file.
        return match crate::playbooks::checked(PackFormat::Toml, crate::playbooks::SAMPLE_PACK_TOML.as_bytes()) {
            Ok(set) => {
                let diff = diff_of(&set);
                Pack::Asked {
                    name: set.pack_name().to_owned(),
                    sha256: "5a".repeat(32),
                    at: now.floor() as i64 - 3_600,
                    kept: Ok(Box::new((set, diff))),
                }
            }
            Err(_) => Pack::None,
        };
    }
    let Some(inbox) = app.sign_in.as_ref().and_then(|si| si.settings.change_inbox.as_ref()) else { return Pack::None };
    let Ok(asked) = crate::changes::newest_asked(inbox) else { return Pack::NotKnown };
    let Some(a) = asked.iter().find(|a| a.setting == PLAYBOOK_PACK) else { return Pack::None };
    match OwnerRequest::parse(PLAYBOOK_PACK, &a.new_value) {
        Some(OwnerRequest::PlaybookPack(Some((sha256, name)))) => {
            let kept = match pack_dir(app) {
                Some(dir) => crate::playbooks::kept_pack(&dir, &sha256)
                    .map(|set| {
                        let diff = diff_of(&set);
                        Box::new((set, diff))
                    })
                    .map_err(|e| e.code()),
                None => Err("playbook_pack_unreadable"),
            };
            Pack::Asked { name, sha256, at: a.at, kept }
        }
        Some(_) => Pack::None,
        None => Pack::NotKnown,
    }
}

/// The Playbooks page.
pub(super) fn playbooks_page(app: &App) -> String {
    use crate::views::playbooks::{PackNow, PlaybooksPage};
    let now = (app.api.clock)();
    let pack = pack_now(app, now);
    let shown = match &pack {
        Pack::None => PackNow::None,
        Pack::NotKnown => PackNow::NotKnown,
        Pack::Asked { name, sha256, at, kept } => {
            PackNow::Asked { name, sha256, at: *at, kept: kept.as_ref().map(|k| (&k.0, &k.1)).map_err(|code| *code) }
        }
    };
    let page = PlaybooksPage {
        desk: desk_of(app, now),
        pack: shown,
        can_keep: app.views.bridges.preview || pack_dir(app).is_some(),
    };
    let f = shared_frame(
        "Playbooks",
        "See how SpudGuard reviews each kind of alert. A custom pack can make the built-in rules stricter.",
        "playbooks",
        app,
    );
    let actions = super::quarantine_routes::playbooks_part(app, now);
    crate::views::layout(&f, crate::views::playbooks::render_with(&page, actions)).into_string()
}

/// A file to keep: served as an attachment, never shown in the page, never cached (the console's
/// own `Cache-Control: no-store` is on every answer).
fn attachment(media_type: &'static str, file_name: &str, body: String) -> Response {
    let Ok(disposition) = HeaderValue::from_str(&format!("attachment; filename=\"{file_name}\"")) else {
        return console_error(ConsoleError::new(503, "export_headers"));
    };
    let mut res = (StatusCode::OK, body).into_response();
    let headers = res.headers_mut();
    headers.insert(axum::http::header::CONTENT_TYPE, HeaderValue::from_static(media_type));
    headers.insert(axum::http::header::CONTENT_DISPOSITION, disposition);
    res
}

/// The playbooks in force, written out without the operator's notes.
pub(super) fn playbooks_export(app: &App, format: PackFormat) -> Response {
    let set = match pack_now(app, (app.api.clock)()) {
        Pack::Asked { kept: Ok(kept), .. } => kept.0,
        // A pack that was asked for and cannot be read is never passed off as the compiled set.
        Pack::Asked { kept: Err(code), .. } => return console_error(ConsoleError::new(503, code)),
        Pack::NotKnown => return console_error(ConsoleError::new(503, "change_inbox_unreadable")),
        Pack::None => EffectiveSet::compiled(),
    };
    match crate::playbooks::export(&set, format) {
        Ok(exported) => attachment(format.media_type(), &exported.file_name, exported.text),
        Err(e) => console_error(e),
    }
}

/// Only a currently pending, validated provider address can be followed. The
/// request supplies no destination. Recheck the admin unlock before reading it.
pub(super) fn provider_visit(app: &App, path: &str) -> Response {
    let Some(crate::views::desk::Draw::Form(csrf)) = desk_of(app, (app.api.clock)()).admin() else {
        return console_error(ConsoleError::new(403, "admin_unlock_required"));
    };
    match pending_address(&app.views.bridges, csrf, path) {
        Some(uri) => see_other(&uri, None),
        None => console_error(ConsoleError::new(404, "provider_sign_in_expired")),
    }
}

/// CSRF-safe confirmation page for `GET /models/studio/callback?code=...&state=...`.
/// Never mutates state on GET: verifies an active admin unlock, matches the returned state
/// against a pending PKCE session inside the bridge, and renders a 1-click CSRF POST form.
pub(super) fn studio_callback(app: &App, host: &str, query: Option<&str>) -> Response {
    let Some(crate::views::desk::Draw::Form(csrf)) = desk_of(app, (app.api.clock)()).admin() else {
        return console_error(ConsoleError::new(403, "admin_unlock_required"));
    };
    let Some(bridge) = app.views.bridges.studio.as_ref() else {
        return console_error(ConsoleError::new(404, "not_found"));
    };
    let Some(raw_query) = query.filter(|q| {
        !q.is_empty()
            && q.len() <= crate::views::provider_studio::MAX_PASTED
            && !q.contains('#')
            && q.bytes().all(|b| b.is_ascii_graphic())
    }) else {
        return console_error(ConsoleError::new(400, "invalid_oauth_callback"));
    };
    let Some(provider_id) = bridge.match_callback(raw_query) else {
        return console_error(ConsoleError::new(404, "provider_sign_in_expired"));
    };
    if host.is_empty() || !host.bytes().all(|b| b.is_ascii_graphic() && !matches!(b, b'/' | b'?' | b'#' | b'@')) {
        return console_error(ConsoleError::new(400, "invalid_oauth_callback"));
    }
    let scheme = if app.via == crate::phone::Via::Public { "https" } else { "http" };
    let full_url = format!("{scheme}://{host}/models/studio/callback?{raw_query}");
    let tiles = bridge.tiles();
    let is_catalog = tiles.iter().any(|t| t.id == provider_id);
    let back_id = if is_catalog { provider_id.as_str() } else { crate::views::provider_studio::CUSTOM_OAUTH };
    let name = tiles
        .into_iter()
        .chain(bridge.custom_providers())
        .find(|t| t.id == provider_id)
        .map_or_else(|| provider_id.clone(), |t| t.name);
    done(
        app,
        "Finish provider sign-in",
        "models",
        crate::views::provider_studio::callback_confirm(csrf, &provider_id, back_id, &name, &full_url),
    )
}

fn pending_address(bridges: &crate::bridges::UiBridges, csrf: &str, path: &str) -> Option<String> {
    use crate::views::ai_models::{is_verification_uri, sign_in_path};
    let current = |source: &str, id: &str, uri: &str, remaining: u64| {
        remaining > 0 && is_verification_uri(uri) && sign_in_path(csrf, source, id, uri) == path
    };
    if let Some(bridge) = &bridges.oauth {
        for provider in bridge.providers() {
            if let Some(p) = provider.pending
                && crate::model_control::is_oauth_provider_id(&provider.id)
                && current("oauth", &provider.id, &p.verification_uri, p.expires_in_secs)
            {
                return Some(p.verification_uri);
            }
        }
    }
    let studio = bridges.studio.as_ref()?;
    for tile in studio.tiles().into_iter().chain(studio.custom_providers()) {
        if let Some(p) = tile.pending
            && crate::model_control::is_oauth_provider_id(&tile.id)
            && current("studio", &tile.id, &p.verification_uri, p.expires_in_secs)
        {
            return Some(p.verification_uri);
        }
    }
    None
}

/// One case as a document to keep.
pub(super) fn case_export(app: &App, case: &str, html: bool) -> Response {
    let Some(bridge) = app.views.bridges.case_export.as_ref() else {
        return console_error(ConsoleError::new(404, "not_found"));
    };
    let document = match bridge.export(case) {
        Ok(Some(export)) => export.document,
        Ok(None) => return console_error(ConsoleError::new(404, "case_not_found")),
        Err(e) => {
            return console_error(ConsoleError::new(
                503,
                if crate::validate::is_code(e.code()) { e.code() } else { "case_export_unavailable" },
            ));
        }
    };
    let short = case.get(4..16).unwrap_or("case");
    let (media_type, name, body) = if html {
        (
            "text/html; charset=utf-8",
            format!("spudguard-case-{short}.html"),
            crate::views::qol::export_document(app.views.banner, case, &document),
        )
    } else {
        match serde_json::to_string_pretty(&document) {
            Ok(text) => ("application/json", format!("spudguard-case-{short}.json"), text),
            Err(_) => return console_error(ConsoleError::new(503, "case_export_unavailable")),
        }
    };
    if body.len() > MAX_CASE_EXPORT_BYTES {
        return console_error(ConsoleError::new(503, "case_export_too_large"));
    }
    attachment(media_type, &name, body)
}

// --------------------------------------------------------------------------------- the forms

fn refused(app: &App, r: DeskRefusal, back: &str, nav: &'static str) -> Box<Response> {
    let page = phone_shell(app, "Not done", None, nav, true, crate::views::desk::refusal(&r, back));
    Box::new(html_status(r.status(), page))
}

/// The refusal of what was tried a moment ago, to be tried again after `wait` seconds.
fn too_soon(app: &App, wait: u64, back: &str, nav: &'static str) -> Box<Response> {
    let mut res = refused(app, DeskRefusal::TooSoon, back, nav);
    res.headers_mut().insert(axum::http::header::RETRY_AFTER, HeaderValue::from(wait));
    res
}

fn done(app: &App, title: &str, nav: &'static str, body: maud::Markup) -> Response {
    Html(phone_shell(app, title, None, nav, true, body)).into_response()
}

/// A signed-in session whose admin settings are unlocked now: the gate of every form that asks
/// the manager for something or reaches outside the console.
fn admin_session<'a>(app: &'a App, si: &SignInApp, form: &[(String, String)], keys: &[&str]) -> Outcome<&'a SignedIn> {
    let s = session(app, form, keys)?;
    admin_forms::desk(app, si)?;
    unlocked(app, si, s)?;
    Ok(s)
}

/// Write in the audit what an unlocked session is about to do. Refused when it is not unlocked.
fn audit(
    app: &App,
    si: &SignInApp,
    s: &SignedIn,
    kind: &str,
    what: Vec<(&str, spud_proto::Value)>,
) -> Outcome<admin::AdminAuth> {
    let mut store = store(app, si)?;
    admin::authorize(&mut store, s, kind, what).map_err(|e| refuse_error(app, e))
}

/// Ask the manager for `request` through the change inbox: once a request id, never for what was
/// asked last already, and only with the proof of the admin unlock beside it.
fn ask(
    app: &App,
    si: &SignInApp,
    s: &SignedIn,
    form: &[(String, String)],
    request: &OwnerRequest,
    back: &str,
    nav: &'static str,
) -> Outcome<()> {
    let (Some(request_id), Some(inbox_path)) =
        (field(form, "request_id").filter(|r| crate::validate::is_request_id(r)), &si.settings.change_inbox)
    else {
        return Err(not_asked(app, Refusal::BadForm));
    };
    let Some(new_value) = request.code() else { return Err(refused(app, DeskRefusal::BadValue, back, nav)) };
    let setting = request.setting();
    let unavailable = || not_asked(app, Refusal::Unavailable);
    let mut inbox = ChangeInbox::open(inbox_path).map_err(|_| unavailable())?;
    let seen = inbox.request(request_id).map_err(|_| unavailable())?;
    // What the manager holds in force, when it says: a request it refused is not what is in force.
    let in_force = in_force_code(app, setting);
    let old_value = match (&seen, &in_force) {
        (Some((_, old)), _) => old.clone(),
        // A draft replaces nothing: each is one more.
        (None, _) if setting == ROUTINE_DRAFT => NOT_SET.to_owned(),
        (None, Some(code)) => code.clone(),
        (None, None) => crate::changes::newest_asked(inbox_path)
            .map_err(|_| unavailable())?
            .iter()
            .find(|a| a.setting == setting)
            .map_or_else(|| NOT_SET.to_owned(), |a| a.new_value.clone()),
    };
    // Asking for "off" with nothing in force is asking for what is in force.
    let nothing_more =
        in_force.is_some() && old_value == NOT_SET && off_code(setting).as_deref() == Some(new_value.as_str());
    let change = NewChange { setting: setting.to_owned(), old_value, new_value, request_id: request_id.to_owned() };
    if seen.is_some() {
        // A form sent twice asks once; another one under its id is refused. Nothing is written.
        return match inbox.record(&change, &s.actor, (app.api.clock)()) {
            Ok(_) => Ok(()),
            Err(e) if e.code() == "request_conflict" => Err(not_asked(app, Refusal::Conflict)),
            Err(_) => Err(unavailable()),
        };
    }
    if change.old_value == change.new_value || nothing_more {
        return Err(refused(app, DeskRefusal::Same, back, nav));
    }
    if change.check().is_err() {
        return Err(refused(app, DeskRefusal::BadValue, back, nav));
    }
    let auth = audit(app, si, s, "admin_owner_request", vec![("setting", spud_proto::Value::from(setting))])?;
    record(app, &mut inbox, &change, s, &auth)
}

/// The value that turns off a setting the manager holds in force, as the console writes it.
/// `None` for the settings that only add (an away period, a maintenance window, a draft).
fn off_code(setting: &str) -> Option<String> {
    match setting {
        PLAYBOOK_PACK => OwnerRequest::PlaybookPack(None).code(),
        crate::changes::QUIET_HOURS => OwnerRequest::Quiet(None).code(),
        LINE3_AGENT => OwnerRequest::Line3(Line3Target::SecondModel).code(),
        _ => None,
    }
}

/// The code of what the manager holds in force of `setting` ([`crate::live::LiveSource::desk_in_force`]),
/// [`NOT_SET`] for nothing. `None` for a setting that only adds, or a manager that does not say.
fn in_force_code(app: &App, setting: &str) -> Option<String> {
    off_code(setting)?;
    match source_of(app)?.desk_in_force() {
        crate::live::LiveReading::Available(list) => {
            let code =
                list.into_iter().find(|(s, _)| s == setting).map_or_else(|| NOT_SET.to_owned(), |(_, code)| code);
            // Only a value the console itself could have written.
            (code == NOT_SET || OwnerRequest::parse(setting, &code).is_some()).then_some(code)
        }
        _ => None,
    }
}

/// A form that asks for one request and comes back to its card.
fn post_request(
    app: &App,
    si: &SignInApp,
    form: &[(String, String)],
    keys: &[&str],
    read: fn(&[(String, String)]) -> Option<OwnerRequest>,
    back: &str,
) -> Response {
    settle((|| {
        let s = admin_session(app, si, form, keys)?;
        let request = read(form).ok_or_else(|| refused(app, DeskRefusal::BadValue, back, "settings"))?;
        ask(app, si, s, form, &request, back, "settings")?;
        Ok(see_other(back, None))
    })())
}

fn post_routine_draft(app: &App, si: &SignInApp, form: &[(String, String)], case: &str) -> Response {
    let back = format!("/cases/{case}#case-keep");
    settle((|| {
        let s = admin_session(app, si, form, &["request_id", "note"])?;
        // Only of a case a store holds now.
        match app.views.live.as_ref().map(|l| l.case(case)) {
            Some(crate::live::LiveReading::Available(Some(found))) if found.id == case => {}
            Some(crate::live::LiveReading::Available(_)) => {
                return Err(refused(app, DeskRefusal::BadValue, &back, "cases"));
            }
            _ => return Err(not_asked(app, Refusal::Unavailable)),
        }
        let request = crate::qol::routine_draft_from(case, form)
            .filter(|r| matches!(r, OwnerRequest::RoutineDraft { note, .. } if !note.is_empty()))
            .ok_or_else(|| refused(app, DeskRefusal::BadValue, &back, "cases"))?;
        ask(app, si, s, form, &request, &back, "cases")?;
        Ok(done(app, "Routine draft", "cases", crate::views::qol::draft_asked(case)))
    })())
}

/// The sheet for a new sensor, from a signed-in session's form: the Machines page with it. It
/// reads only and writes nothing.
fn post_sensor_sheet(app: &App, form: &[(String, String)]) -> Response {
    settle((|| {
        session(app, form, &["add_arch", "add_host"])?;
        let sheet =
            (field(form, "add_arch").unwrap_or("").to_owned(), field(form, "add_host").unwrap_or("").trim().to_owned());
        Ok(Html(live_page(app, PageTarget::Machines(Some(sheet)))).into_response())
    })())
}

/// One test notification. It changes nothing, but it sends a message out of the console, so it
/// waits for the admin unlock as every other form that reaches outside does, and is written in
/// the audit before the bridge is asked.
fn post_notify_test(app: &App, si: &SignInApp, form: &[(String, String)]) -> Response {
    settle((|| {
        let s = admin_session(app, si, form, &[])?;
        let bridge = app
            .views
            .bridges
            .notify_test
            .as_ref()
            .ok_or_else(|| refused(app, DeskRefusal::NotOffered, QUIET_ANCHOR, "settings"))?;
        si.desk_limits.notify.take((app.api.clock)()).map_err(|wait| too_soon(app, wait, QUIET_ANCHOR, "settings"))?;
        audit(app, si, s, "admin_notify_test", vec![])?;
        Ok(done(app, "Test notification", "settings", crate::views::qol::notify_result(&bridge.send_test())))
    })())
}

fn post_backup_verify(app: &App, si: &SignInApp, form: &[(String, String)]) -> Response {
    settle((|| {
        let s = admin_session(app, si, form, &[])?;
        let bridge = app
            .views
            .bridges
            .backup_verify
            .as_ref()
            .ok_or_else(|| refused(app, DeskRefusal::NotOffered, BACKUPS_ANCHOR, "brief"))?;
        si.desk_limits.verify.take((app.api.clock)()).map_err(|wait| too_soon(app, wait, BACKUPS_ANCHOR, "brief"))?;
        audit(app, si, s, "admin_backup_verify", vec![])?;
        Ok(done(app, "Backups checked", "brief", crate::views::qol::verify_result(&bridge.verify())))
    })())
}

// --------------------------------------------------------------------------- the playbook pack

fn pack_refusal(r: PackRefusal) -> DeskRefusal {
    match r {
        PackRefusal::TooLarge => DeskRefusal::PackTooLarge,
        PackRefusal::NotAPack => DeskRefusal::NotAPack,
        PackRefusal::Loosens(errors) => {
            DeskRefusal::Loosens(errors.iter().map(|e| format!("{e} ({})", e.code())).collect())
        }
    }
}

/// The pack a form carries, measured before anything reads it.
fn pack_of<'f>(app: &App, form: &'f [(String, String)]) -> Outcome<(PackFormat, &'f str)> {
    let format =
        field(form, "format").and_then(PackFormat::from_code).ok_or_else(|| not_asked(app, Refusal::BadForm))?;
    let text = field(form, "pack").ok_or_else(|| not_asked(app, Refusal::BadForm))?;
    if text.len() > crate::playbooks::MAX_PACK_BYTES {
        return Err(refused(app, DeskRefusal::PackTooLarge, PACK_ANCHOR, "playbooks"));
    }
    Ok((format, text))
}

/// What a pack would change. Nothing is kept and nothing is asked.
fn post_pack_preview(app: &App, si: &SignInApp, form: &[(String, String)]) -> Response {
    settle((|| {
        admin_session(app, si, form, &["pack", "format"])?;
        let (format, text) = pack_of(app, form)?;
        let (pack, diff) = crate::playbooks::preview(format, text.as_bytes())
            .map_err(|r| refused(app, pack_refusal(r), PACK_ANCHOR, "playbooks"))?;
        // A pack that could not be asked for is not previewed as one that could: the name is
        // refused here exactly as it is when the pack is applied.
        if !crate::owner_requests::is_pack_name(&pack.pack_name) {
            return Err(refused(app, DeskRefusal::BadValue, PACK_ANCHOR, "playbooks"));
        }
        let page = crate::views::playbooks::PreviewPage {
            desk: desk_of(app, (app.api.clock)()),
            name: &pack.pack_name,
            diff: &diff,
            text,
            format,
            can_keep: pack_dir(app).is_some(),
        };
        Ok(done(app, "Preview of a pack", "playbooks", crate::views::playbooks::preview(&page)))
    })())
}

/// Ask for a pack, or for none. The pack is checked again, whole, before it is kept: one that
/// loosens anything is refused here as it was in the preview.
fn post_pack_apply(app: &App, si: &SignInApp, form: &[(String, String)]) -> Response {
    let no = |r: DeskRefusal| refused(app, r, PACK_ANCHOR, "playbooks");
    settle((|| {
        let s = admin_session(app, si, form, &["request_id", "action", "format", "pack"])?;
        match field(form, "action") {
            Some("clear") => {
                ask(app, si, s, form, &OwnerRequest::PlaybookPack(None), PACK_ANCHOR, "playbooks")?;
                return Ok(see_other(PACK_ANCHOR, None));
            }
            Some("apply") => {}
            _ => return Err(not_asked(app, Refusal::BadForm)),
        }
        let (format, text) = pack_of(app, form)?;
        let set = crate::playbooks::checked(format, text.as_bytes()).map_err(|r| no(pack_refusal(r)))?;
        if !crate::owner_requests::is_pack_name(set.pack_name()) {
            return Err(no(DeskRefusal::BadValue));
        }
        let dir = pack_dir(app).ok_or_else(|| no(DeskRefusal::NoFolder))?;
        let kept = crate::playbooks::keep_pack(&dir, &set).map_err(|_| no(DeskRefusal::NotKept))?;
        let request = OwnerRequest::PlaybookPack(Some((kept.sha256.clone(), kept.pack_name.clone())));
        if let Err(not) = ask(app, si, s, form, &request, PACK_ANCHOR, "playbooks") {
            // Not asked, so the file is not kept either, unless it was there before or the newest
            // request names it.
            let named = asked_of(app).is_some_and(|list| {
                list.iter().any(|a| a.setting == PLAYBOOK_PACK && a.new_value.contains(&kept.sha256))
            });
            if kept.new && !named {
                crate::playbooks::drop_pack(&dir, &kept.sha256);
            }
            return Err(not);
        }
        Ok(see_other(PACK_ANCHOR, None))
    })())
}

// ------------------------------------------------------------------------- provider sign-in

fn post_oauth(app: &App, si: &SignInApp, form: &[(String, String)], step: &str) -> Response {
    let no = |r: DeskRefusal| refused(app, r, OAUTH_ANCHOR, "models");
    settle((|| {
        let keys: &[&str] = if step == "paste" { &["provider", "pasted"] } else { &["provider"] };
        let s = admin_session(app, si, form, keys)?;
        let bridge = app.views.bridges.oauth.as_ref().ok_or_else(|| no(DeskRefusal::NotOffered))?;
        // Only a provider the manager names, by its own id.
        let id = field(form, "provider")
            .filter(|id| crate::model_control::is_oauth_provider_id(id))
            .ok_or_else(|| not_asked(app, Refusal::BadForm))?;
        if !bridge.providers().iter().any(|p| p.id == id) {
            return Err(no(DeskRefusal::BadValue));
        }
        let pasted = match step {
            "paste" => Some(
                field(form, "pasted")
                    .map(str::trim)
                    .filter(|p| {
                        !p.is_empty()
                            && p.len() <= crate::views::provider_studio::MAX_PASTED
                            && !p.chars().any(char::is_control)
                    })
                    .ok_or_else(|| no(DeskRefusal::BadValue))?,
            ),
            _ => None,
        };
        if step != "disconnect" {
            si.desk_limits.oauth.take((app.api.clock)()).map_err(|wait| too_soon(app, wait, OAUTH_ANCHOR, "models"))?;
        }
        audit(
            app,
            si,
            s,
            "admin_provider_sign_in",
            vec![("provider", spud_proto::Value::from(id)), ("step", spud_proto::Value::from(step))],
        )?;
        let failed = |e: crate::bridges::BridgeError| {
            no(DeskRefusal::Refused(crate::bridges::code_or(Some(e.code()), "not_known")))
        };
        match step {
            "start" => bridge.start(id).map(|_| see_other(OAUTH_ANCHOR, None)).map_err(failed),
            "paste" => bridge
                .finish_paste(id, pasted.unwrap_or_default())
                .map(|poll| done(app, "Provider sign-in", "models", crate::views::ai_models::oauth_poll(poll)))
                .map_err(failed),
            "poll" => bridge
                .poll(id)
                .map(|poll| done(app, "Provider sign-in", "models", crate::views::ai_models::oauth_poll(poll)))
                .map_err(failed),
            _ => bridge.disconnect(id).map(|()| see_other(OAUTH_ANCHOR, None)).map_err(failed),
        }
    })())
}

/// Save a public OAuth app configuration from Provider Studio. Never accepts a client secret.
fn post_studio_save_app(app: &App, si: &SignInApp, form: &[(String, String)]) -> Response {
    use crate::views::provider_studio as studio;
    let no = |r: DeskRefusal| refused(app, r, studio::STUDIO_ANCHOR, "models");
    settle((|| {
        const SAVE_KEYS: [&str; 12] = [
            "provider",
            "custom_id",
            "label",
            "flow",
            "client_id",
            "scopes",
            "authorize_url",
            "device_authorization_url",
            "token_url",
            "api_base",
            "redirect_uri",
            "resource",
        ];
        let s = admin_session(app, si, form, &SAVE_KEYS)?;
        let bridge = app.views.bridges.studio.as_ref().ok_or_else(|| no(DeskRefusal::NotOffered))?;
        let raw_provider = field(form, "provider").map(str::trim).ok_or_else(|| not_asked(app, Refusal::BadForm))?;
        let is_custom = raw_provider == studio::CUSTOM_OAUTH;
        let tiles = bridge.tiles();
        let target_id = if is_custom {
            let id = field(form, "custom_id")
                .map(str::trim)
                .filter(|id| crate::model_control::is_oauth_provider_id(id))
                .ok_or_else(|| no(DeskRefusal::BadValue))?;
            // Reject collisions with any catalog provider id or built-in oauth_id.
            let reserved = id == studio::CUSTOM_OAUTH
                || matches!(id, "openrouter_pkce" | "github_device")
                || tiles.iter().any(|t| t.id == id)
                || crate::bridges::catalog::PROVIDERS.iter().any(|(cid, ..)| *cid == id);
            if reserved {
                return Err(no(DeskRefusal::BadValue));
            }
            id
        } else {
            if !crate::bridges::is_provider_id(raw_provider) || raw_provider == "openrouter" {
                return Err(no(DeskRefusal::BadValue));
            }
            if !tiles.iter().any(|t| t.id == raw_provider && t.methods.signs_in()) {
                return Err(no(DeskRefusal::BadValue));
            }
            raw_provider
        };
        let clean = |name: &str, max: usize| -> Outcome<Option<String>> {
            match field(form, name).map(str::trim).filter(|v| !v.is_empty()) {
                None => Ok(None),
                Some(v) if v.len() <= max && !v.chars().any(char::is_control) => Ok(Some(v.to_owned())),
                Some(_) => Err(no(DeskRefusal::BadValue)),
            }
        };
        let client_id = clean("client_id", studio::MAX_CLIENT_ID)?.ok_or_else(|| no(DeskRefusal::BadValue))?;
        let flow = match clean("flow", 16)? {
            None => None,
            Some(f) if matches!(f.as_str(), "pkce" | "device") => Some(f),
            Some(_) => return Err(no(DeskRefusal::BadValue)),
        };
        let scopes: Vec<String> = match clean("scopes", studio::MAX_SCOPES)? {
            None => Vec::new(),
            Some(s) => s.split_whitespace().map(str::to_owned).collect(),
        };
        if scopes.len() > 16 {
            return Err(no(DeskRefusal::BadValue));
        }
        let label = if is_custom { clean("label", studio::MAX_OAUTH_LABEL)? } else { None };
        let api_base = clean("api_base", studio::MAX_OAUTH_URL)?;
        if !is_custom && api_base.is_some() {
            return Err(no(DeskRefusal::BadValue));
        }
        let oauth_app = crate::bridges::StudioOAuthApp {
            provider: target_id.to_owned(),
            label,
            flow,
            client_id,
            scopes,
            authorize_url: clean("authorize_url", studio::MAX_OAUTH_URL)?,
            device_authorization_url: clean("device_authorization_url", studio::MAX_OAUTH_URL)?,
            token_url: clean("token_url", studio::MAX_OAUTH_URL)?,
            api_base,
            redirect_uri: clean("redirect_uri", studio::MAX_OAUTH_URL)?,
            resource: clean("resource", studio::MAX_OAUTH_URL)?,
        };
        si.desk_limits
            .studio
            .take((app.api.clock)())
            .map_err(|wait| too_soon(app, wait, studio::STUDIO_ANCHOR, "models"))?;
        audit(
            app,
            si,
            s,
            "admin_provider_studio",
            vec![("provider", spud_proto::Value::from(target_id)), ("step", spud_proto::Value::from("save_app"))],
        )?;
        let failed = |e: crate::bridges::BridgeError| {
            no(DeskRefusal::Refused(crate::bridges::code_or(Some(e.code()), "not_known")))
        };
        bridge
            .save_app(&oauth_app)
            .map(|()| {
                done(
                    app,
                    "OAuth app saved",
                    "models",
                    studio::save_app_result(if is_custom { studio::CUSTOM_OAUTH } else { target_id }),
                )
            })
            .map_err(failed)
    })())
}

// ----------------------------------------------------------------------- the provider studio

/// One press in the provider studio. Every one needs the admin unlock and is written in the
/// audit first; every one but a cancel is spaced like a test. A key typed for a check goes to
/// the bridge for that one check and is wiped with the form.
fn post_studio(app: &App, si: &SignInApp, form: &[(String, String)], step: &str) -> Response {
    use crate::views::provider_studio as studio;
    let no = |r: DeskRefusal| refused(app, r, studio::STUDIO_ANCHOR, "models");
    settle((|| {
        // The session, its token and the unlock come first, whatever else the form says. The
        // fields a check may carry are read from the compiled catalog, which reads no file and
        // takes no lock: the bridge is not asked for anything before the unlock is proven.
        let named = field(form, "provider").filter(|id| crate::model_control::is_oauth_provider_id(id));
        let mut keys: Vec<&str> = vec!["provider"];
        match step {
            "paste" => keys.push("pasted"),
            "verify" => {
                keys.extend(["with", "key"]);
                let spec = named.and_then(|id| crate::bridges::catalog::PROVIDERS.iter().find(|p| p.0 == id));
                keys.extend(
                    spec.iter()
                        .flat_map(|p| p.5.iter())
                        .map(|f| f.trim_start_matches('!').split(':').next().unwrap_or_default())
                        .filter(|n| crate::validate::is_code(n) && !matches!(*n, "csrf" | "provider" | "with" | "key")),
                );
            }
            _ => {}
        }
        let s = admin_session(app, si, form, &keys)?;
        let bridge = app.views.bridges.studio.as_ref().ok_or_else(|| no(DeskRefusal::NotOffered))?;
        // Only a provider the manager names, by its own id (catalog tile or configured custom OIDC).
        let id = named.ok_or_else(|| not_asked(app, Refusal::BadForm))?;
        let tiles = bridge.tiles();
        let custom = bridge.custom_providers();
        let is_catalog = tiles.iter().any(|t| t.id == id);
        let tile = tiles.iter().chain(custom.iter()).find(|t| t.id == id).ok_or_else(|| no(DeskRefusal::BadValue))?;
        let fits = match step {
            "start" | "paste" | "poll" => tile.methods.signs_in(),
            "refresh" => tile.connected,
            "teams" => tile.id == "vercel" && tile.connected,
            _ => true,
        };
        if !fits {
            return Err(no(DeskRefusal::BadValue));
        }
        let typed = match (step, field(form, "with")) {
            ("verify", Some("key")) => {
                let key = field(form, "key").filter(|k| !k.is_empty());
                if key.is_some_and(|k| k.len() > studio::MAX_KEY || k.chars().any(char::is_control)) {
                    return Err(no(DeskRefusal::BadValue));
                }
                let mut fields = Vec::new();
                for f in tile.fields.iter().filter(|f| crate::validate::is_code(&f.name)) {
                    match field(form, &f.name).map(str::trim).filter(|v| !v.is_empty()) {
                        Some(v)
                            if v.len() > 512
                                || v.chars().any(char::is_control)
                                || (!f.options.is_empty() && !f.options.iter().any(|o| o == v)) =>
                        {
                            return Err(no(DeskRefusal::BadValue));
                        }
                        Some(v) => fields.push((f.name.clone(), v.to_owned())),
                        None if f.required => return Err(no(DeskRefusal::BadValue)),
                        None => {}
                    }
                }
                Some(crate::bridges::StudioKey { fields, key: key.map(|k| zeroize::Zeroizing::new(k.to_owned())) })
            }
            ("verify", None) if tile.connected => None,
            ("verify", _) => return Err(no(DeskRefusal::BadValue)),
            _ => None,
        };
        if typed.is_some() && !(tile.methods.api_key || tile.methods.local_url) {
            return Err(no(DeskRefusal::BadValue));
        }
        let pasted = match step {
            "paste" => Some(
                field(form, "pasted")
                    .map(str::trim)
                    .filter(|p| !p.is_empty() && p.len() <= studio::MAX_PASTED && !p.chars().any(char::is_control))
                    .ok_or_else(|| no(DeskRefusal::BadValue))?,
            ),
            _ => None,
        };
        if step != "cancel" {
            si.desk_limits
                .studio
                .take((app.api.clock)())
                .map_err(|wait| too_soon(app, wait, studio::STUDIO_ANCHOR, "models"))?;
        }
        audit(
            app,
            si,
            s,
            "admin_provider_studio",
            vec![("provider", spud_proto::Value::from(id)), ("step", spud_proto::Value::from(step))],
        )?;
        let failed = |e: crate::bridges::BridgeError| {
            no(DeskRefusal::Refused(crate::bridges::code_or(Some(e.code()), "not_known")))
        };
        let back = if is_catalog {
            format!("/models?provider={id}#provider-drawer")
        } else {
            format!("/models?provider={}#provider-drawer", studio::CUSTOM_OAUTH)
        };
        let back_id = if is_catalog { id } else { studio::CUSTOM_OAUTH };
        match step {
            "start" => bridge.begin_sign_in(id).map(|_| see_other(&back, None)).map_err(failed),
            "paste" => bridge
                .finish_paste(id, pasted.unwrap_or_default())
                .map(|poll| done(app, "Provider sign-in", "models", studio::poll_result(poll, back_id)))
                .map_err(failed),
            "poll" => bridge
                .poll(id)
                .map(|poll| done(app, "Provider sign-in", "models", studio::poll_result(poll, back_id)))
                .map_err(failed),
            "cancel" => bridge.cancel(id).map(|()| see_other(&back, None)).map_err(failed),
            "verify" => bridge
                .verify(id, typed.as_ref())
                .map(|v| done(app, "Connection check", "models", studio::verify_result(&v, back_id)))
                .map_err(failed),
            "refresh" => bridge
                .refresh_models(id)
                .map(|m| done(app, "Models", "models", studio::models_result(&m, back_id)))
                .map_err(failed),
            _ => bridge
                .vercel_teams()
                .map(|t| done(app, "Vercel teams", "models", studio::teams_result(&t)))
                .map_err(failed),
        }
    })())
}

// -------------------------------------------------------------------- the black box, at random

/// Pull a sensor's black box, chosen at random, for inspection. Off unless the console's
/// settings switch it on; needs the admin unlock and is written in the audit first.
fn post_blackbox_audit(app: &App, si: &SignInApp, form: &[(String, String)]) -> Response {
    let no = |r: DeskRefusal| refused(app, r, crate::views::blackbox::BLACKBOX_ANCHOR, "machines");
    settle((|| {
        let s = admin_session(app, si, form, &[])?;
        let bridge = app.views.bridges.blackbox_audit.as_ref().ok_or_else(|| no(DeskRefusal::NotOffered))?;
        si.desk_limits
            .verify
            .take((app.api.clock)())
            .map_err(|wait| too_soon(app, wait, crate::views::blackbox::BLACKBOX_ANCHOR, "machines"))?;
        audit(app, si, s, "admin_blackbox_spot_audit", vec![("target", spud_proto::Value::from("random"))])?;
        let failed = |e: crate::bridges::BridgeError| {
            no(DeskRefusal::Refused(crate::bridges::code_or(Some(e.code()), "not_known")))
        };
        bridge
            .spot_audit()
            .map(|r| done(app, "Black box inspection", "machines", crate::views::blackbox::spot_audit_receipt(&r)))
            .map_err(failed)
    })())
}

/// Pull the black box of the one sensor named, over a window of 5, 15, 30 or 60 minutes ending
/// now (Wave 30A). Under the same switch as the random inspection; needs the admin unlock, is
/// budgeted with it and is written in the audit first.
fn post_blackbox_pull(app: &App, si: &SignInApp, form: &[(String, String)]) -> Response {
    use crate::views::blackbox::{BLACKBOX_ANCHOR, PULL_WINDOWS, device_pull_receipt};
    let no = |r: DeskRefusal| refused(app, r, BLACKBOX_ANCHOR, "machines");
    settle((|| {
        let s = admin_session(app, si, form, &["device", "window"])?;
        let bridge = app.views.bridges.blackbox_audit.as_ref().ok_or_else(|| no(DeskRefusal::NotOffered))?;
        si.desk_limits
            .verify
            .take((app.api.clock)())
            .map_err(|wait| too_soon(app, wait, BLACKBOX_ANCHOR, "machines"))?;
        let device = field(form, "device")
            .filter(|d| crate::validate::is_sha256_hex(d))
            .ok_or_else(|| no(DeskRefusal::BadValue))?;
        let window_secs = field(form, "window")
            .filter(|w| PULL_WINDOWS.iter().any(|(secs, _)| secs == w))
            .and_then(|w| w.parse::<u64>().ok())
            .filter(|w| crate::bridges::PULL_WINDOWS_SECS.contains(w))
            .ok_or_else(|| no(DeskRefusal::BadValue))?;
        let short = device.get(..12).unwrap_or(device);
        audit(
            app,
            si,
            s,
            "admin_blackbox_device_pull",
            vec![("device", spud_proto::Value::from(short)), ("window_secs", spud_proto::Value::from(window_secs))],
        )?;
        let failed = |e: crate::bridges::BridgeError| {
            no(DeskRefusal::Refused(crate::bridges::code_or(Some(e.code()), "not_known")))
        };
        let asked = crate::bridges::BlackboxPullRequest { device: device.to_owned(), window_secs };
        bridge
            .pull_device(&asked)
            .map(|r| done(app, "Black box pull", "machines", device_pull_receipt(&r)))
            .map_err(failed)
    })())
}

// --------------------------------------------------------------------------------- line 3

const LINE3_KEYS: [&str; 7] = ["request_id", "kind", "connector", "url", "auth", "secret", "per_hour"];

/// An external agent as a form gave it, and the secret typed with it. The address may be typed
/// as the page draws a loopback tunnel's, without its scheme (`127.0.0.1:<port><path>`): it is
/// taken as `http://127.0.0.1:<port><path>` ([`crate::owner_requests::agent_url_from_form`]).
fn agent_of(form: &[(String, String)]) -> Option<(Connector, String, AgentAuth, Option<&str>, u32)> {
    let connector = Connector::from_code(field(form, "connector")?)?;
    let url = crate::owner_requests::agent_url_from_form(field(form, "url")?.trim());
    let auth = AgentAuth::from_code(field(form, "auth")?)?;
    let secret = field(form, "secret").filter(|s| !s.is_empty());
    let per_hour = field(form, "per_hour").filter(|n| crate::changes::is_number_code(n))?.parse::<u32>().ok()?;
    let fine = crate::owner_requests::is_agent_url(&url)
        && (1..=crate::owner_requests::MAX_AGENT_PER_HOUR).contains(&per_hour)
        && secret.is_none_or(crate::owner_requests::is_agent_secret);
    fine.then_some((connector, url, auth, secret, per_hour))
}

/// The digest of the secret kept for `url`: of what was asked last, else of what is in force.
/// The one secret that is used without being typed again, and only for that address.
fn kept_secret_sha(app: &App, url: &str) -> Option<String> {
    let asked = asked_of(app)
        .and_then(|list| list.into_iter().find(|a| a.setting == LINE3_AGENT))
        .and_then(|a| OwnerRequest::parse(LINE3_AGENT, &a.new_value));
    let from = |t: Option<Line3Target>| match t {
        Some(Line3Target::External(a)) if a.url == url => a.secret_sha256,
        _ => None,
    };
    let asked = match asked {
        Some(OwnerRequest::Line3(t)) => from(Some(t)),
        _ => None,
    };
    let in_force = || match in_force_code(app, LINE3_AGENT).and_then(|c| OwnerRequest::parse(LINE3_AGENT, &c)) {
        Some(OwnerRequest::Line3(t)) => from(Some(t)),
        _ => None,
    };
    asked.or_else(in_force).or_else(|| from(app.views.bridges.agent_link.as_ref().and_then(|b| b.current())))
}

/// Try an external agent's address once. Nothing is kept and nothing is asked.
fn post_line3_test(app: &App, si: &SignInApp, form: &[(String, String)]) -> Response {
    let no = |r: DeskRefusal| refused(app, r, LINE3_ANCHOR, "models");
    settle((|| {
        let s = admin_session(app, si, form, &LINE3_KEYS)?;
        let bridge = app.views.bridges.agent_link.as_ref().ok_or_else(|| no(DeskRefusal::NotOffered))?;
        // Before any store is opened, and before anything is sent.
        si.desk_limits.line3.take((app.api.clock)()).map_err(|wait| too_soon(app, wait, LINE3_ANCHOR, "models"))?;
        let (connector, url, auth, typed, _) = agent_of(form)
            .filter(|_| field(form, "kind") == Some("external_agent"))
            .ok_or_else(|| no(DeskRefusal::BadValue))?;
        let secret = match (typed, kept_secret_sha(app, &url), secret_dir(app)) {
            (Some(secret), _, _) => Some(zeroize::Zeroizing::new(secret.to_owned())),
            (None, Some(sha), Some(dir)) => {
                Some(crate::owner_requests::read_agent_secret(&dir, &sha).map_err(|_| no(DeskRefusal::NotKept))?)
            }
            _ => None,
        };
        audit(app, si, s, "admin_line3_test", vec![("connector", spud_proto::Value::from(connector.code()))])?;
        let found = bridge.test(&AgentLinkProbe { connector, url, auth, secret });
        // Only a status, a time and a code, whatever answered.
        let found = crate::bridges::AgentLinkResult {
            status: found.status.filter(|s| (100..=599).contains(s)),
            error_code: found.error_code.map(|c| crate::bridges::code_or(Some(&c), "agent_unreachable")),
            ..found
        };
        Ok(done(app, "Connection test", "models", crate::views::ai_models::line3_test_result(&found)))
    })())
}

/// Ask for what line 3 asks: the second model, or an external agent for advice.
fn post_line3_apply(app: &App, si: &SignInApp, form: &[(String, String)]) -> Response {
    let no = |r: DeskRefusal| refused(app, r, LINE3_ANCHOR, "models");
    settle((|| {
        let s = admin_session(app, si, form, &LINE3_KEYS)?;
        match field(form, "kind") {
            Some("second_model") => {
                ask(app, si, s, form, &OwnerRequest::Line3(Line3Target::SecondModel), LINE3_ANCHOR, "models")?;
                return Ok(see_other(LINE3_ANCHOR, None));
            }
            Some("external_agent") => {}
            _ => return Err(not_asked(app, Refusal::BadForm)),
        }
        let (connector, url, auth, typed, per_hour) = agent_of(form).ok_or_else(|| no(DeskRefusal::BadValue))?;
        let dir = secret_dir(app);
        if typed.is_some() && dir.is_none() {
            return Err(no(DeskRefusal::NoFolder));
        }
        // The secret's file is there before the manager can be told of it.
        let saved = match (typed, &dir) {
            (Some(secret), Some(dir)) => {
                Some(crate::owner_requests::keep_agent_secret(dir, secret).map_err(|_| no(DeskRefusal::NotKept))?)
            }
            _ => None,
        };
        let secret_sha256 = saved.as_ref().map(|(sha, _)| sha.clone()).or_else(|| kept_secret_sha(app, &url));
        // An agent is never asked without its secret: the manager could not sign a call to it.
        if secret_sha256.is_none() {
            return Err(no(DeskRefusal::NoSecret));
        }
        let request = OwnerRequest::Line3(Line3Target::External(ExternalAgent {
            connector,
            url: url.clone(),
            auth,
            secret_sha256,
            per_hour,
        }));
        if let Err(not) = ask(app, si, s, form, &request, LINE3_ANCHOR, "models") {
            // Not asked, so the secret is not kept either, unless it was there before or what was
            // asked last names it.
            if let (Some((sha, true)), Some(dir)) = (&saved, &dir)
                && kept_secret_sha(app, &url).as_deref() != Some(sha.as_str())
            {
                crate::owner_requests::drop_agent_secret(dir, sha);
            }
            return Err(not);
        }
        Ok(see_other(LINE3_ANCHOR, None))
    })())
}

/// Save a reviewed plan. A service restart or a sensor rollout is always a separate step.
fn post_resources(app: &App, si: &SignInApp, form: &[(String, String)]) -> Response {
    use crate::resources::ResourceEdit;
    let (back, nav) = match field(form, "scope") {
        Some("sensor" | "reset") => ("/machines#machines-h", "machines"),
        Some("fleet") => (crate::views::resources::FLEET_ANCHOR, "settings"),
        _ => (crate::views::resources::HOST_ANCHOR, "settings"),
    };
    let no = |r| refused(app, r, back, nav);
    settle((|| {
        let session = admin_session(app, si, form, ResourceEdit::keys(form))?;
        let bridge = app.views.bridges.host_resources.as_ref().ok_or_else(|| no(DeskRefusal::NotOffered))?;
        let (revision, edit) = ResourceEdit::parse(form).ok_or_else(|| no(DeskRefusal::BadValue))?;
        audit(app, si, session, "admin_resource_budget", vec![("scope", spud_proto::Value::from(edit.kind()))])?;
        bridge.save(revision, edit).map_err(|e| {
            no(match e.code() {
                "resource_plan_changed" => DeskRefusal::PlanChanged,
                "resource_tuning_off" => DeskRefusal::NotOffered,
                "too_many_sensor_overrides" => DeskRefusal::BadValue,
                "database_busy" => DeskRefusal::Busy,
                _ => DeskRefusal::PlanUnavailable,
            })
        })?;
        Ok(see_other(back, None))
    })())
}

// ---------------------------------------------------------------------------------- the door

/// One of this module's forms. `None` for a path that is none of them.
pub(super) fn post(app: &App, si: &SignInApp, path: &str, form: &[(String, String)]) -> Option<Response> {
    Some(match path {
        "/settings/resources" => post_resources(app, si, form),
        "/machines/sensor-sheet" => post_sensor_sheet(app, form),
        "/settings/notify-test" => post_notify_test(app, si, form),
        "/settings/away" => {
            post_request(app, si, form, &["request_id", "state", "hours", "note"], crate::qol::away_from, AWAY_ANCHOR)
        }
        "/settings/maintenance" => post_request(
            app,
            si,
            form,
            &["request_id", "state", "minutes", "machine", "note"],
            crate::qol::maintenance_from,
            AWAY_ANCHOR,
        ),
        "/settings/quiet-hours" => post_request(
            app,
            si,
            form,
            &["request_id", "state", "start", "end", "wake_on_high"],
            crate::qol::quiet_from,
            QUIET_ANCHOR,
        ),
        "/backups/verify" => post_backup_verify(app, si, form),
        "/playbooks/preview" => post_pack_preview(app, si, form),
        "/playbooks/apply" => post_pack_apply(app, si, form),
        "/models/oauth/start" => post_oauth(app, si, form, "start"),
        "/models/oauth/paste" => post_oauth(app, si, form, "paste"),
        "/models/oauth/poll" => post_oauth(app, si, form, "poll"),
        "/models/oauth/disconnect" => post_oauth(app, si, form, "disconnect"),
        "/models/line3/test" => post_line3_test(app, si, form),
        "/models/line3/apply" => post_line3_apply(app, si, form),
        "/models/studio/start" => post_studio(app, si, form, "start"),
        "/models/studio/paste" => post_studio(app, si, form, "paste"),
        "/models/studio/poll" => post_studio(app, si, form, "poll"),
        "/models/studio/cancel" => post_studio(app, si, form, "cancel"),
        "/models/studio/verify" => post_studio(app, si, form, "verify"),
        "/models/studio/refresh" => post_studio(app, si, form, "refresh"),
        "/models/studio/teams" => post_studio(app, si, form, "teams"),
        "/models/studio/save-app" => post_studio_save_app(app, si, form),
        "/machines/blackbox-audit" => post_blackbox_audit(app, si, form),
        "/machines/blackbox-pull" => post_blackbox_pull(app, si, form),
        path => post_routine_draft(app, si, form, crate::phone::routine_draft_case(path)?),
    })
}

#[cfg(test)]
#[path = "../desk_server_tests.rs"]
mod tests;
