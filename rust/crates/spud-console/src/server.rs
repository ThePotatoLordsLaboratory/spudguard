//! Read-only console HTTP boundary. Every page/API requires bearer authentication.
//! Mutations are refused, so this entrypoint cannot bypass session CSRF or hold authority.
//!
//! The one exception is opt-in ([`router_with_sign_in`], the live console only): with sign-in
//! set up ([`crate::phone::SignInSettings`]) a session cookie stands in for the bearer header,
//! `/sign-in` is open, and four POST paths take forms (sign in, sign out, sign out everywhere,
//! record an answer), each with the session's CSRF token and a matching `Origin`. Without the
//! settings nothing here changes.
use crate::{
    api::Api,
    cases::{CaseQuery, Source},
    error::{ConsoleError, Result},
    sources::{Reading, Views, Why},
};
use axum::{
    Router,
    extract::{Request, State},
    http::{HeaderValue, StatusCode},
    middleware::{self, Next},
    response::{Html, IntoResponse, Response},
};
use serde::Deserialize;
use spud_proto::types::{CaseId, EventId};
use std::net::SocketAddr;
use std::sync::Arc;
use subtle::ConstantTimeEq;
use tokio::sync::Semaphore;
use tower_http::{limit::RequestBodyLimitLayer, set_header::SetResponseHeaderLayer};

mod admin_forms;
mod desk_forms;
mod quarantine_routes;

const MAX_BLOCKING_READ_JOBS: usize = 2;
/// Community batches built at once (Wave 38B): each reads and scrubs up to 5,000 cases.
const MAX_COMMUNITY_BATCH_JOBS: usize = 2;
/// The threads a program that serves the console gives its blocking work: the pages', one for the
/// test of a model, one for what a form sends outside the console (a provider, an agent, a test
/// notification), one for a check of the backups and one to spare, so that no page waits for any
/// of them.
pub const BLOCKING_THREADS: usize = MAX_BLOCKING_READ_JOBS + 5;
/// Line 3 asked about a case from the console (Wave 33): at most this many an hour, and no two
/// closer than [`LINE3_SPACING_SECONDS`]. One at a time (its own place). 240 (Wave 34B, was 20):
/// enough that triage by hand is never held up, still a stop to a storm of presses.
pub const LINE3_PER_HOUR: usize = 240;
/// The least time between two asks of Line 3 from the console (Wave 34B: 2, was 5).
pub const LINE3_SPACING_SECONDS: f64 = 2.0;
/// `Retry-After` of a refused ask: the spacing, in whole seconds.
const LINE3_RETRY_AFTER: &str = "2";
/// Cases on Needs you given 1-tap rulings, at most (each is read like a case page).
pub const MAX_QUICK_RULINGS: usize = 10;
/// Form bodies read at once: a slow body holds one of these, never a page's place.
const MAX_FORM_BODIES: usize = 4;
/// The time a form body may take to arrive.
pub const BODY_SECONDS: u64 = 10;
/// The time one request may take inside the router, its form body and work included.
pub const REQUEST_SECONDS: u64 = 15;
/// The time a POST of "Ask Line 3 (Auto-decide)" may take inside the router (Wave 33 pass 2): an
/// external agent in the cloud takes seconds to answer. Only that POST, and only one at a time
/// (its own permit, `line3_decide_permit`), so no page waits behind it. Within the listener's 20
/// seconds for any request ([`crate::listener::DEFAULT_REQUEST_SECONDS`]; 30 seconds here, and 35
/// there, in Wave 33 pass 2 only).
pub const LINE3_REQUEST_SECONDS: u64 = 18;
const _: () =
    assert!(REQUEST_SECONDS < LINE3_REQUEST_SECONDS && crate::bridges::LINE3_DECIDE_SECONDS < LINE3_REQUEST_SECONDS);
// Complete layout success bound; allocation happens before this check.
const MAX_OFFLINE_CASE_PAGE_BYTES: usize = 256 * 1024;

/// View selection only: not source admission, authentication or live evidence.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum CasePageMode {
    /// Existing API/overview behavior, including the default executable.
    #[default]
    Disabled,
    /// Private, read-only active case snapshot from a caller-admitted offline Api.
    OfflineSnapshot,
    /// A running manager's state, read live and read-only through `Views::live`
    /// ([`crate::live::LiveSource`]). Serves the overview, case list and case pages,
    /// notifications and source. The mode authenticates no source either.
    LiveShadow,
}

// Reserved selectors are checked while borrowed, before owning URI input.
enum PageTarget {
    Existing {
        path: String,
        query: String,
    },
    OfflineCase(EventId),
    /// A display switch: set the cookie, go back.
    Display(crate::display::Change),
    Home,
    CaseList(crate::case_list::ListQuery),
    Sensors,
    Inventory,
    Models,
    ApprovalSetup,
    /// The step-by-step setup guide (Wave 30B), on either console.
    Setup,
    /// Connections: the filter, the format, and (HTML only) the timed read-only view asked for
    /// with exactly `live=1`.
    Traffic(crate::traffic::TrafficFilter, TrafficFormat, bool),
    /// Traffic: a day, or the newest; and the timed read-only view asked for with exactly
    /// `live=1` (never with a day).
    Network(Option<time::Date>, bool),
    /// The sanitized printable report (only when its input is configured).
    PrintableExport,
    /// Another opt-in page (only when the file it reads is configured).
    OptIn(crate::opt_in::OptInPage),
    LiveOverview,
    /// Needs you; with `decided=<case>`, after Line 3 was asked about that case (Wave 34).
    LiveNeedsYou(Option<String>),
    NeedsYou,
    LiveCases(crate::case_list::ListQuery),
    LiveCase(String),
    LiveNotifications(crate::live::LiveNotificationQuery),
    LiveSource,
    LiveModel,
    /// The daily brief of a day, or the newest.
    Brief(Option<String>),
    /// The machines the site names, each with how its sensor is doing; with the processor and the
    /// name when the sheet for one more sensor was asked for.
    Machines(Option<(String, String)>),
    /// The Black-box pulls page of a live console (Wave 30A): the newest pulls and one page of
    /// the search of what they brought back, as asked.
    BlackboxPulls(crate::bridges::BlackboxSearchQuery),
    /// The AI and models page of either console, with the provider studio's choice.
    AiModels(crate::views::provider_studio::StudioQuery),
    /// The Playbooks page of either console.
    Playbooks,
    /// The playbooks in force, as a file to keep.
    PlaybooksExport(crate::playbooks::PackFormat),
    /// The Backups page of either console.
    Backups,
    /// Local, session-bound continuation of a provider sign-in already under way.
    ProviderVisit(String),
    /// Local, CSRF-safe confirmation page for a PKCE browser redirect returning to this console.
    StudioCallback(Option<String>),
    /// One case as a document to keep: a page when set, else JSON.
    CaseExport(String, bool),
    /// The Settings page of either console: what to look for and which group to open.
    Settings(crate::settings::SettingsQuery),
    /// The phone's sign-in page (live console with sign-in only).
    SignIn {
        back: String,
        message: Option<&'static str>,
    },
    /// The "This was wrong" step of a case (live console with sign-in only).
    Wrong {
        id: String,
        shown: String,
        today: bool,
    },
    /// The page that follows a community batch being built, by its job token (Wave 39N; live
    /// console with sign-in only).
    BatchStatus(String),
    /// The confirm step of a change of a setting (live console with sign-in only): it writes
    /// nothing.
    ChangeConfirm {
        setting: String,
        old: String,
        value: String,
    },
    /// Isolated WebAuthn passkey & hardware-key ceremony page (only when `admin_passkeys_file` is set).
    PasskeyCeremony {
        back: Option<String>,
    },
}

enum TrafficFormat {
    Html,
    Json,
    Csv,
}

/// Whether a query tries to ask for the timed view in any way but the one exact `live=1`: a field
/// whose name, percent-decoded and in any case, begins with `live`. Such a query is refused, even
/// where other fields are ignored, so no ignored field ever turns the reload on.
fn live_attempt(query: Option<&str>) -> bool {
    let Some(q) = query else { return false };
    q.split('&').any(|pair| {
        let key = pair.split('=').next().unwrap_or("");
        let mut decoded = Vec::with_capacity(key.len());
        let bytes = key.as_bytes();
        let mut i = 0;
        let hex = |b: Option<&u8>| b.and_then(|b| char::from(*b).to_digit(16));
        while let Some(&b) = bytes.get(i) {
            match (b, hex(bytes.get(i + 1)), hex(bytes.get(i + 2))) {
                (b'%', Some(h), Some(l)) => {
                    decoded.push((h * 16 + l) as u8);
                    i += 3;
                }
                (b, _, _) => {
                    decoded.push(b);
                    i += 1;
                }
            }
        }
        decoded.get(..4).is_some_and(|k| k.eq_ignore_ascii_case(b"live"))
    })
}

/// `/traffic`'s query with the timed view's one exact `live=1` taken out, and whether it was
/// there. The raw bound is checked before splitting; twice is refused; anything else that names
/// `live` stays in the rest, where the filter's own grammar refuses it as an unknown field.
/// Wave 31 pass 3: an empty raw pair (a leading, trailing or doubled `&`) is refused before
/// `live=1` is taken out, so taking it out never closes the gap; a named field with an empty
/// value, as the manual form sends, is not an empty pair.
fn traffic_live(query: &str) -> Result<(bool, String)> {
    if query.len() > 256 {
        return Err(ConsoleError::invalid_query());
    }
    let pairs: Vec<&str> = query.split('&').collect();
    match pairs.iter().filter(|p| **p == "live=1").count() {
        0 => Ok((false, query.to_owned())),
        1 if pairs.iter().any(|p| p.is_empty()) => Err(ConsoleError::invalid_query()),
        1 => Ok((true, pairs.into_iter().filter(|p| *p != "live=1").collect::<Vec<_>>().join("&"))),
        _ => Err(ConsoleError::invalid_query()),
    }
}

/// Needs you's query (Wave 34): exactly one `decided=<case id>` ([`crate::answers::is_case_id`])
/// names the case Line 3 was just asked about; any other query names none and is ignored, as
/// Needs you always ignored its query. Nothing but a case id is read from it.
fn decided_query(query: &str) -> Option<String> {
    query.strip_prefix("decided=").filter(|id| crate::answers::is_case_id(id)).map(str::to_owned)
}

/// `/brief`'s query: nothing, or exactly one real `day=YYYY-MM-DD`.
fn brief_query(query: Option<&str>) -> Result<Option<String>> {
    match query {
        None | Some("") => Ok(None),
        Some(q) => match q.strip_prefix("day=").filter(|d| crate::live::is_calendar_day(d)) {
            Some(day) => Ok(Some(day.to_owned())),
            None => Err(ConsoleError::invalid_query()),
        },
    }
}

impl PageTarget {
    /// The pages both consoles serve at one address. A page takes no input and ignores a query; a
    /// file to keep refuses one. A case's document is only of a canonical case id.
    fn shared(pages: CasePageMode, uri: &axum::http::Uri) -> Result<Option<Self>> {
        use crate::playbooks::PackFormat;
        let path = uri.path();
        let file =
            |target: Self| if uri.query().is_some() { Err(ConsoleError::invalid_query()) } else { Ok(Some(target)) };
        match path {
            // The studio's choice is read leniently: what it does not know is left out.
            "/models" => {
                return Ok(Some(Self::AiModels(crate::views::provider_studio::StudioQuery::parse(uri.query()))));
            }
            "/models/studio/callback" => return Ok(Some(Self::StudioCallback(uri.query().map(str::to_owned)))),
            "/playbooks" => return Ok(Some(Self::Playbooks)),
            "/backups" => return Ok(Some(Self::Backups)),
            "/playbooks/export.toml" => return file(Self::PlaybooksExport(PackFormat::Toml)),
            "/playbooks/export.json" => return file(Self::PlaybooksExport(PackFormat::Json)),
            _ => {}
        }
        if path.strip_prefix("/models/sign-in/").is_some_and(crate::validate::is_sha256_hex) {
            return file(Self::ProviderVisit(path.to_owned()));
        }
        let Some(rest) = path.strip_prefix("/cases/").filter(|_| pages != CasePageMode::Disabled) else {
            return Ok(None);
        };
        let (id, html) = match (rest.strip_suffix("/export.json"), rest.strip_suffix("/export.html")) {
            (Some(id), _) => (id, false),
            (_, Some(id)) => (id, true),
            _ => return Ok(None),
        };
        if !crate::answers::is_case_id(id) {
            return Err(ConsoleError::new(400, "invalid_event_id"));
        }
        file(Self::CaseExport(id.to_owned(), html))
    }

    /// Pages of a live-shadow console. Every query is validated against allowlists.
    fn live(uri: &axum::http::Uri, sign_in: bool, admin: bool, passkeys: bool) -> Result<Option<Self>> {
        let query = uri.query().unwrap_or("");
        Ok(Some(match uri.path() {
            "/settings/passkey" if sign_in && passkeys => {
                let back = if query.is_empty() {
                    None
                } else if query == "back=models" {
                    Some("models".to_owned())
                } else {
                    return Err(ConsoleError::invalid_query());
                };
                Self::PasskeyCeremony { back }
            }
            "/sign-in" if sign_in => {
                // What the page does not understand is left out; `back` must be a console path.
                let params = crate::api::parse_query(query).unwrap_or_default();
                let back = crate::phone::back_target(crate::api::param(&params, "back"));
                let message = match crate::api::param(&params, "done") {
                    Some("signed_out") => Some("signed_out"),
                    _ => None,
                };
                Self::SignIn { back, message }
            }
            path if sign_in && path.starts_with("/cases/") && path.ends_with("/wrong") => {
                let id = path.strip_prefix("/cases/").and_then(|p| p.strip_suffix("/wrong")).unwrap_or("");
                if !crate::answers::is_case_id(id) {
                    return Err(ConsoleError::new(400, "invalid_event_id"));
                }
                // `shown=<digest>`, and `&back=today` from a check card on Today.
                let (shown, today) = match query.strip_suffix("&back=today") {
                    Some(rest) => (rest, true),
                    None => (query, false),
                };
                let shown = shown
                    .strip_prefix("shown=")
                    .filter(|h| crate::answers::is_sha256(h))
                    .ok_or(ConsoleError::invalid_query())?;
                Self::Wrong { id: id.to_owned(), shown: shown.to_owned(), today }
            }
            "/settings/change" if sign_in => {
                // Only the three fields the fold's form sends, each of its own shape.
                let params = crate::api::parse_query(query).map_err(|_| ConsoleError::invalid_query())?;
                let field = |k: &str| crate::api::param(&params, k).map(str::to_owned);
                let (Some(setting), Some(old), Some(value)) = (field("setting"), field("old"), field("value")) else {
                    return Err(ConsoleError::invalid_query());
                };
                let number = crate::changes::is_number_setting(&setting)
                    && crate::changes::is_old_code(&old)
                    && crate::changes::is_number_code(&value);
                let switch = admin
                    && crate::changes::SWITCHES.contains(&setting.as_str())
                    && crate::changes::is_switch_code(&old)
                    && crate::changes::is_switch_code(&value);
                if params.len() != 3 || !(number || switch) {
                    return Err(ConsoleError::invalid_query());
                }
                Self::ChangeConfirm { setting, old, value }
            }
            // Exactly `job=` and a job token; anything else is refused, never guessed.
            crate::phone::COMMUNITY_BATCH_STATUS_PATH if sign_in => {
                Self::BatchStatus(quarantine_routes::batch_status_query(query).ok_or(ConsoleError::invalid_query())?)
            }
            "/" => Self::LiveOverview,
            // Only `decided=<case id>` is read (Wave 34); anything else is left out, as before.
            "/needs-you" => Self::LiveNeedsYou(decided_query(query)),
            // What the list does not understand is left out, never refused.
            "/case-list" => Self::LiveCases(crate::case_list::ListQuery::parse(uri.query())),
            "/notifications" => Self::LiveNotifications(crate::live::LiveNotificationQuery::parse(query)?),
            "/source" => Self::LiveSource,
            "/model" => Self::LiveModel,
            // What the sheet's form did not send is left out, never refused.
            "/machines" => Self::Machines(desk_forms::sheet_query(query)),
            // Every field of its own shape; anything else is refused, never guessed.
            "/machines/blackbox" => Self::BlackboxPulls(desk_forms::blackbox_query(query)?),
            "/brief" => Self::Brief(brief_query(uri.query())?),
            "/settings" => Self::Settings(crate::settings::SettingsQuery::parse(uri.query())),
            path => match path.strip_prefix("/cases/") {
                Some(id) => {
                    if uri.query().is_some() {
                        return Err(ConsoleError::invalid_query());
                    }
                    let id = Some(id).filter(|id| id.len() == 68).ok_or(ConsoleError::new(400, "invalid_event_id"))?;
                    EventId::parse(id).map_err(|_| ConsoleError::new(400, "invalid_event_id"))?;
                    Self::LiveCase(id.to_owned())
                }
                None => return Ok(None),
            },
        }))
    }

    fn from_uri(app: &App, uri: &axum::http::Uri) -> Result<Self> {
        let pages = app.pages;
        let sign_in = app.sign_in.is_some();
        let admin = app.sign_in.as_ref().is_some_and(|s| s.admin.is_some());
        let passkeys =
            app.sign_in.as_ref().and_then(|s| s.admin.as_ref()).is_some_and(|a| a.settings.passkeys_file.is_some());
        let network_configured = app.views.network_summary_dir.is_some();
        let desk = app.views.desk.is_some();
        let config = &app.api.config;
        if let Some(target) = Self::shared(pages, uri)? {
            return Ok(target);
        }
        if pages == CasePageMode::LiveShadow
            && let Some(target) = Self::live(uri, sign_in, admin, passkeys)?
        {
            return Ok(target);
        }
        let path = uri.path();
        // Opt-in only: without its file a page's path stays an ordinary 404 below.
        if let Some(page) = crate::opt_in::OptInPage::at(path, config) {
            if uri.query().is_some() {
                return Err(ConsoleError::invalid_query());
            }
            return Ok(match page {
                crate::opt_in::OptInPage::PrintableReport => Self::PrintableExport,
                page => Self::OptIn(page),
            });
        }
        // On the offline console, only with something for them to read.
        if desk && pages != CasePageMode::LiveShadow {
            match path {
                "/machines" => return Ok(Self::Machines(desk_forms::sheet_query(uri.query().unwrap_or("")))),
                "/brief" => return Ok(Self::Brief(brief_query(uri.query())?)),
                _ => {}
            }
        }
        if path == "/display" {
            return Ok(Self::Display(crate::display::Change::parse(uri.query().unwrap_or(""))?));
        }
        if path == "/network" {
            // The timed view: exactly `live=1`, the newest day only. Any other try at it is
            // refused, set up or not; a day is never read with it.
            if uri.query() == Some("live=1") {
                return Ok(Self::Network(None, true));
            }
            if live_attempt(uri.query()) {
                return Err(ConsoleError::invalid_query());
            }
            let day = if network_configured { crate::network::query(uri.query())? } else { None };
            return Ok(Self::Network(day, false));
        }
        if let Some(format) = match path {
            "/traffic" => Some(TrafficFormat::Html),
            "/traffic.json" => Some(TrafficFormat::Json),
            "/traffic.csv" => Some(TrafficFormat::Csv),
            _ => None,
        } {
            // Only the page takes the timed view; an export refuses `live` as an unknown field.
            let (live, rest) = match format {
                TrafficFormat::Html => traffic_live(uri.query().unwrap_or(""))?,
                _ => (false, uri.query().unwrap_or("").to_owned()),
            };
            return Ok(Self::Traffic(crate::traffic::TrafficFilter::parse(&rest)?, format, live));
        }
        if pages == CasePageMode::OfflineSnapshot && (path == "/cases" || path.starts_with("/cases/")) {
            // Some("") is a query too. Never decode, copy or inspect its content.
            if uri.query().is_some() {
                return Err(ConsoleError::invalid_query());
            }
            let id = path
                .strip_prefix("/cases/")
                .filter(|id| id.len() == 68)
                .ok_or(ConsoleError::new(400, "invalid_event_id"))?;
            // Exact canonical EventId rejects escapes, extra segments and UUIDs.
            let event = EventId::parse(id).map_err(|_| ConsoleError::new(400, "invalid_event_id"))?;
            return Ok(Self::OfflineCase(event));
        }
        if path == "/case-list" {
            // What the list does not understand is left out, never refused (`case_list`).
            return Ok(Self::CaseList(crate::case_list::ListQuery::parse(uri.query())));
        }
        if path == "/settings" {
            // The same: an unknown key or group is left out, never refused or echoed.
            return Ok(Self::Settings(crate::settings::SettingsQuery::parse(uri.query())));
        }
        // Phone pages. Query strings are ignored: these pages take no input.
        match path {
            "/" => return Ok(Self::Home),
            "/needs-you" => return Ok(Self::NeedsYou),
            "/sensors" => return Ok(Self::Sensors),
            "/inventory" => return Ok(Self::Inventory),
            "/setup/approvals" => return Ok(Self::ApprovalSetup),
            "/setup" => return Ok(Self::Setup),
            // The Model page; `/ai` is its older address. A live console has a Model page of its own
            // at `/model` (above), and shows this one at `/ai` only.
            "/model" | "/ai" => return Ok(Self::Models),
            _ => {}
        }
        Ok(Self::Existing { path: path.to_owned(), query: uri.query().unwrap_or("").to_owned() })
    }
}

fn frame(title: &str, sub: Option<&str>, nav: &'static str, app: &App) -> crate::views::Frame {
    crate::views::Frame {
        title: title.into(),
        sub: sub.map(str::to_owned),
        nav,
        network: app.views.network_summary_dir.is_some(),
        desk: app.views.desk.is_some(),
        banner: app.views.banner,
        display: app.display,
        here: app.here.as_ref().clone(),
        needs: offline_needs(app).count(),
        ..Default::default()
    }
}

/// What the offline console reads for Today and Needs you, on every page (the count is in the
/// navigation).
struct OfflineDay {
    now: f64,
    status: serde_json::Value,
    facets: Option<serde_json::Value>,
    sensors: Reading<crate::sources::SensorReport>,
    coverage: Reading<crate::sources::CoverageReport>,
    models: Reading<crate::sources::ModelStatus>,
    home_review: Reading<crate::views::home::CaseList>,
    review: Reading<crate::views::home::CaseList>,
    pending: Reading<Vec<crate::sources::PendingDecision>>,
    case_links: bool,
}

/// Cases waiting for review on the Needs you page, at most.
const MAX_NEEDS_CASES: u32 = 50;

impl OfflineDay {
    fn read(app: &App) -> Self {
        let api = &app.api;
        let now = (api.clock)();
        OfflineDay {
            now,
            status: api.overview(),
            facets: api.facets(Source::Active).ok(),
            sensors: app.views.sensors.sensors(now),
            coverage: app.views.coverage.coverage(),
            models: app.views.models.models(),
            home_review: needs_review_reading(api, crate::views::home::MAX_HOME_CASES as u32),
            review: needs_review_reading(api, MAX_NEEDS_CASES),
            pending: app.views.case_detail.pending_decisions(),
            case_links: app.pages == CasePageMode::OfflineSnapshot,
        }
    }

    fn input(&self) -> crate::views::home::HomeInput<'_> {
        crate::views::home::HomeInput {
            status: &self.status,
            facets: self.facets.as_ref(),
            now: self.now,
            sensors: &self.sensors,
            coverage: &self.coverage,
            models: &self.models,
            needs_review: &self.home_review,
            pending: &self.pending,
            case_links: self.case_links,
        }
    }

    fn needs(&self) -> crate::views::needs_you::NeedList {
        crate::views::today_offline::needs(&self.input(), &self.review)
    }
}

fn offline_needs(app: &App) -> crate::views::needs_you::NeedList {
    OfflineDay::read(app).needs()
}

fn needs_you_page(app: &App) -> String {
    let day = OfflineDay::read(app);
    let needs = day.needs();
    let mut f = frame("Needs you", Some("What waits for you, the most important first, and why."), "needs-you", app);
    f.needs = needs.count();
    let quarantine = quarantine_routes::needs_part(app, (app.api.clock)());
    crate::views::layout(&f, maud::html! { (quarantine) (crate::views::needs_you::render(&needs)) }).into_string()
}

/// A page of a live-shadow console. It shows no banner, whatever the caller set: the mode
/// marker in the header says what the manager does for real (`views::mode`).
fn live_frame(title: &str, sub: &str, nav: &'static str, app: &App) -> crate::views::Frame {
    crate::views::Frame {
        title: title.into(),
        sub: Some(sub.to_owned()),
        nav,
        banner: None,
        live: true,
        network: app.views.network_summary_dir.is_some(),
        change_controls: app.sign_in.as_ref().is_some_and(|si| {
            si.admin.is_some() || si.settings.change_inbox.is_some() || si.settings.answer_inbox.is_some()
        }),
        mode: Some(crate::views::mode::ModeMarker::not_connected()),
        display: app.display,
        here: app.here.as_ref().clone(),
        sign_in: app.sign_in.as_ref().map(|_| match app.access {
            Access::Session(_) => crate::views::SignInFooter::SignedIn,
            _ => crate::views::SignInFooter::SignedOut,
        }),
        ..Default::default()
    }
}

/// The frame of a page both consoles serve. On a live console it is every live page's: the live
/// navigation, the mode marker and the count of what waits, and no banner.
fn shared_frame(title: &str, sub: &str, nav: &'static str, app: &App) -> crate::views::Frame {
    if app.pages != CasePageMode::LiveShadow {
        return frame(title, Some(sub), nav, app);
    }
    let mut f = live_frame(title, sub, nav, app);
    if let Some(live) = app.views.live.as_ref() {
        let day = crate::views::today_live::LiveDay::read(live.as_ref(), (app.api.clock)());
        f.needs = day.needs().count();
        f.mode = Some(crate::views::mode::ModeMarker::from_health(&day.health));
    }
    f
}

/// The frame of a page that reads nothing of the manager's stores (Wave 30A, a locked Black-box
/// pulls page): on a live console the live navigation and the mode marker, drawn from the health
/// record alone. No case, queue or source is read, so the count of what waits is not given.
fn health_frame(title: &str, sub: &str, nav: &'static str, app: &App) -> crate::views::Frame {
    if app.pages != CasePageMode::LiveShadow {
        return frame(title, Some(sub), nav, app);
    }
    let mut f = live_frame(title, sub, nav, app);
    if let Some(live) = app.views.live.as_ref() {
        let now = (app.api.clock)();
        let health = match live.health() {
            crate::live::LiveReading::Available(h) => {
                crate::live::LiveReading::Available(crate::live::Overview::from_health(&h, now))
            }
            crate::live::LiveReading::Busy => crate::live::LiveReading::Busy,
            crate::live::LiveReading::Unavailable(code) => crate::live::LiveReading::Unavailable(code),
        };
        f.mode = Some(crate::views::mode::ModeMarker::from_health(&health));
    }
    f
}

/// One page of a live-shadow console. A busy or unreadable store is part of the page, not a failure.
fn live_page(app: &App, target: PageTarget) -> String {
    let Some(live) = app.views.live.as_ref() else {
        let body = crate::views::notice(
            crate::logic::Tone::Unknown,
            "Not connected.",
            "No live manager state is connected to this console.",
        );
        return crate::views::layout(&live_frame("Live console", "Not connected", "overview", app), body).into_string();
    };
    let now = (app.api.clock)();
    let day = crate::views::today_live::LiveDay::read(live.as_ref(), now);
    let (mut frame, body) = match target {
        PageTarget::LiveNeedsYou(decided) => {
            let needs = day.needs();
            let mut rulings = needs_rulings(app, live.as_ref(), &needs, now, decided.as_deref());
            // Wave 39E: a network glance on the first case rows, for every visitor.
            rulings.per_case_net = needs_net_glances(app, live.as_ref(), &needs);
            // Wave 36A: Line 3's decision is read first, before the quarantine summary.
            let prompt = rulings.prompt.take();
            (
                live_frame("Needs you", "What waits for you, the most important first, and why.", "needs-you", app),
                maud::html! { @if let Some(p) = prompt { (p) } (quarantine_routes::needs_part(app, now)) (crate::views::needs_you::render_with(&needs, &rulings)) },
            )
        }
        PageTarget::LiveCases(query) => {
            let listing = crate::case_list::read_live(live.as_ref(), &query, now);
            let mut f = live_frame("Cases", "", "cases", app);
            f.sub = None;
            f.here = query.href();
            (
                f,
                maud::html! { (crate::views::case_list::render(&listing)) (quarantine_routes::case_list_part(app, now)) },
            )
        }
        PageTarget::LiveCase(id) => {
            let mut f = live_frame("Case", "", "cases", app);
            f.sub = None;
            (f, live_case_page(app, live.as_ref(), &id, now))
        }
        PageTarget::LiveNotifications(query) => (
            live_frame("Notifications", "The outbox, by state", "notifications", app),
            crate::views::live::render_notifications(&query, &live.notifications(&query)),
        ),
        PageTarget::LiveSource => (
            live_frame(
                "Sensors and inputs",
                "Where the manager is in each input, the sensors it has heard from, and what it did not read",
                "source",
                app,
            ),
            maud::html! {
                (crate::views::live::render_source(&live.source(), now))
                (crate::views::sensors::coverage_card(&app.views.coverage.coverage()))
            },
        ),
        PageTarget::LiveModel => {
            let briefs = live.briefs(crate::model::WEEK);
            let check = live.qualification();
            let page = crate::model::ModelPage::live_from(&crate::model::LiveInputs {
                health: &day.health,
                brief: &day.brief,
                briefs: &briefs,
                check: &check,
                now,
            });
            let mut f = live_frame("Model", "", "model", app);
            f.sub = None;
            let choose = app.sign_in.as_ref().is_some_and(|si| si.admin.is_some());
            (
                f,
                maud::html! {
                    @if choose { p { a.button href=(crate::views::admin::MODELS_ANCHOR) { "Choose the models in Settings" } } }
                    (crate::views::model::render(&page))
                },
            )
        }
        PageTarget::Brief(asked) => (
            live_frame("Daily brief", BRIEF_SUB, "brief", app),
            maud::html! { (brief_body(live.as_ref(), asked.as_deref(), now)) (desk_forms::brief_extras(app, now)) },
        ),
        PageTarget::Machines(sheet) => (
            live_frame("Machines", MACHINES_SUB, "machines", app),
            desk_forms::machines_page(app, live.as_ref(), &day.health, sheet.as_ref(), now),
        ),
        PageTarget::Settings(query) => {
            let reading = crate::views::settings::with_geoip_setting(
                live.settings(),
                app.views.geoip_dir.as_deref(),
                app.views.geoip_status.as_deref(),
            );
            let mut f = live_frame("Settings", SETTINGS_SUB, "settings", app);
            f.here = query.href();
            // The requests the change inbox holds, read-only (a missing inbox has none).
            let asked = app
                .sign_in
                .as_ref()
                .and_then(|si| si.settings.change_inbox.as_ref())
                .map(|p| crate::changes::newest_asked(p));
            let asked = asked.as_ref().map(|a| a.as_ref().ok().map(Vec::as_slice));
            let change = change_access(app, now, asked);
            let view =
                crate::views::settings::SettingsView { reading: &reading, query: &query, display: app.display, change };
            let sign_in = app.sign_in.as_ref().map(|si| {
                let signed = match &app.access {
                    Access::Session(s) => Some((s.as_ref(), now)),
                    _ => None,
                };
                // Who is signed in is for a signed-in device only; nothing is read for anyone else.
                let devices =
                    signed.map(|(s, _)| crate::phone::devices(&si.settings.operator_store, &s.token, now).ok());
                let answers = si.settings.answer_inbox.is_some();
                // Cross-device QR pairing only makes sense when a reachable public_host is
                // configured; never emit an unreachable loopback http://127.0.0.1 URL in a QR code.
                let pairing_url = si.settings.public_host.as_deref().map(|h| format!("https://{h}/sign-in"));
                crate::views::phone::settings_part_with_qr(
                    signed,
                    answers,
                    devices.as_ref().map(Option::as_deref),
                    pairing_url.as_deref(),
                )
            });
            let parts = desk_forms::settings_parts(app, now, sign_in);
            let admin = app.sign_in.as_ref().and_then(|si| si.admin.as_ref().map(|desk| (si, desk)));
            let body = match admin {
                Some((si, desk)) => admin_forms::settings_page_live(app, si, desk, &view, asked.flatten(), now, &parts),
                None => {
                    let modes = admin_forms::modes_now(app);
                    let card = crate::views::settings::ModeCard {
                        modes: modes.as_ref(),
                        access: crate::views::settings::ModeAccess::Off,
                        asked: None,
                        now,
                    };
                    crate::views::settings::render_page(&view, None, Some(&card), &parts)
                }
            };
            // The two panes (Wave 31): the categories beside the same cards.
            (f, crate::views::settings::studio(&view, admin.is_some(), &parts, body))
        }
        _ => {
            let mut f = live_frame("Today", "", "overview", app);
            f.sub = None;
            let health = match live.health() {
                crate::live::LiveReading::Available(h) => Some(h),
                _ => None,
            };
            let inbox = app.sign_in.as_ref().and_then(|si| si.settings.answer_inbox.as_deref());
            let cards =
                crate::check_cards::CheckCards::read(live.as_ref(), health.as_ref(), inbox, card_access(app, now), now);
            // What waits and the five lines, once for the hero, Today and the figures.
            let needs = day.needs();
            let lines = day.lines(&needs);
            let today = crate::views::today_live::today_parts_of(&day, &needs, &lines, Some(&cards));
            // The answer first, then the four figures, then Today and the panels (Wave 30E).
            let parts = desk_forms::overview_parts(
                app,
                desk_forms::OverviewInput {
                    health: &day.health,
                    marks: crate::views::machines::fleet_marks(&day.health),
                    needs: &needs,
                    model: lines.iter().find(|l| l.key == "model"),
                    record: day.record_signal(),
                    review: day.review_today(),
                    today,
                },
                now,
            );
            f.hero = Some(crate::views::overview::hero(&lines, parts.marks, parts.chips));
            (
                f,
                maud::html! {
                    (parts.body)
                    (crate::opt_in::links(&app.api.config))
                },
            )
        }
    };
    frame.needs = day.needs().count();
    frame.mode = Some(crate::views::mode::ModeMarker::from_health(&day.health));
    crate::views::layout(&frame, body).into_string()
}

/// The Brief page's line under its heading.
const BRIEF_SUB: &str = "What the manager wrote about one day: what waited for you, what happened and what it decided.";
/// The Machines page's line under its heading.
const MACHINES_SUB: &str = "Every machine your site names, and whether its sensor is reporting.";

/// The Brief page: the day asked for, or the newest.
fn brief_body(source: &dyn crate::live::LiveSource, asked: Option<&str>, now: f64) -> maud::Markup {
    let days = source.brief_days();
    let newest = match &days {
        crate::live::LiveReading::Available(days) => days.first().cloned(),
        _ => None,
    };
    let day = asked.map(str::to_owned).or(newest);
    let brief = day.as_deref().map(|d| source.brief_of(d));
    crate::views::brief::render(&crate::views::brief::BriefPage {
        days: &days,
        day: day.as_deref(),
        brief: brief.as_ref(),
        now,
    })
}

/// The Machines page outside the live console.
fn machines_body(
    app: &App,
    source: &dyn crate::live::LiveSource,
    sheet: Option<&(String, String)>,
    now: f64,
) -> maud::Markup {
    desk_forms::machines_page(app, source, &desk_forms::overview_of(app, now), sheet, now)
}

/// The offline console's Brief or Machines page, from what it was given for them.
fn offline_desk_page(
    app: &App,
    title: &str,
    sub: &str,
    nav: &'static str,
    body: impl FnOnce(&dyn crate::live::LiveSource, f64) -> maud::Markup,
) -> Response {
    let Some(desk) = app.views.desk.as_ref() else { return console_error(ConsoleError::new(404, "not_found")) };
    let body = body(desk.as_ref(), (app.api.clock)());
    Html(crate::views::layout(&frame(title, Some(sub), nav, app), body).into_string()).into_response()
}

/// The live case page: the stored case first; the four readings only for a case a store holds.
/// With sign-in set up, its "Was this right?" part holds the answer forms (or says why not). The
/// opt-in sections ([`crate::case_sections`]) come before the stored record when they are on.
fn live_case_page(app: &App, live: &dyn crate::live::LiveSource, id: &str, now: f64) -> maud::Markup {
    match case_view(live, id, now) {
        Ok(view) => {
            let answer = app.sign_in.as_ref().map(|si| answer_part(app, si, &view, now));
            let sections = crate::case_sections::live(&app.api.config, &view, || {
                let inbox = app.sign_in.as_ref()?.settings.answer_inbox.as_deref()?;
                Some(crate::answers::for_case(inbox, &view.case.id).map_err(|_| ()))
            });
            maud::html! { (crate::views::case_live::render_with_intel(&view, answer, sections, &app.views.ip_intel)) (desk_forms::case_part(app, id, now)) }
        }
        Err(other) => crate::views::live::render_case(&other),
    }
}

/// The readings a live case page is drawn from, or what the case read gave instead.
pub(crate) fn case_view(
    live: &dyn crate::live::LiveSource,
    id: &str,
    now: f64,
) -> std::result::Result<crate::views::case_live::CaseView, Box<crate::live::LiveReading<Option<crate::live::LiveCase>>>>
{
    match live.case(id) {
        crate::live::LiveReading::Available(Some(case)) if case.id != id => {
            Err(Box::new(crate::live::LiveReading::Unavailable("case_identity_mismatch")))
        }
        crate::live::LiveReading::Available(Some(case)) => Ok(crate::views::case_live::CaseView {
            case,
            evidence: live.case_evidence(id),
            review: live.case_review(id),
            rules: live.case_rules(id),
            steps: live.case_actions(id),
            front: live.case_front(id),
            round: live.case_action_round(id),
            looks: live.case_looks_by_id(id),
            front_line: match live.health() {
                crate::live::LiveReading::Available(h) => match crate::front_line::FrontLineReading::from_health(&h) {
                    crate::front_line::FrontLineReading::Reported(f) => Some(*f),
                    _ => None,
                },
                _ => None,
            },
            now,
        }),
        other => Err(Box::new(other)),
    }
}

fn needs_review_reading(api: &Api, limit: u32) -> Reading<crate::views::home::CaseList> {
    if !api.cases.configured(Source::Active) {
        return Reading::not_wired();
    }
    let query = CaseQuery { state: Some("needs_review"), order: "oldest", limit, ..CaseQuery::default() };
    match api.cases(&query) {
        Ok(page) => Reading::Available(crate::views::home::case_list_from(&page)),
        Err(_) => Reading::Unavailable(Why::ReadFailed),
    }
}

fn home_page(app: &App) -> String {
    let day = OfflineDay::read(app);
    let input = day.input();
    let today =
        crate::views::today_offline::today_parts(&input, &day.review, crate::views::pages::detail_folds(&day.status));
    let needs = day.needs();
    let lines = crate::views::today_offline::lines(&input, &crate::views::home::build(&input), &needs);
    // The answer first, then the four figures, then Today and the panels (Wave 30E). The offline
    // console reads a snapshot: its configured model jobs are no answers, and today's review
    // counts are not in what it reads.
    let health = desk_forms::overview_of(app, day.now);
    let parts = desk_forms::overview_parts(
        app,
        desk_forms::OverviewInput {
            health: &health,
            marks: desk_forms::offline_marks(app, &health, &day.sensors, day.now),
            needs: &needs,
            model: None,
            record: crate::views::overview::RecordSignal::Snapshot,
            review: crate::views::overview::ReviewToday {
                answers_state: "not known",
                decided_state: "not known",
                ..Default::default()
            },
            today,
        },
        day.now,
    );
    let body = maud::html! {
        (parts.body)
        (crate::opt_in::links(&app.api.config))
    };
    let mut f = frame("Today", None, "overview", app);
    f.needs = needs.count();
    f.hero = Some(crate::views::overview::hero(&lines, parts.marks, parts.chips));
    crate::views::layout(&f, body).into_string()
}

fn case_list_page(app: &App, query: &crate::case_list::ListQuery) -> String {
    let now = (app.api.clock)();
    let listing = crate::case_list::read_offline(&app.api, query, now);
    let mut f = frame("Cases", None, "cases", app);
    f.here = query.href();
    crate::views::layout(
        &f,
        maud::html! { (crate::views::case_list::render(&listing)) (quarantine_routes::case_list_part(app, now)) },
    )
    .into_string()
}

fn sensors_page(app: &App) -> String {
    let now = (app.api.clock)();
    let body =
        crate::views::sensors::render_sensors(&app.views.sensors.sensors(now), &app.views.coverage.coverage(), now);
    crate::views::layout(
        &shared_frame("Sensors", "Who is watching, and what can they recognise?", "sensors", app),
        body,
    )
    .into_string()
}

fn inventory_page(app: &App) -> String {
    let now = (app.api.clock)();
    let body = crate::views::inventory::render_inventory(&app.views.inventory.inventory(now), now);
    crate::views::layout(
        &shared_frame(
            "Inventory",
            "Which packages and listening ports are known, and how complete is that?",
            "inventory",
            app,
        ),
        body,
    )
    .into_string()
}

/// The setup guide (`GET /setup`): the five steps, marked from what this console reads anyway.
fn setup_page(app: &App) -> String {
    let now = (app.api.clock)();
    let health = desk_forms::overview_of(app, now);
    let facts = desk_forms::setup_facts(app, &health, now, true);
    let f = shared_frame("Setup", "Five steps from installed to watching for real, in order.", "settings", app);
    let actions = app.views.bridges.quarantine_actions.is_some() || app.views.bridges.preview;
    crate::views::layout(&f, maud::html! { (crate::views::setup::page_with_display(&facts, f.display)) (crate::views::setup::operating_mode_step(actions)) }).into_string()
}

/// The Settings page's line under its heading.
const SETTINGS_SUB: &str = "Every setting the system has, the ones that matter most first.";

fn settings_page(app: &App, query: &crate::settings::SettingsQuery) -> String {
    let reading = crate::views::settings::with_geoip_setting(
        app.views.settings.settings(),
        app.views.geoip_dir.as_deref(),
        app.views.geoip_status.as_deref(),
    );
    let mut f = frame("Settings", Some(SETTINGS_SUB), "settings", app);
    f.here = query.href();
    let view = crate::views::settings::SettingsView {
        reading: &reading,
        query,
        display: app.display,
        change: crate::views::settings::ChangeAccess::Off,
    };
    let now = (app.api.clock)();
    let parts = desk_forms::settings_parts(app, now, None);
    let sample = app.views.settings.admin_sample();
    let admin = sample.is_some();
    let body = match sample {
        Some(sample) => admin_forms::settings_page_sample(&view, sample, now, &parts),
        None => crate::views::settings::render_page(&view, None, None, &parts),
    };
    crate::views::layout(&f, crate::views::settings::studio(&view, admin, &parts, body)).into_string()
}

fn models_page(app: &App) -> String {
    let now = (app.api.clock)();
    let page = crate::model::ModelPage::offline(&app.views.models.models(), &app.views.models.check(), now);
    let mut f = shared_frame("Model", "", "model", app);
    f.sub = None;
    crate::views::layout(&f, crate::views::model::render(&page)).into_string()
}

/// An opt-in page: its body from its own configured files and nothing else. On the live console
/// its shell carries the mode marker, read from the manager's health record as on every live page.
fn opt_in_page(app: &App, page: crate::opt_in::OptInPage) -> Result<String> {
    let body = page.body(&app.api.config, (app.api.clock)()).ok_or(ConsoleError::new(404, "not_found"))?;
    let mut f = report_frame(app, page.title(), "reports");
    f.sub = Some(page.sentence().to_owned());
    if app.pages == CasePageMode::LiveShadow {
        f.mode = Some(manager_mode(app));
    }
    let html = crate::views::layout(&f, body).into_string();
    if html.len() > crate::opt_in::MAX_PAGE_BYTES {
        return Err(ConsoleError::new(503, "page_size_limit"));
    }
    Ok(html)
}

/// The headers a printable report sets for itself, applied by [`export_headers`] outside the
/// console-wide header layers (which would otherwise overwrite them).
#[derive(Clone)]
struct ExportHeaders(Vec<(&'static str, String)>);

/// The sanitized printable report from its configured owner-only input, or a fixed refusal code.
fn printable_export_response(app: &App) -> Response {
    let Some(path) = app.api.config.printable_export_input.as_deref() else {
        return console_error(ConsoleError::new(404, "not_found"));
    };
    match crate::printable_export::document_from_file(path) {
        Ok(doc) => {
            let mut res = (StatusCode::OK, doc.html).into_response();
            res.extensions_mut().insert(ExportHeaders(crate::printable_export::response_headers(&doc.report_id)));
            res
        }
        Err(e) => console_error(ConsoleError::new(503, e.code())),
    }
}

/// Replace the console-wide content policy, cache, referrer and type headers with the printable
/// report's own, only on a response that carries [`ExportHeaders`]. Every other response passes
/// unchanged.
async fn export_headers(req: Request, next: Next) -> Response {
    let mut res = next.run(req).await;
    match res.extensions_mut().remove::<ExportHeaders>() {
        Some(ExportHeaders(headers)) => apply_export_headers(res, headers),
        None => res,
    }
}

/// Set every report header on `res`, or none. All pairs are checked before `res` changes; if one
/// cannot be set, the document is withheld rather than served weaker: the status becomes 503 and
/// the body the fixed code `export_headers`, while the console-wide security headers already set
/// inside (content policy, frame, type, cache, referrer, permissions, cross-origin) stay as they
/// are.
fn apply_export_headers(mut res: Response, headers: Vec<(&'static str, String)>) -> Response {
    let checked: Option<Vec<(axum::http::HeaderName, HeaderValue)>> = headers
        .into_iter()
        .map(|(name, value)| {
            Some((axum::http::HeaderName::from_bytes(name.as_bytes()).ok()?, HeaderValue::from_str(&value).ok()?))
        })
        .collect();
    match checked {
        Some(pairs) => {
            for (name, value) in pairs {
                res.headers_mut().insert(name, value);
            }
        }
        None => {
            *res.status_mut() = StatusCode::SERVICE_UNAVAILABLE;
            *res.body_mut() = axum::body::Body::from("export_headers");
            let h = res.headers_mut();
            h.remove(axum::http::header::CONTENT_LENGTH);
            h.remove(axum::http::header::CONTENT_DISPOSITION);
            h.insert(axum::http::header::CONTENT_TYPE, HeaderValue::from_static("text/plain; charset=utf-8"));
        }
    }
    res
}

fn console_error(error: ConsoleError) -> Response {
    (StatusCode::from_u16(error.status).unwrap_or(StatusCode::SERVICE_UNAVAILABLE), error.code()).into_response()
}

fn offline_case_page(app: &App, event: EventId) -> Result<String> {
    let (api, views) = (&app.api, &app.views);
    let selected = CaseId::from_event(&event);
    let detail = api.case(Source::Active, event.as_str())?;
    // A plan is shown only if the proposal source supplies stored bytes that
    // pass the card's own checks for THIS case. Nothing is inferred from
    // model output, verdicts, results or legacy proposal_decisions.
    let file = views.case_detail.case_file(&event);
    let (card, card_note) = crate::views::case_page::resolve_card(&selected, &file)
        .map_err(|_| ConsoleError::new(503, "offline_case_page_unavailable"))?;
    let body =
        crate::views::case_decision::summary_with_card(&selected, &detail, &card).map_err(|error| {
            match error.code() {
                code @ ("unsupported_selected_case"
                | "case_decision_detail_format"
                | "case_decision_detail_bound"
                | "case_decision_event_mismatch"
                | "case_decision_envelope_unsupported"
                | "case_decision_summary_invalid"
                | "decision_card_case_mismatch"
                | "decision_card_view_format"
                | "case_decision_html_bound") => ConsoleError::new(409, code),
                _ => ConsoleError::new(503, "offline_case_page_unavailable"),
            }
        })?;
    // Pure time fields from the SAME already fetched detail; no new source read.
    // Keep the complete existing summary/card and its refusal precedence above.
    let milestones = crate::views::case_milestones::render_case_milestones(&selected, &detail).map_err(|error| {
        match error.code() {
            code @ ("unsupported_selected_case"
            | "case_decision_detail_format"
            | "case_decision_detail_bound"
            | "case_decision_event_mismatch"
            | "case_decision_envelope_unsupported"
            | "case_decision_summary_invalid"
            | "case_milestones_context_invalid"
            | "case_milestones_context_bound"
            | "case_milestones_context_unsupported"
            | "case_milestones_time_invalid"
            | "case_milestones_number_unsupported"
            | "case_milestones_html_bound") => ConsoleError::new(409, code),
            _ => ConsoleError::new(503, "offline_case_page_unavailable"),
        }
    })?;
    let panels = crate::views::case_page::decision_panels(
        &file,
        &crate::views::case_page::fix_glance(&card),
        card_note,
        (api.clock)(),
    );
    // Decision first; the stored-record summary, full fix card and recorded times follow, then the
    // opt-in sections when they are on.
    // A plan is on the page: how a person would act on it, folded, and nothing to press.
    let planned = matches!(crate::views::case_page::fix_glance(&card), crate::views::case_page::FixGlance::Plan { .. });
    // What a console that offers it adds: the case as a document to keep. Elsewhere the page is
    // as it was.
    let keep =
        (views.bridges.case_export.is_some() || views.bridges.quarantine_actions.is_some() || views.bridges.preview)
            .then(|| desk_forms::case_part(app, event.as_str(), (api.clock)()));
    let body = maud::html! {
        (panels)
        @if planned { (crate::views::approval_helper::folded()) }
        (body)
        (milestones)
        @if let Some(keep) = keep { (keep) }
    };
    let with = |sections: maud::Markup| {
        crate::views::layout(
            &crate::views::Frame {
                title: "Offline case snapshot".into(),
                sub: Some("Private, read-only review".into()),
                nav: "cases",
                network: views.network_summary_dir.is_some(),
                desk: views.desk.is_some(),
                operator_enabled: false,
                operator: None,
                refresh: None,
                banner: views.banner,
                display: app.display,
                here: app.here.as_ref().clone(),
                // The case page reads its one case and nothing else, so it shows no count.
                ..Default::default()
            },
            maud::html! { (body) (sections) },
        )
        .into_string()
    };
    let mut page = with(crate::case_sections::offline(&api.config, event.as_str(), &file));
    // Opt-in sections never cost the page itself: said to be left out, not a refusal.
    if page.len() > MAX_OFFLINE_CASE_PAGE_BYTES && crate::case_sections::enabled(&api.config) {
        page = with(crate::case_sections::too_large());
    }
    // Refuse the complete representation; never truncate safety obligations.
    if page.len() > MAX_OFFLINE_CASE_PAGE_BYTES {
        return Err(ConsoleError::new(409, "offline_case_page_size_limit"));
    }
    Ok(page)
}

/// The content policy: no script at all (said outright, not only by `default-src`), no plugin,
/// frame, worker or connection; the stylesheet, images and the manifest from this console only;
/// forms post only here; no page may frame it.
pub const CSP: &str = "default-src 'none'; script-src 'none'; object-src 'none'; style-src 'self'; img-src 'self'; manifest-src 'self'; connect-src 'none'; frame-src 'none'; worker-src 'none'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'";
/// Browser features no page of the console uses, all switched off.
/// The referrer policy of every page, as a header and as the page's own `<meta>`: a referrer is
/// sent only to the console itself, and a form posted from a page of the console carries the
/// page's real origin, which the guard checks. Never `no-referrer`: a browser then sends
/// `Origin: null` with such a form, and the guard refuses it.
pub const REFERRER_POLICY: &str = "same-origin";
pub const PERMISSIONS_POLICY: &str = "accelerometer=(), camera=(), display-capture=(), geolocation=(), gyroscope=(), magnetometer=(), microphone=(), midi=(), payment=(), publickey-credentials-get=(), usb=()";
/// Strict transport security, sent only to a request for the public host name (HTTPS there).
/// No `includeSubDomains`, no preload: the console speaks only for its own name.
pub const HSTS: &str = "max-age=31536000";
/// The security headers of every answer, whatever its status. The router sets them on its own
/// answers; the listener ([`crate::listener`]) is given them for the ones the HTTP engine gives by
/// itself to a request it cannot read, which never reach the router.
pub const SECURITY_HEADERS: [(&str, &str); 8] = [
    ("content-security-policy", CSP),
    ("cache-control", "no-store"),
    ("x-content-type-options", "nosniff"),
    ("x-frame-options", "DENY"),
    // `same-origin`, not `no-referrer`: under `no-referrer` a browser sends `Origin: null` with a
    // form it posts to its own page (Fetch, "serializing a request origin"), and the guard
    // refuses `null`, so no real browser could sign in or answer (found 2026-11-28 with the
    // first phone). `same-origin` still sends no referrer to any other site.
    ("referrer-policy", REFERRER_POLICY),
    ("permissions-policy", PERMISSIONS_POLICY),
    ("cross-origin-opener-policy", "same-origin"),
    ("cross-origin-resource-policy", "same-origin"),
];
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    pub bind: SocketAddr,
    pub token_file: std::path::PathBuf,
    /// Detection-rule census written by `spud-detect` (absolute path). When
    /// absent, detection coverage shows as unavailable.
    #[serde(default)]
    pub census_file: Option<std::path::PathBuf>,
    /// A `spudd --shadow` output directory (absolute path) to show, read-only.
    /// The directory must be private (0700) and is never written.
    #[serde(default)]
    pub shadow_dir: Option<std::path::PathBuf>,
    /// Private directory of UTC daily summaries named YYYY-MM-DD.json. Absent by default.
    #[serde(default)]
    pub network_summary_dir: Option<std::path::PathBuf>,
    /// Folder of offline MaxMind DB files (`*.mmdb`: City or Country, and ASN), read once at
    /// start, read-only and bounded ([`crate::sources::load_geoip_dir`]). Absent, or unreadable:
    /// the built-in scope and region tables only. No address is ever looked up over the network.
    #[serde(default)]
    pub geoip_dir: Option<std::path::PathBuf>,
    /// Phone sign-in on the live console: the operator store (absolute path; its folder must
    /// exist, owner-only). Absent: no sign-in, no form, every page as before.
    #[serde(default)]
    pub operator_store: Option<std::path::PathBuf>,
    /// The answer inbox (absolute path). Needs `operator_store`. Absent: answers are not offered.
    #[serde(default)]
    pub answer_inbox: Option<std::path::PathBuf>,
    /// One more accepted host name (`name` or `name:port`), reached over HTTPS by a private
    /// route. Needs `operator_store`. Absent: the loopback bind only.
    #[serde(default)]
    pub public_host: Option<String>,
    /// The change inbox (absolute path, [`crate::changes`]). Needs `operator_store`. Absent: no
    /// setting is changeable from the console.
    #[serde(default)]
    pub change_inbox: Option<std::path::PathBuf>,
    /// Admin unlock ([`crate::admin`]), each a way of its own (absolute paths, no `..`; the file
    /// 0600 in a 0700 folder, outside the manager's state). Need `operator_store` and
    /// `change_inbox`. All absent: no admin settings, every page as before.
    /// The admin key's hash.
    #[serde(default)]
    pub admin_key_file: Option<std::path::PathBuf>,
    /// The six-digit codes' secret.
    #[serde(default)]
    pub admin_totp_file: Option<std::path::PathBuf>,
    /// The SSH public keys that may sign.
    #[serde(default)]
    pub admin_ssh_keys_file: Option<std::path::PathBuf>,
    /// Pinned WebAuthn passkeys and FIDO2 hardware security keys (`spudguard.admin-passkeys.v1`).
    #[serde(default)]
    pub admin_passkeys_file: Option<std::path::PathBuf>,
    /// Require a hardware security key or WebAuthn passkey unlock before switching Quarantine to
    /// Live mode, editing the quarantine allowlist, or releasing a quarantine lease.
    #[serde(default)]
    pub require_hardware_key_for_live_quarantine: bool,
    /// The folder of the custom models' API keys (0700): the one `[console_changes]
    /// model_keys_dir` of the manager's site file names.
    #[serde(default)]
    pub model_keys_dir: Option<std::path::PathBuf>,
    /// Opt-in pages ([`crate::opt_in`]), each off unless its file is named here (absolute paths,
    /// no `..`; the file owner-only in an owner-only folder, or the page says it is not shown).
    /// `/ai-budget` and Today's AI pane: an [`crate::ai_budget`] summary.
    #[serde(default)]
    pub ai_budget_summary: Option<std::path::PathBuf>,
    /// `/release-impact` and Today's compatibility report: a [`crate::compat`] manifest.
    #[serde(default)]
    pub release_compat_manifest: Option<std::path::PathBuf>,
    /// `/release-impact`: a [`crate::release_onboarding`] document.
    #[serde(default)]
    pub release_onboarding_input: Option<std::path::PathBuf>,
    /// `/integrations` and Today's inventory: an [`crate::integration_inventory`] file.
    #[serde(default)]
    pub integration_inventory: Option<std::path::PathBuf>,
    /// The printable report ([`crate::printable_export::ROUTE`]): its input.
    #[serde(default)]
    pub printable_export_input: Option<std::path::PathBuf>,
    /// `/notifications/backlog`: a [`crate::notification_backlog`] summary.
    #[serde(default)]
    pub notification_backlog_input: Option<std::path::PathBuf>,
    /// `/readiness`: a [`crate::action_readiness`] verdict.
    #[serde(default)]
    pub action_readiness_input: Option<std::path::PathBuf>,
    /// `/readiness`: a [`crate::recovery_checklist`] checklist.
    #[serde(default)]
    pub recovery_checklist_input: Option<std::path::PathBuf>,
    /// `/backups/posture`: a [`crate::backup_posture`] report.
    #[serde(default)]
    pub backup_posture_input: Option<std::path::PathBuf>,
    /// `/posture`: a [`crate::posture_pack`] report.
    #[serde(default)]
    pub posture_pack_input: Option<std::path::PathBuf>,
    /// `/custody`: a [`crate::custody_audit`] report.
    #[serde(default)]
    pub case_custody_audit_input: Option<std::path::PathBuf>,
    /// `/updates`: a [`crate::update_status`] snapshot.
    #[serde(default)]
    pub update_status_input: Option<std::path::PathBuf>,
    /// Opt-in sections of a case page ([`crate::case_sections`]). `true`: the incident timeline.
    #[serde(default)]
    pub incident_timeline: bool,
    /// The related cases card: an operator's `spud_cases::retrospective` report, on the pages of
    /// the cases it selects (absolute path, held as the files above are).
    #[serde(default)]
    pub retrospective_report: Option<std::path::PathBuf>,
    /// Opt-in bridges ([`crate::bridges`]) a program that runs the console beside a manager may
    /// wire (`spudd live-console`), each off unless named here. Paths are absolute, without `..`,
    /// and never inside the manager's state. They need the sign-in (`operator_store`).
    ///
    /// Sign-in at model providers by the device flow: the providers file. Needs
    /// `allow_external_models` and `model_keys_dir`, where the tokens are kept.
    #[serde(default)]
    pub oauth_providers_file: Option<std::path::PathBuf>,
    /// A provider's model is outside this network: the console may sign in at one. Needs
    /// `oauth_providers_file`.
    #[serde(default)]
    pub allow_external_models: bool,
    /// Line 3's form may try an external agent's address once. Needs `model_keys_dir`.
    #[serde(default)]
    pub allow_line3_agent_probe: bool,
    /// "Ask Line 3 (Auto-decide)" on Needs you and a case page (Wave 33): Line 3 is asked about
    /// one case and its ruling is recorded in the answer inbox as advice (`counted = 0`), never
    /// acted on. Needs `operator_store` and `answer_inbox`.
    #[serde(default)]
    pub allow_line3_auto_decide: bool,
    /// Actions & Quarantine (Wave 35G): the site's operating mode (Trial, Learning, Live), the
    /// emergency stop, the network hosts that can quarantine, the per-machine allowlist, the action
    /// playbooks and the quarantine leases with Line 3's bounded repair, each switch under a live
    /// admin unlock. Off unless named. Needs `operator_store`.
    #[serde(default)]
    pub allow_quarantine_actions: bool,
    /// Settings may send one test notification, through this notification file.
    #[serde(default)]
    pub notify_config_file: Option<std::path::PathBuf>,
    /// A case page offers the case as one sanitized document.
    #[serde(default)]
    pub allow_case_export: bool,
    /// Allow an unlocked admin to save resource plans when the manager also permits it.
    #[serde(default)]
    pub allow_resource_tuning: bool,
    /// The provider studio on AI & Models (Wave 26C): every provider of the manager's catalog,
    /// with sign-in, a key check and its model list. Off unless named. Needs
    /// `allow_external_models` (a provider is outside this network) and `model_keys_dir`.
    #[serde(default)]
    pub allow_provider_studio: bool,
    /// Machines may pull one sensor's black box, picked at random, for inspection (Wave 26C).
    /// Off unless named. Needs `blackbox_pull_inbox_dir`.
    #[serde(default)]
    pub allow_blackbox_spot_audit: bool,
    /// The gateway's pull inbox the inspection's ticket is written to: the same folder as the
    /// manager's `[feeds.agents.quiet_day_audit] pull_inbox_dir`. Absolute, outside the state.
    #[serde(default)]
    pub blackbox_pull_inbox_dir: Option<std::path::PathBuf>,
    /// Backups may check the newest bundle in this folder, read-only.
    #[serde(default)]
    pub backup_dir: Option<std::path::PathBuf>,
    /// What a new sensor's sheet says of the gateway: all three or none. A host name or address.
    #[serde(default)]
    pub sensor_gateway_host: Option<String>,
    /// The port sensors connect to.
    #[serde(default)]
    pub sensor_gateway_port: Option<u16>,
    /// The gateway key's pin (`key_sha256` in `spudctl pki status`), lowercase hex.
    #[serde(default)]
    pub sensor_gateway_key_sha256: Option<String>,
}
impl Config {
    pub fn load(path: &std::path::Path) -> Result<Self> {
        let (bytes, _) = spud_store::fs::read_trusted_config(path, 65536)?;
        let text = std::str::from_utf8(&bytes).map_err(|_| ConsoleError::new(400, "console_config"))?;
        let cfg: Self = toml::from_str(text).map_err(|_| ConsoleError::new(400, "console_config"))?;
        cfg.validate()?;
        Ok(cfg)
    }
    pub fn validate(&self) -> Result<()> {
        if !self.bind.ip().is_loopback()
            || !self.token_file.is_absolute()
            || self.census_file.as_ref().is_some_and(|p| !p.is_absolute())
            || self.shadow_dir.as_ref().is_some_and(|p| !p.is_absolute())
            || [
                &self.network_summary_dir,
                &self.geoip_dir,
                &self.ai_budget_summary,
                &self.release_compat_manifest,
                &self.release_onboarding_input,
                &self.integration_inventory,
                &self.printable_export_input,
                &self.notification_backlog_input,
                &self.action_readiness_input,
                &self.recovery_checklist_input,
                &self.backup_posture_input,
                &self.posture_pack_input,
                &self.case_custody_audit_input,
                &self.update_status_input,
                &self.retrospective_report,
            ]
            .into_iter()
            .flatten()
            .any(|p| !p.is_absolute() || p.components().any(|c| c == std::path::Component::ParentDir))
            || (self.operator_store.is_none() && (self.answer_inbox.is_some() || self.public_host.is_some() || self.change_inbox.is_some()))
            // Line 3's ruling is written where the owner's are, by a signed-in owner's press.
            || (self.allow_line3_auto_decide && (self.operator_store.is_none() || self.answer_inbox.is_none()))
            // Every switch of Actions & Quarantine is a signed-in, unlocked owner's press.
            || (self.allow_quarantine_actions && self.operator_store.is_none())
        {
            return Err(ConsoleError::new(400, "console_config"));
        }
        self.validate_bridges()?;
        let sign_in = self.sign_in();
        if let Some(si) = &sign_in {
            si.validate()?;
        }
        self.admin().validate(sign_in.as_ref())
    }

    /// The paths the opt-in bridges read.
    pub fn bridge_paths(&self) -> impl Iterator<Item = &std::path::PathBuf> {
        [&self.oauth_providers_file, &self.notify_config_file, &self.backup_dir, &self.blackbox_pull_inbox_dir]
            .into_iter()
            .flatten()
    }

    /// Whether any opt-in bridge is turned on.
    pub fn any_bridge(&self) -> bool {
        self.bridge_paths().next().is_some()
            || self.allow_external_models
            || self.allow_line3_agent_probe
            || self.allow_line3_auto_decide
            || self.allow_quarantine_actions
            || self.allow_case_export
            || self.allow_resource_tuning
            || self.allow_provider_studio
            || self.allow_blackbox_spot_audit
            || self.sensor_gateway_host.is_some()
            || self.sensor_gateway_port.is_some()
            || self.sensor_gateway_key_sha256.is_some()
    }

    fn validate_bridges(&self) -> Result<()> {
        let bad = || ConsoleError::new(400, "console_config");
        if !self.any_bridge() {
            return Ok(());
        }
        let path_ok =
            |p: &std::path::PathBuf| p.is_absolute() && !p.components().any(|c| c == std::path::Component::ParentDir);
        let gateway = [
            self.sensor_gateway_host.is_some(),
            self.sensor_gateway_port.is_some(),
            self.sensor_gateway_key_sha256.is_some(),
        ];
        let fine = self.operator_store.is_some()
            && self.bridge_paths().all(path_ok)
            // Sign-in at a provider: its file and the switch, together, and somewhere to keep the tokens.
            && self.oauth_providers_file.is_some() == self.allow_external_models
            && (!self.allow_external_models || self.model_keys_dir.is_some())
            && (!self.allow_line3_agent_probe || self.model_keys_dir.is_some())
            // The studio reaches providers outside this network, and keeps their tokens.
            && (!self.allow_provider_studio || (self.allow_external_models && self.model_keys_dir.is_some()))
            // A random inspection writes its ticket to the gateway's pull inbox: the switch and
            // the folder, together.
            && self.allow_blackbox_spot_audit == self.blackbox_pull_inbox_dir.is_some()
            // The gateway: all three, or none.
            && (gateway.iter().all(|g| *g) || gateway.iter().all(|g| !*g))
            && self.sensor_gateway().is_some() == gateway[0];
        if fine { Ok(()) } else { Err(bad()) }
    }

    /// The gateway a new sensor's sheet names, when all three are set and each is of its shape.
    pub fn sensor_gateway(&self) -> Option<crate::bridges::SensorGateway> {
        let host = self.sensor_gateway_host.as_ref()?;
        let port = self.sensor_gateway_port.filter(|p| *p != 0)?;
        let key = self.sensor_gateway_key_sha256.as_ref()?;
        let host_ok = host.parse::<std::net::Ipv4Addr>().is_ok_and(|ip| !ip.is_unspecified())
            || crate::validate::is_dns_name(host);
        (host_ok && crate::validate::is_sha256_hex(key)).then(|| crate::bridges::SensorGateway {
            host: host.clone(),
            port,
            key_sha256: key.clone(),
        })
    }

    /// The admin settings' files and the bridges' files are never in the manager's state
    /// (`state`), by any name of either.
    pub fn outside(&self, state: &std::path::Path) -> Result<()> {
        self.admin().outside(state)?;
        crate::admin::paths_outside(self.bridge_paths(), state)
    }

    /// The admin settings; pass them to [`router_with_admin`] when any is set.
    pub fn admin(&self) -> crate::admin::AdminSettings {
        crate::admin::AdminSettings {
            key_file: self.admin_key_file.clone(),
            totp_file: self.admin_totp_file.clone(),
            ssh_keys_file: self.admin_ssh_keys_file.clone(),
            passkeys_file: self.admin_passkeys_file.clone(),
            model_keys_dir: self.model_keys_dir.clone(),
            require_hardware_key_for_live_quarantine: self.require_hardware_key_for_live_quarantine,
        }
    }

    /// `base` with the opt-in pages and case-page sections this file turns on (none by default,
    /// which is `base` with them off). A program that serves the pages passes the result to the router in
    /// [`Api::config`]; without that the keys are checked and have no effect.
    pub fn opt_in(&self, base: crate::api::Config) -> crate::api::Config {
        crate::api::Config {
            ai_budget_summary: self.ai_budget_summary.clone(),
            release_compat_manifest: self.release_compat_manifest.clone(),
            release_onboarding_input: self.release_onboarding_input.clone(),
            integration_inventory: self.integration_inventory.clone(),
            printable_export_input: self.printable_export_input.clone(),
            notification_backlog_input: self.notification_backlog_input.clone(),
            action_readiness_input: self.action_readiness_input.clone(),
            recovery_checklist_input: self.recovery_checklist_input.clone(),
            backup_posture_input: self.backup_posture_input.clone(),
            posture_pack_input: self.posture_pack_input.clone(),
            case_custody_audit_input: self.case_custody_audit_input.clone(),
            update_status_input: self.update_status_input.clone(),
            incident_timeline: self.incident_timeline,
            retrospective_report: self.retrospective_report.clone(),
            ..base
        }
    }

    /// The sign-in settings, if `operator_store` is set; pass them to [`router_with_sign_in`].
    pub fn sign_in(&self) -> Option<crate::phone::SignInSettings> {
        self.operator_store.as_ref().map(|store| crate::phone::SignInSettings {
            operator_store: store.clone(),
            answer_inbox: self.answer_inbox.clone(),
            public_host: self.public_host.clone(),
            change_inbox: self.change_inbox.clone(),
        })
    }
    pub fn token(&self) -> Result<String> {
        let bytes =
            spud_store::fs::read_private_file_bounded(&self.token_file, 256, spud_store::fs::ModeRule::OwnerOnly)?;
        let token = std::str::from_utf8(&bytes).map_err(|_| ConsoleError::new(400, "console_token"))?.trim().to_owned();
        if !(32..=128).contains(&token.len())
            || !token.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        {
            return Err(ConsoleError::new(400, "console_token"));
        }
        Ok(token)
    }
}
#[derive(Clone)]
struct App {
    api: Api,
    token: Arc<zeroize::Zeroizing<String>>,
    host: Arc<String>,
    read_jobs: Arc<Semaphore>,
    network_job: Arc<Semaphore>,
    /// The one place for a test of a model, which may take seconds: never a page's.
    model_test_job: Arc<Semaphore>,
    /// The one place for what a form sends outside the console: a sign-in at a provider, a test
    /// of an agent's address, a test notification.
    probe_job: Arc<Semaphore>,
    /// The one place for a check of the backups.
    verify_job: Arc<Semaphore>,
    /// The one place for asking Line 3 about a case (Wave 33).
    line3_decide_permit: Arc<Semaphore>,
    /// Short-lived, session-bound cache of reviewed community-case previews so downloads deliver
    /// the exact immutable bytes shown in preview even when the exporter uses a fresh random salt.
    community_previews: Arc<std::sync::Mutex<quarantine_routes::CommunityPreviewCache>>,
    /// The same for reviewed community batches (Wave 38B): a few, one a session.
    community_batch_previews: Arc<std::sync::Mutex<quarantine_routes::CommunityBatchPreviewCache>>,
    /// The places for building a community batch (two): up to 5,000 cases are read and scrubbed.
    community_batch_job: Arc<Semaphore>,
    /// The community batch builds that may outlast their form (Wave 39N): their own places (as
    /// many), and the builds each session follows.
    community_batch_builds: Arc<quarantine_routes::BatchBuilds>,
    /// When Line 3 was asked from the console in the last hour, oldest first.
    line3_asked: Arc<std::sync::Mutex<std::collections::VecDeque<f64>>>,
    /// Places for reading a form body (`MAX_FORM_BODIES`).
    form_bodies: Arc<Semaphore>,
    pages: CasePageMode,
    views: Views,
    /// This request's display cookie (the default until `page` reads it).
    display: crate::display::Display,
    /// This request's page as a display-switch `back` target.
    here: Arc<String>,
    /// Phone sign-in, when set up (live console only).
    sign_in: Option<Arc<SignInApp>>,
    /// How this request reached the console (set by the guard).
    via: crate::phone::Via,
    /// Who this request is (set by the guard).
    access: Access,
}

/// Phone sign-in as the router holds it.
struct SignInApp {
    settings: crate::phone::SignInSettings,
    /// The sign-in budget, taken before the form is read or the store opened.
    limit: crate::sign_in_limit::SignInLimit,
    /// Admin settings, when set up too.
    admin: Option<crate::admin::AdminDesk>,
    /// The budget of tests of a model.
    test_limit: crate::admin::TestLimit,
    /// The budgets of what the newer forms send outside the console.
    desk_limits: desk_forms::DeskLimits,
}

/// Who a request is, as the guard found it.
#[derive(Clone)]
enum Access {
    /// The bearer header (the SSH tunnel, scripts).
    Bearer,
    /// Nobody yet: only the sign-in page and its POST.
    Visitor,
    /// A signed-in session.
    Session(Arc<crate::phone::SignedIn>),
}

/// What the guard hands to the page handler.
#[derive(Clone)]
struct RequestAccess {
    via: crate::phone::Via,
    access: Access,
}

/// The request's `Host`, if it sends exactly one. RFC 9112 section 3.2: a request without one, or
/// with more than one, is answered 400, whatever each of them says.
fn one_host(headers: &axum::http::HeaderMap) -> Option<&str> {
    let mut hosts = headers.get_all(axum::http::header::HOST).iter();
    match (hosts.next(), hosts.next()) {
        (Some(host), None) => host.to_str().ok(),
        _ => None,
    }
}

/// A request without one `Host` is refused as that before anything else about it, also its length,
/// is looked at. Which host it may be is the guard's to say.
async fn exactly_one_host(req: Request, next: Next) -> Response {
    if one_host(req.headers()).is_none() {
        return StatusCode::BAD_REQUEST.into_response();
    }
    next.run(req).await
}

async fn guard(State(app): State<App>, mut req: Request, next: Next) -> Response {
    use crate::phone::Via;
    let host = one_host(req.headers());
    let public = app.sign_in.as_ref().and_then(|s| s.settings.public_host.as_deref());
    let via = if host == Some(app.host.as_str()) {
        Via::Loopback
    } else if host.is_some() && host == public {
        Via::Public
    } else {
        return StatusCode::BAD_REQUEST.into_response();
    };
    let read = req.method() == axum::http::Method::GET || req.method() == axum::http::Method::HEAD;
    let form_post = app.sign_in.as_ref().is_some_and(|si| {
        req.method() == axum::http::Method::POST && crate::phone::is_post_path(req.uri().path(), si.admin.is_some())
    });
    let auth = req
        .headers()
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .unwrap_or("");
    let bearer = bool::from(auth.as_bytes().ct_eq(app.token.as_bytes()));
    if !read && !form_post {
        // An opt-in page that is on reads only, and says so to whoever holds the token; anyone
        // else gets the answer every path gives, which does not tell which pages are on.
        if bearer && crate::opt_in::OptInPage::at(req.uri().path(), &app.api.config).is_some() {
            return (StatusCode::METHOD_NOT_ALLOWED, [(axum::http::header::ALLOW, "GET, HEAD")], "method_not_allowed")
                .into_response();
        }
        return (StatusCode::FORBIDDEN, "csrf_required").into_response();
    }
    // Constant files (stylesheet, icons, manifest) hold nothing about the site: no sign-in.
    if read && let Some((kind, bytes)) = crate::assets::lookup(req.uri().path()) {
        return ([(axum::http::header::CONTENT_TYPE, kind)], bytes).into_response();
    }
    if read
        && req.uri().path() == "/static/passkey.js"
        && app.sign_in.as_ref().and_then(|s| s.admin.as_ref()).is_some_and(|a| a.settings.passkeys_file.is_some())
    {
        return (
            [(axum::http::header::CONTENT_TYPE, "application/javascript; charset=utf-8")],
            crate::webauthn::PASSKEY_JS.as_bytes(),
        )
            .into_response();
    }
    if form_post {
        // A form posts only from a page of this console, reached the same way.
        let origin = req.headers().get("origin").and_then(|v| v.to_str().ok());
        let site = req.headers().get("sec-fetch-site").and_then(|v| v.to_str().ok());
        if origin.is_none()
            || origin.map(str::to_owned) != via.origin(&app.host, public)
            || site.is_some_and(|s| s != "same-origin")
        {
            return (StatusCode::FORBIDDEN, "origin_refused").into_response();
        }
    }
    let mut access = bearer.then_some(Access::Bearer);
    if let Some(si) = &app.sign_in {
        let cookie = crate::phone::cookie_token(
            req.headers().get_all(axum::http::header::COOKIE).iter().filter_map(|v| v.to_str().ok()),
            via,
        );
        let had_cookie = cookie.is_some();
        if let Some(token) = cookie {
            let store = si.settings.operator_store.clone();
            let now = (app.api.clock)();
            // A read-only look: loading a page never writes the store.
            match tokio::task::spawn_blocking(move || crate::phone::lookup_on(&store, &token, now, via)).await {
                Ok(Ok(Some(session))) => access = Some(Access::Session(Arc::new(session))),
                Ok(Ok(None)) => {}
                _ if access.is_some() => {}
                _ => return (StatusCode::SERVICE_UNAVAILABLE, "operator_unavailable").into_response(),
            }
        }
        if access.is_none() && req.uri().path() == "/sign-in" {
            access = Some(Access::Visitor);
        }
        if access.is_none() {
            // Not signed in: the sign-in page, then back here. Never echo OAuth callback query
            // strings (`code`/`state`) into `/sign-in?back=...`.
            let back = if !read {
                "/".to_owned()
            } else if req.uri().path() == "/models/studio/callback" {
                "/models".to_owned()
            } else {
                crate::display::here(req.uri().path(), req.uri().query())
            };
            let location =
                format!("/sign-in?back={}", crate::display::percent_encode(&crate::phone::back_target(Some(&back))));
            return see_other(&location, had_cookie.then(|| via.clear_cookie()).as_deref());
        }
    }
    let Some(access) = access else { return StatusCode::UNAUTHORIZED.into_response() };
    req.extensions_mut().insert(RequestAccess { via, access });
    next.run(req).await
}

/// One request's time inside the router, its form body and work included: past
/// [`REQUEST_SECONDS`] ([`LINE3_REQUEST_SECONDS`] for a POST asking Line 3 about a case) it is
/// answered 503 and its connection's place is free again. Work already handed to the blocking
/// pool finishes there and keeps its permit until then.
async fn request_time_limit(req: Request, next: Next) -> Response {
    let line3 = req.method() == axum::http::Method::POST
        && (crate::phone::ask_line3_case(req.uri().path()).is_some()
            || req.uri().path() == quarantine_routes::REPAIR_PATH);
    let seconds = if line3 { LINE3_REQUEST_SECONDS } else { REQUEST_SECONDS };
    match tokio::time::timeout(std::time::Duration::from_secs(seconds), next.run(req)).await {
        Ok(res) => res,
        // A form may still have been recorded; sending the same form again is safe (its request
        // id returns the first result).
        Err(_) => (
            StatusCode::SERVICE_UNAVAILABLE,
            "The console took too long to answer. If you sent a form, look at the page again before sending it again.",
        )
            .into_response(),
    }
}

/// Strict transport security on every response to a request whose `Host` is exactly the
/// public host name (served over HTTPS by the private route), and never otherwise. Forwarded
/// headers (`X-Forwarded-*`, `Forwarded`) are not read.
async fn strict_transport(State(public): State<Option<Arc<str>>>, req: Request, next: Next) -> Response {
    let public_request = public.as_deref().is_some_and(|p| one_host(req.headers()) == Some(p));
    let mut res = next.run(req).await;
    if public_request {
        res.headers_mut().insert(axum::http::header::STRICT_TRANSPORT_SECURITY, HeaderValue::from_static(HSTS));
    } else {
        res.headers_mut().remove(axum::http::header::STRICT_TRANSPORT_SECURITY);
    }
    res
}

/// A 303 to a console path, optionally setting a cookie.
fn see_other(location: &str, cookie: Option<&str>) -> Response {
    let Ok(location) = HeaderValue::from_str(location) else {
        return console_error(ConsoleError::new(400, "invalid_back"));
    };
    let mut res = (StatusCode::SEE_OTHER, [(axum::http::header::LOCATION, location)]).into_response();
    if let Some(c) = cookie.and_then(|c| HeaderValue::from_str(c).ok()) {
        res.headers_mut().insert(axum::http::header::SET_COOKIE, c);
    }
    res
}

async fn page(State(mut app): State<App>, req: Request) -> Response {
    if let Some(ra) = req.extensions().get::<RequestAccess>() {
        app.via = ra.via;
        app.access = ra.access.clone();
    }
    if req.method() == axum::http::Method::POST {
        return form_post(app, req).await;
    }
    let target = match PageTarget::from_uri(&app, req.uri()) {
        Ok(target) => target,
        Err(error) => return console_error(error),
    };
    app.display = crate::display::Display::from_cookies(
        req.headers().get_all(axum::http::header::COOKIE).iter().filter_map(|v| v.to_str().ok()),
    );
    if let PageTarget::Display(change) = target {
        // The browser keeps the choice; nothing is written here. No store read, no permit.
        let display = change.apply(app.display);
        return match (HeaderValue::from_str(&change.back), HeaderValue::from_str(&display.set_cookie())) {
            (Ok(location), Ok(cookie)) => (
                StatusCode::SEE_OTHER,
                [(axum::http::header::LOCATION, location), (axum::http::header::SET_COOKIE, cookie)],
            )
                .into_response(),
            _ => console_error(ConsoleError::new(400, "invalid_back")),
        };
    }
    app.here = Arc::new(if matches!(target, PageTarget::StudioCallback(_)) {
        "/models".to_owned()
    } else {
        crate::display::here(req.uri().path(), req.uri().query())
    });
    let host_header =
        req.headers().get(axum::http::header::HOST).and_then(|v| v.to_str().ok()).unwrap_or("").to_owned();
    if let PageTarget::Network(day, live) = target {
        return network_response(app, day, live).await;
    }
    let job_permit = match app.read_jobs.clone().try_acquire_owned() {
        Ok(permit) => permit,
        Err(_) => return (StatusCode::SERVICE_UNAVAILABLE, "console_readers_busy").into_response(),
    };
    // The per-router permit belongs to the blocking job through completion,
    // even if its request future is cancelled. Busy admission does not queue.
    let result = tokio::task::spawn_blocking(move || {
        let _job_permit = job_permit;
        if matches!(
            target,
            PageTarget::AiModels(_)
                | PageTarget::ProviderVisit(_)
                | PageTarget::StudioCallback(_)
                | PageTarget::Backups
                | PageTarget::CaseExport(_, _)
                | PageTarget::Brief(_)
                | PageTarget::Machines(_)
                | PageTarget::Settings(_)
                | PageTarget::Playbooks
                | PageTarget::PlaybooksExport(_)
                | PageTarget::BlackboxPulls(_)
                | PageTarget::LiveCase(_)
                | PageTarget::OfflineCase(_)
                | PageTarget::LiveNeedsYou(_)
                | PageTarget::NeedsYou
        ) {
            app.views.bridges.recheck_site();
        }
        let (path, query) = match target {
            PageTarget::OfflineCase(event) => {
                return match offline_case_page(&app, event) {
                    Ok(page) => Html(page).into_response(),
                    Err(error) => console_error(error),
                };
            }
            PageTarget::Home => return Html(home_page(&app)).into_response(),
            PageTarget::CaseList(q) => return Html(case_list_page(&app, &q)).into_response(),
            PageTarget::Sensors => return Html(sensors_page(&app)).into_response(),
            PageTarget::Inventory => return Html(inventory_page(&app)).into_response(),
            PageTarget::Setup => return Html(setup_page(&app)).into_response(),
            PageTarget::ApprovalSetup => {
                return Html(
                    crate::views::layout(
                        &shared_frame("Choose how you approve", "Approval setup, read-only", "approvals", &app),
                        crate::views::approval_setup::render(None),
                    )
                    .into_string(),
                )
                .into_response();
            }
            PageTarget::Models => return Html(models_page(&app)).into_response(),
            PageTarget::AiModels(q) => return Html(desk_forms::ai_models_page(&app, &q)).into_response(),
            PageTarget::Playbooks => return Html(desk_forms::playbooks_page(&app)).into_response(),
            PageTarget::PlaybooksExport(format) => return desk_forms::playbooks_export(&app, format),
            PageTarget::Backups => return Html(desk_forms::backups_page(&app)).into_response(),
            PageTarget::ProviderVisit(path) => return desk_forms::provider_visit(&app, &path),
            PageTarget::StudioCallback(query) => {
                return desk_forms::studio_callback(&app, &host_header, query.as_deref());
            }
            PageTarget::CaseExport(id, html) => return desk_forms::case_export(&app, &id, html),
            PageTarget::BlackboxPulls(q) => return desk_forms::blackbox_page(&app, &q),
            PageTarget::Traffic(filter, format, live) => return traffic_response(&app, &filter, format, live),
            PageTarget::Network(..) => return StatusCode::NOT_FOUND.into_response(),
            PageTarget::PrintableExport => return printable_export_response(&app),
            PageTarget::OptIn(page) => {
                return match opt_in_page(&app, page) {
                    Ok(page) => Html(page).into_response(),
                    Err(error) => console_error(error),
                };
            }
            PageTarget::NeedsYou => return Html(needs_you_page(&app)).into_response(),
            PageTarget::Settings(q) if app.pages != CasePageMode::LiveShadow => {
                return Html(settings_page(&app, &q)).into_response();
            }
            PageTarget::Brief(day) if app.pages != CasePageMode::LiveShadow => {
                return offline_desk_page(&app, "Daily brief", BRIEF_SUB, "brief", |source, now| {
                    maud::html! { (brief_body(source, day.as_deref(), now)) (desk_forms::brief_extras(&app, now)) }
                });
            }
            PageTarget::Machines(sheet) if app.pages != CasePageMode::LiveShadow => {
                return offline_desk_page(&app, "Machines", MACHINES_SUB, "machines", |source, now| {
                    machines_body(&app, source, sheet.as_ref(), now)
                });
            }
            target @ (PageTarget::LiveOverview
            | PageTarget::LiveNeedsYou(_)
            | PageTarget::LiveCases(_)
            | PageTarget::LiveCase(_)
            | PageTarget::LiveNotifications(_)
            | PageTarget::LiveSource
            | PageTarget::LiveModel
            | PageTarget::Brief(_)
            | PageTarget::Machines(_)
            | PageTarget::Settings(_)) => return Html(live_page(&app, target)).into_response(),
            PageTarget::Display(_) => return StatusCode::NOT_FOUND.into_response(),
            PageTarget::SignIn { back, message } => return Html(sign_in_page(&app, &back, message)).into_response(),
            PageTarget::Wrong { id, shown, today } => return wrong_page(&app, &id, &shown, today),
            PageTarget::BatchStatus(token) => return quarantine_routes::batch_status(&app, &token),
            PageTarget::ChangeConfirm { setting, old, value } => {
                return change_confirm_page(&app, &setting, &old, &value);
            }
            PageTarget::PasskeyCeremony { back } => {
                return admin_forms::passkey_ceremony_response(&app, back.as_deref());
            }
            PageTarget::Existing { path, query } => (path, query),
        };
        match app.api.route(&path, &query) {
            Ok(value) => axum::Json(value).into_response(),
            Err(e) => {
                (StatusCode::from_u16(e.status).unwrap_or(StatusCode::SERVICE_UNAVAILABLE), e.code()).into_response()
            }
        }
    })
    .await;
    result.unwrap_or_else(|_| StatusCode::SERVICE_UNAVAILABLE.into_response())
}

// ---------------------------------------------------------------- phone sign-in and answers

/// A page of the phone flow in the live shell. The mode marker is read from the health record
/// only when `mode` is set (never for a visitor who is not signed in); no count is shown.
fn phone_shell(app: &App, title: &str, sub: Option<&str>, nav: &'static str, mode: bool, body: maud::Markup) -> String {
    crate::views::layout(&phone_frame(app, title, sub, nav, mode), body).into_string()
}

fn phone_frame(app: &App, title: &str, sub: Option<&str>, nav: &'static str, mode: bool) -> crate::views::Frame {
    let mut f = live_frame(title, "", nav, app);
    f.sub = sub.map(str::to_owned);
    f.mode = None;
    if mode && app.views.live.is_some() {
        f.mode = Some(manager_mode(app));
    }
    f
}

/// [`phone_shell`] for a page with no form of its own that looks again by itself every `seconds`
/// (`<meta http-equiv="refresh">`, no script): the page that follows a batch being built.
fn phone_shell_refreshing(app: &App, title: &str, nav: &'static str, seconds: u32, body: maud::Markup) -> String {
    let mut f = phone_frame(app, title, None, nav, true);
    f.refresh = Some(seconds);
    crate::views::layout(&f, body).into_string()
}

/// The mode marker for a live page that reads nothing else of the manager's: from its health
/// record, or that no manager is connected.
fn manager_mode(app: &App) -> crate::views::mode::ModeMarker {
    use crate::live::{LiveReading, Overview};
    let Some(live) = app.views.live.as_ref() else { return crate::views::mode::ModeMarker::not_connected() };
    let health = match live.health() {
        LiveReading::Available(h) => LiveReading::Available(Overview::from_health(&h, (app.api.clock)())),
        LiveReading::Busy => LiveReading::Busy,
        LiveReading::Unavailable(c) => LiveReading::Unavailable(c),
    };
    crate::views::mode::ModeMarker::from_health(&health)
}

fn html_status(status: u16, page: String) -> Response {
    (StatusCode::from_u16(status).unwrap_or(StatusCode::SERVICE_UNAVAILABLE), Html(page)).into_response()
}

fn sign_in_page(app: &App, back: &str, message: Option<&'static str>) -> String {
    let signed = match &app.access {
        Access::Session(s) => Some((s.actor.as_str(), s.csrf.as_str())),
        _ => None,
    };
    let view = crate::views::phone::SignInView { back, via: app.via, signed_in: signed, message };
    phone_shell(app, "Sign in", None, "settings", false, crate::views::phone::sign_in(&view))
}

/// The answer part of a case page, for this visitor.
fn answer_part(app: &App, si: &SignInApp, view: &crate::views::case_live::CaseView, now: f64) -> maud::Markup {
    use crate::views::phone::{Offer, Recorded, answer_part};
    let back = format!("/cases/{}", view.case.id);
    let Some(inbox) = &si.settings.answer_inbox else { return answer_part(&Offer::NotSetUp, None) };
    let stored = crate::answers::for_case(inbox, &view.case.id);
    let recorded = match &stored {
        Ok(list) => Recorded::Read(list),
        Err(e) if crate::answers::is_integrity(e) => Recorded::Broken,
        Err(_) => Recorded::Unreadable,
    };
    let subject = crate::owner_answer::Subject::of(view);
    let request_id = crate::phone::new_request_id();
    let counting = health_counting(app);
    let offer = match (&app.access, &request_id) {
        (Access::Session(s), _) if !s.may_answer(now) => Offer::Stale { back: &back },
        (Access::Session(_), _) if !subject.answerable() => Offer::NothingToAnswer,
        (Access::Session(s), Ok(rid)) => {
            Offer::Forms { subject: &subject, csrf: s.csrf.as_str(), request_id: rid.clone() }
        }
        (Access::Session(_), Err(_)) => Offer::NotSetUp,
        _ => Offer::SignedOut { back: &back },
    };
    // The 1-tap rulings (Wave 33), each form with a fresh request id of its own.
    let quick = match &offer {
        Offer::Forms { subject, csrf, .. } => quick_forms(app, subject, csrf, "case"),
        _ => None,
    };
    crate::views::phone::answer_part_quick(&offer, Some(&recorded), counting, quick.as_ref())
}

/// The 1-tap ruling forms of a case for a signed-in visitor who may answer: four fresh request
/// ids, and Line 3's button when its bridge is wired and on. `None` when no request id could be
/// made.
fn quick_forms<'a>(
    app: &App,
    subject: &'a crate::owner_answer::Subject,
    csrf: &'a str,
    back: &'static str,
) -> Option<crate::views::phone::QuickForms<'a>> {
    let mut ids = Vec::with_capacity(4);
    for _ in 0..4 {
        ids.push(crate::phone::new_request_id().ok()?);
    }
    let request_ids: [String; 4] = ids.try_into().ok()?;
    let line3 = line3_bridge(app).map(|b| b.model_label().and_then(|m| crate::bridges::label(&m)));
    Some(crate::views::phone::QuickForms { subject, csrf, request_ids, back, line3, open_details: back == "needs-you" })
}

/// Line 3's auto-decide, when it is wired, on, and the console has an answer inbox for it.
fn line3_bridge(app: &App) -> Option<&Arc<dyn crate::bridges::Line3AutoDecideUiBridge>> {
    app.sign_in.as_ref()?.settings.answer_inbox.as_ref()?;
    app.views.bridges.line3_auto_decide.as_ref().filter(|b| b.enabled())
}

/// What the live Needs you page adds to its case rows (Wave 33): for at most
/// [`MAX_QUICK_RULINGS`] cases, the newest ruling recorded (read-only, the inbox's chain checked
/// first) and, for a visitor signed in within 14 days, the 1-tap forms. With `decided` (Wave 34,
/// after Line 3 was asked about that case), what Line 3 decided and why at the top
/// ([`decided_prompt`]). Without an answer inbox nothing is added and the page is as before.
fn needs_rulings(
    app: &App,
    live: &dyn crate::live::LiveSource,
    needs: &crate::views::needs_you::NeedList,
    now: f64,
    decided: Option<&str>,
) -> crate::views::needs_you::Rulings {
    use crate::views::needs_you::Rulings;
    let mut out = Rulings::default();
    let Some(inbox) = app.sign_in.as_ref().and_then(|si| si.settings.answer_inbox.as_deref()) else { return out };
    let (prompt, prompt_rules) = decided
        .and_then(|id| decided_prompt(app, live, inbox, id, now))
        .map_or((None, false), |(p, rules)| (Some(p), rules));
    out.prompt = prompt;
    let mut ids: Vec<&str> = Vec::new();
    for n in &needs.items {
        if let Some(id) = n.link.1.strip_prefix("/cases/").filter(|id| crate::answers::is_case_id(id))
            && !ids.contains(&id)
        {
            ids.push(id);
        }
        if ids.len() == MAX_QUICK_RULINGS {
            break;
        }
    }
    if ids.is_empty() {
        return out;
    }
    let session = match &app.access {
        Access::Session(s) if s.may_answer(now) => Some(s.as_ref()),
        Access::Session(_) => {
            out.note = Some(
                maud::html! { p.quick-lead { a href="/sign-in?back=%2Fneeds-you" { "Sign in again to rule on cases" } ": ruling needs a sign-in in the last 14 days." } },
            );
            None
        }
        _ => {
            out.note = Some(
                maud::html! { p.quick-lead { a href="/sign-in?back=%2Fneeds-you" { "Sign in to rule on cases" } ". Nothing is recorded without it." } },
            );
            None
        }
    };
    let (latest, broken) = match crate::answers::latest_among(inbox, &ids) {
        Ok(found) => (found, false),
        Err(e) if crate::answers::is_integrity(&e) => (Default::default(), true),
        Err(_) => (Default::default(), false),
    };
    if broken {
        // Nothing is shown from an inbox whose chain does not hold, and nothing can be added.
        out.note = Some(crate::views::notice(
            crate::logic::Tone::Bad,
            crate::views::phone::INBOX_BROKEN,
            "No ruling can be recorded until it is looked after.",
        ));
        return out;
    }
    if session.is_some() && out.note.is_none() {
        out.note = Some(
            maud::html! { p.quick-lead { "Rule on a case in one tap. " (crate::views::phone::QUICK_IS_A_LABEL) } },
        );
    }
    for id in ids {
        let pill = latest.get(id).map(crate::views::phone::ruling_pill);
        // The case Line 3 just decided has its rulings in the prompt above: not again here.
        let prompted = decided == Some(id) && prompt_rules;
        let forms = session.filter(|_| !prompted).and_then(|s| {
            let view = case_view(live, id, now).ok()?;
            let subject = crate::owner_answer::Subject::of(&view);
            if !subject.answerable() {
                return None;
            }
            let q = quick_forms(app, &subject, s.csrf.as_str(), "needs-you")?;
            Some(crate::views::phone::quick_rulings(&q))
        });
        if pill.is_some() || forms.is_some() {
            out.per_case.insert(
                format!("/cases/{id}"),
                maud::html! { div.need-ruling { @if let Some(p) = pill { (p) } @if let Some(f) = forms { (f) } } },
            );
        }
    }
    out
}

/// The network glance of Needs you's case rows (Wave 39E): for at most [`MAX_QUICK_RULINGS`]
/// cases, read-only, the main connection with where its far end is and the owning process
/// ([`crate::views::net_evidence::glance`]), by the row's link. A case with neither, or one that
/// could not be read, has none. Shown signed in or not: it is what the case page shows anyway.
fn needs_net_glances(
    app: &App,
    live: &dyn crate::live::LiveSource,
    needs: &crate::views::needs_you::NeedList,
) -> std::collections::BTreeMap<String, maud::Markup> {
    let mut out = std::collections::BTreeMap::new();
    let mut ids: Vec<&str> = Vec::new();
    for n in &needs.items {
        if let Some(id) = n.link.1.strip_prefix("/cases/").filter(|id| crate::answers::is_case_id(id))
            && !ids.contains(&id)
        {
            ids.push(id);
        }
        if ids.len() == MAX_QUICK_RULINGS {
            break;
        }
    }
    for id in ids {
        let crate::live::LiveReading::Available(Some(case)) = live.case(id) else { continue };
        if case.id != id {
            continue;
        }
        let doc = match live.case_evidence(id) {
            crate::live::LiveReading::Available(Some(sent)) if sent.digest_verified => {
                crate::case_detail::Evidence::read(&sent.document).ok()
            }
            _ => None,
        };
        let ev = crate::views::net_evidence::gather(&case, doc.as_ref());
        if let Some(g) = crate::views::net_evidence::glance(&ev, &app.views.ip_intel) {
            out.insert(format!("/cases/{id}"), g);
        }
    }
    out
}

/// What Line 3 decided on `case_id` and why, for the top of Needs you after it was asked there
/// (Wave 34): the ruling that stands on the case, read-only from the answer inbox with its whole
/// chain checked first ([`crate::answers::for_case`], [`crate::answers::ruling_of`]: a person's
/// ruling always stands over Line 3's, and the prompt then says so). For a visitor signed in
/// within 14 days, the case's 1-tap rulings to override it, and whether it carries them (its
/// case's row then does not repeat them, Wave 36A). `None` when the inbox holds no answer about
/// the case or cannot be read (a broken chain shows nothing from it).
fn decided_prompt(
    app: &App,
    live: &dyn crate::live::LiveSource,
    inbox: &std::path::Path,
    case_id: &str,
    now: f64,
) -> Option<(maud::Markup, bool)> {
    use crate::views::phone::{PromptPlace, line3_prompt_at, quick_rulings};
    let answers = crate::answers::for_case(inbox, case_id).ok()?;
    let standing = crate::answers::ruling_of(&answers)?;
    let overrides = match &app.access {
        Access::Session(s) if s.may_answer(now) && crate::answers::is_advisory_actor(&standing.actor) => {
            let view = case_view(live, case_id, now).ok();
            let subject =
                view.as_ref().map(crate::owner_answer::Subject::of).filter(crate::owner_answer::Subject::answerable);
            subject.and_then(|subject| {
                let mut q = quick_forms(app, &subject, s.csrf.as_str(), "needs-you")?;
                // The prompt's own buttons: the three rulings, not Line 3's again.
                q.line3 = None;
                q.open_details = false;
                Some(quick_rulings(&q))
            })
        }
        _ => None,
    };
    let rules = overrides.is_some();
    Some((line3_prompt_at(standing, PromptPlace::NeedsYou(case_id), overrides, Some(now)), rules))
}

/// Whether the owner's answers count, as the manager's health record says now.
fn health_counting(app: &App) -> crate::checks_reading::Counting {
    match app.views.live.as_ref().map(|l| l.health()) {
        Some(crate::live::LiveReading::Available(h)) => crate::checks_reading::Counting::from_health(&h),
        _ => crate::checks_reading::Counting::NotSaid,
    }
}

/// Who the visitor is, for the check cards on Today.
fn card_access(app: &App, now: f64) -> crate::check_cards::CardAccess<'_> {
    use crate::check_cards::CardAccess;
    let Some(si) = app.sign_in.as_ref() else { return CardAccess::NoSignIn };
    if si.settings.answer_inbox.is_none() {
        return CardAccess::NoInbox;
    }
    match &app.access {
        Access::Session(s) if !s.may_answer(now) => CardAccess::Stale,
        Access::Session(s) => CardAccess::Session(s.csrf.as_str()),
        _ => CardAccess::SignedOut,
    }
}

fn refusal(app: &App, r: crate::views::phone::Refusal, case: Option<&str>) -> Response {
    let page = phone_shell(app, "Not recorded", None, "cases", true, crate::views::phone::refusal(r, case));
    html_status(r.status(), page)
}

/// Why the visitor may not answer now, if so.
fn may_not_answer(app: &App, si: &SignInApp, now: f64) -> Option<crate::views::phone::Refusal> {
    use crate::views::phone::Refusal;
    match &app.access {
        Access::Session(s) if !s.may_answer(now) => Some(Refusal::Stale),
        Access::Session(_) if si.settings.answer_inbox.is_none() => Some(Refusal::NotSetUp),
        Access::Session(_) => None,
        _ => Some(Refusal::SignedOut),
    }
}

/// The "This was wrong" step (GET): it writes nothing.
fn wrong_page(app: &App, id: &str, shown: &str, today: bool) -> Response {
    use crate::views::phone::Refusal;
    let (Some(si), Some(live)) = (app.sign_in.as_ref(), app.views.live.as_ref()) else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let now = (app.api.clock)();
    let case = format!("/cases/{id}");
    if let Some(r) = may_not_answer(app, si, now) {
        return refusal(app, r, Some(&case));
    }
    let Access::Session(s) = &app.access else { return refusal(app, Refusal::SignedOut, Some(&case)) };
    let Ok(view) = case_view(live.as_ref(), id, now) else { return refusal(app, Refusal::Changed, Some(&case)) };
    let subject = crate::owner_answer::Subject::of(&view);
    if subject.shown_sha256 != shown {
        return refusal(app, Refusal::Changed, Some(&case));
    }
    if !subject.answerable() {
        return refusal(app, Refusal::Nothing, Some(&case));
    }
    let Ok(rid) = crate::phone::new_request_id() else { return refusal(app, Refusal::Unavailable, Some(&case)) };
    let body = crate::views::phone::wrong_step_from(&subject, s.csrf.as_str(), &rid, today, health_counting(app));
    Html(phone_shell(app, "This was wrong", Some(subject.question()), "cases", true, body)).into_response()
}

/// A POST of one of the forms. The body is read whole (at most `MAX_FORM_BYTES`; a playbook pack's
/// form: `MAX_PACK_FORM_BYTES`), then handled on the blocking pool under the same permit as a page
/// (the test of a model, what is sent outside the console, and a check of the backups: each under
/// one of its own).
async fn form_post(mut app: App, req: Request) -> Response {
    use crate::views::phone::Refusal;
    let path = req.uri().path().to_owned();
    // Sign-in attempts are budgeted first: a refused one reads no body and opens no store.
    if path == "/sign-in"
        && let Some(si) = &app.sign_in
    {
        let peer = req.extensions().get::<axum::extract::ConnectInfo<crate::listener::Peer>>().map(|c| c.0.0.ip());
        let client = crate::sign_in_limit::Client { via: app.via, peer };
        if si.limit.take(client, (app.api.clock)()) == crate::sign_in_limit::Verdict::Refused {
            let back = crate::phone::back_target(None);
            let mut res = html_status(429, sign_in_page(&app, &back, Some("slow")));
            res.headers_mut().insert(axum::http::header::RETRY_AFTER, HeaderValue::from_static("60"));
            return res;
        }
    }
    let form_type = req.headers().get(axum::http::header::CONTENT_TYPE).and_then(|v| v.to_str().ok()).unwrap_or("");
    let urlencoded =
        form_type.split(';').next().is_some_and(|t| t.trim().eq_ignore_ascii_case("application/x-www-form-urlencoded"));
    // A body that comes slowly holds one of a few places for bodies, and only for so long.
    let Ok(body_place) = app.form_bodies.clone().try_acquire_owned() else {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            "The console is busy with other forms. Nothing was recorded. Try again in a moment.",
        )
            .into_response();
    };
    let stopping = req.extensions().get::<Stopping>().cloned();
    let stopped = async {
        match stopping {
            Some(Stopping(token)) => token.cancelled_owned().await,
            None => std::future::pending().await,
        }
    };
    // Only the two forms that carry a playbook pack may be longer than any other form.
    let max_form = if crate::phone::PACK_POST_PATHS.contains(&path.as_str()) {
        crate::phone::MAX_PACK_FORM_BYTES
    } else {
        crate::phone::MAX_FORM_BYTES
    };
    let read = tokio::time::timeout(
        std::time::Duration::from_secs(BODY_SECONDS),
        axum::body::to_bytes(req.into_body(), max_form),
    );
    // A form that is here is handled, also while the console stops; a half-sent one is not waited for.
    let body = tokio::select! {
        biased;
        body = read => body,
        () = stopped => return (StatusCode::SERVICE_UNAVAILABLE, "The console is stopping. Nothing was recorded. Try again in a moment.").into_response(),
    };
    drop(body_place);
    let form = match body {
        Ok(Ok(bytes)) if urlencoded => {
            crate::phone::parse_form_fields(&bytes, max_form, crate::phone::max_form_fields(&path))
        }
        Ok(_) => None,
        Err(_) => {
            return (StatusCode::REQUEST_TIMEOUT, "The form took too long to arrive. Nothing was recorded. Try again.")
                .into_response();
        }
    };
    let (jobs, busy) = match path.as_str() {
        "/settings/models/test" => {
            (&app.model_test_job, "Another model is being tried. Nothing was asked. Try again in a moment.")
        }
        "/backups/verify" => {
            (&app.verify_job, "The backups are being checked already. Nothing was started. Try again in a moment.")
        }
        "/models/line3/test"
        | "/models/oauth/start"
        | "/models/oauth/paste"
        | "/models/oauth/poll"
        | "/models/oauth/disconnect"
        | "/settings/notify-test"
        | "/machines/blackbox-audit"
        | "/machines/blackbox-pull" => (
            &app.probe_job,
            "Another request is on its way out of the console. Nothing was sent. Try again in a moment.",
        ),
        path if path.starts_with("/models/studio/") => (
            &app.probe_job,
            "Another request is on its way out of the console. Nothing was sent. Try again in a moment.",
        ),
        path if crate::phone::ask_line3_case(path).is_some() => (&app.line3_decide_permit, LINE3_BUSY),
        // Line 3 asked to inspect or repair a quarantined machine takes Line 3's one place too.
        quarantine_routes::REPAIR_PATH => (&app.line3_decide_permit, LINE3_BUSY),
        // A test of a network host's connection reaches outside the console.
        "/actions/network-host/test" => (
            &app.probe_job,
            "Another request is on its way out of the console. Nothing was sent. Try again in a moment.",
        ),
        // A community batch reads and scrubs up to 5,000 cases: two at most at a time.
        crate::phone::COMMUNITY_BATCH_PATH => (
            &app.community_batch_job,
            "A batch of cases is being prepared already. Nothing was started. Try again in a moment.",
        ),
        _ => (&app.read_jobs, "console_readers_busy"),
    };
    let job_permit = match jobs.clone().try_acquire_owned() {
        Ok(permit) => permit,
        Err(_) if busy == LINE3_BUSY => {
            return (StatusCode::TOO_MANY_REQUESTS, [(axum::http::header::RETRY_AFTER, "5")], busy).into_response();
        }
        Err(_) => return (StatusCode::SERVICE_UNAVAILABLE, busy).into_response(),
    };
    tokio::task::spawn_blocking(move || {
        let _job_permit = job_permit;
        let Some(si) = app.sign_in.clone() else { return StatusCode::NOT_FOUND.into_response() };
        let Some(form) = form else { return refusal(&app, Refusal::BadForm, None) };
        // The sheet for a sensor names the gateway: it is drawn from bridges checked again too.
        if crate::phone::DESK_ADMIN_POST_PATHS.contains(&path.as_str())
            || crate::phone::DESK_POST_PATHS.contains(&path.as_str())
            || crate::phone::ask_line3_case(&path).is_some()
            || crate::phone::QUARANTINE_POST_PATHS.contains(&path.as_str())
            || crate::phone::community_export_case(&path).is_some()
            || path == crate::phone::COMMUNITY_BATCH_PATH
        {
            app.views.bridges.recheck_site();
        }
        // A ticket, a key or a code may be among the fields: they are wiped when the form is done.
        let form = zeroize::Zeroizing::new(form);
        match path.as_str() {
            "/sign-in" => post_sign_in(&app, &si, &form),
            "/sign-out" | "/sign-out-everywhere" => post_sign_out(&app, &si, &form, path == "/sign-out-everywhere"),
            "/sign-out-device" => post_sign_out_device(&app, &si, &form),
            "/answers" => post_answer(&app, &si, &form),
            "/settings/change" => post_change(&app, &si, &form),
            "/settings/unlock" => admin_forms::post_unlock(&app, &si, &form),
            "/settings/lock" => admin_forms::post_lock(&app, &si, &form),
            "/settings/models/test" => admin_forms::post_test(&app, &si, &form),
            "/settings/models/apply" => admin_forms::post_apply(&app, &si, &form),
            "/settings/mode" => admin_forms::post_mode(&app, &si, &form),
            path if crate::phone::ask_line3_case(path).is_some() => post_ask_line3(&app, &si, path, &form),
            path if crate::phone::QUARANTINE_POST_PATHS.contains(&path)
                || crate::phone::community_export_case(path).is_some()
                || path == crate::phone::COMMUNITY_BATCH_PATH =>
            {
                quarantine_routes::post(&app, &si, path, &form).unwrap_or_else(|| StatusCode::NOT_FOUND.into_response())
            }
            path => desk_forms::post(&app, &si, path, &form).unwrap_or_else(|| StatusCode::NOT_FOUND.into_response()),
        }
    })
    .await
    .unwrap_or_else(|_| StatusCode::SERVICE_UNAVAILABLE.into_response())
}

fn operator_store(app: &App, si: &SignInApp) -> Result<crate::operator::OperatorStore> {
    crate::operator::OperatorStore::open(
        &si.settings.operator_store,
        Arc::new(crate::cases::Unconfigured),
        None,
        app.api.clock.clone(),
    )
}

fn post_sign_in(app: &App, si: &SignInApp, form: &[(String, String)]) -> Response {
    let back = crate::phone::back_target(crate::phone::field(form, "back"));
    let refused = |status: u16, message: &'static str| html_status(status, sign_in_page(app, &back, Some(message)));
    let Some(ticket) =
        crate::phone::field(form, "ticket").map(str::trim_ascii).filter(|t| crate::validate::is_token(t))
    else {
        return refused(401, "refused");
    };
    // A read-only look first: a ticket that is not waiting opens nothing for writing.
    match crate::phone::ticket_known(&si.settings.operator_store, ticket, (app.api.clock)()) {
        Ok(true) => {}
        Ok(false) => {
            si.limit.note_wrong();
            return refused(401, "refused");
        }
        Err(_) => return refusal(app, crate::views::phone::Refusal::Unavailable, None),
    }
    let Ok(mut store) = operator_store(app, si) else {
        return refusal(app, crate::views::phone::Refusal::Unavailable, None);
    };
    match store.login_on_route(ticket, app.via.view_seconds(), Some(app.via.route())) {
        Ok((token, _, _)) => {
            // Signing in again on this device ends the sign-in it had.
            if let Access::Session(old) = &app.access
                && let Some(csrf) = crate::phone::field(form, "csrf")
            {
                let _ = store.logout(&old.token, Some(csrf));
                admin_forms::relay(si, &mut store);
            }
            see_other(&back, Some(app.via.set_cookie(&token).as_str()))
        }
        Err(e) if e.code() == "session_capacity" => refused(429, "full"),
        Err(e) if matches!(e.code(), "invalid_or_expired_ticket" | "authentication_required") => {
            si.limit.note_wrong();
            refused(401, "refused")
        }
        Err(_) => refusal(app, crate::views::phone::Refusal::Unavailable, None),
    }
}

fn post_sign_out(app: &App, si: &SignInApp, form: &[(String, String)], everywhere: bool) -> Response {
    use crate::views::phone::Refusal;
    let Access::Session(s) = &app.access else { return see_other("/sign-in", None) };
    let csrf = crate::phone::field(form, "csrf");
    if !csrf.is_some_and(|c| s.csrf_matches(c)) {
        return refusal(app, Refusal::Csrf, None);
    }
    let Ok(mut store) = operator_store(app, si) else { return refusal(app, Refusal::Unavailable, None) };
    let done = if everywhere {
        store.logout_everywhere(&s.token, csrf).map(|_| ())
    } else {
        store.logout(&s.token, csrf).map(|_| ())
    };
    if done.is_ok() {
        admin_forms::relay(si, &mut store);
    }
    match done {
        Ok(()) => see_other("/sign-in?done=signed_out", Some(&app.via.clear_cookie())),
        Err(e) if e.code() == "csrf_required" => refusal(app, Refusal::Csrf, None),
        Err(_) => refusal(app, Refusal::Unavailable, None),
    }
}

/// "Sign out this device" on Settings: ends one sign-in, which may be this one. It needs a recent
/// sign-in, like an answer: a device left signed in for days may look, not sign the others out.
fn post_sign_out_device(app: &App, si: &SignInApp, form: &[(String, String)]) -> Response {
    use crate::views::phone::Refusal;
    let Access::Session(s) = &app.access else { return see_other("/sign-in", None) };
    let csrf = crate::phone::field(form, "csrf");
    if !csrf.is_some_and(|c| s.csrf_matches(c)) {
        return refusal(app, Refusal::Csrf, None);
    }
    let id = crate::phone::field(form, "device_id").filter(|id| crate::operator::is_session_id(id));
    let Some(id) = id.filter(|_| form.len() == 2) else { return refusal(app, Refusal::BadForm, None) };
    if !s.may_answer((app.api.clock)()) {
        return refusal(app, Refusal::OldSignIn, None);
    }
    let Ok(mut store) = operator_store(app, si) else { return refusal(app, Refusal::Unavailable, None) };
    let done = store.logout_device(&s.token, csrf, id);
    if done.is_ok() {
        admin_forms::relay(si, &mut store);
    }
    match done {
        // This device signed itself out.
        Ok(true) => see_other("/sign-in?done=signed_out", Some(&app.via.clear_cookie())),
        Ok(false) => see_other("/settings#sign-in", None),
        Err(e) => match e.code() {
            "csrf_required" => refusal(app, Refusal::Csrf, None),
            "recent_sign_in_required" => refusal(app, Refusal::OldSignIn, None),
            "device_not_found" => refusal(app, Refusal::NoDevice, None),
            "authentication_required" => see_other("/sign-in", None),
            _ => refusal(app, Refusal::Unavailable, None),
        },
    }
}

/// Where an answer form goes after: `today` (a check card on Today), `needs-you` and `case`
/// (a 1-tap ruling, Wave 33).
const ANSWER_BACKS: [&str; 3] = ["today", "needs-you", "case"];

/// The answer form, checked field by field; `None` for a form this console did not draw. A
/// 1-tap ruling (`quick`, Wave 33) carries no `answer`, `wrong` or `note`: it is resolved here
/// against what the form says was shown ([`crate::owner_answer::Subject::from_form`]), the same
/// way the page resolved it, and the POST then checks it against the case as it is now.
fn answer_from(form: &[(String, String)]) -> Option<crate::answers::NewAnswer> {
    use crate::answers::{About, Answer, NewAnswer, Wrong, clean_note, is_about_code, is_case_id, is_sha256};
    let f = |k: &str| crate::phone::field(form, k);
    const KEYS: [&str; 12] =
        ["csrf", "request_id", "case", "shown", "rules", "front", "second", "answer", "wrong", "note", "back", "quick"];
    if form.iter().any(|(k, _)| !KEYS.contains(&k.as_str())) {
        return None;
    }
    if f("back").is_some_and(|b| !ANSWER_BACKS.contains(&b)) {
        return None;
    }
    let case_id = f("case").filter(|c| is_case_id(c))?.to_owned();
    let request_id = f("request_id").filter(|r| crate::validate::is_request_id(r))?.to_owned();
    let shown_sha256 = f("shown").filter(|h| is_sha256(h))?.to_owned();
    let code = |k: &str| f(k).filter(|c| is_about_code(c)).map(str::to_owned);
    let about = About { rules: code("rules")?, front: code("front")?, second: code("second")? };
    let (answer, note) = match (f("quick"), f("answer")) {
        (Some(quick), None) if f("wrong").is_none() && f("note").is_none() => {
            let ruling = crate::owner_answer::QuickRuling::parse(quick)?;
            let subject = crate::owner_answer::Subject::from_form(&case_id, about.clone(), &shown_sha256);
            let (answer, note) = crate::owner_answer::resolve_quick_ruling(&subject, ruling)?;
            // The answer says the ruling, "right" too (one of the inbox's three 1-tap notes), so
            // "Needs a look" and "Suspicious" read back apart (Astra R1 of Wave 33, P2 #2).
            (answer, Some(note.to_owned()))
        }
        (None, Some("right")) if f("wrong").is_none() && f("note").is_none() => (Answer::Right, None),
        (None, Some("wrong")) => (Answer::Wrong(Wrong::parse(f("wrong")?)?), clean_note(f("note").unwrap_or("")).ok()?),
        _ => return None,
    };
    Some(NewAnswer { case_id, about, answer, note, shown_sha256, request_id })
}

fn post_answer(app: &App, si: &SignInApp, form: &[(String, String)]) -> Response {
    use crate::views::phone::Refusal;
    let now = (app.api.clock)();
    let case_path =
        crate::phone::field(form, "case").filter(|c| crate::answers::is_case_id(c)).map(|c| format!("/cases/{c}"));
    let case = case_path.as_deref();
    // The session and its token first: nothing about the case is read for a stranger.
    let Access::Session(s) = &app.access else { return refusal(app, Refusal::SignedOut, case) };
    if !crate::phone::field(form, "csrf").is_some_and(|c| s.csrf_matches(c)) {
        return refusal(app, Refusal::Csrf, case);
    }
    if let Some(r) = may_not_answer(app, si, now) {
        return refusal(app, r, case);
    }
    let (Some(answer), Some(inbox_path), Some(live)) =
        (answer_from(form), si.settings.answer_inbox.as_ref(), app.views.live.as_ref())
    else {
        return refusal(app, Refusal::BadForm, case);
    };
    let Ok(mut inbox) = crate::answers::AnswerInbox::open(inbox_path) else {
        return refusal(app, Refusal::Unavailable, case);
    };
    // A request recorded before returns its first result, whatever the case looks like now.
    let seen = match inbox.has_request(&answer.request_id) {
        Ok(seen) => seen,
        Err(_) => return refusal(app, Refusal::Unavailable, case),
    };
    if !seen {
        let Ok(view) = case_view(live.as_ref(), &answer.case_id, now) else {
            return refusal(app, Refusal::Changed, case);
        };
        let subject = crate::owner_answer::Subject::of(&view);
        if subject.shown_sha256 != answer.shown_sha256 || subject.about != answer.about {
            return refusal(app, Refusal::Changed, case);
        }
        if !subject.answerable() || answer.answer.wrong().is_some_and(|w| !subject.wrong_choices().contains(&w)) {
            return refusal(app, Refusal::Nothing, case);
        }
    }
    match inbox.record(&answer, &s.actor, now) {
        // From a check card on Today: back to the cards, where the next one waits.
        Ok(_) if crate::phone::field(form, "back") == Some("today") => see_other("/#checks", None),
        // A 1-tap ruling: back to the list, or to the case, where the ruling now shows.
        Ok(_) if crate::phone::field(form, "back") == Some("needs-you") => see_other("/needs-you", None),
        Ok(_) if crate::phone::field(form, "back") == Some("case") => {
            see_other(&format!("/cases/{}", answer.case_id), None)
        }
        Ok(_) => see_other(&next_card(live.as_ref(), &answer.case_id, now), None),
        Err(e) => match e.code() {
            "request_conflict" => refusal(app, Refusal::Conflict, case),
            "answer_inbox_full" => refusal(app, Refusal::Full, case),
            "invalid_answer" => refusal(app, Refusal::BadForm, case),
            _ => refusal(app, Refusal::Unavailable, case),
        },
    }
}

// ------------------------------------------------------------ Line 3's auto-decide (Wave 33)

/// What the console says when Line 3 is already asked about a case.
const LINE3_BUSY: &str = "Line 3 is already reviewing a case. Try again in a moment.";

/// Take a turn to ask Line 3: at most [`LINE3_PER_HOUR`] in any hour, none closer than
/// [`LINE3_SPACING_SECONDS`] to the one before. A clock that goes back frees nothing; a lock that
/// cannot be taken is a limit that is reached.
fn take_line3_turn(
    asked: &std::sync::Mutex<std::collections::VecDeque<f64>>,
    now: f64,
) -> std::result::Result<(), crate::views::phone::Line3Outcome<'static>> {
    use crate::views::phone::Line3Outcome;
    let Ok(mut q) = asked.lock() else { return Err(Line3Outcome::Hour) };
    let latest = q.back().copied();
    while q.front().is_some_and(|t| now - *t >= 3600.0) {
        q.pop_front();
    }
    if latest.is_some_and(|t| now < t + LINE3_SPACING_SECONDS) {
        return Err(Line3Outcome::Spacing);
    }
    if q.len() >= LINE3_PER_HOUR {
        return Err(Line3Outcome::Hour);
    }
    q.push_back(latest.map_or(now, |t| t.max(now)));
    Ok(())
}

fn line3_page(app: &App, outcome: &crate::views::phone::Line3Outcome<'_>, case_id: &str) -> Response {
    let page =
        phone_shell(app, "Ask Line 3", None, "needs-you", true, crate::views::phone::line3_outcome(outcome, case_id));
    let mut res = html_status(outcome.status(), page);
    if outcome.status() == 429 {
        res.headers_mut().insert(axum::http::header::RETRY_AFTER, HeaderValue::from_static(LINE3_RETRY_AFTER));
    }
    res
}

/// "Ask Line 3 (Auto-decide)" (`POST /cases/<id>/ask-line3`, Wave 33). Checked in this order, and
/// nothing is asked unless all hold: a session (the `Origin` check, the body's size and the place
/// of its own were taken already), its CSRF token, a sign-in in the last 14 days, an answer
/// inbox, a form this console drew, Line 3's bridge wired and on, the case as the page showed it
/// (`shown`, and the three codes), and a turn of the hour's budget. Then Line 3 is asked once,
/// within [`crate::bridges::LINE3_DECIDE_SECONDS`]. Its ruling is resolved like a 1-tap ruling
/// and recorded in the answer inbox as `line3:<model>` (never a person's actor), not counted, a
/// label only: nothing here approves, contains, blocks or runs anything, and the owner's own
/// ruling replaces it with one tap. "Cannot tell", or no answer, records nothing. A case a person
/// has ruled on is not asked about, and a person's ruling made while Line 3 was being asked
/// stands: the late advice writes nothing ([`crate::answers::AnswerInbox::record_advisory_if_human_unruled`],
/// Astra R1 of Wave 33, P2 #1).
fn post_ask_line3(app: &App, si: &SignInApp, path: &str, form: &[(String, String)]) -> Response {
    use crate::answers::{About, NewAnswer, is_about_code, is_sha256};
    use crate::bridges::Line3Disposition;
    use crate::owner_answer::QuickRuling;
    use crate::views::phone::{Line3Outcome, Refusal};
    let now = (app.api.clock)();
    let Some(case_id) = crate::phone::ask_line3_case(path) else { return StatusCode::NOT_FOUND.into_response() };
    let case_page = format!("/cases/{case_id}");
    let case = Some(case_page.as_str());
    let f = |k: &str| crate::phone::field(form, k);
    // The session and its token first: nothing about the case is read, and nothing asked, for a
    // stranger.
    let Access::Session(s) = &app.access else { return refusal(app, Refusal::SignedOut, case) };
    if !f("csrf").is_some_and(|c| s.csrf_matches(c)) {
        return refusal(app, Refusal::Csrf, case);
    }
    if let Some(r) = may_not_answer(app, si, now) {
        return refusal(app, r, case);
    }
    const KEYS: [&str; 8] = ["csrf", "request_id", "case", "shown", "rules", "front", "second", "back"];
    let code = |k: &str| f(k).filter(|c| is_about_code(c)).map(str::to_owned);
    let fields = (
        f("request_id").filter(|r| crate::validate::is_request_id(r)),
        f("shown").filter(|h| is_sha256(h)),
        code("rules").zip(code("front")).zip(code("second")),
    );
    let (Some(request_id), Some(shown), Some(((rules, front), second))) = fields else {
        return refusal(app, Refusal::BadForm, case);
    };
    if form.iter().any(|(k, _)| !KEYS.contains(&k.as_str()))
        || f("case") != Some(case_id)
        || f("back").is_some_and(|b| !["needs-you", "case"].contains(&b))
    {
        return refusal(app, Refusal::BadForm, case);
    }
    let (Some(inbox_path), Some(live)) = (si.settings.answer_inbox.as_ref(), app.views.live.as_ref()) else {
        return refusal(app, Refusal::NotSetUp, case);
    };
    let Some(bridge) = line3_bridge(app) else { return line3_page(app, &Line3Outcome::Off, case_id) };
    let Ok(view) = case_view(live.as_ref(), case_id, now) else { return refusal(app, Refusal::Changed, case) };
    let subject = crate::owner_answer::Subject::of(&view);
    if subject.shown_sha256 != shown || subject.about != (About { rules, front, second }) {
        return refusal(app, Refusal::Changed, case);
    }
    if !subject.answerable() {
        return refusal(app, Refusal::Nothing, case);
    }
    // Back to what Line 3 decided and why (Wave 34): the top of Needs you, naming only the case
    // (already checked as a case id), or the prompt on the case page (whose address takes no
    // query).
    let back = match f("back") {
        Some("needs-you") => format!("/needs-you?decided={case_id}"),
        _ => format!("{case_page}#{}", crate::views::phone::LINE3_DECISION_ANCHOR),
    };
    let Ok(mut inbox) = crate::answers::AnswerInbox::open(inbox_path) else {
        return refusal(app, Refusal::Unavailable, case);
    };
    // The same form again: Line 3 was asked and its ruling recorded already; it is not asked twice.
    match inbox.has_request(request_id) {
        Ok(true) => return see_other(&back, None),
        Ok(false) => {}
        Err(_) => return refusal(app, Refusal::Unavailable, case),
    }
    if let Err(outcome) = take_line3_turn(&app.line3_asked, now) {
        return line3_page(app, &outcome, case_id);
    }
    // A person has ruled on the case: that ruling stands, and Line 3 is not asked.
    match inbox.human_ruled(case_id) {
        Ok(true) => return line3_page(app, &Line3Outcome::HumanRuled, case_id),
        Ok(false) => {}
        Err(_) => return refusal(app, Refusal::Unavailable, case),
    }
    let decision = match bridge.decide_case(case_id, now) {
        Ok(d) => d,
        Err(e) => return line3_page(app, &Line3Outcome::Failed { code: e.code() }, case_id),
    };
    let ruling = match decision.disposition {
        Line3Disposition::Routine => QuickRuling::Routine,
        Line3Disposition::WorthALook => QuickRuling::WorthALook,
        Line3Disposition::Suspicious => QuickRuling::Suspicious,
        Line3Disposition::CannotTell => {
            let model = crate::owner_answer::line3_model_slug(&decision.model);
            return line3_page(app, &Line3Outcome::CannotTell { model: &model, words: &decision.summary }, case_id);
        }
    };
    let Some((answer, _)) = crate::owner_answer::resolve_quick_ruling(&subject, ruling) else {
        return refusal(app, Refusal::Nothing, case);
    };
    // "Right" or "wrong", the note is the ruling's 1-tap note and then Line 3's short reason, its
    // words redacted and bounded (Wave 34): `"<quick ruling note> — <why>"`, the one longer note
    // the inbox takes on Line 3's "right" (`answers::is_valid_right_note`). It reads back as the
    // ruling, with why.
    let note = crate::owner_answer::line3_note(&decision.confidence, ruling, &decision.summary);
    let new = NewAnswer {
        case_id: case_id.to_owned(),
        about: subject.about.clone(),
        answer,
        note: Some(note),
        shown_sha256: subject.shown_sha256.clone(),
        request_id: request_id.to_owned(),
    };
    // Written only while no person has ruled on the case, decided in the write's own transaction.
    match inbox.record_advisory_if_human_unruled(&new, &crate::owner_answer::line3_actor(&decision.model), now) {
        Ok(crate::answers::AdvisoryRecorded::Recorded(_)) => see_other(&back, None),
        Ok(crate::answers::AdvisoryRecorded::HumanAlreadyRuled) => line3_page(app, &Line3Outcome::HumanRuled, case_id),
        Err(e) => match e.code() {
            "request_conflict" => refusal(app, Refusal::Conflict, case),
            "answer_inbox_full" => refusal(app, Refusal::Full, case),
            "invalid_answer" => refusal(app, Refusal::BadForm, case),
            _ => refusal(app, Refusal::Unavailable, case),
        },
    }
}

// ------------------------------------------------------------ changing settings from the console

/// Whether this visitor may change settings here: never without a change inbox; a form only for
/// a session signed in within 14 days. `asked` is what the inbox holds (`None`: no inbox;
/// `Some(None)`: it could not be read).
fn change_access<'a>(
    app: &App,
    now: f64,
    asked: Option<Option<&'a [crate::changes::Asked]>>,
) -> crate::views::settings::ChangeAccess<'a> {
    use crate::views::settings::ChangeAccess;
    let Some(asked) = asked else { return ChangeAccess::Off };
    match &app.access {
        Access::Session(s) if s.may_answer(now) => ChangeAccess::Forms { asked },
        Access::Session(_) => ChangeAccess::Stale,
        _ => ChangeAccess::SignedOut,
    }
}

fn change_refusal(app: &App, r: crate::views::phone::Refusal) -> Response {
    let page = phone_shell(app, "Not asked", None, "settings", true, crate::views::settings::change_refusal(r));
    html_status(r.status(), page)
}

/// Why the visitor may not change settings now, if so.
fn may_not_change(app: &App, si: &SignInApp, now: f64) -> Option<crate::views::phone::Refusal> {
    use crate::views::phone::Refusal;
    match &app.access {
        Access::Session(_) if si.settings.change_inbox.is_none() => Some(Refusal::NotSetUp),
        Access::Session(s) if !s.may_answer(now) => Some(Refusal::Stale),
        Access::Session(_) => None,
        _ => Some(Refusal::SignedOut),
    }
}

/// The manager's settings now, and whether `old` is still in force for `setting` and `value` is
/// one it takes. The setting, its group and the back link, or why not.
fn check_change(
    live: &dyn crate::live::LiveSource,
    setting: &str,
    old: &str,
    value: &str,
) -> std::result::Result<crate::settings::Setting, crate::views::phone::Refusal> {
    use crate::views::phone::Refusal;
    let crate::live::LiveReading::Available(all) = live.settings() else { return Err(Refusal::Unavailable) };
    let Some((_, s, c)) = crate::views::settings::changeable(&all, setting) else { return Err(Refusal::Nothing) };
    if c.current != old {
        return Err(Refusal::Changed);
    }
    let Some((lo, hi)) = crate::views::settings::offered_range(setting, c) else { return Err(Refusal::Changed) };
    if value == old || !value.parse::<u32>().is_ok_and(|n| (lo..=hi).contains(&n)) {
        return Err(Refusal::BadForm);
    }
    Ok(s.clone())
}

/// The confirm step (GET): it writes nothing.
fn change_confirm_page(app: &App, setting: &str, old: &str, value: &str) -> Response {
    use crate::views::phone::Refusal;
    let (Some(si), Some(live)) = (app.sign_in.as_ref(), app.views.live.as_ref()) else {
        return StatusCode::NOT_FOUND.into_response();
    };
    if crate::changes::is_admin_setting(setting) {
        return admin_forms::switch_confirm(app, si, setting, old, value);
    }
    let now = (app.api.clock)();
    if let Some(r) = may_not_change(app, si, now) {
        return change_refusal(app, r);
    }
    let Access::Session(s) = &app.access else { return change_refusal(app, Refusal::SignedOut) };
    let found = match check_change(live.as_ref(), setting, old, value) {
        Ok(found) => found,
        Err(r) => return change_refusal(app, r),
    };
    let back = crate::views::settings::change_back(setting);
    let Ok(rid) = crate::phone::new_request_id() else { return change_refusal(app, Refusal::Unavailable) };
    let body = crate::views::settings::confirm(&found, old, value, s.csrf.as_str(), &rid, &back);
    Html(phone_shell(app, "Change a setting", None, "settings", true, body)).into_response()
}

/// The confirm step's form, checked field by field; `None` for a form this console did not draw.
/// A `next` field ([`change_next`]) is read apart.
fn change_from(form: &[(String, String)]) -> Option<crate::changes::NewChange> {
    const KEYS: [&str; 5] = ["csrf", "request_id", "setting", "old", "value"];
    let fields = form.iter().filter(|(k, _)| k != "next");
    if fields.clone().count() != KEYS.len() || fields.clone().any(|(k, _)| !KEYS.contains(&k.as_str())) {
        return None;
    }
    let f = |k: &str| crate::phone::field(form, k).map(str::to_owned);
    let change = crate::changes::NewChange {
        setting: f("setting")?,
        old_value: f("old")?,
        new_value: f("value")?,
        request_id: f("request_id")?,
    };
    change.check().ok()?;
    Some(change)
}

/// Where a change form asks to come back to (Wave 34B): `Ok(None)` without a `next` field; one
/// `next` of exactly `/models` or `/settings`, and nothing else, ever (never an address of
/// another site, never a path of its own choosing); `Err(())` for any other.
fn change_next(form: &[(String, String)]) -> std::result::Result<Option<&'static str>, ()> {
    let mut next = form.iter().filter(|(k, _)| k == "next").map(|(_, v)| v.as_str());
    match (next.next(), next.next()) {
        (None, _) => Ok(None),
        (Some("/models"), None) => Ok(Some(crate::views::admin::LIMIT_NEXT)),
        (Some("/settings"), None) => Ok(Some("/settings")),
        _ => Err(()),
    }
}

/// Record a change request in the change inbox. The manager checks it again before it takes it.
/// With `next=/models` (a "Calls an hour" form of the AI and models page) it comes back to that
/// line's row there; otherwise to the setting on the Settings page.
fn post_change(app: &App, si: &SignInApp, form: &[(String, String)]) -> Response {
    use crate::views::phone::Refusal;
    let now = (app.api.clock)();
    // The session and its token first: nothing about the settings is read for a stranger.
    let Access::Session(s) = &app.access else { return change_refusal(app, Refusal::SignedOut) };
    if !crate::phone::field(form, "csrf").is_some_and(|c| s.csrf_matches(c)) {
        return change_refusal(app, Refusal::Csrf);
    }
    if let Some(r) = may_not_change(app, si, now) {
        return change_refusal(app, r);
    }
    let Ok(next) = change_next(form) else { return change_refusal(app, Refusal::BadForm) };
    let field = |k: &str| crate::phone::field(form, k);
    // The number saved as it was, from /models: nothing to ask, back to where it was.
    if next == Some(crate::views::admin::LIMIT_NEXT)
        && let (Some(setting), Some(old), Some(value)) = (field("setting"), field("old"), field("value"))
        && crate::changes::is_number_setting(setting)
        && old == value
    {
        return see_other(&crate::views::admin::limit_back(setting), None);
    }
    let (Some(change), Some(inbox_path), Some(live)) =
        (change_from(form), si.settings.change_inbox.as_ref(), app.views.live.as_ref())
    else {
        return change_refusal(app, Refusal::BadForm);
    };
    // Only a number setting comes back elsewhere; a switch keeps its own way.
    if next.is_some() && !crate::changes::is_number_setting(&change.setting) {
        return change_refusal(app, Refusal::BadForm);
    }
    if crate::changes::is_admin_setting(&change.setting) {
        return admin_forms::post_switch(app, si, s, inbox_path, &change);
    }
    let back = match next {
        Some(crate::views::admin::LIMIT_NEXT) => crate::views::admin::limit_back(&change.setting),
        _ => crate::views::settings::change_back(&change.setting),
    };
    let Ok(mut inbox) = crate::changes::ChangeInbox::open(inbox_path) else {
        return change_refusal(app, Refusal::Unavailable);
    };
    // A request recorded before returns its first result, whatever the settings look like now.
    let seen = match inbox.has_request(&change.request_id) {
        Ok(seen) => seen,
        Err(_) => return change_refusal(app, Refusal::Unavailable),
    };
    if !seen && let Err(r) = check_change(live.as_ref(), &change.setting, &change.old_value, &change.new_value) {
        return change_refusal(app, r);
    }
    match inbox.record(&change, &s.actor, now) {
        Ok(_) => see_other(&back, None),
        Err(e) => match e.code() {
            "request_conflict" => change_refusal(app, Refusal::Conflict),
            "change_inbox_full" => change_refusal(app, Refusal::Full),
            "invalid_change" | "no_change" | "setting_not_changeable" => change_refusal(app, Refusal::BadForm),
            _ => change_refusal(app, Refusal::Unavailable),
        },
    }
}

/// After an answer: the first thing that needs the owner, other than this case, or Today.
fn next_card(live: &dyn crate::live::LiveSource, case_id: &str, now: f64) -> String {
    let this = format!("/cases/{case_id}");
    crate::views::today_live::LiveDay::read(live, now)
        .needs()
        .items
        .iter()
        .map(|n| n.link.1.clone())
        .find(|href| *href != this && crate::display::same_origin_path(href))
        .unwrap_or_else(|| "/".to_owned())
}

/// The markup the report's fragment carries only on a newest day that is yesterday's
/// ([`crate::views::network`]): no label of the report, escaped, can write it.
const LATEST_DAY_MARK: &str = "<div class=\"flow-daily is-latest\">";

/// The bar above Traffic: on the manual page a link to the timed view; on the timed view
/// "Manual" first, then whether it reloads.
fn network_bar(live: bool, reloads: bool) -> maud::Markup {
    maud::html! {
        // Wave 32: "Manual | Live 15s" as one segmented control, the one in force marked and not
        // a link, and what it means beside it.
        @if live {
            p.live-bar role="status" {
                a.live-manual href="/network" { "Manual" }
                span.live-now aria-current="true" { "Live 15s" }
                span.live-note {
                    @if reloads { " \u{b7} Reloads every 15 seconds. A reload shows the same readings again until they change; nothing here is a feed." }
                    @else { " \u{b7} Not reloading: nothing current to show again." }
                }
            }
        } @else {
            p.live-bar {
                span.live-now aria-current="true" { "Manual" }
                a.live-start href="/network?live=1" { "Live 15s" }
                span.live-note { " \u{b7} This page does not reload by itself." }
            }
        }
    }
}

async fn network_response(app: App, day: Option<time::Date>, live: bool) -> Response {
    let deadline = std::time::Instant::now() + crate::network::DEADLINE;
    // The marker never costs the report: whatever has not been read by half time is not known.
    let mode_by = std::time::Instant::now() + crate::network::DEADLINE / 2;
    let Some(dir) = app.views.network_summary_dir.clone() else {
        let reading = crate::network::reading(Err("The network report is not set up."));
        // Not set up: the sensors' telemetry leads, and only it can make the timed view reload.
        let extras = network_extras(&app, mode_by).await;
        let reloads = live && extras.sensors_current;
        let body = maud::html! { (network_bar(live, reloads)) (extras.sensors) (extras.day_cards) (crate::views::network::render(&reading)) };
        return Html(network_page(&app, extras.mode, body, reloads)).into_response();
    };
    let now = (app.api.clock)();
    network_worker(app.network_job.clone(), deadline, move |cancel| async move {
        let (fragment, extras) = tokio::join!(crate::network_process::fragment(&dir, day, now, cancel), network_extras(&app, mode_by));
        let fragment = fragment?;
        // The timed view reloads only the newest day's report, read whole, of yesterday.
        let reloads = live && day.is_none() && fragment.contains(LATEST_DAY_MARK);
        // Wave 32 pass 2: with the report set up, its daily flow map sits right under the sensors'
        // telemetry, above the hour-by-hour cards.
        let body = maud::html! { (network_bar(live, reloads)) (extras.sensors) (maud::PreEscaped(fragment)) (extras.day_cards) };
        Some(network_page(&app, extras.mode, body, reloads))
    }).await
}

/// What Traffic reads beside its report.
struct NetworkExtras {
    /// The mode marker (the live console only).
    mode: Option<crate::views::mode::ModeMarker>,
    /// The day's connections.
    day_cards: maud::Markup,
    /// The enrolled sensors' telemetry (a live console with a manager), else nothing.
    sensors: maud::Markup,
    /// The telemetry is of a current record.
    sensors_current: bool,
}

/// The Network page's mode marker (the live console only) and the day's connections above the
/// report. This page holds no place of the page readers, so both are read on one blocking thread
/// and only if a place is free: with none free, or no answer by `by`, the marker says the mode is
/// not known and the charts say their counts are not known. Neither ever costs the report.
async fn network_extras(app: &App, by: std::time::Instant) -> NetworkExtras {
    use crate::views::mode::ModeMarker;
    let live = app.pages == CasePageMode::LiveShadow;
    let connected = app.views.live.is_some();
    // That no manager is connected is known without reading anything.
    let unread_mode =
        move || live.then(|| if connected { ModeMarker::not_read() } else { ModeMarker::not_connected() });
    let not_read = || NetworkExtras {
        mode: unread_mode(),
        day_cards: crate::views::overview::traffic_cards(&crate::live::LiveReading::Busy),
        sensors: if live && connected {
            crate::views::machines::sensor_topology(&crate::live::LiveReading::Busy).0
        } else {
            maud::html! {}
        },
        sensors_current: false,
    };
    let Ok(permit) = app.read_jobs.clone().try_acquire_owned() else { return not_read() };
    let app = app.clone();
    let read = tokio::task::spawn_blocking(move || {
        let _permit = permit;
        // One read of the health record gives both the marker and the sensors' telemetry.
        let (mode, sensors, sensors_current) = if live && connected {
            let overview = desk_forms::overview_of(&app, (app.api.clock)());
            let (sensors, current) = crate::views::machines::sensor_topology(&overview);
            (Some(ModeMarker::from_health(&overview)), sensors, current)
        } else {
            (unread_mode(), maud::html! {}, false)
        };
        NetworkExtras { mode, day_cards: desk_forms::traffic_cards(&app), sensors, sensors_current }
    });
    match tokio::time::timeout_at(by.into(), read).await {
        Ok(Ok(read)) => read,
        _ => not_read(),
    }
}

async fn network_worker<F, Fut>(jobs: Arc<Semaphore>, deadline: std::time::Instant, work: F) -> Response
where
    F: FnOnce(tokio::sync::oneshot::Receiver<()>) -> Fut + Send + 'static,
    Fut: std::future::Future<Output = Option<String>> + Send + 'static,
{
    let Ok(permit) = jobs.try_acquire_owned() else {
        return (StatusCode::SERVICE_UNAVAILABLE, "The network summary reader is busy.").into_response();
    };
    let (tx, rx) = tokio::sync::oneshot::channel();
    // Dropping the sender on deadline or disconnect cancels the child. A delayed kernel
    // exit keeps this one report permit occupied until reap, without occupying a page worker.
    let (_keep_alive, cancel) = tokio::sync::oneshot::channel();
    tokio::spawn(async move {
        let page = work(cancel).await;
        drop(permit);
        let _ = tx.send(page);
    });
    match tokio::time::timeout_at(deadline.into(), rx).await {
        Ok(Ok(Some(page))) => Html(page).into_response(),
        Ok(_) => (StatusCode::SERVICE_UNAVAILABLE, "The network summary reader is unavailable.").into_response(),
        Err(_) => (StatusCode::SERVICE_UNAVAILABLE, "Reading the network summary took too long.").into_response(),
    }
}

/// The frame of a page that reads its own report and nothing else: no Needs you read, so it shows
/// no count. On the live console the page adds the mode marker itself.
fn report_frame(app: &App, title: &str, nav: &'static str) -> crate::views::Frame {
    if app.pages == CasePageMode::LiveShadow {
        let mut frame = live_frame(title, "", nav, app);
        frame.sub = None;
        frame.mode = None;
        frame
    } else {
        crate::views::Frame {
            title: title.into(),
            nav,
            network: app.views.network_summary_dir.is_some(),
            desk: app.views.desk.is_some(),
            banner: app.views.banner,
            display: app.display,
            here: app.here.as_ref().clone(),
            ..Default::default()
        }
    }
}

/// The Network page: the report's fragment, as it is, in the console's shell.
fn network_page(
    app: &App,
    mode: Option<crate::views::mode::ModeMarker>,
    fragment: maud::Markup,
    reloads: bool,
) -> String {
    let mut frame = report_frame(app, "Traffic", "network");
    frame.mode = mode;
    frame.refresh = timed_refresh(&frame, reloads);
    let html = crate::views::layout(&frame, fragment).into_string();
    if html.len() <= crate::network::MAX_HTML_BYTES {
        return html;
    }
    // The fallback is an error: it never reloads.
    frame.refresh = None;
    let reading = crate::network::reading(Err("The network report is too large to display."));
    crate::views::layout(&frame, crate::views::network::render(&reading)).into_string()
}

/// The 15-second reload of a timed read-only view, only when the page asked for it and has a
/// current reading to show again, and only on a frame that holds no form: a signed-in
/// operator's footer has one, so it keeps its manual page and its sign-out.
fn timed_refresh(frame: &crate::views::Frame, eligible: bool) -> Option<u32> {
    (eligible && frame.operator.is_none()).then_some(15)
}

fn traffic_response(app: &App, filter: &crate::traffic::TrafficFilter, format: TrafficFormat, live: bool) -> Response {
    let reading = app.views.traffic.traffic();
    // Custom source implementations pass through the same semantic gate as private files.
    let reading = match reading {
        Reading::Available(ref value) if !value.validate() => Reading::Unavailable(Why::ReadFailed),
        value => value,
    };
    if matches!(format, TrafficFormat::Html) {
        use crate::views::traffic::TrafficView;
        let view = if live { TrafficView::Timed } else { TrafficView::Manual };
        let page =
            crate::views::traffic::page_with_intel(&reading, filter, (app.api.clock)(), view, &app.views.ip_intel);
        let mut frame = shared_frame("Connections", "Recorded metadata; source trust unverified", "traffic", app);
        frame.refresh = timed_refresh(&frame, page.may_reload);
        return Html(crate::views::layout(&frame, page.body).into_string()).into_response();
    }
    let Reading::Available(snapshot) = reading else {
        return (StatusCode::SERVICE_UNAVAILABLE, "traffic_unavailable").into_response();
    };
    match format {
        TrafficFormat::Csv => (
            [
                (axum::http::header::CONTENT_TYPE, "text/csv; charset=utf-8"),
                (axum::http::header::CONTENT_DISPOSITION, "attachment; filename=traffic.csv"),
            ],
            crate::traffic::csv(&snapshot, filter),
        )
            .into_response(),
        TrafficFormat::Json => {
            // Preserve complete epoch/capacity context; filtering never changes the source totals.
            let rows: Vec<_> = snapshot.rows.iter().filter(|r| filter.matches(r)).collect();
            axum::Json(serde_json::json!({
                "schema": "spudguard.traffic_export/v1",
                "origin": "reported_metadata_unverified",
                "started_ns": snapshot.started_ns, "observed_ns": snapshot.observed_ns,
                "source_records_seen": snapshot.records_seen, "source_omitted_records": snapshot.omitted_records,
                "source_retained_rows": snapshot.rows.len(), "sampling_scaled": false,
                "filter": filter.query(), "rows": rows,
            }))
            .into_response()
        }
        TrafficFormat::Html => StatusCode::NOT_FOUND.into_response(),
    }
}
/// On each request of [`serve_until`]: cancelled once the console has been asked to stop.
#[derive(Clone)]
struct Stopping(tokio_util::sync::CancellationToken);

/// Serve `router` on an already bound listener until `shutdown` completes, with the listener's
/// default limits ([`crate::listener::Limits`]). The listener's address must be the `bind` the
/// router was built for, which the guard compares with each request's Host header.
///
/// When `shutdown` completes, a request the client has not sent whole is dropped at once; one that
/// is being answered is answered first, within the limits it always had.
pub async fn serve_until(
    listener: tokio::net::TcpListener,
    router: Router,
    shutdown: impl std::future::Future<Output = ()> + Send + 'static,
) -> Result<()> {
    serve_until_with(listener, router, crate::listener::Limits::default(), shutdown).await
}

/// [`serve_until`] with other listener limits (tests use short ones).
pub async fn serve_until_with(
    listener: tokio::net::TcpListener,
    router: Router,
    limits: crate::listener::Limits,
    shutdown: impl std::future::Future<Output = ()> + Send + 'static,
) -> Result<()> {
    if !listener.local_addr().map_err(|_| ConsoleError::new(503, "bind_failed"))?.ip().is_loopback() {
        return Err(ConsoleError::new(400, "console_config"));
    }
    let stopping = tokio_util::sync::CancellationToken::new();
    let listener = crate::listener::Limited::new(listener, limits, &SECURITY_HEADERS).stopping(stopping.clone());
    // The peer address is handed to the sign-in budget; no header is trusted for it.
    let service = router
        .layer(axum::Extension(Stopping(stopping.clone())))
        .into_make_service_with_connect_info::<crate::listener::Peer>();
    axum::serve(listener, service)
        .with_graceful_shutdown(async move {
            shutdown.await;
            stopping.cancel();
        })
        .await
        .map_err(|_| ConsoleError::new(503, "serve_failed"))
}

/// `api` is supplied by integration; an unconfigured store reports unavailable.
pub fn router(api: Api, token: String, bind: SocketAddr) -> Result<Router> {
    router_with_case_pages(api, token, bind, CasePageMode::Disabled)
}

/// Explicit opt-in for a trusted integration supplying an admitted offline Api.
/// The mode authenticates no source. Uses the same guard, limits and fallback;
/// HEAD performs the same lookup/validation before Axum strips its body.
pub fn router_with_case_pages(api: Api, token: String, bind: SocketAddr, pages: CasePageMode) -> Result<Router> {
    router_with_views(api, token, bind, pages, Views::unwired())
}

/// Same router, with display sources for sensors, coverage, AI models and case
/// detail. Every source starts unwired (`Views::unwired`) and shows
/// "unavailable" until a backend is supplied. Sources add display data only;
/// they do not change the guard, limits, headers or the read-only rule.
pub fn router_with_views(
    api: Api,
    token: String,
    bind: SocketAddr,
    pages: CasePageMode,
    views: Views,
) -> Result<Router> {
    router_with_sign_in(api, token, bind, pages, views, None)
}

/// [`router_with_views`], with phone sign-in and answers when `sign_in` is given (the live
/// console only; any other mode with it is refused). `None` is exactly [`router_with_views`]:
/// the same guard, the bearer header only, no form and no POST. With it: a session cookie
/// from `/sign-in` also admits a request, the POST paths of [`crate::phone::POST_PATHS`]
/// take forms, and `public_host`, if set, is accepted as a `Host` and an `Origin` besides the
/// bind. No listener, route outside this console or bind address is added.
pub fn router_with_sign_in(
    api: Api,
    token: String,
    bind: SocketAddr,
    pages: CasePageMode,
    views: Views,
    sign_in: Option<crate::phone::SignInSettings>,
) -> Result<Router> {
    router_with_admin(api, token, bind, pages, views, sign_in, None)
}

/// [`router_with_sign_in`], with admin settings ([`crate::admin`]) when `admin` is given and sets
/// anything: the Settings page then offers to unlock them, and the POST paths of
/// [`crate::phone::ADMIN_POST_PATHS`] take forms. `None` is exactly [`router_with_sign_in`].
pub fn router_with_admin(
    api: Api,
    token: String,
    bind: SocketAddr,
    pages: CasePageMode,
    views: Views,
    sign_in: Option<crate::phone::SignInSettings>,
    admin: Option<crate::admin::AdminDesk>,
) -> Result<Router> {
    let admin = admin.filter(|a| a.settings.any());
    if let Some(a) = &admin {
        a.settings.validate(sign_in.as_ref())?;
    }
    if !bind.ip().is_loopback() || token.len() < 32 || token.len() > 128 {
        return Err(ConsoleError::new(400, "console_config"));
    }
    if let Some(si) = &sign_in {
        si.validate()?;
        if pages != CasePageMode::LiveShadow || si.public_host.as_deref() == Some(bind.to_string().as_str()) {
            return Err(ConsoleError::new(400, "console_config"));
        }
    }
    let (login_per_minute, now) = (api.config.login_per_minute, (api.clock)());
    let public_host: Option<Arc<str>> = sign_in.as_ref().and_then(|si| si.public_host.as_deref()).map(Arc::from);
    let app = App {
        api,
        token: Arc::new(zeroize::Zeroizing::new(token)),
        host: Arc::new(bind.to_string()),
        read_jobs: Arc::new(Semaphore::new(MAX_BLOCKING_READ_JOBS)),
        network_job: Arc::new(Semaphore::new(1)),
        model_test_job: Arc::new(Semaphore::new(1)),
        probe_job: Arc::new(Semaphore::new(1)),
        verify_job: Arc::new(Semaphore::new(1)),
        line3_decide_permit: Arc::new(Semaphore::new(1)),
        community_previews: Arc::new(std::sync::Mutex::new(quarantine_routes::CommunityPreviewCache::default())),
        community_batch_previews: Arc::new(std::sync::Mutex::new(
            quarantine_routes::CommunityBatchPreviewCache::default(),
        )),
        community_batch_job: Arc::new(Semaphore::new(MAX_COMMUNITY_BATCH_JOBS)),
        community_batch_builds: Arc::new(quarantine_routes::BatchBuilds::new()),
        line3_asked: Arc::new(std::sync::Mutex::new(std::collections::VecDeque::new())),
        form_bodies: Arc::new(Semaphore::new(MAX_FORM_BODIES)),
        pages,
        views,
        display: crate::display::Display::default(),
        here: Arc::new("/".to_owned()),
        sign_in: sign_in.map(|settings| {
            Arc::new(SignInApp {
                settings,
                limit: crate::sign_in_limit::SignInLimit::new(login_per_minute, now),
                admin,
                test_limit: Default::default(),
                desk_limits: Default::default(),
            })
        }),
        via: crate::phone::Via::Loopback,
        access: Access::Bearer,
    };
    // Test-only observation of this exact shared budget; no alternate router or
    // production accessor. Unset task-local means ordinary tests are unaffected.
    #[cfg(test)]
    let _ = offline_case_page_fixtures::READ_JOBS.try_with(|slot| {
        *slot.borrow_mut() = Some(app.read_jobs.clone());
    });
    // Every path is behind the guard and a limit on its body. The two forms that carry a playbook
    // pack have a larger limit of their own; nothing else about them differs, and the guard still
    // answers first for anyone who may not send them.
    let guarded = |routes: Router<App>, body_limit: usize| {
        routes.layer(middleware::from_fn_with_state(app.clone(), guard)).layer(RequestBodyLimitLayer::new(body_limit))
    };
    let packs = crate::phone::PACK_POST_PATHS
        .iter()
        .fold(Router::new(), |routes, path| routes.route(path, axum::routing::any(page)));
    let routes = guarded(Router::new().fallback(page), 16 * 1024)
        .merge(guarded(packs, crate::phone::MAX_PACK_FORM_BYTES))
        .layer(middleware::from_fn(exactly_one_host))
        .layer(middleware::from_fn(request_time_limit));
    let routes = SECURITY_HEADERS.iter().fold(routes, |routes, &(name, value)| {
        routes.layer(SetResponseHeaderLayer::overriding(
            axum::http::HeaderName::from_static(name),
            HeaderValue::from_static(value),
        ))
    });
    Ok(routes
        .layer(middleware::from_fn(export_headers))
        .layer(middleware::from_fn_with_state(public_host, strict_transport))
        .with_state(app))
}

#[cfg(test)]
mod tests {
    use super::*;
    use tower::ServiceExt;
    fn api() -> Api {
        Api {
            config: Arc::new(Default::default()),
            cases: Arc::new(crate::cases::Unconfigured),
            telemetry: Arc::new(crate::telemetry::NoFeeds),
            clock: Arc::new(|| 1000.0),
        }
    }
    #[tokio::test]
    async fn serve_until_refuses_a_listener_that_is_not_loopback() {
        let listener = tokio::net::TcpListener::bind("0.0.0.0:0").await.unwrap();
        let app = router(api(), "x".repeat(43), "127.0.0.1:8080".parse().unwrap()).unwrap();
        let error = serve_until(listener, app, async {}).await.unwrap_err();
        assert_eq!(error.code(), "console_config");
    }

    #[tokio::test]
    async fn auth_host_csrf_and_csp_are_enforced_without_real_sockets() {
        let bind = "127.0.0.1:8080".parse().unwrap();
        let token = "x".repeat(43);
        assert!(router(api(), token.clone(), "0.0.0.0:8080".parse().unwrap()).is_err());
        let app = router(api(), token.clone(), bind).unwrap();
        for (method, host, auth, expected) in [
            ("GET", "127.0.0.1:8080", "", 401),
            ("GET", "evil.example", "", 400),
            ("POST", "127.0.0.1:8080", "", 403),
            ("GET", "127.0.0.1:8080", &token, 200),
        ] {
            let req = axum::http::Request::builder()
                .method(method)
                .uri("/api/v1/overview")
                .header("host", host)
                .header("authorization", format!("Bearer {auth}"))
                .body(axum::body::Body::empty())
                .unwrap();
            let res = app.clone().oneshot(req).await.unwrap();
            assert_eq!(res.status().as_u16(), expected);
            assert_eq!(res.headers().get("content-security-policy").unwrap(), CSP);
            assert_eq!(res.headers().get("cache-control").unwrap(), "no-store");
        }
    }

    /// RFC 9112 section 3.2: two `Host` headers are refused in every order, also when both are right,
    /// and one is still enough.
    #[tokio::test]
    async fn more_than_one_host_header_is_refused_whatever_they_say() {
        const OWN: &str = "127.0.0.1:8080";
        let token = "x".repeat(43);
        let app = router(api(), token.clone(), OWN.parse().unwrap()).unwrap();
        for (hosts, expected) in [
            (&[OWN][..], 200),
            (&[OWN, "evil.example"], 400),
            (&["evil.example", OWN], 400),
            (&[OWN, OWN], 400),
            (&[OWN, ""], 400),
            (&[OWN, OWN, OWN], 400),
            (&[], 400),
        ] {
            for path in ["/api/v1/overview", "/static/console.css"] {
                let mut req =
                    axum::http::Request::builder().uri(path).header("authorization", format!("Bearer {token}"));
                for host in hosts {
                    req = req.header("host", *host);
                }
                let res = app.clone().oneshot(req.body(axum::body::Body::empty()).unwrap()).await.unwrap();
                assert_eq!(res.status().as_u16(), expected, "{path} {hosts:?}");
            }
        }
    }

    /// Stopping drops what the client has not sent; it does not drop an answer under way, however
    /// its request came: `sent`, then, once the client has read `until`, `rest`.
    #[tokio::test]
    async fn a_request_under_way_is_answered_when_the_console_stops() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        const GET: &str = "GET / HTTP/1.1\r\nHost: x\r\n\r\n";
        const POST: &str = "POST / HTTP/1.1\r\nHost: x\r\nContent-Length: 4\r\n\r\n";
        const EXPECT: &str = "POST / HTTP/1.1\r\nHost: x\r\nContent-Length: 4\r\nExpect: 100-continue\r\n\r\n";
        const FIRST: &str = "GET /first HTTP/1.1\r\nHost: x\r\n\r\n";
        for (sent, until, rest) in [
            (GET.to_owned(), "", ""),
            (POST.to_owned(), "", "a=b&"),
            // The engine's "100 Continue" is no answer: the form after it is of the same request.
            (EXPECT.to_owned(), "HTTP/1.1 100 Continue\r\n\r\n", "a=b&"),
            // A second request, which the engine had, whole or but for its form, before it answered
            // the first.
            (format!("{FIRST}{GET}"), "first", ""),
            (format!("{FIRST}{POST}"), "first", "a=b&"),
            (format!("{FIRST}{EXPECT}"), "HTTP/1.1 100 Continue\r\n\r\n", "a=b&"),
        ] {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let mut client = tokio::net::TcpStream::connect(listener.local_addr().unwrap()).await.unwrap();
            let (begun_tx, begun) = tokio::sync::oneshot::channel::<()>();
            let begun_tx = Arc::new(std::sync::Mutex::new(Some(begun_tx)));
            let slow = Router::new().fallback(move |req: Request| async move {
                if req.uri().path() == "/first" {
                    return "first".to_owned();
                }
                let form = axum::body::to_bytes(req.into_body(), 64).await.unwrap();
                let _ = begun_tx.lock().unwrap().take().unwrap().send(());
                tokio::time::sleep(std::time::Duration::from_millis(300)).await;
                format!("done:{}", std::str::from_utf8(&form).unwrap())
            });
            let shutdown = async move {
                let _ = begun.await;
            };
            let (served, answer) = tokio::join!(serve_until(listener, slow, shutdown), async {
                client.write_all(sent.as_bytes()).await.unwrap();
                let mut answer = Vec::new();
                while !answer.ends_with(until.as_bytes()) {
                    answer.push(client.read_u8().await.unwrap());
                }
                client.write_all(rest.as_bytes()).await.unwrap();
                // A dropped answer ends here, with an error or without.
                let _ = client.read_to_end(&mut answer).await;
                String::from_utf8(answer).unwrap()
            });
            served.unwrap();
            let last = answer.rfind("HTTP/1.1 ").map(|at| &answer[at..]).unwrap_or_default();
            assert!(
                last.starts_with("HTTP/1.1 200") && last.ends_with(&format!("\r\n\r\ndone:{rest}")),
                "{sent:?}: {answer:?}"
            );
        }
    }

    /// Wave 19H: the number of hosts is looked at before the length of the body (RFC 9112 section 3.2).
    #[tokio::test]
    async fn a_wrong_number_of_hosts_is_refused_before_the_size_of_the_body() {
        const OWN: &str = "127.0.0.1:8080";
        let app = router(api(), "x".repeat(43), OWN.parse().unwrap()).unwrap();
        for (hosts, expected) in [(&[][..], 400), (&[OWN, OWN], 400), (&[OWN, "evil.example"], 400), (&[OWN], 413)] {
            let mut req = axum::http::Request::builder().method("POST").uri("/").header("content-length", "100000");
            for host in hosts {
                req = req.header("host", *host);
            }
            let res = app.clone().oneshot(req.body(axum::body::Body::empty()).unwrap()).await.unwrap();
            assert_eq!(res.status().as_u16(), expected, "{hosts:?}");
            for (name, value) in SECURITY_HEADERS {
                assert_eq!(res.headers().get_all(name).iter().collect::<Vec<_>>(), [value], "{hosts:?}: {name}");
            }
        }
    }

    /// Neon Pass 1 #6: a report header that cannot be set changes nothing until every pair is
    /// checked, then withholds the document and keeps the console-wide headers set inside.
    #[tokio::test]
    async fn an_unsettable_export_header_withholds_the_report_and_keeps_console_headers() {
        let inner = || {
            let mut res = (StatusCode::OK, "<!DOCTYPE html><p>report</p>").into_response();
            let h = res.headers_mut();
            h.insert(axum::http::header::CONTENT_SECURITY_POLICY, HeaderValue::from_static(CSP));
            h.insert(axum::http::header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
            h.insert(axum::http::header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
            h.insert(axum::http::header::REFERRER_POLICY, HeaderValue::from_static(REFERRER_POLICY));
            h.insert(axum::http::header::CONTENT_LENGTH, HeaderValue::from_static("29"));
            res
        };
        // A good pair before a bad value, and a bad name: neither is half applied.
        for bad in [
            vec![
                ("cache-control", "no-store, private".to_owned()),
                ("content-disposition", "inline; filename=\"a\nb\"".to_owned()),
            ],
            vec![("referrer-policy", "no-referrer".to_owned()), ("bad header", "x".to_owned())],
        ] {
            let res = apply_export_headers(inner(), bad);
            let (parts, body) = res.into_parts();
            let body = axum::body::to_bytes(body, 1024).await.unwrap();
            assert_eq!((parts.status.as_u16(), &body[..]), (503, &b"export_headers"[..]));
            let h = |n: &str| parts.headers.get(n).map(|v| v.to_str().unwrap().to_owned());
            assert_eq!(h("content-security-policy").as_deref(), Some(CSP));
            assert_eq!(h("x-frame-options").as_deref(), Some("DENY"));
            assert_eq!(h("cache-control").as_deref(), Some("no-store"));
            assert_eq!(h("referrer-policy").as_deref(), Some(REFERRER_POLICY));
            assert_eq!(h("content-type").as_deref(), Some("text/plain; charset=utf-8"));
            assert_eq!((h("content-length"), h("content-disposition")), (None, None));
        }
        // Every pair valid: all are applied, the rest kept.
        let res = apply_export_headers(
            inner(),
            vec![("cache-control", "no-store, private".to_owned()), ("pragma", "no-cache".to_owned())],
        );
        assert_eq!(res.status().as_u16(), 200);
        assert_eq!(res.headers().get("cache-control").unwrap(), "no-store, private");
        assert_eq!(res.headers().get("pragma").unwrap(), "no-cache");
        assert_eq!(res.headers().get("content-security-policy").unwrap(), CSP);
        assert_eq!(res.headers().get("x-frame-options").unwrap(), "DENY");
    }
}

#[cfg(test)]
mod live_tests {
    use super::*;
    use crate::live::*;
    use tower::ServiceExt;

    /// A source that answers from fixed values, or says busy.
    struct Fake {
        busy: bool,
    }
    impl LiveSource for Fake {
        fn health(&self) -> LiveReading<serde_json::Value> {
            LiveReading::Available(
                serde_json::json!({"generated_at": 1000.0, "mode": "shadow_live", "publication": "none"}),
            )
        }
        fn cases(&self, _: &LiveCaseQuery) -> LiveReading<LiveCasePage> {
            if self.busy {
                return LiveReading::Busy;
            }
            LiveReading::Available(LiveCasePage { rows: vec![], total: Some(0), has_more: false, sealed_scope: None })
        }
        fn case(&self, _: &str) -> LiveReading<Option<LiveCase>> {
            if self.busy { LiveReading::Busy } else { LiveReading::Available(None) }
        }
        fn notifications(&self, _: &LiveNotificationQuery) -> LiveReading<LiveNotifications> {
            LiveReading::Unavailable("store_unavailable")
        }
        fn source(&self) -> LiveReading<LiveSourceReport> {
            LiveReading::Available(LiveSourceReport {
                inputs: vec![],
                gaps: vec![],
                gaps_total: 0,
                devices: LiveReading::Available(vec![]),
            })
        }
    }

    fn app(live: Option<Arc<dyn LiveSource>>, mode: CasePageMode) -> (Router, String) {
        let token = "x".repeat(43);
        let api = Api {
            config: Arc::new(Default::default()),
            cases: Arc::new(crate::cases::Unconfigured),
            telemetry: Arc::new(crate::telemetry::NoFeeds),
            clock: Arc::new(|| 1060.0),
        };
        let views = Views { live, banner: Some(BANNER), ..Views::unwired() };
        (router_with_views(api, token.clone(), "127.0.0.1:8080".parse().unwrap(), mode, views).unwrap(), token)
    }

    async fn get(app: &Router, path: &str, token: &str) -> (u16, String) {
        let req = axum::http::Request::builder()
            .uri(path)
            .header("host", "127.0.0.1:8080")
            .header("authorization", format!("Bearer {token}"))
            .body(axum::body::Body::empty())
            .unwrap();
        let res = app.clone().oneshot(req).await.unwrap();
        let status = res.status().as_u16();
        let bytes = axum::body::to_bytes(res.into_body(), 1 << 20).await.unwrap();
        (status, String::from_utf8_lossy(&bytes).into_owned())
    }

    #[tokio::test]
    async fn live_pages_are_labelled_validated_and_say_busy_and_unknown_plainly() {
        let (app, token) = app(Some(Arc::new(Fake { busy: false })), CasePageMode::LiveShadow);
        for path in ["/", "/case-list", "/notifications", "/source", &format!("/cases/evt-{}", "a".repeat(64))] {
            let (status, page) = get(&app, path, &token).await;
            assert_eq!(status, 200, "{path}");
            // The mode marker, once, with the console's read-only sentence; no banner.
            assert_eq!(page.matches("<details class=\"mode-marker\" id=\"mode\">").count(), 1, "{path}");
            assert_eq!(page.matches(crate::live::READ_ONLY).count(), 1, "{path}");
            assert!(!page.contains("class=\"banner\""), "{path}");
        }
        assert!(get(&app, "/", &token).await.1.contains("Health record is current"));
        assert!(get(&app, "/notifications", &token).await.1.contains("unknown"));
        for bad in ["/notifications?x=1", "/cases/evt-zz", "/cases/x"] {
            assert_eq!(get(&app, bad, &token).await.0, 400, "{bad}");
        }
        // The case list leaves out what it does not understand, and never echoes it.
        for odd in ["/case-list?state=x", "/case-list?page=0", "/case-list?zz%3Cb%3E=1"] {
            let (status, page) = get(&app, odd, &token).await;
            assert!(status == 200 && !page.contains("zz") && !page.contains("state=x"), "{odd}");
        }
        let (busy, token) = app_busy();
        let (status, page) = get(&busy, "/case-list", &token).await;
        assert!(status == 200 && page.contains("Store busy") && !page.contains("No cases match"));
        assert!(get(&busy, &format!("/cases/evt-{}", "a".repeat(64)), &token).await.1.contains("Store busy"));
    }

    #[tokio::test]
    async fn live_source_shows_static_census_and_missing_is_unknown() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("census.json");
        let entries: Vec<_> = [
            "implemented",
            "implemented",
            "adapter_signature",
            "blocked",
            "blocked",
            "blocked",
            "not-yet",
            "not-yet",
            "not-yet",
            "not-yet",
        ]
        .into_iter()
        .enumerate()
        .map(|(id, status)| serde_json::json!({"id": id.to_string(), "status": status}))
        .collect();
        std::fs::write(
            &path,
            serde_json::json!({
                "schema": crate::census::CENSUS_SCHEMA, "source_sha256": "a".repeat(64), "entries": entries,
                "limitations": ["Synthetic source scope only."]
            })
            .to_string(),
        )
        .unwrap();
        let make = |path| {
            let api = Api {
                config: Arc::new(Default::default()),
                cases: Arc::new(crate::cases::Unconfigured),
                telemetry: Arc::new(crate::telemetry::NoFeeds),
                clock: Arc::new(|| 1060.0),
            };
            let views = Views {
                live: Some(Arc::new(Fake { busy: false })),
                coverage: Arc::new(crate::census::CensusFile::new(path)),
                ..Views::unwired()
            };
            let token = "x".repeat(43);
            let app = router_with_views(
                api,
                token.clone(),
                "127.0.0.1:8080".parse().unwrap(),
                CasePageMode::LiveShadow,
                views,
            )
            .unwrap();
            (app, token)
        };
        let (app, token) = make(path);
        let (status, page) = get(&app, "/source", &token).await;
        assert_eq!(status, 200);
        for text in [
            "Detection coverage",
            "3</strong> of <strong>10</strong>",
            "Blocked",
            "Not written yet",
            "Synthetic source scope only.",
            "Unknown. No live rule list is connected.",
            "Unknown. Written and tested is not the same as working here.",
        ] {
            assert!(page.contains(text), "missing {text}");
        }
        let (missing, token) = make(dir.path().join("absent.json"));
        let (_, page) = get(&missing, "/source", &token).await;
        assert!(page.contains("Detection coverage is unknown."));
        assert!(page.contains("Until the rule list is connected, nothing here counts as covered."));
        assert!(!page.contains("listed detections are written"));
    }

    fn app_busy() -> (Router, String) {
        app(Some(Arc::new(Fake { busy: true })), CasePageMode::LiveShadow)
    }

    #[tokio::test]
    async fn a_live_console_without_a_source_is_not_connected_and_other_modes_serve_no_live_pages() {
        let (app1, token) = app(None, CasePageMode::LiveShadow);
        assert!(get(&app1, "/", &token).await.1.contains("Not connected."));
        // Only live mode routes these paths; the default console keeps its own pages.
        let (app2, token) = app(Some(Arc::new(Fake { busy: false })), CasePageMode::Disabled);
        assert!(!get(&app2, "/", &token).await.1.contains("Health record is current"));
        assert_eq!(get(&app2, "/notifications", &token).await.0, 404);
    }

    #[tokio::test]
    async fn live_pages_need_the_token_and_refuse_writes() {
        let (app, token) = app(Some(Arc::new(Fake { busy: false })), CasePageMode::LiveShadow);
        for path in ["/", "/case-list", "/source"] {
            let req = |method: &str, auth: &str| {
                axum::http::Request::builder()
                    .method(method)
                    .uri(path)
                    .header("host", "127.0.0.1:8080")
                    .header("authorization", format!("Bearer {auth}"))
                    .body(axum::body::Body::empty())
                    .unwrap()
            };
            assert_eq!(app.clone().oneshot(req("GET", "")).await.unwrap().status().as_u16(), 401);
            assert_eq!(app.clone().oneshot(req("POST", &token)).await.unwrap().status().as_u16(), 403);
            assert_eq!(app.clone().oneshot(req("GET", &token)).await.unwrap().status().as_u16(), 200);
        }
    }
}

// Proposed minimum fixtures: staged source only, never run by this task.
#[cfg(test)]
#[path = "offline_case_page_fixtures.rs"]
mod offline_case_page_fixtures;

#[cfg(test)]
#[path = "server_page_tests.rs"]
mod server_page_tests;

#[cfg(test)]
#[path = "phone_tests.rs"]
mod phone_tests;

#[cfg(test)]
#[path = "change_tests.rs"]
mod change_tests;
