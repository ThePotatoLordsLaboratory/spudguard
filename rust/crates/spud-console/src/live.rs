//! Display model and source boundary for a **live shadow** manager state.
//!
//! A running manager (`spudd follow`) keeps a state directory. This module holds what the
//! console shows from it, and the one trait ([`LiveSource`]) that a backend implements. The
//! backend lives in `spudd`, because reading the manager's stores needs its types; this crate
//! only defines the shapes and renders them (`views::live`).
//!
//! Rules every backend must keep (the console cannot enforce them from here):
//! - Read only. Nothing is created, changed, migrated or locked for long in the state.
//! - Every read is short. A busy store answers [`LiveReading::Busy`], never a wait.
//! - A state written by another build is shown as far as it can be understood; unknown fields
//!   are ignored, never refused.
//!
//! The health record is the manager's own report. It is shown with its age. A record older than
//! [`STALE_AFTER_SECONDS`] is marked stale and is never presented as live.

use serde_json::Value as Json;

use crate::api::{only, param, parse_query};
use crate::error::ConsoleError;
use crate::validate::is_code;

/// The explanation for a read-only live console. With operator controls, the
/// mode marker instead explains what the enabled forms can do.
pub const READ_ONLY: &str =
    "A read-only view of a running manager's state; nothing here sends, changes or approves anything.";
/// The banner live pages used to open with. No live page shows it any more: the mode marker in
/// the header replaced it and keeps its sentence ([`READ_ONLY`]). It stays for readers that still
/// pass it as [`crate::sources::Views::banner`]; the live console ignores that value.
pub const BANNER: &str =
    "Live shadow. A read-only view of a running manager's state; nothing here sends, changes or approves anything.";
/// A health record older than this is stale: the manager may have stopped.
pub const STALE_AFTER_SECONDS: f64 = 180.0;
/// Rows on one page of a list.
pub const PAGE_SIZE: u32 = 20;
/// Highest page number accepted.
pub const MAX_PAGE: u64 = 1000;
/// Inputs a case can come from, as filter values: SpudGuard's own sensors on the machines
/// (`agents`), the imported alert file of the older system (`alerts`), the router and storage
/// inputs (`unifi`, `truenas`), the network sensor (`flow`, `netsensor`), and promoted drift
/// feeds (`gateway_settings`, `dns_counters`).
pub const INPUTS: [&str; 8] =
    ["agents", "alerts", "unifi", "truenas", "flow", "netsensor", "gateway_settings", "dns_counters"];
/// The flow collector's alert format (`spudd`'s `flow_alerts::FORMAT`).
pub const FLOW_FORMAT: &str = "spud-flow-alert-v1";
/// Where a case is kept.
pub const STORES: [&str; 3] = ["hot", "archived", "sealed"];

/// The code a source gives a read that ran out of its time (V13), apart from [`LiveReading::Busy`]
/// (a store that was locked). The page says "could not be read in time", never "busy".
pub const READ_OUT_OF_TIME: &str = "read_out_of_time";

/// "could not be read in time" for [`READ_OUT_OF_TIME`], else "could not be read just now".
pub fn not_read_words(code: &str) -> &'static str {
    if code == READ_OUT_OF_TIME { "could not be read in time" } else { "could not be read just now" }
}

/// What a read produced. Busy and unavailable are shown plainly and are never "empty".
#[derive(Clone, Debug, PartialEq)]
pub enum LiveReading<T> {
    /// The read finished.
    Available(T),
    /// A store was locked by the manager's writer for longer than the short wait.
    Busy,
    /// The read failed or the data is missing. A fixed, log-safe code.
    Unavailable(&'static str),
}

/// A case store, in the order a case passes through them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CaseStore {
    /// The hot queue.
    Hot,
    /// Finished cases waiting to be sealed.
    Archived,
    /// Sealed, immutable parts.
    Sealed,
    /// Original event of a shadow case retained beside its closing decision. Detail only.
    ShadowSample,
}

impl CaseStore {
    /// Query value.
    pub const fn name(self) -> &'static str {
        match self {
            CaseStore::Hot => "hot",
            CaseStore::Archived => "archived",
            CaseStore::Sealed => "sealed",
            CaseStore::ShadowSample => "shadow_sample",
        }
    }

    /// Plain label, with what the store is.
    pub const fn label(self) -> &'static str {
        match self {
            CaseStore::Hot => "Hot: the working store",
            CaseStore::Archived => "Archived, waiting to be sealed",
            CaseStore::Sealed => "Sealed: the long-term store, which cannot change",
            CaseStore::ShadowSample => "Original shadow event in the closing ledger",
        }
    }

    /// One sentence on what the store holds.
    pub const fn explain(self) -> &'static str {
        match self {
            CaseStore::Hot => "New cases, and finished cases for a while after they end.",
            CaseStore::Archived => "Finished cases that have left the working store and wait to be sealed.",
            CaseStore::Sealed => "Finished cases written into sealed parts, which are never changed again.",
            CaseStore::ShadowSample => "The original event of a trial closing retained for review.",
        }
    }
}

/// The words a person reads for an input. The input of the endpoint programs is named
/// `agents` inside the manager; to a person those programs are sensors.
pub fn input_words(input: &str) -> &str {
    match input.strip_prefix("feed:").unwrap_or(input) {
        "agents" => "Sensors",
        "flow" => "Network sensor",
        "netsensor" => "Network sensor",
        s if s.starts_with("netsensor:") => "Network sensor",
        "gateway_settings" => "Router settings",
        "dns_counters" => "DNS counters",
        "dns" => "DNS server summary",
        other => other,
    }
}

/// The label for the input a stored event came from, by its format alone. A case from the
/// sensors has the alert file's format; only the manager's own mark on it (`manager_input`) tells
/// it apart, which [`input_of_event`] reads.
pub fn input_of_format(source_format: Option<&str>) -> &'static str {
    match source_format {
        Some("unifi-cef-v1") => "unifi",
        Some("truenas-audit-v1") => "truenas",
        Some(FLOW_FORMAT) => "flow",
        _ => "alerts",
    }
}

/// The manager's mark on a case made from its own sensors' records (`manager_input`).
pub const SENSOR_INPUT_MARK: &str = "agent-records";

/// The label for the input a stored event came from: `agents` when the manager marked it as made
/// from its own sensors' records, otherwise by its format ([`input_of_format`]).
pub fn input_of_event(source_format: Option<&str>, manager_input: Option<&str>) -> &'static str {
    match manager_input {
        Some(SENSOR_INPUT_MARK) => "agents",
        Some("netsensor") => "netsensor",
        Some("gateway_settings") => "gateway_settings",
        Some("dns_counters") => "dns_counters",
        _ => input_of_format(source_format),
    }
}

/// One page of one store, as a reader is asked for it. The page's own request is
/// [`crate::case_list::ListQuery`]; it fills the members below `page` only for a reader that
/// answers them ([`LiveSource::answers_case_query`]); any other reader is given them empty and
/// the page applies them to the newest cases loaded, as before.
#[derive(Clone, Debug, PartialEq)]
pub struct LiveCaseQuery {
    /// Store to list.
    pub store: CaseStore,
    /// One of [`crate::cases::STATES`].
    pub state: Option<&'static str>,
    /// One of [`crate::cases::SEVERITIES`].
    pub severity: Option<&'static str>,
    /// One of [`INPUTS`].
    pub input: Option<&'static str>,
    /// 1-based page.
    pub page: u64,
    /// Search, as [`crate::case_list::clean_search`] keeps it: every word, ignoring case, must be
    /// found in one of the fields the manager made (the case id, the rule number, the rule's plain
    /// name, the machine's site name), never in text from a watched machine
    /// ([`crate::case_list::Row::matches`]).
    pub search: Option<String>,
    /// Where it came from, as a group ([`crate::case_list::Origin`]).
    pub origin: Option<crate::case_list::Origin>,
    /// Only cases the manager stored at or after this time (Unix seconds; the page's cutoff,
    /// [`crate::case_list::Since::cutoff`]).
    pub since: Option<f64>,
    /// Order ([`crate::case_list::sort_rows`]).
    pub sort: crate::case_list::Sort,
}

impl Default for LiveCaseQuery {
    fn default() -> Self {
        LiveCaseQuery {
            store: CaseStore::Hot,
            state: None,
            severity: None,
            input: None,
            page: 1,
            search: None,
            origin: None,
            since: None,
            sort: crate::case_list::Sort::Newest,
        }
    }
}

fn page_of(params: &crate::api::Params) -> Result<u64, ConsoleError> {
    match param(params, "page") {
        None | Some("") => Ok(1),
        Some(n) => Some(n)
            .filter(|n| n.len() <= 4 && n.bytes().all(|b| b.is_ascii_digit()))
            .and_then(|n| n.parse::<u64>().ok())
            .filter(|n| (1..=MAX_PAGE).contains(n))
            .ok_or_else(ConsoleError::invalid_query),
    }
}

impl LiveCaseQuery {
    /// The same request on another page.
    pub fn at_page(&self, page: u64) -> Self {
        LiveCaseQuery { page, ..self.clone() }
    }

    /// Rows to skip.
    pub fn offset(&self) -> u64 {
        (self.page - 1).saturating_mul(u64::from(PAGE_SIZE))
    }

    /// Link to this request.
    pub fn href(&self) -> String {
        let mut parts = vec![format!("store={}", self.store.name())];
        for (key, value) in [("state", self.state), ("severity", self.severity), ("input", self.input)] {
            if let Some(v) = value {
                parts.push(format!("{key}={v}"));
            }
        }
        if self.page > 1 {
            parts.push(format!("page={}", self.page));
        }
        format!("/case-list?{}", parts.join("&"))
    }

    /// Number of filters set.
    pub fn filters(&self) -> usize {
        usize::from(self.state.is_some()) + usize::from(self.severity.is_some()) + usize::from(self.input.is_some())
    }
}

/// Validated notification-list request.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LiveNotificationQuery {
    /// Outbox state to show; any lower-case code is accepted and matched exactly.
    pub state: Option<String>,
    /// 1-based page.
    pub page: u64,
}

impl LiveNotificationQuery {
    /// Parse the query string of the notification list.
    pub fn parse(query: &str) -> Result<Self, ConsoleError> {
        let params = parse_query(query)?;
        only(&params, &["state", "page"])?;
        let state = match param(&params, "state") {
            None | Some("") => None,
            Some(s) if is_code(s) => Some(s.to_owned()),
            Some(_) => return Err(ConsoleError::invalid_query()),
        };
        Ok(LiveNotificationQuery { state, page: page_of(&params)? })
    }

    /// Rows to skip.
    pub fn offset(&self) -> u64 {
        self.page.saturating_sub(1).saturating_mul(u64::from(PAGE_SIZE))
    }

    /// Link to a page of this request.
    pub fn href(&self, page: u64) -> String {
        let mut parts = Vec::new();
        if let Some(s) = &self.state {
            parts.push(format!("state={s}"));
        }
        if page > 1 {
            parts.push(format!("page={page}"));
        }
        if parts.is_empty() { "/notifications".into() } else { format!("/notifications?{}", parts.join("&")) }
    }
}

/// One line of a case list. Text comes from stored alerts and is untrusted.
#[derive(Clone, Debug, PartialEq)]
pub struct LiveCaseRow {
    /// Event id (`evt-…`).
    pub id: String,
    /// Where it is kept.
    pub store: CaseStore,
    /// When the source says it happened.
    pub observed_at: Option<String>,
    /// Detector severity as stored.
    pub severity: Option<String>,
    /// Input label, one of [`INPUTS`].
    pub input: &'static str,
    /// Rule or signature text.
    pub description: Option<String>,
    /// Queue state as stored.
    pub state: String,
    /// Processing attempts.
    pub attempts: Option<i64>,
    /// Manager clock, Unix seconds.
    pub created: Option<f64>,
    /// The rule's number, digits only (anything else the source wrote is left out).
    pub rule: Option<String>,
    /// The rule's plain name, made by the manager from its own rule catalogue (never from the
    /// event's text). `None` when the manager has no name for it.
    pub rule_name: Option<String>,
    /// The machine's name in the site file, as the manager reports it. `None` when the site
    /// does not name it, or the case is not about one machine.
    pub machine: Option<String>,
}

/// One page of cases.
#[derive(Clone, Debug, PartialEq)]
pub struct LiveCasePage {
    /// Rows on this page.
    pub rows: Vec<LiveCaseRow>,
    /// Matching cases in the searched part of the store.
    pub total: Option<u64>,
    /// More rows follow on the next page.
    pub has_more: bool,
    /// Sealed lists search only the newest parts: how many parts exist and how many were searched.
    pub sealed_scope: Option<(u64, u64)>,
}

/// One stored case in full, as far as the page shows it. Text is untrusted.
#[derive(Clone, Debug, PartialEq)]
pub struct LiveCase {
    /// Event id.
    pub id: String,
    /// Where it is kept.
    pub store: CaseStore,
    /// Short prefix of the sealed part holding it.
    pub part: Option<String>,
    /// Input label.
    pub input: &'static str,
    /// Queue state as stored.
    pub state: String,
    /// Processing attempts.
    pub attempts: Option<i64>,
    /// Detector severity as stored.
    pub severity: Option<String>,
    /// Manager clock when stored.
    pub created: Option<f64>,
    /// Manager clock of the last change.
    pub updated: Option<f64>,
    /// Manager clock when archived.
    pub archived: Option<f64>,
    /// Allow-listed event fields, label and text.
    pub fields: Vec<(&'static str, String)>,
    /// Limits the normalizer recorded.
    pub limitations: Vec<String>,
    /// Result status, if the case was closed or reviewed.
    pub result_status: Option<String>,
    /// Result reason code.
    pub result_reason: Option<String>,
    /// A model's words, if a model was enabled. Untrusted.
    pub result_summary: Option<String>,
    /// Notification state, if one exists.
    pub notification: Option<String>,
    /// Digest of the original normalized event retained for a shadow closing.
    pub shadow_event_sha256: Option<String>,
    /// The stored body matched its digest when read.
    pub digest_verified: bool,
}

/// One row of the notification outbox.
#[derive(Clone, Debug, PartialEq)]
pub struct LiveNotificationRow {
    /// Case id.
    pub event_id: String,
    /// Severity as stored.
    pub severity: String,
    /// Outbox state.
    pub state: String,
    /// Delivery attempts.
    pub attempts: i64,
    /// Manager clock when queued.
    pub created: Option<f64>,
    /// Manager clock when published, if it was.
    pub published: Option<f64>,
    /// Last error code, if any.
    pub last_error: Option<String>,
}

/// The outbox.
#[derive(Clone, Debug, PartialEq)]
pub struct LiveNotifications {
    /// Rows by state.
    pub by_state: Vec<(String, u64)>,
    /// Rows on this page (newest first).
    pub rows: Vec<LiveNotificationRow>,
    /// Another page follows.
    pub has_more: bool,
}

/// One position the follower keeps.
#[derive(Clone, Debug, PartialEq)]
pub struct LiveInput {
    /// Source name as stored. `feed:` names are extra inputs; anything else is the alert file.
    pub name: String,
    /// Bytes read so far in the current file.
    pub offset: u64,
    /// Skipping over-long input.
    pub discarding: bool,
    /// Manager clock of the last saved position.
    pub updated: Option<f64>,
    /// Counters the follower keeps, by name.
    pub counters: Vec<(String, u64)>,
    /// Bytes of the input not yet read (its lag), when the manager's health record says.
    pub behind: Option<u64>,
}

/// One device the agents input has stored records for.
#[derive(Clone, Debug, PartialEq)]
pub struct LiveDevice {
    /// Full device id as stored. Untrusted text: the page shortens it and escapes it.
    pub device: String,
    /// The device's current epoch.
    pub epoch: u64,
    /// Highest sequence number stored.
    pub last_sequence: u64,
    /// Manager clock when the newest record was stored.
    pub last_seen: Option<f64>,
    /// Records stored for the device.
    pub stored: u64,
    /// Sequence gaps recorded for the device (records the manager never received).
    pub sequence_gaps: u64,
}

/// Most devices a report carries.
pub const MAX_DEVICES: usize = 64;

/// One gap the follower recorded.
#[derive(Clone, Debug, PartialEq)]
pub struct LiveGap {
    /// Input it belongs to.
    pub source: String,
    /// Why bytes were not read.
    pub reason: String,
    /// Offset where reading stopped.
    pub offset: u64,
    /// Bytes lost, if known.
    pub lost_bytes: Option<u64>,
    /// Manager clock when noticed.
    pub observed: Option<f64>,
}

/// Positions and gaps.
#[derive(Clone, Debug, PartialEq)]
pub struct LiveSourceReport {
    /// One entry per input.
    pub inputs: Vec<LiveInput>,
    /// Newest gaps first.
    pub gaps: Vec<LiveGap>,
    /// Gaps recorded in all.
    pub gaps_total: u64,
    /// The agents input's devices, at most [`MAX_DEVICES`]. `Available(vec![])` when the input is
    /// not configured; `Busy` when the evidence store was locked just now.
    pub devices: LiveReading<Vec<LiveDevice>>,
}

/// What a backend provides. Every method is one short, bounded, read-only read.
pub trait LiveSource: Send + Sync {
    /// The manager's health record, as written.
    fn health(&self) -> LiveReading<Json>;

    /// The site's names for the devices or VMs that keep a black box, device to name, as the
    /// site's own configuration gives them: drawn beside each black box and its newest inspection
    /// in place of the device's id ([`crate::blackbox::BlackboxReading::apply_labels`]). Nothing
    /// a sensor recorded. The default names none.
    fn blackbox_labels(&self) -> std::collections::BTreeMap<String, String> {
        std::collections::BTreeMap::new()
    }

    /// The complete saved or static plan. A damaged plan stays unavailable.
    fn resource_plan(&self) -> LiveReading<spud_proto::host_resources::HostResourcesConfig> {
        LiveReading::Available(Default::default())
    }

    /// One page of cases from one store.
    fn cases(&self, query: &LiveCaseQuery) -> LiveReading<LiveCasePage>;
    /// One case from whichever store holds it. `Available(None)` means no store holds it.
    fn case(&self, id: &str) -> LiveReading<Option<LiveCase>>;
    /// The notification outbox.
    fn notifications(&self, query: &LiveNotificationQuery) -> LiveReading<LiveNotifications>;
    /// Follower positions and gaps.
    fn source(&self) -> LiveReading<LiveSourceReport>;
    /// The looks (`NEEDS-YOU-FIX-PLAN.md`, V4): both sides from one snapshot, at most `at_most` cases each
    /// ([`crate::looks::LooksAnswer`]). The default answers [`LiveReading::Unavailable`] with
    /// [`crate::looks::LOOKS_NOT_SUPPLIED`], which is an older manager and nothing else: then
    /// nothing is cleared and nothing is said about looks. A source that answers looks gives any
    /// failure another code, or [`LiveReading::Busy`].
    fn looks_answer(&self, _at_most: u32) -> LiveReading<crate::looks::LooksAnswer> {
        LiveReading::Unavailable(crate::looks::LOOKS_NOT_SUPPLIED)
    }
    /// What decides about one case, by its id, whatever store holds it (V5,
    /// [`crate::looks::CaseLooks`]). The default, as [`LiveSource::looks_answer`]'s.
    fn case_looks_by_id(&self, _id: &str) -> LiveReading<crate::looks::CaseLooks> {
        LiveReading::Unavailable(crate::looks::LOOKS_NOT_SUPPLIED)
    }
    /// Whether [`LiveSource::cases`] answers the search, origin, time and order members of
    /// [`LiveCaseQuery`] itself, over the whole store. A reader that does not (the default) is
    /// given them empty, and the case list applies them to the newest cases it loads.
    fn answers_case_query(&self) -> bool {
        false
    }
    /// What the manager holds in force now: an away period, a maintenance window, the quiet
    /// hours (Wave 26C). The default is an older manager's answer,
    /// [`crate::ops_state::OPS_STATE_NOT_SUPPLIED`]: then the chips say only what was asked.
    fn ops_state(&self) -> LiveReading<crate::ops_state::OpsState> {
        LiveReading::Unavailable(crate::ops_state::OPS_STATE_NOT_SUPPLIED)
    }
    /// The routine drafts that wait for an admin, oldest first, at most
    /// [`crate::ops_state::MAX_DRAFTS`] (Wave 26C). Read only. The default is
    /// [`crate::ops_state::ROUTINE_DRAFTS_NOT_SUPPLIED`].
    fn routine_drafts(&self) -> LiveReading<Vec<crate::ops_state::RoutineDraft>> {
        LiveReading::Unavailable(crate::ops_state::ROUTINE_DRAFTS_NOT_SUPPLIED)
    }
    /// The newest daily brief the manager wrote (`briefs/YYYY-MM-DD.json` in its state
    /// directory, schema `spudguard.daily-brief.v1`), as written. A backend that does not read
    /// briefs answers [`LiveReading::Unavailable`] with `brief_not_supplied`, and every page
    /// that needs the brief says it could not be read.
    fn brief(&self) -> LiveReading<Json> {
        LiveReading::Unavailable("brief_not_supplied")
    }
    /// The newest daily briefs the manager wrote, newest first, at most `n`, each as written. A
    /// brief that could not be read is kept in its place as it was found (the page counts it as
    /// unreadable by its schema), never left out silently. The default answers from
    /// [`LiveSource::brief`] alone: the newest brief as the only item, or what `brief` answered,
    /// so a reader that supplies only the newest keeps working and the page says how many days
    /// it read.
    fn briefs(&self, n: usize) -> LiveReading<Vec<Json>> {
        match self.brief() {
            LiveReading::Available(b) => LiveReading::Available(if n == 0 { Vec::new() } else { vec![b] }),
            LiveReading::Busy => LiveReading::Busy,
            LiveReading::Unavailable(code) => LiveReading::Unavailable(code),
        }
    }
    /// The days that have a daily brief, `YYYY-MM-DD`, newest first, at most [`MAX_BRIEF_DAYS`].
    /// None written is an empty list. The default is the day of [`LiveSource::brief`] alone.
    fn brief_days(&self) -> LiveReading<Vec<String>> {
        match self.brief() {
            LiveReading::Available(b) => match Brief::from_json(&b) {
                Ok(brief) => LiveReading::Available(vec![brief.day]),
                Err(_) => LiveReading::Unavailable("brief_unreadable"),
            },
            LiveReading::Busy => LiveReading::Busy,
            LiveReading::Unavailable(code) => LiveReading::Unavailable(code),
        }
    }
    /// The brief of `day` (a real day, [`is_calendar_day`]), as written; `Available(None)` when
    /// there is none. The default looks at [`LiveSource::brief`] alone.
    fn brief_of(&self, day: &str) -> LiveReading<Option<Json>> {
        match self.brief() {
            LiveReading::Available(b) => {
                let same = b.get("day").and_then(Json::as_str) == Some(day);
                LiveReading::Available(same.then_some(b))
            }
            LiveReading::Busy => LiveReading::Busy,
            LiveReading::Unavailable(code) => LiveReading::Unavailable(code),
        }
    }
    /// What the site says of each machine it names ([`crate::machines`]). The default takes it
    /// from [`LiveSource::settings`].
    fn site_machines(&self) -> LiveReading<Vec<crate::machines::SiteMachine>> {
        match self.settings() {
            LiveReading::Available(s) => LiveReading::Available(crate::machines::from_settings(&s)),
            LiveReading::Busy => LiveReading::Busy,
            LiveReading::Unavailable(code) => LiveReading::Unavailable(code),
        }
    }
    /// The newest result of checking the reviewing model (`spudd qualify-model --report`,
    /// schema `spudguard.qualification-report.v1`) with what the reader knows about it
    /// ([`crate::model::CheckFile`]). A backend that does not read it answers
    /// [`LiveReading::Unavailable`] with `qualification_not_supplied`, and the Model page says
    /// the result is not known.
    fn qualification(&self) -> LiveReading<crate::model::CheckFile> {
        LiveReading::Unavailable("qualification_not_supplied")
    }
    /// The evidence document the manager built for one case and sent to its model (evidence
    /// version 2, exactly as sent), with whether its digest still matches the one kept with the
    /// review. `Available(None)` when no document was built for the case (it was not asked, or
    /// evidence version 1 was in use). A backend that does not keep the document answers
    /// [`LiveReading::Unavailable`] with [`crate::case_detail::EVIDENCE_NOT_SUPPLIED`], and the
    /// case page says this manager does not supply it yet.
    fn case_evidence(&self, _id: &str) -> LiveReading<Option<crate::case_detail::SentEvidence>> {
        LiveReading::Unavailable(crate::case_detail::EVIDENCE_NOT_SUPPLIED)
    }
    /// The model's review of one case: not asked and why, waiting, or the call with its answer
    /// or why the answer was refused. A backend that does not supply it answers
    /// [`crate::case_detail::REVIEW_NOT_SUPPLIED`].
    fn case_review(&self, _id: &str) -> LiveReading<crate::case_detail::CaseReview> {
        LiveReading::Unavailable(crate::case_detail::REVIEW_NOT_SUPPLIED)
    }
    /// What the rules concluded about one case: would close (by which class) or stays open,
    /// first appearance, the never-close reasons. A backend that does not supply it answers
    /// [`crate::case_detail::RULES_NOT_SUPPLIED`].
    fn case_rules(&self, _id: &str) -> LiveReading<crate::case_detail::RulesConclusion> {
        LiveReading::Unavailable(crate::case_detail::RULES_NOT_SUPPLIED)
    }
    /// What the system did with one case, or would have done in trial, oldest first. An empty
    /// list means it has decided nothing yet. A backend that does not supply it answers
    /// [`crate::case_detail::ACTIONS_NOT_SUPPLIED`].
    fn case_actions(&self, _id: &str) -> LiveReading<Vec<crate::case_detail::SystemStep>> {
        LiveReading::Unavailable(crate::case_detail::ACTIONS_NOT_SUPPLIED)
    }
    /// The front line's answer about one case ([`crate::front_line::FrontLineAnswer`]): what it
    /// answered and what it would have done, or a record with only `not_asked` (why it was not
    /// asked). `Available(None)` when the front line was not asked about this case and the manager
    /// keeps no reason. A backend that does not supply it answers
    /// [`crate::front_line::FRONT_NOT_SUPPLIED`], and the case page says so in its model part.
    fn case_front(&self, _id: &str) -> LiveReading<Option<crate::front_line::FrontLineAnswer>> {
        LiveReading::Unavailable(crate::front_line::FRONT_NOT_SUPPLIED)
    }
    /// Line 3's newest round about one case ([`crate::action_round::ActionRound`]):
    /// `Available(None)` when it was never asked about it. A backend that does not supply it
    /// answers [`crate::action_round::ROUND_NOT_SUPPLIED`], and the case page then shows nothing
    /// of line 3.
    fn case_action_round(&self, _id: &str) -> LiveReading<Option<crate::action_round::ActionRound>> {
        LiveReading::Unavailable(crate::action_round::ROUND_NOT_SUPPLIED)
    }
    /// Every setting the manager has, in groups ([`crate::settings::Settings`]): for each, its
    /// stable id, its key and where it is kept, its plain name, what it does, the value in force
    /// and the default in words, whether they differ, what is allowed, whether a change needs a
    /// restart, whether it is a common one, a caution where a wrong value is dangerous, and
    /// whether it is a secret (then only "set" or "not set" is ever shown). A backend that does
    /// not supply them answers [`crate::settings::SETTINGS_NOT_SUPPLIED`], and the Settings page
    /// says so and still shows this browser's display choices.
    fn settings(&self) -> LiveReading<crate::settings::Settings> {
        LiveReading::Unavailable(crate::settings::SETTINGS_NOT_SUPPLIED)
    }

    /// Which models and layers the manager lets the console choose, and what is in force now. A
    /// backend that does not say answers [`crate::model_control::NOT_SUPPLIED`].
    fn model_control(&self) -> LiveReading<crate::model_control::ModelControl> {
        LiveReading::Unavailable(crate::model_control::NOT_SUPPLIED)
    }

    /// The figures the charts are drawn from ([`DashFigures`]). A backend that does not count
    /// them answers [`DASH_NOT_SUPPLIED`], and each chart says "not known" where it would be.
    fn dash(&self) -> LiveReading<DashFigures> {
        LiveReading::Unavailable(DASH_NOT_SUPPLIED)
    }

    /// What is in force of each setting the console asks to replace (a custom playbook pack,
    /// quiet hours, line 3's choice), as the manager holds it: the setting and the value's
    /// canonical code ([`crate::owner_requests::OwnerRequest::code`]), or
    /// [`crate::changes::NOT_SET`] for nothing in force. A request's old value is taken from it, so
    /// a request the manager refused never stands in the way of the next. A backend that does not
    /// say answers [`DESK_IN_FORCE_NOT_SUPPLIED`], and the old value is what was asked last.
    fn desk_in_force(&self) -> LiveReading<Vec<(String, String)>> {
        LiveReading::Unavailable(DESK_IN_FORCE_NOT_SUPPLIED)
    }
}

/// The code of a backend that does not say what is in force of the console's requests.
pub const DESK_IN_FORCE_NOT_SUPPLIED: &str = "desk_in_force_not_supplied";

/// The code of a backend that supplies no [`DashFigures`].
pub const DASH_NOT_SUPPLIED: &str = "dash_not_supplied";
/// The periods of [`DashFigures::alerts_by_period`]: twelve of two hours, the oldest first.
pub const DASH_ALERT_PERIODS: usize = 12;
/// The hours of [`DashFigures::connections_by_hour`], the oldest first.
pub const DASH_HOURS: usize = 24;
/// The days of [`DashFigures::verdict_week`], the oldest first.
pub const DASH_DAYS: usize = 7;
/// The most kinds of connection and the most machines a page draws.
pub const DASH_ROWS: usize = 64;

/// Counts the manager keeps for the charts. Every part is optional: one that is `None` was not
/// counted, and its chart says so. Nothing here is a judgement, and nothing is drawn from a list
/// of the wrong length ([`DashFigures::checked`]).
#[derive(Clone, Debug, Default, PartialEq)]
pub struct DashFigures {
    /// Alerts in each of the last [`DASH_ALERT_PERIODS`] two-hour periods.
    pub alerts_by_period: Option<Vec<u64>>,
    /// Connections recorded in each of the last [`DASH_HOURS`] hours.
    pub connections_by_hour: Option<Vec<u64>>,
    /// The UTC day those hours are of, `YYYY-MM-DD`, when they are one calendar day.
    pub connections_day: Option<String>,
    /// Connections of that time by kind (a protocol or service name), the most first.
    pub connections_by_type: Option<Vec<(String, u64)>>,
    /// What the models said of the cases of each of the last [`DASH_DAYS`] days.
    pub verdict_week: Option<Vec<crate::views::charts::VerdictDay>>,
    /// What each machine's sensor used when it last reported.
    pub machine_load: Option<Vec<MachineLoad>>,
}

/// What one machine's sensor used when it last reported.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct MachineLoad {
    /// The machine, as the site names it.
    pub machine: String,
    /// Resident memory of the sensor and its helpers together, in bytes.
    pub rss_bytes: Option<u64>,
    /// Its average use of the processor, in cores.
    pub cpu_cores: Option<f64>,
    /// The site marks it as one whose cases never close without the owner.
    pub protected: bool,
}

impl DashFigures {
    /// The same figures with every part that is not of its shape left out: a list of the wrong
    /// length, a day that is none, a number that is not finite.
    pub fn checked(mut self) -> Self {
        self.alerts_by_period = self.alerts_by_period.filter(|v| v.len() == DASH_ALERT_PERIODS);
        self.connections_by_hour = self.connections_by_hour.filter(|v| v.len() == DASH_HOURS);
        self.connections_day = self.connections_day.filter(|d| is_calendar_day(d));
        self.connections_by_type = self.connections_by_type.filter(|v| v.len() <= DASH_ROWS);
        self.verdict_week = self.verdict_week.filter(|v| v.len() == DASH_DAYS);
        self.machine_load = self.machine_load.filter(|v| v.len() <= DASH_ROWS).map(|mut list| {
            for m in &mut list {
                m.cpu_cores = m.cpu_cores.filter(|c| c.is_finite() && *c >= 0.0);
            }
            list
        });
        self
    }
}

// ---------------------------------------------------------------- health

/// How old the health record is, and what that means.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Freshness {
    /// Written within [`STALE_AFTER_SECONDS`].
    Fresh {
        /// Seconds since it was written.
        age: f64,
    },
    /// Older than the limit.
    Stale {
        /// Seconds since it was written.
        age: f64,
    },
    /// No usable time, or a time ahead of this clock. Treated as not live.
    Unknown,
}

/// One extra input's health.
#[derive(Clone, Debug, PartialEq)]
pub struct FeedView {
    /// Input name.
    pub name: String,
    /// State code (`following`, `waiting_for_file`, `error`, …).
    pub state: Option<String>,
    /// Bytes not yet read.
    pub bytes_behind: Option<u64>,
    /// Lines read.
    pub lines_read: Option<u64>,
    /// Cases admitted.
    pub admitted: Option<u64>,
    /// Rejections by code.
    pub rejected: Vec<(String, u64)>,
    /// Polls paused.
    pub paused_polls: Option<u64>,
    /// Why it paused last.
    pub pause_reason: Option<String>,
    /// Last error code.
    pub last_error: Option<String>,
    /// Gaps recorded.
    pub gaps: Option<u64>,
    /// Seconds since the upstream file was last updated, when reported.
    pub file_age_seconds: Option<f64>,
    /// Configured freshness limit, in seconds, when reported.
    pub stale_after_seconds: Option<u64>,
    /// `last_error` is present and neither null nor text: not read, so never "reading".
    pub last_error_malformed: bool,
    /// `last_error` is present (the manager writes it for every input, null when fine).
    pub last_error_present: bool,
    /// The record kind's staleness flag (`stale`, a boolean): `None` when absent (no freshness
    /// limit, or an input of the event kind, which says stale in `state`).
    pub stale_flag: Option<bool>,
    /// `stale` is present and not a boolean: not read, so never "reading".
    pub stale_malformed: bool,
    /// Seconds since the input's receiver last heard something (`receiver_heard_seconds`), for
    /// an input that names its receiver's health. With it the state may be `quiet`: the receiver
    /// runs and heard something within the limit but wrote no event, which is not a problem.
    pub receiver_heard_seconds: Option<u64>,
    /// The network sensor's own `sensor_status.state` (`running`, `blind`, `faulted`, `dead`, …),
    /// when reported beside a `netsensor` / `netsensor:*` feed.
    pub sensor_state: Option<String>,
    /// Age in seconds of the network sensor's own `sensor_status` record, when reported.
    pub sensor_age_seconds: Option<u64>,
    /// Opt-in network sensor anomaly alerts admitted/refused/overflow-dropped and last error, when reported.
    pub alerts_admitted: Option<u64>,
    pub alerts_refused: Option<u64>,
    pub alerts_dropped_overflow: Option<u64>,
    pub last_alert_error: Option<String>,
}

impl FeedView {
    /// Total rejected lines.
    pub fn rejected_total(&self) -> u64 {
        crate::logic::total_of(self.rejected.iter().map(|(_, n)| *n))
    }
}

/// The switch for deciding cases from stored agent records (`agent_cases.mode`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AgentCasesMode {
    /// Off: nothing is decided from agent records.
    Off,
    /// Decides and records every decision, and creates nothing.
    Shadow,
    /// Creates cases.
    On,
}

impl AgentCasesMode {
    /// Read a reported code. A code this build does not know is not guessed at.
    fn from_code(code: &str) -> Option<Self> {
        match code {
            "off" => Some(Self::Off),
            "shadow" => Some(Self::Shadow),
            "on" => Some(Self::On),
            _ => None,
        }
    }
}

/// The kinds of routine binding a site file can hold, known kinds first. A kind this build does
/// not know is shown by its code, so a newer manager's kind is never dropped.
pub const BINDING_KINDS: [&str; 7] =
    ["integration", "session", "admin_ssh", "admin_sudo", "audit_host", "package", "service_sudo"];

/// The site's routine bindings and how many are unused (`agent_cases.routine_bindings`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AgentRoutineBindings {
    /// Bindings the site file holds.
    pub count: Option<u64>,
    /// Bindings that matched nothing in seven days.
    pub unmatched_7_days: Option<u64>,
}

/// What the health record said about the site's routine bindings, including that it said nothing.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AgentRoutineBindingsReading {
    /// No `routine_bindings` member: an older manager.
    Absent,
    /// The member is there, but not a report this console can read.
    Unreadable,
    /// The report.
    Reported(Box<AgentRoutineBindings>),
}

impl AgentRoutineBindingsReading {
    fn from_member(member: Option<&Json>) -> Self {
        let Some(member) = member.filter(|m| !m.is_null()) else { return Self::Absent };
        let Some(report) = member.as_object() else { return Self::Unreadable };
        Self::Reported(Box::new(AgentRoutineBindings {
            count: u64_of(report.get("count")),
            unmatched_7_days: u64_of(report.get("unmatched_7_days")),
        }))
    }
}

/// The owner's announcements of planned file changes (`agent_cases.announcements`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AgentAnnouncements {
    /// Announcements open now.
    pub live: Option<u64>,
    /// Changes that matched one.
    pub announced: Option<u64>,
    /// Changes that did not match one: every kind together, explained or not.
    pub mismatch: Option<u64>,
    /// Why the announcement note could not be read, if it could not.
    pub note_error: Option<String>,
    /// Changes that did not match and that nothing explains (`unresolved`). `None` from a manager
    /// that does not tell them apart.
    pub unresolved: Option<u64>,
    /// Changes that could not be compared: the folder carries no content on purpose
    /// (`not_comparable`).
    pub not_comparable: Option<u64>,
    /// Announced removals an announced replacement completed (`removals_completed`).
    pub removals_completed: Option<u64>,
    /// Some of today's unresolved changes (`unresolved_list`, at most [`MAX_UNRESOLVED`]):
    /// machine, path as display text (from the watched machine: untrusted; `None` when the manager
    /// could not read it), reason code, seconds ago.
    pub unresolved_list: Option<Vec<UnresolvedChange>>,
    /// Every entry of `unresolved_list` was read and there were no more than [`MAX_UNRESOLVED`]:
    /// only then are the entries in the manager's order, so that evidence beside them can be
    /// matched by position.
    pub unresolved_list_whole: bool,
    /// `unresolved_looks` as sent: the evidence beside each listed change
    /// ([`crate::looks::RowEvidence::from_json`]); read by the page, row by row.
    pub unresolved_looks: Option<Json>,
}

/// One unresolved change: machine, path as display text, reason code, seconds ago.
pub type UnresolvedChange = (String, Option<String>, String, Option<u64>);

/// Unresolved changes read from the list; the manager sends at most twelve.
pub const MAX_UNRESOLVED: usize = 12;

/// What the health record said about announced changes, including that it said nothing.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AgentAnnouncementsReading {
    /// No `announcements` member: an older manager.
    Absent,
    /// The member is there, but not a report this console can read.
    Unreadable,
    /// The report.
    Reported(Box<AgentAnnouncements>),
}

impl AgentAnnouncementsReading {
    fn from_member(member: Option<&Json>) -> Self {
        let Some(member) = member.filter(|m| !m.is_null()) else { return Self::Absent };
        let Some(report) = member.as_object() else { return Self::Unreadable };
        Self::Reported(Box::new(AgentAnnouncements {
            live: u64_of(report.get("live")),
            announced: u64_of(report.get("announced")),
            mismatch: u64_of(report.get("mismatch")),
            note_error: text_of(report.get("note_error")),
            unresolved: u64_of(report.get("unresolved")),
            not_comparable: u64_of(report.get("not_comparable")),
            removals_completed: u64_of(report.get("removals_completed")),
            unresolved_list_whole: report.get("unresolved_list").and_then(Json::as_array).is_some_and(|rows| {
                rows.len() <= MAX_UNRESOLVED
                    && rows.iter().all(|row| matches!(row.as_array().map(Vec::as_slice), Some([m, p, r, a]) if m.is_string() && (p.is_null() || p.is_string()) && r.is_string() && (a.is_null() || a.is_u64())))
            }),
            unresolved_looks: report.get(crate::looks::UNRESOLVED_LOOKS).cloned(),
            unresolved_list: report.get("unresolved_list").and_then(Json::as_array).map(|rows| {
                rows.iter()
                    .take(MAX_UNRESOLVED)
                    .filter_map(|row| match row.as_array()?.as_slice() {
                        // A path the manager could not read is null: the entry is kept.
                        [machine, path, reason, ago] if path.is_null() || path.is_string() => Some((
                            machine.as_str()?.to_owned(),
                            path.as_str().map(str::to_owned),
                            reason.as_str().filter(|r| is_code(r)).unwrap_or("other").to_owned(),
                            ago.as_u64(),
                        )),
                        _ => None,
                    })
                    .collect()
            }),
        }))
    }
}

/// Would-be cases rated high or critical today (`agent_cases.high_today`): how many, grouped by
/// machine and rule, at most [`MAX_HIGH_GROUPS`] groups and the rest counted.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct HighToday {
    /// All of them today.
    pub count: Option<u64>,
    /// Machine (site name or sensor id), the rule in words, and how many.
    pub groups: Vec<(String, String, u64)>,
    /// Cases in groups not listed.
    pub more: Option<u64>,
    /// How many groups those are (`more_groups`).
    pub more_groups: Option<u64>,
    /// The manager's words for each listed group's rule key (`rule_words`), when it sends them.
    pub rule_words: Vec<(String, String)>,
    /// Whether the day was counted whole (`counted`: `whole`, `part` or `none`).
    pub counted: Option<String>,
    /// The member, or one of its groups, was not of the shape the manager writes: what was read
    /// is shown, and the list is not whole.
    pub malformed: bool,
    /// `group_looks` as sent: the evidence beside each listed group
    /// ([`crate::looks::RowEvidence::from_json`]); read by the page, group by group.
    pub group_looks: Option<Json>,
}

/// Groups of high would-be cases read; the manager sends at most eight.
pub const MAX_HIGH_GROUPS: usize = 8;

impl HighToday {
    /// Why the list is not whole, in a sentence, or `None` when it is: counted the whole day, of
    /// the manager's shape, and its count equal to the listed groups and the rest.
    pub fn incomplete(&self) -> Option<&'static str> {
        let listed = self.groups.iter().map(|(_, _, n)| *n).fold(0u64, u64::saturating_add);
        let adds_up = matches!((self.count, self.more), (Some(c), Some(m)) if c == listed.saturating_add(m));
        if self.malformed || !adds_up {
            return Some(
                "The manager's list of the trial's high would-be cases of today could not be read whole, so some may be missing here.",
            );
        }
        if self.more.is_some_and(|m| m > 0) && self.more_groups.is_none() {
            return Some(
                "The manager does not say how many other groups the high would-be cases it does not list fall in, so the count of groups may be short.",
            );
        }
        match self.counted.as_deref() {
            Some("whole") => None,
            Some("part") => Some(
                "The trial's high would-be cases of today were counted only from part of the day, so some may be missing here.",
            ),
            Some("none") => {
                Some("The trial's high would-be cases of today were not counted, so they may be missing here.")
            }
            Some(_) => Some(
                "The manager's list of the trial's high would-be cases of today could not be read whole, so some may be missing here.",
            ),
            None => Some(
                "The manager does not say whether it counted the whole day of the trial's high would-be cases, so some may be missing here.",
            ),
        }
    }

    /// `None` only when the member is absent or null; anything else present is read, and a shape
    /// that is not the manager's is marked `malformed`, never taken as an empty, whole list.
    fn from_member(v: Option<&Json>) -> Option<Self> {
        let v = v.filter(|v| !v.is_null())?;
        let Some(m) = v.as_object() else { return Some(HighToday { malformed: true, ..HighToday::default() }) };
        let rows = m.get("groups").and_then(Json::as_array);
        let mut malformed = rows.is_none() || rows.is_some_and(|r| r.len() > MAX_HIGH_GROUPS);
        let groups = rows
            .into_iter()
            .flatten()
            .take(MAX_HIGH_GROUPS)
            .filter_map(|g| {
                let row = match g.as_array().map(Vec::as_slice) {
                    Some([machine, rule, n]) => {
                        (|| Some((machine.as_str()?.to_owned(), rule.as_str()?.to_owned(), n.as_u64()?)))()
                    }
                    _ => None,
                };
                malformed |= row.is_none();
                row
            })
            .collect();
        let rule_words = m
            .get("rule_words")
            .and_then(Json::as_object)
            .into_iter()
            .flatten()
            .take(MAX_HIGH_GROUPS * 2)
            .filter_map(|(k, v)| Some((k.clone(), v.as_str()?.to_owned())))
            .collect();
        // `more_groups`, when present, must be a count (absent: a manager that does not say).
        if m.get("more_groups").is_some_and(|g| g.as_u64().is_none()) {
            malformed = true;
        }
        Some(HighToday {
            count: u64_of(m.get("count")),
            groups,
            more: u64_of(m.get("more")),
            more_groups: u64_of(m.get("more_groups")),
            rule_words,
            counted: text_of(m.get("counted")),
            malformed,
            group_looks: m.get(crate::looks::GROUP_LOOKS).cloned(),
        })
    }
}

/// Admission of the cases the deciding step created.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AgentAdmission {
    /// Cases committed as pending, waiting to be admitted.
    pub pending: Option<u64>,
    /// Cases admitted into the case store.
    pub admitted: Option<u64>,
    /// Admissions that found the case already there.
    pub duplicates: Option<u64>,
    /// Cases the store refused.
    pub refused: Option<u64>,
}

/// What the deciding step reported about itself (`agent_cases`).
///
/// Every member is optional and read strictly: a count that is not a whole, non-negative number,
/// and a text member that is not a string, stay unknown rather than becoming zero or empty.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AgentCases {
    /// The switch.
    pub mode: AgentCasesMode,
    /// Records stored but not decided yet.
    pub undecided: Option<u64>,
    /// Records decided so far.
    pub decided: Option<u64>,
    /// Counts per outcome name, sorted by name, at most [`MAX_AGENT_COUNTS`].
    pub outcomes: Option<Vec<(String, u64)>>,
    /// Counts per evidence-only code, sorted by name, at most [`MAX_AGENT_COUNTS`].
    pub codes: Option<Vec<(String, u64)>>,
    /// Devices the site file does not name.
    pub unmapped_devices: Option<u64>,
    /// Records from those devices.
    pub unmapped_records: Option<u64>,
    /// Records whose time was behind the engine's clock.
    pub late_records: Option<u64>,
    /// Records whose time was ahead of this manager's clock.
    pub ahead_records: Option<u64>,
    /// Records judged before their turn because too many were waiting.
    pub forced_records: Option<u64>,
    /// The engine's event-time counters.
    pub event_time: AgentEventTimeReading,
    /// The second, built-in rule set.
    pub native: AgentNativeReading,
    /// The site's routine bindings and how many are unused.
    pub routine_bindings: AgentRoutineBindingsReading,
    /// Routine matches today, per kind of binding, known kinds first.
    pub routine_bindings_today: Option<Vec<(String, u64)>>,
    /// The owner's announcements of planned file changes.
    pub announcements: AgentAnnouncementsReading,
    /// Would-be cases rated high or critical today, grouped (`high_today`). `None` when the
    /// manager does not send it.
    pub high_today: Option<HighToday>,
    /// `row_looks` as sent (`{"forgotten": u64 or null}`): present when this manager serves looks
    /// about rows that are not cases.
    pub row_looks: Option<Json>,
    /// Admission counts of the cases it created.
    pub admission: AgentAdmission,
    /// Whether it is holding its place.
    pub holding: Option<bool>,
    /// Why it holds its place, if it said.
    pub hold_reason: Option<String>,
    /// Times it held its place since the manager started.
    pub holds_since_start: Option<u64>,
    /// Last error code, if any.
    pub last_error: Option<String>,
}

/// What the health record said about the deciding step, including that it said nothing.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AgentCasesReading {
    /// No `agent_cases` member: a manager that does not decide from agent records, or one older
    /// than the member.
    Absent,
    /// The member is there, but not a report this console can read.
    Unreadable,
    /// The report.
    Reported(Box<AgentCases>),
}

impl AgentCasesReading {
    /// Read the `agent_cases` member. Never fails: an absent, null, wrongly typed or unlisted
    /// report is said so, so the page can show it as unavailable instead of guessing.
    pub fn from_health(health: &Json) -> Self {
        let Some(member) = health.get("agent_cases").filter(|m| !m.is_null()) else { return Self::Absent };
        let Some(report) = member.as_object() else { return Self::Unreadable };
        // Without a switch this is not the report this console knows how to describe.
        let Some(mode) = report.get("mode").and_then(Json::as_str).and_then(AgentCasesMode::from_code) else {
            return Self::Unreadable;
        };
        let admission = report.get("admission").and_then(Json::as_object);
        let count = |name: &str| u64_of(report.get(name));
        Self::Reported(Box::new(AgentCases {
            mode,
            undecided: count("undecided"),
            decided: count("decided"),
            outcomes: agent_counts(report.get("outcomes")),
            codes: agent_counts(report.get("evidence_only_codes")),
            unmapped_devices: count("unmapped_devices"),
            unmapped_records: count("unmapped_records"),
            late_records: count("late_records"),
            ahead_records: count("ahead_records"),
            forced_records: count("forced_records"),
            event_time: AgentEventTimeReading::from_member(report.get("event_time")),
            native: AgentNativeReading::from_member(report.get("native")),
            routine_bindings: AgentRoutineBindingsReading::from_member(report.get("routine_bindings")),
            routine_bindings_today: ordered_counts(report.get("routine_bindings_today"), &BINDING_KINDS),
            announcements: AgentAnnouncementsReading::from_member(report.get("announcements")),
            high_today: HighToday::from_member(report.get("high_today")),
            row_looks: report.get(crate::looks::ROW_LOOKS).filter(|v| !v.is_null()).cloned(),
            admission: AgentAdmission {
                pending: u64_of(admission.and_then(|a| a.get("pending"))),
                admitted: u64_of(admission.and_then(|a| a.get("admitted"))),
                duplicates: u64_of(admission.and_then(|a| a.get("duplicates"))),
                refused: u64_of(admission.and_then(|a| a.get("refused"))),
            },
            holding: report.get("holding").and_then(Json::as_bool),
            hold_reason: text_of(report.get("hold_reason")),
            holds_since_start: count("holds_since_start"),
            last_error: text_of(report.get("last_error")),
        }))
    }
}

/// The engine's event-time counters, as the deciding step reports them (`agent_cases.event_time`).
///
/// Every member is optional and read strictly, like the rest of the health record: a value that
/// is not a whole, non-negative number stays unknown rather than becoming zero.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AgentEventTime {
    /// How long a record may wait so its machine's records are judged in order, seconds.
    pub reorder_seconds: Option<u64>,
    /// Records waiting for that wait to pass.
    pub held: Option<u64>,
    /// Highest stored record the step has read.
    pub read_through: Option<u64>,
    /// Records decided ahead of a held one.
    pub decided_beyond_position: Option<u64>,
    /// Records the engine saw arrive too far behind their machine's newest record.
    pub late_events: Option<u64>,
    /// Records released before their wait passed because too many were waiting.
    pub forced_releases: Option<u64>,
    /// Machine identities dropped to make room.
    pub asset_evictions: Option<u64>,
    /// Records the engine saw ahead of the manager's clock.
    pub ahead_events: Option<u64>,
    /// Rule results the deciding step ignored.
    pub ignored_results: Option<u64>,
    /// Engine errors.
    pub engine_errors: Option<u64>,
}

/// What the health record said about event time, including that it said nothing.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AgentEventTimeReading {
    /// No `event_time` member: an older manager, or one that judges records as they arrive.
    Absent,
    /// The member is there, but not a report this console can read.
    Unreadable,
    /// The report.
    Reported(Box<AgentEventTime>),
}

impl AgentEventTimeReading {
    fn from_member(member: Option<&Json>) -> Self {
        let Some(member) = member.filter(|m| !m.is_null()) else { return Self::Absent };
        let Some(report) = member.as_object() else { return Self::Unreadable };
        Self::Reported(Box::new(AgentEventTime {
            reorder_seconds: u64_of(report.get("reorder_seconds")),
            held: u64_of(report.get("held")),
            read_through: u64_of(report.get("read_through")),
            decided_beyond_position: u64_of(report.get("decided_beyond_position")),
            late_events: u64_of(report.get("late_events")),
            forced_releases: u64_of(report.get("forced_releases")),
            asset_evictions: u64_of(report.get("asset_evictions")),
            ahead_events: u64_of(report.get("ahead_events")),
            ignored_results: u64_of(report.get("ignored_results")),
            engine_errors: u64_of(report.get("engine_errors")),
        }))
    }
}

/// The second, built-in rule set (`agent_cases.native`).
///
/// Every member is optional and read strictly, like the rest of the health record.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AgentNative {
    /// Records the second rule set looked at.
    pub findings: Option<u64>,
    /// Cases only the second rule set named.
    pub named: Option<u64>,
    /// Errors in the second rule set.
    pub errors: Option<u64>,
    /// Log lines whose text could not be read (too long, or cut).
    pub unreadable_lines: Option<u64>,
}

/// What the health record said about the second rule set, including that it said nothing.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AgentNativeReading {
    /// No `native` member: an older manager.
    Absent,
    /// The member is there, but not a report this console can read.
    Unreadable,
    /// The report.
    Reported(Box<AgentNative>),
}

impl AgentNativeReading {
    fn from_member(member: Option<&Json>) -> Self {
        let Some(member) = member.filter(|m| !m.is_null()) else { return Self::Absent };
        let Some(report) = member.as_object() else { return Self::Unreadable };
        Self::Reported(Box::new(AgentNative {
            findings: u64_of(report.get("findings")),
            named: u64_of(report.get("named")),
            errors: u64_of(report.get("errors")),
            unreadable_lines: u64_of(report.get("unreadable_lines")),
        }))
    }
}

// ---------------------------------------------------------------- closing

/// The ways of closing a case, in the order the manager tries them. A code this build does not
/// know is shown as it is, so a newer manager's class is never dropped.
pub const CLOSING_CLASSES: [&str; 4] = ["site_binding", "repeat_of_closed", "model_expected", "unreviewed_after_a_day"];

/// The kinds of case no class ever closes.
pub const NEVER_KINDS: [&str; 12] = [
    "never_high_or_critical",
    "never_first_appearance",
    "never_keys_tasks_services_or_accounts",
    "never_login_by_no_login_account",
    "never_root_shell_without_session",
    "never_about_the_sensors",
    "never_self_test",
    "never_protected_machine",
    "never_unmapped_machine",
    "never_model_unsure_or_disagreed",
    "never_reopened_before",
    "never_unrecognised_rule",
];

/// The reasons the closing step could not decide a case.
pub const NOT_DECIDED_REASONS: [&str; 7] = [
    "case_id_invalid",
    "rule_id_not_numeric",
    "rule_level_missing",
    "rule_facts_invalid",
    "severity_missing",
    "digest_invalid",
    "addresses_invalid",
];

/// Most rows read from one closing or device object.
pub const MAX_HEALTH_ROWS: usize = 24;

/// One way of closing a case, as `closing.classes` lists it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClosingClassView {
    /// Stable class code, as reported.
    pub code: String,
    /// The mode stored in the closing ledger (`off`, `shadow`, `live`), if the class was started.
    pub stored_mode: Option<String>,
    /// The day the stored mode began, in whole days since 1970-01-01.
    pub since_day: Option<u64>,
    /// The mode actually applied. The manager reports `shadow` for every class.
    pub mode_in_force: Option<String>,
    /// Cases the class would have closed today.
    pub would_close_today: Option<u64>,
    /// How far the class is from being allowed to go live.
    pub progress: ClosingProgressReading,
}

/// How far one way of closing is from going live (`closing.classes[].progress`).
///
/// Every count is optional and read strictly: a value that is not a whole, non-negative number
/// stays unknown rather than becoming zero.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ClosingClassProgress {
    /// Whole days in the current mode.
    pub days_in_mode: Option<u64>,
    /// Would-close rows since the mode began.
    pub would_close: Option<u64>,
    /// Rows a check disagreed with, or a closing that was reopened. Must stay 0.
    pub disputed: Option<u64>,
    /// Sampled rows a check agreed with.
    pub agreed: Option<u64>,
    /// Shadow days still needed.
    pub days_needed: Option<u64>,
    /// Would-close rows still needed.
    pub would_close_needed: Option<u64>,
    /// Agreed samples still needed.
    pub agreed_needed: Option<u64>,
    /// The manager's own verdict: the counts are enough and nothing was disputed.
    pub counts_met: Option<bool>,
}

/// What the health record said about one class's progress, including that it said nothing.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ClosingProgressReading {
    /// No `progress` member: an older manager.
    Absent,
    /// The member is there, but not a report this console can read.
    Unreadable,
    /// The report.
    Reported(Box<ClosingClassProgress>),
}

impl ClosingProgressReading {
    fn from_member(member: Option<&Json>) -> Self {
        let Some(member) = member.filter(|m| !m.is_null()) else { return Self::Absent };
        let Some(report) = member.as_object() else { return Self::Unreadable };
        Self::Reported(Box::new(ClosingClassProgress {
            days_in_mode: u64_of(report.get("days_in_mode")),
            would_close: u64_of(report.get("would_close")),
            disputed: u64_of(report.get("disputed")),
            agreed: u64_of(report.get("agreed")),
            days_needed: u64_of(report.get("days_needed")),
            would_close_needed: u64_of(report.get("would_close_needed")),
            agreed_needed: u64_of(report.get("agreed_needed")),
            counts_met: report.get("counts_met").and_then(Json::as_bool),
        }))
    }
}

/// Cases too young to judge, kept as small rows and decided once a day old
/// (`closing.deferred`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ClosingDeferred {
    /// Rows kept, waiting for their day.
    pub waiting: Option<u64>,
    /// Rows judged today.
    pub decided_today: Option<u64>,
    /// Rows not judged today because something changed (the case was disputed, or its row could
    /// not be read).
    pub dropped_today: Option<u64>,
}

/// What the health record said about the cases put aside, including that it said nothing.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ClosingDeferredReading {
    /// No `deferred` member: an older manager.
    Absent,
    /// The member is there, but not a report this console can read.
    Unreadable,
    /// The report.
    Reported(Box<ClosingDeferred>),
}

impl ClosingDeferredReading {
    fn from_member(member: Option<&Json>) -> Self {
        let Some(member) = member.filter(|m| !m.is_null()) else { return Self::Absent };
        let Some(report) = member.as_object() else { return Self::Unreadable };
        Self::Reported(Box::new(ClosingDeferred {
            waiting: u64_of(report.get("waiting")),
            decided_today: u64_of(report.get("decided_today")),
            dropped_today: u64_of(report.get("dropped_today")),
        }))
    }
}

/// The first-appearance bookkeeping (`closing.first_seen`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FirstSeen {
    /// Machine and rule pairs remembered.
    pub pairs: Option<u64>,
    /// Most pairs kept.
    pub bound: Option<u64>,
    /// Pairs dropped today to make room.
    pub evicted_today: Option<u64>,
}

/// The switch for closing cases without a person (`closing.mode`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ClosingMode {
    /// Off: no class is evaluated.
    Off,
    /// Shadow: every decision is recorded and no case ends differently.
    Shadow,
    /// A code this build does not know, kept as it is: a newer manager's mode is never dropped.
    Unknown(String),
}

impl ClosingMode {
    /// Read a reported code. A code this build does not know is kept by its code, and is never
    /// guessed at: the page says it does not know it and shows the numbers anyway.
    fn from_code(code: &str) -> Self {
        match code {
            "off" => Self::Off,
            "shadow" => Self::Shadow,
            other => Self::Unknown(other.to_owned()),
        }
    }
}

/// What the health record said about closing cases without a person (`closing`).
///
/// Every member is optional and read strictly: a count that is not a whole, non-negative number,
/// and a text member that is not a string, stay unknown rather than becoming zero or empty.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Closing {
    /// The switch.
    pub mode: ClosingMode,
    /// The day this report covers, in whole days since 1970-01-01.
    pub day: Option<u64>,
    /// One entry per class, known classes first. `None` when the member is malformed.
    pub classes: Option<Vec<ClosingClassView>>,
    /// Cases the classes decided today.
    pub decided_today: Option<u64>,
    /// Cases that stayed open because no class matched.
    pub stays_open_no_class_today: Option<u64>,
    /// Low or medium cases not yet old enough to close, today.
    pub unreviewed_not_old_enough_today: Option<u64>,
    /// Why cases were held, per never-list kind, known kinds first. The kinds overlap: one
    /// decision can be held for several, so these never add up to a number of cases.
    pub never_holds_today: Option<Vec<(String, u64)>>,
    /// Decisions today that at least one never-list kind held, each once (`held_today`).
    pub held_today: Option<u64>,
    /// Per never-list kind, how many holds rest on what the record says (`fact`) and how many on
    /// what it does not say (`not_supplied`) (`never_holds_today_by_basis`). `None` when the
    /// manager does not send it; a kind's side it did not count is `None`.
    pub never_holds_today_by_basis: Option<Vec<HoldBasis>>,
    /// How `held_today` and `never_holds_today_by_basis` cover today (`held_counted`: `whole`,
    /// `part`, `none`). Only `whole` lets them be read as today's; a build that starts counting
    /// them begins at zero while `never_holds_today` covers the whole day.
    pub held_counted: Option<String>,
    /// Why cases could not be decided, per reason, known reasons first.
    pub not_decided_today: Option<Vec<(String, u64)>>,
    /// First appearances today.
    pub first_appearances_today: Option<u64>,
    /// The first-appearance bookkeeping.
    pub first_seen: Option<FirstSeen>,
    /// The cases too young to judge, kept and decided once a day old.
    pub deferred: ClosingDeferredReading,
    /// Size of the closing ledger file, bytes. `None` when the manager could not read it.
    pub ledger_bytes: Option<u64>,
    /// Would-close decisions a class needs before it may go live.
    pub go_live_min_would_close: Option<u64>,
    /// Closing steps that failed since the manager started.
    pub errors: Option<u64>,
    /// Last error code, if any.
    pub last_error: Option<String>,
    /// Closing decisions skipped under the pressure pause.
    pub skipped_paused: Option<u64>,
    /// Times the step was asked to close a case for real.
    pub refused_live: Option<u64>,
    /// Why the manager could not read its closing record, if it said.
    pub health_error: Option<String>,
}

/// One never-list kind's holds by basis: kind, on what the record says, on what it does not say.
pub type HoldBasis = (String, Option<u64>, Option<u64>);

/// What the health record said about closing cases without a person, including that it said
/// nothing.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ClosingReading {
    /// No `closing` member: a manager without the closing step.
    Absent,
    /// The member is there, but not a report this console can read.
    Unreadable,
    /// The report.
    Reported(Box<Closing>),
}

impl ClosingReading {
    /// Read the `closing` member. An absent, null or wrongly typed report is said so, so the page
    /// can show it as unavailable instead of guessing. A mode this console does not know is kept
    /// by its code, because every number beside it can still be read.
    pub fn from_health(health: &Json) -> Self {
        let Some(member) = health.get("closing").filter(|m| !m.is_null()) else { return Self::Absent };
        let Some(report) = member.as_object() else { return Self::Unreadable };
        // Without a switch this is not the report this console knows how to describe.
        let Some(mode) = report.get("mode").and_then(Json::as_str).map(ClosingMode::from_code) else {
            return Self::Unreadable;
        };
        let first_seen = report.get("first_seen").and_then(Json::as_object);
        Self::Reported(Box::new(Closing {
            mode,
            day: u64_of(report.get("day")),
            classes: closing_classes(report.get("classes")),
            decided_today: u64_of(report.get("decided_today")),
            stays_open_no_class_today: u64_of(report.get("stays_open_no_class_today")),
            unreviewed_not_old_enough_today: u64_of(report.get("unreviewed_not_old_enough_today")),
            never_holds_today: ordered_counts(report.get("never_holds_today"), &NEVER_KINDS),
            held_today: u64_of(report.get("held_today")),
            held_counted: text_of(report.get("held_counted")),
            never_holds_today_by_basis: report.get("never_holds_today_by_basis").and_then(Json::as_object).map(|m| {
                m.iter()
                    .take(MAX_HEALTH_ROWS)
                    .map(|(kind, b)| (kind.clone(), u64_of(b.get("fact")), u64_of(b.get("not_supplied"))))
                    .collect()
            }),
            not_decided_today: ordered_counts(report.get("not_decided_today"), &NOT_DECIDED_REASONS),
            first_appearances_today: u64_of(report.get("first_appearances_today")),
            first_seen: first_seen.map(|f| FirstSeen {
                pairs: u64_of(f.get("pairs")),
                bound: u64_of(f.get("bound")),
                evicted_today: u64_of(f.get("evicted_today")),
            }),
            deferred: ClosingDeferredReading::from_member(report.get("deferred")),
            ledger_bytes: u64_of(report.get("ledger_bytes")),
            go_live_min_would_close: u64_of(report.get("go_live_min_would_close")),
            errors: u64_of(report.get("errors")),
            last_error: text_of(report.get("last_error")),
            skipped_paused: u64_of(report.get("skipped_paused")),
            refused_live: u64_of(report.get("refused_live")),
            health_error: text_of(report.get("health_error")),
        }))
    }
}

/// Classes per class row. Sorted in the manager's order, then unknown codes by name.
fn closing_classes(v: Option<&Json>) -> Option<Vec<ClosingClassView>> {
    let object = v?.as_object()?;
    let mut out = Vec::with_capacity(object.len().min(MAX_HEALTH_ROWS));
    for (code, body) in object {
        if out.len() == MAX_HEALTH_ROWS {
            break;
        }
        let body = body.as_object()?;
        out.push(ClosingClassView {
            code: code.clone(),
            stored_mode: text_of(body.get("stored_mode")),
            since_day: u64_of(body.get("since_day")),
            mode_in_force: text_of(body.get("mode_in_force")),
            would_close_today: u64_of(body.get("would_close_today")),
            progress: ClosingProgressReading::from_member(body.get("progress")),
        });
    }
    let rank = |code: &str| CLOSING_CLASSES.iter().position(|known| *known == code).unwrap_or(CLOSING_CLASSES.len());
    out.sort_by(|a, b| rank(&a.code).cmp(&rank(&b.code)).then_with(|| a.code.cmp(&b.code)));
    Some(out)
}

/// Counts from one object, with the names this console knows first and the rest by name.
fn ordered_counts(v: Option<&Json>, order: &[&str]) -> Option<Vec<(String, u64)>> {
    let mut rows = counts_map(v, MAX_HEALTH_ROWS)?;
    let rank = |name: &str| order.iter().position(|known| *known == name).unwrap_or(order.len());
    rows.sort_by(|a, b| rank(&a.0).cmp(&rank(&b.0)).then_with(|| a.0.cmp(&b.0)));
    Some(rows)
}

// ---------------------------------------------------------------- devices

/// What one agent reported about its own health (`agent_devices.named[].health`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AgentDeviceHealth {
    /// The agent has sent a health record.
    pub seen: Option<bool>,
    /// Age of the health record it last sent, seconds.
    pub age_seconds: Option<u64>,
    /// The agent recorded a fault it does not clear by itself.
    pub fault_latched: Option<bool>,
    /// Seconds since the manager first saw that fault latched, when it said.
    pub fault_latched_seconds: Option<u64>,
    /// The report named its sources at all.
    pub sources_reported: Option<bool>,
    /// The failing sources it named: source id and status code.
    pub failing_sources: Option<Vec<(String, String)>>,
    /// How many of its sources are failing.
    pub failing_count: Option<u64>,
    /// Sources left out of the report to keep it small.
    pub sources_omitted: Option<u64>,
    /// The root reader's state when it is not working (`fim_reader`: `missing`, `stale`,
    /// `refused`; anything else `other`). `None`: working, or not sent.
    pub fim_reader: Option<String>,
    /// File-change losses the sensor recovered from by reading the folders again (`fim_loss.recovered`).
    pub fim_recovered: Option<u64>,
    /// File-change losses whose re-read did not finish (`fim_loss.unrecovered`).
    pub fim_unrecovered: Option<u64>,
    /// A re-read after a file-change loss is open now (`fim_loss.open_ms` a number: `Some(true)`;
    /// null: `Some(false)`; `None` when `fim_loss` is absent, which the manager writes only when
    /// something was lost).
    pub fim_loss_open: Option<bool>,
    /// Members that are present but not of the manager's shape (`fim_reader`, `fim_loss`,
    /// `fim_holes`, `fault_recovered`, `fault_kinds`): such a sensor is never judged fine.
    pub malformed: Vec<&'static str>,
    /// Whether the sensor says it has recovered from its latched faults (`fault_recovered`):
    /// `Some(false)` is a loss it says it has not recovered from; `None` when it does not say
    /// (every sensor before it learned to), and then the manager's own view decides.
    pub fault_recovered: Option<bool>,
    /// The latched faults by kind, at most [`MAX_FAULT_KINDS`] (`fault_kinds`). Empty when the
    /// manager does not send it.
    pub fault_kinds: Vec<FaultKind>,
    /// Why the file watch says it lost something (`fim_loss_causes`, at most
    /// [`MAX_LOSS_CAUSES`]): reason code and count. Empty when not sent.
    pub fim_loss_causes: Vec<(String, u64)>,
    /// Seconds since the rich record the source and watch facts come from (`rich_age_seconds`).
    pub rich_age_seconds: Option<u64>,
    /// Folders the sensor cannot watch for want of coverage, by reason (`fim_holes`; the manager
    /// sends only real lack of coverage, and only when there is some). Empty when not sent.
    pub fim_holes: Vec<(String, u64)>,
}

/// Named sensors read from `agent_devices.named`: as many as the gateway can name (its
/// acknowledgement's limit, `spudd`'s `agent_feed::MAX_DEVICES`). Past it the rest are counted
/// as not shown.
pub const MAX_NAMED_SENSORS: usize = 64;

/// Fault kinds read per sensor (`fault_kinds`); the manager sends at most four.
pub const MAX_FAULT_KINDS: usize = 4;
/// File-watch loss causes read per sensor (`fim_loss_causes`); the manager sends at most six.
pub const MAX_LOSS_CAUSES: usize = 6;

/// One latched fault kind: code, count, seconds since the last, and whether the sensor says that
/// kind recovered (`null` or absent: it does not say).
pub type FaultKind = (String, u64, Option<u64>, Option<bool>);

/// One device the site file names (`agent_devices.named[]`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AgentDeviceView {
    /// The agent's own id, as the site file gives it.
    pub agent_id: Option<String>,
    /// The name the site gives it.
    pub name: Option<String>,
    /// It has delivered at least one record.
    pub delivered: Option<bool>,
    /// Seconds since its last record was stored. `None` means it never delivered.
    pub silent_seconds: Option<u64>,
    /// Seconds since this manager first saw the device named in the site file.
    pub named_seconds: Option<u64>,
    /// What the agent reported about itself.
    pub health: Option<AgentDeviceHealth>,
    /// The manager left out part of this sensor's detail to keep its health record small
    /// (`shortened: true`; any other value present is taken as cut too): what is missing is not
    /// known, never "all well".
    pub shortened: bool,
    /// The site holds this sensor back on purpose (`held`, its short reason): stopped or not
    /// installed on purpose. Neither fine nor a failure.
    pub held: Option<String>,
}

/// How the manager's reading of the agents' health records went (`agent_devices.health_records`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AgentDeviceRecords {
    /// Health records read.
    pub read: Option<u64>,
    /// Health records it could not read. The previous report stands.
    pub malformed: Option<u64>,
    /// Places where reading had to skip ahead.
    pub scan_jumps: Option<u64>,
    /// Highest record scanned.
    pub scanned_through: Option<u64>,
    /// Last error code, if any.
    pub last_error: Option<String>,
}

/// What the health record said about the agents input's devices (`agent_devices`).
///
/// Every member is optional and read strictly: a count that is not a whole, non-negative number,
/// and a text member that is not a string, stay unknown rather than becoming zero or empty.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AgentDevices {
    /// How long a named device may deliver nothing before it is past the limit, seconds.
    pub silent_after_seconds: Option<u64>,
    /// One entry per named device, as reported, at most [`MAX_NAMED_SENSORS`]. `None` when the
    /// member is malformed.
    pub named: Option<Vec<AgentDeviceView>>,
    /// Named devices past [`MAX_NAMED_SENSORS`], not read: the list is then not whole, and nothing
    /// is said of all of them.
    pub named_not_shown: u64,
    /// Devices the site does not name (a count only, never names).
    pub unnamed_devices: Option<u64>,
    /// Those of them past the silence limit.
    pub unnamed_silent: Option<u64>,
    /// The manager's reading of the agents' health records.
    pub health_records: Option<AgentDeviceRecords>,
    /// Why the manager could not read its device table, if it said.
    pub health_error: Option<String>,
}

/// What the health record said about the agents input's devices, including that it said nothing.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AgentDevicesReading {
    /// No `agent_devices` member, or `null`: the agents input is not configured.
    Absent,
    /// The member is there, but not a report this console can read.
    Unreadable,
    /// The report.
    Reported(Box<AgentDevices>),
}

impl AgentDevicesReading {
    /// Read the `agent_devices` member. An absent or null member is "an older manager"; a member
    /// with nothing this console recognises is unreadable, never an empty device list.
    pub fn from_health(health: &Json) -> Self {
        let Some(member) = health.get("agent_devices").filter(|m| !m.is_null()) else { return Self::Absent };
        let Some(report) = member.as_object() else { return Self::Unreadable };
        let silent_after = u64_of(report.get("silent_after_seconds"));
        let health_error = text_of(report.get("health_error"));
        // Without a silence limit, a device list or a stated failure this is not the report this
        // console knows how to describe.
        if silent_after.is_none() && !report.contains_key("named") && health_error.is_none() {
            return Self::Unreadable;
        }
        let unnamed = report.get("unnamed").and_then(Json::as_object);
        Self::Reported(Box::new(AgentDevices {
            silent_after_seconds: silent_after,
            named: agent_device_list(report.get("named")),
            // Past what this console reads, and, when the manager says how many it names
            // (`named_total`), any it did not list; a total of another type, or one below the
            // list, leaves the list not vouched for either (at least one counted as not shown).
            named_not_shown: report.get("named").and_then(Json::as_array).map_or(0, |a| {
                let past = a.len().saturating_sub(MAX_NAMED_SENSORS) as u64;
                match report.get("named_total") {
                    None => past,
                    Some(t) => match t.as_u64() {
                        Some(total) if total >= a.len() as u64 => past.max(total - a.len() as u64),
                        _ => past.max(1),
                    },
                }
            }),
            unnamed_devices: u64_of(unnamed.and_then(|u| u.get("devices"))),
            unnamed_silent: u64_of(unnamed.and_then(|u| u.get("silent"))),
            health_records: agent_device_records(report.get("health_records")),
            health_error,
        }))
    }
}

/// One device per row. `None` when the member is absent, or any row is not an object: a row is
/// never dropped silently.
fn agent_device_list(v: Option<&Json>) -> Option<Vec<AgentDeviceView>> {
    let array = v?.as_array()?;
    let mut out = Vec::with_capacity(array.len().min(MAX_NAMED_SENSORS));
    for entry in array {
        if out.len() == MAX_NAMED_SENSORS {
            break;
        }
        let entry = entry.as_object()?;
        out.push(AgentDeviceView {
            agent_id: text_of(entry.get("agent_id")),
            name: text_of(entry.get("name")),
            delivered: entry.get("delivered").and_then(Json::as_bool),
            silent_seconds: u64_of(entry.get("silent_seconds")),
            named_seconds: u64_of(entry.get("named_seconds")),
            health: agent_device_health(entry.get("health")),
            shortened: entry.get("shortened").is_some_and(|v| v.as_bool() != Some(false)),
            held: entry
                .get("held")
                .filter(|v| !v.is_null())
                .map(|v| v.as_str().map_or_else(|| "a reason not given in words".to_owned(), str::to_owned)),
        });
    }
    Some(out)
}

fn agent_device_health(v: Option<&Json>) -> Option<AgentDeviceHealth> {
    let report = v?.as_object()?;
    let mut malformed = Vec::new();
    // `fim_loss`: absent when nothing was lost; else `unrecovered` a count and `open_ms` null or
    // a time.
    let fim = report.get("fim_loss");
    let (fim_unrecovered, fim_loss_open) = match fim {
        None => (None, None),
        Some(Json::Object(f)) => {
            let unrecovered = u64_of(f.get("unrecovered"));
            let open = match f.get("open_ms") {
                Some(Json::Null) => Some(false),
                Some(v) if v.is_number() => Some(true),
                _ => None,
            };
            if unrecovered.is_none() || open.is_none() {
                malformed.push("fim_loss");
            }
            (unrecovered, open)
        }
        Some(_) => {
            malformed.push("fim_loss");
            (None, None)
        }
    };
    // `fim_reader`: absent when working or not used (the manager writes it only when not `ok`).
    let fim_reader = match report.get("fim_reader") {
        None => None,
        Some(Json::String(s)) if s == "ok" => None,
        Some(Json::String(s)) if matches!(s.as_str(), "missing" | "stale" | "refused") => Some(s.clone()),
        Some(_) => Some("other".to_owned()),
    };
    // `fim_holes`: absent when every watched folder is covered; else positive counts by reason.
    let holes = report.get("fim_holes");
    if holes.is_some_and(|h| !h.as_object().is_some_and(|m| m.values().all(|n| n.as_u64().is_some()))) {
        malformed.push("fim_holes");
    }
    if report.get("fault_recovered").is_some_and(|v| !v.is_boolean()) {
        malformed.push("fault_recovered");
    }
    let (kinds, kinds_ok) = fault_kinds_strict(report.get("fault_kinds"));
    if !kinds_ok {
        malformed.push("fault_kinds");
    }
    Some(AgentDeviceHealth {
        seen: report.get("seen").and_then(Json::as_bool),
        age_seconds: u64_of(report.get("age_seconds")),
        fault_latched: report.get("fault_latched").and_then(Json::as_bool),
        fault_latched_seconds: u64_of(report.get("fault_latched_seconds")),
        sources_reported: report.get("sources_reported").and_then(Json::as_bool),
        failing_sources: string_pairs(report.get("failing_sources")),
        failing_count: u64_of(report.get("failing_count")),
        sources_omitted: u64_of(report.get("sources_omitted")),
        fim_reader,
        fim_recovered: u64_of(fim.and_then(|f| f.get("recovered"))),
        fim_unrecovered,
        fim_loss_open,
        fault_recovered: report.get("fault_recovered").and_then(Json::as_bool),
        fault_kinds: kinds,
        fim_loss_causes: report
            .get("fim_loss_causes")
            .and_then(Json::as_array)
            .into_iter()
            .flatten()
            .take(MAX_LOSS_CAUSES)
            .filter_map(|row| match row.as_array()?.as_slice() {
                [reason, n] => {
                    let reason = reason.as_str()?;
                    Some((if is_code(reason) { reason.to_owned() } else { "other".to_owned() }, n.as_u64()?))
                }
                _ => None,
            })
            .collect(),
        rich_age_seconds: u64_of(report.get("rich_age_seconds")),
        fim_holes: report
            .get("fim_holes")
            .and_then(Json::as_object)
            .into_iter()
            .flatten()
            .take(MAX_HEALTH_ROWS)
            .filter_map(|(reason, n)| {
                Some((
                    if is_code(reason) { reason.clone() } else { "other".to_owned() },
                    n.as_u64().filter(|n| *n > 0)?,
                ))
            })
            .collect(),
        malformed,
    })
}

/// `fault_kinds` read strictly: each row `[kind, count, seconds since last or null]` with an
/// optional fourth member, recovered (`true`, `false` or null). Returns the rows read and whether
/// the member, when present, was all of that shape.
fn fault_kinds_strict(v: Option<&Json>) -> (Vec<FaultKind>, bool) {
    let Some(v) = v else { return (Vec::new(), true) };
    let Some(rows) = v.as_array() else { return (Vec::new(), false) };
    let mut ok = true;
    let mut out = Vec::new();
    for row in rows.iter().take(MAX_FAULT_KINDS) {
        let read = match row.as_array().map(Vec::as_slice) {
            Some([kind, count, ago]) => strict_kind(kind, count, ago, None),
            Some([kind, count, ago, recovered]) => strict_kind(kind, count, ago, Some(recovered)),
            _ => None,
        };
        match read {
            Some(k) => out.push(k),
            None => ok = false,
        }
    }
    (out, ok)
}

fn strict_kind(kind: &Json, count: &Json, ago: &Json, recovered: Option<&Json>) -> Option<FaultKind> {
    let kind = kind.as_str()?;
    let kind = if is_code(kind) { kind.to_owned() } else { "other".to_owned() };
    let ago = if ago.is_null() { None } else { Some(ago.as_u64()?) };
    let recovered = match recovered {
        None | Some(Json::Null) => None,
        Some(Json::Bool(b)) => Some(*b),
        Some(_) => return None,
    };
    Some((kind, count.as_u64()?, ago, recovered))
}

fn agent_device_records(v: Option<&Json>) -> Option<AgentDeviceRecords> {
    let report = v?.as_object()?;
    Some(AgentDeviceRecords {
        read: u64_of(report.get("read")),
        malformed: u64_of(report.get("malformed")),
        scan_jumps: u64_of(report.get("scan_jumps")),
        scanned_through: u64_of(report.get("scanned_through")),
        last_error: text_of(report.get("last_error")),
    })
}

/// A list of two-text rows (a source and its status). `None` when any row is not one: a failing
/// source is never dropped silently.
fn string_pairs(v: Option<&Json>) -> Option<Vec<(String, String)>> {
    let array = v?.as_array()?;
    let mut out = Vec::with_capacity(array.len().min(MAX_HEALTH_ROWS));
    for entry in array {
        if out.len() == MAX_HEALTH_ROWS {
            break;
        }
        let pair = entry.as_array()?;
        let (id, status) = match pair.as_slice() {
            [id, status] => (id.as_str()?, status.as_str()?),
            _ => return None,
        };
        out.push((id.to_owned(), status.to_owned()));
    }
    Some(out)
}

/// What the ageing step reported about keeping old agent records
/// (`feeds.agents.store.ageing`).
///
/// Every member is optional and read strictly: a count that is not a whole, non-negative number,
/// and a text member that is not a string, stay unknown rather than becoming zero or empty.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct AgentAgeing {
    /// State code: `waiting`, `sealed`, `archive_full`, `error`, `abandoned`.
    pub state: Option<String>,
    /// How long a record stays in the working store first, days.
    pub hot_days: Option<u64>,
    /// How long an ordinary part is kept before it expires, days.
    pub keep_ordinary_days: Option<u64>,
    /// Records sealed into parts today.
    pub sealed_today: Option<u64>,
    /// Records sealed into parts in total.
    pub sealed_total: Option<u64>,
    /// Records removed from the working store today.
    pub removed_today: Option<u64>,
    /// Records removed from the working store in total.
    pub removed_total: Option<u64>,
    /// Parts kept for ever: alerts, cases and anything about lost records.
    pub parts_kept: Option<u64>,
    /// Ordinary parts that expire after `keep_ordinary_days`.
    pub parts_ordinary: Option<u64>,
    /// Ordinary parts whose file has been removed on schedule.
    pub expired_parts: Option<u64>,
    /// Bytes the sealed parts use.
    pub archive_bytes: Option<u64>,
    /// Bytes the sealed parts may use.
    pub archive_max_bytes: Option<u64>,
    /// How full the archive is, as a fraction of its limit.
    pub archive_fill: Option<f64>,
    /// `ok`, `filling` (at 0.8) or `full` (at 1).
    pub archive_state: Option<String>,
    /// Times expiry stood back because the clocks did not agree.
    pub expiry_waits: Option<u64>,
    /// Why expiry is waiting, if it is.
    pub expiry_wait_reason: Option<String>,
    /// Ageing failures in a row.
    pub failures_in_a_row: Option<u64>,
    /// Last error code, if any.
    pub last_error: Option<String>,
}

/// What the health record said about keeping old agent records, including that it said nothing.
#[derive(Clone, Debug, PartialEq)]
pub enum AgentAgeingReading {
    /// No `feeds.agents.store.ageing` member: the agents input is off, or the manager is older.
    Absent,
    /// The member is there, but not a report this console can read.
    Unreadable,
    /// The report.
    Reported(Box<AgentAgeing>),
}

impl AgentAgeingReading {
    /// Read the ageing member of the agents input. An absent or null member is "an older manager";
    /// a member with nothing this console recognises is unreadable, never an empty report.
    pub fn from_health(health: &Json) -> Self {
        let member = health
            .get("feeds")
            .and_then(|f| f.get("agents"))
            .and_then(|a| a.get("store"))
            .and_then(|s| s.get("ageing"));
        let Some(member) = member.filter(|m| !m.is_null()) else { return Self::Absent };
        let Some(report) = member.as_object() else { return Self::Unreadable };
        let state = text_of(report.get("state"));
        // Without a state, a retention setting or a sealed count this is not the report this
        // console knows how to describe.
        if state.is_none() && !report.contains_key("hot_days") && !report.contains_key("sealed_today") {
            return Self::Unreadable;
        }
        let parts = report.get("parts").and_then(Json::as_object);
        Self::Reported(Box::new(AgentAgeing {
            state,
            hot_days: u64_of(report.get("hot_days")),
            keep_ordinary_days: u64_of(report.get("keep_ordinary_days")),
            sealed_today: u64_of(report.get("sealed_today")),
            sealed_total: u64_of(report.get("sealed_total")),
            removed_today: u64_of(report.get("removed_today")),
            removed_total: u64_of(report.get("removed_total")),
            parts_kept: u64_of(parts.and_then(|p| p.get("kept"))),
            parts_ordinary: u64_of(parts.and_then(|p| p.get("ordinary"))),
            expired_parts: u64_of(report.get("expired_parts")),
            archive_bytes: u64_of(report.get("archive_bytes")),
            archive_max_bytes: u64_of(report.get("archive_max_bytes")),
            archive_fill: f64_of(report.get("archive_fill")),
            archive_state: text_of(report.get("archive_state")),
            expiry_waits: u64_of(report.get("expiry_waits")),
            expiry_wait_reason: text_of(report.get("expiry_wait_reason")),
            failures_in_a_row: u64_of(report.get("failures_in_a_row")),
            last_error: text_of(report.get("last_error")),
        }))
    }
}

// ---------------------------------------------------------------- reviewer, actions, brief

/// What the health record said about the model reviewer (`review`).
///
/// Read strictly, like every member: a count that is not a whole number stays unknown.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Review {
    /// `off`, `fault`, `standing_back` or `active`; another code is kept as it is.
    pub state: String,
    /// The fault code, when the state is `fault`.
    pub fault: Option<String>,
    /// Calls to the model today (UTC day).
    pub calls_today: Option<u64>,
    /// Calls today that ended with a usable verdict (`today.by_outcome.verdict`).
    pub answers_today: Option<u64>,
    /// Calls today with no usable answer: invalid, timed out, unreachable, or a contract the
    /// model did not support. `None` when the outcome counts are missing.
    pub failed_today: Option<u64>,
    /// Failed calls in a row now.
    pub failures_in_a_row: Option<u64>,
    /// Manager clock until which it stands back after failures.
    pub standing_back_until: Option<f64>,
    /// Today it fell back from the verdict version it was asked for to an older one.
    pub fallback_today: Option<bool>,
    /// Last error code.
    pub last_error: Option<String>,
    /// Why the manager could not read its own review records, if it said.
    pub health_error: Option<String>,
    /// The code behind the fault, when the manager gives one (`fault_detail`, for example
    /// `model_not_qualified` behind `model_settings_invalid`).
    pub fault_detail: Option<String>,
    /// A model service was named when the manager started (`model_service_named`).
    pub model_service_named: Option<bool>,
    /// Calls allowed in any hour (`budget_per_hour`; 0 while review is off).
    pub budget_per_hour: Option<u64>,
    /// The longest one model call may take, seconds (`call_seconds`).
    pub call_seconds: Option<u64>,
    /// Calls started in the last hour (`calls_last_hour`; only while active).
    pub calls_last_hour: Option<u64>,
    /// When the last call started, manager clock (`last_call_at`).
    pub last_call_at: Option<f64>,
    /// A call is running now (`call_running`).
    pub call_running: Option<bool>,
    /// The permit's state at its last check (`permit.state`): `granted`, a refusal code, or
    /// `not_checked_yet`.
    pub permit: Option<String>,
    /// When the permit was last checked, manager clock (`permit.checked_at`).
    pub permit_checked_at: Option<f64>,
    /// Today's calls by outcome (`today.by_outcome`), sorted by name. `None` when missing or
    /// not all whole counts.
    pub by_outcome: Option<Vec<(String, u64)>>,
    /// Today's verdicts by disposition (`today.verdicts_by_disposition`), sorted by name.
    pub by_disposition: Option<Vec<(String, u64)>>,
    /// Today's cases not asked because their evidence was refused, by code
    /// (`today.not_asked.evidence_refused`), sorted by name.
    pub refused_today: Option<Vec<(String, u64)>>,
    /// Today's cases not asked because their request was over the model's size
    /// (`today.not_asked.evidence_over_budget`).
    pub over_budget_today: Option<u64>,
    /// Counts since the manager started (`counts`, `counter_scope` `since_start`), sorted by
    /// name. `None` when missing, not all whole counts, or of another scope.
    pub since_start: Option<Vec<(String, u64)>>,
    /// The digest of the model setup in use (`profile_sha256`), lowercase hex. `None` when absent
    /// or not 64 hex digits.
    pub profile_sha256: Option<String>,
    /// When the current state began (`state_since`, seconds since 1970 as the manager writes it, or
    /// RFC 3339 text), as seconds since 1970.
    /// `None` when absent, `null` (before the first upkeep) or not a readable time.
    pub state_since: Option<f64>,
    /// Of today's cases decided with the model's answer, those the closing step would also have
    /// closed without it (`today.rules_could_close`). `None` when absent, `null` or not a whole
    /// count; see [`Review::rules_could_close_off`] for `null`.
    pub rules_could_close_today: Option<u64>,
    /// `today.rules_could_close` is present and `null`: the closing step is off, so it is not
    /// counted.
    pub rules_could_close_off: bool,
    /// Whether its answers have power: read from `mode` and `qualified` ([`Standing::of`]).
    pub standing: Standing,
    /// Advice mode's day counts (`advice`), only while it works. `None` when absent or not an
    /// object; each count on its own is `None` when absent or not a whole number.
    pub advice: Option<AdviceCounts>,
    /// Advice mode behind the front line: why the day's cases were asked (`from_front`). `None`
    /// when absent or not an object.
    pub from_front: Option<FromFront>,
}

/// Whether the reviewer's answers have power, as the health record says (`review.mode`,
/// `review.qualified`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Standing {
    /// Neither member (a manager before advice mode), or `mode = "qualified"` without
    /// `qualified = false`: only a model that passed its check is asked.
    #[default]
    Qualified,
    /// `mode = "advice"`: a model that has not passed its check is asked, and its answers have no
    /// power at all.
    Advice,
    /// Anything else (a mode this console does not know, a member of the wrong type, or
    /// `qualified = false` outside advice mode): the console cannot tell, and says nothing passed.
    Unclear,
}

impl Standing {
    /// Read `mode` and `qualified` from the `review` member.
    pub fn of(report: &serde_json::Map<String, Json>) -> Self {
        let mode = report.get("mode").filter(|m| !m.is_null());
        let qualified = report.get("qualified").filter(|q| !q.is_null());
        if qualified.is_some_and(|q| !q.is_boolean()) {
            return Self::Unclear;
        }
        match mode.map(Json::as_str) {
            Some(Some("advice")) => Self::Advice,
            None | Some(Some("qualified")) if qualified.and_then(Json::as_bool) != Some(false) => Self::Qualified,
            _ => Self::Unclear,
        }
    }

    /// Only a model that passed its check is asked.
    pub fn qualified(self) -> bool {
        self == Self::Qualified
    }
}

/// Advice mode's counts of today (`review.advice`), each `None` when not reported.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AdviceCounts {
    /// Calls asked as advice (`calls`).
    pub calls: Option<u64>,
    /// Ended cases kept to be asked about (`kept`).
    pub kept: Option<u64>,
    /// Kept cases dropped because too many were waiting (`evicted`).
    pub evicted: Option<u64>,
    /// Kept cases dropped after waiting a day (`too_old`).
    pub too_old: Option<u64>,
    /// Ended cases the closing step could not keep (`offer_errors`).
    pub offer_errors: Option<u64>,
    /// Ended cases waiting now to be asked about (`waiting`).
    pub waiting: Option<u64>,
}

/// Why today's cases were asked, behind the front line (`review.from_front`), each `None` when
/// not reported.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FromFront {
    /// The front line passed it on (`passed_on`).
    pub passed_on: Option<u64>,
    /// One in ten of the front line's would-clears, as a check on it (`check_sample`).
    pub check_sample: Option<u64>,
    /// The front line gave no answer for it (`front_not_answered`).
    pub front_not_answered: Option<u64>,
    /// The front line's would-clears seen (`would_clear`).
    pub would_clear: Option<u64>,
    /// Of them, left to the front line without a check (`would_clear_not_checked`).
    pub would_clear_not_checked: Option<u64>,
}

/// What the health record said about the model reviewer, including that it said nothing.
#[derive(Clone, Debug, PartialEq)]
pub enum ReviewReading {
    /// No `review` member: an older manager.
    Absent,
    /// The member is there, but has no state this console can read.
    Unreadable,
    /// The report.
    Reported(Box<Review>),
}

/// Outcomes of a review call that gave no usable answer.
pub const REVIEW_FAILED_OUTCOMES: [&str; 4] = ["invalid_answer", "timeout", "transport_error", "contract_unsupported"];

impl ReviewReading {
    /// Read the `review` member.
    pub fn from_health(health: &Json) -> Self {
        let Some(member) = health.get("review").filter(|m| !m.is_null()) else { return Self::Absent };
        let Some(report) = member.as_object() else { return Self::Unreadable };
        let Some(state) = report.get("state").and_then(Json::as_str).filter(|s| is_code(s)) else {
            return Self::Unreadable;
        };
        let today = report.get("today").and_then(Json::as_object);
        let outcomes = today.and_then(|t| t.get("by_outcome")).and_then(Json::as_object);
        let not_asked = today.and_then(|t| t.get("not_asked"));
        let failed_today = outcomes.and_then(|o| {
            // The manager writes every outcome, 0 included: one absent is not known, never 0.
            REVIEW_FAILED_OUTCOMES
                .iter()
                .try_fold(0u64, |sum, name| o.get(*name).and_then(Json::as_u64).map(|n| sum.saturating_add(n)))
        });
        Self::Reported(Box::new(Review {
            state: state.to_owned(),
            fault: text_of(report.get("fault")),
            calls_today: u64_of(report.get("calls_today")),
            answers_today: u64_of(outcomes.and_then(|o| o.get("verdict"))),
            failed_today,
            failures_in_a_row: u64_of(report.get("failures_in_a_row")),
            standing_back_until: f64_of(report.get("standing_back_until")),
            fallback_today: report.get("verdict_version").and_then(|v| v.get("fallback_today")).and_then(Json::as_bool),
            last_error: text_of(report.get("last_error")),
            health_error: text_of(report.get("health_error")),
            fault_detail: text_of(report.get("fault_detail")),
            model_service_named: report.get("model_service_named").and_then(Json::as_bool),
            budget_per_hour: u64_of(report.get("budget_per_hour")),
            call_seconds: u64_of(report.get("call_seconds")),
            calls_last_hour: u64_of(report.get("calls_last_hour")),
            last_call_at: f64_of(report.get("last_call_at")),
            call_running: report.get("call_running").and_then(Json::as_bool),
            permit: text_of(report.get("permit").and_then(|p| p.get("state"))).filter(|s| is_code(s)),
            permit_checked_at: f64_of(report.get("permit").and_then(|p| p.get("checked_at"))),
            by_outcome: counts_map(today.and_then(|t| t.get("by_outcome")), MAX_AGENT_COUNTS),
            by_disposition: counts_map(today.and_then(|t| t.get("verdicts_by_disposition")), MAX_AGENT_COUNTS),
            refused_today: counts_map(not_asked.and_then(|n| n.get("evidence_refused")), MAX_AGENT_COUNTS),
            over_budget_today: u64_of(not_asked.and_then(|n| n.get("evidence_over_budget"))),
            since_start: if report.get("counter_scope").and_then(Json::as_str) == Some("since_start") {
                counts_map(report.get("counts"), MAX_AGENT_COUNTS)
            } else {
                None
            },
            profile_sha256: sha256_of(report.get("profile_sha256")),
            state_since: crate::front_line::time_of(report.get("state_since")),
            rules_could_close_today: u64_of(today.and_then(|t| t.get("rules_could_close"))),
            rules_could_close_off: today.and_then(|t| t.get("rules_could_close")).is_some_and(Json::is_null),
            standing: Standing::of(report),
            advice: report.get("advice").and_then(Json::as_object).map(|a| AdviceCounts {
                calls: u64_of(a.get("calls")),
                kept: u64_of(a.get("kept")),
                evicted: u64_of(a.get("evicted")),
                too_old: u64_of(a.get("too_old")),
                offer_errors: u64_of(a.get("offer_errors")),
                waiting: u64_of(a.get("waiting")),
            }),
            from_front: report.get("from_front").and_then(Json::as_object).map(|f| FromFront {
                passed_on: u64_of(f.get("passed_on")),
                check_sample: u64_of(f.get("check_sample")),
                front_not_answered: u64_of(f.get("front_not_answered")),
                would_clear: u64_of(f.get("would_clear")),
                would_clear_not_checked: u64_of(f.get("would_clear_not_checked")),
            }),
        }))
    }
}

/// What the health record said about shadow actions (`actions`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ActionsReading {
    /// No `actions` member: an older manager.
    Absent,
    /// `{"mode": "off"}`: no action is ever decided.
    Off,
    /// The member is there, but not a report this console can read.
    Unreadable,
    /// Per class, summed.
    Reported {
        /// Decisions today, all classes. `None` when any class's count is unreadable.
        decided_today: Option<u64>,
        /// Would-act decisions today (trial: nothing is done), all classes.
        would_act_today: Option<u64>,
        /// Why the manager could not read its action record, if it said.
        health_error: Option<String>,
    },
}

impl ActionsReading {
    /// Read the `actions` member.
    pub fn from_health(health: &Json) -> Self {
        let Some(member) = health.get("actions").filter(|m| !m.is_null()) else { return Self::Absent };
        let Some(report) = member.as_object() else { return Self::Unreadable };
        if report.get("mode").and_then(Json::as_str) == Some("off") {
            return Self::Off;
        }
        let health_error = text_of(report.get("health_error"));
        let Some(classes) = report.get("classes").and_then(Json::as_object) else {
            return if health_error.is_some() {
                Self::Reported { decided_today: None, would_act_today: None, health_error }
            } else {
                Self::Unreadable
            };
        };
        let sum = |name: &str| {
            classes
                .values()
                .try_fold(0u64, |total, class| class.get(name).and_then(Json::as_u64).map(|n| total.saturating_add(n)))
        };
        Self::Reported { decided_today: sum("decided_today"), would_act_today: sum("would_act_today"), health_error }
    }
}

/// The daily brief's writer, as the health record reports it (`brief.writer`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct BriefWriter {
    /// The newest day it wrote, `YYYY-MM-DD`.
    pub last_day: Option<String>,
    /// Failed attempts since the manager started.
    pub failures: Option<u64>,
    /// Last error code.
    pub last_error: Option<String>,
    /// `last_error` was present as null (no error) or as text: otherwise it is not reported.
    pub last_error_read: bool,
    /// Days not written again because the stored brief was more complete (`rejected_rewrites`).
    pub rejected_rewrites: Option<u64>,
    /// Tries to improve yesterday's stored brief (`improve`), when the manager sends them.
    pub improve: Option<BriefImprove>,
}

/// The writer's tries to improve yesterday's stored brief (`brief.writer.improve`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct BriefImprove {
    /// Tries made for `tries_for_day`.
    pub tries_today: Option<u64>,
    /// The day those tries were for, `YYYY-MM-DD`.
    pub tries_for_day: Option<String>,
    /// Stored briefs replaced by a more complete one since the manager started.
    pub improved_since_start: Option<u64>,
    /// The last day so improved, `YYYY-MM-DD`.
    pub last_improved_day: Option<String>,
    /// `last_improved_day` was present as null: no day improved yet (absent or unreadable is not
    /// reported).
    pub none_improved: bool,
    /// The kept tries could not be read (a code), when so.
    pub state_error: Option<String>,
}

impl BriefWriter {
    fn from_health(health: &Json) -> Option<Self> {
        let w = health.get("brief")?.get("writer")?.as_object()?;
        Some(BriefWriter {
            last_day: text_of(w.get("last_day")).filter(|d| is_day(d)),
            failures: u64_of(w.get("failures")),
            last_error: text_of(w.get("last_error")),
            last_error_read: matches!(w.get("last_error"), Some(Json::Null | Json::String(_))),
            rejected_rewrites: u64_of(w.get("rejected_rewrites")),
            improve: w.get("improve").and_then(Json::as_object).map(|i| BriefImprove {
                tries_today: u64_of(i.get("tries_today")),
                tries_for_day: text_of(i.get("tries_for_day")).filter(|d| is_day(d)),
                improved_since_start: u64_of(i.get("improved_since_start")),
                last_improved_day: text_of(i.get("last_improved_day")).filter(|d| is_day(d)),
                none_improved: i.get("last_improved_day").is_some_and(Json::is_null),
                state_error: text_of(i.get("state_error")),
            }),
        })
    }
}

/// `YYYY-MM-DD`, digits only.
fn is_day(text: &str) -> bool {
    let b = text.as_bytes();
    b.len() == 10 && b.iter().enumerate().all(|(i, c)| if i == 4 || i == 7 { *c == b'-' } else { c.is_ascii_digit() })
}

/// Whether `text` is a real day written `YYYY-MM-DD`, from 1970 on.
pub fn is_calendar_day(text: &str) -> bool {
    let part = |range: std::ops::Range<usize>| text.get(range).and_then(|p| p.parse::<u16>().ok());
    let (true, Some(year), Some(month), Some(day)) = (is_day(text), part(0..4), part(5..7), part(8..10)) else {
        return false;
    };
    let month = u8::try_from(month).ok().and_then(|m| time::Month::try_from(m).ok());
    let (Some(month), Ok(day)) = (month, u8::try_from(day)) else { return false };
    year >= 1970 && time::Date::from_calendar_date(i32::from(year), month, day).is_ok()
}

/// The most days of briefs listed: as many as the manager keeps.
pub const MAX_BRIEF_DAYS: usize = 90;

/// Kinds the daily brief counts under "needs a person", in its order, with the page's words for
/// one and for several. The same kinds as `spudd`'s `daily_brief::NEED_KINDS`.
pub const BRIEF_NEED_KINDS: [(&str, &str, &str); 8] = [
    ("high_cases", "high or critical case nothing would close", "high or critical cases nothing would close"),
    ("silent_devices", "sensor silent or never heard from", "sensors silent or never heard from"),
    ("failing_sources", "sensor with a failing source", "sensors with a failing source"),
    ("stores_filling", "store past its warning mark", "stores past their warning mark"),
    ("steps_failing", "housekeeping step failing", "housekeeping steps failing"),
    ("announcement_mismatches", "announced change that did not match", "announced changes that did not match"),
    ("lasting_errors", "error that lasted more than one check", "errors that lasted more than one check"),
    ("stall_messages", "stall checker message", "stall checker messages"),
];

/// The schema of the daily brief this console reads.
pub const BRIEF_SCHEMA: &str = "spudguard.daily-brief.v1";

/// What the console reads from one daily brief.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Brief {
    /// The UTC day it covers, `YYYY-MM-DD`.
    pub day: String,
    /// The same day, in whole days since 1970-01-01.
    pub day_number: u64,
    /// "Needs a person" per kind in [`BRIEF_NEED_KINDS`] order: `None` when the brief could not
    /// count that kind. Kinds the brief does not carry are left out.
    pub needs: Vec<(&'static str, Option<u64>)>,
    /// Machines the brief names for a kind (site names), for the kinds that name them.
    pub machines: Vec<(&'static str, Vec<String>)>,
    /// The brief says it could count every kind it reads itself.
    pub complete: Option<bool>,
    /// Kinds of [`BRIEF_NEED_KINDS`] (but `stall_messages`, which the brief's own completeness
    /// leaves out) the brief does not carry: it is then incomplete in itself.
    pub missing_kinds: Vec<&'static str>,
    /// Cases the closing step decided that day.
    pub closing_decided: Option<u64>,
}

/// Machine names a brief kind may list, read leniently and bounded.
const MAX_BRIEF_MACHINES: usize = 10;

impl Brief {
    /// Read a brief. A document of another schema, or without a day, is refused with a code.
    pub fn from_json(brief: &Json) -> Result<Self, &'static str> {
        if brief.get("schema").and_then(Json::as_str) != Some(BRIEF_SCHEMA) {
            return Err("brief_schema");
        }
        let day = text_of(brief.get("day")).filter(|d| is_day(d)).ok_or("brief_day")?;
        let day_number = u64_of(brief.get("day_number")).ok_or("brief_day")?;
        let needs_member = brief.get("needs_a_person").and_then(Json::as_object).ok_or("brief_needs")?;
        let mut needs = Vec::new();
        let mut machines = Vec::new();
        for (kind, _, _) in BRIEF_NEED_KINDS {
            let Some(entry) = needs_member.get(kind) else { continue };
            needs.push((kind, u64_of(entry.get("count"))));
            let names: Vec<String> = match kind {
                "silent_devices" => ["silent", "never_delivered"]
                    .iter()
                    .flat_map(|k| entry.get(*k).and_then(Json::as_array).into_iter().flatten())
                    .filter_map(Json::as_str)
                    .map(str::to_owned)
                    .collect(),
                "failing_sources" => entry
                    .get("devices")
                    .and_then(Json::as_array)
                    .into_iter()
                    .flatten()
                    .filter_map(|d| d.get("machine").and_then(Json::as_str))
                    .map(str::to_owned)
                    .collect(),
                _ => Vec::new(),
            };
            let mut names = names;
            names.dedup();
            names.truncate(MAX_BRIEF_MACHINES);
            if !names.is_empty() {
                machines.push((kind, names));
            }
        }
        Ok(Brief {
            day,
            day_number,
            needs,
            machines,
            complete: needs_member.get("complete").and_then(Json::as_bool),
            missing_kinds: BRIEF_NEED_KINDS
                .iter()
                .filter(|(k, _, _)| *k != "stall_messages" && !needs_member.get(*k).is_some_and(Json::is_object))
                .map(|(k, _, _)| *k)
                .collect(),
            closing_decided: u64_of(
                brief.get("deciding_without_a_person").and_then(|d| d.get("closing")).and_then(|c| c.get("decided")),
            ),
        })
    }
}

/// What the manager reported about itself. Fields it did not report stay `None`.
#[derive(Clone, Debug, PartialEq)]
pub struct Overview {
    /// When the record was written (manager clock).
    pub generated_at: Option<f64>,
    /// `health_shortened.row_looks_cut`: the record's shortening took the evidence about rows
    /// that are not cases out ([`crate::looks::ROW_LOOKS_CUT`]).
    pub row_looks_cut: bool,
    /// Age and staleness.
    pub freshness: Freshness,
    /// `mode` as reported.
    pub mode: Option<String>,
    /// Publication switch as reported (`none` is off).
    pub publication: Option<String>,
    /// Model switch as reported (`none` is off).
    pub model: Option<String>,
    /// Enforcement switch as reported (`none` is off).
    pub execution: Option<String>,
    /// Offset in the alert file.
    pub source_offset: Option<u64>,
    /// Bytes behind the end of the alert file. `None` while a replaced file is being finished.
    pub bytes_behind: Option<u64>,
    /// Finishing a replaced file first.
    pub finishing_replaced_file: Option<bool>,
    /// Follower counters for the alert file.
    pub counters: Vec<(String, u64)>,
    /// Hot cases.
    pub hot_cases: Option<u64>,
    /// Hot cases by state.
    pub hot_by_state: Vec<(String, u64)>,
    /// Hot queue capacity.
    pub hot_capacity: Option<u64>,
    /// Hot queue bytes.
    pub hot_bytes: Option<u64>,
    /// Hot hold, seconds.
    pub hot_hold_seconds: Option<u64>,
    /// Polls that paused.
    pub paused_polls: Option<u64>,
    /// Times the store was waited for.
    pub store_waits: Option<u64>,
    /// A batch is held in memory waiting for the store.
    pub holding_batch: Option<bool>,
    /// Records skipped after a long wait.
    pub skipped_after_wait: Option<u64>,
    /// Last error code.
    pub last_error: Option<String>,
    /// Last failed upkeep step.
    pub last_upkeep_error: Option<String>,
    /// `last_upkeep_error` is present as null or text (the manager always writes it): otherwise
    /// whether a housekeeping step failed is not known.
    pub upkeep_known: bool,
    /// Upkeep passes with a failed step.
    pub upkeep_failures: Option<u64>,
    /// Cold storage: cases waiting to be sealed.
    pub cold_waiting: Option<u64>,
    /// Cold storage: archive file bytes.
    pub cold_archive_bytes: Option<u64>,
    /// Cold storage: sealed parts.
    pub sealed_parts: Option<u64>,
    /// Cold storage: part limit.
    pub part_limit: Option<u64>,
    /// Cold storage: sealed cases.
    pub sealed_records: Option<u64>,
    /// Cold storage: sealed bytes.
    pub sealed_bytes: Option<u64>,
    /// Notifications sent since start.
    pub notifications_sent: Option<u64>,
    /// Notifications that failed since start.
    pub notifications_failed: Option<u64>,
    /// Batches recorded but never sent.
    pub would_notify_batches: Option<u64>,
    /// Outbox rows by state.
    pub notifications_by_state: Vec<(String, u64)>,
    /// Extra inputs.
    pub feeds: Vec<FeedView>,
    /// The `feeds` member was there and of its shape: an empty list is then really empty. False
    /// when it is missing or malformed, so no input may be taken as fine.
    pub feeds_read: bool,
    /// `freshness.inputs`, the second list of the configured inputs (name and status word):
    /// `None` when `freshness` is absent (an older manager), `Some(None)` when the list is there
    /// but not an object of words.
    pub freshness_inputs: Option<Option<Vec<(String, String)>>>,
    /// The deciding step that makes cases from stored agent records.
    pub agent_cases: AgentCasesReading,
    /// The agents input's named devices and the agent's own health.
    pub agent_devices: AgentDevicesReading,
    /// Keeping old agent records: sealed parts, expiry and the archive.
    pub agent_ageing: AgentAgeingReading,
    /// Closing cases by class, in shadow.
    pub closing: ClosingReading,
    /// Detection coverage gaps counted.
    pub coverage_gaps: Option<u64>,
    /// The model reviewer (`review`).
    pub review: ReviewReading,
    /// The front line (`review_front`).
    pub front: crate::front_line::FrontLineReading,
    /// Line 3, the big model (`review_action`); `None` without it.
    pub action: Option<crate::action_round::RoundsToday>,
    /// Shadow actions (`actions`).
    pub actions: ActionsReading,
    /// The daily brief's writer (`brief.writer`).
    pub brief_writer: Option<BriefWriter>,
    /// The daily sample for a person to check (`closing.samples`).
    pub samples: crate::checks_reading::SampleReading,
    /// Checks by a person counted with who gave them (`checks`).
    pub checks: crate::checks_reading::ChecksReading,
    /// Whether the owner's answers count (`owner_checks.counted`).
    pub counting: crate::checks_reading::Counting,
    /// Disk, backup, inputs waiting, standing back, caps and coverage.
    pub notes: crate::manager_notes::HealthNotes,
    /// The sensors' black boxes (`feeds.agents.blackbox_storage` and beside it).
    pub blackbox: crate::blackbox::BlackboxReading,
    /// Offline threat intelligence summary (`intel` of health.json); `None` when absent.
    pub intel: Option<IntelOverview>,
}

/// Summary of the manager's `intel` health section (offline threat briefs & IP/CIDR threat lists).
/// Parses the manager's real `FeedState` vocabulary (`fresh`, `stale`, `expired`, `missing`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct IntelOverview {
    /// Configured `ip-list*` bundles currently `fresh`.
    pub ip_lists_fresh: u64,
    /// Configured `ip-list*` bundles currently `stale`.
    pub ip_lists_stale: u64,
    /// Configured `ip-list*` bundles currently `expired`.
    pub ip_lists_expired: u64,
    /// Configured `ip-list*` bundles currently `missing`.
    pub ip_lists_missing: u64,
    /// Total bidirectional IP-list matches observed since start, if reported.
    pub ip_matches_total: Option<u64>,
    /// Number of configured intel bundles refused at the last reload check.
    pub refused_count: u64,
}

impl IntelOverview {
    /// Total configured `ip-list*` feeds reported across all states.
    pub fn ip_lists_total(&self) -> u64 {
        self.ip_lists_fresh
            .saturating_add(self.ip_lists_stale)
            .saturating_add(self.ip_lists_expired)
            .saturating_add(self.ip_lists_missing)
    }

    fn from_health(health: &Json) -> Option<Self> {
        let obj = health.get("intel")?.as_object()?;
        let (mut fresh, mut stale, mut expired, mut missing) = (0u64, 0u64, 0u64, 0u64);
        if let Some(feeds) = obj.get("feeds").and_then(Json::as_object) {
            for (k, v) in feeds.iter().take(MAX_ENTRIES) {
                if !k.starts_with("ip-list") {
                    continue;
                }
                match v.get("state").and_then(Json::as_str) {
                    Some("fresh") => fresh = fresh.saturating_add(1),
                    Some("stale") => stale = stale.saturating_add(1),
                    Some("expired") => expired = expired.saturating_add(1),
                    Some("missing") => missing = missing.saturating_add(1),
                    _ => {}
                }
            }
        }
        let ip_matches_total = u64_of(obj.get("ip_matches_total"));
        let refused_count = obj.get("refused").and_then(Json::as_object).map(|r| r.len() as u64).unwrap_or(0);
        Some(Self {
            ip_lists_fresh: fresh,
            ip_lists_stale: stale,
            ip_lists_expired: expired,
            ip_lists_missing: missing,
            ip_matches_total,
            refused_count,
        })
    }
}

fn u64_of(v: Option<&Json>) -> Option<u64> {
    v.and_then(Json::as_u64)
}

fn text_of(v: Option<&Json>) -> Option<String> {
    v.and_then(Json::as_str).map(str::to_owned)
}

/// A non-negative, finite number, as reported. A negative or non-number stays unknown.
fn f64_of(v: Option<&Json>) -> Option<f64> {
    v.and_then(Json::as_f64).filter(|n| n.is_finite() && *n >= 0.0)
}

/// A SHA-256 digest as 64 hex digits, lowercased. Anything else stays unknown.
pub(crate) fn sha256_of(v: Option<&Json>) -> Option<String> {
    v.and_then(Json::as_str)
        .filter(|s| s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit()))
        .map(str::to_ascii_lowercase)
}

/// An RFC 3339 time as seconds since 1970. A time that cannot be read, or one before 1970, stays
/// unknown.
pub(crate) fn rfc3339_of(v: Option<&Json>) -> Option<f64> {
    let text = v.and_then(Json::as_str).filter(|s| s.len() <= 40)?;
    let t = time::OffsetDateTime::parse(text, &time::format_description::well_known::Rfc3339).ok()?;
    let secs = t.unix_timestamp() as f64 + f64::from(t.nanosecond()) / 1e9;
    (secs >= 0.0).then_some(secs)
}

fn counts_of(v: Option<&Json>) -> Vec<(String, u64)> {
    let mut out: Vec<(String, u64)> = v
        .and_then(Json::as_object)
        .into_iter()
        .flatten()
        .filter_map(|(k, n)| n.as_u64().map(|n| (k.clone(), n)))
        .collect();
    out.sort();
    out
}

/// Most extra inputs and counters read from one record.
const MAX_ENTRIES: usize = 64;

/// Most outcome and evidence-only code rows read from one record.
pub const MAX_AGENT_COUNTS: usize = 16;

/// Counts from one object of the deciding step's report, sorted by name and bounded.
///
/// `None` when the member is absent, or is not an object of whole counts: a malformed member is
/// shown as unknown, never as zero and never as the counts that happen to parse.
fn agent_counts(v: Option<&Json>) -> Option<Vec<(String, u64)>> {
    counts_map(v, MAX_AGENT_COUNTS)
}

/// Counts from one object, sorted by name and bounded. `None` when the member is not an object of
/// whole counts, so a malformed member is shown as unknown rather than as the rows that parse.
fn counts_map(v: Option<&Json>, max: usize) -> Option<Vec<(String, u64)>> {
    let object = v?.as_object()?;
    let mut out = Vec::with_capacity(object.len().min(max));
    for (name, count) in object {
        out.push((name.clone(), count.as_u64()?));
    }
    out.sort();
    out.truncate(max);
    Some(out)
}

impl Overview {
    /// Read a health record. Unknown fields are ignored; missing or oddly typed fields stay
    /// unknown. A record with no usable `generated_at`, or one ahead of `now`, is not live.
    pub fn from_health(health: &Json, now: f64) -> Self {
        let generated_at = health.get("generated_at").and_then(Json::as_f64).filter(|t| t.is_finite());
        let freshness = match generated_at.map(|t| now - t) {
            Some(age) if (-5.0..=STALE_AFTER_SECONDS).contains(&age) => Freshness::Fresh { age: age.max(0.0) },
            Some(age) if age > STALE_AFTER_SECONDS => Freshness::Stale { age },
            _ => Freshness::Unknown,
        };
        let source = health.get("source");
        let cold = health.get("cold");
        let notifications = health.get("notifications");
        let feeds = health
            .get("feeds")
            .and_then(Json::as_object)
            .into_iter()
            .flatten()
            .take(MAX_ENTRIES)
            .map(|(name, f)| FeedView {
                name: name.clone(),
                state: text_of(f.get("state")),
                bytes_behind: u64_of(f.get("bytes_behind")),
                lines_read: u64_of(f.get("lines_read")),
                admitted: u64_of(f.get("admitted")),
                rejected: counts_of(f.get("rejected")).into_iter().take(MAX_ENTRIES).collect(),
                paused_polls: u64_of(f.get("paused_polls")),
                pause_reason: text_of(f.get("pause_reason")),
                last_error: text_of(f.get("last_error")),
                gaps: u64_of(f.get("gaps")),
                file_age_seconds: f
                    .get("file_age_seconds")
                    .or_else(|| f.get("age_seconds"))
                    .and_then(Json::as_f64)
                    .filter(|v| v.is_finite() && *v >= 0.0),
                stale_after_seconds: u64_of(f.get("stale_after_seconds")),
                receiver_heard_seconds: u64_of(f.get("receiver_heard_seconds")),
                last_error_malformed: f.get("last_error").is_some_and(|e| !e.is_null() && !e.is_string()),
                last_error_present: f.get("last_error").is_some(),
                stale_flag: f.get("stale").and_then(Json::as_bool),
                stale_malformed: f.get("stale").is_some_and(|v| !v.is_boolean()),
                sensor_state: f.get("sensor_status").and_then(|s| text_of(s.get("state"))),
                sensor_age_seconds: f.get("sensor_status").and_then(|s| u64_of(s.get("age_seconds"))),
                alerts_admitted: u64_of(f.get("alerts_admitted")),
                alerts_refused: u64_of(f.get("alerts_refused")),
                alerts_dropped_overflow: u64_of(f.get("alerts_dropped_overflow")),
                last_alert_error: text_of(f.get("last_alert_error")),
            })
            .collect();
        Overview {
            generated_at,
            row_looks_cut: health
                .get("health_shortened")
                .and_then(|h| h.get(crate::looks::ROW_LOOKS_CUT))
                .is_some_and(|v| v.as_bool() != Some(false)),
            freshness,
            mode: text_of(health.get("mode")),
            publication: text_of(health.get("publication")),
            model: text_of(health.get("model")),
            execution: text_of(health.get("execution")),
            source_offset: u64_of(source.and_then(|s| s.get("offset"))),
            bytes_behind: u64_of(source.and_then(|s| s.get("bytes_behind"))),
            finishing_replaced_file: source.and_then(|s| s.get("finishing_replaced_file")).and_then(Json::as_bool),
            counters: counts_of(health.get("counters")).into_iter().take(MAX_ENTRIES).collect(),
            hot_by_state: counts_of(health.get("hot_cases")).into_iter().take(MAX_ENTRIES).collect(),
            // The manager reports hot cases by state; a plain number is accepted too.
            hot_cases: u64_of(health.get("hot_cases")).or_else(|| {
                health
                    .get("hot_cases")
                    .and_then(Json::as_object)
                    .map(|o| crate::logic::total_of(o.values().filter_map(Json::as_u64)))
            }),
            hot_capacity: u64_of(health.get("hot_capacity_events")),
            hot_bytes: u64_of(health.get("hot_bytes")),
            hot_hold_seconds: u64_of(health.get("hot_hold_seconds")),
            paused_polls: u64_of(health.get("paused_polls")),
            store_waits: u64_of(health.get("store_waits")),
            holding_batch: health.get("holding_batch").and_then(Json::as_bool),
            skipped_after_wait: u64_of(health.get("skipped_after_wait")),
            last_error: text_of(health.get("last_error")),
            last_upkeep_error: text_of(health.get("last_upkeep_error")),
            upkeep_known: matches!(health.get("last_upkeep_error"), Some(Json::Null | Json::String(_))),
            upkeep_failures: u64_of(health.get("upkeep_failures")),
            cold_waiting: u64_of(cold.and_then(|c| c.get("waiting_records"))),
            cold_archive_bytes: u64_of(cold.and_then(|c| c.get("archive_file_bytes"))),
            sealed_parts: u64_of(cold.and_then(|c| c.get("sealed_parts"))),
            part_limit: u64_of(cold.and_then(|c| c.get("part_limit"))),
            sealed_records: u64_of(cold.and_then(|c| c.get("sealed_records"))),
            sealed_bytes: u64_of(cold.and_then(|c| c.get("sealed_bytes"))),
            notifications_sent: u64_of(notifications.and_then(|n| n.get("sent"))),
            notifications_failed: u64_of(notifications.and_then(|n| n.get("failed"))),
            would_notify_batches: u64_of(notifications.and_then(|n| n.get("would_notify_batches_since_start"))),
            notifications_by_state: counts_of(notifications.and_then(|n| n.get("by_state")))
                .into_iter()
                .take(MAX_ENTRIES)
                .collect(),
            feeds,
            feeds_read: health.get("feeds").and_then(Json::as_object).is_some(),
            freshness_inputs: health.get("freshness").map(|f| {
                f.get("inputs").and_then(Json::as_object).and_then(|m| {
                    m.iter()
                        .take(MAX_ENTRIES)
                        .map(|(k, v)| Some((k.clone(), v.as_str()?.to_owned())))
                        .collect::<Option<Vec<_>>>()
                })
            }),
            agent_cases: AgentCasesReading::from_health(health),
            agent_devices: AgentDevicesReading::from_health(health),
            agent_ageing: AgentAgeingReading::from_health(health),
            closing: ClosingReading::from_health(health),
            coverage_gaps: u64_of(health.get("coverage_gaps")),
            review: ReviewReading::from_health(health),
            front: crate::front_line::FrontLineReading::from_health(health),
            action: crate::action_round::RoundsToday::from_health(health),
            actions: ActionsReading::from_health(health),
            brief_writer: BriefWriter::from_health(health),
            samples: crate::checks_reading::SampleReading::from_health(health),
            checks: crate::checks_reading::ChecksReading::from_health(health),
            counting: crate::checks_reading::Counting::from_health(health),
            notes: crate::manager_notes::HealthNotes::from_health(health),
            blackbox: crate::blackbox::BlackboxReading::from_health(health),
            intel: IntelOverview::from_health(health),
        }
    }

    /// True only for a record written recently enough to describe the manager now.
    pub fn is_live(&self) -> bool {
        matches!(self.freshness, Freshness::Fresh { .. })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn a_reader_query_links_to_its_store_and_choices() {
        let q = LiveCaseQuery {
            store: CaseStore::Sealed,
            state: Some("incomplete"),
            severity: Some("high"),
            input: Some("unifi"),
            page: 3,
            ..LiveCaseQuery::default()
        };
        assert_eq!(q.href(), "/case-list?store=sealed&state=incomplete&severity=high&input=unifi&page=3");
        assert_eq!((q.offset(), q.filters()), (40, 3));
        // The case list reads every link a reader query writes.
        let back = crate::case_list::ListQuery::parse(q.href().split_once('?').map(|(_, x)| x));
        assert_eq!(back.reader_query(3), q);
    }

    #[test]
    fn notification_query_takes_a_code_and_a_page() {
        let q = LiveNotificationQuery::parse("state=held_stale&page=2").unwrap();
        assert_eq!((q.state.as_deref(), q.page, q.offset()), (Some("held_stale"), 2, 20));
        assert!(LiveNotificationQuery::parse("state=a'b").is_err());
        assert!(LiveNotificationQuery::parse("store=hot").is_err());
    }

    #[test]
    fn health_older_than_three_minutes_is_stale_and_a_missing_time_is_not_live() {
        let health = json!({"generated_at": 1000.0, "mode": "shadow_live", "unknown_future_field": {"a": [1, 2]}});
        assert_eq!(Overview::from_health(&health, 1100.0).freshness, Freshness::Fresh { age: 100.0 });
        assert!(Overview::from_health(&health, 1100.0).is_live());
        assert_eq!(
            Overview::from_health(&health, 1000.0 + STALE_AFTER_SECONDS).freshness,
            Freshness::Fresh { age: 180.0 }
        );
        assert!(matches!(Overview::from_health(&health, 1181.0).freshness, Freshness::Stale { .. }));
        assert_eq!(Overview::from_health(&health, 900.0).freshness, Freshness::Unknown);
        assert_eq!(Overview::from_health(&json!({}), 1.0).freshness, Freshness::Unknown);
        assert!(!Overview::from_health(&json!({"generated_at": "now"}), 1.0).is_live());
    }

    #[test]
    fn health_fields_are_read_leniently() {
        let health = json!({
            "generated_at": 50.0, "publication": "none", "model": "none", "execution": "none",
            "source": {"offset": 10, "bytes_behind": null, "finishing_replaced_file": true},
            "counters": {"lines": 5, "admitted": 2, "odd": "x"},
            "hot_cases": {"pending": 2, "incomplete": 3}, "store_waits": 4, "holding_batch": true,
            "cold": {"waiting_records": 7, "sealed_parts": 1, "part_limit": 128},
            "notifications": {"sent": 0, "by_state": {"pending": 1}},
            "feeds": {"unifi": {"state": "following", "bytes_behind": 3, "rejected": {"bad": 2, "worse": 1}, "future": 1}},
        });
        let o = Overview::from_health(&health, 60.0);
        assert_eq!(o.bytes_behind, None);
        assert_eq!(o.finishing_replaced_file, Some(true));
        assert_eq!(o.counters, vec![("admitted".into(), 2), ("lines".into(), 5)]);
        assert_eq!(o.hot_cases, Some(5));
        assert_eq!(
            (o.store_waits, o.holding_batch, o.cold_waiting, o.part_limit),
            (Some(4), Some(true), Some(7), Some(128))
        );
        assert_eq!(o.notifications_by_state, vec![("pending".into(), 1)]);
        assert_eq!(o.feeds.len(), 1);
        assert_eq!(o.feeds.first().map(FeedView::rejected_total), Some(3));
    }

    /// Wave 18D: the builds check for overflow, so a plain sum of these would end every live page.
    #[test]
    fn absurd_counts_in_a_health_record_are_added_without_overflow() {
        let health = json!({"generated_at": 50.0, "hot_cases": {"pending": u64::MAX, "incomplete": 1},
            "feeds": {"unifi": {"state": "following", "rejected": {"bad": u64::MAX, "worse": 1}}}});
        let o = Overview::from_health(&health, 60.0);
        assert_eq!(o.hot_cases, Some(u64::MAX));
        assert_eq!(o.feeds.first().map(FeedView::rejected_total), Some(u64::MAX));
    }

    #[test]
    fn inputs_are_named_from_the_stored_format() {
        assert_eq!(input_of_format(Some("unifi-cef-v1")), "unifi");
        assert_eq!(input_of_format(Some("truenas-audit-v1")), "truenas");
        assert_eq!(input_of_format(Some("wazuh-alert")), "alerts");
        assert_eq!(input_of_format(None), "alerts");
    }

    #[test]
    fn agent_cases_are_read_leniently_but_never_guessed() {
        let health = json!({"agent_cases": {
            "mode": "on", "position": 12, "stored_through": 15, "undecided": 3, "decided": 9,
            "outcomes": {"no_match": 7, "case": 2},
            "evidence_only_codes": {"unparsed": 4, "other": 1},
            "unmapped_devices": 1, "unmapped_records": 5, "late_records": 2, "ahead_records": 0,
            "admission": {"pending": 1, "admitted": 1, "duplicates": 3, "refused": 0},
            "holding": true, "hold_reason": "decisions_unsaved", "holds_since_start": 4,
            "last_error": "agent_store_busy", "session_state": "loaded", "clock": 940, "detection_state": {},
        }});
        let AgentCasesReading::Reported(c) = AgentCasesReading::from_health(&health) else {
            panic!("the report should read");
        };
        assert_eq!(c.mode, AgentCasesMode::On);
        assert_eq!((c.undecided, c.decided), (Some(3), Some(9)));
        assert_eq!(c.outcomes, Some(vec![("case".into(), 2), ("no_match".into(), 7)]));
        assert_eq!(c.codes, Some(vec![("other".into(), 1), ("unparsed".into(), 4)]));
        assert_eq!((c.unmapped_devices, c.unmapped_records), (Some(1), Some(5)));
        assert_eq!((c.late_records, c.ahead_records), (Some(2), Some(0)));
        assert_eq!(
            c.admission,
            AgentAdmission { pending: Some(1), admitted: Some(1), duplicates: Some(3), refused: Some(0) }
        );
        assert_eq!((c.holding, c.hold_reason.as_deref()), (Some(true), Some("decisions_unsaved")));
        assert_eq!((c.holds_since_start, c.last_error.as_deref()), (Some(4), Some("agent_store_busy")));

        // Absent, and the same member written as null, are both "an older manager".
        assert_eq!(AgentCasesReading::from_health(&json!({})), AgentCasesReading::Absent);
        assert_eq!(AgentCasesReading::from_health(&json!({"agent_cases": null})), AgentCasesReading::Absent);

        // Off carries only the switch.
        let off_record = json!({"agent_cases": {"mode": "off"}});
        let AgentCasesReading::Reported(off) = AgentCasesReading::from_health(&off_record) else {
            panic!("off should read");
        };
        assert_eq!(off.mode, AgentCasesMode::Off);
        assert_eq!((off.undecided, off.decided, off.holding, off.last_error), (None, None, None, None));
    }

    #[test]
    fn a_malformed_agent_cases_member_is_unreadable_not_zero() {
        // A string where an object belongs, a switch this build does not know, a switch that is
        // not text, and a member with nothing in it.
        for bad in [
            json!({"agent_cases": "on"}),
            json!({"agent_cases": {"mode": "sometimes"}}),
            json!({"agent_cases": {"mode": 3}}),
            json!({"agent_cases": {}}),
        ] {
            assert_eq!(AgentCasesReading::from_health(&bad), AgentCasesReading::Unreadable, "{bad}");
        }

        let AgentCasesReading::Reported(c) = AgentCasesReading::from_health(&json!({"agent_cases": {
            "mode": "shadow", "undecided": -1, "decided": 1e30, "unmapped_devices": "two",
            "holding": "yes", "hold_reason": 7, "last_error": false, "admission": 4,
        }})) else {
            panic!("a report with bad members still reads");
        };
        // Every bad member stays unknown; a number that cannot be a count is never a count.
        assert_eq!((c.undecided, c.decided, c.unmapped_devices), (None, None, None));
        assert_eq!((c.holding, c.hold_reason, c.last_error), (None, None, None));
        assert_eq!(c.admission, AgentAdmission::default());
        assert_eq!((c.outcomes, c.codes), (None, None));

        // One bad count makes the whole object unreadable instead of silently dropping a row.
        let bad_count = json!({"agent_cases": {"mode": "on", "outcomes": {"case": 2, "no_match": -1}}});
        let AgentCasesReading::Reported(c) = AgentCasesReading::from_health(&bad_count) else {
            panic!("the report should read");
        };
        assert_eq!(c.outcomes, None);
        let not_an_object = json!({"agent_cases": {"mode": "on", "outcomes": "lots"}});
        let AgentCasesReading::Reported(c) = AgentCasesReading::from_health(&not_an_object) else {
            panic!("the report should read");
        };
        assert_eq!(c.outcomes, None);
    }

    #[test]
    fn agent_case_counts_are_sorted_and_bounded() {
        let many: serde_json::Map<String, Json> = (0..40).map(|i| (format!("o{i:02}"), json!(i))).collect();
        let AgentCasesReading::Reported(c) =
            AgentCasesReading::from_health(&json!({"agent_cases": {"mode": "shadow", "outcomes": many}}))
        else {
            panic!("the report should read");
        };
        let rows = c.outcomes.unwrap_or_default();
        assert_eq!(rows.len(), MAX_AGENT_COUNTS);
        assert_eq!(rows.first(), Some(&("o00".to_owned(), 0)));
        assert_eq!(rows.last(), Some(&("o15".to_owned(), 15)));
    }

    #[test]
    fn event_time_and_native_are_read_leniently_but_never_guessed() {
        let health = json!({"agent_cases": {
            "mode": "shadow", "forced_records": 2,
            "event_time": {
                "reorder_seconds": 30, "held": 4, "read_through": 90, "decided_beyond_position": 1,
                "late_events": 1, "forced_releases": 2, "asset_evictions": 3, "ahead_events": 5,
                "ignored_results": 6, "engine_errors": 7,
            },
            "native": {"findings": 120, "named": 3, "errors": 0},
        }});
        let AgentCasesReading::Reported(c) = AgentCasesReading::from_health(&health) else {
            panic!("the report should read");
        };
        assert_eq!(c.forced_records, Some(2));
        let AgentEventTimeReading::Reported(e) = &c.event_time else { panic!("event time should read") };
        assert_eq!(e.reorder_seconds, Some(30));
        assert_eq!((e.held, e.read_through, e.decided_beyond_position), (Some(4), Some(90), Some(1)));
        assert_eq!((e.late_events, e.forced_releases, e.asset_evictions), (Some(1), Some(2), Some(3)));
        assert_eq!((e.ahead_events, e.ignored_results, e.engine_errors), (Some(5), Some(6), Some(7)));
        let AgentNativeReading::Reported(n) = &c.native else { panic!("the second rule set should read") };
        assert_eq!((n.findings, n.named, n.errors), (Some(120), Some(3), Some(0)));

        // Absent, and the same member written as null, are both "an older manager".
        let AgentCasesReading::Reported(c) =
            AgentCasesReading::from_health(&json!({"agent_cases": {"mode": "on", "event_time": null}}))
        else {
            panic!("the report should read");
        };
        assert_eq!(c.event_time, AgentEventTimeReading::Absent);
        assert_eq!(c.native, AgentNativeReading::Absent);
        assert_eq!(c.forced_records, None);

        // A report that is not an object is not available, never zero.
        let AgentCasesReading::Reported(c) =
            AgentCasesReading::from_health(&json!({"agent_cases": {"mode": "on", "event_time": "soon", "native": 5}}))
        else {
            panic!("the report should read");
        };
        assert_eq!(c.event_time, AgentEventTimeReading::Unreadable);
        assert_eq!(c.native, AgentNativeReading::Unreadable);

        // A member of the wrong type, a negative count and one too large to be a count stay unknown.
        let AgentCasesReading::Reported(c) = AgentCasesReading::from_health(&json!({"agent_cases": {
            "mode": "on", "native": {"findings": -1, "named": "3", "errors": 1e30},
        }})) else {
            panic!("the report should read");
        };
        let AgentNativeReading::Reported(n) = &c.native else { panic!("the second rule set should read") };
        assert_eq!((n.findings, n.named, n.errors), (None, None, None));
    }

    #[test]
    fn closing_is_read_leniently_but_never_guessed() {
        let health = json!({"closing": {
            "mode": "shadow", "day": 20387, "unknown_future_member": {"a": [1, 2]},
            "classes": {
                "unreviewed_after_a_day": {"stored_mode": "shadow", "since_day": 20380, "mode_in_force": "shadow", "would_close_today": 2,
                    "progress": {"days_in_mode": 3, "would_close": 3, "disputed": 0, "agreed": 1,
                                 "days_needed": 14, "would_close_needed": 497, "agreed_needed": 2, "counts_met": false}},
                "site_binding": {"stored_mode": "shadow", "since_day": 20380, "mode_in_force": "shadow", "would_close_today": 1,
                    "progress": {"days_in_mode": 20, "would_close": 900, "disputed": 0, "agreed": 9,
                                 "days_needed": 0, "would_close_needed": 0, "agreed_needed": 0, "counts_met": true}},
                "brand_new_class": {"stored_mode": "off", "would_close_today": 0},
            },
            "decided_today": 3, "stays_open_no_class_today": 4, "unreviewed_not_old_enough_today": 5,
            "never_holds_today": {"never_first_appearance": 2, "unknown_kind": 1},
            "not_decided_today": {"severity_missing": 1, "unknown_reason": 2},
            "first_appearances_today": 1,
            "first_seen": {"pairs": 12, "bound": 4096, "evicted_today": 3},
            "deferred": {"waiting": 7, "due_now": 2, "put_today": 3, "decided_today": 3, "dropped_today": 1, "errors_today": 0},
            "ledger_bytes": 8192, "go_live_min_would_close": 500,
            "errors": 1, "last_error": "closing_savepoint", "skipped_paused": 2, "refused_live": 1,
        }});
        let ClosingReading::Reported(c) = ClosingReading::from_health(&health) else {
            panic!("the report should read");
        };
        assert_eq!(c.mode, ClosingMode::Shadow);
        assert_eq!((c.day, c.decided_today), (Some(20387), Some(3)));
        assert_eq!((c.stays_open_no_class_today, c.unreviewed_not_old_enough_today), (Some(4), Some(5)));
        // Known classes first, in the manager's order; an unknown class is kept by its code.
        let classes = c.classes.as_ref().expect("classes should read");
        let codes: Vec<&str> = classes.iter().map(|class| class.code.as_str()).collect();
        assert_eq!(codes, vec!["site_binding", "unreviewed_after_a_day", "brand_new_class"]);
        assert_eq!(classes[0].would_close_today, Some(1));
        assert_eq!(classes[0].since_day, Some(20380));
        assert_eq!(classes[2].stored_mode.as_deref(), Some("off"));
        // How far each class is from going live, read strictly.
        let ClosingProgressReading::Reported(p) = &classes[1].progress else { panic!("progress should read") };
        assert_eq!((p.days_in_mode, p.days_needed), (Some(3), Some(14)));
        assert_eq!((p.would_close, p.would_close_needed), (Some(3), Some(497)));
        assert_eq!((p.disputed, p.agreed, p.agreed_needed), (Some(0), Some(1), Some(2)));
        assert_eq!(p.counts_met, Some(false));
        let ClosingProgressReading::Reported(p) = &classes[0].progress else { panic!("progress should read") };
        assert_eq!(p.counts_met, Some(true));
        // A class that says nothing about progress is not guessed at.
        assert_eq!(classes[2].progress, ClosingProgressReading::Absent);
        // Known never kinds and reasons first, then an unknown one by its code.
        assert_eq!(
            c.never_holds_today,
            Some(vec![("never_first_appearance".to_owned(), 2), ("unknown_kind".to_owned(), 1)])
        );
        assert_eq!(
            c.not_decided_today,
            Some(vec![("severity_missing".to_owned(), 1), ("unknown_reason".to_owned(), 2)])
        );
        assert_eq!(c.first_seen, Some(FirstSeen { pairs: Some(12), bound: Some(4096), evicted_today: Some(3) }));
        let ClosingDeferredReading::Reported(d) = &c.deferred else { panic!("the deferred rows should read") };
        assert_eq!((d.waiting, d.decided_today, d.dropped_today), (Some(7), Some(3), Some(1)));
        assert_eq!((c.ledger_bytes, c.go_live_min_would_close, c.errors), (Some(8192), Some(500), Some(1)));
        assert_eq!(
            (c.last_error.as_deref(), c.skipped_paused, c.refused_live),
            (Some("closing_savepoint"), Some(2), Some(1))
        );

        // Absent, and the same member written as null, are both a manager without the step.
        assert_eq!(ClosingReading::from_health(&json!({})), ClosingReading::Absent);
        assert_eq!(ClosingReading::from_health(&json!({"closing": null})), ClosingReading::Absent);

        // Off carries only the switch.
        let ClosingReading::Reported(off) = ClosingReading::from_health(&json!({"closing": {"mode": "off"}})) else {
            panic!("off should read");
        };
        assert_eq!(off.mode, ClosingMode::Off);
        assert_eq!((off.classes, off.decided_today, off.last_error), (None, None, None));
        assert_eq!(off.deferred, ClosingDeferredReading::Absent);

        // A mode this console does not know is kept by its code with every number beside it: a
        // newer manager's switch is never treated as a record this console cannot read.
        let ClosingReading::Reported(unknown) = ClosingReading::from_health(&json!({"closing": {
            "mode": "live", "decided_today": 6, "ledger_bytes": 1024,
        }})) else {
            panic!("an unknown mode should still read");
        };
        assert_eq!(unknown.mode, ClosingMode::Unknown("live".to_owned()));
        assert_eq!((unknown.decided_today, unknown.ledger_bytes), (Some(6), Some(1024)));

        // A string where the object belongs, a switch that is not text and a member with nothing
        // in it are all not available.
        for bad in [json!({"closing": "shadow"}), json!({"closing": {"mode": 1}}), json!({"closing": {}})] {
            assert_eq!(ClosingReading::from_health(&bad), ClosingReading::Unreadable, "{bad}");
        }

        // A bad count stays unknown, and a bad class row makes the whole list unknown rather than
        // showing the rows that happen to parse.
        let ClosingReading::Reported(c) = ClosingReading::from_health(&json!({"closing": {
            "mode": "shadow", "decided_today": -1, "errors": "one", "never_holds_today": {"never_self_test": 1, "x": "two"},
            "classes": {"site_binding": {"would_close_today": 1}, "model_expected": 7},
        }})) else {
            panic!("the report should read");
        };
        assert_eq!((c.decided_today, c.errors, c.never_holds_today), (None, None, None));
        assert_eq!(c.classes, None);

        // A failed read keeps the switch and says why; every number is then unknown.
        let ClosingReading::Reported(c) =
            ClosingReading::from_health(&json!({"closing": {"mode": "shadow", "health_error": "closing_lock"}}))
        else {
            panic!("the report should read");
        };
        assert_eq!(c.health_error.as_deref(), Some("closing_lock"));
        assert_eq!((c.classes, c.decided_today, c.errors), (None, None, None));
    }

    #[test]
    fn closing_progress_and_deferred_rows_are_read_strictly_and_never_guessed() {
        // A progress member that is not an object, and one holding a count of the wrong type: the
        // first is not available, the second leaves that count unknown, never zero.
        let ClosingReading::Reported(c) = ClosingReading::from_health(&json!({"closing": {
            "mode": "shadow",
            "classes": {
                "site_binding": {"progress": "soon"},
                "repeat_of_closed": {"progress": {"days_in_mode": -1, "would_close": "many", "counts_met": "yes"}},
                "model_expected": {"progress": null},
            },
            "deferred": "later",
        }})) else {
            panic!("the report should read");
        };
        let classes = c.classes.as_ref().expect("classes should read");
        assert_eq!(classes[0].progress, ClosingProgressReading::Unreadable);
        let ClosingProgressReading::Reported(p) = &classes[1].progress else { panic!("progress should read") };
        assert_eq!((p.days_in_mode, p.would_close, p.counts_met), (None, None, None));
        assert_eq!(classes[2].progress, ClosingProgressReading::Absent);
        assert_eq!(c.deferred, ClosingDeferredReading::Unreadable);

        // An absent member, and the same member written as null, are both "an older manager".
        let ClosingReading::Reported(c) =
            ClosingReading::from_health(&json!({"closing": {"mode": "shadow", "deferred": null}}))
        else {
            panic!("the report should read");
        };
        assert_eq!(c.deferred, ClosingDeferredReading::Absent);

        // A deferred row that is not a whole count stays unknown, never zero.
        let ClosingReading::Reported(c) = ClosingReading::from_health(&json!({"closing": {
            "mode": "shadow", "deferred": {"waiting": -2, "decided_today": 1.5, "dropped_today": 0},
        }})) else {
            panic!("the report should read");
        };
        let ClosingDeferredReading::Reported(d) = &c.deferred else { panic!("the deferred rows should read") };
        assert_eq!((d.waiting, d.decided_today, d.dropped_today), (None, None, Some(0)));

        // A ledger the manager could not read is null, not zero.
        let ClosingReading::Reported(c) =
            ClosingReading::from_health(&json!({"closing": {"mode": "shadow", "ledger_bytes": null}}))
        else {
            panic!("the report should read");
        };
        assert_eq!(c.ledger_bytes, None);
    }

    #[test]
    fn agent_devices_are_read_leniently_but_never_guessed() {
        let health = json!({"agent_devices": {
            "silent_after_seconds": 900,
            "named": [
                {"agent_id": "aa", "name": "host-a", "delivered": true, "silent_seconds": 30,
                 "health": {"seen": true, "age_seconds": 20, "fault_latched": false, "sources_reported": true,
                            "failing_sources": [], "failing_count": 0, "sources_omitted": 0}},
                {"agent_id": "bb", "name": "host-b", "delivered": false, "silent_seconds": null,
                 "health": {"seen": false}},
            ],
            "unnamed": {"devices": 2, "silent": 1},
            "health_records": {"counter_scope": "since_start", "read": 10, "malformed": 1, "scan_jumps": 0,
                               "scanned_through": 99, "last_error": "agent_bad_record"},
            "brand_new_member": {"x": 1},
        }});
        let AgentDevicesReading::Reported(d) = AgentDevicesReading::from_health(&health) else {
            panic!("the report should read");
        };
        assert_eq!(d.silent_after_seconds, Some(900));
        let named = d.named.as_ref().expect("the devices should read");
        assert_eq!(named.len(), 2);
        assert_eq!((named[0].agent_id.as_deref(), named[0].name.as_deref()), (Some("aa"), Some("host-a")));
        assert_eq!((named[0].delivered, named[0].silent_seconds), (Some(true), Some(30)));
        let reported = named[0].health.as_ref().expect("the agent's health should read");
        assert_eq!((reported.seen, reported.fault_latched, reported.failing_count), (Some(true), Some(false), Some(0)));
        assert_eq!(reported.failing_sources.as_deref(), Some([].as_slice()));
        assert_eq!((named[1].delivered, named[1].silent_seconds), (Some(false), None));
        assert_eq!((d.unnamed_devices, d.unnamed_silent), (Some(2), Some(1)));
        let records = d.health_records.as_ref().expect("the health records should read");
        assert_eq!((records.read, records.malformed, records.scanned_through), (Some(10), Some(1), Some(99)));
        assert_eq!(records.last_error.as_deref(), Some("agent_bad_record"));

        // Absent, and the same member written as null, are both "no agents input".
        assert_eq!(AgentDevicesReading::from_health(&json!({})), AgentDevicesReading::Absent);
        assert_eq!(AgentDevicesReading::from_health(&json!({"agent_devices": null})), AgentDevicesReading::Absent);

        // A failed read keeps the silence limit and says why, with no device list at all.
        let AgentDevicesReading::Reported(d) = AgentDevicesReading::from_health(
            &json!({"agent_devices": {"silent_after_seconds": 900, "health_error": "agent_store_busy"}}),
        ) else {
            panic!("the report should read");
        };
        assert_eq!(d.health_error.as_deref(), Some("agent_store_busy"));
        assert_eq!((d.named, d.unnamed_devices), (None, None));

        // A string where the object belongs, and an object with nothing this console knows.
        for bad in [json!({"agent_devices": "none"}), json!({"agent_devices": {}})] {
            assert_eq!(AgentDevicesReading::from_health(&bad), AgentDevicesReading::Unreadable, "{bad}");
        }

        // A device that is not an object, and a failing source that is not a pair of texts, are
        // unknown rather than a shortened list.
        let AgentDevicesReading::Reported(d) = AgentDevicesReading::from_health(&json!({"agent_devices": {
            "silent_after_seconds": 900, "named": [{"name": "host-a"}, "host-b"],
        }})) else {
            panic!("the report should read");
        };
        assert_eq!(d.named, None);
        let AgentDevicesReading::Reported(d) = AgentDevicesReading::from_health(&json!({"agent_devices": {
            "silent_after_seconds": 900,
            "named": [{"name": "host-a", "health": {"failing_sources": [["journal", 3]], "failing_count": 1}}],
        }})) else {
            panic!("the report should read");
        };
        let reported = d.named.as_ref().and_then(|named| named.first()).and_then(|device| device.health.as_ref());
        let reported = reported.expect("the agent's health should read");
        assert_eq!(reported.failing_sources, None);
        assert_eq!(reported.failing_count, Some(1));
    }

    #[test]
    fn a_named_device_that_never_delivered_carries_the_time_it_was_named() {
        let health = json!({"agent_devices": {"silent_after_seconds": 900, "named": [
            {"agent_id": "cc", "name": "host-c", "delivered": false, "silent_seconds": null,
             "named_seconds": 1200, "health": {"seen": false}},
            {"agent_id": "dd", "name": "host-d", "delivered": false, "silent_seconds": null,
             "named_seconds": "-", "health": {"seen": false}},
        ]}});
        let AgentDevicesReading::Reported(d) = AgentDevicesReading::from_health(&health) else {
            panic!("the report should read");
        };
        let named = d.named.as_ref().expect("the devices should read");
        assert_eq!(named[0].named_seconds, Some(1200));
        // A member of the wrong type stays unknown, never zero: a device named "now" is not a
        // device named for the limit.
        assert_eq!(named[1].named_seconds, None);
        assert_eq!((named[1].delivered, named[1].silent_seconds), (Some(false), None));
    }

    #[test]
    fn routine_bindings_and_announcements_are_read_leniently_but_never_guessed() {
        let health = json!({"agent_cases": {
            "mode": "on",
            "routine_bindings": {"count": 16, "unmatched_7_days": 11},
            "routine_bindings_today": {"service_sudo": 18, "session": 2, "brand_new_kind": 1, "integration": 0},
            "announcements": {"live": 3, "announced": 12, "mismatch": 1, "note_error": null},
            "native": {"findings": 40, "named": 1, "errors": 0, "unreadable_lines": 2},
        }});
        let AgentCasesReading::Reported(c) = AgentCasesReading::from_health(&health) else {
            panic!("the report should read");
        };
        let AgentRoutineBindingsReading::Reported(b) = &c.routine_bindings else {
            panic!("the bindings should read");
        };
        assert_eq!((b.count, b.unmatched_7_days), (Some(16), Some(11)));
        // Known kinds first, in the manager's order; an unknown kind is kept by its code.
        assert_eq!(
            c.routine_bindings_today,
            Some(vec![
                ("integration".to_owned(), 0),
                ("session".to_owned(), 2),
                ("service_sudo".to_owned(), 18),
                ("brand_new_kind".to_owned(), 1),
            ])
        );
        let AgentAnnouncementsReading::Reported(a) = &c.announcements else {
            panic!("the announcements should read");
        };
        assert_eq!((a.live, a.announced, a.mismatch, a.note_error.as_deref()), (Some(3), Some(12), Some(1), None));
        let AgentNativeReading::Reported(n) = &c.native else { panic!("the second rule set should read") };
        assert_eq!(n.unreadable_lines, Some(2));

        // Absent, and the same members written as null, are both "an older manager".
        let AgentCasesReading::Reported(c) = AgentCasesReading::from_health(&json!({"agent_cases": {
            "mode": "on", "routine_bindings": null, "routine_bindings_today": null, "announcements": null,
        }})) else {
            panic!("the report should read");
        };
        assert_eq!(c.routine_bindings, AgentRoutineBindingsReading::Absent);
        assert_eq!(c.routine_bindings_today, None);
        assert_eq!(c.announcements, AgentAnnouncementsReading::Absent);

        // A member that is not an object is not available, never an empty report.
        let AgentCasesReading::Reported(c) = AgentCasesReading::from_health(&json!({"agent_cases": {
            "mode": "on", "routine_bindings": 16, "routine_bindings_today": "none", "announcements": [],
        }})) else {
            panic!("the report should read");
        };
        assert_eq!(c.routine_bindings, AgentRoutineBindingsReading::Unreadable);
        assert_eq!(c.routine_bindings_today, None);
        assert_eq!(c.announcements, AgentAnnouncementsReading::Unreadable);

        // A count of the wrong type, a negative one and one too large to be a count stay unknown;
        // one bad row makes the whole list unknown rather than the rows that parse.
        let AgentCasesReading::Reported(c) = AgentCasesReading::from_health(&json!({"agent_cases": {
            "mode": "on",
            "routine_bindings": {"count": -1, "unmatched_7_days": "many"},
            "routine_bindings_today": {"session": 2, "admin_ssh": -1},
            "announcements": {"live": 1e30, "announced": 2.5, "mismatch": false, "note_error": 7},
            "native": {"unreadable_lines": -3},
        }})) else {
            panic!("the report should read");
        };
        let AgentRoutineBindingsReading::Reported(b) = &c.routine_bindings else {
            panic!("the bindings should read");
        };
        assert_eq!((b.count, b.unmatched_7_days), (None, None));
        assert_eq!(c.routine_bindings_today, None);
        let AgentAnnouncementsReading::Reported(a) = &c.announcements else {
            panic!("the announcements should read");
        };
        assert_eq!((a.live, a.announced, a.mismatch), (None, None, None));
        assert_eq!(a.note_error, None);
        let AgentNativeReading::Reported(n) = &c.native else { panic!("the second rule set should read") };
        assert_eq!(n.unreadable_lines, None);
    }

    #[test]
    fn keeping_old_agent_records_is_read_leniently_but_never_guessed() {
        let health = json!({"feeds": {"agents": {"store": {"ageing": {
            "hot_days": 7, "keep_ordinary_days": 90, "state": "sealed", "pressure": false,
            "sealed_today": 5000, "removed_today": 5000, "parts_today": 1, "expired_today": 0,
            "sealed_total": 50_000, "removed_total": 50_000,
            "parts": {"kept": 3, "ordinary": 7}, "expired_parts": 2, "abandoned_parts": 0,
            "duplicates_sealed": 19, "archive_bytes": 4096, "archive_max_bytes": 8192,
            "archive_fill": 0.5, "archive_state": "ok", "last_part_at": 1000.0,
            "last_error": null, "failures": 0, "failures_in_a_row": 0,
            "expiry_waits": 4, "expiry_wait_reason": "no_recent_agent_time",
            "brand_new_member": {"x": 1},
        }}}}});
        let AgentAgeingReading::Reported(a) = AgentAgeingReading::from_health(&health) else {
            panic!("the report should read");
        };
        assert_eq!(a.state.as_deref(), Some("sealed"));
        assert_eq!((a.hot_days, a.keep_ordinary_days), (Some(7), Some(90)));
        assert_eq!(
            (a.sealed_today, a.sealed_total, a.removed_today, a.removed_total),
            (Some(5000), Some(50_000), Some(5000), Some(50_000))
        );
        assert_eq!((a.parts_kept, a.parts_ordinary, a.expired_parts), (Some(3), Some(7), Some(2)));
        assert_eq!((a.archive_bytes, a.archive_max_bytes, a.archive_fill), (Some(4096), Some(8192), Some(0.5)));
        assert_eq!(a.archive_state.as_deref(), Some("ok"));
        assert_eq!((a.expiry_waits, a.expiry_wait_reason.as_deref()), (Some(4), Some("no_recent_agent_time")));
        assert_eq!((a.failures_in_a_row, a.last_error.as_deref()), (Some(0), None));

        // Absent, and the same member written as null, are both "no agents input, or an older
        // manager".
        assert_eq!(AgentAgeingReading::from_health(&json!({})), AgentAgeingReading::Absent);
        assert_eq!(
            AgentAgeingReading::from_health(&json!({"feeds": {"agents": {"store": {"ageing": null}}}})),
            AgentAgeingReading::Absent
        );
        assert_eq!(
            AgentAgeingReading::from_health(&json!({"feeds": {"agents": {"store": {}}}})),
            AgentAgeingReading::Absent
        );

        // A string where the object belongs, an empty object, and one with nothing this console
        // recognises are all not available, never an empty report.
        for bad in [
            json!({"feeds": {"agents": {"store": {"ageing": "soon"}}}}),
            json!({"feeds": {"agents": {"store": {"ageing": {}}}}}),
            json!({"feeds": {"agents": {"store": {"ageing": {"archive_fill": 0.5}}}}}),
        ] {
            assert_eq!(AgentAgeingReading::from_health(&bad), AgentAgeingReading::Unreadable, "{bad}");
        }

        // A count of the wrong type, a negative one and a badly typed fill stay unknown, never
        // zero: a half-read report keeps what it could read and says the rest is unknown.
        let AgentAgeingReading::Reported(a) =
            AgentAgeingReading::from_health(&json!({"feeds": {"agents": {"store": {"ageing": {
                "state": "error", "sealed_today": -1, "archive_fill": -0.5, "archive_max_bytes": "lots",
                "expiry_wait_reason": 3, "failures_in_a_row": "two", "last_error": false,
                "parts": "none",
            }}}}}))
        else {
            panic!("the report should read");
        };
        assert_eq!(a.state.as_deref(), Some("error"));
        assert_eq!((a.sealed_today, a.archive_fill, a.archive_max_bytes), (None, None, None));
        assert_eq!((a.expiry_wait_reason, a.failures_in_a_row, a.last_error), (None, None, None));
        assert_eq!((a.parts_kept, a.parts_ordinary), (None, None));
    }

    #[test]
    fn advice_mode_is_read_leniently_and_never_says_more_than_the_manager_did() {
        use super::Standing;
        let read = |review: Json| match ReviewReading::from_health(&json!({"review": review})) {
            ReviewReading::Reported(r) => r,
            other => panic!("{other:?}"),
        };
        // Present: the mode, and every count.
        let r = read(json!({"state": "active", "mode": "advice", "qualified": false,
            "advice": {"calls": 4, "kept": 9, "evicted": 1, "too_old": 2, "offer_errors": 3, "waiting": 5},
            "from_front": {"passed_on": 6, "check_sample": 7, "front_not_answered": 8, "would_clear": 70, "would_clear_not_checked": 63}}));
        assert_eq!(r.standing, Standing::Advice);
        assert_eq!(
            r.advice,
            Some(super::AdviceCounts {
                calls: Some(4),
                kept: Some(9),
                evicted: Some(1),
                too_old: Some(2),
                offer_errors: Some(3),
                waiting: Some(5)
            })
        );
        assert_eq!(
            r.from_front,
            Some(super::FromFront {
                passed_on: Some(6),
                check_sample: Some(7),
                front_not_answered: Some(8),
                would_clear: Some(70),
                would_clear_not_checked: Some(63)
            })
        );
        // Absent: a manager before advice mode reads as before.
        let r = read(json!({"state": "active"}));
        assert_eq!((r.standing, r.advice.clone(), r.from_front.clone()), (Standing::Qualified, None, None));
        assert!(r.standing.qualified());
        // Malformed: the member as a whole, or each count on its own, is not known.
        let r = read(json!({"state": "active", "mode": "advice", "advice": "lots", "from_front": [1]}));
        assert_eq!((r.standing, r.advice.clone(), r.from_front.clone()), (Standing::Advice, None, None));
        let r = read(
            json!({"state": "active", "mode": "advice", "advice": {"calls": -1, "kept": "9", "waiting": 1.5}, "from_front": {"passed_on": null}}),
        );
        assert_eq!(r.advice, Some(super::AdviceCounts::default()));
        assert_eq!(r.from_front, Some(super::FromFront::default()));
        // Anything but a clear word is unclear, never qualified.
        for (mode, qualified, standing) in [
            (json!(null), json!(null), Standing::Qualified),
            (json!("qualified"), json!(null), Standing::Qualified),
            (json!("qualified"), json!(true), Standing::Qualified),
            (json!("advice"), json!(true), Standing::Advice),
            (json!("advice"), json!(null), Standing::Advice),
            (json!(null), json!(false), Standing::Unclear),
            (json!("qualified"), json!(false), Standing::Unclear),
            (json!("trusted"), json!(null), Standing::Unclear),
            (json!(3), json!(null), Standing::Unclear),
            (json!("qualified"), json!("yes"), Standing::Unclear),
            (json!("advice"), json!(0), Standing::Unclear),
        ] {
            let r = read(json!({"state": "active", "mode": mode, "qualified": qualified}));
            assert_eq!(r.standing, standing, "{mode} {qualified}");
        }
    }

    #[test]
    fn the_reviewer_actions_and_brief_writer_are_read_strictly_and_never_guessed() {
        let health = json!({"review": {"state": "active", "calls_today": 5,
            "today": {"by_outcome": {"verdict": 3, "timeout": 1, "invalid_answer": 1, "transport_error": 0, "contract_unsupported": 0}},
            "verdict_version": {"fallback_today": false}, "failures_in_a_row": 0}});
        let ReviewReading::Reported(r) = ReviewReading::from_health(&health) else { panic!("review") };
        assert_eq!(
            (r.state.as_str(), r.calls_today, r.answers_today, r.failed_today, r.fallback_today),
            ("active", Some(5), Some(3), Some(2), Some(false))
        );
        // A failure count that is not a whole number makes the sum unknown, not smaller.
        let bad = json!({"review": {"state": "active", "today": {"by_outcome": {"verdict": 3, "timeout": "x"}}}});
        let ReviewReading::Reported(r) = ReviewReading::from_health(&bad) else { panic!("review") };
        assert_eq!(r.failed_today, None);
        assert_eq!(ReviewReading::from_health(&json!({})), ReviewReading::Absent);
        assert_eq!(ReviewReading::from_health(&json!({"review": {"calls_today": 1}})), ReviewReading::Unreadable);
        assert_eq!(ReviewReading::from_health(&json!({"review": {"state": "<b>"}})), ReviewReading::Unreadable);

        assert_eq!(ActionsReading::from_health(&json!({"actions": {"mode": "off"}})), ActionsReading::Off);
        let acts = json!({"actions": {"classes": {"a": {"decided_today": 2, "would_act_today": 1}, "b": {"decided_today": 3, "would_act_today": 0}}}});
        assert_eq!(
            ActionsReading::from_health(&acts),
            ActionsReading::Reported { decided_today: Some(5), would_act_today: Some(1), health_error: None }
        );
        let acts = json!({"actions": {"classes": {"a": {"decided_today": 2}}}});
        assert!(matches!(
            ActionsReading::from_health(&acts),
            ActionsReading::Reported { decided_today: Some(2), would_act_today: None, .. }
        ));
        assert_eq!(ActionsReading::from_health(&json!({"actions": []})), ActionsReading::Unreadable);

        let w =
            BriefWriter::from_health(&json!({"brief": {"writer": {"last_day": "2026-11-12", "failures": 0}}})).unwrap();
        assert_eq!((w.last_day.as_deref(), w.failures), (Some("2026-11-12"), Some(0)));
        let w = BriefWriter::from_health(&json!({"brief": {"writer": {"last_day": "12 Nov"}}})).unwrap();
        assert_eq!(w.last_day, None);
    }

    #[test]
    fn the_reviewers_setup_digest_state_time_and_rules_count_are_read_and_never_guessed() {
        let read = |review: Json| match ReviewReading::from_health(&json!({"review": review})) {
            ReviewReading::Reported(r) => *r,
            other => panic!("review: {other:?}"),
        };
        // Present.
        let r =
            read(json!({"state": "active", "profile_sha256": "AB".repeat(32), "state_since": "2026-11-13T09:00:00Z",
                            "today": {"rules_could_close": 4}}));
        assert_eq!(r.profile_sha256.as_deref(), Some("ab".repeat(32).as_str()));
        assert_eq!(r.state_since, Some(1_794_560_400.0));
        assert_eq!((r.rules_could_close_today, r.rules_could_close_off), (Some(4), false));
        // An offset is read as the same moment.
        assert_eq!(
            read(json!({"state": "off", "state_since": "2026-11-13T10:00:00+01:00"})).state_since,
            Some(1_794_560_400.0)
        );
        // The manager writes seconds since 1970.
        assert_eq!(read(json!({"state": "off", "state_since": 1_794_560_400})).state_since, Some(1_794_560_400.0));
        // Absent: not known, never zero.
        let r = read(json!({"state": "active", "today": {}}));
        assert_eq!(
            (r.profile_sha256, r.state_since, r.rules_could_close_today, r.rules_could_close_off),
            (None, None, None, false)
        );
        // `null`: not known; a null count means the closing step is off.
        let r = read(
            json!({"state": "active", "profile_sha256": null, "state_since": null, "today": {"rules_could_close": null}}),
        );
        assert_eq!(
            (r.profile_sha256, r.state_since, r.rules_could_close_today, r.rules_could_close_off),
            (None, None, None, true)
        );
        // Malformed: not known, never zero, never the closing step off.
        for (digest, since, count) in [
            (json!("ab"), json!("yesterday"), json!(-1)),
            (json!("zz".repeat(32)), json!("2026-11-13"), json!("4")),
            (json!(7), json!(-1_794_560_400), json!(2.5)),
            (json!("ab".repeat(33)), json!("1969-12-31T23:59:59Z"), json!({})),
        ] {
            let r = read(
                json!({"state": "active", "profile_sha256": digest, "state_since": since, "today": {"rules_could_close": count}}),
            );
            assert_eq!(
                (r.profile_sha256, r.state_since, r.rules_could_close_today, r.rules_could_close_off),
                (None, None, None, false)
            );
        }
    }

    #[test]
    fn a_brief_is_read_by_its_schema_and_its_counts_stay_unknown_when_missing() {
        let brief = json!({"schema": BRIEF_SCHEMA, "day": "2026-11-12", "day_number": 20_404,
            "needs_a_person": {"count": 2, "complete": false,
                "silent_devices": {"count": 1, "silent": ["files.example"], "never_delivered": []},
                "failing_sources": {"count": 1, "devices": [{"machine": "desk.example", "sources": 2}]},
                "lasting_errors": {"count": null}},
            "deciding_without_a_person": {"closing": {"decided": 39}}});
        let b = Brief::from_json(&brief).unwrap();
        assert_eq!(
            (b.day.as_str(), b.day_number, b.complete, b.closing_decided),
            ("2026-11-12", 20_404, Some(false), Some(39))
        );
        assert_eq!(b.needs, vec![("silent_devices", Some(1)), ("failing_sources", Some(1)), ("lasting_errors", None)]);
        assert_eq!(
            b.machines,
            vec![
                ("silent_devices", vec!["files.example".to_owned()]),
                ("failing_sources", vec!["desk.example".to_owned()])
            ]
        );
        assert_eq!(Brief::from_json(&json!({"schema": "other"})), Err("brief_schema"));
        assert_eq!(Brief::from_json(&json!({"schema": BRIEF_SCHEMA, "day": "x", "day_number": 1})), Err("brief_day"));
        assert_eq!(
            Brief::from_json(&json!({"schema": BRIEF_SCHEMA, "day": "2026-11-12", "day_number": 1})),
            Err("brief_needs")
        );
    }
}
