//! The case list of both consoles: what its address may ask for, a case as a row shows it, and
//! how one page of rows is put together from what each console's reader can answer.
//!
//! **The address.** `/case-list` takes `q` (search), `state`, `severity`, `from`, `input`,
//! `store`, `time`, `sort` and `page`. A key this list does not know, a value outside its list,
//! a repeated key and an over-long address are ignored, never refused and never echoed: the page
//! shows only what it understood, in its own words, and every link it writes is built from the
//! parsed values ([`ListQuery::href`]), so a raw value can never reach a link.
//!
//! **Search** looks only in fields the manager made: the rule's plain name and the machine's site
//! name where the list has them, the rule number and the case id ([`Row::matches`]). It never
//! looks in text written on a watched machine: a row does not even carry that text.
//!
//! **Who answers what.** Each console's reader answers some of the choices itself, over the
//! whole store. When the page asks for more than its reader answers, the page asks the reader for
//! the newest [`WINDOW`] cases that match what it does answer, applies the rest to those, and says
//! so ([`Listing::here_only`]).

use crate::cases::{SEVERITIES, STATES};
use crate::live::{CaseStore, INPUTS, LiveCaseQuery, LiveReading, LiveSource, PAGE_SIZE};
use crate::logic::Tone;

/// The list's path.
pub const PATH: &str = "/case-list";
/// Longest search term kept, in characters.
pub const MAX_SEARCH_CHARS: usize = 64;
/// Highest page number. A higher one is page 1.
pub const MAX_PAGE: u64 = 1000;
/// Cases loaded at most when the page applies a choice its reader does not answer.
pub const WINDOW: usize = 100;
/// Longest address query read. A longer one is ignored as a whole.
pub const MAX_QUERY_BYTES: usize = 1024;
/// Fields read from a query, at most.
const MAX_QUERY_FIELDS: usize = 16;
/// Rows on one page.
pub const ROWS: usize = PAGE_SIZE as usize;

/// Where a case came from, in three groups a person knows.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Origin {
    /// The sensors on the machines (the manager's `agents` input).
    Sensors,
    /// The router and storage inputs the manager reads over the network, and the network
    /// sensor's flow alerts.
    Network,
    /// The alert file the older system writes, imported by the manager.
    Imported,
}

impl Origin {
    /// Every group, in the order the page offers them.
    pub const ALL: [Origin; 3] = [Origin::Sensors, Origin::Network, Origin::Imported];

    /// Address value.
    pub const fn code(self) -> &'static str {
        match self {
            Origin::Sensors => "sensors",
            Origin::Network => "network",
            Origin::Imported => "imported",
        }
    }

    /// Words for a choice.
    pub const fn words(self) -> &'static str {
        match self {
            Origin::Sensors => "From the sensors",
            Origin::Network => "From the network inputs",
            Origin::Imported => "Imported alerts",
        }
    }

    fn parse(value: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|o| o.code() == value)
    }

    /// Whether a row's input belongs to the group.
    pub fn holds(self, input: &str) -> bool {
        match self {
            Origin::Sensors => input == "agents",
            Origin::Network => matches!(input, "unifi" | "truenas" | "flow" | "netsensor" | "gateway_settings" | "dns_counters"),
            Origin::Imported => input == "alerts",
        }
    }
}

/// How far back to look.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Since {
    /// Since midnight UTC.
    Today,
    /// The last seven days.
    Week,
    /// The last thirty days.
    Month,
}

impl Since {
    /// Every choice, in order.
    pub const ALL: [Since; 3] = [Since::Today, Since::Week, Since::Month];

    /// Address value.
    pub const fn code(self) -> &'static str {
        match self {
            Since::Today => "today",
            Since::Week => "7d",
            Since::Month => "30d",
        }
    }

    /// Words for a choice.
    pub const fn words(self) -> &'static str {
        match self {
            Since::Today => "Today",
            Since::Week => "The last 7 days",
            Since::Month => "The last 30 days",
        }
    }

    fn parse(value: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|s| s.code() == value)
    }

    /// The earliest time that counts, by the console's clock.
    pub fn cutoff(self, now: f64) -> f64 {
        match self {
            Since::Today => (now / 86_400.0).floor() * 86_400.0,
            Since::Week => now - 7.0 * 86_400.0,
            Since::Month => now - 30.0 * 86_400.0,
        }
    }
}

/// The order of the list.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Sort {
    /// Newest first (the default).
    #[default]
    Newest,
    /// Oldest first.
    Oldest,
    /// Most severe first, grouped by how each case stands.
    Severe,
}

impl Sort {
    /// Every order, in the order the page offers them.
    pub const ALL: [Sort; 3] = [Sort::Newest, Sort::Oldest, Sort::Severe];

    /// Address value.
    pub const fn code(self) -> &'static str {
        match self {
            Sort::Newest => "newest",
            Sort::Oldest => "oldest",
            Sort::Severe => "severe",
        }
    }

    /// Words for a choice.
    pub const fn words(self) -> &'static str {
        match self {
            Sort::Newest => "Newest first",
            Sort::Oldest => "Oldest first",
            Sort::Severe => "Most severe first",
        }
    }

    fn parse(value: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|s| s.code() == value)
    }
}

/// One choice the reader made, as the "Showing" line names it and a link removes it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Part {
    /// The search term.
    Search,
    /// How it stands.
    State,
    /// Severity.
    Severity,
    /// Where it came from.
    Origin,
    /// One named input (from older links).
    Input,
    /// A store other than the working one.
    Store,
    /// How far back.
    Since,
    /// An order other than newest first.
    Sort,
}

/// The words for how a case stands, with the tone of its mark.
pub fn standing(state: &str) -> (Tone, &'static str) {
    match state {
        "needs_review" => (Tone::Warn, "Waiting for your review"),
        "incomplete" => (Tone::Unknown, "Stored as incomplete"),
        "pending" => (Tone::Info, "Waiting for the model"),
        "processing" => (Tone::Info, "The model is looking at it"),
        _ => (Tone::Unknown, "In a state this console does not know"),
    }
}

/// Short words for a "how it stands" choice.
pub fn state_choice(state: &str) -> &'static str {
    match state {
        "needs_review" => "Waiting for your review",
        "incomplete" => "Kept open",
        "pending" => "Waiting for the model",
        "processing" => "The model is looking at it",
        _ => "Other",
    }
}

/// Words for a store choice.
pub const fn store_words(store: CaseStore) -> &'static str {
    match store {
        CaseStore::Hot => "Working store",
        CaseStore::Archived => "Archived, waiting to be sealed",
        CaseStore::Sealed => "Long-term store",
        CaseStore::ShadowSample => "Closing sample",
    }
}

/// Order of the "how it stands" groups when the list is sorted by severity.
fn standing_rank(state: &str) -> u8 {
    match state {
        "needs_review" => 0,
        "incomplete" => 1,
        "pending" => 2,
        "processing" => 3,
        _ => 4,
    }
}

/// Higher is more severe; unknown is lowest.
pub fn severity_rank(severity: Option<&str>) -> u8 {
    match severity {
        Some("critical") => 4,
        Some("high") => 3,
        Some("medium") => 2,
        Some("low") => 1,
        _ => 0,
    }
}

/// A validated request for the case list. Build it with [`ListQuery::parse`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ListQuery {
    /// Search term: bounded, cleaned, never empty.
    pub search: Option<String>,
    /// One of [`STATES`].
    pub state: Option<&'static str>,
    /// One of [`SEVERITIES`].
    pub severity: Option<&'static str>,
    /// Where it came from.
    pub origin: Option<Origin>,
    /// One named input, one of [`INPUTS`], kept for older links.
    pub input: Option<&'static str>,
    /// Which store.
    pub store: StoreChoice,
    /// How far back.
    pub since: Option<Since>,
    /// Order.
    pub sort: Sort,
    /// 1-based page.
    pub page: u64,
}

/// The store a list reads, defaulting to the working store.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StoreChoice(pub CaseStore);

impl Default for StoreChoice {
    fn default() -> Self {
        StoreChoice(CaseStore::Hot)
    }
}

/// Characters kept in a search term: letters, digits, spaces and ASCII punctuation. Controls,
/// direction marks, joiners and symbols an emoji font draws are dropped.
fn search_char(c: char) -> bool {
    c.is_alphanumeric() || c == ' ' || c.is_ascii_punctuation()
}

/// The term as kept: allowed characters only, runs of space as one, trimmed, at most
/// [`MAX_SEARCH_CHARS`] characters. Nothing left is no search.
pub fn clean_search(raw: &str) -> Option<String> {
    let kept: String = raw.chars().map(|c| if c.is_whitespace() { ' ' } else { c }).filter(|c| search_char(*c)).collect();
    let words: Vec<&str> = kept.split(' ').filter(|w| !w.is_empty()).collect();
    let joined: String = words.join(" ").chars().take(MAX_SEARCH_CHARS).collect();
    let term = joined.trim_end().to_owned();
    (!term.is_empty()).then_some(term)
}

/// A value from a fixed list, as the list's own static string.
fn pick(value: &str, allowed: &[&'static str]) -> Option<&'static str> {
    allowed.iter().copied().find(|a| *a == value)
}

/// Percent-encode a value for a query: unreserved characters stay, everything else is `%XX`.
pub fn encode(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for b in value.bytes() {
        if b.is_ascii_alphanumeric() || b"-._~".contains(&b) {
            out.push(char::from(b));
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

impl ListQuery {
    /// Read the address query. Nothing here fails: what is not understood is left out.
    pub fn parse(query: Option<&str>) -> Self {
        let mut q = ListQuery { page: 1, ..ListQuery::default() };
        let Some(raw) = query.filter(|r| r.len() <= MAX_QUERY_BYTES) else { return q };
        let mut seen: Vec<String> = Vec::new();
        for field in raw.split('&').take(MAX_QUERY_FIELDS) {
            let Some((key, value)) = field.split_once('=') else { continue };
            let key = crate::api::percent_decode(key);
            if seen.contains(&key) {
                continue;
            }
            let value = crate::api::percent_decode(value);
            match key.as_str() {
                "q" => q.search = clean_search(&value),
                "state" => q.state = pick(&value, &STATES),
                "severity" => q.severity = pick(&value, &SEVERITIES),
                "from" => q.origin = Origin::parse(&value),
                "input" => q.input = pick(&value, &INPUTS),
                "store" => {
                    q.store = StoreChoice(match value.as_str() {
                        "archived" => CaseStore::Archived,
                        "sealed" => CaseStore::Sealed,
                        _ => CaseStore::Hot,
                    })
                }
                "time" => q.since = Since::parse(&value),
                "sort" => q.sort = Sort::parse(&value).unwrap_or_default(),
                "page" => {
                    q.page = Some(value.as_str())
                        .filter(|n| (1..=4).contains(&n.len()) && n.bytes().all(|b| b.is_ascii_digit()))
                        .and_then(|n| n.parse::<u64>().ok())
                        .filter(|n| (1..=MAX_PAGE).contains(n))
                        .unwrap_or(1)
                }
                _ => continue,
            }
            seen.push(key);
        }
        q
    }

    /// The store.
    pub fn store(&self) -> CaseStore {
        self.store.0
    }

    /// The address of this request, built from the parsed values only.
    pub fn href(&self) -> String {
        let mut parts: Vec<String> = Vec::new();
        if let Some(s) = &self.search {
            parts.push(format!("q={}", encode(s)));
        }
        for (key, value) in [
            ("state", self.state),
            ("severity", self.severity),
            ("from", self.origin.map(Origin::code)),
            ("input", self.input),
            ("store", (self.store() != CaseStore::Hot).then(|| self.store().name())),
            ("time", self.since.map(Since::code)),
            ("sort", (self.sort != Sort::Newest).then(|| self.sort.code())),
        ] {
            if let Some(v) = value {
                parts.push(format!("{key}={v}"));
            }
        }
        if self.page > 1 {
            parts.push(format!("page={}", self.page));
        }
        if parts.is_empty() { PATH.to_owned() } else { format!("{PATH}?{}", parts.join("&")) }
    }

    /// The same request on another page.
    pub fn at_page(&self, page: u64) -> Self {
        ListQuery { page, ..self.clone() }
    }

    /// The same request without one choice, from its first page.
    pub fn without(&self, part: Part) -> Self {
        let mut next = ListQuery { page: 1, ..self.clone() };
        match part {
            Part::Search => next.search = None,
            Part::State => next.state = None,
            Part::Severity => next.severity = None,
            Part::Origin => next.origin = None,
            Part::Input => next.input = None,
            Part::Store => next.store = StoreChoice::default(),
            Part::Since => next.since = None,
            Part::Sort => next.sort = Sort::Newest,
        }
        next
    }

    /// The choices made, in the order the "Showing" line names them. The search term is
    /// listed first and named by the caller (it is typed text, shown fenced).
    pub fn chosen(&self) -> Vec<(Part, String)> {
        let mut out = Vec::new();
        if self.search.is_some() {
            out.push((Part::Search, String::new()));
        }
        if let Some(s) = self.state {
            out.push((Part::State, state_choice(s).to_lowercase()));
        }
        if let Some(s) = self.severity {
            out.push((Part::Severity, format!("{s} severity")));
        }
        if let Some(o) = self.origin {
            out.push((Part::Origin, o.words().to_lowercase()));
        }
        if let Some(i) = self.input {
            out.push((Part::Input, format!("the {} input only", crate::live::input_words(i))));
        }
        if self.store() != CaseStore::Hot {
            out.push((Part::Store, format!("the {}", store_words(self.store()).to_lowercase())));
        }
        if let Some(s) = self.since {
            out.push((Part::Since, s.words().to_lowercase()));
        }
        if self.sort != Sort::Newest {
            out.push((Part::Sort, self.sort.words().to_lowercase()));
        }
        out
    }

    /// Any choice that narrows the list (search or a filter; not the store or the order).
    pub fn narrowed(&self) -> bool {
        self.search.is_some()
            || self.state.is_some()
            || self.severity.is_some()
            || self.origin.is_some()
            || self.input.is_some()
            || self.since.is_some()
    }

    /// The reader's own query for one of its pages: the choices every reader answers.
    pub fn reader_query(&self, page: u64) -> LiveCaseQuery {
        LiveCaseQuery { store: self.store(), state: self.state, severity: self.severity, input: self.input, page, ..LiveCaseQuery::default() }
    }

    /// The whole request as one page of a reader that answers every choice
    /// ([`LiveSource::answers_case_query`]): search, where it came from, the time (its cutoff by
    /// the console's clock `now`) and the order too.
    pub fn full_reader_query(&self, page: u64, now: f64) -> LiveCaseQuery {
        LiveCaseQuery {
            search: self.search.clone(),
            origin: self.origin,
            since: self.since.map(|s| s.cutoff(now)),
            sort: self.sort,
            ..self.reader_query(page)
        }
    }

    /// Whether a row passes the choices a reader may have left to the page. A choice the reader
    /// answered passes again here, so applying it twice changes nothing.
    fn keeps(&self, row: &Row, now: f64) -> bool {
        self.state.is_none_or(|s| row.state == s)
            && self.severity.is_none_or(|s| row.severity == Some(s))
            && self.input.is_none_or(|i| row.input == i)
            && self.origin.is_none_or(|o| o.holds(row.input))
            && self.since.is_none_or(|s| row.at.is_some_and(|t| t >= s.cutoff(now)))
            && self.search.as_deref().is_none_or(|term| row.matches(term))
    }
}

/// One case as a row of the list shows it. Every field is manager-made or one of the console's
/// own codes; no row carries text written on a watched machine.
#[derive(Clone, Debug, PartialEq)]
pub struct Row {
    /// Case id (`evt-` and 64 hex digits when valid).
    pub id: String,
    /// The rule's plain name, written by the manager (the live reader supplies it).
    pub name: Option<String>,
    /// The rule's number.
    pub rule: Option<String>,
    /// The machine's site name (the live reader supplies it).
    pub machine: Option<String>,
    /// When the manager stored it (Unix seconds).
    pub at: Option<f64>,
    /// Stored state code.
    pub state: String,
    /// Severity, one of [`SEVERITIES`].
    pub severity: Option<&'static str>,
    /// Input label, one of [`INPUTS`].
    pub input: &'static str,
}

/// A rule key that is safe to show and search: a rule number, digits only. Anything else in the
/// field may have been written by the source, so it is left out (the manager's own rule codes
/// need the manager's list of them, which this crate does not have).
pub fn rule_key(raw: Option<&str>) -> Option<String> {
    let raw = raw?;
    ((1..=10).contains(&raw.len()) && raw.bytes().all(|b| b.is_ascii_digit())).then(|| raw.to_owned())
}

impl Row {
    /// From a live reader's row: the manager's rule name, rule number and machine name. The
    /// alert's own text is left behind.
    pub fn from_live(r: &crate::live::LiveCaseRow) -> Self {
        Row {
            id: r.id.clone(),
            name: r.rule_name.clone(),
            rule: rule_key(r.rule.as_deref()),
            machine: r.machine.clone(),
            at: r.created,
            state: r.state.clone(),
            severity: r.severity.as_deref().and_then(|s| pick(s, &SEVERITIES)),
            input: r.input,
        }
    }

    /// From one item of an offline case page (`case_query.query_cases`). The alert's own text is
    /// left behind.
    pub fn from_offline(item: &serde_json::Value) -> Option<Self> {
        let text = |k: &str| item.get(k).and_then(serde_json::Value::as_str);
        let id = text("event_id")?.to_owned();
        Some(Row {
            id,
            name: None,
            rule: rule_key(text("signature_id")),
            machine: None,
            at: item.get("created_at").and_then(serde_json::Value::as_f64).filter(|t| t.is_finite()),
            state: text("state").unwrap_or_default().to_owned(),
            severity: ["detector_severity", "severity"].iter().filter_map(|k| text(k)).find_map(|s| pick(s, &SEVERITIES)),
            input: crate::live::input_of_format(text("source_format")),
        })
    }

    /// The link to the case page, when the id is a valid case id.
    pub fn href(&self) -> Option<String> {
        spud_proto::types::EventId::parse(&self.id).ok().map(|_| format!("/cases/{}", self.id))
    }

    /// Whether every word of `term` is found, ignoring case, in one of the manager-made fields.
    pub fn matches(&self, term: &str) -> bool {
        let fields: Vec<String> = [Some(&self.id), self.rule.as_ref(), self.name.as_ref(), self.machine.as_ref()]
            .into_iter()
            .flatten()
            .map(|f| f.to_lowercase())
            .collect();
        term.to_lowercase().split(' ').filter(|w| !w.is_empty()).all(|w| fields.iter().any(|f| f.contains(w)))
    }

    /// The group a row is shown under when sorted by severity.
    pub fn standing_rank(&self) -> u8 {
        standing_rank(&self.state)
    }
}

/// One answer from a reader: a run of rows in its own order (newest first, or as asked).
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Batch {
    /// Rows.
    pub rows: Vec<Row>,
    /// Cases matching the reader's own choices, when it counted them.
    pub total: Option<u64>,
    /// More rows follow.
    pub has_more: bool,
    /// A limit of the reader's own, in plain words (for example how much of the long-term
    /// store it searched).
    pub note: Option<String>,
}

/// Why rows are missing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Unread {
    /// The store was busy and the page did not wait.
    Busy,
    /// The read failed, with a fixed, log-safe code.
    Failed(&'static str),
    /// This console does not read that store, in plain words.
    NotHere(&'static str),
}

/// How many cases match.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Count {
    /// Exactly this many.
    Exact(u64),
    /// More than this many; the reader did not count.
    MoreThan(u64),
    /// This many among the newest cases loaded; older ones were not looked at.
    AmongNewest {
        /// Matching.
        matched: u64,
        /// Loaded.
        looked: u64,
    },
}

/// One page of the list, ready to show.
#[derive(Clone, Debug, PartialEq)]
pub struct Listing {
    /// The request.
    pub query: ListQuery,
    /// The rows of this page, in order.
    pub rows: Vec<Row>,
    /// How many match. `None` when nothing could be read.
    pub count: Option<Count>,
    /// An older page follows.
    pub older: bool,
    /// Nothing could be read, and why.
    pub unreadable: Option<Unread>,
    /// Only part could be read, and why: the list may be short.
    pub short: Option<Unread>,
    /// Choices this page applied to the loaded cases only, in words. Empty when the reader
    /// answered every choice, or when every matching case was loaded.
    pub here_only: Vec<&'static str>,
    /// Cases loaded from the reader.
    pub looked: usize,
    /// What search looks in, in words.
    pub looks_in: &'static str,
    /// The reader's own limits, in plain words.
    pub notes: Vec<String>,
    /// The console's clock, for ages and day headings.
    pub now: f64,
}

/// What one console's reader answers by itself, over the whole store.
#[derive(Clone, Copy, Debug)]
pub struct Answers {
    /// Search.
    pub search: bool,
    /// One named input.
    pub input: bool,
    /// Where it came from: no group at all, or only [`Origin::Imported`] by its input.
    pub origin_imported: bool,
    /// Where it came from: every group.
    pub origin: bool,
    /// Time.
    pub since: bool,
    /// Oldest first.
    pub oldest: bool,
    /// Most severe first.
    pub severe: bool,
    /// Rows a reader returns per read in [`WINDOW`] mode.
    pub step: usize,
}

impl Answers {
    /// The choices of `q` this reader leaves to the page, in words.
    fn left(&self, q: &ListQuery) -> Vec<&'static str> {
        let mut out = Vec::new();
        if q.search.is_some() && !self.search {
            out.push("the search");
        }
        let origin_left =
            q.origin.is_some_and(|o| !self.origin && !(o == Origin::Imported && self.origin_imported && q.input.is_none()));
        if origin_left || (q.input.is_some() && !self.input) {
            out.push("where it came from");
        }
        if q.since.is_some() && !self.since {
            out.push("the time");
        }
        if (q.sort == Sort::Oldest && !self.oldest) || (q.sort == Sort::Severe && !self.severe) {
            out.push("the order");
        }
        out
    }
}

/// Put one page together. `fetch(offset, limit, oldest)` asks the reader for rows that pass the
/// choices it answers, newest first, or oldest first when `oldest` (asked only of a reader that
/// answers it).
pub fn assemble(
    q: &ListQuery,
    now: f64,
    answers: Answers,
    looks_in: &'static str,
    mut fetch: impl FnMut(u64, usize, bool) -> Result<Batch, Unread>,
) -> Listing {
    let mut listing = Listing {
        query: q.clone(),
        rows: Vec::new(),
        count: None,
        older: false,
        unreadable: None,
        short: None,
        here_only: Vec::new(),
        looked: 0,
        looks_in,
        notes: Vec::new(),
        now,
    };
    let left = answers.left(q);
    let oldest = q.sort == Sort::Oldest;
    if left.is_empty() {
        // The reader answers everything: one read, the reader's page.
        let offset = (q.page - 1).saturating_mul(ROWS as u64);
        match fetch(offset, ROWS, oldest) {
            Ok(b) => {
                let seen = offset.saturating_add(b.rows.len() as u64);
                listing.count = Some(match b.total {
                    Some(t) => Count::Exact(t),
                    None if b.has_more => Count::MoreThan(seen),
                    None => Count::Exact(seen),
                });
                listing.older = b.has_more && q.page < MAX_PAGE;
                listing.looked = b.rows.len();
                listing.rows = b.rows;
                listing.notes.extend(b.note);
            }
            Err(why) => listing.unreadable = Some(why),
        }
        return listing;
    }
    // The page applies some choices itself: load the newest cases that pass the reader's own.
    let mut loaded: Vec<Row> = Vec::new();
    let mut complete = false;
    let cutoff = q.since.map(|s| s.cutoff(now));
    let step = answers.step.clamp(1, WINDOW);
    while loaded.len() < WINDOW {
        match fetch(loaded.len() as u64, step, false) {
            Ok(b) => {
                let n = b.rows.len();
                let past = cutoff.is_some_and(|c| b.rows.last().and_then(|r| r.at).is_some_and(|t| t < c));
                loaded.extend(b.rows);
                if let Some(note) = b.note
                    && !listing.notes.contains(&note)
                {
                    listing.notes.push(note);
                }
                if !b.has_more || n == 0 || past {
                    // Every later case is older than the time chosen, or there are none.
                    complete = true;
                    break;
                }
            }
            Err(why) => {
                if loaded.is_empty() {
                    listing.unreadable = Some(why);
                    return listing;
                }
                listing.short = Some(why);
                break;
            }
        }
    }
    loaded.truncate(WINDOW);
    listing.looked = loaded.len();
    let mut kept: Vec<Row> = loaded.into_iter().filter(|r| q.keeps(r, now)).collect();
    sort_rows(&mut kept, q.sort);
    let matched = kept.len() as u64;
    listing.count = Some(if complete && listing.short.is_none() {
        Count::Exact(matched)
    } else {
        Count::AmongNewest { matched, looked: listing.looked as u64 }
    });
    if !complete || listing.short.is_some() {
        listing.here_only = left;
    }
    let skip = usize::try_from((q.page - 1).saturating_mul(ROWS as u64)).unwrap_or(usize::MAX);
    listing.older = (skip.saturating_add(ROWS) as u64) < matched && q.page < MAX_PAGE;
    listing.rows = kept.into_iter().skip(skip).take(ROWS).collect();
    listing
}

/// Order rows: by time, or by how they stand, then most severe, then newest.
pub fn sort_rows(rows: &mut [Row], sort: Sort) {
    let time = |a: &Row, b: &Row| b.at.partial_cmp(&a.at).unwrap_or(std::cmp::Ordering::Equal).then_with(|| a.id.cmp(&b.id));
    match sort {
        Sort::Newest => rows.sort_by(time),
        Sort::Oldest => rows.sort_by(|a, b| time(b, a)),
        Sort::Severe => rows.sort_by(|a, b| {
            a.standing_rank()
                .cmp(&b.standing_rank())
                .then_with(|| severity_rank(b.severity).cmp(&severity_rank(a.severity)))
                .then_with(|| time(a, b))
        }),
    }
}

// ------------------------------------------------------------- the two readers

/// What the live list searches in, with a reader that does not supply the rule's name and the
/// machine.
pub const LIVE_LOOKS_IN: &str = "the case id";
/// What the live list searches in, with a reader that answers the search over the whole store.
pub const LIVE_SEARCHES_IN: &str = "the rule's name, the machine's name, the rule number and the case id";
/// What the offline list searches in.
pub const OFFLINE_LOOKS_IN: &str = "the case id and the rule number";

/// The live console's list, through its reader. A reader that answers the whole request
/// ([`LiveSource::answers_case_query`], the manager's) is asked for exactly the page, over the
/// whole store. Any other answers the store, how it stands, severity, one named input and newest
/// first, with paging and a count; everything else is applied here to the newest [`WINDOW`]
/// cases it returns.
pub fn read_live(live: &dyn LiveSource, q: &ListQuery, now: f64) -> Listing {
    if live.answers_case_query() {
        let answers = Answers { search: true, input: true, origin_imported: true, origin: true, since: true, oldest: true, severe: true, step: ROWS };
        return assemble(q, now, answers, LIVE_SEARCHES_IN, |offset, _, _| live_batch(live, &q.full_reader_query(offset / ROWS as u64 + 1, now)));
    }
    let answers = Answers { search: false, input: true, origin_imported: true, origin: false, since: false, oldest: false, severe: false, step: ROWS };
    let reader = |offset: u64, _: usize, _: bool| -> Result<Batch, Unread> {
        let mut rq = q.reader_query(offset / ROWS as u64 + 1);
        // "Imported" is the reader's `alerts` input, when no single input was named.
        if rq.input.is_none() && q.origin == Some(Origin::Imported) {
            rq.input = Some("alerts");
        }
        live_batch(live, &rq)
    };
    assemble(q, now, answers, LIVE_LOOKS_IN, reader)
}

/// One page from a live reader, as a batch.
fn live_batch(live: &dyn LiveSource, rq: &LiveCaseQuery) -> Result<Batch, Unread> {
    match live.cases(rq) {
        LiveReading::Available(p) => Ok(Batch {
            rows: p.rows.iter().map(Row::from_live).collect(),
            total: p.total,
            has_more: p.has_more,
            note: p.sealed_scope.filter(|(parts, searched)| searched < parts).map(|(parts, searched)| {
                format!("Only the newest {searched} of {parts} sealed parts were searched. Look a case up by its id to reach older ones.")
            }),
        }),
        LiveReading::Busy => Err(Unread::Busy),
        LiveReading::Unavailable(code) => Err(Unread::Failed(code)),
    }
}

/// The offline console's list, through its case store. The store answers how it stands,
/// severity, newest and oldest first, with paging and a count; everything else is applied here
/// to the newest [`WINDOW`] cases. It reads the working store only (and the archive where one is
/// connected); the long-term store is not read offline.
pub fn read_offline(api: &crate::api::Api, q: &ListQuery, now: f64) -> Listing {
    use crate::cases::{CaseQuery, Source};
    let answers = Answers { search: false, input: false, origin_imported: false, origin: false, since: false, oldest: true, severe: false, step: WINDOW };
    let source = match q.store() {
        CaseStore::Hot => Some(Source::Active),
        CaseStore::Archived => Some(Source::Archive),
        CaseStore::Sealed | CaseStore::ShadowSample => None,
    };
    let looks_in = OFFLINE_LOOKS_IN;
    let Some(source) = source else {
        return assemble(q, now, answers, looks_in, |_, _, _| Err(Unread::NotHere("This console does not read the long-term store.")));
    };
    if !api.cases.configured(source) {
        let why = if source == Source::Active { "No case store is connected to this console." } else { "No archive is connected to this console." };
        return assemble(q, now, answers, looks_in, |_, _, _| Err(Unread::NotHere(why)));
    }
    let reader = |offset: u64, limit: usize, oldest: bool| -> Result<Batch, Unread> {
        let query = CaseQuery {
            source,
            state: q.state,
            severity: q.severity,
            order: if oldest { "oldest" } else { "newest" },
            limit: u32::try_from(limit.clamp(1, 100)).unwrap_or(100),
            offset,
            ..CaseQuery::default()
        };
        match api.cases(&query) {
            Ok(page) => {
                let items = page.get("cases").and_then(serde_json::Value::as_array);
                let rows: Vec<Row> = items.into_iter().flatten().filter_map(Row::from_offline).collect();
                let skipped = items.map_or(0, Vec::len) != rows.len();
                let total = if skipped { None } else { page.get("total").and_then(serde_json::Value::as_u64) };
                let has_more = page.get("has_more").and_then(serde_json::Value::as_bool).unwrap_or(false)
                    || total.is_some_and(|t| offset.saturating_add(rows.len() as u64) < t);
                Ok(Batch { rows, total, has_more, note: None })
            }
            Err(e) => Err(Unread::Failed(e.reason)),
        }
    };
    assemble(q, now, answers, looks_in, reader)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_value_round_trips_and_unknown_or_malformed_ones_are_ignored() {
        let full = ListQuery::parse(Some("q=evt-4e&state=needs_review&severity=high&from=network&input=unifi&store=archived&time=7d&sort=severe&page=3"));
        assert_eq!(full.search.as_deref(), Some("evt-4e"));
        assert_eq!((full.state, full.severity, full.origin, full.input), (Some("needs_review"), Some("high"), Some(Origin::Network), Some("unifi")));
        assert_eq!((full.store(), full.since, full.sort, full.page), (CaseStore::Archived, Some(Since::Week), Sort::Severe, 3));
        assert_eq!(ListQuery::parse(full.href().split_once('?').map(|(_, q)| q)), full);
        for o in Origin::ALL {
            let q = ListQuery { origin: Some(o), page: 1, ..ListQuery::default() };
            assert_eq!(ListQuery::parse(q.href().split_once('?').map(|(_, x)| x)), q);
        }
        for s in Since::ALL {
            let q = ListQuery { since: Some(s), page: 1, ..ListQuery::default() };
            assert_eq!(ListQuery::parse(q.href().split_once('?').map(|(_, x)| x)), q);
        }
        for s in Sort::ALL {
            let q = ListQuery { sort: s, page: 1, ..ListQuery::default() };
            assert_eq!(ListQuery::parse(q.href().split_once('?').map(|(_, x)| x)), q);
        }
        for store in [CaseStore::Hot, CaseStore::Archived, CaseStore::Sealed] {
            let q = ListQuery { store: StoreChoice(store), page: 1, ..ListQuery::default() };
            assert_eq!(ListQuery::parse(q.href().split_once('?').map(|(_, x)| x)), q);
        }
        let plain = ListQuery::parse(None);
        assert_eq!((plain.href(), plain.page), (PATH.to_owned(), 1));
        for junk in [
            "state=x", "severity=<b>", "from=space", "input=../x", "store=%27", "time=1y", "sort=random", "page=0", "page=x",
            "page=1001", "page=-1", "page=99999", "unknown=1", "q=", "q=%00%01", "nothing", "&&&", "=x", "%zz=1",
        ] {
            let q = ListQuery::parse(Some(junk));
            assert_eq!(q, ListQuery { page: 1, ..ListQuery::default() }, "{junk}");
            assert_eq!(q.href(), PATH, "{junk}");
        }
        // The first of a repeated key counts; an over-long address is ignored as a whole.
        assert_eq!(ListQuery::parse(Some("severity=low&severity=high")).severity, Some("low"));
        assert_eq!(ListQuery::parse(Some(&format!("severity=high&x={}", "a".repeat(MAX_QUERY_BYTES)))).severity, None);
        // Older links keep working.
        let old = ListQuery::parse(Some("store=hot&state=needs_review&severity=high&input=truenas&page=2"));
        assert_eq!(old.href(), "/case-list?state=needs_review&severity=high&input=truenas&page=2");
    }

    #[test]
    fn the_search_term_is_bounded_cleaned_and_encoded_in_links() {
        assert_eq!(clean_search("  two   words \t"), Some("two words".into()));
        assert_eq!(clean_search("a\u{202e}b\u{200b}c\u{1f6e1}d\u{0}"), Some("abcd".into()));
        assert_eq!(clean_search(&"x".repeat(200)).map(|s| s.chars().count()), Some(MAX_SEARCH_CHARS));
        assert_eq!(clean_search("<script>&\""), Some("<script>&\"".into()));
        assert_eq!(clean_search("\u{1f6e1}"), None);
        let q = ListQuery::parse(Some("q=%3Cb%3E+%26+x%22y"));
        assert_eq!(q.search.as_deref(), Some("<b> & x\"y"));
        assert_eq!(q.href(), "/case-list?q=%3Cb%3E%20%26%20x%22y");
        assert_eq!(ListQuery::parse(q.href().split_once('?').map(|(_, x)| x)), q);
    }

    #[test]
    fn removing_one_choice_keeps_the_others_and_goes_back_to_the_first_page() {
        let q = ListQuery::parse(Some("q=4e&severity=high&from=sensors&time=today&sort=oldest&page=4"));
        let parts: Vec<Part> = q.chosen().into_iter().map(|(p, _)| p).collect();
        assert_eq!(parts, [Part::Search, Part::Severity, Part::Origin, Part::Since, Part::Sort]);
        assert_eq!(q.without(Part::Severity).href(), "/case-list?q=4e&from=sensors&time=today&sort=oldest");
        assert_eq!(q.without(Part::Search).href(), "/case-list?severity=high&from=sensors&time=today&sort=oldest");
        assert_eq!(q.without(Part::Sort).href(), "/case-list?q=4e&severity=high&from=sensors&time=today");
        assert_eq!(q.at_page(2).href(), "/case-list?q=4e&severity=high&from=sensors&time=today&sort=oldest&page=2");
    }

    fn row(id: u32, state: &str, severity: &str, at: f64) -> Row {
        Row {
            id: format!("evt-{id:064x}"), name: None, rule: Some("5715".into()), machine: None, at: Some(at),
            state: state.into(), severity: pick(severity, &SEVERITIES), input: "alerts",
        }
    }

    #[test]
    fn search_looks_only_in_manager_made_fields() {
        let mut r = row(0xabc, "pending", "low", 0.0);
        assert!(r.matches("ABC") && r.matches("5715") && r.matches("abc 5715") && !r.matches("abc 9999"));
        assert!(!r.matches("files"));
        r.machine = Some("files.example".into());
        assert!(r.matches("files"));
        // A live row's alert text never reaches the row, so it cannot be found by it.
        let live = crate::live::LiveCaseRow {
            id: format!("evt-{}", "1".repeat(64)), store: CaseStore::Hot, observed_at: None, severity: Some("high".into()),
            input: "unifi", description: Some("needle on the watched machine".into()), state: "pending".into(), attempts: None, created: None,
            rule: None, rule_name: None, machine: None,
        };
        assert!(!Row::from_live(&live).matches("needle"));
        let item = serde_json::json!({"event_id": format!("evt-{}", "2".repeat(64)), "description": "needle", "signature": "needle",
            "signature_id": "needle", "state": "pending", "created_at": 5.0});
        let offline = Row::from_offline(&item).unwrap();
        assert!(!offline.matches("needle") && offline.rule.is_none());
    }

    #[test]
    fn the_page_filters_and_sorts_what_the_reader_cannot_and_says_how_far_it_looked() {
        let rows: Vec<Row> = (0..150).map(|i| row(i, if i % 3 == 0 { "needs_review" } else { "pending" }, if i % 5 == 0 { "high" } else { "low" }, 1_000_000.0 - f64::from(i) * 3600.0)).collect();
        let reader = |rows: Vec<Row>| move |offset: u64, limit: usize, _: bool| -> Result<Batch, Unread> {
            let o = offset as usize;
            Ok(Batch { rows: rows.iter().skip(o).take(limit).cloned().collect(), total: Some(rows.len() as u64), has_more: o + limit < rows.len(), note: None })
        };
        let answers = Answers { search: false, input: true, origin_imported: false, origin: false, since: false, oldest: false, severe: false, step: 20 };
        // Exact: the reader's own page and count.
        let plain = assemble(&ListQuery::parse(Some("page=2")), 1_000_000.0, answers, "x", reader(rows.clone()));
        assert_eq!((plain.count, plain.rows.len(), plain.older, plain.looked), (Some(Count::Exact(150)), 20, true, 20));
        // Sorted by severity: within the newest 100, grouped by how they stand, high first.
        let severe = assemble(&ListQuery::parse(Some("sort=severe")), 1_000_000.0, answers, "x", reader(rows.clone()));
        assert_eq!(severe.count, Some(Count::AmongNewest { matched: 100, looked: 100 }));
        assert_eq!(severe.here_only, ["the order"]);
        assert!(severe.rows.iter().all(|r| r.state == "needs_review"));
        assert_eq!(severe.rows.first().map(|r| r.severity), Some(Some("high")));
        // Today: the reader is read only until the cases are older than the start of the day,
        // and the count is then exact.
        let today = assemble(&ListQuery::parse(Some("time=today")), 1_000_000.0, answers, "x", reader(rows.clone()));
        let start = Since::Today.cutoff(1_000_000.0);
        let expected = rows.iter().filter(|r| r.at.unwrap() >= start).count() as u64;
        assert_eq!((today.count, today.here_only.len()), (Some(Count::Exact(expected)), 0));
        // A busy store after the first read: the list may be short.
        let mut calls = 0;
        let flaky = assemble(&ListQuery::parse(Some("q=evt")), 0.0, answers, "x", |offset, limit, _| {
            calls += 1;
            if calls > 1 { Err(Unread::Busy) } else { reader(rows.clone())(offset, limit, false) }
        });
        assert_eq!((flaky.short, flaky.count, flaky.rows.len()), (Some(Unread::Busy), Some(Count::AmongNewest { matched: 20, looked: 20 }), 20));
        let busy = assemble(&ListQuery::parse(Some("q=evt")), 0.0, answers, "x", |_, _, _| Err(Unread::Busy));
        assert_eq!((busy.unreadable, busy.count), (Some(Unread::Busy), None));
    }

    /// A reader that records what it is asked and answers one empty page.
    struct Asked {
        answers: bool,
        seen: std::sync::Mutex<Vec<LiveCaseQuery>>,
    }

    impl LiveSource for Asked {
        fn health(&self) -> LiveReading<serde_json::Value> {
            LiveReading::Unavailable("x")
        }
        fn cases(&self, query: &LiveCaseQuery) -> LiveReading<crate::live::LiveCasePage> {
            if let Ok(mut seen) = self.seen.lock() {
                seen.push(query.clone());
            }
            LiveReading::Available(crate::live::LiveCasePage { rows: Vec::new(), total: Some(0), has_more: false, sealed_scope: None })
        }
        fn case(&self, _: &str) -> LiveReading<Option<crate::live::LiveCase>> {
            LiveReading::Available(None)
        }
        fn notifications(&self, _: &crate::live::LiveNotificationQuery) -> LiveReading<crate::live::LiveNotifications> {
            LiveReading::Unavailable("x")
        }
        fn source(&self) -> LiveReading<crate::live::LiveSourceReport> {
            LiveReading::Unavailable("x")
        }
        fn answers_case_query(&self) -> bool {
            self.answers
        }
    }

    #[test]
    fn a_reader_that_answers_the_whole_request_is_given_it_and_any_other_is_not() {
        let now = 1_700_000_000.0;
        let q = ListQuery::parse(Some("q=files+5715&from=sensors&time=7d&sort=severe&state=pending&page=2"));
        let full = Asked { answers: true, seen: std::sync::Mutex::new(Vec::new()) };
        let listing = read_live(&full, &q, now);
        let seen = full.seen.lock().map(|s| s.clone()).unwrap_or_default();
        assert_eq!(seen.len(), 1, "one read: the reader's own page");
        let asked = &seen[0];
        assert_eq!((asked.search.as_deref(), asked.origin, asked.sort, asked.page), (Some("files 5715"), Some(Origin::Sensors), Sort::Severe, 2));
        assert_eq!((asked.state, asked.since), (Some("pending"), Some(now - 7.0 * 86_400.0)));
        assert!(listing.here_only.is_empty() && listing.looks_in == LIVE_SEARCHES_IN);
        assert_eq!(listing.count, Some(Count::Exact(0)));
        // An older reader is given only what readers answered before.
        let older = Asked { answers: false, seen: std::sync::Mutex::new(Vec::new()) };
        let listing = read_live(&older, &q, now);
        let seen = older.seen.lock().map(|s| s.clone()).unwrap_or_default();
        assert!(!seen.is_empty());
        assert!(seen.iter().all(|a| a.search.is_none() && a.origin.is_none() && a.since.is_none() && a.sort == Sort::Newest));
        assert_eq!(listing.looks_in, LIVE_LOOKS_IN);
    }

    #[test]
    fn a_sensor_case_is_told_apart_from_an_imported_alert_by_the_manager_s_mark() {
        use crate::live::{SENSOR_INPUT_MARK, input_of_event};
        assert_eq!(input_of_event(Some("wazuh-alert"), Some(SENSOR_INPUT_MARK)), "agents");
        assert_eq!(input_of_event(Some("wazuh-alert"), None), "alerts");
        assert_eq!(input_of_event(Some("wazuh-alert"), Some("something else")), "alerts");
        assert_eq!(input_of_event(Some("unifi-cef-v1"), None), "unifi");
        assert_eq!(input_of_event(Some(crate::live::FLOW_FORMAT), None), "flow");
        assert!(Origin::Sensors.holds("agents") && Origin::Network.holds("flow") && Origin::Imported.holds("alerts"));
        assert!(!Origin::Imported.holds("agents") && !Origin::Sensors.holds("alerts"));
    }
}
