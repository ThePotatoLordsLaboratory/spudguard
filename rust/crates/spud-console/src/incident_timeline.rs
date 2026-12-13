//! One bounded, read-only incident timeline for a single case.
//!
//! [`build`] joins records the caller already validated and fetched (case events, deterministic
//! findings, AI reviews, notification deliveries, operator decisions, response and recovery
//! receipts) and [`render_incident_timeline_html`] draws them. Off by default: only
//! [`crate::case_sections`] calls either, on a case page, and only when
//! [`crate::api::Config::incident_timeline`] is set.
//!
//! Rules:
//! - One case: an item naming another case refuses the whole timeline.
//! - Order is never invented. Each item keeps its source's sequence number, the time it was
//!   received and, apart from that, the time its source says. Items of one stream stay in their
//!   sequence; streams are merged by received time. Wherever those two disagree, or a time is
//!   missing, invalid, equal to another's or from a clock nobody vouches for, the entry carries
//!   [`Entry::clock_order_uncertain`] and the reasons, and the timeline says so at the top.
//! - Bounds are shown: more than [`MAX_TIMELINE_ENTRIES`] entries keeps the first and the last
//!   ones, with the number left out between them.
//! - Every text passes through [`crate::redact::redact`] while building, so the timeline value
//!   itself never holds the unredacted text.
//!
//! Pure: no I/O, clock, store or network, and no action or approval.

use std::collections::{BTreeMap, BTreeSet};

use maud::{Markup, html};
use serde::Serialize;

use crate::case_detail::{
    CaseReview, Closing, RulesConclusion, StepKind, SystemStep, action_words, class_words, disposition_words, not_acted_words,
    not_asked_words, outcome_words,
};
use crate::logic::{Tone, format_time};
use crate::looks::{Look, answer_words, person_words};
use crate::redact::{Tally, redact};
use crate::sources::{TimelineEntry, TimelineKind};
use crate::validate::{is_code, is_event_id};
use crate::views::case_page::CLOCK_AHEAD_SECONDS;
use crate::views::{card, fold, notice, safe_text};

/// Most entries kept; more is marked [`IncidentTimeline::truncated_at_bound`].
pub const MAX_TIMELINE_ENTRIES: usize = 256;
/// Of those, how many are the earliest when some must be left out; the rest are the latest.
pub const FIRST_ENTRIES: usize = 128;
/// Most items one call accepts; more is refused whole.
pub const MAX_TIMELINE_ITEMS: usize = 4096;
/// Longest text of one item, in bytes. A longer one is replaced whole by [`TEXT_TOO_LONG`]: a cut
/// made before redaction could split a secret so that it is no longer recognised.
pub const MAX_TEXT_BYTES: usize = 2048;
/// Longest text shown for one entry, in characters (after redaction).
pub const MAX_TEXT_CHARS: usize = 240;
/// Longest case id or reference, in characters.
pub const MAX_REFERENCE_CHARS: usize = 128;
/// Ceiling of the complete fragment, checked by a test.
pub const MAX_INCIDENT_TIMELINE_HTML_BYTES: usize = 1024 * 1024;
/// Shown instead of a text longer than [`MAX_TEXT_BYTES`].
pub const TEXT_TOO_LONG: &str = "[text longer than this page shows]";

/// Latest accepted time (2100-01-01), as in `spud-cases`.
const LATEST_TIME: f64 = 4_102_444_800.0;

/// Fixed, input-free refusal.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
#[error("{code}")]
pub struct IncidentTimelineError {
    code: &'static str,
}

impl IncidentTimelineError {
    /// Stable, log-safe code.
    pub fn code(&self) -> &'static str {
        self.code
    }
}

const IDENTIFIER: IncidentTimelineError = IncidentTimelineError { code: "incident_timeline_identifier" };
const CASE_MISMATCH: IncidentTimelineError = IncidentTimelineError { code: "incident_timeline_case_mismatch" };
const INPUT_BOUND: IncidentTimelineError = IncidentTimelineError { code: "incident_timeline_input_bound" };

type Result<T> = std::result::Result<T, IncidentTimelineError>;

// ------------------------------------------------------------------------------------- input

/// What a record on the timeline is.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum EntryKind {
    /// The case's own event.
    CaseEvent,
    /// What a rule or another deterministic step concluded.
    Finding,
    /// A model's review. Advice.
    AiReview,
    /// A notification's delivery record.
    Notification,
    /// What a person decided or answered.
    OperatorDecision,
    /// A response step, as recorded.
    ResponseReceipt,
    /// A recovery or rollback step, as recorded.
    RecoveryReceipt,
}

impl EntryKind {
    /// Plain words for the page.
    pub const fn words(self) -> &'static str {
        match self {
            EntryKind::CaseEvent => "Case event",
            EntryKind::Finding => "Finding",
            EntryKind::AiReview => "AI review",
            EntryKind::Notification => "Notification",
            EntryKind::OperatorDecision => "Operator decision",
            EntryKind::ResponseReceipt => "Response record",
            EntryKind::RecoveryReceipt => "Recovery record",
        }
    }

    /// The stream an item of this kind belongs to unless its maker names another.
    pub const fn stream(self) -> &'static str {
        match self {
            EntryKind::CaseEvent => "case_event",
            EntryKind::Finding => "finding",
            EntryKind::AiReview => "ai_review",
            EntryKind::Notification => "notification",
            EntryKind::OperatorDecision => "operator_decision",
            EntryKind::ResponseReceipt => "response_receipt",
            EntryKind::RecoveryReceipt => "recovery_receipt",
        }
    }
}

/// Whose clock a received time was read from.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ReceiptClock {
    /// The manager's.
    Manager,
    /// The console's.
    Console,
    /// The gateway's.
    Gateway,
    /// Not said.
    Unknown,
}

impl ReceiptClock {
    /// Plain words for the page.
    pub const fn words(self) -> &'static str {
        match self {
            ReceiptClock::Manager => "manager's clock",
            ReceiptClock::Console => "console's clock",
            ReceiptClock::Gateway => "gateway's clock",
            ReceiptClock::Unknown => "clock not recorded",
        }
    }
}

/// One record, as the caller supplies it. The text is untrusted.
#[derive(Clone, Debug, PartialEq)]
pub struct TimelineItem {
    /// The case it belongs to.
    pub case_id: String,
    /// What it is.
    pub kind: EntryKind,
    /// The stream its sequence number counts in (a code, never shown). Sequence numbers of
    /// different streams are never compared.
    pub stream: String,
    /// Its place in that stream, if the source numbers its records.
    pub sequence: Option<u64>,
    /// When it was received or recorded (Unix seconds), on [`TimelineItem::receipt_clock`].
    pub received_at: Option<f64>,
    /// Whose clock that was.
    pub receipt_clock: ReceiptClock,
    /// When the source says it happened (Unix seconds, the source's own clock).
    pub source_observed_at: Option<f64>,
    /// The record itself says its source's clock is not trusted.
    pub source_clock_untrusted: bool,
    /// What happened, in a sentence.
    pub text: String,
    /// The record's reference (letters, digits, `.`, `_`, `:` and `-`, at most 128).
    pub reference: Option<String>,
}

impl TimelineItem {
    /// An item with no sequence, time or reference: the caller fills in what it has.
    pub fn new(case_id: &str, kind: EntryKind, text: impl Into<String>) -> Self {
        TimelineItem {
            case_id: case_id.to_owned(),
            kind,
            stream: kind.stream().to_owned(),
            sequence: None,
            received_at: None,
            receipt_clock: ReceiptClock::Unknown,
            source_observed_at: None,
            source_clock_untrusted: false,
            text: text.into(),
            reference: None,
        }
    }

    fn at(mut self, received_at: Option<f64>, clock: ReceiptClock) -> Self {
        self.received_at = received_at;
        self.receipt_clock = clock;
        self
    }

    /// The model's review, in fixed words: never the model's own. `None` while it waits, which is
    /// a state and not a record of something that happened.
    pub fn from_review(case_id: &str, review: &CaseReview) -> Option<Self> {
        let (text, at) = match review {
            CaseReview::Waiting => return None,
            CaseReview::NotAsked(code) => {
                (format!("The model was not asked. {}", not_asked_words(code).unwrap_or("The reason is one this console has no words for.")), None)
            }
            CaseReview::Asked(attempt) => {
                let said = match &attempt.answer {
                    Some(answer) => format!("The model's reading: {}.", disposition_words(&answer.disposition).1),
                    None => outcome_words(&attempt.outcome).unwrap_or("The call to the model ended without an answer.").to_owned(),
                };
                (said, attempt.at)
            }
        };
        Some(Self::new(case_id, EntryKind::AiReview, text).at(at, ReceiptClock::Manager))
    }

    /// What the rules concluded.
    pub fn from_rules(case_id: &str, rules: &RulesConclusion) -> Self {
        let text = match &rules.closing {
            Closing::WouldClose(class) => {
                format!("The rules would close the case: {}.", class_words(class).unwrap_or_else(|| "a class this console has no words for".into()))
            }
            Closing::StaysOpen => "The rules keep the case open for a person.".into(),
            Closing::NotDecided(_) => "The rules had not decided.".into(),
        };
        Self::new(case_id, EntryKind::Finding, text).at(rules.decided_at, ReceiptClock::Manager)
    }

    /// What the system did, or in trial would have done.
    pub fn from_step(case_id: &str, step: &SystemStep) -> Self {
        let action = |class: &str| action_words(class).unwrap_or("an action this console has no words for");
        let text = match &step.kind {
            StepKind::KeptOpen => "Kept open for a person.".to_owned(),
            StepKind::Closed(class) => {
                format!("Closed: {}.", class_words(class).unwrap_or_else(|| "a class this console has no words for".into()))
            }
            StepKind::Action(class) => format!("Action recorded: {}.", action(class)),
            StepKind::Waiting(class) => format!("Waits for the owner's answer before it would {}.", action(class)),
            StepKind::NotActed(class, why) => format!("Did not {}: {}.", action(class), not_acted_words(why)),
            StepKind::NoAction => "No action class would act.".to_owned(),
        };
        let text = if step.for_real { text } else { format!("In trial, nothing was changed. {text}") };
        // Keeping a case open or closing it is a conclusion; only the rest is a response.
        let kind = match &step.kind {
            StepKind::KeptOpen | StepKind::Closed(_) => EntryKind::Finding,
            _ => EntryKind::ResponseReceipt,
        };
        // Whole seconds since 1970 are far below 2^53, so this cast is exact.
        Self::new(case_id, kind, text).at(step.at.map(|t| t as f64), ReceiptClock::Manager)
    }

    /// An owner's answer on this console. The note is the owner's own text and is left out.
    pub fn from_answer(case_id: &str, answer: &crate::answers::StoredAnswer) -> Self {
        let text = match (answer.answer.as_str(), answer.wrong) {
            ("right", _) => "Answered: this was right.".to_owned(),
            ("wrong", Some(wrong)) => format!("Answered: this was wrong. {}.", wrong.words()),
            ("wrong", None) => "Answered: this was wrong.".to_owned(),
            _ => "An answer this console cannot read.".to_owned(),
        };
        let mut item = Self::new(case_id, EntryKind::OperatorDecision, text).at(Some(answer.at as f64), ReceiptClock::Console);
        item.stream = "console_answer".to_owned();
        item.sequence = Some(answer.seq);
        item
    }

    /// A look the manager keeps. `None` for one that is not whole. The reason text is left out.
    pub fn from_look(case_id: &str, look: &Look) -> Option<Self> {
        look.whole().then(|| {
            let who = if look.owner() { "the owner" } else { person_words(look) };
            Self::new(case_id, EntryKind::OperatorDecision, format!("Looked at by {who}: {}.", answer_words(look)))
                .at(look.at, ReceiptClock::Manager)
        })
    }

    /// A line of the case file's existing timeline. Its sequence numbers count within a source
    /// the line does not name, so `stream` names it.
    pub fn from_case_file(case_id: &str, stream: &str, entry: &TimelineEntry) -> Self {
        let kind = match entry.kind {
            TimelineKind::Detected | TimelineKind::Other => EntryKind::CaseEvent,
            TimelineKind::Finding => EntryKind::Finding,
            TimelineKind::AiReview => EntryKind::AiReview,
            TimelineKind::Notified => EntryKind::Notification,
            TimelineKind::Operator => EntryKind::OperatorDecision,
            TimelineKind::Response => EntryKind::ResponseReceipt,
        };
        let mut item = Self::new(case_id, kind, entry.text.clone()).at(entry.received_at, ReceiptClock::Manager);
        item.stream = stream.to_owned();
        item.sequence = entry.source_seq;
        item.source_observed_at = entry.event_at;
        item
    }
}

// ------------------------------------------------------------------------------------ output

/// Why an entry's place on the timeline is uncertain.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Doubt {
    /// No received time.
    NoTime,
    /// A received or source time that is not a valid time (not shown).
    InvalidTime,
    /// The source's sequence and the received times give different orders.
    SequenceDisagrees,
    /// Another record of the same stream has the same sequence number.
    DuplicateSequence,
    /// Another record has exactly the same received time, and no sequence tells them apart.
    SameTime,
    /// The source says it happened after it was received.
    SourceClockAhead,
    /// The record says its source's clock is not trusted.
    SourceClockUntrusted,
    /// Nothing says whose clock the received time came from.
    UnknownClock,
}

impl Doubt {
    /// A sentence for the page.
    pub const fn words(self) -> &'static str {
        match self {
            Doubt::NoTime => "No received time.",
            Doubt::InvalidTime => "A recorded time is not a valid time.",
            Doubt::SequenceDisagrees => "The source's numbering and the received times disagree.",
            Doubt::DuplicateSequence => "Another record has the same number.",
            Doubt::SameTime => "Another record has the same time.",
            Doubt::SourceClockAhead => "The source's clock is ahead of ours.",
            Doubt::SourceClockUntrusted => "The source's clock is not trusted.",
            Doubt::UnknownClock => "The clock is not recorded.",
        }
    }
}

/// One entry, redacted and bounded.
#[derive(Clone, Debug, PartialEq, Serialize)]
#[non_exhaustive]
pub struct Entry {
    /// What it is.
    pub kind: EntryKind,
    /// The source's sequence number, as supplied.
    pub sequence: Option<u64>,
    /// When it was received, if that is a valid time.
    pub received_at: Option<f64>,
    /// Whose clock that was.
    pub receipt_clock: ReceiptClock,
    /// When the source says it happened, if that is a valid time.
    pub source_observed_at: Option<f64>,
    /// The text, redacted and bounded.
    pub text: String,
    /// The reference, redacted.
    pub reference: Option<String>,
    /// Its place on the timeline cannot be proven.
    pub clock_order_uncertain: bool,
    /// Why, in a fixed order.
    pub doubts: Vec<Doubt>,
}

/// The timeline of one case. Built only by [`build`].
#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct IncidentTimeline {
    case_id: String,
    clock_order_uncertain: bool,
    clocks_differ: bool,
    uncertain_entries: usize,
    truncated_at_bound: bool,
    total: usize,
    source_incomplete: bool,
    redactions: Tally,
    entries: Vec<Entry>,
}

impl IncidentTimeline {
    /// The case, redacted.
    pub fn case_id(&self) -> &str {
        &self.case_id
    }

    /// The order of some entries cannot be proven.
    pub fn clock_order_uncertain(&self) -> bool {
        self.clock_order_uncertain
    }

    /// The received times come from more than one clock.
    pub fn clocks_differ(&self) -> bool {
        self.clocks_differ
    }

    /// How many of all the entries, kept or not, have an uncertain place.
    pub fn uncertain_entries(&self) -> usize {
        self.uncertain_entries
    }

    /// Entries were left out at [`MAX_TIMELINE_ENTRIES`].
    pub fn truncated_at_bound(&self) -> bool {
        self.truncated_at_bound
    }

    /// Entries left out, between the first [`FIRST_ENTRIES`] and the rest.
    pub fn omitted(&self) -> usize {
        self.total.saturating_sub(self.entries.len())
    }

    /// Every entry joined, kept or not.
    pub fn total(&self) -> usize {
        self.total
    }

    /// The caller said that a source could not be read whole.
    pub fn source_incomplete(&self) -> bool {
        self.source_incomplete
    }

    /// Redactions made in the entries kept.
    pub fn redactions(&self) -> Tally {
        self.redactions
    }

    /// The entries kept, in order.
    pub fn entries(&self) -> &[Entry] {
        &self.entries
    }
}

// ----------------------------------------------------------------------------------- joining

fn valid_time(t: Option<f64>) -> Option<f64> {
    t.filter(|t| t.is_finite() && *t > 0.0 && *t <= LATEST_TIME)
}

/// One item being placed.
struct Placed<'a> {
    item: &'a TimelineItem,
    received: Option<f64>,
    observed: Option<f64>,
    /// Where it goes: its received time, moved only as far as its stream's sequence requires.
    place: Option<f64>,
    doubts: BTreeSet<Doubt>,
}

impl<'a> Placed<'a> {
    fn new(item: &'a TimelineItem) -> Self {
        let received = valid_time(item.received_at);
        let observed = valid_time(item.source_observed_at);
        let mut doubts = BTreeSet::new();
        if item.received_at.is_none() {
            doubts.insert(Doubt::NoTime);
        }
        if (item.received_at.is_some() && received.is_none()) || (item.source_observed_at.is_some() && observed.is_none()) {
            doubts.insert(Doubt::InvalidTime);
        }
        if matches!((received, observed), (Some(r), Some(o)) if o > r + CLOCK_AHEAD_SECONDS) {
            doubts.insert(Doubt::SourceClockAhead);
        }
        if item.source_clock_untrusted {
            doubts.insert(Doubt::SourceClockUntrusted);
        }
        if item.receipt_clock == ReceiptClock::Unknown {
            doubts.insert(Doubt::UnknownClock);
        }
        Placed { item, received, observed, place: received, doubts }
    }

    /// The whole order: place first (none last), then the stream's own sequence, then the content,
    /// so the same items give the same timeline whatever order they came in.
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        let time = |a: Option<f64>, b: Option<f64>| match (a, b) {
            (Some(a), Some(b)) => a.total_cmp(&b),
            (a, b) => a.is_none().cmp(&b.is_none()),
        };
        let seq = |s: Option<u64>| (s.is_none(), s);
        let (a, b) = (self.item, other.item);
        time(self.place, other.place)
            .then_with(|| a.stream.cmp(&b.stream))
            .then_with(|| seq(a.sequence).cmp(&seq(b.sequence)))
            .then_with(|| time(self.received, other.received))
            .then_with(|| a.kind.cmp(&b.kind))
            .then_with(|| a.text.cmp(&b.text))
            .then_with(|| a.reference.cmp(&b.reference))
            .then_with(|| time(self.observed, other.observed))
            .then_with(|| a.receipt_clock.cmp(&b.receipt_clock))
            .then_with(|| self.doubts.cmp(&other.doubts))
    }
}

/// Keep every stream in its sequence: an entry is placed no earlier than any before it in its
/// stream, and one without a time goes with its neighbour. `placed` must be sorted by stream and
/// sequence. Wherever that differs from the received times, the entries carry the doubt.
fn place_by_sequence(placed: &mut [Placed<'_>]) {
    for stream in placed.chunk_by_mut(|a, b| a.item.stream == b.item.stream) {
        for same in stream.chunk_by_mut(|a, b| a.item.sequence == b.item.sequence) {
            if same.len() > 1 {
                for p in same {
                    p.doubts.insert(Doubt::DuplicateSequence);
                }
            }
        }
        // Forwards: the latest time so far, and everything that contradicts it.
        let mut latest: Option<f64> = None;
        for p in stream.iter_mut() {
            if let (Some(own), Some(before)) = (p.received, latest)
                && own < before
            {
                p.doubts.insert(Doubt::SequenceDisagrees);
            }
            latest = match (latest, p.received) {
                (Some(a), Some(b)) => Some(a.max(b)),
                (a, b) => a.or(b),
            };
            p.place = latest;
        }
        // Backwards: an entry later than one that follows it contradicts that one too, and the
        // entries before the first known time go with it.
        let mut earliest: Option<f64> = None;
        let mut next_place: Option<f64> = None;
        for p in stream.iter_mut().rev() {
            if let (Some(own), Some(after)) = (p.received, earliest)
                && own > after
            {
                p.doubts.insert(Doubt::SequenceDisagrees);
            }
            earliest = match (earliest, p.received) {
                (Some(a), Some(b)) => Some(a.min(b)),
                (a, b) => a.or(b),
            };
            p.place = p.place.or(next_place);
            next_place = p.place;
        }
    }
}

/// Equal received times order nothing, unless one stream's distinct numbers do.
fn doubt_equal_times(placed: &mut [Placed<'_>]) {
    // At each time: how many entries, and the distinct (stream, number) pairs among them.
    let mut counts: BTreeMap<u64, usize> = BTreeMap::new();
    let mut numbers: BTreeMap<u64, BTreeSet<(&str, u64)>> = BTreeMap::new();
    for p in placed.iter() {
        let Some(t) = p.received else { continue };
        *counts.entry(t.to_bits()).or_default() += 1;
        if let Some(s) = p.item.sequence {
            numbers.entry(t.to_bits()).or_default().insert((p.item.stream.as_str(), s));
        }
    }
    let settled = |t: &u64, n: usize| {
        numbers.get(t).is_some_and(|of| {
            let streams: BTreeSet<&str> = of.iter().map(|(stream, _)| *stream).collect();
            of.len() == n && streams.len() == 1
        })
    };
    let tied: BTreeSet<u64> = counts.iter().filter(|(t, n)| **n > 1 && !settled(t, **n)).map(|(t, _)| *t).collect();
    for p in placed.iter_mut() {
        if p.received.is_some_and(|t| tied.contains(&t.to_bits())) {
            p.doubts.insert(Doubt::SameTime);
        }
    }
}

fn clean(text: &str, limit: usize, tally: &mut Tally) -> String {
    if text.len() > MAX_TEXT_BYTES { TEXT_TOO_LONG.to_owned() } else { safe_text(&redact(text, tally), limit) }
}

/// Join the items of one case into its timeline. `source_incomplete` is the caller's word that
/// some source could not be read whole; the page then says so.
pub fn build(case_id: &str, items: &[TimelineItem], source_incomplete: bool) -> Result<IncidentTimeline> {
    if items.len() > MAX_TIMELINE_ITEMS {
        return Err(INPUT_BOUND);
    }
    if !is_event_id(case_id) {
        return Err(IDENTIFIER);
    }
    for item in items {
        if item.case_id != case_id {
            return Err(CASE_MISMATCH);
        }
        if !is_code(&item.stream) || item.reference.as_deref().is_some_and(|r| !is_event_id(r)) {
            return Err(IDENTIFIER);
        }
    }

    let (mut numbered, unnumbered): (Vec<_>, Vec<_>) = items.iter().map(Placed::new).partition(|p| p.item.sequence.is_some());
    numbered.sort_by(|a, b| {
        (&a.item.stream, a.item.sequence).cmp(&(&b.item.stream, b.item.sequence)).then_with(|| a.cmp(b))
    });
    place_by_sequence(&mut numbered);
    let mut placed = numbered;
    placed.extend(unnumbered);
    doubt_equal_times(&mut placed);
    placed.sort_by(Placed::cmp);

    let total = placed.len();
    let uncertain_entries = placed.iter().filter(|p| !p.doubts.is_empty()).count();
    let clocks: BTreeSet<ReceiptClock> =
        placed.iter().filter(|p| p.received.is_some()).map(|p| p.item.receipt_clock).filter(|c| *c != ReceiptClock::Unknown).collect();
    let clocks_differ = clocks.len() > 1;

    let truncated_at_bound = total > MAX_TIMELINE_ENTRIES;
    let last_from = if truncated_at_bound { total - (MAX_TIMELINE_ENTRIES - FIRST_ENTRIES) } else { 0 };
    let mut redactions = Tally::default();
    let entries = placed
        .iter()
        .enumerate()
        .filter(|(i, _)| !truncated_at_bound || *i < FIRST_ENTRIES || *i >= last_from)
        .map(|(_, p)| Entry {
            kind: p.item.kind,
            sequence: p.item.sequence,
            received_at: p.received,
            receipt_clock: p.item.receipt_clock,
            source_observed_at: p.observed,
            text: clean(&p.item.text, MAX_TEXT_CHARS, &mut redactions),
            reference: p.item.reference.as_deref().map(|r| clean(r, MAX_REFERENCE_CHARS, &mut redactions)),
            clock_order_uncertain: !p.doubts.is_empty(),
            doubts: p.doubts.iter().copied().collect(),
        })
        .collect();

    Ok(IncidentTimeline {
        case_id: clean(case_id, MAX_REFERENCE_CHARS, &mut redactions),
        clock_order_uncertain: clocks_differ || uncertain_entries > 0,
        clocks_differ,
        uncertain_entries,
        truncated_at_bound,
        total,
        source_incomplete,
        redactions,
        entries,
    })
}

// --------------------------------------------------------------------------------------- page

fn row(e: &Entry) -> Markup {
    html! {
        li {
            p.when {
                @match e.received_at {
                    Some(t) => { "Received " (format_time(Some(t))) " (" (e.receipt_clock.words()) ")" }
                    None => "Received time unknown",
                }
                " · " strong { (e.kind.words()) }
                @if let Some(s) = e.sequence { " · #" (s) }
            }
            p { (e.text) }
            @if let Some(r) = &e.reference { p.fine { "Reference " code.wrap { (r) } } }
            @if let Some(t) = e.source_observed_at { p.fine { "Source says " (format_time(Some(t))) " (its own clock, unverified)." } }
            @if e.clock_order_uncertain {
                p.fine { strong { "Order uncertain." } @for d in &e.doubts { " " (d.words()) } }
            }
        }
    }
}

/// The timeline as a section of a case page. What limits it is said outside the fold.
pub fn render_incident_timeline_html(t: &IncidentTimeline) -> Markup {
    let omitted = t.omitted();
    let body = html! {
        p.fine { "Case " code.wrap { (t.case_id) } }
        @if t.clock_order_uncertain {
            @let what = match (t.uncertain_entries, t.clocks_differ) {
                (0, _) => "The received times come from more than one clock, so this may not be the order things happened.".to_owned(),
                (n, _) => format!("Entries whose times or numbers do not settle the order: {n} of {}. This may not be the order things happened.", t.total),
            };
            (notice(Tone::Warn, "Clock order uncertain.", &what))
        }
        @if t.truncated_at_bound {
            (notice(Tone::Warn, "Not every entry is shown.", &format!("Left out between the first {FIRST_ENTRIES} and the last: {omitted} of {}.", t.total)))
        }
        @if t.source_incomplete {
            (notice(Tone::Warn, "Some records could not be read.", "An entry that is missing here may still have happened."))
        }
        @if t.entries.is_empty() {
            (notice(Tone::Info, "No timeline entries recorded.", "Missing entries do not mean nothing happened."))
        } @else {
            (fold(None, &format!("Show the entries ({})", t.entries.len()), html! {
                ol.timeline {
                    @for (i, e) in t.entries.iter().enumerate() {
                        @if t.truncated_at_bound && i == FIRST_ENTRIES {
                            li { p { strong { "Entries left out here: " (omitted) "." } } }
                        }
                        (row(e))
                    }
                }
            }))
        }
        p.fine {
            "Each entry is a record. The order shows no cause: an AI review is advice, a delivery record does not show that anyone read it, and a response or recovery record does not prove its effect."
        }
        @if t.redactions.total() > 0 {
            p.fine { "Private details replaced with a marker: " (t.redactions.total()) "." }
        }
    };
    card("Incident timeline", Some("Every record of this case, read-only"), body)
}

#[cfg(test)]
#[path = "incident_timeline_tests.rs"]
mod tests;
