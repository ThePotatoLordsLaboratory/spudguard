//! Needs you: what waits for the owner, most important first, each with why it waits
//! (`UI-DESIGN.md` section 3). This slice shows and links; it takes no answers.
//!
//! The builders (`today_live`, `today_offline`) make one [`Need`] per case or condition; this
//! module orders them, counts them, says what could not be read, and draws the list. On a phone
//! each row is stacked (what, machine, when, why, link), so no row scrolls sideways.

use maud::{Markup, html};

use super::{line_mark, notice};
use crate::logic::{Tone, format_age};

/// How much a need matters. Lower comes first.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Rank {
    /// A critical case.
    Critical,
    /// The system cannot see now: a sensor silent past its limit or never delivering, an input
    /// that stopped. A latched fault on a sensor that is heard from is not this: it is an
    /// interruption that has passed, told in a sentence and never a row.
    Blind,
    /// A high case.
    High,
    /// High or critical, which of the two is not known here (a trial group, a case waiting to be
    /// stored without its level): a word that claims no more than that.
    HighOrCritical,
    /// Cases that wait for the owner whose severity this page does not know (the waiting cases the
    /// manager did not send, an entry it should not have sent): after every case known to be high
    /// or critical, before the cases kept open, since some of them may be high or critical.
    Waiting,
    /// A case kept open because no fixed rule may close its kind, or a case waiting for review.
    KeptOpen,
    /// The model could not decide, or its reviewer stopped.
    Model,
    /// Something did not match or is failing in part: an announced change, a sensor's failing
    /// source, a loss a sensor says it has not recovered from, a suggested fix waiting.
    Mismatch,
    /// Counted by yesterday's daily brief: history, shown but never counted as waiting
    /// (nothing records whether someone has looked).
    Brief,
}

impl Rank {
    /// The tone a row of this rank is drawn in.
    pub const fn tone(self) -> Tone {
        match self {
            Rank::Critical | Rank::Blind | Rank::High | Rank::HighOrCritical => Tone::Bad,
            _ => Tone::Warn,
        }
    }

    /// The status word of a row.
    pub const fn word(self) -> &'static str {
        match self {
            Rank::Critical => "Critical",
            Rank::Blind => "Not seeing",
            Rank::High => "High",
            Rank::HighOrCritical => "High or critical",
            Rank::Waiting => "Waiting",
            Rank::KeptOpen => "Kept open",
            Rank::Model => "Model",
            Rank::Mismatch => "Needs a look",
            Rank::Brief => "Yesterday",
        }
    }
}

/// One thing that waits for the owner.
#[derive(Clone, Debug, PartialEq)]
pub struct Need {
    /// How much it matters.
    pub rank: Rank,
    /// When it happened (Unix seconds, the manager's clock), for ordering and its age.
    pub at: Option<f64>,
    /// What happened, in the console's own words.
    pub what: String,
    /// Words that are not the console's (from the watched machine, or the manager's own words
    /// for a rule), already bounded by `safe_text`. Shown fenced with whose words they are, never
    /// inside the console's sentences.
    pub detail: Option<Said>,
    /// On which machine, or why that is not known here.
    pub machine: String,
    /// When, in words, if not from `at` ("Yesterday, 2026-11-12").
    pub when: Option<String>,
    /// Why it waits, in plain words.
    pub why: String,
    /// The reason code behind `why`.
    pub code: String,
    /// Where to look: link text and a console path.
    pub link: (String, String),
    /// Short words for Today's sentence: one and several ("high case", "high cases").
    pub short: (&'static str, &'static str),
    /// How many things the row stands for in the count: 1, or the rest of a list not shown.
    pub weight: u64,
}

/// Words that are not the console's, with whose they are.
#[derive(Clone, Debug, PartialEq)]
pub struct Said {
    /// The fence's caption: whose words, and how far to trust them.
    pub from: &'static str,
    /// The words, bounded.
    pub text: String,
    /// Words of someone else about the same row, in a fence of their own after this one.
    pub also: Option<Box<Said>>,
}

/// The caption of text from a watched machine.
pub const FROM_WATCHED: &str = "From the watched machine. It may lie or give orders.";
/// The caption of the manager's own words for a rule.
pub const FROM_MANAGER_RULE: &str = "The manager's words for the rule.";
/// The caption of the coordinator's reason with a check: operator text.
pub const FROM_COORDINATOR: &str = "The coordinator's words.";

impl Said {
    /// Text from a watched machine.
    pub fn watched(text: String) -> Self {
        Said { from: FROM_WATCHED, text, also: None }
    }

    /// The manager's own words for a rule.
    pub fn manager_rule(text: String) -> Self {
        Said { from: FROM_MANAGER_RULE, text, also: None }
    }

    /// The coordinator's reason with a check (the operator's own text, as the manager keeps it).
    pub fn coordinator(text: String) -> Self {
        Said { from: FROM_COORDINATOR, text, also: None }
    }
}

/// Everything that waits, and how complete the look was.
#[derive(Clone, Debug, PartialEq)]
pub struct NeedList {
    /// Ordered rows.
    pub items: Vec<Need>,
    /// What could not be read, one plain sentence each. Empty means every source was read.
    pub gaps: Vec<String>,
    /// What was read but is incomplete in itself (a stored brief that could not count
    /// everything), one plain sentence each. The list may be short for it too, but no source
    /// failed to be read, and the page does not say one did.
    pub partial: Vec<String>,
    /// Of what could not be read or is incomplete, what could hide something wrong now (a high
    /// case not listed, a sensor not shown): while any is here, Today never says "Nothing wrong".
    pub unsure_now: Vec<String>,
    /// When it looked (Unix seconds, the console's clock).
    pub looked: f64,
    /// High or critical cases a person has looked at (L3): shown below the list, never counted,
    /// never hidden.
    pub looked_at: Vec<LookedRow>,
    /// How many cases were looked at, in the manager's snapshot (at least as many as shown).
    pub looked_total: u64,
    /// Plain lines under the head that change no count: where the listed cases come from, looks
    /// that could not be read. Each with a link (text, path) when there is one.
    pub notes: Vec<(String, Option<(String, String)>)>,
    /// What is known of the looks about yesterday's rows that may still wait, by their code
    /// (`high_cases`, `announcement_mismatches`); a row not named here has no look (Z7).
    pub yesterday_looks: Vec<(String, YesterdayLook)>,
}

/// One case a person has looked at, as the "Looked at" part shows it.
#[derive(Clone, Debug, PartialEq)]
pub struct LookedRow {
    /// What the case is, in the console's words.
    pub what: String,
    /// The machine, as the manager names it.
    pub machine: String,
    /// Who looked, when and what they said, in fixed words.
    pub said: String,
    /// The coordinator's reason, when there is one.
    pub reason: Option<Said>,
    /// The other person's look too, in fixed words, when both looked (V9).
    pub other: Option<String>,
    /// Text from a watched machine about the row (a changed file's path), fenced as such.
    pub watched: Option<Said>,
    /// A case (else a row that is not a case: a would-be group, a change, a day's row).
    pub case: bool,
    /// The case's page.
    pub link: String,
    /// The owner's look decided (else the coordinator's): Today counts it under that person.
    pub by_owner: bool,
}

/// How the navigation shows the count beside "Needs you".
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum NeedsCount {
    /// This page does not count (a console without the page).
    #[default]
    NotCounted,
    /// Every source was read.
    Known(u64),
    /// Some source could not be read: at least this many.
    AtLeast(u64),
}

impl NeedsCount {
    /// The navigation label: "Needs you", "Needs you, 3", "Needs you, 3+" or "Needs you, ?".
    pub fn label(self) -> String {
        match self {
            NeedsCount::NotCounted | NeedsCount::Known(0) => "Needs you".to_owned(),
            NeedsCount::Known(n) => format!("Needs you, {n}"),
            NeedsCount::AtLeast(0) => "Needs you, ?".to_owned(),
            NeedsCount::AtLeast(n) => format!("Needs you, {n}+"),
        }
    }

    /// What a screen reader says for it.
    pub fn spoken(self) -> String {
        match self {
            NeedsCount::NotCounted => "Needs you".to_owned(),
            NeedsCount::Known(0) => "Needs you, nothing waiting".to_owned(),
            NeedsCount::Known(n) => format!("Needs you, {n} waiting"),
            NeedsCount::AtLeast(0) => "Needs you, count unknown".to_owned(),
            NeedsCount::AtLeast(n) => format!("Needs you, at least {n} waiting"),
        }
    }
}

impl NeedList {
    /// Order the rows: by rank, then the newest first; rows with no time last within a rank.
    pub fn new(mut items: Vec<Need>, gaps: Vec<String>, looked: f64) -> Self {
        items.sort_by(|a, b| {
            a.rank.cmp(&b.rank).then_with(|| match (a.at, b.at) {
                (Some(x), Some(y)) => y.partial_cmp(&x).unwrap_or(std::cmp::Ordering::Equal),
                (Some(_), None) => std::cmp::Ordering::Less,
                (None, Some(_)) => std::cmp::Ordering::Greater,
                (None, None) => std::cmp::Ordering::Equal,
            })
        });
        NeedList { items, gaps, partial: Vec::new(), unsure_now: Vec::new(), looked, looked_at: Vec::new(), looked_total: 0, notes: Vec::new(), yesterday_looks: Vec::new() }
    }

    /// The same list, with what was read but is incomplete in itself.
    pub fn with_partial(mut self, partial: Vec<String>) -> Self {
        self.partial = partial;
        self
    }

    /// The same list, with the cases looked at and the notes.
    pub fn with_looks(mut self, looked_at: Vec<LookedRow>, looked_total: u64, notes: Vec<(String, Option<(String, String)>)>) -> Self {
        self.looked_at = looked_at;
        self.looked_total = looked_total.max(self.looked_at.len() as u64);
        self.notes = notes;
        self
    }

    /// "2 looked at: you 1, the coordinator 1." for Today's sentence; empty when none.
    pub fn looked_clause(&self) -> String {
        if self.looked_at.is_empty() {
            return String::new();
        }
        let cases: Vec<&LookedRow> = self.looked_at.iter().filter(|r| r.case).collect();
        let rows = (self.looked_at.len() - cases.len()) as u64;
        let owner = cases.iter().filter(|r| r.by_owner).count();
        let coordinator = cases.len() - owner;
        let mut by = Vec::new();
        if owner > 0 { by.push(format!("you {owner}")); }
        if coordinator > 0 { by.push(format!("the coordinator {coordinator}")); }
        let shown = cases.len() as u64;
        let cases_total = self.looked_total.saturating_sub(rows);
        let mut out = if cases_total > shown {
            format!(" {cases_total} looked at; of the {shown} shown: {}.", by.join(", "))
        } else if shown > 0 {
            format!(" {shown} looked at: {}.", by.join(", "))
        } else {
            String::new()
        };
        // Rows that are not cases, said apart: only the coordinator records their looks (R1).
        if rows > 0 {
            out.push_str(&format!(" {} the coordinator looked at.", super::today::counted(rows, "other row", "other rows")));
        }
        out
    }

    /// The same list, with what could hide something wrong now ([`NeedList::unsure_now`]).
    pub fn with_unsure_now(mut self, unsure: Vec<String>) -> Self {
        self.unsure_now = unsure;
        self
    }

    /// Things waiting: one per row, and the rest of a list that is not shown row by row.
    pub fn total(&self) -> u64 {
        crate::logic::total_of(self.items.iter().map(|n| n.weight))
    }

    /// Rows of yesterday's brief about a state (a silent sensor, a failing source ...): history
    /// only, shown and never counted; a state that still holds has its own row today.
    pub fn history(&self) -> u64 {
        self.items.iter().filter(|n| n.rank == Rank::Brief && n.weight == 0 && !point_event(n)).count() as u64
    }

    /// Rows of yesterday's brief about a point event (a change not matched, a high case): they
    /// may still wait, since nothing records that someone looked. While one is listed the count
    /// is a lower bound.
    pub fn may_wait(&self) -> u64 {
        self.items.iter().filter(|n| point_event(n)).count() as u64
    }

    /// Every source was read, and nothing read was incomplete in itself.
    pub fn complete(&self) -> bool {
        self.gaps.is_empty() && self.partial.is_empty()
    }

    /// The count as the navigation shows it.
    pub fn count(&self) -> NeedsCount {
        if self.exact() { NeedsCount::Known(self.total()) } else { NeedsCount::AtLeast(self.total()) }
    }

    /// Yesterday's point events by what they are: "yesterday's high cases and unexplained change".
    pub fn may_wait_words(&self) -> String {
        let words: Vec<&str> = self.items.iter().filter(|n| point_event(n)).map(point_words).collect();
        format!("yesterday's {}", words.join(" and "))
    }

    /// The same list, with what is known of the looks about yesterday's rows (Z7).
    pub fn with_yesterday_looks(mut self, looks: Vec<(String, YesterdayLook)>) -> Self {
        self.yesterday_looks = looks;
        self
    }

    fn yesterday_look(&self, code: &str) -> YesterdayLook {
        self.yesterday_looks.iter().find(|(c, _)| c == code).map_or(YesterdayLook::None, |(_, l)| *l)
    }

    /// The count is exact: the list complete and nothing of yesterday that may still wait.
    pub fn exact(&self) -> bool {
        self.complete() && self.may_wait() == 0
    }

    /// "1 high case, 2 sensors not seeing": the kinds, in order, at most `limit` of them.
    pub fn summary(&self, limit: usize) -> String {
        let mut kinds: Vec<((&str, &str), u64)> = Vec::new();
        for n in self.items.iter().filter(|n| n.weight > 0) {
            match kinds.iter_mut().find(|(k, _)| *k == n.short) {
                Some((_, c)) => *c = c.saturating_add(n.weight),
                None => kinds.push((n.short, n.weight)),
            }
        }
        let shown: Vec<String> =
            kinds.iter().take(limit).map(|((one, many), c)| super::today::counted(*c, one, many)).collect();
        let mut text = shown.join(", ");
        if kinds.len() > limit {
            text.push_str(", more");
        }
        text
    }
}

/// What the live Needs you page adds to its rows when the owner may rule on cases (Wave 33): a
/// line above the list, and per row (by the row's link) the ruling recorded and the 1-tap forms.
/// Empty: the page is exactly as before.
#[derive(Default)]
pub struct Rulings {
    /// What Line 3 decided on the case it was just asked about, and why, at the very top of the
    /// page (Wave 34, `/needs-you?decided=<case>`).
    pub prompt: Option<Markup>,
    /// A line above the list ("Sign in to rule on cases").
    pub note: Option<Markup>,
    /// A row's ruling part, by the row's link (`/cases/<id>`).
    pub per_case: std::collections::BTreeMap<String, Markup>,
    /// A case row's network glance (Wave 39E, [`super::net_evidence::glance`]), by the row's
    /// link: shown whether or not the visitor is signed in.
    pub per_case_net: std::collections::BTreeMap<String, Markup>,
}

fn row(n: &Need, now: f64, extra: Option<&Markup>, net: Option<&Markup>) -> Markup {
    let when = n.when.clone().unwrap_or_else(|| format_age(n.at.map(|t| now - t)));
    html! {
        li class={ "need " (n.rank.tone().class()) } {
            p.need-what {
                span class={ "status " (n.rank.tone().class()) } { (line_mark(n.rank.tone())) (n.rank.word()) }
                " " a href=(n.link.1) { (n.what) }
            }
            @if let Some(d) = &n.detail {
                figure.untrusted.need-detail {
                    figcaption { (d.from) }
                    p { (d.text) }
                }
                @if let Some(a) = &d.also {
                    figure.untrusted.need-detail {
                        figcaption { (a.from) }
                        p { (a.text) }
                    }
                }
            }
            dl.need-facts {
                div { dt { "Machine" } dd { (n.machine) } }
                div { dt { "When" } dd { (when) } }
                // A history row (yesterday's brief) does not wait: its own label, fixed words.
                div { dt { (if n.rank == Rank::Brief && n.weight == 0 { "Why it is listed" } else { "Why it waits" }) } dd { (n.why) " " code { (n.code) } } }
            }
            @if let Some(g) = net { (g) }
            p.need-link { a href=(n.link.1) { (n.link.0) } }
            @if let Some(x) = extra { (x) }
        }
    }
}

/// "2 items from yesterday's brief are listed below."
/// Kinds of yesterday's brief that are point events: they may still wait after midnight.
pub const POINT_EVENT_KINDS: [&str; 2] = ["announcement_mismatches", "high_cases"];

/// A row of yesterday's brief about a point event.
pub fn point_event(n: &Need) -> bool {
    n.rank == Rank::Brief && POINT_EVENT_KINDS.contains(&n.code.as_str())
}

/// "Yesterday's high cases and unexplained change may still wait: nothing here records that
/// someone has looked."
fn may_wait_words(list: &NeedList) -> String {
    // One sentence per kind of look, each true of the rows it names (Z7): never "nothing records"
    // about a row that shows a look.
    let mut out: Vec<String> = Vec::new();
    for (state, tail) in [
        (YesterdayLook::None, "nothing here records that someone has looked."),
        (YesterdayLook::NotClearing, "a look is recorded, but it did not clear them."),
        (YesterdayLook::Unknown, "whether someone has looked could not be read."),
    ] {
        let rows: Vec<&Need> = list.items.iter().filter(|n| point_event(n) && list.yesterday_look(&n.code) == state).collect();
        if rows.is_empty() {
            continue;
        }
        let words = format!("Yesterday's {}", rows.iter().map(|n| point_words(n)).collect::<Vec<_>>().join(" and "));
        let one = matches!(rows.as_slice(), [only] if only.what.starts_with("1 "));
        let tail = if one { tail.replace("them.", "it.") } else { tail.to_owned() };
        out.push(format!("{words} may still wait: {tail}"));
    }
    out.join(" ")
}

/// What is known of the looks about one of yesterday's rows that may still wait (Z7).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum YesterdayLook {
    /// No look about it.
    None,
    /// A look is recorded and did not clear it (a note, a row that has changed, the same day, a
    /// look that could not be read).
    NotClearing,
    /// Whether a look is recorded could not be read.
    Unknown,
}

fn point_words(n: &Need) -> &'static str {
    match (n.code.as_str(), n.what.starts_with("1 ")) {
        ("high_cases", true) => "high case",
        ("high_cases", false) => "high cases",
        ("announcement_mismatches", true) => "unexplained change",
        _ => "unexplained changes",
    }
}

fn history_words(n: u64) -> String {
    format!("{} from yesterday's brief {} listed below.", super::today::counted(n, "item", "items"), if n == 1 { "is" } else { "are" })
}

/// The Needs you page body.
pub fn render(list: &NeedList) -> Markup {
    render_with(list, &Rulings::default())
}

/// The Needs you page body, with the rulings part of each case row (Wave 33).
pub fn render_with(list: &NeedList, rulings: &Rulings) -> Markup {
    html! {
        @if let Some(prompt) = &rulings.prompt { (prompt) }
        @if let Some(note) = &rulings.note { (note) }
        (render_list(list, rulings))
        (looked_at_part(list))
    }
}

/// "Looked at": the cases a person has looked at, below the list (L3). Not in the count, never
/// hidden; the coordinator's reason in its own fence.
fn looked_at_part(list: &NeedList) -> Markup {
    html! {
        @if !list.looked_at.is_empty() {
            section.card.looked-at aria-label="Looked at" {
                header.card-head {
                    h2 { "Looked at" }
                    p.card-sub { "What waited for you and a person has looked at: cases of the working store (high, critical, or for review), and rows that are not cases. They are not counted above." }
                }
                ol.needs {
                    @for r in &list.looked_at {
                        li.need {
                            p.need-what { (line_mark(Tone::Info)) " " a href=(r.link) { (r.what) } }
                            @if let Some(w) = &r.watched {
                                figure.untrusted.need-detail { figcaption { (w.from) } p { (w.text) } }
                            }
                            @if let Some(reason) = &r.reason {
                                figure.untrusted.need-detail { figcaption { (reason.from) } p { (reason.text) } }
                            }
                            dl.need-facts {
                                div { dt { "Machine" } dd { (r.machine) } }
                                div { dt { "Looked at" } dd { (r.said) } }
                                @if let Some(other) = &r.other { div { dt { "Also" } dd { (other) } } }
                            }
                        }
                    }
                }
                @if list.looked_total > list.looked_at.len() as u64 {
                    p.fine { (list.looked_total - list.looked_at.len() as u64) " more looked at than are shown here; they are still not counted above." }
                }
            }
        }
    }
}

/// What waits, weighted by kind (Wave 31 pass 2): urgent (critical, not seeing, high, high or
/// critical), needs a look (a mismatch, the model), waiting (severity not known here, kept open).
/// Yesterday's brief is no part of it, nor are the looks. `None` when a sum overflows.
fn queue_mix(list: &NeedList) -> Option<[u64; 3]> {
    let mut mix = [0u64; 3];
    for n in list.items.iter().filter(|n| n.weight > 0) {
        let at = match n.rank {
            Rank::Critical | Rank::Blind | Rank::High | Rank::HighOrCritical => 0,
            Rank::Mismatch | Rank::Model => 1,
            Rank::Waiting | Rank::KeptOpen => 2,
            Rank::Brief => continue,
        };
        let slot = mix.get_mut(at)?;
        *slot = slot.checked_add(n.weight)?;
    }
    Some(mix)
}

/// The queue's mix: a bar of shares only when the count is exact and the three kinds add up to
/// it; otherwise the counts as lower bounds, and no bar.
fn queue_part(list: &NeedList) -> Markup {
    let Some([urgent, look, waiting]) = queue_mix(list) else {
        return html! { p.small { "The kinds of what waits could not be counted." } };
    };
    let sum = urgent.checked_add(look).and_then(|n| n.checked_add(waiting));
    let exact = list.exact() && sum == Some(list.total());
    let label = format!("{urgent} urgent, {look} needing a look, {waiting} waiting");
    html! {
        div.queue-mix role="group" aria-label="What waits, by kind" {
            @if exact { (super::charts::share_strip(&[("f-bad", urgent), ("f-warn", look), ("f-unk", waiting)], &label)) }
            ul.leg.inl {
                li { span.mix-sw.f-bad aria-hidden="true" {} "Urgent" span.num { @if !exact { "at least " } (urgent) } }
                li { span.mix-sw.f-warn aria-hidden="true" {} "Needs a look" span.num { @if !exact { "at least " } (look) } }
                li { span.mix-sw.f-unk aria-hidden="true" {} "Waiting" span.num { @if !exact { "at least " } (waiting) } }
            }
            @if !exact { p.small { "Lower bounds: part of the reading is missing or may still wait, so no shares are drawn." } }
        }
    }
}

fn render_list(list: &NeedList, rulings: &Rulings) -> Markup {
    let looked = crate::logic::format_time(Some(list.looked));
    html! {
        @if !list.gaps.is_empty() {
            (notice(Tone::Unknown, "This list may be short.", "Some sources could not be read, so a missing row is not proof that nothing waits."))
            ul.gaps { @for g in &list.gaps { li { (g) } } }
        } @else if !list.partial.is_empty() {
            (notice(Tone::Unknown, "This list may be short.", "Everything was read, but part of what was read is incomplete."))
        }
        @if !list.partial.is_empty() {
            ul.gaps { @for p in &list.partial { li { (p) } } }
        }
        @for (note, link) in &list.notes {
            p.fine { (note) @if let Some((text, href)) = link { " " a href=(href) { (text) } } }
        }
        @if list.items.is_empty() {
            @if list.complete() {
                p.needs-none { (line_mark(Tone::Ok)) "Nothing waits for you. Read at " (looked) "." }
            } @else {
                p.needs-none { (line_mark(Tone::Unknown)) "Nothing found, but the reading was not complete. Read at " (looked) "." }
            }
        } @else if list.total() == 0 {
            // Only yesterday's brief: its states add nothing; its point events may still wait.
            // Gate of "Nothing new waits for you": the list complete and nothing that may wait.
            // Gate of "Nothing new": the list complete. Otherwise "Nothing new found, but ...".
            @if list.may_wait() > 0 && list.complete() {
                p.needs-head { (line_mark(Tone::Warn)) "Nothing new today. " (may_wait_words(list))
                    @if list.history() > 0 { " " (history_words(list.history())) }
                    " Read at " (looked) "." }
            } @else if list.may_wait() > 0 {
                p.needs-head { (line_mark(Tone::Unknown)) "Nothing new found, but the reading was not complete. " (may_wait_words(list))
                    @if list.history() > 0 { " " (history_words(list.history())) }
                    " Read at " (looked) "." }
            } @else if list.complete() {
                p.needs-head { (line_mark(Tone::Ok)) "Nothing new waits for you. " (history_words(list.history())) " Read at " (looked) "." }
            } @else {
                p.needs-head { (line_mark(Tone::Unknown)) "Nothing new found, but the reading was not complete. " (history_words(list.history())) " Read at " (looked) "." }
            }
            ol.needs { @for n in &list.items { (row(n, list.looked, rulings.per_case.get(&n.link.1), rulings.per_case_net.get(&n.link.1))) } }
        } @else {
            p.needs-head {
                // The same as the badge: "N+" there is "At least N" here.
                @if list.exact() { (super::today::counted(list.total(), "thing waits", "things wait")) }
                @else { "At least " (super::today::counted(list.total(), "thing waits", "things wait")) }
                " for you, the most important first."
                @if list.may_wait() > 0 { " " (may_wait_words(list)) }
                @if list.history() > 0 { " " (history_words(list.history())) }
                " Read at " (looked) "."
            }
            (queue_part(list))
            ol.needs { @for n in &list.items { (row(n, list.looked, rulings.per_case.get(&n.link.1), rulings.per_case_net.get(&n.link.1))) } }
            @if rulings.per_case.is_empty() {
                p.fine { "Opening a row changes nothing. Answers are given on the live console, on a case's page, once signed in." }
            } @else {
                p.fine { "Opening a row changes nothing. A ruling, yours or Line 3's, is a label for the manager: nothing is approved, closed, contained or blocked." }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    pub(crate) fn need(rank: Rank, at: Option<f64>, what: &str) -> Need {
        Need {
            rank, at, what: what.into(), detail: None, machine: "m".into(), when: None, why: "w".into(), code: "c".into(),
            link: ("Open".into(), "/x".into()), short: ("thing", "things"), weight: 1,
        }
    }

    #[test]
    fn rows_are_ordered_by_rank_then_newest_first_and_counted() {
        let list = NeedList::new(
            vec![
                need(Rank::Brief, Some(50.0), "brief"),
                need(Rank::High, Some(10.0), "old high"),
                need(Rank::High, None, "high, no time"),
                need(Rank::Critical, Some(5.0), "critical"),
                need(Rank::High, Some(20.0), "new high"),
                need(Rank::Blind, Some(1.0), "silent"),
            ],
            vec![],
            100.0,
        );
        let order: Vec<&str> = list.items.iter().map(|n| n.what.as_str()).collect();
        assert_eq!(order, ["critical", "silent", "new high", "old high", "high, no time", "brief"]);
        assert_eq!((list.total(), list.count()), (6, NeedsCount::Known(6)));
        let short = NeedList::new(vec![need(Rank::High, None, "x")], vec!["gap".into()], 0.0);
        assert_eq!(short.count(), NeedsCount::AtLeast(1));
    }

    /// Wave 31 pass 2: the mix weighs each row by its weight, leaves yesterday's brief out,
    /// draws shares only for an exact count, and says lower bounds otherwise.
    #[test]
    fn the_queue_mix_draws_shares_only_for_an_exact_count() {
        let mut model = need(Rank::Model, None, "m");
        model.weight = 3;
        let mut brief = need(Rank::Brief, None, "b");
        brief.code = "silent".into();
        brief.weight = 0;
        let list = NeedList::new(vec![need(Rank::Critical, None, "c"), need(Rank::KeptOpen, None, "k"), model, brief], vec![], 0.0);
        assert_eq!(queue_mix(&list), Some([1, 3, 1]));
        let html = render(&list).into_string();
        assert!(html.contains("<svg class=\"seg share-strip\"") && html.contains("aria-label=\"1 urgent, 3 needing a look, 1 waiting\""), "{html}");
        let short = NeedList::new(vec![need(Rank::High, None, "h")], vec!["gap".into()], 0.0);
        let html = render(&short).into_string();
        assert!(!html.contains("share-strip") && html.contains("at least 1") && html.contains("Lower bounds"), "{html}");
        let mut huge = need(Rank::High, None, "x");
        huge.weight = u64::MAX;
        assert_eq!(queue_mix(&NeedList::new(vec![huge.clone(), huge], vec![], 0.0)), None);
    }

    #[test]
    fn the_count_reads_in_words_beside_the_label() {
        assert_eq!(NeedsCount::Known(0).label(), "Needs you");
        assert_eq!(NeedsCount::Known(3).label(), "Needs you, 3");
        assert_eq!(NeedsCount::AtLeast(2).label(), "Needs you, 2+");
        assert_eq!(NeedsCount::AtLeast(0).label(), "Needs you, ?");
        assert_eq!(NeedsCount::AtLeast(0).spoken(), "Needs you, count unknown");
    }

    #[test]
    fn an_empty_complete_list_says_so_in_one_sentence_with_the_time() {
        let html = render(&NeedList::new(vec![], vec![], 1_700_000_000.0)).into_string();
        assert!(html.contains("Nothing waits for you. Read at 2023-11-14 22:13:20 UTC."));
        assert!(!html.contains("<ol"));
        let html = render(&NeedList::new(vec![], vec!["The brief could not be read.".into()], 0.0)).into_string();
        assert!(html.contains("This list may be short.") && html.contains("The brief could not be read.") && !html.contains("Nothing waits"));
    }
}
