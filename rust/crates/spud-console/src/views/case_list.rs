//! The case list of both consoles, as the design's list pattern (`UI-DESIGN.md` section 4,
//! "Lists, tables, filters, status").
//!
//! On a phone the search field and its button stay visible at the top; every other choice sits
//! in one fold, "Filter & sort", under it. From the iPad width the stylesheet opens that fold
//! where the browser can (`::details-content`). Both are one plain GET form: no script. The
//! choices made are written above the list as words, each with a link that removes it.
//!
//! The list is one reading panel of ruled rows, one link a row, grouped by day (newest or oldest
//! first) or by how the cases stand (most severe first). A row holds only what the manager made
//! and the console's own words: never text from a watched machine. The search term the reader
//! typed is shown back only escaped, in the fenced style for typed text, and reaches links only
//! as an encoded query value.

use maud::{Markup, html};

use super::{line_mark, notice, safe_text};
use crate::case_list::{
    Count, Listing, Origin, PATH, Part, Row, Since, Sort, StoreChoice, Unread, standing, state_choice,
    store_words,
};
use crate::cases::{SEVERITIES, STATES};
use crate::live::CaseStore;
use crate::logic::{Tone, format_age, format_time};

/// What a person reads for a row's input, as a sentence ending.
fn from_words(input: &str) -> Markup {
    match input {
        "agents" => html! { "a sensor" },
        "alerts" => html! { "the imported alert file" },
        "flow" | "netsensor" => html! { "the network sensor" },
        "gateway_settings" => html! { "router settings drift" },
        "dns_counters" => html! { "the DNS counter monitor" },
        other => html! { "the " span.from { (other) } " input" },
    }
}

/// `2023-11-14T22:13:20Z` for a `<time>` element.
fn iso(at: f64) -> Option<String> {
    let t = format_time(Some(at));
    t.strip_suffix(" UTC").map(|t| format!("{}Z", t.replacen(' ', "T", 1)))
}

/// The day a time falls on, by UTC, as a day number.
fn day_of(at: f64) -> i64 {
    (at / 86_400.0).floor() as i64
}

/// "Today", "Yesterday" or "Tuesday 7 November 2023".
fn day_title(at: Option<f64>, now: f64) -> String {
    let Some(at) = at.filter(|t| t.is_finite() && *t >= 0.0) else { return "Time not known".into() };
    match day_of(now) - day_of(at) {
        0 => "Today".into(),
        1 => "Yesterday".into(),
        _ => match time::OffsetDateTime::from_unix_timestamp(at.floor() as i64) {
            Ok(t) => format!("{} {} {} {}", t.weekday(), t.day(), t.month(), t.year()),
            Err(_) => "Time not known".into(),
        },
    }
}

/// The groups of a page, in order, with their rows.
fn groups(listing: &Listing) -> Vec<(String, Vec<&Row>)> {
    let mut out: Vec<(String, Vec<&Row>)> = Vec::new();
    for r in &listing.rows {
        let title = if listing.query.sort == Sort::Severe {
            state_choice(&r.state).to_owned()
        } else {
            day_title(r.at, listing.now)
        };
        match out.last_mut() {
            Some((t, rows)) if *t == title => rows.push(r),
            _ => out.push((title, vec![r])),
        }
    }
    out
}

fn severity_words(severity: Option<&str>) -> &'static str {
    match severity {
        Some("critical") => "critical severity",
        Some("high") => "high severity",
        Some("medium") => "medium severity",
        Some("low") => "low severity",
        _ => "severity not known",
    }
}

fn row(r: &Row, now: f64) -> Markup {
    let (tone, words) = standing(&r.state);
    let named = r.name.is_some() || r.rule.is_some();
    let what = html! {
        @if let Some(name) = &r.name { (safe_text(name, 120)) }
        @else if let Some(rule) = &r.rule { "Rule " (rule) " matched" }
        @else { "A case from " (from_words(r.input)) }
    };
    html! {
        li.case-row {
            @if let Some(href) = r.href() { a.case-what href=(href) { (what) } }
            @else { span.case-what { (what) } }
            p.case-facts {
                span class={ "status " (tone.class()) } { (line_mark(tone)) (words) }
                " · " span.sev { (severity_words(r.severity)) }
                @if named { " · from " (from_words(r.input)) }
                @if let Some(m) = &r.machine { " · on " (safe_text(m, 48)) }
                " · "
                @match r.at.and_then(|at| iso(at).map(|i| (at, i))) {
                    Some((at, datetime)) => {
                        (format_age(Some(now - at))) ", "
                        time datetime=(datetime) title=(format_time(Some(at))) { (format_time(Some(at)).get(11..16).unwrap_or("")) " UTC" }
                    }
                    None => "time not known",
                }
            }
        }
    }
}

/// A select of the filter form. `current` is the code in force; the first option is "Any"
/// unless `any` is `None`.
fn choice(name: &str, label: &str, any: Option<&str>, current: Option<&str>, options: &[(&str, &str)]) -> Markup {
    let id = format!("case-{name}");
    html! {
        div.filter-field {
            label for=(id) { (label) }
            select id=(id) name=(name) {
                @if let Some(any) = any { option value="" selected[current.is_none()] { (any) } }
                @for (code, words) in options { option value=(code) selected[current == Some(*code)] { (words) } }
            }
        }
    }
}

fn search_form(l: &Listing) -> Markup {
    let q = &l.query;
    let states: Vec<(&str, &str)> = STATES.iter().map(|s| (*s, state_choice(s))).collect();
    let severities: Vec<(&str, &str)> = SEVERITIES.iter().rev().map(|s| (*s, *s)).collect();
    let origins: Vec<(&str, &str)> = Origin::ALL.iter().map(|o| (o.code(), o.words())).collect();
    let stores: Vec<(&str, &str)> = [CaseStore::Hot, CaseStore::Archived, CaseStore::Sealed].iter().map(|s| (s.name(), store_words(*s))).collect();
    let times: Vec<(&str, &str)> = Since::ALL.iter().map(|s| (s.code(), s.words())).collect();
    let sorts: Vec<(&str, &str)> = Sort::ALL.iter().map(|s| (s.code(), s.words())).collect();
    let set = q.chosen().iter().filter(|(p, _)| *p != Part::Search).count();
    html! {
        form.case-search method="get" action=(PATH) role="search" aria-label="Search and filter cases" {
            label for="case-q" { "Search cases" }
            div.search-row {
                input #case-q type="search" name="q" value=[q.search.as_deref()] maxlength=(crate::case_list::MAX_SEARCH_CHARS)
                    autocomplete="off" autocapitalize="off" spellcheck="false" enterkeyhint="search" aria-describedby="case-q-help";
                button type="submit" { "Search" }
            }
            p #case-q-help .case-help { "Looks in " (l.looks_in) ". Never in text from a watched machine." }
            details.filters {
                summary { "Filter & sort" @if set > 0 { span.filters-set { ", " (set) " chosen" } } }
                div.filter-fields {
                    (choice("state", "How it stands", Some("Any"), q.state, &states))
                    (choice("severity", "Severity", Some("Any"), q.severity, &severities))
                    (choice("from", "Where it came from", Some("Anywhere"), q.origin.map(Origin::code), &origins))
                    (choice("store", "Store", None, Some(q.store().name()), &stores))
                    (choice("time", "When", Some("Any time"), q.since.map(Since::code), &times))
                    (choice("sort", "Order", None, Some(q.sort.code()), &sorts))
                }
                @if let Some(input) = q.input { input type="hidden" name="input" value=(input); }
                button type="submit" { "Show" }
            }
        }
    }
}

fn showing(l: &Listing) -> Markup {
    let q = &l.query;
    let chosen = q.chosen();
    html! {
        @if !chosen.is_empty() {
            p.showing {
                "Showing: "
                @for (i, (part, words)) in chosen.iter().enumerate() {
                    @if i > 0 { ", " }
                    @if *part == Part::Search { "cases matching " span.typed { (q.search.as_deref().unwrap_or("")) } }
                    @else { (words) }
                    " " a.remove href=(q.without(*part).href()) aria-label=(remove_label(*part, words)) { "remove" }
                }
                ". " a.remove href=(PATH) { "Clear all" }
            }
        }
    }
}

fn remove_label(part: Part, words: &str) -> String {
    match part {
        Part::Search => "Remove the search".to_owned(),
        _ => format!("Remove {words}"),
    }
}

fn store_name(store: StoreChoice) -> String {
    format!("the {}", store_words(store.0).to_lowercase())
}

fn cases(n: u64) -> String {
    if n == 1 { "1 case".into() } else { format!("{n} cases") }
}

fn count_line(l: &Listing, count: Count) -> String {
    let store = store_name(l.query.store);
    let narrowed = l.query.narrowed();
    match count {
        Count::Exact(n) if narrowed => format!("{} {} in {store}.", cases(n), if n == 1 { "matches" } else { "match" }),
        Count::Exact(n) => format!("{} in {store}.", cases(n)),
        Count::MoreThan(n) if narrowed => format!("More than {} match in {store}.", cases(n)),
        Count::MoreThan(n) => format!("More than {} in {store}.", cases(n)),
        Count::AmongNewest { matched, looked } if narrowed => {
            format!("{matched} of the newest {} in {store} {}.", cases(looked), if matched == 1 { "matches" } else { "match" })
        }
        Count::AmongNewest { looked, .. } => format!("The newest {} in {store}.", cases(looked)),
    }
}

fn unread_notice(why: Unread, l: &Listing, partial: bool) -> Markup {
    let store = store_name(l.query.store);
    let looked = cases(l.looked as u64);
    match why {
        Unread::Busy if partial => notice(Tone::Warn, "Store busy. This list may be short.", &format!("The manager was writing after {looked} were loaded, and this page does not wait for it. Reload in a moment.")),
        Unread::Busy => notice(Tone::Warn, "Store busy. This list may be short.", "The manager was writing, and this page does not wait for it. A missing case is not proof there is none. Reload in a moment."),
        Unread::Failed(code) if code == crate::live::READ_OUT_OF_TIME => html! {
            @if partial { (notice(Tone::Unknown, "This list may be short.", &format!("Only {looked} of {store} could be read in time."))) }
            @else { (notice(Tone::Unknown, "This list may be short.", &format!("The cases of {store} could not be read in time. A missing case is not proof there is none."))) }
        },
        Unread::Failed(code) => html! {
            @if partial { (notice(Tone::Unknown, "This list may be short.", &format!("Only {looked} of {store} could be read just now."))) }
            @else { (notice(Tone::Unknown, "This list may be short.", &format!("The cases of {store} could not be read just now. A missing case is not proof there is none."))) }
            p.fine { "Code: " code { (code) } }
        },
        Unread::NotHere(words) => notice(Tone::Unknown, "This list may be short.", &format!("{words} A missing case is not proof there is none.")),
    }
}

fn join_words(parts: &[&str]) -> String {
    match parts {
        [] => String::new(),
        [one] => (*one).to_owned(),
        [rest @ .., last] => format!("{} and {last}", rest.join(", ")),
    }
}

/// This page's cases by severity (Wave 31 pass 2): critical or high, medium, low and not
/// known, each said in words. Only the rows on this page: never the whole store.
fn page_mix(rows: &[Row]) -> Markup {
    let mut mix = [0u64; 4];
    for r in rows {
        let at = match r.severity {
            Some("critical" | "high") => 0,
            Some("medium") => 1,
            Some("low") => 2,
            _ => 3,
        };
        if let Some(n) = mix.get_mut(at) {
            *n += 1;
        }
    }
    let [high, medium, low, unknown] = mix;
    let label = format!("The {} on this page: {high} critical or high, {medium} medium, {low} low, {unknown} severity not known", cases(rows.len() as u64));
    html! {
        div.case-mix role="group" aria-label="This page by severity" {
            (super::charts::share_strip(&[("f-bad", high), ("f-warn", medium), ("mix-1", low), ("f-unk", unknown)], &label))
            p.small { "On this page: " span.num { (high) } " critical or high \u{b7} " span.num { (medium) } " medium \u{b7} " span.num { (low) } " low \u{b7} " span.num { (unknown) } " severity not known." }
        }
    }
}

/// The case list page body.
pub fn render(l: &Listing) -> Markup {
    let q = &l.query;
    let groups = groups(l);
    html! {
        (search_form(l))
        (showing(l))
        @if let Some(why) = l.unreadable { (unread_notice(why, l, false)) }
        @if let Some(why) = l.short { (unread_notice(why, l, true)) }
        @if !l.here_only.is_empty() {
            (notice(Tone::Info, "Only the cases loaded.", &format!(
                "This page applies {} to the newest {} of {}, not to the whole store. Older cases are not looked at.",
                join_words(&l.here_only), cases(l.looked as u64), store_name(q.store))))
        }
        @for note in &l.notes { (notice(Tone::Info, "Part of the store.", note)) }
        @if let Some(count) = l.count {
            @if l.rows.is_empty() {
                @if q.page > 1 {
                    p.case-empty { (line_mark(Tone::Info)) "No cases on this page. " a href=(q.at_page(1).href()) { "Back to the first page" } }
                } @else if q.narrowed() {
                    p.case-empty { (line_mark(Tone::Info)) "No cases match. " a href=(PATH) { "Clear the search and filters" } }
                } @else {
                    p.case-empty { (line_mark(Tone::Info)) "No cases in " (store_name(q.store)) "." }
                }
            } @else {
                p.case-count { (count_line(l, count)) }
                (page_mix(&l.rows))
                section.case-list aria-label="Cases" {
                    @for (title, rows) in &groups {
                        h2.group-head { (title) " · " (rows.len()) }
                        ol.case-rows { @for r in rows { (row(r, l.now)) } }
                    }
                }
            }
            @if q.page > 1 || l.older {
                nav.pager aria-label="Pages" {
                    @if q.page > 1 { a href=(q.at_page(q.page - 1).href()) { "← Newer" } }
                    @if l.older { a href=(q.at_page(q.page + 1).href()) { "Older →" } }
                }
                p.fine {
                    "Page " (q.page)
                    @if let Count::Exact(t) = count { " of " (t.div_ceil(crate::case_list::ROWS as u64).max(1)) }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::case_list::{ListQuery, assemble, Answers, Batch};

    fn row(i: u32, state: &str, severity: &'static str, at: f64) -> Row {
        Row { id: format!("evt-{i:064x}"), name: None, rule: None, machine: None, at: Some(at), state: state.into(), severity: Some(severity), input: "unifi" }
    }

    fn listing(query: &str, rows: Vec<Row>) -> Listing {
        let answers = Answers { search: false, input: true, origin_imported: true, origin: false, since: false, oldest: false, severe: false, step: 20 };
        assemble(&ListQuery::parse(Some(query)), 1_700_000_200.0, answers, "the case id", move |o, n, _| {
            Ok(Batch { rows: rows.iter().skip(o as usize).take(n).cloned().collect(), total: Some(rows.len() as u64), has_more: o as usize + n < rows.len(), note: None })
        })
    }

    #[test]
    fn rows_are_grouped_by_day_or_by_how_they_stand() {
        let now = 1_700_000_200.0;
        let rows = vec![row(1, "pending", "low", now - 60.0), row(2, "needs_review", "high", now - 86_400.0), row(3, "incomplete", "critical", now - 5.0 * 86_400.0)];
        let html = render(&listing("", rows.clone())).into_string();
        assert!(html.contains("<h2 class=\"group-head\">Today · 1</h2>") && html.contains("<h2 class=\"group-head\">Yesterday · 1</h2>"));
        assert!(html.contains("<h2 class=\"group-head\">Thursday 9 November 2023 · 1</h2>"), "{html}");
        let severe = render(&listing("sort=severe", rows)).into_string();
        let review = severe.find("Waiting for your review · 1").unwrap();
        let open = severe.find("Kept open · 1").unwrap();
        assert!(review < open && severe.find("Waiting for the model · 1").unwrap() > open);
        // Each row is one link, with its standing in words and a drawn mark, severity in words
        // and the exact time.
        assert_eq!(severe.matches("<a class=\"case-what\" href=\"/cases/evt-").count(), 3);
        assert!(severe.contains("<span class=\"status tone-warn\"><span class=\"mark mark-warn\" aria-hidden=\"true\"></span>Waiting for your review</span>"));
        assert!(severe.contains("critical severity") && severe.contains("<time datetime=\"2023-11-14T22:15:40Z\" title=\"2023-11-14 22:15:40 UTC\">22:15 UTC</time>"));
        assert!(severe.contains("A case from the <span class=\"from\">unifi</span> input"));
    }

    #[test]
    fn the_search_term_is_shown_escaped_and_fenced_and_links_only_encode_it() {
        let html = render(&listing("q=%3Cscript%3Ealert(1)%3C%2Fscript%3E%22%27&severity=high", vec![])).into_string();
        assert!(!html.contains("<script") && !html.contains("alert(1)</"));
        assert!(html.contains("<span class=\"typed\">&lt;script&gt;alert(1)&lt;/script&gt;&quot;'</span>"), "{html}");
        assert!(html.contains("value=\"&lt;script&gt;alert(1)&lt;/script&gt;&quot;'\""), "{html}");
        // Links carry the term only percent-encoded.
        assert!(html.contains("href=\"/case-list?q=%3Cscript%3Ealert%281%29%3C%2Fscript%3E%22%27\""), "{html}");
        for href in html.split("href=\"").skip(1).map(|h| &h[..h.find('"').unwrap()]) {
            assert!(!href.contains('<') && !href.contains('>') && !href.contains('\'') && !href.contains(' '), "{href}");
        }
        assert!(html.contains("No cases match. <a href=\"/case-list\">Clear the search and filters</a>"));
    }

    #[test]
    fn nothing_matching_and_an_unreadable_store_are_said_differently() {
        let none = render(&listing("severity=critical", vec![])).into_string();
        assert!(none.contains("No cases match.") && !none.contains("may be short"));
        let answers = Answers { search: false, input: true, origin_imported: true, origin: false, since: false, oldest: false, severe: false, step: 20 };
        let busy = render(&assemble(&ListQuery::parse(None), 0.0, answers, "x", |_, _, _| Err(Unread::Busy))).into_string();
        assert!(busy.contains("Store busy. This list may be short.") && !busy.contains("No cases"));
        let gone = render(&assemble(&ListQuery::parse(None), 0.0, answers, "x", |_, _, _| Err(Unread::Failed("store_unavailable")))).into_string();
        assert!(gone.contains("This list may be short.") && gone.contains("store_unavailable") && !gone.contains("No cases"));
    }

    #[test]
    fn a_row_shows_the_manager_s_rule_name_its_machine_and_where_it_came_from() {
        let now = 1_700_000_200.0;
        let named = |i: u32, input: &'static str, name: Option<&str>, rule: Option<&str>, machine: Option<&str>| Row {
            name: name.map(str::to_owned),
            rule: rule.map(str::to_owned),
            machine: machine.map(str::to_owned),
            input,
            ..row(i, "pending", "high", now - f64::from(i))
        };
        let rows = vec![
            named(1, "agents", Some("Failed login <b>by</b> an unknown user."), Some("5710"), Some("files.example")),
            named(2, "alerts", None, Some("5715"), Some("desk.example")),
            named(3, "flow", Some("Flow alert: a port scan."), None, None),
            named(4, "unifi", None, None, None),
        ];
        let html = render(&listing("", rows)).into_string();
        assert!(html.contains("Failed login &lt;b&gt;by&lt;/b&gt; an unknown user.") && !html.contains("<b>by"), "{html}");
        assert!(html.contains("from a sensor · on files.example"), "{html}");
        assert!(html.contains("Rule 5715 matched") && html.contains("from the imported alert file · on desk.example"));
        assert!(html.contains("Flow alert: a port scan.") && html.contains("from the network sensor"));
        assert!(html.contains("A case from the <span class=\"from\">unifi</span> input"));
    }
}
