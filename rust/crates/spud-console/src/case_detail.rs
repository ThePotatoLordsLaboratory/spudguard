//! What a live case page needs beyond the stored record (`UI-DESIGN.md` section 3, "The case
//! page"): the evidence document the manager showed the model, the model's review, what the
//! rules concluded, and what the system did or would do. A manager's reader supplies each through
//! four methods of [`crate::live::LiveSource`]. Their default answers "not supplied"
//! ([`EVIDENCE_NOT_SUPPLIED`] and the three beside it), and the page then says plainly which parts
//! this manager does not supply yet.
//!
//! The evidence document is evidence version 2 as `spud_ai::evidence_v2` defines it
//! (`rust/crates/spudd/LIVE-ARCHITECTURE.md`, "What the reviewer is shown"). This crate does not
//! depend on `spud-ai`, so [`Evidence::read`] reads the document by its member names: strictly
//! where a wrong reading would mislead (the version, the items, the seed), leniently elsewhere,
//! and never guessing. What a person reads from it is of two kinds, kept apart here so the page
//! can keep them apart:
//!
//! - **Manager-made facts**: codes, numbers, true or false, checked addresses, the rule's plain
//!   name, the site's machine name. A string is taken as one only when it is short printable
//!   ASCII ([`plain`]); anything else is dropped, never shown as the page's own words.
//! - **Text from the watched machine**: everything under a member named `untrusted`, collected
//!   as [`Untrusted`] values for the page to fence. Nothing else is ever read from there.

use std::net::IpAddr;

use serde_json::{Map, Value as Json};

use crate::views::safe_text;

/// [`crate::live::LiveSource::case_evidence`] of a reader that does not supply it.
pub const EVIDENCE_NOT_SUPPLIED: &str = "evidence_not_supplied";
/// [`crate::live::LiveSource::case_review`] of a reader that does not supply it.
pub const REVIEW_NOT_SUPPLIED: &str = "review_not_supplied";
/// [`crate::live::LiveSource::case_rules`] of a reader that does not supply it.
pub const RULES_NOT_SUPPLIED: &str = "rules_not_supplied";
/// [`crate::live::LiveSource::case_actions`] of a reader that does not supply it.
pub const ACTIONS_NOT_SUPPLIED: &str = "actions_not_supplied";

/// Longest text from the watched machine shown for one value (the library's longest bound is
/// 300 characters; a longer value is cut here and marked cut).
pub const UNTRUSTED_CHARS: usize = 320;
/// Longest text of the model's own words shown for one value (a summary is at most 600, an
/// uncertainty line at most 200).
pub const MODEL_WORDS_CHARS: usize = 640;
/// Largest document read (the gate takes at most 16,000 characters in all).
pub const MAX_DOCUMENT_BYTES: usize = 24_000;

// ------------------------------------------------------------------------------- reader types

/// The evidence document kept for a case, as it was sent to the model.
#[derive(Clone, Debug, PartialEq)]
pub struct SentEvidence {
    /// The document exactly as sent: `evidence_version` 2, `machine`, `not_shown`, `items`, each
    /// item's `message` a string of compact JSON.
    pub document: Json,
    /// The reader recomputed the document's digest and it matched the digest kept with the review.
    /// When false the page shows none of the document and says so.
    pub digest_verified: bool,
    /// The document is the one the front line (line 1) was shown: no line 2 review kept one for
    /// this case. `false`: the document sent with the line 2 review.
    pub front_line: bool,
}

/// The model's review of one case.
#[derive(Clone, Debug, PartialEq)]
pub enum CaseReview {
    /// The model was not asked, with the manager's reason code (the codes of `review.today.
    /// not_asked` in the health record, and `review_off`, `budget_closed`, `flow_alert`,
    /// `closed_before_review`).
    NotAsked(String),
    /// Waiting for its turn with the model.
    Waiting,
    /// Asked.
    Asked(Box<ReviewAttempt>),
}

/// One call to the model about a case.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct ReviewAttempt {
    /// Manager clock when the call began.
    pub at: Option<f64>,
    /// How long the call took.
    pub seconds: Option<f64>,
    /// The evidence version shown (1 or 2).
    pub evidence_version: Option<u8>,
    /// The answer form asked for (1 or 2).
    pub verdict_version: Option<u8>,
    /// `verdict`, `invalid_answer`, `timeout`, `transport_error` or `contract_unsupported`.
    pub outcome: String,
    /// Why the answer was refused (the validator's code), when it was.
    pub refused: Option<String>,
    /// The answer, when one was accepted.
    pub answer: Option<ModelAnswer>,
    /// The fingerprint of the evidence shown (SHA-256 of the canonical document), as kept with
    /// the review.
    pub evidence_sha256: Option<String>,
    /// The digest of the model profile the reviewer used (`review.profile_sha256` of the health
    /// record when the call began).
    pub profile_sha256: Option<String>,
    /// Asked as advice with no power (`advice = 1` in the manager's review row): the model has not
    /// passed its check and the answer reached nothing. `false` for an older manager.
    pub advice: bool,
    /// Why it was asked behind the front line (`via`): `passed_on`, `check_sample` or
    /// `front_not_answered`. `None` when not said (an older manager, or no front line).
    pub via: Option<String>,
}

/// Why the second line was asked behind the front line, in a few words for "In short" and a
/// sentence for the model's part. `None` for a code this console has no words for.
pub fn via_words(via: &str) -> Option<(&'static str, &'static str)> {
    match via {
        "passed_on" => Some(("the front line passed it on", "The front line passed it on to the second line.")),
        "check_sample" => Some((
            "a check sample of the front line's would-clears",
            "It is a check sample: one in ten of the cases the front line would have cleared is asked as a check on the front line.",
        )),
        "front_not_answered" => Some(("the front line gave no answer", "The front line gave no answer for it, so the second line took it.")),
        _ => None,
    }
}

/// An accepted answer. `summary` and `uncertainty` are the model's own words: advice, which may
/// be wrong, and which may repeat text from the watched machine.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct ModelAnswer {
    /// `expected_activity`, `needs_review`, `suspicious` or `insufficient_evidence`.
    pub disposition: String,
    /// `low`, `medium` or `high`.
    pub confidence: Option<String>,
    /// It held back from deciding.
    pub abstain: bool,
    /// `consistent`, `inconsistent` or `not_assessed` (answer form 2).
    pub rule_assessment: Option<String>,
    /// `none` or one action class (answer form 2).
    pub proposed_action: Option<String>,
    /// The item ids it cited (primary and context), as the answer gave them.
    pub cited: Vec<String>,
    /// Its short summary.
    pub summary: Option<String>,
    /// What it was unsure about, at most four lines.
    pub uncertainty: Vec<String>,
}

/// How the closing step stands on a case.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Closing {
    /// It would close the case, by this class (`site_binding`, `repeat_of_closed`, ...).
    WouldClose(String),
    /// It keeps the case open for a person.
    StaysOpen,
    /// Not decided yet, with the reason code.
    NotDecided(String),
}

/// What the rules concluded about a case.
#[derive(Clone, Debug, PartialEq)]
pub struct RulesConclusion {
    /// Manager clock when it was decided.
    pub decided_at: Option<f64>,
    /// Would close, stays open or not decided.
    pub closing: Closing,
    /// The first time this rule fired on this machine.
    pub first_appearance: Option<bool>,
    /// Never-close reasons, as codes (`first_appearance` or `never_first_appearance` alike).
    pub never_close: Vec<String>,
    /// The manager kept the never-close reasons of this decision. `false` for a case that stayed
    /// open on a manager that counts its reasons by day only: `never_close` is then empty because
    /// the reasons were not kept, not because there were none.
    pub reasons_kept: bool,
}

/// One thing the system did with a case, or would have done in trial.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum StepKind {
    /// Kept it open for a person.
    KeptOpen,
    /// Closed it, by this closing class.
    Closed(String),
    /// An action, by this action class (`block_address`, ...).
    Action(String),
    /// An action of this class waits for the owner's answer before it would act.
    Waiting(String),
    /// An action of this class was not taken, with the action step's code: `denied` (the owner
    /// said no), `case_changed` (the case changed while it waited), `refused` (its conditions did
    /// not hold), `card` (it became a card for a person), `outcome_unknown`.
    NotActed(String, String),
    /// The action step looked at the case and no action class would act.
    NoAction,
}

/// One decision with its time, in trial or for real.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SystemStep {
    /// Manager clock when decided.
    pub at: Option<i64>,
    /// What.
    pub kind: StepKind,
    /// Done for real; `false` is a decision recorded in trial, which changed nothing.
    pub for_real: bool,
    /// Its end: when an action is (or would be) undone, or when a wait for the owner's answer
    /// ends. Manager clock, whole seconds.
    pub until: Option<i64>,
}

// ------------------------------------------------------------------------------- the document

/// A short printable ASCII string, as a manager-made fact; anything else is not one.
pub fn plain(value: Option<&Json>, max: usize) -> Option<String> {
    let s = value?.as_str()?;
    let ok = (1..=max).contains(&s.len()) && s.bytes().all(|b| (b' '..=b'~').contains(&b)) && !s.starts_with(' ');
    ok.then(|| s.to_owned())
}

/// A code: lower-case letters, digits, `_`, `.` and `-`, at most 64.
pub fn code(value: Option<&Json>) -> Option<String> {
    let s = value?.as_str()?;
    let ok = (1..=64).contains(&s.len()) && s.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'_' | b'.' | b'-'));
    ok.then(|| s.to_owned())
}

/// A checked address.
pub fn address(value: Option<&Json>) -> Option<IpAddr> {
    value?.as_str()?.parse().ok()
}

/// A day, `YYYY-MM-DD`, as "3 October 2026".
pub fn day_words(value: Option<&Json>) -> Option<String> {
    let s = value?.as_str()?;
    let b = s.as_bytes();
    let digits = |r: std::ops::Range<usize>| b.get(r.clone()).filter(|d| d.iter().all(u8::is_ascii_digit)).and_then(|_| s.get(r)?.parse::<u32>().ok());
    if b.len() != 10 || b.get(4) != Some(&b'-') || b.get(7) != Some(&b'-') {
        return None;
    }
    let (year, month, day) = (digits(0..4)?, digits(5..7)?, digits(8..10)?);
    const MONTHS: [&str; 12] =
        ["January", "February", "March", "April", "May", "June", "July", "August", "September", "October", "November", "December"];
    let name = MONTHS.get(usize::try_from(month).ok()?.checked_sub(1)?)?;
    (1..=31).contains(&day).then(|| format!("{day} {name} {year}"))
}

/// A time, `YYYY-MM-DDTHH:MM:SSZ`, as "2026-11-02 07:15:04 UTC".
pub fn time_words(value: Option<&Json>) -> Option<String> {
    let s = value?.as_str()?;
    let b = s.as_bytes();
    let shape = b.len() == 20
        && b.iter().enumerate().all(|(i, c)| match i {
            4 | 7 => *c == b'-',
            10 => *c == b'T',
            13 | 16 => *c == b':',
            19 => *c == b'Z',
            _ => c.is_ascii_digit(),
        });
    shape.then(|| format!("{} {} UTC", s.get(0..10).unwrap_or(""), s.get(11..19).unwrap_or("")))
}

/// A clock time, `HH:MM:SSZ`, as "07:15:04 UTC".
pub fn clock_words(value: Option<&Json>) -> Option<String> {
    let s = value?.as_str()?;
    let b = s.as_bytes();
    let shape = b.len() == 9
        && b.iter().enumerate().all(|(i, c)| match i {
            2 | 5 => *c == b':',
            8 => *c == b'Z',
            _ => c.is_ascii_digit(),
        });
    shape.then(|| format!("{} UTC", s.get(0..8).unwrap_or("")))
}

/// A time relative to the seed (`+0s`, `-4m25s`, `+1h2m3s`) as words: "at the same moment",
/// "4 min 25 s before", "1 h 2 min 3 s after".
pub fn relative_words(value: Option<&Json>) -> Option<String> {
    let s = value?.as_str()?;
    let (sign, rest) = (s.get(..1)?, s.get(1..)?);
    if !matches!(sign, "+" | "-") || rest.is_empty() || rest.len() > 16 {
        return None;
    }
    let mut parts = Vec::new();
    let mut number = String::new();
    let mut total = 0_u64;
    for c in rest.chars() {
        if c.is_ascii_digit() {
            number.push(c);
            continue;
        }
        let n: u64 = number.parse().ok()?;
        number.clear();
        let unit = match c {
            'h' => "h",
            'm' => "min",
            's' => "s",
            _ => return None,
        };
        total += n;
        parts.push(format!("{n} {unit}"));
    }
    if !number.is_empty() || parts.is_empty() {
        return None;
    }
    if total == 0 {
        return Some("at the same moment".into());
    }
    Some(format!("{} {}", parts.join(" "), if sign == "-" { "before" } else { "after" }))
}

/// A window relative to the seed (`-15m..+5m`) as words.
pub fn window_words(value: Option<&Json>) -> Option<String> {
    let s = value?.as_str()?;
    let (from, to) = s.split_once("..")?;
    let from = relative_words(Some(&Json::from(from)))?;
    let to = relative_words(Some(&Json::from(to)))?;
    Some(format!("from {from} to {to}"))
}

/// One value written on the watched machine, as the page may show it: cleaned by
/// [`safe_text`] and bounded by [`UNTRUSTED_CHARS`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Untrusted {
    /// The member's name (`account`, `command`, `line`, ...), a code; for a list, with its place.
    pub member: String,
    /// Its place in a list (`args`), from 1.
    pub place: Option<usize>,
    /// The text.
    pub text: String,
    /// The value was cut short, by the manager or here.
    pub cut: bool,
}

/// Members in the order the page shows them; any other comes after, by name.
const UNTRUSTED_ORDER: [&str; 18] =
    ["account", "run_as", "command", "cmdline", "exe", "comm", "unit", "args", "cwd", "tty", "path", "root", "file", "url", "list", "owner_reason", "line", "says"];

/// The values under a member named `untrusted` of `object`, in the page's order. `item_cut` is the
/// item's own `cut` flag: a value it shortened ends in `...`.
pub fn untrusted_of(object: &Map<String, Json>, item_cut: bool) -> Vec<Untrusted> {
    let Some(Json::Object(u)) = object.get("untrusted") else { return Vec::new() };
    let mut keys: Vec<&String> = u.keys().collect();
    keys.sort_by_key(|k| (UNTRUSTED_ORDER.iter().position(|o| o == k).unwrap_or(UNTRUSTED_ORDER.len()), (*k).clone()));
    let mut out = Vec::new();
    for key in keys.into_iter().take(24) {
        let member = if crate::validate::is_code(key) { key.clone() } else { "other".to_owned() };
        let one = |raw: &str, place: Option<usize>| {
            let text = safe_text(raw, UNTRUSTED_CHARS);
            let cut = text.ends_with('\u{2026}') && raw.chars().count() > UNTRUSTED_CHARS || item_cut && raw.ends_with("...");
            Untrusted { member: member.clone(), place, text, cut }
        };
        match u.get(key) {
            Some(Json::String(s)) => out.push(one(s, None)),
            Some(Json::Array(list)) => {
                for (i, v) in list.iter().take(16).enumerate() {
                    let raw = v.as_str().map_or_else(|| v.to_string(), str::to_owned);
                    out.push(one(&raw, Some(i + 1)));
                }
            }
            Some(Json::Null) | None => {}
            Some(other) => out.push(one(&other.to_string(), None)),
        }
    }
    out
}

/// The site's machine, as the document names it (not citable).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Machine {
    /// The site's name for it.
    pub name: Option<String>,
    /// Its role code.
    pub role: Option<String>,
    /// Marked protected.
    pub protected: Option<bool>,
    /// Containment could be proposed for it.
    pub containment_eligible: Option<bool>,
}

/// The rule that raised the case.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Rule {
    /// Its id.
    pub id: Option<String>,
    /// Our plain name for it.
    pub says: Option<String>,
    /// Its level.
    pub level: Option<u64>,
}

/// One item of the document: the seed or a context layer.
#[derive(Clone, Debug, PartialEq)]
pub struct Item {
    /// `event_id`: the case's own for the seed, `E2` to `En` for the layers. Never shown raw
    /// outside the stored-record fold.
    pub id: String,
    /// `kind`, a code.
    pub kind: String,
    /// `time`, as words.
    pub time: Option<String>,
    /// `severity`, a code.
    pub severity: Option<String>,
    /// The message's members. `None` when the message could not be read.
    pub message: Option<Map<String, Json>>,
    /// The item says some of its text was cut.
    pub cut: bool,
    /// Characters replaced because they were not plain ASCII.
    pub non_ascii: u64,
}

impl Item {
    /// The rule of a seed.
    pub fn rule(&self) -> Rule {
        let r = self.message.as_ref().and_then(|m| m.get("rule")).and_then(Json::as_object);
        let get = |k: &str| r.and_then(|r| r.get(k));
        Rule { id: plain(get("id"), 32), says: plain(get("says"), 160), level: get("level").and_then(Json::as_u64) }
    }
    /// The seed's `what` facts.
    pub fn what(&self) -> Option<&Map<String, Json>> {
        self.message.as_ref()?.get("what")?.as_object()
    }
    /// The values from the watched machine under its message's `untrusted`.
    pub fn untrusted(&self) -> Vec<Untrusted> {
        self.message.as_ref().map(|m| untrusted_of(m, self.cut)).unwrap_or_default()
    }
}

/// One entry of `not_shown`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NotShown {
    /// The layer code (`network_context`, `case_members.later`, `line`, ...).
    pub layer: String,
    /// The reason code (`not_kept`, `not_available`, `sensor_sent_no_text`, `budget`).
    pub why: String,
}

/// An evidence version 2 document, read for the page.
#[derive(Clone, Debug, PartialEq)]
pub struct Evidence {
    /// The machine.
    pub machine: Machine,
    /// The seed: the case's own event.
    pub seed: Item,
    /// The context layers, in the document's order.
    pub layers: Vec<Item>,
    /// What was left out, and why.
    pub not_shown: Vec<NotShown>,
}

impl Evidence {
    /// Read a document. A wrong version, no items or an unreadable seed is refused with a fixed
    /// code; a context item that cannot be read is kept with no message, so the page can say so.
    pub fn read(document: &Json) -> Result<Self, &'static str> {
        if serde_json::to_string(document).map_or(usize::MAX, |s| s.len()) > MAX_DOCUMENT_BYTES {
            return Err("evidence_too_large");
        }
        let top = document.as_object().ok_or("evidence_not_an_object")?;
        if top.get("evidence_version").and_then(Json::as_i64) != Some(2) {
            return Err("evidence_not_version_2");
        }
        let items = top.get("items").and_then(Json::as_array).filter(|i| !i.is_empty() && i.len() <= 8).ok_or("evidence_items_missing")?;
        let mut read = items.iter().map(read_item);
        let seed = read.next().flatten().filter(|s| s.message.is_some()).ok_or("evidence_seed_unreadable")?;
        let layers: Vec<Item> = read.flatten().collect();
        let m = top.get("machine").and_then(Json::as_object);
        let get = |k: &str| m.and_then(|m| m.get(k));
        let machine = Machine {
            name: plain(get("name"), 40),
            role: code(get("role")),
            protected: get("protected").and_then(Json::as_bool),
            containment_eligible: get("containment_eligible").and_then(Json::as_bool),
        };
        let not_shown = top
            .get("not_shown")
            .and_then(Json::as_array)
            .map(|list| {
                list.iter()
                    .take(16)
                    .filter_map(|n| Some(NotShown { layer: code(n.get("layer"))?, why: code(n.get("why"))? }))
                    .collect()
            })
            .unwrap_or_default();
        Ok(Evidence { machine, seed, layers, not_shown })
    }

    /// The item with this id, if the document has it.
    pub fn item(&self, id: &str) -> Option<&Item> {
        std::iter::once(&self.seed).chain(&self.layers).find(|i| i.id == id)
    }

    /// The layer of this kind, if the document has it.
    pub fn layer(&self, kind: &str) -> Option<&Item> {
        self.layers.iter().find(|i| i.kind == kind)
    }
}

fn read_item(item: &Json) -> Option<Item> {
    let o = item.as_object()?;
    let id = o.get("event_id")?.as_str().filter(|s| (1..=128).contains(&s.len()) && s.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-')))?;
    let kind = code(o.get("kind"))?;
    let message = o
        .get("message")
        .and_then(Json::as_str)
        .filter(|s| s.len() <= MAX_DOCUMENT_BYTES)
        .and_then(|s| serde_json::from_str::<Json>(s).ok())
        .and_then(|v| match v {
            Json::Object(m) => Some(m),
            _ => None,
        });
    let cut = message.as_ref().and_then(|m| m.get("cut")).and_then(Json::as_bool) == Some(true);
    let non_ascii = message.as_ref().and_then(|m| m.get("non_ascii")).and_then(Json::as_u64).unwrap_or(0);
    Some(Item {
        id: id.to_owned(),
        kind,
        time: time_words(o.get("time")),
        severity: code(o.get("severity")),
        message,
        cut,
        non_ascii,
    })
}

// ------------------------------------------------------------------------------------- words

/// The page's plain label for a layer, and one sentence on what it is. `seed` and `machine` and
/// `not_shown` name the parts that are not context items.
pub fn layer_words(kind: &str) -> (&'static str, &'static str) {
    match kind {
        "seed" => ("The event itself", "The record that raised this case: what the manager read from it, then the text the watched machine wrote."),
        "machine" => ("The machine", "Where it happened, as your site file names and marks it."),
        "case_members" => ("The case's other events", "Other records the system folded into this same case."),
        "baseline_context" => ("What is normal on this machine", "How often the same thing was seen here before this case. The case itself is never counted."),
        "history_context" => ("How earlier cases like it ended", "Earlier cases of the same rule and kind on this machine. This case is not counted."),
        "nearby_context" => ("What else happened around that time", "Other cases and logins on this machine shortly before and after."),
        "network_context" => ("On the network around that time", "What the network sensor recorded for this machine in the same window."),
        "dns_context" => ("What the DNS server saw from its address", "Query counts of the machine's address in the DNS server's last fifteen minutes, and the server's claim of which device held it. Context only, never proof."),
        "explain_context" => ("What may explain it", "Weak context that may explain the event: a package log, the package database, who did it, how regularly it repeats, a block's shape, the gateway's title, the network peers. Never proof."),
        "rules_context" => ("What the rules alone concluded", "The fixed rules' own answer, as the model was told it."),
        "not_shown" => ("What the model was not shown", "Parts left out of what the model was shown, and why."),
        _ => ("A part this console does not know", "A newer manager added it; this page cannot show it."),
    }
}

/// A `not_shown` layer code in words.
pub fn not_shown_layer_words(code: &str) -> Option<&'static str> {
    Some(match code {
        "line" => "The line of text from the watched machine",
        "case_members" => "The case's other events",
        "case_members.later" => "The case's other events after the third",
        "baseline_context" => "What is normal on this machine",
        "baseline_context.each_part" => "How often each part was seen on its own",
        "history_context" => "How earlier cases like it ended",
        "nearby_context" => "What else happened around that time",
        "nearby_context.logins" => "The logins around that time",
        "nearby_context.other_cases" => "The other cases around that time",
        "network_context" => "What happened on the network around that time",
        "dns_context" => "What the DNS server saw from its address",
        "rules_context" => "What the rules alone concluded",
        _ => return None,
    })
}

/// A `not_shown` reason code in words.
pub fn why_words(code: &str) -> Option<&'static str> {
    Some(match code {
        "not_kept" => "the manager does not keep it",
        "not_available" => "the manager could not give it for this case",
        "sensor_sent_no_text" => "the sensor sent no text for it",
        "budget" => "it was left out to fit the model's message size",
        _ => return None,
    })
}

/// The four answers in words, with their tone.
pub fn disposition_words(code: &str) -> (crate::logic::Tone, &'static str) {
    use crate::logic::Tone;
    match code {
        "expected_activity" => (Tone::Ok, "Expected activity"),
        "needs_review" => (Tone::Warn, "Needs a look"),
        "suspicious" => (Tone::Bad, "Suspicious"),
        "insufficient_evidence" => (Tone::Unknown, "Could not be judged"),
        _ => (Tone::Unknown, "An answer this console has no words for"),
    }
}

/// Whether the model thought the rule matched the evidence.
pub fn assessment_words(code: &str) -> &'static str {
    match code {
        "consistent" => "It found that the evidence shows what the rule says it shows.",
        "inconsistent" => "It found that the evidence shows something other than what the rule says.",
        "not_assessed" => "It could not tell whether the evidence matches the rule.",
        _ => "Its reading of the rule is in a form this console has no words for.",
    }
}

/// An action class in words.
pub fn action_words(code: &str) -> Option<&'static str> {
    Some(match code {
        "block_address" => "block one outside address at the machine's own firewall for fifteen minutes",
        "restrict_guest" => "restrict one virtual machine's network for at most thirty minutes",
        "isolate_guest" => "isolate one virtual machine for at most thirty minutes",
        "collect_evidence" => "collect read-only evidence from a virtual machine already under a lease",
        "exact_undo_fix" => "a fix with an exact undo, such as stopping a service (recorded only, never done)",
        _ => return None,
    })
}

/// A closing class in words (the overview's words), or `None` for a class this build does not know.
pub fn class_words(code: &str) -> Option<String> {
    let words = crate::views::live::closing_class_text(code);
    (words != safe_text(code, 48)).then_some(words)
}

/// A never-close reason in words, written either way (`first_appearance` or
/// `never_first_appearance`), or `None` for a reason this build does not know.
///
/// The manager gives no basis per case: a reason may rest on what the record says or on what it
/// does not say. So a reason that can rest on an unsupplied fact is said both ways and claims
/// neither (D4); a reason that always rests on a supplied fact is said as that fact.
pub fn never_close_words(code: &str) -> Option<String> {
    let full = if code.starts_with("never_") { code.to_owned() } else { format!("never_{code}") };
    known_never(&full).then(|| crate::views::live::never_either(&full))
}

/// The main reason a case is kept, short, for "In short": the reason's label and "(or not known)",
/// since the record may not say; a reason that always rests on a supplied fact as that fact. `None`
/// for a reason this build does not know.
pub fn never_close_short(code: &str) -> Option<String> {
    let full = if code.starts_with("never_") { code.to_owned() } else { format!("never_{code}") };
    if !known_never(&full) {
        return None;
    }
    Some(match crate::views::live::never_unknown_clause(&full) {
        Some(_) => format!("{} (or not known)", crate::views::live::never_label(&full).to_lowercase()),
        None => crate::views::live::never_fact(&full),
    })
}

fn known_never(full: &str) -> bool {
    crate::views::live::never_label(full) != safe_text(full, 64)
}

/// A code of an action not taken ([`StepKind::NotActed`]), as the end of a sentence.
pub fn not_acted_words(code: &str) -> &'static str {
    match code {
        "denied" => "you said no",
        "case_changed" => "the case changed while it waited",
        "refused" => "its conditions did not hold",
        "card" => "it became a card for you instead",
        "outcome_unknown" => "what happened is not known",
        _ => "for a reason this console has no words for",
    }
}

/// The action step's shadow decision (`rules_context.actions`) in words.
pub fn rules_action_words(code: &str) -> String {
    match code {
        "none" => "No action class would act.".into(),
        "not_decided" => "The action step had not decided yet.".into(),
        other => match other.strip_prefix("would_act_").and_then(action_words) {
            Some(w) => format!("In trial, one would act: {w}. Nothing was done."),
            None => "The action step's state is one this console has no words for.".into(),
        },
    }
}

/// Why one case was not asked, in a sentence. The same reasons the Model page counts
/// ([`crate::model::NOT_ASKED`]), and the few that keep a case from being asked at all.
pub fn not_asked_words(code: &str) -> Option<&'static str> {
    Some(match code {
        "kind_not_built" => "The model is not shown this kind of case yet: the evidence for it is not built.",
        "invalid_event_fields" => "The evidence check refused some of the case's fields, for example a very long folded case.",
        "appliance_projector_not_qualified" => "Evidence from storage and gateway records is not checked yet.",
        "invalid_event" => "The case's record was not well formed.",
        "invalid_timestamp" => "The case's time could not be read.",
        "invalid_severity" => "The case's severity could not be read.",
        "event_size_limit" => "The case's record was too large to show.",
        "invalid_case_evidence" => "The evidence failed its own check.",
        "other" => "The evidence was refused for another reason; the manager's log has the code.",
        "evidence_over_budget" => "The evidence was too long for the model's message size.",
        "review_off" => "Model review is off on this manager.",
        "budget_closed" => "It waited too long for a turn within the hourly budget.",
        "flow_alert" => "Network flow alerts are never asked about.",
        "closed_before_review" => "The rules closed it before its turn came.",
        "ended_without_model" => "It ended without a model: review was off, or no turn came for it within the hourly budget.",
        _ => return None,
    })
}

/// A call that gave no usable answer, in a sentence.
pub fn outcome_words(code: &str) -> Option<&'static str> {
    Some(match code {
        "invalid_answer" => "The model answered, but its answer was refused as malformed.",
        "timeout" => "The call ran out of time before the model answered.",
        "transport_error" => "The call could not reach the model.",
        "contract_unsupported" => "The model host does not know the answer form it was asked for.",
        _ => return None,
    })
}

/// Why an answer was refused (the validator's codes), in a sentence.
pub fn refused_words(code: &str) -> Option<&'static str> {
    Some(match code {
        "unexpected_fields" => "The answer had parts the answer form does not allow.",
        "verdict_contract_version" | "contract_version" => "The answer gave the wrong answer-form version.",
        "invalid_rule_assessment" => "Its reading of the rule was not one of the allowed words.",
        "invalid_proposed_action" => "Its proposal was not one of the allowed action classes.",
        "verdict_proposal_inconsistent" => "It proposed an action without calling the case suspicious, which the answer form does not allow.",
        "verdict_abstain_inconsistent" | "invalid_abstention" => "Whether it held back from deciding did not fit its answer.",
        "invalid_citations" => "It cited items it was not shown.",
        "context_is_not_independent_confirmation" => "It treated background facts as if they were the event itself.",
        "ambiguous_evidence_alias" => "It cited an item in a way that could mean two items.",
        "invalid_uncertainty" => "Its list of doubts was not in the allowed form.",
        "invalid_verdict_label" => "Its answer was not one of the four allowed answers.",
        "invalid_verdict_confidence" => "How sure it was is not one of the allowed words.",
        "invalid_reply" | "type" => "The answer could not be read in the answer form.",
        "execution" => "It asked to run something, which is never allowed.",
        _ => return None,
    })
}

/// A not-decided reason of the closing step in a sentence.
pub fn not_decided_words(code: &str) -> String {
    match code {
        "waiting_for_review" => "It waits for the model's answer first.".into(),
        "not_old_enough" => "It is not old enough yet to close as not looked at.".into(),
        "not_ended" => "A case is decided when it ends, and this one has not ended yet.".into(),
        "no_record" => "The closing step keeps a record only of the cases it would close, and it has none for this one: it stayed open, or it was not decided.".into(),
        other => format!("Not decided yet ({}).", safe_text(other, 48)),
    }
}

/// A role code in words, with its article.
pub fn role_words(code: &str) -> Option<&'static str> {
    Some(match code {
        "workstation" => "a person's computer",
        "server" => "a server",
        "guest" => "a virtual machine",
        "hypervisor" => "a host of virtual machines",
        "storage" => "a storage machine",
        "gateway" => "a router or firewall",
        "manager" => "the machine that runs the manager",
        _ => return None,
    })
}

/// A member of the watched machine's text in words (the label beside its fenced value).
pub fn untrusted_label(member: &str) -> &'static str {
    match member {
        "account" => "Account",
        "run_as" => "Run as",
        "command" => "Command",
        "exe" => "Program file",
        "comm" => "Program name",
        "unit" => "Service unit",
        "cmdline" => "Command line",
        "args" => "Argument",
        "cwd" => "Working folder",
        "tty" => "Terminal",
        "path" => "File",
        "root" => "Watched folder",
        "file" => "Log file",
        "url" => "Address asked for",
        "list" => "List",
        "owner_reason" => "Reason given for the change",
        "line" => "Line",
        _ => "Other text",
    }
}

/// A manager-made fact of the seed's `what`, labelled in words. `None` for a member that is not
/// shown, or whose value is not a plain value.
pub fn what_fact(key: &str, value: &Json) -> Option<(&'static str, String)> {
    let label = match key {
        "outcome" => "Outcome",
        "method" => "Method",
        "source_address" => "From address",
        "destination_address" => "To address",
        "address_outside" => "From outside your networks",
        "address" => "Address",
        "source" => "Read from",
        "writer_verified" => "Writer checked by the sensor",
        "program" => "Program",
        "parts_removed" => "Command parts removed before it was shown",
        "success" => "Succeeded",
        "exit" => "Exit code",
        "uid" => "User number",
        "euid" => "Effective user number",
        "auid" => "Login user number",
        "session" => "Audit session",
        "key" => "Audit key",
        "record_types" => "Record types",
        "args_complete" => "Arguments shown whole",
        "args_redacted" => "Arguments hidden by the sensor",
        "change" => "Change",
        "group" => "File group",
        "changed" => "What changed",
        "size_before" => "Size before, in bytes",
        "size_after" => "Size after, in bytes",
        "mode_before" => "Permissions before",
        "mode_after" => "Permissions after",
        "owner_uid_before" => "Owner number before",
        "owner_uid_after" => "Owner number after",
        "content_hashed" => "Contents fingerprinted",
        "decoder" => "Read as",
        "status" => "Status code",
        "type" => "Alert type",
        "words" => "The alert's own words",
        "port" => "Port",
        "source_port" => "From port",
        "destination_port" => "To port",
        "pid" => "Process number",
        "ppid" => "Parent's process number",
        "transport" => "Transport",
        "protocol" => "Protocol",
        "direction" => "Direction",
        "orig_bytes" => "Bytes sent by the side that opened it",
        "resp_bytes" => "Bytes sent back",
        "orig_pkts" => "Packets sent by the side that opened it",
        "resp_pkts" => "Packets sent back",
        "state" => "Connection state",
        "interface" => "Interface",
        "mac" => "Hardware address",
        "ips_signature_id" => "Gateway signature number",
        "networks" => "Networks",
        "class" => "Class",
        "name" => "Name",
        "category" => "Category",
        "action" => "Action",
        "service" => "Service",
        "event" => "Event",
        "endpoint" => "Endpoint",
        "like" => "Of the kind",
        "their_rule" => "The old system's rule",
        "their_level" => "The old system's level",
        "location" => "The old system's location",
        "says_imported" => "The old system's description",
        "text_omitted" => "Text sent by the sensor",
        "text_cut" => "Text cut short by the sensor",
        _ => return None,
    };
    let shown = match (key, value) {
        ("text_omitted", Json::Bool(b)) => (if *b { "none" } else { "yes" }).to_owned(),
        (_, Json::Bool(b)) => (if *b { "yes" } else { "no" }).to_owned(),
        (_, Json::Number(n)) => n.to_string(),
        (_, Json::String(_)) => {
            let s = plain(Some(value), 160)?;
            code_words(&s).map_or(s, str::to_owned)
        }
        (_, Json::Array(list)) => {
            let parts: Option<Vec<String>> = list.iter().take(12).map(|v| plain(Some(v), 64).map(|s| code_words(&s).map_or(s, str::to_owned))).collect();
            parts?.join(", ")
        }
        _ => return None,
    };
    Some((label, shown))
}

/// Codes the seed's facts use, in words.
fn code_words(code: &str) -> Option<&'static str> {
    Some(match code {
        "accepted" => "accepted login",
        "failed" => "failed login",
        "invalid_user" => "login for an account that does not exist",
        "session_opened" => "session opened",
        "session_closed" => "session closed",
        "command_run" => "command run",
        "wrong_password" => "wrong password",
        "not_allowed" => "not allowed",
        "publickey" => "a key",
        "password" => "a password",
        "keyboard-interactive" => "typed answers",
        "journal" => "the system journal",
        "tail" => "a watched log file",
        "audit" => "the audit log",
        "file_watch" => "the file watch",
        "added" => "added",
        "modified" => "changed",
        "deleted" | "removed" => "removed",
        "login" => "login",
        "privilege_change" => "privilege change",
        "program_start" => "program start",
        "file_change" => "file change",
        "log_line" => "log line",
        _ => return None,
    })
}

/// A part of `baseline_context.each_part` in words.
pub fn part_words(code: &str) -> &'static str {
    match code {
        "account" => "The account",
        "run_as" => "The account it ran as",
        "program" => "The program",
        "command" => "The command",
        "source_address" => "The from address",
        "path" => "The file",
        "folder" => "The folder",
        _ => "Another part",
    }
}

/// A member a routine binding compares, in words.
pub fn binding_member_words(code: &str) -> String {
    match code {
        "machine" => "the machine".into(),
        "account" => "the account".into(),
        "run_as" => "the account run as".into(),
        "command" => "the command".into(),
        "program" => "the program".into(),
        "path" => "the file".into(),
        "folder" => "the folder".into(),
        "source_address" => "the from address".into(),
        "hours" | "time" => "the time of day".into(),
        other => format!("a member this console has no words for ({})", safe_text(other, 32)),
    }
}

/// A kind of network record in words.
pub fn record_words(code: &str) -> String {
    match code {
        "conn" => "connections".into(),
        "dns" => "name lookups".into(),
        "tls" => "encrypted connections".into(),
        "http" => "web requests".into(),
        other => format!("{} records", safe_text(other, 24)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn doc(items: Json) -> Json {
        json!({"evidence_version": 2, "machine": {"name": "build-02", "role": "server", "protected": false, "containment_eligible": false},
               "not_shown": [{"layer": "network_context", "why": "not_kept"}], "items": items})
    }

    fn item(id: &str, kind: &str, message: Json) -> Json {
        json!({"event_id": id, "device_id": "asset-104", "time": "2026-11-02T07:15:04Z", "severity": "low", "kind": kind,
               "message": serde_json::to_string(&message).unwrap()})
    }

    #[test]
    fn a_document_is_read_by_its_member_names() {
        let d = doc(json!([
            item("evt-1", "privilege_change", json!({"rule": {"id": "5402", "says": "Sudo was used to run a command as root.", "level": 3, "groups": ["sudo"]},
                "what": {"outcome": "command_run", "program": "sudo"}, "untrusted": {"line": "x ; COMMAND=y", "account": "maint", "args": ["-a", "b"]}})),
            item("E2", "baseline_context", json!({"same_combination": {"seen": 41}})),
        ]));
        let e = Evidence::read(&d).unwrap();
        assert_eq!(e.machine.name.as_deref(), Some("build-02"));
        assert_eq!(e.seed.rule().says.as_deref(), Some("Sudo was used to run a command as root."));
        assert_eq!(e.seed.time.as_deref(), Some("2026-11-02 07:15:04 UTC"));
        let u: Vec<(String, Option<usize>)> = e.seed.untrusted().into_iter().map(|u| (u.member, u.place)).collect();
        assert_eq!(u, [("account".into(), None), ("args".into(), Some(1)), ("args".into(), Some(2)), ("line".into(), None)]);
        assert_eq!(e.layers.len(), 1);
        assert_eq!(e.not_shown, [NotShown { layer: "network_context".into(), why: "not_kept".into() }]);
        assert!(e.item("E2").is_some() && e.item("E9").is_none());
    }

    #[test]
    fn a_wrong_document_is_refused_with_a_fixed_code_never_guessed() {
        assert_eq!(Evidence::read(&json!([])), Err("evidence_not_an_object"));
        assert_eq!(Evidence::read(&json!({"evidence_version": 1, "items": []})), Err("evidence_not_version_2"));
        assert_eq!(Evidence::read(&doc(json!([]))), Err("evidence_items_missing"));
        let bad_seed = doc(json!([{"event_id": "evt-1", "kind": "login", "message": "not json"}]));
        assert_eq!(Evidence::read(&bad_seed), Err("evidence_seed_unreadable"));
        // A layer that cannot be read is kept, without a message, so the page can say so.
        let d = doc(json!([item("evt-1", "login", json!({"rule": {}, "what": {}})), {"event_id": "E2", "kind": "history_context", "message": "{"}]));
        assert!(Evidence::read(&d).unwrap().layers[0].message.is_none());
    }

    #[test]
    fn manager_made_strings_must_be_short_plain_ascii() {
        assert_eq!(plain(Some(&json!("ws-03")), 40).as_deref(), Some("ws-03"));
        for bad in [json!("caf\u{e9}"), json!("a\nb"), json!(""), json!("x".repeat(41)), json!(3)] {
            assert_eq!(plain(Some(&bad), 40), None, "{bad}");
        }
        assert_eq!(what_fact("outcome", &json!("command_run")), Some(("Outcome", "command run".into())));
        assert_eq!(what_fact("address_outside", &json!(true)), Some(("From outside your networks", "yes".into())));
        assert_eq!(what_fact("method", &json!("caf\u{e9}")), None);
        assert_eq!(what_fact("anything_else", &json!("x")), None);
    }

    #[test]
    fn times_and_windows_are_read_into_words_or_not_at_all() {
        assert_eq!(day_words(Some(&json!("2026-10-03"))).as_deref(), Some("3 October 2026"));
        assert_eq!(day_words(Some(&json!("2026-13-03"))), None);
        assert_eq!(clock_words(Some(&json!("14:02:49Z"))).as_deref(), Some("14:02:49 UTC"));
        assert_eq!(relative_words(Some(&json!("-4m25s"))).as_deref(), Some("4 min 25 s before"));
        assert_eq!(relative_words(Some(&json!("+0s"))).as_deref(), Some("at the same moment"));
        assert_eq!(relative_words(Some(&json!("4m"))), None);
        assert_eq!(window_words(Some(&json!("-15m..+5m"))).as_deref(), Some("from 15 min before to 5 min after"));
        assert_eq!(time_words(Some(&json!("2026-11-02 07:15:04"))), None);
    }

    #[test]
    fn untrusted_values_are_cleaned_bounded_and_marked_cut() {
        let long = "a".repeat(400);
        let m = json!({"untrusted": {"line": long, "command": "/usr/bin/x ...", "account": "x\u{202e}y\nz"}});
        let u = untrusted_of(m.as_object().unwrap(), true);
        assert_eq!(u[0].member, "account");
        assert_eq!(u[0].text, "x\u{fffd}y z");
        assert!(!u[0].cut);
        assert_eq!(u[1].member, "command");
        assert!(u[1].cut, "the manager cut it: it ends in ... and the item says cut");
        assert_eq!(u[2].text.chars().count(), UNTRUSTED_CHARS + 1);
        assert!(u[2].cut, "cut here");
        // A value ending in ... is not cut when the item does not say so.
        let m = json!({"untrusted": {"line": "wait..."}});
        assert!(!untrusted_of(m.as_object().unwrap(), false)[0].cut);
    }

    #[test]
    fn every_reason_the_model_page_counts_has_words_for_one_case() {
        for (code, _, _) in crate::model::NOT_ASKED {
            assert!(not_asked_words(code).is_some(), "{code}");
        }
        for (code, _) in crate::model::FAILED_OUTCOMES {
            assert!(outcome_words(code).is_some(), "{code}");
        }
        for code in ["first_appearance", "never_first_appearance", "keys_tasks_services_or_accounts", "protected_machine", "model_unsure_or_disagreed"] {
            assert!(never_close_words(code).is_some(), "{code}");
        }
        assert_eq!(never_close_words("made_up_reason"), None);
        assert_eq!(class_words("repeat_of_closed").as_deref(), Some("A repeat of a case already handled"));
        assert_eq!(class_words("made_up_class"), None);
        for code in ["not_kept", "not_available", "sensor_sent_no_text", "budget"] {
            assert!(why_words(code).is_some(), "{code}");
        }
        for code in ["line", "case_members", "case_members.later", "baseline_context", "baseline_context.each_part", "history_context",
                     "nearby_context", "nearby_context.logins", "nearby_context.other_cases", "network_context", "dns_context", "rules_context"] {
            assert!(not_shown_layer_words(code).is_some(), "{code}");
        }
    }
}

#[cfg(test)]
mod gateway_ips_display_tests {
    #[test]
    fn gateway_ips_signature_number_is_visible_without_a_blocking_claim() {
        assert_eq!(super::what_fact("ips_signature_id", &serde_json::json!("2009967")),
                   Some(("Gateway signature number", "2009967".to_owned())));
        assert!(super::what_fact("ips_signature_id", &serde_json::json!({"nested":"untrusted"})).is_none());
    }
}
