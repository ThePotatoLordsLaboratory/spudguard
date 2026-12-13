//! Line 3, the big model, on one case: the round the manager kept when an action was on the
//! table (`manager_action_rounds`, `docs/OPERATIONS.md` task 20), as the case page shows it.
//!
//! The manager supplies it through [`crate::live::LiveSource::case_action_round`], which answers
//! [`ROUND_NOT_SUPPLIED`] by default. Everything in [`ActionRound`] is codes, numbers and times the
//! manager wrote, except [`ActionRound::summary`] and [`ActionRound::uncertainties`]: the model's
//! own words, untrusted text, shown only fenced as the model's. Every round is in trial: whatever
//! it says, nothing was done.

/// The code a reader answers when it does not supply line 3's rounds.
pub const ROUND_NOT_SUPPLIED: &str = "action_round_not_supplied";
/// Longest code taken from a reader; a longer one, or one of other characters, is "other".
const CODE_CHARS: usize = 96;
/// Longest piece of the model's words kept.
pub const WORDS_CHARS: usize = 1200;
/// Most uncertainties kept.
pub const MAX_UNCERTAINTIES: usize = 4;

/// One round of line 3 about a case.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct ActionRound {
    /// When it was asked (Unix seconds).
    pub asked_at: Option<f64>,
    /// When it answered or was given up.
    pub answered_at: Option<f64>,
    /// The call's outcome: `verdict`, `invalid_answer`, `timeout`, `transport_error`,
    /// `contract_unsupported`, `not_asked`, or `asked` while it runs.
    pub outcome: String,
    /// The outcome's reason code, if any.
    pub reason: Option<String>,
    /// The model it asked.
    pub model: Option<String>,
    /// Its reading: `expected_activity`, `needs_review`, `suspicious`, `insufficient_evidence`.
    pub disposition: Option<String>,
    /// How sure: `low`, `medium`, `high`.
    pub confidence: Option<String>,
    /// The action it proposed, as a class code.
    pub proposed_action: Option<String>,
    /// The second line's reading, as codes.
    pub line2_disposition: Option<String>,
    /// The action class on the table.
    pub class: Option<String>,
    /// `agreed`, `disagreed:<why>`, `no_second_line`, `advice_only`, `timed_out`, `refused:<code>`.
    pub agreement: Option<String>,
    /// `would_act` or `would_not_act`.
    pub result: Option<String>,
    /// The model's summary: untrusted text, for the owner only.
    pub summary: Option<String>,
    /// What the model was unsure about: untrusted text, for the owner only.
    pub uncertainties: Vec<String>,
}

/// A code as the page keeps it: `[a-z0-9_:.-]`, 1 to 96 characters, else `other`.
pub fn clean_code(code: &str) -> String {
    if (1..=CODE_CHARS).contains(&code.len())
        && code.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'_' | b':' | b'.' | b'-'))
    {
        code.to_owned()
    } else {
        "other".to_owned()
    }
}

/// The model's words, bounded: at most [`WORDS_CHARS`] characters, cut with "…".
pub fn clean_words(text: &str) -> Option<String> {
    let t = text.trim();
    if t.is_empty() {
        return None;
    }
    if t.chars().count() <= WORDS_CHARS {
        return Some(t.to_owned());
    }
    let mut out: String = t.chars().take(WORDS_CHARS - 1).collect();
    out.push('\u{2026}');
    Some(out)
}

/// Why the two lines did not agree, in a few words.
pub fn disagreed_words(why: &str) -> &'static str {
    match why {
        "line3_expected" => "the big model called it expected activity",
        "line3_other_class" => "the big model proposed another action",
        "line3_leans_harmless" => "the big model leaned towards harmless",
        "line3_not_for_it" => "the big model was not for the action",
        "line2_expected" => "the second line called it expected activity",
        "line2_other_class" => "the second line proposed another action",
        "line2_leans_harmless" => "the second line leaned towards harmless",
        "line2_not_for_it" => "the second line was not for the action",
        "not_same_evidence" => "they were not shown the same evidence",
        "no_class_on_table" => "no action was on the table",
        _ => "for a reason this console has no words for",
    }
}

/// Why the round could not be put to the decision, in a few words.
pub fn refused_words(code: &str) -> &'static str {
    match code {
        "busy" => "the model host was busy",
        "rate_limited" | "budget" | "budget_used" => "the hour's budget was used",
        "permit" => "the model host was not quiet",
        "inference_deadline" | "timeout" => "it did not answer in time",
        "answer_invalid" | "invalid_answer" => "its answer could not be read",
        "transport_error" => "the model host could not be reached",
        _ => "for a reason this console has no words for",
    }
}

/// How the round's agreement reads after "Big model: ".
pub fn agreement_words(agreement: &str) -> String {
    match agreement.split_once(':') {
        None if agreement == "agreed" => "agreed with the second line".to_owned(),
        None if agreement == "no_second_line" => "no second-line answer to agree with".to_owned(),
        None if agreement == "advice_only" => "recorded only, as the second line was advice".to_owned(),
        None if agreement == "timed_out" => "did not answer in time".to_owned(),
        Some(("disagreed", why)) => format!("did not agree with the second line: {}", disagreed_words(why)),
        Some(("refused", code)) => format!("could not answer: {}", refused_words(code)),
        _ => "an outcome this console has no words for".to_owned(),
    }
}

/// An action class as what would have been done.
pub fn would_have(class: &str) -> &'static str {
    match class {
        "block_address" => "blocked one outside address",
        "restrict_guest" => "restricted one virtual machine's network",
        "isolate_guest" => "isolated one virtual machine",
        "collect_evidence" => "collected read-only evidence",
        "exact_undo_fix" => "applied a fix with an exact undo",
        _ => "taken an action this console has no words for",
    }
}

impl ActionRound {
    /// Whether it is still running (asked, no answer yet).
    pub fn running(&self) -> bool {
        self.agreement.is_none() && self.answered_at.is_none() && self.outcome == "asked"
    }

    /// The case page's one line: "Big model: agreed with the second line; would have blocked
    /// one outside address (trial: nothing was done)."
    pub fn short(&self) -> String {
        if self.outcome == "not_asked" {
            return "Big model: not asked: its evidence could not be shown to it.".to_owned();
        }
        if self.running() {
            return "Big model: asked, no answer yet (trial: nothing is done).".to_owned();
        }
        let agreed = self.agreement.as_deref().map_or_else(|| "no outcome recorded".to_owned(), agreement_words);
        let result = match (self.result.as_deref(), self.class.as_deref()) {
            (Some("would_act"), Some(class)) => format!("would have {}", would_have(class)),
            (Some("would_act"), None) => "would have acted".to_owned(),
            _ => "would not have acted".to_owned(),
        };
        format!("Big model: {agreed}; {result} (trial: nothing was done).")
    }
}

/// The round as the manager's health record counts them today (`review_action`), for the Model
/// page.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RoundsToday {
    /// Rounds today.
    pub rounds: Option<u64>,
    /// By agreement outcome, in [`AGREEMENTS`] order, each with its count.
    pub by_agreement: Vec<(&'static str, u64)>,
    /// Would act, would not act.
    pub would_act: Option<u64>,
    /// Would not act.
    pub would_not_act: Option<u64>,
    /// Its state now (`on`, `resting`, `fault`, ...), and its fault code.
    pub state: Option<String>,
    /// Its fault, if any.
    pub fault: Option<String>,
}

/// The agreement outcomes, as the manager counts them.
pub const AGREEMENTS: [&str; 6] = ["agreed", "disagreed", "no_second_line", "advice_only", "timed_out", "refused"];

/// An agreement outcome counted, in words.
pub const fn agreement_name(code: &str) -> &'static str {
    match code.as_bytes() {
        b"agreed" => "agreed with the second line",
        b"disagreed" => "did not agree",
        b"no_second_line" => "no second-line answer",
        b"advice_only" => "recorded only (second line as advice)",
        b"timed_out" => "did not answer in time",
        b"refused" => "could not answer",
        _ => "another outcome",
    }
}

impl RoundsToday {
    /// From the health record: `None` when it has no `review_action` (line 3 not set up).
    pub fn from_health(health: &serde_json::Value) -> Option<Self> {
        let r = health.get("review_action").filter(|r| r.is_object())?;
        let today = r.get("today");
        let n = |v: Option<&serde_json::Value>| v.and_then(serde_json::Value::as_u64);
        let by = today.and_then(|t| t.get("by_agreement"));
        Some(RoundsToday {
            rounds: n(today.and_then(|t| t.get("rounds"))),
            by_agreement: AGREEMENTS.iter().filter_map(|a| n(by.and_then(|b| b.get(*a))).map(|c| (*a, c))).collect(),
            would_act: n(today.and_then(|t| t.get("results")).and_then(|r| r.get("would_act"))),
            would_not_act: n(today.and_then(|t| t.get("results")).and_then(|r| r.get("would_not_act"))),
            state: r.get("state").and_then(serde_json::Value::as_str).map(clean_code),
            fault: r.get("fault").and_then(serde_json::Value::as_str).map(clean_code),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_round_reads_in_one_line_and_says_nothing_was_done() {
        let r = ActionRound {
            outcome: "verdict".into(),
            agreement: Some("agreed".into()),
            result: Some("would_act".into()),
            class: Some("block_address".into()),
            answered_at: Some(1.0),
            ..Default::default()
        };
        assert_eq!(r.short(), "Big model: agreed with the second line; would have blocked one outside address (trial: nothing was done).");
        let d = ActionRound { agreement: Some("disagreed:not_same_evidence".into()), result: Some("would_not_act".into()), ..r.clone() };
        assert_eq!(d.short(), "Big model: did not agree with the second line: they were not shown the same evidence; would not have acted (trial: nothing was done).");
        for (code, words) in [("no_second_line", "no second-line answer"), ("advice_only", "recorded only"), ("timed_out", "did not answer in time"), ("refused:busy", "the model host was busy"), ("weird", "no words for")] {
            let x = ActionRound { agreement: Some(code.into()), result: Some("would_not_act".into()), ..r.clone() };
            assert!(x.short().contains(words) && x.short().ends_with("(trial: nothing was done)."), "{code}");
        }
        assert!(ActionRound { outcome: "asked".into(), ..Default::default() }.running());
        assert_eq!(clean_code("Bad Code"), "other");
        assert_eq!(clean_words(&"x".repeat(2000)).unwrap().chars().count(), WORDS_CHARS);
    }

    #[test]
    fn rounds_today_read_from_health_and_absent_without_line_3() {
        assert_eq!(RoundsToday::from_health(&serde_json::json!({})), None);
        let h = serde_json::json!({"review_action": {"state": "on", "fault": null, "today": {"rounds": 3,
            "by_agreement": {"agreed": 1, "disagreed": 2}, "results": {"would_act": 1, "would_not_act": 2}}}});
        let t = RoundsToday::from_health(&h).unwrap();
        assert_eq!((t.rounds, t.would_act, t.would_not_act), (Some(3), Some(1), Some(2)));
        assert_eq!(t.by_agreement, vec![("agreed", 1), ("disagreed", 2)]);
    }
}
