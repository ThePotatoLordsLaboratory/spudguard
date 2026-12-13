//! Owner-private recorded time fields from ONE already fetched offline case.
//! No history reconstruction, new source read, clock, action or authentication.
//! Keep current state separately in the unchanged complete summary/card.

use std::fmt::{self, Write};

use maud::{Markup, html};
use serde_json::{Number, Value};
use spud_proto::types::{CaseId, Timestamp};

use super::{card, fold, case_decision::{CaseDecisionViewError, check_case_summary_consistency}};

/// COMPLETE fragment success ceiling, checked after allocation; no truncation.
/// Not a measured CPU/RSS/latency or peak-allocation guarantee.
pub const MAX_CASE_MILESTONES_HTML_BYTES: usize = 8192;
// Current case_query::extras produces FIVE keys: created, updated, archive,
// execution, relationship. Headroom does not admit new source/role semantics.
const MAX_CONTEXT_KEYS: usize = 8;
// Primitive JSON i64/u64/f64 renderings fit; no arbitrary-length number copy.
const MAX_RECORDED_NUMBER_BYTES: usize = 32;

/// Fixed safe code only; no input, nested parser detail or partial HTML.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
#[error("{code}")]
pub struct CaseMilestonesViewError {
    code: &'static str,
}

impl CaseMilestonesViewError {
    /// Stable, log-safe refusal code.
    pub fn code(&self) -> &'static str { self.code }
}

impl From<CaseDecisionViewError> for CaseMilestonesViewError {
    fn from(error: CaseDecisionViewError) -> Self {
        // This private-field error type can contain only the existing literals.
        Self { code: error.code() }
    }
}

// Bound the SINGLE number's display before conversion/copy, including if a
// future dependency enables arbitrary_precision (a caller-owned String).
// Formatting/lookup costs of already-owned caller representations are not a
// hard resource bound; no whole Value or unknown subtree is serialized.
struct NumberText(String);
impl fmt::Write for NumberText {
    fn write_str(&mut self, text: &str) -> fmt::Result {
        if text.len() > MAX_RECORDED_NUMBER_BYTES.saturating_sub(self.0.len()) {
            return Err(fmt::Error);
        }
        self.0.push_str(text);
        Ok(())
    }
}

fn recorded_number(value: Option<&Value>) -> Result<String, CaseMilestonesViewError> {
    let invalid = CaseMilestonesViewError { code: "case_milestones_time_invalid" };
    let unsupported = CaseMilestonesViewError { code: "case_milestones_number_unsupported" };
    let number = value.and_then(Value::as_number).ok_or(invalid)?;
    let mut text = NumberText(String::with_capacity(MAX_RECORDED_NUMBER_BYTES));
    write!(&mut text, "{number}").map_err(|_| unsupported)?;

    // as_i64/as_u64 distinguish original integer form from Float; as_f64
    // alone does NOT. Never use Timestamp::from_value (float-first).
    let primitive = if let Some(secs) = number.as_i64() {
        Timestamp::from_secs(secs).map_err(|_| invalid)?;
        Number::from(secs)
    } else if let Some(secs) = number.as_u64() {
        let secs = i64::try_from(secs).map_err(|_| invalid)?;
        Timestamp::from_secs(secs).map_err(|_| invalid)?;
        Number::from(secs)
    } else if number.is_f64() {
        let secs = number.as_f64().ok_or(invalid)?;
        Timestamp::from_secs_f64(secs).map_err(|_| invalid)?;
        Number::from_f64(secs).ok_or(invalid)?
    } else {
        return Err(unsupported);
    };
    // Current serde_json 1.0.154 is primitive PosInt/NegInt/Float (historical
    // default/raw_value/std feature receipt). With arbitrary_precision, refuse
    // any representation not identical to its primitive reconstruction. This
    // prevents silent rounding/underflow of arbitrary decimal strings and does
    // not rewrite even accepted spellings. Input parsing/lexeme loss before
    // this Value reached us is caller-owned and cannot be recovered here.
    if &primitive != number {
        return Err(unsupported);
    }
    Ok(text.0)
}

/// Render exactly THREE recorded fields in fixed FIELD-ROLE order.
/// Requires the complete existing selected/detail/offline/scalar prefix first,
/// then context<=8, archive=false, execution=none and all three bounded JSON
/// Numbers. No partial timeline, fallback, sorting, cross-case/source join,
/// current time, age, inferred transition or authority is produced.
///
/// Caller must supply the same already fetched Api.case Active detail; these
/// consistency checks cannot independently establish its source/transaction.
pub fn render_case_milestones(
    selected_case: &CaseId,
    detail: &Value,
) -> Result<Markup, CaseMilestonesViewError> {
    let checked = check_case_summary_consistency(selected_case, detail)?;
    let context = detail.get("context").and_then(Value::as_object)
        .ok_or(CaseMilestonesViewError { code: "case_milestones_context_invalid" })?;
    if context.len() > MAX_CONTEXT_KEYS {
        return Err(CaseMilestonesViewError { code: "case_milestones_context_bound" });
    }
    if context.get("archive").and_then(Value::as_bool) != Some(false)
        || context.get("execution").and_then(Value::as_str) != Some("none") {
        return Err(CaseMilestonesViewError { code: "case_milestones_context_unsupported" });
    }
    let observed = recorded_number(detail.get("event").and_then(|event| event.get("observed_at")))?;
    let created = recorded_number(context.get("created"))?;
    let updated = recorded_number(context.get("updated"))?;

    // Only the selected opaque ID and three validated number texts enter the
    // fragment. No copying/iteration of relationship/model/result/source data.
    // Maud and the ordinary fixed-title card helper perform normal escaping.
    let fragment = card("Recorded case times", Some("Private, read-only review"), html! {
        p { strong { "Recorded times are unverified." } " Their clocks, the source and the receipt time are not independently checked, and no complete history is available." }
        (fold(None, "Show recorded times and limits", html! {
        p { "Case ID: " code { (checked.selected_event.as_str()) } }
        p { "Recorded seconds since 1970-01-01 UTC. Stored whole-second and decimal values are preserved." }
        p { "Displayed in field order; not a complete chronology or causal sequence. The timestamps are not sorted, and their clocks are unverified." }
        dl.kv {
            div.kv-row {
                dt { "Source observation time recorded" }
                dd {
                    code { (observed) }
                    p { "Reported observation time. Receipt time, source identity and the source clock are unverified." }
                }
            }
            div.kv-row {
                dt { "Queue admission time recorded" }
                dd {
                    code { (created) }
                    p { "Recorded by the case manager when the case was first stored. Its clock and receipt time are not independently verified." }
                }
            }
            div.kv-row {
                dt { "Queue updated-time field" }
                dd {
                    code { (updated) }
                    p { "Some state changes leave this field unchanged. A retry can change processing state without updating it, so it does not establish the last change or completion time." }
                }
            }
        }
        p { "Current processing state is a separate untimed snapshot in the case summary. No reviewed, published, contained or recovered transition is established by these fields." }
        p { "Complete history, native sequence, independent manager receive time and last state-change time are unavailable. Missing observations do not establish absence; numeric zero does not mean absence." }
        p { "No current clock, age, freshness, deadline or eligibility is evaluated. Source identity, clock custody, authenticity, phone delivery and current effects remain unverified or unavailable. Matching fields grants no action or approval authority." }
        p.fine { "Private review. Sharing requires a separate sanitized export. The source details are not independently verified here." }
        }))
    });
    if fragment.0.len() > MAX_CASE_MILESTONES_HTML_BYTES {
        return Err(CaseMilestonesViewError { code: "case_milestones_html_bound" });
    }
    Ok(fragment)
}
