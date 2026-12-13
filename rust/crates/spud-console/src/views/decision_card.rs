//! Owner-private, read-only fragment for the immutable proposal-only card.
//! No route, controls, I/O, clock, raw HTML or observation-admission interface.

use maud::{Markup, html};
use spud_proto::{Value, types::CaseId};
use spud_remediate::decision_card::{CARD_SCHEMA, DecisionCard, MAX_CARD_BYTES};

use crate::logic::{Tone, format_time};
use super::{card, fold, notice};

/// Fixed obligation kind of the additive `credential_follow_up` field and of a
/// rotate_credential task row's `follow_up` (spud-remediate card, same v1 schema).
const CREDENTIAL_FOLLOW_UP_KIND: &str = "separate_revocation_rotation";
/// Allowlisted credential signal codes in the producer's fixed emission order,
/// with fixed wording. Only these constants reach the markup, never supplied text.
const CREDENTIAL_SIGNALS: [(&str, &str); 4] = [
    ("rotate_credential_task", "A rotate-credentials task in the proposal"),
    ("implicated_authorized_key_fact", "An implicated SSH authorized key"),
    ("implicated_account_fact", "An implicated local account"),
    ("credential_action", "A key, account or credential action in the plan"),
];
/// Refuse a projected plan age above one day. The producer's fixed limit is 6 h.
const MAX_PLAN_AGE_S: i64 = 86_400;
/// Last second the time formatter can show (9999-12-31 23:59:59 UTC).
const MAX_EPOCH_S: i64 = 253_402_300_799;

/// Fixed, log-safe view refusal. No supplied data is retained in errors.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
#[error("{code}")]
pub struct ViewError {
    code: &'static str,
}

impl ViewError {
    /// Stable refusal code, without nested/raw input fragments.
    pub fn code(&self) -> &'static str { self.code }
}

fn fail<T>() -> Result<T, ViewError> {
    Err(ViewError { code: "decision_card_view_format" })
}

fn field<'a>(value: &'a Value, name: &str) -> Result<&'a Value, ViewError> {
    value.get(name).ok_or(ViewError { code: "decision_card_view_format" })
}
fn text<'a>(value: &'a Value, name: &str) -> Result<&'a str, ViewError> {
    field(value, name)?.as_str().ok_or(ViewError { code: "decision_card_view_format" })
}
fn flag(value: &Value, name: &str) -> Result<bool, ViewError> {
    match field(value, name)? {
        Value::Bool(v) => Ok(*v),
        _ => fail(),
    }
}
fn count(value: &Value, name: &str, max: u64) -> Result<u64, ViewError> {
    let n = field(value, name)?.as_number().and_then(|n| n.as_u64())
        .filter(|n| *n <= max).ok_or(ViewError { code: "decision_card_view_format" })?;
    Ok(n)
}
fn array<'a>(value: &'a Value, name: &str, max: usize) -> Result<&'a [Value], ViewError> {
    let rows = field(value, name)?.as_array().ok_or(ViewError { code: "decision_card_view_format" })?;
    if rows.len() > max { return fail(); }
    Ok(rows)
}
fn strings(values: &[Value]) -> Result<Vec<&str>, ViewError> {
    values.iter().map(|v| v.as_str().ok_or(ViewError { code: "decision_card_view_format" })).collect()
}

/// Render only after matching the event-backed page selection to the card.
/// The caller must still obtain that selection through its integrity-checked
/// case read. Equality is not caller, proposal or target authentication.
///
/// The typed card is the only input presentation source: there is no bytes/JSON
/// constructor, resolver, parser, state replay, effect or current-observation API.
pub fn render_for_case(selected_case: &CaseId, card_value: &DecisionCard) -> Result<Markup, ViewError> {
    render_checked(selected_case, card_value.as_value(), card_value.canonical_bytes().len())
}

/// The whole check and render over the typed card's value and canonical size.
/// Private: callers can reach it only through a `DecisionCard`.
fn render_checked(selected_case: &CaseId, root: &Value, canonical_len: usize) -> Result<Markup, ViewError> {
    if selected_case.as_event().is_none() {
        return Err(ViewError { code: "unsupported_selected_case" });
    }
    let identity = field(root, "identity")?;
    let selected = selected_case.to_string();
    if text(identity, "selected_case_id")? != selected {
        return Err(ViewError { code: "decision_card_case_mismatch" });
    }
    if canonical_len > MAX_CARD_BYTES
        || text(root, "schema")? != CARD_SCHEMA
        || text(root, "mode")? != "offline_snapshot"
        || text(root, "privacy")? != "owner_private_not_share_export"
        || !flag(root, "read_only")? || flag(root, "execution_available")?
        || flag(root, "can_apply")? || flag(root, "can_release")?
        || flag(root, "production_automatic_response")?
        || text(identity, "selected_case_authenticity")? != "unverified"
        || text(identity, "target_resolution")? != "unverified" {
        return fail();
    }
    let provenance = field(root, "provenance")?;
    if flag(provenance, "independently_verified")?
        || text(provenance, "input_authenticity")? != "unverified"
        || text(provenance, "source_freshness")? != "not_evaluated" { return fail(); }
    let observations = field(root, "observations")?;
    for key in ["containment", "approval", "rehearsal_result", "verification_result",
        "rollback_readiness", "recovery_result", "credential_task_completion"] {
        if text(observations, key)? != "unavailable" { return fail(); }
    }
    if text(observations, "source_freshness")? != "not_evaluated"
        || text(observations, "current_target_identity")? != "unverified" { return fail(); }

    let policy = field(root, "policy")?;
    if text(policy, "executor_admission")? != "unavailable" { return fail(); }
    let plan = field(root, "plan")?;
    let status = text(root, "status")?;
    let (title, tone, policy_claim) = match (status, text(policy, "result")?) {
        ("proposal_unavailable", "unavailable") if matches!(plan, Value::Null) =>
            ("Proposal unavailable", Tone::Unknown, "Unavailable"),
        ("proposed_plan", "pending") => ("Proposed plan", Tone::Info, "Pending — proposal claim only"),
        ("proposed_plan", "valid") => ("Proposed plan", Tone::Info, "Valid — proposal claim only"),
        ("proposal_declined", "refused") => ("Proposal declined", Tone::Bad, "Refused — proposal claim only"),
        _ => return fail(),
    };
    let evidence = field(root, "evidence")?;
    if text(evidence, "status")? != "unresolved_uncorroborated"
        || text(evidence, "completeness")? != "not_established" { return fail(); }
    let refs = strings(array(evidence, "reference_ids", 32)?)?;
    let omitted = count(evidence, "omitted_ref_count", 256)?;
    if flag(evidence, "incomplete")? != (omitted != 0) { return fail(); }
    let limitations = strings(array(root, "limitations", 8)?)?;
    // Additive field: older v1 cards omit it and render exactly as before.
    // A present field is checked whole; a null or malformed one refuses the card.
    let credential = match root.get("credential_follow_up") {
        None => None,
        Some(follow_up) => {
            let mut rotate_task = false;
            if status != "proposal_unavailable" {
                for task in array(plan, "human_tasks", 8)? {
                    rotate_task |= text(task, "kind")? == "rotate_credential";
                }
            }
            Some(check_credential_follow_up(follow_up, status == "proposal_unavailable", rotate_task)?)
        }
    };
    let plan_view = if status == "proposal_unavailable" {
        html! { p { "No proposal supplied. No plan or healthy/clear result is inferred." } }
    } else {
        render_plan(plan, &refs)?
    };
    let proposal_identity = if status == "proposal_unavailable" {
        html! { p { "Proposal identity and target reference: unavailable." } }
    } else {
        let proposal_id = text(identity, "proposal_id")?;
        let digest = text(identity, "proposal_digest")?;
        let target = field(identity, "target_reference")?;
        if text(target, "kind")? != "proposal_target_id_digest"
            || text(target, "encoding")? != "sha256_of_canonical_target_id_string"
            || text(target, "provenance")? != "proposal_claim" { return fail(); }
        let target_digest = text(target, "digest")?;
        html! { dl.kv {
            div.kv-row { dt { "Proposal ID" } dd { code { (proposal_id) } } }
            div.kv-row { dt { "Proposal self digest" } dd { code { (digest) } } }
            div.kv-row { dt { "Unverified target fingerprint" } dd { code { (target_digest) } } }
        } p.fine { "The target fingerprint is a proposal reference, not resolved identity or anonymization proof." } }
    };
    Ok(card("Fix and recovery plan", Some("Owner-private offline snapshot"), html! {
        (notice(tone, title, "Read-only. Execution and release are unavailable; production automatic response is disabled."))
        @if status != "proposal_unavailable" {
            p { strong { "Proposal only, unverified." } " Nothing here has been rehearsed, verified, applied or rolled back, and the inputs are not independently checked. Containment, approval, recovery and credential safety are unavailable." }
        }
        @if credential.as_ref().is_some_and(|c| c.indicated == Some(true)) {
            p { strong { "Credentials may be exposed (proposal claim)." } " Revoke or rotate them as a separate task; releasing the host does not make them safe." }
        }
        (fold(None, "Full fix and recovery plan", html! {
        p { "Selected case: " code { (selected) } }
        (proposal_identity)
        p { "Policy: " (policy_claim) ". Executor admission: unavailable." }
        p.fine { "Inputs are not independently verified. Case equality, self digests and unresolved references establish neither authenticity nor authority. Source freshness is not evaluated." }
        (plan_view)
        @if let Some(credential) = &credential { (render_credential_follow_up(credential)) }
        section aria-label="Evidence references" {
            h3 { "Evidence references — unresolved and uncorroborated" }
            @if refs.is_empty() { p { "No reference IDs retained. Evidence completeness is not established." } }
            @else { ul { @for reference in &refs { li { code { (reference) } } } } }
            @if omitted != 0 { p.notice.tone-warn { (crate::views::mark(crate::logic::Tone::Warn)) (omitted) " distinct reference IDs omitted by the display bound. The citation view is incomplete." } }
            p.fine { "Retained citations are proposal claims. No facts were fetched or corroborated, including when no IDs were omitted." }
        }
        section aria-label="Observed results" {
            h3 { "Observed results" }
            dl.kv { @for label in ["Containment", "Approval", "Rehearsal result", "Verification result",
                "Rollback readiness", "Recovery result", "Credential-task completion"] {
                div.kv-row { dt { (label) } dd { "Unavailable" } }
            } div.kv-row { dt { "Current target identity" } dd { "Unverified" } }
              div.kv-row { dt { "Source freshness" } dd { "Not evaluated" } }
            }
        }
        section aria-label="Recovery obligations and limits" {
            h3 { "Recovery obligations and limits" }
            ul { @for limitation in limitations { li { (limitation) } } }
            p.fine { "This private fragment has no action controls. It is not a sanitized sharing or export view." }
        }
        }))
    }))
}

fn render_plan(plan: &Value, refs: &[&str]) -> Result<Markup, ViewError> {
    if text(plan, "state")? != "proposed" || flag(plan, "independently_verified")? { return fail(); }
    let actions: Vec<Markup> = array(plan, "actions", 8)?.iter()
        .map(|a| render_action(a, refs)).collect::<Result<_, _>>()?;
    let tasks: Vec<Markup> = array(plan, "human_tasks", 8)?.iter()
        .map(|t| render_task(t, refs)).collect::<Result<_, _>>()?;
    let verification = field(plan, "verification")?;
    if text(verification, "result")? != "unavailable" { return fail(); }
    let checks = strings(array(verification, "planned_check_ids", 8)?)?;
    let rehearsal = render_rehearsal(field(plan, "rehearsal")?)?;
    let release = render_release(field(plan, "release")?)?;
    let failure = field(plan, "on_apply_failure")?;
    if text(failure, "rollback_readiness")? != "unavailable" { return fail(); }
    let rollback_obligation = text(failure, "obligation")?;
    let runbook = text(plan, "runbook")?;
    // Additive field: older v1 plans omit it. A null or malformed one refuses.
    let deadline = plan.get("deadline").map(render_deadline).transpose()?;
    Ok(html! {
        section aria-label="Proposed actions" { h3 { "Proposed actions" }
            @if actions.is_empty() { p { "No actions listed in the proposal; this does not establish readiness or recovery." } }
            @else { ol { @for action in actions { li { (action) } } } }
        }
        section aria-label="Human follow-up obligations" { h3 { "Human follow-up obligations" }
            @if tasks.is_empty() { p { "No human tasks listed. Credential safety and task completion remain unknown." } }
            @else { ol { @for task in tasks { li { (task) } } } }
            p { "Credential revocation or rotation is a separate owner task. Host release does not establish credential safety." }
        }
        section aria-label="Planned verification" { h3 { "Planned verification — result unavailable" }
            @if checks.is_empty() { p { "No checks listed; verification has not been established." } }
            @else { ul { @for check in checks { li { code { (check) } " — planned, not passed" } } } }
        }
        (rehearsal)
        (release)
        @if let Some(deadline) = deadline { (deadline) }
        section aria-label="Rollback obligation" { h3 { "Proposed rollback obligation" }
            p { (rollback_obligation) }
            p { "Rollback readiness and result: unavailable. Protected copies and a safe recovery path have not been confirmed by this view." }
        }
        section aria-label="Owner runbook" { h3 { "Owner runbook — fixed guidance" } p { (runbook) } }
    })
}

fn render_action(action: &Value, refs: &[&str]) -> Result<Markup, ViewError> {
    let id = text(action, "action_id")?;
    let label = text(action, "label")?;
    let required = flag(action, "required")?;
    let catalogue = field(action, "catalogue")?;
    let destructive = flag(catalogue, "destructive")?;
    let rehearsable = flag(catalogue, "rehearsable")?;
    let reversibility = text(catalogue, "reversibility")?;
    let postcondition = text(catalogue, "planned_postcondition")?;
    let evidence = render_row_evidence(field(action, "evidence")?, refs)?;
    Ok(html! {
        strong { code { (id) } " · " (label) }
        p { "Proposed obligation: " (if required { "required" } else { "optional in this proposal" }) ". Execution unavailable." }
        p.fine { "Fixed catalogue description only: destructive=" (destructive) "; rehearsable=" (rehearsable) "; reversibility=" (reversibility) ". These describe the action, not current readiness." }
        p { "Planned postcondition: " (postcondition) ". Result unavailable." }
        (evidence)
    })
}

fn render_task(task: &Value, refs: &[&str]) -> Result<Markup, ViewError> {
    let kind_code = text(task, "kind")?;
    // Additive row fields, carried only by a rotate_credential row and only as a
    // pair with fixed values. Older v1 rows omit both.
    let follow_up = match (task.get("follow_up"), task.get("closed_by_host_release")) {
        (None, None) => false,
        (Some(Value::String(kind)), Some(Value::Bool(false)))
            if kind_code == "rotate_credential" && kind.as_str() == CREDENTIAL_FOLLOW_UP_KIND => true,
        _ => return fail(),
    };
    let kind = match kind_code {
        "rotate_credential" => "Rotate credentials",
        "patch_application" => "Patch application",
        "review_config" => "Review configuration",
        "confirm_authorized_test" => "Confirm authorized test",
        "rebuild" => "Rebuild",
        _ => return fail(),
    };
    let blocks = flag(task, "blocks_release")?;
    if text(task, "completion")? != "unavailable" { return fail(); }
    let evidence = render_row_evidence(field(task, "evidence")?, refs)?;
    Ok(html! {
        strong { (kind) " — proposed owner obligation" }
        p { (if blocks { "The proposal marks this task as blocking release." } else { "The proposal does not mark this task as blocking release; this grants no release permission." }) }
        p { "Completion: unavailable. Exact task/credential attestation is not supplied by this view." }
        @if follow_up { p { "Separate credential follow-up: releasing or rebuilding the host does not close this task." } }
        (evidence)
    })
}

/// A checked `credential_follow_up`. `indicated: None` is the producer's null
/// (no proposal supplied): unknown, never the same as "not indicated".
struct CredentialFollowUp {
    indicated: Option<bool>,
    signals: Vec<(&'static str, &'static str)>,
}

/// Check the whole additive field against the card it sits in. Any other
/// shape, type, code, order or combination refuses; nothing is coerced.
fn check_credential_follow_up(value: &Value, unavailable: bool, rotate_task_in_plan: bool)
    -> Result<CredentialFollowUp, ViewError> {
    if text(value, "kind")? != CREDENTIAL_FOLLOW_UP_KIND
        || text(value, "completion")? != "unavailable"
        || flag(value, "closed_by_host_release")?
        || flag(value, "host_release_establishes_credential_safety")? { return fail(); }
    text(value, "meaning")?; // Required, never echoed: the view uses fixed wording.
    let mut signals = Vec::new();
    let mut next = 0;
    for code in strings(array(value, "indicated_by", CREDENTIAL_SIGNALS.len())?)? {
        let (at, signal) = CREDENTIAL_SIGNALS.iter().enumerate().find(|(_, (known, _))| *known == code)
            .ok_or(ViewError { code: "decision_card_view_format" })?;
        // Producer order only: a repeat or reordering refuses.
        if at < next { return fail(); }
        next = at + 1;
        signals.push(*signal);
    }
    let task_signal = signals.first().is_some_and(|(code, _)| *code == "rotate_credential_task");
    let indicated = match (text(value, "provenance")?, field(value, "indicated")?, field(value, "task_in_proposal")?) {
        ("unavailable", Value::Null, Value::Null) if unavailable && signals.is_empty() => None,
        ("proposal_claim", Value::Bool(indicated), Value::Bool(task)) if !unavailable
            && *indicated != signals.is_empty()
            && *task == task_signal && *task == rotate_task_in_plan => Some(*indicated),
        _ => return fail(),
    };
    Ok(CredentialFollowUp { indicated, signals })
}

fn render_credential_follow_up(follow_up: &CredentialFollowUp) -> Markup {
    html! { section aria-label="Credential follow-up" {
        h3 { "Credential follow-up — separate owner task" }
        @match follow_up.indicated {
            Some(true) => {
                p { strong { "Indicated by the proposal" } " (a claim, not verified). Signals:" }
                ul { @for (id, label) in &follow_up.signals { li { (label) " (" code { (id) } ")" } } }
            }
            Some(false) => {
                p { strong { "Not indicated by the proposal." } " This does not show that credentials are safe; the proposal may not see every exposure." }
            }
            None => {
                p { strong { "Unknown." } " No proposal was supplied, so there is no credential indication. Unknown is not the same as not indicated." }
            }
        }
        p { "Revoking or rotating exposed credentials is a separate owner follow-up. Releasing, rebuilding or verifying the host does not close it, and releasing a host does not prove stolen credentials are safe." }
        p { "Completion: unavailable. This view never reports the follow-up as done." }
    } }
}

fn seconds(value: &Value, name: &str) -> Result<i64, ViewError> {
    field(value, name)?.as_number().and_then(|n| n.as_i64()).filter(|n| (0..=MAX_EPOCH_S).contains(n))
        .ok_or(ViewError { code: "decision_card_view_format" })
}

/// The plan's projected freshness limit. The clock is never evaluated here, so
/// the view says neither that the plan is still usable nor that it has lapsed.
fn render_deadline(deadline: &Value) -> Result<Markup, ViewError> {
    if text(deadline, "kind")? != "plan_freshness_limit"
        || text(deadline, "state")? != "proposed"
        || text(deadline, "provenance")? != "proposal_claim_and_fixed_policy_limit"
        || flag(deadline, "clock_evaluated")? { return fail(); }
    text(deadline, "meaning")?; // Required, never echoed.
    let created = seconds(deadline, "created_at")?;
    let max_age = seconds(deadline, "max_age_seconds")?;
    let not_after = seconds(deadline, "not_after")?;
    if !(1..=MAX_PLAN_AGE_S).contains(&max_age) || created.checked_add(max_age) != Some(not_after) {
        return fail();
    }
    // Both are at most MAX_EPOCH_S, so exact in f64.
    let (created_text, not_after_text) = (format_time(Some(created as f64)), format_time(Some(not_after as f64)));
    let age = if max_age % 3600 == 0 { format!("{max_age} s ({} h)", max_age / 3600) } else { format!("{max_age} s") };
    Ok(html! { section aria-label="Plan freshness limit" {
        h3 { "Plan freshness limit — projected, clock not evaluated" }
        dl.kv {
            div.kv-row { dt { "Plan created (proposal claim)" } dd { (created_text) } }
            div.kv-row { dt { "Fixed policy age limit" } dd { (age) } }
            div.kv-row { dt { "Policy refuses the plan as stale after" } dd { (not_after_text) } }
            div.kv-row { dt { "Clock" } dd { "Not evaluated" } }
        }
        p { "This view did not compare the current time with this limit. It does not say whether the plan has gone stale or how long is left." }
        p { "Before the limit nothing is authorized. An approval carries its own, shorter expiry." }
    } })
}

fn render_row_evidence(row: &Value, refs: &[&str]) -> Result<Markup, ViewError> {
    let omitted = count(row, "omitted_ref_count", 16)?;
    if flag(row, "incomplete")? != (omitted != 0) { return fail(); }
    let retained: Vec<&str> = array(row, "ref_slots", 16)?.iter().map(|slot| {
        let n = slot.as_number().and_then(|n| n.as_u64()).and_then(|n| usize::try_from(n).ok())
            .ok_or(ViewError { code: "decision_card_view_format" })?;
        refs.get(n).copied().ok_or(ViewError { code: "decision_card_view_format" })
    }).collect::<Result<_, _>>()?;
    Ok(html! {
        p.fine { "Evidence citations: unresolved and uncorroborated." }
        @if retained.is_empty() { p.fine { "No retained citation IDs for this row." } }
        @else { ul { @for reference in retained { li { code { (reference) } } } } }
        @if omitted != 0 { p.notice.tone-warn { (crate::views::mark(crate::logic::Tone::Warn)) (omitted) " citation IDs omitted from this row; its citation view is incomplete." } }
    })
}

fn render_rehearsal(rehearsal: &Value) -> Result<Markup, ViewError> {
    if matches!(rehearsal, Value::Null) {
        return Ok(html! { section { h3 { "Rehearsal" } p { "No rehearsal plan supplied. Rehearsal result unavailable." } } });
    }
    let tier = text(rehearsal, "tier")?;
    if text(rehearsal, "result")? != "unavailable" { return fail(); }
    Ok(html! { section { h3 { "Proposed rehearsal" }
        p { (tier) " — planned only. Result unavailable." }
        p { "An offline rehearsal does not prove the host is clean. No rehearsal was run to populate this view." }
    } })
}

fn render_release(release: &Value) -> Result<Markup, ViewError> {
    if matches!(release, Value::Null) {
        return Ok(html! { section { h3 { "Release plan" } p { "No staged release plan supplied. Release is unavailable." } } });
    }
    let tier = text(release, "post_verify_tier")?;
    let hours = count(release, "observe_hours_obligation", 72)?;
    if !matches!(hours, 24 | 72) || !flag(release, "fresh_signature_each_stage")? { return fail(); }
    let stages: Vec<&str> = array(release, "stages", 2)?.iter().map(|stage| {
        if !flag(stage, "fresh_signature_required")? || flag(stage, "execution_available")? { return fail(); }
        text(stage, "tier")
    }).collect::<Result<_, _>>()?;
    if stages.as_slice() != ["Q1-hold", "Q0"] { return fail(); }
    Ok(html! { section aria-label="Proposed staged release" { h3 { "Proposed staged release — execution unavailable" }
        p { "Post-verification tier in the plan: " (tier) "." }
        p { (hours) "-hour observation obligation. This is not elapsed time, a countdown or permission to relax containment." }
        ol { @for stage in stages { li { (stage) " — proposed; fresh signature required; execution unavailable." } } }
        p { "Each relaxation needs a fresh owner signature and independent admission. Approval and current containment remain unavailable here." }
    } })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fixtures::{EXAMPLE_PROPOSAL, example_event};
    use spud_remediate::decision_card::project;

    // The fixed texts and limit spud-remediate's card writes (Wave 6S, 34a75c59).
    const FOLLOW_UP_MEANING: &str = "Revoke or rotate exposed credentials as a separate owner task. Releasing or rebuilding the host does not make stolen credentials safe.";
    const DEADLINE_MEANING: &str = "After not_after the policy refuses this plan as stale. Before it nothing is authorized; an approval carries its own shorter expiry.";
    const MAX_PROPOSAL_AGE_S: i64 = 21_600;
    const HOSTILE: &str = "<script>alert(1)</script>\"><img src=x onerror=alert(2)>\u{202e}";
    const ALL_SIGNALS: [&str; 4] =
        ["rotate_credential_task", "implicated_authorized_key_fact", "implicated_account_fact", "credential_action"];

    fn selected() -> CaseId {
        CaseId::from_event(&example_event())
    }

    fn render(card: &Value) -> Result<String, ViewError> {
        render_checked(&selected(), card, spud_proto::canonical::to_vec(card).len()).map(Markup::into_string)
    }

    fn obj<const N: usize>(pairs: [(&str, Value); N]) -> Value {
        Value::Object(pairs.into_iter().map(|(k, v)| (k.to_owned(), v)).collect())
    }

    fn list(codes: &[&str]) -> Value {
        Value::Array(codes.iter().map(|c| Value::from(*c)).collect())
    }

    fn slot<'a>(card: &'a mut Value, path: &[&str]) -> &'a mut Value {
        path.iter().fold(card, |at, key| at.as_object_mut().unwrap().get_mut(*key).unwrap())
    }

    /// `None` removes the key.
    fn set(card: &mut Value, path: &[&str], value: Option<Value>) {
        let (last, parents) = path.split_last().unwrap();
        let map = slot(card, parents).as_object_mut().unwrap();
        match value {
            Some(value) => { map.insert((*last).to_owned(), value); }
            None => { map.remove(*last); }
        }
    }

    fn last_task(card: &mut Value) -> &mut Value {
        match slot(card, &["plan", "human_tasks"]) {
            Value::Array(tasks) => tasks.last_mut().unwrap(),
            _ => panic!("human_tasks is not a list"),
        }
    }

    fn created_at() -> i64 {
        serde_json::from_slice::<serde_json::Value>(EXAMPLE_PROPOSAL).unwrap()["created_at"].as_i64().unwrap()
    }

    /// The example card as an older v1 producer writes it: neither additive field.
    fn legacy(with_proposal: bool) -> Value {
        let mut card = project(&selected(), with_proposal.then_some(EXAMPLE_PROPOSAL)).unwrap().as_value().clone();
        set(&mut card, &["credential_follow_up"], None);
        if with_proposal {
            set(&mut card, &["plan", "deadline"], None);
        }
        card
    }

    /// Exactly the `credential_follow_up` object spud-remediate writes.
    fn follow_up(provenance: &str, indicated: Value, by: &[&str], task: Value) -> Value {
        obj([
            ("kind", Value::from("separate_revocation_rotation")),
            ("provenance", Value::from(provenance)),
            ("indicated", indicated),
            ("indicated_by", list(by)),
            ("task_in_proposal", task),
            ("completion", Value::from("unavailable")),
            ("closed_by_host_release", Value::from(false)),
            ("host_release_establishes_credential_safety", Value::from(false)),
            ("meaning", Value::from(FOLLOW_UP_MEANING)),
        ])
    }

    /// Exactly the `plan.deadline` object spud-remediate writes.
    fn deadline(created: i64) -> Value {
        obj([
            ("kind", Value::from("plan_freshness_limit")),
            ("state", Value::from("proposed")),
            ("provenance", Value::from("proposal_claim_and_fixed_policy_limit")),
            ("created_at", Value::from(created)),
            ("max_age_seconds", Value::from(MAX_PROPOSAL_AGE_S)),
            ("not_after", Value::from(created.saturating_add(MAX_PROPOSAL_AGE_S))),
            ("clock_evaluated", Value::from(false)),
            ("meaning", Value::from(DEADLINE_MEANING)),
        ])
    }

    /// The example card as Wave 6S writes it. The example plan has one
    /// remove_file action and no credential signal.
    fn wave6s(with_proposal: bool) -> Value {
        let mut card = legacy(with_proposal);
        if with_proposal {
            set(&mut card, &["credential_follow_up"],
                Some(follow_up("proposal_claim", Value::from(false), &[], Value::from(false))));
            set(&mut card, &["plan", "deadline"], Some(deadline(created_at())));
        } else {
            set(&mut card, &["credential_follow_up"], Some(follow_up("unavailable", Value::Null, &[], Value::Null)));
        }
        card
    }

    /// A rotate_credential row as Wave 6S writes it, here claiming it does not block release.
    fn rotate_row() -> Value {
        obj([
            ("kind", Value::from("rotate_credential")),
            ("state", Value::from("proposed")),
            ("provenance", Value::from("proposal_claim")),
            ("blocks_release", Value::from(false)),
            ("completion", Value::from("unavailable")),
            ("evidence", obj([
                ("ref_slots", Value::Array(vec![Value::from(0_usize)])),
                ("omitted_ref_count", Value::from(0_usize)),
                ("incomplete", Value::from(false)),
            ])),
            ("follow_up", Value::from("separate_revocation_rotation")),
            ("closed_by_host_release", Value::from(false)),
        ])
    }

    /// A plan with a rotate task, an implicated key and a credential action.
    fn with_credential_signals() -> Value {
        let mut card = wave6s(true);
        match slot(&mut card, &["plan", "human_tasks"]) {
            Value::Array(tasks) => tasks.push(rotate_row()),
            _ => panic!("human_tasks is not a list"),
        }
        set(&mut card, &["credential_follow_up"], Some(follow_up("proposal_claim", Value::from(true),
            &["rotate_credential_task", "implicated_authorized_key_fact", "credential_action"], Value::from(true))));
        card
    }

    fn section<'a>(html: &'a str, label: &str) -> &'a str {
        let start = html.find(&format!("aria-label=\"{label}\"")).unwrap_or_else(|| panic!("no section {label}"));
        let end = html[start..].find("</section>").unwrap();
        &html[start..start + end]
    }

    fn refuses(card: &Value, what: &str) {
        let error = render(card).expect_err(what);
        assert_eq!(error.code(), "decision_card_view_format", "{what}");
        assert_eq!(error.to_string(), "decision_card_view_format", "{what}");
    }

    #[test]
    fn older_v1_cards_without_the_new_fields_render_as_before() {
        for with_proposal in [true, false] {
            let html = render(&legacy(with_proposal)).unwrap();
            assert!(html.contains(if with_proposal { "Proposed plan" } else { "Proposal unavailable" }));
            for absent in ["Credential follow-up —", "Plan freshness limit", "Credentials may be exposed",
                "Separate credential follow-up", "Not indicated", "Unknown."] {
                assert!(!html.contains(absent), "{absent}");
            }
            if with_proposal {
                // The fixed credential sentence of older cards stays.
                assert!(html.contains("Host release does not establish credential safety."));
            }
        }
    }

    #[test]
    fn the_typed_card_renders_through_the_same_checked_path() {
        for with_proposal in [true, false] {
            let card = project(&selected(), with_proposal.then_some(EXAMPLE_PROPOSAL)).unwrap();
            let html = render_for_case(&selected(), &card).unwrap().into_string();
            assert_eq!(render(card.as_value()).unwrap(), html);
            // Once this tree's producer writes the additive fields, its card is
            // exactly the shape these tests build, and the view shows them.
            if card.as_value().get("credential_follow_up").is_some() {
                assert_eq!(card.as_value(), &wave6s(with_proposal));
                assert!(html.contains("Credential follow-up — separate owner task"));
                assert_eq!(html.contains("Plan freshness limit"), with_proposal);
            }
        }
    }

    #[test]
    fn no_credential_signal_reads_not_indicated_and_never_safe() {
        let html = render(&wave6s(true)).unwrap();
        let follow = section(&html, "Credential follow-up");
        for expected in ["Not indicated by the proposal.", "This does not show that credentials are safe",
            "Revoking or rotating exposed credentials is a separate owner follow-up",
            "does not close it, and releasing a host does not prove stolen credentials are safe",
            "Completion: unavailable. This view never reports the follow-up as done."] {
            assert!(follow.contains(expected), "missing {expected}");
        }
        assert!(!follow.contains("Unknown.") && !follow.contains("Indicated by the proposal"));
        assert!(!html.contains("Credentials may be exposed"));
    }

    #[test]
    fn credential_signals_show_fixed_labels_and_release_never_closes_the_task() {
        let html = render(&with_credential_signals()).unwrap();
        // The short warning is shown before the fold.
        assert!(html.find("Credentials may be exposed (proposal claim).").unwrap()
            < html.find("Full fix and recovery plan").unwrap());
        let follow = section(&html, "Credential follow-up");
        for expected in ["Indicated by the proposal", "A rotate-credentials task in the proposal",
            "<code>rotate_credential_task</code>", "An implicated SSH authorized key",
            "<code>implicated_authorized_key_fact</code>", "A key, account or credential action in the plan",
            "<code>credential_action</code>", "releasing a host does not prove stolen credentials are safe"] {
            assert!(follow.contains(expected), "missing {expected}");
        }
        assert!(!follow.contains("An implicated local account") && !follow.contains("Not indicated"));
        let tasks = section(&html, "Human follow-up obligations");
        for expected in ["Rotate credentials — proposed owner obligation",
            "The proposal does not mark this task as blocking release; this grants no release permission.",
            "Separate credential follow-up: releasing or rebuilding the host does not close this task."] {
            assert!(tasks.contains(expected), "missing {expected}");
        }
        // Every allowlisted signal, in producer order, is accepted.
        let mut card = with_credential_signals();
        set(&mut card, &["credential_follow_up", "indicated_by"], Some(list(&ALL_SIGNALS)));
        assert!(render(&card).unwrap().contains("An implicated local account"));
    }

    #[test]
    fn a_null_indication_is_unknown_and_never_shown_as_not_indicated() {
        let card = wave6s(false);
        let html = render(&card).unwrap();
        let follow = section(&html, "Credential follow-up");
        assert!(follow.contains("<strong>Unknown.</strong>"));
        assert!(follow.contains("Unknown is not the same as not indicated."));
        assert!(follow.contains("releasing a host does not prove stolen credentials are safe"));
        assert!(!follow.contains("Not indicated by the proposal") && !html.contains("Credentials may be exposed"));
        assert!(!html.contains("Plan freshness limit"));
        // Collapsing the null to false, or claiming a proposal, refuses.
        for (key, value) in [("indicated", Value::from(false)), ("indicated", Value::from(true)),
            ("task_in_proposal", Value::from(false)), ("provenance", Value::from("proposal_claim")),
            ("indicated_by", list(&["credential_action"]))] {
            let mut bad = card.clone();
            set(&mut bad, &["credential_follow_up", key], Some(value));
            refuses(&bad, key);
        }
        // A card with a plan cannot carry a null indication or an unavailable provenance.
        for (key, value) in [("indicated", Value::Null), ("task_in_proposal", Value::Null),
            ("provenance", Value::from("unavailable"))] {
            let mut bad = wave6s(true);
            set(&mut bad, &["credential_follow_up", key], Some(value));
            refuses(&bad, key);
        }
    }

    #[test]
    fn malformed_credential_follow_up_refuses_without_coercion() {
        let base = with_credential_signals();
        let wrong = [
            ("kind", Some(Value::from("other"))), ("kind", None),
            ("provenance", Some(Value::from("verified"))), ("provenance", None),
            ("indicated", Some(Value::from("true"))), ("indicated", Some(Value::from(1_i64))),
            ("indicated", Some(Value::from(false))), ("indicated", None),
            ("indicated_by", Some(list(&[]))), ("indicated_by", Some(Value::from("rotate_credential_task"))),
            ("indicated_by", Some(list(&["credential_action", "rotate_credential_task", "implicated_authorized_key_fact"]))),
            ("indicated_by", Some(list(&["rotate_credential_task", "rotate_credential_task", "credential_action"]))),
            ("indicated_by", Some(list(&["rotate_credential_task", "unknown_signal"]))),
            ("indicated_by", Some(Value::Array(vec![Value::from("rotate_credential_task"), Value::from(1_i64)]))),
            ("indicated_by", Some(list(&["rotate_credential_task", "implicated_authorized_key_fact",
                "implicated_account_fact", "credential_action", "credential_action"]))),
            // The plan has a rotate task, so the task signal cannot be dropped.
            ("indicated_by", Some(list(&["implicated_authorized_key_fact", "credential_action"]))),
            ("indicated_by", None),
            ("task_in_proposal", Some(Value::from(false))), ("task_in_proposal", Some(Value::Null)),
            ("task_in_proposal", None),
            ("completion", Some(Value::from("done"))), ("completion", Some(Value::Null)), ("completion", None),
            ("closed_by_host_release", Some(Value::from(true))), ("closed_by_host_release", Some(Value::from("false"))),
            ("closed_by_host_release", Some(Value::Null)), ("closed_by_host_release", None),
            ("host_release_establishes_credential_safety", Some(Value::from(true))),
            ("host_release_establishes_credential_safety", Some(Value::from(0_i64))),
            ("host_release_establishes_credential_safety", None),
            ("meaning", Some(Value::from(1_i64))), ("meaning", None),
        ];
        for (key, value) in wrong {
            let mut card = base.clone();
            set(&mut card, &["credential_follow_up", key], value.clone());
            refuses(&card, &format!("{key} = {value:?}"));
        }
        for value in [Value::Null, Value::from(CREDENTIAL_FOLLOW_UP_KIND), Value::from(false), list(&[])] {
            let mut card = base.clone();
            set(&mut card, &["credential_follow_up"], Some(value));
            refuses(&card, "whole field");
        }
        // A task claim with no rotate task in the plan refuses.
        let mut card = wave6s(true);
        set(&mut card, &["credential_follow_up"], Some(follow_up("proposal_claim", Value::from(true),
            &["rotate_credential_task"], Value::from(true))));
        refuses(&card, "task claim without a task");
    }

    #[test]
    fn rotate_row_follow_up_fields_are_a_checked_pair() {
        for (key, value) in [("closed_by_host_release", Some(Value::from(true))),
            ("closed_by_host_release", Some(Value::from("false"))), ("closed_by_host_release", None),
            ("follow_up", Some(Value::from("closed_by_release"))), ("follow_up", Some(Value::Null)),
            ("follow_up", None)] {
            let mut card = with_credential_signals();
            set(last_task(&mut card), &[key], value);
            refuses(&card, key);
        }
        // Only a rotate_credential row may carry them.
        let mut card = with_credential_signals();
        set(last_task(&mut card), &["kind"], Some(Value::from("rebuild")));
        set(&mut card, &["credential_follow_up"], Some(follow_up("proposal_claim", Value::from(true),
            &["implicated_authorized_key_fact", "credential_action"], Value::from(false))));
        refuses(&card, "follow-up on a rebuild row");
        // Without the pair, a rotate row of an older card renders as before.
        let mut card = with_credential_signals();
        set(last_task(&mut card), &["follow_up"], None);
        set(last_task(&mut card), &["closed_by_host_release"], None);
        assert!(!render(&card).unwrap().contains("Separate credential follow-up:"));
    }

    #[test]
    fn the_deadline_is_a_projected_limit_and_never_reads_the_clock() {
        let created = created_at();
        let html = render(&wave6s(true)).unwrap();
        let limit = section(&html, "Plan freshness limit");
        for expected in [format_time(Some(created as f64)), format_time(Some((created + MAX_PROPOSAL_AGE_S) as f64)),
            "21600 s (6 h)".into(), "projected, clock not evaluated".into(), "<dd>Not evaluated</dd>".into(),
            "did not compare the current time".into(), "Before the limit nothing is authorized.".into()] {
            assert!(limit.contains(&expected), "missing {expected}");
        }
        let lower = limit.to_lowercase();
        for claim in ["not expired", "still valid", "is valid", "expires in", "remaining", "time left",
            "is fresh", "has expired", "clock evaluated", "approved"] {
            assert!(!lower.contains(claim), "claims {claim}");
        }
        // Shown after the release plan, inside the fold.
        assert!(html.find("Plan freshness limit").unwrap() > html.find("Full fix and recovery plan").unwrap());
    }

    #[test]
    fn malformed_deadline_refuses_and_never_claims_a_clock() {
        let base = wave6s(true);
        let created = created_at();
        let wrong = [
            ("clock_evaluated", Some(Value::from(true))), ("clock_evaluated", Some(Value::from("false"))),
            ("clock_evaluated", Some(Value::Null)), ("clock_evaluated", None),
            ("kind", Some(Value::from("approval_expiry"))), ("kind", None),
            ("state", Some(Value::from("approved"))), ("state", None),
            ("provenance", Some(Value::from("verified"))), ("provenance", None),
            ("created_at", Some(Value::from(-1_i64))), ("created_at", Some(Value::from(created.to_string()))),
            ("created_at", Some(Value::from_f64(1.5).unwrap())), ("created_at", None),
            ("max_age_seconds", Some(Value::from(0_i64))), ("max_age_seconds", Some(Value::from(MAX_PLAN_AGE_S + 1))),
            ("max_age_seconds", Some(Value::from(-MAX_PROPOSAL_AGE_S))), ("max_age_seconds", None),
            ("not_after", Some(Value::from(created + MAX_PROPOSAL_AGE_S + 1))), ("not_after", Some(Value::from(created))),
            ("not_after", Some(Value::from(i64::MAX))), ("not_after", Some(Value::from(u64::MAX))), ("not_after", None),
            ("meaning", Some(Value::Null)), ("meaning", None),
        ];
        for (key, value) in wrong {
            let mut card = base.clone();
            set(&mut card, &["plan", "deadline", key], value.clone());
            refuses(&card, &format!("{key} = {value:?}"));
        }
        for value in [Value::Null, Value::from(created), Value::from("6 h"), list(&[])] {
            let mut card = base.clone();
            set(&mut card, &["plan", "deadline"], Some(value));
            refuses(&card, "whole field");
        }
        // A limit past the last time the view can show refuses rather than showing "unavailable".
        let mut card = base.clone();
        set(&mut card, &["plan", "deadline"], Some(deadline(MAX_EPOCH_S - 10)));
        refuses(&card, "beyond the display range");
    }

    #[test]
    fn hostile_text_in_the_new_fields_is_refused_or_never_echoed() {
        let mut card = with_credential_signals();
        set(&mut card, &["credential_follow_up", "indicated_by"], Some(list(&[HOSTILE])));
        refuses(&card, "hostile signal code");
        let mut card = with_credential_signals();
        set(last_task(&mut card), &["follow_up"], Some(Value::from(HOSTILE)));
        refuses(&card, "hostile row follow_up");
        // Free-text meanings are required strings, but only fixed wording reaches the markup.
        let mut card = with_credential_signals();
        set(&mut card, &["credential_follow_up", "meaning"], Some(Value::from(HOSTILE)));
        set(&mut card, &["plan", "deadline", "meaning"], Some(Value::from(HOSTILE)));
        let html = render(&card).unwrap();
        for leaked in ["<script", "onerror", "alert(", "\u{202e}", "<img"] {
            assert!(!html.contains(leaked), "{leaked}");
        }
        // Rendering grants no authority: no form, button, input or script.
        for forbidden in ["<form", "<button", "<input", "<textarea"] {
            assert!(!html.contains(forbidden), "{forbidden}");
        }
    }
}
