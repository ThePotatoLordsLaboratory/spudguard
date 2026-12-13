//! AI model status: which setup is in charge, which is only being tried
//! out (shadow), which are backups, and how well each has been tested.
//!
//! The AI advises. Nothing here can give a model authority.

use maud::{Markup, html};

use crate::logic::{Tone, format_age};
use crate::sources::{EvalState, ModelStatus, ProfileView, Reading, RoleStatus};

use super::{badge, card, kv, notice, safe_text};

/// Most jobs drawn.
pub const MAX_ROLES_SHOWN: usize = 16;
/// Most backups listed per job.
pub const MAX_FALLBACKS_SHOWN: usize = 8;

/// Tone, label and one-line meaning for an evaluation state.
pub const fn eval_label(state: EvalState) -> (Tone, &'static str, &'static str) {
    match state {
        EvalState::Qualified => (Tone::Ok, "Tested and approved", "A saved test result matches this exact setup."),
        EvalState::BuiltIn => (
            Tone::Info,
            "Built in",
            "Ships with the product and is allowed without a saved test result. It has not been re-tested here.",
        ),
        EvalState::NotTested => (
            Tone::Warn,
            "Not tested",
            "No saved test result matches this setup, so it cannot be put in charge.",
        ),
        EvalState::Failed => (Tone::Bad, "Last test failed", "Do not rely on this setup."),
        EvalState::Unknown => (Tone::Unknown, "Unknown", "How well this setup was tested is not known."),
    }
}

/// Facts the home page needs.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ModelTally {
    /// Jobs listed.
    pub jobs: usize,
    /// Jobs answered by a backup.
    pub on_backup: usize,
    /// Jobs whose active setup is not tested-and-approved or built-in.
    pub active_unproven: usize,
    /// Setups anywhere that send data outside the home network.
    pub external: usize,
}

/// Tally a status.
pub fn tally(status: &ModelStatus) -> ModelTally {
    let mut t = ModelTally { jobs: status.roles.len(), ..ModelTally::default() };
    for r in &status.roles {
        if r.fallback_in_use {
            t.on_backup += 1;
        }
        if !matches!(r.active.eval, EvalState::Qualified | EvalState::BuiltIn) {
            t.active_unproven += 1;
        }
        let all = std::iter::once(&r.active).chain(r.shadow.iter()).chain(r.fallbacks.iter());
        t.external += all.filter(|p| p.external).count();
    }
    t
}

fn profile_line(p: &ProfileView) -> Markup {
    let (tone, label, help) = eval_label(p.eval);
    html! {
        span.profile-name { (safe_text(&p.name, 80)) }
        " " (badge(tone, label))
        @if p.external { " " (badge(Tone::Warn, "Outside your network")) }
        p.fine { (help) }
        @if p.external { p.fine { "Case details are sent to an outside service when this setup answers." } }
    }
}

fn role_card(index: usize, r: &RoleStatus, roles_recorded: bool) -> Markup {
    if !roles_recorded {
        // The source lists this setup but not its job or whether it is in charge. Say so,
        // and show nothing about backups or trials that nobody recorded.
        return html! {
            article.host id=(format!("job-{index}")) aria-label=(format!("AI setup {}", index + 1)) {
                header.host-head {
                    h3 { (safe_text(&r.job, 100)) }
                    (badge(Tone::Unknown, "Role not recorded"))
                }
                (kv(vec![("Setup", profile_line(&r.active))]))
                p.fine { "This record lists the setup but not which job it does, whether it is in charge, or whether a backup is answering." }
            }
        };
    }
    html! {
        article.host id=(format!("job-{index}")) aria-label=(format!("AI job {}", index + 1)) {
            header.host-head {
                h3 { (safe_text(&r.job, 100)) }
                @if r.fallback_in_use { (badge(Tone::Warn, "On a backup")) }
                @else { (badge(Tone::Info, "Main setup")) }
            }
            @if r.fallback_in_use {
                p.notice.tone-warn role="status" { (crate::views::mark(crate::logic::Tone::Warn)) "A backup is answering because the main setup failed. Answers may be lower quality." }
            }
            (kv(vec![
                ("In charge now", profile_line(&r.active)),
                ("Being tried out", match &r.shadow {
                    Some(p) => html! { (profile_line(p)) p.fine { "A shadow setup reads the same cases, but its answers are thrown away." } },
                    None => html! { "None." },
                }),
                ("Backups, in order", if r.fallbacks.is_empty() {
                    html! { "None. If the main setup fails, the case keeps its original alert and is marked incomplete." }
                } else {
                    html! { ol { @for p in r.fallbacks.iter().take(MAX_FALLBACKS_SHOWN) { li { (profile_line(p)) } } }
                        @if r.fallbacks.len() > MAX_FALLBACKS_SHOWN { p.fine { (r.fallbacks.len() - MAX_FALLBACKS_SHOWN) " more backups not listed." } } }
                }),
            ]))
        }
    }
}

/// The AI models page body.
pub fn render_models(models: &Reading<ModelStatus>, now: f64) -> Markup {
    let intro = card(
        "How the AI is used",
        None,
        html! {
            p { "The AI reads a case and gives advice: harmless, suspicious, or not enough to say. It cannot block, isolate, approve or release anything. Text it reads from logs is treated as untrusted." }
            p.fine { "Tests use made-up cases. A passing test is not a measure of real-world accuracy." }
        },
    );
    html! { (intro) (render_setups(models, now)) }
}

/// The saved setups, job by job, without the page's opening card (the Model page draws them
/// after its own sections).
pub fn render_setups(models: &Reading<ModelStatus>, now: f64) -> Markup {
    match models {
        Reading::Unavailable(why) => card(
            "Models",
            Some("Active, shadow and backup setups"),
            html! { (notice(Tone::Unknown, "Model status is unknown.", why.plain())) p { "Nothing is shown as ready without a status report." } },
        ),
        Reading::Available(status) => {
            let t = tally(status);
            html! {
                (card("Models", Some("Active, shadow and backup setups"), html! {
                    @if status.roles.is_empty() { (notice(Tone::Unknown, "No AI jobs listed.", "That does not mean the AI is off or healthy.")) }
                    @else {
                        @if status.roles_recorded {
                            p { strong { (t.jobs) } @if t.jobs == 1 { " AI job" } @else { " AI jobs" } "." }
                        } @else {
                            p { strong { (t.jobs) } @if t.jobs == 1 { " AI setup" } @else { " AI setups" } " listed." }
                            (notice(Tone::Unknown, "Roles were not recorded.", "This record names the setups but not which job each does or which is in charge."))
                        }
                        @if t.on_backup > 0 { (notice(Tone::Warn, "A backup is answering.", &format!("{} job(s) are not running on their main setup.", t.on_backup))) }
                        @if t.active_unproven > 0 && status.roles_recorded { (notice(Tone::Warn, "An untested setup is in charge.", &format!("{} job(s) have a main setup with no saved test result.", t.active_unproven))) }
                        @if t.active_unproven > 0 && !status.roles_recorded { (notice(Tone::Warn, "No saved test result.", &format!("{} setup(s) have no saved test result, so none can be called tested.", t.active_unproven))) }
                        @if t.external > 0 { (notice(Tone::Warn, "Some setups send data outside your network.", "Look for the outside-network marker below.")) }
                    }
                    @if status.generated_at > 0.0 { p.fine { "Status produced " (format_age(Some(now - status.generated_at))) "." } }
                }))
                @for (i, r) in status.roles.iter().take(MAX_ROLES_SHOWN).enumerate() { (role_card(i, r, status.roles_recorded)) }
                @if status.roles.len() > MAX_ROLES_SHOWN { p.notice.tone-warn { (crate::views::mark(crate::logic::Tone::Warn)) (status.roles.len() - MAX_ROLES_SHOWN) " more jobs not shown." } }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fixtures::FixtureModels;
    use crate::sources::{ModelSource, Why};

    #[test]
    fn demo_shows_active_shadow_fallback_and_eval_state() {
        let html = render_models(&FixtureModels::demo().models(), 1_000.0).into_string();
        for expected in [
            "In charge now", "Being tried out", "Backups, in order", "example-security-8b", "example-candidate-14b",
            "Tested and approved", "Not tested", "Built in", "Last test failed", "A backup is answering",
            "Outside your network", "answers are thrown away",
        ] {
            assert!(html.contains(expected), "missing {expected}");
        }
        let t = tally(&FixtureModels::demo().0);
        assert_eq!(t, ModelTally { jobs: 2, on_backup: 1, active_unproven: 0, external: 1 });
    }

    #[test]
    fn unavailable_model_status_is_unknown() {
        let html = render_models(&Reading::Unavailable(Why::NotWired), 1.0).into_string();
        assert!(html.contains("Model status is unknown."));
        assert!(!html.contains("tone-ok") && !html.contains("Tested and approved"));
    }

    #[test]
    fn setups_without_recorded_roles_are_never_called_in_charge() {
        let mut status = FixtureModels::healthy().0;
        status.roles_recorded = false;
        // Even a tested setup is not "in charge" when nobody recorded its job.
        status.roles[0].shadow = None;
        status.roles[0].fallbacks.clear();
        let html = render_models(&Reading::Available(status), 1.0).into_string();
        for expected in ["Role not recorded", "Roles were not recorded.", "AI setup listed", "not which job it does"] {
            assert!(html.contains(expected), "missing {expected}");
        }
        for forbidden in ["In charge now", "Main setup", "Being tried out", "Backups, in order", "An untested setup is in charge"] {
            assert!(!html.contains(forbidden), "{forbidden} must not appear");
        }
    }

    #[test]
    fn untrusted_names_are_escaped() {
        let mut status = FixtureModels::healthy().0;
        status.roles[0].active.name = "<b onclick=x>model</b>\u{202e}".into();
        status.roles[0].job = "<script>1</script>".into();
        let html = render_models(&Reading::Available(status), 1.0).into_string();
        assert!(!html.contains("<script") && !html.contains("<b onclick"));
        assert!(!html.contains('\u{202e}'));
    }
}
