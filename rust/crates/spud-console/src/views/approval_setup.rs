//! Read-only phone setup menu. No enrollment, selection or approval endpoint.
use maud::{Markup, html};
use spud_response::approval_methods::{ApprovalMethod, ApprovalScope, menu};
pub fn render(active: Option<ApprovalMethod>) -> Markup {
    let menu = menu(active);
    html! {
        p { "Use your phone's authenticator for free, or use one or two hardware keys. Setup happens on the node. This page only explains the choices." }
        p { "Grades are our judgement, not certification." }
        @match menu.active {
            Some(m) => { p { "Configured method: " (m.name) ". Grade: " (grade_label(m.grade)) ". This does not confirm it is ready to use." } },
            None => { p { "Active method and grade: unknown. This console has no trusted node approval status." } }
        }
        @for m in menu.methods {
            article.host {
                h2 { (m.name) " — " (grade_label(m.grade)) }
                p { (m.reason) }
                p { @if m.available { @if m.method == ApprovalMethod::TwoCodes { "Available. Set up an isolated approver and pin its public keys on each node." } @else { "Available. Set up on the node." } } @else { "Not available yet." } }
                @if m.scope == ApprovalScope::RecoveryOnly { p { "Can only release or replace a lost method. Cannot start or renew quarantine." } }
            }
        }
        p { "Changing method needs approval using your current method. Moving to a lower grade also needs a full 24-hour wait. This page cannot change it." }
    }
}
fn grade_label(g: spud_response::approval_methods::Grade) -> &'static str {
    use spud_response::approval_methods::Grade::*;
    match g {
        A => "A",
        AMinus => "A-",
        BPlus => "B+",
        B => "B",
        BMinus => "B-",
        C => "C",
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn menu_is_read_only_and_honest() {
        let page = render(None).into_string();
        assert_eq!(page.matches("Not available yet.").count(), 2);
        assert!(page.contains("unknown"));
        assert!(page.contains("Set up an isolated approver and pin its public keys"));
        assert!(render(Some(ApprovalMethod::TwoCodes)).into_string().contains("Configured method: Two codes with approver. Grade: B-"));
        assert!(page.contains("One hardware key"));
        assert!(page.contains("Keep a recovery route"));
        assert!(!page.contains("<form"));
        assert!(!page.contains("<button"));
        let active = render(Some(ApprovalMethod::CodePerNode)).into_string();
        assert!(active.contains("Configured method: Code per node. Grade: B"));
    }
}
