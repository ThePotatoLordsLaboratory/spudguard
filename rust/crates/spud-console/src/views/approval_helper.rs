//! How to act on a containment proposal: the approval helper. It tells a person what to type, and
//! where; it does none of it.
//!
//! **Nothing here acts.** The console has no way to apply, approve, renew, release or schedule a
//! containment (`execution = none`), and this panel adds none: no form, no button, no link that
//! starts anything. A containment is asked for on the node's own terminal and approved there, or
//! on the approver's, by the person holding the means. What this console has not been told (a
//! lease, a circuit breaker) it says it does not know, never that all is well.

use maud::{Markup, html};

use super::{badge, card, fold, kv};
use crate::logic::Tone;

/// The panel's title.
pub const TITLE: &str = "How to act: the approval helper";
/// The sentence the panel always carries.
pub const NEVER_HERE: &str =
    "This page cannot approve, apply or release anything. Approvals happen on the approver's or the node's own terminal, never in the browser.";

/// What to type on the node's own terminal, as root, and what it asks for.
pub const COMMANDS: [(&str, &str); 5] = [
    ("sg-verify --lease lease-status", "Show whether a lease is active. Look at this first."),
    ("sg-verify --lease request-restrict <TARGET_ID> <SECONDS>", "Ask to restrict the target's network: all but the services the registry lists for it."),
    ("sg-verify --lease request-activate <TARGET_ID> <SECONDS>", "Ask to isolate the target: cut it off from the network, still switched on."),
    ("sg-verify --lease request-renew <SECONDS>", "Ask for more time on the lease that is active."),
    ("sg-verify --lease request-release", "Ask to end the lease that is active, now."),
];

/// The ways to approve, in plain words: the node uses the one it is set up for.
pub const METHODS: [(&str, &str); 4] = [
    ("TOTP", "a six-digit code from your authenticator app, for that node"),
    ("FIDO2 hardware key", "one or two keys you touch, on your own computer"),
    ("SSH key", "a key on your own computer, which should have a passphrase"),
    ("Two codes", "two codes, given to a separate approver machine"),
];

/// One thing this console was or was not told.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Known {
    /// Told, in these words.
    Said(Tone, &'static str),
    /// No file or source for it is set up.
    NotConfigured,
    /// Set up, but not readable, or the console has no source for it at all.
    NotKnown,
}

impl Known {
    fn render(self) -> Markup {
        match self {
            Known::Said(tone, words) => badge(tone, words),
            Known::NotConfigured => badge(Tone::Unknown, "Not configured"),
            Known::NotKnown => badge(Tone::Unknown, "Not known"),
        }
    }
}

/// What the panel says about the state of things. The console reads no lease and no circuit
/// breaker of its own, so without a recorded reading they are not known.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Standing {
    /// The recorded pre-action readiness verdict.
    pub readiness: Known,
    /// Whether a lease would end by itself, as that verdict recorded it.
    pub lease: Known,
    /// The circuit breaker.
    pub breaker: Known,
}

impl Standing {
    /// Nothing was recorded.
    pub const NOTHING: Standing = Standing { readiness: Known::NotConfigured, lease: Known::NotKnown, breaker: Known::NotKnown };
}

/// The panel as a card, for the readiness page.
pub fn panel(s: Standing) -> Markup {
    card(TITLE, Some("Read-only. What to type, and where."), body(s))
}

/// The panel folded, for a case page that shows a containment proposal.
pub fn folded() -> Markup {
    fold(Some("how-to-act"), TITLE, body(Standing::NOTHING))
}

fn body(s: Standing) -> Markup {
    html! {
        p { strong { (NEVER_HERE) } }
        (kv(vec![
            ("Readiness", s.readiness.render()),
            ("A lease and its end", s.lease.render()),
            ("Circuit breaker", s.breaker.render()),
        ]))
        p.fine { "These are recorded readings, not live checks. The node checks all three itself, again, before it does anything." }
        h3 { "On the node's own terminal, as root" }
        ul.helper-commands {
            @for (command, what) in COMMANDS {
                li { pre { code { (command) } } p { (what) } }
            }
        }
        p { "Put the target's id from the node's own registry for " code { "<TARGET_ID>" } ", and how long in seconds for " code { "<SECONDS>" } ". The node refuses a target it does not know and a time it does not allow, and a lease ends by itself." }
        h3 { "How you approve" }
        ul { @for (name, what) in METHODS { li { strong { (name) } ": " (what) "." } } }
        p { "The node asks for the one it is set up for, on that terminal. Never type a code or touch a key because a web page asks." }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_panel_says_what_to_type_and_offers_nothing_to_press() {
        for page in [panel(Standing::NOTHING).into_string(), folded().into_string()] {
            for never in ["<form", "<button", "<input", "<script", "<a ", "method="] {
                assert!(!page.contains(never), "{never}");
            }
            for command in [
                "sg-verify --lease lease-status",
                "sg-verify --lease request-restrict &lt;TARGET_ID&gt; &lt;SECONDS&gt;",
                "sg-verify --lease request-activate &lt;TARGET_ID&gt; &lt;SECONDS&gt;",
                "sg-verify --lease request-renew &lt;SECONDS&gt;",
                "sg-verify --lease request-release<",
            ] {
                assert!(page.contains(command), "{command}");
            }
            for method in ["TOTP", "FIDO2 hardware key", "SSH key", "Two codes"] {
                assert!(page.contains(method), "{method}");
            }
            assert!(page.contains(NEVER_HERE) || page.contains(&NEVER_HERE.replace('\'', "&#39;")));
            // What was not told is said to be, and never drawn as good.
            assert!(page.contains("Not configured") && page.matches("Not known").count() == 2 && !page.contains("mark-ok"));
        }
        assert!(folded().into_string().starts_with("<details class=\"fold\" id=\"how-to-act\">"));
    }

    #[test]
    fn the_methods_are_the_ones_a_node_can_be_set_up_for() {
        use spud_response::approval_methods::{ApprovalMethod, ApprovalScope, METHODS as MENU};
        let usable: Vec<ApprovalMethod> = MENU.iter().filter(|m| m.available && m.scope == ApprovalScope::Actions).map(|m| m.method).collect();
        // Two hardware keys and one are one line here.
        assert_eq!(usable.len(), METHODS.len() + 1, "{usable:?}");
    }
}
