//! What the newer cards share: who is looking, how a form is drawn for them, and what a refused
//! form says.
//!
//! A card that asks the manager for something is drawn in one of three ways. For a signed-in
//! session that may use it, it is a form with the session's token. In the demo it is a sample:
//! the same fields as plain text, with nothing to press. For everyone else it shows what is set,
//! at full contrast, and one line that says why nothing can be pressed here. A value typed into
//! a secret field is never drawn again.

use maud::{Markup, html};

use super::{line_mark, notice};
use crate::logic::Tone;

/// Where the admin settings are unlocked.
pub const UNLOCK_ANCHOR: &str = "/models#admin-access";

/// Who looks at the page.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Looker<'a> {
    /// The demo: everything is drawn as a sample, and nothing can be pressed.
    Preview,
    /// A console that takes no sign-in: the offline console, or a live one without it.
    Off,
    /// Nobody signed in on this device.
    SignedOut,
    /// Signed in more than 14 days ago.
    Stale,
    /// Signed in, with the session's CSRF token.
    Session(&'a str),
}

/// The admin settings for whoever looks.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AdminLock {
    /// Not set up on this console.
    NotSetUp,
    /// Set up, and locked on this device.
    Locked,
    /// Unlocked on this device now (satisfies all configured unlock requirements).
    Unlocked,
    /// Unlocked with a non-hardware method while `require_hardware_key_for_live_quarantine` is on:
    /// ordinary admin controls work, but live-quarantine mutations require a passkey or FIDO key.
    UnlockedSoftware,
}

/// Who looks, and whether the admin settings are open to them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Desk<'a> {
    /// Who.
    pub who: Looker<'a>,
    /// The admin settings.
    pub lock: AdminLock,
}

impl<'a> Desk<'a> {
    /// The demo's.
    pub const PREVIEW: Desk<'static> = Desk { who: Looker::Preview, lock: AdminLock::Unlocked };
    /// A console that takes nothing.
    pub const OFF: Desk<'static> = Desk { who: Looker::Off, lock: AdminLock::NotSetUp };

    /// How a card that needs the admin unlock is drawn: a form only for a session that is
    /// unlocked now, a sample in the demo, and nothing to press for anyone else.
    pub fn admin(self) -> Option<Draw<'a>> {
        match (self.who, self.lock) {
            (Looker::Preview, _) => Some(Draw::Preview),
            (Looker::Session(csrf), AdminLock::Unlocked | AdminLock::UnlockedSoftware) => Some(Draw::Form(csrf)),
            _ => None,
        }
    }

    /// True when Admin Mode is unlocked, but live-quarantine actions require re-unlocking with a
    /// WebAuthn passkey or hardware security key.
    pub fn needs_hardware_key(self) -> bool {
        matches!(self.who, Looker::Session(_)) && self.lock == AdminLock::UnlockedSoftware
    }

    /// Whether Admin Mode is currently unlocked (hardware-backed or software-backed).
    pub fn is_unlocked(self) -> bool {
        matches!(self.lock, AdminLock::Unlocked | AdminLock::UnlockedSoftware)
    }

    /// How a card any signed-in session may use is drawn.
    pub fn signed(self) -> Option<Draw<'a>> {
        match self.who {
            Looker::Preview => Some(Draw::Preview),
            Looker::Session(csrf) => Some(Draw::Form(csrf)),
            _ => None,
        }
    }

    fn sign_in(back: &str, again: bool) -> Markup {
        let href = format!("/sign-in?back={}", crate::display::percent_encode(back));
        html! { a href=(href) { (if again { "Sign in again" } else { "Sign in" }) } }
    }

    /// The line that says why a card that needs the admin unlock has nothing to press; nothing
    /// when it has. `back` is the page to come back to after signing in.
    pub fn admin_note(self, back: &str) -> Markup {
        html! {
            @match (self.who, self.lock) {
                (Looker::Preview, _) | (Looker::Session(_), AdminLock::Unlocked | AdminLock::UnlockedSoftware) => {},
                (Looker::Off, _) => p.small { (line_mark(Tone::Info)) "This console takes no changes. What is set is shown as it is." },
                (Looker::SignedOut, _) => p.small { (line_mark(Tone::Info)) (Self::sign_in(back, false)) " to change this." },
                (Looker::Stale, _) => p.small { (line_mark(Tone::Info)) "Your sign-in is more than 14 days old. " (Self::sign_in(back, true)) " to change this." },
                (Looker::Session(_), AdminLock::NotSetUp) => p.small { (line_mark(Tone::Info)) "Admin settings are not set up on this console, so nothing here can be changed from it." },
                (Looker::Session(_), AdminLock::Locked) => p.small { (line_mark(Tone::Info)) "Locked. " a href=(UNLOCK_ANCHOR) { "Unlock admin settings" } " to change this." },
            }
        }
    }

    /// The same for a card any signed-in session may use.
    pub fn signed_note(self, back: &str) -> Markup {
        html! {
            @match self.who {
                Looker::Preview | Looker::Session(_) => {},
                Looker::Off => p.small { (line_mark(Tone::Info)) "This console takes no sign-in, so nothing here can be pressed." },
                Looker::SignedOut => p.small { (line_mark(Tone::Info)) (Self::sign_in(back, false)) " to use this." },
                Looker::Stale => p.small { (line_mark(Tone::Info)) "Your sign-in is more than 14 days old. " (Self::sign_in(back, true)) " to use this." },
            }
        }
    }
}

/// Draws a form, or in the demo the look of one.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Draw<'a> {
    /// A form, with the session's CSRF token.
    Form(&'a str),
    /// A sample with nothing to press.
    Preview,
}

/// One typed field.
#[derive(Clone, Copy, Debug)]
pub struct Field<'a> {
    /// The input's id.
    pub id: &'a str,
    /// Its name in the form.
    pub name: &'a str,
    /// Its label.
    pub label: &'a str,
    /// `text`, `password`, `time` or `url`.
    pub kind: &'a str,
    /// What it holds now. Never given for a secret.
    pub value: Option<&'a str>,
    /// The most characters it takes.
    pub max: usize,
    /// Whether it must be filled.
    pub required: bool,
    /// The keyboard a phone shows: `numeric` for a number.
    pub keys: Option<&'a str>,
    /// What comes after it on the same line ("hours").
    pub unit: Option<&'a str>,
    /// A line under it.
    pub help: &'a str,
}

impl<'a> Field<'a> {
    /// A plain text field.
    pub const fn text(id: &'a str, name: &'a str, label: &'a str, max: usize) -> Self {
        Field { id, name, label, kind: "text", value: None, max, required: false, keys: None, unit: None, help: "" }
    }

    /// A whole number: digits only, with the numeric keyboard.
    pub const fn number(id: &'a str, name: &'a str, label: &'a str, unit: &'a str) -> Self {
        Field {
            id,
            name,
            label,
            kind: "text",
            value: None,
            max: 4,
            required: true,
            keys: Some("numeric"),
            unit: Some(unit),
            help: "",
        }
    }

    /// What it holds now.
    pub const fn value(mut self, value: Option<&'a str>) -> Self {
        self.value = value;
        self
    }

    /// It must be filled.
    pub const fn required(mut self) -> Self {
        self.required = true;
        self
    }

    /// A line under it.
    pub const fn help(mut self, help: &'a str) -> Self {
        self.help = help;
        self
    }

    /// Another kind of input.
    pub const fn kind(mut self, kind: &'a str) -> Self {
        self.kind = kind;
        self
    }
}

impl Draw<'_> {
    /// The form, or its look.
    pub fn post(self, action: &str, body: Markup) -> Markup {
        html! {
            @match self {
                Draw::Form(csrf) => form.desk-form method="post" action=(action) autocomplete="off" {
                    input type="hidden" name="csrf" value=(csrf);
                    (body)
                },
                Draw::Preview => div.desk-form { (body) },
            }
        }
    }

    /// A fresh request id, so that a form sent twice asks once. Without one the console refuses
    /// the form; the page itself is not lost.
    pub fn request_id(self) -> Markup {
        html! { @if let Draw::Form(_) = self { input type="hidden" name="request_id" value=(crate::phone::new_request_id().unwrap_or_default()); } }
    }

    /// A value the form carries unseen.
    pub fn hidden(self, name: &str, value: &str) -> Markup {
        html! { @if let Draw::Form(_) = self { input type="hidden" name=(name) value=(value); } }
    }

    /// The button that sends the form.
    pub fn button(self, label: &str) -> Markup {
        self.named_button(None, label, false)
    }

    /// The form's one main action.
    pub fn main_button(self, label: &str) -> Markup {
        self.named_button(None, label, true)
    }

    /// A button that sends the form with a value of its own.
    pub fn named_button(self, named: Option<(&str, &str)>, label: &str, main: bool) -> Markup {
        html! {
            @match (self, main) {
                (Draw::Form(_), true) => button.button.wide.main type="submit" name=[named.map(|n| n.0)] value=[named.map(|n| n.1)] { (label) },
                (Draw::Form(_), false) => button.button.wide type="submit" name=[named.map(|n| n.0)] value=[named.map(|n| n.1)] { (label) },
                (Draw::Preview, _) => span.button.wide.preview aria-disabled="true" { (label) },
            }
        }
    }

    /// A typed field with its label; in a sample, what it holds as plain text.
    pub fn field(self, f: &Field<'_>) -> Markup {
        let number = f.keys == Some("numeric");
        html! {
            div {
                @match self {
                    Draw::Form(_) => {
                        label for=(f.id) { (f.label) }
                        @let input = html! {
                            input id=(f.id) type=(f.kind) name=(f.name) value=[f.value] maxlength=(f.max) required[f.required]
                                autocomplete="off" autocapitalize="none" spellcheck="false" inputmode=[f.keys] pattern=[number.then_some("[0-9]*")];
                        };
                        @match f.unit {
                            Some(unit) => span.unit { (input) (unit) },
                            None => (input),
                        }
                    }
                    Draw::Preview => {
                        p.preview-label { (f.label) }
                        p.preview-field {
                            @if f.kind == "password" { "(typed here, never shown)" }
                            @else { (f.value.unwrap_or("(empty)")) @if let Some(unit) = f.unit { " " (unit) } }
                        }
                    }
                }
                @if !f.help.is_empty() { p.case-help { (f.help) } }
            }
        }
    }

    /// A choice of one of `options` (the value, then its words).
    pub fn select(self, id: &str, name: &str, label: &str, options: &[(&str, &str)], chosen: &str) -> Markup {
        html! {
            div {
                @match self {
                    Draw::Form(_) => {
                        label for=(id) { (label) }
                        select id=(id) name=(name) {
                            @for (value, words) in options { option value=(value) selected[*value == chosen] { (words) } }
                        }
                    }
                    Draw::Preview => {
                        p.preview-label { (label) }
                        p.preview-field { (options.iter().find(|(v, _)| *v == chosen).map_or("(none)", |(_, w)| w)) }
                    }
                }
            }
        }
    }

    /// A tick box.
    pub fn check(self, name: &str, label: &str, on: bool) -> Markup {
        html! {
            @match self {
                Draw::Form(_) => label.choice { input type="checkbox" name=(name) value="on" checked[on]; (label) },
                Draw::Preview => p.preview-label { (label) ": " (if on { "on" } else { "off" }) },
            }
        }
    }

    /// A field of several lines. What is typed is never drawn back here.
    pub fn area(self, id: &str, name: &str, label: &str, max: usize, sample: &str) -> Markup {
        html! {
            div {
                @match self {
                    Draw::Form(_) => {
                        label for=(id) { (label) }
                        textarea id=(id) name=(name) rows="12" maxlength=(max) required autocomplete="off" autocapitalize="none" spellcheck="false" {}
                    }
                    Draw::Preview => {
                        p.preview-label { (label) }
                        pre.preview-field { code { (sample) } }
                    }
                }
            }
        }
    }
}

/// What was last asked of the manager for a setting, in a line.
pub fn asked_line(words: &str, at: i64) -> Markup {
    html! {
        p.set-changed { (line_mark(Tone::Info)) "Asked on " (crate::logic::format_time(Some(at as f64))) ": " (words) ". The manager decides whether it takes effect; a manager that does not know this request says so in its change log." }
    }
}

// --------------------------------------------------------------------------------- refusals

/// Why a form of the newer cards was refused.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DeskRefusal {
    /// A value was not one the console takes.
    BadValue,
    /// A saved plan changed since the operator read it.
    PlanChanged,
    /// The plan could not be read or its replacement could not be confirmed.
    PlanUnavailable,
    /// It is what was asked for already.
    Same,
    /// This manager does not offer it to the console.
    NotOffered,
    /// It was tried a moment ago.
    TooSoon,
    /// Another one is still running.
    Busy,
    /// No owner-only folder is set up to keep it in.
    NoFolder,
    /// The file could not be kept.
    NotKept,
    /// An external agent without its secret: none typed, and none kept for its address.
    NoSecret,
    /// A playbook pack over the size limit.
    PackTooLarge,
    /// Not a pack of the format named.
    NotAPack,
    /// A pack that would loosen a compiled floor: each reason, in the validator's own words.
    Loosens(Vec<String>),
    /// What the manager's side answered, as a code.
    Refused(String),
    /// A network host whose connection changed (endpoint, kind, sign-in or TLS pin) without new
    /// credentials: the kept ones never follow a changed connection (Wave 36A).
    NewConnectionSecret,
    /// The protected-host list could not be read, so nothing that depends on it was asked (Wave 36A).
    ProtectionUnknown,
    /// What is asked for is not the exact bundle that was reviewed: build the preview again (Wave 36A).
    ReviewChanged,
}

impl DeskRefusal {
    /// The HTTP status.
    pub const fn status(&self) -> u16 {
        match self {
            DeskRefusal::BadValue
            | DeskRefusal::Same
            | DeskRefusal::NotAPack
            | DeskRefusal::NoSecret
            | DeskRefusal::NewConnectionSecret => 400,
            DeskRefusal::NotOffered | DeskRefusal::NoFolder | DeskRefusal::PlanChanged | DeskRefusal::ReviewChanged => {
                409
            }
            DeskRefusal::TooSoon => 429,
            DeskRefusal::Busy
            | DeskRefusal::NotKept
            | DeskRefusal::PlanUnavailable
            | DeskRefusal::ProtectionUnknown => 503,
            DeskRefusal::PackTooLarge => 413,
            DeskRefusal::Loosens(_) => 422,
            DeskRefusal::Refused(_) => 502,
        }
    }
}

/// The page body of a refused form. `back` is where its card is.
pub fn refusal(r: &DeskRefusal, back: &str) -> Markup {
    let (tone, title, body) = match r {
        DeskRefusal::BadValue => (
            Tone::Bad,
            "That could not be used.",
            "A value was missing, too long, out of its range or held characters that are not taken. Nothing was asked.",
        ),
        DeskRefusal::Same => (Tone::Info, "Nothing to change.", "That is what was asked for already."),
        DeskRefusal::PlanUnavailable => (
            Tone::Warn,
            "The resource plan could not be confirmed.",
            "Check that the private plan is readable and valid. Reload the page to verify its contents before retrying.",
        ),
        DeskRefusal::PlanChanged => (
            Tone::Warn,
            "The resource plan has changed.",
            "Reload the page and review the newer plan before saving again. Your changes were not saved.",
        ),
        DeskRefusal::NotOffered => {
            (Tone::Info, "This manager does not offer that to the console.", "Nothing was asked and nothing was sent.")
        }
        DeskRefusal::TooSoon => (
            Tone::Info,
            "One at a time.",
            "This may be tried every five seconds, ten times a minute. Nothing was sent. Try again in a moment.",
        ),
        DeskRefusal::Busy => (Tone::Info, "One is still running.", "Wait for it to finish. Nothing new was started."),
        DeskRefusal::NoFolder => (
            Tone::Info,
            "There is nowhere to keep it.",
            "No owner-only folder is set up on this console for it. Nothing was kept and nothing was asked.",
        ),
        DeskRefusal::NotKept => {
            (Tone::Unknown, "It could not be kept.", "Its folder must be owner-only. Nothing was asked.")
        }
        DeskRefusal::NoSecret => (
            Tone::Bad,
            "The agent needs its secret.",
            "No secret was typed, and none is kept for that address. Type it once; it is kept owner-only and never shown. Nothing was asked.",
        ),
        DeskRefusal::PackTooLarge => {
            (Tone::Bad, "That pack is too large.", "A pack is at most 64 KiB. Nothing was read and nothing was kept.")
        }
        DeskRefusal::NotAPack => (
            Tone::Bad,
            "That is not a playbook pack.",
            "It could not be read as a pack of the format chosen. Nothing was kept.",
        ),
        DeskRefusal::Loosens(_) => (
            Tone::Bad,
            "That pack was refused.",
            "A custom pack may only tighten what the compiled playbooks allow. Nothing was kept.",
        ),
        DeskRefusal::Refused(_) => {
            (Tone::Warn, "It did not go through.", "The manager's side answered with the code below.")
        }
        DeskRefusal::NewConnectionSecret => (
            Tone::Bad,
            "A changed connection needs its credentials again.",
            "The endpoint, kind, sign-in method or TLS pin changed, so the kept key, token or password is not carried over. Type it again for the new connection. Nothing was saved.",
        ),
        DeskRefusal::ProtectionUnknown => (
            Tone::Unknown,
            "The protected-host list could not be read.",
            "SpudGuard checks its own machines, gateways and controllers before it changes the allowlist. Nothing was asked. Reload in a moment.",
        ),
        DeskRefusal::ReviewChanged => (
            Tone::Warn,
            "The bundle changed since you reviewed it.",
            "The download must be the exact text of the preview you read. Build the preview again, read it, then download. Nothing was downloaded.",
        ),
    };
    html! {
        (notice(tone, title, body))
        @match r {
            DeskRefusal::Loosens(reasons) => ul.refusals { @for reason in reasons { li { (super::safe_text(reason, 300)) } } },
            DeskRefusal::Refused(code) => p.fine { "Code: " code { (super::safe_text(code, 64)) } },
            _ => {},
        }
        p.fine { a href=(back) { "Back" } }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_form_is_drawn_only_for_a_session_that_may_use_it() {
        let session = |lock| Desk { who: Looker::Session("tok"), lock };
        assert_eq!(session(AdminLock::Unlocked).admin(), Some(Draw::Form("tok")));
        for locked in [
            session(AdminLock::Locked),
            session(AdminLock::NotSetUp),
            Desk::OFF,
            Desk { who: Looker::SignedOut, lock: AdminLock::Locked },
            Desk { who: Looker::Stale, lock: AdminLock::Unlocked },
        ] {
            assert_eq!(locked.admin(), None, "{locked:?}");
            let note = locked.admin_note("/settings").into_string();
            assert!(
                note.starts_with("<p class=\"small\">") && !note.contains("<form") && !note.contains("tok"),
                "{note}"
            );
        }
        assert_eq!(Desk::PREVIEW.admin(), Some(Draw::Preview));
        assert!(
            Desk::PREVIEW.admin_note("/").into_string().is_empty()
                && session(AdminLock::Unlocked).admin_note("/").into_string().is_empty()
        );
        // A signed-in session may use the cards that need no unlock, locked or not.
        assert_eq!(session(AdminLock::Locked).signed(), Some(Draw::Form("tok")));
        assert_eq!((Desk::OFF.signed(), Desk { who: Looker::Stale, lock: AdminLock::Unlocked }.signed()), (None, None));
        // The way back after signing in is this console's page, percent-encoded.
        let out = Desk { who: Looker::SignedOut, lock: AdminLock::Locked }.admin_note("/models#line3").into_string();
        assert!(out.contains("href=\"/sign-in?back=%2Fmodels%23line3\""), "{out}");
        assert!(session(AdminLock::Locked).admin_note("/").into_string().contains("href=\"/models#admin-access\""));
    }

    #[test]
    fn a_form_carries_its_token_and_a_sample_has_nothing_to_press() {
        let number = Field::number("away-hours", "hours", "For how long", "hours").value(Some("24"));
        let secret = Field::text("s", "secret", "Secret", 256).kind("password").value(Some("never drawn"));
        let form = Draw::Form("tok").post("/settings/away", html! { (Draw::Form("tok").request_id()) (Draw::Form("tok").field(&number)) (Draw::Form("tok").main_button("Turn on")) }).into_string();
        assert!(form.starts_with("<form class=\"desk-form\" method=\"post\" action=\"/settings/away\" autocomplete=\"off\"><input type=\"hidden\" name=\"csrf\" value=\"tok\">"));
        assert!(
            form.contains("name=\"request_id\" value=\"")
                && form.contains("inputmode=\"numeric\" pattern=\"[0-9]*\"")
                && form.contains("<button class=\"button wide main\" type=\"submit\">Turn on</button>")
        );
        let sample = Draw::Preview.post("/settings/away", html! { (Draw::Preview.request_id()) (Draw::Preview.field(&number)) (Draw::Preview.field(&secret)) (Draw::Preview.button("Turn on")) }).into_string();
        for never in ["<form", "<input", "<button", "csrf", "request_id", "never drawn"] {
            assert!(!sample.contains(never), "{never} in {sample}");
        }
        assert!(
            sample.contains("<p class=\"preview-field\">24 hours</p>")
                && sample.contains("(typed here, never shown)")
                && sample.contains("aria-disabled=\"true\"")
        );
        // A typed value is text, never markup.
        let hostile = Field::text("x", "x", "X", 10).value(Some("\"><script>"));
        assert!(
            !Draw::Form("t").field(&hostile).into_string().contains("<script>")
                && !Draw::Preview.field(&hostile).into_string().contains("<script>")
        );
    }

    #[test]
    fn every_refusal_has_a_status_and_says_nothing_it_was_not_given() {
        for (r, status) in [
            (DeskRefusal::BadValue, 400),
            (DeskRefusal::Same, 400),
            (DeskRefusal::PlanChanged, 409),
            (DeskRefusal::PlanUnavailable, 503),
            (DeskRefusal::NotOffered, 409),
            (DeskRefusal::TooSoon, 429),
            (DeskRefusal::Busy, 503),
            (DeskRefusal::NoFolder, 409),
            (DeskRefusal::NotKept, 503),
            (DeskRefusal::PackTooLarge, 413),
            (DeskRefusal::NotAPack, 400),
            (DeskRefusal::Loosens(vec!["<b>floor</b> lowered".into()]), 422),
            (DeskRefusal::Refused("agent_unreachable".into()), 502),
        ] {
            assert_eq!(r.status(), status, "{r:?}");
            let html = refusal(&r, "/playbooks#custom-pack").into_string();
            assert!(
                html.contains("<a href=\"/playbooks#custom-pack\">Back</a>") && !html.contains("<b>floor"),
                "{html}"
            );
        }
        assert!(
            refusal(&DeskRefusal::Loosens(vec!["<b>floor</b> lowered".into()]), "/")
                .into_string()
                .contains("<li>&lt;b&gt;floor&lt;/b&gt; lowered</li>")
        );
        assert!(
            refusal(&DeskRefusal::Refused("agent_unreachable".into()), "/")
                .into_string()
                .contains("<code>agent_unreachable</code>")
        );
    }
}
