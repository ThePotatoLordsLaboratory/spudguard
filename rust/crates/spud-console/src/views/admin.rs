//! Admin settings on the Settings page (`UI-DESIGN.md` section 3, "Admin settings"): the card
//! that unlocks them, and in the Models group the controls that choose each line's model, pause
//! them and switch the two layers. The console draws these only with
//! [`crate::admin::AdminSettings`]; the demo shows a sample of them, with nothing to press.
//!
//! A key or a code is typed into a field and never shown again: of a model's key the page knows
//! whether one is set and the first characters of its digest.

use maud::{Markup, html};

use super::{badge, line_mark, notice, safe_text};
use crate::admin::{AdminSettings, AdminState, Receipt, SSH_NAMESPACE};
use crate::changes::{Asked, LINE1_GUARD, MODELS_PAUSED, PLAYBOOKS, value_words};
use crate::live::LiveReading;
use crate::logic::{Tone, format_time};
use crate::model_control::{
    ENDPOINT_CHARS, Last, MODEL_CHARS, ModelControl, NOT_SUPPLIED, Selection, Slot, SlotNow, Switch, endpoint_words,
};

/// Where the unlock card is.
pub const ADMIN_ANCHOR: &str = "/settings#admin-access";
/// Where the model controls are.
pub const MODELS_ANCHOR: &str = "/settings?open=models#model-control";
/// Where a lock comes back to when the manager's change inbox could not take its notice yet.
pub const ADMIN_LOCK_QUEUED_ANCHOR: &str = "/settings?admin_lock=queued#admin-access";
/// What that page says.
pub const ADMIN_LOCK_QUEUED: &str =
    "The manager inbox was busy, so the lock notice is queued and will be delivered automatically when it responds.";

/// The notice of a lock whose notice to the manager is queued ([`ADMIN_LOCK_QUEUED_ANCHOR`]).
pub fn lock_queued_notice() -> Markup {
    notice(Tone::Info, "Admin settings are locked here.", ADMIN_LOCK_QUEUED)
}

/// Where a slot's controls are.
pub fn slot_anchor(slot: Slot) -> String {
    Home::Settings.slot_anchor(slot)
}

/// The page the admin parts are drawn on. A form sent from one comes back to it: the forms of
/// the AI and models page carry `back=models`, and nothing else is ever read from that field.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Home {
    /// The Settings page.
    #[default]
    Settings,
    /// The AI and models page.
    Models,
}

impl Home {
    /// The page a form came from: no `back` is Settings, `models` is the AI and models page, and
    /// anything else is no form of this console's.
    pub fn from_form(back: Option<&str>) -> Option<Self> {
        match back {
            None => Some(Home::Settings),
            Some("models") => Some(Home::Models),
            Some(_) => None,
        }
    }

    /// Where its unlock card is.
    pub const fn admin_anchor(self) -> &'static str {
        match self {
            Home::Settings => ADMIN_ANCHOR,
            Home::Models => "/models#admin-access",
        }
    }

    /// Where a slot's controls are on it.
    pub fn slot_anchor(self, slot: Slot) -> String {
        match self {
            Home::Settings => format!("/settings?open=models#model-slot-{}", slot.id()),
            Home::Models => format!("/models#model-slot-{}", slot.id()),
        }
    }

    const fn sign_in(self) -> &'static str {
        match self {
            Home::Settings => "/sign-in?back=%2Fsettings",
            Home::Models => "/sign-in?back=%2Fmodels",
        }
    }
}

/// Who looks at the page.
#[derive(Clone, Copy, Debug)]
pub enum Who<'a> {
    /// Nobody signed in.
    SignedOut,
    /// Signed in more than 14 days ago; with the session's CSRF token while it still has an
    /// admin unlock, so it can always be locked.
    Stale(Option<&'a str>),
    /// Signed in, with the session's CSRF token; its admin state, or that it could not be read.
    Session {
        /// The token.
        csrf: &'a str,
        /// The state.
        state: Option<&'a AdminState>,
    },
    /// The demo: everything is shown, and nothing can be pressed.
    Preview(&'a AdminState),
}

/// What the parts are drawn from.
pub struct AdminPage<'a> {
    /// The ways of unlocking that are set up.
    pub settings: &'a AdminSettings,
    /// Who looks.
    pub who: Who<'a>,
    /// What the manager says it takes.
    pub control: &'a LiveReading<ModelControl>,
    /// The newest requests in the change inbox; `None` when they could not be read.
    pub asked: Option<&'a [Asked]>,
    /// A model can be tried from here.
    pub tester: bool,
    /// Now.
    pub now: f64,
    /// The page these parts are on.
    pub home: Home,
}

/// Draws a form, or in the demo the look of one.
#[derive(Clone, Copy)]
enum Draw<'a> {
    Form(&'a str),
    Preview,
}

impl Draw<'_> {
    fn post(self, action: &str, body: Markup) -> Markup {
        html! {
            @match self {
                Draw::Form(csrf) => form.admin-form method="post" action=(action) autocomplete="off" {
                    input type="hidden" name="csrf" value=(csrf);
                    (body)
                },
                Draw::Preview => div.admin-form { (body) },
            }
        }
    }

    /// A form that asks for a change: with a fresh request id, the slot, what kind, and the tag of
    /// the choice it was drawn from.
    fn apply(self, home: Home, slot: &SlotNow, kind: &str, body: Markup) -> Markup {
        // Without an id the console refuses the form; the page itself is not lost.
        let id = crate::phone::new_request_id().unwrap_or_default();
        self.post(
            "/settings/models/apply",
            html! {
                @if let Draw::Form(_) = self {
                    input type="hidden" name="request_id" value=(id);
                    input type="hidden" name="slot" value=(slot.slot.id());
                    input type="hidden" name="kind" value=(kind);
                    input type="hidden" name="old" value=(Selection::tag(&slot.selection));
                    @if home == Home::Models { input type="hidden" name="back" value="models"; }
                }
                (body)
            },
        )
    }

    fn hidden(self, name: &str, value: &str) -> Markup {
        html! { @if let Draw::Form(_) = self { input type="hidden" name=(name) value=(value); } }
    }

    fn button(self, label: &str) -> Markup {
        html! {
            @match self {
                Draw::Form(_) => button.button.wide type="submit" { (label) },
                Draw::Preview => span.button.wide.preview aria-disabled="true" { (label) },
            }
        }
    }

    fn field(self, f: &Field<'_>) -> Markup {
        html! {
            @match self {
                Draw::Form(_) => {
                    label for=(f.id) { (f.label) }
                    input id=(f.id) type=(f.kind) name=(f.name) value=[f.value] maxlength=(f.max) required[f.required] autocomplete="off" autocapitalize="none" spellcheck="false" inputmode=[f.keys];
                }
                Draw::Preview => {
                    p.preview-label { (f.label) }
                    p.preview-field { @if f.kind == "password" { "(typed here, never shown)" } @else { (f.value.map_or_else(|| "(empty)".to_owned(), |v| if v.contains("://") { endpoint_words(v) } else { v.to_owned() })) } }
                }
            }
            @if !f.help.is_empty() { p.case-help { (f.help) } }
        }
    }

    fn check(self, name: &str, label: &str, on: bool) -> Markup {
        html! {
            @match self {
                Draw::Form(_) => label.choice { input type="checkbox" name=(name) value="on" checked[on]; (label) },
                Draw::Preview => p.preview-label { (label) ": " (if on { "on" } else { "off" }) },
            }
        }
    }
}

struct Field<'a> {
    id: &'a str,
    name: &'a str,
    label: &'a str,
    kind: &'a str,
    value: Option<&'a str>,
    max: usize,
    required: bool,
    keys: Option<&'a str>,
    help: &'a str,
}

/// "14:30 UTC".
fn clock(at: i64) -> String {
    let full = format_time(Some(at as f64));
    full.get(11..16).map_or_else(|| full.clone(), |hm| format!("{hm} UTC"))
}

fn minutes_left(until: i64, now: f64) -> i64 {
    ((until as f64 - now) / 60.0).ceil().max(0.0) as i64
}

fn left(until: i64, now: f64) -> String {
    let n = minutes_left(until, now);
    format!("{n} {} left", if n == 1 { "minute" } else { "minutes" })
}

/// The lock button of a session too old to make admin changes that still has an unlock (Wave 30B
/// round 1): it can always be locked at once, without signing in again.
fn stale_lock(p: &AdminPage<'_>, csrf: Option<&str>) -> Markup {
    html! {
        @if let Some(csrf) = csrf {
            p.admin-on { (badge(Tone::Warn, "Admin still unlocked")) " " span.admin-stays { "It makes no change until you sign in again, and can be locked now." } }
            (Draw::Form(csrf).post("/settings/lock", html! { (p.back(Draw::Form(csrf))) (Draw::Form(csrf).button("Lock admin settings now")) }))
        }
    }
}

fn sign_in_link(home: Home, again: bool) -> Markup {
    html! { p { a.button.wide href=(home.sign_in()) { (if again { "Sign in again" } else { "Sign in" }) } } }
}

impl<'a> AdminPage<'a> {
    fn state(&self) -> Option<&'a AdminState> {
        match self.who {
            Who::Session { state, .. } => state,
            Who::Preview(state) => Some(state),
            _ => None,
        }
    }

    fn draw(&self) -> Option<Draw<'a>> {
        match self.who {
            Who::Session { csrf, .. } => Some(Draw::Form(csrf)),
            Who::Preview(_) => Some(Draw::Preview),
            _ => None,
        }
    }

    /// How the controls are drawn: only for a session that is unlocked now.
    fn unlocked(&self) -> Option<Draw<'a>> {
        self.state()?.unlocked.as_ref()?;
        self.draw()
    }

    /// What a form of the AI and models page carries so that it comes back there.
    fn back(&self, draw: Draw<'_>) -> Markup {
        html! { @if self.home == Home::Models { (draw.hidden("back", "models")) } }
    }
}

// --------------------------------------------------------------------------------- the card

/// The unlock card.
pub fn access_card(p: &AdminPage<'_>) -> Markup {
    html! {
        section.card id="admin-access" aria-labelledby="admin-access-h" {
            h2 id="admin-access-h" { "Admin settings" }
            @if let Who::Preview(_) = p.who { (notice(Tone::Info, "A sample of the page.", "Nothing here can be pressed, and no file of this machine's was read.")) }
            p { "Choosing a model, pausing the models, switching their layers and moving from trial to live need one more proof than a sign-in. It stays on, on this device only, until you lock it or sign out, and lets nothing be blocked, closed or run." }
            @match (p.who, p.state()) {
                (Who::SignedOut, _) => (sign_in_link(p.home, false)),
                (Who::Stale(lock), _) => { p { "Your sign-in is more than 14 days old." } (sign_in_link(p.home, true)) (stale_lock(p, lock)) }
                (_, None) => (notice(Tone::Unknown, "Not known.", "Whether this device is unlocked could not be read. Reload in a moment.")),
                (Who::Preview(state), _) => { (unlocked_part(p, state, Draw::Preview)) h3 { "When it is locked" } (locked_part(p, &AdminState::default(), Draw::Preview)) }
                (Who::Session { csrf, .. }, Some(state)) => {
                    @if state.unlocked.is_some() { (unlocked_part(p, state, Draw::Form(csrf))) } @else { (locked_part(p, state, Draw::Form(csrf))) }
                }
            }
        }
    }
}

/// What the unlocked card says beside its lock button: it stays on until it is locked.
pub const STAYS_ON: &str = "Stays on until you lock it (or sign out).";

fn unlocked_part(p: &AdminPage<'_>, state: &AdminState, draw: Draw<'_>) -> Markup {
    html! {
        @if let Some(u) = &state.unlocked {
            p.admin-on { (badge(Tone::Ok, "Admin unlocked")) " " span.admin-stays { (STAYS_ON) } }
            @if p.settings.require_hardware_key_for_live_quarantine {
                @if u.is_hardware_backed() {
                    p.small { (line_mark(Tone::Ok)) "Hardware security key or passkey verified: Live quarantine controls are allowed." }
                } @else {
                    (notice(Tone::Warn, "Hardware key required for Live quarantine.", "You unlocked without a hardware security key or passkey. Lock Admin Mode and unlock again with your YubiKey, passkey, or hardware SSH key before switching Quarantine to Live, editing the allowlist, releasing a lease, or undoing a repair."))
                }
            }
            @if p.home == Home::Settings { p { a href=(MODELS_ANCHOR) { "Change the models" } " · " a href=(super::settings::MODE_ANCHOR) { "Trial or live" } "." } }
        }
        (draw.post("/settings/lock", html! { (p.back(draw)) (draw.button("Lock admin settings now")) }))
        p.fine { "Admin access stays on until you lock it or sign out (up to 14 days); after that, sign in again." }
    }
}

fn locked_part(p: &AdminPage<'_>, state: &AdminState, draw: Draw<'_>) -> Markup {
    let s = p.settings;
    html! {
        p { (badge(Tone::Info, "Locked")) "." }
        @if s.require_hardware_key_for_live_quarantine {
            p.small { (line_mark(Tone::Info)) "Hardware-key policy on: switching Quarantine to Live, editing the allowlist, or releasing a lease requires unlocking with a YubiKey, passkey, or hardware SSH key." }
        }
        @if let Some(until) = state.locked_until {
            (notice(Tone::Warn, "Too many wrong answers.", &format!("Nobody can unlock until {} ({}).", clock(until), left(until, p.now))))
        } @else {
            @if !s.can_unlock() { p { (line_mark(Tone::Info)) "No way of unlocking is set up on this console." } }
            @if s.totp_file.is_some() {
                (draw.post("/settings/unlock", html! {
                    h3 { "Authenticator code" }
                    (draw.hidden("method", "totp"))
                    (p.back(draw))
                    (draw.field(&Field { id: "admin-code", name: "code", label: "Six digits", kind: "text", value: None, max: 7, required: true, keys: Some("numeric"), help: "From your authenticator app. Each code works once." }))
                    (draw.button("Unlock with the code"))
                }))
            }
            @if s.key_file.is_some() {
                (draw.post("/settings/unlock", html! {
                    h3 { "Admin key" }
                    (draw.hidden("method", "admin_key"))
                    (p.back(draw))
                    (draw.field(&Field { id: "admin-key", name: "key", label: "Admin key", kind: "password", value: None, max: crate::admin::MAX_KEY_BYTES, required: true, keys: None, help: "" }))
                    (draw.button("Unlock with the key"))
                }))
            }
            @if s.passkeys_file.is_some() {
                h3 { "Passkey or hardware security key" }
                p.case-help { "Tap your YubiKey (USB or NFC) or approve a FaceID / TouchID passkey on the dedicated passkey ceremony page." }
                @if let Draw::Form(_) = draw {
                    @let href = match p.home {
                        Home::Settings => "/settings/passkey",
                        Home::Models => "/settings/passkey?back=models",
                    };
                    p { a.button href=(href) { "Unlock with passkey or security key" } }
                } @else {
                    (draw.button("Unlock with passkey or security key"))
                }
            }
            @if s.ssh_keys_file.is_some() { (ssh_part(p, state, draw)) }
        }
    }
}

/// What the SSH unlock says before a text to sign is made (Wave 30D): the five minutes are for
/// pasting the signature, not how long Admin Mode lasts.
pub const CHALLENGE_HELP: &str = "Makes a one-time text for your key to sign (paste the signature within 5 minutes). Once unlocked, Admin Mode stays on until you lock it or sign out.";
/// What the SSH unlock says beside the deadline of a text to sign (Wave 30D).
pub const SIGNATURE_DEADLINE_ONLY: &str = "That deadline is only for pasting the signature: once unlocked, Admin Mode stays on until you lock it or sign out.";

fn ssh_part(p: &AdminPage<'_>, state: &AdminState, draw: Draw<'_>) -> Markup {
    html! {
        h3 { "SSH or hardware key" }
        @match &state.challenge {
            Some((challenge, until)) => {
                p { "Run this where your key is, then paste everything it prints. This one-time text must be signed and pasted by " (clock(*until)) " (" (left(*until, p.now)) "). " (SIGNATURE_DEADLINE_ONLY) }
                pre { code { "printf '%s' '" (challenge) "' | ssh-keygen -Y sign -n " (SSH_NAMESPACE) " -f ~/.ssh/id_ed25519" } }
                (draw.post("/settings/unlock", html! {
                    (draw.hidden("method", "ssh"))
                    (p.back(draw))
                    @if let Draw::Form(_) = draw {
                        label for="admin-signature" { "Signature" }
                        textarea id="admin-signature" name="signature" rows="6" required maxlength=(crate::admin::MAX_SIGNATURE_BYTES) autocomplete="off" autocapitalize="none" spellcheck="false" {}
                    }
                    (draw.button("Unlock with the signature"))
                }))
            }
            None => (draw.post("/settings/unlock", html! {
                (draw.hidden("method", "challenge"))
                (p.back(draw))
                p.case-help { (CHALLENGE_HELP) }
                (draw.button("Make a text to sign"))
            })),
        }
    }
}

// --------------------------------------------------------------------------- the model controls

/// What an endpoint looks like on a page: as it is, without hidden characters.
fn plain(text: &str, max: usize) -> String {
    safe_text(text, max)
}

// ------------------------------------------------------------ calls an hour on /models (Wave 34B)

/// Where a "Calls an hour" form on the AI and models page comes back to.
pub const LIMIT_NEXT: &str = "/models";
/// Why the number is there, said under each "Calls an hour" form.
pub const LIMIT_HELP: &str =
    "Optional guardrail against runaway API bills or GPU overload \u{2014} raise up to 3,600/hr or lower anytime.";

/// A line's "Calls an hour" form on the AI and models page: drawn only for a fresh sign-in on a
/// console that takes changes, for a line whose hourly budget the manager takes now. It is the
/// same request as the Settings page's (`POST /settings/change`), and the manager checks it the
/// same way before it takes it; it comes back here (`next=/models`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HourLimit {
    /// The line.
    pub slot: Slot,
    /// The value in force as a code: what the request names as its old value.
    pub current: String,
    /// The lowest value offered.
    pub lo: u32,
    /// The highest value offered.
    pub hi: u32,
    /// The session's CSRF token.
    pub csrf: String,
    /// A fresh request id, so that a form sent twice asks once.
    pub request_id: String,
    /// The newest change of it the manager recorded.
    pub last: Option<crate::settings::LastChange>,
}

/// Where a saved "Calls an hour" form of `setting` lands on the AI and models page: its line's
/// row, or the top of the page.
pub fn limit_back(setting: &str) -> String {
    match Slot::ALL.into_iter().find(|s| s.per_hour() == setting) {
        Some(slot) => format!("{LIMIT_NEXT}#model-slot-{}", slot.id()),
        None => LIMIT_NEXT.to_owned(),
    }
}

/// The label of every model line's hourly limit, on AI & Models and on Settings (Wave 36A).
pub const CALLS_PER_HOUR: &str = "Calls per hour";

/// A line's number, as its limit's button and help name it.
pub const fn line_number(slot: Slot) -> u8 {
    match slot {
        Slot::Front => 1,
        Slot::Second => 2,
        Slot::Big => 3,
    }
}

/// The range help of one line's limit: its own range, `0` explained only where it is allowed,
/// and for Line 3 the two ceilings that are not this one (Wave 36A).
pub fn limit_range_help(slot: Slot, lo: u32, hi: u32) -> String {
    let line = line_number(slot);
    let zero = if lo == 0 { format!(" 0: Line {line} is never asked automatically.") } else { String::new() };
    let others = if slot == Slot::Big {
        format!(
            " This is Line 3's automatic budget; the external agent's own ceiling ({} per hour) and manual Ask Line 3 from a case ({} per hour) are separate.",
            crate::owner_requests::MAX_AGENT_PER_HOUR,
            crate::server::LINE3_PER_HOUR
        )
    } else {
        String::new()
    };
    format!("Line {line}: {lo} to {hi} calls per hour.{zero}{others}")
}

/// A limit's code as "120/hr"; "not known" for one that is not a number.
pub fn per_hr(code: &str) -> String {
    code.parse::<u32>().map_or_else(|_| "not known".to_owned(), |n| format!("{n}/hr"))
}

fn hour_limit_form(l: &HourLimit, asked: Option<&[Asked]>) -> Markup {
    let setting = l.slot.per_hour();
    let field = format!("{}-per-hour", l.slot.id());
    let help = format!("{field}-help");
    let value = l.current.parse::<u32>().map_or(l.hi, |n| n.clamp(l.lo, l.hi));
    let waiting = asked
        .and_then(|list| list.iter().find(|a| a.setting == setting && l.last.as_ref().is_none_or(|x| a.seq > x.seq)));
    let line = line_number(l.slot);
    html! {
        form.hour-limit method="post" action="/settings/change" autocomplete="off" {
            input type="hidden" name="csrf" value=(l.csrf);
            input type="hidden" name="request_id" value=(l.request_id);
            input type="hidden" name="setting" value=(setting);
            input type="hidden" name="old" value=(l.current);
            input type="hidden" name="next" value=(LIMIT_NEXT);
            label for=(field) { (CALLS_PER_HOUR) }
            div.hour-limit-row {
                input id=(field) type="number" name="value" inputmode="numeric" min=(l.lo) max=(l.hi) step="1" required value=(value) aria-describedby=(help);
                button.button type="submit" { "Save Line " (line) " limit" }
            }
            p.case-help id=(help) { (limit_range_help(l.slot, l.lo, l.hi)) " " (LIMIT_HELP) }
            @if let Some(a) = waiting {
                p.hour-limit-state.sg-num {
                    span.hour-limit-active { "Active " (per_hr(&l.current)) }
                    " \u{b7} "
                    span.hour-limit-pending { "Pending " (per_hr(&a.new_value)) }
                }
            }
            @if let Some(x) = &l.last {
                @let tone = if x.outcome == "applied" { Tone::Ok } else if x.outcome == "checking" { Tone::Info } else { Tone::Warn };
                p.set-changed {
                    (line_mark(tone)) "Changed on " (format_time(Some(x.asked_at as f64))) ", from " (value_words(setting, &x.from)) " to " (value_words(setting, &x.to))
                    " \u{b7} " (x.outcome_words())
                }
            }
            @if let Some(a) = waiting {
                p.set-changed role="status" { (line_mark(Tone::Info)) "Saved on " (format_time(Some(a.at as f64))) ": " (value_words(setting, &a.new_value)) ", waiting for the manager to check it." }
            }
        }
    }
}

fn outcome(setting: &str, last: Option<&Last>, asked: Option<&[Asked]>) -> Markup {
    let waiting =
        asked.and_then(|list| list.iter().find(|a| a.setting == setting && last.is_none_or(|l| a.seq > l.seq)));
    html! {
        @if let Some(l) = last {
            @let tone = if l.outcome == "applied" { Tone::Ok } else if l.outcome == "checking" { Tone::Info } else { Tone::Warn };
            p.set-changed {
                (line_mark(tone)) "Asked on " (format_time(Some(l.asked_at as f64))) ", from " (value_words(setting, &l.from)) " to " (value_words(setting, &l.to))
                " · " (l.as_change().outcome_words())
            }
        }
        @if let Some(a) = waiting {
            p.set-changed { (line_mark(Tone::Info)) "Asked on " (format_time(Some(a.at as f64))) " for " (value_words(setting, &a.new_value)) ": waiting for the manager to check it." }
        }
    }
}

/// The link to the confirm step of a switch: a GET that writes nothing.
fn switch_form(setting: &str, s: &Switch, draw: Draw<'_>, turn_on: &str, turn_off: &str) -> Markup {
    let label = if s.on { turn_off } else { turn_on };
    html! {
        @match draw {
            Draw::Form(_) => form.set-change-form method="get" action="/settings/change" {
                input type="hidden" name="setting" value=(setting);
                input type="hidden" name="old" value=(s.code());
                input type="hidden" name="value" value=(if s.on { "off" } else { "on" });
                button.button type="submit" { (label) }
            },
            Draw::Preview => span.button.preview aria-disabled="true" { (label) },
        }
    }
}

/// The controls, at the top of the Models group.
pub fn model_controls(p: &AdminPage<'_>) -> Markup {
    let control = match p.control {
        LiveReading::Available(c) => c,
        LiveReading::Unavailable(NOT_SUPPLIED) => {
            return html! { div.model-control id="model-control" { p { (line_mark(Tone::Unknown)) "This manager does not say which models the console may choose, so none can be chosen here." } } };
        }
        _ => {
            return html! { div.model-control id="model-control" { p { (line_mark(Tone::Unknown)) "What the manager lets this console choose could not be read just now." } } };
        }
    };
    let draw = p.unlocked();
    html! {
        div.model-control id="model-control" {
            h3 { "Choose the models" }
            @if draw.is_none() { p { (line_mark(Tone::Info)) "Locked. " a href=(ADMIN_ANCHOR) { "Unlock admin settings" } " to change anything below." } }
            @if !control.takes.model_changes { p { (line_mark(Tone::Info)) "The manager takes no choice of model from the console: its site file leaves " code { "allow_model_changes" } " off." } }
            div id="models-paused" {
                h4 { "AI review" }
                p { @if control.paused.on { (badge(Tone::Warn, "Paused")) ": no model is asked anything. Rules and cases go on as always." } @else { (badge(Tone::Ok, "Active")) "." } }
                (outcome(MODELS_PAUSED, control.paused.last.as_ref(), p.asked))
                @if let Some(d) = draw.filter(|_| control.takes_switch(MODELS_PAUSED)) { (switch_form(MODELS_PAUSED, &control.paused, d, "Pause the AI review", "Resume the AI review")) }
            }
            @for slot in &control.slots { (slot_part(p, control, slot, draw)) }
            div id="ai-layers" {
                h4 { "AI layers" }
                @if !control.takes.layer_toggles { p { (line_mark(Tone::Info)) "The manager takes no switch of a layer from the console: its site file leaves " code { "allow_ai_layer_toggles" } " off." } }
                (layer(p, control, LINE1_GUARD, &control.line1_guard, draw, "Hybrid line 1 guard", "Watches the front line's answers for drift. Switching it off and on again never clears what it has found."))
                (layer(p, control, PLAYBOOKS, &control.playbooks, draw, "Scenario playbooks (shadow only)", "Asks the second line extra questions about a case and records the answers. Nothing is ever done with them."))
            }
        }
    }
}

fn layer(
    p: &AdminPage<'_>,
    control: &ModelControl,
    setting: &str,
    s: &Switch,
    draw: Option<Draw<'_>>,
    name: &str,
    what: &str,
) -> Markup {
    html! {
        div.ai-layer {
            p { strong { (name) } ": " @if s.on { (badge(Tone::Ok, "On")) } @else { (badge(Tone::Info, "Off")) } ". " (what) }
            (outcome(setting, s.last.as_ref(), p.asked))
            @if let Some(d) = draw.filter(|_| control.takes_switch(setting)) {
                (switch_form(setting, s, d, &format!("Turn on {}", name.to_lowercase()), &format!("Turn off {}", name.to_lowercase())))
            }
        }
    }
}

fn slot_part(p: &AdminPage<'_>, control: &ModelControl, s: &SlotNow, draw: Option<Draw<'_>>) -> Markup {
    let id = s.slot.id();
    let receipt = p.state().and_then(|st| st.receipts.iter().find(|r| r.slot == s.slot));
    html! {
        div.model-slot id={ "model-slot-" (id) } {
            h4 { (s.slot.name()) }
            @if !s.available {
                p { (line_mark(Tone::Info)) "Not set up in the site file, so no model can be chosen for it." }
            } @else {
                dl.ev-facts {
                    div { dt { "Model" } dd { (s.model.as_deref().map_or_else(|| "not known".to_owned(), |m| plain(m, MODEL_CHARS))) " " (mode_badge(&s.mode)) } }
                    @if let Some(e) = &s.endpoint { div { dt { "Address" } dd { code { (plain(&endpoint_words(e), ENDPOINT_CHARS)) } } } }
                    div { dt { "Chosen by" } dd { (Selection::parse(&s.selection).map_or_else(|| "not known".to_owned(), |c| match c { Selection::Default => "the site file".to_owned(), _ => "this console".to_owned() })) } }
                    @if let Some(n) = s.per_hour { div { dt { "Most an hour" } dd { (crate::changes::value_words(s.slot.per_hour(), &n.to_string())) } } }
                    div { dt { "API key" } dd { (key_words(s)) } }
                }
                (outcome(s.slot.selection(), s.last.as_ref(), p.asked))
                @if let Some(d) = draw.filter(|_| control.takes.model_changes) { (slot_forms(p, control, s, receipt, d)) }
            }
        }
    }
}

fn mode_badge(mode: &str) -> Markup {
    match mode {
        "qualified" => badge(Tone::Ok, "Qualified"),
        "advice" => badge(Tone::Info, "Advice only"),
        "trial" => badge(Tone::Info, "Trial only"),
        "off" => badge(Tone::Unknown, "Off"),
        _ => badge(Tone::Unknown, "Not known"),
    }
}

fn key_words(s: &SlotNow) -> String {
    match (&s.key_sha256_prefix, s.key_set) {
        (Some(prefix), true) => format!("Set (sha256: {}…)", plain(prefix, 12)),
        (None, true) => "Set".to_owned(),
        _ => "Not set".to_owned(),
    }
}

/// A test's result, in one line.
fn receipt_line(r: &Receipt) -> Markup {
    html! {
        p.model-test {
            @if r.ok {
                (badge(Tone::Ok, "Reachable")) " (" (r.latency_ms) " ms"
                @if let Some(m) = &r.served_model { ", model: " (plain(m, MODEL_CHARS)) }
                ")."
            } @else {
                (badge(Tone::Bad, "Failed")) ": " code { (r.error_code.as_deref().map_or_else(|| "not_known".to_owned(), |c| plain(c, 64))) } "."
            }
            " Tried " (clock(r.at)) ". Type the key again to apply it."
        }
    }
}

fn oauth_account_fold(home: Home, control: &ModelControl, s: &SlotNow, current: &Selection, draw: Draw<'_>) -> Markup {
    if !control.takes.external_models || control.oauth_providers.is_empty() {
        return html! {};
    }
    let id = s.slot.id();
    let current_oauth = match current {
        Selection::OAuth(o) => Some(o),
        _ => None,
    };
    let chosen_provider = current_oauth
        .map(|o| o.provider.as_str())
        .unwrap_or_else(|| control.oauth_providers.first().map_or("", |p| p.id.as_str()));
    let model = current_oauth.map(|o| o.model.as_str());
    html! {
        details.fold open[current_oauth.is_some()] {
            summary { "Use a signed-in account" }
            div.fold-body {
                p { "Uses an account you signed in to under Model providers below (tokens stay with the manager and refresh automatically). A model named here only gives advice: it can close no case and back no action." }
                (draw.apply(home, s, "oauth", html! {
                    @match draw {
                        Draw::Form(_) => {
                            fieldset.choices {
                                legend { "Signed-in account" }
                                @for prov in &control.oauth_providers {
                                    label.choice {
                                        input type="radio" name="oauth_provider" value=(prov.id) checked[prov.id == chosen_provider];
                                        (plain(&prov.label, 64)) " (" (prov.id) ")"
                                    }
                                }
                            }
                        }
                        Draw::Preview => {
                            p.preview-label { "Signed-in account" }
                            @for prov in &control.oauth_providers { p.preview-field { (plain(&prov.label, 64)) " (" (prov.id) ")" } }
                        }
                    }
                    (draw.field(&Field { id: &format!("{id}-oauth-model"), name: "model", label: "Model ID", kind: "text", value: model, max: MODEL_CHARS, required: true, keys: None, help: "Exact model ID offered by that provider (for example gpt-4.1-mini, openai/gpt-4o-mini, or gemini-2.5-flash)." }))
                    (draw.button("Use this account"))
                }))
            }
        }
    }
}

fn slot_forms(
    p: &AdminPage<'_>,
    control: &ModelControl,
    s: &SlotNow,
    receipt: Option<&Receipt>,
    draw: Draw<'_>,
) -> Markup {
    let id = s.slot.id();
    let current = Selection::parse(&s.selection).unwrap_or_default();
    let profiles: Vec<_> = control.profiles.iter().filter(|x| x.slots.contains(&s.slot)).collect();
    let custom = match &current {
        Selection::Custom(c) => Some(c),
        _ => None,
    };
    let endpoint = receipt.map(|r| r.endpoint.as_str()).or(custom.map(|c| c.endpoint.as_str()));
    let model = receipt.map(|r| r.model.as_str()).or(custom.map(|c| c.model.as_str()));
    let plain_http = receipt.map(|r| r.plain_http).or(custom.map(|c| c.plain_http)).unwrap_or(false);
    let external = receipt.map(|r| r.allow_external).or(custom.map(|c| c.allow_external)).unwrap_or(false);
    html! {
        @if !profiles.is_empty() {
            details.fold {
                summary { "Use a profile of the models file" }
                div.fold-body {
                    (draw.apply(p.home, s, "profile", html! {
                        @match draw {
                            Draw::Form(_) => {
                                label for={ (id) "-profile" } { "Profile" }
                                select id={ (id) "-profile" } name="profile" {
                                    @for x in &profiles { option value=(x.id) selected[current == Selection::Profile(x.id.clone())] { (x.id) (if x.qualified { " (qualified)" } else { " (advice only)" }) } }
                                }
                            }
                            Draw::Preview => @for x in &profiles { p.preview-field { (x.id) (if x.qualified { " (qualified)" } else { " (advice only)" }) } },
                        }
                        p.case-help { "A profile that has not passed the site's own check only gives advice." }
                        (draw.button("Use this profile"))
                    }))
                }
            }
        }
        (oauth_account_fold(p.home, control, s, &current, draw))
        details.fold open[receipt.is_some()] {
            summary { "Use another model, local or OpenAI-compatible" }
            div.fold-body {
                p { "A model named here only gives advice. It can close no case and back no action." }
                @if let Some(r) = receipt { (receipt_line(r)) }
                (draw.apply(p.home, s, "custom", html! {
                    (draw.field(&Field { id: &format!("{id}-endpoint"), name: "endpoint", label: "Address", kind: "text", value: endpoint, max: ENDPOINT_CHARS, required: true, keys: Some("url"), help: "It ends in /v1 (or /api/v1)." }))
                    (draw.field(&Field { id: &format!("{id}-model"), name: "model", label: "Model name", kind: "text", value: model, max: MODEL_CHARS, required: true, keys: None, help: "" }))
                    @if control.takes.model_keys && p.settings.model_keys_dir.is_some() {
                        (draw.field(&Field { id: &format!("{id}-api-key"), name: "api_key", label: "API key", kind: "password", value: None, max: 4096, required: false, keys: None, help: "Write only. Left empty, a key kept for this same address stays in use." }))
                        p.case-help { "Now: " (key_words(s)) "." }
                    }
                    (draw.check("plain_http", "Allow plain HTTP to an address on your own network", plain_http))
                    @if control.takes.external_models { (draw.check("allow_external", "Allow an address outside, over HTTPS: what is asked leaves your network", external)) }
                    @if p.tester {
                        @match draw {
                            Draw::Form(_) => button.button.wide type="submit" formaction="/settings/models/test" { "Test connection" },
                            Draw::Preview => (draw.button("Test connection")),
                        }
                    }
                    (draw.button("Apply model"))
                }))
            }
        }
        @if current != Selection::Default { (draw.apply(p.home, s, "default", draw.button("Reset to the site's own model"))) }
        @if s.key_set && p.settings.model_keys_dir.is_some() { (draw.apply(p.home, s, "clear_key", draw.button("Clear the saved key"))) }
    }
}

// ------------------------------------------------------------------ the AI and models page

/// The unlock bar of the AI and models page: one line that says whether the admin settings are
/// open on this device, and under it the ways of opening them.
pub fn unlock_bar(p: &AdminPage<'_>) -> Markup {
    let open = p.state().is_some_and(|s| s.unlocked.is_some());
    html! {
        section.card.lock id="admin-access" aria-labelledby="admin-access-h" {
            div.who {
                (super::charts::icon(if open { super::charts::Icon::Open } else { super::charts::Icon::Lock }))
                div {
                    h2 id="admin-access-h" { "Admin settings" }
                    p { "Choosing a model, signing in at a provider and changing what line 3 asks need one more proof than a sign-in. It stays on, on this device only, until you lock it or sign out, and lets nothing be blocked, closed or run." }
                }
            }
            @if let Who::Preview(_) = p.who { (notice(Tone::Info, "A sample of the page.", "Nothing here can be pressed, and no file of this machine's was read.")) }
            @if !p.settings.any() {
                p { (line_mark(Tone::Info)) "Admin settings are not set up on this console, so nothing on this page can be changed from it." }
            } @else {
                @match (p.who, p.state()) {
                    (Who::SignedOut, _) => (sign_in_link(p.home, false)),
                    (Who::Stale(lock), _) => { p { "Your sign-in is more than 14 days old." } (sign_in_link(p.home, true)) (stale_lock(p, lock)) }
                    (_, None) => (notice(Tone::Unknown, "Not known.", "Whether this device is unlocked could not be read. Reload in a moment.")),
                    (Who::Preview(state), _) => {
                        (unlocked_part(p, state, Draw::Preview))
                        details.fold { summary { "When it is locked" } div.fold-body { (locked_part(p, &AdminState::default(), Draw::Preview)) } }
                    }
                    (Who::Session { csrf, .. }, Some(state)) => {
                        @if state.unlocked.is_some() { (unlocked_part(p, state, Draw::Form(csrf))) }
                        @else { details.fold open { summary { "Unlock admin settings" } div.fold-body { (locked_part(p, state, Draw::Form(csrf))) } } }
                    }
                }
            }
        }
    }
}

fn control_of<'a>(p: &AdminPage<'a>) -> Result<&'a ModelControl, Markup> {
    match p.control {
        LiveReading::Available(c) => Ok(c),
        LiveReading::Unavailable(NOT_SUPPLIED) => Err(
            html! { p { (line_mark(Tone::Unknown)) "This manager does not say which models the console may choose, so none can be chosen here." } },
        ),
        _ => Err(
            html! { p { (line_mark(Tone::Unknown)) "What the manager lets this console choose could not be read just now." } },
        ),
    }
}

/// The three lines of models, a row each: what is in force on the left, with its "Calls an
/// hour" form where `limits` has one ([`HourLimit`]), the choice on the right, and another
/// server folded at the end of the row.
pub fn model_lines(p: &AdminPage<'_>, limits: &[HourLimit]) -> Markup {
    html! {
        section.card id="model-control" aria-labelledby="model-control-h" {
            div.ch { h2 id="model-control-h" { "The models" } span.small { "A model gives advice only until it has passed the site's own check" } }
            @match control_of(p) {
                Err(note) => (note),
                Ok(control) => {
                    @let draw = p.unlocked();
                    @if draw.is_none() && p.settings.any() { p.small { (line_mark(Tone::Info)) "Locked. " a href=(p.home.admin_anchor()) { "Unlock admin settings" } " to change a model." } }
                    @if !control.takes.model_changes { p.small { (line_mark(Tone::Info)) "The manager takes no choice of model from the console: its site file leaves " code { "allow_model_changes" } " off." } }
                    ul.lines {
                        @for slot in &control.slots {
                            (line_part(p, control, slot, draw.filter(|_| control.takes.model_changes), limits.iter().find(|l| l.slot == slot.slot)))
                        }
                    }
                }
            }
        }
    }
}

fn line_part(
    p: &AdminPage<'_>,
    control: &ModelControl,
    s: &SlotNow,
    draw: Option<Draw<'_>>,
    limit: Option<&HourLimit>,
) -> Markup {
    let id = s.slot.id();
    let receipt = p.state().and_then(|st| st.receipts.iter().find(|r| r.slot == s.slot));
    let current = Selection::parse(&s.selection).unwrap_or_default();
    let profiles: Vec<_> = control.profiles.iter().filter(|x| x.slots.contains(&s.slot)).collect();
    let custom = match &current {
        Selection::Custom(c) => Some(c),
        _ => None,
    };
    let endpoint = receipt.map(|r| r.endpoint.as_str()).or(custom.map(|c| c.endpoint.as_str()));
    let model = receipt.map(|r| r.model.as_str()).or(custom.map(|c| c.model.as_str()));
    let plain_http = receipt.map(|r| r.plain_http).or(custom.map(|c| c.plain_http)).unwrap_or(false);
    let external = receipt.map(|r| r.allow_external).or(custom.map(|c| c.allow_external)).unwrap_or(false);
    html! {
        li.ln id={ "model-slot-" (id) } {
            div {
                h3 { (s.slot.name()) }
                @if !s.available {
                    p.ln-now { (line_mark(Tone::Info)) "Not set up in the site file, so no model can be chosen for it." }
                } @else {
                    p.ln-now { (s.model.as_deref().map_or_else(|| "not known".to_owned(), |m| plain(m, MODEL_CHARS))) " " (mode_badge(&s.mode)) }
                    p.small {
                        @if let Some(e) = &s.endpoint { code { (plain(&endpoint_words(e), ENDPOINT_CHARS)) } " \u{b7} " }
                        @if let Selection::OAuth(o) = &current {
                            "Account: " code { (plain(&o.provider, 48)) }
                        } @else {
                            "API key: " (key_words(s))
                        }
                        @if let Some(n) = s.per_hour { " \u{b7} " (crate::changes::value_words(s.slot.per_hour(), &n.to_string())) }
                    }
                    (outcome(s.slot.selection(), s.last.as_ref(), p.asked))
                    @if let Some(l) = limit { (hour_limit_form(l, p.asked)) }
                }
            }
            @if let Some(d) = draw.filter(|_| s.available) {
                div {
                    @if !profiles.is_empty() {
                        (d.apply(p.home, s, "profile", html! {
                            div.pick {
                                @match d {
                                    Draw::Form(_) => label {
                                        "Model"
                                        select name="profile" {
                                            @for x in &profiles { option value=(x.id) selected[current == Selection::Profile(x.id.clone())] { (x.id) (if x.qualified { " (qualified)" } else { " (advice only)" }) } }
                                        }
                                    },
                                    Draw::Preview => div { p.preview-label { "Model" } @for x in &profiles { p.preview-field { (x.id) (if x.qualified { " (qualified)" } else { " (advice only)" }) } } },
                                }
                                (d.button("Use this model"))
                            }
                        }))
                    }
                    div.acts {
                        @if current != Selection::Default { (d.apply(p.home, s, "default", d.button("Reset to the site's own model"))) }
                        @if s.key_set && p.settings.model_keys_dir.is_some() { (d.apply(p.home, s, "clear_key", d.button("Clear the saved key"))) }
                    }
                }
                (oauth_account_fold(p.home, control, s, &current, d))
                details.fold open[receipt.is_some()] {
                    summary { "Other server" }
                    div.fold-body {
                        p { "A local or OpenAI-compatible server. A model named here only gives advice: it can close no case and back no action." }
                        @if let Some(r) = receipt { (receipt_line(r)) }
                        (d.apply(p.home, s, "custom", html! {
                            (d.field(&Field { id: &format!("{id}-endpoint"), name: "endpoint", label: "Address", kind: "text", value: endpoint, max: ENDPOINT_CHARS, required: true, keys: Some("url"), help: "It ends in /v1 (or /api/v1)." }))
                            (d.field(&Field { id: &format!("{id}-model"), name: "model", label: "Model name", kind: "text", value: model, max: MODEL_CHARS, required: true, keys: None, help: "" }))
                            @if control.takes.model_keys && p.settings.model_keys_dir.is_some() {
                                (d.field(&Field { id: &format!("{id}-api-key"), name: "api_key", label: "API key", kind: "password", value: None, max: 4096, required: false, keys: None, help: "Write only. Left empty, a key kept for this same address stays in use." }))
                            }
                            (d.check("plain_http", "Allow plain HTTP to an address on your own network", plain_http))
                            @if control.takes.external_models { (d.check("allow_external", "Allow an address outside, over HTTPS: what is asked leaves your network", external)) }
                            @if p.tester {
                                @match d {
                                    Draw::Form(_) => button.button.wide type="submit" formaction="/settings/models/test" { "Test connection" },
                                    Draw::Preview => (d.button("Test connection")),
                                }
                                p.case-help { "One test every five seconds, ten a minute." }
                            }
                            (d.button("Use this server"))
                        }))
                    }
                }
            }
        }
    }
}

fn tile(name: &str, what: &str, state: Markup, set: Markup) -> Markup {
    html! {
        div.tile {
            div { p { strong { (name) } } p.small { (what) } (state) }
            div.set { (set) }
        }
    }
}

/// The AI review and its layers, two by two: pause or resume, the hour's budget, the hybrid
/// line 1 guard and the scenario playbooks. `used` and `budget` are the calls of this hour as the
/// manager's health record gives them.
pub fn ai_tiles(p: &AdminPage<'_>, used: Option<u64>, budget: Option<u64>) -> Markup {
    let budget_words = match (used, budget) {
        (Some(u), Some(b)) => format!("{u} of {b} calls used this hour"),
        (None, Some(b)) => format!("At most {b} calls an hour; how many were used is not known"),
        _ => "Not known: the manager's record does not give the hour's budget".to_owned(),
    };
    html! {
        section.card id="ai-review" aria-labelledby="ai-review-h" {
            h2 id="ai-review-h" { "AI review and its layers" }
            @match control_of(p) {
                Err(note) => {
                    (note)
                    div.tiles { (tile("Hourly AI budget", &budget_words, html! {}, super::charts::budget_pips(used, budget.unwrap_or(0), &budget_words))) }
                }
                Ok(control) => {
                    @let draw = p.unlocked();
                    @if !control.takes.layer_toggles { p.small { (line_mark(Tone::Info)) "The manager takes no switch of a layer from the console: its site file leaves " code { "allow_ai_layer_toggles" } " off." } }
                    @let switch = |setting: &str, s: &Switch, on: &str, off: &str| html! {
                        @if let Some(d) = draw.filter(|_| control.takes_switch(setting)) { (switch_form(setting, s, d, on, off)) }
                    };
                    div.tiles {
                        (tile("AI review", "Paused, no model is asked anything. Rules and cases go on as always.",
                            outcome(MODELS_PAUSED, control.paused.last.as_ref(), p.asked),
                            html! { @if control.paused.on { (badge(Tone::Warn, "Paused")) } @else { (badge(Tone::Ok, "Active")) } (switch(MODELS_PAUSED, &control.paused, "Pause AI", "Resume AI")) }))
                        (tile("Hourly AI budget", &budget_words, html! {}, super::charts::budget_pips(used, budget.unwrap_or(0), &budget_words)))
                        (tile("Hybrid Line 1 Guard", "Watches the front line's answers for drift. Switching it off and on again never clears what it has found.",
                            outcome(LINE1_GUARD, control.line1_guard.last.as_ref(), p.asked),
                            html! { @if control.line1_guard.on { (badge(Tone::Ok, "On")) } @else { (badge(Tone::Info, "Off")) } (switch(LINE1_GUARD, &control.line1_guard, "Turn on", "Turn off")) }))
                        (tile("Scenario Playbooks Shadow", "Asks the second line extra questions about a case and records the answers. Nothing is ever done with them.",
                            outcome(PLAYBOOKS, control.playbooks.last.as_ref(), p.asked),
                            html! { @if control.playbooks.on { (badge(Tone::Ok, "On")) } @else { (badge(Tone::Info, "Off")) } (switch(PLAYBOOKS, &control.playbooks, "Turn on", "Turn off")) }))
                    }
                    p.small { "A switch is confirmed on its own step before anything is asked. " a href="/playbooks" { "The playbooks" } " are on their own page." }
                }
            }
        }
    }
}

// --------------------------------------------------------------------------------- refusals

/// Why an admin form was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AdminRefusal {
    /// The admin settings are locked.
    Locked,
    /// The proof was not right.
    Wrong,
    /// Too many wrong ones.
    LockedOut,
    /// A file of the console's could not be used.
    Files,
    /// The manager takes no such change.
    NotTaken,
    /// The address, name or key is not one that can be used.
    BadModel,
    /// It is what is in force already.
    Same,
    /// The key could not be kept or read.
    Key,
    /// A model was tried a moment ago.
    TooSoon,
    /// The manager takes no switch between trial and live (`allow_mode_switches` is off).
    ModesOff,
    /// Live alarms need the phone service, which this manager was not started with.
    NoPhone,
    /// `require_hardware_key_for_live_quarantine` is on, so a password or TOTP unlock is refused.
    HardwareKeyRequired,
}

impl AdminRefusal {
    /// The HTTP status.
    pub const fn status(self) -> u16 {
        match self {
            AdminRefusal::Locked | AdminRefusal::Wrong | AdminRefusal::HardwareKeyRequired => 403,
            AdminRefusal::LockedOut | AdminRefusal::TooSoon => 429,
            AdminRefusal::NotTaken | AdminRefusal::ModesOff | AdminRefusal::NoPhone => 409,
            AdminRefusal::BadModel | AdminRefusal::Same => 400,
            AdminRefusal::Files | AdminRefusal::Key => 503,
        }
    }
}

/// The page body of a refused admin form.
pub fn refusal(r: AdminRefusal) -> Markup {
    let (tone, title, body) = match r {
        AdminRefusal::Locked => (Tone::Warn, "Admin settings are locked.", "Unlock them first. Nothing was asked."),
        AdminRefusal::Wrong => (
            Tone::Bad,
            "That was not accepted.",
            "It was wrong, used already, or too old. Five wrong answers lock it for 15 minutes.",
        ),
        AdminRefusal::LockedOut => {
            (Tone::Warn, "Too many wrong answers.", "Nobody can unlock for 15 minutes. Nothing was checked.")
        }
        AdminRefusal::Files => (
            Tone::Unknown,
            "This could not be checked.",
            "A file the console checks against could not be used. Each must be owner-only, in an owner-only folder.",
        ),
        AdminRefusal::NotTaken => (
            Tone::Info,
            "The manager does not take this change.",
            "Its site file leaves it off, or has nothing it would change. Nothing was asked.",
        ),
        AdminRefusal::BadModel => (
            Tone::Bad,
            "That model cannot be used.",
            "Its address, its name or its key is not one the console takes. A key goes only over HTTPS, or to this machine itself. Nothing was asked.",
        ),
        AdminRefusal::Same => (Tone::Info, "Nothing to change.", "That is what is in force already."),
        AdminRefusal::Key => (
            Tone::Unknown,
            "The key could not be kept.",
            "Its folder must be owner-only, and the manager's site file must name the same one. Nothing was asked.",
        ),
        AdminRefusal::TooSoon => (
            Tone::Info,
            "One test at a time.",
            "A model may be tried every five seconds, ten times a minute. Nothing was asked. Try again in a moment.",
        ),
        AdminRefusal::ModesOff => (
            Tone::Info,
            "Trial and live cannot be switched here.",
            "The manager's site file does not turn on allow_mode_switches in its console_changes section. An operator turns it on there. Nothing was asked.",
        ),
        AdminRefusal::NoPhone => (
            Tone::Info,
            "Live alarms need the phone service.",
            "This manager was started without a phone message service, so live alarms could reach nobody. Nothing was asked.",
        ),
        AdminRefusal::HardwareKeyRequired => (
            Tone::Warn,
            "A security key or passkey unlock is required.",
            "Lock admin settings and unlock again with your WebAuthn passkey, YubiKey, or hardware SSH key before changing live quarantine settings, releasing a lease, or undoing a repair.",
        ),
    };
    html! {
        (notice(tone, title, body))
        p.fine { a href=(ADMIN_ANCHOR) { "Back to admin settings" } }
    }
}

/// Isolated WebAuthn passkey & FIDO2 hardware-key ceremony page (`/settings/passkey`).
/// Only rendered when `admin_passkeys_file` is configured; the single page that loads
/// `/static/passkey.js` under `webauthn::PASSKEY_CSP`.
/// When `keys` is empty (first-time setup before `admin_passkeys_file` exists), renders in
/// registration-only mode so the operator can enroll their very first key without a 503 deadlock.
pub fn passkey_ceremony_page(
    csrf: &str,
    rp_id: &str,
    challenge_b64url: &str,
    cred_ids_csv: &str,
    back: Option<&str>,
    keys: &[(&str, &str)],
) -> Markup {
    let return_href = match back {
        Some("models") => "/models#admin-access",
        _ => ADMIN_ANCHOR,
    };
    let enrolled = !keys.is_empty();
    html! {
        section.card id="passkey-ceremony"
            data-rp-id=(rp_id)
            data-challenge=(challenge_b64url)
            data-cred-ids=(cred_ids_csv)
        {
            @if enrolled {
                h2 { "Unlock with a passkey or security key" }
                p { "Tap your YubiKey (USB or NFC) or approve your phone or browser passkey. This single-use challenge expires in 5 minutes and unlocks Admin Mode for this session." }
                p.fine {
                    "Pinned keys: "
                    @for (idx, (label, kind)) in keys.iter().enumerate() {
                        @if idx > 0 { ", " }
                        strong { (label) } " (" (kind) ")"
                    }
                }
                p { button.button id="passkey-unlock-btn" type="button" { "Tap security key or passkey" } }
                p.fine id="passkey-status" role="status" { "Waiting for your tap." }
                form id="webauthn-unlock-form" method="post" action="/settings/unlock" {
                    input type="hidden" name="csrf" value=(csrf);
                    input type="hidden" name="method" value="webauthn";
                    @if let Some(b) = back {
                        input type="hidden" name="back" value=(b);
                    }
                    input type="hidden" id="wa-credential-id" name="credential_id" value="";
                    input type="hidden" id="wa-auth-data" name="authenticator_data" value="";
                    input type="hidden" id="wa-client-data" name="client_data_json" value="";
                    input type="hidden" id="wa-signature" name="signature" value="";
                }
            } @else {
                h2 { "Enroll your first passkey or security key" }
                (notice(
                    Tone::Info,
                    "No passkey is pinned yet.",
                    "Complete the CLI-pinned enrollment below first. Once your key is pinned on the manager, reload this page to unlock Admin Mode with it."
                ))
            }
            p.fine { a href=(return_href) { "Back to admin settings" } }
        }
        details.fold id="passkey-register-helper" open[!enrolled] {
            summary { "Enroll a new YubiKey or passkey (CLI-pinned)" }
            div.fold-body {
                p { "The browser never pins or replaces keys on its own. Mint a challenge on the manager with " code { "spudd console-admin-init --config /etc/spudguard-shadow/console.toml --passkey-challenge" } ", paste it below, tap your key, and save the JSON output to pin it over SSH." }
                p.fine { "When pinning on the manager, pass " code { "--passkey-kind hardware_key" } " for a YubiKey/FIDO2 token or " code { "--passkey-kind synced_passkey" } " for a phone or browser passkey." }
                label for="reg-challenge" { "Registration challenge" }
                input id="reg-challenge" type="text" maxlength="128" autocomplete="off" autocapitalize="none" spellcheck="false";
                p { button.button id="passkey-reg-btn" type="button" { "Create registration payload" } }
                p.fine id="reg-status" role="status" {}
                label for="reg-output" { "Registration JSON (save to a private file on the manager and run spudd console-admin-init --passkey-register-file)" }
                textarea id="reg-output" rows="6" readonly {}
            }
        }
        script src="/static/passkey.js" defer {}
    }
}

/// What the confirm step of a switch asks.
pub fn switch_question(setting: &str, on: bool) -> &'static str {
    match (setting, on) {
        (MODELS_PAUSED, true) => "Pause the AI review",
        (MODELS_PAUSED, false) => "Resume the AI review",
        (LINE1_GUARD, true) => "Turn on the hybrid line 1 guard",
        (LINE1_GUARD, false) => "Turn off the hybrid line 1 guard",
        (_, true) => "Turn on the scenario playbooks (shadow only)",
        (_, false) => "Turn off the scenario playbooks (shadow only)",
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    /// A sign-in more than 14 days old changes nothing, but a device it left unlocked can still
    /// be locked from it; without an unlock there is nothing to lock and no form.
    #[test]
    fn a_stale_sign_in_still_unlocked_is_offered_the_lock() {
        let settings =
            AdminSettings { key_file: Some("/srv/example/admin/admin.key".into()), ..AdminSettings::default() };
        let control = LiveReading::Unavailable(crate::model_control::NOT_SUPPLIED);
        let page = |who| {
            let p = AdminPage {
                settings: &settings,
                who,
                control: &control,
                asked: None,
                tester: false,
                now: 1_700_000_000.0,
                home: Home::Settings,
            };
            (access_card(&p).into_string(), unlock_bar(&p).into_string())
        };
        let csrf = "c".repeat(43);
        let (card, bar) = page(Who::Stale(Some(&csrf)));
        for shown in [&card, &bar] {
            assert!(
                shown.contains("Your sign-in is more than 14 days old.") && shown.contains("Sign in again"),
                "{shown}"
            );
            assert!(shown.contains("Admin still unlocked") && shown.contains("Lock admin settings now"), "{shown}");
            assert!(shown.contains("action=\"/settings/lock\"") && shown.contains(&csrf), "{shown}");
            assert!(!shown.contains("<script") && !shown.contains("style="), "{shown}");
        }
        let (card, bar) = page(Who::Stale(None));
        for shown in [&card, &bar] {
            assert!(shown.contains("Your sign-in is more than 14 days old."), "{shown}");
            assert!(!shown.contains("Lock admin settings now") && !shown.contains("<form"), "{shown}");
        }
    }

    /// Wave 30D: the SSH unlock's five minutes are for pasting the one-time signature, and the
    /// card says so before and after the text is made; nowhere does it read as if Admin Mode
    /// lasted five minutes.
    #[test]
    fn the_ssh_five_minutes_are_for_the_signature_not_for_admin_mode() {
        let settings =
            AdminSettings { ssh_keys_file: Some("/srv/example/admin/ssh_keys".into()), ..AdminSettings::default() };
        let control = LiveReading::Unavailable(crate::model_control::NOT_SUPPLIED);
        let csrf = "c".repeat(43);
        let now = 1_700_000_000.0;
        let card = |state: &AdminState| {
            let p = AdminPage {
                settings: &settings,
                who: Who::Session { csrf: &csrf, state: Some(state) },
                control: &control,
                asked: None,
                tester: false,
                now,
                home: Home::Settings,
            };
            access_card(&p).into_string()
        };
        let before = card(&AdminState::default());
        assert!(before.contains("Makes a one-time text for your key to sign (paste the signature within 5 minutes). Once unlocked, Admin Mode stays on until you lock it or sign out."), "{before}");
        assert!(before.contains("Make a text to sign") && !before.contains("It is good for five minutes"), "{before}");
        let until = now as i64 + crate::admin::CHALLENGE_SECONDS;
        let during = card(&AdminState {
            challenge: Some(("spudguard-admin-unlock-v1:example".into(), until)),
            ..AdminState::default()
        });
        assert!(
            during.contains("This one-time text must be signed and pasted by") && during.contains("(5 minutes left)"),
            "{during}"
        );
        assert!(during.contains(SIGNATURE_DEADLINE_ONLY) && during.contains("Unlock with the signature"), "{during}");
        for shown in [&before, &during] {
            assert!(!shown.contains("<script") && !shown.contains("style="), "{shown}");
        }
    }
}
