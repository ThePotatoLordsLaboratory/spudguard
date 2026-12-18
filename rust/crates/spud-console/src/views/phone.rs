//! The phone's sign-in page, the answer part of a case page, the "This was wrong" step, the
//! refusals, and the sign-in part of Settings (`UI-DESIGN.md` sections 3 and 6).
//!
//! Every form here posts to this console, carries the session's CSRF token (but the sign-in
//! form, which has no session yet), and an answer form also a fresh `request_id`, the case, what
//! the answer is about and the digest of what the page showed. A form says what it records
//! before it is pressed. Nothing here approves, closes, reopens or blocks anything: an answer is
//! a label for the manager, recorded and not counted.

use maud::{Markup, html};

use super::{line_mark, notice, safe_text};
use crate::answers::{NOTE_CHARS, StoredAnswer, Wrong};
use crate::logic::{Tone, format_time};
use crate::operator::MAX_DEVICE_LABEL;
use crate::owner_answer::{QuickRuling, Subject, resolve_quick_ruling, ruling_summary, ruling_why};
use crate::phone::{Device, Via};

/// The few words that say an answer is recorded and not counted.
pub const NOT_COUNTED: &str =
    "Recorded, not counted: you have not yet said whether answers from the phone count towards a closing going live.";
/// What an answer is, in one sentence.
pub const ONLY_A_LABEL: &str = "A label for the manager only: nothing is approved, closed, reopened or blocked.";
/// The caption of the owner's own note.
pub const NOTE_CAPTION: &str = "Your note, as typed. Kept and shown as untrusted text.";
/// What the console says when answers have no inbox.
pub const ANSWERS_NOT_SET_UP: &str = "Answers are not set up on this console.";
/// What the console says when the sign-in is too old to answer.
pub const SIGN_IN_AGAIN: &str = "Sign in again to answer";
/// What the console says when the answer inbox's chain does not hold.
pub const INBOX_BROKEN: &str = "Your earlier answers could not be checked, so none is shown: the answer inbox does not match its own record of what was written.";
/// What the console says when the case changed under an answer.
pub const CASE_CHANGED: &str = "This case changed. Look again.";
/// The Line 3 button's words.
pub const ASK_LINE3: &str = "Ask Line 3 (Auto-decide)";
/// What a 1-tap ruling and Line 3's auto-decision are, in one sentence.
pub const QUICK_IS_A_LABEL: &str = "Each is a label for the manager only, recorded and not counted: nothing is approved, closed, contained or blocked, and a later ruling replaces it.";
/// The heading of the detailed answer under the 1-tap rulings.
pub const MORE_OPTIONS: &str = "More ruling options & custom note";

/// What the sign-in page needs.
#[derive(Clone, Debug)]
pub struct SignInView<'a> {
    /// Where to go after signing in.
    pub back: &'a str,
    /// How the request reached the console.
    pub via: Via,
    /// Already signed in on this device: who, and its CSRF token (to end that session).
    pub signed_in: Option<(&'a str, &'a str)>,
    /// What happened just before, as a fixed code (`refused`, `full`, `signed_out`, `slow`).
    pub message: Option<&'static str>,
}

/// The sign-in page's body: the field and the button first, then what it is.
pub fn sign_in(v: &SignInView<'_>) -> Markup {
    html! {
        @match v.message {
            Some("refused") => (notice(Tone::Bad, "That ticket was not accepted.", "It was used already, too old, or mistyped. Ask for a new one.")),
            Some("full") => (notice(Tone::Warn, "Too many devices are signed in.", "Sign out everywhere on Settings, or on the manager's machine, then sign in again.")),
            Some("signed_out") => (notice(Tone::Info, "Signed out.", "")),
            Some("slow") => (notice(Tone::Warn, "Too many sign-in tries in the last minute.", "Wait one minute, then type the ticket again. Nothing was checked this time. A ticket that has not run out still works.")),
            _ => {}
        }
        section.card.sign-in aria-label="Sign in" {
            form.sign-in-form method="post" action="/sign-in" autocomplete="off" {
                label for="ticket" { "Sign-in ticket" }
                input #ticket type="text" name="ticket" minlength="43" maxlength="64" required autocomplete="off" autocapitalize="none" spellcheck="false" inputmode="text";
                input type="hidden" name="back" value=(v.back);
                @if let Some((_, csrf)) = v.signed_in { input type="hidden" name="csrf" value=(csrf); }
                button.button.wide type="submit" { "Sign in" }
            }
            p.fine { "A ticket works once, for ten minutes at most. Ask for one on the manager's machine over SSH (the operations guide, task 6, has the command)." }
        }
        @if let Some((actor, _)) = v.signed_in {
            p { "This device is signed in already as " (actor) ". Signing in again starts a new sign-in and ends that one." }
        } @else {
            p.fine { "Already signed in on this device? " a href="/" { "Open Today" } "." }
        }
        @if v.via == Via::Loopback {
            p { "Stays signed in until you sign out, or for 14 days. Answering about a case, changing settings and Admin Mode work for all of it." }
            p.fine { "This address is plain HTTP on the manager's machine, and a browser sends its sign-in cookie to every other service on the same address, whatever the port. So the cookie cannot be marked Secure or carry the __Host- name, and a sign-in here works only here. It is still HttpOnly and SameSite=Strict. Use this address on your own computer only, and sign out when you are done with it." }
        } @else {
            p { "Stays signed in until you sign out, or for 14 days. Answering about a case, changing settings and Admin Mode work for all of it." }
        }
    }
}

/// How the answer part stands for this visitor.
pub enum Offer<'a> {
    /// The live console without an answer inbox.
    NotSetUp,
    /// Not signed in: a link to sign in, back here.
    SignedOut {
        /// This case's page.
        back: &'a str,
    },
    /// Signed in more than 14 days ago (or another way): sign in again.
    Stale {
        /// This case's page.
        back: &'a str,
    },
    /// Nothing was decided that could be answered about.
    NothingToAnswer,
    /// The forms.
    Forms {
        /// What the answer is about.
        subject: &'a Subject,
        /// The session's CSRF token.
        csrf: &'a str,
        /// A fresh request id for the "right" form.
        request_id: String,
    },
}

/// Answers recorded about the case, as the inbox gave them.
pub enum Recorded<'a> {
    /// Read; perhaps none.
    Read(&'a [StoredAnswer]),
    /// The inbox could not be read just now.
    Unreadable,
    /// The inbox's chain does not hold: no answer is shown.
    Broken,
}

fn sign_in_link(back: &str) -> String {
    format!("/sign-in?back={}", crate::display::percent_encode(back))
}

pub(crate) fn hidden_subject(subject: &Subject, csrf: &str, request_id: &str) -> Markup {
    html! {
        input type="hidden" name="csrf" value=(csrf);
        input type="hidden" name="request_id" value=(request_id);
        input type="hidden" name="case" value=(subject.case_id);
        input type="hidden" name="shown" value=(subject.shown_sha256);
        input type="hidden" name="rules" value=(subject.about.rules);
        input type="hidden" name="front" value=(subject.about.front);
        input type="hidden" name="second" value=(subject.about.second);
    }
}

/// One case's 1-tap rulings (Wave 33): a form per ruling that applies, posting `quick=<code>` to
/// `/answers` (the console resolves it against the case as it is then), and Line 3's button
/// when its bridge is wired.
#[derive(Clone, Debug)]
pub struct QuickForms<'a> {
    /// What the ruling is about.
    pub subject: &'a Subject,
    /// The session's CSRF token.
    pub csrf: &'a str,
    /// A fresh request id per form: the three rulings, then Line 3's.
    pub request_ids: [String; 4],
    /// Where the console goes after: `needs-you` or `case`.
    pub back: &'static str,
    /// Line 3's auto-decide is wired: `Some(model's name, if known)`.
    pub line3: Option<Option<String>>,
    /// "Open details" after the buttons (on Needs you's rows; not in Line 3's prompt, which has
    /// its own link to the case).
    pub open_details: bool,
}

/// Where a Line 3 form posts for a case.
pub fn ask_line3_path(case_id: &str) -> String {
    format!("/cases/{case_id}/ask-line3")
}

/// The 1-tap rulings of one case, as a row of buttons (and "Open details" on Needs you). Each
/// form carries its own fresh request id, the CSRF token, the case, the digest of what was shown
/// and the three codes; each says what it records.
pub fn quick_rulings(q: &QuickForms<'_>) -> Markup {
    let s = q.subject;
    html! {
        div.need-actions role="group" aria-label="Rule on this case" {
            @for (r, request_id) in QuickRuling::ALL.into_iter().zip(&q.request_ids) {
                @if let Some((answer, _)) = resolve_quick_ruling(s, r) {
                    form.quick-form method="post" action="/answers" {
                        (hidden_subject(s, q.csrf, request_id))
                        input type="hidden" name="quick" value=(r.code());
                        input type="hidden" name="back" value=(q.back);
                        p.answer-records {
                            @match answer.wrong() {
                                None => (s.records_right()),
                                Some(w) => (s.records_wrong(w)),
                            }
                        }
                        button class={ "button quick-ruling quick-" (r.code()) } type="submit" { (r.label()) }
                    }
                }
            }
            @if let Some(model) = &q.line3 {
                form.quick-form.line3-form method="post" action=(ask_line3_path(&s.case_id)) {
                    (hidden_subject(s, q.csrf, &q.request_ids[3]))
                    input type="hidden" name="back" value=(q.back);
                    p { "Asks Line 3"
                        @if let Some(m) = model { " (" (safe_text(m, 48)) ")" }
                        " once; its ruling is recorded as Line 3's advice. It cannot act." }
                    button.button.line3-ask type="submit" { (ASK_LINE3) }
                }
            }
            @if q.open_details {
                a.quick-open href=(format!("/cases/{}", s.case_id)) { "Open details" }
            }
        }
    }
}

/// The caption of Line 3's reason, wherever it is shown (Wave 34).
pub const LINE3_WHY_CAPTION: &str = "Why (Line 3's words \u{2014} it may be wrong)";
/// What Line 3's ruling is, under its prompt on Needs you.
pub const LINE3_WATCH_ONLY: &str =
    "Watch-only advice \u{2014} nothing was blocked or changed. You can override it in one tap.";
/// What Line 3's ruling is, under its prompt on a case page, above the rulings.
pub const LINE3_WATCH_ONLY_CASE: &str = "Watch-only advice \u{2014} tap any ruling below to override.";
/// What Line 3's ruling is, under its prompt, for a visitor who has no ruling buttons with it.
pub const LINE3_WATCH_ONLY_SIGNED_OUT: &str =
    "Watch-only advice \u{2014} nothing was blocked or changed. A ruling of yours replaces it.";
/// Where a case page's Line 3 prompt is (`/cases/<id>#line3-decision`).
pub const LINE3_DECISION_ANCHOR: &str = "line3-decision";

/// Line 3's reason, fenced as its own untrusted words (Wave 34).
fn line3_why_block(why: &str) -> Markup {
    html! {
        figure.untrusted.line3-why {
            figcaption { (LINE3_WHY_CAPTION) }
            p { (crate::redact::shown_secrets_only(why, NOTE_CHARS)) }
        }
    }
}

/// The standing ruling on a case, as a pill: who ruled (a person, or Line 3) and what; for Line
/// 3's, its reason under it, fenced as its untrusted words (Wave 34).
pub fn ruling_pill(row: &StoredAnswer) -> Markup {
    let (label, line3) = ruling_summary(row);
    html! {
        div.ruling-pill {
            p.ruling-says {
                (line_mark(if line3 { Tone::Info } else { Tone::Ok }))
                @if line3 { "Auto-decided by Line 3: " strong { (label) } " \u{b7} advice, override with one tap" }
                @else { "Ruled: " strong { (label) } " \u{b7} by you" }
                " " span.fine { (format_time(Some(row.at as f64))) }
            }
            @if let Some(why) = ruling_why(row) { (line3_why_block(why)) }
        }
    }
}

/// Where Line 3's prompt is drawn.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PromptPlace<'a> {
    /// At the top of Needs you, after Line 3 was asked from it (`/needs-you?decided=<case>`):
    /// the case's id, for its link.
    NeedsYou(&'a str),
    /// At the top of a case page's answer, whenever Line 3's ruling stands there; whether the
    /// visitor has the 1-tap rulings below it.
    Case {
        /// The 1-tap rulings are drawn below.
        can_rule: bool,
    },
}

/// What Line 3 decided on a case and why, in a few words (Wave 34): the ruling, who (the model's
/// name from its actor), its reason fenced as its own words, and that it is watch-only advice
/// with the way to override it. `standing` is the ruling that stands on the case
/// ([`crate::answers::ruling_of`]): when it is a person's, Line 3's advice is never shown as
/// standing, and on Needs you the prompt says the person's ruling stands; on a case page the pill
/// says it, and no prompt is drawn. `overrides`: the 1-tap rulings, for a visitor who may rule.
pub fn line3_prompt(standing: &StoredAnswer, place: PromptPlace<'_>, overrides: Option<Markup>) -> Markup {
    line3_prompt_at(standing, place, overrides, None)
}

/// The words a person's ruling has over Line 3's, under its prompt (Wave 36A).
pub const RULING_PRIORITY: &str = "Your ruling takes priority.";

/// [`line3_prompt`], with the time as relative words when `now` is known (Wave 36A). The prompt
/// reads in one order: the verdict as its headline (the one part announced, `role="status"`,
/// buttons never inside it), Line 3's reason under it, who and when, then that a person's ruling
/// takes priority; the buttons follow.
pub fn line3_prompt_at(
    standing: &StoredAnswer,
    place: PromptPlace<'_>,
    overrides: Option<Markup>,
    now: Option<f64>,
) -> Markup {
    let (label, line3) = ruling_summary(standing);
    let case_href = match place {
        PromptPlace::NeedsYou(case_id) => Some(format!("/cases/{case_id}")),
        PromptPlace::Case { .. } => None,
    };
    let calm = match place {
        PromptPlace::NeedsYou(_) if overrides.is_some() => LINE3_WATCH_ONLY,
        PromptPlace::NeedsYou(_) => LINE3_WATCH_ONLY_SIGNED_OUT,
        PromptPlace::Case { can_rule: true } => LINE3_WATCH_ONLY_CASE,
        PromptPlace::Case { can_rule: false } => LINE3_WATCH_ONLY_SIGNED_OUT,
    };
    let by = standing.actor.strip_prefix(crate::answers::ADVISORY_PREFIX).filter(|m| !m.is_empty()).unwrap_or("model");
    let heading = html! { "Line 3 decided: " strong { (label) } };
    let when = match now {
        Some(now) if now >= standing.at as f64 => {
            format!("{} ago", crate::qol::age_words((now - standing.at as f64) as u64))
        }
        _ => format_time(Some(standing.at as f64)),
    };
    let body = html! {
        @match ruling_why(standing) {
            Some(why) => (line3_why_block(why)),
            None => p.fine { "Line 3 gave no reason with this ruling." },
        }
        p.line3-by { (line_mark(Tone::Info)) (safe_text(by, crate::owner_answer::LINE3_MODEL_CHARS)) " \u{b7} " (when) }
        p.line3-priority { strong { (RULING_PRIORITY) } " " span.line3-calm { (calm) } }
        @if let Some(o) = overrides { (o) }
    };
    html! {
        @match (line3, &case_href) {
            // On Needs you, a panel of its own at the top of the page.
            (true, Some(href)) => section.card.line3-prompt aria-labelledby="line3-decision-h" {
                div.line3-announce role="status" { h2 id="line3-decision-h" { (heading) } }
                (body)
                p.line3-actions { a.button href=(href) { "Open case \u{2192}" } a href="/needs-you" { "Dismiss" } }
            },
            // On a case page, a part of its answer panel, where Ask Line 3 sends the owner back.
            (true, None) => section.line3-prompt id=(LINE3_DECISION_ANCHOR) aria-labelledby="line3-decision-h" {
                div.line3-announce role="status" { h3 id="line3-decision-h" { (heading) } }
                (body)
            },
            // A person ruled first: theirs stands, and the way back is to their answer.
            (false, Some(href)) => section.card.line3-prompt aria-labelledby="line3-decision-h" {
                div.line3-announce role="status" { h2 id="line3-decision-h" { "Your ruling stands: " strong { (label) } } }
                p.line3-calm { "Line 3's advice never replaces a person's ruling, so it is not shown as the ruling on this case." }
                p.line3-actions { a.button href={ (href) "#case-answer" } { "Open your ruling \u{2192}" } a href="/needs-you" { "Dismiss" } }
            },
            (false, None) => {},
        }
    }
}

/// What an answer does to counting, as the manager says (`owner_checks.counted`). A manager that
/// does not say keeps the older sentence.
pub fn counting_words(c: crate::checks_reading::Counting) -> &'static str {
    use crate::checks_reading::Counting;
    match c {
        Counting::NotSaid => NOT_COUNTED,
        Counting::NotCounted => {
            "Recorded. A \"right\" is not counted towards a closing going live until you say so; a \"wrong\" saying it needed you always counts against that kind of closing."
        }
        Counting::Counted => {
            "Recorded and counted: on a case the daily sample picked, a \"right\" counts towards that kind of closing; a \"wrong\" saying it needed you always counts against it. Nothing leaves practice without your decision."
        }
    }
}

/// The few words after each recorded answer.
pub fn recorded_words(c: crate::checks_reading::Counting) -> &'static str {
    use crate::checks_reading::Counting;
    match c {
        Counting::NotSaid => "Recorded, not counted.",
        Counting::NotCounted => "Recorded.",
        Counting::Counted => "Recorded and counted.",
    }
}

/// The answer part of a case page (it replaces the "answers come with sign-in" sentence when
/// sign-in is set up).
pub fn answer_part(offer: &Offer<'_>, recorded: Option<&Recorded<'_>>) -> Markup {
    answer_part_counted(offer, recorded, crate::checks_reading::Counting::NotSaid)
}

/// [`answer_part`], saying what the answer does to counting as the manager says.
pub fn answer_part_counted(
    offer: &Offer<'_>,
    recorded: Option<&Recorded<'_>>,
    counting: crate::checks_reading::Counting,
) -> Markup {
    answer_part_quick(offer, recorded, counting, None)
}

/// [`answer_part_counted`] with the 1-tap rulings (Wave 33) first, when there are forms: the
/// three rulings and Line 3's button front and centre, and the detailed "This was right" /
/// "This was wrong" answer folded under them ([`MORE_OPTIONS`]).
pub fn answer_part_quick(
    offer: &Offer<'_>,
    recorded: Option<&Recorded<'_>>,
    counting: crate::checks_reading::Counting,
    quick: Option<&QuickForms<'_>>,
) -> Markup {
    let title = match offer {
        Offer::Forms { subject, .. } => subject.question(),
        _ => "Was this right?",
    };
    // Line 3's ruling, when it stands: what it decided and why, first (Wave 34).
    let prompt = match recorded {
        Some(Recorded::Read(list)) => crate::answers::ruling_of(list)
            .filter(|standing| crate::answers::is_advisory_actor(&standing.actor))
            .map(|standing| {
                line3_prompt(
                    standing,
                    PromptPlace::Case { can_rule: quick.is_some() && matches!(offer, Offer::Forms { .. }) },
                    None,
                )
            }),
        _ => None,
    };
    html! {
        section.card.case-part id="case-answer" aria-labelledby="case-answer-h" {
            h2 id="case-answer-h" { (title) }
            @if let Some(p) = &prompt { (p) }
            @match offer {
                Offer::NotSetUp => p { (ANSWERS_NOT_SET_UP) " Nothing can be recorded here." },
                Offer::SignedOut { back } => p { a href=(sign_in_link(back)) { "Sign in to answer" } ". Nothing is recorded without it." },
                Offer::Stale { back } => p { a href=(sign_in_link(back)) { (SIGN_IN_AGAIN) } ": answering needs a sign-in in the last 14 days." },
                Offer::NothingToAnswer => p { "Nothing has been decided about this case that you could answer on yet." },
                Offer::Forms { subject, csrf, request_id } => {
                    @if let Some(q) = quick {
                        @if prompt.is_none() && let Some(Recorded::Read(list)) = recorded && let Some(standing) = crate::answers::ruling_of(list) { (ruling_pill(standing)) }
                        p.quick-lead { "Rule in one tap. " (QUICK_IS_A_LABEL) }
                        (quick_rulings(q))
                        details.fold.more-ruling {
                            summary { (MORE_OPTIONS) }
                            (detailed_forms(subject, csrf, request_id, counting))
                        }
                    } @else {
                        (detailed_forms(subject, csrf, request_id, counting))
                    }
                }
            }
            @if let Some(r) = recorded { (recorded_list(r, counting)) }
        }
    }
}

/// "This was right" and "This was wrong", as before Wave 33.
fn detailed_forms(
    subject: &Subject,
    csrf: &str,
    request_id: &str,
    counting: crate::checks_reading::Counting,
) -> Markup {
    html! {
        form.answer-form method="post" action="/answers" {
            (hidden_subject(subject, csrf, request_id))
            input type="hidden" name="answer" value="right";
            p.answer-records { (subject.records_right()) " " (ONLY_A_LABEL) }
            button.button.wide.answer-right type="submit" { (line_mark(Tone::Ok)) "This was right" }
        }
        p.answer-other {
            a.button.wide.answer-wrong href=(format!("/cases/{}/wrong?shown={}", subject.case_id, subject.shown_sha256)) { (line_mark(Tone::Bad)) "This was wrong" }
        }
        p.answer-other { a href="/needs-you" { "Not sure: leave it" } ". Nothing is recorded and it stays where it is." }
        p.fine { (counting_words(counting)) }
    }
}

fn recorded_list(r: &Recorded<'_>, counting: crate::checks_reading::Counting) -> Markup {
    html! {
        @match r {
            Recorded::Unreadable => p.fine { "Your earlier answers on this case could not be read just now." },
            Recorded::Broken => (notice(Tone::Bad, INBOX_BROKEN, "The manager checks the same record and takes no answer past the place it breaks. Tell whoever looks after the manager.")),
            Recorded::Read([]) => {},
            Recorded::Read(list) => {
                h3 { "Your answers on this case" }
                ul.recorded-answers {
                    @for a in *list {
                        li {
                            @if a.answer == "right" { (line_mark(Tone::Ok)) "Right" }
                            @else { (line_mark(Tone::Bad)) "Wrong" @if let Some(w) = a.wrong { ": " (w.words()) } }
                            ". " span.fine { (format_time(Some(a.at as f64))) ". " (recorded_words(counting)) }
                            @if crate::answers::is_line3_actor(&a.actor) { " " span.fine { "Line 3's advisory auto-decision, not yours." } }
                            @if let Some(n) = &a.note {
                                figure.untrusted {
                                    figcaption { (NOTE_CAPTION) }
                                    p { (safe_text(n, NOTE_CHARS)) }
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}

/// The "This was wrong" step: the choices that apply, an optional note, then "Record this
/// answer".
pub fn wrong_step(subject: &Subject, csrf: &str, request_id: &str) -> Markup {
    wrong_step_from(subject, csrf, request_id, false, crate::checks_reading::Counting::NotSaid)
}

/// [`wrong_step`], from a check card on Today (`today`: the answer goes back there) and saying
/// what the answer does to counting.
pub fn wrong_step_from(
    subject: &Subject,
    csrf: &str,
    request_id: &str,
    today: bool,
    counting: crate::checks_reading::Counting,
) -> Markup {
    let choices = subject.wrong_choices();
    let (model, other): (Vec<Wrong>, Vec<Wrong>) = choices.iter().partition(|w| w.about_model());
    let radio = |w: Wrong, first: bool| {
        html! {
            label.choice {
                input type="radio" name="wrong" value=(w.code()) required[first];
                " " (w.words())
            }
        }
    };
    html! {
        section.card aria-label="What was wrong" {
            form.answer-form method="post" action="/answers" {
                (hidden_subject(subject, csrf, request_id))
                input type="hidden" name="answer" value="wrong";
                @if today { input type="hidden" name="back" value="today"; }
                fieldset.choices {
                    legend { "What was wrong?" }
                    @for (i, w) in other.iter().filter(|w| **w != Wrong::ActionWrong).enumerate() { (radio(*w, i == 0)) }
                    @if !model.is_empty() {
                        p.choice-group { "The model misread it. It was:" }
                        @for w in &model { (radio(*w, false)) }
                    }
                    @if choices.contains(&Wrong::ActionWrong) { (radio(Wrong::ActionWrong, false)) }
                }
                label for="note" { "A note, if you like (at most 200 characters)" }
                textarea #note name="note" maxlength="200" rows="3" spellcheck="true" {}
                p.fine { "The note is kept as you type it and shown only as untrusted text." }
                p.answer-records { "Records that this was wrong, with the choice you picked. " (ONLY_A_LABEL) }
                button.button.wide type="submit" { "Record this answer" }
            }
            @if today { p.answer-other { a href="/#checks" { "Back to Today without answering" } } }
            p.answer-other { a href=(format!("/cases/{}", subject.case_id)) { "Back to the case without answering" } }
            p.fine { (counting_words(counting)) }
        }
    }
}

/// Why an answer, or the wrong step, was not taken.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refusal {
    /// The case changed since the page was drawn.
    Changed,
    /// The sign-in is more than 14 days old.
    Stale,
    /// Not signed in.
    SignedOut,
    /// The form's token was not this session's.
    Csrf,
    /// The form was not one this console drew.
    BadForm,
    /// The same request id with other contents.
    Conflict,
    /// The inbox is full.
    Full,
    /// No inbox.
    NotSetUp,
    /// Nothing to answer about.
    Nothing,
    /// Signing another device out with a sign-in that is more than 14 days old.
    OldSignIn,
    /// The device to sign out is not signed in (any more).
    NoDevice,
    /// The inbox or the store could not be used.
    Unavailable,
}

impl Refusal {
    /// The HTTP status.
    pub const fn status(self) -> u16 {
        match self {
            Refusal::Changed | Refusal::Conflict => 409,
            Refusal::Stale | Refusal::SignedOut | Refusal::Csrf | Refusal::OldSignIn => 403,
            Refusal::BadForm => 400,
            Refusal::Full => 507,
            Refusal::NotSetUp | Refusal::Nothing | Refusal::NoDevice => 404,
            Refusal::Unavailable => 503,
        }
    }
}

/// The page body of a refusal. `case` is the case's page, when there is one.
pub fn refusal(r: Refusal, case: Option<&str>) -> Markup {
    let back = case.unwrap_or("/");
    html! {
        @match r {
            Refusal::Changed => (notice(Tone::Warn, CASE_CHANGED, "Something about it is not what the page showed when you answered, so nothing was recorded.")),
            Refusal::Stale => {
                (notice(Tone::Warn, "Your sign-in is more than 14 days old.", "Nothing was recorded."))
                p { a.button.wide href=(sign_in_link(back)) { (SIGN_IN_AGAIN) } }
            }
            Refusal::SignedOut => {
                (notice(Tone::Warn, "You are not signed in.", "Nothing was recorded."))
                p { a.button.wide href=(sign_in_link(back)) { "Sign in" } }
            }
            Refusal::Csrf => (notice(Tone::Bad, "This form was not accepted.", "It did not come from this sign-in. Nothing was recorded.")),
            Refusal::BadForm => (notice(Tone::Bad, "This form was not accepted.", "It is not one this console drew. Nothing was recorded.")),
            Refusal::Conflict => (notice(Tone::Bad, "This answer was already recorded differently.", "The same form cannot record two answers. Nothing new was recorded.")),
            Refusal::Full => (notice(Tone::Warn, "The answer inbox is full.", "The manager has to take the answers in before more can be recorded. Nothing was recorded.")),
            Refusal::NotSetUp => (notice(Tone::Info, ANSWERS_NOT_SET_UP, "Nothing can be recorded here.")),
            Refusal::Nothing => (notice(Tone::Info, "Nothing to answer about.", "Nothing has been decided about this case yet.")),
            Refusal::OldSignIn => {
                (notice(Tone::Warn, "Your sign-in is more than 14 days old.", "Signing a device out needs a newer one. No device was signed out. For a lost device, sign out everywhere on Settings still works."))
                p { a.button.wide href=(sign_in_link("/settings")) { "Sign in again" } }
            }
            Refusal::NoDevice => {
                (notice(Tone::Info, "That device is not signed in any more.", "Its sign-in ended, or ran out. Nothing was changed."))
                p { a.button.wide href="/settings#sign-in" { "Back to Settings" } }
            }
            Refusal::Unavailable => (notice(Tone::Unknown, "Not recorded.", "The store could not be used just now. Try again in a moment.")),
        }
        p.fine { a href=(back) { (if case.is_some() { "Look at the case again" } else { "Back to Today" }) } }
    }
}

/// What came of "Ask Line 3 (Auto-decide)" when nothing was recorded (Wave 33).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Line3Outcome<'a> {
    /// Line 3's auto-decide is not wired or not on.
    Off,
    /// Asked too often in the last hour.
    Hour,
    /// Asked a moment ago.
    Spacing,
    /// Line 3 could not tell: its words, untrusted.
    CannotTell {
        /// The model or agent.
        model: &'a str,
        /// Its words.
        words: &'a str,
    },
    /// Line 3 did not answer: why, as a code.
    Failed {
        /// The bridge's code.
        code: &'a str,
    },
    /// A person has ruled on the case (before Line 3 was asked, or while it was): that ruling
    /// stands and Line 3's reading was not recorded.
    HumanRuled,
}

impl Line3Outcome<'_> {
    /// The HTTP status.
    pub const fn status(&self) -> u16 {
        match self {
            Line3Outcome::Off => 503,
            Line3Outcome::Hour | Line3Outcome::Spacing => 429,
            Line3Outcome::CannotTell { .. } | Line3Outcome::HumanRuled => 200,
            Line3Outcome::Failed { .. } => 502,
        }
    }
}

/// The words when a person has ruled on the case already.
pub const LINE3_HUMAN_RULED: &str =
    "This case already has a person's ruling \u{2014} that ruling stands. Line 3's reading was not recorded.";

/// The words when Line 3 could not decide.
pub const LINE3_CANNOT_TELL: &str =
    "Line 3 could not decide on this case \u{2014} nothing was recorded. Please rule manually.";

/// The page body after "Ask Line 3 (Auto-decide)" recorded nothing, with the way back.
pub fn line3_outcome(o: &Line3Outcome<'_>, case_id: &str) -> Markup {
    html! {
        @match o {
            Line3Outcome::Off => (notice(Tone::Info, "Line 3's auto-decide is not set up on this console.", "Nothing was asked and nothing was recorded.")),
            Line3Outcome::Hour => (notice(Tone::Warn, "Line 3 has been asked as often as it may be in the last hour.", "Nothing was asked and nothing was recorded. Rule on the case yourself, or try again later.")),
            Line3Outcome::Spacing => (notice(Tone::Warn, "Line 3 was asked a moment ago.", "Nothing was asked and nothing was recorded. Wait a few seconds, then try again.")),
            Line3Outcome::CannotTell { model, words } => {
                (notice(Tone::Info, LINE3_CANNOT_TELL, "Line 3's reading is advice only; it changed nothing."))
                @if !words.trim().is_empty() {
                    figure.untrusted {
                        figcaption { "Line 3's words (" (safe_text(model, 48)) "). It may be wrong." }
                        p { (crate::redact::shown_secrets_only(words, crate::bridges::LINE3_SUMMARY_CHARS)) }
                    }
                }
            }
            Line3Outcome::HumanRuled => (notice(Tone::Info, LINE3_HUMAN_RULED, "Line 3's advice never replaces a person's ruling. Rule again yourself to change it.")),
            Line3Outcome::Failed { code } => {
                (notice(Tone::Unknown, "Line 3 did not answer.", "Nothing was recorded. Rule on the case yourself, or try again in a moment."))
                p.fine { "Why: " code { (crate::bridges::code_or(Some(code), "bridge_failed")) } }
            }
        }
        p.answer-other { a.button href="/needs-you" { "Back to Needs you" } " " a.button href=(format!("/cases/{case_id}")) { "Open the case" } }
    }
}

/// The sign-in part of Settings: who is signed in, until when, and the two sign-out buttons.
/// `devices` are the sign-ins to list under it: `None` when nobody is signed in here, and
/// `Some(None)` when they could not be read.
pub fn settings_part(
    signed_in: Option<(&crate::phone::SignedIn, f64)>,
    answers: bool,
    devices: Option<Option<&[Device]>>,
) -> Markup {
    settings_part_with_qr(signed_in, answers, devices, None)
}

/// [`settings_part`], with an optional inline zero-JS SVG QR code for pairing another phone
/// (URL only — never carries any ticket or secret).
pub fn settings_part_with_qr(
    signed_in: Option<(&crate::phone::SignedIn, f64)>,
    answers: bool,
    devices: Option<Option<&[Device]>>,
    pairing_url: Option<&str>,
) -> Markup {
    html! {
        section.card id="sign-in" aria-labelledby="sign-in-h" {
            h2 id="sign-in-h" { "Sign-in on this device" }
            @match signed_in {
                Some((s, now)) => {
                    p {
                        "Signed in as " (s.actor) ". This device may look until " (format_time(Some(s.expires))) "."
                        @if answers {
                            " "
                            @match (s.may_answer(now), s.answer_until()) {
                                (true, Some(until)) => { "It may answer until " (format_time(Some(until))) "." }
                                _ => { "It may not answer: " a href="/sign-in?back=%2Fsettings" { "sign in again" } " to answer." }
                            }
                        }
                    }
                    form method="post" action="/sign-out" {
                        input type="hidden" name="csrf" value=(s.csrf.as_str());
                        button.button.wide type="submit" { "Sign out" }
                    }
                    form method="post" action="/sign-out-everywhere" {
                        input type="hidden" name="csrf" value=(s.csrf.as_str());
                        p.fine { "Ends the sign-in of every device, this one too." }
                        button.button.wide type="submit" { "Sign out everywhere" }
                    }
                    @if let Some(url) = pairing_url {
                        details.fold id="pair-phone-qr" {
                            summary { "Pair another phone (QR)" }
                            div.fold-body {
                                @if let Some(qr_svg) = crate::qr::svg_markup(url, "Console sign-in page QR code") {
                                    p.fine { "Scan to open this console's sign-in page on another phone. No ticket or secret is in the QR code." }
                                    (qr_svg)
                                } @else {
                                    p.fine { "The sign-in URL is too long to encode as a compact QR code. Open it directly on your other phone:" }
                                }
                                p.fine { code.wrap { (url) } }
                                p.fine { "Mint a one-use sign-in ticket on the manager over SSH: " code { "spudd console-ticket --config /etc/spudguard-shadow/console.toml --label \"Phone\"" } }
                            }
                        }
                    } @else {
                        details.fold id="pair-phone-qr" {
                            summary { "Pair another phone" }
                            div.fold-body {
                                p.fine { "Cross-device phone pairing needs a reachable " code { "public_host" } " configured in " code { "console.toml" } ". Loopback addresses cannot be scanned from another phone." }
                            }
                        }
                    }
                    @if let Some(devices) = devices { (device_list(devices, s.csrf.as_str(), now, answers, s.may_answer(now))) }
                }
                None => p { "Not signed in. " a href="/sign-in?back=%2Fsettings" { "Sign in" } "." },
            }
            @if !answers { p.fine { (ANSWERS_NOT_SET_UP) } }
        }
    }
}

/// The devices signed in now, each with what it may do and, when the one asking signed in
/// recently, a button that ends its sign-in. A device's name is shown as text only; nothing here
/// carries a token, a hash or another device's CSRF value.
fn device_list(devices: Option<&[Device]>, csrf: &str, now: f64, answers: bool, recent: bool) -> Markup {
    html! {
        h3 id="devices" { "Signed-in devices" }
        @match devices {
            None => (notice(Tone::Unknown, "The signed-in devices could not be read just now.", "That does not mean there are none.")),
            Some(list) => {
                @if !recent { p { a href="/sign-in?back=%2Fsettings" { "Sign in again" } " to sign out one device: that needs a sign-in in the last 14 days." } }
                ul.devices {
                    @for d in list {
                        li.device {
                            h4 { (safe_text(&d.label, MAX_DEVICE_LABEL)) @if d.this { " (" strong { "This device" } ")" } }
                            p {
                                @match d.via {
                                    Some(Via::Public) => "HTTPS",
                                    Some(Via::Loopback) => "SSH tunnel",
                                    None => "Route not kept",
                                }
                                ". Signed in "
                                @match d.started { Some(at) => (format_time(Some(at))), None => "at a time not kept" }
                                ". May look until " (format_time(Some(d.expires))) "."
                            }
                            @if answers {
                                p {
                                    @if d.may_answer(now) { (line_mark(Tone::Ok)) "Can answer" }
                                    @else { (line_mark(Tone::Warn)) "Sign in again to answer" }
                                    "."
                                }
                            }
                            @match &d.id {
                                None => p.fine { "This sign-in is from before devices had names, so it has no button of its own. \"Sign out everywhere\" ends it." },
                                Some(id) if recent => form method="post" action="/sign-out-device" {
                                    input type="hidden" name="csrf" value=(csrf);
                                    input type="hidden" name="device_id" value=(id);
                                    button.button.wide type="submit" { @if d.this { "Sign out this device" } @else { "Sign out this device: " (safe_text(&d.label, MAX_DEVICE_LABEL)) } }
                                },
                                Some(_) => {}
                            }
                        }
                    }
                }
                p.fine { "A device gets its name when its ticket is made: add " code { "--label NAME" } " to the ticket command." }
            }
        }
    }
}
